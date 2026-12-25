package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.sun.net.httpserver.HttpServer;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.microproxy.tls.CertificateAuthority;
import org.microproxy.tls.CertificateAuthorityMitmManager;

/**
 * A listener whose connections must start with a PROXY header takes clients from its load balancer
 * only. QUIC has no such header, so the HTTP/3 and transparent QUIC listeners would let every
 * client in.
 */
class Http3ProxyProtocolTest {

    private static final CertificateAuthority CA = CertificateAuthority.generate("listener CA");
    private static final String DELIBERATE = "quic-without-proxy-protocol";

    @TempDir
    private Path dir;
    private HttpServer origin;
    private HttpProxyServer proxy;

    @BeforeEach
    void setUp() {
        origin = TestSupport.origin(TestSupport.fixed(200, "served"));
    }

    @AfterEach
    void tearDown() {
        if (proxy != null) proxy.abort();
        origin.stop(0);
    }

    private HttpProxyServer launch(String... options) throws IOException {
        CA.save(dir.resolve("s.p12"), "pw".toCharArray());
        List<String> args = new ArrayList<>(List.of("--port", "0", "--http3", "--listener-keystore", dir.resolve("s.p12").toString(),
                "--listener-keystore-password", "pw", "--reverse", "http://127.0.0.1:" + origin.getAddress().getPort()));
        args.addAll(List.of(options));
        return Launcher.start(TestBootstrap.permissive(args.toArray(String[]::new)),
                new PrintStream(new ByteArrayOutputStream(), true, StandardCharsets.UTF_8));
    }

    private int overHttp3() throws Exception {
        try (H3TestClient client = H3TestClient.connect(new InetSocketAddress(TestSupport.LOOPBACK,
                proxy.getListenAddress().getPort()), "localhost", null)) {
            return client.get("/").status();
        }
    }

    /** The answer over TLS to a connection that starts with {@code header}. */
    private RawProxyClient.Response overTcp(String header) throws IOException {
        try (Socket plain = RawProxyClient.open(proxy.getListenAddress())) {
            TestSupport.write(plain.getOutputStream(), header);
            return RawProxyClient.exchange(RawProxyClient.tls(plain, org.microproxy.tls.SslContexts.trustAll(), "localhost",
                    proxy.getListenAddress().getPort()), "GET / HTTP/1.1\r\nHost: x\r\n\r\n");
        }
    }

    /** What a client that goes round the load balancer gets over TCP, nothing, it gets over HTTP/3. */
    @Test
    void aClientIsNotServedOverHttp3ThatIsRefusedOverTcp() throws Exception {
        try {
            proxy = launch("--accept-proxy-protocol", "--proxy-protocol-trusted-sources", "127.0.0.1");
        } catch (IllegalStateException e) {
            assertTrue(e.getMessage().contains("--accept-proxy-protocol") && e.getMessage().contains("--" + DELIBERATE), e.getMessage());
            return; // refused at start: nobody is served
        }
        assertThrows(IOException.class, () -> overTcp(""));
        assertThrows(IOException.class, this::overHttp3);
    }

    @Test
    void theTransparentQuicPortIsNoWayRoundEither() {
        HttpProxyServerBootstrap b = TestBootstrap.bootstrap().withPort(0).withTransparent(true).withTransparentQuicPort(0)
                .withManInTheMiddle(new CertificateAuthorityMitmManager(CA)).withAcceptProxyProtocol(true)
                .withProxyProtocolTrustedSources("127.0.0.1");
        IllegalStateException e = assertThrows(IllegalStateException.class, () -> proxy = b.start());
        assertTrue(e.getMessage().startsWith("every TCP connection must start with a PROXY header")
                && e.getMessage().contains("--transparent-quic-port") && e.getMessage().contains("--" + DELIBERATE), e.getMessage());
    }

    /** With the option, by flag or property, HTTP/3 is served, but no client is invited there. */
    @ParameterizedTest
    @ValueSource(booleans = {true, false})
    void theOptionMakesItDeliberateButInvitesNobody(boolean flag) throws Exception {
        Path config = Files.writeString(dir.resolve("p.properties"), "allow_proxy_protocol=true\nproxy_protocol_trusted_sources=127.0.0.1\n"
                + DELIBERATE.replace('-', '_') + "=true\n");
        proxy = flag ? launch("--accept-proxy-protocol", "--proxy-protocol-trusted-sources", "127.0.0.1", "--" + DELIBERATE) : launch("--config", config.toString());
        assertThrows(IOException.class, () -> overTcp(""));
        assertEquals(200, overHttp3());
        RawProxyClient.Response r = overTcp("PROXY TCP4 192.0.2.1 192.0.2.2 1 2\r\n");
        assertEquals("served", r.body());
        assertNull(r.headers().get("alt-svc"));
    }

    /** An optional header is none that a client must have: whoever sends none is served over TCP too. */
    @Test
    void anOptionalHeaderAndHttp3GoTogether() throws Exception {
        proxy = launch("--proxy-protocol-mode", "optional", "--proxy-protocol-trusted-sources", "127.0.0.1");
        assertEquals(200, overHttp3());
        assertTrue(overTcp("").headers().get("alt-svc").startsWith("h3="), "advertised as without the header");
    }
}

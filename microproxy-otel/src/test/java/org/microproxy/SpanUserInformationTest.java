package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.concurrent.TimeUnit;
import javax.net.ssl.SSLSocket;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.microproxy.extras.AccessLogFormat;
import org.microproxy.otel.Telemetry;
import org.microproxy.tls.CertificateAuthority;
import org.microproxy.tls.CertificateAuthorityMitmManager;

/**
 * User information ({@code user:password@}) in a request's target, {@code Host} or {@code
 * :authority} is in no span and no attribute of a log record, whether the proxy serves the request
 * or refuses it. No option asks for that here.
 */
@Timeout(value = 60, unit = TimeUnit.SECONDS)
class SpanUserInformationTest {

    private final StringBuffer exported = new StringBuffer();
    private HttpServer collector;
    private HttpServer origin;
    private HttpProxyServer proxy;
    private HttpProxyServer chained;

    @BeforeEach
    void setUp() throws Exception {
        collector = HttpServer.create(new InetSocketAddress(TestSupport.LOOPBACK, 0), 0);
        collector.createContext("/", exchange -> {
            exported.append(new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
            exchange.sendResponseHeaders(200, -1);
            exchange.close();
        });
        collector.start();
        origin = TestSupport.origin(TestSupport.echo());
    }

    @AfterEach
    void tearDown() {
        if (proxy != null) proxy.abort();
        if (chained != null) chained.abort();
        origin.stop(0);
        collector.stop(0);
    }

    private void start(HttpProxyServerBootstrap bootstrap) {
        proxy = Telemetry.builder().endpoint("http://127.0.0.1:" + collector.getAddress().getPort())
                .protocol(Telemetry.Protocol.HTTP_JSON).metrics(false).logFormat(AccessLogFormat.envoy("%RESPONSE_CODE%"))
                .build().install(bootstrap.withPort(0)).start();
    }

    /** Stops the proxy, which exports what is left, and looks at all that was: spans and log records. */
    private void assertNoUserInformation() throws Exception {
        assertNoUserInformation(1);
    }

    /** As {@link #assertNoUserInformation()}, where so many requests and flows have a span of their own. */
    private void assertNoUserInformation(int spans) throws Exception {
        proxy.stop();
        proxy = null;
        assertTrue(exported.indexOf("\"spanId\"") >= 0 && exported.indexOf("logRecords") >= 0, exported.toString());
        assertEquals(spans, exported.toString().split("\"kind\":[12],", -1).length - 1, exported.toString());
        for (String secret : List.of("s3cret", "alice", "m0re")) assertEquals(-1, exported.indexOf(secret), exported.toString());
    }

    @ParameterizedTest
    @ValueSource(strings = {
        "GET http://alice:s3cret@ORIGIN/x HTTP/1.1\r\nHost: ORIGIN",
        "GET http://alice:s3cret@ORIGIN HTTP/1.1\r\nHost: alice:s3cret@ORIGIN",
        "GET http://alice:s3cret@ORIGIN?q=a@b HTTP/1.1\r\nHost: ORIGIN",
        "GET http://alice:s3cret@m0re@ORIGIN/x HTTP/1.1\r\nHost: ORIGIN",
        "GET https://alice:s3cret@ORIGIN/x HTTP/1.1\r\nHost: ORIGIN",
        "GET ftp://alice:s3cret@ORIGIN/x HTTP/1.1\r\nHost: ORIGIN",
        "GET ws://alice:s3cret@ORIGIN/x HTTP/1.1\r\nHost: ORIGIN\r\nUpgrade: websocket\r\nConnection: Upgrade",
        "GET alice:s3cret@ORIGIN/x HTTP/1.1\r\nHost: ORIGIN",
        "GET http:/alice:s3cret@ORIGIN/x HTTP/1.1\r\nHost: ORIGIN",
        "GET /x HTTP/1.1\r\nHost: alice:s3cret@ORIGIN",
        "OPTIONS * HTTP/1.1\r\nHost: alice:s3cret@ORIGIN",
        "CONNECT alice:s3cret@ORIGIN HTTP/1.1\r\nHost: alice:s3cret@ORIGIN",
        "GET http://alice:s3cret#m0re@ORIGIN/x HTTP/1.1\r\nHost: ORIGIN",
        "GET http://alice:s3cret/m0re@ORIGIN/x HTTP/1.1\r\nHost: ORIGIN",
        "GET http://alice:s3cret?m0re@ORIGIN/x HTTP/1.1\r\nHost: ORIGIN",
        "GET http://alice:99999/s3cret@ORIGIN/x HTTP/1.1\r\nHost: ORIGIN",
        "GET http://alice/s3cret#m0re@ORIGIN/x HTTP/1.1\r\nHost: ORIGIN",
        "GET ftp://alice/s3cret@ORIGIN/x HTTP/1.1\r\nHost: ORIGIN",
        "GET http://alice:x@bob:s3cret/m0re@ORIGIN/x HTTP/1.1\r\nHost: ORIGIN",
        "GET alice:s3cret?m0re@ORIGIN/x HTTP/1.1\r\nHost: ORIGIN",
        "GET alice:s3cret#m0re@ORIGIN/x HTTP/1.1\r\nHost: ORIGIN",
        "CONNECT alice:s3cret/?m0re@ORIGIN HTTP/1.1\r\nHost: alice:s3cret/?m0re@ORIGIN",
        "CONNECT http://alice:s3cret@ORIGIN HTTP/1.1\r\nHost: ORIGIN"})
    void overHttp1(String head) throws Exception {
        for (boolean chain : new boolean[] {false, true}) {
            HttpProxyServerBootstrap b = TestBootstrap.bootstrap();
            if (chain) {
                chained = TestBootstrap.bootstrap().withPort(0).start();
                b.withChainProxyManager((request, chosen, flow) -> chosen.add(new ChainedProxyAdapter() {
                    @Override
                    public InetSocketAddress getChainedProxyAddress() {
                        return chained.getListenAddress();
                    }
                }));
            }
            start(b);
            exchange(head.replace("ORIGIN", "127.0.0.1:" + origin.getAddress().getPort()));
            assertNoUserInformation();
            exported.setLength(0);
        }
    }

    /** An {@code @} in the path or the query of a target the proxy takes is no user information. */
    @ParameterizedTest
    @CsvSource({"http://ORIGIN/a@b?c=d@e, http://ORIGIN/a@b?c=d@e", "http://ORIGIN?c=d@e, http://ORIGIN?c=d@e",
        "http://alice:s3cret@ORIGIN/a@b?c=d@e, http://ORIGIN/a@b?c=d@e", "HTTP://localhost:PORT/a:1/@b, HTTP://localhost:PORT/a:1/@b",
        "http://127.0.0.1:0000PORT/a@b, http://127.0.0.1:0000PORT/a@b", "//ORIGIN/a@b, //ORIGIN/a@b"})
    void validTargetsAreKept(String target, String kept) throws Exception {
        String port = String.valueOf(origin.getAddress().getPort());
        start(TestBootstrap.bootstrap());
        try (Socket s = new Socket(TestSupport.LOOPBACK, proxy.getListenAddress().getPort())) {
            s.setSoTimeout(20_000);
            TestSupport.write(s.getOutputStream(), "GET " + target.replace("ORIGIN", "127.0.0.1:PORT").replace("PORT", port)
                    + " HTTP/1.1\r\nHost: 127.0.0.1:" + port + "\r\n\r\n");
            String status = new String(s.getInputStream().readNBytes(12), StandardCharsets.US_ASCII);
            if (!kept.startsWith("//")) assertEquals("HTTP/1.1 200", status);
        }
        String attribute = kept.startsWith("//") ? "url.path" : "url.full";
        String expected = "{\"key\":\"" + attribute + "\",\"value\":{\"stringValue\":\""
                + kept.replace("ORIGIN", "127.0.0.1:PORT").replace("PORT", port) + "\"}}";
        assertNoUserInformation();
        assertTrue(exported.indexOf(expected) >= 0, expected + " in " + exported);
    }

    /** Sends {@code head}, and hangs up after the answer's first bytes. */
    private void exchange(String head) throws Exception {
        try (Socket s = new Socket(TestSupport.LOOPBACK, proxy.getListenAddress().getPort())) {
            s.setSoTimeout(20_000);
            TestSupport.write(s.getOutputStream(), head + "\r\n\r\n");
            assertEquals("HTTP/1.1", new String(s.getInputStream().readNBytes(8), StandardCharsets.US_ASCII));
        }
    }

    @Test
    void insideAnInterceptedSession() throws Exception {
        CertificateAuthority ca = CertificateAuthority.generate("User Information CA");
        HttpServer tlsOrigin = TestSupport.httpsOrigin(ca.serverContext("127.0.0.1"), TestSupport.echo());
        start(TestBootstrap.bootstrap().withManInTheMiddle(new CertificateAuthorityMitmManager(ca, ca.clientContext())));
        String target = "127.0.0.1:" + tlsOrigin.getAddress().getPort();
        try (Socket s = new Socket(TestSupport.LOOPBACK, proxy.getListenAddress().getPort())) {
            s.setSoTimeout(20_000);
            TestSupport.write(s.getOutputStream(), "CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\n\r\n");
            assertTrue(TestSupport.readUntil(s.getInputStream(), "\r\n\r\n").startsWith("HTTP/1.1 200"));
            SSLSocket tls = (SSLSocket) ca.clientContext().getSocketFactory().createSocket(s, "127.0.0.1", 443, true);
            TestSupport.write(tls.getOutputStream(), "GET /x HTTP/1.1\r\nHost: alice:s3cret@" + target + "\r\n\r\n");
            assertEquals("HTTP/1.1", new String(tls.getInputStream().readNBytes(8), StandardCharsets.US_ASCII));
        } finally {
            tlsOrigin.stop(0);
        }
        assertNoUserInformation(2); // (and the tunnel's)
    }

    /** The proxy refuses the stream as malformed, and it has no span: the one there is, is {@code /after}'s. */
    @ParameterizedTest
    @ValueSource(strings = {"GET", "CONNECT"})
    void overHttp2(String method) throws Exception {
        start(TestBootstrap.bootstrap().withHttp2Cleartext(true));
        String authority = "alice:s3cret@127.0.0.1:" + origin.getAddress().getPort();
        try (H2TestClient client = H2TestClient.cleartext(proxy.getListenAddress(), authority)) {
            client.handshake();
            var fields = client.request(method, "/x");
            if (method.equals("CONNECT")) {
                fields = fields.stream().filter(f -> !List.of(":scheme", ":path").contains(f.name())).toList();
            }
            client.headers(1, fields, true);
            client.response(1);
        }
        exchange("GET /after HTTP/1.1\r\nHost: 127.0.0.1");
        assertNoUserInformation();
    }

    /** The proxy refuses the stream as malformed, and it has no span: the one there is, is {@code /after}'s. */
    @ParameterizedTest
    @ValueSource(strings = {"GET", "CONNECT"})
    void overHttp3(String method) throws Exception {
        CertificateAuthority ca = CertificateAuthority.generate("User Information H3 CA");
        start(TestBootstrap.bootstrap().withReverseProxy("http://127.0.0.1:" + origin.getAddress().getPort())
                .withManInTheMiddle(new CertificateAuthorityMitmManager(ca)).withHttp3(true));
        H3TestClient.Options options = new H3TestClient.Options();
        options.authority = "alice:s3cret@localhost";
        try (H3TestClient client = H3TestClient.connect(new InetSocketAddress(TestSupport.LOOPBACK,
                proxy.getListenAddress().getPort()), "localhost", ca.getCertificate(), options)) {
            assertThrows(IOException.class, () -> client.readResponse(client.send(method.equals("CONNECT")
                    ? H3TestClient.connect(options.authority) : client.head("GET", "/x", List.of()), true)));
        }
        exchange("GET /after HTTP/1.1\r\nHost: 127.0.0.1");
        assertNoUserInformation();
    }

    /** The proxy refuses the host's name, and the flow has no span: the one there is, is the next one's. */
    @Test
    void overSocks() throws Exception {
        start(TestBootstrap.bootstrap().withSocksServer(true));
        try (SocksClient client = new SocksClient(proxy)) {
            client.greet(0);
            client.request(1, 3, SocksClient.domain("alice:s3cret@127.0.0.1"), origin.getAddress().getPort());
        }
        try (SocksClient client = new SocksClient(proxy)) {
            assertEquals(0, client.open("127.0.0.1", origin.getAddress().getPort()));
        }
        assertNoUserInformation();
    }
}

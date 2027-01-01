package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.microproxy.extras.BasicCredentials;
import org.microproxy.tls.CertificateAuthority;
import org.microproxy.tls.CertificateAuthorityMitmManager;

/**
 * A credential that may reach a server only by its address ({@code upstream=<cidr>}) is not served on
 * a connection another credential's request made to another address of the same name: a name's
 * addresses change from lookup to lookup. Every server here is at 127.0.0.1, outside of what {@code
 * bound} may reach, which is {@code ::1}, where nothing listens.
 */
@Timeout(value = 60, unit = TimeUnit.SECONDS)
class CredentialBindingReuseTest {

    private static final CertificateAuthority ORIGIN_CA = CertificateAuthority.generate("Reuse Origin CA");
    private static final CertificateAuthority PROXY_CA = CertificateAuthority.generate("Reuse Proxy CA");

    private final List<AutoCloseable> closing = new ArrayList<>();
    private final AtomicInteger requests = new AtomicInteger();
    private final AtomicInteger connections = new AtomicInteger();
    /** What {@code origin.test} resolves to now. */
    private volatile InetAddress answer = TestSupport.LOOPBACK;
    private HttpProxyServer proxy;

    @AfterEach
    void tearDown() throws Exception {
        if (proxy != null) proxy.abort();
        for (AutoCloseable c : closing) c.close();
    }

    private HttpProxyServerBootstrap bootstrap() {
        return TestBootstrap.bootstrap().withPort(0).withMetrics(true).withSharedServerConnectionPool(true)
                .withServerResolver((host, port) -> new InetSocketAddress(answer, port))
                .withProxyAuthenticator(BasicCredentials.parse("test",
                        List.of("free:pw", "bound:pw upstream=::1/128", "inside:pw upstream=127.0.0.0/8", "peer:pw upstream=127.0.0.0/8")));
    }

    private static String basic(String user) {
        return "Basic " + Base64.getEncoder().encodeToString((user + ":pw").getBytes(StandardCharsets.UTF_8));
    }

    private static String get(String user, String url) {
        return "GET " + url + " HTTP/1.1\r\nHost: " + java.net.URI.create(url).getAuthority()
                + "\r\nProxy-Authorization: " + basic(user) + "\r\n\r\n";
    }

    /** The status of {@code user}'s request, on a client connection of its own. */
    private int status(String user, String url) throws IOException {
        try (Socket s = RawProxyClient.open(proxy.getListenAddress())) {
            return RawProxyClient.exchange(s, get(user, url)).status();
        }
    }

    /** A server at 127.0.0.1 whose port nobody has at ::1, the other address of {@code origin.test}. */
    private <T extends AutoCloseable> T alone(TestSupport.Starter<T> server, java.util.function.ToIntFunction<T> port) throws Exception {
        return TestSupport.onFreePorts(() -> {
            T started = server.start();
            closing.add(started);
            TestSupport.hold(InetAddress.getByName("::1"), port.applyAsInt(started), closing);
            return started;
        });
    }

    private TestSupport.RawServer http1() throws Exception {
        return alone(() -> TestSupport.rawServer(s -> {
            connections.incrementAndGet();
            while (TestSupport.readUntil(s.getInputStream(), "\r\n\r\n").endsWith("\r\n\r\n")) {
                requests.incrementAndGet();
                TestSupport.write(s.getOutputStream(), "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
            }
        }), TestSupport.RawServer::port);
    }

    private void awaitIdle() {
        TestSupport.eventually("the connection is idle", () -> proxy.getServerConnectionPoolMetrics().idleConnections() == 1);
    }

    @Test
    void notAPooledConnection() throws Exception {
        String url = "http://origin.test:" + http1().port() + "/";
        proxy = bootstrap().start();
        assertEquals(200, status("free", url));
        awaitIdle();
        answer = InetAddress.getByName("::1");
        assertEquals(502, status("bound", url));
        assertEquals(1, requests.get(), "served at an address the credential may not reach");
    }

    /** The streams of one HTTP/2 client, which authenticate each for itself. */
    @Test
    void notTheConnectionOfAnotherStream() throws Exception {
        String authority = "origin.test:" + http1().port();
        proxy = bootstrap().withSharedServerConnectionPool(false).withHttp2Cleartext(true).start();
        try (H2TestClient c = H2TestClient.cleartext(proxy.getListenAddress(), authority).handshake()) {
            c.get(1, "/", "proxy-authorization", basic("free"));
            assertEquals(200, c.response(1).status());
            c.get(3, "/", "proxy-authorization", basic("free"));
            assertEquals(200, c.response(3).status());
            assertEquals(1, connections.get(), "its streams share it");
            answer = InetAddress.getByName("::1");
            c.get(5, "/", "proxy-authorization", basic("bound"));
            assertEquals(502, c.response(5).status());
        }
        assertEquals(2, requests.get(), "served at an address the credential may not reach");
    }

    @Test
    void notAStreamOnAnHttp2Connection() throws Exception {
        H2TestOrigin origin = alone(() -> new H2TestOrigin(ORIGIN_CA.serverContext("origin.test"), stream -> {
            requests.incrementAndGet();
            stream.respond(200, true);
        }), H2TestOrigin::port);
        proxy = bootstrap().withManInTheMiddle(mitm()).withPoolSharedMitmConnections(true).start();
        String url = "https://origin.test:" + origin.port() + "/";
        assertEquals(200, status("free", url));
        assertEquals(200, status("free", url));
        assertEquals(1, origin.accepts.get(), "clients share it");
        answer = InetAddress.getByName("::1");
        assertEquals(502, status("bound", url));
        assertEquals(2, requests.get(), "served at an address the credential may not reach");
    }

    @Test
    void notAStreamOnAnHttp3Connection() throws Exception {
        H3TestOrigin h3 = TestSupport.onFreePorts(() -> {
            H3TestOrigin started = new H3TestOrigin(ORIGIN_CA, new InetSocketAddress(TestSupport.LOOPBACK, 0));
            closing.add(started);
            InetAddress other = InetAddress.getByName("::1");
            TestSupport.reserveUdp(other, started.port(), closing);
            // (Without an answer over HTTP/3 the proxy connects over TCP.)
            TestSupport.hold(other, started.port(), closing);
            TestSupport.hold(TestSupport.LOOPBACK, started.port(), closing);
            return started;
        });
        proxy = bootstrap().withManInTheMiddle(mitm()).withHttp3Upstream(true)
                // (A handshake that a slow machine does not finish in time is tried again at once.)
                .withHttp3Options(Http3Options.builder().upstreamHandshakeTimeout(Duration.ofSeconds(3))
                        .upstreamFailureTimeout(Duration.ofMillis(1)).build())
                .withHttp3UpstreamHosts("^origin\\.test:").start();
        String url = "https://origin.test:" + h3.port() + "/hello";
        TestSupport.eventually("an answer over HTTP/3", () -> {
            try {
                return status("free", url) == 200;
            } catch (IOException e) {
                throw new java.io.UncheckedIOException(e);
            }
        });
        answer = InetAddress.getByName("::1");
        assertEquals(502, status("bound", url));
        assertEquals(1, h3.requests.get(), "served at an address the credential may not reach");
    }

    private static CertificateAuthorityMitmManager mitm() {
        return new CertificateAuthorityMitmManager(PROXY_CA, ORIGIN_CA.clientContext());
    }

    @Test
    void credentialsBoundAlikeShareConnections() throws Exception {
        String url = "http://origin.test:" + http1().port() + "/";
        proxy = bootstrap().start();
        assertEquals(200, status("inside", url));
        awaitIdle();
        assertEquals(200, status("peer", url));
        assertEquals(1, connections.get());
    }
}

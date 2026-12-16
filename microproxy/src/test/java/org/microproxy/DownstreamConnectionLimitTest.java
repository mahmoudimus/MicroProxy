package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.fail;
import static org.microproxy.MetricsAssertions.awaitValue;
import static org.microproxy.MetricsAssertions.value;
import static org.microproxy.TestSupport.eventually;

import com.sun.net.httpserver.HttpHandler;
import com.sun.net.httpserver.HttpServer;
import com.sun.net.httpserver.HttpsServer;
import io.github.mahmoudimus.quic.QuicClient;
import io.github.mahmoudimus.quic.QuicConnection;
import io.github.mahmoudimus.quic.QuicConnectionException;
import io.github.mahmoudimus.quic.connection.ClientConfig;
import io.github.mahmoudimus.quic.connection.ConnectionError;
import io.github.mahmoudimus.quic.tls.TlsConfig;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import javax.net.ssl.SSLSocket;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.microproxy.impl.ConnectionLimitsProbe;
import org.microproxy.stats.Metric;
import org.microproxy.stats.StatsRegistry;
import org.microproxy.tls.CertificateAuthority;
import org.microproxy.tls.CertificateAuthorityMitmManager;
import org.microproxy.tls.SelfSignedSslContextSource;

/**
 * The client connection limits on a running proxy ({@code withGlobalDownstreamMaxConnections},
 * {@code withMaxConnectionsPerClient}): connections over a limit are closed as accepted, unanswered
 * and unread, counted in {@code listener.<address>.downstream_cx_overflow}; a closed connection
 * frees its slot exactly once. The per-client limit's behaviour across addresses is in {@code
 * DownstreamConnectionLimitsTest}: this host has one loopback address to connect from.
 */
@Timeout(value = 60, unit = TimeUnit.SECONDS)
class DownstreamConnectionLimitTest {

    private final AtomicInteger originRequests = new AtomicInteger();
    private HttpServer origin;
    private HttpsServer httpsOrigin;
    private HttpProxyServer proxy;
    private final List<Socket> sockets = new ArrayList<>();
    private final List<HttpProxyServer> clones = new ArrayList<>();

    @AfterEach
    void tearDown() {
        for (HttpProxyServer clone : clones) clone.abort();
        for (Socket s : sockets) {
            try {
                s.close();
            } catch (IOException ignored) {
                // closing
            }
        }
        if (proxy != null) proxy.abort();
        if (origin != null) origin.stop(0);
        if (httpsOrigin != null) httpsOrigin.stop(0);
    }

    /** Answers {@code ok}, counting the requests that reached it. */
    private HttpHandler counting() {
        return exchange -> {
            originRequests.incrementAndGet();
            exchange.getRequestBody().readAllBytes();
            byte[] body = "ok".getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(200, body.length);
            try (OutputStream out = exchange.getResponseBody()) {
                out.write(body);
            }
        };
    }

    private HttpProxyServer forwardProxy(int global, int perClient) {
        origin = TestSupport.origin(counting());
        HttpProxyServerBootstrap b = TestBootstrap.bootstrap().withPort(0).withName("cxlimit").withMetrics(true);
        if (global >= 0) b.withGlobalDownstreamMaxConnections(global);
        if (perClient >= 0) b.withMaxConnectionsPerClient(perClient);
        proxy = b.start();
        return proxy;
    }

    private String target() {
        return "127.0.0.1:" + origin.getAddress().getPort();
    }

    private String getRequest(String path) {
        return "GET http://" + target() + path + " HTTP/1.1\r\nHost: " + target() + "\r\n\r\n";
    }

    private Socket open() throws IOException {
        return open(proxy);
    }

    private Socket open(HttpProxyServer server) throws IOException {
        Socket s = RawProxyClient.open(server.getListenAddress());
        sockets.add(s);
        return s;
    }

    /** A connection that is served: a request through it is answered {@code 200}. */
    private Socket served(String path) throws IOException {
        return served(proxy, path);
    }

    private Socket served(HttpProxyServer server, String path) throws IOException {
        Socket s = open(server);
        assertEquals(200, RawProxyClient.exchange(s, getRequest(path)).status(), path);
        return s;
    }

    private HttpProxyServer startClone(HttpProxyServerBootstrap clone) {
        HttpProxyServer started = clone.start();
        clones.add(started);
        return started;
    }

    /**
     * {@code s} was closed without an answer: the request written on it is met by end of stream or
     * by a reset (the proxy closed it with the request unread), never by a response or a timeout.
     */
    private static void assertRefused(Socket s, String request) {
        try {
            TestSupport.write(s.getOutputStream(), request);
            assertEquals(-1, s.getInputStream().read(), "a refused connection is closed, not answered");
        } catch (SocketTimeoutException e) {
            fail("the refused connection was left open", e);
        } catch (IOException e) {
            // reset: closed with the request unread
        }
    }

    /** The value of the listener stat {@code listener.<address>.<name>}, 0 before it is registered. */
    private static long listenerStat(StatsRegistry r, String name) {
        return r.metrics().stream().map(Metric::name)
                .filter(n -> n.startsWith("listener.") && n.endsWith("." + name))
                .mapToLong(n -> value(r, n)).sum();
    }

    private static void awaitListenerStat(StatsRegistry r, String name, long expected) {
        eventually(name + " = " + expected + " (is " + listenerStat(r, name) + ")",
                () -> listenerStat(r, name) == expected);
    }

    private void awaitAdmitted(int expected) {
        eventually("admitted connections = " + expected + " (is " + ConnectionLimitsProbe.current(proxy) + ")",
                () -> ConnectionLimitsProbe.current(proxy) == expected);
    }

    @Test
    void theGlobalLimitServesUpToItAndClosesTheNextUnread() throws IOException {
        forwardProxy(2, -1);
        StatsRegistry r = proxy.getStats();
        Socket first = served("/1");
        Socket second = served("/2");
        assertEquals(2, ConnectionLimitsProbe.current(proxy));

        Socket third = open();
        assertRefused(third, getRequest("/3"));
        assertEquals(2, originRequests.get(), "the refused connection's request never reached the origin");
        awaitListenerStat(r, "downstream_cx_overflow", 1);
        assertEquals(0, listenerStat(r, "downstream_cx_overflow_per_client"));
        assertEquals(2, listenerStat(r, "downstream_cx_total"), "a refused connection is not a connection");
        assertEquals(2, ConnectionLimitsProbe.current(proxy));
        // The admitted connections go on as before.
        assertEquals(200, RawProxyClient.exchange(first, getRequest("/1b")).status());
        assertEquals(200, RawProxyClient.exchange(second, getRequest("/2b")).status());

        // Closing one frees its slot.
        first.close();
        awaitAdmitted(1);
        Socket fourth = served("/4");
        assertRefused(open(), getRequest("/5"));
        awaitListenerStat(r, "downstream_cx_overflow", 2);

        // Every slot comes back once: after all close, the limit still admits two, not more.
        second.close();
        fourth.close();
        awaitAdmitted(0);
        served("/6");
        served("/7");
        assertRefused(open(), getRequest("/8"));
        awaitListenerStat(r, "downstream_cx_overflow", 3);
        assertEquals(7, originRequests.get());
    }

    @Test
    void anInterceptedSessionCountsOnceForAllItsRequests() throws IOException {
        CertificateAuthority originCa = CertificateAuthority.generate("Limit Test Origin CA");
        CertificateAuthority proxyCa = CertificateAuthority.generate("Limit Test Proxy CA");
        httpsOrigin = TestSupport.httpsOrigin(originCa.serverContext("localhost", "127.0.0.1"), counting());
        proxy = TestBootstrap.bootstrap().withPort(0).withMetrics(true)
                .withManInTheMiddle(new CertificateAuthorityMitmManager(proxyCa, originCa.clientContext()))
                .withGlobalDownstreamMaxConnections(1)
                .start();
        String hostPort = "127.0.0.1:" + httpsOrigin.getAddress().getPort();
        Socket plain = open();
        assertEquals(200, RawProxyClient.connect(plain, hostPort).status());
        SSLSocket tls = RawProxyClient.tls(plain, proxyCa.clientContext(), "127.0.0.1", httpsOrigin.getAddress().getPort());
        for (int i = 0; i < 3; i++) {
            RawProxyClient.Response response = RawProxyClient.exchange(tls,
                    "GET /mitm" + i + " HTTP/1.1\r\nHost: " + hostPort + "\r\n\r\n");
            assertEquals(200, response.status());
        }
        assertEquals(3, originRequests.get());
        assertEquals(1, ConnectionLimitsProbe.current(proxy), "a CONNECT and its intercepted requests are one connection");

        assertRefused(open(), "CONNECT " + hostPort + " HTTP/1.1\r\nHost: " + hostPort + "\r\n\r\n");
        awaitListenerStat(proxy.getStats(), "downstream_cx_overflow", 1);
        tls.close();
        awaitAdmitted(0);
    }

    @Test
    void thePerClientLimitRefusesTheSameAddressPastIt() throws IOException {
        forwardProxy(0, 1);
        StatsRegistry r = proxy.getStats();
        Socket first = served("/1");
        assertEquals(1, ConnectionLimitsProbe.trackedClients(proxy));
        assertRefused(open(), getRequest("/2"));
        awaitListenerStat(r, "downstream_cx_overflow_per_client", 1);
        assertEquals(0, listenerStat(r, "downstream_cx_overflow"), "the global limit did not refuse it");
        assertEquals(1, originRequests.get());
        first.close();
        awaitAdmitted(0);
        assertEquals(0, ConnectionLimitsProbe.trackedClients(proxy), "the address is forgotten at zero");
        served("/3");
    }

    @Test
    void aCloneCountsAgainstItsServersGlobalLimit() throws IOException {
        forwardProxy(2, -1);
        HttpProxyServer clone = startClone(proxy.clone());
        assertNotEquals(proxy.getListenAddress(), clone.getListenAddress());
        Socket onOriginal = served("/1");
        Socket onClone = served(clone, "/2");
        assertEquals(2, ConnectionLimitsProbe.current(proxy), "one count for the server and its clone");
        assertEquals(2, ConnectionLimitsProbe.current(clone));

        // The limit is reached on both listeners, not on each.
        assertRefused(open(clone), getRequest("/3"));
        assertRefused(open(), getRequest("/4"));
        awaitListenerStat(proxy.getStats(), "downstream_cx_overflow", 2);
        assertEquals(2, originRequests.get());

        // A slot freed on one server is free on the other.
        onOriginal.close();
        awaitAdmitted(1);
        served(clone, "/5");
        assertRefused(open(), getRequest("/6"));
        onClone.close();

        // A clone given limits of its own counts its own connections.
        HttpProxyServer own = startClone(proxy.clone().withGlobalDownstreamMaxConnections(1));
        assertEquals(0, ConnectionLimitsProbe.current(own));
        served(own, "/7");
        assertRefused(open(own), getRequest("/8"));
        assertEquals(1, ConnectionLimitsProbe.current(own));
        assertEquals(4, originRequests.get());
    }

    @Test
    void aCloneCountsAgainstItsServersPerClientLimit() throws IOException {
        forwardProxy(0, 1);
        HttpProxyServer clone = startClone(proxy.clone());
        Socket first = served("/1");
        assertRefused(open(clone), getRequest("/2"));
        awaitListenerStat(clone.getStats(), "downstream_cx_overflow_per_client", 1);
        first.close();
        awaitAdmitted(0);
        served(clone, "/3");
        assertEquals(2, originRequests.get());
    }

    @Test
    void zeroIsNoLimit() throws IOException {
        forwardProxy(0, 0);
        List<Socket> open = new ArrayList<>();
        for (int i = 0; i < 50; i++) open.add(served("/" + i));
        assertEquals(50, originRequests.get());
        assertEquals(50, ConnectionLimitsProbe.current(proxy), "counted, though unlimited");
        assertEquals(0, listenerStat(proxy.getStats(), "downstream_cx_overflow"));
        for (Socket s : open) s.close();
        awaitAdmitted(0);
    }

    @Test
    void noLimitByDefault() throws IOException {
        forwardProxy(-1, -1);
        List<Socket> open = new ArrayList<>();
        for (int i = 0; i < 20; i++) open.add(served("/" + i));
        assertEquals(20, originRequests.get());
        assertEquals(0, listenerStat(proxy.getStats(), "downstream_cx_overflow"));
        assertEquals(0, ConnectionLimitsProbe.trackedClients(proxy), "no addresses tracked without a per-client limit");
    }

    @Test
    void theAdminConfigDumpShowsTheLimits() throws Exception {
        proxy = TestBootstrap.bootstrap().withPort(0)
                .withAdmin(new InetSocketAddress(TestSupport.LOOPBACK, 0))
                .withGlobalDownstreamMaxConnections(300)
                .withMaxConnectionsPerClient(7)
                .start();
        InetSocketAddress admin = proxy.getAdminAddress();
        try (java.net.http.HttpClient http = java.net.http.HttpClient.newHttpClient()) {
            java.net.http.HttpResponse<String> r = http.send(java.net.http.HttpRequest.newBuilder(
                    java.net.URI.create("http://127.0.0.1:" + admin.getPort() + "/config_dump")).build(),
                    java.net.http.HttpResponse.BodyHandlers.ofString());
            assertEquals(200, r.statusCode());
            List<?> configs = (List<?>) ((java.util.Map<?, ?>) AdminTest.Json.parse(r.body())).get("configs");
            java.util.Map<?, ?> boot = (java.util.Map<?, ?>) ((java.util.Map<?, ?>) configs.get(0)).get("bootstrap");
            java.util.Map<?, ?> limits = (java.util.Map<?, ?>) boot.get("limits");
            assertEquals(300L, ((Number) limits.get("global_downstream_max_connections")).longValue());
            assertEquals(7L, ((Number) limits.get("max_connections_per_client")).longValue());
        }
    }

    /**
     * Connects a QUIC client with ALPN {@code h3} that sends nothing, and returns why the proxy
     * closed it: whether the close arrives before the handshake completes on the client or after.
     */
    private static ConnectionError refusedQuicConnection(InetSocketAddress address, X509Certificate anchor)
            throws IOException {
        TlsConfig tls = TlsConfig.builder().alpnProtocols("h3").serverName("localhost")
                .trustManager(H3TestClient.trusting(anchor)).build();
        try (QuicClient client = QuicClient.create(ClientConfig.builder(tls).build())) {
            QuicConnection quic;
            try {
                quic = client.connect(address, "localhost", Duration.ofSeconds(10));
            } catch (QuicConnectionException closedDuringHandshake) {
                assertNotNull(closedDuringHandshake.error(), closedDuringHandshake.toString());
                return closedDuringHandshake.error();
            }
            ConnectionError closed = quic.awaitClosed(Duration.ofSeconds(10));
            assertNotNull(closed, "the proxy closed the connection over the limit");
            return closed;
        }
    }

    @Test
    void anHttp3ConnectionOverTheLimitIsClosed() throws Exception {
        origin = TestSupport.origin(counting());
        SelfSignedSslContextSource tls = new SelfSignedSslContextSource();
        proxy = TestBootstrap.bootstrap()
                .withPort(0)
                .withMetrics(true)
                .withReverseProxy("http://127.0.0.1:" + origin.getAddress().getPort())
                .withSslContextSource(tls)
                .withHttp3(true)
                .withGlobalDownstreamMaxConnections(2)
                .start();
        InetSocketAddress h3 = new InetSocketAddress(TestSupport.LOOPBACK, proxy.getListenAddress().getPort());
        H3TestClient first = H3TestClient.connect(h3, "localhost", tls.getCertificate());
        try (H3TestClient second = H3TestClient.connect(h3, "localhost", tls.getCertificate())) {
            assertEquals(200, first.get("/1").status());
            assertEquals(200, second.get("/2").status());
            assertEquals(2, ConnectionLimitsProbe.current(proxy));
            ConnectionError refused = refusedQuicConnection(h3, tls.getCertificate());
            assertEquals(ConnectionError.Kind.APPLICATION_CLOSED, refused.kind(), refused.toString());
            assertEquals(0x0107, refused.code(), "closed with H3_EXCESSIVE_LOAD: " + refused);
            assertEquals(2, originRequests.get());
            awaitListenerStat(proxy.getStats(), "downstream_cx_overflow", 1);
            assertEquals(2, ConnectionLimitsProbe.current(proxy));

            first.close();
            awaitAdmitted(1);
            try (H3TestClient fourth = H3TestClient.connect(h3, "localhost", tls.getCertificate())) {
                assertEquals(200, fourth.get("/4").status(), "the closed connection's slot is free again");
            }
        } finally {
            first.close();
        }
        awaitAdmitted(0);
        assertEquals(3, originRequests.get());
    }
}

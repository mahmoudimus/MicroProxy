package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.microproxy.TestSupport.eventually;

import com.sun.net.httpserver.HttpServer;
import com.sun.net.httpserver.HttpsServer;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import java.util.function.UnaryOperator;
import javax.net.ssl.SSLSocket;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.microproxy.DrainTest.Client;
import org.microproxy.DrainTest.Response;
import org.microproxy.http.DefaultFullHttpResponse;
import org.microproxy.http.HttpObject;
import org.microproxy.http.HttpResponse;
import org.microproxy.http.HttpResponseStatus;
import org.microproxy.http.HttpVersion;
import org.microproxy.impl.OutlierDetectionProbe;
import org.microproxy.stats.Counter;
import org.microproxy.stats.StatsRegistry;
import org.microproxy.tls.CertificateAuthority;
import org.microproxy.tls.CertificateAuthorityMitmManager;

/**
 * The lifetime limits of HTTP/1 client connections: {@code max_requests_per_connection} answers
 * the last request with {@code Connection: close}, and {@code max_connection_duration} closes an
 * idle connection at once and a busy one after its exchange, or after {@code drain_timeout}.
 */
@Timeout(value = 60, unit = TimeUnit.SECONDS)
class ConnectionLifetimeTest {

    private static final String REACHED = "http.MicroProxy.downstream_cx_max_requests_reached";
    private static final String DURATION = "http.MicroProxy.downstream_cx_max_duration_reached";
    private static final String DRAIN_CLOSE = "http.MicroProxy.downstream_cx_drain_close";

    private HttpServer origin;
    /** Released to let the origin's slow responses go. */
    private final CountDownLatch release = new CountDownLatch(1);
    private final CountDownLatch slowArrived = new CountDownLatch(1);
    private final StatsRegistry stats = StatsRegistry.create();
    private final RecordedFlows flows = new RecordedFlows();
    private HttpProxyServer proxy;

    @BeforeEach
    void startOrigin() {
        origin = TestSupport.origin(exchange -> {
            if (exchange.getRequestURI().getPath().equals("/slow")) {
                slowArrived.countDown();
                try {
                    TestSupport.await(release, 30, TimeUnit.SECONDS);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
            }
            TestSupport.fixed(200, "done " + exchange.getRequestURI().getPath()).handle(exchange);
        });
    }

    @AfterEach
    void tearDown() {
        release.countDown();
        if (proxy != null) proxy.abort();
        origin.stop(0);
    }

    private InetSocketAddress start(UnaryOperator<HttpProxyServerBootstrap> configure) {
        proxy = configure.apply(TestBootstrap.bootstrap().withPort(0).withStats(stats).plusActivityTracker(flows)).start();
        return proxy.getListenAddress();
    }

    private String url(String path) {
        return "http://127.0.0.1:" + origin.getAddress().getPort() + path;
    }

    private long value(String name) {
        return ((Counter) stats.get(name)).value();
    }

    @Test
    void theLastRequestIsAnsweredWithConnectionCloseAndTheConnectionEnds() throws Exception {
        InetSocketAddress address = start(b -> b.withMaxRequestsPerConnection(3));
        try (Client c = new Client(address)) {
            for (int i = 1; i <= 2; i++) {
                Response r = c.get(url("/" + i));
                assertEquals("done /" + i, r.body());
                assertNull(r.headers().get("connection"), "request " + i + " keeps the connection");
            }
            Response last = c.get(url("/3"));
            assertEquals("done /3", last.body());
            assertEquals("close", last.headers().get("connection"));
            assertTrue(c.closedByProxy(), "the connection ends after the third response");
        }
        // A new connection starts its own count.
        try (Client c = new Client(address)) {
            assertNull(c.get(url("/again")).headers().get("connection"));
        }
        assertEquals(1, value(REACHED));
        assertEquals(0, value(DRAIN_CLOSE), "retired for its requests, not drained");
    }

    @Test
    void aLimitOfOneClosesAfterTheFirstRequest() throws Exception {
        InetSocketAddress address = start(b -> b.withMaxRequestsPerConnection(1));
        try (Client c = new Client(address)) {
            Response r = c.get(url("/only"));
            assertEquals(200, r.status());
            assertEquals("close", r.headers().get("connection"));
            assertTrue(c.closedByProxy());
        }
        assertEquals(1, value(REACHED));
    }

    @Test
    void withoutALimitTenRequestsShareOneConnection() throws Exception {
        InetSocketAddress address = start(b -> b.withMaxRequestsPerConnection(0));
        try (Client c = new Client(address)) {
            for (int i = 0; i < 10; i++) {
                assertNull(c.get(url("/" + i)).headers().get("connection"), "request " + i);
            }
        }
        assertEquals(0, value(REACHED));
    }

    @Test
    void anotherProtocolsLimitLeavesHttp1Alone() throws Exception {
        InetSocketAddress address = start(b -> b.onHttp2(p -> p.maxRequestsPerConnection(1))
                .onHttp3(p -> p.maxRequestsPerConnection(1).maxConnectionDuration(Duration.ofMillis(1))));
        try (Client c = new Client(address)) {
            for (int i = 0; i < 3; i++) {
                assertNull(c.get(url("/" + i)).headers().get("connection"), "request " + i);
            }
        }
        assertEquals(0, value(REACHED));
        assertEquals(0, value(DURATION));
    }

    @Test
    void anIdleConnectionClosesWhenItsDurationIsUp() throws Exception {
        InetSocketAddress address = start(b -> b.withMaxConnectionDuration(Duration.ofMillis(300)));
        long started = System.nanoTime();
        try (Client c = new Client(address)) {
            assertEquals(200, c.get(url("/one")).status());
            assertTrue(c.closedByProxy(), "the idle connection is closed");
            assertTrue(System.nanoTime() - started >= Duration.ofMillis(250).toNanos(), "not before its duration");
        }
        eventually("counted", () -> value(DURATION) == 1);
        assertEquals(0, value(REACHED));
        assertEquals(0, value(DRAIN_CLOSE));
    }

    @Test
    void aBusyConnectionFinishesItsExchangeWhenItsDurationIsUp() throws Exception {
        // drain_timeout (5 s by default) is far longer than the exchange takes after the duration.
        InetSocketAddress address = start(b -> b.withMaxConnectionDuration(Duration.ofMillis(300)));
        try (Client c = new Client(address)) {
            c.send(url("/slow"));
            assertTrue(slowArrived.await(10, TimeUnit.SECONDS));
            eventually("the duration to be up", () -> value(DURATION) == 1);
            release.countDown();
            Response r = c.read();
            assertEquals(200, r.status());
            assertEquals("done /slow", r.body());
            // Its response began after the duration was up: it says so before the connection closes.
            assertEquals("close", r.headers().get("connection"));
            assertTrue(c.closedByProxy(), "closed after its exchange");
        }
        FlowRecord record = flows.await("the slow exchange", r -> r.responseCode() == 200);
        assertTrue(record.responseFlags().isEmpty(), record.responseFlags().toString());
    }

    @Test
    void aResponseTheProxyMakesAfterTheDurationIsUpSaysConnectionClose() throws Exception {
        CountDownLatch filtering = new CountDownLatch(1);
        InetSocketAddress address = start(b -> b.withMaxConnectionDuration(Duration.ofMillis(300))
                .withFiltersSource((original, ctx) -> new HttpFiltersAdapter(original, ctx) {
                    @Override
                    public HttpResponse clientToProxyRequest(HttpObject o) {
                        filtering.countDown();
                        try {
                            TestSupport.await(release, 30, TimeUnit.SECONDS);
                        } catch (InterruptedException e) {
                            Thread.currentThread().interrupt();
                        }
                        return new DefaultFullHttpResponse(HttpVersion.HTTP_1_1, HttpResponseStatus.FORBIDDEN, "no");
                    }
                }));
        try (Client c = new Client(address)) {
            c.send(url("/refused"));
            assertTrue(filtering.await(10, TimeUnit.SECONDS));
            eventually("the duration to be up", () -> value(DURATION) == 1);
            release.countDown();
            Response r = c.read();
            assertEquals(403, r.status());
            assertEquals("close", r.headers().get("connection"));
            assertTrue(c.closedByProxy());
        }
    }

    @Test
    void theDrainTimeoutCutsOffTheLastRequestAfterTheRequestLimit() throws Exception {
        InetSocketAddress address = start(b -> b.withMaxRequestsPerConnection(1).withDrainTimeout(Duration.ofMillis(300)));
        try (Client c = new Client(address)) {
            c.send(url("/slow"));
            assertTrue(slowArrived.await(10, TimeUnit.SECONDS));
            // Never released: the proxy closes the connection once the drain timeout is up.
            flows.await("the cut-off exchange", r -> r.responseFlags().contains(ResponseFlag.DURATION_TIMEOUT));
            assertTrue(c.closedByProxy());
        }
        FlowRecord record = flows.await("the cut-off exchange", r -> r.responseFlags().contains(ResponseFlag.DURATION_TIMEOUT));
        assertEquals("max_requests_per_connection_reached", record.responseCodeDetails());
        assertEquals(1, value(REACHED));
        assertEquals(0, value(DURATION));
    }

    // -------------------------------------------------------------------------------------------
    // Connections that carry no HTTP/1 requests of their own: SOCKS, raw TCP, interception
    // -------------------------------------------------------------------------------------------

    /** Whether the proxy closes {@code s} within its read timeout (not whether the read timed out). */
    private static boolean closedByProxy(Socket s) throws IOException {
        s.setSoTimeout(10_000);
        try {
            return s.getInputStream().read() < 0;
        } catch (SocketTimeoutException e) {
            return false;
        } catch (IOException e) {
            return true;
        }
    }

    @Test
    void theDurationEndsASocksTunnel() throws Exception {
        try (TestSupport.RawServer echo = TcpInterceptorTest.lineEcho()) {
            HttpProxyServer server = TestBootstrap.bootstrap().withPort(0).withStats(stats).plusActivityTracker(flows)
                    .withSocksServer(true).withMaxConnectionDuration(Duration.ofMillis(300))
                    .withDrainTimeout(Duration.ofMillis(300)).start();
            proxy = server;
            try (SocksClient c = new SocksClient(server)) {
                assertEquals(0, c.open("127.0.0.1", echo.port()));
                TcpInterceptorTest.send(c.socket, "hello");
                assertEquals("echo: hello", TcpInterceptorTest.line(c.socket));
                assertTrue(closedByProxy(c.socket), "the tunnel ends after the duration and the drain timeout");
            }
        }
        flows.await("the cut-off tunnel", r -> r.responseFlags().contains(ResponseFlag.DURATION_TIMEOUT));
        assertEquals(1, value(DURATION));
    }

    @Test
    void theDurationEndsARawTcpReverseProxysConnection() throws Exception {
        try (TestSupport.RawServer echo = TcpInterceptorTest.lineEcho()) {
            InetSocketAddress address = start(b -> b.withReverseProxy("tcp://127.0.0.1:" + echo.port())
                    .withMaxConnectionDuration(Duration.ofMillis(300)).withDrainTimeout(Duration.ofMillis(300)));
            try (Socket s = new Socket(address.getAddress(), address.getPort())) {
                TcpInterceptorTest.send(s, "hello");
                assertEquals("echo: hello", TcpInterceptorTest.line(s));
                assertTrue(closedByProxy(s), "the connection ends after the duration and the drain timeout");
            }
        }
        flows.await("the cut-off connection", r -> r.responseFlags().contains(ResponseFlag.DURATION_TIMEOUT));
        assertEquals(1, value(DURATION));
    }

    @Test
    void theRequestsOfAnInterceptedSessionCountOnItsConnectionAfterTheConnect() throws Exception {
        CertificateAuthority originCa = CertificateAuthority.generate("Lifetime Origin CA");
        CertificateAuthority proxyCa = CertificateAuthority.generate("Lifetime Proxy CA");
        HttpsServer https = TestSupport.httpsOrigin(originCa.serverContext("localhost", "127.0.0.1"),
                TestSupport.fixed(200, "inside"));
        try {
            // The CONNECT is the first of three: the second request inside the session is the last.
            InetSocketAddress address = start(b -> b.withMaxRequestsPerConnection(3)
                    .withManInTheMiddle(new CertificateAuthorityMitmManager(proxyCa, originCa.clientContext())));
            String target = "localhost:" + https.getAddress().getPort();
            try (Socket raw = new Socket(address.getAddress(), address.getPort())) {
                raw.setSoTimeout(10_000);
                TestSupport.write(raw.getOutputStream(), "CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\n\r\n");
                String connect = TestSupport.readUntil(raw.getInputStream(), "\r\n\r\n");
                assertTrue(connect.startsWith("HTTP/1.1 200"), connect);
                assertFalse(connect.toLowerCase(Locale.ROOT).contains("connection: close"), "a CONNECT's answer does not close");
                SSLSocket tls = (SSLSocket) proxyCa.clientContext().getSocketFactory()
                        .createSocket(raw, "localhost", https.getAddress().getPort(), true);
                tls.setUseClientMode(true);
                tls.startHandshake();
                Response first = get(tls, target, "/one");
                assertEquals("inside", first.body());
                assertNull(first.headers().get("connection"), "the second request keeps the connection");
                Response second = get(tls, target, "/two");
                assertEquals("inside", second.body());
                assertEquals("close", second.headers().get("connection"), "the third request is the last");
                assertTrue(closedByProxy(tls));
            }
        } finally {
            https.stop(0);
        }
        assertEquals(1, value(REACHED));
    }

    /** Sends {@code GET path} on {@code s} and reads its response. */
    private static Response get(Socket s, String host, String path) throws IOException {
        TestSupport.write(s.getOutputStream(), "GET " + path + " HTTP/1.1\r\nHost: " + host + "\r\n\r\n");
        InputStream in = s.getInputStream();
        String head = TestSupport.readUntil(in, "\r\n\r\n");
        String[] lines = head.split("\r\n");
        Map<String, String> headers = new LinkedHashMap<>();
        for (int i = 1; i < lines.length; i++) {
            int colon = lines[i].indexOf(':');
            if (colon > 0) headers.put(lines[i].substring(0, colon).toLowerCase(Locale.ROOT), lines[i].substring(colon + 1).strip());
        }
        int length = Integer.parseInt(headers.getOrDefault("content-length", "0"));
        return new Response(Integer.parseInt(lines[0].split(" ")[1]), headers,
                new String(in.readNBytes(length), StandardCharsets.UTF_8));
    }

    @Test
    void theDrainTimeoutCutsOffAnExchangeThatOutlivesTheDuration() throws Exception {
        InetSocketAddress address = start(b -> b.withMaxConnectionDuration(Duration.ofMillis(200))
                .withDrainTimeout(Duration.ofMillis(300)));
        try (Client c = new Client(address)) {
            c.send(url("/slow"));
            assertTrue(slowArrived.await(10, TimeUnit.SECONDS));
            // Never released: the proxy closes the connection after the duration and the drain timeout.
            assertTrue(c.closedByProxy(), "cut off within the client's read timeout");
        }
        FlowRecord record = flows.await("the cut-off exchange", r -> r.responseFlags().contains(ResponseFlag.DURATION_TIMEOUT));
        assertEquals("max_connection_duration_reached", record.responseCodeDetails());
        assertFalse(record.responseFlags().contains(ResponseFlag.UPSTREAM_CONNECTION_TERMINATION)
                || record.responseFlags().contains(ResponseFlag.UPSTREAM_PROTOCOL_ERROR),
                "the proxy cut the server off, not the server: " + record.responseFlags());
        assertEquals(1, value(DURATION));
    }

    @Test
    void anExchangeTheDrainTimeoutCutsOffDoesNotCountAgainstItsServer() throws Exception {
        // Outlier detection ejecting at the first failure: the proxy cutting the server
        // connection off is not one.
        InetSocketAddress address = start(b -> b.withMaxConnectionDuration(Duration.ofMillis(200))
                .withDrainTimeout(Duration.ofMillis(200))
                .withOutlierDetection(OutlierDetection.builder().consecutive5xx(1).maxEjectionPercent(100).build()));
        try (Client c = new Client(address)) {
            c.send(url("/slow"));
            assertTrue(slowArrived.await(10, TimeUnit.SECONDS));
            assertTrue(c.closedByProxy(), "cut off within the client's read timeout");
        }
        flows.await("the cut-off exchange", r -> r.responseFlags().contains(ResponseFlag.DURATION_TIMEOUT));
        String hostAndPort = "127.0.0.1:" + origin.getAddress().getPort();
        assertFalse(OutlierDetectionProbe.ejected(proxy, null, hostAndPort), "the server was not ejected");
        release.countDown();
        try (Client c = new Client(address)) {
            assertEquals("done /next", c.get(url("/next")).body());
        }
    }

    @Test
    void aDrainTimeoutOfZeroCutsOffTheExchangeWhenTheDurationIsUp() throws Exception {
        InetSocketAddress address = start(b -> b.withMaxConnectionDuration(Duration.ofMillis(300))
                .withDrainTimeout(Duration.ZERO));
        try (Client c = new Client(address)) {
            c.send(url("/slow"));
            assertTrue(slowArrived.await(10, TimeUnit.SECONDS));
            assertTrue(c.closedByProxy(), "cut off at once");
        }
        flows.await("the cut-off exchange", r -> r.responseFlags().contains(ResponseFlag.DURATION_TIMEOUT));
        assertEquals(1, value(DURATION));
    }

    @Test
    void aRetiredConnectionCountsOnceWhenTheProxyDrainsItToo() throws Exception {
        InetSocketAddress address = start(b -> b.withMaxRequestsPerConnection(2)
                .withDrainStrategy(DrainStrategy.IMMEDIATE));
        try (Client c = new Client(address)) {
            assertNull(c.get(url("/first")).headers().get("connection"));
            c.send(url("/slow"));
            assertTrue(slowArrived.await(10, TimeUnit.SECONDS));
            eventually("retired", () -> value(REACHED) == 1);
            // The drain finds the connection retired already: it does not count it again. (Long
            // enough not to cut the exchange off; stop() ends it.)
            CompletableFuture<Void> drain = CompletableFuture.runAsync(() -> proxy.drain(Duration.ofMinutes(1)));
            eventually("draining", () -> proxy.state() == ServerState.DRAINING);
            release.countDown();
            Response r = c.read();
            assertEquals("done /slow", r.body());
            assertEquals("close", r.headers().get("connection"));
            assertTrue(c.closedByProxy());
            proxy.stop();
            drain.get(10, TimeUnit.SECONDS);
        }
        assertEquals(1, value(REACHED));
        assertEquals(0, value(DRAIN_CLOSE));
        assertEquals(0, value(DURATION));
    }
}

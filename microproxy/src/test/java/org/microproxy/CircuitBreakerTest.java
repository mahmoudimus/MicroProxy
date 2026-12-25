package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.microproxy.MetricsAssertions.awaitValue;
import static org.microproxy.MetricsAssertions.value;
import static org.microproxy.TestSupport.eventually;
import static org.microproxy.TestSupport.url;

import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.microproxy.CircuitBreakers.Thresholds;
import org.microproxy.impl.CircuitBreakerProbe;
import org.microproxy.stats.StatsRegistry;

/**
 * Envoy's circuit breakers per upstream ({@link CircuitBreakers}): each threshold at its edge and
 * firing, with {@code 503} and {@code UO} at once rather than after the connect timeout, its
 * overflow stat and open gauge, and no slot left behind by failed or timed-out exchanges.
 */
class CircuitBreakerTest {

    /** Far longer than any refusal may take: a refusal that waited for it would fail the test. */
    private static final int CONNECT_TIMEOUT_MILLIS = 10_000;
    private static final long PROMPT_NANOS = TimeUnit.SECONDS.toNanos(2);

    private final CountDownLatch gate = new CountDownLatch(1);
    private final AtomicInteger arrived = new AtomicInteger();
    /** The request targets the origins got, as their request lines had them. */
    private final List<String> targets = new java.util.concurrent.CopyOnWriteArrayList<>();
    private final List<HttpClient> clients = new ArrayList<>();
    private final RecordedFlows flows = new RecordedFlows();
    private final StatsRegistry stats = StatsRegistry.create();
    private final ChainTestSupport.Proxies proxies = new ChainTestSupport.Proxies();
    private HttpServer origin;
    private HttpServer other;

    @BeforeEach
    void setUp() {
        origin = TestSupport.origin(slowOrHandled());
        other = TestSupport.origin(TestSupport.fixed(200, "other"));
    }

    /** /slow/... waits at the origin until the gate opens; anything else is answered at once. */
    private com.sun.net.httpserver.HttpHandler slowOrHandled() {
        return exchange -> {
            targets.add(exchange.getRequestURI().toString());
            if (exchange.getRequestURI().getPath().startsWith("/slow")) {
                arrived.incrementAndGet();
                try {
                    TestSupport.await(gate, 30, TimeUnit.SECONDS);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
            }
            TestSupport.fixed(200, "ok").handle(exchange);
        };
    }

    @AfterEach
    void tearDown() {
        gate.countDown();
        clients.forEach(HttpClient::close);
        proxies.close();
        origin.stop(0);
        other.stop(0);
    }

    private HttpProxyServer start(HttpProxyServerBootstrap bootstrap) {
        return proxies.start(bootstrap.withStats(stats).withConnectTimeout(CONNECT_TIMEOUT_MILLIS)
                .plusActivityTracker(flows));
    }

    /** A request on a client connection of its own. */
    private CompletableFuture<HttpResponse<String>> sendAsync(HttpProxyServer proxy, String url) {
        HttpClient client = TestSupport.client(proxy);
        clients.add(client);
        return client.sendAsync(HttpRequest.newBuilder(URI.create(url)).timeout(Duration.ofSeconds(30)).build(),
                HttpResponse.BodyHandlers.ofString());
    }

    private HttpResponse<String> send(HttpProxyServer proxy, String url) throws Exception {
        return sendAsync(proxy, url).get(30, TimeUnit.SECONDS);
    }

    /** Sends a request that the breakers must refuse: 503 with {@code UO}, well before the connect timeout. */
    private void assertRefusedAtOnce(HttpProxyServer proxy, String url) throws Exception {
        int before = flows.records.size();
        long start = System.nanoTime();
        HttpResponse<String> refused = send(proxy, url);
        long took = System.nanoTime() - start;
        assertEquals(503, refused.statusCode(), refused.body());
        assertTrue(took < PROMPT_NANOS, "refused after " + TimeUnit.NANOSECONDS.toMillis(took) + " ms");
        FlowRecord record = flows.await("the refused request's record",
                r -> flows.records.indexOf(r) >= before && r.responseCode() == 503);
        assertTrue(record.responseFlags().contains(ResponseFlag.UPSTREAM_OVERFLOW), record.toString());
    }

    @Test
    void maxRequestsAdmitsTheLimitAndRefusesTheNextAtOnce() throws Exception {
        HttpProxyServer proxy = start(TestBootstrap.bootstrap()
                .withCircuitBreakers(CircuitBreakers.of(new Thresholds(1024, 1024, 2, 3))));
        String gauge = "cluster.direct.circuit_breakers.default.rq_open";
        assertEquals(0, value(stats, gauge));
        // At the edge: two at once pass.
        CompletableFuture<HttpResponse<String>> first = sendAsync(proxy, url(origin, "/slow/1"));
        CompletableFuture<HttpResponse<String>> second = sendAsync(proxy, url(origin, "/slow/2"));
        eventually("both requests at the origin", () -> arrived.get() == 2);
        awaitValue(stats, gauge, 1);

        assertRefusedAtOnce(proxy, url(origin, "/slow/3"));
        assertEquals(2, arrived.get(), "the refused request never reached the origin");
        assertEquals(1, value(stats, "cluster.direct.upstream_rq_pending_overflow"));
        assertEquals(0, value(stats, "cluster.direct.upstream_cx_overflow"));
        // Another host:port is another upstream, with breakers of its own.
        assertEquals(200, send(proxy, url(other, "/")).statusCode());

        gate.countDown();
        assertEquals(200, first.get(30, TimeUnit.SECONDS).statusCode());
        assertEquals(200, second.get(30, TimeUnit.SECONDS).statusCode());
        awaitValue(stats, gauge, 0);
        assertEquals(200, send(proxy, url(origin, "/after")).statusCode());
    }

    @Test
    void maxPendingRequestsRefusesAtOnceWhereThePoolWouldMakeItWait() throws Exception {
        // One pooled connection per host: the second request waits for it (up to the connect
        // timeout), and with max_pending_requests=1 the third is refused instead of waiting too.
        HttpProxyServer proxy = start(TestBootstrap.bootstrap().withSharedServerConnectionPool(true)
                .withMaxConnectionsPerHost(1)
                .withCircuitBreakers(CircuitBreakers.of(new Thresholds(1024, 1, 1024, 3))));
        String gauge = "cluster.direct.circuit_breakers.default.rq_pending_open";
        CompletableFuture<HttpResponse<String>> first = sendAsync(proxy, url(origin, "/slow/1"));
        eventually("the first request at the origin", () -> arrived.get() == 1);
        CompletableFuture<HttpResponse<String>> waiting = sendAsync(proxy, url(origin, "/slow/2"));
        // At the edge: one waits.
        awaitValue(stats, gauge, 1);

        assertRefusedAtOnce(proxy, url(origin, "/slow/3"));
        assertEquals(1, value(stats, "cluster.direct.upstream_rq_pending_overflow"));

        gate.countDown();
        assertEquals(200, first.get(30, TimeUnit.SECONDS).statusCode());
        assertEquals(200, waiting.get(30, TimeUnit.SECONDS).statusCode(), "the waiting request got the connection");
        awaitValue(stats, gauge, 0);
        assertEquals(2, arrived.get());
    }

    @Test
    void connectTunnelsCountAgainstMaxConnections() throws Exception {
        HttpProxyServer proxy = start(TestBootstrap.bootstrap()
                .withCircuitBreakers(CircuitBreakers.of(new Thresholds(1, 1024, 1024, 3))));
        String target = "127.0.0.1:" + origin.getAddress().getPort();
        String gauge = "cluster.direct.circuit_breakers.default.cx_open";
        try (Socket tunnel = connect(proxy, target)) {
            // At the edge: one tunnel is open.
            assertTrue(readHead(tunnel.getInputStream()).startsWith("HTTP/1.1 200"));
            awaitValue(stats, gauge, 1);

            try (Socket refused = connect(proxy, target)) {
                long start = System.nanoTime();
                String head = readHead(refused.getInputStream());
                assertTrue(head.startsWith("HTTP/1.1 503"), head);
                assertTrue(System.nanoTime() - start < PROMPT_NANOS, "refused late");
            }
            FlowRecord record = flows.await("the refused CONNECT", r -> r.responseCode() == 503);
            assertTrue(record.responseFlags().contains(ResponseFlag.UPSTREAM_OVERFLOW), record.toString());
            assertEquals(1, value(stats, "cluster.direct.upstream_cx_overflow"));
            // The tunnel still works.
            TestSupport.write(tunnel.getOutputStream(), "GET /through HTTP/1.1\r\nHost: " + target + "\r\n\r\n");
            assertTrue(readHead(tunnel.getInputStream()).startsWith("HTTP/1.1 200"));
        }
        // Closing the tunnel gives its connection back.
        awaitValue(stats, gauge, 0);
        eventually("the tunnel's connection released", () -> CircuitBreakerProbe.connections(proxy, target) == 0);
        try (Socket again = connect(proxy, target)) {
            assertTrue(readHead(again.getInputStream()).startsWith("HTTP/1.1 200"));
        }
    }

    @Test
    void maxConnectionsRefusesANewConnectionButNotAKeptOne() throws Exception {
        HttpProxyServer proxy = start(TestBootstrap.bootstrap()
                .withCircuitBreakers(CircuitBreakers.of(new Thresholds(1, 1024, 1024, 3))));
        String target = "127.0.0.1:" + origin.getAddress().getPort();
        try (Socket keeping = open(proxy)) {
            // The client keeps its connection, and with it the proxy's connection to the origin.
            assertTrue(get(keeping, target, "/one").startsWith("HTTP/1.1 200"));
            assertEquals(1, CircuitBreakerProbe.connections(proxy, target));

            // Another client connection needs a connection of its own: refused.
            assertRefusedAtOnce(proxy, url(origin, "/two"));
            assertEquals(1, value(stats, "cluster.direct.upstream_cx_overflow"));
            assertEquals(0, value(stats, "cluster.direct.upstream_rq_pending_overflow"));

            // The kept connection carries more requests.
            assertTrue(get(keeping, target, "/three").startsWith("HTTP/1.1 200"));
        }
        eventually("the kept connection released", () -> CircuitBreakerProbe.connections(proxy, target) == 0);
        assertEquals(200, send(proxy, url(origin, "/four")).statusCode());
    }

    /**
     * A kept-alive connection that the server's breaker refuses after the hook (another request
     * took the server's one place meanwhile) leaves the request to the next candidate of its route,
     * as a request with no connection at hand goes: the chained proxy, which has room. The refusal
     * is counted once.
     */
    @Test
    void aKeptConnectionTheServersBreakerRefusesLeavesTheRequestToTheNextCandidate() throws Exception {
        HttpProxyServer chained = proxies.start(TestBootstrap.bootstrap());
        ChainedProxy next = ChainTestSupport.http(new InetSocketAddress("127.0.0.1", chained.getListenAddress().getPort()));
        int port = origin.getAddress().getPort();
        HttpProxyServer proxy = start(TestBootstrap.bootstrap()
                .withChainProxyManager((request, queue, details) -> {
                    queue.add(ChainedProxyAdapter.FALLBACK_TO_DIRECT_CONNECTION);
                    queue.add(next);
                })
                .withCircuitBreakers(CircuitBreakers.unlimited()
                        .forHost("127.0.0.1:" + port, new Thresholds(1024, 1024, 1, 3))));
        try (java.net.Socket client = new java.net.Socket(TestSupport.LOOPBACK, proxy.getListenAddress().getPort())) {
            client.setSoTimeout(20_000);
            java.io.OutputStream out = client.getOutputStream();
            java.io.InputStream in = client.getInputStream();
            String target = "http://127.0.0.1:" + port;
            out.write(("GET " + target + "/first HTTP/1.1\r\nHost: 127.0.0.1:" + port + "\r\n\r\n")
                    .getBytes(java.nio.charset.StandardCharsets.ISO_8859_1));
            out.flush();
            String first = response(in);
            assertTrue(first.startsWith("HTTP/1.1 200"), first);
            // The server's one request, on another client connection.
            CompletableFuture<HttpResponse<String>> held = sendAsync(proxy, url(origin, "/slow/1"));
            eventually("the held request at the origin", () -> arrived.get() == 1);
            out.write(("GET " + target + "/second HTTP/1.1\r\nHost: 127.0.0.1:" + port + "\r\n\r\n")
                    .getBytes(java.nio.charset.StandardCharsets.ISO_8859_1));
            out.flush();
            String second = response(in);
            assertTrue(second.startsWith("HTTP/1.1 200"), second);
            gate.countDown();
            assertEquals(200, held.get(30, TimeUnit.SECONDS).statusCode());
        }
        assertEquals(1, value(stats, "cluster.direct.upstream_rq_pending_overflow"));
    }

    /** Sends a GET for {@code path} on a kept-alive connection to the proxy. */
    private static void request(java.io.OutputStream out, int port, String path) throws IOException {
        out.write(("GET http://127.0.0.1:" + port + path + " HTTP/1.1\r\nHost: 127.0.0.1:" + port + "\r\n\r\n")
                .getBytes(StandardCharsets.ISO_8859_1));
        out.flush();
    }

    /**
     * A kept-alive connection to a candidate after the route's first, which the server's breaker
     * refuses: the refusal is counted, and the request goes to the route's other candidates, the
     * refused one left out.
     */
    @Test
    void aKeptConnectionRefusedAsALaterCandidateIsCountedAndLeftOut() throws Exception {
        HttpProxyServer chained = proxies.start(TestBootstrap.bootstrap());
        ChainedProxy next = ChainTestSupport.http(new InetSocketAddress("127.0.0.1", chained.getListenAddress().getPort()));
        int port = origin.getAddress().getPort();
        HttpProxyServer proxy = start(TestBootstrap.bootstrap()
                .withChainProxyManager((request, queue, details) -> {
                    boolean second = request.uri().endsWith("/second");
                    if (second) queue.add(next);
                    queue.add(ChainedProxyAdapter.FALLBACK_TO_DIRECT_CONNECTION);
                    if (!second) queue.add(next);
                })
                .withCircuitBreakers(CircuitBreakers.unlimited()
                        .forHost("127.0.0.1:" + port, new Thresholds(1024, 1024, 1, 3))));
        try (Socket client = new Socket(TestSupport.LOOPBACK, proxy.getListenAddress().getPort())) {
            client.setSoTimeout(20_000);
            request(client.getOutputStream(), port, "/first");
            String first = response(client.getInputStream());
            assertTrue(first.startsWith("HTTP/1.1 200"), first);
            // The server's one request, on another client connection.
            CompletableFuture<HttpResponse<String>> held = sendAsync(proxy, url(origin, "/slow/1"));
            eventually("the held request at the origin", () -> arrived.get() == 1);
            request(client.getOutputStream(), port, "/second");
            String second = response(client.getInputStream());
            assertTrue(second.startsWith("HTTP/1.1 200"), second);
            gate.countDown();
            assertEquals(200, held.get(30, TimeUnit.SECONDS).statusCode());
        }
        assertEquals(1, value(stats, "cluster.direct.upstream_rq_pending_overflow"));
    }

    /**
     * An intercepted session's pooled connection that the server's breaker refuses goes back to
     * the shared pool for the route's next candidate: at the per-host limit, that candidate's lease
     * takes its place rather than waiting for one and failing.
     */
    @Test
    void aSessionsPooledConnectionTheBreakerRefusesGoesBackToThePoolForTheNextCandidate() throws Exception {
        org.microproxy.tls.CertificateAuthority originCa =
                org.microproxy.tls.CertificateAuthority.generate("Breaker Origin CA");
        org.microproxy.tls.CertificateAuthority proxyCa =
                org.microproxy.tls.CertificateAuthority.generate("Breaker Proxy CA");
        com.sun.net.httpserver.HttpsServer secure =
                TestSupport.httpsOrigin(originCa.serverContext("127.0.0.1"), slowOrHandled());
        try {
            HttpProxyServer chained = proxies.start(TestBootstrap.bootstrap());
            ChainedProxy next = ChainTestSupport.http(
                    new InetSocketAddress("127.0.0.1", chained.getListenAddress().getPort()));
            int port = secure.getAddress().getPort();
            HttpProxyServer proxy = start(TestBootstrap.bootstrap().withSharedServerConnectionPool(true)
                    .withPoolSharedMitmConnections(true).withMaxConnectionsPerHost(2)
                    .withManInTheMiddle(
                            new org.microproxy.tls.CertificateAuthorityMitmManager(proxyCa, originCa.clientContext()))
                    .withChainProxyManager((request, queue, details) -> {
                        queue.add(ChainedProxyAdapter.FALLBACK_TO_DIRECT_CONNECTION);
                        queue.add(next);
                    })
                    .withCircuitBreakers(CircuitBreakers.unlimited()
                            .forHost("127.0.0.1:" + port, new Thresholds(1024, 1024, 1, 3))));
            String base = "https://127.0.0.1:" + port;
            try (HttpClient session = TestSupport.client(proxy, proxyCa.clientContext());
                    HttpClient other = TestSupport.client(proxy, proxyCa.clientContext())) {
                assertEquals(200, session.send(HttpRequest.newBuilder(URI.create(base + "/first")).build(),
                        HttpResponse.BodyHandlers.ofString()).statusCode());
                // The server's one request, in another session: the per-host limit's second connection.
                CompletableFuture<HttpResponse<String>> held = other.sendAsync(
                        HttpRequest.newBuilder(URI.create(base + "/slow/1")).build(), HttpResponse.BodyHandlers.ofString());
                eventually("the held request at the origin", () -> arrived.get() == 1);
                HttpResponse<String> second = session.send(HttpRequest.newBuilder(URI.create(base + "/second")).build(),
                        HttpResponse.BodyHandlers.ofString());
                assertEquals(200, second.statusCode(), second.body());
                gate.countDown();
                assertEquals(200, held.get(30, TimeUnit.SECONDS).statusCode());
            }
        } finally {
            secure.stop(0);
        }
    }

    /**
     * A kept-alive connection the server's breaker refuses, and a route whose other candidate is a
     * chained HTTP/2 proxy that leaves every stream unprocessed: that proxy gets as many streams as
     * a route without the connection at hand gives it, no more.
     */
    @Test
    void aRefusedKeptConnectionGivesAnHttp2ProxyNoExtraUnprocessedStream() throws Exception {
        try (Http2ChainedProxyTest.GoingAwayProxy goingAway = new Http2ChainedProxyTest.GoingAwayProxy()) {
            ChainedProxy p = new ChainedProxyAdapter() {
                @Override
                public InetSocketAddress getChainedProxyAddress() {
                    return goingAway.address();
                }

                @Override
                public boolean http2() {
                    return true;
                }
            };
            int port = origin.getAddress().getPort();
            HttpProxyServer proxy = start(TestBootstrap.bootstrap()
                    .withChainProxyManager((request, queue, details) -> {
                        queue.add(ChainedProxyAdapter.FALLBACK_TO_DIRECT_CONNECTION);
                        queue.add(p);
                    })
                    .withCircuitBreakers(CircuitBreakers.unlimited()
                            .forHost("127.0.0.1:" + port, new Thresholds(1024, 1024, 1, 3))));
            try (Socket client = new Socket(TestSupport.LOOPBACK, proxy.getListenAddress().getPort())) {
                client.setSoTimeout(20_000);
                request(client.getOutputStream(), port, "/first");
                String first = response(client.getInputStream());
                assertTrue(first.startsWith("HTTP/1.1 200"), first);
                CompletableFuture<HttpResponse<String>> held = sendAsync(proxy, url(origin, "/slow/1"));
                eventually("the held request at the origin", () -> arrived.get() == 1);
                request(client.getOutputStream(), port, "/second");
                String second = TestSupport.readUntil(client.getInputStream(), "\r\n\r\n");
                assertTrue(second.startsWith("HTTP/1.1 503"), second);
                gate.countDown();
                assertEquals(200, held.get(30, TimeUnit.SECONDS).statusCode());
            }
            assertEquals(2, goingAway.streams.get());
        }
    }

    /**
     * A kept-alive connection through an HTTP chained proxy that the proxy's breaker refuses, and a
     * route of [that proxy, DIRECT]: the request goes to the server, in origin-form.
     */
    @Test
    void aRefusedKeptConnectionThroughAProxyLeavesTheServerAnOriginFormRequest() throws Exception {
        HttpProxyServer chained = proxies.start(TestBootstrap.bootstrap());
        int chainedPort = chained.getListenAddress().getPort();
        ChainedProxy a = ChainTestSupport.http(new InetSocketAddress("127.0.0.1", chainedPort));
        int port = origin.getAddress().getPort();
        HttpProxyServer proxy = start(TestBootstrap.bootstrap()
                .withChainProxyManager((request, queue, details) -> {
                    queue.add(a);
                    queue.add(ChainedProxyAdapter.FALLBACK_TO_DIRECT_CONNECTION);
                })
                .withCircuitBreakers(CircuitBreakers.unlimited()
                        .forChainedProxy("127.0.0.1:" + chainedPort, new Thresholds(1024, 1024, 1, 3))));
        secondAfterTheProxysOneRequest(proxy, port);
        assertEquals("/second", targets.get(targets.size() - 1), targets.toString());
        assertEquals(1, value(stats, "cluster.127_0_0_1_" + chainedPort + ".upstream_rq_pending_overflow"));
    }

    /**
     * As {@link #aRefusedKeptConnectionThroughAProxyLeavesTheServerAnOriginFormRequest}, the route
     * giving that proxy twice, as two objects: it is one upstream, left out once refused, and its
     * refusal is counted once.
     */
    @Test
    void aRefusedKeptConnectionsProxyGivenTwiceIsLeftOutAsOne() throws Exception {
        HttpProxyServer chained = proxies.start(TestBootstrap.bootstrap());
        int chainedPort = chained.getListenAddress().getPort();
        ChainedProxy a = ChainTestSupport.http(new InetSocketAddress("127.0.0.1", chainedPort));
        ChainedProxy alsoA = ChainTestSupport.http(new InetSocketAddress("127.0.0.1", chainedPort));
        int port = origin.getAddress().getPort();
        HttpProxyServer proxy = start(TestBootstrap.bootstrap()
                .withChainProxyManager((request, queue, details) -> {
                    queue.add(a);
                    queue.add(alsoA);
                    queue.add(ChainedProxyAdapter.FALLBACK_TO_DIRECT_CONNECTION);
                })
                .withCircuitBreakers(CircuitBreakers.unlimited()
                        .forChainedProxy("127.0.0.1:" + chainedPort, new Thresholds(1024, 1024, 1, 3))));
        secondAfterTheProxysOneRequest(proxy, port);
        assertEquals("/second", targets.get(targets.size() - 1), targets.toString());
        assertEquals(1, value(stats, "cluster.127_0_0_1_" + chainedPort + ".upstream_rq_pending_overflow"));
    }

    /**
     * As {@link #aRefusedKeptConnectionsProxyGivenTwiceIsLeftOutAsOne}, the second object giving
     * other credentials: another route to the proxy, but the same breaker, so it is left out too and
     * the refusal counted once.
     */
    @Test
    void aRefusedKeptConnectionsProxyUnderOtherCredentialsIsLeftOutAsOne() throws Exception {
        HttpProxyServer chained = proxies.start(TestBootstrap.bootstrap());
        int chainedPort = chained.getListenAddress().getPort();
        InetSocketAddress at = new InetSocketAddress("127.0.0.1", chainedPort);
        ChainedProxy a = ChainTestSupport.http(at);
        ChainedProxy asAnother = new ChainedProxyAdapter() {
            @Override
            public InetSocketAddress getChainedProxyAddress() {
                return at;
            }

            @Override
            public String getUsername() {
                return "another";
            }

            @Override
            public String getPassword() {
                return "secret";
            }
        };
        int port = origin.getAddress().getPort();
        HttpProxyServer proxy = start(TestBootstrap.bootstrap()
                .withChainProxyManager((request, queue, details) -> {
                    queue.add(a);
                    queue.add(asAnother);
                    queue.add(ChainedProxyAdapter.FALLBACK_TO_DIRECT_CONNECTION);
                })
                .withCircuitBreakers(CircuitBreakers.unlimited()
                        .forChainedProxy("127.0.0.1:" + chainedPort, new Thresholds(1024, 1024, 1, 3))));
        secondAfterTheProxysOneRequest(proxy, port);
        assertEquals("/second", targets.get(targets.size() - 1), targets.toString());
        assertEquals(1, value(stats, "cluster.127_0_0_1_" + chainedPort + ".upstream_rq_pending_overflow"));
    }

    /**
     * A kept-alive connection through a chained proxy spelled one way, refused by that spelling's
     * breaker, and a route that gives the proxy spelled another way, whose breaker has room: the
     * other spelling is another upstream to the breakers, kept, and takes the request.
     */
    @Test
    void aRefusedKeptConnectionsProxySpelledAnotherWayWithRoomTakesTheRequest() throws Exception {
        HttpProxyServer chained = proxies.start(TestBootstrap.bootstrap());
        int chainedPort = chained.getListenAddress().getPort();
        ChainedProxy a = ChainTestSupport.http(new InetSocketAddress("127.0.0.1", chainedPort));
        ChainedProxy spelledOtherwise = ChainTestSupport.http(new InetSocketAddress(
                java.net.InetAddress.getByAddress("localhost", new byte[] {127, 0, 0, 1}), chainedPort));
        int port = origin.getAddress().getPort();
        HttpProxyServer proxy = start(TestBootstrap.bootstrap()
                .withChainProxyManager((request, queue, details) -> {
                    queue.add(a);
                    queue.add(spelledOtherwise);
                })
                .withCircuitBreakers(CircuitBreakers.unlimited()
                        .forChainedProxy("127.0.0.1:" + chainedPort, new Thresholds(1024, 1024, 1, 3))));
        secondAfterTheProxysOneRequest(proxy, port);
        assertEquals(1, value(stats, "cluster.127_0_0_1_" + chainedPort + ".upstream_rq_pending_overflow"));
    }

    /**
     * A kept-alive connection to the server that the server's breaker refuses, and a route of
     * [DIRECT, HTTP chained proxy]: the request goes to the proxy in absolute-form.
     */
    @Test
    void aRefusedKeptConnectionToTheServerLeavesTheProxyAnAbsoluteFormRequest() throws Exception {
        List<String> atProxy = new java.util.concurrent.CopyOnWriteArrayList<>();
        HttpProxyServer chained = proxies.start(TestBootstrap.bootstrap()
                .plusActivityTracker(new ActivityTrackerAdapter() {
                    @Override
                    public void requestReceivedFromClient(FlowContext context, org.microproxy.http.HttpRequest request) {
                        atProxy.add(request.uri());
                    }
                }));
        ChainedProxy next = ChainTestSupport.http(new InetSocketAddress("127.0.0.1", chained.getListenAddress().getPort()));
        int port = origin.getAddress().getPort();
        HttpProxyServer proxy = start(TestBootstrap.bootstrap()
                .withChainProxyManager((request, queue, details) -> {
                    queue.add(ChainedProxyAdapter.FALLBACK_TO_DIRECT_CONNECTION);
                    queue.add(next);
                })
                .withCircuitBreakers(CircuitBreakers.unlimited()
                        .forHost("127.0.0.1:" + port, new Thresholds(1024, 1024, 1, 3))));
        secondAfterTheProxysOneRequest(proxy, port);
        assertEquals(List.of("http://127.0.0.1:" + port + "/second"), atProxy);
    }

    /**
     * Sends /first on a kept-alive connection, then, while a request on another connection holds
     * the first candidate's one place (/slow/1), /second on the same connection: both get 200.
     */
    private void secondAfterTheProxysOneRequest(HttpProxyServer proxy, int port) throws Exception {
        try (Socket client = new Socket(TestSupport.LOOPBACK, proxy.getListenAddress().getPort())) {
            client.setSoTimeout(20_000);
            request(client.getOutputStream(), port, "/first");
            String first = response(client.getInputStream());
            assertTrue(first.startsWith("HTTP/1.1 200"), first);
            CompletableFuture<HttpResponse<String>> held = sendAsync(proxy, url(origin, "/slow/1"));
            eventually("the held request at the origin", () -> arrived.get() == 1);
            request(client.getOutputStream(), port, "/second");
            String second = response(client.getInputStream());
            assertTrue(second.startsWith("HTTP/1.1 200"), second);
            gate.countDown();
            assertEquals(200, held.get(30, TimeUnit.SECONDS).statusCode());
        }
    }

    /** One response read off a kept-alive connection: its head, then the body its Content-Length gives. */
    private static String response(java.io.InputStream in) throws java.io.IOException {
        String head = TestSupport.readUntil(in, "\r\n\r\n");
        java.util.regex.Matcher m = java.util.regex.Pattern.compile("(?i)\r\ncontent-length: *(\\d+)").matcher(head);
        assertTrue(m.find(), head);
        return head + new String(in.readNBytes(Integer.parseInt(m.group(1))), java.nio.charset.StandardCharsets.ISO_8859_1);
    }

    @Test
    void chainedProxiesHaveThresholdsOfTheirOwnForEveryDestination() throws Exception {
        HttpProxyServer chained = proxies.start(TestBootstrap.bootstrap());
        int port = chained.getListenAddress().getPort();
        InetSocketAddress address = new InetSocketAddress("127.0.0.1", port);
        HttpProxyServer proxy = start(TestBootstrap.bootstrap()
                .withChainProxyManager(ChainTestSupport.always(ChainTestSupport.http(address)))
                .withCircuitBreakers(CircuitBreakers.unlimited()
                        .forChainedProxy("127.0.0.1:" + port, new Thresholds(1024, 1024, 1, 3))));
        String cluster = "cluster.127_0_0_1_" + port + ".";
        CompletableFuture<HttpResponse<String>> first = sendAsync(proxy, url(origin, "/slow/1"));
        eventually("the first request at the origin", () -> arrived.get() == 1);
        awaitValue(stats, cluster + "circuit_breakers.default.rq_open", 1);

        // Another destination, through the same chained proxy: its threshold, not the destination's.
        assertRefusedAtOnce(proxy, url(other, "/"));
        assertEquals(1, value(stats, cluster + "upstream_rq_pending_overflow"));

        gate.countDown();
        assertEquals(200, first.get(30, TimeUnit.SECONDS).statusCode());
        awaitValue(stats, cluster + "circuit_breakers.default.rq_open", 0);
        assertEquals(200, send(proxy, url(other, "/")).statusCode());
    }

    @Test
    void requestsThroughAnHttp2ChainedProxyGiveTheirConnectionSlotsBack() throws Exception {
        // A plain-HTTP request through an HTTP/2 chained proxy is a stream of the connection to it,
        // which holds a max_connections slot while the request is in progress, and no longer.
        AtomicInteger http2Requests = new AtomicInteger();
        HttpProxyServer chained = proxies.start(TestBootstrap.bootstrap().withHttp2Cleartext(true)
                .plusActivityTracker(new ActivityTrackerAdapter() {
                    @Override
                    public void requestReceivedFromClient(FlowContext context, org.microproxy.http.HttpRequest request) {
                        if (request.protocolVersion().majorVersion() == 2) http2Requests.incrementAndGet();
                    }
                }));
        int port = chained.getListenAddress().getPort();
        ChainedProxy h2c = Http2ChainedProxyTest.chained(new InetSocketAddress("127.0.0.1", port), true, false, null, null);
        HttpProxyServer proxy = start(TestBootstrap.bootstrap().withChainProxyManager(ChainTestSupport.always(h2c))
                .withCircuitBreakers(CircuitBreakers.unlimited()
                        .forChainedProxy("127.0.0.1:" + port, new Thresholds(2, 1024, 1024, 3))));
        for (int i = 0; i < 6; i++) {
            assertEquals(200, send(proxy, url(origin, "/" + i)).statusCode(), "request " + i);
            int request = i;
            eventually("request " + request + "'s stream released", () -> CircuitBreakerProbe.connections(proxy, h2c) == 0);
        }
        assertEquals(6, http2Requests.get(), "every request went as an HTTP/2 stream to the chained proxy");
        assertEquals(0, value(stats, "cluster.127_0_0_1_" + port + ".upstream_cx_overflow"));
    }

    @Test
    void aRequestCountsAgainstTheChainedProxyItFailsOverTo() throws Exception {
        try (Socket refusing = TestSupport.refusingPort()) {
            HttpProxyServer live = proxies.start(TestBootstrap.bootstrap());
            int livePort = live.getListenAddress().getPort();
            HttpProxyServer proxy = start(TestBootstrap.bootstrap()
                    .withChainProxyManager(ChainTestSupport.always(
                            ChainTestSupport.http(new InetSocketAddress("127.0.0.1", refusing.getLocalPort())),
                            ChainTestSupport.http(new InetSocketAddress("127.0.0.1", livePort))))
                    .withCircuitBreakers(CircuitBreakers.unlimited()
                            .forChainedProxy("127.0.0.1:" + livePort, new Thresholds(1024, 1024, 1, 3))));
            String liveCluster = "cluster.127_0_0_1_" + livePort + ".";
            // The first proxy refuses connections: the request goes through the live one, and holds its only request.
            CompletableFuture<HttpResponse<String>> first = sendAsync(proxy, url(origin, "/slow/1"));
            eventually("the first request at the origin", () -> arrived.get() == 1);
            awaitValue(stats, liveCluster + "circuit_breakers.default.rq_open", 1);

            assertRefusedAtOnce(proxy, url(origin, "/slow/2"));
            assertEquals(1, arrived.get(), "the refused request never reached the origin");
            assertEquals(1, value(stats, liveCluster + "upstream_rq_pending_overflow"));

            gate.countDown();
            assertEquals(200, first.get(30, TimeUnit.SECONDS).statusCode());
            awaitValue(stats, liveCluster + "circuit_breakers.default.rq_open", 0);
            // Its request given back, the live proxy admits the next.
            assertEquals(200, send(proxy, url(origin, "/after")).statusCode());
        }
    }

    @Test
    void aChainedProxyWhoseBreakerIsOpenIsPassedOverForTheNext() throws Exception {
        // Both proxies work; the first admits no request and no pending CONNECT.
        AtomicInteger throughFirst = new AtomicInteger();
        HttpProxyServer firstProxy = proxies.start(TestBootstrap.bootstrap().plusActivityTracker(new ActivityTrackerAdapter() {
            @Override
            public void requestReceivedFromClient(FlowContext context, org.microproxy.http.HttpRequest request) {
                throughFirst.incrementAndGet();
            }
        }));
        HttpProxyServer secondProxy = proxies.start(TestBootstrap.bootstrap());
        int firstPort = firstProxy.getListenAddress().getPort();
        HttpProxyServer proxy = start(TestBootstrap.bootstrap()
                .withChainProxyManager(ChainTestSupport.always(
                        ChainTestSupport.http(new InetSocketAddress("127.0.0.1", firstPort)),
                        ChainTestSupport.http(new InetSocketAddress("127.0.0.1", secondProxy.getListenAddress().getPort()))))
                .withCircuitBreakers(CircuitBreakers.unlimited()
                        .forChainedProxy("127.0.0.1:" + firstPort, new Thresholds(1024, 0, 0, 3))));
        String firstCluster = "cluster.127_0_0_1_" + firstPort + ".";

        assertEquals(200, send(proxy, url(origin, "/request")).statusCode());
        assertEquals(1, value(stats, firstCluster + "upstream_rq_pending_overflow"));
        String target = "127.0.0.1:" + origin.getAddress().getPort();
        try (Socket tunnel = connect(proxy, target)) {
            assertTrue(readHead(tunnel.getInputStream()).startsWith("HTTP/1.1 200"));
            TestSupport.write(tunnel.getOutputStream(), "GET /tunnel HTTP/1.1\r\nHost: " + target + "\r\n\r\n");
            assertTrue(readHead(tunnel.getInputStream()).startsWith("HTTP/1.1 200"));
        }
        assertEquals(2, value(stats, firstCluster + "upstream_rq_pending_overflow"));
        assertEquals(0, throughFirst.get(), "nothing went through the first proxy");
    }

    @Test
    void offByDefault() throws Exception {
        assertTrue(TestBootstrap.bootstrap().getCircuitBreakers().isUnlimited());
        HttpProxyServer proxy = start(TestBootstrap.bootstrap());
        CompletableFuture<HttpResponse<String>> first = sendAsync(proxy, url(origin, "/slow/1"));
        eventually("the request at the origin", () -> arrived.get() == 1);
        // Nothing is counted against any upstream, so nothing can be refused.
        assertEquals(0, CircuitBreakerProbe.upstreamsInUse(proxy));
        gate.countDown();
        assertEquals(200, first.get(30, TimeUnit.SECONDS).statusCode());
        assertEquals(0, value(stats, "cluster.direct.upstream_rq_pending_overflow"));
    }

    @Test
    void failedAndTimedOutExchangesLeaveNoSlotBehind() throws Exception {
        AtomicInteger silentArrivals = new AtomicInteger();
        // A server that reads the request and never answers: the proxy's read times out.
        try (Socket refusing = TestSupport.refusingPort();
                TestSupport.RawServer silent = TestSupport.rawServer(socket -> {
                    TestSupport.readUntil(socket.getInputStream(), "\r\n\r\n");
                    silentArrivals.incrementAndGet();
                    socket.getInputStream().read();
                })) {
            HttpProxyServer proxy = start(TestBootstrap.bootstrap().withIdleConnectionTimeout(Duration.ofMillis(300))
                    .withCircuitBreakers(CircuitBreakers.of(new Thresholds(2, 2, 2, 3))));
            String refusedUrl = "http://127.0.0.1:" + refusing.getLocalPort() + "/";
            for (int i = 0; i < 20; i++) {
                assertEquals(502, send(proxy, refusedUrl).statusCode(), "attempt " + i);
            }
            // (The client may have its answer just before the exchange lets go of its slots.)
            eventually("the refused attempts' slots released", () -> CircuitBreakerProbe.upstreamsInUse(proxy) == 0);
            String silentUrl = "http://127.0.0.1:" + silent.port() + "/";
            for (int i = 0; i < 10; i++) {
                // Two at a time: as many as max_requests admits.
                CompletableFuture<HttpResponse<String>> a = sendAsync(proxy, silentUrl);
                CompletableFuture<HttpResponse<String>> b = sendAsync(proxy, silentUrl);
                assertEquals(504, a.get(30, TimeUnit.SECONDS).statusCode(), "batch " + i);
                assertEquals(504, b.get(30, TimeUnit.SECONDS).statusCode(), "batch " + i);
                eventually("batch " + i + " released", () -> CircuitBreakerProbe.upstreamsInUse(proxy) == 0);
            }
            assertEquals(20, silentArrivals.get());
            assertEquals(0, value(stats, "cluster.direct.upstream_cx_overflow"));
            assertEquals(0, value(stats, "cluster.direct.upstream_rq_pending_overflow"));
            eventually("every slot released", () -> CircuitBreakerProbe.upstreamsInUse(proxy) == 0);
            for (String gauge : List.of("cx_open", "rq_pending_open", "rq_open", "rq_retry_open")) {
                assertEquals(0, value(stats, "cluster.direct.circuit_breakers.default." + gauge), gauge);
            }

            // max_requests=2 still admits two at once to the same upstream.
            CompletableFuture<HttpResponse<String>> a = sendAsync(proxy, silentUrl);
            CompletableFuture<HttpResponse<String>> b = sendAsync(proxy, silentUrl);
            eventually("two more at the silent server", () -> silentArrivals.get() == 22);
            assertEquals(504, a.get(30, TimeUnit.SECONDS).statusCode());
            assertEquals(504, b.get(30, TimeUnit.SECONDS).statusCode());
            assertEquals(502, send(proxy, refusedUrl).statusCode(), "the refused port's connection slots are free");
        }
    }

    @Test
    void theAdminListenerShowsThresholds() throws Exception {
        int port = other.getAddress().getPort();
        HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap()
                .withStats(StatsRegistry.builder().perHostClusters(true).build())
                .withAdmin(new InetSocketAddress(TestSupport.LOOPBACK, 0))
                .withCircuitBreakers(CircuitBreakers.defaults()
                        .forHost("127.0.0.1:" + port, new Thresholds(5, 6, 7, 8))));
        HttpClient client = TestSupport.client(proxy);
        clients.add(client);
        assertEquals(200, TestSupport.get(client, url(other, "/")).statusCode());
        assertEquals(200, TestSupport.get(client, url(origin, "/")).statusCode());
        String host = "127_0_0_1_" + port;
        String clustersText = admin(proxy, "/clusters");
        assertTrue(clustersText.contains(host + "::default_priority::max_connections::5\n"), clustersText);
        assertTrue(clustersText.contains(host + "::default_priority::max_retries::8\n"), clustersText);
        String otherHost = "127_0_0_1_" + origin.getAddress().getPort();
        assertTrue(clustersText.contains(otherHost + "::default_priority::max_requests::1024\n"), clustersText);
        assertTrue(clustersText.contains(host + "::circuit_breakers.default.cx_open::0\n"), clustersText);

        Map<?, ?> dump = (Map<?, ?>) AdminTest.Json.parse(admin(proxy, "/config_dump"));
        Map<?, ?> bootstrap = (Map<?, ?>) ((Map<?, ?>) ((List<?>) dump.get("configs")).get(0)).get("bootstrap");
        Map<?, ?> breakers = (Map<?, ?>) bootstrap.get("circuit_breakers");
        assertEquals(1024L, ((Number) ((Map<?, ?>) breakers.get("default")).get("max_connections")).longValue());
        Map<?, ?> own = (Map<?, ?>) ((Map<?, ?>) breakers.get("hosts")).get("127.0.0.1:" + port);
        assertEquals(6L, ((Number) own.get("max_pending_requests")).longValue());
    }

    @Test
    void theAdminListenerShowsARouteClustersThresholds() throws Exception {
        UpstreamCluster api = UpstreamCluster.builder("api", "http").endpoint("127.0.0.1", origin.getAddress().getPort())
                .build();
        HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap()
                .withStats(StatsRegistry.create())
                .withAdmin(new InetSocketAddress(TestSupport.LOOPBACK, 0))
                .withReverseRoutes(ReverseRoutes.of(ReverseRoutes.route().to(api)))
                .withCircuitBreakers(CircuitBreakers.defaults().forCluster("API", new Thresholds(9, 10, 11, 12))));
        String clustersText = admin(proxy, "/clusters");
        assertTrue(clustersText.contains("api::default_priority::max_connections::9\n"), clustersText);
        assertTrue(clustersText.contains("api::default_priority::max_retries::12\n"), clustersText);
        Map<?, ?> dump = (Map<?, ?>) AdminTest.Json.parse(admin(proxy, "/config_dump"));
        Map<?, ?> bootstrap = (Map<?, ?>) ((Map<?, ?>) ((List<?>) dump.get("configs")).get(0)).get("bootstrap");
        Map<?, ?> own = (Map<?, ?>) ((Map<?, ?>) ((Map<?, ?>) bootstrap.get("circuit_breakers")).get("clusters")).get("API");
        assertEquals(10L, ((Number) own.get("max_pending_requests")).longValue());
    }

    @Test
    void thresholdsParseAndValidate() {
        assertEquals(new Thresholds(1024, 1024, 1024, 3), Thresholds.parse(""));
        assertEquals(Thresholds.defaults(), Thresholds.parse("default"));
        assertEquals(Thresholds.unlimited(), Thresholds.parse(" unlimited "));
        assertEquals(new Thresholds(10, 1024, CircuitBreakers.UNLIMITED, 0),
                Thresholds.parse("max_connections=10, max_requests=unlimited,max_retries=0"));
        assertEquals("max_connections=10,max_pending_requests=1024,max_requests=unlimited,max_retries=0",
                Thresholds.parse("max_connections=10,max_requests=unlimited,max_retries=0").spec());
        assertThrows(IllegalArgumentException.class, () -> Thresholds.parse("max_conections=1"));
        assertThrows(IllegalArgumentException.class, () -> Thresholds.parse("max_connections=-1"));
        assertThrows(IllegalArgumentException.class, () -> Thresholds.parse("max_connections"));
        assertThrows(IllegalArgumentException.class, () -> Thresholds.parse("max_connections=many"));
        assertThrows(IllegalArgumentException.class, () -> new Thresholds(1, -1, 1, 1));

        CircuitBreakers b = CircuitBreakers.defaults().forHost("API.example:443", new Thresholds(1, 2, 3, 4))
                .forChainedProxy("[::1]:3128", Thresholds.unlimited());
        assertEquals(new Thresholds(1, 2, 3, 4), b.thresholdsForHost("api.example:443"));
        assertEquals(Thresholds.defaults(), b.thresholdsForHost("api.example:80"));
        assertEquals(Thresholds.unlimited(), b.thresholdsForChainedProxy("[::1]:3128"));
        assertTrue(CircuitBreakers.unlimited().isUnlimited());
        assertTrue(!b.isUnlimited());
        assertEquals(CircuitBreakers.defaults(), CircuitBreakers.of(Thresholds.defaults()));
        assertThrows(IllegalArgumentException.class, () -> b.forHost("api.example", Thresholds.defaults()));
        assertThrows(IllegalArgumentException.class, () -> b.forHost("::1:443", Thresholds.defaults()));
        assertThrows(IllegalArgumentException.class, () -> b.forHost("api.example:0", Thresholds.defaults()));
    }

    @Test
    void theLauncherAndPropertiesSetThem(@TempDir Path dir) throws Exception {
        Launcher.Parsed parsed = Launcher.parse(new String[] {"--circuit-breakers", "max_connections=7,max_retries=1",
                "--circuit-breakers-for", "api.example:443=max_requests=2",
                "--circuit-breakers-for-proxy", "proxy.example:3128=unlimited"}, quiet());
        CircuitBreakers b = parsed.bootstrap().getCircuitBreakers();
        assertEquals(new Thresholds(7, 1024, 1024, 1), b.thresholds());
        assertEquals(Thresholds.defaults(),
                Launcher.parse(new String[] {"--circuit-breakers", "default"}, quiet()).bootstrap().getCircuitBreakers()
                        .thresholds());
        assertEquals(new Thresholds(1024, 1024, 2, 3), b.thresholdsForHost("api.example:443"));
        assertEquals(Thresholds.unlimited(), b.thresholdsForChainedProxy("proxy.example:3128"));
        assertThrows(IllegalArgumentException.class,
                () -> Launcher.parse(new String[] {"--circuit-breakers-for", "api.example:443"}, quiet()));
        assertThrows(IllegalArgumentException.class,
                () -> Launcher.parse(new String[] {"--circuit-breakers", "max_connections=x"}, quiet()));

        Path config = dir.resolve("proxy.properties");
        Files.writeString(config, """
                circuit_breakers = unlimited
                circuit_breakers.api.example.com_443 = max_connections=3
                circuit_breakers.[::1]_8080 = max_requests=4
                circuit_breakers_proxy.proxy.example_3128 = max_pending_requests=5
                """.replace("[::1]", "[\\:\\:1]"));
        CircuitBreakers fromProperties = TestBootstrap.bootstrapFromFile(config).getCircuitBreakers();
        assertEquals(Thresholds.unlimited(), fromProperties.thresholds());
        assertEquals(3, fromProperties.thresholdsForHost("api.example.com:443").maxConnections());
        assertEquals(4, fromProperties.thresholdsForHost("[::1]:8080").maxRequests());
        assertEquals(5, fromProperties.thresholdsForChainedProxy("proxy.example:3128").maxPendingRequests());
        assertEquals(CircuitBreakers.unlimited(), TestBootstrap.bootstrap().getCircuitBreakers(), "off by default");
        // Naming one upstream limits that one only.
        CircuitBreakers one = Launcher.parse(new String[] {"--circuit-breakers-for", "api.example:443=max_requests=2"},
                quiet()).bootstrap().getCircuitBreakers();
        assertEquals(Thresholds.unlimited(), one.thresholds());
        assertEquals(Thresholds.unlimited(), one.thresholdsForHost("other.example:443"));
    }

    @Test
    void theLauncherAndPropertiesSetAClustersThresholds(@TempDir Path dir) throws Exception {
        CircuitBreakers b = Launcher.parse(new String[] {"--circuit-breakers-for-cluster", "api=max_requests=2",
                "--circuit-breakers-for-cluster", "api-canary = unlimited"}, quiet()).bootstrap().getCircuitBreakers();
        assertEquals(java.util.Map.of("api", new Thresholds(1024, 1024, 2, 3), "api-canary", Thresholds.unlimited()),
                b.clusters());
        assertEquals(Thresholds.unlimited(), b.thresholds(), "the defaults stay off");
        assertThrows(IllegalArgumentException.class,
                () -> Launcher.parse(new String[] {"--circuit-breakers-for-cluster", "api"}, quiet()));
        assertThrows(IllegalArgumentException.class,
                () -> Launcher.parse(new String[] {"--circuit-breakers-for-cluster", "a b=max_requests=2"}, quiet()));

        Path config = dir.resolve("proxy.properties");
        Files.writeString(config, """
                circuit_breakers_cluster.api = max_connections=3
                """);
        assertEquals(java.util.Map.of("api", new Thresholds(3, 1024, 1024, 3)),
                TestBootstrap.bootstrapFromFile(config).getCircuitBreakers().clusters());
        Files.writeString(config, """
                circuit_breakers_cluster.api = max_connections=3
                circuit_breakers_cluster.API = max_connections=4
                """);
        String twice = assertThrows(IllegalArgumentException.class, () -> TestBootstrap.bootstrapFromFile(config))
                .getMessage();
        assertTrue(twice.contains("given twice for the cluster api"), twice);
    }

    /** The file's thresholds for a cluster go with its routes, and a flag's replace them. */
    @Test
    void aFilesClusterThresholdsGoWithItsRoutes(@TempDir Path dir) throws Exception {
        Path config = dir.resolve("proxy.properties");
        Files.writeString(config, """
                reverse_cluster.api = http://127.0.0.1:9001
                reverse_cluster.web = http://127.0.0.1:9002
                reverse_route.1 = prefix:/api -> api
                reverse_route.2 = any -> web
                circuit_breakers_cluster.API = max_connections=3
                circuit_breakers_cluster.web = max_connections=4
                """);
        String file = config.toString();
        // The file's routes in force: its thresholds apply.
        assertEquals(java.util.Map.of("API", new Thresholds(3, 1024, 1024, 3), "web", new Thresholds(4, 1024, 1024, 3)),
                clusters(file));
        // A flag for the same cluster, in another case, replaces the file's.
        assertEquals(java.util.Map.of("api", new Thresholds(5, 1024, 1024, 3), "web", new Thresholds(4, 1024, 1024, 3)),
                clusters(file, "--circuit-breakers-for-cluster", "api=max_connections=5"));
        // A --reverse or --mode drops the file's routes and clusters, and their thresholds.
        assertEquals(java.util.Map.of(), clusters(file, "--reverse", "http://127.0.0.1:9003"));
        assertEquals(java.util.Map.of(), clusters(file, "--mode", "regular"));
        // Also for a cluster of the same name the command line gives, with its routes.
        assertEquals(java.util.Map.of(), clusters(file, "--mode", "regular", "--reverse-cluster", "web=http://127.0.0.1:9004",
                "--reverse-route", "any -> web"));
        // Routes of the command line keep those of the clusters they send to.
        assertEquals(java.util.Map.of("web", new Thresholds(4, 1024, 1024, 3)),
                clusters(file, "--reverse-route", "any -> web"));
        // A flag's for a cluster no route in force sends to is still refused, as the proxy starts.
        HttpProxyServerBootstrap b = Launcher.parse(new String[] {"--config", file, "--reverse-route", "any -> web",
                "--circuit-breakers-for-cluster", "api=max_connections=5", "--port", "0"}, quiet()).bootstrap();
        String unrouted = assertThrows(IllegalArgumentException.class, b::start).getMessage();
        assertTrue(unrouted.contains("circuit breakers for the cluster api") && unrouted.contains("(there are: web)"),
                unrouted);
        // A file's without routes is kept, to be refused as the proxy starts.
        Files.writeString(config, """
                circuit_breakers_cluster.api = max_connections=3
                """);
        assertEquals(java.util.Map.of("api", new Thresholds(3, 1024, 1024, 3)), clusters(file));
        // So is one of the file's, when its routes are in force.
        Files.writeString(config, """
                reverse_cluster.web = http://127.0.0.1:9002
                reverse_route.1 = any -> web
                circuit_breakers_cluster.apl = max_connections=3
                """);
        HttpProxyServerBootstrap typo = Launcher.parse(new String[] {"--config", file, "--port", "0"}, quiet()).bootstrap();
        String refused = assertThrows(IllegalArgumentException.class, typo::start).getMessage();
        assertTrue(refused.contains("circuit breakers for the cluster apl"), refused);
    }

    private static java.util.Map<String, Thresholds> clusters(String config, String... flags) throws Exception {
        String[] args = new String[flags.length + 2];
        args[0] = "--config";
        args[1] = config;
        System.arraycopy(flags, 0, args, 2, flags.length);
        return Launcher.parse(args, quiet()).bootstrap().getCircuitBreakers().clusters();
    }

    private static Socket open(HttpProxyServer proxy) throws IOException {
        Socket s = new Socket(TestSupport.LOOPBACK, proxy.getListenAddress().getPort());
        s.setSoTimeout(20_000);
        return s;
    }

    private static Socket connect(HttpProxyServer proxy, String target) throws IOException {
        Socket s = open(proxy);
        TestSupport.write(s.getOutputStream(), "CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\n\r\n");
        return s;
    }

    /** Sends a GET on {@code s} and reads its whole response, which keeps the connection open. */
    private static String get(Socket s, String target, String path) throws IOException {
        TestSupport.write(s.getOutputStream(), "GET http://" + target + path + " HTTP/1.1\r\nHost: " + target + "\r\n\r\n");
        InputStream in = s.getInputStream();
        String head = readHead(in);
        int length = 0;
        for (String line : head.split("\r\n")) {
            if (line.regionMatches(true, 0, "Content-Length:", 0, 15)) length = Integer.parseInt(line.substring(15).strip());
        }
        assertEquals(length, in.readNBytes(length).length);
        return head;
    }

    private static String readHead(InputStream in) throws IOException {
        return TestSupport.readUntil(in, "\r\n\r\n");
    }

    private static String admin(HttpProxyServer proxy, String path) throws Exception {
        try (HttpClient http = HttpClient.newHttpClient()) {
            return http.send(HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + proxy.getAdminAddress().getPort()
                    + path)).timeout(Duration.ofSeconds(15)).build(), HttpResponse.BodyHandlers.ofString()).body();
        }
    }

    private static java.io.PrintStream quiet() {
        return new java.io.PrintStream(java.io.OutputStream.nullOutputStream(), true, StandardCharsets.UTF_8);
    }
}

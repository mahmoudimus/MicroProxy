package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.sun.net.httpserver.HttpHandler;
import com.sun.net.httpserver.HttpsServer;
import io.github.mahmoudimus.http3.HeaderField;
import java.net.DatagramSocket;
import java.net.InetSocketAddress;
import java.net.http.HttpClient;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.microproxy.tls.CertificateAuthority;
import org.microproxy.tls.CertificateAuthorityMitmManager;
import org.microproxy.tls.SelfSignedSslContextSource;

/**
 * HTTP/3 to origin servers: learned from {@code Alt-Svc} (before it is stripped for the client) or
 * forced by host, one shared QUIC connection per server, falling back to TCP when QUIC fails, and
 * reached from clients of any protocol.
 */
@Timeout(value = 60, unit = TimeUnit.SECONDS)
class Http3UpstreamTest {

    private static CertificateAuthority originCa;
    private static CertificateAuthority proxyCa;

    private final List<AutoCloseable> closeables = new ArrayList<>();
    private HttpProxyServer proxy;

    @BeforeAll
    static void authorities() {
        originCa = CertificateAuthority.generate("H3 Upstream Origin CA");
        proxyCa = CertificateAuthority.generate("H3 Upstream Proxy CA");
    }

    @AfterEach
    void tearDown() throws Exception {
        if (proxy != null) proxy.abort();
        for (AutoCloseable c : closeables) c.close();
    }

    private HttpsServer tcpOrigin(HttpHandler handler) {
        HttpsServer server = TestSupport.httpsOrigin(originCa.serverContext("localhost", "127.0.0.1"), handler);
        closeables.add(() -> server.stop(0));
        return server;
    }

    /** Answers {@code over tcp}, advertising HTTP/3 with {@code altSvc}. */
    private static HttpHandler advertising(String altSvc) {
        return exchange -> {
            exchange.getRequestBody().readAllBytes();
            byte[] out = "over tcp".getBytes(StandardCharsets.US_ASCII);
            exchange.getResponseHeaders().set("Alt-Svc", altSvc);
            exchange.getResponseHeaders().set("X-Origin-Protocol", "tcp");
            exchange.sendResponseHeaders(200, out.length);
            exchange.getResponseBody().write(out);
            exchange.close();
        };
    }

    private H3TestOrigin h3Origin(int port) throws Exception {
        H3TestOrigin origin = new H3TestOrigin(originCa, port);
        closeables.add(origin);
        return origin;
    }

    private HttpProxyServerBootstrap mitmProxy() {
        return TestBootstrap.bootstrap()
                .withPort(0)
                .withManInTheMiddle(new CertificateAuthorityMitmManager(proxyCa, originCa.clientContext()))
                .withHttp3Upstream(true);
    }

    private HttpClient client() {
        return TestSupport.client(proxy, proxyCa.clientContext());
    }

    @Test
    void learnsHttp3FromAltSvcAndSharesOneConnection() throws Exception {
        H3TestOrigin h3 = h3Origin(0);
        HttpsServer tcp = tcpOrigin(advertising("h3=\":" + h3.port() + "\"; ma=60, h2=\":443\""));
        proxy = mitmProxy().start();
        HttpClient client = client();
        String url = TestSupport.localhostUrl(tcp, "/hello");

        HttpResponse<String> first = TestSupport.get(client, url);
        assertEquals("over tcp", first.body());
        // Learned from, then stripped for the client: it stays on TCP through the proxy.
        assertEquals("h2=\":443\"", first.headers().firstValue("alt-svc").orElse(null));

        HttpResponse<String> second = TestSupport.get(client, url);
        assertEquals(200, second.statusCode());
        assertEquals("hello over h3", second.body());
        assertEquals("h3", second.headers().firstValue("x-origin-protocol").orElse(null));

        // Another client (a TCP connection of its own) shares the QUIC connection.
        HttpClient other = client();
        for (int i = 0; i < 5; i++) assertEquals("hello over h3", TestSupport.get(other, url).body());
        assertEquals(1, h3.connections.get(), "one QUIC connection for every exchange");
        assertEquals(6, h3.requests.get());
        assertTrue(h3.errors().isEmpty(), h3.errors().toString());
    }

    @Test
    void anAltSvcAdvertisementServesOnlyTheOriginThatSentIt() throws Exception {
        H3TestOrigin h3 = h3Origin(0);
        // Only the origin named localhost advertises HTTP/3.
        HttpHandler advertise = advertising("h3=\":" + h3.port() + "\"; ma=60");
        HttpHandler plain = TestSupport.fixed(200, "over tcp");
        HttpsServer tcp = tcpOrigin(exchange -> {
            String host = exchange.getRequestHeaders().getFirst("Host");
            (host != null && host.startsWith("localhost:") ? advertise : plain).handle(exchange);
        });
        proxy = mitmProxy().start();
        HttpClient client = client();
        String url = TestSupport.localhostUrl(tcp, "/hello");
        assertEquals("over tcp", TestSupport.get(client, url).body());
        assertEquals("hello over h3", TestSupport.get(client, url).body(), "learned for localhost");
        // Another origin (the same server by its address) was never advertised: it goes over TCP,
        // never onto the QUIC connection made for the first.
        String other = TestSupport.url(tcp, "/hello");
        assertEquals("over tcp", TestSupport.get(client, other).body());
        assertEquals("over tcp", TestSupport.get(client, other).body());
        assertEquals(1, h3.requests.get(), "only localhost's second request went over QUIC");
        assertEquals(1, h3.connections.get());
    }

    @Test
    void fallsBackToTcpWhenQuicFailsAndRemembersIt() throws Exception {
        int deadPort;
        try (DatagramSocket nobody = new DatagramSocket(0, TestSupport.LOOPBACK)) {
            deadPort = nobody.getLocalPort();
            HttpsServer tcp = tcpOrigin(advertising("h3=\":" + deadPort + "\""));
            proxy = mitmProxy().withHttp3Options(Http3Options.builder()
                    .upstreamHandshakeTimeout(Duration.ofMillis(300)).build()).start();
            HttpClient client = client();
            String url = TestSupport.localhostUrl(tcp, "/");
            assertEquals("over tcp", TestSupport.get(client, url).body());
            // QUIC to the advertised port times out: TCP instead, and from then on without trying.
            long tried = System.nanoTime();
            assertEquals("over tcp", TestSupport.get(client, url).body());
            assertTrue(System.nanoTime() - tried >= Duration.ofMillis(250).toNanos(), "QUIC was tried first");
            long started = System.nanoTime();
            assertEquals("over tcp", TestSupport.get(client, url).body());
            assertTrue(System.nanoTime() - started < Duration.ofMillis(300).toNanos(),
                    "a server whose handshake failed is not tried again at once");
        }
    }

    /**
     * The bytes a request's HTTP/3 stream sends are reported with no writer's lock held, each the
     * exchange's, before its flowEnded.
     */
    @Test
    void anHttp3RequestsBytesAreReportedWithNoWritersLockHeld() throws Exception {
        List<String> underALock = new java.util.concurrent.CopyOnWriteArrayList<>();
        java.util.concurrent.atomic.AtomicLong sent = new java.util.concurrent.atomic.AtomicLong();
        java.util.concurrent.atomic.AtomicLong received = new java.util.concurrent.atomic.AtomicLong();
        java.util.concurrent.CountDownLatch ended = new java.util.concurrent.CountDownLatch(1);
        List<String> afterEnd = new java.util.concurrent.CopyOnWriteArrayList<>();
        ActivityTracker tracker = new ActivityTracker() {
            @Override
            public void bytesSentToServer(FullFlowContext flowContext, int numberOfBytes) {
                if (org.microproxy.impl.Http3Probe.writerLocksHeld() != 0) underALock.add("sent " + numberOfBytes);
                if (ended.getCount() == 0) afterEnd.add("sent " + numberOfBytes);
                sent.addAndGet(numberOfBytes);
            }

            @Override
            public void bytesReceivedFromServer(FullFlowContext flowContext, int numberOfBytes) {
                if (org.microproxy.impl.Http3Probe.writerLocksHeld() != 0) underALock.add("received " + numberOfBytes);
                if (ended.getCount() == 0) afterEnd.add("received " + numberOfBytes);
                received.addAndGet(numberOfBytes);
            }

            @Override
            public void flowEnded(FlowRecord record) {
                if (record.request() != null && record.request().uri().contains("/hello")) ended.countDown();
            }
        };
        var origin = TestSupport.onSamePort(() -> tcpOrigin(TestSupport.fixed(200, "over tcp")), this::h3Origin);
        HttpsServer tcp = origin.tcp();
        proxy = mitmProxy().withHttp3UpstreamHosts("^localhost:").plusActivityTracker(tracker).start();
        HttpResponse<String> r = TestSupport.get(client(), TestSupport.localhostUrl(tcp, "/hello"));
        assertEquals("hello over h3", r.body());
        assertTrue(ended.await(30, TimeUnit.SECONDS), "the exchange's flowEnded");
        assertTrue(sent.get() > 0, "sent to the server");
        assertTrue(received.get() > 0, "received from the server");
        assertEquals(List.of(), underALock);
        assertEquals(List.of(), afterEnd);
    }

    @Test
    void forcedHostsGoOverHttp3WithoutAltSvc() throws Exception {
        // The HTTP/3 origin on the UDP port with the HTTPS origin's number.
        var origin = TestSupport.onSamePort(() -> tcpOrigin(TestSupport.fixed(200, "over tcp")), this::h3Origin);
        HttpsServer tcp = origin.tcp();
        H3TestOrigin h3 = origin.udp();
        proxy = mitmProxy().withHttp3UpstreamHosts("^localhost:").start();
        HttpResponse<String> r = TestSupport.get(client(), TestSupport.localhostUrl(tcp, "/hello"));
        assertEquals("hello over h3", r.body());
        // Other hosts are not forced.
        assertEquals("over tcp", TestSupport.get(client(), TestSupport.url(tcp, "/hello")).body());
        assertEquals(1, h3.requests.get());
    }

    @Test
    void anHttp3ClientReachesAnHttp3ServerWithBodiesAndTrailers() throws Exception {
        var origin = TestSupport.onSamePort(() -> tcpOrigin(TestSupport.fixed(200, "over tcp")), this::h3Origin);
        HttpsServer tcp = origin.tcp();
        H3TestOrigin h3 = origin.udp();
        SelfSignedSslContextSource listener = new SelfSignedSslContextSource();
        proxy = TestBootstrap.bootstrap()
                .withPort(0)
                .withReverseProxy("https://localhost:" + tcp.getAddress().getPort())
                .withSslContextSource(listener)
                .withManInTheMiddle(new CertificateAuthorityMitmManager(proxyCa, originCa.clientContext()))
                .withHttp3(true)
                .withHttp3Upstream(true)
                .withHttp3UpstreamHosts("localhost")
                .start();
        InetSocketAddress address = new InetSocketAddress(TestSupport.LOOPBACK, proxy.getListenAddress().getPort());
        byte[] body = new byte[1_000_000];
        new java.util.Random(7).nextBytes(body);
        String text = java.util.Base64.getEncoder().encodeToString(body);
        try (H3TestClient client = H3TestClient.connect(address, "localhost", listener.getCertificate())) {
            H3TestClient.Response r = client.request("POST", "/echo", List.of(new HeaderField("te", "trailers")),
                    text.getBytes(StandardCharsets.US_ASCII), List.of(new HeaderField("x-request-trailer", "t1")));
            assertEquals(200, r.status());
            assertEquals("h3", r.header("x-origin-protocol"));
            assertEquals(text, TestSupport.echoedBody(r.text()));
            assertEquals("t1", r.trailer("x-request-trailer"));

            H3TestClient.Response t = client.get("/trailers");
            assertEquals("with trailers", t.text());
            assertEquals("42", t.trailer("x-checksum"));

            H3TestClient.Response bytes = client.get("/bytes/3000000");
            assertEquals(3_000_000, bytes.body().length);
            byte[] expected = new byte[3_000_000];
            for (int i = 0; i < expected.length; i++) expected[i] = (byte) i;
            assertArrayEquals(expected, bytes.body());

            // Many streams at once from the client, over one QUIC connection to the server.
            List<Future<H3TestClient.Response>> many = new ArrayList<>();
            try (ExecutorService pool = Executors.newVirtualThreadPerTaskExecutor()) {
                for (int i = 0; i < 40; i++) {
                    String path = i % 2 == 0 ? "/hello" : "/bytes/" + (10_000 + i);
                    many.add(pool.submit(() -> client.get(path)));
                }
                for (int i = 0; i < many.size(); i++) {
                    H3TestClient.Response r2 = many.get(i).get();
                    assertEquals(200, r2.status());
                    assertEquals(i % 2 == 0 ? H3TestOrigin.HELLO.length : 10_000 + i, r2.body().length);
                }
            }
        }
        assertEquals(1, h3.connections.get());
        assertTrue(h3.errors().isEmpty(), h3.errors().toString());
    }

    @Test
    void aConnectionARoutedRequestOpensCountsInItsCluster() throws Exception {
        var origin = TestSupport.onSamePort(() -> tcpOrigin(TestSupport.fixed(200, "over tcp")), this::h3Origin);
        org.microproxy.stats.StatsRegistry stats = org.microproxy.stats.StatsRegistry.create();
        UpstreamCluster api = UpstreamCluster.parse("api=https://localhost:" + origin.tcp().getAddress().getPort());
        proxy = TestBootstrap.bootstrap()
                .withPort(0)
                .withStats(stats)
                .withReverseRoutes(ReverseRoutes.of(ReverseRoutes.route().to(api)))
                .withManInTheMiddle(new CertificateAuthorityMitmManager(proxyCa, originCa.clientContext()))
                .withHttp3Upstream(true)
                .withHttp3UpstreamHosts("localhost")
                .start();
        String response = TestSupport.rawExchange(proxy.getListenAddress(),
                "GET /hello HTTP/1.1\r\nHost: client.test\r\nConnection: close\r\n\r\n");
        assertTrue(response.startsWith("HTTP/1.1 200"), response);
        assertTrue(response.endsWith(new String(H3TestOrigin.HELLO, StandardCharsets.US_ASCII)), response);
        assertEquals(1, origin.udp().connections.get());
        assertEquals(1, MetricsAssertions.value(stats, "cluster.api.upstream_cx_http3_total"));
        assertEquals(1, MetricsAssertions.value(stats, "cluster.api.upstream_rq_total"));
        assertEquals(0, MetricsAssertions.value(stats, "cluster.direct.upstream_cx_http3_total"),
                "as its request, not as the direct connection's");
    }

    @Test
    void aClusterWhoseBreakerIsOpenDialsNoHttp3Connection() throws Exception {
        var origin = TestSupport.onSamePort(() -> tcpOrigin(TestSupport.fixed(200, "over tcp")), this::h3Origin);
        org.microproxy.stats.StatsRegistry stats = org.microproxy.stats.StatsRegistry.create();
        UpstreamCluster api = UpstreamCluster.parse("api=https://localhost:" + origin.tcp().getAddress().getPort());
        proxy = TestBootstrap.bootstrap()
                .withPort(0)
                .withStats(stats)
                .withReverseRoutes(ReverseRoutes.of(ReverseRoutes.route().to(api)))
                .withCircuitBreakers(CircuitBreakers.unlimited().forCluster("api",
                        new CircuitBreakers.Thresholds(1024, 1024, 0, 3)))
                .withManInTheMiddle(new CertificateAuthorityMitmManager(proxyCa, originCa.clientContext()))
                .withHttp3Upstream(true)
                .withHttp3UpstreamHosts("localhost")
                .start();
        String response = TestSupport.rawExchange(proxy.getListenAddress(),
                "GET /hello HTTP/1.1\r\nHost: client.test\r\nConnection: close\r\n\r\n");
        assertTrue(response.startsWith("HTTP/1.1 503"), response);
        // (Admitted before it dials: the breaker refuses the request before any QUIC handshake.)
        assertEquals(0, MetricsAssertions.value(stats, "cluster.api.upstream_cx_http3_total"));
        assertEquals(0, MetricsAssertions.value(stats, "cluster.api.upstream_cx_total"));
        assertEquals(1, MetricsAssertions.value(stats, "cluster.api.upstream_rq_pending_overflow")
                + MetricsAssertions.value(stats, "cluster.api.upstream_rq_overflow"));
    }

    /**
     * A request whose HTTP/3 dial the server's breaker refused waits for nothing while its {@code
     * proxyToServerRequest} hook runs: the cluster's one pending request is another's meanwhile,
     * which the chained proxy after the server takes.
     */
    @Test
    void aRefusedHttp3DialLeavesNoPendingRequestHeld() throws Exception {
        var origin = TestSupport.onSamePort(() -> tcpOrigin(TestSupport.fixed(200, "over tcp")), this::h3Origin);
        int port = origin.tcp().getAddress().getPort();
        HttpProxyServer upstream = TestBootstrap.bootstrap().withPort(0).start();
        closeables.add(upstream::abort);
        ChainedProxy chained = ChainTestSupport.http(upstream.getListenAddress());
        java.util.concurrent.CountDownLatch inHook = new java.util.concurrent.CountDownLatch(1);
        java.util.concurrent.CountDownLatch release = new java.util.concurrent.CountDownLatch(1);
        UpstreamCluster api = UpstreamCluster.parse("api=https://localhost:" + port);
        proxy = TestBootstrap.bootstrap()
                .withPort(0)
                .withReverseRoutes(ReverseRoutes.of(ReverseRoutes.route().to(api)))
                .withCircuitBreakers(CircuitBreakers.unlimited()
                        .forCluster("api", new CircuitBreakers.Thresholds(1024, 1, 1024, 3))
                        .forHost("localhost:" + port, new CircuitBreakers.Thresholds(1024, 1024, 0, 3)))
                .withChainProxyManager((request, queue, details) -> {
                    queue.add(ChainedProxyAdapter.FALLBACK_TO_DIRECT_CONNECTION);
                    queue.add(chained);
                })
                .withFiltersSource(blockingThen(inHook, release, true))
                .withManInTheMiddle(new CertificateAuthorityMitmManager(proxyCa, originCa.clientContext()))
                .withHttp3Upstream(true)
                .withHttp3UpstreamHosts("localhost")
                .start();
        try (ExecutorService pool = Executors.newVirtualThreadPerTaskExecutor()) {
            Future<String> slow = pool.submit(() -> TestSupport.rawExchange(proxy.getListenAddress(),
                    "GET /slow HTTP/1.1\r\nHost: client.test\r\nConnection: close\r\n\r\n"));
            assertTrue(inHook.await(30, TimeUnit.SECONDS));
            String fast = TestSupport.rawExchange(proxy.getListenAddress(),
                    "GET /fast HTTP/1.1\r\nHost: client.test\r\nConnection: close\r\n\r\n");
            assertTrue(fast.startsWith("HTTP/1.1 200") && fast.endsWith("over tcp"), fast);
            release.countDown();
            String done = slow.get(30, TimeUnit.SECONDS);
            assertTrue(done.startsWith("HTTP/1.1 204"), done);
        }
        assertEquals(0, origin.udp().connections.get());
    }

    /**
     * A request whose HTTP/3 stream was taken before its {@code proxyToServerRequest} hook, and
     * that the server's breaker refuses after it (another request took its one place meanwhile),
     * goes the way of the next candidate of its route, as one over TCP would: the chained proxy.
     */
    @Test
    void anHttp3StreamTheServersBreakerRefusesAfterTheHookLeavesTheRequestToTheNextCandidate() throws Exception {
        var origin = TestSupport.onSamePort(() -> tcpOrigin(TestSupport.fixed(200, "over tcp")), this::h3Origin);
        int port = origin.tcp().getAddress().getPort();
        HttpProxyServer upstream = TestBootstrap.bootstrap().withPort(0).start();
        closeables.add(upstream::abort);
        ChainedProxy chained = ChainTestSupport.http(upstream.getListenAddress());
        java.util.concurrent.CountDownLatch inHook = new java.util.concurrent.CountDownLatch(1);
        java.util.concurrent.CountDownLatch release = new java.util.concurrent.CountDownLatch(1);
        org.microproxy.stats.StatsRegistry stats = org.microproxy.stats.StatsRegistry.create();
        UpstreamCluster api = UpstreamCluster.parse("api=https://localhost:" + port);
        proxy = TestBootstrap.bootstrap()
                .withPort(0)
                .withStats(stats)
                .withReverseRoutes(ReverseRoutes.of(ReverseRoutes.route().to(api)))
                .withCircuitBreakers(CircuitBreakers.unlimited()
                        .forHost("localhost:" + port, new CircuitBreakers.Thresholds(1024, 1024, 1, 3)))
                .withChainProxyManager((request, queue, details) -> {
                    queue.add(ChainedProxyAdapter.FALLBACK_TO_DIRECT_CONNECTION);
                    queue.add(chained);
                })
                .withFiltersSource(blockingThen(inHook, release, false))
                .withManInTheMiddle(new CertificateAuthorityMitmManager(proxyCa, originCa.clientContext()))
                .withHttp3Upstream(true)
                .withHttp3UpstreamHosts("localhost")
                .start();
        try (ExecutorService pool = Executors.newVirtualThreadPerTaskExecutor()) {
            Future<String> slow = pool.submit(() -> TestSupport.rawExchange(proxy.getListenAddress(),
                    "GET /slow HTTP/1.1\r\nHost: client.test\r\nConnection: close\r\n\r\n"));
            assertTrue(inHook.await(30, TimeUnit.SECONDS));
            Future<String> held = pool.submit(() -> TestSupport.rawExchange(proxy.getListenAddress(),
                    "GET /hold HTTP/1.1\r\nHost: client.test\r\nConnection: close\r\n\r\n"));
            assertTrue(origin.udp().held.await(30, TimeUnit.SECONDS));
            release.countDown();
            String done = slow.get(30, TimeUnit.SECONDS);
            assertTrue(done.startsWith("HTTP/1.1 200") && done.endsWith("over tcp"), done);
            origin.udp().release.countDown();
            String answer = held.get(30, TimeUnit.SECONDS);
            assertTrue(answer.startsWith("HTTP/1.1 200"), answer);
        }
        // (The server's refusal is counted once, as the route passed it over.)
        assertEquals(1, MetricsAssertions.value(stats, "cluster.api.upstream_rq_pending_overflow")
                + MetricsAssertions.value(stats, "cluster.direct.upstream_rq_pending_overflow"));
    }

    /**
     * A request the breakers refuse holds nothing while its {@code proxyToServerFailure} hook
     * runs: the cluster's one pending request is another's meanwhile, which the chained proxy
     * after the server takes. Over TCP and over HTTP/3 alike.
     */
    @org.junit.jupiter.params.ParameterizedTest
    @org.junit.jupiter.params.provider.ValueSource(booleans = {false, true})
    void aRefusedRequestHoldsNothingWhileItsFailureIsAnswered(boolean http3) throws Exception {
        var origin = TestSupport.onSamePort(() -> tcpOrigin(TestSupport.fixed(200, "over tcp")), this::h3Origin);
        int port = origin.tcp().getAddress().getPort();
        HttpProxyServer upstream = TestBootstrap.bootstrap().withPort(0).start();
        closeables.add(upstream::abort);
        ChainedProxy chained = ChainTestSupport.http(upstream.getListenAddress());
        java.util.concurrent.CountDownLatch inHook = new java.util.concurrent.CountDownLatch(1);
        java.util.concurrent.CountDownLatch release = new java.util.concurrent.CountDownLatch(1);
        HttpFiltersSource failing = new HttpFiltersSourceAdapter() {
            @Override
            public HttpFilters filterRequest(org.microproxy.http.HttpRequest original, FlowContext flow) {
                return new HttpFiltersAdapter(original, flow) {
                    @Override
                    public org.microproxy.http.HttpResponse proxyToServerFailure(ProxyFailure failure) {
                        if (original.uri().endsWith("/slow")) {
                            inHook.countDown();
                            try {
                                assertTrue(release.await(30, TimeUnit.SECONDS));
                            } catch (InterruptedException e) {
                                Thread.currentThread().interrupt();
                            }
                        }
                        return null;
                    }
                };
            }
        };
        UpstreamCluster api = UpstreamCluster.parse("api=https://localhost:" + port);
        proxy = TestBootstrap.bootstrap()
                .withPort(0)
                .withReverseRoutes(ReverseRoutes.of(ReverseRoutes.route().to(api)))
                .withCircuitBreakers(CircuitBreakers.unlimited()
                        .forCluster("api", new CircuitBreakers.Thresholds(1024, 1, 1024, 3))
                        .forHost("localhost:" + port, new CircuitBreakers.Thresholds(1024, 1024, 0, 3)))
                .withChainProxyManager((request, queue, details) -> {
                    queue.add(ChainedProxyAdapter.FALLBACK_TO_DIRECT_CONNECTION);
                    // (The request whose failure hook waits has no other way.)
                    if (!request.uri().endsWith("/slow")) queue.add(chained);
                })
                .withFiltersSource(failing)
                .withManInTheMiddle(new CertificateAuthorityMitmManager(proxyCa, originCa.clientContext()))
                .withHttp3Upstream(http3)
                .withHttp3UpstreamHosts("localhost")
                .start();
        try (ExecutorService pool = Executors.newVirtualThreadPerTaskExecutor()) {
            Future<String> slow = pool.submit(() -> TestSupport.rawExchange(proxy.getListenAddress(),
                    "GET /slow HTTP/1.1\r\nHost: client.test\r\nConnection: close\r\n\r\n"));
            assertTrue(inHook.await(30, TimeUnit.SECONDS));
            String fast = TestSupport.rawExchange(proxy.getListenAddress(),
                    "GET /fast HTTP/1.1\r\nHost: client.test\r\nConnection: close\r\n\r\n");
            assertTrue(fast.startsWith("HTTP/1.1 200") && fast.endsWith("over tcp"), fast);
            release.countDown();
            String done = slow.get(30, TimeUnit.SECONDS);
            assertTrue(done.startsWith("HTTP/1.1 503"), done);
        }
    }

    /**
     * Filters whose {@code proxyToServerRequest} waits for {@code release} on {@code /slow},
     * having counted {@code inHook} down, then answers it {@code 204} with {@code answer}.
     */
    private static HttpFiltersSource blockingThen(java.util.concurrent.CountDownLatch inHook,
            java.util.concurrent.CountDownLatch release, boolean answer) {
        return new HttpFiltersSourceAdapter() {
            @Override
            public HttpFilters filterRequest(org.microproxy.http.HttpRequest original, FlowContext flow) {
                return new HttpFiltersAdapter(original, flow) {
                    @Override
                    public org.microproxy.http.HttpResponse proxyToServerRequest(org.microproxy.http.HttpObject object) {
                        if (!(object instanceof org.microproxy.http.HttpRequest r && r.uri().endsWith("/slow"))) {
                            return null;
                        }
                        inHook.countDown();
                        try {
                            assertTrue(release.await(30, TimeUnit.SECONDS));
                        } catch (InterruptedException e) {
                            Thread.currentThread().interrupt();
                        }
                        return answer ? new org.microproxy.http.DefaultFullHttpResponse(
                                org.microproxy.http.HttpVersion.HTTP_1_1, org.microproxy.http.HttpResponseStatus.NO_CONTENT)
                                : null;
                    }
                };
            }
        };
    }

    /**
     * A filter's {@code proxyToServerRequest} answers a request to a server known to speak HTTP/3
     * whose cluster's breaker is open: the breaker refuses only what would go upstream.
     */
    @Test
    void aFilterAnswersBeforeAnOpenBreakerRefuses() throws Exception {
        var origin = TestSupport.onSamePort(() -> tcpOrigin(TestSupport.fixed(200, "over tcp")), this::h3Origin);
        org.microproxy.stats.StatsRegistry stats = org.microproxy.stats.StatsRegistry.create();
        HttpFiltersSource answers = new HttpFiltersSourceAdapter() {
            @Override
            public HttpFilters filterRequest(org.microproxy.http.HttpRequest original, FlowContext flow) {
                return new HttpFiltersAdapter(original, flow) {
                    @Override
                    public org.microproxy.http.HttpResponse proxyToServerRequest(org.microproxy.http.HttpObject object) {
                        return object instanceof org.microproxy.http.HttpRequest
                                ? new org.microproxy.http.DefaultFullHttpResponse(org.microproxy.http.HttpVersion.HTTP_1_1,
                                        org.microproxy.http.HttpResponseStatus.NO_CONTENT)
                                : null;
                    }
                };
            }
        };
        UpstreamCluster api = UpstreamCluster.parse("api=https://localhost:" + origin.tcp().getAddress().getPort());
        proxy = TestBootstrap.bootstrap()
                .withPort(0)
                .withStats(stats)
                .withFiltersSource(answers)
                .withReverseRoutes(ReverseRoutes.of(ReverseRoutes.route().to(api)))
                .withCircuitBreakers(CircuitBreakers.unlimited().forCluster("api",
                        new CircuitBreakers.Thresholds(1024, 1024, 0, 3)))
                .withManInTheMiddle(new CertificateAuthorityMitmManager(proxyCa, originCa.clientContext()))
                .withHttp3Upstream(true)
                .withHttp3UpstreamHosts("localhost")
                .start();
        String response = TestSupport.rawExchange(proxy.getListenAddress(),
                "GET /hello HTTP/1.1\r\nHost: client.test\r\nConnection: close\r\n\r\n");
        assertTrue(response.startsWith("HTTP/1.1 204"), response);
        assertEquals(0, MetricsAssertions.value(stats, "cluster.api.upstream_rq_pending_overflow")
                + MetricsAssertions.value(stats, "cluster.api.upstream_rq_overflow"));
        assertEquals(0, origin.udp().connections.get());
    }

    /**
     * A server known to speak HTTP/3 whose own breaker is full is passed over for the next
     * candidate of the request's route, as over TCP: the chained proxy after it.
     */
    @Test
    void anEndpointWhoseBreakerIsFullLeavesTheRequestToTheNextCandidate() throws Exception {
        var origin = TestSupport.onSamePort(() -> tcpOrigin(TestSupport.fixed(200, "over tcp")), this::h3Origin);
        int port = origin.tcp().getAddress().getPort();
        HttpProxyServer upstream = TestBootstrap.bootstrap().withPort(0).start();
        closeables.add(upstream::abort);
        ChainedProxy chained = ChainTestSupport.http(upstream.getListenAddress());
        UpstreamCluster api = UpstreamCluster.parse("api=https://localhost:" + port);
        proxy = TestBootstrap.bootstrap()
                .withPort(0)
                .withReverseRoutes(ReverseRoutes.of(ReverseRoutes.route().to(api)))
                .withCircuitBreakers(CircuitBreakers.unlimited().forHost("localhost:" + port,
                        new CircuitBreakers.Thresholds(1024, 1024, 0, 3)))
                .withChainProxyManager((request, queue, details) -> {
                    queue.add(ChainedProxyAdapter.FALLBACK_TO_DIRECT_CONNECTION);
                    queue.add(chained);
                })
                .withManInTheMiddle(new CertificateAuthorityMitmManager(proxyCa, originCa.clientContext()))
                .withHttp3Upstream(true)
                .withHttp3UpstreamHosts("localhost")
                .start();
        String response = TestSupport.rawExchange(proxy.getListenAddress(),
                "GET /hello HTTP/1.1\r\nHost: client.test\r\nConnection: close\r\n\r\n");
        assertTrue(response.startsWith("HTTP/1.1 200"), response);
        assertTrue(response.endsWith("over tcp"), "through the chained proxy, over TCP: " + response);
        assertEquals(0, origin.udp().connections.get());
    }

    /**
     * A request over HTTP/3 holds no admission while its {@code proxyToServerRequest} hook runs,
     * as over TCP, where it is charged after the hook, and none when the hook answers it: with
     * one pending request and one request in progress allowed, another request is served
     * meanwhile.
     */
    @Test
    void anHttp3RequestHoldsNoAdmissionWhileItsHookRuns() throws Exception {
        var origin = TestSupport.onSamePort(() -> tcpOrigin(TestSupport.fixed(200, "over tcp")), this::h3Origin);
        java.util.concurrent.CountDownLatch inHook = new java.util.concurrent.CountDownLatch(1);
        java.util.concurrent.CountDownLatch release = new java.util.concurrent.CountDownLatch(1);
        HttpFiltersSource filters = new HttpFiltersSourceAdapter() {
            @Override
            public HttpFilters filterRequest(org.microproxy.http.HttpRequest original, FlowContext flow) {
                return new HttpFiltersAdapter(original, flow) {
                    @Override
                    public org.microproxy.http.HttpResponse proxyToServerRequest(org.microproxy.http.HttpObject object) {
                        if (object instanceof org.microproxy.http.HttpRequest r && r.uri().contains("/slow")) {
                            inHook.countDown();
                            try {
                                assertTrue(release.await(30, TimeUnit.SECONDS));
                            } catch (InterruptedException e) {
                                Thread.currentThread().interrupt();
                            }
                            return new org.microproxy.http.DefaultFullHttpResponse(org.microproxy.http.HttpVersion.HTTP_1_1,
                                    org.microproxy.http.HttpResponseStatus.NO_CONTENT);
                        }
                        return null;
                    }
                };
            }
        };
        UpstreamCluster api = UpstreamCluster.parse("api=https://localhost:" + origin.tcp().getAddress().getPort());
        proxy = TestBootstrap.bootstrap()
                .withPort(0)
                .withReverseRoutes(ReverseRoutes.of(ReverseRoutes.route().to(api)))
                .withCircuitBreakers(CircuitBreakers.of(new CircuitBreakers.Thresholds(1024, 1, 1, 3)))
                .withFiltersSource(filters)
                .withManInTheMiddle(new CertificateAuthorityMitmManager(proxyCa, originCa.clientContext()))
                .withHttp3Upstream(true)
                .withHttp3UpstreamHosts("localhost")
                .start();
        try (ExecutorService pool = Executors.newVirtualThreadPerTaskExecutor()) {
            Future<String> slow = pool.submit(() -> TestSupport.rawExchange(proxy.getListenAddress(),
                    "GET /echo/slow HTTP/1.1\r\nHost: client.test\r\nConnection: close\r\n\r\n"));
            assertTrue(inHook.await(30, TimeUnit.SECONDS));
            String fast = TestSupport.rawExchange(proxy.getListenAddress(),
                    "GET /echo/fast HTTP/1.1\r\nHost: client.test\r\nConnection: close\r\n\r\n");
            assertTrue(fast.startsWith("HTTP/1.1 200"), fast);
            release.countDown();
            String done = slow.get(30, TimeUnit.SECONDS);
            assertTrue(done.startsWith("HTTP/1.1 204"), done);
        }
    }

    /**
     * A request a filter sends off the routes, on the HTTP/3 connection a routed request opened,
     * counts in its own upstream's stats.
     */
    @Test
    void aRequestOffTheRoutesOnAClustersHttp3ConnectionCountsAsItsOwnUpstreams() throws Exception {
        var origin = TestSupport.onSamePort(() -> tcpOrigin(TestSupport.fixed(200, "over tcp")), this::h3Origin);
        int port = origin.tcp().getAddress().getPort();
        org.microproxy.stats.StatsRegistry stats = org.microproxy.stats.StatsRegistry.create();
        HttpFiltersSource away = HttpFilters.builder().onRequest(req -> {
            if (req.uri().equals("/echo/away")) req.setUri("https://localhost:" + port + "/echo/away");
            return null;
        }).build();
        UpstreamCluster api = UpstreamCluster.parse("api=https://localhost:" + port);
        proxy = TestBootstrap.bootstrap()
                .withPort(0)
                .withStats(stats)
                .withFiltersSource(away)
                .withReverseRoutes(ReverseRoutes.of(ReverseRoutes.route().to(api)))
                .withManInTheMiddle(new CertificateAuthorityMitmManager(proxyCa, originCa.clientContext()))
                .withHttp3Upstream(true)
                .withHttp3UpstreamHosts("localhost")
                .start();
        for (String path : new String[] {"/hello", "/echo/away"}) {
            String response = TestSupport.rawExchange(proxy.getListenAddress(),
                    "GET " + path + " HTTP/1.1\r\nHost: client.test\r\nConnection: close\r\n\r\n");
            assertTrue(response.startsWith("HTTP/1.1 200"), response);
        }
        assertEquals(1, origin.udp().connections.get(), "one HTTP/3 connection for both");
        assertEquals(1, MetricsAssertions.value(stats, "cluster.api.upstream_rq_total"));
        assertEquals(1, MetricsAssertions.value(stats, "cluster.direct.upstream_rq_total"), "the off-route request's own");
    }

    @Test
    void anHttp2ClientReachesAnHttp3Server() throws Exception {
        var origin = TestSupport.onSamePort(() -> tcpOrigin(TestSupport.fixed(200, "over tcp")), this::h3Origin);
        HttpsServer tcp = origin.tcp();
        H3TestOrigin h3 = origin.udp();
        proxy = mitmProxy().withHttp2(true).withHttp3UpstreamHosts("^localhost:").start();
        try (H2TestClient client = H2TestClient.connect(proxy.getListenAddress(), "localhost:" + tcp.getAddress().getPort(),
                proxyCa.clientContext()).handshake()) {
            client.get(1, "/hello");
            H2TestClient.Response r = client.response(1);
            assertEquals(200, r.status());
            assertEquals("hello over h3", new String(r.body(), StandardCharsets.US_ASCII));
            client.get(3, "/trailers");
            H2TestClient.Response t = client.response(3);
            assertEquals("with trailers", new String(t.body(), StandardCharsets.US_ASCII));
            assertEquals("42", t.trailers().stream().filter(f -> f.name().equals("x-checksum")).findFirst().orElseThrow().value());
        }
        assertEquals(2, h3.requests.get());
    }

    @Test
    void aGoAwayFromTheServerMovesLaterRequestsToANewConnection() throws Exception {
        var origin = TestSupport.onSamePort(() -> tcpOrigin(TestSupport.fixed(200, "over tcp")), this::h3Origin);
        HttpsServer tcp = origin.tcp();
        H3TestOrigin h3 = origin.udp();
        proxy = mitmProxy().withHttp3UpstreamHosts("localhost").start();
        HttpClient client = client();
        assertEquals("ok", TestSupport.get(client, TestSupport.localhostUrl(tcp, "/goaway")).body());
        TestSupport.eventually("the proxy to drop the connection that sent GOAWAY", () -> {
            HttpResponse<String> r = TestSupport.get(client, TestSupport.localhostUrl(tcp, "/hello"));
            return r.body().equals("hello over h3") && h3.connections.get() == 2;
        });
        assertFalse(h3.requestLines().isEmpty());
    }

    /** A server that ends each response with empty DATA frames sends any number of responses on a connection. */
    @Test
    void aFewEmptyFramesInEachResponseDoNotEndTheConnection() throws Exception {
        var origin = TestSupport.onSamePort(() -> tcpOrigin(TestSupport.fixed(200, "over tcp")), this::h3Origin);
        HttpsServer tcp = origin.tcp();
        H3TestOrigin h3 = origin.udp();
        h3.emptyData = 2;
        proxy = mitmProxy().withHttp3UpstreamHosts("^localhost:").withHttp3Options(Http3Options.builder()
                .maxUnknownFrames(20).rateWindow(Duration.ofHours(1)).build()).start();
        HttpClient client = client();
        for (int i = 0; i < 40; i++) {
            assertEquals("hello over h3", TestSupport.get(client, TestSupport.localhostUrl(tcp, "/hello")).body());
        }
        assertEquals(1, h3.connections.get(), "one QUIC connection for every exchange");
    }

    /** A server whose UDP is dropped on the way, as behind a firewall, and a proxy that waits 300 ms for it. */
    private final class SilentUdp implements AutoCloseable {
        final CertificateAuthority ca = CertificateAuthority.generate("Silent UDP CA");
        final java.util.concurrent.CountDownLatch asked = new java.util.concurrent.CountDownLatch(1);
        final TestSupport.SamePort<java.net.DatagramSocket> both;
        final org.microproxy.stats.StatsRegistry stats = org.microproxy.stats.StatsRegistry.create();
        final HttpProxyServer silent;
        final int port;
        final String name;

        SilentUdp(com.sun.net.httpserver.HttpHandler tcp) throws Exception {
            both = TestSupport.onSamePort(() -> TestSupport.httpsOrigin(ca.serverContext("bank.test"), tcp),
                    p -> new java.net.DatagramSocket(new InetSocketAddress(TestSupport.LOOPBACK, p)));
            port = both.tcp().getAddress().getPort();
            name = "bank.test:" + port;
            Thread.ofVirtual().start(() -> {
                try {
                    both.udp().receive(new java.net.DatagramPacket(new byte[2048], 2048));
                    asked.countDown();
                } catch (java.io.IOException e) {
                    // (closed)
                }
            });
            silent = TestBootstrap.bootstrap().withPort(0).withHttp3Upstream(true).withStats(stats)
                    .withHttp3Options(Http3Options.builder().upstreamHandshakeTimeout(Duration.ofMillis(300)).build())
                    .withManInTheMiddle(new CertificateAuthorityMitmManager(ca, ca.clientContext()))
                    .withServerResolver((host, p) -> new InetSocketAddress(TestSupport.LOOPBACK, p)).start();
        }

        void get() throws Exception {
            String answer = TestSupport.rawExchange(silent.getListenAddress(), "GET https://" + name + "/ HTTP/1.1\r\nHost: " + name
                    + "\r\nConnection: close\r\n\r\n");
            assertTrue(answer.endsWith("over tcp"), answer);
        }

        /** How often a request went over TCP though the server counted as speaking HTTP/3: once or twice each. */
        long fallbacks() {
            return ((org.microproxy.stats.Counter) stats.get("http3.upstream.tcp_fallback")).value();
        }

        int known() {
            return org.microproxy.impl.Http3TrustProbe.http3Port(silent, name);
        }

        @Override
        public void close() {
            silent.abort();
            both.udp().close();
            both.tcp().stop(0);
        }
    }

    /**
     * A server that a client went to with HTTP/3: one request waits for it, and none again, for as long as no client
     * completes another handshake for it. What the server itself said stays.
     */
    @org.junit.jupiter.params.ParameterizedTest
    @org.junit.jupiter.params.provider.ValueSource(booleans = {false, true})
    void aServerThatNeverSaidSoIsNotTriedAgainAfterAFailure(boolean advertises) throws Exception {
        java.util.concurrent.atomic.AtomicInteger answers = new java.util.concurrent.atomic.AtomicInteger();
        try (SilentUdp server = new SilentUdp(exchange -> {
            // (Once: else each response over TCP would teach it again.)
            if (advertises && answers.getAndIncrement() == 0) {
                exchange.getResponseHeaders().add("Alt-Svc", "h3=\":" + exchange.getLocalAddress().getPort() + "\"");
            }
            TestSupport.fixed(200, "over tcp").handle(exchange);
        })) {
            if (advertises) server.get();
            else org.microproxy.impl.Http3TrustProbe.spoke(server.silent, server.name);
            assertEquals(server.port, server.known());
            assertEquals(0, server.fallbacks());
            server.get();
            assertTrue(server.fallbacks() > 0, "it was tried");
            assertEquals(advertises ? server.port : -1, server.known());
            // (Past the time a server that failed stays on TCP.)
            org.microproxy.impl.Http3TrustProbe.later(server.silent, Duration.ofMinutes(6));
            long before = server.fallbacks();
            server.get();
            assertEquals(advertises, server.fallbacks() > before, "whether it was tried again");
        }
    }

    /** An attempt says nothing of what was learned after it began. */
    @Test
    void aFailureForgetsOnlyWhatItWasTriedBy() throws Exception {
        try (SilentUdp server = new SilentUdp(TestSupport.fixed(200, "over tcp"))) {
            org.microproxy.impl.Http3TrustProbe.spoke(server.silent, server.name);
            java.util.concurrent.FutureTask<Void> request = new java.util.concurrent.FutureTask<>(() -> {
                server.get();
                return null;
            });
            Thread.ofVirtual().start(request);
            assertTrue(server.asked.await(20, java.util.concurrent.TimeUnit.SECONDS));
            // (The first mark is over; another client marks it anew, while the attempt still waits.)
            org.microproxy.impl.Http3TrustProbe.later(server.silent, Duration.ofHours(25));
            org.microproxy.impl.Http3TrustProbe.spoke(server.silent, server.name);
            request.get();
            assertTrue(server.fallbacks() > 0);
            assertEquals(server.port, server.known());
        }
    }

    /** One client's trust refuses the certificate: others' may take it, and the server does speak HTTP/3. */
    @Test
    void aRefusedCertificateForgetsNothingOfTheServer() throws Exception {
        CertificateAuthority other = CertificateAuthority.generate("Another CA");
        try (H3TestOrigin origin = new H3TestOrigin(CertificateAuthority.generate("Untrusted CA"))) {
            HttpProxyServer refusing = TestBootstrap.bootstrap().withPort(0).withHttp3Upstream(true)
                    .withManInTheMiddle(new CertificateAuthorityMitmManager(other, other.clientContext()))
                    .withServerResolver((host, p) -> new InetSocketAddress(TestSupport.LOOPBACK, p)).start();
            try {
                String name = "origin.test:" + origin.port();
                org.microproxy.impl.Http3TrustProbe.spoke(refusing, name);
                // (Nothing answers there over TCP.)
                String answer = TestSupport.rawExchange(refusing.getListenAddress(), "GET https://" + name + "/ HTTP/1.1\r\nHost: "
                        + name + "\r\nConnection: close\r\n\r\n");
                assertTrue(answer.startsWith("HTTP/1.1 502 "), answer);
                assertEquals(origin.port(), org.microproxy.impl.Http3TrustProbe.http3Port(refusing, name));
            } finally {
                refusing.abort();
            }
        }
    }
}

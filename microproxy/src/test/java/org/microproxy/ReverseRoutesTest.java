package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.microproxy.MetricsAssertions.value;
import static org.microproxy.ReverseRoutes.route;

import com.sun.net.httpserver.HttpServer;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.microproxy.RetryPolicy.RetryOn;
import org.microproxy.UpstreamCluster.LoadBalancing;
import org.microproxy.http.HttpHeaderNames;
import org.microproxy.http.WebSocketFrame;
import org.microproxy.impl.OutlierDetectionProbe;
import org.microproxy.impl.RouteTableProbe;
import org.microproxy.stats.StatsRegistry;
import org.microproxy.tls.CertificateAuthority;
import org.microproxy.tls.CertificateAuthorityMitmManager;
import org.microproxy.tls.SelfSignedSslContextSource;

/**
 * A reverse proxy with routes ({@link ReverseRoutes}): each request goes to the cluster its route
 * names and to an endpoint in service, as a request to a single upstream would; a retry goes to
 * another one; and the proxy does not start with options routes cannot be combined with.
 *
 * <p>Proxies here keep the default {@linkplain DestinationPolicy destination policy}, which denies
 * loopback: only the endpoints, the operator's own, are reachable.
 */
class ReverseRoutesTest {

    private final ChainTestSupport.Proxies proxies = new ChainTestSupport.Proxies();
    private final List<AutoCloseable> closeables = new ArrayList<>();
    private final StatsRegistry stats = StatsRegistry.create();
    private final RecordedFlows flows = new RecordedFlows();

    @AfterEach
    void tearDown() throws Exception {
        for (AutoCloseable c : closeables) c.close();
        proxies.close();
    }

    /** An origin that answers {@code status} with its name, and notes each request's {@code Host} and target. */
    private final class Origin {
        final AtomicInteger status = new AtomicInteger(200);
        final List<String> seen = new CopyOnWriteArrayList<>();
        final HttpServer server;

        Origin(String name) {
            this(name, null);
        }

        Origin(String name, javax.net.ssl.SSLContext tls) {
            com.sun.net.httpserver.HttpHandler handler = exchange -> {
                seen.add(exchange.getRequestHeaders().getFirst("Host") + " " + exchange.getRequestURI());
                TestSupport.fixed(status.get(), name).handle(exchange);
            };
            server = tls == null ? TestSupport.origin(handler) : TestSupport.httpsOrigin(tls, handler);
            closeables.add(() -> server.stop(0));
        }

        int port() {
            return server.getAddress().getPort();
        }

        String address() {
            return "127.0.0.1:" + port();
        }
    }

    private static UpstreamCluster cluster(String name, Origin... origins) {
        UpstreamCluster.Builder b = UpstreamCluster.builder(name, "http");
        for (Origin o : origins) b.endpoint("127.0.0.1", o.port());
        return b.build();
    }

    private HttpProxyServer start(HttpProxyServerBootstrap bootstrap, ReverseRoutes.RouteBuilder... routes) {
        return proxies.start(bootstrap.withStats(stats).plusActivityTracker(flows)
                .withReverseRoutes(ReverseRoutes.of(routes)));
    }

    private HttpClient client() {
        HttpClient client = HttpClient.newBuilder().version(HttpClient.Version.HTTP_1_1).build();
        closeables.add(client);
        return client;
    }

    private static String exchange(HttpProxyServer proxy, String target, String host, String... headers) throws Exception {
        StringBuilder sb = new StringBuilder("GET " + target + " HTTP/1.1\r\nHost: " + host + "\r\nConnection: close\r\n");
        for (String h : headers) sb.append(h).append("\r\n");
        return TestSupport.rawExchange(proxy.getListenAddress(), sb + "\r\n");
    }

    private static int status(String response) {
        return Integer.parseInt(response.substring(9, 12));
    }

    private static String body(String response) {
        return response.substring(response.indexOf("\r\n\r\n") + 4);
    }

    private static HttpResponse<String> get(HttpClient client, HttpProxyServer proxy) throws Exception {
        return client.send(HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + proxy.getListenAddress().getPort() + "/"))
                .build(), HttpResponse.BodyHandlers.ofString());
    }

    private static void noneInProgress(HttpProxyServer proxy, String cluster) {
        // (Given back when the exchange ends, which may be just after the client has the response.)
        TestSupport.eventually("no requests in progress on " + cluster,
                () -> RouteTableProbe.active(proxy, cluster).stream().allMatch(n -> n == 0));
    }

    // ---- routing -------------------------------------------------------------------------------------

    @Test
    void requestsGoWhereTheirRouteSays() throws Exception {
        Origin api = new Origin("api");
        Origin site = new Origin("site");
        HttpProxyServer proxy = start(MicroProxy.bootstrap(),
                route().host("www.example.test").pathPrefix("/api").to(cluster("api", api)),
                route().host("www.example.test").to(cluster("site", site)));
        assertEquals("api", body(exchange(proxy, "/api/1?q=2", "www.example.test")));
        assertEquals("site", body(exchange(proxy, "/apis", "www.example.test:8080")));
        assertEquals(List.of(api.address() + " /api/1?q=2"), api.seen, "with the endpoint's Host");
        assertEquals(List.of(site.address() + " /apis"), site.seen);
        // An absolute-form target's authority is the host, whatever Host says; it picks a route, never a server.
        assertEquals("api", body(exchange(proxy, "http://www.example.test/api", "other.test")));
        assertEquals(502, status(exchange(proxy, "http://" + api.address() + "/api", "www.example.test")));
        assertEquals(502, status(exchange(proxy, "/api", "other.test")));
        assertEquals(400, ChainTestSupport.connectStatus(proxy.getListenAddress(), api.address()));
        assertEquals(2, api.seen.size());
        assertTrue(flows.await("a record without a route", r -> r.responseCode() == 502).responseFlags()
                .contains(ResponseFlag.NO_ROUTE_FOUND));
    }

    @Test
    void theClientsHostCanBeKept() throws Exception {
        Origin a = new Origin("a");
        HttpProxyServer proxy = start(MicroProxy.bootstrap().withKeepHostHeader(true), route().to(cluster("a", a)));
        assertEquals("a", body(exchange(proxy, "/x", "www.example.test:8080")));
        assertEquals(List.of("www.example.test:8080 /x"), a.seen);
    }

    @Test
    void filtersSeeTheClientsHostAndSteerTheRoute() throws Exception {
        Origin stable = new Origin("stable");
        Origin canary = new Origin("canary");
        Origin elsewhere = new Origin("elsewhere");
        List<String> hosts = new CopyOnWriteArrayList<>();
        HttpFiltersSource filter = HttpFilters.builder().onRequest(req -> {
            hosts.add(req.headers().get(HttpHeaderNames.HOST));
            req.headers().remove("X-Env");
            if (req.uri().equals("/new")) req.headers().set("X-Env", "canary");
            if (req.uri().equals("/away")) req.setUri("http://" + elsewhere.address() + "/away");
            return null;
        }).build();
        HttpProxyServer proxy = start(TestBootstrap.bootstrap().withFiltersSource(filter),
                route().header("X-Env", "canary").to(cluster("canary", canary)), route().to(cluster("stable", stable)));
        assertEquals("canary", body(exchange(proxy, "/new", "www.example.test")));
        assertEquals("stable", body(exchange(proxy, "/old", "www.example.test", "X-Env: canary")), "not the client's");
        assertEquals("elsewhere", body(exchange(proxy, "/away", "www.example.test")), "a filter's own URI wins");
        assertEquals(List.of("www.example.test", "www.example.test", "www.example.test"), hosts);

        // Only endpoints are the operator's own: under the default policy the filter's server is judged.
        HttpProxyServer strict = start(MicroProxy.bootstrap().withFiltersSource(filter), route().to(cluster("s", stable)));
        assertEquals("stable", body(exchange(strict, "/old", "x")));
        assertEquals(403, status(exchange(strict, "/away", "x")));
    }

    @Test
    void theServerGetsThePathTheRoutesSaw() throws Exception {
        Origin admin = new Origin("admin");
        Origin site = new Origin("site");
        HttpProxyServer proxy = start(MicroProxy.bootstrap(), route().pathPrefix("/admin").to(cluster("admin", admin)),
                route().to(cluster("site", site)));
        assertEquals("admin", body(exchange(proxy, "/x/../%61dmin?q", "h")));
        assertEquals(List.of(admin.address() + " /admin?q"), admin.seen);
        assertEquals(400, status(exchange(proxy, "/x%2F..%2Fadmin", "h")));
        assertEquals(0, site.seen.size());
    }

    @Test
    void anHttp1ClientsConnectionServesEveryEndpointInTurn() throws Exception {
        Origin a = new Origin("a");
        Origin b = new Origin("b");
        HttpProxyServer proxy = start(MicroProxy.bootstrap(), route().to(cluster("ab", a, b)));
        HttpClient client = client();
        StringBuilder got = new StringBuilder();
        for (int i = 0; i < 4; i++) got.append(get(client, proxy).body());
        assertEquals("abab", got.toString());
    }

    @Test
    void http2StreamsAreRoutedOnTheirOwn() throws Exception {
        Origin a = new Origin("a");
        Origin b = new Origin("b");
        HttpProxyServer proxy = start(MicroProxy.bootstrap().withHttp2Cleartext(true),
                route().host("x.test").pathPrefix("/a").to(cluster("a", a)), route().to(cluster("b", b)));
        try (H2TestClient c = H2TestClient.cleartext(proxy.getListenAddress(), "x.test").handshake()) {
            c.get(1, "/a");
            c.get(3, "/b");
            assertEquals("a", c.response(1).text());
            assertEquals("b", c.response(3).text());
        }
        assertEquals(List.of(a.address() + " /a"), a.seen);
    }

    @Test
    void aWebSocketIsARequestInProgressUntilItEnds() throws Exception {
        try (WebSocketTestSupport.EchoServer echo = new WebSocketTestSupport.EchoServer()) {
            HttpProxyServer proxy = start(MicroProxy.bootstrap(), route().pathPrefix("/chat").to(
                    UpstreamCluster.builder("ws", "http").endpoint("127.0.0.1", echo.raw().port()).build()));
            try (Socket s = WebSocketTestSupport.connect(proxy, echo.raw())) {
                WebSocketTestSupport.sendFromClient(s.getOutputStream(), WebSocketFrame.text("ping"));
                assertEquals("echo:ping", WebSocketTestSupport.readFrame(s.getInputStream()).payloadAsText());
                assertEquals(List.of(1), RouteTableProbe.active(proxy, "ws"));
            }
            noneInProgress(proxy, "ws");
            assertTrue(echo.upgradeRequest.contains("127.0.0.1:" + echo.raw().port()), echo.upgradeRequest);
        }
    }

    // ---- retries -------------------------------------------------------------------------------------

    private static RetryPolicy retries(int n, RetryOn... on) {
        return RetryPolicy.builder().retryOn(on).numRetries(n).backoff(RetryBackoff.none()).build();
    }

    @Test
    void aRetryGoesToAnEndpointNotTriedYet() throws Exception {
        Origin a = new Origin("a");
        Origin b = new Origin("b");
        Origin c = new Origin("c");
        a.status.set(503);
        b.status.set(503);
        // Weights under which a would be picked each time.
        UpstreamCluster cluster = UpstreamCluster.builder("abc", "http").endpoint("127.0.0.1", a.port(), 100)
                .endpoint("127.0.0.1", b.port()).endpoint("127.0.0.1", c.port()).build();
        HttpProxyServer proxy = start(MicroProxy.bootstrap().withRetryPolicy(retries(2, RetryOn.FIVE_XX)),
                route().to(cluster));
        String response = exchange(proxy, "/x?y", "www.example.test");
        assertEquals("c", body(response), response);
        for (Origin o : List.of(a, b, c)) assertEquals(List.of(o.address() + " /x?y"), o.seen, "with its own Host");
        noneInProgress(proxy, "abc");
        // Once every one was tried, they are tried again.
        c.status.set(503);
        HttpProxyServer more = start(MicroProxy.bootstrap().withRetryPolicy(retries(3, RetryOn.FIVE_XX)),
                route().to(cluster));
        assertEquals(503, status(exchange(more, "/", "h")));
        assertEquals(7, a.seen.size() + b.seen.size() + c.seen.size());
    }

    @Test
    void aConnectFailureIsRetriedOnAnotherEndpointOnlyUnderAPolicy() throws Exception {
        Origin b = new Origin("b");
        Socket refusing = TestSupport.refusingPort();
        closeables.add(refusing);
        ReverseRoutes.RouteBuilder routes = route().to(UpstreamCluster.builder("c", "http")
                .endpoint("127.0.0.1", refusing.getLocalPort(), 100).endpoint("127.0.0.1", b.port())
                .loadBalancing(LoadBalancing.ROUND_ROBIN).build());
        HttpProxyServer proxy = start(MicroProxy.bootstrap().withRetryPolicy(retries(1, RetryOn.CONNECT_FAILURE)), routes);
        assertEquals("b", body(exchange(proxy, "/", "h")));
        assertEquals(List.of(b.address() + " /"), b.seen);
        noneInProgress(proxy, "c");
        HttpProxyServer without = start(MicroProxy.bootstrap(), routes);
        assertEquals(502, status(exchange(without, "/", "h")));
        noneInProgress(without, "c");
        assertEquals(1, b.seen.size());
    }

    @Test
    void aRetryKeepsTheHostAFilterOrTheClientGave() throws Exception {
        Origin a = new Origin("a");
        Origin b = new Origin("b");
        a.status.set(500);
        HttpFiltersSource names = new HttpFiltersSourceAdapter() {
            @Override
            public HttpFilters filterRequest(org.microproxy.http.HttpRequest request, FlowContext ctx) {
                return new HttpFiltersAdapter(request, ctx) {
                    @Override
                    public org.microproxy.http.HttpResponse proxyToServerRequest(org.microproxy.http.HttpObject o) {
                        if (o instanceof org.microproxy.http.HttpRequest r) r.headers().set("Host", "service.test");
                        return null;
                    }
                };
            }
        };
        RetryPolicy once = retries(1, RetryOn.FIVE_XX);
        HttpProxyServer filtered = start(MicroProxy.bootstrap().withRetryPolicy(once).withFiltersSource(names),
                route().to(cluster("ab", a, b)));
        assertEquals("b", body(exchange(filtered, "/f", "h")));
        assertEquals(List.of("service.test /f"), b.seen);
        HttpProxyServer kept = start(MicroProxy.bootstrap().withRetryPolicy(once).withKeepHostHeader(true),
                route().to(cluster("ab", a, b)));
        assertEquals("b", body(exchange(kept, "/k", "client.test")));
        assertEquals("client.test /k", b.seen.get(1));
    }

    /**
     * With {@code keepHostHeader}, a request without a {@code Host} gets its endpoint's from the
     * proxy, and a retry on another endpoint gets that one's: the proxy's, not the client's.
     */
    @Test
    void aRetryOfARequestWithoutAHostGetsTheNextEndpointsHost() throws Exception {
        Origin a = new Origin("a");
        Origin b = new Origin("b");
        a.status.set(500);
        HttpProxyServer kept = start(MicroProxy.bootstrap().withRetryPolicy(retries(1, RetryOn.FIVE_XX))
                .withKeepHostHeader(true), route().to(cluster("ab", a, b)));
        String response = TestSupport.rawExchange(kept.getListenAddress(), "GET /n HTTP/1.0\r\n\r\n");
        assertEquals("b", body(response), response);
        assertEquals(List.of(a.address() + " /n"), a.seen);
        assertEquals(List.of(b.address() + " /n"), b.seen);
    }

    @Test
    void aRetryOnAClientsConnectionTakesOverItsConnectionToTheOtherEndpoint() throws Exception {
        Origin a = new Origin("a");
        Origin b = new Origin("b");
        HttpProxyServer proxy = start(MicroProxy.bootstrap().withRetryPolicy(retries(1, RetryOn.FIVE_XX)),
                route().to(cluster("ab", a, b)));
        HttpClient client = client();
        assertEquals("a", get(client, proxy).body());
        assertEquals("b", get(client, proxy).body());
        a.status.set(503);
        assertEquals("b", get(client, proxy).body());
        a.status.set(200);
        assertEquals("b", get(client, proxy).body());
        assertEquals("a", get(client, proxy).body());
        noneInProgress(proxy, "ab");
        // One connection to each is kept: the retry's took the place of the one there was.
        TestSupport.eventually("one connection to each endpoint",
                () -> value(stats, "cluster.ab.upstream_cx_active") == 2);
    }

    @Test
    void aRetryReachesAnotherTlsEndpoint() throws Exception {
        CertificateAuthority ca = CertificateAuthority.generate("Routes CA");
        Origin a = new Origin("a", ca.serverContext("localhost"));
        Origin b = new Origin("b", ca.serverContext("localhost"));
        a.status.set(503);
        List<String> identities = new CopyOnWriteArrayList<>();
        HttpFiltersSource asked = new HttpFiltersSourceAdapter() {
            @Override
            public HttpFilters filterRequest(org.microproxy.http.HttpRequest request, FlowContext ctx) {
                return new HttpFiltersAdapter(request, ctx) {
                    @Override
                    public TlsServerIdentity proxyToServerTlsIdentity(String hostAndPort) {
                        if (!identities.contains(hostAndPort)) identities.add(hostAndPort);
                        return null;
                    }
                };
            }
        };
        HttpProxyServer proxy = start(MicroProxy.bootstrap().withRetryPolicy(retries(1, RetryOn.FIVE_XX))
                        .withFiltersSource(asked)
                        .withManInTheMiddle(new CertificateAuthorityMitmManager(CertificateAuthority.generate("unused"),
                                ca.clientContext())),
                route().to(UpstreamCluster.builder("tls", "https").endpoint("localhost", a.port())
                        .endpoint("localhost", b.port()).build()));
        String response = exchange(proxy, "/", "h");
        assertEquals("b", body(response), response);
        assertEquals(List.of("localhost:" + b.port() + " /"), b.seen);
        assertEquals(List.of("localhost:" + a.port(), "localhost:" + b.port()), identities);
    }

    @Test
    void aChainedHttpProxyIsToldTheEndpointWhateverTheHost() throws Exception {
        List<String> targets = new CopyOnWriteArrayList<>();
        HttpServer chained = TestSupport.origin(exchange -> {
            targets.add(exchange.getRequestURI().toString());
            TestSupport.fixed(targets.size() == 1 ? 503 : 200, "via").handle(exchange);
        });
        closeables.add(() -> chained.stop(0));
        UpstreamCluster cluster = UpstreamCluster.builder("far", "http").endpoint("10.9.8.1", 8080)
                .endpoint("10.9.8.2", 80).build();
        HttpProxyServer proxy = start(MicroProxy.bootstrap().withRetryPolicy(retries(1, RetryOn.FIVE_XX))
                .withKeepHostHeader(true)
                .withChainProxyManager(new UpstreamProxyManager("http://127.0.0.1:" + chained.getAddress().getPort(),
                        null, null)), route().to(cluster));
        String response = exchange(proxy, "/p?q", "evil.test");
        assertEquals("via", body(response), response);
        assertEquals(List.of("http://10.9.8.1:8080/p?q", "http://10.9.8.2/p?q"), targets);
    }

    // ---- outlier detection -----------------------------------------------------------------------------

    private HttpProxyServer detecting(HttpProxyServerBootstrap bootstrap, int percent, UpstreamCluster cluster) {
        AtomicLong now = new AtomicLong(1_000_000_000L);
        HttpProxyServer proxy = start(bootstrap.withOutlierDetection(
                OutlierDetection.builder().consecutive5xx(2).maxEjectionPercent(percent).build()), route().to(cluster));
        OutlierDetectionProbe.clock(proxy, now::get);
        return proxy;
    }

    @Test
    void anEndpointFarBelowItsClustersSuccessRateIsEjected() throws Exception {
        Origin[] five = {new Origin("a"), new Origin("b"), new Origin("c"), new Origin("d"), new Origin("e")};
        five[0].status.set(500);
        AtomicLong now = new AtomicLong(1_000_000_000L);
        HttpProxyServer proxy = start(MicroProxy.bootstrap().withOutlierDetection(OutlierDetection.builder()
                .consecutive5xx(0).maxEjectionPercent(100).successRateRequestVolume(2).build()),
                route().to(cluster("five", five)));
        OutlierDetectionProbe.clock(proxy, now::get);
        List<Integer> statuses = statuses(proxy, 20);
        String counted = OutlierDetectionProbe.counts(proxy);
        for (Origin o : five) assertTrue(o.seen.size() >= 2, "each endpoint has the volume: " + statuses);
        assertFalse(OutlierDetectionProbe.ejected(proxy, null, five[0].address()), "judged at the interval's end");
        now.addAndGet(java.util.concurrent.TimeUnit.SECONDS.toNanos(10));
        // (This request's result ends the interval.)
        int last = status(exchange(proxy, "/", "h"));
        assertTrue(OutlierDetectionProbe.ejected(proxy, null, five[0].address()), () -> statuses + ", counted " + counted
                + ", then " + last + ", counted " + OutlierDetectionProbe.counts(proxy));
        assertEquals(1, value(stats, "cluster.direct.outlier_detection.ejections_enforced_success_rate"));
        assertEquals(1, value(stats, "cluster.direct.outlier_detection.ejections_detected_success_rate"));
        int seen = five[0].seen.size();
        for (int i = 0; i < 8; i++) assertEquals(200, status(exchange(proxy, "/", "h")));
        assertEquals(seen, five[0].seen.size(), "passed over");
    }

    private static List<Integer> statuses(HttpProxyServer proxy, int requests) throws Exception {
        List<Integer> statuses = new ArrayList<>();
        for (int i = 0; i < requests; i++) statuses.add(status(exchange(proxy, "/", "h")));
        return statuses;
    }

    /** An IPv6 endpoint's results count under the name its cluster has for it, {@code [::1]:<port>}. */
    @Test
    void anIpv6EndpointFarBelowItsClustersSuccessRateIsEjected() throws Exception {
        UpstreamCluster.Builder five = UpstreamCluster.builder("five", "http");
        int failing = 0;
        for (int i = 0; i < 5; i++) {
            HttpServer server;
            try {
                server = TestSupport.atLocalAddress(java.net.InetAddress.getByName("::1"), closeables::add,
                        at -> HttpServer.create(at, 0));
            } catch (java.net.BindException e) {
                org.junit.jupiter.api.Assumptions.abort("no IPv6 loopback: " + e);
                return;
            }
            server.createContext("/", TestSupport.fixed(i == 0 ? 500 : 200, "v6"));
            server.start();
            closeables.add(() -> server.stop(0));
            five.endpoint("::1", server.getAddress().getPort());
            if (i == 0) failing = server.getAddress().getPort();
        }
        AtomicLong now = new AtomicLong(1_000_000_000L);
        HttpProxyServer proxy = start(MicroProxy.bootstrap().withOutlierDetection(OutlierDetection.builder()
                .consecutive5xx(0).maxEjectionPercent(100).successRateRequestVolume(2).build()),
                route().to(five.build()));
        OutlierDetectionProbe.clock(proxy, now::get);
        List<Integer> statuses = statuses(proxy, 20);
        String counted = OutlierDetectionProbe.counts(proxy);
        assertEquals(4, statuses.stream().filter(s -> s == 500).count(), "one in five to the failing endpoint: " + statuses);
        assertEquals(16, statuses.stream().filter(s -> s == 200).count(), "the others answer: " + statuses + ", counted " + counted);
        now.addAndGet(java.util.concurrent.TimeUnit.SECONDS.toNanos(10));
        int last = status(exchange(proxy, "/", "h"));
        assertTrue(OutlierDetectionProbe.ejected(proxy, null, "[::1]:" + failing), () -> statuses + ", counted " + counted
                + ", then " + last + ", counted " + OutlierDetectionProbe.counts(proxy));
        for (int i = 0; i < 8; i++) assertEquals(200, status(exchange(proxy, "/", "h")));
    }

    @Test
    void aRequestTheBreakerRefusedCountsNeitherWayForFailurePercentage() throws Exception {
        Origin full = new Origin("full");
        Origin fine = new Origin("fine");
        Origin failing = new Origin("failing");
        failing.status.set(500);
        AtomicLong now = new AtomicLong(1_000_000_000L);
        OutlierDetection byFailures = OutlierDetection.builder().consecutive5xx(0).maxEjectionPercent(100)
                .successRateRequestVolume(1_000_000).failurePercentageMinimumHosts(1).failurePercentageRequestVolume(1)
                .failurePercentageThreshold(50).enforcingFailurePercentage(100).build();
        // The endpoint full admits no request at all: every one routed to it is refused by its breaker.
        HttpProxyServer proxy = start(MicroProxy.bootstrap().withOutlierDetection(byFailures)
                        .withCircuitBreakers(CircuitBreakers.unlimited().forHost(full.address(),
                                new CircuitBreakers.Thresholds(1024, 1024, 0, 3))),
                route().pathPrefix("/a").to(cluster("ab", full, fine)), route().to(cluster("c", failing)));
        OutlierDetectionProbe.clock(proxy, now::get);
        int refused = 0;
        for (int i = 0; i < 6; i++) {
            if (status(exchange(proxy, "/a", "h")) == 503) refused++;
        }
        assertEquals(500, status(exchange(proxy, "/c", "h")));
        assertTrue(refused > 0 && value(stats, "cluster.ab.upstream_rq_pending_overflow") > 0, "refused: " + refused);
        assertEquals(0, full.seen.size());
        now.addAndGet(java.util.concurrent.TimeUnit.SECONDS.toNanos(10));
        // Results that end the interval of each group: fine's and failing's.
        int fineSeen = fine.seen.size();
        for (int i = 0; i < 4 && fine.seen.size() == fineSeen; i++) exchange(proxy, "/a", "h");
        assertTrue(fine.seen.size() > fineSeen);
        exchange(proxy, "/c", "h");
        // failing, the only outlier: full's refusals were neither failures nor successes of its own.
        assertTrue(OutlierDetectionProbe.ejected(proxy, null, failing.address()));
        assertFalse(OutlierDetectionProbe.ejected(proxy, null, full.address()));
        assertEquals(1, value(stats, "cluster.direct.outlier_detection.ejections_detected_failure_percentage"));
    }

    @Test
    void anEjectedEndpointIsPassedOverAndNoneLeftIs503() throws Exception {
        Origin a = new Origin("a");
        Origin b = new Origin("b");
        a.status.set(500);
        HttpProxyServer proxy = detecting(MicroProxy.bootstrap(), 100, cluster("ab", a, b));
        StringBuilder got = new StringBuilder();
        for (int i = 0; i < 6; i++) got.append(body(exchange(proxy, "/", "h")));
        assertEquals("ababbb", got.toString());
        assertTrue(OutlierDetectionProbe.ejected(proxy, null, a.address()));
        b.status.set(500);
        exchange(proxy, "/", "h");
        exchange(proxy, "/", "h");
        String refused = exchange(proxy, "/", "h");
        assertEquals(503, status(refused));
        assertEquals(2, a.seen.size());
        assertEquals(6, b.seen.size());
        assertTrue(flows.await("the refused request's record", r -> r.responseCode() == 503).responseFlags()
                .contains(ResponseFlag.NO_HEALTHY_UPSTREAM));
        noneInProgress(proxy, "ab");
    }

    @Test
    void maxEjectionPercentIsOfTheClustersEndpoints() throws Exception {
        Origin a = new Origin("a");
        Origin b = new Origin("b");
        a.status.set(500);
        b.status.set(500);
        // Half of two: one may go, the other stays.
        HttpProxyServer proxy = detecting(MicroProxy.bootstrap(), 50, cluster("ab", a, b));
        for (int i = 0; i < 8; i++) assertEquals(500, status(exchange(proxy, "/", "h")));
        assertTrue(OutlierDetectionProbe.ejected(proxy, null, a.address()));
        assertFalse(OutlierDetectionProbe.ejected(proxy, null, b.address()));
        assertEquals(1, value(stats, "cluster.direct.outlier_detection.ejections_enforced_total"));
        assertTrue(value(stats, "cluster.direct.outlier_detection.ejections_overflow") > 0);
        assertEquals(2, a.seen.size());
    }

    @Test
    void aRetryDoesNotGoToAnEjectedEndpoint() throws Exception {
        Origin a = new Origin("a");
        Origin b = new Origin("b");
        a.status.set(500);
        b.status.set(500);
        HttpProxyServer proxy = detecting(MicroProxy.bootstrap().withRetryPolicy(retries(3, RetryOn.FIVE_XX)), 100,
                cluster("ab", a, b));
        // a, b, a (ejected), b (ejected).
        assertEquals(500, status(exchange(proxy, "/", "h")));
        assertEquals(2, a.seen.size());
        assertEquals(2, b.seen.size());
        assertEquals(503, status(exchange(proxy, "/", "h")));
        assertEquals(4, a.seen.size() + b.seen.size());
        noneInProgress(proxy, "ab");
    }

    // ---- least request -----------------------------------------------------------------------------------

    @Test
    void leastRequestCountsAreGivenBackHoweverRequestsEnd() throws Exception {
        TestSupport.RawServer hangsUp = TestSupport.rawServer(socket -> TestSupport.readUntil(socket.getInputStream(), "\r\n\r\n"));
        closeables.add(hangsUp);
        TestSupport.RawServer silent = TestSupport.rawServer(socket -> {
            TestSupport.readUntil(socket.getInputStream(), "\r\n\r\n");
            while (socket.getInputStream().read() >= 0) { }
        });
        closeables.add(silent);
        Socket refusing = TestSupport.refusingPort();
        closeables.add(refusing);
        HttpProxyServer proxy = start(MicroProxy.bootstrap(),
                route().path("/refused").to(least("refused", refusing.getLocalPort())),
                route().path("/hangs-up").to(least("hangs-up", hangsUp.port())),
                route().path("/silent").to(least("silent", silent.port())));
        assertEquals(502, status(exchange(proxy, "/refused", "h")));
        assertEquals(502, status(exchange(proxy, "/hangs-up", "h")));
        noneInProgress(proxy, "refused");
        noneInProgress(proxy, "hangs-up");
        // A client that leaves while its request is in progress.
        InetSocketAddress address = proxy.getListenAddress();
        try (Socket s = new Socket(address.getAddress(), address.getPort())) {
            TestSupport.write(s.getOutputStream(), "GET /silent HTTP/1.1\r\nHost: h\r\n\r\n");
            TestSupport.eventually("the request in progress",
                    () -> RouteTableProbe.active(proxy, "silent").equals(List.of(1, 0)) || RouteTableProbe.active(proxy, "silent").equals(List.of(0, 1)));
        }
        proxy.abort();
        noneInProgress(proxy, "silent");
    }

    /** A cluster of two names for one server, as two endpoints need two addresses. */
    private static UpstreamCluster least(String name, int port) {
        return UpstreamCluster.builder(name, "http").endpoint("127.0.0.1", port).endpoint("localhost", port)
                .loadBalancing(LoadBalancing.LEAST_REQUEST).build();
    }

    // ---- configuration -------------------------------------------------------------------------------------

    @Test
    void optionsAreChecked() {
        UpstreamCluster a = UpstreamCluster.builder("a", "HTTP").endpoint("::1", 80).build();
        assertEquals("http", a.scheme());
        assertEquals("[::1]:80", a.endpoints().getFirst().hostAndPort());
        assertEquals(LoadBalancing.ROUND_ROBIN, a.loadBalancing());
        List<org.junit.jupiter.api.function.Executable> invalid = List.of(
                () -> UpstreamCluster.builder("", "http"),
                () -> UpstreamCluster.builder("a b", "http"),
                () -> UpstreamCluster.builder("a", "tcp"),
                () -> UpstreamCluster.builder("a", "http").build(),
                () -> UpstreamCluster.builder("a", "http").endpoint("a:80", 80),
                () -> UpstreamCluster.builder("a", "http").endpoint("[::1]", 80),
                () -> UpstreamCluster.builder("a", "http").endpoint("http://a", 80),
                () -> UpstreamCluster.builder("a", "http").endpoint("a", 0),
                () -> UpstreamCluster.builder("a", "http").endpoint("a", 80, 0),
                () -> UpstreamCluster.builder("a", "http").endpoint("a", 80).endpoint("A", 80),
                () -> route().build(),
                () -> route().to(a, -1),
                () -> route().to(a, 0).build(),
                () -> route().to(a).to(a).build(),
                () -> route().host("a:80"),
                () -> route().path("status"),
                () -> route().path("/a/../b"),
                () -> route().path("/a?b"),
                () -> route().pathPrefix("/a%2Fb"),
                () -> route().pathRegex("("),
                () -> route().header("Host", "x"),
                () -> route().header("a b"),
                () -> route().header("a", " b"),
                () -> ReverseRoutes.of(),
                () -> ReverseRoutes.of(route().host("x").to(a), route().to(cluster2("a"))));
        for (int i = 0; i < invalid.size(); i++) {
            assertThrows(IllegalArgumentException.class, invalid.get(i), "case " + i);
        }
        ReverseRoutes routes = ReverseRoutes.of(route().host("X.test").pathPrefix("/api/").header("E", "c").to(a, 9)
                .to(cluster2("b"), 1), route().to(a));
        assertEquals("ReverseRoutes[host:x.test prefix:/api header:E=c -> a*9, b*1, any -> a]", routes.toString());
        assertEquals(List.of(a, cluster2("b")), routes.clusters());
    }

    private static UpstreamCluster cluster2(String name) {
        return UpstreamCluster.builder(name, "http").endpoint("other.test", 80).build();
    }

    @Test
    void theProxyDoesNotStartWithWhatRoutesCannotBeCombinedWith() {
        ReverseRoutes routes = ReverseRoutes.of(route().to(cluster2("a")));
        ReverseRoutes h2c = ReverseRoutes.of(route().to(UpstreamCluster.builder("g", "h2c").endpoint("g.test", 80).build()));
        refused("withReverseProxy", MicroProxy.bootstrap().withReverseRoutes(routes).withReverseProxy("http://x.test"));
        refused("withRelay", MicroProxy.bootstrap().withReverseRoutes(routes).withRelay(RelayOptions.builder()
                .authenticator(TunnelTokens.parse("nb=t1", "test")).allowPlaintextForTests(true).tunnelPort(0).build()));
        refused("SOCKS", MicroProxy.bootstrap().withReverseRoutes(routes).withSocksServer(true));
        refused("CONNECT-UDP", MicroProxy.bootstrap().withReverseRoutes(routes).withConnectUdp(true));
        refused("transparent QUIC", MicroProxy.bootstrap().withReverseRoutes(routes).withTransparent(true)
                .withTransparentQuicPort(0));
        refused("h2c cluster g", MicroProxy.bootstrap().withReverseRoutes(h2c).withHttp2Upstream(false));
        refused("cache", MicroProxy.bootstrap().withHttpCache(org.microproxy.cache.HttpCache.builder().store(new org.microproxy.cache.MemoryCacheStore(1 << 20)).build())
                .withReverseRoutes(ReverseRoutes.of(route().header("X-Env").to(cluster2("a")))));
        refused("withAgent", MicroProxy.bootstrap().withReverseRoutes(routes).withAgent(AgentOptions.builder()
                .relay(URI.create("http://127.0.0.1:1")).backend("nb").token(() -> "t").allowPlaintextForTests(true)
                .target(ReverseProxyMode.parse("http://x.test")).build()));
        // null is none: a forward proxy.
        assertNotNull(proxies.start(MicroProxy.bootstrap().withReverseRoutes(routes).withReverseRoutes(null)));
    }

    /**
     * A request a filter sends off the routes counts in the stats of its own upstream, even on a
     * connection a routed request opened before, whose own counts stay its cluster's.
     */
    @Test
    void aRequestOffTheRoutesOnAClustersConnectionCountsAsItsOwnUpstreams() throws Exception {
        List<Integer> ports = new CopyOnWriteArrayList<>();
        HttpServer origin = TestSupport.origin(exchange -> {
            ports.add(exchange.getRemoteAddress().getPort());
            TestSupport.fixed(200, "o").handle(exchange);
        });
        closeables.add(() -> origin.stop(0));
        String address = "127.0.0.1:" + origin.getAddress().getPort();
        HttpFiltersSource filter = HttpFilters.builder().onRequest(req -> {
            if (req.uri().equals("/away")) req.setUri("http://" + address + "/away");
            return null;
        }).build();
        UpstreamCluster api = UpstreamCluster.builder("api", "http").endpoint("127.0.0.1", origin.getAddress().getPort())
                .build();
        HttpProxyServer proxy = start(TestBootstrap.bootstrap().withFiltersSource(filter), route().to(api));
        try (Socket client = ChainTestSupport.open(proxy.getListenAddress())) {
            for (String path : new String[] {"/a", "/away"}) {
                TestSupport.write(client.getOutputStream(), "GET " + path + " HTTP/1.1\r\nHost: www.example.test\r\n\r\n");
                String head = TestSupport.readUntil(client.getInputStream(), "\r\n\r\n");
                assertTrue(head.startsWith("HTTP/1.1 200"), head);
                assertEquals('o', client.getInputStream().read());
            }
        }
        assertEquals(2, ports.size());
        assertEquals(ports.get(0), ports.get(1), "one connection to the origin");
        assertEquals(1, value(stats, "cluster.api.upstream_rq_total"));
        assertEquals(1, value(stats, "cluster.direct.upstream_rq_total"), "the off-route request's own");
        assertEquals(1, value(stats, "cluster.api.upstream_cx_total"), "the connection stays the cluster's");
    }

    @Test
    void theAdminListenerShowsTheRoutes() throws Exception {
        Origin a = new Origin("a");
        HttpProxyServer proxy = start(MicroProxy.bootstrap().withAdmin(new InetSocketAddress("127.0.0.1", 0)),
                route().pathPrefix("/x").to(cluster("shown", a)));
        String dump = client().send(HttpRequest.newBuilder(URI.create("http://127.0.0.1:"
                + proxy.getAdminAddress().getPort() + "/config_dump")).build(), HttpResponse.BodyHandlers.ofString()).body();
        String compact = dump.replaceAll("\\s+", "");
        assertTrue(compact.contains("\"mode\":\"reverse\""), dump);
        assertTrue(compact.contains("\"routes\":[\"prefix:/x->shown\"]"), dump);
        assertTrue(compact.contains("\"address\":\"" + a.address() + "\",\"weight\":1"), dump);
        assertFalse(dump.contains("routes.invalid"), dump);
    }

    private void refused(String why, HttpProxyServerBootstrap bootstrap) {
        String message = assertThrows(IllegalStateException.class, () -> proxies.start(bootstrap)).getMessage();
        assertTrue(message.contains(why), message);
    }

    @Test
    void anH2cClusterIsSpokenToInHttp2AndHttp3ClientsAreOffered() throws Exception {
        H2TestOrigin.Options options = new H2TestOrigin.Options();
        options.cleartext = true;
        List<String> seen = new CopyOnWriteArrayList<>();
        H2TestOrigin origin = new H2TestOrigin(null, options, s -> {
            seen.add(s.header(":authority") + s.header(":path"));
            s.respond(200, true);
        });
        closeables.add(() -> H2TestOrigin.closeQuietly(origin));
        HttpProxyServer proxy = start(MicroProxy.bootstrap(), route().to(
                UpstreamCluster.builder("g", "h2c").endpoint("127.0.0.1", origin.port()).build()));
        assertEquals(200, status(exchange(proxy, "/x", "h")));
        assertEquals(List.of("127.0.0.1:" + origin.port() + "/x"), seen);
        // As for a single upstream, a TLS listener's responses offer HTTP/3.
        SelfSignedSslContextSource listener = new SelfSignedSslContextSource(false, true, "localhost");
        Origin a = new Origin("a");
        HttpProxyServer tls = start(MicroProxy.bootstrap().withSslContextSource(listener).withHttp3(true),
                route().to(cluster("a", a)));
        try (H2TestClient c = H2TestClient.directTls(tls.getListenAddress(), "localhost",
                org.microproxy.tls.SslContexts.trusting(listener.getCertificate())).handshake()) {
            c.get(1, "/");
            H2TestClient.Response response = c.response(1);
            assertEquals("a", response.text());
            assertTrue(response.headers().stream().anyMatch(h -> h.toString().contains("h3=")), response.toString());
        }
    }
}

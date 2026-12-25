package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.microproxy.MetricsAssertions.value;
import static org.microproxy.TestSupport.url;

import com.sun.net.httpserver.HttpServer;
import com.sun.net.httpserver.HttpsServer;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.PrintStream;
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
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.microproxy.impl.OutlierDetectionProbe;
import org.microproxy.stats.StatsRegistry;
import org.microproxy.tls.CertificateAuthority;
import org.microproxy.tls.CertificateAuthorityMitmManager;

/**
 * Envoy's outlier detection by consecutive failures ({@link OutlierDetection}): a chained proxy
 * that fails five times in a row is ejected and passed over (four do not eject it), it comes back
 * after the ejection time (told by a clock the test moves) and a second ejection lasts twice as
 * long; {@code max_ejection_percent} keeps the last upstream of a route; a server reached directly
 * is answered {@code 503} with {@code UH} once ejected; and the configuration surfaces.
 */
class OutlierDetectionTest {

    private static final long BASE = TimeUnit.SECONDS.toNanos(30);
    private static final long MILLI = TimeUnit.MILLISECONDS.toNanos(1);

    /** The time the proxies' outlier detection is told: moved by the tests only. */
    private final AtomicLong now = new AtomicLong(TimeUnit.DAYS.toNanos(3));
    private final StatsRegistry stats = StatsRegistry.create();
    private final RecordedFlows flows = new RecordedFlows();
    private final ChainTestSupport.Proxies proxies = new ChainTestSupport.Proxies();
    private final List<HttpServer> servers = new ArrayList<>();
    private final List<HttpClient> clients = new ArrayList<>();

    @AfterEach
    void tearDown() {
        clients.forEach(HttpClient::close);
        proxies.close();
        servers.forEach(s -> s.stop(0));
    }

    /** A server (an origin, or a stand-in for a chained HTTP proxy) answering {@code status} with {@code body}, counting requests. */
    private HttpServer server(AtomicInteger status, AtomicInteger hits, String body) {
        HttpServer server = TestSupport.origin(exchange -> {
            hits.incrementAndGet();
            TestSupport.fixed(status.get(), body).handle(exchange);
        });
        servers.add(server);
        return server;
    }

    private static InetSocketAddress address(HttpServer server) {
        return new InetSocketAddress("127.0.0.1", server.getAddress().getPort());
    }

    private HttpProxyServer start(HttpProxyServerBootstrap bootstrap) {
        HttpProxyServer proxy = proxies.start(bootstrap.withStats(stats).plusActivityTracker(flows));
        OutlierDetectionProbe.clock(proxy, now::get);
        return proxy;
    }

    private HttpClient client(HttpProxyServer proxy) {
        HttpClient client = TestSupport.client(proxy);
        clients.add(client);
        return client;
    }

    /** A request on a client connection of its own, which has no server connection at hand. */
    private HttpResponse<String> fresh(HttpProxyServer proxy, String url) {
        return TestSupport.get(client(proxy), url);
    }

    private static String outliers(HttpServer upstream) {
        return "cluster.127_0_0_1_" + upstream.getAddress().getPort() + ".outlier_detection.";
    }

    /** An ejection is judged on the routes the request was given: the manager is not asked again for them. */
    @Test
    void anEjectionIsJudgedOnTheRequestsRoutesWithoutAskingTheManagerAgain() {
        AtomicInteger asked = new AtomicInteger();
        HttpServer a = server(new AtomicInteger(502), new AtomicInteger(), "A");
        HttpServer b = server(new AtomicInteger(200), new AtomicInteger(), "B");
        HttpServer origin = server(new AtomicInteger(200), new AtomicInteger(), "origin");
        ChainedProxy viaA = ChainTestSupport.http(address(a));
        ChainedProxy viaB = ChainTestSupport.http(address(b));
        HttpProxyServer proxy = start(TestBootstrap.bootstrap()
                .withChainProxyManager((request, queue, details) -> {
                    asked.incrementAndGet();
                    queue.add(viaA);
                    queue.add(viaB);
                })
                .withOutlierDetection(OutlierDetection.builder().consecutive5xx(1).maxEjectionPercent(50).build()));
        assertEquals(502, fresh(proxy, url(origin, "/")).statusCode());
        assertTrue(OutlierDetectionProbe.ejected(proxy, viaA, "127.0.0.1:" + origin.getAddress().getPort()));
        assertEquals(1, asked.get());
    }

    @Test
    void aChainedProxyFarBelowItsRoutesSuccessRateIsEjected() {
        HttpServer origin = server(new AtomicInteger(200), new AtomicInteger(), "origin");
        List<ChainedProxy> five = new ArrayList<>();
        for (int i = 0; i < 5; i++) {
            HttpServer server = server(new AtomicInteger(i == 0 ? 502 : 200), new AtomicInteger(), "P" + i);
            five.add(ChainTestSupport.http(address(server)));
        }
        // The five in turns: each request's first route is the next one.
        AtomicInteger turn = new AtomicInteger();
        HttpProxyServer proxy = start(TestBootstrap.bootstrap()
                .withChainProxyManager((request, queue, details) -> {
                    int first = turn.getAndIncrement();
                    for (int i = 0; i < 5; i++) queue.add(five.get((first + i) % 5));
                })
                .withOutlierDetection(OutlierDetection.builder().consecutive5xx(0).consecutiveGatewayFailure(0)
                        .maxEjectionPercent(100).successRateRequestVolume(2).build()));
        String target = url(origin, "/");
        String hostAndPort = "127.0.0.1:" + origin.getAddress().getPort();
        for (int i = 0; i < 10; i++) fresh(proxy, target);
        assertFalse(OutlierDetectionProbe.ejected(proxy, five.get(0), hostAndPort));
        now.addAndGet(TimeUnit.SECONDS.toNanos(10));
        // (This request's result ends the interval.)
        fresh(proxy, target);
        assertTrue(OutlierDetectionProbe.ejected(proxy, five.get(0), hostAndPort));
        for (int i = 1; i < 5; i++) assertFalse(OutlierDetectionProbe.ejected(proxy, five.get(i), hostAndPort));
    }

    /**
     * A group's ejection, judged as a request's result is counted on the connection it holds,
     * asks none of the chained proxies for anything: their stats are found by the addresses taken
     * with the routes (here through the proxy's own stats, not a stand-in).
     */
    @Test
    void aGroupsEjectionAsksTheChainedProxiesNothingWhileAConnectionIsHeld() {
        HttpServer origin = server(new AtomicInteger(200), new AtomicInteger(), "origin");
        AtomicInteger askedWhileHeld = new AtomicInteger();
        List<HttpServer> upstreams = new ArrayList<>();
        List<ChainedProxy> five = new ArrayList<>();
        for (int i = 0; i < 5; i++) {
            HttpServer server = server(new AtomicInteger(i == 0 ? 502 : 200), new AtomicInteger(), "P" + i);
            upstreams.add(server);
            InetSocketAddress address = address(server);
            five.add(() -> {
                if (calledFrom("outlierResult")) askedWhileHeld.incrementAndGet();
                return address;
            });
        }
        AtomicInteger turn = new AtomicInteger();
        HttpProxyServer proxy = start(TestBootstrap.bootstrap()
                .withChainProxyManager((request, queue, details) -> {
                    int first = turn.getAndIncrement();
                    for (int i = 0; i < 5; i++) queue.add(five.get((first + i) % 5));
                })
                .withOutlierDetection(OutlierDetection.builder().consecutive5xx(0).consecutiveGatewayFailure(0)
                        .maxEjectionPercent(100).successRateRequestVolume(2).build()));
        String target = url(origin, "/");
        String hostAndPort = "127.0.0.1:" + origin.getAddress().getPort();
        for (int i = 0; i < 10; i++) fresh(proxy, target);
        now.addAndGet(TimeUnit.SECONDS.toNanos(10));
        fresh(proxy, target);
        assertTrue(OutlierDetectionProbe.ejected(proxy, five.get(0), hostAndPort));
        assertEquals(1, value(stats, outliers(upstreams.get(0)) + "ejections_enforced_success_rate"));
        assertEquals(0, askedWhileHeld.get(), "a chained proxy asked while a connection was held");
    }

    /**
     * A pooled connection made through {@code localhost}, leased for the same proxy given as
     * {@code 127.0.0.1} among four others, counts in that route's group as that member, once: the
     * group ejects it by failure percentage alone.
     */
    @Test
    void aPooledConnectionMadeThroughAnotherSpellingCountsInItsRoutesGroup() throws Exception {
        AtomicInteger aHits = new AtomicInteger();
        HttpServer a = server(new AtomicInteger(502), aHits, "A");
        HttpServer origin = server(new AtomicInteger(200), new AtomicInteger(), "origin");
        ChainedProxy byName = ChainTestSupport.http(new InetSocketAddress(
                java.net.InetAddress.getByAddress("localhost", new byte[] {127, 0, 0, 1}), a.getAddress().getPort()));
        ChainedProxy byNumber = ChainTestSupport.http(address(a));
        List<ChainedProxy> routes = new ArrayList<>(List.of(byNumber));
        for (int i = 0; i < 4; i++) {
            routes.add(ChainTestSupport.http(address(server(new AtomicInteger(200), new AtomicInteger(), "P" + i))));
        }
        AtomicInteger requests = new AtomicInteger();
        HttpProxyServer proxy = start(TestBootstrap.bootstrap().withSharedServerConnectionPool(true)
                .withChainProxyManager((request, queue, details) -> {
                    if (requests.getAndIncrement() == 0) {
                        queue.add(byName);
                    } else {
                        queue.addAll(routes);
                    }
                })
                .withOutlierDetection(OutlierDetection.builder().consecutive5xx(0).consecutiveGatewayFailure(0)
                        .maxEjectionPercent(100).successRateRequestVolume(1_000_000).failurePercentageMinimumHosts(1)
                        .failurePercentageRequestVolume(2).failurePercentageThreshold(50).enforcingFailurePercentage(100)
                        .build()));
        String target = url(origin, "/");
        String hostAndPort = "127.0.0.1:" + origin.getAddress().getPort();
        // The connection made through localhost, then taken from the pool for 127.0.0.1.
        for (int i = 0; i < 4; i++) assertEquals("A", fresh(proxy, target).body());
        now.addAndGet(TimeUnit.SECONDS.toNanos(10));
        // (This request's result ends the interval.)
        assertEquals("A", fresh(proxy, target).body());
        assertTrue(OutlierDetectionProbe.ejected(proxy, byNumber, hostAndPort));
        assertEquals(1, value(stats, outliers(a) + "ejections_enforced_failure_percentage"));
        assertTrue(fresh(proxy, target).body().startsWith("P"), "the next request passes A over");
        assertEquals(5, aHits.get());
    }

    private static boolean calledFrom(String method) {
        return java.util.Arrays.stream(Thread.currentThread().getStackTrace())
                .anyMatch(f -> f.getClassName().endsWith("ClientConnection") && f.getMethodName().equals(method));
    }

    /** A route whose connection fails counts that failure in the group of the routes it was given. */
    @Test
    void aChainedProxyThatCannotBeReachedIsJudgedNextToItsRoutes() throws Exception {
        try (Socket refusing = TestSupport.refusingPort()) {
            theFirstOfFiveIsEjected(refusing.getLocalPort());
        }
    }

    private void theFirstOfFiveIsEjected(int closed) {
        HttpServer origin = server(new AtomicInteger(200), new AtomicInteger(), "origin");
        List<ChainedProxy> five = new ArrayList<>();
        five.add(ChainTestSupport.http(new InetSocketAddress(TestSupport.LOOPBACK, closed)));
        for (int i = 1; i < 5; i++) {
            HttpServer server = server(new AtomicInteger(200), new AtomicInteger(), "P" + i);
            five.add(ChainTestSupport.http(address(server)));
        }
        // The five in turns: each request's first route is the next one; the unreachable one fails over.
        AtomicInteger turn = new AtomicInteger();
        HttpProxyServer proxy = start(TestBootstrap.bootstrap()
                .withChainProxyManager((request, queue, details) -> {
                    int first = turn.getAndIncrement();
                    for (int i = 0; i < 5; i++) queue.add(five.get((first + i) % 5));
                })
                .withOutlierDetection(OutlierDetection.builder().consecutive5xx(0).consecutiveGatewayFailure(0)
                        .maxEjectionPercent(100).successRateRequestVolume(2).build()));
        String target = url(origin, "/");
        String hostAndPort = "127.0.0.1:" + origin.getAddress().getPort();
        for (int i = 0; i < 10; i++) fresh(proxy, target);
        assertFalse(OutlierDetectionProbe.ejected(proxy, five.get(0), hostAndPort));
        now.addAndGet(TimeUnit.SECONDS.toNanos(10));
        // (This request's result ends the interval.)
        fresh(proxy, target);
        assertTrue(OutlierDetectionProbe.ejected(proxy, five.get(0), hostAndPort), "by its connect failures");
        for (int i = 1; i < 5; i++) assertFalse(OutlierDetectionProbe.ejected(proxy, five.get(i), hostAndPort));
    }

    @Test
    void aChainedProxyFailingFiveTimesInARowIsEjectedPassedOverAndBackedOff() {
        AtomicInteger aStatus = new AtomicInteger(502);
        AtomicInteger aHits = new AtomicInteger();
        AtomicInteger bHits = new AtomicInteger();
        HttpServer a = server(aStatus, aHits, "A");
        HttpServer b = server(new AtomicInteger(200), bHits, "B");
        HttpServer origin = server(new AtomicInteger(200), new AtomicInteger(), "origin");
        ChainedProxy viaA = ChainTestSupport.http(address(a));
        HttpProxyServer proxy = start(TestBootstrap.bootstrap()
                .withChainProxyManager(ChainTestSupport.always(viaA, ChainTestSupport.http(address(b))))
                .withOutlierDetection(OutlierDetection.builder().maxEjectionPercent(50).build()));
        String target = url(origin, "/");
        String hostAndPort = "127.0.0.1:" + origin.getAddress().getPort();
        String stat = outliers(a);
        // One client connection throughout: the connection to A it keeps is given up once A is ejected.
        HttpClient client = client(proxy);

        // At the edge: four in a row do not eject it.
        for (int i = 1; i <= 4; i++) {
            HttpResponse<String> response = TestSupport.get(client, target);
            assertEquals(502, response.statusCode());
            assertEquals("A", response.body());
            assertFalse(OutlierDetectionProbe.ejected(proxy, viaA, hostAndPort), "ejected after " + i);
        }
        assertEquals(0, value(stats, stat + "ejections_enforced_total"));
        // The fifth does.
        assertEquals(502, TestSupport.get(client, target).statusCode());
        assertEquals(5, aHits.get());
        assertTrue(OutlierDetectionProbe.ejected(proxy, viaA, hostAndPort));
        assertEquals(1, value(stats, stat + "ejections_active"));
        assertEquals(1, value(stats, stat + "ejections_enforced_total"));
        assertEquals(1, value(stats, stat + "ejections_enforced_consecutive_5xx"));
        assertEquals(1, value(stats, stat + "ejections_detected_consecutive_5xx"));
        assertEquals(1, value(stats, stat + "ejections_consecutive_5xx"));
        // A 502 is a gateway failure too: detected, but not enforced by default (Envoy's 0%).
        assertEquals(1, value(stats, stat + "ejections_detected_consecutive_gateway_failure"));
        assertEquals(0, value(stats, stat + "ejections_enforced_consecutive_gateway_failure"));

        // Ejected, it is passed over: B takes the traffic, on the same client connection and new ones.
        HttpResponse<String> passedOver = TestSupport.get(client, target);
        assertEquals(200, passedOver.statusCode());
        assertEquals("B", passedOver.body());
        assertEquals("B", fresh(proxy, target).body());
        assertEquals(5, aHits.get(), "nothing more went to A");

        // The first ejection lasts base_ejection_time (Envoy's 30 s).
        now.addAndGet(BASE - MILLI);
        assertEquals("B", fresh(proxy, target).body());
        now.addAndGet(MILLI);
        assertEquals("A", fresh(proxy, target).body(), "back in service once its ejection time is over");
        assertEquals(0, value(stats, stat + "ejections_active"));
        assertEquals(6, aHits.get());

        // The counts started afresh: four more (five in all since it came back) eject it again, for twice as long.
        for (int i = 0; i < 4; i++) assertEquals(502, fresh(proxy, target).statusCode());
        assertEquals(10, aHits.get());
        assertTrue(OutlierDetectionProbe.ejected(proxy, viaA, hostAndPort));
        assertEquals(2, value(stats, stat + "ejections_enforced_total"));
        now.addAndGet(BASE);
        assertEquals("B", fresh(proxy, target).body(), "still ejected after one base time");
        now.addAndGet(BASE - MILLI);
        assertEquals("B", fresh(proxy, target).body(), "still ejected just short of two");
        now.addAndGet(MILLI);
        aStatus.set(200);
        assertEquals("A", fresh(proxy, target).body());
        assertEquals(11, aHits.get());
    }

    @Test
    void aSuccessStartsTheCountAgain() {
        AtomicInteger aStatus = new AtomicInteger(502);
        AtomicInteger aHits = new AtomicInteger();
        HttpServer a = server(aStatus, aHits, "A");
        HttpServer b = server(new AtomicInteger(200), new AtomicInteger(), "B");
        HttpServer origin = server(new AtomicInteger(200), new AtomicInteger(), "origin");
        ChainedProxy viaA = ChainTestSupport.http(address(a));
        HttpProxyServer proxy = start(TestBootstrap.bootstrap()
                .withChainProxyManager(ChainTestSupport.always(viaA, ChainTestSupport.http(address(b))))
                .withOutlierDetection(OutlierDetection.builder().maxEjectionPercent(50).build()));
        String target = url(origin, "/");
        HttpClient client = client(proxy);
        for (int i = 0; i < 4; i++) assertEquals(502, TestSupport.get(client, target).statusCode());
        aStatus.set(404);
        // Any response but a 5xx resets the counts, a 4xx included.
        assertEquals(404, TestSupport.get(client, target).statusCode());
        aStatus.set(500);
        for (int i = 0; i < 4; i++) assertEquals(500, TestSupport.get(client, target).statusCode());
        assertEquals(9, aHits.get());
        assertFalse(OutlierDetectionProbe.ejected(proxy, viaA, "127.0.0.1:" + origin.getAddress().getPort()));
        assertEquals(0, value(stats, outliers(a) + "ejections_detected_consecutive_5xx"));
        // A 500 is no gateway failure: it ends that count, which never got far.
        assertEquals(0, value(stats, outliers(a) + "ejections_detected_consecutive_gateway_failure"));
        assertEquals(500, TestSupport.get(client, target).statusCode());
        assertEquals(1, value(stats, outliers(a) + "ejections_enforced_consecutive_5xx"));
        assertEquals("B", TestSupport.get(client, target).body());
    }

    @Test
    void maxEjectionPercentKeepsTheLastUpstreamOfTheRoute() {
        AtomicInteger aHits = new AtomicInteger();
        AtomicInteger bStatus = new AtomicInteger(200);
        AtomicInteger bHits = new AtomicInteger();
        HttpServer a = server(new AtomicInteger(503), aHits, "A");
        HttpServer b = server(bStatus, bHits, "B");
        HttpServer origin = server(new AtomicInteger(200), new AtomicInteger(), "origin");
        ChainedProxy viaB = ChainTestSupport.http(address(b));
        HttpProxyServer proxy = start(TestBootstrap.bootstrap()
                .withChainProxyManager(ChainTestSupport.always(ChainTestSupport.http(address(a)), viaB))
                .withOutlierDetection(OutlierDetection.builder().maxEjectionPercent(50).build()));
        String target = url(origin, "/");
        for (int i = 0; i < 5; i++) assertEquals(503, fresh(proxy, target).statusCode());
        assertEquals(1, value(stats, outliers(a) + "ejections_enforced_total"));

        // Now B fails too (a 500: no gateway failure, so only consecutive_5xx detects it), but
        // ejecting it would eject the whole route (100% > 50%).
        bStatus.set(500);
        for (int i = 0; i < 5; i++) assertEquals("B", fresh(proxy, target).body());
        assertFalse(OutlierDetectionProbe.ejected(proxy, viaB, "127.0.0.1:" + origin.getAddress().getPort()));
        assertEquals(1, value(stats, outliers(b) + "ejections_detected_consecutive_5xx"));
        assertEquals(1, value(stats, outliers(b) + "ejections_overflow"));
        assertEquals(0, value(stats, outliers(b) + "ejections_enforced_total"));
        assertEquals("B", fresh(proxy, target).body(), "the last upstream keeps its traffic");
        assertEquals(6, bHits.get());
        assertEquals(5, aHits.get());
    }

    @Test
    void envoysDefaultPercentEjectsNoneOfTwoUnlessOneMayAlwaysBe() {
        AtomicInteger aHits = new AtomicInteger();
        HttpServer a = server(new AtomicInteger(500), aHits, "A");
        HttpServer b = server(new AtomicInteger(200), new AtomicInteger(), "B");
        HttpServer origin = server(new AtomicInteger(200), new AtomicInteger(), "origin");
        ChainedProxyManager route = ChainTestSupport.always(ChainTestSupport.http(address(a)),
                ChainTestSupport.http(address(b)));
        String target = url(origin, "/");
        // Envoy's 10%: one of two is 50%, over it.
        HttpProxyServer strict = start(TestBootstrap.bootstrap().withChainProxyManager(route)
                .withOutlierDetection(OutlierDetection.defaults()));
        for (int i = 0; i < 6; i++) assertEquals("A", fresh(strict, target).body());
        assertEquals(1, value(stats, outliers(a) + "ejections_overflow"));
        assertEquals(0, value(stats, outliers(a) + "ejections_enforced_total"));
        strict.abort();

        // always_eject_one_host: the first of a route may go whatever the percentage.
        // (Stats of its own: the same cluster names as the first proxy's.)
        HttpProxyServer lenient = proxies.start(TestBootstrap.bootstrap().withChainProxyManager(route)
                .withOutlierDetection(OutlierDetection.builder().alwaysEjectOneHost(true).build()));
        OutlierDetectionProbe.clock(lenient, now::get);
        aHits.set(0);
        for (int i = 0; i < 5; i++) assertEquals("A", fresh(lenient, target).body());
        assertEquals("B", fresh(lenient, target).body());
        assertEquals(5, aHits.get());
    }

    @Test
    void anEjectedServerIsAnswered503WithUhWithoutBeingAsked() {
        AtomicInteger status = new AtomicInteger(503);
        AtomicInteger hits = new AtomicInteger();
        HttpServer origin = server(status, hits, "down");
        HttpServer other = server(new AtomicInteger(200), new AtomicInteger(), "other");
        // A server reached directly is the whole of its route: only 100% lets it be ejected.
        HttpProxyServer proxy = start(TestBootstrap.bootstrap()
                .withOutlierDetection(OutlierDetection.builder().maxEjectionPercent(100).build()));
        String target = url(origin, "/");
        HttpClient client = client(proxy);
        for (int i = 0; i < 5; i++) assertEquals("down", TestSupport.get(client, target).body());
        assertEquals(1, value(stats, "cluster.direct.outlier_detection.ejections_active"));

        // (A record is made once its response is written, which may be after the client read it:
        // the five answers' records are all in before the refused request's is looked for.)
        TestSupport.eventually("the five answers' records",
                () -> flows.records.stream().filter(r -> r.responseCode() == 503).count() == 5);
        int before = flows.records.size();
        long start = System.nanoTime();
        HttpResponse<String> refused = TestSupport.get(client, target);
        long took = System.nanoTime() - start;
        assertEquals(503, refused.statusCode());
        assertTrue(refused.body().contains("no healthy upstream"), refused.body());
        assertTrue(took < TimeUnit.SECONDS.toNanos(2), "answered after " + took / MILLI + " ms");
        assertEquals(5, hits.get(), "the ejected server was not asked");
        FlowRecord record = flows.await("the refused request's record",
                r -> flows.records.indexOf(r) >= before && r.responseCode() == 503);
        assertTrue(record.responseFlags().contains(ResponseFlag.NO_HEALTHY_UPSTREAM), record.toString());
        assertEquals("proxy_failure:no_healthy_upstream", record.responseCodeDetails(), record.toString());
        // Another host:port is another upstream.
        assertEquals("other", TestSupport.get(client, url(other, "/")).body());

        now.addAndGet(BASE);
        status.set(200);
        assertEquals("down", TestSupport.get(client, target).body());
        assertEquals(6, hits.get());
        assertEquals(0, value(stats, "cluster.direct.outlier_detection.ejections_active"));
    }

    @Test
    void connectionFailuresEjectAChainedProxyThatFailoverThenSkipsForRequestsAndTunnels() throws Exception {
        try (Socket refusing = TestSupport.refusingPort()) {
            HttpServer origin = server(new AtomicInteger(200), new AtomicInteger(), "origin");
            HttpProxyServer live = proxies.start(TestBootstrap.bootstrap());
            ChainedProxy dead = ChainTestSupport.http(new InetSocketAddress("127.0.0.1", refusing.getLocalPort()));
            HttpProxyServer proxy = start(TestBootstrap.bootstrap()
                    .withChainProxyManager(ChainTestSupport.always(dead,
                            ChainTestSupport.http(new InetSocketAddress("127.0.0.1", live.getListenAddress().getPort()))))
                    .withOutlierDetection(OutlierDetection.builder().maxEjectionPercent(50).build()));
            String failover = "cluster.127_0_0_1_" + refusing.getLocalPort() + ".failover";
            String target = url(origin, "/");
            // Each request fails over from the dead proxy to the live one.
            for (int i = 0; i < 3; i++) assertEquals("origin", fresh(proxy, target).body());
            // So does each CONNECT.
            String hostAndPort = "127.0.0.1:" + origin.getAddress().getPort();
            for (int i = 0; i < 2; i++) assertEquals(200, connectStatus(proxy, hostAndPort));
            assertEquals(5, value(stats, failover));
            assertTrue(OutlierDetectionProbe.ejected(proxy, dead, hostAndPort));
            assertEquals(1, value(stats, "cluster.127_0_0_1_" + refusing.getLocalPort()
                    + ".outlier_detection.ejections_enforced_total"));

            // Ejected, it is not tried at all.
            assertEquals("origin", fresh(proxy, target).body());
            assertEquals(200, connectStatus(proxy, hostAndPort));
            assertEquals(5, value(stats, failover), "the dead proxy was passed over");
        }
    }

    @Test
    void aServerThatClosesBeforeItsResponseHeadCountsAsFailing() throws Exception {
        AtomicInteger accepted = new AtomicInteger();
        // Reads the request head, then closes without a word.
        try (TestSupport.RawServer closing = TestSupport.rawServer(socket -> {
            accepted.incrementAndGet();
            TestSupport.readUntil(socket.getInputStream(), "\r\n\r\n");
        })) {
            HttpProxyServer proxy = start(TestBootstrap.bootstrap()
                    .withOutlierDetection(OutlierDetection.builder().maxEjectionPercent(100).build()));
            String target = "http://127.0.0.1:" + closing.port() + "/";
            for (int i = 0; i < 5; i++) assertEquals(502, fresh(proxy, target).statusCode());
            // A reset counts as a 503: a gateway failure (detected, not enforced) and a 5xx (enforced).
            assertEquals(1, value(stats, "cluster.direct.outlier_detection.ejections_detected_consecutive_gateway_failure"));
            assertEquals(1, value(stats, "cluster.direct.outlier_detection.ejections_enforced_consecutive_5xx"));
            HttpResponse<String> refused = fresh(proxy, target);
            assertEquals(503, refused.statusCode());
            assertEquals(5, accepted.get(), "the ejected server was not asked");
        }
    }

    @Test
    void aServersFailedTlsHandshakeThroughAChainedProxyDoesNotCountAgainstTheProxy() {
        CertificateAuthority proxyCa = CertificateAuthority.generate("Outlier Proxy CA");
        CertificateAuthority trusted = CertificateAuthority.generate("Outlier Trusted CA");
        CertificateAuthority untrusted = CertificateAuthority.generate("Outlier Untrusted CA");
        // A server whose certificate the intercepting proxy does not trust: every handshake with it fails.
        HttpsServer origin = TestSupport.httpsOrigin(untrusted.serverContext("127.0.0.1"),
                TestSupport.fixed(200, "origin"));
        servers.add(origin);
        String target = "https://127.0.0.1:" + origin.getAddress().getPort() + "/";
        String hostAndPort = "127.0.0.1:" + origin.getAddress().getPort();
        HttpProxyServer a = proxies.start(TestBootstrap.bootstrap());
        HttpProxyServer b = proxies.start(TestBootstrap.bootstrap());
        ChainedProxy viaA = ChainTestSupport.http(new InetSocketAddress("127.0.0.1", a.getListenAddress().getPort()));
        ChainedProxy viaB = ChainTestSupport.http(new InetSocketAddress("127.0.0.1", b.getListenAddress().getPort()));
        HttpProxyServer proxy = start(TestBootstrap.bootstrap()
                .withChainProxyManager(ChainTestSupport.always(viaA, viaB))
                .withManInTheMiddle(new CertificateAuthorityMitmManager(proxyCa, trusted.clientContext()))
                .withOutlierDetection(OutlierDetection.builder().maxEjectionPercent(50).build()));
        HttpClient client = TestSupport.client(proxy, proxyCa.clientContext());
        clients.add(client);

        // Each tunnel through A, then B, works; the server's handshake in it fails. Not the proxies' doing.
        for (int i = 0; i < 6; i++) assertEquals(502, TestSupport.get(client, target).statusCode(), "request " + i);
        assertFalse(OutlierDetectionProbe.ejected(proxy, viaA, hostAndPort), "A ejected");
        assertFalse(OutlierDetectionProbe.ejected(proxy, viaB, hostAndPort), "B ejected");
        String statA = "cluster.127_0_0_1_" + a.getListenAddress().getPort() + ".outlier_detection.";
        assertEquals(0, value(stats, statA + "ejections_detected_consecutive_gateway_failure"));
        assertEquals(0, value(stats, statA + "ejections_detected_consecutive_5xx"));

        // Reached directly, the server's failed handshakes are its own, and count.
        // (Stats of its own, as the stats above are the first proxy's.)
        HttpProxyServer direct = proxies.start(TestBootstrap.bootstrap()
                .withManInTheMiddle(new CertificateAuthorityMitmManager(proxyCa, trusted.clientContext()))
                .withOutlierDetection(OutlierDetection.builder().maxEjectionPercent(100).build()));
        OutlierDetectionProbe.clock(direct, now::get);
        HttpClient directClient = TestSupport.client(direct, proxyCa.clientContext());
        clients.add(directClient);
        for (int i = 0; i < 5; i++) assertEquals(502, TestSupport.get(directClient, target).statusCode());
        assertTrue(OutlierDetectionProbe.ejected(direct, null, hostAndPort));
        assertEquals(503, TestSupport.get(directClient, target).statusCode());
    }

    @Test
    void soItDoesNotWhenTheServersHandshakeRunsBeforeTheConnectIsAnswered() throws Exception {
        CertificateAuthority proxyCa = CertificateAuthority.generate("Outlier Eager Proxy CA");
        CertificateAuthority trusted = CertificateAuthority.generate("Outlier Eager Trusted CA");
        CertificateAuthority untrusted = CertificateAuthority.generate("Outlier Eager Untrusted CA");
        HttpsServer origin = TestSupport.httpsOrigin(untrusted.serverContext("127.0.0.1"),
                TestSupport.fixed(200, "origin"));
        servers.add(origin);
        String hostAndPort = "127.0.0.1:" + origin.getAddress().getPort();
        HttpProxyServer a = proxies.start(TestBootstrap.bootstrap());
        HttpProxyServer b = proxies.start(TestBootstrap.bootstrap());
        ChainedProxy viaA = ChainTestSupport.http(new InetSocketAddress("127.0.0.1", a.getListenAddress().getPort()));
        ChainedProxy viaB = ChainTestSupport.http(new InetSocketAddress("127.0.0.1", b.getListenAddress().getPort()));
        HttpProxyServer proxy = start(TestBootstrap.bootstrap()
                .onAllProtocols(p -> p.mitmServerHandshake(MitmServerHandshake.EAGER))
                .withChainProxyManager(ChainTestSupport.always(viaA, viaB))
                .withManInTheMiddle(new CertificateAuthorityMitmManager(proxyCa, trusted.clientContext()))
                .withOutlierDetection(OutlierDetection.builder().maxEjectionPercent(50).build()));
        // The CONNECT is answered with the failed handshake's 502, each time after A and then B were tried.
        for (int i = 0; i < 6; i++) assertEquals(502, connectStatus(proxy, hostAndPort), "CONNECT " + i);
        assertFalse(OutlierDetectionProbe.ejected(proxy, viaA, hostAndPort), "A ejected");
        assertFalse(OutlierDetectionProbe.ejected(proxy, viaB, hostAndPort), "B ejected");
        assertEquals(6, value(stats, "cluster.127_0_0_1_" + a.getListenAddress().getPort() + ".failover"));
    }

    @Test
    void aRetryAfterTheFailureThatEjectsGoesToTheNextUpstream() {
        AtomicInteger aHits = new AtomicInteger();
        HttpServer a = server(new AtomicInteger(502), aHits, "A");
        HttpServer b = server(new AtomicInteger(200), new AtomicInteger(), "B");
        HttpServer origin = server(new AtomicInteger(200), new AtomicInteger(), "origin");
        HttpProxyServer proxy = start(TestBootstrap.bootstrap()
                .withChainProxyManager(ChainTestSupport.always(ChainTestSupport.http(address(a)),
                        ChainTestSupport.http(address(b))))
                .withRetryPolicy(RetryPolicy.builder().retryOn(RetryPolicy.RetryOn.FIVE_XX).numRetries(1)
                        .backoff(RetryBackoff.none()).build())
                .withOutlierDetection(OutlierDetection.builder().maxEjectionPercent(50).build()));
        String target = url(origin, "/");
        // Each request tries A twice (the retry goes the same route) until A is ejected.
        assertEquals(502, fresh(proxy, target).statusCode());
        assertEquals(502, fresh(proxy, target).statusCode());
        assertEquals(4, aHits.get());
        // The fifth failure ejects A; the retry it causes goes to B.
        HttpResponse<String> third = fresh(proxy, target);
        assertEquals(200, third.statusCode());
        assertEquals("B", third.body());
        assertEquals(5, aHits.get());
    }

    @Test
    void aPooledConnectionToAnEjectedProxyIsNotReused() {
        AtomicInteger aHits = new AtomicInteger();
        HttpServer a = server(new AtomicInteger(502), aHits, "A");
        HttpServer b = server(new AtomicInteger(200), new AtomicInteger(), "B");
        HttpServer origin = server(new AtomicInteger(200), new AtomicInteger(), "origin");
        HttpProxyServer proxy = start(TestBootstrap.bootstrap().withSharedServerConnectionPool(true)
                .withChainProxyManager(ChainTestSupport.always(ChainTestSupport.http(address(a)),
                        ChainTestSupport.http(address(b))))
                .withOutlierDetection(OutlierDetection.builder().maxEjectionPercent(50).build()));
        String target = url(origin, "/");
        for (int i = 0; i < 5; i++) assertEquals("A", fresh(proxy, target).body());
        // The pool holds an idle connection to A, which it would lease for A's route: B's is leased instead.
        assertEquals("B", fresh(proxy, target).body());
        assertEquals("B", fresh(proxy, target).body());
        assertEquals(5, aHits.get());
    }

    @Test
    void offUnlessConfigured() {
        AtomicInteger aHits = new AtomicInteger();
        HttpServer a = server(new AtomicInteger(502), aHits, "A");
        HttpServer b = server(new AtomicInteger(200), new AtomicInteger(), "B");
        HttpServer origin = server(new AtomicInteger(200), new AtomicInteger(), "origin");
        HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap().withStats(stats).withChainProxyManager(
                ChainTestSupport.always(ChainTestSupport.http(address(a)), ChainTestSupport.http(address(b)))));
        assertFalse(OutlierDetectionProbe.enabled(proxy));
        for (int i = 0; i < 12; i++) assertEquals("A", fresh(proxy, url(origin, "/")).body());
        assertEquals(12, aHits.get());
        assertNull(stats.get(outliers(a) + "ejections_enforced_total"), "no outlier stats without outlier detection");
        assertNull(TestBootstrap.bootstrap().getOutlierDetection());
    }

    @Test
    void theAdminListenerShowsTheSettings() throws Exception {
        HttpProxyServer proxy = start(TestBootstrap.bootstrap().withAdmin(new InetSocketAddress(TestSupport.LOOPBACK, 0))
                .withOutlierDetection(OutlierDetection.builder().consecutive5xx(3).baseEjectionTime(Duration.ofSeconds(5))
                        .build()));
        Map<?, ?> dump = (Map<?, ?>) AdminTest.Json.parse(admin(proxy, "/config_dump"));
        Map<?, ?> bootstrap = (Map<?, ?>) ((Map<?, ?>) ((List<?>) dump.get("configs")).get(0)).get("bootstrap");
        Map<?, ?> outlier = (Map<?, ?>) bootstrap.get("outlier_detection");
        assertEquals(3L, ((Number) outlier.get("consecutive_5xx")).longValue());
        assertEquals("PT5S", outlier.get("base_ejection_time"));
        assertEquals("PT5M", outlier.get("max_ejection_time"));
        assertEquals(10L, ((Number) outlier.get("max_ejection_percent")).longValue());

        HttpProxyServer without = proxies.start(TestBootstrap.bootstrap().withAdmin(new InetSocketAddress(TestSupport.LOOPBACK, 0)));
        Map<?, ?> none = (Map<?, ?>) AdminTest.Json.parse(admin(without, "/config_dump"));
        Map<?, ?> noneBootstrap = (Map<?, ?>) ((Map<?, ?>) ((List<?>) none.get("configs")).get(0)).get("bootstrap");
        assertTrue(noneBootstrap.containsKey("outlier_detection"));
        assertNull(noneBootstrap.get("outlier_detection"));
    }

    @Test
    void theSettingsParseValidateAndRoundTrip() {
        OutlierDetection d = OutlierDetection.defaults();
        assertEquals(5, d.consecutive5xx());
        assertEquals(5, d.consecutiveGatewayFailure());
        assertEquals(100, d.enforcingConsecutive5xx());
        assertEquals(0, d.enforcingConsecutiveGatewayFailure());
        assertEquals(Duration.ofSeconds(30), d.baseEjectionTime());
        assertEquals(Duration.ofSeconds(300), d.maxEjectionTime());
        assertEquals(Duration.ofSeconds(10), d.interval());
        assertEquals(10, d.maxEjectionPercent());
        assertFalse(d.alwaysEjectOneHost());
        assertEquals(d, OutlierDetection.parse(""));
        assertEquals(d, OutlierDetection.parse(" default "));

        OutlierDetection p = OutlierDetection.parse("consecutive_5xx=3, base_ejection_time=1500,max_ejection_percent=50,"
                + "consecutive_gateway_failure=0,enforcing_consecutive_gateway_failure=100,interval=2000,"
                + "max_ejection_time=60000,always_eject_one_host=true,enforcing_consecutive_5xx=80");
        assertEquals(3, p.consecutive5xx());
        assertEquals(Duration.ofMillis(1500), p.baseEjectionTime());
        assertEquals(50, p.maxEjectionPercent());
        assertEquals(0, p.consecutiveGatewayFailure());
        assertEquals(100, p.enforcingConsecutiveGatewayFailure());
        assertEquals(80, p.enforcingConsecutive5xx());
        assertEquals(Duration.ofSeconds(2), p.interval());
        assertEquals(Duration.ofSeconds(60), p.maxEjectionTime());
        assertTrue(p.alwaysEjectOneHost());
        assertEquals(p, OutlierDetection.parse(p.spec()));
        assertEquals(p, p.toBuilder().build());
        assertEquals(p.hashCode(), p.toBuilder().build().hashCode());
        assertTrue(p.toString().startsWith("OutlierDetection[consecutive_5xx=3, "), p.toString());

        // Envoy's max_ejection_time: 300 s, or the base time when that is longer; never shorter than it when set.
        assertEquals(Duration.ofSeconds(400),
                OutlierDetection.builder().baseEjectionTime(Duration.ofSeconds(400)).build().maxEjectionTime());
        assertEquals(Duration.ofSeconds(400),
                d.toBuilder().baseEjectionTime(Duration.ofSeconds(400)).build().maxEjectionTime());
        assertThrows(IllegalArgumentException.class, () -> OutlierDetection.parse("base_ejection_time=5000,max_ejection_time=1000"));

        assertThrows(IllegalArgumentException.class, () -> OutlierDetection.parse("consecutive_5xxx=3"));
        assertThrows(IllegalArgumentException.class, () -> OutlierDetection.parse("consecutive_5xx"));
        assertThrows(IllegalArgumentException.class, () -> OutlierDetection.parse("consecutive_5xx=-1"));
        assertThrows(IllegalArgumentException.class, () -> OutlierDetection.parse("consecutive_5xx=many"));
        assertThrows(IllegalArgumentException.class, () -> OutlierDetection.parse("max_ejection_percent=101"));
        assertThrows(IllegalArgumentException.class, () -> OutlierDetection.parse("enforcing_consecutive_5xx=101"));
        assertThrows(IllegalArgumentException.class, () -> OutlierDetection.parse("base_ejection_time=0"));
        assertThrows(IllegalArgumentException.class, () -> OutlierDetection.parse("interval=0"));
        // (No longer than a quarter of a time in nanoseconds, about 73 years: the detector adds them.)
        assertThrows(IllegalArgumentException.class,
                () -> OutlierDetection.builder().interval(Duration.ofSeconds(Long.MAX_VALUE)));
        IllegalArgumentException tooLong = assertThrows(IllegalArgumentException.class,
                () -> OutlierDetection.builder().baseEjectionTime(Duration.ofNanos(Long.MAX_VALUE / 4).plusNanos(1)));
        assertTrue(tooLong.getMessage().contains("at most 2305843009213 ms"), tooLong.getMessage());
        OutlierDetection.builder().interval(Duration.ofNanos(Long.MAX_VALUE / 4));
        assertThrows(IllegalArgumentException.class, () -> OutlierDetection.builder().interval(Duration.ofNanos(-1)));
        assertThrows(IllegalArgumentException.class, () -> OutlierDetection.parse("always_eject_one_host=yes"));
        assertThrows(NullPointerException.class, () -> OutlierDetection.builder().baseEjectionTime(null));
    }

    @Test
    void theLauncherFlagAndThePropertySetIt(@TempDir Path dir) throws Exception {
        assertNull(fromArgs().getOutlierDetection(), "off unless set");
        assertEquals(OutlierDetection.builder().consecutive5xx(7).baseEjectionTime(Duration.ofMillis(2500)).build(),
                fromArgs("--outlier-detection", "consecutive_5xx=7,base_ejection_time=2500").getOutlierDetection());
        assertEquals(OutlierDetection.defaults(), fromArgs("--outlier-detection", "default").getOutlierDetection());
        assertNull(fromArgs("--outlier-detection", "default", "--outlier-detection", "off").getOutlierDetection());
        assertThrows(IllegalArgumentException.class, () -> fromArgs("--outlier-detection", "consecutive_5xx=x"));

        Path config = dir.resolve("proxy.properties");
        Files.writeString(config, "outlier_detection = consecutive_5xx=2,max_ejection_percent=100\n");
        assertEquals(OutlierDetection.builder().consecutive5xx(2).maxEjectionPercent(100).build(),
                TestBootstrap.bootstrapFromFile(config).getOutlierDetection());
        Files.writeString(config, "outlier_detection = off\n");
        assertNull(TestBootstrap.bootstrapFromFile(config).getOutlierDetection());
    }

    private static HttpProxyServerBootstrap fromArgs(String... args) {
        try {
            return Launcher.parse(args, new PrintStream(OutputStream.nullOutputStream(), true, StandardCharsets.UTF_8))
                    .bootstrap();
        } catch (IOException e) {
            throw new java.io.UncheckedIOException(e);
        }
    }

    /** The status of the proxy's answer to a {@code CONNECT} to {@code target}, on a connection of its own. */
    private static int connectStatus(HttpProxyServer proxy, String target) throws IOException {
        try (Socket s = new Socket()) {
            s.connect(proxy.getListenAddress(), 10_000);
            s.setSoTimeout(15_000);
            TestSupport.write(s.getOutputStream(), "CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\n\r\n");
            InputStream in = s.getInputStream();
            String head = TestSupport.readUntil(in, "\r\n\r\n");
            return Integer.parseInt(head.split(" ", 3)[1]);
        }
    }

    private static String admin(HttpProxyServer proxy, String path) throws Exception {
        try (HttpClient http = HttpClient.newHttpClient()) {
            return http.send(HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + proxy.getAdminAddress().getPort()
                    + path)).timeout(Duration.ofSeconds(15)).build(), HttpResponse.BodyHandlers.ofString()).body();
        }
    }
}

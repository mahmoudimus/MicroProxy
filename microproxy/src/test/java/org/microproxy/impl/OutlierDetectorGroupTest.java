package org.microproxy.impl;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.InetSocketAddress;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;
import org.junit.jupiter.api.Test;
import org.microproxy.ChainedProxy;
import org.microproxy.OutlierDetection;

/**
 * {@link OutlierDetector}'s success-rate and failure-percentage detection, by a clock the test
 * moves: an upstream judged next to the others of its group once an interval is over, the
 * minimums it takes, the standard deviation's factor, enforcement, a stale interval, {@code
 * max_ejection_percent}, an upstream in two groups, chained proxies' groups, and an interval
 * judged once by threads that end it together.
 */
class OutlierDetectorGroupTest {

    private static final long SECOND = TimeUnit.SECONDS.toNanos(1);
    private static final List<String> FIVE = List.of("e0:80", "e1:80", "e2:80", "e3:80", "e4:80");

    private final AtomicLong now = new AtomicLong(TimeUnit.DAYS.toNanos(1));
    private final List<String> events = Collections.synchronizedList(new ArrayList<>());

    private OutlierDetector detector(OutlierDetection config) {
        OutlierDetector d = new OutlierDetector(config, (proxy, host) -> proxy == null ? "direct" : "proxy",
                (proxy, host) -> new OutlierDetector.Counters() {
                    @Override
                    public void detected(OutlierDetector.Type type) {
                        events.add("detected " + type.statName + " " + (proxy == null ? host : "proxy"));
                    }

                    @Override
                    public void enforced(OutlierDetector.Type type) {
                        events.add("enforced " + type.statName + " " + (proxy == null ? host : "proxy"));
                    }

                    @Override
                    public void overflow() {
                        events.add("overflow");
                    }
                });
        d.clock(now::get);
        return d;
    }

    /** Success rate alone, on groups of five with ten requests each, every outlier ejected. */
    private static OutlierDetection.Builder successRate() {
        return OutlierDetection.builder().consecutive5xx(0).consecutiveGatewayFailure(0).maxEjectionPercent(100)
                .successRateRequestVolume(10).enforcingFailurePercentage(0).failurePercentageRequestVolume(1_000_000);
    }

    /** {@code requests} results of {@code endpoint} in {@code group}, the first {@code failures} of them {@code 503}s. */
    private static void results(OutlierDetector d, List<String> group, String endpoint, int requests, int failures) {
        for (int i = 0; i < requests; i++) d.result(null, endpoint, i < failures ? 503 : 200, null, group);
    }

    /** Ten requests for each of {@link #FIVE}, {@code failures} of {@code e0}'s failing. */
    private static void interval(OutlierDetector d, int failures) {
        results(d, FIVE, "e0:80", 10, failures);
        for (String e : FIVE.subList(1, 5)) results(d, FIVE, e, 10, 0);
    }

    @Test
    void anUpstreamFarBelowItsGroupsSuccessRateIsEjectedOnceTheIntervalIsOver() {
        OutlierDetector d = detector(successRate().build());
        // Rates 50, 100, 100, 100, 100: mean 90, deviation 20, so below 90 - 1.9 * 20 = 52.
        interval(d, 5);
        assertFalse(d.ejected(null, "e0:80"), "judged once the interval is over");
        assertEquals(List.of(), events);
        now.addAndGet(10 * SECOND);
        d.result(null, "e1:80", 200, null, FIVE);
        assertTrue(d.ejected(null, "e0:80"));
        assertEquals(List.of("detected success_rate e0:80", "enforced success_rate e0:80"), events);
        for (String e : FIVE.subList(1, 5)) assertFalse(d.ejected(null, e));
        assertEquals(1, d.group(FIVE).judged());
    }

    @Test
    void theStandardDeviationsFactorDecides() {
        // A factor of 2.1: below 90 - 2.1 * 20 = 48; 50 is not.
        OutlierDetector d = detector(successRate().successRateStdevFactor(2100).build());
        interval(d, 5);
        now.addAndGet(10 * SECOND);
        d.result(null, "e1:80", 200, null, FIVE);
        assertFalse(d.ejected(null, "e0:80"));
        assertEquals(List.of(), events);
    }

    @Test
    void tooFewUpstreamsOrRequestsAreNotJudged() {
        // (A factor of 1: with four upstreams, e0 would be an outlier, 0 below 75 - 43.3.)
        OutlierDetector d = detector(successRate().successRateStdevFactor(1000).build());
        // e4 has nine requests: four upstreams have the volume, five are needed.
        results(d, FIVE, "e0:80", 10, 10);
        for (String e : FIVE.subList(1, 4)) results(d, FIVE, e, 10, 0);
        results(d, FIVE, "e4:80", 9, 0);
        now.addAndGet(10 * SECOND);
        d.result(null, "e1:80", 200, null, FIVE);
        assertFalse(d.ejected(null, "e0:80"));
        // Four endpoints: a group too small to count.
        List<String> four = FIVE.subList(0, 4);
        for (String e : four) results(d, four, e, 10, e.equals("e0:80") ? 10 : 0);
        assertEquals(null, d.group(four));
        assertEquals(List.of(), events);
    }

    @Test
    void anIntervalJudgedAnIntervalAfterItsEndIsDropped() {
        OutlierDetector d = detector(successRate().build());
        interval(d, 10);
        now.addAndGet(20 * SECOND);
        d.result(null, "e1:80", 200, null, FIVE);
        assertFalse(d.ejected(null, "e0:80"));
        assertEquals(0, d.group(FIVE).judged());
        assertEquals(List.of(), events);
        // The next interval starts then, and is judged.
        interval(d, 10);
        now.addAndGet(10 * SECOND);
        d.result(null, "e1:80", 200, null, FIVE);
        assertTrue(d.ejected(null, "e0:80"));
    }

    @Test
    void failurePercentageIsDetectedAndEjectsOnlyWhenEnforced() {
        OutlierDetection.Builder fp = OutlierDetection.builder().consecutive5xx(0).consecutiveGatewayFailure(0)
                .maxEjectionPercent(100).successRateRequestVolume(1_000_000).failurePercentageRequestVolume(10)
                .failurePercentageThreshold(50);
        OutlierDetector counted = detector(fp.build());
        // e0 fails 5 of 10 (50%, at the threshold), e1 4 of 10.
        results(counted, FIVE, "e0:80", 10, 5);
        results(counted, FIVE, "e1:80", 10, 4);
        for (String e : FIVE.subList(2, 5)) results(counted, FIVE, e, 10, 0);
        now.addAndGet(10 * SECOND);
        counted.result(null, "e2:80", 200, null, FIVE);
        assertEquals(List.of("detected failure_percentage e0:80"), events, "enforcing_failure_percentage is 0 by default");
        assertFalse(counted.ejected(null, "e0:80"));

        events.clear();
        OutlierDetector enforced = detector(fp.enforcingFailurePercentage(100).build());
        results(enforced, FIVE, "e0:80", 10, 5);
        results(enforced, FIVE, "e1:80", 10, 4);
        for (String e : FIVE.subList(2, 5)) results(enforced, FIVE, e, 10, 0);
        now.addAndGet(10 * SECOND);
        enforced.result(null, "e2:80", 200, null, FIVE);
        assertEquals(List.of("detected failure_percentage e0:80", "enforced failure_percentage e0:80"), events);
        assertTrue(enforced.ejected(null, "e0:80"));
        assertFalse(enforced.ejected(null, "e1:80"));
    }

    @Test
    void failurePercentageNeedsItsMinimumOfUpstreams() {
        OutlierDetector d = detector(OutlierDetection.builder().consecutive5xx(0).consecutiveGatewayFailure(0)
                .maxEjectionPercent(100).successRateRequestVolume(1_000_000).failurePercentageRequestVolume(10)
                .enforcingFailurePercentage(100).build());
        // e4 has nine requests: four upstreams have the volume, five are needed.
        results(d, FIVE, "e0:80", 10, 10);
        for (String e : FIVE.subList(1, 4)) results(d, FIVE, e, 10, 0);
        results(d, FIVE, "e4:80", 9, 0);
        now.addAndGet(10 * SECOND);
        d.result(null, "e1:80", 200, null, FIVE);
        assertFalse(d.ejected(null, "e0:80"));
        assertEquals(List.of(), events);
    }

    @Test
    void maxEjectionPercentIsOfTheGroup() {
        // 10% of five: none may go.
        OutlierDetector d = detector(successRate().maxEjectionPercent(10).build());
        interval(d, 10);
        now.addAndGet(10 * SECOND);
        d.result(null, "e1:80", 200, null, FIVE);
        assertFalse(d.ejected(null, "e0:80"));
        assertEquals(List.of("detected success_rate e0:80", "overflow"), events);
        // 20% of five: one may go, as one of the group's five.
        events.clear();
        OutlierDetector one = detector(successRate().maxEjectionPercent(20).build());
        interval(one, 10);
        now.addAndGet(10 * SECOND);
        one.result(null, "e1:80", 200, null, FIVE);
        assertTrue(one.ejected(null, "e0:80"));
        assertEquals(List.of("detected success_rate e0:80", "enforced success_rate e0:80"), events);
    }

    @Test
    void anUpstreamInTwoGroupsIsCountedInEachApartAndEjectedFromBoth() {
        OutlierDetector d = detector(successRate().build());
        List<String> other = List.of("e0:80", "f1:80", "f2:80", "f3:80", "f4:80");
        // e0 fails in FIVE only; in the other group it does as well as the rest.
        interval(d, 10);
        for (String e : other) results(d, other, e, 10, 0);
        OutlierDetector.Group g = d.group(other);
        assertEquals(10, g.requests.get(0));
        assertEquals(0, g.failures.get(0));
        now.addAndGet(10 * SECOND);
        d.result(null, "f1:80", 200, null, other);
        assertEquals(List.of(), events, "nothing to eject in the other group");
        d.result(null, "e1:80", 200, null, FIVE);
        assertTrue(d.ejected(null, "e0:80"), "ejected by its own address, whatever group");
        // An ejected upstream's results are not counted.
        d.result(null, "e0:80", 503, null, other);
        assertEquals(0, g.failures.get(0));
    }

    @Test
    void aChainedProxyIsJudgedNextToTheOtherRoutesItWasGiven() {
        OutlierDetector d = detector(successRate().build());
        List<ChainedProxy> routes = new ArrayList<>();
        for (int port = 3128; port < 3133; port++) {
            InetSocketAddress address = new InetSocketAddress("127.0.0.1", port);
            routes.add(() -> address);
        }
        for (ChainedProxy p : routes) {
            for (int i = 0; i < 10; i++) {
                d.result(p, "origin.example:80", p == routes.get(0) && i < 10 ? 502 : 200, () -> routes, List.of(),
                        d.routeGroup(routes));
            }
        }
        now.addAndGet(10 * SECOND);
        d.result(routes.get(1), "origin.example:80", 200, () -> routes, List.of(), d.routeGroup(routes));
        assertTrue(d.ejected(routes.get(0), "other.example:443"), "a chained proxy is ejected for every destination");
        assertFalse(d.ejected(routes.get(1), "origin.example:80"));
        // Without the routes given, no group: as before.
        d.result(routes.get(1), "origin.example:80", 200, () -> routes, List.of(), null);
        // The routes in another order: the same group.
        List<ChainedProxy> turned = new ArrayList<>(routes.subList(1, 5));
        turned.add(routes.get(0));
        d.result(routes.get(1), "origin.example:80", 200, () -> turned, List.of(), d.routeGroup(turned));
        List<String> keys = new ArrayList<>();
        for (ChainedProxy p : routes) keys.add(OutlierDetector.key(p, "origin.example:80"));
        keys.sort(null);
        OutlierDetector.Group group = d.group(keys);
        assertEquals(2, group.requests.get(group.index.get(OutlierDetector.key(routes.get(1), "origin.example:80"))));
    }

    /** The direct connection among the routes is another upstream for each destination: not in the group. */
    @Test
    void chainedProxiesAndADirectRouteMakeOneGroupForEveryDestination() {
        // (Four proxies: one with no success against three with all is below the mean less one deviation.)
        OutlierDetector d = detector(successRate().successRateMinimumHosts(4).successRateStdevFactor(1000).build());
        List<ChainedProxy> routes = new ArrayList<>();
        for (int port = 3128; port < 3132; port++) {
            InetSocketAddress address = new InetSocketAddress("127.0.0.1", port);
            routes.add(() -> address);
        }
        routes.add(org.microproxy.ChainedProxyAdapter.FALLBACK_TO_DIRECT_CONNECTION);
        OutlierDetector.RouteGroup group = d.routeGroup(routes);
        assertEquals(4, group.proxies().size());
        // Each request to a destination of its own, through each proxy in turn; the first fails.
        for (int i = 0; i < 40; i++) {
            ChainedProxy p = routes.get(i % 4);
            d.result(p, "d" + i + ".example:80", p == routes.get(0) ? 502 : 200, () -> routes, List.of(),
                    d.routeGroup(routes));
        }
        // The direct route's own results count in no group of the routes.
        d.result(null, "d0.example:80", 503, () -> routes, List.of(), d.routeGroup(routes));
        assertEquals(1, d.groups());
        now.addAndGet(10 * SECOND);
        d.result(routes.get(1), "d40.example:80", 200, () -> routes, List.of(), d.routeGroup(routes));
        assertTrue(d.ejected(routes.get(0), "d41.example:80"));
        for (int i = 1; i < 4; i++) assertFalse(d.ejected(routes.get(i), "d0.example:80"));
        assertEquals(1, d.groups());
    }

    /**
     * A group of routes is judged on the keys taken as the routes were given ({@link
     * OutlierDetector#routeGroup}): no chained proxy's address getter runs as results are counted
     * by connection (its key), the interval judged, or an upstream ejected; and one member whose
     * detection fails leaves the others' be.
     */
    @Test
    void aRouteGroupIsJudgedOnTheKeysTakenWithItsRoutes() {
        java.util.concurrent.atomic.AtomicInteger asked = new java.util.concurrent.atomic.AtomicInteger();
        List<ChainedProxy> routes = new ArrayList<>();
        for (int port = 3128; port < 3133; port++) {
            InetSocketAddress address = new InetSocketAddress("127.0.0.1", port);
            routes.add(() -> {
                asked.incrementAndGet();
                return address;
            });
        }
        OutlierDetection config = OutlierDetection.builder().consecutive5xx(0).consecutiveGatewayFailure(0)
                .maxEjectionPercent(100).successRateRequestVolume(1_000_000).failurePercentageRequestVolume(10)
                .failurePercentageThreshold(50).enforcingFailurePercentage(100).build();
        OutlierDetector.Counters counted = new OutlierDetector.Counters() {
            @Override
            public void detected(OutlierDetector.Type type) {
                events.add("detected");
            }

            @Override
            public void enforced(OutlierDetector.Type type) {
                events.add("enforced");
            }

            @Override
            public void overflow() {
                events.add("overflow");
            }
        };
        // (The first route's stats fail. They are found by the stand-in taken with its route, which
        // has its address: the route itself is not asked.)
        OutlierDetector d = new OutlierDetector(config, (proxy, host) -> "proxy", (proxy, host) -> {
            if (proxy.getChainedProxyAddress().getPort() == 3128) throw new IllegalStateException("no stats");
            return counted;
        });
        d.clock(now::get);
        OutlierDetector.RouteGroup group = d.routeGroup(routes);
        List<String> keys = new ArrayList<>();
        for (ChainedProxy p : routes) keys.add(OutlierDetector.key(p, "origin.example:80"));
        assertEquals(keys, group.keys(), "in the routes' order");
        int before = asked.get();
        // The first two fail every request; by connection, as a held one counts them.
        for (int r = 0; r < routes.size(); r++) {
            for (int i = 0; i < 10; i++) {
                d.result(keys.get(r), "origin.example:80", "proxy", counted, r < 2 ? 502 : 200, null, List.of(), group);
            }
        }
        now.addAndGet(10 * SECOND);
        d.result(keys.get(2), "origin.example:80", "proxy", counted, 200, null, List.of(), group);
        assertEquals(before, asked.get(), "no address getter ran");
        assertEquals(List.of("detected", "enforced"), events, "the second's detection, after the first's failed");
        assertFalse(d.ejected(routes.get(0), "origin.example:80"));
        assertTrue(d.ejected(routes.get(1), "origin.example:80"));
    }

    /**
     * A connection made through another spelling of a route ({@code localhost} for {@code
     * 127.0.0.1}) ejected under its own key: its later results are not counted in the group as
     * the route's, as no result of an ejected upstream is.
     */
    @Test
    void aResultUnderAnEjectedSpellingIsNotCountedInTheGroup() throws Exception {
        OutlierDetector d = detector(OutlierDetection.builder().consecutive5xx(1).consecutiveGatewayFailure(0)
                .maxEjectionPercent(100).successRateRequestVolume(1_000_000).build());
        List<ChainedProxy> routes = new ArrayList<>();
        for (int port = 3128; port < 3133; port++) {
            InetSocketAddress address = new InetSocketAddress("127.0.0.1", port);
            routes.add(() -> address);
        }
        InetSocketAddress named = new InetSocketAddress(
                java.net.InetAddress.getByAddress("localhost", new byte[] {127, 0, 0, 1}), 3128);
        ChainedProxy spelled = () -> named;
        String host = "origin.example:80";
        OutlierDetector.RouteGroup group = d.routeGroup(routes);
        String routeKey = group.keyOf(routes.get(0));
        String spelledKey = OutlierDetector.key(spelled, host);
        assertFalse(routeKey.equals(spelledKey), routeKey);
        OutlierDetector.Counters counted = new OutlierDetector.Counters() {
            @Override
            public void detected(OutlierDetector.Type type) {
                events.add("detected");
            }

            @Override
            public void enforced(OutlierDetector.Type type) {
                events.add("enforced");
            }

            @Override
            public void overflow() {
                events.add("overflow");
            }
        };
        d.result(spelledKey, host, "proxy", counted, 502, null, List.of(), group, routeKey);
        assertTrue(d.ejected(spelled, host), "ejected under its own key");
        assertFalse(d.ejected(routes.get(0), host));
        d.result(spelledKey, host, "proxy", counted, 502, null, List.of(), group, routeKey);
        List<String> keys = new ArrayList<>(group.keys());
        keys.sort(null);
        OutlierDetector.Group g = d.group(keys);
        assertEquals(1, g.requests.get(g.index.get(routeKey)), "only the result from before the ejection");
        assertEquals(1, g.failures.get(g.index.get(routeKey)));
    }

    /**
     * A failure reported by the route's chained proxy (a CONNECT refused, streams left
     * unprocessed) for an attempt on a connection made through another spelling of it, ejected
     * under its own key: not counted in the group while that key is ejected.
     */
    @Test
    void aProxysFailureOnAConnectionUnderAnEjectedSpellingIsNotCountedInTheGroup() throws Exception {
        OutlierDetector d = detector(OutlierDetection.builder().consecutive5xx(2).consecutiveGatewayFailure(0)
                .maxEjectionPercent(100).successRateRequestVolume(1_000_000).build());
        List<ChainedProxy> routes = new ArrayList<>();
        for (int port = 3128; port < 3133; port++) {
            InetSocketAddress address = new InetSocketAddress("127.0.0.1", port);
            routes.add(() -> address);
        }
        InetSocketAddress named = new InetSocketAddress(
                java.net.InetAddress.getByAddress("localhost", new byte[] {127, 0, 0, 1}), 3128);
        String host = "origin.example:80";
        OutlierDetector.RouteGroup group = d.routeGroup(routes);
        String routeKey = group.keyOf(routes.get(0));
        String spelledKey = OutlierDetector.key(() -> named, host);
        OutlierDetector.Counters counted = new OutlierDetector.Counters() {
            @Override
            public void detected(OutlierDetector.Type type) {}

            @Override
            public void enforced(OutlierDetector.Type type) {}

            @Override
            public void overflow() {}
        };
        // Two failures on the connection made through localhost: ejected under its key.
        for (int i = 0; i < 2; i++) {
            d.result(spelledKey, host, "proxy", counted, 502, null, List.of(), group, routeKey);
        }
        assertTrue(d.ejected(() -> named, host));
        List<String> keys = new ArrayList<>(group.keys());
        keys.sort(null);
        OutlierDetector.Group g = d.group(keys);
        int member = g.index.get(routeKey);
        assertEquals(2, g.requests.get(member));
        // The proxy's failure for an attempt on that connection: not counted in the group.
        d.result(routes.get(0), host, 503, () -> routes, List.of(), group, spelledKey);
        assertEquals(2, g.requests.get(member));
        // Without the connection's key it would be.
        d.result(routes.get(0), host, 503, () -> routes, List.of(), group);
        assertEquals(3, g.requests.get(member));
    }

    @Test
    void aProxyWhoseAddressFailsLeavesItsRoutesInNoGroup() {
        OutlierDetector d = detector(successRate().build());
        List<ChainedProxy> routes = new ArrayList<>();
        for (int port = 3128; port < 3132; port++) {
            InetSocketAddress address = new InetSocketAddress("127.0.0.1", port);
            routes.add(() -> address);
        }
        routes.add(() -> {
            throw new IllegalStateException("no address");
        });
        assertNull(d.routeGroup(routes));
        d.result(routes.get(0), "origin.example:80", 200, () -> routes, List.of(), d.routeGroup(routes));
        assertEquals(0, d.groups());
        // Too few proxies once the direct route is left out: none either.
        List<ChainedProxy> four = new ArrayList<>(routes.subList(0, 4));
        four.add(org.microproxy.ChainedProxyAdapter.FALLBACK_TO_DIRECT_CONNECTION);
        assertNull(d.routeGroup(four));
    }

    /** With every group's interval recent, a result of a new group looks for room once an interval. */
    @Test
    void aFullMapOfGroupsIsLookedOverOnceAnInterval() {
        OutlierDetector d = detector(successRate().successRateMinimumHosts(1).failurePercentageMinimumHosts(1).build());
        for (int i = 0; i < OutlierDetector.MAX_GROUPS; i++) {
            d.result(null, "g" + i + ":80", 200, null, List.of("g" + i + ":80"));
        }
        assertEquals(OutlierDetector.MAX_GROUPS, d.groups());
        assertEquals(0, d.prunes());
        d.result(null, "new0:80", 200, null, List.of("new0:80"));
        d.result(null, "new1:80", 200, null, List.of("new1:80"));
        assertEquals(1, d.prunes(), "looked over once");
        assertEquals(OutlierDetector.MAX_GROUPS, d.groups());
        // An interval later, it looks again; two later, the old groups are stale and go.
        now.addAndGet(10 * SECOND);
        d.result(null, "new2:80", 200, null, List.of("new2:80"));
        assertEquals(2, d.prunes());
        now.addAndGet(10 * SECOND);
        d.result(null, "new3:80", 200, null, List.of("new3:80"));
        assertEquals(3, d.prunes());
        assertEquals(1, d.groups());
    }

    @Test
    void threadsEndingAnIntervalTogetherJudgeItOnce() throws Exception {
        OutlierDetector d = detector(successRate().build());
        interval(d, 10);
        now.addAndGet(10 * SECOND);
        int threads = 8;
        CountDownLatch ready = new CountDownLatch(threads);
        CountDownLatch go = new CountDownLatch(1);
        ExecutorService pool = Executors.newFixedThreadPool(threads);
        try {
            List<Future<?>> done = new ArrayList<>();
            for (int t = 0; t < threads; t++) {
                String e = FIVE.get(1 + t % 4);
                done.add(pool.submit(() -> {
                    ready.countDown();
                    go.await();
                    d.result(null, e, 200, null, FIVE);
                    return null;
                }));
            }
            ready.await();
            go.countDown();
            for (Future<?> f : done) f.get(30, TimeUnit.SECONDS);
        } finally {
            pool.shutdownNow();
        }
        assertEquals(1, d.group(FIVE).judged());
        assertEquals(List.of("detected success_rate e0:80", "enforced success_rate e0:80"), events);
        // The results that came in as it ended count in the next interval.
        long counted = 0;
        for (int i = 0; i < 5; i++) counted += d.group(FIVE).requests.get(i);
        assertEquals(threads, counted);
    }

    @Test
    void theSettingsAreReadAndWrittenBack() {
        OutlierDetection o = OutlierDetection.parse("success_rate_minimum_hosts=3,success_rate_request_volume=20,"
                + "success_rate_stdev_factor=1000,enforcing_success_rate=50,failure_percentage_threshold=70,"
                + "failure_percentage_minimum_hosts=4,failure_percentage_request_volume=30,enforcing_failure_percentage=90");
        assertEquals(3, o.successRateMinimumHosts());
        assertEquals(20, o.successRateRequestVolume());
        assertEquals(1000, o.successRateStdevFactor());
        assertEquals(50, o.enforcingSuccessRate());
        assertEquals(70, o.failurePercentageThreshold());
        assertEquals(4, o.failurePercentageMinimumHosts());
        assertEquals(30, o.failurePercentageRequestVolume());
        assertEquals(90, o.enforcingFailurePercentage());
        assertEquals(o, OutlierDetection.parse(o.spec()));
        assertEquals(o, o.toBuilder().build());
        assertFalse(o.equals(OutlierDetection.defaults()));
        OutlierDetection d = OutlierDetection.defaults();
        assertEquals(List.of(5, 100, 1900, 100, 85, 5, 50, 0), List.of(d.successRateMinimumHosts(),
                d.successRateRequestVolume(), d.successRateStdevFactor(), d.enforcingSuccessRate(),
                d.failurePercentageThreshold(), d.failurePercentageMinimumHosts(), d.failurePercentageRequestVolume(),
                d.enforcingFailurePercentage()));
        org.junit.jupiter.api.Assertions.assertThrows(IllegalArgumentException.class,
                () -> OutlierDetection.parse("enforcing_success_rate=101"));
        org.junit.jupiter.api.Assertions.assertThrows(IllegalArgumentException.class,
                () -> OutlierDetection.builder().failurePercentageThreshold(101));
        org.junit.jupiter.api.Assertions.assertThrows(IllegalArgumentException.class,
                () -> OutlierDetection.builder().successRateRequestVolume(-1));
        assertEquals(Duration.ofSeconds(10), d.interval());
    }
}

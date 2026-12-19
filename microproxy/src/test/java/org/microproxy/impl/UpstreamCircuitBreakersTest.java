package org.microproxy.impl;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.InetSocketAddress;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.Test;
import org.microproxy.ChainedProxy;
import org.microproxy.ChainedProxyAdapter;
import org.microproxy.CircuitBreakers;
import org.microproxy.CircuitBreakers.Thresholds;
import org.microproxy.impl.UpstreamCircuitBreakers.Resource;
import org.microproxy.impl.UpstreamCircuitBreakers.Slot;

class UpstreamCircuitBreakersTest {

    private final UpstreamCircuitBreakers.OpenCounts open = new UpstreamCircuitBreakers.OpenCounts();

    private UpstreamCircuitBreakers breakers(CircuitBreakers config) {
        // Clusters as with per-host clusters: one per upstream.
        return new UpstreamCircuitBreakers(config, open,
                (proxy, hostAndPort) -> proxy == null ? hostAndPort : "proxy:" + UpstreamCircuitBreakers.proxyAddress(proxy));
    }

    private static ChainedProxy proxyAt(String host, int port) {
        InetSocketAddress address = InetSocketAddress.createUnresolved(host, port);
        return () -> address;
    }

    @Test
    void admitsUpToTheLimitThenRefusesUntilASlotIsReleased() {
        UpstreamCircuitBreakers b = breakers(CircuitBreakers.of(new Thresholds(2, 1024, 1024, 3)));
        Slot first = b.tryAcquire(Resource.CONNECTIONS, null, "a.example:443");
        Slot second = b.tryAcquire(Resource.CONNECTIONS, null, "a.example:443");
        assertNotNull(first);
        assertNotNull(second);
        assertEquals(1, open.open("a.example:443", Resource.CONNECTIONS), "open at the limit");
        assertNull(b.tryAcquire(Resource.CONNECTIONS, null, "a.example:443"), "the third is refused");
        // Other resources and other upstreams are not affected.
        assertNotNull(b.tryAcquire(Resource.REQUESTS, null, "a.example:443"));
        assertNotNull(b.tryAcquire(Resource.CONNECTIONS, null, "b.example:443"));
        first.release();
        assertEquals(0, open.open("a.example:443", Resource.CONNECTIONS), "closed below the limit");
        assertNotNull(b.tryAcquire(Resource.CONNECTIONS, null, "a.example:443"));
    }

    @Test
    void releasingTwiceGivesBackOneSlot() {
        UpstreamCircuitBreakers b = breakers(CircuitBreakers.of(new Thresholds(1, 1024, 1024, 3)));
        Slot slot = b.tryAcquire(Resource.CONNECTIONS, null, "a.example:443");
        Slot other = b.tryAcquire(Resource.CONNECTIONS, null, "b.example:443");
        slot.release();
        slot.release();
        assertEquals(0, b.inUse(Resource.CONNECTIONS, null, "a.example:443"));
        assertEquals(1, b.inUse(Resource.CONNECTIONS, null, "b.example:443"));
        Slot again = b.tryAcquire(Resource.CONNECTIONS, null, "a.example:443");
        assertNotNull(again);
        assertNull(b.tryAcquire(Resource.CONNECTIONS, null, "a.example:443"), "the double release freed nothing more");
        again.release();
        other.release();
        assertEquals(0, b.upstreams(), "idle upstreams are forgotten");
    }

    @Test
    void zeroRefusesEverything() {
        UpstreamCircuitBreakers b = breakers(CircuitBreakers.of(new Thresholds(0, 1024, 1024, 0)));
        assertNull(b.tryAcquire(Resource.CONNECTIONS, null, "a.example:443"));
        assertNull(b.tryAcquire(Resource.RETRIES, null, "a.example:443"));
        assertEquals(0, b.upstreams(), "a refusal keeps no state");
    }

    @Test
    void unlimitedCountsNothing() {
        UpstreamCircuitBreakers b = breakers(CircuitBreakers.unlimited());
        for (int i = 0; i < 10_000; i++) {
            assertSame(UpstreamCircuitBreakers.NONE, b.tryAcquire(Resource.REQUESTS, null, "a.example:443"));
        }
        assertEquals(0, b.upstreams());
    }

    @Test
    void chainedProxiesAreKeyedByTheirAddressNotTheDestination() {
        ChainedProxy proxy = proxyAt("Proxy.Example", 3128);
        UpstreamCircuitBreakers b = breakers(CircuitBreakers.defaults()
                .forChainedProxy("proxy.example:3128", new Thresholds(1024, 1024, 1, 3))
                .forHost("a.example:443", new Thresholds(1024, 1024, 5, 3)));
        assertEquals(1, b.thresholds(proxy, "a.example:443").maxRequests(), "the proxy's, not the destination's");
        assertEquals(5, b.thresholds(null, "A.EXAMPLE:443").maxRequests());
        assertEquals(5, b.thresholds(ChainedProxyAdapter.FALLBACK_TO_DIRECT_CONNECTION, "a.example:443").maxRequests());
        assertEquals(1024, b.thresholds(null, "b.example:443").maxRequests());
        assertNotNull(b.tryAcquire(Resource.REQUESTS, proxy, "a.example:443"));
        assertNull(b.tryAcquire(Resource.REQUESTS, proxy, "b.example:443"), "every destination through the proxy shares it");
        assertEquals(1, open.open("proxy:proxy.example:3128", Resource.REQUESTS));
        assertNotNull(b.tryAcquire(Resource.REQUESTS, null, "a.example:443"), "the destination itself is another upstream");
    }

    @Test
    void ipv6ProxyAddressesAreBracketed() {
        assertEquals("[::1]:3128", UpstreamCircuitBreakers.proxyAddress(proxyAt("::1", 3128)));
        UpstreamCircuitBreakers b = breakers(CircuitBreakers.defaults()
                .forChainedProxy("[::1]:3128", new Thresholds(7, 1024, 1024, 3)));
        assertEquals(7, b.thresholds(proxyAt("::1", 3128), "a.example:443").maxConnections());
    }

    @Test
    void openGaugesSumPerCluster() {
        // Two upstreams counted in one cluster, as direct ones are without per-host clusters.
        UpstreamCircuitBreakers b = new UpstreamCircuitBreakers(CircuitBreakers.of(new Thresholds(1, 1024, 1024, 3)),
                open, (proxy, hostAndPort) -> "direct");
        Slot a = b.tryAcquire(Resource.CONNECTIONS, null, "a.example:443");
        Slot c = b.tryAcquire(Resource.CONNECTIONS, null, "c.example:443");
        assertEquals(2, open.open("direct", Resource.CONNECTIONS));
        a.release();
        assertEquals(1, open.open("direct", Resource.CONNECTIONS));
        c.release();
        assertEquals(0, open.open("direct", Resource.CONNECTIONS));
    }

    @Test
    void clustersAreForgottenOnceNoBreakerOfThemIsOpen() {
        // Per-host clusters: every destination that ever reaches a threshold is a cluster of its own.
        UpstreamCircuitBreakers b = breakers(CircuitBreakers.of(new Thresholds(1, 1, 1, 1)));
        for (int i = 0; i < 1_000; i++) {
            String host = "h" + i + ".example:443";
            Slot connection = b.tryAcquire(Resource.CONNECTIONS, null, host);
            Slot request = b.tryAcquire(Resource.REQUESTS, null, host);
            assertEquals(1, open.open(host, Resource.CONNECTIONS));
            connection.release();
            assertEquals(1, open.clusters(), "still open: max_requests");
            request.release();
        }
        assertEquals(0, open.clusters(), "no breaker is open, so no cluster is kept");
        assertEquals(0, b.upstreams());
        Slot again = b.tryAcquire(Resource.CONNECTIONS, null, "h1.example:443");
        assertEquals(1, open.open("h1.example:443", Resource.CONNECTIONS), "a cluster forgotten counts afresh");
        again.release();
        assertEquals(0, open.open("h1.example:443", Resource.CONNECTIONS));
        assertEquals(0, open.clusters());
    }

    @Test
    void moveKeepsASlotOfTheSameUpstreamAndTakesOneOfAnother() {
        ChainedProxy first = proxyAt("first.example", 3128);
        ChainedProxy second = proxyAt("second.example", 3128);
        UpstreamCircuitBreakers b = breakers(CircuitBreakers.unlimited()
                .forChainedProxy("second.example:3128", new Thresholds(1024, 1024, 1, 3)));
        Slot held = b.tryAcquire(Resource.REQUESTS, first, "a.example:443");
        assertSame(held, b.move(held, Resource.REQUESTS, first, "b.example:443"), "the same proxy: the same slot");

        Slot moved = b.move(held, Resource.REQUESTS, second, "a.example:443");
        assertNotNull(moved);
        assertEquals(0, b.inUse(Resource.REQUESTS, first, "a.example:443"), "given back where it was");
        assertEquals(1, b.inUse(Resource.REQUESTS, second, "a.example:443"));

        Slot other = b.tryAcquire(Resource.REQUESTS, first, "a.example:443");
        assertNull(b.move(other, Resource.REQUESTS, second, "a.example:443"), "the second proxy's breaker is open");
        assertEquals(1, b.inUse(Resource.REQUESTS, first, "a.example:443"), "what was held is kept on a refusal");
        assertNotNull(b.move(null, Resource.REQUESTS, ChainedProxyAdapter.FALLBACK_TO_DIRECT_CONNECTION, "a.example:443"));
        assertEquals(1, b.inUse(Resource.REQUESTS, null, "a.example:443"), "nothing held: a slot is taken");
        moved.release();
        other.release();
    }

    @Test
    void accountingHoldsUnderConcurrency() throws Exception {
        int threads = 16;
        int rounds = 2_000;
        int max = 5;
        UpstreamCircuitBreakers b = breakers(CircuitBreakers.of(new Thresholds(max, max, max, max)));
        String[] hosts = {"a.example:443", "b.example:443"};
        AtomicInteger[] holding = {new AtomicInteger(), new AtomicInteger()};
        AtomicInteger exceeded = new AtomicInteger();
        AtomicInteger admitted = new AtomicInteger();
        AtomicInteger refused = new AtomicInteger();
        CountDownLatch start = new CountDownLatch(1);
        ExecutorService pool = Executors.newFixedThreadPool(threads);
        try {
            List<Future<?>> done = new ArrayList<>();
            for (int t = 0; t < threads; t++) {
                int id = t;
                done.add(pool.submit(() -> {
                    start.await();
                    for (int i = 0; i < rounds; i++) {
                        int h = (id + i) % hosts.length;
                        Resource r = Resource.values()[i % Resource.values().length];
                        Slot slot = b.tryAcquire(r, null, hosts[h]);
                        if (slot == null) {
                            refused.incrementAndGet();
                            continue;
                        }
                        admitted.incrementAndGet();
                        try {
                            if (r == Resource.REQUESTS && holding[h].incrementAndGet() > max) exceeded.incrementAndGet();
                            Thread.onSpinWait();
                        } finally {
                            if (r == Resource.REQUESTS) holding[h].decrementAndGet();
                            slot.release();
                            // A second release, as an exception path might: it must do nothing.
                            if (i % 7 == 0) slot.release();
                        }
                    }
                    return null;
                }));
            }
            start.countDown();
            for (Future<?> f : done) f.get(60, TimeUnit.SECONDS);
        } finally {
            pool.shutdownNow();
        }
        assertEquals(0, exceeded.get(), "never more than max_requests at once");
        assertEquals(threads * rounds, admitted.get() + refused.get());
        assertTrue(admitted.get() > 0);
        for (String host : hosts) {
            for (Resource r : Resource.values()) {
                assertEquals(0, b.inUse(r, null, host), r + " of " + host);
                assertEquals(0, open.open(host, r), "no breaker left open: " + r + " of " + host);
            }
        }
        assertEquals(0, b.upstreams(), "every upstream forgotten once idle");
    }

    @Test
    void aRetryTakesAMaxRetriesSlotOfItsRequestsUpstream() {
        UpstreamCircuitBreakers b = breakers(CircuitBreakers.of(new Thresholds(1024, 1024, 1024, 1)));
        Slot a1 = b.tryAcquire(Resource.REQUESTS, null, "a.example:443");
        Slot a2 = b.tryAcquire(Resource.REQUESTS, null, "a.example:443");
        Slot other = b.tryAcquire(Resource.REQUESTS, null, "b.example:443");
        Slot retry = b.tryAcquireRetry(a1, null);
        assertNotNull(retry);
        assertEquals(1, b.inUse(Resource.RETRIES, null, "a.example:443"));
        assertEquals(1, open.open("a.example:443", Resource.RETRIES), "open at max_retries");
        assertNull(b.tryAcquireRetry(a2, null), "max_retries=1 reached");
        assertNotNull(b.tryAcquireRetry(other, null), "another upstream's retries are its own");
        retry.release();
        assertEquals(0, open.open("a.example:443", Resource.RETRIES));
        assertNotNull(b.tryAcquireRetry(a2, null), "room again once the retry is over");
    }

    @Test
    void aRetryBudgetWeighsRetriesAgainstRequestsInProgress() {
        UpstreamCircuitBreakers b = breakers(CircuitBreakers.unlimited());
        // Off: nothing is counted, and every retry is admitted uncounted.
        Slot uncounted = b.tryAcquire(Resource.REQUESTS, null, "a.example:443");
        assertSame(UpstreamCircuitBreakers.NONE, uncounted);
        assertSame(UpstreamCircuitBreakers.NONE, b.tryAcquireRetry(uncounted, new org.microproxy.RetryPolicy.Budget(0, 0)));
        b.countRequests();
        org.microproxy.RetryPolicy.Budget budget = new org.microproxy.RetryPolicy.Budget(20, 0);
        List<Slot> requests = new ArrayList<>();
        for (int i = 0; i < 10; i++) requests.add(b.tryAcquire(Resource.REQUESTS, null, "a.example:443"));
        assertNotNull(b.tryAcquireRetry(requests.get(0), budget));
        assertNotNull(b.tryAcquireRetry(requests.get(1), budget));
        assertNull(b.tryAcquireRetry(requests.get(2), budget), "20% of 10 is 2");
        // Fewer requests in progress, a smaller budget: 20% of 9 is 1, and 2 are in progress.
        requests.get(9).release();
        assertNull(b.tryAcquireRetry(requests.get(3), budget));
        // The minimum holds whatever the share.
        assertNotNull(b.tryAcquireRetry(requests.get(3), new org.microproxy.RetryPolicy.Budget(20, 3)));
        assertNull(b.tryAcquireRetry(requests.get(4), new org.microproxy.RetryPolicy.Budget(20, 3)));
        assertEquals(3, b.inUse(Resource.RETRIES, null, "a.example:443"));
        // A released request has nothing to weigh against: admitted uncounted.
        assertSame(UpstreamCircuitBreakers.NONE, b.tryAcquireRetry(requests.get(9), budget));
        assertEquals(0, open.open("a.example:443", Resource.RETRIES), "no gauge without a max_retries limit");
    }

    @Test
    void aRetryBudgetOverridesMaxRetries() {
        // Envoy: "If this field is set, the retry budget will override any configured retry circuit breaker."
        UpstreamCircuitBreakers b = breakers(CircuitBreakers.of(new Thresholds(1024, 1024, 1024, 1)));
        org.microproxy.RetryPolicy.Budget budget = new org.microproxy.RetryPolicy.Budget(20, 3);
        List<Slot> requests = new ArrayList<>();
        for (int i = 0; i < 10; i++) requests.add(b.tryAcquire(Resource.REQUESTS, null, "a.example:443"));
        List<Slot> retries = new ArrayList<>();
        for (int i = 0; i < 3; i++) {
            Slot retry = b.tryAcquireRetry(requests.get(i), budget);
            assertNotNull(retry, "the budget's minimum of 3, over max_retries=1: retry " + i);
            retries.add(retry);
        }
        assertNull(b.tryAcquireRetry(requests.get(3), budget), "the budget's own limit");
        assertNull(b.tryAcquireRetry(requests.get(3), null), "a retry without a budget still meets max_retries");
        assertEquals(3, b.inUse(Resource.RETRIES, null, "a.example:443"));
        assertEquals(1, open.open("a.example:443", Resource.RETRIES), "the gauge: at or over max_retries");
        retries.get(0).release();
        retries.get(1).release();
        assertEquals(1, open.open("a.example:443", Resource.RETRIES), "still at max_retries");
        retries.get(2).release();
        assertEquals(0, open.open("a.example:443", Resource.RETRIES), "under max_retries again");
        Slot plain = b.tryAcquireRetry(requests.get(3), null);
        assertNotNull(plain, "max_retries has room again");
        assertEquals(1, open.open("a.example:443", Resource.RETRIES));
        plain.release();
        for (Slot r : requests) r.release();
        assertEquals(0, open.open("a.example:443", Resource.RETRIES));
        assertEquals(0, b.upstreams());
    }

    // ---- a reverse proxy's clusters as a whole ------------------------------------------------------

    @Test
    void aClustersThresholdsApplyWhateverTheCaseOfItsName() {
        UpstreamCircuitBreakers b = breakers(CircuitBreakers.unlimited().forCluster("API", new Thresholds(1, 1, 1, 1)));
        assertEquals(new Thresholds(1, 1, 1, 1), b.clusterThresholds("api"));
        Slot first = b.tryAcquire(Resource.REQUESTS, null, "a.example:80", "Api");
        assertNotNull(first);
        assertNull(b.tryAcquire(Resource.REQUESTS, null, "b.example:80", "api"), "one cluster, whatever the case");
        first.release();
        assertEquals(0, b.upstreams());
    }

    @Test
    void aFullClusterRefusesBeforeItsEndpointIsCharged() {
        // The endpoint b is full too: the refusal is the cluster's, and b's own counts are left alone.
        UpstreamCircuitBreakers b = breakers(CircuitBreakers.unlimited().forCluster("api", new Thresholds(1, 1, 1, 1))
                .forHost("b.example:80", new Thresholds(1, 1, 1, 1)));
        Slot first = b.tryAcquire(Resource.REQUESTS, null, "a.example:80", "api");
        Slot unrouted = b.tryAcquire(Resource.REQUESTS, null, "b.example:80");
        boolean[] byCluster = new boolean[1];
        assertNull(b.tryAcquire(Resource.REQUESTS, null, "b.example:80", "api", byCluster));
        assertTrue(byCluster[0], "the cluster's refusal");
        assertEquals(1, b.inUse(Resource.REQUESTS, null, "b.example:80"));
        first.release();
        // Now only the endpoint is full: its own refusal, which another endpoint might not make.
        byCluster[0] = false;
        assertNull(b.tryAcquire(Resource.REQUESTS, null, "b.example:80", "api", byCluster));
        assertTrue(!byCluster[0], "the endpoint's refusal");
        assertEquals(0, open.open("api", Resource.REQUESTS), "the cluster's slot went back");
        Slot moved = b.move(null, Resource.REQUESTS, null, "b.example:80", "api", byCluster);
        assertNull(moved);
        assertTrue(!byCluster[0]);
        unrouted.release();
        assertEquals(0, b.upstreams(), "nothing in use is left");
    }

    @Test
    void clusterThresholdsMustNameAClusterOfTheRoutes() {
        org.microproxy.UpstreamCluster api = org.microproxy.UpstreamCluster.parse("api=http://a.test:80");
        org.microproxy.ReverseRoutes routes = org.microproxy.ReverseRoutes.of(org.microproxy.ReverseRoutes.route().to(api));
        Thresholds t = new Thresholds(1, 1, 1, 1);
        DefaultHttpProxyServer.checkClusterBreakers(CircuitBreakers.unlimited().forCluster("API", t), routes);
        DefaultHttpProxyServer.checkClusterBreakers(CircuitBreakers.unlimited(), null);
        String typo = org.junit.jupiter.api.Assertions.assertThrows(IllegalArgumentException.class,
                () -> DefaultHttpProxyServer.checkClusterBreakers(CircuitBreakers.unlimited().forCluster("apl", t), routes))
                .getMessage();
        assertTrue(typo.contains("circuit breakers for the cluster apl") && typo.contains("circuit_breakers_cluster.apl")
                && typo.contains("no route sends to a cluster of that name (there are: api)"), typo);
        String none = org.junit.jupiter.api.Assertions.assertThrows(IllegalArgumentException.class,
                () -> DefaultHttpProxyServer.checkClusterBreakers(CircuitBreakers.unlimited().forCluster("api", t), null))
                .getMessage();
        assertTrue(none.contains("there are no routes"), none);
        // A name in another case replaces the thresholds.
        Thresholds other = new Thresholds(2, 2, 2, 2);
        assertEquals(java.util.Map.of("API", other),
                CircuitBreakers.unlimited().forCluster("api", t).forCluster("API", other).clusters());
        // As the proxy starts.
        String start = org.junit.jupiter.api.Assertions.assertThrows(IllegalArgumentException.class,
                () -> org.microproxy.MicroProxy.bootstrap().withPort(0).withReverseRoutes(routes)
                        .withCircuitBreakers(CircuitBreakers.unlimited().forCluster("apl", t)).start()).getMessage();
        assertTrue(start.contains("no route sends to a cluster of that name"), start);
    }

    @Test
    void aClustersBreakerRefusesARequestItsEndpointHasRoomFor() {
        UpstreamCircuitBreakers b = breakers(CircuitBreakers.unlimited().forCluster("api", new Thresholds(1, 1, 1, 1)));
        Slot first = b.tryAcquire(Resource.REQUESTS, null, "a.example:80", "api");
        assertNotNull(first);
        assertEquals(1, open.open("api", Resource.REQUESTS), "the cluster is at its limit");
        assertNull(b.tryAcquire(Resource.REQUESTS, null, "b.example:80", "api"), "another endpoint of the cluster");
        assertEquals(0, b.inUse(Resource.REQUESTS, null, "b.example:80"), "the endpoint's slot went back");
        // Not routed to a cluster, or routed to another: not the cluster's.
        Slot unrouted = b.tryAcquire(Resource.REQUESTS, null, "b.example:80");
        Slot other = b.tryAcquire(Resource.REQUESTS, null, "a.example:80", "web");
        assertNotNull(unrouted);
        assertNotNull(other);
        first.release();
        assertEquals(0, open.open("api", Resource.REQUESTS));
        Slot again = b.tryAcquire(Resource.REQUESTS, null, "b.example:80", "api");
        assertNotNull(again);
        again.release();
        unrouted.release();
        other.release();
        assertEquals(0, b.upstreams(), "nothing in use is left");
    }

    @Test
    void aChainedProxyWhoseAddressThrowsLeavesNoClusterSlot() {
        UpstreamCircuitBreakers b = breakers(CircuitBreakers.unlimited().forCluster("api", new Thresholds(1, 1, 1, 1)));
        ChainedProxy throwing = () -> {
            throw new IllegalStateException("no address");
        };
        org.junit.jupiter.api.Assertions.assertThrows(IllegalStateException.class,
                () -> b.tryAcquire(Resource.REQUESTS, throwing, "a.example:80", "api"));
        assertEquals(0, b.upstreams(), "the cluster's slot went back");
        assertEquals(0, open.open("api", Resource.REQUESTS));
        Slot next = b.tryAcquire(Resource.REQUESTS, null, "a.example:80", "api");
        assertNotNull(next, "the cluster's one slot is free");
        next.release();
        // One that answers for the key, then throws for the new upstream's thresholds.
        AtomicInteger calls = new AtomicInteger();
        InetSocketAddress address = InetSocketAddress.createUnresolved("p.example", 3128);
        ChainedProxy once = () -> {
            if (calls.getAndIncrement() > 0) throw new IllegalStateException("gone");
            return address;
        };
        org.junit.jupiter.api.Assertions.assertThrows(IllegalStateException.class,
                () -> b.tryAcquire(Resource.REQUESTS, once, "a.example:80", "api"));
        assertEquals(2, calls.get());
        assertEquals(0, b.upstreams(), "the cluster's slot went back again");
    }

    @Test
    void aRetryTheClusterRefusesNeverTakesTheEndpointsRetrySlot() {
        List<String> opened = new java.util.concurrent.CopyOnWriteArrayList<>();
        UpstreamCircuitBreakers.OpenCounts recording = new UpstreamCircuitBreakers.OpenCounts() {
            @Override
            void add(String cluster, Resource resource, int delta) {
                if (resource == Resource.RETRIES) opened.add(cluster + " " + delta);
                super.add(cluster, resource, delta);
            }
        };
        UpstreamCircuitBreakers b = new UpstreamCircuitBreakers(CircuitBreakers.of(new Thresholds(1024, 1024, 1024, 1))
                .forCluster("api", new Thresholds(1024, 1024, 1024, 1)), recording, (proxy, hostAndPort) -> hostAndPort);
        Slot first = b.tryAcquire(Resource.REQUESTS, null, "a.example:80", "api");
        Slot firstRetry = b.tryAcquireRetry(first, null);
        assertNotNull(firstRetry);
        Slot second = b.tryAcquire(Resource.REQUESTS, null, "b.example:80", "api");
        opened.clear();
        assertNull(b.tryAcquireRetry(second, null), "the cluster's max_retries is reached");
        // (Taken first, the endpoint's one retry would have opened its breaker, for other clusters too, until given back.)
        assertEquals(List.of(), opened);
        assertEquals(0, b.inUse(Resource.RETRIES, null, "b.example:80"));
        firstRetry.release();
        first.release();
        second.release();
        assertEquals(0, b.upstreams());
    }

    @Test
    void anEndpointsBreakerStillHoldsForARequestRoutedToACluster() {
        UpstreamCircuitBreakers b = breakers(CircuitBreakers.of(new Thresholds(1024, 1024, 1, 3))
                .forCluster("api", new Thresholds(1024, 1024, 2, 3)));
        Slot first = b.tryAcquire(Resource.REQUESTS, null, "a.example:80", "api");
        assertNull(b.tryAcquire(Resource.REQUESTS, null, "a.example:80", "api"), "the endpoint is full");
        // The refused one gave back the cluster's slot it took: the cluster has room for one more.
        Slot second = b.tryAcquire(Resource.REQUESTS, null, "b.example:80", "api");
        assertNotNull(second);
        assertEquals(1, open.open("api", Resource.REQUESTS), "two of two");
        first.release();
        second.release();
        assertEquals(0, b.upstreams());
    }

    @Test
    void aRequestMovingToAnotherEndpointKeepsItsClustersSlot() {
        UpstreamCircuitBreakers b = breakers(CircuitBreakers.unlimited().forCluster("api", new Thresholds(1, 1, 1, 1)));
        Slot pending = b.tryAcquire(Resource.PENDING_REQUESTS, null, "a.example:80", "api");
        assertSame(pending, b.move(pending, Resource.PENDING_REQUESTS, null, "a.example:80", "api"), "already there");
        Slot moved = b.move(pending, Resource.PENDING_REQUESTS, null, "b.example:80", "api");
        assertNotNull(moved, "the cluster's one slot moves with the request");
        assertEquals(0, b.inUse(Resource.PENDING_REQUESTS, null, "a.example:80"));
        assertEquals(1, b.inUse(Resource.PENDING_REQUESTS, null, "b.example:80"));
        pending.release();
        assertEquals(1, open.open("api", Resource.PENDING_REQUESTS), "the old slot holds the cluster's no more");
        assertNull(b.tryAcquire(Resource.PENDING_REQUESTS, null, "c.example:80", "api"));
        moved.release();
        assertEquals(0, open.open("api", Resource.PENDING_REQUESTS));
        assertEquals(0, b.upstreams());
    }

    @Test
    void aClusterIsTheSameWhateverTheCaseOfItsName() {
        UpstreamCircuitBreakers b = breakers(CircuitBreakers.unlimited().forCluster("api", new Thresholds(1, 1, 1, 1)));
        Slot pending = b.tryAcquire(Resource.PENDING_REQUESTS, null, "a.example:80", "api");
        assertSame(pending, b.move(pending, Resource.PENDING_REQUESTS, null, "a.example:80", "API"), "already there");
        Slot moved = b.move(pending, Resource.PENDING_REQUESTS, null, "b.example:80", "Api");
        assertNotNull(moved, "the cluster's one slot moves with the request");
        pending.release();
        moved.release();
        assertEquals(0, open.open("api", Resource.PENDING_REQUESTS));
    }

    @Test
    void aClustersRetriesAreCountedAcrossItsEndpoints() {
        UpstreamCircuitBreakers b =
                breakers(CircuitBreakers.unlimited().forCluster("api", new Thresholds(1024, 1024, 1024, 1)));
        Slot r1 = b.tryAcquire(Resource.REQUESTS, null, "a.example:80", "api");
        Slot r2 = b.tryAcquire(Resource.REQUESTS, null, "b.example:80", "api");
        Slot retry = b.tryAcquireRetry(r1, null);
        assertNotNull(retry);
        assertEquals(1, open.open("api", Resource.RETRIES));
        assertNull(b.tryAcquireRetry(r2, null), "the cluster's one retry is in use");
        assertEquals(0, b.inUse(Resource.RETRIES, null, "b.example:80"), "the endpoint's retry went back");
        retry.release();
        assertEquals(0, open.open("api", Resource.RETRIES));
        Slot retry2 = b.tryAcquireRetry(r2, null);
        assertNotNull(retry2);
        assertEquals(1, open.open("api", Resource.RETRIES));
        retry2.release();
        r1.release();
        r2.release();
        assertEquals(0, b.upstreams());
    }

    @Test
    void aClustersThresholdsAreConfiguredByName() {
        Thresholds t = new Thresholds(1, 2, 3, 4);
        CircuitBreakers c = CircuitBreakers.unlimited().forCluster("api-v2.blue", t);
        assertEquals(java.util.Map.of("api-v2.blue", t), c.clusters());
        assertEquals(c, CircuitBreakers.unlimited().forCluster("api-v2.blue", t));
        assertEquals(c.hashCode(), CircuitBreakers.unlimited().forCluster("api-v2.blue", t).hashCode());
        assertTrue(!c.equals(CircuitBreakers.unlimited()));
        assertTrue(!c.isUnlimited());
        assertTrue(CircuitBreakers.unlimited().forCluster("api", Thresholds.unlimited()).isUnlimited());
        assertTrue(c.toString().contains("cluster api-v2.blue: max_connections=1"), c.toString());
        assertEquals(java.util.Map.of("api-v2.blue", t), c.withDefaults(Thresholds.defaults()).forHost("h:1", t)
                .forChainedProxy("p:2", t).clusters(), "kept by the other settings");
        for (String bad : new String[] {"", "a b", ".api", "a/b"}) {
            org.junit.jupiter.api.Assertions.assertThrows(IllegalArgumentException.class,
                    () -> CircuitBreakers.unlimited().forCluster(bad, t), bad);
        }
    }
}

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
}

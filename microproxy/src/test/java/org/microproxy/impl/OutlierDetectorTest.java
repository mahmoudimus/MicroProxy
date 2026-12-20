package org.microproxy.impl;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.InetSocketAddress;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Supplier;
import org.junit.jupiter.api.Test;
import org.microproxy.ChainedProxy;
import org.microproxy.ChainedProxyAdapter;
import org.microproxy.OutlierDetection;

/**
 * {@link OutlierDetector} on its own, by a clock the test moves: the ejection time's backoff, its
 * cap and its wearing off, each detection and its enforcement, results while ejected, and the
 * state it keeps.
 */
class OutlierDetectorTest {

    private static final String HOST = "origin.example:80";
    private static final long SECOND = TimeUnit.SECONDS.toNanos(1);

    private final AtomicLong now = new AtomicLong(TimeUnit.DAYS.toNanos(1));
    private final List<String> events = new ArrayList<>();
    private final ChainedProxy a = proxy(3128);
    private final ChainedProxy b = proxy(3129);
    private final Supplier<List<ChainedProxy>> route = () -> List.of(a, b);

    private static ChainedProxy proxy(int port) {
        InetSocketAddress address = new InetSocketAddress("127.0.0.1", port);
        return () -> address;
    }

    private OutlierDetector detector(OutlierDetection config) {
        return detector(config, OutlierDetector.MAX_UPSTREAMS);
    }

    private OutlierDetector detector(OutlierDetection config, int maxUpstreams) {
        OutlierDetector d = new OutlierDetector(config, (proxy, host) -> proxy == null ? "direct" : "proxy",
                (proxy, host) -> new OutlierDetector.Counters() {
                    @Override
                    public void detected(OutlierDetector.Type type) {
                        events.add("detected " + type.statName);
                    }

                    @Override
                    public void enforced(OutlierDetector.Type type) {
                        events.add("enforced " + type.statName);
                    }

                    @Override
                    public void overflow() {
                        events.add("overflow");
                    }
                }, maxUpstreams);
        d.clock(now::get);
        return d;
    }

    private static void fail(OutlierDetector d, ChainedProxy proxy, int status, int times, Supplier<List<ChainedProxy>> route) {
        for (int i = 0; i < times; i++) d.result(proxy, HOST, status, route);
    }

    /** How long {@code a} stays ejected from now, to the second. */
    private long ejectedForSeconds(OutlierDetector d) {
        long start = now.get();
        long seconds = 0;
        while (d.ejected(a, HOST)) {
            now.addAndGet(SECOND);
            seconds++;
        }
        now.set(start + seconds * SECOND);
        return seconds;
    }

    @Test
    void unejectEndsAServersEjectionAndItsCountsStartAfresh() {
        OutlierDetector d = detector(OutlierDetection.builder().maxEjectionPercent(100).consecutive5xx(2)
                .baseEjectionTime(Duration.ofSeconds(10)).build());
        assertFalse(d.uneject(HOST), "not ejected: nothing to end");
        fail(d, null, 500, 2, () -> List.of(ChainedProxyAdapter.FALLBACK_TO_DIRECT_CONNECTION));
        assertTrue(d.ejected(null, HOST));
        assertTrue(d.uneject(HOST));
        assertFalse(d.ejected(null, HOST));
        assertEquals(0, d.active("direct"));
        fail(d, null, 500, 1, () -> List.of(ChainedProxyAdapter.FALLBACK_TO_DIRECT_CONNECTION));
        assertFalse(d.ejected(null, HOST), "the count started afresh: one failure is not two");
        fail(d, null, 500, 1, () -> List.of(ChainedProxyAdapter.FALLBACK_TO_DIRECT_CONNECTION));
        assertTrue(d.ejected(null, HOST));
        // The second ejection lasts twice as long: the count of ejections stayed.
        now.addAndGet(15 * SECOND);
        assertTrue(d.ejected(null, HOST));
        // A chained proxy's ejection is not a server's.
        fail(d, a, 500, 5, route);
        assertTrue(d.ejected(a, HOST));
        assertFalse(d.uneject("127.0.0.1:3128"));
        assertTrue(d.ejected(a, HOST));
    }

    @Test
    void theEjectionTimeGrowsWithEachEjectionUpToTheCap() {
        OutlierDetector d = detector(OutlierDetection.builder().maxEjectionPercent(100)
                .baseEjectionTime(Duration.ofSeconds(10)).maxEjectionTime(Duration.ofSeconds(25)).build());
        fail(d, a, 500, 5, route);
        assertEquals(10, ejectedForSeconds(d));
        fail(d, a, 500, 5, route);
        assertEquals(20, ejectedForSeconds(d));
        fail(d, a, 500, 5, route);
        assertEquals(25, ejectedForSeconds(d), "capped at max_ejection_time");
        fail(d, a, 500, 5, route);
        assertEquals(25, ejectedForSeconds(d));
    }

    @Test
    void theLongestTimesAddUpWithoutWrapping() {
        // The longest time the builder takes: three of them still fit in a long of nanoseconds.
        Duration longest = Duration.ofNanos(Long.MAX_VALUE / 4);
        OutlierDetector d = detector(OutlierDetection.builder().maxEjectionPercent(100)
                .baseEjectionTime(Duration.ofSeconds(30)).maxEjectionTime(longest).build());
        fail(d, a, 500, 5, route);
        assertEquals(30, ejectedForSeconds(d));
        fail(d, a, 500, 5, route);
        assertEquals(60, ejectedForSeconds(d));

        // An interval as long: a sweep keeps a count still in its interval.
        OutlierDetector e = detector(OutlierDetection.builder().maxEjectionPercent(100).interval(longest)
                .baseEjectionTime(longest).maxEjectionTime(longest).build());
        fail(e, a, 500, 4, route);
        for (int i = 0; i < 1100; i++) e.result(null, "host" + i + ":80", 500, null);
        fail(e, a, 500, 1, route);
        assertTrue(e.ejected(a, HOST), "the four failures before the sweep counted");
        now.addAndGet(TimeUnit.DAYS.toNanos(365 * 70));
        assertTrue(e.ejected(a, HOST), "ejected for the longest time");
    }

    @Test
    void anEjectionTimesItsCountSaturates() {
        assertEquals(30, OutlierDetector.times(10, 3));
        assertEquals(Long.MAX_VALUE, OutlierDetector.times(Long.MAX_VALUE / 4, 5));
        assertEquals(Long.MAX_VALUE, OutlierDetector.times(Long.MAX_VALUE, 2));
        assertEquals(0, OutlierDetector.times(Long.MAX_VALUE, 0));
        // A count past an int's range stays a count: it neither wraps negative nor escapes saturation.
        long past = (long) Integer.MAX_VALUE + 1;
        assertEquals(10 * past, OutlierDetector.times(10, past));
        assertEquals(Long.MAX_VALUE, OutlierDetector.times(Long.MAX_VALUE / 4, past));
    }

    @Test
    void theEjectionCountWearsOffOneForEachIntervalInService() {
        OutlierDetector d = detector(OutlierDetection.builder().maxEjectionPercent(100)
                .baseEjectionTime(Duration.ofSeconds(10)).interval(Duration.ofSeconds(10)).build());
        fail(d, a, 500, 5, route);
        assertEquals(10, ejectedForSeconds(d));
        fail(d, a, 500, 5, route);
        assertEquals(20, ejectedForSeconds(d));
        // Two ejections to wear off: one interval in service takes one.
        now.addAndGet(10 * SECOND);
        fail(d, a, 500, 5, route);
        assertEquals(20, ejectedForSeconds(d), "one worn off, one added");
        // Long enough in service, it starts again from the base time.
        now.addAndGet(25 * SECOND);
        fail(d, a, 500, 5, route);
        assertEquals(10, ejectedForSeconds(d));
    }

    /** An ejection that begins just as another thread has found the last one over is not forgotten. */
    @Test
    void aNewEjectionIsNotForgottenWithTheLast() throws Exception {
        OutlierDetector d = detector(OutlierDetection.builder().maxEjectionPercent(100)
                .baseEjectionTime(Duration.ofSeconds(10)).build());
        fail(d, a, 500, 5, route);
        java.util.concurrent.atomic.AtomicInteger removals = new java.util.concurrent.atomic.AtomicInteger();
        java.util.Set<String> ejected = new java.util.HashSet<>() {
            @Override
            public boolean remove(Object key) {
                // (The first is the one under the upstream's lock, as the ejection ends.)
                if (removals.incrementAndGet() == 2) fail(d, a, 500, 5, route);
                return super.remove(key);
            }
        };
        java.lang.reflect.Field field = OutlierDetector.class.getDeclaredField("ejected");
        field.setAccessible(true);
        ejected.addAll((java.util.Set<String>) field.get(d));
        field.set(d, ejected);
        now.addAndGet(10 * SECOND);
        assertEquals(false, d.ejected(a, HOST));
        if (removals.get() < 2) fail(d, a, 500, 5, route);
        assertEquals(true, d.ejected(a, HOST));
    }

    @Test
    void gatewayFailuresEjectOnlyWhenEnforced() {
        // consecutive_5xx off: only the gateway count can eject.
        OutlierDetector d = detector(OutlierDetection.builder().maxEjectionPercent(100).consecutive5xx(0).build());
        fail(d, a, 502, 5, route);
        assertFalse(d.ejected(a, HOST), "Envoy enforces 0% of gateway detections by default");
        assertEquals(List.of("detected consecutive_gateway_failure"), events);
        // A 500 is a 5xx but not a gateway failure: it ends the count.
        fail(d, a, 503, 4, route);
        fail(d, a, 500, 1, route);
        fail(d, a, 504, 4, route);
        assertEquals(1, events.size());

        events.clear();
        OutlierDetector enforced = detector(OutlierDetection.builder().maxEjectionPercent(100).consecutive5xx(0)
                .enforcingConsecutiveGatewayFailure(100).build());
        fail(enforced, a, 504, 4, route);
        assertFalse(enforced.ejected(a, HOST));
        fail(enforced, a, 503, 1, route);
        assertTrue(enforced.ejected(a, HOST));
        assertEquals(List.of("detected consecutive_gateway_failure", "enforced consecutive_gateway_failure"), events);
    }

    @Test
    void aDetectionNotEnforcedCountsAndStartsAgain() {
        OutlierDetector d = detector(OutlierDetection.builder().maxEjectionPercent(100).enforcingConsecutive5xx(0)
                .consecutiveGatewayFailure(0).build());
        fail(d, a, 500, 10, route);
        assertFalse(d.ejected(a, HOST));
        assertEquals(List.of("detected consecutive_5xx", "detected consecutive_5xx"), events);
    }

    @Test
    void resultsWhileEjectedAreNotCounted() {
        OutlierDetector d = detector(OutlierDetection.builder().maxEjectionPercent(100).consecutiveGatewayFailure(0)
                .baseEjectionTime(Duration.ofSeconds(10)).build());
        fail(d, a, 500, 5, route);
        // Exchanges already under way when it was ejected fail too: no second detection.
        fail(d, a, 500, 7, route);
        assertEquals(List.of("detected consecutive_5xx", "enforced consecutive_5xx"), events);
        now.addAndGet(10 * SECOND);
        assertFalse(d.ejected(a, HOST));
        fail(d, a, 500, 4, route);
        assertFalse(d.ejected(a, HOST), "the count starts afresh after the ejection");
    }

    @Test
    void maxEjectionPercentCountsTheRequestsRoutes() {
        OutlierDetector d = detector(OutlierDetection.builder().maxEjectionPercent(50).consecutiveGatewayFailure(0).build());
        ChainedProxy c = proxy(3130);
        Supplier<List<ChainedProxy>> three = () -> List.of(a, b, c);
        fail(d, a, 500, 5, three);
        assertTrue(d.ejected(a, HOST));
        // Two of three would be 67%.
        fail(d, b, 500, 5, three);
        assertFalse(d.ejected(b, HOST));
        assertEquals("overflow", events.get(events.size() - 1));
        // The direct connection is a route of its own, keyed by the server.
        Supplier<List<ChainedProxy>> four = () -> List.of(a, b, c, ChainedProxyAdapter.FALLBACK_TO_DIRECT_CONNECTION);
        fail(d, b, 500, 5, four);
        assertTrue(d.ejected(b, HOST), "two of four is 50%");
    }

    @Test
    void healthyLeavesOutTheEjected() {
        OutlierDetector d = detector(OutlierDetection.builder().maxEjectionPercent(100).build());
        List<ChainedProxy> both = List.of(a, b);
        assertSame(both, d.healthy(both, HOST), "the route itself while none is ejected");
        fail(d, a, 500, 5, route);
        assertEquals(List.of(b), d.healthy(both, HOST));
        assertEquals(List.of(b), d.healthy(List.of(b, a), HOST));
        fail(d, b, 500, 5, route);
        assertNull(d.healthy(both, HOST));
        List<ChainedProxy> direct = List.of(ChainedProxyAdapter.FALLBACK_TO_DIRECT_CONNECTION);
        assertSame(direct, d.healthy(direct, HOST));
        fail(d, null, 503, 5, () -> direct);
        assertNull(d.healthy(direct, HOST), "a server reached directly, ejected");
        assertTrue(d.ejected(ChainedProxyAdapter.FALLBACK_TO_DIRECT_CONNECTION, "ORIGIN.example:80"), "host names ignore case");
        assertEquals(1, d.active("direct"));
        assertEquals(2, d.active("proxy"));
    }

    @Test
    void onlyWhatIsWorthKeepingIsKept() {
        OutlierDetector d = detector(OutlierDetection.builder().maxEjectionPercent(100)
                .baseEjectionTime(Duration.ofSeconds(10)).interval(Duration.ofSeconds(10)).build());
        d.result(a, HOST, 200, route);
        assertEquals(0, d.upstreams(), "a success alone keeps nothing");
        fail(d, a, 500, 2, route);
        assertEquals(1, d.upstreams());
        d.result(a, HOST, 204, route);
        assertEquals(0, d.upstreams(), "a success forgets the failures");
        // An ejection is kept, and so is its count until it has worn off.
        fail(d, a, 500, 5, route);
        now.addAndGet(10 * SECOND);
        d.result(a, HOST, 200, route);
        assertEquals(1, d.upstreams());
        now.addAndGet(10 * SECOND);
        d.result(a, HOST, 200, route);
        assertEquals(0, d.upstreams());

        // Many upstreams failing once each: those long idle are dropped as more come.
        for (int i = 0; i < 1100; i++) d.result(null, "host" + i + ":80", 500, null);
        assertTrue(d.upstreams() >= 1024, "kept while recent: " + d.upstreams());
        now.addAndGet(TimeUnit.MINUTES.toNanos(30));
        for (int i = 0; i < 1100; i++) d.result(null, "other" + i + ":80", 500, null);
        assertTrue(d.upstreams() <= 1100, "the idle ones dropped: " + d.upstreams());
    }

    @Test
    void howManyUpstreamsAreKeptHasACap() {
        OutlierDetector d = detector(OutlierDetection.builder().maxEjectionPercent(100).build());
        // An ejected server and a chained proxy with failures counted, which a flood must not push out.
        fail(d, null, 503, 5, null);
        assertTrue(d.ejected(null, HOST));
        fail(d, a, 503, 4, route);
        // Many servers failing once each, faster than they go idle: 0.1 ms apart, 4.9 s in all.
        int flood = 3 * OutlierDetector.MAX_UPSTREAMS;
        for (int i = 0; i < flood; i++) {
            d.result(null, "h" + i + ".example:80", 503, null);
            now.addAndGet(TimeUnit.MICROSECONDS.toNanos(100));
            if (d.upstreams() > OutlierDetector.MAX_UPSTREAMS) {
                throw new AssertionError("kept " + d.upstreams() + " after " + (i + 1));
            }
        }
        assertTrue(d.ejected(null, HOST), "the ejection outlived the flood");
        d.result(a, HOST, 503, route);
        assertTrue(d.ejected(a, HOST), "the chained proxy kept its count");
        // A server new after the flood is still counted.
        for (int i = 0; i < 5; i++) d.result(null, "late.example:80", 503, null);
        assertTrue(d.ejected(null, "late.example:80"));
    }

    @Test
    void whenTheEjectedFillTheRoomNewUpstreamsGoUncountedUntilTheyWearOff() {
        OutlierDetector d = detector(OutlierDetection.builder().maxEjectionPercent(100).build(), 8);
        for (int h = 0; h < 8; h++) {
            for (int i = 0; i < 5; i++) d.result(null, "e" + h + ".example:80", 503, null);
        }
        assertEquals(8, d.upstreams());
        for (int i = 0; i < 5; i++) d.result(null, "new.example:80", 503, null);
        assertFalse(d.ejected(null, "new.example:80"), "no room to count it");
        assertEquals(8, d.upstreams());
        for (int h = 0; h < 8; h++) assertTrue(d.ejected(null, "e" + h + ".example:80"));

        // Once the ejections and their counts have worn off (30 s, then 10 s), there is room again.
        now.addAndGet(TimeUnit.SECONDS.toNanos(41));
        for (int i = 0; i < 5; i++) d.result(null, "new.example:80", 503, null);
        assertTrue(d.ejected(null, "new.example:80"));
        assertEquals(1, d.upstreams());
    }
}

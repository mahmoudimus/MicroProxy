package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.microproxy.TestSupport.eventually;

import com.sun.net.httpserver.HttpServer;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.lang.management.MemoryUsage;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.microproxy.OverloadManager.Trigger;
import org.microproxy.impl.OverloadProbe;
import org.microproxy.stats.Counter;
import org.microproxy.stats.Gauge;
import org.microproxy.stats.StatsRegistry;

/**
 * The overload manager: its triggers at and around their thresholds, its monitors (the heap
 * sampled after garbage collections, the client connections against their limit, the requests in
 * progress, the embedder's own), its gauges under Envoy's names, and its configuration from the
 * bootstrap, the command line and properties files.
 */
class OverloadManagerTest {

    private static final String FAKE = "test.fake";
    private static final String STOP_REQUESTS = "overload.envoy.overload_actions.stop_accepting_requests.";
    private static final String REDUCE_TIMEOUTS = "overload.envoy.overload_actions.reduce_timeouts.";

    /** A monitor whose pressure the test sets. */
    private static final class Fake {
        final AtomicReference<Double> pressure = new AtomicReference<>(0.0);

        double get() {
            return pressure.get();
        }

        void set(double p) {
            pressure.set(p);
        }
    }

    private static OverloadProbe.Handle handle(OverloadManager config, StatsRegistry registry) {
        return OverloadProbe.create(config, 0, () -> 0, -1, registry);
    }

    private static long gauge(StatsRegistry registry, String name) {
        return ((Gauge) registry.get(name)).value();
    }

    // --- triggers -----------------------------------------------------------------------------

    @Test
    void aThresholdTriggerActsFromItsThresholdUp() {
        Fake fake = new Fake();
        StatsRegistry registry = StatsRegistry.create();
        OverloadProbe.Handle o = handle(OverloadManager.builder().monitor(FAKE, fake::get)
                .action(OverloadAction.STOP_ACCEPTING_REQUESTS, Trigger.threshold(0.8)).build(), registry);
        fake.set(Math.nextDown(0.8));
        o.refresh();
        assertEquals(0, o.scale(OverloadAction.STOP_ACCEPTING_REQUESTS), "just below the threshold");
        assertEquals(0, gauge(registry, STOP_REQUESTS + "active"));
        assertEquals(0, gauge(registry, STOP_REQUESTS + "scale_percent"));
        fake.set(0.8);
        o.refresh();
        assertEquals(1, o.scale(OverloadAction.STOP_ACCEPTING_REQUESTS), "at the threshold: the edge counts as over");
        assertTrue(o.saturated(OverloadAction.STOP_ACCEPTING_REQUESTS));
        assertEquals(1, gauge(registry, STOP_REQUESTS + "active"));
        assertEquals(100, gauge(registry, STOP_REQUESTS + "scale_percent"));
        fake.set(0.95);
        o.refresh();
        assertEquals(1, o.scale(OverloadAction.STOP_ACCEPTING_REQUESTS), "above the threshold");
        fake.set(0.1);
        o.refresh();
        assertEquals(0, o.scale(OverloadAction.STOP_ACCEPTING_REQUESTS), "off again once the pressure falls");
        assertEquals(0, gauge(registry, STOP_REQUESTS + "active"));
        // The other actions are not configured: always 0, and no gauges.
        assertEquals(0, o.scale(OverloadAction.REDUCE_TIMEOUTS));
        assertNull(registry.get(REDUCE_TIMEOUTS + "active"));
    }

    @Test
    void aScaledTriggerGrowsFromItsScalingToItsSaturationThreshold() {
        Fake fake = new Fake();
        StatsRegistry registry = StatsRegistry.create();
        OverloadProbe.Handle o = handle(OverloadManager.builder().monitor(FAKE, fake::get)
                .action(OverloadAction.REDUCE_TIMEOUTS, Trigger.scaled(0.5, 0.9)).build(), registry);
        // pressure -> scale_percent, active
        Object[][] cases = {
            {0.0, 0L, 0L}, {0.5, 0L, 0L}, {Math.nextUp(0.5), 0L, 0L}, {0.6, 25L, 0L}, {0.7, 50L, 0L},
            {0.8, 75L, 0L}, {Math.nextDown(0.9), 99L, 0L}, {0.9, 100L, 1L}, {1.5, 100L, 1L},
        };
        for (Object[] c : cases) {
            fake.set((Double) c[0]);
            o.refresh();
            assertEquals(c[1], gauge(registry, REDUCE_TIMEOUTS + "scale_percent"), "scale_percent at " + c[0]);
            assertEquals(c[2], gauge(registry, REDUCE_TIMEOUTS + "active"), "active at " + c[0]);
        }
        fake.set(0.7);
        o.refresh();
        assertEquals(0.5, o.scale(OverloadAction.REDUCE_TIMEOUTS), 1e-9, "the midpoint");
        assertFalse(o.saturated(OverloadAction.REDUCE_TIMEOUTS));
    }

    @Test
    void triggersScaleParseAndRefuseNonsense() {
        Trigger t = Trigger.threshold(0.25);
        assertFalse(t.isScaled());
        assertEquals(0, t.scale(0.2499));
        assertEquals(1, t.scale(0.25));
        assertEquals(0, t.scale(Double.NaN));
        Trigger s = Trigger.scaled(0, 1);
        assertEquals(0, s.scale(0), "at the scaling threshold: not yet");
        assertEquals(0.25, s.scale(0.25), 1e-12);
        assertEquals(1, s.scale(1));
        assertEquals(Trigger.scaled(0.8, 0.95), Trigger.parse(" 0.8 : 0.95 "));
        assertEquals(Trigger.threshold(0.9).on(OverloadManager.HEAP), Trigger.parse("0.9@heap"));
        assertEquals(OverloadManager.CONNECTIONS, Trigger.parse("1@connections").monitor());
        assertEquals(OverloadManager.ACTIVE_REQUESTS, Trigger.parse("1@active-requests").monitor());
        assertEquals("custom.one", Trigger.parse("0.5:0.7@custom.one").monitor());
        assertEquals("0.8:0.95@" + OverloadManager.HEAP, Trigger.parse("0.8:0.95@heap").toString());
        assertEquals(Trigger.parse("0.5"), Trigger.parse(Trigger.threshold(0.5).toString()));
        for (String bad : List.of("1.1", "-0.1", "NaN", "0.9:0.8", "0.5:0.5", "x", "0.5:", "0.5@", "")) {
            assertThrows(IllegalArgumentException.class, () -> Trigger.parse(bad), bad);
        }
        assertThrows(IllegalArgumentException.class, () -> Trigger.threshold(Double.NaN));
        assertThrows(IllegalArgumentException.class, () -> Trigger.scaled(0.2, 1.01));
    }

    @Test
    void actionsAreNamedAsEnvoyNamesThem() {
        assertEquals("envoy.overload_actions.stop_accepting_requests", OverloadAction.STOP_ACCEPTING_REQUESTS.envoyName());
        assertEquals(OverloadAction.REDUCE_TIMEOUTS, OverloadAction.parse("reduce_timeouts"));
        assertEquals(OverloadAction.DISABLE_HTTP_KEEPALIVE, OverloadAction.parse("Disable-HTTP-Keepalive"));
        assertEquals(OverloadAction.REJECT_INCOMING_CONNECTIONS,
                OverloadAction.parse("envoy.overload_actions.reject_incoming_connections"));
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class, () -> OverloadAction.parse("shed"));
        assertTrue(e.getMessage().contains("stop_accepting_connections"), e.getMessage());
    }

    @Test
    void anActionTakesTheHighestOfItsTriggers() {
        Fake fake = new Fake();
        Fake other = new Fake();
        OverloadProbe.Handle o = handle(OverloadManager.builder().monitor(FAKE, fake::get).monitor("test.other", other::get)
                .action(OverloadAction.DISABLE_HTTP_KEEPALIVE, Trigger.threshold(0.9).on(FAKE))
                .action(OverloadAction.DISABLE_HTTP_KEEPALIVE, Trigger.scaled(0.2, 0.6).on("test.other"))
                .action(OverloadAction.STOP_ACCEPTING_REQUESTS, Trigger.threshold(0.5)).build(), StatsRegistry.create());
        fake.set(0.95);
        other.set(0.4);
        o.refresh();
        assertEquals(1, o.scale(OverloadAction.DISABLE_HTTP_KEEPALIVE), "the fake monitor's threshold trigger");
        assertEquals(1, o.scale(OverloadAction.STOP_ACCEPTING_REQUESTS), "a trigger on every monitor takes the highest");
        fake.set(0.1);
        o.refresh();
        assertEquals(0.5, o.scale(OverloadAction.DISABLE_HTTP_KEEPALIVE), 1e-9, "the other monitor's scaled trigger");
        assertEquals(0, o.scale(OverloadAction.STOP_ACCEPTING_REQUESTS));
        other.set(0.5);
        o.refresh();
        assertEquals(1, o.scale(OverloadAction.STOP_ACCEPTING_REQUESTS), "the other monitor reaches it too");
    }

    // --- monitors -----------------------------------------------------------------------------

    @Test
    void theHeapMonitorWeighsTheHeapInUseAgainstItsMaximum() {
        AtomicLong used = new AtomicLong(300);
        StatsRegistry registry = StatsRegistry.create();
        OverloadProbe.Handle fixed = OverloadProbe.create(OverloadManager.builder().heapMonitor(1000)
                .action(OverloadAction.STOP_ACCEPTING_REQUESTS, Trigger.threshold(0.9)).build(), 0, used::get, 4000, registry);
        fixed.refresh();
        assertEquals(1000, fixed.heapMax(), "a fixed maximum, whatever the JVM's");
        assertEquals(0.3, fixed.pressure(OverloadManager.HEAP), 1e-9);
        assertEquals(30, gauge(registry, "overload.envoy.resource_monitors.fixed_heap.pressure"));
        used.set(1200);
        fixed.refresh();
        assertEquals(1.2, fixed.pressure(OverloadManager.HEAP), 1e-9, "past the fixed maximum: over 1, as Envoy's");
        assertEquals(120, gauge(registry, "overload.envoy.resource_monitors.fixed_heap.pressure"));

        OverloadProbe.Handle share = OverloadProbe.create(OverloadManager.builder().heapMonitorFraction(0.5).build(), 0,
                used::get, 4000, StatsRegistry.create());
        assertEquals(2000, share.heapMax(), "half the JVM's maximum");
        share.refresh();
        assertEquals(0.6, share.pressure(OverloadManager.HEAP), 1e-9);
        OverloadProbe.Handle jvm = OverloadProbe.create(OverloadManager.builder().heapMonitor().build(), 0, used::get,
                4000, StatsRegistry.create());
        assertEquals(4000, jvm.heapMax());

        IllegalStateException e = assertThrows(IllegalStateException.class, () -> OverloadProbe.create(
                OverloadManager.builder().heapMonitor().build(), 0, used::get, -1, StatsRegistry.create()));
        assertTrue(e.getMessage().contains("-Xmx"), e.getMessage());
        // A fixed maximum needs none from the JVM.
        OverloadProbe.create(OverloadManager.builder().heapMonitor(10).build(), 0, used::get, -1, StatsRegistry.create());
    }

    @Test
    void aGarbageCollectionSamplesTheHeapAndRefreshes() {
        AtomicLong used = new AtomicLong(500);
        OverloadProbe.Handle o = OverloadProbe.create(OverloadManager.builder().heapMonitor(1000)
                .action(OverloadAction.STOP_ACCEPTING_REQUESTS, Trigger.threshold(0.9)).build(), 0, used::get, -1,
                StatsRegistry.create());
        o.refresh();
        assertEquals(0.5, o.pressure(OverloadManager.HEAP), 1e-9, "before any collection: the heap in use now");
        assertEquals(false, ((Map<?, ?>) monitor(o.describe(), 0)).get("sampled_after_gc"));
        used.set(990);
        o.notify("jmx.attribute.change");
        assertEquals(0.5, o.pressure(OverloadManager.HEAP), 1e-9, "another notification does nothing");
        o.notify(OverloadProbe.GC_NOTIFICATION);
        assertEquals(0.5, o.pressure(OverloadManager.HEAP), 1e-9, "nor does one without the collection's GcInfo");
        o.notifyGc(950);
        assertEquals(0.95, o.pressure(OverloadManager.HEAP), 1e-9,
                "a collection refreshes at once, with the heap its notification records, not the heap in use now");
        assertTrue(o.saturated(OverloadAction.STOP_ACCEPTING_REQUESTS));
        o.refresh();
        assertEquals(0.95, o.pressure(OverloadManager.HEAP), 1e-9,
                "between collections, the heap after the latest one: garbage is not pressure");
        o.notifyGc(200);
        assertEquals(0.2, o.pressure(OverloadManager.HEAP), 1e-9);
        assertFalse(o.saturated(OverloadAction.STOP_ACCEPTING_REQUESTS));
        Map<?, ?> heap = (Map<?, ?>) monitor(o.describe(), 0);
        assertEquals(true, heap.get("sampled_after_gc"));
        assertEquals(200L, heap.get("used_bytes"));
    }

    @Test
    void pausesThatRecordNoUsageAreIgnoredAndOnlyHeapPoolsCount() {
        // ZGC's and Shenandoah's pauses notify with every pool's usage zero, committed included,
        // while the heap still holds the garbage the cycle has yet to reclaim (the heap in use now:
        // 990 of 1000).
        AtomicLong used = new AtomicLong(990);
        OverloadProbe.Handle o = OverloadProbe.create(OverloadManager.builder().heapMonitor(1000)
                .action(OverloadAction.STOP_ACCEPTING_REQUESTS, Trigger.threshold(0.9))
                .failReadinessOnStopAcceptingRequests(true).build(), 0, used::get, -1, StatsRegistry.create());
        o.notify(OverloadProbe.gcNotification("ZGC Cycles", "end of GC cycle", OverloadProbe.heapUsage(200)));
        assertEquals(0.2, o.pressure(OverloadManager.HEAP), 1e-9);
        Map<String, MemoryUsage> nothing = new LinkedHashMap<>();
        for (String pool : OverloadProbe.heapPools()) nothing.put(pool, new MemoryUsage(0, 0, 0, 0));
        for (String[] pause : List.of(new String[] {"ZGC Pauses", "end of GC pause"},
                new String[] {"ZGC Minor Pauses", "end of GC pause"}, new String[] {"ZGC Major Pauses", "end of GC pause"},
                new String[] {"Shenandoah Pauses", "Init Mark"}, new String[] {"Shenandoah Pauses", "Final Mark"})) {
            o.notify(OverloadProbe.gcNotification(pause[0], pause[1], nothing));
            assertEquals(0.2, o.pressure(OverloadManager.HEAP), 1e-9, pause[0] + " " + pause[1] + " records nothing");
            assertFalse(o.failsReadiness());
        }
        assertEquals(-1, OverloadProbe.heapAfterGc(OverloadProbe.gcNotification("ZGC Pauses", "end of GC pause", nothing)));
        assertEquals(-1, OverloadProbe.heapAfterGc(OverloadProbe.gcNotification("ZGC Cycles", "end of GC cycle",
                Map.of("Metaspace", new MemoryUsage(0, 5000, 5000, -1)))), "no heap pool recorded");
        // The next cycle's end records the heap: taken, summed over the heap's pools only.
        Map<String, MemoryUsage> withMetaspace = new LinkedHashMap<>(OverloadProbe.heapUsage(400));
        withMetaspace.put("Metaspace", new MemoryUsage(0, 5000, 5000, -1));
        o.notify(OverloadProbe.gcNotification("ZGC Cycles", "end of GC cycle", withMetaspace));
        assertEquals(0.4, o.pressure(OverloadManager.HEAP), 1e-9, "non-heap pools do not count");
        Map<String, MemoryUsage> split = new LinkedHashMap<>();
        long each = 100;
        for (String pool : OverloadProbe.heapPools()) split.put(pool, new MemoryUsage(0, each, each, -1));
        assertEquals(each * OverloadProbe.heapPools().size(),
                OverloadProbe.heapAfterGc(OverloadProbe.gcNotification("G1 Old Generation", "end of major GC", split)),
                "every heap pool counts");
    }

    /** What follows the scale may take its time, which another refresh does not wait for. */
    @Test
    void waitsFollowTheScaleWithoutHoldingUpTheNextRefresh() throws Exception {
        AtomicLong used = new AtomicLong();
        OverloadProbe.Handle o = OverloadProbe.create(OverloadManager.builder().heapMonitor(1000)
                .action(OverloadAction.REDUCE_TIMEOUTS, Trigger.threshold(0.9)).build(), 0, used::get, -1, StatsRegistry.create());
        List<Double> scales = new java.util.concurrent.CopyOnWriteArrayList<>();
        o.onTimeoutsScaled(() -> {
            scales.add(o.scale(OverloadAction.REDUCE_TIMEOUTS));
            Thread other = Thread.ofPlatform().daemon().start(o::refresh);
            try {
                assertTrue(other.join(Duration.ofSeconds(10)), "the other refresh waits");
            } catch (InterruptedException e) {
                throw new AssertionError(e);
            }
        });
        o.notifyGc(950);
        assertEquals(List.of(1.0), scales);
        o.notifyGc(960);
        assertEquals(List.of(1.0), scales, "the same scale");
        o.notifyGc(100);
        assertEquals(List.of(1.0, 0.0), scales);
    }

    /**
     * Once stop() returns, nothing it stopped runs: not what follows a change of the scale either, even
     * with its thread interrupted (whose interrupt it keeps).
     */
    @org.junit.jupiter.params.ParameterizedTest
    @org.junit.jupiter.params.provider.ValueSource(booleans = {false, true})
    void stopWaitsForWhatFollowsTheScale(boolean interrupted) throws Exception {
        AtomicLong used = new AtomicLong();
        OverloadProbe.Handle o = OverloadProbe.create(OverloadManager.builder().heapMonitor(1000)
                .action(OverloadAction.REDUCE_TIMEOUTS, Trigger.threshold(0.9)).build(), 0, used::get, -1, StatsRegistry.create());
        java.util.concurrent.CountDownLatch inCallback = new java.util.concurrent.CountDownLatch(1);
        java.util.concurrent.CountDownLatch release = new java.util.concurrent.CountDownLatch(1);
        List<String> order = new java.util.concurrent.CopyOnWriteArrayList<>();
        o.onTimeoutsScaled(() -> {
            inCallback.countDown();
            try {
                TestSupport.await(release, 10, TimeUnit.SECONDS);
            } catch (InterruptedException e) {
                throw new AssertionError(e);
            }
            order.add("callback");
        });
        Thread gc = Thread.ofPlatform().daemon().start(() -> o.notifyGc(950));
        assertTrue(inCallback.await(10, java.util.concurrent.TimeUnit.SECONDS));
        Thread stopping = Thread.ofPlatform().daemon().start(() -> {
            if (interrupted) Thread.currentThread().interrupt();
            o.stop();
            order.add(Thread.currentThread().isInterrupted() == interrupted ? "stopped" : "interrupt lost");
        });
        // It returned, or it waits for the callback to end.
        while (stopping.isAlive() && !o.waitsForCallbacks(stopping)) Thread.onSpinWait();
        release.countDown();
        stopping.join(10_000);
        gc.join(10_000);
        assertEquals(List.of("callback", "stopped"), order);
    }

    @Test
    void theRealGarbageCollectorsAreListenedToUntilStopped() {
        // A started manager without a timer refresh (a long interval) refreshes only when a
        // collection is notified; its own monitor counts the refreshes. The heap in use "now" is
        // half the monitor's maximum, so a pressure near 0 shows the heap came from the
        // collection's notification.
        long max = Long.MAX_VALUE / 2;
        AtomicLong refreshes = new AtomicLong();
        OverloadProbe.Handle o = OverloadProbe.create(OverloadManager.builder().heapMonitor(max)
                .monitor(FAKE, () -> refreshes.incrementAndGet() * 0).refreshInterval(Duration.ofDays(1)).build(),
                0, () -> max / 2, -1, StatsRegistry.create());
        o.start();
        try {
            assertTrue(o.gcListeners() > 0, "listens to the JVM's collectors");
            assertEquals(0.5, o.pressure(OverloadManager.HEAP), 1e-9, "before any collection: the heap in use now");
            eventually("a collection is noticed", () -> {
                System.gc();
                return Boolean.TRUE.equals(((Map<?, ?>) monitor(o.describe(), 0)).get("sampled_after_gc"));
            });
            long usedAfterGc = ((Number) ((Map<?, ?>) monitor(o.describe(), 0)).get("used_bytes")).longValue();
            assertTrue(usedAfterGc > 0 && usedAfterGc <= Runtime.getRuntime().maxMemory(),
                    "the heap the collection left, not the heap in use now: " + usedAfterGc);
            assertTrue(o.pressure(OverloadManager.HEAP) < 0.01, "pressure " + o.pressure(OverloadManager.HEAP));
        } finally {
            o.stop();
        }
        assertEquals(0, o.gcListeners(), "stopped listening");
        long afterStop = refreshes.get();
        // A second manager, still listening, shows when a collection has been notified; the
        // stopped one must not have been told of it.
        AtomicLong sentinel = new AtomicLong();
        OverloadProbe.Handle s = OverloadProbe.create(OverloadManager.builder().heapMonitor(max)
                .monitor(FAKE, () -> sentinel.incrementAndGet() * 0).refreshInterval(Duration.ofDays(1)).build(),
                0, () -> 1, -1, StatsRegistry.create());
        s.start();
        try {
            long sentinelBefore = sentinel.get();
            eventually("the second manager notices a collection", () -> {
                System.gc();
                return sentinel.get() > sentinelBefore;
            });
        } finally {
            s.stop();
        }
        assertEquals(afterStop, refreshes.get(), "a stopped manager is no longer told of collections");
        // Without the heap monitor there is nothing to listen for.
        OverloadProbe.Handle noHeap = OverloadProbe.create(OverloadManager.builder().monitor(FAKE, () -> 0).build(), 0,
                () -> 1, -1, StatsRegistry.create());
        noHeap.start();
        assertEquals(0, noHeap.gcListeners());
        noHeap.stop();
    }

    @Test
    void theConnectionsMonitorWeighsTheClientConnectionsAgainstTheirLimit() {
        StatsRegistry registry = StatsRegistry.create();
        OverloadProbe.Handle o = OverloadProbe.create(OverloadManager.builder().connectionsMonitor()
                .action(OverloadAction.REJECT_INCOMING_CONNECTIONS, Trigger.threshold(0.75)).build(), 4, () -> 0, -1,
                registry);
        o.refresh();
        assertEquals(0, o.pressure(OverloadManager.CONNECTIONS));
        assertEquals(List.of(true, true), o.admit(2));
        o.refresh();
        assertEquals(0.5, o.pressure(OverloadManager.CONNECTIONS), 1e-9);
        assertEquals(50, gauge(registry, "overload.envoy.resource_monitors.global_downstream_max_connections.pressure"));
        assertFalse(o.saturated(OverloadAction.REJECT_INCOMING_CONNECTIONS));
        assertEquals(List.of(true, true, false), o.admit(3), "the limit refuses the fifth");
        o.refresh();
        assertEquals(1, o.pressure(OverloadManager.CONNECTIONS), 1e-9);
        assertTrue(o.saturated(OverloadAction.REJECT_INCOMING_CONNECTIONS));
        o.release();
        o.refresh();
        assertEquals(0.75, o.pressure(OverloadManager.CONNECTIONS), 1e-9);
        assertTrue(o.saturated(OverloadAction.REJECT_INCOMING_CONNECTIONS), "3 of 4: at the threshold");
        o.release();
        o.refresh();
        assertFalse(o.saturated(OverloadAction.REJECT_INCOMING_CONNECTIONS));
        Map<?, ?> m = (Map<?, ?>) monitor(o.describe(), 0);
        assertEquals(2, m.get("current"));
        assertEquals(4, m.get("limit"));

        IllegalStateException e = assertThrows(IllegalStateException.class, () -> OverloadProbe.create(
                OverloadManager.builder().connectionsMonitor().build(), 0, () -> 0, -1, StatsRegistry.create()));
        assertTrue(e.getMessage().contains("--global-downstream-max-connections"), e.getMessage());
    }

    @Test
    void overloadShowsEachMonitorAsTheLatestRefreshReadIt() {
        AtomicLong used = new AtomicLong(420);
        OverloadProbe.Handle o = OverloadProbe.create(OverloadManager.builder().heapMonitor(1000).connectionsMonitor()
                .activeRequestsMonitor(10).build(), 10, used::get, -1, StatsRegistry.create());
        o.admit(5);
        o.requestStarted();
        o.requestStarted();
        o.refresh();
        // Changes after the refresh show at the next one, details and pressures alike.
        used.set(900);
        o.admit(4);
        for (int i = 0; i < 6; i++) o.requestStarted();
        Map<String, Object> d = o.describe();
        Map<?, ?> heap = (Map<?, ?>) monitor(d, 0);
        assertEquals(0.42, heap.get("pressure"));
        assertEquals(420L, heap.get("used_bytes"), "the heap the pressure was worked out from");
        Map<?, ?> connections = (Map<?, ?>) monitor(d, 1);
        assertEquals(0.5, connections.get("pressure"));
        assertEquals(5, connections.get("current"));
        assertEquals(10, connections.get("limit"));
        Map<?, ?> requests = (Map<?, ?>) monitor(d, 2);
        assertEquals(0.2, requests.get("pressure"));
        assertEquals(2L, requests.get("current"));
        o.refresh();
        d = o.describe();
        assertEquals(0.9, ((Map<?, ?>) monitor(d, 0)).get("pressure"));
        assertEquals(900L, ((Map<?, ?>) monitor(d, 0)).get("used_bytes"));
        assertEquals(9, ((Map<?, ?>) monitor(d, 1)).get("current"));
        assertEquals(8L, ((Map<?, ?>) monitor(d, 2)).get("current"));
        // Before the first refresh there is no reading: pressure 0 and nothing besides.
        Map<?, ?> unread = (Map<?, ?>) monitor(OverloadProbe.create(OverloadManager.builder().heapMonitor(1000).build(), 0,
                used::get, -1, StatsRegistry.create()).describe(), 0);
        assertEquals(0.0, unread.get("pressure"));
        assertFalse(unread.containsKey("used_bytes"), unread.toString());
    }

    @Test
    void theActiveRequestsMonitorCountsRequestsInProgress() {
        OverloadProbe.Handle o = OverloadProbe.create(OverloadManager.builder().activeRequestsMonitor(4).build(), 0,
                () -> 0, -1, StatsRegistry.create());
        o.requestStarted();
        o.requestStarted();
        o.requestStarted();
        o.refresh();
        assertEquals(0.75, o.pressure(OverloadManager.ACTIVE_REQUESTS), 1e-9);
        o.requestEnded();
        o.refresh();
        assertEquals(0.5, o.pressure(OverloadManager.ACTIVE_REQUESTS), 1e-9);
    }

    @Test
    void aMonitorThatFailsKeepsItsPressureAndIsCounted() {
        Fake fake = new Fake();
        AtomicReference<RuntimeException> failure = new AtomicReference<>();
        StatsRegistry registry = StatsRegistry.create();
        OverloadProbe.Handle o = handle(OverloadManager.builder().monitor(FAKE, () -> {
            RuntimeException e = failure.get();
            if (e != null) throw e;
            return fake.get();
        }).action(OverloadAction.STOP_ACCEPTING_REQUESTS, Trigger.threshold(0.5)).build(), registry);
        fake.set(0.6);
        o.refresh();
        assertTrue(o.saturated(OverloadAction.STOP_ACCEPTING_REQUESTS));
        failure.set(new IllegalStateException("cannot measure"));
        fake.set(0);
        o.refresh();
        assertEquals(0.6, o.pressure(FAKE), 1e-9, "the last pressure stays");
        assertTrue(o.saturated(OverloadAction.STOP_ACCEPTING_REQUESTS));
        assertEquals(1, ((Counter) registry.get("overload.test.fake.failed_updates")).value());
        failure.set(null);
        fake.set(Double.NaN);
        o.refresh();
        assertEquals(0, o.pressure(FAKE), "not a number counts as none");
        fake.set(-3);
        o.refresh();
        assertEquals(0, o.pressure(FAKE), "nor does a negative pressure");
    }

    // --- the builder ----------------------------------------------------------------------------

    @Test
    void theBuilderRefusesWhatCannotWork() {
        IllegalStateException none = assertThrows(IllegalStateException.class, () -> OverloadManager.builder()
                .action(OverloadAction.REDUCE_TIMEOUTS, Trigger.threshold(0.5)).build());
        assertTrue(none.getMessage().contains("no resource monitor"), none.getMessage());
        IllegalStateException missing = assertThrows(IllegalStateException.class, () -> OverloadManager.builder()
                .heapMonitor().action(OverloadAction.REDUCE_TIMEOUTS, Trigger.threshold(0.5).on("connections")).build());
        assertTrue(missing.getMessage().contains(OverloadManager.CONNECTIONS), missing.getMessage());
        assertThrows(IllegalArgumentException.class, () -> OverloadManager.builder().heapMonitor()
                .action(OverloadAction.REDUCE_TIMEOUTS, Trigger.threshold(0.5))
                .action(OverloadAction.REDUCE_TIMEOUTS, Trigger.scaled(0.1, 0.2)), "two triggers on every monitor");
        assertThrows(IllegalArgumentException.class, () -> OverloadManager.builder().monitor("heap", () -> 0));
        assertThrows(IllegalArgumentException.class, () -> OverloadManager.builder().monitor(OverloadManager.HEAP, () -> 0));
        assertThrows(IllegalArgumentException.class, () -> OverloadManager.builder().monitor("a b", () -> 0));
        assertThrows(IllegalArgumentException.class, () -> OverloadManager.builder().monitor("a..b", () -> 0));
        assertThrows(IllegalArgumentException.class, () -> OverloadManager.builder().monitor("x", () -> 0).monitor("x", () -> 0));
        assertThrows(IllegalArgumentException.class, () -> OverloadManager.builder().activeRequestsMonitor(0));
        assertThrows(IllegalArgumentException.class, () -> OverloadManager.builder().heapMonitor(0));
        assertThrows(IllegalArgumentException.class, () -> OverloadManager.builder().heapMonitorFraction(0));
        assertThrows(IllegalArgumentException.class, () -> OverloadManager.builder().heapMonitorFraction(1.5));
        assertThrows(IllegalArgumentException.class, () -> OverloadManager.builder().refreshInterval(Duration.ZERO));
        assertThrows(IllegalArgumentException.class, () -> OverloadManager.builder().action("reduce_timeouts"));
        // Monitors without actions show their pressure only.
        assertEquals(List.of(OverloadManager.HEAP), OverloadManager.builder().heapMonitor().build().monitorNames());
        // Failing readiness on stop_accepting_requests needs that action, or it never fails.
        IllegalStateException readiness = assertThrows(IllegalStateException.class, () -> OverloadManager.builder()
                .heapMonitor().action(OverloadAction.REDUCE_TIMEOUTS, Trigger.scaled(0.8, 0.95))
                .failReadinessOnStopAcceptingRequests(true).build());
        assertTrue(readiness.getMessage().contains("stop_accepting_requests"), readiness.getMessage());
        assertThrows(IllegalStateException.class, () -> OverloadManager.builder().heapMonitor()
                .failReadinessOnStopAcceptingRequests(true).build());
        assertTrue(OverloadManager.builder().heapMonitor().failReadinessOnStopAcceptingRequests(true)
                .action(OverloadAction.STOP_ACCEPTING_REQUESTS, Trigger.threshold(0.9).on("heap")).build()
                .failsReadinessOnStopAcceptingRequests());
        assertFalse(OverloadManager.builder().heapMonitor().failReadinessOnStopAcceptingRequests(false).build()
                .failsReadinessOnStopAcceptingRequests());
    }

    @Test
    void heapSizesAreBytesOrAShareOfTheJvmsMaximum() {
        assertEquals(1L << 30, OverloadManager.builder().heapMonitor("1g").build().heapMaxBytes());
        assertEquals(1L << 30, OverloadManager.builder().heapMonitor("1024M").build().heapMaxBytes());
        assertEquals(512L << 10, OverloadManager.builder().heapMonitor("512kb").build().heapMaxBytes());
        assertEquals(123456789, OverloadManager.builder().heapMonitor("123456789").build().heapMaxBytes());
        OverloadManager share = OverloadManager.builder().heapMonitor("90%").build();
        assertEquals(0, share.heapMaxBytes());
        assertEquals(0.9, share.heapMaxFraction(), 1e-12);
        assertEquals(1, OverloadManager.builder().heapMonitor("100%").build().heapMaxFraction());
        for (String bad : List.of("0", "-1g", "0%", "101%", "lots", "1t", "", "99999999999g")) {
            assertThrows(IllegalArgumentException.class, () -> OverloadManager.builder().heapMonitor(bad), bad);
        }
    }

    // --- running in a proxy --------------------------------------------------------------------

    @Test
    void aProxyCountsItsRequestsInProgressForTheActiveRequestsMonitor() throws Exception {
        CountDownLatch arrived = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        HttpServer origin = TestSupport.origin(exchange -> {
            if (exchange.getRequestURI().getPath().equals("/slow")) {
                arrived.countDown();
                try {
                    TestSupport.await(release, 20, TimeUnit.SECONDS);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
            }
            TestSupport.fixed(200, "ok").handle(exchange);
        });
        HttpProxyServer proxy = TestBootstrap.bootstrap().withPort(0)
                .withOverloadManager(OverloadManager.builder().activeRequestsMonitor(2)
                        .action(OverloadAction.REDUCE_TIMEOUTS, Trigger.threshold(0.5)).build())
                .start();
        try {
            assertEquals(0, OverloadProbe.pressure(proxy, OverloadManager.ACTIVE_REQUESTS), "measured once at start");
            CompletableFuture<String> slow = CompletableFuture.supplyAsync(
                    () -> TestSupport.get(TestSupport.client(proxy), TestSupport.url(origin, "/slow")).body());
            assertTrue(arrived.await(10, TimeUnit.SECONDS));
            OverloadProbe.refresh(proxy);
            assertEquals(0.5, OverloadProbe.pressure(proxy, OverloadManager.ACTIVE_REQUESTS), 1e-9);
            assertEquals(1, OverloadProbe.scale(proxy, OverloadAction.REDUCE_TIMEOUTS));
            assertEquals("ok", TestSupport.get(TestSupport.client(proxy), TestSupport.url(origin, "/fast")).body());
            release.countDown();
            assertEquals("ok", slow.get(20, TimeUnit.SECONDS));
            eventually("no request in progress", () -> {
                OverloadProbe.refresh(proxy);
                return OverloadProbe.pressure(proxy, OverloadManager.ACTIVE_REQUESTS) == 0;
            });
            assertEquals(0, OverloadProbe.scale(proxy, OverloadAction.REDUCE_TIMEOUTS));
        } finally {
            release.countDown();
            proxy.abort();
            origin.stop(0);
        }
    }

    @Test
    void aProxyRefreshesOnItsTimerAndStopsWithIt() {
        Fake fake = new Fake();
        HttpProxyServer proxy = TestBootstrap.bootstrap().withPort(0).withName("overload-timer")
                .withOverloadManager(OverloadManager.builder().heapMonitor(Long.MAX_VALUE / 2).monitor(FAKE, fake::get)
                        .action(OverloadAction.DISABLE_HTTP_KEEPALIVE, Trigger.threshold(0.5))
                        .refreshInterval(Duration.ofMillis(20)).build())
                .start();
        try {
            assertTrue(OverloadProbe.gcListeners(proxy) > 0);
            fake.set(0.7);
            eventually("the timer refreshes", () -> OverloadProbe.scale(proxy, OverloadAction.DISABLE_HTTP_KEEPALIVE) == 1);
            assertTrue(Thread.getAllStackTraces().keySet().stream().anyMatch(t -> t.getName().equals("overload-timer-overload")));
        } finally {
            proxy.stop();
        }
        assertEquals(0, OverloadProbe.gcListeners(proxy), "the collectors are no longer listened to");
        assertTrue(Thread.getAllStackTraces().keySet().stream().noneMatch(t -> t.getName().equals("overload-timer-overload")),
                "the timer thread has ended");
    }

    @Test
    void aProxyWithoutTheConnectionLimitRefusesTheConnectionsMonitor() {
        HttpProxyServerBootstrap b = TestBootstrap.bootstrap().withPort(0).withGlobalDownstreamMaxConnections(0)
                .withOverloadManager(OverloadManager.builder().connectionsMonitor().build());
        IllegalStateException e = assertThrows(IllegalStateException.class, b::start);
        assertTrue(e.getMessage().contains("global_downstream_max_connections"), e.getMessage());
        HttpProxyServer proxy = b.withGlobalDownstreamMaxConnections(10).start();
        try {
            assertEquals(0, OverloadProbe.pressure(proxy, OverloadManager.CONNECTIONS));
            assertTrue(Double.isNaN(OverloadProbe.pressure(proxy, OverloadManager.HEAP)), "not monitored");
            // A clone runs its own, on the same configuration and the shared connection count.
            HttpProxyServer clone = proxy.clone().withPort(0).start();
            try {
                assertEquals(0, OverloadProbe.pressure(clone, OverloadManager.CONNECTIONS));
                assertTrue(clone != proxy);
            } finally {
                clone.abort();
            }
        } finally {
            proxy.abort();
        }
    }

    // --- configuration -------------------------------------------------------------------------

    private static HttpProxyServerBootstrap parse(String... args) throws IOException {
        return Launcher.parse(args, new PrintStream(new ByteArrayOutputStream(), true)).bootstrap();
    }

    @Test
    void flagsConfigureTheOverloadManager() throws IOException {
        OverloadManager usual = parse().getOverloadManager();
        assertTrue(usual.monitorsConnections() && !usual.monitorsHeap(), "by default the connections alone");
        assertEquals(java.util.Map.of(OverloadAction.REDUCE_TIMEOUTS, List.of(Trigger.scaled(0.8, 0.95))), usual.actions());
        assertNull(parse("--global-downstream-max-connections", "0").getOverloadManager(), "nothing to monitor");
        OverloadManager m = parse("--overload-heap-max", "90%", "--overload-max-active-requests", "500",
                "--global-downstream-max-connections", "100", "--overload-connections",
                "--overload-action", "reduce_timeouts=0.8:0.95", "--overload-action", "stop_accepting_requests=0.95@heap",
                "--overload-action", "stop_accepting_requests=1@connections",
                "--overload-refresh-interval", "250", "--overload-fail-readiness").getOverloadManager();
        assertTrue(m.monitorsHeap());
        assertEquals(0.9, m.heapMaxFraction(), 1e-12);
        assertTrue(m.monitorsConnections());
        assertEquals(500, m.maxActiveRequests());
        assertEquals(List.of(Trigger.scaled(0.8, 0.95)), m.actions().get(OverloadAction.REDUCE_TIMEOUTS));
        assertEquals(List.of(Trigger.threshold(0.95).on("heap"), Trigger.threshold(1).on("connections")),
                m.actions().get(OverloadAction.STOP_ACCEPTING_REQUESTS));
        assertEquals(Duration.ofMillis(250), m.refreshInterval());
        assertTrue(m.failsReadinessOnStopAcceptingRequests());

        for (String[] bad : List.of(new String[] {"--overload-action", "shed=0.5", "--overload-heap-max", "1g"},
                new String[] {"--overload-action", "reduce_timeouts=2", "--overload-heap-max", "1g"},
                new String[] {"--overload-action", "reduce_timeouts=0.5"},
                new String[] {"--overload-action", "reduce_timeouts=0.5@connections", "--overload-heap-max", "1g"},
                new String[] {"--overload-heap-max", "lots"},
                new String[] {"--overload-max-active-requests", "0"},
                new String[] {"--overload-refresh-interval", "0", "--overload-heap-max", "1g"},
                new String[] {"--overload-heap-max", "90%", "--overload-fail-readiness", "--overload-action",
                        "reduce_timeouts=0.8:0.95"},
                new String[] {"--overload-heap-max", "1g", "--overload-action", "stop_accepting_requests=0.9@heap",
                        "--overload-action", "stop_accepting_requests=0.8@heap"},
                new String[] {"--overload-action"})) {
            assertThrows(IllegalArgumentException.class, () -> parse(bad), String.join(" ", bad));
        }
    }

    @Test
    void propertiesConfigureTheOverloadManagerAndFlagsAddToThem(@TempDir Path dir) throws IOException {
        Path props = dir.resolve("overload.properties");
        Files.writeString(props, """
                global_downstream_max_connections=50
                overload.heap_max=2g
                overload.connections=true
                overload.max_active_requests=300
                overload.action.reduce_timeouts=0.7:0.9
                overload.action.disable_http_keepalive=0.8
                overload.action.stop_accepting_requests=0.95@heap
                overload.action.stop_accepting_connections=0.97
                overload.action.reject_incoming_connections=0.99@connections
                overload.refresh_interval=500
                overload.fail_readiness=true
                """);
        OverloadManager m = parse("--config", props.toString()).getOverloadManager();
        assertEquals(2L << 30, m.heapMaxBytes());
        assertTrue(m.monitorsConnections());
        assertEquals(300, m.maxActiveRequests());
        assertEquals(5, m.actions().size());
        assertEquals(List.of(Trigger.threshold(0.99).on(OverloadManager.CONNECTIONS)),
                m.actions().get(OverloadAction.REJECT_INCOMING_CONNECTIONS));
        assertEquals(Duration.ofMillis(500), m.refreshInterval());
        assertTrue(m.failsReadinessOnStopAcceptingRequests());

        OverloadManager more = parse("--config", props.toString(), "--overload-action",
                "stop_accepting_requests=0.9@connections", "--overload-refresh-interval", "100").getOverloadManager();
        assertEquals(2, more.actions().get(OverloadAction.STOP_ACCEPTING_REQUESTS).size(), "the flag adds a trigger");
        assertEquals(Duration.ofMillis(100), more.refreshInterval(), "and overrides the file");
        assertEquals(2L << 30, more.heapMaxBytes(), "the file's monitors stay");

        OverloadManager tighter = parse("--config", props.toString(), "--overload-action", "stop_accepting_requests=0.9@heap",
                "--overload-action", "stop_accepting_connections=0.8:0.9").getOverloadManager();
        assertEquals(List.of(Trigger.threshold(0.9).on("heap")), tighter.actions().get(OverloadAction.STOP_ACCEPTING_REQUESTS),
                "a flag replaces the file's trigger on the same action and monitor");
        assertEquals(List.of(Trigger.scaled(0.8, 0.9)), tighter.actions().get(OverloadAction.STOP_ACCEPTING_CONNECTIONS),
                "and the file's trigger on every monitor");
        assertEquals(List.of(Trigger.scaled(0.7, 0.9)), tighter.actions().get(OverloadAction.REDUCE_TIMEOUTS),
                "the file's other triggers stay");
        IllegalArgumentException twice = assertThrows(IllegalArgumentException.class, () -> parse("--config",
                props.toString(), "--overload-action", "stop_accepting_requests=0.95@heap", "--overload-action",
                "stop_accepting_requests=0.9@heap"));
        assertTrue(twice.getMessage().contains("already"), "two flags on one action and monitor conflict, even when"
                + " the first equals the file's trigger: " + twice.getMessage());

        Files.writeString(props, "overload.action.reduce_timeouts=0.5\n");
        assertThrows(IllegalArgumentException.class, () -> parse("--config", props.toString()),
                "an action without a monitor");
        Files.writeString(props, "overload.heap_max=1g\noverload.action.reduce_timeouts=0.9:0.1\n");
        assertThrows(IllegalArgumentException.class, () -> parse("--config", props.toString()));
        Files.writeString(props, "overload.heap_max=1g\noverload.action.reduce_timeouts=0.8:0.9\noverload.fail_readiness=true\n");
        IllegalArgumentException readiness = assertThrows(IllegalArgumentException.class,
                () -> parse("--config", props.toString()), "failing readiness without stop_accepting_requests");
        assertTrue(readiness.getMessage().contains("stop_accepting_requests"), readiness.getMessage());
    }

    private static Object monitor(Map<String, Object> described, int index) {
        return ((List<?>) described.get("monitors")).get(index);
    }

    /** An Error costs one refresh and not the thread: the actions in force would stay so for good. */
    @Test
    void anErrorDoesNotEndTheRefreshing() throws Exception {
        java.util.concurrent.atomic.AtomicInteger asked = new java.util.concurrent.atomic.AtomicInteger();
        HttpProxyServer proxy = TestBootstrap.bootstrap().withPort(0)
                .withAdmin(new java.net.InetSocketAddress(TestSupport.LOOPBACK, 0))
                .withOverloadManager(OverloadManager.builder().monitor("mine", () -> {
                    int n = asked.incrementAndGet();
                    if (n == 2) throw new OutOfMemoryError("Java heap space");
                    return n < 3 ? 1 : 0;
                }).action("stop_accepting_requests=0.9").failReadinessOnStopAcceptingRequests(true)
                        .refreshInterval(java.time.Duration.ofMillis(50)).build()).start();
        try {
            TestSupport.eventually("ready again", () -> {
                try {
                    return TestSupport.rawExchange(proxy.getAdminAddress(),
                            "GET /ready HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").startsWith("HTTP/1.1 200");
                } catch (java.io.IOException e) {
                    return false;
                }
            });
        } finally {
            proxy.abort();
        }
    }
}

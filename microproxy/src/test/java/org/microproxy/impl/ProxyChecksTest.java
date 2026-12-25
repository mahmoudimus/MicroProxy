package org.microproxy.impl;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.util.concurrent.CountDownLatch;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.microproxy.TestSupport;

/** {@link ProxyChecks}: one check of a proxy at a time, whose result holds for a while. */
@Timeout(60)
class ProxyChecksTest {

    private final AtomicLong now = new AtomicLong();
    private final AtomicInteger asked = new AtomicInteger();
    private final AtomicInteger counted = new AtomicInteger();
    private final AtomicBoolean answers = new AtomicBoolean();
    private final ProxyChecks checks = new ProxyChecks(now::get);

    private void failed(String key, CountDownLatch until) {
        checks.failed(key, 20_000, () -> {
            asked.incrementAndGet();
            try {
                until.await();
            } catch (InterruptedException e) {
                return false;
            }
            return answers.get();
        }, (at, over) -> {
            if (!over.getAsBoolean()) counted.incrementAndGet();
            times.add(at);
        });
    }

    private final java.util.List<Long> times = new java.util.concurrent.CopyOnWriteArrayList<>();

    /** What failed before a success of the proxy counts no more; what failed after it does, as of when it did. */
    @Test
    void aSuccessMeanwhileEndsWhatWasBefore() {
        CountDownLatch until = new CountDownLatch(1);
        now.set(10);
        failed("a", until);
        failed("a", until);
        checks.succeeded("a");
        now.set(20);
        failed("a", until);
        now.set(30);
        until.countDown();
        TestSupport.eventually("counted", () -> counted.get() == 1);
        assertEquals(java.util.List.of(20L), times);
        assertEquals(1, asked.get());
        // A success ends a result, too: the next failure has the proxy asked again.
        TestSupport.eventually("asked again", () -> {
            checks.succeeded("a");
            failed("a", until);
            return asked.get() == 2;
        });
    }

    /** One that comes just as the failures are counted is seen by each. */
    @Test
    void aSuccessIsSeenAsTheFailuresAreCounted() {
        CountDownLatch until = new CountDownLatch(1);
        java.util.List<Boolean> over = new java.util.concurrent.CopyOnWriteArrayList<>();
        for (int i = 0; i < 2; i++) {
            checks.failed("a", 20_000, () -> {
                try {
                    until.await();
                } catch (InterruptedException e) {
                    return true;
                }
                return false;
            }, (at, isOver) -> {
                over.add(isOver.getAsBoolean());
                checks.succeeded("a");
            });
        }
        until.countDown();
        TestSupport.eventually("both", () -> over.size() == 2);
        assertEquals(java.util.List.of(false, true), over);
    }

    /** As long as failures are being counted, a success is one for them, however long that takes. */
    @Test
    void aSuccessIsSeenByFailuresThatTakeLongToCount() throws Exception {
        CountDownLatch counting = new CountDownLatch(1);
        CountDownLatch go = new CountDownLatch(1);
        java.util.concurrent.CompletableFuture<Boolean> over = new java.util.concurrent.CompletableFuture<>();
        checks.failed("a", 20_000, () -> false, (at, isOver) -> {
            counting.countDown();
            try {
                go.await();
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            over.complete(isOver.getAsBoolean());
        });
        counting.await();
        now.addAndGet(2 * ProxyChecks.HOLDS_NANOS);
        failed("a", new CountDownLatch(0));
        checks.succeeded("a");
        go.countDown();
        assertEquals(true, over.get());
    }

    /** The thread that asks inherits nothing of the request's, whose code would run for it. */
    @Test
    void theThreadInheritsNothing() {
        AtomicInteger inherited = new AtomicInteger();
        InheritableThreadLocal<String> local = new InheritableThreadLocal<>() {
            @Override
            protected String childValue(String parent) {
                inherited.incrementAndGet();
                return parent;
            }
        };
        local.set("the request's");
        try {
            failed("a", new CountDownLatch(0));
        } finally {
            local.remove();
        }
        TestSupport.eventually("counted", () -> counted.get() == 1);
        assertEquals(0, inherited.get());
    }

    /** Every success of a proxy that outlier detection hears of is one for its failures that wait. */
    @Test
    void outlierDetectionTellsOfSuccesses() {
        OutlierDetector.Counters none = new OutlierDetector.Counters() {
            @Override
            public void detected(OutlierDetector.Type type) {}

            @Override
            public void enforced(OutlierDetector.Type type) {}

            @Override
            public void overflow() {}
        };
        OutlierDetector outliers = new OutlierDetector(org.microproxy.OutlierDetection.defaults(), (via, host) -> "c", (via, host) -> none);
        CountDownLatch until = new CountDownLatch(1);
        ProxyChecks.Question silent = () -> {
            try {
                until.await();
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            return false;
        };
        AtomicInteger before = new AtomicInteger();
        AtomicInteger after = new AtomicInteger();
        outliers.checks.failed("proxy|p", 20_000, silent, (at, over) -> before.incrementAndGet());
        outliers.result("proxy|p", "h:1", "c", none, 200, () -> null, java.util.List.of());
        outliers.checks.failed("proxy|p", 20_000, silent, (at, over) -> after.incrementAndGet());
        until.countDown();
        TestSupport.eventually("the one after it", () -> after.get() == 1);
        assertEquals(0, before.get());
        outliers.checks.close();
    }

    /** A success that comes as an ejection is being decided, while the routes are looked at, prevents it. */
    @Test
    void aSuccessPreventsTheEjectionThatIsBeingDecided() {
        OutlierDetector.Counters none = new OutlierDetector.Counters() {
            @Override
            public void detected(OutlierDetector.Type type) {}

            @Override
            public void enforced(OutlierDetector.Type type) {}

            @Override
            public void overflow() {}
        };
        for (boolean succeeds : new boolean[] {false, true}) {
            OutlierDetector outliers = new OutlierDetector(org.microproxy.OutlierDetection.builder().consecutive5xx(1)
                    .maxEjectionPercent(100).build(), (via, host) -> "c", (via, host) -> none);
            AtomicBoolean over = new AtomicBoolean();
            outliers.failed("proxy|p", "h:1", "c", none, 503, () -> {
                over.set(succeeds);
                return null;
            }, null, "proxy|p", "proxy|p", System.nanoTime(), over::get);
            assertEquals(!succeeds, outliers.ejected("proxy|p"));
        }
    }

    /** A check that does not end, in the operator's code, say: nobody waits for it, and there is no second one beside it. */
    @Test
    void aCheckThatHangsIsOver() {
        CountDownLatch never = new CountDownLatch(1);
        AtomicBoolean hangs = new AtomicBoolean(true);
        java.lang.ref.WeakReference<?>[] kept = new java.lang.ref.WeakReference<?>[1];
        Object exchange = new Object();
        kept[0] = new java.lang.ref.WeakReference<>(exchange);
        Object held = exchange;
        checks.failed("a", 1, () -> {
            asked.incrementAndGet();
            while (hangs.get()) java.util.concurrent.locks.LockSupport.parkNanos(1_000_000);
            return false;
        }, count(held));
        exchange = null;
        held = null;
        TestSupport.eventually("nothing of the exchange is kept", () -> {
            System.gc();
            return kept[0].get() == null;
        });
        now.addAndGet(10 * ProxyChecks.HOLDS_NANOS);
        failed("a", never);
        assertEquals(1, asked.get());
        assertEquals(0, counted.get());
        hangs.set(false);
        TestSupport.eventually("asked again once it has ended", () -> {
            now.addAndGet(ProxyChecks.HOLDS_NANOS);
            failed("a", never);
            return asked.get() == 2;
        });
        assertEquals(0, counted.get());
        checks.close();
    }

    private ProxyChecks.Count count(Object of) {
        return (at, over) -> {
            if (of != null) counted.incrementAndGet();
        };
    }

    @Test
    void theFailuresThatWaitAreBounded() {
        CountDownLatch until = new CountDownLatch(1);
        for (int i = 0; i < ProxyChecks.MAX_WAITING + 50; i++) failed("a", until);
        until.countDown();
        TestSupport.eventually("counted", () -> counted.get() == ProxyChecks.MAX_WAITING);
    }

    @Test
    void allFailuresMeanwhileWaitForOneAnswer() {
        CountDownLatch until = new CountDownLatch(1);
        for (int i = 0; i < 7; i++) failed("a", until);
        TestSupport.eventually("asked", () -> asked.get() == 1);
        assertEquals(0, counted.get());
        until.countDown();
        TestSupport.eventually("counted", () -> counted.get() == 7);
        failed("a", until);
        assertEquals(8, counted.get(), "the result holds");
        assertEquals(1, asked.get());
        now.addAndGet(ProxyChecks.HOLDS_NANOS);
        answers.set(true);
        failed("a", until);
        TestSupport.eventually("asked again", () -> asked.get() == 2);
        now.addAndGet(ProxyChecks.HOLDS_NANOS);
        // (Again as long as the second check has not noted its answer.)
        TestSupport.eventually("and again", () -> {
            failed("a", until);
            return asked.get() == 3;
        });
        assertEquals(8, counted.get(), "it answered");
    }

    /** Nothing it is asked takes a proxy time: 10 seconds, or the connect timeout if that is shorter. */
    @Test
    void aProxyHasLittleTimeToAnswer() {
        assertEquals(10_000, ProxyChecks.limitMillis(40_000));
        assertEquals(10_000, ProxyChecks.limitMillis(0));
        assertEquals(300, ProxyChecks.limitMillis(300));
    }

    @Test
    void theyAreBounded() {
        CountDownLatch until = new CountDownLatch(1);
        for (int i = 0; i < ProxyChecks.MAX_PROXIES + 10; i++) failed("p" + i, until);
        TestSupport.eventually("asked", () -> asked.get() == ProxyChecks.MAX_PROXIES);
        until.countDown();
        TestSupport.eventually("counted", () -> counted.get() == ProxyChecks.MAX_PROXIES);
        now.addAndGet(ProxyChecks.HOLDS_NANOS);
        failed("another", until);
        TestSupport.eventually("room again", () -> counted.get() == ProxyChecks.MAX_PROXIES + 1);
    }

    @Test
    void aStopEndsThemAndCountsNothing() throws Exception {
        failed("a", new CountDownLatch(1));
        TestSupport.eventually("asked", () -> asked.get() == 1);
        checks.close();
        failed("b", new CountDownLatch(0));
        Thread.sleep(50);
        assertEquals(0, counted.get());
        assertEquals(1, asked.get());
    }
}

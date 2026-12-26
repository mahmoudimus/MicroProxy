package org.microproxy.impl;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.time.Duration;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ScheduledThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

/** When a provider's keys are fetched next ({@link JwksSource}): once, whatever comes together, and never once it is gone. */
@Timeout(value = 60, unit = TimeUnit.SECONDS)
class JwksSourceTest {

    /** Whatever is planned is due when the test is long over: nothing is fetched but what the test asks for. */
    private final ScheduledThreadPoolExecutor timer = new ScheduledThreadPoolExecutor(1) {
        @Override
        public <V> java.util.concurrent.ScheduledFuture<V> schedule(java.util.concurrent.Callable<V> task, long delay, TimeUnit unit) {
            return super.schedule(task, 1, TimeUnit.DAYS);
        }
    };
    private final AtomicInteger fetches = new AtomicInteger();
    /** The second fetch waits for this. */
    private final CountDownLatch second = new CountDownLatch(1);
    private final CountDownLatch asked = new CountDownLatch(1);
    private final JwksSource source = new JwksSource("id", () -> {
        if (fetches.incrementAndGet() == 2) {
            asked.countDown();
            for (boolean over = false; !over; ) {
                try {
                    second.await();
                    over = true;
                } catch (InterruptedException e) {
                    // (One that does not end for being told to.)
                }
            }
        }
        throw new java.io.IOException("no keys here");
    }, Duration.ofHours(1), Duration.ZERO, timer, () -> 0, () -> { }, () -> { });

    {
        timer.setRemoveOnCancelPolicy(true);
    }

    @AfterEach
    void stop() {
        second.countDown();
        timer.shutdownNow();
    }

    private static void done(CompletableFuture<Void> fetch) throws Exception {
        fetch.get(20, TimeUnit.SECONDS);
    }

    /** A provider that comes into use as a token has its keys fetched: that fetch plans the next one, and there is no other. */
    @Test
    void oneFetchIsPlannedThoughOneIsMadeAsItsProviderComesIntoUse() throws Exception {
        source.hold();
        done(source.refresh());
        assertEquals(0, timer.getQueue().size(), "it is not in use yet");
        CompletableFuture<Void> fetch = source.refresh();
        asked.await();
        source.go();
        second.countDown();
        done(fetch);
        assertEquals(1, timer.getQueue().size());
        source.stop();
        assertEquals(0, timer.getQueue().size());
    }

    /** One that goes as its keys are fetched: the end of that plans nothing. */
    @Test
    void nothingIsPlannedOnceItsProviderIsGone() throws Exception {
        done(source.refresh());
        assertEquals(1, timer.getQueue().size());
        CompletableFuture<Void> fetch = source.refresh();
        asked.await();
        source.stop();
        second.countDown();
        done(fetch);
        assertEquals(0, timer.getQueue().size());
        done(source.refresh());
        assertEquals(2, fetches.get());
    }
}

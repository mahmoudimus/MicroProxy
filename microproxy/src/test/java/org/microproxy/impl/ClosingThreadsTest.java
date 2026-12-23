package org.microproxy.impl;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

@Timeout(value = 60, unit = TimeUnit.SECONDS)
class ClosingThreadsTest {

    private final ClosingThreads closing = new ClosingThreads();

    private static long never() {
        return System.nanoTime() + TimeUnit.HOURS.toNanos(1);
    }

    @Test
    void aThreadThatDoesNotStartIsNotKept() throws Exception {
        Thread ended = Thread.ofVirtual().start(() -> { });
        ended.join();
        assertThrows(IllegalThreadStateException.class, () -> closing.start(ended));
        assertEquals(Set.of(), closing.now());
        closing.await(never());
    }

    @Test
    void aThreadIsOneUntilItsActionEndsHoweverThatEnds() throws Exception {
        CompletableFuture<Set<Thread>> during = new CompletableFuture<>();
        CompletableFuture<Thread> thread = new CompletableFuture<>();
        closing.start("reader", () -> {
            Thread.currentThread().setUncaughtExceptionHandler((t, e) -> { });
            thread.complete(Thread.currentThread());
            closing.run(() -> { }); // (a close of its own)
            during.complete(closing.now());
            throw new IllegalStateException("a reader that fails");
        });
        assertEquals(Set.of(thread.get()), during.get());
        closing.await(never());
        assertEquals(Set.of(), closing.now());
    }

    @Test
    void whoClosesIsOneMeanwhileAndDoesNotWaitForItself() {
        assertThrows(IllegalStateException.class, () -> closing.run(() -> {
            assertEquals(Set.of(Thread.currentThread()), closing.now());
            try {
                closing.await(never());
            } catch (InterruptedException e) {
                throw new AssertionError(e);
            }
            throw new IllegalStateException("a close that fails");
        }));
        assertEquals(Set.of(), closing.now());
    }

    @Test
    void theWaitEndsAtItsDeadline() throws Exception {
        closing.add(Thread.ofVirtual().unstarted(() -> { }));
        closing.await(System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(10));
        assertEquals(1, closing.now().size());
    }
}

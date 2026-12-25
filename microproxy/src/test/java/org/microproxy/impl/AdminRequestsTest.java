package org.microproxy.impl;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.InterruptedIOException;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

/** Which requests of an admin listener are cut off, and when. */
@Timeout(value = 60, unit = TimeUnit.SECONDS)
class AdminRequestsTest {

    private AdminRequests requests;

    @AfterEach
    void stop() {
        requests.stop();
    }

    /** A request that is worked on is not interrupted, neither for its deadline nor for another request. */
    @Test
    void aRequestThatIsWorkedOnIsLeftAlone() throws Exception {
        requests = new AdminRequests("test-", 1, Duration.ofMinutes(1));
        CountDownLatch go = new CountDownLatch(1);
        CountDownLatch working = new CountDownLatch(1);
        CompletableFuture<Boolean> interrupted = new CompletableFuture<>();
        requests.execute(() -> {
            try {
                requests.working();
                working.countDown();
                go.await();
                requests.waiting(Duration.ofMinutes(1));
                requests.working();
                interrupted.complete(false);
            } catch (InterruptedException | InterruptedIOException e) {
                interrupted.complete(true);
            }
        });
        working.await();
        assertEquals(0, requests.deadlines(), "none is set");
        assertThrows(RejectedExecutionException.class, () -> requests.execute(() -> { }));
        go.countDown();
        assertFalse(interrupted.get());
    }

    /** One that waits is cut off for the next, also if its thread has yet to begin. */
    @Test
    void theFirstThatWaitsIsCutOffForAnother() throws Exception {
        requests = new AdminRequests("test-", 1, Duration.ofMinutes(1));
        List<CompletableFuture<Boolean>> cutOff = new ArrayList<>();
        CountDownLatch began = new CountDownLatch(500);
        for (int i = 0; i < 500; i++) {
            CompletableFuture<Boolean> c = new CompletableFuture<>();
            cutOff.add(c);
            requests.execute(() -> {
                began.countDown();
                try {
                    Thread.sleep(40_000);
                    c.complete(false);
                } catch (InterruptedException e) {
                    c.complete(isCutOff());
                }
            });
        }
        CompletableFuture<Boolean> last = cutOff.removeLast();
        for (CompletableFuture<Boolean> c : cutOff) assertTrue(c.get(20, TimeUnit.SECONDS));
        assertEquals(null, last.getNow(null), "nothing came after it");
        // The stop interrupts it as well, which is no cut-off. (One that has yet to begin it drops.)
        began.await();
        requests.stop();
        assertFalse(last.get(20, TimeUnit.SECONDS));
    }

    /** Whether the request on this thread has been cut off. */
    private boolean isCutOff() {
        try {
            requests.working();
            return false;
        } catch (InterruptedIOException e) {
            return true;
        }
    }

    /** One whose client has yet to send its head is cut off before one that waits for something else. */
    @Test
    void aRequestWithoutItsHeadIsCutOffFirst() throws Exception {
        requests = new AdminRequests("test-", 2, Duration.ofMinutes(1));
        CountDownLatch answering = new CountDownLatch(1);
        CompletableFuture<Void> first = new CompletableFuture<>();
        requests.execute(() -> {
            try {
                requests.working();
                requests.waiting(Duration.ofMinutes(1));
                answering.countDown();
                Thread.sleep(40_000);
            } catch (InterruptedException | InterruptedIOException e) {
                first.complete(null);
            }
        });
        answering.await();
        for (int i = 0; i < 3; i++) {
            CompletableFuture<Void> head = new CompletableFuture<>();
            requests.execute(() -> untilCutOff(head));
            requests.execute(() -> { });
            head.get(20, TimeUnit.SECONDS);
            assertFalse(first.isDone());
        }
        CompletableFuture<Void> second = new CompletableFuture<>();
        requests.execute(() -> {
            try {
                requests.working();
                requests.waiting(Duration.ofMinutes(1));
                second.complete(null);
                Thread.sleep(40_000);
            } catch (InterruptedException | InterruptedIOException e) {
                // stopped
            }
        });
        second.get(20, TimeUnit.SECONDS);
        requests.execute(() -> { });
        first.get(20, TimeUnit.SECONDS);
    }

    /** No more threads than requests served, also while those cut off have yet to end. */
    @Test
    void theThreadsAreBounded() throws Exception {
        requests = new AdminRequests("test-", 3, Duration.ofMinutes(1));
        AtomicInteger running = new AtomicInteger();
        AtomicInteger most = new AtomicInteger();
        CountDownLatch end = new CountDownLatch(1);
        CountDownLatch all = new CountDownLatch(40);
        for (int i = 0; i < 40; i++) {
            requests.execute(() -> {
                most.accumulateAndGet(running.incrementAndGet(), Math::max);
                try {
                    end.await();
                } catch (InterruptedException e) {
                    // cut off
                }
                while (true) {
                    try {
                        end.await();
                        break;
                    } catch (InterruptedException e) {
                        // slow to end
                    }
                }
                running.decrementAndGet();
                all.countDown();
            });
        }
        end.countDown();
        assertTrue(all.await(20, TimeUnit.SECONDS));
        assertTrue(most.get() <= 3, "threads: " + most);
    }

    private static void untilCutOff(CompletableFuture<Void> cutOff) {
        try {
            Thread.sleep(40_000);
        } catch (InterruptedException e) {
            cutOff.complete(null);
        }
    }
}

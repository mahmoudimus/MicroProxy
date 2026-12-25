package org.microproxy.impl;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.io.OutputStream;
import java.net.Socket;
import java.net.SocketException;
import java.net.SocketTimeoutException;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

/** {@link BoundedOutput}, by a clock and a timer of the test's. */
@Timeout(value = 60, unit = TimeUnit.SECONDS)
class BoundedOutputTest {

    private static final int LIMIT = 1_000;
    private static final long NANOS = TimeUnit.MILLISECONDS.toNanos(LIMIT);

    @FunctionalInterface
    interface Write {
        void run() throws IOException;
    }

    /** What a write to the socket does, by its number from 1. */
    private Write[] writes = {};
    private final List<Integer> sizes = new ArrayList<>();
    private final CountDownLatch cut = new CountDownLatch(1);
    private final AtomicLong now = new AtomicLong(-5 * NANOS);
    /** What the timer has to run, and after how long. */
    private final Deque<Runnable> looks = new ArrayDeque<>();
    private final Deque<Long> after = new ArrayDeque<>();
    private Runnable atClock = () -> { };
    private BoundedOutput out;

    private final Socket socket = new Socket() {
        @Override
        public OutputStream getOutputStream() {
            return new OutputStream() {
                @Override
                public void write(int b) {
                    throw new AssertionError("a byte at a time");
                }

                @Override
                public void write(byte[] b, int off, int len) throws IOException {
                    sizes.add(len);
                    if (sizes.size() <= writes.length) writes[sizes.size() - 1].run();
                }
            };
        }

        @Override
        public void shutdownOutput() {
            cut.countDown();
        }
    };

    @BeforeEach
    void open() throws IOException {
        out = new BoundedOutput(socket.getOutputStream(), () -> Tls.endOutput(socket), () -> {
            atClock.run();
            return now.get();
        }, (look, nanos) -> {
            looks.add(look);
            after.add(nanos);
        });
    }

    private void write(int length) throws IOException {
        try (BoundedOutput.Limit limit = BoundedOutput.limit(LIMIT)) {
            out.write(new byte[length], 0, length);
        }
    }

    private void look() {
        after.remove();
        looks.remove().run();
    }

    private void awaitCut() throws SocketException {
        try {
            cut.await();
        } catch (InterruptedException e) {
            throw new IllegalStateException(e);
        }
        throw new SocketException("Broken pipe");
    }

    @Test
    void aWriteThatOutlastsTheLimitIsCutAndTheConnectionTakesNoOther() {
        writes = new Write[] {() -> {
            now.addAndGet(NANOS);
            look();
            awaitCut();
        }};
        BoundedOutput.Stalled e = assertThrows(BoundedOutput.Stalled.class, () -> write(10));
        assertEquals("Broken pipe", e.getCause().getMessage());
        assertThrows(BoundedOutput.Stalled.class, () -> write(10));
        assertEquals(List.of(10), sizes, "nothing more goes to the socket");
        assertTrue(looks.isEmpty());
    }

    /** The timer has decided as the write ends: it is the timer's, whatever the socket says of it. */
    @Test
    void aWriteThatEndsAsItIsCutFailsToo() throws Exception {
        writes = new Write[] {() -> {
            now.addAndGet(NANOS);
            look();
        }};
        assertThrows(BoundedOutput.Stalled.class, () -> write(10));
        assertTrue(cut.await(30, TimeUnit.SECONDS));
    }

    /** The timer looks at one write and finds another by the time it would cut: neither is. */
    @Test
    void aCutNeverHitsAnotherWrite() throws Exception {
        CountDownLatch over = new CountDownLatch(1);
        CountDownLatch next = new CountDownLatch(1);
        CountDownLatch goOn = new CountDownLatch(1);
        writes = new Write[] {() -> await(over), () -> {
            next.countDown();
            await(goOn);
        }};
        CompletableFuture<Void> both = org.microproxy.TestSupport.runAsync(() -> {
            try {
                write(1);
                write(2);
            } catch (IOException e) {
                throw new java.io.UncheckedIOException(e);
            }
        });
        org.microproxy.TestSupport.eventually("the first write", () -> looks.size() == 1);
        Thread timer = Thread.currentThread();
        atClock = () -> {
            // (Between the look at the first write and the cut: by then the second has had its time too.)
            if (Thread.currentThread() != timer) return;
            atClock = () -> { };
            over.countDown();
            await(next);
            now.addAndGet(NANOS);
        };
        look();
        assertEquals(1, cut.getCount());
        assertEquals(1, looks.size(), "it looks again");
        goOn.countDown();
        both.get(30, TimeUnit.SECONDS);
        write(3);
        assertEquals(List.of(1, 2, 3), sizes);
    }

    private static void await(CountDownLatch latch) {
        try {
            latch.await();
        } catch (InterruptedException e) {
            throw new IllegalStateException(e);
        }
    }

    /** Each write has the whole time, and what passes between two writes is nobody's. */
    @Test
    void aSlowButSteadyServerIsNotCut() throws Exception {
        writes = new Write[] {
            () -> now.addAndGet(NANOS * 3 / 4),
            () -> {
                now.addAndGet(NANOS / 4); // The limit since the first.
                look();
                assertEquals(NANOS * 3 / 4, after.peek(), "for what this write has left");
                now.addAndGet(NANOS / 4);
            },
            () -> now.addAndGet(1),
        };
        write(1);
        write(2);
        now.addAndGet(10 * NANOS);
        write(3);
        assertEquals(1, looks.size(), "one timer for all of them");
        assertEquals(1, cut.getCount());
    }

    /** The timer rests while nothing is written, and the next write sets it. */
    @Test
    void theTimerRestsBetweenWrites() throws Exception {
        write(1);
        assertEquals(List.of(NANOS), List.copyOf(after));
        write(2);
        assertEquals(1, looks.size());
        now.addAndGet(NANOS);
        look();
        assertTrue(looks.isEmpty());
        write(3);
        assertEquals(1, looks.size());
        assertEquals(1, cut.getCount());
    }

    /** A large write counts by pieces, as a relay without filters writes them. */
    @Test
    void aLargeWriteCountsByPieces() throws Exception {
        writes = new Write[] {() -> now.addAndGet(NANOS * 3 / 4), () -> {
            now.addAndGet(NANOS / 4);
            look();
        }, () -> now.addAndGet(1)};
        write(2 * BoundedOutput.PIECE + 1);
        assertEquals(List.of(BoundedOutput.PIECE, BoundedOutput.PIECE, 1), sizes);
        assertEquals(1, cut.getCount());
    }

    @Test
    void withoutALimitNothingIsTimed() throws Exception {
        out.write(new byte[100_000]);
        try (BoundedOutput.Limit limit = BoundedOutput.limit(0)) {
            out.write(new byte[100_000]);
        }
        write(1);
        looks.clear();
        // (The limit ends with its scope.)
        out.write(new byte[3]);
        assertEquals(List.of(100_000, 100_000, 1, 3), sizes);
        assertTrue(looks.isEmpty());
    }

    @Test
    void aWriteThatFailsKeepsItsFailure() {
        writes = new Write[] {() -> {
            throw new SocketException("Connection reset");
        }};
        SocketException e = assertThrows(SocketException.class, () -> write(1));
        assertEquals("Connection reset", e.getMessage());
        assertFalse(BoundedOutput.stalled(e));
    }

    /** Only a server that took nothing in time has stalled, not a connection that ended by another timeout. */
    @Test
    void anotherTimeoutIsNoStall() {
        SocketTimeoutException idle = new SocketTimeoutException("the agent did not answer a PING");
        assertFalse(BoundedOutput.stalled(new IOException("the HTTP/2 connection failed", idle)));
        assertTrue(BoundedOutput.stalled(new IOException("fatal", new BoundedOutput.Stalled("no window"))));
    }
}

package org.microproxy.impl;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.net.ServerSocket;
import java.net.Socket;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.microproxy.TestSupport;

/** {@link ClientWatch} on its own: when a wait is watched, and who has the reader. */
@Timeout(value = 30, unit = TimeUnit.SECONDS)
class ClientWatchTest {

    private ServerSocket listener;
    private Socket client;
    private Socket accepted;
    private ByteReader in;
    private ClientWatch watch;

    @BeforeEach
    void connect() throws IOException {
        listener = new ServerSocket(0, 1, TestSupport.LOOPBACK);
        client = new Socket(TestSupport.LOOPBACK, listener.getLocalPort());
        accepted = listener.accept();
        accepted.setSoTimeout(12_345);
        in = new ByteReader(accepted.getInputStream(), new BufferPool(1024, 1));
        watch = new ClientWatch(accepted, in, false, new EndedBy(() -> null));
    }

    @AfterEach
    void close() throws IOException {
        client.close();
        accepted.close();
        listener.close();
    }

    /** Not before it lasted long enough, nor while the request is still being read. */
    @Test
    void aWaitIsWatchedOnceItLastsAndTheRequestIsRead() {
        AtomicBoolean asked = new AtomicBoolean();
        AtomicBoolean read = new AtomicBoolean();
        long begun = System.nanoTime();
        watch.begin(() -> {
            asked.set(true);
            return read.get();
        }, () -> { });
        long after = System.nanoTime();
        watch.look(begun + ClientWatch.AFTER_NANOS - 1);
        if (System.nanoTime() - begun < ClientWatch.AFTER_NANOS) assertFalse(asked.get(), "too soon");
        watch.look(after + ClientWatch.AFTER_NANOS);
        assertTrue(asked.get());
        assertFalse(watch.reading(), "the request is being read");
        read.set(true);
        watch.look(after + ClientWatch.AFTER_NANOS);
        assertTrue(watch.reading());
        assertNull(watch.end());
    }

    /** The parts of a long response are waited for one by one: only a pause that is long itself has the client watched. */
    @Test
    void eachWaitIsTimedAnew() {
        AtomicBoolean asked = new AtomicBoolean();
        long first = System.nanoTime();
        for (int i = 0; i < 5; i++) {
            watch.begin(() -> true, () -> { });
            assertNull(watch.end());
        }
        while (System.nanoTime() - first < 50_000_000) Thread.onSpinWait();
        long last = System.nanoTime();
        watch.begin(() -> {
            asked.set(true);
            return true;
        }, () -> { });
        // (Long enough for the first of them, but not for this one.)
        watch.look(last + ClientWatch.AFTER_NANOS - 1);
        if (System.nanoTime() - last < ClientWatch.AFTER_NANOS) assertFalse(asked.get(), "counted from an earlier wait");
        assertNull(watch.end());
    }

    /** A wait that is over is not watched, nor ended by the client's leaving; the next one is. */
    @Test
    void theClientsEndCountsForTheWaitItFinds() throws Exception {
        CountDownLatch first = new CountDownLatch(1);
        watch.beginUntil(System.nanoTime() + TimeUnit.MINUTES.toNanos(1), first::countDown);
        assertTrue(watch.reading());
        assertNull(watch.end());
        client.close();
        watch.takeBack();
        assertEquals(1, first.getCount(), "that wait was over");
        CountDownLatch second = new CountDownLatch(1);
        watch.begin(() -> true, second::countDown);
        watch.look(System.nanoTime() + ClientWatch.AFTER_NANOS);
        assertTrue(second.await(20, TimeUnit.SECONDS));
        assertInstanceOf(java.io.EOFException.class, watch.end());
        watch.look(System.nanoTime() + ClientWatch.AFTER_NANOS);
        assertFalse(watch.reading());
        // A wait that begins after the client left is over at once: nothing is read again.
        CountDownLatch third = new CountDownLatch(1);
        watch.beginUntil(System.nanoTime() + TimeUnit.MINUTES.toNanos(1), third::countDown);
        assertFalse(watch.reading());
        assertTrue(third.await(20, TimeUnit.SECONDS));
        assertInstanceOf(java.io.EOFException.class, watch.end());
    }

    /** While it reads, the socket's timeout is the watch's; the socket's own is set and comes back. */
    @Test
    void theReaderComesBackWithTheSocketsTimeout() throws Exception {
        watch.beginUntil(System.nanoTime() + TimeUnit.MINUTES.toNanos(1), () -> { });
        assertEquals(12_345, watch.readTimeout());
        assertFalse(watch.takeBack(1), "it reads");
        watch.readTimeout(23_456);
        assertNull(watch.end());
        client.getOutputStream().write('x');
        assertTrue(watch.takeBack(20_000));
        assertEquals(23_456, accepted.getSoTimeout());
        assertTrue(in.ensureBuffered(1));
        assertEquals('x', in.read());
    }

    /** The next wait's request may still be read, by another thread, though the last wait's was not. */
    @Test
    void aWatchEndsWithTheWaitItIsFor() throws Exception {
        watch.beginUntil(System.nanoTime() + TimeUnit.MINUTES.toNanos(1), () -> { });
        while (accepted.getSoTimeout() == 12_345) Thread.onSpinWait(); // until it reads
        assertNull(watch.end());
        watch.begin(() -> false, () -> { });
        assertTrue(watch.takeBack(20_000), "it reads on");
        assertNull(watch.end());
    }

    /** A wait that begins just as the watch of the last one ends is watched like any other. */
    @Test
    void aWaitThatBeginsAsAWatchEndsIsWatched() throws Exception {
        long far = System.nanoTime() + TimeUnit.MINUTES.toNanos(10);
        for (int i = 0; i < 5000; i++) {
            watch.beginUntil(far, () -> { });
            assertNull(watch.end());
            client.getOutputStream().write('x'); // that watch's read is over
            for (int spin = i % 500; spin > 0; spin--) Thread.onSpinWait();
            watch.beginUntil(far, () -> { });
            client.getOutputStream().write('y');
            long since = System.nanoTime(); // (Spinning, as this runs often.)
            while (accepted.getInputStream().available() > 0) {
                assertTrue(System.nanoTime() - since < TimeUnit.SECONDS.toNanos(10), "round " + i + " is not watched");
                Thread.onSpinWait();
            }
            assertNull(watch.end());
            client.getOutputStream().write('z');
            watch.takeBack();
            assertTrue(in.ensureBuffered(3));
            assertEquals("xyz", "" + (char) in.read() + (char) in.read() + (char) in.read());
        }
    }

    /** One wait that cannot be looked at does not end the watching of the others. */
    @Test
    void anErrorInOneWaitLeavesTheOthersWatched() throws Exception {
        CountDownLatch thrown = new CountDownLatch(1);
        try (Socket other = new Socket()) {
            ClientWatch bad = new ClientWatch(other, in, false, new EndedBy(() -> null));
            bad.begin(() -> {
                thrown.countDown();
                throw new AssertionError("a test's");
            }, () -> { });
            assertTrue(thrown.await(20, TimeUnit.SECONDS));
            CountDownLatch gone = new CountDownLatch(1);
            watch.begin(() -> true, gone::countDown);
            client.close();
            assertTrue(gone.await(20, TimeUnit.SECONDS), "not watched");
            assertInstanceOf(java.io.EOFException.class, watch.end());
        }
    }

    /**
     * A read that ends as the proxy closes the connection, by an end or a failure, is no client's
     * leaving. A wait with a deadline ends by that close; one for the server by the server's.
     */
    @ParameterizedTest
    @ValueSource(booleans = {true, false})
    void anEndDuringTheProxysCloseIsNotTheClients(boolean deadline) throws Exception {
        CountDownLatch gone = new CountDownLatch(1);
        if (deadline) {
            watch.beginUntil(System.nanoTime() + TimeUnit.MINUTES.toNanos(1), gone::countDown);
        } else {
            watch.begin(() -> true, gone::countDown);
            watch.look(System.nanoTime() + ClientWatch.AFTER_NANOS);
        }
        assertTrue(watch.reading());
        watch.closing();
        client.close();
        watch.takeBack();
        if (deadline) assertTrue(gone.await(20, TimeUnit.SECONDS), "the wait goes on");
        else assertEquals(1, gone.getCount());
        assertNull(watch.end());
    }

    /** Without a thread for what ends the wait (out of memory, say), the watching thread runs it. */
    @Test
    void aWaitEndsWithoutAThreadToEndIt() throws Exception {
        java.util.function.BiConsumer<String, Runnable> threads = ClientWatch.threads;
        ClientWatch.threads = (name, task) -> {
            if (name.endsWith("gone")) throw new OutOfMemoryError("a test's");
            threads.accept(name, task);
        };
        try {
            CountDownLatch gone = new CountDownLatch(1);
            watch.beginUntil(System.nanoTime() + TimeUnit.MINUTES.toNanos(1), gone::countDown);
            client.close();
            assertTrue(gone.await(20, TimeUnit.SECONDS));
            assertInstanceOf(java.io.EOFException.class, watch.end());
            // Found before the wait: whoever begins it runs it.
            CountDownLatch again = new CountDownLatch(1);
            watch.beginUntil(System.nanoTime() + TimeUnit.MINUTES.toNanos(1), again::countDown);
            assertEquals(0, again.getCount());
        } finally {
            ClientWatch.threads = threads;
        }
    }

    /** A watch whose thread cannot be started leaves the reader where it was. */
    @Test
    void aWatchWithoutAThreadHasNoReader() {
        java.util.function.BiConsumer<String, Runnable> threads = ClientWatch.threads;
        ClientWatch.threads = (name, task) -> {
            throw new OutOfMemoryError("a test's");
        };
        try {
            org.junit.jupiter.api.Assertions.assertThrows(OutOfMemoryError.class,
                    () -> watch.beginUntil(System.nanoTime() + TimeUnit.MINUTES.toNanos(1), () -> { }));
            assertFalse(watch.reading());
        } finally {
            ClientWatch.threads = threads;
        }
    }

    // ---- the proxy ends the stream the connection runs in ------------------------------------------------

    /** However the two meet, the wait ends, once: the end finds it, or it finds the end. */
    @Test
    void anEndUnderneathEndsTheWaitItMeets() throws Exception {
        try (Starts starts = new Starts()) {
            for (int i = 0; i < 2000; i++) meets(i, starts);
        }
    }

    /** Counts the threads started for what ends a wait: one may not have run yet. */
    private static final class Starts implements AutoCloseable {
        private final java.util.function.BiConsumer<String, Runnable> threads = ClientWatch.threads;
        private final java.util.Queue<Runnable> started = new java.util.concurrent.ConcurrentLinkedQueue<>();

        Starts() {
            ClientWatch.threads = (name, task) -> {
                started.add(task);
                threads.accept(name, task);
            };
        }

        long of(Runnable gone) {
            return started.stream().filter(t -> t == gone).count();
        }

        @Override
        public void close() {
            ClientWatch.threads = threads;
        }
    }

    private void meets(int i, Starts starts) throws Exception {
        ClientWatch w = new ClientWatch(accepted, in, false, new EndedBy(() -> null));
        java.util.concurrent.Semaphore gone = new java.util.concurrent.Semaphore(0);
        java.util.concurrent.CyclicBarrier together = new java.util.concurrent.CyclicBarrier(2);
        Thread ending = Thread.ofPlatform().start(() -> {
            try {
                together.await();
            } catch (Exception e) {
                throw new AssertionError(e);
            }
            w.endedUnderneath();
        });
        together.await();
        Runnable end = gone::release;
        w.begin(() -> true, end);
        assertTrue(gone.tryAcquire(20, TimeUnit.SECONDS), "round " + i + ": the wait goes on");
        ending.join();
        w.look(System.nanoTime() + ClientWatch.AFTER_NANOS);
        assertTrue(w.endedByProxy());
        assertNull(w.end(), "not the client's doing");
        assertFalse(w.reading());
        assertEquals(1, starts.of(end), "ended twice");
        starts.started.clear();
    }

    /** The next wait ends at once too, one for the server or before a retry. */
    @ParameterizedTest
    @ValueSource(booleans = {true, false})
    void aWaitAfterAnEndUnderneathIsOver(boolean deadline) throws Exception {
        CountDownLatch over = new CountDownLatch(1);
        watch.begin(() -> true, over::countDown);
        assertNull(watch.end());
        watch.endedUnderneath();
        java.util.function.BiConsumer<String, Runnable> threads = ClientWatch.threads;
        ClientWatch.threads = (name, task) -> task.run(); // (so that it is over as it has begun, if at once)
        try {
            CountDownLatch gone = new CountDownLatch(1);
            if (deadline) watch.beginUntil(System.nanoTime() + TimeUnit.MINUTES.toNanos(1), gone::countDown);
            else watch.begin(() -> true, gone::countDown);
            assertEquals(0, gone.getCount());
        } finally {
            ClientWatch.threads = threads;
        }
        assertNull(watch.end());
        assertEquals(1, over.getCount(), "that wait was over");
    }

    /** While another thread reads the client's request, it is that one's to fail; the wait ends once it is done. */
    @Test
    void anEndUnderneathLeavesARequestThatIsRead() throws Exception {
        AtomicBoolean read = new AtomicBoolean();
        CountDownLatch gone = new CountDownLatch(1);
        java.util.function.BiConsumer<String, Runnable> threads = ClientWatch.threads;
        ClientWatch.threads = (name, task) -> task.run(); // (so that it is over at once, if it is)
        try {
            watch.begin(read::get, gone::countDown);
            watch.endedUnderneath();
            assertEquals(1, gone.getCount());
        } finally {
            ClientWatch.threads = threads;
        }
        read.set(true);
        assertTrue(gone.await(20, TimeUnit.SECONDS), "not looked at again");
        assertNull(watch.end());
    }

    /** What came first counts: the client's leaving, or the close of the connection itself. */
    @ParameterizedTest
    @ValueSource(booleans = {true, false})
    void anEndUnderneathAfterAnotherIsNone(boolean left) throws Exception {
        CountDownLatch gone = new CountDownLatch(1);
        Runnable end = gone::countDown;
        try (Starts starts = new Starts()) {
            watch.begin(() -> true, end);
            if (left) {
                client.close();
                watch.look(System.nanoTime() + ClientWatch.AFTER_NANOS);
                assertTrue(gone.await(20, TimeUnit.SECONDS));
            } else {
                watch.closing();
            }
            watch.endedUnderneath();
            assertEquals(left ? 1 : 0, starts.of(end));
        }
        assertFalse(watch.endedByProxy());
        if (left) assertInstanceOf(java.io.EOFException.class, watch.end());
        else assertNull(watch.end());
    }

    /** Who ends the stream may hold its connection's locks: without a thread for the wait's end, another runs it. */
    @Test
    void anEndUnderneathIsOnlyHandedOver() throws Exception {
        java.util.function.BiConsumer<String, Runnable> threads = ClientWatch.threads;
        ClientWatch.threads = (name, task) -> {
            throw new OutOfMemoryError("a test's");
        };
        try {
            java.util.concurrent.CompletableFuture<Thread> gone = new java.util.concurrent.CompletableFuture<>();
            watch.begin(() -> true, () -> gone.complete(Thread.currentThread()));
            watch.endedUnderneath();
            org.junit.jupiter.api.Assertions.assertNotSame(Thread.currentThread(), gone.get(20, TimeUnit.SECONDS));
            assertNull(watch.end());
        } finally {
            ClientWatch.threads = threads;
        }
    }
}

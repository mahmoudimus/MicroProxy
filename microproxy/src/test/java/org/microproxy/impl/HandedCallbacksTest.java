package org.microproxy.impl;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.mahmoudimus.http2.ErrorCode;
import io.github.mahmoudimus.http2.FlowController;
import io.github.mahmoudimus.http2.Frame;
import io.github.mahmoudimus.http2.FrameReader;
import io.github.mahmoudimus.http2.Http2Settings;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.locks.ReentrantLock;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.microproxy.FlowContext;
import org.microproxy.HttpProxyServer;
import org.microproxy.TestSupport;
import org.microproxy.frames.FrameDirection;
import org.microproxy.stats.StatsRegistry;

/**
 * What the reading thread leaves to be written ({@link HandedFrames}), on a connection without a
 * socket: each frame is written or dropped, and what was to run then runs once, with no lock held.
 * The test's thread is the reading thread, and the one that sets up: no thread of its own for a method.
 */
@Timeout(value = 5, unit = TimeUnit.MINUTES, threadMode = Timeout.ThreadMode.SAME_THREAD)
class HandedCallbacksTest {

    private final CountDownLatch release = new CountDownLatch(1);
    private HttpProxyServer proxy;
    private Endpoint endpoint;

    /** The bytes written; fails once {@link #broken}. */
    private static final class Out extends OutputStream {
        private final ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        private volatile boolean broken;
        /** The streams that were told to end ({@link Endpoint#endingStream}). */
        private final AtomicInteger endings = new AtomicInteger();
        /** Who wrote, each once in a row. */
        private final List<Thread> writers = new CopyOnWriteArrayList<>();

        @Override
        public synchronized void write(int b) throws IOException {
            write(new byte[] {(byte) b}, 0, 1);
        }

        @Override
        public synchronized void write(byte[] b, int off, int len) throws IOException {
            if (broken) throw new IOException("broken");
            if (writers.isEmpty() || writers.getLast() != Thread.currentThread()) writers.add(Thread.currentThread());
            bytes.write(b, off, len);
        }

        /** The frames written, by name, DATA with its length. */
        synchronized List<String> frames() {
            List<String> names = new ArrayList<>();
            FrameReader reader = new FrameReader(new java.io.ByteArrayInputStream(bytes.toByteArray()));
            try {
                for (Frame f; (f = reader.readFrame()) != null; ) {
                    names.add(f instanceof Frame.Data d ? "DATA " + d.data().length + (d.endStream() ? " END_STREAM" : "")
                            : f.getClass().getSimpleName().toUpperCase(java.util.Locale.ROOT));
                }
            } catch (IOException e) {
                throw new java.io.UncheckedIOException(e);
            }
            return names;
        }

        /** What the DATA frames written hold, together. */
        synchronized byte[] data() throws IOException {
            ByteArrayOutputStream all = new ByteArrayOutputStream();
            FrameReader reader = new FrameReader(new java.io.ByteArrayInputStream(bytes.toByteArray()));
            for (Frame f; (f = reader.readFrame()) != null; ) {
                if (f instanceof Frame.Data d) all.writeBytes(d.data());
            }
            return all.toByteArray();
        }

        /** The stream id and the increment of each WINDOW_UPDATE written, one after another. */
        synchronized List<Integer> words() {
            List<Integer> words = new ArrayList<>();
            java.nio.ByteBuffer b = java.nio.ByteBuffer.wrap(bytes.toByteArray());
            for (int i = 0; i + 13 <= b.limit(); i += 13) words.addAll(List.of(b.getInt(i + 5), b.getInt(i + 9)));
            return words;
        }

        /** The stream ids of the RST_STREAMs written, in their order. */
        synchronized List<Integer> resets() {
            List<Integer> ids = new ArrayList<>();
            byte[] b = bytes.toByteArray();
            // (Each is a header of 9 bytes, with the id in the last 4, and 4 bytes of error code.)
            for (int i = 0; i + 13 <= b.length; i += 13) ids.add(b[i + 8] & 0xff | (b[i + 7] & 0xff) << 8);
            return ids;
        }
    }

    private static final class Endpoint extends Http2Endpoint {
        private final Out out = new Out();
        private final AtomicInteger failures = new AtomicInteger();
        private volatile Runnable whenWritten = () -> { };
        private volatile Runnable whenFailed = () -> { };

        Endpoint(DefaultHttpProxyServer server) {
            super(server, "test ", new FlowController(65_535, 65_535),
                    new ProtocolStats.Http2Stats(StatsRegistry.builder().build(), "downstream"));
            startWriting(out);
            reading = Thread.currentThread();
        }

        @Override
        void unjudged(io.github.mahmoudimus.http2.Http2Exception e) {}

        @Override
        String peer() {
            return "client";
        }

        @Override
        void writeFailed() {
            failures.incrementAndGet();
            whenFailed.run();
        }

        @Override
        void endingStream(Stream s) {
            out.endings.incrementAndGet();
        }

        @Override
        void written(Stream s) {
            whenWritten.run();
        }

        @Override
        FrameDirection receivedDirection() {
            return FrameDirection.FROM_CLIENT;
        }

        @Override
        FrameDirection sentDirection() {
            return FrameDirection.TO_CLIENT;
        }

        @Override
        FlowContext flowOf(Stream s) {
            return null;
        }

        @Override
        FlowContext flowOf(int streamId) {
            return null;
        }

        @Override
        long frameConnectionId() {
            return -1;
        }

        @Override
        InetSocketAddress frameClientAddress() {
            return null;
        }

        @Override
        String frameServer() {
            return null;
        }
    }

    /** Counts its runs, and those with a write lock held. */
    private static final class Done implements Runnable {
        private final AtomicInteger runs = new AtomicInteger();
        private final AtomicInteger locked = new AtomicInteger();

        @Override
        public void run() {
            if (Http2Endpoint.WRITE_LOCKS_HELD.get()[0] != 0) locked.incrementAndGet();
            runs.incrementAndGet();
        }
    }

    @BeforeEach
    @Timeout(value = 5, unit = TimeUnit.MINUTES, threadMode = Timeout.ThreadMode.SAME_THREAD)
    void setUp() {
        proxy = new DefaultHttpProxyServerBootstrap().withPort(0).start();
        endpoint = new Endpoint((DefaultHttpProxyServer) proxy);
    }

    @AfterEach
    void tearDown() {
        release.countDown();
        proxy.abort();
    }

    private void reset(int id, Runnable done) {
        endpoint.writeReset(null, id, ErrorCode.CANCEL, done);
    }

    /** Has a thread hold the write lock until {@link #release} opens. */
    private Thread holdWrites() throws InterruptedException {
        CountDownLatch has = new CountDownLatch(1);
        Thread writer = Thread.ofPlatform().daemon().start(() -> {
            endpoint.lockWrites();
            has.countDown();
            HandedFrames.await(release, 60_000);
            endpoint.unlockWrites();
        });
        assertTrue(has.await(30, TimeUnit.SECONDS));
        return writer;
    }

    private static void inAnotherThread(Runnable action) throws InterruptedException {
        Thread t = Thread.ofPlatform().daemon().start(action);
        t.join(30_000);
        assertTrue(!t.isAlive(), "still running");
    }

    /**
     * No more callbacks come: the one of a frame handed over last has run, and it was this thread, or
     * the one writer there is, that ran those before.
     */
    private static void assertOnce(List<Done> all) {
        TestSupport.eventually("each callback", () -> all.stream().allMatch(d -> d.runs.get() > 0));
        for (Done d : all) {
            assertEquals(1, d.runs.get(), "runs");
            assertEquals(0, d.locked.get(), "runs with a write lock held");
        }
    }

    private List<Done> hand(int from, int count) {
        List<Done> all = new ArrayList<>();
        for (int i = 0; i < count; i++) {
            Done done = new Done();
            all.add(done);
            reset(from + i, done);
        }
        return all;
    }

    @Test
    void whatIsWrittenIsToldOnce() throws Exception {
        Thread writer = holdWrites();
        List<Done> all = hand(1, 5);
        assertEquals(5, endpoint.handed());
        all.forEach(d -> assertEquals(0, d.runs.get()));
        release.countDown();
        writer.join();
        assertOnce(all);
        assertEquals(List.of(1, 2, 3, 4, 5), endpoint.out.resets());
    }

    /** A writer may hold another connection's lock, whose bytes go through this one. */
    @Test
    void whatIsWrittenIsToldWithNoOtherLockHeldEither() throws Exception {
        Endpoint outer = new Endpoint((DefaultHttpProxyServer) proxy);
        outer.reading = null;
        CountDownLatch has = new CountDownLatch(1);
        CountDownLatch let = new CountDownLatch(1);
        Thread writer = Thread.ofPlatform().daemon().start(() -> {
            outer.lockWrites();
            endpoint.lockWrites();
            has.countDown();
            HandedFrames.await(release, 60_000);
            endpoint.unlockWrites();
            HandedFrames.await(let, 60_000);
            outer.unlockWrites();
        });
        assertTrue(has.await(30, TimeUnit.SECONDS));
        List<Done> all = hand(1, 2);
        release.countDown();
        assertOnce(all); // (while the other lock is held still)
        let.countDown();
        writer.join();
        assertOnce(all);
    }

    /** Over the most that may wait, a frame is dropped at once; the close drops the others. */
    @Test
    void whatIsRefusedAndWhatACloseDropsIsToldOnce() throws Exception {
        Thread writer = holdWrites();
        List<Done> waiting = hand(1, HandedFrames.MAX);
        List<Done> refused = hand(2_001, 3);
        assertEquals(HandedFrames.MAX, endpoint.handed());
        assertOnce(refused);
        waiting.forEach(d -> assertEquals(0, d.runs.get()));
        endpoint.closed = true;
        endpoint.dropHanded();
        assertEquals(0, endpoint.handed());
        assertOnce(waiting);
        List<Done> late = hand(3_001, 2);
        assertEquals(0, endpoint.handed());
        assertOnce(late);
        release.countDown();
        writer.join();
        assertOnce(waiting);
        assertOnce(refused);
        assertOnce(late);
        assertEquals(List.of(), endpoint.out.resets());
    }

    /** The connection closes with a writer in place: what that one finds is dropped, and told. */
    @Test
    void whatAWriterFindsOnAClosedConnectionIsToldOnce() throws Exception {
        Thread writer = holdWrites();
        List<Done> all = hand(1, 3);
        endpoint.closed = true;
        release.countDown();
        writer.join();
        assertOnce(all);
        assertEquals(List.of(), endpoint.out.resets());
    }

    @Test
    void whatCouldNotBeWrittenIsToldOnce() throws Exception {
        Thread writer = holdWrites();
        List<Done> all = hand(1, 3);
        endpoint.out.broken = true;
        release.countDown();
        writer.join();
        assertOnce(all);
        assertEquals(1, endpoint.failures.get());
        List<Done> late = hand(4, 1);
        assertOnce(late);
    }

    /** What the reading thread handed over goes before what a writer that comes after it writes. */
    @Test
    void aWriterWritesFirstWhatWasHandedOverBefore() throws Exception {
        CountDownLatch has = new CountDownLatch(1);
        // (Lets the lock go without a look at what waits, which is left to the next writer.)
        Thread holder = Thread.ofPlatform().daemon().start(() -> {
            endpoint.writeLock.lock();
            has.countDown();
            HandedFrames.await(release, 60_000);
            endpoint.writeLock.unlock();
        });
        assertTrue(has.await(30, TimeUnit.SECONDS));
        Done done = new Done();
        reset(3, done);
        assertEquals(1, endpoint.handed());
        release.countDown();
        holder.join();
        inAnotherThread(() -> reset(5, null));
        assertEquals(List.of(3, 5), endpoint.out.resets());
        assertOnce(List.of(done));
    }

    /** A writer leaves nothing that was handed over while it wrote. */
    @Test
    void aWriterWritesWhatWasHandedOverMeanwhile() throws Exception {
        Thread writer = holdWrites();
        Done done = new Done();
        reset(3, done);
        release.countDown();
        writer.join();
        assertEquals(List.of(3), endpoint.out.resets());
        assertEquals(List.of(writer), endpoint.out.writers);
        assertOnce(List.of(done));
    }

    /** What is handed over as a writer lets go, after it looked for the last time, is still written. */
    @Test
    void whatComesAsAWriterLetsGoIsWritten() throws Exception {
        Thread writer = holdWrites();
        Done first = new Done();
        reset(1, first);
        CountDownLatch lastWrite = new CountDownLatch(1);
        CountDownLatch go = new CountDownLatch(1);
        AtomicInteger writes = new AtomicInteger();
        endpoint.whenWritten = () -> {
            // (The frame's own write is the first, and the flush after it, once nothing is looked for, the second.)
            if (writes.incrementAndGet() != 2) return;
            lastWrite.countDown();
            HandedFrames.await(go, 60_000);
        };
        release.countDown();
        assertTrue(lastWrite.await(30, TimeUnit.SECONDS));
        Done late = new Done();
        reset(3, late);
        assertEquals(1, endpoint.handed());
        go.countDown();
        writer.join();
        assertOnce(List.of(first, late));
        assertEquals(List.of(1, 3), endpoint.out.resets());
    }

    /** What is handed over while the thread that writes such frames ends is still written. */
    @Test
    void whatComesAsTheHandedFramesWriterEndsIsWritten() throws Exception {
        ReentrantLock lock = new ReentrantLock();
        CountDownLatch wrote = new CountDownLatch(1);
        CountDownLatch all = new CountDownLatch(2);
        HandedFrames[] frames = new HandedFrames[1];
        frames[0] = new HandedFrames(lock, () -> {
            while (frames[0].poll() != null) all.countDown();
            wrote.countDown();
            HandedFrames.await(release, 60_000);
            return () -> { };
        });
        frames[0].add(new HandedFrames.Entry(() -> { }, null));
        assertTrue(wrote.await(30, TimeUnit.SECONDS));
        frames[0].add(new HandedFrames.Entry(() -> { }, null));
        assertEquals(1, frames[0].size());
        release.countDown();
        assertTrue(all.await(30, TimeUnit.SECONDS));
    }

    /** The bytes DATA gives back overflow the connection's window, by the peer's own doing: it ends. */
    @Test
    void aWindowThatOverflowsAsDataGivesItBackEndsTheConnection() throws Exception {
        endpoint.whenFailed = () -> endpoint.closed = true;
        endpoint.writeLock.lock();
        CompletableFuture<Throwable> failed = new CompletableFuture<>();
        Thread writer = sendData(new byte[1000], failed);
        TestSupport.eventually("the window taken", () -> endpoint.writeLock.hasQueuedThread(writer));
        endpoint.stateLock.lock();
        try {
            int available = endpoint.flow.connectionSendWindow().available();
            endpoint.flow.onWindowUpdateReceived(0, Integer.MAX_VALUE - available);
        } finally {
            endpoint.stateLock.unlock();
        }
        endpoint.applySettings(new Frame.Settings(false, Map.of(Http2Settings.INITIAL_WINDOW_SIZE, 100L)));
        endpoint.writeLock.unlock();
        assertInstanceOf(IOException.class, failed.get(30, TimeUnit.SECONDS));
        assertEquals(1, endpoint.failures.get());
        assertEquals(List.of("SETTINGS"), endpoint.out.frames());
    }

    /** What fails with the writer let go, another frame's callback, does not keep the bytes given back. */
    @Test
    void theWindowComesBackThoughAnotherFramesCallbackFails() throws Exception {
        int before = endpoint.flow.connectionSendWindow().available();
        endpoint.writeLock.lock();
        CompletableFuture<Throwable> failed = new CompletableFuture<>();
        Thread writer = sendData(new byte[1000], failed);
        TestSupport.eventually("the window taken", () -> endpoint.writeLock.hasQueuedThread(writer));
        endpoint.applySettings(new Frame.Settings(false, Map.of(Http2Settings.INITIAL_WINDOW_SIZE, 100L)));
        endpoint.handed.add(new HandedFrames.Entry(() -> { }, () -> {
            throw new AssertionError("a callback that fails");
        }));
        endpoint.writeLock.unlock();
        assertInstanceOf(AssertionError.class, failed.get(30, TimeUnit.SECONDS));
        assertEquals(before, endpoint.flow.connectionSendWindow().available());
    }

    /** Writes {@code data} on stream 1, new, and ends it, on a thread of its own; {@code ended} with the failure, or null. */
    private Thread sendData(byte[] data, CompletableFuture<Throwable> ended) {
        endpoint.flow.addStream(1);
        Http2Endpoint.Stream s = new Http2Endpoint.Stream() {
            @Override
            IOException failure() {
                return new IOException("reset");
            }
        };
        s.id = 1;
        return Thread.ofPlatform().daemon().start(() -> {
            try {
                endpoint.writeData(s, data, 0, data.length, true, true);
                ended.complete(null);
            } catch (Throwable e) {
                ended.complete(e);
            }
        });
    }

    /**
     * DATA that took its window before the peer's SETTINGS made the window smaller, and got the writer
     * after their acknowledgement was written, takes it anew: it is not to be more than the peer allows.
     */
    @Test
    void dataObeysAWindowThatShrankBeforeItWasWritten() throws Exception {
        byte[] data = new byte[1000];
        new java.util.Random(1).nextBytes(data);
        CompletableFuture<Throwable> wrote = new CompletableFuture<>();
        endpoint.writeLock.lock();
        Thread writer = sendData(data, wrote);
        TestSupport.eventually("the window taken", () -> endpoint.writeLock.hasQueuedThread(writer));
        endpoint.applySettings(new Frame.Settings(false, Map.of(Http2Settings.INITIAL_WINDOW_SIZE, 100L)));
        endpoint.writeLock.unlock();
        TestSupport.eventually("what the window allows", () -> endpoint.out.frames().size() == 2);
        assertEquals(0, endpoint.out.endings.get(), "not ending yet");
        endpoint.stateLock.lock();
        try {
            endpoint.flow.onWindowUpdateReceived(1, 900);
            endpoint.windowOpened.signalAll();
        } finally {
            endpoint.stateLock.unlock();
        }
        assertNull(wrote.get(30, TimeUnit.SECONDS));
        assertEquals(List.of("SETTINGS", "DATA 100", "DATA 900 END_STREAM"), endpoint.out.frames());
        assertArrayEquals(data, endpoint.out.data());
        assertEquals(1, endpoint.out.endings.get());
        assertEquals(65_535 - 1000, endpoint.flow.connectionSendWindow().available());
    }

    /** As one does that ends a connection: its GOAWAY is to be out before the close. */
    @Test
    void aCallbackMayWaitForWhatItHandsOver() throws Exception {
        CompletableFuture<Boolean> written = new CompletableFuture<>();
        reset(1, () -> written.complete(HandedFrames.await(endpoint.writeGoAway(0, ErrorCode.NO_ERROR, ""), 20_000)));
        assertTrue(written.get(30, TimeUnit.SECONDS), "written while its callback waits");
    }

    /** Whatever one callback throws, those after it run, and an Error is thrown in the end. */
    @Test
    void aCallbackThatThrowsLeavesTheOthersToRun() throws Exception {
        Error first = new AssertionError("the first");
        endpoint.whenFailed = () -> {
            throw first;
        };
        CompletableFuture<Throwable> thrown = new CompletableFuture<>();
        Thread writer = holdWrites();
        writer.setUncaughtExceptionHandler((t, e) -> thrown.complete(e));
        List<Done> all = new ArrayList<>(hand(1, 1));
        reset(3, () -> {
            throw new AssertionError("the second");
        });
        reset(5, () -> {
            throw new IllegalStateException("logged");
        });
        all.addAll(hand(7, 2));
        endpoint.out.broken = true;
        release.countDown();
        assertEquals(first, thrown.get(30, TimeUnit.SECONDS));
        assertOnce(all);
        assertEquals(1, endpoint.failures.get());
    }

    /** The same for what a close drops. */
    @Test
    void whatIsDroppedIsToldThoughOneCallbackThrows() throws Exception {
        holdWrites();
        reset(1, () -> {
            throw new AssertionError("the first");
        });
        List<Done> all = hand(3, 2);
        endpoint.closed = true;
        assertThrows(AssertionError.class, endpoint::dropHanded);
        assertOnce(all);
    }

    /**
     * A stream that ended early may have much of its request on its way, in small frames: the window
     * they give back is one WINDOW_UPDATE's, however many they are.
     */
    @Test
    void theConnectionsWindowGivenBackWaitsAsOneFrame() throws Exception {
        Thread writer = holdWrites();
        for (int i = 0; i < 5 * HandedFrames.MAX; i++) endpoint.sendWindowUpdates(null, 1, 0, 7);
        endpoint.checkFlood();
        endpoint.sendWindowUpdates(null, 3, 11, 7);
        assertEquals(2, endpoint.handed());
        release.countDown();
        writer.join();
        endpoint.sendWindowUpdates(null, 5, 0, 13);
        TestSupport.eventually("the next", () -> endpoint.out.words().size() == 6);
        assertEquals(List.of(0, 7 * (5 * HandedFrames.MAX + 1), 3, 11, 0, 13), endpoint.out.words());
    }
}

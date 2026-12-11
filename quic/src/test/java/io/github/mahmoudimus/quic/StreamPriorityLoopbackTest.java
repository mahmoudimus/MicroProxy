package io.github.mahmoudimus.quic;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.mahmoudimus.quic.connection.TransportConfig;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.UncheckedIOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLongArray;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

/**
 * {@link QuicStream#setPriority(int)} over real UDP sockets on the loopback interface. The
 * client's sending is capped at {@link #RATE} bytes per second, so that the data written on
 * several streams waits in the client and the priorities decide what goes first; the server
 * counts what it receives on each stream. Results are measured in bytes, never in time.
 */
@Timeout(value = 60, unit = TimeUnit.SECONDS)
class StreamPriorityLoopbackTest {

    /** Bytes written on each stream. */
    private static final int SIZE = 512 * 1024;
    /** The client's sending rate cap, in bytes per second: three streams take about 0.4 s. */
    private static final long RATE = 4_000_000;

    private QuicServer server;
    private QuicClient client;

    @BeforeEach
    void start() throws IOException {
        TransportConfig transport = LoopbackTest.fastTransport();
        server = QuicServer.bind(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0),
                LoopbackTest.serverConfig(transport));
        client = QuicClient.create(LoopbackTest.clientConfig(transport.toBuilder()
                .maxOutgoingBytesPerSecond(RATE)
                .build()));
    }

    @AfterEach
    void stop() {
        client.close();
        server.close();
    }

    private QuicConnection connect() throws IOException {
        return client.connect(server.localAddress(), "localhost", Duration.ofSeconds(10));
    }

    /**
     * Reads the three streams the client opens on the server side, each on its own thread,
     * counting the bytes of each and noting, when each stream ends, what the others had then.
     */
    private static final class Receiver {
        final AtomicLongArray got = new AtomicLongArray(3);
        /** For each stream, what every stream had received when it ended. */
        final long[][] atEnd = new long[3][];
        final List<Integer> endOrder = new ArrayList<>();
        final CompletableFuture<Void> done = new CompletableFuture<>();

        Receiver(QuicConnection served, long[] clientIds) {
            Thread.ofVirtual().start(() -> {
                try {
                    List<Thread> readers = new ArrayList<>();
                    for (int k = 0; k < 3; k++) {
                        QuicStream s = served.acceptStream();
                        int i = indexOf(clientIds, s.id());
                        readers.add(Thread.ofVirtual().start(() -> read(s, i)));
                    }
                    for (Thread t : readers) {
                        t.join();
                    }
                    done.complete(null);
                } catch (Throwable t) {
                    done.completeExceptionally(t);
                }
            });
        }

        private void read(QuicStream s, int i) {
            byte[] buf = new byte[64 * 1024];
            try (InputStream in = s.getInputStream()) {
                for (int n; (n = in.read(buf)) >= 0; ) {
                    for (int k = 0; k < n; k++) {
                        if (buf[k] != (byte) i) {
                            throw new AssertionError("stream " + i + " carried another stream's byte");
                        }
                    }
                    got.addAndGet(i, n);
                }
                synchronized (this) {
                    atEnd[i] = new long[] {got.get(0), got.get(1), got.get(2)};
                    endOrder.add(i);
                }
            } catch (IOException | RuntimeException | AssertionError e) {
                done.completeExceptionally(e);
            }
        }

        private static int indexOf(long[] ids, long id) {
            for (int i = 0; i < ids.length; i++) {
                if (ids[i] == id) {
                    return i;
                }
            }
            throw new AssertionError("unexpected stream " + id);
        }

        void await() throws Exception {
            done.get(30, TimeUnit.SECONDS);
            for (int i = 0; i < 3; i++) {
                assertEquals(SIZE, got.get(i), "stream " + i);
            }
        }

        synchronized String report() {
            return "ended in order " + endOrder + ", received at each end " + Arrays.deepToString(atEnd);
        }
    }

    private static byte[] filled(int i) {
        byte[] b = new byte[SIZE];
        Arrays.fill(b, (byte) i);
        return b;
    }

    private static void write(QuicStream s, int i) {
        try (OutputStream out = s.getOutputStream()) {
            out.write(filled(i));
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    /**
     * Three writers on their own threads queue their data; the third stream is then raised. It
     * ends first, while the other two still miss more than half their bytes: they got only what
     * left before the change, a small part of the capped rate's output.
     */
    @Test
    void raisedStreamCompletesFirstUnderConcurrentWriters() throws Exception {
        try (QuicConnection c = connect()) {
            QuicConnection served = server.accept();
            QuicStream[] s = new QuicStream[3];
            long[] ids = new long[3];
            for (int i = 0; i < 3; i++) {
                s[i] = c.openUnidirectionalStream();
                ids[i] = s[i].id();
            }
            Receiver receiver = new Receiver(served, ids);
            CountDownLatch written = new CountDownLatch(3);
            for (int i = 0; i < 3; i++) {
                int k = i;
                Thread.ofVirtual().start(() -> {
                    write(s[k], k);
                    written.countDown();
                });
            }
            // The windows hold everything: the writes return once their data is queued
            assertTrue(written.await(10, TimeUnit.SECONDS), "writes were queued");
            assertEquals(0, s[2].priority());
            s[2].setPriority(1);
            assertEquals(1, s[2].priority());
            receiver.await();

            String report = receiver.report();
            System.out.println("raised stream 2: " + report);
            assertEquals(2, receiver.endOrder.get(0), report);
            long[] atRaisedEnd = receiver.atEnd[2];
            for (int i = 0; i < 2; i++) {
                assertTrue(atRaisedEnd[i] < SIZE / 2, "stream " + i + " was not held back: " + report);
            }
        }
    }

    /**
     * The control for the test above: the same queued data at equal priorities shares the link, so
     * the first stream to end does so when the others have most of their bytes too. The data is
     * queued under the connection's lock, so that every stream starts with all its data waiting.
     */
    @Test
    void equalPrioritiesShareTheLink() throws Exception {
        try (QuicConnection c = connect()) {
            QuicConnection served = server.accept();
            QuicStream[] s = new QuicStream[3];
            long[] ids = new long[3];
            for (int i = 0; i < 3; i++) {
                s[i] = c.openUnidirectionalStream();
                ids[i] = s[i].id();
            }
            Receiver receiver = new Receiver(served, ids);
            c.withLock(() -> {
                for (int i = 0; i < 3; i++) {
                    write(s[i], i);
                }
                return null;
            });
            receiver.await();
            String report = receiver.report();
            System.out.println("equal priorities: " + report);
            long[] atFirstEnd = receiver.atEnd[receiver.endOrder.get(0)];
            for (int i = 0; i < 3; i++) {
                assertTrue(atFirstEnd[i] > SIZE / 2, "stream " + i + " was held back: " + report);
            }
        }
    }

    @Test
    void setterRacingLocalCloseFailsWithoutHanging() throws Exception {
        QuicConnection c = connect();
        QuicStream s = c.openBidirectionalStream();
        s.getOutputStream().write(1);
        CountDownLatch running = new CountDownLatch(1);
        CompletableFuture<IOException> setter = CompletableFuture.supplyAsync(() -> setUntilFailure(s, running),
                Thread::startVirtualThread);
        assertTrue(running.await(10, TimeUnit.SECONDS));
        c.close(3, "racing the setter");
        IOException e = setter.get(10, TimeUnit.SECONDS);
        assertInstanceOf(QuicConnectionException.class, e);
        assertThrows(QuicConnectionException.class, () -> s.setPriority(7));
        assertFalse(s.priority() == 7, "a failed change is not recorded");
    }

    @Test
    void setterRacingPeerCloseFailsWithoutHanging() throws Exception {
        QuicConnection c = connect();
        QuicConnection served = server.accept();
        QuicStream s = c.openBidirectionalStream();
        s.getOutputStream().write(1);
        CountDownLatch running = new CountDownLatch(1);
        CompletableFuture<IOException> setter = CompletableFuture.supplyAsync(() -> setUntilFailure(s, running),
                Thread::startVirtualThread);
        assertTrue(running.await(10, TimeUnit.SECONDS));
        served.close(4, "peer closes");
        IOException e = setter.get(10, TimeUnit.SECONDS);
        assertInstanceOf(QuicConnectionException.class, e);
        assertNotNull(c.closeReason());
        c.close();
    }

    /** Sets priorities until one fails; returns the failure. */
    private static IOException setUntilFailure(QuicStream s, CountDownLatch running) {
        for (int p = 0; ; p++) {
            try {
                s.setPriority(p % 5);
            } catch (IOException e) {
                return e;
            }
            running.countDown();
        }
    }

    @Test
    void receiveOnlyStreamRejectsPriority() throws Exception {
        try (QuicConnection c = connect()) {
            QuicConnection served = server.accept();
            c.openUnidirectionalStream().getOutputStream().write(1);
            QuicStream theirs = served.acceptStream();
            assertFalse(theirs.isBidirectional());
            assertThrows(IllegalStateException.class, () -> theirs.setPriority(1));
            assertThrows(IllegalStateException.class, theirs::priority);
        }
    }

    @Test
    void resetStreamRejectsPriorityAndKeepsTheOldOne() throws Exception {
        try (QuicConnection c = connect()) {
            QuicStream s = c.openBidirectionalStream();
            s.setPriority(-3);
            assertEquals(-3, s.priority(), "negative priorities are allowed");
            s.getOutputStream().write(new byte[1000]);
            s.reset(5);
            IOException e = assertThrows(IOException.class, () -> s.setPriority(2));
            assertFalse(e instanceof QuicConnectionException, "the connection is fine: " + e);
            assertEquals(-3, s.priority());
            // Other streams are unaffected
            QuicStream other = c.openBidirectionalStream();
            other.setPriority(2);
            assertEquals(2, other.priority());
        }
    }
}

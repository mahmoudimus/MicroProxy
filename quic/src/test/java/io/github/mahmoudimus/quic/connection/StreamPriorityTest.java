package io.github.mahmoudimus.quic.connection;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import org.junit.jupiter.api.Test;

/**
 * Send priorities seen from the receiver: the order in which the peer gets the bytes of streams
 * whose data waits for packets. Deterministic: a {@link Pair} on a fake clock, its link a
 * bottleneck that delivers one datagram per step, so the server's reads after each step show the
 * order the frames were sent in.
 *
 * <p>The client writes {@link #SIZE} bytes on each of three unidirectional streams, which fills
 * the connection window the server gives and leaves all three writers blocked, before any packet
 * is sent; what the scheduler does with that queued data is what is measured.
 */
class StreamPriorityTest {

    private static final int SIZE = 30_000;

    private static TransportConfig transport(boolean fair) {
        return TransportConfig.builder().receiveWindow(3 * SIZE).sendFairness(fair).build();
    }

    /** A connected pair and the client's three streams, each with {@link #SIZE} bytes queued. */
    private static final class Fixture {
        final Pair pair;
        final Connection client;
        final Connection server;
        final StreamId[] ids = new StreamId[3];
        /** The bytes the server has read on each stream. */
        final long[] got = new long[3];
        /** {@link #got} after each step that read something. */
        final List<long[]> trace = new ArrayList<>();

        Fixture(boolean fair) throws StreamException {
            TransportConfig transport = transport(fair);
            pair = new Pair(EndpointConfig.defaults(), Pair.serverConfig(transport), EndpointConfig.defaults());
            client = pair.connect(Pair.clientConfig(transport));
            server = pair.serverConnection();
            Pair.drainEvents(client);
            Pair.drainEvents(server);
            for (int i = 0; i < 3; i++) {
                ids[i] = client.openStream(Dir.UNI);
                byte[] data = new byte[SIZE];
                Arrays.fill(data, (byte) i);
                assertEquals(SIZE, client.write(ids[i], ByteBuffer.wrap(data)));
            }
            for (StreamId id : ids) {
                StreamException e = assertThrows(StreamException.class,
                        () -> client.write(id, ByteBuffer.allocate(1)));
                assertEquals(StreamException.Kind.BLOCKED, e.kind(), "the connection window is used up");
            }
            // One datagram per step: each waits its turn through a 1 MB/s bottleneck
            pair.bandwidth = 1_000_000;
        }

        /** Steps until the server has read everything; returns the trace. */
        List<long[]> run() throws StreamException {
            for (int i = 0; i < 1_000_000; i++) {
                boolean busy = pair.step();
                read();
                if (got[0] == SIZE && got[1] == SIZE && got[2] == SIZE) {
                    return trace;
                }
                if (!busy) {
                    fail("idle before everything arrived: " + Arrays.toString(got));
                }
            }
            throw new AssertionError("never finished: " + Arrays.toString(got));
        }

        private void read() throws StreamException {
            boolean changed = false;
            ByteBuffer buf = ByteBuffer.allocate(4096);
            for (int i = 0; i < 3; i++) {
                while (true) {
                    buf.clear();
                    int n;
                    try {
                        n = server.read(ids[i], buf);
                    } catch (StreamException e) {
                        if (e.kind() == StreamException.Kind.BLOCKED
                                || (e.kind() == StreamException.Kind.CLOSED_STREAM && got[i] == 0)) {
                            break; // nothing more yet, or the stream is not open there yet
                        }
                        throw e;
                    }
                    for (int k = 0; k < n; k++) {
                        assertEquals((byte) i, buf.get(k), "stream " + i + " carries its own bytes");
                    }
                    got[i] += n;
                    changed |= n > 0;
                }
            }
            if (changed) {
                trace.add(got.clone());
            }
        }
    }

    private static String show(List<long[]> trace) {
        StringBuilder sb = new StringBuilder();
        for (long[] t : trace) {
            sb.append(Arrays.toString(t)).append(' ');
        }
        return sb.toString();
    }

    /**
     * Asserts that stream {@code first} is read in full before the streams in {@code others}
     * receive anything, but for what the packet carrying its last bytes had room for.
     */
    private static void assertBefore(List<long[]> trace, int first, int... others) {
        for (long[] t : trace) {
            long otherBytes = 0;
            for (int o : others) {
                otherBytes += t[o];
            }
            if (t[first] < SIZE) {
                assertEquals(0, otherBytes, "stream " + first + " incomplete while others arrived: " + show(trace));
            } else {
                assertTrue(otherBytes < Pair.DEFAULT_MTU,
                        "at most the rest of the packet that completed stream " + first + ": " + show(trace));
                return;
            }
        }
        fail("stream " + first + " never completed: " + show(trace));
    }

    @Test
    void raisedAfterEnqueueArrivesFirst() throws Exception {
        for (boolean fair : new boolean[] {true, false}) {
            Fixture f = new Fixture(fair);
            f.client.setPriority(f.ids[2], 1);
            List<long[]> trace = f.run();
            assertBefore(trace, 2, 0, 1);
            if (fair) {
                assertInterleaved(trace, 0, 1);
            } else {
                assertBefore(trace, 0, 1);
            }
        }
    }

    @Test
    void loweredAfterEnqueueArrivesLast() throws Exception {
        Fixture f = new Fixture(true);
        f.client.setPriority(f.ids[0], -1);
        List<long[]> trace = f.run();
        assertInterleaved(trace, 1, 2);
        // a gets nothing until b and c are done
        for (long[] t : trace) {
            if (t[1] < SIZE || t[2] < SIZE) {
                assertEquals(0, t[0], "a arrived early: " + show(trace));
            }
        }
    }

    @Test
    void resetStreamIsRejectedThroughConnection() throws Exception {
        Fixture f = new Fixture(true);
        f.client.resetStream(f.ids[2], 0);
        StreamException e = assertThrows(StreamException.class, () -> f.client.setPriority(f.ids[2], 1));
        assertEquals(StreamException.Kind.CLOSED_STREAM, e.kind(), "Connection.setPriority on a reset stream");
        // the other streams still take a new priority
        f.client.setPriority(f.ids[1], 1);
    }

    @Test
    void equalPrioritiesTakeTurnsWithFairness() throws Exception {
        List<long[]> trace = new Fixture(true).run();
        assertInterleaved(trace, 0, 1, 2);
    }

    @Test
    void equalPrioritiesFinishInOrderWithoutFairness() throws Exception {
        List<long[]> trace = new Fixture(false).run();
        assertBefore(trace, 0, 1, 2);
        assertBefore(trace, 1, 2);
    }

    /**
     * Asserts round-robin among {@code streams}: each starts before any completes, and when the
     * first completes, each other lags it by at most two packets.
     */
    private static void assertInterleaved(List<long[]> trace, int... streams) {
        for (long[] t : trace) {
            boolean anyDone = false;
            for (int s : streams) {
                anyDone |= t[s] == SIZE;
            }
            if (!anyDone) {
                continue;
            }
            for (int s : streams) {
                assertTrue(t[s] > SIZE - 2 * Pair.DEFAULT_MTU,
                        "stream " + s + " fell behind the first to complete: " + show(trace));
            }
            return;
        }
        fail("none completed: " + show(trace));
    }
}

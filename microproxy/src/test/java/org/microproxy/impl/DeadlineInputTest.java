package org.microproxy.impl;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.io.InputStream;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.util.ArrayDeque;
import java.util.Arrays;
import java.util.Deque;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/** {@link DeadlineInput} over a socket whose bytes, timeouts and clock are the test's. */
class DeadlineInputTest {

    private static final byte[] WHOLE = {23, 3, 3, 0, 4, 1, 2, 3, 4};
    private static final byte[] EMPTY = {23, 3, 3, 0, 0};

    /** Nanoseconds, near the end of what a long holds: {@link System#nanoTime} may be anywhere. */
    private long now = Long.MAX_VALUE - 1_000;

    /** What comes, and how many milliseconds after what came before. */
    private record Piece(long millis, byte[] bytes) {}

    /** Times out by its read timeout; a read that nothing ends is an error. */
    private final class FakeSocket extends Socket {
        final Deque<Piece> pieces = new ArrayDeque<>();
        int timeout;

        FakeSocket sends(long millis, byte... bytes) {
            pieces.add(new Piece(millis, bytes));
            return this;
        }

        @Override
        public void setSoTimeout(int millis) {
            assertTrue(millis >= 0, "" + millis);
            timeout = millis;
        }

        @Override
        public int getSoTimeout() {
            return timeout;
        }

        @Override
        public InputStream getInputStream() {
            return new InputStream() {
                @Override
                public int read() {
                    throw new AssertionError("a byte at a time");
                }

                @Override
                public int read(byte[] b, int off, int len) throws IOException {
                    Piece next = pieces.poll();
                    if (next == null || timeout > 0 && next.millis() > timeout) {
                        if (timeout == 0) throw new AssertionError("waits for ever");
                        now += TimeUnit.MILLISECONDS.toNanos(timeout);
                        if (next != null) pieces.addFirst(new Piece(next.millis() - timeout, next.bytes()));
                        throw new SocketTimeoutException("Read timed out");
                    }
                    now += TimeUnit.MILLISECONDS.toNanos(next.millis());
                    int n = Math.min(len, next.bytes().length);
                    System.arraycopy(next.bytes(), 0, b, off, n);
                    if (n < next.bytes().length) {
                        pieces.addFirst(new Piece(0, Arrays.copyOfRange(next.bytes(), n, next.bytes().length)));
                    }
                    return n;
                }
            };
        }
    }

    private final FakeSocket socket = new FakeSocket();

    private DeadlineInput input(byte... before) throws IOException {
        socket.setSoTimeout(60_000);
        return new DeadlineInput(socket, before, () -> now);
    }

    private long millisSince(long start) {
        return TimeUnit.NANOSECONDS.toMillis(now - start);
    }

    private static void idles(DeadlineInput in) {
        assertEquals(SocketTimeoutException.class, assertThrows(SocketTimeoutException.class, in::read).getClass());
    }

    /** From its first byte, however much of it was read before the TLS began, and not from the wait's start. */
    @ParameterizedTest
    @ValueSource(ints = {0, 3, 5, 7})
    void aRecordHasItsTimeFromItsFirstByte(int before) throws Exception {
        DeadlineInput in = input(Arrays.copyOf(WHOLE, before));
        in.awaitRecord(TimeUnit.SECONDS.toNanos(1), 30_000);
        long start = now;
        if (before < WHOLE.length) socket.sends(before == 0 ? 20_000 : 900, Arrays.copyOfRange(WHOLE, before, WHOLE.length));
        assertArrayEquals(WHOLE, in.readNBytes(WHOLE.length));
        long first = in.begun() - start;
        assertEquals(before == 0 ? 20_000 : 0, TimeUnit.NANOSECONDS.toMillis(first));
        // The next comes in pieces, each long before the socket's own timeout.
        socket.sends(5_000, (byte) 23);
        for (int i = 1; i < WHOLE.length; i++) socket.sends(200, WHOLE[i]);
        long next = now;
        assertThrows(DeadlineInput.Passed.class, () -> in.readNBytes(WHOLE.length));
        assertEquals(6_000, millisSince(next));
        assertEquals(60_000, socket.timeout, "the socket's own again");
        // Nothing is lost: what follows is read without a deadline.
        in.unbounded();
        assertEquals(3, in.readNBytes(3).length);
        in.awaitRecord(TimeUnit.SECONDS.toNanos(1), 30_000);
        assertEquals(0, in.begun(), "none has begun since");
    }

    /** Records without a request leave the client as idle as it was. */
    @Test
    void recordsWithoutDataDoNotRestartTheIdleTime() throws Exception {
        DeadlineInput in = input();
        in.awaitRecord(TimeUnit.SECONDS.toNanos(1), 30_000);
        long start = now;
        for (int i = 0; i < 100; i++) socket.sends(1_000, EMPTY);
        SocketTimeoutException e = assertThrows(SocketTimeoutException.class, () -> in.readNBytes(1_000));
        assertEquals(SocketTimeoutException.class, e.getClass());
        assertEquals(30_000, millisSince(start));
    }

    /** Without a limit for the wait, or for a record, the other one holds still. */
    @Test
    void eitherLimitMayBeNone() throws Exception {
        DeadlineInput in = input();
        socket.setSoTimeout(0);
        in.awaitRecord(TimeUnit.SECONDS.toNanos(1), 0);
        socket.sends(1_000_000, WHOLE);
        in.readNBytes(WHOLE.length);
        socket.sends(1_000_000, Arrays.copyOf(WHOLE, 6));
        assertThrows(DeadlineInput.Passed.class, () -> in.readNBytes(WHOLE.length));
        in.unbounded();
        socket.sends(0, Arrays.copyOfRange(WHOLE, 6, 9));
        in.readNBytes(3);
        in.awaitRecord(0, 5_000);
        socket.sends(1_000, Arrays.copyOf(WHOLE, 1)).sends(50_000, Arrays.copyOfRange(WHOLE, 1, 9));
        assertArrayEquals(WHOLE, in.readNBytes(WHOLE.length));
        idles(in);
    }

    /** A record's length has two bytes: 260 here, of which 132 have come. */
    @Test
    void aLongRecordIsNotOverEarly() throws Exception {
        DeadlineInput in = input();
        in.awaitRecord(TimeUnit.SECONDS.toNanos(1), 30_000);
        socket.sends(0, Arrays.copyOf(new byte[] {23, 3, 3, 1, 4}, 5 + 132));
        assertThrows(DeadlineInput.Passed.class, () -> in.readNBytes(5 + 260));
    }

    /** What is no record says nothing of where records begin: the deadlines of a record are off from there on. */
    @Test
    void anSslv2HelloEndsTheTracking() throws Exception {
        DeadlineInput in = input();
        socket.sends(0, (byte) 0x80, (byte) 46, (byte) 1, (byte) 3);
        assertEquals(4, in.readNBytes(4).length);
        in.awaitRecord(TimeUnit.SECONDS.toNanos(1), 30_000);
        socket.sends(5_000, Arrays.copyOf(WHOLE, 6)).sends(5_000, Arrays.copyOfRange(WHOLE, 6, 9));
        assertArrayEquals(WHOLE, in.readNBytes(WHOLE.length));
        assertEquals(0, in.begun());
        in.until(now + TimeUnit.SECONDS.toNanos(1));
        assertThrows(DeadlineInput.Passed.class, in::read);
    }

    @Test
    void aDeadlineIsAbsoluteAndTheSocketsOwnTimeoutHoldsToo() throws Exception {
        DeadlineInput in = input();
        in.until(now + TimeUnit.SECONDS.toNanos(1));
        for (int i = 0; i < 10; i++) socket.sends(300, (byte) i);
        for (int i = 0; i < 3; i++) assertEquals(i, in.read());
        assertThrows(DeadlineInput.Passed.class, in::read);
        assertThrows(DeadlineInput.Passed.class, in::read, "though a byte is there");
        socket.pieces.clear();
        in.until(now + TimeUnit.MINUTES.toNanos(5));
        long start = now;
        idles(in);
        assertEquals(60_000, millisSince(start));
        // A deadline centuries away, as a saturated timeout's.
        in.until(now + Long.MAX_VALUE);
        socket.setSoTimeout(0);
        socket.sends(0, (byte) 9);
        assertEquals(9, in.read());
        assertEquals(0, socket.timeout);
    }

    /** A time for reads runs from the first of them: however late that comes, it reads. */
    @Test
    void aTimeForReadsBeginsWithTheFirst() throws Exception {
        DeadlineInput in = input();
        in.within(TimeUnit.MILLISECONDS.toNanos(100));
        now += TimeUnit.HOURS.toNanos(1);
        for (int i = 0; i < 10; i++) socket.sends(30, (byte) i);
        for (int i = 0; i < 3; i++) assertEquals(i, in.read());
        assertThrows(DeadlineInput.Passed.class, in::read, "each a while after the other, it is over once");
        in.within(TimeUnit.MILLISECONDS.toNanos(100));
        assertEquals(3, in.read(), "a new one");
        in.unbounded();
        now += TimeUnit.HOURS.toNanos(1);
        assertEquals(4, in.read());
    }

    /** A deadline a reader has ended does not hold for what is read after it, a body say. */
    @Test
    void aReadersDeadlineEndsWithIt() throws Exception {
        long[] ahead = {0};
        socket.setSoTimeout(60_000);
        DeadlineInput in = new DeadlineInput(socket, new byte[0], () -> System.nanoTime() + ahead[0]);
        ByteReader reader = new ByteReader(in, 1).records(in);
        reader.beginResponseDeadline(socket, System.nanoTime() + TimeUnit.MINUTES.toNanos(5));
        socket.sends(0, (byte) 1).sends(0, (byte) 2);
        assertEquals(1, reader.read());
        reader.endDeadline();
        ahead[0] = TimeUnit.HOURS.toNanos(1);
        assertEquals(2, reader.read());
    }
}

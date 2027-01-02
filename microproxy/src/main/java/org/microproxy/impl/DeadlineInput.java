package org.microproxy.impl;

import java.io.IOException;
import java.io.InputStream;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.util.concurrent.TimeUnit;
import java.util.function.LongSupplier;

/**
 * What a TLS socket the proxy serves reads its records from: the socket under it, with reads that can
 * have an absolute deadline.
 *
 * <p>A read of a TLS socket returns once a whole record has come, after as many reads of the socket
 * under it as that takes. The read timeout holds for each of those, so a client that sends a record of
 * 16 KiB in pieces could keep one read, and whoever waits for it, for hours; so could one that sends
 * records without data. Here each read of the socket gets only the time left. The JDK keeps what it has
 * of a record when a read times out, so the next read goes on with it.
 *
 * <p>{@link #awaitRecord} is for the wait for a client's next request: it may be idle for long, but once a
 * record has begun, that has a time of its own. If it carries no request (a key update, say), the client
 * goes on being idle, for the time it had left.
 *
 * <p>If the socket is TLS itself (a session intercepted inside a TLS connection to the proxy), its records
 * are under the same deadlines.
 *
 * <p>Without a deadline, a read costs one more look at a field. One thread reads at a time, and sets the
 * deadlines of its reads.
 */
final class DeadlineInput extends InputStream {

    /** A read's deadline passed. (An idle client's, as the socket's own, is an ordinary {@link SocketTimeoutException}.) */
    static final class Passed extends SocketTimeoutException {
        Passed() {
            super("the read's deadline passed");
        }
    }

    private static final int HEADER = 5;

    private final Socket socket;
    /** The socket's: asked for once, since the JDK still looks at it after it has shut the socket's input down. */
    private final InputStream in;
    /** What the socket's own records come from, if it is TLS itself; else null. */
    private final DeadlineInput outer;
    private final LongSupplier clock;
    /** What was read from the socket before the TLS on it began, up to {@link #given}. */
    private final byte[] before;
    private int given;

    private boolean bounded;
    private long deadlineNanos;
    /** The time that the next read's deadline is set by ({@link #within}); 0 for none. */
    private long withinNanos;

    /** Whether {@link #awaitRecord} holds. */
    private boolean awaiting;
    /** How long a record may take then from its first byte; 0 for no such limit. */
    private long recordNanos;
    /** Whether the wait for one has an end, and when: {@link #idle} while that is the deadline. */
    private boolean idles;
    private long idleNanos;
    private boolean idle;

    // Where the reads are in the records.
    /** False once something came that is no record, of the kinds there are: where one begins is not known then. */
    private boolean tracked = true;
    private int header;
    private int length;
    /** The bytes left of the record whose header was read. */
    private int left;
    /** When the last record began, as {@link #begun()} says. */
    private long begun;
    /** When the record of {@link #outer} began that the last bytes came in; 0 if not known. */
    private long outerBegun;

    DeadlineInput(Socket socket, byte[] before) throws IOException {
        this(socket, before, System::nanoTime);
    }

    /** @param clock like {@link System#nanoTime}, for tests */
    DeadlineInput(Socket socket, byte[] before, LongSupplier clock) throws IOException {
        this.socket = socket;
        this.in = socket.getInputStream();
        this.outer = Tls.records(socket);
        this.before = before;
        this.clock = clock;
    }

    /** Reads from now on fail with {@link Passed} at {@code nanos} ({@link System#nanoTime()}), until {@link #unbounded}. */
    void until(long nanos) {
        withinNanos = 0;
        awaiting = false;
        idle = false;
        deadlineNanos = nanos;
        bounded = true;
    }

    /**
     * As {@link #until}, for {@code nanos} from the first read on: whatever holds the thread up before that, it
     * reads. For a short look at what may be there already.
     */
    void within(long nanos) {
        until(0);
        withinNanos = nanos;
    }

    /**
     * As {@link #awaitRecord}, for a look at what may be there already: the wait for a record is {@code idleNanos}
     * from the first read on. Whatever holds the thread up before that, it reads.
     */
    void look(long nanos, long idleNanos) {
        if (!tracked) {
            within(idleNanos);
            return;
        }
        awaitRecordUntil(nanos, true, 0);
        // (One that has begun has its own time already.)
        if (begunNone()) withinNanos = idleNanos;
    }

    /**
     * Reads from now on, until {@link #unbounded}, wait for a record: they fail with {@link Passed} once
     * one has begun and is not whole {@code nanos} after its first byte (one that has begun already, from
     * now), and with another {@link SocketTimeoutException} once none was in progress after {@code
     * idleMillis}.
     *
     * @param nanos the limit for a record, 0 for none
     * @param idleMillis the limit for the wait, 0 for none
     */
    void awaitRecord(long nanos, int idleMillis) {
        awaitRecordUntil(nanos, idleMillis > 0,
                idleMillis > 0 ? clock.getAsLong() + TimeUnit.MILLISECONDS.toNanos(idleMillis) : 0);
    }

    private void awaitRecordUntil(long nanos, boolean idles, long idleNanos) {
        withinNanos = 0;
        begun = 0;
        outerBegun = 0;
        recordNanos = nanos;
        this.idles = idles;
        this.idleNanos = idleNanos;
        awaiting = tracked;
        bounded = false;
        idle = false;
        if (header > 0 || left > 0) recordBegins();
        else recordEnds();
    }

    /** Reads have no deadline from now on, only the socket's own read timeout. */
    void unbounded() {
        withinNanos = 0;
        awaiting = false;
        bounded = false;
        idle = false;
    }

    /**
     * When the last record read since {@link #awaitRecord} began ({@link System#nanoTime()}); 0 if none was
     * (what was asked for had been read before).
     */
    long begun() {
        return begun;
    }

    @Override
    public int read() throws IOException {
        byte[] one = new byte[1];
        return read(one, 0, 1) < 0 ? -1 : one[0] & 0xff;
    }

    /** What is read goes through, while a handshake goes on whose ClientHellos are looked at; else null. */
    private HelloNames names;

    /** Whether the handshake on the socket was the last one. */
    private boolean noHandshake;

    /**
     * Has reads fail once the client begins another handshake. Its record says so in the clear: TLS 1.3 has none of that type any
     * more by then, and TLS 1.2 only those of a renegotiation, whose ClientHello could have another server name.
     */
    void noHandshake() {
        noHandshake = true;
    }

    /** Has {@code names} look at what is read from now on. */
    void through(HelloNames names) {
        this.names = names;
    }

    @Override
    public int read(byte[] b, int off, int len) throws IOException {
        if (len == 0) return 0;
        HelloNames through = names;
        if (through == null) return next(b, off, len);
        if (!through.done()) return through.read(b, off, len);
        names = null;
        return next(b, off, len);
    }

    /** As {@link #read(byte[], int, int)}, whatever it goes {@link #through}. */
    int next(byte[] b, int off, int len) throws IOException {
        int n;
        if (given < before.length) {
            n = Math.min(len, before.length - given);
            System.arraycopy(before, given, b, off, n);
            given += n;
        } else {
            n = bounded || awaiting && outer != null ? readBounded(b, off, len) : in.read(b, off, len);
        }
        if (n > 0 && tracked) follow(b, off, n);
        return n;
    }

    /** Run, with {@link Tls#TEST_HOOKS}, before a read with a deadline looks at the clock. */
    static volatile Runnable beforeRead;

    private int readBounded(byte[] b, int off, int len) throws IOException {
        Runnable hook = beforeRead;
        if (Tls.TEST_HOOKS && hook != null) hook.run();
        int own = socket.getSoTimeout();
        while (true) {
            boolean shorter = false;
            long within = withinNanos;
            withinNanos = 0;
            if (within != 0) {
                deadlineNanos = clock.getAsLong() + within;
                if (idle) idleNanos = deadlineNanos;
            }
            if (bounded) {
                long remaining = within != 0 ? within : deadlineNanos - clock.getAsLong();
                if (remaining <= 0) throw idle ? new SocketTimeoutException("Read timed out") : new Passed();
                long millis = remaining / 1_000_000 + (remaining % 1_000_000 == 0 ? 0 : 1);
                // (The socket's own timeout, when it is shorter, is what the read ends by.)
                shorter = own == 0 || millis < own;
                if (shorter) socket.setSoTimeout((int) Math.min(Integer.MAX_VALUE, millis));
            }
            if (outer != null) {
                if (awaiting && begunNone() && within != 0) outer.look(recordNanos, within);
                else if (awaiting && begunNone()) outer.awaitRecordUntil(recordNanos, idle, deadlineNanos);
                else if (within != 0) outer.within(within);
                else if (bounded) outer.until(deadlineNanos);
            }
            try {
                return in.read(b, off, len);
            } catch (Passed e) {
                // (The record around the one that is waited for: that one has begun.)
                if (awaiting && begunNone()) begun = outer.begun();
                throw e;
            } catch (SocketTimeoutException e) {
                if (!shorter) throw e;
                // (Looked at again: a timer may be early.)
            } finally {
                if (outer != null) {
                    outerBegun = outer.begun();
                    outer.unbounded();
                }
                if (shorter && !socket.isClosed()) socket.setSoTimeout(own);
            }
        }
    }

    /** Whether part of a record has been read, and the rest of it has not: of one of these, or of one around them. */
    boolean inRecord() {
        return tracked && !begunNone() || outer != null && outer.inRecord();
    }

    /** Whether the reads are between two records. */
    private boolean begunNone() {
        return header == 0 && left == 0;
    }

    /** Keeps track of where records begin and end. */
    private void follow(byte[] b, int off, int n) throws IOException {
        for (int end = off + n; off < end; ) {
            if (left > 0) {
                int skipped = Math.min(left, end - off);
                left -= skipped;
                off += skipped;
                if (left == 0) recordEnds();
                continue;
            }
            if (header == 0) {
                int type = b[off] & 0xff;
                if (type < 20 || type > 24) {
                    // An SSLv2 ClientHello, where that is allowed still, has another header.
                    tracked = false;
                    if (awaiting) unbounded();
                    return;
                }
                if (noHandshake && type == 22) throw new javax.net.ssl.SSLException("another handshake on the connection");
                recordBegins();
            }
            int at = header++;
            if (at >= 3) length = at == 3 ? (b[off] & 0xff) << 8 : length | b[off] & 0xff;
            off++;
            if (header == HEADER) {
                header = 0;
                left = length;
                if (left == 0) recordEnds();
            }
        }
    }

    private void recordBegins() {
        // (Only the wait for a record asks when that came.)
        if (!awaiting) return;
        long now = outerBegun != 0 ? outerBegun : clock.getAsLong();
        outerBegun = 0;
        begun = now == 0 ? 1 : now;
        idle = false;
        bounded = recordNanos != 0;
        deadlineNanos = begun + recordNanos;
    }

    private void recordEnds() {
        if (!awaiting) return;
        idle = idles;
        bounded = idles;
        deadlineNanos = idleNanos;
    }

    @Override
    public int available() throws IOException {
        return before.length - given + in.available();
    }
}

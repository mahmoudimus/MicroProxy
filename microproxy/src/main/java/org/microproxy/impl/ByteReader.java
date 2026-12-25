package org.microproxy.impl;

import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Arrays;
import java.util.concurrent.TimeUnit;
import java.util.function.BooleanSupplier;
import org.microproxy.http.HttpResponseStatus;
import org.microproxy.simd.Simd;

/**
 * A buffered reader over a blocking {@link InputStream} with bounded line reading. Unlike {@link
 * java.io.BufferedInputStream}, it can hand back the bytes it has buffered but not yet consumed,
 * which is needed when a connection switches from HTTP to a tunnel or to TLS.
 *
 * <p>The buffer is borrowed from a {@link BufferPool} when bytes arrive and given back once
 * consumed ({@link #release()}), and {@link #awaitNext()} waits for an idle peer without holding
 * one, so idle connections cost almost no memory.
 */
final class ByteReader {

    private final InputStream in;
    private final BufferPool pool;
    private byte[] buf;
    private int pos;
    private int limit;
    private boolean strictLineEndings;
    /** Whether fills should wait without retaining a buffer, while the HTTP/1 request head parses. */
    private boolean requestHead;
    /** The plain socket {@link #in} reads, when {@link #awaitNext()} waits through {@link IdleWaits}. */
    private Socket idleSocket;
    /** What the TLS socket {@link #in} reads has its records from, for the deadlines; null without. */
    private DeadlineInput records;
    /**
     * The socket and absolute deadline used while a request is being read, when enabled: its
     * head's ({@link #beginRequestHeadDeadline}), or the whole request's ({@link
     * #beginRequestDeadline}).
     */
    private Socket deadlineSocket;
    private int deadlineOriginalTimeout;
    private long deadlineStartedNanos;
    private long deadlineTimeoutNanos;
    private boolean deadlineEnabled;
    private boolean deadlineBound;
    /** The deadline is the whole request's ({@link RequestTimeoutException}), not the head's. */
    private boolean deadlineWholeRequest;
    /** The deadline is the exchange's {@code max_stream_duration} ({@link RequestTimeoutException#maxDuration}). */
    private boolean deadlineMaxDuration;
    /** The deadline is a response head's ({@link #beginResponseDeadline}). */
    private boolean deadlineResponse;
    /** A read under the deadline changed the socket's timeout, which {@link #endDeadline} restores. */
    private boolean deadlineTimeoutChanged;
    /**
     * The last read under the deadline was bounded by the int cap of a socket timeout alone (the
     * deadline further off, the socket without a timeout of its own): its timeout is no timeout.
     */
    private boolean deadlineCapped;
    /** When the read the int cap bounded began ({@link #clock}). */
    private long cappedReadStarted;
    /** The clock reads are timed by (a test's own, in tests). */
    java.util.function.LongSupplier clock = System::nanoTime;
    /** Optional predicate checked on timeout: false means the request_timeout ended (response started). */
    private BooleanSupplier deadlineActive;
    /** What says how long each read may wait ({@link #beginTurns}), and the socket {@link #in} reads; null for none. */
    private Turns turns;
    private Socket turnsSocket;

    ByteReader(InputStream in, BufferPool pool) {
        this.in = in;
        this.pool = pool;
    }

    /**
     * Requires lines to end in CRLF and contain no other CR, as RFC 9112 section 2.2 allows a
     * recipient to insist. Used for requests from clients: proxies and servers that disagree about
     * bare LF line endings can be made to see different requests (request smuggling).
     */
    ByteReader strictLineEndings() {
        this.strictLineEndings = true;
        return this;
    }

    /**
     * Makes {@link #awaitNext()} keep {@code socket}'s read timeout through {@link IdleWaits},
     * without a timer per wait, when {@code socket} is a plain socket and {@link #in} reads it.
     */
    ByteReader idleWaitsOn(Socket socket) {
        this.idleSocket = IdleWaits.supports(socket) ? socket : null;
        return this;
    }

    /** Has the deadlines of reads hold inside a TLS record too: {@code records} is what {@link #in} reads them from. */
    ByteReader records(DeadlineInput records) {
        this.records = records;
        return this;
    }

    /** Makes any fill during a request head wait without holding a pooled buffer. */
    void beginRequestHead() {
        requestHead = true;
    }

    /** Ends the parser's request-head mode; later body reads use the ordinary buffered path. */
    void endRequestHead() {
        requestHead = false;
    }

    /**
     * Starts an absolute deadline for a request head, without changing the socket's timeout yet:
     * the sooner of {@code headTimeout} and the whole request's {@code requestTimeout} (zero for
     * none), both from {@code startedNanos}. Expiry fails the read with a {@link
     * RequestHeadTimeoutException}, or a {@link RequestTimeoutException} when the whole
     * request's deadline is the sooner one (or the same).
     */
    void beginRequestHeadDeadline(Socket socket, Duration headTimeout, Duration requestTimeout, long startedNanos)
            throws IOException {
        long head = nanos(headTimeout);
        long whole = nanos(requestTimeout);
        if (head == 0 && whole == 0) return;
        boolean wholeRequest = whole != 0 && (head == 0 || whole <= head);
        beginDeadline(socket, startedNanos, wholeRequest ? whole : head, wholeRequest);
    }

    /**
     * Starts the whole request's deadline, {@code timeoutNanos} from {@code startedNanos}, for the
     * reads of its body until {@link #endDeadline}: one that expires fails with a {@link
     * RequestTimeoutException}. The socket's timeout changes only for reads that wait on it.
     */
    void beginRequestDeadline(Socket socket, long startedNanos, long timeoutNanos) throws IOException {
        beginRequestDeadline(socket, startedNanos, timeoutNanos, null);
    }

    /**
     * Starts the whole request's deadline, active only while {@code active} returns true (for
     * full-duplex exchanges where a response starting ends {@code request_timeout} mid-read without
     * unwinding partial line or chunk state).
     */
    void beginRequestDeadline(Socket socket, long startedNanos, long timeoutNanos, BooleanSupplier active)
            throws IOException {
        beginDeadline(socket, startedNanos, timeoutNanos, true);
        this.deadlineActive = active;
    }

    /**
     * Starts the exchange's {@code max_stream_duration} deadline, {@code timeoutNanos} from {@code
     * startedNanos}, for the reads of its request body until {@link #endDeadline}: one that expires
     * fails with a {@link RequestTimeoutException#maxDuration RequestTimeoutException}.
     */
    void beginMaxDurationDeadline(Socket socket, long startedNanos, long timeoutNanos) throws IOException {
        beginDeadline(socket, startedNanos, timeoutNanos, true);
        deadlineMaxDuration = true;
    }

    /**
     * Starts an absolute deadline, {@code deadlineNanos} ({@link System#nanoTime()}), for the reads
     * of a response head until {@link #endDeadline}: one that expires fails with a {@link
     * ResponseDeadlineException}; the socket's own (shorter) timeout fails as it would without it.
     */
    void beginResponseDeadline(Socket socket, long deadlineNanos) throws IOException {
        long now = System.nanoTime();
        beginDeadline(socket, now, deadlineNanos - now, false);
        deadlineResponse = true;
    }

    /** A response head's read ran past its absolute deadline ({@link #beginResponseDeadline}). */
    static final class ResponseDeadlineException extends SocketTimeoutException {
        ResponseDeadlineException(Throwable cause) {
            super("no response head from the server in time");
            if (cause != null) initCause(cause);
        }
    }

    private void beginDeadline(Socket socket, long startedNanos, long timeoutNanos, boolean wholeRequest)
            throws IOException {
        deadlineOriginalTimeout = socket.getSoTimeout();
        deadlineSocket = socket;
        deadlineStartedNanos = startedNanos;
        deadlineTimeoutNanos = timeoutNanos;
        deadlineWholeRequest = wholeRequest;
        deadlineMaxDuration = false;
        deadlineResponse = false;
        deadlineTimeoutChanged = false;
        deadlineActive = null;
        deadlineEnabled = true;
    }

    /** A positive duration in nanoseconds (saturating), or 0 for zero or none. */
    static long nanos(Duration timeout) {
        if (timeout == null || timeout.isZero() || timeout.isNegative()) return 0;
        try {
            return timeout.toNanos();
        } catch (ArithmeticException tooLong) {
            return Long.MAX_VALUE;
        }
    }

    /** Fails if parsing finished only after the absolute deadline (a request head's, or a response head's). */
    void checkRequestHeadDeadline() throws SocketTimeoutException {
        if (deadlineEnabled && deadlineTimeoutNanos - (System.nanoTime() - deadlineStartedNanos) <= 0) {
            throw deadlineExpired(null);
        }
    }

    /** Ends the deadline, restoring the connection's idle timeout if a read lowered it. */
    void endDeadline() {
        Socket socket = deadlineSocket;
        int originalTimeout = deadlineOriginalTimeout;
        boolean changed = deadlineTimeoutChanged;
        deadlineEnabled = false;
        deadlineBound = false;
        deadlineTimeoutChanged = false;
        deadlineActive = null;
        deadlineSocket = null;
        if (records != null) records.unbounded();
        if (changed && socket != null && !socket.isClosed()) {
            try {
                socket.setSoTimeout(originalTimeout);
            } catch (IOException ignored) {
                // The connection is already closing or its read has failed.
            }
        }
    }

    /** A reader with its own (unshared) buffers of {@code bufferSize} bytes. */
    ByteReader(InputStream in, int bufferSize) {
        this(in, new BufferPool(bufferSize, 1));
    }

    /** Reads at most {@code len} bytes, blocking until at least one is available; -1 at EOF. */
    int read(byte[] b, int off, int len) throws IOException {
        if (len == 0) return 0;
        if (pos < limit) {
            int n = Math.min(len, limit - pos);
            System.arraycopy(buf, pos, b, off, n);
            pos += n;
            return n;
        }
        if (len >= pool.size()) {
            release();
            return deadlineEnabled ? readUnderDeadline(b, off, len) : in.read(b, off, len);
        }
        if (!fill()) return -1;
        return read(b, off, len);
    }

    /** Reads one byte; with nothing buffered it blocks on the stream without holding a buffer. */
    int read() throws IOException {
        if (pos < limit) return buf[pos++] & 0xff;
        release();
        if (!deadlineEnabled) return in.read();
        while (true) {
            if (deadlineCancelled()) {
                endDeadline();
                return in.read();
            }
            try {
                prepareDeadlineRead();
                return in.read();
            } catch (SocketTimeoutException e) {
                if (cappedOut()) continue;
                if (deadlineCancelled() && (passed(e) || e instanceof RequestTimeoutException)) {
                    endDeadline();
                    return in.read();
                }
                throw deadlineExpiredIfBound(e);
            }
        }
    }

    /**
     * Waits for the next bytes from a peer that may stay idle for a long time, without holding a
     * buffer while blocked: a single byte is read first, then a buffer is borrowed for the rest.
     * Returns immediately if bytes are already buffered.
     */
    void awaitNext() throws IOException {
        if (pos < limit) return;
        release();
        int first;
        while (true) {
            try {
                prepareDeadlineRead();
                // Not an idle wait under a request deadline: one that expires shuts the socket's
                // input down, and the 408 that answers this one closes lingering, reading what the
                // client still sends (Http1ClientChannel#closeAfterResponse).
                first = idleSocket != null && !deadlineEnabled ? IdleWaits.readFirst(idleSocket, in) : in.read();
                break;
            } catch (SocketTimeoutException e) {
                if (deadlineEnabled && cappedOut()) continue;
                throw deadlineExpiredIfBound(e);
            }
        }
        if (first < 0) return;
        buf = pool.take();
        buf[0] = (byte) first;
        pos = 0;
        limit = 1;
        int available = in.available();
        if (available > 0) {
            int n;
            try {
                prepareDeadlineRead();
                n = in.read(buf, 1, Math.min(available, buf.length - 1));
            } catch (SocketTimeoutException e) {
                throw deadlineExpiredIfBound(e);
            }
            if (n > 0) limit += n;
        }
    }

    /**
     * As {@link #awaitNext()}, for the bytes of a body, which has the deadlines of its reads. What the stream has
     * is left there but for a first byte, for {@link #readBody} to get.
     */
    void awaitInput() throws IOException {
        if (pos < limit || turns != null) return;
        release();
        if (in.available() > 0) return;
        int first = read();
        if (first < 0) return;
        buf = pool.take();
        buf[0] = (byte) first;
        pos = 0;
        limit = 1;
    }

    /**
     * {@link #read(byte[], int, int)} of a body's bytes, none past which are read: they go straight to {@code b}. So
     * this holds no buffer of its own while the caller passes them on, which may take long.
     */
    int readBody(byte[] b, int off, int len) throws IOException {
        if (len == 0) return 0;
        int n = 0;
        if (pos < limit) {
            n = read(b, off, len);
            release();
            if (n == len || in.available() <= 0) return n;
        }
        int more = deadlineEnabled ? readUnderDeadline(b, off + n, len - n) : in.read(b, off + n, len - n);
        return more < 0 && n > 0 ? n : n + more;
    }

    /** Returns the next byte without consuming it, blocking until one arrives; -1 at EOF. */
    int peek() throws IOException {
        if (pos >= limit && !fill()) return -1;
        return buf[pos] & 0xff;
    }

    /**
     * Whether the next bytes are {@code prefix}, without consuming any: reads only as long as the
     * bytes so far match, so the first one that differs ends the wait. {@code prefix} must be
     * shorter than a buffer.
     */
    boolean startsWith(byte[] prefix) throws IOException {
        int matched = 0;
        while (true) {
            int available = limit - pos;
            for (int end = Math.min(available, prefix.length); matched < end; matched++) {
                if (buf[pos + matched] != prefix[matched]) return false;
            }
            if (matched == prefix.length) return true;
            if (buf == null) {
                buf = pool.take();
                pos = 0;
                limit = 0;
            } else if (pos > 0) {
                System.arraycopy(buf, pos, buf, 0, available);
                pos = 0;
                limit = available;
            }
            int n = in.read(buf, limit, buf.length - limit);
            if (n <= 0) return false;
            limit += n;
        }
    }

    /**
     * Reads until at least {@code n} bytes are buffered, without consuming any, so that they can be
     * inspected ({@link #peekBuffered}) and then read as usual. The buffer grows past the pool's
     * size when {@code n} needs it; callers bound {@code n}.
     *
     * @return whether {@code n} bytes are buffered (false if the stream ended first)
     */
    boolean ensureBuffered(int n) throws IOException {
        while (limit - pos < n) {
            int available = limit - pos;
            if (buf == null) {
                buf = pool.take();
                pos = 0;
                limit = 0;
            }
            if (n > buf.length) {
                // Larger than a pooled buffer: this array is not the pool's, and give() ignores it.
                byte[] larger = new byte[Math.max(n, buf.length * 2)];
                System.arraycopy(buf, pos, larger, 0, available);
                pool.give(buf);
                buf = larger;
                pos = 0;
                limit = available;
            } else if (pos + n > buf.length) {
                System.arraycopy(buf, pos, buf, 0, available);
                pos = 0;
                limit = available;
            }
            int read = in.read(buf, limit, buf.length - limit);
            if (read <= 0) return false;
            limit += read;
        }
        return true;
    }

    /**
     * Reads what the stream gives next into the buffer, after what is buffered, consuming nothing:
     * one read, of the room left below {@code cap} buffered bytes. The buffer grows past the pool's
     * size up to {@code cap} when it needs to.
     *
     * @return the bytes read; -1 if the stream ended; 0 if the read timed out (a socket read
     *     timeout), or {@code cap} bytes are buffered already
     */
    int readMore(int cap) throws IOException {
        int available = limit - pos;
        if (available >= cap) return 0;
        if (buf == null) {
            buf = pool.take();
            pos = 0;
            limit = 0;
        }
        if (limit == buf.length) {
            if (pos > 0) {
                System.arraycopy(buf, pos, buf, 0, available);
            } else {
                // Larger than a pooled buffer: this array is not the pool's, and give() ignores it.
                byte[] larger = new byte[Math.min(cap, buf.length * 2)];
                System.arraycopy(buf, 0, larger, 0, available);
                pool.give(buf);
                buf = larger;
            }
            pos = 0;
            limit = available;
        }
        int n;
        try {
            n = in.read(buf, limit, Math.min(buf.length - limit, cap - available));
        } catch (SocketTimeoutException e) {
            return 0;
        }
        if (n < 0) return -1;
        limit += n;
        return n;
    }

    /**
     * {@link #readMore}, which holds no buffer while it waits with nothing buffered: a single byte is
     * read then.
     */
    int watch(int cap) throws IOException {
        if (pos < limit) return readMore(cap);
        release();
        int first;
        try {
            first = in.read();
        } catch (SocketTimeoutException e) {
            return 0;
        }
        if (first < 0) return -1;
        buf = pool.take();
        buf[0] = (byte) first;
        pos = 0;
        limit = 1;
        return 1;
    }

    /** A copy of the bytes buffered and not yet consumed; nothing is consumed. */
    byte[] peekBuffered() {
        return buf == null ? new byte[0] : Arrays.copyOfRange(buf, pos, limit);
    }

    /** A copy of at most {@code max} of the bytes buffered and not yet consumed; nothing is consumed. */
    byte[] peekBuffered(int max) {
        return buf == null ? new byte[0] : Arrays.copyOfRange(buf, pos, pos + Math.min(max, limit - pos));
    }

    /** Gives the buffer back to the pool if everything in it has been consumed. */
    void release() {
        if (buf != null && pos >= limit) {
            pool.give(buf);
            buf = null;
            pos = 0;
            limit = 0;
        }
    }

    void readFully(byte[] b, int off, int len) throws IOException {
        while (len > 0) {
            int n = read(b, off, len);
            if (n < 0) throw new EOFException("connection closed mid-message");
            off += n;
            len -= n;
        }
    }

    /** What a head that is read takes beyond its connection's place; null for no question (a server's). */
    private HeadRoom headRoom;
    /** The bytes of the head's lines read so far. */
    private long headBytes;

    /** A request's head begins, with {@code room} for it (null: no question); the one before is not held any more. */
    void beginHead(HeadRoom room) {
        if (headRoom != null) headRoom.done();
        headRoom = room;
        headBytes = 0;
    }

    /** {@return the bytes of the head's lines read so far, which trailers add to} */
    long headBytes() {
        return headBytes;
    }

    /** {@code before} bytes of the head's lines were read, and {@code more} are. */
    void head(long before, long more) throws HttpParseException {
        if (headRoom == null) return;
        headBytes = before;
        if (!headRoom.grow(before + more)) {
            throw new HttpParseException(HttpResponseStatus.REQUEST_HEADER_FIELDS_TOO_LARGE,
                    "no room for the head among the clients' memory", HttpCodec.headersTooLargeDetails(1));
        }
    }

    /**
     * Reads a line terminated by LF (an optional preceding CR is dropped), decoded as ISO-8859-1.
     *
     * @return the line, or {@code null} if the stream ended before any byte was read
     * @throws HttpParseException if the line exceeds {@code maxLength} bytes
     */
    String readLine(int maxLength, HttpResponseStatus tooLongStatus) throws IOException {
        StringBuilder sb = null;
        int length = 0;
        while (true) {
            if (pos >= limit && !fill()) {
                if (sb == null && length == 0) return null;
                throw new EOFException("connection closed mid-line");
            }
            int start = pos;
            int end = Simd.indexOf(buf, pos, limit, (byte) '\n');
            if (end >= 0) {
                pos = end + 1;
                length += end - start;
                if (length > maxLength + 1L) {
                    throw new HttpParseException(tooLongStatus, "line too long");
                }
                if (sb == null) {
                    // The common case: the whole line is buffered; make one string without the CR.
                    boolean cr = end > start && buf[end - 1] == '\r';
                    int stop = cr ? end - 1 : end;
                    if (strictLineEndings && (!cr || Simd.indexOf(buf, start, stop, (byte) '\r') >= 0)) {
                        throw new HttpParseException(HttpResponseStatus.BAD_REQUEST, "line not terminated by CRLF");
                    }
                    return new String(buf, start, stop - start, StandardCharsets.ISO_8859_1);
                }
                String line = sb.append(new String(buf, start, end - start, StandardCharsets.ISO_8859_1)).toString();
                boolean cr = line.endsWith("\r");
                if (strictLineEndings && (!cr || line.indexOf('\r') < line.length() - 1)) {
                    throw new HttpParseException(HttpResponseStatus.BAD_REQUEST, "line not terminated by CRLF");
                }
                return cr ? line.substring(0, line.length() - 1) : line;
            }
            pos = limit;
            length += pos - start;
            if (length > maxLength + 1L) {
                throw new HttpParseException(tooLongStatus, "line too long");
            }
            head(headBytes, length);
            if (sb == null) sb = new StringBuilder(Math.min(maxLength, 256));
            sb.append(new String(buf, start, pos - start, StandardCharsets.ISO_8859_1));
        }
    }

    /**
     * Blocks until data (or end-of-stream) is available, without consuming anything. A socket read
     * timeout makes this return false and leaves the stream intact, so it can be used to wait a
     * bounded time for a peer before deciding what to do.
     */
    boolean awaitData() throws IOException {
        try {
            awaitInput();
            // (That leaves in the stream what it has already: whoever asks finds it here, or else the stream has ended.)
            if (in.available() > 0) {
                if (pos >= limit) fill();
                else if (limit - pos == 1) readMore(pool.size());
            }
            return true;
        } catch (SocketTimeoutException e) {
            return false;
        }
    }

    /** Number of bytes buffered and not yet consumed. */
    int buffered() {
        return limit - pos;
    }

    /**
     * Whether the buffer holds either an invalid/bare-LF chunk trailing line or a valid chunk
     * trailing CRLF followed by the start of the next chunk ({@link #hasBufferedChunkStart(int)}),
     * so calling {@code BodyReader.read()} will not block on the socket.
     */
    boolean hasBufferedAfterChunkCrlf() {
        int avail = limit - pos;
        if (avail <= 0) return false;
        int nl = Simd.indexOf(buf, pos, limit, (byte) '\n');
        if (nl < 0) return avail > 3;
        if (strictLineEndings && (nl == pos || buf[nl - 1] != '\r')) return true;
        int crlfEnd = (nl > pos && buf[nl - 1] == '\r') ? nl - 1 : nl;
        if (crlfEnd != pos) return true; // non-empty trailing line -> parse error immediately
        return hasBufferedChunkStart(nl + 1);
    }

    /**
     * Whether the buffer holds enough bytes to begin parsing the next HTTP/1.1 chunk without
     * blocking on the socket: a malformed/overlong chunk size line, a completed terminating
     * {@code 0} chunk with its trailer terminator, or a non-zero chunk header followed by at
     * least one buffered data byte.
     */
    boolean hasBufferedChunkStart() {
        return hasBufferedChunkStart(pos);
    }

    private boolean hasBufferedChunkStart(int start) {
        int avail = limit - start;
        if (avail <= 0) return false;
        int nl = Simd.indexOf(buf, start, limit, (byte) '\n');
        if (nl < 0) return avail > 1025;
        if (strictLineEndings && (nl == start || buf[nl - 1] != '\r')) return true;
        int end = (nl > start && buf[nl - 1] == '\r') ? nl - 1 : nl;
        if (strictLineEndings && Simd.indexOf(buf, start, end, (byte) '\r') >= 0) return true;
        // Parse chunk-size hex prefix (stopping at ';' extension or BWS before ';').
        long size = 0;
        int digits = 0;
        int i = start;
        for (; i < end; i++) {
            int c = buf[i] & 0xff;
            int d;
            if (c >= '0' && c <= '9') d = c - '0';
            else if (c >= 'a' && c <= 'f') d = c - 'a' + 10;
            else if (c >= 'A' && c <= 'F') d = c - 'A' + 10;
            else break;
            digits++;
            if (size > (Long.MAX_VALUE - d) / 16) return true; // overflow -> parse error immediately
            size = (size << 4) | d;
        }
        if (digits == 0 || digits > 15) return true; // invalid chunk size -> parse error immediately
        if (i < end) {
            while (i < end && (buf[i] == ' ' || buf[i] == '\t')) i++;
            if (i >= end || buf[i] != ';') return true; // trailing junk without ';' -> parse error immediately
        }
        int after = nl + 1;
        if (after >= limit) return false;
        if (size == 0) {
            // Terminating 0 chunk: need the blank line ending trailers (or a bare LF error).
            if (strictLineEndings) {
                for (int j = after; j < limit; j++) {
                    if (buf[j] == '\n' && (j == after || buf[j - 1] != '\r')) return true;
                }
            }
            if (after + 1 < limit && buf[after] == '\r' && buf[after + 1] == '\n') return true;
            if (buf[after] == '\n') return true;
            for (int j = after; j + 1 < limit; j++) {
                if (buf[j] == '\n' && (buf[j + 1] == '\n'
                        || (j + 2 < limit && buf[j + 1] == '\r' && buf[j + 2] == '\n'))) {
                    return true;
                }
            }
            return false;
        }
        return true;
    }

    /** Removes and returns the buffered, unconsumed bytes. */
    byte[] drainBuffered() {
        if (buf == null) return new byte[0];
        byte[] out = Arrays.copyOfRange(buf, pos, limit);
        pos = limit;
        release();
        return out;
    }

    /** A view that reads buffered bytes first, then the underlying stream. */
    InputStream asInputStream() {
        return new InputStream() {
            @Override
            public int read() throws IOException {
                return ByteReader.this.read();
            }

            @Override
            public int read(byte[] b, int off, int len) throws IOException {
                return ByteReader.this.read(b, off, len);
            }

            @Override
            public int available() throws IOException {
                return buffered() > 0 ? buffered() : in.available();
            }

            @Override
            public void close() throws IOException {
                in.close();
            }
        };
    }

    /** How long the peer has, when that depends on more than its own silence. */
    interface Turns {
        /**
         * How long to wait for it now, in milliseconds, at least 1. The wait goes on for as long as this says so.
         *
         * @throws SocketTimeoutException once its time is up
         */
        int left() throws SocketTimeoutException;

        /** Some of what is read came. */
        void heard();
    }

    /** Reads that fill the buffer wait as {@code turns} says from now on, until {@link #endTurns}: a line that is half read stays so. */
    void beginTurns(Socket socket, Turns turns) {
        this.turnsSocket = socket;
        this.turns = turns;
    }

    /** Ends {@link #beginTurns}, and gives the socket back its read timeout, {@code originalTimeout}. */
    void endTurns(int originalTimeout) {
        Socket socket = turnsSocket;
        turnsSocket = null;
        turns = null;
        if (records != null) records.unbounded();
        if (socket.isClosed()) return;
        try {
            socket.setSoTimeout(originalTimeout);
        } catch (IOException ignored) {
            // The connection is already closing or its read has failed.
        }
    }

    private int readInTurns(byte[] b, int off, int len) throws IOException {
        while (true) {
            int wait = turns.left();
            turnsSocket.setSoTimeout(wait);
            // (Inside a TLS record too.)
            if (records != null) records.until(System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(wait));
            try {
                int n = in.read(b, off, len);
                turns.heard();
                return n;
            } catch (SocketTimeoutException e) {
                // It says whether that was all.
            }
        }
    }

    private boolean fill() throws IOException {
        if (requestHead) {
            awaitNext();
            return pos < limit;
        }
        if (buf == null) buf = pool.take();
        pos = 0;
        limit = 0;
        int n = turns != null ? readInTurns(buf, 0, buf.length)
                : deadlineEnabled ? readUnderDeadline(buf, 0, buf.length) : in.read(buf, 0, buf.length);
        if (n <= 0) return false;
        limit = n;
        return true;
    }

    /** Reads from the stream with its timeout lowered to what is left of the deadline. */
    private int readUnderDeadline(byte[] b, int off, int len) throws IOException {
        while (true) {
            if (deadlineCancelled()) {
                endDeadline();
                return in.read(b, off, len);
            }
            try {
                prepareDeadlineRead();
                return in.read(b, off, len);
            } catch (SocketTimeoutException e) {
                if (cappedOut()) continue;
                if (deadlineCancelled() && (passed(e) || e instanceof RequestTimeoutException)) {
                    endDeadline();
                    return in.read(b, off, len);
                }
                throw deadlineExpiredIfBound(e);
            }
        }
    }

    /**
     * Whether the read that timed out was ended by the int cap of a socket timeout alone: capped,
     * and it waited about that long (a timeout of anything else comes sooner).
     */
    private boolean cappedOut() {
        return deadlineCapped
                && clock.getAsLong() - cappedReadStarted >= TimeUnit.MILLISECONDS.toNanos(Integer.MAX_VALUE) - CAP_SLACK;
    }

    /** How much sooner than the cap a read that the cap ended may seem to end (timer granularity). */
    private static final long CAP_SLACK = TimeUnit.SECONDS.toNanos(1);

    private boolean deadlineCancelled() {
        return !deadlineMaxDuration && deadlineActive != null && !deadlineActive.getAsBoolean();
    }

    /** Lowers SO_TIMEOUT to what is left of the deadline, preserving the idle timeout. */
    private void prepareDeadlineRead() throws IOException {
        deadlineCapped = false;
        if (!deadlineEnabled) return;
        if (deadlineCancelled()) {
            endDeadline();
            return;
        }
        long elapsed = System.nanoTime() - deadlineStartedNanos;
        long remaining = deadlineTimeoutNanos - elapsed;
        if (remaining <= 0) throw deadlineExpired(null);
        long remainingMillis = Math.max(1, remaining / 1_000_000L + (remaining % 1_000_000L == 0 ? 0 : 1));
        deadlineBound = remainingMillis <= Integer.MAX_VALUE
                && (deadlineOriginalTimeout == 0
                        || remaining <= TimeUnit.MILLISECONDS.toNanos(deadlineOriginalTimeout));
        int deadlineMillis = (int) Math.min(Integer.MAX_VALUE, remainingMillis);
        // (Not a stream's socket, whose reads time out for reasons of their own: its request_timeout.)
        deadlineCapped = remainingMillis > Integer.MAX_VALUE && deadlineOriginalTimeout == 0
                && !(deadlineSocket instanceof StreamSocket);
        if (deadlineCapped) cappedReadStarted = clock.getAsLong();
        int effective = deadlineOriginalTimeout > 0
                ? Math.min(deadlineOriginalTimeout, deadlineMillis)
                : deadlineMillis;
        deadlineSocket.setSoTimeout(Math.max(1, effective));
        deadlineTimeoutChanged = true;
        if (records != null) records.until(deadlineStartedNanos + deadlineTimeoutNanos);
    }

    /**
     * A read that timed out: the deadline's expiry if the deadline bounded it, else as it was (the
     * socket's own timeout, however long the read took: one of a head dripped in parts may end past
     * the deadline).
     */
    private IOException deadlineExpiredIfBound(SocketTimeoutException cause) {
        return deadlineEnabled && passed(cause) ? deadlineExpired(cause) : cause;
    }

    /** Whether the deadline ended a read with {@code cause}: it bounded the read, or passed inside a TLS record. */
    private boolean passed(SocketTimeoutException cause) {
        return deadlineBound || cause instanceof DeadlineInput.Passed;
    }

    private SocketTimeoutException deadlineExpired(Throwable cause) {
        if (deadlineResponse) return new ResponseDeadlineException(cause);
        if (deadlineMaxDuration) return RequestTimeoutException.maxDuration(cause);
        if (deadlineWholeRequest) {
            return cause == null ? RequestTimeoutException.wholeRequest() : RequestTimeoutException.wholeRequest(cause);
        }
        return cause == null ? new RequestHeadTimeoutException() : new RequestHeadTimeoutException(cause);
    }
}

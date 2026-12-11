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
    /** A read under the deadline changed the socket's timeout, which {@link #endDeadline} restores. */
    private boolean deadlineTimeoutChanged;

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
        beginDeadline(socket, startedNanos, timeoutNanos, true);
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

    private void beginDeadline(Socket socket, long startedNanos, long timeoutNanos, boolean wholeRequest)
            throws IOException {
        deadlineOriginalTimeout = socket.getSoTimeout();
        deadlineSocket = socket;
        deadlineStartedNanos = startedNanos;
        deadlineTimeoutNanos = timeoutNanos;
        deadlineWholeRequest = wholeRequest;
        deadlineMaxDuration = false;
        deadlineTimeoutChanged = false;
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

    /** Fails if parsing finished only after the absolute request-head deadline. */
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
        deadlineSocket = null;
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
        try {
            prepareDeadlineRead();
            return in.read();
        } catch (SocketTimeoutException e) {
            throw deadlineExpiredIfBound(e);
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
        try {
            prepareDeadlineRead();
            // Not an idle wait under a request deadline: one that expires shuts the socket's
            // input down, and the 408 that answers this one closes lingering, reading what the
            // client still sends (Http1ClientChannel#closeAfterResponse).
            first = idleSocket != null && !deadlineEnabled ? IdleWaits.readFirst(idleSocket, in) : in.read();
        } catch (SocketTimeoutException e) {
            throw deadlineExpiredIfBound(e);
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
                if (length > maxLength + 1) {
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
            if (length > maxLength + 1) {
                throw new HttpParseException(tooLongStatus, "line too long");
            }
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
        if (pos < limit) return true;
        try {
            fill();
            return true;
        } catch (SocketTimeoutException e) {
            return false;
        }
    }

    /** Number of bytes buffered and not yet consumed. */
    int buffered() {
        return limit - pos;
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

    private boolean fill() throws IOException {
        if (requestHead) {
            awaitNext();
            return pos < limit;
        }
        if (buf == null) buf = pool.take();
        pos = 0;
        limit = 0;
        int n = deadlineEnabled ? readUnderDeadline(buf, 0, buf.length) : in.read(buf, 0, buf.length);
        if (n <= 0) return false;
        limit = n;
        return true;
    }

    /** Reads from the stream with its timeout lowered to what is left of the deadline. */
    private int readUnderDeadline(byte[] b, int off, int len) throws IOException {
        try {
            prepareDeadlineRead();
            return in.read(b, off, len);
        } catch (SocketTimeoutException e) {
            throw deadlineExpiredIfBound(e);
        }
    }

    /** Lowers SO_TIMEOUT to what is left of the deadline, preserving the idle timeout. */
    private void prepareDeadlineRead() throws IOException {
        if (!deadlineEnabled) return;
        long elapsed = System.nanoTime() - deadlineStartedNanos;
        long remaining = deadlineTimeoutNanos - elapsed;
        if (remaining <= 0) throw deadlineExpired(null);
        long remainingMillis = Math.max(1, remaining / 1_000_000L + (remaining % 1_000_000L == 0 ? 0 : 1));
        deadlineBound = remainingMillis <= Integer.MAX_VALUE
                && (deadlineOriginalTimeout == 0
                        || remaining <= TimeUnit.MILLISECONDS.toNanos(deadlineOriginalTimeout));
        int deadlineMillis = (int) Math.min(Integer.MAX_VALUE, remainingMillis);
        int effective = deadlineOriginalTimeout > 0
                ? Math.min(deadlineOriginalTimeout, deadlineMillis)
                : deadlineMillis;
        deadlineSocket.setSoTimeout(Math.max(1, effective));
        deadlineTimeoutChanged = true;
    }

    /** A read that timed out: the deadline's expiry if the deadline bounded it, else as it was. */
    private IOException deadlineExpiredIfBound(SocketTimeoutException cause) {
        long elapsed = System.nanoTime() - deadlineStartedNanos;
        if (deadlineEnabled && (deadlineBound || deadlineTimeoutNanos - elapsed <= 0)) {
            return deadlineExpired(cause);
        }
        return cause;
    }

    private SocketTimeoutException deadlineExpired(Throwable cause) {
        if (deadlineMaxDuration) return RequestTimeoutException.maxDuration(cause);
        if (deadlineWholeRequest) {
            return cause == null ? RequestTimeoutException.wholeRequest() : RequestTimeoutException.wholeRequest(cause);
        }
        return cause == null ? new RequestHeadTimeoutException() : new RequestHeadTimeoutException(cause);
    }
}

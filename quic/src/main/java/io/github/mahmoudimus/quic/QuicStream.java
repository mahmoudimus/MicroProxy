package io.github.mahmoudimus.quic;

import io.github.mahmoudimus.quic.connection.Connection;
import io.github.mahmoudimus.quic.connection.Dir;
import io.github.mahmoudimus.quic.connection.RecvState;
import io.github.mahmoudimus.quic.connection.StreamException;
import io.github.mahmoudimus.quic.connection.StreamId;
import java.io.Closeable;
import java.io.IOException;
import java.io.InputStream;
import java.io.InterruptedIOException;
import java.io.OutputStream;
import java.nio.ByteBuffer;
import java.util.Objects;

/**
 * One QUIC stream of a {@link QuicConnection}, with blocking {@link InputStream} and {@link
 * OutputStream} views. A bidirectional stream has both; a unidirectional stream has only the side
 * its direction allows: output on the side that opened it, input on the other.
 *
 * <ul>
 *   <li>The output stream copies what is written and blocks while flow control or the send window
 *       hold data back; {@code close()} sends the FIN.
 *   <li>The input stream blocks until data arrives and returns -1 after the FIN; it throws a {@link
 *       QuicStreamException} if the peer reset the stream, after the bytes a RESET_STREAM_AT
 *       promised to deliver.
 *   <li>{@link #reset(long)} abandons sending (RESET_STREAM); {@link #resetAt(long, long)} does
 *       too but still delivers a prefix of what was written (RESET_STREAM_AT); {@link
 *       #stopSending(long)} asks the peer to stop (STOP_SENDING); writes then fail with a {@link
 *       QuicStreamException}.
 *   <li>{@link #setPriority(int)} orders this side's sending among the connection's streams.
 * </ul>
 *
 * <p>The views are safe to use from different threads, though one reader and one writer at a time
 * is the sensible pattern.
 */
public final class QuicStream implements Closeable {

    private final QuicConnection connection;
    private final ConnectionDriver driver;
    private final Connection conn;
    private final StreamId id;
    private final boolean local;
    private final Input input;
    private final Output output;
    /** The send priority set through {@link #setPriority}; guarded by the driver lock. */
    private int priority;

    QuicStream(QuicConnection connection, StreamId id, boolean local) {
        this.connection = connection;
        this.driver = connection.driver();
        this.conn = connection.connection();
        this.id = id;
        this.local = local;
        boolean bidi = id.dir() == Dir.BI;
        this.input = bidi || !local ? new Input() : null;
        this.output = bidi || local ? new Output() : null;
    }

    /**
     * The stream ID (RFC 9000 section 2.1).
     *
     * @return the ID
     */
    public long id() {
        return id.value();
    }

    /**
     * Whether the stream is bidirectional.
     *
     * @return true for a bidirectional stream
     */
    public boolean isBidirectional() {
        return id.dir() == Dir.BI;
    }

    /**
     * Server: whether any of the stream's data arrived in 0-RTT packets. Such data may be a replay
     * of an earlier connection's (RFC 8446 section 8); act on it only if that is safe, or wait for
     * {@link QuicConnection#awaitHandshake(java.time.Duration) the handshake}.
     *
     * @return true if the peer sent part of the stream as early data
     */
    public boolean receivedEarlyData() {
        return connection.withLock(() -> conn.receivedEarlyData(id));
    }

    /**
     * Whether this side opened the stream.
     *
     * @return true for a locally opened stream
     */
    public boolean isLocal() {
        return local;
    }

    /**
     * The connection.
     *
     * @return the connection
     */
    public QuicConnection connection() {
        return connection;
    }

    /**
     * The stream's data from the peer.
     *
     * @return the input stream
     * @throws IllegalStateException for a unidirectional stream this side opened
     */
    public InputStream getInputStream() {
        if (input == null) {
            throw new IllegalStateException("send-only stream " + id);
        }
        return input;
    }

    /**
     * The stream's data to the peer.
     *
     * @return the output stream; closing it sends the FIN
     * @throws IllegalStateException for a unidirectional stream the peer opened
     */
    public OutputStream getOutputStream() {
        if (output == null) {
            throw new IllegalStateException("receive-only stream " + id);
        }
        return output;
    }

    /**
     * Abandons sending (RESET_STREAM): unsent and unacknowledged data is discarded.
     *
     * <p>After {@link #resetAt(long, long)} it lowers that reset's Reliable Size to 0, and the
     * error code must be the same.
     *
     * <p>Rejected arguments leave the stream as it was.
     *
     * @param errorCode the application error code
     * @throws IOException if the connection is gone or the stream was already reset or finished
     *     and acknowledged
     * @throws IllegalArgumentException if {@code errorCode} is not a varint or differs from an
     *     earlier {@link #resetAt(long, long)}'s
     */
    public void reset(long errorCode) throws IOException {
        if (output == null) {
            throw new IllegalStateException("receive-only stream " + id);
        }
        driver.lock.lock();
        try {
            connection.checkOpen();
            conn.resetStream(id, errorCode);
            output.closed = true;
            driver.changed.signalAll(); // a writer blocked on flow control fails now
        } catch (StreamException e) {
            throw new IOException("cannot reset " + id + ": " + e.getMessage());
        } finally {
            driver.lock.unlock();
        }
        driver.wake();
    }

    /**
     * Abandons sending but still delivers the first {@code reliableSize} bytes written
     * (RESET_STREAM_AT, draft-ietf-quic-reliable-stream-reset-11): those bytes are sent and
     * retransmitted until the peer acknowledges them, the rest is discarded, and the peer's reads
     * return the prefix before failing with a {@link QuicStreamException} carrying {@code
     * errorCode}. The output is closed afterwards, as after {@link #reset(long)}.
     *
     * <p>Called again, it lowers the Reliable Size of the earlier reset, never raises it, and the
     * error code must stay the same; {@link #reset(long)} lowers it to 0. A Reliable Size of 0 is a
     * plain RESET_STREAM. RESET_STREAM is sent instead, and nothing is delivered reliably, when the
     * peer did not advertise {@code reset_stream_at} (see {@link
     * io.github.mahmoudimus.quic.connection.TransportConfig.Builder#resetStreamAt(boolean)}) or
     * when it asked this side to stop sending, since it will not read the data.
     *
     * <p>Rejected arguments leave the stream as it was.
     *
     * @param errorCode the application error code
     * @param reliableSize the number of bytes, counted from the start of the stream, to deliver; at
     *     most the bytes already written
     * @throws IOException if the connection is gone, or the stream was already finished and
     *     acknowledged, or reset without a reliable prefix
     * @throws IllegalArgumentException if {@code errorCode} is not a varint, {@code reliableSize} is
     *     negative, above the bytes written or above an earlier reset's, or {@code errorCode}
     *     differs from an earlier reset's
     * @throws IllegalStateException for a unidirectional stream the peer opened
     */
    public void resetAt(long errorCode, long reliableSize) throws IOException {
        if (output == null) {
            throw new IllegalStateException("receive-only stream " + id);
        }
        driver.lock.lock();
        try {
            connection.checkOpen();
            conn.resetStreamAt(id, errorCode, reliableSize);
            output.closed = true;
            driver.changed.signalAll(); // a writer blocked on flow control fails now
        } catch (StreamException e) {
            throw new IOException("cannot reset " + id + ": " + e.getMessage());
        } finally {
            driver.lock.unlock();
        }
        driver.wake();
    }

    /**
     * Sets the stream's send priority. When packets cannot carry everything written, the
     * connection sends the queued data of a stream with a higher priority before that of a stream
     * with a lower one, and streams of equal priority take turns, a frame each (round-robin). If
     * the connection's {@link
     * io.github.mahmoudimus.quic.connection.TransportConfig.Builder#sendFairness(boolean) send
     * fairness} is off, a stream that has started sending its queued data instead finishes it
     * before any other stream sends, even one of higher priority. Every stream starts at priority
     * 0; any {@code int} is allowed, negative values included.
     *
     * <p>Data already written and waiting to be sent moves at once: the stream is requeued at the
     * new priority, after the streams already waiting at it; with fairness off, a stream that was
     * finishing its data loses that place. Setting the priority the stream has changes nothing.
     * Lost data is sent again at the stream's current priority.
     *
     * <p>This orders this connection's own sending only. Nothing is sent to the peer: it is not
     * HTTP/3 prioritization (RFC 9218 PRIORITY_UPDATE) and the peer's sending is not affected.
     *
     * @param priority the priority; higher goes first
     * @throws IOException if the connection is gone, or the stream's sending side is: reset, or
     *     finished and everything acknowledged
     * @throws IllegalStateException for a unidirectional stream the peer opened
     */
    public void setPriority(int priority) throws IOException {
        if (output == null) {
            throw new IllegalStateException("receive-only stream " + id);
        }
        driver.lock.lock();
        try {
            connection.checkOpen();
            conn.setPriority(id, priority);
            this.priority = priority;
        } catch (StreamException e) {
            connection.checkOpen();
            throw new IOException("cannot set the priority of " + id + ": " + e.getMessage());
        } finally {
            driver.lock.unlock();
        }
        driver.wake();
    }

    /**
     * The stream's send priority, as last set by {@link #setPriority(int)}.
     *
     * @return the priority; 0 unless set
     * @throws IllegalStateException for a unidirectional stream the peer opened
     */
    public int priority() {
        if (output == null) {
            throw new IllegalStateException("receive-only stream " + id);
        }
        driver.lock.lock();
        try {
            return priority;
        } finally {
            driver.lock.unlock();
        }
    }

    /**
     * Asks the peer to stop sending (STOP_SENDING); data not yet read is discarded.
     *
     * @param errorCode the application error code
     * @throws IOException if the connection is gone or the stream is already finished
     */
    public void stopSending(long errorCode) throws IOException {
        if (input == null) {
            throw new IllegalStateException("send-only stream " + id);
        }
        driver.lock.lock();
        try {
            connection.checkOpen();
            input.stopped = true;
            conn.stopSending(id, errorCode);
            driver.changed.signalAll(); // a reader waiting for data fails now
        } catch (StreamException e) {
            throw new IOException("cannot stop " + id + ": " + e.getMessage());
        } finally {
            driver.lock.unlock();
        }
        driver.wake();
    }

    /**
     * Waits until the peer asks this side to stop sending (STOP_SENDING), which otherwise shows only
     * when a write fails: for a relay that passes the request on while it is not writing.
     *
     * @return the peer's error code, or -1 once the peer can no longer stop the stream: the output
     *     was finished or reset here, or the connection is gone
     * @throws InterruptedIOException if interrupted while waiting
     * @throws IllegalStateException for a unidirectional stream the peer opened
     */
    public long awaitStopped() throws InterruptedIOException {
        if (output == null) {
            throw new IllegalStateException("receive-only stream " + id);
        }
        driver.lock.lock();
        try {
            while (true) {
                if (driver.lostReason() != null) {
                    return -1;
                }
                long code;
                try {
                    code = conn.stopped(id);
                } catch (StreamException e) {
                    return -1; // the send side is gone
                }
                if (code >= 0) {
                    return code;
                }
                if (output.closed) {
                    return -1;
                }
                connection.await();
            }
        } finally {
            driver.lock.unlock();
        }
    }

    /**
     * Whether the peer is done with the stream, as far as this side has received, read or not: its
     * FIN or a RESET_STREAM arrived, or it asked this side to stop sending (STOP_SENDING); or the
     * connection is gone. The connection's frames are processed in the order they arrive, before
     * any thread reads them: an application that reads each stream on a thread of its own learns
     * here, on another stream's thread, what the peer sent on this one before what it is reading.
     *
     * @return true once the peer ended, reset or stopped the stream
     */
    public boolean peerDone() {
        driver.lock.lock();
        try {
            if (driver.lostReason() != null) {
                return true;
            }
            if (input != null) {
                if (input.eof || input.reset != null) {
                    return true;
                }
                // Null once the receiving side is released: read to its end, or reset.
                RecvState state = conn.recvState(id);
                if (state != RecvState.RECV) {
                    return true;
                }
            }
            if (output != null) {
                try {
                    return conn.stopped(id) >= 0;
                } catch (StreamException e) {
                    return false; // this side finished or reset its output, and that is done with
                }
            }
            return false;
        } finally {
            driver.lock.unlock();
        }
    }

    /**
     * Closes both directions: sends the FIN if the output is open, and STOP_SENDING (code 0) if the
     * input was not read to its end.
     *
     * @throws QuicStreamException if the peer asked this side to stop sending (STOP_SENDING): the
     *     input is closed all the same
     * @throws IOException if the connection is gone
     */
    @Override
    public void close() throws IOException {
        try {
            if (output != null) {
                output.close();
            }
        } finally {
            if (input != null) {
                input.close();
            }
        }
    }

    @Override
    public String toString() {
        return "QuicStream[" + id + "]";
    }

    private final class Input extends InputStream {
        boolean eof;
        boolean stopped;
        QuicStreamException reset;

        @Override
        public int read() throws IOException {
            byte[] one = new byte[1];
            int n = read(one, 0, 1);
            return n < 0 ? -1 : one[0] & 0xff;
        }

        @Override
        public int read(byte[] b, int off, int len) throws IOException {
            Objects.checkFromIndexSize(off, len, b.length);
            if (len == 0) {
                return 0;
            }
            int n;
            driver.lock.lock();
            try {
                while (true) {
                    if (eof) {
                        return -1;
                    }
                    if (reset != null) {
                        throw new QuicStreamException(reset.kind(), reset.errorCode());
                    }
                    if (stopped) {
                        throw new IOException("stream " + id + " was stopped");
                    }
                    try {
                        n = conn.read(id, ByteBuffer.wrap(b, off, len));
                    } catch (StreamException e) {
                        switch (e.kind()) {
                            case BLOCKED -> {
                                connection.checkOpen();
                                connection.await();
                                continue;
                            }
                            case RESET -> {
                                reset = new QuicStreamException(QuicStreamException.Kind.RESET, e.errorCode());
                                driver.wake(); // the peer may open another stream
                                throw reset;
                            }
                            default -> {
                                connection.checkOpen();
                                throw new IOException("stream " + id + ": " + e.getMessage());
                            }
                        }
                    }
                    if (n < 0) {
                        eof = true;
                        conn.releaseRead(id);
                        driver.wake(); // the peer may open another stream
                        return -1;
                    }
                    break;
                }
            } finally {
                driver.lock.unlock();
            }
            driver.wake(); // reading may have earned the peer more credit
            return n;
        }

        @Override
        public void close() throws IOException {
            driver.lock.lock();
            try {
                if (eof || stopped || reset != null || driver.lostReason() != null) {
                    return;
                }
                stopped = true;
                try {
                    conn.stopSending(id, 0);
                } catch (StreamException e) {
                    return; // already finished or reset
                }
            } finally {
                driver.lock.unlock();
            }
            driver.wake();
        }
    }

    /** How long a write waits for room, in nanoseconds; 0 for as long as it takes. */
    private volatile long writeTimeoutNanos;

    /**
     * Limits how long a write waits for the peer to take what was sent before. One that waited so long without a byte of its
     * own going into the send buffer fails with a {@link java.net.SocketTimeoutException}; the stream stays as it is.
     *
     * @param timeout the limit, for waits that begin from now on; zero for none, as at first
     */
    public void setWriteTimeout(java.time.Duration timeout) {
        writeTimeoutNanos = Math.max(0, timeout.toNanos());
    }

    private final class Output extends OutputStream {
        boolean closed;

        @Override
        public void write(int b) throws IOException {
            write(new byte[] {(byte) b}, 0, 1);
        }

        @Override
        public void write(byte[] b, int off, int len) throws IOException {
            Objects.checkFromIndexSize(off, len, b.length);
            ByteBuffer data = ByteBuffer.wrap(b, off, len);
            while (data.hasRemaining()) {
                driver.lock.lock();
                try {
                    long limit = writeTimeoutNanos;
                    long left = limit;
                    while (true) {
                        if (closed) {
                            throw new IOException("stream " + id + " output is closed");
                        }
                        connection.checkOpen();
                        try {
                            conn.write(id, data);
                            break;
                        } catch (StreamException e) {
                            switch (e.kind()) {
                                case BLOCKED -> {
                                    if (limit == 0) {
                                        connection.await();
                                    } else if (left <= 0) {
                                        throw new java.net.SocketTimeoutException("the peer took nothing on stream " + id + " for "
                                                + java.util.concurrent.TimeUnit.NANOSECONDS.toMillis(limit) + " ms");
                                    } else {
                                        left = connection.awaitNanos(left);
                                    }
                                }
                                case STOPPED -> throw new QuicStreamException(QuicStreamException.Kind.STOPPED,
                                        e.errorCode());
                                default -> {
                                    connection.checkOpen();
                                    throw new IOException("stream " + id + ": " + e.getMessage());
                                }
                            }
                        }
                    }
                } finally {
                    driver.lock.unlock();
                }
                driver.wake();
            }
        }

        @Override
        public void close() throws IOException {
            driver.lock.lock();
            try {
                if (closed) {
                    return;
                }
                closed = true;
                connection.checkOpen();
                try {
                    conn.finish(id);
                } catch (StreamException e) {
                    if (e.kind() == StreamException.Kind.STOPPED) {
                        throw new QuicStreamException(QuicStreamException.Kind.STOPPED, e.errorCode());
                    }
                    // already finished or reset
                }
            } finally {
                driver.lock.unlock();
            }
            driver.wake();
        }
    }
}

package org.microproxy.impl;

import io.github.mahmoudimus.http3.HeaderField;
import io.github.mahmoudimus.http3.Http3ErrorCode;
import io.github.mahmoudimus.http3.Http3Exception;
import io.github.mahmoudimus.http3.Http3FrameWriter;
import io.github.mahmoudimus.quic.QuicStream;
import io.github.mahmoudimus.quic.QuicStreamException;
import java.io.FilterOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.net.SocketException;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.Consumer;
import java.util.function.IntConsumer;
import org.microproxy.FlowContext;
import org.microproxy.frames.Http3Frame;

/**
 * The sending side of one HTTP/3 request stream: a request to a server ({@link
 * Http3UpstreamStream}), or the response to a client ({@link Http3StreamChannel}). Header sections
 * are encoded through the connection's QPACK encoder ({@link Http3Endpoint#encodeFields}), bodies
 * written as DATA frames, and the end of the message is the end of the stream (its FIN). Writes
 * wait for QUIC's flow control and send window.
 *
 * <p>With a frame interceptor, each frame is shown to it before it is written (DATA in pieces of
 * at most {@link #MAX_DATA_FRAME} bytes), and what comes back is written in its place: QUIC's flow
 * control then counts what is actually sent.
 */
final class Http3MessageWriter {

    /** The largest DATA frame shown to an interceptor. */
    static final int MAX_DATA_FRAME = 16 * 1024;

    private final Http3Endpoint endpoint;
    private final QuicStream stream;
    final long id;
    /** The frames are a response's rather than a request's. */
    private final boolean response;
    private final OutputStream out;
    private final Http3FrameWriter writer;
    /** Serializes writing, and ending the stream from another thread. */
    private final ReentrantLock lock = new ReentrantLock();
    private final Http3Frames.State[] state = {Http3Frames.State.HEADERS};
    /** The message has ended (FIN) or the stream was reset: nothing more is written. */
    private volatile boolean ended;
    /** The message has ended with the FIN: it was sent whole (or is about to be, until that fails). */
    private volatile boolean finished;

    /** {@link #stoppedWith()}. */
    private volatile long stoppedWith = -1;

    /** The stream's output, which notes that the client stopped it. */
    private final class Stoppable extends FilterOutputStream {
        Stoppable(OutputStream out) {
            super(out);
        }

        @Override
        public void write(int b) throws IOException {
            write(new byte[] {(byte) b}, 0, 1);
        }

        @Override
        public void write(byte[] b, int off, int len) throws IOException {
            try {
                out.write(b, off, len);
            } catch (QuicStreamException e) {
                throw noted(e);
            } catch (java.net.SocketTimeoutException e) {
                reset(Http3ErrorCode.H3_REQUEST_CANCELLED);
                throw new BoundedOutput.Stalled("the client took nothing of the response for " + endpoint.server.idleTimeoutMillis() + " ms");
            }
        }

        @Override
        public void close() throws IOException {
            try {
                out.close();
            } catch (QuicStreamException e) {
                throw noted(e);
            }
        }

        private QuicStreamException noted(QuicStreamException e) {
            if (e.kind() == QuicStreamException.Kind.STOPPED) stoppedWith = e.errorCode();
            return e;
        }
    }

    /** The exchange the stream carries, for the interceptor. */
    volatile FlowContext flow;
    /** Ends the stream both ways, for a frame that the interceptor failed on: the peer is not to answer half a message. */
    volatile Consumer<Http3Exception> onUnjudged = e -> reset(e.errorCode());
    /** That frame's failure, until it is reported. */
    private volatile Http3Exception unjudged;
    /** Run after each write, with {@link #lock} released: reports the bytes counted (TrackedBytes). */
    volatile Runnable afterWrite;
    /**
     * How many HTTP/3 message writers' locks the calling thread holds, for tests ({@link
     * Tls#TEST_HOOKS}): no tracker may run under one.
     */
    static final ThreadLocal<int[]> LOCKS_HELD = ThreadLocal.withInitial(() -> new int[1]);

    Http3MessageWriter(Http3Endpoint endpoint, QuicStream stream, boolean response, IntConsumer onBytes) {
        this.endpoint = endpoint;
        this.stream = stream;
        this.id = stream.id();
        this.response = response;
        OutputStream os = stream.getOutputStream();
        // (To a server: only its connection would time out, and other streams keep that from idling.)
        if (!response) os = new BoundedOutput(os, () -> reset(Http3ErrorCode.H3_REQUEST_CANCELLED));
        if (response) {
            // (As over HTTP/2, where a stream waits no longer for window: other requests, or pings, keep the connection.)
            stream.setWriteTimeout(java.time.Duration.ofMillis(endpoint.server.idleTimeoutMillis()));
            os = new Stoppable(os);
        }
        this.out = onBytes == null ? os : CountingStreams.counting(os, onBytes);
        this.writer = new Http3FrameWriter(out);
    }

    /** The stream is a tunnel from now on, whose client may pause for as long as the tunnel's own idle timeout lets it. */
    void waitsForPeer() {
        stream.setWriteTimeout(java.time.Duration.ZERO);
    }

    /** The code of the client's STOP_SENDING that a write of its response failed with, or -1. */
    long stoppedWith() {
        return stoppedWith;
    }

    /** Whether the message has ended, or the stream was reset. */
    boolean ended() {
        return ended;
    }

    /** Whether the whole message was sent: it ended with the stream's FIN, not a reset. */
    boolean finished() {
        return finished;
    }

    /** Writes a header section (the head, an interim response's, or trailers), ending the stream after it if {@code end}. */
    void headers(List<HeaderField> fields, boolean end) throws IOException {
        take();
        try {
            checkOpen();
            if (endpoint.frames == null) {
                writer.writeHeaders(endpoint.encodeFields(id, fields));
            } else {
                Http3Frame.Headers h = new Http3Frame.Headers(Http3Frames.fields(fields));
                write(judged(h));
            }
            if (end) finish();
        } finally {
            letGo();
            written();
        }
    }

    /** Writes body bytes as DATA, ending the stream after them if {@code end}. */
    void data(byte[] data, int off, int len, boolean end) throws IOException {
        take();
        try {
            checkOpen();
            if (endpoint.frames == null) {
                if (len > 0) writer.writeData(data, off, len);
            } else {
                for (int at = off; at < off + len; at += MAX_DATA_FRAME) {
                    byte[] piece = Arrays.copyOfRange(data, at, Math.min(off + len, at + MAX_DATA_FRAME));
                    write(judged(new Http3Frame.Data(piece)));
                }
            }
            if (end) finish();
        } finally {
            letGo();
            written();
        }
    }

    /** Ends the message (the stream's FIN), unless it has ended. */
    void end() throws IOException {
        take();
        try {
            if (!ended) finish();
        } finally {
            letGo();
            written();
        }
    }

    /**
     * Ends the message from another thread, while a write may be in progress: with the FIN if no
     * write is, else by resetting the stream with {@code code}.
     */
    void endOrReset(Http3ErrorCode code) {
        if (!tryTake()) {
            reset(code);
            return;
        }
        try {
            if (!ended) finish();
        } catch (IOException e) {
            reset(code);
        } finally {
            letGo();
            written();
        }
    }

    private void take() {
        lock.lock();
        if (Tls.TEST_HOOKS) LOCKS_HELD.get()[0]++;
    }

    private boolean tryTake() {
        if (!lock.tryLock()) return false;
        if (Tls.TEST_HOOKS) LOCKS_HELD.get()[0]++;
        return true;
    }

    private void letGo() {
        if (Tls.TEST_HOOKS) LOCKS_HELD.get()[0]--;
        lock.unlock();
    }

    /** What to write for {@code frame}, as the interceptor says. Without its verdict the stream fails; holds lock. */
    private List<Http3Frame> judged(Http3Frame frame) throws IOException {
        try {
            return endpoint.frames.onStream(frame, endpoint.sentDirection(), endpoint.frameOrigin(), id, flow, state, response);
        } catch (Http3Exception e) {
            ended = true;
            unjudged = e;
            throw e;
        }
    }

    /** Reports what the write counted, with {@link #lock} released ({@link #afterWrite}), and a frame without a verdict. */
    private void written() {
        Http3Exception e = unjudged;
        if (e != null) {
            unjudged = null;
            onUnjudged.accept(e);
        }
        Runnable r = afterWrite;
        if (r != null) r.run();
    }

    /** Abandons the message (RESET_STREAM with {@code code}), unless it has ended. */
    void reset(Http3ErrorCode code) {
        if (ended) return;
        ended = true;
        endpoint.stats.txReset.inc();
        try {
            stream.reset(code.code());
        } catch (IOException | RuntimeException e) {
            // finished or reset already, or the connection is gone
        }
    }

    void flush() throws IOException {
        writer.flush();
    }

    /** Writes what the interceptor returned, in order; holds lock. */
    private void write(List<Http3Frame> frames) throws IOException {
        for (Http3Frame f : frames) {
            switch (f) {
                case Http3Frame.Headers h -> writer.writeHeaders(endpoint.encodeFields(id, Http3Frames.codecFields(h.fields())));
                case Http3Frame.Data d -> writer.writeData(d.data());
                case Http3Frame.Unknown u -> writer.writeFrame(new io.github.mahmoudimus.http3.Http3Frame.Unknown(u.type(), u.payload()));
                default -> throw new IllegalStateException(f.typeName() + " on a request stream");
            }
        }
    }

    private void checkOpen() throws IOException {
        if (ended) throw new SocketException("stream " + id + "'s output has ended");
    }

    /** Run as the FIN of a client's response is about to be given to QUIC, with {@link Tls#TEST_HOOKS}. */
    static volatile Runnable finSending;
    /** Run once a client's response has been given to QUIC with its FIN, with {@link Tls#TEST_HOOKS}. */
    static volatile Runnable finSent;

    /** Sends the FIN; holds lock. */
    private void finish() throws IOException {
        ended = true;
        // Said first: with the FIN sent, the client may stop the stream, and that cancels nothing.
        finished = true;
        Runnable ending = finSending;
        if (Tls.TEST_HOOKS && response && ending != null) ending.run();
        try {
            out.close();
        } catch (IOException | RuntimeException e) {
            finished = false;
            throw e;
        }
        Runnable hook = finSent;
        if (Tls.TEST_HOOKS && response && hook != null) hook.run();
    }
}

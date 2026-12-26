package org.microproxy.impl;

import io.github.mahmoudimus.http3.FieldSectionSizeException;
import io.github.mahmoudimus.http3.HeaderField;
import io.github.mahmoudimus.http3.Http3ErrorCode;
import io.github.mahmoudimus.http3.Http3Exception;
import io.github.mahmoudimus.http3.Http3FrameReader;
import io.github.mahmoudimus.http3.Http3Headers;
import io.github.mahmoudimus.http3.Http3StreamValidator;
import io.github.mahmoudimus.quic.QuicConnectionException;
import io.github.mahmoudimus.quic.QuicStream;
import io.github.mahmoudimus.quic.QuicStreamException;
import java.io.IOException;
import java.io.InputStream;
import java.io.InterruptedIOException;
import java.lang.System.Logger.Level;
import java.net.SocketException;
import java.net.SocketTimeoutException;
import java.util.ArrayDeque;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.locks.Condition;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.BiConsumer;
import java.util.function.BooleanSupplier;
import java.util.function.IntConsumer;
import org.microproxy.FlowContext;
import org.microproxy.frames.FrameDirection;
import org.microproxy.frames.Http3Frame;
import org.microproxy.http.DefaultHttpContent;
import org.microproxy.http.DefaultLastHttpContent;
import org.microproxy.http.HttpContent;
import org.microproxy.http.HttpHeaders;
import org.microproxy.http.LastHttpContent;

/**
 * The receiving side of one HTTP/3 request stream: a client's request ({@link Http3Connection}),
 * or a server's response ({@link Http3UpstreamConnection}). A virtual thread of its own reads the
 * stream's frames, decodes header sections through the connection's QPACK decoder, shows each
 * frame to the frame interceptor, checks the message (frame order, {@code content-length}), and
 * queues what it read for the exchange: header sections ({@link #awaitHead}, {@link #takeHead}),
 * then the body ({@link #body()}), with its trailers.
 *
 * <p>The queue holds at most {@link #BUFFER} bytes of body beyond what the exchange has read:
 * past that the reading thread waits, and with it QUIC's flow control, which credits the peer only
 * for bytes read from the stream. So a peer never gets more than the stream's QUIC window and
 * this buffer ahead of the exchange, whatever an interceptor makes of its DATA.
 *
 * <p>A stream error (a malformed message) resets the stream both ways with its HTTP/3 code; a
 * connection error closes the connection. Either, and a reset by the peer, fail the exchange's
 * waits and reads with the cause.
 *
 * <p>A client's {@code CONNECT} (plain or extended) makes the stream a tunnel once answered: its
 * DATA are the tunnel's bytes ({@link #body()}, read with a timeout of their own, {@link
 * #setReadTimeout}), and a HEADERS frame after the request's is a connection error
 * H3_FRAME_UNEXPECTED (RFC 9114 section 4.4).
 */
final class Http3StreamReader {

    private static final System.Logger LOG = System.getLogger(Http3StreamReader.class.getName());

    /** Body bytes queued ahead of the exchange, at most (plus one frame's). */
    static final int BUFFER = 64 * 1024;

    /** A header section, or the head that was over the size limit ({@code fields} null). */
    /** @param charged what its frame was charged as it came ({@link Charges}), which goes with it */
    record Head(List<HeaderField> fields, long charged) {
        boolean tooLarge() {
            return fields == null;
        }
    }

    private record Chunk(byte[] data) {}

    private record Trailers(List<HeaderField> fields) {}

    private record End() {}

    private final Http3Endpoint endpoint;
    final QuicStream stream;
    final long id;
    /** The frames are a server's response rather than a client's request. */
    private final boolean response;
    private final IntConsumer onBytes;
    /**
     * Told when the peer resets the stream (a client cancelling its request), before readers
     * waiting on the stream are.
     */
    private final OnReset onReset;
    /**
     * Told when the peer's FIN has been read, everything before it queued (a client ending its
     * request), before the exchange can read the end.
     */
    private final Runnable onEnd;

    /** What a client's reset means to its exchange. */
    interface OnReset {
        /**
         * The peer reset the stream, or, if {@code cancels}, stopped a response that has not ended.
         *
         * @return what is left to do, that nobody need wait for; null if the exchange goes on: its
         *     response had ended, or was about to, which may fail yet
         */
        Runnable reset(boolean cancels);
    }

    /** Told before this endpoint resets the stream itself; null for nobody. Set before {@link #start}. */
    volatile Runnable onResetHere;
    /** Told after it has; as {@link #onResetHere}. */
    volatile Runnable onResetDone;
    /**
     * Whether a peer that has sent its whole message and now wants nothing sent (STOP_SENDING)
     * cancels the exchange, asked when it does so; null not to wait for that. Set before {@link #start}.
     */
    volatile BooleanSupplier stopCancels;

    /** Held while the peer's reset is handled ({@link #peerReset}); taken before {@link #lock}. */
    private final ReentrantLock resetLock = new ReentrantLock();
    private boolean resetHandled;
    private boolean resetCounted;

    private final ReentrantLock lock = new ReentrantLock();
    private final Condition changed = lock.newCondition();
    // Guarded by lock.
    private final ArrayDeque<Object> events = new ArrayDeque<>();
    private long buffered;
    private IOException failure;
    private boolean ended;
    /** The message has ended, and nothing of a body came. */
    private boolean withoutBody;
    private boolean aborted;
    /** Who ended the stream, or its connection. */
    final EndedBy endedBy = new EndedBy(this::connectionEndedBy);

    private EndedBy.Side connectionEndedBy() {
        return endpoint.endedBy();
    }
    /** The tunnel's reader closed it, as a socket is closed: reads fail. */
    private boolean inputClosed;

    // The reading thread's.
    private final Http3StreamValidator rules;
    private final Http3Frames.State[] state = {Http3Frames.State.HEADERS};
    private boolean finalHead;
    private final InterimResponses interims = new InterimResponses();
    /** Whom the memory of frames that are read whole is charged to. */
    interface Charges {
        /**
         * Takes {@code n} bytes.
         *
         * @param passedOn whether the request's head was: its client must not take it for one that nothing was done for
         * @throws Http3Exception without room for them
         */
        void take(long n, boolean passedOn) throws Http3Exception;

        void give(long n);
    }

    /** Null for nobody. Set before {@link #start}. */
    Charges charges;
    /** Told when a request has ended without a body ({@link #endedWithoutBody}); null for nobody. Set before {@link #start}. */
    Runnable onNoBody;
    /** What the frame being read was charged, until a head or trailers take it over; the reading thread's. */
    private long frameCharged;

    /** The payload of the frame being read is about to have an array of {@code size} bytes: twice that, as it is copied then. */
    private void grown(int size) throws Http3Exception {
        long more = 2L * size - frameCharged;
        if (more <= 0) return;
        charges.take(more, finalHead);
        frameCharged += more;
    }

    /** What the frame was charged, which is the caller's from now on. */
    private long takeCharged() {
        long n = frameCharged;
        frameCharged = 0;
        return n;
    }
    private long declaredLength = -1;
    private long received;
    private boolean noContent;
    /** The request is a {@code CONNECT}: only DATA may follow its head. */
    private boolean connect;
    /** The request is an extended {@code CONNECT} ({@code :protocol}): its DATA are no message body. */
    private volatile boolean extendedConnect;
    /**
     * The request went on framed for a body ({@link #announceBody}): it has one, if only an empty
     * one, whenever the stream's end comes.
     */
    private volatile boolean bodyAnnounced;
    /**
     * How long reads of the body wait, in ms; 0 for ever, negative for the connection's idle
     * timeout. A client's request stream starts with its stream idle timeout ({@link
     * #initialReadTimeout}).
     */
    private volatile int readTimeoutMillis;
    /**
     * A client's request is under its {@code request_timeout} ({@link #requestDeadline}): reads of
     * its body wait at most until {@link #requestTimeoutNanos} from {@link #requestStartedNanos}.
     */
    private volatile boolean requestDeadline;
    private volatile long requestStartedNanos;
    private volatile long requestTimeoutNanos;
    /**
     * A client's request body is under its exchange's {@code max_stream_duration} ({@link
     * #maxDurationDeadline}); null if not.
     */
    private volatile ClientChannel.ReadDeadline maxDuration;
    /** A client's stream carries a tunnel ({@link #tunnelOpened}): its reads are not a request body's. */
    private volatile boolean tunnel;

    /** The exchange the stream carries, for the interceptor; null until it exists. */
    volatile FlowContext flow;
    /** The response answers a HEAD request: its content-length describes no content. */
    volatile boolean headRequest;

    private final Body body = new Body();

    Http3StreamReader(Http3Endpoint endpoint, QuicStream stream, boolean response, IntConsumer onBytes, OnReset onReset) {
        this(endpoint, stream, response, onBytes, onReset, null);
    }

    Http3StreamReader(Http3Endpoint endpoint, QuicStream stream, boolean response, IntConsumer onBytes, OnReset onReset,
            Runnable onEnd) {
        this.endpoint = endpoint;
        this.stream = stream;
        this.id = stream.id();
        this.response = response;
        this.onBytes = onBytes;
        this.onReset = onReset;
        this.onEnd = onEnd;
        this.rules = Http3StreamValidator.forRequestStream(id,
                response ? Http3StreamValidator.Role.CLIENT : Http3StreamValidator.Role.SERVER);
        this.readTimeoutMillis = initialReadTimeout(response,
                response ? null : endpoint.server.policy(3).streamIdleTimeout());
    }

    /**
     * The read timeout a reader starts with, in ms ({@link #readTimeoutMillis}): a server's
     * response, the connection's idle timeout (-1); a client's request, its stream idle timeout
     * {@code streamIdle} ({@link EffectivePolicy#streamIdleTimeout()}), which when unset (null) is
     * the connection's idle timeout too.
     */
    static int initialReadTimeout(boolean response, java.time.Duration streamIdle) {
        return response || streamIdle == null ? -1 : Http2StreamChannel.readTimeoutMillis(streamIdle, 0);
    }

    /** Starts reading on a virtual thread named {@code name}. */
    void start(String name) {
        Thread.ofVirtual().name(name).start(this::run);
    }

    // ---------------------------------------------------------------------------------------
    // Reading (the reader's thread)
    // ---------------------------------------------------------------------------------------

    private void run() {
        boolean clean = false;
        try {
            InputStream in = stream.getInputStream();
            if (onBytes != null) in = CountingStreams.counting(in, onBytes);
            Http3FrameReader reader = new Http3FrameReader(in);
            reader.setMaxFramePayloadSize(endpoint.maxFramePayload);
            if (charges != null) reader.setPayloadGrowth(this::grown);
            for (io.github.mahmoudimus.http3.Http3Frame frame; (frame = reader.readFrame()) != null; ) {
                Runnable hook = frameRead;
                if (Tls.TEST_HOOKS && response && hook != null) hook.run();
                if (stopped()) return;
                rules.onFrame(frame);
                onFrame(frame);
                // (Of a frame that nobody kept.)
                if (frameCharged > 0) charges.give(takeCharged());
            }
            rules.onEndOfStream();
            if (!noContent) Http3Headers.checkContentLength(id, declaredLength, received, true);
            clean = true;
            if (onEnd != null) onEnd.run();
            lock.lock();
            try {
                ended = true;
                withoutBody = received == 0 && !connect;
                events.addLast(new End());
                changed.signalAll();
            } finally {
                lock.unlock();
            }
            Runnable none = onNoBody;
            if (none != null && withoutBody) none.run();
            awaitStopped();
        } catch (Http3Exception e) {
            if (e.isConnectionError()) {
                endpoint.connectionError(e.errorCode(), e.getMessage());
            } else {
                LOG.log(Level.DEBUG, endpoint.logPrefix + "stream " + id + ": " + e.getMessage());
                resetBothWays(e.errorCode());
            }
            fail(e);
        } catch (QuicStreamException e) {
            peerReset(e, false);
        } catch (QuicConnectionException e) {
            if (Tls.TEST_HOOKS && endpoint instanceof Http3UpstreamConnection) Http3UpstreamConnection.ending(true);
            fail(e);
        } catch (IOException e) {
            if (!endpoint.closed) LOG.log(Level.DEBUG, endpoint.logPrefix + "stream " + id + " failed: " + e);
            fail(e);
        } catch (RuntimeException e) {
            LOG.log(Level.WARNING, endpoint.logPrefix + "unexpected error reading stream " + id, e);
            resetBothWays(Http3ErrorCode.H3_INTERNAL_ERROR);
            fail(new IOException("internal error", e));
        } finally {
            if (!clean) endpoint.cancelDecoding(id);
        }
    }

    /**
     * The peer sent its whole message. A client cancels its request from here on with STOP_SENDING
     * alone (RFC 9114 section 4.1.1): it has nothing left to reset. This thread, which has nothing
     * left to read, waits for that until the response has ended.
     */
    private void awaitStopped() throws IOException {
        if (stopCancels == null) return;
        long code = stream.awaitStopped();
        if (code >= 0) {
            stopping(Stopping.SEEN);
            peerStopped(code);
        }
        stopping(Stopping.DONE);
    }

    /**
     * The peer wants nothing sent any more, as this thread found: a cancel, unless it changes nothing
     * ({@link #stopCancels}). It has been handled, by this thread or another, when this returns.
     */
    void peerStopped(long code) {
        BooleanSupplier cancels = stopCancels;
        if (cancels != null && cancels.getAsBoolean()) {
            peerReset(new QuicStreamException(QuicStreamException.Kind.STOPPED, code), true);
        }
    }

    /**
     * The wait for a client's STOP_SENDING, for tests: seen; being handled as a cancel, as a reset is;
     * that done; over, with or without one.
     */
    enum Stopping { SEEN, HANDLED, LEFT, DONE }

    /** Told of those, with {@link Tls#TEST_HOOKS}. */
    static volatile BiConsumer<Http3StreamReader, Stopping> stoppingHook;

    /** Run as a frame of a server's response has been read, before anything is made of it, with {@link Tls#TEST_HOOKS}. */
    static volatile Runnable frameRead;

    /** Whether a thread waits for another's handling of the peer's reset (for tests). */
    boolean resetAwaited() {
        return resetLock.hasQueuedThreads();
    }

    private void stopping(Stopping at) {
        BiConsumer<Http3StreamReader, Stopping> hook = stoppingHook;
        if (Tls.TEST_HOOKS && hook != null) hook.accept(this, at);
    }

    /** The peer reset the stream, or stopped its response ({@code cancels}): handled once, whoever finds it. */
    private void peerReset(IOException e, boolean cancels) {
        Runnable rest = null;
        resetLock.lock();
        try {
            if (resetHandled) return;
            stopping(Stopping.HANDLED);
            lock.lock();
            try {
                // (A reset of what this endpoint asked no more of answers that, and ends nothing.)
                if (!aborted || cancels) endedBy.by(EndedBy.Side.PEER);
            } finally {
                lock.unlock();
            }
            if (!resetCounted) endpoint.stats.rxReset.inc();
            resetCounted = true;
            // Before the stream's exchange learns of the reset: it may then finish, and its stream
            // be forgotten, before the reset is seen as the client's.
            if (onReset != null) rest = onReset.reset(cancels);
            resetHandled = onReset == null || rest != null;
            fail(e);
        } finally {
            resetLock.unlock();
        }
        stopping(Stopping.LEFT);
        if (rest != null) rest.run();
    }

    private void onFrame(io.github.mahmoudimus.http3.Http3Frame frame) throws IOException {
        switch (frame) {
            case io.github.mahmoudimus.http3.Http3Frame.Headers h -> {
                List<HeaderField> fields;
                try {
                    fields = endpoint.decodeFields(id, h.fieldSection());
                } catch (FieldSectionSizeException e) {
                    if (finalHead || response) throw e;
                    // An oversized request head: the exchange answers 431, and reads no further.
                    finalHead = true;
                    queue(new Head(null, takeCharged()), 0);
                    return;
                }
                if (response && !finalHead && interim(fields)) {
                    rules.interimResponse();
                    // (Counted as they come, as over HTTP/2: Http2UpstreamConnection.)
                    if (interims.over()) {
                        throw Http3Exception.streamError(id, Http3ErrorCode.H3_EXCESSIVE_LOAD, "too many interim responses");
                    }
                    interims.add(fields, HeaderField::name, HeaderField::value, endpoint.maxFieldSectionSize);
                }
                if (endpoint.frames == null) {
                    onHeaders(fields);
                } else {
                    Http3Frame.Headers original = new Http3Frame.Headers(Http3Frames.fields(fields));
                    act(endpoint.frames.onStream(original, endpoint.receivedDirection(), endpoint.frameOrigin(), id, flow,
                            state, response));
                }
            }
            case io.github.mahmoudimus.http3.Http3Frame.Data d -> {
                if (d.data().length == 0) endpoint.count(Http3Endpoint.UNKNOWN_FRAME);
                if (endpoint.frames == null) {
                    onData(d.data());
                } else {
                    act(endpoint.frames.onStream(new Http3Frame.Data(d.data()), endpoint.receivedDirection(),
                            endpoint.frameOrigin(), id, flow, state, response));
                }
            }
            case io.github.mahmoudimus.http3.Http3Frame.Unknown u -> {
                // Ignored (RFC 9114 section 9), within the rate limit, once the interceptor has seen it.
                endpoint.count(Http3Endpoint.UNKNOWN_FRAME);
                if (endpoint.frames != null) {
                    act(endpoint.frames.onStream(new Http3Frame.Unknown(u.type(), u.payload()), endpoint.receivedDirection(),
                            endpoint.frameOrigin(), id, flow, state, response));
                }
            }
            case io.github.mahmoudimus.http3.Http3Frame.PushPromise p ->
                    // The proxy never sends MAX_PUSH_ID, so no push id is valid.
                    throw Http3Exception.connectionError(Http3ErrorCode.H3_ID_ERROR, "PUSH_PROMISE without MAX_PUSH_ID");
            default -> throw Http3Exception.connectionError(Http3ErrorCode.H3_FRAME_UNEXPECTED,
                    frame + " on request stream " + id);
        }
    }

    /** Acts on what the interceptor returned for a frame, as if the peer had sent it. */
    private void act(List<Http3Frame> acted) throws IOException {
        for (Http3Frame f : acted) {
            switch (f) {
                case Http3Frame.Headers h -> onHeaders(Http3Frames.codecFields(h.fields()));
                case Http3Frame.Data d -> onData(d.data());
                default -> {
                    // extension frames are ignored
                }
            }
        }
    }

    /** The most bytes of fields a head may have. */
    long maxHeadBytes() {
        return endpoint.maxFieldSectionSize;
    }

    private static boolean interim(List<HeaderField> fields) {
        for (HeaderField f : fields) {
            if (f.name().equals(":status")) return f.value().length() == 3 && f.value().charAt(0) == '1';
        }
        return false;
    }

    private void onHeaders(List<HeaderField> fields) throws IOException {
        if (finalHead && connect) {
            throw Http3Exception.connectionError(Http3ErrorCode.H3_FRAME_UNEXPECTED, "HEADERS after CONNECT on stream " + id);
        }
        if (finalHead) {
            if (!noContent) Http3Headers.checkContentLength(id, declaredLength, received, true);
            if (charges != null) {
                // (As a head's fields: StreamCharge. They are kept until the exchange is done.)
                long cost = StreamCharge.ofFields(size(fields));
                long frame = takeCharged();
                if (frame > cost) charges.give(frame - cost);
                else if (cost > frame) charges.take(cost - frame, true);
            }
            queue(new Trailers(fields), 0);
            return;
        }
        boolean interimHead = response && interim(fields);
        if (!response) {
            for (HeaderField f : fields) {
                if (f.name().equals(":method")) connect = f.value().equals("CONNECT");
                if (f.name().equals(":protocol")) extendedConnect = true;
            }
        }
        if (!interimHead) {
            finalHead = true;
            declaredLength = contentLength(fields);
            noContent = response && (headRequest || status(fields) == 204 || status(fields) == 304);
        }
        queue(new Head(fields, takeCharged()), 0);
    }

    private void onData(byte[] data) throws IOException {
        if (!finalHead) {
            throw Http3Exception.streamError(id, Http3ErrorCode.H3_FRAME_UNEXPECTED, "DATA before the header section");
        }
        received += data.length;
        if (!noContent) Http3Headers.checkContentLength(id, declaredLength, received, false);
        if (data.length > 0) queue(new Chunk(data), data.length);
    }

    /** The bytes of {@code fields} as HTTP/3 counts them. */
    static long size(List<HeaderField> fields) {
        long n = 0;
        for (HeaderField f : fields) n += f.name().length() + f.value().length() + 32;
        return n;
    }

    private static long contentLength(List<HeaderField> fields) {
        for (HeaderField f : fields) {
            if (f.name().equals("content-length")) {
                try {
                    return Long.parseLong(f.value().strip());
                } catch (NumberFormatException e) {
                    return -1; // rejected with the head
                }
            }
        }
        return -1;
    }

    private static int status(List<HeaderField> fields) {
        for (HeaderField f : fields) {
            if (f.name().equals(":status")) {
                try {
                    return Integer.parseInt(f.value());
                } catch (NumberFormatException e) {
                    return 0;
                }
            }
        }
        return 0;
    }

    /** Queues an event, then waits while the body buffered is over {@link #BUFFER}. */
    private void queue(Object event, int size) throws IOException {
        lock.lock();
        try {
            if (aborted) throw new IOException("the stream's reading was stopped");
            events.addLast(event);
            buffered += size;
            changed.signalAll();
            while (buffered > BUFFER && !aborted && failure == null && !endpoint.closed) {
                changed.await();
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new InterruptedIOException("interrupted reading stream " + id);
        } finally {
            lock.unlock();
        }
    }

    private boolean stopped() {
        lock.lock();
        try {
            return aborted;
        } finally {
            lock.unlock();
        }
    }

    private void fail(IOException e) {
        lock.lock();
        try {
            // (Of a message that ended, what is queued is still read: its failure comes after it.)
            if (failure == null) failure = e;
            changed.signalAll();
        } finally {
            lock.unlock();
        }
    }

    /**
     * This endpoint resets the stream, for an error of the peer's (a malformed message) or its own:
     * its doing either way, as over HTTP/2, not the peer cancelling the request.
     */
    void resetBothWays(Http3ErrorCode code) {
        Runnable here = onResetHere;
        if (here != null) here.run();
        try {
            stream.stopSending(code.code());
        } catch (IOException | RuntimeException e) {
            // already finished
        }
        try {
            stream.reset(code.code());
        } catch (IOException | RuntimeException e) {
            // already finished or reset
        }
        Runnable done = onResetDone;
        if (done != null) done.run();
    }

    // ---------------------------------------------------------------------------------------
    // The exchange's side
    // ---------------------------------------------------------------------------------------

    /**
     * Waits up to {@code nanos} for the next header section; true when one has arrived, false on
     * timeout.
     *
     * @throws IOException if the stream failed, or ended without (another) header section
     */
    boolean awaitHead(long nanos) throws IOException {
        lock.lock();
        try {
            long remaining = nanos;
            while (true) {
                Object first = events.peekFirst();
                if (first instanceof Head) return true;
                if (first != null) throw new IOException("stream " + id + ": no header section where one was expected");
                if (failure != null) throw failure;
                // (Its reader may end without a failure, and what it had read is dropped.)
                if (aborted) throw new IOException("stream " + id + " was closed");
                if (endpoint.closed) throw new IOException("the HTTP/3 connection closed");
                if (remaining <= 0) return false;
                remaining = changed.awaitNanos(remaining);
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new InterruptedIOException("interrupted waiting on stream " + id);
        } finally {
            lock.unlock();
        }
    }

    /** Takes the header section {@link #awaitHead} found; null if none is there. */
    Head takeHead() {
        lock.lock();
        try {
            return events.peekFirst() instanceof Head h ? (Head) events.pollFirst() : null;
        } finally {
            lock.unlock();
        }
    }

    /**
     * Waits up to {@code nanos} for anything after what has been taken (data, trailers, the end of
     * the stream or a failure): HTTP/3 has no END_STREAM flag on HEADERS, so a peer that sends a
     * request without a body usually ends the stream in the packet that carries its HEADERS, and
     * this tells such a request from one whose body follows.
     */
    void awaitNext(long nanos) throws InterruptedIOException {
        lock.lock();
        try {
            long remaining = nanos;
            while (events.isEmpty() && failure == null && !aborted && !endpoint.closed && remaining > 0) {
                remaining = changed.awaitNanos(remaining);
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new InterruptedIOException("interrupted waiting on stream " + id);
        } finally {
            lock.unlock();
        }
    }

    /**
     * The request's head was passed on framed for a body, its end not yet known: from now on the
     * message has one ({@link MessageBody#hasBody}), empty if the stream's end comes next, so the
     * body is sent as the head promised whenever the end arrives.
     */
    void announceBody() {
        bodyAnnounced = true;
    }

    /** Whether the stream ended right after what has been taken: a message with no body. */
    boolean endsHere() {
        lock.lock();
        try {
            return events.peekFirst() instanceof End;
        } finally {
            lock.unlock();
        }
    }

    /** Whether the end of the message has been read, and nothing of a body before it; false for a {@code CONNECT}. */
    boolean endedWithoutBody() {
        lock.lock();
        try {
            return withoutBody;
        } finally {
            lock.unlock();
        }
    }

    /** Whether everything the peer sent has been read: the end of the stream, cleanly. */
    boolean ended() {
        lock.lock();
        try {
            return ended;
        } finally {
            lock.unlock();
        }
    }

    /**
     * Waits until {@link System#nanoTime()} reaches {@code deadline}, unless the stream fails
     * first; returns the failure, or null at the deadline.
     */
    IOException awaitFailure(long deadline) throws InterruptedIOException {
        lock.lock();
        try {
            long remaining;
            while (failure == null && !aborted && !endpoint.closed && (remaining = deadline - System.nanoTime()) > 0) {
                changed.awaitNanos(remaining);
            }
            if (failure != null) return failure;
            if (aborted) return new IOException("stream " + id + " was closed");
            return endpoint.closed ? new IOException("the HTTP/3 connection closed") : null;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new InterruptedIOException("interrupted while waiting");
        } finally {
            lock.unlock();
        }
    }

    /**
     * Stops reading the stream: the peer is asked to stop sending ({@code STOP_SENDING} with
     * {@code code}) unless it has sent everything, and what is queued is dropped.
     *
     * @return whether the peer was asked
     */
    boolean abort(Http3ErrorCode code) {
        boolean stop;
        lock.lock();
        try {
            if (aborted) return false;
            aborted = true;
            stop = !ended && failure == null;
            events.clear();
            buffered = 0;
            changed.signalAll();
        } finally {
            lock.unlock();
        }
        if (stop) {
            try {
                stream.stopSending(code.code());
            } catch (IOException | RuntimeException e) {
                // finished meanwhile
            }
        }
        return stop;
    }

    /**
     * Sets how long reads of the body wait for the peer (a tunnel's, shown as a socket's read
     * timeout), in ms: 0 for ever; by default the connection's idle timeout.
     */
    void setReadTimeout(int millis) {
        readTimeoutMillis = Math.max(0, millis);
    }

    /**
     * Puts reads of a client's request body under its {@code request_timeout}: {@code timeoutNanos}
     * from {@code startedNanos}, until {@link #endRequestDeadline}. A read that waits past it fails
     * with a {@link RequestTimeoutException}.
     */
    void requestDeadline(long startedNanos, long timeoutNanos) {
        requestStartedNanos = startedNanos;
        requestTimeoutNanos = timeoutNanos;
        requestDeadline = true;
    }

    /**
     * Puts reads of a client's request body under its exchange's {@code max_stream_duration}
     * ({@code deadline}; null for none), until {@link #endRequestDeadline}. A read that waits past
     * it fails with a {@link RequestTimeoutException#maxDuration RequestTimeoutException}.
     */
    void maxDurationDeadline(ClientChannel.ReadDeadline deadline) {
        maxDuration = deadline;
    }

    /** The response started (or a tunnel opened): reads are no longer under the request's deadlines. */
    void endRequestDeadline() {
        requestDeadline = false;
        maxDuration = null;
    }

    /**
     * The response opened a tunnel ({@code CONNECT}, a WebSocket): reads are the tunnel's, which
     * {@code reduce_timeouts} does not shorten, not a request body's.
     */
    void tunnelOpened() {
        tunnel = true;
    }

    /** How long reads of the body wait, in ms, 0 for ever. */
    int readTimeout() {
        int millis = readTimeoutMillis;
        return millis >= 0 ? millis : Math.max(0, endpoint.server.idleTimeoutMillis());
    }

    /** Closes the body as a socket's input is closed: reads in progress and to come fail. */
    void closeInput() {
        lock.lock();
        try {
            inputClosed = true;
            changed.signalAll();
        } finally {
            lock.unlock();
        }
    }

    /** Fails the waits and reads with {@code cause}: the connection ended, or its GOAWAY left the stream unprocessed. */
    void failWith(IOException cause) {
        lock.lock();
        try {
            if (failure == null && !ended) failure = cause;
            changed.signalAll();
        } finally {
            lock.unlock();
        }
    }

    /** This endpoint cannot say what to send: the stream ends both ways, as if what arrived had been malformed. */
    void unjudged(Http3Exception e) {
        failWith(e);
        resetBothWays(e.errorCode());
    }

    /** The message's body, as it arrives. */
    MessageBody body() {
        return body;
    }

    private final class Body implements MessageBody {
        private byte[] chunk;
        private int offset;
        private boolean done;
        private HttpHeaders trailers;

        @Override
        public boolean hasBody() {
            if (extendedConnect) return false;
            if (bodyAnnounced) return declaredLength != 0;
            lock.lock();
            try {
                return !(events.peekFirst() instanceof End) && declaredLength != 0;
            } finally {
                lock.unlock();
            }
        }

        @Override
        public long declaredLength() {
            return declaredLength;
        }

        @Override
        public boolean isDone() {
            if (done) return true;
            lock.lock();
            try {
                return chunk == null && events.peekFirst() instanceof End;
            } finally {
                lock.unlock();
            }
        }

        @Override
        public HttpContent next() throws IOException {
            if (done) return null;
            if (chunk != null) {
                byte[] rest = Arrays.copyOfRange(chunk, offset, chunk.length);
                chunk = null;
                return new DefaultHttpContent(rest);
            }
            Object e = take();
            if (e instanceof Chunk c) return new DefaultHttpContent(c.data());
            done = true;
            HttpHeaders t = trailers;
            return t == null || t.isEmpty() ? LastHttpContent.empty() : new DefaultLastHttpContent(new byte[0], t);
        }

        @Override
        public int read(byte[] dst, int off, int len) throws IOException {
            if (done) return -1;
            if (chunk == null) {
                Object e = take();
                if (!(e instanceof Chunk c)) {
                    done = true;
                    return -1;
                }
                chunk = c.data();
                offset = 0;
            }
            int n = Math.min(len, chunk.length - offset);
            System.arraycopy(chunk, offset, dst, off, n);
            offset += n;
            if (offset == chunk.length) chunk = null;
            return n;
        }

        /** The next body event: a chunk, or the end (after which {@link #trailers} are known). */
        private Object take() throws IOException {
            int timeout = readTimeoutMillis;
            long idleNanos = timeout < 0 ? endpoint.readTimeoutNanos()
                    : timeout == 0 ? Long.MAX_VALUE : TimeUnit.MILLISECONDS.toNanos(timeout);
            // A client's request body: its stream idle timeout as reduce_timeouts makes it now. A
            // tunnel's (and the session's inside an intercepted CONNECT) keeps its idle timeout.
            if (!response && !tunnel && idleNanos != Long.MAX_VALUE) idleNanos = endpoint.server.streamIdleTimeoutNanos(idleNanos);
            long waitStarted = System.nanoTime();
            lock.lock();
            try {
                while (true) {
                    if (inputClosed) throw new SocketException("stream " + id + " was closed");
                    Object first = events.peekFirst();
                    if (first instanceof Chunk c) {
                        events.pollFirst();
                        buffered -= c.data().length;
                        changed.signalAll();
                        return c;
                    }
                    if (first instanceof Trailers t) {
                        events.pollFirst();
                        HttpHeaders h = new HttpHeaders();
                        for (HeaderField f : Http3Headers.validateTrailers(id, t.fields())) h.add(f.name(), f.value());
                        trailers = h;
                        continue;
                    }
                    if (first instanceof End) return first;
                    if (first instanceof Head) throw new IOException("stream " + id + ": a header section inside the body");
                    if (failure != null) throw failure;
                    if (aborted) throw new IOException("stream " + id + " was closed");
                    if (endpoint.closed) throw new IOException("the HTTP/3 connection closed");
                    long now = System.nanoTime();
                    long wait = idleNanos == Long.MAX_VALUE ? Long.MAX_VALUE : idleNanos - (now - waitStarted);
                    if (wait <= 0) {
                        SocketTimeoutException idle = timeout < 0 ? endpoint.timedOut("data on stream " + id)
                                : new SocketTimeoutException("no data on stream " + id + " for " + timeout + " ms");
                        // A client's stream idle timeout; a server's response times out as before.
                        throw response ? idle : RequestTimeoutException.streamIdle(idle.getMessage());
                    }
                    if (requestDeadline) {
                        long left = requestTimeoutNanos - (now - requestStartedNanos);
                        if (left <= 0) throw RequestTimeoutException.wholeRequest();
                        wait = Math.min(wait, left);
                    }
                    ClientChannel.ReadDeadline duration = maxDuration;
                    if (duration != null) {
                        long left = duration.left(now);
                        if (left <= 0) throw RequestTimeoutException.maxDuration(null);
                        wait = Math.min(wait, left);
                    }
                    changed.awaitNanos(wait);
                }
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new InterruptedIOException("interrupted reading stream " + id);
            } finally {
                lock.unlock();
            }
        }

        @Override
        public void awaitInput() throws IOException {
            if (done || chunk != null) return;
            if (take() instanceof Chunk c) {
                chunk = c.data();
                offset = 0;
            } else {
                done = true;
            }
        }

        @Override
        public HttpHeaders trailers() {
            return trailers != null ? trailers : new HttpHeaders();
        }

        @Override
        public boolean hasBufferedInput() {
            if (chunk != null) return true;
            lock.lock();
            try {
                return events.peekFirst() instanceof Chunk;
            } finally {
                lock.unlock();
            }
        }
    }
}

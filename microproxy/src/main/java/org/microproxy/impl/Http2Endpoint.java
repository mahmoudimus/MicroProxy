package org.microproxy.impl;

import io.github.mahmoudimus.http2.ErrorCode;
import io.github.mahmoudimus.http2.FlowController;
import io.github.mahmoudimus.http2.Frame;
import io.github.mahmoudimus.http2.FrameWriter;
import io.github.mahmoudimus.http2.HeaderField;
import io.github.mahmoudimus.http2.HpackEncoder;
import io.github.mahmoudimus.http2.Http2Exception;
import io.github.mahmoudimus.http2.Http2Settings;
import java.io.FilterOutputStream;
import java.io.IOException;
import java.io.InterruptedIOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.locks.Condition;
import java.util.concurrent.locks.ReentrantLock;
import org.microproxy.FlowContext;
import org.microproxy.Http2Options;
import org.microproxy.frames.FrameDirection;
import org.microproxy.frames.Http2Frame;

/**
 * What the proxy's two kinds of HTTP/2 connection share: {@link Http2Connection}, which serves a
 * client, and {@link Http2UpstreamConnection}, which talks to an origin server. Both read frames on
 * a thread of their own and write them from the threads of their streams' exchanges.
 *
 * <ul>
 *   <li>{@link #writeLock} serializes writing: the frame writer, the HPACK encoder (a header block
 *       is encoded and written under one hold, so blocks reach the peer in encoding order) and the
 *       socket.
 *   <li>The reading thread never takes {@link #writeLock}, nor waits for the socket in any other way:
 *       what it has to write (acknowledgements, WINDOW_UPDATE, RST_STREAM, GOAWAY) it hands over
 *       ({@link HandedFrames}). Two ends that each wait to write before they read again would wait
 *       for ever once both directions are full. With {@link Tls#TEST_HOOKS} a write there fails.
 *   <li>{@link #stateLock} guards the flow-control windows, the peer's settings and each side's
 *       streams. It is never held while writing; a thread that needs both locks takes {@link
 *       #writeLock} first. Stream threads wait on its conditions, the connection's {@link
 *       #windowOpened} among them.
 *   <li>Response or request DATA waits until the stream and the connection both have send window,
 *       in frames of at most 16 KiB (or the peer's SETTINGS_MAX_FRAME_SIZE if smaller), each written
 *       under a hold of its own of {@link #writeLock}: so the streams of a connection take turns,
 *       strictly where that lock is fair.
 *   <li>SETTINGS from the peer are applied (and acknowledged), PINGs answered.
 *   <li>With a {@link org.microproxy.frames.FrameInterceptor}, {@link #frames} shows it every frame
 *       written here before it is encoded (DATA in pieces of at most 16 KiB, before waiting for
 *       window, so DATA is debited at its size after interception), and the subclasses show it every
 *       frame they read, after decoding. Without one, {@link #frames} is null and nothing changes.
 * </ul>
 */
abstract class Http2Endpoint {

    private static final System.Logger LOG = System.getLogger(Http2Endpoint.class.getName());

    /** {@code size}, or the largest {@code int} for one over it. */
    static int clamped(long size) {
        return (int) Math.min(Integer.MAX_VALUE, size);
    }

    /** The largest encoded field block read, for header lists of at most {@code maxHeaderListSize}. */
    static int maxHeaderBlock(int maxHeaderListSize) {
        return clamped(Math.max(io.github.mahmoudimus.http2.FrameReader.DEFAULT_MAX_HEADER_BLOCK_SIZE, maxHeaderListSize + 4096L));
    }

    /** The largest DATA frame sent, whatever the peer allows, so streams take turns. */
    static final int MAX_DATA_FRAME = 16_384;
    static final byte[] EMPTY = new byte[0];

    /** Runs every connection's checks; they only read fields and start threads, so one thread serves all. */
    static final ScheduledExecutorService TIMERS = Executors.newSingleThreadScheduledExecutor(r -> {
        Thread t = new Thread(r, "microproxy-h2-timer");
        t.setDaemon(true);
        return t;
    });

    final DefaultHttpProxyServer server;
    final String logPrefix;
    final Http2Options options;

    /**
     * Fair on an agent's tunnel, at both its ends: a stream lets go of it after each DATA frame and takes it
     * again at once, and would overtake every thread that waits. While the peer reads slowly, a large body
     * kept all other streams waiting so, and a tunnel carries the requests of all the backend's users. On
     * other connections it is not: many small answers at a time cost more with a fair one.
     */
    final ReentrantLock writeLock;
    // Guarded by writeLock.
    /**
     * How many write locks the calling thread holds, HTTP/2 connections' {@link #writeLock}s and
     * their streams' tunnel outputs', for tests ({@link Tls#TEST_HOOKS}): no tracker may run under
     * one ({@link #held}).
     */
    static final ThreadLocal<int[]> WRITE_LOCKS_HELD = ThreadLocal.withInitial(() -> new int[1]);

    /** The calling thread took ({@code 1}) or let go ({@code -1}) of a write lock ({@link #WRITE_LOCKS_HELD}). */
    static void held(int change) {
        if (Tls.TEST_HOOKS) WRITE_LOCKS_HELD.get()[0] += change;
    }
    FrameWriter writer;
    HpackEncoder encoder;
    boolean writesFailed;
    /** What the reading thread left to be written: never waits for the socket. */
    final HandedFrames handed;
    /** A stream wrote something that was not flushed with it, nor since. Guarded by writeLock. */
    private boolean unflushed;
    /** The write under way is to be flushed, though it was not asked to be. Guarded by writeLock. */
    private boolean flushAsked;
    /** Handed frames were written since the last flush. Guarded by writeLock. */
    private boolean handedUnflushed;
    /** Writing handed frames failed: whoever lets the lock go tells the connection. Guarded by writeLock. */
    private boolean handedFailed;
    /** To run once the lock is let go: {@link HandedFrames.Entry#done}. Guarded by writeLock. */
    private final java.util.ArrayDeque<Runnable> handedDone = new java.util.ArrayDeque<>();
    /** Connection window to give back in the one WINDOW_UPDATE for it that waits to be written; 0 if none does. */
    private final AtomicInteger handedCredit = new AtomicInteger();
    /** The peer sent more to answer than {@link HandedFrames#MAX} while it read no answers. The reading thread's. */
    private Http2Exception flood;

    /** {@link HandedFrames#LAST_WRITE_MILLIS}, for tests to change. */
    volatile long lastWriteMillis = HandedFrames.LAST_WRITE_MILLIS;

    /**
     * The thread that reads the connection's frames, from the prefaces to the last frame: it never
     * takes {@link #writeLock} ({@link #hand}).
     */
    volatile Thread reading;

    /**
     * The least data in a DATA frame that the peer's window cut short for {@link #dataFramesSent} to
     * count it. A peer that opens its window by a byte at a time is not to be owed frames for each.
     */
    private static final int COUNTED_CUT = 1024;
    /**
     * DATA frames with data sent, or being sent, for which the peer may send some of its own; but not
     * those its window cut below {@link #COUNTED_CUT}. Written under writeLock only, read by any thread.
     */
    volatile long dataFramesSent;
    /**
     * What a writer is told of {@code failure}, a write that failed or found the connection closed:
     * {@code failure} itself, unless the connection's end has a reason of its own.
     */
    IOException writeFailure(IOException failure) {
        return failure;
    }

    /** What the write that failed threw; read by {@link #writeFailed()}, which runs right after. */
    volatile IOException lastWriteFailure;
    /**
     * What the write that started at {@code startedNanos} fails with, once the connection was closed since it
     * made no progress. (Another that is cut as the connection closes is not the one that waited.)
     */
    record WriteStall(long startedNanos, BoundedOutput.Stalled cause) {}

    volatile WriteStall writeStall;
    /** When the write in progress started (System.nanoTime, never 0), or 0: for stall detection. */
    volatile long writeStartedNanos;

    // Guarded by stateLock.
    final ReentrantLock stateLock = new ReentrantLock();
    /** Signalled whenever send window may have opened, or a stream or the connection ended. */
    final Condition windowOpened = stateLock.newCondition();
    final FlowController flow;
    Http2Settings peerSettings = Http2Settings.DEFAULT;

    volatile boolean closed;

    /** The frame interceptor's side of this connection, or null without one: frames then go straight through. */
    final Http2Frames frames;
    /** {@code http2.downstream.*} or {@code http2.upstream.*}: this side's codec stats. */
    final ProtocolStats.Http2Stats stats;

    /** One stream, as far as the code shared by both kinds of connection is concerned. */
    abstract static class Stream {
        /** The stream's id; for a stream to a server, 0 until its HEADERS are written. */
        int id;
        /** Guarded by stateLock: reset (by either side) or abandoned; waits and writes fail with {@link #failure()}. */
        boolean reset;
        volatile IOException resetCause;
        /** No more frames may be written for the stream (RST_STREAM sent or received). Written under writeLock or stateLock. */
        volatile boolean rstWritten;
        /** It has its id, and its HEADERS are still to be written. Guarded by {@link #writeLock}. */
        boolean unopened;
        /** Window to give back to it in the one WINDOW_UPDATE that waits to be written; 0 if none does. */
        final AtomicInteger creditLeft = new AtomicInteger();
        /**
         * An agent asked for a tunnel on it: the frame interceptor sees none of its frames, and its
         * bytes are its connection's for the trackers.
         */
        boolean agents;

        /** What waits and writes fail with once the stream is reset. */
        abstract IOException failure();
    }

    @FunctionalInterface
    interface FrameWrite {
        void run() throws IOException;
    }

    Http2Endpoint(DefaultHttpProxyServer server, String logPrefix, FlowController flow, ProtocolStats.Http2Stats stats) {
        this(server, logPrefix, flow, stats, server.http2Options);
    }

    Http2Endpoint(DefaultHttpProxyServer server, String logPrefix, FlowController flow, ProtocolStats.Http2Stats stats,
            Http2Options options) {
        this(server, logPrefix, flow, stats, options, true, false);
    }

    /**
     * @param intercepted whether the server's frame interceptor, if it has one, sees the connection's frames
     * @param tunnel whether it is an agent's tunnel, whose {@link #writeLock} is fair
     */
    Http2Endpoint(DefaultHttpProxyServer server, String logPrefix, FlowController flow, ProtocolStats.Http2Stats stats,
            Http2Options options, boolean intercepted, boolean tunnel) {
        this.writeLock = new ReentrantLock(tunnel);
        this.handed = new HandedFrames(writeLock, () -> {
            lockWrites();
            return letWritesGo();
        });
        this.server = server;
        this.logPrefix = logPrefix;
        this.options = options;
        this.flow = flow;
        this.stats = stats;
        this.frames = server.frameInterceptor == null || !intercepted ? null : new Http2Frames(server.frameInterceptor, this);
    }

    /** Who is at the other end, for messages: {@code client} or {@code server}. */
    abstract String peer();

    /**
     * Whether a write may be held back by throttling, with {@link #writeLock} held. Then no thread waits for a frame that
     * carries nothing of a request: it is left to be written ({@link #handed}), and goes out {@link RateLimiter#atOnce}.
     * An END_STREAM alone goes out so too, but its thread waits for the lock.
     * Heads and bodies are flushed with the write that makes them, and wait there: no such frame takes their bytes along.
     */
    boolean throttled() {
        return false;
    }

    /** A write failed: the connection is unusable. Called with no lock held. */
    abstract void writeFailed();

    /** Called under {@link #writeLock} after each write for stream {@code s} (null: the connection). */
    void written(Stream s) {}

    /** The stream whose frames are being written, null for the connection's own. Guarded by {@link #writeLock}. */
    private Stream writingFor;

    /**
     * {@code out}, the connection's below its buffer, with what was written so far counted ({@link
     * #written}) before any of it goes to the peer, whose answer is then counted after it.
     */
    final OutputStream countingFirst(OutputStream out) {
        return new FilterOutputStream(out) {
            @Override
            public void write(int b) throws IOException {
                countFirst();
                out.write(b);
            }

            @Override
            public void write(byte[] b, int off, int len) throws IOException {
                countFirst();
                out.write(b, off, len);
            }
        };
    }

    private void countFirst() {
        if (writeLock.isHeldByCurrentThread()) written(writingFor);
    }

    /** Called after each write, once {@link #writeLock} is released (what {@link #written} counted is reported). */
    void afterWrite() {}

    /**
     * Stream {@code s} is about to write END_STREAM: called before the frame that carries it is
     * written (and whether or not the write then succeeds), with {@link #writeLock} held and no
     * other lock, so the stream's state can change under {@link #stateLock} before the peer can see
     * the frame, but not while the frame waits for others to be written.
     */
    void endingStream(Stream s) {}

    // ---------------------------------------------------------------------------------------
    // What the frame interceptor is told (only called when there is one)
    // ---------------------------------------------------------------------------------------

    /** The direction of frames read here: from the client, or from the server. */
    abstract FrameDirection receivedDirection();

    /** The direction of frames written here. */
    abstract FrameDirection sentDirection();

    /** The exchange stream {@code s} carries, or null. */
    abstract FlowContext flowOf(Stream s);

    /** The exchange stream {@code streamId} carries, or null (0, or a stream not open). Takes stateLock. */
    abstract FlowContext flowOf(int streamId);

    /** Whether stream {@code id} is, or was, one an agent asked for a tunnel on ({@link Stream#agents}). Takes stateLock. */
    boolean ofAgent(int id) {
        return false;
    }

    /** The client connection's id for frames that belong to no exchange, or -1. */
    abstract long frameConnectionId();

    /** The client's address for frames that belong to no exchange, or null. */
    abstract InetSocketAddress frameClientAddress();

    /** The server's {@code host:port}, or null on the client side. */
    abstract String frameServer();

    /** The interceptor's verdict on a frame read here; {@link #frames} must not be null. */
    final List<Http2Frame> received(Http2Frame frame) throws Http2Exception {
        return frames.intercept(frame, receivedDirection(), flowOf(frame.streamId()));
    }

    /** The interceptor's verdict on a frame about to be written for {@code s} (null: none); {@link #frames} must not be null. */
    final List<Http2Frame> sent(Stream s, Http2Frame frame) throws Http2Exception {
        return frames.intercept(frame, sentDirection(), s != null ? flowOf(s) : flowOf(frame.streamId()));
    }

    /**
     * {@link #sent} for a frame of a stream that is open: without a verdict on it the stream is reset
     * now, so that the peer does not answer half a message, nor whoever reads the stream wait for it.
     */
    private List<Http2Frame> judged(Stream s, Http2Frame frame) throws Http2Exception {
        try {
            return sent(s, frame);
        } catch (Http2Exception e) {
            unjudged(e);
            throw e;
        }
    }

    /** Resets the stream of {@code e}, telling its exchange. */
    abstract void unjudged(Http2Exception e);

    /** {@link #sent} for frames that go out whatever becomes of the interceptor: PING, RST_STREAM and GOAWAY. */
    final List<Http2Frame> sentAnyway(Stream s, Http2Frame frame) {
        try {
            return sent(s, frame);
        } catch (Http2Exception e) {
            return List.of(frame);
        }
    }

    /**
     * Why the peer's SETTINGS {@code original}, edited to {@code edited}, would make the proxy less
     * strict towards the peer than the original (or are invalid), or null if they would not.
     * Called on the reading thread, which alone changes {@link #peerSettings}.
     */
    final String stricterSettings(Map<Integer, Long> original, Map<Integer, Long> edited) {
        Http2Settings current;
        stateLock.lock();
        try {
            current = peerSettings;
        } finally {
            stateLock.unlock();
        }
        Http2Settings before;
        Http2Settings after;
        try {
            before = current.apply(new Frame.Settings(false, original));
        } catch (Http2Exception e) {
            return "the peer's SETTINGS are invalid themselves";
        }
        try {
            after = current.apply(new Frame.Settings(false, edited));
        } catch (Http2Exception e) {
            return "invalid SETTINGS: " + e.getMessage();
        }
        if (after.headerTableSize() > before.headerTableSize()) return "a larger HEADER_TABLE_SIZE than the peer's";
        if (after.maxConcurrentStreams() > before.maxConcurrentStreams()) return "a larger MAX_CONCURRENT_STREAMS than the peer's";
        if (after.initialWindowSize() > before.initialWindowSize()) return "a larger INITIAL_WINDOW_SIZE than the peer's";
        if (after.maxFrameSize() > before.maxFrameSize()) return "a larger MAX_FRAME_SIZE than the peer's";
        if (after.maxHeaderListSize() > before.maxHeaderListSize()) return "a larger MAX_HEADER_LIST_SIZE than the peer's";
        if (after.enablePush() && !before.enablePush()) return "ENABLE_PUSH turned on";
        if (after.enableConnectProtocol() && !before.enableConnectProtocol()) return "ENABLE_CONNECT_PROTOCOL turned on";
        return null;
    }

    /** Writes intercepted frames other than DATA: HEADERS are encoded here. Holds {@link #writeLock}. */
    final void writeFrames(Stream s, List<Http2Frame> out) throws IOException {
        for (Http2Frame f : out) {
            if (f instanceof Http2Frame.Unknown) {
                // An extension frame an interceptor added is the connection's, as a peer's is: what
                // was written before it is the stream's.
                written(s);
                writingFor = null;
                writer.writeFrame(Http2Frames.toCodec(f));
                written(null);
                writingFor = s;
            } else if (f instanceof Http2Frame.Headers h) {
                writer.writeHeaders(h.streamId(), encoder.encode(Http2Frames.codecFields(h.fields())), h.endStream());
            } else {
                writer.writeFrame(Http2Frames.toCodec(f));
            }
        }
    }

    /** Writes through {@code out} from now on. */
    final void startWriting(OutputStream out) {
        writeLock.lock();
        try {
            writer = new FrameWriter(out);
            encoder = new HpackEncoder();
        } finally {
            writeLock.unlock();
        }
    }

    /**
     * Runs {@code action} with the writer to itself, then flushes if asked. Fails if stream {@code
     * s} (if given) was reset, so nothing more is written for it.
     */
    final void write(Stream s, FrameWrite action, boolean flush) throws IOException {
        write(s, action, flush, false, false);
    }

    /**
     * {@link #write} for the HEADERS that open stream {@code s}, its id assigned: written though the
     * stream was reset meanwhile (not after its RST_STREAM), since the RST_STREAM that follows
     * would otherwise name a stream the peer never saw opened, a connection error.
     */
    final void writeOpening(Stream s, FrameWrite action) throws IOException {
        write(s, action, true, true, false);
    }

    /**
     * Told of each write, with {@link #writeLock} held, and whether it opens a stream, with {@link
     * Tls#TEST_HOOKS}.
     */
    static volatile java.util.function.BiConsumer<Http2Endpoint, Boolean> writing = (endpoint, opening) -> {};

    /**
     * Told of each write on its way to the peer, and its stream (0 for none), with {@link #writeLock} held
     * still, with {@link Tls#TEST_HOOKS}.
     */
    static volatile java.util.function.ObjIntConsumer<Http2Endpoint> wrote = (endpoint, stream) -> {};

    /**
     * Writes {@code action}'s frames, and flushes them at most once: a flush after the one that sent them may find the
     * connection closed, and the write would fail though it went out.
     *
     * @param atOnce whether they wait for the writer only, and for no throttling
     */
    private void write(Stream s, FrameWrite action, boolean flush, boolean opening, boolean atOnce) throws IOException {
        boolean failed = false;
        IOException failure = null;
        // (The connection's own frames, its window's credit say, are owed whatever the time.)
        if (s == null) lockWrites();
        else if (!lockWritesInTime()) throw noTurn();
        try {
            if (writesFailed || closed) throw writeFailure(new IOException("HTTP/2 connection closed"));
            // (Reset since its write began, by the peer or here: its RST_STREAM may still be on its way.)
            if (s != null && (s.rstWritten || !opening && s.resetCause != null)) throw s.failure();
            long started = nanoTime();
            writeStartedNanos = started;
            Stream outer = writingFor;
            writingFor = s;
            try {
                if (Tls.TEST_HOOKS) writing.accept(this, opening);
                boolean throttled = throttled();
                if (atOnce && throttled) flushBefore();
                try (RateLimiter.Bound now = atOnce && throttled ? RateLimiter.atOnce() : null) {
                    flushAsked = flush || throttled;
                    if (!flushAsked) unflushed = true;
                    action.run();
                    if (opening) s.unopened = false;
                    if (flushAsked) {
                        flushWriter();
                        handedUnflushed = false;
                    }
                }
                if (Tls.TEST_HOOKS) wrote.accept(this, s == null ? 0 : s.id);
            } catch (IOException e) {
                writesFailed = true;
                failed = true;
                lastWriteFailure = e;
                WriteStall stall = writeStall;
                failure = stall != null && stall.startedNanos() == started ? stall.cause() : writeFailure(e);
                throw failure;
            } finally {
                writeStartedNanos = 0;
                written(s);
                writingFor = outer;
            }
        } finally {
            try {
                unlockWrites();
            } finally {
                if (failed) writeFailed(failure);
            }
        }
    }

    /** {@link #writeFailed()} for the write that fails with {@code failure}, which is thrown next (null: something else is). */
    private void writeFailed(IOException failure) {
        try {
            writeFailed();
        } catch (RuntimeException closing) {
            // (The write's failure is the one thrown: what failed as the connection closed is kept with it.)
            if (failure == null) throw closing;
            failure.addSuppressed(closing);
        } catch (Error closing) {
            // (An Error is not set aside under an IOException: it is thrown, the write's failure with it.)
            if (failure != null) closing.addSuppressed(failure);
            throw closing;
        }
    }

    /**
     * Takes {@link #writeLock} to write: no tracker runs on this thread until {@link #unlockWrites}
     * (an outer write's lock, of this connection or of one this one's bytes go through, held on).
     * What the reading thread handed over is written first, unless this thread held the lock
     * already: a stream's RST_STREAM must not come between its id and its HEADERS.
     */
    final void lockWrites() {
        if (Tls.TEST_HOOKS) checkMayWrite();
        writeLock.lock();
        writesLocked();
    }

    /**
     * {@link #lockWrites}, but waiting no longer than this thread does for its turn ({@link
     * RateLimiter#turnBy}), if it is sending a request, or setting its connection up, under a limit.
     *
     * @return whether it has the lock
     */
    final boolean lockWritesInTime() {
        long by = RateLimiter.turnBy();
        if (by == 0) {
            lockWrites();
            return true;
        }
        if (Tls.TEST_HOOKS) checkMayWrite();
        try {
            // (Past the time there is no turn, though the writer be free: nothing more of it is sent.)
            long left = by - System.nanoTime();
            if (left <= 0 || !writeLock.tryLock(left, TimeUnit.NANOSECONDS)) return false;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return false;
        }
        writesLocked();
        return true;
    }

    /**
     * Others use the connection, or may: what is written on it under {@link #writeLock} is not cut short by
     * the writing thread's {@link RateLimiter#turnBy}, which is for its turn alone. The connection's bytes
     * may go through a stream of another connection, where they wait for a turn and for window too, and
     * a frame that ends there half written ends this connection for all.
     */
    volatile boolean shared = true;
    /** The {@link RateLimiter#turnBy} of the thread that has {@link #writeLock}, which it has back after. */
    private long turnBefore;

    /**
     * What a write fails with that did not get its turn ({@link #lockWritesInTime}), or a window, in
     * time: nothing of it was written.
     */
    static java.net.SocketTimeoutException noTurn() {
        return new java.net.SocketTimeoutException("could not write on the HTTP/2 connection in time");
    }

    private void writesLocked() {
        TrackedBytes.deferDrains();
        held(1);
        if (writeLock.getHoldCount() > 1) return;
        turnBefore = shared ? RateLimiter.turnBy(0) : RateLimiter.turnBy();
        // (Flushed by itself: what this thread has to write may wait for long.)
        if (throttled()) writeHandedAtOnce();
        else writeHanded();
    }

    private void flushWriter() throws IOException {
        writer.flush();
        unflushed = false;
    }

    /**
     * Flushes what is in the writer's buffer from before the throttling began, by itself: it waits, also where this thread
     * is writing another connection's frames {@link RateLimiter#atOnce}, through a tunnel on this one.
     */
    private void flushBefore() throws IOException {
        if (!unflushed) return;
        try (RateLimiter.Bound turn = RateLimiter.inTurn()) {
            flushWriter();
        }
    }

    /**
     * Writes what was handed over, and flushes it, with no wait for throttling ({@link #throttled}): all of it, as the
     * writer's buffer may be full before the end. Bytes of a stream that are in that, from before the throttling began, go
     * first, and wait. Holds {@link #writeLock}.
     */
    private void writeHandedAtOnce() {
        if (!writesFailed) handedWrite(this::flushBefore);
        try (RateLimiter.Bound now = RateLimiter.atOnce()) {
            writeHanded();
            flushHanded();
        }
    }

    /**
     * Lets {@link #writeLock} go, after writing what the reading thread handed over meanwhile, and
     * reports what was written, unless a lock is held on still.
     */
    final void unlockWrites() {
        Runnable after = letWritesGo();
        try {
            handed.wake();
        } finally {
            after.run();
        }
    }

    /** {@link #unlockWrites}, but for what is to run with the lock let go, which it returns. */
    private Runnable letWritesGo() {
        List<Runnable> done = List.of();
        Throwable thrown = null;
        if (writeLock.getHoldCount() == 1) {
            thrown = ServerConnection.step(null, () -> {
                if (throttled()) {
                    writeHandedAtOnce();
                } else {
                    writeHanded();
                    flushHanded();
                }
            });
            if (handedFailed || !handedDone.isEmpty()) {
                done = new ArrayList<>(handedDone);
                handedDone.clear();
                if (handedFailed) done.addFirst(this::writeFailed);
                handedFailed = false;
            }
            RateLimiter.turnBy(turnBefore);
        }
        held(-1);
        writeLock.unlock();
        List<Runnable> all = done;
        Throwable before = thrown;
        return () -> {
            Throwable failed = ServerConnection.step(before, TrackedBytes::resumeDrains);
            failed = ServerConnection.step(failed, this::afterWrite);
            unlocked(all, failed);
        };
    }

    /**
     * With {@link Tls#TEST_HOOKS}: fails if the calling thread may not take {@link #writeLock}: the
     * reading thread, or one that holds {@link #stateLock}, which the reading thread waits for.
     */
    private void checkMayWrite() {
        String who = Thread.currentThread() == reading ? "the reading thread"
                : stateLock.isHeldByCurrentThread() ? "a thread that holds stateLock" : null;
        if (who == null) return;
        AssertionError e = new AssertionError(logPrefix + who + " would wait to write");
        LOG.log(System.Logger.Level.ERROR, e.getMessage(), e);
        throw e;
    }

    /**
     * Runs {@code action} with no connection's lock held: on a thread of its own if the calling
     * thread holds one. What it throws is logged: the calling thread's own work is another's.
     */
    private static void unlocked(Runnable action) {
        Runnable logged = () -> {
            try {
                action.run();
            } catch (RuntimeException e) {
                LOG.log(System.Logger.Level.WARNING, "unexpected error after an HTTP/2 write", e);
            }
        };
        if (TrackedBytes.deferred()) Thread.ofVirtual().start(logged);
        else logged.run();
    }

    /**
     * Runs each of {@code actions} {@link #unlocked}, whatever those before it throw. Throws {@code
     * failed}, or else the first thing thrown.
     */
    private static void unlocked(Iterable<Runnable> actions, Throwable failed) {
        for (Runnable action : actions) failed = ServerConnection.step(failed, () -> unlocked(action));
        if (failed instanceof RuntimeException e) throw e;
        if (failed instanceof Error e) throw e;
    }

    // ---------------------------------------------------------------------------------------
    // What the reading thread leaves for others to write
    // ---------------------------------------------------------------------------------------

    /**
     * Leaves {@code frames}, of the connection's, to whoever writes next, waiting for nothing. Over
     * {@link HandedFrames#MAX} of them it drops these, and {@link #checkFlood} ends the connection.
     *
     * @param done run once they were written, or dropped as the connection closes; may be null
     */
    private void hand(FrameWrite frames, Runnable done) {
        hand(frames, done, 0);
    }

    /** {@link #hand(FrameWrite, Runnable)}, for {@code answer} bytes the peer can ask for again and again, if it is not 0. */
    private void hand(FrameWrite frames, Runnable done, int answer) {
        if (!handed.offer(new HandedFrames.Entry(frames::run, done, answer, true))) {
            if (flood == null) {
                stats.outboundControlFlood.inc();
                flood = Http2Exception.connectionError(ErrorCode.ENHANCE_YOUR_CALM, "the " + peer() + " reads no answers: "
                        + HandedFrames.MAX + " frames wait to be written");
            }
            if (done != null) unlocked(done);
        }
        // (Closed as it was added: nobody may come to write or drop it any more.)
        if (closed) dropHanded();
    }

    /** {@link #writeOwn(FrameWrite, int)}, for frames that answer nothing. */
    final void writeOwn(FrameWrite frames) throws IOException {
        writeOwn(frames, 0);
    }

    /**
     * Writes the connection's {@code frames}: at once, or if this is the reading thread, by {@link #hand}. While writes
     * may be {@link #throttled} they are left to be written.
     *
     * @param answer their length, if the peer can ask for any number of them; or else 0
     */
    private void writeOwn(FrameWrite frames, int answer) throws IOException {
        if (Thread.currentThread() == reading) hand(frames, null, answer);
        else if (throttled()) leave(frames, null, answer);
        else write(null, frames, true);
    }

    /** For the reading thread, after each frame: ends the connection if the peer let too many answers wait. */
    final void checkFlood() throws Http2Exception {
        if (flood != null) throw flood;
    }

    /**
     * Writes what was handed over by now (what comes meanwhile is left for the next: a peer's flood
     * holds no stream's write up for good). Holds {@link #writeLock}.
     */
    private void writeHanded() {
        for (int n = handed.size(); n > 0; n--) {
            HandedFrames.Entry next = handed.poll();
            if (next == null) break;
            if (next.done() != null) handedDone.add(next.done());
            if (writesFailed || closed) continue;
            boolean waits = next.answer() > 0 && throttled() && !answerAtOnce(next.answer());
            // (By itself: what is at once goes out first, and this waits as a request does.)
            if (!waits) {
                writeHanded(next);
                continue;
            }
            flushHanded();
            if (writesFailed || closed) continue;
            try (RateLimiter.Bound turn = RateLimiter.inTurn()) {
                writeHanded(next);
                flushHanded();
            }
        }
    }

    private void writeHanded(HandedFrames.Entry next) {
        handedWrite(() -> {
            if (Tls.TEST_HOOKS) writing.accept(this, false);
            next.frames().write();
            handedUnflushed = true;
        });
    }

    /** Whether an answer of {@code bytes} need not wait for throttling ({@link RateLimiter#answerAtOnce}). */
    boolean answerAtOnce(int bytes) {
        return true;
    }

    private void flushHanded() {
        if (!handedUnflushed) return;
        handedUnflushed = false;
        if (!writesFailed) handedWrite(this::flushWriter);
    }

    private void handedWrite(FrameWrite action) {
        writeStartedNanos = nanoTime();
        try {
            action.run();
        } catch (IOException | RuntimeException e) {
            // (Not the failure of the write this thread came for.)
            writesFailed = true;
            handedFailed = true;
            lastWriteFailure = e instanceof IOException io ? io : new IOException(e);
        } finally {
            writeStartedNanos = 0;
            written(null);
        }
    }

    /** The connection is {@link #closed}: what was handed over is not written any more. */
    final void dropHanded() {
        List<Runnable> done = new ArrayList<>();
        HandedFrames.Entry next;
        while ((next = handed.poll()) != null) {
            if (next.done() != null) done.add(next.done());
        }
        unlocked(done, null);
    }

    /** Waits, up to {@link #lastWriteMillis}, for what was handed over to be written: the connection closes next. */
    final void awaitHanded() {
        awaitHanded(TimeUnit.MILLISECONDS.toNanos(lastWriteMillis));
    }

    /** {@link #awaitHanded()}, for up to {@code nanos}. */
    final void awaitHanded(long nanos) {
        if (closed || handed.idle()) return;
        CountDownLatch out = new CountDownLatch(1);
        handed.add(new HandedFrames.Entry(() -> {}, out::countDown));
        if (closed) dropHanded();
        HandedFrames.await(out, Math.max(0, TimeUnit.NANOSECONDS.toMillis(nanos)));
    }

    /** Waits, up to {@link #lastWriteMillis}, for {@code out}, opened when a frame was written or dropped. */
    final void awaitWritten(CountDownLatch out) {
        HandedFrames.await(out, lastWriteMillis);
    }

    /** How many frames wait to be written (for tests). */
    final int handed() {
        return handed.size();
    }

    /** Writes a header block for stream {@code s}. */
    final void writeHeaders(Stream s, List<HeaderField> fields, boolean endStream) throws IOException {
        if (frames == null || s.agents) {
            write(s, () -> {
                if (endStream) endingStream(s);
                writer.writeHeaders(s.id, encoder.encode(fields), endStream);
            }, true);
            return;
        }
        // The interceptor's frames end the stream where the original did (Http2Frames.withEndStream).
        List<Http2Frame> out = judged(s, new Http2Frame.Headers(s.id, Http2Frames.fields(fields), endStream));
        write(s, () -> {
            if (endStream) endingStream(s);
            writeFrames(s, out);
        }, true);
    }

    /**
     * Writes data for stream {@code s} as DATA frames, waiting for send window as needed (the
     * stream's thread blocks until the peer opens it). With a frame interceptor, the data is shown
     * to it in pieces of at most {@link #MAX_DATA_FRAME} first, and what it returns is sent.
     */
    final void writeData(Stream s, byte[] data, int off, int len, boolean endStream, boolean flush) throws IOException {
        if (frames == null || s.agents) {
            writeDataFrames(s, data, off, len, endStream, flush);
            return;
        }
        do {
            int n = Math.min(len, MAX_DATA_FRAME);
            boolean end = endStream && n == len;
            Http2Frame.Data piece = new Http2Frame.Data(s.id, Arrays.copyOfRange(data, off, off + n), end);
            for (Http2Frame f : judged(s, piece)) {
                if (f instanceof Http2Frame.Data d) {
                    // An empty DATA frame that does not end the stream says nothing: not sent.
                    if (d.data().length > 0 || d.endStream()) writeDataFrames(s, d.data(), 0, d.data().length, d.endStream(), flush);
                } else {
                    write(s, () -> {
                        if (f instanceof Http2Frame.Headers h && h.endStream()) endingStream(s);
                        writeFrames(s, List.of(f));
                    }, flush || f instanceof Http2Frame.Headers);
                }
            }
            off += n;
            len -= n;
        } while (len > 0);
    }

    /** {@link #writeData} without interception. */
    private void writeDataFrames(Stream s, byte[] data, int off, int len, boolean endStream, boolean flush) throws IOException {
        do {
            int n = reserveSendWindow(s, len);
            boolean end = endStream && n == len;
            int at = off;
            int whole = len;
            boolean flushed = flush || end || n < len;
            boolean[] sent = {false};
            boolean[] shrunk = {false};
            try {
                write(s, () -> {
                    if (n > 0 && takeBack(s, n)) {
                        shrunk[0] = true;
                        return;
                    }
                    sent[0] = true;
                    if (end) endingStream(s);
                    // (Before it is written: its WINDOW_UPDATE may be read right after.)
                    if (n > 0 && (n == whole || n >= COUNTED_CUT)) dataFramesSent++;
                    writer.writeData(s.id, data, at, n, end);
                    if (!flushAsked && windowUsedUp(s)) flushAsked = true;
                    // (An END_STREAM alone waits for the writer only.)
                }, flushed, false, end && n == 0);
            } finally {
                // (Not written, whatever is thrown: the connection's window it took goes back, for the
                // other streams. That ends the connection if its window overflows: the next write fails.)
                if (!sent[0] && n > 0) refund(n);
            }
            if (shrunk[0]) continue;
            off += n;
            len -= n;
        } while (len > 0);
    }

    /** The lengths of what answers a SETTINGS frame, a frame for a stream that is no more, and a PING. */
    private static final int SETTINGS_ACK_BYTES = 9;
    private static final int RESET_BYTES = 13;
    private static final int PING_BYTES = 17;

    /**
     * Whether none is left of {@code s}'s window or of the connection's, so that somebody may wait
     * for more. The peer may give more only for what it got, so nothing sent may stay in the buffer
     * then. Asked with the DATA written: until then the frame that used up the window may be another's.
     */
    private boolean windowUsedUp(Stream s) {
        stateLock.lock();
        try {
            return flow.sendable(s.id) <= 0;
        } finally {
            stateLock.unlock();
        }
    }

    /**
     * Whether the peer's SETTINGS made {@code s}'s window smaller than what was taken from it, before
     * the DATA of {@code n} octets about to be written got the writer: its bytes go back to the window
     * then (and to the connection's by {@link #refund}), to be taken anew. The peer has the
     * acknowledgement by now, and may enforce the window from there on (RFC 9113 section 6.5.3).
     * Holds {@link #writeLock}.
     */
    private boolean takeBack(Stream s, int n) throws IOException {
        stateLock.lock();
        try {
            if (s.reset || !flow.hasStream(s.id) || flow.streamSendWindow(s.id).size() >= 0) return false;
            flow.streamSendWindow(s.id).increment(n);
            return true;
        } finally {
            stateLock.unlock();
        }
    }

    /** Waits until {@code s} may send some of {@code len} bytes and debits the windows for them. */
    private int reserveSendWindow(Stream s, int len) throws IOException {
        if (len == 0) return 0;
        int idle = server.idleTimeoutMillis();
        long remaining = idle > 0 ? TimeUnit.MILLISECONDS.toNanos(idle) : Long.MAX_VALUE;
        // (For a request under a limit, no longer than that leaves: lockWritesInTime.)
        long by = RateLimiter.turnBy();
        if (by != 0) remaining = Math.min(remaining, by - System.nanoTime());
        boolean blocked = false;
        stateLock.lock();
        try {
            while (true) {
                if (s.reset) throw s.failure();
                if (closed) throw writeFailure(new IOException("HTTP/2 connection closed"));
                int n = Math.min(len, Math.min(flow.sendable(s.id), Math.min(peerSettings.maxFrameSize(), MAX_DATA_FRAME)));
                if (n > 0) {
                    flow.onDataSent(s.id, n);
                    return n;
                }
                if (!blocked) {
                    // Waiting for window: the connection's, or else the stream's.
                    blocked = true;
                    (flow.connectionSendWindow().available() <= 0 ? stats.connectionFlowControlBlocked
                            : stats.streamFlowControlBlocked).inc();
                }
                if (remaining <= 0) {
                    if (by != 0 && by - System.nanoTime() <= 0) throw noTurn();
                    throw writeFailure(new BoundedOutput.Stalled("the " + peer() + " opened no flow-control window for "
                            + idle + " ms"));
                }
                remaining = windowOpened.awaitNanos(remaining);
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw writeFailure(new InterruptedIOException("interrupted waiting for flow-control window"));
        } finally {
            stateLock.unlock();
        }
    }

    /** Flushes what a stream wrote, once it gets its turn, as for a write of the stream's ({@link #lockWritesInTime}). */
    final void flush() throws IOException {
        if (!lockWritesInTime()) throw noTurn();
        try {
            write(null, () -> {}, true);
        } finally {
            unlockWrites();
        }
    }

    /**
     * Gives back {@code n} octets of the connection's send window that DATA took and never sent. The
     * peer's own count has them, so the window cannot pass 2^31-1 with them back unless the peer's
     * WINDOW_UPDATEs overflowed its count: a flow-control error, on which the connection ends.
     */
    private void refund(int n) {
        boolean overflow = false;
        stateLock.lock();
        try {
            flow.connectionSendWindow().increment(n);
            windowOpened.signalAll();
        } catch (io.github.mahmoudimus.http2.Http2Exception e) {
            overflow = true;
        } finally {
            stateLock.unlock();
        }
        if (!overflow) return;
        writeLock.lock();
        try {
            writesFailed = true;
            lastWriteFailure = new IOException("the " + peer() + " opened the connection's send window past 2^31-1");
        } finally {
            writeLock.unlock();
        }
        windowOverflowed();
    }

    /** The peer's error, not its loss, ends the connection: by default as {@link #writeFailed()} does. */
    void windowOverflowed() {
        writeFailed();
    }

    /** Writes RST_STREAM for stream {@code id} (once for {@code s}, if given); failures only mark the writer failed. */
    final void writeReset(Stream s, int id, ErrorCode code) {
        writeReset(s, id, code, null);
    }

    /**
     * {@link #writeReset(Stream, int, ErrorCode)}; the reading thread leaves it to be written, and so does any other
     * while writes may be {@link #throttled}.
     *
     * @param done run once it was written, or dropped as the connection closed, with no lock held; may be null
     */
    final void writeReset(Stream s, int id, ErrorCode code, Runnable done) {
        FrameWrite reset = reset(s, id, code);
        if (Thread.currentThread() == reading) {
            // (For a stream that is no more the server can have any number, and an interceptor may add to each.)
            hand(once(s, reset), done, s != null ? 0 : frames == null ? RESET_BYTES : Integer.MAX_VALUE);
            return;
        }
        if (throttled()) {
            leave(once(s, reset), done);
            return;
        }
        writeReset(s, reset, done);
    }

    /** {@link #writeReset(Stream, int, ErrorCode, Runnable)} on any other thread, for a RST_STREAM the interceptor has seen. */
    private void writeReset(Stream s, FrameWrite reset, Runnable done) {
        boolean failed = false;
        if (!lockWritesInTime()) {
            // (An exchange that ends at its limit does not wait for this one's turn either.)
            Thread.ofVirtual().name("microproxy-h2-reset").start(() -> writeReset(s, reset, done));
            return;
        }
        try {
            if (s != null) {
                // (Never opened, as something threw before its HEADERS: to the peer it is idle, and its
                // RST_STREAM a connection error.)
                if (s.rstWritten || s.unopened) return;
                s.rstWritten = true;
            }
            if (writesFailed || closed) return;
            writeStartedNanos = nanoTime();
            try {
                reset.run();
                flushWriter();
                handedUnflushed = false;
            } catch (IOException e) {
                writesFailed = true;
                failed = true;
                lastWriteFailure = e;
            } finally {
                writeStartedNanos = 0;
                // (A RST_STREAM this endpoint generates is the connection's, not the stream's.)
                written(null);
            }
        } finally {
            try {
                unlockWrites();
            } finally {
                try {
                    if (failed) writeFailed();
                } finally {
                    if (done != null) done.run();
                }
            }
        }
    }

    /**
     * {@link #writeReset(Stream, int, ErrorCode)}, left to be written whoever calls, as {@link
     * #writeGoAway} is: for a connection that is about to close. {@link #awaitHanded} waits for it.
     */
    final void leaveReset(Stream s, int id, ErrorCode code) {
        leave(once(s, reset(s, id, code)), null);
    }

    /** {@link #hand}, however many wait: for frames of which the peer can ask for no more than its streams are. */
    private void leave(FrameWrite frames, Runnable done) {
        leave(frames, done, 0);
    }

    private void leave(FrameWrite frames, Runnable done, int answer) {
        handed.add(new HandedFrames.Entry(frames::run, done, answer, false));
        if (closed) dropHanded();
    }

    /** What writes RST_STREAM for stream {@code id}, once the interceptor has seen it. */
    private FrameWrite reset(Stream s, int id, ErrorCode code) {
        List<Http2Frame> out = frames == null || s != null && s.rstWritten || ofAgent(id) ? null
                : sentAnyway(s, new Http2Frame.RstStream(id, code.code() & 0xffffffffL));
        return () -> {
            stats.txReset.inc();
            if (out == null) {
                writer.writeRstStream(id, code);
            } else {
                writeFrames(null, out);
            }
        };
    }

    /** {@code reset}, unless a RST_STREAM was written for {@code s} (if given) by then, or its HEADERS never were. */
    private static FrameWrite once(Stream s, FrameWrite reset) {
        return () -> {
            if (s != null) {
                if (s.rstWritten || s.unopened) return;
                s.rstWritten = true;
            }
            reset.run();
        };
    }

    /**
     * Returns receive window to the peer: WINDOW_UPDATE for a stream and for the connection. The
     * reading thread adds what it gives the connection to the WINDOW_UPDATE that waits, if one does
     * (the interceptor sees each part, as {@link org.microproxy.frames.FrameInterceptor} says):
     * a peer that sends small DATA frames for a stream that has ended is owed something for each,
     * and those are not to add up to a flood ({@link #checkFlood}).
     *
     * @param s the stream {@code streamId}, which gets none any more once it is reset; null if it is not known
     */
    final void sendWindowUpdates(Stream s, int streamId, int credit, int connectionCredit) throws IOException {
        int streamCredit = s != null && s.rstWritten ? 0 : credit;
        if (streamCredit <= 0 && connectionCredit <= 0) return;
        if (frames != null) {
            // Read-only: the interceptor sees them, and they are sent as they are.
            if (streamCredit > 0 && !ofAgent(streamId)) sent(null, new Http2Frame.WindowUpdate(streamId, streamCredit));
            if (connectionCredit > 0) sent(null, new Http2Frame.WindowUpdate(0, connectionCredit));
        }
        if (Thread.currentThread() == reading) {
            if (streamCredit > 0) {
                hand(() -> {
                    if (s == null || !s.rstWritten) writer.writeWindowUpdate(streamId, streamCredit);
                }, null);
            }
            if (connectionCredit > 0 && handedCredit.getAndAdd(connectionCredit) == 0) {
                hand(() -> writer.writeWindowUpdate(0, handedCredit.getAndSet(0)), null);
            }
            return;
        }
        if (throttled()) {
            // (What waits is added up: the download's length says how many there are, and no throttling.)
            if (s == null && streamCredit > 0) {
                leave(() -> writer.writeWindowUpdate(streamId, streamCredit), null);
            } else if (streamCredit > 0 && s.creditLeft.getAndAdd(streamCredit) == 0) {
                leave(() -> {
                    int all = s.creditLeft.getAndSet(0);
                    if (!s.rstWritten) writer.writeWindowUpdate(streamId, all);
                }, null);
            }
            if (connectionCredit > 0 && handedCredit.getAndAdd(connectionCredit) == 0) {
                leave(() -> writer.writeWindowUpdate(0, handedCredit.getAndSet(0)), null);
            }
            return;
        }
        write(null, () -> {
            if (streamCredit > 0 && (s == null || !s.rstWritten)) writer.writeWindowUpdate(streamId, streamCredit);
            if (connectionCredit > 0) writer.writeWindowUpdate(0, connectionCredit);
        }, true);
    }

    /**
     * Applies the peer's SETTINGS (a new initial window shifts every stream's send window) and
     * acknowledges them: the encoder's table and the frame size change as the acknowledgement is
     * written, so that a header block is encoded for the table the peer has when it reads it.
     *
     * @return the peer's settings now in force
     */
    final Http2Settings applySettings(Frame.Settings settings) throws IOException {
        Http2Settings next;
        stateLock.lock();
        try {
            next = peerSettings.apply(settings);
            if (next.initialWindowSize() != peerSettings.initialWindowSize()) {
                flow.onPeerInitialWindowSize(next.initialWindowSize());
            }
            peerSettings = next;
            windowOpened.signalAll();
        } finally {
            stateLock.unlock();
        }
        if (frames != null) sent(null, new Http2Frame.Settings(true, Map.of()));
        writeOwn(() -> {
            writer.setMaxFrameSize(next.maxFrameSize());
            encoder.setMaxHeaderTableSize(next.headerTableSize());
            writer.writeSettingsAck();
        }, SETTINGS_ACK_BYTES);
        return next;
    }

    /**
     * Writes the start of the connection: the client preface (towards a server), {@code ours} as
     * SETTINGS, and a WINDOW_UPDATE that grows the connection's receive window, if {@code
     * connectionIncrement} is positive.
     */
    final void writePreface(boolean clientPreface, Http2Settings ours, int connectionIncrement) throws IOException {
        writePreface(clientPreface, ours.changedValues(), connectionIncrement);
    }

    /** {@link #writePreface(boolean, Http2Settings, int)}, sending {@code values} as they are, in their order. */
    final void writePreface(boolean clientPreface, java.util.Map<Integer, Long> values, int connectionIncrement)
            throws IOException {
        List<Http2Frame> settings = null;
        if (frames != null) {
            settings = sent(null, new Http2Frame.Settings(false, values));
            if (connectionIncrement > 0) sent(null, new Http2Frame.WindowUpdate(0, connectionIncrement));
        }
        List<Http2Frame> out = settings;
        write(null, () -> {
            if (clientPreface) writer.writeClientPreface();
            if (out == null) {
                writer.writeSettings(values);
            } else {
                writeFrames(null, out);
            }
            if (connectionIncrement > 0) writer.writeWindowUpdate(0, connectionIncrement);
        }, true);
    }

    /** Answers a PING. */
    final void answerPing(Frame.Ping ping) throws IOException {
        if (!ping.ack()) {
            if (frames != null) sent(null, new Http2Frame.Ping(true, ping.opaqueData()));
            writeOwn(() -> writer.writePing(true, ping.opaqueData()), PING_BYTES);
        }
    }

    /** Sends a PING of this endpoint's own (not an acknowledgement) carrying {@code data}. */
    final void ping(long data) throws IOException {
        if (frames != null) sent(null, new Http2Frame.Ping(false, data));
        write(null, () -> writer.writePing(false, data), true);
    }

    /**
     * Leaves GOAWAY to be written, whoever calls: it is a connection's last word, and what holds the
     * writer up may never end. A failure only means the connection is going anyway.
     *
     * @return opened once it was written, or dropped as the connection closed ({@link #awaitWritten})
     */
    final CountDownLatch writeGoAway(int lastStreamId, ErrorCode code, String debug) {
        CountDownLatch out = new CountDownLatch(1);
        writeGoAway(lastStreamId, code, debug, out);
        return out;
    }

    /** {@link #writeGoAway(int, ErrorCode, String)}, opening {@code written}. */
    final void writeGoAway(int lastStreamId, ErrorCode code, String debug, CountDownLatch written) {
        stats.goawaySent.inc();
        byte[] debugData = debug == null || debug.isEmpty() ? EMPTY
                : debug.substring(0, Math.min(debug.length(), 200)).getBytes(StandardCharsets.US_ASCII);
        List<Http2Frame> out = frames == null ? null
                : sentAnyway(null, new Http2Frame.GoAway(lastStreamId, code.code() & 0xffffffffL, debugData));
        handed.add(new HandedFrames.Entry(() -> {
            if (out == null) {
                writer.writeGoAway(lastStreamId, code, debugData);
            } else {
                writeFrames(null, out);
            }
        }, written::countDown));
        if (closed) dropHanded();
    }

    /** {@link System#nanoTime()}, never 0 (which means "none"). */
    static long nanoTime() {
        long t = System.nanoTime();
        return t == 0 ? 1 : t;
    }
}

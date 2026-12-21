package org.microproxy.impl;

import io.github.mahmoudimus.http2.ErrorCode;
import io.github.mahmoudimus.http2.FlowController;
import io.github.mahmoudimus.http2.Frame;
import io.github.mahmoudimus.http2.FrameWriter;
import io.github.mahmoudimus.http2.HeaderField;
import io.github.mahmoudimus.http2.HpackEncoder;
import io.github.mahmoudimus.http2.Http2Exception;
import io.github.mahmoudimus.http2.Http2Settings;
import java.io.IOException;
import java.io.InterruptedIOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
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
 *   <li>{@link #stateLock} guards the flow-control windows, the peer's settings and each side's
 *       streams. It is never held while writing; a thread that needs both locks takes {@link
 *       #writeLock} first. Stream threads wait on its conditions, the connection's {@link
 *       #windowOpened} among them.
 *   <li>Response or request DATA waits until the stream and the connection both have send window,
 *       in frames of at most 16 KiB (or the peer's SETTINGS_MAX_FRAME_SIZE if smaller), so the
 *       streams of a connection take turns.
 *   <li>SETTINGS from the peer are applied (and acknowledged), PINGs answered.
 *   <li>With a {@link org.microproxy.frames.FrameInterceptor}, {@link #frames} shows it every frame
 *       written here before it is encoded (DATA in pieces of at most 16 KiB, before waiting for
 *       window, so DATA is debited at its size after interception), and the subclasses show it every
 *       frame they read, after decoding. Without one, {@link #frames} is null and nothing changes.
 * </ul>
 */
abstract class Http2Endpoint {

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

    // Guarded by writeLock.
    final ReentrantLock writeLock = new ReentrantLock();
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
        this(server, logPrefix, flow, stats, server.http2Options, true);
    }

    Http2Endpoint(DefaultHttpProxyServer server, String logPrefix, FlowController flow, ProtocolStats.Http2Stats stats,
            Http2Options options) {
        this(server, logPrefix, flow, stats, options, true);
    }

    /** @param intercepted whether the server's frame interceptor, if it has one, sees the connection's frames */
    Http2Endpoint(DefaultHttpProxyServer server, String logPrefix, FlowController flow, ProtocolStats.Http2Stats stats,
            Http2Options options, boolean intercepted) {
        this.server = server;
        this.logPrefix = logPrefix;
        this.options = options;
        this.flow = flow;
        this.stats = stats;
        this.frames = server.frameInterceptor == null || !intercepted ? null : new Http2Frames(server.frameInterceptor, this);
    }

    /** Who is at the other end, for messages: {@code client} or {@code server}. */
    abstract String peer();

    /** A write failed: the connection is unusable. Called with no lock held. */
    abstract void writeFailed();

    /** Called under {@link #writeLock} after each write for stream {@code s} (null: the connection). */
    void written(Stream s) {}

    /** Called after each write, once {@link #writeLock} is released (what {@link #written} counted is reported). */
    void afterWrite() {}

    /**
     * Stream {@code s} is about to write END_STREAM: called before the frame that carries it is
     * written (and whether or not the write then succeeds), with no lock held, so the stream's
     * state can change under {@link #stateLock} before the peer can see the frame.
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
    final List<Http2Frame> received(Http2Frame frame) {
        return frames.intercept(frame, receivedDirection(), flowOf(frame.streamId()));
    }

    /** The interceptor's verdict on a frame about to be written for {@code s} (null: none); {@link #frames} must not be null. */
    final List<Http2Frame> sent(Stream s, Http2Frame frame) {
        return frames.intercept(frame, sentDirection(), s != null ? flowOf(s) : flowOf(frame.streamId()));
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
                writer.writeFrame(Http2Frames.toCodec(f));
                written(null);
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
        write(s, action, flush, false);
    }

    /**
     * {@link #write} for the HEADERS that open stream {@code s}, its id assigned: written though the
     * stream was reset meanwhile (not after its RST_STREAM), since the RST_STREAM that follows
     * would otherwise name a stream the peer never saw opened, a connection error.
     */
    final void writeOpening(Stream s, FrameWrite action) throws IOException {
        write(s, action, true, true);
    }

    /**
     * Told of each write, with {@link #writeLock} held, and whether it opens a stream, with {@link
     * Tls#TEST_HOOKS}.
     */
    static volatile java.util.function.BiConsumer<Http2Endpoint, Boolean> writing = (endpoint, opening) -> {};

    private void write(Stream s, FrameWrite action, boolean flush, boolean opening) throws IOException {
        boolean failed = false;
        IOException failure = null;
        lockWrites();
        try {
            if (writesFailed || closed) throw writeFailure(new IOException("HTTP/2 connection closed"));
            // (Reset since its write began, by the peer or here: its RST_STREAM may still be on its way.)
            if (s != null && (s.rstWritten || !opening && s.resetCause != null)) throw s.failure();
            writeStartedNanos = nanoTime();
            try {
                if (Tls.TEST_HOOKS) writing.accept(this, opening);
                action.run();
                if (flush) writer.flush();
            } catch (IOException e) {
                writesFailed = true;
                failed = true;
                lastWriteFailure = e;
                failure = writeFailure(e);
                throw failure;
            } finally {
                writeStartedNanos = 0;
                written(s);
            }
        } finally {
            unlockWrites();
            if (failed) {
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
        }
    }

    /**
     * Takes {@link #writeLock} to write: no tracker runs on this thread until {@link #unlockWrites}
     * (an outer write's lock, of this connection or of one this one's bytes go through, held on).
     */
    final void lockWrites() {
        writeLock.lock();
        TrackedBytes.deferDrains();
        held(1);
    }

    /** Lets {@link #writeLock} go, and reports what was written, unless a lock is held on still. */
    final void unlockWrites() {
        held(-1);
        writeLock.unlock();
        TrackedBytes.resumeDrains();
        afterWrite();
    }

    /** Writes a header block for stream {@code s}. */
    final void writeHeaders(Stream s, List<HeaderField> fields, boolean endStream) throws IOException {
        if (frames == null || s.agents) {
            if (endStream) endingStream(s);
            write(s, () -> writer.writeHeaders(s.id, encoder.encode(fields), endStream), true);
            return;
        }
        // The interceptor's frames end the stream where the original did (Http2Frames.withEndStream).
        List<Http2Frame> out = sent(s, new Http2Frame.Headers(s.id, Http2Frames.fields(fields), endStream));
        if (endStream) endingStream(s);
        write(s, () -> writeFrames(s, out), true);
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
            for (Http2Frame f : sent(s, piece)) {
                if (f instanceof Http2Frame.Data d) {
                    // An empty DATA frame that does not end the stream says nothing: not sent.
                    if (d.data().length > 0 || d.endStream()) writeDataFrames(s, d.data(), 0, d.data().length, d.endStream(), flush);
                } else {
                    if (f instanceof Http2Frame.Headers h && h.endStream()) endingStream(s);
                    write(s, () -> writeFrames(s, List.of(f)),
                            flush || f instanceof Http2Frame.Headers);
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
            if (end) endingStream(s);
            boolean flushed = flush || end || n < len;
            boolean[] sent = {false};
            try {
                write(s, () -> {
                    sent[0] = true;
                    // (Before it is written: its WINDOW_UPDATE may be read right after.)
                    if (n > 0 && (n == whole || n >= COUNTED_CUT)) dataFramesSent++;
                    writer.writeData(s.id, data, at, n, end);
                    if (!flushed && windowUsedUp(s)) writer.flush();
                }, flushed);
            } catch (IOException e) {
                // (Not written: the connection's window it took goes back, for the other streams.)
                if (!sent[0] && n > 0) refund(n);
                throw e;
            }
            off += n;
            len -= n;
        } while (len > 0);
    }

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

    /** Waits until {@code s} may send some of {@code len} bytes and debits the windows for them. */
    private int reserveSendWindow(Stream s, int len) throws IOException {
        if (len == 0) return 0;
        int idle = server.idleTimeoutMillis();
        long remaining = idle > 0 ? TimeUnit.MILLISECONDS.toNanos(idle) : Long.MAX_VALUE;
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
                    throw writeFailure(new SocketTimeoutException("the " + peer() + " opened no flow-control window for "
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

    final void flush() throws IOException {
        write(null, () -> {}, true);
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
        writeFailed();
    }

    /** Writes RST_STREAM for stream {@code id} (once for {@code s}, if given); failures only mark the writer failed. */
    final void writeReset(Stream s, int id, ErrorCode code) {
        List<Http2Frame> out = frames == null || s != null && s.rstWritten || ofAgent(id) ? null
                : sent(s, new Http2Frame.RstStream(id, code.code() & 0xffffffffL));
        boolean failed = false;
        lockWrites();
        try {
            if (s != null) {
                if (s.rstWritten) return;
                s.rstWritten = true;
            }
            if (writesFailed || closed) return;
            stats.txReset.inc();
            writeStartedNanos = nanoTime();
            try {
                if (out == null) {
                    writer.writeRstStream(id, code);
                } else {
                    writeFrames(null, out);
                }
                writer.flush();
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
            unlockWrites();
            if (failed) writeFailed();
        }
    }

    /** Returns receive window to the peer: WINDOW_UPDATE for a stream and for the connection. */
    final void sendWindowUpdates(int streamId, int streamCredit, int connectionCredit) throws IOException {
        if (streamCredit <= 0 && connectionCredit <= 0) return;
        if (frames != null) {
            // Read-only: the interceptor sees them, and they are sent as they are.
            if (streamCredit > 0 && !ofAgent(streamId)) sent(null, new Http2Frame.WindowUpdate(streamId, streamCredit));
            if (connectionCredit > 0) sent(null, new Http2Frame.WindowUpdate(0, connectionCredit));
        }
        write(null, () -> {
            if (streamCredit > 0) writer.writeWindowUpdate(streamId, streamCredit);
            if (connectionCredit > 0) writer.writeWindowUpdate(0, connectionCredit);
        }, true);
    }

    /**
     * Applies the peer's SETTINGS (a new initial window shifts every stream's send window) and
     * acknowledges them.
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
        write(null, () -> {
            writer.setMaxFrameSize(next.maxFrameSize());
            encoder.setMaxHeaderTableSize(next.headerTableSize());
            writer.writeSettingsAck();
        }, true);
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
            write(null, () -> writer.writePing(true, ping.opaqueData()), true);
        }
    }

    /** Sends a PING of this endpoint's own (not an acknowledgement) carrying {@code data}. */
    final void ping(long data) throws IOException {
        if (frames != null) sent(null, new Http2Frame.Ping(false, data));
        write(null, () -> writer.writePing(false, data), true);
    }

    /** Writes GOAWAY; a failure only means the connection is going anyway. */
    final void writeGoAway(int lastStreamId, ErrorCode code, String debug) {
        stats.goawaySent.inc();
        byte[] debugData = debug == null || debug.isEmpty() ? EMPTY
                : debug.substring(0, Math.min(debug.length(), 200)).getBytes(StandardCharsets.US_ASCII);
        List<Http2Frame> out = frames == null ? null
                : sent(null, new Http2Frame.GoAway(lastStreamId, code.code() & 0xffffffffL, debugData));
        try {
            write(null, () -> {
                if (out == null) {
                    writer.writeGoAway(lastStreamId, code, debugData);
                } else {
                    writeFrames(null, out);
                }
            }, true);
        } catch (IOException e) {
            // closing anyway
        }
    }

    /** {@link System#nanoTime()}, never 0 (which means "none"). */
    static long nanoTime() {
        long t = System.nanoTime();
        return t == 0 ? 1 : t;
    }
}

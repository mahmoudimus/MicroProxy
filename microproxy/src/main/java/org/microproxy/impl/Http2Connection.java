package org.microproxy.impl;

import io.github.mahmoudimus.http2.ErrorCode;
import io.github.mahmoudimus.http2.FlowController;
import io.github.mahmoudimus.http2.Frame;
import io.github.mahmoudimus.http2.FrameReader;
import io.github.mahmoudimus.http2.HeaderField;
import io.github.mahmoudimus.http2.HeaderListSizeException;
import io.github.mahmoudimus.http2.HpackDecoder;
import io.github.mahmoudimus.http2.Http2Exception;
import io.github.mahmoudimus.http2.Http2Headers;
import io.github.mahmoudimus.http2.Http2Settings;
import io.github.mahmoudimus.http2.RequestHeaders;
import java.io.BufferedInputStream;
import java.io.ByteArrayInputStream;
import java.io.BufferedOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.SequenceInputStream;
import java.lang.System.Logger.Level;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.locks.ReentrantLock;
import org.microproxy.FlowContext;
import org.microproxy.frames.FrameDirection;
import org.microproxy.frames.Http2Frame;
import org.microproxy.http.DefaultHttpRequest;
import org.microproxy.http.FullHttpResponse;
import org.microproxy.http.HttpHeaderNames;
import org.microproxy.http.HttpHeaders;
import org.microproxy.http.HttpMethod;
import org.microproxy.http.HttpRequest;
import org.microproxy.http.HttpResponseStatus;
import org.microproxy.http.HttpVersion;

/**
 * The server side of an HTTP/2 connection from a client (RFC 9113): over an intercepted TLS
 * session that negotiated {@code h2}, or over a plain connection that started with the connection
 * preface ({@code h2c} with prior knowledge), whose requests are proxy requests for any target.
 * Each stream's request is an exchange of its own, run by the same exchange logic as HTTP/1
 * requests ({@link ClientConnection#handleStream}) through an {@link Http2StreamChannel}, on a
 * virtual thread of its own.
 *
 * <p>Threads and locks (writing and flow control are {@link Http2Endpoint}'s, shared with {@link
 * Http2UpstreamConnection}):
 *
 * <ul>
 *   <li>The client connection's thread reads frames ({@link #serve}) and hands them to streams.
 *       The frame reader and HPACK decoder are its alone.
 *   <li>Each stream runs on its own virtual thread, so a slow stream never holds up the others.
 *   <li>{@link #writeLock} serializes writes: the frame writer, the HPACK encoder (header blocks
 *       are encoded and written under one hold, so they reach the client in encoding order) and
 *       the socket. Nothing else is locked while writing.
 *   <li>{@link #stateLock} guards the streams, flow-control windows and buffered request data.
 *       It is never held while writing and never taken while {@link #writeLock} is held. Stream
 *       threads wait on its conditions: for request data, and for send window. A CONNECT-UDP
 *       flow's place in the proxy's bound ({@link UdpFlowBound}) may be given back under it: that
 *       bound's lock is taken last.
 *   <li>A shared timer checks each connection for idleness, a missing SETTINGS acknowledgement,
 *       and writes stalled by a client that stopped reading; it never blocks.
 * </ul>
 *
 * <p>Flow control: request data is buffered per stream, never more than the stream's window
 * (and the connection's in total). Windows are credited back with WINDOW_UPDATE as streams consume
 * their data; data a stream will never read is credited back when the stream ends. Response data
 * waits for window: a stream's thread blocks until the client opens it.
 *
 * <p>With a frame interceptor, every frame read is counted against the rate limits as it arrives,
 * then shown to the interceptor (header blocks decoded first), and what it returns is acted on in
 * its place ({@link #intercepted}); DATA counts against the windows at its size on the wire.
 */
final class Http2Connection extends Http2Endpoint {

    private static final System.Logger LOG = System.getLogger(Http2Connection.class.getName());

    /** Streams recently reset or ended early, whose late frames are ignored rather than errors. */
    private static final int RECENTLY_CLOSED = 1024;
    /** The proxy reset or ended the stream: frames the client sent meanwhile are ignored. */
    private static final int CLOSED_HERE = 0;
    /** The client reset the stream: a frame it sends after that is a stream error STREAM_CLOSED. */
    private static final int RESET_BY_CLIENT = 1;
    /** ... answered once with RST_STREAM STREAM_CLOSED; later frames are ignored. */
    private static final int ANSWERED = 2;
    /** How long a connection that sent GOAWAY and has no streams waits for the client to close. */
    private static final long CLOSE_GRACE_NANOS = TimeUnit.SECONDS.toNanos(2);

    /** How many tunnels of a connection have a window of their own ({@link #widen}). */
    static final int MAX_WIDE_TUNNELS = 16;

    // Frame kinds counted against the rate limits.
    private static final int PING = 0;
    private static final int SETTINGS = 1;
    private static final int RESET = 2;
    private static final int WINDOW_UPDATE = 3;
    private static final int EMPTY_FRAME = 4;
    private static final int RAPID_RESET = 5;
    /** Counted as {@link #RESET}, but earned apart: neither takes what streams earned for the other. */
    private static final int PRIORITY = 6;
    private static final String[] KINDS = {"PING", "SETTINGS", "RST_STREAM/PRIORITY", "WINDOW_UPDATE", "empty frame",
        "rapid reset", "RST_STREAM/PRIORITY"};

    /**
     * WINDOW_UPDATEs a DATA frame accounts for, Envoy's default (2 * 10): one for the stream and one
     * for the connection, and more from clients that read a frame in pieces or tune their windows.
     */
    private static final int UPDATES_PER_DATA = 20;
    /** PINGs a DATA frame accounts for: gRPC clients measure the round trip with one as data arrives. */
    private static final int PINGS_PER_DATA = 1;
    /** PRIORITY frames a stream accounts for: a browser sends two each time a request's priority changes. */
    private static final int PRIORITIES_PER_STREAM = 10;
    /** RST_STREAMs a stream accounts for; one before its response ended is a rapid reset besides. */
    private static final int RESETS_PER_STREAM = 1;

    private final ClientConnection client;
    final Socket socket;
    /** Bytes the client sent before the connection was handed over (the preface, for h2c). */
    private final byte[] received;
    private final ClientFlowContext connectionFlow;
    /**
     * The {@code CONNECT} target: requests for another authority get 421 (but plain {@code
     * CONNECT}s, whose authority is a tunnel's target, and {@code http} requests, which are proxy
     * requests). Null for a forward proxy connection (h2c),
     * whose requests name any target.
     */
    private final HostAndPort target;
    private final int maxHeaderListSize;
    private final int[] limits;
    private final long rateWindowNanos;

    // The reading thread's.
    private FrameReader reader;
    private HpackDecoder decoder;
    private InputStream in;
    /** The bytes counted for the trackers, frame by frame; null with no trackers. */
    private TrackedBytes tracked;
    private TrackedBytes.CountingInput countedIn;
    /** Guarded by writeLock. */
    private TrackedBytes.CountingOutput countedOut;
    private final int[] counts = new int[KINDS.length];
    /** The clock of {@link #count}'s windows; for tests to change. */
    static volatile java.util.function.LongSupplier rateClock = System::nanoTime;
    private long rateWindowStart = rateClock.getAsLong();
    /** By kind, the frames that the DATA sent, or the streams opened, account for and that have not come. */
    private final long[] earned = new long[KINDS.length];
    /** By kind, the {@link #dataFramesSent} that {@link #earned} has. */
    private final long[] earnedFrom = new long[KINDS.length];

    // Guarded by stateLock.
    final Map<Integer, Http2StreamChannel> streams = new HashMap<>();
    /** How each recently closed stream ended: {@link #CLOSED_HERE}, {@link #RESET_BY_CLIENT} or {@link #ANSWERED}. */
    private final Map<Integer, Integer> recentlyClosed = new LinkedHashMap<>(64, 0.75f, false) {
        @Override
        protected boolean removeEldestEntry(Map.Entry<Integer, Integer> eldest) {
            return size() > RECENTLY_CLOSED;
        }
    };
    /** The streams agents asked for tunnels on lately, open or not; kept only with a frame interceptor. */
    private final Map<Integer, Boolean> agentIds = new LinkedHashMap<>(16, 0.75f, false) {
        @Override
        protected boolean removeEldestEntry(Map.Entry<Integer, Boolean> eldest) {
            return size() > RECENTLY_CLOSED;
        }
    };
    /** The highest stream id the client has used (opened or refused). */
    private int lastStreamId;
    /** Received bytes not yet credited back to the connection's receive window. */
    private int pendingConnectionCredit;
    /**
     * The connection's receive window: HTTP/2's 64 KB until a request passed authentication, then the
     * options' if there is memory for it ({@link #requestAccepted}). Guarded by stateLock.
     */
    private int connectionWindow;
    /** What a field block takes that goes on past 64 KB, until its frame was acted on; the reading thread's. */
    private HeadRoom blockRoom;
    /** What the open streams are charged; guarded by stateLock. */
    private final StreamCharge charge;
    /** The tunnels with a window of their own ({@link #widen}). */
    private int wideTunnels;
    /**
     * Receive window the connection has beyond its own, from tunnels that ended: taken back from
     * the credit that comes due.
     */
    private int windowDebt;
    /** The CONNECT-UDP flows open on the connection. */
    private int udpFlows;
    /** The connection is ending: its flows gave their places back, and it opens no more. */
    private boolean udpFlowsOver;
    private boolean goAwaySent;
    /** Opened once the GOAWAY {@link #goAwaySent} speaks of was written, or dropped as the connection closed. */
    private final CountDownLatch goAwayWritten = new CountDownLatch(1);
    /**
     * Held from before GOAWAY is said to be sent ({@link #goAwaySent}) until it is handed over to be
     * written: who finds it sent may leave frames that come after it, or close. No write and no wait
     * for one happens under it, and nothing but {@link #stateLock} is taken.
     */
    private final ReentrantLock goAwayLock = new ReentrantLock();
    private boolean peerGoingAway;

    /** How many agents were refused a tunnel on the connection ({@link #refusedTunnel}). */
    private final java.util.concurrent.atomic.AtomicInteger tunnelRefusals =
            new java.util.concurrent.atomic.AtomicInteger();
    private volatile int activeStreams;
    /** The streams the client has opened and the proxy accepted, for max_requests_per_connection; the reading thread's. */
    private int requests;
    private volatile long lastFrameNanos = System.nanoTime();
    private volatile long lastStreamEndNanos;
    /** When the proxy's SETTINGS were sent, until the client acknowledges them; then 0. */
    private volatile long settingsSentNanos;
    /** When GOAWAY was sent; 0 before. */
    private volatile long goAwayNanos;
    /** Set once the proxy's preface (SETTINGS) is written: GOAWAY may follow it, not precede it. */
    private volatile boolean prefaceWritten;
    /** For an agent's tunnel ({@link #keepalive}): a PING after this long without a frame from the peer; 0 for none. */
    private volatile long keepaliveNanos;
    /** For an agent's tunnel: how long after the keepalive PING a frame must come. */
    private volatile long keepaliveAckNanos;
    /** Whether the keepalive PING went out for the silence since {@link #keepalivePingFrame}; timer thread only. */
    private boolean keepalivePinged;
    /** The {@link #lastFrameNanos} the keepalive PING was sent after; timer thread only. */
    private long keepalivePingFrame;
    volatile ScheduledFuture<?> watchdog;
    /**
     * The SETTINGS_MAX_CONCURRENT_STREAMS in force: the options' unless {@link #limitStreams}
     * lowered it. A stream beyond it is refused.
     */
    private volatile int streamLimit;
    /**
     * Serializes the SETTINGS frames the proxy sends, the preface's and {@link #limitStreams}'s,
     * so the last limit set is the last one the client reads.
     */
    private final ReentrantLock settingsLock = new ReentrantLock();
    /** Under {@link #settingsLock}: the limit the client was last sent; -1 before the preface. */
    private int advertisedLimit = -1;
    /** The SETTINGS frames sent (the preface's counts); written under {@link #settingsLock}. */
    private volatile long settingsSent;
    /** The SETTINGS acknowledgements received; the reading thread's. */
    private volatile long settingsAcked;
    /** The number ({@link #settingsSent}) of the SETTINGS that last lowered the limit; 0 for none. */
    private volatile long limitLoweredBy;

    Http2Connection(DefaultHttpProxyServer server, ClientConnection client, Socket socket, byte[] received,
            ClientFlowContext connectionFlow, String logPrefix, HostAndPort target) {
        // The larger receive window applies at once: it only lets the client send more sooner.
        super(server, logPrefix,
                new FlowController(client.http2Options().initialWindowSize(), Http2Settings.DEFAULT_INITIAL_WINDOW_SIZE),
                server.stats.http2Downstream, client.http2Options(), !client.agentsOnly(), client.agentTunnel());
        this.client = client;
        this.socket = socket;
        this.received = received;
        this.connectionFlow = connectionFlow;
        this.target = target;
        this.maxHeaderListSize = options.maxHeaderListSize() > 0 ? options.maxHeaderListSize()
                : clamped(server.requestFieldSectionSize(2));
        this.limits = new int[] {options.maxPings(), options.maxSettings(), options.maxResets(),
            options.maxWindowUpdates(), options.maxEmptyFrames(), options.maxRapidResets(), options.maxResets()};
        this.rateWindowNanos = options.rateWindow().toNanos();
        this.streamLimit = options.maxConcurrentStreams();
        DownstreamConnectionLimits.Permit permit = client.permit();
        this.charge = new StreamCharge(permit);
        this.connectionWindow = permit == null || permit.limits().bytes() == 0 ? options.connectionWindowSize()
                : Math.min(options.connectionWindowSize(), Http2Settings.DEFAULT_INITIAL_WINDOW_SIZE);
    }

    /**
     * Sets the SETTINGS_MAX_CONCURRENT_STREAMS the connection advertises and enforces, for an
     * agent's tunnel ({@link TunnelAgent}) whose backend is unhealthy: {@code 0} pauses it, so the
     * relay opens no new streams on it while those open finish; the options' value resumes it.
     * Before the preface it only sets what the preface says; after, it sends SETTINGS with the
     * new value. A stream the client opens beyond the limit is refused ({@code REFUSED_STREAM}),
     * which a client may send again elsewhere; refusals that may have crossed the SETTINGS in
     * flight are not counted as rapid resets. Never called on other connections, whose limit
     * stays the options'.
     *
     * @param limit 0 to the options' {@link org.microproxy.Http2Options#maxConcurrentStreams()}
     * @throws IllegalArgumentException if {@code limit} is out of that range
     */
    void limitStreams(int limit) {
        if (limit < 0 || limit > options.maxConcurrentStreams()) {
            throw new IllegalArgumentException("a stream limit of 0 to " + options.maxConcurrentStreams() + ": " + limit);
        }
        settingsLock.lock();
        TrackedBytes.deferDrains();
        try {
            int before = streamLimit;
            streamLimit = limit;
            if (advertisedLimit < 0 || advertisedLimit == limit || closed) return;
            long n = settingsSent + 1;
            settingsSent = n;
            if (limit < before) limitLoweredBy = n;
            if (settingsSentNanos == 0) settingsSentNanos = nanoTime();
            advertisedLimit = limit;
            LOG.log(Level.DEBUG, logPrefix + "SETTINGS_MAX_CONCURRENT_STREAMS now " + limit);
            writePreface(false, Map.of(Http2Settings.MAX_CONCURRENT_STREAMS, (long) limit), 0);
        } catch (IOException e) {
            // The connection is going: nothing more is sent on it.
            LOG.log(Level.DEBUG, logPrefix + "SETTINGS not sent: " + e);
        } finally {
            settingsLock.unlock();
            TrackedBytes.resumeDrains();
            afterWrite();
        }
    }

    /** {@return the SETTINGS_MAX_CONCURRENT_STREAMS in force (for tests)} */
    int streamLimit() {
        return streamLimit;
    }

    /**
     * Makes the connection watch its peer, for an agent's tunnel ({@link TunnelAgent}), where the
     * relay is the client and a dead path would otherwise go unnoticed while streams are open or
     * with no idle timeout: after {@code intervalNanos} without a frame from the peer it sends a
     * PING, and when {@code ackNanos} more passes without one, it closes the connection. Called
     * before {@link #serve}.
     */
    void keepalive(long intervalNanos, long ackNanos) {
        keepaliveAckNanos = Math.max(0, ackNanos);
        keepaliveNanos = Math.max(0, intervalNanos);
    }

    @Override
    String peer() {
        return "client";
    }

    /** The address the client connected to, or null if it is unknown. */
    InetSocketAddress localAddress() {
        return socket.getLocalSocketAddress() instanceof InetSocketAddress a ? a : null;
    }

    @Override
    void writeFailed() {
        // The client is lost, though the reader has not seen it yet; but not if the proxy closes the
        // connection, which sets closed before it cuts a write.
        clientEnded();
        client.close();
    }

    @Override
    void windowOverflowed() {
        client.close();
    }

    @Override
    void endingStream(Stream s) {
        // Before the frame goes out: the client may send more on the stream as soon as it reads it.
        stateLock.lock();
        try {
            ((Http2StreamChannel) s).localClosed = true;
        } finally {
            stateLock.unlock();
        }
    }

    @Override
    FrameDirection receivedDirection() {
        return FrameDirection.FROM_CLIENT;
    }

    @Override
    FrameDirection sentDirection() {
        return FrameDirection.TO_CLIENT;
    }

    @Override
    FlowContext flowOf(Stream s) {
        return ((Http2StreamChannel) s).flowContext();
    }

    @Override
    FlowContext flowOf(int streamId) {
        if (streamId == 0) return null;
        stateLock.lock();
        try {
            Http2StreamChannel s = streams.get(streamId);
            return s == null ? null : s.flowContext();
        } finally {
            stateLock.unlock();
        }
    }

    @Override
    boolean ofAgent(int id) {
        if (id == 0) return false;
        stateLock.lock();
        try {
            Http2StreamChannel s = streams.get(id);
            return s != null ? s.agents : agentIds.containsKey(id);
        } finally {
            stateLock.unlock();
        }
    }

    @Override
    long frameConnectionId() {
        return connectionFlow.getConnectionId();
    }

    @Override
    InetSocketAddress frameClientAddress() {
        return connectionFlow.getClientAddress();
    }

    @Override
    String frameServer() {
        return null;
    }

    // ---------------------------------------------------------------------------------------
    // The connection
    // ---------------------------------------------------------------------------------------

    private static InputStream unclosed(InputStream in) {
        return new java.io.FilterInputStream(in) {
            @Override
            public void close() {}
        };
    }

    /** Serves the connection on the calling thread until it ends. */
    void serve() throws IOException {
        InputStream is = socket.getInputStream();
        OutputStream os = socket.getOutputStream();
        if (client.countsBytes()) {
            org.microproxy.stats.Counter rx = server.stats.http.cxRxBytes;
            org.microproxy.stats.Counter tx = server.stats.http.cxTxBytes;
            is = CountingStreams.counting(is, rx::add);
            os = CountingStreams.counting(os, tx::add);
        }
        // (A sequence closes what has come to its end, and the socket's stream would close the socket,
        // with answers left to write to a client that has only ended its side.)
        if (received.length > 0) is = new SequenceInputStream(new ByteArrayInputStream(received), unclosed(is));
        in = new BufferedInputStream(is, 16_384);
        OutputStream buffered = new BufferedOutputStream(os, 16_384);
        // (An agent's connection to the tunnel port is no client's: the trackers are told nothing of it.)
        if (!server.trackers.isEmpty() && !client.agentsOnly()) {
            // Counted frame by frame above the buffers, for the stream each frame is of (countRead,
            // written); the bytes HTTP/1 read before handing the connection over it counted already.
            tracked = new TrackedBytes(connectionFlow, (flow, inbound, n) -> server.trackers.fire(inbound
                    ? t -> t.bytesReceivedFromClient(flow, n) : t -> t.bytesSentToClient(flow, n)));
            countedIn = new TrackedBytes.CountingInput(in, received.length);
            in = countedIn;
            countedOut = new TrackedBytes.CountingOutput(new BufferedOutputStream(countingFirst(os), 16_384));
            buffered = countedOut;
        }
        reader = new FrameReader(in);
        // Extension frames are skipped unread unless an interceptor is to see them.
        reader.setDeliverUnknownFrames(frames != null);
        int maxBlock = maxHeaderBlock(maxHeaderListSize);
        reader.setMaxHeaderBlockSize(maxBlock);
        HeadRoom blocks = new HeadRoom(server, client::permit, FrameReader.DEFAULT_MAX_HEADER_BLOCK_SIZE);
        blockRoom = blocks;
        reader.setHeaderBlockGrowth(size -> {
            if (!blocks.grow(size)) throw Http2Exception.connectionError(ErrorCode.ENHANCE_YOUR_CALM, "no room for a field block");
        });
        decoder = new HpackDecoder();
        decoder.setMaxHeaderListSize(maxHeaderListSize);
        // Any string a block can carry (Huffman expands at most 8/5): an oversized field is then
        // caught by the header list limit, a stream error, rather than ending the connection.
        decoder.setMaxStringLength(clamped(2L * maxBlock));
        startWriting(buffered);
        long tick = tickMillis();
        ScheduledFuture<?> ticking = TIMERS.scheduleWithFixedDelay(this::tick, tick, tick, TimeUnit.MILLISECONDS);
        watchdog = ticking;
        // (Closed meanwhile, before there was one to cancel: it would keep the connection for good.)
        if (closing.get()) ticking.cancel(false);
        LOG.log(Level.DEBUG, logPrefix + "serving HTTP/2 (" + (target != null ? "ALPN h2" : "prior knowledge") + ")");
        try {
            int idle = server.idleTimeoutMillis();
            socket.setSoTimeout(idle > 0 ? idle : (int) options.settingsAckTimeout().toMillis());
            // The server's preface: SETTINGS (and a larger connection window), sent at once.
            // (Under settingsLock: a limitStreams meanwhile sends its SETTINGS after these.)
            settingsLock.lock();
            TrackedBytes.deferDrains();
            try {
                int limit = streamLimit;
                Http2Settings ours = Http2Settings.builder()
                        .enablePush(false)
                        .enableConnectProtocol(true)
                        .maxConcurrentStreams(limit)
                        .initialWindowSize(options.initialWindowSize())
                        .maxHeaderListSize(maxHeaderListSize)
                        .build();
                int connectionIncrement = connectionWindow - Http2Settings.DEFAULT_INITIAL_WINDOW_SIZE;
                stateLock.lock();
                try {
                    if (connectionIncrement > 0) flow.onWindowUpdateSent(0, connectionIncrement);
                } finally {
                    stateLock.unlock();
                }
                settingsSent = 1;
                if (limit < options.maxConcurrentStreams()) limitLoweredBy = 1;
                writePreface(false, ours, connectionIncrement);
                advertisedLimit = limit;
            } finally {
                settingsLock.unlock();
                TrackedBytes.resumeDrains();
                afterWrite();
            }
            settingsSentNanos = nanoTime();
            prefaceWritten = true;
            if (client.goingAway()) {
                // Told to go away (a lifetime limit, the proxy's drain) before it could say so: an
                // intercepted session that starts after its connection's duration was up, say.
                goAway(ErrorCode.NO_ERROR, "server stopping");
            }

            reading = Thread.currentThread();
            reader.readClientPreface();
            Frame first = reader.readFrame();
            // (The preface and the client's SETTINGS are the connection's.)
            countRead(null);
            if (!(first instanceof Frame.Settings settings) || settings.ack()) {
                throw Http2Exception.connectionError(ErrorCode.PROTOCOL_ERROR,
                        "the client preface must be followed by SETTINGS");
            }
            // From now on the timer watches for idleness; reads wait for as long as streams need.
            socket.setSoTimeout(0);
            lastFrameNanos = System.nanoTime();
            onFrame(settings);
            readFrames();
            clientEnded();
            udpFlowsEnded();
            finishAnswers();
        } catch (Http2Exception e) {
            LOG.log(Level.DEBUG, logPrefix + "HTTP/2 " + e.getMessage());
            closingItself(); // (for the client's error, but the client would have gone on)
            // Before the draining, which may wait for the client.
            udpFlowsEnded();
            goAway(e.errorCode(), e.getMessage());
            // (GOAWAY is written meanwhile, however full both directions were.)
            drainInput();
        } catch (SocketTimeoutException e) {
            LOG.log(Level.DEBUG, logPrefix + "no HTTP/2 preface from the client in time");
        } catch (IOException e) {
            clientEnded();
            if (!closed) LOG.log(Level.DEBUG, logPrefix + "HTTP/2 connection failed: " + e);
        } finally {
            // (What no frame took: a frame cut short or that failed to decode, and what was drained.)
            countRead(null);
            udpFlowsEnded();
            long until = lastWriteDeadline;
            if (until == 0) awaitHanded();
            else awaitHanded(until - System.nanoTime());
            reading = null;
            closed();
        }
    }

    /** A test hook: told the stream of each frame read once it has been acted on. */
    static volatile java.util.function.IntConsumer dispatched = id -> {};

    private void readFrames() throws IOException {
        while (true) {
            Frame frame;
            // (What the frame before took is not held any more, or was charged to its stream.)
            blockRoom.done();
            try {
                frame = reader.readFrame();
            } catch (Http2Exception e) {
                stats.rxMessagingError.inc();
                // (A frame that failed to decode is the connection's.)
                countRead(null);
                if (e.isConnectionError()) throw e;
                resetStream(e.streamId(), e.errorCode(), e);
                checkFlood();
                continue;
            }
            if (frame == null) {
                LOG.log(Level.DEBUG, logPrefix + "client closed the HTTP/2 connection");
                return;
            }
            lastFrameNanos = System.nanoTime();
            // Counted before it is acted on, which may end its stream's exchange, or answer it (a
            // PING's ACK): a stream's frame for the stream as it is before; HEADERS that open one
            // for it as it opens, before its exchange starts (streamFlow).
            countRead(frame);
            try {
                onFrame(frame);
                if (Tls.TEST_HOOKS) dispatched.accept(frame.streamId());
            } catch (Http2Exception e) {
                if (e.errorCode() != ErrorCode.ENHANCE_YOUR_CALM) stats.rxMessagingError.inc();
                // (Counted before the RST_STREAM or GOAWAY that answers them.)
                if (tracked != null) openingIsTheConnections();
                if (e.isConnectionError()) throw e;
                resetStream(e.streamId(), e.errorCode(), e);
            } finally {
                // (HEADERS that opened no stream are the connection's.)
                openingIsTheConnections();
            }
            checkFlood();
        }
    }

    /**
     * The account of the stream whose bytes {@code frame} are, if it is open: a DATA, HEADERS (with
     * its CONTINUATIONs) or RST_STREAM frame on a stream. Other frames (SETTINGS, PING, GOAWAY,
     * WINDOW_UPDATE, PRIORITY, extension frames) and those of streams not open are the connection's.
     */
    private TrackedBytes.Account accountOf(Frame frame) {
        if (tracked == null || frame == null || frame.streamId() == 0
                || !(frame instanceof Frame.Data || frame instanceof Frame.Headers || frame instanceof Frame.RstStream)) {
            return null;
        }
        Http2StreamChannel s;
        stateLock.lock();
        try {
            s = streams.get(frame.streamId());
        } finally {
            stateLock.unlock();
        }
        return s == null ? null : s.flowContext().trackedBytes();
    }

    /**
     * The bytes of the HEADERS frame being acted on that may open a stream, for the stream it
     * opens ({@link #streamFlow}); read by the reading thread only.
     */
    private long opening;

    /**
     * Counts the bytes read since the last count for the trackers, before {@code frame} is acted
     * on: its own for its stream if it is open, or, HEADERS of no open stream, for the stream they
     * open ({@link #opening}); the rest (frames skipped before it, the preface) for the connection;
     * all of them the connection's without a frame. Reports them, on the reading thread, with no
     * lock held.
     */
    private void countRead(Frame frame) {
        if (tracked == null) return;
        long n = countedIn.take();
        long own = frame == null ? 0 : Math.min(n, reader.lastFrameBytes());
        TrackedBytes.Account account = accountOf(frame);
        if (account != null) {
            account.count(true, own);
        } else if (frame instanceof Frame.Headers && frame.streamId() != 0) {
            opening = own;
        } else {
            own = 0;
        }
        tracked.connection(true, n - own);
        // (Reported now, by the reader: before anything it writes in answer.)
        tracked.drain();
    }

    @Override
    void written(Stream s) {
        if (tracked == null) return;
        long n = countedOut.take();
        TrackedBytes.Account account = s instanceof Http2StreamChannel c ? c.flowContext().trackedBytes() : null;
        if (account != null) {
            account.sending(n);
        } else {
            tracked.connection(false, n);
        }
    }

    @Override
    void afterWrite() {
        if (tracked != null) tracked.drain();
    }

    /**
     * The HEADERS being acted on opened no stream: their bytes are the connection's, counted and
     * reported now, before whoever writes the answer reports that.
     */
    private void openingIsTheConnections() {
        if (opening > 0) {
            tracked.connection(true, opening);
            opening = 0;
            tracked.drain();
        }
    }

    /** A stream's flow, with its account of bytes when there are trackers. */
    private ClientFlowContext streamFlow(int id) {
        ClientFlowContext f = client.streamOpened(new ClientFlowContext(connectionFlow, id));
        if (tracked != null) {
            TrackedBytes.Account account = tracked.account(f);
            // (The HEADERS that open it, counted before its exchange starts.)
            account.count(true, opening);
            opening = 0;
            f.trackedBytes(account);
        }
        return f;
    }

    private void onFrame(Frame frame) throws IOException {
        countReceived(frame);
        if (frames != null && !(frame instanceof Frame.Headers) && !ofAgent(frame.streamId())) {
            intercepted(frame);
            return;
        }
        switch (frame) {
            case Frame.Headers h -> onHeaders(h);
            case Frame.Data d -> onData(d.streamId(), d.flowControlledLength(), d.data(), d.endStream());
            case Frame.Settings s -> onSettings(s);
            case Frame.Ping p -> answerPing(p);
            case Frame.WindowUpdate w -> onWindowUpdate(w);
            case Frame.RstStream r -> onRstStream(r);
            case Frame.GoAway g -> onGoAway(g);
            case Frame.Priority p -> {
                // deprecated; ignored
            }
            case Frame.PushPromise p ->
                    throw Http2Exception.connectionError(ErrorCode.PROTOCOL_ERROR, "a client sent PUSH_PROMISE");
            case Frame.Continuation c -> throw Http2Exception.connectionError(ErrorCode.PROTOCOL_ERROR, "stray CONTINUATION");
            case Frame.Unknown u -> {
                // Extension frames are ignored (RFC 9113 section 5.5).
            }
        }
    }

    /** Counts a frame against the rate limits, as it arrived (before any interceptor sees it). */
    private void countReceived(Frame frame) throws Http2Exception {
        switch (frame) {
            case Frame.Settings s -> count(SETTINGS);
            case Frame.Ping p -> countUnearned(PING, PINGS_PER_DATA);
            case Frame.WindowUpdate w -> countUnearned(WINDOW_UPDATE, UPDATES_PER_DATA);
            case Frame.RstStream r -> {
                if (!client.agentTunnel()) countUnearned(RESET); // (as countUsers)
            }
            case Frame.Priority p -> countUnearned(PRIORITY);
            case Frame.Data d -> {
                if (d.data().length == 0 && !d.endStream()) count(EMPTY_FRAME);
            }
            default -> {}
        }
    }

    /**
     * {@link #onFrame} with a frame interceptor: the interceptor sees the frame and the proxy acts on
     * what it returns (frames that are read-only are acted on as they arrived). DATA is counted
     * against the windows at its size on the wire, by the first DATA acted on in its place, or on
     * its own if there is none.
     */
    private void intercepted(Frame frame) throws IOException {
        switch (frame) {
            case Frame.Headers h -> onHeaders(h); // (which shows them itself, decoded)
            case Frame.Data d -> {
                int id = d.streamId();
                int wire = d.flowControlledLength();
                List<Http2Frame> acted;
                try {
                    acted = received(Http2Frames.toPublic(d));
                } catch (Http2Exception e) {
                    // (The connection's window goes back, for its other streams.)
                    onData(id, wire, EMPTY, false);
                    throw e;
                }
                for (Http2Frame f : acted) {
                    if (f instanceof Http2Frame.Data x) {
                        onData(id, wire, x.data(), x.endStream());
                        wire = 0;
                    } else if (f instanceof Http2Frame.Headers x) {
                        if (wire > 0) onData(id, wire, EMPTY, false);
                        wire = 0;
                        onHeaders(id, x.endStream(), null, Http2Frames.codecFields(x.fields()), null, false);
                    }
                }
                if (wire > 0) onData(id, wire, EMPTY, false);
            }
            case Frame.Settings s -> {
                for (Http2Frame f : received(Http2Frames.toPublic(s))) {
                    if (f instanceof Http2Frame.Settings x) onSettings((Frame.Settings) Http2Frames.toCodec(x));
                }
            }
            case Frame.RstStream r -> {
                for (Http2Frame f : received(Http2Frames.toPublic(r))) {
                    if (f instanceof Http2Frame.RstStream x) onRstStream((Frame.RstStream) Http2Frames.toCodec(x));
                }
            }
            case Frame.GoAway g -> {
                for (Http2Frame f : received(Http2Frames.toPublic(g))) {
                    if (f instanceof Http2Frame.GoAway x) onGoAway((Frame.GoAway) Http2Frames.toCodec(x));
                }
            }
            case Frame.Ping p -> {
                received(Http2Frames.toPublic(p));
                answerPing(p);
            }
            case Frame.WindowUpdate w -> {
                received(Http2Frames.toPublic(w));
                onWindowUpdate(w);
            }
            case Frame.Priority p -> received(Http2Frames.toPublic(p)); // then ignored, edited or not
            case Frame.Unknown u -> received(Http2Frames.toPublic(u)); // then ignored, edited or not
            case Frame.PushPromise p ->
                    throw Http2Exception.connectionError(ErrorCode.PROTOCOL_ERROR, "a client sent PUSH_PROMISE");
            case Frame.Continuation c -> throw Http2Exception.connectionError(ErrorCode.PROTOCOL_ERROR, "stray CONTINUATION");
        }
    }

    /**
     * {@link #count}s a frame of a kind that answers DATA too, but only if no DATA sent accounts for
     * it, at {@code perData} for each: such frames come at the rate a client downloads. What a long
     * download earned is kept up to the limit, so that a flood after it is at most twice as long as
     * one without.
     */
    private void countUnearned(int kind, int perData) throws Http2Exception {
        long sent = dataFramesSent;
        earn(kind, perData * (sent - earnedFrom[kind]));
        earnedFrom[kind] = sent;
        countUnearned(kind);
    }

    /** Accounts for {@code n} more frames of {@code kind}; at most the limit is kept for later. */
    private void earn(int kind, long n) {
        earned[kind] = Math.min(limits[kind], earned[kind] + n);
    }

    /** {@link #count}s a frame of {@code kind} if nothing accounts for it. */
    private void countUnearned(int kind) throws Http2Exception {
        rollRateWindow();
        if (earned[kind] > 0) earned[kind]--;
        else countInWindow(kind == PRIORITY ? RESET : kind);
    }

    /** Begins a new rate window if the last is over: with every frame of a limited kind, counted or not. */
    private void rollRateWindow() {
        long now = rateClock.getAsLong();
        if (now - rateWindowStart > rateWindowNanos) {
            Arrays.fill(counts, 0);
            rateWindowStart = now;
        }
    }

    /** Counts a frame against its rate limit; over it, the connection ends with ENHANCE_YOUR_CALM. */
    private void count(int kind) throws Http2Exception {
        rollRateWindow();
        countInWindow(kind);
    }

    /** {@link #count}s a frame for which {@link #rollRateWindow} has run: once a frame, or two readings of the clock differ. */
    private void countInWindow(int kind) throws Http2Exception {
        if (counts[kind]++ >= limits[kind]) {
            flooded(kind).inc();
            throw Http2Exception.connectionError(ErrorCode.ENHANCE_YOUR_CALM, KINDS[kind] + " flood: more than "
                    + limits[kind] + " in " + options.rateWindow().toMillis() + " ms");
        }
    }

    /**
     * {@link #count}s a frame that a client's own users cause, but not on an agent's tunnel ({@link
     * ClientConnection#agentTunnel}), which all the relay's users share, each within the relay's
     * limits. There {@code maxConcurrentStreams} bounds the work: a cancelled stream keeps its
     * place until the agent has finished its exchange ({@link #finishStream}).
     */
    private void countUsers(int kind) throws Http2Exception {
        if (!client.agentTunnel()) count(kind);
    }

    /** The stat of a flood of {@code kind}: PINGs and SETTINGS each need an answer, as Envoy's outbound control frames. */
    private org.microproxy.stats.Counter flooded(int kind) {
        return switch (kind) {
            case PING, SETTINGS -> stats.outboundControlFlood;
            case RESET -> stats.priorityFramesFlood;
            case WINDOW_UPDATE -> stats.windowUpdateFramesFlood;
            case EMPTY_FRAME -> stats.emptyFramesFlood;
            default -> stats.rapidResetFlood;
        };
    }

    private static Http2Exception idleStream(String frame, int id) {
        return Http2Exception.connectionError(ErrorCode.PROTOCOL_ERROR, frame + " on idle stream " + id);
    }

    /** A frame on a stream both sides ended (RFC 9113 section 5.1): a connection error. */
    private static Http2Exception closedStream(String frame, int id) {
        return Http2Exception.connectionError(ErrorCode.STREAM_CLOSED, frame + " on closed stream " + id);
    }

    // ---------------------------------------------------------------------------------------
    // Frames
    // ---------------------------------------------------------------------------------------

    private void onHeaders(Frame.Headers h) throws IOException {
        int id = h.streamId();
        if ((id & 1) == 0) {
            throw Http2Exception.connectionError(ErrorCode.PROTOCOL_ERROR, "HEADERS on even stream " + id);
        }
        // The block is decoded first, whatever becomes of the stream, to keep HPACK in step.
        List<HeaderField> fields = null;
        HeaderListSizeException tooLarge = null;
        try {
            fields = decoder.decode(id, h.fieldBlock());
        } catch (HeaderListSizeException e) {
            tooLarge = e;
            stats.headerOverflow.inc();
        }
        // (An agent's request for a tunnel is shown to no interceptor: it has the agent's credentials.)
        boolean tunnel = tunnelsTake(id, fields, tooLarge);
        if (frames == null || tooLarge != null || tunnel || ofAgent(id)) {
            onHeaders(id, h.endStream(), h.priority(), fields, tooLarge, tunnel);
            return;
        }
        Frame.PrioritySpec priority = h.priority();
        List<Http2Frame> acted;
        try {
            acted = received(new Http2Frame.Headers(id, Http2Frames.fields(fields), h.endStream()));
        } catch (Http2Exception e) {
            // (The client opened the stream, whatever became of it: its next frames are late ones.)
            stateLock.lock();
            try {
                if (id > lastStreamId) lastStreamId = id;
            } finally {
                stateLock.unlock();
            }
            throw e;
        }
        for (Http2Frame f : acted) {
            if (f instanceof Http2Frame.Headers x) {
                onHeaders(id, x.endStream(), priority, Http2Frames.codecFields(x.fields()), null, false);
                priority = null;
            }
        }
    }

    /**
     * A HEADERS frame on stream {@code id}, its block decoded ({@code tooLarge} if it was over the
     * limit); {@code tunnel} when it is an agent's request ({@link #tunnelsTake}).
     */
    private void onHeaders(int id, boolean endStream, Frame.PrioritySpec priority, List<HeaderField> fields,
            HeaderListSizeException tooLarge, boolean tunnel) throws IOException {
        Http2StreamChannel existing;
        boolean recent;
        boolean afterReset;
        int last;
        stateLock.lock();
        try {
            existing = streams.get(id);
            recent = recentlyClosed.containsKey(id);
            afterReset = answerAfterReset(id);
            last = lastStreamId;
            if (existing == null && id > last) lastStreamId = id;
        } finally {
            stateLock.unlock();
        }
        if (afterReset) {
            // (The HEADERS answered are the connection's, counted before the RST_STREAM.)
            if (tracked != null) openingIsTheConnections();
            writeReset(null, id, ErrorCode.STREAM_CLOSED);
            return;
        }
        if (priority != null && priority.streamDependency() == id && (existing != null || id > last)) {
            // (Checked here, not by the reader, which leaves decoding the block to the caller.)
            throw Http2Exception.streamError(id, ErrorCode.PROTOCOL_ERROR, "stream depends on itself");
        }
        if (existing != null) {
            onTrailers(existing, endStream, fields, tooLarge);
            return;
        }
        if (id > last) {
            earn(PRIORITY, PRIORITIES_PER_STREAM);
            earn(RESET, RESETS_PER_STREAM);
        } else {
            stats.headersCbNoStream.inc();
            // (An agent's relay sends the rest of a stream closed here until it knows. It may have had any
            // number closed since: its users cancel as they like.)
            if (recent || client.agentTunnel()) return;
            throw closedStream("HEADERS", id);
        }
        // A head over the size limit or max_headers_count is answered 431 (below, once the stream
        // may open); its block was decoded all the same, so HPACK stays in step.
        int maxHeadersCount = server.limits(2).maxHeadersCount();
        String refusal = tooLarge != null ? HttpCodec.headersTooLargeDetails(2)
                : HttpCodec.tooManyFields(fields, HeaderField::name, maxHeadersCount)
                ? HttpCodec.tooManyHeadersDetails(2) : null;
        // (A relay that stops still needs its inverting-proxy agents' calls: their port ends them.)
        boolean stopping = server.isStopping() && !client.onInvertingProxyPort();
        if (goingAway() || stopping) {
            // (The HEADERS refused are counted before their RST_STREAM.)
            if (tracked != null) openingIsTheConnections();
            resetStream(id, ErrorCode.REFUSED_STREAM, null);
            if (stopping) stopGracefully();
            return;
        }
        int limit = streamLimit;
        if (activeStreams >= limit) {
            // Refused streams cost as much as reset ones: count them alike; but not those the
            // client may have sent before it read the SETTINGS that lowered the limit.
            // (An agent's relay takes a cancelled stream's place for free before it is.)
            if (limit >= options.maxConcurrentStreams()) countUsers(RAPID_RESET);
            else if (settingsAcked >= limitLoweredBy) count(RAPID_RESET);
            LOG.log(Level.DEBUG, logPrefix + "refusing stream " + id + ": " + activeStreams + " streams open");
            if (tracked != null) openingIsTheConnections();
            resetStream(id, ErrorCode.REFUSED_STREAM, null);
            return;
        }
        if (tunnel) {
            openTunnelStream(id, refusal != null ? null : Http2Headers.toRequest(id, fields), endStream);
            return;
        }
        long cost = StreamCharge.of(size(fields)) + (endStream ? 0 : StreamCharge.BODY);
        if (refusal != null) {
            LOG.log(Level.DEBUG, logPrefix + "431 for stream " + id + ": "
                    + (tooLarge != null ? tooLarge.getMessage() : "more than " + maxHeadersCount + " header fields"));
            if (tooLarge == null) server.stats.http.rqTooManyHeaders.inc();
            // The answer has a body only when the method is known (not for a head over the size
            // limit) and is not HEAD (RFC 9110 section 9.3.2).
            refuseStream(id, endStream, refusal,
                    fields != null && fields.stream().noneMatch(f -> f.name().equals(":method") && f.value().equals("HEAD")));
            return;
        }
        // (Charged before it is made a request, which joins what repeated: a small block may stand for many fields.)
        if (!room(id, cost)) return;
        HttpRequest request;
        RequestHeaders head;
        boolean proxyRequest;
        try {
            head = Http2Headers.toRequest(id, fields);
            // A head that ends the stream has no content: a content-length above zero is malformed (RFC
            // 9113 section 8.1.1), as it is when DATA or trailers end a stream short.
            if (endStream && !head.isConnect()) Http2Headers.checkContentLength(id, head.contentLength(), 0, true);
            if ("websocket".equals(head.protocol()) && (!("http".equals(head.scheme()) || "https".equals(head.scheme()))
                    || !head.path().startsWith("/"))) {
                throw Http2Exception.streamError(id, ErrorCode.PROTOCOL_ERROR, "invalid WebSocket scheme or path");
            }
            // A request for http:// in an intercepted TLS session is a proxy request: the client takes
            // the intercepted server for its HTTPS proxy, and asks it for a plain-HTTP URI, which goes
            // there in absolute-form (ClientConnection's proxy requests).
            proxyRequest = target != null && !head.isConnect() && "http".equalsIgnoreCase(head.scheme());
            request = toHttp1(id, head, endStream, target == null || proxyRequest);
        } catch (Http2Exception | RuntimeException e) {
            stateLock.lock();
            try {
                charge.remove(cost);
            } finally {
                stateLock.unlock();
            }
            throw e;
        }
        Http2StreamChannel stream = new Http2StreamChannel(this, id, streamFlow(id),
                request, head.isConnect() ? -1 : head.contentLength(), endStream, head.protocol(), head.scheme());
        stateLock.lock();
        try {
            stream.charged = cost;
            stream.bodyCharged = !endStream;
            stream.tunnel = head.isConnect();
            streams.put(id, stream);
            flow.addStream(id);
            activeStreams = streams.size();
        } finally {
            stateLock.unlock();
        }
        stats.streamsActive.inc();
        // (Closed meanwhile, by another thread: it did not see this one.)
        if (closing.get()) endStreams();
        // A plain CONNECT names the target of a tunnel, not this session's authority: the client
        // takes the intercepted server for its HTTPS proxy (ClientConnection.forwardConnect).
        boolean misdirected = !(head.isConnect() && head.protocol() == null) && !proxyRequest
                && misdirected(head.authority());
        stream.flowContext().startExchange();
        try {
            Thread.ofVirtual().name(server.name + "-h2-" + connectionFlow.getConnectionId() + "-" + id)
                    .start(() -> {
                        try {
                            runStream(stream, misdirected);
                        } finally {
                            // (Nothing the stream's thread counted is left for a later drain on it.)
                            if (tracked != null) TrackedBytes.drainThread();
                        }
                    });
        } catch (RuntimeException | OutOfMemoryError e) {
            finishStream(stream);
            throw e;
        }
        if (server.drainClose()) {
            // Draining: this stream is served, and GOAWAY names it the last one.
            client.drain();
        }
        int maxRequests = client.maxRequestsPerConnection(2);
        if (maxRequests > 0 && ++requests >= maxRequests) {
            // max_requests_per_connection: this stream is served, and GOAWAY names it the last one,
            // sent before the next HEADERS is read.
            goAway(ErrorCode.NO_ERROR, "max_requests_per_connection");
            client.retire(ClientConnection.Retirement.MAX_REQUESTS);
        }
        if (!client.goingAway() && !client.agentTunnel()
                && server.overload.acts(org.microproxy.OverloadAction.DISABLE_HTTP_KEEPALIVE)) {
            // disable_http_keepalive: as max_requests_per_connection, this stream is the last one.
            // (Not on an agent's tunnel, the relay's only way here: ClientConnection.agentTunnel.)
            goAway(ErrorCode.NO_ERROR, "overload");
            client.retire(ClientConnection.Retirement.OVERLOAD);
        }
    }

    /** The bytes of {@code fields} as HTTP/2 counts them; 0 for none. */
    private static long size(List<HeaderField> fields) {
        long n = 0;
        if (fields != null) for (HeaderField f : fields) n += f.name().length() + f.value().length() + 32;
        return n;
    }

    /** {@return what the open streams are charged} For tests. */
    long charged() {
        stateLock.lock();
        try {
            return charge.used();
        } finally {
            stateLock.unlock();
        }
    }

    /**
     * {@code s}'s response is a long one, which is charged as a body is, once. Without room it goes on all the same: its
     * request may have been processed, and a client would send one refused again.
     */
    void longResponse(Http2StreamChannel s) {
        stateLock.lock();
        try {
            if (streams.get(s.id) != s) return;
            if (!s.bodyCharged) {
                if (!charge.add(StreamCharge.BODY)) return;
                s.charged += StreamCharge.BODY;
                s.bodyCharged = true;
            }
            s.longResponse = true;
        } finally {
            stateLock.unlock();
        }
    }

    /**
     * The end of {@code s}'s request has been read, and nothing of a body before it: what was taken for one goes back, unless
     * a long response needs it by now. Holds stateLock.
     */
    private void noBody(Http2StreamChannel s) {
        if (!s.bodyCharged || s.longResponse || s.tunnel) return;
        charge.remove(StreamCharge.BODY);
        s.charged -= StreamCharge.BODY;
        s.bodyCharged = false;
    }

    /**
     * Charges {@code cost} for stream {@code id}, which is about to open; without room for it the stream
     * is refused, which a client may send again.
     */
    private boolean room(int id, long cost) throws Http2Exception {
        stateLock.lock();
        try {
            if (charge.add(cost)) return true;
        } finally {
            stateLock.unlock();
        }
        // (No sign of a flood: neighbours behind the client's address may hold its share.)
        server.requestOverflowed(client.permit());
        if (tracked != null) openingIsTheConnections();
        resetStream(id, ErrorCode.REFUSED_STREAM, null);
        return false;
    }

    /**
     * A request passed authentication: the client may have the options' window for its bodies, once,
     * unless the memory for it is not there: then it goes on with HTTP/2's own.
     */
    void requestAccepted(Http2StreamChannel s) {
        int more;
        stateLock.lock();
        try {
            more = options.connectionWindowSize() - connectionWindow;
            if (more <= 0 || s.remoteClosed || s.reset || !client.permit().takeSpare(more)) return;
            flow.onWindowUpdateSent(0, more);
            connectionWindow += more;
        } catch (Http2Exception e) {
            return; // cannot happen: the window stays the options'
        } finally {
            stateLock.unlock();
        }
        try {
            sendWindowUpdates(null, 0, 0, more);
        } catch (IOException e) {
            // the connection is failing; its reader sees it too
        }
    }

    /**
     * Whether HEADERS ask the relay's tunnels for one: an extended {@code CONNECT} with {@link
     * TunnelHandshake#PROTOCOL} on a listener that takes agents, or any request on the tunnel port;
     * not trailers. {@code fields} are null for a section over the size limit, {@code tooLarge}.
     */
    private boolean tunnelsTake(int id, List<HeaderField> fields, HeaderListSizeException tooLarge) {
        if (client.tunnels() == null) return false;
        if (!client.onTunnelPort() && !(tooLarge != null ? TunnelHandshake.PROTOCOL.equals(tooLarge.protocol())
                : fields.stream().anyMatch(f -> f.name().equals(":protocol") && f.value().equals(TunnelHandshake.PROTOCOL)))) {
            return false;
        }
        stateLock.lock();
        try {
            if (id <= lastStreamId) return false;
            if (frames != null) agentIds.put(id, true);
            return true;
        } finally {
            stateLock.unlock();
        }
    }

    /**
     * Opens stream {@code id} for an agent that asks for a tunnel ({@link TunnelListener#acceptStream}),
     * on a thread of its own, which it has until the tunnel ends. Nothing of the proxy's sees the
     * request (no exchange starts: no filter, tracker, tracer, authenticator or access log), as an
     * HTTP/1.1 upgrade ({@link ClientConnection#tunnelUpgrade}): not its frames, and its bytes are
     * the connection's.
     *
     * @param asked the request, or null for one over the limits on headers, which is refused with {@code 431}
     */
    private void openTunnelStream(int id, RequestHeaders asked, boolean endStream) throws Http2Exception {
        TunnelListener tunnels = client.tunnels();
        HttpHeaders headers = new HttpHeaders();
        RequestHeaders head = asked != null ? asked
                : new RequestHeaders("CONNECT", null, null, null, List.of(), -1, null);
        try {
            if (head.authority() != null && head.get("host") == null) headers.add(HttpHeaderNames.HOST, head.authority());
            for (HeaderField f : head.fields()) headers.add(f.name(), f.value());
        } catch (IllegalArgumentException e) {
            throw Http2Exception.streamError(id, ErrorCode.PROTOCOL_ERROR, "malformed message");
        }
        // (A stand-in for the request, which nothing reads; logs show none.)
        Http2StreamChannel stream = new Http2StreamChannel(this, id, new ClientFlowContext(connectionFlow, id),
                new DefaultHttpRequest(HttpVersion.HTTP_2_0, HttpMethod.CONNECT, "/"), -1, endStream, head.protocol(),
                head.scheme());
        stream.agents = true;
        stateLock.lock();
        try {
            streams.put(id, stream);
            flow.addStream(id);
            activeStreams = streams.size();
        } finally {
            stateLock.unlock();
        }
        stats.streamsActive.inc();
        // (Closed meanwhile, by another thread: it did not see this one.)
        if (closing.get()) endStreams();
        try {
            Thread.ofVirtual().name(server.name + "-h2-" + connectionFlow.getConnectionId() + "-" + id)
                    .start(() -> {
                        try {
                            if (tunnels.acceptStream(stream, head.path(), headers, client, asked == null)) refusedTunnel();
                        } catch (RuntimeException e) {
                            LOG.log(Level.WARNING, stream.logPrefix() + "unexpected error on stream", e);
                        } finally {
                            finishStream(stream);
                            if (tracked != null) TrackedBytes.drainThread();
                        }
                    });
        } catch (RuntimeException | OutOfMemoryError e) {
            finishStream(stream);
            throw e;
        }
        if (server.drainClose() && !client.agentsOnly()) client.drain();
    }

    /**
     * An agent on the connection was refused a tunnel for a failing of its own. A connection may
     * have as many such refusals as an address may have failed attempts; then it takes no new
     * streams, and closes once those open have finished.
     */
    private void refusedTunnel() {
        if (tunnelRefusals.incrementAndGet() < server.relay.maxUpgradeAttemptsPerAddress()) return;
        goAway(ErrorCode.ENHANCE_YOUR_CALM, "too many tunnels refused");
    }

    /**
     * Gives an accepted tunnel's stream a window as large as the connection's, and the connection
     * as much more, so that a tunnel whose bytes are not read (its agent does not let the relay
     * write, say) takes nothing from the other streams. At most {@link #MAX_WIDE_TUNNELS} tunnels
     * of a connection have that; those beyond keep the window every stream has. The credit comes
     * back as the tunnel's reader takes the bytes, as for any stream, and the connection's extra
     * window is taken back once the tunnel ends ({@link #windowDebt}).
     */
    void widen(Http2StreamChannel s) throws IOException {
        int window = Math.max(options.connectionWindowSize(), options.initialWindowSize());
        int streamCredit = window - options.initialWindowSize();
        int connectionCredit;
        stateLock.lock();
        try {
            s.widened = true;
            if (s.reset || s.remoteClosed || wideTunnels >= MAX_WIDE_TUNNELS) return;
            int owed = Math.min(windowDebt, window);
            long all = (long) options.connectionWindowSize() + (long) window * (wideTunnels + 1) + windowDebt - owed;
            if (all > Integer.MAX_VALUE) return;
            wideTunnels++;
            s.windowShare = window;
            windowDebt -= owed;
            connectionCredit = window - owed;
            if (streamCredit > 0) flow.onWindowUpdateSent(s.id, streamCredit);
            if (connectionCredit > 0) flow.onWindowUpdateSent(0, connectionCredit);
        } finally {
            stateLock.unlock();
        }
        sendWindowUpdates(s, s.id, streamCredit, connectionCredit);
    }

    /** {@return the streams open that carry an agent's tunnel, or were opened to ask for one (for tests)} */
    int agentStreams() {
        return count(s -> s.agents);
    }

    /** {@return the tunnels open whose window {@link #widen} saw to (for tests)} */
    int widened() {
        return count(s -> s.widened);
    }

    private int count(java.util.function.Predicate<Http2StreamChannel> of) {
        stateLock.lock();
        try {
            return (int) streams.values().stream().filter(of).count();
        } finally {
            stateLock.unlock();
        }
    }

    /** How many streams are open (for tests). */
    int openStreams() {
        stateLock.lock();
        try {
            return streams.size();
        } finally {
            stateLock.unlock();
        }
    }

    /** Whether the connection has streams open, and all of them are accepted tunnels. */
    boolean onlyTunnels() {
        stateLock.lock();
        try {
            return !streams.isEmpty() && streams.values().stream().allMatch(s -> s.agentTunnel);
        } finally {
            stateLock.unlock();
        }
    }

    /** A stream's HEADERS after the first: trailers, which end the request. */
    private void onTrailers(Http2StreamChannel s, boolean endStream, List<HeaderField> fields, HeaderListSizeException tooLarge)
            throws IOException {
        int id = s.id;
        stateLock.lock();
        try {
            if (s.remoteClosed && !s.reset) {
                // Closed both ways, though the stream's thread may not have finished it yet.
                if (s.localClosed) throw closedStream("HEADERS", id);
                throw Http2Exception.streamError(id, ErrorCode.STREAM_CLOSED, "HEADERS after END_STREAM");
            }
        } finally {
            stateLock.unlock();
        }
        if (tooLarge != null) throw tooLarge;
        if (!endStream) {
            throw Http2Exception.streamError(id, ErrorCode.PROTOCOL_ERROR, "trailers without END_STREAM");
        }
        // (Kept until the exchange is done, and charged for as long, as part of the stream's.)
        long cost = StreamCharge.ofFields(size(fields));
        boolean room;
        stateLock.lock();
        try {
            if (s.reset || streams.get(id) != s) return;
            room = charge.add(cost);
            if (room) s.charged += cost;
        } finally {
            stateLock.unlock();
        }
        if (!room) {
            server.requestOverflowed(client.permit());
            // (Not REFUSED_STREAM: the request went on.)
            throw Http2Exception.streamError(id, ErrorCode.ENHANCE_YOUR_CALM, "no room for the trailers");
        }
        List<HeaderField> valid = Http2Headers.validateTrailers(id, fields);
        if (valid.isEmpty()) countUsers(EMPTY_FRAME);
        HttpHeaders trailers = new HttpHeaders();
        for (HeaderField f : valid) trailers.add(f.name(), f.value());
        stateLock.lock();
        try {
            if (s.remoteClosed) {
                throw Http2Exception.streamError(id, ErrorCode.STREAM_CLOSED, "HEADERS after END_STREAM");
            }
            if (s.reset) return;
            Http2Headers.checkContentLength(id, s.declaredLength, s.received, true);
            stats.trailers.inc();
            s.trailers = trailers;
            s.remoteClosed = true;
            if (s.received == 0) noBody(s);
            udpFlowEnded(s);
            s.changed.signalAll();
        } finally {
            stateLock.unlock();
        }
    }

    /**
     * DATA on stream {@code id}: {@code length} bytes on the wire (with padding), counted against
     * the windows, and {@code data} for the stream. They differ by the padding, or when an
     * interceptor changed the data (and {@code length} is 0 for DATA it added).
     */
    private void onData(int id, int length, byte[] data, boolean endStream) throws IOException {
        int credit;
        int streamCredit = 0;
        boolean afterReset = false;
        stateLock.lock();
        try {
            if ((id & 1) == 0 || id > lastStreamId) throw idleStream("DATA", id);
            Http2StreamChannel s = streams.get(id);
            try {
                flow.onDataReceived(id, length);
            } catch (Http2Exception e) {
                // A stream's window was overrun: its data is dropped, the connection's credited back.
                if (!e.isConnectionError()) pendingConnectionCredit += length;
                throw e;
            }
            if (s == null || s.reset || s.remoteClosed) {
                pendingConnectionCredit += length;
                if (s != null && s.remoteClosed && !s.reset) {
                    if (s.localClosed) throw closedStream("DATA", id);
                    throw Http2Exception.streamError(id, ErrorCode.STREAM_CLOSED, "DATA after END_STREAM");
                }
                if (s == null && !recentlyClosed.containsKey(id) && !client.agentTunnel()) throw closedStream("DATA", id);
                afterReset = answerAfterReset(id);
            } else {
                try {
                    Http2Headers.checkContentLength(id, s.declaredLength, s.received + data.length, endStream);
                } catch (Http2Exception e) {
                    // Malformed: the stream is reset and this frame dropped, its credit given back.
                    pendingConnectionCredit += length;
                    throw e;
                }
                // Padding is never read: it is credited back now. So is what an interceptor removed,
                // and what it added (negative) is taken from the credit the stream's reads give back.
                int unread = length - data.length;
                pendingConnectionCredit += unread;
                s.unacked += unread;
                s.received += data.length;
                s.dataCame = true;
                if (data.length > 0) {
                    s.inbound.addLast(data);
                    s.buffered += data.length;
                }
                if (endStream) {
                    s.remoteClosed = true;
                    if (s.received == 0) noBody(s);
                    // The client's END_STREAM ends a CONNECT-UDP flow (RFC 9298 section 3).
                    udpFlowEnded(s);
                }
                s.changed.signalAll();
                // Bytes the stream will not read are credited back without waiting for its reads,
                // which may never come (when an interceptor emptied its DATA, say).
                if (!s.remoteClosed && s.unacked >= options.initialWindowSize() / 2) {
                    streamCredit = s.unacked;
                    s.unacked = 0;
                    flow.onWindowUpdateSent(id, streamCredit);
                }
            }
            credit = takeConnectionCredit();
        } finally {
            stateLock.unlock();
        }
        sendWindowUpdates(null, id, streamCredit, credit);
        if (afterReset) writeReset(null, id, ErrorCode.STREAM_CLOSED);
    }

    /**
     * Whether a frame on stream {@code id} must be answered with RST_STREAM STREAM_CLOSED: the
     * client reset the stream and then sent more (RFC 9113 section 5.1). Answered once per stream;
     * frames on streams the proxy reset are ignored. Holds stateLock.
     */
    private boolean answerAfterReset(int id) {
        Integer how = recentlyClosed.get(id);
        if (how == null || how != RESET_BY_CLIENT) return false;
        recentlyClosed.put(id, ANSWERED);
        return true;
    }

    private void onSettings(Frame.Settings settings) throws IOException {
        if (settings.ack()) {
            // (The reading thread alone writes settingsAcked.)
            long acked = settingsAcked + 1;
            settingsAcked = acked;
            if (acked >= settingsSent) settingsSentNanos = 0;
            return;
        }
        applySettings(settings);
    }

    private void onWindowUpdate(Frame.WindowUpdate update) throws IOException {
        int id = update.streamId();
        stateLock.lock();
        try {
            if (id != 0 && ((id & 1) == 0 || id > lastStreamId)) throw idleStream("WINDOW_UPDATE", id);
            flow.onWindowUpdateReceived(id, update.increment());
            windowOpened.signalAll();
        } finally {
            stateLock.unlock();
        }
    }

    private void onRstStream(Frame.RstStream rst) throws IOException {
        stats.rxReset.inc();
        int id = rst.streamId();
        Http2StreamChannel s;
        boolean early = false;
        boolean rapid = false;
        ServerConnection serverConnection = null;
        stateLock.lock();
        try {
            if ((id & 1) == 0 || id > lastStreamId) throw idleStream("RST_STREAM", id);
            s = streams.get(id);
            recentlyClosed.putIfAbsent(id, s == null || !s.reset ? RESET_BY_CLIENT : CLOSED_HERE);
            // A reset is how a client ends a CONNECT-UDP flow: its places go back before the next frame is read.
            if (s != null) udpFlowEnded(s);
            if (s != null && !s.reset) {
                // Resetting an open tunnel is how a client ends it: not a rapid reset.
                early = !s.responseEnded && !s.tunnelOpen;
                // (The client may have read END_STREAM before the stream's thread says that it was sent.)
                rapid = early && !s.localClosed;
                // (Not if the proxy has begun to close the connection: then that ended the stream.)
                if (s.endedBy.by(EndedBy.Side.PEER) == EndedBy.Side.PEER && early) {
                    s.flowContext().addResponseFlag(org.microproxy.ResponseFlag.DOWNSTREAM_REMOTE_RESET);
                    s.flowContext().defaultResponseCodeDetails("downstream_remote_reset");
                }
                s.markReset(new IOException("stream " + id + " reset by the client (" + rst.error() + ")"), EndedBy.Side.PEER);
                s.rstWritten = true;
                serverConnection = s.cancelServer();
                windowOpened.signalAll();
            }
        } finally {
            stateLock.unlock();
        }
        if (s != null && early) {
            LOG.log(Level.DEBUG, s.logPrefix() + "client reset the stream (" + rst.error() + ")");
        }
        // The exchange stops waiting on its server, whose connection is in an unknown state.
        if (serverConnection != null) serverConnection.closeAside();
        if (s != null) s.waits.end();
        if (rapid) countUsers(RAPID_RESET);
    }

    private void onGoAway(Frame.GoAway goAway) {
        stats.goawayReceived.inc();
        LOG.log(Level.DEBUG, logPrefix + "client sent GOAWAY (" + goAway.error() + ")");
        boolean idle;
        stateLock.lock();
        try {
            peerGoingAway = true;
            idle = streams.isEmpty();
        } finally {
            stateLock.unlock();
        }
        if (idle) goAway(ErrorCode.NO_ERROR, "");
    }

    // ---------------------------------------------------------------------------------------
    // Streams
    // ---------------------------------------------------------------------------------------

    /**
     * The HTTP/1-style request the exchange logic handles for a stream's request head: origin-form
     * on an intercepted session, absolute-form ({@code :scheme} and {@code :authority}) for a
     * forward proxy (or a proxy request in an intercepted session), as an HTTP/1 client would send
     * it. An extended {@code CONNECT} for a WebSocket or CONNECT-UDP becomes the HTTP/1.1 upgrade
     * ({@code GET} with {@code Upgrade}).
     */
    private static HttpRequest toHttp1(int id, RequestHeaders head, boolean endStream, boolean forwardProxy)
            throws Http2Exception {
        HttpMethod method;
        try {
            method = HttpMethod.valueOf(head.method());
        } catch (IllegalArgumentException e) {
            throw Http2Exception.streamError(id, ErrorCode.PROTOCOL_ERROR, "invalid :method " + head.method());
        }
        HttpHeaders headers = new HttpHeaders();
        try {
            if (head.authority() != null && head.get("host") == null) {
                headers.add(HttpHeaderNames.HOST, head.authority());
            }
            for (HeaderField f : head.fields()) {
                headers.add(f.name(), f.value());
            }
        } catch (IllegalArgumentException e) {
            // Something the codec let through that HTTP/1 cannot carry: this stream's fault, not the connection's.
            throw Http2Exception.streamError(id, ErrorCode.PROTOCOL_ERROR, "malformed message: " + e.getMessage());
        }
        if (head.contentLength() >= 0 && !head.isConnect()) {
            // One value, as the codec read it (a repeated or list value was checked to agree): what the
            // HTTP/1.1 server reads must be what the proxy counted.
            headers.set(HttpHeaderNames.CONTENT_LENGTH, head.contentLength());
        }
        boolean webSocket = "websocket".equals(head.protocol());
        boolean connectUdp = ClientConnection.CONNECT_UDP.equals(head.protocol());
        if (!endStream && head.contentLength() < 0 && !head.isConnect()) {
            // A body of unknown length: chunked towards an HTTP/1.1 server.
            headers.set(HttpHeaderNames.TRANSFER_ENCODING, "chunked");
        }
        String uri = head.isConnect() && !webSocket && !connectUdp ? head.authority() : head.path();
        boolean httpScheme = "http".equalsIgnoreCase(head.scheme()) || "https".equalsIgnoreCase(head.scheme());
        if (forwardProxy && (!head.isConnect() || webSocket) && httpScheme && head.authority() != null
                && ProxyUtils.asksAServer(method, head.path())) {
            uri = head.scheme().toLowerCase(java.util.Locale.ROOT) + "://" + head.authority()
                    + (head.path().equals("*") ? "" : head.path());
        }
        if (webSocket || connectUdp) {
            // The HTTP/1.1 upgrade an HTTP/1.1 client would send: CONNECT-UDP's names its target by
            // its path (RFC 9298 section 3.2), which stays in origin-form, as over HTTP/3.
            method = HttpMethod.GET;
            headers.remove(HttpHeaderNames.CONTENT_LENGTH);
            headers.set(HttpHeaderNames.CONNECTION, "Upgrade");
            headers.set(HttpHeaderNames.UPGRADE, head.protocol());
            if (webSocket) headers.set("Sec-WebSocket-Key", WebSocketHandshake.key());
        }
        try {
            return new DefaultHttpRequest(HttpVersion.HTTP_2_0, method, uri, headers);
        } catch (IllegalArgumentException e) {
            throw Http2Exception.streamError(id, ErrorCode.PROTOCOL_ERROR, "malformed message: " + e.getMessage());
        }
    }

    /**
     * Whether a request names an authority other than the intercepted one. A client may reuse a
     * connection for any host its certificate covers (connection coalescing), but this session
     * reaches only the {@code CONNECT} target, so such requests get 421 and are retried on a
     * connection of their own (RFC 9110 section 15.5.20). So do extended {@code CONNECT}s
     * (WebSockets) for another authority.
     */
    private boolean misdirected(String authority) {
        if (authority == null || target == null) return false;
        // (One with an invalid port names no server: it is answered 400, as anywhere.)
        if (!ProxyUtils.validPort(authority)) return false;
        try {
            HostAndPort requested = HostAndPort.parse(authority, 443);
            return !requested.host().equalsIgnoreCase(target.host()) || requested.port() != target.port();
        } catch (IllegalArgumentException e) {
            return true;
        }
    }

    /**
     * Opens stream {@code id} only to answer it {@code 431}: its request head is over a header
     * limit, so it is not read and nothing is proxied. If the request goes on, the client is then
     * told to stop sending it ({@code RST_STREAM NO_ERROR}, as for any response ahead of its
     * request), and the stream's DATA are credited back. The answer has its text only {@code
     * withText}, and otherwise no content ({@code content-length: 0}).
     */
    private void refuseStream(int id, boolean endStream, String details, boolean withText) throws Http2Exception {
        long cost = StreamCharge.of(0);
        if (!room(id, cost)) return;
        // A stand-in for the request no one reads; the access log shows none.
        HttpRequest placeholder = new DefaultHttpRequest(HttpVersion.HTTP_1_1, HttpMethod.GET, "/");
        Http2StreamChannel stream = new Http2StreamChannel(this, id, streamFlow(id),
                placeholder, -1, endStream);
        stateLock.lock();
        try {
            stream.charged = cost;
            streams.put(id, stream);
            flow.addStream(id);
            activeStreams = streams.size();
        } finally {
            stateLock.unlock();
        }
        stats.streamsActive.inc();
        // (Closed meanwhile, by another thread: it did not see this one.)
        if (closing.get()) endStreams();
        stream.flowContext().startExchange();
        try {
            Thread.ofVirtual().name(server.name + "-h2-" + connectionFlow.getConnectionId() + "-" + id)
                    .start(() -> {
                        try {
                            runRefusedStream(stream, details, withText);
                        } finally {
                            if (tracked != null) TrackedBytes.drainThread();
                        }
                    });
        } catch (RuntimeException | OutOfMemoryError e) {
            finishStream(stream);
            throw e;
        }
    }

    private void runRefusedStream(Http2StreamChannel s, String details, boolean withText) {
        Throwable failure = null;
        try {
            FullHttpResponse response = ProxyUtils.createFullHttpResponse(HttpVersion.HTTP_1_1,
                    HttpResponseStatus.REQUEST_HEADER_FIELDS_TOO_LARGE, withText ? "Request Header Fields Too Large" : null);
            client.refusingStream(s.flowContext());
            s.flowContext().addResponseFlag(org.microproxy.ResponseFlag.DOWNSTREAM_PROTOCOL_ERROR);
            s.flowContext().setResponseCodeDetails(details);
            // (Its bytes are reported as they come from now on: what it read before what it answers.)
            s.flowContext().settleBytes();
            s.writeComplete(response, true);
            // (An agent's call is no flow, answered here or by its port.)
            if (!client.onInvertingProxyPort()) {
                client.recordAnswered(s.flowContext(), org.microproxy.FlowRecord.Kind.HTTP2, null, response);
            }
        } catch (IOException e) {
            failure = e;
            LOG.log(Level.DEBUG, s.logPrefix() + "stream failed: " + e);
        } catch (RuntimeException e) {
            failure = e;
            LOG.log(Level.WARNING, s.logPrefix() + "unexpected error on stream", e);
        } finally {
            boolean completed = s.responseEnded;
            finishStream(s);
            if (!completed && !client.onInvertingProxyPort()) {
                Throwable cause = failure != null ? failure : new IOException("stream " + s.id + " ended without a complete response");
                server.trackers.fire(t -> t.connectionExceptionCaught(s.flowContext(), cause));
            }
        }
    }

    private void runStream(Http2StreamChannel s, boolean misdirected) {
        Throwable failure = null;
        try {
            if (misdirected) {
                server.decisions.enter(s.flowContext(), server.live()).run(() -> server.hosts.mismatch(client.hostMismatchWhere(),
                        s.request.headers().get(HttpHeaderNames.HOST), String.valueOf(target), "421"));
                LOG.log(Level.DEBUG, s.logPrefix() + "421 for " + org.microproxy.extras.HttpLogger.loggedUrl(s.request.headers().get(HttpHeaderNames.HOST))
                        + ": this connection reaches " + target);
                FullHttpResponse response = ProxyUtils.createFullHttpResponse(HttpVersion.HTTP_1_1,
                        HttpResponseStatus.valueOf(421), "Misdirected Request");
                client.refusingStream(s.flowContext());
                s.flowContext().settleBytes();
                s.writeComplete(response, !ProxyUtils.isHEAD(s.request));
                s.flowContext().setResponseCodeDetails("misdirected_request");
                client.recordAnswered(s.flowContext(), org.microproxy.FlowRecord.Kind.HTTP2, s.request, response);
            } else {
                try (ClientWaits.Scope own = s.waits.enter()) {
                    client.handleStream(s, s.request);
                }
            }
        } catch (IOException e) {
            failure = e;
            LOG.log(Level.DEBUG, s.logPrefix() + "stream failed: " + e);
        } catch (RuntimeException e) {
            failure = e;
            LOG.log(Level.WARNING, s.logPrefix() + "unexpected error on stream", e);
        } finally {
            boolean completed = s.responseEnded;
            finishStream(s);
            if (!completed && !client.onInvertingProxyPort()) {
                // Trackers learn that this stream's exchange is over without a response.
                Throwable cause = failure != null ? failure : s.resetCause != null ? s.resetCause
                        : new IOException("stream " + s.id + " ended without a complete response");
                server.trackers.fire(t -> t.connectionExceptionCaught(s.flowContext(), cause));
            }
        }
    }

    /** The stream's thread is done: resets it if needed, forgets it and credits its unread data back. */
    private void finishStream(Http2StreamChannel s) {
        // (Its exchange's record, if any, ended its bytes already, but for a tunnel's or session's:
        // those after are the connection's.)
        s.flowContext().finishBytes();
        // The exchange normally relinquishes its origin. Exceptions in filters or a CONNECT
        // handshake must not leave a stream's socket alive until the whole client disconnects.
        ServerConnection dangling = s.cancelServer();
        if (dangling != null) dangling.close();
        ErrorCode code = null;
        int credit;
        boolean lastOne;
        stateLock.lock();
        try {
            if (!s.reset) {
                if (!s.responseEnded) {
                    code = ErrorCode.INTERNAL_ERROR;
                } else if (!s.remoteClosed) {
                    // The response is complete; the client need not send the rest of its request.
                    code = ErrorCode.NO_ERROR;
                }
                if (code != null) s.resetHere(new IOException("stream " + s.id + " ended"));
            }
            if (s.reset) recentlyClosed.putIfAbsent(s.id, CLOSED_HERE);
            if (streams.remove(s.id, s)) {
                charge.remove(s.charged);
                flow.removeStream(s.id);
                pendingConnectionCredit += (int) s.buffered;
                s.buffered = 0;
                s.inbound.clear();
                stats.streamsActive.dec();
                if (s.windowShare > 0) {
                    wideTunnels--;
                    windowDebt += s.windowShare;
                }
            }
            activeStreams = streams.size();
            lastStreamEndNanos = System.nanoTime();
            lastOne = streams.isEmpty() && (goAwaySent || peerGoingAway);
            credit = takeConnectionCredit();
            windowOpened.signalAll();
        } finally {
            stateLock.unlock();
        }
        if (code != null) writeReset(s, s.id, code);
        try {
            sendWindowUpdates(null, 0, 0, credit);
        } catch (IOException e) {
            // the connection is failing; its reader sees it too
        }
        if (lastOne) goAway(ErrorCode.NO_ERROR, "");
    }

    /** The exchange logic closed a stream: reset it unless both sides already ended it. */
    void closeStream(Http2StreamChannel s) {
        ErrorCode code = closing(s);
        if (code != null) writeReset(s, s.id, code);
    }

    /**
     * {@link #closeStream} for a deadline's timer: the stream is reset here and now (its waits and
     * writes fail), and its RST_STREAM written on a thread of its own, since the connection's
     * writer may be held for long by another stream's write.
     */
    void cutStream(Http2StreamChannel s) {
        ErrorCode code = closing(s);
        if (code != null) {
            Thread.ofVirtual().name(server.name + "-h2-cut-" + connectionFlow.getConnectionId() + "-" + s.id)
                    .start(() -> writeReset(s, s.id, code));
        }
    }

    /** Marks {@code s} reset, unless both sides already ended it; the code to tell the client, or null. */
    private ErrorCode closing(Http2StreamChannel s) {
        ErrorCode code;
        stateLock.lock();
        try {
            if (s.reset) return null;
            code = !s.responseEnded ? ErrorCode.CANCEL : !s.remoteClosed ? ErrorCode.NO_ERROR : null;
            if (code == null) return null;
            s.resetHere(new IOException("stream " + s.id + " closed"));
            recentlyClosed.putIfAbsent(s.id, CLOSED_HERE);
            windowOpened.signalAll();
        } finally {
            stateLock.unlock();
        }
        s.tellEnded();
        return code;
    }

    @Override
    void unjudged(Http2Exception e) {
        resetStream(e.streamId(), e.errorCode(), e);
    }

    /** Resets {@code s}, whose request nothing was done for, so that its client may send it again. */
    void refuse(Http2StreamChannel s) {
        resetStream(s.id, ErrorCode.REFUSED_STREAM, null);
    }

    /** Resets stream {@code id} for a stream error (or refuses it), telling its exchange. */
    private void resetStream(int id, ErrorCode code, IOException cause) {
        resetStream(id, null, code, cause, false);
    }

    /**
     * @param only the stream meant, if it is to be reset only while it is open: one that is over has been reset, or
     *     needs none; null to reset {@code id} whether or not there is a stream
     * @param leave whether the RST_STREAM is left to be written ({@link #leaveReset})
     */
    private void resetStream(int id, Http2StreamChannel only, ErrorCode code, IOException cause, boolean leave) {
        Http2StreamChannel s;
        ServerConnection serverConnection = null;
        stateLock.lock();
        try {
            s = streams.get(id);
            if (only != null && s != only) return;
            recentlyClosed.putIfAbsent(id, CLOSED_HERE);
            if (s != null) {
                // Already reset (by either side): no second RST_STREAM.
                if (s.reset) return;
                // A CONNECT-UDP flow's places go back before the client can read the reset.
                udpFlowEnded(s);
                s.resetHere(cause != null ? cause : new IOException("stream " + id + " reset: " + code));
                serverConnection = s.cancelServer();
                windowOpened.signalAll();
            }
        } finally {
            stateLock.unlock();
        }
        if (cause != null && code != ErrorCode.REFUSED_STREAM) {
            LOG.log(Level.DEBUG, logPrefix + "resetting stream " + id + ": " + cause.getMessage());
        }
        // (Before the RST_STREAM, which may wait for the writer.)
        if (s != null) s.tellEnded();
        if (leave) leaveReset(s, id, code);
        else writeReset(s, id, code);
        if (serverConnection != null) serverConnection.closeAside();
        if (s != null) s.waits.end();
    }

    // ---------------------------------------------------------------------------------------
    // Called by streams
    // ---------------------------------------------------------------------------------------

    /** A stream's exchange read {@code n} bytes of its body: credits the windows back as needed. */
    void consumed(Http2StreamChannel s, int n) throws IOException {
        int streamCredit = 0;
        int connectionCredit;
        stateLock.lock();
        try {
            s.unacked += n;
            pendingConnectionCredit += n;
            if (!s.remoteClosed && !s.reset && s.unacked >= options.initialWindowSize() / 2) {
                streamCredit = s.unacked;
                s.unacked = 0;
                flow.onWindowUpdateSent(s.id, streamCredit);
            }
            connectionCredit = takeConnectionCredit();
        } finally {
            stateLock.unlock();
        }
        sendWindowUpdates(s, s.id, streamCredit, connectionCredit);
    }

    /**
     * Whether the connection came to the proxy's own listener (h2c, or its TLS listener), rather
     * than being an intercepted session's, whose requests are for the intercepted server.
     */
    boolean ownListener() {
        return target == null;
    }

    /**
     * CONNECT-UDP flow {@code f} opens on stream {@code s}; false if the connection has as many
     * flows as it may ({@link org.microproxy.Http3Options#connectUdpMaxFlowsPerConnection()}), or
     * none any more (it is ending, or the stream was reset).
     */
    boolean addUdpFlow(Http2StreamChannel s, UdpFlow f) {
        stateLock.lock();
        try {
            if (closed || udpFlowsOver || s.reset
                    || udpFlows >= server.http3Options.connectUdpMaxFlowsPerConnection()) {
                return false;
            }
            if (s.udpFlow == null) {
                s.udpFlow = f;
                udpFlows++;
            }
            return true;
        } finally {
            stateLock.unlock();
        }
    }

    /** The CONNECT-UDP flow on stream {@code s} ended; does nothing if it was taken out of the count already. */
    void removeUdpFlow(Http2StreamChannel s) {
        stateLock.lock();
        try {
            if (s.udpFlow != null) {
                s.udpFlow = null;
                udpFlows--;
            }
        } finally {
            stateLock.unlock();
        }
    }

    /**
     * The reader has seen the CONNECT-UDP flow of stream {@code s} end, if the stream carries one:
     * the client reset or ended the stream, or the connection is ending. The flow leaves the
     * connection's count and gives its place in the proxy's back now ({@link UdpFlow#endSeen}),
     * before the reader reads the next frame, so a request that follows it on the connection finds
     * room for its flow. The rest of the flow's end is its own threads'. Holds stateLock.
     */
    private void udpFlowEnded(Http2StreamChannel s) {
        UdpFlow f = s.udpFlow;
        if (f == null) return;
        s.udpFlow = null;
        udpFlows--;
        f.endSeen();
    }

    /**
     * The connection is ending (the client closed it, or broke the protocol): its CONNECT-UDP flows
     * give their places back now, and it takes no more, before the client could open another flow
     * elsewhere having seen it end.
     */
    private void udpFlowsEnded() {
        stateLock.lock();
        try {
            udpFlowsOver = true;
            if (udpFlows == 0) return;
            for (Http2StreamChannel s : streams.values()) udpFlowEnded(s);
        } finally {
            stateLock.unlock();
        }
    }

    /** Takes the connection credit owed, once it is worth a WINDOW_UPDATE. Holds stateLock. */
    private int takeConnectionCredit() {
        if (windowDebt > 0 && pendingConnectionCredit > 0) {
            int back = Math.min(windowDebt, pendingConnectionCredit);
            windowDebt -= back;
            pendingConnectionCredit -= back;
        }
        int credit = pendingConnectionCredit;
        if (credit < connectionWindow / 2 && !(credit > 0 && activeStreams == 0)) return 0;
        pendingConnectionCredit = 0;
        try {
            flow.onWindowUpdateSent(0, credit);
        } catch (Http2Exception e) {
            return 0; // cannot happen: the window never exceeds what the proxy granted
        }
        return credit;
    }

    // ---------------------------------------------------------------------------------------
    // Ending
    // ---------------------------------------------------------------------------------------

    private boolean goingAway() {
        stateLock.lock();
        try {
            return goAwaySent;
        } finally {
            stateLock.unlock();
        }
    }

    /**
     * Sends GOAWAY (once) with the last stream processed; no new streams are accepted after it.
     * The connection closes once its streams are done and the client has closed (or after a grace
     * period). Returns once it is written, so that the caller may close the connection, or has had
     * {@link #lastWriteMillis} to be; on the reading thread, at once.
     */
    private void goAway(ErrorCode code, String debug) {
        leaveGoAway(code, debug);
        if (prefaceWritten && Thread.currentThread() != reading) awaitWritten(goAwayWritten);
    }

    /** {@link #goAway}, not waiting for it to be written. */
    private void leaveGoAway(ErrorCode code, String debug) {
        // Before the preface nothing may be written: serve() says GOAWAY after it, if still wanted.
        if (!prefaceWritten) return;
        goAwayLock.lock();
        try {
            boolean first;
            int last;
            stateLock.lock();
            try {
                first = !goAwaySent;
                goAwaySent = true;
                last = lastStreamId;
            } finally {
                stateLock.unlock();
            }
            if (!first) return;
            goAwayNanos = nanoTime();
            if (code != ErrorCode.NO_ERROR) {
                LOG.log(Level.DEBUG, logPrefix + "sending GOAWAY " + code + ": " + debug);
            }
            writeGoAway(last, code, debug, goAwayWritten);
        } finally {
            goAwayLock.unlock();
        }
    }

    /**
     * The client ended its side: it sends no more, but may still read. The answers that have begun to
     * complete requests are finished, if they are within {@link #lastWriteMillis}, which is what the
     * connection's other last frames have too ({@link #lastWriteDeadline}). Those not begun are not
     * waited for: a client that left ends its side as well, and that must end what it asked for.
     */
    private void finishAnswers() {
        long until = lastWritesUntil();
        stateLock.lock();
        try {
            long left = until - System.nanoTime();
            while (!closed && left > 0 && streams.values().stream().anyMatch(Http2StreamChannel::finishing)) {
                left = windowOpened.awaitNanos(left); // signalled as a stream ends
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        } finally {
            stateLock.unlock();
        }
    }

    /** Graceful stop: GOAWAY now, close once the open streams have finished. Does not block. */
    void stopGracefully() {
        // Before the preface, serve() says GOAWAY once it is written (the client is going away).
        if (closed || !prefaceWritten) return;
        Thread.ofVirtual().name(server.name + "-h2-stop-" + connectionFlow.getConnectionId()).start(() -> {
            goAway(ErrorCode.NO_ERROR, "server stopping");
            if (activeStreams == 0) client.close();
        });
    }

    /** No stream is taken after those there are: GOAWAY now. The connection closes a while after they are done. */
    void takesNoMore(String why) {
        goAway(ErrorCode.NO_ERROR, why);
    }

    boolean isIdle() {
        return activeStreams == 0;
    }

    /**
     * The connection outlived its {@code drain_timeout} after a lifetime limit retired it: GOAWAY,
     * if the graceful stop has not written it yet, is written first, so that it reaches the client
     * before the connection closes, unless the writer is held up for {@link #lastWriteMillis}; then
     * each stream still open is reset ({@code CANCEL}) and ends
     * with the {@code DT} response flag and {@code details}. The caller then closes the connection,
     * unless it carries tunnels: those go on, as one that has a connection to itself does, and the
     * connection closes once they have ended.
     *
     * @return whether tunnels go on
     */
    boolean drainTimedOut(String details) {
        List<Http2StreamChannel> open = new ArrayList<>();
        boolean tunnels = false;
        stateLock.lock();
        try {
            // (Decided together: a stream to be reset is no tunnel any more, see Http2StreamChannel.claimAgent.)
            for (Http2StreamChannel s : streams.values()) {
                if (s.agentTunnel) tunnels = true;
                else drained(s, details, open);
            }
            if (!tunnels) closingItself(); // (else each stream ends by itself)
        } finally {
            stateLock.unlock();
        }
        ClientConnection.run(ClientConnection.drainDecided);
        leaveGoAway(ErrorCode.NO_ERROR, "drain_timeout");
        long until = lastWritesFromNow();
        stateLock.lock();
        try {
            // Those that came before the GOAWAY, which are the last.
            for (Http2StreamChannel s : streams.values()) {
                if (!s.agentTunnel && s.drained == null) drained(s, details, open);
            }
        } finally {
            stateLock.unlock();
        }
        for (Http2StreamChannel s : open) {
            s.flowContext().addResponseFlag(org.microproxy.ResponseFlag.DURATION_TIMEOUT);
            s.flowContext().defaultResponseCodeDetails(details);
            resetStream(s.id, s, ErrorCode.CANCEL, new IOException("drain_timeout after " + details), true);
        }
        // (One time for all of it, the close too: what holds the writer up may never end.)
        if (!tunnels) lastWriteDeadline = until;
        awaitHanded(until - System.nanoTime());
        return tunnels;
    }

    /** Stream {@code s} is to end for the drain timeout, one of {@code open}: an agent cannot have it now. Holds stateLock. */
    private static void drained(Http2StreamChannel s, String details, List<Http2StreamChannel> open) {
        s.drained = details;
        open.add(s);
    }

    /**
     * Waits, up to {@code nanos}, for the threads of the connection's streams to end. Once the
     * connection has closed they fail at their next write, but an exchange's last steps (its
     * filters' and trackers' end of exchange, a WARC record) may still be running: the connection
     * is not done, nor a graceful stop, until they are.
     */
    void awaitStreams(long nanos) {
        boolean interrupted = false;
        long deadline = System.nanoTime() + nanos;
        stateLock.lock();
        try {
            for (long left; !streams.isEmpty() && (left = deadline - System.nanoTime()) > 0; ) {
                try {
                    windowOpened.awaitNanos(left); // signalled as a stream ends
                } catch (InterruptedException e) {
                    interrupted = true; // (by the proxy's stop, which waits for the streams through this)
                }
            }
        } finally {
            stateLock.unlock();
            if (interrupted) Thread.currentThread().interrupt();
        }
    }

    /**
     * The client connection is closing: its CONNECT-UDP flows give their places back at once, every
     * stream fails at its next wait or write, and their server connections close with the
     * client's. When the client closed it, this runs on the reader as soon as it reads the end.
     * Returns once no write is under way ({@link #awaitWriter}), so that the caller may close the
     * connection's TLS, whoever of several callers was first.
     */
    void closed() {
        boolean first = beginClosed();
        awaitWriter();
        if (first) client.close();
    }

    /** {@link #closed()} but for the wait for the writer and the close of the client; false if it ran, or runs. */
    boolean beginClosed() {
        endWrites();
        if (!closing.compareAndSet(false, true)) return false;
        udpFlowsEnded();
        ScheduledFuture<?> w = watchdog;
        if (w != null) w.cancel(false);
        endStreams();
        // (The closing thread's counts, before the client's disconnection, once the streams fail.
        // Bytes another thread still holds may be reported after it.)
        dropHanded();
        if (tracked != null) tracked.close();
        return true;
    }

    /** Ends the streams there are, and what each does, as {@link #beginClosed} does and whoever adds one after it. */
    private void endStreams() {
        List<Http2StreamChannel> open;
        List<ServerConnection> inUse = new ArrayList<>();
        EndedBy.Side by = endedBy.get(); // (decided by endWrites, or before)
        stateLock.lock();
        try {
            open = new ArrayList<>(streams.values());
            for (Http2StreamChannel s : open) {
                if (s.reset) continue;
                IOException cause = new IOException("HTTP/2 connection closed");
                s.markReset(cause, by);
                ServerConnection serverConnection = s.cancelServer();
                if (serverConnection != null) inUse.add(serverConnection);
                ClientConnection.streamEnded();
            }
            windowOpened.signalAll();
        } finally {
            stateLock.unlock();
        }
        for (Http2StreamChannel s : open) s.tellEnded();
        // (Each on a thread of its own: none waits for another's. A stream on a connection that others share is reset.)
        inUse.forEach(ServerConnection::closeAside);
        for (Http2StreamChannel s : open) s.waits.end();
    }

    /**
     * Who ended the connection: the client, from when a read or a write has found its end, or the proxy, from when it
     * begins to close. A stream that has not ended by itself asks this too.
     */
    private final EndedBy endedBy = new EndedBy(this::carrierEndedBy);

    private EndedBy.Side carrierEndedBy() {
        return Tls.carrierEndedBy(socket);
    }

    EndedBy.Side endedBy() {
        return endedBy.get();
    }

    /** A read or a write found the connection ended: by the client, unless the proxy had begun to close it. */
    private void clientEnded() {
        ClientConnection.clientEndFound();
        endedBy.by(EndedBy.Side.PEER);
        ClientConnection.clientEndRead();
    }

    /**
     * The proxy is about to close the connection, before anything sees it closed, or reads why it will be. Not for a
     * GOAWAY after which the streams go on: a client that leaves then has left.
     */
    void closingItself() {
        endedBy.by(EndedBy.Side.PROXY);
    }

    /** {@link #closed()} has run, or runs. */
    private final AtomicBoolean closing = new AtomicBoolean();
    /**
     * When {@link #awaitWriter} waits no longer ({@link #nanoTime()}), 0 until the connection's end
     * began; set before {@link #closed}, and not again: its last writes have one time together.
     */
    volatile long lastWriteDeadline;

    private long lastWritesFromNow() {
        long until = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(lastWriteMillis);
        return until == 0 ? 1 : until;
    }

    /** {@link #lastWriteDeadline}, which begins now unless it has. */
    private long lastWritesUntil() {
        if (lastWriteDeadline == 0) lastWriteDeadline = lastWritesFromNow();
        return lastWriteDeadline;
    }

    /**
     * The connection is about to be closed: from now on no write starts, and the one under way has
     * {@link #lastWriteMillis}. Waits for nothing, and runs no tracker: a stop calls it for all its
     * connections before it closes them one after another, so that those times run together.
     */
    void endWrites() {
        if (closed) return;
        closingItself(); // (before a read or a write fails for it)
        lastWritesUntil();
        closed = true;
    }

    /**
     * Waits for the write under way as {@link #closed} was set, so that the close cuts no frame
     * short, but not past its deadline: then the client has most likely stopped reading, and the
     * close of its TLS, which writes too, would wait as well. The transport is cut first then. A
     * write that has {@link #writeLock} later finds {@link #closed} set and writes nothing. Never
     * called with {@link #stateLock} held, which the write may need to end.
     */
    void awaitWriter() {
        boolean interrupted = false;
        boolean free = false;
        while (true) {
            try {
                free = writeLock.tryLock(Math.max(0, lastWriteDeadline - System.nanoTime()), TimeUnit.NANOSECONDS);
                break;
            } catch (InterruptedException e) {
                interrupted = true;
            }
        }
        if (free) writeLock.unlock();
        else Tls.cut(socket);
        if (interrupted) Thread.currentThread().interrupt();
    }

    /** After a connection error: reads what the client still sends for a moment, so closing does not reset the GOAWAY. */
    private void drainInput() {
        try {
            socket.setSoTimeout(1000);
            byte[] buf = new byte[4096];
            int total = 0;
            int n;
            while (total < 65_536 && (n = in.read(buf)) >= 0) {
                total += n;
            }
        } catch (IOException e) {
            // done
        }
    }

    // ---------------------------------------------------------------------------------------
    // Timers
    // ---------------------------------------------------------------------------------------

    private long tickMillis() {
        int idle = server.idleTimeoutMillis();
        long ack = options.settingsAckTimeout().toMillis();
        long shortest = idle > 0 ? Math.min(idle, ack) : ack;
        long keepalive = keepaliveNanos;
        if (keepalive > 0) {
            shortest = Math.min(shortest, TimeUnit.NANOSECONDS.toMillis(Math.min(keepalive, keepaliveAckNanos)));
        }
        return Math.max(25, Math.min(1000, shortest / 4));
    }

    /** Runs on the shared timer: must not block, so anything that writes gets a thread of its own. */
    private void tick() {
        if (closed) return;
        long now = System.nanoTime();
        int idle = server.idleTimeoutMillis();
        long idleNanos = TimeUnit.MILLISECONDS.toNanos(idle);
        long writeStarted = writeStartedNanos;
        if (idle > 0 && writeStarted != 0 && now - writeStarted > idleNanos) {
            // The client stopped reading: nothing can be written to it, not even GOAWAY.
            LOG.log(Level.DEBUG, logPrefix + "closing: no write progress for " + idle + " ms");
            stats.txFlushTimeout.inc();
            closeAsync();
            return;
        }
        long sent = settingsSentNanos;
        if (sent != 0 && now - sent > options.settingsAckTimeout().toNanos()) {
            settingsSentNanos = 0;
            stats.settingsTimeout.inc();
            closingItself();
            Thread.ofVirtual().start(() -> {
                goAway(ErrorCode.SETTINGS_TIMEOUT, "SETTINGS not acknowledged in time");
                ClientConnection.lastWordSaid();
                client.close();
            });
            return;
        }
        if (keepaliveSilent(now)) return;
        if (idle > 0) cutUnaccepted(now - idleNanos);
        if (activeStreams > 0) return;
        long goAway = goAwayNanos;
        if (goAway != 0) {
            if (now - Math.max(goAway, lastStreamEndNanos) > CLOSE_GRACE_NANOS) closeAsync();
            return;
        }
        if (server.overload.reducesTimeouts() && !client.agentTunnel()) {
            // reduce_timeouts scales the idle timeout here, not the write progress one above, and
            // not an agent's tunnel's (ClientConnection.agentTunnel).
            idle = server.clientIdleTimeoutMillis();
            idleNanos = TimeUnit.MILLISECONDS.toNanos(idle);
        }
        if (idle > 0 && now - Math.max(lastFrameNanos, lastStreamEndNanos) > idleNanos) {
            LOG.log(Level.DEBUG, logPrefix + "HTTP/2 connection idle for " + idle + " ms");
            goAwayNanos = nanoTime(); // no second idle check while GOAWAY is on its way
            Thread.ofVirtual().start(() -> {
                if (!client.agentsOnly()) server.trackers.fire(t -> t.connectionTimedOut(connectionFlow));
                goAway(ErrorCode.NO_ERROR, "idle");
            });
        }
    }

    /**
     * Resets the streams opened before {@code since} whose requests never passed authentication: a
     * client that opens its window byte by byte would keep the refusal, and its request, for ever.
     */
    private void cutUnaccepted(long since) {
        if (client.permit() == null) return;
        List<Http2StreamChannel> late = null;
        stateLock.lock();
        try {
            for (Http2StreamChannel s : streams.values()) {
                if (s.accepted || s.agents || s.reset || s.openedNanos - since >= 0) continue;
                if (late == null) late = new java.util.ArrayList<>();
                late.add(s);
            }
        } finally {
            stateLock.unlock();
        }
        if (late != null) late.forEach(this::cutStream);
    }

    /**
     * The keepalive's part of a tick ({@link #keepalive}): PINGs a peer silent for the interval,
     * once per silence, and closes the connection when it stays silent past the PING's timeout.
     *
     * @return whether the connection is being closed
     */
    private boolean keepaliveSilent(long now) {
        long interval = keepaliveNanos;
        if (interval <= 0) return false;
        long last = lastFrameNanos;
        long silent = now - last;
        if (silent > interval + keepaliveAckNanos) {
            LOG.log(Level.DEBUG, logPrefix + "closing: no frame from the peer for "
                    + TimeUnit.NANOSECONDS.toMillis(silent) + " ms, though it was sent a PING");
            closeAsync();
            return true;
        }
        if (silent > interval && !(keepalivePinged && keepalivePingFrame == last)) {
            keepalivePinged = true;
            keepalivePingFrame = last;
            long data = now;
            Thread.ofVirtual().start(() -> {
                try {
                    ping(data);
                } catch (IOException e) {
                    // The connection is going; the next tick closes it if nothing arrives.
                }
            });
        }
        return false;
    }

    /** Closes the client connection on a thread of its own: closing runs trackers and pool code. */
    private void closeAsync() {
        closingItself();
        Thread.ofVirtual().start(() -> {
            ClientConnection.lastWordSaid();
            client.close();
        });
    }

}

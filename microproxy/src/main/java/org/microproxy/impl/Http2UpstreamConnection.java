package org.microproxy.impl;

import io.github.mahmoudimus.http2.ErrorCode;
import io.github.mahmoudimus.http2.FlowController;
import io.github.mahmoudimus.http2.Frame;
import io.github.mahmoudimus.http2.FrameReader;
import io.github.mahmoudimus.http2.FrameType;
import io.github.mahmoudimus.http2.HeaderField;
import io.github.mahmoudimus.http2.HeaderListSizeException;
import io.github.mahmoudimus.http2.HpackDecoder;
import io.github.mahmoudimus.http2.Http2ClientProfile;
import io.github.mahmoudimus.http2.Http2Exception;
import io.github.mahmoudimus.http2.Http2Headers;
import io.github.mahmoudimus.http2.Http2Settings;
import io.github.mahmoudimus.http2.OriginFrame;
import io.github.mahmoudimus.http2.ResponseHeaders;
import io.github.mahmoudimus.quic.tls.FingerprintSocket;
import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.EOFException;
import java.io.FilterInputStream;
import java.io.FilterOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.InterruptedIOException;
import java.io.OutputStream;
import java.lang.System.Logger.Level;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.locks.Condition;
import javax.net.ssl.SSLSocket;
import org.microproxy.FlowContext;
import org.microproxy.FullFlowContext;
import org.microproxy.Http2Options;
import org.microproxy.frames.FrameDirection;
import org.microproxy.frames.Http2Frame;
import org.microproxy.http.DefaultHttpContent;
import org.microproxy.http.DefaultHttpResponse;
import org.microproxy.http.DefaultLastHttpContent;
import org.microproxy.http.HttpContent;
import org.microproxy.http.HttpHeaderNames;
import org.microproxy.http.HttpHeaders;
import org.microproxy.http.HttpResponse;
import org.microproxy.http.HttpResponseStatus;
import org.microproxy.http.HttpVersion;
import org.microproxy.http.LastHttpContent;

/**
 * The client side of an HTTP/2 connection to an origin server (RFC 9113), over a TLS connection
 * whose handshake negotiated {@code h2}. It carries the exchanges of any number of client streams
 * and client connections at once, one stream each, up to the server's
 * SETTINGS_MAX_CONCURRENT_STREAMS; {@link Http2Origins} hands out its streams ({@link
 * Http2UpstreamStream}).
 *
 * <p>Threads and locks (writing and send flow control are {@link Http2Endpoint}'s):
 *
 * <ul>
 *   <li>A virtual thread of the connection's own reads frames ({@link #readFrames}) and hands them
 *       to streams. The frame reader and HPACK decoder are its alone.
 *   <li>Exchanges write their requests from their own threads, under {@link #writeLock}. A
 *       stream gets its id as its HEADERS are written, so ids reach the server in increasing
 *       order: {@link #stateLock} is taken briefly under {@link #writeLock} to register it, the
 *       one place both are held. {@link #writeLock} is never taken under {@link #stateLock}.
 *   <li>{@link #stateLock} guards the streams, their buffered response data, the windows and the
 *       count of streams reserved against the server's limit. Exchange threads wait on each
 *       stream's condition for response heads and data.
 *   <li>A shared timer closes the connection once it has had no streams for the idle timeout, or
 *       when a write has stalled for that long.
 * </ul>
 *
 * <p>Flow control: response data is buffered per stream, never more than the stream's window,
 * which is credited back only as the exchange reads the data, so a slow client stops its server
 * stream rather than making the proxy buffer. The connection's window is credited back as data
 * arrives, so one slow stream cannot hold up the others; what the connection buffers is bounded
 * by the windows of its streams.
 *
 * <p>Failures: a GOAWAY from the server stops new streams, and fails the streams it did not
 * process ({@link Unprocessed}), which the exchange retries elsewhere when it can. A stream the
 * server resets fails its exchange (a 502, or a reset client stream once the response started);
 * so do all open streams when the connection fails.
 *
 * <p>The upstream limits ({@link UpstreamConnectionLimits}) retire the connection as its last
 * allowed stream is reserved, or at its maximum age: it is no longer offered to exchanges, which
 * get a new connection, while its streams in progress finish; it sends GOAWAY and closes once they
 * are done. Only one retired for its age has a drain timeout, which fails the streams still in
 * progress then, all but those that carry a tunnel ({@link StreamState#tunnel}): a tunnel is not
 * cut for the connection's age, so the connection closes when the last of them ends.
 *
 * <p>With a frame interceptor, every frame read is shown to it (header blocks decoded first) and
 * what it returns is acted on in its place, DATA counting against the windows at its size on the
 * wire; the HEADERS that open a stream are shown to it under {@link #writeLock}, once the stream
 * has its id.
 *
 * <p>With connection coalescing on, the connection may carry the streams of other authorities
 * than the one it was made for ({@link #coalescing}); the server's ORIGIN frames (RFC 8336) are
 * read for it, and other extension frames still skipped.
 *
 * <p>The peer may be a chained proxy rather than an origin server ({@link #toProxy}): over TLS
 * that negotiated {@code h2}, or with prior knowledge over plain TCP. Its streams are then the
 * {@code CONNECT} tunnels and plain-HTTP proxy requests of exchanges with any server, and it is
 * never coalesced. A tunnel stream's bytes are counted by the connection layered on it ({@link
 * StreamState#countedAbove}), not here.
 *
 * <p>The peer may also be a relay's agent ({@link #tunnel}): the connection is one the agent
 * dialed and upgraded, which the relay took over as the HTTP/2 client ({@link
 * Http2Origins#adoptTunnel}). Nothing makes another one when it closes, so it is never closed for
 * being idle; instead it is kept alive with a PING every {@link Http2Origins#keepaliveNanos}, and
 * closed when one goes unanswered for {@link Http2Origins#pingAckTimeoutNanos}: an agent that
 * died, or a network path that dropped the connection, takes no more streams.
 */
final class Http2UpstreamConnection extends Http2Endpoint {

    private static final System.Logger LOG = System.getLogger(Http2UpstreamConnection.class.getName());

    /**
     * Resets within {@link #RESETS_NANOS} that make the connection {@linkplain #tiredFor tired}: well
     * below the servers' limits (Rapid Reset, CVE-2023-44487), such as MicroProxy's 100 in 10 seconds
     * and Netty's 200 in 30.
     */
    static final int MANY_RESETS = 50;
    static final long RESETS_NANOS = TimeUnit.SECONDS.toNanos(30);

    /** The request was never processed by the server (RFC 9113 section 8.7): it may be sent again. */
    static final class Unprocessed extends IOException {
        Unprocessed(String message) {
            super(message);
        }
    }

    /**
     * The peer ended a stream or the connection on its own: it reset the stream, sent GOAWAY with
     * an error and went away, or the connection under the stream was reset or closed. What the
     * exchange to a chained proxy types as {@code RESET} or {@code CLOSED}. Never made for an end
     * the proxy itself caused (it cancelled the stream, closed the connection, a timeout).
     */
    static final class PeerEnded extends IOException {
        /** How the peer ended it: by resetting, or by closing. */
        enum Kind { RESET, CLOSED }

        final Kind kind;
        /** The HTTP/2 error code the peer gave (RST_STREAM, GOAWAY), or null. */
        final ErrorCode code;

        PeerEnded(Kind kind, ErrorCode code, String message, Throwable cause) {
            super(message, cause);
            this.kind = kind;
            this.code = code;
        }
    }

    /** What the peer's GOAWAY said, when it was an error: it explains the connection's end. */
    private volatile ErrorCode goAwayError;
    /**
     * Why the proxy shuts the connection down ({@link #shutdown(String, IOException)}), from before
     * its GOAWAY is sent: a server that closes on it ends the connection for that reason, whichever
     * of the reader and the shutdown closes it first.
     */
    private volatile IOException shutdownCause;

    /** The server connection the HTTP/2 connection runs over: its socket, pool slot and trackers. */
    final ServerConnection carrier;
    /** What its socket counts as ({@link ServerConnection#file}); null for none. */
    private final DownstreamConnectionLimits.Server file;
    /** The key {@link Http2Origins} keeps the connection under: the authority it was made for, and its isolation. */
    final Http2Origins.Key key;
    /** The client connection the connection is private to, or null if it is shared. */
    final Object owner;
    /**
     * What the connection may serve besides {@link #key}'s authority ({@link Http2Coalescing}), or
     * null when it serves only that one: coalescing is off, or its TLS rules it out.
     */
    final Http2Coalescing.Peer coalescing;
    /** The peer is a chained proxy ({@link Http2Origins#forChainedProxies}), not an origin server. */
    final boolean toProxy;
    /**
     * The peer is a relay's agent ({@link Http2Origins#forTunnels}): never closed for being idle,
     * kept alive and checked with PINGs.
     */
    final boolean tunnel;
    private final Http2Origins origins;
    final int maxHeaderListSize;
    private final AtomicBoolean closing = new AtomicBoolean();

    // The reading thread's.
    private FrameReader reader;
    private HpackDecoder decoder;
    private TrackedBytes.CountingInput countedIn;
    /** The bytes counted for the trackers, reported once no lock is held; null with no trackers. */
    private TrackedBytes tracked;
    /** The flow of the connection's own bytes for the trackers ({@link #tracked}): no exchange's. */
    private FullFlowContext connectionFlow;

    // Guarded by writeLock.
    private CountingOutput countedOut;
    private long countedOutReported;

    // Guarded by stateLock.
    private final Map<Integer, StreamState> streams = new HashMap<>();
    /** The next stream's id: past the largest there is once the connection has used them all. */
    private long nextStreamId;
    /** Streams reserved or open, counted against the server's SETTINGS_MAX_CONCURRENT_STREAMS. */
    private int reserved;
    /** GOAWAY received (or the connection is closing): no new streams. */
    private boolean goingAway;
    /** The connection closes once its last frames are out ({@link #ending()}): no stream is opened on it. */
    private boolean ending;
    /**
     * Why the upstream limits retired the connection ({@link UpstreamConnectionLimits}), or null
     * while it takes new streams: it takes none, and closes once its streams are done, or at the
     * drain timeout. Unlike {@link #goingAway}, the streams already reserved may still be opened.
     */
    private UpstreamConnectionLimits.Reason retired;
    /** When its age began ({@link #startAge}, {@link System#nanoTime()}); null before, and without a limit on it. Guarded by stateLock. */
    private Long agedFrom;
    /** Taken out of service with no streams ({@link #retireUnused}). Guarded by stateLock. */
    private boolean unused;
    /**
     * The drain timeout passed with tunnels still open ({@link #drainTimedOut}): the other streams
     * were failed, and the streams reserved but not yet opened are refused ({@link Unprocessed}).
     */
    private boolean drained;
    /** When the last {@link #MANY_RESETS} streams were reset ({@link #countReset}), oldest first. */
    private final ArrayDeque<Long> resets = new ArrayDeque<>();
    /** Until when no other connection is tried because this one is tired; null if none was. {@link Http2Origins}' lock guards it. */
    private Long otherTriedUntil;
    /** Streams reserved over the connection's life, against the upstream max_requests_per_connection. */
    private int streamsTaken;
    /** Received bytes not yet credited back to the connection's receive window. */
    private int pendingConnectionCredit;

    private volatile long lastActiveNanos = System.nanoTime();
    volatile ScheduledFuture<?> watchdog;
    /** Retires the connection at the upstream max_connection_duration; null without one. */
    private volatile ScheduledFuture<?> lifetime;
    /** Ends the streams of a connection retired for its age at the drain timeout; null until then. */
    private volatile ScheduledFuture<?> drain;

    // A tunnel's keepalive: the timer sends PINGs, the reading thread takes their answers.
    /** When the last PING was answered, or the tunnel started ({@link Http2Endpoint#nanoTime()}). */
    private volatile long lastPingAnsweredNanos = nanoTime();
    /** When the unanswered PING was sent, or 0 when none is. */
    private volatile long pingSentNanos;
    /** The unanswered PING's opaque data. */
    private volatile long pingData;

    /** One stream's state, shared by the exchange's thread and the reading thread. */
    final class StreamState extends Http2Endpoint.Stream {
        /** Signalled when a response head, data, trailers or a reset arrive. */
        final Condition changed = stateLock.newCondition();
        /** Whose request it is ({@link DownstreamConnectionLimits.Server#begin}); null for nobody's. */
        DownstreamConnectionLimits.Server.Using user;
        final boolean headRequest;
        final String logPrefix;
        /** The exchange's server side, for the bytes trackers count. */
        volatile FullFlowContext flowContext;
        /** How long a read of the response body (or tunnel) waits, in ms; 0 for ever. */
        volatile int readTimeoutMillis = Math.max(0, server.idleTimeoutMillis());

        // Guarded by stateLock.
        final ArrayDeque<HttpResponse> heads = new ArrayDeque<>();
        /** The interim ones that came; the reading thread's. */
        final InterimResponses interims = new InterimResponses();
        boolean finalHead;
        final ArrayDeque<byte[]> inbound = new ArrayDeque<>();
        int headOffset;
        long buffered;
        long received;
        long declaredLength = -1;
        boolean bodyless;
        /** Bytes read (or padding received) and not yet credited back to the stream's window. */
        int unacked;
        /** END_STREAM received: the response is complete. */
        boolean remoteClosed;
        /** END_STREAM sent: the request is complete. */
        boolean localClosed;
        /**
         * A {@code CONNECT}, plain (a tunnel through a proxy) or extended (a WebSocket): a 2xx opens
         * a tunnel, whose DATA are its bytes, not a message body.
         */
        boolean tunnel;
        /** Cancelled, its RST_STREAM not written yet ({@link #cancelled}). Guarded by stateLock. */
        boolean resetPending;
        /**
         * The peer ended a CONNECT's stream (END_STREAM) before its final head, a malformed
         * response the stream is reset for (PROTOCOL_ERROR). Guarded by stateLock.
         */
        boolean endedBeforeAnswer;
        HttpHeaders trailers;
        /** Counted in {@link #reserved} until the stream closes or is given up. */
        boolean holdsSlot = true;
        /**
         * A tunnel whose bytes the connection layered on it counts for the trackers, as it would
         * on a connection of its own (it may be handed from one exchange to another): this
         * connection does not count them again.
         */
        volatile boolean countedAbove;
        /** The stream's bytes for the trackers; null with no trackers. */
        volatile TrackedBytes.Account account;

        StreamState(boolean headRequest, String logPrefix, FullFlowContext flowContext) {
            this.headRequest = headRequest;
            this.logPrefix = logPrefix;
            this.flowContext = flowContext;
        }

        Http2UpstreamConnection connection() {
            return Http2UpstreamConnection.this;
        }

        /** Marks the stream reset; holds stateLock. */
        void markReset(IOException cause) {
            reset = true;
            resetCause = cause;
            changed.signalAll();
        }

        @Override
        IOException failure() {
            IOException cause = resetCause;
            if (cause instanceof Unprocessed u) return new Unprocessed(u.getMessage());
            return new IOException(cause != null ? cause.getMessage() : "stream " + id + " reset", cause);
        }
    }

    /** The HTTP/2 fingerprint this connection presents, or null for the proxy's own. */
    private final Http2ClientProfile profile;
    /** The id of the first stream it opens. */
    private final int firstStreamId;

    /**
     * The HTTP/2 fingerprint for a connection over {@code carrier}: its TLS socket's, when that is a
     * browser-fingerprint socket carrying one ({@link FingerprintSocket#attachment()}), so the
     * HTTP/2 fingerprint follows the TLS one chosen for the server; else {@link
     * Http2Options#upstreamProfile()}.
     */
    private static Http2ClientProfile profileOf(ServerConnection carrier, Http2Options options) {
        if (carrier.socket instanceof FingerprintSocket f && f.attachment() instanceof Http2ClientProfile p) return p;
        return options.upstreamProfile();
    }

    /**
     * The options with a profile's windows in place of the configured ones: a connection with a
     * fingerprint holds itself to the windows the fingerprint advertises.
     */
    private static Http2Options effective(Http2Options options, Http2ClientProfile p) {
        if (p == null) return options;
        Http2Settings advertised = p.localSettings();
        return options.toBuilder()
                .initialWindowSize(advertised.initialWindowSize())
                .connectionWindowSize(Http2Settings.DEFAULT_INITIAL_WINDOW_SIZE + p.connectionWindowIncrement())
                .build();
    }

    Http2UpstreamConnection(DefaultHttpProxyServer server, Http2Origins origins, ServerConnection carrier,
            Http2Origins.Key key, Object owner) {
        // The larger receive window applies at once: it only lets the server send more sooner.
        super(server, "[h2 " + carrier.hostAndPort + (key.group() == null ? "" : " group " + key.group()) + "] ",
                new FlowController(effective(server.http2Options, profileOf(carrier, server.http2Options)).initialWindowSize(),
                        Http2Settings.DEFAULT_INITIAL_WINDOW_SIZE),
                server.stats.http2Upstream, effective(server.http2Options, profileOf(carrier, server.http2Options)),
                true, origins.tunnels);
        this.profile = profileOf(carrier, server.http2Options);
        this.firstStreamId = profile != null ? profile.firstStreamId() : 1;
        this.nextStreamId = firstStreamId;
        this.origins = origins;
        this.carrier = carrier;
        this.key = key;
        this.owner = owner;
        this.toProxy = origins.chainedProxies;
        this.tunnel = origins.tunnels;
        this.coalescing = !toProxy && !tunnel && server.http2Options.coalesceConnections()
                ? Http2Coalescing.Peer.of(carrier, key.authority()) : null;
        // (A tunnel on another HTTP/2 connection's stream is no connection of the cluster's: that one is.)
        if (!carrier.overHttp2Stream()) carrier.cluster.cxHttp2.inc();
        this.maxHeaderListSize = options.maxHeaderListSize() > 0 ? options.maxHeaderListSize()
                : clamped(server.live().limits.maxHeadSize());
        // (Last, once nothing here can fail: its carrier is told disconnected once the connection's last
        // bytes are reported, by start or the reading thread; see closeTracked.)
        carrier.disconnectsLater = true;
        this.file = carrier.file();
        if (file != null) file.closeable(this::closeIfIdle);
    }

    /** Has the connection closed if it has no stream: another needs its file descriptor. */
    private boolean closeIfIdle(long nanos) {
        if (!ServerConnection.lock(stateLock, nanos)) return false;
        try {
            if (tunnel || reserved != 0 || closed || goingAway) return false;
            goingAway = true; // (no stream from now on)
        } finally {
            stateLock.unlock();
        }
        LOG.log(Level.DEBUG, logPrefix + "closing the idle HTTP/2 connection to the server: its file descriptor goes to another");
        origins.remove(this);
        Thread.ofVirtual().start(() -> shutdown("idle"));
        return true;
    }

    @Override
    String peer() {
        return toProxy ? "chained proxy" : tunnel ? "agent" : "server";
    }

    /**
     * A write that fails once the proxy began to shut the connection down fails for the shutdown's
     * reason (its drain timeout, say), not against the server.
     */
    @Override
    IOException writeFailure(IOException failure) {
        return writeFailure(failure, shutdownCause);
    }

    /** {@code failure}, or once {@code shutdownCause} is set, one of that cause with {@code failure} suppressed. */
    static IOException writeFailure(IOException failure, IOException shutdownCause) {
        if (shutdownCause == null || failure == shutdownCause) return failure;
        IOException translated = new IOException(shutdownCause.getMessage(), shutdownCause);
        translated.addSuppressed(failure);
        return translated;
    }

    @Override
    void writeFailed() {
        IOException shuttingDown = shutdownCause;
        if (shuttingDown != null) {
            // A write of the shutdown (its GOAWAY) or after it: the connection ends for the
            // shutdown's reason.
            close(shuttingDown);
            return;
        }
        IOException failure = lastWriteFailure;
        PeerEnded ended = failure == null ? null : writeEnded(failure);
        if (ended != null) {
            writeEnded = ended;
            close(ended);
        } else {
            // (A stall of what carries this connection is the timeout of the exchange that wrote, which
            // was told. For the others the connection failed: they get no Stalled as a cause.)
            close(failure == null ? new IOException("writing to the server failed")
                    : new IOException("writing to the server failed: " + failure.getMessage(),
                            BoundedOutput.stalled(failure) ? null : failure));
        }
    }

    /** What the failed write that closed the connection was, when the peer's reset caused it. */
    private volatile PeerEnded writeEnded;

    /**
     * The peer's reset, when {@code failure}, a write that failed, is one: a {@link
     * java.net.SocketException} (reset, broken pipe) on a connection that is not closing on its own.
     */
    private PeerEnded writeEnded(IOException failure) {
        return peerEnded(failure) instanceof PeerEnded p ? p : null;
    }

    @Override
    FrameDirection receivedDirection() {
        return FrameDirection.FROM_SERVER;
    }

    @Override
    FrameDirection sentDirection() {
        return FrameDirection.TO_SERVER;
    }

    @Override
    FlowContext flowOf(Stream s) {
        return ((StreamState) s).flowContext;
    }

    @Override
    FlowContext flowOf(int streamId) {
        if (streamId == 0) return null;
        stateLock.lock();
        try {
            StreamState s = streams.get(streamId);
            return s == null ? null : s.flowContext;
        } finally {
            stateLock.unlock();
        }
    }

    @Override
    long frameConnectionId() {
        return owner instanceof ClientConnection c ? c.connectionFlowContext().getConnectionId() : -1;
    }

    @Override
    InetSocketAddress frameClientAddress() {
        return owner instanceof ClientConnection c ? c.connectionFlowContext().getClientAddress() : null;
    }

    @Override
    String frameServer() {
        return carrier.hostAndPort;
    }

    // ---------------------------------------------------------------------------------------
    // The connection
    // ---------------------------------------------------------------------------------------

    /**
     * Sends the connection preface and SETTINGS, reads the server's SETTINGS (so its limits are
     * known before the first stream), then starts reading frames on a thread of its own.
     */
    void start() throws IOException {
        start(0);
    }

    /** {@link #start()}, which fails once {@code limitNanos} (0 for no limit) have passed without the server's SETTINGS. */
    void start(long limitNanos) throws IOException {
        try {
            startUp(limitNanos);
        } catch (IOException | RuntimeException | Error e) {
            // However starting fails, an Error too (a timer or thread that could not start, or the
            // memory for the GOAWAY): the connection closes, its
            // carrier and its timers with it. What fails meanwhile is kept with the failure; an
            // Error, the GOAWAY's, is thrown in its place, with it.
            Throwable failure = e;
            try {
                if (e instanceof Http2Exception h2) awaitWritten(writeGoAway(0, h2.errorCode(), h2.getMessage()));
            } catch (Error goAway) {
                goAway.addSuppressed(e);
                failure = goAway;
            } catch (RuntimeException goAway) {
                e.addSuppressed(goAway);
            }
            // (Not a throwable to itself: one instance may be thrown twice, a preallocated one say.)
            try {
                close(e instanceof IOException io ? io : new IOException(e));
            } catch (RuntimeException | Error closing) {
                if (closing != failure) failure.addSuppressed(closing);
            }
            try {
                closeTracked();
            } catch (RuntimeException | Error closing) {
                if (closing != failure) failure.addSuppressed(closing);
            }
            // (Last: after the connection's bytes are reported.)
            try {
                carrier.fireDisconnected();
            } catch (RuntimeException | Error closing) {
                if (closing != failure) failure.addSuppressed(closing);
            }
            if (failure instanceof Error error) throw error;
            throw e;
        }
    }

    /** By the server's {@code --throttle}: here, or where a connection in a tunnel on another's stream is written. */
    @Override
    boolean throttled() {
        return server.writeLimiter.rate() > 0;
    }

    @Override
    boolean answerAtOnce(int bytes) {
        return server.writeLimiter.answerAtOnce(bytes);
    }

    private void startUp(long limitNanos) throws IOException {
        // (Nobody else has it yet: the limit of the request it is made for ends its writes.)
        shared = false;
        Socket socket = carrier.socket;
        // Raw socket streams, throttled like the carrier's; the carrier's own reader and writer,
        // which nothing has used yet, are left alone. Bytes are counted per stream, by frame. A
        // carrier that is a tunnel on a stream of another HTTP/2 connection (to a chained proxy)
        // is throttled and counted in its cluster by that connection.
        boolean overStream = carrier.overHttp2Stream();
        InputStream raw = socket.getInputStream();
        OutputStream rawOut = timed(socket.getOutputStream());
        if (!overStream) {
            raw = server.readLimiter.wrap(raw);
            rawOut = server.writeLimiter.wrapShared(rawOut);
        }
        ProxyStats.ClusterStats cluster = carrier.cluster;
        if (cluster.enabled && !overStream) {
            raw = CountingStreams.counting(raw, cluster.cxRxBytes::add);
            rawOut = CountingStreams.counting(rawOut, cluster.cxTxBytes::add);
        }
        InputStream is = new BufferedInputStream(raw, 16_384);
        // Skipped frames too: they are the connection's bytes.
        countedIn = new TrackedBytes.CountingInput(is, 0);
        if (!server.trackers.isEmpty()) {
            // (The connection's own bytes are no exchange's: a context of the connection's, with its
            // server, and no client or user.)
            FlowContext noClient = new FlowContext(0, () -> null, () -> null, new org.microproxy.ClientDetails());
            connectionFlow = new FullFlowContext(noClient, carrier.hostAndPort, carrier.chainedProxy,
                    carrier.remoteAddress, carrier::serverSslSession);
            tracked = new TrackedBytes(connectionFlow, (flow, inbound, n) -> server.trackers.fire(inbound
                    ? t -> t.bytesReceivedFromServer((FullFlowContext) flow, n)
                    : t -> t.bytesSentToServer((FullFlowContext) flow, n)));
        }
        countedOut = new CountingOutput(new BufferedOutputStream(tracked == null ? rawOut : countingFirst(rawOut), 16_384));
        reader = new FrameReader(countedIn);
        // Extension frames are skipped unread unless an interceptor is to see them, or, with
        // coalescing, they are ORIGIN frames.
        reader.setDeliverUnknownFrames(frames != null);
        reader.setDeliverOriginFrames(coalescing != null);
        int maxBlock = maxHeaderBlock(maxHeaderListSize);
        reader.setMaxHeaderBlockSize(maxBlock);
        decoder = new HpackDecoder();
        decoder.setMaxHeaderListSize(maxHeaderListSize);
        decoder.setMaxStringLength(clamped(2L * maxBlock));
        startWriting(countedOut);
        Http2Settings ours = profile != null ? profile.localSettings() : Http2Settings.builder()
                .enablePush(false)
                .initialWindowSize(options.initialWindowSize())
                .maxHeaderListSize(maxHeaderListSize)
                .build();
        // the server may use as large a table as we advertise
        if (profile != null) decoder.setMaxHeaderTableSize((int) ours.headerTableSize());
        int connectionIncrement = options.connectionWindowSize() - Http2Settings.DEFAULT_INITIAL_WINDOW_SIZE;
        stateLock.lock();
        try {
            if (connectionIncrement > 0) flow.onWindowUpdateSent(0, connectionIncrement);
        } finally {
            stateLock.unlock();
        }
        Frame first;
        try (Tls.TimeLimit limit = new Tls.TimeLimit(socket, limitNanos)) {
            if (profile != null) {
                writePreface(true, profile.settings(), connectionIncrement);
            } else {
                writePreface(true, ours, connectionIncrement);
            }
            int idle = server.idleTimeoutMillis();
            socket.setSoTimeout(idle > 0 ? idle : (int) options.settingsAckTimeout().toMillis());
            first = reader.readFrame();
            limit.kept("no SETTINGS from the server in time");
        }
        if (!(first instanceof Frame.Settings settings) || settings.ack()) {
            throw Http2Exception.connectionError(ErrorCode.PROTOCOL_ERROR, "the server preface must be SETTINGS");
        }
        countRead(first);
        onFrame(settings);
        socket.setSoTimeout(0);
        shared = true;
        LOG.log(Level.DEBUG, logPrefix + "HTTP/2 to the " + peer()
                + (socket instanceof SSLSocket ? " (ALPN h2)" : " (prior knowledge)") + ", at most "
                + describe(peerSettings.maxConcurrentStreams()) + " streams");
        long tick = tickMillis();
        ScheduledFuture<?> ticking = TIMERS.scheduleWithFixedDelay(this::tick, tick, tick, TimeUnit.MILLISECONDS);
        watchdog = ticking;
        // (Closed meanwhile, before there was one to cancel: it would keep the connection for good.)
        if (closing.get()) ticking.cancel(false);
        origins.closing.start(server.name + (toProxy ? "-h2-proxy-" : tunnel ? "-h2-tunnel-" : "-h2-upstream-")
                + carrier.hostAndPort, this::run);
    }

    /**
     * Starts the connection's age, for the upstream max_connection_duration: once the exchange it was
     * made for has its stream, which it would not get if the server took that long to send its SETTINGS.
     */
    void startAge() {
        UpstreamConnectionLimits limits = server.upstreamLimits;
        // (An agent's tunnel is the relay's only way to it: the upstream connection limits, for
        // connections the proxy makes and can make again, do not retire it.)
        if (tunnel || limits.maxDurationNanos() == 0) return;
        long now = System.nanoTime();
        stateLock.lock();
        try {
            agedFrom = now;
        } finally {
            stateLock.unlock();
        }
        lifetime = UpstreamConnectionLimits.schedule(() -> retire(UpstreamConnectionLimits.Reason.MAX_DURATION),
                limits.untilExpiry(now, now));
        if (closed) lifetime.cancel(false);
    }

    private static String describe(long limit) {
        return limit == Http2Settings.UNLIMITED ? "unlimited" : Long.toString(limit);
    }

    private void run() {
        IOException failure = null;
        CountDownLatch goAway = null;
        reading = Thread.currentThread();
        try {
            readFrames();
        } catch (Http2Exception e) {
            LOG.log(Level.DEBUG, logPrefix + "HTTP/2 " + e.getMessage());
            failure = e;
            // (First: a stream opened after the GOAWAY would have nobody to read its answer.)
            ending();
            goAway = writeGoAway(0, e.errorCode(), e.getMessage());
        } catch (IOException e) {
            if (!closed) LOG.log(Level.DEBUG, logPrefix + "HTTP/2 connection to the server failed: " + e);
            failure = e;
        } catch (RuntimeException e) {
            LOG.log(Level.WARNING, logPrefix + "unexpected error on the HTTP/2 connection to the server", e);
            failure = new IOException(e);
        } finally {
            // (However the close ends, a chained proxy's disconnected() that throws say, the bytes are
            // reported and then the trackers told.)
            ending();
            if (goAway != null) awaitWritten(goAway);
            else awaitHanded();
            reading = null;
            try {
                close(peerEnded(failure != null ? failure : new EOFException("the server closed the HTTP/2 connection")));
            } finally {
                try {
                    closeTracked();
                } finally {
                    // (Last: after the connection's bytes are reported.)
                    carrier.fireDisconnected();
                }
            }
        }
    }

    /**
     * What the reading of frames failing with {@code failure} means for the streams: the peer
     * closing the connection ({@link EOFException}) or resetting it ({@link java.net.SocketException}),
     * unless the connection is closing already (the failure is then the socket we closed), is a
     * {@link PeerEnded}. A GOAWAY with an error before it is its reason. Other failures (a timeout,
     * a protocol error) are as they were. Once the proxy has begun to shut the connection down, its
     * end (a close or a reset) is the proxy's: the shutdown's reason.
     */
    private IOException peerEnded(IOException failure) {
        return peerEnded(failure, closing.get(), shutdownCause, goAwayError, peer());
    }

    /** {@link #peerEnded(IOException)} for a connection that is {@code closing}, or not, with the GOAWAY's error, if any. */
    static IOException peerEnded(IOException failure, boolean closing, ErrorCode goAway, String peer) {
        return peerEnded(failure, closing, null, goAway, peer);
    }

    /**
     * {@link #peerEnded(IOException)} for a connection that is {@code closing}, or not, that the
     * proxy began to shut down for {@code shuttingDown} (null if it did not), with the GOAWAY's
     * error, if any.
     */
    static IOException peerEnded(IOException failure, boolean closing, IOException shuttingDown, ErrorCode goAway,
            String peer) {
        if (closing) return failure;
        if (shuttingDown != null && (failure instanceof EOFException || failure instanceof java.net.SocketException)) {
            // The connection's end, which the shutdown's GOAWAY may have brought on.
            return shuttingDown;
        }
        String why = goAway != null ? " after GOAWAY (" + goAway + ")" : "";
        if (failure instanceof EOFException) {
            return new PeerEnded(goAway != null ? PeerEnded.Kind.RESET : PeerEnded.Kind.CLOSED, goAway,
                    "the " + peer + " closed the HTTP/2 connection" + why, failure);
        }
        if (failure instanceof java.net.SocketException) {
            return new PeerEnded(PeerEnded.Kind.RESET, goAway,
                    "the HTTP/2 connection to the " + peer + " was reset" + why + ": " + failure.getMessage(), failure);
        }
        return failure;
    }

    private void readFrames() throws IOException {
        while (true) {
            Frame frame;
            try {
                frame = reader.readFrame();
            } catch (Http2Exception e) {
                stats.rxMessagingError.inc();
                // (A frame that failed to decode is the connection's, counted before what answers it.)
                countRead(null);
                if (e.isConnectionError()) throw e;
                resetStream(e.streamId(), e.errorCode(), e);
                checkFlood();
                continue;
            }
            if (frame == null) return;
            countRead(frame);
            try {
                onFrame(frame);
            } catch (Http2Exception e) {
                stats.rxMessagingError.inc();
                if (e.isConnectionError()) throw e;
                resetStream(e.streamId(), e.errorCode(), e);
            }
            checkFlood();
        }
    }

    private void onFrame(Frame frame) throws IOException {
        if (frames != null) {
            intercepted(frame);
            return;
        }
        switch (frame) {
            case Frame.Headers h -> onHeaders(h);
            case Frame.Data d -> onData(d.streamId(), d.flowControlledLength(), d.data(), d.endStream());
            case Frame.Settings s -> {
                if (!s.ack()) applySettings(s);
            }
            case Frame.Ping p -> onPing(p);
            case Frame.WindowUpdate w -> onWindowUpdate(w);
            case Frame.RstStream r -> onRstStream(r);
            case Frame.GoAway g -> onGoAway(g);
            case Frame.Priority p -> {
                // deprecated; ignored
            }
            case Frame.PushPromise p ->
                    throw Http2Exception.connectionError(ErrorCode.PROTOCOL_ERROR, "PUSH_PROMISE with push disabled");
            case Frame.Continuation c -> throw Http2Exception.connectionError(ErrorCode.PROTOCOL_ERROR, "stray CONTINUATION");
            case Frame.Unknown u -> {
                // Extension frames are ignored (RFC 9113 section 5.5), but for ORIGIN with coalescing.
                if (OriginFrame.isOrigin(u)) onOrigin(u.payload());
            }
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
            case Frame.Headers h -> onHeaders(h);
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
                        onHeaders(id, x.endStream(), Http2Frames.codecFields(x.fields()), null);
                    }
                }
                if (wire > 0) onData(id, wire, EMPTY, false);
            }
            case Frame.Settings s -> {
                List<Http2Frame> out = received(Http2Frames.toPublic(s));
                if (!s.ack()) applySettings((Frame.Settings) Http2Frames.toCodec(out.getFirst()));
            }
            case Frame.RstStream r -> onRstStream((Frame.RstStream) Http2Frames.toCodec(received(Http2Frames.toPublic(r)).getFirst()));
            case Frame.GoAway g -> onGoAway((Frame.GoAway) Http2Frames.toCodec(received(Http2Frames.toPublic(g)).getFirst()));
            case Frame.Ping p -> {
                received(Http2Frames.toPublic(p));
                onPing(p);
            }
            case Frame.WindowUpdate w -> {
                received(Http2Frames.toPublic(w));
                onWindowUpdate(w);
            }
            case Frame.Priority p -> received(Http2Frames.toPublic(p)); // then ignored, edited or not
            case Frame.Unknown u -> {
                // Then ignored, edited or not, but for what the interceptor leaves of ORIGIN frames.
                for (Http2Frame f : received(Http2Frames.toPublic(u))) {
                    if (f instanceof Http2Frame.Unknown x && x.type() == FrameType.ORIGIN && x.streamId() == 0) {
                        onOrigin(x.payload());
                    }
                }
            }
            case Frame.PushPromise p ->
                    throw Http2Exception.connectionError(ErrorCode.PROTOCOL_ERROR, "PUSH_PROMISE with push disabled");
            case Frame.Continuation c -> throw Http2Exception.connectionError(ErrorCode.PROTOCOL_ERROR, "stray CONTINUATION");
        }
    }

    // ---------------------------------------------------------------------------------------
    // Frames from the server
    // ---------------------------------------------------------------------------------------

    /** Answers a PING; on a {@link #tunnel}, takes the answer to its own keepalive PING. */
    private void onPing(Frame.Ping p) throws IOException {
        if (!p.ack()) {
            answerPing(p);
        } else if (tunnel && pingSentNanos != 0 && p.opaqueData() == pingData) {
            lastPingAnsweredNanos = nanoTime();
            pingSentNanos = 0;
        }
    }

    private void onHeaders(Frame.Headers h) throws IOException {
        int id = h.streamId();
        // Decoded first, whatever becomes of the stream, to keep HPACK in step.
        List<HeaderField> fields = null;
        HeaderListSizeException tooLarge = null;
        try {
            fields = decoder.decode(id, h.fieldBlock());
        } catch (HeaderListSizeException e) {
            tooLarge = e;
            stats.headerOverflow.inc();
        }
        if (frames == null || tooLarge != null) {
            onHeaders(id, h.endStream(), fields, tooLarge);
            return;
        }
        for (Http2Frame f : received(new Http2Frame.Headers(id, Http2Frames.fields(fields), h.endStream()))) {
            if (f instanceof Http2Frame.Headers x) onHeaders(id, x.endStream(), Http2Frames.codecFields(x.fields()), null);
        }
    }

    /** A HEADERS frame on stream {@code id}, its block decoded ({@code tooLarge} if it was over the limit). */
    private void onHeaders(int id, boolean endStream, List<HeaderField> fields, HeaderListSizeException tooLarge)
            throws IOException {
        StreamState s;
        boolean trailers;
        stateLock.lock();
        try {
            s = known(id, "HEADERS");
            if (s == null) {
                stats.headersCbNoStream.inc();
                return;
            }
            if (s.remoteClosed) throw Http2Exception.streamError(id, ErrorCode.STREAM_CLOSED, "HEADERS after END_STREAM");
            trailers = s.finalHead;
        } finally {
            stateLock.unlock();
        }
        if (tooLarge != null) throw tooLarge;
        if (trailers) {
            if (!endStream) throw Http2Exception.streamError(id, ErrorCode.PROTOCOL_ERROR, "trailers without END_STREAM");
            HttpHeaders t = new HttpHeaders();
            for (HeaderField f : Http2Headers.validateTrailers(id, fields)) t.add(f.name(), f.value());
            stateLock.lock();
            try {
                if (s.reset) return;
                if (!s.bodyless) Http2Headers.checkContentLength(id, s.declaredLength, s.received, true);
                stats.trailers.inc();
                s.trailers = t;
                s.remoteClosed = true;
                s.changed.signalAll();
                closeIfDone(s);
            } finally {
                stateLock.unlock();
            }
            return;
        }
        ResponseHeaders head = Http2Headers.toResponse(id, fields);
        int status = head.status();
        if (head.isInformational()) {
            if (status == 101) throw Http2Exception.streamError(id, ErrorCode.PROTOCOL_ERROR, "101 in HTTP/2");
            if (endStream) {
                if (toProxy && s.tunnel) {
                    stateLock.lock();
                    try {
                        s.endedBeforeAnswer = true;
                    } finally {
                        stateLock.unlock();
                    }
                }
                throw Http2Exception.streamError(id, ErrorCode.PROTOCOL_ERROR, "interim response with END_STREAM");
            }
            // (Counted as they come: an exchange whose client reads slowly has them wait here, and no
            // flow control holds them. One more than it takes is let through, which ends it.)
            if (s.interims.over()) {
                throw Http2Exception.streamError(id, ErrorCode.ENHANCE_YOUR_CALM, "too many interim responses");
            }
            s.interims.add(fields, HeaderField::name, HeaderField::value, maxHeaderListSize);
        }
        stateLock.lock();
        try {
            if (s.reset) return;
            boolean tunnel = s.tunnel && status / 100 == 2;
            boolean bodyless = !tunnel && (s.headRequest || status == 204 || status == 304);
            s.heads.addLast(toHttp1(head, endStream, bodyless, tunnel));
            if (!head.isInformational()) {
                s.finalHead = true;
                s.bodyless = bodyless;
                s.declaredLength = tunnel ? -1 : head.contentLength();
                if (endStream) {
                    if (!bodyless) Http2Headers.checkContentLength(id, s.declaredLength, 0, true);
                    s.remoteClosed = true;
                }
            }
            s.changed.signalAll();
            closeIfDone(s);
        } finally {
            stateLock.unlock();
        }
    }

    /**
     * The HTTP/1-style response the exchange logic relays: version HTTP/2.0, and, when the server
     * gave no {@code content-length}, a chunked body (with trailers, if any) or an empty one. A
     * response that opens a tunnel has no body to frame.
     */
    private static HttpResponse toHttp1(ResponseHeaders head, boolean endStream, boolean bodyless, boolean tunnel) {
        HttpHeaders headers = new HttpHeaders();
        for (HeaderField f : head.fields()) headers.add(f.name(), f.value());
        if (!bodyless && !tunnel && !head.isInformational() && head.contentLength() < 0) {
            if (endStream) {
                headers.set(HttpHeaderNames.CONTENT_LENGTH, "0");
            } else {
                headers.set(HttpHeaderNames.TRANSFER_ENCODING, "chunked");
            }
        }
        return new DefaultHttpResponse(HttpVersion.HTTP_2_0, HttpResponseStatus.valueOf(head.status()), headers);
    }

    /**
     * DATA on stream {@code id}: {@code length} bytes on the wire (with padding), counted against
     * the windows, and {@code data} for the stream. They differ by the padding, or when an
     * interceptor changed the data (and {@code length} is 0 for DATA it added).
     */
    private void onData(int id, int length, byte[] data, boolean endStream) throws IOException {
        int credit;
        int streamCredit = 0;
        StreamState s = null;
        Http2Exception streamError = null;
        stateLock.lock();
        try {
            if (neverOpened(id)) {
                throw Http2Exception.connectionError(ErrorCode.PROTOCOL_ERROR, "DATA on idle stream " + id);
            }
            // The connection's window is credited back as data arrives, whatever becomes of it.
            pendingConnectionCredit += length;
            try {
                flow.onDataReceived(id, length);
                buffer(id, length, data, endStream);
                // Bytes the exchange will not read are credited back without waiting for its reads,
                // which may never come (when an interceptor emptied the DATA, say).
                s = streams.get(id);
                if (s != null && !s.reset && !s.remoteClosed && s.unacked >= options.initialWindowSize() / 2) {
                    streamCredit = s.unacked;
                    s.unacked = 0;
                    flow.onWindowUpdateSent(id, streamCredit);
                }
            } catch (Http2Exception e) {
                if (e.isConnectionError()) throw e;
                streamError = e;
            }
            credit = takeConnectionCredit();
        } finally {
            stateLock.unlock();
        }
        sendWindowUpdates(s, id, streamCredit, credit);
        if (streamError != null) throw streamError;
    }

    /** Hands a DATA frame's data to its stream. Holds stateLock. */
    private void buffer(int id, int length, byte[] data, boolean endStream) throws Http2Exception {
        StreamState s = streams.get(id);
        if (s == null || s.reset) return; // ignored, as in known
        if (!s.finalHead) {
            // Still a malformed response (RFC 9113 section 8.1.1: a stream error), but one that a
            // chained proxy's CONNECT reports as the stream ended with no answer.
            if (endStream && toProxy && s.tunnel) s.endedBeforeAnswer = true;
            throw Http2Exception.streamError(id, ErrorCode.PROTOCOL_ERROR, "DATA before the response head");
        }
        if (s.remoteClosed) throw Http2Exception.streamError(id, ErrorCode.STREAM_CLOSED, "DATA after END_STREAM");
        if (!s.bodyless) Http2Headers.checkContentLength(id, s.declaredLength, s.received + data.length, endStream);
        // Padding is never read: it is credited back with the data. So is what an interceptor
        // removed, and what it added (negative) is taken from the credit the exchange's reads give back.
        s.unacked += length - data.length;
        s.received += data.length;
        if (data.length > 0 && !s.bodyless) {
            s.inbound.addLast(data);
            s.buffered += data.length;
        } else {
            s.unacked += data.length;
        }
        if (endStream) s.remoteClosed = true;
        s.changed.signalAll();
        closeIfDone(s);
    }

    private void onWindowUpdate(Frame.WindowUpdate update) throws IOException {
        int id = update.streamId();
        stateLock.lock();
        try {
            if (id != 0 && neverOpened(id)) {
                throw Http2Exception.connectionError(ErrorCode.PROTOCOL_ERROR, "WINDOW_UPDATE on idle stream " + id);
            }
            flow.onWindowUpdateReceived(id, update.increment());
            windowOpened.signalAll();
        } finally {
            stateLock.unlock();
        }
    }

    private void onRstStream(Frame.RstStream rst) throws IOException {
        stats.rxReset.inc();
        int id = rst.streamId();
        StreamState s;
        stateLock.lock();
        try {
            if (neverOpened(id)) {
                throw Http2Exception.connectionError(ErrorCode.PROTOCOL_ERROR, "RST_STREAM on idle stream " + id);
            }
            s = streams.get(id);
            if (s == null) return;
            // (Also if it is cancelled, and its RST_STREAM waits to be written: none goes out after the server's.)
            s.rstWritten = true;
            if (s.reset) return;
            // REFUSED_STREAM: not processed at all, so it may be retried (RFC 9113 section 8.7).
            IOException cause = rst.error() == ErrorCode.REFUSED_STREAM
                    ? new Unprocessed("the server refused stream " + id)
                    : new PeerEnded(PeerEnded.Kind.RESET, rst.error(),
                            "the " + peer() + " reset stream " + id + " (" + rst.error() + ")", null);
            s.markReset(cause);
            forget(s);
            windowOpened.signalAll();
        } finally {
            stateLock.unlock();
        }
        LOG.log(Level.DEBUG, s.logPrefix + "server reset stream " + id + " (" + rst.error() + ")");
    }

    /**
     * An ORIGIN frame (RFC 8336): with coalescing, the origins it names are those the connection
     * serves from now on. A malformed one is ignored, as an extension frame may be.
     */
    private void onOrigin(byte[] payload) {
        if (coalescing == null) return;
        List<String> named;
        try {
            named = OriginFrame.decode(payload);
        } catch (IllegalArgumentException e) {
            LOG.log(Level.DEBUG, logPrefix + "ignoring a malformed ORIGIN frame: " + e.getMessage());
            return;
        }
        LOG.log(Level.DEBUG, logPrefix + "server's ORIGIN frame names " + named);
        origins.origins(this, named);
    }

    /**
     * The server answered {@code 421 Misdirected Request} to a request for {@code hostAndPort},
     * an authority coalesced onto this connection: it is not coalesced here again.
     */
    void misdirected(String hostAndPort) {
        origins.misdirected(this, hostAndPort);
    }

    private void onGoAway(Frame.GoAway goAway) {
        stats.goawayReceived.inc();
        int last = goAway.lastStreamId();
        int unprocessed = 0;
        boolean idle;
        if (goAway.error() != ErrorCode.NO_ERROR) goAwayError = goAway.error();
        stateLock.lock();
        try {
            goingAway = true;
            for (StreamState s : List.copyOf(streams.values())) {
                if (s.id > last && !s.reset) {
                    // Never processed: the exchange may retry it on another connection.
                    s.rstWritten = true;
                    s.markReset(new Unprocessed("the server sent GOAWAY before processing stream " + s.id));
                    forget(s);
                    unprocessed++;
                }
            }
            idle = reserved == 0;
            windowOpened.signalAll();
        } finally {
            stateLock.unlock();
        }
        LOG.log(Level.DEBUG, logPrefix + "server sent GOAWAY (" + goAway.error() + ", last stream " + last + ")"
                + (unprocessed > 0 ? "; " + unprocessed + " streams to retry" : ""));
        origins.remove(this);
        if (idle) close(new IOException("the server sent GOAWAY"));
    }

    /** Whether the proxy has opened no stream {@code id}; the server cannot open one. Holds stateLock. */
    private boolean neverOpened(int id) {
        return (id & 1) == 0 || id < firstStreamId || id >= nextStreamId;
    }

    /**
     * The stream {@code id} refers to; null for one that closed, however long ago: its frame is
     * ignored. The server may send those of a cancelled stream until it reads the RST_STREAM, and any
     * number of others may have closed by then. Holds stateLock.
     */
    private StreamState known(int id, String frame) throws Http2Exception {
        if (neverOpened(id)) throw Http2Exception.connectionError(ErrorCode.PROTOCOL_ERROR, frame + " on idle stream " + id);
        StreamState s = streams.get(id);
        return s == null || s.reset ? null : s;
    }

    @Override
    void unjudged(Http2Exception e) {
        resetStream(e.streamId(), e.errorCode(), e);
    }

    /** Resets stream {@code id} for a stream error in what the server sent, failing its exchange. */
    private void resetStream(int id, ErrorCode code, IOException cause) {
        StreamState s;
        stateLock.lock();
        try {
            s = streams.get(id);
            if (s != null) {
                if (s.reset) return;
                IOException why = s.endedBeforeAnswer
                        ? new PeerEnded(PeerEnded.Kind.CLOSED, null,
                                "the " + peer() + " ended stream " + id + " before answering", cause)
                        : cause;
                s.markReset(new IOException("invalid response from the server: " + cause.getMessage(), why));
                // (It keeps its place among the server's concurrent streams until its RST_STREAM is out.)
                s.resetPending = true;
                windowOpened.signalAll();
            }
        } finally {
            stateLock.unlock();
        }
        LOG.log(Level.DEBUG, logPrefix + "resetting stream " + id + ": " + cause.getMessage());
        if (s != null) countReset(s);
        writeReset(s, id, code, s == null ? null : () -> cancelled(s, true));
    }

    // ---------------------------------------------------------------------------------------
    // Streams
    // ---------------------------------------------------------------------------------------

    /** Whether new streams can still be started here. */
    boolean usable() {
        stateLock.lock();
        try {
            return !goingAway && !closed && !ending && retired == null && !unused;
        } finally {
            stateLock.unlock();
        }
    }

    /**
     * Reserves room for one more stream within the server's SETTINGS_MAX_CONCURRENT_STREAMS; null
     * if there is none, or the connection takes no new streams. The stream that reaches the
     * upstream max_requests_per_connection is the connection's last: it is retired as that stream
     * is reserved. One past the upstream max_connection_duration is retired instead of reserving.
     * An agent's {@link #tunnel} is retired by neither limit. Nor is a stream reserved for a client
     * that has left ({@link ClientWaits#ended}; or {@link ClientWaits#overForStream}, if it is the {@code first} one, for the
     * request that made the connection).
     */
    StreamState reserve(boolean first, boolean headRequest, String logPrefix, FullFlowContext flowContext) {
        UpstreamConnectionLimits limits = server.upstreamLimits;
        UpstreamConnectionLimits.Reason retiring = null;
        StreamState s = null;
        stateLock.lock();
        try {
            if (goingAway || closed || ending || retired != null || unused
                    || (first ? ClientWaits.overForStream() : ClientWaits.ended())) return null;
            if (agedFrom != null && limits.expired(agedFrom, System.nanoTime())) {
                retiring = retired = UpstreamConnectionLimits.Reason.MAX_DURATION;
            } else if (reserved < peerSettings.maxConcurrentStreams()) {
                reserved++;
                lastActiveNanos = System.nanoTime();
                s = new StreamState(headRequest, logPrefix, flowContext);
                if (file != null && flowContext.getClientContext() instanceof ClientFlowContext of) s.user = file.begin(of.place());
                if (limits.exhausted(++streamsTaken) && !tunnel) {
                    retiring = retired = UpstreamConnectionLimits.Reason.MAX_REQUESTS;
                }
            }
        } finally {
            stateLock.unlock();
        }
        if (retiring != null) retired(retiring);
        if (s != null && tracked != null) {
            // The stream's bytes end with its exchange's record, before its flowEnded.
            s.account = tracked.settledAccount(flowContext);
            if (flowContext.getClientContext() instanceof ClientFlowContext flow) flow.upstreamBytes(s.account);
        }
        return s;
    }

    /**
     * Counts the RST_STREAM about to be sent for {@code s}: not for a response that has ended, which
     * limits on rapid resets do not count; but for an open tunnel, as some servers count every one.
     */
    private void countReset(StreamState s) {
        stateLock.lock();
        try {
            if (s.remoteClosed) return;
            if (resets.size() == MANY_RESETS) resets.removeFirst();
            resets.addLast(Http2Connection.rateClock.getAsLong());
        } finally {
            stateLock.unlock();
        }
    }

    /**
     * For how many nanoseconds the connection is tired: so many of its streams were reset that the
     * server may soon close it, so new ones go elsewhere if they can ({@link Http2Origins}). 0 if it
     * is not. Of no account on an agent's {@link #tunnel}, as the agent does not limit its users' resets.
     */
    long tiredFor() {
        stateLock.lock();
        try {
            if (resets.size() < MANY_RESETS) return 0;
            return Math.max(0, resets.peekFirst() + RESETS_NANOS - Http2Connection.rateClock.getAsLong());
        } finally {
            stateLock.unlock();
        }
    }

    /** A connection is about to be made because this one is tired: the only one until it has recovered from its resets so far. */
    void otherTried() {
        otherTriedUntil = Http2Connection.rateClock.getAsLong() + tiredFor();
    }

    boolean wasOtherTried() {
        return otherTriedUntil != null && otherTriedUntil - Http2Connection.rateClock.getAsLong() > 0;
    }

    /**
     * Retires the connection for {@code reason} (the upstream limits), unless it is retired or going
     * away already: it takes no new streams, and closes once its streams are done, or at the drain
     * timeout.
     */
    void retire(UpstreamConnectionLimits.Reason reason) {
        stateLock.lock();
        try {
            if (goingAway || closed || ending || retired != null || unused) return;
            retired = reason;
        } finally {
            stateLock.unlock();
        }
        retired(reason);
    }

    /**
     * Closes the connection if no stream is reserved on it, for {@code why}: checked, and the
     * connection marked to take no new streams, under the reservation lock, so a stream reserved
     * meanwhile keeps it open. Not counted as the upstream limits' retirements are.
     */
    void retireUnused(String why) {
        stateLock.lock();
        try {
            if (reserved > 0 || goingAway || closed || ending || retired != null || unused) return;
            unused = true;
        } finally {
            stateLock.unlock();
        }
        origins.remove(this);
        shutdown(why);
    }

    /**
     * The connection was just retired for {@code reason}: counted, no longer offered to exchanges,
     * and closed now if it has no streams, else once they end. Retired for its age, it has the drain
     * timeout too ({@link #drainTimedOut}); retired for its requests, it has none, as in Envoy: its
     * last stream is one the limit allowed, which the timeout would fail.
     */
    private void retired(UpstreamConnectionLimits.Reason reason) {
        reason.count(carrier.cluster);
        origins.remove(this);
        int streamsLeft;
        stateLock.lock();
        try {
            streamsLeft = reserved;
        } finally {
            stateLock.unlock();
        }
        LOG.log(Level.DEBUG, logPrefix + "retired (" + reason + "), " + streamsLeft + " streams left");
        if (streamsLeft == 0) {
            // (On a thread of its own: this may run under the origins' lock, or on a timer.)
            Thread.ofVirtual().start(() -> shutdown("retired: " + reason));
            return;
        }
        long drainNanos = server.upstreamLimits.drainNanos();
        if (reason == UpstreamConnectionLimits.Reason.MAX_DURATION && drainNanos > 0) {
            drain = UpstreamConnectionLimits.schedule(() -> drainTimedOut(reason), drainNanos);
            if (closed) drain.cancel(false);
        }
    }

    /**
     * The drain timeout of a connection retired for {@code reason} has passed: its streams in
     * progress fail, and it closes. A stream that carries a tunnel (a {@code CONNECT} to a chained
     * proxy, or a WebSocket) is not cut, though: the others are reset, and the connection closes
     * once the last tunnel ends.
     */
    private void drainTimedOut(UpstreamConnectionLimits.Reason reason) {
        String why = "drain timeout after it was retired (" + reason + ")";
        List<StreamState> cut = new ArrayList<>();
        boolean tunnels = false;
        stateLock.lock();
        try {
            if (closed) return;
            for (StreamState s : streams.values()) {
                if (s.reset) continue;
                if (s.tunnel) {
                    tunnels = true;
                } else {
                    cut.add(s);
                }
            }
            if (tunnels) {
                drained = true;
                IOException cause = new UpstreamConnectionLimits.DrainTimedOut(
                        "the HTTP/2 connection to the server closed: " + why);
                for (StreamState s : cut) s.markReset(cause);
                windowOpened.signalAll();
            }
        } finally {
            stateLock.unlock();
        }
        if (!tunnels) {
            shutdown(why, new UpstreamConnectionLimits.DrainTimedOut("HTTP/2 connection to the server closed: " + why));
            return;
        }
        LOG.log(Level.DEBUG, logPrefix + why + ": " + cut.size() + " streams cut, waiting for its tunnels");
        // (Each exchange gives its stream up as it fails, which closes the connection after the last.)
        for (StreamState s : cut) writeReset(s, s.id, ErrorCode.CANCEL);
    }

    /**
     * Starts stream {@code s} with its request head. The stream gets its id here, under {@link
     * #writeLock}, so ids reach the server in order.
     *
     * @throws Unprocessed if the connection can take no new stream: nothing was sent
     */
    void open(StreamState s, List<HeaderField> fields, boolean endStream) throws IOException {
        if (!lockWritesInTime()) throw noTurn();
        try {
            if (writesFailed || closed) throw new Unprocessed("the HTTP/2 connection to the server closed");
            stateLock.lock();
            try {
                if (s.reset) throw s.failure();
                if (drained || ending) throw new Unprocessed("the HTTP/2 connection to the server is closing");
                if (goingAway || closed || nextStreamId > Integer.MAX_VALUE) {
                    goingAway = true;
                    throw new Unprocessed("the HTTP/2 connection to the server takes no new streams");
                }
                // An agent may have paused since the stream was reserved. Its SETTINGS are acknowledged
                // under writeLock, after this sees them: from then on it counts what it refuses.
                if (tunnel && streams.size() >= peerSettings.maxConcurrentStreams()) {
                    throw new Unprocessed("the agent takes no new streams now");
                }
                s.id = (int) nextStreamId;
                s.unopened = true;
                nextStreamId += 2;
                streams.put(s.id, s);
                flow.addStream(s.id);
                stats.streamsActive.inc();
                s.localClosed = endStream;
                s.tunnel = fields.stream().anyMatch(f -> f.name().equals(":method") && f.value().equals("CONNECT"));
            } finally {
                stateLock.unlock();
            }
            List<HeaderField> wire = profile != null ? withProfile(fields) : fields;
            try {
                if (frames == null) {
                    Frame.PrioritySpec priority = profile != null ? profile.priority(wire) : null;
                    writeOpening(s, () -> writer.writeHeaders(s.id, encoder.encode(wire), endStream, priority));
                } else {
                    // Under writeLock, so that ids reach the server in order whatever the interceptor does.
                    List<Http2Frame> out = sent(s, new Http2Frame.Headers(s.id, Http2Frames.fields(wire), endStream));
                    writeOpening(s, () -> writeFrames(s, out));
                }
            } catch (java.net.SocketException e) {
                // The write that reset the connection: the peer's reset, as the reader would see it.
                PeerEnded ended = writeEnded;
                if (toProxy && ended != null && ended.getCause() == e) throw ended;
                throw e;
            }
        } finally {
            unlockWrites();
        }
    }

    /** A request's fields as the profile's browser sends them: its pseudo-header order, and {@code te: trailers} if it always sends one. */
    private List<HeaderField> withProfile(List<HeaderField> fields) {
        List<HeaderField> wire = profile.order(fields);
        if (profile.teTrailers() && wire.stream().noneMatch(f -> f.name().equals("te"))) {
            wire = new ArrayList<>(wire);
            wire.add(new HeaderField("te", "trailers"));
        }
        return wire;
    }

    /** Writes request data for {@code s}; with {@code endStream} the request is complete. */
    void send(StreamState s, byte[] data, int off, int len, boolean endStream, boolean flush) throws IOException {
        writeData(s, data, off, len, endStream, flush);
        if (endStream) localEnded(s);
    }

    /** Writes the request's trailers for {@code s}, which end it. */
    void sendTrailers(StreamState s, List<HeaderField> fields) throws IOException {
        writeHeaders(s, fields, true);
        localEnded(s);
    }

    /** Whether the request on {@code s} may still be sent: not ended, nor the stream reset. */
    boolean sending(StreamState s) {
        stateLock.lock();
        try {
            return !s.localClosed && !s.reset;
        } finally {
            stateLock.unlock();
        }
    }

    private void localEnded(StreamState s) {
        stateLock.lock();
        try {
            s.localClosed = true;
            closeIfDone(s);
        } finally {
            stateLock.unlock();
        }
    }

    /**
     * Waits up to {@code nanos} for the next response head (or the stream's end or reset); returns
     * whether there is something to read.
     */
    boolean awaitHead(StreamState s, long nanos) throws IOException {
        stateLock.lock();
        try {
            long remaining = nanos;
            while (s.heads.isEmpty() && !s.reset && !s.remoteClosed) {
                if (remaining <= 0) return false;
                remaining = s.changed.awaitNanos(remaining);
            }
            return true;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new InterruptedIOException("interrupted waiting for the server");
        } finally {
            stateLock.unlock();
        }
    }

    /** The next response head; heads that arrived before a reset are still returned. */
    HttpResponse takeHead(StreamState s) throws IOException {
        stateLock.lock();
        try {
            HttpResponse head = s.heads.pollFirst();
            if (head != null) return head;
            if (s.reset) throw s.failure();
            throw new EOFException("the server ended stream " + s.id + " without a response");
        } finally {
            stateLock.unlock();
        }
    }

    /**
     * The exchange is done with {@code s}: a stream still open either way is reset ({@code
     * CANCEL}), and its slot is given back.
     */
    void cancel(StreamState s) {
        cancel(s, cancelling(s));
    }

    /** Resets {@code s} if it is to be ({@code rst}). Its place is given back whatever the write throws. */
    private void cancel(StreamState s, boolean rst) {
        endIfStuck();
        if (rst) {
            countReset(s);
            writeReset(s, s.id, ErrorCode.CANCEL, () -> cancelled(s, true));
        } else {
            cancelled(s, false);
        }
    }

    /** How long a write may take once a stream is cancelled, if nobody uses the connection any more. (Shorter in tests.) */
    static volatile long stuckNanos = TimeUnit.SECONDS.toNanos(1);
    /** Run as {@link #endIfStuck} looks, with {@link Tls#TEST_HOOKS}. */
    static volatile Runnable looked = () -> {};
    /** When the write in progress began to wait for the socket, or 0. */
    private volatile long socketWriteNanos;

    /**
     * Since when the write in progress waits for the socket, or 0. That of a connection in a tunnel on
     * another's stream is the other's: before that, it waits for its turn there, or for window.
     */
    private long waitingForSocket() {
        long own = socketWriteNanos;
        return own != 0 && carrier.through instanceof Http2UpstreamStream tunnel
                ? tunnel.connection().waitingForSocket() : own;
    }

    /** {@code out}, the socket's, with {@link #socketWriteNanos} kept. */
    private OutputStream timed(OutputStream out) {
        return new java.io.FilterOutputStream(out) {
            @Override
            public void write(int b) throws IOException {
                write(new byte[] {(byte) b}, 0, 1);
            }

            @Override
            public void write(byte[] b, int off, int len) throws IOException {
                socketWriteNanos = nanoTime();
                try {
                    out.write(b, off, len);
                } finally {
                    socketWriteNanos = 0;
                }
            }

            // (Where what goes to a stream of another connection is written.)
            @Override
            public void flush() throws IOException {
                socketWriteNanos = nanoTime();
                try {
                    out.flush();
                } finally {
                    socketWriteNanos = 0;
                }
            }
        };
    }

    /** {@link #endIfStuck} is to look. */
    private final AtomicBoolean looking = new AtomicBoolean();

    /**
     * A stream was cancelled, or its exchange done with it since the server reset it, maybe amid a write
     * that goes on, as the server reads nothing: that does not end it, and the exchange may wait for it. A
     * frame is not cut on a connection that goes on, so the connection closes, once nobody else uses it.
     * (A write that throttling holds back goes on: only the socket's time counts.)
     */
    private void endIfStuck() {
        // (A tunnel is the agent's, and its PINGs tell whether it is alive.)
        if (tunnel || !looking.compareAndSet(false, true)) return;
        UpstreamConnectionLimits.schedule(() -> {
            looking.set(false);
            if (Tls.TEST_HOOKS) looked.run();
            // (The writer may be taken by one that has yet to write, a frame interceptor's say.)
            if (closed || !writeLock.isLocked() && cancelledStreams() == 0) return;
            long started = waitingForSocket();
            boolean used;
            stateLock.lock();
            try {
                if (closed) return;
                used = reserved > cancelledStreams() || started == 0 || nanoTime() - started < stuckNanos;
                if (!used) unused = true;
            } finally {
                stateLock.unlock();
            }
            if (used) {
                endIfStuck();
                return;
            }
            LOG.log(Level.DEBUG, logPrefix + "closing: the server reads nothing, and all streams are cancelled");
            close(new SocketTimeoutException("the server stopped reading"));
        }, stuckNanos);
    }

    /**
     * {@link #cancel} for a deadline's timer: the stream is reset here and now (its waits and
     * writes fail), and what is written (RST_STREAM, GOAWAY) is written on a thread of its own,
     * since the connection's writer may be held for long by another stream's write.
     */
    void cut(StreamState s) {
        boolean rst = cancelling(s);
        Thread.ofVirtual().name(server.name + "-h2-cut-" + s.id).start(() -> cancel(s, rst));
    }

    /**
     * Marks {@code s} cancelled: whether it is to be reset. It keeps its place among the peer's
     * concurrent streams until {@link #cancelled}, after the RST_STREAM: until the peer reads that,
     * the stream counts against its limit.
     */
    private boolean cancelling(StreamState s) {
        stateLock.lock();
        try {
            boolean rst = s.id != 0 && !s.reset && !(s.localClosed && s.remoteClosed);
            if (!s.reset && (rst || s.id == 0)) s.markReset(new IOException("stream " + s.id + " cancelled"));
            // (Whoever writes its RST_STREAM stops tracking it: not another cancel before that.)
            if (rst) s.resetPending = true;
            s.inbound.clear();
            s.buffered = 0;
            windowOpened.signalAll();
            return rst;
        } finally {
            stateLock.unlock();
        }
    }

    /**
     * Stops tracking a cancelled stream, and ends the connection if it was the last a closing one
     * had: by the thread that wrote its RST_STREAM ({@code wroteReset}), or by any when none is to be
     * written. One still to be written keeps the stream among the peer's concurrent streams.
     */
    private void cancelled(StreamState s, boolean wroteReset) {
        boolean idleAndGoingAway;
        UpstreamConnectionLimits.Reason retiredFor;
        stateLock.lock();
        try {
            if (wroteReset) {
                s.resetPending = false;
            } else if (s.resetPending) {
                return;
            }
            if (s.id != 0) {
                forget(s);
            } else {
                releaseSlot(s);
            }
            idleAndGoingAway = (goingAway || retired != null) && reserved == 0;
            retiredFor = goingAway ? null : retired;
            windowOpened.signalAll();
        } finally {
            stateLock.unlock();
        }
        if (idleAndGoingAway) {
            if (retiredFor != null) {
                shutdown("retired (" + retiredFor + "), its streams done");
            } else {
                close(new IOException("no streams left after GOAWAY"));
            }
        }
    }

    /** Closes {@code s} once both sides have ended it. Holds stateLock. */
    private void closeIfDone(StreamState s) {
        if (s.localClosed && s.remoteClosed) forget(s);
    }

    /** The stream is closed: stops tracking it and gives back its slot. Holds stateLock. */
    private void forget(StreamState s) {
        if (streams.remove(s.id, s)) {
            flow.removeStream(s.id);
            stats.streamsActive.dec();
        }
        releaseSlot(s);
    }

    private void releaseSlot(StreamState s) {
        if (s.holdsSlot) {
            s.holdsSlot = false;
            reserved--;
            if (file != null) {
                file.end(s.user);
                if (reserved == 0) file.idle();
            }
            lastActiveNanos = System.nanoTime();
        }
    }

    /** The exchange read {@code n} bytes of the response body: credits the stream's window back as needed. */
    private void consumed(StreamState s, int n) throws IOException {
        int credit = 0;
        stateLock.lock();
        try {
            s.unacked += n;
            if (!s.remoteClosed && !s.reset && streams.get(s.id) == s && s.unacked >= options.initialWindowSize() / 2) {
                credit = s.unacked;
                s.unacked = 0;
                flow.onWindowUpdateSent(s.id, credit);
            }
        } finally {
            stateLock.unlock();
        }
        sendWindowUpdates(s, s.id, credit, 0);
    }

    /** Takes the connection credit owed, once it is worth a WINDOW_UPDATE. Holds stateLock. */
    private int takeConnectionCredit() {
        int credit = pendingConnectionCredit;
        if (credit < options.connectionWindowSize() / 2) return 0;
        pendingConnectionCredit = 0;
        try {
            flow.onWindowUpdateSent(0, credit);
        } catch (Http2Exception e) {
            return 0; // cannot happen: the window never exceeds what the proxy granted
        }
        return credit;
    }

    /** The response body of {@code s}: its DATA frames, then its trailers. */
    MessageBody body(StreamState s) {
        return new Body(s);
    }

    private final class Body implements MessageBody {
        private final StreamState s;
        /** The end has been returned to the exchange. */
        private boolean done;

        Body(StreamState s) {
            this.s = s;
        }

        @Override
        public boolean hasBody() {
            stateLock.lock();
            try {
                return !s.bodyless && !(s.remoteClosed && s.inbound.isEmpty() && s.received == 0);
            } finally {
                stateLock.unlock();
            }
        }

        @Override
        public long declaredLength() {
            stateLock.lock();
            try {
                return s.declaredLength;
            } finally {
                stateLock.unlock();
            }
        }

        @Override
        public boolean isDone() {
            stateLock.lock();
            try {
                return done || (s.remoteClosed && s.inbound.isEmpty());
            } finally {
                stateLock.unlock();
            }
        }

        @Override
        public HttpContent next() throws IOException {
            if (done) return null;
            byte[] chunk;
            stateLock.lock();
            try {
                chunk = awaitChunk();
                if (chunk == null) {
                    done = true;
                    HttpHeaders t = s.trailers;
                    return t == null || t.isEmpty() ? LastHttpContent.empty() : new DefaultLastHttpContent(new byte[0], t);
                }
                s.inbound.pollFirst();
                if (s.headOffset > 0) {
                    chunk = Arrays.copyOfRange(chunk, s.headOffset, chunk.length);
                    s.headOffset = 0;
                }
                s.buffered -= chunk.length;
            } finally {
                stateLock.unlock();
            }
            consumed(s, chunk.length);
            return new DefaultHttpContent(chunk);
        }

        @Override
        public int read(byte[] dst, int off, int len) throws IOException {
            if (done) return -1;
            int n;
            stateLock.lock();
            try {
                byte[] chunk = awaitChunk();
                if (chunk == null) {
                    done = true;
                    return -1;
                }
                n = Math.min(len, chunk.length - s.headOffset);
                System.arraycopy(chunk, s.headOffset, dst, off, n);
                s.headOffset += n;
                if (s.headOffset == chunk.length) {
                    s.inbound.pollFirst();
                    s.headOffset = 0;
                }
                s.buffered -= n;
            } finally {
                stateLock.unlock();
            }
            consumed(s, n);
            return n;
        }

        /** The first buffered chunk, waiting for one; null at the end of the body. Holds stateLock. */
        private byte[] awaitChunk() throws IOException {
            int idle = s.readTimeoutMillis;
            long remaining = idle > 0 ? TimeUnit.MILLISECONDS.toNanos(idle) : Long.MAX_VALUE;
            try {
                while (s.inbound.isEmpty()) {
                    if (s.remoteClosed) return null;
                    if (s.reset) throw s.failure();
                    if (remaining <= 0) {
                        throw new SocketTimeoutException("no response data from the server for " + idle + " ms");
                    }
                    remaining = s.changed.awaitNanos(remaining);
                }
                return s.inbound.peekFirst();
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new InterruptedIOException("interrupted reading the response body");
            }
        }

        @Override
        public void awaitInput() throws IOException {
            if (done) return;
            stateLock.lock();
            try {
                awaitChunk();
            } finally {
                stateLock.unlock();
            }
        }

        @Override
        public HttpHeaders trailers() {
            stateLock.lock();
            try {
                return s.trailers != null ? s.trailers : new HttpHeaders();
            } finally {
                stateLock.unlock();
            }
        }

        @Override
        public boolean hasBufferedInput() {
            stateLock.lock();
            try {
                return !s.inbound.isEmpty();
            } finally {
                stateLock.unlock();
            }
        }
    }

    // ---------------------------------------------------------------------------------------
    // Ending
    // ---------------------------------------------------------------------------------------

    /**
     * The connection closes once its last frames are written, or have had their time: until then it
     * is not given to exchanges any more, whose answers nobody might read, or whose streams would fail
     * with it.
     */
    private void ending() {
        stateLock.lock();
        try {
            ending = true;
        } finally {
            stateLock.unlock();
        }
        origins.remove(this);
    }

    /** Ends the connection politely: GOAWAY, then closes it (open streams fail). */
    void shutdown(String why) {
        shutdown(why, closedFor(why));
    }

    /** As {@link #shutdown(String)}, its streams still open failing with {@code cause}. */
    private void shutdown(String why, IOException cause) {
        CountDownLatch goAway = leave(why, cause);
        if (goAway == null) return;
        // (With what holds the writer up, if anything does, going on for longer, it closes without.)
        awaitWritten(goAway);
        close(cause);
    }

    /** Begins {@link #shutdown}: what is opened once its GOAWAY was written or dropped; null if closed already. */
    private CountDownLatch leave(String why, IOException cause) {
        if (closed) return null;
        shutdownCause = cause;
        ending();
        return writeGoAway(0, ErrorCode.NO_ERROR, why);
    }

    /**
     * {@link #shutdown} for all of {@code connections}. What may wait for a server that reads nothing
     * (GOAWAY, the close of its TLS) has one time for all of them; the rest, which calls trackers and
     * chained proxies, runs on the calling thread, one after another.
     */
    static void shutdownAll(java.util.Collection<Http2UpstreamConnection> connections, String why) {
        java.util.Map<Http2UpstreamConnection, CountDownLatch> leaving = new java.util.LinkedHashMap<>();
        ServerConnection.forEachOnItsOwn(connections, c -> {
            CountDownLatch goAway = c.leave(why, closedFor(why));
            if (goAway != null) leaving.put(c, goAway);
        });
        long started = System.nanoTime();
        leaving.forEach((c, goAway) -> HandedFrames.await(goAway,
                Math.max(0, c.lastWriteMillis - TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started))));
        // (Those the server closed meanwhile are their reader's to close.)
        List<Http2UpstreamConnection> closing = new ArrayList<>();
        ServerConnection.forEachOnItsOwn(leaving.keySet(), c -> {
            if (!c.closing.compareAndSet(false, true)) return;
            closing.add(c); // (First: nobody else closes it any more, whatever fails here.)
            c.failStreams(c.shutdownCause);
        });
        ServerConnection.cutLeft(ServerConnection.forEachTogether(closing, c -> c.carrier.closeSockets()),
                "HTTP/2 connections to servers", c -> Tls.cut(c.carrier.socket));
        ServerConnection.forEachOnItsOwn(closing, Http2UpstreamConnection::finishClose);
    }

    private static IOException closedFor(String why) {
        return new IOException("HTTP/2 connection to the server closed: " + why);
    }

    /**
     * Closes the connection: streams still open fail with {@code cause} (those never started, with
     * {@link Unprocessed}), and the carrier connection closes, which counts it out of any pool.
     */
    void close(IOException cause) {
        // (Known to a stopping proxy before the reader finds the connection closing, and ends.)
        origins.closing.run(() -> {
            if (!closing.compareAndSet(false, true)) return;
            try {
                failStreams(cause);
            } finally {
                finishClose();
            }
        });
    }

    /** {@link #close}'s first part, once {@link #closing} is set; {@link #finishClose} is the other. */
    private void failStreams(IOException cause) {
        ScheduledFuture<?> w = watchdog;
        if (w != null) w.cancel(false);
        for (ScheduledFuture<?> timer : new ScheduledFuture<?>[] {lifetime, drain}) {
            if (timer != null) timer.cancel(false);
        }
        stateLock.lock();
        try {
            closed = true;
            goingAway = true;
            for (StreamState s : streams.values()) {
                if (!s.reset) {
                    s.rstWritten = true;
                    s.markReset(cause instanceof Unprocessed ? cause
                            : new IOException("the HTTP/2 connection to the server failed: " + cause.getMessage(), cause));
                }
                releaseSlot(s);
            }
            stats.streamsActive.add(-streams.size());
            streams.clear();
            windowOpened.signalAll();
        } finally {
            stateLock.unlock();
        }
    }

    private void finishClose() {
        Throwable failed = ServerConnection.step(null, this::dropHanded);
        failed = ServerConnection.step(failed, () -> origins.remove(this));
        ServerConnection.rethrow(ServerConnection.step(failed, carrier::close));
    }

    boolean isClosed() {
        return closed;
    }

    /**
     * Whether the server allows no streams at all now (SETTINGS_MAX_CONCURRENT_STREAMS 0): on a
     * relay, an agent that paused its tunnel while its backend is unhealthy.
     */
    boolean refusesStreams() {
        stateLock.lock();
        try {
            return peerSettings.maxConcurrentStreams() == 0;
        } finally {
            stateLock.unlock();
        }
    }

    /** Streams reserved or open (for tests). */
    int streamCount() {
        stateLock.lock();
        try {
            return reserved;
        } finally {
            stateLock.unlock();
        }
    }

    /** Of {@link #streamCount}, those that were reset. */
    long cancelledStreams() {
        stateLock.lock();
        try {
            return streams.values().stream().filter(s -> s.reset).count();
        } finally {
            stateLock.unlock();
        }
    }

    // ---------------------------------------------------------------------------------------
    // Timers
    // ---------------------------------------------------------------------------------------

    private long tickMillis() {
        int idle = server.idleTimeoutMillis();
        long tick = idle > 0 ? Math.max(25, Math.min(1000, idle / 4)) : 1000;
        if (tunnel) {
            // Often enough to ping on time, and to notice a missing answer soon after its timeout.
            long keepalive = TimeUnit.NANOSECONDS.toMillis(Math.min(origins.keepaliveNanos, origins.pingAckTimeoutNanos));
            tick = Math.min(tick, Math.max(10, keepalive / 4));
        }
        return tick;
    }

    /** Runs on the shared timer: must not block, so anything that writes gets a thread of its own. */
    private void tick() {
        if (closed) return;
        if (tunnel && !keepalive(nanoTime())) return;
        int idle = server.idleTimeoutMillis();
        if (idle <= 0) return;
        long now = System.nanoTime();
        long idleNanos = TimeUnit.MILLISECONDS.toNanos(idle);
        long writeStarted = writeStartedNanos;
        if (writeStarted != 0 && now - writeStarted > idleNanos) {
            LOG.log(Level.DEBUG, logPrefix + "closing: no write progress for " + idle + " ms");
            stats.txFlushTimeout.inc();
            // (For the exchange whose write it is, that is its server's timeout; for the others, a failed connection.)
            writeStall = new WriteStall(writeStarted,
                    new BoundedOutput.Stalled("the server read nothing of the request for " + idle + " ms"));
            Thread.ofVirtual().start(() -> close(new SocketTimeoutException("the server stopped reading")));
            return;
        }
        boolean idleNow;
        stateLock.lock();
        try {
            // A tunnel is the agent's to close: nothing would make another.
            idleNow = !tunnel && reserved == 0 && now - lastActiveNanos > idleNanos;
            if (idleNow) goingAway = true; // (no stream from now on)
        } finally {
            stateLock.unlock();
        }
        if (idleNow) {
            LOG.log(Level.DEBUG, logPrefix + "closing the idle HTTP/2 connection to the server");
            origins.remove(this);
            Thread.ofVirtual().start(() -> shutdown("idle"));
        }
    }

    /**
     * A tunnel's keepalive, on the timer: sends a PING once {@link Http2Origins#keepaliveNanos}
     * have passed since the last one was answered, and closes the tunnel when one has gone
     * unanswered for {@link Http2Origins#pingAckTimeoutNanos}.
     *
     * @return false if the tunnel is being closed
     */
    private boolean keepalive(long now) {
        long sent = pingSentNanos;
        if (sent != 0) {
            if (now - sent <= origins.pingAckTimeoutNanos) return true;
            long millis = TimeUnit.NANOSECONDS.toMillis(origins.pingAckTimeoutNanos);
            LOG.log(Level.DEBUG, logPrefix + "closing the tunnel: no answer to a PING for " + millis + " ms");
            origins.remove(this);
            Thread.ofVirtual().start(() -> close(new SocketTimeoutException("the agent did not answer a PING within "
                    + millis + " ms")));
            return false;
        }
        if (now - lastPingAnsweredNanos < origins.keepaliveNanos) return true;
        long data = java.util.concurrent.ThreadLocalRandom.current().nextLong();
        pingData = data;
        pingSentNanos = now;
        Thread.ofVirtual().start(() -> sendPing(data));
        return true;
    }

    /** Sends a keepalive PING; a failed write closes the connection ({@link #writeFailed}). */
    private void sendPing(long data) {
        if (frames != null) sentAnyway(null, new Http2Frame.Ping(false, data));
        try {
            writeOwn(() -> writer.writePing(false, data));
        } catch (IOException e) {
            // writeFailed closed the connection, or it was closed already
        }
    }

    // ---------------------------------------------------------------------------------------
    // Bytes, counted per stream for the trackers
    // ---------------------------------------------------------------------------------------

    /**
     * Counts the bytes read since the last count: {@code frame}'s for its stream if it is a DATA,
     * HEADERS or RST_STREAM frame of an open one, the rest (frames skipped before it, connection
     * frames, a stream's WINDOW_UPDATE) for the connection, as is all of it without a frame.
     * Reported on the reading thread.
     */
    private void countRead(Frame frame) {
        long n = countedIn.take();
        if (n <= 0 || tracked == null) return;
        long own = 0;
        StreamState s = null;
        if (frame != null && frame.streamId() != 0
                && (frame instanceof Frame.Data || frame instanceof Frame.Headers || frame instanceof Frame.RstStream)) {
            stateLock.lock();
            try {
                s = streams.get(frame.streamId());
            } finally {
                stateLock.unlock();
            }
            if (s != null) own = Math.min(n, reader.lastFrameBytes());
        }
        // (A tunnel's bytes are counted by the connection layered on it: not again here.)
        if (s != null && !s.countedAbove) count(s, s.flowContext, true, own);
        count(null, connectionFlow, true, n - own);
        tracked.drain();
    }

    @Override
    void written(Stream s) {
        long total = countedOut.count;
        long n = total - countedOutReported;
        countedOutReported = total;
        if (n <= 0 || tracked == null || s instanceof StreamState state && state.countedAbove) return;
        if (s instanceof StreamState state) {
            count(state, state.flowContext, false, n);
        } else {
            count(null, connectionFlow, false, n);
        }
    }

    @Override
    void afterWrite() {
        if (tracked != null) tracked.drain();
    }

    /**
     * The connection has closed: what it read and wrote and has not counted (a frame cut short or
     * that failed to decode, a preface that was no SETTINGS) is the connection's, and everything is
     * reported.
     */
    private void closeTracked() {
        if (tracked == null || countedOut == null) return;
        count(null, connectionFlow, true, countedIn.take());
        // (Under writeLock, as written() reads and moves countedOutReported.)
        writeLock.lock();
        try {
            long total = countedOut.count;
            count(null, connectionFlow, false, total - countedOutReported);
            countedOutReported = total;
        } finally {
            writeLock.unlock();
        }
        tracked.close();
    }

    /**
     * Adds {@code n} bytes of {@code ctx} for the trackers, to stream {@code s}'s account if it has
     * one, which counts them in its exchange's record.
     */
    private void count(StreamState s, FullFlowContext ctx, boolean received, long n) {
        if (n <= 0) return;
        TrackedBytes.Account account = s != null ? s.account : null;
        if (account != null) {
            if (received) account.count(true, n);
            else account.sending(n);
        } else {
            tracked.queue(ctx, received, n);
        }
    }

    /** Counts what is written through it before it passes it on ({@link #countingFirst}). */
    private static final class CountingOutput extends FilterOutputStream {
        private long count;

        CountingOutput(OutputStream out) {
            super(out);
        }

        @Override
        public void write(int b) throws IOException {
            count++;
            out.write(b);
        }

        @Override
        public void write(byte[] b, int off, int len) throws IOException {
            count += len;
            out.write(b, off, len);
        }
    }

    /** For log lines and tests. */
    @Override
    public String toString() {
        return "Http2UpstreamConnection[" + carrier.hostAndPort + ", " + streamCount() + " streams]";
    }

    /** The open streams' ids (for tests). */
    List<Integer> streamIds() {
        stateLock.lock();
        try {
            return new ArrayList<>(streams.keySet());
        } finally {
            stateLock.unlock();
        }
    }
}

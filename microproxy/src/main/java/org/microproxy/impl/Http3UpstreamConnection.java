package org.microproxy.impl;

import io.github.mahmoudimus.http3.Http3ErrorCode;
import io.github.mahmoudimus.http3.Http3StreamValidator;
import io.github.mahmoudimus.quic.QuicConnection;
import io.github.mahmoudimus.quic.QuicStream;
import java.io.IOException;
import java.io.InterruptedIOException;
import java.lang.System.Logger.Level;
import java.net.InetSocketAddress;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicBoolean;
import org.microproxy.FullFlowContext;
import org.microproxy.frames.FrameDirection;

/**
 * The proxy's HTTP/3 connection to an origin server, shared by the exchanges for it ({@link
 * Http3Origins}): each exchange takes a request stream of its own ({@link #open}), an {@link
 * Http3UpstreamStream}, which writes the request and reads the response on the exchange's thread
 * (with the response's frames read ahead by the stream's {@link Http3StreamReader}). The QUIC
 * connection's stream limit is the server's: when it is reached, {@link #open} waits for a stream
 * to end.
 *
 * <p>A GOAWAY from the server stops new streams, and fails those it did not process with {@link
 * Unprocessed}, which the exchange logic retries on another connection. The connection closes when
 * it has been idle for the QUIC idle timeout, or when the proxy stops.
 *
 * <p>The upstream limits ({@link UpstreamConnectionLimits}) retire it after its last allowed
 * stream, or at its maximum age: it opens no new streams, and closes once those it has are done.
 * Only one retired for its age has a drain timeout, which fails the streams still in progress then,
 * all but those that carry a WebSocket ({@link Http3UpstreamStream#tunnel}).
 *
 * <p>A connection made for a request that is safe to replay may still be handshaking, sending
 * 0-RTT data ({@link Http3Origins}): only such requests take a stream before the handshake
 * completes, and others wait for it.
 */
final class Http3UpstreamConnection extends Http3Endpoint {

    private static final System.Logger LOG = System.getLogger(Http3UpstreamConnection.class.getName());

    /** A request the server never processed (GOAWAY, H3_REQUEST_REJECTED): safe to send again. */
    static final class Unprocessed extends IOException {
        Unprocessed(String message) {
            super(message);
        }
    }

    /** The connection ended for being idle: nothing went either way, or nothing came back, for as long as either end allows. */
    static final class Idled extends java.net.SocketTimeoutException {
        Idled(String message) {
            super(message);
        }
    }

    final Http3Origins origins;
    /** As {@link ServerConnection#ownAddress}. */
    volatile boolean ownAddress;
    /** The key the connection is shared under. */
    final String key;
    final String hostAndPort;
    final InetSocketAddress remote;
    private final Http3Frames.Origin origin;
    /** The cluster whose stats count the connection and its streams' requests. */
    final ProxyStats.ClusterStats cluster;
    /** When the connection was counted open ({@link System#nanoTime()}), or 0 if it is not counted. */
    volatile long countedAt;
    /** The proxy closed the connection ({@link #shutdown}), rather than the server or the transport. */
    private volatile boolean closedLocally;

    /**
     * The streams' bytes, each its exchange's until the exchange's record (TrackedBytes), reported
     * with no writer's lock held; null without trackers.
     */
    final TrackedBytes tracked;

    // Guarded by stateLock.
    /** When its age began ({@link #startAge}, {@link System#nanoTime()}); null before, and without a limit on it. */
    private Long agedFrom;
    private final Map<Long, Http3UpstreamStream> streams = new HashMap<>();
    /** Streams being opened ({@link #open}), not in {@link #streams} yet. */
    private int opening;
    /** Streams taken over the connection's life, against the upstream max_requests_per_connection. */
    private int streamsTaken;
    /** Why the upstream limits retired the connection, or null while it takes new streams. */
    private UpstreamConnectionLimits.Reason retired;
    /** When the last {@link Http2UpstreamConnection#MANY_RESETS} streams were cancelled ({@link #countCancel}), oldest first. */
    private final ArrayDeque<Long> cancels = new ArrayDeque<>();

    /** Retires the connection at the upstream max_connection_duration; null without one. */
    private volatile ScheduledFuture<?> lifetime;
    /** Ends the streams of a connection retired for its age at the drain timeout; null until then. */
    private volatile ScheduledFuture<?> drain;
    /** The retired connection is being closed, by one of the ways it may be. */
    private final AtomicBoolean retiredClosing = new AtomicBoolean();
    private final AtomicBoolean shutDown = new AtomicBoolean();

    /**
     * @param routed the reverse proxy's cluster the request that opens it was routed to, whose
     *     stats count the connection; null for none
     */
    Http3UpstreamConnection(DefaultHttpProxyServer server, Http3Origins origins, QuicConnection quic, String key,
            String hostAndPort, String routed) {
        super(server, quic, "[h3 " + hostAndPort + "] ", Http3StreamValidator.Role.CLIENT, server.stats.http3Upstream,
                server.http3Options.upstreamProfile() != null ? server.http3Options.upstreamProfile().http3Profile() : null);
        this.origins = origins;
        this.key = key;
        this.hostAndPort = hostAndPort;
        this.remote = quic.remoteAddress();
        this.origin = new Http3Frames.Origin(-1, null, hostAndPort);
        if (server.trackers.isEmpty()) {
            tracked = null;
        } else {
            // (Bytes of a stream after its exchange's record are no exchange's: a context of the
            // connection's, with its server, and no client or user.)
            org.microproxy.FlowContext noClient = new org.microproxy.FlowContext(0, () -> null, () -> null, new org.microproxy.ClientDetails());
            FullFlowContext connectionFlow = new FullFlowContext(noClient, hostAndPort, null, remote);
            tracked = new TrackedBytes(connectionFlow, (flow, inbound, n) -> server.trackers.fire(inbound
                    ? t -> t.bytesReceivedFromServer((FullFlowContext) flow, n)
                    : t -> t.bytesSentToServer((FullFlowContext) flow, n)));
        }
        // (As a TCP connection's: in the cluster whose request opened it.)
        this.cluster = server.stats.cluster(null, hostAndPort, routed);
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
    Http3Frames.Origin frameOrigin() {
        return origin;
    }

    /** Starts HTTP/3: the control and QPACK streams, and a thread for the server's streams. */
    void begin() throws IOException {
        start();
        Thread.ofVirtual().name(server.name + "-h3-upstream-" + hostAndPort).start(this::acceptStreams);
    }

    /**
     * Starts the connection's age, for the upstream max_connection_duration, unless it has begun: once
     * the exchange that made it has taken a stream, which it could not on one too old, or goes without.
     */
    void startAge() {
        UpstreamConnectionLimits limits = server.upstreamLimits;
        if (limits.maxDurationNanos() == 0) return;
        long now = System.nanoTime();
        stateLock.lock();
        try {
            if (agedFrom != null) return;
            agedFrom = now;
        } finally {
            stateLock.unlock();
        }
        lifetime = UpstreamConnectionLimits.schedule(() -> retire(UpstreamConnectionLimits.Reason.MAX_DURATION),
                limits.untilExpiry(now, now));
        if (closed) lifetime.cancel(false);
    }

    /**
     * Whether new streams may be opened: not after GOAWAY, nor once the connection has ended or the
     * upstream limits retired it.
     */
    boolean usable() {
        if (closed) return false;
        stateLock.lock();
        try {
            return peerGoAway < 0 && retired == null;
        } finally {
            stateLock.unlock();
        }
    }

    /** A stream was cancelled before its response ended; not a WebSocket that was open. */
    void countCancel() {
        stateLock.lock();
        try {
            if (cancels.size() == Http2UpstreamConnection.MANY_RESETS) cancels.removeFirst();
            cancels.addLast(Http2Connection.rateClock.getAsLong());
        } finally {
            stateLock.unlock();
        }
    }

    /**
     * Whether so many of its streams were cancelled lately that the server may soon close it, as
     * servers limit them (Rapid Reset, RFC 9114 section 10.5), and with it every stream on it: new
     * ones go to another connection if they can ({@link Http3Origins}). As over HTTP/2
     * ({@link Http2UpstreamConnection#tiredFor}).
     */
    boolean tired() {
        stateLock.lock();
        try {
            return cancels.size() == Http2UpstreamConnection.MANY_RESETS && cancels.peekFirst()
                    + Http2UpstreamConnection.RESETS_NANOS - Http2Connection.rateClock.getAsLong() > 0;
        } finally {
            stateLock.unlock();
        }
    }

    /** Whether the upstream limits retired the connection: an exchange it refused goes to a new one. */
    boolean retired() {
        stateLock.lock();
        try {
            return retired != null;
        } finally {
            stateLock.unlock();
        }
    }

    /**
     * Retires the connection for {@code reason} (the upstream limits), unless it is retired or going
     * away already: it opens no new streams, and closes once its streams are done, or at the drain
     * timeout.
     */
    void retire(UpstreamConnectionLimits.Reason reason) {
        stateLock.lock();
        try {
            if (closed || peerGoAway >= 0 || retired != null) return;
            retired = reason;
        } finally {
            stateLock.unlock();
        }
        retired(reason);
    }

    /**
     * The connection was just retired: counted, no longer offered, closed now if it has no streams,
     * else once they end. Retired for its age, it has the drain timeout too ({@link
     * #drainTimedOut}); retired for its requests, it has none, as in Envoy: its last stream is one
     * the limit allowed, which the timeout would fail.
     */
    private void retired(UpstreamConnectionLimits.Reason reason) {
        reason.count(cluster);
        origins.remove(this);
        boolean idle;
        stateLock.lock();
        try {
            idle = streams.isEmpty() && opening == 0;
        } finally {
            stateLock.unlock();
        }
        LOG.log(Level.DEBUG, logPrefix + "retired (" + reason + ")" + (idle ? "" : ", waiting for its streams"));
        if (idle) {
            if (retiredClosing.compareAndSet(false, true)) {
                Thread.ofVirtual().start(() -> shutdown("retired (" + reason + ")"));
            }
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
     * progress fail, and it closes. A stream that carries a WebSocket is not cut, though: the
     * others are, and the connection closes once the last WebSocket ends ({@link #streamDone}).
     */
    private void drainTimedOut(UpstreamConnectionLimits.Reason reason) {
        String why = "drain timeout after it was retired (" + reason + ")";
        List<Http3UpstreamStream> cut = new ArrayList<>();
        boolean tunnels = false;
        stateLock.lock();
        try {
            if (closed) return;
            for (Http3UpstreamStream s : streams.values()) {
                if (s.tunnel()) {
                    tunnels = true;
                } else {
                    cut.add(s);
                }
            }
        } finally {
            stateLock.unlock();
        }
        IOException cause = new UpstreamConnectionLimits.DrainTimedOut(
                "the HTTP/3 connection to " + hostAndPort + " closed: " + why);
        if (!tunnels) {
            // (Their reads fail with cause first, not with the connection's closing after.)
            for (Http3UpstreamStream s : cut) s.connectionClosed(cause);
            if (retiredClosing.compareAndSet(false, true)) shutdown(why);
            return;
        }
        LOG.log(Level.DEBUG, logPrefix + why + ": " + cut.size() + " streams cut, waiting for its WebSockets");
        for (Http3UpstreamStream s : cut) s.cut(cause);
    }

    /** Closes a retired connection whose streams are all done; holds no lock. */
    private void closeIfRetiredAndIdle() {
        UpstreamConnectionLimits.Reason reason;
        stateLock.lock();
        try {
            reason = streams.isEmpty() && opening == 0 ? retired : null;
        } finally {
            stateLock.unlock();
        }
        if (reason != null && !closed && retiredClosing.compareAndSet(false, true)) {
            shutdown("retired (" + reason + "), its streams done");
        }
    }

    /**
     * A request stream for an exchange, waiting while the server's stream limit is reached, and,
     * for a request not safe to replay, until the handshake has completed.
     *
     * @param replaySafe whether the request may go as 0-RTT data
     * @throws Unprocessed if the server sent GOAWAY (before or while the stream was opened)
     * @throws IOException if the connection has ended
     */
    Http3UpstreamStream open(ClientFlowContext flow, String log, boolean headRequest, boolean replaySafe,
            java.util.function.LongSupplier left) throws IOException {
        if (!usable()) throw new Unprocessed("the HTTP/3 connection to " + hostAndPort + " takes no new streams");
        if (!replaySafe && !quic.isHandshakeComplete()
                && !quic.awaitHandshake(Http3Origins.within(server.http3Options.upstreamHandshakeTimeout(), left))) {
            throw new Unprocessed("the QUIC handshake with " + hostAndPort + " is not complete");
        }
        take();
        // (Before the wait for a stream, which nothing else may end: a server need not grant any.)
        startAge();
        boolean opened = false;
        try {
            QuicStream s = openStream(left);
            if (s == null) throw new Unprocessed(hostAndPort + " allowed no further HTTP/3 stream in time");
            FullFlowContext context = new FullFlowContext(flow, hostAndPort, null, remote);
            Http3UpstreamStream stream = new Http3UpstreamStream(this, s, context, log, headRequest, left);
            stateLock.lock();
            try {
                if (peerGoAway >= 0 && s.id() >= peerGoAway) {
                    stream.abandon();
                    throw new Unprocessed("GOAWAY from " + hostAndPort);
                }
                streams.put(s.id(), stream);
                earnFrames();
                opening--;
                opened = true;
            } finally {
                stateLock.unlock();
            }
            stats.streamsActive.inc();
            stream.startReading(server.name + "-h3-upstream-" + s.id());
            return stream;
        } finally {
            if (!opened) {
                stateLock.lock();
                try {
                    opening--;
                } finally {
                    stateLock.unlock();
                }
                closeIfRetiredAndIdle();
            }
        }
    }

    /**
     * Opens a stream, waiting while the server allows no further one, but no longer than {@code left}:
     * null then. QUIC's own wait has no limit but ends when its thread is interrupted, so under a limit
     * a thread of its own makes it.
     */
    private QuicStream openStream(java.util.function.LongSupplier left) throws IOException {
        long nanos = left.getAsLong();
        if (nanos == Long.MAX_VALUE) return quic.openBidirectionalStream();
        CompletableFuture<QuicStream> opened = new CompletableFuture<>();
        Thread opening = Thread.ofVirtual().name(server.name + "-h3-open-" + hostAndPort).start(() -> {
            try {
                QuicStream s = quic.openBidirectionalStream();
                // (Too late: nobody has it. It carried nothing.)
                if (!opened.complete(s)) cancel(s);
            } catch (Throwable e) {
                opened.completeExceptionally(e);
            }
        });
        try {
            while (true) {
                try {
                    return opened.get(nanos, TimeUnit.NANOSECONDS);
                } catch (TimeoutException e) {
                    if (opened.cancel(false)) {
                        opening.interrupt();
                        return null;
                    }
                    // (Opened at that very moment: it is there now.)
                }
            }
        } catch (InterruptedException e) {
            if (opened.cancel(false)) opening.interrupt();
            else if (!opened.isCompletedExceptionally()) cancel(opened.join());
            Thread.currentThread().interrupt();
            throw new InterruptedIOException("interrupted waiting for an HTTP/3 stream");
        } catch (ExecutionException e) {
            throw e.getCause() instanceof IOException io ? io : new IOException(e.getCause());
        }
    }

    /** Gives {@code s} back to the server, whose limit it counts in, unused. */
    private static void cancel(QuicStream s) {
        try {
            s.reset(Http3ErrorCode.H3_REQUEST_CANCELLED.code());
            s.stopSending(Http3ErrorCode.H3_REQUEST_CANCELLED.code());
        } catch (IOException | RuntimeException e) {
            // gone already
        }
    }

    /**
     * Takes one of the streams the upstream limits allow, before it is opened: the one that
     * reaches max_requests_per_connection retires the connection, and none is taken on one past
     * max_connection_duration, which is retired instead.
     *
     * @throws Unprocessed if the connection is retired (now or before)
     */
    private void take() throws Unprocessed {
        UpstreamConnectionLimits limits = server.upstreamLimits;
        UpstreamConnectionLimits.Reason retiring = null;
        boolean refused = false;
        stateLock.lock();
        try {
            if (retired != null) {
                refused = true;
            } else if (agedFrom != null && limits.expired(agedFrom, System.nanoTime())) {
                retiring = retired = UpstreamConnectionLimits.Reason.MAX_DURATION;
                refused = true;
            } else {
                opening++;
                if (limits.exhausted(++streamsTaken)) retiring = retired = UpstreamConnectionLimits.Reason.MAX_REQUESTS;
            }
        } finally {
            stateLock.unlock();
        }
        if (retiring != null) retired(retiring);
        if (refused) throw new Unprocessed("the HTTP/3 connection to " + hostAndPort + " is retired");
    }

    /** A stream's exchange is over. */
    void streamDone(Http3UpstreamStream stream) {
        stateLock.lock();
        try {
            if (streams.remove(stream.id, stream)) stats.streamsActive.dec();
        } finally {
            stateLock.unlock();
        }
        closeIfRetiredAndIdle();
    }

    @Override
    void onRequestStream(QuicStream stream) throws IOException {
        connectionError(Http3ErrorCode.H3_STREAM_CREATION_ERROR, "a server opened a bidirectional stream");
    }

    @Override
    void onGoAway(long id) {
        origins.remove(this);
        List<Http3UpstreamStream> unprocessed = new ArrayList<>();
        stateLock.lock();
        try {
            for (Http3UpstreamStream s : streams.values()) {
                if (s.id >= id) unprocessed.add(s);
            }
        } finally {
            stateLock.unlock();
        }
        for (Http3UpstreamStream s : unprocessed) s.unprocessed("GOAWAY " + id + " from " + hostAndPort);
    }

    /** The QUIC client (a UDP socket) made for this connection alone, closed with it; or null. */
    io.github.mahmoudimus.quic.QuicClient ownedClient;

    /** Run with {@link Tls#TEST_HOOKS} as a stream (true) or the connection (false) is about to learn that the connection ended. */
    static volatile java.util.function.Consumer<Boolean> ending;

    static void ending(boolean stream) {
        java.util.function.Consumer<Boolean> hook = ending;
        if (hook != null) hook.accept(stream);
    }

    @Override
    void closed() {
        if (Tls.TEST_HOOKS) ending(false);
        super.closed();
        if (!shutDown.compareAndSet(false, true)) return;
        for (ScheduledFuture<?> timer : new ScheduledFuture<?>[] {lifetime, drain}) {
            if (timer != null) timer.cancel(false);
        }
        long counted = countedAt;
        if (counted != 0) {
            // QUIC counts its datagrams' bytes itself, once, as the connection ends.
            io.github.mahmoudimus.quic.QuicConnection.Stats bytes = quic.stats();
            cluster.cxRxBytes.add(bytes.receivedBytes());
            cluster.cxTxBytes.add(bytes.sentBytes());
            cluster.closed(ClientFlowContext.now() - counted, !closedLocally);
        }
        origins.remove(this);
        if (ownedClient != null) ownedClient.close();
        List<Http3UpstreamStream> open;
        stateLock.lock();
        try {
            open = new ArrayList<>(streams.values());
        } finally {
            stateLock.unlock();
        }
        IOException cause = new IOException("the HTTP/3 connection to " + hostAndPort + " closed: " + quic.closeReason());
        for (Http3UpstreamStream s : open) s.connectionClosed(cause);
    }

    /** Closes the connection (CONNECTION_CLOSE with H3_NO_ERROR); its open streams fail. */
    void shutdown(String reason) {
        LOG.log(Level.DEBUG, logPrefix + "closing: " + reason);
        closedLocally = true;
        quic.close(Http3ErrorCode.H3_NO_ERROR.code(), reason);
        closed();
    }

    @Override
    public String toString() {
        return "Http3UpstreamConnection[" + hostAndPort + " " + remote + "]";
    }
}

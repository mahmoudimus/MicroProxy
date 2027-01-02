package org.microproxy.impl;

import io.github.mahmoudimus.http3.HeaderField;
import io.github.mahmoudimus.http3.Http3ErrorCode;
import io.github.mahmoudimus.http3.Http3Exception;
import io.github.mahmoudimus.http3.Http3Headers;
import io.github.mahmoudimus.http3.Http3Settings;
import io.github.mahmoudimus.http3.QuicVarInt;
import io.github.mahmoudimus.http3.Http3StreamValidator;
import io.github.mahmoudimus.http3.RequestHeaders;
import io.github.mahmoudimus.quic.QuicConnection;
import io.github.mahmoudimus.quic.QuicStream;
import io.github.mahmoudimus.quic.connection.ConnectionError;
import java.io.IOException;
import java.lang.System.Logger.Level;
import java.net.SocketTimeoutException;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import org.microproxy.frames.FrameDirection;
import org.microproxy.http.FullHttpResponse;
import org.microproxy.http.HttpRequest;
import org.microproxy.http.HttpResponseStatus;
import org.microproxy.http.HttpVersion;

/**
 * The server side of an HTTP/3 connection from a client (RFC 9114): on the proxy's QUIC listener
 * ({@link Http3Listener}), as a reverse proxy's or a forward proxy's, or an intercepted connection
 * of the transparent QUIC listener. Each request stream is an exchange of its own, run by the same
 * exchange logic as HTTP/1 and HTTP/2 requests ({@link ClientConnection#handleStream}) through an
 * {@link Http3StreamChannel}, on a virtual thread of its own; the connection's control and QPACK
 * streams are {@link Http3Endpoint}'s.
 *
 * <p>QUIC limits the request streams a client may open ({@link
 * org.microproxy.Http3Options#maxConcurrentStreams()}) and how much it may send ahead of the
 * proxy's reading; the proxy limits header sections (SETTINGS_MAX_FIELD_SECTION_SIZE, answered
 * {@code 431}), streams blocked on QPACK, unknown frames and streams, and requests cancelled before
 * their response (Rapid Reset), each a connection error H3_EXCESSIVE_LOAD past its limit.
 *
 * <p><b>Early data.</b> With {@link org.microproxy.Http3Options#zeroRtt() 0-RTT} on, a resuming
 * client's first requests may arrive as 0-RTT data, before its handshake completes, and may be
 * replays (RFC 8446 section 8). A request any part of which came early is marked ({@link
 * org.microproxy.FlowContext#isEarlyData()}), answered {@code 425 Too Early} unless it is safe to
 * repeat ({@code GET}, {@code HEAD} or {@code OPTIONS} without a body), and otherwise sent on with
 * {@code Early-Data: 1} (RFC 8470 section 5.1), whether or not the handshake has completed by
 * then: the proxy does not hold requests back to find out.
 *
 * <p>A graceful stop sends GOAWAY: streams the client opens after it are refused with
 * H3_REQUEST_REJECTED, which clients retry, and the connection closes once its streams are done
 * and the client has closed it (or after a grace period).
 */
final class Http3Connection extends Http3Endpoint {

    private static final System.Logger LOG = System.getLogger(Http3Connection.class.getName());

    /** How long a request head may wait for the stream's end before the request is taken to have a body. */
    private static final long END_GRACE_NANOS = TimeUnit.MILLISECONDS.toNanos(20);
    /** With {@link Tls#TEST_HOOKS}, how long instead; 0 for no other time. */
    static volatile long testEndGraceNanos;
    /** How long a connection that sent GOAWAY and has no streams waits for the client to close. */
    private static final long CLOSE_GRACE_NANOS = TimeUnit.SECONDS.toNanos(2);
    /** How long the GOAWAY before that may take to be written. */
    private static final long GOAWAY_WAIT_NANOS = TimeUnit.SECONDS.toNanos(10);

    /** Who the client takes the proxy for. */
    enum Role {
        /** The server of a reverse proxy: requests are for its upstream. */
        REVERSE,
        /**
         * A forward proxy, on its TLS listener's UDP port: requests name their targets ({@code
         * :scheme} and {@code :authority}), {@code CONNECT} opens tunnels and CONNECT-UDP proxies UDP.
         */
        FORWARD,
        /** The server the client meant to reach, whose QUIC the proxy intercepted (transparent QUIC). */
        INTERCEPTED
    }

    private final ClientConnection client;
    private final ClientFlowContext connectionFlow;
    /** The request streams' bytes for the trackers; null with no trackers. */
    private final TrackedBytes tracked;
    private final Http3Frames.Origin origin;
    final Role role;
    /**
     * The intercepted server ({@link Role#INTERCEPTED}): requests for another authority get 421,
     * except proxy requests ({@code :scheme http}) and plain {@code CONNECT}s, which the client
     * sends the server as to its proxy. Null for the proxy's own listener.
     */
    private final HostAndPort target;

    // Guarded by stateLock.
    private final Map<Long, Http3StreamChannel> streams = new HashMap<>();
    /** The highest request stream id the client has opened, or -1. */
    private long lastStreamId = -1;
    private boolean goAwaySent;
    /** The first stream id GOAWAY names as not processed, once decided on. */
    private long goAwayId;
    /** Held while GOAWAY is written, so that whoever finds it written may close the connection ({@link #drainTimedOut}). */
    private final java.util.concurrent.locks.ReentrantLock goAwayWrite = new java.util.concurrent.locks.ReentrantLock();
    /** GOAWAY was written (or failed to be); guarded by goAwayWrite. */
    private boolean goAwayWritten;
    /** Open until the GOAWAY is written, or cannot be. */
    private final java.util.concurrent.CountDownLatch goAwayOut = new java.util.concurrent.CountDownLatch(1);

    /** What the open streams are charged; guarded by stateLock. */
    private final StreamCharge charge;
    private volatile int activeStreams;
    /** The request streams the proxy accepted, for max_requests_per_connection; the accepting thread's. */
    private int requests;
    private final AtomicBoolean shutDown = new AtomicBoolean();
    /** The CONNECT-UDP flows of the connection, by their streams' ids; the size guarded by stateLock. */
    private final Map<Long, UdpFlow> udpFlows = new ConcurrentHashMap<>();
    /** The thread that receives QUIC DATAGRAM frames has started. */
    private final AtomicBoolean receivingDatagrams = new AtomicBoolean();
    /** Held while {@link #idleLimitMillis} is worked out and set, so that the latest scale is set last. */
    private final java.util.concurrent.locks.ReentrantLock idleLimitLock = new java.util.concurrent.locks.ReentrantLock();
    /** The limit QUIC's idle timeout has ({@link #limitIdleTimeout}), or 0. */
    private int idleLimitMillis;

    /**
     * @param target the intercepted server, for {@link Role#INTERCEPTED}; else null
     */
    Http3Connection(DefaultHttpProxyServer server, ClientConnection client, QuicConnection quic,
            ClientFlowContext connectionFlow, String logPrefix, Role role, HostAndPort target) {
        super(server, quic, logPrefix, Http3StreamValidator.Role.SERVER, server.stats.http3Downstream);
        this.client = client;
        this.connectionFlow = connectionFlow;
        this.tracked = server.trackers.isEmpty() ? null : new TrackedBytes(connectionFlow, (flow, inbound, n) ->
                server.trackers.fire(inbound ? t -> t.bytesReceivedFromClient(flow, n) : t -> t.bytesSentToClient(flow, n)));
        this.role = role;
        this.target = target;
        this.charge = new StreamCharge(client.permit());
        Http3Listener.growSendWindow(quic, client.permit());
        this.origin = new Http3Frames.Origin(connectionFlow.getConnectionId(), connectionFlow.getClientAddress(), null);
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
    Http3Frames.Origin frameOrigin() {
        return origin;
    }

    /**
     * Extended {@code CONNECT} (RFC 9220): WebSockets over HTTP/3, and on a forward proxy's
     * listener HTTP Datagrams (RFC 9297), for CONNECT-UDP; only that listener accepts QUIC DATAGRAM
     * frames.
     */
    @Override
    void extensionSettings(Http3Settings.Builder settings) {
        settings.enableConnectProtocol(true);
        if (role == Role.FORWARD) settings.h3Datagram(true);
    }

    // ---------------------------------------------------------------------------------------
    // HTTP Datagrams (RFC 9297), for CONNECT-UDP flows
    // ---------------------------------------------------------------------------------------

    /**
     * Routes the HTTP Datagrams of {@code streamId} to {@code flow}, starting the thread that
     * receives the connection's QUIC DATAGRAM frames; false if the connection has as many flows as
     * it may ({@link org.microproxy.Http3Options#connectUdpMaxFlowsPerConnection()}), once the
     * flows the client has already ended have given their places back ({@link #releaseEndedFlows}).
     */
    boolean addUdpFlow(long streamId, UdpFlow flow) {
        if (!putUdpFlow(streamId, flow)) {
            releaseEndedFlows();
            if (!putUdpFlow(streamId, flow)) return false;
        }
        if (receivingDatagrams.compareAndSet(false, true)) {
            Thread.ofVirtual().name(server.name + "-h3-datagrams-" + connectionFlow.getConnectionId())
                    .start(this::receiveDatagrams);
        }
        return true;
    }

    private boolean putUdpFlow(long streamId, UdpFlow flow) {
        stateLock.lock();
        try {
            if (closed || udpFlows.size() >= options.connectUdpMaxFlowsPerConnection()) return false;
            udpFlows.put(streamId, flow);
            return true;
        } finally {
            stateLock.unlock();
        }
    }

    /** The flow of {@code streamId} ended; does nothing if it was taken out of the count already. */
    void removeUdpFlow(long streamId, UdpFlow flow) {
        stateLock.lock();
        try {
            udpFlows.remove(streamId, flow);
        } finally {
            stateLock.unlock();
        }
    }

    /**
     * The client ended the CONNECT-UDP flow of {@code streamId}, if there is one, as the stream's
     * reader saw it (a reset, or the end of the stream) or QUIC received it: the flow leaves the
     * connection's count and gives its place in the proxy's back now ({@link UdpFlow#endSeen}).
     * The rest of its end is its own threads'. The bound's lock is taken under stateLock, last.
     */
    private void udpFlowEnded(long streamId) {
        stateLock.lock();
        try {
            UdpFlow flow = udpFlows.remove(streamId);
            if (flow != null) flow.endSeen();
        } finally {
            stateLock.unlock();
        }
    }

    /**
     * Gives back the places of the flows whose streams QUIC has received the client's end of (its
     * FIN, RESET_STREAM or STOP_SENDING) though their readers may not have read it yet: called
     * when a CONNECT-UDP request finds a bound full. QUIC processes a connection's frames in the
     * order they arrive, but each stream is read on a thread of its own, so a request on a new
     * stream can be read and handled before the reset of an older one that came first; asking
     * QUIC orders the two as the client sent them.
     */
    void releaseEndedFlows() {
        List<Http3StreamChannel> flows = new ArrayList<>();
        stateLock.lock();
        try {
            for (Long id : udpFlows.keySet()) {
                Http3StreamChannel s = streams.get(id);
                if (s != null) flows.add(s);
            }
        } finally {
            stateLock.unlock();
        }
        // Outside stateLock: QUIC's state is under its connection's lock.
        for (Http3StreamChannel s : flows) {
            if (s.reader.stream.peerDone()) udpFlowEnded(s.id);
        }
    }

    /** The connection is ending: its CONNECT-UDP flows give their places back now. */
    private void udpFlowsEnded() {
        stateLock.lock();
        try {
            for (Long id : List.copyOf(udpFlows.keySet())) udpFlowEnded(id);
        } finally {
            stateLock.unlock();
        }
    }

    /**
     * Receives the client's QUIC DATAGRAM frames until the connection ends: each is an HTTP
     * Datagram, a quarter stream ID and then content for that stream's flow. Datagrams for a stream
     * with no flow (one that ended, or never was) are dropped (RFC 9297 section 2.1).
     */
    private void receiveDatagrams() {
        try {
            while (!closed) {
                byte[] d = quic.receiveDatagram();
                long quarter = QuicVarInt.read(d, 0, d.length);
                if (quarter < 0 || quarter > MAX_QUARTER_STREAM_ID) {
                    connectionError(Http3ErrorCode.H3_DATAGRAM_ERROR, "an HTTP/3 datagram without a valid quarter stream ID");
                    return;
                }
                UdpFlow flow = udpFlows.get(quarter * 4);
                if (flow != null) flow.fromClient(Arrays.copyOfRange(d, QuicVarInt.length(quarter), d.length));
            }
        } catch (IOException e) {
            // the connection ended
        }
    }

    /** The largest quarter stream ID (RFC 9297 section 2.1): a stream ID is below 2^62. */
    private static final long MAX_QUARTER_STREAM_ID = (1L << 60) - 1;

    /**
     * Sends an HTTP Datagram of {@code streamId} with {@code content} in a QUIC DATAGRAM frame, if
     * the client accepts HTTP Datagrams (its SETTINGS_H3_DATAGRAM) and it fits in one; false
     * otherwise, for the caller to send a DATAGRAM capsule instead.
     */
    boolean sendHttpDatagram(long streamId, byte[] content) throws IOException {
        // Not before the client's SETTINGS say it takes them (RFC 9297 section 2.1.1), which come
        // first on its control stream, but may be read after a request stream's datagram.
        Http3Settings settings = settingsReceived() ? peerSettings() : awaitPeerSettings(readTimeoutNanos());
        if (!settings.h3Datagram()) return false;
        byte[] quarter = QuicVarInt.encode(streamId / 4);
        if (quic.maxDatagramSize() < quarter.length + content.length) return false;
        byte[] d = new byte[quarter.length + content.length];
        System.arraycopy(quarter, 0, d, 0, quarter.length);
        System.arraycopy(content, 0, d, quarter.length, content.length);
        try {
            quic.sendDatagram(d);
            return true;
        } catch (IllegalStateException | IllegalArgumentException e) {
            return false;
        }
    }

    /** As for a response: one client could else hold up what waits for its connection's fields. */
    @Override
    java.time.Duration tableStreamTimeout() {
        return java.time.Duration.ofMillis(server.idleTimeoutMillis());
    }

    /**
     * Limits QUIC's idle timeout to what {@code reduce_timeouts} makes of the idle connection timeout
     * now, and takes the limit away when that is the full one. The timeout was negotiated in the
     * handshake, so the client is not told: a connection without a request stream that stays idle
     * for longer than the limit is closed with {@code H3_NO_ERROR}.
     */
    void limitIdleTimeout() {
        idleLimitLock.lock();
        try {
            int idle = server.clientIdleTimeoutMillis();
            int limit = idle < server.idleTimeoutMillis() ? idle : 0;
            if (limit == idleLimitMillis) return;
            idleLimitMillis = limit;
            quic.limitIdleTimeout(Duration.ofMillis(limit), Http3ErrorCode.H3_NO_ERROR.code(), "idle");
        } finally {
            idleLimitLock.unlock();
        }
    }

    /** {@return the limit set last, in ms, or 0} */
    int idleLimitMillis() {
        idleLimitLock.lock();
        try {
            return idleLimitMillis;
        } finally {
            idleLimitLock.unlock();
        }
    }

    /** Run, with {@link Tls#TEST_HOOKS}, as a connection is about to open its control stream. */
    static volatile Runnable starts;

    /** Serves the connection on the calling thread until it ends. */
    void serve() {
        LOG.log(Level.DEBUG, logPrefix + "serving HTTP/3 to " + quic.remoteAddress());
        limitIdleTimeout();
        Runnable hook = starts;
        if (Tls.TEST_HOOKS && hook != null) hook.run();
        try {
            start();
            // (Told to go away before it could say so: before it was there, or had a stream to say it on.)
            if (client.goingAway()) stopGracefully();
            if (goAwayDecided()) writeGoAway();
            acceptStreams();
        } catch (IOException e) {
            if (!closed) LOG.log(Level.DEBUG, logPrefix + "HTTP/3 connection failed: " + e);
        } finally {
            closed();
        }
        ConnectionError reason = quic.closeReason();
        if (reason != null && reason.kind() == ConnectionError.Kind.TIMED_OUT) {
            server.trackers.fire(t -> t.connectionTimedOut(connectionFlow));
        }
    }

    // ---------------------------------------------------------------------------------------
    // Streams
    // ---------------------------------------------------------------------------------------

    @Override
    void onRequestStream(QuicStream s) throws IOException {
        long id = s.id();
        boolean refuse;
        boolean full;
        stateLock.lock();
        try {
            refuse = goAwaySent || server.isStopping() || id > Integer.MAX_VALUE;
            full = !refuse && !charge.add(StreamCharge.of(0));
            refuse |= full;
            if (!refuse) lastStreamId = Math.max(lastStreamId, id);
        } finally {
            stateLock.unlock();
        }
        if (full) server.requestOverflowed(client.permit());
        if (refuse) {
            // Not processed: the client may retry it on another connection (RFC 9114 section 4.1.1).
            try {
                s.stopSending(Http3ErrorCode.H3_REQUEST_REJECTED.code());
                s.reset(Http3ErrorCode.H3_REQUEST_REJECTED.code());
            } catch (IOException e) {
                // gone already
            }
            if (server.isStopping()) stopGracefully();
            return;
        }
        ClientFlowContext flow = client.streamOpened(new ClientFlowContext(connectionFlow, (int) id, HttpVersion.HTTP_3_0));
        // The stream's bytes, every one its reader or writer takes, are its flow's (TrackedBytes).
        TrackedBytes tracked = trackedBytes();
        TrackedBytes.Account account = tracked == null ? null : tracked.account(flow);
        flow.trackedBytes(account);
        Http3StreamChannel[] channel = new Http3StreamChannel[1];
        Http3StreamReader reader = new Http3StreamReader(this, s, false,
                account == null ? null : n -> {
                    account.count(true, n);
                    // (The stream's reading thread reports what it read.)
                    tracked.drain();
                },
                cancels -> clientReset(channel[0], cancels), () -> udpFlowEnded(id));
        Http3MessageWriter writer = new Http3MessageWriter(this, s, true,
                account == null ? null : n -> account.count(false, n));
        if (tracked != null) writer.afterWrite = tracked::drain;
        Http3StreamChannel stream = new Http3StreamChannel(this, reader, writer, flow);
        channel[0] = stream;
        writer.onUnjudged = reader::unjudged;
        reader.onNoBody = () -> noBody(stream);
        stream.charged = StreamCharge.of(0);
        reader.charges = new Http3StreamReader.Charges() {
            @Override
            public void take(long n, boolean passedOn) throws Http3Exception {
                if (!charge(stream, n)) {
                    // (REJECTED would say that nothing was done, and that it may be sent again.)
                    throw Http3Exception.streamError(id, passedOn ? Http3ErrorCode.H3_EXCESSIVE_LOAD : Http3ErrorCode.H3_REQUEST_REJECTED,
                            "no room for a HEADERS frame");
                }
            }

            @Override
            public void give(long n) {
                charge(stream, -n);
            }
        };
        reader.onResetHere = stream::endedHere;
        reader.onResetDone = stream::tellEnded;
        // (Not a tunnel's: its client closed it as a socket is closed, and what it sent may be on its way.)
        reader.stopCancels = () -> !stream.tunnelOpen && !stream.responseEnded();
        stateLock.lock();
        try {
            streams.put(id, stream);
            activeStreams = streams.size();
            earnFrames();
        } finally {
            stateLock.unlock();
        }
        stats.streamsActive.inc();
        // (Closed meanwhile, by another thread: it did not see this one.)
        if (shutDown.get()) endStream(stream);
        flow.startExchange();
        String name = server.name + "-h3-" + connectionFlow.getConnectionId() + "-" + id;
        try {
            reader.start(name + "-in");
            Thread.ofVirtual().name(name).start(() -> {
                try {
                    runStream(stream);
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
            // Draining: this stream is served, and GOAWAY names the next one as the first refused.
            client.drain();
        }
        int maxRequests = client.maxRequestsPerConnection(3);
        if (maxRequests > 0 && ++requests >= maxRequests) {
            // max_requests_per_connection: this stream is served, and GOAWAY (decided on now, before
            // the next stream is accepted) names the next one as the first refused.
            client.retire(ClientConnection.Retirement.MAX_REQUESTS);
        }
        if (!client.goingAway() && server.overload.acts(org.microproxy.OverloadAction.DISABLE_HTTP_KEEPALIVE)) {
            // disable_http_keepalive: as max_requests_per_connection, the next stream is the first refused.
            client.retire(ClientConnection.Retirement.OVERLOAD);
        }
    }

    private void runStream(Http3StreamChannel s) {
        Throwable failure = null;
        try {
            HttpRequest request = readRequest(s);
            if (request != null) {
                try (ClientWaits.Scope own = s.waits.enter()) {
                    client.handleStream(s, request);
                }
            }
        } catch (IOException e) {
            failure = e;
            // (Maybe an answer of the proxy's own that the client stopped, before finishStream forgets the stream.)
            s.clientFailed(e);
            LOG.log(Level.DEBUG, s.logPrefix() + "stream failed: " + e);
        } catch (RuntimeException e) {
            failure = e;
            LOG.log(Level.WARNING, s.logPrefix() + "unexpected error on stream", e);
        } finally {
            boolean completed = s.responseEnded();
            finishStream(s);
            if (!completed) {
                // Trackers learn that this stream's exchange is over without a response.
                Throwable cause = failure != null ? failure : new IOException("stream " + s.id + " ended without a complete response");
                server.trackers.fire(t -> t.connectionExceptionCaught(s.flowContext(), cause));
            }
        }
    }

    /** Run, with {@link Tls#TEST_HOOKS}, as an exchange is about to take a request's head. */
    static volatile Runnable headTaken;

    /**
     * Reads the request head and makes it an HTTP/1-style request; answers itself (and returns
     * null) what goes no further: a head over the size limit ({@code 431}), a malformed one (a
     * stream error), a request for another host on an intercepted connection ({@code 421}), and one
     * in 0-RTT data that is not safe to replay, a {@code CONNECT} included ({@code 425}).
     * {@code CONNECT} opens a tunnel; an extended {@code CONNECT} becomes the HTTP/1.1 upgrade an
     * HTTP/1.1 client would send ({@link Http3Messages#toHttp1Connect}).
     */
    private HttpRequest readRequest(Http3StreamChannel s) throws IOException {
        Http3StreamReader reader = s.reader;
        if (!reader.awaitHead(readTimeoutNanos())) throw new SocketTimeoutException("no request head on stream " + s.id);
        Runnable hook = headTaken;
        if (Tls.TEST_HOOKS && hook != null) hook.run();
        Http3StreamReader.Head head = reader.takeHead();
        if (head.tooLarge()) {
            LOG.log(Level.DEBUG, s.logPrefix() + "431: request field section over " + maxFieldSectionSize + " bytes");
            reader.abort(Http3ErrorCode.H3_NO_ERROR);
            // The method is not known, and a HEAD's answer has no content: no text.
            refuse(s, HttpCodec.headersTooLargeDetails(3), false);
            return null;
        }
        int maxHeadersCount = server.limits(3).maxHeadersCount();
        if (HttpCodec.tooManyFields(head.fields(), HeaderField::name, maxHeadersCount)) {
            LOG.log(Level.DEBUG, s.logPrefix() + "431: more than " + maxHeadersCount + " header fields");
            server.stats.http.rqTooManyHeaders.inc();
            if (!reader.endsHere()) reader.abort(Http3ErrorCode.H3_NO_ERROR);
            refuse(s, HttpCodec.tooManyHeadersDetails(3),
                    head.fields().stream().noneMatch(f -> f.name().equals(":method") && f.value().equals("HEAD")));
            return null;
        }
        // (Its frame, charged as it came, is not held any more.)
        long body = reader.endsHere() ? 0 : StreamCharge.BODY;
        if (!charge(s, StreamCharge.ofFields(Http3StreamReader.size(head.fields())) - head.charged() + body)) {
            // Not processed: the client may send it again.
            s.resetStream(Http3ErrorCode.H3_REQUEST_REJECTED);
            return null;
        }
        s.bodyCharged = body > 0;
        // (Its end, read since: whoever read it may have found nothing taken yet.)
        if (reader.endedWithoutBody()) noBody(s);
        RequestHeaders request;
        try {
            request = Http3Headers.toRequest(s.id, head.fields(), true);
        } catch (Http3Exception e) {
            LOG.log(Level.DEBUG, s.logPrefix() + "malformed request: " + e.getMessage());
            s.resetStream(e.errorCode());
            return null;
        }
        HttpRequest http1;
        // A request for http:// on an intercepted connection is a proxy request: the client takes
        // the intercepted server for its proxy, and the request goes there in absolute-form. So is
        // a plain CONNECT, whose authority names the tunnel's target.
        boolean proxyRequest;
        if (request.isConnect()) {
            if ("websocket".equals(request.protocol()) && (!("http".equals(request.scheme())
                    || "https".equals(request.scheme())) || !request.path().startsWith("/"))) {
                LOG.log(Level.DEBUG, s.logPrefix() + "malformed request: invalid WebSocket scheme or path");
                s.resetStream(Http3ErrorCode.H3_MESSAGE_ERROR);
                return null;
            }
            proxyRequest = request.protocol() == null;
            http1 = Http3Messages.toHttp1Connect(request, role == Role.FORWARD);
        } else {
            if (!reader.endsHere()) {
                long other = Tls.TEST_HOOKS ? testEndGraceNanos : 0;
                reader.awaitNext(other > 0 ? other : END_GRACE_NANOS);
            }
            proxyRequest = role == Role.INTERCEPTED && "http".equalsIgnoreCase(request.scheme());
            // Decided once: the stream's end may come any time now, and the body must be sent as
            // the head is framed (an HTTP/1.1 server told "chunked" waits for the chunks)
            boolean bodyFollows = !reader.endsHere();
            try {
                http1 = Http3Messages.toHttp1(request, bodyFollows, role == Role.FORWARD || proxyRequest);
            } catch (IllegalArgumentException e) {
                s.resetStream(Http3ErrorCode.H3_MESSAGE_ERROR);
                return null;
            }
            if (bodyFollows) reader.announceBody();
        }
        if (reader.stream.receivedEarlyData()) {
            stats.earlyDataRequests.inc();
            s.flowContext().earlyData();
            // A CONNECT opens a tunnel (an extended one's upgrade too), which is never safe to replay
            if (request.isConnect() || !replaySafe(http1, reader.endsHere())) {
                // RFC 8470 section 5.2: the client sends it again once its handshake is complete
                LOG.log(Level.DEBUG, s.logPrefix() + "425: " + (request.isConnect() ? "CONNECT" : http1.method())
                        + " in 0-RTT data");
                if (!reader.endsHere()) reader.abort(Http3ErrorCode.H3_NO_ERROR);
                client.refusingStream(s.flowContext());
                s.flowContext().setResponseCodeDetails("too_early");
                stats.tooEarly.inc();
                FullHttpResponse tooEarly = ProxyUtils.createFullHttpResponse(HttpVersion.HTTP_1_1,
                        HttpResponseStatus.valueOf(425), "Too Early");
                // (The request's bytes are reported before the answer's.)
                s.flowContext().settleBytes();
                s.writeComplete(tooEarly, true);
                client.recordAnswered(s.flowContext(), org.microproxy.FlowRecord.Kind.HTTP3, http1, tooEarly);
                return null;
            }
            http1.headers().set(EARLY_DATA, "1");
        }
        if (request.isConnect()) {
            s.requestRead(http1, request.protocol(), request.scheme());
        } else {
            s.requestRead(http1);
        }
        if (!proxyRequest && misdirected(request.authority())) {
            server.decisions.enter(s.flowContext(), server.live()).run(() -> server.hosts.mismatch(client.hostMismatchWhere(),
                    request.authority(), String.valueOf(target), "421"));
            LOG.log(Level.DEBUG, s.logPrefix() + "421 for " + org.microproxy.extras.HttpLogger.loggedUrl(request.authority())
                    + ": this connection reaches " + target);
            FullHttpResponse response = ProxyUtils.createFullHttpResponse(HttpVersion.HTTP_1_1,
                    HttpResponseStatus.valueOf(421), "Misdirected Request");
            // (The request's bytes are reported before the answer's.)
            s.flowContext().settleBytes();
            s.writeComplete(response, !ProxyUtils.isHEAD(http1));
            return null;
        }
        return http1;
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

    /** As {@link Http2Connection#longResponse}. */
    void longResponse(Http3StreamChannel s) {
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

    /** As {@link Http2Connection#noBody}. The thread that reads the stream may find its end before its head is charged, or after. */
    private void noBody(Http3StreamChannel s) {
        stateLock.lock();
        try {
            if (!s.bodyCharged || s.longResponse || streams.get(s.id) != s) return;
            charge.remove(StreamCharge.BODY);
            s.charged -= StreamCharge.BODY;
            s.bodyCharged = false;
        } finally {
            stateLock.unlock();
        }
    }

    /** Charges stream {@code s} for {@code n} bytes more, or gives {@code -n} back; false without room for them, which is counted. */
    private boolean charge(Http3StreamChannel s, long n) {
        stateLock.lock();
        try {
            // (One that is over gave back all.)
            if (streams.get(s.id) != s) return n <= 0;
            if (n < 0) charge.remove(-n);
            if (n < 0 || charge.add(n)) {
                s.charged += n;
                return true;
            }
        } finally {
            stateLock.unlock();
        }
        server.requestOverflowed(client.permit());
        return false;
    }

    /**
     * Whether a request on an intercepted connection names an authority other than the intercepted
     * server's. A client may reuse a connection for any host its certificate covers (connection
     * coalescing), but this one reaches only that server, so such requests get 421 and are retried
     * on a connection of their own (RFC 9110 section 15.5.20, RFC 9114 section 3.4). Only the host
     * counts: the port is the one the client sent its QUIC to before a firewall redirected it,
     * which the proxy cannot know (it reaches the SNI's host on the transparent TLS port). The
     * proxy's own listener serves every authority: a forward proxy's requests name their targets.
     */
    private boolean misdirected(String authority) {
        if (authority == null || target == null) return false;
        // (One with an invalid port names no server: it is answered 400, as anywhere.)
        if (!ProxyUtils.validPort(authority)) return false;
        try {
            return !HostAndPort.parse(authority, 443).host().equalsIgnoreCase(target.host());
        } catch (IllegalArgumentException e) {
            return true;
        }
    }

    /** The field that marks a request forwarded from early data (RFC 8470 section 5.1). */
    static final String EARLY_DATA = "Early-Data";

    /**
     * Whether a request may be replayed without harm, so that it may travel as early data: a
     * {@code GET}, {@code HEAD} or {@code OPTIONS} without a body (RFC 8470 section 2.1, RFC 9110
     * section 9.2.1).
     */
    static boolean replaySafe(HttpRequest request, boolean noBody) {
        String method = request.method().name();
        return noBody && (method.equals("GET") || method.equals("HEAD") || method.equals("OPTIONS"));
    }

    /**
     * Answers a request head over a header limit {@code 431}, and logs it with {@code details}.
     * The answer has its text only {@code withText} (when the method is known and is not {@code
     * HEAD}), and otherwise no content ({@code content-length: 0}).
     */
    private void refuse(Http3StreamChannel s, String details, boolean withText) throws IOException {
        client.refusingStream(s.flowContext());
        s.flowContext().addResponseFlag(org.microproxy.ResponseFlag.DOWNSTREAM_PROTOCOL_ERROR);
        s.flowContext().setResponseCodeDetails(details);
        FullHttpResponse response = ProxyUtils.createFullHttpResponse(HttpVersion.HTTP_1_1,
                HttpResponseStatus.REQUEST_HEADER_FIELDS_TOO_LARGE, withText ? "Request Header Fields Too Large" : null);
        // (The request's bytes are reported before the answer's.)
        s.flowContext().settleBytes();
        s.writeComplete(response, true);
        client.recordAnswered(s.flowContext(), org.microproxy.FlowRecord.Kind.HTTP3, null, response);
    }

    /**
     * The client reset its request stream, or stopped it with its request sent whole: a
     * CONNECT-UDP flow's places go back, and the exchange stops waiting on its server ({@link
     * Http3StreamReader.OnReset}). That a stop {@code cancels} is known: the response may say that it
     * has ended as its end is being sent, which fails then.
     */
    private Runnable clientReset(Http3StreamChannel s, boolean cancels) {
        if (s == null) return () -> { };
        udpFlowEnded(s.id);
        boolean early;
        stateLock.lock();
        try {
            early = (cancels || !s.responseEnded()) && streams.get(s.id) == s;
        } finally {
            stateLock.unlock();
        }
        if (!early) return null;
        // A reset that ends an open tunnel is how tunnels end, not a request given up on.
        boolean tunnel = s.tunnelOpen;
        LOG.log(Level.DEBUG, s.logPrefix() + (tunnel ? "client ended the tunnel with a reset" : "client reset the stream"));
        // (Nor is it on the record if the proxy had ended the stream, or begun to close the connection.)
        if (!tunnel && s.endedBy() == EndedBy.Side.PEER) {
            s.flowContext().addResponseFlag(org.microproxy.ResponseFlag.DOWNSTREAM_REMOTE_RESET);
            s.flowContext().defaultResponseCodeDetails("downstream_remote_reset");
        }
        ServerConnection serverConnection = s.cancelServer();
        return () -> {
            s.waits.end();
            if (serverConnection != null) serverConnection.close();
            if (tunnel) return;
            try {
                count(RAPID_RESET);
            } catch (Http3Exception e) {
                connectionError(e.errorCode(), e.getMessage());
            }
        };
    }

    /** The stream's thread is done: ends what is still open of the stream, and forgets it. */
    /** The request streams' bytes for the trackers; null with no trackers. */
    private TrackedBytes trackedBytes() {
        return tracked;
    }

    private void finishStream(Http3StreamChannel s) {
        // (Its exchange's record, if any, ended its bytes already, but for a tunnel's or session's:
        // those after are the connection's.)
        s.flowContext().finishBytes();
        ServerConnection dangling = s.cancelServer();
        if (dangling != null) dangling.close();
        if (!s.writer.ended()) {
            s.resetStream(Http3ErrorCode.H3_INTERNAL_ERROR);
        } else if (!s.reader.ended()) {
            // The response is complete; the client need not send the rest of its request.
            s.reader.abort(Http3ErrorCode.H3_NO_ERROR);
        }
        boolean lastOne;
        stateLock.lock();
        try {
            if (streams.remove(s.id, s)) {
                charge.remove(s.charged);
                stats.streamsActive.dec();
            }
            activeStreams = streams.size();
            lastOne = streams.isEmpty() && goAwaySent;
            stateChanged.signalAll();
        } finally {
            stateLock.unlock();
        }
        if (lastOne) closeWhenClientDone();
    }

    /** The exchange logic closed a stream: resets it unless its response is complete. */
    void closeStream(Http3StreamChannel s) {
        if (s.writer.ended() && !s.responseEnded()) return; // reset already
        if (!s.responseEnded()) {
            s.resetStream(Http3ErrorCode.H3_REQUEST_CANCELLED);
        } else if (!s.reader.ended()) {
            s.reader.abort(Http3ErrorCode.H3_NO_ERROR);
        }
    }

    @Override
    void onGoAway(long id) {
        // A client's GOAWAY names push ids, and the proxy never pushes: it stops using the connection.
        boolean idle;
        stateLock.lock();
        try {
            idle = streams.isEmpty();
        } finally {
            stateLock.unlock();
        }
        if (idle) stopGracefully();
    }

    // ---------------------------------------------------------------------------------------
    // Ending
    // ---------------------------------------------------------------------------------------

    /**
     * Graceful stop: GOAWAY now, naming the first stream the proxy will not process, and close once
     * the open streams have finished. Does not block.
     */
    void stopGracefully() {
        if (closed) return;
        boolean idle;
        stateLock.lock();
        try {
            if (!decideGoAway()) return;
            idle = streams.isEmpty();
        } finally {
            stateLock.unlock();
        }
        Thread.ofVirtual().name(server.name + "-h3-stop-" + connectionFlow.getConnectionId()).start(() -> {
            if (idle) closeWhenClientDone();
            writeGoAway();
        });
    }

    /**
     * Decides on GOAWAY, once: no stream is accepted after it, and it names the first
     * client-initiated bidirectional stream id not processed (RFC 9114 section 5.2). Holds stateLock.
     *
     * @return whether this call decided
     */
    private boolean decideGoAway() {
        if (goAwaySent) return false;
        goAwaySent = true;
        goAwayId = lastStreamId < 0 ? 0 : lastStreamId + 4;
        return true;
    }

    private boolean goAwayDecided() {
        stateLock.lock();
        try {
            return goAwaySent;
        } finally {
            stateLock.unlock();
        }
    }

    /**
     * Writes the GOAWAY decided on, once there is a control stream for it, and once; returns when it was written, by this call
     * or another.
     */
    private void writeGoAway() {
        long id;
        stateLock.lock();
        try {
            id = goAwayId;
        } finally {
            stateLock.unlock();
        }
        goAwayWrite.lock();
        try {
            if (goAwayWritten) return;
            goAwayWritten = sendGoAway(id);
        } catch (IOException e) {
            goAwayWritten = true;
            // the connection is failing
        } finally {
            if (goAwayWritten) goAwayOut.countDown();
            goAwayWrite.unlock();
        }
    }

    /**
     * The connection is to send GOAWAY and has no streams left: once that is written, waits briefly for the client to close
     * it (so the last responses are delivered), then closes it with H3_NO_ERROR.
     */
    private void closeWhenClientDone() {
        Thread.ofVirtual().name(server.name + "-h3-close-" + connectionFlow.getConnectionId()).start(() -> {
            try {
                // (A client that takes nothing is not waited for without end.)
                goAwayOut.await(GOAWAY_WAIT_NANOS, TimeUnit.NANOSECONDS);
                quic.awaitClosed(java.time.Duration.ofNanos(CLOSE_GRACE_NANOS));
            } catch (IOException | InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            quic.close(Http3ErrorCode.H3_NO_ERROR.code(), "");
            client.close();
        });
    }

    boolean isIdle() {
        return activeStreams == 0;
    }

    /**
     * The connection outlived its {@code drain_timeout} after a lifetime limit retired it: GOAWAY,
     * if the graceful stop has not written it yet, is written first, so that it reaches the client
     * before the connection closes; then each request stream still open is reset ({@code
     * H3_REQUEST_CANCELLED}) and ends with the {@code DT} response flag and {@code details}. The
     * caller then closes the connection.
     */
    void drainTimedOut(String details) {
        closingItself();
        List<Http3StreamChannel> open;
        stateLock.lock();
        try {
            decideGoAway();
        } finally {
            stateLock.unlock();
        }
        writeGoAway();
        stateLock.lock();
        try {
            open = new ArrayList<>(streams.values());
        } finally {
            stateLock.unlock();
        }
        for (Http3StreamChannel s : open) {
            s.flowContext().addResponseFlag(org.microproxy.ResponseFlag.DURATION_TIMEOUT);
            s.flowContext().defaultResponseCodeDetails(details);
            s.drained = details;
            s.resetStream(Http3ErrorCode.H3_REQUEST_CANCELLED);
            // (The end of the server's connection is no failure of the server's then: see cancelled().)
            ServerConnection serverConnection = s.cancelServer();
            if (serverConnection != null) serverConnection.closeAside();
            s.waits.end();
        }
    }

    /** Waits, up to {@code nanos}, for the threads of the connection's streams to end: see {@link Http2Connection#awaitStreams}. */
    void awaitStreams(long nanos) {
        boolean interrupted = false;
        long deadline = System.nanoTime() + nanos;
        stateLock.lock();
        try {
            for (long left; !streams.isEmpty() && (left = deadline - System.nanoTime()) > 0; ) {
                try {
                    stateChanged.awaitNanos(left); // signalled as a stream ends
                } catch (InterruptedException e) {
                    interrupted = true; // (by the proxy's stop, which waits for the streams through this)
                }
            }
        } finally {
            stateLock.unlock();
            if (interrupted) Thread.currentThread().interrupt();
        }
    }

    private final EndedBy endedBy = new EndedBy(this::quicEndedBy);

    /**
     * Who ended the connection; null while it is open. The client, from when QUIC has received that, though this
     * connection's threads find it only later: what the proxy does meanwhile comes after it. The proxy, if it closes
     * the connection, or QUIC does for an error it found, the client's or its own.
     */
    @Override
    EndedBy.Side endedBy() {
        return endedBy.get();
    }

    private EndedBy.Side quicEndedBy() {
        ConnectionError reason = quic.closeReason();
        return reason == null ? null : switch (reason.kind()) {
            case CONNECTION_CLOSED, APPLICATION_CLOSED, RESET, TIMED_OUT -> EndedBy.Side.PEER;
            case TRANSPORT_ERROR, LOCALLY_CLOSED, VERSION_MISMATCH -> EndedBy.Side.PROXY;
        };
    }

    /** {@link #closed()}, by the proxy. */
    void closedByProxy() {
        closingItself();
        closed();
    }

    /** An error of the client's too is answered by the proxy closing the connection, as over HTTP/2. */
    @Override
    void closingItself() {
        endedBy.by(EndedBy.Side.PROXY);
    }

    /** Ends {@code s}, and what it does, as the connection closes. */
    private static void endStream(Http3StreamChannel s) {
        ServerConnection serverConnection = s.cancelServer();
        s.reader.failWith(new IOException("HTTP/3 connection closed"));
        s.tellEnded();
        // (On a thread of its own: none waits for another's.)
        if (serverConnection != null) serverConnection.closeAside();
        s.waits.end();
    }

    /**
     * The client connection is closing: its CONNECT-UDP flows give their places back at once, the
     * QUIC connection closes, and every stream fails at its next wait or write, and its server
     * connection closes: a stream on one that others share is reset.
     */
    @Override
    void closed() {
        if (endedBy() == EndedBy.Side.PEER) ClientConnection.clientEndRead();
        closingItself(); // (if QUIC has not ended it)
        super.closed();
        if (!shutDown.compareAndSet(false, true)) return;
        udpFlowsEnded();
        List<Http3StreamChannel> open;
        stateLock.lock();
        try {
            open = new ArrayList<>(streams.values());
        } finally {
            stateLock.unlock();
        }
        open.forEach(Http3Connection::endStream);
        if (quic.isOpen()) quic.close(Http3ErrorCode.H3_NO_ERROR.code(), "");
        if (tracked != null) tracked.close();
        client.close();
    }
}

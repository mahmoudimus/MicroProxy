package org.microproxy.impl;

import io.github.mahmoudimus.http2.HeaderField;
import io.github.mahmoudimus.http2.Http2Headers;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.InterruptedIOException;
import java.io.OutputStream;
import java.net.SocketException;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import java.util.concurrent.locks.Condition;
import java.util.concurrent.locks.ReentrantLock;
import org.microproxy.http.DefaultHttpContent;
import org.microproxy.http.DefaultLastHttpContent;
import org.microproxy.http.FullHttpMessage;
import org.microproxy.http.FullHttpResponse;
import org.microproxy.http.HttpContent;
import org.microproxy.http.HttpHeaderNames;
import org.microproxy.http.HttpHeaders;
import org.microproxy.http.HttpRequest;
import org.microproxy.http.HttpResponse;
import org.microproxy.http.HttpUtil;
import org.microproxy.http.LastHttpContent;

/**
 * One HTTP/2 stream as a {@link ClientChannel}: the client side of one exchange, run on the
 * stream's own thread while the connection's other streams run on theirs.
 *
 * <p>The request body is the stream's DATA frames, which the connection's reader buffers here
 * (never more than the stream's flow-control window) and the exchange reads. The response head
 * becomes a HEADERS frame without HTTP/1's connection-specific fields, its body DATA frames that
 * wait for send window, and its trailers a final HEADERS frame.
 *
 * <p>What has no meaning in HTTP/2: there is no connection to keep alive or close ({@link
 * #clientKeepAlive} is always true, {@link #setKeepAlive} does nothing, and {@link #close} resets
 * the stream), framing is the protocol's ({@link #adaptFraming} only drops {@code
 * Transfer-Encoding}). CONNECT tunnels and WebSockets use DATA through the shared {@link Tunnel}
 * relay; END_STREAM half-closes only that direction, and {@link #tunnelSocket} shows an intercepted
 * {@code CONNECT} stream as a socket for TLS. A {@code 100 Continue} is
 * sent only to a client that asked for it; other interim responses are forwarded as interim
 * HEADERS.
 *
 * <p>CONNECT-UDP (RFC 9298 section 3.4): on a forward proxy's connection, an extended {@code
 * CONNECT} with {@code :protocol connect-udp} is the client of a {@link UdpFlow}, whose datagrams
 * travel both ways as DATAGRAM capsules in the stream's DATA (HTTP/2 has no datagrams of its own).
 * The capsules to the client wait for send window like any DATA; the flow drops what queues up
 * meanwhile past its bounds.
 */
final class Http2StreamChannel extends Http2Endpoint.Stream implements ClientChannel, StreamSocket.Stream, UdpFlow.Client {

    private static final Object CANCELLED = new Object();
    /** How long a CONNECT-UDP flow's clean end waits for a capsule being written, before resetting. */
    private static final long FLOW_END_WAIT_MILLIS = 250;

    final Http2Connection connection;
    private final ClientFlowContext flow;
    private final String logPrefix;
    /** The request as the client sent it. */
    final HttpRequest request;
    private final boolean expectsContinue;
    private final Body body = new Body();
    private final String protocol;
    private final String scheme;
    /** Serializes the tunnel's writes with ending its output from another thread. */
    private final ReentrantLock tunnelOutput = new ReentrantLock();
    /**
     * How long a read of the request body or tunnel waits, in ms; 0 for ever: the stream idle
     * timeout ({@link EffectivePolicy#streamIdleTimeout()}, else the connection's idle timeout),
     * or the request's filters' ({@link org.microproxy.HttpFilters#streamIdleTimeout()}).
     */
    private volatile int readTimeoutMillis;
    /**
     * The request's {@code request_timeout} applies to reads of its body: from {@link
     * #requestStartedNanos} (the HEADERS' arrival), for {@link #requestTimeoutNanos}. Off for
     * tunnels, and once the response starts, as in Envoy.
     */
    private volatile boolean requestDeadline;
    private final long requestStartedNanos;
    private final long requestTimeoutNanos;
    /**
     * The exchange's {@code max_stream_duration} for reads of the body ({@link
     * #maxDurationDeadline}), until the response starts; null for none.
     */
    private volatile ReadDeadline maxDuration;

    // Guarded by connection.stateLock.
    final Condition changed;
    final ArrayDeque<byte[]> inbound = new ArrayDeque<>();
    /** Bytes of the first inbound chunk already read. */
    private int headOffset;
    /** What the stream is charged to its connection's memory ({@link StreamCharge}). */
    long charged;
    /** That is as for a request with a body, or with a long response; written with the connection's stateLock. */
    volatile boolean bodyCharged;
    /** It is charged so for a long response; as {@link #bodyCharged}. */
    volatile boolean longResponse;
    /** The request is a {@code CONNECT}: its end says nothing of the other direction. */
    boolean tunnel;
    /** The bytes of the response's body so far. */
    private long sent;
    /** The request passed authentication, or needed none. */
    volatile boolean accepted;
    final long openedNanos = System.nanoTime();
    /** Request bytes buffered and not yet read. */
    long buffered;
    /** Request data bytes received (for content-length). */
    long received;
    /** A DATA frame came, empty or not. */
    boolean dataCame;
    /** Bytes read (or padding received) and not yet credited back to the stream's window. */
    int unacked;
    final long declaredLength;
    private final boolean emptyRequest;
    /** END_STREAM received: the request is complete. */
    boolean remoteClosed;
    HttpHeaders trailers;
    /**
     * END_STREAM is about to be written, or was: set before the client can read it, so once the
     * request is complete too ({@link #remoteClosed}) the stream is closed (RFC 9113 section 5.1).
     */
    boolean localClosed;
    /** END_STREAM has been sent: the response is complete. */
    volatile boolean responseEnded;
    /**
     * The response that opens a tunnel ({@code CONNECT}, a WebSocket) has been sent: a reset from
     * now on is how a client ends the tunnel, not a request it gave up on.
     */
    volatile boolean tunnelOpen;
    /**
     * The stream carries an agent's tunnel, which the relay has accepted ({@link #acceptAgent}):
     * it outlives the limits on its connection's life.
     */
    boolean agentTunnel;
    /** {@link Http2Connection#widen} saw to the tunnel's window, raised or not. */
    boolean widened;
    /** The connection window given for the tunnel ({@link Http2Connection#widen}), taken back at its end. */
    int windowShare;
    /** The stream, shown as a socket ({@link #tunnelSocket}), was closed: reads fail. */
    private boolean inputClosed;
    /** The CONNECT-UDP flow the stream carries, counted against the connection's; null when none does. */
    UdpFlow udpFlow;

    // The stream thread's own.
    /** Whether the response began: its HEADERS are written, or about to be. Read by any thread. */
    private volatile boolean headersSent;
    private boolean continueSent;
    private boolean bodyAllowed = true;
    private final AtomicReference<Object> server = new AtomicReference<>();

    Http2StreamChannel(Http2Connection connection, int id, ClientFlowContext flow, HttpRequest request,
            long declaredLength, boolean endStream) {
        this(connection, id, flow, request, declaredLength, endStream, null, null);
    }

    Http2StreamChannel(Http2Connection connection, int id, ClientFlowContext flow, HttpRequest request,
            long declaredLength, boolean endStream, String protocol, String scheme) {
        this.connection = connection;
        this.id = id;
        this.flow = flow;
        this.logPrefix = connection.logPrefix.substring(0, connection.logPrefix.length() - 2) + " stream " + id + "] ";
        this.request = request;
        this.protocol = protocol;
        this.scheme = scheme;
        this.expectsContinue = HttpUtil.is100ContinueExpected(request);
        this.changed = connection.stateLock.newCondition();
        this.declaredLength = declaredLength;
        this.emptyRequest = endStream;
        this.remoteClosed = endStream;
        EffectivePolicy policy = connection.server.policy(2);
        this.readTimeoutMillis = readTimeoutMillis(policy.streamIdleTimeout(), connection.server.idleTimeoutMillis());
        this.requestStartedNanos = System.nanoTime();
        this.requestTimeoutNanos = ByteReader.nanos(policy.requestTimeout());
        this.requestDeadline = requestTimeoutNanos != 0 && !endStream && protocol == null
                && !ProxyUtils.isCONNECT(request);
    }

    /**
     * A stream's read timeout in ms for a stream idle timeout ({@code streamIdle}): {@code
     * idleMillis}, the connection's idle timeout, when it is unset (null); 0 (for ever) for zero;
     * otherwise at least 1 ms, at most {@link Integer#MAX_VALUE}.
     */
    static int readTimeoutMillis(java.time.Duration streamIdle, int idleMillis) {
        if (streamIdle == null) return Math.max(0, idleMillis);
        if (streamIdle.isZero() || streamIdle.isNegative()) return 0;
        if (streamIdle.compareTo(java.time.Duration.ofMillis(Integer.MAX_VALUE)) >= 0) return Integer.MAX_VALUE;
        // Rounded up: a timeout of a fraction of a millisecond still waits.
        long millis = streamIdle.toMillis() + (streamIdle.toNanosPart() % 1_000_000 == 0 ? 0 : 1);
        return (int) Math.min(Integer.MAX_VALUE, Math.max(1, millis));
    }

    /** Marks the stream reset, which {@code by} did; holds stateLock. */
    void markReset(IOException cause, EndedBy.Side by) {
        endedBy.by(by);
        reset = true;
        resetCause = cause;
        changed.signalAll();
    }

    /** What {@link #drained()} returns, set before the stream is reset. */
    volatile String drained;

    @Override
    public String drained() {
        return drained;
    }

    /** {@link #markReset} by the proxy, of its own accord, unless the connection had ended before. */
    void resetHere(IOException cause) {
        markReset(cause, EndedBy.Side.PROXY);
    }

    /** Who ended the stream, or its connection. */
    final EndedBy endedBy = new EndedBy(this::connectionEndedBy);

    private EndedBy.Side connectionEndedBy() {
        return connection.endedBy();
    }

    @Override
    public EndedBy.Side endedBy() {
        return endedBy.get();
    }

    @Override
    public boolean endedByProxy() {
        return endedBy() == EndedBy.Side.PROXY;
    }

    private final StreamSocket.Told told = new StreamSocket.Told();

    @Override
    public void onEndedByProxy(Runnable told) {
        this.told.add(this, told);
    }

    /**
     * Tells of the stream's end if that was the proxy's doing. Follows {@link #resetHere}, without
     * stateLock, but where the stream's own thread is done: nothing runs in the stream then.
     */
    void tellEnded() {
        if (endedByProxy()) told.tell();
    }

    /** What the exchange's waits and writes fail with once the stream is reset. */
    @Override
    IOException failure() {
        IOException cause = resetCause;
        return new ClientConnection.ClientFailure(cause != null ? cause : new EOFException("stream " + id + " reset"));
    }

    /** What its exchange waits for without a server's connection; to be ended after {@link #cancelServer}. */
    final ClientWaits waits = new ClientWaits();

    /** The client cancelled the stream: the server connection in use, to close, or null. */
    ServerConnection cancelServer() {
        Object previous = server.getAndSet(CANCELLED);
        // (Before what the caller does with the connection, which may wait.)
        waits.leaving();
        return previous instanceof ServerConnection c ? c : null;
    }

    // ---------------------------------------------------------------------------------------
    // ClientChannel
    // ---------------------------------------------------------------------------------------

    @Override
    public ClientFlowContext flowContext() {
        return flow;
    }

    @Override
    public String logPrefix() {
        return logPrefix;
    }

    @Override
    public boolean multiplexed() {
        return true;
    }

    @Override
    public boolean supportsTunnels() {
        return true;
    }

    @Override
    public void leaveUnprocessed() {
        connection.refuse(this);
    }

    @Override
    public void requestAccepted() {
        accepted = true;
        connection.requestAccepted(this);
    }

    @Override
    public String tunnelProtocol() {
        return protocol;
    }

    @Override
    public boolean secureWebSocket() {
        return "websocket".equals(protocol) && "https".equalsIgnoreCase(scheme);
    }

    @Override
    public void serverConnectionInUse(ServerConnection conn) throws IOException {
        while (true) {
            Object current = server.get();
            if (current == CANCELLED) throw failure();
            if (server.compareAndSet(current, conn)) return;
        }
    }

    @Override
    public boolean serverConnectionDone(ServerConnection conn) {
        return server.compareAndSet(conn, null) || server.get() != CANCELLED;
    }

    @Override
    public boolean cancelled() {
        return server.get() == CANCELLED;
    }

    @Override
    public MessageBody requestBody(HttpRequest request) {
        return body;
    }

    @Override
    public boolean clientKeepAlive(HttpRequest request) {
        return true;
    }

    @Override
    public void awaitUnlessClientLeaves(long deadline) throws IOException {
        connection.stateLock.lock();
        try {
            long remaining;
            while (!reset && (remaining = deadline - System.nanoTime()) > 0) {
                changed.awaitNanos(remaining);
            }
            if (reset) throw failure();
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new InterruptedIOException("interrupted while waiting to retry");
        } finally {
            connection.stateLock.unlock();
        }
    }

    @Override
    public void writeContinue() throws IOException {
        if (!expectsContinue || continueSent || headersSent) return;
        continueSent = true;
        connection.writeHeaders(this, List.of(new HeaderField(":status", "100")), false);
    }

    @Override
    public void writeInformational(HttpResponse response) throws IOException {
        int code = response.status().code();
        if (code == 100) {
            writeContinue();
        } else if (code > 101 && code < 200 && !headersSent) {
            // 102, 103 (Early Hints): interim HEADERS before the final response (RFC 9113 section 8.1).
            connection.writeHeaders(this, responseFields(code, response.headers()), false);
        }
    }

    @Override
    public boolean adaptFraming(HttpResponse response, boolean streamed) {
        // DATA frames delimit the body, so the stream never closes to end it.
        response.headers().remove(HttpHeaderNames.TRANSFER_ENCODING);
        return false;
    }

    @Override
    public void setKeepAlive(HttpResponse response, boolean keepAlive) {
        // No connection-specific fields in HTTP/2; the connection outlives every stream.
    }

    @Override
    public void setUpgrade(HttpResponse response, String upgrade) {
        // HTTP/2 has no protocol switch: writeHead turns the 101 of an extended CONNECT into a 200.
        // Until then, filters see the 101 as an HTTP/1.1 client's upgrade would show it.
        if ("websocket".equals(protocol)) {
            if (upgrade != null) response.headers().set(HttpHeaderNames.UPGRADE, upgrade);
            response.headers().set(HttpHeaderNames.CONNECTION, "Upgrade");
        }
    }

    @Override
    public void writeHead(HttpResponse response, boolean bodyAllowed) throws IOException {
        int code = response.status().code();
        if (upgrade() ? code == 101 : code / 100 == 2 && ProxyUtils.isCONNECT(request)) {
            // The response opens a tunnel (or a CONNECT-UDP flow's capsules): HEADERS :status 200
            // without END_STREAM. DATA are tunnel bytes, not a message body: even a
            // FullHttpResponse with an empty payload must leave the stream open. The 101 itself
            // stays as filters and trackers saw it.
            HttpHeaders headers = response.headers().copy();
            headers.remove("Sec-WebSocket-Accept");
            headers.remove(HttpHeaderNames.CONTENT_LENGTH);
            headers.remove(HttpHeaderNames.TRANSFER_ENCODING);
            this.bodyAllowed = true;
            headersSent = true;
            requestDeadline = false;
            maxDuration = null;
            // Before the HEADERS go out: the client may reset the stream as soon as it reads them.
            tunnelOpen = true;
            // (The tunnel's bytes are the stream's user's after the CONNECT's record too.)
            flow.tunnelBytes();
            connection.writeHeaders(this, responseFields(code == 101 ? 200 : code, headers), false);
            return;
        }
        if (response instanceof FullHttpMessage full) {
            writeFull(response, full, bodyAllowed);
            return;
        }
        // A declared empty body ends the stream with the head: a response that is all headers
        // (such as gRPC's Trailers-Only) reaches the client as one HEADERS frame, as it was sent.
        this.bodyAllowed = bodyAllowed && !"0".equals(response.headers().get(HttpHeaderNames.CONTENT_LENGTH));
        sendHead(response, !this.bodyAllowed);
    }

    @Override
    public void writeComplete(HttpResponse response, boolean bodyAllowed) throws IOException {
        if (response instanceof FullHttpMessage full) {
            writeFull(response, full, bodyAllowed);
            return;
        }
        if (bodyAllowed && !response.headers().contains(HttpHeaderNames.CONTENT_LENGTH)) {
            HttpUtil.setContentLength(response, 0);
        }
        this.bodyAllowed = false;
        sendHead(response, true);
    }

    private void writeFull(HttpResponse response, FullHttpMessage full, boolean bodyAllowed) throws IOException {
        byte[] content = StoredResponse.body(full);
        HttpHeaders trailing = full.trailingHeaders();
        if (bodyAllowed) {
            response.headers().remove(HttpHeaderNames.TRANSFER_ENCODING);
            HttpUtil.setContentLength(response, content.length);
        }
        this.bodyAllowed = false;
        if (!bodyAllowed || (content.length == 0 && trailing.isEmpty())) {
            sendHead(response, true);
            return;
        }
        sendHead(response, false);
        sending(content.length);
        sendData(content, 0, content.length, trailing.isEmpty(), true);
        if (!trailing.isEmpty()) sendTrailers(trailing);
    }

    @Override
    public void writeContent(HttpContent content) throws IOException {
        if (!bodyAllowed || responseEnded) return;
        byte[] data = content.content();
        boolean last = content instanceof LastHttpContent;
        HttpHeaders trailing = last ? ((LastHttpContent) content).trailingHeaders() : null;
        boolean endWithData = last && trailing.isEmpty();
        if (data.length > 0 || endWithData) {
            sending(data.length);
            sendData(data, 0, data.length, endWithData, true);
        }
        if (last && !trailing.isEmpty()) sendTrailers(trailing);
    }

    @Override
    public void writeData(byte[] data, int off, int len) throws IOException {
        if (!bodyAllowed || responseEnded || len == 0) return;
        sending(len);
        sendData(data, off, len, false, false);
    }

    @Override
    public void flush() throws IOException {
        connection.flush();
    }

    @Override
    public void writeEnd(HttpHeaders trailing) throws IOException {
        if (!bodyAllowed || responseEnded) {
            connection.flush();
            return;
        }
        if (trailing != null && !trailing.isEmpty()) {
            sendTrailers(trailing);
        } else {
            sendData(new byte[0], 0, 0, true, true);
        }
    }

    @Override
    public void relay(ServerConnection conn, WebSocketRelay webSocket, TcpSession tcp, ClientFlowContext counted,
            String name) {
        Tunnel.relay(body.asInputStream(), new TunnelOutput(), this::endTunnelOutput,
                conn.tunnelInput(), conn.tunnelOutput(), conn::endTunnelOutput,
                () -> { close(); conn.close(); }, connection.server.getIdleConnectionTimeout(), name, logPrefix,
                webSocket, tcp, connection.server.ioBuffers, counted);
    }

    /**
     * The stream as a connected socket, for a TLS session layered over it (an intercepted {@code
     * CONNECT}): its streams are the tunnel's bytes, {@code shutdownOutput} sends END_STREAM, and
     * {@code close} ends the output and fails reads, as closing a TCP socket does. Null until the
     * tunnel is open.
     */
    @Override
    public StreamSocket tunnelSocket() {
        if (!tunnelOpen) return null;
        return new StreamSocket(this, body.asInputStream(), new TunnelOutput(), flow.getClientAddress(),
                connection.localAddress());
    }

    /** Whether DATA came on the stream, an empty or padded frame too, or its end. */
    boolean inputStarted() {
        connection.stateLock.lock();
        try {
            return dataCame || remoteClosed;
        } finally {
            connection.stateLock.unlock();
        }
    }

    /**
     * Takes the stream for the tunnel its agent is about to be given, unless that came too late.
     *
     * @return 0 if the stream is the tunnel's from now on, what comes on it included; {@code 400} if
     *     DATA or its end came already, which an agent sends only after the {@code 200}; -1 if it
     *     was reset, or is about to be for the drain timeout, or lost with its connection
     */
    int claimAgent() {
        connection.stateLock.lock();
        try {
            if (reset || drained != null) return -1;
            if (inputStarted()) return 400;
            agentTunnel = true;
            return 0;
        } finally {
            connection.stateLock.unlock();
            ClientConnection.run(ClientConnection.agentClaimed);
        }
    }

    /** Refuses an agent's extended {@code CONNECT} with {@code status}, which ends the stream. */
    void refuseAgent(int status) throws IOException {
        List<HeaderField> fields = new ArrayList<>();
        fields.add(new HeaderField(":status", Integer.toString(status)));
        if (status == 401) fields.add(new HeaderField("www-authenticate", TunnelHandshake.CHALLENGE));
        fields.add(new HeaderField("content-length", "0"));
        headersSent = true;
        connection.writeHeaders(this, fields, true);
        responseEnded = true;
    }

    /**
     * Accepts an agent's extended {@code CONNECT} ({@code 200}), once {@link #claimAgent} took it:
     * the stream is a tunnel from now on, and its window grows to a connection's ({@link
     * Http2Connection#widen}).
     *
     * @param over runs once the socket is closed, from either of its ends
     * @return the tunnel
     */
    StreamSocket acceptAgent(Runnable over) throws IOException {
        headersSent = true;
        connection.writeHeaders(this, List.of(new HeaderField(":status", "200")), false);
        tunnelOpen = true;
        connection.widen(this);
        StreamSocket.Stream tunnel = new StreamSocket.Stream() {
            @Override
            public void setReadTimeout(int millis) {
                Http2StreamChannel.this.setReadTimeout(millis);
            }

            @Override
            public int readTimeout() {
                return Http2StreamChannel.this.readTimeout();
            }

            @Override
            public void endTunnelOutput() throws IOException {
                Http2StreamChannel.this.endTunnelOutput();
            }

            @Override
            public void closeTunnel() {
                try {
                    Http2StreamChannel.this.closeTunnel();
                } finally {
                    over.run();
                }
            }

            @Override
            public void cutTunnel() {
                try {
                    Http2StreamChannel.this.cutTunnel();
                } finally {
                    over.run();
                }
            }

            @Override
            public String logPrefix() {
                return logPrefix;
            }
        };
        return new StreamSocket(tunnel, body.asInputStream(), new TunnelOutput(), flow.getClientAddress(),
                connection.localAddress());
    }

    @Override
    public void maxDurationDeadline(ReadDeadline deadline) {
        maxDuration = deadline;
    }

    @Override
    public void setReadTimeout(int millis) {
        readTimeoutMillis = Math.max(0, millis);
    }

    @Override
    public int readTimeout() {
        return readTimeoutMillis;
    }

    /** Takes the tunnel output's lock: the bytes written under it are reported once it is let go. */
    private void lockOutput() {
        tunnelOutput.lock();
        TrackedBytes.deferDrains();
        Http2Endpoint.held(1);
    }

    /** Lets the tunnel output's lock go, and reports what was written under it. */
    private void unlockOutput() {
        Http2Endpoint.held(-1);
        tunnelOutput.unlock();
        TrackedBytes.resumeDrains();
        connection.afterWrite();
    }

    @Override
    public void endTunnelOutput() throws IOException {
        lockOutput();
        try {
            if (!responseEnded) sendData(Http2Endpoint.EMPTY, 0, 0, true, true);
        } finally {
            unlockOutput();
        }
    }

    /**
     * Closes the stream as a socket is closed: reads fail from now on, and the output ends with
     * END_STREAM, or, if a write is in progress on another thread, the stream is reset.
     */
    @Override
    public void closeTunnel() {
        connection.stateLock.lock();
        try {
            inputClosed = true;
            changed.signalAll();
        } finally {
            connection.stateLock.unlock();
        }
        if (!tunnelOutput.tryLock()) {
            close();
            return;
        }
        TrackedBytes.deferDrains();
        Http2Endpoint.held(1);
        try {
            if (!responseEnded) sendData(Http2Endpoint.EMPTY, 0, 0, true, true);
        } catch (IOException e) {
            close();
        } finally {
            unlockOutput();
        }
    }

    /**
     * Ends the stream for a deadline's timer: reads fail, and the stream is reset, its RST_STREAM
     * written on another thread ({@link Http2Connection#cutStream}).
     */
    @Override
    public void cutTunnel() {
        connection.stateLock.lock();
        try {
            inputClosed = true;
            changed.signalAll();
        } finally {
            connection.stateLock.unlock();
        }
        connection.cutStream(this);
    }

    /** The tunnel's bytes to the client, in DATA frames that wait for send window. */
    private final class TunnelOutput extends OutputStream {
        @Override
        public void write(int b) throws IOException {
            write(new byte[] {(byte) b}, 0, 1);
        }

        @Override
        public void write(byte[] b, int off, int len) throws IOException {
            if (len == 0) return;
            lockOutput();
            try {
                if (responseEnded) throw new SocketException("the stream's output has ended");
                sendData(b, off, len, false, false);
            } finally {
                unlockOutput();
            }
        }

        @Override
        public void flush() throws IOException {
            connection.flush();
        }

        @Override
        public void close() throws IOException {
            endTunnelOutput();
        }
    }

    /**
     * Whether the stream is an extended {@code CONNECT} that filters see as an HTTP/1.1 upgrade
     * (a WebSocket, or CONNECT-UDP), which a {@code 101} accepts.
     */
    private boolean upgrade() {
        return "websocket".equals(protocol) || ClientConnection.CONNECT_UDP.equals(protocol);
    }

    // ---------------------------------------------------------------------------------------
    // CONNECT-UDP (RFC 9298): DATAGRAM capsules both ways in the stream's DATA
    // ---------------------------------------------------------------------------------------

    /**
     * The stream as a CONNECT-UDP flow's client: for {@code :protocol connect-udp} on a connection
     * to the proxy's own listener (h2c, or its TLS listener), not in an intercepted session. (A
     * proxy that does not serve CONNECT-UDP, a reverse proxy among them, answers it {@code 501}.)
     */
    @Override
    public UdpFlow.Client udpClient() {
        return ClientConnection.CONNECT_UDP.equals(protocol) && connection.ownListener() ? this : null;
    }

    @Override
    public boolean attach(UdpFlow flow) {
        return connection.addUdpFlow(this, flow);
    }

    @Override
    public void detach(UdpFlow flow) {
        connection.removeUdpFlow(this);
    }

    @Override
    public InputStream capsules() {
        return body.asInputStream();
    }

    /** Always a DATAGRAM capsule, in DATA that waits for send window, as the tunnel's bytes do. */
    @Override
    public boolean sendDatagram(byte[] content) throws IOException {
        byte[] capsule = UdpFlow.datagramCapsule(content);
        lockOutput();
        try {
            if (responseEnded) throw new SocketException("the stream's output has ended");
            sendData(capsule, 0, capsule.length, false, true);
        } finally {
            unlockOutput();
        }
        return true;
    }

    /**
     * Ends the flow's stream, after which what the client still sends is read no more: cleanly
     * with END_STREAM, once a capsule being written on the flow's sender thread is out (the client
     * may have read it already and ended its side meanwhile), or by resetting it, when not clean or
     * when that capsule waits for send window for longer than {@link #FLOW_END_WAIT_MILLIS}.
     */
    @Override
    public void endFlow(boolean clean) {
        connection.stateLock.lock();
        try {
            inputClosed = true;
            changed.signalAll();
        } finally {
            connection.stateLock.unlock();
        }
        boolean ended = false;
        try {
            if (clean && tunnelOutput.tryLock(FLOW_END_WAIT_MILLIS, TimeUnit.MILLISECONDS)) {
                TrackedBytes.deferDrains();
                Http2Endpoint.held(1);
                try {
                    if (!responseEnded) sendData(Http2Endpoint.EMPTY, 0, 0, true, true);
                    ended = true;
                } finally {
                    unlockOutput();
                }
            }
        } catch (IOException e) {
            // reset below
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
        if (!ended) close();
    }

    @Override
    public void reject(FullHttpResponse response) {
        try {
            writeComplete(response, true);
        } catch (IOException ignored) {
            // the stream is reset below
        }
        close();
    }

    @Override
    public void close() {
        connection.closeStream(this);
    }

    /** Whether all that is left of the stream is the rest of a response that began. Holds stateLock. */
    boolean finishing() {
        return remoteClosed && headersSent && !reset;
    }

    // ---------------------------------------------------------------------------------------
    // Writing
    // ---------------------------------------------------------------------------------------

    private void sendHead(HttpResponse response, boolean endStream) throws IOException {
        if (response.status().code() == 101) throw new IOException("101 Switching Protocols is invalid in HTTP/2");
        headersSent = true;
        // The response starts: the rest of the request is no longer under its request_timeout (nor
        // its max_stream_duration's read deadline: its timer ends the response).
        requestDeadline = false;
        maxDuration = null;
        connection.writeHeaders(this, responseFields(response.status().code(), response.headers()), endStream);
        if (endStream) responseEnded = true;
    }

    /** {@code n} bytes more of the response's body go out: what a client that takes none of a long one has the proxy hold is charged. */
    private void sending(int n) {
        if (!longResponse && (sent += n) >= RelayBuffers.SMALL) connection.longResponse(this);
    }

    private void sendData(byte[] data, int off, int len, boolean endStream, boolean flush) throws IOException {
        connection.writeData(this, data, off, len, endStream, flush);
        if (endStream) responseEnded = true;
    }

    private void sendTrailers(HttpHeaders trailing) throws IOException {
        List<HeaderField> fields = responseFields(200, trailing);
        connection.writeHeaders(this, fields.subList(1, fields.size()), true);
        responseEnded = true;
    }

    /**
     * An HTTP/2 field list for a response head (or, without its {@code :status}, trailers): names
     * lower-cased, connection-specific fields dropped. Fields HTTP/2 cannot carry are dropped too.
     */
    static List<HeaderField> responseFields(int status, HttpHeaders headers) {
        List<Map.Entry<String, String>> entries = headers.entries();
        try {
            return Http2Headers.fromHttp1Response(status, entries);
        } catch (IllegalArgumentException e) {
            List<Map.Entry<String, String>> valid = new ArrayList<>(entries.size());
            for (Map.Entry<String, String> entry : entries) {
                try {
                    Http2Headers.fromHttp1Response(status, List.of(entry));
                    valid.add(entry);
                } catch (IllegalArgumentException invalid) {
                    // dropped
                }
            }
            return Http2Headers.fromHttp1Response(status, valid);
        }
    }

    // ---------------------------------------------------------------------------------------
    // The request body: the stream's DATA frames
    // ---------------------------------------------------------------------------------------

    private final class Body implements MessageBody {
        /** The end has been returned to the exchange. */
        private boolean done;

        @Override
        public boolean hasBody() {
            return !upgrade() && !emptyRequest && declaredLength != 0;
        }

        @Override
        public long declaredLength() {
            return declaredLength;
        }

        @Override
        public boolean isDone() {
            connection.stateLock.lock();
            try {
                return done || (remoteClosed && inbound.isEmpty());
            } finally {
                connection.stateLock.unlock();
            }
        }

        @Override
        public HttpContent next() throws IOException {
            if (done) return null;
            byte[] chunk;
            connection.stateLock.lock();
            try {
                chunk = awaitChunk();
                if (chunk == null) {
                    done = true;
                    HttpHeaders t = trailers;
                    return t == null || t.isEmpty() ? LastHttpContent.empty() : new DefaultLastHttpContent(new byte[0], t);
                }
                inbound.pollFirst();
                if (headOffset > 0) {
                    chunk = java.util.Arrays.copyOfRange(chunk, headOffset, chunk.length);
                    headOffset = 0;
                }
                buffered -= chunk.length;
            } finally {
                connection.stateLock.unlock();
            }
            connection.consumed(Http2StreamChannel.this, chunk.length);
            return new DefaultHttpContent(chunk);
        }

        @Override
        public int read(byte[] dst, int off, int len) throws IOException {
            if (done) return -1;
            int n;
            connection.stateLock.lock();
            try {
                byte[] chunk = awaitChunk();
                if (chunk == null) {
                    done = true;
                    return -1;
                }
                n = Math.min(len, chunk.length - headOffset);
                System.arraycopy(chunk, headOffset, dst, off, n);
                headOffset += n;
                if (headOffset == chunk.length) {
                    inbound.pollFirst();
                    headOffset = 0;
                }
                buffered -= n;
            } finally {
                connection.stateLock.unlock();
            }
            connection.consumed(Http2StreamChannel.this, n);
            return n;
        }

        /**
         * The first buffered chunk, waiting for one; null at the end of the body. Holds stateLock.
         * A wait ends with a {@link RequestTimeoutException} at the stream's read timeout (its
         * idle timeout), or at the request's {@code request_timeout} or {@code max_stream_duration}
         * while that applies.
         */
        private byte[] awaitChunk() throws IOException {
            int timeout = readTimeoutMillis;
            long waitStarted = System.nanoTime();
            long idleNanos = timeout > 0 ? TimeUnit.MILLISECONDS.toNanos(timeout) : Long.MAX_VALUE;
            // A request body's wait: the stream idle timeout as reduce_timeouts makes it now. A
            // tunnel's (and the session's inside an intercepted CONNECT) keeps its idle timeout.
            if (!tunnelOpen && idleNanos != Long.MAX_VALUE) idleNanos = connection.server.streamIdleTimeoutNanos(idleNanos);
            try {
                while (true) {
                    if (inputClosed) throw new SocketException("the stream was closed");
                    if (!inbound.isEmpty()) return inbound.peekFirst();
                    if (reset) throw failure();
                    if (remoteClosed) return null;
                    long now = System.nanoTime();
                    long wait = idleNanos == Long.MAX_VALUE ? Long.MAX_VALUE : idleNanos - (now - waitStarted);
                    if (wait <= 0) {
                        // As an HTTP/1 client connection's read times out.
                        throw RequestTimeoutException.streamIdle("no data from the client for " + timeout + " ms");
                    }
                    if (requestDeadline) {
                        long left = requestTimeoutNanos - (now - requestStartedNanos);
                        if (left <= 0) throw RequestTimeoutException.wholeRequest();
                        wait = Math.min(wait, left);
                    }
                    ReadDeadline duration = maxDuration;
                    if (duration != null) {
                        long left = duration.left(now);
                        if (left <= 0) throw RequestTimeoutException.maxDuration(null);
                        wait = Math.min(wait, left);
                    }
                    changed.awaitNanos(wait);
                }
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new InterruptedIOException("interrupted reading the request body");
            }
        }

        @Override
        public void awaitInput() throws IOException {
            if (done) return;
            connection.stateLock.lock();
            try {
                awaitChunk();
            } finally {
                connection.stateLock.unlock();
            }
        }

        @Override
        public HttpHeaders trailers() {
            connection.stateLock.lock();
            try {
                return trailers != null ? trailers : new HttpHeaders();
            } finally {
                connection.stateLock.unlock();
            }
        }

        @Override
        public boolean hasBufferedInput() {
            connection.stateLock.lock();
            try {
                return !inbound.isEmpty();
            } finally {
                connection.stateLock.unlock();
            }
        }
    }
}

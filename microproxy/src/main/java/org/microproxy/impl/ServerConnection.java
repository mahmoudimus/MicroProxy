package org.microproxy.impl;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.locks.ReentrantLock;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSession;
import javax.net.ssl.SSLSocket;
import org.microproxy.ChainedProxy;
import org.microproxy.ChainedProxyType;
import org.microproxy.FullFlowContext;
import org.microproxy.http.HttpContent;
import org.microproxy.http.HttpHeaders;
import org.microproxy.http.HttpRequest;
import org.microproxy.http.HttpResponse;

/**
 * A connection from the proxy to a server or chained proxy. It is used by one client connection
 * at a time; with the shared pool enabled it may be handed from one client to another.
 *
 * <p>The exchange logic writes requests and reads responses through the methods under "The
 * exchange's I/O", which this class implements for HTTP/1.1. A subclass stands for one stream of
 * a multiplexed connection instead ({@link #multiplexed()}).
 */
class ServerConnection {

    private static final System.Logger LOG = System.getLogger(ServerConnection.class.getName());

    /** Key in the owning client's connection map. */
    volatile String key;
    final String hostAndPort;
    /** The chained proxy it goes through, as the route of the request it currently serves has it; null for none. */
    volatile ChainedProxy chainedProxy;
    /** The chained proxy it was made with, which is told when it closes; null for none. */
    private final ChainedProxy connectedWith;
    /**
     * The connection reaches the server itself (TLS with it, or a tunnel), even through an HTTP
     * chained proxy, rather than handing that proxy requests in absolute-form.
     */
    final boolean reachesOrigin;
    // Not final: a connection made before its client's ClientHello was read gets TLS layered over
    // it afterwards (layerTls), before anything else uses it.
    Socket socket;
    /** The plain TCP socket underneath any TLS {@link #socket}; closed first on mid-exchange abort. */
    volatile Socket transport;
    ByteReader in;
    OutputStream out;
    HttpCodec.HttpWriter writer;
    final InetSocketAddress remoteAddress;

    /** The flow this connection currently serves; replaced when another client borrows it. */
    volatile FullFlowContext flowContext;

    /** Gives the connection {@code context}, the flow it serves from now on (a {@link Http2UpstreamStream}'s frames too). */
    void refreshFlow(FullFlowContext context) {
        flowContext = context;
    }
    /** A filter chose the address it goes to: what comes from it answers no other request for the URL. */
    volatile boolean ownAddress;

    /**
     * Whether the proxy itself connected to an address that it resolved the server's name to. Not so for one that a
     * filter chose, the address of a client's CONNECT-UDP flow, or what a chained proxy or a proxy of the client's
     * reached. Only the name's own server may say anything about the name to all.
     */
    boolean toNamesAddress() {
        return chainedProxy == null && through == null && chosenKey.isEmpty() && !toOwnAddress();
    }

    /** Whether {@link #ownAddress} holds of the connection, or of the one it is a stream on. */
    boolean toOwnAddress() {
        return ownAddress;
    }

    /** Removes the connection from its current owner when it closes. */
    volatile Runnable onDetach;
    /** The pool counting this connection, if any. */
    volatile SharedConnectionPool pool;
    /** Pool key: mode, target and route. */
    volatile String poolKey;
    /** Limit key for per-host accounting. */
    volatile String hostKey;
    /** Returned to the pool after each exchange (rather than held for a client's session). */
    volatile boolean perRequestLease;
    /** Mid request/response: the connection's state is unknown if the exchange is abandoned. */
    volatile boolean inExchange;
    /**
     * What the chained proxy it goes through was when it was made, or leased with another object
     * for it (ClientConnection#proxyIdentity; "direct" for none): what a route is compared with,
     * not what that object's getters say later. A stream's is its connection's.
     */
    volatile String routeIdentity;
    /**
     * For a direct connection, the address the filters of the exchange it was made for chose, as
     * keys have it (ClientConnection#chosenKey): empty if they chose none.
     */
    volatile String chosenKey = "";
    /**
     * The chained proxy as its getters answered when the connection was made (an HTTP/2 proxy's
     * connection, whose streams' {@code CONNECT}s authenticate with it); null if not recorded.
     */
    ChainedProxy connectedAs;
    /**
     * The upstream it went through as it was made, as outlier detection keys it ({@link
     * OutlierDetector#key}): what its ejection is judged by, with no getter run while it is held;
     * null if not recorded. A stream's is its connection's, or its own server's if direct.
     */
    volatile String outlierKey;
    /**
     * The stats outlier detection counts the upstream of {@link #outlierKey} in: the upstream's own
     * ({@code direct}, the endpoint's, or the chained proxy's), never the reverse proxy cluster a
     * request was routed to, as {@link #cluster} may be. Recorded with it.
     */
    volatile ProxyStats.ClusterStats outlierCluster;
    /** Whether this connection has carried a request before (so it may have gone stale). */
    volatile boolean used;
    /**
     * The TLS handshake with the server negotiated {@code h2} (ALPN): the connection is for an
     * {@link Http2UpstreamConnection} to take over, never for HTTP/1.1 exchanges.
     */
    volatile boolean http2;
    /**
     * The connection speaks HTTP/2 with prior knowledge over plain TCP (a reverse proxy's {@code
     * h2c://} upstream): {@link #http2} without a TLS handshake, whose requests carry {@code
     * :scheme http}.
     */
    volatile boolean priorKnowledge;
    /**
     * Made for interception, but its TLS handshake waits for the client's ClientHello, whose ALPN
     * protocols and server name it mirrors: until {@link #layerTls}, the socket is the plain
     * connection (or tunnel, through chained proxies or a proxy the client chose) to the server.
     */
    volatile boolean tlsPending;
    /**
     * The tunnel this connection runs through, to a session's server that the client takes for
     * its HTTPS or HTTP proxy (a connection to it, or a stream on one), or a stream on an HTTP/2
     * connection to a chained proxy; or null: it closes with this one.
     */
    volatile ServerConnection through;
    /**
     * The connection carries a tunnel that a session's server, the client's proxy, opened (with
     * nothing layered on it): the end of the client's side ends only the output, where TLS 1.3
     * allows.
     */
    volatile boolean tunnelThroughProxy;
    /**
     * The context the TLS handshake with the server was made with (the MITM manager's for the
     * server's name, or the JVM's default), or null without TLS with the server: an HTTP/2
     * connection serves another name only if that name would get the same ({@link Http2Coalescing}).
     */
    volatile SSLContext tlsContext;

    /**
     * The cluster whose stats count this connection's requests (an HTTP/2 stream straight to a
     * server, its server's own, coalesced or not; an HTTP/2 stream through a chained proxy, and an
     * HTTP/3 stream, its connection's); no-ops until it is known, and without metrics.
     */
    ProxyStats.ClusterStats cluster = ProxyStats.ClusterStats.NOOP;
    /**
     * When the connection was counted open in {@link #cluster} ({@link System#nanoTime()}), or 0 if
     * it is not counted (a stream, or no metrics): it is counted closed once, when it closes.
     */
    long countedAt;
    /** The server ended the connection: it counts as closed remotely. */
    volatile boolean closedByServer;
    /**
     * The upstream's {@code max_connections} circuit breaker slot this connection holds, released
     * when it closes ({@link #holdCircuitBreakerSlot}); null when it holds none.
     */
    private final java.util.concurrent.atomic.AtomicReference<UpstreamCircuitBreakers.Slot> breakerSlot =
            new java.util.concurrent.atomic.AtomicReference<>();
    /**
     * When the connection was made ({@link System#nanoTime()}): its age, for the upstream {@code
     * max_connection_duration} ({@link UpstreamConnectionLimits}), with or without metrics.
     */
    final long openedAt = System.nanoTime();
    /**
     * Exchanges the connection has carried to their end, kept for the next: for the upstream {@code
     * max_requests_per_connection}. Only the thread of the exchange that has the connection counts.
     */
    volatile int requests;
    /**
     * For a connection to a strict DNS cluster's member: whether its {@code host:port} is any
     * cluster's member still; once it is not, the connection is retired ({@link #retireIfDue}).
     * Null for any other connection.
     */
    volatile java.util.function.Predicate<String> stillMember;
    /** The settings the connection was made or last looked at under; null where they do not matter. */
    volatile LiveSettings judgedBy;
    /** Whether it may serve requests under the settings in use ({@link DefaultHttpProxyServer#keeps}); null where that does not matter. */
    volatile java.util.function.Predicate<ServerConnection> stillAllowed;

    /** The upstream limits retired the connection: it is closed, never reused ({@link #retireIfDue}). */
    private final AtomicBoolean retired = new AtomicBoolean();
    /**
     * Guards {@link #idle}: an exchange taking the connection ({@link #take}) and its expiry timer
     * ({@link #expire}) never both have it.
     */
    private final ReentrantLock idleLock = new ReentrantLock();
    /** Kept between exchanges ({@link #kept}) and not taken since. Guarded by {@link #idleLock}. */
    private volatile boolean idle;
    /** When it was last kept ({@link System#nanoTime()}): how long it has been {@link #idle}. */
    private volatile long idleFrom = openedAt;
    /**
     * The client connection the connection is kept by ({@link #own}), whose exchanges alone may
     * {@linkplain #claim claim} it; null in the pool, or when no client keeps it. Guarded by {@link
     * #idleLock}, as {@link #inExchange} is changed.
     */
    private Object owner;
    /** The {@link #owner} of a connection given up ({@link #giveUp}): no one's, until the pool hands it out. */
    private static final Object GIVEN_UP = new Object();
    /**
     * Its owner gave the connection up while an exchange had it ({@link #giveUp}): that exchange
     * closes it as it ends ({@link #finish}), and no one keeps or pools it. Guarded by {@link #idleLock}.
     */
    private boolean closeWhenFinished;
    /** Retires the connection, if it is idle then, at the upstream max_connection_duration; or null. */
    private volatile ScheduledFuture<?> expiry;

    private final AtomicBoolean closed = new AtomicBoolean();
    private final Trackers trackers;
    /** {@link #localAddress()}'s answer, and the socket it is for. */
    private LocalAddress localAddress;

    private record LocalAddress(Socket of, InetSocketAddress address) {}

    ServerConnection(
            String key,
            String hostAndPort,
            ChainedProxy chainedProxy,
            boolean reachesOrigin,
            Socket socket,
            ByteReader in,
            OutputStream out,
            InetSocketAddress remoteAddress,
            FullFlowContext flowContext,
            Trackers trackers) {
        this(key, hostAndPort, chainedProxy, ClientConnection.proxyIdentity(chainedProxy), reachesOrigin, socket, in,
                out, remoteAddress, flowContext, trackers);
    }

    /**
     * A connection through {@code chainedProxy}, which was {@code routeIdentity} when it was made
     * (ClientConnection#proxyIdentity, taken before the socket was opened: none of the proxy's
     * code runs once it is).
     */
    ServerConnection(
            String key,
            String hostAndPort,
            ChainedProxy chainedProxy,
            String routeIdentity,
            boolean reachesOrigin,
            Socket socket,
            ByteReader in,
            OutputStream out,
            InetSocketAddress remoteAddress,
            FullFlowContext flowContext,
            Trackers trackers) {
        this.key = key;
        this.hostAndPort = hostAndPort;
        this.chainedProxy = chainedProxy;
        this.connectedWith = chainedProxy;
        this.routeIdentity = routeIdentity;
        this.reachesOrigin = reachesOrigin;
        this.socket = socket;
        this.transport = socket;
        this.in = in;
        this.out = out;
        this.writer = new HttpCodec.HttpWriter(out);
        this.remoteAddress = remoteAddress;
        this.flowContext = flowContext;
        this.trackers = trackers;
    }

    /** For a stream of a multiplexed connection, which has no reader and writer of its own. */
    ServerConnection(String hostAndPort, ChainedProxy chainedProxy, String routeIdentity, Socket socket,
            InetSocketAddress remoteAddress, FullFlowContext flowContext, Trackers trackers) {
        this.key = null;
        this.hostAndPort = hostAndPort;
        this.chainedProxy = chainedProxy;
        this.connectedWith = chainedProxy;
        this.routeIdentity = routeIdentity;
        this.reachesOrigin = true;
        this.socket = socket;
        this.transport = socket;
        this.in = null;
        this.out = null;
        this.writer = null;
        this.remoteAddress = remoteAddress;
        this.flowContext = flowContext;
        this.trackers = trackers;
    }

    /**
     * Switches to {@code tls}, a TLS socket over this connection's socket, and its streams. The
     * TLS session with the server ends as other TLS tunnels do, even inside a tunnel through a
     * proxy ({@link #tunnelThroughProxy}).
     */
    void layerTls(Socket tls, ByteReader tlsIn, OutputStream tlsOut) {
        this.socket = tls;
        this.in = tlsIn;
        this.out = tlsOut;
        this.writer = new HttpCodec.HttpWriter(tlsOut);
        this.tlsPending = false;
        this.tunnelThroughProxy = false;
    }

    /**
     * The TLS session with the server this connection reaches, or null: without TLS with the server
     * (plain HTTP, a tunnel that is not intercepted, TLS only with a chained proxy), or while the
     * handshake with the server is still pending.
     */
    SSLSession serverSslSession() {
        Socket s = socket;
        return tlsContext != null && !tlsPending && s instanceof SSLSocket tls ? tls.getSession() : null;
    }

    /**
     * Whether this connection is a tunnel on a stream of an HTTP/2 connection (to a chained proxy,
     * or to a session's server the client takes for its proxy), which throttles its bytes and
     * counts them in the cluster: what is layered on it adds neither again.
     */
    boolean overHttp2Stream() {
        return through instanceof Http2UpstreamStream;
    }

    // ---------------------------------------------------------------------------------------
    // The exchange's I/O
    // ---------------------------------------------------------------------------------------

    /**
     * Whether this is one stream of a multiplexed connection, which carries one exchange and is
     * never pooled or kept by a client: {@link #close()} ends the stream, not the connection.
     */
    boolean multiplexed() {
        return false;
    }

    /** The most bytes that the head of a response may have on it; {@code limits} are the server's for HTTP/1.1. */
    long maxHeadBytes(HttpCodec.Limits limits) {
        return (long) limits.maxHeaderSize() + limits.maxInitialLineLength();
    }

    /**
     * Whether a request's {@code Expect: 100-continue} may be left to the server: if not, the proxy
     * answers it itself, once it has the connection.
     */
    boolean takesExpect() {
        return true;
    }

    boolean supportsWebSockets() {
        return true;
    }

    int responseStatus(HttpResponse response) {
        return response.status().code();
    }

    /**
     * Writes the request head; a {@link org.microproxy.http.FullHttpRequest} is written whole.
     *
     * @param bodyFollows the body is streamed after the head ({@link #writeData} or {@link
     *     #writeContent}, then {@link #writeEnd})
     * @param trailersAccepted the client sent {@code TE: trailers}
     */
    void writeRequestHead(HttpRequest request, boolean bodyFollows, boolean trailersAccepted) throws IOException {
        checkUnasked();
        writer.writeHead(request, true);
    }

    /** Fails with {@link NotSent}, and closes the connection, if the server sent something while it was idle. */
    void checkUnasked() throws IOException {
        if (used && hasUnsolicitedInput()) {
            // Last check before the request goes out: whatever the server sent while the connection
            // was idle would be read as this request's answer. Nothing was written, so the request
            // is sent again on another connection (a failure here is a stale connection's).
            LOG.log(System.Logger.Level.WARNING, "the server " + hostAndPort + ofGroup()
                    + " sent bytes no request asked for on an idle connection; not sending the request on it");
            close();
            throw new NotSent("unsolicited bytes from the server on an idle connection", null);
        }
    }

    /** Nothing of the request was written to the connection, so it may go on another, whatever its method. */
    static final class NotSent extends IOException {
        /** The server has left its cluster, or is its group's no more: nothing is wrong with the connection. */
        final boolean left;
        /** Why the request may go on no connection at all; null if it may. */
        final GroupConnections.Refusal refused;

        NotSent(String message, IOException cause) {
            super(message, cause);
            this.left = false;
            this.refused = null;
        }

        /** For {@code hostAndPort}, which a reload took out of the clusters. */
        NotSent(String hostAndPort) {
            this((GroupConnections.Refusal) null, hostAndPort + " has left its cluster");
        }

        NotSent(GroupConnections.Refusal refused, String message) {
            super(message);
            this.left = true;
            this.refused = refused;
        }
    }

    /** A connection idle for less is not looked at ({@link #checkStillOpen}). (None in tests.) */
    static volatile long lookAfterNanos = TimeUnit.MILLISECONDS.toNanos(100);

    /**
     * Before a request that could not be sent again once written (its method is not idempotent, its body
     * is not kept, or it is out of resends): fails with {@link NotSent} if the server closed the
     * connection while it was idle. Only a read shows that, and it takes a
     * millisecond on a connection that is open (the shortest read timeout there is), so one that was
     * idle for a moment only is taken as it is. A server that closes later than this look is not seen. One that
     * has sent part of a TLS record is waited for a tenth of a second at most, by this exchange alone, and
     * the connection is closed if the record is not whole then.
     */
    void checkStillOpen() throws IOException {
        if (!used || multiplexed() || http2 || in == null || System.nanoTime() - idleFrom < lookAfterNanos) return;
        try {
            if (!look()) {
                DeadlineInput records = Tls.records(socket);
                if (records != null && records.inRecord()) {
                    // (Nothing was asked for: what comes on it from now on is not to be trusted as an answer. The caller closes it.)
                    throw new NotSent("a part of a TLS record from the server on an idle connection", null);
                }
                // (Known to be open now: not looked at again right before the write.)
                idleFrom = System.nanoTime();
                return;
            }
            // (Bytes no request asked for: checkUnasked finds them.)
            if (in.buffered() > 0) return;
        } catch (IOException e) {
            throw new NotSent("the server closed the idle connection", e);
        }
        throw new NotSent("the server closed the idle connection", null);
    }

    /** Writes a piece of the request body; a {@link org.microproxy.http.LastHttpContent} ends it. */
    void writeContent(HttpContent content) throws IOException {
        writer.writeContent(content);
    }

    /** Writes request body bytes. */
    void writeData(byte[] data, int off, int len) throws IOException {
        writer.writeData(data, off, len);
    }

    void flush() throws IOException {
        writer.flush();
    }

    /** Ends the request body, with its trailers. */
    void writeEnd(HttpHeaders trailers) throws IOException {
        writer.writeEnd(trailers);
    }

    /** The connection's own read timeout in milliseconds, which bounds any wait on it; 0 for none. */
    int readTimeoutMillis() {
        try {
            return socket.getSoTimeout();
        } catch (java.io.IOException e) {
            return 0;
        }
    }

    /**
     * As {@link #awaitResponse} for a millisecond. A TLS record that has begun has time to come whole, though
     * ({@link #recordMillis}): one without data, such as a ticket, is no answer, and the connection stays.
     */
    private boolean look() throws IOException {
        DeadlineInput records = Tls.records(socket);
        if (records == null) return awaitResponse(1);
        records.look(TimeUnit.MILLISECONDS.toNanos(recordMillis), TimeUnit.MILLISECONDS.toNanos(1));
        try {
            return in.awaitData();
        } finally {
            records.unbounded();
        }
    }

    /** How long a record of the server's may take in a {@link #look}, from its first byte. */
    static final int RECORD_MILLIS = 100;
    /** That, for tests to change. */
    static volatile int recordMillis = RECORD_MILLIS;

    /** Waits up to {@code millis} for the server to send something; false on timeout. */
    boolean awaitResponse(int millis) throws IOException {
        int original = socket.getSoTimeout();
        int wait = original > 0 ? Math.min(original, millis) : millis;
        socket.setSoTimeout(wait);
        // (Inside a TLS record of the server's too: nothing of it can be read before it is whole.)
        DeadlineInput records = Tls.records(socket);
        // (From the first read on, which is made however late this thread gets to it: something may be there.)
        if (records != null && wait > 0) records.within(TimeUnit.MILLISECONDS.toNanos(wait));
        try {
            return in.awaitData();
        } finally {
            if (records != null) records.unbounded();
            socket.setSoTimeout(original);
        }
    }

    /**
     * Waits (up to the read timeout) for the next response head to begin; returns whether any of
     * it has arrived, false at the end of the connection.
     */
    boolean awaitResponseHead() throws IOException {
        in.awaitNext();
        if (in.buffered() > 0) return true;
        closedByServer = true;
        return false;
    }

    /**
     * Reads the next response head as {@link #readResponse} does, with {@code turns} saying before each wait how long
     * it may take: of a head whose first byte {@link #awaitResponse} waited for, the rest may be long in coming.
     */
    HttpResponse readResponseInTurns(HttpCodec.Limits limits, ByteReader.Turns turns) throws IOException {
        int original = socket.getSoTimeout();
        in.beginTurns(socket, turns);
        try {
            return readResponse(limits);
        } finally {
            in.endTurns(original);
        }
    }

    /**
     * Reads the next response head as {@link #readResponse} does, by {@code deadlineNanos} ({@link
     * System#nanoTime()}): a per-try timeout's, whose first byte {@link #awaitResponse} waited for.
     *
     * @throws ByteReader.ResponseDeadlineException if the deadline passes first; a timeout of the
     *     connection's own, shorter, is an ordinary {@link java.net.SocketTimeoutException}
     */
    HttpResponse readResponseBy(HttpCodec.Limits limits, long deadlineNanos) throws IOException {
        if (deadlineNanos - System.nanoTime() <= 0) throw new ByteReader.ResponseDeadlineException(null);
        // An absolute deadline, recomputed before each read: a head sent a byte at a time does not outlast it.
        in.beginResponseDeadline(socket, deadlineNanos);
        // (A throttled read's wait counts against the deadline too.)
        try (RateLimiter.Bound bound = RateLimiter.bound(deadlineNanos)) {
            HttpResponse response = readResponse(limits);
            in.checkRequestHeadDeadline();
            return response;
        } finally {
            in.endDeadline();
        }
    }

    /** Reads the next response head (interim or final); null if the server closed the connection. */
    HttpResponse readResponse(HttpCodec.Limits limits) throws IOException {
        HttpResponse response = HttpCodec.readResponse(in, limits);
        if (response == null) closedByServer = true;
        return response;
    }

    /** The body of the response just read, delimited by {@code framing}. */
    MessageBody responseBody(Framing framing, HttpCodec.Limits limits) {
        return new HttpCodec.BodyReader(in, framing, limits);
    }

    /** How much of a body that nobody wants is read, and for how long, to keep the connection. */
    private static final int MAX_DRAINED = 64 * 1024;
    /** Replaceable by tests. */
    static volatile long drainNanos = TimeUnit.MILLISECONDS.toNanos(100);

    /**
     * Discards the rest of {@code body}, a response's that is not to be sent, if it is short and
     * comes at once: whether it has been read to its end, so that the connection can be kept. If
     * not, it is to be closed. (Of a stream only what has come is read: resetting it costs less than
     * waiting.)
     */
    boolean drain(MessageBody body) {
        if (body.declaredLength() > MAX_DRAINED) return false;
        long deadline = System.nanoTime() + drainNanos;
        // (A throttled read's wait ends then too.)
        try (RateLimiter.Bound bound = RateLimiter.bound(deadline)) {
            if (!multiplexed()) in.beginResponseDeadline(socket, deadline);
            try {
                for (long left = MAX_DRAINED; !multiplexed() || body.hasBufferedInput(); ) {
                    HttpContent content = body.next();
                    if (content == null) return true;
                    left -= content.contentLength();
                    if (left < 0) return false;
                }
                return body.isDone();
            } finally {
                if (!multiplexed()) in.endDeadline();
            }
        } catch (IOException e) {
            return false;
        }
    }

    /** The exchange is over and the connection reusable: gives back the buffers it held. */
    void exchangeDone() {
        in.release();
    }

    InputStream tunnelInput() {
        return in.asInputStream();
    }

    OutputStream tunnelOutput() {
        return out;
    }

    void endTunnelOutput() throws IOException {
        out.flush();
        if (tunnelThroughProxy && socket instanceof SSLSocket tls && "TLSv1.3".equals(tls.getSession().getProtocol())) {
            // TLS 1.3 closes one direction at a time (RFC 8446 section 6.1): the proxy's answer can
            // still come back, as through a stream of an HTTP/2 connection to it.
            tls.shutdownOutput();
        } else {
            Tunnel.halfClose(socket);
        }
    }

    /**
     * Whether a request that failed with {@code e} on a reused connection may be sent again, as far as
     * the connection knows: for HTTP/1.1, any failure before the response can mean the server had closed
     * the idle connection. Or that it acted on the request first: the exchange looks at the method.
     */
    boolean retryable(IOException e) {
        return true;
    }

    /**
     * The server answered the request {@code 421 Misdirected Request}: whether that says the
     * request reached a connection that does not serve its server, so it may be sent again on one
     * of its own. Only a stream coalesced onto a connection made for another server name does
     * ({@link Http2UpstreamStream}), and the connection stops serving that name; any other
     * connection's 421 is the server's answer, relayed to the client.
     */
    boolean misdirected() {
        return false;
    }

    /** Whether the connection reaches the server itself, through a tunnel or directly: {@link #nextHopIsOrigin}, but for SOCKS. */
    boolean reachesOrigin() {
        return reachesOrigin;
    }

    /** A SOCKS proxy made the connection to the server. */
    volatile boolean throughSocks;

    /**
     * Whether requests on this connection go to the origin server (origin-form URIs), rather than
     * to an HTTP proxy (absolute-form URIs). SOCKS proxies and CONNECT tunnels are transparent.
     */
    boolean nextHopIsOrigin() {
        return chainedProxy == null || reachesOrigin || chainedProxy.getChainedProxyType() != ChainedProxyType.HTTP;
    }

    boolean isOpen() {
        return !closed.get() && !socket.isClosed();
    }

    /**
     * Whether an HTTP/1 connection that is between exchanges has input waiting: bytes the server
     * sent after its response that no request asked for (a response from a server that disagrees
     * with the proxy about where the last one ended, or one an attacker made it append). Reusing
     * the connection would hand them to the next client as the answer to its request, so such a
     * connection is closed instead. False for a stream of a multiplexed connection.
     */
    boolean hasUnsolicitedInput() {
        if (multiplexed() || http2 || in == null || socket == null) return false;
        if (in.buffered() > 0) return true;
        try {
            // Under TLS this is the application data the TLS layer has already taken in: what is still
            // an undecrypted record on the socket cannot be told from a TLS 1.3 session ticket
            // without reading it, so it is not seen until a read takes it in.
            return socket.getInputStream().available() > 0;
        } catch (IOException e) {
            return true;
        }
    }

    /**
     * The exchange on this connection is over and the connection would be kept: counts the
     * request, then answers whether the upstream limits retire the connection instead ({@link
     * #retireIfDue}). Only for a connection of its own, not a stream of a multiplexed one.
     */
    boolean exchangeEnded(UpstreamConnectionLimits limits) {
        requests++;
        return retireIfDue(limits);
    }

    /**
     * The connection is kept between exchanges, by its client or the pool: it is idle until it is
     * {@linkplain #take taken} again. With a duration limit it gets a timer the first time, which
     * closes it at its age if it is idle then, as Envoy closes an idle upstream connection at its
     * {@code max_connection_duration}; one in use then is retired as its exchange ends. One past
     * its age already is closed now.
     */
    void kept(UpstreamConnectionLimits limits) {
        boolean retire;
        idleLock.lock();
        try {
            // Its age may have passed while an exchange had it, when its timer left it be: it is
            // retired now. (Under the lock, as the timer looks: one of the two closes it.)
            retire = retireIfDue(limits);
            if (!retire) {
                idleFrom = System.nanoTime();
                idle = true;
            }
        } finally {
            idleLock.unlock();
        }
        if (retire) {
            close();
            return;
        }
        saysIdle();
        if (!multiplexed() && !http2 && in != null) IdleSweeper.watch(this);
        if (expiry != null || limits.maxDurationNanos() == 0 || multiplexed() || http2) return;
        expiry = UpstreamConnectionLimits.schedule(() -> expire(limits),
                limits.untilExpiry(openedAt, System.nanoTime()));
        if (closed.get()) expiry.cancel(false);
    }

    /** What {@link #claim} found. */
    enum Claim {
        /** The exchange has the connection now. */
        CLAIMED,
        /** It is not the claimant's (any more): perhaps another client's by now. Left alone. */
        NOT_OWNER,
        /** Another exchange of the owner has it. Left alone. */
        BUSY,
        /** The owner's, but closed. */
        CLOSED
    }

    /** What {@link #giveUp} found. */
    enum GiveUp {
        /** No exchange had it: the caller pools it, or closes it. */
        IDLE,
        /** An exchange has it: that exchange closes it as it ends; the caller may close it now. */
        IN_EXCHANGE,
        /** It was not the caller's: left alone. */
        NOT_OWNER
    }

    /** What {@link #finish} decided. */
    enum Finish {
        /** Idle again, the owner's still. */
        KEPT,
        /** The exchange closes it: retired, or given up while it was in use. No one else may have it. */
        CLOSE,
        /** It is not the exchange's to keep. Left alone. */
        NOT_OWNER
    }

    /**
     * The pool hands the connection out to {@code newOwner}, which keeps it from now on, for the
     * exchange that acquired it ({@link #inExchange}): in the same step, so the client that gave
     * it up never claims, holds, finishes or gives up a connection another just acquired, nor
     * does another exchange of the new owner claim it from a reference it kept from before.
     */
    void handedOut(Object newOwner) {
        idleLock.lock();
        try {
            owner = newOwner;
            inExchange = true;
        } finally {
            idleLock.unlock();
        }
    }

    /**
     * {@code owner}, a client connection, keeps the connection from now on (an exchange of it still
     * {@linkplain #claim claims} it before using it). Set before the connection is published
     * anywhere the owner's teardown finds it.
     */
    void own(Object owner) {
        idleLock.lock();
        try {
            this.owner = owner;
        } finally {
            idleLock.unlock();
        }
    }

    /**
     * The exchange about to use a connection no client keeps (a stream, a forwarded {@code
     * CONNECT}'s, one made for that exchange alone) has it: under the same lock as {@link #claim},
     * so the flag changes as every other change of it does. One a client keeps was claimed already.
     */
    void exchangeHasIt(boolean has) {
        idleLock.lock();
        try {
            inExchange = has;
        } finally {
            idleLock.unlock();
        }
    }

    /**
     * {@code owner} keeps the connection, and the exchange about to use it has it already: for a
     * connection just made or leased for that exchange, before it is published.
     */
    void ownForExchange(Object owner) {
        idleLock.lock();
        try {
            this.owner = owner;
            inExchange = true;
        } finally {
            idleLock.unlock();
        }
    }

    /**
     * An exchange of {@code owner} has the connection from now on ({@link #inExchange}), if it is
     * still {@code owner}'s and no other exchange has it. Only then may the exchange use it, or look
     * at it further ({@link #take}): otherwise it drops its reference without touching it.
     */
    Claim claim(Object owner) {
        idleLock.lock();
        try {
            if (this.owner != owner) return Claim.NOT_OWNER;
            if (closed.get()) return Claim.CLOSED;
            if (inExchange) return Claim.BUSY;
            inExchange = true;
            return Claim.CLAIMED;
        } finally {
            idleLock.unlock();
        }
    }

    /**
     * {@code owner} relays a tunnel over the connection: it is in use until it closes, so the
     * owner's teardown never pools it. False if it is not {@code owner}'s any more. (One no client
     * keeps is the tunnel's alone.)
     */
    boolean hold(Object owner) {
        idleLock.lock();
        try {
            if (this.owner != null && this.owner != owner) return false;
            inExchange = true;
            return true;
        } finally {
            idleLock.unlock();
        }
    }

    /**
     * The exchange of {@code owner} that had the connection is done with it: it counts the request
     * if {@code counted} ({@link #exchangeEnded}), and the connection is retired, or idle again (as
     * {@link #kept} leaves one), with {@link #inExchange} cleared last, all at once: the owner's
     * teardown sees it in use, or idle and kept, never between. A connection no client keeps
     * ({@code owner} null: a stream's, a forwarded {@code CONNECT}'s) is the exchange's alone.
     */
    Finish finish(Object owner, UpstreamConnectionLimits limits, boolean counted) {
        Finish how = finished(owner, limits, counted);
        if (how == Finish.KEPT) saysIdle();
        return how;
    }

    private Finish finished(Object owner, UpstreamConnectionLimits limits, boolean counted) {
        idleLock.lock();
        try {
            if (closeWhenFinished) return Finish.CLOSE;
            if (this.owner != null && this.owner != owner) return Finish.NOT_OWNER;
            if (counted) requests++;
            if (retireIfDue(limits)) {
                this.owner = GIVEN_UP;
                return Finish.CLOSE;
            }
            idleFrom = System.nanoTime();
            idle = true;
            if (!multiplexed() && !http2 && in != null) IdleSweeper.watch(this);
            if (expiry == null && limits.maxDurationNanos() != 0 && !multiplexed() && !http2) {
                expiry = UpstreamConnectionLimits.schedule(() -> expire(limits),
                        limits.untilExpiry(openedAt, System.nanoTime()));
                if (closed.get()) expiry.cancel(false);
            }
            inExchange = false;
            return Finish.KEPT;
        } finally {
            idleLock.unlock();
        }
    }

    /**
     * The address the connection goes to left its cluster ({@link ClusterDns}): it is never used
     * again for another request. If it is still {@code owner}'s (or no client's) and no exchange
     * has it, it is no one's from now on, and the caller closes it, whoever else forgets it; if
     * one has it, that exchange closes it as it ends ({@link #finish}, {@link #retireIfDue}); if
     * another has it (given up to the pool meanwhile), that one decides.
     *
     * @return whether the caller closes it now
     */
    boolean leaveCluster(Object owner) {
        idleLock.lock();
        try {
            retired.set(true);
            if (inExchange || this.owner != null && this.owner != owner) return false;
            this.owner = GIVEN_UP;
            return true;
        } finally {
            idleLock.unlock();
        }
    }

    /**
     * {@code owner} gives the connection up (its client closes, or the connection goes back to the
     * pool): it is no one's from now on, until the pool hands it out ({@link #handedOut}). If no
     * exchange has it, the caller pools or closes it; if one has it, that exchange closes it as it
     * ends ({@link #finish}). Losing it to another never lets the caller close or pool it. (One no
     * client kept is the caller's.)
     */
    GiveUp giveUp(Object owner) {
        idleLock.lock();
        try {
            if (this.owner != null && this.owner != owner) return GiveUp.NOT_OWNER;
            this.owner = GIVEN_UP;
            if (inExchange) {
                closeWhenFinished = true;
                return GiveUp.IN_EXCHANGE;
            }
            return GiveUp.IDLE;
        } finally {
            idleLock.unlock();
        }
    }

    /**
     * Takes the connection for an exchange: false if the upstream limits retire it instead ({@link
     * #retireIfDue}), when the caller must close it. Once taken, it is not idle: its expiry timer
     * leaves it to the exchange.
     */
    boolean take(UpstreamConnectionLimits limits) {
        IdleSweeper.forget(this);
        idleLock.lock();
        try {
            if (retireIfDue(limits)) return false;
            if (hasUnsolicitedInput()) {
                // Something the server sent that no request asked for: it would be read as the answer to the next one.
                LOG.log(System.Logger.Level.WARNING, "the server " + hostAndPort + ofGroup()
                        + " sent bytes no request asked for on an idle connection; closing it instead of reusing it");
                return false;
            }
            idle = false;
            return true;
        } finally {
            idleLock.unlock();
        }
    }

    /** Whose connection it is, for a line that has nothing else to say so; empty without groups. */
    private String ofGroup() {
        LiveSettings by = judgedBy;
        return by == null || by.group == null ? "" : " of the group " + by.group.group();
    }

    /**
     * Closes the connection if it is idle and the server has sent something: no request is
     * outstanding, so it can only be an answer to a request that was never made.
     *
     * @return whether it did
     */
    private boolean closeIfPoisoned() {
        boolean poisoned;
        if (!idleLock.tryLock()) return false;
        try {
            poisoned = idle && isOpen() && hasUnsolicitedInput();
            if (poisoned) idle = false;
        } finally {
            idleLock.unlock();
        }
        if (poisoned) {
            LOG.log(System.Logger.Level.WARNING, "the server " + hostAndPort + ofGroup()
                    + " sent bytes no request asked for on an idle connection; closing it");
            close();
        }
        return poisoned;
    }

    /**
     * Watches the HTTP/1 connections that are idle, in a pool or kept by a client connection: every
     * {@link #INTERVAL_MILLIS} it looks at their input, and closes the one that has any, since
     * nothing is waiting for an answer on it. A connection's input is not read while it is idle, so
     * this is a poll rather than a read; {@link #writeRequestHead} looks once more right before the
     * next request. What is left is a byte that arrives after that look and before the request is
     * written, which HTTP/1.1 cannot rule out.
     */
    static final class IdleSweeper {
        /** How often idle connections are looked at. */
        static final long INTERVAL_MILLIS = 25;
        /** Turned off by tests that need the look before a request alone. */
        static volatile boolean enabled = true;

        static final java.util.Set<ServerConnection> IDLE = java.util.concurrent.ConcurrentHashMap.newKeySet();
        private static final java.util.concurrent.ScheduledThreadPoolExecutor TIMER = timer();

        private static java.util.concurrent.ScheduledThreadPoolExecutor timer() {
            java.util.concurrent.ScheduledThreadPoolExecutor t = new java.util.concurrent.ScheduledThreadPoolExecutor(1, r -> {
                Thread thread = new Thread(r, "microproxy-idle-upstream-sweeper");
                thread.setDaemon(true);
                return thread;
            });
            t.scheduleWithFixedDelay(IdleSweeper::sweep, INTERVAL_MILLIS, INTERVAL_MILLIS, java.util.concurrent.TimeUnit.MILLISECONDS);
            return t;
        }

        static void watch(ServerConnection c) {
            if (TIMER != null) IDLE.add(c);
        }

        static void forget(ServerConnection c) {
            IDLE.remove(c);
        }

        private static void sweep() {
            if (!enabled || IDLE.isEmpty()) return;
            for (ServerConnection c : IDLE) {
                if (!c.isOpen()) {
                    IDLE.remove(c);
                } else if (c.hasUnsolicitedInputWhileIdle()) {
                    IDLE.remove(c);
                    // Closing takes locks and may write: not on the timer's thread.
                    Thread.ofVirtual().name("microproxy-idle-upstream-close").start(c::closeIfPoisoned);
                }
            }
        }
    }

    /** Whether an idle connection has input, without taking its lock: the sweeper's look. */
    private boolean hasUnsolicitedInputWhileIdle() {
        return idle && hasUnsolicitedInput();
    }

    /** The connection's age is reached: it is retired and closed if it is idle. */
    private void expire(UpstreamConnectionLimits limits) {
        boolean retire;
        idleLock.lock();
        try {
            retire = idle && isOpen() && retireIfDue(limits);
        } finally {
            idleLock.unlock();
        }
        if (retire) close();
    }

    /**
     * Whether the upstream limits retire this connection now, for the requests it has carried or
     * its age: then it must be closed rather than reused or pooled. The first time, it counts in its
     * cluster's {@code upstream_cx_max_requests} or {@code upstream_cx_max_duration_reached}. A
     * stream of a multiplexed connection, or the connection an HTTP/2 connection runs over, is
     * never retired here: the HTTP/2 or HTTP/3 connection is ({@link Http2UpstreamConnection}).
     */
    boolean retireIfDue(UpstreamConnectionLimits limits) {
        if (retired.get()) return true;
        if (multiplexed() || http2) return false;
        java.util.function.Predicate<String> member = stillMember;
        if (member != null && !member.test(hostAndPort)) {
            // (Its member left every cluster: see ClientConnection#leftClusters.)
            retired.set(true);
            return true;
        }
        java.util.function.Predicate<ServerConnection> allowed = stillAllowed;
        if (allowed != null && !allowed.test(this)) {
            retired.set(true);
            return true;
        }
        if (!limits.any()) return false;
        UpstreamConnectionLimits.Reason reason = limits.due(requests, openedAt, System.nanoTime());
        if (reason == null) return false;
        if (retired.compareAndSet(false, true)) {
            reason.count(cluster);
            LOG.log(System.Logger.Level.DEBUG, this + ": retired after " + requests + " requests ("
                    + reason + ")");
        }
        return true;
    }

    /**
     * The proxy's end of the connection, or null if it is not an IP socket. Asked once per socket:
     * every ask of the socket itself is a system call, and an exchange records it for each request.
     */
    InetSocketAddress localAddress() {
        Socket s = socket;
        if (s == null) return null;
        LocalAddress known = localAddress;
        if (known == null || known.of() != s) {
            known = new LocalAddress(s, s.getLocalSocketAddress() instanceof InetSocketAddress a ? a : null);
            localAddress = known;
        }
        return known.address();
    }

    /**
     * Makes {@code slot}, the upstream's connection slot taken for this connection, released when
     * it closes: at once if it has closed already.
     */
    void holdCircuitBreakerSlot(UpstreamCircuitBreakers.Slot slot) {
        breakerSlot.set(slot);
        if (closed.get()) releaseCircuitBreakerSlot();
    }

    /**
     * Gives back the circuit breaker slot this connection holds, if any; only the first call does
     * anything. {@link #close()} calls it, and so must a subclass that overrides {@code close()}
     * without calling it (a stream on a shared connection).
     */
    final void releaseCircuitBreakerSlot() {
        UpstreamCircuitBreakers.Slot slot = breakerSlot.getAndSet(null);
        if (slot != null) slot.release();
    }

    /** What its socket counts as among the file descriptors for clients; null for none, as on another connection's stream. */
    private volatile DownstreamConnectionLimits.Server file;

    DownstreamConnectionLimits.Server file() {
        return file;
    }

    /** Takes {@code lock} within {@code nanos}; false if it is not to be had. */
    static boolean lock(ReentrantLock lock, long nanos) {
        try {
            return lock.tryLock(nanos, TimeUnit.NANOSECONDS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return false;
        }
    }

    /** The connection runs over {@code transport}, and while it is idle it may be closed for another. */
    void over(Socket transport) {
        if (!(transport instanceof CountedSocket counted)) return;
        counted.file.closeable(this::closeIfIdle);
        file = counted.file;
    }

    /** Whoever needs the place of an idle connection may have this one's. Not under {@link #idleLock}, which that takes. */
    private void saysIdle() {
        DownstreamConnectionLimits.Server f = file;
        if (f != null) f.idle();
    }

    /**
     * Has the connection closed if no exchange has it: another needs its file descriptor. Whoever kept it, a client or the
     * pool, cannot take it any more.
     */
    private boolean closeIfIdle(long nanos) {
        if (!lock(idleLock, nanos)) return false;
        try {
            if (!idle || inExchange || closed.get()) return false;
            idle = false;
            retired.set(true);
            owner = GIVEN_UP;
        } finally {
            idleLock.unlock();
        }
        closeAside();
        return true;
    }

    /**
     * Has the connection {@link #close}d by a thread of its own, for a client connection's reading
     * thread: a close may wait for a write, of the RST_STREAM on an HTTP/2 connection whose server
     * reads slowly or of a close_notify, and it tells trackers.
     */
    void closeAside() {
        Thread.ofVirtual().name("microproxy-close").start(() -> {
            try {
                close();
            } catch (RuntimeException e) {
                LOG.log(System.Logger.Level.WARNING, "unexpected error closing a connection to a server", e);
            }
        });
    }

    /**
     * Closes the connection, once: each step on its own, so that one that throws (closing a TLS
     * tunnel over an HTTP/2 stream may close its carrier, whose chained proxy's {@code
     * disconnected()} may throw) leaves none of the others undone, its place in the pool above all.
     * The first failure is thrown once all have run.
     */
    void close() {
        IdleSweeper.forget(this);
        if (!closed.compareAndSet(false, true)) return;
        Throwable failed = step(null, this::releaseCircuitBreakerSlot);
        failed = step(failed, () -> {
            ScheduledFuture<?> timer = expiry;
            if (timer != null) timer.cancel(false);
        });
        failed = step(failed, () -> {
            if (countedAt != 0) cluster.closed(ClientFlowContext.now() - countedAt, closedByServer);
        });
        failed = step(failed, this::closeSockets);
        failed = step(failed, () -> {
            Runnable detach = onDetach;
            if (detach != null) detach.run();
        });
        failed = step(failed, () -> {
            SharedConnectionPool p = pool;
            if (p != null) p.discarded(this);
        });
        failed = step(failed, () -> {
            if (connectedWith != null) connectedWith.disconnected();
        });
        if (!disconnectsLater) failed = step(failed, this::fireDisconnected);
        failed = step(failed, () -> {
            ServerConnection tunnel = through;
            if (tunnel != null) tunnel.close();
        });
        if (failed instanceof RuntimeException e) throw e;
        if (failed instanceof Error e) throw e;
    }

    /**
     * Whether {@link #close} leaves telling the trackers it is disconnected to {@link
     * #fireDisconnected}: an HTTP/2 connection's carrier, whose last bytes are reported after it closes.
     */
    volatile boolean disconnectsLater;

    private final AtomicBoolean disconnectedFired = new AtomicBoolean();

    /** A test hook: run as {@link #closeSockets} begins. */
    volatile Runnable closingSockets = () -> { };

    /**
     * Closes the sockets only, which may wait for the server, for a bounded time; {@link #close} is still
     * to follow, and finds them closed or cut: it does not wait again.
     */
    void closeSockets() {
        if (Tls.TEST_HOOKS) closingSockets.run();
        Throwable failed = step(null, () -> {
            Socket raw = transport;
            if (inExchange && socket instanceof SSLSocket && raw != null && raw != socket) {
                // Unblock any writer holding SSLSocketOutputRecord.recordLock before SSLSocket.close().
                Tls.closeSoon(raw);
            }
        });
        rethrow(step(failed, () -> Tls.closeSoon(socket)));
    }

    /** Throws {@code failed}, what {@link #step}s threw, if anything. */
    static void rethrow(Throwable failed) {
        if (failed instanceof RuntimeException e) throw e;
        if (failed instanceof Error e) throw e;
    }

    /** Tells the trackers the server is disconnected, once. */
    void fireDisconnected() {
        if (!disconnectedFired.compareAndSet(false, true)) return;
        FullFlowContext ctx = flowContext;
        trackers.fire(t -> t.serverDisconnected(ctx, remoteAddress));
    }

    /** Runs {@code action}, keeping {@code failed} (the first failure), or its own if it is the first. */
    static Throwable step(Throwable failed, Runnable action) {
        try {
            action.run();
        } catch (RuntimeException | Error e) {
            if (failed == null) return e;
            // (One instance thrown twice, by a chained proxy and a tracker say, is not a failure to itself.)
            if (failed != e) failed.addSuppressed(e);
        }
        return failed;
    }

    @Override
    public String toString() {
        // (Fields set once only: no chained proxy's code runs, nor a field another thread changes. Whose it is stays too.)
        return "ServerConnection[" + hostAndPort + "@" + Integer.toHexString(System.identityHashCode(this)) + "]" + ofGroup();
    }

    /**
     * Runs {@code action} (a close, a give-up) on each of {@code connections} on its own: one that
     * throws (its chained proxy's {@code disconnected()}, say) leaves none of the others open.
     */
    static <C> void forEachOnItsOwn(Iterable<? extends C> connections, java.util.function.Consumer<? super C> action) {
        for (C c : connections) onItsOwn(c, action);
    }

    /**
     * {@link #forEachOnItsOwn}, each on a thread of its own if there are several: for what may wait for
     * its peer, for a bounded time, and calls no listener. A listener may need a lock that the calling
     * thread holds, and would wait for it for ever. Returns once all are done, interrupted or not, or
     * after four times that bound: threads that wait for such a lock, holding a monitor, may
     * leave these none to run on.
     *
     * @return those not done by then, for the caller to cut; empty if all are
     */
    static <C> java.util.List<C> forEachTogether(java.util.Collection<? extends C> connections,
            java.util.function.Consumer<? super C> action) {
        java.util.List<C> all = new java.util.ArrayList<>(connections);
        if (all.size() == 1) {
            onItsOwn(all.getFirst(), action);
            return java.util.List.of();
        }
        java.util.Set<C> left = java.util.concurrent.ConcurrentHashMap.newKeySet();
        left.addAll(all);
        java.util.concurrent.CountDownLatch done = new java.util.concurrent.CountDownLatch(all.size());
        for (C c : all) {
            Thread.ofVirtual().name("microproxy-close").start(() -> {
                try {
                    onItsOwn(c, action);
                } finally {
                    left.remove(c);
                    done.countDown();
                }
            });
        }
        HandedFrames.await(done, 4 * HandedFrames.lastWriteMillis);
        return java.util.List.copyOf(left);
    }

    /** Cuts what {@link #forEachTogether} gave up on, on the calling thread, and logs how many of {@code what}. */
    static <C> void cutLeft(java.util.List<C> left, String what, java.util.function.Consumer<? super C> cut) {
        if (left.isEmpty()) return;
        LOG.log(System.Logger.Level.WARNING, left.size() + " " + what + " did not close in time: cut");
        forEachOnItsOwn(left, cut);
    }

    private static <C> void onItsOwn(C c, java.util.function.Consumer<? super C> action) {
        try {
            action.accept(c);
        } catch (RuntimeException | Error e) {
            LOG.log(System.Logger.Level.WARNING, "closing " + c + " failed", e);
        }
    }
}

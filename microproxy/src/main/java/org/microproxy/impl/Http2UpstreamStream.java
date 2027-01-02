package org.microproxy.impl;

import javax.net.ssl.SSLSession;
import io.github.mahmoudimus.http2.HeaderField;
import io.github.mahmoudimus.http2.Http2Headers;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.SocketException;
import java.net.SocketTimeoutException;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.locks.ReentrantLock;
import org.microproxy.ChainedProxy;
import org.microproxy.FullFlowContext;
import org.microproxy.http.FullHttpRequest;
import org.microproxy.http.HttpContent;
import org.microproxy.http.HttpHeaderNames;
import org.microproxy.http.HttpHeaders;
import org.microproxy.http.HttpRequest;
import org.microproxy.http.HttpResponse;
import org.microproxy.http.HttpResponseStatus;
import org.microproxy.http.LastHttpContent;

/**
 * One exchange's stream on an {@link Http2UpstreamConnection}, as the exchange logic sees server
 * connections: the request head becomes a HEADERS frame (pseudo-headers from the request line and
 * {@code Host}, without HTTP/1's connection-specific fields), its body DATA frames and its
 * trailers a final HEADERS frame; responses arrive as HTTP/1-style messages ({@link
 * Http2UpstreamConnection}). It is never pooled or kept: {@link #close()} ends the stream (with
 * {@code RST_STREAM CANCEL} if it is still open) and leaves the connection to other streams.
 *
 * <p>A {@code CONNECT} (RFC 9113 section 8.5) opens a tunnel through the server, an HTTPS proxy:
 * its stream stays open for the tunnel's bytes, which {@link #tunnelSocket} shows as a socket for
 * TLS to the final server.
 *
 * <p>On a connection to a chained proxy ({@link #toProxy()}) a stream is a {@code CONNECT} tunnel
 * to a server, or a plain-HTTP proxy request ({@code :scheme http}, {@code :authority} the
 * server's), which goes to the proxy rather than to its server ({@link #nextHopIsOrigin()}).
 *
 * <p>A stream may be coalesced: on a connection made for another authority than its exchange's
 * ({@link Http2Coalescing}). It is its exchange's server's all the same ({@link #hostAndPort},
 * the cluster its requests count in), and a {@code 421} answer to it says the connection does not
 * serve that authority after all ({@link #misdirected()}).
 */
final class Http2UpstreamStream extends ServerConnection implements StreamSocket.Stream {

    private final Http2UpstreamConnection connection;
    private final Http2UpstreamConnection.StreamState state;
    private final String logPrefix;
    /** Serializes the tunnel's writes with ending its output from another thread. */
    private final ReentrantLock tunnelOutput = new ReentrantLock();
    /** The tunnel is closed: nothing but its END_STREAM is written any more. Guarded by {@link #tunnelOutput}. */
    private boolean outputEnds;
    /** On a connection made for another authority than {@link #hostAndPort}. */
    private final boolean coalesced;
    private String webSocketKey;
    private boolean webSocket;
    private int tunnelStatus;

    /**
     * @param hostAndPort the exchange's server
     * @param coalesced whether the connection was made for another authority
     * @param chainedProxy the chained proxy picked for the exchange; null for none
     */
    Http2UpstreamStream(Http2UpstreamConnection connection, Http2UpstreamConnection.StreamState state,
            FullFlowContext flowContext, Trackers trackers, String hostAndPort, boolean coalesced,
            ChainedProxy chainedProxy) {
        // (Its route is its connection's, taken as that was made: no getter runs under the lock.)
        super(hostAndPort, chainedProxy, connection.carrier.routeIdentity, connection.carrier.socket,
                connection.carrier.remoteAddress, flowContext, trackers);
        this.connection = connection;
        this.coalesced = coalesced;
        this.outlierKey = chainedProxy == null ? OutlierDetector.key(null, hostAndPort) : connection.carrier.outlierKey;
        // The stats of the name the request gave, looked up once: this stream counts in them, not
        // in those of the name its connection was made for (localhost, for LOCALHOST), which, looked
        // up again, could take their place in a full table (LRU) at each request.
        ProxyStats.ClusterStats own = chainedProxy == null || direct(connection.carrier.chainedProxy)
                ? connection.server.stats.cluster(null, hostAndPort) : null;
        this.outlierCluster = chainedProxy == null ? own : connection.carrier.outlierCluster;
        // A direct stream's requests count in its own server's cluster, its connection in its own
        // (another's, coalesced); through a chained proxy, the proxy's, which is its connection's:
        // no getter runs under the lock.
        this.cluster = own != null ? own : connection.server.stats.current(connection.carrier.cluster);
        this.state = state;
        this.logPrefix = state.logPrefix;
        // A stream is a reused connection as far as retries go: one the server never processed
        // (GOAWAY, REFUSED_STREAM) can be sent again.
        this.used = true;
    }

    @Override
    boolean multiplexed() {
        return true;
    }

    @Override
    long maxHeadBytes(HttpCodec.Limits limits) {
        return connection().maxHeaderListSize;
    }

    private static boolean direct(ChainedProxy proxy) {
        return proxy == null || proxy == org.microproxy.ChainedProxyAdapter.FALLBACK_TO_DIRECT_CONNECTION;
    }

    /** The connection the stream's HTTP/2 connection runs over. */
    ServerConnection carrier() {
        return connection.carrier;
    }

    /** The HTTP/2 connection the stream is on. */
    Http2UpstreamConnection connection() {
        return connection;
    }

    /** Has its connection take no other request, and close once those it has are done. */
    void retireConnection() {
        connection.retire(UpstreamConnectionLimits.Reason.REMOVED);
    }

    /** The TLS session of the connection the stream is on with the server, or null for a chained proxy's. */
    @Override
    SSLSession serverSslSession() {
        return connection.toProxy ? null : connection.carrier.serverSslSession();
    }

    /**
     * What its chained proxy's unprocessed streams are counted under ({@code
     * ClientConnection.unprocessedKey}), taken once as the proxy was chosen; null for a stream to an
     * origin server.
     */
    String unprocessedKey;
    /**
     * The chained proxy (the manager's object) the stream was made through, under {@link
     * #unprocessedKey}; null for an origin's.
     */
    org.microproxy.ChainedProxy unprocessedProxy;

    /** Whether the stream is on a connection to a chained proxy, not to an origin server. */
    boolean toProxy() {
        return connection.toProxy;
    }

    /** A request on a chained proxy's stream is the proxy's to forward: in absolute-form, with its credentials. */
    @Override
    boolean nextHopIsOrigin() {
        return !connection.toProxy;
    }

    /**
     * The tunnel's bytes are counted by the connection layered on it, as on a connection of its
     * own, rather than by the HTTP/2 connection's frames.
     */
    void countedAbove() {
        state.countedAbove = true;
    }

    @Override
    boolean supportsWebSockets() {
        connection.stateLock.lock();
        try {
            return connection.peerSettings.enableConnectProtocol();
        } finally {
            connection.stateLock.unlock();
        }
    }

    @Override
    void writeRequestHead(HttpRequest request, boolean bodyFollows, boolean trailersAccepted) throws IOException {
        List<HeaderField> fields = requestFields(request, hostAndPort, trailersAccepted,
                !connection.toProxy && connection.carrier.priorKnowledge);
        if (ProxyUtils.isCONNECT(request)) {
            // A tunnel through the server: the stream stays open for the tunnel's bytes.
            connection.open(state, fields, false);
            return;
        }
        webSocket = ProxyUtils.isSwitchingToWebSocketProtocol(request);
        if (webSocket) {
            if (!supportsWebSockets()) throw new IOException("origin has not enabled extended CONNECT");
            webSocketKey = request.headers().get("Sec-WebSocket-Key");
            fields.set(0, new HeaderField(":method", "CONNECT"));
            fields.add(1, new HeaderField(":protocol", "websocket"));
            fields.removeIf(f -> f.name().equals("sec-websocket-key") || f.name().equals("sec-websocket-accept")
                    || f.name().equals("content-length"));
            connection.open(state, fields, false);
            return;
        }
        if (request instanceof FullHttpRequest full) {
            byte[] content = full.content();
            List<HeaderField> trailers = trailerFields(full.trailingHeaders());
            connection.open(state, fields, content.length == 0 && trailers.isEmpty());
            if (content.length > 0) connection.send(state, content, 0, content.length, trailers.isEmpty(), true);
            if (!trailers.isEmpty()) connection.sendTrailers(state, trailers);
            return;
        }
        connection.open(state, fields, !bodyFollows);
    }

    @Override
    void writeContent(HttpContent content) throws IOException {
        byte[] data = content.content();
        if (content instanceof LastHttpContent last) {
            List<HeaderField> trailers = trailerFields(last.trailingHeaders());
            if (trailers.isEmpty()) {
                connection.send(state, data, 0, data.length, true, true);
                return;
            }
            if (data.length > 0) connection.send(state, data, 0, data.length, false, false);
            connection.sendTrailers(state, trailers);
        } else if (data.length > 0) {
            connection.send(state, data, 0, data.length, false, true);
        }
    }

    @Override
    void writeData(byte[] data, int off, int len) throws IOException {
        if (len > 0) connection.send(state, data, off, len, false, false);
    }

    @Override
    void flush() throws IOException {
        connection.flush();
    }

    @Override
    void writeEnd(HttpHeaders trailers) throws IOException {
        List<HeaderField> fields = trailers == null ? List.of() : trailerFields(trailers);
        if (!fields.isEmpty()) {
            connection.sendTrailers(state, fields);
        } else {
            connection.send(state, Http2Endpoint.EMPTY, 0, 0, true, true);
        }
    }

    @Override
    int readTimeoutMillis() {
        return Math.max(0, connection.server.idleTimeoutMillis());
    }

    @Override
    boolean awaitResponse(int millis) throws IOException {
        // (No longer than the idle timeout, as an HTTP/1.1 connection's read.)
        int idle = connection.server.idleTimeoutMillis();
        return connection.awaitHead(state, TimeUnit.MILLISECONDS.toNanos(idle > 0 ? Math.min(idle, millis) : millis));
    }

    @Override
    boolean awaitResponseHead() throws IOException {
        int idle = connection.server.idleTimeoutMillis();
        long nanos = idle > 0 ? TimeUnit.MILLISECONDS.toNanos(idle) : Long.MAX_VALUE;
        if (!connection.awaitHead(state, nanos)) {
            throw new SocketTimeoutException("no response from the server for " + idle + " ms");
        }
        return true;
    }

    @Override
    HttpResponse readResponseInTurns(HttpCodec.Limits limits, ByteReader.Turns turns) throws IOException {
        // (The head arrives whole: awaitResponse waited for it.)
        return readResponse(limits);
    }

    @Override
    HttpResponse readResponseBy(HttpCodec.Limits limits, long deadlineNanos) throws IOException {
        // (The head arrives whole: awaitResponse waited for it.)
        return readResponse(limits);
    }

    @Override
    HttpResponse readResponse(HttpCodec.Limits limits) throws IOException {
        HttpResponse response = connection.takeHead(state);
        int max = limits.maxHeadersCount();
        if (max > 0 && serverFields(response) > max) {
            // Envoy's max_headers_count holds for responses too: 502, UPE.
            throw new HttpParseException(HttpResponseStatus.BAD_GATEWAY, "more than " + max + " header fields");
        }
        if (webSocket && response.status().code() / 100 == 2) {
            tunnelStatus = response.status().code();
            response.setStatus(HttpResponseStatus.valueOf(101));
            response.headers().remove(HttpHeaderNames.TRANSFER_ENCODING);
            response.headers().remove(HttpHeaderNames.CONTENT_LENGTH);
            response.headers().set(HttpHeaderNames.CONNECTION, "Upgrade");
            response.headers().set(HttpHeaderNames.UPGRADE, "websocket");
            if (webSocketKey != null) response.headers().set("Sec-WebSocket-Accept", WebSocketHandshake.accept(webSocketKey));
        }
        return response;
    }

    /**
     * How many fields the server's response head had: the head's fields, but the framing the
     * connection adds to a response the server gave no {@code content-length} (a {@code
     * transfer-encoding: chunked}, or {@code content-length: 0}), as a relayed HTTP/1 message.
     */
    private int serverFields(HttpResponse response) {
        int n = response.headers().size();
        int status = response.status().code();
        if (status < 200) return n;
        connection.stateLock.lock();
        try {
            boolean tunnel = state.tunnel && status / 100 == 2;
            if (!state.bodyless && !tunnel && state.declaredLength < 0) n--;
        } finally {
            connection.stateLock.unlock();
        }
        return n;
    }

    @Override
    int responseStatus(HttpResponse response) {
        return tunnelStatus != 0 ? tunnelStatus : super.responseStatus(response);
    }

    @Override
    boolean toNamesAddress() {
        // (A coalesced one may be so by the server's word, in an ORIGIN frame.)
        return !coalesced && connection.carrier.toNamesAddress();
    }

    @Override
    boolean toOwnAddress() {
        return connection.carrier.toOwnAddress();
    }

    @Override
    MessageBody responseBody(Framing framing, HttpCodec.Limits limits) {
        return connection.body(state);
    }

    @Override
    void exchangeDone() {
        // Nothing buffered for the next exchange: the stream carries only this one.
    }

    @Override
    InputStream tunnelInput() {
        return connection.body(state).asInputStream();
    }

    @Override
    OutputStream tunnelOutput() {
        return new OutputStream() {
            @Override
            public void write(int b) throws IOException {
                write(new byte[] {(byte) b}, 0, 1);
            }

            @Override
            public void write(byte[] bytes, int off, int len) throws IOException {
                if (len == 0) return;
                lockOutput();
                try {
                    if (outputEnds || !connection.sending(state)) throw new SocketException("the stream's output has ended");
                    writeData(bytes, off, len);
                } finally {
                    unlockOutput();
                }
            }

            @Override
            public void flush() throws IOException {
                Http2UpstreamStream.this.flush();
            }

            @Override
            public void close() throws IOException {
                endTunnelOutput();
            }
        };
    }

    /** Ends the tunnel's output with END_STREAM, unless it has ended. */
    @Override
    public void endTunnelOutput() throws IOException {
        lockOutput();
        try {
            if (!outputEnds && connection.sending(state)) writeEnd(new HttpHeaders());
        } finally {
            unlockOutput();
        }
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

    /**
     * The tunnel a {@code CONNECT} opened, as a socket for TLS to the server behind the proxy
     * ({@link StreamSocket}).
     */
    StreamSocket tunnelSocket() {
        InetSocketAddress local = connection.carrier.socket.getLocalSocketAddress() instanceof InetSocketAddress a
                ? a : null;
        return new StreamSocket(this, tunnelInput(), tunnelOutput(), remoteAddress, local);
    }

    @Override
    public void setReadTimeout(int millis) {
        state.readTimeoutMillis = Math.max(0, millis);
    }

    @Override
    public int readTimeout() {
        return state.readTimeoutMillis;
    }

    /**
     * Closes the tunnel as a socket is closed: the output ends with END_STREAM (unless a write is
     * in progress on another thread), and a stream still open the other way is reset.
     */
    @Override
    public void closeTunnel() {
        boolean ends = false;
        if (tunnelOutput.tryLock()) {
            try {
                ends = !outputEnds && connection.sending(state);
                outputEnds = true;
            } finally {
                tunnelOutput.unlock();
            }
        }
        // (Without the lock: the END_STREAM may wait long for its turn, or for throttling, and a write that
        // another thread makes is to fail meanwhile rather than wait for it.)
        if (ends) {
            try {
                writeEnd(new HttpHeaders());
            } catch (IOException e) {
                // reset below
            }
        }
        close();
    }

    /**
     * Ends the tunnel for a deadline's timer: the stream is reset here and now, and its RST_STREAM
     * written on another thread ({@link Http2UpstreamConnection#cut}).
     */
    @Override
    public void cutTunnel() {
        releaseCircuitBreakerSlot();
        connection.cut(state);
    }

    @Override
    void refreshFlow(FullFlowContext context) {
        super.refreshFlow(context);
        // (Its frames' bytes are told of under the stream's own flow.)
        state.flowContext = context;
    }

    @Override
    boolean retryable(IOException e) {
        return e instanceof Http2UpstreamConnection.Unprocessed;
    }

    /**
     * A coalesced stream answered {@code 421}: the connection stops serving this authority, and
     * the request may go again on a connection of its own.
     */
    @Override
    boolean misdirected() {
        if (!coalesced) return false;
        connection.misdirected(hostAndPort);
        return true;
    }

    @Override
    boolean isOpen() {
        return !connection.isClosed() && !state.rstWritten;
    }

    /**
     * Ends the stream, resetting it if it is still open either way; the connection stays. A stream
     * to a chained proxy gives back the {@code max_connections} slot it stands for.
     */
    @Override
    void close() {
        releaseCircuitBreakerSlot();
        connection.cancel(state);
    }

    @Override
    public String toString() {
        return "Http2UpstreamStream[" + hostAndPort + " stream " + state.id + (coalesced ? ", coalesced" : "") + "]";
    }

    /** The log prefix of the exchange the stream carries. */
    @Override
    public String logPrefix() {
        return logPrefix;
    }

    // ---------------------------------------------------------------------------------------
    // Requests as HTTP/2 fields
    // ---------------------------------------------------------------------------------------

    /**
     * The header list for {@code request}: pseudo-headers ({@code :authority} and {@code :path} from
     * an absolute-form URI, as a proxy request to a proxy has it, with {@code :path *} for an {@code
     * OPTIONS} of no path; else {@code :authority} from {@code Host}, else the target; {@code
     * :scheme https}, or an absolute-form URI's; a {@code CONNECT}'s is its target, without {@code
     * :scheme} and {@code :path}), then the fields with lower-case names, without connection-specific ones or {@code
     * host}, with {@code cookie} split into crumbs and {@code te} only as {@code trailers} (added
     * when the client accepts trailers: the proxy relays them). Fields HTTP/2 cannot carry are
     * dropped.
     */
    static List<HeaderField> requestFields(HttpRequest request, String hostAndPort, boolean trailersAccepted) {
        return requestFields(request, hostAndPort, trailersAccepted, false);
    }

    /**
     * The header list for {@code request}, as {@link #requestFields(HttpRequest, String, boolean)}
     * has it, or with {@code cleartext} (a server spoken to with prior knowledge over plain TCP)
     * {@code :scheme http} for an origin-form request, and the authority without port 80.
     */
    static List<HeaderField> requestFields(HttpRequest request, String hostAndPort, boolean trailersAccepted,
            boolean cleartext) {
        String uri = request.uri();
        String path = ProxyUtils.isAbsoluteUri(uri) ? ProxyUtils.serverTarget(request.method(), uri) : uri;
        if (path.isEmpty()) path = "/";
        String authority = ProxyUtils.isCONNECT(request) ? uri : ProxyUtils.authority(request);
        if (authority == null || authority.isBlank()) authority = defaultPortless(hostAndPort, cleartext);
        authority = authority.strip();
        String method = request.method().name();
        // (Plain-HTTP proxy requests: the client takes the server for its proxy.)
        String scheme = cleartext && !ProxyUtils.isAbsoluteUri(uri)
                || uri.regionMatches(true, 0, "http://", 0, 7) || uri.regionMatches(true, 0, "ws://", 0, 5)
                ? "http" : "https";
        List<Map.Entry<String, String>> entries = request.headers().entries();
        List<HeaderField> fields;
        try {
            fields = Http2Headers.fromHttp1Request(method, scheme, authority, path, entries);
        } catch (IllegalArgumentException e) {
            List<Map.Entry<String, String>> valid = new ArrayList<>(entries.size());
            for (Map.Entry<String, String> entry : entries) {
                try {
                    Http2Headers.fromHttp1Request(method, scheme, authority, path, List.of(entry));
                    valid.add(entry);
                } catch (IllegalArgumentException invalid) {
                    // dropped
                }
            }
            fields = Http2Headers.fromHttp1Request(method, scheme, authority, path, valid);
        }
        if (trailersAccepted && fields.stream().noneMatch(f -> f.name().equals("te"))) {
            fields.add(new HeaderField("te", "trailers"));
        }
        return fields;
    }

    private static String defaultPortless(String hostAndPort, boolean cleartext) {
        String port = cleartext ? ":80" : ":443";
        return hostAndPort.endsWith(port) ? hostAndPort.substring(0, hostAndPort.length() - port.length()) : hostAndPort;
    }

    /** The fields HTTP/2 carries of {@code trailers}: maybe none, and then DATA ends the request. */
    private static List<HeaderField> trailerFields(HttpHeaders trailers) {
        List<HeaderField> fields = Http2StreamChannel.responseFields(200, trailers);
        return fields.subList(1, fields.size());
    }
}

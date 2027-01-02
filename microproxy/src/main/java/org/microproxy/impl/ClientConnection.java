package org.microproxy.impl;

import static java.nio.charset.StandardCharsets.UTF_8;

import java.io.ByteArrayOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.InterruptedIOException;
import java.io.OutputStream;
import java.lang.System.Logger.Level;
import java.net.ConnectException;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ProtocolException;
import java.net.Proxy;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.net.StandardProtocolFamily;
import java.net.UnknownHostException;
import java.nio.channels.DatagramChannel;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Deque;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Queue;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.Consumer;
import java.util.function.Supplier;
import javax.net.ssl.ExtendedSSLSession;
import javax.net.ssl.SNIHostName;
import javax.net.ssl.SNIServerName;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLException;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSession;
import javax.net.ssl.SSLSocket;
import org.microproxy.AuthResult;
import org.microproxy.ChainedProxy;
import org.microproxy.ChainedProxyConnectException;
import org.microproxy.ChainedProxyAdapter;
import org.microproxy.ChainedProxyType;
import org.microproxy.ClientDetails;
import org.microproxy.ClientHello;
import org.microproxy.DestinationPolicy;
import org.microproxy.FlowContext;
import org.microproxy.FlowRecord;
import org.microproxy.FlowTimings;
import org.microproxy.FlowTrace;
import org.microproxy.FlowTracer;
import org.microproxy.FullFlowContext;
import org.microproxy.GeneratedResponses;
import org.microproxy.HostNames;
import org.microproxy.Http3Options;
import org.microproxy.HeadersWithUnderscoresAction;
import org.microproxy.HttpFilters;
import org.microproxy.HttpFiltersAdapter;
import org.microproxy.HttpFiltersBuilder;
import org.microproxy.HttpFiltersChain;
import org.microproxy.HttpFiltersSourceAdapter;
import org.microproxy.MitmManager;
import org.microproxy.MitmServerHandshake;
import org.microproxy.ProxyFailure;
import org.microproxy.ProxyProtocolDestination;
import org.microproxy.ProxyProtocolMode;
import org.microproxy.ResponseFlag;
import org.microproxy.ResponseSource;
import org.microproxy.RetryBackoff;
import org.microproxy.SelectiveFilters;
import org.microproxy.TlsServerIdentity;
import org.microproxy.cache.HttpCache;
import org.microproxy.extras.ServerReplay;
import org.microproxy.http.DefaultFullHttpRequest;
import org.microproxy.http.DefaultFullHttpResponse;
import org.microproxy.http.DefaultHttpRequest;
import org.microproxy.http.DefaultHttpResponse;
import org.microproxy.http.FullHttpMessage;
import org.microproxy.http.FullHttpRequest;
import org.microproxy.http.FullHttpResponse;
import org.microproxy.http.HttpContent;
import org.microproxy.http.HttpHeaderNames;
import org.microproxy.http.HttpHeaders;
import org.microproxy.http.HttpMethod;
import org.microproxy.http.HttpObject;
import org.microproxy.http.HttpRequest;
import org.microproxy.http.HttpResponse;
import org.microproxy.http.HttpResponseStatus;
import org.microproxy.http.HttpUtil;
import org.microproxy.http.HttpVersion;
import org.microproxy.http.LastHttpContent;
import org.microproxy.http.WebSocketFrame;
import org.microproxy.http.WebSocketMessage;
import org.microproxy.impl.ScopedState.Within;
import org.microproxy.tcp.TcpInterceptor;

/**
 * Serves one client connection on its own virtual thread.
 *
 * <p>Requests are handled one at a time: read the request head, run filters, connect (or reuse a
 * connection) to the server, stream the request body, stream the response back. HTTP/1.1
 * pipelining works naturally because unread pipelined requests simply wait in the socket buffer.
 * CONNECT turns the connection into a byte tunnel, or, with a {@link org.microproxy.MitmManager},
 * into a TLS session whose decrypted requests are served by the same loop.
 *
 * <p>Two layers share this class. The connection loop ({@link #run}, {@link #serveRequests}, TLS
 * handshakes, interception) is HTTP/1's: it reads request heads through its {@link
 * Http1ClientChannel}. Everything from {@link #handleRequest} on is the exchange logic, which
 * reaches the client only through the exchange's {@link ClientChannel}, so other transports drive
 * it too: an intercepted session that negotiates {@code h2} is handed to an {@link
 * Http2Connection}, whose streams each run {@link #handleStream} on a thread of their own,
 * concurrently. See {@code README.md} in this package.
 */
final class ClientConnection implements Runnable {

    private static final System.Logger LOG = System.getLogger(ClientConnection.class.getName());
    private static final AtomicLong IDS = new AtomicLong();
    /** How long to wait for a server's 100 (Continue) before sending the body anyway. */
    private static final int CONTINUE_TIMEOUT_MS = 1000;
    /**
     * The most bytes of a relay's streamed user request body kept to send it again on another
     * tunnel when an agent leaves its stream unprocessed ({@link ReplayableBody}).
     */
    static final int TUNNEL_REPLAY_LIMIT = 64 * 1024;
    private static final HttpFilters NOOP = HttpFiltersAdapter.NOOP_FILTER;

    /** Whether a filters class overrides either WebSocket frame callback. */
    private static final ClassValue<Boolean> OBSERVES_FRAMES = new ClassValue<>() {
        @Override
        protected Boolean computeValue(Class<?> type) {
            try {
                return type.getMethod("webSocketFrameReceived", WebSocketFrame.class, boolean.class)
                                .getDeclaringClass() != HttpFilters.class
                        || type.getMethod("webSocketFrameReceived", Supplier.class, boolean.class)
                                .getDeclaringClass() != HttpFilters.class;
            } catch (NoSuchMethodException e) {
                return false;
            }
        }
    };

    /** Whether a filters class rewrites WebSocket frames. */
    private static final ClassValue<Boolean> REWRITES_FRAMES = new ClassValue<>() {
        @Override
        protected Boolean computeValue(Class<?> type) {
            try {
                return type.getMethod("filterWebSocketFrame", WebSocketFrame.class, boolean.class)
                        .getDeclaringClass() != HttpFilters.class;
            } catch (NoSuchMethodException e) {
                return false;
            }
        }
    };

    /** Whether a filters class rewrites whole WebSocket messages. */
    private static final ClassValue<Boolean> REWRITES_MESSAGES = new ClassValue<>() {
        @Override
        protected Boolean computeValue(Class<?> type) {
            try {
                return type.getMethod("filterWebSocketMessage", WebSocketMessage.class, boolean.class)
                                .getDeclaringClass() != HttpFilters.class
                        || type.getMethod("filterWebSocketMessages", WebSocketMessage.class, boolean.class)
                                .getDeclaringClass() != HttpFilters.class;
            } catch (NoSuchMethodException e) {
                return false;
            }
        }
    };

    /** Whether a filters class sees response body pieces. */
    private static final ClassValue<Boolean> OBSERVES_RESPONSE_CONTENT = overrides(HttpFilters.class,
            "serverToProxyResponse", "proxyToClientResponse");
    /** Whether a filters class sees request body pieces. */
    private static final ClassValue<Boolean> OBSERVES_REQUEST_CONTENT = overrides(HttpFilters.class,
            "clientToProxyRequest", "proxyToServerRequest");
    /** Whether a chained proxy filters request body pieces. */
    private static final ClassValue<Boolean> FILTERS_REQUEST_CONTENT = overrides(ChainedProxy.class, "filterRequest");

    /**
     * Whether a MITM manager may set up server connections differently per client connection, so
     * that one client's server connection must not be handed to another.
     */
    private static final ClassValue<Boolean> SERVER_TLS_PER_CLIENT = new ClassValue<>() {
        @Override
        protected Boolean computeValue(Class<?> type) {
            try {
                return type.getMethod("serverSslContext", String.class, int.class, FlowContext.class)
                                .getDeclaringClass() != MitmManager.class
                        || type.getMethod("configureServerSocket", SSLSocket.class, FlowContext.class)
                                .getDeclaringClass() != MitmManager.class;
            } catch (NoSuchMethodException e) {
                return true;
            }
        }
    };

    private static ClassValue<Boolean> overrides(Class<?> base, String... methods) {
        return new ClassValue<>() {
            @Override
            protected Boolean computeValue(Class<?> type) {
                for (String method : methods) {
                    try {
                        if (type.getMethod(method, HttpObject.class).getDeclaringClass() != base) return true;
                    } catch (NoSuchMethodException e) {
                        return true;
                    }
                }
                return false;
            }
        };
    }

    /** Whether any of {@code filters} (looking inside chains) is of a class {@code observes} flags. */
    private static boolean observes(HttpFilters filters, ClassValue<Boolean> observes) {
        if (filters instanceof HttpFiltersChain.Chained chain) {
            return chain.members().stream().anyMatch(f -> observes(f, observes));
        }
        if (filters instanceof SelectiveFilters selective) {
            // The instance knows better than its class (one class for every combination of hooks).
            return selective.sees(observes == OBSERVES_REQUEST_CONTENT
                    ? HttpFiltersBuilder.Body.REQUEST : HttpFiltersBuilder.Body.RESPONSE);
        }
        return observes.get(filters.getClass());
    }

    private static boolean observesFrames(HttpFilters filters) {
        if (filters instanceof HttpFiltersChain.Chained chain) {
            return chain.members().stream().anyMatch(ClientConnection::observesFrames);
        }
        if (filters instanceof SelectiveFilters selective) {
            return selective.sees(HttpFiltersBuilder.Body.OBSERVED_WEBSOCKET_FRAMES);
        }
        return OBSERVES_FRAMES.get(filters.getClass());
    }

    private static boolean rewritesFrames(HttpFilters filters) {
        if (filters instanceof HttpFiltersChain.Chained chain) {
            return chain.members().stream().anyMatch(ClientConnection::rewritesFrames);
        }
        if (filters instanceof SelectiveFilters selective) {
            return selective.sees(HttpFiltersBuilder.Body.WEBSOCKET_FRAMES);
        }
        return REWRITES_FRAMES.get(filters.getClass());
    }

    private static boolean rewritesMessages(HttpFilters filters) {
        if (filters instanceof HttpFiltersChain.Chained chain) {
            return chain.members().stream().anyMatch(ClientConnection::rewritesMessages);
        }
        if (filters instanceof SelectiveFilters selective) {
            return selective.sees(HttpFiltersBuilder.Body.WEBSOCKET_MESSAGES);
        }
        return REWRITES_MESSAGES.get(filters.getClass());
    }

    /**
     * Which streams the proxy parses piece by piece for {@code filters}, as {request bodies,
     * response bodies, WebSocket frames}; the others take the fast path. For tests.
     */
    static boolean[] inspectedStreams(HttpFilters filters) {
        return new boolean[] {observes(filters, OBSERVES_REQUEST_CONTENT), observes(filters, OBSERVES_RESPONSE_CONTENT),
            observesFrames(filters) || rewritesFrames(filters) || rewritesMessages(filters)};
    }

    /** Whether the proxy joins WebSocket frames into messages for {@code filters}. For tests. */
    static boolean joinsWebSocketMessages(HttpFilters filters) {
        return rewritesMessages(filters);
    }

    /** Whether filters may change or drop a WebSocket's frames or messages, so that none may pass them unseen. */
    private static boolean judgesWebSockets(HttpFilters filters) {
        return rewritesFrames(filters) || rewritesMessages(filters);
    }

    /** Whether every filter that may change or drop frames takes ones too large to be shown whole. */
    private static boolean takesTruncated(HttpFilters filters) {
        if (filters instanceof HttpFiltersChain.Chained chain) {
            return chain.members().stream().allMatch(ClientConnection::takesTruncated);
        }
        return !rewritesFrames(filters) || filters.takesTruncatedWebSocketFrames();
    }

    /**
     * Refuses a {@code 101} that would turn the connection into something the client did not ask for, or
     * that nobody here could judge:
     * <ul>
     *   <li>one to anything but a single protocol that the request, as it was sent, named in {@code
     *       Upgrade} (RFC 9110 section 15.2.2). A client that asked for nothing goes on sending requests,
     *       which the server alone would read;
     *   <li>one to another protocol than WebSocket, which only a request that a transparent proxy left alone
     *       names, when there are filters, a login or TCP hooks. {@code h2c} would carry requests past them.
     * </ul>
     */
    private void checkSwitch(Exchange ex, HttpResponse response) throws ServerFailure {
        if (response.status().code() != 101) return;
        List<String> to = response.headers().getAllElements(HttpHeaderNames.UPGRADE);
        HttpHeaders asked = ex.request.headers();
        if (to.size() != 1 || !asked.containsValue(HttpHeaderNames.CONNECTION, "upgrade", true)
                || !asked.containsValue(HttpHeaderNames.UPGRADE, to.getFirst(), true)) {
            throw switchRefused(ex, "the server switched to a protocol that the request did not ask for");
        }
        if (!to.getFirst().equalsIgnoreCase("websocket") && looksAtTraffic(ex.live)) {
            throw switchRefused(ex, "the server switched to a protocol that the proxy cannot show its filters");
        }
    }

    /** Whether something here is to judge requests or the bytes of tunnels, which a relay of an unknown protocol would pass by. */
    private boolean looksAtTraffic(LiveSettings live) {
        return live.filtersSource.getClass() != HttpFiltersSourceAdapter.class || live.proxyAuthenticator != null
                || server.tcpInterceptor != null;
    }

    private static ServerFailure switchRefused(Exchange ex, String problem) {
        LOG.log(Level.DEBUG, ex.log + "refusing the server's 101: " + problem);
        return new ServerFailure("invalid 101 Switching Protocols", new IOException(problem));
    }

    private ServerFailure webSocketRefused(Exchange ex, String problem) {
        LOG.log(Level.DEBUG, ex.log + "refusing the server's 101: " + problem);
        server.stats.webSocket.unjudged.inc();
        return new ServerFailure("invalid WebSocket opening handshake", new IOException(problem));
    }

    /**
     * The relay for a connection upgraded to a WebSocket, or null to relay its bytes untouched
     * when no filter looks at frames or messages. Filters that rewrite read payloads through
     * permessage-deflate as each hop agreed it: {@code serverExtensions} are the server's answer,
     * {@code response} is what the client gets.
     */
    private WebSocketRelay webSocketRelay(Exchange ex, List<String> serverExtensions, HttpResponse response)
            throws ServerFailure {
        HttpFilters filters = ex.filters;
        boolean observe = observesFrames(filters);
        boolean rewrite = rewritesFrames(filters);
        boolean messages = rewritesMessages(filters);
        if (!observe && !rewrite && !messages) return null;
        PerMessageDeflate.Params clientHop = null;
        PerMessageDeflate.Params serverHop = null;
        if (rewrite || messages) {
            try {
                serverHop = PerMessageDeflate.agreed(serverExtensions);
                clientHop = PerMessageDeflate.agreed(
                        response.headers().getAllElements(HttpHeaderNames.SEC_WEBSOCKET_EXTENSIONS));
            } catch (PerMessageDeflate.UnsupportedException e) {
                // The offer only had what the relay reads, and RFC 6455 section 4.1 has a client refuse such
                // an answer too.
                throw webSocketRefused(ex, "WebSocket extensions the proxy cannot read (" + e.getMessage() + ")");
            }
        }
        boolean watch = observe;
        boolean change = rewrite;
        String log = ex.channel.logPrefix();
        FailureLog watchers = server.watcherFailures;
        WebSocketRelay.FrameHandler frames = !watch && !change ? null : (frame, fromClient) -> {
            if (watch) {
                // Only told of it: what it throws is no verdict.
                try {
                    filters.webSocketFrameReceived(frame, fromClient);
                } catch (Throwable e) {
                    watchers.warn(LOG, "webSocketFrameReceived", log + "webSocketFrameReceived threw", e);
                }
            }
            return change ? filters.filterWebSocketFrame(frame, fromClient) : frame;
        };
        return new WebSocketRelay(frames, messages ? filters::filterWebSocketMessages : null,
                server.maxWebSocketFrameBufferSize, server.maxWebSocketMessageSize, clientHop, serverHop, server.stats,
                change, change && !takesTruncated(filters) && !server.hookFailures.allow, server.hookFailures, ex.flow,
                HeldBytes.currentOrNone());
    }

    /**
     * Runs a request's head through {@code clientToProxyRequest} (or, {@code toServer}, {@code
     * proxyToServerRequest}), counted in {@code hooks.http_filters}: an answer is a rewrite.
     */
    private HttpResponse requestHook(HttpFilters filters, HttpRequest request, boolean toServer) {
        ProtocolStats.HookStats hooks = server.stats.hooks.httpFilters;
        long start = hooks.start();
        HttpResponse answer;
        try {
            answer = toServer ? filters.proxyToServerRequest(request) : filters.clientToProxyRequest(request);
        } catch (RuntimeException | Error e) {
            hooks.failed(start);
            throw e;
        }
        hooks.end(start);
        if (answer != null) hooks.rewrites.inc();
        return answer;
    }

    /**
     * Runs a response's head through {@code serverToProxyResponse} (or, {@code toClient}, {@code
     * proxyToClientResponse}), counted in {@code hooks.http_filters}: null drops it, another
     * object rewrites it.
     */
    private HttpObject responseHook(HttpFilters filters, HttpObject response, boolean toClient) {
        ProtocolStats.HookStats hooks = server.stats.hooks.httpFilters;
        long start = hooks.start();
        HttpObject result;
        try {
            result = toClient ? filters.proxyToClientResponse(response) : filters.serverToProxyResponse(response);
        } catch (RuntimeException | Error e) {
            hooks.failed(start);
            throw e;
        }
        hooks.end(start);
        hooks.outcome(response, result);
        return result;
    }

    /** {@link #responseHook}, where a filter's decoding of the body finds no room: the response is refused. */
    private HttpObject heldHook(Exchange ex, HttpFilters filters, HttpObject response, boolean toClient) throws ServerFailure {
        try {
            return responseHook(filters, response, toClient);
        } catch (HeldBytes.ExhaustedException e) {
            throw responseWithoutRoom(ex);
        }
    }

    /**
     * Holds {@code conn}, a connection the session keeps, for the tunnel about to be relayed over
     * it: in use from now on, so the client's teardown closes it rather than pooling it. False if
     * the teardown gave it up first (perhaps another client's now): the client connection is closed,
     * and the connection left alone.
     */
    private boolean holdForTunnel(Exchange ex, ServerConnection conn) {
        if (conn == null || conn.multiplexed() || conn.hold(this)) return true;
        ex.channel.close();
        return false;
    }

    /**
     * Relays {@code ex}'s tunnel through {@code channel} ({@link ClientChannel#relay}), counted in
     * {@code tunnel.*} under {@code kind}, or, for a WebSocket ({@code kind} null), in {@code
     * websocket.*}: opened, open, and, for tunnels, the bytes it carried and how long it was open.
     */
    private void relayCounted(ClientChannel channel, Exchange ex, ServerConnection conn, WebSocketRelay webSocket,
            TcpSession tcp, String name, org.microproxy.stats.Counter kind) {
        // (Recorded or not by now, it lasts.)
        admitted(ex, ex.admitted != null ? ex.admitted.to() : conn.hostAndPort, conn.chainedProxy == null ? conn.remoteAddress : null, conn::close);
        ex.lasts = true;
        hold(ex);
        // (It is there already, but for a connection that no request was sent on.)
        GroupConnections.Places places = ex.places;
        InetSocketAddress at = ex.admitted.at();
        boolean asks = group != null && at != null && (places == null || !places.has(at));
        if (asks) places = placesFor(ex, ex.admitted.to(), at);
        try {
            if (disallowedNow(ex) || asks && places.let(at) != null) {
                conn.close();
                channel.close();
                return;
            }
            relayHeld(channel, ex, conn, webSocket, tcp, name, kind);
        } finally {
            letGo(ex.held);
        }
    }

    private void relayHeld(ClientChannel channel, Exchange ex, ServerConnection conn, WebSocketRelay webSocket,
            TcpSession tcp, String name, org.microproxy.stats.Counter kind) {
        ProxyStats stats = server.stats;
        if (!stats.enabled) {
            channel.relay(conn, webSocket, tcp, ex.flow, name);
            return;
        }
        ProtocolStats.TunnelStats tunnels = stats.tunnel;
        org.microproxy.stats.Gauge active = kind == null ? stats.webSocket.sessionsActive : tunnels.active;
        (kind == null ? stats.webSocket.sessionsTotal : kind).inc();
        long received = ex.flow.bytesReceived();
        long sent = ex.flow.bytesSent();
        long start = ClientFlowContext.now();
        active.inc();
        try {
            channel.relay(conn, webSocket, tcp, ex.flow, name);
        } finally {
            if (kind != null) {
                tunnels.rxBytes.add(Math.max(0, ex.flow.bytesReceived() - received));
                tunnels.txBytes.add(Math.max(0, ex.flow.bytesSent() - sent));
                tunnels.durationMs.recordNanos(ClientFlowContext.now() - start);
            }
            // Last: a tunnel no longer active has been counted in full.
            active.dec();
        }
    }

    /**
     * The kind of a {@code CONNECT}'s tunnel: forwarded (through a chained proxy, or a session's
     * server the client takes for its proxy), a SOCKS client's, else by the protocol the {@code
     * CONNECT} came in.
     */
    private org.microproxy.stats.Counter tunnelKind(Exchange ex, ServerConnection conn) {
        ProtocolStats.TunnelStats tunnels = server.stats.tunnel;
        if (conn.chainedProxy != null || conn.through != null) return tunnels.forwarded;
        if (ex.socks != 0) return tunnels.socks;
        return switch (kind(ex.channel)) {
            case HTTP2 -> tunnels.h2Connect;
            case HTTP3 -> tunnels.h3Connect;
            default -> tunnels.h1Connect;
        };
    }

    /** How a server connection is used. */
    enum Mode {
        /** HTTP requests forwarded as-is. */
        PLAIN,
        /** Raw bytes relayed for a CONNECT tunnel. */
        TUNNEL,
        /** TLS to the origin for man-in-the-middle interception. */
        TLS
    }

    /** Server I/O failed before the response could be completed. */
    private static final class ServerFailure extends IOException {
        ServerFailure(String message, Throwable cause) {
            super(message, cause);
        }

        /** What went wrong, for filters and trackers (which cannot see this class). */
        IOException reason() {
            return getCause() instanceof IOException io ? io : new IOException(getMessage(), getCause());
        }
    }

    /** A TLS handshake with the server or a chained proxy failed; the cause is the handshake's error. */
    private static class TlsHandshakeFailed extends IOException {
        /** Whether the handshake was the server's (over the tunnel when through a chained proxy), not a chained proxy's. */
        final boolean withServer;

        TlsHandshakeFailed(IOException cause, boolean withServer) {
            super("TLS handshake failed: " + cause.getMessage(), cause);
            this.withServer = withServer;
        }
    }

    /**
     * The server answered the server name the proxy sent (SNI) with an {@code unrecognized_name}
     * alert, and {@link org.microproxy.HttpProxyServerBootstrap#withTlsRetryWithoutSni} is on:
     * whoever can make a new connection tries once more without SNI ({@link #retryWithoutSni}).
     * Anyone else sees the TLS failure it is.
     */
    private static final class SniRejected extends TlsHandshakeFailed {
        /** The name the server rejected. */
        final String serverName;
        /** The cluster the retry counts in. */
        final ProxyStats.ClusterStats cluster;
        /** The server side of the rejected attempt, for trackers if it is not retried after all. */
        final FullFlowContext serverContext;

        SniRejected(IOException cause, String serverName, ProxyStats.ClusterStats cluster,
                FullFlowContext serverContext) {
            super(cause, true);
            this.serverName = serverName;
            this.cluster = cluster;
            this.serverContext = serverContext;
        }
    }

    /**
     * A failed attempt whose failure was reported already (trackers, the chained proxy, stats,
     * trace) by the connect loop that made it: the redial without SNI of an attempt the server
     * rejected ({@link #redialForTls}), whose failure is that attempt's. The cause is the failure.
     */
    private static final class AttemptReported extends IOException {
        AttemptReported(IOException cause) {
            super(cause.getMessage(), cause);
        }

        IOException failure() {
            return (IOException) getCause();
        }
    }

    /** The exception a failed connection attempt really had, without the TLS marker. */
    private static IOException unwrap(IOException e) {
        return e instanceof TlsHandshakeFailed ? (IOException) e.getCause() : e;
    }

    /** A chained proxy's own host name did not resolve. */
    private static final class UnresolvedChainedProxy extends ConnectException {
        UnresolvedChainedProxy(InetSocketAddress proxy, UnknownHostException cause) {
            super("chained proxy " + proxy.getHostString() + ":" + proxy.getPort() + " did not resolve");
            initCause(cause);
        }
    }

    /** The server did not answer within the idle timeout. */
    private static final class ServerTimeout extends IOException {
        ServerTimeout(Throwable cause) {
            super("server timed out", cause);
        }
    }

    /** Writing the request body to the server failed; the server may still have answered. */
    private static final class ServerWriteFailure extends IOException {
        ServerWriteFailure(Throwable cause) {
            super("write to server failed", cause);
        }
    }

    /** A reused keep-alive connection turned out to be closed; the request can be retried. */
    private static final class StaleConnection extends IOException {
        StaleConnection(Throwable cause) {
            super("stale server connection", cause);
        }
    }

    /**
     * The retry policy sends the request again ({@link Retries}): the attempt failed, or answered
     * with a status the policy retries, before any of its response reached the client. The
     * attempt's connection (or stream) has been closed.
     */
    private static final class RetryAttempt extends IOException {
        /** How the attempt ended, for the trace. */
        final String error;

        RetryAttempt(String error) {
            super("retrying after " + error);
            this.error = error;
        }
    }

    /** The attempt's per-try timeout ({@link org.microproxy.RetryPolicy#perTryTimeout()}) ran out before its response head. */
    static final class PerTryTimeout extends SocketTimeoutException {
        PerTryTimeout(long millis) {
            super("no response head from the server within the per-try timeout of " + millis + " ms");
        }
    }

    /**
     * The server answered {@code 421 Misdirected Request} on a connection coalesced for another
     * server name ({@link ServerConnection#misdirected()}): the cause of a {@link StaleConnection}
     * whose request goes again on a connection of its own.
     */
    private static final class Misdirected extends IOException {
        Misdirected(String hostAndPort) {
            super("421 Misdirected Request for " + hostAndPort + " on a coalesced HTTP/2 connection");
        }
    }

    /**
     * The server behind a CONNECT answered the proxy's TLS handshake with something other than
     * TLS (e.g. a plain HTTP or WebSocket server), so it cannot be intercepted.
     */
    private static final class NotTlsServer extends IOException {
        NotTlsServer(String hostAndPort, SSLException cause) {
            super(hostAndPort + " does not speak TLS", cause);
        }

        /** Whether a failed client handshake means the peer is not a TLS server at all. */
        static boolean isCause(SSLException e) {
            return Tls.looksLikePlaintextPeer(e);
        }
    }

    /** Client I/O failed; the client connection is unusable. */
    static final class ClientFailure extends IOException {
        ClientFailure(Throwable cause) {
            super("client connection failed", cause);
        }
    }

    /**
     * Whether a MITM manager may configure its server sockets per name ({@link
     * MitmManager#configureServerSocket}: versions, ciphers, SNI): its HTTP/2 connections to
     * servers are never coalesced, since one name's settings may not be another's.
     */
    private static final ClassValue<Boolean> CONFIGURES_SERVER_SOCKETS = new ClassValue<>() {
        @Override
        protected Boolean computeValue(Class<?> type) {
            try {
                return type.getMethod("configureServerSocket", SSLSocket.class).getDeclaringClass() != MitmManager.class
                        || type.getMethod("configureServerSocket", SSLSocket.class, FlowContext.class)
                                .getDeclaringClass() != MitmManager.class;
            } catch (NoSuchMethodException e) {
                return true;
            }
        }
    };

    /** State of the request/response exchange in progress. */
    private static final class Exchange {
        /** The client side: where the request body comes from and the response goes. */
        final ClientChannel channel;
        /** The record of this exchange (timings, upstream status), which flow contexts show. */
        final ClientFlowContext flow;
        /** The settings the exchange goes by, whatever is in use since. */
        final LiveSettings live;
        /** The protocol policy of the client's protocol ({@link org.microproxy.ProtocolPolicy}). */
        final EffectivePolicy policy;
        /** Starts the exchange's log lines: {@code [conn <id>] }, or {@code [conn <id> stream <s>] }. */
        final String log;
        HttpRequest request;
        /**
         * The request-target as the filters got it: as the client sent it, or, in reverse mode, made
         * origin-form ({@link #reverseProxyTarget}).
         */
        String originalUri;
        /** A reverse proxy's request's {@code Host} as the filters got it. */
        String filtersHost;
        /** The scheme of the URL the filters saw for it: https when the client's connection is TLS. */
        String filtersScheme;
        /** What the flow asks for {@link FlowContext#sharedCacheUrl} while the exchange lasts. */
        java.util.function.Function<HttpRequest, String> cacheUrls;
        /** The server the request was sent to ({@link #reachedAuthority}), once its filters have run. */
        volatile String goesTo;
        /** Where it went, and whether its request named that server, for its record. */
        String recordServer;
        boolean recordVerified;
        /** What the flow asks where a request goes while the exchange lasts. */
        ClientFlowContext.Reached reached;
        /**
         * The authority of the reverse proxy's upstream, when the request goes there: what its target
         * names to an HTTP chained proxy, whatever the {@code Host} says. Null for other requests.
         */
        String upstreamAuthority;
        /**
         * The request body, as the client sends it (after the pieces read ahead for the retry
         * policy, if it turned out too large to send again: {@link Retries#readAhead}; a relay's
         * kept to go again: {@link ReplayableBody}).
         */
        MessageBody body;
        final boolean clientKeepAlive;
        HttpFilters filters = NOOP;
        /** Volatile for the {@code max_stream_duration} timer's thread ({@code durationExpired}). */
        volatile boolean responseStarted;
        /** The bytes taken for the pieces of the response's body that were read ahead and have not gone out yet. */
        long heldAhead;
        /** The request body will never be read (server answered before 100-continue or mid-upload). */
        boolean bodyAbandoned;
        /** Whose turn it is as the current attempt relays the body; null while it does not, or did not have to wait for any. */
        volatile UploadTurns turns;
        /** When the current attempt sent the server the request's head ({@link System#nanoTime()}). */
        long headSent;
        /** The server stopped reading the request, all of which the proxy had: its connection has no further one. */
        boolean serverStalled;
        /** The request-body pump running for a full-duplex exchange, or null. */
        RequestPump pump;
        /** The server side of the connection attempt in progress, once known. */
        FullFlowContext attempt;
        /**
         * The exchange's streams that each chained HTTP/2 proxy left unprocessed (GOAWAY, {@code
         * REFUSED_STREAM}); null until one did.
         */
        Map<String, Integer> unprocessedStreams;
        /**
         * How many times a chained HTTP/2 proxy's stream that it left unprocessed was sent again:
         * these are failovers between proxies, apart from the few retries a stale connection gets.
         */
        int unprocessedFailovers;
        /** How many reloads it went along with that took its server away ({@link #followsReload}). */
        int followed;
        /** How often it was not sent on a connection it had, for such a reload. */
        int turnedBack;
        /** How many chained proxies the exchange's first route offered: what bounds its {@link #unprocessedFailovers}. */
        int candidatesOffered;
        /**
         * What each chained proxy object offered to the exchange is counted under ({@link
         * #unprocessedKey}), given when it was first offered; null before.
         */
        java.util.IdentityHashMap<ChainedProxy, String> proxyKeys;
        /** The routes offered whose candidates have no keys yet, in the order offered: given them when one is needed. */
        List<List<ChainedProxy>> unkeyedRoutes;
        /** Filters were told the current attempt's connection failed ({@link #connectionFailed}): told once. */
        boolean connectionFailedTold;
        /** The failure of the last chained proxy {@link #withoutExhausted} found exhausted. */
        ConnectException lastExhausted;
        /**
         * The last chained proxy reported failed for the streams it left unprocessed, not yet handed
         * over from: the connection that takes over is a failover from it, and if none does, the
         * exchange's connection failed ({@link #handOver}).
         */
        ChainedProxy exhaustedFrom;
        /** The proxies (by {@link #unprocessedKey}) whose unprocessed streams ran out, reported failed once each; null before one. */
        java.util.Set<String> exhaustedReported;
        /**
         * The outlier key ({@link ServerConnection#outlierKey}) of the connection to a chained HTTP/2
         * proxy the attempt's stream was taken on, as it was made: another spelling of the proxy,
         * maybe. Null before one, and from the start of each attempt.
         */
        String attemptOutlierKey;
        /**
         * The attempt's chained proxy has let it in (TCP, TLS, a SOCKS login) and has been told of the
         * server: what fails from then on may be the server's doing ({@link #failedBeyond}).
         */
        boolean proxyReached;
        /** The attempt's chained proxy has opened the tunnel ({@link #tunnelOpened}): nothing that fails from then on is its. */
        boolean tunnelStands;
        /** The response was written in full ({@link HttpFilters#proxyToClientResponseSent} called). */
        volatile boolean completed;
        /**
         * The server connection that {@link #releaseBeforeEnd} made reusable once the response on it
         * had been read: another exchange may own it now, so this one must not close it.
         */
        ServerConnection releasedServer;
        /** {@link HttpFilters#exchangeEnded} has been called. */
        boolean ended;
        /** The connect timeout for this exchange, once asked; -1 before. */
        int connectTimeoutMillis = -1;
        /** The backend a relay's user request goes to, down one of its agents' tunnels; null otherwise. */
        String tunnelBackend;
        /** Where a request that reverse proxy routes sent to a cluster goes ({@link #proxyToCluster}); null otherwise. */
        ClusterTarget clusterTarget;
        /** Whether the proxy gave the request its cluster endpoint's {@code Host} (the client sent none to keep). */
        boolean clusterHostSupplied;
        /** Whether the authenticator decided this HTTP/2 or HTTP/3 stream's request itself ({@link #authenticateStream}). */
        boolean streamAuthenticated;
        /** The user the authenticator accepted the stream's request as, when {@link #streamAuthenticated}; may be null. */
        String streamUser;
        /** The upstream TLS handshake timeout for this exchange, once asked; null before. */
        java.time.Duration tlsHandshakeTimeout;
        /** Whether TLS connections made for the exchange offer HTTP/2 (ALPN {@code h2}). */
        boolean offerHttp2;
        /** The request goes to the server over TLS: its Alt-Svc may teach the proxy HTTP/3 ({@link Http3Origins}). */
        boolean upstreamTls;
        /** The client sent {@code TE: trailers} (a hop-by-hop field, removed before the request goes on). */
        boolean trailersAccepted;
        /**
         * Server TLS for this exchange's CONNECT waits for the client's ClientHello: connect now
         * (TCP, and through chained proxies), and run the handshake later ({@link #startServerTls}).
         */
        boolean deferServerTls;
        /** This exchange's server handshake runs eagerly because a policy or its filters said so explicitly. */
        boolean explicitEagerServerTls;
        /**
         * The server handshake mode of this {@code CONNECT}, while it is intercepted ({@link
         * FlowRecord#serverHandshake()}); null when it is not.
         */
        MitmServerHandshake serverHandshake;
        /**
         * The proxy made up this CONNECT for a connection that arrived without one (transparent TLS,
         * a {@code tcp://} reverse proxy): nothing is written to the client in HTTP.
         */
        boolean implicit;
        /**
         * The SOCKS version of the client that asked for this made-up CONNECT ({@link #implicit}),
         * which is answered in SOCKS; 0 for none.
         */
        int socks;
        /** Why the SOCKS client's CONNECT failed, for the reply code; null when it did not, or a filter refused it. */
        ProxyFailure socksFailure;
        /**
         * The HTTP/2 key whose connection this exchange claimed to make ({@link Http2Origins}) and
         * reports on only once its deferred server TLS has told what the server speaks.
         */
        Http2Origins.Key http2Claim;
        /**
         * The context of the exchange's latest TLS handshake with a server ({@link #serverTls}),
         * for the connection it made ({@link ServerConnection#tlsContext}).
         */
        SSLContext serverTlsContext;
        /** A filter chose the address of its server. */
        boolean ownAddress;
        /** The server ({@code host:port}) the filters were last asked for a TLS identity for; null before. */
        String tlsIdentityFor;
        /** Their answer for {@link #tlsIdentityFor} ({@link HttpFilters#proxyToServerTlsIdentity}); null for the default. */
        TlsServerIdentity tlsIdentity;
        /** The server ({@code host:port}) the filters were last asked for an address of; null before. */
        String chosenFor;
        /** Where {@link #chosenFor} is reached, if not where its name resolves to ({@link #chosenAddress}); else null. */
        InetSocketAddress chosen;
        /** Extra destination CIDR blocks for this exchange ({@link HttpFilters#destinationAllowance()}). */
        DestinationPolicy.Allowance destinationAllowance = DestinationPolicy.Allowance.NONE;
        /**
         * Key suffix isolating upstream connections opened under {@link #destinationAllowance}, or for a
         * credential bound to addresses; empty when neither.
         */
        String destinationAllowanceKey = "";
        /** The exchange's next TLS handshake with a server sends no SNI: it was rejected ({@link #retryWithoutSni}). */
        boolean omitSni;
        /**
         * The client's ClientHello that this exchange's TLS handshakes with the server mirror (its
         * ALPN protocols, and its SNI for a {@code CONNECT} to an IP address), once read, while
         * a deferred handshake fails over to the next routes ({@link #failOverDeferredTls}).
         */
        ClientHello mirrorHello;
        /** The ALPN protocols the exchange's latest TLS handshake with a server offered; null for none. */
        List<String> offeredAlpn;
        /** The exchange has had a connection to a server, or began to make one: another is for the same request. */
        boolean hadServer;
        /** How many attempts failed before the connect loop's last connection was made. */
        int failedAttempts;
        /**
         * The connect loop is redialling an attempt the server rejected for its name ({@link
         * #redialForTls}): part of that attempt, it does not tell the filters that connecting
         * failed, which the attempt's caller does once.
         */
        boolean redialing;
        /**
         * The session keeps the connection whose deferred TLS handshake is redone ({@code
         * replace}): taken once, before the first replacement, and carried across the redial and
         * the failover, which take the connection out of the session's map as they go.
         */
        boolean deferredKept;
        /**
         * The backoff between the exchange's connection attempts, once an attempt has failed
         * ({@link #retryBackoff}, asked once); null before.
         */
        RetryBackoff backoff;
        /**
         * What is left of the exchange's backoff budget, in nanoseconds, once {@link #backoff} is
         * known: the waits of every pass of the connect loop for the exchange (a deferred
         * handshake's failover is another) draw on it.
         */
        long backoffBudget;
        /** The CONNECT's answer, written, whose completion waits until the session is set up. */
        HttpResponse connectResponse;
        ResponseSource connectSource;
        /**
         * For a {@code CONNECT} forwarded to the intercepted server ({@link #forwardConnect}): the
         * hop through that server, which the client takes for its HTTPS proxy; null otherwise.
         */
        Hop forwarding;
        /** The intercepted proxy's 2xx to a forwarded {@code CONNECT}, once its tunnel is open. */
        HttpResponse tunnelOpened;
        /**
         * The client sent this request in absolute-form inside a session (and no filter pointed
         * it elsewhere): it goes to the session's server, which the client takes for its proxy,
         * as a proxy request, in absolute-form with the client's {@code Proxy-Authorization}, on
         * a connection no other client gets; that proxy's {@code Proxy-Authenticate} comes back.
         */
        boolean proxyForm;
        /** The request goes to the session's target (a {@code CONNECT}'s, a SOCKS one's), whatever its {@code Host} says. */
        boolean pinned;
        /**
         * The routes the manager gave this routing attempt for the tunnels to the outermost hop's
         * proxy ({@link #hopAskedFor}; null for none): asked once, by whatever needed them first
         * ({@link ClientConnection#hopRoute}).
         */
        List<ChainedProxy> hopRoute;
        /** The outermost hop's proxy {@link #hopRoute} was asked for; null before. */
        String hopAskedFor;
        /**
         * Whether this routing attempt asked the manager for its routes ({@link #lookup}), to {@link
         * #lookedFor}: it asks once, whatever needs them ({@link ClientConnection#lookupFor}).
         */
        boolean looked;
        /** What that ask gave (null for none). */
        List<ChainedProxy> lookup;
        /** The server that ask was for. */
        String lookedFor;
        /**
         * A pinned plain session's request: it is routed as the session's {@code CONNECT} was, by
         * its target, whatever its {@code Host} says ({@link #routeFor}).
         */
        boolean pinnedPlain;
        /** The routes the request's last attempt took, which outlier detection judges an ejection on; null before. */
        List<ChainedProxy> routeGiven;
        /** The group outlier detection counts {@link #routeGiven}'s chained proxies in, made as they are given. */
        OutlierDetector.RouteGroup outlierGroup;
        /** Outlier detection asked the manager for routes the exchange was never given ({@link #routeAsked}). */
        boolean routeAskedDone;
        /** What that one ask gave (null for none). */
        List<ChainedProxy> routeAsked;
        /**
         * The route of {@link #routeGiven} that {@link #routeMatchedOn}, a connection at hand, was
         * taken for, by what its proxy was when the connection was made; null if none.
         */
        ChainedProxy routeMatched;
        ServerConnection routeMatchedOn;
        /** The {@code Set-Cookie} the server's response gets for a cookie a hash policy made ({@link RequestHash}); null for none. */
        String hashCookie;
        /** The JSON Web Tokens the request arrived with ({@link JwtAuthentication}); null where none are looked for. */
        JwtAuthentication.Tokens tokens;
        /** The rule for them that the request has met ({@link ClientConnection#authorize}); null before one was looked at. */
        volatile org.microproxy.ReverseRoutes.JwtRule jwtRule;
        /** What the rule of the route it arrived on was asked about, and that rule: asked again when the settings change. */
        volatile Arrived arrived;

        /** @param identity whom the rule found it to be from; null for no one */
        private record Arrived(HttpRequest request, org.microproxy.ReverseRoutes.JwtRule rule,
                org.microproxy.VerifiedIdentity identity) {}
        /** The scheme a reverse proxy's client used ({@link ClientConnection#clientScheme}), for its routes; null without routes. */
        String clientScheme;
        /** Whether that scheme is {@code https}, with routes or without: a cookie for the client is {@code Secure} then. */
        boolean clientHttps;
        /** The route that sent the request to its cluster, while it is there, for what it changes in the response. */
        org.microproxy.ReverseRoutes.Route routed;
        /** Whether the request keeps the {@code Host} it has, the client's or the route's, whichever endpoint it goes to. */
        boolean keepsHost;
        /** A relay's request's hash by its backend's policies, which picks the agent its streams go to. */
        RequestHash tunnelHash = RequestHash.NONE;
        /** What the access log calls this exchange, or the tunnel or flow it opens. */
        FlowRecord.Kind kind;
        /** The request as the client sent it, for the access log; null without trackers. */
        HttpRequest logRequest;
        /** The response the client got, and where it came from, once sent. */
        HttpResponse sentResponse;
        ResponseSource sentSource;
        /** The response's trailers, once relayed; null if none. */
        HttpHeaders sentTrailers;
        /** The access-log record waits for the end of a tunnel that outlives the exchange's filters. */
        boolean deferRecord;
        /** The access-log record has been written, and the exchange counted as over in the stats. */
        boolean recorded;
        /** The stats count it as a request in progress ({@code downstream_rq_active}). */
        boolean counted;
        /** The exchange's distributed trace ({@link FlowTracer}); {@link FlowTrace#NONE} without a tracer. */
        FlowTrace trace = FlowTrace.NONE;
        /** The trace has been told of an attempt to reach the server that has not ended yet. */
        boolean attemptTraced;
        /**
         * The circuit breaker slots the exchange holds while it waits for a connection, and while
         * its request is in progress, charged to the upstream it is trying (they follow it when it
         * fails over: {@link #chargeUpstream}); released as it goes, and in any case when it ends
         * ({@link #releaseUpstreamSlots}).
         */
        UpstreamCircuitBreakers.Slot pendingSlot;
        UpstreamCircuitBreakers.Slot requestSlot;
        /**
         * Whether the last charge was refused by its routed cluster's breaker as a whole ({@link
         * #chargeUpstream}): no other upstream would be admitted.
         */
        boolean clusterFull;
        /**
         * The {@code max_retries} slot of the retry in progress ({@link
         * UpstreamCircuitBreakers#tryAcquireRetry}), held from the retry's decision until its attempt
         * has an outcome (its final response head, an interim response relayed to the client, or a
         * failure), or the exchange's end.
         */
        UpstreamCircuitBreakers.Slot retrySlot;
        /**
         * The retry policy for this exchange: its filters' ({@link HttpFilters#retryPolicy()}), else
         * its route's ({@link #routeSettings}), else the server's; null for none. Resolved once the
         * filters are made ({@link #retryPolicy}), and again once the request is routed.
         */
        org.microproxy.RetryPolicy retryPolicy;
        /** Whether the filters chose the retry policy, which no route's replaces. */
        boolean ownRetryPolicy;
        /** Whether the filters chose the duration limit, which no route's replaces. */
        boolean ownMaxDuration;
        /** The server it has waited for an HTTP/3 stream of in vain ({@link #http3Stream}): it goes there over TCP from now on. */
        String waitedForHttp3;
        /** The route the request takes as it comes ({@link RouteTable#early}), before its filters: null for none. */
        org.microproxy.ReverseRoutes.Route earlyRoute;
        /** Whether the routes would refuse the request as it comes ({@link RouteTable#early}): its body is not read ahead for replay. */
        boolean earlyRefused;
        /**
         * The request's framing fields ({@link RouteFraming}) as the client sent them and as the
         * body's read ahead left them; null when the read ahead changed none.
         */
        RouteFraming framing;
        /** The retry policy's state for this exchange ({@link Retries#forRequest}); null when no policy applies to it. */
        Retries retries;
        /** The interim responses that came from servers. */
        final InterimResponses interims = new InterimResponses();
        /** An interim ({@code 1xx}) response has been relayed to the client: no retry may follow it. */
        boolean interimRelayed;
        /** One of them was not a {@code 100}, which says nothing of the answer: see {@link #resendable}. */
        boolean hintRelayed;
        /**
         * Whether the request, as this attempt wrote it, may go again: by itself ({@link #resendable}), and
         * by the retry policy. (Filters and chained proxies may change its method before the write, or after.)
         */
        boolean wroteIdempotent;
        boolean wroteRetriable;
        /** When the attempt in progress runs out of its per-try timeout ({@link System#nanoTime()}); 0 for none. */
        long perTryDeadline;
        /** When {@code max_stream_duration} counts from ({@link System#nanoTime()}): the request's start. */
        long durationStart;
        /** The {@code max_stream_duration} timer ({@link ExchangeDeadlines}) while armed; null otherwise. */
        java.util.concurrent.ScheduledFuture<?> durationTimer;
        /** What the last attempt did to the request for its chained proxy; null if it had none. */
        HopChanges hopChanges;

        /** The request is about to go again, and not necessarily the same way ({@link HopChanges}). */
        void undoHopChanges() {
            HopChanges changes = hopChanges;
            hopChanges = null;
            if (changes != null) changes.undo(request);
        }

        /** Which arming of the timer is current: one replaced by re-arming no longer acts. Guarded by {@link #durationLock}. */
        int durationArming;
        /**
         * {@code max_stream_duration} expired: the timer aborted what the exchange waited on (the
         * server connection in use, or, once the response had started, the client's stream), and
         * the exchange's thread ends it ({@code durationReached}). Set under {@link #durationLock}.
         */
        volatile boolean durationExceeded;
        /** The limit armed, in nanoseconds from {@link #durationStart}; 0 for none. Guarded by {@link #durationLock}. */
        long durationNanos;
        /** Its thread makes a connection to the end, whatever the limit ({@link #connecting}), which holds again after. */
        volatile boolean connectingToTheEnd;
        /** The last attempt was made so and failed: the upstream's failure, not the limit's doing. */
        boolean failedToTheEnd;
        /** The last attempt got as far as the server, or its chained proxy, before the limit. */
        boolean attemptBegun;
        /** What a connection is being made for that other clients may share: it goes on if this one leaves. Null for none. */
        Http2Origins connectingForOthers;
        /** The HTTP/2 connection to a server that the exchange claimed to make, while it does; null for none. */
        Making making;
        /** The exchange's thread has ended it for {@link #durationExceeded}: counted, flagged, answered. */
        boolean durationHandled;
        /**
         * The timer may no longer act: the response was written in full, or the exchange ended.
         * Guarded by {@link #durationLock}.
         */
        boolean durationDisarmed;
        /**
         * The server connection the exchange sends on, which an expiring timer closes; null when
         * none, or once the exchange gave it back. Guarded by {@link #durationLock}.
         */
        ServerConnection durationUpstream;
        /** What the client logged in with, for {@code live}'s authenticator to be asked again; null for nothing. */
        volatile String loginWith;
        /** The authenticator that confirmed its login after a change; null for {@code live}'s. */
        volatile org.microproxy.ProxyAuthenticator loginBy;
        /** Whom it logged in as; null for nobody. */
        volatile String loggedInAs;
        /** The server the exchange has been let through to; null before. */
        volatile Admitted admitted;
        /** Where a group's request is, for whoever looks whether it may be there still; null if it has been nowhere. */
        volatile GroupConnections.Places places;
        /** What is open to it: closed as the exchange ends for a change of settings. */
        volatile AutoCloseable opened;
        volatile boolean admittedUdp;
        /** It goes on after its response: a tunnel, or another protocol. */
        volatile boolean lasts;
        /** The settings changed, and do not allow it any more. */
        volatile boolean disallowed;
        /** What its thread waits for. */
        volatile ClientWaits waits;
        /** It is {@link #held} no more: see {@link #endUnlessOver}. */
        volatile boolean over;

        /**
         * Whether its client's stream is over, or is about to be, as the settings do not allow it any more ({@link #end}):
         * the connection to its server, which goes first then, has not failed.
         */
        boolean cancelled() {
            return disallowed || channel.cancelled();
        }
        /** Its entry in {@link DefaultHttpProxyServer#held}. */
        DefaultHttpProxyServer.Held held;

        /** Orders the {@code max_stream_duration} timer's action against the exchange's own steps. */
        final java.util.concurrent.locks.ReentrantLock durationLock = new java.util.concurrent.locks.ReentrantLock();

        Exchange(ClientChannel channel, HttpRequest request, MessageBody body, boolean clientKeepAlive,
                LiveSettings live) {
            this.channel = channel;
            this.flow = channel.flowContext();
            this.live = live;
            this.policy = live.policy(flow.getHttpVersion().majorVersion());
            this.log = channel.logPrefix();
            this.request = request;
            this.originalUri = request.uri();
            this.body = body;
            this.clientKeepAlive = clientKeepAlive;
        }

        /** Who sent it, where the clients of groups log in; null elsewhere. */
        GroupLogin groupLogin;

        /** Whether it has been judged by who its client is: before that there is nothing to judge again. */
        boolean loginJudged() {
            return loggedInAs != null || loginWith != null || admitted != null;
        }

        /** Its body if it is decompressed, to release the decoders at the end; else null. */
        DecompressedBody decompressed;

        boolean bodyUnread() {
            return !(request instanceof FullHttpRequest) && body.hasBody() && !body.isDone();
        }

        /**
         * The response starts now, so an expiring {@code max_stream_duration} timer resets it.
         * Returns false if the timer expired before, with nothing to reset: what comes after that
         * is its {@code 408}, as this response would be under no limit any more.
         */
        boolean startResponse() {
            ServerConnection taken = null;
            durationLock.lock();
            try {
                taken = elapsed();
                if (durationExceeded && !durationHandled) return false;
                responseStarted = true;
                return true;
            } finally {
                durationLock.unlock();
                if (taken != null) closeAtLimit(taken);
            }
        }

        /**
         * Whether the {@code max_stream_duration} is over: the timer expired, or the time is up and the
         * timer has yet to run. Asked before anything else is made of a failure or timeout, so one
         * exchange is never counted under two.
         */
        /**
         * How long the exchange's duration limit leaves it, in nanoseconds: {@link Long#MAX_VALUE}
         * without one, or once its response has started.
         */
        long durationLeft() {
            return connectingToTheEnd ? Long.MAX_VALUE : limitLeft();
        }

        /** {@link #durationLeft}, also while a connection is made to the end. */
        long limitLeft() {
            durationLock.lock();
            try {
                if (durationNanos <= 0 || durationDisarmed || responseStarted) return Long.MAX_VALUE;
                return Math.max(0, durationNanos - (System.nanoTime() - durationStart));
            } finally {
                durationLock.unlock();
            }
        }

        /**
         * {@code millis}, the timeout of a wait before the exchange has its server connection (0 for
         * none), or what the duration limit leaves the exchange if that is sooner: rounded up, so
         * that the limit has come once the wait is over.
         */
        int within(int millis) {
            long left = durationLeft();
            if (left == Long.MAX_VALUE) return millis;
            long most = TimeUnit.NANOSECONDS.toMillis(left) + 1;
            return millis > 0 && millis <= most ? millis : (int) Math.min(most, Integer.MAX_VALUE);
        }

        boolean durationUp() {
            if (connectingToTheEnd) return false;
            ServerConnection taken = null;
            durationLock.lock();
            try {
                taken = elapsed();
                return durationExceeded;
            } finally {
                durationLock.unlock();
                if (taken != null) closeAtLimit(taken);
            }
        }

        /**
         * Under {@link #durationLock}: if the time is up and the timer has yet to run, does what it would
         * before the response starts. Returns the server connection it takes from the exchange, to close.
         */
        private ServerConnection elapsed() {
            if (durationExceeded || durationDisarmed || durationNanos <= 0 || responseStarted
                    || System.nanoTime() - durationStart < durationNanos) {
                return null;
            }
            durationExceeded = true;
            ServerConnection taken = durationUpstream;
            durationUpstream = null;
            return taken;
        }

        /**
         * The exchange now sends on {@code conn}, which its {@code max_stream_duration} timer
         * closes if it expires. Returns false if it has expired already: {@code conn} must not be used.
         */
        boolean durationUpstream(ServerConnection conn) {
            ServerConnection taken = null;
            durationLock.lock();
            try {
                taken = elapsed();
                if (durationExceeded) return false;
                durationUpstream = conn;
                return true;
            } finally {
                durationLock.unlock();
                if (taken != null) closeAtLimit(taken);
            }
        }

        /**
         * The exchange is done with {@code conn}. Returns false if its {@code max_stream_duration}
         * timer took (and closed) it meanwhile: it must not be reused.
         */
        boolean durationUpstreamDone(ServerConnection conn) {
            durationLock.lock();
            try {
                if (durationUpstream == conn) {
                    durationUpstream = null;
                    return true;
                }
                return !durationExceeded;
            } finally {
                durationLock.unlock();
            }
        }

        /** Stops the {@code max_stream_duration} timer for good: the response is complete, or the exchange over. */
        void disarmDuration() {
            durationLock.lock();
            try {
                durationDisarmed = true;
                durationUpstream = null;
            } finally {
                durationLock.unlock();
            }
            java.util.concurrent.ScheduledFuture<?> timer = durationTimer;
            if (timer != null) {
                durationTimer = null;
                timer.cancel(false);
            }
        }

        /**
         * A {@code CONNECT} is answered now, which ends its limit: what comes after is the tunnel's.
         * Returns false if the limit was up before: the answer is its {@code 408} then.
         */
        boolean answerConnect() {
            ServerConnection taken = null;
            durationLock.lock();
            try {
                taken = elapsed();
                if (durationExceeded && !durationHandled) return false;
                disarmDuration();
                return true;
            } finally {
                durationLock.unlock();
                if (taken != null) closeAtLimit(taken);
            }
        }

        /** Whether the request can be sent again, its body (if any) with it: kept whole so far. */
        boolean bodyReplayable() {
            return request instanceof FullHttpRequest || !body.hasBody()
                    || body instanceof ReplayableBody kept && kept.replayable();
        }

        /**
         * How many of the exchange's streams the chained HTTP/2 proxy {@code key} ({@link
         * #unprocessedKey}) left unprocessed: counted by what the proxy is, not by its object, so that
         * a manager that gives a new object for it at each call still moves on to the next proxy.
         */
        int unprocessedStreams(String key) {
            return unprocessedStreams == null ? 0 : unprocessedStreams.getOrDefault(key, 0);
        }

        /** The chained proxy {@code key} left one of the exchange's streams unprocessed: it may be sent again. */
        void unprocessedStream(String key) {
            if (unprocessedStreams == null) unprocessedStreams = new java.util.HashMap<>();
            unprocessedStreams.merge(key, 1, Integer::sum);
        }

        /**
         * The server address resolved ahead of connecting (LittleProxy compatibility, or to check
         * whether an HTTP/2 connection may be coalesced), or why resolving it failed.
         */
        private String preResolvedFor;
        private HappyEyeballs.Addresses preResolved;
        private UnknownHostException preResolveFailure;

        void preResolve(String hostAndPort, HappyEyeballs.Addresses address) {
            preResolvedFor = hostAndPort;
            preResolved = address;
            preResolveFailure = null;
        }

        /** Resolving {@code hostAndPort} ahead failed: connecting fails the same way, without resolving it again. */
        void preResolveFailed(String hostAndPort, UnknownHostException failure) {
            preResolvedFor = hostAndPort;
            preResolved = null;
            preResolveFailure = failure;
        }

        /**
         * Forgets where the exchange goes: the filters are asked again, and what was resolved ahead for
         * their former answer (or why that failed) is used no more.
         */
        void chooseAgain() {
            chosenFor = null;
            chosen = null;
            preResolvedFor = null;
            preResolved = null;
            preResolveFailure = null;
        }

        /** The address resolved ahead for {@code hostAndPort}, left for connecting; null if none. */
        HappyEyeballs.Addresses peekPreResolved(String hostAndPort) {
            return hostAndPort.equals(preResolvedFor) ? preResolved : null;
        }

        /**
         * The address resolved ahead for {@code hostAndPort}, once; null if none.
         *
         * @throws UnknownHostException if resolving it ahead failed
         */
        HappyEyeballs.Addresses takePreResolved(String hostAndPort) throws UnknownHostException {
            boolean match = hostAndPort.equals(preResolvedFor);
            HappyEyeballs.Addresses address = match ? preResolved : null;
            UnknownHostException failure = match ? preResolveFailure : null;
            preResolved = null;
            preResolvedFor = null;
            preResolveFailure = null;
            if (failure != null) throw failure;
            return address;
        }
    }

    /**
     * The way to a server through the server of a session that the client takes for its proxy
     * ({@link #forwardConnect}): the client sent a {@code CONNECT} inside the session with {@link
     * #proxy} (an intercepted TLS session with an HTTPS proxy, or a plain HTTP session with an HTTP
     * proxy), which the proxy forwarded there. What the tunnel it opened carries is served as in a
     * tunnel this proxy opens, and every connection to the server it reaches is a tunnel the same
     * way, each opened with the client's {@code CONNECT} fields ({@code Proxy-Authorization} among
     * them).
     */
    private static final class Hop {
        private static final AtomicLong IDS = new AtomicLong();

        /** Keeps HTTP/2 connections through this hop apart from all others. */
        final long id = IDS.incrementAndGet();
        /** The session's server ({@code host:port}) that opens the tunnels. */
        final String proxy;
        /** Whether {@link #proxy} is reached over TLS (an HTTPS proxy), else over plain TCP. */
        final boolean tls;
        /** How {@link #proxy} itself is reached: through another hop, or null for the usual routes. */
        final Hop parent;
        /** The address {@link #proxy}'s session has for it ({@link #sessionAddress}). */
        final InetSocketAddress proxyAddress;
        /**
         * The {@code CONNECT} as it was forwarded, but for what was done to it for the chained proxy
         * it went through: the fields every tunnel is opened with, whatever its way.
         */
        private volatile HttpRequest connect;
        /** The proxy, as the flow contexts of server connections through it name it. */
        final ChainedProxy chained;
        /** The client connection whose session runs through this hop: it closes the hop's HTTP/2 connections. */
        volatile ClientConnection consumer;

        Hop(String proxy, InetSocketAddress proxyAddress, boolean tls, Hop parent, HttpRequest connect) {
            this.proxy = proxy;
            this.proxyAddress = proxyAddress;
            this.tls = tls;
            this.parent = parent;
            this.connect = copy(connect);
            HostAndPort address = HostAndPort.parse(proxy, tls ? 443 : 80);
            this.chained = new InterceptedProxy(InetSocketAddress.createUnresolved(address.host(), address.port()), tls);
        }

        /** How connections to {@link #proxy} are made, and keyed. */
        Mode mode() {
            return tls ? Mode.TLS : Mode.PLAIN;
        }

        /** The proxy accepted {@code connect}, sent with {@code changes} (null for none). */
        void opened(HttpRequest connect, HopChanges changes) {
            HttpRequest kept = copy(connect);
            if (changes != null) changes.undo(kept);
            this.connect = kept;
        }

        /** The {@code CONNECT} for a tunnel to {@code target}. */
        HttpRequest connectTo(String target) {
            HttpRequest request = copy(connect);
            request.setUri(target);
            request.headers().set(HttpHeaderNames.HOST, target);
            return request;
        }
    }

    /**
     * A session's server that the client takes for its proxy (HTTPS when {@code tls}), as the
     * chained proxy of the server connections made through it ({@link
     * FullFlowContext#getChainedProxy()}).
     */
    private record InterceptedProxy(InetSocketAddress address, boolean tls) implements ChainedProxy {
        @Override
        public InetSocketAddress getChainedProxyAddress() {
            return address;
        }

        @Override
        public boolean requiresEncryption() {
            return tls;
        }
    }

    private final DefaultHttpProxyServer server;
    final Socket rawSocket;
    private final long id = IDS.incrementAndGet();
    /**
     * The client connection whose HTTP/2 connections to servers this one's requests share: itself,
     * or for the TLS session of an intercepted {@code CONNECT} stream ({@link #interceptStream}),
     * the client connection the stream belongs to (the outermost one, when such sessions nest).
     */
    private final ClientConnection owner;
    private final ClientDetails clientDetails = new ClientDetails();
    private final ClientFlowContext flowContext;
    /** Starts every log line about this connection: {@code [conn <id>] }, with the group once it is one's ({@link #bind}). */
    private String logPrefix = "[conn " + id + "] ";
    /** Whose this connection is, with {@link DefaultHttpProxyServer#groupConnections}: set once, before the client is told anything but to log in. */
    private volatile GroupConnections.Binding group;
    final Map<String, ServerConnection> serverConnections = new ConcurrentHashMap<>();
    /**
     * The server connections of an HTTP/2 session's streams, which run concurrently and so never
     * share one; null until the client speaks HTTP/2.
     */
    private volatile StreamServerConnections streamConnections;
    /** The HTTP/2 connection this client switched to, once it has. */
    volatile Http2Connection http2;
    /** For an agent's tunnel ({@link #keepTunnelAlive}): when to PING the relay, and to give up on it; 0 for never. */
    private volatile long tunnelKeepaliveNanos;
    private volatile long tunnelPingAckNanos;
    /** Whether this connection is an agent's tunnel to its relay ({@link #keepTunnelAlive}). */
    private volatile boolean agentTunnel;
    /** For an agent's tunnel ({@link #limitTunnelStreams}): the stream limit to advertise; -1 for the options'. */
    private volatile int tunnelStreamLimit = -1;
    /** Serializes {@link #applyTunnelStreamLimit}, so the last call sends the latest limit. */
    final ReentrantLock tunnelStreamLimitLock = new ReentrantLock();
    /** Whether the thread that sends {@link #tunnelStreamLimit} runs: one at most. */
    final AtomicBoolean tunnelStreamLimitSending = new AtomicBoolean();
    /** For an agent's tunnel ({@link #agentTunnelName(String)}): its name on the flows of its requests; null otherwise. */
    private volatile String agentTunnelName;
    /**
     * For an agent's tunnel ({@link #agentTcp(TunnelTcp)}): the TCP its relay's {@code CONNECT}
     * streams may reach; null for any other connection, which a reverse proxy refuses {@code
     * CONNECT} on.
     */
    private volatile TunnelTcp agentTcp;
    /** The HTTP/3 connection this client is, for a client of the HTTP/3 listener; else null. */
    volatile Http3Connection http3;
    /** Whether this client may have HTTP/2 connections to servers of its own ({@link #http2Owner}). */
    private volatile boolean ownsHttp2Connections;

    /** The client connection's transport; every client byte goes through it. */
    final Http1ClientChannel http1;
    private volatile SSLSession sslSession;
    private volatile ProxyProtocol.Header proxyHeader;
    volatile boolean idle = true;
    private volatile boolean closed;
    /**
     * The connection is with a relay's tunnels ({@link #tunnelUpgrade}), which close its socket if
     * they do not take it: closing this leaves the socket open.
     */
    private volatile boolean handedOff;
    /**
     * Set once the connection has been told to go away: because the proxy drains, or because a
     * lifetime limit retired it ({@link #retire}).
     */
    private final java.util.concurrent.atomic.AtomicBoolean drained = new java.util.concurrent.atomic.AtomicBoolean();

    // Lifetime limits (max_requests_per_connection, max_connection_duration, drain_timeout).
    /** When the connection was made, which its max_connection_duration counts from. */
    private final long createdNanos = System.nanoTime();
    /** Whether its max_connection_duration timer was armed (or found not needed); the connection's thread's. */
    private boolean lifetimeArmed;
    /** The HTTP/1 requests it has carried, while max_requests_per_connection counts them; the connection's thread's. */
    private int http1Requests;
    /** Its max_connection_duration timer, and its drain_timeout timer once that is up; null when none. */
    private volatile java.util.concurrent.ScheduledFuture<?> durationTimer, drainTimer;
    /** Its drain_timeout timer was armed. */
    private final java.util.concurrent.atomic.AtomicBoolean drainTimerArmed = new java.util.concurrent.atomic.AtomicBoolean();

    // Client connection stats (ProxyStats.HttpStats, ListenerStats): only for connections the
    // listeners accepted, not for those of intercepted streams or CONNECT-UDP flows. Touched by
    // the connection's own thread.
    /** When this connection was counted as a client connection ({@link System#nanoTime()}); 0 if it is not one. */
    private long cxStart;
    /** It still counts in {@code downstream_pre_cx_active}: its protocol is not known yet. */
    private boolean preCx;
    /** The listener it counts in, or null for an HTTP/3 connection (which counts in {@code http} stats only). */
    private ProxyStats.ListenerStats cxListener;
    /** The protocols it has been counted as carrying: 1 for HTTP/1, 2 for HTTP/2, 4 for HTTP/3, 8 once its TLS was. */
    private int cxCounted;
    /** The client ended the connection (end of stream before a request): it counts as closed remotely. */
    private boolean clientClosed;

    // Connection-level state the exchange logic reads. HTTP/1 exchanges run one at a time on the
    // connection's thread, so the authentication state is only ever touched by one thread. HTTP/2
    // streams run concurrently: inside an intercepted session they inherit its authentication,
    // and on a forward-proxy connection (h2c, the TLS listener) each authenticates on its own.
    // They only read mitmHostAndPort, which was written before their threads started; the MITM
    // choice is made under mitmLock, since CONNECT streams may ask for it at once.
    private boolean authenticated;
    /** The {@code Proxy-Authorization} of the request that authenticated the connection, to tell another credential's from it. */
    private String authenticatedWith;
    /** Whether a request has been accepted on this connection, and as whom. */
    private boolean accepted;
    private String acceptedUser;
    /**
     * While serving intercepted (MITM) traffic: the CONNECT target that requests go to, unless
     * filters give one an absolute URI of its own ({@link #redirected}).
     */
    private String mitmHostAndPort;
    /**
     * While serving intercepted traffic: the server handshake mode of the {@code CONNECT} that
     * started the session, which the records of its requests carry ({@link
     * FlowRecord#serverHandshake()}).
     */
    private volatile MitmServerHandshake sessionServerHandshake;
    /**
     * Why the server's deferred TLS handshake for the intercepted session failed on every route
     * ({@link #failOverDeferredTls}): the session's first request that needs its server is
     * answered with it, and later ones try the server again. Null otherwise.
     */
    private final AtomicReference<SessionFailure> sessionFailure = new AtomicReference<>();
    /**
     * The MITM manager chosen for this connection ({@link MitmManager#forConnection}), once asked.
     * Guarded by {@link #mitmLock}.
     */
    private MitmManager connectionMitm;
    private boolean mitmChosen;
    private final ReentrantLock mitmLock = new ReentrantLock();
    /**
     * The session after a CONNECT is plain HTTP (the client sent HTTP rather than TLS): its
     * requests go to {@link #mitmHostAndPort} without TLS.
     */
    private boolean plainSession;
    /** The next exchange is a CONNECT the proxy made up ({@link Exchange#implicit}). */
    private boolean implicitConnect;
    /**
     * The client's traffic was redirected to the proxy rather than sent to it: a TLS connection
     * routed by its SNI on a transparent listener, or a flow of the transparent QUIC listener.
     * Written before the session's requests start.
     */
    private volatile boolean transparentSession;
    /**
     * The filters of the {@code CONNECT} made up for a transparent QUIC flow, told when the flow
     * ends ({@link #endTransparentQuic}); null for other clients.
     */
    private volatile HttpFilters quicFilters;
    /** Extra destination CIDR blocks for a transparent QUIC flow, from its made-up {@code CONNECT}'s filters. */
    private volatile DestinationPolicy.Allowance quicDestinationAllowance = DestinationPolicy.Allowance.NONE;
    /** The server of a flow intercepted stream by stream ({@link #connectQuic}). */
    private volatile FullFlowContext quicServerFlow;
    /** The relay of a flow intercepted stream by stream, while it is served; closed with the connection. */
    private volatile QuicSession quicSession;
    /** What was decided for a transparent QUIC flow, and the {@code CONNECT} made up for it; null for other clients. */
    private volatile QuicVerdict quicVerdict;
    private volatile HttpRequest quicConnect;
    /**
     * Where the server of QUIC intercepted inside a CONNECT-UDP flow is: the flow's address, for
     * {@link #mitmHostAndPort} (the SNI's name, when the flow named an IP address); null for others.
     */
    private volatile InetSocketAddress pinnedServer;
    /**
     * The address the filters of the {@code CONNECT} that opened the session chose for {@link
     * #mitmHostAndPort}; null if they chose none.
     */
    private InetSocketAddress sessionAddress;
    /** That CONNECT is a SOCKS client's request ({@link Exchange#socks}): its SOCKS version, 0 for none. */
    private int socksConnect;
    /**
     * How the server is reached when this connection serves a tunnel that the client opened through
     * a session's server, its HTTPS or HTTP proxy ({@link #forwardConnect}): every server
     * connection, for an intercepted session, a plain one or a relay, is a tunnel through that
     * proxy. Null for the usual routes. Written before the client's first bytes are read.
     */
    private volatile Hop via;
    /**
     * The slot this connection holds under the client connection limits ({@link
     * DownstreamConnectionLimits}), when a listener admitted it; null for the connections made up
     * inside another (an intercepted stream has its tunnel's, a CONNECT-UDP flow none) and those
     * the proxy opened itself. Given back once, however many of the paths that end a connection run.
     */
    private volatile DownstreamConnectionLimits.Permit admission;

    ClientConnection(DefaultHttpProxyServer server, Socket socket) {
        this.server = server;
        this.rawSocket = socket;
        this.owner = this;
        this.flowContext = new ClientFlowContext(id, clientDetails::getClientAddress, () -> sslSession, clientDetails);
        this.http1 = new Http1ClientChannel(server, socket, flowContext, logPrefix, this::close);
        http1.headRoom(new HeadRoom(server, this::permit, server.coveredHead()));
    }

    /**
     * The client connection inside an intercepted {@code CONNECT} stream of {@code parent}'s HTTP/2
     * connection: {@code tunnel} is the stream as a socket, over which the client speaks TLS (or
     * whatever its first bytes say). It has the parent's client details, PROXY header and MITM
     * manager, and its requests share the parent's HTTP/2 connections to servers.
     *
     * @param via the hop through the session's server that opened the tunnel, or null if the
     *     proxy's own connection reaches the server
     */
    private ClientConnection(ClientConnection parent, Socket tunnel, Hop via) {
        this.server = parent.server;
        this.rawSocket = tunnel;
        this.owner = parent.owner;
        this.via = via;
        if (via != null) via.consumer = this;
        clientDetails.setClientAddress(parent.clientDetails.getClientAddress());
        clientDetails.setUserName(parent.clientDetails.getUserName());
        this.proxyHeader = parent.proxyHeader;
        this.connectionMitm = parent.mitmManager();
        this.mitmChosen = true;
        this.authenticated = true;
        this.flowContext = new ClientFlowContext(id, clientDetails::getClientAddress, () -> sslSession, clientDetails);
        parent.flowContext.socksVersion().ifPresent(flowContext::socksVersion);
        copyAddresses(parent);
        this.http1 = new Http1ClientChannel(server, tunnel, flowContext, logPrefix, this::close);
        http1.headRoom(new HeadRoom(server, this::permit, server.coveredHead()));
    }

    /**
     * The client connection of a QUIC connection to the HTTP/3 listener ({@link #serveHttp3}),
     * whose streams run the exchange logic ({@link #handleStream}) concurrently. It has no socket:
     * its HTTP/1 channel is never attached, and stays unused.
     */
    ClientConnection(DefaultHttpProxyServer server, InetSocketAddress clientAddress) {
        this.server = server;
        this.rawSocket = new Socket();
        this.owner = this;
        clientDetails.setClientAddress(clientAddress);
        this.flowContext = new ClientFlowContext(id, clientDetails::getClientAddress, () -> sslSession, clientDetails);
        this.http1 = new Http1ClientChannel(server, rawSocket, flowContext, logPrefix, this::close);
        http1.headRoom(new HeadRoom(server, this::permit, server.coveredHead()));
    }

    /**
     * The client connection of the QUIC inside one of {@code parent}'s CONNECT-UDP flows ({@link
     * MasqueQuic}), decided on as transparent QUIC is: it has the MASQUE client's address, user and
     * MITM manager, and is authenticated already (the CONNECT-UDP request was); its server is at
     * {@code address}, where the flow went.
     */
    ClientConnection(ClientConnection parent, InetSocketAddress address) {
        this(parent.server, parent.clientDetails.getClientAddress());
        clientDetails.setUserName(parent.clientDetails.getUserName());
        this.proxyHeader = parent.proxyHeader;
        copyAddresses(parent);
        if (server.mitmManager != null) {
            this.connectionMitm = parent.mitmManager();
            this.mitmChosen = true;
        }
        this.authenticated = true;
        this.pinnedServer = address;
    }

    /** The connection is the session that {@code ex}, a CONNECT, opened: its requests are that one's user's, as a filter named it. */
    private void sessionOf(Exchange ex) {
        clientDetails.setUserName(ex.flow.getClientDetails().getUserName());
    }

    /** Gives this session's connection the client of the exchange that opened it: the address a trusted hop gave, and the credential. */
    private void inheritClient(ClientFlowContext opener) {
        // (An HTTP/2 or HTTP/3 stream's user is its own, not the connection's: the opener's.)
        clientDetails.setUserName(opener.getClientDetails().getUserName());
        flowContext.derivedClientAddress(opener.derivedClientAddressOrNull());
        flowContext.principal(opener.principal());
    }

    /**
     * Gives this connection, which runs inside {@code parent}'s (an intercepted stream, a
     * CONNECT-UDP flow), the addresses of {@code parent}'s: its TCP peer, its local address and its
     * PROXY header's destination; and its client's certificate.
     */
    private void copyAddresses(ClientConnection parent) {
        flowContext.directClientAddress(parent.flowContext.directClientAddressOrNull());
        flowContext.localAddress(parent.flowContext.localAddress());
        flowContext.clientCertificate(parent.flowContext.listenerClientCertificate());
        flowContext.proxyProtocolDestination(parent.flowContext.getProxyProtocolDestinationAddress());
    }

    /**
     * Has the connection's place count for whom its address stands for by the settings in use, with all it holds, its tunnels
     * and its connections to servers; one that others share moves with its next request. If that client has no room for it,
     * the connection is told to go away: what is open on it goes on. Agents' connections are not a client's, and stay as they
     * are.
     */
    void judgePlaceAgain() {
        DownstreamConnectionLimits.Permit place = admission;
        if (place == null || !place.isOf(server.downstreamLimits)) return;
        if (place.judgeAgain() == DownstreamConnectionLimits.Permit.Again.BEYOND_ITS_SHARE) beyondItsShare();
    }

    /** A reload made its client one that has no room for what the connection holds: it is told to go away. */
    private void beyondItsShare() {
        LOG.log(Level.DEBUG, logPrefix + "told to go away: its client has more than its share, as the trusted proxies changed");
        // (An HTTP/1 connection says so with its next answer, and closes then.)
        if (markDrained() && (http2 != null || http3 != null)) {
            // (Its GOAWAY may wait for a client that reads nothing: the reload does not.)
            Thread.ofVirtual().name(server.name + "-drain").start(this::stopGracefully);
        }
    }

    /** This connection, accepted by a listener, holds {@code permit}'s slot until it ends ({@link #releaseAdmission}). */
    void admitted(DownstreamConnectionLimits.Permit permit) {
        admission = permit;
        // (Closing may wait for the client.)
        permit.evictable(() -> Thread.ofVirtual().name(server.name + "-evict").start(() -> {
            server.stats.listener().cxEvicted.inc();
            LOG.log(Level.DEBUG, logPrefix + "closing: idle, and its place goes to another client: " + clientDetails.getClientAddress());
            Http2Connection h2 = http2;
            // (An HTTP/2 client is told which of its streams were looked at; no other is waited for.)
            if (h2 != null) h2.stopGracefully();
            else Tls.cut(rawSocket);
            close();
        }));
    }

    /**
     * A request on the connection passed authentication, by the credentials of {@code user} if {@code login}
     * (null if that has no name), or needed none. False if the connection has made room for another's
     * meanwhile and is being closed: the request goes no further ({@link #placeLost}).
     */
    private boolean letIn(Exchange ex, boolean login, Object user) {
        DownstreamConnectionLimits.Permit permit = permit();
        ex.flow.place(permit);
        if (permit != null) {
            if (login) permit.login(user);
            if (ex.flow.letInBy() == null) {
                if (!permit.requestLetIn()) return false;
                ex.flow.letInBy(permit);
            }
        }
        ex.channel.requestAccepted();
        return true;
    }

    /** Who a verified token names ({@link org.microproxy.VerifiedIdentity#id}), for the client connection limits. */
    private record TokensUser(String id) {}

    /** Ends {@code ex} on a connection whose place another has: unprocessed, where the protocol can say so. */
    private boolean placeLost(Exchange ex) {
        ex.flow.setResponseCodeDetails("downstream_connection_limit");
        ex.channel.leaveUnprocessed();
        return false;
    }

    /** The request of {@code flow} is over: the connection does nothing, unless it has another. */
    private void requestEnded(ClientFlowContext flow) {
        DownstreamConnectionLimits.Permit by = flow.letInBy();
        flow.letInBy(null);
        DownstreamConnectionLimits.Permit permit = by != null ? by : permit();
        if (permit != null) permit.requestEnded(by != null);
    }

    /** Gives back the connection's slot under the client connection limits, if it holds one; once. */
    void releaseAdmission() {
        DownstreamConnectionLimits.Permit permit = admission;
        if (permit != null) permit.release();
    }

    /**
     * What the connection's memory is charged to: its own slot, or the one of the connection it runs
     * in; null for a connection that no limit counts (an agent's, or the agent's own to its relay).
     */
    DownstreamConnectionLimits.Permit permit() {
        DownstreamConnectionLimits.Permit own = admission;
        if (own != null) return own;
        return tunnelPlace != null ? tunnelPlace : owner == this ? null : owner.permit();
    }

    /** The place of the tunnel in a stream that this connection runs in, which is its stream's to give back; or null. */
    private volatile DownstreamConnectionLimits.Permit tunnelPlace;

    /** Charges the connection for HTTP/2, before it is served; false when there is no room. */
    private boolean chargeMultiplexed() {
        DownstreamConnectionLimits.Permit permit = permit();
        if (permit == null || permit.takeForConnection(permit.limits().multiplexedBytes())) return true;
        server.overflowed(permit, clientDetails.getClientAddress());
        return false;
    }

    /** The connection's own flow context (not one of its streams'). */
    ClientFlowContext connectionFlowContext() {
        return flowContext;
    }

    boolean isIdle() {
        Http2Connection h2 = http2;
        if (h2 != null) return h2.isIdle();
        Http3Connection h3 = http3;
        return h3 != null ? h3.isIdle() : idle;
    }

    /**
     * Starts a graceful stop: an idle connection is closed now; a busy HTTP/1 connection closes
     * after its exchange in progress, an HTTP/2 connection is sent GOAWAY and closes once its
     * streams have finished.
     */
    void stopGracefully() {
        if (stopsNow()) close();
    }

    /** {@link #stopGracefully} for all of {@code connections}; those to be closed now, together ({@link #closeAll}). */
    static void stopAll(java.util.Collection<ClientConnection> connections) {
        List<ClientConnection> closing = new ArrayList<>();
        ServerConnection.forEachOnItsOwn(connections, c -> {
            if (c.stopsNow()) closing.add(c);
        });
        closeAll(closing);
    }

    /** Starts a graceful stop; true if the connection is idle and to be closed now, by the caller. */
    private boolean stopsNow() {
        Http2Connection h2 = http2;
        Http3Connection h3 = http3;
        if (h2 != null) {
            h2.stopGracefully();
        } else if (h3 != null) {
            h3.stopGracefully();
        } else {
            // (One whose HTTP/3 has not begun is closed too: its client has sent no request that was read.)
            return idle;
        }
        return false;
    }

    /**
     * Makes this connection, an agent's tunnel ({@link TunnelAgent}) that has not started yet,
     * watch its relay: its HTTP/2 connection sends a PING after {@code interval} without a frame
     * from the relay and closes when {@code ackTimeout} more passes without one ({@link
     * Http2Connection#keepalive}). It is then an {@link #agentTunnel}.
     */
    void keepTunnelAlive(java.time.Duration interval, java.time.Duration ackTimeout) {
        tunnelPingAckNanos = ackTimeout.toNanos();
        tunnelKeepaliveNanos = interval.toNanos();
        agentTunnel = true;
    }

    /**
     * Whether this connection is an agent's tunnel to its relay ({@link #keepTunnelAlive}). The
     * limits meant for the agent's own clients leave it alone: the lifetime limits ({@code
     * max_requests_per_connection}, {@code max_connection_duration}) and the overload actions
     * that retire a connection ({@code disable_http_keepalive}) or shorten its idle timeout
     * ({@code reduce_timeouts}). The tunnel is the relay's only way to the agent's backend, as the
     * relay's side of it is ({@link Http2UpstreamConnection#tunnel}): retiring it would leave the
     * relay's users with {@code 503} until the agent dials again.
     */
    boolean agentTunnel() {
        return agentTunnel;
    }

    /**
     * Sets the SETTINGS_MAX_CONCURRENT_STREAMS this connection, an agent's tunnel ({@link
     * TunnelAgent}), advertises: {@code 0} while the agent's backend is unhealthy, the options'
     * value when it is healthy again ({@link Http2Connection#limitStreams}). Called before the
     * tunnel starts, it sets what its preface says; after, a thread of its own sends the limit: the
     * caller waits for no relay. A relay that reads nothing holds up one such thread, which sends
     * the latest limit once it can and ends with the tunnel; if it fails, it closes the tunnel.
     *
     * @param limit 0 to the options' {@link org.microproxy.Http2Options#maxConcurrentStreams()}
     */
    void limitTunnelStreams(int limit) {
        tunnelStreamLimit = limit;
        // (Without HTTP/2 yet, serveHttp2 applies it.)
        if (http2 == null || !tunnelStreamLimitSending.compareAndSet(false, true)) return;
        boolean started = false;
        try {
            Thread.ofVirtual().name(server.name + "-tunnel-limit").start(this::sendTunnelStreamLimit);
            started = true;
        } finally {
            if (!started) tunnelStreamLimitSending.set(false);
        }
    }

    /** Sends the limit, and again if another was set meanwhile, whose caller left it to this thread. */
    private void sendTunnelStreamLimit() {
        int sent;
        do {
            try {
                sent = applyTunnelStreamLimit();
            } catch (RuntimeException | Error e) {
                // (Code of the application's runs in there too: a log handler, or an interceptor that ends in an
                // Error. The relay may not know the limit then, nor would it be told another. The agent
                // dials again, and the new tunnel says it.)
                close();
                throw e;
            } finally {
                tunnelStreamLimitSending.set(false);
            }
        } while (tunnelStreamLimit != sent && tunnelStreamLimitSending.compareAndSet(false, true));
    }

    /** Hands {@link #tunnelStreamLimit} to the HTTP/2 connection, once there is one; returns the limit. */
    private int applyTunnelStreamLimit() {
        // (No monitor: the SETTINGS may wait for a relay that reads nothing.)
        tunnelStreamLimitLock.lock();
        try {
            Http2Connection h2 = http2;
            int limit = tunnelStreamLimit;
            if (h2 != null && limit >= 0) h2.limitStreams(limit);
            return limit;
        } finally {
            tunnelStreamLimitLock.unlock();
        }
    }

    /**
     * Makes this connection, one of an agent's tunnels ({@link TunnelAgent}) that has not started
     * yet, the relay's: its requests come from the relay ({@link TunnelIdentity}), and their flows
     * name the agent's backend and {@code name} ({@link org.microproxy.FlowContext#tunnelAgent()}).
     */
    void agentTunnelName(String name) {
        agentTunnelName = name;
    }

    /**
     * Makes this connection, an agent's tunnel ({@link TunnelAgent}) that has not started yet,
     * take {@code CONNECT} streams from its relay to the TCP {@code tcp} allows ({@link
     * org.microproxy.AgentOptions#tcpPorts()}); others get {@code 403}.
     */
    void agentTcp(TunnelTcp tcp) {
        agentTcp = java.util.Objects.requireNonNull(tcp, "tcp");
    }

    /**
     * Tells the connection to go away because the proxy drains, once: an idle HTTP/1 connection
     * closes now and a busy one after its exchange in progress; an HTTP/2 or HTTP/3 one is sent
     * GOAWAY and closes once its streams have finished.
     */
    void drain() {
        if (markDrained()) stopGracefully();
    }

    /** Marks the connection drained; whether it was not already (then it counts in {@code downstream_cx_drain_close}). */
    private boolean markDrained() {
        if (!drained.compareAndSet(false, true)) return false;
        server.stats.http.cxDrainClose.inc();
        return true;
    }

    /** Why a lifetime limit retires a client connection ({@link #retire}). */
    enum Retirement {
        /** It carried {@code max_requests_per_connection} requests: {@code downstream_cx_max_requests_reached}. */
        MAX_REQUESTS("max_requests_per_connection_reached"),
        /** It lived {@code max_connection_duration}: {@code downstream_cx_max_duration_reached}. */
        MAX_DURATION("max_connection_duration_reached"),
        /**
         * The overload manager's {@code disable_http_keepalive}: {@code
         * downstream_cx_overload_disable_keepalive}. No {@code drain_timeout} follows: what the
         * connection has in progress finishes, as Envoy lets it.
         */
        OVERLOAD("overload"),
        /** So many logins were refused on it ({@link GroupLogin#MOST_REFUSED}): {@code downstream_cx_drain_close}. */
        REFUSED_LOGINS("refused_logins");

        /** The response code details of what {@code drain_timeout} cut off after this retired the connection. */
        final String details;

        Retirement(String details) {
            this.details = details;
        }
    }

    /**
     * Retires the connection for a lifetime limit, as {@link #drain()} does for a drain: an idle
     * HTTP/1 connection closes now and a busy one after its exchange in progress (whose response
     * says {@code Connection: close} when the limit is its request count); an HTTP/2 or HTTP/3
     * one is sent GOAWAY and closes once its streams have finished. It counts under the reason
     * that first told it to go away, once: {@code reason}'s stat, or {@code downstream_cx_drain_close}
     * when the proxy's drain came first.
     *
     * <p>Once retired, for either limit, the connection does not outlive its policy's {@code
     * drain_timeout} either: what is still in progress then is reset (HTTP/2, HTTP/3) or cut off
     * (HTTP/1), with the {@code DT} response flag and {@code reason}'s details, and the connection
     * closes. The first retirement's timer stands.
     */
    void retire(Retirement reason) {
        if (closed) return;
        if (drained.compareAndSet(false, true)) {
            ProxyStats.HttpStats http = server.stats.http;
            (switch (reason) {
                case MAX_REQUESTS -> http.cxMaxRequestsReached;
                case MAX_DURATION -> http.cxMaxDurationReached;
                case OVERLOAD -> http.cxOverloadDisableKeepalive;
                case REFUSED_LOGINS -> http.cxDrainClose;
            }).inc();
            if (LOG.isLoggable(Level.DEBUG)) LOG.log(Level.DEBUG, logPrefix + "retiring the connection: " + reason);
        }
        if (reason != Retirement.OVERLOAD && drainTimerArmed.compareAndSet(false, true)) {
            int version = http2 != null ? 2 : http3 != null ? 3 : 1;
            drainTimer = scheduleLifetime(() -> drainTimedOut(reason), server.live().policy(version).drainTimeout());
            cancelIfClosed();
        }
        if (reason != Retirement.MAX_DURATION && http2 != null) {
            // Http2Connection wrote GOAWAY already (as its last stream came, or takesNoMore), and the connection closes a grace period
            // after its last stream ends: a stream the client sent meanwhile is refused, not met by a
            // connection the graceful stop closed the moment its streams were done. (The graceful
            // stop decides that on a thread of its own, after the stream that reached the limit may
            // already have ended.)
            return;
        }
        stopGracefully();
    }

    /**
     * Whether the connection was told to go away (the proxy's drain, a lifetime limit): an HTTP/2
     * session that starts after that says GOAWAY at once ({@link Http2Connection#serve}).
     */
    boolean goingAway() {
        return drained.get();
    }

    /**
     * Whether the lifetime limits apply: to a connection a listener accepted, not one inside
     * another's stream or flow, nor an agent's tunnel ({@link #agentTunnel}).
     */
    private boolean hasLifetimeLimits() {
        return owner == this && pinnedServer == null && !agentTunnel;
    }

    /** The {@code max_requests_per_connection} of this connection when it speaks HTTP {@code version}; 0 for none. */
    int maxRequestsPerConnection(int version) {
        return hasLifetimeLimits() ? server.live().policy(version).maxRequestsPerConnection() : 0;
    }

    /**
     * Arms the {@code max_connection_duration} timer of a connection that starts serving HTTP
     * {@code version}, once: an intercepted session that turns to HTTP/2 keeps its HTTP/1 timer.
     * The duration counts from when the connection was made. Runs on the connection's thread.
     */
    private void armLifetime(int version) {
        if (lifetimeArmed || !hasLifetimeLimits()) return;
        lifetimeArmed = true;
        java.time.Duration max = server.live().policy(version).maxConnectionDuration();
        if (max.isZero()) return;
        long left = ConnectionLifetimes.nanos(max) - (System.nanoTime() - createdNanos);
        durationTimer = scheduleLifetime(() -> retire(Retirement.MAX_DURATION), java.time.Duration.ofNanos(Math.max(0, left)));
        cancelIfClosed();
    }

    /** Cancels the lifetime tasks of a connection that is closed: whoever closed it may have looked before one was noted. */
    private void cancelIfClosed() {
        if (!closed) return;
        for (java.util.concurrent.ScheduledFuture<?> timer : new java.util.concurrent.ScheduledFuture<?>[] {durationTimer, drainTimer}) {
            if (timer != null) timer.cancel(false);
        }
    }

    /** Schedules a lifetime task ({@link ConnectionLifetimes}). Its caller notes it, and then calls {@link #cancelIfClosed}. */
    private java.util.concurrent.ScheduledFuture<?> scheduleLifetime(Runnable task, java.time.Duration delay) {
        ConnectionLifetimes lifetimes = server.lifetimes;
        java.util.concurrent.ScheduledFuture<?> timer = lifetimes == null ? null : lifetimes.schedule(task, delay);
        Runnable hook = lifetimePlanned;
        if (Tls.TEST_HOOKS && hook != null) hook.run();
        return timer;
    }

    /** Run, with {@link Tls#TEST_HOOKS}, as a lifetime task is planned, and the connection does not know of it yet. */
    static volatile Runnable lifetimePlanned;

    /**
     * The {@code drain_timeout} after {@code reason} retired the connection is up and the
     * connection is still open: what it has in progress ends with {@code DT}, and it closes.
     */
    void drainTimedOut(Retirement reason) {
        if (closed) return;
        Http2Connection h2 = http2;
        Http3Connection h3 = http3;
        LOG.log(Level.DEBUG, logPrefix + "drain_timeout after " + reason + ": closing");
        if (h2 != null) {
            if (h2.drainTimedOut(reason.details)) return; // (its agents' tunnels go on)
        } else if (h3 != null) {
            h3.drainTimedOut(reason.details);
        } else if (!idle) {
            flowContext.addResponseFlag(ResponseFlag.DURATION_TIMEOUT);
            flowContext.defaultResponseCodeDetails(reason.details);
        }
        close();
    }

    /**
     * Closes {@code connections}. What may wait for a client that reads nothing (the frame its HTTP/2
     * writer is at, the close of its TLS) runs for all of them together, for a bounded time; the rest,
     * which calls trackers and chained proxies, runs on the calling thread, one after another. One whose
     * close throws leaves none of the others open: marked, no timer would close them any more. Nor does
     * one that is not closed in time, which is cut.
     */
    static void closeAll(java.util.Collection<ClientConnection> connections) {
        List<ClientConnection> all = List.copyOf(connections);
        ServerConnection.forEachOnItsOwn(all, c -> {
            Http2Connection h2 = c.http2;
            if (h2 != null) h2.endWrites();
        });
        ServerConnection.forEachOnItsOwn(all, c -> ServerConnection.rethrow(c.beginClose()));
        ServerConnection.cutLeft(ServerConnection.forEachTogether(all, c -> ServerConnection.rethrow(c.closeSockets(null))),
                "client connections", c -> {
                    Socket s = c.http1.socket();
                    c.http1.closing();
                    if (!c.handedOff) Tls.cut(s != null ? s : c.rawSocket);
                });
        ServerConnection.forEachOnItsOwn(all, c -> ServerConnection.rethrow(c.finishClose(null)));
    }

    /** Closes the client connection and every server connection it owns. */
    void close() {
        ServerConnection.rethrow(finishClose(closeSockets(beginClose())));
    }

    // (Each step on its own: one that throws leaves neither the socket nor a server connection open.)

    /** Run, with {@link Tls#TEST_HOOKS}, once a connection's close has begun, before its sockets are closed. */
    static volatile Runnable closeBegun;

    /** The first part of {@link #close}: nothing more is served. Returns what its steps threw, or null. */
    private Throwable beginClose() {
        // (First: an exchange that finds the connection closed, or whose reads fail for it, asks who closed it.)
        if (!handedOff) http1.closing();
        Http2Connection over2 = http2;
        if (over2 != null) over2.closingItself();
        Http3Connection over3 = http3;
        if (over3 != null) over3.closingItself();
        closed = true;
        cancelIfClosed();
        Throwable failed = ServerConnection.step(null, () -> {
            Http2Connection h2 = http2;
            if (h2 != null) h2.beginClosed();
        });
        failed = ServerConnection.step(failed, () -> {
            Http3Connection h3 = http3;
            if (h3 != null) h3.closedByProxy();
        });
        failed = ServerConnection.step(failed, () -> {
            QuicSession streams = quicSession;
            if (streams != null) streams.close();
        });
        Runnable hook = closeBegun;
        if (Tls.TEST_HOOKS && hook != null) hook.run();
        return failed;
    }

    /** The second: the sockets, which may wait for the client, for a bounded time. */
    private Throwable closeSockets(Throwable failed) {
        failed = ServerConnection.step(failed, () -> {
            Http2Connection h2 = http2;
            if (h2 != null) h2.awaitWriter();
        });
        if (!handedOff) {
            failed = ServerConnection.step(failed, () -> http1.closeSocket());
            failed = ServerConnection.step(failed, () -> Tls.closeSoon(rawSocket));
        }
        return failed;
    }

    /** The last: the client's server connections. */
    private Throwable finishClose(Throwable failed) {
        releaseFromGroup();
        Tls.TimeLimit time = toLogIn;
        if (time != null) time.keep();
        return ServerConnection.step(failed, this::releaseServerConnections);
    }

    /**
     * The connection is its group's no more, once it is closed and none of its requests goes on: one that makes a connection
     * which others may share does so when its client has left, and a seal is to end that as well.
     */
    private void releaseFromGroup() {
        GroupConnections.Binding its = group;
        java.util.Set<DefaultHttpProxyServer.Held> holds = groupHolds;
        if (its != null && closed && (holds == null || holds.isEmpty())) its.release();
    }

    /** Gives up this client's server connections: idle pooled ones go back to the pool. */
    private void releaseServerConnections() {
        StreamServerConnections streams = streamConnections;
        if (streams != null) streams.releaseAll();
        // HTTP/2 connections to servers that only this client could use.
        if (ownsHttp2Connections && owner == this) server.http2Origins.closeOwnedBy(this);
        // And those through tunnels that this connection's sessions opened.
        for (Hop hop = via; hop != null && hop.consumer == this; hop = hop.parent) {
            if (server.http2Origins != null) server.http2Origins.closeOwnedBy(hop);
        }
        releaseSessionConnections();
    }

    /**
     * Keeps {@code conn} for this client's session under {@code key}: its exchanges may claim it
     * ({@link ServerConnection#claim}), and the client's teardown gives it up.
     */
    private void keep(String key, ServerConnection conn) {
        conn.own(this);
        put(key, conn);
    }

    /**
     * Keeps {@code conn}, the connection a {@code CONNECT} exchange made or leased, for this client
     * under {@code key}, the exchange still having it: the client's teardown closes it rather than
     * pool it until the session takes it over ({@link #sessionTakesOver}) or gives it up ({@link
     * #giveUpKept}).
     */
    private void keepForExchange(String key, ServerConnection conn) {
        conn.ownForExchange(this);
        put(key, conn);
    }

    /** Puts {@code conn} in the session's map; one it displaces there is given up, not leaked. */
    private void put(String key, ServerConnection conn) {
        ServerConnection displaced = serverConnections.put(key, conn);
        if (displaced != null && displaced != conn) StreamServerConnections.giveUp(displaced, this);
    }

    /**
     * The session takes over {@code conn}, which its {@code CONNECT} exchange had: its own
     * exchanges claim it from now on. Closed instead if it is due to be (its age, or the client's
     * teardown gave it up meanwhile).
     */
    private void sessionTakesOver(ServerConnection conn) {
        if (conn == null) return;
        if (conn.finish(this, server.upstreamLimits, false) == ServerConnection.Finish.CLOSE) {
            serverConnections.remove(conn.key, conn);
            conn.close();
        }
    }

    /**
     * Gives up {@code conn}, a connection the session kept, at once: back to its pool, or closed;
     * nothing if the client's teardown gave it up first (it may be another client's by now).
     */
    private void giveUpKept(ServerConnection conn) {
        if (!serverConnections.remove(conn.key, conn)) return;
        giveUpTaken(conn);
    }

    /** Gives up {@code conn}, taken from the session's map, as the exchange that had it ends. */
    private void giveUpTaken(ServerConnection conn) {
        switch (conn.finish(this, server.upstreamLimits, false)) {
            case CLOSE -> conn.close();
            case NOT_OWNER -> { }
            case KEPT -> StreamServerConnections.giveUp(conn, this);
        }
    }

    /**
     * {@code hostsAndPorts} left their clusters (or their names left those addresses): this client's
     * connections to them that no exchange has are given up now, and the returned action closes them; the others close as their
     * exchanges end.
     */
    Runnable leftClusters(ClusterDns.Gone hostsAndPorts) {
        return leftClusters(c -> hostsAndPorts.of(c.hostAndPort, c.key));
    }

    /** As {@link #leftClusters(ClusterDns.Gone)}, of those that {@code leave}. */
    Runnable leftClusters(java.util.function.Predicate<ServerConnection> leave) {
        List<ServerConnection> leaving = new ArrayList<>();
        for (ServerConnection c : List.copyOf(serverConnections.values())) {
            if (!leave.test(c)) continue;
            if (!c.leaveCluster(this)) continue;
            serverConnections.remove(c.key, c);
            leaving.add(c);
        }
        // (An HTTP/2 or HTTP/3 client's streams keep theirs apart.)
        StreamServerConnections streams = streamConnections;
        Runnable theirs = streams != null ? streams.leftClusters(leave) : () -> {};
        return () -> {
            ServerConnection.forEachOnItsOwn(leaving, ServerConnection::close);
            theirs.run();
        };
    }

    /** Gives up the server connections of the session served now (not its streams'). */
    private void releaseSessionConnections() {
        ServerConnection.forEachOnItsOwn(List.copyOf(serverConnections.values()), c -> {
            // Given back to the pool since the copy was made: perhaps another client's by now.
            if (!serverConnections.remove(c.key, c)) return;
            // An intercepted session's idle server connection outlives the client, in the pool;
            // one an exchange has is closed (the exchange fails), never pooled.
            StreamServerConnections.giveUp(c, this);
        });
    }

    // ---------------------------------------------------------------------------------------
    // The HTTP/1 connection: TLS, the PROXY header, reading request heads
    // ---------------------------------------------------------------------------------------

    // ---------------------------------------------------------------------------------------
    // Client connection stats
    // ---------------------------------------------------------------------------------------

    /**
     * Counts this connection, which a listener accepted, as open: in {@code listener}'s stats too,
     * unless it is null (an HTTP/3 connection).
     */
    private void cxOpened(ProxyStats.ListenerStats listener) {
        ProxyStats stats = server.stats;
        if (!stats.enabled) return;
        cxStart = ClientFlowContext.now();
        cxListener = listener;
        stats.http.cxTotal.inc();
        stats.http.cxActive.inc();
        if (listener != null) {
            listener.cxTotal.inc();
            listener.cxActive.inc();
            listener.preCxActive.inc();
            preCx = true;
        }
    }

    /** Its protocol is known: it no longer counts in {@code downstream_pre_cx_active}. */
    private void preCxDone() {
        if (preCx) {
            preCx = false;
            cxListener.preCxActive.dec();
        }
    }

    /** Counts it as carrying {@code protocol} (1, 2 or 4: HTTP/1, HTTP/2, HTTP/3; 8: TLS), once each. */
    private void cxCarries(int protocol) {
        if (cxStart == 0 || (cxCounted & protocol) != 0) return;
        cxCounted |= protocol;
        ProxyStats.HttpStats http = server.stats.http;
        (protocol == 1 ? http.cxHttp1 : protocol == 2 ? http.cxHttp2 : protocol == 4 ? http.cxHttp3 : http.cxSsl).inc();
    }

    /** Whether its bytes count in {@code downstream_cx_rx_bytes_total} and {@code downstream_cx_tx_bytes_total}. */
    boolean countsBytes() {
        return cxStart != 0;
    }

    /** Counts it as closed, by the client ({@code remote}) or by the proxy. */
    private void cxClosed(boolean remote) {
        if (cxStart == 0) return;
        preCxDone();
        long nanos = ClientFlowContext.now() - cxStart;
        cxStart = 0;
        ProxyStats.HttpStats http = server.stats.http;
        http.cxActive.dec();
        http.cxDestroy.inc();
        (remote ? http.cxDestroyRemote : http.cxDestroyLocal).inc();
        http.cxLength.recordNanos(nanos);
        if (cxListener != null) {
            cxListener.cxActive.dec();
            cxListener.cxDestroy.inc();
        }
    }

    @Override
    public void run() {
        boolean connectedFired = false;
        boolean remote = false;
        cxOpened(server.stats.listener());
        try {
            rawSocket.setTcpNoDelay(true);
            server.socketBuffers.client(rawSocket);
            rawSocket.setSoTimeout(server.clientIdleTimeoutMillis());
            clientDetails.setClientAddress((InetSocketAddress) rawSocket.getRemoteSocketAddress());
            if (rawSocket.getLocalSocketAddress() instanceof InetSocketAddress local) flowContext.localAddress(local);
            if (cxStart != 0) http1.countBytes(server.stats.http.cxRxBytes, server.stats.http.cxTxBytes);
            http1.attach(rawSocket);
            if (server.acceptProxyProtocol) {
                readProxyHeader();
            }
            server.trackers.fire(t -> t.clientConnected(flowContext));
            connectedFired = true;
            // (A reload may have come since: what waits for the first bytes has the idle timeout of now.)
            http1.readTimeout(server.clientIdleTimeoutMillis());
            if (server.sslContextSource != null) {
                SSLSocket tls = server.groupConnections != null ? handshakeOfAGroup()
                        : handshakeWithClient(server.sslContextSource.getSslContext(), server.authenticateSslClients, s -> {
                            server.sslContextSource.configure(s, false);
                            if (server.http2) offerHttp2(s);
                        }, null, flowContext);
                if (tls == null) return;
                if (server.groupsLogIn) timeToLogIn();
                flowContext.clientCertificate(flowContext.getClientCertificate());
                preCxDone();
                if (server.http2 && "h2".equals(tls.getApplicationProtocol())) {
                    serveHttp2(tls, new byte[0], null);
                    return;
                }
            } else if ((server.socksServer || server.socksDetection) && http1.awaitRequest() && startsLikeSocks()) {
                serveSocks();
                return;
            } else if (server.socksServer) {
                if (http1.input().buffered() > 0) {
                    LOG.log(Level.DEBUG, logPrefix + "not a SOCKS client (first byte 0x"
                            + Integer.toHexString(http1.input().peek()) + "); closing");
                }
                return;
            } else if (server.http2CleartextOnly) {
                // Nothing but HTTP/2 with prior knowledge: another start is a connection error.
                if (!http1.awaitRequest()) return;
                if (http1.startsWithHttp2Preface()) {
                    serveHttp2(rawSocket, http1.drainBuffered(), null);
                } else {
                    LOG.log(Level.DEBUG, logPrefix + "no HTTP/2 connection preface on the h2c-only listener;"
                            + " closing with GOAWAY PROTOCOL_ERROR");
                    http1.writeRaw(INVALID_PREFACE_ANSWER);
                }
                return;
            } else if (server.http2Cleartext && http1.awaitRequest() && http1.startsWithHttp2Preface()) {
                // HTTP/2 with prior knowledge: the whole connection, preface included, is HTTP/2's.
                serveHttp2(rawSocket, http1.drainBuffered(), null);
                return;
            } else if (server.transparent && server.reverseProxy == null && http1.awaitRequest()
                    && http1.startsLikeTls()) {
                // TLS without a CONNECT (redirected to the proxy): routed by its SNI.
                serveTransparentTls();
                return;
            }
            if (server.reverseProxy != null && server.reverseProxy.rawTcp()) {
                server.destinations.operator(server.reverseProxy.host(), server.reverseProxy.port())
                        .run(() -> serveImplicitConnect(server.reverseProxy.hostAndPort()));
                return;
            }
            serveRequests();
        } catch (SocketTimeoutException e) {
            LOG.log(Level.DEBUG, logPrefix + "client connection timed out");
            server.trackers.fire(t -> t.connectionTimedOut(flowContext));
        } catch (IOException e) {
            // The client failed (reset, went away), unless the proxy had closed the connection.
            remote = !closed;
            if (!closed) {
                if (e instanceof SSLException) {
                    // A failed handshake with the client has been logged by Tls already.
                    LOG.log(Level.DEBUG, logPrefix + "client connection failed: " + e);
                } else {
                    LOG.log(Level.DEBUG, logPrefix + "client connection failed", e);
                }
                server.trackers.fire(t -> t.connectionExceptionCaught(flowContext, e));
            }
        } catch (RuntimeException e) {
            LOG.log(Level.WARNING, logPrefix + "unexpected error on client connection", e);
            server.trackers.fire(t -> t.connectionExceptionCaught(flowContext, e));
        } finally {
            // (Whatever error one of these ends with, its place is given back: with no memory left, say.)
            try {
                close();
                cxClosed(remote || clientClosed);
                if (connectedFired) {
                    SSLSession session = sslSession;
                    server.trackers.fire(t -> t.clientDisconnected(flowContext, session));
                }
            } finally {
                server.unregister(this);
            }
        }
    }

    // ---------------------------------------------------------------------------------------
    // Groups: whose the connection is
    // ---------------------------------------------------------------------------------------

    /** The settings that what is this connection's goes by now: its group's, if it is one's. */
    private LiveSettings live() {
        GroupConnections.Binding its = group;
        return its == null ? server.live() : its.live();
    }

    /** As {@link #live()}, where {@code now} are those of the proxy. */
    private LiveSettings live(LiveSettings now) {
        GroupConnections.Binding its = group;
        return its == null ? now : its.live(now);
    }

    /**
     * Binds the connection to a group, if its server name says to which, and runs its handshake, all from the first byte on in one
     * handshake's time; null if it is nobody's.
     */
    private SSLSocket handshakeOfAGroup() throws IOException {
        try (Tls.TimeLimit whole = new Tls.TimeLimit(http1.socket(), ByteReader.nanos(server.tlsHandshakeTimeout))) {
            if (!server.groupsLogIn && !bindToGroup()) return null;
            HelloNames[] names = new HelloNames[1];
            SSLSocket tls = handshakeWithClient(server.sslContextSource.getSslContext(), server.authenticateSslClients, s -> {
                server.sslContextSource.configure(s, false);
                if (server.http2) offerHttp2(s);
                if (!server.groupsLogIn) names[0] = onlyItsName(s);
            }, null, flowContext);
            if (names[0] != null) names[0].over();
            return whole.keep() ? tls : null;
        }
    }

    /**
     * Binds the connection to the group of the name in its ClientHello, which is left for the handshake. A client without a group
     * is refused before the handshake, with the same alert whyever it is: it sees no certificate and learns of no name.
     */
    private boolean bindToGroup() throws IOException {
        ClientStart start = peekClient(null);
        if (start.hello() == null) {
            if (start.kind() != StartKind.CLOSED) LOG.log(Level.DEBUG, logPrefix + "no TLS where groups are served: " + start.note());
            return false;
        }
        if (bind(server.groupConnections.named(start.hello().sni()), start.hello().sni())) return true;
        try {
            http1.writeRaw(UNRECOGNIZED_NAME_ALERT);
        } catch (IOException ignored) {
            // closing anyway
        }
        return false;
    }

    /** Binds the connection to the group that its handshake found by {@code serverName}; false, which is logged, if it is refused. */
    private boolean bind(GroupConnections.Named named, String serverName) {
        GroupConnections.Binding its = server.groupConnections.bind(this, named, (group, why) -> deniedGroup(why.code(), serverName, group));
        if (its == null) return false;
        bound(its);
        return true;
    }

    private void bound(GroupConnections.Binding its) {
        groupHolds = ConcurrentHashMap.newKeySet();
        group = its;
        logPrefix = "[conn " + id + " group " + its.group() + "] ";
        http1.logPrefix(logPrefix);
        releaseFromGroup(); // (if it was closed meanwhile, before it was bound)
    }

    /**
     * Has the handshake on {@code socket} fail if a ClientHello has another name than the one this connection is bound by, or
     * none: the one after a HelloRetryRequest would else get the certificate that goes with it.
     */
    private HelloNames onlyItsName(SSLSocket socket) {
        HelloNames names = new HelloNames(Tls.records(socket), socket, name -> {
            if (GroupConnections.same(group, name)) return true;
            deniedGroup("another_server_name", name, group.group());
            try {
                http1.writeRaw(UNRECOGNIZED_NAME_ALERT);
                http1.socket().shutdownOutput(); // (the JDK would send an alert of its own after it)
            } catch (IOException ignored) {
                // closing anyway
            }
            return false;
        });
        Tls.records(socket).through(names);
        // (The JDK keeps the name of a session, and has a full handshake for one that is offered under another name, only if there
        // is a matcher.)
        SSLParameters params = socket.getSSLParameters();
        params.setSNIMatchers(List.of(new javax.net.ssl.SNIMatcher(javax.net.ssl.StandardConstants.SNI_HOST_NAME) {
            @Override
            public boolean matches(SNIServerName name) {
                return GroupConnections.same(group, new String(name.getEncoded(), java.nio.charset.StandardCharsets.ISO_8859_1));
            }
        }));
        socket.setSSLParameters(params);
        return names;
    }

    private void deniedGroup(String why, String serverName, org.microproxy.Group group) {
        try {
            server.decisions.enter(flowContext, server.live()).run(() -> server.decisions.denied(DecisionLog.Kind.GROUP, why,
                    serverName == null ? null : DestinationGuard.printable(serverName), null, "group", group == null ? null : group.name()));
        } catch (Throwable ignored) {
            // (A log that fails is not for the client to see.)
        }
    }

    /** What of {@link DefaultHttpProxyServer#held} is of this connection; null unless that is a group's. */
    private volatile java.util.Set<DefaultHttpProxyServer.Held> groupHolds;

    private void letGo(DefaultHttpProxyServer.Held held) {
        if (held == null) return;
        server.held.remove(held);
        java.util.Set<DefaultHttpProxyServer.Held> its = groupHolds;
        if (its == null) return;
        its.remove(held);
        releaseFromGroup();
    }

    /** Ends the connection and all that is open for it: it is its group's no more. Another thread's. */
    void endOfGroup(GroupConnections.Binding its) {
        // (Nobody has logged in by that yet, and a client is not to see that the login would have been right: login sees to it.)
        if (server.groupsLogIn && group != its) return;
        try {
            judgeAgain(server.live());
        } finally {
            close();
        }
    }

    /** Adds where the requests in progress are to {@code open}, each with what ends it there. Another thread's. */
    void open(java.util.Map<GroupConnections.Place, java.util.List<java.util.function.Consumer<org.microproxy.DestinationPolicy.Reason>>> open) {
        java.util.Set<DefaultHttpProxyServer.Held> its = groupHolds;
        if (its != null) its.forEach(h -> h.open(open));
    }

    /** Ends each request that {@code now} does not allow, which are the settings of the connection's group. Another thread's. */
    void judgeAgain(LiveSettings now) {
        java.util.Set<DefaultHttpProxyServer.Held> its = groupHolds;
        if (its == null) return; // (not bound yet: it has asked for nothing)
        for (DefaultHttpProxyServer.Held h : its) {
            try {
                h.judgeAgain(now);
            } catch (Throwable t) {
                LOG.log(Level.DEBUG, logPrefix + "judging a request again", t);
            }
        }
    }

    // ---------------------------------------------------------------------------------------
    // Groups whose clients log in
    // ---------------------------------------------------------------------------------------

    /**
     * Held by the one login that is looked at while the connection is nobody's: so it becomes one group's, once, and its streams do not
     * all ask at the same time.
     */
    private final java.util.concurrent.Semaphore stranger = new java.util.concurrent.Semaphore(1);
    /** How many logins were refused on the connection, whatever the reason. Nothing takes one back. */
    private final java.util.concurrent.atomic.AtomicInteger refusedLogins = new java.util.concurrent.atomic.AtomicInteger();
    /** The time a client has to log in, which is over once the connection is a group's; null where nobody does. */
    private volatile Tls.TimeLimit toLogIn;
    /** Which login was accepted last ({@link GroupLogin.Said#digest}). */
    private volatile byte[] lastLogin;

    /** Gives the client, whose handshake is done, as long again to log in. */
    private void timeToLogIn() {
        toLogIn = new Tls.TimeLimit(() -> Thread.ofVirtual().name("microproxy-group-end").start(this::close), ByteReader.nanos(server.tlsHandshakeTimeout));
        if (closed) toLogIn.keep();
    }

    /**
     * Whose {@code request} is, by the login that it carries: the one place where that is decided, before anything else sees it. The
     * first login that is accepted makes the connection its group's, for good; from then on each has to be of that group. Whatever is
     * wrong, the client gets the same answer, and after so many the connection ends: the log alone says what it was.
     *
     * @return the login; null if the request was answered, and is not served
     */
    private GroupLogin loggedIn(ClientChannel channel, HttpRequest request) throws IOException {
        ClientFlowContext flow = channel.flowContext();
        flow.unauthenticated();
        boolean missing = !request.headers().contains(HttpHeaderNames.PROXY_AUTHORIZATION);
        GroupLogin.Said said = GroupLogin.taken(request);
        boolean alone = group == null;
        if (alone) stranger.acquireUninterruptibly();
        String why;
        int refused = 0;
        try {
            LoginAnswer answer = closed || refusedLogins.get() >= GroupLogin.MOST_REFUSED ? null
                    : said == null ? new LoginAnswer(null, missing ? "missing" : "rejected") : login(said, flow);
            // (Nor is one served that was asked about as another used up what there was: it is not to be told from a wrong one.)
            if (closed || refusedLogins.get() >= GroupLogin.MOST_REFUSED) {
                channel.leaveUnprocessed();
                return null;
            }
            if (answer.login() != null) {
                loggedInAs(channel, answer.login().user());
                lastLogin = said.digest();
                return answer.login();
            }
            why = answer.why();
            byte[] last = lastLogin;
            boolean known = why.equals("no_answer") && last != null && java.security.MessageDigest.isEqual(last, said.digest());
            if (!known) refused = refusedLogins.incrementAndGet();
        } finally {
            if (alone) stranger.release();
        }
        if (refused == 0) {
            // (Its client has logged in so, and is not to forget its password.)
            refuseRequest(channel, request, HttpResponseStatus.SERVICE_UNAVAILABLE);
            return null;
        }
        if (refused > GroupLogin.MOST_REFUSED) {
            channel.leaveUnprocessed();
            return null;
        }
        FullHttpResponse response = ProxyUtils.createFullHttpResponse(HttpVersion.HTTP_1_1, HttpResponseStatus.PROXY_AUTHENTICATION_REQUIRED,
                HttpResponseStatus.PROXY_AUTHENTICATION_REQUIRED.reasonPhrase());
        response.headers().set(HttpHeaderNames.PROXY_AUTHENTICATE, GroupLogin.CHALLENGE);
        flow.addResponseFlag(ResponseFlag.UNAUTHORIZED_EXTERNAL_SERVICE);
        flow.setResponseCodeDetails("auth_rejected");
        channel.reject(response);
        if (refused == GroupLogin.MOST_REFUSED) {
            Http2Connection h2 = http2;
            if (h2 != null) h2.takesNoMore(Retirement.REFUSED_LOGINS.details);
            retire(Retirement.REFUSED_LOGINS);
        }
        server.stats.auth.failed(why);
        HostAndPort target = targetOf(request);
        server.decisions.enter(flow, server.live()).run(() -> server.decisions.denied(DecisionLog.Kind.AUTH, why,
                target == null ? null : DestinationGuard.printable(target.host()), null, "port", target == null ? null : Integer.toString(target.port())));
        // (Last: the flow is the connection's user's again then.)
        recordRejected(flow, kind(channel), request, response.status());
        return null;
    }

    /** @param why there is none: for the log */
    private record LoginAnswer(GroupLogin login, String why) {}

    /**
     * Asks whose login {@code said} is, and binds the connection to that group if it is nobody's. That comes last: a connection whose
     * client is refused stays nobody's, with the time that one has.
     */
    private LoginAnswer login(GroupLogin.Said said, ClientFlowContext flow) throws IOException {
        GroupConnections.Binding its = group;
        LiveSettings all = server.live();
        org.microproxy.Groups.Login login;
        try {
            login = all.groups.byLogin(its == null ? null : its.group(), said.user(), said.password()).orElse(null);
        } catch (RuntimeException e) {
            server.groupConnections.failed(its == null ? null : its.group(), e);
            return new LoginAnswer(null, "no_answer");
        }
        if (login == null) return new LoginAnswer(null, "rejected");
        if (!login.binding().permitsSource(flow.getClientAddress())) return new LoginAnswer(null, "credential_source");
        if (its != null && !its.group().equals(login.group())) return new LoginAnswer(null, "another_login");
        GroupConnections.Binding made = null;
        if (its == null) {
            GroupConnections.Refusal[] refusal = new GroupConnections.Refusal[1];
            made = server.groupConnections.bind(this, server.groupConnections.loggedIn(login.group(), all.groups), (g, why) -> refusal[0] = why);
            if (made == null) return new LoginAnswer(null, refusal[0].code());
        }
        LiveSettings live = made != null ? made.first() : its.live();
        if (live.refused == GroupConnections.Refusal.NO_ANSWER) return new LoginAnswer(null, "no_answer");
        if (live.refused != null) throw noGroups();
        GroupLogin accepted = new GroupLogin(live, said.user(), said.password());
        boolean bound = false;
        try {
            // (By the groups that it goes by from now on, if they are others: a reload has come since.)
            if (live.groups != all.groups && !accepted.holds(live, flow.getClientAddress())) return new LoginAnswer(null, "rejected");
            if (made != null) {
                if (!toLogIn.keep()) throw new java.net.SocketException("the time to log in is up");
                bound(made);
                bound = true;
            }
        } catch (GroupAnswers.NoAnswer e) {
            return new LoginAnswer(null, "no_answer");
        } finally {
            if (made != null && !bound) made.release();
        }
        // (Ended before it was this connection's, which endOfGroup left open then.)
        if (made != null && made.ended()) throw noGroups();
        return new LoginAnswer(accepted, null);
    }

    /** {@code user} has logged in with the request on {@code channel}: a stream's own, or the connection's until the next request. */
    private void loggedInAs(ClientChannel channel, String user) {
        if (!channel.multiplexed()) {
            // (Another user's connections to servers are not for this one.)
            if (acceptedUser != null && !acceptedUser.equals(user)) releaseServerConnections();
            acceptedUser = user;
        }
        ClientFlowContext flow = channel.flowContext();
        flow.authenticated();
        flow.exchangeUser(user);
        flow.principal(user);
    }

    /** Ends the connection, whose group is gone: there is nobody to answer for. */
    private IOException noGroups() {
        close();
        return new java.net.SocketException("the connection is no group's");
    }

    /** Whether {@code request} may be served by {@code live}, the settings of this connection's group; it is refused if not. */
    private boolean ofItsGroup(LiveSettings live, ClientChannel channel, HttpRequest request) throws IOException {
        GroupConnections.Binding its = group;
        if (its == null || live.refused != null) {
            // (The group is gone, and with it the connection: there is nobody to answer for.)
            if (live.refused != GroupConnections.Refusal.NO_ANSWER) throw noGroups();
            refuseRequest(channel, request, HttpResponseStatus.SERVICE_UNAVAILABLE);
            return false;
        }
        int refusal = GroupConnections.refusal(its, request);
        if (refusal == 0) return true;
        server.hosts.mismatch(HostConsistency.Where.GROUP, String.valueOf(request.headers().get(HttpHeaderNames.HOST)), its.serverName(), "" + refusal);
        refuseRequest(channel, request, HttpResponseStatus.valueOf(refusal));
        return false;
    }

    private void refuseRequest(ClientChannel channel, HttpRequest request, HttpResponseStatus status) throws IOException {
        channel.reject(status);
        recordRejected(channel.flowContext(), kind(channel), request, status);
    }

    /** How long the rest of a PROXY header may take once the connection's first byte has come, at most. */
    private static final int PROXY_HEADER_TIMEOUT_MILLIS = 5_000;

    /**
     * Reads the PROXY header the connection starts with ({@link DefaultHttpProxyServer#proxyProtocolMode}),
     * if it does, from a trusted peer: its source is the client from then on. Without one (when
     * optional), the connection goes on with its first bytes unread.
     */
    private void readProxyHeader() throws IOException {
        boolean optional = server.proxyProtocolMode == ProxyProtocolMode.OPTIONAL;
        InetSocketAddress peer = clientDetails.getClientAddress();
        boolean trusted = server.proxyProtocolTrustedSources.trusts(peer);
        int idle = server.idleTimeoutMillis();
        int timeout = idle > 0 ? Math.min(idle, PROXY_HEADER_TIMEOUT_MILLIS) : PROXY_HEADER_TIMEOUT_MILLIS;
        ProxyProtocol.Header header = http1.readProxyHeader(optional, trusted, timeout, server.stats.proxyProtocol);
        InetSocketAddress named = header == null ? null : header.source();
        DownstreamConnectionLimits.Permit permit = admission;
        if (permit != null && !permit.client((named != null ? named : peer).getAddress(), named != null)) {
            server.overflowed(permit, named != null ? named : peer);
            throw new java.net.SocketException("too many connections of the client");
        }
        if (header == null) return;
        proxyHeader = header;
        flowContext.proxyProtocolDestination(header.destination());
        if (header.source() != null) {
            flowContext.directClientAddress(peer);
            clientDetails.setClientAddress(header.source());
        }
    }

    /**
     * Runs the TLS handshake with the client (the TLS listener's, or an intercepted session's).
     *
     * @param host the intercepted host, or null for the TLS listener
     * @param failedFlow what {@link ActivityTracker#tlsHandshakeFailed} is told of a failure with
     */
    private SSLSocket handshakeWithClient(SSLContext context, boolean needClientAuth,
            Consumer<SSLSocket> configurer, String host, FlowContext failedFlow) throws IOException {
        server.trackers.fire(t -> t.clientSSLHandshakeStarted(flowContext));
        flowContext.clientTlsStarted();
        SSLSocket tls;
        try {
            tls = http1.startTls(context, needClientAuth, configurer, new TlsLog.Peer(logPrefix, "client", host));
        } catch (IOException e) {
            server.stats.listener().sslConnectionError.inc();
            server.trackers.fire(t -> t.tlsHandshakeFailed(failedFlow, true, e));
            throw e;
        }
        server.stats.listener().sslHandshake.inc();
        cxCarries(8);
        flowContext.clientTlsFinished();
        sslSession = tls.getSession();
        DownstreamConnectionLimits.Permit place = admission;
        if (place != null) {
            // A client certificate the listener asked for is a login; any handshake is something done.
            if (needClientAuth) place.login(certificateName(sslSession));
            place.requestEnded(false);
        }
        SSLSession session = sslSession;
        server.trackers.fire(t -> t.clientSSLHandshakeSucceeded(flowContext, session));
        return tls;
    }

    /** The subject of the client's certificate; null without a verified one. */
    private static String certificateName(SSLSession session) {
        try {
            return session.getPeerPrincipal().getName();
        } catch (javax.net.ssl.SSLPeerUnverifiedException e) {
            return null;
        }
    }

    /**
     * Offers HTTP/2 to a client of the proxy's TLS listener: ALPN {@code h2}, else {@code
     * http/1.1}. A client that offers neither (or no ALPN at all) gets no protocol back and speaks
     * HTTP/1.1, as without HTTP/2; the JDK's own selection would instead fail the handshake.
     */
    static void offerHttp2(SSLSocket socket) {
        SSLParameters params = socket.getSSLParameters();
        params.setApplicationProtocols(new String[] {"h2", "http/1.1"});
        socket.setSSLParameters(params);
        socket.setHandshakeApplicationProtocolSelector((s, offered) ->
                offered.contains("h2") ? "h2" : offered.contains("http/1.1") ? "http/1.1" : "");
    }

    /**
     * What an h2c-only listener sends a connection that does not start with the HTTP/2 preface (a
     * connection error of type {@code PROTOCOL_ERROR}, RFC 9113 section 3.4): its own connection
     * preface, an empty {@code SETTINGS} frame, then {@code GOAWAY} with last stream 0 and {@code
     * PROTOCOL_ERROR} (0x1). Written out here so that the class does not need the codec.
     */
    private static final byte[] INVALID_PREFACE_ANSWER = {
        0, 0, 0, 0x4, 0, 0, 0, 0, 0, // SETTINGS: length 0, type 0x4, no flags, stream 0
        0, 0, 8, 0x7, 0, 0, 0, 0, 0, // GOAWAY: length 8, type 0x7, no flags, stream 0
        0, 0, 0, 0, 0, 0, 0, 0x1 // last stream 0, PROTOCOL_ERROR
    };

    /** A fatal TLS {@code unrecognized_name} alert (RFC 8446 section 6.2), for a ClientHello without SNI. */
    private static final byte[] UNRECOGNIZED_NAME_ALERT = {0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x70};

    /**
     * Serves a TLS connection that arrived without a {@code CONNECT} on a transparent listener: its
     * ClientHello's SNI names the server ({@link DefaultHttpProxyServer#transparentTlsPort} on that
     * host), and the connection then goes on as a {@code CONNECT} to it would. Java cannot read the
     * original destination of a redirected connection (no {@code SO_ORIGINAL_DST}), so without SNI
     * there is nowhere to go.
     */
    private void serveTransparentTls() throws IOException {
        preCxDone();
        ClientStart start = peekClient(null);
        ClientHello hello = start.hello();
        if (hello == null || hello.sni() == null) {
            String reason = hello == null ? "no readable ClientHello (" + start.note() + ")" : "a ClientHello without SNI";
            LOG.log(Level.INFO, logPrefix + "transparent TLS connection with " + reason
                    + ": the server cannot be told (the destination is taken from SNI); closing");
            if (hello != null) {
                try {
                    http1.writeRaw(UNRECOGNIZED_NAME_ALERT);
                } catch (IOException ignored) {
                    // closing anyway
                }
            }
            ProtocolException e = new ProtocolException("transparent TLS connection with " + reason);
            server.trackers.fire(t -> t.connectionExceptionCaught(flowContext, e));
            return;
        }
        // Known before the made-up CONNECT, whose filters may already look at it.
        flowContext.clientHello(hello);
        transparentSession = true;
        serveImplicitConnect(new HostAndPort(hello.sni(), server.transparentTlsPort).toString());
    }

    /**
     * Serves the connection as if its client had sent {@code CONNECT hostAndPort} (and the proxy
     * had answered it): authentication, filters, routing, the host rules and interception apply as
     * to a real one, but nothing is written to the client in HTTP. A refused request closes the
     * connection.
     */
    private void serveImplicitConnect(String hostAndPort) throws IOException {
        serveImplicitConnect(hostAndPort, 0, null);
    }

    /**
     * {@link #serveImplicitConnect(String)} for a SOCKS client ({@code socks} its version, else 0),
     * which is answered in SOCKS: once the server is connected, or with why it could not be.
     *
     * @param authorization the {@code Proxy-Authorization} the client's SOCKS credentials make, or null
     */
    private void serveImplicitConnect(String hostAndPort, int socks, String authorization) throws IOException {
        preCxDone();
        // A SOCKS, transparent TLS or raw TCP connection lives under HTTP/1's policy, as its made-up CONNECT does.
        armLifetime(1);
        idle = false;
        flowContext.startExchange();
        HttpRequest connect = new DefaultHttpRequest(HttpVersion.HTTP_1_1, HttpMethod.CONNECT, hostAndPort);
        connect.headers().set(HttpHeaderNames.HOST, hostAndPort);
        if (authorization != null) connect.headers().set(HttpHeaderNames.PROXY_AUTHORIZATION, authorization);
        implicitConnect = true;
        socksConnect = socks;
        handleRequest(http1, connect);
    }

    // ---------------------------------------------------------------------------------------
    // SOCKS clients: the handshake, then a CONNECT the proxy makes up
    // ---------------------------------------------------------------------------------------

    /**
     * Whether the connection's first byte, received and not consumed, is a SOCKS version: 5, or 4
     * for SOCKS4 and 4a. No HTTP request, TLS record or HTTP/2 preface starts with either.
     */
    private boolean startsLikeSocks() throws IOException {
        int first = http1.input().peek();
        return first == Socks.VERSION_5 || first == Socks.VERSION_4;
    }

    /**
     * Serves a SOCKS client: the handshake ({@link SocksHandshake}), within the TLS handshake
     * timeout, then its request as a {@code CONNECT} the proxy makes up, which is authenticated,
     * filtered, routed, intercepted or tunnelled as an HTTP client's {@code CONNECT} would be. The
     * server is connected before the client is answered, so a failure is reported with its reply
     * code; the client's first bytes are read only after the answer, as after an HTTP {@code
     * CONNECT}'s {@code 200}.
     */
    private void serveSocks() throws IOException {
        preCxDone();
        ByteReader in = http1.input();
        int version = in.peek();
        flowContext.socksVersion(version);
        ProtocolStats.SocksStats socks = server.stats.socks;
        (version == Socks.VERSION_4 ? socks.connectionsV4 : socks.connectionsV5).inc();
        long deadline = server.tlsHandshakeTimeout.isZero() ? 0 : System.nanoTime() + server.tlsHandshakeTimeout.toNanos();
        SocksHandshake.Destination destination;
        try {
            destination = SocksHandshake.accept(in, n -> ensureBuffered(in, n, deadline, "SOCKS handshake"),
                    http1::writeRaw, socksAuthenticator());
        } catch (SocksHandshake.Refused e) {
            LOG.log(Level.DEBUG, logPrefix + "SOCKS client refused: " + e.getMessage());
            if (e.refusal == SocksHandshake.Refusal.AUTHENTICATION) socks.authFailures.inc();
            if (e.refusal == SocksHandshake.Refusal.COMMAND) socks.commandNotSupported.inc();
            if (e.reply >= 0) socks.reply(e.reply);
            return;
        }
        String authorization = destination.user() == null ? null : "Basic " + Base64.getEncoder().encodeToString(
                (destination.user() + ":" + destination.password()).getBytes(UTF_8));
        LOG.log(Level.DEBUG, logPrefix + "SOCKS" + destination.version() + " CONNECT " + destination.hostAndPort());
        serveImplicitConnect(destination.hostAndPort(), destination.version(), authorization);
    }

    /**
     * The proxy's authenticator, as a SOCKS handshake asks it: SOCKS5 credentials as {@code
     * Proxy-Authorization: Basic} on a made-up {@code CONNECT} whose target is not known yet
     * ({@code 0.0.0.0:0}, SOCKS's unspecified address), and a client without credentials as that
     * request without the field. An accepted client is authenticated as an HTTP client is.
     */
    private SocksHandshake.Authenticator socksAuthenticator() {
        LiveSettings live = server.live(); // (one for the whole handshake: a login it was told of is there to be asked)
        return new SocksHandshake.Authenticator() {
            @Override
            public boolean required() {
                return live.proxyAuthenticator != null;
            }

            @Override
            public boolean acceptsWithout() {
                return socksAuthenticate(live, null);
            }

            @Override
            public boolean accepts(String user, String password) {
                return socksAuthenticate(live, "Basic " + Base64.getEncoder().encodeToString((user + ":" + password).getBytes(UTF_8)));
            }
        };
    }

    private boolean socksAuthenticate(LiveSettings live, String authorization) {
        HttpRequest request = new DefaultHttpRequest(HttpVersion.HTTP_1_1, HttpMethod.CONNECT, SOCKS_UNKNOWN_TARGET);
        request.headers().set(HttpHeaderNames.HOST, SOCKS_UNKNOWN_TARGET);
        if (authorization != null) request.headers().set(HttpHeaderNames.PROXY_AUTHORIZATION, authorization);
        AuthResult result;
        try {
            result = live.proxyAuthenticator.authenticate(request, flowContext);
        } catch (RuntimeException e) {
            LOG.log(Level.WARNING, logPrefix + "proxy authenticator threw; refusing the SOCKS client", e);
            return false;
        }
        boolean accepted = recordAuthentication(live, result);
        if (accepted) authenticatedWith = authorization;
        if (!accepted) {
            server.decisions.enter(flowContext, live).run(() -> authFailed(request));
        }
        return accepted;
    }

    /** The target of the request a SOCKS client is authenticated with, before it has named one. */
    private static final String SOCKS_UNKNOWN_TARGET = "0.0.0.0:0";

    /** Reads and handles requests until the connection should close. */
    private void serveRequests() throws IOException {
        preCxDone();
        armLifetime(1);
        // (What the socket has is the one from when the connection was accepted: a reload may have come since.)
        int idleTimeout = -1;
        while (!closed) {
            idle = true;
            if (server.isStopping() || drained.get()) {
                return;
            }
            HttpRequest request;
            try {
                int idleNow = server.idleTimeoutMillis();
                if ((server.overload.reducesTimeouts() || idleNow != idleTimeout) && hasLifetimeLimits()) {
                    idleTimeout = idleNow;
                    // reduce_timeouts, or a reload: the idle timeout as it is now, for this wait and this request's reads.
                    http1.readTimeout(server.clientIdleTimeoutMillis());
                }
                // Wait for the next request without holding a buffer: idle connections are cheap.
                boolean arrived;
                try {
                    arrived = http1.awaitRequest();
                } catch (RequestHeadTimeoutException | RequestTimeoutException e) {
                    // (It began, but its first record did not come in time: its 408 is not the exchange before's.)
                    flowContext.startExchange();
                    throw e;
                }
                if (arrived) flowContext.startExchange();
                request = http1.readRequest();
            } catch (RequestTimeoutException e) {
                // The whole request's deadline (request_timeout) came before the head's.
                flowContext.setResponseCodeDetails(e.details());
                server.stats.http.rqTimeout.inc();
                refuseUnreadHead(HttpResponseStatus.REQUEST_TIMEOUT);
                return;
            } catch (RequestHeadTimeoutException e) {
                flowContext.setResponseCodeDetails("downstream_rq_head_timeout");
                server.stats.http.rqHeadTimeout.inc();
                refuseUnreadHead(HttpResponseStatus.REQUEST_TIMEOUT);
                return;
            } catch (HttpParseException e) {
                if (LOG.isLoggable(Level.DEBUG)) {
                    LOG.log(Level.DEBUG, logPrefix + "bad request from client: " + e.getMessage());
                }
                flowContext.addResponseFlag(ResponseFlag.DOWNSTREAM_PROTOCOL_ERROR);
                flowContext.setResponseCodeDetails(e.details() != null ? e.details() : "downstream_protocol_error");
                refuseUnreadHead(e.status());
                return;
            }
            if (request == null) {
                clientClosed = true;
                return;
            }
            idle = false;
            if (tunnelUpgrade(request)) {
                return;
            }
            if (!handleRequest(http1, request)) {
                return;
            }
        }
    }

    /**
     * Hands an agent's upgrade to the relay's tunnels, for a relay that takes agents on its user
     * listener ({@link org.microproxy.RelayOptions#sameListener()}): any request that upgrades to
     * {@code microproxy-tunnel/1} ({@link TunnelHandshake#isUpgrade}), at whatever path and with
     * whatever method, which the tunnels refuse ({@code 404} at another path) unless it is a {@code
     * GET} at the tunnel path. It goes to {@link TunnelListener#acceptUpgraded} before the request
     * is traced, tracked, authenticated, filtered or routed, so that only the tunnel's
     * authenticator sees the agent's credentials, and a misconfigured agent's never reach a
     * backend. Any other request goes on as usual (one at the tunnel path is answered {@code 404}
     * by {@link #handleRequest}).
     *
     * @return whether it was an upgrade: the connection then belongs to the tunnels, or was
     *     refused and closes; either way this connection serves no more requests
     */
    private boolean tunnelUpgrade(HttpRequest request) {
        org.microproxy.RelayOptions relay = server.relay;
        if (relay == null || !relay.sameListener() || owner != this || via != null || mitmHostAndPort != null
                || !(server.tunnel instanceof TunnelListener tunnels)
                || !TunnelHandshake.isUpgrade(request.headers())) {
            return false;
        }
        // The agent sends nothing before the 101: bytes the parser read past the head would be lost
        // to the tunnel's HTTP/2, so they are refused.
        boolean pipelined = http1.input().buffered() > 0;
        if (!pipelined) http1.input().release();
        // Handed over before the tunnels list it: a close of this connection from then on (the proxy
        // stops) would cut a tunnel that the stop sends a GOAWAY. An upgrade in progress ends by the
        // tunnels' stop and time limits.
        handedOff = true;
        boolean taken = false;
        DownstreamConnectionLimits.Permit place = admission;
        // An agent's connection has a place among the agents', as on a port of theirs, and gives the users' back
        // as this connection ends.
        DownstreamConnectionLimits.Permit[] theirs = new DownstreamConnectionLimits.Permit[1];
        try {
            // (Closed since: that close may have read handedOff before it was set, and closes the socket.
            // Asked again right before the tunnel has it: whether it still has its place, too.)
            taken = !closed && tunnels.acceptUpgraded(http1.socket(), request, pipelined,
                    clientDetails.getClientAddress(), sslSession, () -> {
                        if (closed || place != null && !place.keep()) return -1;
                        theirs[0] = server.agentPlace(clientDetails.getClientAddress());
                        return theirs[0] == null ? 503 : 0;
                    });
        } finally {
            handedOff = taken; // (Not taken: closed already, and again as this connection ends.)
            if (theirs[0] != null && !(taken && PlaceSocket.give(rawSocket, theirs[0]))) theirs[0].release();
        }
        return true;
    }

    /**
     * The relay's tunnels, if this connection's streams may ask for one ({@link
     * Http2Connection#openTunnelStream}): on the relay's user listener when it takes agents there,
     * as {@link #tunnelUpgrade}, and on its tunnel port; else null.
     */
    TunnelListener tunnels() {
        if (tunnelPort != null) return tunnelPort;
        org.microproxy.RelayOptions relay = server.relay;
        if (relay == null || !relay.sameListener() || owner != this || via != null || mitmHostAndPort != null) return null;
        return server.tunnel instanceof TunnelListener t ? t : null;
    }

    /** The tunnel port the connection came to, where its streams are agents' only; null elsewhere. */
    private volatile TunnelListener tunnelPort;

    /** Whether the connection is an agent's, on the relay's tunnel port ({@link #serveTunnelPort}). */
    boolean onTunnelPort() {
        return tunnelPort != null;
    }

    /** The connection as the port of inverting-proxy agents has it ({@link #serveInvertingProxy}), or null. */
    private volatile InvertingProxyListener.Connection agentCalls;

    /** Whether the connection is an inverting-proxy agent's, on their port. */
    boolean onInvertingProxyPort() {
        return agentCalls != null;
    }

    /** Whether the connection is an agent's, on a port of theirs: no client's, so no tracker is told of it. */
    boolean agentsOnly() {
        return tunnelPort != null || agentCalls != null;
    }

    /**
     * The options of the connection's HTTP/2. An inverting-proxy agent's are its port's own: its
     * calls carry the bodies of many users' responses, and a user who reads none must not use up
     * the window that the others' need, so the connection's has room for every stream's.
     */
    org.microproxy.Http2Options http2Options() {
        org.microproxy.Http2Options options = server.http2Options;
        if (agentCalls == null) return options;
        int stream = 65_535;
        long all = (long) stream * options.maxConcurrentStreams();
        return options.toBuilder().initialWindowSize(stream)
                .connectionWindowSize((int) Math.min(Integer.MAX_VALUE, Math.max(all, options.connectionWindowSize()))).build();
    }

    /**
     * Serves a connection to the port of inverting-proxy agents on the calling thread, until it
     * ends: each request is one of their calls, and nothing else of the proxy's sees any.
     *
     * @param socket the connection, past any TLS handshake
     */
    void serveInvertingProxy(InvertingProxyListener.Connection calls, Socket socket, InetSocketAddress remote) {
        agentCalls = calls;
        clientDetails.setClientAddress(remote);
        try {
            socket.setSoTimeout(server.clientIdleTimeoutMillis());
            if (socket instanceof SSLSocket tls) {
                sslSession = tls.getSession();
                if ("h2".equals(tls.getApplicationProtocol())) {
                    Http2Connection h2 = new Http2Connection(server, this, tls, new byte[0], flowContext, logPrefix, null);
                    http2 = h2;
                    if (closed) return;
                    try {
                        h2.serve();
                    } finally {
                        h2.awaitStreams(STREAMS_END_WAIT_NANOS);
                    }
                    return;
                }
            }
            http1.untracked();
            http1.attach(socket);
            while (!closed) {
                HttpRequest request;
                try {
                    http1.awaitRequest();
                    request = http1.readRequest();
                } catch (RequestHeadTimeoutException e) {
                    http1.reject(HttpResponseStatus.REQUEST_TIMEOUT);
                    return;
                } catch (HttpParseException e) {
                    http1.reject(e.status());
                    return;
                }
                if (request == null || !calls.serve(http1, request)) return;
            }
        } catch (IOException e) {
            LOG.log(Level.DEBUG, logPrefix + "inverting-proxy agent's connection failed: " + e);
        } finally {
            close();
        }
    }

    /** The connection takes no more of an inverting-proxy agent's calls, and closes once those in progress are done. */
    void stopAgentCalls() {
        Http2Connection h2 = http2;
        if (h2 != null) h2.stopGracefully();
    }

    /** The connection's address, for an agent's attempts: a PROXY header's source when it had one. */
    InetSocketAddress clientAddress() {
        return clientDetails.getClientAddress();
    }

    /** The listener's TLS session with the client, or null without TLS. */
    SSLSession clientSession() {
        return sslSession;
    }

    /**
     * Serves an HTTP/2 connection to the relay's tunnel port on the calling thread, until it ends:
     * each stream asks for a tunnel, and nothing else of the proxy's sees any.
     *
     * @param tls the connection, past its handshake
     */
    void serveTunnelPort(TunnelListener port, SSLSocket tls, InetSocketAddress remote) {
        tunnelPort = port;
        clientDetails.setClientAddress(remote);
        sslSession = tls.getSession();
        try {
            Http2Connection h2 = new Http2Connection(server, this, tls, new byte[0], flowContext, logPrefix, null);
            http2 = h2;
            if (closed) return;
            try {
                h2.serve();
            } finally {
                h2.awaitStreams(STREAMS_END_WAIT_NANOS);
            }
        } catch (IOException e) {
            LOG.log(Level.DEBUG, logPrefix + "agent's connection failed: " + e);
        } finally {
            close();
        }
    }

    /** Whether all the connection has in progress is agents' tunnels: a graceful stop does not wait for those. */
    boolean onlyTunnels() {
        Http2Connection h2 = http2;
        return h2 != null && h2.onlyTunnels();
    }

    // ---------------------------------------------------------------------------------------
    // Exchanges: the same for every transport, which they reach through a ClientChannel
    // ---------------------------------------------------------------------------------------

    /** The bodies that this connection's exchanges may hold at all times. */
    private final HeldBytes.Floor bodyFloor = new HeldBytes.Floor();

    /**
     * Handles one request that arrived on {@code channel}: everything from here on is the same for
     * any transport. Returns whether the client connection stays open.
     */
    private boolean handleRequest(ClientChannel channel, HttpRequest request) throws IOException {
        ClientFlowContext flow = channel.flowContext();
        GroupLogin login = null;
        if (server.groupsLogIn) {
            // (Before the settings are looked at: they are the group's, which this request may be the first to say.)
            deriveClientAddress(server.live(), flow, request);
            try {
                login = loggedIn(channel, request);
            } finally {
                if (login == null) {
                    requestEnded(flow);
                    if (channel instanceof Http1ClientChannel h1) h1.headDone();
                }
            }
            if (login == null) return false;
        }
        GroupLogin its = login;
        LiveSettings live = its != null ? its.live() : live();
        if (its == null) deriveClientAddress(live, flow, request);
        // The request this thread serves, for the log of policy decisions and the credential's binding.
        InetSocketAddress client = flow.getClientAddress();
        try (HeldBytes.Share held = server.bodiesOf(client == null ? null : client.getAddress(), bodyFloor)) {
            Within counted = HeldBytes.serving(held);
            ScopedState.Body<Boolean, IOException> serve = () -> {
                // (That of an HTTP/2 or HTTP/3 client has its own, which its leaving ends. By now a login has said whose this is.)
                if (group == null || channel.multiplexed()) return serveRequest(live, channel, request, its);
                try (ClientWaits.Scope own = new ClientWaits().enter()) {
                    return serveRequest(live, channel, request, its);
                }
            };
            return server.decisions.enter(flow, live).call(() -> counted.call(serve));
        } finally {
            // (Whatever ended it, even unexpectedly while it was no one's: the connection is its user's again.)
            flow.authenticated();
            requestEnded(flow);
            if (channel instanceof Http1ClientChannel h1) h1.headDone();
        }
    }

    /**
     * Gives the exchange the client address that a trusted hop's forwarding header (the one
     * {@code --trusted-proxy-header} names) carries, when the peer is a trusted proxy ({@link LiveSettings#trustedProxies}):
     * the right-most untrusted address. Requests in a session (a {@code CONNECT} was judged) and made-up
     * ones (SOCKS, transparent) carry no such header, and keep what the connection has.
     */
    /** Whether this connection's requests each derive their client address from a trusted hop's fields ({@link #deriveClientAddress}). */
    private boolean derivesClientAddress(LiveSettings live) {
        return !(live.trustedProxies.none() || mitmHostAndPort != null || implicitConnect || socksConnect != 0);
    }

    private void deriveClientAddress(LiveSettings live, ClientFlowContext flow, HttpRequest request) {
        if (!derivesClientAddress(live)) return;
        InetSocketAddress peer = flow.connectionClientAddress();
        InetSocketAddress derived = ClientAddresses.derive(peer, live.trustedProxies, live.trustedProxyHeader,
                request.headers().getAll("X-Forwarded-For"), request.headers().getAll("Forwarded"));
        flow.derivedClientAddress(derived == peer ? null : derived);
    }

    /** Handles one request, as {@link #handleRequest} says, with the decision log and the client address in place. */
    private boolean serveRequest(LiveSettings live, ClientChannel channel, HttpRequest request, GroupLogin login) throws IOException {
        // Before all else: what is not for the connection's own name is nobody's.
        if (server.groupConnections != null && login == null && !ofItsGroup(live, channel, request)) return false;
        live.someones();
        // Before anything is added to the request: the client's Connection field is about its own fields.
        applyConnectionTokens(live, request);
        // First, for whatever judges or records it (trackers, filters, scripts, the access log): the
        // Host of an absolute-form request is its target's. (One to refuse for its Host keeps it.)
        if (ProxyUtils.oneHost(request.headers())
                && (server.reverseProxy == null || ProxyUtils.reverseHostRefusal(request) == null)) {
            ProxyUtils.hostFromTarget(request);
        }
        // Before anything reads its URL: a token in it is taken out.
        JwtAuthentication.Tokens tokens = live.jwt == null || implicitConnect || socksConnect != 0
                || ProxyUtils.isCONNECT(request) ? null : live.jwt.arrived(request);
        if (!agentTunnel) {
            // (Logs take it for the path the client asked for, and only a proxy that rewrote that one may say so.
            // Down an agent's tunnel, the relay has seen to it.)
            request.headers().removeIf(name -> TunnelIdentity.sameField(name, RouteTable.ORIGINAL_PATH));
        }
        if (live.proxyAuthenticator != null && mitmHostAndPort == null
                && (channel.multiplexed() || mustAuthenticate(live, request, implicitConnect || socksConnect != 0))) {
            // To be authenticated: refused before that (its fields, its framing, its target, its
            // Host, overload, path normalization, ...), it is logged and counted as no one's, not as
            // the user of the request before it.
            channel.flowContext().unauthenticated();
        } else {
            // (Whom a filter names is the user of this request, not of the connection's next, which may be another
            // client's behind the same hop, nor of its other streams.)
            channel.flowContext().exchangeUser(login != null ? login.user() : clientDetails.getUserName());
        }
        // Header names first, for every protocol: what the trackers, authentication and filters see
        // has no dropped field, and a refused request reaches none of them. (A made-up CONNECT has
        // only the proxy's own fields.)
        HeadersWithUnderscoresAction underscores = implicitConnect || socksConnect != 0
                ? HeadersWithUnderscoresAction.ALLOW
                : live.policy(channel.flowContext().getHttpVersion().majorVersion()).headersWithUnderscoresAction();
        if (!HeaderNameRules.admit(underscores, request.headers(), server.stats.http)) {
            channel.flowContext().addResponseFlag(ResponseFlag.DOWNSTREAM_PROTOCOL_ERROR);
            channel.flowContext().setResponseCodeDetails(HeaderNameRules.UNEXPECTED_UNDERSCORE);
            channel.reject(HttpResponseStatus.BAD_REQUEST);
            recordRejected(channel.flowContext(), kind(channel), request, HttpResponseStatus.BAD_REQUEST);
            return false;
        }
        String usedScheme = server.reverseProxy == null ? null : clientScheme(live, channel, request.headers());
        java.util.function.Predicate<String> unwanted = null;
        if (server.reverseProxy != null && !agentTunnel && mitmHostAndPort == null) {
            // Now, for all that judges, changes or records the request: nothing of it is a client's word on itself.
            boolean trusted = live.trustedProxies.trusts(flowContext.connectionClientAddress());
            boolean tells = live.forwardedHeaders != org.microproxy.ForwardedHeadersAction.KEEP;
            channel.flowContext().forwardedFields(ForwardedHeaders.apply(live.forwardedHeaders, request.headers(),
                    new ForwardedHeaders.Client(channel.flowContext().connectionClientAddress(), trusted, live.trustedProxies, usedScheme),
                    live.trustedProxyHeader, host -> forwardedHost(live, host)));
            unwanted = name -> tells && ForwardedHeaders.tells(name) || !trusted && ProtectedHeaders.namesClientCertificate(name);
        }
        // A CONNECT or an absolute-form request inside a session goes to the session's server,
        // which the client takes for its proxy; so does everything inside the tunnel one opened.
        Hop hop = via;
        channel.flowContext().forwardedVia(mitmHostAndPort != null && isProxyRequest(request) ? mitmHostAndPort
                : hop != null ? hop.proxy : null);
        // First, so that what the tracer adds (an X-Request-Id) is seen by everything after it.
        FlowTrace trace = server.tracer == FlowTracer.NOOP ? FlowTrace.NONE : startTrace(channel.flowContext(), request);
        HttpRequest snapshot = null;
        if (!server.trackers.isEmpty()) {
            // Trackers get a snapshot: the request itself is rewritten while it is proxied.
            snapshot = copy(request);
            HttpRequest received = snapshot;
            server.trackers.fire(t -> t.requestReceivedFromClient(channel.flowContext(), received));
        }
        MessageBody body;
        try {
            body = channel.requestBody(request);
        } catch (HttpParseException e) {
            channel.flowContext().addResponseFlag(ResponseFlag.DOWNSTREAM_PROTOCOL_ERROR);
            channel.flowContext().setResponseCodeDetails("downstream_protocol_error");
            channel.reject(e.status());
            recordRejected(channel.flowContext(), kind(channel), snapshot, e.status());
            return false;
        }
        if (snapshot != null) body = new CountedBody(body, channel.flowContext());
        // Its trailers too, once read, before they go on (outermost, for HeaderNameRules.refused).
        java.util.function.Predicate<String> not = tokens == null ? unwanted : unwanted == null ? live.jwt::writes : unwanted.or(live.jwt::writes);
        if (login != null) {
            java.util.function.Predicate<String> logsIn = name -> TunnelIdentity.sameField(name, HttpHeaderNames.PROXY_AUTHORIZATION.toString());
            not = not == null ? logsIn : not.or(logsIn);
        }
        body = HeaderNameRules.checkTrailers(underscores, not, body, channel.flowContext(), server.stats.http);
        // (From here on, what is changed in the head is taken out of the trailers: trailersToServer. What was taken out
        // before is judged by its own rules: above, by TunnelIdentity.arrived, and the path before a rewrite here.)
        if (body.hasBody()) {
            HeaderChanges.track(request.headers(), agentTunnel ? name -> false
                    : name -> TunnelIdentity.sameField(name, RouteTable.ORIGINAL_PATH));
        }
        boolean keepAlive = channel.clientKeepAlive(request);
        if (http1RequestLimitReached(channel, request)) {
            // max_requests_per_connection: this is the last request; its response says Connection: close.
            retire(Retirement.MAX_REQUESTS);
        }
        if (keepAlive && !implicitConnect && socksConnect == 0 && channel instanceof Http1ClientChannel
                && !ProxyUtils.isCONNECT(request) && !drained.get()
                && server.overload.acts(org.microproxy.OverloadAction.DISABLE_HTTP_KEEPALIVE)) {
            // disable_http_keepalive: this is the last request; its response says Connection: close (below).
            retire(Retirement.OVERLOAD);
        }
        if (keepAlive && !implicitConnect && socksConnect == 0 && channel instanceof Http1ClientChannel
                && !ProxyUtils.isCONNECT(request) && (drained.get() || server.drainClose())) {
            // Draining: the response says Connection: close. (HTTP/2 and HTTP/3 connections are sent GOAWAY.)
            keepAlive = false;
            markDrained();
        }
        // Before the health check, routing, authentication, filters and scripts see the path (the
        // trackers' snapshot above keeps it as sent), and before the exchange keeps its URI.
        // (A target that is refused is so before normalization could answer it with a redirect.)
        String badTarget = ProxyUtils.clientTargetRefusal(request);
        PathNormalizer.Result pathResult = badTarget == null ? normalizePath(live, request) : null;
        Exchange ex = new Exchange(channel, request, body, keepAlive,
                live);
        ex.trace = trace;
        ex.logRequest = snapshot;
        ex.tokens = tokens;
        ex.groupLogin = login;
        hold(ex);
        ex.kind = kind(channel);
        ex.implicit = implicitConnect;
        ex.socks = socksConnect;
        implicitConnect = false;
        socksConnect = 0;
        long requestStart = ex.flow.startNanos();
        // Armed once the filters are made (they may choose another limit), still counted from here.
        ex.durationStart = requestStart != 0 ? requestStart : System.nanoTime();
        if (ex.kind == FlowRecord.Kind.HTTP1) cxCarries(1);
        // First: whatever else would refuse the request, RFC 9112 section 3.2 makes it a 400.
        if (channel instanceof Http1ClientChannel && !ProxyUtils.oneHost(request.headers())) return refuseHost(ex);
        if (server.overload.acts(org.microproxy.OverloadAction.STOP_ACCEPTING_REQUESTS)) {
            // Before the health check, authentication and the filters, as Envoy refuses it.
            return overloaded(ex);
        }
        if (pathResult != null && pathResult.verdict() != PathNormalizer.Verdict.FORWARD) {
            return answerPathNormalization(ex, pathResult);
        }
        if (badTarget == null) badTarget = ProxyUtils.clientTargetRefusal(request);
        // (Not on an agent's tunnel, which refuses what is not its own, nor an extended CONNECT of a
        // protocol the proxy does not know, which is none to a host and port.)
        if (ProxyUtils.isCONNECT(request) && agentTcp == null && channel.tunnelProtocol() == null
                && !ProxyUtils.namesPort(request.uri())) {
            badTarget = "a CONNECT names a host and a port";
        }
        if (badTarget != null) return refuseTarget(ex, badTarget);
        // ws:// and wss:// as everything that reads URLs knows them: the server's, over TLS or not. (As
        // the client sent it, then: not as a redirect.)
        request.setUri(ProxyUtils.httpScheme(request.uri()));
        ex.originalUri = request.uri();
        if (server.healthCheckPath != null && !ex.implicit && ex.socks == 0 && mitmHostAndPort == null
                && isHealthCheck(request)) {
            HttpResponse answer = server.healthCheckResponse();
            if (answer != null) {
                // Before authentication and the filters, as a load balancer's probe expects.
                requestStarted(ex);
                try {
                    return respondDirect(ex, answer, false, ResponseSource.PROXY);
                } finally {
                    recordExchange(ex);
                }
            }
        }
        if (server.reverseProxy != null && !ex.implicit && !ProxyUtils.isCONNECT(request)) {
            String badHost = ProxyUtils.reverseHostRefusal(request);
            if (badHost != null) return refuseTarget(ex, badHost);
            reverseProxyTarget(live, request);
            if (live.routes != null) ex.clientScheme = usedScheme;
            ex.clientHttps = "https".equals(usedScheme);
            ex.originalUri = request.uri();
            ex.filtersHost = request.headers().get(HttpHeaderNames.HOST);
            // (As the filters' URL has it: RewriteRules makes it.)
            ex.filtersScheme = org.microproxy.extras.RewriteRules.scheme(channel.flowContext());
        }
        if (server.relay != null && server.relay.sameListener() && !ex.implicit && ex.socks == 0
                && mitmHostAndPort == null && isTunnelPath(request)) {
            // Where agents upgrade (tunnelUpgrade): nothing else there is a user's, or reaches a backend.
            ex.flow.addResponseFlag(ResponseFlag.NO_ROUTE_FOUND);
            ex.flow.setResponseCodeDetails("tunnel_path");
            requestStarted(ex);
            try {
                return respondDirect(ex, errorResponse(ex, HttpResponseStatus.NOT_FOUND, "Not Found"), false,
                        ResponseSource.PROXY);
            } finally {
                recordExchange(ex);
            }
        }
        if (mitmHostAndPort != null && !ProxyUtils.isCONNECT(request) && !ProxyUtils.isAbsoluteUri(request.uri())) {
            // The session's server is the CONNECT target (or the SNI's host): a request that names
            // another is for a server this connection does not reach. Before authentication and the
            // filters, which may still send a request elsewhere on purpose (map_remote).
            String named = hostOutsideSession(ex);
            if (named != null) {
                server.hosts.mismatch(hostWhere(), named, mitmHostAndPort, "421");
                ex.flow.setResponseCodeDetails("misdirected_request");
                requestStarted(ex);
                try {
                    return respondDirect(ex, errorResponse(ex, HttpResponseStatus.valueOf(421), "Misdirected Request"),
                            false, ResponseSource.PROXY);
                } finally {
                    recordExchange(ex);
                }
            }
        }
        if (server.reverseProxy != null && !agentTunnel && mitmHostAndPort == null) removeClientCertificateFields(live, request);
        TunnelTcp tcp = agentTcp;
        if (tcp != null && ProxyUtils.isCONNECT(request)) {
            // The relay names the backend: the agent's filters see the host the port is opened on.
            tcp.resolve(request);
        }

        // Before a login is asked for, by the proxy or by a filter: over http its password would be in clear.
        RouteTable.Answered secure = ex.clientScheme == null ? null : live.routes.redirectToHttps(request, ex.clientScheme);
        if (secure != null) {
            requestStarted(ex);
            try {
                return answerByRoute(ex, secure.route(), secure.location());
            } finally {
                // Answered before its filters were made: no exchangeEnded, but a record.
                recordExchange(ex);
            }
        }

        // (A stream's user is known from here: the bytes it carried so far are reported as its. On a
        // relay without a proxy authenticator, once its backend's access rule decided it:
        // authorizeTunnelBackend.)
        if (live.proxyAuthenticator == null && server.relay == null) ex.flow.settleBytes();
        if (live.proxyAuthenticator != null) {
            // Requests in an intercepted session (HTTP/2 streams included) are covered by the
            // CONNECT that started it. Streams of an h2c connection, which run concurrently,
            // each authenticate on their own. On a relay, withProxyAuthenticator applies globally
            // to every backend before routing; per-backend authentication (RelayOptions.userAuthenticator
            // and RelayOptions.Access) cannot be combined with it and runs after routing instead.
            HttpResponse refusal = null;
            if (mitmHostAndPort != null && !stillLoggedIn(live)) {
                // The user who opened the session is gone, or logs in otherwise now; and nobody can log in inside it.
                ex.flow.setResponseCodeDetails("session_login_changed");
                requestStarted(ex);
                try {
                    FullHttpResponse forbidden = errorResponse(ex, HttpResponseStatus.FORBIDDEN, "Forbidden");
                    HttpUtil.setKeepAlive(forbidden, false);
                    respondDirect(ex, forbidden, false, ResponseSource.PROXY);
                    return false;
                } finally {
                    recordExchange(ex);
                }
            }
            // (Over HTTP/1 the authenticator sees whom the connection authenticated as before; an
            // HTTP/2 or HTTP/3 stream it sees as no one's, its flow being its own: streamOpened.)
            ex.flow.authenticated();
            if (mitmHostAndPort == null && channel.multiplexed()) {
                refusal = authenticateStream(ex);
            } else if (mitmHostAndPort == null && mustAuthenticate(ex)) {
                refusal = authenticate(ex);
            }
            ex.flow.settleBytes();
            if (refusal != null) {
                ex.flow.addResponseFlag(ResponseFlag.UNAUTHORIZED_EXTERNAL_SERVICE);
                ex.flow.setResponseCodeDetails("auth_rejected");
                requestStarted(ex);
                try {
                    return respondDirect(ex, refusal, false, ResponseSource.PROXY);
                } finally {
                    // Refused before its filters were made: no exchangeEnded, but a record.
                    recordExchange(ex);
                }
            }
            ex.flow.ownUser(clientDetails.getUserName());
            String presentedLogin = mitmHostAndPort == null && channel.multiplexed()
                    ? request.headers().get(HttpHeaderNames.PROXY_AUTHORIZATION) : authenticatedWith;
            // The credentials were for this proxy, whatever their scheme: never forward them. Inside
            // an intercepted session they are the intercepted server's (a CONNECT forwarded there).
            if (mitmHostAndPort == null) request.headers().remove(HttpHeaderNames.PROXY_AUTHORIZATION);
            ex.loginWith = presentedLogin;
            ex.loggedInAs = ex.flow.principal();
            judged("login");
            if (disallowedNow(ex)) {
                // (Its filters are not made yet: nothing else would record it.)
                requestStarted(ex);
                recordExchange(ex);
                throw disallowed();
            }
            // The credential may be used from some addresses only: judged on every request, as a hop in front
            // may send requests of different clients on one connection. (A session's CONNECT was judged.)
            HttpResponse sourceRefusal = mitmHostAndPort == null ? refuseSource(ex) : null;
            if (sourceRefusal != null) {
                ex.flow.setResponseCodeDetails("credential_source_denied");
                requestStarted(ex);
                try {
                    return respondDirect(ex, sourceRefusal, false, ResponseSource.PROXY);
                } finally {
                    recordExchange(ex);
                }
            }
        }

        HttpResponse local = answerLocally(ex);
        if (local != null) {
            requestStarted(ex);
            try {
                return respondDirect(ex, local, true, ResponseSource.PROXY);
            } finally {
                // Answered before its filters were made: no exchangeEnded, but a record.
                recordExchange(ex);
            }
        }

        if (ex.tokens != null) {
            // Before the request counts as let in, or takes a place; and before the filters, which know who it
            // is then, and answer (a cache) only whom the route lets in.
            // (Nor one whose path hides which route that is: no filter answers it.)
            RouteTable.Arrival arrival = live.routes.arriving(request, ex.clientScheme);
            HttpRequest arrived = copy(request);
            HttpResponse refusal = arrival.refused() ? errorResponse(ex, HttpResponseStatus.BAD_REQUEST,
                    "Bad Request: the route of the request is ambiguous")
                    : arrival.route() == null ? null : authorize(ex, arrival.route());
            if (refusal != null) {
                requestStarted(ex);
                try {
                    return respondDirect(ex, refusal, true, ResponseSource.PROXY);
                } finally {
                    // Refused before its filters were made: no exchangeEnded, but a record.
                    recordExchange(ex);
                }
            }
            ex.arrived = new Exchange.Arrived(arrived, ex.jwtRule, ex.flow.verifiedIdentity().orElse(null));
        }

        if (!placeForTunnel(ex)) {
            requestStarted(ex);
            try {
                return respondDirect(ex, errorResponse(ex, HttpResponseStatus.SERVICE_UNAVAILABLE, "Too many connections"),
                        false, ResponseSource.PROXY);
            } finally {
                recordExchange(ex);
            }
        }
        // (A relay's backends may each ask for a login of their own: authorizeTunnelBackend.)
        Object user = ex.flow.principal();
        org.microproxy.VerifiedIdentity identity = ex.flow.verifiedIdentity().orElse(null);
        // (Whom a token names is somebody else than a user of the same name.)
        if (user == null && identity != null) user = identity.id().map(id -> new TokensUser(id)).orElse(null);
        if (login != null) user = new GroupLogin.User(live.group.group(), login.user());
        if (server.relay == null && !letIn(ex, live.proxyAuthenticator != null || identity != null || login != null, user)) {
            requestStarted(ex);
            try {
                return placeLost(ex);
            } finally {
                recordExchange(ex);
            }
        }

        if ((server.relay != null || server.agent != null) && mitmHostAndPort == null) tunnelRequestArrived(ex);

        if (server.requestDecompression != null && !ProxyUtils.isCONNECT(request)) {
            // Before the filters, which then see a plain body and its head. (Read only when it is asked for. The
            // request for a WebSocket has none.)
            ex.body = DecompressedBody.of(ex.body, request, server.requestDecompression, server.stats.requestDecompressor);
            if (ex.body instanceof DecompressedBody d) ex.decompressed = d;
        }

        // With no filters configured, skip the request copy the filters API hands them.
        HttpFilters filters = NOOP;
        if (live.filtersSource.getClass() != HttpFiltersSourceAdapter.class) {
            HttpRequest original = copy(request);
            ex.reached = new ClientFlowContext.Reached() {
                @Override
                public String authority(HttpRequest r) {
                    return reachedAuthority(ex, r);
                }

                @Override
                public boolean verified(HttpRequest r) {
                    return namesItsServer(ex, r);
                }
            };
            ex.flow.reached(ex.reached);
            ex.flow.openFilterConfigs();
            RouteTable routes = live.routes;
            // The route as the request arrived, for the filters (a script's filter_config), looked for when asked.
            if (routes != null) {
                HttpRequest arrived = copy(request);
                String scheme = ex.clientScheme;
                ex.flow.arrivingRoute(() -> routes.arriving(arrived, scheme));
            }
            filters = live.filtersSource.filterRequest(original, ex.flow);
            // Built filters that a source (such as a lambda) returned as they are still get the
            // per-exchange state their logger needs; bound ones return themselves.
            if (filters instanceof HttpFiltersBuilder.Built built) filters = built.filterRequest(original, ex.flow);
        }
        // The filters read their per-route configs from now on: none is set after this.
        ex.flow.fixFilterConfigs();
        ex.filters = filters != null ? filters : NOOP;
        requestStarted(ex);
        // (From here on the filters are told of the end, whatever ends it: also one of theirs that throws.)
        try {
            java.time.Duration streamIdle = ex.filters.streamIdleTimeout();
            if (streamIdle != null) streamIdleTimeout(channel, streamIdle);
            java.time.Duration maxDuration = ex.filters.maxStreamDuration();
            ex.ownMaxDuration = maxDuration != null;
            // Inside the try, whose finally disarms it: nothing that fails can leave it scheduled.
            armDuration(ex, maxDuration != null ? maxDuration : ex.policy.maxStreamDuration());
            return handleFilteredRequest(ex);
        } catch (ClientFailure e) {
            if (ex.durationUp() && !ex.durationHandled) return durationReached(ex, null);
            RequestTimeoutException timeout = RequestTimeoutException.in(e);
            if (timeout != null) return requestTimedOut(ex, timeout);
            RequestDecodeException bad = RequestDecodeException.in(e);
            if (bad != null) return bodyNotDecoded(ex, bad);
            clientFailed(ex, e);
            throw e;
        } catch (RequestTimeoutException e) {
            // A body buffered for the filters (aggregateRequest) came too slowly.
            return requestTimedOut(ex, e);
        } catch (RequestDecodeException e) {
            return bodyNotDecoded(ex, e);
        } catch (HeldBytes.ExhaustedException e) {
            // (A filter's decoding of the request's body.)
            return requestWithoutRoom(ex, server.heldBytes.limit());
        } catch (SocketTimeoutException e) {
            if (ex.durationUp() && !ex.durationHandled) return durationReached(ex, null);
            ex.flow.addResponseFlag(ResponseFlag.STREAM_IDLE_TIMEOUT);
            ex.flow.defaultResponseCodeDetails("stream_idle_timeout");
            throw e;
        } finally {
            endExchange(ex);
            recordExchange(ex);
        }
    }

    /**
     * Normalizes the path of {@code request} (not a {@code CONNECT}) when the proxy is configured
     * to, setting its normalized URI unless it is refused.
     *
     * @return the outcome, or null when paths are left alone
     */
    private PathNormalizer.Result normalizePath(LiveSettings live, HttpRequest request) {
        if (live.pathNormalizer == null || ProxyUtils.isCONNECT(request)) return null;
        PathNormalizer.Result result = live.pathNormalizer.normalize(request.uri());
        if (result.verdict() != PathNormalizer.Verdict.REJECT && !result.uri().equals(request.uri())) {
            request.setUri(result.uri());
        }
        return result;
    }

    /**
     * Answers a request that path normalization refused ({@code 400}) or redirects ({@code 307}
     * to its unescaped path), before authentication and the filters, as Envoy does.
     */
    /**
     * Removes the fields in which a hop names its client's certificate to the servers behind it
     * ({@link ProtectedHeaders#CLIENT_CERTIFICATE}), unless the peer is a trusted proxy: a client's own
     * word for who it is does not pass. (On an agent's tunnel the relay has judged them.)
     */
    private void removeClientCertificateFields(LiveSettings live, HttpRequest request) {
        List<String> named = null;
        for (Map.Entry<String, String> field : request.headers()) {
            if (!ProtectedHeaders.namesClientCertificate(field.getKey())) continue;
            if (named == null) named = new ArrayList<>();
            named.add(field.getKey());
        }
        if (named == null) return;
        if (live.trustedProxies.trusts(flowContext.connectionClientAddress())) return;
        named.forEach(request.headers()::remove);
    }

    /** What the proxy answers to {@code OPTIONS} and refuses {@code TRACE} with: the methods it forwards. */
    private static final String ALLOWED_METHODS = "GET, HEAD, POST, PUT, DELETE, PATCH, OPTIONS";

    /** The request headers that a reflected {@code TRACE} leaves out (RFC 9110 section 9.3.8). */
    private static final List<String> SENSITIVE_REQUEST_HEADERS = List.of(HttpHeaderNames.AUTHORIZATION,
            HttpHeaderNames.PROXY_AUTHORIZATION, "Cookie");

    /**
     * Answers what the proxy does not forward: a request that has been through this proxy already
     * (its {@code Via} names the proxy's pseudonym, RFC 9110 section 7.6.3), {@code 508}; a {@code
     * TRACE} while {@code allow_trace} is off, {@code 405}; a {@code TRACE} or {@code OPTIONS} with
     * {@code Max-Forwards: 0} (RFC 9110 section 7.6.2), which the proxy answers as the server it is;
     * a malformed {@code Max-Forwards}, {@code 400}. With a {@code Max-Forwards} above zero the
     * request goes on with it decremented.
     *
     * @return the answer, or null when the request goes on
     */
    private HttpResponse answerLocally(Exchange ex) {
        if (ex.implicit || ex.socks != 0) return null;
        HttpRequest request = ex.request;
        HttpHeaders headers = request.headers();
        ProxyStats.HttpStats stats = server.stats.http;
        if (ProxyUtils.viaNames(headers, server.proxyAlias)) {
            stats.rqLoopDetected.inc();
            ex.flow.setResponseCodeDetails("loop_detected");
            // (Not its URL, whose user information and query may be secrets.)
            String named = ProxyUtils.isCONNECT(request) ? request.uri() : ProxyUtils.authority(request);
            LOG.log(Level.WARNING, ex.log + "refusing " + request.method() + " " + DestinationGuard.printable(named)
                    + ": its Via already names this proxy (" + server.proxyAlias + ")");
            refused(DecisionLog.Kind.LOOP, "via", request);
            return errorResponse(ex, HttpResponseStatus.valueOf(508, "Loop Detected"),
                    "Loop Detected: this request has already been through this proxy");
        }
        boolean trace = HttpMethod.TRACE.equals(request.method());
        if (trace && !ex.live.allowTrace) {
            stats.rqTraceRefused.inc();
            ex.flow.setResponseCodeDetails("trace_refused");
            refused(DecisionLog.Kind.TRACE, "not_allowed", request);
            FullHttpResponse refused = errorResponse(ex, HttpResponseStatus.METHOD_NOT_ALLOWED, "TRACE is not allowed");
            refused.headers().set("Allow", ALLOWED_METHODS);
            return refused;
        }
        if (!trace && !HttpMethod.OPTIONS.equals(request.method())) return null;
        List<String> fields = headers.getAll(HttpHeaderNames.MAX_FORWARDS);
        if (fields.isEmpty()) return null;
        String digits = fields.size() == 1 ? HttpHeaders.trimOws(fields.getFirst()) : "";
        if (digits.isEmpty() || !digits.chars().allMatch(c -> c >= '0' && c <= '9')) {
            ex.flow.setResponseCodeDetails("invalid_max_forwards");
            refused(DecisionLog.Kind.LOOP, "invalid_max_forwards", request);
            return errorResponse(ex, HttpResponseStatus.BAD_REQUEST, "Bad Request: invalid Max-Forwards");
        }
        java.math.BigInteger remaining = new java.math.BigInteger(digits);
        if (remaining.signum() > 0) {
            headers.set(HttpHeaderNames.MAX_FORWARDS, remaining.subtract(java.math.BigInteger.ONE).toString());
            return null;
        }
        stats.rqMaxForwardsAnswered.inc();
        ex.flow.setResponseCodeDetails("max_forwards_zero");
        if (trace) {
            // The request as received, without what is likely to be sensitive.
            StringBuilder sb = new StringBuilder(request.method().name()).append(' ').append(request.uri()).append(' ')
                    .append(request.protocolVersion().text()).append("\r\n");
            for (int i = 0; i < headers.size(); i++) {
                String name = headers.nameAt(i);
                if (SENSITIVE_REQUEST_HEADERS.stream().noneMatch(name::equalsIgnoreCase)) {
                    sb.append(name).append(": ").append(headers.valueAt(i)).append("\r\n");
                }
            }
            sb.append("\r\n");
            FullHttpResponse echo = errorResponse(ex, HttpResponseStatus.OK, sb.toString());
            echo.headers().set(HttpHeaderNames.CONTENT_TYPE, "message/http");
            return echo;
        }
        FullHttpResponse options = errorResponse(ex, HttpResponseStatus.OK, null);
        options.headers().set("Allow", ALLOWED_METHODS + (ex.live.allowTrace ? ", TRACE" : ""));
        return options;
    }

    private boolean answerPathNormalization(Exchange ex, PathNormalizer.Result result) throws IOException {
        HttpResponse answer;
        if (result.verdict() == PathNormalizer.Verdict.REDIRECT) {
            server.stats.http.rqRedirectedWithNormalizedPath.inc();
            answer = ProxyUtils.createFullHttpResponse(HttpVersion.HTTP_1_1,
                    HttpResponseStatus.valueOf(307, "Temporary Redirect"), null);
            answer.headers().set(HttpHeaderNames.LOCATION, result.location());
        } else {
            server.stats.http.rqFailedPathNormalization.inc();
            answer = errorResponse(ex, HttpResponseStatus.BAD_REQUEST, "Bad Request: path normalization failed");
        }
        ex.flow.setResponseCodeDetails("path_normalization_failed");
        requestStarted(ex);
        try {
            return respondDirect(ex, answer, false, ResponseSource.PROXY);
        } finally {
            // Answered before its filters were made: no exchangeEnded, but a record.
            recordExchange(ex);
        }
    }

    /**
     * Answers {@code 400} to a request whose target is in no form the proxy takes ({@link
     * ProxyUtils#clientTargetRefusal}), before authentication, the filters, the cache and the routes, all
     * of which judge requests by their URL, see it.
     */
    private boolean refuseTarget(Exchange ex, String reason) throws IOException {
        ex.flow.addResponseFlag(ResponseFlag.DOWNSTREAM_PROTOCOL_ERROR);
        ex.flow.setResponseCodeDetails("invalid_request_target");
        requestStarted(ex);
        try {
            return respondDirect(ex, errorResponse(ex, HttpResponseStatus.BAD_REQUEST, "Bad Request: " + reason), false,
                    ResponseSource.PROXY);
        } finally {
            // Answered before its filters were made: no exchangeEnded, but a record.
            recordExchange(ex);
        }
    }

    /**
     * Counts an HTTP/1 request against {@code max_requests_per_connection}: whether the connection
     * has carried that many with it, and it is one whose response can say {@code Connection: close}
     * (not a {@code CONNECT}, whose connection becomes the tunnel's; one inside a session the
     * proxy intercepts is the session's connection's). Runs on the connection's thread.
     */
    private boolean http1RequestLimitReached(ClientChannel channel, HttpRequest request) {
        if (!(channel instanceof Http1ClientChannel)) return false;
        int max = maxRequestsPerConnection(1);
        if (max <= 0) return false;
        http1Requests++;
        return http1Requests >= max && !implicitConnect && socksConnect == 0 && !ProxyUtils.isCONNECT(request);
    }

    /**
     * Whether {@code ex}'s response, not begun yet, is the last on its HTTP/1 connection and says
     * {@code Connection: close}: the connection was told to go away (the proxy's drain, a lifetime
     * limit) after the request arrived, and closes after the response either way. (As Envoy, which
     * says it on every HTTP/1 response a draining connection begins but a tunnel's.)
     */
    private boolean goingAwayAfter(Exchange ex) {
        return drained.get() && ex.channel instanceof Http1ClientChannel;
    }

    /**
     * (Re)arms {@code ex}'s {@code max_stream_duration} timer for {@code limit}, counted from the
     * request's start ({@link Exchange#durationStart}): its filters' ({@link
     * HttpFilters#maxStreamDuration()}), else the policy's, once the filters are made. Zero turns
     * it off. The reads of the request body are under the same deadline ({@link
     * ClientChannel#maxDurationDeadline}), so an exchange whose client stops sending its body ends
     * at it too. A {@code CONNECT}, one the proxy made up too, is timed until it is answered
     * ({@link Exchange#answerConnect}). An upgrade (an HTTP/1 {@code Upgrade}, a WebSocket or
     * CONNECT-UDP over HTTP/2 or HTTP/3, which arrive as a {@code GET}) is timed until its {@code
     * 101} (or {@code 200}) is relayed. Then the timer stops.
     */
    private void armDuration(Exchange ex, java.time.Duration limit) {
        java.util.concurrent.ScheduledFuture<?> previous = ex.durationTimer;
        if (previous != null) {
            ex.durationTimer = null;
            previous.cancel(false);
        }
        int arming;
        long nanos = limit == null || ex.durationDisarmed ? 0 : ByteReader.nanos(limit);
        ex.durationLock.lock();
        try {
            // A timer already running for the previous limit no longer acts.
            arming = ++ex.durationArming;
            ex.durationNanos = nanos;
            if (ex.durationExceeded && !ex.durationHandled && ex.durationUpstream == null && !ex.responseStarted
                    && (nanos <= 0 || System.nanoTime() - ex.durationStart < nanos)) {
                // The previous limit expired while the filters were being made: the timer found
                // nothing to abort (no server connection, no response yet), so the new one decides,
                // unless it has passed too.
                ex.durationExceeded = false;
            }
        } finally {
            ex.durationLock.unlock();
        }
        if (limit == null || limit.isZero() || ex.durationDisarmed) {
            ex.channel.maxDurationDeadline(null);
            return;
        }
        ex.channel.maxDurationDeadline(new ClientChannel.ReadDeadline(ex.durationStart, ByteReader.nanos(limit)));
        ex.durationTimer = server.exchangeDeadlines.arm(ex.durationStart, limit, () -> durationExpired(ex, arming));
    }

    /**
     * {@code ex}'s {@code max_stream_duration} expired (on a thread of its own): marks it, and
     * aborts what its thread waits on, without writing to the client, so that thread ends the
     * exchange ({@link #durationReached}). Before the response starts, only the server connection
     * in use is closed, so the client can still get its {@code 408}; a read of the request body
     * ends at the same deadline on its own ({@link ClientChannel#maxDurationDeadline}), and so does
     * each wait while the server connection is set up ({@link Exchange#within}). Once the response
     * has started, the client's stream is reset too (an HTTP/1 connection closed), however its
     * thread is blocked.
     */
    private void durationExpired(Exchange ex, int arming) {
        ServerConnection conn;
        ex.durationLock.lock();
        try {
            if (ex.durationDisarmed || ex.durationExceeded || ex.durationArming != arming) return;
            ex.durationExceeded = true;
            conn = ex.durationUpstream;
            ex.durationUpstream = null;
            LOG.log(Level.DEBUG, ex.log + "max_stream_duration reached"
                    + (ex.responseStarted ? " mid-response" : "") + (conn != null ? "; closing " + conn : ""));
            // Under the lock: the response cannot be completed meanwhile (disarmDuration waits),
            // so a kept-alive HTTP/1 connection is never closed under its next request.
            if (ex.responseStarted) {
                if (ex.channel instanceof Http1ClientChannel h1) {
                    h1.abortSocket();
                } else {
                    ex.channel.close();
                }
            }
        } finally {
            ex.durationLock.unlock();
        }
        // Taken from the exchange, which therefore never reuses it.
        if (conn != null) conn.close();
    }

    /**
     * Ends {@code ex}, whose {@code max_stream_duration} expired ({@link #durationExpired}), on its
     * own thread: counted ({@code downstream_rq_max_duration_reached}) and flagged ({@code DT},
     * details {@code max_duration_timeout}); answered {@code 408} as Envoy does if its response has
     * not started, else reset (an HTTP/1 connection closed). {@code conn}, the server connection
     * it was using, if any, is closed unless it was given back.
     */
    private boolean durationReached(Exchange ex, ServerConnection conn) {
        if (conn != null && ex.releasedServer != conn) closeAtLimit(conn);
        // Under the lock: a timer still deciding whether the response has started must not take the
        // 408 for it, and reset that.
        ex.durationLock.lock();
        try {
            ex.durationHandled = true;
        } finally {
            ex.durationLock.unlock();
        }
        server.stats.http.rqMaxDurationReached.inc();
        ex.flow.addResponseFlag(ResponseFlag.DURATION_TIMEOUT);
        ex.flow.setResponseCodeDetails("max_duration_timeout");
        if (ex.responseStarted || ex.completed) {
            abortClient(ex);
            return false;
        }
        FullHttpResponse response = errorResponse(ex, HttpResponseStatus.REQUEST_TIMEOUT, "downstream duration timeout");
        HttpUtil.setKeepAlive(response, false);
        try {
            respondDirect(ex, response, true, ResponseSource.PROXY);
        } catch (IOException e) {
            LOG.log(Level.DEBUG, ex.log + "client left before its 408: " + e);
            abortClient(ex);
        }
        return false;
    }

    /**
     * The request's filters chose its stream idle timeout ({@link HttpFilters#streamIdleTimeout()}):
     * reads of an HTTP/2 or HTTP/3 stream's body wait that long from now on. HTTP/1 has no stream.
     */
    private static void streamIdleTimeout(ClientChannel channel, java.time.Duration timeout) {
        int millis = Http2StreamChannel.readTimeoutMillis(timeout, 0);
        if (channel instanceof Http2StreamChannel stream) {
            stream.setReadTimeout(millis);
        } else if (channel instanceof Http3StreamChannel stream) {
            stream.setReadTimeout(millis);
        }
    }

    /**
     * A read of {@code ex}'s request passed one of its deadlines ({@code request_timeout}, or the
     * stream idle timeout; its {@code max_stream_duration} is {@link #durationReached}): counted ({@code downstream_rq_timeout}, {@code
     * downstream_rq_idle_timeout} with {@code SI}), then, as Envoy does, answered {@code 408} if
     * its response has not started, else reset (an HTTP/1 connection closed). The client
     * connection (an HTTP/2 or HTTP/3 stream, the stream) never stays open: the request is unread.
     */
    private boolean requestTimedOut(Exchange ex, RequestTimeoutException timeout) {
        LOG.log(Level.DEBUG, ex.log + timeout.getMessage());
        // (The timer expired first, while the exchange did something else.)
        if (ex.durationUp() && !ex.durationHandled) return durationReached(ex, null);
        if (timeout.maxDuration()) {
            // The body's read deadline (max_stream_duration) came as soon as its timer, or sooner:
            // the exchange ends here, and the timer may no longer act.
            ex.durationLock.lock();
            try {
                ex.durationExceeded = true;
            } finally {
                ex.durationLock.unlock();
            }
            ex.disarmDuration();
            return durationReached(ex, null);
        }
        if (timeout.streamIdle()) {
            server.stats.http.rqIdleTimeout.inc();
            ex.flow.addResponseFlag(ResponseFlag.STREAM_IDLE_TIMEOUT);
        } else {
            server.stats.http.rqTimeout.inc();
        }
        ex.flow.setResponseCodeDetails(timeout.details());
        if (ex.responseStarted || ex.completed) {
            if (!timeout.streamIdle()) ex.flow.addResponseFlag(ResponseFlag.LOCAL_RESET);
            ex.channel.close();
            return false;
        }
        FullHttpResponse response = errorResponse(ex, HttpResponseStatus.REQUEST_TIMEOUT, "Request Timeout");
        HttpUtil.setKeepAlive(response, false);
        try {
            respondDirect(ex, response, true, ResponseSource.PROXY);
        } catch (IOException e) {
            LOG.log(Level.DEBUG, ex.log + "client left before its 408: " + e);
            ex.channel.close();
        }
        return false;
    }

    /**
     * {@code ex}'s compressed body is malformed or over a limit: {@code 400} or {@code 413} if its response has not
     * started, else reset (an HTTP/1 connection closed). The server connection it was being sent on is closed
     * already, before the body's end. The client's does not stay open, as the rest of the body is unread.
     */
    private boolean bodyNotDecoded(Exchange ex, RequestDecodeException e) {
        LOG.log(Level.DEBUG, ex.log + "not relaying a compressed request body", e);
        if (e.withoutRoom()) ex.flow.setResponseCodeDetails("held_bodies_full");
        ProxyFailure failure = e.tooLarge() ? new ProxyFailure.RequestTooLarge((int) Math.min(e.limit(), Integer.MAX_VALUE))
                : new ProxyFailure.BadRequest(e.getMessage());
        if (ex.responseStarted || ex.completed) {
            ex.flow.failure(failure);
            abortClient(ex);
            return false;
        }
        try {
            respondFailure(ex, failure, false);
        } catch (IOException left) {
            LOG.log(Level.DEBUG, ex.log + "client left before the answer to its body: " + left);
            abortClient(ex);
        }
        return false;
    }

    /**
     * A tunnel in a stream takes a place as a connection does, for as long as its stream lasts: it has
     * a socket to its server, and often a session of its own inside. False when there is none, and the
     * request is to be answered {@code 503}.
     */
    private boolean placeForTunnel(Exchange ex) {
        if (!ex.channel.multiplexed() || !ProxyUtils.isCONNECT(ex.request) && ex.channel.tunnelProtocol() == null) return true;
        DownstreamConnectionLimits.Permit connection = permit();
        if (connection == null) return true;
        DownstreamConnectionLimits.Permit place = connection.tunnel();
        if (place.admitted()) {
            ex.flow.tunnelPlace(place);
            if (place.beyondItsShare()) owner.beyondItsShare();
            return true;
        }
        server.overflowed(place, clientDetails.getClientAddress());
        ex.flow.setResponseCodeDetails("downstream_connection_limit");
        return false;
    }

    /**
     * The overload manager's {@code stop_accepting_requests} refuses {@code ex}: {@code 503} with the
     * {@code OM} response flag and the details {@code overload}, counted in {@code
     * downstream_rq_overload_close}. Its filters are never made.
     */
    private boolean overloaded(Exchange ex) throws IOException {
        server.stats.http.rqOverloadClose.inc();
        ex.flow.addResponseFlag(ResponseFlag.OVERLOAD_MANAGER);
        ex.flow.setResponseCodeDetails("overload");
        requestStarted(ex);
        try {
            return respondDirect(ex, errorResponse(ex, HttpResponseStatus.SERVICE_UNAVAILABLE, "Overloaded"), false,
                    ResponseSource.PROXY);
        } finally {
            recordExchange(ex);
        }
    }

    private void whereItWent(Exchange ex) {
        if (server.trackers.isEmpty() && server.tracer == FlowTracer.NOOP || ex.request == null) return;
        ex.recordServer = reachedAuthority(ex, ex.request);
        ex.recordVerified = namesItsServer(ex, ex.request);
    }

    /** Tells the filters, once, that {@code ex} is over (see {@link HttpFilters#exchangeEnded}). */
    private void endExchange(Exchange ex) {
        if (ex.ended) return;
        ex.ended = true;
        // (Now: a CONNECT's record may be written when the session it opened is over.)
        whereItWent(ex);
        ex.disarmDuration();
        if (ex.decompressed != null) ex.decompressed.close();
        try {
            ex.filters.exchangeEnded(ex.completed);
        } catch (RuntimeException e) {
            LOG.log(Level.WARNING, ex.log + "exchangeEnded threw", e);
        } finally {
            // (The flow may be its connection's, which goes on: it must not keep the exchange.)
            ex.flow.forget(ex.cacheUrls, ex.reached);
        }
        if (!ex.deferRecord) recordExchange(ex);
    }

    /** What the access log calls an exchange on {@code channel}, until it turns out to open a tunnel. */
    private static FlowRecord.Kind kind(ClientChannel channel) {
        return channel instanceof Http2StreamChannel ? FlowRecord.Kind.HTTP2
                : channel instanceof Http3StreamChannel ? FlowRecord.Kind.HTTP3 : FlowRecord.Kind.HTTP1;
    }

    /**
     * The client went away (or stopped sending) during {@code ex}: a downstream disconnect, or an
     * idle timeout when its read timed out. A reset stream has said so already ({@code DR}).
     */
    private static void clientFailed(Exchange ex, IOException e) {
        if (ex.completed) return;
        Runnable hook = clientFailing;
        if (Tls.TEST_HOOKS && hook != null) hook.run();
        ex.channel.clientFailed(e);
        if (ex.flow.hasResponseFlag(ResponseFlag.DOWNSTREAM_REMOTE_RESET)) return;
        // (So has one that the proxy reset at its connection's drain_timeout: DT.)
        if (ex.channel.multiplexed() && ex.flow.hasResponseFlag(ResponseFlag.DURATION_TIMEOUT)) return;
        // Refused trailers are not a disconnect: the flow already says why (DPE).
        if (HeaderNameRules.refused(ex.body)) return;
        boolean timedOut = false;
        for (Throwable t = e; t != null && !timedOut; t = t.getCause() == t ? null : t.getCause()) {
            timedOut = t instanceof SocketTimeoutException;
        }
        ex.flow.addResponseFlag(timedOut ? ResponseFlag.STREAM_IDLE_TIMEOUT : ResponseFlag.DOWNSTREAM_CONNECTION_TERMINATION);
        // (One that the proxy ended at its connection's drain_timeout has that as its details already.)
        ex.flow.defaultResponseCodeDetails(timedOut ? "stream_idle_timeout"
                : disconnected(ex));
    }

    /** The response code details of {@code ex}, which ended with its client's connection or stream: by whom that was ended. */
    private static String disconnected(Exchange ex) {
        return ex.channel.endedByProxy() ? "downstream_local_disconnect" : "downstream_remote_disconnect";
    }

    /** Records the response sent to the client for {@code ex}, and tells the trackers. */
    private void sent(Exchange ex, HttpResponse response, ResponseSource source) {
        ex.sentResponse = response;
        ex.sentSource = source;
        ex.flow.responseSource(source);
        server.trackers.fire(t -> t.responseSentToClient(ex.flow, response, source));
    }

    /** Counts {@code ex} as a request in progress, once. */
    private void requestStarted(Exchange ex) {
        if (ex.counted) return;
        ex.counted = true;
        server.stats.http.requestStarted(ex.kind);
        server.overload.requestStarted();
    }

    /**
     * Counts the end of {@code ex} in the stats and hands the trackers its access-log record (when
     * there are trackers), once.
     */
    private void recordExchange(Exchange ex) {
        if (ex.recorded) return;
        ex.recorded = true;
        if (!ex.ended) whereItWent(ex);
        letGo(ex.held);
        ex.over = true;
        // (Whoever ends it is closing the connection: no other request begins on that.)
        if (group != null && ex.disallowed && !ex.channel.multiplexed()) close();
        // (A stream's bytes are all reported before its record: later ones are the connection's.)
        ex.flow.endBytes();
        if (ex.counted) server.overload.requestEnded();
        ex.disarmDuration();
        ClientFlowContext flow = ex.flow;
        if (!ex.completed && !flow.hasResponseFlags() && flow.failureOrNull() == null) {
            // Abandoned without a reason of its own: the client side ended it.
            flow.addResponseFlag(ResponseFlag.DOWNSTREAM_CONNECTION_TERMINATION);
            flow.defaultResponseCodeDetails(disconnected(ex));
        }
        if (ex.disallowed && (!ex.completed || ex.lasts || ProxyUtils.isCONNECT(ex.request))) {
            settingsEnd(flow);
        }
        countExchange(ex);
        try {
            recordExchangeFlow(ex, flow);
        } finally {
            // Refused before its authentication, it was recorded as no one's; the connection is its user's again.
            flow.authenticated();
        }
    }

    /** Hands the trackers {@code ex}'s access-log record (when there are trackers). */
    private void recordExchangeFlow(Exchange ex, ClientFlowContext flow) {
        if (server.trackers.isEmpty() && server.tracer == FlowTracer.NOOP) return;
        FlowRecord.Kind kind = ex.kind;
        boolean http = kind.isHttp() && ex.sentResponse != null && ex.sentResponse.status().code() != 101;
        FlowTimings timings = flow.timings();
        long start = flow.startNanos();
        long duration = http && timings.total().isPresent() ? timings.responseCompleteNanos()
                : start == 0 ? -1 : Math.max(0, ClientFlowContext.now() - start);
        // (The record keeps the exchange's identity, its user and client address, as they are now:
        // no one's for one refused before its authentication; the next exchange's are not its own.)
        FlowRecord record = FlowRecord.builder(flow.snapshot(), kind)
                .request(ex.logRequest)
                .response(ex.sentResponse, ex.sentSource)
                .trailers(ex.sentTrailers)
                .time(flow.startMillis(), duration)
                .timings(timings)
                .bytes(flow.bytesReceived(), flow.bytesSent())
                .upstreamBytes(flow.upstreamSent(), flow.upstreamReceived())
                .upstream(flow.upstreamAddress(), flow.upstreamLocalAddress(), flow.upstreamCluster(),
                        flow.upstreamSslSession())
                .upstreamProtocol(flow.upstreamProtocol())
                .rewrittenPath(flow.rewrittenPath())
                .server(ex.recordServer, ex.recordVerified)
                .upstreamTransportFailureReason(flow.transportFailure())
                .serverHandshake(serverHandshake(ex))
                .downstreamLocalAddress(flow.localAddress())
                .outcome(flow.responseFlags(), flow.failure().orElse(null), flow.responseCodeDetails().orElse(null))
                .trace(ex.trace)
                .build();
        flowEnded(record);
    }

    /**
     * The server handshake mode {@code ex}'s record carries: its own, for an intercepted {@code
     * CONNECT}; for a request inside an intercepted session, the session's.
     */
    private MitmServerHandshake serverHandshake(Exchange ex) {
        if (ex.serverHandshake != null) return ex.serverHandshake;
        if (ex.kind == FlowRecord.Kind.TUNNEL || ex.kind == FlowRecord.Kind.SOCKS) return null;
        return mitmHostAndPort != null && !plainSession ? sessionServerHandshake : null;
    }

    /** Hands a finished exchange's or flow's record to the tracer, then to the trackers. */
    private void flowEnded(FlowRecord record) {
        if (server.tracer != FlowTracer.NOOP) {
            try {
                server.tracer.flowEnded(record);
            } catch (RuntimeException e) {
                LOG.log(Level.WARNING, "the tracer failed on " + record, e);
            }
        }
        server.trackers.fire(t -> t.flowEnded(record));
    }

    /** Asks the tracer for the trace of a request that just arrived; a failing tracer traces nothing. */
    private FlowTrace startTrace(ClientFlowContext flow, HttpRequest request) {
        FlowTrace trace;
        try {
            trace = server.tracer.startExchange(flow, request);
        } catch (RuntimeException e) {
            LOG.log(Level.WARNING, "[conn " + flow.getConnectionId() + "] the tracer failed", e);
            return FlowTrace.NONE;
        }
        if (trace == null) trace = FlowTrace.NONE;
        flow.trace(trace);
        return trace;
    }

    /**
     * Counts the end of {@code ex}: its response's class and time, the flags of a failed one, how
     * it was reset, and for a response from the cache or a recording, a request to the {@code
     * cache} or {@code replay} cluster (requests to servers are counted where they are sent).
     */
    private void countExchange(Exchange ex) {
        ProxyStats stats = server.stats;
        if (!stats.enabled) return;
        ClientFlowContext flow = ex.flow;
        countCredential(ex.live, flow);
        HttpResponse sent = ex.sentResponse;
        int status = sent == null ? 0 : sent.status().code();
        long start = flow.startNanos();
        long end = flow.markNanos(ClientFlowContext.RESPONSE_COMPLETE);
        long nanos = start == 0 ? -1 : Math.max(0, (end != 0 ? end : ClientFlowContext.now()) - start);
        long flags = flow.responseFlagBits();
        ProxyStats.HttpStats http = stats.http;
        if ((flags & (1L << ResponseFlag.DOWNSTREAM_REMOTE_RESET.ordinal())) != 0) {
            http.rqRxReset.inc();
        } else if (!ex.completed && ex.responseStarted
                && (flags & (1L << ResponseFlag.DOWNSTREAM_CONNECTION_TERMINATION.ordinal())) == 0) {
            // The proxy gave up on a response it had begun: it reset the stream, or closed the connection.
            http.rqTxReset.inc();
        }
        if (status == 413 && ex.sentSource != ResponseSource.SERVER) http.rqTooLarge.inc();
        if (ex.sentSource == ResponseSource.CACHE) {
            stats.cache.answered(status, nanos);
        } else if (ex.sentSource == ResponseSource.REPLAY) {
            stats.replay.answered(status, nanos);
        }
        // Last, as it ends the request's downstream_rq_active.
        http.requestEnded(ex.kind, ex.counted, status, nanos, flags);
    }

    /**
     * Counts the exchange against the credential its client authenticated with: its request and its
     * bytes, in the credential's own series if the authenticator is configured with it, else in {@code other}.
     */
    private void countCredential(LiveSettings live, ClientFlowContext flow) {
        String principal = flow.principal();
        org.microproxy.ProxyAuthenticator authenticator = live.proxyAuthenticator;
        if (principal == null || authenticator == null) return;
        ProtocolStats.CredentialStats.Series series = server.stats.credentials.of(principal, authenticator.credentials());
        series.requests.inc();
        series.rxBytes.add(flow.bytesReceived());
        series.txBytes.add(flow.bytesSent());
    }

    /**
     * Refuses a request head that could not be read (malformed, too large, too slow) with {@code
     * status}, and records it. Read or not, the request would have been authenticated on its own
     * where the connection's user does not carry over to it whatever it presents ({@link
     * #mustAuthenticateAnyway}): there it is no one's, from its refusal's first byte to its
     * record. Elsewhere it is the connection's user's, as a request refused after its head was
     * read is. Its client address is the connection's: no header a trusted hop sent was read. Then
     * the connection is its user's again, for what follows its refusal.
     */
    private void refuseUnreadHead(HttpResponseStatus status) throws IOException {
        LiveSettings live = server.live();
        // (Inside a session, the session's client address stays: no request derives one there.)
        if (derivesClientAddress(live)) flowContext.derivedClientAddress(null);
        if (server.groupsLogIn || live.proxyAuthenticator != null && mitmHostAndPort == null && mustAuthenticateAnyway(live, false)) {
            flowContext.unauthenticated();
        }
        try {
            http1.reject(status);
            recordRejected(flowContext, FlowRecord.Kind.HTTP1, null, status);
        } finally {
            flowContext.authenticated();
        }
    }

    /**
     * Refuses {@code flow}'s stream before its request is served (its head too large, too early,
     * misdirected): as {@link #serveRequest} would, the stream's exchange is no one's when a
     * proxy authenticator would authenticate it, not the user another stream set on the connection.
     */
    void refusingStream(ClientFlowContext flow) {
        if (server.groupsLogIn || server.live().proxyAuthenticator != null && mitmHostAndPort == null) flow.unauthenticated();
    }

    /**
     * Stream {@code flow} starts: when a proxy authenticator would authenticate it, it is no one's
     * until then, whatever user the connection's last accepted stream was. (A stream of an
     * intercepted session is the session's opening CONNECT's user's, as the connection is.)
     */
    ClientFlowContext streamOpened(ClientFlowContext flow) {
        if (server.groupsLogIn || server.live().proxyAuthenticator != null && mitmHostAndPort == null) flow.ownStream();
        return flow;
    }

    /** Records a request the client connection refused before it became an exchange: it could not be read. */
    private void recordRejected(ClientFlowContext flow, FlowRecord.Kind kind, HttpRequest request,
            HttpResponseStatus status) {
        recordAnswered(flow, kind, request, new DefaultHttpResponse(HttpVersion.HTTP_1_1, status));
    }

    /**
     * Records a request that a transport answered itself before it became an exchange (a malformed
     * one, or an HTTP/3 request in 0-RTT data that is not safe to replay).
     */
    void recordAnswered(ClientFlowContext flow, FlowRecord.Kind kind, HttpRequest request, HttpResponse response) {
        flow.endBytes();
        try {
            recordAnsweredFlow(flow, kind, request, response);
        } finally {
            // Refused before its authentication, it was recorded as no one's; the connection is its user's again.
            flow.authenticated();
        }
    }

    private void recordAnsweredFlow(ClientFlowContext flow, FlowRecord.Kind kind, HttpRequest request, HttpResponse response) {
        long start = flow.startNanos();
        if (server.stats.enabled) {
            int status = response.status().code();
            server.stats.http.requestEnded(kind, false, status, start == 0 ? -1 : Math.max(0, ClientFlowContext.now() - start),
                    flow.responseFlagBits());
            if (status == 413) server.stats.http.rqTooLarge.inc();
        }
        if (server.trackers.isEmpty() && server.tracer == FlowTracer.NOOP) return;
        if (server.groupsLogIn && flow.isUnauthenticated()) return; // (nobody's: no hook is told of it)
        flow.responseSource(ResponseSource.PROXY);
        // (As every record, the exchange's identity as it is now: see recordExchangeFlow.)
        FlowRecord record = FlowRecord.builder(flow.snapshot(), kind)
                .request(request == null ? null : copy(request))
                .response(response, ResponseSource.PROXY)
                .time(flow.startMillis(), start == 0 ? -1 : Math.max(0, ClientFlowContext.now() - start))
                .timings(flow.timings())
                .bytes(flow.bytesReceived(), flow.bytesSent())
                .downstreamLocalAddress(flow.localAddress())
                .outcome(flow.responseFlags(), null, flow.responseCodeDetails().orElse(null))
                .build();
        flowEnded(record);
    }

    /**
     * Records a flow that the transparent QUIC listener relayed, dropped, or intercepted stream by
     * stream, once it has ended.
     */
    private void recordQuicFlow(FlowRecord.Kind kind, FullFlowContext serverFlow) {
        if (server.trackers.isEmpty() && server.tracer == FlowTracer.NOOP) return;
        ClientFlowContext flow = flowContext;
        HttpRequest connect = quicConnect;
        long start = flow.startNanos();
        if (serverFlow != null && flow.upstreamAddress() == null) {
            flow.upstream(serverFlow.getRemoteAddress(), null, serverFlow.getServerHostAndPort(), null);
        }
        FlowRecord record = FlowRecord.builder(flow, kind)
                .request(connect)
                .time(flow.startMillis(), start == 0 ? -1 : Math.max(0, ClientFlowContext.now() - start))
                .timings(flow.timings())
                .bytes(flow.bytesReceived(), flow.bytesSent())
                .upstreamBytes(flow.upstreamSent(), flow.upstreamReceived())
                .upstream(flow.upstreamAddress(), flow.upstreamLocalAddress(), flow.upstreamCluster(), null)
                .downstreamLocalAddress(flow.localAddress())
                .outcome(flow.responseFlags(), flow.failure().orElse(null), flow.responseCodeDetails().orElse(null))
                .build();
        flowEnded(record);
    }

    /**
     * The TLS session with the server of the connection {@code holder} will hold, for a {@link
     * FullFlowContext} made before the connection: null until it exists.
     */
    private static Supplier<SSLSession> serverSession(ServerConnection[] holder) {
        return () -> {
            ServerConnection conn = holder[0];
            return conn == null ? null : conn.serverSslSession();
        };
    }

    /**
     * Records the server connection {@code ex} uses: its address, the proxy's end of it, the
     * chained proxy (or server) it goes to, the protocol spoken to that one, and its TLS session.
     */
    private static void recordUpstream(Exchange ex, ServerConnection conn) {
        ex.hadServer = true;
        if (conn.toOwnAddress()) ex.flow.ownUpstream();
        Socket socket = conn.socket;
        InetSocketAddress local = null;
        SSLSession session = null;
        if (socket != null) {
            local = conn.localAddress();
            if (socket instanceof SSLSocket tls) session = tls.getSession();
        }
        ChainedProxy proxy = conn.chainedProxy;
        String cluster = proxy != null && proxy != ChainedProxyAdapter.FALLBACK_TO_DIRECT_CONNECTION
                && proxy.getChainedProxyAddress() != null
                ? proxy.getChainedProxyAddress().getHostString() + ":" + proxy.getChainedProxyAddress().getPort()
                : conn.hostAndPort;
        ex.flow.upstream(conn.remoteAddress, local, cluster, session);
        ex.flow.upstreamProtocol(upstreamProtocol(ex, conn));
    }

    /**
     * The protocol {@code conn} speaks to its next hop: to the chained proxy it goes through (the
     * one a tunnel's {@code CONNECT} went to), else to the server; null for a tunnel straight to
     * the server.
     */
    private static String upstreamProtocol(Exchange ex, ServerConnection conn) {
        ChainedProxy proxy = conn.chainedProxy;
        // The connection to the next hop: the one an HTTP/2 stream is on, the one a tunnel runs through.
        ServerConnection base = conn instanceof Http2UpstreamStream stream ? stream.carrier() : conn;
        if (proxy != null && proxy != ChainedProxyAdapter.FALLBACK_TO_DIRECT_CONNECTION) {
            return switch (proxy.getChainedProxyType()) {
                case SOCKS4 -> "SOCKS4";
                case SOCKS5 -> "SOCKS5";
                case HTTP -> conn instanceof Http2UpstreamStream stream && stream.toProxy() || base.overHttp2Stream()
                        ? "HTTP/2" : "HTTP/1.1";
            };
        }
        if (conn instanceof Http2UpstreamStream) return "HTTP/2";
        if (conn instanceof Http3UpstreamStream) return "HTTP/3";
        return ProxyUtils.isCONNECT(ex.request) ? null : "HTTP/1.1";
    }

    /** Handles a request whose filters have been created. Returns whether the client connection stays open. */
    private boolean handleFilteredRequest(Exchange ex) throws IOException {
        ex.retryPolicy = retryPolicy(ex);
        // The route the request takes as it comes, for its body read ahead (replayBytes): its
        // duration limit counts over that read already.
        RouteTable.Early early = ex.live.routes == null ? RouteTable.Early.NONE
                : ex.live.routes.early(ex.request, ex.clientScheme, ex.retryPolicy != null);
        ex.earlyRoute = early.route();
        ex.earlyRefused = early.refused();
        if (ex.earlyRoute != null && !ex.ownMaxDuration && ex.earlyRoute.maxStreamDuration().isPresent()) {
            armDuration(ex, ex.earlyRoute.maxStreamDuration().get());
        }
        HttpRequest request = ex.request;
        List<List<String>> sent = ex.live.routes == null ? null : RouteFraming.of(request.headers());
        int maxBuffer = ex.live.filtersSource.getMaximumRequestBufferSizeInBytes();
        if (maxBuffer <= 0 && !ProxyUtils.isCONNECT(request)) {
            maxBuffer = ex.filters.requestBufferSizeInBytes(request);
        }
        if (maxBuffer > 0 && !ProxyUtils.isCONNECT(request) && ex.channel.tunnelProtocol() == null) {
            FullHttpRequest full = aggregateRequest(ex, maxBuffer);
            if (full == null) {
                return false;
            }
            ex.request = full;
        }
        int replayBytes = replayBytes(ex);
        if (replayBytes >= 0 && !(ex.request instanceof FullHttpRequest) && ex.body.hasBody()
                && ex.channel.tunnelProtocol() == null) {
            // The retry policy may send the request again, which needs its body at hand.
            if (!readForReplay(ex, replayBytes)) return false;
        }
        if (sent != null) ex.framing = RouteFraming.after(sent, ex.request.headers());

        ex.cacheUrls = r -> cacheUrl(ex, r);
        ex.flow.sharedCacheUrls(ex.cacheUrls);
        ex.flow.otherUsers(ex.live.otherUsers);
        boolean asterisk = ex.request.uri().equals("*");
        HttpResponse shortCircuit = requestHook(ex.filters, ex.request, false);
        if (shortCircuit != null) {
            return respondDirect(ex, shortCircuit, true, ResponseSource.FILTER);
        }
        // (A filter may be what checks logins: then it named the user.)
        String named = ex.flow.getClientDetails().getUserName();
        DownstreamConnectionLimits.Permit place = named == null ? null : permit();
        if (place != null) place.login(named);
        // OPTIONS * is http://host/* to every filter (RewriteRules.absoluteUrl): left so by them all,
        // and still an OPTIONS, it is that server's OPTIONS * from here on.
        if (asterisk && HttpMethod.OPTIONS.equals(ex.request.method())) {
            ex.request.setUri(ProxyUtils.dropAsterisk(ex.request.uri()));
        }

        ex.destinationAllowance = destinationAllowance(ex.filters, ex.log);
        ex.destinationAllowanceKey = destinationAllowanceKey(ex.destinationAllowance)
                + bindingKey(server.destinations.bindingOrNone());
        ex.flow.destinationAllowance(ex.destinationAllowance);
        Within timed = server.lookups.within(ex::durationLeft);
        return server.destinations.allowance(ex.destinationAllowance).call(() -> timed.call(() -> routeFilteredRequest(ex)));
    }

    /** Routes and forwards a request after {@code clientToProxyRequest} has run, with its destination allowance. */
    private boolean routeFilteredRequest(Exchange ex) throws IOException {
        if (CONNECT_UDP.equals(ex.channel.tunnelProtocol()) || connectUdpUpgrade(ex)) {
            return handleConnectUdp(ex);
        }
        if (ex.channel.tunnelProtocol() != null && !"websocket".equals(ex.channel.tunnelProtocol())) {
            return respondDirect(ex, errorResponse(ex, HttpResponseStatus.valueOf(501),
                    "Unsupported extended CONNECT protocol"), true, ResponseSource.PROXY);
        }

        if (ProxyUtils.isCONNECT(ex.request)) {
            // A relay sends CONNECT down its agents' tunnels (connectThroughTunnel); an agent's
            // tunnel takes it to the TCP ports it allows.
            if (!ex.channel.supportsTunnels()) {
                // A future transport may carry requests without supporting tunnels.
                FullHttpResponse notImplemented = errorResponse(ex, HttpResponseStatus.valueOf(501),
                        "Not Implemented: CONNECT on this transport");
                return respondDirect(ex, notImplemented, true, ResponseSource.PROXY);
            }
            Within agents = Within.HERE;
            if (server.reverseProxy != null && !ex.implicit && server.relay == null) {
                TunnelTcp tcp = agentTcp;
                if (tcp == null) {
                    return respondFailure(ex, new ProxyFailure.BadRequest("CONNECT is not supported by a reverse proxy"),
                            true);
                }
                if (!tcp.allows(ex.request.uri())) return refuseTunnelTcp(ex);
                // The operator listed this TCP target for the agent's tunnel: its connection is the operator's own.
                try {
                    HostAndPort allowed = HostAndPort.parse(ex.request.uri(), 443);
                    agents = server.destinations.operator(allowed.host(), allowed.port());
                } catch (IllegalArgumentException e) {
                    // not a target: the destination check refuses it
                }
            }
            try {
                // A relay sends CONNECT down its agents' tunnels.
                return agents.call(() -> server.relay != null && !ex.implicit ? connectThroughTunnel(ex) : handleConnect(ex));
            } finally {
                releaseUpstreamSlots(ex);
            }
        }

        if (server.reverseProxy != null && mitmHostAndPort == null) keepPathRewrite(ex);
        if (server.reverseProxy != null && mitmHostAndPort == null && !redirected(ex)) {
            // A relay's go down the tunnels of their backend.
            if (server.relay != null) return proxyToTunnel(ex);
            if (ex.live.routes != null) return proxyToCluster(ex);
            // Every request goes to the one upstream, unless a filter pointed it at an absolute URI
            // of its own (as in an intercepted session, below); its TLS is set up as an
            // intercepted server's.
            ex.upstreamAuthority = server.reverseProxy.hostHeader();
            return server.destinations.operator(server.reverseProxy.host(), server.reverseProxy.port())
                    .call(() -> proxyRequest(ex, server.reverseProxy.hostAndPort(), server.reverseProxy.tls(),
                            server.reverseProxy.h2c()));
        }
        // (Off the routes from here: a filter's absolute URI, or an intercepted session's.)
        offRoutes(ex);

        if (mitmHostAndPort == null
                && !server.allowRequestsToOriginServer
                && !ProxyUtils.isAbsoluteUri(ex.request.uri())) {
            // An origin-form request means the client thinks we are the origin; refusing avoids
            // proxying to ourselves in a loop.
            HostAndPort looped = targetOf(ex.request);
            server.decisions.denied(DecisionLog.Kind.LOOP, "origin_form", looped == null ? null : DestinationGuard.printable(looped.host()), null,
                    "port", looped == null ? null : Integer.toString(looped.port()));
            return respondFailure(ex, new ProxyFailure.BadRequest("the proxy needs an absolute URI"), true);
        }

        // Requests in a session (intercepted TLS, or plain HTTP) go to the CONNECT target, unless a
        // filter pointed the request at an absolute URI of its own (map_remote, a script assigning
        // req.uri): then it goes where that URI says, over TLS for https. (A plain HTTP session's
        // go without TLS.) An absolute URI the client sent itself is a proxy request for the
        // session's server, which the client takes for its proxy: it goes there as it is.
        boolean redirected = mitmHostAndPort != null && redirected(ex);
        if (redirected) {
            // Not through the session's server, then (but still through a hop's, inside one).
            Hop hop = via;
            ex.flow.forwardedVia(hop != null ? hop.proxy : null);
        }
        boolean pinned = mitmHostAndPort != null && !redirected;
        ex.pinned = pinned;
        ex.proxyForm = pinned && ProxyUtils.isAbsoluteUri(ex.request.uri());
        if (!pinned && server.destinations.active() && ProxyUtils.hasUserInfo(ex.request.uri(),
                ex.request.headers().get(HttpHeaderNames.HOST))) {
            // An authority with user information names a host two parsers may read differently.
            return respondFailure(ex, server.destinations.userInfoFailure(), false);
        }
        if (!pinned && !ProxyUtils.isAbsoluteUri(ex.request.uri())) {
            String host = ex.request.headers().get(HttpHeaderNames.HOST);
            if (host != null && ProxyUtils.unbracketedIpv6(host.strip())) {
                // Its last group could be read as a port: refused, as such a target is.
                return respondFailure(ex, new ProxyFailure.BadRequest("the Host's IPv6 address needs brackets"), true);
            }
        }
        String hostAndPort = pinned ? mitmHostAndPort : identifyHostAndPort(ex.request);
        if (hostAndPort == null) {
            return respondFailure(ex, new ProxyFailure.NoRoute(null), false);
        }
        if (!pinned && !server.tlsOrigination && originatesTls(ex)) {
            return respondFailure(ex, new ProxyFailure.BadRequest("https:// URIs need CONNECT (TLS origination is off)"),
                    true);
        }
        ex.goesTo = hostAndPort;
        return proxyRequest(ex, hostAndPort, pinned ? !plainSession : isSecureUri(ex.request.uri()));
    }

    /**
     * Whether a forward-proxy request outside any session asks the proxy to open TLS to its server
     * on the client's behalf: an {@code https://} or {@code wss://} URI the client sent (not one a
     * filter gave it, {@link #redirected}), or a secure WebSocket's extended {@code CONNECT}.
     * {@link org.microproxy.HttpProxyServerBootstrap#withTlsOrigination} decides whether the proxy does.
     */
    private static boolean originatesTls(Exchange ex) {
        return !redirected(ex) && (isSecureUri(ex.request.uri()) || ex.channel.secureWebSocket());
    }

    /**
     * Makes a reverse proxy's request origin-form again when its filters left an absolute URI whose
     * authority is the {@code Host} they were given, as a rule that edits the URL's path does with
     * the URL the filters see ({@code http://host/path}): it was not sent elsewhere, so it goes to
     * the upstream, or by the routes, as a request with that path: that scheme and {@code Host} as
     * they were given ({@link ProxyUtils#startsWithOrigin}), or the same scheme, host and port
     * ({@link ProxyUtils#sameOrigin}), as a filter that rebuilds the URL from its parts writes them. (With {@code keepHostHeader},
     * routes or a relay, that {@code Host} is the client's: as a redirect it would go where the
     * client chose.) Only an authority a filter chose itself redirects.
     */
    private static void keepPathRewrite(Exchange ex) {
        String uri = ex.request.uri();
        if (!redirected(ex)) return;
        if (!keepsOrigin(ex, uri)) {
            // Anything else a filter wrote names another server, so the request goes there; unless it
            // names none, or none validly (an IPv6 address without brackets, as http://::1:80/).
            String authority = ProxyUtils.parseHostAndPort(uri);
            try {
                if (!ProxyUtils.namesNoHost(authority) && !ProxyUtils.unbracketedIpv6(authority)) {
                    HostAndPort.parse(authority, ProxyUtils.defaultPort(uri));
                    return;
                }
            } catch (IllegalArgumentException e) {
                // None chosen: the request stays.
            }
        }
        ex.request.setUri(ProxyUtils.serverTarget(ex.request.method(), uri));
    }

    /**
     * Answers {@code 400} to an HTTP/1 request with more than one {@code Host} field, or one holding a
     * list (RFC 9112 section 3.2), in every mode, before authentication and the filters: two parsers
     * may read different hosts out of it.
     */
    private boolean refuseHost(Exchange ex) throws IOException {
        ex.flow.addResponseFlag(ResponseFlag.DOWNSTREAM_PROTOCOL_ERROR);
        ex.flow.setResponseCodeDetails("invalid_host_header");
        requestStarted(ex);
        try {
            return respondDirect(ex, errorResponse(ex, HttpResponseStatus.BAD_REQUEST, "Bad Request: invalid Host"), false,
                    ResponseSource.PROXY);
        } finally {
            // Answered before its filters were made: no exchangeEnded, but a record.
            recordExchange(ex);
        }
    }

    /**
     * Whether filters gave a request an absolute URI ({@code http}, {@code https}, {@code ws} or
     * {@code wss}) other than the one it arrived with, so that it leaves the session's server (or a
     * reverse proxy's upstream). One of another scheme names no server the proxy can tell, only the
     * client's {@code Host} would: it stays, also when a filter edited it. An absolute URI the client
     * sent, left as it was, is not a redirect either: inside a session it is a proxy request for the
     * session's server ({@link Exchange#proxyForm}); a reverse proxy has made it origin-form
     * before any filter ran ({@link #reverseProxyTarget}).
     */
    private static boolean redirected(Exchange ex) {
        String uri = ex.request.uri();
        return ProxyUtils.hasHttpScheme(uri) && !uri.equals(ex.originalUri);
    }

    /**
     * Whether a client asks for {@code request} as of a proxy: a {@code CONNECT}, or a request in
     * absolute-form. Inside a session, such requests go to the session's server.
     */
    private static boolean isProxyRequest(HttpRequest request) {
        return ProxyUtils.isCONNECT(request) || ProxyUtils.isAbsoluteUri(request.uri());
    }

    /**
     * Whether {@code request} is for the proxy's health-check path: in origin-form (sent to the
     * proxy itself, not through it), its path without the query equal to it.
     */
    private boolean isHealthCheck(HttpRequest request) {
        String uri = request.uri();
        if (!uri.startsWith("/")) return false;
        int query = uri.indexOf('?');
        String path = server.healthCheckPath;
        return query < 0 ? uri.equals(path) : query == path.length() && uri.startsWith(path);
    }

    /**
     * Whether {@code request}, in origin-form (a relay's absolute-form requests were made so), is
     * for the relay's tunnel path, its path normalized as routing normalizes it ({@link
     * org.microproxy.extras.FlowFilter#normalizedPath}), without the query.
     */
    private boolean isTunnelPath(HttpRequest request) {
        String uri = request.uri();
        if (!uri.startsWith("/")) return false;
        int query = uri.indexOf('?');
        String path = query < 0 ? uri : uri.substring(0, query);
        return org.microproxy.extras.FlowFilter.normalizedPath(path).equals(server.relay.tunnelPath());
    }

    /**
     * The {@code Host} of an origin-form request in an intercepted session that names an authority
     * other than the session's server, or null when every one names it. The server is the {@code
     * CONNECT} target; for a target that is an IP address (a SOCKS client that resolved the name
     * itself, say), the name of the SNI the client sent, which is the name the server's TLS is set
     * up as, and, for a client that sent no SNI (plain HTTP, or TLS without one), any: the address
     * is what the destination policy judged, and the {@code Host} names a virtual host on it. A
     * port the {@code Host} leaves out is the session's; one it names must be it, except where the
     * proxy cannot know the one the client was going to: a transparent listener's (the SNI names
     * the host only) and HTTP/3's (as {@code Http3Connection} judges {@code :authority}).
     */
    private String hostOutsideSession(Exchange ex) {
        List<String> hosts = ex.request.headers().getAll(HttpHeaderNames.HOST);
        if (hosts.isEmpty()) return null;
        HostAndPort target;
        try {
            target = HostAndPort.parse(mitmHostAndPort, plainSession ? 80 : 443);
        } catch (IllegalArgumentException e) {
            return null;
        }
        String alternate = null;
        if (Tls.isIpLiteral(target.host())) {
            ClientHello hello = sessionHello();
            alternate = hello == null ? null : hello.sni();
            // The client resolved the name itself: the address was judged, the Host is the virtual host on it.
            if (alternate == null) return null;
        }
        boolean anyPort = transparentSession || flowContext.isTransparentQuic()
                || ex.channel.flowContext().getHttpVersion().majorVersion() == 3;
        for (String host : hosts) {
            if (host.isBlank()) continue;
            if (!HostConsistency.agrees(host, target, anyPort, alternate)) return host;
        }
        return null;
    }

    /**
     * What {@link FlowContext#sharedCacheUrl} says: null, too, where the exchange may not reach the
     * server, as far as its name and port tell. A request that a cache does not answer for that is
     * refused where every other is.
     */
    private String cacheUrl(Exchange ex, HttpRequest request) {
        org.microproxy.CredentialBinding binding = server.destinations.bindingOrNone();
        // (The start refuses a cache with such routes, but does not see one within another's filter source.)
        if (mitmHostAndPort == null && ex.live.routesBeyondUrl) return null;
        // (Another client's answer may be from an address of the name that this credential may not reach.)
        if (binding != null && binding.upstream().hasAddresses()) return null;
        String url = mitmHostAndPort != null ? sessionCacheUrl(ex, request) : ex.flow.ownUrl(request);
        if (url == null) return null;
        String uri = request.uri();
        boolean redirected = ProxyUtils.hasHttpScheme(uri) && !uri.equals(ex.originalUri);
        String server;
        if (mitmHostAndPort != null) {
            server = redirected ? identifyHostAndPort(request) : mitmHostAndPort;
        } else if (this.server.reverseProxy != null && (!redirected || keepsOrigin(ex, uri))) {
            return url; // (The operator's own, whatever the client calls it.)
        } else {
            server = identifyHostAndPort(request);
        }
        // (One that names no server is refused, whatever is stored.)
        return server != null && this.server.destinations.admits(server) ? url : null;
    }

    /** Whether {@code request} goes where a reverse proxy's operator sends it, whatever it names. */
    private boolean goesToOperatorsServer(Exchange ex, HttpRequest request) {
        if (mitmHostAndPort != null || server.reverseProxy == null || ex.goesTo != null) return false;
        String uri = request.uri();
        return !ProxyUtils.hasHttpScheme(uri) || uri.equals(ex.originalUri) || keepsOrigin(ex, uri);
    }

    /** What {@link FlowContext#getServerAuthority} says of {@code request}, or null. */
    private String reachedAuthority(Exchange ex, HttpRequest request) {
        // (In a tunnel that the session's server opened, all it reaches is what that server likes.)
        if (via != null) return null;
        String sent = ex.goesTo;
        if (sent != null) return ex.pinned && pinnedServer != null ? null : sent;
        if (goesToOperatorsServer(ex, request)) {
            return ex.live.routes != null || server.relay != null ? null : server.reverseProxy.hostAndPort();
        }
        String uri = request.uri();
        boolean chosen = ProxyUtils.hasHttpScheme(uri) && !uri.equals(ex.originalUri);
        if (mitmHostAndPort == null && ProxyUtils.isCONNECT(request)) {
            try {
                return HostAndPort.parse(uri, 443).toString();
            } catch (IllegalArgumentException e) {
                return null;
            }
        }
        if (mitmHostAndPort == null || chosen) return identifyHostAndPort(request);
        return pinnedServer != null ? null : mitmHostAndPort;
    }

    /**
     * What {@link FlowContext#isServerVerified} says of {@code request}: its URL, as the filters see it, and
     * its {@code Host} both name the server it goes to.
     */
    private boolean namesItsServer(Exchange ex, HttpRequest request) {
        if (goesToOperatorsServer(ex, request)) return true;
        String authority = reachedAuthority(ex, request);
        if (authority == null) return false;
        String uri = request.uri();
        if (ProxyUtils.isCONNECT(request)) {
            // (Inside a session it goes to the session's server, which may open the tunnel wherever it likes. Its
            // Host says nothing: the target does.)
            try {
                return HostConsistency.agrees(HostAndPort.parse(uri, 443).toString(), HostAndPort.parse(authority, 443), false, null);
            } catch (IllegalArgumentException e) {
                return false;
            }
        }
        String own = ProxyUtils.hasHttpScheme(uri) ? ProxyUtils.parseHostAndPort(uri) : null;
        List<String> hosts = request.headers().getAll(HttpHeaderNames.HOST);
        // (Without a Host, a server answers as its default host.)
        if (hosts.size() > 1 || own == null && (hosts.isEmpty() || hosts.getFirst().isBlank())) return false;
        // (User information is read differently by different parsers.)
        if (ProxyUtils.hasUserInfo(uri, hosts.isEmpty() ? null : hosts.getFirst())) return false;
        HostAndPort target;
        try {
            target = HostAndPort.parse(authority, 80);
            if (own != null && !HostConsistency.agrees(HostAndPort.parse(own, ProxyUtils.defaultPort(uri)).toString(),
                    target, false, null)) {
                return false;
            }
        } catch (IllegalArgumentException e) {
            return false;
        }
        return hosts.isEmpty() || HostConsistency.agrees(hosts.getFirst(), target,
                transparentSession || flowContext.isTransparentQuic(), null);
    }

    /** Whether {@code uri}, which a filter left, is of the server that a reverse proxy's filters were given. */
    private static boolean keepsOrigin(Exchange ex, String uri) {
        // (No Host is an empty one, as in the filters' URL.)
        String host = ex.filtersHost == null ? "" : ex.filtersHost;
        return ProxyUtils.startsWithOrigin(uri, ex.filtersScheme, host) || ProxyUtils.sameOrigin(uri, ex.filtersScheme, host);
    }

    /**
     * The URL a shared cache may keep a response to {@code request} under, inside a session: of the
     * session's server, which answers it, and not as the {@code Host} has it. Null where the client
     * could have its own server answer for another's name ({@link FlowContext#sharedCacheUrl}).
     */
    private String sessionCacheUrl(Exchange ex, HttpRequest request) {
        // (In a tunnel through the session's server, that server may be any server it likes; and one of a
        // CONNECT-UDP flow is at the address that the client named for the flow.)
        if (via != null || pinnedServer != null) return null;
        String uri = request.uri();
        if (ProxyUtils.isAbsoluteUri(uri)) {
            // A filter's own choice of server; the client's is a proxy request for the session's server.
            return ProxyUtils.hasHttpScheme(uri) && !uri.equals(ex.originalUri) ? uri : null;
        }
        HostAndPort target;
        try {
            target = HostAndPort.parse(mitmHostAndPort, plainSession ? 80 : 443);
        } catch (IllegalArgumentException e) {
            return null;
        }
        // The server answers for the Host it is sent: the session's own, or its response is another's. (Without
        // one, its default host's; and hostOutsideSession lets any name pass for an IP address.)
        List<String> named = request.headers().getAll(HttpHeaderNames.HOST);
        if (named.size() != 1 || named.getFirst().isBlank()
                || !HostConsistency.agrees(named.getFirst(), target, false, null)) {
            return null;
        }
        String host = target.host().toLowerCase(java.util.Locale.ROOT);
        int port = target.port();
        String authority = new HostAndPort(host, port).toString();
        if (port == (plainSession ? 80 : 443)) authority = authority.substring(0, authority.lastIndexOf(':'));
        return (plainSession ? "http://" : "https://") + authority + (uri.startsWith("/") ? uri : "/" + uri);
    }

    /** Where a session's host mismatch is counted: by how the session's server was chosen. */
    HostConsistency.Where hostMismatchWhere() {
        return hostWhere();
    }

    private HostConsistency.Where hostWhere() {
        return transparentSession ? HostConsistency.Where.TRANSPARENT_TLS
                : flowContext.isTransparentQuic() ? HostConsistency.Where.TRANSPARENT_QUIC : HostConsistency.Where.MITM;
    }

    /** Whether {@code uri} is an absolute {@code https://} (or {@code wss://}) URI. */
    private static boolean isSecureUri(String uri) {
        return uri.regionMatches(true, 0, "https://", 0, 8) || uri.regionMatches(true, 0, "wss://", 0, 6);
    }

    // ---------------------------------------------------------------------------------------
    // Plain HTTP requests
    // ---------------------------------------------------------------------------------------

    /**
     * Points a request at the reverse proxy's upstream: origin-form, with the upstream's {@code
     * Host} unless {@code keepHostHeader} (as mitmproxy's reverse mode does, before any hook), or,
     * with routes, the client's, which an absolute-form target's authority replaces.
     */
    private void reverseProxyTarget(LiveSettings live, HttpRequest request) {
        String uri = request.uri();
        if (ProxyUtils.isAbsoluteUri(uri)) {
            String authority = ProxyUtils.parseHostAndPort(uri);
            request.setUri(ProxyUtils.serverTarget(request.method(), uri));
            if ((server.keepHostHeader || live.routes != null) && authority != null && !authority.isEmpty()) {
                request.headers().set(HttpHeaderNames.HOST, authority);
            }
        }
        // (With routes, the filters and the routes see the client's: the endpoint's replaces it once one is picked.)
        if (!server.keepHostHeader && live.routes == null) {
            request.headers().set(HttpHeaderNames.HOST, server.reverseProxy.hostHeader());
        }
    }

    /**
     * Sends a request of a reverse proxy with routes to an endpoint of the cluster they pick
     * ({@link RouteTable}), as {@link #proxyRequest} sends one to a single upstream. No route
     * answers {@code 502}; a path whose route is ambiguous, {@code 400}; a cluster whose endpoints
     * are all ejected, {@code 503}. A retry goes to another endpoint when it can ({@link
     * #moveToNextEndpoint}).
     */
    private boolean proxyToCluster(Exchange ex) throws IOException {
        ClusterBalancer cluster;
        List<org.microproxy.HashPolicy> hashPolicies;
        RouteTable.Decision decision;
        // (On the framing fields the client sent, where the filters kept those the read ahead made.)
        List<String> restore = ex.framing == null ? List.of() : ex.framing.asSent(ex.request.headers());
        try {
            decision = ex.live.routes.route(ex.request, ex.clientScheme);
        } finally {
            if (ex.framing != null) ex.framing.restore(ex.request.headers(), restore);
        }
        // (The route the filters left it on may ask for other tokens than the one it arrived on.)
        org.microproxy.ReverseRoutes.Route taken = decision instanceof RouteTable.Matched m ? m.route()
                : decision instanceof RouteTable.Answered a ? a.route() : null;
        HttpResponse refusal = taken == null || ex.tokens == null ? null : authorize(ex, taken);
        if (refusal != null) return respondDirect(ex, refusal, true, ResponseSource.PROXY);
        switch (decision) {
            case RouteTable.Matched m -> {
                cluster = m.cluster();
                routeSettings(ex, m.route());
                hashPolicies = m.route().hashPolicies();
                ex.routed = m.route();
                ex.flow.rewrittenPath(m.rewritten());
            }
            case RouteTable.Answered a -> {
                return answerByRoute(ex, a.route(), a.location());
            }
            case RouteTable.Loop l -> {
                ex.flow.setResponseCodeDetails("redirect_loop");
                return respondDirect(ex, errorResponse(ex, HttpResponseStatus.valueOf(508, "Loop Detected"),
                        "Loop Detected: the route redirects this URL to itself"), true, ResponseSource.PROXY);
            }
            case RouteTable.NoRoute n -> {
                return respondFailure(ex, new ProxyFailure.NoRoute(null), false);
            }
            case RouteTable.Refused r -> {
                return respondFailure(ex, new ProxyFailure.BadRequest(r.reason()), true);
            }
            case RouteTable.Denied d -> {
                return denyOtherRule(ex, d.route(), d.other());
            }
        }
        // A cluster that balances by hash picks by the request's (its route's policies'); others ignore them.
        RequestHash hash = cluster.cluster().loadBalancing().hashes()
                ? RequestHash.of(hashPolicies, ex.request, ex.flow.getClientAddress(), ex.clientHttps)
                : RequestHash.NONE;
        ex.hashCookie = hash.setCookie();
        // Closed however the exchange ends: the endpoint's count of requests in progress is right on every path.
        try (ClusterTarget target = new ClusterTarget(cluster, server.destinations, hash)) {
            return target.within(server.decisions, ex.flow, ex.live).call(() -> proxyToMember(ex, target));
        } finally {
            ex.clusterTarget = null;
            ex.hashCookie = null;
            ex.routed = null;
        }
    }

    /** {@link #proxyToCluster}, once there is a cluster: to the endpoint that {@code target} gives. */
    private boolean proxyToMember(Exchange ex, ClusterTarget target) throws IOException {
        ClusterBalancer cluster = target.cluster();
        if (!target.next(hostAndPort -> endpointInService(ex, hostAndPort))) {
            return respondFailure(ex, new ProxyFailure.NoHealthyUpstream(clusterName(cluster)), false);
        }
        ex.clusterTarget = target;
        org.microproxy.ReverseProxyMode endpoint = target.endpoint();
        if (LOG.isLoggable(Level.DEBUG)) {
            LOG.log(Level.DEBUG, ex.log + "routed to " + endpoint.hostAndPort() + " of the cluster " + cluster.name());
        }
        String literal = ex.routed.hostRewriteLiteral().orElse(null);
        if (literal != null) ex.request.headers().set(HttpHeaderNames.HOST, literal);
        ex.keepsHost = literal != null || !ex.routed.autoHostRewrite().orElse(!server.keepHostHeader);
        if (!ex.keepsHost || !ex.request.headers().contains(HttpHeaderNames.HOST)) {
            // (A member a name was looked up to is asked for by that name.)
            ex.request.headers().set(HttpHeaderNames.HOST, target.member().named().hostHeader());
            ex.clusterHostSupplied = true;
        }
        return proxyRequest(ex, endpoint.hostAndPort(), endpoint.tls(), endpoint.h2c());
    }

    /**
     * The name to tell the server for the {@code Host} the client sent, or null: whatever it is if the operator
     * wants that, else one that a route is for, without the port, which no route looks at.
     */
    private String forwardedHost(LiveSettings live, String host) {
        if (live.forwardedHost) return host.isBlank() ? null : host.strip();
        String name = live.routes == null ? null : TunnelRouter.host(host);
        return name != null && live.routes.names(name) ? name : null;
    }

    /**
     * The scheme the client of {@code channel} used, as routes match it and redirects keep it: {@code https}
     * on TLS and over HTTP/3, or what a trusted proxy in front says ({@link ClientAddresses#scheme}).
     * The connection's when it does not say, and for whom is not trusted, whatever that one sends.
     */
    private String clientScheme(LiveSettings live, ClientChannel channel, HttpHeaders headers) {
        ClientFlowContext flow = channel.flowContext();
        if (derivesClientAddress(live) && live.trustedProxies.trusts(flow.connectionClientAddress())) {
            String said = ClientAddresses.scheme(live.trustedProxyHeader, headers.getAll("X-Forwarded-Proto"),
                    headers.getAll("Forwarded"));
            if (said != null) return said;
        }
        return flow.getClientSslSession() != null || channel instanceof Http3StreamChannel ? "https" : "http";
    }

    /**
     * Has {@code ex}'s request meet {@code route}'s rule for tokens, unless it has met the same one:
     * the request then goes on as the token's provider says, and is known by its identity.
     *
     * @return the answer to a request the rule refuses, else null
     */
    private HttpResponse authorize(Exchange ex, org.microproxy.ReverseRoutes.Route route) {
        org.microproxy.ReverseRoutes.JwtRule rule = RouteTable.rule(route);
        if (rule.equals(ex.jwtRule)) return null;
        ex.jwtRule = rule;
        if (ex.logRequest != null && !rule.providers().isEmpty()) {
            // (The access log's own copy: what trackers were given stays theirs.)
            HttpRequest logged = copy(ex.logRequest);
            ex.live.jwt.hide(rule, logged.headers());
            ex.logRequest = logged;
        }
        JwtAuthentication.Outcome outcome = ex.live.jwt.authorize(rule, ex.tokens, ex.request, ex.body != null && ex.body.hasBody(),
                ex.flow.getClientAddress());
        ex.flow.verifiedIdentity(outcome.identity());
        JwtToken.Status status = outcome.status();
        if (status == JwtToken.Status.OK) return null;
        ex.flow.setResponseCodeDetails("jwt_authn_access_denied{" + status.text.replace(' ', '_') + "}");
        FullHttpResponse answer = errorResponse(ex, HttpResponseStatus.valueOf(status.code), status.text);
        if (status == JwtToken.Status.TOO_MANY) {
            ex.flow.addResponseFlag(ResponseFlag.RATE_LIMITED);
            return answer;
        }
        // (RFC 6750 section 3. Not the URL, as a realm: the client's text is not for a header.)
        String error = switch (status) {
            case MISSING, NO_KEYS -> "";
            case SEVERAL -> ", error=\"invalid_request\"";
            default -> ", error=\"invalid_token\"";
        };
        answer.headers().set(HttpHeaderNames.WWW_AUTHENTICATE, "Bearer realm=\""
                + server.name.replaceAll("[^ -~]|[\"\\\\]", "_") + "\"" + error);
        return answer;
    }

    /** Answers {@code 403} to a request that route {@code route} makes one of route {@code other}, whose tokens it was not asked for. */
    private boolean denyOtherRule(Exchange ex, int route, int other) throws IOException {
        server.decisions.denied(DecisionLog.Kind.AUTH, "jwt_other_rule", null, null, "route", "" + route, "leads_to", "" + other);
        ex.flow.setResponseCodeDetails("jwt_other_rule");
        return respondDirect(ex, errorResponse(ex, HttpResponseStatus.FORBIDDEN, "Forbidden: another route asks for other tokens there"),
                true, ResponseSource.PROXY);
    }

    /** Answers {@code ex} as its route says: a redirect to {@code location}, or, without one, its fixed response. */
    private boolean answerByRoute(Exchange ex, org.microproxy.ReverseRoutes.Route route, String location)
            throws IOException {
        server.stats.http.rqDirectResponse.inc();
        ex.flow.setResponseCodeDetails("direct_response");
        int status = location != null ? route.redirect().get().responseCode() : route.directResponse().get().status();
        FullHttpResponse answer = errorResponse(ex, HttpResponseStatus.valueOf(status),
                location != null ? "" : route.directResponse().get().body());
        if (location != null) answer.headers().set(HttpHeaderNames.LOCATION, location);
        if (status == 204) answer.headers().remove(HttpHeaderNames.CONTENT_LENGTH);
        RouteTable.change(answer.headers(), route.responseHeadersToRemove(), route.responseHeadersToAdd());
        return respondDirect(ex, answer, true, ResponseSource.PROXY);
    }

    /**
     * How much of {@code ex}'s body to keep to send it again ({@link
     * org.microproxy.RetryPolicy#maxReplayBytes()}), by the policy that will apply to it: its
     * filters', else its route's, else the server's; -1 when that one will not retry it (or allows
     * no retries). The route
     * is the one the request takes as it comes ({@link RouteTable#early}): a {@code
     * clientToProxyRequest} filter that sends it to another route leaves its body read or not
     * as this one said, and a body not read is not sent again.
     */
    private int replayBytes(Exchange ex) {
        // (A request the routes refuse gets its 400 without waiting for its body.)
        if (ex.earlyRefused) return -1;
        // (Nor does one its route answers itself wait.)
        if (ex.earlyRoute != null && ex.earlyRoute.clusters().isEmpty()) return -1;
        org.microproxy.RetryPolicy policy = ex.retryPolicy;
        if (!ex.ownRetryPolicy && ex.earlyRoute != null && ex.earlyRoute.retryPolicy().isPresent()) {
            policy = ex.earlyRoute.retryPolicy().get();
        }
        // (A policy of no retries, as a route's num_retries:0, sends nothing again: its body streams.)
        return Retries.mayRetry(policy, ex.request) && policy.numRetries() > 0 ? policy.maxReplayBytes() : -1;
    }

    /**
     * Applies what the route {@code ex}'s request took sets for it, where its filters chose
     * nothing: its retry policy (keeping the server policy's budget when it has none, as a
     * filter's does) and its duration limit, which counts from the request's start. A route
     * without a limit, taken after a filter moved the request off the route it first matched
     * ({@link Exchange#earlyRoute}), which had one, has the protocol's limit back.
     */
    private void routeSettings(Exchange ex, org.microproxy.ReverseRoutes.Route route) {
        if (!ex.ownRetryPolicy && route.retryPolicy().isPresent()) {
            ex.retryPolicy = withServerBudget(ex.live, route.retryPolicy().get());
        }
        if (!ex.ownMaxDuration && route.maxStreamDuration().isPresent()) {
            armDuration(ex, route.maxStreamDuration().get());
        } else if (!ex.ownMaxDuration && ex.earlyRoute != null && ex.earlyRoute != route
                && ex.earlyRoute.maxStreamDuration().isPresent()) {
            armDuration(ex, ex.policy.maxStreamDuration());
        }
    }

    /**
     * {@code ex}'s request goes elsewhere than the routes (a filter's absolute URI, an intercepted
     * session's server): the route it first matched ({@link Exchange#earlyRoute}) sets nothing for
     * it, and the protocol's duration limit holds again where that route had one of its own.
     */
    private void offRoutes(Exchange ex) {
        if (!ex.ownMaxDuration && ex.earlyRoute != null && ex.earlyRoute.maxStreamDuration().isPresent()) {
            armDuration(ex, ex.policy.maxStreamDuration());
        }
    }

    /**
     * Marks {@code conn}, made for the exchange's member of a cluster, so that it is not
     * kept or pooled once that {@code host:port} is no cluster's member ({@link
     * ServerConnection#stillMember}): one made as the member left, after the connections to it
     * were closed ({@link #leftClusters}), is closed as its exchange ends.
     */
    private void member(Exchange ex, ServerConnection conn) {
        // (And by the settings: it may be kept for others, who go by later ones.)
        conn.judgedBy = ex.live;
        // (A group's is judged each time that a request takes it, and by nothing else: see reaches.)
        if (ex.live.group != null) return;
        conn.stillAllowed = server::keeps;
        if (ex.clusterTarget != null) conn.stillMember = server::clusterMember; // (its names answer others, or a reload)
    }

    /** What failures call a cluster none of whose endpoints can be named. */
    private static String clusterName(ClusterBalancer cluster) {
        return "cluster:" + cluster.name();
    }

    /**
     * Whether a cluster's endpoint may be picked: unless outlier detection has ejected every way to
     * it. (Its routes are asked for only when the endpoint itself is ejected: a chained proxy may
     * still reach it.)
     */
    private boolean endpointInService(Exchange ex, String hostAndPort) {
        if (!outlierEjected(null, hostAndPort)) return true;
        if (ex.live.chainProxyManager == null) return false;
        // (Only asked: no attempt takes this route, so outlier detection is not given it, nor is it
        // kept for the attempt, whose request is not yet the endpoint's.)
        List<ChainedProxy> route = askFor(ex, hostAndPort);
        return route == null || healthyRoute(route, hostAndPort) != null;
    }

    /**
     * Whether a reload has taken {@code hostAndPort}, a member of the cluster {@code ex}'s request was routed to and which it is
     * not at yet, away from its route: asked by that route, as others may lead there still.
     */
    private boolean serverLeft(Exchange ex, String hostAndPort) {
        return ex.clusterTarget != null && serverLeft(ex, live(), hostAndPort);
    }

    /** As {@link #serverLeft(Exchange, String)}, of a cluster's, by {@code now}, which has just been asked for. */
    private static boolean serverLeft(Exchange ex, LiveSettings now, String hostAndPort) {
        ClusterTarget target = ex.clusterTarget;
        if (now == ex.live) return false;
        ClusterBalancer cluster = now.routes.now(ex.routed, target.cluster());
        return cluster != target.cluster() && (cluster == null || !cluster.has(hostAndPort));
    }

    /**
     * The cluster of {@code ex}'s request as {@code now} has it, if the request may go to any member of that: what has been done to
     * it was by the settings of then, so only if its route does all the same now, and no other setting is another, whichever it is.
     * Null if it may not: the server it chose as it began, it may go on to.
     */
    private ClusterBalancer clusterOf(Exchange ex, LiveSettings now) {
        ClusterBalancer was = ex.clusterTarget.cluster();
        if (now == ex.live) return was;
        ClusterBalancer cluster = now.routes.now(ex.routed, was);
        if (cluster == was) return was;
        // (Providers of tokens are settings too.)
        return cluster != null && ex.followed < MOST_FOLLOWED && now.routes.doesTheSame(ex.routed)
                && java.util.Set.of("reverseRoutes", "groups").containsAll(LiveFields.differing(ex.live.config, now.config)) ? cluster : null;
    }

    /** Whether {@code ex}'s request, which is not at {@code hostAndPort} yet, is to go to another member, as that one has left. */
    private boolean goesElsewhere(Exchange ex, String hostAndPort) {
        return ex.clusterTarget != null && goesElsewhere(ex, live(), hostAndPort);
    }

    /** As {@link #goesElsewhere(Exchange, String)}, of a cluster's, by {@code now}, which has just been asked for. */
    private boolean goesElsewhere(Exchange ex, LiveSettings now, String hostAndPort) {
        return serverLeft(ex, now, hostAndPort) && clusterOf(ex, now) != null;
    }

    /**
     * Why {@code remote} is not a place of {@code hostAndPort}, a server that the group may reach whose settings {@code now} are, by a {@code
     * CONNECT} or not; null if it is.
     */
    org.microproxy.DestinationPolicy.Reason notGroups(LiveSettings now, String hostAndPort, InetSocketAddress remote, boolean connect) {
        return server.decisions.by(now).call(() -> server.destinations.notGroups(hostAndPort, remote, connect));
    }

    /**
     * The last look before the request of a group's is written to {@code conn}, which was made for it or kept since an earlier one:
     * it goes only if the group is served {@code now}, allows the request, and may reach the very address that the connection is to,
     * which may be another group's while the server's name is the same. If not, or if nobody knows, nothing is sent and the
     * connection is no more used. Nothing goes either that is being ended, which interrupts it.
     */
    private void mayGo(LiveSettings now, Exchange ex, ServerConnection conn) throws ServerConnection.NotSent {
        GroupConnections.Refusal refused = now.refused;
        boolean moved = false;
        if (refused == null && conn.chainedProxy == null) {
            org.microproxy.DestinationPolicy.Reason reason = notGroups(now, conn.hostAndPort, conn.remoteAddress, false);
            GroupConnections.Places places = ex.places;
            if (reason == null && conn.remoteAddress != null && places != null) reason = places.let(conn.remoteAddress);
            if (reason == org.microproxy.DestinationPolicy.Reason.NO_ANSWER) refused = GroupConnections.Refusal.NO_ANSWER;
            else moved = reason != null;
        }
        // (Whose the address is has been asked: once, and no answer has been none.)
        boolean ended = Thread.currentThread().isInterrupted() || refused != GroupConnections.Refusal.NO_ANSWER && !moved && disallowed(now, ex, false);
        if (refused == null && !moved && !ended) return;
        if (conn instanceof Http2UpstreamStream stream) stream.retireConnection();
        conn.close();
        if (now.refused == null && refused != null) LOG.log(Level.WARNING, ex.log + "no answer about whose the address of " + conn + " is: refused");
        throw new ServerConnection.NotSent(ended ? GroupConnections.Refusal.SEALED : refused, moved
                ? "the address of " + conn.hostAndPort + " is the group's no more" : "the group does not allow it any more, or there was no answer");
    }

    /** Has the next member that {@code ex}'s request goes to be one of its cluster as that is now ({@link #clusterOf}); false if it may not. */
    private boolean followsReload(Exchange ex) {
        ClusterTarget target = ex.clusterTarget;
        if (target == null) return true;
        LiveSettings now = live();
        ClusterBalancer cluster = clusterOf(ex, now);
        if (cluster == null) return false;
        if (cluster == target.cluster()) return true;
        ex.followed++;
        target.follow(cluster, now);
        return true;
    }

    /** How many reloads a request goes along with. After so many it goes on to the server it has. */
    private static final int MOST_FOLLOWED = 3;

    /** Answers {@code ex}, whose server did not take it and has left, and which may go to no other: asked again, it goes by the settings of now. */
    private boolean endedByReload(Exchange ex) throws IOException {
        ex.flow.setResponseCodeDetails("settings_changed");
        return respondDirect(ex, errorResponse(ex, HttpResponseStatus.SERVICE_UNAVAILABLE, "Service Unavailable"), false,
                ResponseSource.PROXY);
    }

    /** Closes {@code conn}, kept under {@code key} or not, and keeps it no more. */
    private void forgotten(String key, ServerConnection conn) {
        serverConnections.remove(key, conn);
        StreamServerConnections streams = streamConnections;
        if (streams != null) streams.remove(conn);
        conn.close();
    }

    /**
     * Moves a request the retry policy sends again to another endpoint of its cluster, one not
     * tried yet if any is in service. Its {@code Host} follows, unless it is the client's or the
     * route's ({@link Exchange#keepsHost}) or a filter's, as does an absolute-form target (for an HTTP chained
     * proxy).
     *
     * @return whether an endpoint is in service
     */
    private boolean moveToNextEndpoint(Exchange ex) {
        ClusterTarget target = ex.clusterTarget;
        org.microproxy.ReverseProxyMode before = target.endpoint();
        // (A member a name was looked up to is asked for by that name: its Host is the name's.)
        String beforeHost = target.member().named().hostHeader();
        String beforeName = target.member().name();
        if (!target.next(hostAndPort -> endpointInService(ex, hostAndPort))) return false;
        org.microproxy.ReverseProxyMode endpoint = target.endpoint();
        // (The same address, which another name answers now, is asked for by that name.)
        if (endpoint.equals(before) && java.util.Objects.equals(target.member().name(), beforeName)) return true;
        // (The proxy's own Host for the endpoint, unless a filter changed it; never the client's kept one.)
        if ((!ex.keepsHost || ex.clusterHostSupplied)
                && beforeHost.equals(ex.request.headers().get(HttpHeaderNames.HOST))) {
            ex.request.headers().set(HttpHeaderNames.HOST, target.member().named().hostHeader());
        }
        if (ProxyUtils.isAbsoluteUri(ex.request.uri())) toEndpointForm(ex, false);
        if (LOG.isLoggable(Level.DEBUG)) {
            LOG.log(Level.DEBUG, ex.log + "retrying on " + endpoint.hostAndPort() + " of the cluster "
                    + target.cluster().name());
        }
        return true;
    }

    /**
     * Writes the target of a request to a cluster's endpoint as its next hop needs it: in
     * origin-form for the endpoint, in absolute-form, naming the endpoint whatever the {@code Host}
     * is, for an HTTP chained proxy, which goes where the target says.
     */
    private static void toEndpointForm(Exchange ex, boolean nextHopOrigin) {
        String uri = ex.request.uri();
        // OPTIONS * is a target without a path to a proxy, and the asterisk again to the server (RFC 9112 3.2.4).
        boolean asterisk = uri.equals("*") || ProxyUtils.isAbsoluteUri(uri) && uri.indexOf('/', "http://".length()) < 0;
        String path = asterisk ? "*" : ProxyUtils.stripHost(uri);
        ex.request.setUri(nextHopOrigin ? path
                : "http://" + ex.clusterTarget.endpoint().hostHeader() + (asterisk ? "" : path));
    }

    /** Writes {@code ex}'s target in origin-form or absolute-form, after its next hop changed. */
    private void adjustUri(Exchange ex, String hostAndPort, boolean nextHopOrigin) {
        if (ex.clusterTarget != null) toEndpointForm(ex, nextHopOrigin);
        else adjustUriForNextHop(ex, hostAndPort, nextHopOrigin);
    }

    /**
     * Whether the intercepted session's requests may use HTTP/2 to the server: unless its client
     * offered ALPN protocols without {@code h2}, so a client that wants HTTP/1.1 never gets HTTP/2
     * upstream.
     */
    private boolean sessionAllowsHttp2Upstream() {
        ClientHello hello = sessionHello();
        return hello == null || hello.alpnProtocols().isEmpty() || hello.offersAlpn(ClientHello.H2);
    }

    /**
     * The ALPN protocols TLS connections to servers offer: those the client offered (mitmproxy's
     * mirroring), of those the proxy speaks ({@code h2} only with {@code offerHttp2}), so the
     * server picks what the client would have; or, for a client that sent no ALPN (and outside
     * intercepted sessions), {@code h2} and {@code http/1.1} with {@code offerHttp2}, else none.
     *
     * @return the protocols, or null to send no ALPN extension
     */
    private static List<String> upstreamAlpn(boolean offerHttp2, ClientHello hello) {
        if (hello == null || hello.alpnProtocols().isEmpty()) {
            return offerHttp2 ? List.of(ClientHello.H2, ClientHello.HTTP_1_1) : null;
        }
        List<String> mirrored = hello.httpAlpnProtocols(offerHttp2);
        return mirrored.isEmpty() ? null : mirrored;
    }

    /**
     * The ClientHello of the intercepted TLS session whose requests are being served, if any, for
     * what it says about the protocols the client wants from the server. A transparent QUIC
     * client's offers HTTP/3, which the proxy translates to whatever the server speaks over TCP: as
     * a client that offered nothing, it gets HTTP/2 or HTTP/1.1.
     */
    private ClientHello sessionHello() {
        return mitmHostAndPort != null && !plainSession && !flowContext.isTransparentQuic()
                ? flowContext.getClientHello() : null;
    }

    /**
     * Proxies a request (not a {@code CONNECT}) to {@code hostAndPort}, and gives back the circuit
     * breaker slots it took, however it ends.
     *
     * @param tls whether the server connection uses TLS: inside an intercepted TLS session (not a
     *     plain HTTP one), to a reverse proxy's {@code https://} upstream, or for an absolute {@code
     *     https://} URI
     */
    private boolean proxyRequest(Exchange ex, String hostAndPort, boolean tls) throws IOException {
        return proxyRequest(ex, hostAndPort, tls, false);
    }

    /**
     * Proxies a request as {@link #proxyRequest(Exchange, String, boolean)} does, or, with {@code
     * priorKnowledge} (a reverse proxy's {@code h2c://} upstream), on HTTP/2 with prior knowledge
     * over plain TCP: no negotiation, and no HTTP/1.1 if the server does not speak HTTP/2.
     */
    private boolean proxyRequest(Exchange ex, String hostAndPort, boolean tls, boolean priorKnowledge)
            throws IOException {
        try {
            return proxyRequestHoldingSlots(ex, hostAndPort, tls, priorKnowledge);
        } catch (TimedLookups.TooManyLookups e) {
            // (For HTTP/3 to the server: nothing was connected to. Over TCP it is answered where it connects.)
            return respondFailure(ex, new ProxyFailure.NoConnectionAvailable(hostAndPort), false);
        } finally {
            releaseUpstreamSlots(ex);
        }
    }

    /** Proxies a request as {@link #proxyRequest} says, taking the circuit breaker slots it needs on {@code ex}. */
    private boolean proxyRequestHoldingSlots(Exchange ex, String hostAndPort, boolean tls, boolean priorKnowledge)
            throws IOException {
        // Before any route is chosen (the chained proxy manager, NO_PROXY rules): the destination's
        // name, and an IP literal's address, are judged whichever way the request would go.
        // (A relay's request goes down an agent's tunnel, to no address of the network: nothing to judge.)
        try {
            if (ex.tunnelBackend == null) server.destinations.checkDestination(hostAndPort, false);
        } catch (DestinationDeniedException e) {
            return respondFailure(ex, unresolved(hostAndPort, e), false);
        }
        // (A reverse proxy's upstream says whether it is reached over TLS, whatever the client's scheme.)
        Mode mode = tls || ex.channel.secureWebSocket() && server.reverseProxy == null ? Mode.TLS : Mode.PLAIN;
        // (HTTP/2 to servers is on: a proxy with an h2c:// upstream does not start without it.)
        priorKnowledge &= mode == Mode.PLAIN && server.http2Origins != null;
        if (mode == Mode.TLS && mitmHostAndPort == null && server.mitmManager != null) {
            // TLS to an https:// URI (or a reverse proxy's upstream) outside an intercepted
            // session: the manager's server trust applies, as it does to intercepted requests.
            mitmManager();
        }
        // What tells the connections this request may take apart from others to the server, after
        // connectionKey: the same at every site that looks one up or keeps one.
        String keyExtras = "";
        if (ex.proxyForm && !(ex.pinned && mode == Mode.PLAIN)
                && (usesPool(mode) || mode == Mode.PLAIN && ex.live.chainProxyManager != null && via == null)) {
            // A proxy request carries the client's credentials for the session's server: it goes on
            // connections of the client's own, never pooled, nor ones that hand an HTTP chained
            // proxy their requests (the proxy request is the session's server's). (A pinned plain
            // session's goes on the session's own tunnel, as its other requests do.)
            keyExtras += "|proxy";
        }
        // (An h2c:// upstream's connections are HTTP/2's alone: none for HTTP/1.1 is kept under its key.)
        if (priorKnowledge) keyExtras += "|h2c";
        boolean webSocket = ProxyUtils.isSwitchingToWebSocketProtocol(ex.request);
        if (webSocket || "websocket".equals(ex.channel.tunnelProtocol())) ex.kind = FlowRecord.Kind.WEBSOCKET;
        // (An h2c:// upstream's connections count against the shared pool's limits, as other
        // connections to the host do; being HTTP/2's from their first byte, none is ever idle in it.)
        // A pinned plain session's requests, like a proxy request, reach its target through a
        // tunnel (an HTTP chained proxy's CONNECT, or a direct connection): in origin-form, with the
        // Host the client sent, the target being the one the destination policy judged.
        boolean throughTunnel = ex.pinned && mode == Mode.PLAIN;
        ex.pinnedPlain = throughTunnel;
        // (Its tunnels are kept apart from connections that hand a chained proxy their requests.)
        if (throughTunnel) keyExtras += PINNED;
        String key = connectionKey(ex, mode, hostAndPort) + keyExtras;
        // (A proxy request, which carries the client's credentials, never enters the shared pool.)
        boolean pooled = !webSocket && !throughTunnel && !ex.proxyForm && usesPool(mode);
        // Concurrent exchanges (HTTP/2 streams) never share an HTTP/1.1 server connection: each
        // takes an idle one of the client's for the exchange, or makes one.
        boolean multiplexed = ex.channel.multiplexed();
        // HTTP/2 to the server is negotiated on TLS, or known (an h2c:// upstream); WebSockets
        // additionally need RFC 8441.
        boolean http2 = priorKnowledge || server.http2Origins != null && mode == Mode.TLS
                && (mitmHostAndPort == null || sessionAllowsHttp2Upstream());
        ex.offerHttp2 = http2;
        ex.upstreamTls = mode == Mode.TLS;
        // HTTP/3 to a server known to speak it: only on direct connections, which carry nothing
        // particular to one client (no tunnel through a hop, no PROXY header), and not for a
        // proxy request. A WebSocket needs the server's extended CONNECT (RFC 9220).
        boolean http3 = mayUseHttp3(ex, mode, hostAndPort);
        ServerConnection conn = null;
        // The chained proxy manager is asked on every request, whatever connection is at hand (a
        // kept-alive one, an HTTP/2 client's stream-owned one, an intercepted or pinned session's),
        // once (lookupFor), and before any connection is taken: no connection is held while it
        // answers, nor while its proxies' identities are taken. Through a hop, it is asked for the
        // proxy of the hop reached by the usual routes (a hop through another hop is reached by that
        // hop), once for every tunnel to it the request may open (hopRoute). (A pinned session's
        // request is asked about as the session's CONNECT was, by its target and port: not by the
        // Host the client sends.)
        boolean askFirst = ex.tunnelBackend == null && ex.live.chainProxyManager != null
                && !(pooled && leasesPerRequest(mode));
        List<ChainedProxy> asked = null;
        Map<String, ChainedProxy> askedIdentities = null;
        Hop outer = via == null ? null : outermost(via);
        if (askFirst) {
            asked = via == null ? routeFor(ex, hostAndPort) : hopRoute(ex, outer);
            if (asked != null) {
                askedIdentities = identities(asked);
                // (Another spelling of a proxy may be the one the answer has: one outlier detection
                // ejected takes no request, on a connection at hand either.)
                dropEjected(askedIdentities, hostAndPort);
                if (server.chainedProxyHealth != null) server.chainedProxyHealth.giveWay(askedIdentities.values(), asked);
            }
        }
        // Per-request leases always come fresh from the pool; otherwise reuse this client's own.
        // (A relay's request takes a new tunnel stream, below.)
        if (ex.tunnelBackend == null) {
            conn = pooled && leasesPerRequest(mode) ? null
                    : multiplexed ? takeStreamConnection(key, ex, hostAndPort) : serverConnections.get(key);
        }
        if (conn != null && !multiplexed && !conn.multiplexed()) {
            // Claimed before anything else is done with it: the client's teardown may have given it
            // up meanwhile (to the pool: perhaps another client's now), when it is left alone.
            ServerConnection.Claim claim = conn.claim(this);
            assert claim != ServerConnection.Claim.BUSY : conn + " is in another exchange of " + this;
            if (claim == ServerConnection.Claim.CLOSED) serverConnections.remove(key, conn);
            if (claim != ServerConnection.Claim.CLAIMED) conn = null;
        }
        if (conn != null && throughTunnel && !conn.multiplexed() && !nextHopIsOrigin(conn, key)) {
            // (Never so, its key being a tunnel's: a connection that hands a chained proxy its
            // requests would take this one's, Host and all, for the proxy's own.)
            serverConnections.remove(key, conn);
            conn.close();
            conn = null;
        }
        if (conn != null && !conn.isOpen()) {
            serverConnections.remove(key, conn);
            conn = null;
        } else if (conn != null && !conn.take(server.upstreamLimits)) {
            // Past the upstream max_connection_duration while it waited for this request.
            serverConnections.remove(key, conn);
            conn.close();
            conn = null;
        }
        // (With a manager, its answer's candidates were judged before the connection was taken
        // (dropEjected), and the connection is judged by what it went through as it was made: no
        // chained proxy's code runs while it is held. Another spelling of its proxy may be the
        // answer's, and that one's ejection not its own.)
        if (conn != null && (askFirst ? ownEjected(conn) : outlierEjected(conn.chainedProxy, hostAndPort))) {
            // An ejected upstream takes no more requests, not even on a connection at hand.
            serverConnections.remove(key, conn);
            StreamServerConnections streams = streamConnections;
            if (streams != null) streams.remove(conn);
            conn.close();
            conn = null;
        }
        List<ChainedProxy> route = null;
        if (conn != null && askFirst) {
            // The connection at hand takes the request only if the route has its proxy: by what that
            // proxy was when the connection was made (routeIdentity), not by what its object says
            // now. Through a hop, the tunnel to the outermost hop is the one compared; one that
            // cannot be followed stays.
            ServerConnection held = conn;
            if (via != null) {
                held = outward(conn);
                for (Hop h = via; held != null && h.parent != null; h = h.parent) held = outward(held);
            }
            ChainedProxy match = held == null || askedIdentities == null ? null : askedIdentities.get(held.routeIdentity);
            if (match != null && via == null) {
                // (The route the connection is taken for: outlier detection judges it as the upstream
                // the connection was made through, under the key recorded then.)
                ex.routeMatched = match;
                ex.routeMatchedOn = conn;
            }
            if (match != null) {
                // The request goes with the object its own lookup gave (its filterRequest, its
                // credentials); the connection's callbacks stay with the one it was made with. (Only
                // on a connection or tunnel this exchange has to itself: not one an HTTP/2
                // connection's concurrent streams share, nor a tunnel beneath another hop's.)
                if (via == null || held == conn.through && !conn.multiplexed()) {
                    held.chainedProxy = chained(match);
                    // (Its flow, the trackers' and filters' view of where it goes, names that object too.)
                    held.refreshFlow(new FullFlowContext(ex.flow, via == null ? hostAndPort : outer.proxy,
                            held.chainedProxy, held.remoteAddress, held::serverSslSession));
                }
            } else if (held != null || asked == null) {
                serverConnections.remove(key, conn);
                StreamServerConnections streams = streamConnections;
                if (streams != null) streams.remove(conn);
                conn.close();
                conn = null;
                if (asked == null) {
                    return respondFailure(ex, new ProxyFailure.NoRoute(via == null ? hostAndPort : outer.proxy), false);
                }
            }
            // (A new connection in its place, should it be stale, goes the same way; through a hop,
            // the tunnel opened in its place goes the way hopRoute gave.)
            if (via == null) route = asked;
        }
        if (conn != null && ex.policy.resolveBeforeProxyToServerRequest()) {
            conn = unlessElsewhere(ex, conn, key, hostAndPort);
        }
        boolean nextHopOrigin;
        if (conn != null) {
            nextHopOrigin = nextHopIsOrigin(conn, key);
        } else if (ex.tunnelBackend != null) {
            // The agent serves it as the backend's origin; no chained proxy is on the way.
            nextHopOrigin = true;
        } else {
            if (route == null) route = routeFor(ex, hostAndPort);
            if (route == null) {
                return respondFailure(ex, new ProxyFailure.NoRoute(hostAndPort), false);
            }
            offered(ex, route);
            route = withoutExhausted(ex, route, hostAndPort);
            if (route == null) return exhaustedEverywhere(ex, hostAndPort);
            nextHopOrigin = isNextHopOrigin(route.getFirst(), mode);
        }
        // A proxy request stays in absolute-form: the session's server is the client's proxy.
        nextHopOrigin &= !ex.proxyForm;

        // TE is hop-by-hop, but an HTTP/2 server is told the client takes trailers: the proxy relays them.
        ex.trailersAccepted = acceptsTrailers(ex.request);
        // (Proxy-Authorization is hop-by-hop too, but a proxy request's is for the server it goes to.)
        List<String> credentials = ex.proxyForm ? ex.request.headers().getAll(HttpHeaderNames.PROXY_AUTHORIZATION)
                : List.of();
        modifyRequestHeadersToReflectProxying(ex.live, ex.request, nextHopOrigin, webSocket);
        // (Only once the headers are done: an absolute-form target's authority would replace the Host to keep.
        // An origin-form request to a forward proxy goes to an HTTP chained proxy by its Host.)
        if (ex.upstreamAuthority != null
                || ex.clusterTarget == null && !nextHopOrigin && !ProxyUtils.isAbsoluteUri(ex.request.uri())) {
            adjustUriForNextHop(ex, hostAndPort, nextHopOrigin);
        }
        for (String credential : credentials) ex.request.headers().add(HttpHeaderNames.PROXY_AUTHORIZATION, credential);
        if (ex.clusterTarget != null && !nextHopOrigin) toEndpointForm(ex, false);
        if (ex.request.protocolVersion().majorVersion() >= 2 || HttpUtil.isTransferEncodingChunked(ex.request)) {
            // An HTTP/2 stream's request reaches the server as HTTP/1.1 (its Via says 2). So does an HTTP/1.0 one
            // whose body is chunked since it was decompressed: HTTP/1.0 has no chunks. HTTP/1.1 needs a Host.
            ex.request.setProtocolVersion(HttpVersion.HTTP_1_1);
            if (!ex.request.headers().contains(HttpHeaderNames.HOST)) {
                // Without the default port, as a server sent no Host would name it (an HTTP/2 or HTTP/3 server's
                // :authority included).
                ex.request.headers().set(HttpHeaderNames.HOST, server.reverseProxy != null
                        ? server.reverseProxy.hostHeader() : withoutDefaultPort(hostAndPort, plainSession ? 80 : 443));
            }
        }
        if (webSocket && (rewritesFrames(ex.filters) || rewritesMessages(ex.filters))) {
            // Filters read payloads through permessage-deflate, but not through other extensions.
            String offers = PerMessageDeflate.supportedOffers(
                    ex.request.headers().getAllElements(HttpHeaderNames.SEC_WEBSOCKET_EXTENSIONS));
            if (offers == null) {
                ex.request.headers().remove(HttpHeaderNames.SEC_WEBSOCKET_EXTENSIONS);
            } else {
                ex.request.headers().set(HttpHeaderNames.SEC_WEBSOCKET_EXTENSIONS, offers);
            }
        }

        if (ex.policy.resolveBeforeProxyToServerRequest() && conn == null && via == null && ex.tunnelBackend == null
                && route.getFirst() == ChainedProxyAdapter.FALLBACK_TO_DIRECT_CONNECTION) {
            // LittleProxy resolves the server before proxyToServerRequest, and answers 502 without
            // calling it when the name does not resolve.
            try {
                ex.preResolve(hostAndPort, resolveServer(hostAndPort, ex));
            } catch (UnknownHostException e) {
                if (ClientWaits.over()) return leftBefore(ex, hostAndPort, ClientWaits.left());
                reportServerFailure(new FullFlowContext(ex.flow, hostAndPort, null, null), e);
                return respondFailure(ex, unresolved(hostAndPort, e), false);
            }
        }

        String uriBefore = ex.request.uri();
        String hostBefore = ex.request.headers().get(HttpHeaderNames.HOST);
        HttpResponse shortCircuit;
        try {
            shortCircuit = requestHook(ex.filters, ex.request, true);
            applyConnectionTokens(ex.live, ex.request);
        } catch (RuntimeException | Error e) {
            giveBack(conn);
            throw e;
        }
        if (shortCircuit != null) {
            giveBack(conn);
            return respondDirect(ex, shortCircuit, true, ResponseSource.FILTER);
        }
        // (After a cache looked: it keeps the response under the URL from before.)
        if (!uriBefore.equals(ex.request.uri())
                || !Objects.equals(hostBefore, ex.request.headers().get(HttpHeaderNames.HOST))) {
            ex.flow.ownUpstream();
            // (No filter makes it a request that another route asks other tokens for, once its own has let it in.)
            int other = ex.routed == null || ex.tokens == null ? 0 : ex.live.routes.otherRuleOf(ex.routed, ex.request, ex.clientScheme);
            if (other > 0) {
                giveBack(conn);
                return denyOtherRule(ex, ex.live.routes.number(ex.routed), other);
            }
        }
        // A relay's MicroProxy-User is its own, whatever proxyToServerRequest filters set.
        if (ex.tunnelBackend != null) {
            userToTunnel(ex);
            TunnelIdentity.toldToTunnel(ex.request, ex.flow.getForwardedFields());
        }
        SessionFailure unreached = conn == null ? sessionFailure.get() : null;
        if (unreached != null && unreached.hostAndPort().equalsIgnoreCase(hostAndPort)
                && sessionFailure.compareAndSet(unreached, null)) {
            // Every route to the session's server failed its TLS handshake when the session began.
            if (unreached.retried()) ex.flow.addResponseFlag(ResponseFlag.UPSTREAM_RETRY_LIMIT_EXCEEDED);
            return respondFailure(ex, unreached.failure(), false);
        }

        if (conn != null && !ex.policy.resolveBeforeProxyToServerRequest()) {
            // (Its filters are asked here, once they have seen the request, as they are for a new connection.)
            conn = unlessElsewhere(ex, conn, key, hostAndPort);
        }
        // A server known to speak HTTP/3 gets the exchange over it, even when a TCP connection to
        // it is at hand (the one an intercepted CONNECT made, say), which stays for later.
        ServerConnection earlyHttp3 = null;
        if (http3 && server.http3Origins.http3Port(hostAndPort) >= 0) {
            // Dialed only if the server's breakers (and its cluster's) admit the request: its
            // max_pending_requests slot is held while it waits for its stream. A refusal is not
            // answered here: the request goes on as over TCP, where its route's candidates are
            // admitted, and a refusal counted and answered (503 UO). Once the stream is had, or not,
            // nothing stays held (a slot of a refused charge neither): the request is charged below,
            // as on any connection at hand. (No slot is held before: proxyRequest gave back every one.)
            try {
                if (directRoute(ex, hostAndPort) && chargeUpstream(ex, null, hostAndPort, true, true, false) == null) {
                    earlyHttp3 = http3Stream(ex, hostAndPort);
                }
            } catch (RuntimeException | Error e) {
                giveBack(conn);
                throw e;
            } finally {
                releasePending(ex);
                releaseRequest(ex);
            }
            if (earlyHttp3 != null) {
                if (conn != null) giveBackForTheRoute(ex, conn);
                conn = earlyHttp3;
            } else if (ex.durationUp() && !ex.durationHandled) {
                // (Its time went in the wait for HTTP/3: it does not go over TCP.)
                giveBack(conn);
                return durationReachedUnsent(ex);
            }
        }
        // A connection at hand decides the upstream; otherwise the route does, as it is tried (admitRoute).
        if (conn != null) {
            // The connection at hand is only the first of the route's candidates when there are
            // others to go to instead: the HTTP/3 stream taken early, or a retained connection
            // (kept alive, a session's, a stream-owned one) whose route has more than its own. Not
            // a pinned plain session's, whose requests reach its target through its own tunnel, nor
            // one through a hop.
            boolean early = conn == earlyHttp3;
            boolean firstOfMany = early || route != null && route.size() > 1 && !throughTunnel && via == null;
            UpstreamCircuitBreakers.Resource full;
            try {
                // (The HTTP/3 stream taken early is the route's first candidate's, which admitRoute
                // charges again and counts: its refusal is not counted here.)
                full = chargeUpstream(ex, conn.chainedProxy, hostAndPort, false, true, !early);
            } catch (RuntimeException | Error e) {
                // (A chained proxy's getter threw: the request is not sent on the connection.)
                giveBack(conn);
                throw e;
            }
            if (full != null) {
                // (Read before anything else is charged: a cluster's breaker refuses every candidate.)
                boolean clusterFull = ex.clusterFull;
                // The candidate the connection was taken for.
                ChainedProxy refused = ex.routeMatchedOn == conn ? ex.routeMatched : null;
                ChainedProxy refusedVia = conn.chainedProxy;
                // (Nothing was sent on it: an HTTP/3 stream is cancelled; a retained connection is
                // given back idle, to the shared pool if it was leased from it.)
                if (early) {
                    giveBack(conn);
                } else {
                    giveBackForTheRoute(ex, conn);
                }
                conn = null;
                if (!firstOfMany || !early && (clusterFull || refused == null)) {
                    return respondFailure(ex, new ProxyFailure.NoConnectionAvailable(hostAndPort), false);
                }
                // The request goes the way of the route's candidates, as one with no connection at
                // hand does, the route offered as such (what bounds and tells apart chained HTTP/2
                // proxies' unprocessed streams): admitRoute counts a refusal, and answers it if no
                // other candidate admits it (nor any when it is the cluster's breaker that is
                // open). A retained connection's candidate, refused and counted, is left out, and
                // every other the same breaker would refuse. (The URI follows the connection the
                // request then takes, as it does for every attempt.)
                if (route != null) {
                    offered(ex, route);
                    route = withoutExhausted(ex, route, hostAndPort);
                    if (route == null) return exhaustedEverywhere(ex, hostAndPort);
                    if (!early) {
                        String refusedKey = breakerKey(refusedVia, hostAndPort);
                        List<ChainedProxy> others = new ArrayList<>(route.size());
                        for (ChainedProxy candidate : route) {
                            if (candidate == refused) continue;
                            if (refusedKey != null && refusedKey.equals(breakerKey(candidate, hostAndPort))) continue;
                            others.add(candidate);
                        }
                        if (others.isEmpty()) {
                            return respondFailure(ex, new ProxyFailure.NoConnectionAvailable(hostAndPort), false);
                        }
                        route = others;
                    }
                }
            }
        }
        boolean replayable = ex.bodyReplayable();
        // (Nor one for an inverting-proxy agent, which may have acted on it once it has it.)
        boolean once = ex.tunnelBackend != null && server.tunnels != null
                && server.tunnels.invertingProxyServes(ex.tunnelBackend);
        ex.retries = webSocket || once || ex.forwarding != null ? null : Retries.forRequest(ex.retryPolicy, ex.request, ex.body);
        // A request a coalesced HTTP/2 connection answered 421 goes again on one of its own.
        boolean coalesce = true;
        // The retry policy sends the request again: after its backoff.
        boolean retrying = false;
        // The stream a relay's tunnel left unprocessed: the request goes again, on another tunnel if it can.
        ServerConnection unprocessed = null;
        // The request goes again to another endpoint of its cluster: after a retry's backoff, or
        // at once when its member left the cluster since it was picked.
        boolean reselect = false;
        // The last attempt found its connection stale: is its member still there? (Asked once the
        // connection has closed, which may take the time a lookup needs to change the members.)
        boolean staleRetry = false;
        // Connections that were found closed before the request was written: no attempts.
        int foundClosed = 0;
        // Connections to an address that is the group's no more.
        int moved = 0;
        for (int attempt = 0; ; attempt++) {
            // (Whatever ended the attempt before: no connection is taken or made for a client that left.)
            if (conn == null && clientGone(ex)) throw new ClientFailure(new IOException("the client left"));
            if (retrying) {
                retrying = false;
                // (A retry is routed again: the manager is asked again, and may give another route.)
                ex.looked = false;
                ex.chooseAgain();
                ex.hopAskedFor = null;
                ex.hopRoute = null;
                try {
                    awaitRetry(ex, hostAndPort);
                } catch (ClientFailure e) {
                    LOG.log(Level.DEBUG, ex.log + "client left while waiting to retry: " + e.getCause());
                    clientFailed(ex, e);
                    ex.channel.close();
                    return false;
                }
                // The duration limit came during the wait: no attempt after it.
                if (ex.durationUp() && !ex.durationHandled) return durationReachedUnsent(ex);
                reselect = true;
            }
            if (staleRetry) {
                staleRetry = false;
                // (Its member left the cluster since it was picked, or as the stale connection closed,
                // or its checks found it unhealthy meanwhile: another one, not the address that left or
                // failed, unless the cluster is in panic.)
                if (ex.clusterTarget != null && !ex.clusterTarget.memberEligible()) reselect = true;
            }
            // (Its filters, its body, or a retry's time may have taken as long as a reload.)
            if (reselect && !followsReload(ex)) return endedByReload(ex);
            if (!reselect && goesElsewhere(ex, hostAndPort) && followsReload(ex)) {
                if (conn != null) forgotten(key, conn);
                conn = null;
                route = null;
                reselect = true;
            }
            if (reselect) {
                reselect = false;
                if (ex.clusterTarget != null) {
                    String nameBefore = ex.clusterTarget.member().name();
                    if (!moveToNextEndpoint(ex)) {
                        return respondFailure(ex, new ProxyFailure.NoHealthyUpstream(
                                clusterName(ex.clusterTarget.cluster())), false);
                    }
                    String next = ex.clusterTarget.endpoint().hostAndPort();
                    // (The same address as another name's is another server: its TLS identity is that name.)
                    boolean renamed = !java.util.Objects.equals(ex.clusterTarget.member().name(), nameBefore);
                    if (!next.equals(hostAndPort) || renamed) {
                        ex.tlsIdentityFor = null;
                        ex.chooseAgain();
                        // (The chained proxy lookup was for the other name's request: asked again.)
                        if (renamed) ex.looked = false;
                        // Everything that depends on the server's address is of the new endpoint from here
                        // on. (Its cluster has one scheme: the mode, and what it allows, stay.)
                        hostAndPort = next;
                        try {
                            server.destinations.checkDestination(hostAndPort, false);
                        } catch (DestinationDeniedException e) {
                            return respondFailure(ex, unresolved(hostAndPort, e), false);
                        }
                        key = connectionKey(ex, mode, hostAndPort) + keyExtras;
                        http3 = mayUseHttp3(ex, mode, hostAndPort);
                        coalesce = true;
                        // A retry makes or leases its connection: one the client already had there gives way to it.
                        ServerConnection idle = serverConnections.remove(key);
                        if (idle != null) idle.close();
                    }
                }
            }
            Http2Origins.Key http2Key = null;
            Existing existing = null;
            if (conn == null && ex.tunnelBackend != null) {
                // The backend is the upstream its circuit breakers count: max_pending_requests while
                // the request waits for a stream, max_requests while it is in progress (503 UO).
                if (chargeUpstream(ex, null, hostAndPort, true, true) != null) {
                    return respondFailure(ex, new ProxyFailure.NoConnectionAvailable(hostAndPort), false);
                }
                conn = tunnelStream(ex, unprocessed);
                if (conn == null) return respondFailure(ex, noTunnelStream(ex, hostAndPort), false);
            }
            if (conn == null) {
                if (route == null) {
                    route = routeFor(ex, hostAndPort);
                    if (route == null) {
                        return respondFailure(ex, new ProxyFailure.NoRoute(hostAndPort), false);
                    }
                    offered(ex, route);
                    route = withoutExhausted(ex, route, hostAndPort);
                    if (route == null) return exhaustedEverywhere(ex, hostAndPort);
                }
                // (Outlier detection's ejected upstreams are passed over: all of them ejected, 503 UH.)
                List<ChainedProxy> healthy = healthyRoute(route, hostAndPort);
                if (healthy == null) {
                    return respondFailure(ex, new ProxyFailure.NoHealthyUpstream(hostAndPort), false);
                }
                List<ChainedProxy> admitted = admitRoute(ex, healthy, hostAndPort, true);
                if (admitted == null) {
                    return respondFailure(ex, new ProxyFailure.NoConnectionAvailable(hostAndPort), false);
                }
                if (admitted != route) {
                    // The first candidates are ejected, or their breakers are open: the request goes
                    // the way of the first that admits it.
                    route = admitted;
                    if (!ex.proxyForm && isNextHopOrigin(route.getFirst(), mode) != nextHopOrigin) {
                        nextHopOrigin = !nextHopOrigin;
                        adjustUri(ex, hostAndPort, nextHopOrigin);
                    }
                }
                if (http3 && route.getFirst() == ChainedProxyAdapter.FALLBACK_TO_DIRECT_CONNECTION) {
                    // A stream on the HTTP/3 connection to the server, if it speaks HTTP/3.
                    conn = http3Stream(ex, hostAndPort);
                    if (conn == null && ex.durationUp() && !ex.durationHandled) return durationReachedUnsent(ex);
                    if (conn == null && ClientWaits.over()) return leftBefore(ex, hostAndPort, ClientWaits.left());
                }
                // A stream on an HTTP/2 connection to the server, if there is one with room.
                http2Key = http2 && conn == null ? http2Key(ex, mode, hostAndPort, route.getFirst()) : null;
                // An HTTP/2 connection takes the request only if the manager's answer has the proxy
                // it goes through, by what that was when it was made (as the key names it: a plain
                // proxy by its address, whatever its name); through a hop, only if the
                // manager still routes the outermost hop's tunnels the way its own goes. Checked as
                // a stream is reserved on it (routedBy).
                java.util.function.Predicate<Http2UpstreamConnection> eligible = null;
                // (One the manager no longer routes a hop's tunnels for is retired, if idle; one its
                // first proxy does not go through is left to its idle timeout.)
                boolean retireRefused = true;
                if (http2Key != null && ex.live.chainProxyManager != null) {
                    if (via != null) {
                        List<ChainedProxy> now = hopRoute(ex, outer);
                        if (now == null) return respondFailure(ex, new ProxyFailure.NoRoute(outer.proxy), false);
                        eligible = routedBy(now, via);
                    } else {
                        eligible = goesThrough(route);
                        retireRefused = false;
                    }
                }
                if (http2Key != null) {
                    try {
                        Http2Coalescing.Request coalescing =
                                coalesce ? coalescing(ex, mode, hostAndPort, route.getFirst()) : null;
                        // (Tired ones too through a hop: they are this client's alone.)
                        conn = server.http2Origins.stream(http2Key, coalescing,
                                via != null ? null : chained(route.getFirst()), ex.flow, hostAndPort, ex.log,
                                ProxyUtils.isHEAD(ex.request), ex.within(Math.max(1000, connectTimeoutMillis(ex))), eligible,
                                retireRefused, via != null);
                        existing = new Existing(http2Key, coalescing, route.getFirst(), eligible, retireRefused);
                        // (Found by the first route's key: the route it is taken for.)
                        matchedRoute(ex, route.getFirst(), conn);
                    } catch (ClientFailure e) {
                        return leftBefore(ex, hostAndPort, e);
                    } catch (IOException e) {
                        LOG.log(Level.DEBUG, ex.log + "no HTTP/2 stream to " + hostAndPort + ": " + e.getMessage());
                        if (serverLeft(ex, hostAndPort)) {
                            route = null;
                            reselect = true;
                            continue;
                        }
                        clusterStats(ex, route.getFirst(), hostAndPort).cxPoolOverflow.inc();
                        return respondFailure(ex, new ProxyFailure.NoConnectionAvailable(hostAndPort), false);
                    }
                    if (conn != null && LOG.isLoggable(Level.DEBUG)) {
                        LOG.log(Level.DEBUG, ex.log + "new stream on the HTTP/2 connection to " + hostAndPort);
                    }
                }
            }
            if (conn == null) {
                // (Making a connection for an HTTP/2 key is reported back, so others stop waiting for it.)
                boolean reported = http2Key == null;
                ex.making = making(http2Key, route.getFirst(), mode, ex.proxyForm);
                try {
                    try {
                        // (A plain proxy request needs a way to the session's server itself: a
                        // tunnel through an HTTP chained proxy, which would take it for its own.)
                        // (So does HTTP/2 with prior knowledge, which a chained HTTP proxy would
                        // take for requests of its own.)
                        // (A pool that gave several closed ones may go on so: a new one then.)
                        try {
                            conn = pooled ? lease(hostAndPort, ex, route, mode, priorKnowledge,
                                            foundClosed >= MAX_FOUND_CLOSED, existing)
                                    : connect(hostAndPort, ex, route, throughTunnel || priorKnowledge
                                            ? Mode.TUNNEL : mode, via, 0, null, existing);
                        } finally {
                            if (conn == null) madeNone(ex, http2Key);
                        }
                    } catch (SharedConnectionPool.PoolExhaustedException e) {
                        LOG.log(Level.DEBUG, ex.log + e.getMessage());
                        if (ex.durationUp() && !ex.durationHandled) return durationReachedUnsent(ex);
                        if (serverLeft(ex, hostAndPort)) {
                            route = null;
                            reselect = true;
                            continue;
                        }
                        clusterStats(ex, route.getFirst(), hostAndPort).cxPoolOverflow.inc();
                        return respondFailure(ex, new ProxyFailure.NoConnectionAvailable(hostAndPort), false);
                    } catch (ClientFailure e) {
                        return leftBefore(ex, hostAndPort, e);
                    } catch (IOException e) {
                        LOG.log(Level.DEBUG, ex.log + "unable to connect to " + hostAndPort + ": " + unwrap(e));
                        // The duration limit ended the attempts (in a backoff, say): no retry is
                        // judged, nor counted exhausted, after it.
                        if (ex.durationUp() && !ex.durationHandled) return durationReachedUnsent(ex);
                        // (What went wrong with a server that has left is not the request's.)
                        if (serverLeft(ex, hostAndPort)) {
                            route = null;
                            reselect = true;
                            continue;
                        }
                        ProxyFailure failure = connectFailure(hostAndPort, e);
                        if (ex.retries != null && (failure instanceof ProxyFailure.ConnectFailed
                                || failure instanceof ProxyFailure.TlsFailed)
                                && retrying(ex, clusterStats(ex, route.getLast(), hostAndPort),
                                        ex.retries.decide(Retries.Failure.CONNECT_FAILURE), "connect failure")) {
                            route = null;
                            retrying = true;
                            continue;
                        }
                        return respondFailure(ex, failure, false);
                    }
                    if (priorKnowledge && !conn.multiplexed()) {
                        // HTTP/2 with prior knowledge: the connection is HTTP/2's from its first byte.
                        conn.http2 = true;
                        conn.priorKnowledge = true;
                    }
                    if (conn instanceof Http2UpstreamStream stream && !stream.toProxy()) {
                        // (An existing connection's: none was made, which is reported below.)
                    } else if (conn.http2) {
                        // The server chose HTTP/2 (or is known to speak it): the connection is
                        // shared from now on, and this exchange takes its first stream.
                        reported = true;
                        ServerConnection carrier = conn;
                        try {
                            conn = adoptHttp2(carrier, http2Key, mode, hostAndPort, ex);
                            // (The route matched on the carrier is the stream's now, its first.)
                            if (ex.routeMatchedOn == carrier) ex.routeMatchedOn = conn;
                        } catch (ClientFailure e) {
                            return leftBefore(ex, hostAndPort, e);
                        } catch (IOException e) {
                            LOG.log(Level.DEBUG, ex.log + "HTTP/2 with " + hostAndPort + " failed: " + e.getMessage());
                            // (Made for others, it failed for them: this exchange had ended before.)
                            if (ClientWaits.over()) return leftBefore(ex, hostAndPort, ClientWaits.left());
                            conn = ex.durationUp() ? null : streamInstead(existing, ex, hostAndPort,
                                    carrier.chainedProxy != null ? carrier.chainedProxy
                                            : ChainedProxyAdapter.FALLBACK_TO_DIRECT_CONNECTION);
                            if (conn == null && ClientWaits.over()) return leftBefore(ex, hostAndPort, ClientWaits.left());
                            if (conn == null) {
                                if (serverLeft(ex, hostAndPort)) {
                                    route = null;
                                    reselect = true;
                                    continue;
                                }
                                return respondFailure(ex, new ProxyFailure.BadServerResponse(hostAndPort, e), false);
                            }
                        }
                    } else {
                        if (http2Key != null) server.http2Origins.negotiatedHttp1(http2Key);
                        reported = true;
                        // (A stream to a chained HTTP/2 proxy carries this exchange only: no one keeps it.)
                        if (!conn.multiplexed()) {
                            conn.key = key;
                            // This exchange's from before it is published: the client's teardown
                            // never pools it while the exchange has it.
                            conn.ownForExchange(this);
                            if (multiplexed) {
                                if (!streamConnections.add(conn)) {
                                    traceAttemptEnded(ex, "downstream_disconnect");
                                    throw new ClientFailure(new java.net.SocketException("the client connection closed"));
                                }
                            } else {
                                put(key, conn);
                            }
                        }
                    }
                } finally {
                    ex.making = null;
                    if (!reported) server.http2Origins.connectFailed(http2Key);
                }
            }
            // A connection made now, or a stream on one made before, may reach the server otherwise
            // than the route said: through a tunnel a chained HTTP proxy opened, say.
            try {
                if (!ex.proxyForm && ex.tunnelBackend == null && conn.nextHopIsOrigin() != nextHopOrigin) {
                    nextHopOrigin = conn.nextHopIsOrigin();
                    adjustUri(ex, hostAndPort, nextHopOrigin);
                }
                // (A connection that {@link #connect} did not make, a pooled one or a stream, took over.)
                handOver(ex, hostAndPort, true);
                admitted(ex, hostAndPort, conn.chainedProxy == null ? conn.remoteAddress : null, conn::close);
                if (group != null) placesFor(ex, hostAndPort, ex.admitted.at());
                judged("connected");
                // (A group's is looked at right before it is sent: see mayGo.)
                if (group == null) judgedAgain(ex);
                releasePending(ex);
            } catch (IOException | RuntimeException | Error e) {
                // (Whatever threw before the exchange began, a chained proxy's accessor say: the connection
                // goes, its places in the upstream's limits with it; a stream goes back.)
                conn.close();
                throw e;
            }
            if (webSocket && ex.tunnelBackend != null && !conn.supportsWebSockets()) {
                // The tunnel is the only way to the backend.
                conn.close();
                return respondFailure(ex, new ProxyFailure.BadServerResponse(hostAndPort, new IOException(
                        "the agent takes no WebSockets (SETTINGS_ENABLE_CONNECT_PROTOCOL)")), false);
            }
            if (webSocket && priorKnowledge && conn.multiplexed() && !conn.supportsWebSockets()) {
                // An h2c:// upstream gets the WebSocket as an extended CONNECT stream or not at
                // all: HTTP/1.1 is never tried on it.
                conn.close();
                return respondFailure(ex, new ProxyFailure.BadServerResponse(hostAndPort, new IOException(
                        "the h2c upstream does not enable extended CONNECT (RFC 8441) for WebSockets")), false);
            }
            if (webSocket && conn.multiplexed() && !conn.supportsWebSockets()) {
                // Keep the HTTP/2 (or HTTP/3) connection for ordinary requests. This WebSocket
                // needs a separate HTTP/1.1 connection when the origin does not advertise
                // extended CONNECT (RFC 8441, RFC 9220).
                conn.close();
                conn = null;
                http2 = false;
                http3 = false;
                ex.offerHttp2 = false;
                continue;
            }
            if (conn.multiplexed() && DecompressedBody.inAnotherTransferCoding(ex.request.headers())) {
                // HTTP/2 and HTTP/3 have no transfer codings: the server would take the coded bytes for the
                // body. (Not tried over HTTP/1.1 instead: an h2c:// or HTTP/3 upstream may have no other.)
                conn.close();
                return respondDirect(ex, errorResponse(ex, HttpResponseStatus.valueOf(501),
                        "Not Implemented: a transfer coding other than chunked to an HTTP/2 or HTTP/3 server"), true,
                        ResponseSource.PROXY);
            }
            try {
                // Reused connections may have been closed by the server while idle: retry those
                // (a few times, since a pool can hold several stale ones; a relay's, once; the retry
                // policy's retries are not among them, nor do these count against it).
                int policyRetries = ex.retries == null ? 0 : ex.retries.retried();
                // (A chained HTTP/2 proxy's stream left unprocessed fails over to the next proxy:
                // as many times as its route's proxies may leave streams unprocessed.)
                boolean again = conn instanceof Http2UpstreamStream stream && stream.toProxy()
                        ? ex.unprocessedFailovers < MAX_UNPROCESSED_STREAMS * Math.max(1, ex.candidatesOffered)
                        : attempt - policyRetries - ex.unprocessedFailovers < (ex.tunnelBackend != null ? 1 : 3);
                return exchange(ex, conn, again && conn.used && replayable);
            } catch (RetryAttempt e) {
                ex.undoHopChanges();
                conn = null;
                route = null;
                retrying = true;
            } catch (ServerConnection.NotSent e) {
                LOG.log(Level.DEBUG, ex.log + "nothing sent on " + conn + ": " + e.getMessage());
                if (!e.left) conn.closedByServer = true;
                conn.close();
                ex.undoHopChanges();
                if (e.refused == GroupConnections.Refusal.NO_ANSWER) {
                    return respondFailure(ex, new ProxyFailure.NoConnectionAvailable(hostAndPort), false);
                }
                // (Each attempt may find an address that has moved: not without end, if whose it is changes all the time.)
                if (e.refused != null || group != null && e.left && ++moved > MAX_MOVED) throw disallowed();
                if (group != null) admitted(ex, null, null, () -> {});
                conn = null;
                route = null;
                staleRetry = true;
                if (!e.left) foundClosed++;
                attempt--;
            } catch (StaleConnection e) {
                if (clientGone(ex)) {
                    // (Closed for that, not stale: no resend, to count or to make a connection for.)
                    conn.close();
                    throw new ClientFailure(e);
                }
                unprocessed = conn;
                Http2UpstreamStream refused = null;
                try {
                    ex.undoHopChanges();
                    requestStats(ex, conn).rqRetry.inc();
                    if (e.getCause() instanceof Misdirected) {
                        LOG.log(Level.DEBUG, ex.log + "retrying on a connection of its own after 421 on " + conn);
                        server.stats.http2Upstream.misdirectedRetry.inc();
                        coalesce = false;
                    } else {
                        LOG.log(Level.DEBUG, ex.log + "retrying on a new connection after stale " + conn);
                        conn.closedByServer = true;
                        staleRetry = true;
                        if (ex.body instanceof ReplayableBody kept) {
                            // The body goes again from its start; a user already sending it needs no 100 (Continue).
                            if (kept.started()) ex.request.headers().remove(HttpHeaderNames.EXPECT);
                            kept.rewind();
                        }
                        if (conn instanceof Http2UpstreamStream stream && stream.toProxy()) {
                            // The chained proxy did not process it: after too many, the next route. (Under
                            // the key its proxy had when chosen; reported once the stream is closed below,
                            // as reporting asks the proxy for its address.)
                            if (stream.unprocessedKey != null) {
                                ex.unprocessedStream(stream.unprocessedKey);
                                refused = stream;
                            }
                            ex.unprocessedFailovers++;
                            // (A failover from the proxy: the manager is asked again, as for a
                            // retry, and may answer otherwise.)
                            ex.looked = false;
                        }
                    }
                } finally {
                    // (Closed whatever the above threw: its breaker slot is never left.)
                    conn.close();
                }
                if (refused != null) exhaustedNow(ex, refused, hostAndPort);
                conn = null;
                // (Routed again, without the proxies that left as many streams unprocessed as they may:
                // the way its lookup chose, or after such a failover, the way the manager answers now.)
                route = null;
            }
        }
    }

    /** How many closed connections a request takes from the pool before it gets a new one. */
    private static final int MAX_FOUND_CLOSED = 3;

    /** How many connections to an address that is its group's no more a request finds before it is ended. */
    private static final int MAX_MOVED = 10;

    /** Marks the key of a pinned plain session's tunnels to its target ({@code throughTunnel}). */
    private static final String PINNED = "|pinned";

    /** The key {@code ex}'s connections to {@code hostAndPort} are kept under for this client. */
    private String connectionKey(Exchange ex, Mode mode, String hostAndPort) {
        return mode + "|" + hostAndPort + tlsIdentityKey(ex, mode, hostAndPort) + ex.destinationAllowanceKey + userKey(ex);
    }

    /** Keeps the connections of one user of a group from the others': the streams of a client connection may be those of several. */
    private static String userKey(Exchange ex) {
        GroupLogin login = ex.groupLogin;
        return login == null ? "" : "|user" + login.user().length() + ":" + login.user();
    }

    /**
     * Whether {@code chosen}, where a request for {@code hostAndPort} goes (null: where the name resolves
     * to), is what the name is known to speak HTTP/3 at: no address a filter chose is, as the server
     * there may be another, on this port or on the one the name's own server advertised. The address
     * of a client's own QUIC flow is, at the flow's port.
     */
    private boolean speaksHttp3(String hostAndPort, InetSocketAddress chosen) {
        if (chosen == null) return true;
        InetSocketAddress pinned = pinnedServer;
        return pinned != null && hostAndPort.equalsIgnoreCase(mitmHostAndPort) && !chosen.isUnresolved()
                && chosen.getAddress().equals(pinned.getAddress())
                && chosen.getPort() == server.http3Origins.http3Port(hostAndPort);
    }

    /** Whether {@code ex}'s request may go to {@code hostAndPort} over HTTP/3, if the server is known to speak it. */
    private boolean mayUseHttp3(Exchange ex, Mode mode, String hostAndPort) {
        return server.http3Origins != null && mode == Mode.TLS && via == null && !ex.proxyForm
                && !server.sendProxyProtocol && tlsIdentity(ex, hostAndPort) == null;
    }

    // ---------------------------------------------------------------------------------------
    // A relay's user requests
    // ---------------------------------------------------------------------------------------

    /**
     * A relay's or an agent's request, before its filters: the identity fields it must not carry
     * on go ({@link TunnelIdentity#arrived}), and an agent's request from one of its tunnels is
     * recorded on its flow as the agent's backend's, through that tunnel. A relay's request gets
     * client details of its own ({@link ClientFlowContext#exchangeUser}), starting as the user the
     * authenticator accepted for it (none without an authenticator): the user a filter sets on
     * them is this request's alone, never a later request's on the connection nor another stream's.
     */
    private void tunnelRequestArrived(Exchange ex) {
        if (server.relay != null) {
            ex.flow.relayed();
            ex.flow.exchangeUser(ex.streamAuthenticated ? ex.streamUser
                    : ex.live.proxyAuthenticator != null ? clientDetails.getUserName() : null);
        }
        String tunnelName = agentTunnelName;
        if (server.agent != null && tunnelName != null) {
            ex.flow.tunnelBackend(server.agent.backend());
            ex.flow.tunnelAgent(tunnelName);
            // (The relay's word, which removes a user's own.)
            ex.flow.forwardedFields(ForwardedHeaders.fromRelay(ex.request.headers()));
        }
        boolean bodyless = ex.channel.tunnelProtocol() != null;
        MessageBody body = TunnelIdentity.arrived(ex.request, bodyless ? null : ex.body, server.agent,
                tunnelName != null);
        if (!bodyless) ex.body = body;
    }

    /**
     * Sends a relay's user request down a tunnel of its backend, as a reverse proxy sends its
     * requests to its upstream: in origin-form, with the user's {@code Host} (the backend's name
     * when it has none), for the agent to serve as the backend's origin. A streamed body is kept,
     * up to {@link #TUNNEL_REPLAY_LIMIT} bytes, to go again with the request. The backend is the
     * one the relay's routes pick ({@link TunnelRouter}), after the request's {@code
     * clientToProxyRequest} filters: else {@link org.microproxy.RelayOptions#defaultBackend()};
     * without one, the request is answered {@code 502} ({@link ProxyFailure.NoRoute}), and a
     * backend the relay does not know {@code 404} ({@link ProxyFailure.UnknownBackend}).
     */
    private boolean proxyToTunnel(Exchange ex) throws IOException {
        TunnelRegistry registry = server.tunnels;
        String backend;
        switch (server.tunnelRouter.route(ex.request, ex.flow.requestedTunnelBackend().orElse(null),
                b -> registry != null && registry.connected(b))) {
            case TunnelRouter.Backend b -> backend = b.backend();
            case TunnelRouter.Unknown u -> {
                return respondFailure(ex, new ProxyFailure.UnknownBackend(u.backend()), false);
            }
            case TunnelRouter.NoRoute n -> {
                return respondFailure(ex, new ProxyFailure.NoRoute(null), false);
            }
            case TunnelRouter.Refused r -> {
                return respondFailure(ex, new ProxyFailure.BadRequest(r.reason()), true);
            }
        }
        ex.tunnelBackend = backend;
        ex.flow.tunnelBackend(backend);
        HttpResponse refusal = authorizeTunnelBackend(ex, backend);
        // (The request's user is known now, its filters' or the relay's authenticator's.)
        ex.flow.settleBytes();
        if (refusal != null) {
            return respondDirect(ex, refusal, false, ResponseSource.PROXY);
        }
        String known = ex.flow.getClientDetails().getUserName();
        if (!letIn(ex, known != null, known)) return placeLost(ex);
        if (noInvertingProxySessions(backend, ex.channel.tunnelProtocol() != null
                || ProxyUtils.isSwitchingToWebSocketProtocol(ex.request))) {
            return invertingProxyRefusal(ex);
        }
        // Who the user is, for the agent to pass on (forwardUser): the exchange's own
        // (tunnelRequestArrived, updated by authorizeTunnelBackend), which proxyToServerRequest
        // filters see; set again after them.
        userToTunnel(ex);
        String host = ex.request.headers().get(HttpHeaderNames.HOST);
        if (host == null || host.isBlank()) {
            // (HTTP/1.0, or HTTP/2 or HTTP/3 without :authority.) The agent gets a valid authority.
            ex.request.headers().set(HttpHeaderNames.HOST, backend);
        }
        if (!(ex.request instanceof FullHttpRequest) && ex.body.hasBody() && ex.channel.tunnelProtocol() == null) {
            // Kept, so that a stream an agent leaves unprocessed can go again with it.
            ex.body = new ReplayableBody(ex.body, TUNNEL_REPLAY_LIMIT);
        }
        // The agent instance the request's hash falls to, the same for each of its attempts; and
        // the cookie a policy made, for the response (as a reverse proxy's cluster has them). An
        // HTTP/2 or HTTP/3 extended CONNECT (a WebSocket), a GET here, is answered as a CONNECT is:
        // without a cookie, so a hash that took a made one balances nothing.
        RequestHash hash = tunnelHash(ex, backend);
        boolean tunnel = ex.channel.tunnelProtocol() != null;
        ex.tunnelHash = tunnel && hash.setCookie() != null ? RequestHash.NONE : hash;
        ex.hashCookie = tunnel ? null : hash.setCookie();
        try {
            return proxyRequest(ex, TunnelRegistry.hostAndPort(backend), false);
        } finally {
            ex.tunnelHash = RequestHash.NONE;
            ex.hashCookie = null;
        }
    }

    /** {@return {@code ex}'s hash by {@code backend}'s policies ({@link org.microproxy.RelayOptions#hashPolicies})} */
    private RequestHash tunnelHash(Exchange ex, String backend) {
        return RequestHash.of(server.relay.hashPolicies(backend), ex.request, ex.flow.getClientAddress(), ex.clientHttps);
    }

    /**
     * A stream down a tunnel of {@code ex}'s backend, on the agent with the fewest streams, waiting
     * up to the connect timeout (at least a second, as for a stream to an HTTP/2 server) while
     * every agent of the backend is at its SETTINGS_MAX_CONCURRENT_STREAMS; null if there is none
     * ({@link #noTunnelStream} says why).
     *
     * @param unprocessed the stream a tunnel left unprocessed, which the request is sent again
     *     for: its tunnel is used only if no other has room; null on the first attempt
     */
    private ServerConnection tunnelStream(Exchange ex, ServerConnection unprocessed) throws IOException {
        TunnelRegistry tunnels = server.tunnels;
        if (tunnels == null) return null;
        if (tunnels.invertingProxyServes(ex.tunnelBackend)) return invertingProxyExchange(ex, tunnels.invertingProxy);
        ServerConnection avoid = unprocessed instanceof Http2UpstreamStream stream ? stream.carrier() : null;
        try {
            ServerConnection stream = tunnels.stream(ex.tunnelBackend, avoid, ex.flow, ex.log,
                    ProxyUtils.isHEAD(ex.request), ex.within(Math.max(1000, connectTimeoutMillis(ex))), ex.tunnelHash);
            if (stream != null) ex.flow.tunnelAgent(tunnels.agentId(stream));
            if (stream != null && LOG.isLoggable(Level.DEBUG)) {
                LOG.log(Level.DEBUG, ex.log + "new stream on a tunnel of " + ex.tunnelBackend
                        + (avoid != null ? " (again, after an unprocessed one)" : ""));
            }
            return stream;
        } catch (ClientFailure e) {
            throw e;
        } catch (IOException e) {
            LOG.log(Level.DEBUG, ex.log + "no tunnel stream to " + ex.tunnelBackend + ": " + e.getMessage());
            return null;
        }
    }

    /** Whether {@code backend}'s agents carry requests alone, and this is a {@code session} (a WebSocket, a {@code CONNECT}). */
    private boolean noInvertingProxySessions(String backend, boolean session) {
        return session && server.tunnels != null && server.tunnels.invertingProxyServes(backend);
    }

    private boolean invertingProxyRefusal(Exchange ex) throws IOException {
        ex.flow.setResponseCodeDetails("inverting_proxy_requests_only");
        return respondDirect(ex, errorResponse(ex, HttpResponseStatus.valueOf(501),
                "Not Implemented: the backend's agents carry no WebSockets and no CONNECT"), true, ResponseSource.PROXY);
    }

    /** The client left before {@code ex} had a connection to {@code hostAndPort}: ends the exchange, and returns false. */
    private boolean leftBefore(Exchange ex, String hostAndPort, ClientFailure e) {
        LOG.log(Level.DEBUG, ex.log + "client left before " + hostAndPort + " could be reached: " + e.getCause());
        // (A connection that was made for it, and that others have now, or nobody.)
        traceAttemptEnded(ex, "downstream_disconnect");
        clientFailed(ex, e);
        ex.channel.close();
        return false;
    }

    /**
     * Has an inverting-proxy agent take {@code ex}'s request ({@link InvertingProxyExchanges}), waiting
     * for one up to the connect timeout (at least a second, as for a tunnel's stream).
     *
     * @return the exchange with the agent that did; null if there is none, if as many requests wait
     *     as may, or if none did in time
     * @throws ClientFailure if the client left meanwhile
     */
    private ServerConnection invertingProxyExchange(Exchange ex, InvertingProxyExchanges exchanges) throws IOException {
        if (!exchanges.hasAgents(ex.tunnelBackend)) {
            server.stats.reverseTunnels.backend(ex.tunnelBackend).noAgent.inc();
            return null;
        }
        String name = ex.flow.getClientDetails().getUserName();
        if (name != null && !name.isEmpty() && !TunnelIdentity.isFieldValue(name)) server.userNotSent(name);
        String user = name == null || name.isEmpty() || !TunnelIdentity.isFieldValue(name) ? null
                : TunnelIdentity.fieldValue(name);
        InvertingProxyExchanges.Exchange offered = exchanges.offer(ex.tunnelBackend, user);
        if (offered == null) return null;
        InvertingProxyExchange conn = null;
        boolean taken = false;
        try {
            conn = new InvertingProxyExchange(server, offered, TunnelRegistry.hostAndPort(ex.tunnelBackend), ex.flow);
            // (A client that resets its stream closes it, which ends the wait.)
            ex.channel.serverConnectionInUse(conn);
            Http1ClientChannel h1 = ex.channel instanceof Http1ClientChannel c ? c : null;
            IOException left = null;
            if (h1 != null) {
                h1.awaitingServer(() -> true, () -> {
                    try {
                        if (h1.watch().endedByProxy()) endedUnderneath();
                    } finally {
                        offered.done();
                    }
                });
            }
            try {
                taken = offered.awaitFetch(TimeUnit.MILLISECONDS.toNanos(
                        ex.within(Math.max(1000, connectTimeoutMillis(ex)))));
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            } finally {
                if (h1 != null) left = h1.serverAnswered();
            }
            if (left != null) {
                taken = false;
                throw new ClientFailure(left);
            }
            if (!ex.channel.serverConnectionDone(conn)) {
                taken = false;
                throw new ClientFailure(new IOException("the client left"));
            }
            if (!taken) {
                exchanges.counters(ex.tunnelBackend).expired().inc();
                return null;
            }
            conn.fetched(ex.flow);
            ex.flow.tunnelAgent(offered.agentId());
            return conn;
        } finally {
            if (!taken) {
                if (conn != null) conn.close();
                offered.done();
            }
        }
    }

    /**
     * Why a relay's request got no tunnel stream: its backend has no agent connected ({@code 503},
     * {@code UH}), or every agent stayed at its SETTINGS_MAX_CONCURRENT_STREAMS ({@code 503},
     * {@code UO}).
     */
    private ProxyFailure noTunnelStream(Exchange ex, String hostAndPort) {
        TunnelRegistry tunnels = server.tunnels;
        if (tunnels == null || !tunnels.hasAgents(ex.tunnelBackend)) {
            return new ProxyFailure.NoTunnelAgent(ex.tunnelBackend);
        }
        clusterStats(ex, null, hostAndPort).cxPoolOverflow.inc();
        return new ProxyFailure.NoConnectionAvailable(hostAndPort);
    }

    /**
     * Opens a relay user's {@code CONNECT host:port} on a tunnel of the backend the relay's routes
     * pick by its host ({@link TunnelRouter}), as a chained HTTP/2 proxy's tunnel is opened
     * ({@link #tunnelOverHttp2}): a {@code CONNECT <backend>:<port>} stream, which the agent takes
     * to that port of its own host when it allows the port ({@link
     * org.microproxy.AgentOptions#tcpPorts()}). Once the agent answers 2xx, the user's {@code
     * CONNECT} is answered 200 and the stream carries the tunnel's bytes, half-closes included.
     * The agent's refusal ({@code 403} for a port it does not allow, {@code 502} for one its host
     * refused) reaches the user with its status; a stream the agent left unprocessed goes again
     * once, on another tunnel when there is one. The backend's circuit breakers ({@code
     * tunnel:<backend>}) count the tunnel as a request in progress for as long as it is open.
     */
    private boolean connectThroughTunnel(Exchange ex) throws IOException {
        ex.kind = FlowRecord.Kind.TUNNEL;
        HostAndPort target;
        try {
            target = HostAndPort.parse(ex.request.uri(), 443);
        } catch (IllegalArgumentException e) {
            return respondFailure(ex, new ProxyFailure.BadRequest("invalid CONNECT target"), false);
        }
        TunnelRegistry registry = server.tunnels;
        String backend;
        switch (server.tunnelRouter.route(ex.request, ex.flow.requestedTunnelBackend().orElse(null),
                b -> registry != null && registry.connected(b))) {
            case TunnelRouter.Backend b -> backend = b.backend();
            case TunnelRouter.Unknown u -> {
                return respondFailure(ex, new ProxyFailure.UnknownBackend(u.backend()), false);
            }
            case TunnelRouter.NoRoute n -> {
                return respondFailure(ex, new ProxyFailure.NoRoute(null), false);
            }
            case TunnelRouter.Refused r -> {
                return respondFailure(ex, new ProxyFailure.BadRequest(r.reason()), true);
            }
        }
        ex.tunnelBackend = backend;
        ex.flow.tunnelBackend(backend);
        HttpResponse refusal = authorizeTunnelBackend(ex, backend);
        // (The request's user is known now, its filters' or the relay's authenticator's.)
        ex.flow.settleBytes();
        if (refusal != null) {
            return respondDirect(ex, refusal, false, ResponseSource.PROXY);
        }
        String known = ex.flow.getClientDetails().getUserName();
        if (!letIn(ex, known != null, known)) return placeLost(ex);
        if (noInvertingProxySessions(backend, true)) return invertingProxyRefusal(ex);
        // What the agent is asked for: its backend's port, which it maps to its own host.
        HostAndPort agentTarget = new HostAndPort(backend, target.port());
        String hostAndPort = agentTarget.toString();
        modifyRequestHeadersToReflectProxying(ex.live, ex.request, false, false);
        HttpResponse shortCircuit = ex.filters.proxyToServerRequest(ex.request);
        applyConnectionTokens(ex.live, ex.request);
        if (shortCircuit != null) {
            return respondDirect(ex, shortCircuit, true, ResponseSource.FILTER);
        }
        ServerConnection conn = null;
        ServerConnection unprocessed = null;
        String upstream = TunnelRegistry.hostAndPort(backend);
        // By hash as a request is; a CONNECT's answer gets no cookie, so a policy's made one counts for nothing.
        RequestHash hash = tunnelHash(ex, backend);
        ex.tunnelHash = hash.present() && hash.setCookie() == null ? hash : RequestHash.NONE;
        for (int attempt = 0; conn == null; attempt++) {
            if (clientGone(ex)) throw new ClientFailure(new IOException("the client left"));
            // The backend's circuit breakers count it as a relay's request (proxyRequest):
            // max_pending_requests while it waits for a stream, max_requests while the tunnel is
            // open (503 UO); the caller gives the slots back once the tunnel has closed.
            if (chargeUpstream(ex, null, upstream, true, true) != null) {
                return respondFailure(ex, new ProxyFailure.NoConnectionAvailable(upstream), false);
            }
            ServerConnection stream = tunnelStream(ex, unprocessed);
            // (Waited until its duration limit: no tunnel was found full.)
            if (stream == null && ex.durationUp()) return durationReachedUnsent(ex);
            if (stream == null) return respondFailure(ex, noTunnelStream(ex, upstream), false);
            releasePending(ex);
            ex.attempt = stream.flowContext;
            try (RateLimiter.Bound bound = boundByLimit(ex)) {
                conn = tunnelOverHttp2((Http2UpstreamStream) stream, hostAndPort, ex, null, Mode.TUNNEL);
            } catch (ClientFailure e) {
                return leftBefore(ex, hostAndPort, e);
            } catch (Http2UpstreamConnection.Unprocessed e) {
                LOG.log(Level.DEBUG, ex.log + "CONNECT " + hostAndPort + " not processed by an agent of " + backend
                        + ": " + e.getMessage());
                stream.cluster.rqRetry.inc();
                if (attempt >= 1) return respondFailure(ex, new ProxyFailure.BadServerResponse(hostAndPort, e), false);
                unprocessed = stream;
            } catch (ChainedProxyConnectException e) {
                if (e.outcome() != ChainedProxyConnectException.Outcome.REFUSED || e.status().isEmpty()) {
                    return respondFailure(ex, new ProxyFailure.BadServerResponse(hostAndPort, e), false);
                }
                // The agent's answer, such as 403 for a port it does not allow.
                HttpResponseStatus status = HttpResponseStatus.valueOf(e.status().getAsInt());
                LOG.log(Level.DEBUG, ex.log + "an agent of " + backend + " refused CONNECT " + hostAndPort + ": " + status);
                return respondDirect(ex, errorResponse(ex, status, status.reasonPhrase()), true, ResponseSource.SERVER);
            } catch (IOException e) {
                LOG.log(Level.DEBUG, ex.log + "CONNECT " + hostAndPort + " on a tunnel of " + backend + " failed: " + e);
                return respondFailure(ex, new ProxyFailure.BadServerResponse(hostAndPort, e), false);
            }
        }
        return answerConnect(ex, conn, false, false, Mode.TUNNEL, null, null, agentTarget, hostAndPort, null, null);
    }

    /**
     * Answers {@code 403} to a {@code CONNECT} an agent's tunnel does not allow: another host than
     * its own, or a port it does not list ({@link TunnelTcp#allows}). Nothing is connected.
     */
    private boolean refuseTunnelTcp(Exchange ex) throws IOException {
        ex.kind = FlowRecord.Kind.TUNNEL;
        LOG.log(Level.DEBUG, ex.log + "refusing CONNECT " + ex.request.uri() + " from the relay: not a TCP port this"
                + " agent allows");
        ex.flow.setResponseCodeDetails("tunnel_tcp_refused");
        return respondDirect(ex, errorResponse(ex, HttpResponseStatus.FORBIDDEN,
                "Forbidden: not a TCP port this agent allows"), true, ResponseSource.PROXY);
    }

    /** Whether {@code ex}'s request to {@code hostAndPort} goes straight to the server, through no chained proxy. */
    private boolean directRoute(Exchange ex, String hostAndPort) {
        List<ChainedProxy> route = lookupFor(ex, hostAndPort);
        return route != null && route.getFirst() == ChainedProxyAdapter.FALLBACK_TO_DIRECT_CONNECTION;
    }

    /**
     * A stream on the HTTP/3 connection to {@code hostAndPort} for {@code ex}, made if needed, when
     * the server is known to speak HTTP/3 ({@link Http3Origins}); null to go over TCP: the server
     * is not known to, its QUIC handshake failed or timed out (now or recently), the MITM
     * manager validates servers in a way QUIC cannot ({@link MitmManager#serverTrustManager}), or
     * {@code ex}'s filters chose another server than the one that is known to ({@link #speaksHttp3}).
     */
    private ServerConnection http3Stream(Exchange ex, String hostAndPort) throws TimedLookups.TooManyLookups {
        // (Outside of what makes it go over TCP: a filter that throws has not said where it goes.)
        if (!speaksHttp3(hostAndPort, chosenAddress(ex, hostAndPort))) return null;
        // (Asked for again as the request goes on, and by each retry.)
        if (hostAndPort.equals(ex.waitedForHttp3)) return null;
        javax.net.ssl.X509TrustManager trust = null;
        MitmManager manager = connectionMitm;
        Http3UpstreamStream stream = null;
        try {
            if (manager != null) {
                HostAndPort target = HostAndPort.parse(hostAndPort, 443);
                trust = manager.serverTrustManager(target.host(), target.port(),
                        new FullFlowContext(ex.flow, hostAndPort, null, null));
                if (trust == null) return null;
            }
            boolean noBody = !(ex.request instanceof FullHttpRequest full && full.content().length > 0)
                    && (ex.body == null || !ex.body.hasBody());
            stream = server.http3Origins.stream(
                    hostAndPort + mitmPoolKey(Mode.TLS) + ex.destinationAllowanceKey + chosenKey(ex, hostAndPort),
                    hostAndPort, trust,
                    ex.flow, ex.log, ProxyUtils.isHEAD(ex.request), Http3Connection.replaySafe(ex.request, noBody),
                    // (HTTP/3 goes to one address: the one a TCP connection last found to answer, else the first.)
                    () -> {
                        HappyEyeballs.Addresses ahead = ex.peekPreResolved(hostAndPort);
                        return server.happyEyeballs.order(ahead != null ? ahead : resolveServer(hostAndPort, ex)).getFirst();
                    }, routedCluster(ex), TimeUnit.MILLISECONDS.toNanos(streamWaitMillis(ex)), ex::durationLeft,
                    made -> approveHttp3(ex, hostAndPort, made),
                    made -> {
                        FullFlowContext context = new FullFlowContext(ex.flow, hostAndPort, null, made.remote);
                        server.trackers.fire(t -> t.serverConnected(context, made.remote));
                    });
            if (stream == null) return null;
            if (stream.newConnection) recordUpstream(ex, stream);
            if (LOG.isLoggable(Level.DEBUG)) LOG.log(Level.DEBUG, ex.log + "new stream on the HTTP/3 connection to " + hostAndPort);
            stream.chosenKey = chosenKey(ex, hostAndPort);
            Http3UpstreamStream made = stream;
            stream = null;
            return made;
        } catch (TimedLookups.TooManyLookups | RefusedByHook e) {
            throw e;
        } catch (IOException | RuntimeException e) {
            if (e instanceof Http3UpstreamConnection.NoStream) ex.waitedForHttp3 = hostAndPort;
            LOG.log(Level.DEBUG, ex.log + "no HTTP/3 stream to " + hostAndPort + ": " + e);
            return null;
        } finally {
            // (What followed threw, an Error too.)
            if (stream != null) stream.close();
        }
    }

    // ---------------------------------------------------------------------------------------
    // The retry policy
    // ---------------------------------------------------------------------------------------

    /**
     * Whether the retry policy may still send {@code ex}'s request again: one applies to it
     * ({@link Retries#forRequest}), also as the last attempt wrote it, and no part of the response has reached the client, not even
     * an interim one.
     */
    private boolean retriable(Exchange ex) {
        return ex.retries != null && ex.wroteRetriable && !ex.responseStarted && !ex.interimRelayed
                // (Else what this attempt came to stands: it may go to no other by the settings of now.)
                && (ex.clusterTarget == null || clusterOf(ex, live()) != null);
    }

    /**
     * Acts on the retry policy's {@code decision} about an attempt of {@code ex} ({@code why} it
     * may be retried), counting it in {@code cluster} as Envoy does: {@code upstream_rq_retry} for
     * a retry, {@code upstream_rq_retry_limit_exceeded} and the {@code URX} flag when the policy
     * retries the condition but no retry is left.
     *
     * @return whether to send the request again
     */
    private boolean retrying(Exchange ex, ProxyStats.ClusterStats cluster, Retries.Decision decision, String why) {
        // The retry before, if any, is over: its attempt has an outcome.
        releaseRetry(ex);
        switch (decision) {
            case RETRY -> {
                UpstreamCircuitBreakers.Slot slot = server.circuitBreakers.tryAcquireRetry(ex.requestSlot,
                        ex.retries.policy().budget().orElse(null));
                if (slot == null) {
                    // The upstream's max_retries breaker is open, or the retry budget has no room:
                    // the attempt's failure or response stands, as Envoy's retry overflow.
                    LOG.log(Level.DEBUG, ex.log + "retry after " + why + " refused: max_retries or the retry budget"
                            + " reached");
                    cluster.rqRetryOverflow.inc();
                    ex.flow.addResponseFlag(ResponseFlag.UPSTREAM_OVERFLOW);
                    return false;
                }
                ex.retrySlot = slot;
                cluster.rqRetry.inc();
                if (LOG.isLoggable(Level.DEBUG)) {
                    LOG.log(Level.DEBUG, ex.log + "retry " + ex.retries.retried() + " of "
                            + ex.retries.policy().numRetries() + " after " + why);
                }
                // What a failed attempt marked is not the exchange's: its route's exhaustion, its status.
                ex.flow.removeResponseFlag(ResponseFlag.UPSTREAM_RETRY_LIMIT_EXCEEDED);
                return true;
            }
            case LIMIT_EXCEEDED -> {
                LOG.log(Level.DEBUG, ex.log + "no retry left after " + why);
                cluster.rqRetryLimitExceeded.inc();
                ex.flow.addResponseFlag(ResponseFlag.UPSTREAM_RETRY_LIMIT_EXCEEDED);
                return false;
            }
            default -> {
                return false;
            }
        }
    }

    /**
     * Asks the retry policy about {@code response}, the final response head of an attempt, before
     * any filter sees it: a status it retries closes the attempt's connection (or stream) and sends
     * the request again ({@link RetryAttempt}); a response it lets through after retries counts as
     * {@code upstream_rq_retry_success}.
     */
    private void retryOnStatus(Exchange ex, ServerConnection conn, HttpResponse response) throws IOException {
        if (!retriable(ex) || ex.forwarding != null) {
            // No retry can follow: the retry before, if any, is over with this head.
            releaseRetry(ex);
            return;
        }
        int code = conn.responseStatus(response);
        Retries.Decision decision = ex.retries.decide(code);
        if (decision == Retries.Decision.NO && ex.retries.retried() > 0) {
            requestStats(ex, conn).rqRetrySuccess.inc();
        }
        if (retrying(ex, requestStats(ex, conn), decision, "status " + code)) {
            // The attempt's status, for its stats and its trace; the next attempt's replaces it.
            ex.flow.upstreamStatus(code);
            // (Its body is not read: the connection goes, a stream is reset.)
            ex.channel.serverConnectionDone(conn);
            // (Still in the exchange as it closes: the client's teardown never pools it meanwhile.)
            conn.close();
            throw new RetryAttempt("status_" + code);
        }
    }

    /**
     * Reads {@code conn}'s response head, whose first byte {@link #awaitPerTry} waited for, within
     * what is left of the attempt's per-try timeout.
     *
     * @throws PerTryTimeout if it runs out first
     */
    private HttpResponse readPerTry(Exchange ex, ServerConnection conn) throws IOException {
        try {
            return conn.readResponseBy(ex.live.limits, ex.perTryDeadline);
        } catch (ByteReader.ResponseDeadlineException e) {
            // (Any other timeout is the connection's own read timeout, shorter than what was left: the idle timeout.)
            throw new PerTryTimeout(ex.retries == null ? 0 : ex.retries.perTryTimeoutNanos() / 1_000_000);
        }
    }

    /**
     * Waits for {@code conn}'s response head until the attempt's per-try timeout.
     *
     * @throws PerTryTimeout if it runs out first
     */
    private static void awaitPerTry(Exchange ex, ServerConnection conn) throws IOException {
        awaitPerTry(ex.perTryDeadline, ex.retries == null ? 0 : ex.retries.perTryTimeoutNanos() / 1_000_000, conn);
    }

    /**
     * Waits for {@code conn}'s response head until {@code deadline}, the attempt's per-try
     * timeout of {@code perTryMillis}.
     */
    static void awaitPerTry(long deadline, long perTryMillis, ServerConnection conn) throws IOException {
        while (true) {
            long left = deadline - System.nanoTime();
            // (Rounded up, without overflowing for a per-try timeout of centuries.)
            long millis = left <= 0 ? 0 : TimeUnit.NANOSECONDS.toMillis(left - 1) + 1;
            int wait = (int) Math.min(Integer.MAX_VALUE, millis);
            // Which deadline bounds the wait: the connection's own read timeout (the idle timeout) when
            // it is the shorter, else the per-try timeout.
            int own = conn.readTimeoutMillis();
            // (Against the wait uncapped: a read timeout of the int cap itself still ends it.)
            boolean idleBound = millis > 0 && own > 0 && own < millis;
            if (millis > 0 && conn.awaitResponse(wait)) return;
            if (idleBound) throw new SocketTimeoutException("no response from the server");
            // (A wait the int cap ended, short of the deadline: the per-try timeout has not run out.)
            if (millis > Integer.MAX_VALUE) continue;
            throw new PerTryTimeout(perTryMillis);
        }
    }

    /**
     * Waits before {@code ex}'s next attempt as the retry policy's backoff says, at most what is
     * left of its budget, while watching for the client to leave. A new attempt starts afresh:
     * without the status of the one before.
     *
     * @throws ClientFailure if the client disconnected meanwhile
     */
    private void awaitRetry(Exchange ex, String hostAndPort) throws IOException {
        ex.flow.upstreamStatus(0);
        long wait = ex.retries.nextWaitNanos(server.backoffRandom, backoffBudgetNanos(ex, ex.retries.policy().backoff()));
        // (No longer than the exchange's duration limit leaves it: the attempt after would be refused.)
        wait = Math.min(wait, ex.durationLeft());
        if (wait <= 0) return;
        if (LOG.isLoggable(Level.DEBUG)) {
            LOG.log(Level.DEBUG, ex.log + "waiting " + TimeUnit.NANOSECONDS.toMillis(wait) + " ms before retrying "
                    + hostAndPort);
        }
        java.util.function.LongConsumer sleeper = server.backoffSleeper;
        if (sleeper != null) {
            sleeper.accept(wait);
            return;
        }
        awaitUnlessClientLeaves(ex, System.nanoTime() + wait);
    }

    /**
     * Reads a request body the retry policy may have to send again, up to {@code maxBytes}: one
     * that fits becomes the request's ({@link FullHttpRequest}, as {@link #aggregateRequest}
     * makes); a larger one (declared, or found to be as it is read) is streamed as it would have
     * been, the pieces read so far first ({@link Retries#readAhead}), and is never retried.
     * Returns false when the body could not be read: the client left, or sent a malformed body
     * (answered {@code 400}), as {@link #send} would have found out. A read that passed one of the
     * request's deadlines throws, a {@link ClientFailure}, for {@link #handleRequest} to answer.
     */
    private boolean readForReplay(Exchange ex, int maxBytes) throws IOException {
        if (ex.body.declaredLength() > maxBytes) return true;
        HttpRequest request = ex.request;
        if (HttpUtil.is100ContinueExpected(request)) {
            writeToClient(ex.channel, ex.channel::writeContinue);
        }
        request.headers().remove(HttpHeaderNames.EXPECT);
        List<HttpContent> read = new ArrayList<>();
        long size = 0;
        HttpHeaders trailers = null;
        while (true) {
            HttpContent content;
            try {
                content = ex.body.next();
            } catch (IOException e) {
                ex.channel.clientFailing(e);
                // A deadline (request_timeout, stream_idle_timeout, max_stream_duration) is not the
                // client leaving: handleRequest answers it 408 and counts it, as it does when the
                // filters buffer the body.
                if (ex.durationUp() || RequestTimeoutException.in(e) != null || RequestDecodeException.in(e) != null) {
                    throw new ClientFailure(e);
                }
                return clientBodyFailed(ex, new ClientFailure(e));
            }
            if (content == null) break;
            read.add(content);
            size += content.contentLength();
            if (size > maxBytes || !HeldBytes.offer((long) HeldBytes.COPIES * content.contentLength())) {
                LOG.log(Level.DEBUG, ex.log + "request body over " + maxBytes
                        + " bytes, or without room to be held: streamed, never retried");
                // (Held once from here on, by the pieces read, and less with each that goes out.)
                long held = size - content.contentLength();
                HeldBytes.give((HeldBytes.COPIES - 1) * held);
                ex.body = Retries.readAhead(read, ex.body, HeldBytes.currentOrNone(), held);
                return true;
            }
            if (content instanceof LastHttpContent last) {
                trailers = last.trailingHeaders();
            }
        }
        ByteArrayOutputStream buffer = new ByteArrayOutputStream((int) size);
        for (HttpContent piece : read) buffer.write(piece.content(), 0, piece.contentLength());
        DefaultFullHttpRequest full = new DefaultFullHttpRequest(request.protocolVersion(), request.method(),
                request.uri(), request.headers(), buffer.toByteArray());
        frame(full, trailers);
        ex.request = full;
        return true;
    }

    /**
     * Sets the trailers of a request whose body was read in full, and its framing: its length, unless it has
     * trailers or another transfer coding, which an HTTP/1.1 server gets only with chunks.
     */
    private static void frame(FullHttpRequest full, HttpHeaders trailers) {
        if (trailers != null) full.trailingHeaders().set(trailers);
        HttpUtil.setTransferEncodingChunked(full, false);
        if (trailers != null && !trailers.isEmpty() || full.headers().contains(HttpHeaderNames.TRANSFER_ENCODING)) {
            HttpUtil.setTransferEncodingChunked(full, true);
        } else {
            HttpUtil.setContentLength(full, full.content().length);
        }
    }

    /**
     * The client failed while its request body was read before the exchange went on ({@link
     * #readForReplay}): the exchange ends as {@link #send} ends it then, a malformed body (bad
     * chunk framing) answered {@code 400} before the connection closes. Returns false.
     */
    private static boolean clientBodyFailed(Exchange ex, ClientFailure e) {
        LOG.log(Level.DEBUG, ex.log + "client failure reading the request body", e);
        clientFailed(ex, e);
        if (e.getCause() instanceof HttpParseException bad) {
            ex.channel.reject(bad.status());
        } else {
            ex.channel.close();
        }
        return false;
    }

    /** Ends the trace's attempt in progress on a failed connection, if it has one. */
    private static void traceAttemptEnded(Exchange ex, String errorType) {
        if (!ex.attemptTraced) return;
        ex.attemptTraced = false;
        ex.trace.attemptEnded(0, errorType);
    }

    /**
     * Sends the request on {@code conn} and relays the response, as an attempt of the exchange's
     * trace: one that began with the connection, or one on a connection at hand.
     *
     * @throws ServerConnection.NotSent if the connection turned out closed, or poisoned, before anything
     *     was written: the caller closes it and takes another. Mostly found here, before the attempt
     *     begins; found right before the write, the hooks have run and the trace has an attempt.
     */
    private boolean exchange(Exchange ex, ServerConnection conn, boolean retryAllowed) throws IOException {
        if (!retryAllowed || !Retries.idempotent(ex.request.method())) conn.checkStillOpen();
        conn.checkUnasked();
        FlowTrace trace = ex.trace;
        if (trace == FlowTrace.NONE) return send(ex, conn, retryAllowed);
        if (!ex.attemptTraced) {
            try {
                if (ex.tunnelBackend != null) {
                    trace.tunnelAttemptStarted(ex.tunnelBackend, ex.flow.tunnelAgent().orElse(null), upstreamTls(ex, conn));
                } else {
                    trace.attemptStarted(conn.hostAndPort, conn.chainedProxy, upstreamTls(ex, conn));
                }
            } catch (RuntimeException | Error e) {
                // The tracer threw before the request went: the connection, or stream, goes back
                // (a pool's lease is closed, which gives back its place).
                // (A forwarded CONNECT's connection is kept by no one: it is closed.)
                if (conn.perRequestLease || ex.forwarding != null) conn.close();
                else giveBack(conn);
                throw e;
            }
        }
        ex.attemptTraced = false;
        String error = null;
        try {
            return send(ex, conn, retryAllowed);
        } catch (ServerConnection.NotSent e) {
            // (Or closed for the client's side as it was looked at: the caller finds that too.)
            error = ex.cancelled() ? "downstream_disconnect" : e.left ? "settings_changed" : "stale_connection";
            throw e;
        } catch (StaleConnection e) {
            error = e.getCause() instanceof Misdirected ? "misdirected_request" : "stale_connection";
            throw e;
        } catch (RetryAttempt e) {
            error = e.error;
            throw e;
        } catch (ClientFailure e) {
            error = "downstream_disconnect";
            throw e;
        } catch (IOException | RuntimeException e) {
            error = e.getClass().getSimpleName();
            throw e;
        } finally {
            try {
                trace.attemptEnded(ex.flow.upstreamStatusCode(), error != null ? error : attemptError(ex.flow));
            } catch (RuntimeException | Error t) {
                // (The tracer threw after the attempt failed: the connection the failure left open,
                // a stale one say, which its caller would have closed, closes here.)
                if (error != null) {
                    if ("stale_connection".equals(error)) conn.closedByServer = true;
                    conn.close();
                }
                throw t;
            }
        }
    }

    /** Why the attempt that answered (or abandoned) the exchange failed, or null. */
    private static String attemptError(ClientFlowContext flow) {
        ProxyFailure failure = flow.failureOrNull();
        if (failure != null) return ClientFlowContext.failureKind(failure);
        if (flow.hasResponseFlag(ResponseFlag.UPSTREAM_REMOTE_RESET)) return "upstream_reset";
        if (flow.hasResponseFlag(ResponseFlag.UPSTREAM_REQUEST_TIMEOUT)) return "server_timeout";
        return null;
    }

    /**
     * Whether the proxy speaks TLS to the server of {@code ex} on {@code conn}: a stream of an HTTP/3
     * connection always does, one of an HTTP/2 connection unless it has prior knowledge over plain
     * TCP (a reverse proxy's {@code h2c://} upstream), and an HTTP/1.1 connection when the
     * exchange's mode is TLS (an {@code https} origin, an intercepted session, a reverse proxy's
     * {@code https://} upstream), whether or not it goes through a chained proxy.
     */
    private static boolean upstreamTls(Exchange ex, ServerConnection conn) {
        return ex.upstreamTls || conn instanceof Http3UpstreamStream
                || conn instanceof Http2UpstreamStream stream && !stream.carrier().priorKnowledge;
    }

    /** The protocol {@code conn} speaks to the server. */
    private static HttpVersion upstreamVersion(ServerConnection conn) {
        return conn instanceof Http2UpstreamStream ? HttpVersion.HTTP_2_0
                : conn instanceof Http3UpstreamStream ? HttpVersion.HTTP_3_0 : HttpVersion.HTTP_1_1;
    }

    /** Puts the exchange's trace context on a request head about to be written upstream. */
    private void traceUpstream(Exchange ex, HttpHeaders headers) {
        if (ex.trace != FlowTrace.NONE) ex.trace.injectUpstream(headers, ex.live.stripsTracingHeaders);
    }

    /** Puts on {@code request} what {@code conn}'s chained proxy is to get: its credentials, and its own changes. */
    private static void changeForChainedProxy(HttpRequest request, ServerConnection conn) {
        if (!conn.nextHopIsOrigin()) addUpstreamProxyAuthorization(request.headers(), conn.chainedProxy);
        conn.chainedProxy.filterRequest(request);
    }

    /**
     * Whether the request, once written to {@code conn}, may go again by itself after {@code e}. An
     * HTTP/1.1 server that closes says nothing of what it did with the request, and a write that failed
     * may have sent some of it: only an idempotent one goes again (RFC 9110 section 9.2.2), and none
     * after a {@code 103}, say. A multiplexed connection's server says what it did not process. None
     * goes again after its duration limit, whose timer closed the connection, nor once its client's
     * stream ended, which closed it too.
     */
    private static boolean resendable(Exchange ex, ServerConnection conn, IOException e) {
        return conn.retryable(e) && !ex.durationUp() && !ex.cancelled()
                && (conn.multiplexed() || ex.wroteIdempotent && !ex.hintRelayed);
    }

    /** Sends the request on {@code conn} and relays the response. */
    private boolean send(Exchange ex, ServerConnection conn, boolean retryAllowed) throws IOException {
        HttpRequest request = ex.request;
        HttpFilters filters = ex.filters;
        ChainedProxy chainedProxy = conn.chainedProxy;
        // (A CONNECT forwarded to a proxy has no body: its stream's DATA are the tunnel's, later.)
        boolean connect = ProxyUtils.isCONNECT(request);
        boolean streamingBody = !(request instanceof FullHttpRequest) && ex.body.hasBody() && !connect;
        // (Already so for a connection a client keeps: its exchange claimed it, under its lock. A
        // stream, a forwarded CONNECT's connection or one made for this exchange is no client's,
        // and only this exchange has it: no teardown reads the flag before the exchange ends.)
        conn.exchangeHasIt(true);
        ProxyStats.ClusterStats cluster = requestStats(ex, conn);
        cluster.requestStarted();
        long sentAt = cluster.enabled ? ClientFlowContext.now() : 0;
        RequestPump pump = null;
        // The final response head has been read: from here on, nothing is retried.
        boolean headRead = false;
        // Counted as sent; or known not to be, with nothing to count.
        boolean counted = false;
        boolean notSent = false;
        // (Until it is written, nothing was sent that a retry could repeat.)
        ex.wroteRetriable = true;
        ex.turns = null;
        try {
            // (Recording it, like the chained proxy's hooks, may throw: in here, the connection,
            // or stream, is closed then.)
            recordUpstream(ex, conn);
            if (chainedProxy != null) {
                ex.hopChanges = new HopChanges();
                ex.hopChanges.make(request, () -> changeForChainedProxy(request, conn));
            }
            // The transport may close it if the client cancels the exchange (an HTTP/2 reset).
            ex.channel.serverConnectionInUse(conn);
            if (!ex.durationUpstream(conn)) {
                notSent = true;
                throw new ServerFailure("max_stream_duration reached", new SocketTimeoutException("max_stream_duration"));
            }
            filters.proxyToServerRequestSending();
            if (ex.trace != FlowTrace.NONE) ex.trace.upstreamRequest(upstreamTls(ex, conn), upstreamVersion(conn));
            Runnable finish = () -> {
                stripRequestHeaders(ex.live, request.headers());
                traceUpstream(ex, request.headers());
                if (request instanceof FullHttpRequest full) trailersToServer(ex, full.trailingHeaders());
                HttpCodec.frame(request, !conn.multiplexed());
            };
            if (ex.hopChanges != null) ex.hopChanges.make(request, finish);
            else finish.run();
            // (Asked before the head is written: a connection that does not take it removes it.)
            boolean expectsContinue = HttpUtil.is100ContinueExpected(request);
            HttpResponse response = null;
            boolean whole = !connect && request instanceof FullHttpRequest full && full.content().length > 0;
            try (RateLimiter.Bound bound = boundByLimit(ex)) {
                // (Most have no body, and so no limit.)
                if (whole) BoundedOutput.limit(conn.readTimeoutMillis()).run(() -> writeRequestHead(ex, conn, request, streamingBody, retryAllowed));
                else writeRequestHead(ex, conn, request, streamingBody, retryAllowed);
            } catch (ServerConnection.NotSent e) {
                notSent = true;
                throw e;
            } catch (IOException e) {
                if (whole && BoundedOutput.stalled(e)) {
                    response = answerBeforeStall(ex, conn, e, false);
                    ex.serverStalled = true;
                } else if (retryAllowed && resendable(ex, conn, e)) {
                    throw new StaleConnection(e);
                } else {
                    throw new ServerFailure("write to server failed", e);
                }
            }
            counted = true;
            cluster.requestSent();
            if (!conn.used && !conn.multiplexed()) cluster.cxHttp1.inc();
            conn.used = true;
            // (With a response by now, the server stopped reading before all of it was sent.)
            if (response == null) {
                if (!streamingBody) ex.flow.mark(ClientFlowContext.REQUEST_SENT);
                server.trackers.fire(t -> t.requestSentToServer(conn.flowContext, request));
            }

            boolean continueSent = false;
            if (streamingBody) {
                HttpResponse early = null;
                if (expectsContinue) {
                    // Let the server decide whether it wants the body before reading it from the
                    // client, which is waiting for a 100 (Continue). Servers that ignore Expect
                    // never answer, so after a short wait the proxy continues on their behalf.
                    // (No body has been read yet: a 421 on a coalesced stream may go again.)
                    early = conn.takesExpect() && awaitServerData(conn, CONTINUE_TIMEOUT_MS)
                            ? readResponseHead(ex, conn, true, retryAllowed, true, null, false) : null;
                    if (early == null || early.status().code() == 100) {
                        writeToClient(ex.channel, ex.channel::writeContinue);
                        continueSent = true;
                        early = null;
                    }
                }
                if (early != null) {
                    response = early;
                    ex.bodyAbandoned = true;
                } else if (fullDuplex(ex, conn)) {
                    // For HTTP/1.1 upstreams, drain up to 16 KiB of already-buffered body bytes
                    // synchronously (non-blocking) first: catches malformed framing in the first
                    // packet before reading a response, and avoids spawning a pump thread for
                    // small single-packet POSTs. Skip for multiplexed upstreams (H2/H3) so a zero
                    // flow-control window never blocks the exchange thread before reading an early
                    // response.
                    boolean finished = false;
                    if (!conn.multiplexed()) {
                        try (RateLimiter.Bound bound = boundByLimit(ex)) {
                            finished = BoundedOutput.limit(conn.readTimeoutMillis()).call(() -> drainBufferedRequestBody(ex, conn));
                        } catch (ServerWriteFailure e) {
                            LOG.log(Level.DEBUG, ex.log + "server stopped reading the request body", e);
                            early = BoundedOutput.stalled(e) ? answerBeforeStall(ex, conn, e.getCause(), continueSent)
                                    : readResponseHead(ex, conn, false, retryAllowed && ex.bodyReplayable(), false,
                                            null, continueSent);
                            response = early;
                            ex.bodyAbandoned = true;
                        }
                    }
                    if (response == null && !finished) {
                        // Request and response bodies stream concurrently on HTTP/1.1 and HTTP/2/3.
                        pump = new RequestPump(ex, conn);
                        ex.pump = pump;
                    }
                } else {
                    try (RateLimiter.Bound bound = boundByLimit(ex)) {
                        BoundedOutput.limit(conn.readTimeoutMillis()).run(() -> pumpRequestBody(ex, conn));
                        ex.flow.mark(ClientFlowContext.REQUEST_SENT);
                    } catch (ServerWriteFailure e) {
                        // The server may have answered early (e.g. 413) and stopped reading.
                        LOG.log(Level.DEBUG, ex.log + "server stopped reading the request body", e);
                        // (Unprocessed, it may go again when the relay kept its body: ReplayableBody.)
                        early = BoundedOutput.stalled(e) ? answerBeforeStall(ex, conn, e.getCause(), continueSent)
                                : readResponseHead(ex, conn, false, retryAllowed && ex.bodyReplayable(), false,
                                        null, continueSent);
                        response = early;
                        ex.bodyAbandoned = true;
                    }
                }
            }
            if (!streamingBody && !connect && !(request instanceof FullHttpRequest)
                    && observes(filters, OBSERVES_REQUEST_CONTENT)) {
                // Filters see every streamed request end with a LastHttpContent, even without a body.
                HttpContent end = LastHttpContent.empty();
                filters.clientToProxyRequest(end);
                filters.proxyToServerRequest(end);
            }
            if (response == null) {
                filters.proxyToServerRequestSent();
                boolean again = retryAllowed && ex.bodyReplayable();
                // (Only for a request the policy may send again, as it was written.)
                long perTry = ex.retries != null && ex.wroteRetriable ? ex.retries.perTryTimeoutNanos() : 0;
                // (Never 0, which means none.)
                ex.perTryDeadline = perTry > 0 ? (System.nanoTime() + perTry) | 1 : 0;
                try {
                    response = readResponseHead(ex, conn, false, again, again, pump, continueSent);
                } catch (StaleConnection e) {
                    // A body still being relayed goes again only once its relay has ended with all of it kept.
                    if (pump != null && !pump.endedReplayable()) {
                        throw new ServerFailure("read from server failed", e.getCause());
                    }
                    throw e;
                } finally {
                    ex.perTryDeadline = 0;
                }
            }
            headRead = true;
            int answered = conn.responseStatus(response);
            // (Its error for a request that did not come is no failure of the server's.)
            if (answered < 500 || !overdue(ex)) responseResult(ex, conn, answered);
            if (ex.retries != null && (pump == null || pump.endedReplayable())) {
                retryOnStatus(ex, conn, response);
            }
            return relayResponse(ex, conn, response);
        } catch (ServerTimeout e) {
            serverFailing(ex);
            if (ex.durationUp()) return durationReached(ex, conn);
            if (pump != null && pump.clientFailed()) return clientLeft(ex, conn, pump);
            if (clientGone(ex)) {
                // Its client left, or the proxy closed the client connection, before: nobody waited any more.
                conn.close();
                throw goneFailure();
            }
            boolean idled = e.getCause() instanceof Http3UpstreamConnection.Idled;
            if (idled && clientPaused(ex)) {
                conn.close();
                return requestTimedOut(ex, RequestTimeoutException.streamIdle("the client left its request unfinished"));
            }
            // (Outlier detection counts a timeout as a 504.)
            if (!headRead && !(idled && overdue(ex))) failedResult(ex, conn, 504);
            if (e.getCause() instanceof PerTryTimeout perTry) {
                cluster.rqPerTryTimeout.inc();
                if (!headRead && retriable(ex) && retrying(ex, cluster,
                        ex.retries.decide(Retries.Failure.PER_TRY_TIMEOUT), "per-try timeout")) {
                    conn.close();
                    reportServerFailure(conn.flowContext, perTry);
                    throw new RetryAttempt("per_try_timeout");
                }
            }
            cluster.rqTimeout.inc();
            // (Closed before the hook: one that throws leaves no connection, or stream, open.)
            conn.close();
            filters.serverToProxyResponseTimedOut();
            IOException cause = (IOException) e.getCause();
            reportServerFailure(conn.flowContext, cause);
            if (ex.responseStarted) {
                ex.flow.addResponseFlag(ResponseFlag.UPSTREAM_REQUEST_TIMEOUT);
                ex.flow.setResponseCodeDetails("upstream_response_timeout");
                abortClient(ex);
                return false;
            }
            return respondFailure(ex, new ProxyFailure.ServerTimeout(conn.hostAndPort, cause), false);
        } catch (ServerFailure e) {
            if (ex.durationUp()) return durationReached(ex, conn);
            if (pump != null && pump.clientFailed()) return clientLeft(ex, conn, pump);
            IOException reason = e.reason();
            if (ex.cancelled()) {
                // The client reset its stream, or the proxy ended it for the client's side, which closed the
                // server's: no failure of the server's, to retry or count, and no result for outlier detection.
                conn.close();
                throw new ClientFailure(reason);
            }
            if (closedByProxy()) {
                // The client connection was closed, for the client's leaving or as the proxy stops, and the
                // server's with it.
                conn.close();
                throw goneFailure();
            }
            if (pump != null && reason instanceof SocketTimeoutException timeout && (pump.clientSilentFor(conn.readTimeoutMillis())
                    || reason instanceof Http3UpstreamConnection.Idled && clientPaused(ex))) {
                // Both are silent amid the response: what the proxy waits for first is the rest of the request.
                pump.clientStalled(timeout);
                return clientLeft(ex, conn, pump);
            }
            LOG.log(Level.DEBUG, ex.log + "server failure on " + conn, e);
            // (Outlier detection counts a reset before the response head as a 503, unless the
            // proxy caused it: it closed this client connection, at its drain_timeout say, and
            // with it the server connections it owns, or the drain timeout of the retired
            // connection to the server cut the stream. Nor is it one of a server that gives up on
            // a request that has been unfinished for long.)
            boolean judged = HookFailures.causedBy(reason);
            if (!headRead && !closedByProxy() && !UpstreamConnectionLimits.drainCut(reason) && !judged
                    && (reason instanceof HttpParseException || !overdue(ex))) {
                failedResult(ex, conn, 503);
            }
            if (ex.responseStarted || ClientFlowContext.serverClosedEarly(reason)) {
                cluster.rqRxReset.inc();
                conn.closedByServer = true;
            }
            conn.close();
            reportServerFailure(conn.flowContext, reason);
            if (!headRead && retriable(ex) && !closedByProxy() && !judged) {
                boolean refused = reason instanceof Http2UpstreamConnection.Unprocessed
                        || reason instanceof Http3UpstreamConnection.Unprocessed;
                Retries.Failure failure = refused ? Retries.Failure.REFUSED_STREAM : Retries.Failure.RESET;
                if (retrying(ex, cluster, ex.retries.decide(failure), refused ? "refused stream" : "reset")) {
                    throw new RetryAttempt(refused ? "refused_stream" : "upstream_reset");
                }
            }
            if (ex.responseStarted) {
                ex.flow.addResponseFlag(ResponseFlag.UPSTREAM_REMOTE_RESET);
                ex.flow.setResponseCodeDetails("upstream_reset_after_response_started");
                abortClient(ex);
                return false;
            }
            return respondFailure(ex, new ProxyFailure.BadServerResponse(conn.hostAndPort, reason), false);
        } catch (RuntimeException | Error e) {
            // A bug, in a filter or the proxy: the server connection's state is unknown (unless
            // its response had been read and it was released). The client connection is closed
            // (and the error logged) by run().
            if (ex.releasedServer != conn) {
                conn.close();
                reportServerFailure(conn.flowContext, e);
            }
            throw e;
        } catch (ClientFailure e) {
            LOG.log(Level.DEBUG, ex.log + "client failure", e);
            if (ex.durationUp()) return durationReached(ex, conn);
            RequestTimeoutException timeout = RequestTimeoutException.in(e);
            if (timeout != null) {
                if (ex.releasedServer != conn) conn.close();
                return requestTimedOut(ex, timeout);
            }
            RequestDecodeException malformed = RequestDecodeException.in(e);
            if (malformed != null) {
                if (ex.releasedServer != conn) conn.close();
                return bodyNotDecoded(ex, malformed);
            }
            clientFailed(ex, e);
            if (ex.releasedServer != conn) conn.close();
            if (HeaderNameRules.refused(ex.body)) return refuseTrailers(ex);
            if (e.getCause() instanceof HttpParseException bad && !ex.responseStarted) {
                // A malformed request body (bad chunk framing): tell the client before closing.
                ex.channel.reject(bad.status());
                return false;
            }
            abortClient(ex);
            return false;
        } finally {
            if (pump != null) {
                pump.stop();
                ex.pump = null;
            }
            if (notSent) {
                cluster.requestNotSent();
            } else {
                if (!counted) cluster.requestSent();
                cluster.requestEnded(ex.flow.upstreamStatusCode(), sentAt == 0 ? -1 : ClientFlowContext.now() - sentAt);
            }
        }
    }

    /**
     * Whether the request body may be relayed while the response comes back, on a thread of its
     * own: whenever no filter or chained proxy sees the body's pieces (so filters are never called
     * from two threads at once) and the request is not an {@code Upgrade} (which must finish any
     * body before switching protocols). {@code Expect: 100-continue} is resolved before starting
     * the pump.
     */
    private static boolean fullDuplex(Exchange ex, ServerConnection conn) {
        return !ex.request.headers().contains(HttpHeaderNames.UPGRADE)
                && !observes(ex.filters, OBSERVES_REQUEST_CONTENT)
                && (conn.chainedProxy == null || !FILTERS_REQUEST_CONTENT.get(conn.chainedProxy.getClass()));
    }

    /**
     * The client went away while its request body was being relayed, or sent it too slowly (a
     * request deadline, {@link #requestTimedOut}): the exchange ends.
     */
    private boolean clientLeft(Exchange ex, ServerConnection conn, RequestPump pump) {
        LOG.log(Level.DEBUG, ex.log + "client failure while relaying the request body", pump.failure);
        RequestTimeoutException timeout = RequestTimeoutException.in(pump.failure);
        if (timeout != null) {
            conn.close();
            return requestTimedOut(ex, timeout);
        }
        RequestDecodeException malformed = RequestDecodeException.in(pump.failure);
        if (malformed != null) {
            conn.close();
            return bodyNotDecoded(ex, malformed);
        }
        clientFailed(ex, pump.failure);
        conn.close();
        if (HeaderNameRules.refused(ex.body)) return refuseTrailers(ex);
        if (pump.failure.getCause() instanceof HttpParseException bad && !ex.responseStarted) {
            // A malformed request body (bad chunk framing): tell the client before closing.
            ex.channel.reject(bad.status());
            return false;
        }
        abortClient(ex);
        return false;
    }

    /**
     * Ends an exchange whose request trailers {@link HeaderNameRules} refused (the flow has its
     * flag and details, and the trailers never went on): {@code 400} if the response has not
     * begun, as Envoy's codecs answer, else the stream or connection is reset. The client
     * connection does not stay open.
     */
    private boolean refuseTrailers(Exchange ex) {
        if (ex.responseStarted) {
            ex.channel.close();
            return false;
        }
        sent(ex, new DefaultHttpResponse(HttpVersion.HTTP_1_1, HttpResponseStatus.BAD_REQUEST), ResponseSource.PROXY);
        ex.channel.reject(HttpResponseStatus.BAD_REQUEST);
        return false;
    }

    /**
     * Relays a request body to the server on a virtual thread of its own, while the exchange's
     * thread relays the response ({@link #fullDuplex}). A client that fails stops the server stream
     * too; a server that stops reading only ends the relay, and its response decides the rest.
     */
    private final class RequestPump {
        /** How long {@link #endedReplayable()} or {@link #finishIfSent()} waits for a finishing pump. */
        private static final long REPLAY_WAIT_NANOS = TimeUnit.MILLISECONDS.toNanos(100);
        private final Exchange ex;
        private final ServerConnection conn;
        private final Thread thread;
        volatile IOException failure;
        /** Set once {@code ex.body} reached its end on the client side, before final flush/writeEnd. */
        volatile boolean bodyRead;
        /** Set once {@code conn.writeEnd} finished cleanly. */
        volatile boolean sent;
        /** Set when the exchange stops relaying the upload (e.g. early response or closing). */
        volatile boolean abandoned;
        private final UploadTurns turns;
        private volatile boolean done;
        /** When the exchange's limit is up ({@link #limitAt}), taken before a response can start. */
        private final long limitNanos;
        /** What the exchange holds of bodies, for this thread to take from too. */
        private final HeldBytes.Share held;

        RequestPump(Exchange ex, ServerConnection conn) {
            this.ex = ex;
            this.conn = conn;
            this.limitNanos = limitAt(ex);
            this.turns = new UploadTurns(ex.headSent, System.nanoTime());
            ex.turns = turns;
            this.held = HeldBytes.currentOrNone();
            this.thread = Thread.ofVirtual().name(server.name + "-request-body-" + id).start(this::run);
        }

        private void run() {
            Runnable hook = pumpStarted;
            if (Tls.TEST_HOOKS && hook != null) hook.run();
            try (RateLimiter.Bound bound = boundUntil(limitNanos)) {
                if (HeldBytes.serving(held).call(() -> relayRequestBody(ex, conn, this))) {
                    sent = true;
                    ex.flow.mark(ClientFlowContext.REQUEST_SENT);
                }
            } catch (ServerWriteFailure e) {
                if (!abandoned) {
                    LOG.log(Level.DEBUG, ex.log + "server stopped reading the request body: " + e.getCause());
                    failure = e;
                }
            } catch (IOException e) {
                if (!abandoned) {
                    failure = e;
                    conn.close();
                }
            } catch (RuntimeException e) {
                if (!abandoned) {
                    LOG.log(Level.WARNING, ex.log + "unexpected error relaying the request body", e);
                    failure = new IOException(e);
                    conn.close();
                }
            } finally {
                done = true;
            }
        }

        boolean isDone() {
            return done;
        }

        boolean clientFailed() {
            return failure instanceof ClientFailure;
        }

        /** Stops forwarding further request chunks to {@code conn} without closing {@code conn} yet. */
        void abandonUpload() {
            abandoned = true;
        }

        /** Whether the proxy has waited for the client to go on with its request for {@code millis} (0 for no limit). */
        boolean clientSilentFor(int millis) {
            UploadTurns.Turn t = turns.now();
            return millis > 0 && t.client() && !done && !abandoned
                    && t.lasted(System.nanoTime()) >= TimeUnit.MILLISECONDS.toNanos(millis);
        }

        /** Holds the client's reads to have timed out, though they have no limit: {@code e} ended the wait for the server. */
        <E extends IOException> E clientStalled(E e) {
            failure = new ClientFailure(RequestTimeoutException.streamIdle("the client left its request unfinished"));
            return e;
        }

        /**
         * Returns true if the request body was completely read and written to {@code conn} with no
         * error. When the client body already reached its end ({@link #bodyRead}), briefly joins
         * the pump so keep-alive HTTP/1 connections are reused cleanly and {@code REQUEST_SENT} is
         * recorded before {@code completed()}.
         */
        boolean finishIfSent() {
            if (done) return sent && failure == null && !abandoned;
            if (!bodyRead) return false;
            long deadline = System.nanoTime() + REPLAY_WAIT_NANOS;
            while (!done) {
                long left = deadline - System.nanoTime();
                if (left <= 0) return false;
                try {
                    thread.join(java.time.Duration.ofNanos(Math.min(left, 1_000_000L)));
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    return false;
                }
            }
            return sent && failure == null && !abandoned;
        }

        /**
         * Whether the relay has ended (or ends, the server having left the stream unprocessed: its
         * writes fail at once) with the request body still {@linkplain Exchange#bodyReplayable()
         * replayable}, so it may go again. A relay that waits for more of the body from the client
         * for {@link #REPLAY_WAIT_NANOS} is not waited for further.
         */
        boolean endedReplayable() {
            if (!ex.bodyReplayable()) return false;
            long waitingSince = 0;
            while (!done) {
                if (!ex.bodyReplayable()) return false;
                if (ex.body instanceof ReplayableBody kept && kept.reading()) {
                    long now = System.nanoTime();
                    if (waitingSince == 0) {
                        waitingSince = now;
                    } else if (now - waitingSince >= REPLAY_WAIT_NANOS) {
                        return false;
                    }
                } else {
                    waitingSince = 0;
                }
                try {
                    thread.join(java.time.Duration.ofMillis(1));
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    return false;
                }
            }
            return !clientFailed() && ex.bodyReplayable();
        }

        /**
         * Ends an HTTP/1.1 exchange whose response finished while the client upload was still
         * active, using RFC 9112 section 9.6 lingering close without concurrent reads on the
         * client socket: flushes and shuts down output first, waits up to the linger deadline for
         * the pump to unblock on client EOF or further bytes, then drains any remaining client
         * bytes and closes the connection.
         */
        void stopLingering(Http1ClientChannel h1) {
            abandoned = true;
            conn.close();
            long deadline = h1.beginLingeringClose();
            while (!done) {
                long left = deadline - System.nanoTime();
                if (left <= 0) {
                    h1.abortSocket();
                    break;
                }
                try {
                    thread.join(java.time.Duration.ofNanos(Math.min(left, 5_000_000L)));
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    h1.abortSocket();
                    break;
                }
            }
            try {
                thread.join();
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            if (!h1.isSocketClosed()) {
                h1.finishLingeringClose(deadline);
            } else {
                h1.close();
            }
        }

        /**
         * The exchange is over: a body still being relayed is abandoned (the server stream and
         * the client's are reset), and the relay's thread is waited for.
         */
        void stop() {
            abandoned = true;
            if (!done) {
                conn.close();
                if (ex.channel instanceof Http1ClientChannel h1) {
                    h1.abortSocket();
                } else {
                    ex.channel.close();
                }
            }
            Runnable hook = uploadGivenUp;
            if (Tls.TEST_HOOKS && hook != null) hook.run();
            try {
                thread.join();
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }
    }

    /** Whether reads of a client's request end by themselves when it sends nothing (an HTTP/2 or HTTP/3 stream's may not). */
    private static boolean readsLimited(ClientChannel channel) {
        return !(channel instanceof StreamSocket.Stream stream) || stream.readTimeout() > 0;
    }

    /** Whether an end of the server's now is put down to {@code ex}'s client, whose request is overdue ({@link UploadTurns#overdue}). */
    private static boolean overdue(Exchange ex) {
        UploadTurns turns = ex.turns;
        return turns != null && turns.overdue(System.nanoTime());
    }

    /** Whether a connection to the server that ended for being idle did so for the pause of {@code ex}'s client. */
    private static boolean clientPaused(Exchange ex) {
        UploadTurns turns = ex.turns;
        return turns != null && turns.paused(System.nanoTime());
    }

    /**
     * How long the server has to answer while its request's body is relayed: its read timeout, which runs only while the
     * proxy waits for it. It does not while the client leaves its request unfinished, whose own limit ends the wait then (a
     * client could have a healthy server ejected otherwise); where that has none, this one does.
     */
    private final class AnswerInTurns implements ByteReader.Turns {
        private final Exchange ex;
        private final RequestPump pump;
        private final int millis;
        /** When the wait began, or the server was heard last. */
        private long heard = System.nanoTime();

        AnswerInTurns(Exchange ex, RequestPump pump, ServerConnection conn) {
            this.ex = ex;
            this.pump = pump;
            this.millis = conn.readTimeoutMillis();
        }

        /** Waits for the response's first byte, or the end of the connection. */
        void await(ServerConnection conn) throws IOException {
            while (!conn.awaitResponse(left())) { }
            heard();
        }

        @Override
        public int left() throws SocketTimeoutException {
            if (millis <= 0) return Integer.MAX_VALUE;
            if (ex.durationUp() || pump.clientFailed()) throw timedOut();
            long now = System.nanoTime();
            // (One look: its turn and the time of it are of the same moment.)
            UploadTurns.Turn t = pump.turns.now();
            if (t.client() && readsLimited(ex.channel)) return millis;
            long left = TimeUnit.MILLISECONDS.toNanos(millis) - Math.min(now - heard, t.lasted(now));
            if (left <= 0) throw t.client() ? pump.clientStalled(timedOut()) : timedOut();
            return (int) TimeUnit.NANOSECONDS.toMillis(left - 1) + 1;
        }

        @Override
        public void heard() {
            heard = System.nanoTime();
        }

        private SocketTimeoutException timedOut() {
            return new SocketTimeoutException("no response from the server for " + millis + " ms");
        }
    }

    /** Run by a {@link RequestPump} before it first reads the client, with {@link Tls#TEST_HOOKS}. */
    static volatile Runnable pumpStarted;

    private void pumpRequestBody(Exchange ex, ServerConnection conn) throws IOException {
        UploadTurns turns = new UploadTurns(ex.headSent, System.nanoTime());
        ex.turns = turns;
        if (!observes(ex.filters, OBSERVES_REQUEST_CONTENT)
                && (conn.chainedProxy == null || !FILTERS_REQUEST_CONTENT.get(conn.chainedProxy.getClass()))) {
            relayRequestBody(ex, conn);
            return;
        }
        while (true) {
            HttpContent content;
            try {
                content = ex.body.next();
            } catch (IOException e) {
                ex.channel.clientFailing(e);
                throw new ClientFailure(e);
            }
            if (content == null) {
                turns.whole(System.nanoTime());
                return;
            }
            // (Not a write that the server did not take in time: the connection ended while the client paused.)
            if (!conn.isOpen()) throw new ServerWriteFailure(new IOException("the connection to the server ended"));
            ex.filters.clientToProxyRequest(content);
            ex.filters.proxyToServerRequest(content);
            if (conn.chainedProxy != null) {
                conn.chainedProxy.filterRequest(content);
            }
            try {
                writeContent(ex, conn, content);
            } catch (IOException e) {
                throw new ServerWriteFailure(e);
            }
        }
    }

    /**
     * The response a server gave before it stopped reading the request for the idle timeout ({@code stall}).
     * Without one it timed out: the wait for a response is over with the wait for it to read.
     */
    private HttpResponse answerBeforeStall(Exchange ex, ServerConnection conn, Throwable stall, boolean continueSent)
            throws IOException {
        HttpResponse response = null;
        // (One deadline for all of it: what came is read, interim responses too, but nothing more is waited for.)
        ex.perTryDeadline = (System.nanoTime() + answerBeforeStallNanos) | 1;
        Runnable hook = answerBeforeStallAwaited;
        if (Tls.TEST_HOOKS && hook != null) hook.run();
        try {
            response = readResponseHead(ex, conn, false, false, false, null, continueSent);
        } catch (ServerFailure | ServerTimeout e) {
            // (The stream, or its connection, ended with the wait, or not all of a head had come.)
            LOG.log(Level.DEBUG, ex.log + "no whole response before the server stopped reading", e);
        } finally {
            ex.perTryDeadline = 0;
        }
        // (A tunnel would have no way to the server.)
        if (response == null || response.status().code() == 101) throw new ServerTimeout(stall);
        return response;
    }

    /** How long the response of a server that stopped reading may take to come and be read. (Longer in tests.) */
    static volatile long answerBeforeStallNanos = TimeUnit.MILLISECONDS.toNanos(100);
    /** Run as that time begins, with {@link Tls#TEST_HOOKS}. */
    static volatile Runnable answerBeforeStallAwaited;

    /** Waits up to {@code millis} for the server to send something; false on timeout. */
    private static boolean awaitServerData(ServerConnection conn, int millis) throws IOException {
        try {
            return conn.awaitResponse(millis);
        } catch (IOException e) {
            throw new ServerFailure("read from server failed", e);
        }
    }

    /**
     * Reads the next final response head, forwarding interim (1xx) responses to the client.
     *
     * @param stopAtContinue return a 100 (Continue) instead of forwarding it
     * @param retryAllowed the request may be sent again if the connection turns out stale
     * @param misdirectedRetry the request may be sent again on a connection of its own if a
     *     coalesced HTTP/2 connection answers it {@code 421} (no body has been sent, or the body
     *     can be sent again); otherwise the 421 is relayed
     */
    private HttpResponse readResponseHead(
            Exchange ex, ServerConnection conn, boolean stopAtContinue, boolean retryAllowed,
            boolean misdirectedRetry, RequestPump pump, boolean continueSent)
            throws IOException {
        // Not a CONNECT's: the server may speak first in its tunnel, which must not wait for the watch.
        if (!(ex.channel instanceof Http1ClientChannel h1) || ProxyUtils.isCONNECT(ex.request)) {
            return awaitResponseHead(ex, conn, stopAtContinue, retryAllowed, misdirectedRetry, pump, continueSent);
        }
        // (Its body read is not enough: until the pump is done, it asks the client's stream for the end.)
        awaitingServer(h1, conn, pump);
        HttpResponse response = null;
        IOException failure = null;
        IOException left;
        try {
            response = awaitResponseHead(ex, conn, stopAtContinue, retryAllowed, misdirectedRetry, pump, continueSent);
        } catch (IOException e) {
            failure = e;
        } finally {
            left = h1.serverAnswered();
        }
        // The wait's failure is then the client's doing: neither a retry nor the server's fault.
        if (left != null) throw new ClientFailure(left);
        if (failure != null) throw failure;
        return response;
    }

    /** {@code h1}'s exchange waits for {@code conn}'s server: a client that leaves meanwhile closes {@code conn}. */
    private void awaitingServer(Http1ClientChannel h1, ServerConnection conn, RequestPump pump) {
        h1.awaitingServer(() -> pump == null || pump.isDone(), () -> {
            try {
                if (h1.watch().endedByProxy()) endedUnderneath();
            } finally {
                conn.close();
            }
        });
    }

    /**
     * The body of a response to an HTTP/1 client, each read of which may wait for the server: the client
     * may leave then as while the head is waited for ({@link #readResponseHead}), and nothing else
     * would tell of it. (An HTTP/2 or HTTP/3 client's stream closes the server connection as it ends.)
     */
    private final class WatchedBody implements MessageBody {
        private final MessageBody body;
        private final Http1ClientChannel client;
        private final ServerConnection conn;
        private final RequestPump pump;
        /** The next read finds something without waiting, as {@link #awaitInput} has waited for it. */
        private boolean waited;

        WatchedBody(MessageBody body, Http1ClientChannel client, ServerConnection conn, RequestPump pump) {
            this.body = body;
            this.client = client;
            this.conn = conn;
            this.pump = pump;
        }

        private interface Read<T> {
            T read() throws IOException;
        }

        private <T> T watched(Read<T> read) throws IOException {
            // (A body of known length is handed on as it came. Of a chunked one, a part of a size may be buffered.)
            if (body.isDone() || (body.declaredLength() >= 0 && body.hasBufferedInput())) return read.read();
            awaitingServer(client, conn, pump);
            T result = null;
            IOException failure = null;
            IOException left;
            try {
                result = read.read();
            } catch (IOException e) {
                failure = e;
            } finally {
                left = client.serverAnswered();
            }
            if (left != null) throw new ClientFailure(left);
            if (failure != null) throw failure;
            return result;
        }

        @Override
        public boolean hasBody() {
            return body.hasBody();
        }

        @Override
        public long declaredLength() {
            return body.declaredLength();
        }

        @Override
        public boolean isDone() {
            return body.isDone();
        }

        @Override
        public HttpContent next() throws IOException {
            waited = false;
            return watched(body::next);
        }

        @Override
        public int read(byte[] dst, int off, int len) throws IOException {
            if (!waited) return watched(() -> body.read(dst, off, len));
            waited = false;
            return body.read(dst, off, len);
        }

        @Override
        public void awaitInput() throws IOException {
            waited = watched(() -> {
                body.awaitInput();
                return true;
            });
        }

        @Override
        public HttpHeaders trailers() {
            return body.trailers();
        }

        @Override
        public boolean hasBufferedInput() {
            return body.hasBufferedInput();
        }
    }

    /** {@link ClientChannel#awaitUnlessClientLeaves} for {@code ex}, which also ends as the proxy ends its connection. */
    private void awaitUnlessClientLeaves(Exchange ex, long deadline) throws IOException {
        try {
            ex.channel.awaitUnlessClientLeaves(deadline);
        } catch (ClientFailure e) {
            if (ex.channel instanceof Http1ClientChannel h1 && h1.watch().endedByProxy()) endedUnderneath();
            throw e;
        }
    }

    /** The proxy ended the stream this connection runs in, or that one's connection: this one closes as they did. */
    private void endedUnderneath() {
        StreamSocket.Stream stream = Tls.carrier(http1.socket());
        String drained = stream == null ? null : stream.drained();
        if (drained != null) {
            flowContext.addResponseFlag(ResponseFlag.DURATION_TIMEOUT);
            flowContext.defaultResponseCodeDetails(drained);
        }
        close();
    }

    /**
     * The server sent more interim ({@code 1xx}) responses than {@link InterimResponses} allows, as RFC 9110
     * section 15.2 lets it send any number: each is work and bytes that no other limit holds.
     */
    private static ServerFailure tooManyInterims(Exchange ex, ServerConnection conn) {
        String message = "more than " + InterimResponses.MOST + " interim responses, or than one head's bytes of them";
        LOG.log(Level.DEBUG, ex.log + "refusing the response from " + conn.hostAndPort + ": " + message);
        return new ServerFailure(message, new InvertingProxyExchange.RefusedAnswer("proxy_failure:too_many_interim_responses", message));
    }

    /** {@link #readResponseHead}, whether or not the client leaves meanwhile. */
    private HttpResponse awaitResponseHead(
            Exchange ex, ServerConnection conn, boolean stopAtContinue, boolean retryAllowed,
            boolean misdirectedRetry, RequestPump pump, boolean continueSent)
            throws IOException {
        while (true) {
            HttpResponse response;
            AnswerInTurns inTurns = null;
            // A throttled read's wait counts against the per-try timeout from the first byte waited
            // for: the whole head may arrive in that first read.
            try (RateLimiter.Bound limit = boundByLimit(ex);
                    RateLimiter.Bound bound = ex.perTryDeadline != 0 ? RateLimiter.bound(ex.perTryDeadline) : null) {
                if (ex.perTryDeadline != 0) {
                    awaitPerTry(ex, conn);
                    if (conn.awaitResponseHead()) {
                        ex.flow.markFirst(ClientFlowContext.FIRST_RESPONSE_BYTE);
                    }
                } else if (pump != null) {
                    AnswerInTurns turns = new AnswerInTurns(ex, pump, conn);
                    turns.await(conn);
                    if (conn.awaitResponseHead()) {
                        ex.flow.markFirst(ClientFlowContext.FIRST_RESPONSE_BYTE);
                    }
                    inTurns = turns;
                } else {
                    if (conn.awaitResponseHead()) {
                        ex.flow.markFirst(ClientFlowContext.FIRST_RESPONSE_BYTE);
                    }
                }
                response = ex.perTryDeadline != 0 ? readPerTry(ex, conn)
                        : inTurns != null ? conn.readResponseInTurns(ex.live.limits, inTurns) : conn.readResponse(ex.live.limits);
            } catch (SocketTimeoutException e) {
                throw new ServerTimeout(e);
            } catch (HttpParseException e) {
                throw new ServerFailure("malformed response", e);
            } catch (IOException e) {
                if (retryAllowed && resendable(ex, conn, e)) throw new StaleConnection(e);
                throw new ServerFailure("read from server failed", e);
            }
            if (response == null) {
                IOException eof = new EOFException("server closed connection");
                if (retryAllowed && resendable(ex, conn, eof)) throw new StaleConnection(eof);
                throw new ServerFailure("server closed connection", eof);
            }
            int code = response.status().code();
            if (code == 421 && conn.misdirected() && misdirectedRetry) {
                throw new StaleConnection(new Misdirected(conn.hostAndPort));
            }
            if (code >= 100 && code < 200 && code != 101
                    && !ex.interims.add(response.headers(), conn.maxHeadBytes(ex.live.limits))) {
                throw tooManyInterims(ex, conn);
            }
            if (code == 100 && stopAtContinue) {
                return response;
            }
            if (code == 100 && continueSent) {
                // Already sent 100 Continue to the client (e.g. synthesized on timeout); do not repeat.
                continue;
            }
            if (code >= 100 && code < 200 && code != 101) {
                ex.interimRelayed = true;
                if (code != 100) ex.hintRelayed = true;
                // No retry may follow it, so the retry before, if any, is over (Envoy drops its
                // retry state on a 1xx): its max_retries slot goes back now, not when the body ends.
                releaseRetry(ex);
                interimToClient(ex, response);
                writeToClient(ex.channel, () -> ex.channel.writeInformational(response));
                continue;
            }
            return response;
        }
    }

    /**
     * Makes of an interim ({@code 1xx}) response what the client gets. All that is done to the fields of a final
     * response ({@link #relayResponse}) is done here too: what is taken from one would else reach the client in
     * the other. No filter sees it. So where there are any, only its {@code Link} goes on, which is what a
     * {@code 103} is for: nobody can tell which other field one of them would have removed.
     */
    private void interimToClient(Exchange ex, HttpResponse response) {
        HttpHeaders headers = response.headers();
        applyConnectionTokens(ex.live, response);
        if (ex.filters != NOOP) headers.removeIf(name -> !name.equalsIgnoreCase("Link"));
        if (ex.routed != null) {
            // (A 100 asks for the body and says no more: nothing is added to it.)
            boolean tells = response.status().code() != 100;
            RouteTable.change(headers, ex.routed.responseHeadersToRemove(), tells ? ex.routed.responseHeadersToAdd() : List.of());
        }
        if (!server.transparent) ProxyUtils.stripHopByHopHeaders(headers);
        if (stripsAltSvcH3(ex)) AltSvc.stripHttp3(headers);
    }

    /** Relays a response (head and body) from the server to the client. */
    private boolean relayResponse(Exchange ex, ServerConnection conn, HttpResponse response) throws IOException {
        HttpFilters filters = ex.filters;
        HttpRequest request = ex.request;
        filters.serverToProxyResponseReceiving();
        // The extensions the server agreed to, before filters see (and might change) the answer.
        List<String> serverExtensions = response.status().code() == 101
                ? response.headers().getAllElements(HttpHeaderNames.SEC_WEBSOCKET_EXTENSIONS) : List.of();
        int upstreamStatus = conn.responseStatus(response);
        ex.flow.upstreamStatus(upstreamStatus);
        if (server.http3Origins != null && ex.upstreamTls && !(conn instanceof Http3UpstreamStream)
                && conn.toNamesAddress()) {
            // Before filters or the h3 stripping see it: the server may speak HTTP/3. (What is learned is for all.)
            server.http3Origins.learn(conn.hostAndPort, response.headers());
        }
        // (As a request's: before anything sees the response, or adds to it.)
        applyConnectionTokens(ex.live, response);
        server.trackers.fire(t -> t.responseReceivedFromServer(conn.flowContext, response));
        if (ex.forwarding != null && response.status().code() / 100 == 2) {
            // The intercepted proxy opened the tunnel: forwardConnect takes it from here.
            ex.tunnelOpened = response;
            return false;
        }

        checkSwitch(ex, response);
        if ("websocket".equals(ex.channel.tunnelProtocol()) && !conn.multiplexed()
                && (response.status().code() == 101 || response.status().code() / 100 == 2)
                && !WebSocketHandshake.valid(request, response)) {
            // An RFC 8441 client cannot check the HTTP/1 nonce once the bridge strips it.
            // Nor may an ordinary HTTP response's 2xx be mistaken for CONNECT acceptance.
            throw new ServerFailure("invalid HTTP/1 WebSocket opening handshake",
                    new IOException("origin did not accept the WebSocket upgrade"));
        }

        // RFC 9112 section 6.1: with both, Transfer-Encoding frames the body (Framing drops the
        // Content-Length), but a server that sends both may have framed it by the length: its
        // connection is not reused, whatever follows on it is nobody's response.
        boolean framingConflict = response.headers().contains(HttpHeaderNames.TRANSFER_ENCODING)
                && response.headers().contains(HttpHeaderNames.CONTENT_LENGTH);
        Framing framing;
        try {
            framing = Framing.forResponse(response, request.method());
        } catch (HttpParseException e) {
            throw new ServerFailure("malformed response framing", e);
        }
        // (A stream has an end of its own.)
        ex.flow.responseEndedByConnection(framing.kind() == Framing.Kind.UNTIL_CLOSE && !conn.multiplexed());
        RequestPump pump = ex.pump;
        if (pump != null && response.status().code() >= 300 && !pump.finishIfSent()) {
            // Early 3xx/4xx/5xx mid-upload (RFC 9112 section 9.6 / RFC 9110 section 15): stop
            // forwarding upload bytes, tell an HTTP/1.1 client to close, and do not reuse conn.
            ex.bodyAbandoned = true;
            pump.abandonUpload();
        }
        boolean serverKeepAlive = HttpUtil.isKeepAlive(response)
                && framing.kind() != Framing.Kind.UNTIL_CLOSE && !ex.bodyAbandoned
                && !ex.serverStalled && !framingConflict;
        boolean switching = response.status().code() == 101;
        String upgrade = response.headers().get(HttpHeaderNames.UPGRADE);

        MessageBody body = switching ? null : conn.responseBody(framing, ex.live.limits);
        if (body != null && body.hasBody() && ex.channel instanceof Http1ClientChannel h1) {
            body = new WatchedBody(body, h1, conn, pump);
        }
        // (Ahead of the filters, the cache among them, as the server had sent it so.)
        if (ex.routed != null) {
            RouteTable.change(response.headers(), ex.routed.responseHeadersToRemove(), ex.routed.responseHeadersToAdd());
        }
        HttpObject head = response;
        ArrayDeque<HttpContent> prefetched = new ArrayDeque<>();
        int maxBuffer = ex.live.filtersSource.getMaximumResponseBufferSizeInBytes();
        // What is held of the response counts for its server too, where the client chose it.
        if (server.reverseProxy == null && ex.live.routes == null) HeldBytes.party(conn.hostAndPort);
        if (maxBuffer > 0 && !switching) {
            head = aggregateResponse(ex, response, framing, body, maxBuffer, request.method(), null, false);
            body = null;
        } else if (!switching) {
            int filterBuffer = filters.responseBufferSizeInBytes(response);
            if (filterBuffer > 0) {
                boolean refuse = filters.refusesResponseOverBuffer(response);
                if (refuse && framing.kind() == Framing.Kind.LENGTH && framing.length() > filterBuffer) {
                    throw responseTooLarge(ex, conn, filterBuffer);
                }
                // Buffer on the filter's request; if the body is larger, stream it after all.
                FullHttpResponse full = aggregateResponse(ex, response, framing, body, filterBuffer, request.method(),
                        prefetched, !refuse && filters.streamsResponseWithoutRoom(response));
                if (full == null && refuse) throw responseTooLarge(ex, conn, filterBuffer);
                if (full != null) {
                    head = full;
                    body = null;
                }
            }
        }

        ex.flow.hookSource(head instanceof HttpCache.Answer ? ResponseSource.CACHE : ResponseSource.SERVER);
        HttpObject filtered = heldHook(ex, filters, head, false);
        if (!(filtered instanceof HttpResponse res)) {
            return abort(ex, conn);
        }
        ex.flow.hookSource(source(ResponseSource.SERVER, head, upstreamStatus, res));
        if (filtered instanceof FullHttpMessage && body != null) {
            // The filter replaced a streamed response with a complete one: the client is not to wait for
            // the rest of the original, which may be long, or never end.
            serverKeepAlive = serverKeepAlive && conn.drain(body);
            body = null;
        }

        boolean bodyAllowed = Framing.responseMayHaveBody(res, request.method());
        if (pump != null && !switching && (body == null || !body.hasBody()) && !pump.finishIfSent()) {
            // Entire response is already received (bodyless or aggregated) while the upload is
            // still incomplete: advertise Connection: close and stop forwarding upload bytes.
            ex.bodyAbandoned = true;
            serverKeepAlive = false;
            pump.abandonUpload();
        }
        boolean closeClient = !ex.clientKeepAlive || ex.bodyAbandoned || (!switching && goingAwayAfter(ex));
        // The transport decides how the body is delimited, which may mean closing after it.
        closeClient |= ex.channel.adaptFraming(res, bodyAllowed && !switching && !(res instanceof FullHttpMessage));
        modifyResponseHeadersToReflectProxying(ex.live, res, ex.forwarding != null || ex.proxyForm);
        if (stripsAltSvcH3(ex)) {
            AltSvc.stripHttp3(res.headers());
        }
        String ownAltSvc = server.http3AltSvc;
        if (ownAltSvc != null && !res.headers().contains(AltSvc.NAME) && !(ex.channel instanceof Http3StreamChannel)) {
            // A reverse proxy serving HTTP/3 tells TCP clients where to find it, unless the
            // server's own Alt-Svc is left to say something else.
            res.headers().set(AltSvc.NAME, ownAltSvc);
        }
        if (switching) {
            ex.channel.setUpgrade(res, upgrade);
        } else {
            ex.channel.setKeepAlive(res, !closeClient);
        }

        HttpObject toClient = heldHook(ex, filters, res, true);
        if (!(toClient instanceof HttpResponse hooked)) {
            return abort(ex, conn);
        }
        // (Where the response came from is judged by what the filters gave: a copy below is still theirs.)
        HttpResponse provenance = hooked;
        // The cookie a hash policy made for the request, so that the client's next ones hash alike:
        // after the filters, the last included, so that none of them (the cache) keeps it for other
        // clients; and not when the response sets a cookie of that name itself, the server's being
        // the one the client keeps. On a copy: a filter (the cache among them) may give the response
        // it returns to other clients too.
        HttpResponse acted = tokensApplied(ex.live, hooked);
        HttpResponse finalResponse = ex.hashCookie == null
                || RequestHash.sets(acted.headers().getAll("Set-Cookie"), RequestHash.name(ex.hashCookie)) ? acted
                : withHeaders(acted, acted.headers().copy().add("Set-Cookie", ex.hashCookie));
        if (finalResponse instanceof FullHttpMessage && body != null) {
            // Replaced by a complete response here too: the server's body must not follow it.
            serverKeepAlive = serverKeepAlive && conn.drain(body);
            body = null;
        }
        if (switching && finalResponse.status().code() != 101) {
            // A filter rejected the opening handshake: complete its response and release the
            // origin now, rather than entering a relay that can never become a WebSocket.
            if (!ex.startResponse()) return durationReached(ex, conn);
            boolean rejectionBody = Framing.responseMayHaveBody(finalResponse, request.method());
            writeToClient(ex.channel, () -> ex.channel.writeComplete(finalResponse, rejectionBody));
            countFull(ex, finalResponse, rejectionBody);
            ResponseSource rejectedSource = source(ResponseSource.SERVER, head, upstreamStatus, provenance);
            sent(ex, finalResponse, rejectedSource);
            completed(ex, finalResponse, rejectedSource);
            ex.channel.serverConnectionDone(conn);
            conn.close();
            if (!ex.channel.multiplexed()) closeClientAfterResponse(ex);
            return false;
        }
        boolean webSocket = switching && "websocket".equalsIgnoreCase(upgrade);
        // Parsing buffers each frame before forwarding it, so only do it for filters that listen.
        WebSocketRelay relay = webSocket ? webSocketRelay(ex, serverExtensions, finalResponse) : null;
        if (pump != null && pump.clientFailed()) {
            return clientLeft(ex, conn, pump);
        }
        if (!ex.startResponse()) return durationReached(ex, conn);
        boolean writeBody = Framing.responseMayHaveBody(finalResponse, request.method());
        boolean relayed = body != null && prefetched.isEmpty() && !observes(filters, OBSERVES_RESPONSE_CONTENT);
        // A Content-Length body that is already buffered is read without waiting, and relaying
        // it flushes: the head goes out with it, one write (and one segment) instead of two.
        boolean bodyFollows = relayed && writeBody && !(finalResponse instanceof FullHttpMessage)
                && body.declaredLength() > 0 && body.hasBufferedInput();
        boolean keepAlive = serverKeepAlive;
        if (!switching && (body == null || !body.hasBody())) {
            // Nothing more to read from the server, and the head may end the response.
            releaseBeforeEnd(ex, conn, keepAlive);
        }
        writeToClient(ex.channel, () -> ex.channel.writeHead(finalResponse, writeBody, bodyFollows));
        ResponseSource source = source(ResponseSource.SERVER, head, upstreamStatus, provenance);
        sent(ex, finalResponse, source);

        if (body == null && writeBody) {
            countFull(ex, finalResponse, true);
        }
        if (relayed) {
            relayResponseBody(ex, body, () -> releaseBeforeEnd(ex, conn, keepAlive));
        } else if (body != null) {
            boolean lastWritten = false;
            while (true) {
                HttpContent content;
                try {
                    content = prefetched.isEmpty() ? body.next() : prefetched.poll();
                } catch (ClientFailure e) {
                    throw e;
                } catch (IOException e) {
                    throw new ServerFailure("reading response body failed", e);
                }
                if (content == null) {
                    break;
                }
                int read = content.contentLength();
                HttpObject o = filters.serverToProxyResponse(content);
                if (o != null) {
                    o = filters.proxyToClientResponse(o);
                }
                if (o == null) {
                    return abort(ex, conn);
                }
                if (body.isDone() && prefetched.isEmpty()) {
                    // The server's last piece, which filters let through: before it goes out.
                    releaseBeforeEnd(ex, conn, keepAlive);
                }
                if (o instanceof HttpContent piece && !lastWritten) {
                    writeToClient(ex.channel, () -> ex.channel.writeContent(piece));
                    ex.flow.addBytesSent(piece.contentLength());
                    lastWritten = piece instanceof LastHttpContent;
                    if (piece instanceof LastHttpContent last && !last.trailingHeaders().isEmpty()) {
                        ex.sentTrailers = last.trailingHeaders();
                    }
                }
                if (ex.heldAhead > 0) wentOut(ex, read);
            }
            if (!lastWritten) {
                writeToClient(ex.channel, () -> ex.channel.writeContent(LastHttpContent.empty()));
            }
        }
        boolean uploadComplete = pump == null || pump.finishIfSent();
        filters.serverToProxyResponseReceived();
        completed(ex, finalResponse, source);

        if (switching) {
            if (!uploadComplete) {
                // Never enter raw tunnel relay while a RequestPump is still running on these sockets.
                conn.close();
                closeClientAfterResponse(ex);
                return false;
            }
            relayCounted(ex.channel, ex, conn, relay, null, server.name + "-upgrade-" + id,
                    webSocket ? null : server.stats.tunnel.raw);
            conn.close();
            return false;
        }
        if (!uploadComplete) {
            // Response completed before the request body did (or upload failed): conn cannot be
            // reused, and an HTTP/1.1 client connection has unread request bytes so it must close.
            ex.bodyAbandoned = true;
            serverKeepAlive = false;
            if (!ex.channel.multiplexed()) closeClient = true;
        }
        if (ex.releasedServer == conn) {
            // Already reusable (releaseBeforeEnd), and perhaps another exchange's.
        } else if (conn.multiplexed()) {
            // A stream carries one exchange: it ends here (reset if the request is still being
            // sent), and its connection goes on serving others.
            ex.channel.serverConnectionDone(conn);
            // (A stream is this exchange's alone: no client keeps it, so no claim is undone here.)
            conn.exchangeHasIt(false);
            conn.close();
        } else if (!serverKeepAlive || ex.forwarding != null || !serverConnectionDone(ex, conn)) {
            // (Or the client cancelled the exchange, and its transport closed the connection. A
            // connection that an intercepted proxy refused a tunnel on is kept by no one.)
            conn.close();
        } else {
            reuse(ex, conn);
        }
        if (closeClient) {
            closeClientAfterResponse(ex);
            return false;
        }
        return true;
    }

    /**
     * The server's response on {@code conn} has been read in full: for a multiplexed client (HTTP/2,
     * HTTP/3), makes the connection reusable now, before the client can see the response end. Its
     * next stream may come as soon as it does, on another thread, and must find the connection
     * idle rather than make another. Only a connection the end of {@link #relayResponse} would keep
     * is released here, on the same conditions; anything else is still left to it. An HTTP/1
     * client's next request is read on this thread, after the end of {@code relayResponse}.
     */
    private void releaseBeforeEnd(Exchange ex, ServerConnection conn, boolean serverKeepAlive) {
        if (ex.releasedServer == conn || !ex.channel.multiplexed() || conn.multiplexed() || !serverKeepAlive
                || ex.forwarding != null || (ex.pump != null && !ex.pump.finishIfSent())
                || !serverConnectionDone(ex, conn)) {
            // (A cancelled exchange's connection is closed at the end, where serverConnectionDone
            // answers false again: its transport cancelled it for good.)
            return;
        }
        ex.releasedServer = conn;
        reuse(ex, conn);
    }

    /**
     * The exchange is done with {@code conn} ({@link ClientChannel#serverConnectionDone}). Returns
     * false if the client cancelled the exchange, or its {@code max_stream_duration} timer closed
     * {@code conn}, meanwhile: it must not be reused.
     */
    private static boolean serverConnectionDone(Exchange ex, ServerConnection conn) {
        boolean kept = ex.durationUpstreamDone(conn);
        return ex.channel.serverConnectionDone(conn) && kept;
    }

    /**
     * The exchange is done with {@code conn}, which is reusable: back to whoever keeps it, unless
     * the upstream limits retire it (its requests, or its age), when it is closed instead. Kept, it
     * is closed at its age if it is still idle then ({@link ServerConnection#kept}).
     */
    private void reuse(Exchange ex, ServerConnection conn) {
        if (conn.hasUnsolicitedInput()) {
            // The server sent more than its response: never hand that to the next request.
            LOG.log(Level.WARNING, ex.log + "the server " + conn.hostAndPort
                    + " sent bytes after its response that no request asked for; closing the connection");
            conn.close();
            return;
        }
        conn.exchangeDone();
        // Counted, then retired or idle again, in one step with the client's teardown.
        switch (conn.finish(this, server.upstreamLimits, true)) {
            case CLOSE -> {
                // (Closing it takes it from whoever keeps it, and from the pool's count.)
                conn.close();
                return;
            }
            case NOT_OWNER -> {
                return;
            }
            case KEPT -> { }
        }
        if (conn.perRequestLease) {
            // Forgotten before it is released: from then on another client may be using it. If the
            // client's teardown forgot it first, the teardown gave it back.
            boolean owned = ex.channel.multiplexed() ? streamConnections.remove(conn)
                    : serverConnections.remove(conn.key, conn);
            if (owned) StreamServerConnections.giveUp(conn, this);
        } else if (ex.channel.multiplexed()) {
            streamConnections.release(conn);
        }
    }

    /** The response to the current request has been written in full. */
    private void completed(Exchange ex, HttpResponse response, ResponseSource source) {
        ex.disarmDuration();
        ex.completed = true;
        ex.flow.mark(ClientFlowContext.RESPONSE_COMPLETE);
        server.trackers.fire(t -> t.responseCompleted(ex.flow, response));
        ex.filters.proxyToClientResponseSent(response, source);
    }

    /**
     * Gives up the exchange: the server connection and the client's are in an unknown state, unless
     * the server connection was released with its response read in full (and is perhaps another
     * exchange's now).
     */
    private static boolean abort(Exchange ex, ServerConnection conn) {
        ex.flow.addResponseFlag(ResponseFlag.LOCAL_RESET);
        ex.flow.defaultResponseCodeDetails("filter_aborted");
        if (ex.releasedServer != conn) conn.close();
        abortClient(ex);
        return false;
    }

    @FunctionalInterface
    private interface ClientWrite {
        void run() throws IOException;
    }

    /**
     * Copies a response body straight from the server to the client, without message objects: no
     * filter needs its pieces. {@code read} is run once it has been read in full, before its end goes out.
     */
    private void relayResponseBody(Exchange ex, MessageBody body, Runnable read) throws IOException {
        ClientChannel client = ex.channel;
        ClientFlowContext flow = ex.flow;
        DownstreamConnectionLimits.Permit permit = permit();
        boolean more = false;
        while (true) {
            byte[] buf = null;
            try {
                int n;
                try {
                    body.awaitInput();
                    buf = server.relayBuffers.take(more, permit);
                    n = body.read(buf, 0, buf.length);
                    more = RelayBuffers.more(n);
                } catch (ClientFailure e) {
                    throw e;
                } catch (IOException e) {
                    throw new ServerFailure("reading response body failed", e);
                }
                if (n < 0) break;
                boolean flush = !body.hasBufferedInput();
                byte[] piece = buf;
                writeToClient(ex.channel, () -> {
                    client.writeData(piece, 0, n);
                    if (flush) client.flush();
                });
                flow.addBytesSent(n);
            } finally {
                server.relayBuffers.give(buf, permit);
            }
        }
        HttpHeaders trailers = body.trailers();
        read.run();
        writeToClient(ex.channel, () -> client.writeEnd(trailers));
        if (trailers != null && !trailers.isEmpty()) ex.sentTrailers = trailers;
    }

    /** Writes the head of {@code request}, and the body of one that is whole, if {@code conn} may still have it. */
    private void writeRequestHead(Exchange ex, ServerConnection conn, HttpRequest request, boolean streamingBody, boolean retryAllowed)
            throws IOException {
        ex.wroteIdempotent = Retries.idempotent(request.method());
        ex.wroteRetriable = ex.retries == null || Retries.mayRetry(ex.retries.policy(), request);
        // (Once more: a hook may have changed the method, or taken long.)
        if (!retryAllowed || !ex.wroteIdempotent) conn.checkStillOpen();
        // (Its connection may have taken as long as a reload. From here on the server has the request.)
        LiveSettings now = live();
        // (Turned back a few times at most, whatever comes: no request makes connections without end.)
        if (ex.clusterTarget != null && ex.turnedBack < MOST_FOLLOWED
                && goesElsewhere(ex, now, ex.clusterTarget.endpoint().hostAndPort())) {
            ex.turnedBack++;
            throw new ServerConnection.NotSent(ex.clusterTarget.endpoint().hostAndPort());
        }
        if (group != null) mayGo(now, ex, conn);
        ex.headSent = System.nanoTime();
        conn.writeRequestHead(request, streamingBody, ex.trailersAccepted);
    }

    /** Counts the body of a complete response written to the client. */
    private static void countFull(Exchange ex, HttpResponse response, boolean bodyAllowed) {
        if (bodyAllowed && response instanceof FullHttpMessage full) ex.flow.addBytesSent(StoredResponse.body(full).length);
    }

    /** Copies a request body straight from the client to the server. */
    /**
     * Synchronously drains any request body bytes already buffered in memory (without blocking on
     * the client socket) before spawning a {@link RequestPump}. Returns true if the entire request
     * body was drained and written (including {@code writeEnd} and {@code REQUEST_SENT}).
     */
    private boolean drainBufferedRequestBody(Exchange ex, ServerConnection conn) throws IOException {
        if (!ex.body.hasBufferedInput() && !ex.body.isDone()) return false;
        byte[] buf = server.relayBuffers.take(false, null);
        try {
            int drained = 0;
            boolean eof = false;
            // Cap at 16 KiB so synchronous pre-drain never blocks on an HTTP/2 64 KiB stream window.
            while (ex.body.isDone() || (ex.body.hasBufferedInput() && drained < 16_384)) {
                int max = ex.body.isDone() ? buf.length : Math.min(buf.length, 16_384 - drained);
                int n;
                try {
                    n = ex.body.read(buf, 0, max);
                } catch (IOException e) {
                    ex.channel.clientFailing(e);
                    throw new ClientFailure(e);
                }
                if (n < 0) {
                    eof = true;
                    break;
                }
                drained += n;
                try {
                    conn.writeData(buf, 0, n);
                    if (!ex.body.hasBufferedInput()) conn.flush();
                } catch (IOException e) {
                    throw new ServerWriteFailure(e);
                }
            }
            if (eof) {
                try {
                    writeEnd(ex, conn);
                } catch (IOException e) {
                    throw new ServerWriteFailure(e);
                }
                ex.flow.mark(ClientFlowContext.REQUEST_SENT);
                return true;
            }
            if (drained > 0) {
                try {
                    conn.flush();
                } catch (IOException e) {
                    throw new ServerWriteFailure(e);
                }
            }
            return false;
        } finally {
            server.relayBuffers.give(buf, null);
        }
    }

    private void relayRequestBody(Exchange ex, ServerConnection conn) throws IOException {
        relayRequestBody(ex, conn, (RequestPump) null);
    }

    /** Relays the request body; returns false if {@code pump} was abandoned mid-upload. */
    private boolean relayRequestBody(Exchange ex, ServerConnection conn, RequestPump pump) throws IOException {
        UploadTurns turns = ex.turns;
        DownstreamConnectionLimits.Permit permit = permit();
        boolean more = false;
        while (true) {
            if (pump != null && pump.abandoned) return false;
            byte[] buf = null;
            try {
                int n;
                turns.clients(System.nanoTime());
                try {
                    ex.body.awaitInput();
                    buf = server.relayBuffers.take(more, permit);
                    n = ex.body.read(buf, 0, buf.length);
                    more = RelayBuffers.more(n);
                } catch (IOException e) {
                    Runnable hook = uploadFailed;
                    if (Tls.TEST_HOOKS && pump != null && hook != null) hook.run();
                    ex.channel.clientFailing(e);
                    if (pump != null && pump.abandoned) return false;
                    throw new ClientFailure(e);
                } finally {
                    turns.servers(System.nanoTime());
                }
                if (pump != null && pump.abandoned) return false;
                if (n < 0) break;
                if (pump != null && ex.body.isDone()) {
                    // Mark bodyRead before flushing the final bytes of a fixed-length body so a fast
                    // origin reply sees bodyRead == true immediately.
                    pump.bodyRead = true;
                }
                try {
                    conn.writeData(buf, 0, n);
                    if (!ex.body.hasBufferedInput()) conn.flush();
                    turns.servers(System.nanoTime());
                } catch (IOException e) {
                    if (pump != null && pump.abandoned) return false;
                    throw new ServerWriteFailure(e);
                }
            } finally {
                server.relayBuffers.give(buf, permit);
            }
        }
        if (pump != null) {
            if (pump.abandoned) return false;
            pump.bodyRead = true;
        }
        try {
            writeEnd(ex, conn);
            turns.whole(System.nanoTime());
        } catch (IOException e) {
            if (pump != null && pump.abandoned) return false;
            throw new ServerWriteFailure(e);
        }
        return true;
    }

    /** Closes the client channel after a response, coordinating with any active HTTP/1.1 RequestPump. */
    private static void closeClientAfterResponse(Exchange ex) {
        RequestPump pump = ex.pump;
        if (pump != null && !pump.isDone() && ex.channel instanceof Http1ClientChannel h1) {
            pump.stopLingering(h1);
            return;
        }
        ex.channel.closeAfterResponse();
    }

    /**
     * Aborts the client channel on a mid-exchange error, closing the underlying plain TCP socket
     * first when an HTTP/1.1 {@link RequestPump} is active so TLS 1.2 {@code SSLSocket.close()}
     * does not deadlock waiting for {@code appInput.readLock}.
     */
    private static void abortClient(Exchange ex) {
        if (ex.pump != null && !ex.pump.isDone() && ex.channel instanceof Http1ClientChannel h1) {
            h1.abortSocket();
        } else {
            ex.channel.close();
        }
    }

    private static void writeToClient(ClientChannel client, ClientWrite write) throws ClientFailure {
        try {
            write.run();
        } catch (IOException e) {
            client.clientFailing(e);
            throw new ClientFailure(e);
        }
    }

    // ---------------------------------------------------------------------------------------
    // CONNECT
    // ---------------------------------------------------------------------------------------

    private boolean handleConnect(Exchange ex) throws IOException {
        ex.kind = ex.socks != 0 ? FlowRecord.Kind.SOCKS : FlowRecord.Kind.TUNNEL;
        HttpRequest request = ex.request;
        HostAndPort target;
        try {
            target = HostAndPort.parse(request.uri(), 443);
        } catch (IllegalArgumentException e) {
            if (server.destinations.active() && request.uri().indexOf('@') >= 0) {
                return respondFailure(ex, server.destinations.userInfoFailure(), false);
            }
            return respondFailure(ex, new ProxyFailure.BadRequest("invalid CONNECT target"), false);
        }
        if (mitmHostAndPort != null) {
            // The client takes the session's server for its proxy: an intercepted HTTPS proxy, or
            // an HTTP proxy whose session is plain HTTP.
            return forwardConnect(ex);
        }
        String hostAndPort = target.toString();
        try {
            // The port and the IP literal a client asks for (a SOCKS client's request is a CONNECT too). Not for a
            // connection the proxy made a CONNECT of: the port of transparent TLS is the listener's, the operator's
            // choice, but its host is the client's SNI, so the IP-literal rule applies (RFC 6066 forbids a literal in
            // SNI). Not for a tcp:// reverse proxy, whose target is the operator's, nor a reverse proxy's agent tunnel,
            // whose TCP ports the operator listed (TunnelTcp).
            if (server.reverseProxy == null) {
                server.destinations.checkConnectTarget(hostAndPort, false, !ex.implicit || ex.socks != 0);
            }
            server.destinations.checkDestination(hostAndPort, false);
        } catch (DestinationDeniedException e) {
            return respondFailure(ex, unresolved(hostAndPort, e), false);
        }
        // An HTTP/2 stream's CONNECT is intercepted inside the stream (interceptStream), as an
        // HTTP/1 connection's is.
        boolean mitm;
        try {
            mitm = server.mitmManager != null && mitmHostAndPort == null && server.reverseProxy == null
                    && decidesToIntercept(ex.filters::proxyToServerAllowMitm, ex.flow, ex.log) && mitmManager() != null;
        } catch (Undecided e) {
            return refuseUndecided(ex);
        }
        if (mitm && server.hostRules != null && server.hostRules.ignoredByTarget(hostAndPort)) {
            // Whatever its SNI, the connection is ignored: no need to wait for its ClientHello.
            LOG.log(Level.DEBUG, ex.log + "tunnelling " + hostAndPort + ": an ignored host");
            mitm = false;
        }
        // A SOCKS client has no other way to send plain HTTP through the proxy than its tunnel: its
        // first bytes are looked at even without a MITM manager, and HTTP is served as HTTP (TLS is
        // tunnelled then, as one the MITM manager declines).
        boolean inspect = mitm || (ex.socks != 0 && server.mitmManager == null && server.reverseProxy == null
                && (server.hostRules == null || !server.hostRules.ignoredByTarget(hostAndPort)));
        Mode mode = mitm ? Mode.TLS : Mode.TUNNEL;
        // The session's requests may take streams on an HTTP/2 connection made now.
        ex.offerHttp2 = server.http2Origins != null;
        // TLS with the server waits for the client's ClientHello, whose protocols and name it
        // mirrors, unless it runs before the CONNECT is answered (MitmServerHandshake.EAGER).
        ex.serverHandshake = mitm ? mitmServerHandshake(ex) : null;
        ex.deferServerTls = ex.serverHandshake == MitmServerHandshake.DEFERRED;

        List<ChainedProxy> route = lookupRoute(request, ex);
        if (route == null) {
            return respondFailure(ex, new ProxyFailure.NoRoute(hostAndPort), false);
        }
        routeGiven(ex, route);
        offered(ex, route);
        route = withoutExhausted(ex, route, hostAndPort);
        if (route == null) return exhaustedEverywhere(ex, hostAndPort);
        modifyRequestHeadersToReflectProxying(ex.live, request, false, false);
        // (Settled: the filters that see it now change its target for nobody but the record.)
        ex.goesTo = hostAndPort;
        HttpResponse shortCircuit = ex.filters.proxyToServerRequest(request);
        applyConnectionTokens(ex.live, request);
        if (shortCircuit != null) {
            return respondDirect(ex, shortCircuit, true, ResponseSource.FILTER);
        }

        // (The filters may have held it for long: nothing is connected for a client that left.)
        if (clientGone(ex)) throw new ClientFailure(new IOException("the client left"));

        // An HTTP/2 connection to the server that the session's requests can share makes connecting
        // now unnecessary, as a pooled connection would.
        Http2Origins.Key http2Key = mitm && server.http2Origins != null ? http2Key(ex, mode, hostAndPort, route.getFirst())
                : null;
        SSLSession serverSession = null;
        if (http2Key != null) {
            try {
                serverSession = server.http2Origins.session(http2Key,
                        coalescing(ex, mode, hostAndPort, route.getFirst()),
                        ex.within(Math.max(1000, connectTimeoutMillis(ex))));
            } catch (ClientFailure e) {
                return leftBefore(ex, hostAndPort, e);
            } catch (IOException e) {
                clusterStats(ex, route.getFirst(), hostAndPort).cxPoolOverflow.inc();
                return respondFailure(ex, new ProxyFailure.NoConnectionAvailable(hostAndPort), false);
            }
        }
        // The server's ALPN choice on that shared connection.
        String serverAlpn = serverSession != null ? ClientHello.H2 : null;
        ServerConnection conn = null;
        // (Making a connection for an HTTP/2 key is reported back, so others stop waiting for it.)
        boolean reported = http2Key == null || serverSession != null;
        // (With TLS after the answer, nobody else gets what the limit is on.)
        ex.making = reported || ex.deferServerTls ? null : making(http2Key, route.getFirst(), mode, false);
        try {
            if (serverSession == null) {
                List<ChainedProxy> healthy = healthyRoute(route, hostAndPort);
                if (healthy == null) {
                    madeNone(ex, http2Key);
                    return respondFailure(ex, new ProxyFailure.NoHealthyUpstream(hostAndPort), false);
                }
                List<ChainedProxy> admitted = admitRoute(ex, healthy, hostAndPort, false);
                if (admitted == null) {
                    madeNone(ex, http2Key);
                    return respondFailure(ex, new ProxyFailure.NoConnectionAvailable(hostAndPort), false);
                }
                route = admitted;
                try {
                    try {
                        conn = usesPool(mode) ? lease(hostAndPort, ex, route, mode) : connect(hostAndPort, ex, route, mode);
                    } catch (NotTlsServer e) {
                        // As LittleProxy does (issue #71, e.g. ws:// through CONNECT): the client has not been
                        // answered yet, so it can still get a plain tunnel to the server instead of a 502.
                        LOG.log(Level.DEBUG, ex.log + e.getMessage() + "; tunnelling instead of intercepting");
                        mitm = false;
                        inspect = false;
                        mode = Mode.TUNNEL;
                        ex.serverHandshake = null;
                        conn = connect(hostAndPort, ex, route, mode);
                    } finally {
                        if (conn == null) madeNone(ex, http2Key);
                    }
                } catch (SharedConnectionPool.PoolExhaustedException e) {
                    LOG.log(Level.DEBUG, ex.log + e.getMessage());
                    if (ex.durationUp()) return durationReachedUnsent(ex);
                    clusterStats(ex, route.getFirst(), hostAndPort).cxPoolOverflow.inc();
                    return respondFailure(ex, new ProxyFailure.NoConnectionAvailable(hostAndPort), false);
                } catch (ClientFailure e) {
                    return leftBefore(ex, hostAndPort, e);
                } catch (IOException e) {
                    LOG.log(Level.DEBUG, ex.log + "CONNECT to " + hostAndPort + " failed: " + unwrap(e));
                    // (An open circuit breaker is an answer of its own: no interception without the server.
                    // So is the duration limit.)
                    if (ex.durationUp() || !mitm || !ex.filters.proxyToServerAllowOfflineMitm()
                            || e instanceof UpstreamCircuitBreakers.Overflow || e instanceof DestinationDeniedException) {
                        return respondFailure(ex, connectFailure(hostAndPort, e), false);
                    }
                    LOG.log(Level.DEBUG, ex.log + "intercepting " + hostAndPort + " without a server connection");
                }
                releasePending(ex);
                serverSession = conn != null && conn.socket instanceof SSLSocket tls ? tls.getSession() : null;
                // A reused pooled connection: what it was offered is unknown, so only h2 tells anything.
                serverAlpn = conn != null && conn.socket instanceof SSLSocket tls
                        && ClientHello.H2.equals(tls.getApplicationProtocol()) ? ClientHello.H2 : null;
            }
            if (conn != null && conn.http2) {
                // The server chose HTTP/2: the session's requests take streams on the connection.
                ServerConnection carrier = conn;
                conn = null;
                reported = true;
                adoptForSession(ex, carrier, mode, hostAndPort, http2Key);
            } else if (conn != null && conn.tlsPending && http2Key != null) {
                // What the server speaks is known only after the ClientHello: reported then. Others
                // wait for this connection only briefly until the ClientHello has come.
                ex.http2Claim = http2Key;
                server.http2Origins.awaitingClientHello(http2Key);
                reported = true;
            } else if (conn != null && http2Key != null && mode == Mode.TLS) {
                server.http2Origins.negotiatedHttp1(http2Key);
                reported = true;
            }
        } finally {
            ex.making = null;
            if (!reported) server.http2Origins.connectFailed(http2Key);
        }
        if (inspect && !mitm && conn != null) {
            // Nothing is layered on the connection yet: the client's first bytes decide what it carries.
            conn.tlsPending = true;
        }
        try {
            return answerConnect(ex, conn, mitm, inspect, mode, serverSession, serverAlpn, target, hostAndPort, route,
                    http2Key);
        } finally {
            releaseHttp2Claim(ex);
        }
    }

    /**
     * When the server's TLS handshake runs for {@code ex}, a {@code CONNECT} to intercept: as its
     * filters say ({@link HttpFilters#proxyToServerMitmHandshake()}); else as its protocol's
     * policy sets explicitly ({@link org.microproxy.ProtocolPolicy#mitmServerHandshakeExplicit()});
     * else as the connection's MITM manager prefers ({@link MitmManager#preferredServerHandshake()},
     * deferred for a browser profile's contexts); else as the policy's preset does. A transparent
     * TLS connection's is always deferred: its ClientHello is read already, and it gets no answer
     * in HTTP.
     */
    private MitmServerHandshake mitmServerHandshake(Exchange ex) {
        if (ex.implicit && ex.socks == 0) return MitmServerHandshake.DEFERRED;
        MitmServerHandshake own = null;
        try {
            own = ex.filters.proxyToServerMitmHandshake();
        } catch (RuntimeException e) {
            LOG.log(Level.WARNING, ex.log + "proxyToServerMitmHandshake threw; using the policy's", e);
        }
        if (own != null) {
            ex.explicitEagerServerTls = own == MitmServerHandshake.EAGER;
            return own;
        }
        MitmServerHandshake policy = ex.policy.mitmServerHandshake();
        if (ex.policy.policy().mitmServerHandshakeExplicit()) {
            ex.explicitEagerServerTls = policy == MitmServerHandshake.EAGER;
            return policy;
        }
        // Over a preset's mode (LittleProxy's EAGER), the manager's: a browser profile's contexts need DEFERRED.
        MitmServerHandshake preferred = null;
        try {
            preferred = connectionMitm.preferredServerHandshake().orElse(null);
        } catch (RuntimeException e) {
            LOG.log(Level.WARNING, ex.log + "preferredServerHandshake threw; using the policy's", e);
        }
        return preferred != null ? preferred : policy;
    }

    /**
     * Warns, once per proxy, that {@code ex}'s server handshake runs eagerly, as set explicitly,
     * with a browser profile's {@code context}: its ClientHello cannot mirror the client's.
     */
    private void warnEagerBrowserProfile(Exchange ex, SSLContext context) {
        if (ex.explicitEagerServerTls
                && org.microproxy.tls.SslContexts.isBrowserProfile(context)
                && server.warnedEagerBrowserProfile.compareAndSet(false, true)) {
            LOG.log(Level.WARNING, "the MITM server handshake is EAGER, set explicitly (by a protocol policy or a"
                    + " filter's proxyToServerMitmHandshake), with a browser profile's server context: its ClientHello"
                    + " cannot mirror the client's (ALPN, and SNI for a client that connects by IP address); DEFERRED"
                    + " lets the profile emulate the browser. Logged once per proxy.");
        }
    }

    // ---------------------------------------------------------------------------------------
    // CONNECT-UDP (MASQUE, RFC 9298)
    // ---------------------------------------------------------------------------------------

    /** The {@code :protocol} (and HTTP/1.1 {@code Upgrade}) of CONNECT-UDP. */
    static final String CONNECT_UDP = "connect-udp";

    /**
     * Whether {@code ex} is an HTTP/1.1 CONNECT-UDP request (RFC 9298 section 3.2) for a proxy that
     * serves CONNECT-UDP: a {@code GET} with {@code Upgrade: connect-udp} and {@code Connection:
     * Upgrade}, outside an intercepted session. Its target may be in origin-form or absolute-form:
     * either way the proxy is the UDP proxy, as for an extended {@code CONNECT} over HTTP/2 or
     * HTTP/3. A proxy that does not serve CONNECT-UDP passes such a request on as any upgrade.
     */
    private boolean connectUdpUpgrade(Exchange ex) {
        HttpRequest request = ex.request;
        return server.connectUdpTemplate != null && mitmHostAndPort == null && ex.channel instanceof Http1ClientChannel
                && HttpMethod.GET.equals(request.method()) && HttpVersion.HTTP_1_1.equals(request.protocolVersion())
                && CONNECT_UDP.equalsIgnoreCase(request.headers().get(HttpHeaderNames.UPGRADE))
                && request.headers().containsValue(HttpHeaderNames.CONNECTION, "upgrade", true);
    }

    /**
     * Serves a CONNECT-UDP request on a forward proxy that serves CONNECT-UDP: over HTTP/3 or
     * HTTP/2, an extended {@code CONNECT} whose path names a UDP target by the URI template ({@link
     * ConnectUdpTemplate}), which filters saw as the HTTP/1.1 upgrade ({@code GET} with {@code
     * Upgrade: connect-udp}) after authentication; over HTTP/1.1, that upgrade itself. The target
     * is routed as a {@code CONNECT}'s would be (chained proxies carry no UDP: a route through them
     * only is refused), {@code proxyToServerRequest} may answer it, its name is resolved by the
     * proxy's resolver and filters, and the flow is bounded. The acceptance is a {@code 101} with
     * {@code Upgrade: connect-udp} as filters see it (a 200 on an HTTP/2 or HTTP/3 stream); then
     * the flow relays datagrams ({@link UdpFlow}) on this exchange's thread until it ends.
     *
     * <p>The flow's places in the bounds, the proxy's and its connection's, go back before the
     * client can learn that the request ended (a refusal, or the end of the flow), and as soon as
     * the connection's reader sees the client end the flow itself (a reset, its stream's end, the
     * connection's close): a client that opens another flow as soon as it reads the end, or right
     * after it ended one, finds room for it ({@link UdpFlowBound}).
     */
    private boolean handleConnectUdp(Exchange ex) throws IOException {
        ex.kind = FlowRecord.Kind.UDP;
        UdpFlow.Client client = ex.channel.udpClient();
        if (client == null || server.connectUdpTemplate == null || mitmHostAndPort != null) {
            return respondDirect(ex, errorResponse(ex, HttpResponseStatus.valueOf(501),
                    "Not Implemented: CONNECT-UDP is served by a forward proxy (--masque, or --http3)"), true,
                    ResponseSource.PROXY);
        }
        HostAndPort target = server.connectUdpTemplate.match(ex.request.uri());
        if (target == null) {
            return respondFailure(ex, new ProxyFailure.BadRequest("no UDP target in " + ex.request.uri()
                    + " by the template " + server.connectUdpTemplate), true);
        }
        String hostAndPort = target.toString();
        try {
            server.destinations.checkConnectTarget(hostAndPort, true);
            server.destinations.checkDestination(hostAndPort, false, true);
        } catch (DestinationDeniedException e) {
            server.stats.masque.rejectedPolicy.inc();
            return respondFailure(ex, unresolved(hostAndPort, e), false);
        }
        List<ChainedProxy> route = lookupRoute(connectRequest(hostAndPort), ex);
        if (route == null || !route.contains(ChainedProxyAdapter.FALLBACK_TO_DIRECT_CONNECTION)) {
            // A chained proxy carries no UDP: only a direct route (or a fallback to one) will do.
            LOG.log(Level.DEBUG, ex.log + "no direct route for UDP to " + hostAndPort);
            server.stats.masque.rejectedPolicy.inc();
            return respondFailure(ex, new ProxyFailure.NoRoute(hostAndPort), false);
        }
        HttpResponse shortCircuit = ex.filters.proxyToServerRequest(ex.request);
        applyConnectionTokens(ex.live, ex.request);
        if (shortCircuit != null) {
            server.stats.masque.rejectedPolicy.inc();
            return respondDirect(ex, shortCircuit, true, ResponseSource.FILTER);
        }
        UdpFlowBound.Place place = takeUdpPlace(client);
        if (place == null) {
            server.stats.masque.rejectedLimit.inc();
            LOG.log(Level.DEBUG, ex.log + "refusing CONNECT-UDP to " + hostAndPort + ": "
                    + server.http3Options.connectUdpMaxFlows() + " flows open");
            return respondDirect(ex, errorResponse(ex, HttpResponseStatus.SERVICE_UNAVAILABLE,
                    "Too many UDP flows"), true, ResponseSource.PROXY);
        }
        try {
            return serveUdpFlow(ex, client, target, hostAndPort, place);
        } finally {
            place.release();
        }
    }

    /**
     * A place in the proxy's bound on CONNECT-UDP flows, or null if it is full. A full bound first
     * has the client's connection give back the places of the flows it has seen the client end
     * without reading it yet ({@link UdpFlow.Client#releaseEnded}), then waits for flows already
     * ending, for at most {@link Http3Options#connectUdpReleaseWait()}: their places are about to
     * come back, and the client may have ended one on another connection just before this request.
     */
    private UdpFlowBound.Place takeUdpPlace(UdpFlow.Client client) throws IOException {
        Http3Options options = server.http3Options;
        try {
            UdpFlowBound.Place place = server.udpFlows.take(options.connectUdpMaxFlows(), 0);
            if (place != null) return place;
            client.releaseEnded();
            return server.udpFlows.take(options.connectUdpMaxFlows(), options.connectUdpReleaseWait().toNanos());
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new InterruptedIOException("interrupted waiting for a CONNECT-UDP flow to end");
        }
    }

    /**
     * Opens the socket of a CONNECT-UDP flow, accepts it, and relays it until it ends.
     *
     * @param place the flow's place in the proxy's bound, given back (once) before any answer that
     *     ends the request, and by the flow as it ends, before its client learns it
     */
    private boolean serveUdpFlow(Exchange ex, UdpFlow.Client client, HostAndPort target, String hostAndPort,
            UdpFlowBound.Place place) throws IOException {
        InetSocketAddress address;
        try {
            address = resolveServer(hostAndPort, ex).first();
        } catch (UnknownHostException e) {
            place.release();
            if (ClientWaits.over()) return leftBefore(ex, hostAndPort, ClientWaits.left());
            return respondFailure(ex, unresolved(hostAndPort, e), false);
        }
        if (address.isUnresolved()) {
            place.release();
            return respondFailure(ex, new ProxyFailure.UnresolvedHost(hostAndPort,
                    new UnknownHostException(address.getHostString())), false);
        }
        DatagramChannel socket;
        try {
            server.destinations.verifyDatagrams(address, target.host());
            socket = DatagramChannel.open(address.getAddress() instanceof Inet6Address
                    ? StandardProtocolFamily.INET6 : StandardProtocolFamily.INET);
            try {
                if (server.localAddress != null && server.localAddress.getAddress().getClass() == address.getAddress().getClass()) {
                    socket.bind(new InetSocketAddress(server.localAddress.getAddress(), 0));
                }
                socket.connect(address);
            } catch (IOException e) {
                socket.close();
                throw e;
            }
        } catch (IOException e) {
            LOG.log(Level.DEBUG, ex.log + "no UDP socket to " + hostAndPort + ": " + e);
            place.release();
            return respondFailure(ex, connectFailure(hostAndPort, e), false);
        }
        Http3Options options = server.http3Options;
        // (Nobody's of a group: CONNECT-UDP does not go with groups, see GroupRules.)
        admitted(ex, hostAndPort, address, socket);
        ex.admittedUdp = true;
        ex.lasts = true;
        judged("connected");
        if (disallowedNow(ex)) {
            socket.close();
            place.release();
            throw disallowed();
        }
        UdpFlow flow = new UdpFlow(client, socket, target, address, ex.flow, ex.log, server.udpInterceptor,
                options.connectUdpIdleTimeout(), options.connectUdpMaxQueued(), options.connectUdpMaxQueuedBytes(),
                server.stats.hooks.udp, server.hookFailures, place);
        // Before the answer: the client may send datagrams as soon as it reads it.
        if (!client.attach(flow)) {
            socket.close();
            place.release();
            server.stats.masque.rejectedLimit.inc();
            LOG.log(Level.DEBUG, ex.log + "refusing CONNECT-UDP to " + hostAndPort + ": "
                    + options.connectUdpMaxFlowsPerConnection() + " flows open on the connection");
            return respondDirect(ex, errorResponse(ex, HttpResponseStatus.SERVICE_UNAVAILABLE,
                    "Too many UDP flows on this connection"), true, ResponseSource.PROXY);
        }
        // From here the flow's end (UdpFlow.end) gives its places back, whatever happens, unless
        // the connection's reader saw the client end it first (UdpFlow.endSeen).
        try {
            MasqueQuic masque = server.masqueQuic();
            if (masque != null && masque.inspects(target.port())) {
                // QUIC inside the flow is decided on as transparent QUIC is, by a client connection of
                // this client's, with the flow's target as the server.
                flow.inspectQuic(masque.attach(flow, targetAddress -> {
                    ClientConnection inner = new ClientConnection(this, targetAddress);
                    // (An HTTP/1.1 connection is the tunnel, and its place is the flow's.)
                    inner.tunnelPlace = ex.flow.tunnelPlace() != null ? ex.flow.tunnelPlace() : permit();
                    inner.inheritClient(ex.flow);
                    return inner;
                }));
            }
            HttpResponse accepted = new DefaultFullHttpResponse(HttpVersion.HTTP_1_1, HttpResponseStatus.SWITCHING_PROTOCOLS);
            accepted.headers().set(HttpHeaderNames.UPGRADE, CONNECT_UDP);
            accepted.headers().set(HttpHeaderNames.CONNECTION, "Upgrade");
            accepted.headers().set("Capsule-Protocol", "?1");
            ProxyUtils.addVia(accepted, server.proxyAlias);
            ex.flow.hookSource(ResponseSource.PROXY);
            HttpObject o = ex.filters.serverToProxyResponse(accepted);
            if (o instanceof HttpResponse r) ex.flow.hookSource(source(ResponseSource.PROXY, accepted, 101, r));
            if (o != null) o = ex.filters.proxyToClientResponse(o);
            if (!(o instanceof HttpResponse response)) {
                ex.channel.close();
                return false;
            }
            ResponseSource source = source(ResponseSource.PROXY, accepted, 101, response);
            if (!ex.startResponse()) {
                client.detach(flow);
                place.release();
                return durationReached(ex, null);
            }
            if (response.status().code() != 101) {
                // A filter refused the flow: its answer goes to the client as it is, once the flow
                // holds no place.
                server.stats.masque.rejectedPolicy.inc();
                client.detach(flow);
                place.release();
                writeToClient(ex.channel, () -> ex.channel.writeComplete(response, true));
                countFull(ex, response, true);
                sent(ex, response, source);
                completed(ex, response, source);
                return true;
            }
            writeToClient(ex.channel, () -> {
                ex.channel.writeHead(response, false);
                // Now: the client sends its capsules once it has the answer.
                ex.channel.flush();
            });
            sent(ex, response, source);
            completed(ex, response, source);
            LOG.log(Level.DEBUG, ex.log + "relaying UDP to " + hostAndPort + " (" + address + ")");
            ProtocolStats.MasqueStats masqueStats = server.stats.masque;
            masqueStats.flowsTotal.inc();
            masqueStats.flowsActive.inc();
            try {
                flow.run(server.name + "-udp-" + id + "-" + ex.flow.getStreamId());
            } finally {
                flow.countInto(masqueStats);
                // Last: a flow no longer active has been counted in full.
                masqueStats.flowsActive.dec();
            }
            return false;
        } finally {
            flow.end(false);
        }
    }

    /**
     * This exchange made no HTTP/2 connection for {@code key} (null for none): told before its client is
     * answered, as others wait for it, and a client may take its time to read the answer and to close.
     */
    private void madeNone(Exchange ex, Http2Origins.Key key) {
        if (key != null) server.http2Origins.connectFailed(key, ex.making == null ? null : ex.making.cut);
    }

    /** The making of a connection an exchange claimed ({@link Http2Origins}). */
    private static final class Making {
        final Http2Origins origins;
        final Http2Origins.Key key;
        /** The candidate the key was made for. */
        final ChainedProxy by;
        /** Whether it is made {@link Http2Origins#toTheEnd}; null until the first attempt. */
        Boolean toTheEnd;
        /** Whether the exchange's duration limit interrupted the last attempt, or it failed by itself; null if none began. */
        Boolean cut;
        /** Whether other clients may share it: then it is made whether its exchange's client leaves or not. */
        final boolean shared;

        Making(Http2Origins origins, Http2Origins.Key key, ChainedProxy by, boolean shared) {
            this.shared = shared;
            this.origins = origins;
            this.key = key;
            this.by = by;
        }
    }

    /** The making of {@code key}'s connection to a server; null for none, or through a hop, whose connections are one client's. */
    private Making making(Http2Origins.Key key, ChainedProxy by, Mode mode, boolean proxyForm) {
        return key == null || via != null ? null
                : new Making(server.http2Origins, key, by, http2Owner(mode, null, proxyForm) == null);
    }

    /** Whether {@code owner} ({@link #http2Owner}) has closed: connections of its own that are made after that are nobody's. */
    static boolean ownerClosed(Object owner) {
        ClientConnection c = owner instanceof Hop hop ? hop.consumer : (ClientConnection) owner;
        return c != null && c.closed;
    }

    /**
     * Runs {@code step} of {@code making} (null for a connection nobody else waits for): to the end,
     * whatever {@code ex}'s duration limit, if that of the last exchange to try interrupted it ({@link
     * Http2Origins#toTheEnd}), when it is still answered {@code 408} once the step is over; and whether its client leaves
     * or not, if other clients may share the connection.
     */
    private static <T> T connecting(Exchange ex, Making making, Attempt<T> step) throws IOException {
        if (making == null) return step.run();
        Http2Origins before = ex.connectingForOthers;
        // (An HTTP/1.1 client is watched instead, in a tunnel too: its leaving ends the attempt, see connect.)
        if (making.shared && !(ex.channel instanceof Http1ClientChannel)) ex.connectingForOthers = making.origins;
        try (ClientWaits.Scope others = making.shared ? ClientWaits.forOthers() : null) {
            return connectingInTime(ex, making, step);
        } finally {
            ex.connectingForOthers = before;
        }
    }

    private static <T> T connectingInTime(Exchange ex, Making making, Attempt<T> step) throws IOException {
        ex.failedToTheEnd = ex.attemptBegun = false;
        if (ex.durationLeft() != Long.MAX_VALUE && making.toTheEnd == null) {
            making.toTheEnd = making.origins.toTheEnd(making.key);
        }
        if (!Boolean.TRUE.equals(making.toTheEnd)) {
            try {
                return step.run();
            } catch (IOException e) {
                if (ex.attemptBegun) making.cut = !ex.failedToTheEnd && ex.durationUp();
                throw e;
            }
        }
        ex.connectingToTheEnd = true;
        try (RateLimiter.Bound none = RateLimiter.unbounded()) {
            return step.run();
        } catch (IOException e) {
            ex.failedToTheEnd = !(e instanceof Http2Origins.TooLate);
            making.cut = false;
            throw e;
        } finally {
            ex.connectingToTheEnd = false;
        }
    }

    /** Ends {@code ex}'s claim to make an HTTP/2 connection, if it still holds one: others may make it. */
    private void releaseHttp2Claim(Exchange ex) {
        if (ex.http2Claim != null) {
            server.http2Origins.connectFailed(ex.http2Claim);
            ex.http2Claim = null;
        }
    }

    /** Completes the CONNECT exchange whose answer was written earlier (see {@link Exchange#connectResponse}). */
    private void completeConnect(Exchange ex) {
        judged("connected");
        HttpResponse response = ex.connectResponse;
        if (response != null) {
            ex.connectResponse = null;
            completed(ex, response, ex.connectSource);
        }
    }

    /**
     * Answers a CONNECT whose server connection is made (or not needed), and goes on with the connection.
     *
     * @param inspect whether the client's first bytes decide what the connection carries ({@link
     *     #interceptOrTunnel}), as they do when {@code mitm}; else it is a tunnel
     */
    private boolean answerConnect(Exchange ex, ServerConnection conn, boolean mitm, boolean inspect, Mode mode,
            SSLSession serverSession, String serverAlpn, HostAndPort target, String hostAndPort,
            List<ChainedProxy> route, Http2Origins.Key http2Key) throws IOException {
        if (conn != null) {
            boolean registered = false;
            try {
                conn.key = mode + "|" + hostAndPort + tlsIdentityKey(ex, mode, hostAndPort) + ex.destinationAllowanceKey;
                recordUpstream(ex, conn);
                ex.channel.serverConnectionInUse(conn);
                registered = true;
            } finally {
                // (Whatever threw before anyone owns it, a chained proxy's accessor say: closed, not left open.)
                if (!registered) conn.close();
            }
            if (ex.channel.multiplexed()) {
                // An intercepted stream's session takes the connection over (serveTunnel).
                if (!mitm && !streamConnections.add(conn)) {
                    traceAttemptEnded(ex, "downstream_disconnect");
                    throw new ClientFailure(new java.net.SocketException("the client connection closed"));
                }
            } else {
                keepForExchange(conn.key, conn);
            }
        }

        HttpResponse established =
                new DefaultFullHttpResponse(HttpVersion.HTTP_1_1, new HttpResponseStatus(200, "Connection established"));
        if (!server.transparent) {
            ProxyUtils.addVia(established, server.proxyAlias);
        }
        HttpObject o = established;
        // LittleProxy writes its answer to a client's CONNECT straight to the client
        // (ClientToProxyConnection.RespondCONNECTSuccessful): no response filter sees it, though
        // trackers do (responseSentToClient). So does a policy with filter_connect_answer off.
        if (ex.policy.filterConnectAnswer() || ex.implicit || ex.socks != 0) {
            ex.flow.hookSource(ResponseSource.PROXY);
            o = ex.filters.serverToProxyResponse(established);
            if (o != null) {
                if (o instanceof HttpResponse r) ex.flow.hookSource(source(ResponseSource.PROXY, established, 200, r));
                o = ex.filters.proxyToClientResponse(o);
            }
        }
        if (!(o instanceof HttpResponse response)) {
            if (conn == null) {
                ex.channel.close();
                return false;
            }
            return abort(ex, conn);
        }
        ResponseSource source = source(ResponseSource.PROXY, established, 200, response);
        if (!ex.answerConnect()) {
            if (conn != null) closeAtLimit(conn);
            return durationReachedUnsent(ex);
        }
        if (ex.implicit && response.status().code() / 100 != 2) {
            // The client sent no CONNECT, so it gets no answer in HTTP; a filter's refusal closes it.
            if (conn != null) conn.close();
            if (ex.socks != 0) {
                return refuseSocks(ex, response, source);
            }
            ex.channel.close();
            return false;
        }
        if (ex.socks != 0) {
            // The SOCKS client's request succeeded: the server is connected (or will be, by the session).
            // Counted first, so that a client that has its reply finds it counted.
            server.stats.socks.reply(Socks.REPLY_SUCCEEDED);
            writeToClient(ex.channel, () -> http1.writeRaw(SocksHandshake.reply(ex.socks, Socks.REPLY_SUCCEEDED)));
            sent(ex, response, source);
        } else if (!ex.implicit) {
            writeToClient(ex.channel, () -> ex.channel.writeHead(response, response.status().code() / 100 != 2));
            sent(ex, response, source);
        }
        if (mitm && response.status().code() / 100 == 2) {
            // The exchange is complete once the proxy knows what to do with the connection (after
            // the server handshake, when intercepting), so its timings include that handshake.
            ex.connectResponse = response;
            ex.connectSource = source;
        } else if (!ex.implicit || ex.socks != 0) {
            completed(ex, response, source);
        }
        if (response.status().code() / 100 != 2) {
            // A filter turned the CONNECT into a failure.
            if (conn != null) conn.close();
            if (!(HttpUtil.isKeepAlive(response) && ex.clientKeepAlive)) {
                ex.channel.close();
                return false;
            }
            return true;
        }
        return serveEstablished(ex, conn, inspect, serverSession, serverAlpn, target, hostAndPort, route, http2Key, null);
    }

    /**
     * Goes on with a tunnel whose {@code CONNECT} was answered with a 2xx, whichever proxy opened
     * it: relayed as it is, or, when {@code inspect}, served as the client's first bytes decide
     * ({@link #interceptOrTunnel}), on an HTTP/1 connection itself or, for a {@code CONNECT}
     * stream of an HTTP/2 connection, on a client connection inside the stream ({@link
     * #interceptStream}).
     *
     * @param conn the connection to the server: made by this proxy (directly or through chained
     *     proxies), or through {@code hop}; null when intercepting without one
     * @param hop the hop through a session's server that opened the tunnel ({@link
     *     #forwardConnect}), by which every connection to the target is made from now on; null for
     *     the usual routes
     */
    private boolean serveEstablished(Exchange ex, ServerConnection conn, boolean inspect, SSLSession serverSession,
            String serverAlpn, HostAndPort target, String hostAndPort, List<ChainedProxy> route,
            Http2Origins.Key http2Key, Hop hop) throws IOException {
        if (hop != null && !ex.channel.multiplexed()) {
            // An HTTP/1 connection turns into the tunnel: it is done with the session's server, and
            // its connections from now on reach the target through that server. The session's
            // ClientHello is not the tunnel's.
            releaseSessionConnections();
            hop.consumer = this;
            via = hop;
            plainSession = false;
            flowContext.clientHello(null);
            if (conn != null) keepForExchange(conn.key, conn);
        }
        if (!inspect) {
            // In reverse:tcp:// mode behind a TLS listener, the bytes are the decrypted ones. (A
            // relay's or an agent's CONNECT, the only others in reverse mode, is no such tunnel.)
            boolean rawTcp = server.reverseProxy != null && ex.implicit;
            boolean decrypted = rawTcp && sslSession != null;
            TcpSession tcp = tcpSession(ex.flow, target, decrypted);
            if (tcp != null) ex.kind = FlowRecord.Kind.TCP;
            if (!holdForTunnel(ex, conn)) return false;
            judged("connected");
            relayCounted(ex.channel, ex, conn, null, tcp, server.name + "-tunnel-" + id,
                    rawTcp ? server.stats.tunnel.raw : tunnelKind(ex, conn));
            conn.close();
            return false;
        }
        if (ex.channel.multiplexed()) {
            return interceptStream(ex, conn, serverSession, serverAlpn, target, hostAndPort, route, http2Key, hop);
        }
        return interceptOrTunnel(ex, conn, serverSession, serverAlpn, target, hostAndPort, route, http2Key);
    }

    /**
     * Hands {@code carrier}, whose handshake negotiated HTTP/2, to {@link Http2Origins} for the
     * requests of the session being intercepted (and of others that may share it).
     */
    private void adoptForSession(Exchange ex, ServerConnection carrier, Mode mode, String hostAndPort,
            Http2Origins.Key http2Key) {
        serverConnections.remove(carrier.key, carrier);
        try (RateLimiter.Bound bound = boundByLimit(ex)) {
            Http2Origins.Key key = adoptionKey(ex, mode, hostAndPort, carrier, via, ex.proxyForm, http2Key);
            connecting(ex, key.equals(http2Key) ? ex.making : null, () -> server.http2Origins.adopt(carrier, http2Key, key,
                    http2Owner(mode, via, ex.proxyForm), null, hostAndPort, ex.log, false, startLimit(ex), !ex.connectingToTheEnd, ex::limitLeft));
        } catch (IOException e) {
            LOG.log(Level.DEBUG, ex.log + "HTTP/2 with " + hostAndPort + " failed: " + e.getMessage()
                    + "; its requests will connect again");
        }
    }

    // ---------------------------------------------------------------------------------------
    // After a CONNECT: the client's first bytes decide (mitmproxy's next layer)
    // ---------------------------------------------------------------------------------------

    /** What a client sent first after its {@code CONNECT} was accepted, or on a transparent listener. */
    private enum StartKind {
        /** A complete, readable ClientHello. */
        TLS,
        /** An HTTP/1 request line. */
        HTTP,
        /** Anything else: another protocol, an unreadable or oversized ClientHello, or the server spoke first. */
        OTHER,
        /** The client closed the connection without sending anything. */
        CLOSED
    }

    /**
     * The client's first bytes, which stay buffered for whatever serves the connection next.
     *
     * @param hello the ClientHello, for {@link StartKind#TLS}
     * @param note why the bytes are {@link StartKind#OTHER}, for log lines
     * @param tooLarge the bytes are a ClientHello too large to read
     */
    private record ClientStart(StartKind kind, ClientHello hello, String note, boolean tooLarge) {
        ClientStart(StartKind kind, ClientHello hello, String note) {
            this(kind, hello, note, false);
        }

        static ClientStart other(String note) {
            return new ClientStart(StartKind.OTHER, null, note);
        }
    }

    /**
     * How often the proxy looks whether a server spoke first while waiting for a client's first
     * bytes: a server-speaks-first protocol (SMTP, SSH, ...) through {@code CONNECT} must not wait
     * for a client that waits for the server.
     */
    private static final int SERVER_FIRST_CHECK_MILLIS = 100;

    /** The longest HTTP method the proxy recognizes when telling HTTP from other protocols. */
    private static final int MAX_METHOD_LENGTH = 20;

    /**
     * Reads the client's first bytes without consuming them: a TLS ClientHello (across as many
     * records as it takes, up to {@link TlsClientHello#MAX_MESSAGE_SIZE}), an HTTP request line, or
     * something else. With a connection to the server ({@code conn}), a server that sends first is
     * noticed while waiting.
     */
    private ClientStart peekClient(ServerConnection conn) throws IOException {
        ClientStart start = readClientStart(conn);
        if (start.kind() != StartKind.CLOSED) server.stats.tlsInspector.inspected(start.hello(), start.tooLarge());
        return start;
    }

    /** {@link #peekClient}, uncounted. */
    private ClientStart readClientStart(ServerConnection conn) throws IOException {
        ByteReader in = http1.input();
        if (!awaitClientFirst(in, conn)) {
            return in.buffered() == 0 && (conn == null || !serverSpoke(conn))
                    ? new ClientStart(StartKind.CLOSED, null, "closed") : ClientStart.other("the server spoke first");
        }
        int first = in.peek();
        if (first == 0x16) {
            // The whole ClientHello must arrive within the handshake deadline, as the rest of the
            // handshake must: a client cannot hold the connection by sending it a byte at a time.
            helloBegan = System.nanoTime();
            long deadline = server.tlsHandshakeTimeout.isZero() ? 0 : helloBegan + server.tlsHandshakeTimeout.toNanos();
            int[] need = {5};
            while (true) {
                if (!ensureBuffered(in, need[0], deadline, "ClientHello")) {
                    return ClientStart.other("the client closed within its ClientHello");
                }
                byte[] data = in.peekBuffered();
                if (server.groupConnections != null && HelloNames.records(data) > HelloNames.MAX_RECORDS) {
                    return ClientStart.other("a ClientHello in too many records");
                }
                try {
                    byte[] message = TlsClientHello.message(data, data.length, TlsClientHello.MAX_MESSAGE_SIZE, need);
                    if (message != null) return new ClientStart(StartKind.TLS, TlsClientHello.parse(message), null);
                } catch (TlsClientHello.Malformed e) {
                    return ClientStart.other(e.getMessage());
                } catch (TlsClientHello.TooLarge e) {
                    return new ClientStart(StartKind.OTHER, null, e.getMessage(), true);
                }
            }
        }
        // An HTTP/1 request starts with a method token (upper-case letters here) and a space.
        // (All of it within the time of a head, whose start it is, and no wait for more than the idle time.)
        long time = ByteReader.nanos(server.requestHeadTimeout());
        long headBy = time == 0 ? 0 : (System.nanoTime() + time) | 1;
        for (int i = 0; i <= MAX_METHOD_LENGTH; i++) {
            long deadline = in.buffered() > i ? 0 : idleDeadline();
            if (headBy != 0 && (deadline == 0 || headBy - deadline < 0)) deadline = headBy;
            if (!ensureBuffered(in, i + 1, deadline, "the client's first bytes")) return ClientStart.other("not HTTP");
            byte[] head = in.peekBuffered();
            int b = head[i];
            if (b == ' ' && i >= 3) {
                // "PRI * HTTP/2.0" is HTTP/2's preface: relayed as it is.
                boolean preface = i == 3 && head[0] == 'P' && head[1] == 'R' && head[2] == 'I';
                return preface ? ClientStart.other("HTTP/2 with prior knowledge") : new ClientStart(StartKind.HTTP, null, null);
            }
            if (b < 'A' || b > 'Z') break;
        }
        return ClientStart.other("neither TLS nor HTTP");
    }

    /**
     * {@link ByteReader#ensureBuffered} on the client's reader, failing with a {@link
     * SocketTimeoutException} once {@code deadline} ({@link System#nanoTime()}, 0 for none) passes.
     *
     * @param what what the client must send by then, for the exception's message
     */
    private boolean ensureBuffered(ByteReader in, int n, long deadline, String what) throws IOException {
        if (in.buffered() >= n || deadline == 0) return in.ensureBuffered(n);
        long remaining = TimeUnit.NANOSECONDS.toMillis(deadline - System.nanoTime());
        if (remaining <= 0) {
            throw new SocketTimeoutException(what + " not complete in time");
        }
        Socket client = http1.socket();
        DeadlineInput records = Tls.records(client);
        // (Inside a TLS record of the client's too.)
        if (records != null) records.until(deadline);
        int original = client.getSoTimeout();
        client.setSoTimeout((int) Math.max(1, original > 0 ? Math.min(original, remaining) : Math.min(Integer.MAX_VALUE, remaining)));
        try {
            return in.ensureBuffered(n);
        } finally {
            if (records != null) records.unbounded();
            if (!client.isClosed()) client.setSoTimeout(original);
        }
    }

    /** When the client will have been idle for its read timeout, if it sends nothing from now on; 0 without one. */
    private long idleDeadline() throws IOException {
        int idle = http1.socket().getSoTimeout();
        return idle > 0 ? (System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(idle)) | 1 : 0;
    }

    /**
     * Waits for the client's first byte: true once it has come, false if the client closed first or
     * the server ({@code conn}, when not null) sent something first. Gives up, like any read, after
     * the idle timeout.
     */
    private boolean awaitClientFirst(ByteReader in, ServerConnection conn) throws IOException {
        if (in.buffered() > 0) return true;
        if (conn == null) return ensureBuffered(in, 1, idleDeadline(), "the client's first bytes");
        Socket client = http1.socket();
        DeadlineInput records = Tls.records(client);
        int original = client.getSoTimeout();
        long deadline = original > 0 ? System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(original) : Long.MAX_VALUE;
        try {
            client.setSoTimeout(SERVER_FIRST_CHECK_MILLIS);
            while (true) {
                try {
                    // (A TLS record in pieces does not keep the look at the server waiting.)
                    if (records != null) {
                        records.until(System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(SERVER_FIRST_CHECK_MILLIS));
                    }
                    return in.ensureBuffered(1);
                } catch (SocketTimeoutException e) {
                    if (serverSpoke(conn)) return false;
                    if (original > 0 && System.nanoTime() - deadline >= 0) throw e;
                }
            }
        } finally {
            if (records != null) records.unbounded();
            if (!client.isClosed()) {
                try {
                    client.setSoTimeout(original);
                } catch (IOException ignored) {
                    // the connection is failing anyway
                }
            }
        }
    }

    /** How long a look at a TLS connection to a server waits for it to have spoken ({@link #serverSpoke}). */
    private static final int SERVER_TLS_LOOK_MILLIS = 1;

    /**
     * Whether the server has sent bytes on {@code conn} that nobody read yet (or closed it). On a
     * TLS connection, what the server sent is known only once decrypted, so a brief read looks.
     */
    private static boolean serverSpoke(ServerConnection conn) {
        try {
            if (conn.in.buffered() > 0) return true;
            if (conn.socket instanceof SSLSocket) {
                boolean spoke = conn.awaitResponse(SERVER_TLS_LOOK_MILLIS);
                // (Waiting held a buffer: an idle connection holds none.)
                if (!spoke) conn.in.release();
                return spoke;
            }
            return conn.socket.getInputStream().available() > 0;
        } catch (IOException e) {
            return false;
        }
    }

    /**
     * After a {@code CONNECT} that may be intercepted has been accepted (or a transparent TLS
     * connection routed): reads the client's first bytes and serves the connection accordingly.
     * TLS is intercepted unless a rule, the MITM manager or a filter decides by its ClientHello not
     * to; then the server handshake runs first, offering the client's ALPN protocols, and the
     * client's handshake mirrors the server's choice. Plain HTTP is served as HTTP; anything else
     * is tunnelled, the bytes read so far first. For a {@code CONNECT} stream of an HTTP/2
     * connection, this runs on the client connection inside the stream ({@link #serveTunnel}),
     * while {@code ex} is the stream's exchange. In a tunnel that a session's server opened
     * ({@link #via}), the same: {@code conn} is the tunnel, and every other connection to the
     * server is a tunnel through that server.
     *
     * @param conn the connection to the server, its TLS pending ({@link ServerConnection#tlsPending}),
     *     already TLS (a pooled one), or null (offline, or an HTTP/2 connection the session shares)
     * @param serverAlpn the protocol the server chose on an established connection, or null
     */
    private boolean interceptOrTunnel(Exchange ex, ServerConnection conn, SSLSession serverSession, String serverAlpn,
            HostAndPort target, String hostAndPort, List<ChainedProxy> route, Http2Origins.Key http2Key)
            throws IOException {
        ClientStart start = peekClient(conn != null && conn.tlsPending ? conn : null);
        if (ex.http2Claim != null) server.http2Origins.clientHelloArrived(ex.http2Claim);
        switch (start.kind()) {
            case CLOSED -> {
                releaseHttp2Claim(ex);
                completeConnect(ex);
                if (conn != null) conn.close();
                ex.channel.close();
                return false;
            }
            case HTTP -> {
                // (In a tunnel that a session's server opened, the target is only what the client says: forwardConnect.)
                if (via == null && server.tcpHosts != null && server.tcpHosts.matches(target.host(), null, () -> false)) {
                    return tunnelAfterPeek(ex, conn, hostAndPort, route, "plain bytes to a TCP host");
                }
                if (ex.policy.servePlainHttpAfterConnect()) return servePlainSession(ex, conn, hostAndPort);
                return tunnelAfterPeek(ex, conn, hostAndPort, route, "plain HTTP (serve_plain_http_after_connect off)");
            }
            case OTHER -> {
                return tunnelAfterPeek(ex, conn, hostAndPort, route, start.note());
            }
            case TLS -> {
                // intercepted below, unless declined
            }
        }
        ClientHello hello = start.hello();
        flowContext.clientHello(hello);
        // (Inside an intercepted CONNECT stream, the stream's exchange is the CONNECT's.)
        if (ex.flow != flowContext) ex.flow.clientHello(hello);
        String declined;
        try {
            declined = declineReason(ex, hello, hostAndPort, target.port(), conn != null && conn.tlsPending);
        } catch (Undecided e) {
            notIntercepted(ex);
            releaseHttp2Claim(ex);
            completeConnect(ex);
            if (conn != null) conn.close();
            ex.channel.close();
            return false;
        }
        if (declined != null) {
            return tunnelAfterPeek(ex, conn, hostAndPort, route, declined);
        }
        if (conn != null && conn.tlsPending) {
            if (serverSpoke(conn)) return tunnelAfterPeek(ex, conn, hostAndPort, route, "the server spoke first");
            ex.deferredKept = serverConnections.get(conn.key) == conn;
            try {
                List<String> offered;
                try {
                    offered = startServerTls(ex, conn, hello, target, hostAndPort);
                } catch (SniRejected rejected) {
                    ServerConnection fresh = redialForTls(ex, conn, hostAndPort, route);
                    if (fresh == null) {
                        sniRejectionIsFinal(ex, rejected);
                        throw rejected;
                    }
                    conn = fresh;
                    offered = retryWithoutSni(ex, hostAndPort, rejected,
                            () -> startServerTls(ex, fresh, hello, target, hostAndPort));
                }
                SSLSocket tls = (SSLSocket) conn.socket;
                serverSession = tls.getSession();
                // The server's choice says what it speaks only if it could have chosen h2, or if
                // it was offered other protocols than HTTP.
                serverAlpn = offered != null && (offered.contains(ClientHello.H2) || offersNoHttp(hello))
                        ? tls.getApplicationProtocol() : null;
                if (conn.http2) {
                    ServerConnection carrier = conn;
                    conn = null;
                    adoptForSession(ex, carrier, Mode.TLS, hostAndPort, http2Key);
                    ex.http2Claim = null;
                } else if (ex.http2Claim != null && offered != null && offered.contains(ClientHello.H2)) {
                    // Offered h2 and refused: the server speaks HTTP/1.1.
                    server.http2Origins.negotiatedHttp1(ex.http2Claim);
                    ex.http2Claim = null;
                }
            } catch (NotTlsServer e) {
                // The client speaks TLS, the server does not: relay what the client sends, as is.
                conn.close();
                return tunnelAfterPeek(ex, null, hostAndPort, route, e.getMessage());
            } catch (ClientFailure e) {
                // (The client left during the handshake: no failure of the server's.)
                traceAttemptEnded(ex, "downstream_disconnect");
                throw e;
            } catch (IOException e) {
                // The route's handshake failed: the next routes, after the backoff, as any failed
                // attempt. Without one that works, intercept anyway: the client's handshake
                // completes, and its first request is answered with the failure.
                conn = failOverDeferredTls(ex, conn, e, hello, hostAndPort, route);
                if (conn != null) {
                    SSLSocket tls = (SSLSocket) conn.socket;
                    serverSession = tls.getSession();
                    List<String> offered = ex.offeredAlpn;
                    serverAlpn = offered != null && (offered.contains(ClientHello.H2) || offersNoHttp(hello))
                            ? tls.getApplicationProtocol() : null;
                    if (conn.http2) {
                        ServerConnection carrier = conn;
                        conn = null;
                        adoptForSession(ex, carrier, Mode.TLS, hostAndPort, http2Key);
                        ex.http2Claim = null;
                    } else if (ex.http2Claim != null && offered != null && offered.contains(ClientHello.H2)) {
                        server.http2Origins.negotiatedHttp1(ex.http2Claim);
                        ex.http2Claim = null;
                    }
                }
            }
        }
        releaseHttp2Claim(ex);
        completeConnect(ex);
        intercept(ex, conn, serverSession, serverAlpn, target, hostAndPort);
        return false;
    }

    /**
     * Whether {@code sni}, which a client may write as it likes, is a name of the server at {@code hostAndPort}: the
     * same name, or, for an address, one that the proxy finds that address for. If the lookup fails, or takes longer than
     * the handshake may, it is not. The rules ask more than once for a handshake, and get one answer.
     */
    private boolean isTarget(String sni, String hostAndPort) {
        SniJudged judged = sniJudged;
        if (judged == null || !judged.sni().equals(sni) || !judged.hostAndPort().equals(hostAndPort)) {
            sniJudged = judged = new SniJudged(sni, hostAndPort, judgeTarget(sni, hostAndPort));
        }
        return judged.isTarget();
    }

    private record SniJudged(String sni, String hostAndPort, boolean isTarget) {}

    private volatile SniJudged sniJudged;
    /** When the first bytes of the ClientHello that is judged arrived, on {@link System#nanoTime}'s clock. */
    private volatile long helloBegan;

    /** What is left of the time for the client's handshake. */
    private long handshakeLeft() {
        long limit = server.tlsHandshakeTimeout.toNanos();
        return limit == 0 ? Long.MAX_VALUE : Math.max(0, limit - (System.nanoTime() - helloBegan));
    }

    private boolean judgeTarget(String sni, String hostAndPort) {
        HostAndPort target;
        try {
            target = HostAndPort.parse(hostAndPort, 443);
        } catch (IllegalArgumentException e) {
            return false;
        }
        String name = HostConsistency.canonical(sni);
        if (name == null) return false;
        if (name.equals(HostConsistency.canonical(target.host()))) return true;
        InetSocketAddress pinned = pinnedServer;
        java.net.InetAddress address = pinned != null ? pinned.getAddress()
                : org.microproxy.DestinationPolicy.parseLiteral(target.host());
        if (address == null) return false;
        // (No request is served while a QUIC flow is decided on: the lookup is its client's all the same.)
        InetSocketAddress client = flowContext.isTransparentQuic() ? flowContext.getClientAddress() : null;
        Within theirs = client == null || client.getAddress() == null ? Within.HERE
                : server.lookups.onBehalfOf(DecisionLog.client(client.getAddress()));
        try {
            // (Nothing is connected to: the lookup is not judged.)
            for (InetSocketAddress a : server.lookups.alsoWithin(this::handshakeLeft).and(() -> theirs)
                    .call(() -> server.lookups.resolveAll(name, target.port()))) {
                if (address.equals(a.getAddress())) return true;
            }
        } catch (UnknownHostException | RuntimeException e) {
            LOG.log(Level.DEBUG, () -> logPrefix + "no address for the SNI of a client that connects to an address: " + e);
        }
        return false;
    }

    /**
     * Why a TLS connection with {@code hello} is not intercepted, or null if it is: the host rules,
     * a client offering only protocols the proxy does not speak (unless the TCP hooks are to see
     * them, and the server's handshake can offer the same), the MITM manager, the filters.
     *
     * @param serverTlsPending whether the server's handshake is still to come, so it can be offered
     *     the client's protocols
     */
    private String declineReason(Exchange ex, ClientHello hello, String hostAndPort, int port,
            boolean serverTlsPending) throws Undecided {
        if (connectionMitm == null) {
            // A SOCKS client's connection, looked at for plain HTTP.
            return "no MITM manager";
        }
        String sniName = hello.sni() == null ? null : new HostAndPort(hello.sni(), port).toString();
        // (In a tunnel that a session's server opened, neither name is known to be the server's: forwardConnect.)
        if (via == null && server.hostRules != null
                && server.hostRules.ignored(hostAndPort, sniName, () -> isTarget(hello.sni(), hostAndPort))) {
            return "an ignored host" + (sniName == null ? "" : " (SNI " + hello.sni() + ")");
        }
        if (offersNoHttp(hello)) {
            String offered = "the client offers no HTTP protocol (ALPN " + hello.alpnProtocols() + ")";
            if (server.tcpInterceptor == null) return offered;
            // A certificate made by the proxy can never answer an ACME challenge (RFC 8737).
            if (hello.alpnProtocols().contains(ACME_TLS)) return offered;
            if (!serverTlsPending) return offered + " and there is no server handshake to offer them to";
        }
        MitmManager manager = connectionMitm;
        if (!decidesToIntercept(() -> manager.shouldIntercept(hello, ex.flow), ex.flow, ex.log)) {
            return "the MITM manager declined";
        }
        if (!decidesToIntercept(() -> ex.filters.proxyToServerAllowMitm(hello), ex.flow, ex.log)) return "a filter declined";
        return null;
    }

    /** The ALPN protocol of the ACME TLS-ALPN challenge (RFC 8737), which is never intercepted. */
    private static final String ACME_TLS = "acme-tls/1";

    /** Whether the client's ALPN offers protocols, none of them HTTP ({@code imap}, {@code mqtt}, ...). */
    private static boolean offersNoHttp(ClientHello hello) {
        return !hello.alpnProtocols().isEmpty() && hello.httpAlpnProtocols(true).isEmpty();
    }

    /** Why an intercepted session's server could not be reached, for its first request; see {@link #sessionFailure}. */
    private record SessionFailure(String hostAndPort, ProxyFailure failure, boolean retried) {}

    /**
     * After the deferred TLS handshake on {@code failed}, the connection one of {@code route} made,
     * failed with {@code e}: counts that as a failed attempt at the route, and tries the routes
     * after it, after the backoff wait, each with the handshake mirroring {@code hello} (as {@link
     * #connect} tries them). Returns the new connection, kept as {@code failed} was, or null when
     * none worked (or the connection came another way, through a session's server), having
     * recorded the failure for the session's first request ({@link #sessionFailure}).
     *
     * @throws ClientFailure if the client left meanwhile
     */
    private ServerConnection failOverDeferredTls(Exchange ex, ServerConnection failed, IOException e,
            ClientHello hello, String hostAndPort, List<ChainedProxy> route) throws IOException {
        boolean reported = e instanceof AttemptReported;
        if (reported) e = ((AttemptReported) e).failure();
        IOException cause = unwrap(e);
        LOG.log(Level.DEBUG, ex.log + (reported ? "connection to " : "TLS with ") + hostAndPort
                + (failed.chainedProxy != null ? " via " + failed.chainedProxy.getChainedProxyAddress() : "")
                + " failed: " + cause.getMessage());
        if (!reported) {
            // The same account of a failed attempt as the connect loop keeps for one.
            if (failed.cluster != null) failed.cluster.connectFailed(cause);
            if (failed.chainedProxy != null) failed.chainedProxy.connectionFailed(cause);
            // (Nor is it the server's failure if this connection closed, and the server's with it.)
            // (Through a chained proxy, it is the server's in its tunnel.)
            if (!closed && !insideTunnel(failed)) {
                outlierResult(ex, failed.chainedProxy, hostAndPort, connectFailureStatus(cause));
            }
            reportServerFailure(failed.flowContext, cause);
            traceAttemptEnded(ex, ClientFlowContext.failureKind(connectFailure(hostAndPort, e)));
        }
        int failures = ex.failedAttempts + 1;
        List<ChainedProxy> rest = List.of();
        if (via == null && route != null) {
            int index = route.indexOf(routeOf(failed));
            if (index >= 0) rest = route.subList(index + 1, route.size());
        }
        if (rest.isEmpty()) {
            serverConnections.remove(failed.key, failed);
            failed.close();
            connectionFailed(ex);
            if (failures > 1) ex.flow.addResponseFlag(ResponseFlag.UPSTREAM_RETRY_LIMIT_EXCEEDED);
            return sessionFailed(ex, hostAndPort, e, failures > 1);
        }
        if (failed.cluster != null) failed.cluster.failover.inc();
        ClientHello mirrored = ex.mirrorHello;
        ex.mirrorHello = hello;
        try {
            return replace(ex, failed, hostAndPort, rest, failures, e, false);
        } catch (ClientFailure client) {
            throw client;
        } catch (IOException last) {
            return sessionFailed(ex, hostAndPort, last, true);
        } finally {
            ex.mirrorHello = mirrored;
        }
    }

    /**
     * Records that no route reached the intercepted session's server ({@link #sessionFailure}); returns null.
     * The failure goes on the {@code CONNECT}'s record too, whose code stays the {@code 200} the
     * client was sent: a session that failed so never has a tunnel record without a failure, even
     * when no request follows to carry it.
     */
    private ServerConnection sessionFailed(Exchange ex, String hostAndPort, IOException e, boolean retried) {
        ProxyFailure failure = e instanceof SharedConnectionPool.PoolExhaustedException
                ? new ProxyFailure.NoConnectionAvailable(hostAndPort) : connectFailure(hostAndPort, e);
        LOG.log(Level.DEBUG, ex.log + "no route reached " + hostAndPort + " (" + unwrap(e).getMessage()
                + "); intercepting without a server connection, the first request to be answered "
                + failure.status().code());
        ex.flow.failure(failure);
        sessionFailure.set(new SessionFailure(hostAndPort, failure, retried));
        return null;
    }

    /**
     * A new connection to {@code hostAndPort} in place of {@code old}, whose deferred TLS handshake
     * the server ended by rejecting the name it was sent, made by the same route as {@code old}
     * (directly or through the same chained proxy), its TLS pending too, for the retry without
     * SNI: the same attempt again, so it is not counted as a failed one, and no backoff is waited.
     * Null when {@code old} came another way (a tunnel through a session's server), which this does
     * not redo: the session's requests connect anew instead.
     */
    private ServerConnection redialForTls(Exchange ex, ServerConnection old, String hostAndPort,
            List<ChainedProxy> route) throws IOException {
        if (via != null || route == null) return null;
        int failedBefore = ex.failedAttempts;
        ServerConnection fresh;
        ex.redialing = true;
        try {
            fresh = replace(ex, old, hostAndPort, List.of(routeOf(old)), 0, null, true);
        } catch (ClientFailure e) {
            throw e;
        } catch (IOException e) {
            // The connect loop reported this failure as the attempt's: it is, the rejected
            // handshake being the same attempt.
            throw new AttemptReported(e);
        } finally {
            ex.redialing = false;
        }
        ex.failedAttempts = failedBefore;
        return fresh;
    }

    /** The route that made {@code conn}: its chained proxy, or the direct connection. */
    private static ChainedProxy routeOf(ServerConnection conn) {
        return conn.chainedProxy == null ? ChainedProxyAdapter.FALLBACK_TO_DIRECT_CONNECTION : conn.chainedProxy;
    }

    /**
     * Closes {@code failed}, a connection (with its TLS pending) whose attempt failed, and makes
     * another to {@code hostAndPort} by {@code routes}, after {@code priorFailures} failed attempts
     * (the last with {@code prior}), as the connect loop would: with the backoff, the request's
     * remaining budget and its client-departure checks. A pooled {@code failed} hands its place in
     * the pool's limits over to the new connection, which is leased and registered as the first
     * one was; one that could not keep its place (it was handed over already) leases a new one.
     * The new connection is kept by this client connection as {@code failed} was.
     *
     * @param deferTls whether the new connection's TLS waits too (for a retry without SNI), or
     *     its handshake mirrors the ClientHello in the loop ({@link Exchange#mirrorHello})
     */
    private ServerConnection replace(Exchange ex, ServerConnection failed, String hostAndPort,
            List<ChainedProxy> routes, int priorFailures, IOException prior, boolean deferTls) throws IOException {
        // (Kept by this connection unless an intercepted stream's session holds it: as it was when the
        // first replacement began, whatever the replacements since took out of the map.)
        boolean kept = ex.deferredKept;
        serverConnections.remove(failed.key, failed);
        SharedConnectionPool pool = failed.pool;
        boolean reserved = pool != null && pool.handOver(failed);
        try {
            failed.close();
        } catch (RuntimeException | Error e) {
            // (Its chained proxy's disconnected() threw: the reservation handed over is not left.)
            if (reserved) pool.cancel(failed.hostKey);
            throw e;
        }
        boolean defer = ex.deferServerTls;
        ex.deferServerTls = deferTls;
        ServerConnection fresh;
        try {
            fresh = usesPool(Mode.TLS) ? lease(hostAndPort, ex, routes, Mode.TLS, priorFailures, prior, reserved)
                    : connect(hostAndPort, ex, routes, Mode.TLS, via, priorFailures, prior, null);
        } finally {
            ex.deferServerTls = defer;
        }
        fresh.key = failed.key;
        if (kept) {
            // In the failed one's place: in its exchange, or idle (a session's, before its first
            // request). The session's alone, as the failed one was: never the stream's that
            // carries the session, whose end would close it after the session pooled it.
            keepForExchange(fresh.key, fresh);
            // (A teardown that began before it was put there never saw it: it is given up here.)
            if (closed && serverConnections.remove(fresh.key, fresh)) {
                StreamServerConnections.giveUp(fresh, this);
                throw new ClientFailure(new java.net.SocketException("the client connection closed"));
            }
            if (!failed.inExchange) sessionTakesOver(fresh);
        } else if (closed) {
            // The client's teardown gave the failed one up meanwhile: no one would keep this one.
            fresh.close();
            throw new ClientFailure(new java.net.SocketException("the client connection closed"));
        } else if (!ex.channel.multiplexed()) {
            // (Never so: a connection neither the session nor a stream keeps is never handed on.)
            fresh.close();
            throw new IOException("no one keeps the connection that replaced " + failed);
        } else {
            // The exchange's stream has it, as it had the failed one.
            try {
                ex.channel.serverConnectionInUse(fresh);
            } catch (IOException e) {
                fresh.close();
                throw e;
            }
        }
        return fresh;
    }

    /**
     * Runs the TLS handshake with the server that {@code conn} waited with, mirroring the client's
     * ClientHello: its ALPN protocols (those the proxy speaks, or all of them when none is HTTP:
     * the session is then relayed as raw TCP), and its SNI when the {@code CONNECT} named an IP
     * address. The client's leaving ends it.
     *
     * @return the ALPN protocols offered to the server, or null for none
     */
    private List<String> startServerTls(Exchange ex, ServerConnection conn, ClientHello hello, HostAndPort target,
            String hostAndPort) throws IOException {
        List<String> alpn = mirroredAlpn(ex, hello);
        try (ClientWaits.Wait wait = ClientWaits.begin(conn::closeAside)) {
            layerServerTls(ex, conn, target, mirroredSni(target, hello), hostAndPort, alpn);
            wait.done();
        }
        return alpn;
    }

    /** The server name a handshake that mirrors {@code hello} sends: its SNI for a {@code CONNECT} to an IP address. */
    private static String mirroredSni(HostAndPort target, ClientHello hello) {
        return Tls.isIpLiteral(target.host()) && hello.sni() != null ? hello.sni() : target.host();
    }

    /**
     * The ALPN protocols a handshake that mirrors {@code hello} offers: those the proxy speaks,
     * or all of them when none is HTTP (the session is then relayed as raw TCP).
     */
    private static List<String> mirroredAlpn(Exchange ex, ClientHello hello) {
        return offersNoHttp(hello) ? hello.alpnProtocols() : upstreamAlpn(ex.offerHttp2, hello);
    }

    /**
     * Runs the TLS handshake with the server over {@code active} for a connection the connect
     * loop makes: mirroring the client's ClientHello when one is at hand ({@link
     * Exchange#mirrorHello}), else with the {@code CONNECT}'s host and the protocols the proxy
     * offers on its own.
     */
    private SSLSocket loopServerTls(Exchange ex, Socket active, HostAndPort target, String hostAndPort,
            FullFlowContext serverContext) throws IOException {
        ClientHello hello = ex.mirrorHello;
        List<String> alpn = hello != null ? mirroredAlpn(ex, hello) : upstreamAlpn(ex.offerHttp2, sessionHello());
        ex.offeredAlpn = alpn;
        return serverTls(ex, active, target, hello != null ? mirroredSni(target, hello) : target.host(), hostAndPort,
                serverContext, alpn);
    }

    /**
     * Runs the TLS handshake with the server over {@code conn}, a connection (or tunnel) to it with
     * nothing layered on it yet, and switches {@code conn} to the TLS session ({@link
     * ServerConnection#layerTls}).
     *
     * @param alpn the ALPN protocols to offer, or null for none
     */
    private void layerServerTls(Exchange ex, ServerConnection conn, HostAndPort target, String sniHost,
            String hostAndPort, List<String> alpn) throws IOException {
        SSLSocket tls = serverTls(ex, conn.socket, target, sniHost, hostAndPort, conn.flowContext, alpn);
        conn.tlsContext = ex.serverTlsContext;
        Supplier<FullFlowContext> context = () -> conn.flowContext;
        if (conn.overHttp2Stream()) {
            // (The HTTP/2 connection whose stream the tunnel is throttles it and counts it in the cluster.)
            conn.layerTls(tls, new ByteReader(trackedInput(tls.getInputStream(), context), server.headBuffers)
                            .records(Tls.records(tls)),
                    new PooledOutputStream(trackedOutput(tls.getOutputStream(), context), server.ioBuffers));
        } else {
            conn.layerTls(tls, new ByteReader(serverInput(tls, context, conn.cluster), server.headBuffers)
                            .records(Tls.records(tls)),
                    new PooledOutputStream(serverOutput(tls, context, conn.cluster), server.ioBuffers));
        }
        conn.http2 = ClientHello.H2.equals(tls.getApplicationProtocol());
    }

    /**
     * Tunnels the client's bytes, those already read first, to the server: over {@code conn} when
     * it is still a plain connection, else over a new one.
     */
    /**
     * {@code ex}'s tunnel is not intercepted after all: a deferred server handshake never ran as
     * the proxy's, so the record shows none; an eager one that did run stays recorded.
     */
    private static void notIntercepted(Exchange ex) {
        if (ex.serverHandshake == MitmServerHandshake.DEFERRED) ex.serverHandshake = null;
    }

    private boolean tunnelAfterPeek(Exchange ex, ServerConnection conn, String hostAndPort, List<ChainedProxy> route,
            String why) throws IOException {
        LOG.log(Level.DEBUG, ex.log + "tunnelling " + hostAndPort + ": " + why);
        notIntercepted(ex);
        releaseHttp2Claim(ex);
        completeConnect(ex);
        if (conn != null && conn.tlsPending) {
            conn.tlsPending = false;
            if (conn.pool != null) {
                // Never to be pooled: it carries this tunnel only.
                conn.perRequestLease = false;
                conn.pool.discarded(conn);
            }
        } else {
            if (conn != null) {
                // An established TLS connection is of no use to a tunnel.
                giveUpKept(conn);
            }
            try {
                ex.deferServerTls = false;
                conn = connect(hostAndPort, ex, route, Mode.TUNNEL);
            } catch (IOException e) {
                LOG.log(Level.DEBUG, ex.log + "tunnel to " + hostAndPort + " failed: " + unwrap(e));
                ex.channel.close();
                return false;
            }
            conn.key = Mode.TUNNEL + "|" + hostAndPort + ex.destinationAllowanceKey;
            keepForExchange(conn.key, conn);
        }
        // The bytes read so far are this connection's (an HTTP/1 client's, or those inside an
        // intercepted CONNECT stream), not the CONNECT exchange's channel's.
        TcpSession tcp = tcpSession(ex.flow, HostAndPort.parse(hostAndPort, 443), false);
        if (tcp != null) ex.kind = FlowRecord.Kind.TCP;
        if (!holdForTunnel(ex, conn)) return false;
        relayCounted(http1, ex, conn, null, tcp, server.name + "-tunnel-" + id, tunnelKind(ex, conn));
        conn.close();
        return false;
    }

    /** Whether to intercept could not be decided: neither tunnelling nor intercepting would be what was decided. */
    private static final class Undecided extends Exception {
        Undecided(Throwable cause) {
            super("deciding on interception failed", cause, false, false);
        }
    }

    /** One of the two questions whether to intercept. */
    private interface MitmQuestion {
        boolean intercept();
    }

    /**
     * The answer to {@code question}. One that fails gives none: a tunnel that no hook sees could be
     * what a filter was to refuse, so there is none either, unless {@code hook_failure_mode_allow} is on.
     */
    private boolean decidesToIntercept(MitmQuestion question, FlowContext flow, String log) throws Undecided {
        try {
            return question.intercept();
        } catch (Throwable e) {
            server.stats.hooks.httpFilters.errors.inc();
            if (server.hookFailures.passes(LOG, log, "interception", "refusing the connection", flow, e)) return false;
            throw new Undecided(e);
        }
    }

    /** The answer to a {@code CONNECT} that no filter could decide on. */
    private boolean refuseUndecided(Exchange ex) throws IOException {
        return respondDirect(ex, errorResponse(ex, HttpResponseStatus.INTERNAL_SERVER_ERROR, "Internal Server Error"), true,
                ResponseSource.PROXY);
    }

    /**
     * The TCP hooks for a raw tunnel to {@code target}, or null without a {@link TcpInterceptor}:
     * the tunnel then copies bytes as it always has. Its server name is the tunnel's own
     * ClientHello's, when one was read, never that of a session the tunnel runs inside (a {@code
     * CONNECT} stream's connection's).
     *
     * @param tlsIntercepted whether this connection terminated the client's TLS, so the tunnel's
     *     bytes are decrypted
     */
    private TcpSession tcpSession(ClientFlowContext flow, HostAndPort target, boolean tlsIntercepted) {
        TcpInterceptor interceptor = server.tcpInterceptor;
        if (interceptor == null) return null;
        ClientHello hello = flow.ownClientHello();
        String sni = hello != null ? hello.sni() : null;
        String alpn = null;
        if (tlsIntercepted && http1.socket() instanceof SSLSocket tls) {
            alpn = tls.getApplicationProtocol();
            if (sni == null) sni = requestedServerName(tls.getSession());
        }
        TcpSession session = new TcpSession(interceptor, flow, target, tlsIntercepted, sni, alpn, logPrefix);
        session.stats = server.stats.hooks.tcp;
        session.failures = server.hookFailures;
        return session;
    }

    /** The host name a TLS client asked for (SNI) in {@code session}, or null. */
    private static String requestedServerName(SSLSession session) {
        if (session instanceof ExtendedSSLSession extended) {
            for (SNIServerName name : extended.getRequestedServerNames()) {
                if (name instanceof SNIHostName host) return host.getAsciiName();
            }
        }
        return null;
    }

    /**
     * Serves plain HTTP sent after a {@code CONNECT} (a {@code ws://} WebSocket through the proxy,
     * say): its requests go to the {@code CONNECT} target, as an intercepted session's would, but
     * without TLS; the connection made for the {@code CONNECT} serves them when it can.
     */
    private boolean servePlainSession(Exchange ex, ServerConnection conn, String hostAndPort) throws IOException {
        LOG.log(Level.DEBUG, ex.log + "plain HTTP after CONNECT " + hostAndPort + ": serving it as HTTP");
        notIntercepted(ex);
        releaseHttp2Claim(ex);
        completeConnect(ex);
        mitmHostAndPort = hostAndPort;
        sessionAddress = chosenBefore(ex, hostAndPort);
        plainSession = true;
        // (Only while the session keeps it: the client's teardown may have given it up already.)
        if (conn != null && serverConnections.remove(conn.key, conn)) {
            if (conn.tlsPending) {
                // A connection (or tunnel) straight to the target: requests are origin-form there.
                // The session's own, as the tunnels its requests make are: never the shared pool's.
                conn.tlsPending = false;
                if (conn.pool != null) {
                    conn.perRequestLease = false;
                    conn.pool.discarded(conn);
                }
                conn.key = connectionKey(ex, Mode.PLAIN, hostAndPort) + PINNED;
                keepForExchange(conn.key, conn);
                sessionTakesOver(conn);
            } else if (conn.pool != null && !conn.tlsPending) {
                giveUpTaken(conn);
            } else if (conn.giveUp(this) != ServerConnection.GiveUp.NOT_OWNER) {
                conn.close();
            }
        }
        // The CONNECT exchange is over; the requests that follow are exchanges of their own.
        sessionOf(ex);
        endExchange(ex);
        server.destinations.allowance(null).run(this::serveRequests);
        return false;
    }

    // ---------------------------------------------------------------------------------------
    // CONNECT inside an intercepted session: the intercepted server is the client's HTTPS proxy
    // ---------------------------------------------------------------------------------------

    /**
     * Forwards a {@code CONNECT} that the client sent inside a session to the session's server,
     * which the client takes for its proxy (a corporate egress proxy, say), rather than tunnelling
     * to the target itself, which would bypass the proxy the client chose: an HTTPS proxy, whose
     * TLS session is intercepted, or an HTTP proxy, whose session is plain HTTP ({@link
     * #servePlainSession}). The {@code CONNECT} goes on a stream of the session's HTTP/2
     * connection to that server when there is one, else on a connection made as the session's are
     * ({@link #proxyConnection}), with the client's fields: its {@code Proxy-Authorization} is for
     * that proxy. Filters see it as any request and may answer or rewrite it. The proxy's refusal
     * ({@code 407} and its challenge, {@code 403}, ...) reaches the client as it was sent; a 2xx
     * opens the tunnel ({@link #openForwardedTunnel}).
     */
    private boolean forwardConnect(Exchange ex) throws IOException {
        HttpRequest request = ex.request;
        // Whether the tunnel's TLS is intercepted in turn, as a CONNECT to this proxy's would be.
        boolean mitm;
        try {
            mitm = server.mitmManager != null
                    && decidesToIntercept(ex.filters::proxyToServerAllowMitm, ex.flow, ex.log) && mitmManager() != null;
        } catch (Undecided e) {
            return refuseUndecided(ex);
        }
        List<String> credentials = request.headers().getAll(HttpHeaderNames.PROXY_AUTHORIZATION);
        modifyRequestHeadersToReflectProxying(ex.live, request, false, false);
        for (String credential : credentials) request.headers().add(HttpHeaderNames.PROXY_AUTHORIZATION, credential);
        HttpResponse shortCircuit = ex.filters.proxyToServerRequest(request);
        applyConnectionTokens(ex.live, request);
        if (shortCircuit != null) {
            return respondDirect(ex, shortCircuit, true, ResponseSource.FILTER);
        }
        // (Filters may have rewritten the target.)
        HostAndPort target;
        try {
            target = HostAndPort.parse(request.uri(), 443);
        } catch (IllegalArgumentException e) {
            return respondFailure(ex, new ProxyFailure.BadRequest("invalid CONNECT target"), false);
        }
        String hostAndPort = target.toString();
        // (The host rules leave no such tunnel closed: where it goes is the session's server's choice, and the target
        // is only what the client says.)
        // An HTTP/2 stream's CONNECT reaches an HTTP/1.1 proxy as HTTP/1.1.
        request.setProtocolVersion(HttpVersion.HTTP_1_1);
        Hop hop = new Hop(mitmHostAndPort, sessionAddress, !plainSession, via, request);
        ex.forwarding = hop;
        LOG.log(Level.DEBUG, ex.log + "forwarding CONNECT " + hostAndPort + " to " + hop.proxy);
        for (int attempt = 0; ; attempt++) {
            if (clientGone(ex)) throw new ClientFailure(new IOException("the client left"));
            ServerConnection conn;
            try {
                conn = proxyConnection(hop, ex, attempt == 0);
            } catch (ClientFailure e) {
                clientFailed(ex, e);
                ex.channel.close();
                return false;
            } catch (IOException e) {
                LOG.log(Level.DEBUG, ex.log + "no connection to " + hop.proxy + ": " + unwrap(e));
                return respondFailure(ex, connectFailure(hop.proxy, e), false);
            }
            boolean open;
            try {
                // (A reused connection may have been closed by the proxy while idle: retry those.)
                open = exchange(ex, conn, attempt < 3 && conn.used);
            } catch (ServerConnection.NotSent e) {
                LOG.log(Level.DEBUG, ex.log + "nothing sent on " + conn + ": " + e.getMessage());
                conn.closedByServer = true;
                conn.close();
                ex.undoHopChanges();
                continue;
            } catch (StaleConnection e) {
                if (clientGone(ex)) {
                    conn.close();
                    throw new ClientFailure(e);
                }
                LOG.log(Level.DEBUG, ex.log + "retrying on a new connection after stale " + conn);
                ex.undoHopChanges();
                requestStats(ex, conn).rqRetry.inc();
                conn.closedByServer = true;
                conn.close();
                continue;
            } catch (RuntimeException | Error e) {
                // (A tracer that threw as the attempt ended, the tunnel open or not: kept by no one.)
                conn.close();
                throw e;
            }
            HttpResponse established = ex.tunnelOpened;
            if (established != null) hop.opened(request, ex.hopChanges);
            return established == null ? open : openForwardedTunnel(ex, conn, established, target, hostAndPort, mitm);
        }
    }

    /**
     * The session's server opened the tunnel of a forwarded {@code CONNECT} on {@code tunnel}:
     * filters see its 2xx as the response, then the tunnel goes on as one this proxy opened would
     * ({@link #serveEstablished}), with {@code hop} as the way to the target: relayed as it is
     * without MITM, else as the client's first bytes decide ({@link #interceptOrTunnel}), the
     * proxy's own TLS to the target running inside the tunnel. The session inside then reaches the
     * target only through the hop ({@link #via}).
     */
    private boolean openForwardedTunnel(Exchange ex, ServerConnection tunnel, HttpResponse established,
            HostAndPort target, String hostAndPort, boolean mitm) throws IOException {
        Hop hop = ex.forwarding;
        // A 2xx to CONNECT has no body (RFC 9110 section 9.3.6).
        established.headers().remove(HttpHeaderNames.CONTENT_LENGTH);
        established.headers().remove(HttpHeaderNames.TRANSFER_ENCODING);
        // The target through the tunnel; with MITM, its TLS waits for the client's ClientHello.
        Mode mode = mitm ? Mode.TLS : Mode.TUNNEL;
        ServerConnection conn = throughTunnel(tunnel, hop, hostAndPort, ex, mode);
        try {
            ex.channel.serverConnectionInUse(conn);
        } catch (IOException e) {
            // The client reset the stream meanwhile.
            conn.close();
            ex.channel.close();
            return false;
        }
        try {
            if (mitm) {
                conn.tlsPending = true;
                connected(ex, conn);
            }
            if (!server.transparent) {
                modifyResponseHeadersToReflectProxying(ex.live, established, true);
            }
            ex.flow.hookSource(ResponseSource.SERVER);
            HttpObject o = ex.filters.serverToProxyResponse(established);
            if (o != null) {
                if (o instanceof HttpResponse r) {
                    ex.flow.hookSource(source(ResponseSource.SERVER, established, established.status().code(), r));
                }
                o = ex.filters.proxyToClientResponse(o);
            }
            if (!(o instanceof HttpResponse response)) {
                return abort(ex, conn);
            }
            if (!ex.answerConnect()) {
                closeAtLimit(conn);
                return durationReachedUnsent(ex);
            }
            applyConnectionTokens(ex.live, response);
            ex.responseStarted = true;
            writeToClient(ex.channel, () -> ex.channel.writeHead(response, response.status().code() / 100 != 2));
            ResponseSource source = source(ResponseSource.SERVER, established, established.status().code(), response);
            sent(ex, response, source);
            ex.filters.serverToProxyResponseReceived();
            if (mitm && response.status().code() / 100 == 2) {
                // Complete once the proxy knows what to do with the tunnel, as for a CONNECT to it.
                ex.connectResponse = response;
                ex.connectSource = source;
            } else {
                completed(ex, response, source);
            }
            if (response.status().code() / 100 != 2) {
                // A filter turned the tunnel into a failure.
                conn.close();
                if (!(HttpUtil.isKeepAlive(response) && ex.clientKeepAlive)) {
                    ex.channel.close();
                    return false;
                }
                return true;
            }
        } catch (IOException | RuntimeException | Error e) {
            conn.close();
            throw e;
        }
        // The session's requests may take streams on an HTTP/2 connection made inside the tunnel.
        ex.offerHttp2 = server.http2Origins != null;
        return serveEstablished(ex, conn, mitm, null, null, target, hostAndPort, DIRECT, null, hop);
    }

    /**
     * A connection to {@code hop}'s proxy for one tunnel: a stream on an HTTP/2 connection to it
     * (shared, under the key the intercepted session's requests use), an idle connection of the
     * session's ({@code sessionIdle}), or a new connection made as the session's are: by the usual
     * routes (or through the hop's own hop), with the same MITM manager's trust and settings for
     * an HTTPS proxy's TLS. An HTTP proxy is reached over plain TCP: directly, or through a tunnel
     * that chained proxies open, never as their own requests.
     */
    private ServerConnection proxyConnection(Hop hop, Exchange ex, boolean sessionIdle) throws IOException {
        // (An HTTP proxy's: the plain session's tunnel to it, kept as its pinned requests' are.)
        String key = hop.mode() + "|" + hop.proxy + (hop.tls ? tlsIdentityKey(ex, Mode.TLS, hop.proxy) : "")
                + ex.destinationAllowanceKey + (hop.tls ? "" : PINNED);
        // (The manager is asked once in a routing attempt, and before an idle connection is taken:
        // one its route no longer has is closed. A hop through another hop is reached by that hop,
        // whose tunnels the manager routes.)
        List<ChainedProxy> route = hop.parent != null ? DIRECT : hopRoute(ex, hop);
        // (What outlier detection judges the tunnel's results on: this lookup's, each time.)
        if (route != null && route != DIRECT) routeGiven(ex, route);
        if (route == null) {
            // (The session's idle tunnel to the hop's proxy goes too: no route has it now.)
            if (sessionIdle) {
                ServerConnection idle = ex.channel.multiplexed() ? takeStreamConnection(key, ex, hop.proxy)
                        : serverConnections.remove(key);
                // (Not one given up meanwhile, perhaps another client's now, or another exchange's.)
                if (idle != null && (ex.channel.multiplexed() || idle.claim(this) == ServerConnection.Claim.CLAIMED)) {
                    idle.close();
                }
            }
            throw new ConnectException("no route to " + hop.proxy);
        }
        if (sessionIdle) {
            // (The routes compared, and their identities, are taken before the idle tunnel is: none
            // of the manager's code runs while it is held. A hop through another hop is reached by
            // that hop: the tunnel compared is the one to the outermost hop. A stream's is claimed
            // as it is taken.)
            List<ChainedProxy> compared = hop.parent == null ? route : hopRoute(ex, outermost(hop));
            Map<String, ChainedProxy> comparedIdentities = compared == null ? null : identities(compared);
            // (One outlier detection ejected takes no tunnel, the idle one either.)
            if (comparedIdentities != null && hop.parent == null) {
                dropEjected(comparedIdentities, hop.proxy);
                if (server.chainedProxyHealth != null) server.chainedProxyHealth.giveWay(comparedIdentities.values(), route);
            }
            ServerConnection idle = ex.channel.multiplexed() ? takeStreamConnection(key, ex, hop.proxy)
                    : serverConnections.remove(key);
            if (!ex.channel.multiplexed() && idle != null && idle.claim(this) != ServerConnection.Claim.CLAIMED) {
                // Given up meanwhile (perhaps another client's now), or another exchange's: left alone.
                idle = null;
            }
            try {
                ChainedProxy match = null;
                boolean routed = false;
                if (idle != null) {
                    ServerConnection held = idle;
                    for (Hop h = hop; held != null && h.parent != null; h = h.parent) held = outward(held);
                    // (One whose tunnels cannot be followed stays.)
                    match = held == null || comparedIdentities == null ? null
                            : comparedIdentities.get(held.routeIdentity);
                    routed = (match != null || held == null && hop.parent != null)
                            && (hop.parent != null || goesWhereSent(ex, idle, hop.proxy));
                }
                // (Not one that hands an HTTP chained proxy its requests: the CONNECT is the proxy's.)
                if (idle != null && routed && idle.isOpen() && idle.nextHopIsOrigin()
                        && idle.take(server.upstreamLimits)) {
                    if (hop.parent == null) {
                        idle.chainedProxy = chained(match);
                        matchedRoute(ex, match, idle);
                    }
                    idle.flowContext = new FullFlowContext(ex.flow, hop.proxy, idle.chainedProxy, idle.remoteAddress,
                            idle::serverSslSession);
                    // It has waited, and may have been closed meanwhile: the CONNECT may be sent again.
                    idle.used = true;
                    return idle;
                }
            } catch (RuntimeException | Error e) {
                // (Whatever threw: the tunnel, taken from the session's and so no longer closed with
                // it, is closed here, its places in the limits with it.)
                if (idle != null) idle.close();
                throw e;
            }
            if (idle != null) idle.close();
        }
        offered(ex, route);
        route = withoutExhausted(ex, route, hop.proxy);
        if (route == null) throw ex.lastExhausted;
        if (!hop.tls) {
            ServerConnection conn = connect(hop.proxy, ex, route, Mode.TUNNEL, hop.parent);
            conn.key = key;
            return conn;
        }
        Http2Origins.Key http2Key = server.http2Origins == null ? null
                : http2Key(ex, Mode.TLS, hop.proxy, route.getFirst(), hop.parent, false);
        if (http2Key != null) {
            // (One through a proxy the manager's answer has, as it was made; through a hop, one the
            // manager still routes the outermost hop's tunnels for: routedBy.)
            java.util.function.Predicate<Http2UpstreamConnection> eligible = null;
            boolean retireRefused = true;
            if (hop.parent != null && ex.live.chainProxyManager != null) {
                Hop outer = outermost(hop);
                List<ChainedProxy> now = hopRoute(ex, outer);
                if (now == null) throw new ConnectException("no route to " + outer.proxy);
                eligible = routedBy(now, hop.parent);
            } else if (ex.live.chainProxyManager != null) {
                eligible = goesThrough(route);
                retireRefused = false;
            }
            // (A proxy's connections are its own: never coalesced with another's; this client's, so tired
            // ones too.)
            ServerConnection stream = server.http2Origins.stream(http2Key, null,
                    hop.parent != null ? null : chained(route.getFirst()), ex.flow, hop.proxy, ex.log, false,
                    ex.within(Math.max(1000, connectTimeoutMillis(ex))), eligible, retireRefused, true);
            if (stream != null) return hop.parent == null ? matchedRoute(ex, route.getFirst(), stream) : stream;
        }
        boolean offerHttp2 = ex.offerHttp2;
        // (Making a connection for an HTTP/2 key is reported back, so others stop waiting for it.)
        boolean reported = http2Key == null;
        ex.offerHttp2 = http2Key != null;
        try {
            ServerConnection conn = connect(hop.proxy, ex, route, Mode.TLS, hop.parent);
            reported = true;
            if (conn.http2) {
                Http2Origins.Key adopted = adoptionKey(ex, Mode.TLS, hop.proxy, conn, hop.parent, false, http2Key);
                ServerConnection stream;
                try (RateLimiter.Bound bound = boundByLimit(ex)) {
                    stream = server.http2Origins.adopt(conn, http2Key, adopted,
                            http2Owner(Mode.TLS, hop.parent, false), ex.flow, hop.proxy, ex.log, false, startLimit(ex));
                }
                // (The route matched on the tunnel is the stream's now, its first.)
                if (ex.routeMatchedOn == conn) ex.routeMatchedOn = stream;
                return stream;
            }
            if (http2Key != null) server.http2Origins.negotiatedHttp1(http2Key);
            conn.key = key;
            return conn;
        } finally {
            ex.offerHttp2 = offerHttp2;
            if (!reported) server.http2Origins.connectFailed(http2Key);
        }
    }

    /**
     * How long a chained proxy has at least to answer {@code CONNECT} or SOCKS, whatever the connect
     * timeout: it connects to the server before it answers, and if that is silent, says so once its own
     * timeout is up, a minute in some. Sooner, it would be taken for failed. Replaceable by tests.
     */
    static volatile int leastTunnelAnswerMillis = DefaultHttpProxyServerBootstrap.IDLE_TIMEOUT_MILLIS;

    /**
     * How long a chained proxy may take in all to open a tunnel for {@code ex}, its answers to {@code
     * CONNECT} or SOCKS: as long as connecting, though not for less than {@link
     * #leastTunnelAnswerMillis}, and no longer than the idle timeout.
     */
    private int tunnelAnswerMillis(Exchange ex) {
        return ex.within(tunnelAnswerMillis(connectTimeoutMillis(ex), server.idleTimeoutMillis()));
    }

    static int tunnelAnswerMillis(int connect, int idle) {
        int most = Math.max(connect, leastTunnelAnswerMillis);
        return idle > 0 ? Math.min(idle, most) : most;
    }

    /** Whether {@code reply} to a {@code CONNECT} is to be followed by another: not {@code 101}, which ends it, as a refusal. */
    private static boolean interim(HttpResponse reply) {
        return reply != null && reply.status().code() / 100 == 1 && reply.status().code() != 101;
    }

    /**
     * Reads the final answer to a {@code CONNECT} just written to {@code conn}. It has {@code within}
     * in all, however many interim (1xx) answers come before it: nobody but this waits for those.
     *
     * @param within how long it may take, in milliseconds
     * @return the answer, or null if the connection ended without one
     * @throws SocketTimeoutException if it did not come in time
     */
    static HttpResponse connectAnswer(ServerConnection conn, int within, HttpCodec.Limits limits) throws IOException {
        long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(within);
        // (A throttled read's wait counts against it too, the first byte's included.)
        try (RateLimiter.Bound bound = RateLimiter.bound(deadline)) {
            while (true) {
                // (Looked at before each: an interim answer may be there whenever the last was read.)
                long left = deadline - System.nanoTime();
                if (left <= 0 || !conn.awaitResponse((int) TimeUnit.NANOSECONDS.toMillis(left - 1) + 1)) {
                    throw new SocketTimeoutException("no final answer to CONNECT within " + within + " ms");
                }
                // (On a stream, an answer that comes before this thread woke at the deadline is taken: it
                // is there whole, and that late at most.)
                HttpResponse reply = conn.readResponseBy(limits, deadline);
                if (!interim(reply)) return reply;
            }
        }
    }

    /**
     * Opens a tunnel to {@code hostAndPort} through {@code hop}'s proxy, with the client's {@code
     * CONNECT} fields, for a request of the session inside a forwarded tunnel: with the proxy's TLS
     * to the server in it ({@link Mode#TLS}), offering the protocols a direct connection would, or
     * as it is.
     *
     * @throws ConnectException if the proxy refused the tunnel
     */
    private ServerConnection connectThrough(Hop hop, String hostAndPort, Exchange ex, Mode mode) throws IOException {
        // (The way to the hop reached by the usual routes is the one the routing attempt's lookup
        // gave, if it asked already: hopRoute. One through another hop goes through that hop.)
        ServerConnection tunnel = proxyConnection(hop, ex, false);
        HttpResponse reply;
        try {
            HttpRequest connect = hop.connectTo(hostAndPort);
            // (As the first one: for the chained proxy this connection goes through, if any.)
            if (tunnel.chainedProxy != null) changeForChainedProxy(connect, tunnel);
            stripRequestHeaders(ex.live, connect.headers());
            traceUpstream(ex, connect.headers());
            tunnel.writeRequestHead(connect, false, false);
            reply = connectAnswer(tunnel, tunnelAnswerMillis(ex), ex.live.limits);
            if (reply == null) throw new EOFException(hop.proxy + " closed the connection");
        } catch (IOException | RuntimeException | Error e) {
            tunnel.close();
            throw e;
        }
        if (reply.status().code() / 100 != 2) {
            tunnel.close();
            throw new ConnectException(hop.proxy + " refused CONNECT " + hostAndPort + ": " + reply.status());
        }
        ServerConnection conn = throughTunnel(tunnel, hop, hostAndPort, ex, mode);
        if (mode == Mode.TLS) {
            try {
                if (conn.in.buffered() > 0) {
                    throw new ProtocolException("unexpected data from server before TLS handshake");
                }
                HostAndPort target = HostAndPort.parse(hostAndPort, 443);
                layerServerTls(ex, conn, target, target.host(), hostAndPort, upstreamAlpn(ex.offerHttp2, sessionHello()));
            } catch (IOException | RuntimeException | Error e) {
                conn.close();
                throw e;
            }
        }
        try {
            connected(ex, conn);
        } catch (RuntimeException | Error e) {
            conn.close();
            throw e;
        }
        return conn;
    }

    /**
     * The connection to {@code hostAndPort} that {@code tunnel} carries, a tunnel through {@code
     * hop}'s proxy whose {@code CONNECT} was answered (an HTTP/1.1 connection to the proxy, or a
     * stream on an HTTP/2 one, shown as a socket), with nothing layered on it yet: its flow context
     * names the proxy as its chained proxy. Closing it closes the tunnel.
     */
    private ServerConnection throughTunnel(ServerConnection tunnel, Hop hop, String hostAndPort, Exchange ex,
            Mode mode) throws IOException {
        Socket carrier;
        ByteReader in;
        OutputStream out;
        String identity;
        try {
            identity = proxyIdentity(hop.chained);
            if (tunnel instanceof Http2UpstreamStream stream) {
                carrier = stream.tunnelSocket();
                in = new ByteReader(carrier.getInputStream(), server.ioBuffers);
                out = new PooledOutputStream(carrier.getOutputStream(), server.ioBuffers);
            } else {
                carrier = tunnel.socket;
                in = tunnel.in;
                out = tunnel.out;
            }
        } catch (IOException | RuntimeException | Error e) {
            tunnel.close();
            throw e;
        }
        ServerConnection[] holder = new ServerConnection[1];
        FullFlowContext serverContext = new FullFlowContext(ex.flow, hostAndPort, hop.chained, tunnel.remoteAddress,
                serverSession(holder));
        ex.attempt = serverContext;
        ServerConnection conn = new ServerConnection(
                mode + "|" + hostAndPort + tlsIdentityKey(ex, mode, hostAndPort) + ex.destinationAllowanceKey,
                hostAndPort, hop.chained, identity, true, carrier,
                in, out, tunnel.remoteAddress, serverContext, server.trackers);
        holder[0] = conn;
        member(ex, conn);
        conn.transport = tunnel instanceof Http2UpstreamStream ? carrier : tunnel.transport;
        conn.through = tunnel;
        conn.cluster = tunnel.cluster;
        conn.tunnelThroughProxy = true;
        conn.onDetach = () -> detach(conn);
        return conn;
    }

    /**
     * Runs the TLS handshake with the client as {@code target}, choosing its ALPN protocol as
     * {@link #mirrorAlpn} does, then serves the session's decrypted requests (HTTP/1, or HTTP/2 if
     * the client negotiates {@code h2}).
     *
     * @param ex the {@code CONNECT} exchange that started the session, which ends once the session
     *     is established (or, for a session relayed as raw TCP, is recorded when it closes)
     * @param serverAlpn the ALPN protocol the server chose when it was offered {@code h2}, else null
     */
    private void intercept(Exchange ex, ServerConnection conn, SSLSession serverSession, String serverAlpn,
            HostAndPort target, String hostAndPort) throws IOException {
        boolean http2 = server.http2;
        SSLSocket tls;
        try {
            SSLContext clientContext = connectionMitm.clientSslContextFor(ex.request, serverSession, flowContext);
            // (Named by the CONNECT: a client that sends no SNI, to an address say, names it nowhere else.)
            FullFlowContext tunnel = new FullFlowContext(flowContext, hostAndPort,
                    conn == null ? null : conn.chainedProxy, conn == null ? null : conn.remoteAddress,
                    () -> serverSession);
            try {
                tls = handshakeWithClient(clientContext, false, s -> mirrorAlpn(s, serverAlpn, http2), target.host(),
                        tunnel);
            } catch (IOException e) {
                ex.flow.clientTlsFailed(new ProxyFailure.TlsFailed(hostAndPort, e));
                throw e;
            }
        } catch (IOException | RuntimeException | Error e) {
            // The client's handshake failed: a connection to the server established for it and
            // never used goes back to its pool at once, as good as it was leased.
            if (conn != null && !conn.tlsPending && !conn.used) giveUpKept(conn);
            throw e;
        }

        mitmHostAndPort = hostAndPort;
        sessionAddress = chosenBefore(ex, hostAndPort);
        sessionServerHandshake = ex.serverHandshake;
        String raw = rawSessionReason(conn, tls, target);
        if (raw != null) {
            relayDecrypted(ex, conn, target, raw);
            return;
        }
        if (conn != null && conn.perRequestLease) {
            // Each intercepted request leases its own connection; start with this one.
            giveUpKept(conn);
        } else {
            sessionTakesOver(conn);
        }
        // The CONNECT exchange is over; the requests inside the session are exchanges of their own.
        sessionOf(ex);
        endExchange(ex);
        server.destinations.allowance(null).run(() -> {
            if (server.http2 && "h2".equals(tls.getApplicationProtocol())) serveHttp2(tls, new byte[0], target);
            else serveRequests();
        });
    }

    /**
     * Why the intercepted session on {@code tls} is relayed as raw TCP rather than served as HTTP,
     * or null to serve it as HTTP, in mitmproxy's next layer's order inside TLS: an {@code h2}
     * client is HTTP; a {@linkplain org.microproxy.HttpProxyServerBootstrap#withTcpHosts TCP
     * host} is raw; then the negotiated ALPN protocol when there is one (HTTP's, or another); else
     * the client's first decrypted bytes, which must start like an HTTP request, while a server
     * that speaks first (an SMTP banner) makes the session raw at once. Only a fresh connection to
     * the server of its own can carry raw TCP; without one the session is served as HTTP, as
     * before.
     */
    private String rawSessionReason(ServerConnection conn, SSLSocket tls, HostAndPort target) throws IOException {
        String alpn = tls.getApplicationProtocol();
        // An h2 client is served as HTTP/2 whatever the server speaks: its bytes are the proxy's.
        if (ClientHello.H2.equals(alpn)) return null;
        if (conn == null || conn.multiplexed() || conn.http2 || conn.perRequestLease || conn.used) return null;
        ClientHello hello = flowContext.getClientHello();
        if (via == null && server.tcpHosts != null && server.tcpHosts.matches(target.host(), hello == null ? null : hello.sni(),
                () -> isTarget(hello.sni(), target.toString()))) {
            return "a TCP host";
        }
        if (ClientHello.HTTP_1_1.equals(alpn) || ClientHello.HTTP_1_0.equals(alpn)) return null;
        if (alpn != null && !alpn.isEmpty()) return "ALPN " + alpn;
        ClientStart start = peekClient(conn);
        return switch (start.kind()) {
            case HTTP, CLOSED -> null;
            case TLS -> "TLS inside TLS";
            case OTHER -> start.note();
        };
    }

    /**
     * Relays an intercepted session that does not carry HTTP: its decrypted bytes go both ways
     * between the client and {@code conn}, through the TCP hooks, until both are done.
     */
    private void relayDecrypted(Exchange ex, ServerConnection conn, HostAndPort target, String why)
            throws IOException {
        LOG.log(Level.DEBUG, logPrefix + "relaying the TLS session with " + target + " as raw TCP: " + why);
        // The CONNECT exchange is over for its filters; the session is a tunnel of its own now,
        // which the access log records, as the CONNECT's, when it closes.
        ex.deferRecord = true;
        sessionOf(ex);
        endExchange(ex);
        if (!holdForTunnel(ex, conn)) {
            recordExchange(ex);
            return;
        }
        serverConnections.remove(conn.key, conn);
        if (conn.pool != null) {
            // Never to be pooled: it carries this session only.
            conn.pool.discarded(conn);
        }
        TcpSession tcp = tcpSession(flowContext, target, true);
        if (tcp != null) ex.kind = FlowRecord.Kind.TCP;
        try {
            relayCounted(http1, ex, conn, null, tcp, server.name + "-tls-tunnel-" + id, server.stats.tunnel.raw);
        } finally {
            conn.close();
            recordExchange(ex);
        }
    }

    /**
     * Intercepts a {@code CONNECT} stream of an HTTP/2 connection: the stream, shown as a socket
     * ({@link ClientChannel#tunnelSocket}), carries the client's TLS session with {@code target},
     * which a client connection of its own serves on this stream's thread, as an HTTP/1
     * connection serves its own ({@link #interceptOrTunnel}). The stream ends when that connection
     * does.
     *
     * @param serverAlpn the ALPN protocol the server chose when it was offered {@code h2}, else null
     * @param route the routes to the server, for a tunnel made after the client's first bytes
     * @param http2Key the key of HTTP/2 connections the session's requests may share, or null
     * @param via the hop through the session's server that opened the stream's tunnel (a
     *     forwarded {@code CONNECT}), or null for a tunnel this proxy opened
     */
    private boolean interceptStream(Exchange ex, ServerConnection conn, SSLSession serverSession, String serverAlpn,
            HostAndPort target, String hostAndPort, List<ChainedProxy> route, Http2Origins.Key http2Key, Hop via) {
        Socket tunnel = ex.channel.tunnelSocket();
        if (tunnel == null) {
            completeConnect(ex);
            if (conn != null) conn.close();
            ex.channel.close();
            return false;
        }
        // The session's connection takes the server connection over: the stream's end must not
        // close it once that connection has given it back to the pool.
        if (conn != null && !ex.channel.serverConnectionDone(conn)) {
            // The client reset the stream meanwhile.
            completeConnect(ex);
            conn.close();
            ex.channel.close();
            return false;
        }
        ClientConnection inner = new ClientConnection(this, tunnel, via);
        inner.tunnelPlace = ex.flow.tunnelPlace();
        inner.inheritClient(ex.flow);
        inner.authenticatedWith = ex.loginWith;
        inner.authenticatedBy = ex.live.proxyAuthenticator;
        inner.acceptedUser = ex.flow.principal();
        LOG.log(Level.DEBUG, ex.log + "intercepting " + hostAndPort + " inside the stream: " + inner.logPrefix.strip());
        inner.serveTunnel(ex, conn, serverSession, serverAlpn, target, hostAndPort, route, http2Key);
        return false;
    }

    /**
     * Chooses the client's ALPN protocol in an intercepted handshake: the server's choice when it
     * was offered {@code h2} and the client offered that choice (and the proxy may speak it to
     * clients: {@code h2} needs {@code withHttp2}), so both sides speak the same protocol, as
     * mitmproxy keeps them. Otherwise, with HTTP/2 to clients on, {@code h2} if offered, else {@code
     * http/1.1}; without it, no protocol (HTTP/1.1), as before. The handshake never fails over ALPN.
     */
    private static void mirrorAlpn(SSLSocket socket, String serverAlpn, boolean http2) {
        SSLParameters params = socket.getSSLParameters();
        params.setApplicationProtocols(http2 ? new String[] {ClientHello.H2, ClientHello.HTTP_1_1, ClientHello.HTTP_1_0}
                : new String[] {ClientHello.HTTP_1_1, ClientHello.HTTP_1_0});
        socket.setSSLParameters(params);
        socket.setHandshakeApplicationProtocolSelector((s, offered) -> clientAlpn(offered, serverAlpn, http2));
    }

    /** The ALPN protocol for a client that offered {@code offered} (see {@link #mirrorAlpn}); "" for none. */
    static String clientAlpn(List<String> offered, String serverAlpn, boolean http2) {
        if (serverAlpn != null && !serverAlpn.isEmpty() && offered.contains(serverAlpn)
                && (http2 || !ClientHello.H2.equals(serverAlpn))) {
            return serverAlpn;
        }
        if (!http2) return "";
        if (offered.contains(ClientHello.H2)) return ClientHello.H2;
        return offered.contains(ClientHello.HTTP_1_1) ? ClientHello.HTTP_1_1 : "";
    }

    /**
     * Serves the TLS session inside an intercepted {@code CONNECT} stream (this connection was made
     * by {@link #interceptStream}) until it ends, then closes the stream. The client's first bytes
     * decide, as after an HTTP/1 connection's {@code CONNECT} ({@link #interceptOrTunnel}), in a
     * tunnel this proxy opened as in one that a session's server opened ({@link #via}).
     *
     * @param ex the stream's {@code CONNECT} exchange
     */
    private void serveTunnel(Exchange ex, ServerConnection conn, SSLSession serverSession, String serverAlpn,
            HostAndPort target, String hostAndPort, List<ChainedProxy> route, Http2Origins.Key http2Key) {
        boolean connectedFired = false;
        try {
            rawSocket.setSoTimeout(server.idleTimeoutMillis());
            http1.attach(rawSocket);
            server.trackers.fire(t -> t.clientConnected(flowContext));
            connectedFired = true;
            if (conn != null) {
                // The server connection made for the CONNECT is this connection's now.
                conn.onDetach = () -> detach(conn);
                keepForExchange(conn.key, conn);
            }
            interceptOrTunnel(ex, conn, serverSession, serverAlpn, target, hostAndPort, route, http2Key);
        } catch (SocketTimeoutException e) {
            LOG.log(Level.DEBUG, logPrefix + "client connection timed out");
            server.trackers.fire(t -> t.connectionTimedOut(flowContext));
        } catch (IOException e) {
            if (!closed) {
                LOG.log(Level.DEBUG, logPrefix + "intercepted stream failed: " + e);
                server.trackers.fire(t -> t.connectionExceptionCaught(flowContext, e));
            }
        } catch (RuntimeException e) {
            LOG.log(Level.WARNING, logPrefix + "unexpected error on an intercepted stream", e);
            server.trackers.fire(t -> t.connectionExceptionCaught(flowContext, e));
        } finally {
            close();
            if (connectedFired) {
                SSLSession session = sslSession;
                server.trackers.fire(t -> t.clientDisconnected(flowContext, session));
            }
        }
    }

    /**
     * Serves the connection as HTTP/2: this thread reads the frames, and each stream runs its
     * exchange ({@link #handleStream}) on a thread of its own.
     *
     * @param socket the intercepted session / listener TLS socket, or the plain one for h2c
     * @param received bytes already read from {@code socket} that belong to HTTP/2
     * @param target the intercepted {@code CONNECT} target, or null for a forward proxy
     */
    private void serveHttp2(Socket socket, byte[] received, HostAndPort target) throws IOException {
        preCxDone();
        if (!chargeMultiplexed()) return;
        cxCarries(2);
        armLifetime(2);
        // Choose once, before concurrent streams begin (secure extended CONNECT may need
        // origin TLS even on a forward-proxy connection).
        if (target == null && server.mitmManager != null) mitmManager();
        StreamServerConnections streams = new StreamServerConnections(this, server.http2Options.maxConcurrentStreams());
        streamConnections = streams;
        // The server connection made for the CONNECT serves the first stream that wants one.
        for (ServerConnection c : List.copyOf(serverConnections.values())) {
            if (serverConnections.remove(c.key, c)) {
                streams.add(c);
                streams.release(c);
            }
        }
        Http2Connection h2 = new Http2Connection(server, this, socket, received, flowContext, logPrefix, target);
        if (tunnelKeepaliveNanos > 0) h2.keepalive(tunnelKeepaliveNanos, tunnelPingAckNanos);
        http2 = h2;
        // (After http2 is set: a limitTunnelStreams meanwhile then sees it, or this sees its limit.)
        if (tunnelStreamLimit >= 0) applyTunnelStreamLimit();
        if (closed) return;
        try {
            h2.serve();
        } finally {
            h2.awaitStreams(STREAMS_END_WAIT_NANOS);
        }
    }

    /** The scale of {@code reduce_timeouts} has changed: QUIC's idle timer follows it. (The others are read as waits start.) */
    void idleTimeoutScaled() {
        Http3Connection h3 = http3;
        if (h3 != null) h3.limitIdleTimeout();
    }

    /** Ends an HTTP/1 connection whose client takes nothing of a response ({@link Http1ClientChannel#cutIfStalled}). */
    void cutIfStalled(long now, long limit) {
        if (http1 != null) http1.cutIfStalled(now, limit);
    }

    /** An HTTP/3 connection's {@link Http3Connection#idleLimitMillis()}; null for others. */
    Integer http3IdleLimit() {
        Http3Connection h3 = http3;
        return h3 == null ? null : h3.idleLimitMillis();
    }

    /** How long a closed HTTP/2 or HTTP/3 connection waits for its streams' threads to end. */
    private static final long STREAMS_END_WAIT_NANOS = TimeUnit.SECONDS.toNanos(5);

    /**
     * Serves a QUIC connection to the HTTP/3 listener, on the calling thread, until it ends: each
     * of its request streams runs its exchange ({@link #handleStream}) on a thread of its own.
     */
    void serveHttp3(io.github.mahmoudimus.quic.QuicConnection quic, GroupConnections.Named named) {
        serveHttp3(quic, true, named);
    }

    /** Run, with {@link Tls#TEST_HOOKS}, as a connection is about to have its {@link Http3Connection}. */
    static volatile Runnable http3Begins;

    /**
     * Serves HTTP/3 to a QUIC connection, as {@link #serveHttp3(io.github.mahmoudimus.quic.QuicConnection, GroupConnections.Named)}
     * does; {@code connected} is false when trackers were told of the client before (a transparent
     * QUIC flow, decided on before its handshake).
     */
    private void serveHttp3(io.github.mahmoudimus.quic.QuicConnection quic, boolean connected, GroupConnections.Named named) {
        // (A transparent QUIC flow's was recorded when it was decided on.)
        if (flowContext.localAddress() == null) flowContext.localAddress(quic.localAddress());
        try {
            if (connected) {
                cxOpened(null);
                cxCarries(4);
                if (server.groupsLogIn) timeToLogIn();
                else if (server.groupConnections != null && (named == null || !bind(named, quic.serverName()))) {
                    // (The group was sealed, or the name moved, since the certificate was chosen.)
                    quic.close(0x0100, ""); // H3_NO_ERROR
                    return;
                }
                if (server.http3ClientTrust != null) flowContext.clientCertificate(quic.peerCertificates().getFirst());
                DownstreamConnectionLimits.Permit place = admission;
                if (place != null && server.authenticateSslClients) {
                    // (A client certificate is a login, as over TCP.)
                    List<java.security.cert.X509Certificate> chain = quic.peerCertificates();
                    if (!chain.isEmpty()) place.login(chain.getFirst().getSubjectX500Principal().getName());
                }
                server.trackers.fire(t -> t.clientConnected(flowContext));
            }
            if (server.mitmManager != null) mitmManager();
            streamConnections = new StreamServerConnections(this, server.http3Options.maxConcurrentStreams());
            // An intercepted flow's requests are for the server its SNI named; the listener's are
            // a reverse proxy's or a forward proxy's.
            Http3Connection.Role role = !connected ? Http3Connection.Role.INTERCEPTED
                    : server.reverseProxy != null ? Http3Connection.Role.REVERSE : Http3Connection.Role.FORWARD;
            HostAndPort target = role == Http3Connection.Role.INTERCEPTED ? HostAndPort.parse(mitmHostAndPort, 443) : null;
            Runnable hook = http3Begins;
            if (Tls.TEST_HOOKS && hook != null) hook.run();
            Http3Connection h3 = new Http3Connection(server, this, quic, flowContext, logPrefix, role, target);
            http3 = h3;
            armLifetime(3);
            if (!closed) h3.serve();
        } catch (RuntimeException e) {
            LOG.log(Level.WARNING, logPrefix + "unexpected error on HTTP/3 connection", e);
            server.trackers.fire(t -> t.connectionExceptionCaught(flowContext, e));
        } finally {
            try {
                close();
                quic.close();
                Http3Connection h3 = http3;
                if (h3 != null) h3.awaitStreams(STREAMS_END_WAIT_NANOS);
                if (countsBytes()) {
                    // QUIC counts its datagrams' bytes itself; they are added once, as the connection ends.
                    io.github.mahmoudimus.quic.QuicConnection.Stats bytes = quic.stats();
                    server.stats.http.cxRxBytes.add(bytes.receivedBytes());
                    server.stats.http.cxTxBytes.add(bytes.sentBytes());
                }
                cxClosed(!server.isStopping());
                endQuicFilters(true);
                server.trackers.fire(t -> t.clientDisconnected(flowContext, null));
            } finally {
                server.unregister(this);
            }
        }
    }

    // ---------------------------------------------------------------------------------------
    // Transparent QUIC: a client flow of the transparent QUIC listener
    // ---------------------------------------------------------------------------------------

    /** What the transparent QUIC listener (or a CONNECT-UDP flow) does with a client's QUIC. */
    enum QuicVerdict {
        /** Serve it HTTP/3 with a certificate the proxy issues. */
        INTERCEPT,
        /**
         * Terminate it with a certificate the proxy issues and relay its streams and datagrams to
         * a connection of the proxy's to the server, through the QUIC hooks ({@link QuicSession}).
         */
        STREAMS,
        /** Relay its datagrams to the server untouched. */
        RELAY,
        /** Drop its datagrams: refused. */
        DROP
    }

    /** A decision on a transparent QUIC flow, and why (null when it is intercepted as HTTP/3). */
    record QuicDecision(QuicVerdict verdict, String reason) {}

    /**
     * Decides on a new client flow of the transparent QUIC listener ({@link TransparentQuicListener}),
     * or on the QUIC inside a CONNECT-UDP flow ({@link MasqueQuic}), from the ClientHello of its
     * Initial packets, by the rules and hooks that decide on a transparent TLS connection: a {@code
     * CONNECT} to {@code hostAndPort} is made up for it (and reported to trackers), the
     * authenticator is asked about a client without credentials (unless the CONNECT-UDP request
     * was authenticated), filters are made for it ({@code clientToProxyRequest} may refuse it,
     * {@code proxyToServerAllowMitm()} decline interception), then the host rules (against {@code
     * hostAndPort} and the SNI on its port), the client's ALPN ({@code h3} is served as HTTP/3; other
     * protocols are intercepted stream by stream only with a {@link
     * org.microproxy.quic.QuicInterceptor}, or for the QUIC hosts, which are so whatever their
     * ALPN), {@link MitmManager#shouldIntercept} and {@code proxyToServerAllowMitm(hello)}. Runs on a
     * thread of the flows', before any of the flow's datagrams go anywhere.
     *
     * @param canIntercept whether the listener can present a certificate (a CA to issue one)
     * @param masque whether the QUIC came in a CONNECT-UDP flow, whose target {@code hostAndPort} is
     */
    QuicDecision decideTransparentQuic(ClientHello hello, String hostAndPort, boolean canIntercept, boolean masque) {
        idle = false;
        if (!masque && flowContext.localAddress() == null) {
            TransparentQuicListener listener = server.transparentQuicListener();
            if (listener != null) flowContext.localAddress(listener.localAddress());
        }
        flowContext.transparentQuic();
        flowContext.clientHello(hello);
        flowContext.startExchange();
        transparentSession = true;
        helloBegan = System.nanoTime();
        server.trackers.fire(t -> t.clientConnected(flowContext));
        HttpRequest connect = new DefaultHttpRequest(HttpVersion.HTTP_1_1, HttpMethod.CONNECT, hostAndPort);
        connect.headers().set(HttpHeaderNames.HOST, hostAndPort);
        if (!server.trackers.isEmpty()) quicConnect = copy(connect);
        QuicDecision decision;
        try {
            decision = decideQuic(connect, hello, hostAndPort, canIntercept);
        } catch (Undecided e) {
            decision = new QuicDecision(QuicVerdict.DROP, "the decision failed");
        } catch (RuntimeException e) {
            // (The authenticator and the filters' request hook are asked in there too.)
            LOG.log(Level.WARNING, logPrefix + "deciding on a transparent QUIC flow threw; dropping it", e);
            decision = new QuicDecision(QuicVerdict.DROP, "the decision failed");
        }
        if (decision.verdict() == QuicVerdict.INTERCEPT) {
            // The session's requests go to the server the SNI names, as an intercepted CONNECT's do;
            // a CONNECT-UDP flow to an IP address goes there by the SNI's name (the server's
            // certificate names it), at the flow's address ({@link #pinnedServer}).
            HostAndPort target = HostAndPort.parse(hostAndPort, 443);
            mitmHostAndPort = masque && Tls.isIpLiteral(target.host())
                    ? new HostAndPort(hello.sni(), target.port()).toString() : hostAndPort;
        }
        QuicDecision decided = decision;
        quicVerdict = decided.verdict();
        flowContext.setResponseCodeDetails(switch (decided.verdict()) {
            case INTERCEPT -> "quic_intercepted";
            case STREAMS -> "quic_streams";
            case RELAY -> "quic_relayed";
            case DROP -> "quic_dropped";
        });
        server.trackers.fire(t -> t.transparentQuicFlowDecided(flowContext, hello,
                decided.verdict() == QuicVerdict.INTERCEPT || decided.verdict() == QuicVerdict.STREAMS,
                decided.reason()));
        return decision;
    }

    private QuicDecision decideQuic(HttpRequest connect, ClientHello hello, String hostAndPort, boolean canIntercept)
            throws Undecided {
        LiveSettings live = server.live();
        quicBy = live;
        quicLoginBy = live.proxyAuthenticator;
        if (!server.trackers.isEmpty()) {
            HttpRequest snapshot = copy(connect);
            server.trackers.fire(t -> t.requestReceivedFromClient(flowContext, snapshot));
        }
        if (live.proxyAuthenticator != null && !authenticated
                && !recordAuthentication(live, live.proxyAuthenticator.authenticate(connect, flowContext))) {
            // A redirected client cannot send credentials (as over transparent TLS).
            flowContext.addResponseFlag(ResponseFlag.UNAUTHORIZED_EXTERNAL_SERVICE);
            return new QuicDecision(QuicVerdict.DROP, "the authenticator refused a client without credentials");
        }
        String principal = flowContext.principal();
        if (principal != null && live.proxyAuthenticator != null) {
            // The credential may be used from some addresses only, as for any request (and its upstream list is
            // judged where the flow's datagrams are sent, in this client's scope: see QuicFlows).
            org.microproxy.CredentialBinding binding = live.proxyAuthenticator.credentials().get(principal);
            if (binding != null && !binding.permitsSource(flowContext.getClientAddress())) {
                server.decisions.enter(flowContext, live).run(() -> {
                    HostAndPort named = HostAndPort.parse(hostAndPort, 443);
                    server.destinations.sourceDenied(named.host(), named.port());
                });
                return new QuicDecision(QuicVerdict.DROP, "the credential is not for this client address");
            }
        }
        HttpFilters filters = NOOP;
        if (live.filtersSource.getClass() != HttpFiltersSourceAdapter.class) {
            HttpRequest original = copy(connect);
            flowContext.openFilterConfigs();
            filters = live.filtersSource.filterRequest(original, flowContext);
            if (filters instanceof HttpFiltersBuilder.Built built) filters = built.filterRequest(original, flowContext);
            if (filters == null) filters = NOOP;
        }
        flowContext.fixFilterConfigs();
        quicFilters = filters;
        if (filters.clientToProxyRequest(connect) != null) {
            return new QuicDecision(QuicVerdict.DROP, "a filter answered its CONNECT");
        }
        quicDestinationAllowance = destinationAllowance(filters, logPrefix);
        if (server.mitmManager == null) return new QuicDecision(QuicVerdict.RELAY, "no MITM manager");
        HttpFilters asked = filters;
        if (!decidesToIntercept(asked::proxyToServerAllowMitm, flowContext, logPrefix)) {
            return new QuicDecision(QuicVerdict.RELAY, "a filter declined (CONNECT)");
        }
        if (mitmManager() == null) return new QuicDecision(QuicVerdict.RELAY, "no MITM manager for the connection");
        HostAndPort target = HostAndPort.parse(hostAndPort, 443);
        String sniName = hello.sni() == null ? null : new HostAndPort(hello.sni(), target.port()).toString();
        if (server.hostRules != null && server.hostRules.ignored(hostAndPort, sniName, () -> isTarget(hello.sni(), hostAndPort))) {
            return new QuicDecision(QuicVerdict.RELAY, "an ignored host (SNI " + hello.sni() + ")");
        }
        boolean quicHost = server.quicHosts != null && server.quicHosts.matches(target.host(), hello.sni(),
                () -> isTarget(hello.sni(), hostAndPort));
        boolean http3 = !quicHost && hello.offersAlpn(TransparentQuicListener.H3);
        if (!http3 && !quicHost && server.quicInterceptor == null) {
            return new QuicDecision(QuicVerdict.RELAY, "the client offers no HTTP/3 (ALPN " + hello.alpnProtocols() + ")");
        }
        if (hello.sni() == null) {
            // A flow of a CONNECT-UDP request to an IP address: no name for a certificate.
            return new QuicDecision(QuicVerdict.RELAY, "a ClientHello without SNI");
        }
        if (!canIntercept) {
            return new QuicDecision(QuicVerdict.RELAY, "no CertificateAuthorityMitmManager to issue a certificate for QUIC");
        }
        MitmManager manager = connectionMitm;
        if (!decidesToIntercept(() -> manager.shouldIntercept(hello, flowContext), flowContext, logPrefix)) {
            return new QuicDecision(QuicVerdict.RELAY, "the MITM manager declined");
        }
        if (!decidesToIntercept(() -> asked.proxyToServerAllowMitm(hello), flowContext, logPrefix)) {
            return new QuicDecision(QuicVerdict.RELAY, "a filter declined");
        }
        if (http3) return new QuicDecision(QuicVerdict.INTERCEPT, null);
        return new QuicDecision(QuicVerdict.STREAMS, quicHost ? "a QUIC host" : "ALPN " + hello.alpnProtocols());
    }

    /**
     * The proxy's QUIC connection to the server of a flow intercepted stream by stream ({@link
     * QuicVerdict#STREAMS}), made before the client's handshake completes: the client's server name
     * and ALPN protocols, the server validated with the MITM manager's server trust (as HTTP/3 to
     * servers is), from a UDP socket of its own. Waits up to {@code timeout} for the handshake.
     *
     * @throws IOException if the handshake fails or times out, or the manager's trust cannot be used
     */
    QuicSession.Upstream connectQuic(ClientHello hello, HostAndPort destination, InetSocketAddress address,
            java.time.Duration timeout) throws IOException {
        String hostAndPort = destination.toString();
        javax.net.ssl.X509TrustManager trust = connectionMitm.serverTrustManager(hello.sni(), destination.port(),
                new FullFlowContext(flowContext, hostAndPort, null, address));
        if (trust == null) {
            throw new IOException("the MITM manager's server trust cannot validate a QUIC handshake");
        }
        quicServerFlow = new FullFlowContext(flowContext, hostAndPort, null, address);
        server.destinations.verifyDatagrams(address, destination.host());
        return QuicSession.connect(server, hello, trust, address, timeout);
    }

    /**
     * Serves a flow intercepted stream by stream once its handshake with the proxy completed: its
     * streams and datagrams go to {@code upstream} through the QUIC hooks until either side closes.
     */
    void serveQuicStreams(io.github.mahmoudimus.quic.QuicConnection quic, QuicSession.Upstream upstream, boolean masque) {
        FullFlowContext serverFlow = quicServerFlow;
        boolean completed = false;
        try {
            server.trackers.fire(t -> t.serverConnected(serverFlow, serverFlow.getRemoteAddress()));
            HostAndPort target = HostAndPort.parse(serverFlow.getServerHostAndPort(), 443);
            InetSocketAddress client = flowContext.getClientAddress();
            QuicSession session = new QuicSession(server.quicInterceptor, server.quicFraming, quic,
                    upstream.connection(), flowContext, target, serverFlow.getRemoteAddress(), masque, logPrefix,
                    server.stats, server.hookFailures,
                    () -> server.bodiesOf(client == null ? null : client.getAddress(), bodyFloor));
            quicSession = session;
            // (Both ways: the client chose the server.)
            Http3Listener.growSendWindow(quic, permit());
            Http3Listener.growSendWindow(upstream.connection(), permit());
            if (!closed) session.run();
            completed = true;
        } catch (RuntimeException e) {
            LOG.log(Level.WARNING, logPrefix + "unexpected error relaying QUIC streams", e);
            server.trackers.fire(t -> t.connectionExceptionCaught(flowContext, e));
        } finally {
            try {
                releaseQuic();
                closed = true;
                quic.close();
                upstream.close();
                server.trackers.fire(t -> t.serverDisconnected(serverFlow, serverFlow.getRemoteAddress()));
                endQuicFilters(completed);
                recordQuicFlow(FlowRecord.Kind.QUIC, serverFlow);
                server.trackers.fire(t -> t.clientDisconnected(flowContext, null));
            } finally {
                server.unregister(this);
            }
        }
    }

    /**
     * Serves an intercepted transparent QUIC flow, once its handshake with the proxy completed:
     * HTTP/3, whose requests go to the server its SNI named ({@link #decideTransparentQuic}).
     */
    void serveTransparentQuic(io.github.mahmoudimus.quic.QuicConnection quic) {
        // (With a place of its own it was charged with it.)
        if (admission == null && !chargeMultiplexed()) {
            quic.close(0x0107, "too many connections"); // H3_EXCESSIVE_LOAD
            endTransparentQuic(false);
            server.unregister(this);
            return;
        }
        // (Others' requests try HTTP/3 to that server, too. A single datagram, with any name in it and any source address,
        // proves no client: one that comes with 0-RTT data has completed a handshake before, which counted then.)
        if (server.http3Origins != null && quic.isHandshakeComplete()) server.http3Origins.spoke(mitmHostAndPort);
        serveHttp3(quic, false, null);
    }

    /**
     * A transparent QUIC flow that is not served ({@link #serveTransparentQuic}) has ended: relayed
     * until idle, dropped, or intercepted but never connected. Tells the filters and trackers.
     */
    void endTransparentQuic(boolean completed) {
        releaseQuic();
        closed = true;
        releaseAdmission();
        endQuicFilters(completed);
        QuicVerdict verdict = quicVerdict;
        if (verdict != null) {
            recordQuicFlow(verdict == QuicVerdict.STREAMS ? FlowRecord.Kind.QUIC : FlowRecord.Kind.QUIC_RELAY,
                    quicServerFlow);
        }
        server.trackers.fire(t -> t.clientDisconnected(flowContext, null));
    }

    /** The settings a transparent QUIC flow was decided by, and what judges it again while it lasts. */
    private volatile LiveSettings quicBy;
    private volatile org.microproxy.ProxyAuthenticator quicLoginBy;
    private volatile DefaultHttpProxyServer.Held quicHeld;

    /**
     * Has this transparent QUIC flow, let through to {@code hostAndPort} at {@code remote}, judged again when the settings
     * change, until it ends; {@code ends} ends it. False if they have changed since it was decided on, and do not allow it.
     *
     * @param masque whether it came in a CONNECT-UDP flow, whose exchange answers for the login
     */
    boolean holdQuic(String hostAndPort, InetSocketAddress remote, boolean masque, Runnable ends) {
        DefaultHttpProxyServer.Held held = new DefaultHttpProxyServer.Held() {
            @Override
            public DefaultHttpProxyServer.Judged judgeAgain(LiveSettings now) {
                DefaultHttpProxyServer.Judged judged = judgeQuic(now, hostAndPort, remote, masque);
                if (judged != DefaultHttpProxyServer.Judged.GOES_ON) {
                    settingsEnd(flowContext);
                    ends.run();
                }
                return judged;
            }

            @Override
            public String toString() {
                return "a QUIC flow of client connection " + id;
            }
        };
        quicHeld = held;
        server.held.add(held);
        // (It has ended as it began: endTransparentQuic found nothing to release.)
        if (closed) releaseQuic();
        LiveSettings now = server.live();
        if (now == quicBy || judgeQuic(now, hostAndPort, remote, masque) == DefaultHttpProxyServer.Judged.GOES_ON) return true;
        settingsEnd(flowContext);
        releaseQuic();
        return false;
    }

    private void releaseQuic() {
        DefaultHttpProxyServer.Held held = quicHeld;
        if (held != null) server.held.remove(held);
    }

    private DefaultHttpProxyServer.Judged judgeQuic(LiveSettings now, String hostAndPort, InetSocketAddress remote, boolean masque) {
        try {
            return server.decisions.enter(flowContext, now).and(() -> server.destinations.allowance(quicDestinationAllowance)).call(() -> {
                org.microproxy.ProxyAuthenticator login = now.proxyAuthenticator;
                if (login != null && !masque) {
                    // (Such a client cannot send a login: it was let in without.)
                    if (login != quicLoginBy && !now.loginsAgain.letsIn(null, flowContext.principal(), flowContext)) {
                        return DefaultHttpProxyServer.Judged.ENDED;
                    }
                    quicLoginBy = login;
                    if (!permitsSource(login, flowContext.principal(), flowContext)) return DefaultHttpProxyServer.Judged.ENDED;
                }
                return server.destinations.admits(hostAndPort, remote, false, true) ? DefaultHttpProxyServer.Judged.GOES_ON
                        : DefaultHttpProxyServer.Judged.ENDED;
            });
        } catch (java.util.concurrent.TimeoutException e) {
            return DefaultHttpProxyServer.Judged.UNJUDGED;
        } catch (LoginsAgain.ReplacedException e) {
            return judgeQuic(server.live(), hostAndPort, remote, masque);
        } catch (RuntimeException e) {
            LOG.log(Level.WARNING, logPrefix + "judging a QUIC flow by changed settings failed; ending it", e);
            return DefaultHttpProxyServer.Judged.ENDED;
        }
    }

    private static boolean permitsSource(org.microproxy.ProxyAuthenticator login, String user, ClientFlowContext flow) {
        org.microproxy.CredentialBinding binding = user == null ? null : login.credentials().get(user);
        return binding == null || binding.permitsSource(flow.getClientAddress());
    }

    /** The record of {@code flow} says that changed settings end it, whatever it is called as it ends. */
    private static void settingsEnd(ClientFlowContext flow) {
        flow.addResponseFlag(ResponseFlag.DOWNSTREAM_CONNECTION_TERMINATION);
        flow.setResponseCodeDetails("settings_changed");
    }

    /** Extra destination CIDR blocks granted to this transparent QUIC flow by its made-up {@code CONNECT}'s filters. */
    DestinationPolicy.Allowance quicDestinationAllowance() {
        return quicDestinationAllowance;
    }

    /** Tells the made-up CONNECT's filters, once, that the flow is over. */
    private void endQuicFilters(boolean completed) {
        quicDestinationAllowance = DestinationPolicy.Allowance.NONE;
        HttpFilters filters = quicFilters;
        quicFilters = null;
        if (filters == null) return;
        try {
            filters.exchangeEnded(completed);
        } catch (RuntimeException e) {
            LOG.log(Level.WARNING, logPrefix + "exchangeEnded threw", e);
        }
    }

    /**
     * Whether {@code Alt-Svc} loses its HTTP/3 alternatives on the way to this exchange's client:
     * for a client whose traffic was redirected to the proxy (transparent TLS or QUIC, or HTTP
     * routed by {@code Host}), by the transparent default, which keeps them when a transparent QUIC
     * listener sees that client's QUIC too; for a client of the explicit proxy, by the usual one.
     */
    private boolean stripsAltSvcH3(Exchange ex) {
        boolean redirected = transparentSession || (server.transparent && server.reverseProxy == null
                && mitmHostAndPort == null && !ProxyUtils.isCONNECT(ex.request)
                && !ProxyUtils.isAbsoluteUri(ex.originalUri));
        return redirected ? server.stripAltSvcH3Transparent : server.stripAltSvcH3;
    }

    /**
     * Handles one HTTP/2 or HTTP/3 stream's request, on the stream's own thread: the same exchange
     * logic as any request. Returns false if the exchange closed (reset) its stream.
     */
    boolean handleStream(ClientChannel channel, HttpRequest request) throws IOException {
        InvertingProxyListener.Connection calls = agentCalls;
        if (calls == null) {
            try {
                return handleRequest(channel, request);
            } finally {
                DownstreamConnectionLimits.Permit place = channel.flowContext().tunnelPlace();
                if (place != null) place.release();
            }
        }
        boolean more = calls.serve(channel, request);
        if (!more && calls.refusedTooOften()) stopAgentCalls();
        return more;
    }

    /** Forgets a server connection that closed. */
    private void detach(ServerConnection c) {
        serverConnections.remove(c.key, c);
        StreamServerConnections streams = streamConnections;
        if (streams != null) streams.remove(c);
    }

    /**
     * Gives up {@code conn}, the connection at hand for a request that is not sent on it after all
     * (null for none): a stream ends, and a stream's idle connection of the client's goes back to it.
     */
    /**
     * Gives back a retained connection at hand that the request does not take, for the route's
     * other candidates: as {@link #giveBack} does, but one leased from the shared pool goes back to
     * the pool, where another candidate's lease may take its place at the pool's limits.
     */
    private void giveBackForTheRoute(Exchange ex, ServerConnection conn) {
        if (conn.pool == null || conn.multiplexed() || conn.hasUnsolicitedInput()) {
            giveBack(conn);
            return;
        }
        // Forgotten first, then finished, as giveUpTaken does: never idle among the client's, where
        // another of its streams could take it while it goes to the pool. (If the client's teardown
        // forgot it first, the teardown gave it up.)
        StreamServerConnections streams = streamConnections;
        boolean owned = ex.channel.multiplexed() ? streams != null && streams.remove(conn)
                : serverConnections.remove(conn.key, conn);
        if (owned) giveUpTaken(conn);
    }

    /**
     * The upstream the circuit breakers count {@code proxy}'s use of to {@code hostAndPort} under
     * ({@link UpstreamCircuitBreakers#upstreamKey}), or null if its getters throw.
     */
    private static String breakerKey(ChainedProxy proxy, String hostAndPort) {
        try {
            return UpstreamCircuitBreakers.upstreamKey(proxy, hostAndPort);
        } catch (RuntimeException e) {
            return null;
        }
    }

    private void giveBack(ServerConnection conn) {
        // (A session's connection the client's teardown gave up while the exchange had it was closed then.)
        if (conn == null) return;
        if (conn.multiplexed()) {
            conn.close();
            return;
        }
        if (conn.hasUnsolicitedInput()) {
            // Poisoned by bytes no request asked for.
            conn.close();
            return;
        }
        // The session's (a stream's too) again: idle as reuse() leaves one, watched, and closed at
        // its age, or now when that passed while the exchange had it (or the client's teardown
        // gave it up meanwhile).
        switch (conn.finish(this, server.upstreamLimits, false)) {
            case CLOSE -> conn.close();
            case NOT_OWNER -> { }
            case KEPT -> {
                StreamServerConnections streams = streamConnections;
                if (streams != null) streams.release(conn);
            }
        }
    }

    /**
     * An idle server connection for {@code key} that a stream's exchange can have to itself, or
     * null; it now records that exchange's flow.
     */
    private ServerConnection takeStreamConnection(String key, Exchange ex, String hostAndPort) {
        ServerConnection conn = streamConnections.take(key);
        // (Given up by the client's teardown meanwhile: perhaps another client's now, left alone.)
        if (conn != null && conn.claim(this) != ServerConnection.Claim.CLAIMED) conn = null;
        if (conn != null) {
            ServerConnection leased = conn;
            conn.flowContext = new FullFlowContext(ex.flow, hostAndPort, conn.chainedProxy, conn.remoteAddress,
                    leased::serverSslSession);
        }
        return conn;
    }

    // ---------------------------------------------------------------------------------------
    // Connecting to servers
    // ---------------------------------------------------------------------------------------

    /** The MITM manager for this connection, chosen when first needed; null if it declined. */
    private MitmManager mitmManager() {
        mitmLock.lock();
        try {
            if (!mitmChosen) {
                connectionMitm = server.mitmManager.forConnection(flowContext);
                mitmChosen = true;
            }
            return connectionMitm;
        } finally {
            mitmLock.unlock();
        }
    }

    /**
     * Whether server connections for {@code mode} come from the shared pool: never the tunnels
     * through an intercepted proxy, opened with one client's credentials.
     */
    private boolean usesPool(Mode mode) {
        return via == null && poolShares(mode);
    }

    /** Whether the shared pool may hand connections for {@code mode} made for this client to others. */
    private boolean poolShares(Mode mode) {
        // A PROXY header names one client, so connections that carry it are never shared; nor are
        // TLS connections set up by a manager that may decide differently for each client.
        return server.pool != null && !server.sendProxyProtocol
                && (mode == Mode.PLAIN || (mode == Mode.TLS && server.poolSharedMitmConnections
                        && (connectionMitm == null || !SERVER_TLS_PER_CLIENT.get(connectionMitm.getClass()))));
    }

    /**
     * The pool key part that keeps TLS connections made with a manager chosen for this connection
     * away from clients given another manager.
     */
    private String mitmPoolKey(Mode mode) {
        return mode == Mode.TLS && connectionMitm != server.mitmManager
                ? "|mitm" + server.mitmManagerId(connectionMitm) : "";
    }

    /** Whether pooled connections for {@code mode} are returned after every request. */
    private boolean leasesPerRequest(Mode mode) {
        return mode == Mode.PLAIN || server.poolPerRequestInMitm;
    }

    /**
     * Leases a server connection from the shared pool, creating one (counted against the pool's
     * limits) when no idle connection exists for this target and route.
     */
    private ServerConnection lease(String hostAndPort, Exchange ex, List<ChainedProxy> route, Mode mode)
            throws IOException {
        return lease(hostAndPort, ex, route, mode, 0, null, false);
    }

    /**
     * Leases as {@link #lease(String, Exchange, List, Mode)} does, after {@code priorFailures}
     * failed attempts (the last with {@code prior}) at the routes before {@code route}, as {@link
     * #connect(String, Exchange, List, Mode, Hop, int, IOException)} counts them. With {@code
     * reserved}, the caller holds a reservation for the host already, handed over from a failed
     * attempt ({@link SharedConnectionPool#handOver}): the new connection takes it.
     */
    private ServerConnection lease(String hostAndPort, Exchange ex, List<ChainedProxy> route, Mode mode,
            int priorFailures, IOException prior, boolean reserved) throws IOException {
        return lease(hostAndPort, ex, route, mode, priorFailures, prior, reserved, false, false, null);
    }

    /**
     * Leases as {@link #lease(String, Exchange, List, Mode)} does, or, with {@code priorKnowledge}
     * (a reverse proxy's {@code h2c://} upstream, {@code mode} plain), a connection for HTTP/2 with
     * prior knowledge: made as a tunnel (through an HTTP chained proxy, a {@code CONNECT}), and
     * pooled apart from HTTP/1.1 connections, though the per-host limit counts them all. With {@code
     * fresh}, none of the pool's idle connections is taken. If the pool has no place, a stream of
     * {@code existing}'s, if any.
     */
    private ServerConnection lease(String hostAndPort, Exchange ex, List<ChainedProxy> route, Mode mode,
            boolean priorKnowledge, boolean fresh, Existing existing) throws IOException {
        return lease(hostAndPort, ex, route, mode, 0, null, false, priorKnowledge, fresh, existing);
    }

    private ServerConnection lease(String hostAndPort, Exchange ex, List<ChainedProxy> route, Mode mode,
            int priorFailures, IOException prior, boolean reserved, boolean priorKnowledge, boolean fresh, Existing existing)
            throws IOException {
        // (One limit for a host, however it is written. Connections are kept by the name they were made
        // for: with DNS search domains, "db" and "db." may be two servers.)
        String hostKey = mode + "|" + HostNames.ofAuthority(hostAndPort);
        String madeFor = mode + "|" + hostAndPort;
        String managerKey;
        String routeKey = null;
        ChainedProxy chosen = null;
        String chosenIdentity = null;
        String addressKey = "";
        try {
            // A pooled connection to an upstream outlier detection ejected is not reused either.
            List<ChainedProxy> healthy = healthyRoute(route, hostAndPort);
            if (healthy == null && !reserved) throw new OutlierDetector.Ejected(hostAndPort);
            if (healthy != null) route = healthy;
            // (The TLS identity and per-exchange allowance keep connections apart, while the per-host
            // limit counts them all.)
            managerKey = mitmPoolKey(mode) + tlsIdentityKey(ex, mode, hostAndPort) + ex.destinationAllowanceKey
                    + (priorKnowledge ? "|h2c" : "");
            if (!reserved) {
                // (What the chained proxy's getters say is taken before a connection is leased: none
                // of its code runs between the pool handing one over and the lease being this
                // exchange's.)
                routeKey = routeKey(route.getFirst());
                // (Another object for the same proxy may have made a pooled connection: the request
                // gets its own one's filter, and the connection that object's identity.)
                chosen = chained(route.getFirst());
                // (The same proxy object's: its identity is its route key.)
                chosenIdentity = via == null ? routeKey : null;
                if (via == null && chosen == null) addressKey = chosenKey(ex, hostAndPort);
            }
        } catch (Throwable t) {
            // (A reservation handed over is never left, whatever threw before the connect takes it.)
            if (reserved) server.pool.cancel(hostKey);
            throw t;
        }
        String poolKey = madeFor + "|" + routeKey + managerKey + addressKey;
        int wait = Math.max(1000, server.getConnectTimeout());
        ServerConnection conn = null;
        // (With a tired connection to take a stream on instead, it does not wait for a place.)
        boolean tired = !reserved && existing != null && server.http2Origins.tired(existing.key);
        while (!reserved) {
            try {
                conn = server.pool.acquire(poolKey, hostKey, tired ? 0 : ex.within(wait), this, fresh);
                break;
            } catch (SharedConnectionPool.PoolExhaustedException e) {
                // (Waited until its duration limit: nothing is taken after it.)
                if (ex.durationUp()) throw e;
                ServerConnection stream = stream(existing, ex, hostAndPort, route.getFirst());
                if (stream != null) return stream;
                if (!tired) throw e;
                tired = false;
            }
        }
        while (conn != null && ownEjected(conn)) {
            // (Made through another spelling of the proxy, one outlier detection ejected: the pool
            // key, by the numeric address, does not tell them apart. It goes, its place in the pool
            // with it, and the lease is a miss, or another of the pool's.)
            ServerConnection.forEachOnItsOwn(List.of(conn), ServerConnection::close);
            conn = server.pool.acquire(poolKey, hostKey, ex.within(wait), this);
        }
        if (conn != null) {
            if (LOG.isLoggable(Level.DEBUG)) {
                LOG.log(Level.DEBUG, ex.log + "reusing a pooled connection to " + hostAndPort + " (" + routeKey + ")");
            }
            ServerConnection leased = conn;
            if (conn.file() != null) conn.file().usedBy(permit());
            if (via == null) {
                conn.chainedProxy = chosen;
                conn.routeIdentity = chosenIdentity;
                // (The route the connection is leased for: outlier detection judges it as the
                // upstream the connection was made through, under the key recorded then.)
                ex.routeMatched = route.getFirst();
                ex.routeMatchedOn = conn;
            }
            conn.flowContext = new FullFlowContext(ex.flow, hostAndPort, conn.chainedProxy, conn.remoteAddress,
                    leased::serverSslSession);
        } else {
            boolean made = false;
            try {
                conn = connect(hostAndPort, ex, route, priorKnowledge ? Mode.TUNNEL : mode, via, priorFailures,
                        prior, existing);
                made = true;
            } finally {
                // (Errors too: the reservation is never left.)
                if (!made) server.pool.cancel(hostKey);
            }
            boolean held = false;
            try {
                if (conn.multiplexed()) {
                    // A stream to a chained HTTP/2 proxy: its connection is shared already, never pooled.
                    server.pool.cancel(hostKey);
                    held = true;
                    return conn;
                }
                ChainedProxy actual = conn.chainedProxy == null
                        ? ChainedProxyAdapter.FALLBACK_TO_DIRECT_CONNECTION : conn.chainedProxy;
                // (What it went through as it was made: the proxy's getters are not asked again.)
                String actualKey = conn.routeIdentity != null ? conn.routeIdentity : routeKey(actual);
                server.pool.register(conn, madeFor + "|" + actualKey + managerKey + conn.chosenKey, hostKey);
                held = true;
            } finally {
                if (!held) {
                    // (A chained proxy's methods threw: the connection made goes, and its place in
                    // the pool, even if closing it throws too.)
                    try {
                        conn.close();
                    } finally {
                        server.pool.cancel(hostKey);
                    }
                }
            }
        }
        ServerConnection leased = conn;
        leased.onDetach = () -> detach(leased);
        leased.perRequestLease = leasesPerRequest(mode);
        return leased;
    }

    /** The chained proxy that {@code route} is, or null for the direct connection. */
    private static ChainedProxy chained(ChainedProxy route) {
        return route == ChainedProxyAdapter.FALLBACK_TO_DIRECT_CONNECTION ? null : route;
    }

    /**
     * Identifies the route part of a pool key: direct, or which chained proxy, and as whom (its
     * credentials and the local address).
     */
    /**
     * Whether {@code route} has the chained proxy {@code proxy} (null for a direct connection), by
     * what it is, not by its object: a manager may give a new object for it at each call.
     */
    private static boolean routeHas(List<ChainedProxy> route, ChainedProxy proxy) {
        return routeMatch(route, proxy) != null;
    }

    /**
     * The candidate of {@code route} that is the chained proxy {@code proxy} (null for a direct
     * connection), by what it is, as {@link #routeHas}; null if none is.
     */
    private static ChainedProxy routeMatch(List<ChainedProxy> route, ChainedProxy proxy) {
        return routeMatch(route, proxyIdentity(proxy));
    }

    /**
     * The candidate of {@code route} that is the chained proxy {@code identity} names ({@link
     * #proxyIdentity}); null if none is. By what each candidate is now: the same object with other
     * settings is another proxy.
     */
    private static ChainedProxy routeMatch(List<ChainedProxy> route, String identity) {
        return identities(route).get(identity);
    }

    /**
     * {@code route}'s candidates by what each is now ({@link #proxyIdentity}), the first of each:
     * taken before a connection is, so that a connection's {@link ServerConnection#routeIdentity}
     * is looked up in it with none of the candidates' code running.
     */
    private static Map<String, ChainedProxy> identities(List<ChainedProxy> route) {
        Map<String, ChainedProxy> identities = new java.util.HashMap<>();
        for (ChainedProxy candidate : route) {
            String identity;
            try {
                identity = proxyIdentity(candidate);
            } catch (RuntimeException e) {
                // (One whose getters throw matches no connection: it fails only if it is connected to.)
                LOG.log(Level.DEBUG, "chained proxy " + candidate.getClass().getName() + " failed: " + e);
                continue;
            }
            identities.putIfAbsent(identity, candidate);
        }
        return identities;
    }

    /**
     * What a chained proxy is, whichever object stands for it, as its connections are told apart
     * in the pool and among HTTP/2 connections ({@link #routeKey}): its type, its address ({@link
     * #addressKey}), TLS, its credentials and its local address; for an HTTP/2 proxy, that too, and
     * its TLS context ({@link #http2ProxyKey}). Not an HTTP/1.1 proxy's TLS context: a manager may
     * give a new one at each call.
     */
    static String proxyIdentity(ChainedProxy proxy) {
        return proxy == null ? "direct" : routeKey(proxy);
    }

    /**
     * What tells an HTTP/2 proxy's connections apart besides its route: HTTP/2, and over TLS its TLS
     * context ({@link #http2ProxyKey}); nothing for any other proxy.
     */
    private static String protocolKey(ChainedProxy proxy) {
        if (proxy.getChainedProxyType() != ChainedProxyType.HTTP || !proxy.http2()) return "";
        return ":h2" + (proxy.requiresEncryption()
                ? ":ctx" + Integer.toHexString(System.identityHashCode(proxy.getSslContext())) : "");
    }

    private static String routeKey(ChainedProxy proxy) {
        if (proxy == ChainedProxyAdapter.FALLBACK_TO_DIRECT_CONNECTION) {
            return "direct";
        }
        return routeKey(proxy, proxy.getChainedProxyAddress());
    }

    /** {@link #routeKey(ChainedProxy)} with {@code address}, the proxy's address as read already. */
    private static String routeKey(ChainedProxy proxy, InetSocketAddress address) {
        return proxy.getChainedProxyType() + ":" + (address == null ? "?:0" : addressKey(proxy, address))
                + tlsKey(proxy)
                + (proxy.getUsername() != null ? ":cred" + credentialsId(proxy) : "")
                + (proxy.getLocalAddress() != null ? ":local" + numeric(proxy.getLocalAddress()) : "")
                + protocolKey(proxy);
    }

    /** A proxy whose certificate may be for any name is another one than the same with that checked. */
    private static String tlsKey(ChainedProxy proxy) {
        return !proxy.requiresEncryption() ? "" : proxy.verifiesHostName() ? ":tls" : ":tls:anyname";
    }

    /**
     * A chained proxy's {@code address} as it tells the proxy apart: by its number and port ({@link
     * #numeric}), whatever name it was given, as connections to it are the same whatever the name;
     * for a proxy reached over TLS, by the name too, which its connections' SNI and certificate check
     * use.
     */
    private static String addressKey(ChainedProxy proxy, InetSocketAddress address) {
        return (proxy.requiresEncryption() ? address.getHostString() + "/" : "") + numeric(address);
    }

    /** {@code address} by its number and port, whatever name it was made with; by its name when it is unresolved. */
    private static String numeric(InetSocketAddress address) {
        return (address.getAddress() != null ? address.getAddress().getHostAddress() : address.getHostString())
                + ":" + address.getPort();
    }

    /**
     * The key HTTP/2 connections to servers are shared under ({@link Http2Origins}): the target, and
     * its isolation: the route, the MITM manager, the TLS identity {@code ex}'s filters chose, and
     * the client connection unless it may be shared with every client.
     */
    private Http2Origins.Key http2Key(Exchange ex, Mode mode, String hostAndPort, ChainedProxy route) {
        return http2Key(ex, mode, hostAndPort, route, via, ex.proxyForm);
    }

    /**
     * The key of HTTP/2 connections reached through {@code via} (an intercepted proxy's tunnels,
     * private to the hop whatever the route), or by the usual routes when it is null.
     */
    private Http2Origins.Key http2Key(Exchange ex, Mode mode, String hostAndPort, ChainedProxy route, Hop via,
            boolean proxyForm) {
        return http2Key(ex, mode, hostAndPort, via != null ? null : routeKey(route),
                via == null && chained(route) == null ? chosenKey(ex, hostAndPort) : "", via, proxyForm);
    }

    /**
     * The key of the HTTP/2 connection {@code carrier} is about to be, by the route it went through
     * as it was made ({@link ServerConnection#routeIdentity}): its chained proxy's getters are not
     * asked again while it is held.
     */
    private Http2Origins.Key http2KeyOf(Exchange ex, Mode mode, String hostAndPort, ServerConnection carrier, Hop via,
            boolean proxyForm) {
        String identity = carrier.routeIdentity;
        if (identity == null && via == null) {
            identity = routeKey(carrier.chainedProxy == null ? ChainedProxyAdapter.FALLBACK_TO_DIRECT_CONNECTION
                    : carrier.chainedProxy);
        }
        return http2Key(ex, mode, hostAndPort, identity, carrier.chosenKey, via, proxyForm);
    }

    /**
     * {@link #http2Key(Exchange, Mode, String, ChainedProxy, Hop, boolean)} by the route's key ({@link
     * #routeKey}) and that of the address the filters chose ({@link #chosenKey}).
     */
    private Http2Origins.Key http2Key(Exchange ex, Mode mode, String hostAndPort, String routeKey, String chosenKey,
            Hop via, boolean proxyForm) {
        String isolation = via != null ? mode + "|via" + via.id + mitmPoolKey(mode)
                : mode + "|" + routeKey + mitmPoolKey(mode)
                        + (proxyForm ? "|proxy" : "")
                        + (http2Owner(mode, null, proxyForm) == null ? "" : "|conn" + owner.id);
        return new Http2Origins.Key(isolation + tlsIdentityKey(ex, mode, hostAndPort) + ex.destinationAllowanceKey + chosenKey + userKey(ex),
                ex.live.group == null ? null : ex.live.group.group(), hostAndPort);
    }

    /**
     * What lets {@code ex}'s request for {@code hostAndPort} take a stream on an HTTP/2 connection
     * made for another server name ({@link Http2Coalescing}), or null when it may not: coalescing
     * is off, the server is not reached over TLS, its host is no name a certificate and SNI can
     * carry, or the MITM manager configures its server sockets (whose settings may differ by
     * name). The server's address is checked only on direct routes, resolved as connecting would
     * resolve it, and kept for connecting; through a chained proxy (or an intercepted proxy's
     * tunnels) only an ORIGIN frame lets a connection serve another name.
     */
    private Http2Coalescing.Request coalescing(Exchange ex, Mode mode, String hostAndPort, ChainedProxy route) {
        if (!server.http2Options.coalesceConnections() || mode != Mode.TLS) return null;
        // A request with a TLS identity of its own goes on a connection made with that identity only.
        if (tlsIdentity(ex, hostAndPort) != null) return null;
        MitmManager manager = connectionMitm;
        if (manager != null && CONFIGURES_SERVER_SOCKETS.get(manager.getClass())) return null;
        HostAndPort target;
        try {
            target = HostAndPort.parse(hostAndPort, 443);
        } catch (IllegalArgumentException e) {
            return null;
        }
        boolean direct = via == null && route == ChainedProxyAdapter.FALLBACK_TO_DIRECT_CONNECTION;
        FullFlowContext context = new FullFlowContext(ex.flow, hostAndPort, null, null);
        return Http2Coalescing.Request.of(target, () -> serverTlsContext(manager, target, context),
                direct ? () -> coalescingAddress(ex, hostAndPort) : null);
    }

    /**
     * {@code hostAndPort}'s address for a coalescing check: the one resolved ahead for connecting,
     * else resolved now as connecting would (filters, the proxy's resolver) and kept for it, so a
     * request that goes on to connect resolves once.
     */
    private InetSocketAddress coalescingAddress(Exchange ex, String hostAndPort) throws UnknownHostException {
        HappyEyeballs.Addresses ahead = ex.peekPreResolved(hostAndPort);
        if (ahead != null) return server.happyEyeballs.order(ahead).getFirst();
        try {
            HappyEyeballs.Addresses addresses = resolveServer(hostAndPort, ex);
            ex.preResolve(hostAndPort, addresses);
            return server.happyEyeballs.order(addresses).getFirst();
        } catch (UnknownHostException e) {
            ex.preResolveFailed(hostAndPort, e);
            throw e;
        }
    }

    /**
     * The client connection HTTP/2 connections to servers are private to, or null if they serve
     * every client. They are shared only as pooled connections are: with the shared pool on, and
     * nothing about them particular to one client (a PROXY protocol header, or TLS set up by a MITM
     * manager that may decide per client). Those through an intercepted proxy's tunnels belong to
     * their hop, {@code via}, and close with the session that runs through it.
     */
    private Object http2Owner(Mode mode, Hop via, boolean clientsOwn) {
        if (via != null) return via;
        // (A proxy request carries the client's credentials for the session's server: its
        // connections are the client's alone, whatever the pool shares.)
        if (!clientsOwn && server.pool != null && poolShares(mode)) return null;
        // An intercepted stream's session shares its client connection's, which closes them.
        owner.ownsHttp2Connections = true;
        return owner;
    }

    /**
     * Hands {@code carrier}, whose handshake negotiated HTTP/2, to {@link Http2Origins}, and returns
     * a stream on it for {@code ex}.
     */
    private ServerConnection adoptHttp2(ServerConnection carrier, Http2Origins.Key lookupKey, Mode mode,
            String hostAndPort, Exchange ex) throws IOException {
        LOG.log(Level.DEBUG, ex.log + "HTTP/2 to " + hostAndPort + (carrier.priorKnowledge ? " (prior knowledge)" : " (ALPN h2)"));
        Http2Origins.Key key = adoptionKey(ex, mode, hostAndPort, carrier, via, ex.proxyForm, lookupKey);
        try (RateLimiter.Bound bound = boundByLimit(ex)) {
            return connecting(ex, key.equals(lookupKey) ? ex.making : null, () -> server.http2Origins.adopt(carrier,
                    lookupKey, key, http2Owner(mode, via, ex.proxyForm), ex.flow, hostAndPort, ex.log,
                    ProxyUtils.isHEAD(ex.request), startLimit(ex), !ex.connectingToTheEnd, ex::limitLeft));
        }
    }

    /**
     * How long starting HTTP/2 on a connection made for {@code ex} may take, in nanoseconds. (Each
     * read has a timeout, but a server that sends a byte now and then has no end.)
     */
    private long startLimit(Exchange ex) {
        return TimeUnit.MILLISECONDS.toNanos(ex.within(streamWaitMillis(ex)));
    }

    /**
     * How long {@code ex} waits at most for a connected server to let it have a stream: as long as
     * for the connection. Without a timeout for that, as long as by default: the server decides how
     * long this takes, and until then the request has reached nobody.
     */
    private int streamWaitMillis(Exchange ex) {
        return streamWaitMillis(connectTimeoutMillis(ex));
    }

    static int streamWaitMillis(int connectMillis) {
        return connectMillis > 0 ? connectMillis : DefaultHttpProxyServerBootstrap.CONNECT_TIMEOUT_MILLIS;
    }

    /**
     * The key {@code carrier} is adopted under ({@link #http2KeyOf}): if working it out throws, the
     * carrier is closed and the connection made for {@code lookupKey} reported failed, so that no
     * exchange waits for it.
     */
    private Http2Origins.Key adoptionKey(Exchange ex, Mode mode, String hostAndPort, ServerConnection carrier, Hop via,
            boolean proxyForm, Http2Origins.Key lookupKey) {
        try {
            return http2KeyOf(ex, mode, hostAndPort, carrier, via, proxyForm);
        } catch (RuntimeException | Error e) {
            try {
                carrier.close();
            } finally {
                if (lookupKey != null) server.http2Origins.connectFailed(lookupKey);
            }
            throw e;
        }
    }

    /** Whether the request's {@code TE} field accepts trailers. */
    private static boolean acceptsTrailers(HttpRequest request) {
        for (String te : request.headers().getAllElements(HttpHeaderNames.TE)) {
            int semi = te.indexOf(';');
            if ((semi < 0 ? te : te.substring(0, semi)).strip().equalsIgnoreCase("trailers")) return true;
        }
        return false;
    }

    private static final List<ChainedProxy> DIRECT = List.of(ChainedProxyAdapter.FALLBACK_TO_DIRECT_CONNECTION);

    /**
     * The chained proxies to try in order, with {@link ChainedProxyAdapter#FALLBACK_TO_DIRECT_CONNECTION}
     * meaning a direct connection; {@code null} if the manager offered none. Inside a tunnel
     * through an intercepted proxy ({@link #via}) there is one way, through the proxy, which the
     * manager routes to as it routes the session's other requests to it.
     */
    private List<ChainedProxy> lookupRoute(HttpRequest request, Exchange ex) {
        return via != null ? DIRECT : chainedRoute(request, ex);
    }

    /**
     * The routes for {@code ex}'s request to {@code hostAndPort}: a proxy request's are those to the
     * session's server, as for a {@code CONNECT} to it ({@link #proxyConnection} asks the same).
     */
    /**
     * The exchange's first candidate list sets what bounds its unprocessed-stream failovers
     * ({@link Exchange#candidatesOffered}), fixed from then on: a manager that offers more later
     * does not raise it.
     */
    private static void offered(Exchange ex, List<ChainedProxy> route) {
        // (An intercepted proxy's request goes directly to its hop, whose route is the one offered.)
        if (route == DIRECT) return;
        if (ex.candidatesOffered == 0) ex.candidatesOffered = route.size();
        // (Keys are given only when one is needed, a proxy's stream left unprocessed: what tells
        // proxies apart costs nothing to exchanges that never need it.)
        if (ex.unkeyedRoutes == null) ex.unkeyedRoutes = new ArrayList<>();
        ex.unkeyedRoutes.add(route);
    }

    /** Gives the candidates of the routes offered so far their keys ({@link #keyRoute}), in the order offered. */
    private static void keyOffered(Exchange ex) {
        List<List<ChainedProxy>> routes = ex.unkeyedRoutes;
        if (routes == null) return;
        ex.unkeyedRoutes = null;
        for (List<ChainedProxy> route : routes) keyRoute(ex, route);
    }

    /**
     * Gives the candidates of {@code route} their keys ({@link #unprocessedKey}). An object keeps the
     * key it was first given, whatever the order it is offered in later, unless an object before it
     * in this route holds the same key (one given it while the other was away): then it is given
     * another. One not seen before takes the first of its kind ("#n|identity") that no other object
     * of this route holds: a manager that gives new objects at each call gives them in order.
     */
    private static void keyRoute(Exchange ex, List<ChainedProxy> route) {
        if (ex.proxyKeys == null) ex.proxyKeys = new java.util.IdentityHashMap<>();
        java.util.Set<String> held = new java.util.HashSet<>();
        // (An object offered twice in the route is one proxy: its own key is no collision.)
        java.util.Set<ChainedProxy> seen = java.util.Collections.newSetFromMap(new java.util.IdentityHashMap<>());
        for (ChainedProxy candidate : route) {
            if (!seen.add(candidate)) continue;
            String key = ex.proxyKeys.get(candidate);
            if (key != null && !held.add(key)) ex.proxyKeys.remove(candidate);
        }
        for (ChainedProxy candidate : route) {
            if (candidate == ChainedProxyAdapter.FALLBACK_TO_DIRECT_CONNECTION || ex.proxyKeys.containsKey(candidate)) {
                continue;
            }
            String identity = unprocessedIdentity(candidate);
            int n = 0;
            while (held.contains("#" + n + "|" + identity)) n++;
            String key = "#" + n + "|" + identity;
            held.add(key);
            ex.proxyKeys.put(candidate, key);
        }
    }

    /**
     * Ends the hand-over from {@link Exchange#exhaustedFrom}, once: with {@code tookOver}, a
     * connection took over from it (a failover); without, none did and the exchange's connection
     * failed.
     */
    private void handOver(Exchange ex, String hostAndPort, boolean tookOver) {
        ChainedProxy from = ex.exhaustedFrom;
        if (from == null) return;
        ex.exhaustedFrom = null;
        if (tookOver) {
            if (server.stats.enabled) clusterStats(ex, from, hostAndPort).failover.inc();
        } else if (!ex.redialing) {
            connectionFailed(ex);
        }
    }

    /**
     * {@code route} without the chained proxies that left as many of {@code ex}'s streams
     * unprocessed as they may, each reported failed once, before the rest is judged (outlier
     * detection, circuit breakers, pools); {@code route} itself if none did, or if all did ({@link
     * #connect} fails then, if nothing else ends the exchange first).
     */
    private List<ChainedProxy> withoutExhausted(Exchange ex, List<ChainedProxy> route, String hostAndPort) {
        if (ex.unprocessedStreams == null) return route;
        List<ChainedProxy> left = new ArrayList<>(route.size());
        for (ChainedProxy candidate : route) {
            ConnectException exhausted = exhaustion(ex, candidate);
            if (exhausted == null) {
                left.add(candidate);
                continue;
            }
            ex.lastExhausted = exhausted;
            if (reportExhausted(ex, candidate, unprocessedKey(ex, candidate), hostAndPort, exhausted, null)) {
                ex.exhaustedFrom = candidate;
            }
        }
        return left.isEmpty() ? null : left;
    }

    /**
     * Ends {@code ex}, every chained proxy of whose route left as many of its streams unprocessed
     * as it may ({@link #withoutExhausted} gave none): its connection failed, told once.
     */
    private boolean exhaustedEverywhere(Exchange ex, String hostAndPort) throws IOException {
        if (ex.exhaustedFrom != null) {
            handOver(ex, hostAndPort, false);
        } else if (!ex.redialing) {
            connectionFailed(ex);
        }
        return respondFailure(ex, connectFailure(hostAndPort, ex.lastExhausted), false);
    }

    /**
     * Reports the proxy of {@code stream}, which it left unprocessed, failed once it has left as
     * many of {@code ex}'s streams unprocessed as it may: though no later route offers it.
     */
    private void exhaustedNow(Exchange ex, Http2UpstreamStream stream, String hostAndPort) {
        ChainedProxy proxy = stream.unprocessedProxy;
        int unprocessed = ex.unprocessedStreams(stream.unprocessedKey);
        if (proxy == null || unprocessed < MAX_UNPROCESSED_STREAMS) return;
        // (Reported once: no accessor of the proxy is called again for it.)
        if (ex.exhaustedReported != null && ex.exhaustedReported.contains(stream.unprocessedKey)) return;
        ConnectException exhausted = new ConnectException("chained proxy " + proxy.getChainedProxyAddress() + " left "
                + unprocessed + " HTTP/2 streams unprocessed");
        if (reportExhausted(ex, proxy, stream.unprocessedKey, hostAndPort, exhausted, stream.outlierKey)) {
            ex.exhaustedFrom = proxy;
        }
    }

    /** The failure of {@code candidate} if it left as many of {@code ex}'s streams unprocessed as it may; else null. */
    private static ConnectException exhaustion(Exchange ex, ChainedProxy candidate) {
        if (candidate == null || candidate == ChainedProxyAdapter.FALLBACK_TO_DIRECT_CONNECTION
                || ex.unprocessedStreams == null) {
            return null;
        }
        int unprocessed = ex.unprocessedStreams(unprocessedKey(ex, candidate));
        return unprocessed < MAX_UNPROCESSED_STREAMS ? null : new ConnectException("chained proxy "
                + candidate.getChainedProxyAddress() + " left " + unprocessed + " HTTP/2 streams unprocessed");
    }

    /**
     * Reports {@code proxy} failed with {@code exhausted} ({@link #exhaustion}), the first time
     * only for the exchange.
     *
     * @return whether it was reported now
     */
    private boolean reportExhausted(Exchange ex, ChainedProxy proxy, String key, String hostAndPort,
            ConnectException exhausted, String carrierKey) {
        if (ex.exhaustedReported == null) ex.exhaustedReported = new java.util.HashSet<>();
        if (!ex.exhaustedReported.add(key)) return false;
        proxy.connectionFailed(exhausted);
        failedBeyond(ex, proxy, hostAndPort, exhausted, carrierKey);
        reportServerFailure(new FullFlowContext(ex.flow, hostAndPort, proxy, proxy.getChainedProxyAddress()), exhausted);
        return true;
    }

    private List<ChainedProxy> routeFor(Exchange ex, String hostAndPort) {
        List<ChainedProxy> route = lookupFor(ex, hostAndPort);
        if (route != null) routeGiven(ex, route);
        return route;
    }

    /**
     * {@code route} is what the manager gave {@code ex}: what outlier detection judges its results
     * on, and the group its chained proxies are counted in ({@link Exchange#outlierGroup}), made
     * now, while no server connection is held, as it runs the chained proxies' getters.
     */
    private void routeGiven(Exchange ex, List<ChainedProxy> route) {
        ex.routeGiven = route;
        OutlierDetector outliers = server.outlierDetector;
        ex.outlierGroup = outliers == null || via != null ? null : outliers.routeGroup(route);
    }

    /** The routes for {@code ex}'s request to {@code hostAndPort}, as {@link #routeFor}, only asked for: none taken. */
    private List<ChainedProxy> lookupFor(Exchange ex, String hostAndPort) {
        // (Asked once in a routing attempt, whatever needs the routes: HTTP/3, the connection at
        // hand, a new one, outlier detection. A retry asks again.)
        if (ex.looked && hostAndPort.equals(ex.lookedFor)) return ex.lookup;
        List<ChainedProxy> route = askFor(ex, hostAndPort);
        ex.looked = true;
        ex.lookedFor = hostAndPort;
        ex.lookup = route;
        return route;
    }

    /**
     * The manager's routes for {@code ex}'s request to {@code hostAndPort}, asked now: {@link
     * #lookupFor} keeps them for the routing attempt. A proxy request's, and a pinned plain
     * session's, are asked for as a {@code CONNECT} to the target; a pinned TLS session's request
     * as it is, at the session's target ({@link #sessionRequest}): the client's {@code Host} does
     * not steer it.
     */
    private List<ChainedProxy> askFor(Exchange ex, String hostAndPort) {
        HttpRequest request = ex.proxyForm || ex.pinnedPlain ? connectRequest(hostAndPort)
                : ex.pinned ? sessionRequest(ex.request, hostAndPort) : ex.request;
        return lookupRoute(request, ex);
    }

    /**
     * {@code request}, a pinned TLS session's, as the manager is asked about it: a copy, its body
     * too if it was buffered, with its target made absolute to the session's authority {@code
     * hostAndPort} ({@code https}, the session's host and port) and its {@code Host} that authority.
     */
    private static HttpRequest sessionRequest(HttpRequest request, String hostAndPort) {
        String path = request.uri();
        if (ProxyUtils.isAbsoluteUri(path)) {
            int at = path.indexOf('/', path.indexOf("://") + 3);
            path = at < 0 ? "/" : path.substring(at);
        } else if (!path.startsWith("/")) {
            // (An asterisk-form target: the authority alone.)
            path = "";
        }
        HttpRequest asked = copy(request);
        asked.setUri("https://" + hostAndPort + path);
        asked.headers().set(HttpHeaderNames.HOST, hostAndPort);
        return asked;
    }

    /**
     * Whether an HTTP/2 connection made through the tunnel to {@code level}'s proxy (its carrier's)
     * goes the way {@code now} routes the outermost hop's tunnels: the tunnel to that hop it goes
     * through has one of {@code now}'s proxies. One whose tunnels cannot be followed does.
     */
    private static java.util.function.Predicate<Http2UpstreamConnection> routedBy(List<ChainedProxy> now, Hop level) {
        // (Its identities taken now, once: the check runs under the connections' lock, and compares
        // them with each tunnel's, taken as it was made.)
        java.util.Set<String> identities = identities(now).keySet();
        return c -> {
            ServerConnection held = outward(c.carrier);
            for (Hop h = level; held != null && h.parent != null; h = h.parent) held = outward(held);
            return held == null || identities.contains(held.routeIdentity);
        };
    }

    /**
     * The manager's routes for the tunnels to {@code hop}'s proxy, a hop reached by the usual routes
     * ({@code hop.parent} null): asked once in a routing attempt, by whatever needs them first (a
     * connection at hand through the hop, an HTTP/2 connection through it, a new tunnel).
     */
    private List<ChainedProxy> hopRoute(Exchange ex, Hop hop) {
        if (!hop.proxy.equals(ex.hopAskedFor)) {
            ex.hopRoute = chainedRoute(connectRequest(hop.proxy), ex);
            ex.hopAskedFor = hop.proxy;
        }
        return ex.hopRoute;
    }

    /**
     * Whether an HTTP/2 connection goes through {@code route}'s first proxy (directly, for the
     * direct route), the one its streams are given ({@link Http2Origins#stream}), by what that proxy
     * was when the connection was made: its identity is taken now, once, the check running under
     * the connections' lock. (Its key names that proxy already: this keeps a proxy object whose
     * getters changed since off a connection made as it was.)
     */
    private static java.util.function.Predicate<Http2UpstreamConnection> goesThrough(List<ChainedProxy> route) {
        String identity = proxyIdentity(route.getFirst());
        return c -> identity.equals(c.carrier.routeIdentity);
    }

    /** The hop {@code hop} is reached through, reached by the usual routes itself. */
    private static Hop outermost(Hop hop) {
        while (hop.parent != null) hop = hop.parent;
        return hop;
    }

    /**
     * The tunnel {@code conn} goes through to the hop outside its own (for a stream, its
     * connection's), or null if there is none to follow.
     */
    private static ServerConnection outward(ServerConnection conn) {
        if (conn instanceof Http2UpstreamStream stream) conn = stream.carrier();
        return conn == null ? null : conn.through;
    }

    /** The chained proxy manager's routes for {@code request}, as {@link #lookupRoute}. */
    private List<ChainedProxy> chainedRoute(HttpRequest request, Exchange ex) {
        if (ex.live.chainProxyManager == null) {
            return DIRECT;
        }
        Queue<ChainedProxy> queue = new ArrayDeque<>();
        // (The exchange's details: an HTTP/2 or HTTP/3 stream's user is its own.)
        ex.live.chainProxyManager.lookupChainedProxies(request, queue, ex.flow.getClientDetails());
        if (queue.isEmpty()) return null;
        List<ChainedProxy> route = new ArrayList<>(queue);
        // (Those whose health checks failed go last.)
        return server.chainedProxyHealth == null ? route : server.chainedProxyHealth.order(route);
    }

    private static boolean hasChainedProxy(List<ChainedProxy> route) {
        for (ChainedProxy candidate : route) {
            if (candidate != ChainedProxyAdapter.FALLBACK_TO_DIRECT_CONNECTION) return true;
        }
        return false;
    }

    private static boolean isNextHopOrigin(ChainedProxy proxy, Mode mode) {
        return proxy == ChainedProxyAdapter.FALLBACK_TO_DIRECT_CONNECTION
                || mode != Mode.PLAIN
                || proxy.getChainedProxyType() != ChainedProxyType.HTTP;
    }

    private ServerConnection connect(String hostAndPort, Exchange ex, List<ChainedProxy> route, Mode mode)
            throws IOException {
        return connect(hostAndPort, ex, route, mode, via);
    }

    /**
     * Connects to {@code hostAndPort} by the first of {@code route} that works, or, with {@code
     * via}, through a tunnel that the hop's intercepted proxy opens ({@link #connectThrough}).
     */
    private ServerConnection connect(String hostAndPort, Exchange ex, List<ChainedProxy> route, Mode mode, Hop via)
            throws IOException {
        return connect(hostAndPort, ex, route, mode, via, 0, null, null);
    }

    /**
     * The HTTP/2 connections there are for {@code key}, by {@code first}, the first candidate of the
     * route: none gave the exchange a stream before it went to make a connection of its own.
     */
    private record Existing(Http2Origins.Key key, Http2Coalescing.Request coalescing, ChainedProxy first,
            java.util.function.Predicate<Http2UpstreamConnection> eligible, boolean retireRefused) {}

    /**
     * A stream on one of {@code existing} after all, a tired one too, as no connection could be made
     * by {@code candidate}; null for none, or if they do not go that way.
     */
    private ServerConnection stream(Existing existing, Exchange ex, String hostAndPort, ChainedProxy candidate)
            throws IOException {
        if (existing == null || candidate != existing.first) return null;
        ServerConnection stream = server.http2Origins.stream(existing.key, existing.coalescing,
                via != null ? null : chained(candidate), ex.flow, hostAndPort, ex.log, ProxyUtils.isHEAD(ex.request), 0,
                existing.eligible, existing.retireRefused, true);
        // (As connected does.)
        if (stream != null) ex.flow.clearTransportFailure();
        return matchedRoute(ex, candidate, stream);
    }

    /** {@link #stream(Existing, Exchange, String, ChainedProxy)}; null too if the client has left: what failed is told first. */
    private ServerConnection streamInstead(Existing existing, Exchange ex, String hostAndPort, ChainedProxy candidate)
            throws IOException {
        try {
            return stream(existing, ex, hostAndPort, candidate);
        } catch (ClientFailure e) {
            return null;
        }
    }

    /**
     * Connects as {@link #connect(String, Exchange, List, Mode, Hop)} does, after {@code
     * priorFailures} attempts at the routes before {@code route} failed, the last with {@code
     * prior}: the first of {@code route} is then a retry, after the backoff wait, and counts them.
     * If a connection by its first cannot be made, a stream of {@code existing}'s, if any, comes
     * before the next.
     */
    private ServerConnection connect(String hostAndPort, Exchange ex, List<ChainedProxy> route, Mode mode, Hop via,
            int priorFailures, IOException prior, Existing existing) throws IOException {
        try (RateLimiter.Bound bound = boundByLimit(ex)) {
            return connectInTime(hostAndPort, ex, route, mode, via, priorFailures, prior, existing);
        }
    }

    /**
     * Until the scope closes, this thread waits no longer than {@code ex}'s duration limit leaves for
     * what is throttled, and for its turn to write on a connection it shares: closing a connection
     * ends neither.
     */
    private static RateLimiter.Bound boundByLimit(Exchange ex) {
        return boundUntil(limitAt(ex));
    }

    /** {@link #boundByLimit}, for a limit that is up at {@code nanos} ({@link #limitAt}). */
    private static RateLimiter.Bound boundUntil(long nanos) {
        return nanos == 0 ? () -> {} : RateLimiter.boundTurns(nanos);
    }

    /** When {@code ex}'s duration limit is up ({@link System#nanoTime}); 0 without one, or once its response has started. */
    private static long limitAt(Exchange ex) {
        long left = ex.durationLeft();
        return left == Long.MAX_VALUE ? 0 : (System.nanoTime() + left) | 1;
    }

    /**
     * Closes {@code conn} as its exchange's limit is up, on the exchange's own thread: its stream's
     * reset does not wait here for its turn on a connection it shares.
     */
    private static void closeAtLimit(ServerConnection conn) {
        try (RateLimiter.Bound bound = boundUntil(System.nanoTime() | 1)) {
            conn.close();
        }
    }

    /** {@link #connect(String, Exchange, List, Mode, Hop, int, IOException, Existing)}, whose waits are bounded. */
    private ServerConnection connectInTime(String hostAndPort, Exchange ex, List<ChainedProxy> route, Mode mode, Hop via,
            int priorFailures, IOException prior, Existing existing) throws IOException {
        if (via != null) {
            try {
                return connectThrough(via, hostAndPort, ex, mode);
            } catch (SniRejected rejected) {
                return retryWithoutSni(ex, hostAndPort, rejected, () -> connectThrough(via, hostAndPort, ex, mode));
            }
        }
        // Where a chained proxy may resolve the destination itself, its name (and an IP literal's
        // address) is judged before any route is tried, once: a refusal is the destination's, not
        // a failure of a route. A direct connection's address is judged where it is resolved.
        server.destinations.checkDestination(hostAndPort, hasChainedProxy(route));
        IOException last = prior;
        boolean connecting = prior != null;
        int failures = priorFailures;
        // Which backoff applies is asked only once an attempt has failed (null before), once per
        // exchange: its budget is the exchange's, whatever passes of this loop draw on it.
        ProxyStats.ClusterStats failedCluster = null;
        ChainedProxy handedOver = ex.exhaustedFrom;
        ex.exhaustedFrom = null;
        // Whether the duration limit ended the attempts: the retries were not used up.
        boolean durationCut = false;
        // Whether they ended since the client was gone.
        boolean gone = false;
        if (handedOver != null) {
            // One taken out of the route ({@link #withoutExhausted}): the first tried takes over from it.
            connecting = true;
            if (server.stats.enabled) failedCluster = clusterStats(ex, handedOver, hostAndPort);
        }
        for (ChainedProxy candidate : route) {
            ChainedProxy proxy = candidate == ChainedProxyAdapter.FALLBACK_TO_DIRECT_CONNECTION ? null : candidate;
            gone = clientGone(ex);
            if (gone) break;
            ConnectException exhausted = exhaustion(ex, proxy);
            if (exhausted != null) {
                // A chained proxy that left as many of the exchange's streams unprocessed as it
                // may: passed over, before its slots or a backoff; reported failed once. (Its
                // streams were connection attempts: the exchange's connection failed, told once,
                // when it was reported.)
                if (reportExhausted(ex, proxy, unprocessedKey(ex, proxy), hostAndPort, exhausted, null)) {
                    connecting = true;
                    // (The next candidate takes over from it: a failover.)
                    if (server.stats.enabled) failedCluster = clusterStats(ex, proxy, hostAndPort);
                }
                last = exhausted;
                continue;
            }
            if (outlierEjected(proxy, hostAndPort)) {
                // Ejected by outlier detection: passed over, as no failure of its own.
                if (last == null) last = new OutlierDetector.Ejected(upstreamName(proxy, hostAndPort));
                continue;
            }
            // An upstream whose breaker is open is passed over, as no failure of its own: the
            // exchange's pending and request slots follow it to this candidate (admitRoute took them
            // for the first), then a connection slot is taken.
            UpstreamCircuitBreakers.Resource refused = chargeUpstream(ex, proxy, hostAndPort,
                    ex.pendingSlot != null, ex.requestSlot != null);
            if (refused != null) {
                last = new UpstreamCircuitBreakers.Overflow(refused, upstreamName(proxy, hostAndPort));
                // (Its cluster as a whole is full: no other upstream would be admitted; counted once.)
                if (ex.clusterFull) break;
                continue;
            }
            boolean[] byCluster = new boolean[1];
            UpstreamCircuitBreakers.Slot connectionSlot =
                    server.circuitBreakers.tryAcquire(UpstreamCircuitBreakers.Resource.CONNECTIONS, proxy, hostAndPort,
                            routedCluster(ex), byCluster);
            if (connectionSlot == null) {
                ServerConnection stream = streamInstead(existing, ex, hostAndPort, candidate);
                if (stream != null) return stream;
                gone = clientGone(ex);
                if (gone) break;
                last = connectionOverflow(ex, proxy, hostAndPort);
                if (byCluster[0]) break;
                continue;
            }
            // The slot goes with the connection made, or back, however the attempt ends: in the backoff
            // (the client left), in a tracer, dialing or in a hook.
            boolean slotHeld = false;
            try {
            try {
                if (failures > 0 && ex.backoff == null) {
                    ex.backoff = retryBackoff(ex);
                    ex.backoffBudget = ex.backoff.isNone() ? 0 : backoffBudgetNanos(ex, ex.backoff);
                }
                if (failures > 0 && ex.backoffBudget > 0) {
                    ex.backoffBudget -= backOff(ex, ex.backoff, failures, ex.backoffBudget, hostAndPort, proxy);
                }
                // The duration limit came (during the wait, or before): no attempt after it. The
                // failure before it ends the exchange, which answers it 408 (respondFailure).
                if (ex.durationUp()) {
                    durationCut = true;
                    break;
                }
                // The last attempt failed and this one takes over from it (not one the limit cut off).
                if (failedCluster != null) failedCluster.failover.inc();
                ex.attempt = null;
                if (ex.trace != FlowTrace.NONE) {
                    ex.trace.attemptStarted(hostAndPort, proxy, mode == Mode.TLS);
                    ex.attemptTraced = true;
                }
            } catch (Throwable t) {
                // The client left during the backoff, or a hook threw: no attempt, and its slot goes back.
                connectionSlot.release();
                if (t instanceof ClientFailure && connecting && !ex.redialing) connectionFailed(ex);
                throw t;
            }
            ServerConnection conn = null;
            ex.attemptOutlierKey = null;
            ex.proxyReached = false;
            ex.tunnelStands = false;
            ex.failedToTheEnd = false;
            // (Another candidate's connection is not the one others wait for.)
            Making making = ex.making != null && ex.making.by == candidate ? ex.making : null;
            try {
                try {
                    conn = connecting(ex, making, () -> connectVia(hostAndPort, ex, proxy, mode));
                } catch (SniRejected rejected) {
                    // The route works, the server just rejects its name: the same route again, without SNI.
                    ex.attemptOutlierKey = null;
                    ex.proxyReached = false;
                    ex.tunnelStands = false;
                    conn = retryWithoutSni(ex, hostAndPort, rejected,
                            () -> connecting(ex, making, () -> connectVia(hostAndPort, ex, proxy, mode)));
                }
                conn.holdCircuitBreakerSlot(connectionSlot);
                slotHeld = true;
                if (proxy != null) {
                    connectHook(ex, "ChainedProxy.connectionSucceeded", proxy::connectionSucceeded);
                }
                ex.failedAttempts = failures;
                connected(ex, conn);
                // A tunnel made is the exchange's last word with the upstream: a success for outlier detection.
                // (A chained proxy's was counted as it opened: tunnelOpened.)
                if (mode == Mode.TUNNEL && ProxyUtils.isCONNECT(ex.request) && conn.chainedProxy == null) outlierResult(ex, conn, 200);
                return conn;
            } catch (RuntimeException | Error e) {
                // A hook threw: nobody gets the connection.
                if (conn != null) conn.close();
                throw e;
            } catch (NotTlsServer e) {
                // The route works; the server just is not a TLS server. The caller retries as a tunnel.
                traceAttemptEnded(ex, "not_tls_server");
                ServerConnection stream = ex.durationUp() ? null : streamInstead(existing, ex, hostAndPort, candidate);
                if (stream != null) return stream;
                throw e;
            } catch (ClientFailure e) {
                // The client left while the proxy connected: no failure of the upstream, and no attempt after it.
                traceAttemptEnded(ex, "downstream_disconnect");
                // (Not one that was still looked up.)
                if (!ex.redialing && (connecting || ex.attempt != null)) connectionFailed(ex);
                // (Trackers that count attempts hear that it is over, as of one that fails after the client left.)
                if (ClientWaits.over() && ex.attempt != null) reportServerFailure(ex.attempt, e.getCause());
                throw e;
            } catch (NoServerFiles e) {
                // (Nothing was tried, and by the other routes there is no more room.)
                traceAttemptEnded(ex, ClientFlowContext.failureKind(connectFailure(hostAndPort, e)));
                ServerConnection stream = streamInstead(existing, ex, hostAndPort, candidate);
                if (stream != null) return stream;
                gone = clientGone(ex);
                if (gone) break;
                server.serverFilesOverflowed(permit());
                ex.flow.noServerFiles = true;
                last = e;
                break;
            } catch (IOException e) {
                IOException cause = unwrap(e);
                serverFailing(ex);
                // Its client left meanwhile, or the client connection was closed, which an abort of the proxy's
                // does and ends the attempt with: no failure of the upstream's, not even a timeout that came
                // later, and nobody to try the next for. (After the request's own limit, which ends it as such.)
                gone = !ex.durationUp() && clientGone(ex);
                if (existing != null && !ex.durationUp() && !gone) {
                    // (The trace first: a tracer that throws would leave the stream. Else reported to nobody
                    // if an existing connection serves instead.)
                    traceAttemptEnded(ex, ClientFlowContext.failureKind(connectFailure(hostAndPort, e)));
                    ServerConnection stream = streamInstead(existing, ex, hostAndPort, candidate);
                    if (stream != null) {
                        LOG.log(Level.DEBUG, ex.log + "no other connection to " + hostAndPort + ": " + cause);
                        return stream;
                    }
                }
                if (LOG.isLoggable(Level.DEBUG)) {
                    // Expected failures: the cause's message is enough (TLS failures have their own line).
                    LOG.log(Level.DEBUG, ex.log + "connection to " + hostAndPort
                            + (proxy != null ? " via " + proxy.getChainedProxyAddress() : "") + " failed: " + cause);
                }
                last = e;
                failures++;
                if (server.stats.enabled) failedCluster = clusterStats(ex, proxy, hostAndPort);
                // The duration limit cut the attempt short, or came during it: no attempt after it, and no
                // failure of the upstream.
                durationCut = ex.durationUp();
                // A name that did not resolve never got as far as connecting.
                connecting |= !(e instanceof UnknownHostException || e instanceof UnresolvedChainedProxy);
                // (Told of its own failures only: a client's short limit is none of them, nor its leaving.)
                boolean cut = gone || (durationCut && !ex.failedToTheEnd);
                if (proxy != null && !cut) {
                    proxy.connectionFailed(cause);
                } else if (proxy != null && e instanceof Http2Origins.TooLate) {
                    // (The connection to it is there, for others.)
                    proxy.connectionSucceeded();
                }
                // (A name that did not resolve is no failure of the upstream;
                // nor is the server's TLS handshake through a chained proxy one of the proxy.)
                if (!(cut || ex.tunnelStands || e instanceof UnknownHostException || e instanceof UnresolvedChainedProxy
                        || serverTlsThroughProxy(proxy, e))) {
                    if (proxy != null && ex.proxyReached) {
                        failedBeyond(ex, proxy, hostAndPort, cause);
                    } else {
                        outlierResult(ex, proxy, hostAndPort, connectFailureStatus(cause), ex.attemptOutlierKey);
                    }
                }
                FullFlowContext failed = ex.attempt != null ? ex.attempt
                        : new FullFlowContext(ex.flow, hostAndPort, proxy, proxy == null ? null : proxy.getChainedProxyAddress());
                reportServerFailure(failed, cause);
                traceAttemptEnded(ex, gone ? "downstream_disconnect" : ClientFlowContext.failureKind(connectFailure(hostAndPort, e)));
                // (Left since, as it asked for a stream instead, say: the attempt failed by itself, and is the last.)
                gone |= !durationCut && ClientWaits.over();
                if (durationCut || gone) break;
            }
            } finally {
                if (!slotHeld) connectionSlot.release();
            }
        }
        if (connecting && !ex.redialing) {
            connectionFailed(ex);
        }
        if (gone) throw goneFailure();
        if (failures > 1 && !durationCut) {
            // Every candidate was tried, with backoff between them: the retries are exhausted.
            ex.flow.addResponseFlag(ResponseFlag.UPSTREAM_RETRY_LIMIT_EXCEEDED);
        }
        throw last != null ? last : new ConnectException("no route to " + hostAndPort);
    }

    /**
     * Charges {@code ex}'s waiting for a connection ({@code max_pending_requests}) and, with {@code
     * request}, its request ({@code max_requests}) to the first candidate of {@code route} whose
     * breakers admit them, passing over (and counting) those whose breakers are open, as {@link
     * #connect} passes over those whose {@code max_connections} breaker is.
     *
     * @return {@code route} from that candidate on ({@code route} itself when it is the first), or
     *     null when every candidate's breaker is open
     */
    private List<ChainedProxy> admitRoute(Exchange ex, List<ChainedProxy> route, String hostAndPort, boolean request) {
        for (int i = 0; i < route.size(); i++) {
            if (chargeUpstream(ex, route.get(i), hostAndPort, true, request) == null) {
                return i == 0 ? route : route.subList(i, route.size());
            }
            if (ex.clusterFull) return null;
        }
        return null;
    }

    /**
     * Charges what {@code ex} uses to the upstream {@code proxy} (or the server {@code
     * hostAndPort}, without one): with {@code pending}, a {@code max_pending_requests} slot, with
     * {@code request} a {@code max_requests} one, each moved from another upstream if {@code ex}
     * holds it there ({@link UpstreamCircuitBreakers#move}).
     *
     * @return null once charged, or the resource whose breaker is open (counted; what {@code ex}
     *     held is kept)
     */
    private UpstreamCircuitBreakers.Resource chargeUpstream(Exchange ex, ChainedProxy proxy, String hostAndPort,
            boolean pending, boolean request) {
        return chargeUpstream(ex, proxy, hostAndPort, pending, request, true);
    }

    /**
     * As {@link #chargeUpstream(Exchange, ChainedProxy, String, boolean, boolean)}; a refusal is
     * counted only with {@code count}.
     */
    private UpstreamCircuitBreakers.Resource chargeUpstream(Exchange ex, ChainedProxy proxy, String hostAndPort,
            boolean pending, boolean request, boolean count) {
        boolean[] byCluster = new boolean[1];
        ex.clusterFull = false;
        if (pending) {
            UpstreamCircuitBreakers.Slot slot = server.circuitBreakers.move(ex.pendingSlot,
                    UpstreamCircuitBreakers.Resource.PENDING_REQUESTS, proxy, hostAndPort, routedCluster(ex), byCluster);
            ex.clusterFull = byCluster[0];
            if (slot == null) {
                if (count) requestOverflow(ex, proxy, hostAndPort, UpstreamCircuitBreakers.Resource.PENDING_REQUESTS);
                return UpstreamCircuitBreakers.Resource.PENDING_REQUESTS;
            }
            ex.pendingSlot = slot;
        }
        if (request) {
            UpstreamCircuitBreakers.Slot slot = server.circuitBreakers.move(ex.requestSlot,
                    UpstreamCircuitBreakers.Resource.REQUESTS, proxy, hostAndPort, routedCluster(ex), byCluster);
            ex.clusterFull = byCluster[0];
            if (slot == null) {
                if (count) requestOverflow(ex, proxy, hostAndPort, UpstreamCircuitBreakers.Resource.REQUESTS);
                return UpstreamCircuitBreakers.Resource.REQUESTS;
            }
            ex.requestSlot = slot;
        }
        return null;
    }

    private void requestOverflow(Exchange ex, ChainedProxy proxy, String hostAndPort, UpstreamCircuitBreakers.Resource r) {
        LOG.log(Level.DEBUG, ex.log + "circuit breaker open: " + r.threshold + " reached for "
                + upstreamName(proxy, hostAndPort));
        clusterStats(ex, proxy, hostAndPort).rqPendingOverflow.inc();
    }

    /** Counts a connection the upstream's {@code max_connections} breaker refused; returns what to throw. */
    private UpstreamCircuitBreakers.Overflow connectionOverflow(Exchange ex, ChainedProxy proxy, String hostAndPort) {
        UpstreamCircuitBreakers.Overflow overflow =
                new UpstreamCircuitBreakers.Overflow(UpstreamCircuitBreakers.Resource.CONNECTIONS, upstreamName(proxy, hostAndPort));
        LOG.log(Level.DEBUG, ex.log + overflow.getMessage());
        clusterStats(ex, proxy, hostAndPort).cxOverflow.inc();
        return overflow;
    }

    /** The reverse proxy's cluster {@code ex}'s request was routed to ({@link #proxyToCluster}), or null. */
    private static String routedCluster(Exchange ex) {
        ClusterTarget target = ex == null ? null : ex.clusterTarget;
        return target == null ? null : target.cluster().name();
    }

    /**
     * The stats {@code ex}'s use of the upstream through {@code proxy} to {@code hostAndPort}
     * counts in: those of the cluster its request was routed to, if any, else the upstream's.
     */
    private ProxyStats.ClusterStats clusterStats(Exchange ex, ChainedProxy proxy, String hostAndPort) {
        return server.stats.cluster(proxy, hostAndPort, routedCluster(ex));
    }

    /**
     * The stats {@code ex}'s request on {@code conn} counts in: those of the cluster it was routed
     * to, else its upstream's own (recorded as the connection was made, {@link
     * ServerConnection#outlierCluster}), never those of a cluster whose request opened the
     * connection. A pooled connection counts its own ({@code upstream_cx_*}) in the cluster whose
     * request opened it, whichever requests it serves after.
     */
    private ProxyStats.ClusterStats requestStats(Exchange ex, ServerConnection conn) {
        String routed = routedCluster(ex);
        if (routed != null) return server.stats.routes(routed);
        return server.stats.current(conn.outlierCluster != null ? conn.outlierCluster : conn.cluster);
    }

    private static String upstreamName(ChainedProxy proxy, String hostAndPort) {
        return proxy == null || proxy == ChainedProxyAdapter.FALLBACK_TO_DIRECT_CONNECTION ? hostAndPort
                : "chained proxy " + UpstreamCircuitBreakers.proxyAddress(proxy);
    }

    // ---------------------------------------------------------------------------------------
    // Outlier detection
    // ---------------------------------------------------------------------------------------

    /**
     * {@code route} without the upstreams outlier detection has ejected ({@link
     * OutlierDetector#healthy}): {@code route} itself without outlier detection, or inside an
     * intercepted proxy's tunnels, which go one way only; null when every one is ejected.
     */
    private List<ChainedProxy> healthyRoute(List<ChainedProxy> route, String hostAndPort) {
        OutlierDetector outliers = server.outlierDetector;
        return outliers == null || via != null ? route : outliers.healthy(route, hostAndPort);
    }

    /**
     * Whether the proxy closed this client connection, or the one it runs in ({@link #close}):
     * its server connections were closed with it, by the proxy rather than the servers.
     */
    private boolean closedByProxy() {
        return closed || owner.closed;
    }

    /**
     * Run, with {@link Tls#TEST_HOOKS}, as an exchange's wait for its server, or an attempt to connect to
     * it, has failed, and before anybody is told of it or it is counted: told whether the client is gone.
     */
    static volatile java.util.function.Consumer<java.util.function.BooleanSupplier> serverFailing;
    /** Run, with {@link Tls#TEST_HOOKS}, as an exchange that its client's end ended is about to be recorded. */
    static volatile Runnable clientFailing;

    /** Run, with {@link Tls#TEST_HOOKS}, as a read or a write has found an HTTP/2 connection ended, before that is noted. */
    static volatile Runnable clientEndFound;
    /** Run, with {@link Tls#TEST_HOOKS}, as an HTTP/2 connection has said why it closes, before it does. */
    static volatile Runnable lastWordSaid;

    static void lastWordSaid() {
        Runnable hook = lastWordSaid;
        if (Tls.TEST_HOOKS && hook != null) hook.run();
    }

    /** Run, with {@link Tls#TEST_HOOKS}, as a drain timeout has decided whether its HTTP/2 connection closes, before more. */
    static volatile Runnable drainDecided;
    /** Run, with {@link Tls#TEST_HOOKS}, as an HTTP/2 stream has been claimed for an agent's tunnel, or not. */
    static volatile Runnable agentClaimed;

    static void run(Runnable hook) {
        if (Tls.TEST_HOOKS && hook != null) hook.run();
    }

    /** Run, with {@link Tls#TEST_HOOKS}, as an HTTP/2 connection that closes has ended one of its streams. */
    static volatile Runnable streamEnded;

    static void clientEndFound() {
        Runnable hook = clientEndFound;
        if (Tls.TEST_HOOKS && hook != null) hook.run();
    }

    static void streamEnded() {
        Runnable hook = streamEnded;
        if (Tls.TEST_HOOKS && hook != null) hook.run();
    }

    /**
     * Run, with {@link Tls#TEST_HOOKS}, as the end of a client's connection has been read and noted, before anything
     * is made of it: what the proxy does from here on comes after it.
     */
    static volatile Runnable clientEndRead;

    static void clientEndRead() {
        Runnable hook = clientEndRead;
        if (Tls.TEST_HOOKS && hook != null) hook.run();
    }

    /** Run, with {@link Tls#TEST_HOOKS}, by a {@link RequestPump} whose read of the client has failed, before it says so. */
    static volatile Runnable uploadFailed;
    /** Run, with {@link Tls#TEST_HOOKS}, as an exchange has given up its {@link RequestPump}, before it waits for it. */
    static volatile Runnable uploadGivenUp;

    private void serverFailing(Exchange ex) {
        var hook = serverFailing;
        if (Tls.TEST_HOOKS && hook != null) hook.accept(() -> clientGone(ex));
    }

    /** What an exchange fails with whose client was gone ({@link #clientGone}) before anything else failed. */
    private static ClientFailure goneFailure() {
        return new ClientFailure(new java.net.SocketException("the client connection was closed"));
    }

    /** Whether nobody is there any more to answer {@code ex}: its stream has ended, or the client connection is closed. */
    private boolean clientGone(Exchange ex) {
        return ex.cancelled() || closedByProxy();
    }

    /**
     * Drops from {@code identities} ({@link #identities}) the candidates outlier detection ejected
     * for {@code hostAndPort}, and any whose getters throw as it is asked.
     */
    private void dropEjected(Map<String, ChainedProxy> identities, String hostAndPort) {
        identities.values().removeIf(candidate -> {
            try {
                return outlierEjected(chained(candidate), hostAndPort);
            } catch (RuntimeException e) {
                return true;
            }
        });
    }

    /**
     * Whether {@code conn}, which this exchange holds, hands its requests to the origin ({@link
     * ServerConnection#nextHopIsOrigin}): if its chained proxy's getter throws, the connection goes,
     * its places in the upstream's limits with it, and the exception with it.
     */
    private boolean nextHopIsOrigin(ServerConnection conn, String key) {
        try {
            return conn.nextHopIsOrigin();
        } catch (RuntimeException | Error e) {
            serverConnections.remove(key, conn);
            StreamServerConnections streams = streamConnections;
            if (streams != null) streams.remove(conn);
            conn.close();
            throw e;
        }
    }

    /**
     * Whether outlier detection has ejected the upstream {@code conn} went through as it was made
     * ({@link ServerConnection#outlierKey}): no chained proxy's code runs.
     */
    private boolean ownEjected(ServerConnection conn) {
        OutlierDetector outliers = server.outlierDetector;
        String outlierKey = conn.outlierKey;
        return outliers != null && via == null && outlierKey != null && outliers.ejected(outlierKey);
    }

    /** Whether outlier detection has ejected the upstream through {@code proxy} (null for none) to {@code hostAndPort}. */
    private boolean outlierEjected(ChainedProxy proxy, String hostAndPort) {
        OutlierDetector outliers = server.outlierDetector;
        return outliers != null && via == null && hostAndPort != null && outliers.ejected(proxy, hostAndPort);
    }

    /**
     * Counts {@code status} as the result of {@code ex}'s attempt with the upstream through {@code
     * proxy} (null for none) to {@code hostAndPort}, for outlier detection ({@link
     * OutlierDetector#result}); the request's routes are what {@code max_ejection_percent} applies to.
     * A relay's user requests ({@link Exchange#tunnelBackend}) are not counted.
     */
    private void outlierResult(Exchange ex, ChainedProxy proxy, String hostAndPort, int status) {
        outlierResult(ex, proxy, hostAndPort, status, null);
    }

    /**
     * As {@link #outlierResult(Exchange, ChainedProxy, String, int)}, for an attempt on a
     * connection to {@code proxy} that was made under {@code carrierKey} ({@link
     * ServerConnection#outlierKey}; null for none or not known): not counted in the request's group
     * while that key is ejected.
     */
    private void outlierResult(Exchange ex, ChainedProxy proxy, String hostAndPort, int status, String carrierKey) {
        OutlierDetector outliers = server.outlierDetector;
        // (A relay's backend is no upstream outlier detection could eject: its agents' tunnels are
        // the only way to it, so the request's results are not counted.)
        if (outliers == null || via != null || hostAndPort == null || ex.tunnelBackend != null) return;
        outliers.result(proxy, hostAndPort, status, outlierRoute(ex, hostAndPort), outlierPeers(ex), ex.outlierGroup,
                carrierKey);
    }

    /**
     * Counts {@code status} as the result of {@code ex}'s exchange on {@code conn}, which it holds:
     * for the upstream {@code conn} went through as it was made ({@link ServerConnection#outlierKey},
     * its own stats, {@link ServerConnection#outlierCluster}), so that no chained proxy's getter
     * runs. One whose upstream was not recorded is counted by its chained proxy. The stats are those
     * of the upstream as they are now ({@link ProxyStats#current}): a direct one's by the name the
     * request gave it ({@code Example.com}, not the {@code example.com} an HTTP/2 connection it
     * shares was made for, as its stream records), one through a chained proxy its connection's.
     */
    private void outlierResult(Exchange ex, ServerConnection conn, int status) {
        OutlierDetector outliers = server.outlierDetector;
        String hostAndPort = conn.hostAndPort;
        String outlierKey = conn.outlierKey;
        if (outlierKey == null) {
            outlierResult(ex, conn.chainedProxy, hostAndPort, status);
            return;
        }
        if (outliers == null || via != null || hostAndPort == null || ex.tunnelBackend != null) return;
        // (The upstream's own stats, as they are now: not those of the cluster the request was routed to.)
        ProxyStats.ClusterStats cluster =
                server.stats.current(conn.outlierCluster != null ? conn.outlierCluster : conn.cluster);
        // In the group of the request's routes, as the route it was taken for (made through another
        // spelling of it, its key is not the group's): the route's key, taken with the group.
        OutlierDetector.RouteGroup group = ex.outlierGroup;
        ChainedProxy matched = ex.routeMatchedOn == conn ? ex.routeMatched : null;
        String groupKey = group == null || matched == null ? null : group.keyOf(matched);
        outliers.result(outlierKey, hostAndPort, cluster.name, cluster.outlier, status,
                outlierRoute(ex, conn, hostAndPort), outlierPeers(ex), group, groupKey != null ? groupKey : outlierKey);
    }

    /** Whether {@code conn} runs through a tunnel that a chained proxy opened: what comes on it is the server's, not the proxy's. */
    private static boolean insideTunnel(ServerConnection conn) {
        return conn.chainedProxy != null && (conn.reachesOrigin() || conn.throughSocks);
    }

    /**
     * Counts a response's status for outlier detection. Through a chained proxy, not one from
     * inside its tunnel, whose opening was counted; and of an HTTP proxy's own no failure, which
     * may be what the server answered.
     */
    private void responseResult(Exchange ex, ServerConnection conn, int status) {
        if (conn.chainedProxy != null && (insideTunnel(conn) || status >= 500)) return;
        outlierResult(ex, conn, status);
    }

    /**
     * The chained proxy {@code key} opened a tunnel for {@code ex}: its success, whatever becomes of
     * it, TLS with the server in it included.
     *
     * @param proxy the route it was taken for, asked nothing: its connection is held
     */
    private void tunnelOpened(Exchange ex, ChainedProxy proxy, String key, ProxyStats.ClusterStats cluster, String hostAndPort) {
        ex.tunnelStands = true;
        OutlierDetector outliers = server.outlierDetector;
        if (outliers == null || via != null || ex.tunnelBackend != null) return;
        OutlierDetector.RouteGroup group = ex.outlierGroup;
        String member = group == null ? null : group.keyOf(proxy);
        outliers.result(key, hostAndPort, cluster.name, cluster.outlier, 200, () -> null, List.of(), group, member != null ? member : key);
    }

    /** Counts an exchange that ended without a response, as {@code status}: through a chained proxy, if it does not answer itself. */
    private void failedResult(Exchange ex, ServerConnection conn, int status) {
        if (conn.chainedProxy == null) {
            outlierResult(ex, conn, status);
            return;
        }
        OutlierDetector outliers = server.outlierDetector;
        if (outliers == null || insideTunnel(conn) || conn.outlierKey == null || via != null || ex.tunnelBackend != null) return;
        ChainedProxy matched = ex.routeMatchedOn == conn ? ex.routeMatched : null;
        String member = ex.outlierGroup == null || matched == null ? null : ex.outlierGroup.keyOf(matched);
        ask(ex, conn.chainedProxy, conn.outlierKey, conn.outlierCluster != null ? conn.outlierCluster : conn.cluster, conn.hostAndPort,
                status, matched, member != null ? member : conn.outlierKey, conn.outlierKey);
    }

    private void failedBeyond(Exchange ex, ChainedProxy proxy, String hostAndPort, IOException cause) {
        failedBeyond(ex, proxy, hostAndPort, cause, ex.attemptOutlierKey);
    }

    /**
     * An attempt through {@code proxy} failed once that had been told of the server. An answer (a
     * status, a SOCKS reply) says that the proxy is there: a failure to reach the server is none of
     * the proxy's, whoever asked for that server. Anything else, a silence, a close, nonsense, may be
     * either's: the proxy is asked.
     */
    private void failedBeyond(Exchange ex, ChainedProxy proxy, String hostAndPort, IOException cause, String carrierKey) {
        if (server.outlierDetector == null || via != null || hostAndPort == null || ex.tunnelBackend != null) return;
        if (cause instanceof Socks.Refused) return;
        int status = connectFailureStatus(cause);
        if (cause instanceof ChainedProxyConnectException refused && refused.status().isPresent()) {
            if (status < 500) outlierResult(ex, proxy, hostAndPort, status, carrierKey);
            return;
        }
        String key = OutlierDetector.key(proxy, hostAndPort);
        ask(ex, proxy, key, server.stats.cluster(proxy, hostAndPort), hostAndPort, status, null, key, carrierKey != null ? carrierKey : key);
    }

    /**
     * Has the chained proxy {@code key} asked, beside this exchange, whether it answers; if not, its
     * failure counts as {@code status}. (What waits for that keeps nothing else of the exchange.)
     *
     * @param matched the route its connection was taken for, null if that is {@code key}'s own
     * @param member its key in the group of the request's routes
     * @param own the key its connection was made under
     */
    private void ask(Exchange ex, ChainedProxy proxy, String key, ProxyStats.ClusterStats cluster, String hostAndPort, int status,
            ChainedProxy matched, String member, String own) {
        DefaultHttpProxyServer server = this.server;
        OutlierDetector outliers = server.outlierDetector;
        ProxyStats.ClusterStats current = server.stats.current(cluster);
        // (Only the routes it was given: the manager is not asked for some now.)
        List<ChainedProxy> given = ex.routeGiven;
        Supplier<List<ChainedProxy>> route = () -> given == null || matched == null ? given : without(matched, given, hostAndPort);
        OutlierDetector.RouteGroup group = ex.outlierGroup;
        int millis = ProxyChecks.limitMillis(server.getConnectTimeout());
        outliers.checks.failed(key, millis, () -> {
            boolean answers;
            try {
                answers = HealthProbes.answers(server, proxy, System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(millis));
            } catch (IOException | RuntimeException e) {
                LOG.log(Level.DEBUG, "chained proxy " + key + " cannot be asked: " + e);
                throw e;
            }
            current.outlier.checked(answers);
            if (!answers) LOG.log(Level.DEBUG, "chained proxy " + key + " does not answer");
            return answers;
        }, (at, over) -> outliers.failed(key, hostAndPort, current.name, current.outlier, status, route, group, member, own, at, over));
    }

    /**
     * Records that {@code ex}'s results on {@code conn}, a connection (a stream, a tunnel) at hand
     * that went through {@code matched} as it was made, are that route's ({@link
     * Exchange#routeMatched}), outside an intercepted proxy's tunnels, where outlier detection
     * judges them. Returns {@code conn}.
     */
    private ServerConnection matchedRoute(Exchange ex, ChainedProxy matched, ServerConnection conn) {
        if (via == null && conn != null) {
            ex.routeMatched = matched;
            ex.routeMatchedOn = conn;
        }
        return conn;
    }

    /**
     * {@link #outlierRoute(Exchange, String)} for a result on {@code conn}: without the route
     * {@code conn} was taken for ({@link Exchange#routeMatched}), which is the upstream under the
     * key recorded as it was made, already one of the routes. (Spelled another way, {@code
     * 127.0.0.1:8080} for a connection made through {@code localhost:8080}, it would count twice.)
     * Every other object of the routes that is the matched one's upstream goes too: under its key,
     * at the same address ({@link #addressKey}: its number and port, and over TLS its name), as
     * outlier detection tells upstreams apart, whatever its credentials or local address; one under
     * that key at another address (another address of the name) stays, another upstream.
     */
    private Supplier<List<ChainedProxy>> outlierRoute(Exchange ex, ServerConnection conn, String hostAndPort) {
        Supplier<List<ChainedProxy>> route = outlierRoute(ex, hostAndPort);
        ChainedProxy matched = ex.routeMatchedOn == conn ? ex.routeMatched : null;
        if (matched == null) return route;
        return () -> {
            List<ChainedProxy> all = route.get();
            return all == null ? null : without(matched, all, hostAndPort);
        };
    }

    /** {@code all} but {@code matched}, and whatever is the same upstream. */
    private static List<ChainedProxy> without(ChainedProxy matched, List<ChainedProxy> all, String hostAndPort) {
        // (Asked for, as the routes' own keys are, before outlier detection takes any lock.)
        String matchedKey = OutlierDetector.key(matched, hostAndPort);
        String matchedAddress = upstreamAddress(matched);
        List<ChainedProxy> others = new ArrayList<>(all.size());
        for (ChainedProxy candidate : all) {
            if (candidate == matched) continue;
            if (OutlierDetector.key(candidate, hostAndPort).equals(matchedKey)
                    && matchedAddress != null && matchedAddress.equals(upstreamAddress(candidate))) continue;
            others.add(candidate);
        }
        return others;
    }

    /** {@code proxy}'s address as its upstream ({@link #addressKey}), or null if its getters throw or give none. */
    private static String upstreamAddress(ChainedProxy proxy) {
        try {
            InetSocketAddress address = proxy.getChainedProxyAddress();
            return address == null ? null : addressKey(proxy, address);
        } catch (RuntimeException e) {
            return null;
        }
    }

    /**
     * The request's routes, what {@code max_ejection_percent} applies to: those it was given, so
     * that the manager is not asked again. One that took a connection it already had was given
     * none, and the manager is asked for them, once.
     */
    private Supplier<List<ChainedProxy>> outlierRoute(Exchange ex, String hostAndPort) {
        return () -> {
            if (ex.routeGiven != null) return ex.routeGiven;
            // (Once: every detection on the exchange's results is judged on that one answer.)
            if (!ex.routeAskedDone) {
                ex.routeAskedDone = true;
                ex.routeAsked = lookupFor(ex, hostAndPort);
            }
            return ex.routeAsked;
        };
    }

    /** A cluster's endpoints, each other's alternatives: what {@code max_ejection_percent} is of. */
    private static List<String> outlierPeers(Exchange ex) {
        return ex.clusterTarget == null ? List.of() : ex.clusterTarget.cluster().hostsAndPorts();
    }

    /**
     * Whether {@code e}, an attempt's failure through {@code proxy}, is the server's failed TLS
     * handshake inside the tunnel the chained proxy made: the server's failure, not the proxy's,
     * so outlier detection does not count it against the proxy (it keys what goes through a
     * chained proxy by the proxy alone). Through no proxy, it is the server's and counts.
     */
    private static boolean serverTlsThroughProxy(ChainedProxy proxy, IOException e) {
        return proxy != null && proxy != ChainedProxyAdapter.FALLBACK_TO_DIRECT_CONNECTION
                && e instanceof TlsHandshakeFailed failed && failed.withServer;
    }

    /**
     * What a failed connection counts as for outlier detection: the status a chained proxy refused
     * the {@code CONNECT} with, or {@code 503}, as Envoy counts a connection failure.
     */
    private static int connectFailureStatus(IOException cause) {
        if (cause instanceof ChainedProxyConnectException refused && refused.status().isPresent()) {
            return refused.status().getAsInt();
        }
        return 503;
    }

    private static void releasePending(Exchange ex) {
        UpstreamCircuitBreakers.Slot slot = ex.pendingSlot;
        if (slot != null) {
            ex.pendingSlot = null;
            slot.release();
        }
    }

    private static void releaseRequest(Exchange ex) {
        UpstreamCircuitBreakers.Slot slot = ex.requestSlot;
        if (slot != null) {
            ex.requestSlot = null;
            slot.release();
        }
    }

    private static void releaseRetry(Exchange ex) {
        UpstreamCircuitBreakers.Slot slot = ex.retrySlot;
        if (slot != null) {
            ex.retrySlot = null;
            slot.release();
        }
    }

    /** Gives back every circuit breaker slot {@code ex} still holds. */
    private static void releaseUpstreamSlots(Exchange ex) {
        releasePending(ex);
        releaseRetry(ex);
        UpstreamCircuitBreakers.Slot request = ex.requestSlot;
        if (request != null) {
            ex.requestSlot = null;
            request.release();
        }
    }

    /**
     * Tells the filters and trackers that {@code conn}, a connection to a server, is made. The TLS
     * failure of an attempt before it, which {@code tlsHandshakeFailed} reported, is not the
     * exchange's: its record's {@code %UPSTREAM_TRANSPORT_FAILURE_REASON%} is of the connection it
     * used (set again if that one's deferred handshake fails).
     */
    private void connected(Exchange ex, ServerConnection conn) {
        ex.flow.clearTransportFailure();
        recordUpstream(ex, conn);
        connectHook(ex, "proxyToServerConnectionSucceeded", () -> ex.filters.proxyToServerConnectionSucceeded(conn.flowContext));
        server.trackers.fire(t -> t.serverConnected(conn.flowContext, conn.remoteAddress));
    }

    /**
     * As {@link #connected}, for an HTTP/3 connection that others will share: asks {@code ex}'s filters before anybody has it,
     * so that none they refuse is ever used. The rest is done once {@code ex} has its stream.
     */
    private void approveHttp3(Exchange ex, String hostAndPort, Http3UpstreamConnection made) {
        // (Before anybody shares it.)
        if (ex.ownAddress) made.ownAddress = true;
        ex.flow.clearTransportFailure();
        ex.flow.upstream(made.remote, null, hostAndPort, null);
        ex.flow.upstreamProtocol("HTTP/3");
        FullFlowContext context = new FullFlowContext(ex.flow, hostAndPort, null, made.remote);
        connectHook(ex, "proxyToServerConnectionSucceeded", () -> ex.filters.proxyToServerConnectionSucceeded(context));
    }

    /**
     * Runs {@code hook}, one that is told where a connection to a server goes as it is made. If it throws, whatever it is, the
     * request goes nowhere: {@link RefusedByHook}, or the error itself.
     */
    private void connectHook(Exchange ex, String name, Runnable hook) {
        try {
            hook.run();
        } catch (Error e) {
            connectHookFailed(ex);
            throw e;
        } catch (Throwable e) {
            connectHookFailed(ex);
            throw new RefusedByHook(name, e);
        }
    }

    private void connectHookFailed(Exchange ex) {
        HookFailures.mark(ex.flow, "connection");
        ProtocolStats.HookStats hooks = server.stats.hooks.httpFilters;
        hooks.failed(hooks.start());
    }

    /** The longest all backoff waits of one request may add up to by default: 30 s or the connect timeout. */
    private static final long MAX_BACKOFF_TOTAL_NANOS = TimeUnit.SECONDS.toNanos(30);

    /**
     * The most all backoff waits of {@code ex}'s request may add up to: {@code backoff}'s own
     * budget ({@link RetryBackoff#withBudget}), none ({@link RetryBackoff#unbudgeted()}), else the
     * connect timeout, at most 30 s.
     */
    private long backoffBudgetNanos(Exchange ex, RetryBackoff backoff) {
        if (backoff.isUnbudgeted()) return Long.MAX_VALUE;
        java.util.Optional<java.time.Duration> own = backoff.budget();
        if (own.isPresent()) return own.get().toNanos();
        long connectTimeout = TimeUnit.MILLISECONDS.toNanos(connectTimeoutMillis(ex));
        return connectTimeout > 0 ? Math.min(connectTimeout, MAX_BACKOFF_TOTAL_NANOS) : MAX_BACKOFF_TOTAL_NANOS;
    }

    /**
     * The connect timeout for {@code ex}'s connection attempts, in milliseconds (0 = none): the
     * filters' ({@link HttpFilters#proxyToServerConnectTimeout()}), else the server's.
     */
    private int connectTimeoutMillis(Exchange ex) {
        if (ex.connectTimeoutMillis < 0) {
            java.time.Duration own = null;
            try {
                own = ex.filters.proxyToServerConnectTimeout();
            } catch (RuntimeException e) {
                LOG.log(Level.WARNING, ex.log + "proxyToServerConnectTimeout threw; using the server's", e);
            }
            if (own == null || !own.isPositive()) {
                // The cluster's own, for a request routed to one ({@code connect_timeout_ms}).
                ClusterTarget target = ex.clusterTarget;
                own = target == null ? null : target.cluster().cluster().connectTimeout().orElse(null);
            }
            ex.connectTimeoutMillis = own != null && own.isPositive()
                    ? (int) Math.max(1, Math.min(Integer.MAX_VALUE, own.toMillis()))
                    : Math.max(0, server.getConnectTimeout());
        }
        return ex.connectTimeoutMillis;
    }

    /**
     * The timeout of a TLS handshake for {@code ex}'s connection that begins now (zero = none): the
     * filters' ({@link HttpFilters#proxyToServerTlsHandshakeTimeout()}), else the server's, and no
     * longer than its duration limit leaves it.
     */
    private java.time.Duration tlsHandshakeTimeout(Exchange ex) {
        if (ex.tlsHandshakeTimeout == null) {
            java.time.Duration own = null;
            try {
                own = ex.filters.proxyToServerTlsHandshakeTimeout();
            } catch (RuntimeException e) {
                LOG.log(Level.WARNING, ex.log + "proxyToServerTlsHandshakeTimeout threw; using the server's", e);
            }
            ex.tlsHandshakeTimeout = own != null && own.isPositive() ? own : server.tlsHandshakeTimeout;
        }
        java.time.Duration timeout = ex.tlsHandshakeTimeout;
        if (ex.durationLeft() == Long.MAX_VALUE) return timeout;
        java.time.Duration most = java.time.Duration.ofMillis(ex.within(0));
        return timeout.isPositive() && timeout.compareTo(most) <= 0 ? timeout : most;
    }

    /**
     * The retry policy for {@code ex}: its filters' ({@link HttpFilters#retryPolicy()}), which
     * keeps the server policy's retry budget when it has none of its own, else the server's; null
     * for none. A policy with a budget has the circuit breakers count requests from now on.
     */
    private org.microproxy.RetryPolicy retryPolicy(Exchange ex) {
        org.microproxy.RetryPolicy policy = ex.live.retryPolicy;
        org.microproxy.RetryPolicy own = null;
        try {
            own = ex.filters.retryPolicy();
        } catch (RuntimeException e) {
            LOG.log(Level.WARNING, ex.log + "retryPolicy threw; using the server's", e);
        }
        ex.ownRetryPolicy = own != null;
        return own != null ? withServerBudget(ex.live, own) : counted(policy);
    }

    /** {@code own}, with the server policy's retry budget when it has none of its own; counted ({@link #counted}). */
    private org.microproxy.RetryPolicy withServerBudget(LiveSettings live, org.microproxy.RetryPolicy own) {
        org.microproxy.RetryPolicy policy = live.retryPolicy;
        return counted(own.budget().isEmpty() && policy != null && policy.budget().isPresent()
                ? own.toBuilder().budget(policy.budget().get()).build() : own);
    }

    /** {@code policy}; one with a budget has the circuit breakers count requests from now on. */
    private org.microproxy.RetryPolicy counted(org.microproxy.RetryPolicy policy) {
        if (policy != null && policy.budget().isPresent()) server.circuitBreakers.countRequests();
        return policy;
    }

    /**
     * The backoff between {@code ex}'s connection attempts: the filters' ({@link
     * HttpFilters#chainedProxyRetryBackoff()}), else the server's.
     */
    private RetryBackoff retryBackoff(Exchange ex) {
        RetryBackoff own = null;
        try {
            own = ex.filters.chainedProxyRetryBackoff();
        } catch (RuntimeException e) {
            LOG.log(Level.WARNING, ex.log + "chainedProxyRetryBackoff threw; using the server's", e);
        }
        return own != null ? own : server.chainedProxyBackoff;
    }

    /**
     * Waits before trying the next candidate after {@code failures} failed attempts, as {@code
     * backoff} says but at most {@code budget} nanoseconds, while watching for the client to
     * leave. Returns how long it waited.
     *
     * @throws ClientFailure if the client disconnected meanwhile
     */
    private long backOff(Exchange ex, RetryBackoff backoff, int failures, long budget, String hostAndPort,
            ChainedProxy next) throws IOException {
        java.util.random.RandomGenerator random = server.backoffRandom;
        long wait = Math.min(Math.min(budget, ex.durationLeft()),
                (random == null ? backoff.delay(failures) : backoff.delay(failures, random)).toNanos());
        if (wait <= 0) return 0;
        if (LOG.isLoggable(Level.DEBUG)) {
            LOG.log(Level.DEBUG, ex.log + "waiting " + TimeUnit.NANOSECONDS.toMillis(wait) + " ms before trying "
                    + (next == null ? "a direct connection" : "chained proxy " + next.getChainedProxyAddress())
                    + " for " + hostAndPort + " after " + failures + " failed attempt" + (failures == 1 ? "" : "s"));
        }
        ProxyStats.ClusterStats cluster = server.stats.enabled ? clusterStats(ex, next, hostAndPort)
                : ProxyStats.ClusterStats.NOOP;
        cluster.backoffEngaged.inc();
        cluster.backoffActive.inc();
        java.util.function.LongConsumer sleeper = server.backoffSleeper;
        long start = System.nanoTime();
        try {
            if (sleeper != null) {
                sleeper.accept(wait);
                return wait;
            }
            awaitUnlessClientLeaves(ex, start + wait);
        } finally {
            cluster.backoffActive.dec();
        }
        return System.nanoTime() - start;
    }

    /**
     * Where {@code ex}'s direct connections to {@code hostAndPort} go, if not where its name resolves
     * to: the address its filters chose ({@link HttpFilters#proxyToServerResolutionStarted}), asked
     * once per exchange and server, and again for a retry; else, for the session's server, where the
     * session's {@code CONNECT} went; else null.
     */
    private InetSocketAddress chosenAddress(Exchange ex, String hostAndPort) {
        if (!hostAndPort.equals(ex.chosenFor)) {
            InetSocketAddress[] answer = new InetSocketAddress[1];
            connectHook(ex, "proxyToServerResolutionStarted", () -> answer[0] = ex.filters.proxyToServerResolutionStarted(hostAndPort));
            InetSocketAddress chosen = answer[0];
            InetSocketAddress pinned = pinnedServer;
            boolean ofFlow = false;
            if (chosen == null && pinned != null && hostAndPort.equalsIgnoreCase(mitmHostAndPort)) {
                // QUIC intercepted inside a CONNECT-UDP flow: its server is where the flow went.
                chosen = new InetSocketAddress(pinned.getAddress(), HostAndPort.parse(hostAndPort, 80).port());
                ofFlow = true;
            } else if (chosen == null) {
                chosen = hostAndPort.equalsIgnoreCase(mitmHostAndPort) ? sessionAddress : null;
                for (Hop hop = via; chosen == null && hop != null; hop = hop.parent) {
                    if (hostAndPort.equalsIgnoreCase(hop.proxy)) chosen = hop.proxyAddress;
                }
            }
            ex.ownAddress = chosen != null && !ofFlow;
            if (ex.ownAddress) ex.flow.ownUpstream();
            ex.chosen = chosen;
            ex.chosenFor = hostAndPort;
        }
        return ex.chosen;
    }

    /** {@link #chosenAddress} if {@code ex}'s filters were asked for it; else null. */
    private static InetSocketAddress chosenBefore(Exchange ex, String hostAndPort) {
        return hostAndPort.equals(ex.chosenFor) ? ex.chosen : null;
    }

    /**
     * The part of the keys of {@code ex}'s direct connections to {@code hostAndPort} that keeps those
     * to an address the filters chose apart from those to others: empty for where the name resolves to.
     */
    private String chosenKey(Exchange ex, String hostAndPort) {
        InetSocketAddress chosen = chosenAddress(ex, hostAndPort);
        return chosen == null ? "" : "|to=" + numeric(chosen).toLowerCase(java.util.Locale.ROOT);
    }

    /**
     * Whether {@code conn}, kept from an exchange before, goes where {@code ex}'s filters send the
     * request. Through a chained proxy or a hop they do not say.
     */
    private boolean goesWhereSent(Exchange ex, ServerConnection conn, String hostAndPort) {
        return conn.chainedProxy != null || conn.through != null || conn.chosenKey.equals(chosenKey(ex, hostAndPort));
    }

    /** {@code conn}, at hand for {@code ex}'s request under {@code key}; or null, closed, if it does not go where that is sent. */
    private ServerConnection unlessElsewhere(Exchange ex, ServerConnection conn, String key, String hostAndPort) {
        try {
            if (goesWhereSent(ex, conn, hostAndPort)) return conn;
        } catch (RuntimeException | Error e) {
            giveBack(conn);
            throw e;
        }
        LOG.log(Level.DEBUG, ex.log + "not using " + conn + ": the filters chose another address");
        serverConnections.remove(key, conn);
        StreamServerConnections streams = streamConnections;
        if (streams != null) streams.remove(conn);
        conn.close();
        return null;
    }

    /** Resolves a server for a direct connection, reporting it (its first address, which is judged) to {@code filters}. */
    private HappyEyeballs.Addresses resolveServer(String hostAndPort, Exchange ex) throws UnknownHostException {
        HttpFilters filters = ex.filters;
        HostAndPort target = HostAndPort.parse(hostAndPort, 80);
        InetSocketAddress remote = chosenAddress(ex, hostAndPort);
        // (An address the resolver answered was judged as it was: it is behind the destination guard.)
        HappyEyeballs.Addresses found = null;
        try {
            if (remote == null) {
                ex.flow.markFirst(ClientFlowContext.DNS_START);
                found = server.resolve(target.host(), target.port());
                ex.flow.mark(ClientFlowContext.DNS_END);
            } else if (remote.isUnresolved()) {
                // A filter may name another host rather than an address: resolve it the same way.
                ex.flow.markFirst(ClientFlowContext.DNS_START);
                found = server.resolve(remote.getHostString(), remote.getPort());
                ex.flow.mark(ClientFlowContext.DNS_END);
            }
        } catch (DestinationDeniedException e) {
            // Refused, not unresolved: filters were told the name did not resolve for no reason it has.
            throw e;
        } catch (UnknownHostException e) {
            // (Not for a client that left during the lookup.)
            if (!ClientWaits.over()) filters.proxyToServerResolutionFailed(hostAndPort);
            throw e;
        }
        // An address a filter chose (or the flow's pinned server) is judged like any other.
        if (found == null) found = HappyEyeballs.Addresses.given(server.destinations.checkConnect(remote, target.host()));
        InetSocketAddress resolved = found.first();
        connectHook(ex, "proxyToServerResolutionSucceeded", () -> filters.proxyToServerResolutionSucceeded(hostAndPort, resolved));
        return found;
    }

    /**
     * Whether a failed connect to an HTTP chained proxy, to send it a {@code CONNECT}, was a reset:
     * the proxy accepted the connection and reset it (the JDK's {@code "Connection reset by peer
     * (connect failed)"}). A refused or unreachable proxy ({@link ConnectException}, {@link
     * java.net.NoRouteToHostException}, a {@code SocketException} such as {@code "Network is
     * unreachable"}, which the JDK gives the same type as a reset) answered nothing, and stays
     * what it is.
     */
    static boolean resetWhileConnecting(ChainedProxy proxy, Mode mode, java.net.SocketException e) {
        if (!asksForConnect(proxy, mode)) return false;
        if (e instanceof ConnectException || e instanceof java.net.NoRouteToHostException) return false;
        return String.valueOf(e.getMessage()).toLowerCase(java.util.Locale.ROOT).contains("connection reset");
    }

    /** Whether {@code proxy} is an HTTP chained proxy that the connection asks for a {@code CONNECT}. */
    private static boolean asksForConnect(ChainedProxy proxy, Mode mode) {
        return proxy != null && proxy.getChainedProxyType() == ChainedProxyType.HTTP && mode != Mode.PLAIN;
    }

    /**
     * What {@code e} is, thrown on the connection to an HTTP chained proxy asked for a {@code
     * CONNECT} after it accepted the connection, until its answer is read: setting the socket's
     * options (a reset socket fails them, as {@code "Invalid argument"} on macOS), writing the
     * {@code CONNECT}, reading the answer. Any {@code SocketException} there is the proxy's reset
     * ({@link ChainedProxyConnectException#reset}), whatever its message, unless the proxy closed
     * the socket itself (the client went away, a deadline), or it is one of the typed failures
     * already. Elsewhere, {@code e} as it is.
     */
    static java.net.SocketException afterAccept(ChainedProxy proxy, Mode mode, Socket plain, Socket active,
            java.net.SocketException e) {
        if (!asksForConnect(proxy, mode) || e instanceof ConnectException) return e;
        // (A TLS chained proxy's socket does not say that the socket under it was closed.)
        if (plain.isClosed() || active.isClosed()) return e;
        return ChainedProxyConnectException.reset(e);
    }

    /**
     * How an address of the server {@code host}, or of the chained proxy {@code given} (null for
     * none), is connected to: from {@code local}, if that is not null.
     *
     * @param hostAndPort the server as the request has it
     * @param lookedUp the name whose addresses they are: another than {@code host} where a filter chose it
     */
    private HappyEyeballs.Dial dial(String hostAndPort, String host, String lookedUp, InetSocketAddress given, InetSocketAddress local, ServerSockets sockets) {
        GroupConnections.Places places = sockets.ex.places;
        return new HappyEyeballs.Dial() {
            @Override
            public Socket open() throws IOException {
                Socket socket = sockets.next();
                try {
                    server.socketBuffers.upstream(socket);
                    if (local != null) socket.bind(local);
                    return socket;
                } catch (Throwable t) {
                    Tls.closeQuietly(socket);
                    throw t;
                }
            }

            @Override
            public boolean oneAtATime() {
                return local != null && local.getPort() != 0;
            }

            @Override
            public boolean roomBeside() {
                return sockets.room();
            }

            @Override
            public TimedLookups.Asker client() {
                return server.lookups.client();
            }

            @Override
            public void judge(InetSocketAddress address) throws DestinationDeniedException {
                if (given != null) {
                    server.judgeChainedProxy(given, address);
                } else {
                    // (As the first was: as the name's that was looked up, and right before connecting as the server's.)
                    server.destinations.checkConnect(address, lookedUp);
                    if (group == null) server.destinations.verifyConnect(address, host);
                }
            }

            /** (A group may be sealed, or an address become another's, while one after the other is tried.) */
            @Override
            public void now(InetSocketAddress address) throws IOException {
                if (group == null || given != null) return;
                // (First: whatever changes after the look finds it.)
                places.ask(address);
                judged("asking");
                LiveSettings now = allowing(address);
                server.decisions.enter(sockets.ex.flow, now).call(() -> {
                    server.destinations.verifyGroups(hostAndPort, address, connects(sockets.ex));
                    return null;
                });
                judged("answered");
                // (The answer may have taken as long as a seal, which has ended the request then, or is still to be found.)
                allowing(address);
                // (Its client may have left: that is no reason if the connection is for others too, whom a seal ends as well.)
                if (sockets.ex.connectingForOthers == null && clientGone(sockets.ex)) throw goneFailure();
                org.microproxy.DestinationPolicy.Reason not = places.let(address);
                if (not != null) throw server.destinations.noMoreTheGroups(hostAndPort, address, not);
            }

            /** The settings of now, by which the request may go on to {@code address}. */
            private LiveSettings allowing(InetSocketAddress address) throws IOException {
                LiveSettings now = live();
                if (now.refused == GroupConnections.Refusal.NO_ANSWER) {
                    throw new DestinationDeniedException(new org.microproxy.DestinationPolicy.Verdict(false,
                            org.microproxy.DestinationPolicy.Reason.NO_ANSWER, address.getAddress(), null), "no answer about the group");
                }
                if (disallowed(now, sockets.ex, false)) throw disallowed();
                return now;
            }

            @Override
            public Within asHere() {
                return server.destinations.carry();
            }
        };
    }

    /** Connects {@code race} for {@code ex}; with several addresses to try, only until the client leaves. */
    private Socket connect(HappyEyeballs.Race race, Exchange ex) throws IOException {
        int timeout = ex.within(connectTimeoutMillis(ex));
        // (An HTTP/2 or HTTP/3 client's leaving cancels it: ClientWaits.)
        if (!race.several() || !(ex.channel instanceof Http1ClientChannel h1)) {
            return race.connect(timeout);
        }
        h1.awaitingServer(() -> true, () -> {
            try {
                if (h1.watch().endedByProxy()) endedUnderneath();
            } finally {
                race.cancel();
            }
        });
        try {
            return race.connect(timeout);
        } finally {
            // (It notes who ended the connection, for the exchange's record.)
            h1.serverAnswered();
        }
    }

    private ServerConnection connectVia(String hostAndPort, Exchange ex, ChainedProxy proxy, Mode mode)
            throws IOException {
        ProxyRead read = ProxyRead.of(proxy);
        Http2Origins.Key proxyKey = http2ProxyKey(read.seen, ex, mode);
        return proxyKey != null ? connectViaHttp2(hostAndPort, ex, proxy, read, mode, proxyKey)
                : connectVia(hostAndPort, ex, proxy, read, mode, null);
    }

    /**
     * A socket for a connection to a server, which counts for the client until it is closed. An exchange that has had one may
     * have another at the client's limit too, as for a retry.
     */
    private Socket serverSocket(Exchange ex, boolean tls) throws NoServerFiles {
        DownstreamConnectionLimits.Permit place = permit();
        if (place == null) return new Socket(Proxy.NO_PROXY);
        DownstreamConnectionLimits.Server file = place.server(tls, ex.hadServer);
        if (file == null) throw new NoServerFiles();
        ex.hadServer = true;
        return new CountedSocket(file);
    }

    /** The sockets of one attempt at a server: each counts for the client, until it is closed. */
    private final class ServerSockets {
        private final Exchange ex;
        private final boolean tls;
        /** The first, made before the attempt began. */
        private final java.util.concurrent.atomic.AtomicReference<Socket> first;

        ServerSockets(Exchange ex, boolean tls, Socket first) {
            this.ex = ex;
            this.tls = tls;
            this.first = new java.util.concurrent.atomic.AtomicReference<>(first);
        }

        /** Another address may take the same time as those that are being tried, or come after them. */
        Socket next() throws NoServerFiles {
            Socket made = first.getAndSet(null);
            return made != null ? made : serverSocket(ex, tls);
        }

        boolean room() {
            DownstreamConnectionLimits.Permit place = permit();
            return place == null || place.roomForServer(tls);
        }
    }

    /**
     * Connects to {@code hostAndPort} directly, or through {@code proxy} (null for direct), which is
     * what {@code read} says: over HTTP/1.1, SOCKS or a plain TCP connection. With {@code proxyKey}, {@code proxy} is offered
     * HTTP/2 ({@link ChainedProxy#http2()}): a connection that speaks it is returned as soon as it is
     * made, marked {@link ServerConnection#http2}, for {@link #connectViaHttp2} to start HTTP/2 on;
     * one whose TLS chose HTTP/1.1 goes on as any other.
     */
    private ServerConnection connectVia(String hostAndPort, Exchange ex, ChainedProxy proxy, ProxyRead read, Mode mode,
            Http2Origins.Key proxyKey) throws IOException {
        // (While it waited for a connection to an HTTP/2 proxy, say: none is made after the limit.)
        if (ex.durationUp()) throw new SocketTimeoutException("max_stream_duration reached");
        ClientWaits.check();
        HttpFilters filters = ex.filters;
        HostAndPort target = HostAndPort.parse(hostAndPort, 80);
        HappyEyeballs.Addresses addresses;
        InetSocketAddress given = read.given;
        if (proxy == null) {
            addresses = ex.takePreResolved(hostAndPort);
            if (addresses == null) {
                try {
                    addresses = resolveServer(hostAndPort, ex);
                } catch (UnknownHostException e) {
                    ClientWaits.check();
                    throw e;
                }
            }
        } else {
            if (given == null) {
                throw new ConnectException("chained proxy has no address");
            }
            // Through the proxy's resolver, and judged (an UpstreamProxyManager's are the operator's; others' are not)
            ex.flow.markFirst(ClientFlowContext.DNS_START);
            try {
                addresses = server.resolveChainedProxy(given);
            } catch (DestinationDeniedException e) {
                throw e;
            } catch (UnknownHostException e) {
                ClientWaits.check();
                // The route failed, not the server's name: a ConnectFailed, not an UnresolvedHost.
                throw new UnresolvedChainedProxy(given, e);
            }
            ex.flow.mark(ClientFlowContext.DNS_END);
        }
        ServerConnection[] holder = new ServerConnection[1];
        ex.attempt = new FullFlowContext(ex.flow, hostAndPort, proxy, addresses.first(), serverSession(holder));
        ProxyStats.ClusterStats cluster = clusterStats(ex, proxy, hostAndPort);

        ChainedProxy seen = read.seen;
        boolean overTls = mode == Mode.TLS || seen != null && seen.requiresEncryption();
        // (Before anybody is told of an attempt: without room there is none.)
        Socket first = serverSocket(ex, overTls);
        // A real attempt starts: its failure is told to filters as its own.
        ex.connectionFailedTold = false;
        try {
            connectHook(ex, "proxyToServerConnectionStarted", filters::proxyToServerConnectionStarted);
        } catch (RuntimeException | Error e) {
            Tls.closeQuietly(first);
            throw e;
        }
        Socket plain = null;
        ClientWaits.Wait wait = null;
        try {
            if (read.failure != null) throw read.failure;
            String identity = seen == null ? "direct" : routeKey(seen, given);
            InetSocketAddress local = seen != null && seen.getLocalAddress() != null
                    ? seen.getLocalAddress() : server.localAddress;
            ex.flow.markFirst(ClientFlowContext.CONNECT_START);
            long connectStart = cluster.enabled ? ClientFlowContext.now() : 0;
            // The address connected to, not the name: judged right here (a chained proxy's was, resolved).
            // (A group's is so as each attempt connects, by what the group has then.)
            if (proxy == null && group == null) server.destinations.verifyConnect(addresses.first(), target.host());
            admitted(ex, hostAndPort, proxy == null ? addresses.first() : null, null);
            if (group != null) placesFor(ex, hostAndPort, null);
            judged("destination");
            if (proxy != null || group == null) judgedAgain(ex);
            Http2Origins shared = ex.connectingForOthers;
            HappyEyeballs.Race race = server.happyEyeballs.race(addresses,
                    dial(hostAndPort, target.host(), addresses.host() == null ? target.host() : addresses.host(), given, local,
                            new ServerSockets(ex, overTls, first)),
                    () -> shared != null ? shared.isClosed() || ex.disallowed : clientGone(ex));
            // (An HTTP/2 or HTTP/3 client that leaves ends it, until the exchange has the connection.)
            java.util.concurrent.atomic.AtomicReference<Socket> connected = new java.util.concurrent.atomic.AtomicReference<>();
            wait = ClientWaits.begin(() -> {
                race.cancel();
                Tls.closeQuietly(connected.get());
            });
            ex.attemptBegun = ex.limitLeft() > 0;
            try {
                plain = connect(race, ex);
                connected.set(plain);
                wait.check();
            } catch (java.net.SocketException e) {
                // An HTTP chained proxy that accepted the connection and reset it before the
                // CONNECT went out is the same failure as one resetting while it is written or
                // its answer read: where it happened decides, not which exception carried it.
                // (Of several addresses' failures, the last one's.)
                java.net.SocketException one = e.getCause() instanceof java.net.SocketException last ? last : e;
                if (resetWhileConnecting(proxy, mode, one)) throw ChainedProxyConnectException.reset(e);
                throw e;
            } finally {
                // The address that is connected, or that failed last, is the attempt's.
                if (!race.address().equals(addresses.first())) {
                    ex.attempt = new FullFlowContext(ex.flow, hostAndPort, proxy, race.address(), serverSession(holder));
                }
            }
            InetSocketAddress remote = race.address();
            FullFlowContext serverContext = ex.attempt;
            if (!remote.equals(addresses.first())) {
                cluster.cxOtherAddress.inc();
                // (A reload has judged the first address until now.)
                if (proxy == null) admitted(ex, hostAndPort, remote, null);
            }
            if (group != null && proxy == null) ex.places.only(remote);
            long connectNanos = cluster.enabled ? ClientFlowContext.now() - connectStart : -1;
            ex.flow.mark(ClientFlowContext.CONNECT_END);
            try {
                plain.setTcpNoDelay(true);
                plain.setSoTimeout(server.idleTimeoutMillis());
            } catch (java.net.SocketException e) {
                throw afterAccept(proxy, mode, plain, plain, e);
            }

            Socket active = plain;
            if (seen != null && seen.requiresEncryption()) {
                SSLContext context = seen.getSslContext();
                if (context == null) {
                    throw new ConnectException("chained proxy requires encryption but has no SSLContext");
                }
                connectHook(ex, "proxyToServerConnectionSSLHandshakeStarted", filters::proxyToServerConnectionSSLHandshakeStarted);
                try {
                    ex.flow.markFirst(ClientFlowContext.TLS_START);
                    if (!seen.verifiesHostName()) SecurityWarnings.anyProxyName(server, given);
                    active = Tls.proxyHandshake(context, plain, given, seen.verifiesHostName(), server.tlsProtocols,
                            s -> {
                                // (Before the proxy's own settings, which may change it.)
                                if (proxyKey != null) offerAlpn(s, List.of(ClientHello.H2, ClientHello.HTTP_1_1));
                                proxy.configure(s, true);
                            }, tlsHandshakeTimeout(ex),
                            new TlsLog.Peer(ex.log, "chained proxy", remote.getHostString()));
                    ex.flow.mark(ClientFlowContext.TLS_END);
                    cluster.sslHandshake.inc();
                } catch (IOException e) {
                    wait.check();
                    cluster.sslConnectionError.inc();
                    ex.flow.transportFailure(e);
                    server.trackers.fire(t -> t.tlsHandshakeFailed(serverContext, false, e));
                    throw new TlsHandshakeFailed(e, false);
                }
            }
            boolean http2 = proxyKey != null
                    && (!(active instanceof SSLSocket tls) || ClientHello.H2.equals(tls.getApplicationProtocol()));
            if (http2) {
                // (Before anything is counted. From here on the client's leaving does not close it.)
                wait.done();
                // HTTP/2 to the proxy (ALPN h2, or prior knowledge): a connection to it, not to the
                // server, which streams on it reach. Its frames count in the proxy's cluster.
                ServerConnection carrier = new ServerConnection(proxyKey.toString(), proxyKey.authority(), proxy, identity,
                        false,
                        active, null, null, remote, serverContext, server.trackers);
                holder[0] = carrier;
                carrier.over(plain);
                carrier.http2 = true;
                carrier.connectedAs = seen;
                carrier.outlierKey = OutlierDetector.key(seen, hostAndPort);
                carrier.outlierCluster = server.stats.cluster(seen, hostAndPort);
                carrier.cluster = cluster;
                if (cluster.enabled) {
                    carrier.countedAt = ClientFlowContext.now();
                    cluster.connected(connectNanos);
                }
                return carrier;
            }
            ChainedProxyType type = seen == null ? null : seen.getChainedProxyType();
            boolean socks = type == ChainedProxyType.SOCKS4 || type == ChainedProxyType.SOCKS5;

            Supplier<FullFlowContext> currentContext =
                    () -> holder[0] != null ? holder[0].flowContext : serverContext;
            ByteReader reader = new ByteReader(serverInput(active, currentContext, cluster), server.headBuffers)
                    .idleWaitsOn(active).records(Tls.records(active));
            OutputStream output = new PooledOutputStream(serverOutput(active, currentContext, cluster), server.ioBuffers);
            InputStream rawIn = active.getInputStream();
            OutputStream rawOut = active.getOutputStream();

            // The PROXY header must reach the final server, as in LittleProxy: written first on a
            // direct connection, through the tunnel once an HTTP chained proxy has accepted the
            // CONNECT, and not at all when there is no tunnel to the final server (SOCKS, or a
            // plain request forwarded to an HTTP chained proxy).
            if (server.sendProxyProtocol && proxy == null) {
                writeProxyProtocolHeader(ex, rawOut, remote);
            } else if (server.sendProxyProtocol && (socks || mode == Mode.PLAIN)) {
                LOG.log(Level.DEBUG, ex.log + "not sending a PROXY header: no tunnel to {0} through {1} chained proxy {2}",
                        hostAndPort, type, remote);
            }
            if (socks) {
                // (Its replies have this long in all, however their bytes come.)
                try (Tls.TimeLimit limit = new Tls.TimeLimit(plain,
                        TimeUnit.MILLISECONDS.toNanos(tunnelAnswerMillis(ex)))) {
                    String late = "the SOCKS proxy did not answer in time";
                    try {
                        if (type == ChainedProxyType.SOCKS4) {
                            ex.proxyReached = true;
                            Socks.connect4(rawIn, rawOut, target.host(), target.port(), seen.getUsername());
                        } else {
                            Socks.connect5(rawIn, rawOut, target.host(), target.port(), seen.getUsername(),
                                    seen.getPassword(), () -> ex.proxyReached = true);
                        }
                        limit.kept(late);
                    } catch (IOException e) {
                        throw limit.failure(e, late);
                    }
                }
                tunnelOpened(ex, proxy, OutlierDetector.key(seen, hostAndPort), server.stats.cluster(seen, hostAndPort), hostAndPort);
            }
            if (type == ChainedProxyType.HTTP && mode != Mode.PLAIN) {
                HttpRequest connectRequest = upstreamConnectRequest(ex.request, hostAndPort, seen);
                proxy.filterRequest(connectRequest);
                stripRequestHeaders(ex.live, connectRequest.headers());
                traceUpstream(ex, connectRequest.headers());
                HttpResponse reply;
                ex.proxyReached = true;
                try {
                    new HttpCodec.HttpWriter(output).writeHead(connectRequest, false);
                    // (The answer has this long in all, however its bytes come.)
                    // (A throttled read's wait counts against it too.)
                    long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(tunnelAnswerMillis(ex));
                    reader.beginResponseDeadline(active, deadline);
                    try (RateLimiter.Bound bound = RateLimiter.bound(deadline)) {
                        do {
                            reply = HttpCodec.readResponse(reader, ex.live.limits);
                            reader.checkRequestHeadDeadline();
                        } while (interim(reply));
                    } finally {
                        reader.endDeadline();
                    }
                } catch (java.io.EOFException e) {
                    throw ChainedProxyConnectException.closed(e);
                } catch (java.io.InterruptedIOException | ProtocolException e) {
                    // Timeouts and malformed answers stay what they are.
                    throw e;
                } catch (java.net.SocketException e) {
                    // Reset (or failed) before the answer: typed, with the socket's own message;
                    // unless the proxy closed the socket itself.
                    throw afterAccept(proxy, mode, plain, active, e);
                }
                if (reply == null) {
                    throw ChainedProxyConnectException.closed(null);
                }
                if (reply.status().code() / 100 != 2) {
                    throw ChainedProxyConnectException.refused(reply.status().code(), reply.status().reasonPhrase());
                }
                tunnelOpened(ex, proxy, OutlierDetector.key(seen, hostAndPort), server.stats.cluster(seen, hostAndPort), hostAndPort);
                if (server.sendProxyProtocol) {
                    writeProxyProtocolHeader(ex, rawOut, remote);
                }
            }
            boolean deferTls = mode == Mode.TLS && ex.deferServerTls;
            if (mode == Mode.TLS && !deferTls) {
                if (reader.buffered() > 0) {
                    throw new ProtocolException("unexpected data from server before TLS handshake");
                }
                active = loopServerTls(ex, active, target, hostAndPort, serverContext);
                reader = new ByteReader(serverInput(active, currentContext, cluster), server.headBuffers)
                        .records(Tls.records(active));
                output = new PooledOutputStream(serverOutput(active, currentContext, cluster), server.ioBuffers);
            }
            // (From here on the exchange's channel closes it, as it is put in use.)
            wait.done();
            holder[0] = new ServerConnection(mode + "|" + hostAndPort, hostAndPort, proxy, identity, mode != Mode.PLAIN,
                    active, reader, output, remote, serverContext, server.trackers);
            ServerConnection created = holder[0];
            created.over(plain);
            member(ex, created);
            created.ownAddress = proxy == null && ex.ownAddress;
            created.outlierKey = OutlierDetector.key(seen, hostAndPort);
            created.throughSocks = socks;
            created.outlierCluster = server.stats.cluster(seen, hostAndPort);
            created.transport = plain;
            if (proxy == null) created.chosenKey = chosenKey(ex, hostAndPort);
            created.tlsPending = deferTls;
            if (mode == Mode.TLS && !deferTls) created.tlsContext = ex.serverTlsContext;
            created.http2 = mode == Mode.TLS && active instanceof SSLSocket tls && "h2".equals(tls.getApplicationProtocol());
            created.onDetach = () -> detach(created);
            created.cluster = cluster;
            if (cluster.enabled) {
                created.countedAt = ClientFlowContext.now();
                cluster.connected(connectNanos);
            }
            return created;
        } catch (IOException e) {
            Tls.closeQuietly(plain);
            Tls.closeQuietly(first);
            if (wait != null) wait.check();
            if (e instanceof ClientFailure) throw e;
            // (A server that does not speak TLS was reached: it is tunnelled to instead. A
            // rejected name is the same attempt again, without SNI: counted if that fails.)
            if (!(e instanceof NotTlsServer) && !(e instanceof SniRejected)) cluster.connectFailed(e);
            throw e;
        } catch (RefusedByHook e) {
            Tls.closeQuietly(plain);
            Tls.closeQuietly(first);
            throw e;
        } catch (RuntimeException e) {
            Tls.closeQuietly(plain);
            Tls.closeQuietly(first);
            cluster.connectFailed(e);
            throw new IOException("connecting to " + hostAndPort + " failed", e);
        } catch (Error e) {
            Tls.closeQuietly(plain);
            Tls.closeQuietly(first);
            throw e;
        } finally {
            if (holder[0] == null) leavePlaces(ex);
            if (wait != null) wait.close();
        }
    }

    /**
     * How many of an exchange's streams a chained HTTP/2 proxy may leave unprocessed (GOAWAY,
     * {@code REFUSED_STREAM}) before the exchange gives up on it and fails over to the next route.
     */
    private static final int MAX_UNPROCESSED_STREAMS = 2;

    /**
     * The key of the HTTP/2 connections to {@code proxy} that {@code ex}'s connection in {@code mode}
     * would be a stream of, or null when the proxy is reached over HTTP/1.1 (or SOCKS): it is not
     * an HTTP/2 proxy ({@link ChainedProxy#http2()}), the http2-codec module is missing, or the
     * exchange is a plain-HTTP upgrade (a WebSocket), which goes over HTTP/1.1. The key's authority
     * is the proxy's, its isolation everything else that tells its connections apart: the route
     * (address, TLS, credentials), the TLS context and the local address. Connections to a
     * proxy carry nothing particular to one client, so every client shares them. {@code proxy} is what
     * the connection will be made with: asked again, it might answer otherwise, and a connection would be
     * shared as what it is not.
     */
    private Http2Origins.Key http2ProxyKey(ProxySeen proxy, Exchange ex, Mode mode) {
        if (proxy == null || proxy.getChainedProxyType() != ChainedProxyType.HTTP || !proxy.http2()) return null;
        InetSocketAddress address = proxy.getChainedProxyAddress();
        if (address == null) return null;
        if (server.http2Proxies == null) {
            LOG.log(Level.DEBUG, ex.log + "HTTP/1.1 to chained proxy " + address + ": no http2-codec module");
            return null;
        }
        if (mode == Mode.PLAIN && (ProxyUtils.isSwitchingToWebSocketProtocol(ex.request)
                || ex.channel.tunnelProtocol() != null)) {
            return null;
        }
        StringBuilder isolation = new StringBuilder("proxy|").append(routeKey(proxy));
        if (proxy.requiresEncryption()) {
            isolation.append("|ctx").append(Integer.toHexString(System.identityHashCode(proxy.getSslContext())));
        }
        isolation.append(ex.destinationAllowanceKey);
        return new Http2Origins.Key(isolation.toString(),
                new HostAndPort(address.getHostString(), address.getPort()).toString());
    }

    /**
     * What tells chained HTTP/2 proxies apart when their unprocessed streams are counted: what the
     * candidate is ({@link #unprocessedIdentity}), and its order among the candidates alike when its
     * object was first offered ({@link #offered}, {@link Exchange#proxyKeys}). Two candidates alike
     * but for their TLS contexts are two; one name that resolves to another address at each call
     * is one. A candidate never offered is told by what it is alone.
     */
    /** Tells the exchange's filters its attempt's connection failed: once for each attempt that dials. */
    private static void connectionFailed(Exchange ex) {
        if (ex.connectionFailedTold) return;
        ex.connectionFailedTold = true;
        ex.filters.proxyToServerConnectionFailed();
    }

    private static String unprocessedKey(Exchange ex, ChainedProxy proxy) {
        keyOffered(ex);
        String key = ex.proxyKeys == null ? null : ex.proxyKeys.get(proxy);
        return key != null ? key : unprocessedIdentity(proxy);
    }

    /**
     * What a chained proxy is when its unprocessed streams are counted ({@link #unprocessedKey}): its
     * type, its address as it was given (not what it resolved to, which may change at each call),
     * TLS, its credentials and its local address.
     */
    private static String unprocessedIdentity(ChainedProxy proxy) {
        if (proxy == ChainedProxyAdapter.FALLBACK_TO_DIRECT_CONNECTION) return "direct";
        InetSocketAddress address = proxy.getChainedProxyAddress();
        StringBuilder key = new StringBuilder().append(proxy.getChainedProxyType()).append(':');
        key.append(address == null ? "?:0" : address.getHostString() + ":" + address.getPort());
        key.append(tlsKey(proxy));
        if (proxy.getUsername() != null) key.append(":cred").append(credentialsId(proxy));
        if (proxy.getLocalAddress() != null) key.append(":local").append(numeric(proxy.getLocalAddress()));
        return key.toString();
    }

    /**
     * A chained proxy as its getters answered once ({@link #connectVia}): what a connection is made
     * and authenticated with, and said to go through, is the same, whatever later calls would
     * answer. Its hooks are the proxy's own.
     */
    private static final class ProxySeen implements ChainedProxy {
        private final ChainedProxy proxy;
        private final InetSocketAddress address;
        private final InetSocketAddress local;
        private final ChainedProxyType type;
        private final String username;
        private final String password;
        private final boolean tls;
        private final boolean verifiesHostName;
        private final boolean http2;
        private final SSLContext context;

        ProxySeen(ChainedProxy proxy, InetSocketAddress address) {
            this.proxy = proxy;
            this.address = address;
            this.type = proxy.getChainedProxyType();
            this.local = proxy.getLocalAddress();
            this.username = proxy.getUsername();
            // (Only what the connection uses is read: a password with a user, or for SOCKS5; HTTP/2
            // for an HTTP proxy.)
            this.password = username != null || type == ChainedProxyType.SOCKS5 ? proxy.getPassword() : null;
            this.tls = proxy.requiresEncryption();
            this.verifiesHostName = !tls || proxy.verifiesHostName();
            this.http2 = type == ChainedProxyType.HTTP && proxy.http2();
            this.context = tls ? proxy.getSslContext() : null;
        }

        @Override
        public InetSocketAddress getChainedProxyAddress() {
            return address;
        }

        @Override
        public InetSocketAddress getLocalAddress() {
            return local;
        }

        @Override
        public ChainedProxyType getChainedProxyType() {
            return type;
        }

        @Override
        public String getUsername() {
            return username;
        }

        @Override
        public String getPassword() {
            return password;
        }

        @Override
        public boolean requiresEncryption() {
            return tls;
        }

        @Override
        public boolean verifiesHostName() {
            return verifiesHostName;
        }

        @Override
        public boolean http2() {
            return http2;
        }

        @Override
        public SSLContext getSslContext() {
            return context;
        }

        @Override
        public void configure(SSLSocket socket, boolean clientMode) {
            proxy.configure(socket, clientMode);
        }

        @Override
        public org.microproxy.KeyMaterial getKeyMaterial(String serverName) {
            return proxy.getKeyMaterial(serverName);
        }

        @Override
        public void filterRequest(HttpObject httpObject) {
            proxy.filterRequest(httpObject);
        }

        @Override
        public void connectionSucceeded() {
            proxy.connectionSucceeded();
        }

        @Override
        public void connectionFailed(Throwable cause) {
            proxy.connectionFailed(cause);
        }

        @Override
        public void disconnected() {
            proxy.disconnected();
        }
    }

    /**
     * What a chained proxy says it is (its address, type, TLS, credentials, local address), read once for an attempt and
     * before its first socket is made: the connection is made, authenticated, told apart and said to go through by that,
     * and none of the proxy's getters runs after.
     *
     * @param given   its address; null for none, or without a proxy
     * @param seen    what it is; null without a proxy, or if a getter failed
     * @param failure why it is not known: it fails the attempt, as any other failure does, and the next route is tried
     */
    private record ProxyRead(InetSocketAddress given, ProxySeen seen, RuntimeException failure) {

        static ProxyRead of(ChainedProxy proxy) {
            if (proxy == null) return new ProxyRead(null, null, null);
            InetSocketAddress given = proxy.getChainedProxyAddress();
            try {
                return new ProxyRead(given, new ProxySeen(proxy, given), null);
            } catch (RuntimeException e) {
                return new ProxyRead(given, null, e);
            }
        }
    }

    /** Tells {@code proxy}'s credentials apart without naming them (SHA-256, shortened). */
    private static String credentialsId(ChainedProxy proxy) {
        try {
            java.security.MessageDigest digest = java.security.MessageDigest.getInstance("SHA-256");
            for (String part : new String[] {proxy.getUsername(), proxy.getPassword()}) {
                // (Its length first, so that no two pairs read the same; -1 for none.)
                byte[] bytes = part == null ? new byte[0] : part.getBytes(UTF_8);
                digest.update(java.nio.ByteBuffer.allocate(4).putInt(part == null ? -1 : bytes.length).array());
                digest.update(bytes);
            }
            return java.util.HexFormat.of().formatHex(digest.digest(), 0, 16);
        } catch (java.security.NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    /**
     * Reaches {@code hostAndPort} through {@code proxy}, a chained proxy offered HTTP/2, on a
     * stream of a connection to it ({@code proxyKey}): one with room for it, or a new one (only
     * one is made at a time per key, as for servers: {@link Http2Origins}). For a plain-HTTP
     * request ({@link Mode#PLAIN}) the stream is the connection, the request the proxy's to
     * forward; otherwise the stream carries a {@code CONNECT} to {@code hostAndPort}, and the
     * tunnel it opens is the connection ({@link #tunnelOverHttp2}). A stream the proxy did not
     * process (GOAWAY, {@code REFUSED_STREAM}) is tried again on another connection, up to {@link
     * #MAX_UNPROCESSED_STREAMS} per exchange and proxy; then, as any failure here, it fails this
     * route, and the exchange fails over to the next ({@link #connect}). A proxy whose TLS chose
     * HTTP/1.1 gets the exchange over HTTP/1.1, as without HTTP/2.
     */
    private ServerConnection connectViaHttp2(String hostAndPort, Exchange ex, ChainedProxy proxy, ProxyRead read, Mode mode,
            Http2Origins.Key proxyKey) throws IOException {
        boolean headRequest = mode == Mode.PLAIN && ProxyUtils.isHEAD(ex.request);
        // (Once for the candidate: a manager may give a new TLS context at each call.)
        String key = unprocessedKey(ex, proxy);
        while (true) {
            int unprocessed = ex.unprocessedStreams(key);
            if (unprocessed >= MAX_UNPROCESSED_STREAMS) {
                // (Reported failed by the caller, this once: later passes pass it over.)
                if (ex.exhaustedReported == null) ex.exhaustedReported = new java.util.HashSet<>();
                ex.exhaustedReported.add(key);
                throw new ConnectException("chained proxy " + proxyKey.authority() + " left " + unprocessed
                        + " HTTP/2 streams unprocessed");
            }
            // (The last pass's connection is not this one's: a failure before a stream is taken is
            // none of it. Kept above, for the streams it left unprocessed.)
            ex.attemptOutlierKey = null;
            ServerConnection stream = server.http2Proxies.stream(proxyKey, null, proxy, ex.flow, hostAndPort,
                    ex.log, headRequest, ex.within(Math.max(1000, connectTimeoutMillis(ex))));
            if (stream != null) {
                // A new stream on a connection made before: as a new connection to the proxy would be.
                ex.connectionFailedTold = false;
                try {
                    connectHook(ex, "proxyToServerConnectionStarted", ex.filters::proxyToServerConnectionStarted);
                } catch (RuntimeException | Error e) {
                    // (The stream taken goes back to the connection.)
                    stream.close();
                    throw e;
                }
            } else {
                // (Making a connection for the key is reported back, so others stop waiting for it.)
                boolean reported = false;
                Making making = new Making(server.http2Proxies, proxyKey, proxy, true);
                try {
                    ServerConnection conn = connecting(ex, making,
                            () -> connectVia(hostAndPort, ex, proxy, read, mode, proxyKey));
                    reported = true;
                    if (!conn.http2) {
                        server.http2Proxies.negotiatedHttp1(proxyKey);
                        return conn;
                    }
                    LOG.log(Level.DEBUG, ex.log + "HTTP/2 to chained proxy " + proxyKey.authority());
                    stream = connecting(ex, making, () -> server.http2Proxies.adopt(conn, proxyKey, proxyKey, null, ex.flow,
                            hostAndPort, ex.log, headRequest, startLimit(ex), !ex.connectingToTheEnd, ex::limitLeft));
                } catch (IOException e) {
                    // (On a tired connection, then, if there is one with room.)
                    if (e instanceof ClientFailure || ex.durationUp()) throw e;
                    stream = server.http2Proxies.stream(proxyKey, null, proxy, ex.flow, hostAndPort, ex.log,
                            headRequest, 0, null, false, true);
                    if (stream == null) throw e;
                } finally {
                    if (!reported) server.http2Proxies.connectFailed(proxyKey, making.cut);
                }
            }
            ex.attempt = stream.flowContext;
            ex.attemptOutlierKey = stream.outlierKey;
            if (LOG.isLoggable(Level.DEBUG)) {
                LOG.log(Level.DEBUG, ex.log + (mode == Mode.PLAIN ? "request" : "tunnel") + " to " + hostAndPort
                        + " on " + stream);
            }
            if (mode == Mode.PLAIN) {
                ((Http2UpstreamStream) stream).unprocessedKey = key;
                ((Http2UpstreamStream) stream).unprocessedProxy = proxy;
                // (A connection to the proxy found by its key, made through another spelling of it, say.)
                return matchedRoute(ex, proxy, stream);
            }
            try {
                // (What the results are counted on: the tunnel, not the stream it runs on.)
                return matchedRoute(ex, proxy, tunnelOverHttp2((Http2UpstreamStream) stream, hostAndPort, ex, proxy,
                        mode));
            } catch (Http2UpstreamConnection.Unprocessed e) {
                ex.unprocessedStream(key);
                LOG.log(Level.DEBUG, ex.log + "CONNECT " + hostAndPort + " not processed by chained proxy "
                        + proxyKey.authority() + ": " + e.getMessage());
            }
        }
    }

    /**
     * Opens a tunnel to {@code hostAndPort} on {@code stream}, a new stream on an HTTP/2 connection
     * to the chained proxy {@code proxy}: the {@code CONNECT} goes as to an HTTP/1.1 chained proxy
     * (with the proxy's credentials, its filtering and the trace context), and once the proxy
     * answers 2xx the stream's DATA are the tunnel's bytes, shown as a socket ({@link
     * Http2UpstreamStream#tunnelSocket}): END_STREAM ends one direction, a reset fails both. On it
     * go the PROXY protocol header and, unless deferred, TLS with the server, as on a connection of
     * its own. The connection returned closes the stream when it closes; its bytes are counted for
     * the trackers by it, and in the proxy's cluster by the HTTP/2 connection.
     *
     * <p>A relay's {@code CONNECT} down an agent's tunnel ({@link #connectThroughTunnel}) goes the
     * same way, {@code proxy} null: a bare {@code CONNECT} to {@code hostAndPort}, with none of
     * the user's fields but the trace context.
     *
     * @param proxy the chained proxy; null for a relay's tunnel stream
     * @throws ConnectException if the proxy refused the tunnel
     * @throws Http2UpstreamConnection.Unprocessed if the proxy did not process the stream
     */
    private ServerConnection tunnelOverHttp2(Http2UpstreamStream stream, String hostAndPort, Exchange ex,
            ChainedProxy proxy, Mode mode) throws IOException {
        ServerConnection conn = null;
        ClientWaits.Wait wait = null;
        try {
            wait = ClientWaits.begin(stream::closeAside);
            // (What the stream's connection went through, taken as it was made: none of the proxy's
            // code runs for it.)
            String identity = proxy == null ? "direct" : stream.routeIdentity;
            // (Its credentials are those its connection was made with, as its identity is.)
            ChainedProxy as = stream.connection().carrier.connectedAs;
            HttpRequest connect = proxy != null ? upstreamConnectRequest(ex.request, hostAndPort, as != null ? as : proxy)
                    : connectRequest(hostAndPort);
            if (proxy != null) proxy.filterRequest(connect);
            stripRequestHeaders(ex.live, connect.headers());
            traceUpstream(ex, connect.headers());
            HttpResponse reply;
            ex.attemptBegun = ex.limitLeft() > 0;
            ex.proxyReached = true;
            try {
                stream.writeRequestHead(connect, false, false);
                reply = connectAnswer(stream, tunnelAnswerMillis(ex), ex.live.limits);
            } catch (Http2UpstreamConnection.Unprocessed e) {
                wait.check();
                throw e; // sent again on another connection (connectViaHttp2)
            } catch (IOException e) {
                throw chainedProxyEnded(e);
            }
            if (reply.status().code() / 100 != 2) {
                throw ChainedProxyConnectException.refused(reply.status().code(), reply.status().reasonPhrase());
            }
            if (proxy != null && stream.outlierKey != null) {
                tunnelOpened(ex, proxy, stream.outlierKey, stream.outlierCluster != null ? stream.outlierCluster : stream.cluster, hostAndPort);
            }
            stream.countedAbove();
            Socket tunnel = stream.tunnelSocket();
            FullFlowContext serverContext = stream.flowContext;
            ServerConnection[] holder = new ServerConnection[1];
            Supplier<FullFlowContext> currentContext = () -> holder[0] != null ? holder[0].flowContext : serverContext;
            if (server.sendProxyProtocol) {
                writeProxyProtocolHeader(ex, tunnel.getOutputStream(), stream.remoteAddress);
            }
            Socket active = tunnel;
            boolean deferTls = mode == Mode.TLS && ex.deferServerTls;
            if (mode == Mode.TLS && !deferTls) {
                HostAndPort target = HostAndPort.parse(hostAndPort, 80);
                active = loopServerTls(ex, tunnel, target, hostAndPort, serverContext);
            }
            ByteReader reader = new ByteReader(trackedInput(active.getInputStream(), currentContext), server.headBuffers)
                    .records(Tls.records(active));
            OutputStream output = new PooledOutputStream(trackedOutput(active.getOutputStream(), currentContext),
                    server.ioBuffers);
            conn = new ServerConnection(mode + "|" + hostAndPort, hostAndPort, proxy, identity, true, active, reader,
                    output,
                    stream.remoteAddress, new FullFlowContext(ex.flow, hostAndPort, proxy, stream.remoteAddress,
                            serverSession(holder)), server.trackers);
            member(ex, conn);
            holder[0] = conn;
            conn.outlierKey = stream.outlierKey;
            conn.outlierCluster = stream.outlierCluster;
            ServerConnection created = conn;
            created.transport = tunnel;
            created.through = stream;
            created.cluster = stream.cluster;
            created.tlsPending = deferTls;
            if (mode == Mode.TLS && !deferTls) created.tlsContext = ex.serverTlsContext;
            created.http2 = active instanceof SSLSocket tls && ClientHello.H2.equals(tls.getApplicationProtocol());
            created.onDetach = () -> detach(created);
            wait.done();
            return created;
        } catch (IOException | RuntimeException | Error e) {
            // (Closing the connection closes the stream it runs on.)
            if (conn != null) {
                conn.close();
            } else {
                stream.close();
            }
            if (wait != null && e instanceof IOException) wait.check();
            throw e;
        } finally {
            if (wait != null) wait.close();
        }
    }

    /**
     * What {@code e} is, thrown while a {@code CONNECT} went to an HTTP/2 chained proxy until its
     * answer: the proxy's reset of the stream, or of the connection (also a GOAWAY with an error
     * that the connection then ended after), is {@link ChainedProxyConnectException#reset}, its
     * close of the connection, or of the stream before it answered, is {@link
     * ChainedProxyConnectException#closed}. Anything else (a timeout, the stream cancelled by the
     * proxy itself, a malformed answer, a failed write) is {@code e}.
     */
    static IOException chainedProxyEnded(IOException e) {
        for (Throwable t = e; t != null; t = t.getCause()) {
            if (t instanceof Http2UpstreamConnection.PeerEnded p) {
                return p.kind == Http2UpstreamConnection.PeerEnded.Kind.RESET
                        ? ChainedProxyConnectException.reset(p) : ChainedProxyConnectException.closed(p);
            }
        }
        if (e instanceof java.io.EOFException) return ChainedProxyConnectException.closed(e);
        return e;
    }

    /**
     * Runs the TLS handshake with the server over {@code active} (the connection to it, or a
     * tunnel through chained proxies), with the MITM manager's context and socket settings.
     *
     * @param sniHost the name sent as SNI and that the certificate is checked against
     * @param alpn the ALPN protocols to offer, or null for none
     * @throws NotTlsServer if the server does not speak TLS
     * @throws TlsHandshakeFailed if the handshake failed otherwise
     */
    private SSLSocket serverTls(Exchange ex, Socket active, HostAndPort target, String sniHost, String hostAndPort,
            FullFlowContext serverContext, List<String> alpn) throws IOException {
        connectHook(ex, "proxyToServerConnectionSSLHandshakeStarted", ex.filters::proxyToServerConnectionSSLHandshakeStarted);
        MitmManager manager = connectionMitm;
        SSLContext context = serverTlsContext(manager, target, serverContext);
        ex.serverTlsContext = context;
        warnEagerBrowserProfile(ex, context);
        ProxyStats.ClusterStats cluster = clusterStats(ex, serverContext.getChainedProxy(), hostAndPort);
        // The filters' identity, if any, over the names derived from the request.
        TlsServerIdentity identity = tlsIdentity(ex, hostAndPort);
        String serverName = identity != null && identity.serverName() != null ? identity.serverName() : sniHost;
        String verifyHost = identity != null && identity.verificationHost() != null ? identity.verificationHost()
                : serverName;
        if (ex.omitSni) serverName = null;
        String sent = Tls.sniName(serverName) == null ? null : serverName;
        try {
            ex.flow.markFirst(ClientFlowContext.TLS_START);
            // (Over a socket that tells whether the ClientHello could be sent, for the failure's reason.)
            SSLSocket tls = Tls.clientHandshake(context, new ClientHelloSocket(active), verifyHost, target.port(),
                    serverName, true,
                    server.tlsProtocols,
                    s -> {
                        if (alpn != null) offerAlpn(s, alpn);
                        if (manager != null) manager.configureServerSocket(s, serverContext);
                    }, tlsHandshakeTimeout(ex),
                    new TlsLog.Peer(ex.log, "server", verifyHost));
            ex.flow.mark(ClientFlowContext.TLS_END);
            cluster.sslHandshake.inc();
            return tls;
        } catch (IOException e) {
            ClientWaits.check();
            if (e instanceof SSLException ssl && NotTlsServer.isCause(ssl)) {
                throw new NotTlsServer(hostAndPort, ssl);
            }
            cluster.sslConnectionError.inc();
            if (sent != null && ex.policy.tlsRetryWithoutSni() && Tls.serverRejectedName(e)) {
                // The same attempt goes on without SNI: its failure, if any, is the retry's, and
                // only that is reported (sniRejectionIsFinal reports this one when no retry follows).
                throw new SniRejected(e, sent, cluster, serverContext);
            }
            server.trackers.fire(t -> t.tlsHandshakeFailed(serverContext, false, e));
            ex.flow.transportFailure(e);
            throw new TlsHandshakeFailed(e, true);
        }
    }

    /**
     * Reports {@code rejected} as the TLS failure it is, when no retry without SNI follows after
     * all: {@link #serverTls} left that to whoever would retry.
     */
    private void sniRejectionIsFinal(Exchange ex, SniRejected rejected) {
        IOException cause = (IOException) rejected.getCause();
        server.trackers.fire(t -> t.tlsHandshakeFailed(rejected.serverContext, false, cause));
        ex.flow.transportFailure(cause);
    }

    /** A connection attempt that may be made again. */
    @FunctionalInterface
    private interface Attempt<T> {
        T run() throws IOException;
    }

    /**
     * Makes {@code again}, the attempt whose TLS handshake the server ended with an {@code
     * unrecognized_name} alert to the name it was sent ({@code rejected}), once more on a new
     * connection, without SNI. The certificate is checked as before: SNI authenticates nothing,
     * the verification host stays the same.
     */
    private <T> T retryWithoutSni(Exchange ex, String hostAndPort, SniRejected rejected, Attempt<T> again)
            throws IOException {
        LOG.log(Level.INFO, ex.log + "TLS server " + hostAndPort + " rejected the server name " + rejected.serverName
                + " (unrecognized_name alert); trying again without SNI");
        rejected.cluster.sslRetryWithoutSni.inc();
        boolean omitted = ex.omitSni;
        ex.omitSni = true;
        try {
            return again.run();
        } finally {
            ex.omitSni = omitted;
        }
    }

    /**
     * The TLS identity the filters chose for {@code ex}'s connections to {@code hostAndPort}
     * ({@link HttpFilters#proxyToServerTlsIdentity}), or null for the default: asked once per
     * exchange and server, and again when a retry goes to the same address under another member's
     * name (which resets {@link Exchange#tlsIdentityFor}).
     */
    private TlsServerIdentity tlsIdentity(Exchange ex, String hostAndPort) {
        if (!hostAndPort.equals(ex.tlsIdentityFor)) {
            TlsServerIdentity identity = null;
            try {
                identity = ex.filters.proxyToServerTlsIdentity(hostAndPort);
            } catch (RuntimeException e) {
                LOG.log(Level.WARNING, ex.log + "proxyToServerTlsIdentity threw; using the default identity", e);
            }
            if (identity != null) ex.flow.ownUpstream();
            else identity = memberIdentity(ex, hostAndPort);
            ex.tlsIdentity = identity;
            ex.tlsIdentityFor = hostAndPort;
        }
        return ex.tlsIdentity;
    }

    /**
     * The identity of a strict DNS cluster's member, an address its endpoint's name was looked up
     * to, when {@code hostAndPort} is the member {@code ex} is routed to: the name, as SNI and for
     * the certificate (only for the certificate when SNI cannot carry it); null for any other.
     */
    private static TlsServerIdentity memberIdentity(Exchange ex, String hostAndPort) {
        ClusterTarget target = ex.clusterTarget;
        ClusterBalancer.Member member = target == null ? null : target.member();
        if (member == null || member.name() == null || !member.key().equals(hostAndPort)) return null;
        return memberIdentity(member.name());
    }

    /** The TLS identity of a member looked up by {@code name}: the name, as SNI if SNI can carry it. */
    static TlsServerIdentity memberIdentity(String name) {
        try {
            return new TlsServerIdentity(name, null);
        } catch (IllegalArgumentException e) {
            return new TlsServerIdentity(null, name);
        }
    }

    /**
     * The part of the keys of {@code ex}'s connections to {@code hostAndPort} in {@code mode} that
     * keeps those made with a TLS identity apart from all others (and from those with another
     * identity): empty for the default identity, and outside TLS.
     */
    private String tlsIdentityKey(Exchange ex, Mode mode, String hostAndPort) {
        if (mode != Mode.TLS) return "";
        TlsServerIdentity identity = tlsIdentity(ex, hostAndPort);
        return identity == null ? "" : identityKey(identity);
    }

    /** What a connection's keys carry of the TLS identity it was made with ({@link #tlsIdentityKey}). */
    static String identityKey(TlsServerIdentity identity) {
        return "|sni=" + identity.serverName() + "|verify=" + identity.verificationHost();
    }

    /**
     * The extra CIDR blocks granted to an exchange ({@link HttpFilters#destinationAllowance()}),
     * failing closed to {@link DestinationPolicy.Allowance#NONE} if the filter throws.
     */
    private static DestinationPolicy.Allowance destinationAllowance(HttpFilters filters, String logPrefix) {
        try {
            DestinationPolicy.Allowance allowance = filters.destinationAllowance();
            return allowance == null || allowance.isEmpty() ? DestinationPolicy.Allowance.NONE : allowance;
        } catch (RuntimeException e) {
            LOG.log(Level.WARNING, logPrefix + "destinationAllowance threw; allowing nothing extra", e);
            return DestinationPolicy.Allowance.NONE;
        }
    }

    /**
     * Pool/connection key part isolating connections opened under {@code allowance} from exchanges
     * without the exact same set of allowed CIDR blocks; empty when no allowance is active.
     */
    private static String destinationAllowanceKey(DestinationPolicy.Allowance allowance) {
        return allowance == null || allowance.isEmpty() ? "" : "|allow=" + listKey(allowance.cidrs());
    }

    /**
     * Pool/connection key part keeping connections made for a credential bound to upstream addresses
     * apart: another credential's to the same name may go to an address that this one may not reach.
     * Empty for a binding (or null) without addresses, whose names and ports each request is judged by.
     */
    private static String bindingKey(org.microproxy.CredentialBinding binding) {
        return binding == null || !binding.upstream().hasAddresses() ? "" : "|bound=" + listKey(binding.upstream().upstreams());
    }

    /** What tells {@code entries} from another list of them, whatever their order. */
    private static String listKey(List<String> entries) {
        List<String> sorted = new ArrayList<>(entries);
        sorted.sort(String::compareTo);
        try {
            java.security.MessageDigest sha = java.security.MessageDigest.getInstance("SHA-256");
            for (int i = 0; i < sorted.size(); i++) {
                if (i > 0) sha.update((byte) ',');
                sha.update(sorted.get(i).getBytes(java.nio.charset.StandardCharsets.US_ASCII));
            }
            return java.util.HexFormat.of().formatHex(sha.digest());
        } catch (java.security.NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    /**
     * The TLS context for the proxy's handshake with {@code target}: {@code manager}'s, or the
     * JVM's default without one.
     */
    private static SSLContext serverTlsContext(MitmManager manager, HostAndPort target, FullFlowContext serverContext)
            throws IOException {
        try {
            return manager != null ? manager.serverSslContext(target.host(), target.port(), serverContext)
                    : SSLContext.getDefault();
        } catch (java.security.NoSuchAlgorithmException e) {
            throw new IOException("default TLS context unavailable", e);
        }
    }

    /** Offers {@code protocols} through ALPN, as a TLS client. */
    static void offerAlpn(SSLSocket socket, List<String> protocols) {
        SSLParameters params = socket.getSSLParameters();
        params.setApplicationProtocols(protocols.toArray(String[]::new));
        socket.setSSLParameters(params);
    }

    /** {@code s}'s input, counted in {@code cluster}'s {@code upstream_cx_rx_bytes_total} and for trackers. */
    private InputStream serverInput(Socket s, Supplier<FullFlowContext> serverContext, ProxyStats.ClusterStats cluster)
            throws IOException {
        InputStream is = server.readLimiter.wrap(s.getInputStream());
        if (cluster.enabled) is = CountingStreams.counting(is, cluster.cxRxBytes::add);
        return trackedInput(is, serverContext);
    }

    /** {@code is}, counted for the trackers only (throttled and counted in a cluster below it, if at all). */
    private InputStream trackedInput(InputStream is, Supplier<FullFlowContext> serverContext) {
        if (server.trackers.isEmpty()) return is;
        return CountingStreams.counting(is, n -> {
            FullFlowContext context = serverContext.get();
            if (context.getClientContext() instanceof ClientFlowContext flow) flow.addUpstreamReceived(n);
            server.trackers.fire(t -> t.bytesReceivedFromServer(context, n));
        });
    }

    /** {@code s}'s output, counted in {@code cluster}'s {@code upstream_cx_tx_bytes_total} and for trackers. */
    private OutputStream serverOutput(Socket s, Supplier<FullFlowContext> serverContext, ProxyStats.ClusterStats cluster)
            throws IOException {
        OutputStream os = server.writeLimiter.wrap(new BoundedOutput(s));
        if (cluster.enabled) os = CountingStreams.counting(os, cluster.cxTxBytes::add);
        return trackedOutput(os, serverContext);
    }

    /** {@code os}, counted for the trackers only (throttled and counted in a cluster below it, if at all). */
    private OutputStream trackedOutput(OutputStream os, Supplier<FullFlowContext> serverContext) {
        if (server.trackers.isEmpty()) return os;
        return CountingStreams.counting(os, n -> {
            FullFlowContext context = serverContext.get();
            if (context.getClientContext() instanceof ClientFlowContext flow) flow.addUpstreamSent(n);
            server.trackers.fire(t -> t.bytesSentToServer(context, n));
        });
    }

    /** @param remote the address this server connection goes to */
    private void writeProxyProtocolHeader(Exchange ex, OutputStream os, InetSocketAddress remote) throws IOException {
        ProxyProtocol.Header received = proxyHeader;
        InetSocketAddress source = clientDetails.getClientAddress();
        InetSocketAddress destination;
        if (received != null && received.destination() != null) {
            destination = received.destination();
        } else if (ex.policy.proxyProtocolDestination() == ProxyProtocolDestination.SERVER_ADDRESS) {
            // LittleProxy names the server connection's remote end, and skips mixed families.
            destination = remote;
            if (source != null && source.getAddress() != null && destination.getAddress() != null
                    && source.getAddress().getClass() != destination.getAddress().getClass()) {
                LOG.log(Level.DEBUG, logPrefix + "not sending a PROXY header: {0} and {1} are different address families",
                        source, destination);
                return;
            }
        } else {
            // As HAProxy does: the address the client connected to.
            destination = (InetSocketAddress) rawSocket.getLocalSocketAddress();
        }
        os.write(ProxyProtocol.encodeV1(source, destination));
        os.flush();
    }

    /**
     * The CONNECT sent to an upstream HTTP proxy: the client's own CONNECT if it sent one for
     * {@code hostAndPort}, else a bare one. (A CONNECT may need a connection to another server
     * than the one it names: its fields, credentials for that one, must not go to this proxy.)
     */
    private static HttpRequest upstreamConnectRequest(HttpRequest clientRequest, String hostAndPort, ChainedProxy proxy) {
        HttpRequest connect;
        if (connectsTo(clientRequest, hostAndPort)) {
            connect = copy(clientRequest);
            // Its Host is its target's, whatever the client's said: what the proxy judged.
            connect.headers().set(HttpHeaderNames.HOST, hostAndPort);
            // A CONNECT stream of an HTTP/2 client reaches the chained proxy as HTTP/1.1.
            if (connect.protocolVersion().majorVersion() >= 2) connect.setProtocolVersion(HttpVersion.HTTP_1_1);
        } else {
            connect = connectRequest(hostAndPort);
        }
        addUpstreamProxyAuthorization(connect.headers(), proxy);
        return connect;
    }

    /** Whether {@code request} is a CONNECT to {@code hostAndPort}. */
    private static boolean connectsTo(HttpRequest request, String hostAndPort) {
        if (!ProxyUtils.isCONNECT(request)) return false;
        try {
            return HostAndPort.parse(request.uri(), 443).toString().equals(hostAndPort);
        } catch (IllegalArgumentException e) {
            return false;
        }
    }

    /** A bare CONNECT to {@code hostAndPort}. */
    private static HttpRequest connectRequest(String hostAndPort) {
        HttpRequest connect = new DefaultHttpRequest(HttpVersion.HTTP_1_1, HttpMethod.CONNECT, hostAndPort);
        connect.headers().set(HttpHeaderNames.HOST, hostAndPort);
        return connect;
    }

    /** Removes the headers configured with {@code withStrippedRequestHeaders}, after every filter. */
    private void stripRequestHeaders(LiveSettings live, HttpHeaders headers) {
        for (String name : live.strippedRequestHeaders) {
            headers.remove(name);
        }
    }

    // A request's trailers go to a server in three ways, each after every filter: with a body that was held whole
    // (send), with the last piece of one that filters see (writeContent), and after one that they do not (writeEnd).
    // Nothing else may write a request's end.

    private static void writeContent(Exchange ex, ServerConnection conn, HttpContent content) throws IOException {
        if (content instanceof LastHttpContent last) trailersToServer(ex, last.trailingHeaders());
        conn.writeContent(content);
    }

    private static void writeEnd(Exchange ex, ServerConnection conn) throws IOException {
        conn.writeEnd(trailersToServer(ex, ex.body.trailers()));
    }

    /**
     * Takes out of a request's trailers what was removed, replaced or added in its head since it arrived: by the
     * proxy, a route, a filter or a script ({@link HeaderChanges}). Some servers read the ones as the others.
     *
     * @return {@code trailers}
     */
    private static HttpHeaders trailersToServer(Exchange ex, HttpHeaders trailers) {
        if (trailers != null && !trailers.isEmpty()) HeaderChanges.apply(ex.request.headers(), trailers);
        return trailers;
    }

    /** {@link TunnelIdentity#toTunnel} for the exchange's user. */
    private void userToTunnel(Exchange ex) {
        String user = ex.flow.getClientDetails().getUserName();
        if (user != null && !user.isEmpty() && !TunnelIdentity.isFieldValue(user)) server.userNotSent(user);
        TunnelIdentity.toTunnel(ex.request, user);
    }

    private static void addUpstreamProxyAuthorization(HttpHeaders headers, ChainedProxy proxy) {
        if (proxy != null && proxy.getChainedProxyType() == ChainedProxyType.HTTP
                && proxy.getUsername() != null && proxy.getPassword() != null) {
            String credentials = proxy.getUsername() + ":" + proxy.getPassword();
            headers.set(HttpHeaderNames.PROXY_AUTHORIZATION,
                    "Basic " + Base64.getEncoder().encodeToString(credentials.getBytes(UTF_8)));
        }
    }

    // ---------------------------------------------------------------------------------------
    // Rewriting
    // ---------------------------------------------------------------------------------------

    /**
     * Whether the tokens of a message's {@code Connection} field act as it arrives ({@link
     * ProxyUtils#applyConnectionTokens}), and those a filter writes once the last filter is done. Not in
     * a proxy that leaves headers alone ({@code --transparent}) and has nothing that could add a
     * field, which the next hop would then be told to remove: no filters, tracer, chained proxies,
     * tunnels or routes.
     */
    private boolean appliesConnectionTokens(LiveSettings live) {
        return !server.transparent || live.filtersSource.getClass() != HttpFiltersSourceAdapter.class
                || server.tracer != FlowTracer.NOOP || live.chainProxyManager != null || server.relay != null
                || server.agent != null || live.routes != null;
    }

    private void applyConnectionTokens(LiveSettings live, HttpRequest request) {
        if (!appliesConnectionTokens(live)) return;
        int kept = ProxyUtils.applyConnectionTokens(request.headers(), live.protectedHeaders);
        if (kept > 0) server.stats.http.rqProtectedHeaderKept.add(kept);
    }

    private void applyConnectionTokens(LiveSettings live, HttpResponse response) {
        if (!appliesConnectionTokens(live)) return;
        int kept = ProxyUtils.applyConnectionTokens(response.headers(), live.protectedHeaders);
        if (kept > 0) server.stats.http.rsProtectedHeaderKept.add(kept);
    }

    /** {@code response} as the tokens a filter wrote leave it: a copy if they name a field, as others may be given the same response. */
    private HttpResponse tokensApplied(LiveSettings live, HttpResponse response) {
        if (!appliesConnectionTokens(live) || !ProxyUtils.namesFields(response.headers())) return response;
        HttpResponse copy = withHeaders(response, response.headers().copy());
        applyConnectionTokens(live, copy);
        return copy;
    }

    private void modifyRequestHeadersToReflectProxying(LiveSettings live, HttpRequest request, boolean nextHopOrigin, boolean webSocket) {
        if (!ProxyUtils.isCONNECT(request) && ProxyUtils.isAbsoluteUri(request.uri())) {
            // Again, as a filter may have changed either since the request came (serveRequest).
            ProxyUtils.hostFromTarget(request);
            if (nextHopOrigin) {
                request.setUri(ProxyUtils.serverTarget(request.method(), request.uri()));
            }
        }
        if (!server.transparent) {
            HttpHeaders headers = request.headers();
            ProxyUtils.removeSdchEncoding(headers);
            int kept = ProxyUtils.stripConnectionTokens(headers, live.protectedHeaders);
            if (kept > 0) server.stats.http.rqProtectedHeaderKept.add(kept);
            ProxyUtils.stripHopByHopHeaders(headers);
            if (webSocket) {
                // Nothing else the client named beside it: a server that chose h2c would go on unseen.
                headers.set(HttpHeaderNames.CONNECTION, "Upgrade");
                headers.set(HttpHeaderNames.UPGRADE, "websocket");
                headers.remove("HTTP2-Settings");
            }
            ProxyUtils.addVia(request, server.proxyAlias);
        } else {
            // Left alone, except that no Connection token may name a protected field for the next hop to remove,
            // and that a client's offer to go on in HTTP/2, which some make by themselves, is not made to the
            // server when what looks at the requests here would not see those (checkSwitch).
            int dropped = ProxyUtils.dropProtectedConnectionTokens(request.headers(), live.protectedHeaders);
            if (dropped > 0) server.stats.http.rqProtectedHeaderKept.add(dropped);
            if (looksAtTraffic(live)) ProxyUtils.dropHttp2Offer(request.headers());
        }
    }

    /**
     * Converts between origin-form and absolute-form, as the next hop needs: at first for a reverse
     * proxy's upstream, whose requests start in origin-form, and after falling back to another route.
     */
    private void adjustUriForNextHop(Exchange ex, String hostAndPort, boolean nextHopOrigin) {
        HttpRequest request = ex.request;
        String uri = request.uri();
        if (ex.upstreamAuthority != null) {
            // OPTIONS * is a target without a path to a proxy, and the asterisk again to the server (RFC 9112 3.2.4).
            String upstream = "http://" + ex.upstreamAuthority;
            if (nextHopOrigin) {
                request.setUri(uri.equals(upstream) ? "*" : ProxyUtils.stripHost(uri));
            } else if (!ProxyUtils.isAbsoluteUri(uri)) {
                request.setUri(uri.equals("*") ? upstream : upstream + uri);
            }
        } else if (nextHopOrigin) {
            request.setUri(ProxyUtils.serverTarget(request.method(), uri));
        } else if (!ProxyUtils.isAbsoluteUri(uri)) {
            // To the server the proxy judged (from the Host as it parsed it), not the Host's raw text.
            request.setUri("http://" + authority(hostAndPort) + (uri.equals("*") ? "" : uri));
        }
    }

    /** {@code hostAndPort} as an {@code http://} URI's authority names it: without port 80. */
    private static String authority(String hostAndPort) {
        HostAndPort target = HostAndPort.parse(hostAndPort, 80);
        if (target.port() != 80) return target.toString();
        return target.host().indexOf(':') >= 0 ? "[" + target.host() + "]" : target.host();
    }

    /**
     * @param forwarded the response is a session's server's answer to a forwarded {@code CONNECT} or
     *     proxy request: its {@code Proxy-Authenticate} challenges are for the client, which takes
     *     that server for its proxy
     */
    private void modifyResponseHeadersToReflectProxying(LiveSettings live, HttpResponse response, boolean forwarded) {
        HttpHeaders headers = response.headers();
        if (server.transparent) {
            // Left alone, except that no Connection token may name a protected field for the next hop to remove.
            int dropped = ProxyUtils.dropProtectedConnectionTokens(headers, live.protectedHeaders);
            if (dropped > 0) server.stats.http.rsProtectedHeaderKept.add(dropped);
            return;
        }
        List<String> challenges = forwarded ? headers.getAll(HttpHeaderNames.PROXY_AUTHENTICATE) : List.of();
        int kept = ProxyUtils.stripConnectionTokens(headers, live.protectedHeaders);
        if (kept > 0) server.stats.http.rsProtectedHeaderKept.add(kept);
        ProxyUtils.stripHopByHopHeaders(headers);
        for (String challenge : challenges) headers.add(HttpHeaderNames.PROXY_AUTHENTICATE, challenge);
        ProxyUtils.addVia(response, server.proxyAlias);
        if (!headers.contains(HttpHeaderNames.DATE)) {
            headers.set(HttpHeaderNames.DATE, ProxyUtils.httpDate());
        }
    }

    /** {@code hostAndPort} without its port if that is {@code defaultPort}. */
    private static String withoutDefaultPort(String hostAndPort, int defaultPort) {
        String suffix = ":" + defaultPort;
        return hostAndPort.endsWith(suffix) ? hostAndPort.substring(0, hostAndPort.length() - suffix.length()) : hostAndPort;
    }

    private static String identifyHostAndPort(HttpRequest request) {
        String uri = request.uri();
        String authority = ProxyUtils.parseHostAndPort(uri);
        // (An absolute URI without a host, which only a filter may have made, names none: not the client's Host.)
        if (authority == null) authority = request.headers().get(HttpHeaderNames.HOST);
        if (authority == null || authority.isBlank()) {
            return null;
        }
        try {
            return HostAndPort.parse(authority.strip(), ProxyUtils.defaultPort(uri)).toString();
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    private static HttpRequest copy(HttpRequest original) {
        if (original instanceof FullHttpRequest full) {
            DefaultFullHttpRequest copy = new DefaultFullHttpRequest(full.protocolVersion(), full.method(), full.uri(),
                    full.headers().copy(), full.content().clone());
            copy.trailingHeaders().set(full.trailingHeaders());
            return copy;
        }
        return new DefaultHttpRequest(original.protocolVersion(), original.method(), original.uri(), original.headers().copy());
    }

    // ---------------------------------------------------------------------------------------
    // Buffering
    // ---------------------------------------------------------------------------------------

    private FullHttpRequest aggregateRequest(Exchange ex, int maxBytes) throws IOException {
        HttpRequest request = ex.request;
        if (ex.body.declaredLength() > maxBytes) {
            respondFailure(ex, new ProxyFailure.RequestTooLarge(maxBytes), false);
            return null;
        }
        if (ex.body.hasBody() && HttpUtil.is100ContinueExpected(request)) {
            writeToClient(ex.channel, ex.channel::writeContinue);
        }
        request.headers().remove(HttpHeaderNames.EXPECT);
        ByteArrayOutputStream buffer = new ByteArrayOutputStream();
        HttpHeaders trailers = null;
        HttpContent content;
        while (true) {
            try {
                content = ex.body.next();
            } catch (HttpParseException e) {
                if (!HeaderNameRules.refused(ex.body)) throw e;
                refuseTrailers(ex);
                return null;
            } catch (SocketTimeoutException | RequestDecodeException e) {
                throw e; // (answered: the client has not left)
            } catch (IOException e) {
                ex.channel.clientFailing(e);
                throw new ClientFailure(e);
            }
            if (content == null) break;
            if (buffer.size() + content.contentLength() > maxBytes) {
                respondFailure(ex, new ProxyFailure.RequestTooLarge(maxBytes), false);
                return null;
            }
            if (!HeldBytes.offer((long) HeldBytes.COPIES * content.contentLength())) {
                requestWithoutRoom(ex, maxBytes);
                return null;
            }
            buffer.write(content.content());
            if (content instanceof LastHttpContent last) {
                trailers = last.trailingHeaders();
            }
        }
        DefaultFullHttpRequest full = new DefaultFullHttpRequest(request.protocolVersion(), request.method(),
                request.uri(), request.headers(), buffer.toByteArray());
        if (ex.body.hasBody() || trailers != null && !trailers.isEmpty()) frame(full, trailers);
        return full;
    }

    /** Answers a request whose body there is no room to hold as one that is too large; its details tell the two apart. */
    private boolean requestWithoutRoom(Exchange ex, long maxBytes) throws IOException {
        LOG.log(Level.DEBUG, ex.log + "refusing the request: no room for its body (max_held_body_bytes)");
        ex.flow.setResponseCodeDetails("held_bodies_full");
        respondFailure(ex, new ProxyFailure.RequestTooLarge((int) Math.min(maxBytes, Integer.MAX_VALUE)), false);
        return false;
    }

    /** Refuses a response there is no room to hold for the filters that must see it whole. */
    private static ServerFailure responseWithoutRoom(Exchange ex) {
        String message = "no room for the response's body among those held whole (max_held_body_bytes)";
        LOG.log(Level.DEBUG, ex.log + "refusing the response: " + message);
        return new ServerFailure(message, new InvertingProxyExchange.RefusedAnswer("proxy_failure:held_bodies_full", message));
    }

    /** Refuses a response with a body larger than the {@code limit} up to which filters must see it whole. */
    private static ServerFailure responseTooLarge(Exchange ex, ServerConnection conn, int limit) {
        String message = "response body larger than the " + limit + " bytes a filter must see whole";
        LOG.log(Level.WARNING, ex.log + "refusing the response from " + conn.hostAndPort + ": " + message);
        return new ServerFailure(message,
                new InvertingProxyExchange.RefusedAnswer("proxy_failure:response_too_large", message));
    }

    /**
     * Reads the whole response body into a {@link FullHttpResponse}. When the body exceeds {@code
     * maxBytes}: fails with 502 if {@code overflow} is null, otherwise returns null after putting
     * the pieces read so far into {@code overflow} so the response can still be streamed. So it does
     * without room for the body, if the filters stream that one ({@code streamed}).
     */
    private FullHttpResponse aggregateResponse(Exchange ex, HttpResponse response, Framing framing, MessageBody body,
            int maxBytes, HttpMethod requestMethod, Deque<HttpContent> overflow, boolean streamed) throws IOException {
        ByteArrayOutputStream buffer = new ByteArrayOutputStream();
        List<HttpContent> pieces = overflow == null ? null : new ArrayList<>();
        HttpHeaders trailers = null;
        while (true) {
            HttpContent content;
            try {
                content = body.next();
            } catch (SocketTimeoutException e) {
                throw new ServerTimeout(e);
            } catch (ClientFailure e) {
                throw e;
            } catch (IOException e) {
                throw new ServerFailure("reading response body failed", e);
            }
            if (content == null) {
                break;
            }
            if (pieces != null) {
                pieces.add(content);
            }
            if (buffer.size() + content.contentLength() > maxBytes) {
                if (overflow != null) {
                    streamAfterAll(ex, pieces, overflow, buffer.size());
                    return null;
                }
                throw new ServerFailure("response larger than " + maxBytes + " bytes", null);
            }
            if (!HeldBytes.offer((long) HeldBytes.COPIES * content.contentLength())) {
                if (!streamed) throw responseWithoutRoom(ex);
                streamAfterAll(ex, pieces, overflow, buffer.size());
                return null;
            }
            buffer.write(content.content());
            if (content instanceof LastHttpContent last) {
                trailers = last.trailingHeaders();
            }
        }
        DefaultFullHttpResponse full = new DefaultFullHttpResponse(response.protocolVersion(), response.status(),
                response.headers(), buffer.toByteArray());
        if (trailers != null) {
            full.trailingHeaders().set(trailers);
        }
        if (framing.kind() != Framing.Kind.NONE && Framing.responseMayHaveBody(response, requestMethod)) {
            HttpUtil.setTransferEncodingChunked(full, false);
            HttpUtil.setContentLength(full, full.content().length);
        }
        return full;
    }

    /** The {@code pieces} of a response's body go on one by one: {@code held} of their bytes were taken, for two copies. */
    private static void streamAfterAll(Exchange ex, List<HttpContent> pieces, Deque<HttpContent> overflow, long held) {
        overflow.addAll(pieces);
        HeldBytes.give((HeldBytes.COPIES - 1) * held);
        ex.heldAhead = held;
    }

    /** A piece that was read ahead ({@link #streamAfterAll}) has gone out, or been dropped. */
    private static void wentOut(Exchange ex, int n) {
        long back = Math.min(n, ex.heldAhead);
        ex.heldAhead -= back;
        HeldBytes.give(back);
    }

    // ---------------------------------------------------------------------------------------
    // Responses generated by the proxy
    // ---------------------------------------------------------------------------------------

    /**
     * Answers the client without the server's involvement: short-circuit responses from filters
     * and proxy-generated errors. The response passes through {@link HttpFilters#proxyToClientResponse}.
     *
     * @param rewriteHeaders apply the proxy's response header rewriting (Via, Date, hop-by-hop)
     * @param source who made {@code response}
     * @return whether the client connection stays open
     */
    private boolean respondDirect(Exchange ex, HttpResponse response, boolean rewriteHeaders, ResponseSource source)
            throws IOException {
        // (Their refusal is no HTTP, and goes out from here.)
        if ((ex.socks != 0 || ex.implicit) && !ex.answerConnect()) return durationReachedUnsent(ex);
        if (ex.socks != 0) {
            return refuseSocks(ex, response, source);
        }
        if (ex.implicit) {
            // The client sent no HTTP: it cannot be answered in HTTP.
            LOG.log(Level.DEBUG, ex.log + "closing the connection for " + ex.request.uri() + " instead of answering "
                    + response.status());
            ex.channel.close();
            return false;
        }
        boolean keepAlive = HttpUtil.isKeepAlive(response) && ex.clientKeepAlive
                && (ex.pump == null ? !ex.bodyUnread() : ex.pump.finishIfSent())
                && !ex.bodyAbandoned && !goingAwayAfter(ex);
        int status = response.status().code();
        ex.flow.hookSource(source(source, response, status, response));
        GeneratedResponses filtering = ex.policy.generatedResponses();
        HttpResponse res = response;
        if (filtering != GeneratedResponses.SKIP) {
            HttpObject filtered;
            try {
                filtered = ex.filters.proxyToClientResponse(response);
            } catch (HeldBytes.ExhaustedException e) {
                return withoutRoomForOwn(ex, status);
            }
            if (filtered == null || (filtering == GeneratedResponses.REPLACEABLE
                    && !(filtered instanceof HttpResponse))) {
                abortClient(ex);
                return false;
            }
            if (filtering == GeneratedResponses.REPLACEABLE) {
                res = (HttpResponse) filtered;
            } else {
                // As LittleProxy 1.x's respondWithShortCircuitResponse: the hook's changes in place stick,
                // and it may drop the response, but what is sent is the response it was given.
                if (filtered != response) {
                    LOG.log(Level.DEBUG, ex.log + "proxyToClientResponse returned another response for the proxy's "
                            + status + " (" + source + "); sending the proxy's (in-place filtering)");
                }
                keepAlive &= HttpUtil.isKeepAlive(response);
            }
        }
        applyConnectionTokens(ex.live, res);
        if (rewriteHeaders) {
            modifyResponseHeadersToReflectProxying(ex.live, res, false);
        }
        if (rewriteHeaders && stripsAltSvcH3(ex)) {
            AltSvc.stripHttp3(res.headers());
        }
        ex.channel.setKeepAlive(res, keepAlive);
        if (ex.channel.tunnelProtocol() != null && res.status().code() / 100 == 2) {
            // To an extended CONNECT (RFC 8441, RFC 9220) any 2xx says that its tunnel is open: this one is not.
            res = errorResponse(ex, HttpResponseStatus.valueOf(501), "Not Implemented: no tunnel is opened here");
        }
        boolean bodyAllowed = Framing.responseMayHaveBody(res, ex.request.method());
        // (A CONNECT's limit ends with any answer: its timer cuts none.)
        if (ProxyUtils.isCONNECT(ex.request) && !ex.answerConnect() || !ex.startResponse()) return durationReached(ex, null);
        HttpResponse written = res;
        writeToClient(ex.channel, () -> ex.channel.writeComplete(written, bodyAllowed));
        countFull(ex, res, bodyAllowed);
        ResponseSource sent = source(source, response, status, res);
        sent(ex, res, sent);
        completed(ex, res, sent);
        if (!keepAlive) {
            closeClientAfterResponse(ex);
        }
        return keepAlive;
    }

    /**
     * A filter had no room for the body of a response that no server sent: the cache's, a filter's or the
     * proxy's own. It is not sent past the filter, but a {@code 502} without a body in its place.
     */
    private boolean withoutRoomForOwn(Exchange ex, int status) throws IOException {
        LOG.log(Level.DEBUG, ex.log + "answering 502 instead of " + status + ": no room for the body (max_held_body_bytes)");
        ex.flow.setResponseCodeDetails("proxy_failure:held_bodies_full");
        HttpResponse bare = new DefaultFullHttpResponse(HttpVersion.HTTP_1_1, HttpResponseStatus.BAD_GATEWAY);
        HttpUtil.setContentLength(bare, 0);
        ex.channel.setKeepAlive(bare, false);
        if (ProxyUtils.isCONNECT(ex.request) && !ex.answerConnect() || !ex.startResponse()) return durationReached(ex, null);
        writeToClient(ex.channel, () -> ex.channel.writeComplete(bare, Framing.responseMayHaveBody(bare, ex.request.method())));
        sent(ex, bare, ResponseSource.PROXY);
        completed(ex, bare, ResponseSource.PROXY);
        closeClientAfterResponse(ex);
        return false;
    }

    /**
     * Answers the client because of {@code failure}: with the first filter's {@link
     * HttpFilters#proxyToServerFailure} response, else the failure responder's, else the proxy's
     * default. Other answers are framed here like the defaults.
     */
    private boolean respondFailure(Exchange ex, ProxyFailure failure, boolean rewriteHeaders) throws IOException {
        // The failure is the timer's doing (it closed the server connection), or came after it expired.
        if (ex.durationUp() && !ex.durationHandled) return durationReachedUnsent(ex);
        // (A proxy reported failed that nothing took over from: the exchange's connection failed.)
        handOver(ex, null, false);
        // The exchange goes no further upstream: what it holds of the circuit breakers goes back
        // before the filters and the client hear of the failure (a refusal's slots too).
        releaseUpstreamSlots(ex);
        ex.flow.failure(failure);
        HttpResponse response = ex.filters.proxyToServerFailure(failure);
        ResponseSource source = response != null ? ResponseSource.FILTER : ResponseSource.PROXY;
        if (response == null && server.failureResponder != null) {
            try {
                response = server.failureResponder.respond(ex.request, failure);
            } catch (RuntimeException e) {
                LOG.log(Level.WARNING, ex.log + "failure responder threw; sending the default response", e);
            }
        }
        if (response == null) {
            response = defaultResponse(ex, failure);
        } else if (response instanceof FullHttpMessage full) {
            response.headers().remove(HttpHeaderNames.TRANSFER_ENCODING);
            HttpUtil.setContentLength(response, full.content().length);
        }
        if (failure instanceof ProxyFailure.RequestTooLarge) {
            // The rest of the body is never read, so the connection cannot be reused.
            HttpUtil.setKeepAlive(response, false);
        }
        ex.socksFailure = failure;
        return respondDirect(ex, response, rewriteHeaders, source);
    }

    /**
     * Ends {@code ex}, which has no server connection in use, at its duration limit ({@link
     * #durationReached}) as {@link #respondFailure} ends it at any other failure: a proxy reported
     * failed that nothing took over from fails the exchange's connection, and what the exchange
     * holds of the circuit breakers goes back, first.
     */
    private boolean durationReachedUnsent(Exchange ex) {
        handOver(ex, null, false);
        releaseUpstreamSlots(ex);
        return durationReached(ex, null);
    }

    /**
     * Refuses a SOCKS client's request with the reply code for its failure ({@link
     * Exchange#socksFailure}), or for {@code response}'s status when the proxy or a filter refused
     * it, and closes the connection. Trackers and filters see {@code response} as the {@code
     * CONNECT}'s answer, which the client does not get in HTTP.
     */
    private boolean refuseSocks(Exchange ex, HttpResponse response, ResponseSource source) {
        // (At its duration limit as at the connect timeout.)
        int code = ex.durationHandled ? Socks.REPLY_TTL_EXPIRED
                : ex.socksFailure != null ? SocksHandshake.replyCode(ex.socksFailure)
                : SocksHandshake.replyCode(response.status().code());
        LOG.log(Level.DEBUG, ex.log + "refusing SOCKS CONNECT " + ex.request.uri() + " with reply code " + code
                + " (" + response.status() + ")");
        try {
            server.stats.socks.reply(code);
            http1.writeRaw(SocksHandshake.reply(ex.socks, code));
            sent(ex, response, source);
            completed(ex, response, source);
        } catch (IOException e) {
            LOG.log(Level.DEBUG, ex.log + "SOCKS client left before its reply: " + e);
        }
        ex.channel.close();
        return false;
    }

    /**
     * Where {@code sent} came from, given that filters made it out of {@code made} (with status
     * {@code madeStatus}, from {@code source}): a cache answer, a replayed response, a filter's
     * replacement or status change, or {@code made} as it was.
     */
    /** A copy of {@code response} with {@code headers}: its status, version, body and trailers. */
    static HttpResponse withHeaders(HttpResponse response, HttpHeaders headers) {
        if (response instanceof FullHttpResponse full) {
            DefaultFullHttpResponse copy = new DefaultFullHttpResponse(full.protocolVersion(), full.status(), headers,
                    full.content());
            copy.trailingHeaders().set(full.trailingHeaders());
            return copy;
        }
        return new DefaultHttpResponse(response.protocolVersion(), response.status(), headers);
    }

    private static ResponseSource source(ResponseSource source, HttpObject made, int madeStatus, HttpResponse sent) {
        if (sent instanceof HttpCache.Answer) {
            return ResponseSource.CACHE;
        }
        if (sent instanceof ServerReplay.Replayed) {
            return ResponseSource.REPLAY;
        }
        if (sent != made || sent.status().code() != madeStatus) {
            return ResponseSource.FILTER;
        }
        return source;
    }

    /** The proxy's own plain-text answer to {@code failure}. */
    private static FullHttpResponse defaultResponse(Exchange ex, ProxyFailure failure) {
        return switch (failure) {
            case ProxyFailure.BadRequest f -> errorResponse(ex, f.status(), "Bad Request: " + f.reason());
            case ProxyFailure.NoConnectionAvailable f ->
                    errorResponse(ex, f.status(), "Service Unavailable: no server connection available");
            case ProxyFailure.NoTunnelAgent f ->
                    errorResponse(ex, f.status(), "Service Unavailable: no tunnel agent connected");
            case ProxyFailure.NoHealthyUpstream f -> errorResponse(ex, f.status(), "Service Unavailable: no healthy upstream");
            case ProxyFailure.UnknownBackend f -> errorResponse(ex, f.status(), "Not Found: no such backend");
            case ProxyFailure.ServerTimeout f -> errorResponse(ex, f.status(), "Gateway Timeout");
            case ProxyFailure.RequestTooLarge f -> errorResponse(ex, f.status(), "Request Entity Too Large");
            case ProxyFailure.UnresolvedHost f -> badGateway(ex);
            case ProxyFailure.ConnectFailed f -> badGateway(ex);
            case ProxyFailure.TlsFailed f -> badGateway(ex);
            case ProxyFailure.BadServerResponse f -> badGateway(ex);
            case ProxyFailure.NoRoute f -> badGateway(ex);
            case ProxyFailure.DestinationDenied f -> errorResponse(ex, f.status(), "Forbidden");
        };
    }

    /** Classifies a failed connection attempt, as thrown by {@link #connect} or {@link #lease}. */
    private static ProxyFailure connectFailure(String hostAndPort, IOException e) {
        if (e instanceof NoServerFiles
                || e instanceof UpstreamCircuitBreakers.Overflow
                || e instanceof UnresolvedChainedProxy && e.getCause() instanceof TimedLookups.TooManyLookups) {
            return new ProxyFailure.NoConnectionAvailable(hostAndPort);
        }
        if (e instanceof OutlierDetector.Ejected) {
            return new ProxyFailure.NoHealthyUpstream(hostAndPort);
        }
        if (e instanceof TlsHandshakeFailed) {
            return new ProxyFailure.TlsFailed(hostAndPort, unwrap(e));
        }
        if (e instanceof UnknownHostException unknown) {
            return unresolved(hostAndPort, unknown);
        }
        return new ProxyFailure.ConnectFailed(hostAndPort, e);
    }

    /**
     * The failure of a destination that cannot be connected to before connecting: a name that did
     * not resolve, or (an {@link UnknownHostException} too, so that no such place treats it as
     * more) a destination the {@linkplain org.microproxy.DestinationPolicy destination policy}
     * refused.
     */
    private static ProxyFailure unresolved(String hostAndPort, UnknownHostException e) {
        if (e instanceof TimedLookups.TooManyLookups || e instanceof DestinationDeniedException denied
                && denied.verdict().reason() == org.microproxy.DestinationPolicy.Reason.NO_ANSWER) {
            return new ProxyFailure.NoConnectionAvailable(hostAndPort);
        }
        // A name that resolved to a denied address is answered as a name that did not resolve: a client
        // cannot tell the internal names from the unknown ones. (The log and the stats keep the reason.)
        return e instanceof DestinationDeniedException denied && !denied.byName()
                ? new ProxyFailure.DestinationDenied(hostAndPort, denied.verdict())
                : new ProxyFailure.UnresolvedHost(hostAndPort, e instanceof DestinationDeniedException
                        ? new UnknownHostException(hostAndPort == null ? null : HostAndPort.parse(hostAndPort, 80).host()) : e);
    }

    private void reportServerFailure(FullFlowContext serverContext, Throwable cause) {
        server.trackers.fire(t -> t.serverConnectionExceptionCaught(serverContext, cause));
    }

    private static FullHttpResponse errorResponse(Exchange ex, HttpResponseStatus status, String body) {
        FullHttpResponse response = ProxyUtils.createFullHttpResponse(HttpVersion.HTTP_1_1, status, body);
        if (ProxyUtils.isHEAD(ex.request)) {
            // Keep the Content-Length a GET would have had, but send no body.
            response.setContent(new byte[0]);
        }
        return response;
    }

    private static FullHttpResponse badGateway(Exchange ex) {
        return errorResponse(ex, HttpResponseStatus.BAD_GATEWAY, "Bad Gateway");
    }

    // ---------------------------------------------------------------------------------------
    // Authentication
    // ---------------------------------------------------------------------------------------

    /**
     * Refuses a request from a client address that the credential it authenticated with is not bound
     * to ({@link org.microproxy.CredentialBinding}): {@code 403}, counted in {@code
     * destination.denied.credential_source} and logged. Null when the request may go on.
     */
    private HttpResponse refuseSource(Exchange ex) {
        String principal = ex.flow.principal();
        if (principal == null) return null;
        org.microproxy.CredentialBinding binding = ex.live.proxyAuthenticator.credentials().get(principal);
        if (binding == null || binding.permitsSource(ex.flow.getClientAddress())) return null;
        HostAndPort target = targetOf(ex.request);
        server.destinations.sourceDenied(target == null ? null : target.host(), target == null ? -1 : target.port());
        return errorResponse(ex, HttpResponseStatus.FORBIDDEN, "Forbidden");
    }

    /** Counts and logs a client that did not authenticate: {@code missing} when the request carried no credentials at all. */
    private void authFailed(HttpRequest request) {
        boolean missing = request.headers().get(HttpHeaderNames.PROXY_AUTHORIZATION) == null;
        server.stats.auth.failed(missing ? "missing" : "rejected");
        HostAndPort target = targetOf(request);
        server.decisions.denied(DecisionLog.Kind.AUTH, missing ? "missing" : "rejected", target == null ? null : DestinationGuard.printable(target.host()),
                null, "port", target == null ? null : Integer.toString(target.port()));
    }

    /** Logs a request the proxy refused to forward (a loop, a TRACE), with the destination it named. */
    private void refused(DecisionLog.Kind kind, String reason, HttpRequest request) {
        HostAndPort target = targetOf(request);
        server.decisions.denied(kind, reason, target == null ? null : DestinationGuard.printable(target.host()), null,
                "port", target == null ? null : Integer.toString(target.port()), "method", request.method().name());
    }

    /** The destination a request names (for the log of a decision made before it is routed), or null. */
    private static HostAndPort targetOf(HttpRequest request) {
        // (A CONNECT's is its request-target, whatever its Host says.)
        boolean connect = ProxyUtils.isCONNECT(request);
        String target = connect ? request.uri() : identifyHostAndPort(request);
        if (target == null) return null;
        try {
            return HostAndPort.parse(target, connect ? 443 : 80);
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    /**
     * Whether {@code ex}'s request is authenticated, rather than served as the client the connection
     * authenticated as. The first request of a connection always is; so is every request when the
     * authenticator asks for it, when a credential is bound to anything (its binding is for the
     * credential of this request), or when the peer is a trusted hop (which sends the requests of many
     * clients on one connection); and so is one that carries another {@code Proxy-Authorization} than
     * the one that authenticated the connection. A request in a made-up exchange (SOCKS, transparent) has
     * no credentials of its own, and keeps what the handshake decided.
     */
    private boolean mustAuthenticate(Exchange ex) {
        return mustAuthenticate(ex.live, ex.request, ex.socks != 0 || ex.implicit);
    }

    /** As {@link #mustAuthenticate(Exchange)}, before the exchange is made; {@code madeUp} for SOCKS or transparent. */
    private boolean mustAuthenticate(LiveSettings live, HttpRequest request, boolean madeUp) {
        if (mustAuthenticateAnyway(live, madeUp)) return true;
        if (madeUp) return false;
        String presented = request.headers().get(HttpHeaderNames.PROXY_AUTHORIZATION);
        return presented != null && !presented.equals(authenticatedWith);
    }

    /**
     * Whether the next request is authenticated whatever it presents: the conditions of {@link
     * #mustAuthenticate(HttpRequest, boolean)} that no header decides.
     */
    private boolean mustAuthenticateAnyway(LiveSettings live, boolean madeUp) {
        org.microproxy.ProxyAuthenticator authenticator = live.proxyAuthenticator;
        if (!authenticated || !stillLoggedIn(live)) return true;
        if (authenticator.authenticateEveryRequest()) return true;
        if (madeUp) return false;
        if (authenticator.hasBindings()) return true;
        return !live.trustedProxies.none() && live.trustedProxies.trusts(flowContext.connectionClientAddress());
    }

    /** The authenticator that let the connection's client in. */
    private volatile org.microproxy.ProxyAuthenticator authenticatedBy;

    /**
     * Whether the client that this connection logged in is let in by {@code live}'s authenticator too, if that is not the one
     * that did: a user who is gone, or has another password, logs in anew.
     */
    private boolean stillLoggedIn(LiveSettings live) {
        org.microproxy.ProxyAuthenticator authenticator = live.proxyAuthenticator;
        if (authenticatedBy == authenticator) return true;
        // (Nobody was asked for a login before: that is none.)
        if (authenticatedBy == null) return false;
        try {
            if (!live.loginsAgain.letsIn(authenticatedWith, acceptedUser, flowContext)) return false;
        } catch (java.util.concurrent.TimeoutException e) {
            return false;
        } catch (LoginsAgain.ReplacedException e) {
            return stillLoggedIn(server.live());
        }
        authenticatedBy = authenticator;
        return true;
    }

    /** Asks the authenticator about {@code ex}'s request: null if it may proceed, else the answer. */
    private HttpResponse authenticate(Exchange ex) {
        AuthResult result = ex.live.proxyAuthenticator.authenticate(ex.request, ex.flow);
        if (recordAuthentication(ex.live, result)) {
            authenticatedWith = ex.request.headers().get(HttpHeaderNames.PROXY_AUTHORIZATION);
            return null;
        }
        authenticatedWith = null;
        authFailed(ex.request);
        HttpResponse challenge = result instanceof AuthResult.Rejected rejected ? rejected.challenge() : null;
        if (challenge == null) {
            return authenticationRequired(ex.live);
        }
        if (challenge instanceof FullHttpMessage full) {
            challenge.headers().remove(HttpHeaderNames.TRANSFER_ENCODING);
            HttpUtil.setContentLength(challenge, full.content().length);
        }
        return challenge;
    }

    /** Records the authenticator's decision about the connection's client; returns whether it accepted it. */
    // ---------------------------------------------------------------------------------------
    // Settings that change while an exchange goes on
    // ---------------------------------------------------------------------------------------

    /** Has {@code ex} judged again when the settings change, until it is recorded (or its tunnel is over). */
    private void hold(Exchange ex) {
        if (ex.held == null) {
            ex.held = new DefaultHttpProxyServer.Held() {
                @Override
                public DefaultHttpProxyServer.Judged judgeAgain(LiveSettings all) {
                    LiveSettings now = all.group != null ? all : live(all);
                    // (Its response is through, and it holds nothing any more, but a tunnel.)
                    if (ex.completed && !ex.lasts) return DefaultHttpProxyServer.Judged.GOES_ON;
                    // (GroupConnections, which has asked what the group has now, asks about each address once for all.)
                    // (A group's request may be at several addresses, or not have asked yet whether it may be: see Places.)
                    // (Read before its login is asked about, which takes a while: where it comes to meanwhile, it asks whether it may be, by
                    // these settings or later ones, and is not to be ended while it does.)
                    Admitted seen = all.group == null ? ex.admitted : null;
                    boolean itsPlaces = group != null && seen != null && seen.at() != null;
                    DefaultHttpProxyServer.Judged judged = judge(now, ex, () -> group == null ? ex.admitted : itsPlaces || ex.admitted != seen ? null : seen);
                    if (judged == DefaultHttpProxyServer.Judged.GOES_ON && itsPlaces && refusedWhereItIs(now, ex)) {
                        judged = DefaultHttpProxyServer.Judged.ENDED;
                    }
                    if (judged != DefaultHttpProxyServer.Judged.GOES_ON) endUnlessOver(ex);
                    return judged;
                }

                @Override
                public boolean ofGroup() {
                    return group != null;
                }

                @Override
                public void open(java.util.Map<GroupConnections.Place, java.util.List<java.util.function.Consumer<org.microproxy.DestinationPolicy.Reason>>> open) {
                    GroupConnections.Places places = ex.places;
                    if (places == null || ex.completed && !ex.lasts) return;
                    places.open(open, () -> endUnlessOver(ex));
                }

                @Override
                public String toString() {
                    return "a request of client connection " + id;
                }
            };
        }
        ex.waits = ClientWaits.ofThread();
        server.held.add(ex.held);
        java.util.Set<DefaultHttpProxyServer.Held> its = groupHolds;
        if (its != null) its.add(ex.held);
    }

    /** A server, {@code host:port}, and its address that is connected to, or null: through a chained proxy, or not connected yet. */
    private record Admitted(String to, InetSocketAddress at) {}

    /** {@code ex} has been let through to {@code hostAndPort}, at {@code remote} if that is known, by {@code opened} if it is open. */
    private static void admitted(Exchange ex, String hostAndPort, InetSocketAddress remote, AutoCloseable opened) {
        ex.admitted = hostAndPort == null ? null : new Admitted(hostAndPort, remote);
        if (opened != null) ex.opened = opened;
    }

    /** Has {@code ex}, a group's request, ask for {@code at} of {@code hostAndPort}, unless that is null, and be nowhere else. */
    private static GroupConnections.Places placesFor(Exchange ex, String hostAndPort, InetSocketAddress at) {
        GroupConnections.Places before = ex.places;
        GroupConnections.Places places = new GroupConnections.Places(hostAndPort, connects(ex));
        if (at != null) places.ask(at);
        // (First: no look finds it at neither.)
        ex.places = places;
        if (before != null) before.leave();
        return places;
    }

    /**
     * Whether {@code ex}, a group's request, is let in at an address where {@code now} does not allow it, or nobody says so. One that
     * it only asks about is refused to it.
     */
    private boolean refusedWhereItIs(LiveSettings now, Exchange ex) {
        GroupConnections.Places places = ex.places;
        if (places == null) return false;
        boolean[] ends = new boolean[1];
        java.util.Map<GroupConnections.Place, java.util.List<java.util.function.Consumer<org.microproxy.DestinationPolicy.Reason>>> open = new java.util.HashMap<>();
        places.open(open, () -> ends[0] = true);
        open.forEach((p, refuse) -> {
            org.microproxy.DestinationPolicy.Reason why = notGroups(now, p.hostAndPort(), p.at(), p.connect());
            if (why != null) refuse.forEach(r -> r.accept(why));
        });
        return ends[0];
    }

    /** {@code ex} is at no server: whoever looks at where a group's requests are does not end it for that. */
    private static void leavePlaces(Exchange ex) {
        GroupConnections.Places places = ex.places;
        if (places != null) places.leave();
    }

    /**
     * Whether {@code ex}, which has just been judged for something by its own settings, is not allowed that by
     * those in use now, if they are others. (Whatever changes after this look finds {@code ex} held.)
     */
    private boolean disallowedNow(Exchange ex) {
        return disallowed(live(), ex, true);
    }

    /** As {@link #disallowedNow}, by {@code now}, which has just been asked for; without {@code where}, its server is judged by who asks. */
    private boolean disallowed(LiveSettings now, Exchange ex, boolean where) {
        if (now != ex.live && judge(now, ex, () -> where ? ex.admitted : null) != DefaultHttpProxyServer.Judged.GOES_ON) ex.disallowed = true;
        return ex.disallowed;
    }

    private void judgedAgain(Exchange ex) throws ClientFailure {
        if (disallowedNow(ex)) throw disallowed();
    }

    /** Whether {@code ex} is a {@code CONNECT} of its client's, whose ports and IP literals have rules of their own. */
    private static boolean connects(Exchange ex) {
        return ProxyUtils.isCONNECT(ex.request) && ex.socks == 0;
    }

    private static ClientFailure disallowed() {
        return ClientWaits.notAllowed();
    }

    /** Whether {@code now} would let {@code ex}'s client log in as it did, and through to where {@code at} says, unless that is null. */
    private DefaultHttpProxyServer.Judged judge(LiveSettings now, Exchange ex, java.util.function.Supplier<Admitted> at) {
        if (now.refused != null) return DefaultHttpProxyServer.Judged.ENDED;
        org.microproxy.ProxyAuthenticator login = now.proxyAuthenticator;
        org.microproxy.ProxyAuthenticator by = ex.loginBy != null ? ex.loginBy : ex.live.proxyAuthenticator;
        try {
            return server.decisions.enter(ex.flow, now).and(() -> server.destinations.allowance(ex.destinationAllowance)).call(() -> {
                // (Asked only of another authenticator than the one that let it in.)
                if (login != null && login != by && server.relay == null && ex.loginJudged()) {
                    if (!now.loginsAgain.letsIn(ex.loginWith, ex.loggedInAs, ex.flow)) return DefaultHttpProxyServer.Judged.ENDED;
                    ex.loginBy = login;
                }
                if (login != null && !permitsSource(login, ex.loggedInAs, ex.flow)) return DefaultHttpProxyServer.Judged.ENDED;
                GroupLogin its = ex.groupLogin;
                if (its != null && now != its.live() && !its.holds(now, ex.flow.getClientAddress())) return DefaultHttpProxyServer.Judged.ENDED;
                if (!tokensHold(now, ex)) return DefaultHttpProxyServer.Judged.ENDED;
                Admitted there = at.get();
                if (there != null && now.group != null) {
                    return server.destinations.notGroups(there.to(), there.at(), connects(ex)) == null ? DefaultHttpProxyServer.Judged.GOES_ON
                            : DefaultHttpProxyServer.Judged.ENDED;
                }
                return there == null || server.relay != null || server.agent != null || server.reverseProxy != null
                        || server.destinations.admits(there.to(), there.at(), connects(ex), ex.admittedUdp)
                        ? DefaultHttpProxyServer.Judged.GOES_ON : DefaultHttpProxyServer.Judged.ENDED;
            });
        } catch (java.util.concurrent.TimeoutException e) {
            LOG.log(Level.DEBUG, ex.log + "the new authenticator did not confirm the login in time");
            return DefaultHttpProxyServer.Judged.UNJUDGED;
        } catch (LoginsAgain.ReplacedException e) {
            return judge(live(), ex, at);
        } catch (RuntimeException e) {
            LOG.log(Level.WARNING, ex.log + "judging a request by changed settings failed; ending it", e);
            return DefaultHttpProxyServer.Judged.ENDED;
        }
    }

    /**
     * Whether {@code now}'s routes let {@code ex} in with the tokens it arrived with, as whom they did: asked again if the
     * rule of its route is another now, or one of the rule's providers is, also under the same name.
     */
    private boolean tokensHold(LiveSettings now, Exchange ex) {
        JwtAuthentication was = ex.live.jwt;
        if (now.jwt == null || now.jwt == was && now.routes == ex.live.routes) return true;
        if (ex.implicit || ex.socks != 0 || ProxyUtils.isCONNECT(ex.request)) return true;
        // (Nobody was asked for a token before: that is none, as for a login.)
        if (was == null) return false;
        Exchange.Arrived arrived = ex.arrived;
        if (arrived == null) return true; // (not let in yet: it is judged again as it holds something)
        org.microproxy.ReverseRoutes.JwtRule last = ex.jwtRule;
        if (last != null && !last.equals(arrived.rule()) && !now.jwt.same(last, was)) return false; // (that of a route its filters chose)
        RouteTable.Arrival arrival = now.routes.arriving(arrived.request(), ex.clientScheme);
        if (arrival.refused()) return false;
        if (arrival.route() == null) return true; // (it is on no route any more, and goes on as those of a server that left)
        org.microproxy.ReverseRoutes.JwtRule rule = RouteTable.rule(arrival.route());
        if (rule.providers().isEmpty()) return true; // (open to anybody)
        if (rule.equals(arrived.rule()) && now.jwt.same(rule, was)) return true;
        JwtAuthentication.Outcome outcome = now.jwt.authorize(rule, ex.tokens, copy(arrived.request()),
                ex.body != null && ex.body.hasBody(), ex.flow.getClientAddress());
        return outcome.status() == JwtToken.Status.OK && Objects.equals(id(outcome.identity()), id(arrived.identity()));
    }

    private static String id(org.microproxy.VerifiedIdentity identity) {
        return identity == null ? null : identity.id().orElse("");
    }

    /**
     * {@link #end}s {@code ex}, which the settings do not allow any more. One of a group's may be over by now, as its group was asked
     * about for a while: then the connection is its client's next request's. Either this finds it over, or its end finds this.
     */
    private void endUnlessOver(Exchange ex) {
        ex.disallowed = true;
        if (group == null || !ex.over) end(ex);
    }

    /** Ends {@code ex}, on another thread than its own: the connection to its server, and its client's stream, or connection. */
    private void end(Exchange ex) {
        AutoCloseable opened = ex.opened;
        try {
            if (opened != null) opened.close();
        } catch (Exception e) {
            LOG.log(Level.DEBUG, ex.log + "closing what the settings do not allow any more: " + e);
        }
        ClientWaits waits = group == null ? null : ex.waits;
        if (waits != null) waits.refuse();
        if (ex.channel.multiplexed()) ex.channel.close();
        else if (waits != null) http1.closing(); // (who ends it is known before it ends)
        // (Before what may wait for the client.)
        if (waits != null) waits.endAll();
        if (!ex.channel.multiplexed()) close();
    }

    /** Told, with {@link Tls#TEST_HOOKS}, of each step an exchange has just been judged for: its login, its destination, its connection. */
    static volatile java.util.function.Consumer<String> judged;

    private static void judged(String step) {
        var hook = judged;
        if (Tls.TEST_HOOKS && hook != null) hook.accept(step);
    }

    private boolean recordAuthentication(LiveSettings by, AuthResult result) {
        if (result instanceof AuthResult.Accepted ok) {
            if (accepted && !Objects.equals(acceptedUser, ok.userName())) {
                // Another user on the same connection: its server connections were routed for the
                // previous one.
                releaseServerConnections();
            }
            accepted = true;
            acceptedUser = ok.userName();
            authenticatedBy = by.proxyAuthenticator;
            clientDetails.setUserName(ok.userName());
            flowContext.principal(ok.userName());
            authenticated = true;
            return true;
        }
        authenticated = false;
        clientDetails.setUserName(null);
        flowContext.principal(null);
        return false;
    }

    /**
     * Asks the authenticator about an h2c stream's request, without touching the connection's
     * authentication state, which concurrent streams would share: null if it may proceed.
     */
    private HttpResponse authenticateStream(Exchange ex) {
        AuthResult result = ex.live.proxyAuthenticator.authenticate(ex.request, ex.flow);
        if (result instanceof AuthResult.Accepted ok) {
            // The stream's own: concurrent streams share the connection's details, which stay
            // no one's, so that the connection's own bytes (and an ended stream's late ones) are
            // no stream's user's. No stream's identity is read from them (streamOpened).
            ex.flow.exchangeUser(ok.userName());
            ex.streamAuthenticated = true;
            ex.streamUser = ok.userName();
            ex.flow.principal(ok.userName());
            return null;
        }
        ex.flow.exchangeUser(null);
        ex.flow.principal(null);
        authFailed(ex.request);
        HttpResponse challenge = result instanceof AuthResult.Rejected rejected ? rejected.challenge() : null;
        if (challenge == null) {
            return authenticationRequired(ex.live);
        }
        if (challenge instanceof FullHttpMessage full) {
            challenge.headers().remove(HttpHeaderNames.TRANSFER_ENCODING);
            HttpUtil.setContentLength(challenge, full.content().length);
        }
        return challenge;
    }

    /**
     * Enforces the relay's per-backend access rule ({@link org.microproxy.RelayOptions#access}) for
     * {@code backend}: {@link org.microproxy.RelayOptions.Access.Public} needs no credentials;
     * anything else authenticates with {@link org.microproxy.RelayOptions#userAuthenticator()} when
     * set (via {@link TunnelRouter#authenticateUser}, which adapts a 2-arg {@link
     * org.microproxy.ProxyAuthenticator} to read HTTP Basic from {@code Authorization}, otherwise
     * taking the user a {@code clientToProxyRequest} filter set on the exchange), answering {@code
     * 401} with {@code WWW-Authenticate} (or the authenticator's challenge) when unauthenticated
     * and {@code 403} when the authenticated user is not listed.
     * The accepted user is recorded on the exchange's own {@link ClientDetails}, never on the
     * connection's, so concurrent HTTP/2 or HTTP/3 streams and later keep-alive requests stay
     * independent.
     *
     * @return the refusal response to send, or null when the request may proceed
     */
    private HttpResponse authorizeTunnelBackend(Exchange ex, String backend) {
        org.microproxy.RelayOptions relay = server.relay;
        org.microproxy.RelayOptions.Access access = server.tunnelRouter.access(backend);
        if (access instanceof org.microproxy.RelayOptions.Access.Public) {
            if (relay.userAuthenticator() != null) {
                ex.request.headers().remove(HttpHeaderNames.PROXY_AUTHORIZATION);
            }
            return null;
        }
        org.microproxy.ProxyAuthenticator userAuth = relay.userAuthenticator();
        String user;
        if (userAuth != null) {
            AuthResult result = server.tunnelRouter.authenticateUser(ex.request, ex.flow);
            // Proxy-Authorization is never forwarded, whatever scheme the authenticator read.
            ex.request.headers().remove(HttpHeaderNames.PROXY_AUTHORIZATION);
            if (result instanceof AuthResult.Accepted ok) {
                user = ok.userName();
                ex.flow.getClientDetails().setUserName(user);
            } else {
                ex.flow.getClientDetails().setUserName(null);
                ex.flow.addResponseFlag(ResponseFlag.UNAUTHORIZED_EXTERNAL_SERVICE);
                ex.flow.setResponseCodeDetails("auth_rejected");
                tunnelAuthFailed(ex, ex.request.headers().get(HttpHeaderNames.AUTHORIZATION) == null ? "missing" : "rejected");
                HttpResponse challenge = result instanceof AuthResult.Rejected rejected ? rejected.challenge() : null;
                if (challenge == null) {
                    return unauthorized(ex, userAuth.getRealm());
                }
                if (challenge instanceof FullHttpMessage full) {
                    challenge.headers().remove(HttpHeaderNames.TRANSFER_ENCODING);
                    HttpUtil.setContentLength(challenge, full.content().length);
                }
                return challenge;
            }
        } else {
            user = ex.flow.getClientDetails().getUserName();
            if (user == null || user.isBlank()) {
                ex.flow.getClientDetails().setUserName(null);
                ex.flow.addResponseFlag(ResponseFlag.UNAUTHORIZED_EXTERNAL_SERVICE);
                ex.flow.setResponseCodeDetails("auth_rejected");
                tunnelAuthFailed(ex, "missing");
                return unauthorized(ex, null);
            }
        }
        if (access instanceof org.microproxy.RelayOptions.Access.Users allowed) {
            if (user == null || !allowed.users().contains(user)) {
                ex.flow.addResponseFlag(ResponseFlag.UNAUTHORIZED_EXTERNAL_SERVICE);
                ex.flow.setResponseCodeDetails("access_denied");
                tunnelAuthFailed(ex, "access_denied");
                return errorResponse(ex, HttpResponseStatus.FORBIDDEN, "Forbidden\n");
            }
        }
        return null;
    }

    /** Counts and logs a refusal by a relay's user authentication ({@code reason}: {@code missing}, {@code rejected}, {@code access_denied}). */
    private void tunnelAuthFailed(Exchange ex, String reason) {
        server.stats.auth.failed(reason);
        HostAndPort target = targetOf(ex.request);
        server.decisions.denied(DecisionLog.Kind.AUTH, reason, target == null ? null : DestinationGuard.printable(target.host()), null,
                "port", target == null ? null : Integer.toString(target.port()), "backend", ex.flow.tunnelBackend().orElse(null));
    }

    private static FullHttpResponse unauthorized(Exchange ex, String realm) {
        FullHttpResponse response = errorResponse(ex, HttpResponseStatus.UNAUTHORIZED, "Unauthorized\n");
        response.headers().set(HttpHeaderNames.WWW_AUTHENTICATE,
                "Basic realm=\"" + escapeQuoted(realm == null ? "Restricted" : realm) + "\", charset=\"UTF-8\"");
        return response;
    }

    /** Strips control characters and escapes {@code \} and {@code "} for an RFC 9110 quoted-string. */
    private static String escapeQuoted(String value) {
        StringBuilder sb = new StringBuilder(value.length());
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c < 0x20 || c == 0x7f || c > 0xff) continue;
            if (c == '\\' || c == '"') sb.append('\\');
            sb.append(c);
        }
        return sb.toString();
    }

    private FullHttpResponse authenticationRequired(LiveSettings live) {
        String realm = live.proxyAuthenticator.getRealm();
        FullHttpResponse response = ProxyUtils.createFullHttpResponse(HttpVersion.HTTP_1_1,
                HttpResponseStatus.PROXY_AUTHENTICATION_REQUIRED,
                "Proxy Authentication Required\n");
        response.headers().set(HttpHeaderNames.PROXY_AUTHENTICATE,
                "Basic realm=\"" + (realm == null ? "Restricted Files" : realm.replace("\"", "")) + "\"");
        return response;
    }
}

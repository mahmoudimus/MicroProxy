package org.microproxy;

import java.lang.invoke.MethodHandles;
import java.lang.invoke.VarHandle;
import java.net.InetSocketAddress;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.util.EnumSet;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.OptionalInt;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Supplier;
import javax.net.ssl.SSLPeerUnverifiedException;
import javax.net.ssl.SSLSession;
import org.microproxy.http.HttpRequest;
import org.microproxy.http.HttpVersion;

/** Information about the client side of a proxied flow. */
public class FlowContext {

    private final long connectionId;
    private final Supplier<InetSocketAddress> clientAddress;
    private final Supplier<SSLSession> clientSslSession;
    private final ClientDetails clientDetails;
    private final Map<String, Long> timingData;
    private final Instant acceptedAt;
    /** The client connection's own context, which knows the exchange in progress. */
    private final FlowContext root;
    /** The HTTP/2 or HTTP/3 stream this flow is, or 0 for an HTTP/1 connection's exchanges. */
    private final int streamId;
    /** {@link HttpVersion#HTTP_2_0} or {@link HttpVersion#HTTP_3_0} for a stream's context; null otherwise. */
    private final HttpVersion streamVersion;
    /** The context of the client connection: this one, or the connection's for a stream's context. */
    private final FlowContext connection;
    /**
     * The totals of the calls into scripts for the exchange in progress, kept on the root context;
     * null until the first call, and again when a new exchange starts.
     */
    private volatile ScriptUsage scriptUsage;
    /** The filter configs of a context made outside the proxy ({@link #setFilterConfig}); null for none. */
    private volatile Map<Class<?>, Object> ownFilterConfigs;

    private static final VarHandle SCRIPT_USAGE;

    static {
        try {
            SCRIPT_USAGE = MethodHandles.lookup().findVarHandle(FlowContext.class, "scriptUsage", ScriptUsage.class);
        } catch (ReflectiveOperationException e) {
            throw new ExceptionInInitializerError(e);
        }
    }

    /**
     * Creates a context for the supplied client address and TLS session.
     *
     * @param connectionId the client connection identifier
     * @param clientAddress the supplier of the current client socket address
     * @param clientSslSession the supplier of the client TLS session, which may return {@code null}
     * @param clientDetails the client address and authentication details
     */
    public FlowContext(
            long connectionId,
            Supplier<InetSocketAddress> clientAddress,
            Supplier<SSLSession> clientSslSession,
            ClientDetails clientDetails) {
        this(connectionId, clientAddress, clientSslSession, clientDetails, new ConcurrentHashMap<>(), Instant.now(),
                null, 0, null, null);
    }

    /**
     * Creates a context that shares identity and timing data with {@code parent}.
     *
     * @param parent the client connection context
     */
    protected FlowContext(FlowContext parent) {
        this(
                parent.connectionId,
                parent.clientAddress,
                parent.clientSslSession,
                parent.getClientDetails(),
                parent.timingData,
                parent.acceptedAt,
                parent.root,
                parent.streamId,
                parent.streamVersion,
                parent.connection);
    }

    /**
     * Creates the context of one HTTP/2 stream of the client connection {@code connection}: it
     * shares the connection's identity (id, addresses, TLS session, client details, acceptance
     * time) and has its own exchange record and timing data, since a connection's streams run at
     * the same time.
     *
     * @param streamId the stream's identifier, positive
     *
     * @param connection the parent client connection context
     */
    protected FlowContext(FlowContext connection, int streamId) {
        this(connection, streamId, HttpVersion.HTTP_2_0);
    }

    /**
     * Creates the context of one stream of the client connection {@code connection}, as {@link
     * #FlowContext(FlowContext, int)} does, for an HTTP/2 or an HTTP/3 connection. HTTP/3 streams
     * are QUIC streams, whose ids start at 0.
     *
     * @param connection the parent client connection context
     * @param streamId the stream's identifier: positive for HTTP/2, 0 or more for HTTP/3
     * @param version {@link HttpVersion#HTTP_2_0} or {@link HttpVersion#HTTP_3_0}
     */
    protected FlowContext(FlowContext connection, int streamId, HttpVersion version) {
        this(
                connection.connectionId,
                connection.clientAddress,
                connection.clientSslSession,
                connection.clientDetails,
                new ConcurrentHashMap<>(),
                connection.acceptedAt,
                null,
                checkStreamId(streamId, version),
                version,
                connection.connection);
    }

    private static int checkStreamId(int streamId, HttpVersion version) {
        if (!HttpVersion.HTTP_2_0.equals(version) && !HttpVersion.HTTP_3_0.equals(version)) {
            throw new IllegalArgumentException("streams are HTTP/2's or HTTP/3's, not " + version);
        }
        if (streamId < 0 || (streamId == 0 && version.majorVersion() == 2)) {
            throw new IllegalArgumentException("bad " + version + " stream id: " + streamId);
        }
        return streamId;
    }

    private FlowContext(
            long connectionId,
            Supplier<InetSocketAddress> clientAddress,
            Supplier<SSLSession> clientSslSession,
            ClientDetails clientDetails,
            Map<String, Long> timingData,
            Instant acceptedAt,
            FlowContext root,
            int streamId,
            HttpVersion streamVersion,
            FlowContext connection) {
        this.connectionId = connectionId;
        this.clientAddress = Objects.requireNonNull(clientAddress);
        this.clientSslSession = Objects.requireNonNull(clientSslSession);
        this.clientDetails = Objects.requireNonNull(clientDetails);
        this.timingData = timingData;
        this.acceptedAt = acceptedAt;
        this.root = root == null ? this : root;
        this.streamId = streamId;
        this.streamVersion = streamVersion;
        this.connection = connection == null ? this : connection;
    }

    /**
     * A process-unique id of the client connection. The proxy's log lines about the connection
     * start with {@code [conn <id>]}.
     *
     * @return a process-unique id of the client connection
     */
    public long getConnectionId() {
        return connectionId;
    }

    /**
     * The HTTP/2 or HTTP/3 stream that carries this flow's exchange, or 0 when the client
     * connection is HTTP/1 (whose exchanges run one after another). An HTTP/3 stream's id is its
     * QUIC stream id, and the first one is 0 too: {@link #getHttpVersion()} tells them apart.
     * Streams of one connection run concurrently; the proxy's log lines about a stream start with
     * {@code [conn <id> stream <streamId>]}.
     *
     * @return the stream that carries this flow's exchange, or 0 for an HTTP/1 connection
     */
    public int getStreamId() {
        return streamId;
    }

    /**
     * The HTTP version of the client connection that carries this flow: {@link
     * HttpVersion#HTTP_2_0} or {@link HttpVersion#HTTP_3_0} for a stream's flow, {@link
     * HttpVersion#HTTP_1_1} for an HTTP/1.x connection (whose request lines tell 1.0 from 1.1) and
     * for the context of a connection itself. It is the client protocol whose {@link
     * ProtocolPolicy} applies to the flow's exchanges ({@link HttpProxyServer#getProtocolPolicy}),
     * so filters can branch on it too.
     *
     * @return the client connection's HTTP version
     */
    public HttpVersion getHttpVersion() {
        return streamVersion != null ? streamVersion : HttpVersion.HTTP_1_1;
    }

    /**
     * The context of the client connection this flow belongs to: this context itself (or the one
     * it was made from) for HTTP/1, the connection's own for an HTTP/2 stream's. Use it for state
     * kept per client connection; contexts of different streams are not {@linkplain #equals equal}.
     *
     * @return the context of the client connection this flow belongs to: this context itself (or the one it was made from) for HTTP/1, the connection's own for an HTTP/2 stream's
     */
    public FlowContext getConnectionContext() {
        return connection;
    }

    /**
     * The client's address. When a PROXY protocol header was accepted, this is the original client
     * address it carried rather than the address of the load balancer; when the peer is a trusted
     * proxy ({@link HttpProxyServerBootstrap#withTrustedProxies}), it is the right-most untrusted
     * address of the header the trusted hops own ({@code X-Forwarded-For} by default, or
     * {@code Forwarded}; {@link HttpProxyServerBootstrap#withTrustedProxyHeader}). Filters,
     * scripts, trackers, access logs ({@code %DOWNSTREAM_REMOTE_ADDRESS%}), rate and concurrency
     * limiters, external authorization and credential bindings all see this one.
     *
     * @return the client's address
     */
    public InetSocketAddress getClientAddress() {
        return root != this ? root.getClientAddress() : clientAddress.get();
    }

    /**
     * The peer of the client's TCP connection: the load balancer that sent a PROXY protocol header
     * when one was accepted ({@link HttpProxyServerBootstrap#withAcceptProxyProtocol(ProxyProtocolMode)}),
     * where {@link #getClientAddress()} is the client that header named; otherwise the same as
     * {@link #getClientAddress()}. Access logs render it with {@code
     * %DOWNSTREAM_DIRECT_REMOTE_ADDRESS%}.
     *
     * @return the address the client connection came from
     */
    public InetSocketAddress getDirectClientAddress() {
        return root != this ? root.getDirectClientAddress() : getClientAddress();
    }

    /**
     * The proxy's own address on the client connection: the local socket address of the
     * listener's TCP connection the client made (the TLS, SOCKS, transparent and reverse proxy
     * listeners' too), or, for HTTP/3 and transparent QUIC, the UDP address the QUIC connection
     * is served on (which may be the listener's wildcard address). A connection redirected to the
     * proxy (transparent mode) has the proxy's address here, not the one the client meant to reach.
     * A request inside an intercepted {@code CONNECT} stream of an HTTP/2 or HTTP/3 connection, or
     * inside a CONNECT-UDP flow, has that connection's. It is what the client connected to, as
     * against {@link #getClientAddress()} (the client, from the PROXY protocol header when one
     * was accepted), {@link #getDirectClientAddress()} (the TCP peer, a load balancer when it sent
     * that header) and {@link #getProxyProtocolDestinationAddress()} (the address that header says
     * the client connected to, at the load balancer). Access logs render it with {@code
     * %DOWNSTREAM_LOCAL_ADDRESS%}. {@code null} for contexts made outside the proxy.
     *
     * @return the address the client connected to, or {@code null}
     */
    public InetSocketAddress getLocalAddress() {
        return root != this ? root.getLocalAddress() : null;
    }

    /**
     * The destination address of the PROXY protocol header the client connection started with
     * ({@link HttpProxyServerBootstrap#withAcceptProxyProtocol(ProxyProtocolMode)}): the address
     * the original client connected to, at the load balancer that sent the header, where {@link
     * #getLocalAddress()} is the proxy's own. Load balancers that serve several addresses or ports
     * through one proxy listener tell them apart by it. {@code null} without a header, for a
     * header without addresses ({@code UNKNOWN}, {@code LOCAL}), and for contexts made outside the
     * proxy.
     *
     * @return the PROXY header's destination address, or {@code null}
     */
    public InetSocketAddress getProxyProtocolDestinationAddress() {
        return root != this ? root.getProxyProtocolDestinationAddress() : null;
    }

    /**
     * The TLS session with the client, or {@code null}. This is the proxy's own TLS listener
     * session, or the intercepted session while a CONNECT is being man-in-the-middled.
     *
     * @return the TLS session with the client, or {@code null}
     */
    public SSLSession getClientSslSession() {
        return clientSslSession.get();
    }

    /**
     * The certificate the client presented, verified in the TLS handshake: to the proxy's own
     * listener ({@link HttpProxyServerBootstrap#withAuthenticateSslClients}), over HTTP/3 too and
     * inside a CONNECT being man-in-the-middled, or in that intercepted session if it was asked for
     * one there. Its names are in {@link X509Certificate#getSubjectX500Principal()} and {@link
     * X509Certificate#getSubjectAlternativeNames()}.
     *
     * @return the client's own certificate, without its issuers, or {@code null} if it presented none
     */
    public X509Certificate getClientCertificate() {
        SSLSession session = getClientSslSession();
        if (session == null) return null;
        try {
            Certificate[] chain = session.getPeerCertificates();
            return chain.length > 0 && chain[0] instanceof X509Certificate x509 ? x509 : null;
        } catch (SSLPeerUnverifiedException e) {
            return null;
        }
    }

    /**
     * When the client connection was accepted (when this context was created, for contexts made
     * outside the proxy).
     *
     * @return when the client connection was accepted (when this context was created, for contexts made outside the proxy)
     */
    public Instant acceptedAt() {
        return acceptedAt;
    }

    /**
     * The status of the final response the server sent for the exchange in progress on this
     * connection (or the last one), even when a filter or the cache changed or replaced it before
     * it reached the client; empty when no server response was received (the proxy or a filter
     * answered, or the server failed). Contexts made outside the proxy have none.
     *
     * @return the final upstream status, or empty when no upstream response was received
     */
    public OptionalInt upstreamStatus() {
        return root == this ? OptionalInt.empty() : root.upstreamStatus();
    }

    /**
     * The session's server that the exchange in progress (or the last one) is forwarded through,
     * as {@code host:port}, when the client takes that server for its proxy (an intercepted HTTPS
     * proxy, or an HTTP proxy whose session is plain HTTP): the client sent a {@code CONNECT} or an
     * absolute-form request inside the session, which the proxy forwards to that server rather than
     * to the target itself, or the request travels inside the tunnel such a {@code CONNECT} opened.
     * Empty otherwise (a filter that gives a request an absolute URI of its own sends it straight
     * there), and for contexts made outside the proxy.
     *
     * @return the proxy's {@code host:port}, or empty
     */
    public Optional<String> forwardedVia() {
        return root == this ? Optional.empty() : root.forwardedVia();
    }

    /**
     * The SOCKS version the client reached the proxy with: 5, or 4 for SOCKS4 and 4a. The
     * requests of a SOCKS client arrive as a {@code CONNECT} the proxy made up from its SOCKS
     * request (see {@link HttpProxyServerBootstrap#withSocksServer}), and as the requests inside
     * the session that follows. Empty for HTTP clients, and for contexts made outside the proxy.
     *
     * @return the client's SOCKS version, or empty
     */
    public OptionalInt socksVersion() {
        return root == this ? OptionalInt.empty() : root.socksVersion();
    }

    /**
     * The reverse-tunnel backend of the exchange in progress on this connection (or the last one).
     * On a relay ({@link HttpProxyServerBootstrap#withRelay}), the backend the relay's routing
     * picked for the user's request, once it is picked, even when no agent then takes the request
     * ({@code 503}). On an agent ({@link HttpProxyServerBootstrap#withAgent}), the agent's {@link
     * AgentOptions#backend()} for each request that came down one of its tunnels. Empty for every
     * other request, and for contexts made outside the proxy.
     *
     * @return the backend's name, or empty
     */
    public Optional<String> tunnelBackend() {
        return root == this ? Optional.empty() : root.tunnelBackend();
    }

    /**
     * Asks a relay ({@link HttpProxyServerBootstrap#withRelay}) to send the exchange in progress
     * to {@code backend}: its {@linkplain RelayOptions.Route#flow() flow route}, where the relay
     * has one, routes the request there. For a {@code clientToProxyRequest} filter or a script's
     * {@code on_request}, which run before routing. The request holds for the exchange in
     * progress only; null withdraws it. On any other proxy, on a relay without a flow route,
     * once the request is routed, and on a context made outside the proxy, it changes nothing.
     *
     * <p>A name that is not a backend name is a mistake in the filter: the exception it throws
     * fails the exchange as any exception out of a filter does (the client's HTTP/1 connection is
     * closed, its HTTP/2 or HTTP/3 stream reset), not with the {@code 500} a script's invalid {@code
     * ctx.tunnel_backend} is answered.
     *
     * @param backend the backend's name (see {@link TunnelPrincipal}), or null for none
     * @throws IllegalArgumentException if {@code backend} is not a valid backend name
     */
    public void requestTunnelBackend(String backend) {
        if (backend != null) TunnelPrincipal.checkRequestedBackend(backend);
        if (root != this) root.requestTunnelBackend(backend);
    }

    /**
     * The backend a filter or script asked for the exchange in progress ({@link
     * #requestTunnelBackend}), which a relay's {@linkplain RelayOptions.Route#flow() flow route}
     * routes to. Once routing has picked one, {@link #tunnelBackend} is where the request went,
     * which an earlier route may have decided otherwise.
     *
     * @return the backend's name, or empty
     */
    public Optional<String> requestedTunnelBackend() {
        return root == this ? Optional.empty() : root.requestedTunnelBackend();
    }

    /**
     * The agent of the exchange in progress on this connection (or the last one). On a relay, the
     * {@link TunnelPrincipal#agentId()} of the agent whose tunnel took the user's request, as its
     * {@link TunnelAuthenticator} said (a token's {@code tunnel-tokens#2}, a certificate's subject),
     * once a stream on that tunnel is opened; a request sent again after an agent left it
     * unprocessed shows the agent that took it the second time. On an agent, the tunnel that carried
     * the request, as {@code tunnel-<n>@<relay URI>}: the agent does not know the name its relay
     * gave it. Empty for every other request, for a relay's request that no agent took, and for
     * contexts made outside the proxy.
     *
     * @return the agent's identity, or empty
     */
    public Optional<String> tunnelAgent() {
        return root == this ? Optional.empty() : root.tunnelAgent();
    }

    /**
     * Whether the client's QUIC came to the transparent QUIC listener ({@link
     * HttpProxyServerBootstrap#withTransparentQuicPort}): redirected there, routed by the SNI of
     * its ClientHello, and intercepted (its HTTP/3 requests) or relayed. False for every other
     * client, and for contexts made outside the proxy.
     *
     * @return whether the flow is a transparent QUIC client's
     */
    public boolean isTransparentQuic() {
        return root != this && root.isTransparentQuic();
    }

    /**
     * Whether the request of this HTTP/3 stream arrived, at least in part, as 0-RTT early data
     * (with {@link Http3Options.Builder#zeroRtt(boolean) 0-RTT} on). An attacker may have captured
     * and replayed such a request (RFC 8446 section 8), so the proxy sends it on with {@code
     * Early-Data: 1} (RFC 8470), answers {@code 425 Too Early} to methods that are not safe to
     * replay, and a filter may answer {@code 425} to others. False for every other request, and
     * for contexts made outside the proxy.
     *
     * @return whether the request came as early data
     */
    public boolean isEarlyData() {
        return root != this && root.isEarlyData();
    }

    /**
     * Whether the HTTP/1.1 request of the exchange in progress (or the last one) arrived with both
     * {@code Transfer-Encoding: chunked} and {@code Content-Length}, and was accepted because
     * {@link HttpProxyServerBootstrap#withAllowChunkedLength(boolean)} is on: its {@code
     * Content-Length} was removed before filters saw it, its body was read as chunked, and the
     * client connection closes after the response (RFC 9112 section 6.1). Such requests are a
     * request smuggling signal. False for every other request, and for contexts made outside the
     * proxy.
     *
     * @return whether the request had both framings, and its {@code Content-Length} was dropped
     */
    public boolean isChunkedWithContentLength() {
        return root != this && root.isChunkedWithContentLength();
    }

    /**
     * Why the proxy had to answer the exchange in progress on this connection (or the last one)
     * itself, or abandon it: the failure handed to {@link HttpFilters#proxyToServerFailure}, set
     * before the filters see it; or that of an intercepted {@code CONNECT}'s client, answered already,
     * to complete its TLS handshake with the proxy, which no filter is handed: a {@link
     * ProxyFailure.TlsFailed} too, told from a server's by the {@linkplain #responseCodeDetails()
     * details} {@code downstream_tls_failed}. Empty when there was none, and for contexts made outside
     * the proxy. Read it in {@link ActivityTracker#flowEnded} to see the whole exchange.
     *
     * @return the exchange's failure, or empty
     */
    public Optional<ProxyFailure> failure() {
        return root == this ? Optional.empty() : root.failure();
    }

    /**
     * Envoy-style flags saying why the exchange in progress on this connection (or the last one),
     * or the tunnel or flow it opened, ended as it did ({@code UF} for a refused connection, {@code
     * DC} for a client that left, ...). A copy, which may grow while the exchange goes on; empty
     * for contexts made outside the proxy.
     *
     * @return a copy of the exchange's response flags
     */
    public EnumSet<ResponseFlag> responseFlags() {
        return root == this ? EnumSet.noneOf(ResponseFlag.class) : root.responseFlags();
    }

    /**
     * A short snake_case reason for the response of the exchange in progress on this connection
     * (or the last one), as Envoy's {@code %RESPONSE_CODE_DETAILS%} gives: {@code via_upstream}
     * for the server's response, {@code filter}, {@code cache} or {@code replay} for one made
     * there, {@code proxy_failure:connect_failed} (and so on, one per {@link ProxyFailure}) for the
     * proxy's answer to a failure, {@code auth_rejected}, {@code too_early}, {@code
     * downstream_remote_disconnect}, ... Empty before the exchange has an outcome, and for
     * contexts made outside the proxy.
     *
     * @return the exchange's response code details, or empty
     */
    public Optional<String> responseCodeDetails() {
        return root == this ? Optional.empty() : root.responseCodeDetails();
    }

    /**
     * Where the response of the exchange in progress on this connection came from: inside {@link
     * HttpFilters#serverToProxyResponse} and {@link HttpFilters#proxyToClientResponse}, the source
     * of the response the hook is handed ({@link ResponseSource#SERVER} for the server's, {@link
     * ResponseSource#PROXY} for the proxy's own answers, such as its error responses and a {@code
     * CONNECT}'s {@code 200}, {@link ResponseSource#FILTER} for a short-circuit response or a
     * {@link HttpFilters#proxyToServerFailure} answer, {@link ResponseSource#CACHE} and {@link
     * ResponseSource#REPLAY}); once the response is sent, where the response the client got came
     * from, as {@link HttpFilters#proxyToClientResponseSent} and trackers are told. A filter that
     * replaced or restatused the server's response in {@code serverToProxyResponse} makes it
     * {@code FILTER} for {@code proxyToClientResponse}; within one hook of a {@link
     * HttpFiltersChain}, a later filter is told what the proxy handed the chain. Empty before the
     * exchange has a response, and for contexts made outside the proxy.
     *
     * @return the source of the exchange's response, or empty
     */
    public Optional<ResponseSource> responseSource() {
        return root == this ? Optional.empty() : root.responseSource();
    }

    /**
     * Adds {@code flag} to the {@linkplain #responseFlags() response flags} of the exchange in
     * progress: for a filter that answers or refuses a request for a reason the access log should
     * show (a rate limiter's {@link ResponseFlag#RATE_LIMITED}, say). Does nothing on a context
     * made outside the proxy.
     *
     * @param flag the flag to add
     */
    public void addResponseFlag(ResponseFlag flag) {
        Objects.requireNonNull(flag);
        if (root != this) root.addResponseFlag(flag);
    }

    /**
     * Sets the {@linkplain #responseCodeDetails() response code details} of the exchange in
     * progress, for a filter that answers for a reason of its own: a short snake_case string,
     * which replaces any details set before. Does nothing on a context made outside the proxy.
     *
     * @param details the details, such as {@code concurrency_limited}
     */
    public void setResponseCodeDetails(String details) {
        Objects.requireNonNull(details);
        if (root != this) root.setResponseCodeDetails(details);
    }

    /**
     * The distributed trace of the exchange in progress on this connection (or the last one), made
     * by the proxy's {@link FlowTracer}: its trace and span ids, and the span a filter may add
     * attributes and events to. {@link FlowTrace#NONE} without a tracer, and for contexts made
     * outside the proxy.
     *
     * @return the exchange's trace
     */
    public FlowTrace trace() {
        return root == this ? FlowTrace.NONE : root.trace();
    }

    /**
     * When the phases of the exchange in progress on this connection (or the last one) happened:
     * DNS lookup, connect, TLS handshakes, time to first byte, total. A snapshot; take it in
     * {@link ActivityTracker#responseCompleted} (or {@link ActivityTracker#flowEnded}) to see the
     * whole exchange. Contexts made outside
     * the proxy return {@link FlowTimings#NONE}.
     *
     * @return a snapshot of the exchange phase timings
     */
    public FlowTimings timings() {
        return root == this ? FlowTimings.NONE : root.timings();
    }

    /**
     * The TLS {@code ClientHello} the client sent to start the intercepted (or tunnelled) session
     * this flow belongs to: after a {@code CONNECT} whose client was asked for one, and on a
     * transparent TLS connection. {@code null} before then, for plain HTTP, for tunnels that were
     * never inspected, and for contexts made outside the proxy.
     *
     * @return the client's ClientHello, or {@code null}
     */
    public ClientHello getClientHello() {
        return root == this ? null : root.getClientHello();
    }

    /**
     * What the calls into scripts for the exchange in progress on this connection (or the last
     * one) added up to: how many, how long they took, the interpreter steps they ran and about how
     * many bytes of values they created. Live totals, which grow while calls go on; {@link
     * ScriptUsage#NONE} when no script was called for the exchange.
     *
     * @return the exchange's script totals
     */
    public ScriptUsage scriptStats() {
        ScriptUsage usage = root.scriptUsage;
        return usage == null ? ScriptUsage.NONE : usage;
    }

    /**
     * Adds a call into a script to the exchange's {@linkplain #scriptStats() totals}; scripting
     * modules call it at the end of every hook call they make for the exchange.
     *
     * @param nanos how long the call took
     * @param steps the interpreter steps it ran
     * @param allocBytes about how many bytes of values it created
     */
    public void recordScriptCall(long nanos, long steps, long allocBytes) {
        FlowContext r = root;
        ScriptUsage usage = r.scriptUsage;
        if (usage == null) {
            ScriptUsage made = new ScriptUsage();
            usage = (ScriptUsage) SCRIPT_USAGE.compareAndExchange(r, null, made);
            if (usage == null) usage = made;
        }
        usage.add(nanos, steps, allocBytes);
    }

    /** {@link #scriptStats()} as they are now, which later calls do not change: for a record of the exchange. */
    protected ScriptUsage scriptStatsNow() {
        return scriptStats().copy();
    }

    /** Forgets the script totals of the previous exchange: for the proxy, when a new one starts. */
    protected void resetScriptStats() {
        root.scriptUsage = null;
    }

    /** {@return the client address and authentication details} */
    public ClientDetails getClientDetails() {
        return clientDetails;
    }

    /**
     * The extra destinations the exchange in progress may reach ({@link HttpFilters#destinationAllowance()}):
     * known from after the request filters on, and {@link DestinationPolicy.Allowance#NONE} before then and
     * for an exchange that was granted none. A filter that keeps responses for other requests must not keep
     * one fetched under an allowance for an exchange without it.
     *
     * @return the exchange's allowance, never null
     */
    public DestinationPolicy.Allowance getDestinationAllowance() {
        return root != this ? root.getDestinationAllowance() : DestinationPolicy.Allowance.NONE;
    }

    /**
     * The URL that a response to {@code request}, this exchange's, may be kept under and given to other
     * clients, as the key of a shared cache. Where the request itself does not say which server
     * answers, the proxy does: inside an intercepted session it is the session's server, whatever port
     * the {@code Host} names.
     *
     * <p>For {@link HttpFilters#clientToProxyRequest} and after: before that, as a source's {@code
     * filterRequest} runs, it is empty.
     *
     * <p>Empty where the server that answers is not known to be the one the request names, so that
     * nothing may be kept for that name, looked up, or removed: in a session with an IP address and a
     * {@code Host} that is another name; for a request sent to the session's server as to a proxy; and
     * in a tunnel that the session's server opened.
     *
     * <p>Empty, too, where the exchange may not reach the server: by the {@link DestinationPolicy} or
     * its credential's {@link CredentialBinding}, as far as the name and the port tell, or once a
     * destination of its was refused; and for a credential bound to addresses, as other clients'
     * responses may be from another address of the name. The name is not looked up for this.
     *
     * @param request the exchange's request, as the filters before left it
     * @return the URL, or empty if the exchange shares no response with others
     */
    public Optional<String> sharedCacheUrl(HttpRequest request) {
        return root != this ? root.sharedCacheUrl(request) : Optional.of(ownUrl(request));
    }

    /**
     * The request fields in which a reverse proxy or a relay told the server who the client is, before any
     * filter saw the request ({@link HttpProxyServerBootstrap#withForwardedHeaders}), by their names in lower
     * case. A filter may have changed the request's since. On an agent they are those that its relay set.
     *
     * @return the fields; empty if the proxy set none
     */
    public java.util.Map<String, ForwardedField> getForwardedFields() {
        return root != this ? root.getForwardedFields() : java.util.Map.of();
    }

    /**
     * The server, as {@code host:port}, that {@code request}, this exchange's, goes to: in an opened
     * session (a {@code CONNECT}, SOCKS, a transparent client) the one it was opened to, whatever the
     * request's {@code Host} says; else the one its URL names, or a reverse proxy's upstream. A filter
     * that gave the request an absolute URI of its own sends it to that one.
     *
     * <p>Empty where that is not known: inside a tunnel that a session's server opened, in QUIC inside a
     * CONNECT-UDP flow, and for a reverse proxy that picks its server later, by routes or a relay.
     *
     * @param request the exchange's request, as the filters before left it
     * @return the server, or empty if it is not known
     */
    public Optional<String> getServerAuthority(HttpRequest request) {
        return root != this ? root.getServerAuthority(request) : Optional.empty();
    }

    /**
     * Whether {@code request}, this exchange's, names the server it goes to ({@link #getServerAuthority}),
     * in its URL and in its {@code Host}, or goes to a server that a reverse proxy's operator chose.
     *
     * <p>If not, a client named one server and reaches another, such as its own: it opened a session with
     * an IP address and sends any {@code Host} it likes. What a filter knows of the named server, such as
     * a token or a cookie, must not be sent then, and nothing the server answers be kept for that name.
     * False, too, where it cannot be told.
     *
     * @param request the exchange's request, as the filters before left it
     * @return whether the server is the one that the request names
     */
    public boolean isServerVerified(HttpRequest request) {
        return root != this && root.isServerVerified(request);
    }

    /**
     * Whether the proxy may serve more people than one: it listens beyond loopback and asks for no login,
     * its login has not exactly one user, or it gets the requests of others from a relay or a load
     * balancer. What a filter keeps of one user's must not go to another then.
     *
     * @return whether the proxy may have other users than this one
     */
    public boolean mayHaveOtherUsers() {
        return root != this && root.mayHaveOtherUsers();
    }

    /**
     * Whether the exchange's filters gave it something of its own that its URL does not tell: the
     * server's address ({@link HttpFilters#proxyToServerResolutionStarted}), the identity its TLS is set
     * up with ({@link HttpFilters#proxyToServerTlsIdentity}), or another path or {@code Host} right before
     * it was sent ({@link HttpFilters#proxyToServerRequest}); or it was sent on a connection that was made
     * to such an address. Its response is no answer to others who ask for the URL. Known once the
     * server's response is there.
     *
     * @return whether the response is the exchange's own
     */
    public boolean hasOwnUpstream() {
        return root != this && root.hasOwnUpstream();
    }

    /**
     * Whether the body of the server's response ends with the server's connection: an HTTP/1 response with
     * neither a {@code Content-Length} nor {@code chunked}. Nothing then tells a whole body from one
     * that was cut off, over TLS neither: the JDK takes a connection that ended without a
     * {@code close_notify} for one that ended well. Known as the response's head is there.
     *
     * @return whether the response's end cannot be trusted
     */
    public boolean isResponseEndedByConnection() {
        return root != this && root.isResponseEndedByConnection();
    }

    /** The URL {@code request} names itself, with the scheme of the client's connection. */
    protected String ownUrl(HttpRequest request) {
        String uri = request.uri();
        String lower = uri.toLowerCase(java.util.Locale.ROOT);
        if (lower.startsWith("http://") || lower.startsWith("https://")) return uri;
        String host = request.headers().get(org.microproxy.http.HttpHeaderNames.HOST, "");
        return (getClientSslSession() != null ? "https" : "http") + "://" + host + (uri.startsWith("/") ? uri : "/" + uri);
    }

    /**
     * Gives the exchange in progress a per-route config for one filter, as Envoy's {@code
     * typed_per_filter_config} gives a route one: the filter that reads {@code type} applies it
     * instead of its own config for this exchange only. Each extras filter has such a type ({@link
     * org.microproxy.extras.LocalRateLimiter.PerRoute}, {@link
     * org.microproxy.extras.FaultInjection.PerRoute}, {@link
     * org.microproxy.extras.ResponseCompressor.PerRoute}, {@link
     * org.microproxy.extras.RequestMirror.Choice}, {@link
     * org.microproxy.extras.ExternalAuthorization.PerRoute}); a script's {@code filter_config} hook
     * sets them.
     *
     * <p>Only an {@link HttpFiltersSource#filterRequest} may call it, with the flow it was given:
     * every source's {@code filterRequest} runs before any filter's {@code clientToProxyRequest},
     * which is where the filters read their config, whatever their order. Once the proxy has made
     * the exchange's filters, the configs are fixed: a later call throws, and fails the exchange
     * as an exception out of a filter does. The configs last until the next exchange on the flow
     * starts. On a context made outside the proxy they are only kept, for tests.
     *
     * @param type the config's type, as the filter reads it
     * @param config the config, or null to remove the one set
     * @param <T> the config's type
     * @throws IllegalStateException once the exchange's filters are made
     * @throws IllegalArgumentException if {@code config} is not a {@code type}
     */
    public <T> void setFilterConfig(Class<T> type, T config) {
        checkFilterConfig(type, config);
        if (root != this) {
            root.setFilterConfig(type, config);
            return;
        }
        synchronized (this) {
            if (config == null) {
                if (ownFilterConfigs != null) ownFilterConfigs.remove(type);
            } else {
                if (ownFilterConfigs == null) ownFilterConfigs = new ConcurrentHashMap<>();
                ownFilterConfigs.put(type, config);
            }
        }
    }

    /** Checks {@link #setFilterConfig}'s arguments. */
    protected static void checkFilterConfig(Class<?> type, Object config) {
        Objects.requireNonNull(type, "type");
        if (config != null && !type.isInstance(config)) {
            throw new IllegalArgumentException("a " + config.getClass().getName() + " is not a " + type.getName());
        }
    }

    /**
     * The per-route config of type {@code type} given to the exchange in progress ({@link
     * #setFilterConfig}); a filter reads it from its {@code clientToProxyRequest} on.
     *
     * @param type the config's type
     * @param <T> the config's type
     * @return the config, or empty for none
     */
    public <T> Optional<T> filterConfig(Class<T> type) {
        Objects.requireNonNull(type, "type");
        if (root != this) return root.filterConfig(type);
        Map<Class<?>, Object> own = ownFilterConfigs;
        return own == null ? Optional.empty() : Optional.ofNullable(type.cast(own.get(type)));
    }

    /**
     * Who sent the exchange's request, as a token says that the proxy verified ({@link
     * HttpProxyServerBootstrap#withJwtProviders}). The filters find it there when they are made.
     * Nothing but the proxy's own check sets it, and it is the request's alone: each request of a
     * connection has its own, or none.
     *
     * @return the identity; empty when the request's route asks for no token, or allows it to be missing
     */
    public Optional<VerifiedIdentity> verifiedIdentity() {
        return root == this ? Optional.empty() : root.verifiedIdentity();
    }

    /**
     * The reverse route ({@link HttpProxyServerBootstrap#withReverseRoutes}) the exchange's
     * request matches as the client sent it: known while the filters are made, before they can
     * change the request, so the route the request then takes may be another. Its cluster is drawn
     * later, when the request is sent. Empty without routes, when no route matches or the routes
     * would refuse the request, for a {@code CONNECT}, and on a context made outside the proxy.
     *
     * @return the route, or empty
     */
    public Optional<ReverseRoutes.Route> reverseRoute() {
        return root != this ? root.reverseRoute() : Optional.empty();
    }

    /**
     * Whether the reverse routes refuse the exchange's request as the client sent it, as they then
     * answer it {@code 400}: a target that is not a path, more than one host, a path whose hidden
     * slash ({@code %2F}, {@code %5C}, a backslash) gives it another route, one too costly to match.
     * Known while the filters are made. A filter source gives such an exchange no per-route config
     * ({@link #setFilterConfig}): a script's {@code filter_config} is not called for it. False
     * without routes, for a {@code CONNECT}, and on a context made outside the proxy.
     *
     * @return whether the routes refuse the request
     */
    public boolean reverseRouteRefused() {
        return root != this && root.reverseRouteRefused();
    }

    /**
     * Stores a named legacy timing value.
     *
     * @param key the timing measurement name
     * @param value the timing value to record
     */
    public void setTimingData(String key, Long value) {
        timingData.put(Objects.requireNonNull(key), Objects.requireNonNull(value));
    }

    /**
     * Returns a named legacy timing value.
     *
     * @param key the timing measurement name
     * @return the recorded value, or {@code null} if absent
     */
    public Long getTimingData(String key) {
        return timingData.get(key);
    }

    /**
     * Returns the legacy timing values.
     *
     * @return an immutable snapshot of the legacy timing map
     */
    public Map<String, Long> getTimings() {
        return Map.copyOf(timingData);
    }

    /**
     * Contexts are equal when they belong to the same client connection and the same HTTP/2 or
     * HTTP/3 stream (none for HTTP/1), so maps keyed by context keep one entry per exchange in
     * progress.
     */
    @Override
    public boolean equals(Object o) {
        return o instanceof FlowContext that && that.connectionId == connectionId && that.streamId == streamId
                && Objects.equals(that.streamVersion, streamVersion);
    }

    @Override
    public int hashCode() {
        return (Long.hashCode(connectionId) * 31 + streamId) * 31 + (streamVersion == null ? 0 : streamVersion.majorVersion());
    }
}

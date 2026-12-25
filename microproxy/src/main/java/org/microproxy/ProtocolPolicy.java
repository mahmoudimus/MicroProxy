package org.microproxy;

import java.time.Duration;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.Optional;

/**
 * How the proxy behaves, where it can behave in more than one way, for the exchanges of clients
 * that speak one protocol: HTTP/1.x, HTTP/2 or HTTP/3 (the protocol the client speaks to the
 * proxy, {@link FlowContext#getHttpVersion()}). Configured on the bootstrap per protocol ({@link
 * HttpProxyServerBootstrap#onHttp1}, {@link HttpProxyServerBootstrap#onHttp2}, {@link
 * HttpProxyServerBootstrap#onHttp3}) and for all of them ({@link
 * HttpProxyServerBootstrap#onAllProtocols}), so that a proxy can, say, keep LittleProxy's order
 * of events for its HTTP/1.1 clients while serving HTTP/2 and HTTP/3 clients natively:
 *
 * <pre>{@code
 * MicroProxy.bootstrap()
 *         .onHttp1(p -> p.preset(ProtocolPolicy.littleProxy()))
 *         .onHttp3(p -> p.tlsRetryWithoutSni(true))
 *         .start();
 * }</pre>
 *
 * <p>A policy sets some of its fields and leaves the others to whatever applies below it. For an
 * exchange the proxy takes each field from, in order: the request's own filters, where a hook
 * decides that field for one request; the policy of the client's protocol; the policy for all
 * protocols ({@code onAllProtocols} and the bootstrap's own setters, such as {@link
 * HttpProxyServerBootstrap#withTlsRetryWithoutSni}); and last the protocol's defaults, which are
 * {@link #defaults()} except for HTTP/1 with {@link
 * HttpProxyServerBootstrap#withLittleProxyCompatibility()}, which makes them {@link
 * #littleProxy()}.
 *
 * <p>Which policy applies: an HTTP/1.x connection's exchanges (its {@code CONNECT}s included)
 * take HTTP/1's; an HTTP/2 connection's streams (their {@code CONNECT}s and extended {@code
 * CONNECT}s included) HTTP/2's; an HTTP/3 connection's streams HTTP/3's. The requests a client
 * sends inside a tunnel the proxy intercepts take the policy of what the client speaks inside it,
 * which may differ from that of the {@code CONNECT} that opened it (HTTP/1.1 inside a {@code
 * CONNECT} stream of an HTTP/2 connection, say). SOCKS clients and transparent TLS connections,
 * whose {@code CONNECT} the proxy makes up, are HTTP/1 connections until what they carry says
 * otherwise (HTTP/2 negotiated inside the intercepted TLS); a reverse proxy's clients take the
 * policy of the protocol they speak to it; transparent QUIC and the QUIC inside a CONNECT-UDP
 * flow are HTTP/3.
 *
 * <p>Instances are immutable and thread-safe, and equal when they set the same fields alike (a
 * {@link #mitmServerHandshake()} from a built-in preset is not alike one set explicitly: {@link
 * #mitmServerHandshakeExplicit()}).
 */
public final class ProtocolPolicy {

    /** Envoy's {@code drain_timeout} default, MicroProxy's too: {@link #drainTimeout()}. */
    static final Duration DEFAULT_DRAIN_TIMEOUT = Duration.ofSeconds(5);

    /** Envoy's {@code max_headers_count} default, MicroProxy's too: {@link #maxHeadersCount()}. */
    static final int DEFAULT_MAX_HEADERS_COUNT = 100;

    /** The largest {@link #maxRequestHeadersKb()}, Envoy's bound. */
    static final int MAX_REQUEST_HEADERS_KB_LIMIT = 8192;

    private static final ProtocolPolicy EMPTY = new Builder().build();

    private static final ProtocolPolicy DEFAULTS = new Builder()
            .resolveBeforeProxyToServerRequest(false)
            .filterConnectAnswer(true)
            .servePlainHttpAfterConnect(true)
            .proxyProtocolDestination(ProxyProtocolDestination.LOCAL_ADDRESS)
            .tlsRetryWithoutSni(false)
            .requestHeadTimeout(Duration.ofSeconds(30))
            .generatedResponses(GeneratedResponses.REPLACEABLE)
            .mitmServerHandshake(MitmServerHandshake.DEFERRED)
            .maxRequestsPerConnection(0)
            .maxConnectionDuration(Duration.ZERO)
            .drainTimeout(DEFAULT_DRAIN_TIMEOUT)
            .requestTimeout(Duration.ZERO)
            .maxStreamDuration(Duration.ZERO)
            .maxHeadersCount(DEFAULT_MAX_HEADERS_COUNT)
            .headersWithUnderscoresAction(HeadersWithUnderscoresAction.ALLOW)
            .asPreset()
            .build();

    private static final ProtocolPolicy LITTLE_PROXY = new Builder()
            .resolveBeforeProxyToServerRequest(true)
            .filterConnectAnswer(false)
            .servePlainHttpAfterConnect(false)
            .proxyProtocolDestination(ProxyProtocolDestination.SERVER_ADDRESS)
            .tlsRetryWithoutSni(true)
            .requestHeadTimeout(Duration.ofSeconds(30))
            .generatedResponses(GeneratedResponses.REPLACEABLE)
            .mitmServerHandshake(MitmServerHandshake.EAGER)
            .maxRequestsPerConnection(0)
            .maxConnectionDuration(Duration.ZERO)
            .drainTimeout(DEFAULT_DRAIN_TIMEOUT)
            .requestTimeout(Duration.ZERO)
            .maxStreamDuration(Duration.ZERO)
            .maxHeadersCount(0)
            .headersWithUnderscoresAction(HeadersWithUnderscoresAction.ALLOW)
            .asPreset()
            .build();

    private final Boolean resolveBeforeProxyToServerRequest;
    private final Boolean filterConnectAnswer;
    private final Boolean servePlainHttpAfterConnect;
    private final ProxyProtocolDestination proxyProtocolDestination;
    private final Boolean tlsRetryWithoutSni;
    private final Duration requestHeadTimeout;
    private final Boolean allowChunkedLength;
    private final GeneratedResponses generatedResponses;
    private final MitmServerHandshake mitmServerHandshake;
    /** {@link #mitmServerHandshake} came from a built-in preset ({@link #defaults()}, {@link #littleProxy()}). */
    private final boolean mitmServerHandshakeFromPreset;
    private final Integer maxRequestsPerConnection;
    private final Duration maxConnectionDuration;
    private final Duration drainTimeout;
    private final Duration requestTimeout;
    private final Duration streamIdleTimeout;
    private final Duration maxStreamDuration;
    private final Integer maxHeadersCount;
    private final Integer maxRequestHeadersKb;
    private final HeadersWithUnderscoresAction headersWithUnderscoresAction;

    private ProtocolPolicy(Builder b) {
        resolveBeforeProxyToServerRequest = b.resolveBeforeProxyToServerRequest;
        filterConnectAnswer = b.filterConnectAnswer;
        servePlainHttpAfterConnect = b.servePlainHttpAfterConnect;
        proxyProtocolDestination = b.proxyProtocolDestination;
        tlsRetryWithoutSni = b.tlsRetryWithoutSni;
        requestHeadTimeout = b.requestHeadTimeout;
        allowChunkedLength = b.allowChunkedLength;
        generatedResponses = b.generatedResponses;
        mitmServerHandshake = b.mitmServerHandshake;
        mitmServerHandshakeFromPreset = b.mitmServerHandshake != null && b.mitmServerHandshakeFromPreset;
        maxRequestsPerConnection = b.maxRequestsPerConnection;
        maxConnectionDuration = b.maxConnectionDuration;
        drainTimeout = b.drainTimeout;
        requestTimeout = b.requestTimeout;
        streamIdleTimeout = b.streamIdleTimeout;
        maxStreamDuration = b.maxStreamDuration;
        maxHeadersCount = b.maxHeadersCount;
        maxRequestHeadersKb = b.maxRequestHeadersKb;
        headersWithUnderscoresAction = b.headersWithUnderscoresAction;
    }

    /**
     * A policy that sets nothing: every field is left to what applies below it.
     *
     * @return the empty policy
     */
    public static ProtocolPolicy empty() {
        return EMPTY;
    }

    /**
     * MicroProxy's defaults, every field set (but the HTTP/1-only {@link #allowChunkedLength()},
     * which {@link HttpProxyServerBootstrap#withAllowChunkedLength} decides):
     *
     * <ul>
     *   <li>{@link #resolveBeforeProxyToServerRequest()}: {@code false}, so {@link
     *       HttpFilters#proxyToServerRequest} can answer or redirect a request without a DNS
     *       lookup;
     *   <li>{@link #filterConnectAnswer()}: {@code true}, so response filters see the {@code 200}
     *       that opens a {@code CONNECT} tunnel and can turn it into a refusal;
     *   <li>{@link #servePlainHttpAfterConnect()}: {@code true}, so plain HTTP sent after a {@code
     *       CONNECT} that could be intercepted (a {@code ws://} WebSocket, say) is served as HTTP,
     *       its requests seen by filters;
     *   <li>{@link #proxyProtocolDestination()}: {@link ProxyProtocolDestination#LOCAL_ADDRESS};
     *   <li>{@link #tlsRetryWithoutSni()}: {@code false};
     *   <li>{@link #requestHeadTimeout()}: 30 seconds for HTTP/1 request heads, with zero disabling
     *       the deadline;
     *   <li>{@link #generatedResponses()}: {@link GeneratedResponses#REPLACEABLE}, so a filter can
     *       brand the proxy's own responses;
     *   <li>{@link #mitmServerHandshake()}: {@link MitmServerHandshake#DEFERRED}, so the server's
     *       handshake can mirror the client's ClientHello;
     *   <li>{@link #maxHeadersCount()}: 100, Envoy's default, the one new limit that protects
     *       without breaking clients that ever worked with Envoy;
     *   <li>{@link #drainTimeout()}: 5 seconds, Envoy's default;
     *   <li>{@link #maxRequestsPerConnection()}, {@link #maxConnectionDuration()}, {@link
     *       #requestTimeout()} and {@link #maxStreamDuration()}: zero, none (Envoy's defaults
     *       too); {@link #headersWithUnderscoresAction()}: {@link
     *       HeadersWithUnderscoresAction#ALLOW}, Envoy's default.
     * </ul>
     *
     * <p>{@link #streamIdleTimeout()} and {@link #maxRequestHeadersKb()} are left unset, so that
     * the connection's idle timeout and the protocols' own header size limits keep applying as
     * before (Envoy's defaults, 5 minutes and 60 KiB, are not).
     *
     * @return MicroProxy's default policy
     */
    public static ProtocolPolicy defaults() {
        return DEFAULTS;
    }

    /**
     * LittleProxy's behaviour, as of LittleProxy 2.9.1, every field set (but the HTTP/1-only
     * {@link #allowChunkedLength()}: LittleProxy rejects such requests, through Netty's {@code
     * HttpObjectDecoder}, as MicroProxy does by default). {@link
     * HttpProxyServerBootstrap#withLittleProxyCompatibility()} makes it HTTP/1's defaults;
     * LittleProxy never spoke HTTP/2 or HTTP/3. Field by field:
     *
     * <ul>
     *   <li>{@link #resolveBeforeProxyToServerRequest()}: {@code true}. {@code
     *       ClientToProxyConnection.doReadHTTPInitial} creates the server connection ({@code
     *       ProxyToServerConnection.create}, whose {@code setupConnectionParameters} resolves the
     *       server) before it calls {@code proxyToServerRequest}, and answers {@code 502} without
     *       calling it when the name does not resolve.
     *   <li>{@link #filterConnectAnswer()}: {@code false}. {@code
     *       ClientToProxyConnection.RespondCONNECTSuccessful} writes the {@code 200 Connection
     *       established} straight to the client: no response filter sees it.
     *   <li>{@link #servePlainHttpAfterConnect()}: {@code false}. With interception on, a {@code
     *       CONNECT} to a server that does not speak TLS is answered and relayed as it is ({@code
     *       ProxyToServerConnection.initializeConnectionFlow}, after {@code
     *       shouldRetryWithoutSsl}); what the client sends then is only looked at for a TLS
     *       handshake ({@code checkAndPerformTlsDetection}).
     *   <li>{@link #proxyProtocolDestination()}: {@link ProxyProtocolDestination#SERVER_ADDRESS}
     *       ({@code ProxyToServerConnection.SendProxyProtocolHeader}).
     *   <li>{@link #tlsRetryWithoutSni()}: {@code true}. {@code
     *       ProxyToServerConnection.connectionFailed} connects again without SNI after an {@code
     *       unrecognized_name} handshake failure.
     *   <li>{@link #requestHeadTimeout()}: 30 seconds, MicroProxy's default protection against
     *       clients that trickle an HTTP/1 request head indefinitely.
     *   <li>{@link #generatedResponses()}: {@link GeneratedResponses#REPLACEABLE}. {@code
     *       ClientToProxyConnection.respondWithShortCircuitResponse}, which writes the proxy's error
     *       responses ({@code writeBadGateway}, {@code writeBadRequest}, {@code
     *       writeGatewayTimeout}) and filters' short-circuit responses, runs {@code
     *       proxyToClientResponse} and writes the response it returns. (LittleProxy 1.x wrote the
     *       response it was given instead, which forks of it kept: {@link
     *       GeneratedResponses#IN_PLACE}.)
     *   <li>{@link #mitmServerHandshake()}: {@link MitmServerHandshake#EAGER}. {@code
     *       ProxyToServerConnection.initializeConnectionFlow} runs the server's {@code
     *       EncryptChannel} step before {@code RespondCONNECTSuccessful}, so a server TLS failure
     *       answers the {@code CONNECT} with {@code 502}, after the next chained proxy was tried as
     *       for any connection failure ({@code connectionFailed}).
     *   <li>{@link #maxHeadersCount()}: zero, no limit: LittleProxy (Netty's {@code
     *       HttpObjectDecoder}) limits a head's size only, never its number of fields.
     *   <li>The other limits as in {@link #defaults()}: {@link #drainTimeout()} 5 seconds, no
     *       other limit, underscores allowed; LittleProxy had none of them.
     * </ul>
     *
     * @return LittleProxy's policy
     */
    public static ProtocolPolicy littleProxy() {
        return LITTLE_PROXY;
    }

    /**
     * A preset policy by its configuration name: {@code littleproxy} for {@link #littleProxy()},
     * {@code microproxy} or {@code defaults} for {@link #defaults()} (any case).
     *
     * @param name the preset's name
     * @return the preset
     * @throws IllegalArgumentException for any other name
     */
    public static ProtocolPolicy preset(String name) {
        return switch (token(name)) {
            case "littleproxy" -> LITTLE_PROXY;
            case "microproxy", "defaults" -> DEFAULTS;
            default -> throw new IllegalArgumentException("unknown protocol policy preset (littleproxy or microproxy): "
                    + name.strip());
        };
    }

    /**
     * A builder for a policy for all protocols, HTTP/2 or HTTP/3; HTTP/1's is an {@link
     * Http1PolicyBuilder}.
     *
     * @return an empty builder
     */
    public static Builder builder() {
        return new Builder();
    }

    /**
     * Whether the server's name is resolved before {@link HttpFilters#proxyToServerRequest} runs,
     * so that a name that does not resolve is answered {@code 502} without that hook being called
     * (as LittleProxy does), rather than after it, so that the hook can answer or redirect the
     * request without a DNS lookup (MicroProxy's default). Applies to direct connections; a
     * request through a chained proxy is never resolved by the proxy.
     *
     * @return the field's value, or empty when this policy leaves it unset
     */
    public Optional<Boolean> resolveBeforeProxyToServerRequest() {
        return Optional.ofNullable(resolveBeforeProxyToServerRequest);
    }

    /**
     * Whether the proxy's {@code 200 Connection established} answer to a client's {@code CONNECT}
     * goes through {@link HttpFilters#serverToProxyResponse} and {@link
     * HttpFilters#proxyToClientResponse}, so that filters can see it or turn it into a refusal
     * (MicroProxy's default), rather than straight to the client (as LittleProxy writes it).
     * Either way trackers are told ({@link ActivityTracker#responseSentToClient}), and {@link
     * HttpFilters#proxyToClientResponseSent} and {@link HttpFilters#exchangeEnded} run. The
     * {@code CONNECT}s the proxy makes up itself (transparent TLS, SOCKS, raw TCP reverse
     * proxying) always go through the filters.
     *
     * @return the field's value, or empty when this policy leaves it unset
     */
    public Optional<Boolean> filterConnectAnswer() {
        return Optional.ofNullable(filterConnectAnswer);
    }

    /**
     * Whether plain HTTP that a client sends after a {@code CONNECT} that could be intercepted (a
     * {@code ws://} WebSocket through the proxy, say) is served as HTTP, its requests going
     * through the filters to the {@code CONNECT}'s target (MicroProxy's default), rather than
     * relayed to the target as raw bytes (as LittleProxy does).
     *
     * @return the field's value, or empty when this policy leaves it unset
     */
    public Optional<Boolean> servePlainHttpAfterConnect() {
        return Optional.ofNullable(servePlainHttpAfterConnect);
    }

    /**
     * Which address a PROXY protocol header the proxy sends to a server names as its destination
     * ({@link ProxyProtocolDestination}).
     *
     * @return the field's value, or empty when this policy leaves it unset
     */
    public Optional<ProxyProtocolDestination> proxyProtocolDestination() {
        return Optional.ofNullable(proxyProtocolDestination);
    }

    /**
     * Whether a TLS handshake with a server that rejects the server name the proxy sends with an
     * {@code unrecognized_name} alert is tried once more without SNI (see {@link
     * HttpProxyServerBootstrap#withTlsRetryWithoutSni}).
     *
     * @return the field's value, or empty when this policy leaves it unset
     */
    public Optional<Boolean> tlsRetryWithoutSni() {
        return Optional.ofNullable(tlsRetryWithoutSni);
    }

    /**
     * How long an HTTP/1 request head may take, from its first byte to its end; zero disables the
     * deadline. HTTP/2 and HTTP/3 ignore this field.
     *
     * @return the field's value, or empty when this policy leaves it unset
     */
    public Optional<Duration> requestHeadTimeout() {
        return Optional.ofNullable(requestHeadTimeout);
    }

    /**
     * How {@link HttpFilters#proxyToClientResponse} treats the responses the proxy answers with
     * itself: its error responses and the short-circuit responses filters returned from earlier
     * hooks ({@link GeneratedResponses}): it may replace them ({@link
     * GeneratedResponses#REPLACEABLE}), change them in place only ({@link
     * GeneratedResponses#IN_PLACE}), or never see them ({@link GeneratedResponses#SKIP}).
     *
     * @return the field's value, or empty when this policy leaves it unset
     */
    public Optional<GeneratedResponses> generatedResponses() {
        return Optional.ofNullable(generatedResponses);
    }

    /**
     * When the proxy runs its TLS handshake with the server for an intercepted {@code CONNECT}:
     * after answering it and reading the client's ClientHello, which it can then mirror ({@link
     * MitmServerHandshake#DEFERRED}), or before answering, so that a failure answers the {@code
     * CONNECT} itself ({@link MitmServerHandshake#EAGER}). A request's filters can choose for it
     * ({@link HttpFilters#proxyToServerMitmHandshake()}). Transparent TLS connections, whose
     * ClientHello the proxy has read before it routes them, and which get no answer in HTTP, are
     * always deferred.
     *
     * @return the field's value, or empty when this policy leaves it unset
     */
    public Optional<MitmServerHandshake> mitmServerHandshake() {
        return Optional.ofNullable(mitmServerHandshake);
    }

    /**
     * Whether {@link #mitmServerHandshake()} was set explicitly: by {@link
     * Builder#mitmServerHandshake} (or its configuration name, {@code mitm_server_handshake}),
     * here or in a policy this one was built from, rather than taken from a built-in preset
     * ({@link #defaults()}, {@link #littleProxy()}). A preset's value gives way to the MITM
     * manager's preference ({@link MitmManager#preferredServerHandshake()}), such as {@link
     * MitmServerHandshake#DEFERRED} for a browser profile's contexts, so that the server's
     * ClientHello can mirror the client's; an explicit value is kept.
     *
     * @return true when the field is set, and not by a built-in preset
     */
    public boolean mitmServerHandshakeExplicit() {
        return mitmServerHandshake != null && !mitmServerHandshakeFromPreset;
    }

    /**
     * How many requests one client connection may carry; zero, the default, for no limit (Envoy's
     * {@code max_requests_per_connection}). Once a connection has carried that many, HTTP/1
     * answers the last with {@code Connection: close}, and HTTP/2 and HTTP/3 send GOAWAY and
     * drain, counting {@code downstream_cx_max_requests_reached}; what it accepted may take {@link
     * #drainTimeout()} more. A {@code CONNECT} counts, but its answer cannot close the connection:
     * the requests inside a session the proxy intercepts count on the same connection.
     *
     * @return the field's value, or empty when this policy leaves it unset
     */
    public Optional<Integer> maxRequestsPerConnection() {
        return Optional.ofNullable(maxRequestsPerConnection);
    }

    /**
     * How long a client connection may live, from when it was accepted; zero, the default, for no
     * limit (Envoy's {@code max_connection_duration}). On expiry the connection closes gracefully,
     * as for {@link #maxRequestsPerConnection()}, once its requests in progress are done or after
     * {@link #drainTimeout()}, counting {@code downstream_cx_max_duration_reached}. The policy of
     * the protocol the connection starts serving applies (HTTP/1 for a session the proxy
     * intercepts, even when it turns to HTTP/2, and for a SOCKS, transparent TLS or raw TCP
     * connection). Tunnels count as requests in progress.
     *
     * @return the field's value, or empty when this policy leaves it unset
     */
    public Optional<Duration> maxConnectionDuration() {
        return Optional.ofNullable(maxConnectionDuration);
    }

    /**
     * How long a client connection that a limit ({@link #maxRequestsPerConnection()}, {@link
     * #maxConnectionDuration()}) closes may keep its requests in progress before it is closed
     * anyway; zero does not wait for them. They are then reset (HTTP/2, HTTP/3) or cut off
     * (HTTP/1), with the {@code DT} response flag. The default is 5 seconds, as Envoy's {@code
     * drain_timeout}.
     *
     * @return the field's value, or empty when this policy leaves it unset
     */
    public Optional<Duration> drainTimeout() {
        return Optional.ofNullable(drainTimeout);
    }

    /**
     * How long a client may take to send a whole request, head and body, from its first byte;
     * zero, the default (Envoy's too), for no limit (Envoy's {@code request_timeout}). A request
     * still incomplete then is answered {@code 408}, counting {@code downstream_rq_timeout}, with
     * the details {@code request_overall_timeout}. Unlike {@link #requestHeadTimeout()}, it
     * applies to every protocol: for HTTP/1 it counts from the head's first byte, and the head's
     * own deadline is the sooner of the two; for HTTP/2 and HTTP/3 it counts from the stream's
     * request head. It bounds the waits for what the client still has to send (a request whose
     * whole body has arrived never times out), and, as in Envoy, it ends once the response
     * starts. Tunnels ({@code CONNECT}, WebSockets) are not under it.
     *
     * @return the field's value, or empty when this policy leaves it unset
     */
    public Optional<Duration> requestTimeout() {
        return Optional.ofNullable(requestTimeout);
    }

    /**
     * How long the client of an HTTP/2 or HTTP/3 stream may leave it without sending data while
     * the proxy waits for more of its request body, separately from its connection (Envoy's
     * {@code stream_idle_timeout}); zero for no limit. Tunnels ({@code CONNECT}, WebSockets, and
     * the session inside an intercepted {@code CONNECT}) are not under it: they keep the
     * connection's idle timeout. Left unset by the presets, so that streams keep the
     * connection's idle timeout ({@link
     * HttpProxyServerBootstrap#withIdleConnectionTimeout(Duration)}), as before; Envoy's default
     * is 5 minutes. A request's filters can choose for it ({@link HttpFilters#streamIdleTimeout()}).
     * A request body that stalls is answered {@code 408} if its response has not started, and
     * its stream reset otherwise; either counts {@code downstream_rq_idle_timeout}, with the
     * response flag {@code SI} and the details {@code stream_idle_timeout}. HTTP/1 ignores it.
     *
     * @return the field's value, or empty when this policy leaves it unset
     */
    public Optional<Duration> streamIdleTimeout() {
        return Optional.ofNullable(streamIdleTimeout);
    }

    /**
     * How long a whole exchange may take, from the request's first byte (over HTTP/2, from its
     * complete head) to the response's last; zero, the default (Envoy's too), for no limit (Envoy's {@code max_stream_duration}). A
     * request's filters can choose for it ({@link HttpFilters#maxStreamDuration()}). Counts {@code
     * downstream_rq_max_duration_reached}.
     *
     * <p>An exchange that takes longer is ended: answered {@code 408} (flag {@code DT}, details
     * {@code max_duration_timeout}) if its response has not started, else reset (an HTTP/1
     * connection closed). Reads of the request body end at the same deadline. A {@code CONNECT}
     * and an upgrade (an HTTP/1 {@code Upgrade}, a WebSocket or CONNECT-UDP flow over HTTP/2 or
     * HTTP/3) are under it until they are answered, then the tunnel is not. So is the request of a
     * SOCKS client, which gets the reply code of a connect timeout, and the connection to the server
     * for a client that is redirected to the proxy, or a {@code tcp://} reverse proxy's: at the
     * limit it is closed.
     *
     * @return the field's value, or empty when this policy leaves it unset
     */
    public Optional<Duration> maxStreamDuration() {
        return Optional.ofNullable(maxStreamDuration);
    }

    /**
     * How many header fields a request head may have; zero for no limit (Envoy's {@code
     * max_headers_count}). HTTP/2 and HTTP/3 pseudo-header fields are not counted. More are
     * answered {@code 431}, counting {@code downstream_rq_too_many_headers}. HTTP/1's value also
     * limits servers' response heads, of any protocol: a response with more fails its exchange
     * ({@code 502}, {@code UPE}). The default is 100, as Envoy's; LittleProxy's preset has no
     * limit.
     *
     * @return the field's value, or empty when this policy leaves it unset
     */
    public Optional<Integer> maxHeadersCount() {
        return Optional.ofNullable(maxHeadersCount);
    }

    /**
     * The largest request head, in KiB, from 1 to 8192, the same for HTTP/1, HTTP/2 and HTTP/3
     * (Envoy's {@code max_request_headers_kb}), each measuring it as it does: HTTP/1 its field
     * lines with their line ends, HTTP/2 and HTTP/3 their header list (names and values plus 32
     * bytes per field). A larger head is answered {@code 431}. When set, it replaces the defaults
     * of the protocols' own limits, and HTTP/2 and HTTP/3 advertise it in their SETTINGS; those
     * limits set explicitly ({@link HttpProxyServerBootstrap#withMaxHeaderSize}, {@link
     * Http2Options#maxHeaderListSize()}, {@link Http3Options#maxFieldSectionSize()}) still win for
     * their protocol. Left unset by the presets, so that those limits keep applying as before;
     * Envoy's default is 60 KiB.
     *
     * @return the field's value, or empty when this policy leaves it unset
     */
    public Optional<Integer> maxRequestHeadersKb() {
        return Optional.ofNullable(maxRequestHeadersKb);
    }

    /**
     * What the proxy does with request headers whose names contain an underscore ({@link
     * HeadersWithUnderscoresAction}); {@link HeadersWithUnderscoresAction#ALLOW} by default, as in
     * Envoy.
     *
     * @return the field's value, or empty when this policy leaves it unset
     */
    public Optional<HeadersWithUnderscoresAction> headersWithUnderscoresAction() {
        return Optional.ofNullable(headersWithUnderscoresAction);
    }

    /**
     * HTTP/1 only: whether an HTTP/1.1 request with both {@code Transfer-Encoding} and {@code
     * Content-Length} is accepted (see {@link HttpProxyServerBootstrap#withAllowChunkedLength}).
     * Set with {@link Http1PolicyBuilder#allowChunkedLength}; a policy for other protocols
     * ignores it.
     *
     * @return the field's value, or empty when this policy leaves it unset
     */
    public Optional<Boolean> allowChunkedLength() {
        return Optional.ofNullable(allowChunkedLength);
    }

    /**
     * This policy with the fields it leaves unset taken from {@code fallback}.
     *
     * @param fallback the policy whose fields fill this one's gaps
     * @return the merged policy
     */
    public ProtocolPolicy orElse(ProtocolPolicy fallback) {
        Objects.requireNonNull(fallback, "fallback");
        Builder merged = new Builder();
        merged.setAll(fallback, true);
        merged.setAll(this, true);
        return merged.build();
    }

    @Override
    public boolean equals(Object o) {
        return o instanceof ProtocolPolicy p
                && Objects.equals(resolveBeforeProxyToServerRequest, p.resolveBeforeProxyToServerRequest)
                && Objects.equals(filterConnectAnswer, p.filterConnectAnswer)
                && Objects.equals(servePlainHttpAfterConnect, p.servePlainHttpAfterConnect)
                && proxyProtocolDestination == p.proxyProtocolDestination
                && Objects.equals(tlsRetryWithoutSni, p.tlsRetryWithoutSni)
                && Objects.equals(requestHeadTimeout, p.requestHeadTimeout)
                && Objects.equals(allowChunkedLength, p.allowChunkedLength)
                && generatedResponses == p.generatedResponses
                && mitmServerHandshake == p.mitmServerHandshake
                && mitmServerHandshakeFromPreset == p.mitmServerHandshakeFromPreset
                && Objects.equals(maxRequestsPerConnection, p.maxRequestsPerConnection)
                && Objects.equals(maxConnectionDuration, p.maxConnectionDuration)
                && Objects.equals(drainTimeout, p.drainTimeout)
                && Objects.equals(requestTimeout, p.requestTimeout)
                && Objects.equals(streamIdleTimeout, p.streamIdleTimeout)
                && Objects.equals(maxStreamDuration, p.maxStreamDuration)
                && Objects.equals(maxHeadersCount, p.maxHeadersCount)
                && Objects.equals(maxRequestHeadersKb, p.maxRequestHeadersKb)
                && headersWithUnderscoresAction == p.headersWithUnderscoresAction;
    }

    @Override
    public int hashCode() {
        return Objects.hash(resolveBeforeProxyToServerRequest, filterConnectAnswer, servePlainHttpAfterConnect,
                proxyProtocolDestination, tlsRetryWithoutSni, requestHeadTimeout, allowChunkedLength, generatedResponses,
                mitmServerHandshake, mitmServerHandshakeFromPreset, maxRequestsPerConnection, maxConnectionDuration,
                drainTimeout, requestTimeout, streamIdleTimeout, maxStreamDuration, maxHeadersCount, maxRequestHeadersKb,
                headersWithUnderscoresAction);
    }

    /**
     * {@return the fields this policy sets, by their configuration names, such as {@code
     * ProtocolPolicy[tls_retry_without_sni=true]}}
     */
    @Override
    public String toString() {
        StringBuilder s = new StringBuilder("ProtocolPolicy[");
        field(s, "resolve_before_proxy_to_server_request", resolveBeforeProxyToServerRequest);
        field(s, "filter_connect_answer", filterConnectAnswer);
        field(s, "serve_plain_http_after_connect", servePlainHttpAfterConnect);
        field(s, "proxy_protocol_destination", proxyProtocolDestination == null ? null
                : proxyProtocolDestination.name().toLowerCase(Locale.ROOT));
        field(s, "tls_retry_without_sni", tlsRetryWithoutSni);
        field(s, "request_head_timeout", requestHeadTimeout == null ? null : requestHeadTimeout.toMillis());
        field(s, "allow_chunked_length", allowChunkedLength);
        field(s, "generated_responses",
                generatedResponses == null ? null : generatedResponses.name().toLowerCase(Locale.ROOT));
        field(s, "mitm_server_handshake",
                mitmServerHandshake == null ? null : mitmServerHandshake.name().toLowerCase(Locale.ROOT));
        field(s, "max_requests_per_connection", maxRequestsPerConnection);
        field(s, "max_connection_duration", millis(maxConnectionDuration));
        field(s, "drain_timeout", millis(drainTimeout));
        field(s, "request_timeout", millis(requestTimeout));
        field(s, "stream_idle_timeout", millis(streamIdleTimeout));
        field(s, "max_stream_duration", millis(maxStreamDuration));
        field(s, "max_headers_count", maxHeadersCount);
        field(s, "max_request_headers_kb", maxRequestHeadersKb);
        field(s, "headers_with_underscores_action", headersWithUnderscoresAction == null ? null
                : headersWithUnderscoresAction.name().toLowerCase(Locale.ROOT));
        if (s.charAt(s.length() - 1) == ',') s.setLength(s.length() - 1);
        return s.append(']').toString();
    }

    private static Long millis(Duration d) {
        return d == null ? null : d.toMillis();
    }

    private static void field(StringBuilder s, String name, Object value) {
        if (value != null) s.append(name).append('=').append(value).append(',');
    }

    /** A configuration token: stripped, lower case, {@code -} read as {@code _}. */
    static String token(String value) {
        return value.strip().toLowerCase(Locale.ROOT).replace('-', '_');
    }

    /**
     * Builds a {@link ProtocolPolicy}. Setters overwrite what an earlier call (or {@link #preset})
     * set; fields never set are left to what applies below the policy.
     */
    public static class Builder {

        Boolean resolveBeforeProxyToServerRequest;
        Boolean filterConnectAnswer;
        Boolean servePlainHttpAfterConnect;
        ProxyProtocolDestination proxyProtocolDestination;
        Boolean tlsRetryWithoutSni;
        Duration requestHeadTimeout;
        Boolean allowChunkedLength;
        GeneratedResponses generatedResponses;
        MitmServerHandshake mitmServerHandshake;
        boolean mitmServerHandshakeFromPreset;
        Integer maxRequestsPerConnection;
        Duration maxConnectionDuration;
        Duration drainTimeout;
        Duration requestTimeout;
        Duration streamIdleTimeout;
        Duration maxStreamDuration;
        Integer maxHeadersCount;
        Integer maxRequestHeadersKb;
        HeadersWithUnderscoresAction headersWithUnderscoresAction;

        Builder() {}

        /**
         * Sets every field that {@code preset} sets (such as {@link ProtocolPolicy#littleProxy()}),
         * overwriting what was set before; setters called after it overwrite it in turn. A
         * builder for other protocols than HTTP/1 leaves the HTTP/1-only fields alone.
         *
         * @param preset the policy whose fields to copy
         * @return this builder
         */
        public Builder preset(ProtocolPolicy preset) {
            setAll(Objects.requireNonNull(preset, "preset"), false);
            return this;
        }

        void setAll(ProtocolPolicy p, boolean http1Fields) {
            if (p.resolveBeforeProxyToServerRequest != null) {
                resolveBeforeProxyToServerRequest = p.resolveBeforeProxyToServerRequest;
            }
            if (p.filterConnectAnswer != null) filterConnectAnswer = p.filterConnectAnswer;
            if (p.servePlainHttpAfterConnect != null) servePlainHttpAfterConnect = p.servePlainHttpAfterConnect;
            if (p.proxyProtocolDestination != null) proxyProtocolDestination = p.proxyProtocolDestination;
            if (p.tlsRetryWithoutSni != null) tlsRetryWithoutSni = p.tlsRetryWithoutSni;
            if (p.requestHeadTimeout != null) requestHeadTimeout = p.requestHeadTimeout;
            if (p.generatedResponses != null) generatedResponses = p.generatedResponses;
            if (p.mitmServerHandshake != null) {
                mitmServerHandshake = p.mitmServerHandshake;
                mitmServerHandshakeFromPreset = p.mitmServerHandshakeFromPreset;
            }
            if (p.maxRequestsPerConnection != null) maxRequestsPerConnection = p.maxRequestsPerConnection;
            if (p.maxConnectionDuration != null) maxConnectionDuration = p.maxConnectionDuration;
            if (p.drainTimeout != null) drainTimeout = p.drainTimeout;
            if (p.requestTimeout != null) requestTimeout = p.requestTimeout;
            if (p.streamIdleTimeout != null) streamIdleTimeout = p.streamIdleTimeout;
            if (p.maxStreamDuration != null) maxStreamDuration = p.maxStreamDuration;
            if (p.maxHeadersCount != null) maxHeadersCount = p.maxHeadersCount;
            if (p.maxRequestHeadersKb != null) maxRequestHeadersKb = p.maxRequestHeadersKb;
            if (p.headersWithUnderscoresAction != null) headersWithUnderscoresAction = p.headersWithUnderscoresAction;
            if (http1Fields && p.allowChunkedLength != null) allowChunkedLength = p.allowChunkedLength;
        }

        /**
         * Sets {@link ProtocolPolicy#resolveBeforeProxyToServerRequest()}.
         *
         * @param resolveFirst whether the server is resolved before {@code proxyToServerRequest}
         * @return this builder
         */
        public Builder resolveBeforeProxyToServerRequest(boolean resolveFirst) {
            resolveBeforeProxyToServerRequest = resolveFirst;
            return this;
        }

        /**
         * Sets {@link ProtocolPolicy#filterConnectAnswer()}.
         *
         * @param filter whether the {@code CONNECT}'s {@code 200} goes through response filters
         * @return this builder
         */
        public Builder filterConnectAnswer(boolean filter) {
            filterConnectAnswer = filter;
            return this;
        }

        /**
         * Sets {@link ProtocolPolicy#servePlainHttpAfterConnect()}.
         *
         * @param serve whether plain HTTP after a {@code CONNECT} is served as HTTP
         * @return this builder
         */
        public Builder servePlainHttpAfterConnect(boolean serve) {
            servePlainHttpAfterConnect = serve;
            return this;
        }

        /**
         * Sets {@link ProtocolPolicy#proxyProtocolDestination()}.
         *
         * @param destination the destination a sent PROXY header names
         * @return this builder
         */
        public Builder proxyProtocolDestination(ProxyProtocolDestination destination) {
            proxyProtocolDestination = Objects.requireNonNull(destination, "destination");
            return this;
        }

        /**
         * Sets {@link ProtocolPolicy#tlsRetryWithoutSni()}.
         *
         * @param retry whether to retry without SNI after an {@code unrecognized_name} alert
         * @return this builder
         */
        public Builder tlsRetryWithoutSni(boolean retry) {
            tlsRetryWithoutSni = retry;
            return this;
        }

        /**
         * Sets {@link ProtocolPolicy#requestHeadTimeout()}.
         *
         * @param timeout the maximum time for an HTTP/1 request head; zero disables the deadline
         * @return this builder
         */
        public Builder requestHeadTimeout(Duration timeout) {
            Objects.requireNonNull(timeout, "requestHeadTimeout");
            if (timeout.isNegative()) throw new IllegalArgumentException("negative request head timeout");
            requestHeadTimeout = timeout;
            return this;
        }

        /**
         * Sets {@link ProtocolPolicy#generatedResponses()}.
         *
         * @param value how {@code proxyToClientResponse} treats generated responses
         * @return this builder
         */
        public Builder generatedResponses(GeneratedResponses value) {
            generatedResponses = Objects.requireNonNull(value, "generatedResponses");
            return this;
        }

        /**
         * Sets {@link ProtocolPolicy#mitmServerHandshake()}.
         *
         * @param value when the server's handshake runs
         * @return this builder
         */
        public Builder mitmServerHandshake(MitmServerHandshake value) {
            mitmServerHandshake = Objects.requireNonNull(value, "mitmServerHandshake");
            mitmServerHandshakeFromPreset = false;
            return this;
        }

        /**
         * Sets {@link ProtocolPolicy#maxRequestsPerConnection()}.
         *
         * @param max the most requests a client connection may carry; zero for no limit
         * @return this builder
         * @throws IllegalArgumentException if it is negative
         */
        public Builder maxRequestsPerConnection(int max) {
            maxRequestsPerConnection = nonNegative("max_requests_per_connection", max);
            return this;
        }

        /**
         * Sets {@link ProtocolPolicy#maxConnectionDuration()}.
         *
         * @param duration the longest a client connection may live; zero for no limit
         * @return this builder
         * @throws IllegalArgumentException if it is negative
         */
        public Builder maxConnectionDuration(Duration duration) {
            maxConnectionDuration = nonNegative("max_connection_duration", duration);
            return this;
        }

        /**
         * Sets {@link ProtocolPolicy#drainTimeout()}.
         *
         * @param timeout how long a connection a limit closes keeps its requests in progress; zero
         *     does not wait for them
         * @return this builder
         * @throws IllegalArgumentException if it is negative
         */
        public Builder drainTimeout(Duration timeout) {
            drainTimeout = nonNegative("drain_timeout", timeout);
            return this;
        }

        /**
         * Sets {@link ProtocolPolicy#requestTimeout()}.
         *
         * @param timeout the longest a whole request may take to arrive; zero for no limit
         * @return this builder
         * @throws IllegalArgumentException if it is negative
         */
        public Builder requestTimeout(Duration timeout) {
            requestTimeout = nonNegative("request_timeout", timeout);
            return this;
        }

        /**
         * Sets {@link ProtocolPolicy#streamIdleTimeout()}.
         *
         * @param timeout the longest an HTTP/2 or HTTP/3 stream may be idle; zero for no limit
         * @return this builder
         * @throws IllegalArgumentException if it is negative
         */
        public Builder streamIdleTimeout(Duration timeout) {
            streamIdleTimeout = nonNegative("stream_idle_timeout", timeout);
            return this;
        }

        /**
         * Sets {@link ProtocolPolicy#maxStreamDuration()}.
         *
         * @param duration the longest a whole exchange may take; zero for no limit
         * @return this builder
         * @throws IllegalArgumentException if it is negative
         */
        public Builder maxStreamDuration(Duration duration) {
            maxStreamDuration = nonNegative("max_stream_duration", duration);
            return this;
        }

        /**
         * Sets {@link ProtocolPolicy#maxHeadersCount()}.
         *
         * @param max the most header fields a request head may have; zero for no limit
         * @return this builder
         * @throws IllegalArgumentException if it is negative
         */
        public Builder maxHeadersCount(int max) {
            maxHeadersCount = nonNegative("max_headers_count", max);
            return this;
        }

        /**
         * Sets {@link ProtocolPolicy#maxRequestHeadersKb()}.
         *
         * @param kib the largest request head in KiB, from 1 to 8192
         * @return this builder
         * @throws IllegalArgumentException if it is out of that range
         */
        public Builder maxRequestHeadersKb(int kib) {
            if (kib < 1 || kib > MAX_REQUEST_HEADERS_KB_LIMIT) {
                throw new IllegalArgumentException("max_request_headers_kb must be from 1 to "
                        + MAX_REQUEST_HEADERS_KB_LIMIT + ": " + kib);
            }
            maxRequestHeadersKb = kib;
            return this;
        }

        /**
         * Sets {@link ProtocolPolicy#headersWithUnderscoresAction()}.
         *
         * @param action what is done with request headers whose names contain an underscore
         * @return this builder
         */
        public Builder headersWithUnderscoresAction(HeadersWithUnderscoresAction action) {
            headersWithUnderscoresAction = Objects.requireNonNull(action, "headersWithUnderscoresAction");
            return this;
        }

        private static int nonNegative(String name, int value) {
            if (value < 0) throw new IllegalArgumentException(name + " must not be negative: " + value);
            return value;
        }

        private static Duration nonNegative(String name, Duration value) {
            Objects.requireNonNull(value, name);
            if (value.isNegative()) throw new IllegalArgumentException(name + " must not be negative: " + value);
            return org.microproxy.impl.Durations.capped(value);
        }

        /** Marks what is set so far as a built-in preset's ({@link ProtocolPolicy#mitmServerHandshakeExplicit()}). */
        Builder asPreset() {
            mitmServerHandshakeFromPreset = true;
            return this;
        }

        /**
         * Sets a field by its configuration name, as the properties file and the command line
         * name them: {@code preset} ({@link ProtocolPolicy#preset(String)}), {@code
         * resolve_before_proxy_to_server_request}, {@code filter_connect_answer}, {@code
         * serve_plain_http_after_connect}, {@code proxy_protocol_destination} ({@code
         * local_address} or {@code server_address}), {@code tls_retry_without_sni} and {@code
         * generated_responses} ({@link GeneratedResponses#parse}), {@code mitm_server_handshake}
         * ({@link MitmServerHandshake#parse}), {@code request_head_timeout} (milliseconds), {@code
         * max_requests_per_connection}, {@code max_connection_duration}, {@code drain_timeout},
         * {@code request_timeout}, {@code stream_idle_timeout} and {@code max_stream_duration}
         * (milliseconds), {@code max_headers_count}, {@code max_request_headers_kb}, {@code
         * headers_with_underscores_action} ({@link HeadersWithUnderscoresAction#parse}), and for
         * HTTP/1 {@code allow_chunked_length}. Booleans are {@code true} or {@code false}.
         *
         * @param name the field's name ({@code -} may stand for {@code _})
         * @param value its value
         * @return this builder
         * @throws IllegalArgumentException for an unknown field (or one of another protocol), or
         *     a value the field does not take
         */
        public Builder set(String name, String value) {
            Objects.requireNonNull(value, "value");
            switch (token(name)) {
                case "preset" -> preset(ProtocolPolicy.preset(value));
                case "resolve_before_proxy_to_server_request" -> resolveBeforeProxyToServerRequest(bool(name, value));
                case "filter_connect_answer" -> filterConnectAnswer(bool(name, value));
                case "serve_plain_http_after_connect" -> servePlainHttpAfterConnect(bool(name, value));
                case "proxy_protocol_destination" -> proxyProtocolDestination(ProxyProtocolDestination.parse(value));
                case "tls_retry_without_sni" -> tlsRetryWithoutSni(bool(name, value));
                case "request_head_timeout" -> requestHeadTimeout(Duration.ofMillis(nonNegativeMillis(name, value)));
                case "generated_responses" -> generatedResponses(GeneratedResponses.parse(value));
                case "mitm_server_handshake" -> mitmServerHandshake(MitmServerHandshake.parse(value));
                case "max_requests_per_connection" -> maxRequestsPerConnection(integer(name, value));
                case "max_connection_duration" -> maxConnectionDuration(Duration.ofMillis(nonNegativeMillis(name, value)));
                case "drain_timeout" -> drainTimeout(Duration.ofMillis(nonNegativeMillis(name, value)));
                case "request_timeout" -> requestTimeout(Duration.ofMillis(nonNegativeMillis(name, value)));
                case "stream_idle_timeout" -> streamIdleTimeout(Duration.ofMillis(nonNegativeMillis(name, value)));
                case "max_stream_duration" -> maxStreamDuration(Duration.ofMillis(nonNegativeMillis(name, value)));
                case "max_headers_count" -> maxHeadersCount(integer(name, value));
                case "max_request_headers_kb" -> maxRequestHeadersKb(integer(name, value));
                case "headers_with_underscores_action" ->
                        headersWithUnderscoresAction(HeadersWithUnderscoresAction.parse(value));
                default -> throw new IllegalArgumentException("unknown protocol policy field: " + name.strip()
                        + (token(name).equals("allow_chunked_length") ? " (HTTP/1 only)" : ""));
            }
            return this;
        }

        static boolean bool(String name, String value) {
            return switch (token(value)) {
                case "true" -> true;
                case "false" -> false;
                default -> throw new IllegalArgumentException(name.strip() + " must be true or false: " + value.strip());
            };
        }

        private static int integer(String name, String value) {
            try {
                return Integer.parseInt(value.strip());
            } catch (NumberFormatException e) {
                throw new IllegalArgumentException(name.strip() + " must be a number: " + value.strip(), e);
            }
        }

        private static long nonNegativeMillis(String name, String value) {
            long millis = Long.parseLong(value.strip());
            if (millis < 0) throw new IllegalArgumentException(name.strip() + " must be non-negative milliseconds");
            return millis;
        }

        /**
         * The policy set so far.
         *
         * @return the policy
         */
        public ProtocolPolicy build() {
            return new ProtocolPolicy(this);
        }
    }

    private static final List<String> NAMES = List.of("preset", "resolve_before_proxy_to_server_request",
            "filter_connect_answer", "serve_plain_http_after_connect", "proxy_protocol_destination",
            "tls_retry_without_sni", "request_head_timeout", "generated_responses", "mitm_server_handshake",
            "max_requests_per_connection", "max_connection_duration", "drain_timeout", "request_timeout",
            "stream_idle_timeout", "max_stream_duration", "max_headers_count", "max_request_headers_kb",
            "headers_with_underscores_action");

    /**
     * The configuration names {@link Builder#set} takes, {@code preset} first; {@link
     * Http1PolicyBuilder#set} takes {@code allow_chunked_length} too.
     *
     * @return the names, in a fixed order
     */
    public static List<String> configurationNames() {
        return NAMES;
    }
}

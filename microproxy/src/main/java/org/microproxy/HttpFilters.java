package org.microproxy;

import java.net.InetSocketAddress;
import java.util.List;
import java.util.function.Supplier;
import org.microproxy.http.HttpObject;
import org.microproxy.http.HttpRequest;
import org.microproxy.http.HttpResponse;
import org.microproxy.http.WebSocketFrame;
import org.microproxy.http.WebSocketMessage;

/**
 * Hooks into the life of a single request/response exchange. One instance is created per request
 * by {@link HttpFiltersSource#filterRequest}; all methods are invoked on the virtual thread that
 * serves the client connection, so implementations may block. A {@code StructuredTaskScope} (a preview
 * in Java) that a method opens has to be closed before the method returns: from Java 25 on, one that is
 * kept for a later call fails with a {@code StructureViolationException}.
 *
 * <p>Unless the {@link HttpFiltersSource} asks for buffering, a message flows through the filter
 * as a head ({@link org.microproxy.http.HttpRequest}/{@link org.microproxy.http.HttpResponse})
 * followed by zero or more {@link org.microproxy.http.HttpContent} pieces and a final {@link
 * org.microproxy.http.LastHttpContent}. With buffering it arrives as a single {@link
 * org.microproxy.http.FullHttpRequest}/{@link org.microproxy.http.FullHttpResponse}.
 *
 * <p>Every method has a no-op default, so implement only what you need. Call order for a typical
 * exchange:
 *
 * <ol>
 *   <li>{@link #clientToProxyRequest}
 *   <li>{@link #proxyToServerRequest}, so a filter can answer or redirect before any DNS lookup
 *       or connection
 *   <li>{@link #proxyToServerResolutionStarted}, unless the request goes through a chained proxy
 *   <li>when a new server connection is needed: {@link #proxyToServerResolutionSucceeded} /
 *       {@link #proxyToServerResolutionFailed} (direct connections only), then {@link
 *       #proxyToServerConnectionStarted}, {@link
 *       #proxyToServerConnectionSSLHandshakeStarted}, {@link #proxyToServerConnectionSucceeded} /
 *       {@link #proxyToServerConnectionFailed}
 *   <li>{@link #proxyToServerRequestSending}, {@link #proxyToServerRequestSent}
 *   <li>{@link #serverToProxyResponseReceiving}, {@link #serverToProxyResponse}, {@link
 *       #serverToProxyResponseReceived} (or {@link #serverToProxyResponseTimedOut})
 *   <li>{@link #proxyToClientResponse}, then {@link #proxyToClientResponseSent} once the response
 *       has been written
 *   <li>{@link #exchangeEnded}, exactly once, however the exchange ended
 * </ol>
 *
 * <p>When the proxy answers a request itself because something failed, {@link
 * #proxyToServerFailure} may supply the answer.
 *
 * <p>With {@link HttpProxyServerBootstrap#withLittleProxyCompatibility()}, the server is resolved
 * before {@link #proxyToServerRequest}, as LittleProxy does (and a name that does not resolve is
 * answered with {@code 502} without calling it); the connection is still made after it.
 */
public interface HttpFilters {

    /**
     * Starts filters made from lambdas, one per hook (see {@link HttpFiltersBuilder}).
     *
     * @return a new builder with default settings
     */
    static HttpFiltersBuilder builder() {
        return new HttpFiltersBuilder();
    }


    /**
     * Asks for this request to be buffered, before {@link #clientToProxyRequest} sees it: return a
     * positive size to receive the head and body as one {@link
     * org.microproxy.http.FullHttpRequest}, or 0 to stream. A body larger than the size is answered
     * with {@code 413}. Not consulted for {@code CONNECT}, or when the source already buffers.
     *
     * @param request the request being handled
     * @return the requested body buffer limit in bytes, or zero to stream
     */
    default int requestBufferSizeInBytes(HttpRequest request) {
        return 0;
    }

    /**
     * Filters requests on their way from the client to the proxy. Return a response to answer the
     * client directly ("short-circuit") without contacting the server; only the return value for
     * the request head is honoured.
     *
     * @param httpObject the request head or body piece
     * @return a short-circuit response, or {@code null} to continue forwarding
     */
    default HttpResponse clientToProxyRequest(HttpObject httpObject) {
        return null;
    }

    /**
     * Filters requests on their way from the proxy to the server, after the proxy has rewritten
     * headers. Return a response to short-circuit; only the return value for the request head is
     * honoured.
     *
     * @param httpObject the request head or body piece
     * @return a short-circuit response, or {@code null} to continue forwarding
     */
    default HttpResponse proxyToServerRequest(HttpObject httpObject) {
        return null;
    }

    /** Called just before the request head is written to the server. */
    default void proxyToServerRequestSending() {}

    /** Called after the complete request, including its body, has been written to the server. */
    default void proxyToServerRequestSent() {}

    /**
     * Filters responses on their way from the server to the proxy. Return the (possibly modified
     * or replaced) object, or {@code null} to abort and disconnect the client. A {@code CONNECT}'s
     * {@code 200 Connection established}, which the proxy makes once the server is connected,
     * comes here too (then to {@link #proxyToClientResponse}), as the server's acceptance: a
     * filter may turn it into a refusal. Not with {@link
     * HttpProxyServerBootstrap#withLittleProxyCompatibility}, as in LittleProxy.
     *
     * @param httpObject the response head or body piece
     * @return the object to forward, or {@code null} to abort the exchange
     */
    default HttpObject serverToProxyResponse(HttpObject httpObject) {
        return httpObject;
    }

    /**
     * Asks for this response to be buffered, after seeing its head: return a positive size to
     * receive the head and body as one {@link org.microproxy.http.FullHttpResponse} in {@link
     * #serverToProxyResponse}, or 0 to stream. Unlike {@link
     * HttpFiltersSource#getMaximumResponseBufferSizeInBytes()}, a body larger than the size is not
     * an error: it is streamed through as usual, unless {@link #refusesResponseOverBuffer} refuses
     * it. Ignored when the source already buffers.
     *
     * @param response the response being handled
     * @return the requested body buffer limit in bytes, or zero to stream
     */
    default int responseBufferSizeInBytes(HttpResponse response) {
        return 0;
    }

    /**
     * Whether a response whose body is larger than {@link #responseBufferSizeInBytes} allows is
     * refused rather than streamed through, for filters that must not let a body pass unseen, such
     * as one that masks data. The client then gets none of it: the request fails as {@link
     * ProxyFailure.BadServerResponse} ({@code 502}), with the details {@code
     * proxy_failure:response_too_large}. A {@code Content-Length} over the size is refused before
     * the body is read. Asked right after {@code responseBufferSizeInBytes} returned a size above
     * zero for the same response, and only then. In a {@link HttpFiltersChain}, whose size is its
     * filters' largest, any filter that gave a size may refuse. Filters that wrap others must pass
     * this method on along with {@code responseBufferSizeInBytes}, or a refusal is lost.
     *
     * @param response the response being handled
     * @return whether to refuse a larger body
     */
    default boolean refusesResponseOverBuffer(HttpResponse response) {
        return false;
    }

    /**
     * Whether a response that this filter asked to buffer may be streamed past it when the proxy has no
     * room for more bodies held whole ({@link HttpProxyServerBootstrap#withMaxHeldBodyBytes}). By
     * default it may not, as a filter that edits or judges bodies would not see it, and the request fails
     * as {@link ProxyFailure.BadServerResponse} ({@code 502}), with the details {@code
     * proxy_failure:held_bodies_full}. In a {@link HttpFiltersChain}, every filter that gave a size
     * has to agree. Asked only then, after {@link #responseBufferSizeInBytes}.
     *
     * @param response the response being handled
     * @return whether to stream it, as one over the filter's own limit
     */
    default boolean streamsResponseWithoutRoom(HttpResponse response) {
        return false;
    }

    /**
     * Called when the server did not respond within the idle timeout. Not called if the client had
     * left before, or the proxy had closed the client's connection.
     */
    default void serverToProxyResponseTimedOut() {}

    /**
     * Called when the proxy is about to answer this request itself because of {@code failure}
     * (the server could not be reached, timed out or answered badly, the request was refused, ...).
     * Return a response to send instead of the proxy's default, or {@code null}. It is framed by
     * the proxy and passes {@link #proxyToClientResponse} like any proxy-made response. Filters
     * are asked before the {@link FailureResponder}; the more specific callbacks ({@link
     * #proxyToServerResolutionFailed}, {@link #proxyToServerConnectionFailed}, {@link
     * #serverToProxyResponseTimedOut}) are still called as well, before this one.
     *
     * <p>Not called when the failure happens after the response has started (the client connection
     * is closed instead), or for requests the proxy could not parse.
     *
     * @param failure the proxy failure to answer
     * @return a replacement failure response, or {@code null} for the default
     */
    default HttpResponse proxyToServerFailure(ProxyFailure failure) {
        return null;
    }

    /** Called when the server begins sending a response. */
    default void serverToProxyResponseReceiving() {}

    /** Called when the server has finished sending a response. */
    default void serverToProxyResponseReceived() {}

    /**
     * Filters responses on their way from the proxy to the client. Return the (possibly
     * modified) object, or {@code null} to abort and disconnect the client.
     *
     * <p>This also sees the responses the proxy answers with itself, its error responses and the
     * short-circuit responses returned from earlier hooks, as the {@link ProtocolPolicy} of the
     * client's protocol says ({@link ProtocolPolicy#generatedResponses()}): by default a
     * replacement is sent; it may be limited to changes in place ({@link
     * GeneratedResponses#IN_PLACE}), or keep them from this hook ({@link GeneratedResponses#SKIP}).
     * {@link FlowContext#responseSource()} says where the response came from. The proxy's {@code
     * 200} to a {@code CONNECT} passes {@link #serverToProxyResponse} and this hook (unless {@link
     * ProtocolPolicy#filterConnectAnswer()} is off); its {@code 407} challenge reaches no filter. To
     * change the proxy's own error pages, use {@link #proxyToServerFailure} or a {@link
     * FailureResponder}.
     *
     * @param httpObject the response head or body piece
     * @return the object to send, or {@code null} to abort the exchange
     */
    default HttpObject proxyToClientResponse(HttpObject httpObject) {
        return httpObject;
    }

    /**
     * Called once the whole response has been written to the client, whoever made it: the server,
     * the proxy, a filter or the cache. {@link FlowContext#timings()} then covers the whole
     * exchange. Not called when the exchange was aborted or failed half-way through the response,
     * or for the {@code 407} challenge sent before filters are created.
     *
     * @param response the response head as it was sent (after every filter)
     * @param source where it came from, as reported to {@link
     *     ActivityTracker#responseSentToClient(FlowContext, HttpResponse, ResponseSource)}
     */
    default void proxyToClientResponseSent(HttpResponse response, ResponseSource source) {}

    /**
     * Called exactly once when this exchange is over, however it ended, so per-exchange resources
     * (a concurrency permit, a span, a temporary file) can be released:
     *
     * <ul>
     *   <li>after {@link #proxyToClientResponseSent} for a response written in full, whoever made
     *       it (the server, the proxy's failure answer, a filter's short-circuit, the cache);
     *   <li>for a {@code CONNECT} that became a byte tunnel, or a request upgraded with {@code 101}
     *       (WebSocket), when the tunnel closes;
     *   <li>for an intercepted {@code CONNECT}, once interception starts: the requests inside the
     *       session are exchanges of their own;
     *   <li>when the exchange was abandoned: the client disconnected, the server failed half-way
     *       through the response, a filter returned {@code null}, a filter or the proxy threw, or
     *       the proxy was stopped.
     * </ul>
     *
     * <p>It runs on the connection's thread before the next request on the connection is read.
     * Exceptions it throws are logged and ignored.
     *
     * @param completed whether the response was written in full ({@link
     *     #proxyToClientResponseSent} was called)
     */
    default void exchangeEnded(boolean completed) {}

    /**
     * Asks where the request goes. Return an address to go there, and not where the server's host
     * name resolves to; an unresolved one is resolved first.
     *
     * <p>It is asked once for each request that goes straight to its server, on an open connection
     * too: that is used only if it goes to the same answer. Requests with other answers get
     * connections of their own, so return the same address for as long as it will do. To look names
     * up in another way, use {@link HttpProxyServerBootstrap#withServerResolver}, which is asked for
     * new connections only. A request that is retried is asked about again.
     *
     * <p>{@code null} for a request in the session of a {@code CONNECT} is that {@code CONNECT}'s
     * answer. It is asked after {@link #proxyToServerRequest}, or before it with {@link
     * ProtocolPolicy#resolveBeforeProxyToServerRequest()}. A request goes to a chosen address over TCP:
     * what a name's server says of HTTP/3 is not said of another. An exception fails the request.
     *
     * <p>{@link #proxyToServerResolutionSucceeded} or {@link #proxyToServerResolutionFailed} follows
     * only if the request makes a connection. An unresolved answer is told from others by its name and
     * port, not by what it resolves to. For a request that a client sends through a proxy of its own
     * inside a session, it is asked where that proxy is; the address of the server behind it is the
     * proxy's to find.
     *
     * <p>As it runs for each request, a hook that counts connections belongs in {@link
     * #proxyToServerConnectionStarted}, and slow work here delays every request.
     *
     * @param resolvingServerHostAndPort the destination host and port being resolved
     * @return the address to connect to, or {@code null} to resolve normally
     */
    default InetSocketAddress proxyToServerResolutionStarted(String resolvingServerHostAndPort) {
        return null;
    }

    /**
     * Called when the upstream host name cannot be resolved.
     *
     * @param hostAndPort the destination host and port, or {@code null} when unavailable
     */
    default void proxyToServerResolutionFailed(String hostAndPort) {}

    /**
     * Called after the upstream host name is resolved.
     *
     * @param serverHostAndPort the requested server host and port
     * @param resolvedRemoteAddress the resolved address to connect to
     */
    default void proxyToServerResolutionSucceeded(
            String serverHostAndPort, InetSocketAddress resolvedRemoteAddress) {}

    /**
     * The connect timeout for this request's connection attempts: to the server, or to each
     * chained proxy tried. {@code null} (the default), zero or a negative duration keeps the
     * server's ({@link HttpProxyServerBootstrap#withConnectTimeout(int)}). Asked when the request
     * needs a new connection, after {@link #proxyToServerRequest}; a request that reuses a
     * connection makes none. It bounds the TCP connect only, not name resolution or TLS handshakes
     * ({@link #proxyToServerTlsHandshakeTimeout()}). In a {@link HttpFiltersChain} the shortest
     * timeout wins.
     *
     * @return the connect timeout override, or {@code null} for the server setting
     */
    default java.time.Duration proxyToServerConnectTimeout() {
        return null;
    }

    /**
     * The TLS handshake timeout for this request's upstream handshakes: with the server when the
     * proxy speaks TLS to it (an intercepted {@code CONNECT}, an absolute {@code https://} URL,
     * HTTP/2 to the server), and with each TLS chained proxy tried ({@code https://} and {@code
     * h2://} ones), including the server's handshake inside a tunnel through one. {@code null} (the
     * default), zero or a negative duration keeps the server's ({@link
     * HttpProxyServerBootstrap#withTlsHandshakeTimeout}); a request cannot turn the limit off.
     * Asked when the request needs a new connection, after {@link #proxyToServerRequest}; a
     * request that reuses a connection makes no handshake. A handshake that runs out of time fails
     * the attempt with {@link ProxyFailure.TlsFailed} (a {@link java.net.SocketTimeoutException}
     * cause, response flag {@code UF}), and the next chained proxy, if any, is tried, as after other
     * failures. In a {@link HttpFiltersChain} the shortest timeout wins.
     *
     * <p>Upstream HTTP/3 (QUIC) handshakes keep {@link Http3Options#upstreamHandshakeTimeout()}:
     * their connections are shared by every client, and one that is not made in time does not fail
     * the request but sends it over TCP, whose TLS handshake this timeout then bounds.
     *
     * @return the TLS handshake timeout override, or {@code null} for the server setting
     */
    default java.time.Duration proxyToServerTlsHandshakeTimeout() {
        return null;
    }

    /**
     * The backoff between this request's connection attempts when a chained proxy (or the direct
     * fallback) fails and the next route the {@link ChainedProxyManager} offered is tried, instead
     * of the server's ({@link HttpProxyServerBootstrap#withChainedProxyRetryBackoff(RetryBackoff)}).
     * {@code null} (the default) keeps the server's; {@link RetryBackoff#none()} tries the next
     * route at once. Asked when an attempt has failed and another route remains, so a request that
     * connects on its first attempt never asks. The server's limits apply to it too: no wait before
     * the first attempt or after the last, the policy's budget of waiting in all (by default at
     * most 30 seconds or the connect timeout; see {@link RetryBackoff#withBudget} and {@link
     * RetryBackoff#unbudgeted()}), and a client that leaves ends the wait. In a {@link HttpFiltersChain} the first filter
     * that returns a backoff wins.
     *
     * @return the retry backoff override, or {@code null} for the server setting
     */
    default RetryBackoff chainedProxyRetryBackoff() {
        return null;
    }

    /**
     * The longest this exchange may take, from the request's first byte to the response's last,
     * instead of what the {@link ProtocolPolicy} of the client's protocol says ({@link
     * ProtocolPolicy#maxStreamDuration()}), as Envoy's per-route {@code max_stream_duration}.
     * {@code null} (the default) keeps the policy's; {@link java.time.Duration#ZERO} turns the
     * limit off for this exchange. A {@code CONNECT} or an upgrade is under it until it is answered,
     * its tunnel is not. In a {@link HttpFiltersChain} the first filter that returns a
     * duration wins. The proxy asks once the filters are made; the limit still counts from the
     * request's start.
     *
     * @return the exchange's duration limit, or {@code null} for the policy's
     */
    default java.time.Duration maxStreamDuration() {
        return null;
    }

    /**
     * The longest the client of this exchange's HTTP/2 or HTTP/3 stream may leave it without
     * sending while its request body is read (not a tunnel's), instead of what the {@link
     * ProtocolPolicy} of the client's protocol says ({@link ProtocolPolicy#streamIdleTimeout()}),
     * as Envoy's per-route {@code idle_timeout}. It is asked once the filters are made, and
     * applies to the reads from then on. {@code null} (the default) keeps the policy's; {@link
     * java.time.Duration#ZERO} turns the limit off for this stream. HTTP/1 exchanges ignore it. In
     * a {@link HttpFiltersChain} the first filter that returns a timeout wins.
     *
     * @return the stream's idle timeout, or {@code null} for the policy's
     */
    default java.time.Duration streamIdleTimeout() {
        return null;
    }

    /**
     * The {@link RetryPolicy retry policy} for this exchange, instead of the server's ({@link
     * HttpProxyServerBootstrap#withRetryPolicy}), as Envoy's per-route {@code retry_policy}: it
     * replaces the server's whole, except that a policy without a {@link RetryPolicy#budget()
     * budget} keeps the server policy's budget. {@code null} (the default) keeps the server's; a
     * policy that names no condition retries nothing. The safety rules hold whatever the policy:
     * idempotent methods unless it opts in, replayable bodies only, nothing once the response has
     * reached the client. The proxy asks once, before {@link #clientToProxyRequest}, so the choice
     * can depend on the request the filters were made for, not on what they change in it. In a
     * {@link HttpFiltersChain} the first filter that returns a policy wins.
     *
     * @return the exchange's retry policy, or {@code null} for the server's
     */
    default RetryPolicy retryPolicy() {
        return null;
    }

    /**
     * When the proxy runs its TLS handshake with the server for this {@code CONNECT}, which it
     * intercepts, instead of what the {@link ProtocolPolicy} of the client's protocol says ({@link
     * ProtocolPolicy#mitmServerHandshake()}): {@link MitmServerHandshake#DEFERRED} after
     * answering it and reading the client's ClientHello, {@link MitmServerHandshake#EAGER} before
     * answering it. {@code null} (the default) keeps the policy's. Asked once the proxy has
     * decided to intercept the {@code CONNECT}, after proxy authentication, {@link
     * #clientToProxyRequest} and {@link #proxyToServerAllowMitm()}, so the choice can depend on the
     * authenticated user ({@link FlowContext#getClientDetails()}) or anything the request says. In
     * a {@link HttpFiltersChain} the first filter that returns a choice wins.
     *
     * @return when the server's handshake runs, or {@code null} for the policy's choice
     */
    default MitmServerHandshake proxyToServerMitmHandshake() {
        return null;
    }

    /**
     * Called before an upstream TCP connection attempt starts.
     */
    default void proxyToServerConnectionStarted() {}

    /**
     * Called before the upstream TLS handshake starts.
     */
    default void proxyToServerConnectionSSLHandshakeStarted() {}

    /**
     * Called when an upstream connection attempt fails, also when that is nobody's fault: the client
     * has left, or the proxy stops.
     */
    default void proxyToServerConnectionFailed() {}

    /**
     * Called once the connection to the server (or chained proxy) is ready for traffic. Only the request that a new
     * connection is made for is told of it: others, of other clients too, may use the connection after it without this
     * call. So this is no place to refuse a server to some requests: {@link #proxyToServerRequest} is, which sees each
     * of them.
     *
     * <p>If this throws, or another of the hooks that are called while a connection is made ({@link
     * #proxyToServerResolutionStarted}, {@link #proxyToServerResolutionSucceeded}, {@link
     * #proxyToServerConnectionStarted}, {@link #proxyToServerConnectionSSLHandshakeStarted}), the request goes nowhere,
     * and the connection is closed before anybody uses it. No other address, chained proxy or protocol is tried.
     *
     * @param serverContext the server connection context
     */
    default void proxyToServerConnectionSucceeded(FullFlowContext serverContext) {}

    /**
     * Whether this CONNECT request may be intercepted when a {@link MitmManager} is configured.
     * Return false to tunnel the bytes untouched instead. If this throws, the {@code CONNECT} is
     * refused with {@code 500}, as nobody has decided.
     *
     * @return whether this CONNECT may be intercepted
     */
    default boolean proxyToServerAllowMitm() {
        return true;
    }

    /**
     * Whether this CONNECT (or transparent TLS connection) may be intercepted, now that the
     * client's TLS {@code ClientHello} is known: return false to tunnel the bytes untouched, so the
     * client sees the real server's certificate. Called once the client has sent its {@code
     * ClientHello}, after {@link #proxyToServerAllowMitm()}, the host rules ({@link
     * HttpProxyServerBootstrap#withIgnoreHosts}, {@link HttpProxyServerBootstrap#withAllowHosts})
     * and {@link MitmManager#shouldIntercept} have allowed interception; not called for clients
     * that do not speak TLS. True by default. If this throws, the connection is closed, as nobody has
     * decided.
     *
     * @param clientHello the client's ClientHello, with its server name (SNI) and ALPN protocols
     * @return whether the connection may be intercepted
     */
    default boolean proxyToServerAllowMitm(ClientHello clientHello) {
        return true;
    }

    /**
     * For a CONNECT that is being intercepted but whose server cannot be reached: return true to
     * intercept it anyway, with a certificate made from the requested host name alone, so these
     * filters can answer the requests inside the session (from a cache, for example). Those
     * requests fail as usual if they do need the server.
     *
     * @return whether interception may proceed without an upstream connection
     */
    default boolean proxyToServerAllowOfflineMitm() {
        return false;
    }

    /**
     * Extra address and CIDR blocks this exchange may reach beyond what the proxy's {@link
     * DestinationPolicy} allows: supplied by the embedding application (such as a list it keeps
     * for the caller), never parsed from a request.
     *
     * <p>An allowance can only open what {@link DestinationPolicy.Builder#allow(String...)} could
     * open, and never opens instance metadata or link-local ranges, loopback, unspecified ranges,
     * the proxy's own listener/admin addresses, or anything on the policy's denylist. The
     * embedded-IPv4 rule applies: an IPv4 block allows the IPv6 forms that embed its addresses, and
     * an IPv6 block never allows an address that embeds an IPv4 one. Upstream connections opened
     * under an allowance are never reused by an exchange without the same allowance, and the {@linkplain
     * org.microproxy.cache.HttpCache HTTP cache} stores no response fetched under one.
     *
     * <p>Nothing else limits how wide an allowance is: {@code 0.0.0.0/0} opens every other internal
     * IPv4 range, and lets a {@code CONNECT} name any other IPv4 address. Check entries that others
     * can edit before returning them, and list what must never be reached with {@link
     * DestinationPolicy.Builder#deny(String...)}, which an allowance does not override.
     *
     * <p>Asked once per exchange, after {@link #clientToProxyRequest}. In an {@link
     * HttpFiltersChain} the members' allowances are combined (their union).
     *
     * @return the extra CIDR blocks for this exchange, or {@link DestinationPolicy.Allowance#NONE}
     *     (or {@code null}) for none
     */
    default DestinationPolicy.Allowance destinationAllowance() {
        return DestinationPolicy.Allowance.NONE;
    }

    /**
     * The TLS identity of this request's connection to {@code serverHostAndPort}: the server name
     * sent as SNI and the host the server's certificate is verified against, when they are not the
     * request's host, e.g. for a route that dials an IP address or an internal load balancer
     * ({@link #proxyToServerResolutionStarted}, a resolver, a chained proxy) while the service
     * presents a certificate for its public name. {@code null} (the default) keeps both derived
     * from the request's host. The address dialled is not affected, nor is the TLS with a chained
     * proxy itself ({@link ChainedProxy#requiresEncryption()}).
     *
     * <p>Asked for requests that reach the server over TLS (intercepted sessions, TLS origination,
     * a reverse proxy's {@code https://} upstream) before a server connection is chosen, and for an
     * intercepted {@code CONNECT} before the proxy's handshake with its target. A connection made
     * with one identity serves only requests with the same identity: it is never reused, pooled
     * or coalesced (RFC 9113 section 9.1.1) for another, and a request with an identity does not
     * go over HTTP/3. The certificate is still validated with the MITM manager's trust; only the
     * names change. In a {@link HttpFiltersChain} the first member that returns an identity wins.
     *
     * @param serverHostAndPort the server's {@code host:port}
     * @return the identity, or {@code null} for the default
     */
    default TlsServerIdentity proxyToServerTlsIdentity(String serverHostAndPort) {
        return null;
    }

    /**
     * Called for every WebSocket frame relayed after this request was upgraded ({@code 101
     * Switching Protocols} with {@code Upgrade: websocket}), including inside intercepted TLS
     * sessions. Frames are observed, not modified: they are forwarded unchanged after this returns, or
     * throws, which is logged.
     * The two directions are relayed on separate virtual threads, so this may be called
     * concurrently for client and server frames.
     *
     * <p>Frames are only parsed when the filters class overrides one of the two {@code
     * webSocketFrameReceived} methods; otherwise upgraded connections are relayed as raw bytes.
     *
     * <p>Frames whose payload exceeds {@link
     * HttpProxyServerBootstrap#withMaxWebSocketFrameBufferSize(int)} are streamed through and
     * reported with {@link WebSocketFrame#isTruncated()} set.
     *
     * <p>The default implementation delegates to the LittleProxy-compatible {@link
     * #webSocketFrameReceived(Supplier, boolean)}.
     *
     * @param fromClient true for client-to-server frames
     *
     * @param frame the WebSocket frame
     */
    default void webSocketFrameReceived(WebSocketFrame frame, boolean fromClient) {
        webSocketFrameReceived(frame::rawBytes, fromClient);
    }

    /**
     * LittleProxy-compatible form of {@link #webSocketFrameReceived(WebSocketFrame, boolean)}:
     * supplies the raw frame bytes as on the wire (header and still-masked payload).
     *
     * @param frameBytes the supplier of raw frame bytes, including the header and masked payload
     * @param fromClient whether the frame came from the client
     */
    default void webSocketFrameReceived(Supplier<byte[]> frameBytes, boolean fromClient) {}

    /**
     * Rewrites or drops a WebSocket frame on an upgraded connection, after {@link
     * #webSocketFrameReceived(WebSocketFrame, boolean)} has seen it. Return {@code frame} to
     * forward it unchanged, another frame ({@link WebSocketFrame#withText(String)}, {@link
     * WebSocketFrame#text(String)}, ...) to send instead, or {@code null} to drop it. The proxy
     * masks frames it sends towards the server.
     *
     * <ul>
     *   <li>Frames are rewritten one at a time; a message split across continuation frames is seen
     *       piece by piece. {@link #filterWebSocketMessage} sees whole messages.
     *   <li>When a filters class overrides this method, payloads compressed with permessage-deflate
     *       (RFC 7692) arrive inflated, with RSV1 clear, and the proxy compresses what it forwards
     *       again. The proxy keeps only permessage-deflate offers in the upgrade request's {@code
     *       Sec-WebSocket-Extensions}, since it could not read frames of other extensions.
     *   <li>A frame larger than {@link HttpProxyServerBootstrap#withMaxWebSocketFrameBufferSize(int)}
     *       fails the connection with status 1009, unless {@link #takesTruncatedWebSocketFrames()}. It
     *       then arrives {@linkplain WebSocketFrame#isTruncated() truncated}, its payload {@code null}:
     *       returning it streams it through, {@code null} discards it, and a replacement frame is sent in
     *       its place.
     *       Compressed frames, and frames of a message that {@link #filterWebSocketMessage} will
     *       see, are buffered up to {@link HttpProxyServerBootstrap#withMaxWebSocketMessageSize(int)}
     *       instead.
     *   <li>Like the observer, this is called concurrently for client and server frames.
     *   <li>If it throws, nothing is forwarded, and both peers get a close frame with status 1011
     *       ({@link HttpProxyServerBootstrap#withHookFailureModeAllow}).
     * </ul>
     *
     * @param fromClient true for client-to-server frames
     *
     * @param frame the WebSocket frame
     * @return the frame to forward, or {@code null} to drop it
     */
    default WebSocketFrame filterWebSocketFrame(WebSocketFrame frame, boolean fromClient) {
        return frame;
    }

    /**
     * Whether {@link #filterWebSocketFrame} is to see frames larger than {@link
     * HttpProxyServerBootstrap#withMaxWebSocketFrameBufferSize(int)}, which arrive {@linkplain
     * WebSocketFrame#isTruncated() truncated}: without their payload. By default (false) such a frame
     * ends the connection with status 1009 (message too big), as a filter that looks for something in the
     * payload would otherwise let it pass unread. Return true only from a filter that asks {@code
     * isTruncated()} and decides without the payload.
     *
     * @return whether to give the filter frames without their payload
     */
    default boolean takesTruncatedWebSocketFrames() {
        return false;
    }

    /**
     * Rewrites or drops a whole WebSocket message on an upgraded connection. A text or binary
     * message split across continuation frames arrives joined, and inflated when the connection
     * uses permessage-deflate (RFC 7692). Return {@code message} to forward it unchanged, another
     * message ({@link WebSocketMessage#withText(String)}, {@link WebSocketMessage#text(String,
     * boolean)}, ...) to send instead, or {@code null} to drop it.
     *
     * <ul>
     *   <li>Messages are only joined when a filters class overrides this method or {@link
     *       #filterWebSocketMessages}; otherwise frames are relayed one at a time.
     *   <li>With {@link #filterWebSocketFrame} as well, the frame hook sees each frame first, and
     *       this hook sees the message joined from what the frame hook returned. Control frames
     *       (ping, pong, close) that arrive between a message's frames reach the frame hook and are
     *       forwarded at once, without waiting for the message.
     *   <li>A message returned unchanged keeps the fragmentation it arrived with; any other message
     *       is sent as a single frame (masked towards the server, compressed when the sender's
     *       message was).
     *   <li>A message larger than {@link HttpProxyServerBootstrap#withMaxWebSocketMessageSize(int)},
     *       joined or inflated, fails the connection: both peers get a close frame with status
     *       1009 (message too big).
     *   <li>Like the frame hooks, this is called concurrently for client and server messages.
     *   <li>If it throws, nothing is forwarded, and both peers get a close frame with status 1011
     *       ({@link HttpProxyServerBootstrap#withHookFailureModeAllow}).
     * </ul>
     *
     * @param message the whole message
     * @param fromClient true for client-to-server messages
     * @return the message to forward, or {@code null} to drop it
     */
    default WebSocketMessage filterWebSocketMessage(WebSocketMessage message, boolean fromClient) {
        return message;
    }

    /**
     * The messages to send in place of {@code message}, in order. Each goes towards the server
     * when its {@link WebSocketMessage#fromClient()} is true and towards the client otherwise, so
     * a filter can answer a message itself ({@code message.withFromClient(!fromClient)}) or send
     * extra ones either way. An empty list drops the message.
     *
     * <p>The default returns what {@link #filterWebSocketMessage} returns, if anything; override
     * this one instead to send several messages.
     *
     * @param message the whole message
     * @param fromClient true for client-to-server messages
     * @return the messages to send
     */
    default List<WebSocketMessage> filterWebSocketMessages(WebSocketMessage message, boolean fromClient) {
        WebSocketMessage out = filterWebSocketMessage(message, fromClient);
        return out == null ? List.of() : List.of(out);
    }
}

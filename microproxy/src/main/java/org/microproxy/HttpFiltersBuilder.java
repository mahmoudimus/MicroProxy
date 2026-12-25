package org.microproxy;

import java.net.InetSocketAddress;
import java.time.Duration;
import java.util.Objects;
import java.util.function.BiFunction;
import java.util.function.BooleanSupplier;
import java.util.function.Consumer;
import java.util.function.Function;
import java.util.function.Predicate;
import java.util.function.UnaryOperator;
import org.microproxy.extras.HttpLogger;
import org.microproxy.http.HttpContent;
import org.microproxy.http.HttpObject;
import org.microproxy.http.HttpRequest;
import org.microproxy.http.HttpResponse;
import org.microproxy.http.WebSocketFrame;
import org.microproxy.http.WebSocketMessage;

/**
 * Builds {@link HttpFilters} from lambdas, one per hook, instead of a class that overrides the
 * hooks it needs:
 *
 * <pre>{@code
 * HttpFilters filters = HttpFilters.builder()
 *         .onRequest(req -> req.uri().endsWith("/blocked") ? forbidden() : null)
 *         .onResponse(res -> { res.headers().set("X-Proxy", "micro"); return res; })
 *         .onWebSocketFrame((frame, fromClient) -> frame.isPing() ? null : frame)
 *         .onWebSocketMessage((msg, fromClient) -> msg.isText() ? msg.withText(msg.text().trim()) : msg)
 *         .build();
 * MicroProxy.bootstrap().withFiltersSource((request, ctx) -> filters).start();
 * }</pre>
 *
 * <p>Registering the same hook twice runs both, in order: the first short-circuit response wins,
 * and transformations feed into each other ({@code null} aborts, as in {@link HttpFiltersChain}).
 *
 * <p>Bodies, WebSocket frames and messages are only parsed into pieces when a body, frame or message hook was
 * registered ({@link Built#sees}); otherwise they are relayed by the proxy's fast path, just as for
 * a filters class that does not override those hooks. The built filters keep no state of their
 * own, so one instance can serve every request if the lambdas allow it.
 */
public final class HttpFiltersBuilder {

    /** The streams a built filter inspects piece by piece. */
    public enum Body {
        /** Request body pieces ({@link #onRequestBody}). */
        REQUEST,
        /** Response body pieces ({@link #onResponseBody}). */
        RESPONSE,
        /** WebSocket frames, rewritten ({@link #onWebSocketFrame}). */
        WEBSOCKET_FRAMES,
        /** Whole WebSocket messages, joined from their frames and rewritten ({@link #onWebSocketMessage}). */
        WEBSOCKET_MESSAGES,
        /**
         * WebSocket frames, only watched ({@link HttpFilters#webSocketFrameReceived(WebSocketFrame,
         * boolean)}), such as an {@link HttpLogger} logging frames; the upgrade is left alone.
         */
        OBSERVED_WEBSOCKET_FRAMES
    }

    private Function<HttpRequest, HttpResponse> onRequest;
    private Consumer<HttpContent> onRequestBody;
    private Function<HttpRequest, HttpResponse> beforeSending;
    private UnaryOperator<HttpResponse> onResponse;
    private UnaryOperator<HttpContent> onResponseBody;
    private UnaryOperator<HttpResponse> beforeResponding;
    private Function<ProxyFailure, HttpResponse> onFailure;
    private BiFunction<WebSocketFrame, Boolean, WebSocketFrame> onWebSocketFrame;
    private BiFunction<WebSocketMessage, Boolean, WebSocketMessage> onWebSocketMessage;
    private Function<String, InetSocketAddress> resolver;
    private BooleanSupplier allowMitm;
    private Predicate<? super ClientHello> allowMitmFor;
    private Function<String, TlsServerIdentity> tlsIdentity;
    private DestinationPolicy.Allowance destinationAllowance;
    private int requestBuffer;
    private int responseBuffer;
    private HttpLogger logger;
    private Duration connectTimeout;
    private Duration tlsHandshakeTimeout;
    private RetryBackoff retryBackoff;
    private MitmServerHandshake mitmServerHandshake;
    private Duration maxStreamDuration;
    private Duration streamIdleTimeout;
    private RetryPolicy retryPolicy;

    HttpFiltersBuilder() {}

    /**
     * The request head as the client sent it ({@code clientToProxyRequest}); a whole {@link
     * org.microproxy.http.FullHttpRequest} when buffered ({@link #bufferRequests}). Return a
     * response to answer without contacting the server, or {@code null} to continue.
     *
     * @param hook the callback for this filter stage
     * @return this builder
     */
    public HttpFiltersBuilder onRequest(Function<HttpRequest, HttpResponse> hook) {
        onRequest = firstAnswer(onRequest, hook);
        return this;
    }

    /**
     * Each piece of a streamed request body, ending with a {@code LastHttpContent}.
     *
     * @param hook the callback for this filter stage
     * @return this builder
     */
    public HttpFiltersBuilder onRequestBody(Consumer<HttpContent> hook) {
        onRequestBody = onRequestBody == null ? hook : onRequestBody.andThen(hook);
        return this;
    }

    /**
     * The request head just before it goes to the server ({@code proxyToServerRequest}), with the
     * proxy's own header changes applied. Return a response to answer instead, or {@code null}.
     *
     * @param hook the callback for this filter stage
     * @return this builder
     */
    public HttpFiltersBuilder beforeSending(Function<HttpRequest, HttpResponse> hook) {
        beforeSending = firstAnswer(beforeSending, hook);
        return this;
    }

    /**
     * The response head from the server ({@code serverToProxyResponse}); a whole {@link
     * org.microproxy.http.FullHttpResponse} when buffered ({@link #bufferResponses}). Return it
     * (changed or not), a replacement, or {@code null} to abort the exchange.
     *
     * @param hook the callback for this filter stage
     * @return this builder
     */
    public HttpFiltersBuilder onResponse(UnaryOperator<HttpResponse> hook) {
        onResponse = chain(onResponse, hook);
        return this;
    }

    /**
     * Each piece of a streamed response body: return it, a replacement, or {@code null} to abort.
     *
     * @param hook the callback for this filter stage
     * @return this builder
     */
    public HttpFiltersBuilder onResponseBody(UnaryOperator<HttpContent> hook) {
        onResponseBody = chain(onResponseBody, hook);
        return this;
    }

    /**
     * The response head just before it goes to the client ({@code proxyToClientResponse}).
     *
     * @param hook the callback for this filter stage
     * @return this builder
     */
    public HttpFiltersBuilder beforeResponding(UnaryOperator<HttpResponse> hook) {
        beforeResponding = chain(beforeResponding, hook);
        return this;
    }

    /**
     * The proxy's own answer when the request fails ({@code proxyToServerFailure}): return a
     * response to send instead of the default, or {@code null}.
     *
     * @param hook the callback for this filter stage
     * @return this builder
     */
    public HttpFiltersBuilder onFailure(Function<ProxyFailure, HttpResponse> hook) {
        onFailure = firstAnswer(onFailure, hook);
        return this;
    }

    /**
     * Each WebSocket frame, with whether it came from the client: return it, a replacement, or
     * {@code null} to drop it (see {@link HttpFilters#filterWebSocketFrame}).
     *
     * @param hook the callback for this filter stage
     * @return this builder
     */
    public HttpFiltersBuilder onWebSocketFrame(BiFunction<WebSocketFrame, Boolean, WebSocketFrame> hook) {
        BiFunction<WebSocketFrame, Boolean, WebSocketFrame> previous = onWebSocketFrame;
        onWebSocketFrame = previous == null ? hook : (frame, fromClient) -> {
            WebSocketFrame f = previous.apply(frame, fromClient);
            return f == null ? null : hook.apply(f, fromClient);
        };
        return this;
    }

    /**
     * Each whole WebSocket message, joined from its frames (and inflated), with whether it came
     * from the client: return it, a replacement, or {@code null} to drop it (see {@link
     * HttpFilters#filterWebSocketMessage}). With {@link #onWebSocketFrame} as well, frames go
     * through that hook first.
     *
     * @param hook the callback for this filter stage
     * @return this builder
     */
    public HttpFiltersBuilder onWebSocketMessage(BiFunction<WebSocketMessage, Boolean, WebSocketMessage> hook) {
        Objects.requireNonNull(hook);
        BiFunction<WebSocketMessage, Boolean, WebSocketMessage> previous = onWebSocketMessage;
        onWebSocketMessage = previous == null ? hook : (message, fromClient) -> {
            WebSocketMessage m = previous.apply(message, fromClient);
            return m == null ? null : hook.apply(m, fromClient);
        };
        return this;
    }

    /**
     * Chooses the server address for {@code host:port}, for each request ({@link
     * HttpFilters#proxyToServerResolutionStarted}); {@code null} resolves as usual.
     *
     * @param resolver the function selecting a destination address
     * @return this builder
     */
    public HttpFiltersBuilder resolveWith(Function<String, InetSocketAddress> resolver) {
        this.resolver = Objects.requireNonNull(resolver);
        return this;
    }

    /**
     * Whether CONNECT requests may be intercepted (default true when MITM is configured).
     *
     * @param allow the supplier deciding whether interception is allowed
     * @return this builder
     */
    public HttpFiltersBuilder allowMitm(BooleanSupplier allow) {
        this.allowMitm = Objects.requireNonNull(allow);
        return this;
    }

    /**
     * Whether a TLS connection may be intercepted, decided from the client's {@code ClientHello}
     * (its server name and ALPN protocols); see {@link HttpFilters#proxyToServerAllowMitm(ClientHello)}.
     * Default: yes.
     *
     * @param allow the predicate deciding from the ClientHello whether interception is allowed
     * @return this builder
     */
    public HttpFiltersBuilder allowMitmFor(Predicate<? super ClientHello> allow) {
        this.allowMitmFor = Objects.requireNonNull(allow);
        return this;
    }

    /**
     * The TLS identity (server name and verification host) of these requests' connections to
     * servers, by the server's {@code host:port}; see {@link HttpFilters#proxyToServerTlsIdentity}.
     * Return null for the default.
     *
     * @param identity the function choosing the identity for a server's {@code host:port}
     * @return this builder
     */
    public HttpFiltersBuilder tlsIdentity(Function<String, TlsServerIdentity> identity) {
        this.tlsIdentity = Objects.requireNonNull(identity);
        return this;
    }

    /**
     * Extra address and CIDR blocks these exchanges may reach beyond the proxy's {@link
     * DestinationPolicy}; see {@link HttpFilters#destinationAllowance()}. Calling this more than
     * once adds to the allowance.
     *
     * @param allowance the extra CIDR blocks
     * @return this builder
     */
    public HttpFiltersBuilder destinationAllowance(DestinationPolicy.Allowance allowance) {
        Objects.requireNonNull(allowance, "allowance");
        this.destinationAllowance = this.destinationAllowance == null ? allowance
                : this.destinationAllowance.plus(allowance);
        return this;
    }

    /**
     * Extra address and CIDR blocks these exchanges may reach beyond the proxy's {@link
     * DestinationPolicy}; shorthand for {@link #destinationAllowance(DestinationPolicy.Allowance)}
     * with {@link DestinationPolicy.Allowance#of(String...)}.
     *
     * @param cidrs addresses or CIDR blocks in standard text form
     * @return this builder
     * @throws IllegalArgumentException if any entry is not an address or a CIDR block, or is an
     *     IPv6 form of an IPv4 address
     */
    public HttpFiltersBuilder destinationAllowance(String... cidrs) {
        return destinationAllowance(DestinationPolicy.Allowance.of(cidrs));
    }

    /**
     * The connect timeout for these requests' new connections, instead of the server's (see
     * {@link HttpFilters#proxyToServerConnectTimeout()}).
     *
     * @param timeout the outbound connection timeout override
     * @return this builder
     */
    public HttpFiltersBuilder connectTimeout(Duration timeout) {
        if (timeout == null || !timeout.isPositive()) throw new IllegalArgumentException("must be positive: " + timeout);
        this.connectTimeout = timeout;
        return this;
    }

    /**
     * The upstream TLS handshake timeout for these requests' new connections, instead of the
     * server's (see {@link HttpFilters#proxyToServerTlsHandshakeTimeout()}).
     *
     * @param timeout the TLS handshake timeout override, positive
     * @return this builder
     */
    public HttpFiltersBuilder tlsHandshakeTimeout(Duration timeout) {
        if (timeout == null || !timeout.isPositive()) throw new IllegalArgumentException("must be positive: " + timeout);
        this.tlsHandshakeTimeout = timeout;
        return this;
    }

    /**
     * The backoff between these requests' attempts at the routes the {@link ChainedProxyManager}
     * offered, instead of the server's (see {@link HttpFilters#chainedProxyRetryBackoff()}); {@link
     * RetryBackoff#none()} retries at once.
     *
     * @param backoff the retry backoff override
     * @return this builder
     */
    public HttpFiltersBuilder retryBackoff(RetryBackoff backoff) {
        this.retryBackoff = Objects.requireNonNull(backoff);
        return this;
    }

    /**
     * When the proxy runs its TLS handshake with the server for these requests' intercepted
     * {@code CONNECT}s, instead of the protocol policy's choice (see {@link
     * HttpFilters#proxyToServerMitmHandshake()}).
     *
     * @param handshake when the server's handshake runs
     * @return this builder
     */
    public HttpFiltersBuilder mitmServerHandshake(MitmServerHandshake handshake) {
        this.mitmServerHandshake = Objects.requireNonNull(handshake);
        return this;
    }

    /**
     * The longest these exchanges may take, instead of the protocol policy's (see {@link
     * HttpFilters#maxStreamDuration()}); zero turns the limit off for them.
     *
     * @param duration the exchanges' duration limit, not negative
     * @return this builder
     * @throws IllegalArgumentException if it is null or negative
     */
    public HttpFiltersBuilder maxStreamDuration(Duration duration) {
        if (duration == null || duration.isNegative()) throw new IllegalArgumentException("must not be negative: " + duration);
        this.maxStreamDuration = duration;
        return this;
    }

    /**
     * The longest these exchanges' HTTP/2 or HTTP/3 streams may be idle, instead of the protocol
     * policy's (see {@link HttpFilters#streamIdleTimeout()}); zero turns the limit off for them.
     *
     * @param timeout the streams' idle timeout, not negative
     * @return this builder
     * @throws IllegalArgumentException if it is null or negative
     */
    public HttpFiltersBuilder streamIdleTimeout(Duration timeout) {
        if (timeout == null || timeout.isNegative()) throw new IllegalArgumentException("must not be negative: " + timeout);
        this.streamIdleTimeout = timeout;
        return this;
    }

    /**
     * The retry policy for these requests, instead of the server's (see {@link
     * HttpFilters#retryPolicy()}).
     *
     * @param policy the requests' retry policy; one that names no condition retries nothing
     * @return this builder
     */
    public HttpFiltersBuilder retryPolicy(RetryPolicy policy) {
        this.retryPolicy = Objects.requireNonNull(policy);
        return this;
    }

    /**
     * Buffer request bodies up to {@code maxBytes}, so {@link #onRequest} gets the whole request.
     *
     * @param maxBytes the maximum number of body bytes
     * @return this builder
     */
    public HttpFiltersBuilder bufferRequests(int maxBytes) {
        this.requestBuffer = positive(maxBytes);
        return this;
    }

    /**
     * Buffer response bodies up to {@code maxBytes}, so {@link #onResponse} gets the whole response.
     *
     * @param maxBytes the maximum number of body bytes
     * @return this builder
     */
    public HttpFiltersBuilder bufferResponses(int maxBytes) {
        this.responseBuffer = positive(maxBytes);
        return this;
    }

    /**
     * Logs each exchange with {@code logger}, around these hooks: requests as the client sent them
     * (before {@link #onRequest}) and as forwarded (after {@link #beforeSending}), responses as the
     * server sent them (before {@link #onResponse}) and as delivered (after {@link
     * #beforeResponding}). Bodies are only parsed when the logger's level needs them.
     *
     * <p>The logger keeps state per exchange. The proxy gives each exchange its own copy of the
     * built filters for that state, whether they are the source ({@code withFiltersSource(built)},
     * {@code plusFiltersSource(built)}, a member of an {@link HttpFiltersChain}) or are returned
     * from another source, such as {@code withFiltersSource((request, ctx) -> built)}. Wrapped in
     * filters of your own that delegate to them, they run their hooks but log nothing (with one
     * warning).
     *
     * @param logger the exchange logger
     * @return this builder
     */
    public HttpFiltersBuilder log(HttpLogger logger) {
        if (this.logger != null) throw new IllegalStateException("a logger is already set");
        this.logger = Objects.requireNonNull(logger);
        return this;
    }

    /**
     * Creates a filter source combining the configured hooks.
     *
     * @return the combined per-request filter source
     */
    public Built build() {
        return new Built(this);
    }

    private static int positive(int n) {
        if (n <= 0) throw new IllegalArgumentException("buffer size must be positive");
        return n;
    }

    private static <T, R> Function<T, R> firstAnswer(Function<T, R> first, Function<T, R> next) {
        Objects.requireNonNull(next);
        if (first == null) return next;
        return t -> {
            R r = first.apply(t);
            return r != null ? r : next.apply(t);
        };
    }

    private static <T> UnaryOperator<T> chain(UnaryOperator<T> first, UnaryOperator<T> next) {
        Objects.requireNonNull(next);
        if (first == null) return next;
        return t -> {
            T r = first.apply(t);
            return r == null ? null : next.apply(r);
        };
    }

    /**
     * Filters made by {@link HttpFiltersBuilder}. They are also a {@link HttpFiltersSource} that
     * returns them for every request (bound to the exchange when a {@linkplain #log logger} is
     * set), so {@code withFiltersSource(built)} works. When another source returns them, the proxy
     * (and {@link HttpFiltersChain}) binds them the same way, through {@link #filterRequest}.
     */
    public static final class Built implements SelectiveFilters, HttpFiltersSource {
        private static final System.Logger LOG = System.getLogger(Built.class.getName());
        private static volatile boolean warnedUnbound;

        private final Function<HttpRequest, HttpResponse> onRequest;
        private final Consumer<HttpContent> onRequestBody;
        private final Function<HttpRequest, HttpResponse> beforeSending;
        private final UnaryOperator<HttpResponse> onResponse;
        private final UnaryOperator<HttpContent> onResponseBody;
        private final UnaryOperator<HttpResponse> beforeResponding;
        private final Function<ProxyFailure, HttpResponse> onFailure;
        private final BiFunction<WebSocketFrame, Boolean, WebSocketFrame> onWebSocketFrame;
        private final BiFunction<WebSocketMessage, Boolean, WebSocketMessage> onWebSocketMessage;
        private final Function<String, InetSocketAddress> resolver;
        private final BooleanSupplier allowMitm;
        private final Predicate<? super ClientHello> allowMitmFor;
        private final Function<String, TlsServerIdentity> tlsIdentity;
        private final DestinationPolicy.Allowance destinationAllowance;
        private final int requestBuffer;
        private final int responseBuffer;
        private final HttpLogger logger;
        private final Duration connectTimeout;
        private final Duration tlsHandshakeTimeout;
        private final RetryBackoff retryBackoff;
        private final MitmServerHandshake mitmServerHandshake;
        private final Duration maxStreamDuration;
        private final Duration streamIdleTimeout;
        private final RetryPolicy retryPolicy;
        /** The logger's filters for one exchange, once bound by {@link #filterRequest}. */
        private final SelectiveFilters logged;
        /** Whether these filters belong to one exchange (made by {@link #filterRequest}). */
        private final boolean bound;
        /** For exchanges the logger skips: bound, logging nothing, shared as it has no state. */
        private final Built unlogged;

        private Built(HttpFiltersBuilder b) {
            onRequest = b.onRequest;
            onRequestBody = b.onRequestBody;
            beforeSending = b.beforeSending;
            onResponse = b.onResponse;
            onResponseBody = b.onResponseBody;
            beforeResponding = b.beforeResponding;
            onFailure = b.onFailure;
            onWebSocketFrame = b.onWebSocketFrame;
            onWebSocketMessage = b.onWebSocketMessage;
            resolver = b.resolver;
            allowMitm = b.allowMitm;
            allowMitmFor = b.allowMitmFor;
            tlsIdentity = b.tlsIdentity;
            destinationAllowance = b.destinationAllowance;
            requestBuffer = b.requestBuffer;
            responseBuffer = b.responseBuffer;
            logger = b.logger;
            connectTimeout = b.connectTimeout;
            tlsHandshakeTimeout = b.tlsHandshakeTimeout;
            retryBackoff = b.retryBackoff;
            mitmServerHandshake = b.mitmServerHandshake;
            maxStreamDuration = b.maxStreamDuration;
            streamIdleTimeout = b.streamIdleTimeout;
            retryPolicy = b.retryPolicy;
            logged = null;
            bound = false;
            unlogged = logger == null ? this : new Built(this, null);
        }

        /** {@code base}'s hooks, bound to one exchange, which {@code logged} logs (if not null). */
        private Built(Built base, SelectiveFilters logged) {
            onRequest = base.onRequest;
            onRequestBody = base.onRequestBody;
            beforeSending = base.beforeSending;
            onResponse = base.onResponse;
            onResponseBody = base.onResponseBody;
            beforeResponding = base.beforeResponding;
            onFailure = base.onFailure;
            onWebSocketFrame = base.onWebSocketFrame;
            onWebSocketMessage = base.onWebSocketMessage;
            resolver = base.resolver;
            allowMitm = base.allowMitm;
            allowMitmFor = base.allowMitmFor;
            tlsIdentity = base.tlsIdentity;
            destinationAllowance = base.destinationAllowance;
            requestBuffer = base.requestBuffer;
            responseBuffer = base.responseBuffer;
            logger = base.logger;
            connectTimeout = base.connectTimeout;
            tlsHandshakeTimeout = base.tlsHandshakeTimeout;
            retryBackoff = base.retryBackoff;
            mitmServerHandshake = base.mitmServerHandshake;
            maxStreamDuration = base.maxStreamDuration;
            streamIdleTimeout = base.streamIdleTimeout;
            retryPolicy = base.retryPolicy;
            this.logged = logged;
            bound = true;
            unlogged = this;
        }

        /**
         * These filters, for any request. With a {@linkplain HttpFiltersBuilder#log logger}, a copy
         * bound to this exchange (one that logs nothing when the logger skips the request). Filters
         * already bound to an exchange return themselves.
         */
        @Override
        public HttpFilters filterRequest(HttpRequest originalRequest, FlowContext flowContext) {
            if (logger == null || bound) return this;
            SelectiveFilters exchange = logger.filterRequest(originalRequest, flowContext);
            return exchange == null ? unlogged : new Built(this, exchange);
        }

        /**
         * Whether these filters inspect {@code body} piece by piece. The proxy relays anything
         * they don't inspect through its fast path.
         */
        @Override
        public boolean sees(Body body) {
            boolean own = switch (body) {
                case REQUEST -> onRequestBody != null;
                case RESPONSE -> onResponseBody != null;
                case WEBSOCKET_FRAMES -> onWebSocketFrame != null;
                case WEBSOCKET_MESSAGES -> onWebSocketMessage != null;
                case OBSERVED_WEBSOCKET_FRAMES -> false;
            };
            return own || logged != null && logged.sees(body);
        }

        @Override
        public int requestBufferSizeInBytes(HttpRequest request) {
            return requestBuffer;
        }

        @Override
        public int responseBufferSizeInBytes(HttpResponse response) {
            return responseBuffer;
        }

        @Override
        public HttpResponse clientToProxyRequest(HttpObject httpObject) {
            if (logged != null) {
                logged.clientToProxyRequest(httpObject);
            } else if (logger != null && !bound && httpObject instanceof HttpRequest && !warnedUnbound) {
                warnedUnbound = true;
                LOG.log(System.Logger.Level.WARNING, "filters built with log(...) ran without being bound to an"
                        + " exchange, so they log nothing; return them from a filters source as they are,"
                        + " not wrapped in other filters");
            }
            return switch (httpObject) {
                case HttpRequest request -> onRequest == null ? null : onRequest.apply(request);
                case HttpContent piece -> {
                    if (onRequestBody != null) onRequestBody.accept(piece);
                    yield null;
                }
                case HttpResponse response -> null;
            };
        }

        @Override
        public HttpResponse proxyToServerRequest(HttpObject httpObject) {
            HttpResponse answer = httpObject instanceof HttpRequest request && beforeSending != null
                    ? beforeSending.apply(request) : null;
            if (answer == null && logged != null) logged.proxyToServerRequest(httpObject);
            return answer;
        }

        @Override
        public void proxyToServerRequestSending() {
            if (logged != null) logged.proxyToServerRequestSending();
        }

        @Override
        public void proxyToServerRequestSent() {
            if (logged != null) logged.proxyToServerRequestSent();
        }

        @Override
        public HttpObject serverToProxyResponse(HttpObject httpObject) {
            HttpObject o = logged == null ? httpObject : logged.serverToProxyResponse(httpObject);
            return switch (o) {
                case null -> null;
                case HttpResponse response -> onResponse == null ? response : onResponse.apply(response);
                case HttpContent piece -> onResponseBody == null ? piece : onResponseBody.apply(piece);
                case HttpRequest request -> request;
            };
        }

        @Override
        public void serverToProxyResponseTimedOut() {
            if (logged != null) logged.serverToProxyResponseTimedOut();
        }

        @Override
        public void serverToProxyResponseReceiving() {
            if (logged != null) logged.serverToProxyResponseReceiving();
        }

        @Override
        public void serverToProxyResponseReceived() {
            if (logged != null) logged.serverToProxyResponseReceived();
        }

        @Override
        public HttpObject proxyToClientResponse(HttpObject httpObject) {
            HttpObject o = httpObject instanceof HttpResponse response && beforeResponding != null
                    ? beforeResponding.apply(response) : httpObject;
            return logged == null || o == null ? o : logged.proxyToClientResponse(o);
        }

        @Override
        public void proxyToClientResponseSent(HttpResponse response, ResponseSource source) {
            if (logged != null) logged.proxyToClientResponseSent(response, source);
        }

        @Override
        public void exchangeEnded(boolean completed) {
            if (logged != null) logged.exchangeEnded(completed);
        }

        @Override
        public HttpResponse proxyToServerFailure(ProxyFailure failure) {
            return onFailure == null ? null : onFailure.apply(failure);
        }

        @Override
        public void webSocketFrameReceived(WebSocketFrame frame, boolean fromClient) {
            if (logged != null) logged.webSocketFrameReceived(frame, fromClient);
        }

        @Override
        public WebSocketFrame filterWebSocketFrame(WebSocketFrame frame, boolean fromClient) {
            return onWebSocketFrame == null ? frame : onWebSocketFrame.apply(frame, fromClient);
        }

        @Override
        public WebSocketMessage filterWebSocketMessage(WebSocketMessage message, boolean fromClient) {
            return onWebSocketMessage == null ? message : onWebSocketMessage.apply(message, fromClient);
        }

        @Override
        public InetSocketAddress proxyToServerResolutionStarted(String resolvingServerHostAndPort) {
            return resolver == null ? null : resolver.apply(resolvingServerHostAndPort);
        }

        @Override
        public boolean proxyToServerAllowMitm() {
            return allowMitm == null || allowMitm.getAsBoolean();
        }

        @Override
        public boolean proxyToServerAllowMitm(ClientHello clientHello) {
            return allowMitmFor == null || allowMitmFor.test(clientHello);
        }

        @Override
        public DestinationPolicy.Allowance destinationAllowance() {
            return destinationAllowance != null ? destinationAllowance : DestinationPolicy.Allowance.NONE;
        }

        @Override
        public TlsServerIdentity proxyToServerTlsIdentity(String serverHostAndPort) {
            return tlsIdentity == null ? null : tlsIdentity.apply(serverHostAndPort);
        }

        @Override
        public Duration proxyToServerConnectTimeout() {
            return connectTimeout;
        }

        @Override
        public Duration proxyToServerTlsHandshakeTimeout() {
            return tlsHandshakeTimeout;
        }

        @Override
        public RetryBackoff chainedProxyRetryBackoff() {
            return retryBackoff;
        }

        @Override
        public MitmServerHandshake proxyToServerMitmHandshake() {
            return mitmServerHandshake;
        }

        @Override
        public Duration maxStreamDuration() {
            return maxStreamDuration;
        }

        @Override
        public Duration streamIdleTimeout() {
            return streamIdleTimeout;
        }

        @Override
        public RetryPolicy retryPolicy() {
            return retryPolicy;
        }
    }
}

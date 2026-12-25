package org.microproxy.extras;

import java.io.IOException;
import java.lang.System.Logger.Level;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpResponse.BodyHandler;
import java.net.http.HttpResponse.BodySubscriber;
import java.net.http.HttpResponse.BodySubscribers;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionStage;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Flow;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.LongAdder;
import java.util.function.BiPredicate;
import java.util.function.LongSupplier;
import org.microproxy.DestinationPolicy;
import org.microproxy.FlowContext;
import org.microproxy.HttpFilters;
import org.microproxy.HttpFiltersBuilder.Body;
import org.microproxy.HttpFiltersChain;
import org.microproxy.HttpFiltersSource;
import org.microproxy.ResponseFlag;
import org.microproxy.SelectiveFilters;
import org.microproxy.http.DefaultFullHttpResponse;
import org.microproxy.http.FullHttpResponse;
import org.microproxy.http.HttpHeaderNames;
import org.microproxy.http.HttpHeaders;
import org.microproxy.http.HttpMethod;
import org.microproxy.http.HttpObject;
import org.microproxy.http.HttpRequest;
import org.microproxy.http.HttpResponse;
import org.microproxy.http.HttpResponseStatus;
import org.microproxy.http.HttpVersion;
import org.microproxy.http.HttpUtil;
import org.microproxy.impl.ProxyUtils;
import org.microproxy.stats.StatsRegistry;
import org.microproxy.stats.StatsSource;

/**
 * Asks an authorization service whether each request may proceed, as Envoy's {@code ext_authz}
 * filter does: an HTTP one (its {@code http_service}), or, at a {@code grpc} or {@code grpcs} URI, one
 * that speaks Envoy's gRPC protocol (its {@code grpc_service}; see below). The service gets the
 * request's method and path and the headers {@linkplain Builder#allowedRequestHeaders chosen to be
 * sent}, without the body. An HTTP service answers:
 *
 * <ul>
 *   <li>{@code 200}: the request proceeds, with the {@linkplain Builder#allowedUpstreamHeaders
 *       chosen headers} of the answer set on it.
 *   <li>Any other status below {@code 500}: the client gets that answer, its status, headers and
 *       body, with the {@code UAEX} response flag and the details {@code ext_authz_denied}.
 *   <li>No answer within the {@linkplain Builder#timeout timeout}, a connection or protocol
 *       failure, an answer over 1 MiB, or a {@code 5xx} (as in Envoy): the client gets {@code 403}
 *       with {@code UAEX} and {@code ext_authz_error}, unless {@linkplain Builder#failureModeAllow
 *       failure mode allow} lets the request proceed.
 * </ul>
 *
 * <p>A request the check cannot carry, such as one with a control character in a header value
 * sent to the service or in its {@code Host}, is the client's fault, not the service's: it gets
 * {@code 400} with the {@code DPE} response flag and the details {@code ext_authz_invalid_request},
 * whatever the failure mode, without a call to the service and without counting as an error.
 *
 * <pre>{@code
 * ExternalAuthorization authz = ExternalAuthorization.builder()
 *         .service(URI.create("http://authz.internal:9000/check"))
 *         .allowedRequestHeaders("authorization", "cookie")
 *         .allowedUpstreamHeaders("x-user", "x-tenant")
 *         .cacheKeyHeaders("authorization")              // answers depend on this header only
 *         .cacheTtl(Duration.ofSeconds(30))
 *         .build();
 * MicroProxy.bootstrap().plusFiltersSource(authz).start();
 * }</pre>
 *
 * <p>The request to the service: its method is the client's ({@code GET} for a {@code CONNECT},
 * which the JDK's HTTP client cannot send), its path is the service URI's path followed by the
 * client's path and query ({@code /check/orders?id=1} for {@code /orders?id=1}; the service path
 * alone for a {@code CONNECT} or {@code *}), and it has no body. The client's path has its dot
 * segments removed first (RFC 3986 section 5.2.4, also when written {@code %2e} or followed by
 * {@code ;} parameters), so that {@code /../admin} is checked at {@code /check/admin}, never
 * outside the service path; {@code X-Forwarded-Uri} keeps the target as sent. It carries {@code
 * X-Forwarded-Method}, {@code X-Forwarded-Host} (the client's {@code Host}, which the JDK's client
 * cannot set; see below), {@code X-Forwarded-Uri} (the client's request target) and {@code X-Forwarded-For}
 * (the client's address), as Traefik's {@code forwardAuth} and nginx's {@code auth_request} do,
 * then the allowed headers of the client's request. Envoy also sends {@code Authorization} by
 * default; here only the headers named are sent.
 *
 * <p><b>The server.</b> A client can open a session with one server and name another in the {@code Host} of
 * the requests inside it. {@code X-Forwarded-Host} is then the server that the request reaches, as it was
 * for the {@code CONNECT}, with its port, or {@code unknown.invalid} where the proxy cannot tell it. What the
 * client named is in {@code MicroProxy-Requested-Host}, which is not sent otherwise. A gRPC service gets them
 * as {@code host} and as {@code requested_host} in the {@code context_extensions}.
 *
 * <p><b>A gRPC service</b> is called by {@code envoy.service.auth.v3.Authorization/Check}, over HTTP/2 (with
 * prior knowledge for {@code grpc}, over TLS for {@code grpcs}), which needs the {@code http2-codec} module.
 * The settings mean the same; what differs:
 *
 * <ul>
 *   <li>The {@code CheckRequest} has the request's id, method, path and query as the server will get
 *       them, host, scheme, protocol, {@code Content-Length} and allowed headers, the time, the client's
 *       address and the address it connected to.
 *   <li>{@code status} {@code OK} allows the request. Of {@code ok_response}, the {@code headers} that are
 *       {@linkplain Builder#allowedUpstreamHeaders allowed} are set on it, those with {@code append} added
 *       to what the answer itself set before them, and {@code headers_to_remove} are then removed, whether
 *       allowed or not, but for {@code Host} and the headers of one hop and of framing.
 *       Response headers, query parameters and metadata are not applied.
 *   <li>Any other {@code status}, or a {@code denied_response}, is a denial: the client gets its status
 *       ({@code 403} unless it is from 200 to 599), headers and body.
 *   <li>A failure is also an answer whose {@code grpc-status} is not 0 or is missing, one that is malformed
 *       or over 1 MiB, one that says neither {@code status} nor {@code ok_response}, and an {@code
 *       error_response}.
 * </ul>
 *
 * <p>The check runs in {@link HttpFilters#clientToProxyRequest} for the request head, after proxy
 * authentication, on the exchange's virtual thread, which waits for the answer (no longer than
 * the timeout). A {@code CONNECT} is checked like any request, and so are the requests inside an
 * intercepted session. The filter reads request heads only ({@link SelectiveFilters}), so bodies
 * keep the proxy's fast path. Stats: {@code ext_authz.ok}, {@code .denied}, {@code .error}, {@code
 * .failure_mode_allowed}, {@code .cache_hits} and {@code .disabled_by_route} ({@link StatsSource}).
 *
 * <p><b>Turning the check off per route.</b> A filter or script may give an exchange {@link
 * PerRoute#DISABLED} ({@link FlowContext#setFilterConfig}, a script's {@code filter_config}
 * returning {@code "ext_authz": False}), as Envoy's per-route {@code disabled: true}: the request
 * is not checked at all and goes on to the server, as one {@link Builder#when} leaves out does
 * (the upstream-only headers are still removed from it). That is a hole in the authorization, as
 * wide as the condition that opens it: each such exchange is logged at {@code DEBUG} and counted
 * in {@code ext_authz.disabled_by_route}. Nothing else about the check can be changed per route.
 */
public final class ExternalAuthorization implements HttpFiltersSource, StatsSource, AutoCloseable {

    private static final System.Logger LOG = System.getLogger(ExternalAuthorization.class.getName());

    /** The largest answer body kept; a larger one is an error. */
    static final int MAX_BODY = 1 << 20;

    /** Headers the JDK's HTTP client refuses to send, or that describe one hop only. */
    private static final Set<String> NOT_SENT = Set.of("connection", "content-length", "expect", "host", "upgrade",
            "keep-alive", "proxy-connection", "te", "trailer", "transfer-encoding", "proxy-authorization",
            "proxy-authenticate");

    /** Headers of a denial not copied to the client: one hop's, or recomputed. */
    private static final Set<String> NOT_RELAYED = Set.of("connection", "content-length", "keep-alive",
            "proxy-connection", "te", "trailer", "transfer-encoding", "upgrade");

    private final URI service;
    /** Whether the service is a gRPC one. */
    private final boolean grpc;
    private final Duration timeout;
    /** The path to decide by, in a check: {@link HttpUtil#normalizedPath(HttpRequest)}, or not there if there is none. */
    static final String NORMALIZED_PATH = "X-MicroProxy-Normalized-Path";

    private final boolean failureModeAllow;
    private final List<String> allowedRequestHeaders;
    private final List<String> allowedUpstreamHeaders;
    private final List<String> cacheKeyHeaders;
    private final Duration cacheTtl;
    private final int cacheMaxEntries;
    private final BiPredicate<HttpRequest, FlowContext> when;
    private final HttpClient ownClient;
    private final boolean closesClient;
    private final DestinationPolicy destinationPolicy;
    private final Map<List<String>, Cached> cache;
    private final LongSupplier clock;

    private final LongAdder ok = new LongAdder();
    private final LongAdder denied = new LongAdder();
    private final LongAdder error = new LongAdder();
    private final LongAdder failureModeAllowed = new LongAdder();
    private final LongAdder cacheHits = new LongAdder();
    private final LongAdder disabledByRoute = new LongAdder();
    private volatile HttpClient client;
    private volatile GrpcUnaryClient grpcClient;
    /** Guarded by this: no client is made any more. */
    private boolean closed;
    /** Whether it was logged that the service asks for changes the filter does not make. */
    private final AtomicBoolean toldOfIgnored = new AtomicBoolean();

    private ExternalAuthorization(Builder b) {
        service = b.service;
        grpc = isGrpc(service);
        destinationPolicy = b.destinationPolicy;
        timeout = b.timeout;
        failureModeAllow = b.failureModeAllow;
        allowedRequestHeaders = b.allowedRequestHeaders;
        allowedUpstreamHeaders = b.allowedUpstreamHeaders;
        cacheKeyHeaders = b.cacheKeyHeaders;
        cacheTtl = b.cacheTtl;
        cacheMaxEntries = b.cacheMaxEntries;
        when = b.when;
        ownClient = b.httpClient;
        closesClient = b.httpClient == null;
        clock = b.clock;
        int max = cacheMaxEntries;
        cache = cacheTtl.isZero() ? null : new LinkedHashMap<>(16, 0.75f, true) {
            @Override
            protected boolean removeEldestEntry(Map.Entry<List<String>, Cached> eldest) {
                return size() > max;
            }
        };
    }

    private static boolean isGrpc(URI service) {
        String scheme = service.getScheme().toLowerCase(Locale.ROOT);
        return scheme.equals("grpc") || scheme.equals("grpcs");
    }

    /**
     * Starts a builder; {@link Builder#service(URI)} must be set.
     *
     * @return a new builder with the default settings
     */
    public static Builder builder() {
        return new Builder();
    }

    /**
     * A builder with this filter's settings, to change some of them. The new filter shares nothing
     * with this one: it has its own cache, stats and HTTP client (unless one was given).
     *
     * @return a builder with this filter's settings
     */
    public Builder toBuilder() {
        Builder b = new Builder();
        b.service = service;
        b.destinationPolicy = destinationPolicy;
        b.timeout = timeout;
        b.failureModeAllow = failureModeAllow;
        b.allowedRequestHeaders = allowedRequestHeaders;
        b.allowedUpstreamHeaders = allowedUpstreamHeaders;
        b.cacheKeyHeaders = cacheKeyHeaders;
        b.cacheTtl = cacheTtl;
        b.cacheMaxEntries = cacheMaxEntries;
        b.when = when;
        b.httpClient = ownClient;
        b.clock = clock;
        return b;
    }

    /**
     * The first {@code ExternalAuthorization} among {@code filters}, a chain's sources or the
     * source itself.
     *
     * @param filters a filters source, possibly an {@link HttpFiltersChain}, or {@code null}
     * @return the filter, or {@code null} if there is none
     */
    public static ExternalAuthorization find(HttpFiltersSource filters) {
        if (filters instanceof ExternalAuthorization authz) return authz;
        if (filters instanceof HttpFiltersChain chain) {
            for (HttpFiltersSource s : chain.sources()) {
                if (s instanceof ExternalAuthorization authz) return authz;
            }
        }
        return null;
    }

    /**
     * {@code filters} with this filter in it: in place of the {@code ExternalAuthorization}s
     * already there (at the first one's position), or else after the {@link ConcurrencyLimiter}s
     * at the front and before every other filter, so that requests over a concurrency limit never
     * reach the service and other filters do no work for refused requests.
     *
     * @param filters a filters source, possibly an {@link HttpFiltersChain}, or {@code null}
     * @return the filters with this one placed among them
     */
    public HttpFiltersSource placeIn(HttpFiltersSource filters) {
        List<HttpFiltersSource> sources = new ArrayList<>();
        if (filters instanceof HttpFiltersChain chain) {
            sources.addAll(chain.sources());
        } else if (filters != null) {
            sources.add(filters);
        }
        int at = -1;
        for (int i = sources.size() - 1; i >= 0; i--) {
            if (sources.get(i) instanceof ExternalAuthorization) {
                sources.remove(i);
                at = i;
            }
        }
        if (at < 0) {
            at = 0;
            while (at < sources.size() && sources.get(at) instanceof ConcurrencyLimiter) at++;
        }
        sources.add(at, this);
        return HttpFiltersChain.of(sources.toArray(HttpFiltersSource[]::new));
    }

    /** {@return the authorization service's URI} */
    public URI service() {
        return service;
    }

    /** {@return how long a check may take before it counts as an error} */
    public Duration timeout() {
        return timeout;
    }

    /** {@return whether requests proceed when the service fails (fail open)} */
    public boolean failureModeAllow() {
        return failureModeAllow;
    }

    /** {@return the client's request headers sent to the service, lower-cased} */
    public List<String> allowedRequestHeaders() {
        return allowedRequestHeaders;
    }

    /** {@return the headers of a {@code 200} answer set on the request, lower-cased} */
    public List<String> allowedUpstreamHeaders() {
        return allowedUpstreamHeaders;
    }

    /** {@return the request headers answers are cached by, lower-cased; empty without a cache} */
    public List<String> cacheKeyHeaders() {
        return cacheKeyHeaders;
    }

    /** {@return how long a cached answer is used; zero without a cache} */
    public Duration cacheTtl() {
        return cacheTtl;
    }

    /** {@return the most answers cached} */
    public int cacheMaxEntries() {
        return cacheMaxEntries;
    }

    /**
     * The filter's counts since it was built.
     *
     * @param ok requests the service allowed ({@code 200}), cached answers included
     * @param denied requests the service refused, cached answers included
     * @param error checks that failed: timed out, unreachable, a {@code 5xx} or an answer too large
     * @param failureModeAllowed failed checks whose request proceeded through failure mode allow
     * @param cacheHits requests answered from the cache, without a call to the service
     */
    public record Stats(long ok, long denied, long error, long failureModeAllowed, long cacheHits) {}

    /** {@return the counts since this filter was built} */
    public Stats stats() {
        return new Stats(ok.sum(), denied.sum(), error.sum(), failureModeAllowed.sum(), cacheHits.sum());
    }

    /**
     * Registers {@code <prefix>.ok}, {@code <prefix>.denied}, {@code <prefix>.error}, {@code
     * <prefix>.failure_mode_allowed} (Envoy's names) and {@code <prefix>.cache_hits}, counters read
     * when the metrics are shown. A proxy with metrics registers the filter itself, as {@code
     * ext_authz} ({@link StatsSource}).
     *
     * @param registry the registry to add the stats to
     * @param prefix the names' prefix, such as {@code ext_authz}
     */
    @Override
    public void registerStats(StatsRegistry registry, String prefix) {
        registry.counter(prefix + ".ok", "Requests the authorization service allowed", ok::sum);
        registry.counter(prefix + ".denied", "Requests the authorization service denied", denied::sum);
        registry.counter(prefix + ".error", "Authorization checks that failed", error::sum);
        registry.counter(prefix + ".failure_mode_allowed", "Requests let through after a failed check",
                failureModeAllowed::sum);
        registry.counter(prefix + ".cache_hits", "Requests answered from the authorization cache", cacheHits::sum);
        registry.counter(prefix + ".disabled_by_route", "Requests not checked because their per-route config"
                + " turned the check off", disabledByRoute::sum);
    }

    /** {@return the requests not checked because their per-route config turned the check off} */
    public long disabledByRouteCount() {
        return disabledByRoute.sum();
    }

    /** {@return {@code ext_authz}, the prefix a proxy registers the filter's stats under} */
    @Override
    public String statsPrefix() {
        return "ext_authz";
    }

    @Override
    public HttpFilters filterRequest(HttpRequest originalRequest, FlowContext flowContext) {
        return new Exchange(flowContext);
    }

    /** Stops the client this filter made, aborting the checks in progress. */
    @Override
    public void close() {
        GrpcUnaryClient g;
        HttpClient c;
        synchronized (this) {
            closed = true;
            g = grpcClient;
            c = client;
        }
        if (g != null) g.close();
        if (c != null && closesClient) c.shutdownNow();
    }

    // ---------------------------------------------------------------------------------------
    // Checks
    // ---------------------------------------------------------------------------------------

    /**
     * The service's answer.
     *
     * @param allows whether the request may proceed
     * @param status a denial's
     * @param headers those to set on the request if they are allowed upstream, or a denial's
     * @param remove the headers to remove from a request that may proceed
     * @param body a denial's
     */
    record Answer(boolean allows, int status, List<Map.Entry<String, String>> headers, List<String> remove, byte[] body) {}

    private record Cached(Answer answer, long expiresAt) {}

    /** Counts the reloads that ended what was cached. Guarded by {@link #cache}. */
    private long reloads;

    /** What the service answered goes, with what it is answering now: it is asked anew under the settings there are. */
    @Override
    public void reloaded(java.util.function.Predicate<String> sameLogin) {
        if (cache == null) return;
        synchronized (cache) {
            reloads++;
            cache.clear();
        }
    }

    private long reloads() {
        if (cache == null) return 0;
        synchronized (cache) {
            return reloads;
        }
    }

    /**
     * Refuses to call a service at an address of an instance metadata service (link-local, {@code
     * fd00:ec2::/32, 168.63.129.16} and the others {@link DestinationPolicy} lists), as a name or as an IP literal, unless the {@linkplain Builder#destinationPolicy destination policy} allows that
     * block by CIDR. The service is the operator's own configuration, so it needs no allowance for
     * its address otherwise, internal or not (an IP literal is allowed as it is). The JDK's HTTP
     * client connects by itself, so this is checked just before, from the same lookup it makes: a
     * name that answers differently in the moment between is not caught here. The client never
     * follows a redirect ({@code Redirect.NEVER}), so nothing else is connected to. (The gRPC client
     * connects to the very addresses judged here.)
     */
    private void checkServiceAddress(long deadline) throws IOException, TimeoutException, InterruptedException {
        if (!destinationPolicy.permitsAll()) serviceAddresses(deadline);
    }

    /** The JDK's lookup: a native call that nothing cuts short, and that holds the carrier thread of a virtual one. */
    interface NameLookup {
        InetAddress[] addresses(String host) throws IOException;
    }

    /** Replaceable by tests. */
    volatile NameLookup names = InetAddress::getAllByName;
    /** Replaceable by tests. */
    volatile java.util.concurrent.Executor lookups = LOOKUPS;
    /** The lookup of the service's name in progress, which every check waits for; guarded by this. */
    private CompletableFuture<InetAddress[]> lookup;

    /**
     * The addresses of the service's name {@code host}, in the resolver's order, by {@code deadline}: a
     * check stops waiting then, and the lookup goes on for the next.
     */
    private InetAddress[] lookUp(String host, long deadline) throws IOException, TimeoutException, InterruptedException {
        CompletableFuture<InetAddress[]> found;
        synchronized (this) {
            found = lookup;
            if (found == null) {
                CompletableFuture<InetAddress[]> begun = found = lookup = new CompletableFuture<>();
                try {
                    lookups.execute(() -> {
                        InetAddress[] addresses = null;
                        Throwable failure = null;
                        try {
                            addresses = names.addresses(host);
                        } catch (Throwable e) {
                            failure = e;
                        }
                        synchronized (this) {
                            lookup = null;
                        }
                        if (failure == null) begun.complete(addresses);
                        else begun.completeExceptionally(failure);
                    });
                } catch (RuntimeException | OutOfMemoryError e) { // (No thread could be made: the next check tries again.)
                    lookup = null;
                    begun.completeExceptionally(e);
                }
            }
        }
        try {
            return found.get(Math.max(0, deadline - System.nanoTime()), TimeUnit.NANOSECONDS);
        } catch (ExecutionException e) {
            throw e.getCause() instanceof IOException io ? io : new IOException(e.getCause());
        }
    }

    /** Platform threads for {@link #lookUp}, one for each filter at most; gone when idle. */
    private static final java.util.concurrent.Executor LOOKUPS = new java.util.concurrent.ThreadPoolExecutor(0,
            Integer.MAX_VALUE, 5, TimeUnit.SECONDS, new java.util.concurrent.SynchronousQueue<>(),
            Thread.ofPlatform().daemon().inheritInheritableThreadLocals(false).name("microproxy-ext-authz-lookup").factory());

    /** The service's addresses, all of which may be connected to. */
    private List<InetAddress> serviceAddresses(long deadline) throws IOException, TimeoutException, InterruptedException {
        String host = service.getHost();
        if (host.startsWith("[") && host.endsWith("]")) host = host.substring(1, host.length() - 1);
        InetAddress literal = DestinationPolicy.parseLiteral(host);
        // (A literal is the configured address, as written; the one that is a metadata endpoint needs a CIDR too.)
        InetAddress[] addresses = literal != null ? new InetAddress[] {literal} : lookUp(host, deadline);
        if (!destinationPolicy.permitsAll()) {
            for (InetAddress address : addresses) {
                DestinationPolicy.Verdict verdict = destinationPolicy.checkConfigured(address);
                if (verdict.denied()) throw refused(verdict);
            }
        }
        return List.of(addresses);
    }

    /** {@link #serviceAddresses} for a gRPC call, on its own thread: the call ends at its time whatever this does. */
    private List<InetAddress> callAddresses() throws IOException {
        try {
            return serviceAddresses(System.nanoTime() + timeout.toNanos());
        } catch (TimeoutException e) {
            throw new IOException("the name of the authorization service was not looked up in time", e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new java.io.InterruptedIOException("the call's time is up");
        }
    }

    private static IOException refused(DestinationPolicy.Verdict verdict) {
        return new IOException("the authorization service is at a destination the proxy does not connect to ("
                + verdict.reason().code() + "); allow its block with the destination policy");
    }

    private HttpClient client() throws IOException {
        HttpClient c = client;
        if (c != null) return c;
        synchronized (this) {
            if (client == null) {
                if (closed && ownClient == null) throw new IOException("the filter is closed");
                client = ownClient != null ? ownClient : HttpClient.newBuilder()
                        .connectTimeout(timeout)
                        .followRedirects(HttpClient.Redirect.NEVER)
                        .proxy(HttpClient.Builder.NO_PROXY)
                        .build();
            }
            return client;
        }
    }

    private GrpcUnaryClient grpcClient() throws IOException {
        GrpcUnaryClient g = grpcClient;
        if (g != null) return g;
        synchronized (this) {
            if (grpcClient == null) {
                if (closed) throw new IOException("the filter is closed");
                grpcClient = new GrpcUnaryClient(service, this::callAddresses,
                        ownClient == null ? null : ownClient.sslContext(),
                        ownClient == null ? null : ownClient.sslParameters(), clock);
            }
            return grpcClient;
        }
    }

    /**
     * The cache key: the values of the key headers, null for an absent one; null without a cache.
     * The path to decide by is the proxy's own word there too, not a client's; a request without one
     * is not answered from the cache, since the answer would be that to another path.
     */
    private List<String> cacheKey(HttpRequest request, FlowContext flow) {
        if (cache == null) return null;
        String[] values = new String[cacheKeyHeaders.size() + 1];
        // (What is added for one server is not for another.)
        values[cacheKeyHeaders.size()] = server(request, flow);
        for (int i = 0; i < cacheKeyHeaders.size(); i++) {
            if (cacheKeyHeaders.get(i).equalsIgnoreCase(NORMALIZED_PATH)) {
                values[i] = HttpUtil.normalizedPath(request).orElse(null);
                if (values[i] == null) return null;
                continue;
            }
            List<String> all = request.headers().getAll(cacheKeyHeaders.get(i));
            values[i] = all.isEmpty() ? null : String.join("\n", all);
        }
        return Arrays.asList(values);
    }

    /** The scheme and the server that {@code request} goes to, for the cache's key. */
    private static String server(HttpRequest request, FlowContext flow) {
        boolean connect = HttpMethod.CONNECT.equals(request.method());
        String server = ServerCheck.other(request, flow);
        if (server == null && flow != null) server = flow.getServerAuthority(request).orElse(null);
        // (A reverse proxy that picks its server later goes by the Host.)
        if (server == null) server = connect ? request.uri() : authority(request.uri(), request);
        return (connect ? "connect" : Specs.scheme(Specs.url(request, flow))) + "://"
                + (server == null ? "" : org.microproxy.HostNames.ofAuthority(server.strip()));
    }

    private Answer cached(List<String> key) {
        if (key == null) return null;
        synchronized (cache) {
            Cached c = cache.get(key);
            if (c == null) return null;
            if (clock.getAsLong() - c.expiresAt >= 0) {
                cache.remove(key);
                return null;
            }
            return c.answer;
        }
    }

    /** @param asked the {@link #reloads} as the service was asked */
    private void remember(List<String> key, Answer answer, long asked) {
        if (key == null) return;
        long expiresAt = clock.getAsLong() + cacheTtl.toNanos();
        synchronized (cache) {
            if (asked == reloads) cache.put(key, new Cached(answer, expiresAt));
        }
    }

    /** Sends {@code check} to the service; throws on any failure, a {@code 5xx} included. */
    Answer ask(java.net.http.HttpRequest check) throws IOException, InterruptedException, TimeoutException {
        // (The lookup of its name and the call have the timeout together.)
        long deadline = System.nanoTime() + timeout.toNanos();
        checkServiceAddress(deadline);
        CompletableFuture<java.net.http.HttpResponse<byte[]>> pending = client().sendAsync(check, BODY);
        java.net.http.HttpResponse<byte[]> response;
        try {
            response = pending.get(Math.max(0, deadline - System.nanoTime()), TimeUnit.NANOSECONDS);
        } catch (TimeoutException | InterruptedException e) {
            pending.cancel(true);
            throw e;
        } catch (ExecutionException e) {
            Throwable cause = e.getCause();
            if (cause instanceof IOException io) throw io;
            throw new IOException(cause);
        }
        int status = response.statusCode();
        if (status >= 500) throw new IOException("the authorization service answered " + status);
        List<Map.Entry<String, String>> headers = new ArrayList<>();
        response.headers().map().forEach((name, values) -> {
            if (name.startsWith(":")) return;
            for (String v : values) headers.add(Map.entry(name, v));
        });
        return new Answer(status == 200, status, List.copyOf(headers), List.of(), response.body());
    }

    /** Asks the gRPC service about {@code request}; throws on any failure. */
    Answer askGrpc(HttpRequest request, FlowContext flow) throws IOException, InterruptedException, TimeoutException {
        byte[] check = CheckMessages.request(checkAttributes(request, flow));
        return answer(CheckMessages.response(grpcClient().call(CheckMessages.PATH, check, MAX_BODY, timeout)));
    }

    /** What a gRPC service is told of {@code request}. */
    private CheckMessages.Request checkAttributes(HttpRequest request, FlowContext flow) {
        String target = request.uri();
        boolean connect = HttpMethod.CONNECT.equals(request.method());
        String path = connect ? "" : pathAndQuery(target);
        Map<String, String> headers = new LinkedHashMap<>();
        for (String name : allowedRequestHeaders) {
            List<String> values = request.headers().getAll(name);
            if (!values.isEmpty()) headers.put(name, String.join(name.equals("cookie") ? "; " : ",", values));
        }
        headers.remove(NORMALIZED_PATH.toLowerCase(Locale.ROOT));
        HttpUtil.normalizedPath(request).ifPresent(p -> headers.put(NORMALIZED_PATH.toLowerCase(Locale.ROOT), p));
        String id = flow.trace().requestId();
        String named = connect ? target : authority(target, request);
        String other = ServerCheck.other(request, flow);
        return new CheckMessages.Request(id != null ? id : UUID.randomUUID().toString(), request.method().name(),
                path != null ? path : target, other != null ? other : named, other == null ? null : requestedHost(request),
                connect ? "" : Specs.scheme(Specs.url(request, flow)), flow.getHttpVersion().text(), bodySize(request, flow),
                headers, Instant.now(), flow.getClientAddress(), flow.getLocalAddress());
    }

    /** The length of the request's body as its head has it; -1 when it does not say. */
    private static long bodySize(HttpRequest request, FlowContext flow) {
        String length = request.headers().get(HttpHeaderNames.CONTENT_LENGTH);
        if (length == null) {
            return request.headers().contains(HttpHeaderNames.TRANSFER_ENCODING)
                    || flow.getHttpVersion().majorVersion() > 1 ? -1 : 0;
        }
        try {
            return Long.parseLong(length.strip());
        } catch (NumberFormatException e) {
            return -1;
        }
    }

    /**
     * What {@code r} says, as an answer. Whatever can be read as a denial is one, so that what is wrong with
     * the rest of it does not make it a failure, which {@linkplain Builder#failureModeAllow failure mode
     * allow} would let through.
     */
    private Answer answer(CheckMessages.Response r) throws IOException {
        if (r.kind == 5) throw new IOException("the authorization service answered with an error_response");
        if (r.code != 0 || r.kind == 2) {
            boolean denied = r.kind == 2;
            int status = denied && r.httpStatus >= 200 && r.httpStatus <= 599 ? (int) r.httpStatus : 403;
            List<Map.Entry<String, String>> headers = new ArrayList<>();
            for (CheckMessages.Header h : r.headers) {
                if (denied && isHeader(h.name(), h.value())) headers.add(Map.entry(h.name(), h.value().strip()));
            }
            // (A 204 or 304 is sent without its body anyway.)
            return new Answer(false, status, List.copyOf(headers), List.of(), status == 205 ? new byte[0] : r.body);
        }
        if (!r.hasStatus && r.kind == 0) throw new IOException("an authorization answer without a status");
        List<Map.Entry<String, String>> headers = new ArrayList<>();
        boolean ignored = r.unsupported;
        for (CheckMessages.Header h : r.headers) {
            String name = h.name().toLowerCase(Locale.ROOT);
            if (!allowedUpstreamHeaders.contains(name)) {
                ignored = true;
                continue;
            }
            if (!isHeader(name, h.value())) throw new IOException("an invalid value for the header " + name);
            if (!h.append()) headers.removeIf(e -> e.getKey().equals(name));
            headers.add(Map.entry(name, h.value().strip()));
        }
        if (ignored && toldOfIgnored.compareAndSet(false, true)) {
            LOG.log(Level.WARNING, "the authorization service asks for changes ext_authz does not make: request headers"
                    + " that are not among the allowed upstream headers, response headers or query parameters");
        }
        return new Answer(true, 200, List.copyOf(headers), List.copyOf(r.remove), new byte[0]);
    }

    /** Whether {@code name} is a token and {@code value} has no control characters. */
    private static boolean isHeader(String name, String value) {
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c < ' ' && c != '\t' || c == 0x7f) return false;
        }
        try {
            new HttpHeaders().add(name, value);
            return true;
        } catch (IllegalArgumentException e) {
            return false;
        }
    }

    /**
     * The request sent to the service for the client's {@code request}.
     *
     * @throws IllegalArgumentException if a value taken from the client's request (a header sent
     *     to the service, its {@code Host}, method or target) cannot be sent, as the JDK's HTTP
     *     client refuses control characters and characters above {@code U+00FF} in header values
     */
    java.net.http.HttpRequest checkRequest(HttpRequest request, FlowContext flow) {
        String method = request.method().name();
        String target = request.uri();
        boolean connect = HttpMethod.CONNECT.equals(request.method());
        String pathAndQuery = connect ? null : pathAndQuery(target);
        if (pathAndQuery != null) pathAndQuery = removeDotSegments(pathAndQuery);
        String base = service.getRawPath() == null ? "" : service.getRawPath();
        String path;
        if (pathAndQuery == null) {
            path = base.isEmpty() ? "/" : base;
        } else {
            path = (base.endsWith("/") ? base.substring(0, base.length() - 1) : base) + pathAndQuery;
        }
        URI uri = URI.create(service.getScheme() + "://" + service.getRawAuthority() + encode(path));
        java.net.http.HttpRequest.Builder b = java.net.http.HttpRequest.newBuilder(uri)
                .timeout(timeout)
                .method(connect ? "GET" : method, java.net.http.HttpRequest.BodyPublishers.noBody());
        if ("http".equalsIgnoreCase(service.getScheme())) b.version(HttpClient.Version.HTTP_1_1);
        for (String name : allowedRequestHeaders) {
            // (Its own word on the path, which the service would believe, is not sent.)
            if (name.equalsIgnoreCase(NORMALIZED_PATH)) continue;
            for (String value : request.headers().getAll(name)) b.header(name, value);
        }
        HttpUtil.normalizedPath(request).ifPresent(p -> b.setHeader(NORMALIZED_PATH, p));
        b.setHeader("X-Forwarded-Method", method);
        String host = connect ? target : authority(target, request);
        String other = ServerCheck.other(request, flow);
        if (other != null) {
            b.setHeader("X-Forwarded-Host", other);
            b.setHeader("MicroProxy-Requested-Host", requestedHost(request));
        } else if (host != null && !host.isEmpty()) {
            b.setHeader("X-Forwarded-Host", host);
        }
        // (A name in the target is what the client calls the server, as its Host is.)
        b.setHeader("X-Forwarded-Uri", other == null ? target : connect ? other : pathAndQuery == null ? target : pathAndQuery(target));
        InetSocketAddress client = flow != null ? flow.getClientAddress() : null;
        if (client != null) {
            b.setHeader("X-Forwarded-For", client.getAddress() != null
                    ? client.getAddress().getHostAddress() : client.getHostString());
        }
        return b.build();
    }

    /**
     * What the client calls the server that {@code request} goes to: its {@code Host} and, if that is another, the
     * name in its target.
     */
    private static String requestedHost(HttpRequest request) {
        String target = request.uri();
        String inTarget = HttpMethod.CONNECT.equals(request.method()) ? target
                : target.startsWith("/") ? null : authority(target, request);
        List<String> names = new ArrayList<>(request.headers().getAll(HttpHeaderNames.HOST));
        if (inTarget != null && !inTarget.isEmpty() && names.stream().noneMatch(inTarget::equalsIgnoreCase)) names.add(inTarget);
        return String.join(", ", names);
    }

    /** The path and query of a request target, or null for one without a path ({@code *}). */
    static String pathAndQuery(String target) {
        if (target.startsWith("/")) return stripFragment(target);
        int scheme = target.indexOf("://");
        if (scheme > 0) {
            int slash = target.indexOf('/', scheme + 3);
            int query = target.indexOf('?', scheme + 3);
            if (slash < 0 || (query >= 0 && query < slash)) {
                return "/" + (query >= 0 ? stripFragment(target.substring(query)) : "");
            }
            return stripFragment(target.substring(slash));
        }
        return null;
    }

    private static String stripFragment(String s) {
        int hash = s.indexOf('#');
        return hash >= 0 ? s.substring(0, hash) : s;
    }

    /**
     * {@code pathAndQuery} (starting with {@code /}) with the dot segments of its path removed as
     * RFC 3986 section 5.2.4 does, counting {@code %2e} as a dot and ignoring a segment's {@code ;}
     * parameters, as servlet containers do. The query is kept as it is.
     */
    static String removeDotSegments(String pathAndQuery) {
        int q = pathAndQuery.indexOf('?');
        String path = q >= 0 ? pathAndQuery.substring(0, q) : pathAndQuery;
        if (path.indexOf('.') < 0 && !path.contains("%2e") && !path.contains("%2E")) return pathAndQuery;
        String[] segments = path.split("/", -1);
        ArrayDeque<String> out = new ArrayDeque<>();
        boolean endsInDirectory = false;
        for (int i = 1; i < segments.length; i++) {
            String dots = dotSegment(segments[i]);
            if (dots == null) {
                out.addLast(segments[i]);
                endsInDirectory = false;
            } else {
                if (dots.equals("..") && !out.isEmpty()) out.removeLast();
                endsInDirectory = true;
            }
        }
        StringBuilder sb = new StringBuilder(pathAndQuery.length());
        for (String s : out) sb.append('/').append(s);
        if (endsInDirectory || sb.isEmpty()) sb.append('/');
        return q >= 0 ? sb.append(pathAndQuery, q, pathAndQuery.length()).toString() : sb.toString();
    }

    /** {@code "."} or {@code ".."} if {@code segment} is a dot segment, else null. */
    private static String dotSegment(String segment) {
        int semicolon = segment.indexOf(';');
        String name = (semicolon >= 0 ? segment.substring(0, semicolon) : segment)
                .replace("%2e", ".").replace("%2E", ".");
        return name.equals(".") || name.equals("..") ? name : null;
    }

    /** The authority the client asked for: an absolute URI's, else the {@code Host} header. */
    static String authority(String target, HttpRequest request) {
        int scheme = target.indexOf("://");
        if (scheme > 0 && !target.startsWith("/")) {
            int start = scheme + 3;
            int end = start;
            while (end < target.length() && "/?#".indexOf(target.charAt(end)) < 0) end++;
            String authority = target.substring(start, end);
            int at = authority.lastIndexOf('@');
            return at >= 0 ? authority.substring(at + 1) : authority;
        }
        return request.headers().get(HttpHeaderNames.HOST);
    }

    /** {@code path} with every character a URI may not hold there percent-encoded. */
    static String encode(String path) {
        StringBuilder sb = null;
        byte[] bytes = path.getBytes(StandardCharsets.UTF_8);
        for (int i = 0; i < bytes.length; i++) {
            int c = bytes[i] & 0xff;
            boolean keep = c < 0x80 && (Character.isLetterOrDigit(c) || "-._~!$&'()*+,;=:@/?".indexOf(c) >= 0
                    || (c == '%' && i + 2 < bytes.length && hex(bytes[i + 1]) && hex(bytes[i + 2])));
            if (keep && sb == null) continue;
            if (sb == null) sb = new StringBuilder(new String(bytes, 0, i, StandardCharsets.US_ASCII));
            if (keep) {
                sb.append((char) c);
            } else {
                sb.append('%').append(Character.toUpperCase(Character.forDigit(c >> 4, 16)))
                        .append(Character.toUpperCase(Character.forDigit(c & 0xf, 16)));
            }
        }
        return sb == null ? path : sb.toString();
    }

    private static boolean hex(byte b) {
        return Character.digit(b, 16) >= 0 && b < 0x80;
    }

    /** Keeps the body of answers other than {@code 200}, up to {@link #MAX_BODY} bytes. */
    private static final BodyHandler<byte[]> BODY = info -> info.statusCode() == 200
            ? BodySubscribers.replacing(new byte[0]) : new LimitedBody();

    /** Collects a body, failing once it exceeds {@link #MAX_BODY}. */
    private static final class LimitedBody implements BodySubscriber<byte[]> {
        private final CompletableFuture<byte[]> result = new CompletableFuture<>();
        private final List<ByteBuffer> parts = new ArrayList<>();
        private Flow.Subscription subscription;
        private int size;

        @Override
        public CompletionStage<byte[]> getBody() {
            return result;
        }

        @Override
        public void onSubscribe(Flow.Subscription subscription) {
            this.subscription = subscription;
            subscription.request(Long.MAX_VALUE);
        }

        @Override
        public void onNext(List<ByteBuffer> items) {
            if (result.isDone()) return;
            for (ByteBuffer b : items) {
                size += b.remaining();
                if (size > MAX_BODY) {
                    subscription.cancel();
                    result.completeExceptionally(new IOException("authorization answer over " + MAX_BODY + " bytes"));
                    return;
                }
                parts.add(b);
            }
        }

        @Override
        public void onError(Throwable throwable) {
            result.completeExceptionally(throwable);
        }

        @Override
        public void onComplete() {
            byte[] all = new byte[size];
            int at = 0;
            for (ByteBuffer b : parts) {
                int n = b.remaining();
                b.get(all, at, n);
                at += n;
            }
            result.complete(all);
        }
    }

    /** The client's answer for a denial. */
    private static HttpResponse denial(Answer answer) {
        FullHttpResponse response = new DefaultFullHttpResponse(HttpVersion.HTTP_1_1,
                HttpResponseStatus.valueOf(answer.status()), answer.body());
        for (Map.Entry<String, String> h : answer.headers()) {
            if (!NOT_RELAYED.contains(h.getKey().toLowerCase(Locale.ROOT))) {
                response.headers().add(h.getKey(), h.getValue());
            }
        }
        int status = answer.status();
        if (status != 204 && status != 304 && status >= 200) {
            response.headers().set(HttpHeaderNames.CONTENT_LENGTH, answer.body().length);
        }
        return response;
    }

    private static HttpResponse forbidden() {
        FullHttpResponse response = new DefaultFullHttpResponse(HttpVersion.HTTP_1_1, HttpResponseStatus.FORBIDDEN,
                "Forbidden\n");
        response.headers().set(HttpHeaderNames.CONTENT_TYPE, "text/plain; charset=utf-8");
        response.headers().set(HttpHeaderNames.CONTENT_LENGTH, response.content().length);
        return response;
    }

    private static HttpResponse badRequest() {
        FullHttpResponse response = new DefaultFullHttpResponse(HttpVersion.HTTP_1_1,
                HttpResponseStatus.BAD_REQUEST, "Bad Request\n");
        response.headers().set(HttpHeaderNames.CONTENT_TYPE, "text/plain; charset=utf-8");
        response.headers().set(HttpHeaderNames.CONTENT_LENGTH, response.content().length);
        return response;
    }

    /** Removes the client's copies of the upstream headers, which only the service may set. */
    private void removeUpstreamHeaders(HttpRequest request) {
        for (String name : allowedUpstreamHeaders) request.headers().remove(name);
    }

    /** Applies an answer to the request: null to let it proceed, else the client's response. */
    private HttpResponse apply(Answer answer, HttpRequest request, FlowContext flow) {
        if (answer.allows()) {
            ok.increment();
            removeUpstreamHeaders(request);
            for (String name : allowedUpstreamHeaders) {
                List<String> values = new ArrayList<>();
                for (Map.Entry<String, String> h : answer.headers()) {
                    if (h.getKey().equalsIgnoreCase(name)) values.add(h.getValue());
                }
                if (!values.isEmpty()) request.headers().set(name, values);
            }
            for (String name : answer.remove()) {
                // (Without its Host or its framing it would be another request, or none.)
                if (!NOT_SENT.contains(name.toLowerCase(Locale.ROOT))) request.headers().remove(name);
            }
            return null;
        }
        denied.increment();
        flow.addResponseFlag(ResponseFlag.UNAUTHORIZED_EXTERNAL_SERVICE);
        flow.setResponseCodeDetails("ext_authz_denied");
        return denial(answer);
    }

    /** The filter's hooks for one exchange. */
    private final class Exchange implements SelectiveFilters {
        private final FlowContext flow;
        private boolean checked;

        Exchange(FlowContext flow) {
            this.flow = flow;
        }

        @Override
        public boolean sees(Body stream) {
            return false;
        }

        @Override
        public HttpResponse clientToProxyRequest(HttpObject httpObject) {
            if (!(httpObject instanceof HttpRequest request) || checked) return null;
            checked = true;
            if (flow != null && flow.filterConfig(PerRoute.class).orElse(null) == PerRoute.DISABLED) {
                disabledByRoute.increment();
                if (LOG.isLoggable(Level.DEBUG)) {
                    LOG.log(Level.DEBUG, "[conn " + flow.getConnectionId() + "] ext_authz turned off by the exchange's"
                            + " per-route config; not checking " + Specs.logged(request));
                }
                removeUpstreamHeaders(request);
                return null;
            }
            try {
                if (when != null && !when.test(request, flow)) {
                    removeUpstreamHeaders(request);
                    return null;
                }
            } catch (RuntimeException e) {
                LOG.log(Level.WARNING, "ext_authz condition failed; checking the request", e);
            }
            long asked = reloads();
            List<String> key = cacheKey(request, flow);
            Answer answer = cached(key);
            if (answer != null) {
                cacheHits.increment();
                return apply(answer, request, flow);
            }
            java.net.http.HttpRequest check = null;
            if (!grpc) {
                try {
                    check = checkRequest(request, flow);
                } catch (IllegalArgumentException e) {
                    return invalid(request, e);
                }
            }
            try {
                answer = grpc ? askGrpc(request, flow) : ask(check);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return failed(request, e);
            } catch (IOException | TimeoutException | RuntimeException e) {
                return failed(request, e);
            }
            remember(key, answer, asked);
            return apply(answer, request, flow);
        }

        private HttpResponse failed(HttpRequest request, Exception e) {
            error.increment();
            if (LOG.isLoggable(Level.DEBUG)) {
                LOG.log(Level.DEBUG, "[conn " + flow.getConnectionId() + "] ext_authz check for "
                        + Specs.logged(request) + " failed: " + (e instanceof TimeoutException
                                ? "no answer within " + timeout.toMillis() + " ms" : e));
            }
            if (failureModeAllow) {
                failureModeAllowed.increment();
                removeUpstreamHeaders(request);
                return null;
            }
            flow.addResponseFlag(ResponseFlag.UNAUTHORIZED_EXTERNAL_SERVICE);
            flow.setResponseCodeDetails("ext_authz_error");
            return forbidden();
        }

        /**
         * Refuses a request the check cannot carry: bad client input, which neither reaches the
         * service nor counts as its failure, so failure mode allow does not apply.
         */
        private HttpResponse invalid(HttpRequest request, IllegalArgumentException e) {
            if (LOG.isLoggable(Level.DEBUG)) {
                LOG.log(Level.DEBUG, "[conn " + flow.getConnectionId() + "] ext_authz cannot check " + request.method()
                        + ": " + e.getMessage());
            }
            flow.addResponseFlag(ResponseFlag.DOWNSTREAM_PROTOCOL_ERROR);
            flow.setResponseCodeDetails("ext_authz_invalid_request");
            return badRequest();
        }
    }

    /**
     * The per-route config of an exchange ({@link FlowContext#setFilterConfig}): only {@link
     * #DISABLED}, which turns the check off for it (see the class description).
     */
    public static final class PerRoute {
        /** The exchange's request is not checked. */
        public static final PerRoute DISABLED = new PerRoute();

        private PerRoute() {}

        @Override
        public String toString() {
            return "disabled";
        }
    }

    /** Configures an {@link ExternalAuthorization}. */
    public static final class Builder {
        /** The names {@link #set} takes besides {@code service}, in the order the reference lists them. */
        public static final List<String> SETTINGS = List.of("timeout", "failure_mode_allow", "allowed_headers",
                "allowed_upstream_headers", "cache_key_headers", "cache_ttl", "cache_max_entries");

        private URI service;
        private Duration timeout = Duration.ofMillis(200);
        private boolean failureModeAllow;
        private List<String> allowedRequestHeaders = List.of();
        private List<String> allowedUpstreamHeaders = List.of();
        private List<String> cacheKeyHeaders = List.of();
        private Duration cacheTtl = Duration.ZERO;
        private int cacheMaxEntries = 10_000;
        private BiPredicate<HttpRequest, FlowContext> when;
        private HttpClient httpClient;
        private DestinationPolicy destinationPolicy = DestinationPolicy.denyInternal();
        private LongSupplier clock = System::nanoTime;

        private Builder() {}

        /** The nanosecond clock cached answers expire by; for tests. */
        Builder clock(LongSupplier nanos) {
            this.clock = Objects.requireNonNull(nanos);
            return this;
        }

        /**
         * The authorization service: an {@code http} or {@code https} URI with a host, whose path
         * (if any) prefixes the client's path, and without a query or fragment; or, for a service
         * of Envoy's gRPC protocol, a {@code grpc} (cleartext, port 80 unless given) or {@code grpcs} (TLS,
         * port 443) URI of a host alone, such as {@code grpc://authz.internal:9191}. Required.
         *
         * @param service the service's URI
         * @return this builder
         * @throws IllegalArgumentException if the URI is not such a URI
         */
        public Builder service(URI service) {
            Objects.requireNonNull(service, "service");
            String scheme = service.getScheme();
            if (scheme == null || !List.of("http", "https", "grpc", "grpcs").contains(scheme.toLowerCase(Locale.ROOT))
                    || service.getHost() == null) {
                throw new IllegalArgumentException("ext_authz service must be an http, https, grpc or grpcs URI with a host: "
                        + ProxyUtils.withoutSecrets(service.toString()));
            }
            if (service.getRawQuery() != null || service.getRawFragment() != null) {
                throw new IllegalArgumentException("ext_authz service URI may not have a query or fragment: "
                        + ProxyUtils.withoutSecrets(service.toString()));
            }
            if (isGrpc(service) && (service.getRawUserInfo() != null || !List.of("", "/").contains(service.getRawPath()))) {
                throw new IllegalArgumentException("a gRPC ext_authz service URI has a host and a port only: "
                        + ProxyUtils.withoutSecrets(service.toString()));
            }
            this.service = service;
            return this;
        }

        /**
         * The policy that judges the service's address. The service is the operator's own
         * configuration and needs no allowance, internal or not: only the addresses of instance
         * metadata services (those {@link DestinationPolicy} lists) are refused, unless the policy allows
         * that block by CIDR. Set the policy the proxy runs with ({@link
         * org.microproxy.HttpProxyServerBootstrap#withDestinationPolicy}); {@link
         * DestinationPolicy#permitAll()} judges nothing. The service is resolved once more just
         * before each call; see {@link DestinationPolicy}.
         *
         * @param policy the policy, {@link DestinationPolicy#denyInternal()} by default
         * @return this builder
         */
        public Builder destinationPolicy(DestinationPolicy policy) {
            this.destinationPolicy = Objects.requireNonNull(policy, "policy");
            return this;
        }

        /**
         * How long a check may take, from sending the request to the end of the answer, before
         * it counts as an error (default 200 ms, Envoy's). Also the connect timeout of the HTTP
         * client the filter makes.
         *
         * @param timeout a positive duration
         * @return this builder
         */
        public Builder timeout(Duration timeout) {
            if (timeout.isNegative() || timeout.isZero()) {
                throw new IllegalArgumentException("ext_authz timeout must be positive: " + timeout);
            }
            this.timeout = timeout;
            return this;
        }

        /**
         * Whether a request proceeds when its check fails (timed out, unreachable service, a
         * {@code 5xx}): fail open. Default false, as in Envoy: such requests get {@code 403}.
         *
         * @param allow whether to let requests through when the service fails
         * @return this builder
         */
        public Builder failureModeAllow(boolean allow) {
            this.failureModeAllow = allow;
            return this;
        }

        /**
         * The client's request headers sent to the service, by name (case-insensitive). None by
         * default. {@code Host}, {@code Content-Length}, {@code Proxy-Authorization} and
         * hop-by-hop headers cannot be sent ({@code X-Forwarded-Host} carries the host). A
         * request whose value for one of them cannot be sent (a control character, say) gets
         * {@code 400}; a gRPC service can be sent any value.
         *
         * @param names header names
         * @return this builder
         * @throws IllegalArgumentException for a header that cannot be sent, or a name that is
         *     not a header name
         */
        public Builder allowedRequestHeaders(String... names) {
            this.allowedRequestHeaders = names(names, "request");
            return this;
        }

        /**
         * The headers of a {@code 200} (or gRPC {@code OK}) answer set on the request before it goes on, by name
         * (case-insensitive). None by default. Only the service sets them: the filter removes the
         * client's copies from every request it lets through, a {@code 200} without the header,
         * failure mode allow and requests {@link #when} skips included. (Envoy keeps the client's
         * value when the answer lacks the header.) Do not also list them in {@code
         * --strip-request-headers}, which runs after every filter and would remove the service's
         * values.
         *
         * @param names header names
         * @return this builder
         * @throws IllegalArgumentException for {@code Host}, {@code Content-Length}, a hop-by-hop
         *     header, or a name that is not a header name
         */
        public Builder allowedUpstreamHeaders(String... names) {
            this.allowedUpstreamHeaders = names(names, "upstream");
            return this;
        }

        /**
         * Caches the service's answers, keyed by the server that the request goes to, with its scheme and
         * port, and by the values of these request headers (an absent header is a value of its own).
         * <b>Not by the method or the path</b>: use it only when the answers depend on nothing else, such as a
         * bearer token's. Needs {@link #cacheTtl}. Errors are never cached.
         *
         * @param names header names
         * @return this builder
         */
        public Builder cacheKeyHeaders(String... names) {
            List<String> list = new ArrayList<>();
            for (String n : names) {
                String name = Objects.requireNonNull(n).strip().toLowerCase(Locale.ROOT);
                if (name.isEmpty()) throw new IllegalArgumentException("empty ext_authz cache key header");
                if (!list.contains(name)) list.add(name);
            }
            this.cacheKeyHeaders = List.copyOf(list);
            return this;
        }

        /**
         * How long a cached answer is used (default 0: no cache). Needs {@link #cacheKeyHeaders}.
         *
         * @param ttl a non-negative duration
         * @return this builder
         */
        public Builder cacheTtl(Duration ttl) {
            if (ttl.isNegative()) throw new IllegalArgumentException("negative ext_authz cache TTL: " + ttl);
            this.cacheTtl = ttl;
            return this;
        }

        /**
         * The most answers cached; the least recently used goes first (default 10000).
         *
         * @param max a positive number
         * @return this builder
         */
        public Builder cacheMaxEntries(int max) {
            if (max <= 0) throw new IllegalArgumentException("ext_authz cache size must be positive: " + max);
            this.cacheMaxEntries = max;
            return this;
        }

        /**
         * Checks only the requests {@code condition} accepts (all by default), as Envoy's
         * per-route {@code disabled} does for the others. It runs on the request head, after
         * proxy authentication; if it throws, the request is checked.
         *
         * @param condition which requests to check
         * @return this builder
         */
        public Builder when(BiPredicate<HttpRequest, FlowContext> condition) {
            this.when = Objects.requireNonNull(condition);
            return this;
        }

        /**
         * The HTTP client to call the service with, such as one with a TLS context for a private
         * CA. It is not closed by {@link ExternalAuthorization#close()}, and its own timeouts and
         * proxy apply. (For a {@code grpcs} service, only its TLS context, protocols and cipher suites are
         * used: the JDK's client cannot make the calls.) It must not follow redirects ({@link HttpClient.Redirect#NEVER}): a service
         * that redirects would send the proxy to a server nobody judged. By default the filter
         * makes one: no proxy, no redirects, the check timeout as connect timeout.
         *
         * @param client the client
         * @return this builder
         * @throws IllegalArgumentException if the client follows redirects
         */
        public Builder httpClient(HttpClient client) {
            Objects.requireNonNull(client);
            if (client.followRedirects() != HttpClient.Redirect.NEVER) {
                throw new IllegalArgumentException("the client follows redirects (" + client.followRedirects()
                        + "): the authorization service's redirects are never followed; use Redirect.NEVER");
            }
            this.httpClient = client;
            return this;
        }

        /**
         * Sets one setting by its configuration name, as the properties keys {@code
         * ext_authz_<name>} and the flags {@code --ext-authz-<name>} do: {@code service} (a URI),
         * {@code timeout} and {@code cache_ttl} (milliseconds), {@code failure_mode_allow} ({@code
         * true} or {@code false}), {@code allowed_headers}, {@code allowed_upstream_headers} and
         * {@code cache_key_headers} (comma-separated names) and {@code cache_max_entries}.
         *
         * @param name the setting's name, one of {@link #SETTINGS} or {@code service}
         * @param value its value
         * @return this builder
         * @throws IllegalArgumentException for an unknown name or a bad value, naming the
         *     setting as {@code ext_authz_<name>}
         */
        public Builder set(String name, String value) {
            String key = name.equals("service") ? "ext_authz" : "ext_authz_" + name;
            String v = Objects.requireNonNull(value, key).strip();
            try {
                switch (name) {
                    case "service" -> service(ProxyUtils.configuredUri("the service's URI", v));
                    case "timeout" -> timeout(Duration.ofMillis(Long.parseLong(v)));
                    case "failure_mode_allow" -> failureModeAllow(bool(v));
                    case "allowed_headers" -> allowedRequestHeaders(list(v));
                    case "allowed_upstream_headers" -> allowedUpstreamHeaders(list(v));
                    case "cache_key_headers" -> cacheKeyHeaders(list(v));
                    case "cache_ttl" -> cacheTtl(Duration.ofMillis(Long.parseLong(v)));
                    case "cache_max_entries" -> cacheMaxEntries(Integer.parseInt(v));
                    default -> throw new IllegalArgumentException("unknown setting");
                }
            } catch (IllegalArgumentException e) {
                throw new IllegalArgumentException(key + "=" + (name.equals("service") ? ProxyUtils.withoutSecrets(v) : v) + ": "
                        + e.getMessage(), e);
            }
            return this;
        }

        private static boolean bool(String v) {
            return switch (v.toLowerCase(Locale.ROOT)) {
                case "true", "on", "1" -> true;
                case "false", "off", "0" -> false;
                default -> throw new IllegalArgumentException("expected true or false");
            };
        }

        private static String[] list(String v) {
            return Arrays.stream(v.split(",")).map(String::strip).filter(s -> !s.isEmpty()).toArray(String[]::new);
        }

        private static List<String> names(String[] names, String kind) {
            List<String> list = new ArrayList<>();
            for (String n : names) {
                String name = Objects.requireNonNull(n).strip().toLowerCase(Locale.ROOT);
                if (name.isEmpty()) throw new IllegalArgumentException("empty ext_authz " + kind + " header name");
                // (That one is the proxy's own word. A service may read _ as -.)
                if (NOT_SENT.contains(name) || name.replace('_', '-').equals("microproxy-requested-host")) {
                    throw new IllegalArgumentException("ext_authz cannot pass the " + kind + " header " + name);
                }
                try {
                    java.net.http.HttpRequest.newBuilder().header(name, "v");
                } catch (IllegalArgumentException e) {
                    throw new IllegalArgumentException("not a header name ext_authz can pass: " + name, e);
                }
                if (!list.contains(name)) list.add(name);
            }
            return List.copyOf(list);
        }

        /**
         * Creates the filter.
         *
         * @return the configured filter
         * @throws IllegalStateException if no service was set, or only one of the cache key
         *     headers and the cache TTL was, or a gRPC service without the {@code http2-codec} module
         */
        public ExternalAuthorization build() {
            if (service == null) throw new IllegalStateException("ext_authz needs a service URI");
            if (cacheKeyHeaders.isEmpty() != cacheTtl.isZero()) {
                throw new IllegalStateException("ext_authz caching needs both cache key headers and a cache TTL");
            }
            if (isGrpc(service) && !GrpcUnaryClient.available()) {
                throw new IllegalStateException("a gRPC ext_authz service needs the http2-codec module"
                        + " (io.github.mahmoudimus:http2-codec) on the class path");
            }
            return new ExternalAuthorization(this);
        }
    }
}

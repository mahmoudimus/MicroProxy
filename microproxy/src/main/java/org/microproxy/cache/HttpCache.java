package org.microproxy.cache;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.BooleanSupplier;
import org.microproxy.FlowContext;
import org.microproxy.HttpFilters;
import org.microproxy.HttpFiltersBuilder;
import org.microproxy.HttpFiltersSource;
import org.microproxy.SelectiveFilters;
import org.microproxy.ProxyFailure;
import org.microproxy.http.DefaultFullHttpResponse;
import org.microproxy.http.FullHttpResponse;
import org.microproxy.http.HttpHeaderNames;
import org.microproxy.http.HttpHeaders;
import org.microproxy.http.HttpMethod;
import org.microproxy.http.HttpObject;
import org.microproxy.http.HttpRequest;
import org.microproxy.http.HttpResponse;
import org.microproxy.http.HttpResponseStatus;
import org.microproxy.http.HttpUtil;
import org.microproxy.http.HttpVersion;
import org.microproxy.impl.StoredResponse;

/**
 * A shared HTTP cache (RFC 9111) that can also keep a site usable offline.
 *
 * <pre>{@code
 * HttpCache cache = HttpCache.builder()
 *         .store(new DiskCacheStore(Path.of("cache"), 1L << 30))
 *         .build();
 * MicroProxy.bootstrap().withHttpCache(cache).start();
 * }</pre>
 *
 * <p>What it does:
 *
 * <ul>
 *   <li><b>Storing:</b> complete responses to {@code GET}, up to {@link Builder#maxEntrySize}, that
 *       are storable for a shared cache: not {@code no-store} or {@code private}, not to requests
 *       with {@code Authorization}, {@code Cookie} or {@code MicroProxy-User} (unless {@code public} or {@code s-maxage}, or for
 *       {@code Authorization} {@code must-revalidate}), not {@code Vary: *}, not setting cookies (whatever they say), and
 *       not those that say nothing of caching: neither a lifetime, nor {@code Last-Modified}, nor an
 *       {@code ETag}. What is stored for others is not given to a request with {@code Authorization}
 *       or {@code Cookie} either, on the same terms.
 *   <li><b>Freshness:</b> from {@code s-maxage}, {@code max-age}, {@code Expires}, or 10% of the
 *       time since {@code Last-Modified} (at most a day); ages follow the RFC's calculation,
 *       including {@code Age} and response delay. Request directives {@code max-age}, {@code
 *       min-fresh}, {@code max-stale}, {@code no-cache}, {@code no-store} and {@code
 *       only-if-cached} are honoured. A request with {@code only-if-cached} that the cache never
 *       answers (one with {@code Range}, or of another method than {@code GET} and {@code HEAD}) gets
 *       {@code 504}, and does not reach the server.
 *   <li><b>Validation:</b> stale entries with an {@code ETag} or {@code Last-Modified} are
 *       revalidated with a conditional request; a {@code 304} refreshes the entry and the client
 *       gets the stored response. A weak {@code ETag} stays weak whatever the {@code 304} says: the
 *       proxy may have compressed the stored response, whose bytes are then not the server's.
 *   <li><b>Variants:</b> {@code Vary} is matched on normalized request field values; each URL may
 *       have several stored variants. {@code HEAD} is answered from a stored {@code GET}.
 *   <li><b>Invalidation:</b> a successful unsafe request ({@code POST}, {@code PUT}, ...) removes
 *       the stored responses for its URL and for same-origin {@code Location} / {@code
 *       Content-Location}.
 *   <li><b>Unreachable servers:</b> when no connection to the server can be made a stale entry is
 *       served instead, unless it says {@code must-revalidate}, {@code proxy-revalidate}, {@code
 *       no-cache} or {@code s-maxage}, or a shared cache has only its {@code ETag}. A server that was
 *       reached and hung up, or did not answer in time, may have done so for the request: that is
 *       the client's answer. A server
 *       error ({@code 5xx}) is replaced by a stale entry only within its {@code stale-if-error}
 *       window, on the same terms. Intercepted HTTPS keeps working: a {@code CONNECT} to an unreachable server is
 *       still intercepted so cached pages can be served inside it.
 *   <li><b>Offline mode</b> ({@link Builder#offline}): requests are answered only from the cache,
 *       whatever their age and directives; anything not stored gets {@code 504}.
 * </ul>
 *
 * <p>An exchange given a per-route compression config ({@link
 * org.microproxy.extras.ResponseCompressor.PerRoute}, as a script's {@code filter_config} gives one)
 * neither looks up nor stores: entries are made only under the compressor's own settings, which its
 * handling of a {@code 304} assumes. Its response carries {@code Cache-Status: MicroProxy;
 * fwd=bypass; detail=route-compression}.
 *
 * <p>An exchange that may not reach the server, or whose server is not known to be the one its request
 * names ({@link org.microproxy.FlowContext#sharedCacheUrl}), neither looks up, stores nor removes: else a client could
 * keep its own server's answers for another's name. Its response carries {@code Cache-Status:
 * MicroProxy; fwd=bypass; detail=not-shared}.
 *
 * <p>A response whose end is that of the server's connection is not stored: it may have been cut off
 * ({@link FlowContext#isResponseEndedByConnection}).
 *
 * <p>A {@code GET} or {@code HEAD} request with a body, or with a field that the client sent and that
 * servers may answer by without saying so (every one that begins with {@code X-}, {@code Forwarded} and
 * a few others, but for those that are {@linkplain Builder#harmlessFields harmless}), is neither answered from the cache nor its response stored:
 * {@code Cache-Status: MicroProxy; fwd=bypass; detail=unkeyed-request}. What a reverse proxy itself tells the
 * server of the client ({@link FlowContext#getForwardedFields}) is no such field while it is as the proxy set
 * it: of its scheme there is a variant each, and a host it names has entries of its own. Its address chooses
 * no page: where the server is told one, a shared cache stores only what the server itself says is for all or
 * is fresh for a time ({@code public}, {@code s-maxage}, {@code max-age}, {@code Expires}).
 *
 * <p>In a shared cache a page belongs to what the filters asked for. Request fields that they added or changed
 * before the cache looks, under any name, choose among a URL's pages as if the server named them in {@code
 * Vary}, but for {@linkplain Builder#harmlessFields harmless} ones: a filter may have made the value of what
 * its client sent. Only a keyed hash of them is kept, as one may be a login; the key is this cache's, so
 * another process finds no such page in a store on disk. A URL gets pages for at most {@value #ASKED_IN_A_WHILE} of
 * these hashes an hour: a value that is another for every request, a time say, would only fill the store.
 *
 * <p>A response fetched by an exchange with a {@linkplain org.microproxy.HttpFilters#destinationAllowance()
 * destination allowance}, or whose filters chose its server's address or TLS identity or changed it as
 * it was sent ({@link FlowContext#hasOwnUpstream}), is never stored: it may come from a server other
 * clients must not reach. Such an exchange can still be answered with what the others stored.
 *
 * <p>Responses carry a {@code Cache-Status} field (RFC 9211), e.g. {@code MicroProxy; hit} or
 * {@code MicroProxy; fwd=miss; stored}. Not implemented: {@code stale-while-revalidate}, partial
 * content ({@code Range} requests bypass the cache), and caching of {@code POST} responses.
 *
 * <p>Install it with {@link org.microproxy.HttpProxyServerBootstrap#withHttpCache}, which runs it
 * after all other filters: they see requests before the cache answers them, and the cache stores
 * responses as they leave the other filters.
 */
public final class HttpCache implements HttpFiltersSource {

    private static final System.Logger LOG = System.getLogger(HttpCache.class.getName());

    /** Statuses cacheable by default, so a heuristic lifetime may apply (RFC 9110 section 15.1). */
    static final Set<Integer> HEURISTIC_STATUSES = Set.of(200, 203, 204, 206, 300, 301, 308, 404, 405, 410, 414, 501);
    /** Statuses this cache stores (with explicit freshness, or heuristically for the set above). */
    private static final Set<Integer> STORABLE_STATUSES = Set.of(200, 203, 204, 300, 301, 302, 307, 308, 404, 405, 410,
            414, 501);
    /**
     * Request fields, besides every one that begins with {@code X-}, that servers answer by without
     * saying so in {@code Vary}, as another host, URL, scheme or client than the request's own. The key
     * does not have them, and no list of them is ever whole: a {@code GET} or {@code HEAD} in which a client
     * sent one is neither answered from the cache nor its response kept, unless the field is harmless.
     */
    static final Set<String> UNKEYED_FIELDS = Set.of("forwarded", "forwarded-host", "true-client-ip", "client-ip",
            "cf-connecting-ip", "cf-visitor", "fastly-client-ip", "front-end-https", "proxy-host", "base-url", "http-url",
            "request-uri", "surrogate-capability");
    /**
     * Fields that begin with {@code X-} and only name a request, for logs and traces: a server that
     * repeats one gives nothing away and is not made to answer otherwise. {@link Builder#harmlessFields}
     * adds others.
     */
    static final Set<String> HARMLESS_FIELDS = Set.of("x-request-id", "x-correlation-id", "x-trace-id", "x-b3-traceid",
            "x-b3-spanid", "x-b3-parentspanid", "x-b3-sampled", "x-b3-flags", "x-cloud-trace-context", "x-amzn-trace-id",
            "x-client-trace-id", "x-datadog-trace-id", "x-datadog-parent-id", "x-datadog-sampling-priority",
            "x-datadog-origin", "x-datadog-tags");
    /** Fields of a trace, which filters add anew to each request and pages are not made by. */
    static final Set<String> TRACE_FIELDS = Set.of("traceparent", "tracestate", "b3");
    /** Fields that are in the key, that this cache goes by itself, or that are about one connection or body. */
    private static final Set<String> KNOWN_FIELDS = Set.of("host", "cache-control", "pragma", "range", "if-none-match",
            "if-modified-since", "if-match", "if-unmodified-since", "if-range", "connection", "proxy-connection", "keep-alive", "te",
            "trailer", "transfer-encoding", "upgrade", "content-length", "expect", "via");
    /**
     * Stands among the fields that {@code Vary} names, for all that filters added or changed ({@link
     * Filters#asked}); no field has that name.
     */
    static final String ASKED = ":filters";
    /** Stands there for the scheme that the server is told the client used ({@link Filters#told}). */
    static final String TOLD_SCHEME = ":scheme";
    /** For how many values of {@link #ASKED} a URL gets pages in {@link #A_WHILE_MILLIS}. */
    static final int ASKED_IN_A_WHILE = 8;
    private static final long A_WHILE_MILLIS = 3_600_000;
    /** Answers to {@code HEAD} that tell what a {@code GET} would get, and not what the server makes of the request. */
    private static final Set<Integer> HEAD_TELLS = Set.of(200, 203, 204, 300, 301, 302, 307, 308, 404, 410);
    private static final Set<String> SAFE_METHODS = Set.of("GET", "HEAD", "OPTIONS", "TRACE");

    private final CacheStore store;
    private final int maxEntrySize;
    private final boolean shared;
    private final boolean offline;
    private final boolean serveStaleOnError;
    private final double heuristicFraction;
    private final long maxHeuristicMillis;
    private final Clock clock;
    private final String name;
    /** In lower case: {@link #HARMLESS_FIELDS}, and the builder's. */
    private final Set<String> harmless;

    /**
     * When the entries of a URL were last removed by an unsafe request, counted in {@link #steps}, in the slot
     * of the URL ({@link #slot}). Two URLs that share a slot only keep a response from being stored now and
     * then. A slot, and what is done to the entries of its URLs for an answer, is guarded by its lock:
     * a response that was asked for before a removal is in the store at no time after it.
     */
    private final long[] invalidations = new long[4096];
    private final java.util.concurrent.locks.ReentrantLock[] locks = new java.util.concurrent.locks.ReentrantLock[256];
    private final AtomicLong steps = new AtomicLong();
    /** For {@link #slot}: nobody can choose URLs that share a slot with another's. */
    private final long slotFactor = new java.security.SecureRandom().nextLong() | 1;

    /** For {@link Filters#asked}: nobody who reads a store can try values. */
    private final javax.crypto.spec.SecretKeySpec askedKey;
    /** What each {@link #ASKED} of this cache begins with: those of a process before it match no request, and do not count. */
    private final String askedBy;
    private final java.util.concurrent.atomic.AtomicBoolean saidTooMany = new java.util.concurrent.atomic.AtomicBoolean();

    private final AtomicLong hits = new AtomicLong();
    private final AtomicLong misses = new AtomicLong();
    private final AtomicLong stores = new AtomicLong();
    private final AtomicLong revalidations = new AtomicLong();
    private final AtomicLong staleServed = new AtomicLong();

    private HttpCache(Builder b) {
        this.store = Objects.requireNonNullElseGet(b.store, () -> new MemoryCacheStore(64L << 20));
        this.maxEntrySize = b.maxEntrySize;
        java.util.Arrays.setAll(locks, i -> new java.util.concurrent.locks.ReentrantLock());
        this.shared = b.shared;
        this.offline = b.offline;
        this.serveStaleOnError = b.serveStaleOnError;
        this.heuristicFraction = b.heuristicFraction;
        this.maxHeuristicMillis = b.maxHeuristicFreshness.toMillis();
        this.clock = b.clock;
        this.name = b.name;
        java.util.stream.Stream<String> all = java.util.stream.Stream.concat(HARMLESS_FIELDS.stream(), b.harmless.stream());
        this.harmless = all.collect(java.util.stream.Collectors.toUnmodifiableSet());
        byte[] key = new byte[32];
        new java.security.SecureRandom().nextBytes(key);
        this.askedKey = new javax.crypto.spec.SecretKeySpec(key, "HmacSHA256");
        this.askedBy = Long.toHexString(new java.security.SecureRandom().nextLong()) + ":";
    }

    /**
     * Starts a builder with the default settings.
     *
     * @return a new builder with default settings
     */
    public static Builder builder() {
        return new Builder();
    }

    /** Options for {@link HttpCache}. */
    public static final class Builder {
        private CacheStore store;
        private int maxEntrySize = 8 << 20;
        private boolean shared = true;
        private boolean offline;
        private boolean serveStaleOnError = true;
        private double heuristicFraction = 0.1;
        private Duration maxHeuristicFreshness = Duration.ofDays(1);
        private Clock clock = Clock.systemUTC();
        private String name = "MicroProxy";
        private final Set<String> harmless = new java.util.HashSet<>();

        private Builder() {}

        /**
         * Where responses are kept (default: 64 MiB in memory).
         *
         * @param store the backing response store
         * @return this builder
         */
        public Builder store(CacheStore store) {
            this.store = Objects.requireNonNull(store);
            return this;
        }

        /**
         * The largest response body stored (default 8 MiB); larger ones stream past.
         *
         * @param bytes the maximum stored response body size in bytes
         * @return this builder
         */
        public Builder maxEntrySize(int bytes) {
            if (bytes <= 0) throw new IllegalArgumentException("maxEntrySize must be positive");
            this.maxEntrySize = bytes;
            return this;
        }

        /**
         * Whether the rules for shared caches apply (default true). False makes a private cache, for a
         * proxy with a single user: it keeps responses to {@code Authorization} and {@code Cookie}, and
         * gives them to every client. A warning is logged when it is made. A proxy refuses to start with
         * one if it listens beyond loopback without a login, or its login has not exactly one user. (One
         * that it cannot see, within a filter source of your own, is passed by with every request
         * then: {@link FlowContext#mayHaveOtherUsers}.) A shared cache on the same store does not see the entries, nor this one a shared one's.
         *
         * @param shared whether shared-cache rules apply
         * @return this builder
         */
        public Builder shared(boolean shared) {
            this.shared = shared;
            return this;
        }

        /**
         * Answer only from the cache, never contacting servers (default false).
         *
         * @param offline whether to answer only from cached responses
         * @return this builder
         */
        public Builder offline(boolean offline) {
            this.offline = offline;
            return this;
        }

        /**
         * Serve stale entries when servers cannot be reached, or answer an error within {@code
         * stale-if-error} (default true).
         *
         * @param serveStaleOnError whether stale responses may be served on upstream failures
         * @return this builder
         */
        public Builder serveStaleOnError(boolean serveStaleOnError) {
            this.serveStaleOnError = serveStaleOnError;
            return this;
        }

        /**
         * The heuristic lifetime: this fraction of the time since {@code Last-Modified}, at most {@code max}.
         *
         * @param fraction the fraction of time since Last-Modified used as a heuristic lifetime
         * @param max the maximum heuristic freshness lifetime
         * @return this builder
         */
        public Builder heuristic(double fraction, Duration max) {
            if (fraction < 0 || fraction > 1) throw new IllegalArgumentException("fraction must be between 0 and 1");
            this.heuristicFraction = fraction;
            this.maxHeuristicFreshness = Objects.requireNonNull(max);
            return this;
        }

        /**
         * The clock for ages and freshness (for tests).
         *
         * @param clock the clock used for timestamps and expiry checks
         * @return this builder
         */
        public Builder clock(Clock clock) {
            this.clock = Objects.requireNonNull(clock);
            return this;
        }

        /**
         * The cache's name in {@code Cache-Status} (default "MicroProxy").
         *
         * @param name the cache name reported in Cache-Status
         * @return this builder
         */
        public Builder name(String name) {
            this.name = Objects.requireNonNull(name);
            return this;
        }

        /**
         * Request fields that do not keep a request from the cache, though they begin with {@code X-} or are
         * known to make servers answer differently ({@code Forwarded}, {@code True-Client-IP}). Name one only if
         * your servers do not answer by it, or if a load balancer in front sets it itself, over whatever the
         * client sent: one that passes a client's {@code X-Forwarded-Host} on lets any client have a page of its
         * making stored for all.
         *
         * @param names the fields' names, in any case
         * @return this builder
         */
        public Builder harmlessFields(String... names) {
            for (String field : names) {
                String lower = field.strip().toLowerCase(Locale.ROOT);
                if (!lower.matches("[a-z0-9!#$%&'*+.^_`|~-]+")) {
                    throw new IllegalArgumentException("not the name of a request header: \"" + field + "\"");
                }
                harmless.add(lower);
            }
            return this;
        }

        /**
         * Creates the configured HTTP cache.
         *
         * @return the configured HTTP cache
         */
        public HttpCache build() {
            return new HttpCache(this);
        }
    }

    /**
     * A response made by the cache: a stored response, or its own {@code 504}. The proxy reports
     * these to trackers as {@link org.microproxy.ResponseSource#CACHE}.
     */
    public static final class Answer extends StoredResponse {
        Answer(HttpResponseStatus status, byte[] content) {
            super(status, content);
        }
    }

    /**
     * Counters since the cache was created.
     *
     * @param hits the number of requests answered from cached entries without revalidation
     * @param misses the number of cache lookups without a usable entry
     * @param stores the number of responses stored
     * @param revalidations the number of cached responses revalidated
     * @param staleServed the number of stale responses served
     */
    // @value-candidate: becomes a value class in the valhalla build profile
    public record Stats(long hits, long misses, long stores, long revalidations, long staleServed) {}

    /** {@return a snapshot of the cache counters} */
    public Stats stats() {
        return new Stats(hits.get(), misses.get(), stores.get(), revalidations.get(), staleServed.get());
    }

    /**
     * Returns the backing response store.
     *
     * @return the backing cache store
     */
    public CacheStore store() {
        return store;
    }

    /** {@return whether the rules for shared caches apply ({@link Builder#shared})} */
    public boolean isShared() {
        return shared;
    }

    /** What the store keeps {@code url}'s responses under: a single user's are never found by a shared cache. */
    private String entry(String url, String host) {
        // (With the length, as a hop may have written anything there; and no URL begins so.)
        String entry = host.isEmpty() ? url : "for " + host.length() + " " + host + " " + url;
        return shared ? entry : "single-user " + entry;
    }

    /**
     * Reports whether the cache operates without contacting servers.
     *
     * @return whether upstream requests are disabled
     */
    public boolean isOffline() {
        return offline;
    }

    @Override
    public HttpFilters filterRequest(HttpRequest originalRequest, FlowContext flowContext) {
        return new Filters(flowContext, unkeyed(originalRequest), originalRequest.headers());
    }

    /** The fields the client sent that the key should have told of ({@link #UNKEYED_FIELDS}). */
    private List<String> unkeyed(HttpRequest request) {
        return request.headers().names().stream().filter(name -> {
            String lower = name.toLowerCase(Locale.ROOT);
            return (lower.startsWith("x-") || UNKEYED_FIELDS.contains(lower)) && !harmless.contains(lower);
        }).toList();
    }

    /** Whether {@code request} has a body, which no key tells of. */
    private static boolean hasBody(HttpRequest request) {
        if (request instanceof org.microproxy.http.FullHttpRequest full && full.content().length > 0) return true;
        return request.headers().contains(HttpHeaderNames.TRANSFER_ENCODING)
                || request.headers().getAll(HttpHeaderNames.CONTENT_LENGTH).stream().anyMatch(l -> !l.strip().equals("0"));
    }

    // ---------------------------------------------------------------------------------------

    private final class Filters implements SelectiveFilters {
        @Override
        public boolean sees(HttpFiltersBuilder.Body stream) {
            return false;
        }

        private final FlowContext ctx;
        private final List<String> unkeyed;
        /** The request's fields as they came, before any filter. */
        private final HttpHeaders arrived;
        /** What tells this request's pages from others of the URL besides {@code Vary}, as {@link CachedResponse#vary} has it. */
        private Map<String, String> own = Map.of();
        /** What the server is told of the client but for its address and scheme: the host, mostly. */
        private String toldHost = "";
        /** Whether the server is told the client's address, and may make a page for that one. */
        private boolean toldAddress;
        /** The names of the fields in {@link #ASKED}. */
        private Set<String> ownNames = Set.of();
        private HttpRequest request;
        private String key;
        private boolean cacheable;
        private boolean head;
        private CacheControl requestCc = CacheControl.NONE;
        private CachedResponse candidate;
        /** The variants that were stored as the cache looked, by {@link CachedResponse#id}. */
        private Set<Long> known = Set.of();
        /** How many {@link HttpCache#steps} there had been then. */
        private long asked;
        private boolean validatorsAdded;
        private boolean answered;
        private boolean sawServerResponse;
        private long requestTime;
        /** Why the exchange neither looks up, stores nor removes anything, for {@code Cache-Status}; null if it does. */
        private String bypassed;

        Filters(FlowContext ctx, List<String> unkeyed, HttpHeaders arrived) {
            // (Other filters have the same object, and may write on it.)
            this.arrived = arrived.copy();
            this.ctx = ctx;
            this.unkeyed = unkeyed;
        }

        @Override
        public boolean proxyToServerAllowOfflineMitm() {
            return offline || serveStaleOnError;
        }

        @Override
        public HttpResponse clientToProxyRequest(HttpObject httpObject) {
            if (!(httpObject instanceof HttpRequest req)) return null;
            request = req;
            HttpMethod method = req.method();
            if (method.equals(HttpMethod.CONNECT)) return null;
            key = absoluteUrl(req, ctx);
            if (ctx != null) {
                java.util.Optional<String> shared = ctx.sharedCacheUrl(req);
                if (shared.isEmpty() || !HttpCache.this.shared && ctx.mayHaveOtherUsers()) bypassed = "not-shared";
                else key = shared.get();
            }
            key = canonicalUrl(key);
            requestTime = clock.millis();
            head = method.equals(HttpMethod.HEAD);
            boolean get = method.equals(HttpMethod.GET);
            requestCc = CacheControl.of(req.headers(), true);
            if ((!get && !head) || req.headers().contains("Range")) {
                if (offline) {
                    return answer(gatewayTimeout("offline mode: only cached GET requests are served"),
                            "fwd=bypass; detail=offline");
                }
                return requestCc.has("only-if-cached") ? answer(gatewayTimeout("the cache answers no "
                        + (get || head ? "range" : method.name()) + " request"), "fwd=bypass; detail=only-if-cached") : null;
            }
            // (One that a filter took out reaches no server.)
            if (bypassed == null && (hasBody(req) || !told(req.headers()))) {
                bypassed = "unkeyed-request";
            }
            if (bypassed != null) {
                LOG.log(System.Logger.Level.DEBUG, () -> "not caching " + org.microproxy.extras.HttpLogger.loggedUrl(key)
                        + ": the exchange shares no response with others");
                head = false;
                if (offline) {
                    return answer(gatewayTimeout("offline mode: not from the cache for this request"),
                            "fwd=bypass; detail=offline");
                }
                return requestCc.has("only-if-cached") ? answer(gatewayTimeout("not from the cache for this "
                        + "request"), "fwd=bypass; detail=only-if-cached") : null;
            }
            if (compressionOverridden()) {
                // Entries are made only under the compressor's own settings: a stored variant and
                // the 304s that revalidate it are then described alike.
                LOG.log(System.Logger.Level.DEBUG, () -> "not caching " + org.microproxy.extras.HttpLogger.loggedUrl(key)
                        + ": the exchange has a per-route compression config");
                bypassed = "route-compression";
                head = false;
                if (offline) {
                    return answer(gatewayTimeout("offline mode: not cached under a per-route compression config"),
                            "fwd=bypass; detail=offline");
                }
                return requestCc.has("only-if-cached") ? answer(gatewayTimeout("not cached under a per-route "
                        + "compression config"), "fwd=bypass; detail=only-if-cached") : null;
            }
            cacheable = get;
            asked = steps.get();
            asked(req.headers());
            CachedResponse stored;
            if (store instanceof DiskCacheStore disk) {
                DiskCacheStore.Found found = disk.find(entry(key, toldHost), vary -> varies(vary, req, own));
                known = found.ids();
                stored = found.response();
            } else {
                List<CachedResponse> variants = store.get(entry(key, toldHost));
                known = variants.stream().map(CachedResponse::id).collect(java.util.stream.Collectors.toUnmodifiableSet());
                stored = select(variants, req, own);
            }
            if (stored != null && shared && !allows(stored.cacheControl(), req)) {
                stored = null;
            }
            long now = clock.millis();
            if (stored == null) {
                misses.incrementAndGet();
                if (offline) return answer(gatewayTimeout("offline mode: not in the cache"), "fwd=miss; detail=offline");
                if (requestCc.has("only-if-cached")) return answer(gatewayTimeout("not in the cache"), "fwd=miss; detail=only-if-cached");
                return null;
            }
            if (offline) {
                hits.incrementAndGet();
                return serve(stored, now, "hit; detail=offline");
            }
            long age = stored.currentAge(now);
            long lifetime = lifetime(stored);
            CacheControl responseCc = stored.cacheControl();
            if (!requestCc.has("no-cache") && !responseCc.has("no-cache")) {
                long maxAge = requestCc.seconds("max-age");
                long minFresh = requestCc.seconds("min-fresh");
                boolean acceptable = (maxAge < 0 || age <= maxAge * 1000)
                        && (minFresh < 0 || lifetime - age >= minFresh * 1000);
                if (acceptable && lifetime > age) {
                    hits.incrementAndGet();
                    return serve(stored, now, "hit; ttl=" + (lifetime - age) / 1000);
                }
                long maxStale = requestCc.secondsOrAny("max-stale");
                if (acceptable && maxStale >= 0 && mayBeStale(stored, false)
                        && (maxStale == Long.MAX_VALUE || age - lifetime <= maxStale * 1000)) {
                    hits.incrementAndGet();
                    staleServed.incrementAndGet();
                    return serve(stored, now, "hit; detail=stale");
                }
            }
            if (requestCc.has("only-if-cached")) {
                return answer(gatewayTimeout("only a stale response is cached"), "fwd=stale; detail=only-if-cached");
            }
            candidate = stored;
            if (!isConditional(req)) {
                String etag = stored.header("ETag");
                String lastModified = stored.header("Last-Modified");
                if (etag != null) req.headers().set("If-None-Match", etag);
                if (lastModified != null) req.headers().set("If-Modified-Since", lastModified);
                validatorsAdded = etag != null || lastModified != null;
            }
            misses.incrementAndGet();
            return null;
        }

        /**
         * Whether the cache can tell of every field in {@link #unkeyed} that is still there: those the proxy itself
         * set, and nobody has changed since. Notes what they say.
         */
        private boolean told(HttpHeaders headers) {
            Map<String, org.microproxy.ForwardedField> fields = ctx == null ? Map.of() : ctx.getForwardedFields();
            StringBuilder others = new StringBuilder();
            Set<String> told = new java.util.HashSet<>();
            fields.forEach((name, field) -> {
                List<String> values = headers.getAll(name);
                if (values.size() != 1 || !values.getFirst().equals(field.value())) return;
                told.add(name);
                // (Also of one that the operator called harmless: of what it says here the cache can tell.)
                if (!field.scheme().isEmpty()) own = Map.of(TOLD_SCHEME, field.scheme());
                others.append(field.others());
                toldAddress |= (name.equals("forwarded") || name.equals("x-forwarded-for")) && !harmless.contains(name);
            });
            toldHost = others.toString();
            return unkeyed.stream().allMatch(name -> told.contains(name.toLowerCase(Locale.ROOT)) || !headers.contains(name));
        }

        /**
         * Notes in {@link #own} what the filters asked for: the fields that they added or gave another value,
         * as the server gets them. (One they removed it does not get.) In a single user's cache every page is that user's.
         */
        private void asked(HttpHeaders headers) {
            if (!shared) return;
            List<String> names = headers.names().stream().map(n -> n.toLowerCase(Locale.ROOT)).distinct()
                    .filter(n -> !KNOWN_FIELDS.contains(n) && !TRACE_FIELDS.contains(n) && !harmless.contains(n)
                            && !headers.getAll(n).equals(arrived.getAll(n))).sorted().toList();
            if (names.isEmpty()) return;
            ownNames = Set.copyOf(names);
            try {
                javax.crypto.Mac mac = javax.crypto.Mac.getInstance("HmacSHA256");
                mac.init(askedKey);
                for (String name : names) {
                    for (String value : headers.getAll(name)) {
                        // (Each with its length: nothing in a value reads as another field.)
                        mac.update((name + " " + value.length() + " " + value).getBytes(StandardCharsets.UTF_8));
                    }
                }
                own = new HashMap<>(own);
                own.put(ASKED, askedBy + java.util.HexFormat.of().formatHex(mac.doFinal()));
            } catch (java.security.GeneralSecurityException e) {
                throw new IllegalStateException(e);
            }
        }

        /**
         * Whether the URL may have a page for this request's {@link #ASKED}: it has one for that already, or had
         * none for too many others within a while.
         */
        private boolean roomForAsked(long now) {
            String mine = own.get(ASKED);
            if (mine == null) return true;
            Set<String> others = new java.util.HashSet<>();
            // (Of a store on disk no file is read for this.)
            List<DiskCacheStore.Kept> pages = store instanceof DiskCacheStore disk ? disk.kept(entry(key, toldHost))
                    : store.get(entry(key, toldHost)).stream().map(r -> new DiskCacheStore.Kept(r.vary(), r.responseTime())).toList();
            for (DiskCacheStore.Kept page : pages) {
                String asked = page.vary().get(ASKED);
                if (mine.equals(asked)) return true;
                if (asked != null && asked.startsWith(askedBy) && now - page.responseTime() < A_WHILE_MILLIS) others.add(asked);
            }
            return others.size() < ASKED_IN_A_WHILE;
        }

        /**
         * The request goes out now. If the filters had it go elsewhere after the cache looked, what is
         * stored is no answer to it, and the server it goes to must not be asked, nor able to say, that it
         * is ({@code 304}): the cache's own conditions are taken back. The client's stay.
         */
        @Override
        public void proxyToServerRequestSending() {
            if (candidate == null || !ofItsOwn()) return;
            if (validatorsAdded) {
                request.headers().remove("If-None-Match");
                request.headers().remove("If-Modified-Since");
            }
            validatorsAdded = false;
            candidate = null;
        }

        @Override
        public boolean streamsResponseWithoutRoom(HttpResponse response) {
            return true;
        }

        @Override
        public int responseBufferSizeInBytes(HttpResponse response) {
            if (!cacheable || ofItsOwn() || !storable(response)) return 0;
            return HttpUtil.getContentLength(response, -1) > maxEntrySize ? 0 : maxEntrySize;
        }

        @Override
        public HttpObject serverToProxyResponse(HttpObject httpObject) {
            if (!(httpObject instanceof HttpResponse res) || request == null || key == null) return httpObject;
            sawServerResponse = true;
            long now = clock.millis();
            int status = res.status().code();
            String method = request.method().name();
            if (!SAFE_METHODS.contains(method)) {
                if (status < 400 && !"not-shared".equals(bypassed)) invalidate(res);
                return httpObject;
            }
            if (bypassed != null) return tag(res, "fwd=bypass; detail=" + bypassed);
            if (!cacheable && !head) return httpObject;
            if (status == 304 && candidate != null && validatorsAdded) {
                boolean of = isOf(res.headers(), candidate);
                CachedResponse updated = of ? candidate.revalidated(res.headers(), request, own, ownNames, requestTime, now) : candidate;
                // (One of another page is no word on this one, whose bytes its fields do not describe. This client is
                // given what the server was asked about. The next one's request goes out without conditions.)
                if (of) revalidated(updated, now);
                else drop();
                revalidations.incrementAndGet();
                answered = true;
                store.used(updated);
                FullHttpResponse page = updated.toResponse(now, head);
                page.headers().remove("Set-Cookie");
                page.headers().add("Set-Cookie", res.headers().getAll("Set-Cookie"));
                return tag(page, "fwd=stale; fwd-status=304");
            }
            if (status == 304 && candidate != null) {
                // (To the client's own conditions: what it has may be the stored response.)
                if (isOf(res.headers(), candidate)) {
                    revalidated(candidate.revalidated(res.headers(), request, own, ownNames, requestTime, now), now);
                }
                candidate.describeStored(res.headers());
            }
            if (head && candidate != null && HEAD_TELLS.contains(status)) headAnswered(status, res.headers(), now);
            if (status >= 500 && candidate != null && withinStaleIfError(candidate, now)) {
                staleServed.incrementAndGet();
                answered = true;
                store.used(candidate);
                return tag(candidate.toResponse(now, head), "fwd=stale; fwd-status=" + status + "; detail=stale-if-error");
            }
            String fwd = candidate != null ? "fwd=stale" : "fwd=miss";
            if (cacheable && !ofItsOwn() && res instanceof FullHttpResponse full && storable(full)
                    && full.content().length <= maxEntrySize) {
                CachedResponse fresh = new CachedResponse(entry(key, toldHost), varyValues(full.headers(), request, own, ownNames), status,
                        full.status().reasonPhrase(), full.headers(), full.content(), requestTime, now);
                boolean[] room = {true};
                // (Under the lock: of many at once, each knows of those stored before it.)
                if (underLock(key, () -> !invalidated() && (room[0] = roomForAsked(now)) && store.put(fresh, known))) {
                    stores.incrementAndGet();
                    return tag(res, fwd + "; stored");
                }
                if (!room[0]) {
                    if (saidTooMany.compareAndSet(false, true)) {
                        LOG.log(System.Logger.Level.WARNING, "a page is not kept, as filters set request headers to another value nearly"
                                + " each time: " + String.join(", ", new java.util.TreeSet<>(ownNames)) + ". If your servers' pages do not depend on"
                                + " one, name it with --cache-harmless-headers (HttpCache.Builder.harmlessFields). This is said once");
                    }
                    return tag(res, fwd + "; detail=many-variants");
                }
            }
            return tag(res, fwd);
        }

        @Override
        public HttpResponse proxyToServerFailure(ProxyFailure failure) {
            // (Without a candidate the request may not even have got here: a body refused as it was gathered.)
            if (candidate == null) return null;
            // (Refused by where its name led, the server is no unreachable one.)
            boolean refused = ctx != null && ctx.sharedCacheUrl(request).isEmpty() || ctx != null && ctx.hasOwnUpstream();
            if (!answered && !sawServerResponse && !tooLarge() && !refused) {
                if (unreachable(failure) && mayBeStale(candidate, true)) {
                    staleServed.incrementAndGet();
                    hits.incrementAndGet();
                    answered = true;
                    store.used(candidate);
                    return tag(candidate.toResponse(clock.millis(), head), "hit; detail=server-unreachable");
                }
            }
            return null;
        }

        /**
         * Whether {@code stored} may be used stale at all: for {@code max-stale}, or {@code onError} for a
         * server that cannot be reached or that answers an error (RFC 9111 section 4.2.4).
         */
        private boolean mayBeStale(CachedResponse stored, boolean onError) {
            if (onError && (!serveStaleOnError || requestCc.has("no-cache"))) return false;
            // (With an ETag alone, the server said to ask it each time, and not whom the response is for.)
            return !revalidationRequired(stored.cacheControl()) && (!shared || saysHowLong(stored.headersUnsafe()));
        }

        /** Whether no connection to the server was made: a client's request cannot bring that about. */
        private boolean unreachable(ProxyFailure failure) {
            return failure instanceof ProxyFailure.UnresolvedHost || failure instanceof ProxyFailure.ConnectFailed
                    || failure instanceof ProxyFailure.TlsFailed;
        }

        /**
         * Whether the server did answer, with a response too large for a filter that must see it whole
         * ({@link HttpFilters#refusesResponseOverBuffer}): no failure of the server's to cover for.
         */
        private boolean tooLarge() {
            return ctx != null && ctx.responseCodeDetails().filter("proxy_failure:response_too_large"::equals).isPresent();
        }

        private HttpResponse serve(CachedResponse stored, long now, String status) {
            store.used(stored);
            return answer(stored.toResponse(now, head), status);
        }

        private HttpResponse answer(FullHttpResponse response, String status) {
            answered = true;
            tag(response, status);
            return response;
        }

        /**
         * Whether the exchange has a per-route compression config ({@link
         * org.microproxy.extras.ResponseCompressor.PerRoute}): off, or other settings than the
         * compressor's own.
         */
        private boolean compressionOverridden() {
            return ctx != null && ctx.filterConfig(org.microproxy.extras.ResponseCompressor.PerRoute.class).isPresent();
        }

        /**
         * Whether a response with {@code cc} may be shared though the request's fields say who the client
         * is. For {@code Authorization} RFC 9111 section 3.5 names what permits it. A {@code Cookie} needs a
         * response that says it is for all: servers send {@code must-revalidate} with the pages behind a
         * session's cookie, too. So it is with the user whom a relay names to its agent: a server that makes
         * pages by it need not know that they are kept.
         */
        private boolean allows(CacheControl cc, HttpRequest req) {
            if (cc.has("public") || cc.has("s-maxage")) return true;
            // (A token that the proxy verified may be in no field any more. Without a context, who can tell.)
            return ctx != null && ctx.verifiedIdentity().isEmpty() && !req.headers().contains("Cookie")
                    && !req.headers().contains(org.microproxy.AgentOptions.USER_HEADER)
                    && !(ctx instanceof org.microproxy.impl.RelayedUser relay && relay.hasRelayedUser())
                    && (!req.headers().contains("Authorization") || cc.has("must-revalidate"));
        }

        /**
         * Whether the exchange was granted destinations of its own, or its filters gave it a server
         * of its own ({@link FlowContext#hasOwnUpstream}): its response may come from a server
         * that other exchanges must not reach, and the key, the URL, does not tell them apart.
         */
        private boolean ofItsOwn() {
            return ctx != null && (!ctx.getDestinationAllowance().isEmpty() || ctx.hasOwnUpstream());
        }

        /** Has the store keep what the server said of the {@link #candidate}: what it is now, or that it may not be kept. */
        private void revalidated(CachedResponse updated, long now) {
            if (!storable(updated.toResponse(now, false))) drop();
            else if (speaksForAll()) underLock(key, () -> store.replace(candidate, updated, known));
        }

        /** The {@link #candidate} is not to be given out any more. */
        private void drop() {
            if (speaksForAll()) underLock(key, () -> store.replace(candidate, null, known));
        }

        /** Whether the answer says something for others: not one that came for this exchange alone, or that it wants not stored. */
        private boolean speaksForAll() {
            return !ofItsOwn() && !requestCc.has("no-store");
        }

        /** Whether an unsafe request removed the URL's entries since the cache looked: what was asked for before is outdated. */
        private boolean invalidated() {
            return invalidations[slot(key)] > asked;
        }

        /**
         * Whether a {@code 304} is about {@code stored}, by the validators it brings (RFC 9111 section 4.3.4): a
         * strong {@code ETag} must be that one's, a weak one, or a {@code Last-Modified} without any, must
         * agree with it. (The stored one may be weak where the server's is strong: the proxy has compressed the
         * response, and made it so.)
         *
         * <p>Many servers send none. If the cache asked, the server was asked about exactly this one, and says
         * nothing that points to another: it is about this one, also in that it may not be kept any more.
         * If the client asked, it is if that asked about this one alone.
         */
        private boolean isOf(HttpHeaders notModified, CachedResponse stored) {
            String etag = stored.header("ETag");
            String modified = stored.header("Last-Modified");
            String saidEtag = notModified.get("ETag");
            String saidModified = notModified.get("Last-Modified");
            if (saidEtag != null && (etag != null || !weak(saidEtag))) return opaque(saidEtag).equals(opaque(etag));
            if (saidModified != null) return modified != null && saidModified.strip().equals(modified.strip());
            if (validatorsAdded) return saidEtag == null;
            List<String> asked = request.headers().getAll("If-None-Match");
            if (!asked.isEmpty()) return etag != null && asked.size() == 1 && opaque(asked.getFirst()).equals(opaque(etag));
            String since = request.headers().get("If-Modified-Since");
            return since != null && modified != null && since.strip().equals(modified.strip());
        }

        /** The server answered a {@code HEAD}: the stored page is as it says, or is outdated (RFC 9111 section 4.3.5). */
        private void headAnswered(int status, HttpHeaders now, long time) {
            String etag = candidate.header("ETag");
            boolean same = status == candidate.status() && opaque(now.get("ETag")).equals(opaque(etag))
                    && Objects.equals(now.get("Last-Modified"), candidate.header("Last-Modified"));
            // (The length of another coding says nothing: the proxy may have compressed what is stored, which made its
            // ETag weak. With a strong one, another coding is another page.)
            if (Objects.equals(now.get("Content-Encoding"), candidate.header("Content-Encoding"))) {
                String length = now.get(HttpHeaderNames.CONTENT_LENGTH);
                same &= length == null || length.strip().equals(String.valueOf(candidate.bodyLength()));
            } else {
                same &= weak(etag);
            }
            if (same) revalidated(candidate.revalidated(now, request, own, ownNames, requestTime, time), time);
            else drop();
        }

        private boolean storable(HttpResponse res) {
            if (ctx != null && ctx.isResponseEndedByConnection()) return false;
            if (!STORABLE_STATUSES.contains(res.status().code())) return false;
            if (requestCc.has("no-store")) return false;
            CacheControl cc = CacheControl.of(res.headers(), false);
            if (cc.has("no-store") || (shared && cc.has("private"))) return false;
            if (shared && !allows(cc, request)) return false;
            if (varyNames(res.headers()).contains("*")) return false;
            // (RFC 9111 lets a shared cache store it with public. Its cookie would be everybody's.)
            if (res.headers().contains("Set-Cookie") && (shared || !cc.has("public"))) return false;
            // (A page made for one address, an administrator's, would else go to all: servers do not say so.)
            boolean explicit = cc.has("max-age") || (shared && cc.has("s-maxage")) || cc.has("public")
                    || res.headers().contains("Expires");
            // (Nothing would ever let it be used but a failure: whom it was for, the server does not say.)
            if (shared && !explicit && toldAddress) return false;
            if (shared && !explicit && !saysHowLong(res.headers()) && !res.headers().contains("ETag")) return false;
            return explicit || HEURISTIC_STATUSES.contains(res.status().code());
        }

        private boolean withinStaleIfError(CachedResponse stored, long now) {
            long window = Math.max(stored.cacheControl().seconds("stale-if-error"), requestCc.seconds("stale-if-error"));
            if (window < 0 || !mayBeStale(stored, true)) return false;
            long staleness = stored.currentAge(now) - lifetime(stored);
            return staleness <= window * 1000;
        }

        private void invalidate(HttpResponse res) {
            told(request.headers());
            remove(key, toldHost);
            for (String field : List.of("Location", "Content-Location")) {
                String value = res.headers().get(field);
                if (value == null) continue;
                try {
                    URI base = URI.create(key);
                    String target = canonicalUrl(base.resolve(value.strip()).toString());
                    if (origin(key).equals(origin(target))) remove(target, toldHost);
                } catch (IllegalArgumentException e) {
                    // Not a usable URL; nothing to invalidate.
                }
            }
        }
    }

    // ---------------------------------------------------------------------------------------

    private void remove(String url, String host) {
        underLock(url, () -> {
            invalidations[slot(url)] = steps.incrementAndGet();
            store.remove(entry(url, host));
            return true;
        });
    }

    /** Runs {@code step} with the lock of {@code url}'s slot. */
    private boolean underLock(String url, BooleanSupplier step) {
        java.util.concurrent.locks.ReentrantLock lock = locks[slot(url) % locks.length];
        lock.lock();
        try {
            return step.getAsBoolean();
        } finally {
            lock.unlock();
        }
    }

    private int slot(String url) {
        long hash = 0;
        for (int i = 0; i < url.length(); i++) hash = (hash + url.charAt(i) + 1) * slotFactor;
        return (int) ((hash ^ hash >>> 32) >>> 20 & invalidations.length - 1);
    }

    private static boolean weak(String etag) {
        return etag != null && etag.strip().startsWith("W/");
    }

    /** An {@code ETag} without its mark for a weak one; empty for none. */
    private static String opaque(String etag) {
        if (etag == null) return "";
        String e = etag.strip();
        return e.startsWith("W/") ? e.substring(2) : e;
    }

    private long lifetime(CachedResponse r) {
        return r.freshnessLifetime(shared, heuristicFraction, maxHeuristicMillis);
    }

    /** Directives that forbid serving the response stale, even when the server is unreachable. */
    private boolean revalidationRequired(CacheControl cc) {
        return cc.has("must-revalidate") || cc.has("no-cache")
                || (shared && (cc.has("proxy-revalidate") || cc.has("s-maxage")));
    }

    private <T extends HttpResponse> T tag(T response, String status) {
        response.headers().add("Cache-Status", name + "; " + status);
        return response;
    }

    private static FullHttpResponse gatewayTimeout(String reason) {
        byte[] body = ("504 Gateway Timeout: " + reason + "\n").getBytes(StandardCharsets.UTF_8);
        FullHttpResponse r = new Answer(HttpResponseStatus.valueOf(504), body);
        r.headers().set(HttpHeaderNames.CONTENT_TYPE, "text/plain; charset=utf-8");
        r.headers().set("Content-Length", String.valueOf(body.length));
        return r;
    }

    /** Whether the server says, or lets the cache work out, how long its response may be used. */
    private static boolean saysHowLong(HttpHeaders headers) {
        CacheControl cc = CacheControl.of(headers, false);
        return cc.has("max-age") || cc.has("s-maxage") || cc.has("public") || headers.contains("Expires")
                || headers.contains("Last-Modified");
    }

    private static boolean isConditional(HttpRequest req) {
        HttpHeaders h = req.headers();
        return h.contains("If-None-Match") || h.contains("If-Modified-Since") || h.contains("If-Match")
                || h.contains("If-Unmodified-Since") || h.contains("If-Range");
    }

    static List<String> varyNames(HttpHeaders headers) {
        return headers.getAllElements("Vary").stream().map(s -> s.strip().toLowerCase(Locale.ROOT)).toList();
    }

    /**
     * The request's values for the fields the response varies on, and {@code own}, whose names begin with a colon.
     * Not those of {@code ownNames}: {@link #ASKED} tells them apart, and one may be a login that a filter added.
     */
    static Map<String, String> varyValues(HttpHeaders response, HttpRequest request, Map<String, String> own, Set<String> ownNames) {
        Map<String, String> values = new HashMap<>();
        for (String name : varyNames(response)) {
            if (!name.startsWith(":") && !ownNames.contains(name)) values.put(name, normalized(request.headers(), name));
        }
        values.putAll(own);
        return values;
    }

    private static String normalized(HttpHeaders headers, String name) {
        List<String> all = headers.getAll(name);
        if (all.isEmpty()) return null;
        return String.join(", ", all).strip().replaceAll("\\s+", " ");
    }

    /** The most recently stored variant that matches the request. */
    static CachedResponse select(List<CachedResponse> variants, HttpRequest request, Map<String, String> own) {
        for (CachedResponse r : variants) {
            if (varies(r.vary(), request, own)) return r;
        }
        return null;
    }

    /** Whether {@code request} has the values of a variant's {@code vary} fields. */
    private static boolean varies(Map<String, String> vary, HttpRequest request, Map<String, String> own) {
        if (!vary.entrySet().containsAll(own.entrySet())) return false;
        for (Map.Entry<String, String> e : vary.entrySet()) {
            String name = e.getKey();
            if (!Objects.equals(e.getValue(), name.startsWith(":") ? own.get(name) : normalized(request.headers(), name))) return false;
        }
        return true;
    }

    /**
     * One form for the URLs of one resource, so that a response is found, replaced and removed whichever
     * way a client writes them (RFC 9110 section 4.2.3): the scheme and the host in lower case, an
     * international name in ASCII, an IPv6 address in one spelling, no default port, and {@code /} for
     * an empty path. The path and the query stay as they are, as does a host's final dot: with DNS
     * search domains, that may be another server.
     */
    static String canonicalUrl(String url) {
        int end = url.indexOf("://");
        if (end < 0) return url;
        String scheme = url.substring(0, end).toLowerCase(Locale.ROOT);
        int from = end + 3;
        int to = from;
        while (to < url.length() && "/?#".indexOf(url.charAt(to)) < 0) to++;
        String host = url.substring(from, to);
        String rest = url.substring(to);
        if (!rest.startsWith("/")) rest = "/" + rest;
        int colon = host.lastIndexOf(':');
        String port = "";
        if (colon > host.lastIndexOf(']')) {
            try {
                int number = colon == host.length() - 1 ? -1 : Integer.parseInt(host.substring(colon + 1));
                if (number >= 0 && number != (scheme.equals("https") ? 443 : 80)) port = ":" + number;
                host = host.substring(0, colon);
            } catch (NumberFormatException e) {
                return url;
            }
        }
        if (host.startsWith("[") && host.endsWith("]")) {
            java.net.InetAddress literal = org.microproxy.DestinationPolicy.parseLiteral(host.substring(1, host.length() - 1));
            if (literal instanceof java.net.Inet6Address) host = "[" + literal.getHostAddress() + "]";
        } else if (host.indexOf('@') < 0) {
            try {
                host = java.net.IDN.toASCII(host, java.net.IDN.ALLOW_UNASSIGNED);
            } catch (IllegalArgumentException e) {
                // No valid name: as it is written.
            }
        }
        return scheme + "://" + host.toLowerCase(Locale.ROOT) + port + rest;
    }

    /** The scheme and authority of a {@linkplain #canonicalUrl canonical} URL. */
    private static String origin(String url) {
        int from = url.indexOf("://");
        return from < 0 ? url : url.substring(0, Math.max(from + 3, url.indexOf('/', from + 3)));
    }

    static String absoluteUrl(HttpRequest request, FlowContext ctx) {
        String uri = request.uri();
        String lower = uri.toLowerCase(Locale.ROOT);
        if (lower.startsWith("http://") || lower.startsWith("https://")) {
            return uri;
        }
        String host = request.headers().get(HttpHeaderNames.HOST, "");
        String scheme = ctx != null && ctx.getClientSslSession() != null ? "https" : "http";
        return scheme + "://" + host + (uri.startsWith("/") ? uri : "/" + uri);
    }
}

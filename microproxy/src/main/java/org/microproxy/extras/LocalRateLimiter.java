package org.microproxy.extras;

import java.lang.System.Logger.Level;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Comparator;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.LongAdder;
import java.util.function.BiFunction;
import java.util.function.BiPredicate;
import java.util.function.LongSupplier;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.microproxy.FlowContext;
import org.microproxy.HttpFilters;
import org.microproxy.HttpFiltersBuilder.Body;
import org.microproxy.HttpFiltersSource;
import org.microproxy.ResponseFlag;
import org.microproxy.SelectiveFilters;
import org.microproxy.http.DefaultFullHttpResponse;
import org.microproxy.http.FullHttpResponse;
import org.microproxy.http.HttpHeaderNames;
import org.microproxy.http.HttpObject;
import org.microproxy.http.HttpRequest;
import org.microproxy.http.HttpResponse;
import org.microproxy.http.HttpResponseStatus;
import org.microproxy.http.HttpVersion;
import org.microproxy.stats.StatsRegistry;
import org.microproxy.stats.StatsSource;

/**
 * Limits the rate of requests per key with a token bucket, as Envoy's local rate limit filter
 * does: per client address by default, or per {@code Host}, authenticated user, request header, or
 * any key a {@linkplain Builder#key key function} derives from the request and its client
 * connection. A request that finds its key's bucket empty is answered with {@code 429 Too Many
 * Requests} and the {@code RL} response flag.
 *
 * <pre>{@code
 * LocalRateLimiter limiter = LocalRateLimiter.builder()
 *         .maxTokens(100)                            // the burst: a key's bucket starts full
 *         .tokensPerFill(10)                         // default: maxTokens
 *         .fillInterval(Duration.ofSeconds(1))
 *         .key(LocalRateLimiter.byUser())             // default: the client's IP address
 *         .when((request, flow) -> request.uri().contains("/api/"))
 *         .responseHeaders(true)                     // x-ratelimit-limit, -remaining, -reset
 *         .build();
 * MicroProxy.bootstrap().plusFiltersSource(limiter).start();
 * }</pre>
 *
 * <p>How a request is counted:
 *
 * <ul>
 *   <li>Each key has a bucket of up to {@link Builder#maxTokens} tokens, full when the key is
 *       first seen. Every {@link Builder#fillInterval} the bucket gains {@link
 *       Builder#tokensPerFill} tokens, up to the maximum. A request takes one token, or is over
 *       the limit when there is none.
 *   <li>The decision is made in {@link HttpFilters#clientToProxyRequest} for the request head,
 *       which runs after proxy authentication ({@link #byUser()} sees the authenticated user) and
 *       after the filters before this one in a chain. A key a filter or script computes (for
 *       example a header it sets) is therefore seen only when the limiter comes <em>after</em>
 *       that filter: {@code HttpFiltersChain.of(script, limiter)}. The launcher places the limiter
 *       of {@code --local-rate-limit} after its scripts.
 *   <li>{@link Builder#when} scopes the limiter to some requests (Envoy's per-route limit);
 *       others are not counted at all. A {@code null} key leaves the request unlimited too.
 *   <li>A {@code CONNECT} is one request; the requests inside an intercepted session are counted
 *       one by one.
 * </ul>
 *
 * <p>At most {@link Builder#maxKeys} keys are tracked. When a new key would pass that, the
 * buckets that are full again are dropped (a dropped key that comes back gets the full bucket it
 * would have had), then, if that is not enough, the least recently used ones. A key dropped while
 * its bucket was not full starts again with a full one. A key longer than 64 characters is kept as
 * its SHA-256 digest, so each tracked key takes a bounded amount of memory however long the header
 * or host it comes from.
 *
 * <p>The limiter only reads request heads ({@link SelectiveFilters}), so bodies keep the proxy's
 * fast path. This is a request-rate limit, unrelated to {@code withThrottling}, which limits
 * bandwidth.
 */
public final class LocalRateLimiter implements HttpFiltersSource, StatsSource {

    private static final System.Logger LOG = System.getLogger(LocalRateLimiter.class.getName());

    /** Envoy's response code details for a request its local rate limit refused. */
    static final String DETAILS = "local_rate_limited";

    /** The longest key kept as it is; longer ones are kept as their digest ({@link #storedKey}). */
    static final int MAX_KEY_CHARS = 64;

    /** Starts the stored form of a key that is a digest; never the start of a key kept as it is. */
    private static final char DIGEST_MARK = '#';

    private final long maxTokens;
    private final long tokensPerFill;
    private final long fillNanos;
    private final BiFunction<HttpRequest, FlowContext, String> keyFunction;
    private final BiPredicate<HttpRequest, FlowContext> when;
    private final boolean shadow;
    private final boolean responseHeaders;
    private final HttpResponseStatus status;
    private final int maxKeys;
    private final LongSupplier clock;

    private final Map<String, Bucket> buckets = new ConcurrentHashMap<>();
    private final Object evictionLock = new Object();
    private final LongAdder enabled = new LongAdder();
    private final LongAdder ok = new LongAdder();
    private final LongAdder rateLimited = new LongAdder();
    private final LongAdder enforced = new LongAdder();

    private LocalRateLimiter(Builder b) {
        maxTokens = b.maxTokens;
        tokensPerFill = b.tokensPerFill > 0 ? b.tokensPerFill : b.maxTokens;
        fillNanos = b.fillInterval.toNanos();
        keyFunction = b.key;
        when = b.when;
        shadow = b.shadow;
        responseHeaders = b.responseHeaders;
        status = HttpResponseStatus.valueOf(b.status);
        maxKeys = b.maxKeys;
        clock = b.clock;
    }

    /**
     * Starts a builder; {@link Builder#maxTokens} and {@link Builder#fillInterval} must be set.
     *
     * @return a new builder
     */
    public static Builder builder() {
        return new Builder();
    }

    /**
     * Starts a builder from a compact spec, as {@code --local-rate-limit} and the {@code
     * local_rate_limit} property take it: {@code <tokens>/<interval>} followed by optional
     * comma-separated options:
     *
     * <ul>
     *   <li>{@code <tokens>/<interval>}: {@code tokens} tokens every {@code interval}, which is a
     *       number with {@code ms}, {@code s}, {@code m} or {@code h} (seconds without a unit; a
     *       bare unit means one of it): {@code 100/1s}, {@code 100/s}, {@code 5/500ms}, {@code
     *       1000/1h};
     *   <li>{@code key=client} (the default), {@code key=host}, {@code key=user} or {@code
     *       key=header:<name>};
     *   <li>{@code burst=<n>}: the bucket's size ({@link Builder#maxTokens}) when it differs from
     *       {@code tokens} (at least {@code tokens});
     *   <li>{@code headers}: send {@code x-ratelimit-*} headers ({@link Builder#responseHeaders}).
     * </ul>
     *
     * @param spec the spec, such as {@code 100/1s,key=header:x-api-key}
     * @return a builder configured by {@code spec}
     * @throws IllegalArgumentException if the spec is malformed
     */
    public static Builder parse(String spec) {
        String[] parts = Objects.requireNonNull(spec, "spec").strip().split(",");
        String rate = parts[0].strip();
        int slash = rate.indexOf('/');
        if (slash <= 0) throw new IllegalArgumentException("expected <tokens>/<interval>, such as 100/1s: " + spec);
        long tokens;
        try {
            tokens = Long.parseLong(rate.substring(0, slash).strip());
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException("not a number of tokens: " + rate.substring(0, slash), e);
        }
        if (tokens <= 0) throw new IllegalArgumentException("tokens must be positive: " + spec);
        Builder b = builder().tokensPerFill(tokens).maxTokens(tokens).fillInterval(interval(rate.substring(slash + 1)));
        for (int i = 1; i < parts.length; i++) {
            String option = parts[i].strip();
            String lower = option.toLowerCase(Locale.ROOT);
            if (lower.equals("headers")) {
                b.responseHeaders(true);
            } else if (lower.startsWith("burst=")) {
                long burst;
                try {
                    burst = Long.parseLong(option.substring(6).strip());
                } catch (NumberFormatException e) {
                    throw new IllegalArgumentException("not a burst size: " + option, e);
                }
                if (burst < tokens) {
                    throw new IllegalArgumentException("burst must be at least the tokens per interval (" + tokens + "): " + option);
                }
                b.maxTokens(burst);
            } else if (lower.startsWith("key=")) {
                String key = option.substring(4).strip();
                String k = key.toLowerCase(Locale.ROOT);
                if (k.equals("client")) {
                    b.key(byClientIp());
                } else if (k.equals("host")) {
                    b.key(byHost());
                } else if (k.equals("user")) {
                    b.key(byUser());
                } else if (k.startsWith("header:") && !key.substring(7).isBlank()) {
                    b.key(byHeader(key.substring(7).strip()));
                } else {
                    throw new IllegalArgumentException("unknown key " + key + "; expected client, host, user or header:<name>");
                }
            } else {
                throw new IllegalArgumentException("unknown option " + option
                        + "; expected key=..., burst=<n> or headers");
            }
        }
        return b;
    }

    private static final Pattern INTERVAL = Pattern.compile("(\\d*)\\s*(ms|s|m|h)?");

    private static Duration interval(String value) {
        String v = value.strip().toLowerCase(Locale.ROOT);
        Matcher m = INTERVAL.matcher(v);
        if (v.isEmpty() || !m.matches()) {
            throw new IllegalArgumentException("not an interval (such as 1s, 500ms, m): " + value);
        }
        long n;
        try {
            n = m.group(1).isEmpty() ? 1 : Long.parseLong(m.group(1));
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException("not an interval: " + value, e);
        }
        String unit = m.group(2) == null ? "s" : m.group(2);
        Duration d = switch (unit) {
            case "ms" -> Duration.ofMillis(n);
            case "m" -> Duration.ofMinutes(n);
            case "h" -> Duration.ofHours(n);
            default -> Duration.ofSeconds(n);
        };
        if (d.isZero()) throw new IllegalArgumentException("the interval must be positive: " + value);
        return d;
    }

    /**
     * Keys requests by the client's IP address (the default).
     *
     * @return a function extracting the client IP key
     */
    public static BiFunction<HttpRequest, FlowContext, String> byClientIp() {
        return (request, flow) -> clientIp(flow);
    }

    /**
     * Keys requests by the host they go to, lower-cased and without the port: the {@code CONNECT}
     * target, the absolute URI's host, or the {@code Host} header.
     *
     * @return a function extracting the lower-case destination host key
     */
    public static BiFunction<HttpRequest, FlowContext, String> byHost() {
        return (request, flow) -> ConcurrencyLimiter.targetHost(request);
    }

    /**
     * Keys requests by the authenticated user ({@code flow.getClientDetails().getUserName()}), or
     * by the client's IP address for clients that did not authenticate.
     *
     * @return a function extracting the authenticated-user or client-IP key
     */
    public static BiFunction<HttpRequest, FlowContext, String> byUser() {
        return (request, flow) -> {
            String user = flow.getClientDetails().getUserName();
            return user != null ? user : clientIp(flow);
        };
    }

    /**
     * Keys requests by the value of request header {@code name}, as the request reaches the
     * limiter: a filter or script before it may have set it. Requests without the header are not
     * limited.
     *
     * @param name the header's name, matched without regard to case
     * @return a function extracting the header's value, or {@code null} when it is absent
     */
    public static BiFunction<HttpRequest, FlowContext, String> byHeader(String name) {
        Objects.requireNonNull(name, "name");
        if (name.isBlank()) throw new IllegalArgumentException("blank header name");
        String header = name.strip();
        return (request, flow) -> request.headers().get(header);
    }

    private static String clientIp(FlowContext flow) {
        InetSocketAddress address = flow.getClientAddress();
        if (address == null) return "unknown";
        return address.getAddress() != null ? address.getAddress().getHostAddress() : address.getHostString();
    }

    /** {@return the size of each key's bucket: the burst a key may send at once} */
    public long maxTokens() {
        return maxTokens;
    }

    /** {@return the tokens each key's bucket gains every {@link #fillInterval()}} */
    public long tokensPerFill() {
        return tokensPerFill;
    }

    /** {@return how often buckets gain {@link #tokensPerFill()} tokens} */
    public Duration fillInterval() {
        return Duration.ofNanos(fillNanos);
    }

    /** {@return whether requests over the limit are only counted, never refused} */
    public boolean shadow() {
        return shadow;
    }

    /** {@return whether responses carry {@code x-ratelimit-limit}, {@code -remaining} and {@code -reset}} */
    public boolean responseHeaders() {
        return responseHeaders;
    }

    /**
     * Starts a builder with this limiter's settings, to build a limiter that differs in some of
     * them (as the launcher's {@code --local-rate-limit-shadow} does for a limiter from {@code
     * --config}). The new limiter shares no keys or counts with this one.
     *
     * @return a new builder with this limiter's settings
     */
    public Builder toBuilder() {
        Builder b = new Builder();
        b.maxTokens = maxTokens;
        b.tokensPerFill = tokensPerFill;
        b.fillInterval = Duration.ofNanos(fillNanos);
        b.key = keyFunction;
        b.when = when;
        b.shadow = shadow;
        b.responseHeaders = responseHeaders;
        b.status = status.code();
        b.maxKeys = maxKeys;
        b.clock = clock;
        return b;
    }

    /** {@return the number of keys tracked now} */
    int trackedKeys() {
        return buckets.size();
    }

    /** {@return the characters of the keys tracked now, as stored} */
    long trackedKeyChars() {
        long chars = 0;
        for (String key : buckets.keySet()) chars += key.length();
        return chars;
    }

    /**
     * The form {@code key} is tracked in: itself when it has at most {@link #MAX_KEY_CHARS}
     * characters, otherwise {@code #} and the base64url SHA-256 digest of its UTF-8 bytes (44
     * characters). A short key that starts with {@code #} is hashed too, so no key kept as it is can
     * be spelled like the digest of another.
     */
    static String storedKey(String key) {
        if (key.length() <= MAX_KEY_CHARS && (key.isEmpty() || key.charAt(0) != DIGEST_MARK)) return key;
        MessageDigest sha256;
        try {
            sha256 = MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("every Java platform has SHA-256", e);
        }
        byte[] digest = sha256.digest(key.getBytes(StandardCharsets.UTF_8));
        return DIGEST_MARK + Base64.getUrlEncoder().withoutPadding().encodeToString(digest);
    }

    @Override
    public HttpFilters filterRequest(HttpRequest originalRequest, FlowContext flowContext) {
        return new Exchange(flowContext);
    }

    /**
     * Registers the limiter's counters with {@code registry} under Envoy's names: {@code
     * <prefix>.enabled} (requests the limiter decided on), {@code <prefix>.ok} (those that had a
     * token), {@code <prefix>.rate_limited} (those that had none, refused or let through in shadow
     * mode) and {@code <prefix>.enforced} (those refused). A proxy with metrics registers the
     * limiters among its filters itself, as {@code http_local_rate_limit} ({@link StatsSource}).
     *
     * @param registry the registry to add the metrics to
     * @param prefix the names' prefix, such as {@code http_local_rate_limit}
     */
    @Override
    public void registerStats(StatsRegistry registry, String prefix) {
        registry.counter(prefix + ".enabled", "Requests the local rate limiter decided on", enabled::sum);
        registry.counter(prefix + ".ok", "Requests under the local rate limit", ok::sum);
        registry.counter(prefix + ".rate_limited", "Requests over the local rate limit, refused or not",
                rateLimited::sum);
        registry.counter(prefix + ".enforced", "Requests refused by the local rate limit", enforced::sum);
    }

    /** {@return {@code http_local_rate_limit}, the prefix a proxy registers the limiter's stats under} */
    @Override
    public String statsPrefix() {
        return "http_local_rate_limit";
    }

    /** {@return requests the limiter decided on since it was built} */
    public long enabledCount() {
        return enabled.sum();
    }

    /** {@return requests that had a token since the limiter was built} */
    public long okCount() {
        return ok.sum();
    }

    /** {@return requests over the limit since the limiter was built, refused or (shadow mode) not} */
    public long rateLimitedCount() {
        return rateLimited.sum();
    }

    /** {@return requests refused since the limiter was built} */
    public long enforcedCount() {
        return enforced.sum();
    }

    // ---------------------------------------------------------------------------------------
    // Buckets
    // ---------------------------------------------------------------------------------------

    /** One key's bucket. Guarded by itself; removed from the map when full or evicted. */
    private static final class Bucket {
        final String key;
        long tokens;
        /** When the bucket last gained tokens (or was created): fills come every interval after. */
        long lastFill;
        /** When a request last took from it; read only under the bucket's lock, as it moves. */
        long lastUsed;
        /** Taken out of the map: callers that still hold it must look the key up again. */
        boolean removed;

        Bucket(String key, long tokens, long now) {
            this.key = key;
            this.tokens = tokens;
            this.lastFill = now;
            this.lastUsed = now;
        }
    }

    /** The outcome for one request: whether it had a token, and the values for the headers. */
    record Decision(boolean allowed, long remaining, long resetSeconds) {}

    /** Adds the tokens of every whole interval since the last fill. Under the bucket's lock. */
    private void refill(Bucket b, long now) {
        long elapsed = now - b.lastFill;
        if (elapsed < fillNanos) return;
        long fills = elapsed / fillNanos;
        long missing = maxTokens - b.tokens;
        b.tokens = fills >= (missing + tokensPerFill - 1) / tokensPerFill ? maxTokens : b.tokens + fills * tokensPerFill;
        b.lastFill += fills * fillNanos;
    }

    /** Takes a token for {@code requestKey}, or reports that there is none. */
    Decision take(String requestKey) {
        String key = storedKey(requestKey);
        while (true) {
            long now = clock.getAsLong();
            Bucket b = bucketFor(key, now);
            synchronized (b) {
                if (b.removed) continue;
                refill(b, now);
                b.lastUsed = now;
                boolean allowed = b.tokens > 0;
                if (allowed) b.tokens--;
                long untilFill = Math.max(0, b.lastFill + fillNanos - now);
                return new Decision(allowed, b.tokens, (untilFill + TimeUnit.SECONDS.toNanos(1) - 1)
                        / TimeUnit.SECONDS.toNanos(1));
            }
        }
    }

    private Bucket bucketFor(String key, long now) {
        Bucket b = buckets.get(key);
        if (b != null) return b;
        if (buckets.size() >= maxKeys) evict(now);
        Bucket created = new Bucket(key, maxTokens, now);
        b = buckets.putIfAbsent(key, created);
        return b != null ? b : created;
    }

    /** A bucket that was not full, and when it was last used when eviction looked at it. */
    private record Candidate(Bucket bucket, long lastUsed) {}

    /**
     * Brings the map below {@link #maxKeys} with room to spare, so that eviction runs once per
     * many new keys: first by dropping the buckets that are full again (they are what a new
     * bucket would be), then the least recently used. The order is that of each bucket's {@code
     * lastUsed} as read under its lock: requests keep moving the live values, and a sort on them
     * would break its comparator's contract.
     */
    private void evict(long now) {
        synchronized (evictionLock) {
            if (buckets.size() < maxKeys) return;
            int target = maxKeys - Math.max(1, maxKeys / 10);
            List<Candidate> partial = new ArrayList<>();
            for (Bucket b : buckets.values()) {
                synchronized (b) {
                    if (b.removed) continue;
                    refill(b, now);
                    if (b.tokens >= maxTokens) {
                        remove(b);
                    } else {
                        partial.add(new Candidate(b, b.lastUsed));
                    }
                }
            }
            if (buckets.size() <= target) return;
            partial.sort(Comparator.comparingLong(Candidate::lastUsed));
            for (Candidate c : partial) {
                if (buckets.size() <= target) break;
                Bucket b = c.bucket();
                synchronized (b) {
                    if (!b.removed) remove(b);
                }
            }
            if (LOG.isLoggable(Level.DEBUG)) {
                LOG.log(Level.DEBUG, "local rate limiter tracked more than " + maxKeys
                        + " keys; dropped the least recently used ones that were not full");
            }
        }
    }

    /** Under the bucket's lock. */
    private void remove(Bucket b) {
        b.removed = true;
        buckets.remove(b.key, b);
    }

    private HttpResponse rejection(Decision d, FlowContext flow) {
        flow.addResponseFlag(ResponseFlag.RATE_LIMITED);
        flow.setResponseCodeDetails(DETAILS);
        FullHttpResponse response = new DefaultFullHttpResponse(HttpVersion.HTTP_1_1, status, DETAILS);
        response.headers().set(HttpHeaderNames.CONTENT_TYPE, "text/plain; charset=utf-8");
        response.headers().set(HttpHeaderNames.CONTENT_LENGTH, response.content().length);
        if (responseHeaders) addHeaders(response, d);
        return response;
    }

    private void addHeaders(HttpResponse response, Decision d) {
        response.headers().set("x-ratelimit-limit", Long.toString(maxTokens));
        response.headers().set("x-ratelimit-remaining", Long.toString(d.remaining()));
        response.headers().set("x-ratelimit-reset", Long.toString(d.resetSeconds()));
    }

    /** The limiter's filters for one exchange. */
    private final class Exchange implements SelectiveFilters {
        private final FlowContext flow;
        private boolean decided;
        private Decision decision;

        Exchange(FlowContext flow) {
            this.flow = flow;
        }

        @Override
        public boolean sees(Body stream) {
            return false;
        }

        @Override
        public HttpResponse clientToProxyRequest(HttpObject httpObject) {
            if (!(httpObject instanceof HttpRequest request) || decided) return null;
            decided = true;
            String key;
            try {
                if (when != null && !when.test(request, flow)) return null;
                key = keyFunction.apply(request, flow);
            } catch (RuntimeException e) {
                LOG.log(Level.WARNING, "local rate limit key or when() function failed; not limiting this request", e);
                return null;
            }
            if (key == null) return null;
            Decision d;
            try {
                d = take(key);
            } catch (RuntimeException e) {
                // Fail open, as for a failing key function: a limiter bug must not break requests.
                LOG.log(Level.WARNING, "local rate limiter failed; not limiting this request", e);
                return null;
            }
            enabled.increment();
            decision = d;
            if (d.allowed()) {
                ok.increment();
                return null;
            }
            rateLimited.increment();
            if (LOG.isLoggable(Level.DEBUG)) {
                LOG.log(Level.DEBUG, "[conn " + flow.getConnectionId() + "] over the local rate limit for " + key
                        + (shadow ? " (shadow mode: let through): " : ": ") + request.method() + " " + request.uri());
            }
            if (shadow) return null;
            enforced.increment();
            return rejection(d, flow);
        }

        @Override
        public HttpObject proxyToClientResponse(HttpObject httpObject) {
            Decision d = decision;
            if (responseHeaders && d != null && httpObject instanceof HttpResponse response) {
                addHeaders(response, d);
            }
            return httpObject;
        }
    }

    /** Configures a {@link LocalRateLimiter}. */
    public static final class Builder {
        private long maxTokens;
        private long tokensPerFill;
        private Duration fillInterval;
        private BiFunction<HttpRequest, FlowContext, String> key = byClientIp();
        private BiPredicate<HttpRequest, FlowContext> when;
        private boolean shadow;
        private boolean responseHeaders;
        private int status = 429;
        private int maxKeys = 100_000;
        private LongSupplier clock = System::nanoTime;

        private Builder() {}

        /**
         * The size of each key's bucket, which starts full: the most requests a key may send at
         * once. Required.
         *
         * @param maxTokens the bucket size, at least 1
         * @return this builder
         */
        public Builder maxTokens(long maxTokens) {
            if (maxTokens <= 0) throw new IllegalArgumentException("maxTokens must be positive: " + maxTokens);
            this.maxTokens = maxTokens;
            return this;
        }

        /**
         * The tokens a bucket gains every {@link #fillInterval}, up to {@link #maxTokens}; default
         * {@link #maxTokens}.
         *
         * @param tokensPerFill the tokens per fill, at least 1
         * @return this builder
         */
        public Builder tokensPerFill(long tokensPerFill) {
            if (tokensPerFill <= 0) throw new IllegalArgumentException("tokensPerFill must be positive: " + tokensPerFill);
            this.tokensPerFill = tokensPerFill;
            return this;
        }

        /**
         * How often buckets gain {@link #tokensPerFill} tokens. Required.
         *
         * @param fillInterval the interval, positive
         * @return this builder
         */
        public Builder fillInterval(Duration fillInterval) {
            if (fillInterval.isNegative() || fillInterval.isZero()) {
                throw new IllegalArgumentException("fillInterval must be positive: " + fillInterval);
            }
            this.fillInterval = fillInterval;
            return this;
        }

        /**
         * What requests are counted by: the client's IP address by default ({@link
         * #byClientIp()}), or {@link #byHost()}, {@link #byUser()}, {@link #byHeader(String)} or
         * any function of the request head and client connection. A {@code null} key leaves the
         * request unlimited.
         *
         * @param key the function assigning each request to a bucket
         * @return this builder
         */
        public Builder key(BiFunction<HttpRequest, FlowContext, String> key) {
            this.key = Objects.requireNonNull(key);
            return this;
        }

        /**
         * Limits only the requests {@code when} accepts (Envoy's per-route rate limit); the
         * others are not counted. Default: every request.
         *
         * @param when the predicate on the request head and client connection
         * @return this builder
         */
        public Builder when(BiPredicate<HttpRequest, FlowContext> when) {
            this.when = Objects.requireNonNull(when);
            return this;
        }

        /**
         * Counts requests over the limit ({@code rate_limited}) but lets them through, to try a
         * limit out before enforcing it.
         *
         * @param shadow whether to count excess requests while allowing them through
         * @return this builder
         */
        public Builder shadow(boolean shadow) {
            this.shadow = shadow;
            return this;
        }

        /**
         * Adds {@code x-ratelimit-limit} (the bucket size), {@code x-ratelimit-remaining} (the
         * tokens left) and {@code x-ratelimit-reset} (seconds until the next fill) to every
         * response of a limited request, refused or not. Default false, as in Envoy.
         *
         * @param responseHeaders whether to add the headers
         * @return this builder
         */
        public Builder responseHeaders(boolean responseHeaders) {
            this.responseHeaders = responseHeaders;
            return this;
        }

        /**
         * The status of the answer to a refused request; default {@code 429}.
         *
         * @param status a status from 400 to 599
         * @return this builder
         */
        public Builder status(int status) {
            if (status < 400 || status > 599) throw new IllegalArgumentException("status must be 4xx or 5xx: " + status);
            this.status = status;
            return this;
        }

        /**
         * The most keys tracked at once (default 100000). Past it, buckets that are full again
         * are dropped first, then the least recently used. A key longer than 64 characters is
         * tracked as its SHA-256 digest, so the keys take at most about {@code maxKeys} times 64
         * characters.
         *
         * @param maxKeys the limit, at least 1
         * @return this builder
         */
        public Builder maxKeys(int maxKeys) {
            if (maxKeys <= 0) throw new IllegalArgumentException("maxKeys must be positive: " + maxKeys);
            this.maxKeys = maxKeys;
            return this;
        }

        /** The time source, in nanoseconds; for tests. */
        Builder clock(LongSupplier clock) {
            this.clock = Objects.requireNonNull(clock);
            return this;
        }

        /**
         * Creates the configured rate limiter.
         *
         * @return the configured rate limiter
         * @throws IllegalStateException if {@link #maxTokens} or {@link #fillInterval} is not set,
         *     or {@link #tokensPerFill} exceeds {@link #maxTokens}
         */
        public LocalRateLimiter build() {
            if (maxTokens == 0 || fillInterval == null) {
                throw new IllegalStateException("a local rate limiter needs maxTokens and fillInterval");
            }
            if (tokensPerFill > maxTokens) {
                throw new IllegalStateException("tokensPerFill (" + tokensPerFill + ") exceeds maxTokens (" + maxTokens + ")");
            }
            return new LocalRateLimiter(this);
        }
    }
}

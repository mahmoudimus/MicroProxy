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
import org.microproxy.impl.IdentityText;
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
 *         .when((request, flow) -> HttpUtil.normalizedPath(request)
 *                 .map(p -> p.startsWith("/api/")).orElse(true))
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
 * <p>A filter or script may give an exchange a {@link PerRoute} config ({@link
 * FlowContext#setFilterConfig}), as Envoy's per-route local rate limit: it replaces this limiter's
 * settings and its {@link Builder#when} for the exchange, with buckets of its own, named by {@link
 * PerRoute#name()}; {@link PerRoute#DISABLED} leaves the exchange unlimited.
 *
 * <p>The limiter only reads request heads ({@link SelectiveFilters}), so bodies keep the proxy's
 * fast path. This is a request-rate limit, unrelated to {@code withThrottling}, which limits
 * bandwidth.
 */
public final class LocalRateLimiter implements HttpFiltersSource, StatsSource, org.microproxy.ConfigDumpSource {

    private static final System.Logger LOG = System.getLogger(LocalRateLimiter.class.getName());

    /** Envoy's response code details for a request its local rate limit refused. */
    static final String DETAILS = "local_rate_limited";

    /** The longest key kept as it is; longer ones are kept as their digest ({@link #storedKey}). */
    static final int MAX_KEY_CHARS = 64;

    /** Starts the stored form of a key that is a digest; never the start of a key kept as it is. */
    private static final char DIGEST_MARK = '#';

    /** Starts the stored form of a per-route key, and never the stored form of another key. */
    private static final char ROUTE_MARK = '\0';

    /**
     * The most per-route config names ({@link PerRoute#name()}) a limiter lists ({@link
     * #perRouteConfigs}); a new name past it takes the place of another. Limiting does not depend on it.
     */
    public static final int MAX_ROUTES = 1024;

    private final long maxTokens;
    private final long tokensPerFill;
    private final long fillNanos;
    private final Rate rate;
    private final BiFunction<HttpRequest, FlowContext, String> keyFunction;
    private final BiPredicate<HttpRequest, FlowContext> when;
    private final boolean shadow;
    private final boolean responseHeaders;
    private final HttpResponseStatus status;
    private final int maxKeys;
    private final LongSupplier clock;

    private final Map<String, Bucket> buckets = new ConcurrentHashMap<>();
    /** The per-route config last seen under each name; at most {@link #MAX_ROUTES}. Guarded by itself for changes. */
    private final Map<String, PerRoute> routes = new ConcurrentHashMap<>();
    private final Object evictionLock = new Object();
    private final LongAdder enabled = new LongAdder();
    private final LongAdder ok = new LongAdder();
    private final LongAdder rateLimited = new LongAdder();
    private final LongAdder enforced = new LongAdder();

    private LocalRateLimiter(Builder b) {
        maxTokens = b.maxTokens;
        tokensPerFill = b.tokensPerFill > 0 ? b.tokensPerFill : b.maxTokens;
        fillNanos = b.fillInterval.toNanos();
        rate = new Rate(maxTokens, tokensPerFill, fillNanos);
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
        long tokens = tokens(rate, spec);
        Builder b = builder().tokensPerFill(tokens).maxTokens(tokens)
                .fillInterval(interval(rate.substring(rate.indexOf('/') + 1)));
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
                b.key(keyFunction(keySpec(option.substring(4))));
            } else {
                throw new IllegalArgumentException("unknown option " + option
                        + "; expected key=..., burst=<n> or headers");
            }
        }
        return b;
    }

    /** The tokens of {@code <tokens>/<interval>}, checked with its interval. */
    private static long tokens(String rate, String spec) {
        int slash = rate.indexOf('/');
        if (slash <= 0) throw new IllegalArgumentException("expected <tokens>/<interval>, such as 100/1s: " + spec);
        long tokens;
        try {
            tokens = Long.parseLong(rate.substring(0, slash).strip());
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException("not a number of tokens: " + rate.substring(0, slash), e);
        }
        if (tokens <= 0) throw new IllegalArgumentException("tokens must be positive: " + spec);
        interval(rate.substring(slash + 1));
        return tokens;
    }

    /**
     * A key's spec as the limiter keeps it: {@code client}, {@code host}, {@code user} or {@code
     * header:<name>}, the kind in lower case.
     */
    private static String keySpec(String key) {
        String k = key.strip();
        String lower = k.toLowerCase(Locale.ROOT);
        if (lower.equals("client") || lower.equals("host") || lower.equals("user")) return lower;
        if (lower.startsWith("header:") && !k.substring(7).isBlank()) return "header:" + k.substring(7).strip();
        if (lower.startsWith("jwt:")) return "jwt:" + IdentityText.Reference.parse(k.substring(4));
        throw new IllegalArgumentException("unknown key " + key + "; expected client, host, user, header:<name> or"
                + " jwt:<provider>.<claim>");
    }

    /** The key function a {@link #keySpec} names. */
    private static BiFunction<HttpRequest, FlowContext, String> keyFunction(String spec) {
        return switch (spec) {
            case "client" -> byClientIp();
            case "host" -> byHost();
            case "user" -> byUser();
            default -> spec.startsWith("jwt:") ? byVerifiedClaim(spec.substring(4)) : byHeader(spec.substring(7));
        };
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
     * Keys requests by the host they go to, in one spelling ({@link org.microproxy.HostNames}) and
     * without the port: the {@code CONNECT} target, the absolute URI's host, or the {@code Host} header.
     * Inside a session it is the session's server, whatever the {@code Host} says ({@link
     * FlowContext#getServerAuthority}).
     *
     * @return a function extracting the destination host key
     */
    public static BiFunction<HttpRequest, FlowContext, String> byHost() {
        return ConcurrencyLimiter::targetHost;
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

    /**
     * Keys requests by a claim of the token the proxy verified ({@link
     * FlowContext#verifiedIdentity()}), and those without one by their client's IP address.
     *
     * @param claim the provider's name, a dot and the claim's name ({@link
     *     org.microproxy.VerifiedIdentity#claim}), such as {@code corp.sub}: another provider's
     *     identities have no such claim
     * @return a function extracting the claim, else the client's IP address
     * @throws IllegalArgumentException if that is no such name
     */
    public static BiFunction<HttpRequest, FlowContext, String> byVerifiedClaim(String claim) {
        IdentityText.Reference reference = IdentityText.Reference.parse(claim);
        return (request, flow) -> {
            String key = reference.key(flow);
            return key != null ? key : clientIp(flow);
        };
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
        boolean marked = !key.isEmpty() && (key.charAt(0) == DIGEST_MARK || key.charAt(0) == ROUTE_MARK);
        if (key.length() <= MAX_KEY_CHARS && !marked) return key;
        MessageDigest sha256;
        try {
            sha256 = MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("every Java platform has SHA-256", e);
        }
        byte[] digest = sha256.digest(key.getBytes(StandardCharsets.UTF_8));
        return DIGEST_MARK + Base64.getUrlEncoder().withoutPadding().encodeToString(digest);
    }

    /**
     * The stored form of {@code key} in the buckets named {@code name}: {@link #ROUTE_MARK} and the
     * {@link #storedKey} of the name and the key, which no other key's stored form starts with.
     */
    static String routeKey(String name, String key) {
        return ROUTE_MARK + storedKey(name + ROUTE_MARK + key);
    }

    /**
     * Notes {@code route} as the config of its name, for {@link #perRouteConfigs}: it takes the place
     * of the one seen before, and past {@link #MAX_ROUTES} names, of another name's.
     */
    private void seen(PerRoute route) {
        if (route.equals(routes.get(route.name()))) return;
        synchronized (routes) {
            if (routes.size() >= MAX_ROUTES && !routes.containsKey(route.name())) {
                routes.remove(routes.keySet().iterator().next());
            }
            routes.put(route.name(), route);
        }
    }

    /**
     * {@inheritDoc}
     *
     * <p>{@code per_route}: the per-route config last seen under each name ({@link
     * #perRouteConfigs}), in name order, each as {@code name} and {@code config}, its text.
     */
    @Override
    public Map<String, Object> configDump() {
        List<Map<String, Object>> list = new ArrayList<>();
        for (PerRoute route : perRouteConfigs().values()) {
            Map<String, Object> m = new java.util.LinkedHashMap<>();
            m.put("name", route.name());
            m.put("config", route.toString());
            list.add(m);
        }
        Map<String, Object> dump = new java.util.LinkedHashMap<>();
        dump.put("per_route", list);
        return dump;
    }

    /** {@return the per-route config last seen under each name (at most {@link #MAX_ROUTES}), in name order} */
    public Map<String, PerRoute> perRouteConfigs() {
        return java.util.Collections.unmodifiableMap(new java.util.TreeMap<>(routes));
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

    /** A bucket's size and how it fills. */
    private record Rate(long maxTokens, long tokensPerFill, long fillNanos) {}

    /** One key's bucket. Guarded by itself; removed from the map when full or evicted. */
    private static final class Bucket {
        final String key;
        final Rate rate;
        long tokens;
        /** When the bucket last gained tokens (or was created): fills come every interval after. */
        long lastFill;
        /** When a request last took from it; read only under the bucket's lock, as it moves. */
        long lastUsed;
        /** Taken out of the map: callers that still hold it must look the key up again. */
        boolean removed;

        Bucket(String key, Rate rate, long now) {
            this.key = key;
            this.rate = rate;
            this.tokens = rate.maxTokens();
            this.lastFill = now;
            this.lastUsed = now;
        }
    }

    /** The outcome for one request: whether it had a token, and the values for the headers. */
    record Decision(boolean allowed, long remaining, long resetSeconds, long limit) {}

    /** Adds the tokens of every whole interval since the last fill. Under the bucket's lock. */
    private static void refill(Bucket b, long now) {
        Rate r = b.rate;
        long elapsed = now - b.lastFill;
        if (elapsed < r.fillNanos()) return;
        long fills = elapsed / r.fillNanos();
        long missing = r.maxTokens() - b.tokens;
        b.tokens = fills >= (missing + r.tokensPerFill() - 1) / r.tokensPerFill() ? r.maxTokens()
                : b.tokens + fills * r.tokensPerFill();
        b.lastFill += fills * r.fillNanos();
    }

    /** Takes a token for {@code requestKey}, or reports that there is none. */
    Decision take(String requestKey) {
        return takeStored(storedKey(requestKey), rate);
    }

    /**
     * Takes a token for {@code requestKey} from the buckets of the per-route config {@code route},
     * named by its name and its settings: a config that changes under a name (a script reloaded)
     * starts with full buckets, and two configs under one name never share theirs.
     */
    Decision take(PerRoute route, String requestKey) {
        return takeStored(routeKey(route.name() + ROUTE_MARK + route, requestKey), route.rate);
    }

    private Decision takeStored(String key, Rate rate) {
        while (true) {
            long now = clock.getAsLong();
            Bucket b = bucketFor(key, rate, now);
            synchronized (b) {
                if (b.removed) continue;
                refill(b, now);
                b.lastUsed = now;
                boolean allowed = b.tokens > 0;
                if (allowed) b.tokens--;
                long untilFill = Math.max(0, b.lastFill + b.rate.fillNanos() - now);
                return new Decision(allowed, b.tokens, (untilFill + TimeUnit.SECONDS.toNanos(1) - 1)
                        / TimeUnit.SECONDS.toNanos(1), b.rate.maxTokens());
            }
        }
    }

    private Bucket bucketFor(String key, Rate rate, long now) {
        Bucket b = buckets.get(key);
        if (b != null) return b;
        if (buckets.size() >= maxKeys) evict(now);
        Bucket created = new Bucket(key, rate, now);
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
                    if (b.tokens >= b.rate.maxTokens()) {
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
        }
        if (LOG.isLoggable(Level.DEBUG)) {
            LOG.log(Level.DEBUG, "local rate limiter tracked more than " + maxKeys
                    + " keys; dropped the least recently used ones that were not full");
        }
    }

    /** Under the bucket's lock. */
    private void remove(Bucket b) {
        b.removed = true;
        buckets.remove(b.key, b);
    }

    private static HttpResponse rejection(Decision d, FlowContext flow, HttpResponseStatus status, boolean headers) {
        flow.addResponseFlag(ResponseFlag.RATE_LIMITED);
        flow.setResponseCodeDetails(DETAILS);
        FullHttpResponse response = new DefaultFullHttpResponse(HttpVersion.HTTP_1_1, status, DETAILS);
        response.headers().set(HttpHeaderNames.CONTENT_TYPE, "text/plain; charset=utf-8");
        response.headers().set(HttpHeaderNames.CONTENT_LENGTH, response.content().length);
        if (headers) addHeaders(response, d);
        return response;
    }

    private static void addHeaders(HttpResponse response, Decision d) {
        response.headers().set("x-ratelimit-limit", Long.toString(d.limit()));
        response.headers().set("x-ratelimit-remaining", Long.toString(d.remaining()));
        response.headers().set("x-ratelimit-reset", Long.toString(d.resetSeconds()));
    }

    /** The limiter's filters for one exchange. */
    private final class Exchange implements SelectiveFilters {
        private final FlowContext flow;
        private boolean decided;
        private Decision decision;
        /** Whether the decision's response carries the x-ratelimit headers. */
        private boolean headers;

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
            PerRoute route = flow == null ? null : flow.filterConfig(PerRoute.class).orElse(null);
            if (route == PerRoute.DISABLED) return null;
            if (route != null) seen(route);
            String key;
            try {
                if (route == null && when != null && !when.test(request, flow)) return null;
                key = (route != null ? route.keyFunction : keyFunction).apply(request, flow);
            } catch (RuntimeException e) {
                LOG.log(Level.WARNING, "local rate limit key or when() function failed; not limiting this request", e);
                return null;
            }
            if (key == null) return null;
            Decision d;
            try {
                d = route != null ? take(route, key) : take(key);
            } catch (RuntimeException e) {
                // Fail open, as for a failing key function: a limiter bug must not break requests.
                LOG.log(Level.WARNING, "local rate limiter failed; not limiting this request", e);
                return null;
            }
            enabled.increment();
            decision = d;
            boolean shadowed = route != null ? route.shadow() : shadow;
            headers = route != null ? route.responseHeaders() : responseHeaders;
            if (d.allowed()) {
                ok.increment();
                return null;
            }
            rateLimited.increment();
            if (LOG.isLoggable(Level.DEBUG)) {
                LOG.log(Level.DEBUG, "[conn " + flow.getConnectionId() + "] over the local rate limit for " + key
                        + (shadowed ? " (shadow mode: let through): " : ": ") + Specs.logged(request));
            }
            if (shadowed) return null;
            enforced.increment();
            return rejection(d, flow, route != null ? HttpResponseStatus.valueOf(route.status()) : status, headers);
        }

        @Override
        public HttpObject proxyToClientResponse(HttpObject httpObject) {
            Decision d = decision;
            if (headers && d != null && httpObject instanceof HttpResponse response) {
                addHeaders(response, d);
            }
            return httpObject;
        }
    }

    /**
     * A per-route config for an exchange ({@link FlowContext#setFilterConfig}), as Envoy's
     * per-route local rate limit: it replaces the limiter's own settings, and its {@link
     * Builder#when}, for the exchanges given it. Its buckets are its own, named by {@link #name()}
     * and its settings, and counted toward the limiter's {@link Builder#maxKeys}; requests are
     * counted in the limiter's counters. A config that changes under a name, as when a script is
     * reloaded, starts with full buckets. The name should be a constant: one taken from the request
     * gives each value buckets of its own. {@link #DISABLED} leaves an exchange unlimited.
     */
    public static final class PerRoute {
        /** Leaves the exchange unlimited, whatever the limiter's {@link Builder#when} says. */
        public static final PerRoute DISABLED = new PerRoute();

        private final String name;
        private final long tokensPerFill;
        private final Duration fillInterval;
        private final long maxTokens;
        private final String key;
        private final boolean shadow;
        private final boolean responseHeaders;
        private final int status;
        final Rate rate;
        final BiFunction<HttpRequest, FlowContext, String> keyFunction;

        private PerRoute() {
            name = null;
            tokensPerFill = 0;
            fillInterval = null;
            maxTokens = 0;
            key = null;
            shadow = false;
            responseHeaders = false;
            status = 0;
            rate = null;
            keyFunction = null;
        }

        private PerRoute(PerRouteBuilder b) {
            name = b.name;
            tokensPerFill = b.tokensPerFill;
            fillInterval = b.fillInterval;
            maxTokens = b.burst > 0 ? b.burst : b.tokensPerFill;
            key = b.key;
            shadow = b.shadow;
            responseHeaders = b.responseHeaders;
            status = b.status;
            rate = new Rate(maxTokens, tokensPerFill, fillInterval.toNanos());
            keyFunction = keyFunction(key);
        }

        /**
         * Starts a per-route config.
         *
         * @param name the name of its buckets: 1 to 64 characters, none of them a control character
         * @param rate {@code <tokens>/<interval>}, as {@link LocalRateLimiter#parse} reads it: {@code 100/1s}
         * @return a new builder, with the key {@code client}, no burst above {@code tokens}, and
         *     the status {@code 429}
         * @throws IllegalArgumentException if the name or the rate is malformed
         */
        public static PerRouteBuilder builder(String name, String rate) {
            return new PerRouteBuilder(name, rate);
        }

        /** {@return whether this is {@link #DISABLED}} */
        public boolean disabled() {
            return this == DISABLED;
        }

        /** {@return the name of the config's buckets; null for {@link #DISABLED}} */
        public String name() {
            return name;
        }

        /** {@return the size of each key's bucket} */
        public long maxTokens() {
            return maxTokens;
        }

        /** {@return the tokens each bucket gains every {@link #fillInterval()}} */
        public long tokensPerFill() {
            return tokensPerFill;
        }

        /** {@return how often buckets gain {@link #tokensPerFill()} tokens; null for {@link #DISABLED}} */
        public Duration fillInterval() {
            return fillInterval;
        }

        /** {@return the key: {@code client}, {@code host}, {@code user} or {@code header:<name>}} */
        public String key() {
            return key;
        }

        /** {@return whether requests over the limit are only counted} */
        public boolean shadow() {
            return shadow;
        }

        /** {@return whether responses carry the {@code x-ratelimit-*} headers} */
        public boolean responseHeaders() {
            return responseHeaders;
        }

        /** {@return the status of a refusal} */
        public int status() {
            return status;
        }

        @Override
        public boolean equals(Object o) {
            return o instanceof PerRoute p && Objects.equals(p.name, name) && p.tokensPerFill == tokensPerFill
                    && Objects.equals(p.fillInterval, fillInterval) && p.maxTokens == maxTokens
                    && Objects.equals(p.key, key) && p.shadow == shadow && p.responseHeaders == responseHeaders
                    && p.status == status;
        }

        @Override
        public int hashCode() {
            return Objects.hash(name, tokensPerFill, fillInterval, maxTokens, key, shadow, responseHeaders, status);
        }

        /**
         * {@return the config as text, without its name: {@code 100/1000ms,burst=200,key=header:x-api-key},
         * then {@code shadow}, {@code headers} and {@code status=<n>} when they are not the defaults;
         * {@code disabled} for {@link #DISABLED}}
         */
        @Override
        public String toString() {
            if (this == DISABLED) return "disabled";
            StringBuilder sb = new StringBuilder().append(tokensPerFill).append('/').append(fillInterval.toMillis())
                    .append("ms");
            if (maxTokens != tokensPerFill) sb.append(",burst=").append(maxTokens);
            sb.append(",key=").append(key);
            if (shadow) sb.append(",shadow");
            if (responseHeaders) sb.append(",headers");
            if (status != 429) sb.append(",status=").append(status);
            return sb.toString();
        }
    }

    /** Configures a {@link PerRoute}. */
    public static final class PerRouteBuilder {
        private final String name;
        private final long tokensPerFill;
        private final Duration fillInterval;
        private long burst;
        private String key = "client";
        private boolean shadow;
        private boolean responseHeaders;
        private int status = 429;

        private PerRouteBuilder(String name, String rate) {
            Objects.requireNonNull(name, "name");
            if (name.isEmpty() || name.length() > 64 || name.chars().anyMatch(c -> c < 0x20 || c == 0x7f)) {
                throw new IllegalArgumentException("a per-route name has 1 to 64 characters, none of them a control"
                        + " character");
            }
            this.name = name;
            String r = Objects.requireNonNull(rate, "rate").strip();
            this.tokensPerFill = tokens(r, rate);
            this.fillInterval = interval(r.substring(r.indexOf('/') + 1));
        }

        /**
         * The bucket's size, when it is more than the tokens per interval.
         *
         * @param burst the size, at least the tokens per interval
         * @return this builder
         * @throws IllegalArgumentException if it is less
         */
        public PerRouteBuilder burst(long burst) {
            if (burst < tokensPerFill) {
                throw new IllegalArgumentException("burst must be at least the tokens per interval (" + tokensPerFill
                        + "): " + burst);
            }
            this.burst = burst;
            return this;
        }

        /**
         * The key: {@code client} (the default), {@code host}, {@code user} or {@code header:<name>}.
         *
         * @param key the key
         * @return this builder
         * @throws IllegalArgumentException for another key
         */
        public PerRouteBuilder key(String key) {
            this.key = keySpec(Objects.requireNonNull(key, "key"));
            return this;
        }

        /**
         * Counts requests over the limit without refusing them.
         *
         * @param shadow whether to
         * @return this builder
         */
        public PerRouteBuilder shadow(boolean shadow) {
            this.shadow = shadow;
            return this;
        }

        /**
         * Sends the {@code x-ratelimit-*} headers.
         *
         * @param responseHeaders whether to
         * @return this builder
         */
        public PerRouteBuilder responseHeaders(boolean responseHeaders) {
            this.responseHeaders = responseHeaders;
            return this;
        }

        /**
         * The status of a refusal (default 429).
         *
         * @param status a 4xx or 5xx status
         * @return this builder
         * @throws IllegalArgumentException for another
         */
        public PerRouteBuilder status(int status) {
            if (status < 400 || status > 599) throw new IllegalArgumentException("status must be 4xx or 5xx: " + status);
            this.status = status;
            return this;
        }

        /** {@return the per-route config} */
        public PerRoute build() {
            return new PerRoute(this);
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

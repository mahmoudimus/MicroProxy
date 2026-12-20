package org.microproxy;

import java.time.Duration;
import java.util.ArrayList;
import java.util.Collection;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Pattern;
import java.util.regex.PatternSyntaxException;

/**
 * A reverse proxy's routes ({@link HttpProxyServerBootstrap#withReverseRoutes}): which {@link
 * UpstreamCluster} each request goes to. The first route that matches decides; a request none
 * matches is answered {@code 502} ({@link ProxyFailure.NoRoute}), so a last route without
 * conditions catches the rest.
 *
 * <pre>{@code
 * ReverseRoutes routes = ReverseRoutes.of(
 *         ReverseRoutes.route().host("api.example.com").pathPrefix("/v2").to(apiV2),
 *         ReverseRoutes.route().host("api.example.com").to(api, 95).to(apiCanary, 5),
 *         ReverseRoutes.route().to(site));
 * }</pre>
 *
 * <p>Routes are matched after the request's {@code clientToProxyRequest} filters and scripts, which
 * can so steer it, by a header they set. The client's {@code Host} is left for them and the routes
 * to see, then set to the endpoint's unless {@link HttpProxyServerBootstrap#withKeepHostHeader}
 * keeps it.
 *
 * <p>Paths are matched without their query and normalized as URL rules do ({@link
 * org.microproxy.extras.FlowFilter#normalizedPath}): escapes of unreserved characters decoded, dot
 * segments removed. When any route looks at the path, requests go on with that normalized path, so
 * a server gets the path the routes saw; one that would take another route if its escaped slashes or
 * backslashes ({@code %2F}, {@code %5C}) or raw backslashes were slashes is refused with {@code 400}.
 *
 * <p>So is, whatever the routes look at, a target with another scheme, or that is not a path, or
 * that has a {@code #} ({@code ftp://host/admin}, {@code admin}, {@code /admin#x}). The proxy makes
 * an {@code http://}, {@code https://}, {@code ws://} or {@code wss://} URI a path first ({@code /}
 * when it has none). {@code OPTIONS *}, also written as {@code OPTIONS http://host}, is taken by the
 * routes that look at no path.
 *
 * <p>The target and the headers are judged as they are then: what {@code proxyToServerRequest} and
 * later hooks change is not routed again.
 *
 * <p>Immutable and thread-safe.
 */
public final class ReverseRoutes {

    /**
     * A cluster a route sends requests to, and its share of them.
     *
     * @param cluster the cluster
     * @param weight its share next to the route's other clusters', 0 to {@link
     *     UpstreamCluster#MAX_WEIGHT}; 0 for none
     */
    public record WeightedCluster(UpstreamCluster cluster, int weight) {
        /**
         * Checks the weight.
         *
         * @param cluster the cluster
         * @param weight the weight
         * @throws IllegalArgumentException if the weight is invalid
         */
        public WeightedCluster {
            Objects.requireNonNull(cluster, "cluster");
            if (weight < 0 || weight > UpstreamCluster.MAX_WEIGHT) {
                throw new IllegalArgumentException("a cluster's weight in a route is 0 to "
                        + UpstreamCluster.MAX_WEIGHT + ": " + weight);
            }
        }
    }

    /**
     * A condition on one header of a request.
     *
     * @param name the header's name
     * @param value the value it must have, or {@code null} for any
     */
    public record HeaderMatch(String name, String value) {
        private static final Pattern TOKEN = Pattern.compile("[!#$%&'*+\\-.^_`|~0-9A-Za-z]+");

        /**
         * Checks the name and the value.
         *
         * @param name the header's name
         * @param value the value, or {@code null} for any
         * @throws IllegalArgumentException if the name is not a header name, or is {@code Host}
         */
        public HeaderMatch {
            Objects.requireNonNull(name, "name");
            if (!TOKEN.matcher(name).matches()) {
                throw new IllegalArgumentException("not a header name: \"" + name + "\"");
            }
            if (name.equalsIgnoreCase("host")) {
                throw new IllegalArgumentException("match the Host header with host(...)");
            }
            if (value != null && !value.equals(value.strip())) {
                throw new IllegalArgumentException("a header's value has no white space around it: \"" + value + "\"");
            }
        }

        @Override
        public String toString() {
            return value == null ? name : name + "=" + value;
        }
    }

    /** One route: its conditions, all of which a request must meet, and its clusters. */
    public static final class Route {
        private final String host;
        private final String path;
        private final String pathPrefix;
        private final Pattern pathRegex;
        private final List<HeaderMatch> headers;
        private final List<WeightedCluster> clusters;
        private final RetryPolicy retryPolicy;
        private final Duration maxStreamDuration;
        private final List<HashPolicy> hashPolicies;

        private Route(RouteBuilder b) {
            this.host = b.host;
            this.path = b.path;
            this.pathPrefix = b.pathPrefix;
            this.pathRegex = b.pathRegex;
            this.headers = List.copyOf(b.headers);
            this.clusters = List.copyOf(b.clusters);
            this.retryPolicy = b.retryPolicy;
            this.maxStreamDuration = b.maxStreamDuration;
            this.hashPolicies = List.copyOf(b.hashPolicies);
            if (clusters.isEmpty()) throw new IllegalArgumentException("a route has no cluster: " + this);
            if (hashPolicies.stream().filter(p -> p.cookieTtl().isPresent()).count() > 1) {
                throw new IllegalArgumentException("a route has more than one hash policy that gives a cookie (ttl_ms):"
                        + " a response sets one: " + this);
            }
            if (!hashPolicies.isEmpty() && clusters.stream().noneMatch(c -> c.cluster().loadBalancing().hashes())) {
                throw new IllegalArgumentException("a route hashes its requests, but none of its clusters balances by"
                        + " hash (ring_hash or maglev): " + this);
            }
            if (clusters.stream().allMatch(c -> c.weight() == 0)) {
                throw new IllegalArgumentException("every cluster of a route has the weight 0: " + this);
            }
            if (clusters.stream().map(c -> c.cluster().name()).distinct().count() != clusters.size()) {
                throw new IllegalArgumentException("a route names a cluster twice: " + this);
            }
        }

        /**
         * A route from its text, as {@code --reverse-route} and the {@code reverse_route.<n>}
         * properties give it: its conditions, an arrow and its clusters, with white space between
         * the conditions and around the arrow.
         *
         * <pre>{@code
         * host:api.example.com prefix:/v2 header:X-Env=canary -> api*95, api-canary*5
         * prefix:/slow -> api retry_on:5xx,reset num_retries:2 per_try_timeout_ms:500 max_stream_duration_ms:30000
         * }</pre>
         *
         * <ul>
         *   <li>{@code host:<host>} for {@link RouteBuilder#host};
         *   <li>{@code path:<path>} for {@link RouteBuilder#path};
         *   <li>{@code prefix:<prefix>} for {@link RouteBuilder#pathPrefix};
         *   <li>{@code regex:<regex>} for {@link RouteBuilder#pathRegex};
         *   <li>{@code header:<name>} and {@code header:<name>=<value>}, as many as needed, for
         *       {@link RouteBuilder#header(String)} and {@link RouteBuilder#header(String, String)};
         *   <li>{@code any}, alone, for a route without conditions.
         * </ul>
         *
         * <p>After the clusters, options of the route, each {@code <name>:<value>}, as Envoy's
         * per-route settings (and a script's {@code upstream_policy}):
         *
         * <ul>
         *   <li>{@code retry_on:<conditions>}, Envoy's names separated by commas, {@code
         *       num_retries:<n>}, {@code per_try_timeout_ms:<ms>} and {@code
         *       retriable_status_codes:<codes>}, separated by commas: any of them gives the route a
         *       {@linkplain RouteBuilder#retryPolicy retry policy} of its own, from Envoy's defaults
         *       for those left out;
         *   <li>{@code max_stream_duration_ms:<ms>} for {@link RouteBuilder#maxStreamDuration}, 0
         *       turning the limit off;
         *   <li>{@code hash_policy:<policy>}, as many as needed and in order, for {@link
         *       RouteBuilder#hashPolicy} ({@link HashPolicy#parse}): {@code any -> api
         *       hash_policy:header=x-user hash_policy:source_ip}.
         * </ul>
         *
         * <p>A value ends at white space. One that has white space in it, or starts with a double
         * quote, is written in double quotes, with each double quote in it doubled: {@code
         * regex:"/a b/.*"}. Nothing else is special in a value, quoted or not; a backslash is a
         * backslash. A cluster's weight is 1 unless given.
         *
         * @param text the route's text
         * @param clusters the clusters it may name, in any case
         * @return the route
         * @throws IllegalArgumentException if the text is not a route's, or names another cluster
         */
        public static Route parse(String text, Collection<UpstreamCluster> clusters) {
            Objects.requireNonNull(clusters, "clusters");
            String t = text.strip();
            try {
                return new RouteText(t).parse(clusters);
            } catch (IllegalArgumentException e) {
                throw new IllegalArgumentException("the route \"" + t + "\": " + e.getMessage(), e);
            }
        }

        /** {@return the host it matches, in lower case and without a port; empty for any} */
        public Optional<String> host() {
            return Optional.ofNullable(host);
        }

        /** {@return the whole path it matches; empty for any} */
        public Optional<String> path() {
            return Optional.ofNullable(path);
        }

        /** {@return the path prefix it matches, without a trailing slash unless it is {@code /}; empty for any} */
        public Optional<String> pathPrefix() {
            return Optional.ofNullable(pathPrefix);
        }

        /** {@return the expression the whole path must match; empty for any} */
        public Optional<Pattern> pathRegex() {
            return Optional.ofNullable(pathRegex);
        }

        /** {@return the header conditions, unmodifiable} */
        public List<HeaderMatch> headers() {
            return headers;
        }

        /** {@return the clusters and their weights, unmodifiable} */
        public List<WeightedCluster> clusters() {
            return clusters;
        }

        /** {@return the route's retry policy ({@link RouteBuilder#retryPolicy}); empty for the proxy's} */
        public Optional<RetryPolicy> retryPolicy() {
            return Optional.ofNullable(retryPolicy);
        }

        /** {@return the route's duration limit ({@link RouteBuilder#maxStreamDuration}); empty for the protocol policy's} */
        public Optional<Duration> maxStreamDuration() {
            return Optional.ofNullable(maxStreamDuration);
        }

        /** {@return what its requests are hashed on, in order, unmodifiable; empty for nothing} */
        public List<HashPolicy> hashPolicies() {
            return hashPolicies;
        }

        /** {@return the route's text, which {@link #parse} reads back} */
        @Override
        public String toString() {
            List<String> parts = new ArrayList<>();
            if (host != null) parts.add("host:" + host);
            if (path != null) parts.add("path:" + path);
            if (pathPrefix != null) parts.add("prefix:" + pathPrefix);
            if (pathRegex != null) parts.add("regex:" + RouteText.quoted(pathRegex.pattern()));
            for (HeaderMatch h : headers) {
                parts.add("header:" + h.name() + (h.value() == null ? "" : "=" + RouteText.quoted(h.value())));
            }
            List<String> to = new ArrayList<>();
            for (WeightedCluster c : clusters) {
                to.add(c.cluster().name() + (clusters.size() == 1 && c.weight() == 1 ? "" : "*" + c.weight()));
            }
            StringBuilder options = new StringBuilder();
            if (retryPolicy != null) {
                List<String> on = retryPolicy.retryOn().stream().map(RetryPolicy.RetryOn::envoyName).toList();
                if (!on.isEmpty()) options.append(" retry_on:").append(String.join(",", on));
                options.append(" num_retries:").append(retryPolicy.numRetries());
                retryPolicy.perTryTimeout().ifPresent(t -> options.append(" per_try_timeout_ms:").append(t.toMillis()));
                if (!retryPolicy.retriableStatusCodes().isEmpty()) {
                    options.append(" retriable_status_codes:").append(String.join(",",
                            retryPolicy.retriableStatusCodes().stream().map(String::valueOf).toList()));
                }
            }
            if (maxStreamDuration != null) options.append(" max_stream_duration_ms:").append(maxStreamDuration.toMillis());
            for (HashPolicy p : hashPolicies) options.append(" hash_policy:").append(p);
            return (parts.isEmpty() ? "any" : String.join(" ", parts)) + " -> " + String.join(", ", to) + options;
        }
    }

    /** Reads a route's text ({@link Route#parse}). */
    private static final class RouteText {
        /** A route's options, in the order its text has them. */
        private static final List<String> OPTIONS = List.of("retry_on", "num_retries", "per_try_timeout_ms",
                "retriable_status_codes", "max_stream_duration_ms", "hash_policy");

        private final String text;
        private int at;

        RouteText(String text) {
            this.text = text;
        }

        private static boolean white(char c) {
            return c <= ' ' || Character.isWhitespace(c);
        }

        /** A value as a route's text has it: in quotes where it would not be read back without them. */
        static String quoted(String value) {
            boolean bare = !value.isEmpty() && value.charAt(0) != '"' && value.chars().noneMatch(c -> white((char) c));
            return bare ? value : '"' + value.replace("\"", "\"\"") + '"';
        }

        Route parse(Collection<UpstreamCluster> clusters) {
            RouteBuilder route = route();
            Set<String> given = new HashSet<>();
            while (!arrow()) {
                String kind = until(':');
                boolean value = at < text.length() && text.charAt(at) == ':';
                if (value) at++;
                if (value ? !Set.of("host", "path", "prefix", "regex", "header").contains(kind) : !kind.equals("any")) {
                    throw new IllegalArgumentException("\"" + kind + (value ? ":" : "") + "\" is not a condition"
                            + " (expected host:<host>, path:<path>, prefix:<prefix>, regex:<regex>,"
                            + " header:<name>[=<value>] or any)");
                }
                if (!given.add(kind) && !kind.equals("header")) {
                    throw new IllegalArgumentException(kind + " is given twice");
                }
                switch (kind) {
                    case "host" -> route.host(value(kind));
                    case "path" -> route.path(value(kind));
                    case "prefix" -> route.pathPrefix(value(kind));
                    case "regex" -> route.pathRegex(value(kind));
                    case "header" -> header(route);
                    default -> { }
                }
            }
            if (given.isEmpty()) {
                throw new IllegalArgumentException("no condition before the arrow; a route for every request is"
                        + " \"any -> <cluster>\"");
            }
            if (given.contains("any") && given.size() > 1) {
                throw new IllegalArgumentException("any stands alone, without other conditions");
            }
            // (The options start at the first word with a colon: a cluster's name has none.)
            String rest = text.substring(at).strip();
            String[] words = rest.isEmpty() ? new String[0] : rest.split("\\s+");
            int first = 0;
            while (first < words.length && words[first].indexOf(':') < 0) first++;
            String to = String.join(" ", java.util.Arrays.copyOfRange(words, 0, first));
            for (String c : to.split(",", -1)) cluster(route, c.strip(), clusters);
            options(route, java.util.Arrays.copyOfRange(words, first, words.length));
            return route.build();
        }

        /** The route's options ({@link Route#parse}), each {@code <name>:<value>}. */
        private static void options(RouteBuilder route, String[] words) {
            Set<String> given = new HashSet<>();
            RetryPolicy.Builder retry = null;
            for (String word : words) {
                int colon = word.indexOf(':');
                String name = colon < 0 ? word : word.substring(0, colon);
                String value = colon < 0 ? "" : word.substring(colon + 1);
                if (colon < 0 || !OPTIONS.contains(name)) {
                    throw new IllegalArgumentException("\"" + word + "\" is not an option (expected "
                            + String.join(", ", OPTIONS.stream().map(o -> o + ":<value>").toList())
                            + "; commas separate clusters, and a value has no white space)");
                }
                if (value.isEmpty()) throw new IllegalArgumentException(name + " has no value");
                if (name.equals("hash_policy")) {
                    // (As many as needed, in order.)
                    route.hashPolicy(HashPolicy.parse(value));
                    continue;
                }
                if (!given.add(name)) throw new IllegalArgumentException(name + " is given twice");
                if (name.equals("max_stream_duration_ms")) {
                    route.maxStreamDuration(Duration.ofMillis(millis(name, value)));
                    continue;
                }
                if (retry == null) retry = RetryPolicy.builder();
                switch (name) {
                    case "retry_on" -> retry.retryOn(RetryPolicy.parseRetryOn(value));
                    case "num_retries" -> retry.numRetries(count(name, value));
                    case "per_try_timeout_ms" -> retry.perTryTimeout(Duration.ofMillis(millis(name, value)));
                    case "retriable_status_codes" -> retry.retriableStatusCodes(RetryPolicy.parseStatusCodes(value));
                    default -> throw new AssertionError(name);
                }
            }
            if (retry != null) route.retryPolicy(retry.build());
        }

        /** A count, from 0 to {@link Integer#MAX_VALUE}. */
        private static int count(String name, String value) {
            long n = millis(name, value);
            if (n > Integer.MAX_VALUE) {
                throw new IllegalArgumentException(name + " is at most " + Integer.MAX_VALUE + ": " + value);
            }
            return (int) n;
        }

        /**
         * A non-negative whole number: milliseconds, or a count; up to 13 digits, as {@link
         * RouteBuilder#MAX_DURATION_MILLIS} has. Each setting checks its own range.
         */
        private static long millis(String name, String value) {
            if (!value.matches("[0-9]{1,13}")) {
                throw new IllegalArgumentException(name + " is a whole number, at least 0: \"" + value + "\"");
            }
            return Long.parseLong(value);
        }

        /** Whether the arrow is next, which is then passed; else the next condition is. */
        private boolean arrow() {
            while (at < text.length() && white(text.charAt(at))) at++;
            if (at == text.length()) {
                throw new IllegalArgumentException("no \"->\" with white space around it, between the conditions and"
                        + " the clusters");
            }
            if (!text.startsWith("->", at) || at + 2 < text.length() && !white(text.charAt(at + 2))) return false;
            at += 2;
            return true;
        }

        /** The text up to {@code end}, white space or the end, which is next. */
        private String until(char end) {
            int start = at;
            while (at < text.length() && text.charAt(at) != end && !white(text.charAt(at))) at++;
            return text.substring(start, at);
        }

        private void header(RouteBuilder route) {
            String name = until('=');
            if (at == text.length() || text.charAt(at) != '=') {
                route.header(name);
                return;
            }
            at++;
            // (A header may be there and empty.)
            route.header(name, at == text.length() || white(text.charAt(at)) ? "" : value("header:" + name));
        }

        private String value(String of) {
            if (at == text.length() || text.charAt(at) != '"') {
                int start = at;
                while (at < text.length() && !white(text.charAt(at))) at++;
                if (at == start) throw new IllegalArgumentException(of + " has no value");
                return text.substring(start, at);
            }
            StringBuilder value = new StringBuilder();
            for (at++; at < text.length(); at++) {
                char c = text.charAt(at);
                if (c == '"') {
                    at++;
                    if (at == text.length() || white(text.charAt(at))) return value.toString();
                    if (text.charAt(at) != '"') {
                        throw new IllegalArgumentException("the quoted value of " + of + " goes on after its closing"
                                + " quote; a quote in it is doubled");
                    }
                }
                value.append(c);
            }
            throw new IllegalArgumentException("the quoted value of " + of + " has no closing quote");
        }

        private static void cluster(RouteBuilder route, String text, Collection<UpstreamCluster> clusters) {
            int star = text.indexOf('*');
            String name = (star < 0 ? text : text.substring(0, star)).strip();
            if (name.isEmpty()) throw new IllegalArgumentException("a cluster's name is missing after the arrow");
            List<UpstreamCluster> named = clusters.stream().filter(c -> c.name().equalsIgnoreCase(name)).distinct()
                    .toList();
            if (named.size() > 1) {
                // (Names are one whatever their case: which is meant is not for the first to say.)
                throw new IllegalArgumentException("the name \"" + name + "\" is several clusters': "
                        + String.join(", ", named.stream().map(UpstreamCluster::name).toList()));
            }
            UpstreamCluster cluster = named.stream().findFirst()
                    .orElseThrow(() -> new IllegalArgumentException("no cluster is named \"" + name + "\" ("
                            + (clusters.isEmpty() ? "there are none" : "there are: "
                                    + String.join(", ", clusters.stream().map(UpstreamCluster::name).toList())) + ")"));
            route.to(cluster, star < 0 ? 1 : UpstreamCluster.number(text.substring(star + 1).strip(), "weight"));
        }
    }

    /** Builds a {@link Route}; every condition given must hold. */
    public static final class RouteBuilder {
        private String host;
        private String path;
        private String pathPrefix;
        private Pattern pathRegex;
        private final List<HeaderMatch> headers = new ArrayList<>();
        private final List<WeightedCluster> clusters = new ArrayList<>();
        private RetryPolicy retryPolicy;
        private Duration maxStreamDuration;
        private final List<HashPolicy> hashPolicies = new ArrayList<>();

        private RouteBuilder() {}

        /**
         * Gives the requests this route takes a retry policy of their own, instead of the proxy's
         * ({@link HttpProxyServerBootstrap#withRetryPolicy}), as Envoy's per-route {@code
         * retry_policy}: it replaces the proxy's whole, except that a policy without a {@link
         * RetryPolicy#budget() budget} keeps the proxy policy's. A filter's or script's choice
         * for the request ({@link HttpFilters#retryPolicy()}) comes first. Retries stay in the
         * cluster the request drew. The route's text ({@link Route#toString()}) has its {@code
         * retry_on}, {@code num_retries}, {@code per_try_timeout} and {@code
         * retriable_status_codes} only: its backoff, budget, {@code retry_non_idempotent} and
         * {@code max_replay_bytes} are not written, and a route read from text has the defaults.
         *
         * @param policy the policy
         * @return this builder
         * @throws IllegalArgumentException if it retries on nothing ({@link RetryPolicy#retryOn()}
         *     empty), or its per-try timeout is not whole milliseconds, as the route's text has it,
         *     or is over {@value #MAX_DURATION_MILLIS} ms
         */
        public RouteBuilder retryPolicy(RetryPolicy policy) {
            Objects.requireNonNull(policy, "policy");
            if (policy.retryOn().isEmpty()) {
                throw new IllegalArgumentException("a route's retry policy has no retry_on: it would replace the"
                        + " proxy's with one that retries nothing; to retry nothing on the route, give retry_on"
                        + " with num_retries 0");
            }
            if (policy.perTryTimeout().isPresent() && policy.perTryTimeout().get().getNano() % 1_000_000 != 0) {
                throw new IllegalArgumentException("a route's per_try_timeout is in whole milliseconds: "
                        + policy.perTryTimeout().get());
            }
            if (policy.perTryTimeout().isPresent()
                    && policy.perTryTimeout().get().compareTo(Duration.ofMillis(MAX_DURATION_MILLIS)) > 0) {
                throw new IllegalArgumentException("a route's per_try_timeout is at most " + MAX_DURATION_MILLIS + " ms: "
                        + policy.perTryTimeout().get());
            }
            this.retryPolicy = policy;
            return this;
        }

        /** The longest {@link #maxStreamDuration}: as long as a time in nanoseconds can be. */
        public static final long MAX_DURATION_MILLIS = Long.MAX_VALUE / 1_000_000;

        /**
         * Limits how long the exchanges this route takes may last, from the request's first byte
         * to the response's last, instead of what the {@link ProtocolPolicy} of the client's
         * protocol says ({@link ProtocolPolicy#maxStreamDuration()}), as Envoy's per-route {@code
         * max_stream_duration}. A filter's or script's limit for the exchange ({@link
         * HttpFilters#maxStreamDuration()}) comes first. The limit counts from the request's
         * start, though it is known only once the request is routed.
         *
         * @param limit the limit, in whole milliseconds; {@link Duration#ZERO} turns it off for
         *     these exchanges
         * @return this builder
         * @throws IllegalArgumentException if it is negative, not whole milliseconds, or over {@value
         *     #MAX_DURATION_MILLIS} ms
         */
        public RouteBuilder maxStreamDuration(Duration limit) {
            Objects.requireNonNull(limit, "limit");
            if (limit.isNegative()) throw new IllegalArgumentException("max_stream_duration is negative: " + limit);
            if (limit.getNano() % 1_000_000 != 0) {
                throw new IllegalArgumentException("max_stream_duration is in whole milliseconds: " + limit);
            }
            if (limit.compareTo(Duration.ofMillis(MAX_DURATION_MILLIS)) > 0) {
                throw new IllegalArgumentException("max_stream_duration is at most " + MAX_DURATION_MILLIS + " ms: " + limit);
            }
            this.maxStreamDuration = limit;
            return this;
        }

        /**
         * Matches one host: the request's {@code Host} (HTTP/2 and HTTP/3 {@code :authority}),
         * compared without its port or a final dot and in lower case.
         *
         * @param host the host name or IPv4 address, such as {@code api.example.com}
         * @return this builder
         * @throws IllegalArgumentException if it is neither
         */
        public RouteBuilder host(String host) {
            this.host = RelayOptions.checkHost(Objects.requireNonNull(host, "host"), "a route's host");
            return this;
        }

        /**
         * Matches one whole path.
         *
         * @param path the path, normalized, such as {@code /status}; {@code /} and a trailing
         *     slash count
         * @return this builder
         * @throws IllegalArgumentException if it is not a normalized absolute path
         */
        public RouteBuilder path(String path) {
            Objects.requireNonNull(path, "path");
            String bare = path.endsWith("/") ? path.substring(0, path.length() - 1) : path;
            if (!path.equals("/")) RelayOptions.checkTunnelPath(bare, "a route's path");
            this.path = path;
            return this;
        }

        /**
         * Matches a path and all below it, by whole segments: {@code /api} (or {@code /api/})
         * matches {@code /api}, {@code /api/} and {@code /api/users}, but not {@code /apis}.
         *
         * @param prefix the prefix, normalized, such as {@code /api}; {@code /} for every path
         * @return this builder
         * @throws IllegalArgumentException if it is not a normalized absolute path
         */
        public RouteBuilder pathPrefix(String prefix) {
            Objects.requireNonNull(prefix, "prefix");
            this.pathPrefix = prefix.equals("/") ? prefix : RelayOptions.checkTunnelPath(
                    prefix.endsWith("/") ? prefix.substring(0, prefix.length() - 1) : prefix, "a route's path prefix");
            return this;
        }

        /**
         * Matches paths by a {@linkplain Pattern Java regular expression}, which the whole
         * normalized path must match.
         *
         * <p>Clients choose the paths it runs on, and Java's engine backtracks: an expression with
         * nested repetition, such as {@code (/a+)+}, can take exponential time on a path made for
         * it. The proxy gives up on a match that looks at the path more than a million characters'
         * worth, or runs out of stack, and answers {@code 400}; prefer {@link #pathPrefix}, and
         * possessive quantifiers ({@code [^/]++}) over nested ones.
         *
         * @param regex the expression, such as {@code /users/[0-9]++/avatar}
         * @return this builder
         * @throws IllegalArgumentException if it is not a regular expression
         */
        public RouteBuilder pathRegex(String regex) {
            try {
                this.pathRegex = Pattern.compile(Objects.requireNonNull(regex, "regex"));
            } catch (PatternSyntaxException e) {
                throw new IllegalArgumentException("a route's path expression is invalid: " + e.getMessage(), e);
            }
            return this;
        }

        /**
         * Matches requests that have a header, whatever its value.
         *
         * @param name the header's name, other than {@code Host}
         * @return this builder
         * @throws IllegalArgumentException if it is not a header name
         */
        public RouteBuilder header(String name) {
            headers.add(new HeaderMatch(name, null));
            return this;
        }

        /**
         * Matches requests whose header has exactly one value, {@code value} (case counts). A
         * request that repeats the header does not match: its server may read another of them.
         *
         * <p>A client can send any header. Where a filter alone should decide, it must also remove
         * or overwrite the client's.
         *
         * <p>A request whose body the proxy read whole first (for a retry policy, or for the
         * filters) is sent with a {@code Content-Length} and no {@code Expect} or {@code
         * Transfer-Encoding}; the routes still match those fields as the client sent them, unless
         * a filter set one of them otherwise.
         *
         * @param name the header's name, other than {@code Host}
         * @param value the value, without white space around it
         * @return this builder
         * @throws IllegalArgumentException if the name is not a header name, or the value has white
         *     space around it
         */
        public RouteBuilder header(String name, String value) {
            headers.add(new HeaderMatch(name, Objects.requireNonNull(value, "value")));
            return this;
        }

        /**
         * Sends the requests that match to {@code cluster}, with the weight 1.
         *
         * @param cluster the cluster
         * @return this builder
         */
        public RouteBuilder to(UpstreamCluster cluster) {
            return to(cluster, 1);
        }

        /**
         * Sends a share of the requests that match to {@code cluster}: each request draws one of
         * the route's clusters at random, by weight, and stays with it when it is retried.
         *
         * @param cluster the cluster
         * @param weight its share next to the others', 0 to {@link UpstreamCluster#MAX_WEIGHT}; 0
         *     for none
         * @return this builder
         * @throws IllegalArgumentException if the weight is invalid
         */
        public RouteBuilder to(UpstreamCluster cluster, int weight) {
            clusters.add(new WeightedCluster(cluster, weight));
            return this;
        }

        /**
         * Hashes the requests that match on {@code policies}, after those given before, for those of
         * the route's clusters that balance by hash ({@link UpstreamCluster.LoadBalancing#hashes()});
         * the others pick as they do anyway.
         *
         * @param policies the policies, in order
         * @return this builder
         */
        public RouteBuilder hashPolicy(HashPolicy... policies) {
            for (HashPolicy p : policies) hashPolicies.add(Objects.requireNonNull(p, "policy"));
            return this;
        }

        /**
         * Builds the route.
         *
         * @return the route
         * @throws IllegalArgumentException if it has no cluster, only clusters of weight 0, or one
         *     twice, or hash policies but no cluster that balances by hash
         */
        public Route build() {
            return new Route(this);
        }
    }

    private final List<Route> routes;
    private final Map<String, UpstreamCluster> clusters;

    private ReverseRoutes(List<Route> routes) {
        this.routes = List.copyOf(routes);
        if (this.routes.isEmpty()) throw new IllegalArgumentException("no routes");
        Map<String, UpstreamCluster> byName = new LinkedHashMap<>();
        // By the name of their stats, cluster.<name>.*, where a dot is '_'.
        Map<String, UpstreamCluster> byStats = new HashMap<>();
        for (Route route : this.routes) {
            for (WeightedCluster c : route.clusters()) {
                String name = c.cluster().name();
                UpstreamCluster other = byName.putIfAbsent(name.toLowerCase(Locale.ROOT), c.cluster());
                if (other != null && !other.equals(c.cluster())) {
                    throw new IllegalArgumentException("two different clusters are named " + other.name());
                }
                other = byStats.putIfAbsent(name.replace('.', '_').toLowerCase(Locale.ROOT), c.cluster());
                if (other != null && !other.name().equalsIgnoreCase(name)) {
                    throw new IllegalArgumentException("the clusters " + other.name() + " and " + name + " would share"
                            + " their stats, cluster." + name.replace('.', '_') + ".*: a dot in a name is '_' there");
                }
            }
        }
        this.clusters = byName;
    }

    /**
     * Starts a route. It matches every request until given a condition.
     *
     * @return a builder
     */
    public static RouteBuilder route() {
        return new RouteBuilder();
    }

    /**
     * Routes, in the order they are tried.
     *
     * @param routes the routes
     * @return the routes
     * @throws IllegalArgumentException if there are none, one is incomplete, or two of their
     *     clusters have one name but differ
     */
    public static ReverseRoutes of(RouteBuilder... routes) {
        List<Route> built = new ArrayList<>(routes.length);
        for (RouteBuilder route : routes) built.add(route.build());
        return new ReverseRoutes(built);
    }

    /**
     * Routes, in the order they are tried.
     *
     * @param routes the routes
     * @return the routes
     * @throws IllegalArgumentException if there are none, or two of their clusters have one name
     *     but differ
     */
    public static ReverseRoutes of(List<Route> routes) {
        return new ReverseRoutes(routes);
    }

    /** {@return the routes, unmodifiable, in the order they are tried} */
    public List<Route> routes() {
        return routes;
    }

    /** {@return the clusters the routes name, each once, unmodifiable} */
    public List<UpstreamCluster> clusters() {
        return List.copyOf(clusters.values());
    }

    @Override
    public String toString() {
        return "ReverseRoutes" + routes;
    }
}

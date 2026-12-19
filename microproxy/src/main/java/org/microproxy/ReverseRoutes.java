package org.microproxy;

import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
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

    /**
     * One input to the hash a {@linkplain UpstreamCluster.LoadBalancing#RING_HASH ring hash} or
     * {@linkplain UpstreamCluster.LoadBalancing#MAGLEV Maglev} cluster routes a request by, as
     * Envoy's per-route {@code hash_policy}.
     *
     * <p>A route's policies run in order; each that yields a value mixes its 64-bit xxHash into
     * the running hash ({@code Long.rotateLeft(hash, 1) ^ next}). A {@linkplain #terminal()
     * terminal} policy stops evaluation once a hash has been produced. When none yields a value,
     * a random hash is used.
     */
    public sealed interface HashPolicy {

        /** {@return whether evaluation stops after this policy once a hash has been produced} */
        boolean terminal();

        /**
         * Hashes the value of one request header (multiple values joined by commas).
         *
         * @param name the header's name
         * @param terminal whether to stop once a hash has been produced
         */
        record Header(String name, boolean terminal) implements HashPolicy {
            /** Checks the header name. */
            public Header {
                Objects.requireNonNull(name, "name");
                if (!HeaderMatch.TOKEN.matcher(name).matches()) {
                    throw new IllegalArgumentException("not a header name: \"" + name + "\"");
                }
            }

            @Override
            public String toString() {
                return "header=" + name + (terminal ? ",terminal" : "");
            }
        }

        /**
         * Hashes the value of one request cookie. When {@code ttl} is non-null and the request does
         * not carry the cookie, the proxy generates a random 128-bit value, hashes it, and sets it
         * on the upstream response via {@code Set-Cookie} ({@code HttpOnly}, with {@code Max-Age}
         * when {@code ttl} is positive and {@code Path} when given).
         *
         * @param name the cookie's name (case-sensitive HTTP token)
         * @param ttl how long a generated cookie lasts, in whole seconds ({@link Duration#ZERO}
         *     for a session cookie without {@code Max-Age}); {@code null} to read only and never
         *     generate
         * @param path optional {@code Path} attribute for generated cookies; {@code null} for none
         * @param terminal whether to stop once a hash has been produced
         */
        record Cookie(String name, Duration ttl, String path, boolean terminal) implements HashPolicy {
            /** Checks the cookie name, TTL and path. */
            public Cookie {
                Objects.requireNonNull(name, "name");
                if (!HeaderMatch.TOKEN.matcher(name).matches()) {
                    throw new IllegalArgumentException("not a cookie name: \"" + name + "\"");
                }
                if (ttl != null) {
                    if (ttl.isNegative() || ttl.getNano() != 0 || ttl.toSeconds() > Integer.MAX_VALUE) {
                        throw new IllegalArgumentException("cookie ttl is 0 to " + Integer.MAX_VALUE
                                + " seconds, in whole seconds: " + ttl);
                    }
                }
                if (path != null) {
                    if (ttl == null) {
                        throw new IllegalArgumentException("cookie path requires ttl (use Duration.ZERO for a session cookie)");
                    }
                    if (!validCookiePath(path)) {
                        throw new IllegalArgumentException("invalid cookie path (must start with '/' and contain"
                                + " visible ASCII without ';', ',' or white space): \"" + path + "\"");
                    }
                }
            }

            private static boolean validCookiePath(String path) {
                if (path.isEmpty() || path.charAt(0) != '/') return false;
                for (int i = 0; i < path.length(); i++) {
                    char c = path.charAt(i);
                    if (c <= 0x20 || c >= 0x7F || c == ';' || c == ',') return false;
                }
                return true;
            }

            @Override
            public String toString() {
                StringBuilder sb = new StringBuilder("cookie=").append(name);
                if (ttl != null) sb.append(",ttl=").append(ttl.toSeconds()).append('s');
                if (path != null) sb.append(",path=").append(path);
                if (terminal) sb.append(",terminal");
                return sb.toString();
            }
        }

        /**
         * Hashes the client's IP address (without port; respecting trusted proxies and PROXY
         * protocol).
         *
         * @param terminal whether to stop once a hash has been produced
         */
        record SourceIp(boolean terminal) implements HashPolicy {
            @Override
            public String toString() {
                return terminal ? "source_ip,terminal" : "source_ip";
            }
        }

        /**
         * Hashes the first value of one query parameter in the request URI.
         *
         * @param name the query parameter's name (case-sensitive)
         * @param terminal whether to stop once a hash has been produced
         */
        record QueryParameter(String name, boolean terminal) implements HashPolicy {
            /** Checks the parameter name. */
            public QueryParameter {
                Objects.requireNonNull(name, "name");
                if (!validQueryParam(name)) {
                    throw new IllegalArgumentException("invalid query parameter name (must be non-empty visible"
                            + " ASCII without '&', '=', '#', ',' or white space): \"" + name + "\"");
                }
            }

            private static boolean validQueryParam(String name) {
                if (name.isEmpty()) return false;
                for (int i = 0; i < name.length(); i++) {
                    char c = name.charAt(i);
                    if (c <= 0x20 || c >= 0x7F || c == '&' || c == '=' || c == '#' || c == ',') return false;
                }
                return true;
            }

            @Override
            public String toString() {
                return "query=" + name + (terminal ? ",terminal" : "");
            }
        }

        /**
         * Creates a non-terminal header hash policy.
         *
         * @param name the header's name
         * @return the policy
         */
        static Header header(String name) {
            return new Header(name, false);
        }

        /**
         * Creates a header hash policy.
         *
         * @param name the header's name
         * @param terminal whether to stop once a hash has been produced
         * @return the policy
         */
        static Header header(String name, boolean terminal) {
            return new Header(name, terminal);
        }

        /**
         * Creates a read-only non-terminal cookie hash policy.
         *
         * @param name the cookie's name
         * @return the policy
         */
        static Cookie cookie(String name) {
            return new Cookie(name, null, null, false);
        }

        /**
         * Creates a read-only cookie hash policy.
         *
         * @param name the cookie's name
         * @param terminal whether to stop once a hash has been produced
         * @return the policy
         */
        static Cookie cookie(String name, boolean terminal) {
            return new Cookie(name, null, null, terminal);
        }

        /**
         * Creates a generating cookie hash policy ({@link Duration#ZERO} for a session cookie).
         *
         * @param name the cookie's name
         * @param ttl how long generated cookies last, in whole seconds
         * @return the policy
         */
        static Cookie cookie(String name, Duration ttl) {
            return new Cookie(name, Objects.requireNonNull(ttl, "ttl"), null, false);
        }

        /**
         * Creates a generating cookie hash policy with a {@code Path} attribute.
         *
         * @param name the cookie's name
         * @param ttl how long generated cookies last, in whole seconds
         * @param path the {@code Path} attribute, or {@code null} for none
         * @return the policy
         */
        static Cookie cookie(String name, Duration ttl, String path) {
            return new Cookie(name, Objects.requireNonNull(ttl, "ttl"), path, false);
        }

        /**
         * Creates a cookie hash policy.
         *
         * @param name the cookie's name
         * @param ttl how long generated cookies last, or {@code null} to read only
         * @param path the {@code Path} attribute, or {@code null} for none
         * @param terminal whether to stop once a hash has been produced
         * @return the policy
         */
        static Cookie cookie(String name, Duration ttl, String path, boolean terminal) {
            return new Cookie(name, ttl, path, terminal);
        }

        /** {@return a non-terminal source-IP hash policy} */
        static SourceIp sourceIp() {
            return new SourceIp(false);
        }

        /**
         * Creates a source-IP hash policy.
         *
         * @param terminal whether to stop once a hash has been produced
         * @return the policy
         */
        static SourceIp sourceIp(boolean terminal) {
            return new SourceIp(terminal);
        }

        /**
         * Creates a non-terminal query-parameter hash policy.
         *
         * @param name the query parameter's name
         * @return the policy
         */
        static QueryParameter queryParameter(String name) {
            return new QueryParameter(name, false);
        }

        /**
         * Creates a query-parameter hash policy.
         *
         * @param name the query parameter's name
         * @param terminal whether to stop once a hash has been produced
         * @return the policy
         */
        static QueryParameter queryParameter(String name, boolean terminal) {
            return new QueryParameter(name, terminal);
        }

        /**
         * Parses a hash policy from its text form (the value after {@code hash:} in a route):
         * {@code header=<name>[,terminal]},
         * {@code cookie=<name>[,ttl=<n><s|m|h|d>][,path=<path>][,terminal]},
         * {@code source_ip[,terminal]}, or {@code query=<name>[,terminal]}.
         *
         * @param text the policy's text
         * @return the policy
         * @throws IllegalArgumentException if the text is invalid
         */
        static HashPolicy parse(String text) {
            Objects.requireNonNull(text, "text");
            if (text.isEmpty()) {
                throw new IllegalArgumentException("hash policy is empty (expected header=<name>, cookie=<name>,"
                        + " source_ip or query=<name>)");
            }
            String[] parts = text.split(",", -1);
            String first = parts[0];
            if (first.equals("source_ip")) {
                return new SourceIp(parseTerminalOnly(parts, "source_ip"));
            }
            if (first.startsWith("header=")) {
                return new Header(first.substring("header=".length()), parseTerminalOnly(parts, "header"));
            }
            if (first.startsWith("query=")) {
                return new QueryParameter(first.substring("query=".length()), parseTerminalOnly(parts, "query"));
            }
            if (first.startsWith("cookie=")) {
                String name = first.substring("cookie=".length());
                Duration ttl = null;
                String path = null;
                boolean terminal = false;
                for (int i = 1; i < parts.length; i++) {
                    String part = parts[i];
                    if (part.equals("terminal")) {
                        if (terminal) throw new IllegalArgumentException("cookie hash policy gives terminal twice");
                        terminal = true;
                    } else if (part.startsWith("ttl=")) {
                        if (ttl != null) throw new IllegalArgumentException("cookie hash policy gives ttl twice");
                        ttl = parseTtl(part.substring("ttl=".length()));
                    } else if (part.startsWith("path=")) {
                        if (path != null) throw new IllegalArgumentException("cookie hash policy gives path twice");
                        path = part.substring("path=".length());
                    } else {
                        throw new IllegalArgumentException("unknown cookie hash policy option: \"" + part
                                + "\" (expected ttl=<duration>, path=<path> or terminal)");
                    }
                }
                return new Cookie(name, ttl, path, terminal);
            }
            throw new IllegalArgumentException("unknown hash policy: \"" + first
                    + "\" (expected header=<name>, cookie=<name>, source_ip or query=<name>)");
        }

        private static boolean parseTerminalOnly(String[] parts, String kind) {
            boolean terminal = false;
            for (int i = 1; i < parts.length; i++) {
                if (parts[i].equals("terminal")) {
                    if (terminal) throw new IllegalArgumentException(kind + " hash policy gives terminal twice");
                    terminal = true;
                } else {
                    throw new IllegalArgumentException("unexpected option on " + kind + " hash policy: \"" + parts[i]
                            + "\" (only terminal is allowed)");
                }
            }
            return terminal;
        }

        private static Duration parseTtl(String text) {
            if (text.equals("0") || text.equals("0s")) return Duration.ZERO;
            if (!text.matches("[0-9]{1,10}[smhd]")) {
                throw new IllegalArgumentException("cookie ttl needs a whole number and unit (s, m, h or d;"
                        + " 0s for a session cookie): \"" + text + "\"");
            }
            long value = Long.parseLong(text.substring(0, text.length() - 1));
            long mult = switch (text.charAt(text.length() - 1)) {
                case 's' -> 1L;
                case 'm' -> 60L;
                case 'h' -> 3_600L;
                case 'd' -> 86_400L;
                default -> throw new AssertionError();
            };
            long seconds = value * mult;
            if (seconds > Integer.MAX_VALUE) {
                throw new IllegalArgumentException("cookie ttl exceeds " + Integer.MAX_VALUE + " seconds: \"" + text + "\"");
            }
            return Duration.ofSeconds(seconds);
        }
    }

    /** One route: its conditions, all of which a request must meet, its clusters, and its hash policies. */
    public static final class Route {
        private final String host;
        private final String path;
        private final String pathPrefix;
        private final Pattern pathRegex;
        private final List<HeaderMatch> headers;
        private final List<WeightedCluster> clusters;
        private final List<HashPolicy> hashPolicies;

        private Route(RouteBuilder b) {
            this.host = b.host;
            this.path = b.path;
            this.pathPrefix = b.pathPrefix;
            this.pathRegex = b.pathRegex;
            this.headers = List.copyOf(b.headers);
            this.clusters = List.copyOf(b.clusters);
            this.hashPolicies = List.copyOf(b.hashPolicies);
            if (clusters.isEmpty()) throw new IllegalArgumentException("a route has no cluster: " + this);
            if (clusters.stream().allMatch(c -> c.weight() == 0)) {
                throw new IllegalArgumentException("every cluster of a route has the weight 0: " + this);
            }
            if (clusters.stream().map(c -> c.cluster().name()).distinct().count() != clusters.size()) {
                throw new IllegalArgumentException("a route names a cluster twice: " + this);
            }
            if (!hashPolicies.isEmpty()
                    && clusters.stream().noneMatch(c -> c.weight() > 0 && c.cluster().loadBalancing().hashing())) {
                throw new IllegalArgumentException("a route with a hash policy needs a ring_hash or maglev cluster"
                        + " with positive weight: " + this);
            }
        }

        /**
         * A route from its text, as {@code --reverse-route} and the {@code reverse_route.<n>}
         * properties give it: its conditions, an arrow and its clusters, with white space between
         * the conditions and around the arrow.
         *
         * <pre>{@code
         * host:api.example.com prefix:/v2 header:X-Env=canary -> api*95, api-canary*5
         * prefix:/api -> api hash:header=X-User-Id,terminal hash:cookie=sid,ttl=3600s,path=/api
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
         * <p>After the clusters, optional route options, each {@code <name>:<value>}:
         *
         * <ul>
         *   <li>{@code hash:<policy>}, repeatable in evaluation order, for {@link
         *       RouteBuilder#hashPolicy}: {@code header=<name>[,terminal]},
         *       {@code cookie=<name>[,ttl=<n><s|m|h|d>][,path=<path>][,terminal]},
         *       {@code source_ip[,terminal]} or {@code query=<name>[,terminal]}.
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

        /** {@return the ordered hash policies for hashing clusters, unmodifiable} */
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
            for (HashPolicy p : hashPolicies) {
                options.append(" hash:").append(p);
            }
            return (parts.isEmpty() ? "any" : String.join(" ", parts)) + " -> " + String.join(", ", to) + options;
        }
    }

    /** Reads a route's text ({@link Route#parse}). */
    private static final class RouteText {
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
            String to = String.join(" ", Arrays.copyOfRange(words, 0, first));
            for (String c : to.split(",", -1)) cluster(route, c.strip(), clusters);
            options(route, Arrays.copyOfRange(words, first, words.length));
            return route.build();
        }

        private static void options(RouteBuilder route, String[] words) {
            for (String word : words) {
                int colon = word.indexOf(':');
                String name = colon < 0 ? word : word.substring(0, colon);
                String value = colon < 0 ? "" : word.substring(colon + 1);
                if (colon < 0 || !name.equals("hash")) {
                    throw new IllegalArgumentException("\"" + word + "\" is not an option (expected hash:<policy>;"
                            + " commas separate clusters, and a value has no white space)");
                }
                route.hashPolicy(HashPolicy.parse(value));
            }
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
        private final List<HashPolicy> hashPolicies = new ArrayList<>();

        private RouteBuilder() {}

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
         * Appends a hash policy for consistent-hashing clusters ({@link
         * UpstreamCluster.LoadBalancing#RING_HASH}, {@link UpstreamCluster.LoadBalancing#MAGLEV}).
         * Policies run in the order added. A route with one or more hash policies must name at
         * least one hashing cluster with positive weight; on a weighted route with mixed clusters,
         * hash policies apply only when a hashing cluster is drawn.
         *
         * @param policy the policy
         * @return this builder
         */
        public RouteBuilder hashPolicy(HashPolicy policy) {
            hashPolicies.add(Objects.requireNonNull(policy, "policy"));
            return this;
        }

        /**
         * Builds the route.
         *
         * @return the route
         * @throws IllegalArgumentException if it has no cluster, only clusters of weight 0, one
         *     twice, or a hash policy with no hashing cluster of positive weight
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
        for (Route route : this.routes) {
            for (WeightedCluster c : route.clusters()) {
                UpstreamCluster other = byName.putIfAbsent(c.cluster().name().toLowerCase(Locale.ROOT), c.cluster());
                if (other != null && !other.equals(c.cluster())) {
                    throw new IllegalArgumentException("two different clusters are named " + other.name());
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

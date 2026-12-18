package org.microproxy;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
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

        private Route(RouteBuilder b) {
            this.host = b.host;
            this.path = b.path;
            this.pathPrefix = b.pathPrefix;
            this.pathRegex = b.pathRegex;
            this.headers = List.copyOf(b.headers);
            this.clusters = List.copyOf(b.clusters);
            if (clusters.isEmpty()) throw new IllegalArgumentException("a route has no cluster: " + this);
            if (clusters.stream().allMatch(c -> c.weight() == 0)) {
                throw new IllegalArgumentException("every cluster of a route has the weight 0: " + this);
            }
            if (clusters.stream().map(c -> c.cluster().name()).distinct().count() != clusters.size()) {
                throw new IllegalArgumentException("a route names a cluster twice: " + this);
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


        @Override
        public String toString() {
            List<String> parts = new ArrayList<>();
            if (host != null) parts.add("host:" + host);
            if (path != null) parts.add("path:" + path);
            if (pathPrefix != null) parts.add("prefix:" + pathPrefix);
            if (pathRegex != null) parts.add("regex:" + pathRegex.pattern());
            for (HeaderMatch header : headers) parts.add("header:" + header);
            List<String> to = new ArrayList<>();
            for (WeightedCluster c : clusters) {
                to.add(clusters.size() == 1 ? c.cluster().name() : c.cluster().name() + ":" + c.weight());
            }
            return (parts.isEmpty() ? "any" : String.join(" ", parts)) + " -> " + String.join(", ", to);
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
         * Builds the route.
         *
         * @return the route
         * @throws IllegalArgumentException if it has no cluster, only clusters of weight 0, or one
         *     twice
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

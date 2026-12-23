package org.microproxy;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;

/**
 * Envoy's circuit breakers for the proxy's upstreams: limits on the connections, the requests
 * waiting for a connection, the requests in progress and the retries the proxy has with each
 * upstream at once. Over a limit, the proxy answers {@code 503} at once, with the {@code UO}
 * response flag, instead of queueing the request behind the others.
 *
 * <p>An upstream is a destination {@code host:port} for requests and tunnels that go straight to
 * the server, and a chained proxy (by its address) for those that go through one: a destination
 * reached through a chained proxy counts against the proxy's thresholds, not its own. Every
 * upstream gets the default thresholds ({@link #thresholds()}) unless {@link #forHost} or {@link
 * #forChainedProxy} names it.
 *
 * <p>A reverse proxy's cluster ({@link UpstreamCluster}, {@code --reverse-cluster}) may have
 * thresholds of its own ({@link #forCluster}): limits on what the requests routed to it use
 * across all its endpoints, as Envoy's cluster circuit breakers are, on top of each endpoint's
 * own. A request routed to the cluster must pass both. A connection counts toward the cluster
 * whose request opened it for as long as it is open, even while a pooled connection serves a
 * request routed to another cluster that lists the same endpoint.
 *
 * <p>The breakers are off unless configured: a proxy's bootstrap starts from {@link #unlimited()},
 * since any limit would newly refuse traffic that a busy upstream (a single chained proxy that
 * every client goes through, say) gets today.
 *
 * <ul>
 *   <li>{@code max_connections}: connections (TCP, and tunnels and request streams through an
 *       HTTP/2 chained proxy) open to the upstream, idle ones included. A request or tunnel that needs one more is
 *       refused; one that finds an idle connection is not.
 *   <li>{@code max_pending_requests}: requests and tunnels waiting for a connection to the
 *       upstream (connecting, or waiting for a pooled connection or an HTTP/2 stream).
 *   <li>{@code max_requests}: requests in progress to the upstream ({@code CONNECT} tunnels are
 *       counted as connections, not requests).
 *   <li>{@code max_retries}: retries in progress to the upstream, for the retry policy.
 * </ul>
 *
 * <p>Envoy's defaults are 1024 connections, 1024 pending requests, 1024 requests and 3 retries
 * per upstream ({@link #defaults()}): what a threshold left out of a setting takes. {@link
 * #unlimited()} turns the breakers off. Set them with {@link
 * HttpProxyServerBootstrap#withCircuitBreakers}, {@code --circuit-breakers} or the {@code
 * circuit_breakers} property.
 *
 * <p>Instances are immutable and thread-safe; {@link #forHost} and {@link #forChainedProxy} return
 * new ones.
 */
public final class CircuitBreakers {

    /** The value that means no limit. */
    public static final int UNLIMITED = Integer.MAX_VALUE;

    /**
     * The thresholds of one upstream. Each is at least 0; {@link #UNLIMITED} sets no limit, and 0
     * refuses everything that would count against it.
     *
     * @param maxConnections connections open to the upstream at once ({@code max_connections})
     * @param maxPendingRequests requests waiting for a connection at once ({@code max_pending_requests})
     * @param maxRequests requests in progress at once ({@code max_requests})
     * @param maxRetries retries in progress at once ({@code max_retries})
     */
    public record Thresholds(int maxConnections, int maxPendingRequests, int maxRequests, int maxRetries) {

        private static final Thresholds DEFAULTS = new Thresholds(1024, 1024, 1024, 3);
        private static final Thresholds UNLIMITED_ALL = new Thresholds(UNLIMITED, UNLIMITED, UNLIMITED, UNLIMITED);

        /**
         * Checks that every threshold is at least 0.
         *
         * @throws IllegalArgumentException if one is negative
         */
        public Thresholds {
            check("max_connections", maxConnections);
            check("max_pending_requests", maxPendingRequests);
            check("max_requests", maxRequests);
            check("max_retries", maxRetries);
        }

        private static void check(String name, int value) {
            if (value < 0) throw new IllegalArgumentException(name + " must be at least 0: " + value);
        }

        /**
         * Envoy's defaults: 1024 connections, 1024 pending requests, 1024 requests, 3 retries.
         *
         * @return the default thresholds
         */
        public static Thresholds defaults() {
            return DEFAULTS;
        }

        /**
         * No limits at all.
         *
         * @return thresholds that never refuse
         */
        public static Thresholds unlimited() {
            return UNLIMITED_ALL;
        }

        /**
         * Whether none of the thresholds limits anything.
         *
         * @return true when every threshold is {@link #UNLIMITED}
         */
        public boolean isUnlimited() {
            return equals(UNLIMITED_ALL);
        }

        /**
         * Parses {@code max_connections=N,max_pending_requests=N,max_requests=N,max_retries=N}, in
         * any order, each optional (one left out keeps Envoy's default, whatever else is
         * configured); a value may be {@code unlimited}. The whole text {@code unlimited} sets no
         * limits, and {@code default} (or an empty text) Envoy's defaults.
         *
         * @param spec the text to parse
         * @return the thresholds it describes
         * @throws IllegalArgumentException if a key is unknown or a value malformed
         */
        public static Thresholds parse(String spec) {
            Objects.requireNonNull(spec, "spec");
            String text = spec.strip();
            if (text.equalsIgnoreCase("unlimited")) return UNLIMITED_ALL;
            if (text.isEmpty() || text.equalsIgnoreCase("default")) return DEFAULTS;
            int connections = DEFAULTS.maxConnections;
            int pending = DEFAULTS.maxPendingRequests;
            int requests = DEFAULTS.maxRequests;
            int retries = DEFAULTS.maxRetries;
            for (String pair : text.split(",")) {
                String field = pair.strip();
                if (field.isEmpty()) continue;
                int eq = field.indexOf('=');
                if (eq < 0) throw new IllegalArgumentException("circuit breaker threshold needs name=value: " + field);
                String name = field.substring(0, eq).strip().toLowerCase(Locale.ROOT);
                int value = value(name, field.substring(eq + 1).strip());
                switch (name) {
                    case "max_connections" -> connections = value;
                    case "max_pending_requests" -> pending = value;
                    case "max_requests" -> requests = value;
                    case "max_retries" -> retries = value;
                    default -> throw new IllegalArgumentException("unknown circuit breaker threshold: " + name
                            + " (max_connections, max_pending_requests, max_requests, max_retries)");
                }
            }
            return new Thresholds(connections, pending, requests, retries);
        }

        private static int value(String name, String text) {
            if (text.equalsIgnoreCase("unlimited")) return UNLIMITED;
            try {
                long v = Long.parseLong(text);
                if (v < 0) throw new IllegalArgumentException(name + " must be at least 0: " + text);
                return v >= UNLIMITED ? UNLIMITED : (int) v;
            } catch (NumberFormatException e) {
                throw new IllegalArgumentException("invalid " + name + ": " + text);
            }
        }

        /**
         * The thresholds in the form {@link #parse} reads, {@code unlimited} for a threshold
         * without a limit.
         *
         * @return {@code max_connections=...,max_pending_requests=...,max_requests=...,max_retries=...}
         */
        public String spec() {
            return "max_connections=" + text(maxConnections) + ",max_pending_requests=" + text(maxPendingRequests)
                    + ",max_requests=" + text(maxRequests) + ",max_retries=" + text(maxRetries);
        }

        private static String text(int value) {
            return value == UNLIMITED ? "unlimited" : Integer.toString(value);
        }
    }

    private static final CircuitBreakers DEFAULTS =
            new CircuitBreakers(Thresholds.defaults(), Map.of(), Map.of(), Map.of());
    private static final CircuitBreakers UNLIMITED_BREAKERS =
            new CircuitBreakers(Thresholds.unlimited(), Map.of(), Map.of(), Map.of());
    /** A cluster's name, as {@link UpstreamCluster} allows it. */
    private static final java.util.regex.Pattern CLUSTER =
            java.util.regex.Pattern.compile("[A-Za-z0-9_-][A-Za-z0-9._-]{0,127}");

    private final Thresholds thresholds;
    private final Map<String, Thresholds> hosts;
    private final Map<String, Thresholds> chainedProxies;
    private final Map<String, Thresholds> clusters;

    private CircuitBreakers(Thresholds thresholds, Map<String, Thresholds> hosts, Map<String, Thresholds> chainedProxies,
            Map<String, Thresholds> clusters) {
        this.thresholds = thresholds;
        this.hosts = hosts;
        this.chainedProxies = chainedProxies;
        this.clusters = clusters;
    }

    /**
     * Envoy's default thresholds for every upstream ({@link Thresholds#defaults()}). Not the
     * proxy's default, which is {@link #unlimited()}.
     *
     * @return Envoy's default circuit breakers
     */
    public static CircuitBreakers defaults() {
        return DEFAULTS;
    }

    /**
     * No limits for any upstream: the breakers never open. The proxy's default.
     *
     * @return circuit breakers that never refuse
     */
    public static CircuitBreakers unlimited() {
        return UNLIMITED_BREAKERS;
    }

    /**
     * {@code thresholds} for every upstream that {@link #forHost} or {@link #forChainedProxy} does
     * not name.
     *
     * @param thresholds the default thresholds
     * @return circuit breakers with those defaults
     */
    public static CircuitBreakers of(Thresholds thresholds) {
        return new CircuitBreakers(Objects.requireNonNull(thresholds, "thresholds"), Map.of(), Map.of(), Map.of());
    }

    /**
     * These breakers, with {@code thresholds} as the default for every upstream not named.
     *
     * @param thresholds the default thresholds
     * @return new circuit breakers
     */
    public CircuitBreakers withDefaults(Thresholds thresholds) {
        return new CircuitBreakers(Objects.requireNonNull(thresholds, "thresholds"), hosts, chainedProxies, clusters);
    }

    /**
     * These breakers, with {@code thresholds} for requests and tunnels straight to the server
     * {@code hostAndPort}.
     *
     * @param hostAndPort the destination, {@code host:port} ({@code [v6]:port} for an IPv6 literal)
     * @param thresholds its thresholds
     * @return new circuit breakers
     * @throws IllegalArgumentException if {@code hostAndPort} is not {@code host:port}
     */
    public CircuitBreakers forHost(String hostAndPort, Thresholds thresholds) {
        return new CircuitBreakers(this.thresholds, with(hosts, key(hostAndPort), thresholds), chainedProxies, clusters);
    }

    /**
     * These breakers, with {@code thresholds} for everything that goes through the chained proxy
     * at {@code hostAndPort} ({@link ChainedProxy#getChainedProxyAddress()}).
     *
     * @param hostAndPort the chained proxy's address, {@code host:port} ({@code [v6]:port} for an
     *     IPv6 literal), as its address names it
     * @param thresholds its thresholds
     * @return new circuit breakers
     * @throws IllegalArgumentException if {@code hostAndPort} is not {@code host:port}
     */
    public CircuitBreakers forChainedProxy(String hostAndPort, Thresholds thresholds) {
        return new CircuitBreakers(this.thresholds, hosts, with(chainedProxies, withoutZone(key(hostAndPort)), thresholds), clusters);
    }

    /**
     * These breakers, with {@code thresholds} for the reverse proxy's cluster {@code name} as a
     * whole: its connections, pending requests, requests and retries counted across all its
     * endpoints, for the requests routed to it ({@link ReverseRoutes}). Each endpoint keeps its
     * own thresholds ({@link #forHost}, else the default) too: a request must pass both. A
     * connection counts toward the cluster whose request opened it until it closes, even while
     * it serves, pooled, a request routed to another cluster that lists the same endpoint. A
     * cluster without thresholds of its own has no limit as a whole. A cluster's name is one
     * whatever its case, as the routes have it: these replace thresholds given for {@code name} in
     * another case.
     *
     * @param name the cluster's name ({@link UpstreamCluster#name()})
     * @param thresholds its thresholds
     * @return new circuit breakers
     * @throws IllegalArgumentException if {@code name} is not a cluster name
     */
    public CircuitBreakers forCluster(String name, Thresholds thresholds) {
        Objects.requireNonNull(name, "name");
        if (!CLUSTER.matcher(name).matches()) {
            throw new IllegalArgumentException("not a cluster name (letters, digits, '.', '_' and '-'): \"" + name + "\"");
        }
        Map<String, Thresholds> others = new LinkedHashMap<>(clusters);
        others.keySet().removeIf(other -> other.equalsIgnoreCase(name));
        return new CircuitBreakers(this.thresholds, hosts, chainedProxies, with(others, name, thresholds));
    }

    private static Map<String, Thresholds> with(Map<String, Thresholds> map, String key, Thresholds thresholds) {
        Objects.requireNonNull(thresholds, "thresholds");
        Map<String, Thresholds> copy = new LinkedHashMap<>(map);
        copy.put(key, thresholds);
        return Collections.unmodifiableMap(copy);
    }

    /**
     * The thresholds of every upstream not named by {@link #forHost} or {@link #forChainedProxy}.
     *
     * @return the default thresholds
     */
    public Thresholds thresholds() {
        return thresholds;
    }

    /**
     * The destinations with thresholds of their own, by {@code host:port} in lower case.
     *
     * @return an unmodifiable map
     */
    public Map<String, Thresholds> hosts() {
        return hosts;
    }

    /**
     * The chained proxies with thresholds of their own, by {@code host:port} in lower case.
     *
     * @return an unmodifiable map
     */
    public Map<String, Thresholds> chainedProxies() {
        return chainedProxies;
    }

    /**
     * The clusters with thresholds as a whole ({@link #forCluster}), by name.
     *
     * @return an unmodifiable map
     */
    public Map<String, Thresholds> clusters() {
        return clusters;
    }

    /**
     * The thresholds of the destination {@code hostAndPort}: its own, else the default.
     *
     * @param hostAndPort the destination, {@code host:port}
     * @return its thresholds
     */
    public Thresholds thresholdsForHost(String hostAndPort) {
        return hosts.getOrDefault(HostNames.ofAuthority(hostAndPort), thresholds);
    }

    /**
     * The thresholds of the chained proxy at {@code hostAndPort}: its own, else the default.
     *
     * @param hostAndPort the chained proxy's address, {@code host:port}
     * @return its thresholds
     */
    public Thresholds thresholdsForChainedProxy(String hostAndPort) {
        return chainedProxies.getOrDefault(withoutZone(HostNames.ofAuthority(hostAndPort)), thresholds);
    }

    /**
     * Whether no upstream has any limit.
     *
     * @return true when the default and every named upstream's thresholds are unlimited
     */
    public boolean isUnlimited() {
        return thresholds.isUnlimited() && hosts.values().stream().allMatch(Thresholds::isUnlimited)
                && chainedProxies.values().stream().allMatch(Thresholds::isUnlimited)
                && clusters.values().stream().allMatch(Thresholds::isUnlimited);
    }

    /** An IPv6 authority without its zone, which a chained proxy's address may have or not. */
    private static String withoutZone(String authority) {
        int zone = authority.indexOf('%');
        return zone < 0 || !authority.startsWith("[") ? authority : authority.substring(0, zone) + authority.substring(authority.lastIndexOf(']'));
    }

    /**
     * {@code hostAndPort} checked and in one spelling ({@link HostNames}): a host (or a bracketed IPv6 literal), a colon
     * and a port from 1 to 65535.
     */
    private static String key(String hostAndPort) {
        Objects.requireNonNull(hostAndPort, "hostAndPort");
        String text = HostNames.ofAuthority(hostAndPort.strip());
        int colon = text.lastIndexOf(':');
        String host = colon > 0 ? text.substring(0, colon) : "";
        boolean bracketed = host.startsWith("[") && host.endsWith("]") && host.length() > 2;
        if (host.isEmpty() || (!bracketed && host.indexOf(':') >= 0) || host.indexOf('/') >= 0 || host.indexOf('@') >= 0) {
            throw new IllegalArgumentException("circuit breakers need host:port ([v6]:port for IPv6): " + hostAndPort);
        }
        int port;
        try {
            port = Integer.parseInt(text.substring(colon + 1));
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException("circuit breakers need host:port, with a port: " + hostAndPort);
        }
        if (port < 1 || port > 65535) throw new IllegalArgumentException("invalid port: " + hostAndPort);
        return host + ":" + port;
    }

    @Override
    public boolean equals(Object o) {
        return o instanceof CircuitBreakers c && thresholds.equals(c.thresholds) && hosts.equals(c.hosts)
                && chainedProxies.equals(c.chainedProxies) && clusters.equals(c.clusters);
    }

    @Override
    public int hashCode() {
        return Objects.hash(thresholds, hosts, chainedProxies, clusters);
    }

    @Override
    public String toString() {
        StringBuilder sb = new StringBuilder("CircuitBreakers[").append(thresholds.spec());
        hosts.forEach((k, v) -> sb.append("; ").append(k).append(": ").append(v.spec()));
        chainedProxies.forEach((k, v) -> sb.append("; chained proxy ").append(k).append(": ").append(v.spec()));
        clusters.forEach((k, v) -> sb.append("; cluster ").append(k).append(": ").append(v.spec()));
        return sb.append(']').toString();
    }
}

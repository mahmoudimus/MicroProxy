package org.microproxy;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * A named set of servers a reverse proxy's {@linkplain ReverseRoutes routes} send requests to:
 * its endpoints, the one scheme they are all spoken to in, and how each request's endpoint is
 * picked ({@link LoadBalancing}).
 *
 * <pre>{@code
 * UpstreamCluster api = UpstreamCluster.builder("api", "http")
 *         .endpoint("10.0.0.1", 8080)
 *         .endpoint("10.0.0.2", 8080, 3)
 *         .loadBalancing(UpstreamCluster.LoadBalancing.LEAST_REQUEST)
 *         .build();
 * }</pre>
 *
 * <p>The scheme means what it does for a single upstream ({@link ReverseProxyMode}): {@code http},
 * {@code https} or {@code h2c}; not {@code tcp}, whose connections carry no request to route. The
 * endpoints are fixed. Each is an upstream of its own for circuit breakers, outlier detection and
 * stats, by its {@code host:port}: two clusters that list the same one share what is known of it.
 *
 * <p>Immutable and thread-safe.
 */
public final class UpstreamCluster {

    /** How a cluster picks each request's endpoint, among those in service. */
    public enum LoadBalancing {
        /** Each in turn, as often as its weight says, spread evenly. The default. */
        ROUND_ROBIN,
        /**
         * Two endpoints drawn at random by weight (the power of two choices), and of them the one
         * with fewer requests in progress from this proxy for its weight.
         */
        LEAST_REQUEST,
        /** One drawn at random by weight. */
        RANDOM
    }

    /** The largest weight of an endpoint, and of a cluster in a route. */
    public static final int MAX_WEIGHT = 1_000_000;

    private static final Pattern NAME = Pattern.compile("[A-Za-z0-9_-][A-Za-z0-9._-]{0,127}");

    /**
     * One server of a cluster.
     *
     * @param host the host name or IP address (IPv6 without brackets)
     * @param port the port, 1 to 65535
     * @param weight its share of the cluster's requests next to the others', 1 to {@link #MAX_WEIGHT}
     */
    public record Endpoint(String host, int port, int weight) {
        /**
         * Checks the components.
         *
         * @param host the host
         * @param port the port
         * @param weight the weight
         * @throws IllegalArgumentException if one is invalid
         */
        public Endpoint {
            Objects.requireNonNull(host, "host");
            if (host.isBlank() || host.chars().anyMatch(c -> c <= ' ' || c >= 0x7f || "/@[]?#\\".indexOf(c) >= 0)
                    || host.indexOf(':') >= 0 && host.indexOf(':') == host.lastIndexOf(':')) {
                throw new IllegalArgumentException("an endpoint's host is a host name or an IP address, without a"
                        + " scheme, port or brackets: \"" + host + "\"");
            }
            if (port < 1 || port > 65535) throw new IllegalArgumentException("invalid endpoint port: " + port);
            if (weight < 1 || weight > MAX_WEIGHT) {
                throw new IllegalArgumentException("an endpoint's weight is 1 to " + MAX_WEIGHT + ": " + weight);
            }
        }

        /** {@return the endpoint as {@code host:port}, with IPv6 addresses in brackets} */
        public String hostAndPort() {
            return (host.indexOf(':') >= 0 ? "[" + host + "]" : host) + ":" + port;
        }
    }

    private final String name;
    private final String scheme;
    private final List<Endpoint> endpoints;
    private final LoadBalancing loadBalancing;

    private UpstreamCluster(Builder b) {
        if (b.endpoints.isEmpty()) throw new IllegalArgumentException("the cluster " + b.name + " has no endpoints");
        this.name = b.name;
        this.scheme = b.scheme;
        this.endpoints = List.copyOf(b.endpoints);
        this.loadBalancing = b.loadBalancing;
    }

    /**
     * Starts a cluster.
     *
     * @param name its name, for log lines and failures: letters, digits, {@code .}, {@code _} and
     *     {@code -}, at most 128 of them, not starting with a dot
     * @param scheme how its endpoints are spoken to: {@code http}, {@code https} or {@code h2c}
     * @return a builder
     * @throws IllegalArgumentException if either is invalid
     */
    public static Builder builder(String name, String scheme) {
        return new Builder(name, scheme);
    }

    /** {@return the cluster's name} */
    public String name() {
        return name;
    }

    /** {@return how its endpoints are spoken to: {@code http}, {@code https} or {@code h2c}} */
    public String scheme() {
        return scheme;
    }

    /** {@return its endpoints, unmodifiable, in the order they were added} */
    public List<Endpoint> endpoints() {
        return endpoints;
    }

    /** {@return how each request's endpoint is picked} */
    public LoadBalancing loadBalancing() {
        return loadBalancing;
    }

    @Override
    public boolean equals(Object o) {
        return o instanceof UpstreamCluster c && name.equals(c.name) && scheme.equals(c.scheme)
                && endpoints.equals(c.endpoints) && loadBalancing == c.loadBalancing;
    }

    @Override
    public int hashCode() {
        return Objects.hash(name, scheme, endpoints, loadBalancing);
    }

    @Override
    public String toString() {
        return "UpstreamCluster[" + name + ", " + scheme + ", " + loadBalancing + ", " + endpoints + "]";
    }

    /** Builds an {@link UpstreamCluster}. */
    public static final class Builder {
        private final String name;
        private final String scheme;
        private final List<Endpoint> endpoints = new ArrayList<>();
        private final Set<String> added = new HashSet<>();
        private LoadBalancing loadBalancing = LoadBalancing.ROUND_ROBIN;

        private Builder(String name, String scheme) {
            Objects.requireNonNull(name, "name");
            if (!NAME.matcher(name).matches()) {
                throw new IllegalArgumentException("a cluster's name is 1 to 128 letters, digits, '.', '_' and '-',"
                        + " not starting with a dot: \"" + name + "\"");
            }
            this.name = name;
            this.scheme = Objects.requireNonNull(scheme, "scheme").toLowerCase(Locale.ROOT);
            if (!Set.of("http", "https", "h2c").contains(this.scheme)) {
                throw new IllegalArgumentException("unsupported scheme for the cluster " + name + ": " + scheme
                        + " (expected http, https or h2c)");
            }
        }

        /**
         * Adds an endpoint of weight 1.
         *
         * @param host the host name or IP address (IPv6 without brackets)
         * @param port the port
         * @return this builder
         * @throws IllegalArgumentException if either is invalid, or the cluster has the endpoint already
         */
        public Builder endpoint(String host, int port) {
            return endpoint(host, port, 1);
        }

        /**
         * Adds an endpoint.
         *
         * @param host the host name or IP address (IPv6 without brackets)
         * @param port the port
         * @param weight its share of the cluster's requests next to the others', 1 to {@link #MAX_WEIGHT}
         * @return this builder
         * @throws IllegalArgumentException if one is invalid, or the cluster has the endpoint already
         */
        public Builder endpoint(String host, int port, int weight) {
            Endpoint endpoint = new Endpoint(host, port, weight);
            if (!added.add(endpoint.hostAndPort().toLowerCase(Locale.ROOT))) {
                throw new IllegalArgumentException("the cluster " + name + " has the endpoint "
                        + endpoint.hostAndPort() + " twice: give it a weight instead");
            }
            endpoints.add(endpoint);
            return this;
        }

        /**
         * Sets how each request's endpoint is picked ({@link LoadBalancing#ROUND_ROBIN} by default).
         *
         * @param loadBalancing the policy
         * @return this builder
         */
        public Builder loadBalancing(LoadBalancing loadBalancing) {
            this.loadBalancing = Objects.requireNonNull(loadBalancing, "loadBalancing");
            return this;
        }

        /**
         * Builds the cluster.
         *
         * @return the cluster
         * @throws IllegalArgumentException if it has no endpoints
         */
        public UpstreamCluster build() {
            return new UpstreamCluster(this);
        }
    }
}

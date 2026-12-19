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
 * <p>A cluster has a text form too ({@link #parse}), which {@link #toString} writes.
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
        RANDOM,
        /**
         * Consistent hashing on a Ketama-style ring: each request's hash (from its route's
         * {@linkplain ReverseRoutes.HashPolicy hash policies}, or at random when none produces one)
         * picks the next point clockwise on the ring, walking past endpoints out of service.
         */
        RING_HASH,
        /**
         * Consistent hashing with Google's Maglev lookup table: O(1) lookup on a prime-sized table,
         * walking past endpoints out of service.
         */
        MAGLEV;

        /** {@return whether this policy routes requests by a hash ({@link #RING_HASH} or {@link #MAGLEV})} */
        public boolean hashing() {
            return this == RING_HASH || this == MAGLEV;
        }
    }

    /** The largest weight of an endpoint, and of a cluster in a route. */
    public static final int MAX_WEIGHT = 1_000_000;
    /** Default minimum ring size for {@link LoadBalancing#RING_HASH}, matching Envoy. */
    public static final int DEFAULT_MINIMUM_RING_SIZE = 1_024;
    /**
     * Default maximum ring size for {@link LoadBalancing#RING_HASH}: 1,048,576 points (~16 MiB).
     * Envoy's larger maximum ({@link #MAX_RING_SIZE}) remains available when set explicitly.
     */
    public static final int DEFAULT_MAXIMUM_RING_SIZE = 1_048_576;
    /** Largest allowed ring size for {@link LoadBalancing#RING_HASH}, matching Envoy (~128 MiB). */
    public static final int MAX_RING_SIZE = 8_388_608;
    /** Default prime table size for {@link LoadBalancing#MAGLEV}, matching Envoy. */
    public static final int DEFAULT_MAGLEV_TABLE_SIZE = 65_537;
    /** Largest allowed prime table size for {@link LoadBalancing#MAGLEV}, matching Envoy. */
    public static final int MAX_MAGLEV_TABLE_SIZE = 5_000_011;

    /** What host names and IP addresses are made of. */
    private static final Pattern HOST = Pattern.compile("[A-Za-z0-9._:~-]+");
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
            if (host.indexOf('%') >= 0) {
                // (Its connections would go nowhere: the destination policy drops or refuses a zone.)
                throw new IllegalArgumentException("an endpoint cannot carry an IPv6 zone: \"" + host + "\"");
            }
            if (!HOST.matcher(host).matches()
                    || host.indexOf(':') >= 0 && host.indexOf(':') == host.lastIndexOf(':')) {
                throw new IllegalArgumentException("an endpoint's host is a host name or an IP address, without a"
                        + " scheme, port or brackets: \"" + host + "\"");
            }
            if (host.indexOf(':') >= 0 && DestinationPolicy.parseLiteral(host) == null) {
                // An IPv6 address, and nothing that only looks like one.
                throw new IllegalArgumentException("not an IPv6 address: \"" + host + "\"");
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
    private final int minimumRingSize;
    private final int maximumRingSize;
    private final int maglevTableSize;

    private UpstreamCluster(Builder b) {
        if (b.endpoints.isEmpty()) throw new IllegalArgumentException("the cluster " + b.name + " has no endpoints");
        if (b.loadBalancing != LoadBalancing.RING_HASH && (b.minimumRingSize != null || b.maximumRingSize != null)) {
            throw new IllegalArgumentException("minimum_ring_size and maximum_ring_size apply only to balance:ring_hash"
                    + " (cluster " + b.name + " uses " + b.loadBalancing.name().toLowerCase(Locale.ROOT) + ")");
        }
        if (b.loadBalancing != LoadBalancing.MAGLEV && b.maglevTableSize != null) {
            throw new IllegalArgumentException("maglev_table_size applies only to balance:maglev"
                    + " (cluster " + b.name + " uses " + b.loadBalancing.name().toLowerCase(Locale.ROOT) + ")");
        }
        int minRing = b.minimumRingSize != null ? b.minimumRingSize : DEFAULT_MINIMUM_RING_SIZE;
        int maxRing = b.maximumRingSize != null ? b.maximumRingSize : DEFAULT_MAXIMUM_RING_SIZE;
        int tableSize = b.maglevTableSize != null ? b.maglevTableSize : DEFAULT_MAGLEV_TABLE_SIZE;
        if (b.loadBalancing == LoadBalancing.RING_HASH) {
            if (minRing > maxRing) {
                throw new IllegalArgumentException("minimum_ring_size (" + minRing + ") exceeds maximum_ring_size ("
                        + maxRing + ") on cluster " + b.name
                        + (b.maximumRingSize == null && minRing > DEFAULT_MAXIMUM_RING_SIZE
                                ? "; set maximum_ring_size explicitly up to " + MAX_RING_SIZE : ""));
            }
            if (maxRing < b.endpoints.size()) {
                throw new IllegalArgumentException("maximum_ring_size (" + maxRing + ") is smaller than the "
                        + b.endpoints.size() + " endpoints of cluster " + b.name);
            }
        }
        if (b.loadBalancing == LoadBalancing.MAGLEV && tableSize < b.endpoints.size()) {
            throw new IllegalArgumentException("maglev_table_size (" + tableSize + ") is smaller than the "
                    + b.endpoints.size() + " endpoints of cluster " + b.name);
        }
        this.name = b.name;
        this.scheme = b.scheme;
        this.endpoints = List.copyOf(b.endpoints);
        this.loadBalancing = b.loadBalancing;
        this.minimumRingSize = minRing;
        this.maximumRingSize = maxRing;
        this.maglevTableSize = tableSize;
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

    /**
     * A cluster from its text, as {@code --reverse-cluster} gives it, and the {@code
     * reverse_cluster.<name>} property without its name:
     *
     * <pre>{@code
     * <name>=<scheme>://<host>:<port>[*<weight>][,<host>:<port>[*<weight>]...] [balance:<policy>] [minimum_ring_size:<n>] [maximum_ring_size:<n>] [maglev_table_size:<n>]
     * }</pre>
     *
     * <p>An IPv6 address is in brackets. The weight is 1 unless given. The policy is {@code
     * round_robin} (the default), {@code least_request}, {@code random}, {@code ring_hash} or
     * {@code maglev}. White space may surround the {@code =} and the commas. For example:
     *
     * <pre>{@code
     * api=http://10.0.0.1:8080*3,[fd00::2]:8080 balance:least_request
     * }</pre>
     *
     * @param text the cluster's text
     * @return the cluster
     * @throws IllegalArgumentException if the text is not a cluster's
     */
    public static UpstreamCluster parse(String text) {
        String t = text.strip();
        try {
            return parseStripped(t);
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("the cluster \"" + t + "\": " + e.getMessage(), e);
        }
    }

    private static UpstreamCluster parseStripped(String text) {
        int eq = text.indexOf('=');
        int scheme = text.indexOf("://", eq + 1);
        if (eq < 0 || scheme < 0) {
            throw new IllegalArgumentException("expected <name>=<scheme>://<host>:<port>[*<weight>][,...]"
                    + " [balance:<policy>]");
        }
        Builder b = builder(text.substring(0, eq).strip(), text.substring(eq + 1, scheme).strip());
        String[] parts = text.substring(scheme + 3).replaceAll("\\s*,\\s*", ",").split("\\s+");
        for (String endpoint : parts[0].split(",", -1)) parseEndpoint(b, endpoint);
        Set<String> seen = new HashSet<>();
        for (int i = 1; i < parts.length; i++) {
            int colon = parts[i].indexOf(':');
            String option = colon < 0 ? "" : parts[i].substring(0, colon);
            String value = colon < 0 ? "" : parts[i].substring(colon + 1);
            switch (option) {
                case "balance" -> {
                    if (!seen.add(option)) throw new IllegalArgumentException("balance is given twice");
                    b.loadBalancing(parsePolicy(value));
                }
                case "minimum_ring_size" -> {
                    if (!seen.add(option)) throw new IllegalArgumentException("minimum_ring_size is given twice");
                    b.minimumRingSize(number(value, "minimum_ring_size"));
                }
                case "maximum_ring_size" -> {
                    if (!seen.add(option)) throw new IllegalArgumentException("maximum_ring_size is given twice");
                    b.maximumRingSize(number(value, "maximum_ring_size"));
                }
                case "maglev_table_size" -> {
                    if (!seen.add(option)) throw new IllegalArgumentException("maglev_table_size is given twice");
                    b.maglevTableSize(number(value, "maglev_table_size"));
                }
                default -> throw new IllegalArgumentException("\"" + parts[i] + "\" is not an option (expected"
                        + " balance:<policy>, minimum_ring_size:<n>, maximum_ring_size:<n> or maglev_table_size:<n>;"
                        + " commas separate endpoints)");
            }
        }
        return b.build();
    }

    private static LoadBalancing parsePolicy(String name) {
        for (LoadBalancing policy : LoadBalancing.values()) {
            if (policy.name().equalsIgnoreCase(name)) return policy;
        }
        throw new IllegalArgumentException("unknown balance: \"" + name
                + "\" (expected round_robin, least_request, random, ring_hash or maglev)");
    }

    private static void parseEndpoint(Builder b, String text) {
        if (text.contains("://")) {
            throw new IllegalArgumentException("the scheme is given once, before the first endpoint: \"" + text + "\"");
        }
        int star = text.indexOf('*');
        String address = star < 0 ? text : text.substring(0, star);
        int colon = address.lastIndexOf(':');
        boolean brackets = address.startsWith("[");
        if (colon < 0 || brackets && address.indexOf(']') != colon - 1) {
            throw new IllegalArgumentException("an endpoint is <host>:<port>, with an IPv6 address in brackets: \""
                    + text + "\"");
        }
        String host = brackets ? address.substring(1, colon - 1) : address.substring(0, colon);
        if (brackets != host.contains(":")) {
            throw new IllegalArgumentException("an IPv6 address, and nothing else, is in brackets: \"" + text + "\"");
        }
        b.endpoint(host, number(address.substring(colon + 1), "port"),
                star < 0 ? 1 : number(text.substring(star + 1), "weight"));
    }

    /** A port or a weight in a text: digits only, where {@link Integer#parseInt} takes signs too. */
    static int number(String text, String what) {
        if (!text.matches("[0-9]{1,9}")) throw new IllegalArgumentException("invalid " + what + ": \"" + text + "\"");
        return Integer.parseInt(text);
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

    /** {@return the minimum ring size for {@link LoadBalancing#RING_HASH} ({@value #DEFAULT_MINIMUM_RING_SIZE} by default)} */
    public int minimumRingSize() {
        return minimumRingSize;
    }

    /** {@return the maximum ring size for {@link LoadBalancing#RING_HASH} ({@value #DEFAULT_MAXIMUM_RING_SIZE} by default)} */
    public int maximumRingSize() {
        return maximumRingSize;
    }

    /** {@return the prime lookup table size for {@link LoadBalancing#MAGLEV} ({@value #DEFAULT_MAGLEV_TABLE_SIZE} by default)} */
    public int maglevTableSize() {
        return maglevTableSize;
    }

    /** Whether {@code n} is prime. */
    static boolean isPrime(int n) {
        if (n < 2) return false;
        if (n == 2 || n == 3) return true;
        if ((n & 1) == 0 || n % 3 == 0) return false;
        for (int i = 5; (long) i * i <= n; i += 6) {
            if (n % i == 0 || n % (i + 2) == 0) return false;
        }
        return true;
    }

    @Override
    public boolean equals(Object o) {
        return o instanceof UpstreamCluster c && name.equals(c.name) && scheme.equals(c.scheme)
                && endpoints.equals(c.endpoints) && loadBalancing == c.loadBalancing
                && minimumRingSize == c.minimumRingSize && maximumRingSize == c.maximumRingSize
                && maglevTableSize == c.maglevTableSize;
    }

    @Override
    public int hashCode() {
        return Objects.hash(name, scheme, endpoints, loadBalancing, minimumRingSize, maximumRingSize, maglevTableSize);
    }

    /** {@return the cluster's text, which {@link #parse} reads back} */
    @Override
    public String toString() {
        StringBuilder sb = new StringBuilder(name).append('=').append(scheme).append("://");
        for (int i = 0; i < endpoints.size(); i++) {
            Endpoint e = endpoints.get(i);
            sb.append(i == 0 ? "" : ",").append(e.hostAndPort());
            if (e.weight() != 1) sb.append('*').append(e.weight());
        }
        if (loadBalancing != LoadBalancing.ROUND_ROBIN) {
            sb.append(" balance:").append(loadBalancing.name().toLowerCase(Locale.ROOT));
            if (loadBalancing == LoadBalancing.RING_HASH) {
                if (minimumRingSize != DEFAULT_MINIMUM_RING_SIZE) {
                    sb.append(" minimum_ring_size:").append(minimumRingSize);
                }
                if (maximumRingSize != DEFAULT_MAXIMUM_RING_SIZE) {
                    sb.append(" maximum_ring_size:").append(maximumRingSize);
                }
            } else if (loadBalancing == LoadBalancing.MAGLEV && maglevTableSize != DEFAULT_MAGLEV_TABLE_SIZE) {
                sb.append(" maglev_table_size:").append(maglevTableSize);
            }
        }
        return sb.toString();
    }

    /** Builds an {@link UpstreamCluster}. */
    public static final class Builder {
        private final String name;
        private final String scheme;
        private final List<Endpoint> endpoints = new ArrayList<>();
        private final Set<String> added = new HashSet<>();
        private LoadBalancing loadBalancing = LoadBalancing.ROUND_ROBIN;
        private Integer minimumRingSize;
        private Integer maximumRingSize;
        private Integer maglevTableSize;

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
         * Sets the minimum number of points on a {@link LoadBalancing#RING_HASH} ring ({@value
         * UpstreamCluster#DEFAULT_MINIMUM_RING_SIZE} by default).
         *
         * @param size 1 to {@value UpstreamCluster#MAX_RING_SIZE}
         * @return this builder
         * @throws IllegalArgumentException if out of bounds
         */
        public Builder minimumRingSize(int size) {
            if (size < 1 || size > MAX_RING_SIZE) {
                throw new IllegalArgumentException("minimum_ring_size is 1 to " + MAX_RING_SIZE + ": " + size);
            }
            this.minimumRingSize = size;
            return this;
        }

        /**
         * Sets the maximum number of points on a {@link LoadBalancing#RING_HASH} ring ({@value
         * UpstreamCluster#DEFAULT_MAXIMUM_RING_SIZE} by default, ~16 MiB; up to Envoy's {@value
         * UpstreamCluster#MAX_RING_SIZE} when set explicitly).
         *
         * @param size 1 to {@value UpstreamCluster#MAX_RING_SIZE}
         * @return this builder
         * @throws IllegalArgumentException if out of bounds
         */
        public Builder maximumRingSize(int size) {
            if (size < 1 || size > MAX_RING_SIZE) {
                throw new IllegalArgumentException("maximum_ring_size is 1 to " + MAX_RING_SIZE + ": " + size);
            }
            this.maximumRingSize = size;
            return this;
        }

        /**
         * Sets the prime lookup table size for a {@link LoadBalancing#MAGLEV} cluster ({@value
         * UpstreamCluster#DEFAULT_MAGLEV_TABLE_SIZE} by default).
         *
         * @param size a prime number from 2 to {@value UpstreamCluster#MAX_MAGLEV_TABLE_SIZE}
         * @return this builder
         * @throws IllegalArgumentException if out of bounds or not prime
         */
        public Builder maglevTableSize(int size) {
            if (size < 2 || size > MAX_MAGLEV_TABLE_SIZE || !isPrime(size)) {
                throw new IllegalArgumentException("maglev_table_size must be a prime number from 2 to "
                        + MAX_MAGLEV_TABLE_SIZE + ": " + size);
            }
            this.maglevTableSize = size;
            return this;
        }

        /**
         * Builds the cluster.
         *
         * @return the cluster
         * @throws IllegalArgumentException if it has no endpoints or incompatible ring/Maglev options
         */
        public UpstreamCluster build() {
            return new UpstreamCluster(this);
        }
    }
}

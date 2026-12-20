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
 * {@code https} or {@code h2c}; not {@code tcp}, whose connections carry no request to route. By
 * default ({@link Discovery#STATIC}) the endpoints are fixed. Each is an upstream of its own for
 * circuit breakers, outlier detection and stats, by its {@code host:port}: two clusters that list
 * the same one share what is known of it.
 *
 * <p>With {@link Discovery#STRICT_DNS} the proxy looks up each endpoint's name in the background,
 * every {@linkplain #dnsRefresh() refresh interval}, and every address it answers (of the
 * {@linkplain #dnsFamily() family} asked for) is a member of the cluster, on the endpoint's port
 * and with the endpoint's weight: a name with three addresses takes three times the share of a
 * name with one. A member is an upstream of its own by its {@code address:port}; the requests to
 * it still carry the endpoint's name (as the {@code Host} header, the TLS server name and the name
 * the certificate is checked against).
 *
 * <p>A cluster has a text form too ({@link #parse}), which {@link #toString} writes.
 *
 * <p>Immutable and thread-safe.
 */
public final class UpstreamCluster {

    /** Where a cluster's members come from. */
    public enum Discovery {
        /** The endpoints as they are given; a name is looked up when a connection is made. The default. */
        STATIC,
        /**
         * Every address each endpoint's name has (Envoy's {@code STRICT_DNS}), looked up in the
         * background and again every {@linkplain #dnsRefresh() refresh interval}.
         */
        STRICT_DNS
    }

    /**
     * Which addresses of a name a {@link Discovery#STRICT_DNS} cluster takes. Envoy's names; its
     * default is {@link #AUTO}, this proxy's {@link #V4_PREFERRED}: a host whose name has IPv6
     * addresses but no route to them would otherwise have only members it cannot reach.
     */
    public enum DnsFamily {
        /** Its IPv4 addresses if it has any, else its IPv6 addresses. The default. */
        V4_PREFERRED,
        /** Its IPv6 addresses if it has any, else its IPv4 addresses (Envoy's default). */
        AUTO,
        /** Its IPv4 addresses only. */
        V4_ONLY,
        /** Its IPv6 addresses only. */
        V6_ONLY,
        /** All its addresses. */
        ALL
    }

    /** How often a {@link Discovery#STRICT_DNS} cluster's names are looked up unless told: 5 seconds, as in Envoy. */
    public static final java.time.Duration DEFAULT_DNS_REFRESH = java.time.Duration.ofSeconds(5);

    /** The shortest refresh interval. */
    public static final java.time.Duration MIN_DNS_REFRESH = java.time.Duration.ofMillis(500);

    /** The longest refresh interval. */
    public static final java.time.Duration MAX_DNS_REFRESH = java.time.Duration.ofHours(24);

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

    /** What host names and IP addresses are made of. */
    private static final Pattern HOST = Pattern.compile("[A-Za-z0-9._:~-]+");
    private static final Pattern NAME = Pattern.compile("[A-Za-z0-9_-][A-Za-z0-9._-]{0,127}");

    /**
     * The names no cluster may have, in any case and with {@code .} and {@code _} alike: the
     * proxy keeps stats of its own under {@code cluster.<name>.*} for them (requests not routed to
     * a cluster, the HTTP cache's, server replay's, a chained proxy without an address, and the
     * overflow once there are too many clusters).
     */
    public static final List<String> RESERVED = List.of("direct", "cache", "replay", "chained_proxy", "other");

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
    private final java.time.Duration connectTimeout;
    private final Discovery discovery;
    private final java.time.Duration dnsRefresh;
    private final DnsFamily dnsFamily;

    private UpstreamCluster(Builder b) {
        if (b.endpoints.isEmpty()) throw new IllegalArgumentException("the cluster " + b.name + " has no endpoints");
        if (b.discovery != Discovery.STRICT_DNS && (b.dnsRefresh != null || b.dnsFamily != null)) {
            throw new IllegalArgumentException("the cluster " + b.name + " has a DNS refresh interval or family,"
                    + " which only a cluster with discovery strict_dns has");
        }
        this.name = b.name;
        this.scheme = b.scheme;
        this.endpoints = List.copyOf(b.endpoints);
        this.loadBalancing = b.loadBalancing;
        this.connectTimeout = b.connectTimeout;
        this.discovery = b.discovery;
        this.dnsRefresh = b.dnsRefresh != null ? b.dnsRefresh : DEFAULT_DNS_REFRESH;
        this.dnsFamily = b.dnsFamily != null ? b.dnsFamily : DnsFamily.V4_PREFERRED;
    }

    /**
     * Starts a cluster.
     *
     * @param name its name, for log lines, failures and its stats: letters, digits, {@code .},
     *     {@code _} and {@code -}, at most 128 of them, not starting with a dot, and none of the
     *     {@linkplain #RESERVED reserved} names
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
     * <name>=<scheme>://<host>:<port>[*<weight>][,<host>:<port>[*<weight>]...] [balance:<policy>]
     *     [discovery:<discovery>] [dns_refresh_ms:<milliseconds>] [dns_family:<family>]
     * }</pre>
     *
     * <p>An IPv6 address is in brackets. The weight is 1 unless given. The policy is {@code
     * round_robin} (the default), {@code least_request} or {@code random}. The discovery is {@code
     * static} (the default) or {@code strict_dns} ({@link Discovery}); a {@code strict_dns}
     * cluster may give its refresh interval, in whole milliseconds, and its family: {@code
     * v4_preferred} (the default), {@code auto}, {@code v4_only}, {@code v6_only} or {@code all}
     * ({@link DnsFamily}). White space may surround the {@code =} and the commas. For example:
     *
     * <pre>{@code
     * api=http://10.0.0.1:8080*3,[fd00::2]:8080 balance:least_request
     * web=https://web.internal:8443 discovery:strict_dns dns_refresh_ms:10000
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
                    + " [balance:<policy>] [discovery:<discovery>] [dns_refresh_ms:<ms>] [dns_family:<family>]"
                    + " [connect_timeout_ms:<ms>]");
        }
        Builder b = builder(text.substring(0, eq).strip(), text.substring(eq + 1, scheme).strip());
        String[] parts = text.substring(scheme + 3).replaceAll("\\s*,\\s*", ",").split("\\s+");
        for (String endpoint : parts[0].split(",", -1)) parseEndpoint(b, endpoint);
        Set<String> given = new HashSet<>();
        for (int i = 1; i < parts.length; i++) {
            int colon = parts[i].indexOf(':');
            String option = colon < 0 ? parts[i] : parts[i].substring(0, colon);
            String value = colon < 0 ? "" : parts[i].substring(colon + 1);
            if (!OPTIONS.contains(option) || colon < 0) {
                throw new IllegalArgumentException("\"" + parts[i] + "\" is not an option (expected balance:<policy>,"
                        + " discovery:<discovery>, dns_refresh_ms:<ms>, dns_family:<family> or connect_timeout_ms:<ms>;"
                        + " commas separate endpoints)");
            }
            if (!given.add(option)) throw new IllegalArgumentException(option + " is given twice");
            switch (option) {
                case "balance" -> b.loadBalancing(parsePolicy(value));
                case "discovery" -> b.discovery(parseEnum(Discovery.class, value, "discovery", "static or strict_dns"));
                case "dns_refresh_ms" -> b.dnsRefresh(java.time.Duration.ofMillis(number(value, "dns_refresh_ms")));
                case "connect_timeout_ms" -> {
                    if (!value.matches("[0-9]{1,10}")) {
                        throw new IllegalArgumentException("connect_timeout_ms is a whole number of milliseconds: \""
                                + value + "\"");
                    }
                    b.connectTimeout(java.time.Duration.ofMillis(Long.parseLong(value)));
                }
                default -> b.dnsFamily(parseEnum(DnsFamily.class, value, "dns_family",
                        "v4_preferred, auto, v4_only, v6_only or all"));
            }
        }
        return b.build();
    }

    /** The options of a cluster's text. */
    private static final Set<String> OPTIONS = Set.of("balance", "discovery", "dns_refresh_ms", "dns_family",
            "connect_timeout_ms");

    private static <T extends Enum<T>> T parseEnum(Class<T> type, String name, String what, String expected) {
        for (T value : type.getEnumConstants()) {
            if (value.name().equalsIgnoreCase(name)) return value;
        }
        throw new IllegalArgumentException("unknown " + what + ": \"" + name + "\" (expected " + expected + ")");
    }

    private static LoadBalancing parsePolicy(String name) {
        for (LoadBalancing policy : LoadBalancing.values()) {
            if (policy.name().equalsIgnoreCase(name)) return policy;
        }
        throw new IllegalArgumentException("unknown balance: \"" + name
                + "\" (expected round_robin, least_request or random)");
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

    /**
     * {@return the time a connection to one of its endpoints may take ({@link
     * Builder#connectTimeout}); empty for the proxy's}
     */
    public java.util.Optional<java.time.Duration> connectTimeout() {
        return java.util.Optional.ofNullable(connectTimeout);
    }

    /** {@return where its members come from} */
    public Discovery discovery() {
        return discovery;
    }

    /**
     * {@return how often a {@link Discovery#STRICT_DNS} cluster's names are looked up again
     * ({@link #DEFAULT_DNS_REFRESH} unless given), give or take a tenth for jitter}
     */
    public java.time.Duration dnsRefresh() {
        return dnsRefresh;
    }

    /** {@return which addresses of its names a {@link Discovery#STRICT_DNS} cluster takes} */
    public DnsFamily dnsFamily() {
        return dnsFamily;
    }

    @Override
    public boolean equals(Object o) {
        return o instanceof UpstreamCluster c && name.equals(c.name) && scheme.equals(c.scheme)
                && endpoints.equals(c.endpoints) && loadBalancing == c.loadBalancing && discovery == c.discovery
                && dnsRefresh.equals(c.dnsRefresh) && dnsFamily == c.dnsFamily
                && Objects.equals(connectTimeout, c.connectTimeout);
    }

    @Override
    public int hashCode() {
        return Objects.hash(name, scheme, endpoints, loadBalancing, discovery, dnsRefresh, dnsFamily, connectTimeout);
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
        }
        if (discovery != Discovery.STATIC) {
            sb.append(" discovery:").append(discovery.name().toLowerCase(Locale.ROOT));
            if (!dnsRefresh.equals(DEFAULT_DNS_REFRESH)) sb.append(" dns_refresh_ms:").append(dnsRefresh.toMillis());
            if (dnsFamily != DnsFamily.V4_PREFERRED) {
                sb.append(" dns_family:").append(dnsFamily.name().toLowerCase(Locale.ROOT));
            }
        }
        if (connectTimeout != null) sb.append(" connect_timeout_ms:").append(connectTimeout.toMillis());
        return sb.toString();
    }

    /** Builds an {@link UpstreamCluster}. */
    public static final class Builder {
        private final String name;
        private final String scheme;
        private final List<Endpoint> endpoints = new ArrayList<>();
        private final Set<String> added = new HashSet<>();
        private LoadBalancing loadBalancing = LoadBalancing.ROUND_ROBIN;
        private java.time.Duration connectTimeout;
        private Discovery discovery = Discovery.STATIC;
        private java.time.Duration dnsRefresh;
        private DnsFamily dnsFamily;

        private Builder(String name, String scheme) {
            Objects.requireNonNull(name, "name");
            if (!NAME.matcher(name).matches()) {
                throw new IllegalArgumentException("a cluster's name is 1 to 128 letters, digits, '.', '_' and '-',"
                        + " not starting with a dot: \"" + name + "\"");
            }
            // (Its stats are cluster.<name>.*, with a dot as '_': these are the proxy's own.)
            if (RESERVED.contains(name.replace('.', '_').toLowerCase(Locale.ROOT))) {
                throw new IllegalArgumentException("the cluster name \"" + name + "\" is reserved: the proxy's own"
                        + " stats are kept under cluster." + String.join(", cluster.", RESERVED) + ", in any case,"
                        + " with '.' and '_' alike");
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
         * Sets the time a connection to one of the cluster's endpoints may take, TLS handshake
         * excluded, instead of the proxy's ({@link HttpProxyServerBootstrap#withConnectTimeout}),
         * as Envoy's cluster {@code connect_timeout}. A filter's choice for the request ({@link
         * HttpFilters#proxyToServerConnectTimeout()}) comes first.
         *
         * @param timeout the timeout, positive, in whole milliseconds
         * @return this builder
         * @throws IllegalArgumentException if it is not positive, or not whole milliseconds
         */
        public Builder connectTimeout(java.time.Duration timeout) {
            Objects.requireNonNull(timeout, "timeout");
            if (!timeout.isPositive() || timeout.toMillis() > Integer.MAX_VALUE || timeout.toNanos() % 1_000_000 != 0) {
                throw new IllegalArgumentException("connect_timeout is 1 ms to " + Integer.MAX_VALUE
                        + " ms, in whole milliseconds: " + timeout);
            }
            this.connectTimeout = timeout;
            return this;
        }

        /**
         * Sets where the cluster's members come from ({@link Discovery#STATIC} by default).
         *
         * @param discovery the discovery
         * @return this builder
         */
        public Builder discovery(Discovery discovery) {
            this.discovery = Objects.requireNonNull(discovery, "discovery");
            return this;
        }

        /**
         * Sets how often a {@link Discovery#STRICT_DNS} cluster's names are looked up again
         * ({@link UpstreamCluster#DEFAULT_DNS_REFRESH} by default). Each wait is up to a tenth
         * longer, at random, so that proxies started together do not ask together.
         *
         * @param interval the interval: whole milliseconds, from {@link #MIN_DNS_REFRESH} to {@link
         *     #MAX_DNS_REFRESH}
         * @return this builder
         * @throws IllegalArgumentException if it is out of bounds or not whole milliseconds
         */
        public Builder dnsRefresh(java.time.Duration interval) {
            Objects.requireNonNull(interval, "interval");
            if (interval.getNano() % 1_000_000 != 0) {
                throw new IllegalArgumentException("a cluster's DNS refresh interval is in whole milliseconds: " + interval);
            }
            if (interval.compareTo(MIN_DNS_REFRESH) < 0 || interval.compareTo(MAX_DNS_REFRESH) > 0) {
                throw new IllegalArgumentException("a cluster's DNS refresh interval is " + MIN_DNS_REFRESH.toMillis()
                        + " ms to " + MAX_DNS_REFRESH.toHours() + " hours: " + interval.toMillis() + " ms");
            }
            this.dnsRefresh = interval;
            return this;
        }

        /**
         * Sets which addresses of its names a {@link Discovery#STRICT_DNS} cluster takes ({@link
         * DnsFamily#V4_PREFERRED} by default).
         *
         * @param family the family
         * @return this builder
         */
        public Builder dnsFamily(DnsFamily family) {
            this.dnsFamily = Objects.requireNonNull(family, "family");
            return this;
        }

        /**
         * Builds the cluster.
         *
         * @return the cluster
         * @throws IllegalArgumentException if it has no endpoints, or a DNS refresh interval or
         *     family without {@link Discovery#STRICT_DNS}
         */
        public UpstreamCluster build() {
            return new UpstreamCluster(this);
        }
    }
}

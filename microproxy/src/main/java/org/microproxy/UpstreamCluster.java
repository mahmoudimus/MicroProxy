package org.microproxy;

import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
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
 * <p>With a {@linkplain #healthCheck() health check}, each member is checked every interval and
 * takes requests only while it is healthy; but when fewer than the {@linkplain
 * #healthyPanicThreshold() panic threshold} of the members are, health is ignored and every
 * member takes requests (Envoy's panic mode).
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
        RANDOM,
        /**
         * By the request's hash ({@link HashPolicy}) on a ring of points, each member with as many
         * as its weight says, as Envoy's {@code RING_HASH}: the same hash goes to the same member,
         * and a member that leaves moves only its own requests. A request without a hash goes to a
         * member drawn at random. A static cluster has at most its maximum ring size of endpoints;
         * a {@code strict_dns} one whose names answer more addresses than that has some of them
         * take no request (logged).
         */
        RING_HASH,
        /**
         * By the request's hash ({@link HashPolicy}) in a lookup table where each member has a
         * share of the entries by its weight, as Envoy's {@code MAGLEV}: one lookup per request,
         * and few requests move when a member leaves. A request without a hash goes to a member
         * drawn at random. A static cluster has at most its table size of endpoints; a {@code
         * strict_dns} one whose names answer more addresses than that has some of them take no
         * request (logged).
         */
        MAGLEV;

        /** {@return whether it picks by the request's hash} */
        public boolean hashes() {
            return this == RING_HASH || this == MAGLEV;
        }
    }

    /** A ring's least points unless told: 1024, as Envoy's {@code minimum_ring_size}. */
    public static final int DEFAULT_MINIMUM_RING_SIZE = 1024;
    /**
     * A ring's most points unless told: 1048576, an eighth of Envoy's {@code maximum_ring_size}
     * default, so that a ring takes 8 MiB at most unless given more.
     */
    public static final int DEFAULT_MAXIMUM_RING_SIZE = 1 << 20;
    /** The most points a ring may be given: Envoy's 8388608 (64 MiB). */
    public static final int MAX_RING_SIZE = 1 << 23;
    /** Maglev's table size unless told: 65537, as Envoy. */
    public static final int DEFAULT_MAGLEV_TABLE_SIZE = 65537;
    /** The largest Maglev table: 5000011, as Envoy. */
    public static final int MAX_MAGLEV_TABLE_SIZE = 5000011;

    /** The healthy panic threshold unless told: 50 (percent), as in Envoy. */
    public static final int DEFAULT_HEALTHY_PANIC_THRESHOLD = 50;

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
    private final HealthCheck healthCheck;
    private final int healthyPanicThreshold;
    private final int minimumRingSize;
    private final int maximumRingSize;
    private final int maglevTableSize;

    private UpstreamCluster(Builder b) {
        if (b.endpoints.isEmpty()) throw new IllegalArgumentException("the cluster " + b.name + " has no endpoints");
        if (b.healthCheck != null && b.healthCheck.timeout().compareTo(b.healthCheck.interval()) > 0) {
            throw new IllegalArgumentException("the health check of the cluster " + b.name + " has a timeout ("
                    + b.healthCheck.timeout().toMillis() + " ms) longer than its interval ("
                    + b.healthCheck.interval().toMillis() + " ms)");
        }
        if (b.healthCheck == null && b.healthyPanicThreshold != null) {
            throw new IllegalArgumentException("the cluster " + b.name + " has a healthy panic threshold, which only a"
                    + " cluster with a health check has");
        }
        if (b.healthCheck != null && b.healthCheck.sni() != null && !b.scheme.equals("https")) {
            throw new IllegalArgumentException("the cluster " + b.name + "'s health check has a TLS server name (sni),"
                    + " which only an https cluster's has");
        }
        if (b.healthCheck != null && b.healthCheck.type() == HealthCheck.Type.GRPC && b.scheme.equals("http")) {
            throw new IllegalArgumentException("the cluster " + b.name + "'s health check is a gRPC one, which needs"
                    + " HTTP/2: an h2c or https cluster's");
        }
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
        this.healthCheck = b.healthCheck;
        this.healthyPanicThreshold = b.healthyPanicThreshold != null ? b.healthyPanicThreshold
                : DEFAULT_HEALTHY_PANIC_THRESHOLD;
        if (b.loadBalancing != LoadBalancing.RING_HASH && (b.minimumRingSize != null || b.maximumRingSize != null)) {
            throw new IllegalArgumentException("the cluster " + b.name + " has a ring size, which only a cluster that"
                    + " balances by ring_hash has");
        }
        if (b.loadBalancing != LoadBalancing.MAGLEV && b.maglevTableSize != null) {
            throw new IllegalArgumentException("the cluster " + b.name + " has a Maglev table size, which only a"
                    + " cluster that balances by maglev has");
        }
        this.minimumRingSize = b.minimumRingSize != null ? b.minimumRingSize : DEFAULT_MINIMUM_RING_SIZE;
        this.maximumRingSize = b.maximumRingSize != null ? b.maximumRingSize
                : Math.max(DEFAULT_MAXIMUM_RING_SIZE, minimumRingSize);
        if (minimumRingSize > maximumRingSize) {
            throw new IllegalArgumentException("the cluster " + b.name + " has a minimum ring size (" + minimumRingSize
                    + ") over its maximum (" + maximumRingSize + ")");
        }
        this.maglevTableSize = b.maglevTableSize != null ? b.maglevTableSize : DEFAULT_MAGLEV_TABLE_SIZE;
        // (Room for a point or an entry per member: a static cluster's are known. A strict_dns
        // cluster's names may answer more addresses, which then take no request beyond the room.)
        if (discovery == Discovery.STATIC && loadBalancing == LoadBalancing.RING_HASH
                && maximumRingSize < endpoints.size()) {
            throw new IllegalArgumentException("the cluster " + b.name + " has " + endpoints.size()
                    + " endpoints, more than its maximum ring size (" + maximumRingSize + ")");
        }
        if (discovery == Discovery.STATIC && loadBalancing == LoadBalancing.MAGLEV
                && maglevTableSize < endpoints.size()) {
            throw new IllegalArgumentException("the cluster " + b.name + " has " + endpoints.size()
                    + " endpoints, more than its Maglev table size (" + maglevTableSize + ")");
        }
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
     *     [health_check:<check>] [healthy_panic_threshold:<percent>]
     * }</pre>
     *
     * <p>An IPv6 address is in brackets. The weight is 1 unless given. The policy is {@code
     * round_robin} (the default), {@code least_request} or {@code random}. The discovery is {@code
     * static} (the default) or {@code strict_dns} ({@link Discovery}); a {@code strict_dns}
     * cluster may give its refresh interval, in whole milliseconds, and its family: {@code
     * v4_preferred} (the default), {@code auto}, {@code v4_only}, {@code v6_only} or {@code all}
     * ({@link DnsFamily}). The check is a {@link HealthCheck}'s text ({@link HealthCheck#parse}),
     * without white space, and the panic threshold 0 to 100 ({@link #healthyPanicThreshold}).
     * White space may surround the {@code =} and the commas between endpoints. For example:
     *
     * <pre>{@code
     * api=http://10.0.0.1:8080*3,[fd00::2]:8080 balance:least_request
     * web=https://web.internal:8443 discovery:strict_dns dns_refresh_ms:10000
     * db=http://10.0.0.5:8080,10.0.0.6:8080 health_check:type=http,path=/healthz,expected_statuses=200-299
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
            // (Neither its text nor the cause: a password or token in it, of a URL or a health check's path, stays out.)
            int eq = t.indexOf('=');
            String name = eq < 0 ? "" : t.substring(0, eq).strip();
            throw new IllegalArgumentException("the cluster" + (NAME.matcher(name).matches() ? " " + name : "") + ": "
                    + unquoted(e.getMessage()));
        }
    }

    /** {@code message} without what it quotes, which is always a part of the text. */
    private static String unquoted(String message) {
        int from = message.indexOf('"');
        if (from < 0) return message;
        String before = message.substring(0, from).stripTrailing();
        return (before.endsWith(":") ? before.substring(0, before.length() - 1) : before)
                + message.substring(message.lastIndexOf('"') + 1);
    }

    private static UpstreamCluster parseStripped(String text) {
        int eq = text.indexOf('=');
        int scheme = text.indexOf("://", eq + 1);
        if (eq < 0 || scheme < 0 || !SCHEME.matcher(text.substring(eq + 1, scheme).strip()).matches()) {
            throw new IllegalArgumentException("expected <name>=<scheme>://<host>:<port>[*<weight>][,...]"
                    + " [balance:<policy>] [discovery:<discovery>] [dns_refresh_ms:<ms>] [dns_family:<family>]"
                    + " [connect_timeout_ms:<ms>] [health_check:<check>] [healthy_panic_threshold:<percent>]"
                    + " [minimum_ring_size:<n>] [maximum_ring_size:<n>] [maglev_table_size:<n>]");
        }
        Builder b = builder(text.substring(0, eq).strip(), text.substring(eq + 1, scheme).strip());
        String[] parts = text.substring(scheme + 3).replaceAll("(?<!\\s)\\s*+,\\s*+", ",").split("\\s+");
        String[] endpoints = parts[0].split(",", -1);
        for (int i = 0; i < endpoints.length; i++) {
            try {
                parseEndpoint(b, endpoints[i]);
            } catch (IllegalArgumentException e) {
                throw new IllegalArgumentException("endpoint " + (i + 1) + ": " + e.getMessage(), e);
            }
        }
        Set<String> given = new HashSet<>();
        for (int i = 1; i < parts.length; i++) {
            try {
                parseOption(b, parts[i], given);
            } catch (IllegalArgumentException e) {
                throw new IllegalArgumentException("option " + i + ": " + e.getMessage(), e);
            }
        }
        return b.build();
    }

    private static void parseOption(Builder b, String text, Set<String> given) {
        int colon = text.indexOf(':');
        String option = colon < 0 ? text : text.substring(0, colon);
        String value = colon < 0 ? "" : text.substring(colon + 1);
        if (!OPTIONS.contains(option) || colon < 0) {
            throw new IllegalArgumentException("not an option: \"" + text + "\" (expected balance:<policy>,"
                    + " discovery:<discovery>, dns_refresh_ms:<ms>, dns_family:<family>, connect_timeout_ms:<ms>,"
                    + " health_check:<check>, healthy_panic_threshold:<percent>, minimum_ring_size:<n>,"
                    + " maximum_ring_size:<n> or maglev_table_size:<n>; commas separate endpoints)");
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
            case "health_check" -> b.healthCheck(HealthCheck.parse(value));
            case "healthy_panic_threshold" -> b.healthyPanicThreshold(number(value, "healthy_panic_threshold"));
            case "minimum_ring_size" -> b.ringSize(number(value, "minimum_ring_size"), b.maximumRingSize);
            case "maximum_ring_size" -> b.ringSize(b.minimumRingSize, number(value, "maximum_ring_size"));
            case "maglev_table_size" -> b.maglevTableSize(number(value, "maglev_table_size"));
            default -> b.dnsFamily(parseEnum(DnsFamily.class, value, "dns_family",
                    "v4_preferred, auto, v4_only, v6_only or all"));
        }
    }

    /** The options of a cluster's text. */
    private static final Set<String> OPTIONS = Set.of("balance", "discovery", "dns_refresh_ms", "dns_family",
            "connect_timeout_ms", "health_check", "healthy_panic_threshold", "minimum_ring_size", "maximum_ring_size",
            "maglev_table_size");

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
                + "\" (expected round_robin, least_request, random, ring_hash or maglev)");
    }

    /** The scheme of a cluster's text. */
    private static final Pattern SCHEME = Pattern.compile("[A-Za-z][A-Za-z0-9+.-]*");

    private static void parseEndpoint(Builder b, String text) {
        if (text.indexOf('@') >= 0) {
            throw new IllegalArgumentException("an endpoint is <host>:<port>, without user information");
        }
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

    /** Whether {@code n} is a prime, by trial division (n is at most a few million). */
    static boolean prime(int n) {
        if (n < 2) return false;
        if (n % 2 == 0) return n == 2;
        for (int d = 3; (long) d * d <= n; d += 2) {
            if (n % d == 0) return false;
        }
        return true;
    }

    /** {@return a {@link LoadBalancing#RING_HASH} ring's least points} */
    public int minimumRingSize() {
        return minimumRingSize;
    }

    /** {@return a {@link LoadBalancing#RING_HASH} ring's most points} */
    public int maximumRingSize() {
        return maximumRingSize;
    }

    /** {@return a {@link LoadBalancing#MAGLEV} table's size} */
    public int maglevTableSize() {
        return maglevTableSize;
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

    /** {@return the active health check of its members; null for none, and then every member is healthy} */
    public HealthCheck healthCheck() {
        return healthCheck;
    }

    /**
     * {@return the percentage of its members that must be healthy for health to count: below it,
     * every member takes requests whatever its health (outlier ejection still applies). 0 turns
     * panic off; {@link #DEFAULT_HEALTHY_PANIC_THRESHOLD} unless given}
     */
    public int healthyPanicThreshold() {
        return healthyPanicThreshold;
    }

    @Override
    public boolean equals(Object o) {
        return o instanceof UpstreamCluster c && name.equals(c.name) && scheme.equals(c.scheme)
                && endpoints.equals(c.endpoints) && loadBalancing == c.loadBalancing && discovery == c.discovery
                && dnsRefresh.equals(c.dnsRefresh) && dnsFamily == c.dnsFamily
                && Objects.equals(connectTimeout, c.connectTimeout) && Objects.equals(healthCheck, c.healthCheck)
                && healthyPanicThreshold == c.healthyPanicThreshold && minimumRingSize == c.minimumRingSize
                && maximumRingSize == c.maximumRingSize && maglevTableSize == c.maglevTableSize;
    }

    @Override
    public int hashCode() {
        return Objects.hash(name, scheme, endpoints, loadBalancing, discovery, dnsRefresh, dnsFamily, connectTimeout,
                healthCheck, healthyPanicThreshold, minimumRingSize, maximumRingSize, maglevTableSize);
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
        if (loadBalancing == LoadBalancing.RING_HASH) {
            if (minimumRingSize != DEFAULT_MINIMUM_RING_SIZE) sb.append(" minimum_ring_size:").append(minimumRingSize);
            if (maximumRingSize != Math.max(DEFAULT_MAXIMUM_RING_SIZE, minimumRingSize)) {
                sb.append(" maximum_ring_size:").append(maximumRingSize);
            }
        }
        if (loadBalancing == LoadBalancing.MAGLEV && maglevTableSize != DEFAULT_MAGLEV_TABLE_SIZE) {
            sb.append(" maglev_table_size:").append(maglevTableSize);
        }
        if (discovery != Discovery.STATIC) {
            sb.append(" discovery:").append(discovery.name().toLowerCase(Locale.ROOT));
            if (!dnsRefresh.equals(DEFAULT_DNS_REFRESH)) sb.append(" dns_refresh_ms:").append(dnsRefresh.toMillis());
            if (dnsFamily != DnsFamily.V4_PREFERRED) {
                sb.append(" dns_family:").append(dnsFamily.name().toLowerCase(Locale.ROOT));
            }
        }
        if (connectTimeout != null) sb.append(" connect_timeout_ms:").append(connectTimeout.toMillis());
        if (healthCheck != null) {
            sb.append(" health_check:").append(healthCheck);
            if (healthyPanicThreshold != DEFAULT_HEALTHY_PANIC_THRESHOLD) {
                sb.append(" healthy_panic_threshold:").append(healthyPanicThreshold);
            }
        }
        return sb.toString();
    }

    /**
     * An active health check of a cluster's members, as Envoy's {@code health_checks}: every
     * {@linkplain #interval() interval} the proxy checks each member on a connection of its own,
     * and a member that fails {@linkplain #unhealthyThreshold() enough} checks in a row takes no
     * requests until it passes {@linkplain #healthyThreshold() enough} again.
     *
     * <p>An {@link Type#HTTP} check sends {@code GET} {@linkplain #path() path} and passes on one
     * of the {@linkplain #expectedStatuses() expected statuses}; it follows no redirect. A {@link
     * Type#TCP} check passes when the connection opens (and, for an {@code https} cluster, its TLS
     * handshake ends) and, if it has a {@linkplain #send() payload to send}, the answer holds each
     * {@linkplain #receive() block to receive}, in order. A {@link Type#GRPC} check of an {@code
     * h2c} or {@code https} cluster calls {@code grpc.health.v1.Health/Check} over HTTP/2 for its
     * {@linkplain #serviceName() service} and passes only on {@code SERVING} with {@code
     * grpc-status} 0.
     *
     * <pre>{@code
     * HealthCheck.http("/healthz").withExpectedStatuses(List.of(new StatusRange(200, 299)))
     *         .withInterval(Duration.ofSeconds(2)).withUnhealthyThreshold(2)
     * }</pre>
     *
     * <p>A text form too ({@link #parse}), which {@link #toString} writes. Immutable and
     * thread-safe.
     */
    public static final class HealthCheck {

        /** What a check does. */
        public enum Type {
            /** {@code GET} a path; pass on an expected status. */
            HTTP,
            /** Open a connection; send a payload and match the answer, if given. */
            TCP,
            /** Call {@code grpc.health.v1.Health/Check} over HTTP/2; pass on {@code SERVING}. */
            GRPC
        }

        /**
         * Statuses from {@code from} to {@code to}, both included (where Envoy's ranges leave their
         * end out).
         *
         * @param from the first, 100 to 599
         * @param to the last, {@code from} to 599
         */
        public record StatusRange(int from, int to) {
            /**
             * Checks the bounds.
             *
             * @param from the first status
             * @param to the last status
             * @throws IllegalArgumentException if they are not statuses, or out of order
             */
            public StatusRange {
                if (from < 100 || to > 599 || from > to) {
                    throw new IllegalArgumentException("a range of statuses is from 100 to 599, in order: " + from
                            + "-" + to);
                }
            }

            /** {@return whether {@code status} is in the range} */
            public boolean contains(int status) {
                return status >= from && status <= to;
            }

            @Override
            public String toString() {
                return from == to ? Integer.toString(from) : from + "-" + to;
            }
        }

        /** How often each member is checked unless told: 5 seconds. */
        public static final Duration DEFAULT_INTERVAL = Duration.ofSeconds(5);

        /** The shortest interval. */
        public static final Duration MIN_INTERVAL = Duration.ofMillis(100);

        /** The longest interval. */
        public static final Duration MAX_INTERVAL = Duration.ofHours(1);

        /** How long a check may take unless told: 1 second. */
        public static final Duration DEFAULT_TIMEOUT = Duration.ofSeconds(1);

        /** Failed checks in a row that make a member unhealthy unless told: 3. */
        public static final int DEFAULT_UNHEALTHY_THRESHOLD = 3;

        /** Passed checks in a row that make an unhealthy member healthy again unless told: 2. */
        public static final int DEFAULT_HEALTHY_THRESHOLD = 2;

        /** The largest threshold. */
        public static final int MAX_THRESHOLD = 1000;

        /** The most bytes a TCP check sends, and receives blocks of (all together). */
        public static final int MAX_PAYLOAD = 4096;

        /** The longest service name a gRPC check asks about. */
        public static final int MAX_SERVICE_NAME = 1024;

        private static final List<StatusRange> OK = List.of(new StatusRange(200, 200));
        // (Visible ASCII but ',', which separates a check's settings in its text.)
        private static final Pattern PATH = Pattern.compile("/[\\x21-\\x2b\\x2d-\\x7e]{0,2047}");
        private static final Pattern HOST_HEADER = Pattern.compile("[A-Za-z0-9._~:\\[\\]-]{1,255}");
        // (Visible ASCII but ',', as a path: what a gRPC service's full name is made of, and more.)
        private static final Pattern SERVICE_NAME =
                Pattern.compile("[\\x21-\\x2b\\x2d-\\x7e]{1," + MAX_SERVICE_NAME + "}");

        private final Type type;
        private final String path;
        private final String host;
        private final List<StatusRange> expectedStatuses;
        private final Duration interval;
        private final Duration timeout;
        private final int unhealthyThreshold;
        private final int healthyThreshold;
        private final byte[] send;
        private final List<byte[]> receive;
        private final boolean uneject;
        private final String sni;
        private final String serviceName;
        private final String authority;

        private HealthCheck(Type type, String path, String host, List<StatusRange> expectedStatuses, Duration interval,
                Duration timeout, int unhealthyThreshold, int healthyThreshold, byte[] send, List<byte[]> receive,
                boolean uneject, String sni, String serviceName, String authority) {
            this.type = type;
            this.path = path;
            this.host = host;
            this.expectedStatuses = expectedStatuses;
            this.interval = interval;
            this.timeout = timeout;
            this.unhealthyThreshold = unhealthyThreshold;
            this.healthyThreshold = healthyThreshold;
            this.send = send;
            this.receive = receive;
            this.uneject = uneject;
            this.sni = sni;
            this.serviceName = serviceName;
            this.authority = authority;
        }

        /**
         * An HTTP check of {@code path}, with the defaults: status 200 expected, every {@link
         * #DEFAULT_INTERVAL}, and so on.
         *
         * @param path the path, with its query if any: starting with {@code /}, of visible ASCII
         *     but {@code ,} (which separates a check's settings in its text: {@code %2C} in a path),
         *     at most 2048 characters
         * @return the check
         * @throws IllegalArgumentException if the path is not one
         */
        public static HealthCheck http(String path) {
            Objects.requireNonNull(path, "path");
            if (!PATH.matcher(path).matches()) {
                throw new IllegalArgumentException("a health check's path starts with / and is at most 2048 visible"
                        + " ASCII characters, with no ',' (%2C instead): \"" + path + "\"");
            }
            return new HealthCheck(Type.HTTP, path, null, OK, DEFAULT_INTERVAL, DEFAULT_TIMEOUT,
                    DEFAULT_UNHEALTHY_THRESHOLD, DEFAULT_HEALTHY_THRESHOLD, null, List.of(), true, null, null, null);
        }

        /** {@return a TCP check, with the defaults: it passes when the connection opens} */
        public static HealthCheck tcp() {
            return new HealthCheck(Type.TCP, null, null, List.of(), DEFAULT_INTERVAL, DEFAULT_TIMEOUT,
                    DEFAULT_UNHEALTHY_THRESHOLD, DEFAULT_HEALTHY_THRESHOLD, null, List.of(), true, null, null, null);
        }

        /**
         * A gRPC check, with the defaults: it asks about the whole server (the empty service name)
         * with the member's {@code :authority}. Only for an {@code h2c} or {@code https} cluster,
         * whose members speak HTTP/2.
         *
         * @return the check
         */
        public static HealthCheck grpc() {
            return new HealthCheck(Type.GRPC, null, null, List.of(), DEFAULT_INTERVAL, DEFAULT_TIMEOUT,
                    DEFAULT_UNHEALTHY_THRESHOLD, DEFAULT_HEALTHY_THRESHOLD, null, List.of(), true, null, null, null);
        }

        private HealthCheck with(String host, List<StatusRange> expected, Duration interval, Duration timeout,
                int unhealthy, int healthy, byte[] send, List<byte[]> receive, boolean uneject) {
            return new HealthCheck(type, path, host, expected, interval, timeout, unhealthy, healthy, send, receive,
                    uneject, sni, serviceName, authority);
        }

        private void onlyHttp(String what) {
            if (type != Type.HTTP) throw new IllegalArgumentException("only an HTTP health check has " + what);
        }

        private void onlyTcp(String what) {
            if (type != Type.TCP) throw new IllegalArgumentException("only a TCP health check has " + what);
        }

        private void onlyGrpc(String what) {
            if (type != Type.GRPC) throw new IllegalArgumentException("only a gRPC health check has " + what);
        }

        /**
         * The service a gRPC check asks about, as {@code HealthCheckRequest.service} carries it (by
         * default the empty name, which asks about the whole server): Envoy's {@code service_name}.
         *
         * @param serviceName the name, 1 to {@link #MAX_SERVICE_NAME} visible ASCII characters but
         *     {@code ,} (which separates a check's settings in its text)
         * @return the check with it
         * @throws IllegalArgumentException if this is no gRPC check, or the name is not one
         */
        public HealthCheck withServiceName(String serviceName) {
            onlyGrpc("a service name");
            Objects.requireNonNull(serviceName, "serviceName");
            if (!SERVICE_NAME.matcher(serviceName).matches()) {
                throw new IllegalArgumentException("a gRPC health check's service name is 1 to " + MAX_SERVICE_NAME
                        + " visible ASCII characters, with no ',': \"" + serviceName + "\"");
            }
            return new HealthCheck(type, path, host, expectedStatuses, interval, timeout, unhealthyThreshold,
                    healthyThreshold, send, receive, uneject, sni, serviceName, authority);
        }

        /**
         * The {@code :authority} a gRPC check's calls carry (by default the member's: the
         * endpoint's {@code host:port}, its name for a member a name was looked up to): Envoy's
         * {@code authority}.
         *
         * @param authority the authority, a host name or address and perhaps a port
         * @return the check with it
         * @throws IllegalArgumentException if this is no gRPC check, or the authority is not one
         */
        public HealthCheck withAuthority(String authority) {
            onlyGrpc("an authority");
            Objects.requireNonNull(authority, "authority");
            if (!HOST_HEADER.matcher(authority).matches()) {
                throw new IllegalArgumentException("not a health check's authority: \"" + authority + "\"");
            }
            return new HealthCheck(type, path, host, expectedStatuses, interval, timeout, unhealthyThreshold,
                    healthyThreshold, send, receive, uneject, sni, serviceName, authority);
        }

        /** {@return the service a gRPC check asks about; null for the whole server (the empty name)} */
        public String serviceName() {
            return serviceName;
        }

        /** {@return the {@code :authority} a gRPC check's calls carry; null for the member's} */
        public String authority() {
            return authority;
        }

        /**
         * The {@code Host} an HTTP check's requests carry (by default, the member's: the endpoint's
         * {@code host:port}, its name for a member a name was looked up to).
         *
         * @param host the {@code Host}, a host name or address and perhaps a port
         * @return the check with it
         * @throws IllegalArgumentException if this is no HTTP check, or the {@code Host} is not one
         */
        public HealthCheck withHost(String host) {
            onlyHttp("a host");
            Objects.requireNonNull(host, "host");
            if (!HOST_HEADER.matcher(host).matches()) {
                throw new IllegalArgumentException("not a health check's host: \"" + host + "\"");
            }
            return with(host, expectedStatuses, interval, timeout, unhealthyThreshold, healthyThreshold, send,
                    receive, uneject);
        }

        /**
         * The statuses an HTTP check passes on (200 alone by default).
         *
         * @param ranges the ranges, at least one and at most 16
         * @return the check with them
         * @throws IllegalArgumentException if this is no HTTP check, or there are none or too many
         */
        public HealthCheck withExpectedStatuses(List<StatusRange> ranges) {
            onlyHttp("expected statuses");
            List<StatusRange> copy = List.copyOf(ranges);
            if (copy.isEmpty() || copy.size() > 16) {
                throw new IllegalArgumentException("a health check expects 1 to 16 ranges of statuses: " + copy.size());
            }
            return with(host, copy, interval, timeout, unhealthyThreshold, healthyThreshold, send, receive, uneject);
        }

        /**
         * How often each member is checked ({@link #DEFAULT_INTERVAL} by default). Each wait is up
         * to a tenth longer, at random, so that members and proxies are not checked all at once.
         *
         * @param interval the interval: whole milliseconds, from {@link #MIN_INTERVAL} to {@link
         *     #MAX_INTERVAL}, and no shorter than the timeout (checked when the cluster is built)
         * @return the check with it
         * @throws IllegalArgumentException if it is out of bounds or not whole milliseconds
         */
        public HealthCheck withInterval(Duration interval) {
            Objects.requireNonNull(interval, "interval");
            wholeMillis(interval, "interval");
            if (interval.compareTo(MIN_INTERVAL) < 0 || interval.compareTo(MAX_INTERVAL) > 0) {
                throw new IllegalArgumentException("a health check's interval is " + MIN_INTERVAL.toMillis()
                        + " ms to " + MAX_INTERVAL.toHours() + " hour: " + interval.toMillis() + " ms");
            }
            return with(host, expectedStatuses, interval, timeout, unhealthyThreshold, healthyThreshold, send,
                    receive, uneject);
        }

        /**
         * How long a check may take, from the start of its connection to its verdict ({@link
         * #DEFAULT_TIMEOUT} by default): a check that takes longer fails.
         *
         * @param timeout the timeout: whole milliseconds, at least 1, and no longer than the
         *     interval (checked when the cluster is built)
         * @return the check with it
         * @throws IllegalArgumentException if it is not positive or not whole milliseconds
         */
        public HealthCheck withTimeout(Duration timeout) {
            Objects.requireNonNull(timeout, "timeout");
            wholeMillis(timeout, "timeout");
            if (timeout.toMillis() < 1 || timeout.compareTo(MAX_INTERVAL) > 0) {
                throw new IllegalArgumentException("a health check's timeout is 1 ms to " + MAX_INTERVAL.toHours()
                        + " hour: " + timeout);
            }
            return with(host, expectedStatuses, interval, timeout, unhealthyThreshold, healthyThreshold, send,
                    receive, uneject);
        }

        /**
         * Failed checks in a row that make a healthy member unhealthy ({@link
         * #DEFAULT_UNHEALTHY_THRESHOLD} by default).
         *
         * @param threshold 1 to {@link #MAX_THRESHOLD}
         * @return the check with it
         * @throws IllegalArgumentException if it is out of bounds
         */
        public HealthCheck withUnhealthyThreshold(int threshold) {
            threshold(threshold, "unhealthy");
            return with(host, expectedStatuses, interval, timeout, threshold, healthyThreshold, send, receive,
                    uneject);
        }

        /**
         * Passed checks in a row that make an unhealthy member healthy again ({@link
         * #DEFAULT_HEALTHY_THRESHOLD} by default). A member not yet checked needs one.
         *
         * @param threshold 1 to {@link #MAX_THRESHOLD}
         * @return the check with it
         * @throws IllegalArgumentException if it is out of bounds
         */
        public HealthCheck withHealthyThreshold(int threshold) {
            threshold(threshold, "healthy");
            return with(host, expectedStatuses, interval, timeout, unhealthyThreshold, threshold, send, receive,
                    uneject);
        }

        /**
         * What a TCP check sends once its connection opens (nothing by default).
         *
         * @param payload the bytes, 1 to {@link #MAX_PAYLOAD} of them
         * @return the check with them
         * @throws IllegalArgumentException if this is no TCP check, or there are none or too many
         */
        public HealthCheck withSend(byte[] payload) {
            onlyTcp("a payload to send");
            if (payload.length == 0 || payload.length > MAX_PAYLOAD) {
                throw new IllegalArgumentException("a health check sends 1 to " + MAX_PAYLOAD + " bytes: "
                        + payload.length);
            }
            return with(host, expectedStatuses, interval, timeout, unhealthyThreshold, healthyThreshold,
                    payload.clone(), receive, uneject);
        }

        /**
         * What a TCP check's answer must hold, each block after the one before though not right
         * after it, as Envoy matches them (nothing by default: the connection opening is enough).
         * The check reads at most 64 KiB of answer.
         *
         * @param blocks the blocks, none empty, at most {@link #MAX_PAYLOAD} bytes together
         * @return the check with them
         * @throws IllegalArgumentException if this is no TCP check, or a block is empty, or they are
         *     too long
         */
        public HealthCheck withReceive(List<byte[]> blocks) {
            onlyTcp("blocks to receive");
            List<byte[]> copy = new ArrayList<>();
            int total = 0;
            for (byte[] block : blocks) {
                if (block.length == 0) throw new IllegalArgumentException("a health check's block to receive is empty");
                total += block.length;
                copy.add(block.clone());
            }
            if (total > MAX_PAYLOAD) {
                throw new IllegalArgumentException("a health check receives at most " + MAX_PAYLOAD + " bytes: "
                        + total);
            }
            return with(host, expectedStatuses, interval, timeout, unhealthyThreshold, healthyThreshold, send,
                    List.copyOf(copy), uneject);
        }

        /**
         * Whether a check that passes ends the member's outlier ejection, if it is ejected (Envoy's
         * {@code successful_active_health_check_uneject_host}; true by default).
         *
         * @param uneject whether it does
         * @return the check with it
         */
        public HealthCheck withUneject(boolean uneject) {
            return with(host, expectedStatuses, interval, timeout, unhealthyThreshold, healthyThreshold, send,
                    receive, uneject);
        }

        /**
         * The TLS server name a check of an {@code https} member sends, and the name it checks the
         * certificate against (by default the member's: its name for a member a name was looked up
         * to, else its host). For members whose certificate is for a name the check does not
         * otherwise know, as {@link org.microproxy.HttpFilters#proxyToServerTlsIdentity} gives
         * requests theirs.
         *
         * @param sni the host name, as SNI carries it
         * @return the check with it
         * @throws IllegalArgumentException if it is not a host name SNI can carry
         */
        public HealthCheck withSni(String sni) {
            Objects.requireNonNull(sni, "sni");
            String name = org.microproxy.TlsServerIdentity.of(sni).serverName();
            return new HealthCheck(type, path, host, expectedStatuses, interval, timeout, unhealthyThreshold,
                    healthyThreshold, send, receive, uneject, name, serviceName, authority);
        }

        /** {@return the TLS server name a check of an {@code https} member sends; null for the member's} */
        public String sni() {
            return sni;
        }

        private static void wholeMillis(Duration d, String what) {
            if (d.isNegative() || d.getNano() % 1_000_000 != 0) {
                throw new IllegalArgumentException("a health check's " + what + " is in whole milliseconds: " + d);
            }
        }

        private static void threshold(int threshold, String what) {
            if (threshold < 1 || threshold > MAX_THRESHOLD) {
                throw new IllegalArgumentException("a health check's " + what + " threshold is 1 to " + MAX_THRESHOLD
                        + ": " + threshold);
            }
        }

        /** {@return what the check does} */
        public Type type() {
            return type;
        }

        /** {@return the path an HTTP check gets; null for a TCP check} */
        public String path() {
            return path;
        }

        /** {@return the {@code Host} an HTTP check's requests carry; null for the member's} */
        public String host() {
            return host;
        }

        /** {@return the statuses an HTTP check passes on; none for a TCP check} */
        public List<StatusRange> expectedStatuses() {
            return expectedStatuses;
        }

        /** {@return whether an HTTP check passes on {@code status}} */
        public boolean expects(int status) {
            for (StatusRange r : expectedStatuses) {
                if (r.contains(status)) return true;
            }
            return false;
        }

        /** {@return how often each member is checked, give or take a tenth for jitter} */
        public Duration interval() {
            return interval;
        }

        /** {@return how long a check may take} */
        public Duration timeout() {
            return timeout;
        }

        /** {@return failed checks in a row that make a healthy member unhealthy} */
        public int unhealthyThreshold() {
            return unhealthyThreshold;
        }

        /** {@return passed checks in a row that make an unhealthy member healthy} */
        public int healthyThreshold() {
            return healthyThreshold;
        }

        /** {@return what a TCP check sends, a copy; null for nothing} */
        public byte[] send() {
            return send == null ? null : send.clone();
        }

        /** {@return what a TCP check's answer must hold, copies; none for nothing} */
        public List<byte[]> receive() {
            return receive.stream().map(byte[]::clone).toList();
        }

        /** {@return whether a check that passes ends the member's outlier ejection} */
        public boolean uneject() {
            return uneject;
        }

        /**
         * A check from its text, as the {@code health_check:} option of a cluster's text gives it:
         * {@code key=value} pairs separated by commas, {@code type} first.
         *
         * <pre>{@code
         * type=http,path=<path>[,host=<host>][,expected_statuses=<status>[-<status>][;...]]
         *     [,interval_ms=<ms>][,timeout_ms=<ms>][,unhealthy_threshold=<n>][,healthy_threshold=<n>]
         *     [,uneject=true|false][,sni=<name>]
         * type=tcp[,send=<hex>][,receive=<hex>[;<hex>...]][,interval_ms=<ms>]...[,sni=<name>]
         * type=grpc[,service_name=<name>][,authority=<authority>][,interval_ms=<ms>]...[,sni=<name>]
         * }</pre>
         *
         * @param text the check's text
         * @return the check
         * @throws IllegalArgumentException if the text is not a check's
         */
        public static HealthCheck parse(String text) {
            String[] pairs = text.split(",", -1);
            if (!pairs[0].startsWith("type=")) {
                throw new IllegalArgumentException("a health check starts with type=http, type=tcp or type=grpc: \""
                        + text + "\"");
            }
            Map<String, String> given = new LinkedHashMap<>();
            for (int i = 1; i < pairs.length; i++) {
                int eq = pairs[i].indexOf('=');
                if (eq <= 0) {
                    throw new IllegalArgumentException("a health check's setting is key=value: \"" + pairs[i] + "\"");
                }
                String key = pairs[i].substring(0, eq);
                if (given.put(key, pairs[i].substring(eq + 1)) != null) {
                    throw new IllegalArgumentException(SETTINGS.contains(key) ? "the health check's " + key + " is given twice"
                            : "a health check's setting is given twice: \"" + key + "\"");
                }
            }
            String type = pairs[0].substring(5);
            HealthCheck check;
            if (type.equalsIgnoreCase("http")) {
                String path = given.remove("path");
                if (path == null) throw new IllegalArgumentException("an HTTP health check has a path=");
                check = http(path);
            } else if (type.equalsIgnoreCase("tcp")) {
                check = tcp();
            } else if (type.equalsIgnoreCase("grpc")) {
                check = grpc();
            } else {
                throw new IllegalArgumentException("unknown health check type: \"" + type
                        + "\" (expected http, tcp or grpc)");
            }
            for (Map.Entry<String, String> e : given.entrySet()) {
                String v = e.getValue();
                check = switch (e.getKey()) {
                    case "host" -> check.withHost(v);
                    case "sni" -> check.withSni(v);
                    // (An HTTP check's path was taken above.)
                    case "path" -> throw new IllegalArgumentException("only an HTTP health check has a path");
                    case "service_name" -> check.withServiceName(v);
                    case "authority" -> check.withAuthority(v);
                    case "expected_statuses" -> check.withExpectedStatuses(statuses(v));
                    case "interval_ms" -> check.withInterval(Duration.ofMillis(number(v, "interval_ms")));
                    case "timeout_ms" -> check.withTimeout(Duration.ofMillis(number(v, "timeout_ms")));
                    case "unhealthy_threshold" -> check.withUnhealthyThreshold(number(v, "unhealthy_threshold"));
                    case "healthy_threshold" -> check.withHealthyThreshold(number(v, "healthy_threshold"));
                    case "send" -> check.withSend(hex(v));
                    case "receive" -> {
                        List<byte[]> blocks = new ArrayList<>();
                        for (String block : v.split(";", -1)) blocks.add(hex(block));
                        yield check.withReceive(blocks);
                    }
                    case "uneject" -> {
                        if (!v.equals("true") && !v.equals("false")) {
                            throw new IllegalArgumentException("uneject is true or false: \"" + v + "\"");
                        }
                        yield check.withUneject(Boolean.parseBoolean(v));
                    }
                    default -> throw new IllegalArgumentException("not a health check's setting: \"" + e.getKey()
                            + "\" (expected path, host, expected_statuses, interval_ms, timeout_ms,"
                            + " unhealthy_threshold, healthy_threshold, send, receive, uneject, sni, service_name or"
                            + " authority)");
                };
            }
            return check;
        }

        private static final Set<String> SETTINGS = Set.of("path", "host", "expected_statuses", "interval_ms", "timeout_ms",
                "unhealthy_threshold", "healthy_threshold", "send", "receive", "uneject", "sni", "service_name", "authority");

        private static List<StatusRange> statuses(String text) {
            List<StatusRange> ranges = new ArrayList<>();
            for (String range : text.split(";", -1)) {
                int dash = range.indexOf('-');
                int from = number(dash < 0 ? range : range.substring(0, dash), "status");
                ranges.add(new StatusRange(from, dash < 0 ? from : number(range.substring(dash + 1), "status")));
            }
            return ranges;
        }

        private static byte[] hex(String text) {
            if (text.isEmpty() || text.length() % 2 != 0 || !text.matches("[0-9A-Fa-f]+")) {
                throw new IllegalArgumentException("not hexadecimal bytes: \"" + text + "\"");
            }
            return HexFormat.of().parseHex(text);
        }

        /** {@return the check's text, which {@link #parse} reads back} */
        @Override
        public String toString() {
            StringBuilder sb = new StringBuilder("type=").append(type.name().toLowerCase(Locale.ROOT));
            if (type == Type.HTTP) {
                sb.append(",path=").append(path);
                if (host != null) sb.append(",host=").append(host);
                if (!expectedStatuses.equals(OK)) {
                    sb.append(",expected_statuses=");
                    for (int i = 0; i < expectedStatuses.size(); i++) {
                        sb.append(i == 0 ? "" : ";").append(expectedStatuses.get(i));
                    }
                }
            }
            if (serviceName != null) sb.append(",service_name=").append(serviceName);
            if (authority != null) sb.append(",authority=").append(authority);
            if (send != null) sb.append(",send=").append(HexFormat.of().formatHex(send));
            if (!receive.isEmpty()) {
                sb.append(",receive=");
                for (int i = 0; i < receive.size(); i++) {
                    sb.append(i == 0 ? "" : ";").append(HexFormat.of().formatHex(receive.get(i)));
                }
            }
            if (!interval.equals(DEFAULT_INTERVAL)) sb.append(",interval_ms=").append(interval.toMillis());
            if (!timeout.equals(DEFAULT_TIMEOUT)) sb.append(",timeout_ms=").append(timeout.toMillis());
            if (unhealthyThreshold != DEFAULT_UNHEALTHY_THRESHOLD) {
                sb.append(",unhealthy_threshold=").append(unhealthyThreshold);
            }
            if (healthyThreshold != DEFAULT_HEALTHY_THRESHOLD) sb.append(",healthy_threshold=").append(healthyThreshold);
            if (!uneject) sb.append(",uneject=false");
            if (sni != null) sb.append(",sni=").append(sni);
            return sb.toString();
        }

        @Override
        public boolean equals(Object o) {
            if (!(o instanceof HealthCheck c)) return false;
            if (receive.size() != c.receive.size()) return false;
            for (int i = 0; i < receive.size(); i++) {
                if (!Arrays.equals(receive.get(i), c.receive.get(i))) return false;
            }
            return type == c.type && Objects.equals(path, c.path) && Objects.equals(host, c.host)
                    && expectedStatuses.equals(c.expectedStatuses) && interval.equals(c.interval)
                    && timeout.equals(c.timeout) && unhealthyThreshold == c.unhealthyThreshold
                    && healthyThreshold == c.healthyThreshold && Arrays.equals(send, c.send) && uneject == c.uneject
                    && Objects.equals(sni, c.sni) && Objects.equals(serviceName, c.serviceName)
                    && Objects.equals(authority, c.authority);
        }

        @Override
        public int hashCode() {
            int h = Objects.hash(type, path, host, expectedStatuses, interval, timeout, unhealthyThreshold,
                    healthyThreshold, uneject, sni, serviceName, authority);
            h = 31 * h + Arrays.hashCode(send);
            for (byte[] block : receive) h = 31 * h + Arrays.hashCode(block);
            return h;
        }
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
        private HealthCheck healthCheck;
        private Integer healthyPanicThreshold;
        private Integer minimumRingSize;
        private Integer maximumRingSize;
        private Integer maglevTableSize;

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
         * Sets the active health check of the cluster's members (none by default: every member is
         * healthy).
         *
         * @param check the check
         * @return this builder
         */
        public Builder healthCheck(HealthCheck check) {
            this.healthCheck = Objects.requireNonNull(check, "check");
            return this;
        }

        /**
         * Sets the percentage of the members that must be healthy for health to count ({@link
         * #DEFAULT_HEALTHY_PANIC_THRESHOLD} by default); 0 turns panic off. Only with a health check.
         *
         * @param percent 0 to 100
         * @return this builder
         * @throws IllegalArgumentException if it is out of bounds
         */
        public Builder healthyPanicThreshold(int percent) {
            if (percent < 0 || percent > 100) {
                throw new IllegalArgumentException("a cluster's healthy panic threshold is 0 to 100: " + percent);
            }
            this.healthyPanicThreshold = percent;
            return this;
        }

        /**
         * Sets the least and most points of a {@link LoadBalancing#RING_HASH} cluster's ring ({@link
         * #DEFAULT_MINIMUM_RING_SIZE} and {@link #DEFAULT_MAXIMUM_RING_SIZE} by default, the larger of
         * that and the minimum). Each member has a number of points by its weight, at least one for
         * the least weight; more points spread the requests closer to the weights, each taking 8
         * bytes. Only with {@code ring_hash}.
         *
         * @param minimum the least points, 1 to {@link #MAX_RING_SIZE}; null for the default
         * @param maximum the most, from the minimum to {@link #MAX_RING_SIZE}; null for the default
         * @return this builder
         * @throws IllegalArgumentException if one is out of bounds
         */
        public Builder ringSize(Integer minimum, Integer maximum) {
            for (Integer size : new Integer[] {minimum, maximum}) {
                if (size != null && (size < 1 || size > MAX_RING_SIZE)) {
                    throw new IllegalArgumentException("a ring's size is 1 to " + MAX_RING_SIZE + ": " + size);
                }
            }
            this.minimumRingSize = minimum;
            this.maximumRingSize = maximum;
            return this;
        }

        /**
         * Sets the size of a {@link LoadBalancing#MAGLEV} cluster's table ({@link
         * #DEFAULT_MAGLEV_TABLE_SIZE} by default): a prime, larger than the members by far (at least
         * a hundred times as many entries spread the requests within about a percent of the
         * weights). Each entry takes 4 bytes. Only with {@code maglev}.
         *
         * @param size a prime, at most {@link #MAX_MAGLEV_TABLE_SIZE}
         * @return this builder
         * @throws IllegalArgumentException if it is not a prime or is too large
         */
        public Builder maglevTableSize(int size) {
            if (size < 2 || size > MAX_MAGLEV_TABLE_SIZE || !prime(size)) {
                throw new IllegalArgumentException("a Maglev table's size is a prime up to " + MAX_MAGLEV_TABLE_SIZE
                        + ": " + size);
            }
            this.maglevTableSize = size;
            return this;
        }

        /**
         * Builds the cluster.
         *
         * @return the cluster
         * @throws IllegalArgumentException if it has no endpoints, a DNS refresh interval or family
         *     without {@link Discovery#STRICT_DNS}, a health check whose timeout is longer than its
         *     interval, a gRPC health check of an {@code http} cluster, or a healthy panic threshold
         *     without a health check
         */
        public UpstreamCluster build() {
            return new UpstreamCluster(this);
        }
    }
}

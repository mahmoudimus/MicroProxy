package org.microproxy.dns;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.UnknownHostException;
import java.time.Clock;
import java.time.Duration;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import org.microproxy.HostResolver;
import org.microproxy.impl.ProxyUtils;

/**
 * A {@link HostResolver} that validates answers with DNSSEC, the replacement for LittleProxy's
 * dnssec4j-based {@code DnsSecServerResolver}.
 *
 * <p>Queries go to a recursive resolver (by default those in {@code /etc/resolv.conf}) with the DO
 * and CD bits set; every answer is validated locally against the root zone trust anchors (KSK-2017
 * and KSK-2024). With the default {@link Policy#REJECT_BOGUS}, names in signed zones resolve only
 * with valid signatures, names in provably unsigned zones resolve normally, and anything else
 * fails with {@link DnssecValidationException}. Network failures also fail resolution: there is
 * no silent fallback to unvalidated lookups.
 *
 * <p>IP literals and {@code localhost} are returned without a lookup. Answers, zone keys and
 * delegation facts are cached for their TTL, up to an hour.
 */
public final class DnssecHostResolver implements HostResolver {

    /** What to accept. */
    public enum Policy {
        /** Accept secure and provably insecure answers; reject bogus ones. */
        REJECT_BOGUS,
        /** Accept only answers proven secure; names in unsigned zones do not resolve. */
        REQUIRE_SECURE
    }

    /**
     * The result of a lookup.
     *
     * @param addresses the resolved IP addresses
     * @param secure whether DNSSEC authenticated the answer
     */
    // @value-candidate: becomes a value class in the valhalla build profile
    public record Resolution(List<InetAddress> addresses, boolean secure) {}

    /** IANA root zone trust anchors (https://data.iana.org/root-anchors/root-anchors.xml). */
    public static final List<String> ROOT_TRUST_ANCHORS = List.of(
            ". 20326 8 2 E06D44B80B8F1D39A95C0B0D7C65D08458E880409BBC683457104237C7F8EC8D",
            ". 38696 8 2 683D2D0ACB8C9B712A1948B27F741219298D0A450D612C483AF444A4C0FB2B16");

    private final DnssecValidator validator;
    private final Policy policy;
    private final Clock clock;
    private final BoundedExpiringCache<String, Resolution> cache;

    /** Uses the system's resolvers, the IANA root anchors and {@link Policy#REJECT_BOGUS}. */
    public DnssecHostResolver() {
        this(builder());
    }

    private DnssecHostResolver(Builder b) {
        DnsTransport transport = b.transport != null ? b.transport
                : DnsTransport.udp(b.servers != null ? b.servers : DnsTransport.systemServers(), b.timeout);
        List<DnsRecord> anchors = new ArrayList<>();
        for (String ds : b.trustAnchors) {
            anchors.add(parseDs(ds));
        }
        this.validator = new DnssecValidator(transport, anchors, b.clock, b.maxValidationWork, b.cacheCapacity);
        this.policy = b.policy;
        this.clock = b.clock;
        this.cache = new BoundedExpiringCache<>(b.cacheCapacity, b.clock);
    }

    /**
     * Starts a builder with the default settings.
     *
     * @return a new builder with default settings
     */
    public static Builder builder() {
        return new Builder();
    }

    @Override
    public InetSocketAddress resolve(String host, int port) throws UnknownHostException {
        Resolution resolution = lookup(host);
        if (resolution.addresses().isEmpty()) {
            throw new UnknownHostException(host);
        }
        return new InetSocketAddress(resolution.addresses().getFirst(), port);
    }

    /**
     * {@inheritDoc}
     *
     * <p>Those of {@link #lookupAll}: the IPv4 ones first, then the IPv6 ones, which {@link #resolve}
     * asks for only when there are no IPv4 ones. If that lookup fails (an answer is bogus, say),
     * those of {@link #lookup(String)}, so that no name fails here that {@link #resolve} resolves.
     */
    @Override
    public List<InetSocketAddress> resolveAll(String host, int port) throws UnknownHostException {
        Resolution resolution;
        try {
            resolution = lookupAll(host);
        } catch (UnknownHostException e) {
            resolution = lookup(host);
        }
        return resolution.addresses().stream().map(a -> new InetSocketAddress(a, port)).toList();
    }

    /**
     * Resolves {@code host} to its IPv4 addresses, or IPv6 addresses if it has none.
     *
     * @throws DnssecValidationException if the answer is bogus, or insecure under {@link
     *     Policy#REQUIRE_SECURE}
     * @throws UnknownHostException if the name does not exist or DNS cannot be reached
     *
     * @param host the destination host name
     * @return the resolved addresses and their DNSSEC security state
     */
    public Resolution lookup(String host) throws UnknownHostException {
        return resolve(host, null);
    }

    /** Which address records a lookup asks for ({@link #lookup(String, Families)}). */
    public enum Families {
        /** {@code A} records only. */
        IPV4,
        /** {@code AAAA} records only. */
        IPV6,
        /** Both. */
        BOTH
    }

    /**
     * Resolves {@code host} to all its addresses: its IPv4 ({@code A}) and its IPv6 ({@code AAAA})
     * ones both, where {@link #lookup(String)} asks for the IPv6 ones only when there are no IPv4
     * ones. As {@link #lookup(String, Families)} with {@link Families#BOTH}.
     *
     * @param host the destination host name
     * @return the addresses, IPv4 first, and their DNSSEC security state
     * @throws DnssecValidationException if either answer is bogus, or unsigned under {@link
     *     Policy#REQUIRE_SECURE}
     * @throws UnknownHostException if the name has no address or DNS cannot be reached
     */
    public Resolution lookupAll(String host) throws UnknownHostException {
        return resolve(host, Families.BOTH);
    }

    /**
     * Resolves {@code host} to its addresses of {@code families}. With {@link Families#BOTH} the
     * answer is secure only if both are; and when one family's query fails for want of an answer
     * (a timeout, a server failure) while the other's has addresses, the other's are the answer,
     * taken for insecure and not cached. A bogus answer of either fails the lookup.
     *
     * @param host the destination host name
     * @param families the records asked for
     * @return the addresses, IPv4 first, and their DNSSEC security state
     * @throws DnssecValidationException if an answer is bogus, or unsigned under {@link
     *     Policy#REQUIRE_SECURE}
     * @throws UnknownHostException if the name has no address of those families, or DNS cannot be
     *     reached
     */
    public Resolution lookup(String host, Families families) throws UnknownHostException {
        return resolve(host, Objects.requireNonNull(families, "families"));
    }

    /** {@code families} null: {@code A}, and {@code AAAA} only if there is no {@code A}. */
    private Resolution resolve(String host, Families families) throws UnknownHostException {
        Objects.requireNonNull(host, "host");
        String normalized = host.toLowerCase(Locale.ROOT);
        if (normalized.endsWith(".")) normalized = normalized.substring(0, normalized.length() - 1);
        if (isIpLiteral(normalized)) {
            return new Resolution(List.of(InetAddress.getByName(host)), true);
        }
        if (normalized.equals("localhost") || normalized.endsWith(".localhost")) {
            return new Resolution(List.of(InetAddress.getLoopbackAddress()), true);
        }
        // (Kept apart, under a key no name can be: one family's answer is not another lookup's.)
        String cacheKey = families == null ? normalized : normalized + " " + families;
        Resolution cached = cache.get(cacheKey);
        if (cached != null) {
            return checkPolicy(host, cached);
        }
        DnsName name;
        try {
            name = DnsName.parse(normalized);
        } catch (IllegalArgumentException e) {
            throw new UnknownHostException("invalid host name: " + host);
        }
        try {
            DnssecValidator.WorkBudget budget = validator.newBudget();
            boolean both = families == Families.BOTH;
            DnssecValidator.Answer answer = null;
            IOException v4Failed = null;
            if (families != Families.IPV6) {
                try {
                    answer = validator.lookup(name, DnsRecord.A, budget);
                } catch (DnssecValidationException e) {
                    throw e;
                } catch (IOException e) {
                    if (!both) throw e;
                    v4Failed = e;
                }
            }
            DnssecValidator.Answer v6 = null;
            IOException v6Failed = null;
            if (families == null ? answer.records().isEmpty() : families != Families.IPV4) {
                try {
                    v6 = validator.lookup(name, DnsRecord.AAAA, budget);
                } catch (DnssecValidationException e) {
                    throw e;
                } catch (IOException e) {
                    if (!both) throw e;
                    v6Failed = e;
                }
            }
            // (One family of both failed: the other's addresses, if any, taken for insecure.)
            boolean partial = v4Failed != null || v6Failed != null;
            if (partial) {
                DnssecValidator.Answer other = v4Failed != null ? v6 : answer;
                if (other == null || other.records().isEmpty()) throw v4Failed != null ? v4Failed : v6Failed;
                DnssecValidator.Answer none = new DnssecValidator.Answer(List.of(), false, 0);
                if (v4Failed != null) answer = none;
                else v6 = none;
            }
            List<InetAddress> addresses = new ArrayList<>();
            if (answer != null) {
                for (DnsRecord r : answer.records()) {
                    addresses.add(r.address());
                }
            }
            if (v6 != null) {
                for (DnsRecord r : v6.records()) {
                    addresses.add(r.address());
                }
            }
            if (addresses.isEmpty()) {
                throw new UnknownHostException(host);
            }
            Resolution resolution = new Resolution(List.copyOf(addresses), secure(answer, v6, both));
            if (!partial) {
                long ttlMillis = Math.clamp(ttl(answer, v6), 0L, 3600L) * 1000;
                cache.put(cacheKey, resolution, clock.millis() + ttlMillis);
            }
            return checkPolicy(host, resolution);
        } catch (UnknownHostException e) {
            throw e;
        } catch (IOException e) {
            UnknownHostException failure = new UnknownHostException("DNS lookup for " + host + " failed: " + e.getMessage());
            failure.initCause(e);
            throw failure;
        }
    }

    /**
     * Whether a lookup's answers are secure: with both families asked for ({@link #lookupAll}),
     * only if both are, the proof that one has no records included; with one family asked for
     * (the other null), as its answer is; with the IPv6 one asked for only after an empty IPv4
     * one, as that IPv6 answer is.
     */
    static boolean secure(DnssecValidator.Answer v4, DnssecValidator.Answer v6, boolean both) {
        if (v4 == null) return v6.secure();
        if (v6 == null) return v4.secure();
        return both ? v4.secure() && v6.secure() : v6.secure();
    }

    /** How long a lookup's answers are kept: the shortest TTL of those with records (an empty one's says nothing of the other). */
    static long ttl(DnssecValidator.Answer v4, DnssecValidator.Answer v6) {
        if (v4 == null) return v6.ttlSeconds();
        if (v6 == null || v6.records().isEmpty()) return v4.ttlSeconds();
        if (v4.records().isEmpty()) return v6.ttlSeconds();
        return Math.min(v4.ttlSeconds(), v6.ttlSeconds());
    }

    private Resolution checkPolicy(String host, Resolution resolution) throws DnssecValidationException {
        if (policy == Policy.REQUIRE_SECURE && !resolution.secure()) {
            throw new DnssecValidationException(host + " is in an unsigned zone");
        }
        return resolution;
    }

    private static boolean isIpLiteral(String host) {
        if (host.indexOf(':') >= 0) return true;
        if (host.isEmpty()) return false;
        for (int i = 0; i < host.length(); i++) {
            char c = host.charAt(i);
            if (c != '.' && (c < '0' || c > '9')) return false;
        }
        return true;
    }

    /** Parses {@code "<owner> <keytag> <algorithm> <digesttype> <hexdigest>"}. */
    static DnsRecord parseDs(String text) {
        String[] parts = text.strip().split("\\s+");
        if (parts.length != 5) throw new IllegalArgumentException("expected '<owner> <tag> <alg> <digest type> <digest>'");
        int tag = Integer.parseInt(parts[1]);
        byte[] digest = HexFormat.of().parseHex(parts[4].toLowerCase(Locale.ROOT));
        byte[] rdata = new byte[4 + digest.length];
        rdata[0] = (byte) (tag >> 8);
        rdata[1] = (byte) tag;
        rdata[2] = (byte) Integer.parseInt(parts[2]);
        rdata[3] = (byte) Integer.parseInt(parts[3]);
        System.arraycopy(digest, 0, rdata, 4, digest.length);
        return new DnsRecord(DnsName.parse(parts[0]), DnsRecord.DS, DnsRecord.CLASS_IN, 86_400, rdata);
    }

    /** Configures a {@link DnssecHostResolver}. */
    public static final class Builder {
        private List<InetSocketAddress> servers;
        private DnsTransport transport;
        private Duration timeout = Duration.ofSeconds(3);
        private Policy policy = Policy.REJECT_BOGUS;
        private List<String> trustAnchors = ROOT_TRUST_ANCHORS;
        private Clock clock = Clock.systemUTC();
        private int maxValidationWork = DnssecValidator.DEFAULT_MAX_VALIDATION_WORK;
        private int cacheCapacity = DnssecValidator.DEFAULT_CACHE_CAPACITY;

        private Builder() {}

        /**
         * Caps aggregate DNSSEC work per lookup, including aliases, delegation proofs and A/AAAA
         * fallback. A signature/key conversion costs 128 units, a DS digest 8, and each NSEC3 SHA-1
         * round 1. The default 8192 allows fewer than 64 signatures in a cold signed chain.
         * Exhaustion rejects the lookup regardless of {@link Policy}.
         *
         * @param units positive work allowance
         * @return this builder
         */
        public Builder maxValidationWork(int units) {
            if (units < 1) throw new IllegalArgumentException("validation work limit must be positive");
            maxValidationWork = units;
            return this;
        }

        /**
         * Maximum entries in each of the answer, zone-key, unsigned-delegation and non-delegation
         * caches (default 1024 each). Expired entries are evicted on cache activity; zero disables
         * retention. Eviction only causes revalidation and never changes the security policy.
         *
         * @param entries nonnegative per-cache entry limit
         * @return this builder
         */
        public Builder cacheCapacity(int entries) {
            if (entries < 0) throw new IllegalArgumentException("cache capacity must not be negative");
            cacheCapacity = entries;
            return this;
        }

        /**
         * Recursive resolvers to query; they must pass DNSSEC records through.
         *
         * @param servers the recursive DNS server addresses
         * @return this builder
         */
        public Builder servers(List<InetSocketAddress> servers) {
            this.servers = List.copyOf(servers);
            return this;
        }

        /**
         * Where to send queries, as a DNS-over-HTTPS URL ({@code https://cloudflare-dns.com/dns-query})
         * or a comma-separated list of resolver addresses ({@code 9.9.9.9,149.112.112.112:53}).
         *
         * @param spec the resolver URL or comma-separated resolver addresses
         * @return this builder
         */
        public Builder resolver(String spec) {
            String s = spec.strip();
            if (s.regionMatches(true, 0, "https://", 0, 8)) {
                return transport(DnsTransport.https(ProxyUtils.configuredUri("the DNS resolver's URL", s), timeout.multipliedBy(3)));
            }
            List<InetSocketAddress> list = new ArrayList<>();
            for (String part : s.split(",")) {
                String p = part.strip();
                int colon = p.lastIndexOf(':');
                boolean hasPort = colon > 0 && p.indexOf(':') == colon;
                String host = hasPort ? p.substring(0, colon) : p.replace("[", "").replace("]", "");
                int port;
                try {
                    port = hasPort ? Integer.parseInt(p.substring(colon + 1)) : 53;
                } catch (NumberFormatException e) {
                    port = -1;
                }
                if (port < 0 || !isIpLiteral(host.toLowerCase(Locale.ROOT)) || p.indexOf('/') >= 0) {
                    throw new IllegalArgumentException("DNS resolver must be an IP address or https URL: "
                            + ProxyUtils.withoutSecrets(p));
                }
                try {
                    list.add(new InetSocketAddress(InetAddress.getByName(host), port));
                } catch (UnknownHostException e) {
                    throw new IllegalArgumentException(e);
                }
            }
            return servers(list);
        }

        /**
         * A custom transport (e.g. DNS over HTTPS); overrides {@link #servers}.
         *
         * @param transport the DNS query transport
         * @return this builder
         */
        public Builder transport(DnsTransport transport) {
            this.transport = transport;
            return this;
        }

        /**
         * Per-attempt UDP/TCP timeout.
         *
         * @param timeout the per-attempt UDP/TCP query timeout
         * @return this builder
         */
        public Builder timeout(Duration timeout) {
            this.timeout = Objects.requireNonNull(timeout);
            return this;
        }

        /**
         * Sets the policy for accepting insecure DNS responses.
         *
         * @param policy the policy for accepting DNS answers without a secure chain
         * @return this builder
         */
        public Builder policy(Policy policy) {
            this.policy = Objects.requireNonNull(policy);
            return this;
        }

        /**
         * Root DS records in the form {@code ". 20326 8 2 E06D..."}; defaults to the IANA anchors.
         *
         * @param dsRecords the root DS trust-anchor records
         * @return this builder
         */
        public Builder trustAnchors(List<String> dsRecords) {
            if (dsRecords.isEmpty()) throw new IllegalArgumentException("at least one trust anchor required");
            this.trustAnchors = List.copyOf(dsRecords);
            return this;
        }

        /**
         * The clock used for signature validity and caching.
         *
         * @param clock the clock used for timestamps and expiry checks
         * @return this builder
         */
        public Builder clock(Clock clock) {
            this.clock = Objects.requireNonNull(clock);
            return this;
        }

        /**
         * Creates the configured validating DNS resolver.
         *
         * @return the configured validating DNS resolver
         */
        public DnssecHostResolver build() {
            return new DnssecHostResolver(this);
        }
    }
}

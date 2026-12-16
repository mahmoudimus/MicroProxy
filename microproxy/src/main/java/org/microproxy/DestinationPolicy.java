package org.microproxy;

import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.Set;

/**
 * Which destinations the proxy may connect to: the defence against server-side request forgery
 * (SSRF) and against the proxy being used as an open relay into the network it runs in. A policy
 * judges the address a connection is about to be made to, on every connection the proxy opens to a
 * server (HTTP/1, HTTP/2 and HTTP/3 upstreams, {@code CONNECT} tunnels, WebSockets, CONNECT-UDP,
 * transparent QUIC, health checks), never a host name or a string the client sent.
 *
 * <p>The default ({@link #denyInternal()}) denies every address that is not on the public
 * internet:
 *
 * <ul>
 *   <li>IPv4: {@code 0.0.0.0/8}, loopback {@code 127.0.0.0/8}, link-local {@code 169.254.0.0/16}
 *       (instance metadata and container credential endpoints), the private ranges {@code
 *       10.0.0.0/8}, {@code 172.16.0.0/12} and {@code 192.168.0.0/16}, shared address space
 *       {@code 100.64.0.0/10}, benchmarking {@code 198.18.0.0/15}, documentation ({@code
 *       192.0.2.0/24}, {@code 198.51.100.0/24}, {@code 203.0.113.0/24}), the reserved ranges
 *       {@code 192.0.0.0/24}, {@code 192.88.99.0/24} and {@code 240.0.0.0/4}, multicast {@code
 *       224.0.0.0/4}, the broadcast address and the cloud platform endpoint {@code
 *       168.63.129.16/32};
 *   <li>IPv6: {@code ::}, {@code ::1}, link-local {@code fe80::/10}, site-local {@code
 *       fec0::/10}, unique local {@code fc00::/7} (which holds {@code fd00:ec2::254}), multicast
 *       {@code ff00::/8}, the discard prefix {@code 100::/64}, the reserved {@code 2001:10::/28}
 *       (deprecated ORCHID) and {@code 5f00::/16} (SRv6 SIDs), benchmarking {@code 2001:2::/48}
 *       and documentation ({@code 2001:db8::/32}, {@code 3fff::/20});
 *   <li>IPv6 forms of IPv4 addresses, which are judged by the IPv4 address they embed, so that
 *       they cannot be used to get round the IPv4 rules: IPv4-mapped {@code ::ffff:0:0/96},
 *       IPv4-translated {@code ::ffff:0:0:0/96}, IPv4-compatible {@code ::/96}, NAT64 {@code
 *       64:ff9b::/96} and {@code 64:ff9b:1::/48} (RFC 6052 layout), 6to4 {@code 2002::/16} (the
 *       address in bits 16 to 47) and Teredo {@code 2001::/32} (the client address, the last 32
 *       bits inverted, RFC 4380 section 4);
 *   <li>the host names that are reserved for local use: {@code localhost} and {@code
 *       *.localhost}, {@code *.local}, {@code *.localdomain}, {@code *.internal} and {@code
 *       *.home.arpa}. They matter where the proxy does not resolve the name itself, as when it
 *       hands the destination to a {@linkplain ChainedProxy chained proxy}.
 * </ul>
 *
 * <p>An operator allows destinations back with {@link Builder#allow(String...)} (addresses and
 * CIDR blocks, judged as above: an IPv4 block allows the IPv6 forms that embed its addresses, and
 * an IPv6 block never allows an address that embeds an IPv4 one) and {@link
 * Builder#allowHost(String...)} (names, which are allowed to resolve to any address except those of
 * instance metadata services: link-local {@code 169.254.0.0/16} and {@code fe80::/10}, {@code
 * fd00:ec2::/32}, the cloud platform endpoint {@code 168.63.129.16} and their IPv6 forms, which only a CIDR allowance opens). They come
 * from the operator's configuration only: the bootstrap, the command line or a properties file,
 * never from a request. {@link #permitAll()} turns the policy off. Each use of an allowance is
 * logged and counted.
 *
 * <p>The destinations the operator configured need no allowance: a reverse proxy's upstream, an
 * agent's target, the health checks of those, the {@linkplain ChainedProxy chained proxy} and the
 * {@code ExternalAuthorization} service. Exactly the configured {@code host:port} is allowed: an
 * IP literal is that address, a name is any address it resolves to ({@link #checkConfigured}, which
 * keeps instance metadata addresses out too). A destination that a filter, a script, a resolution
 * hook or the client chooses, and is not one of those, is judged by the whole policy.
 *
 * <p>The proxy's own listener, admin and stats addresses are refused whatever else is allowed,
 * even by {@link #permitAll()}.
 *
 * <p>Destinations are canonicalized first. Whatever spelling a client uses, the address judged is
 * the one the connection goes to: an IPv4 literal written as a decimal number, with octal or
 * hexadecimal parts or in short form ({@code 2130706433}, {@code 0177.0.0.1}, {@code 0x7f.1},
 * {@code 127.1}) is read as the C library would read it and as the JDK would, and is refused
 * if either reading is denied; an IPv4 literal in any form but plain dotted decimal is never
 * connected to. Percent-encoded host names are decoded once, and anything still encoded is
 * refused; so is user information ({@code user@host}). A trailing dot is removed ({@code
 * localhost.} is {@code localhost}). The answer of a {@link HostResolver} is judged each time it
 * is asked, so a name that answers differently later gains nothing, and the address judged is the
 * address connected to.
 *
 * <p>The final destination is judged before the request goes to a {@linkplain ChainedProxy
 * chained proxy}, by name (the reserved names above) and, when it is an IP literal, by address.
 * The proxy resolves any other name itself, where this policy cannot see the address: a chained
 * proxy has to be trusted not to relay into the network behind it, or to be confined by its own
 * configuration. The proxy's own address is judged too: those of an {@link UpstreamProxyManager}
 * are the operator's configuration, allowed as configured; those any other {@link
 * ChainedProxyManager} (or a script) returns may depend on the request, and are judged by the
 * whole policy.
 *
 * <p>Instances are immutable and thread-safe, and equal when they allow the same.
 */
public final class DestinationPolicy {

    /** Why a destination was allowed or denied. {@link #code()} is the name used in logs and metrics. */
    public enum Reason {
        /** An address on the public internet, or any address under a policy that denies nothing in its range. */
        PUBLIC(false),
        /** The address is internal, and an operator-configured address or CIDR block allows it. */
        ALLOWED_BY_CIDR(false),
        /** The address is internal, and an operator-configured host name allows the name it was resolved from. */
        ALLOWED_BY_HOST(false),
        /** The policy is {@link DestinationPolicy#permitAll()}. */
        PERMIT_ALL(false),
        /** The destination is one the operator configured (a reverse proxy's upstream, ...): see {@link DestinationPolicy#checkConfigured}. */
        ALLOWED_CONFIGURED(false),
        /** {@code 127.0.0.0/8} or {@code ::1}. */
        LOOPBACK(true),
        /** {@code 0.0.0.0} or {@code ::}. */
        UNSPECIFIED(true),
        /** {@code 0.0.0.0/8}, other than {@code 0.0.0.0}. */
        THIS_NETWORK(true),
        /** {@code 169.254.0.0/16} or {@code fe80::/10}: instance metadata services live here. */
        LINK_LOCAL(true),
        /** {@code 168.63.129.16}, the host platform endpoint of a public cloud, a metadata-style SSRF target. */
        PLATFORM_ENDPOINT(true),
        /** {@code 10.0.0.0/8}, {@code 172.16.0.0/12} or {@code 192.168.0.0/16}. */
        PRIVATE_NETWORK(true),
        /** {@code 100.64.0.0/10}, carrier-grade NAT. */
        SHARED_ADDRESS_SPACE(true),
        /** {@code 198.18.0.0/15} or {@code 2001:2::/48}. */
        BENCHMARKING(true),
        /** {@code 192.0.2.0/24}, {@code 198.51.100.0/24}, {@code 203.0.113.0/24}, {@code 2001:db8::/32} or {@code 3fff::/20}. */
        DOCUMENTATION(true),
        /** {@code 192.0.0.0/24}, {@code 192.88.99.0/24}, {@code 240.0.0.0/4}, {@code 2001:10::/28} or {@code 5f00::/16}. */
        RESERVED(true),
        /** {@code 224.0.0.0/4} or {@code ff00::/8}. */
        MULTICAST(true),
        /** {@code 255.255.255.255}. */
        BROADCAST(true),
        /** {@code fc00::/7}. */
        UNIQUE_LOCAL(true),
        /** {@code fec0::/10}. */
        SITE_LOCAL(true),
        /** {@code 100::/64}. */
        DISCARD(true),
        /** A host name reserved for local use ({@code localhost}, {@code *.internal}, ...). */
        RESERVED_NAME(true),
        /** The authority carries user information ({@code user@host}). */
        USERINFO(true),
        /** The address and port are one the proxy itself listens on (its listener, admin or stats port): never allowed. */
        SELF_DESTINATION(true),
        /** The host is not a well-formed name or address, or is encoded in a way that is refused. */
        MALFORMED_HOST(true),
        /** An IPv4 literal in a form (decimal number, octal, hexadecimal, short) that resolvers read differently. */
        NON_CANONICAL_ADDRESS(true);

        private final boolean denial;

        Reason(boolean denial) {
            this.denial = denial;
        }

        /** {@return whether this reason denies the destination} */
        public boolean denied() {
            return denial;
        }

        /** {@return the reason's name in lower case: {@code loopback}, {@code private_network}, ...} */
        public String code() {
            return name().toLowerCase(Locale.ROOT);
        }
    }

    /**
     * The policy's answer for one destination.
     *
     * @param allowed whether the proxy may connect
     * @param reason why
     * @param address the address that was judged, as given (null for a verdict on a name or on text)
     * @param judged the address the decision rests on: the embedded IPv4 address of an IPv6 form of one,
     *     else {@code address}; null when there is no address
     */
    public record Verdict(boolean allowed, Reason reason, InetAddress address, InetAddress judged) {

        /** Checks that the verdict is consistent. */
        public Verdict {
            Objects.requireNonNull(reason, "reason");
            if (allowed == reason.denied()) throw new IllegalArgumentException(reason + " cannot be allowed=" + allowed);
        }

        /** {@return a verdict that denies, with no address} */
        public static Verdict denied(Reason reason) {
            return new Verdict(false, reason, null, null);
        }

        /** {@return whether the proxy must not connect} */
        public boolean denied() {
            return !allowed;
        }

        /** {@return whether an operator allowance, not the address itself, is what lets the connection through} */
        public boolean byAllowance() {
            return reason == Reason.ALLOWED_BY_CIDR || reason == Reason.ALLOWED_BY_HOST;
        }

        @Override
        public String toString() {
            StringBuilder b = new StringBuilder(allowed ? "allowed" : "denied").append(" (").append(reason.code()).append(')');
            if (address != null) {
                b.append(" address ").append(address.getHostAddress());
                if (judged != null && !judged.equals(address)) b.append(" embedding ").append(judged.getHostAddress());
            }
            return b.toString();
        }
    }

    private static final DestinationPolicy DENY_INTERNAL = new Builder().build();
    private static final DestinationPolicy PERMIT_ALL = new Builder().permitAll(true).build();

    private final boolean permitAll;
    private final List<Cidr> cidrs;
    private final List<String> hosts;

    private DestinationPolicy(Builder b) {
        this.permitAll = b.permitAll;
        this.cidrs = List.copyOf(b.cidrs);
        this.hosts = List.copyOf(b.hosts);
    }

    /**
     * The default policy: denies the internal destinations the class describes, allows the rest.
     *
     * @return the default policy
     */
    public static DestinationPolicy denyInternal() {
        return DENY_INTERNAL;
    }

    /**
     * A policy that allows every destination, as the proxy did before destinations were judged.
     * For a proxy that is meant to reach internal services and is confined by other means.
     *
     * @return the permissive policy
     */
    public static DestinationPolicy permitAll() {
        return PERMIT_ALL;
    }

    /**
     * A builder that starts from {@link #denyInternal()}.
     *
     * @return a new builder
     */
    public static Builder builder() {
        return new Builder();
    }

    /**
     * A builder that starts from this policy.
     *
     * @return a new builder
     */
    public Builder toBuilder() {
        Builder b = new Builder();
        b.permitAll = permitAll;
        b.cidrs.addAll(cidrs);
        b.hosts.addAll(hosts);
        return b;
    }

    /** {@return whether this policy allows every destination ({@link #permitAll()})} */
    public boolean permitsAll() {
        return permitAll;
    }

    /** {@return the address blocks the operator allows, as {@code address/length}, in the order given} */
    public List<String> allowedCidrs() {
        List<String> out = new ArrayList<>(cidrs.size());
        for (Cidr c : cidrs) out.add(c.toString());
        return out;
    }

    /** {@return the host names the operator allows, in canonical form (lower case, no trailing dot), in the order given} */
    public List<String> allowedHosts() {
        return hosts;
    }

    /**
     * Judges an address, as the proxy judges the address a connection is about to be made to.
     * Only the address allowances apply; see {@link #check(String, InetAddress)} for host names.
     *
     * @param address the address
     * @return the verdict
     */
    public Verdict check(InetAddress address) {
        return check(null, address);
    }

    /**
     * Judges an address that {@code host} was resolved to.
     *
     * @param host the canonical name the address came from (lower case, no trailing dot), or null
     *     when the destination was an address; an allowed host name allows any address it resolves to
     * @param address the address, judged as it is connected to
     * @return the verdict
     */
    public Verdict check(String host, InetAddress address) {
        Objects.requireNonNull(address, "address");
        byte[] raw = address.getAddress();
        InetAddress judged = address;
        byte[] bytes = raw;
        if (raw.length == 16) {
            byte[] v4 = embeddedIpv4(raw);
            if (v4 != null) {
                bytes = v4;
                judged = literal(v4);
            }
        }
        if (permitAll) return new Verdict(true, Reason.PERMIT_ALL, address, judged);
        Reason denial = bytes.length == 4 ? classify4(bytes) : classify6(bytes);
        if (denial == null) return new Verdict(true, Reason.PUBLIC, address, judged);
        for (Cidr c : cidrs) {
            if (c.contains(bytes)) return new Verdict(true, Reason.ALLOWED_BY_CIDR, address, judged);
        }
        // (A host name never opens the addresses of instance metadata services: only a CIDR block does.)
        if (host != null && hostAllowed(host) && !metadata(bytes, denial)) {
            return new Verdict(true, Reason.ALLOWED_BY_HOST, address, judged);
        }
        return new Verdict(false, denial, address, judged);
    }

    /**
     * Judges an address that an operator-configured destination resolved to. The proxy calls this
     * for the destinations the operator named in its own configuration, and only for the exact
     * {@code host:port} named: a reverse proxy's upstream, an agent's target, a health check's
     * target. Such a name may resolve to any address, internal ones included, except the addresses
     * of instance metadata services (link-local {@code 169.254.0.0/16} and {@code fe80::/10},
     * {@code fd00:ec2::/32}, the platform endpoint {@code 168.63.129.16}, and their IPv6 forms), which only an
     * explicit CIDR allowance opens.
     *
     * @param address the address the configured name resolved to
     * @return the verdict
     */
    public Verdict checkConfigured(InetAddress address) {
        Objects.requireNonNull(address, "address");
        Verdict v = check(null, address);
        if (v.allowed()) return v;
        byte[] bytes = v.judged().getAddress();
        if (metadata(bytes, v.reason())) return v;
        return new Verdict(true, Reason.ALLOWED_CONFIGURED, address, v.judged());
    }

    /** Whether the denied {@code bytes} (of reason {@code denial}) are where instance metadata services live. */
    private static boolean metadata(byte[] bytes, Reason denial) {
        if (denial == Reason.LINK_LOCAL || denial == Reason.PLATFORM_ENDPOINT) return true;
        return bytes.length == 16 && (bytes[0] & 0xff) == 0xfd && bytes[1] == 0 && (bytes[2] & 0xff) == 0x0e
                && (bytes[3] & 0xff) == 0xc2;
    }

    /**
     * Judges a host name before it is resolved, or handed to a chained proxy: a name reserved for
     * local use is denied unless the operator allowed it. A name that is not reserved is allowed
     * here; the address it resolves to is judged by {@link #check(String, InetAddress)}.
     *
     * @param host the canonical host name (lower case, no trailing dot); not an IP literal
     * @return the verdict, without an address
     */
    public Verdict checkName(String host) {
        Objects.requireNonNull(host, "host");
        if (permitAll) return new Verdict(true, Reason.PERMIT_ALL, null, null);
        if (!reservedName(host)) return new Verdict(true, Reason.PUBLIC, null, null);
        if (hostAllowed(host)) return new Verdict(true, Reason.ALLOWED_BY_HOST, null, null);
        return Verdict.denied(Reason.RESERVED_NAME);
    }

    private boolean hostAllowed(String host) {
        for (String pattern : hosts) {
            if (pattern.startsWith("*.") ? host.endsWith(pattern.substring(1)) && host.length() > pattern.length() - 1
                    : pattern.equals(host)) {
                return true;
            }
        }
        return false;
    }

    private static boolean reservedName(String host) {
        return host.equals("localhost") || host.equals("ip6-localhost") || host.equals("ip6-loopback")
                || host.endsWith(".localhost") || host.endsWith(".local") || host.endsWith(".localdomain")
                || host.endsWith(".internal") || host.endsWith(".home.arpa");
    }

    @Override
    public boolean equals(Object o) {
        return o instanceof DestinationPolicy p && p.permitAll == permitAll && p.cidrs.equals(cidrs) && p.hosts.equals(hosts);
    }

    @Override
    public int hashCode() {
        return Objects.hash(permitAll, cidrs, hosts);
    }

    @Override
    public String toString() {
        return permitAll ? "DestinationPolicy[permit all]"
                : "DestinationPolicy[deny internal, allow " + allowedCidrs() + " and hosts " + hosts + "]";
    }

    // ---------------------------------------------------------------------------------------
    // Address classification
    // ---------------------------------------------------------------------------------------

    /** The reason an IPv4 address is denied, or null if it is public. */
    private static Reason classify4(byte[] a) {
        int ip = ((a[0] & 0xff) << 24) | ((a[1] & 0xff) << 16) | ((a[2] & 0xff) << 8) | (a[3] & 0xff);
        if (ip == -1) return Reason.BROADCAST;
        if (ip == 0) return Reason.UNSPECIFIED;
        if (in4(ip, 0, 8)) return Reason.THIS_NETWORK;
        if (in4(ip, 127 << 24, 8)) return Reason.LOOPBACK;
        if (in4(ip, (169 << 24) | (254 << 16), 16)) return Reason.LINK_LOCAL;
        if (ip == ((168 << 24) | (63 << 16) | (129 << 8) | 16)) return Reason.PLATFORM_ENDPOINT;
        if (in4(ip, 10 << 24, 8) || in4(ip, (172 << 24) | (16 << 16), 12) || in4(ip, (192 << 24) | (168 << 16), 16)) {
            return Reason.PRIVATE_NETWORK;
        }
        if (in4(ip, (100 << 24) | (64 << 16), 10)) return Reason.SHARED_ADDRESS_SPACE;
        if (in4(ip, (198 << 24) | (18 << 16), 15)) return Reason.BENCHMARKING;
        if (in4(ip, (192 << 24) | (2 << 8), 24) || in4(ip, (198 << 24) | (51 << 16) | (100 << 8), 24)
                || in4(ip, (203 << 24) | (113 << 8), 24)) {
            return Reason.DOCUMENTATION;
        }
        if (in4(ip, 192 << 24, 24) || in4(ip, (192 << 24) | (88 << 16) | (99 << 8), 24) || in4(ip, 240 << 24, 4)) {
            return Reason.RESERVED;
        }
        if (in4(ip, 224 << 24, 4)) return Reason.MULTICAST;
        return null;
    }

    private static boolean in4(int ip, int network, int length) {
        int mask = length == 0 ? 0 : -1 << (32 - length);
        return (ip & mask) == (network & mask);
    }

    /** The reason an IPv6 address (one that embeds no IPv4 address) is denied, or null if it is public. */
    private static Reason classify6(byte[] a) {
        if (isZero(a, 0, 15)) {
            if (a[15] == 0) return Reason.UNSPECIFIED;
            if (a[15] == 1) return Reason.LOOPBACK;
        }
        int b0 = a[0] & 0xff;
        int b1 = a[1] & 0xff;
        if (b0 == 0xfe && (b1 & 0xc0) == 0x80) return Reason.LINK_LOCAL;
        if (b0 == 0xfe && (b1 & 0xc0) == 0xc0) return Reason.SITE_LOCAL;
        if ((b0 & 0xfe) == 0xfc) return Reason.UNIQUE_LOCAL;
        if (b0 == 0xff) return Reason.MULTICAST;
        if (b0 == 0x01 && b1 == 0x00 && isZero(a, 2, 8)) return Reason.DISCARD;
        if (b0 == 0x20 && b1 == 0x01) {
            int b2 = a[2] & 0xff;
            int b3 = a[3] & 0xff;
            if (b2 == 0x0d && b3 == 0xb8) return Reason.DOCUMENTATION;
            if (b2 == 0x00 && b3 == 0x02 && a[4] == 0 && a[5] == 0) return Reason.BENCHMARKING;
        }
        if (b0 == 0x3f && b1 == 0xff && (a[2] & 0xf0) == 0) return Reason.DOCUMENTATION;
        // deprecated ORCHID (2001:10::/28) and SRv6 SIDs (5f00::/16)
        if (b0 == 0x20 && b1 == 0x01 && a[2] == 0 && (a[3] & 0xf0) == 0x10) return Reason.RESERVED;
        if (b0 == 0x5f && b1 == 0x00) return Reason.RESERVED;
        return null;
    }

    private static boolean isZero(byte[] a, int from, int to) {
        for (int i = from; i < to; i++) {
            if (a[i] != 0) return false;
        }
        return true;
    }

    /**
     * The IPv4 address an IPv6 address embeds, or null if it is none of the forms: IPv4-mapped,
     * IPv4-translated, IPv4-compatible, NAT64 (RFC 6052 and RFC 8215), 6to4 or Teredo.
     */
    private static byte[] embeddedIpv4(byte[] a) {
        EmbeddedForm form = embeddingOf(a);
        return form == null ? null : form.extract(a);
    }

    private enum EmbeddedForm {
        /** {@code ::ffff:0:0/96} */
        MAPPED(96),
        /** {@code ::ffff:0:0:0/96} */
        TRANSLATED(96),
        /** {@code ::/96}, other than {@code ::} and {@code ::1} */
        COMPATIBLE(96),
        /** {@code 64:ff9b::/96} */
        NAT64(96),
        /** {@code 64:ff9b:1::/48}, the address in the RFC 6052 layout of a /48 prefix */
        NAT64_LOCAL(48),
        /** {@code 2002::/16} */
        SIX_TO_FOUR(16),
        /** {@code 2001::/32}, the client address inverted */
        TEREDO(32);

        final int prefixLength;

        EmbeddedForm(int prefixLength) {
            this.prefixLength = prefixLength;
        }

        byte[] extract(byte[] a) {
            return switch (this) {
                case MAPPED, TRANSLATED, COMPATIBLE, NAT64 -> new byte[] {a[12], a[13], a[14], a[15]};
                case NAT64_LOCAL -> new byte[] {a[6], a[7], a[9], a[10]};
                case SIX_TO_FOUR -> new byte[] {a[2], a[3], a[4], a[5]};
                case TEREDO -> new byte[] {(byte) ~a[12], (byte) ~a[13], (byte) ~a[14], (byte) ~a[15]};
            };
        }
    }

    private static EmbeddedForm embeddingOf(byte[] a) {
        int b0 = a[0] & 0xff;
        int b1 = a[1] & 0xff;
        if (isZero(a, 0, 10)) {
            if ((a[10] & 0xff) == 0xff && (a[11] & 0xff) == 0xff) return EmbeddedForm.MAPPED;
            if (a[10] == 0 && a[11] == 0) {
                boolean specialLow = isZero(a, 12, 15) && (a[15] == 0 || a[15] == 1);
                return specialLow ? null : EmbeddedForm.COMPATIBLE;
            }
        }
        if (isZero(a, 0, 8) && (a[8] & 0xff) == 0xff && (a[9] & 0xff) == 0xff && a[10] == 0 && a[11] == 0) {
            return EmbeddedForm.TRANSLATED;
        }
        if (b0 == 0x00 && b1 == 0x64 && (a[2] & 0xff) == 0xff && (a[3] & 0xff) == 0x9b) {
            if (isZero(a, 4, 12)) return EmbeddedForm.NAT64;
            if (a[4] == 0 && (a[5] & 0xff) == 0x01) return EmbeddedForm.NAT64_LOCAL;
        }
        if (b0 == 0x20 && b1 == 0x02) return EmbeddedForm.SIX_TO_FOUR;
        if (b0 == 0x20 && b1 == 0x01 && a[2] == 0 && a[3] == 0) return EmbeddedForm.TEREDO;
        return null;
    }

    private static InetAddress literal(byte[] bytes) {
        try {
            return InetAddress.getByAddress(bytes);
        } catch (UnknownHostException e) {
            throw new AssertionError(e); // 4 and 16 bytes are addresses
        }
    }

    // ---------------------------------------------------------------------------------------
    // Literals
    // ---------------------------------------------------------------------------------------

    /**
     * Reads an IP address literal in its standard text form and nothing else: IPv4 as four decimal
     * parts without leading zeros, IPv6 as RFC 4291 section 2.2 gives it (with {@code ::}, and an
     * IPv4 tail in the same strict form), without brackets or a zone. Nothing is looked up. For
     * any other text, including the forms resolvers read as IPv4 addresses ({@code 127.1}, {@code
     * 0x7f.1}, {@code 2130706433}), the result is null.
     *
     * @param text the text
     * @return the address, or null if {@code text} is not a literal in standard form
     */
    public static InetAddress parseLiteral(String text) {
        if (text == null || text.isEmpty()) return null;
        byte[] bytes = text.indexOf(':') >= 0 ? parse6(text) : parse4(text);
        return bytes == null ? null : literal(bytes);
    }

    /**
     * Whether {@code entry} is meant as an address or a CIDR block rather than a host name: it has a
     * {@code /}, or is an IP literal in standard form. For settings that take both, such as the
     * command line's {@code --allow-internal}: an entry for which this is true goes to {@link
     * Builder#allow}, any other to {@link Builder#allowHost}.
     *
     * @param entry the setting
     * @return whether {@link Builder#allow} is the method for it
     */
    public static boolean isAddressOrCidr(String entry) {
        return entry.indexOf('/') >= 0 || parseLiteral(entry) != null;
    }

    /** Dotted decimal, four parts, no leading zeros; null if it is anything else. */
    private static byte[] parse4(String s) {
        byte[] out = new byte[4];
        int part = 0;
        int i = 0;
        int n = s.length();
        while (part < 4) {
            int start = i;
            int value = 0;
            while (i < n && s.charAt(i) >= '0' && s.charAt(i) <= '9') {
                value = value * 10 + (s.charAt(i) - '0');
                if (value > 255) return null;
                i++;
            }
            int digits = i - start;
            if (digits == 0 || digits > 3 || (digits > 1 && s.charAt(start) == '0')) return null;
            out[part++] = (byte) value;
            if (part < 4) {
                if (i >= n || s.charAt(i) != '.') return null;
                i++;
            }
        }
        return i == n ? out : null;
    }

    private static byte[] parse6(String s) {
        int gap = s.indexOf("::");
        if (gap >= 0 && s.indexOf("::", gap + 1) >= 0) return null;
        String head = gap < 0 ? s : s.substring(0, gap);
        String tail = gap < 0 ? "" : s.substring(gap + 2);
        int[] headWords = new int[8];
        int[] tailWords = new int[8];
        int headCount = words(head, gap < 0, headWords);
        int tailCount = gap < 0 ? 0 : words(tail, true, tailWords);
        if (headCount < 0 || tailCount < 0) return null;
        if (gap < 0 ? headCount != 8 : headCount + tailCount > 7) return null;
        int[] all = new int[8];
        System.arraycopy(headWords, 0, all, 0, headCount);
        System.arraycopy(tailWords, 0, all, 8 - tailCount, tailCount);
        byte[] out = new byte[16];
        for (int i = 0; i < 8; i++) {
            out[2 * i] = (byte) (all[i] >>> 8);
            out[2 * i + 1] = (byte) all[i];
        }
        return out;
    }

    /** The 16-bit words of colon-separated hex groups, the last of which may be a dotted IPv4 address; -1 if malformed. */
    private static int words(String part, boolean ipv4TailAllowed, int[] out) {
        if (part.isEmpty()) return 0;
        String[] groups = part.split(":", -1);
        int count = 0;
        for (int g = 0; g < groups.length; g++) {
            String group = groups[g];
            if (group.indexOf('.') >= 0) {
                byte[] v4 = g == groups.length - 1 && ipv4TailAllowed ? parse4(group) : null;
                if (v4 == null || count + 2 > out.length) return -1;
                out[count++] = ((v4[0] & 0xff) << 8) | (v4[1] & 0xff);
                out[count++] = ((v4[2] & 0xff) << 8) | (v4[3] & 0xff);
                continue;
            }
            if (group.isEmpty() || group.length() > 4 || count >= out.length) return -1;
            int value = 0;
            for (int i = 0; i < group.length(); i++) {
                int digit = Character.digit(group.charAt(i), 16);
                if (digit < 0 || group.charAt(i) > 'f') return -1;
                value = (value << 4) | digit;
            }
            out[count++] = value;
        }
        return count;
    }

    // ---------------------------------------------------------------------------------------
    // CIDR blocks
    // ---------------------------------------------------------------------------------------

    /** An address block: its network address (4 or 16 bytes, masked) and prefix length. */
    private record Cidr(byte[] network, int length) {

        static Cidr parse(String text) {
            String t = text.strip();
            int slash = t.indexOf('/');
            String addressText = slash < 0 ? t : t.substring(0, slash);
            InetAddress address = parseLiteral(addressText);
            if (address == null) {
                throw new IllegalArgumentException("not an address or CIDR block (an IP literal in standard form,"
                        + " optionally /length; use allowHost for names): " + text);
            }
            byte[] bytes = address.getAddress();
            int length = bytes.length * 8;
            if (slash >= 0) {
                String lengthText = t.substring(slash + 1);
                if (lengthText.isEmpty() || lengthText.length() > 3 || !lengthText.chars().allMatch(c -> c >= '0' && c <= '9')) {
                    throw new IllegalArgumentException("invalid prefix length in " + text);
                }
                length = Integer.parseInt(lengthText);
                // (An IPv6 form of an IPv4 address was read as one by the JDK, whose bytes are 4.)
                if (length > bytes.length * 8) {
                    throw new IllegalArgumentException("prefix length too long in " + text);
                }
            }
            if (bytes.length == 16) {
                EmbeddedForm form = embeddingOf(bytes);
                if (form != null && length >= form.prefixLength) {
                    throw new IllegalArgumentException(text + " is an IPv6 form of an IPv4 address; allow the IPv4 block"
                            + " instead (IPv6 forms are judged by the address they embed)");
                }
            }
            return new Cidr(mask(bytes, length), length);
        }

        private static byte[] mask(byte[] bytes, int length) {
            byte[] out = bytes.clone();
            for (int i = 0; i < out.length; i++) {
                int keep = Math.max(0, Math.min(8, length - 8 * i));
                out[i] = (byte) (out[i] & (0xff00 >> keep));
            }
            return out;
        }

        boolean contains(byte[] address) {
            if (address.length != network.length) return false;
            return Arrays.equals(mask(address, length), network);
        }

        @Override
        public boolean equals(Object o) {
            return o instanceof Cidr c && c.length == length && Arrays.equals(c.network, network);
        }

        @Override
        public int hashCode() {
            return 31 * Arrays.hashCode(network) + length;
        }

        @Override
        public String toString() {
            return literal(network).getHostAddress() + "/" + length;
        }
    }

    // ---------------------------------------------------------------------------------------
    // Builder
    // ---------------------------------------------------------------------------------------

    /** Configures a {@link DestinationPolicy}. */
    public static final class Builder {
        private boolean permitAll;
        private final Set<Cidr> cidrs = new LinkedHashSet<>();
        private final Set<String> hosts = new LinkedHashSet<>();

        private Builder() {}

        /**
         * Allows addresses that are denied by default.
         *
         * @param cidrs addresses ({@code 10.1.2.3}) or CIDR blocks ({@code 10.0.0.0/8}, {@code
         *     fd00::/8}), in standard text form; an IPv4 block also allows the IPv6 forms of its
         *     addresses ({@code ::ffff:10.1.2.3}); a name is refused: use {@link #allowHost}
         * @return this builder
         * @throws IllegalArgumentException if one is not an address or a block, or is an IPv6 form of an IPv4 address
         */
        public Builder allow(String... cidrs) {
            Objects.requireNonNull(cidrs, "cidrs");
            for (String c : cidrs) this.cidrs.add(Cidr.parse(Objects.requireNonNull(c, "cidr")));
            return this;
        }

        /**
         * Allows host names, whatever internal address they resolve to. The proxy still connects
         * to the address it resolved. A name that starts with {@code *.} allows its subdomains,
         * not the domain itself.
         *
         * @param hosts host names, compared in lower case without a trailing dot
         * @return this builder
         * @throws IllegalArgumentException if one is empty, an IP literal (use {@link #allow}) or not a host name
         */
        public Builder allowHost(String... hosts) {
            Objects.requireNonNull(hosts, "hosts");
            for (String h : hosts) this.hosts.add(canonicalHost(Objects.requireNonNull(h, "host")));
            return this;
        }

        /**
         * Allows every destination ({@code true}), or goes back to judging them. The allowances
         * set are kept, and apply again.
         *
         * @param permitAll whether to allow everything
         * @return this builder
         */
        public Builder permitAll(boolean permitAll) {
            this.permitAll = permitAll;
            return this;
        }

        /** {@return the policy} */
        public DestinationPolicy build() {
            return new DestinationPolicy(this);
        }

        private static String canonicalHost(String host) {
            String h = host.strip().toLowerCase(Locale.ROOT);
            String body = h.startsWith("*.") ? h.substring(2) : h;
            if (body.endsWith(".")) body = body.substring(0, body.length() - 1);
            if (body.isEmpty() || parseLiteral(body) != null || body.indexOf(':') >= 0 || body.indexOf('/') >= 0
                    || body.chars().allMatch(c -> (c >= '0' && c <= '9') || c == '.')) {
                throw new IllegalArgumentException("not a host name (use allow for addresses and CIDR blocks): " + host);
            }
            for (int i = 0; i < body.length(); i++) {
                char c = body.charAt(i);
                if (!(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.')) {
                    throw new IllegalArgumentException("not a host name: " + host);
                }
            }
            if (body.startsWith(".") || body.contains("..")) throw new IllegalArgumentException("not a host name: " + host);
            // (A name that ends in a number is an IPv4 address in some form, which resolvers read as they like.)
            String last = body.substring(body.lastIndexOf('.') + 1);
            if (last.matches("[0-9]+|0x[0-9a-f]*")) {
                throw new IllegalArgumentException("not a host name (use allow for addresses and CIDR blocks): " + host);
            }
            return h.startsWith("*.") ? "*." + body : body;
        }
    }
}

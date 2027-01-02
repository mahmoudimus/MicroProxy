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
 * fd00:ec2::/32}, the cloud platform endpoint {@code 168.63.129.16}, the other providers' {@code
 * 100.100.100.200}, {@code 192.0.0.192}, {@code fd20:ce::254} and {@code fd00:c1::a9fe:a9fe}, and the IPv6
 * forms of the IPv4 ones, which only a CIDR allowance opens). They come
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
 * <p>The operator lists the platform's own hosts, domain suffixes and address blocks that the proxy
 * must never forward to with {@link Builder#denyHost(String...)} and {@link
 * Builder#deny(String...)}: its authentication server, its admin and internal APIs, its public API
 * domains. The denylist beats every allowance, {@link #permitAll()} and the implicit allowance of
 * a configured upstream included, and it is judged twice: the requested <em>name</em>, before it is
 * resolved (and by name alone for a destination that goes to a chained proxy), and the resolved
 * <em>address</em>, so that a name outside the list that resolves into a listed block is refused too.
 * The one exception is the operator's own connection to a destination it configured (a reverse
 * proxy's upstream, an agent's target, a mirror's target, a chained proxy, a health check, the
 * authorization service): exactly that {@code host:port} is exempt in that connection, never for a
 * destination a client, a filter or a script chooses, and the proxy warns at start when it is also
 * listed. Denylist host entries are ASCII: an internationalized name is written as its A-label.
 *
 * <p>The policy also decides which {@code CONNECT} requests the proxy accepts, whatever the
 * address ({@link Builder#connectPort(int...)}, {@link Builder#connectAnyPort(boolean)}, {@link
 * Builder#connectIpLiterals(boolean)}): by default only port 443, and no IP literal that no
 * allowance covers. It applies to {@code CONNECT} requests, SOCKS {@code CONNECT} and CONNECT-UDP
 * (which has a port set of its own: {@link Builder#connectUdpPort(int...)}); not to requests in
 * absolute form ({@code GET http://host:8080/}), which this policy judges by address as always.
 * It is independent of {@link #permitAll()}.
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
        /** The address is internal, and a per-exchange allowance ({@link HttpFilters#destinationAllowance()}) allows it. */
        ALLOWED_BY_EXCHANGE(false),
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
        /** The name or the address is on the operator's denylist of the platform's own hosts and blocks. */
        OWN_PLATFORM(true),
        /** A {@code CONNECT} (or CONNECT-UDP) to a port the operator did not allow: by default only 443. */
        CONNECT_PORT(true),
        /** A {@code CONNECT} (or CONNECT-UDP) to an IP literal that no allowance covers and that the operator did not allow. */
        CONNECT_IP_LITERAL(true),
        /** The authority carries user information ({@code user@host}). */
        USERINFO(true),
        /** The address and port are one the proxy itself listens on (its listener, admin or stats port): never allowed. */
        SELF_DESTINATION(true),
        /** The host is not a well-formed name or address, or is encoded in a way that is refused. */
        MALFORMED_HOST(true),
        /** An IPv4 literal in a form (decimal number, octal, hexadecimal, short) that resolvers read differently. */
        NON_CANONICAL_ADDRESS(true),
        /** The client's address is outside the source CIDRs bound to the credential it authenticated with. */
        CREDENTIAL_SOURCE(true),
        /** The destination is outside the upstream list bound to the credential the client authenticated with. */
        CREDENTIAL_UPSTREAM(true),
        /** The address is written for a server of another {@link Group}, or the server is not one of the group's ({@link Groups#ownersOf}). */
        ANOTHER_GROUP(true),
        /** The destination is not among those of the {@link Group} whose client asked for it ({@link GroupSettings#destinations}). */
        NOT_LISTED(true),
        /** Whoever knows the {@link Groups} did not say whose the address is: the request is answered {@code 503}, as it may be allowed. */
        NO_ANSWER(true);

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

        /** {@return whether an allowance (bootstrap or per-exchange), not the address itself, is what lets the connection through} */
        public boolean byAllowance() {
            return reason == Reason.ALLOWED_BY_CIDR || reason == Reason.ALLOWED_BY_HOST
                    || reason == Reason.ALLOWED_BY_EXCHANGE;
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
    private final List<Cidr> denyCidrs;
    private final List<String> denyHosts;
    private final PortSet connectPorts;
    private final PortSet connectUdpPorts;
    private final boolean connectIpLiterals;

    private DestinationPolicy(Builder b) {
        this.permitAll = b.permitAll;
        this.cidrs = List.copyOf(b.cidrs);
        this.hosts = List.copyOf(b.hosts);
        this.denyCidrs = List.copyOf(b.denyCidrs);
        this.denyHosts = List.copyOf(b.denyHosts);
        this.connectPorts = b.connectPorts.copy();
        this.connectUdpPorts = b.connectUdpPorts.copy();
        this.connectIpLiterals = b.connectIpLiterals;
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
        b.denyCidrs.addAll(denyCidrs);
        b.denyHosts.addAll(denyHosts);
        b.connectPorts = connectPorts.copy();
        b.connectUdpPorts = connectUdpPorts.copy();
        b.connectIpLiterals = connectIpLiterals;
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

    /** {@return the address blocks of the denylist (the platform's own), as {@code address/length}, in the order given} */
    public List<String> deniedCidrs() {
        List<String> out = new ArrayList<>(denyCidrs.size());
        for (Cidr c : denyCidrs) out.add(c.toString());
        return out;
    }

    /**
     * {@return the host names of the denylist, in canonical form, in the order given: an exact
     * name, or {@code *.suffix}, which matches the suffix itself and every name under it}
     */
    public List<String> deniedHosts() {
        return denyHosts;
    }

    /** {@return whether the policy has a denylist: it is then judged even by {@link #permitAll()}} */
    public boolean hasDenylist() {
        return !denyCidrs.isEmpty() || !denyHosts.isEmpty();
    }

    /** {@return the ports a {@code CONNECT} may go to, as {@code 443} or {@code 8000-8100}; {@code *} for any port} */
    public List<String> connectPorts() {
        return connectPorts.describe();
    }

    /** {@return the ports CONNECT-UDP may go to, as {@link #connectPorts()} gives them} */
    public List<String> connectUdpPorts() {
        return connectUdpPorts.describe();
    }

    /** {@return whether a {@code CONNECT} to any IP literal is accepted} */
    public boolean connectsToIpLiterals() {
        return connectIpLiterals;
    }

    /**
     * Whether a {@code CONNECT} (or, with {@code udp}, a CONNECT-UDP request) may go to {@code port}.
     *
     * @param port the port of the target
     * @param udp whether the target is a UDP one
     * @return whether the port is allowed
     */
    public boolean allowsConnectPort(int port, boolean udp) {
        return (udp ? connectUdpPorts : connectPorts).contains(port);
    }

    /**
     * Whether a {@code CONNECT} may name {@code address} as an IP literal: when the operator
     * allows IP literals, or an address allowance ({@link Builder#allow}) covers it explicitly.
     * ({@link #permitAll()} is not an allowance of an address.)
     *
     * @param address the address the literal reads as
     * @return whether the literal is accepted
     */
    public boolean allowsConnectLiteral(InetAddress address) {
        return allowsConnectLiteral(address, null);
    }

    /**
     * As {@link #allowsConnectLiteral(InetAddress)}, also considering a per-exchange {@link
     * Allowance}: an IP literal in {@code extra} is accepted unless it is denylisted or in a range
     * a per-exchange allowance can never open (instance metadata, link-local, loopback,
     * unspecified).
     *
     * @param address the address the literal reads as
     * @param extra extra CIDR blocks for this exchange, or null for none
     * @return whether the literal is accepted
     */
    public boolean allowsConnectLiteral(InetAddress address, Allowance extra) {
        Objects.requireNonNull(address, "address");
        if (connectIpLiterals) return true;
        byte[] raw = address.getAddress();
        byte[] bytes = raw;
        if (raw.length == 16) {
            byte[] v4 = embeddedIpv4(raw);
            if (v4 != null) bytes = v4;
        }
        for (Cidr c : cidrs) {
            if (c.contains(bytes)) return true;
        }
        if (extra != null && !extra.isEmpty() && !denylisted(null, raw, bytes)) {
            Reason denial = bytes.length == 4 ? classify4(bytes) : classify6(bytes);
            if ((denial == null || !forbiddenToExchangeAllowance(bytes, denial)) && extra.containsBytes(bytes)) {
                return true;
            }
        }
        return false;
    }

    /**
     * Judges an address, as the proxy judges the address a connection is about to be made to.
     * Only the address allowances apply; see {@link #check(String, InetAddress)} for host names.
     *
     * @param address the address
     * @return the verdict
     */
    public Verdict check(InetAddress address) {
        return check(null, address, null);
    }

    /**
     * Judges an address with a per-exchange {@link Allowance}.
     *
     * @param address the address
     * @param extra extra CIDR blocks for this exchange, or null for none
     * @return the verdict
     */
    public Verdict check(InetAddress address, Allowance extra) {
        return check(null, address, extra);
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
        return check(host, address, null);
    }

    /**
     * Judges an address that {@code host} was resolved to, also considering a per-exchange {@link
     * Allowance}. The per-exchange allowance can only open what {@link Builder#allow(String...)}
     * could open, and never opens instance metadata or link-local ranges, loopback, unspecified
     * ranges, or anything on the denylist. An IPv4 block in {@code extra} allows the IPv6 forms
     * that embed its addresses; an IPv6 block never allows an address that embeds an IPv4 one.
     *
     * @param host the canonical name the address came from (lower case, no trailing dot), or null
     *     when the destination was an address
     * @param address the address, judged as it is connected to
     * @param extra extra CIDR blocks for this exchange, or null for none
     * @return the verdict
     */
    public Verdict check(String host, InetAddress address, Allowance extra) {
        Objects.requireNonNull(address, "address");
        byte[] raw = address.getAddress();
        byte[] v4 = raw.length == 16 ? embeddedIpv4(raw) : null;
        InetAddress judged = v4 == null ? address : literal(v4);
        byte[] bytes = v4 == null ? raw : v4;
        if (denylisted(host, raw, bytes)) return new Verdict(false, Reason.OWN_PLATFORM, address, judged);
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
        // A per-exchange allowance can only open what a bootstrap CIDR could, and never metadata/link-local,
        // loopback, or unspecified ranges.
        if (extra != null && !extra.isEmpty() && !forbiddenToExchangeAllowance(bytes, denial)
                && extra.containsBytes(bytes)) {
            return new Verdict(true, Reason.ALLOWED_BY_EXCHANGE, address, judged);
        }
        return new Verdict(false, denial, address, judged);
    }

    /** What {@code address} is judged as: the IPv4 address that an IPv6 form of one embeds, else itself. */
    private static InetAddress judged(InetAddress address) {
        byte[] raw = address.getAddress();
        byte[] v4 = raw.length == 16 ? embeddedIpv4(raw) : null;
        return v4 == null ? address : literal(v4);
    }

    /**
     * Judges an address that an operator-configured destination resolved to. The proxy calls this
     * for the destinations the operator named in its own configuration, and only for the exact
     * {@code host:port} named: a reverse proxy's upstream, an agent's target, a health check's
     * target. Such a name may resolve to any address, internal ones included, except the addresses
     * of instance metadata services (link-local {@code 169.254.0.0/16} and {@code fe80::/10},
     * {@code fd00:ec2::/32}, the platform endpoint {@code 168.63.129.16}, the other providers' addresses
     * {@link DestinationPolicy} lists, and the IPv6 forms of the IPv4 ones), which only an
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
        // (What the address is by itself, not what denied it: the denylist may list an instance metadata address too.)
        if (metadata(bytes, bytes.length == 4 ? classify4(bytes) : classify6(bytes))) return v;
        return new Verdict(true, Reason.ALLOWED_CONFIGURED, address, v.judged());
    }

    /**
     * Where cloud providers serve instance metadata outside the link-local ranges and {@code fd00:ec2::/32}:
     * Alibaba Cloud, Oracle's earlier compute service, Google Cloud over IPv6 and Oracle Cloud over IPv6
     * (the last from cloud-init's data source, the others from the providers' documentation).
     */
    private static final Set<InetAddress> METADATA_ADDRESSES = Set.of(parseLiteral("100.100.100.200"),
            parseLiteral("192.0.0.192"), parseLiteral("fd20:ce::254"), parseLiteral("fd00:c1::a9fe:a9fe"));

    /** Whether the denied {@code bytes} (of reason {@code denial}) are where instance metadata services live. */
    private static boolean metadata(byte[] bytes, Reason denial) {
        if (denial == Reason.LINK_LOCAL || denial == Reason.PLATFORM_ENDPOINT) return true;
        if (bytes.length == 16 && (bytes[0] & 0xff) == 0xfd && bytes[1] == 0 && (bytes[2] & 0xff) == 0x0e
                && (bytes[3] & 0xff) == 0xc2) {
            return true;
        }
        for (InetAddress address : METADATA_ADDRESSES) {
            if (Arrays.equals(address.getAddress(), bytes)) return true;
        }
        return false;
    }

    /** The internal addresses that a server of a group may be said to have. */
    private static final List<Cidr> INTERNAL = java.util.stream.Stream.of("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
            "100.64.0.0/10", "127.0.0.0/8", "fc00::/7", "::1/128").map(Cidr::parse).toList();

    /**
     * A range of internal addresses in one spelling, for {@link GroupSettings}: {@code 10.0.0.0/8}.
     *
     * @return the range; null if {@code text} is none, has an address that is not internal or a bit after its prefix, or
     *     starts where instance metadata services are
     */
    static String internalRange(String text) {
        try {
            Cidr c = Cidr.parse(text);
            InetAddress first = parseLiteral(text.split("/", 2)[0]);
            // (::ffff:10.0.0.0/8 is read as an IPv4 address, whose prefix would be another.)
            if (text.indexOf(':') >= 0 && first != null && first.getAddress().length == 4) return null;
            boolean internal = INTERNAL.stream().anyMatch(i -> i.length <= c.length && i.contains(c.network));
            return internal && first != null && Arrays.equals(first.getAddress(), c.network) && serverProblem(first) == null
                    ? c.toString() : null;
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    /** Why {@code address} can be no server of a group, whoever says so, for {@link GroupSettings}; null if it can. */
    static String serverProblem(InetAddress address) {
        byte[] bytes = judged(address).getAddress();
        Reason denial = bytes.length == 4 ? classify4(bytes) : classify6(bytes);
        if (metadata(bytes, denial)) return "an address of an instance metadata service, or a form of one";
        return denial == Reason.UNSPECIFIED || denial == Reason.THIS_NETWORK ? "no address of a server" : null;
    }

    /**
     * Whether the denied {@code bytes} (of reason {@code denial}) can never be opened by a
     * per-exchange allowance: instance metadata and link-local ranges, loopback, and the
     * unspecified / this-network ranges ({@code 0.0.0.0/8}, {@code ::}).
     */
    private static boolean forbiddenToExchangeAllowance(byte[] bytes, Reason denial) {
        return metadata(bytes, denial)
                || denial == Reason.LOOPBACK
                || denial == Reason.UNSPECIFIED
                || denial == Reason.THIS_NETWORK;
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
        if (denyHostMatches(host)) return Verdict.denied(Reason.OWN_PLATFORM);
        if (permitAll) return new Verdict(true, Reason.PERMIT_ALL, null, null);
        if (!reservedName(host)) return new Verdict(true, Reason.PUBLIC, null, null);
        if (hostAllowed(host)) return new Verdict(true, Reason.ALLOWED_BY_HOST, null, null);
        return Verdict.denied(Reason.RESERVED_NAME);
    }

    /** Whether the name, or the address ({@code raw} as it is, {@code bytes} as judged: the embedded IPv4 one), is on the denylist. */
    private boolean denylisted(String host, byte[] raw, byte[] bytes) {
        if (host != null && denyHostMatches(host)) return true;
        for (Cidr c : denyCidrs) {
            if (c.contains(bytes) || c.contains(raw)) return true;
        }
        return false;
    }

    /** Whether the canonical name is a denylisted one: equal to an entry, or (for {@code *.suffix}) the suffix or under it. */
    private boolean denyHostMatches(String host) {
        for (String pattern : denyHosts) {
            if (pattern.startsWith("*.")) {
                String suffix = pattern.substring(2);
                if (host.equals(suffix) || host.endsWith(pattern.substring(1))) return true;
            } else if (pattern.equals(host)) {
                return true;
            }
        }
        return false;
    }

    private boolean hostAllowed(String host) {
        for (String pattern : hosts) {
            if (hostMatches(pattern, host)) return true;
        }
        return false;
    }

    /** Whether the canonical {@code host} is {@code pattern}, or (for {@code *.suffix}) a name under the suffix, not the suffix itself. */
    private static boolean hostMatches(String pattern, String host) {
        return pattern.startsWith("*.") ? host.endsWith(pattern.substring(1)) && host.length() > pattern.length() - 1
                : pattern.equals(host);
    }

    private static boolean reservedName(String host) {
        return host.equals("localhost") || host.equals("ip6-localhost") || host.equals("ip6-loopback")
                || host.endsWith(".localhost") || host.endsWith(".local") || host.endsWith(".localdomain")
                || host.endsWith(".internal") || host.endsWith(".home.arpa");
    }

    @Override
    public boolean equals(Object o) {
        return o instanceof DestinationPolicy p && p.permitAll == permitAll && p.cidrs.equals(cidrs) && p.hosts.equals(hosts)
                && p.denyCidrs.equals(denyCidrs) && p.denyHosts.equals(denyHosts) && p.connectPorts.equals(connectPorts)
                && p.connectUdpPorts.equals(connectUdpPorts) && p.connectIpLiterals == connectIpLiterals;
    }

    @Override
    public int hashCode() {
        return Objects.hash(permitAll, cidrs, hosts, denyCidrs, denyHosts, connectPorts, connectUdpPorts, connectIpLiterals);
    }

    @Override
    public String toString() {
        return (permitAll ? "DestinationPolicy[permit all" : "DestinationPolicy[deny internal, allow " + allowedCidrs()
                + " and hosts " + hosts)
                + (hasDenylist() ? ", deny " + deniedCidrs() + " and hosts " + denyHosts : "")
                + ", connect ports " + connectPorts() + ", udp ports " + connectUdpPorts()
                + (connectIpLiterals ? ", ip literals" : "") + "]";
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
    // Allowances: per-exchange CIDR blocks
    // ---------------------------------------------------------------------------------------

    /**
     * Extra address and CIDR blocks that one exchange may reach, returned by {@link
     * HttpFilters#destinationAllowance()}. Supplied by the embedding application's configuration
     * (such as a list it keeps for the caller), never parsed from a request.
     *
     * <p>An allowance can only open what {@link Builder#allow(String...)} could open, and never
     * opens:
     *
     * <ul>
     *   <li>instance metadata and link-local ranges ({@code 169.254.0.0/16}, {@code fe80::/10},
     *       {@code fd00:ec2::/32}, {@code 168.63.129.16/32}, and the other providers' addresses {@link
     *       DestinationPolicy} lists, with the IPv6 forms of the IPv4 ones);
     *   <li>loopback ({@code 127.0.0.0/8}, {@code ::1} and their IPv6 forms) and the unspecified
     *       ranges ({@code 0.0.0.0/8}, {@code ::});
     *   <li>the proxy's own listener, admin, stats and relay addresses;
     *   <li>anything on the policy's denylist ({@link Builder#deny}, {@link Builder#denyHost}).
     * </ul>
     *
     * <p>The embedded-IPv4 rule applies: an IPv4 block allows the IPv6 forms that embed its
     * addresses; an IPv6 block never allows an address that embeds an IPv4 one. Instances are
     * immutable and thread-safe.
     */
    public static final class Allowance {

        /** No extra destinations. */
        public static final Allowance NONE = new Allowance(List.of());

        private final List<Cidr> cidrs;

        private Allowance(List<Cidr> cidrs) {
            this.cidrs = List.copyOf(cidrs);
        }

        /**
         * Parses an allowance of addresses and CIDR blocks, in the same standard text form as
         * {@link Builder#allow(String...)}.
         *
         * @param cidrs addresses ({@code 10.1.2.3}) or CIDR blocks ({@code 10.0.0.0/8}, {@code
         *     fd00:1234::/32}); host names and IPv6 forms of IPv4 addresses are refused
         * @return the allowance, or {@link #NONE} when empty
         * @throws IllegalArgumentException if any entry is not an address or a CIDR block, or is an
         *     IPv6 form of an IPv4 address
         */
        public static Allowance of(String... cidrs) {
            Objects.requireNonNull(cidrs, "cidrs");
            return of(Arrays.asList(cidrs));
        }

        /**
         * Parses an allowance of addresses and CIDR blocks, as {@link #of(String...)}.
         *
         * @param cidrs addresses or CIDR blocks
         * @return the allowance, or {@link #NONE} when empty
         * @throws IllegalArgumentException if any entry is not an address or a CIDR block, or is an
         *     IPv6 form of an IPv4 address
         */
        public static Allowance of(Iterable<String> cidrs) {
            Objects.requireNonNull(cidrs, "cidrs");
            Set<Cidr> parsed = new LinkedHashSet<>();
            for (String c : cidrs) {
                parsed.add(Cidr.parse(Objects.requireNonNull(c, "cidr")));
            }
            return parsed.isEmpty() ? NONE : new Allowance(List.copyOf(parsed));
        }

        /** {@return whether this allowance adds no CIDR blocks} */
        public boolean isEmpty() {
            return cidrs.isEmpty();
        }

        /** {@return the address blocks as {@code address/length}, in the order given} */
        public List<String> cidrs() {
            List<String> out = new ArrayList<>(cidrs.size());
            for (Cidr c : cidrs) out.add(c.toString());
            return out;
        }

        /**
         * Combines this allowance with {@code other} (their union).
         *
         * @param other another allowance, or null
         * @return an allowance covering both
         */
        public Allowance plus(Allowance other) {
            if (other == null || other.isEmpty()) return this;
            if (isEmpty()) return other;
            Set<Cidr> merged = new LinkedHashSet<>(cidrs);
            merged.addAll(other.cidrs);
            return new Allowance(List.copyOf(merged));
        }

        boolean containsBytes(byte[] bytes) {
            for (Cidr c : cidrs) {
                if (c.contains(bytes)) return true;
            }
            return false;
        }

        @Override
        public boolean equals(Object o) {
            return o instanceof Allowance a && a.cidrs.equals(cidrs);
        }

        @Override
        public int hashCode() {
            return cidrs.hashCode();
        }

        @Override
        public String toString() {
            return "Allowance" + cidrs();
        }
    }

    // ---------------------------------------------------------------------------------------
    // Scopes: allowlists that narrow
    // ---------------------------------------------------------------------------------------

    /**
     * A list of upstreams that something may reach: host names, {@code *.suffix}es, addresses and
     * CIDR blocks, and ports, matched as this policy matches its allowances. Unlike a policy's
     * allowances, which let a connection through that would be denied, a scope only <em>narrows</em>:
     * it is judged in addition to the policy and can never allow what the policy denies. Used to
     * bind a credential to the upstreams it may reach ({@link CredentialBinding}).
     *
     * <p>An upstream is permitted when its port is in the port list (or the list is empty) and it
     * matches an entry: its name is a listed host, or under a listed {@code *.suffix} (not the
     * suffix itself), or its address is in a listed CIDR block (the IPv6 forms of an IPv4 address
     * by the address they embed). A scope with no hosts and no blocks restricts ports only.
     * Instances are immutable.
     */
    public static final class Scope {

        /** A scope that permits everything. */
        public static final Scope ANY = new Scope(List.of(), List.of(), new PortSet(true));

        private final List<String> hosts;
        private final List<Cidr> cidrs;
        private final PortSet ports;

        private Scope(List<String> hosts, List<Cidr> cidrs, PortSet ports) {
            this.hosts = List.copyOf(hosts);
            this.cidrs = List.copyOf(cidrs);
            this.ports = ports;
        }

        /**
         * Parses a scope.
         *
         * @param upstreams host names ({@code api.example.com}), suffixes ({@code *.cdn.example.com}:
         *     the names under it, not the suffix itself), addresses and CIDR blocks ({@code 203.0.113.0/24})
         * @param ports ports or ranges ({@code 443}, {@code 8000-8100}); none for any port
         * @return the scope
         * @throws IllegalArgumentException for an entry that is none of these
         */
        public static Scope of(List<String> upstreams, List<String> ports) {
            Objects.requireNonNull(upstreams, "upstreams");
            Objects.requireNonNull(ports, "ports");
            List<String> hosts = new ArrayList<>();
            List<Cidr> cidrs = new ArrayList<>();
            for (String raw : upstreams) {
                String entry = Objects.requireNonNull(raw, "upstream").strip();
                if (entry.isEmpty()) continue;
                if (entry.startsWith("[")) {
                    throw new IllegalArgumentException("write an IPv6 address without brackets (" + entry.replaceAll("[\\[\\]]", "")
                            + "), and its prefix length after it: " + entry);
                }
                if (isAddressOrCidr(entry)) {
                    Cidr c = Cidr.parse(entry);
                    if (!cidrs.contains(c)) cidrs.add(c);
                } else {
                    String h = Builder.canonicalHost(entry);
                    if (!hosts.contains(h)) hosts.add(h);
                }
            }
            PortSet set = new PortSet(false);
            boolean any = true;
            for (String p : ports) {
                String t = Objects.requireNonNull(p, "port").strip();
                if (t.isEmpty()) continue;
                set.add(t);
                any = false;
            }
            return hosts.isEmpty() && cidrs.isEmpty() && any ? ANY : new Scope(hosts, cidrs, any ? new PortSet(true) : set);
        }

        /** {@return whether this scope permits every upstream} */
        public boolean isAny() {
            return hosts.isEmpty() && cidrs.isEmpty() && ports.any;
        }

        /** {@return whether the scope lists host names or suffixes} */
        public boolean hasHosts() {
            return !hosts.isEmpty();
        }

        /** {@return whether the scope lists addresses or CIDR blocks} */
        public boolean hasAddresses() {
            return !cidrs.isEmpty();
        }

        /** {@return whether the scope limits ports} */
        public boolean hasPorts() {
            return !ports.any;
        }

        /** {@return the host names, suffixes and CIDR blocks, as parsed} */
        public List<String> upstreams() {
            List<String> all = new ArrayList<>(hosts);
            for (Cidr c : cidrs) all.add(c.toString());
            return all;
        }

        /** {@return the ports and port ranges, or {@code ["*"]} for any} */
        public List<String> ports() {
            return ports.describe();
        }

        /** {@return whether {@code port} is one the scope permits} */
        public boolean permitsPort(int port) {
            return ports.contains(port);
        }

        /**
         * Whether the host name side of the scope settles the question before an address is known:
         * true when the scope lists no upstreams at all, or {@code host} is a listed one.
         *
         * @param host the canonical name (lower case, no trailing dot), or null for an IP literal
         * @return whether the name is permitted without looking at an address
         */
        public boolean permitsName(String host) {
            if (hosts.isEmpty() && cidrs.isEmpty()) return true;
            if (host == null) return false;
            for (String pattern : hosts) {
                if (hostMatches(pattern, host)) return true;
            }
            return false;
        }

        /**
         * Whether an upstream is permitted: its port, and either its name or its address.
         *
         * @param host the canonical name it was reached by, or null for an IP literal or an unknown name
         * @param address the address connected to, or null while it is not known
         * @param port the port
         * @return whether the scope permits it; with no address, only the name side is judged
         */
        public boolean permits(String host, InetAddress address, int port) {
            if (!ports.contains(port)) return false;
            if (permitsName(host)) return true;
            if (address == null || cidrs.isEmpty()) return false;
            byte[] raw = address.getAddress();
            byte[] bytes = raw;
            if (raw.length == 16) {
                byte[] v4 = embeddedIpv4(raw);
                if (v4 != null) bytes = v4;
            }
            for (Cidr c : cidrs) {
                if (c.contains(bytes) || c.contains(raw)) return true;
            }
            return false;
        }

        @Override
        public boolean equals(Object o) {
            return o instanceof Scope s && s.hosts.equals(hosts) && s.cidrs.equals(cidrs) && s.ports.equals(ports);
        }

        @Override
        public int hashCode() {
            return Objects.hash(hosts, cidrs, ports);
        }

        @Override
        public String toString() {
            return "Scope" + upstreams() + " ports " + ports();
        }
    }

    // ---------------------------------------------------------------------------------------
    // Ports
    // ---------------------------------------------------------------------------------------

    /** The ports a kind of {@code CONNECT} may go to: 443 and what the operator adds, or any port. */
    private static final class PortSet {
        private boolean any;
        private final List<int[]> ranges = new ArrayList<>();

        PortSet() {
            ranges.add(new int[] {443, 443});
        }

        /** A set that is empty (so that a scope adds only what it is given), or permits every port. */
        PortSet(boolean any) {
            this.any = any;
        }

        PortSet copy() {
            PortSet c = new PortSet();
            c.any = any;
            c.ranges.clear();
            for (int[] r : ranges) c.ranges.add(r.clone());
            return c;
        }

        void add(int from, int to) {
            if (from < 1 || to > 65535 || from > to) {
                throw new IllegalArgumentException("not a port or a port range (1-65535): " + from + (from == to ? "" : "-" + to));
            }
            for (int[] r : ranges) {
                if (r[0] == from && r[1] == to) return;
            }
            ranges.add(new int[] {from, to});
        }

        void add(String spec) {
            String t = Objects.requireNonNull(spec, "port").strip();
            int dash = t.indexOf('-');
            try {
                if (dash < 0) {
                    int port = Integer.parseInt(t);
                    add(port, port);
                } else {
                    add(Integer.parseInt(t.substring(0, dash).strip()), Integer.parseInt(t.substring(dash + 1).strip()));
                }
            } catch (NumberFormatException e) {
                throw new IllegalArgumentException("not a port or a port range (8443 or 8000-8100): " + spec);
            }
        }

        boolean contains(int port) {
            if (any) return true;
            for (int[] r : ranges) {
                if (port >= r[0] && port <= r[1]) return true;
            }
            return false;
        }

        List<String> describe() {
            if (any) return List.of("*");
            List<String> out = new ArrayList<>(ranges.size());
            for (int[] r : ranges) out.add(r[0] == r[1] ? Integer.toString(r[0]) : r[0] + "-" + r[1]);
            return out;
        }

        @Override
        public boolean equals(Object o) {
            return o instanceof PortSet p && p.any == any && p.describe().equals(describe());
        }

        @Override
        public int hashCode() {
            return Objects.hash(any, describe());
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
        private final Set<Cidr> denyCidrs = new LinkedHashSet<>();
        private final Set<String> denyHosts = new LinkedHashSet<>();
        private PortSet connectPorts = new PortSet();
        private PortSet connectUdpPorts = new PortSet();
        private boolean connectIpLiterals;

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
         * Adds address blocks of the platform's own, which the proxy never connects to: not for a
         * name, nor for a literal, whatever else is allowed (an allowance, {@link
         * DestinationPolicy#permitAll()}, a configured upstream's implicit one). An IPv4 block also
         * covers the IPv6 forms of its addresses.
         *
         * @param cidrs addresses or CIDR blocks, in standard text form
         * @return this builder
         * @throws IllegalArgumentException if one is not an address or a block, or is an IPv6 form of an IPv4 address
         */
        public Builder deny(String... cidrs) {
            Objects.requireNonNull(cidrs, "cidrs");
            for (String c : cidrs) this.denyCidrs.add(Cidr.parse(Objects.requireNonNull(c, "cidr")));
            return this;
        }

        /**
         * Adds host names of the platform's own, which the proxy never connects to. A name is
         * matched after canonicalization (case-insensitive, no trailing dot), before it is
         * resolved. {@code api.example} is that name; {@code *.example} and {@code .example} are
         * <em>the suffix and every name under it</em> (unlike {@link #allowHost}, which a
         * wildcard does not extend to the domain itself: a deny that left the domain out would be
         * a trap).
         *
         * @param hosts host names; an internationalized name only as its A-label ({@code xn--...})
         * @return this builder
         * @throws IllegalArgumentException if one is empty, an IP literal (use {@link #deny}), not ASCII or not a host name
         */
        public Builder denyHost(String... hosts) {
            Objects.requireNonNull(hosts, "hosts");
            for (String h : hosts) {
                String t = Objects.requireNonNull(h, "host").strip();
                if (t.startsWith(".")) t = "*" + t;
                if (!t.chars().allMatch(c -> c < 128)) {
                    // IDNA2003 (what the JDK has, and the proxy applies to a name a client sends) and IDNA2008/UTS 46 (what
                    // browsers send) make different A-labels of the same name ("stra\u00dfe" is "strasse" or "xn--strae-oqa"):
                    // an entry that guessed would leave the other spelling open. The operator writes the A-label it means.
                    throw new IllegalArgumentException("not an ASCII host name: " + h + " (write an internationalized name as"
                            + " its A-label, xn--..., as the browsers' IDNA2008 gives it; the JDK's IDNA2003 reads some names differently)");
                }
                this.denyHosts.add(canonicalHost(t));
            }
            return this;
        }

        /**
         * Allows {@code CONNECT} to these ports besides 443.
         *
         * @param ports ports, 1 to 65535
         * @return this builder
         */
        public Builder connectPort(int... ports) {
            Objects.requireNonNull(ports, "ports");
            for (int p : ports) connectPorts.add(p, p);
            return this;
        }

        /**
         * Allows {@code CONNECT} to a port or a port range besides 443.
         *
         * @param spec {@code 8443} or {@code 8000-8100}
         * @return this builder
         */
        public Builder connectPorts(String spec) {
            connectPorts.add(spec);
            return this;
        }

        /**
         * Allows {@code CONNECT} to every port, or goes back to 443 and the ports added.
         *
         * @param any whether any port is allowed
         * @return this builder
         */
        public Builder connectAnyPort(boolean any) {
            connectPorts.any = any;
            return this;
        }

        /**
         * Allows CONNECT-UDP to these ports besides 443 (the port of HTTP/3).
         *
         * @param ports ports, 1 to 65535
         * @return this builder
         */
        public Builder connectUdpPort(int... ports) {
            Objects.requireNonNull(ports, "ports");
            for (int p : ports) connectUdpPorts.add(p, p);
            return this;
        }

        /**
         * Allows CONNECT-UDP to a port or a port range besides 443.
         *
         * @param spec {@code 3478} or {@code 10000-20000}
         * @return this builder
         */
        public Builder connectUdpPorts(String spec) {
            connectUdpPorts.add(spec);
            return this;
        }

        /**
         * Allows CONNECT-UDP to every port, or goes back to 443 and the ports added.
         *
         * @param any whether any port is allowed
         * @return this builder
         */
        public Builder connectUdpAnyPort(boolean any) {
            connectUdpPorts.any = any;
            return this;
        }

        /**
         * Allows {@code CONNECT} and CONNECT-UDP to an IP literal ({@code CONNECT 203.0.113.7:443}),
         * or, by default, only to one that an {@link #allow address allowance} covers. The
         * address is judged by the destination policy as always.
         *
         * @param allow whether any IP literal is accepted
         * @return this builder
         */
        public Builder connectIpLiterals(boolean allow) {
            this.connectIpLiterals = allow;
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

package org.microproxy;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;

/**
 * What a proxy credential is bound to: the client addresses it may be used from and the upstreams it
 * may reach. A {@link ProxyAuthenticator} publishes the bindings of its credentials ({@link
 * ProxyAuthenticator#credentials()}); the proxy enforces them after the client has authenticated,
 * on every request:
 *
 * <ul>
 *   <li><b>Source:</b> the client's address, as {@link FlowContext#getClientAddress()} has it (the
 *       address a PROXY protocol header or a trusted hop's {@code X-Forwarded-For} or {@code
 *       Forwarded} names, else the TCP peer), must be in one of the CIDR blocks. A request from
 *       another address is answered {@code 403}, counted in {@code destination.denied.credential_source}.
 *   <li><b>Upstream:</b> the destination must be in the {@linkplain DestinationPolicy.Scope upstream
 *       list}: hosts, {@code *.suffix}es, addresses and CIDR blocks, and ports. It is judged in
 *       addition to the {@link DestinationPolicy}, never instead of it: a binding can only
 *       narrow what the policy allows. A refusal is answered as the policy's are ({@code 403}; a name
 *       whose address was judged is answered as a name that did not resolve), counted in {@code
 *       destination.denied.credential_upstream}.
 * </ul>
 *
 * <p>Instances are immutable. {@link #NONE} binds nothing.
 */
public final class CredentialBinding {

    /** A credential bound to nothing: usable from any address, to any upstream the policy allows. */
    public static final CredentialBinding NONE = new CredentialBinding(DestinationPolicy.Scope.ANY, DestinationPolicy.Scope.ANY);

    private final DestinationPolicy.Scope sources;
    private final DestinationPolicy.Scope upstream;

    private CredentialBinding(DestinationPolicy.Scope sources, DestinationPolicy.Scope upstream) {
        this.sources = sources;
        this.upstream = upstream;
    }

    /** {@return a builder for a binding} */
    public static Builder builder() {
        return new Builder();
    }

    /** {@return whether the credential is bound to nothing} */
    public boolean isUnrestricted() {
        return sources.isAny() && upstream.isAny();
    }

    /** {@return whether the credential is limited to some client addresses} */
    public boolean hasSources() {
        return !sources.isAny();
    }

    /** {@return the source CIDR blocks, as parsed} */
    public List<String> sources() {
        return sources.isAny() ? List.of() : sources.upstreams();
    }

    /** {@return the upstreams the credential may reach} */
    public DestinationPolicy.Scope upstream() {
        return upstream;
    }

    /**
     * Whether the credential may be used from {@code client}.
     *
     * @param client the client's address; null or unresolved is never permitted when sources are listed
     * @return whether the address is permitted
     */
    public boolean permitsSource(InetSocketAddress client) {
        if (sources.isAny()) return true;
        InetAddress address = client == null ? null : client.getAddress();
        return address != null && sources.permits(null, address, 0);
    }

    @Override
    public boolean equals(Object o) {
        return o instanceof CredentialBinding b && b.sources.equals(sources) && b.upstream.equals(upstream);
    }

    @Override
    public int hashCode() {
        return Objects.hash(sources, upstream);
    }

    @Override
    public String toString() {
        return "CredentialBinding[source=" + sources() + ", upstream=" + upstream + "]";
    }

    /** Configures a {@link CredentialBinding}. */
    public static final class Builder {
        private final List<String> sources = new ArrayList<>();
        private final List<String> upstreams = new ArrayList<>();
        private final List<String> ports = new ArrayList<>();

        private Builder() {}

        /**
         * Limits the credential to client addresses.
         *
         * @param cidrs addresses or CIDR blocks ({@code 10.0.0.0/8}, {@code fd00::/8}), in standard text form
         * @return this builder
         * @throws IllegalArgumentException if one is not an address or a block
         */
        public Builder source(String... cidrs) {
            for (String c : Objects.requireNonNull(cidrs, "cidrs")) {
                String entry = Objects.requireNonNull(c, "cidr").strip();
                if (entry.isEmpty()) continue;
                if (entry.startsWith("[")) {
                    throw new IllegalArgumentException("write an IPv6 address without brackets: " + entry);
                }
                if (!DestinationPolicy.isAddressOrCidr(entry)) {
                    throw new IllegalArgumentException("not an address or CIDR block: " + c);
                }
                sources.add(entry);
            }
            return this;
        }

        /**
         * Limits the credential to upstreams.
         *
         * @param entries host names, {@code *.suffix}es (the names under it, not the suffix itself),
         *     addresses and CIDR blocks
         * @return this builder
         * @throws IllegalArgumentException if one is none of these
         */
        public Builder upstream(String... entries) {
            for (String e : Objects.requireNonNull(entries, "entries")) {
                if (e != null && !e.isBlank()) upstreams.add(e.strip());
            }
            return this;
        }

        /**
         * Limits the credential to upstream ports.
         *
         * @param specs ports or ranges ({@code 443}, {@code 8000-8100})
         * @return this builder
         * @throws IllegalArgumentException if one is not a port or a range
         */
        public Builder ports(String... specs) {
            for (String s : Objects.requireNonNull(specs, "specs")) {
                if (s != null && !s.isBlank()) ports.add(s.strip());
            }
            return this;
        }

        /** {@return the binding} */
        public CredentialBinding build() {
            DestinationPolicy.Scope from = sources.isEmpty() ? DestinationPolicy.Scope.ANY
                    : DestinationPolicy.Scope.of(sources, List.of());
            DestinationPolicy.Scope to = DestinationPolicy.Scope.of(upstreams, ports);
            if (from.isAny() && to.isAny()) return NONE;
            return new CredentialBinding(from, to);
        }
    }
}

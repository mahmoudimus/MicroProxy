package org.microproxy;

import java.util.List;

/** {@link TunnelAuthenticator#anyOf}: the first of its members that accepts the agent. */
final class AnyTunnelAuthenticator implements TunnelAuthenticator {

    private final List<TunnelAuthenticator> members;

    AnyTunnelAuthenticator(List<TunnelAuthenticator> members) {
        if (members.isEmpty()) throw new IllegalArgumentException("anyOf needs at least one authenticator");
        this.members = members;
    }

    /** {@return the authenticators, in the order they are asked} */
    List<TunnelAuthenticator> members() {
        return members;
    }

    @Override
    public TunnelPrincipal authenticate(TunnelHello hello) {
        TunnelPrincipal other = null;
        RuntimeException failure = null;
        for (TunnelAuthenticator member : members) {
            TunnelPrincipal principal;
            try {
                principal = member.authenticate(hello);
            } catch (RuntimeException e) {
                if (failure == null) failure = e;
                else if (e != failure) failure.addSuppressed(e);
                continue;
            }
            if (principal == null) continue;
            if (principal.backend().equals(hello.backend())) return principal;
            if (other == null) other = principal;
        }
        if (other != null) return other;
        if (failure != null) throw failure;
        return null;
    }

    /**
     * Whether every authenticator in {@code authenticator} (itself, or the members of an {@link
     * TunnelAuthenticator#anyOf}, at any depth) is a {@link CertificateTunnelAuthenticator}: an
     * agent without a certificate cannot be accepted.
     */
    static boolean certificatesOnly(TunnelAuthenticator authenticator) {
        if (authenticator instanceof AnyTunnelAuthenticator any) {
            return any.members.stream().allMatch(AnyTunnelAuthenticator::certificatesOnly);
        }
        return authenticator instanceof CertificateTunnelAuthenticator;
    }

    /** Whether {@code authenticator} is, or includes, a {@link CertificateTunnelAuthenticator}. */
    static boolean usesCertificates(TunnelAuthenticator authenticator) {
        if (authenticator instanceof AnyTunnelAuthenticator any) {
            return any.members.stream().anyMatch(AnyTunnelAuthenticator::usesCertificates);
        }
        return authenticator instanceof CertificateTunnelAuthenticator;
    }

    /**
     * The backends {@code authenticator} has tokens for: a {@link TunnelTokens}' backends, or
     * those of every {@link TunnelTokens} among the members of an {@link TunnelAuthenticator#anyOf},
     * at any depth; empty for other authenticators.
     */
    static java.util.Set<String> tokenBackends(TunnelAuthenticator authenticator) {
        if (authenticator instanceof TunnelTokens tokens) return tokens.backends();
        if (!(authenticator instanceof AnyTunnelAuthenticator any)) return java.util.Set.of();
        java.util.Set<String> out = new java.util.LinkedHashSet<>();
        for (TunnelAuthenticator member : any.members) out.addAll(tokenBackends(member));
        return out;
    }

    @Override
    public String toString() {
        return "anyOf" + members;
    }
}

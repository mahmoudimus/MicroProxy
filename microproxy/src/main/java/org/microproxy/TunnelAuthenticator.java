package org.microproxy;

/**
 * Decides whether an agent may open a tunnel to a relay ({@link RelayOptions.Builder#authenticator}),
 * and for which backend. {@link TunnelTokens} checks a bearer token per backend; an embedder can
 * check anything the {@link TunnelHello} carries instead: a client certificate in its TLS session,
 * the agent's address, a token looked up elsewhere.
 *
 * <p>The relay asks before it answers the upgrade, on the agent connection's own virtual thread,
 * so an authenticator may block, within the request head timeout. It refuses the upgrade with
 * {@code 401} when the authenticator returns null or throws (which it logs), and with {@code 403}
 * when the principal names another backend than {@link TunnelHello#backend()}: an agent serves
 * only the backend it asked for, and only if its credentials are for that backend. Each refusal
 * counts towards {@link RelayOptions#maxUpgradeAttemptsPerAddress()}.
 *
 * <p>Implementations must be thread-safe: agents connect concurrently.
 */
@FunctionalInterface
public interface TunnelAuthenticator {

    /**
     * Authenticates an agent's request to open a tunnel.
     *
     * @param hello the agent's request
     * @return who the agent is, whose {@link TunnelPrincipal#backend()} must be {@code
     *     hello.backend()}; or null to refuse
     */
    TunnelPrincipal authenticate(TunnelHello hello);
}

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
 *
 * <p>For agents of google/inverting-proxy ({@link RelayOptions.Builder#invertingProxy}) it is asked on
 * each of their calls, and only the agent that took a request may answer it: it must return the same
 * {@link TunnelPrincipal#agentId()} for an agent each time, though its token may have changed.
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

    /**
     * An authenticator that accepts an agent when any of {@code authenticators} does, such as a
     * bearer token ({@link TunnelTokens}) or a client certificate ({@link
     * CertificateTunnelAuthenticator}). It asks them in order:
     *
     * <ul>
     *   <li>the first principal for the backend the agent asks for ({@link TunnelHello#backend()})
     *       is the answer, and the authenticators after it are not asked;
     *   <li>otherwise the first principal for another backend is the answer, which the relay
     *       refuses with {@code 403};
     *   <li>otherwise, when one of them threw, the first exception is thrown (the relay logs it
     *       and refuses with {@code 401}), with the later ones suppressed;
     *   <li>otherwise null, a {@code 401}.
     * </ul>
     *
     * <p>An exception from one authenticator does not keep the others from accepting the agent.
     *
     * @param authenticators the authenticators, at least one
     * @return the combined authenticator
     * @throws IllegalArgumentException if none is given
     * @throws NullPointerException if the array or one of its elements is null
     */
    static TunnelAuthenticator anyOf(TunnelAuthenticator... authenticators) {
        return new AnyTunnelAuthenticator(java.util.List.of(authenticators));
    }
}

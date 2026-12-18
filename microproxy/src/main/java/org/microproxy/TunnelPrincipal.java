package org.microproxy;

import java.util.Objects;
import java.util.regex.Pattern;

/**
 * Who an agent is, as a {@link TunnelAuthenticator} established it: the backend its tunnel serves,
 * and an identity for the access logs, stats and the admin's list of agents.
 *
 * <p>A backend name is 1 to 63 characters of lower-case ASCII letters, digits, {@code -} and
 * {@code _}, starting with a letter or digit: it appears in host names ({@code
 * <backend>.relay.example.com}), in stat names ({@code reverse_tunnel.<backend>.cx_active}) and
 * in token files ({@code <backend>=<token>}), so it is kept to what all three accept unchanged.
 *
 * @param backend the backend the agent serves
 * @param agentId the agent's identity for logs and stats, never the credential itself: a token's
 *     place in its file, a certificate's subject, ...
 */
public record TunnelPrincipal(String backend, String agentId) {

    private static final Pattern BACKEND = Pattern.compile("[a-z0-9][a-z0-9_-]{0,62}");

    /**
     * Checks the components.
     *
     * @param backend the backend the agent serves
     * @param agentId the agent's identity, not blank and without control characters
     * @throws IllegalArgumentException if the backend is not a valid name or the identity is blank
     *     or has control characters
     * @throws NullPointerException if either is null
     */
    public TunnelPrincipal {
        checkBackend(backend, "backend");
        Objects.requireNonNull(agentId, "agentId");
        if (agentId.isBlank()) throw new IllegalArgumentException("blank agentId");
        if (agentId.chars().anyMatch(Character::isISOControl)) {
            throw new IllegalArgumentException("agentId has control characters");
        }
    }

    /**
     * Whether {@code name} is a valid backend name (see the class description).
     *
     * @param name the name, or null
     * @return whether it is a valid backend name
     */
    public static boolean isValidBackend(String name) {
        return name != null && BACKEND.matcher(name).matches();
    }

    /**
     * Checks a backend name.
     *
     * @param name the name
     * @param what what the name is, for the error message
     * @return {@code name}
     * @throws IllegalArgumentException if it is not a valid backend name
     * @throws NullPointerException if it is null
     */
    static String checkBackend(String name, String what) {
        Objects.requireNonNull(name, what);
        if (!isValidBackend(name)) {
            throw new IllegalArgumentException(what + " is not a valid backend name (1 to 63 of a-z, 0-9, '-' and '_',"
                    + " starting with a letter or digit): \"" + name + "\"");
        }
        return name;
    }

    /**
     * Checks a backend a filter or script asked for ({@link FlowContext#requestTunnelBackend}).
     * Unlike {@link #checkBackend}, the message leaves the name out: it may come from a request.
     *
     * @param name the name, not null
     * @throws IllegalArgumentException if it is not a valid backend name
     */
    static void checkRequestedBackend(String name) {
        if (!isValidBackend(name)) {
            throw new IllegalArgumentException("the backend asked for is not a valid backend name (1 to 63 of a-z,"
                    + " 0-9, '-' and '_', starting with a letter or digit)");
        }
    }
}

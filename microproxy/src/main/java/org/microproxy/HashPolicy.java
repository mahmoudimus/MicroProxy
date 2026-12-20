package org.microproxy;

import java.time.Duration;
import java.util.Locale;
import java.util.Objects;
import java.util.Optional;
import java.util.regex.Pattern;

/**
 * What a route hashes a request on, for a cluster that balances by hash ({@link
 * UpstreamCluster.LoadBalancing#RING_HASH}, {@link UpstreamCluster.LoadBalancing#MAGLEV}): a
 * header, a cookie, the client's address or a query parameter, as Envoy's route {@code
 * hash_policy}. A route's policies are tried in order; each one that finds its value adds it to
 * the request's hash, and once there is a hash a {@linkplain #terminal() terminal} one ends the
 * list, as in Envoy, whether or not it found a value itself. An empty cookie is none (the next
 * of its name is taken); an empty header or query parameter is a value. A request none of them
 * finds a value for goes to a member drawn at random.
 *
 * <p>Its text, as a route's {@code hash_policy:} token has it ({@link #parse}): {@code
 * header=<name>}, {@code cookie=<name>[;ttl_ms=<ms>][;path=<path>]}, {@code source_ip} or {@code
 * query_parameter=<name>}, each with {@code ;terminal} at the end when terminal.
 */
public final class HashPolicy {

    /** What a policy hashes on. */
    public enum Kind {
        /** A request header's values, all of them, sorted. */
        HEADER,
        /**
         * A cookie's value. With a time to live, a request without the cookie is given one: a new
         * random value, which it is hashed on and which its response sets.
         */
        COOKIE,
        /** The client's address, as the proxy takes it (its trusted proxies, the PROXY protocol). */
        SOURCE_IP,
        /** A query parameter's first value. */
        QUERY_PARAMETER
    }

    /** The longest time to live of a cookie a policy gives: what {@code Max-Age} can say, in whole seconds. */
    public static final Duration MAX_COOKIE_TTL = Duration.ofSeconds(Integer.MAX_VALUE);

    private static final Pattern TOKEN = Pattern.compile("[!#$%&'*+.^_`|~0-9A-Za-z-]+");

    private final Kind kind;
    private final String name;
    private final Duration ttl;
    private final String path;
    private final boolean terminal;

    private HashPolicy(Kind kind, String name, Duration ttl, String path, boolean terminal) {
        this.kind = kind;
        this.name = name;
        this.ttl = ttl;
        this.path = path;
        this.terminal = terminal;
    }

    /**
     * Hashes on the request header {@code name}: all its values, sorted, as Envoy does.
     *
     * @param name the header's name
     * @return the policy
     * @throws IllegalArgumentException if the name is not a header name
     */
    public static HashPolicy header(String name) {
        return new HashPolicy(Kind.HEADER, token(name, "a header"), null, null, false);
    }

    /**
     * Hashes on the cookie {@code name}'s value; a request without it is hashed on nothing.
     *
     * @param name the cookie's name
     * @return the policy
     * @throws IllegalArgumentException if the name is not a cookie name
     */
    public static HashPolicy cookie(String name) {
        return new HashPolicy(Kind.COOKIE, token(name, "a cookie"), null, null, false);
    }

    /**
     * Hashes on the cookie {@code name}'s value, giving a request without it a new one: 128 random
     * bits, which the request is hashed on and its response sets ({@code Set-Cookie} with {@code
     * Max-Age}, {@code Path} ({@code /} unless given), {@code HttpOnly}, and {@code Secure} over
     * TLS), unless the response sets a cookie of that name itself. A request whose cookie is empty
     * is given one too. A route has at most one such policy. Envoy
     * makes the value from the member's address instead, which would tell clients the members'
     * addresses and change with them.
     *
     * @param name the cookie's name
     * @param ttl how long the client keeps it, from 1 second to {@link #MAX_COOKIE_TTL}, in whole seconds
     * @param path its {@code Path}, or null for {@code /}
     * @return the policy
     * @throws IllegalArgumentException if the name is not a cookie name, the time is out of range
     *     or not whole seconds, or the path has a {@code ;}, white space or a control character
     */
    public static HashPolicy cookie(String name, Duration ttl, String path) {
        Objects.requireNonNull(ttl, "ttl");
        if (ttl.compareTo(Duration.ofSeconds(1)) < 0 || ttl.compareTo(MAX_COOKIE_TTL) > 0 || ttl.getNano() != 0) {
            throw new IllegalArgumentException("a cookie's time to live is 1 to " + MAX_COOKIE_TTL.toSeconds()
                    + " whole seconds: " + ttl);
        }
        if (path != null && (path.isEmpty() || path.chars().anyMatch(c -> c == ';' || c <= ' ' || c == 0x7F))) {
            throw new IllegalArgumentException("a cookie's path has no ';', white space or control character: \""
                    + path + "\"");
        }
        return new HashPolicy(Kind.COOKIE, token(name, "a cookie"), ttl, path, false);
    }

    /** {@return a policy that hashes on the client's address} */
    public static HashPolicy sourceIp() {
        return new HashPolicy(Kind.SOURCE_IP, null, null, null, false);
    }

    /**
     * Hashes on the query parameter {@code name}'s first value.
     *
     * @param name the parameter's name, as it is in the query (not decoded)
     * @return the policy
     * @throws IllegalArgumentException if the name is empty or has {@code &}, {@code =}, {@code #},
     *     {@code ;} or white space
     */
    public static HashPolicy queryParameter(String name) {
        Objects.requireNonNull(name, "name");
        if (name.isEmpty() || name.chars().anyMatch(c -> c == '&' || c == '=' || c == '#' || c == ';' || c <= ' ')) {
            throw new IllegalArgumentException("not a query parameter's name: \"" + name + "\"");
        }
        return new HashPolicy(Kind.QUERY_PARAMETER, name, null, null, false);
    }

    /** {@return this policy, ending the route's list once there is a hash (its value's or one before)} */
    public HashPolicy asTerminal() {
        return new HashPolicy(kind, name, ttl, path, true);
    }

    private static String token(String name, String what) {
        Objects.requireNonNull(name, "name");
        if (!TOKEN.matcher(name).matches()) throw new IllegalArgumentException("not " + what + " name: \"" + name + "\"");
        return name;
    }

    public Kind kind() {
        return kind;
    }

    /** {@return the header's, cookie's or parameter's name; empty for {@link Kind#SOURCE_IP}} */
    public Optional<String> name() {
        return Optional.ofNullable(name);
    }

    /** {@return how long a cookie this policy gives lives; empty if it gives none} */
    public Optional<Duration> cookieTtl() {
        return Optional.ofNullable(ttl);
    }

    /** {@return the {@code Path} of a cookie this policy gives, if given; empty for {@code /}} */
    public Optional<String> cookiePath() {
        return Optional.ofNullable(path);
    }

    /** {@return whether it ends the route's list once there is a hash} */
    public boolean terminal() {
        return terminal;
    }

    /**
     * A policy from its text ({@link HashPolicy}), as a route's {@code hash_policy:} token has it
     * after the colon.
     *
     * @param text the text
     * @return the policy
     * @throws IllegalArgumentException if the text is not a policy's
     */
    public static HashPolicy parse(String text) {
        String[] parts = text.strip().split(";", -1);
        boolean terminal = parts.length > 1 && parts[parts.length - 1].equals("terminal");
        int count = terminal ? parts.length - 1 : parts.length;
        String head = parts[0];
        int eq = head.indexOf('=');
        String kind = (eq < 0 ? head : head.substring(0, eq)).toLowerCase(Locale.ROOT);
        String value = eq < 0 ? null : head.substring(eq + 1);
        Long ttlMillis = null;
        String path = null;
        for (int i = 1; i < count; i++) {
            String option = parts[i];
            if (kind.equals("cookie") && option.startsWith("ttl_ms=") && ttlMillis == null) {
                String ms = option.substring("ttl_ms=".length());
                if (!ms.matches("[0-9]{1,13}")) throw new IllegalArgumentException("invalid ttl_ms: \"" + ms + "\"");
                ttlMillis = Long.parseLong(ms);
            } else if (kind.equals("cookie") && option.startsWith("path=") && path == null) {
                path = option.substring("path=".length());
            } else {
                throw new IllegalArgumentException("\"" + option + "\" is not an option of the hash policy \"" + text
                        + "\" (expected ttl_ms=<ms> or path=<path> for a cookie, and terminal last)");
            }
        }
        HashPolicy policy = switch (kind) {
            case "header" -> header(named(value, text));
            case "cookie" -> {
                if (path != null && ttlMillis == null) {
                    throw new IllegalArgumentException("a cookie's path is for one the policy gives: it needs ttl_ms");
                }
                yield ttlMillis == null ? cookie(named(value, text))
                        : cookie(named(value, text), Duration.ofMillis(ttlMillis), path);
            }
            case "source_ip" -> {
                if (value != null) throw new IllegalArgumentException("source_ip has no name: \"" + text + "\"");
                yield sourceIp();
            }
            case "query_parameter" -> queryParameter(named(value, text));
            default -> throw new IllegalArgumentException("not a hash policy: \"" + text
                    + "\" (expected header=<name>, cookie=<name>, source_ip or query_parameter=<name>)");
        };
        return terminal ? policy.asTerminal() : policy;
    }

    private static String named(String value, String text) {
        if (value == null || value.isEmpty()) throw new IllegalArgumentException("the hash policy \"" + text + "\" has no name");
        return value;
    }

    /** {@return the policy's text, which {@link #parse} reads back} */
    @Override
    public String toString() {
        StringBuilder sb = new StringBuilder(kind.name().toLowerCase(Locale.ROOT));
        if (name != null) sb.append('=').append(name);
        if (ttl != null) sb.append(";ttl_ms=").append(ttl.toMillis());
        if (path != null) sb.append(";path=").append(path);
        if (terminal) sb.append(";terminal");
        return sb.toString();
    }

    @Override
    public boolean equals(Object o) {
        return o instanceof HashPolicy p && kind == p.kind && Objects.equals(name, p.name) && Objects.equals(ttl, p.ttl)
                && Objects.equals(path, p.path) && terminal == p.terminal;
    }

    @Override
    public int hashCode() {
        return Objects.hash(kind, name, ttl, path, terminal);
    }
}

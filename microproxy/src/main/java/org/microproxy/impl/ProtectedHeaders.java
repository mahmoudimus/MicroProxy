package org.microproxy.impl;

import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Locale;
import java.util.TreeSet;
import java.util.stream.Stream;

/**
 * The header fields that a {@code Connection} token cannot remove from a message the proxy
 * forwards, in either direction (RFC 9110 section 7.6.1 lets an intermediary remove the fields a
 * {@code Connection} field lists; a client that may name any field there could otherwise strip
 * what a hop in front of the proxy added, or hide from the proxy what it goes by itself).
 *
 * <p>A token that names a protected field is ignored: the field stays, and the message goes on.
 * What filters add needs no protection: tokens act as a message arrives ({@link
 * ProxyUtils#applyConnectionTokens}).
 *
 * <p>Two lists are protected without any configuration. {@link #ALWAYS} is what the proxy itself
 * reads, and what a message cannot do without. {@link #HOPS} is what hops in front of a proxy
 * commonly say about its client: an operator may leave names of these out, and add others ({@link
 * org.microproxy.HttpProxyServerBootstrap#plusProtectedHeaders}).
 *
 * <p>Fields that are neither: those that only their sender loses by, as a server that names its own
 * {@code Location}, {@code WWW-Authenticate}, {@code ETag} or {@code Last-Modified} (a client that
 * gets none of these does less, never more), and a client's {@code Range} or {@code If-None-Match},
 * which the server then does not get either.
 */
final class ProtectedHeaders {

    /** The fields always protected, in lower case. */
    static final List<String> ALWAYS = List.of(
            // what the proxy adds itself: its Via, the Date of a response it answers
            "via", "date",
            // credentials and state
            "authorization", "proxy-authorization", "cookie",
            // where the message goes and how it is framed; Expect, or the two ends wait for each other
            "host", "content-length", "transfer-encoding", "expect",
            // what the body is: without it nobody reads the body as it was meant
            "content-type", "content-encoding", "content-range",
            // who may keep a response, for how long and for whom, and who wants none that was kept
            "cache-control", "pragma", "expires", "age", "vary", "set-cookie");

    /**
     * The fields in which a hop in front of a server names its client's certificate (RFC 9440, and
     * before it), in lower case; {@code *} ends a prefix.
     */
    static final List<String> CLIENT_CERTIFICATE = List.of("client-cert", "client-cert-chain", "x-forwarded-client-cert",
            "x-client-cert*", "x-arr-clientcert", "ssl-client-*", "x-ssl-*");

    /** The fields protected unless an operator says otherwise, in lower case; {@code *} ends a prefix. */
    static final List<String> HOPS = Stream.concat(CLIENT_CERTIFICATE.stream(), Stream.of(
            // the client's address and what it asked for
            "forwarded", "x-forwarded-*", "x-original-forwarded-for", "x-real-ip", "x-client-ip", "x-cluster-client-ip",
            "true-client-ip", "fastly-client-ip", "x-envoy-*", "x-azure-*", "cf-*",
            // (its certificate: CLIENT_CERTIFICATE, above)
            // the user a hop has logged in
            "x-amzn-*", "x-goog-*", "x-ms-client-principal*", "x-ms-token-*", "x-auth-request-*", "remote-user", "remote-groups",
            "remote-name", "remote-email", "x-remote-*",
            // a trace, and the ids that tie logs together
            "x-request-id", "x-correlation-id", "traceparent", "tracestate", "baggage", "b3", "x-b3-*",
            "x-cloud-trace-context")).toList();

    /** Field names and prefixes, in any case. */
    private static final class Names {
        private final TreeSet<String> names = new TreeSet<>(String.CASE_INSENSITIVE_ORDER);
        private final List<String> prefixes = new ArrayList<>();

        void add(String name) {
            String n = name.toLowerCase(Locale.ROOT);
            if (n.endsWith("*")) prefixes.add(n.substring(0, n.length() - 1));
            else names.add(n);
        }

        boolean contains(String name) {
            if (names.contains(name)) return true;
            for (String prefix : prefixes) {
                if (name.regionMatches(true, 0, prefix, 0, prefix.length())) return true;
            }
            return false;
        }
    }

    /** Whether {@code name} is one of {@link #CLIENT_CERTIFICATE}, in any case, {@code _} read as {@code -} as servers do. */
    static boolean namesClientCertificate(String name) {
        // (Few names start so: the usual ones cost one look.)
        if (name.isEmpty() || "cCxXsS".indexOf(name.charAt(0)) < 0) return false;
        String n = name.replace('_', '-').toLowerCase(Locale.ROOT);
        for (String field : CLIENT_CERTIFICATE) {
            if (field.endsWith("*") ? n.startsWith(field.substring(0, field.length() - 1)) : n.equals(field)) return true;
        }
        return false;
    }

    /** The defaults alone. */
    static final ProtectedHeaders DEFAULT = new ProtectedHeaders(List.of());

    private final Names always = new Names();
    private final Names hops = new Names();
    private final Names leftOut = new Names();
    private final TreeSet<String> shown = new TreeSet<>();

    /** The defaults and {@code changes}, as {@link #check} takes them. */
    ProtectedHeaders(Collection<String> changes) {
        ALWAYS.forEach(always::add);
        HOPS.forEach(hops::add);
        shown.addAll(ALWAYS);
        shown.addAll(HOPS);
        for (String change : changes) {
            String c = change.strip().toLowerCase(Locale.ROOT);
            if (!c.startsWith("-")) {
                always.add(c);
                shown.add(c);
            } else {
                leftOut.add(c.substring(1));
                if (!shown.remove(c.substring(1))) shown.add(c);
            }
        }
    }

    /**
     * Checks a change of the lists: a field's name to protect, or, after a {@code -}, one of {@link
     * #HOPS} not to; a {@code *} at the end stands for whatever follows.
     *
     * @throws IllegalArgumentException if it is none, or leaves out a field that is always protected
     */
    static void check(String change) {
        String name = change.startsWith("-") ? change.substring(1) : change;
        int star = name.indexOf('*');
        if (name.isEmpty() || star == 0 || star > 0 && star < name.length() - 1
                || !name.chars().allMatch(c -> c > ' ' && c < 127 && "\"(),/:;<=>?@[\\]{}".indexOf(c) < 0)) {
            throw new IllegalArgumentException("not a header name: " + change);
        }
        if (!change.startsWith("-")) return;
        String prefix = star < 0 ? null : name.substring(0, star).toLowerCase(Locale.ROOT);
        for (String a : ALWAYS) {
            if (prefix == null ? a.equalsIgnoreCase(name) : a.startsWith(prefix)) {
                throw new IllegalArgumentException("the header " + a + " is always protected: " + change);
            }
        }
    }

    /** Whether {@code name} (any case) is protected. */
    boolean contains(String name) {
        return always.contains(name) || hops.contains(name) && !leftOut.contains(name);
    }

    /** {@return the protected names, lower case, sorted: a prefix with its {@code *}, one left out of a prefix with a {@code -}} */
    List<String> names() {
        return new ArrayList<>(shown);
    }
}

package org.microproxy.impl;

import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Locale;
import java.util.TreeSet;

/**
 * The header fields that a {@code Connection} token cannot remove from a message the proxy
 * forwards, in either direction (RFC 9110 section 7.6.1 lets an intermediary remove the fields a
 * {@code Connection} field lists; a client that may name any field there could otherwise strip
 * what a hop in front of the proxy added, or what the proxy adds itself).
 *
 * <p>A token that names a protected field is ignored: the field stays, and the message goes on.
 * The defaults are the fields that say who the client is, what it is allowed to do, where the
 * message goes and how it is framed, plus what the proxy adds itself; an operator adds more
 * ({@link org.microproxy.HttpProxyServerBootstrap#plusProtectedHeaders}) but cannot remove any.
 */
final class ProtectedHeaders {

    /** The fields protected without any configuration, in lower case. */
    static final List<String> DEFAULTS = List.of(
            // who the client is, as a hop in front of the proxy says it
            "forwarded", "x-forwarded-for", "x-forwarded-host", "x-forwarded-proto", "x-forwarded-port", "x-real-ip",
            // what the proxy adds itself: its Via, the Date of a response it answers, a tracer's ids
            "via", "date", "x-request-id", "traceparent", "tracestate",
            // credentials and state
            "authorization", "proxy-authorization", "cookie",
            // where the message goes and how it is framed
            "host", "content-length", "transfer-encoding");

    /** The defaults alone. */
    static final ProtectedHeaders DEFAULT = new ProtectedHeaders(List.of());

    private final TreeSet<String> names = new TreeSet<>(String.CASE_INSENSITIVE_ORDER);

    /** The defaults and {@code extra}, which are field names (any case). */
    ProtectedHeaders(Collection<String> extra) {
        names.addAll(DEFAULTS);
        for (String name : extra) names.add(name.strip().toLowerCase(Locale.ROOT));
    }

    /** Whether {@code name} (any case) is protected. */
    boolean contains(String name) {
        return names.contains(name);
    }

    /** {@return the protected names, lower case, sorted} */
    List<String> names() {
        return new ArrayList<>(names);
    }
}

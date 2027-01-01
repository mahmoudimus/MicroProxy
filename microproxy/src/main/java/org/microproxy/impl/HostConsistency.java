package org.microproxy.impl;

import java.net.IDN;
import java.util.Locale;
import java.util.function.LongSupplier;

/**
 * Host and SNI consistency for the upstream a request is routed to. The upstream always comes
 * from the route (the {@code CONNECT} target, the SNI of a transparent connection, the reverse
 * proxy's upstream, the relay's backend), never from the client's {@code Host} or {@code
 * :authority}. Where a request names an authority other than the one its connection reaches, it
 * is a mismatch: this class decides whether an authority names the session's server, counts
 * mismatches ({@code host.mismatch.<where>}) and logs them, at most {@link #LINES_PER_SECOND} lines
 * a second as the destination policy's denials are.
 */
final class HostConsistency {

    /** How many mismatches are logged in one second; the rest are counted, and said to be suppressed. */
    static final int LINES_PER_SECOND = DecisionLog.LINES_PER_SECOND;

    /** Where a mismatch was found: the {@code <where>} of {@code host.mismatch.<where>}. */
    enum Where {
        /** A request in an intercepted {@code CONNECT} session for an authority other than the {@code CONNECT} target (421). */
        MITM("mitm"),
        /** The same inside a connection routed by its SNI (transparent TLS), whose request names another host (421). */
        TRANSPARENT_TLS("transparent_tls"),
        /** The same inside an intercepted flow of the transparent QUIC listener (421). */
        TRANSPARENT_QUIC("transparent_quic"),
        /** A request for another name than the one that its connection is a {@link org.microproxy.Group}'s by (421, or 400 if it has no valid one). */
        GROUP("group");

        private final String code;

        Where(String code) {
            this.code = code;
        }

        String code() {
            return code;
        }
    }

    private final ProtocolStats.HostStats stats;
    private final DecisionLog log;

    HostConsistency(ProtocolStats.HostStats stats) {
        this(stats, new DecisionLog());
    }

    HostConsistency(ProtocolStats.HostStats stats, LongSupplier clock, int linesPerSecond) {
        this(stats, new DecisionLog(clock, linesPerSecond));
    }

    HostConsistency(ProtocolStats.HostStats stats, DecisionLog log) {
        this.stats = stats;
        this.log = log;
    }

    /** {@return how many mismatches were written to the log, and how many the rate limit suppressed (for tests)} */
    long[] logLines() {
        return log.logLines(DecisionLog.Kind.HOST);
    }

    /**
     * Counts and logs a mismatch.
     *
     * @param where where it was found
     * @param sent the authority the request named, as the client sent it
     * @param reaches the authority the connection reaches
     * @param action what was done about it ({@code "421"})
     */
    void mismatch(Where where, String sent, String reaches, String action) {
        stats.mismatch(where);
        log.denied(DecisionLog.Kind.HOST, where.code(), DestinationGuard.printable(sent), null,
                "reaches", DestinationGuard.printable(reaches), "action", action);
    }

    /**
     * Whether {@code authority} (a {@code Host} or {@code :authority} value) names the server a
     * session reaches: its host is the target's (compared as a name: case, one trailing dot and
     * IDNA do not matter), and its port, if it names one, is the target's.
     *
     * @param authority what the request named
     * @param target the {@code host:port} the session reaches
     * @param anyPort whether the port is not compared: the session's port is the proxy's (a
     *     transparent listener's), not the one the client was going to
     * @param alternateName another host name the session is for, or null: the SNI of a client that
     *     {@code CONNECT}ed to an IP address, which the server's TLS is set up as
     * @return whether the request names the session's server; false for an authority that is not valid
     */
    static boolean agrees(String authority, HostAndPort target, boolean anyPort, String alternateName) {
        String stripped = authority.strip();
        if (exactly(stripped, target)) return true;
        HostAndPort given;
        try {
            // (A port the authority leaves out is the target's: clients that do are not wrong about the host.)
            given = HostAndPort.parse(stripped, target.port());
        } catch (IllegalArgumentException e) {
            return false;
        }
        String host = canonical(given.host());
        if (host == null) return false;
        if (!anyPort && given.port() != target.port()) return false;
        if (host.equals(canonical(target.host()))) return true;
        return alternateName != null && host.equals(canonical(alternateName));
    }

    /**
     * The common case, without parsing: {@code authority} is the target's host in ASCII (any
     * case), alone or with the target's port. Anything else (a trailing dot, a name that is not
     * ASCII, an IPv6 literal, another port) is for {@link #agrees} to judge.
     */
    private static boolean exactly(String authority, HostAndPort target) {
        String host = target.host();
        int n = host.length();
        int length = authority.length();
        if (length < n || host.indexOf(':') >= 0) return false;
        for (int i = 0; i < n; i++) {
            char a = authority.charAt(i);
            char b = host.charAt(i);
            if (a >= 0x80 || b >= 0x80) return false;
            if (a != b && lower(a) != lower(b)) return false;
        }
        if (length == n) return true;
        if (authority.charAt(n) != ':' || length == n + 1) return false;
        int port = 0;
        for (int i = n + 1; i < length; i++) {
            char c = authority.charAt(i);
            if (c < '0' || c > '9' || (port = port * 10 + (c - '0')) > 65535) return false;
        }
        return port == target.port();
    }

    private static char lower(char c) {
        return c >= 'A' && c <= 'Z' ? (char) (c + 32) : c;
    }

    /** {@code host} in lower-case ASCII (IDNA) without one trailing dot; null if it is not a valid name. */
    static String canonical(String host) {
        if (host == null) return null;
        String h = host;
        if (h.endsWith(".")) h = h.substring(0, h.length() - 1);
        if (h.isEmpty()) return null;
        try {
            return IDN.toASCII(h, IDN.ALLOW_UNASSIGNED).toLowerCase(Locale.ROOT);
        } catch (IllegalArgumentException e) {
            return null;
        }
    }
}

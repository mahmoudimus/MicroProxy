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

    private static final System.Logger LOG = System.getLogger(HostConsistency.class.getName());

    /** How many mismatches are logged in one second; the rest are counted, and said to be suppressed. */
    static final int LINES_PER_SECOND = DestinationGuard.DENIAL_LINES_PER_SECOND;

    /** Where a mismatch was found: the {@code <where>} of {@code host.mismatch.<where>}. */
    enum Where {
        /** A request in an intercepted {@code CONNECT} session for an authority other than the {@code CONNECT} target (421). */
        MITM("mitm"),
        /** The same inside a connection routed by its SNI (transparent TLS), whose request names another host (421). */
        TRANSPARENT_TLS("transparent_tls"),
        /** The same inside an intercepted flow of the transparent QUIC listener (421). */
        TRANSPARENT_QUIC("transparent_quic");

        private final String code;

        Where(String code) {
            this.code = code;
        }

        String code() {
            return code;
        }
    }

    private final ProtocolStats.HostStats stats;
    private final LongSupplier clock;
    private final int linesPerSecond;
    private final Object lock = new Object();
    private long windowStart;
    private boolean windowStarted;
    private int windowLines;
    private long windowSuppressed;
    private final java.util.concurrent.atomic.AtomicLong linesLogged = new java.util.concurrent.atomic.AtomicLong();
    private final java.util.concurrent.atomic.AtomicLong linesSuppressed = new java.util.concurrent.atomic.AtomicLong();

    HostConsistency(ProtocolStats.HostStats stats) {
        this(stats, System::nanoTime, LINES_PER_SECOND);
    }

    HostConsistency(ProtocolStats.HostStats stats, LongSupplier clock, int linesPerSecond) {
        this.stats = stats;
        this.clock = clock;
        this.linesPerSecond = linesPerSecond;
    }

    /** {@return how many mismatches were written to the log, and how many the rate limit suppressed (for tests)} */
    long[] logLines() {
        return new long[] {linesLogged.get(), linesSuppressed.get()};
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
        String line = null;
        String summary = null;
        long now = clock.getAsLong();
        synchronized (lock) {
            if (now - windowStart >= 1_000_000_000L || !windowStarted) {
                windowStarted = true;
                if (windowSuppressed > 0) {
                    summary = windowSuppressed + " host mismatch(es) not logged in the last second (see the"
                            + " host.mismatch stats)";
                }
                windowStart = now;
                windowLines = 0;
                windowSuppressed = 0;
            }
            if (windowLines < linesPerSecond) {
                windowLines++;
                linesLogged.incrementAndGet();
                line = "host mismatch (" + where.code() + "): the request names " + DestinationGuard.printable(sent)
                        + " on a connection that reaches " + DestinationGuard.printable(reaches) + " (" + action + ")";
            } else {
                windowSuppressed++;
                linesSuppressed.incrementAndGet();
            }
        }
        // (The rate limit counts what it would write, whether or not INFO is on.)
        if (!LOG.isLoggable(System.Logger.Level.INFO)) return;
        if (summary != null) LOG.log(System.Logger.Level.INFO, summary);
        if (line != null) LOG.log(System.Logger.Level.INFO, line);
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

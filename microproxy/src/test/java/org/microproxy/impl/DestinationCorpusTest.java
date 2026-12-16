package org.microproxy.impl;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.io.InputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.Test;
import org.microproxy.DestinationPolicy;
import org.microproxy.DestinationPolicy.Reason;
import org.microproxy.HostResolver;
import org.microproxy.stats.StatsRegistry;

/**
 * The bypass regression corpus ({@code destination-corpus.txt}): every spelling of a destination that
 * must never be connected to, and some that must. A refused spelling is refused before the resolver
 * is asked or, for a name, by the address it resolves to; it never gets as far as a connection.
 */
class DestinationCorpusTest {

    /** One line of the corpus. */
    record Entry(boolean deny, String reason, String spelling, String answer, int line) {
        @Override
        public String toString() {
            return "line " + line + ": " + (deny ? "deny " + reason : "allow") + " " + spelling.replace("\u0000", "\\u0000");
        }
    }

    static List<Entry> corpus() throws IOException {
        List<Entry> entries = new ArrayList<>();
        try (InputStream in = DestinationCorpusTest.class.getResourceAsStream("/destination-corpus.txt")) {
            String[] lines = new String(in.readAllBytes(), StandardCharsets.UTF_8).split("\n");
            for (int i = 0; i < lines.length; i++) {
                String line = lines[i].strip();
                if (line.isEmpty() || line.startsWith("#")) continue;
                String[] t = line.split("\\s+");
                boolean deny = t[0].equals("deny");
                assertTrue(deny || t[0].equals("allow"), "line " + (i + 1));
                int at = deny ? 3 : 2;
                String answer = t.length > at && t[at].startsWith("@") ? t[at].substring(1) : null;
                entries.add(new Entry(deny, deny ? t[1] : null, unescape(t[deny ? 2 : 1]), answer, i + 1));
            }
        }
        return entries;
    }

    private static String unescape(String s) {
        StringBuilder b = new StringBuilder();
        for (int i = 0; i < s.length(); i++) {
            if (s.startsWith("\\u", i) && i + 6 <= s.length()) {
                b.append((char) Integer.parseInt(s.substring(i + 2, i + 6), 16));
                i += 5;
            } else {
                b.append(s.charAt(i));
            }
        }
        return b.toString();
    }

    /** A resolver as the JDK is for literals (no lookup), and a name resolves to what the entry says. */
    private static final class Recording implements HostResolver {
        final AtomicInteger calls = new AtomicInteger();
        final String answer;

        Recording(String answer) {
            this.answer = answer;
        }

        @Override
        public InetSocketAddress resolve(String host, int port) throws java.net.UnknownHostException {
            calls.incrementAndGet();
            InetAddress literal = DestinationPolicy.parseLiteral(host);
            return new InetSocketAddress(literal != null ? literal : InetAddress.getByName(answer == null ? "8.8.8.8" : answer), port);
        }
    }

    static DestinationGuard guard(DestinationPolicy policy) {
        return new DestinationGuard(policy, new ProtocolStats.DestinationStats(StatsRegistry.NOOP),
                new DecisionLog(System::nanoTime, DecisionLog.LINES_PER_SECOND, (d, t) -> {}));
    }

    @Test
    void theCorpusIsNotEmpty() throws IOException {
        List<Entry> entries = corpus();
        assertTrue(entries.stream().filter(Entry::deny).count() > 200, "denied spellings: " + entries.size());
        assertTrue(entries.stream().filter(e -> !e.deny()).count() > 15);
    }

    @Test
    void everyDeniedSpellingIsRefusedAndNoneIsConnectedTo() throws Exception {
        DestinationGuard guard = guard(DestinationPolicy.denyInternal());
        for (Entry e : corpus()) {
            Recording resolver = new Recording(e.answer());
            HostResolver guarded = guard.around(resolver);
            if (!e.deny()) {
                InetSocketAddress remote = guarded.resolve(e.spelling(), 80);
                assertEquals(1, resolver.calls.get(), e.toString());
                assertTrue(remote.getAddress() != null, e.toString());
                assertTrue(DestinationPolicy.denyInternal().check(remote.getAddress()).allowed(), e.toString());
                continue;
            }
            DestinationDeniedException denied = assertThrows(DestinationDeniedException.class,
                    () -> guarded.resolve(e.spelling(), 80), e.toString());
            if (!e.reason().equals("any")) {
                assertEquals(e.reason(), denied.verdict().reason().code(), e + " was refused for " + denied.verdict());
            }
            assertFalse(denied.verdict().allowed(), e.toString());
            // The checks that decide before a lookup never reach the resolver: a literal or reserved name sent
            // to a resolver is a lookup that could be answered differently from the check.
            if (e.answer() == null) assertEquals(0, resolver.calls.get(), e.toString());
        }
    }

    @Test
    void everyDeniedSpellingIsRefusedBeforeAChainedProxyGetsIt() throws Exception {
        DestinationGuard guard = guard(DestinationPolicy.denyInternal());
        for (Entry e : corpus()) {
            // (A name that only resolves to an internal address is not seen without resolving it.)
            if (!e.deny() || e.answer() != null) continue;
            assertThrows(DestinationDeniedException.class, () -> guard.checkDestination(
                    e.spelling().indexOf(':') >= 0 && !e.spelling().startsWith("[") ? "[" + e.spelling() + "]:80"
                            : e.spelling() + ":80", true), e.toString());
        }
        for (Entry e : corpus()) {
            if (e.deny() || e.spelling().indexOf(':') >= 0) continue;
            guard.checkDestination(e.spelling() + ":80", true);
        }
    }

    @Test
    void anOperatorAllowanceStillRefusesWhatIsNotAnAddress() throws Exception {
        DestinationGuard guard = guard(DestinationPolicy.builder().allow("127.0.0.0/8", "10.0.0.0/8", "169.254.0.0/16")
                .allowHost("localhost").build());
        for (Entry e : corpus()) {
            if (!e.deny()) continue;
            boolean malformed = e.reason().equals("malformed_host") || e.reason().equals("userinfo")
                    || e.reason().equals("non_canonical_address") || e.reason().equals("any");
            if (!malformed) continue;
            Recording resolver = new Recording(e.answer());
            assertThrows(DestinationDeniedException.class, () -> guard.around(resolver).resolve(e.spelling(), 80), e.toString());
        }
        // ... and lets the allowed range through in whatever IPv4 or IPv6 form it is written plainly
        HostResolver guarded = guard.around(new Recording(null));
        assertEquals("127.0.0.1", guarded.resolve("127.0.0.1", 80).getAddress().getHostAddress());
        assertEquals("10.1.2.3", guarded.resolve("::ffff:10.1.2.3", 80).getAddress().getHostAddress());
        // a name that is allowed by name is judged by what it resolves to: allowed by the CIDR here
        assertEquals("8.8.8.8", guarded.resolve("localhost", 80).getAddress().getHostAddress());
        // (the ambiguous spellings are refused even though their range is allowed)
        assertThrows(DestinationDeniedException.class, () -> guarded.resolve("0x7f.1", 80));
        assertThrows(DestinationDeniedException.class, () -> guarded.resolve("2130706433", 80));
        assertThrows(DestinationDeniedException.class, () -> guarded.resolve("172.16.0.1", 80));
        assertEquals(Reason.PRIVATE_NETWORK, assertThrows(DestinationDeniedException.class,
                () -> guarded.resolve("192.168.0.1", 80)).verdict().reason());
    }
}

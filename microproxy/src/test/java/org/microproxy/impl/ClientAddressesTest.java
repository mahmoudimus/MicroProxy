package org.microproxy.impl;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;

/**
 * The client address a trusted hop's {@code X-Forwarded-For} or {@code Forwarded} gives: the
 * right-most untrusted address, never a value from an untrusted peer or from left of it.
 */
class ClientAddressesTest {

    private static final ProxyProtocol.TrustedSources TRUSTED =
            ProxyProtocol.TrustedSources.parse(List.of("10.0.0.0/8", "192.0.2.0/24", "2001:db8:aaaa::/48"));

    private static InetSocketAddress at(String ip, int port) throws Exception {
        return new InetSocketAddress(InetAddress.getByName(ip), port);
    }

    private static String derive(String peer, List<String> xff, List<String> forwarded) throws Exception {
        return derive(peer, ClientAddresses.Header.X_FORWARDED_FOR, xff, forwarded);
    }

    private static String derive(String peer, ClientAddresses.Header header, List<String> xff, List<String> forwarded) throws Exception {
        InetSocketAddress p = at(peer, 40000);
        InetSocketAddress d = ClientAddresses.derive(p, TRUSTED, header, xff, forwarded);
        if (d == p) return "peer";
        return d.getAddress().getHostAddress() + (d.getPort() == 0 ? "" : ":" + d.getPort());
    }

    private static String xff(String peer, String... values) throws Exception {
        return derive(peer, List.of(values), List.of());
    }

    private static String forwarded(String peer, String... values) throws Exception {
        return derive(peer, ClientAddresses.Header.FORWARDED, List.of(), List.of(values));
    }

    // --- who is believed ---------------------------------------------------------------------

    @Test
    void anUntrustedPeerIsNeverBelievedWhateverItSends() throws Exception {
        // The peer is the client; the header is its own claim.
        assertEquals("peer", xff("203.0.113.9", "10.1.1.1"));
        assertEquals("peer", xff("203.0.113.9", "198.51.100.1, 10.1.1.1, 192.0.2.5"));
        assertEquals("peer", forwarded("203.0.113.9", "for=10.1.1.1"));
        assertEquals("peer", xff("2001:db8:bbbb::1", "10.1.1.1"));
    }

    @Test
    void noTrustedHopsMeansTheHeadersAreNeverRead() throws Exception {
        InetSocketAddress peer = at("10.0.0.1", 1);
        assertSame(peer, ClientAddresses.derive(peer, ProxyProtocol.TrustedSources.NONE, ClientAddresses.Header.X_FORWARDED_FOR, List.of("203.0.113.9"), List.of()));
        assertSame(peer, ClientAddresses.derive(peer, null, ClientAddresses.Header.X_FORWARDED_FOR, List.of("203.0.113.9"), List.of()));
        assertNull(ClientAddresses.derive(null, TRUSTED, ClientAddresses.Header.X_FORWARDED_FOR, List.of("203.0.113.9"), List.of()));
    }

    @Test
    void aTrustedPeerWithoutAHeaderIsTheClient() throws Exception {
        assertEquals("peer", derive("10.0.0.1", List.of(), List.of()));
        assertEquals("peer", derive("10.0.0.1", List.of(""), List.of()));
    }

    @Test
    void theClientIsTheRightMostUntrustedAddress() throws Exception {
        assertEquals("203.0.113.9", xff("10.0.0.1", "203.0.113.9"));
        // A client-supplied value in front of the real one is never reached.
        assertEquals("203.0.113.9", xff("10.0.0.1", "198.51.100.66, 203.0.113.9"));
        assertEquals("203.0.113.9", xff("10.0.0.1", "10.1.1.1, 198.51.100.66, 203.0.113.9, 10.0.0.7, 192.0.2.4"));
        // The walk stops at the first untrusted address from the right: what is left of it is not read.
        assertEquals("203.0.113.9", xff("10.0.0.1", "10.9.9.9, 203.0.113.9, 192.0.2.4"));
    }

    @Test
    void whenEveryHopIsTrustedTheLeftMostIsTheClient() throws Exception {
        assertEquals("10.5.5.5", xff("10.0.0.1", "10.5.5.5, 192.0.2.4"));
    }

    @Test
    void aSpoofedTrustedLookingValueBehindARealClientDoesNotMoveTheAnswer() throws Exception {
        // The client puts "10.0.0.2" (trusted) in its own header; the proxy adds the client's real address after it.
        assertEquals("203.0.113.9", xff("10.0.0.1", "10.0.0.2", "203.0.113.9"));
    }

    // --- several headers ---------------------------------------------------------------------

    @Test
    void severalXForwardedForHeadersAreOneListInOrder() throws Exception {
        assertEquals("203.0.113.9", xff("10.0.0.1", "198.51.100.66", "203.0.113.9, 10.0.0.7"));
        assertEquals("203.0.113.9", xff("10.0.0.1", "203.0.113.9", "10.0.0.7", "192.0.2.4"));
        // The last header is the nearest hop's: a forged one before it is never reached.
        assertEquals("203.0.113.9", xff("10.0.0.1", "198.51.100.66, 10.0.0.9", "203.0.113.9"));
    }

    @Test
    void onlyTheHeaderTheTrustedHopsWriteIsRead() throws Exception {
        // A hop that writes only Forwarded: a client's own X-Forwarded-For is never read, and the other way round.
        assertEquals("198.51.100.5", derive("10.0.0.1", ClientAddresses.Header.FORWARDED, List.of("203.0.113.66"), List.of("for=198.51.100.5")));
        assertEquals("peer", derive("10.0.0.1", ClientAddresses.Header.FORWARDED, List.of("203.0.113.66"), List.of()));
        assertEquals("203.0.113.9", derive("10.0.0.1", ClientAddresses.Header.X_FORWARDED_FOR, List.of("203.0.113.9"), List.of("for=198.51.100.5")));
        assertEquals("peer", derive("10.0.0.1", ClientAddresses.Header.X_FORWARDED_FOR, List.of(), List.of("for=198.51.100.5")));
        assertEquals(ClientAddresses.Header.FORWARDED, ClientAddresses.Header.parse(" Forwarded "));
        assertEquals(ClientAddresses.Header.X_FORWARDED_FOR, ClientAddresses.Header.parse("X-Forwarded-For"));
        org.junit.jupiter.api.Assertions.assertThrows(IllegalArgumentException.class, () -> ClientAddresses.Header.parse("x-real-ip"));
    }

    // --- malformed values --------------------------------------------------------------------

    @Test
    void anEntryThatIsNotAnAddressEndsTheWalkAtTheHopThatVouchedForIt() throws Exception {
        for (String bad : List.of("unknown", "_hidden", "evil.example", "localhost", "", "  ", "1.2.3", "1.2.3.4.5", "256.1.1.1",
                "999.999.999.999", "010.0.0.1", "01.2.3.4", "0x7f.0.0.1", "2130706433", "017700000001", "1.2.3.4:", "1.2.3.4:abc",
                "1.2.3.4:65536", "1.2.3.4:-1", "[1.2.3.4]", "[::1", "::1]", "2001:db8::g", "1:2:3:4:5:6:7:8:9", "fe80::1%eth0",
                "1.2.3.4 5.6.7.8", "\"1.2.3.4\"", "::ffff:010.1.1.1", "::ffff:1.2.3.04", "::ffff:1.2.3", "1.2.3.4:0080", "1.2.3.4:+80",
                "1.2.3.4:0", "[2001:db8::1]:0", "[2001:db8::1]:08", "1:2:3:4:5:6:7::8", "1::2::3", ":::", "::1.2.3.4.5", "1.2.3.4::", "g::1", "1.2.3.4;for=5.6.7.8", "-", "null")) {
            // the connecting hop vouches for an entry nobody can read: it is the answer, not what lies further left
            assertEquals("peer", xff("10.0.0.1", "203.0.113.9, " + bad), "[" + bad + "]");
            assertEquals("peer", xff("10.0.0.1", "203.0.113.9", bad), "[" + bad + "]");
        }
    }

    @Test
    void aMalformedEntryFurtherLeftIsNeverReached() throws Exception {
        assertEquals("203.0.113.9", xff("10.0.0.1", "garbage, 203.0.113.9"));
        assertEquals("203.0.113.9", xff("10.0.0.1", ",,, 203.0.113.9"));
    }

    @Test
    void emptyElementsBetweenTrustedHopsStopTheWalk() throws Exception {
        assertEquals("10.0.0.7", xff("10.0.0.1", "198.51.100.66, , 10.0.0.7"));
        assertEquals("10.0.0.7", xff("10.0.0.1", "198.51.100.66,,10.0.0.7"));
    }

    @Test
    void aVeryLongListIsCutAndTheWalkStopsAtTheCut() throws Exception {
        List<String> hops = new ArrayList<>();
        hops.add("198.51.100.66");
        for (int i = 0; i < ClientAddresses.MAX_HOPS; i++) hops.add("10.0.0." + (i % 250 + 1));
        // every hop kept is trusted, and the cut is not an address: the answer is the last trusted hop, not the first entry
        assertEquals("10.0.0.1", xff("10.0.0.254", String.join(", ", hops)));
        assertEquals("10.0.0.1", forwarded("10.0.0.254", "for=" + String.join(", for=", hops)));
    }

    // --- ports and IPv6 ----------------------------------------------------------------------

    @Test
    void portsAreKeptAndIPv6IsRead() throws Exception {
        assertEquals("203.0.113.9:51000", xff("10.0.0.1", "203.0.113.9:51000"));
        assertEquals("2001:db8:1:0:0:0:0:5", xff("10.0.0.1", "2001:db8:1::5"));
        assertEquals("2001:db8:1:0:0:0:0:5:4711", xff("10.0.0.1", "[2001:db8:1::5]:4711"));
        assertEquals("2001:db8:1:0:0:0:0:5", xff("10.0.0.1", "[2001:db8:1::5]"));
        // an IPv6 peer, trusted by its block
        assertEquals("203.0.113.9", xff("2001:db8:aaaa::1", "203.0.113.9"));
        // an IPv4-mapped address is the IPv4 address (so it is trusted as that)
        assertEquals("203.0.113.9", xff("10.0.0.1", "203.0.113.9, ::ffff:10.0.0.7"));
        assertEquals("203.0.113.9", xff("10.0.0.1", "203.0.113.9, [::ffff:10.0.0.7]:80"));
        // an untrusted IPv6 hop is the client
        assertEquals("2001:db8:bbbb:0:0:0:0:1", xff("10.0.0.1", "2001:db8:bbbb::1"));
        assertEquals("2001:db8:bbbb:0:0:0:0:1", xff("2001:db8:aaaa::7", "2001:db8:bbbb::1, 2001:db8:aaaa::9"));
    }

    @Test
    void anIPv6AddressInForwardedMustBeBracketed() throws Exception {
        assertEquals("peer", forwarded("10.0.0.1", "for=2001:db8:bbbb::1"));
        assertEquals("peer", forwarded("10.0.0.1", "for=\"2001:db8:bbbb::1\""));
        assertEquals("2001:db8:bbbb:0:0:0:0:1:4711", forwarded("10.0.0.1", "for=\"[2001:db8:bbbb::1]:4711\""));
    }

    // --- Forwarded (RFC 7239) ----------------------------------------------------------------

    @Test
    void forwardedElementsAreReadInOrderWithTheirParameters() throws Exception {
        assertEquals("203.0.113.9", forwarded("10.0.0.1", "for=203.0.113.9;proto=https;by=10.0.0.1"));
        assertEquals("203.0.113.9", forwarded("10.0.0.1", "for=198.51.100.66, for=203.0.113.9;by=10.0.0.7, for=10.0.0.7"));
        assertEquals("203.0.113.9", forwarded("10.0.0.1", "for=198.51.100.66", "for=203.0.113.9", "for=10.0.0.7"));
        assertEquals("203.0.113.9:4711", forwarded("10.0.0.1", "For=\"203.0.113.9:4711\""));
        assertEquals("203.0.113.9", forwarded("10.0.0.1", "proto=https; FOR = 203.0.113.9 ;by=x"));
        // a comma or a semicolon inside a quoted string does not split
        assertEquals("203.0.113.9", forwarded("10.0.0.1", "by=\"a,b;c\";for=203.0.113.9"));
    }

    @Test
    void forwardedEntriesThatCannotBeReadEndTheWalk() throws Exception {
        for (String bad : List.of("for=unknown", "for=_hidden", "for=_gazonk", "proto=https", "for=", "for=\"203.0.113.9",
                "for=203.0.113.9;for=198.51.100.1", "for=evil.example", "for=\"[::1\"", "by=10.0.0.9", "for=1.2.3")) {
            assertEquals("peer", forwarded("10.0.0.1", "for=203.0.113.9, " + bad), "[" + bad + "]");
        }
    }

    /** What a client sends for a hop to append to; each claims 198.51.100.66 and https. */
    private static final List<String> CLIENTS = List.of("for=198.51.100.66;proto=https", "for=198.51.100.66;proto=https;by=\"x",
            "for=198.51.100.66;proto=https;by=\"x\\", "for=198.51.100.66;proto=https;by=\"x\\\"", "for=198.51.100.66;proto=https;by=x\\",
            "for=198.51.100.66;proto=https;by=\"a\";host=\"x", "for=198.51.100.66;proto=https;by=x\"", "for=198.51.100.66;proto=https;by=\"\"\"",
            "for=198.51.100.66;proto=https;by=\"", "for=198.51.100.66;proto=https;", "for=198.51.100.66;proto=https,", "for=\"198.51.100.66",
            "\"", "\\", "\\\"", ",", "", "for=198.51.100.66;what=ever;proto=https", "for=198.51.100.66;what", "for=unknown;proto=https",
            "for=_hidden;proto=https", "for=198.51.100.66, ,\"", "for=198.51.100.66;proto=https, ".repeat(100) + "by=\"",
            "a=\",".repeat(14_000), ",a=\"\\\"".repeat(9_000), "\"".repeat(60_000), "for=198.51.100.66;proto=https;by=\"" + ", ".repeat(29_000));

    /** What a hop appends; each says 203.0.113.9 or 2001:db8::7, and http. */
    private static final List<String> HOPS = List.of("for=203.0.113.9;proto=http", "for=\"203.0.113.9\";proto=http",
            "proto=http;for=\"203.0.113.9\"", "for=\"[2001:db8::7]:4711\";proto=http", "for=\"[2001:db8::7]\";proto=\"http\";by=\"[2001:db8::1]\"",
            "by=\"a, for=198.51.100.66;proto=https\";for=203.0.113.9;proto=http", "host=\"a\\\"b, for=198.51.100.66\";for=203.0.113.9;proto=http",
            "for=203.0.113.9;;proto=http", ";for=203.0.113.9; ;proto=http;", "for=203.0.113.9;proto=http;host=",
            "for=203.0.113.9;by=a;proto=http;by=b", "for=203.0.113.9;proto=http;host=a.test:8080",
            "for=203.0.113.9;proto=http;host=\"a, by=x\"", "for=203.0.113.9;proto=http;host=\"a, for=198.51.100.66\"", "for=203.0.113.9:4711;proto=http");

    @Test
    void nothingThatTheClientSendsChangesHowWhatTheHopAppendsIsRead() throws Exception {
        for (String client : CLIENTS) {
            for (String hop : HOPS) {
                String expected = hop.contains("2001:db8::7") ? "2001:db8:0:0:0:0:0:7" : "203.0.113.9";
                for (List<String> lines : List.of(
                        List.of(client + ", " + hop), List.of(client + "," + hop),
                        // The hop's own line, and what a hop makes of two lines.
                        List.of(client, hop), List.of(client + ", " + client + ", " + hop),
                        // A second hop, on the line, on one of its own, and after a line that it appended to.
                        List.of(client + ", " + hop + ", for=10.0.0.7;proto=http"), List.of(client + ", " + hop, "for=10.0.0.7;proto=http"),
                        List.of(client, client + ", " + hop + ", for=\"10.0.0.7:80\";proto=http"))) {
                    String what = lines.toString();
                    String found = forwarded("10.0.0.1", lines.toArray(String[]::new));
                    assertEquals(expected, found.replaceFirst("(?<=:7|\\.9):4711$", ""), () -> what.substring(0, Math.min(200, what.length())));
                    assertEquals("http", ClientAddresses.scheme(ClientAddresses.Header.FORWARDED, List.of(), lines),
                            () -> what.substring(0, Math.min(200, what.length())));
                }
            }
        }
    }

    @Test
    void aHopWhosePartCannotBeReadVouchesForNothing() throws Exception {
        // The client is the hop, and its scheme http: not what the client wrote before it, in any reading.
        for (String hop : List.of("for=\"203.0.113.9\"x;proto=https", "for=\"203.0.113.9\" \"b\";proto=https", "for=\"203.0.113.9;proto=https",
                "for=203.0.113.9 proto=https", "for=203.0.113.9;proto=https;proto=http",
                "for=203.0.113.9;for=203.0.113.9;proto=https", "for=203.0.113.9;proto=https;x", "for=203.0.113.9;=https", "", " ", ";", ";;")) {
            for (String client : CLIENTS) {
                String line = client + ", " + hop;
                assertEquals("peer", forwarded("10.0.0.1", line), () -> hop + " after " + client.substring(0, Math.min(99, client.length())));
                assertEquals("http", ClientAddresses.scheme(ClientAddresses.Header.FORWARDED, List.of(), List.of(line)), () -> hop + " after "
                        + client.substring(0, Math.min(99, client.length())));
            }
        }
    }

    @Test
    void theSameHoldsForXForwardedFor() throws Exception {
        for (String client : List.of("198.51.100.66", "\"198.51.100.66", "\"", "\\", "198.51.100.66:80", "unknown", "", ",", "   ", ", ,",
                "198.51.100.66 ", "for=198.51.100.66", "198.51.100.66;\"", "\t", ",".repeat(60_000), "198.51.100.66,".repeat(4_000))) {
            for (String hop : List.of("203.0.113.9", " 203.0.113.9 ", "203.0.113.9, 10.0.0.7", "203.0.113.9,10.0.0.7:4711")) {
                assertEquals("203.0.113.9", xff("10.0.0.1", client + "," + hop), hop);
                assertEquals("203.0.113.9", xff("10.0.0.1", client, hop), hop);
                assertEquals("203.0.113.9", xff("10.0.0.1", client + ", " + hop, "192.0.2.4"), hop);
            }
            // The scheme beside it: a client's quote does not hide what the hop appended.
            for (String said : List.of("http", "https")) {
                assertEquals(said, ClientAddresses.scheme(ClientAddresses.Header.X_FORWARDED_FOR, List.of("https\"" + client + ", " + said), List.of()));
                assertEquals(said, ClientAddresses.scheme(ClientAddresses.Header.X_FORWARDED_FOR, List.of(client, said), List.of()));
            }
            assertEquals("http", ClientAddresses.scheme(ClientAddresses.Header.X_FORWARDED_FOR, List.of("https, \"https"), List.of()));
        }
    }

    /** A line that counts how often one of its characters is looked at. */
    private record Counted(String line, java.util.concurrent.atomic.AtomicLong looks) implements CharSequence {
        @Override
        public int length() {
            return line.length();
        }

        @Override
        public char charAt(int i) {
            // (No more than a few looks at each: a test that ran on would take days.)
            assertTrue(looks.incrementAndGet() <= 12L * line.length(), () -> "too many looks at " + line.substring(0, 30));
            return line.charAt(i);
        }

        @Override
        public CharSequence subSequence(int from, int to) {
            looks.addAndGet(to - from);
            return line.substring(from, to);
        }

        @Override
        public String toString() {
            throw new AssertionError("reads the line past the count");
        }
    }

    @Test
    void readingALineLooksAtEachCharacterAFewTimes() {
        // As long as the largest request head there may be (max_request_headers_kb), where a hop's element is
        // read first, and what a client put before it.
        int length = 8192 * 1024;
        for (String hop : List.of("", ", for=10.0.0.7")) {
            for (String[] line : new String[][] {{"for=203.0.113.9;ext=\"", ",", "\""}, {"for=203.0.113.9;ext=\"", ",a=b", "\""},
                    {"", "a=\",", ""}, {"", ",a=\"\\\"", ""}, {"", ",a=b;", ""}, {"", ",a=\"\";", ""}, {"", ",\"", ""}, {"", ",a=\"b\"\"", ""},
                    {"", ",a=\";n=", ""}, {"", ";a=\"", ""}, {"", ",a=\"b;", ""}, {"", ",", ""}, {"", ", ", "\""}, {"\"", ",", ""}, {"", ";", "\""},
                    {"", ",;", "\""}, {"a=\"", ",a=\"\\", "\""}, {"", " ", ""}, {"", "\"", ""}}) {
                String text = line[0] + line[1].repeat((length - line[0].length() - line[2].length()) / line[1].length()) + line[2] + hop;
                ClientAddresses.chainOfForwarded(List.of(new Counted(text, new java.util.concurrent.atomic.AtomicLong())));
            }
        }
    }

    @Test
    void forwardedFromAnUntrustedPeerIsIgnored() throws Exception {
        assertEquals("peer", forwarded("203.0.113.9", "for=10.1.1.1;proto=https"));
    }

    @Test
    void nodesAreReadStrictlyAndNeverLookedUp() {
        assertNull(ClientAddresses.node("example.com", false));
        assertNull(ClientAddresses.node("localhost:80", false));
        assertNull(ClientAddresses.node(null, false));
        assertNull(ClientAddresses.node("x".repeat(100), false));
        assertEquals(0, ClientAddresses.node("192.0.2.1", false).getPort());
        assertEquals(80, ClientAddresses.node("192.0.2.1:80", false).getPort());
        assertEquals(65535, ClientAddresses.node("[::1]:65535", false).getPort());
        assertNull(ClientAddresses.node("::1", true));
        assertEquals("0:0:0:0:0:0:0:1", ClientAddresses.node("::1", false).getAddress().getHostAddress());
    }
}

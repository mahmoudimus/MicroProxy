package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.microproxy.DestinationPolicy.Scope;
import org.microproxy.extras.BasicCredentials;

/** The upstream scope, the source blocks and the credentials file that carries them. */
class CredentialBindingTest {

    private static InetAddress ip(String text) throws Exception {
        return InetAddress.getByName(text);
    }

    // --- Scope -------------------------------------------------------------------------------

    @Test
    void aScopePermitsByNameSuffixAddressAndPort() throws Exception {
        Scope s = Scope.of(List.of("api.example.com", "*.cdn.example.com", "203.0.113.0/24", "2001:db8::/32"), List.of("443", "8000-8100"));
        assertTrue(s.permits("api.example.com", null, 443));
        assertTrue(s.permits("a.cdn.example.com", null, 8050));
        assertTrue(s.permits("a.b.cdn.example.com", null, 443));
        assertFalse(s.permits("cdn.example.com", null, 443), "the suffix itself is not under it");
        assertFalse(s.permits("xcdn.example.com", null, 443));
        assertFalse(s.permits("api.example.com", null, 80), "the port");
        assertFalse(s.permits("api.example.com", null, 8101));
        assertTrue(s.permits(null, ip("203.0.113.77"), 443));
        assertFalse(s.permits(null, ip("203.0.114.1"), 443));
        assertTrue(s.permits(null, ip("2001:db8:1::1"), 443));
        assertFalse(s.permits(null, ip("2001:db9::1"), 443));
        // a name judged by its address
        assertTrue(s.permits("unlisted.example", ip("203.0.113.5"), 443));
        assertFalse(s.permits("unlisted.example", ip("198.51.100.5"), 443));
        // the IPv6 forms of an IPv4 address are the address they embed
        assertTrue(s.permits(null, ip("::ffff:203.0.113.9"), 443));
        assertTrue(s.permits(null, ip("64:ff9b::203.0.113.9"), 443));
        assertFalse(s.permits(null, ip("::ffff:198.51.100.9"), 443));
        // nothing without an address or a name
        assertFalse(s.permits(null, null, 443));
    }

    @Test
    void portsAloneRestrictOnlyPortsAndNothingListedRestrictsNothing() throws Exception {
        Scope ports = Scope.of(List.of(), List.of("443"));
        assertTrue(ports.permits("any.example", null, 443));
        assertTrue(ports.permits(null, ip("10.0.0.1"), 443));
        assertFalse(ports.permits("any.example", null, 80));
        assertTrue(Scope.of(List.of(), List.of()).isAny());
        assertSame(Scope.ANY, Scope.of(List.of(), List.of()));
        assertTrue(Scope.ANY.permits(null, ip("10.0.0.1"), 1));
        Scope hosts = Scope.of(List.of("a.example"), List.of());
        assertTrue(hosts.permits("a.example", null, 1));
        assertTrue(hosts.permits("a.example", null, 65535));
        assertFalse(hosts.permits("b.example", null, 1));
        assertFalse(hosts.permits(null, ip("10.0.0.1"), 1));
    }

    private static void assertSame(Object a, Object b) {
        org.junit.jupiter.api.Assertions.assertSame(a, b);
    }

    @Test
    void aScopeIsParsedStrictly() {
        for (String bad : List.of("not a host", "a_b!.example", "1.2.3.4/33", "1.2.3.4/", "10.0.0.0/x", "0x7f.1", "2130706433",
                "::ffff:10.0.0.0/104", "http://x.example", "a..example", ".example", "x.example/24")) {
            assertThrows(IllegalArgumentException.class, () -> Scope.of(List.of(bad), List.of()), bad);
        }
        for (String bad : List.of("0", "65536", "a", "443-", "-443", "9000-8000", "")) {
            if (bad.isEmpty()) continue;
            assertThrows(IllegalArgumentException.class, () -> Scope.of(List.of(), List.of(bad)), bad);
        }
    }

    @Test
    void scopesAreEqualWhenTheyPermitTheSame() {
        assertEquals(Scope.of(List.of("A.example", "10.0.0.0/8"), List.of("443")), Scope.of(List.of("a.example", "10.1.2.3/8"), List.of("443")));
        assertNotEquals(Scope.of(List.of("a.example"), List.of()), Scope.of(List.of("b.example"), List.of()));
    }

    // --- the binding -------------------------------------------------------------------------

    @Test
    void aSourceBindingPermitsTheBlocksItNames() throws Exception {
        CredentialBinding b = CredentialBinding.builder().source("10.0.0.0/8", "192.0.2.7", "fd00::/8").build();
        assertTrue(b.permitsSource(new InetSocketAddress(ip("10.9.9.9"), 1)));
        assertTrue(b.permitsSource(new InetSocketAddress(ip("192.0.2.7"), 1)));
        assertFalse(b.permitsSource(new InetSocketAddress(ip("192.0.2.8"), 1)));
        assertTrue(b.permitsSource(new InetSocketAddress(ip("fd12::1"), 1)));
        assertTrue(b.permitsSource(new InetSocketAddress(ip("::ffff:10.1.1.1"), 1)));
        assertFalse(b.permitsSource(new InetSocketAddress(ip("fe80::1"), 1)));
        assertFalse(b.permitsSource(null));
        assertFalse(b.permitsSource(InetSocketAddress.createUnresolved("10.0.0.1", 1)));
        assertEquals(List.of("10.0.0.0/8", "192.0.2.7/32", "fd00:0:0:0:0:0:0:0/8"), b.sources());
        assertTrue(CredentialBinding.NONE.permitsSource(null));
        assertTrue(CredentialBinding.builder().build().isUnrestricted());
        assertThrows(IllegalArgumentException.class, () -> CredentialBinding.builder().source("example.com"));
    }

    // --- the file ----------------------------------------------------------------------------

    private static BasicCredentials parse(String... lines) {
        return BasicCredentials.parse("creds", List.of(lines));
    }

    @Test
    void linesWithoutBindingsAreReadAsTheyAlwaysWere() {
        BasicCredentials c = parse("# the team", "", "alice:s3cret", "  # indented comment", "bob:two words", "carol:with:colons",
                "dave:trailing ", "erin:looks=like key=value");
        assertEquals(List.of("alice", "bob", "carol", "dave", "erin"), List.copyOf(c.credentials().keySet()));
        assertTrue(c.credentials().values().stream().allMatch(CredentialBinding::isUnrestricted));
        assertTrue(c.authenticate("alice", "s3cret"));
        assertTrue(c.authenticate("bob", "two words"));
        assertTrue(c.authenticate("carol", "with:colons"));
        assertTrue(c.authenticate("dave", "trailing "), "a password is what follows the colon, as in --tunnel-user-auth");
        assertTrue(c.authenticate("erin", "looks=like key=value"));
        assertFalse(c.authenticate("alice", "S3CRET"));
        assertFalse(c.authenticate("alice", ""));
        assertFalse(c.authenticate("nobody", "s3cret"));
        assertFalse(c.authenticate(null, "x"));
        assertFalse(c.authenticate("alice", null));
    }

    @Test
    void bindingsFollowThePasswordAsKeyValueTokens() throws Exception {
        BasicCredentials c = parse(
                "alice:pw source=10.0.0.0/8,192.0.2.7 upstream=api.example.com,*.cdn.example.com,203.0.113.0/24 ports=443,8000-8100",
                "bob:two words\tports=443\tsource=fd00::/8",
                "carol:pw upstream=localhost");
        CredentialBinding alice = c.credentials().get("alice");
        assertTrue(c.authenticate("alice", "pw"));
        assertEquals(List.of("10.0.0.0/8", "192.0.2.7/32"), alice.sources());
        assertEquals(List.of("api.example.com", "*.cdn.example.com", "203.0.113.0/24"), alice.upstream().upstreams());
        assertEquals(List.of("443", "8000-8100"), alice.upstream().ports());
        assertTrue(c.authenticate("bob", "two words"), "the tokens are not part of the password");
        assertEquals(List.of("fd00:0:0:0:0:0:0:0/8"), c.credentials().get("bob").sources());
        assertTrue(c.credentials().get("bob").upstream().hasPorts());
        assertFalse(c.credentials().get("carol").hasSources());
        assertTrue(c.credentials().get("carol").upstream().hasHosts());
        // a token in the middle of a password is part of it
        BasicCredentials d = parse("dora:a source=x b");
        assertTrue(d.authenticate("dora", "a source=x b"));
    }

    @Test
    void aByteOrderMarkIsIgnoredAndAnyWhitespaceSeparatesTheTokens() throws Exception {
        BasicCredentials c = parse("\uFEFFalice:pw source=10.0.0.0/8", "bob:two words  \t source=10.0.0.0/8  ports=443", "carol:pw\t\tports=80");
        assertTrue(c.authenticate("alice", "pw"), "the BOM is not part of the first user name");
        assertEquals(List.of("alice", "bob", "carol"), List.copyOf(c.credentials().keySet()));
        // however much whitespace there is before the first token, it is not part of the password
        assertTrue(c.authenticate("bob", "two words"));
        assertFalse(c.authenticate("bob", "two words  \t"));
        assertTrue(c.authenticate("carol", "pw"));
        assertEquals(List.of("443"), c.credentials().get("bob").upstream().ports());
        // spaces inside a password are kept
        assertTrue(parse("dora:a  b   source=10.0.0.0/8").authenticate("dora", "a  b"));
        // a BOM alone before a comment is fine
        assertTrue(parse("\uFEFF# team", "eve:pw").authenticate("eve", "pw"));
    }

    @Test
    void aUserNameDoesNotStartOrEndWithWhitespaceAndAnIpv6EntryHasNoBrackets() {
        for (String bad : new String[] {" alice:pw", "\talice:pw", "alice :pw", "al ice :pw"}) {
            IllegalArgumentException e = assertThrows(IllegalArgumentException.class, () -> parse(bad), bad);
            assertTrue(e.getMessage().contains("whitespace"), e.getMessage());
        }
        assertTrue(parse("al ice:pw").authenticate("al ice", "pw"), "inside a name is its own business");
        for (String bad : new String[] {"alice:pw upstream=[::1]", "alice:pw upstream=[2001:db8::]/32", "alice:pw source=[::1]"}) {
            IllegalArgumentException e = assertThrows(IllegalArgumentException.class, () -> parse(bad), bad);
            assertTrue(e.getMessage().contains("without brackets"), e.getMessage());
        }
        assertEquals(List.of("2001:db8:0:0:0:0:0:0/32"), parse("alice:pw upstream=2001:db8::/32").credentials().get("alice").upstream().upstreams());
    }

    @Test
    void aBadLineNamesItself() {
        for (String[] bad : new String[][] {
                {"alice"}, {"alice:"}, {":pw"}, {"  :pw"}, {"alice:pw", "alice:other"}, {"alice:pw source=10.0.0.0/8 source=10.1.0.0/16"},
                {"alice:pw source="}, {"alice:pw source=example.com"}, {"alice:pw source=10.0.0.0/33"}, {"alice:pw upstream=bad_host!"},
                {"alice:pw upstream=,"}, {"alice:pw ports=0"}, {"alice:pw ports=http"}, {"other:pw"}, {"al\u0001ice:pw"},
                {"# only a comment"}, {}}) {
            IllegalArgumentException e = assertThrows(IllegalArgumentException.class, () -> parse(bad), String.join(" | ", bad));
            assertTrue(e.getMessage().startsWith("creds"), e.getMessage());
        }
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class, () -> parse("alice:pw", "bob"));
        assertEquals("creds line 2: expected user:password", e.getMessage());
    }

    @Test
    void passwordsAreNotKeptOrShown() {
        BasicCredentials c = parse("alice:hunter2 source=10.0.0.0/8");
        assertFalse(c.toString().contains("hunter2"), c.toString());
        assertFalse(c.credentials().toString().contains("hunter2"));
    }

    @Test
    void theBuilderRefusesWhatTheFileDoes() {
        assertThrows(IllegalArgumentException.class, () -> BasicCredentials.builder().build());
        assertThrows(IllegalArgumentException.class, () -> BasicCredentials.builder().add("other", "pw"));
        assertThrows(IllegalArgumentException.class, () -> BasicCredentials.builder().add("a", "x").add("a", "y"));
        BasicCredentials c = BasicCredentials.builder().realm("r").add("a", "x", CredentialBinding.builder().source("10.0.0.0/8").build()).build();
        assertEquals("r", c.getRealm());
        assertEquals(Map.of("a", CredentialBinding.builder().source("10.0.0.0/8").build()), c.credentials());
    }
}

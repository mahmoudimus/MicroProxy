package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.InetAddress;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.microproxy.DestinationPolicy.Reason;

/**
 * The denylist of the platform's own hosts and blocks, and the {@code CONNECT} rules, as the
 * policy judges them: matching of names and blocks, the IPv6 forms of an IPv4 block, and that the
 * list beats every allowance. What a running proxy does with them is in {@link
 * OwnPlatformAndConnectProxyTest}.
 */
class OwnPlatformDenylistTest {

    private static InetAddress parse(String literal) {
        InetAddress a = DestinationPolicy.parseLiteral(literal);
        if (a == null) throw new AssertionError("not a literal: " + literal);
        return a;
    }

    private static DestinationPolicy deny(String... entries) {
        DestinationPolicy.Builder b = DestinationPolicy.builder();
        for (String e : entries) {
            if (DestinationPolicy.isAddressOrCidr(e)) b.deny(e);
            else b.denyHost(e);
        }
        return b.build();
    }

    // ---- names -------------------------------------------------------------------------------

    @Test
    void anExactNameIsMatchedAfterCanonicalization() {
        DestinationPolicy p = deny("Auth.Platform.Example.");
        assertEquals(List.of("auth.platform.example"), p.deniedHosts());
        assertEquals(Reason.OWN_PLATFORM, p.checkName("auth.platform.example").reason());
        assertTrue(p.checkName("auth.platform.example").denied());
        assertFalse(p.checkName("xauth.platform.example").denied());
        assertFalse(p.checkName("auth.platform.example.evil.test").denied());
        assertFalse(p.checkName("sub.auth.platform.example").denied(), "an exact name is that name");
        assertFalse(p.checkName("platform.example").denied());
    }

    @Test
    void aSuffixInEitherSpellingCoversTheDomainAndEverythingUnderIt() {
        for (String entry : List.of("*.platform.example", ".platform.example", "*.PLATFORM.example.")) {
            DestinationPolicy p = deny(entry);
            assertEquals(List.of("*.platform.example"), p.deniedHosts(), entry);
            for (String name : List.of("platform.example", "api.platform.example", "a.b.platform.example")) {
                assertEquals(Reason.OWN_PLATFORM, p.checkName(name).reason(), entry + " " + name);
            }
            for (String name : List.of("xplatform.example", "platform.example.evil.test", "example", "evilplatform.example",
                    "platform.examples")) {
                assertFalse(p.checkName(name).denied(), entry + " " + name);
            }
        }
    }

    @Test
    void anInternationalizedNameIsWrittenAsItsALabel() {
        assertEquals(List.of("xn--bcher-kva.example", "*.xn--bcher-kva.example"), deny("xn--bcher-kva.example", ".XN--bcher-kva.example").deniedHosts());
        assertThrows(IllegalArgumentException.class, () -> DestinationPolicy.builder().denyHost("b\u00fccher.example"));
    }

    @Test
    void malformedEntriesAreRefused() {
        for (String bad : List.of("", " ", "a b", "http://x.example", "x.example/path", "..x", "a..b", "10.1.2.3", "0x7f.1")) {
            assertThrows(IllegalArgumentException.class, () -> DestinationPolicy.builder().denyHost(bad), "[" + bad + "]");
        }
        for (String bad : List.of("auth.example", "10.0.0.0/33", "10.0.0.0/", "::ffff:10.0.0.0/120", "64:ff9b::/96")) {
            assertThrows(IllegalArgumentException.class, () -> DestinationPolicy.builder().deny(bad), bad);
        }
    }

    // ---- blocks ------------------------------------------------------------------------------

    @Test
    void aBlockDeniesItsAddressesAndNoOthers() {
        DestinationPolicy p = deny("203.0.113.0/24", "2001:db8:aa::/48", "93.184.216.34");
        assertEquals(List.of("203.0.113.0/24", "2001:db8:aa:0:0:0:0:0/48", "93.184.216.34/32"), p.deniedCidrs());
        assertEquals(Reason.OWN_PLATFORM, p.check(parse("203.0.113.9")).reason());
        assertEquals(Reason.OWN_PLATFORM, p.check(parse("93.184.216.34")).reason());
        assertEquals(Reason.OWN_PLATFORM, p.check(parse("2001:db8:aa:1::5")).reason());
        assertFalse(p.check(parse("93.184.216.35")).denied());
        assertFalse(p.check(parse("8.8.8.8")).denied());
        assertFalse(p.check(parse("2606:4700::1")).denied());
    }

    @Test
    void everyIpv6FormOfAnIpv4BlockIsDeniedToo() {
        DestinationPolicy p = deny("198.51.100.0/24", "8.8.8.0/24");
        for (String form : List.of("::ffff:198.51.100.7", "::ffff:c633:6407", "::198.51.100.7", "64:ff9b::198.51.100.7",
                "64:ff9b::c633:6407", "2002:c633:6407::1", "2001:0:4136:e378:8000:63bf:39cc:9bf8" /* teredo: client 198.51.100.7 */,
                "64:ff9b:1:c633:64:700::", "::ffff:8.8.8.8", "64:ff9b::808:808")) {
            assertEquals(Reason.OWN_PLATFORM, p.check(parse(form)).reason(), form);
        }
        // a name that was resolved to one of them
        assertEquals(Reason.OWN_PLATFORM, p.check("unlisted.example", parse("::ffff:8.8.8.8")).reason());
        // neighbours are not covered
        for (String other : List.of("::ffff:198.51.101.7", "64:ff9b::c633:6507", "2002:c633:6507::1", "::ffff:8.8.9.8")) {
            assertFalse(p.check(parse(other)).reason() == Reason.OWN_PLATFORM, other);
        }
    }

    @Test
    void anIpv6BlockNeverDeniesAnAddressByTheIpv4ItEmbedsUnlessItIsInTheBlock() {
        DestinationPolicy p = deny("2606:4700::/32");
        assertEquals(Reason.OWN_PLATFORM, p.check(parse("2606:4700:4700::1111")).reason());
        assertFalse(p.check(parse("::ffff:8.8.8.8")).denied());
        // (the blocks that are IPv6 forms of IPv4 addresses are refused, so that no one expects them to work)
        assertThrows(IllegalArgumentException.class, () -> DestinationPolicy.builder().deny("::ffff:0:0/96"));
        assertThrows(IllegalArgumentException.class, () -> DestinationPolicy.builder().deny("2002::/16"));
    }

    // ---- precedence --------------------------------------------------------------------------

    @Test
    void theDenylistBeatsAnAddressAllowanceAHostAllowanceAndPermitAll() {
        DestinationPolicy allowed = DestinationPolicy.builder().allow("10.0.0.0/8").allowHost("*.platform.example")
                .deny("10.1.0.0/16").denyHost("api.platform.example").build();
        assertEquals(Reason.OWN_PLATFORM, allowed.check(parse("10.1.2.3")).reason());
        assertEquals(Reason.ALLOWED_BY_CIDR, allowed.check(parse("10.2.2.3")).reason());
        assertEquals(Reason.OWN_PLATFORM, allowed.checkName("api.platform.example").reason());
        assertEquals(Reason.OWN_PLATFORM, allowed.check("api.platform.example", parse("10.2.2.3")).reason(),
                "a listed name stays listed at the address, though 10.2/16 and *.platform.example are allowed");
        assertEquals(Reason.ALLOWED_BY_HOST, allowed.check("db.platform.example", parse("192.168.1.1")).reason());
        assertEquals(Reason.OWN_PLATFORM, allowed.check("db.platform.example", parse("10.1.9.9")).reason(), "by address");

        DestinationPolicy all = DestinationPolicy.builder().permitAll(true).deny("10.1.0.0/16", "8.8.8.8").denyHost("*.platform.example").build();
        assertTrue(all.permitsAll() && all.hasDenylist());
        assertEquals(Reason.OWN_PLATFORM, all.check(parse("10.1.2.3")).reason());
        assertEquals(Reason.OWN_PLATFORM, all.check(parse("::ffff:8.8.8.8")).reason());
        assertEquals(Reason.OWN_PLATFORM, all.checkName("platform.example").reason());
        assertEquals(Reason.OWN_PLATFORM, all.checkName("api.platform.example").reason());
        assertEquals(Reason.PERMIT_ALL, all.check(parse("10.2.2.3")).reason());
        assertEquals(Reason.PERMIT_ALL, all.checkName("other.example").reason());
        assertFalse(DestinationPolicy.permitAll().hasDenylist());
    }

    @Test
    void aConfiguredDestinationIsTheOneExemptionAndOnlyAsConfigured() {
        DestinationPolicy p = DestinationPolicy.builder().deny("10.1.0.0/16").denyHost("api.platform.example").build();
        // the guard asks checkConfigured only for the exact host:port the operator configured: it lets the listed address through ...
        assertEquals(Reason.ALLOWED_CONFIGURED, p.checkConfigured(parse("10.1.2.3")).reason());
        // ... but not instance metadata, which only a CIDR allowance opens
        assertTrue(DestinationPolicy.builder().deny("169.254.0.0/16").build().checkConfigured(parse("169.254.169.254")).denied());
        // while the same address asked for in the ordinary way is denied
        assertEquals(Reason.OWN_PLATFORM, p.check(parse("10.1.2.3")).reason());
    }

    @Test
    void policiesWithDifferentListsAreDifferent() {
        assertEquals(deny("a.example", "10.0.0.0/8"), deny("A.example.", "10.0.0.0/8"));
        assertFalse(deny("a.example").equals(deny("b.example")));
        assertFalse(deny("10.0.0.0/8").equals(DestinationPolicy.denyInternal()));
        assertEquals(deny("a.example", "10.0.0.0/8"), deny("a.example", "10.0.0.0/8").toBuilder().build());
        assertTrue(deny("a.example").toBuilder().denyHost("b.example").build().deniedHosts().containsAll(List.of("a.example", "b.example")));
    }

    // ---- CONNECT -----------------------------------------------------------------------------

    @Test
    void connectPortsDefaultTo443AndTakePortsAndRanges() {
        DestinationPolicy d = DestinationPolicy.denyInternal();
        assertTrue(d.allowsConnectPort(443, false));
        assertTrue(d.allowsConnectPort(443, true));
        for (int port : List.of(1, 80, 8080, 8443, 442, 444, 65535)) {
            assertFalse(d.allowsConnectPort(port, false), "tcp " + port);
            assertFalse(d.allowsConnectPort(port, true), "udp " + port);
        }
        DestinationPolicy p = DestinationPolicy.builder().connectPort(8443).connectPorts("9000-9010").connectPorts(" 7000 ").build();
        assertEquals(List.of("443", "8443", "9000-9010", "7000"), p.connectPorts());
        for (int port : List.of(443, 8443, 9000, 9005, 9010, 7000)) assertTrue(p.allowsConnectPort(port, false), "" + port);
        for (int port : List.of(80, 8444, 8999, 9011, 6999, 7001)) assertFalse(p.allowsConnectPort(port, false), "" + port);
        // the set is for TCP: UDP has its own
        assertFalse(p.allowsConnectPort(8443, true));
        DestinationPolicy udp = DestinationPolicy.builder().connectUdpPort(3478).connectUdpPorts("10000-10010").build();
        assertTrue(udp.allowsConnectPort(3478, true) && udp.allowsConnectPort(10005, true) && udp.allowsConnectPort(443, true));
        assertFalse(udp.allowsConnectPort(3478, false));
        DestinationPolicy any = DestinationPolicy.builder().connectAnyPort(true).build();
        assertTrue(any.allowsConnectPort(1, false) && any.allowsConnectPort(65535, false));
        assertFalse(any.allowsConnectPort(1, true), "UDP is still 443");
        assertEquals(List.of("*"), any.connectPorts());
        assertTrue(DestinationPolicy.builder().connectUdpAnyPort(true).build().allowsConnectPort(53, true));
        assertEquals(any, any.toBuilder().build());
    }

    @Test
    void badPortsAreRefused() {
        for (String bad : List.of("", "0", "65536", "-1", "80-", "-80", "90-80", "http", "80,81", "8o", "1-2-3")) {
            assertThrows(IllegalArgumentException.class, () -> DestinationPolicy.builder().connectPorts(bad), "[" + bad + "]");
            assertThrows(IllegalArgumentException.class, () -> DestinationPolicy.builder().connectUdpPorts(bad), "[" + bad + "]");
        }
        assertThrows(IllegalArgumentException.class, () -> DestinationPolicy.builder().connectPort(0));
        assertThrows(IllegalArgumentException.class, () -> DestinationPolicy.builder().connectPort(70000));
    }

    @Test
    void anIpLiteralNeedsTheFlagOrAnAddressAllowanceThatCoversIt() {
        InetAddress literal = parse("203.0.113.7");
        assertFalse(DestinationPolicy.denyInternal().allowsConnectLiteral(literal));
        assertFalse(DestinationPolicy.permitAll().allowsConnectLiteral(literal), "permitAll is no allowance of an address");
        assertFalse(DestinationPolicy.builder().allowHost("*.example").build().allowsConnectLiteral(literal), "a name allowance is none for a literal");
        assertTrue(DestinationPolicy.builder().connectIpLiterals(true).build().allowsConnectLiteral(literal));
        assertTrue(DestinationPolicy.builder().connectIpLiterals(true).build().connectsToIpLiterals());
        DestinationPolicy covered = DestinationPolicy.builder().allow("203.0.113.0/24").build();
        assertTrue(covered.allowsConnectLiteral(literal));
        assertTrue(covered.allowsConnectLiteral(parse("::ffff:203.0.113.7")), "an IPv6 form of a covered address");
        assertFalse(covered.allowsConnectLiteral(parse("203.0.114.7")));
        assertFalse(covered.allowsConnectLiteral(parse("2001:db8::1")));
    }

    @Test
    void theNewReasonsAreDenialsWithStatsOfTheirOwn() {
        for (Reason r : List.of(Reason.OWN_PLATFORM, Reason.CONNECT_PORT, Reason.CONNECT_IP_LITERAL)) {
            assertTrue(r.denied(), r.name());
        }
        assertEquals("own_platform", Reason.OWN_PLATFORM.code());
        assertEquals("connect_port", Reason.CONNECT_PORT.code());
        assertEquals("connect_ip_literal", Reason.CONNECT_IP_LITERAL.code());
    }
}

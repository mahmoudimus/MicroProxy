package org.microproxy.dns;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.microproxy.dns.DnsTestSupport.a;
import static org.microproxy.dns.DnsTestSupport.nsec;
import static org.microproxy.dns.DnsTestSupport.response;

import java.net.UnknownHostException;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.microproxy.TestBootstrap;

/**
 * A small signed hierarchy built in the test: the root and {@code test.} are signed; {@code
 * unsigned.test.} is an unsigned delegation; {@code *.wild.test.} is a signed wildcard.
 */
class DnssecSyntheticTest {

    private static final long NOW = Instant.parse("2026-06-01T00:00:00Z").getEpochSecond();
    private static final long INCEPTION = NOW - 3600;
    private static final long EXPIRATION = NOW + 3600;

    private final DnsTestSupport.Zone root = DnsTestSupport.zone(".");
    private final DnsTestSupport.Zone test = DnsTestSupport.zone("test.");
    private final Map<String, byte[]> responses = new HashMap<>();

    @BeforeEach
    void buildZones() {
        put(".", DnsRecord.DNSKEY, signed(root, List.of(root.dnskey())), List.of());
        put("test.", DnsRecord.DS, signed(root, List.of(test.ds())), List.of());
        put("test.", DnsRecord.DNSKEY, signed(test, List.of(test.dnskey())), List.of());
        put("a.test.", DnsRecord.A, signed(test, List.of(a("a.test.", 192, 0, 2, 1))), List.of());
        put("a.test.", DnsRecord.DS, List.of(),
                signed(test, List.of(nsec("a.test.", "b.test.", DnsRecord.A, DnsRecord.RRSIG, DnsRecord.NSEC))));
        // A wildcard answer: the RRSIG covers *.wild.test. (2 labels) and an NSEC proves that
        // x.wild.test. itself does not exist.
        DnsRecord wild = a("x.wild.test.", 192, 0, 2, 2);
        put("x.wild.test.", DnsRecord.A,
                List.of(wild, test.sign(List.of(wild), INCEPTION, EXPIRATION, 2)),
                signed(test, List.of(nsec("*.wild.test.", "zz.test.", DnsRecord.A, DnsRecord.RRSIG, DnsRecord.NSEC))));
        // An unsigned delegation: the parent proves there is no DS with an NSEC listing NS.
        put("host.unsigned.test.", DnsRecord.A, List.of(a("host.unsigned.test.", 192, 0, 2, 3)), List.of());
        put("unsigned.test.", DnsRecord.DS, List.of(),
                signed(test, List.of(nsec("unsigned.test.", "wild.test.", DnsRecord.NS, DnsRecord.RRSIG, DnsRecord.NSEC))));
        responses.put(DnsTestSupport.key(DnsName.parse("missing.test."), DnsRecord.A),
                response(DnsName.parse("missing.test."), DnsRecord.A, 3, List.of(), List.of()));
        responses.put(DnsTestSupport.key(DnsName.parse("missing.test."), DnsRecord.AAAA),
                response(DnsName.parse("missing.test."), DnsRecord.AAAA, 3, List.of(), List.of()));
    }

    private List<DnsRecord> signed(DnsTestSupport.Zone zone, List<DnsRecord> rrset) {
        return DnsTestSupport.with(rrset, zone.sign(rrset, INCEPTION, EXPIRATION));
    }

    private void put(String name, int type, List<DnsRecord> answer, List<DnsRecord> authority) {
        DnsName n = DnsName.parse(name);
        responses.put(DnsTestSupport.key(n, type), response(n, type, 0, answer, authority));
    }

    private DnssecHostResolver resolver(DnssecHostResolver.Policy policy, long nowEpochSecond) {
        return DnssecHostResolver.builder()
                .transport(DnsTestSupport.replay(responses))
                .trustAnchors(List.of(root.trustAnchor()))
                .policy(policy)
                .clock(Clock.fixed(Instant.ofEpochSecond(nowEpochSecond), ZoneOffset.UTC))
                .build();
    }

    private DnssecHostResolver resolver() {
        return resolver(DnssecHostResolver.Policy.REJECT_BOGUS, NOW);
    }

    @Test
    void signedRecordIsSecure() throws Exception {
        DnssecHostResolver.Resolution r = resolver().lookup("a.test");
        assertTrue(r.secure());
        assertEquals("192.0.2.1", r.addresses().get(0).getHostAddress());
    }

    @Test
    void wildcardAnswerWithProofIsSecure() throws Exception {
        DnssecHostResolver.Resolution r = resolver().lookup("x.wild.test");
        assertTrue(r.secure());
        assertEquals("192.0.2.2", r.addresses().get(0).getHostAddress());
    }

    @Test
    void wildcardAnswerWithoutProofIsBogus() {
        DnsRecord wild = a("x.wild.test.", 192, 0, 2, 2);
        put("x.wild.test.", DnsRecord.A, List.of(wild, test.sign(List.of(wild), INCEPTION, EXPIRATION, 2)), List.of());
        assertThrows(DnssecValidationException.class, () -> resolver().lookup("x.wild.test"));
    }

    @Test
    void provablyUnsignedDelegationIsInsecure() throws Exception {
        DnssecHostResolver.Resolution r = resolver().lookup("host.unsigned.test");
        assertFalse(r.secure());
        assertEquals("192.0.2.3", r.addresses().get(0).getHostAddress());
        assertThrows(DnssecValidationException.class,
                () -> resolver(DnssecHostResolver.Policy.REQUIRE_SECURE, NOW).lookup("host.unsigned.test"));
    }

    @Test
    void unsignedDelegationWithoutProofIsBogus() {
        put("unsigned.test.", DnsRecord.DS, List.of(), List.of());
        assertThrows(DnssecValidationException.class, () -> resolver().lookup("host.unsigned.test"));
    }

    @Test
    void unsignedProofIsBogus() {
        // The NSEC claiming "no DS here" is not signed, so it proves nothing.
        put("unsigned.test.", DnsRecord.DS, List.of(),
                List.of(nsec("unsigned.test.", "wild.test.", DnsRecord.NS, DnsRecord.RRSIG, DnsRecord.NSEC)));
        assertThrows(DnssecValidationException.class, () -> resolver().lookup("host.unsigned.test"));
    }

    @Test
    void strippedSignatureIsBogus() {
        put("a.test.", DnsRecord.A, List.of(a("a.test.", 192, 0, 2, 1)), List.of());
        assertThrows(DnssecValidationException.class, () -> resolver().lookup("a.test"));
    }

    @Test
    void forgedRecordIsBogus() {
        DnsRecord real = a("a.test.", 192, 0, 2, 1);
        DnsRecord sig = test.sign(List.of(real), INCEPTION, EXPIRATION);
        put("a.test.", DnsRecord.A, List.of(a("a.test.", 203, 0, 113, 66), sig), List.of());
        assertThrows(DnssecValidationException.class, () -> resolver().lookup("a.test"));
    }

    @Test
    void keyNotMatchingDsIsBogus() {
        DnsTestSupport.Zone impostor = DnsTestSupport.zone("test.");
        put("test.", DnsRecord.DNSKEY, signed(impostor, List.of(impostor.dnskey())), List.of());
        put("a.test.", DnsRecord.A, signed(impostor, List.of(a("a.test.", 192, 0, 2, 1))), List.of());
        assertThrows(DnssecValidationException.class, () -> resolver().lookup("a.test"));
    }

    @Test
    void expiredSignaturesAreBogus() {
        assertThrows(DnssecValidationException.class,
                () -> resolver(DnssecHostResolver.Policy.REJECT_BOGUS, EXPIRATION + 10).lookup("a.test"));
        assertThrows(DnssecValidationException.class,
                () -> resolver(DnssecHostResolver.Policy.REJECT_BOGUS, INCEPTION - 10).lookup("a.test"));
    }

    @Test
    void untrustedRootIsBogus() {
        DnssecHostResolver resolver = DnssecHostResolver.builder()
                .transport(DnsTestSupport.replay(responses))
                .trustAnchors(List.of(DnsTestSupport.zone(".").trustAnchor()))
                .clock(Clock.fixed(Instant.ofEpochSecond(NOW), ZoneOffset.UTC))
                .build();
        assertThrows(DnssecValidationException.class, () -> resolver.lookup("a.test"));
    }

    @Test
    void proxyConnectsOnlyToValidatedAddresses() throws Exception {
        com.sun.net.httpserver.HttpServer origin = org.microproxy.TestSupport.origin(
                org.microproxy.TestSupport.fixed(200, "validated"));
        int port = origin.getAddress().getPort();
        put("local.test.", DnsRecord.A, signed(test, List.of(a("local.test.", 127, 0, 0, 1))), List.of());
        org.microproxy.HttpProxyServer proxy = org.microproxy.TestBootstrap.bootstrap().withPort(0)
                .withServerResolver(resolver()).start();
        try {
            var client = org.microproxy.TestSupport.client(proxy);
            var ok = org.microproxy.TestSupport.get(client, "http://local.test:" + port + "/");
            assertEquals("validated", ok.body());

            DnsRecord real = a("forged.test.", 192, 0, 2, 9);
            put("forged.test.", DnsRecord.A,
                    List.of(a("forged.test.", 127, 0, 0, 1), test.sign(List.of(real), INCEPTION, EXPIRATION)), List.of());
            assertEquals(502, org.microproxy.TestSupport.get(client, "http://forged.test:" + port + "/").statusCode());
        } finally {
            proxy.abort();
            origin.stop(0);
        }
    }

    @Test
    void lookupAllAsksForBothFamiliesWhereLookupStopsAtIpv4() throws Exception {
        DnssecHostResolver resolver = SignedZones.resolver();
        assertEquals(List.of("192.0.2.5"), addresses(resolver.lookup("dual.test")));
        DnssecHostResolver.Resolution all = resolver.lookupAll("dual.test");
        assertEquals(List.of("192.0.2.5", "2001:db8:0:0:0:0:0:5"), addresses(all));
        assertTrue(all.secure());
        // (Cached apart: the one-family answer is not the other lookup's, either way round.)
        assertEquals(List.of("192.0.2.5"), addresses(resolver.lookup("dual.test")));
        assertEquals(List.of("192.0.2.4"), addresses(resolver.lookupAll("v4.test")));
        assertTrue(resolver.lookupAll("v4.test").secure());
        DnssecHostResolver.Resolution v6 = resolver.lookupAll("v6.test");
        assertEquals(List.of("2001:db8:0:0:0:0:0:6"), addresses(v6));
        assertTrue(v6.secure());
        assertEquals(List.of("2001:db8:0:0:0:0:0:6"), addresses(resolver.lookup("v6.test")));
        assertThrows(UnknownHostException.class, () -> SignedZones.resolver().lookupAll("missing.test"));
    }

    /** What the proxy tries: both families, and never fewer names than {@code resolve} resolves. */
    @Test
    void resolveAllGivesBothFamiliesAndWhatResolveGivesWhenOneFails() throws Exception {
        DnssecHostResolver resolver = SignedZones.resolver();
        assertEquals(List.of("192.0.2.5", "2001:db8:0:0:0:0:0:5"), all(resolver, "dual.test"));
        assertEquals(List.of("192.0.2.4"), all(resolver, "v4.test"));
        assertEquals(List.of("2001:db8:0:0:0:0:0:6"), all(resolver, "v6.test"));
        assertEquals(List.of("192.0.2.7"), all(resolver, "partial.test"));
        assertEquals(List.of("192.0.2.8"), all(resolver, "bogus6.test"), "its forged IPv6 answer is not used");
        assertThrows(UnknownHostException.class, () -> resolver.resolveAll("missing.test", 443));
    }

    private static List<String> all(DnssecHostResolver resolver, String host) throws UnknownHostException {
        return resolver.resolveAll(host, 443).stream().map(a -> {
            assertEquals(443, a.getPort());
            return a.getAddress().getHostAddress();
        }).toList();
    }

    @Test
    void aLookupOfOneFamilyAsksOnlyForItsRecords() throws Exception {
        DnssecHostResolver resolver = SignedZones.resolver();
        // (partial.test's IPv6 query fails, bogus6.test's IPv6 answer is forged: never asked here.)
        DnssecHostResolver.Resolution v4 = resolver.lookup("partial.test", DnssecHostResolver.Families.IPV4);
        assertEquals(List.of("192.0.2.7"), addresses(v4));
        assertTrue(v4.secure());
        assertEquals(List.of("192.0.2.8"), addresses(resolver.lookup("bogus6.test", DnssecHostResolver.Families.IPV4)));
        assertEquals(List.of("192.0.2.8"), addresses(resolver.lookup("bogus6.test")));
        DnssecHostResolver.Resolution v6 = resolver.lookup("partial6.test", DnssecHostResolver.Families.IPV6);
        assertEquals(List.of("2001:db8:0:0:0:0:0:7"), addresses(v6));
        assertTrue(v6.secure());
        assertThrows(UnknownHostException.class, () -> resolver.lookup("v4.test", DnssecHostResolver.Families.IPV6));
        assertThrows(UnknownHostException.class, () -> resolver.lookup("partial.test", DnssecHostResolver.Families.IPV6));
        assertThrows(UnknownHostException.class, () -> resolver.lookup("partial6.test", DnssecHostResolver.Families.IPV4));
    }

    @Test
    void bothFamiliesTakeOneFamilysAnswerWhenTheOtherQueryFailsButNeverABogusOne() throws Exception {
        java.util.Map<String, byte[]> responses = SignedZones.responses();
        DnssecHostResolver resolver = SignedZones.resolver(responses);
        DnssecHostResolver.Resolution v4 = resolver.lookupAll("partial.test");
        assertEquals(List.of("192.0.2.7"), addresses(v4));
        assertFalse(v4.secure(), "an answer missing for IPv6 is not proven absent");
        DnssecHostResolver.Resolution v6 = resolver.lookup("partial6.test", DnssecHostResolver.Families.BOTH);
        assertEquals(List.of("2001:db8:0:0:0:0:0:7"), addresses(v6));
        assertFalse(v6.secure());
        assertThrows(DnssecValidationException.class, () -> resolver.lookupAll("bogus6.test"));
        // Not kept: once the IPv6 query answers, both families are there.
        SignedZones.putAaaa(responses, "partial.test.", 7);
        DnssecHostResolver.Resolution both = resolver.lookupAll("partial.test");
        assertEquals(List.of("192.0.2.7", "2001:db8:0:0:0:0:0:7"), addresses(both));
        assertTrue(both.secure());
        // A name neither of whose queries answers fails.
        assertThrows(UnknownHostException.class, () -> resolver.lookupAll("nowhere.test"));
    }

    @Test
    void twoFamiliesAreSecureOnlyIfBothAnswersAreAndTheShortestTtlCounts() {
        List<DnsRecord> v4Records = List.of(a("x.test.", 192, 0, 2, 1));
        // (The record's type does not matter to the combination.)
        List<DnsRecord> v6Records = List.of(a("x.test.", 192, 0, 2, 2));
        DnssecValidator.Answer v4 = new DnssecValidator.Answer(v4Records, true, 300);
        DnssecValidator.Answer v4Insecure = new DnssecValidator.Answer(v4Records, false, 300);
        DnssecValidator.Answer v6 = new DnssecValidator.Answer(v6Records, true, 120);
        DnssecValidator.Answer v6Insecure = new DnssecValidator.Answer(v6Records, false, 120);
        DnssecValidator.Answer noneProven = new DnssecValidator.Answer(List.of(), true, 60);
        DnssecValidator.Answer noneUnproven = new DnssecValidator.Answer(List.of(), false, 60);
        assertTrue(DnssecHostResolver.secure(v4, v6, true));
        assertFalse(DnssecHostResolver.secure(v4, v6Insecure, true), "an unvalidated IPv6 answer");
        assertFalse(DnssecHostResolver.secure(v4Insecure, v6, true), "an unvalidated IPv4 answer");
        assertTrue(DnssecHostResolver.secure(v4, noneProven, true));
        assertFalse(DnssecHostResolver.secure(v4, noneUnproven, true), "an unproven absence of IPv6 addresses");
        assertFalse(DnssecHostResolver.secure(noneUnproven, v6, true), "an unproven absence of IPv4 addresses");
        // lookup: the IPv4 answer alone, or the IPv6 one asked for after an empty IPv4 one.
        assertTrue(DnssecHostResolver.secure(v4, null, false));
        assertFalse(DnssecHostResolver.secure(null, v6Insecure, false), "IPv6 alone");
        assertTrue(DnssecHostResolver.secure(null, v6, false));
        assertEquals(120, DnssecHostResolver.ttl(null, v6));
        assertFalse(DnssecHostResolver.secure(v4Insecure, null, false));
        assertTrue(DnssecHostResolver.secure(noneUnproven, v6, false));
        assertFalse(DnssecHostResolver.secure(noneProven, v6Insecure, false));
        assertEquals(120, DnssecHostResolver.ttl(v4, v6));
        assertEquals(100, DnssecHostResolver.ttl(new DnssecValidator.Answer(v4Records, true, 100), v6));
        assertEquals(300, DnssecHostResolver.ttl(v4, noneProven), "an empty answer's TTL says nothing");
        assertEquals(120, DnssecHostResolver.ttl(noneProven, v6));
        assertEquals(300, DnssecHostResolver.ttl(v4, null));
    }

    private static List<String> addresses(DnssecHostResolver.Resolution r) {
        return r.addresses().stream().map(java.net.InetAddress::getHostAddress).toList();
    }

    @Test
    void nonexistentNamesAndLiteralsResolveSensibly() throws Exception {
        UnknownHostException e = assertThrows(UnknownHostException.class, () -> resolver().lookup("missing.test"));
        assertFalse(e instanceof DnssecValidationException);
        assertEquals("127.0.0.1", resolver().resolve("127.0.0.1", 80).getAddress().getHostAddress());
        assertTrue(resolver().resolve("localhost", 80).getAddress().isLoopbackAddress());
    }
}

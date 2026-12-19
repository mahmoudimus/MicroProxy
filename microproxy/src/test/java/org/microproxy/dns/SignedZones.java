package org.microproxy.dns;

import static org.microproxy.dns.DnsTestSupport.a;
import static org.microproxy.dns.DnsTestSupport.nsec;
import static org.microproxy.dns.DnsTestSupport.response;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Map;

/**
 * A signed {@code test.} zone, for tests outside this package: {@code dual.test} has an IPv4
 * ({@code 192.0.2.5}) and an IPv6 ({@code 2001:db8::5}) address, {@code v4.test} an IPv4 one
 * ({@code 192.0.2.4}) and, provably, no IPv6 one, {@code v6.test} an IPv6 one ({@code
 * 2001:db8::6}) and, provably, no IPv4 one. {@code partial.test} has an IPv4 address ({@code
 * 192.0.2.7}) and no answer at all for IPv6 (its query fails), {@code partial6.test} the mirror
 * ({@code 2001:db8::7}), and {@code bogus6.test} an IPv4 address ({@code 192.0.2.8}) and a forged
 * IPv6 one.
 */
public final class SignedZones {

    private static final long NOW = Instant.parse("2026-06-01T00:00:00Z").getEpochSecond();
    private static final long INCEPTION = NOW - 3600;
    private static final long EXPIRATION = NOW + 3600;

    private static final DnsTestSupport.Zone ROOT = DnsTestSupport.zone(".");
    private static final DnsTestSupport.Zone TEST = DnsTestSupport.zone("test.");

    private SignedZones() {}

    /** {@return a resolver that asks the zone, and validates its answers} */
    public static DnssecHostResolver resolver() {
        return resolver(responses());
    }

    /** A resolver that asks {@code responses}, as they are at each query. */
    static DnssecHostResolver resolver(Map<String, byte[]> responses) {
        return DnssecHostResolver.builder()
                .transport(DnsTestSupport.replay(responses))
                .trustAnchors(List.of(ROOT.trustAnchor()))
                .policy(DnssecHostResolver.Policy.REJECT_BOGUS)
                .clock(Clock.fixed(Instant.ofEpochSecond(NOW), ZoneOffset.UTC))
                .build();
    }

    /** Adds a signed {@code 2001:db8::<last>} as the IPv6 answer of {@code name}. */
    static void putAaaa(Map<String, byte[]> responses, String name, int last) {
        put(responses, name, DnsRecord.AAAA, signed(TEST, List.of(aaaa(name, last))), List.of());
    }

    /** The zone's answers, which a test may add to. */
    static Map<String, byte[]> responses() {
        DnsTestSupport.Zone root = ROOT;
        DnsTestSupport.Zone test = TEST;
        Map<String, byte[]> responses = new java.util.concurrent.ConcurrentHashMap<>();
        put(responses, ".", DnsRecord.DNSKEY, signed(root, List.of(root.dnskey())), List.of());
        put(responses, "test.", DnsRecord.DS, signed(root, List.of(test.ds())), List.of());
        put(responses, "test.", DnsRecord.DNSKEY, signed(test, List.of(test.dnskey())), List.of());
        put(responses, "dual.test.", DnsRecord.A, signed(test, List.of(a("dual.test.", 192, 0, 2, 5))), List.of());
        put(responses, "dual.test.", DnsRecord.AAAA, signed(test, List.of(aaaa("dual.test.", 5))), List.of());
        put(responses, "v4.test.", DnsRecord.A, signed(test, List.of(a("v4.test.", 192, 0, 2, 4))), List.of());
        put(responses, "v4.test.", DnsRecord.AAAA, List.of(),
                signed(test, List.of(nsec("v4.test.", "v6.test.", DnsRecord.A, DnsRecord.RRSIG, DnsRecord.NSEC))));
        put(responses, "v6.test.", DnsRecord.AAAA, signed(test, List.of(aaaa("v6.test.", 6))), List.of());
        put(responses, "v6.test.", DnsRecord.A, List.of(),
                signed(test, List.of(nsec("v6.test.", "zz.test.", DnsRecord.AAAA, DnsRecord.RRSIG, DnsRecord.NSEC))));
        put(responses, "partial.test.", DnsRecord.A, signed(test, List.of(a("partial.test.", 192, 0, 2, 7))),
                List.of());
        putAaaa(responses, "partial6.test.", 7);
        put(responses, "bogus6.test.", DnsRecord.A, signed(test, List.of(a("bogus6.test.", 192, 0, 2, 8))), List.of());
        // (Signed for 2001:db8::8, answering 2001:db8::9.)
        List<DnsRecord> forged = new java.util.ArrayList<>(List.of(aaaa("bogus6.test.", 9)));
        forged.add(test.sign(List.of(aaaa("bogus6.test.", 8)), INCEPTION, EXPIRATION));
        put(responses, "bogus6.test.", DnsRecord.AAAA, forged, List.of());
        return responses;
    }

    /** {@code 2001:db8::<last>}. */
    private static DnsRecord aaaa(String name, int last) {
        byte[] rdata = new byte[16];
        rdata[0] = 0x20;
        rdata[1] = 0x01;
        rdata[2] = 0x0d;
        rdata[3] = (byte) 0xb8;
        rdata[15] = (byte) last;
        return new DnsRecord(DnsName.parse(name), DnsRecord.AAAA, 1, 300, rdata);
    }

    private static List<DnsRecord> signed(DnsTestSupport.Zone zone, List<DnsRecord> rrset) {
        return DnsTestSupport.with(rrset, zone.sign(rrset, INCEPTION, EXPIRATION));
    }

    private static void put(Map<String, byte[]> responses, String name, int type, List<DnsRecord> answer,
            List<DnsRecord> authority) {
        DnsName n = DnsName.parse(name);
        responses.put(DnsTestSupport.key(n, type), response(n, type, 0, answer, authority));
    }
}

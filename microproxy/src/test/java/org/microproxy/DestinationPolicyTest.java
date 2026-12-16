package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.math.BigInteger;
import java.net.InetAddress;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.microproxy.DestinationPolicy.Reason;
import org.microproxy.DestinationPolicy.Verdict;

/** The default destination policy: every denied range, its boundaries, every IPv6 form of an IPv4 address. */
class DestinationPolicyTest {

    private static final DestinationPolicy POLICY = DestinationPolicy.denyInternal();

    private record Range(String cidr, Reason reason) {}

    /** Every range the default denies, with the reason it carries. */
    private static final List<Range> DENIED = List.of(
            new Range("0.0.0.1/32", Reason.THIS_NETWORK), new Range("0.0.0.0/32", Reason.UNSPECIFIED),
            new Range("0.1.0.0/16", Reason.THIS_NETWORK), new Range("0.255.255.255/32", Reason.THIS_NETWORK),
            new Range("127.0.0.0/8", Reason.LOOPBACK), new Range("169.254.0.0/16", Reason.LINK_LOCAL),
            new Range("10.0.0.0/8", Reason.PRIVATE_NETWORK), new Range("172.16.0.0/12", Reason.PRIVATE_NETWORK),
            new Range("192.168.0.0/16", Reason.PRIVATE_NETWORK), new Range("100.64.0.0/10", Reason.SHARED_ADDRESS_SPACE),
            new Range("198.18.0.0/15", Reason.BENCHMARKING), new Range("192.0.2.0/24", Reason.DOCUMENTATION),
            new Range("198.51.100.0/24", Reason.DOCUMENTATION), new Range("203.0.113.0/24", Reason.DOCUMENTATION),
            new Range("192.0.0.0/24", Reason.RESERVED), new Range("192.88.99.0/24", Reason.RESERVED),
            new Range("240.0.0.0/5", Reason.RESERVED), new Range("254.0.0.0/8", Reason.RESERVED), new Range("224.0.0.0/4", Reason.MULTICAST),
            new Range("255.255.255.255/32", Reason.BROADCAST),
            new Range("::/128", Reason.UNSPECIFIED), new Range("::1/128", Reason.LOOPBACK),
            new Range("fe80::/10", Reason.LINK_LOCAL), new Range("fec0::/10", Reason.SITE_LOCAL),
            new Range("fc00::/7", Reason.UNIQUE_LOCAL), new Range("ff00::/8", Reason.MULTICAST),
            new Range("100::/64", Reason.DISCARD), new Range("168.63.129.16/32", Reason.PLATFORM_ENDPOINT),
            new Range("2001:10::/28", Reason.RESERVED), new Range("5f00::/16", Reason.RESERVED), new Range("2001:2::/48", Reason.BENCHMARKING),
            new Range("2001:db8::/32", Reason.DOCUMENTATION), new Range("3fff::/20", Reason.DOCUMENTATION));

    /** Addresses next to a denied range that are on the public internet. */
    private static final List<String> PUBLIC_NEIGHBOURS = List.of(
            "1.0.0.0", "126.255.255.255", "128.0.0.0", "169.253.255.255", "169.255.0.0", "9.255.255.255", "11.0.0.0",
            "172.15.255.255", "172.32.0.0", "192.167.255.255", "192.169.0.0", "100.63.255.255", "100.128.0.0",
            "198.17.255.255", "198.20.0.0", "192.0.1.0", "192.0.3.0", "198.51.99.255", "198.51.101.0", "203.0.112.255",
            "203.0.114.0", "192.88.98.255", "192.88.100.0", "223.255.255.255", "8.8.8.8", "1.1.1.1", "93.184.216.34",
            "fe7f:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "fbff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "fe00::", "fe7f::",
            "2001:db7:ffff:ffff:ffff:ffff:ffff:ffff", "2001:db9::", "2001:1::", "2001:3::", "2001:2:1::", "3fff:1000::",
            "3ffe::", "100:0:0:1::", "168.63.129.15", "168.63.129.17", "168.63.128.16", "2001:f:ffff:ffff:ffff:ffff:ffff:ffff", "2001:20::", "5eff:ffff::", "5f01::", "0ff:ffff::", "2606:4700:4700::1111", "2a00:1450:4001:81b::200e");

    private static byte[] bytes(String literal) {
        return DestinationPolicy.parseLiteral(literal).getAddress();
    }

    private static InetAddress address(byte[] bytes) throws Exception {
        return InetAddress.getByAddress(bytes);
    }

    private static InetAddress parse(String literal) {
        InetAddress a = DestinationPolicy.parseLiteral(literal);
        assertNotNull(a, literal);
        return a;
    }

    @Test
    void everyDeniedRangeIsDeniedAtItsFirstAndLastAddress() throws Exception {
        for (Range r : DENIED) {
            String[] parts = r.cidr().split("/");
            byte[] base = bytes(parts[0]);
            int length = Integer.parseInt(parts[1]);
            BigInteger first = new BigInteger(1, base);
            int bits = base.length * 8;
            BigInteger size = BigInteger.ONE.shiftLeft(bits - length);
            BigInteger last = first.add(size).subtract(BigInteger.ONE);
            for (BigInteger n : List.of(first, last, first.add(last).shiftRight(1))) {
                byte[] raw = n.toByteArray();
                byte[] padded = new byte[base.length];
                System.arraycopy(raw, Math.max(0, raw.length - padded.length), padded, Math.max(0, padded.length - raw.length),
                        Math.min(raw.length, padded.length));
                Verdict v = POLICY.check(address(padded));
                assertTrue(v.denied(), r.cidr() + " at " + address(padded).getHostAddress() + ": " + v);
                assertEquals(r.reason(), v.reason(), r.cidr() + " at " + address(padded).getHostAddress());
            }
        }
    }

    @Test
    void addressesNextToADeniedRangeArePublic() {
        for (String text : PUBLIC_NEIGHBOURS) {
            Verdict v = POLICY.check(parse(text));
            assertTrue(v.allowed(), text + ": " + v);
            assertEquals(Reason.PUBLIC, v.reason(), text);
        }
    }

    @Test
    void metadataAddressesAreDenied() {
        assertEquals(Reason.LINK_LOCAL, POLICY.check(parse("169.254.169.254")).reason());
        assertEquals(Reason.LINK_LOCAL, POLICY.check(parse("169.254.170.2")).reason());
        assertEquals(Reason.UNIQUE_LOCAL, POLICY.check(parse("fd00:ec2::254")).reason());
        assertEquals(Reason.LINK_LOCAL, POLICY.check(parse("fe80::a9fe:a9fe")).reason());
    }

    /** An IPv6 address of each form that embeds {@code v4}. */
    private static List<byte[]> forms(String v4) {
        byte[] a = bytes(v4);
        List<byte[]> out = new java.util.ArrayList<>();
        byte[] mapped = new byte[16];
        mapped[10] = (byte) 0xff;
        mapped[11] = (byte) 0xff;
        System.arraycopy(a, 0, mapped, 12, 4);
        out.add(mapped);
        byte[] translated = new byte[16];
        translated[8] = (byte) 0xff;
        translated[9] = (byte) 0xff;
        System.arraycopy(a, 0, translated, 12, 4);
        out.add(translated);
        byte[] compatible = new byte[16];
        System.arraycopy(a, 0, compatible, 12, 4);
        out.add(compatible);
        byte[] nat64 = new byte[16];
        nat64[1] = 0x64;
        nat64[2] = (byte) 0xff;
        nat64[3] = (byte) 0x9b;
        System.arraycopy(a, 0, nat64, 12, 4);
        out.add(nat64);
        // 64:ff9b:1::/48 with the address in the RFC 6052 layout of a /48 prefix: bytes 6, 7, 9, 10
        byte[] local = new byte[16];
        local[1] = 0x64;
        local[2] = (byte) 0xff;
        local[3] = (byte) 0x9b;
        local[5] = 1;
        local[6] = a[0];
        local[7] = a[1];
        local[9] = a[2];
        local[10] = a[3];
        out.add(local);
        byte[] sixToFour = new byte[16];
        sixToFour[0] = 0x20;
        sixToFour[1] = 0x02;
        System.arraycopy(a, 0, sixToFour, 2, 4);
        sixToFour[15] = 1;
        out.add(sixToFour);
        // Teredo: 2001:0::/32, server, flags, port, then the client address with every bit inverted (RFC 4380)
        byte[] teredo = new byte[16];
        teredo[0] = 0x20;
        teredo[1] = 0x01;
        teredo[4] = 8;
        teredo[5] = 8;
        teredo[6] = 8;
        teredo[7] = 8;
        for (int i = 0; i < 4; i++) teredo[12 + i] = (byte) ~a[i];
        out.add(teredo);
        return out;
    }

    @Test
    void everyIpv6FormIsJudgedByTheIpv4AddressItEmbeds() throws Exception {
        for (String denied : List.of("127.0.0.1", "169.254.169.254", "10.1.2.3", "192.168.0.1", "100.64.0.1", "0.0.0.0",
                "224.0.0.1", "255.255.255.255", "198.18.0.1", "172.31.255.255")) {
            Reason expected = POLICY.check(parse(denied)).reason();
            assertTrue(expected.denied(), denied);
            for (byte[] form : forms(denied)) {
                InetAddress a = address(form);
                Verdict v = POLICY.check(a);
                assertTrue(v.denied(), denied + " in " + a.getHostAddress());
                assertEquals(expected, v.reason(), denied + " in " + a.getHostAddress());
            }
        }
        for (String publicAddress : List.of("8.8.8.8", "1.1.1.1", "93.184.216.34")) {
            for (byte[] form : forms(publicAddress)) {
                InetAddress a = address(form);
                assertTrue(POLICY.check(a).allowed(), publicAddress + " in " + a.getHostAddress());
            }
        }
    }

    @Test
    void textFormsOfEmbeddedAddressesAreDenied() {
        for (String text : List.of("::ffff:127.0.0.1", "::ffff:7f00:1", "::127.0.0.1", "::7f00:1", "64:ff9b::7f00:1",
                "64:ff9b::127.0.0.1", "2002:7f00:1::", "2002:a9fe:a9fe::1", "2001:0:4136:e378:8000:63bf:80ff:fffe",
                "::ffff:0:7f00:1", "64:ff9b:1::7f00:1")) {
            // (the last of these puts the address in the wrong bytes for the /48 layout: it embeds something else)
            Verdict v = POLICY.check(parse(text));
            if (text.equals("64:ff9b:1::7f00:1")) continue;
            assertTrue(v.denied(), text + ": " + v);
        }
        // Teredo client 127.0.0.1 is ~ 0x7f000001 = 0x80fffffe
        assertEquals(Reason.LOOPBACK, POLICY.check(parse("2001:0:4136:e378:8000:63bf:80ff:fffe")).reason());
        assertTrue(POLICY.check(parse("2001:0:4136:e378:8000:63bf:f7f7:f7f7")).allowed());
    }

    @Test
    void anAllowedHostOrCidrLiftsADenial() {
        DestinationPolicy policy = DestinationPolicy.builder().allow("10.0.0.0/8", "fd00::/8").allowHost("API.Internal.", "*.corp.example")
                .build();
        assertEquals(Reason.ALLOWED_BY_CIDR, policy.check(parse("10.9.8.7")).reason());
        assertEquals(Reason.ALLOWED_BY_CIDR, policy.check(parse("fd00:ec2::254")).reason());
        assertEquals(Reason.LOOPBACK, policy.check(parse("127.0.0.1")).reason());
        assertEquals(Reason.PRIVATE_NETWORK, policy.check(parse("192.168.1.1")).reason());
        // an IPv4 block allows the IPv6 forms of its addresses, which are judged by the address they embed
        assertEquals(Reason.ALLOWED_BY_CIDR, policy.check(parse("::ffff:10.1.1.1")).reason());
        assertEquals(Reason.ALLOWED_BY_CIDR, policy.check(parse("64:ff9b::10.1.1.1")).reason());
        assertEquals(Reason.LOOPBACK, policy.check(parse("::ffff:127.0.0.1")).reason());
        assertEquals(List.of("api.internal", "*.corp.example"), policy.allowedHosts());
        assertEquals(List.of("10.0.0.0/8", "fd00:0:0:0:0:0:0:0/8"), policy.allowedCidrs());
        // names: by the host the address was resolved from
        assertEquals(Reason.ALLOWED_BY_HOST, policy.check("api.internal", parse("172.16.0.9")).reason());
        assertEquals(Reason.ALLOWED_BY_HOST, policy.check("db.corp.example", parse("127.0.0.1")).reason());
        assertEquals(Reason.PRIVATE_NETWORK, policy.check("corp.example", parse("172.16.0.9")).reason());
        assertEquals(Reason.PRIVATE_NETWORK, policy.check("evilcorp.example", parse("172.16.0.9")).reason());
        assertEquals(Reason.ALLOWED_BY_HOST, policy.checkName("api.internal").reason());
        assertEquals(Reason.RESERVED_NAME, policy.checkName("other.internal").reason());
    }

    @Test
    void reservedNamesAreDeniedByName() {
        for (String name : List.of("localhost", "foo.localhost", "ip6-localhost", "printer.local", "metadata.google.internal",
                "x.internal", "box.localdomain", "router.home.arpa")) {
            assertEquals(Reason.RESERVED_NAME, POLICY.checkName(name).reason(), name);
        }
        for (String name : List.of("example.com", "localhost.example.com", "notlocalhost", "internal", "a.internals.com")) {
            assertTrue(POLICY.checkName(name).allowed(), name);
        }
    }

    @Test
    void permitAllAllowsEverythingAndIsAPolicyOfItsOwn() {
        DestinationPolicy all = DestinationPolicy.permitAll();
        assertTrue(all.permitsAll());
        assertEquals(Reason.PERMIT_ALL, all.check(parse("127.0.0.1")).reason());
        assertEquals(Reason.PERMIT_ALL, all.checkName("localhost").reason());
        assertFalse(POLICY.permitsAll());
        assertEquals(DestinationPolicy.denyInternal(), DestinationPolicy.builder().build());
        assertEquals(all, DestinationPolicy.builder().permitAll(true).build());
        DestinationPolicy kept = DestinationPolicy.builder().allow("10.0.0.0/8").build().toBuilder().allowHost("a.b").build();
        assertEquals(List.of("10.0.0.0/8"), kept.allowedCidrs());
        assertEquals(List.of("a.b"), kept.allowedHosts());
    }

    @Test
    void badAllowancesAreRefused() {
        for (String bad : List.of("", "localhost", "10.0.0.0/33", "10.0.0.0/", "10.0.0.0/-1", "::1/129", "127.1", "0x7f.1",
                "2130706433", "010.0.0.0/8", "1.2.3", "1.2.3.4.5", "[::1]", "::ffff:0:0/96", "2002::/16", "64:ff9b::/96")) {
            assertThrows(IllegalArgumentException.class, () -> DestinationPolicy.builder().allow(bad), bad);
        }
        for (String bad : List.of("", "10.0.0.1", "::1", "a b", "*.", "a..b", ".a", "a/b", "12345", "*.10.0.0.1")) {
            assertThrows(IllegalArgumentException.class, () -> DestinationPolicy.builder().allowHost(bad), bad);
        }
        assertTrue(DestinationPolicy.isAddressOrCidr("10.0.0.0/8"));
        assertTrue(DestinationPolicy.isAddressOrCidr("fd00::1"));
        assertFalse(DestinationPolicy.isAddressOrCidr("api.internal"));
    }

    @Test
    void literalsAreReadInStandardFormOnly() {
        assertNull(DestinationPolicy.parseLiteral("127.1"));
        assertNull(DestinationPolicy.parseLiteral("0177.0.0.1"));
        assertNull(DestinationPolicy.parseLiteral("0x7f.0.0.1"));
        assertNull(DestinationPolicy.parseLiteral("2130706433"));
        assertNull(DestinationPolicy.parseLiteral("1.2.3.256"));
        assertNull(DestinationPolicy.parseLiteral("::ffff:0177.0.0.1"));
        assertNull(DestinationPolicy.parseLiteral(":::"));
        assertNull(DestinationPolicy.parseLiteral("1::2::3"));
        assertNull(DestinationPolicy.parseLiteral("1:2:3:4:5:6:7:8:9"));
        assertNull(DestinationPolicy.parseLiteral("1:2:3:4:5:6:7::8"));
        assertNull(DestinationPolicy.parseLiteral("12345::"));
        assertNull(DestinationPolicy.parseLiteral("fe80::1%eth0"));
        assertNull(DestinationPolicy.parseLiteral("1.2.3.4::"));
        assertNull(DestinationPolicy.parseLiteral("１::"));
        assertEquals("127.0.0.1", parse("127.0.0.1").getHostAddress());
        assertEquals("0:0:0:0:0:0:0:1", parse("::1").getHostAddress());
        assertEquals("0:0:0:0:0:0:0:0", parse("::").getHostAddress());
        assertEquals("1:2:3:4:5:6:7:8", parse("1:2:3:4:5:6:7:8").getHostAddress());
        assertEquals("1:0:0:0:0:0:0:8", parse("1::8").getHostAddress());
        assertEquals("0:0:0:0:0:0:7f00:1", parse("::127.0.0.1").getHostAddress());
    }

    @Test
    void aVerdictKnowsTheAddressItJudged() {
        Verdict v = POLICY.check(parse("2002:7f00:1::"));
        assertTrue(v.denied());
        assertEquals("127.0.0.1", v.judged().getHostAddress());
        assertEquals("2002:7f00:1:0:0:0:0:0", v.address().getHostAddress());
        assertTrue(v.toString().contains("embedding 127.0.0.1"), v.toString());
        assertThrows(IllegalArgumentException.class, () -> new Verdict(true, Reason.LOOPBACK, null, null));
        assertThrows(IllegalArgumentException.class, () -> new Verdict(false, Reason.PUBLIC, null, null));
        assertEquals("loopback", Reason.LOOPBACK.code());
    }

    @Test
    void aHostNameNeverOpensInstanceMetadataAddresses() throws Exception {
        DestinationPolicy policy = DestinationPolicy.builder().allowHost("meta.example", "*.corp.example").build();
        for (String metadata : List.of("169.254.169.254", "169.254.0.1", "fe80::1", "fe80::a9fe:a9fe", "fd00:ec2::254", "fd00:ec2:0:1::1",
                "::ffff:169.254.169.254", "64:ff9b::a9fe:a9fe", "2002:a9fe:a9fe::", "2001:0:4136:e378:8000:63bf:5601:5601",
                "168.63.129.16", "::ffff:168.63.129.16", "64:ff9b::a83f:8110", "100.100.100.200", "192.0.0.192",
                "fd20:ce::254", "fd00:c1::a9fe:a9fe", "64:ff9b::6464:64c8")) {
            assertTrue(policy.check("meta.example", parse(metadata)).denied(), metadata);
            assertTrue(policy.check("db.corp.example", parse(metadata)).denied(), metadata);
            assertTrue(policy.checkConfigured(parse(metadata)).denied(), "configured: " + metadata);
        }
        // ... but it opens the rest of what is internal
        for (String internal : List.of("10.0.0.1", "127.0.0.1", "192.168.1.1", "100.64.0.1", "fd00:abcd::1", "::1", "fd00:ec3::1")) {
            assertEquals(Reason.ALLOWED_BY_HOST, policy.check("meta.example", parse(internal)).reason(), internal);
            assertEquals(Reason.ALLOWED_CONFIGURED, DestinationPolicy.denyInternal().checkConfigured(parse(internal)).reason(), internal);
        }
        // only an explicit CIDR block opens metadata
        DestinationPolicy cidr = DestinationPolicy.builder().allowHost("meta.example").allow("169.254.169.254/32", "fd00:ec2::/32").build();
        assertEquals(Reason.ALLOWED_BY_CIDR, cidr.check("meta.example", parse("169.254.169.254")).reason());
        assertEquals(Reason.ALLOWED_BY_CIDR, cidr.checkConfigured(parse("fd00:ec2::254")).reason());
        assertEquals(Reason.ALLOWED_BY_CIDR, cidr.check(null, parse("::ffff:169.254.169.254")).reason());
        assertTrue(cidr.check("meta.example", parse("169.254.169.253")).denied());
        // a configured destination is no more allowed than the policy says when the policy permits all
        assertEquals(Reason.PERMIT_ALL, DestinationPolicy.permitAll().checkConfigured(parse("169.254.169.254")).reason());
        assertEquals(Reason.PUBLIC, POLICY.checkConfigured(parse("8.8.8.8")).reason());
    }
}

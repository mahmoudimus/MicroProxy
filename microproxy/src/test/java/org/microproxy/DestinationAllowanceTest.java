package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.InetAddress;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.microproxy.DestinationPolicy.Allowance;
import org.microproxy.DestinationPolicy.Reason;
import org.microproxy.DestinationPolicy.Verdict;
import org.microproxy.http.DefaultHttpRequest;
import org.microproxy.http.HttpMethod;
import org.microproxy.http.HttpVersion;

/**
 * Per-exchange {@link DestinationPolicy.Allowance} semantics: private/internal ranges opened with
 * {@link Reason#ALLOWED_BY_EXCHANGE}, forbidden ranges (instance metadata, link-local, loopback,
 * unspecified) and denylists never opened, the embedded-IPv4 rule preserved, {@code CONNECT} IP
 * literals, and {@link HttpFiltersChain} / {@link HttpFiltersBuilder} plumbing.
 */
class DestinationAllowanceTest {

    private static final DestinationPolicy DEFAULT = DestinationPolicy.denyInternal();

    private static InetAddress parse(String literal) {
        InetAddress a = DestinationPolicy.parseLiteral(literal);
        assertNotNull(a, literal);
        return a;
    }

    @Test
    void allowanceOpensPrivateAndAllowedInternalRangesWithDedicatedReason() {
        Allowance extra = Allowance.of("10.0.0.0/8", "172.16.0.0/12", "192.168.10.0/24",
                "100.64.0.0/10", "fd00:1234::/32");
        for (String ip : List.of("10.1.2.3", "172.16.5.6", "192.168.10.42", "100.64.1.1", "fd00:1234::9")) {
            Verdict without = DEFAULT.check(parse(ip));
            assertTrue(without.denied(), ip);

            Verdict with = DEFAULT.check(parse(ip), extra);
            assertTrue(with.allowed(), ip + ": " + with);
            assertEquals(Reason.ALLOWED_BY_EXCHANGE, with.reason(), ip);
            assertTrue(with.byAllowance(), ip);
            assertFalse(Reason.ALLOWED_BY_EXCHANGE.denied());
            assertEquals("allowed_by_exchange", Reason.ALLOWED_BY_EXCHANGE.code());
        }
        // Addresses outside the allowance stay denied
        assertEquals(Reason.PRIVATE_NETWORK, DEFAULT.check(parse("192.168.11.1"), extra).reason());
        assertEquals(Reason.UNIQUE_LOCAL, DEFAULT.check(parse("fd00:9999::1"), extra).reason());

        // Public addresses stay PUBLIC, and bootstrap allowances take precedence
        assertEquals(Reason.PUBLIC, DEFAULT.check(parse("93.184.216.34"), extra).reason());
        DestinationPolicy bootstrap = DestinationPolicy.builder()
                .allow("10.1.0.0/16")
                .allowHost("corp.example")
                .build();
        assertEquals(Reason.ALLOWED_BY_CIDR, bootstrap.check(parse("10.1.2.3"), extra).reason());
        assertEquals(Reason.ALLOWED_BY_HOST, bootstrap.check("corp.example", parse("10.2.3.4"), extra).reason());
        assertEquals(Reason.ALLOWED_BY_EXCHANGE, bootstrap.check("other.example", parse("10.2.3.4"), extra).reason());
    }

    @Test
    void allowanceNeverOpensMetadataLinkLocalLoopbackOrUnspecified() {
        Allowance everything = Allowance.of("0.0.0.0/0", "::/0");
        Allowance explicit = Allowance.of(
                "169.254.169.254/32", "169.254.0.0/16", "168.63.129.16/32",
                "fe80::/10", "fd00:ec2::/32", "fd00::/8", "100.64.0.0/10", "192.0.0.0/24",
                "127.0.0.0/8", "::1/128", "0.0.0.0/8", "::/128");
        List<String> forbidden = List.of(
                "169.254.169.254", "169.254.170.2", "169.254.0.1",
                "168.63.129.16",
                "fe80::1", "fe80::a9fe:a9fe",
                "fd00:ec2::254", "fd00:ec2:0:1::1",
                "100.100.100.200", "192.0.0.192", "fd20:ce::254", "fd00:c1::a9fe:a9fe", "::ffff:100.100.100.200",
                "127.0.0.1", "127.0.0.2", "127.255.255.254", "::1",
                "0.0.0.0", "0.1.2.3", "::",
                // IPv6 embeddings of metadata, platform endpoint, loopback, and unspecified
                "::ffff:169.254.169.254", "64:ff9b::a9fe:a9fe", "2002:a9fe:a9fe::1",
                "2001:0:4136:e378:8000:63bf:5601:5601", // Teredo embedding 169.254.169.254
                "::ffff:168.63.129.16", "64:ff9b::a83f:8110",
                "::ffff:127.0.0.1", "::127.0.0.1", "64:ff9b::7f00:1", "2002:7f00:1::",
                "2001:0:4136:e378:8000:63bf:80ff:fffe", // Teredo embedding 127.0.0.1
                "::ffff:0.0.0.0", "64:ff9b::0.0.0.1");
        for (Allowance a : List.of(everything, explicit)) {
            for (String ip : forbidden) {
                Verdict v = DEFAULT.check(parse(ip), a);
                assertTrue(v.denied(), a + " must never open " + ip + ", got " + v);
            }
        }
        // Broad supernets still open non-forbidden private/ULA addresses
        assertEquals(Reason.ALLOWED_BY_EXCHANGE, DEFAULT.check(parse("10.1.2.3"), everything).reason());
        assertEquals(Reason.ALLOWED_BY_EXCHANGE, DEFAULT.check(parse("fd00:ec3::1"), explicit).reason());
        assertEquals(Reason.UNIQUE_LOCAL, DEFAULT.check(parse("fd00:ec2::254"), explicit).reason());
    }

    @Test
    void allowanceNeverOpensDenylistedBlocksOrHosts() {
        DestinationPolicy policy = DestinationPolicy.builder()
                .deny("10.1.0.0/16", "fd00:dead::/32")
                .denyHost("auth.platform.example", "*.internal-api.example")
                .build();
        Allowance extra = Allowance.of("10.0.0.0/8", "fd00::/8");

        assertEquals(Reason.OWN_PLATFORM, policy.check(parse("10.1.2.3"), extra).reason());
        assertEquals(Reason.OWN_PLATFORM, policy.check(parse("::ffff:10.1.2.3"), extra).reason());
        assertEquals(Reason.OWN_PLATFORM, policy.check(parse("64:ff9b::10.1.2.3"), extra).reason());
        assertEquals(Reason.OWN_PLATFORM, policy.check(parse("fd00:dead::1"), extra).reason());
        assertEquals(Reason.OWN_PLATFORM, policy.check("auth.platform.example", parse("10.2.3.4"), extra).reason());
        assertEquals(Reason.OWN_PLATFORM, policy.check("v1.internal-api.example", parse("10.2.3.4"), extra).reason());

        // Non-denylisted address and name within the allowance succeed
        assertEquals(Reason.ALLOWED_BY_EXCHANGE, policy.check("app.example", parse("10.2.3.4"), extra).reason());
        assertEquals(Reason.ALLOWED_BY_EXCHANGE, policy.check(parse("fd00:beef::1"), extra).reason());
    }

    @Test
    void embeddedIpv4RuleHoldsForAllowance() {
        Allowance ipv4Block = Allowance.of("10.1.0.0/16");
        Allowance ipv6All = Allowance.of("::/0", "2000::/3");
        // All IPv6 forms embedding 10.1.2.3 (0x0a010203; inverted for Teredo: 0xf5fefdfc)
        List<String> formsOf10_1_2_3 = List.of(
                "::ffff:10.1.2.3",
                "::ffff:0:10.1.2.3",
                "::10.1.2.3",
                "64:ff9b::10.1.2.3",
                "64:ff9b:1:a01:2:300::",
                "2002:a01:203::1",
                "2001:0:4136:e378:8000:63bf:f5fe:fdfc");
        for (String form : formsOf10_1_2_3) {
            Verdict byV4 = DEFAULT.check(parse(form), ipv4Block);
            assertEquals(Reason.ALLOWED_BY_EXCHANGE, byV4.reason(), "IPv4 block allows " + form);
            assertEquals("10.1.2.3", byV4.judged().getHostAddress(), form);

            Verdict byV6 = DEFAULT.check(parse(form), ipv6All);
            assertEquals(Reason.PRIVATE_NETWORK, byV6.reason(), "IPv6 block must never allow embedded IPv4 " + form);
        }

        // Embedded-IPv4 CIDR forms, host names, and malformed strings are rejected at construction
        for (String bad : List.of("", "localhost", "api.internal", "10.0.0.0/33", "10.0.0.0/",
                "127.1", "0x7f.1", "::ffff:10.0.0.0/104", "2002::/16", "64:ff9b::/96", "[::1]")) {
            assertThrows(IllegalArgumentException.class, () -> Allowance.of(bad), bad);
        }
    }

    @Test
    void connectIpLiteralChecksRespectExchangeAllowanceAndNeverOpenForbiddenRanges() {
        DestinationPolicy policy = DestinationPolicy.builder().deny("10.1.0.0/16").build();
        Allowance extra = Allowance.of("0.0.0.0/0", "::/0");

        assertFalse(policy.allowsConnectLiteral(parse("10.2.3.4")));
        assertTrue(policy.allowsConnectLiteral(parse("10.2.3.4"), extra));
        assertTrue(policy.allowsConnectLiteral(parse("::ffff:10.2.3.4"), extra));
        assertFalse(policy.allowsConnectLiteral(parse("::ffff:10.2.3.4"), Allowance.of("::/0")));
        assertTrue(policy.allowsConnectLiteral(parse("fd00:1234::1"), extra));

        // Forbidden ranges and denylist are never opened as CONNECT literals
        assertFalse(policy.allowsConnectLiteral(parse("10.1.2.3"), extra));
        assertFalse(policy.allowsConnectLiteral(parse("169.254.169.254"), extra));
        assertFalse(policy.allowsConnectLiteral(parse("168.63.129.16"), extra));
        assertFalse(policy.allowsConnectLiteral(parse("fd00:ec2::254"), extra));
        assertFalse(policy.allowsConnectLiteral(parse("fe80::1"), extra));
        assertFalse(policy.allowsConnectLiteral(parse("127.0.0.1"), extra));
        assertFalse(policy.allowsConnectLiteral(parse("::1"), extra));
        assertFalse(policy.allowsConnectLiteral(parse("0.0.0.0"), extra));
    }

    @Test
    void allowanceValueSemanticsAndFilterChainAndBuilder() {
        assertTrue(Allowance.NONE.isEmpty());
        assertEquals(Allowance.NONE, Allowance.of());
        assertEquals(Allowance.NONE, Allowance.of(List.of()));

        Allowance a = Allowance.of("10.1.0.0/16", "10.1.0.1/16");
        assertEquals(List.of("10.1.0.0/16"), a.cidrs(), "masked and deduplicated");
        Allowance b = Allowance.of("172.16.0.0/12");
        Allowance union = a.plus(b);
        assertEquals(List.of("10.1.0.0/16", "172.16.0.0/12"), union.cidrs());
        assertEquals(a, a.plus(null));
        assertEquals(a, a.plus(Allowance.NONE));
        assertEquals(b, Allowance.NONE.plus(b));
        assertNotEquals(a, b);

        // Default HttpFilters hook returns NONE
        assertEquals(Allowance.NONE, HttpFiltersAdapter.NOOP_FILTER.destinationAllowance());

        // HttpFiltersBuilder combines repeated calls
        HttpFiltersBuilder.Built built = HttpFilters.builder()
                .destinationAllowance("10.1.0.0/16")
                .destinationAllowance(b)
                .build();
        assertEquals(union, built.destinationAllowance());

        // HttpFiltersChain unions member allowances (and tolerates null/NONE)
        HttpFiltersSource s1 = (req, ctx) -> new HttpFilters() {
            @Override
            public Allowance destinationAllowance() {
                return null;
            }
        };
        HttpFiltersSource s2 = (req, ctx) -> new HttpFilters() {
            @Override
            public Allowance destinationAllowance() {
                return a;
            }
        };
        HttpFiltersSource s3 = (req, ctx) -> new HttpFilters() {
            @Override
            public Allowance destinationAllowance() {
                return b;
            }
        };
        HttpFilters chained = HttpFiltersChain.of(s1, s2, s3)
                .filterRequest(new DefaultHttpRequest(HttpVersion.HTTP_1_1, HttpMethod.GET, "http://example.com/"), null);
        assertEquals(union, chained.destinationAllowance());
    }
}

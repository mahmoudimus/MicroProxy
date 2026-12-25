package org.microproxy.impl;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.UnknownHostException;
import java.text.Normalizer;
import java.util.ArrayList;
import java.util.List;
import java.util.Random;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.Test;
import org.microproxy.DestinationPolicy;
import org.microproxy.DestinationPolicy.Reason;
import org.microproxy.HostResolver;
import org.microproxy.stats.StatsRegistry;

/** The guard's behaviour over time (rebinding), at the connect, and for the proxy itself; and a fuzz of host strings. */
class DestinationGuardTest {

    private static DestinationGuard guard(DestinationPolicy policy) {
        return DestinationCorpusTest.guard(policy);
    }

    private static InetAddress ip(String text) {
        try {
            return InetAddress.getByName(text);
        } catch (UnknownHostException e) {
            throw new IllegalArgumentException(e);
        }
    }

    @Test
    void aResolverThatAnswersDifferentlyEachTimeNeverGetsThroughOnALaterAnswer() throws Exception {
        AtomicInteger calls = new AtomicInteger();
        List<String> answers = List.of("93.184.216.34", "127.0.0.1", "93.184.216.34", "169.254.169.254", "10.0.0.1",
                "::1", "fd00:ec2::254", "::ffff:127.0.0.1", "8.8.8.8");
        HostResolver rebinding = (host, port) -> new InetSocketAddress(ip(answers.get(calls.getAndIncrement())), port);
        HostResolver guarded = guard(DestinationPolicy.denyInternal()).around(rebinding);
        List<Boolean> allowed = new ArrayList<>();
        for (int i = 0; i < answers.size(); i++) {
            try {
                InetSocketAddress a = guarded.resolve("rebind.example.com", 443);
                allowed.add(true);
                assertTrue(DestinationPolicy.denyInternal().check(a.getAddress()).allowed(), a.toString());
            } catch (DestinationDeniedException e) {
                allowed.add(false);
            }
        }
        assertEquals(List.of(true, false, true, false, false, false, false, false, true), allowed);
        assertEquals(answers.size(), calls.get(), "every lookup was judged, none was cached");
    }

    /** A name is refused by its first address, whatever the others are; those are judged as they are tried. */
    @Test
    void aNamesFirstAddressDecides() throws Exception {
        java.util.Map<String, List<String>> names = java.util.Map.of("bad.example", List.of("10.0.0.1", "8.8.8.8"),
                "good.example", List.of("8.8.8.8", "10.0.0.1"));
        HostResolver all = new HostResolver() {
            @Override
            public InetSocketAddress resolve(String host, int port) {
                return resolveAll(host, port).getFirst();
            }

            @Override
            public List<InetSocketAddress> resolveAll(String host, int port) {
                return names.get(host).stream().map(a -> new InetSocketAddress(ip(a), port)).toList();
            }
        };
        HostResolver guarded = guard(DestinationPolicy.denyInternal()).around(all);
        assertThrows(DestinationDeniedException.class, () -> guarded.resolveAll("bad.example", 443));
        assertEquals(2, guarded.resolveAll("good.example", 443).size());
    }

    @Test
    void theAddressConnectedToIsJudgedWhoeverChoseIt() throws Exception {
        DestinationGuard guard = guard(DestinationPolicy.denyInternal());
        // (as when a filter, or an address resolved ahead, hands the connect an address)
        for (String bad : List.of("127.0.0.1", "169.254.169.254", "::1", "::ffff:10.0.0.1", "2002:7f00:1::")) {
            assertThrows(DestinationDeniedException.class, () -> guard.verifyConnect(new InetSocketAddress(ip(bad), 80), "x.example"));
            assertThrows(DestinationDeniedException.class, () -> guard.checkConnect(new InetSocketAddress(ip(bad), 80), null));
        }
        InetSocketAddress fine = new InetSocketAddress(ip("8.8.8.8"), 53);
        assertTrue(guard.verifyConnect(fine, "dns.example") == fine);
        // an address that is not resolved cannot be connected to, and is not this guard's to judge
        InetSocketAddress unresolved = InetSocketAddress.createUnresolved("localhost", 80);
        assertTrue(guard.verifyConnect(unresolved, "localhost") == unresolved);
    }

    @Test
    void permitAllJudgesNothingButTheProxyItself() throws Exception {
        DestinationGuard guard = guard(DestinationPolicy.permitAll());
        assertFalse(guard.active());
        guard.verifyConnect(new InetSocketAddress(ip("127.0.0.1"), 80), null);
        guard.checkDestination("localhost:80", true);
        guard.checkDestination("0x7f.1:80", true);
        HostResolver raw = (host, port) -> new InetSocketAddress(ip("169.254.169.254"), port);
        assertEquals("169.254.169.254", guard.around(raw).resolve("anything@at.all", 80).getAddress().getHostAddress());
        guard.listensOn(() -> List.of(new InetSocketAddress(ip("127.0.0.1"), 8080)));
        assertThrows(DestinationDeniedException.class, () -> guard.verifyConnect(new InetSocketAddress(ip("127.0.0.1"), 8080), null));
        guard.verifyConnect(new InetSocketAddress(ip("127.0.0.1"), 8081), null);
    }

    @Test
    void theProxyItselfIsNeverADestinationEvenWhenItsAddressIsAllowed() throws Exception {
        DestinationGuard guard = guard(DestinationPolicy.builder().allow("127.0.0.0/8", "10.0.0.0/8").allowHost("localhost").build());
        guard.listensOn(() -> List.of(new InetSocketAddress(ip("0.0.0.0"), 8080), new InetSocketAddress(ip("10.1.2.3"), 9090),
                new InetSocketAddress(ip("::"), 9100)));
        // the wildcard: loopback, and any address of this host, on that port
        Reason self = Reason.SELF_DESTINATION;
        assertEquals(self, assertThrows(DestinationDeniedException.class,
                () -> guard.verifyConnect(new InetSocketAddress(ip("127.0.0.1"), 8080), null)).verdict().reason());
        assertThrows(DestinationDeniedException.class, () -> guard.verifyConnect(new InetSocketAddress(ip("::ffff:127.0.0.5"), 8080), null));
        assertThrows(DestinationDeniedException.class, () -> guard.verifyConnect(new InetSocketAddress(ip("0.0.0.0"), 8080), null));
        assertThrows(DestinationDeniedException.class, () -> guard.verifyConnect(new InetSocketAddress(ip("::1"), 9100), null));
        // a bound address: that address only
        assertThrows(DestinationDeniedException.class, () -> guard.verifyConnect(new InetSocketAddress(ip("10.1.2.3"), 9090), null));
        assertThrows(DestinationDeniedException.class, () -> guard.verifyConnect(new InetSocketAddress(ip("::ffff:10.1.2.3"), 9090), null));
        guard.verifyConnect(new InetSocketAddress(ip("10.1.2.4"), 9090), null);
        // a proxy bound to one address is reached at the others as "this host": the port at any local address is its own
        assertThrows(DestinationDeniedException.class, () -> guard.verifyConnect(new InetSocketAddress(ip("127.0.0.1"), 9090), null));
        // other ports on the same address are other services, which the operator allowed
        guard.verifyConnect(new InetSocketAddress(ip("127.0.0.1"), 8081), null);
        // the same through the chained proxy's literal check
        assertThrows(DestinationDeniedException.class, () -> guard.checkDestination("127.0.0.1:8080", true));
        assertThrows(DestinationDeniedException.class, () -> guard.checkDestination("[::1]:9100", true));
        guard.checkDestination("127.0.0.1:8081", true);
        // and by name, at the connect (the resolver's answer is judged by the policy; the connect, by the proxy's own ports)
        HostResolver loopback = (host, port) -> new InetSocketAddress(ip("127.0.0.1"), port);
        InetSocketAddress named = guard.around(loopback).resolve("localhost", 8080);
        assertThrows(DestinationDeniedException.class, () -> guard.verifyConnect(named, "localhost"));
        assertEquals(8081, guard.verifyConnect(guard.around(loopback).resolve("localhost", 8081), "localhost").getPort());
    }

    private static HostResolver answering(java.util.Map<String, String> answers) {
        return (host, port) -> {
            InetAddress literal = DestinationPolicy.parseLiteral(host);
            return new InetSocketAddress(literal != null ? literal : ip(answers.getOrDefault(host, "8.8.8.8")), port);
        };
    }

    @Test
    void theDestinationsTheOperatorConfiguredAreAllowedByExactHostAndPortInTheOperatorsScopeOnly() throws Exception {
        DestinationGuard guard = guard(DestinationPolicy.denyInternal());
        guard.operatorConfigured("127.0.0.1", 8080);
        guard.operatorConfigured("backend.example", 9000);
        guard.operatorConfigured("localhost", 7000);
        java.util.Map<String, String> dns = new java.util.HashMap<>(java.util.Map.of("backend.example", "10.1.2.3",
                "other.example", "10.1.2.3", "localhost", "127.0.0.1", "meta.example", "169.254.169.254"));
        HostResolver resolver = guard.around(answering(dns));
        try (DestinationGuard.Scope own = guard.operator("127.0.0.1", 8080)) {
            assertEquals(8080, resolver.resolve("127.0.0.1", 8080).getPort());
        }
        try (DestinationGuard.Scope own = guard.operator("backend.example", 9000)) {
            assertEquals("10.1.2.3", resolver.resolve("backend.example", 9000).getAddress().getHostAddress());
        }
        try (DestinationGuard.Scope own = guard.operator("localhost", 7000)) {
            assertEquals("127.0.0.1", resolver.resolve("localhost", 7000).getAddress().getHostAddress());
        }
        // outside the scope, and in the scope of another destination, the same host and port are judged by the whole policy
        for (Object[] configured : new Object[][] {{"127.0.0.1", 8080}, {"backend.example", 9000}, {"localhost", 7000}}) {
            assertThrows(DestinationDeniedException.class, () -> resolver.resolve((String) configured[0], (Integer) configured[1]),
                    "not in the operator's scope: " + configured[0]);
        }
        try (DestinationGuard.Scope own = guard.operator("127.0.0.1", 8080)) {
            assertThrows(DestinationDeniedException.class, () -> resolver.resolve("backend.example", 9000));
        }
        // the same host on another port, another address of the host, another name for the address: the whole policy, in any scope
        for (Object[] scope : new Object[][] {{"127.0.0.1", 8080}, {"backend.example", 9000}, {"localhost", 7000}}) {
            try (DestinationGuard.Scope own = guard.operator((String) scope[0], (Integer) scope[1])) {
                for (Object[] denied : new Object[][] {{"127.0.0.1", 8081}, {"127.0.0.2", 8080}, {"backend.example", 9001},
                        {"other.example", 9000}, {"localhost", 7001}, {"127.1", 8080}, {"[::1]", 8080}, {"meta.example", 9000}}) {
                    assertThrows(DestinationDeniedException.class, () -> resolver.resolve((String) denied[0], (Integer) denied[1]),
                            denied[0] + ":" + denied[1]);
                }
            }
        }
        // a destination that was never configured gets no scope at all
        try (DestinationGuard.Scope own = guard.operator("other.example", 9000)) {
            assertThrows(DestinationDeniedException.class, () -> resolver.resolve("other.example", 9000));
        }
        try (DestinationGuard.Scope own = guard.operator("backend.example", 9000)) {
            // a configured name that comes to answer with the address of a metadata service is refused
            dns.put("backend.example", "169.254.169.254");
            assertEquals(Reason.LINK_LOCAL, assertThrows(DestinationDeniedException.class,
                    () -> resolver.resolve("backend.example", 9000)).verdict().reason());
            dns.put("backend.example", "fd00:ec2::254");
            assertThrows(DestinationDeniedException.class, () -> resolver.resolve("backend.example", 9000));
            dns.put("backend.example", "10.9.9.9");
            assertEquals("10.9.9.9", resolver.resolve("backend.example", 9000).getAddress().getHostAddress());
            // the connect and the chained proxy's hand-off judge the same way
            guard.verifyConnect(new InetSocketAddress(ip("10.1.2.3"), 9000), "backend.example");
            assertThrows(DestinationDeniedException.class, () -> guard.verifyConnect(new InetSocketAddress(ip("10.1.2.3"), 9000), "other.example"));
            assertThrows(DestinationDeniedException.class, () -> guard.verifyConnect(new InetSocketAddress(ip("127.0.0.1"), 8081), null));
            // datagrams to a configured TCP host:port go to the port of the same number only; an Alt-Svc port gets the whole policy
            assertThrows(DestinationDeniedException.class, () -> guard.verifyDatagrams(new InetSocketAddress(ip("10.1.2.3"), 11211), "backend.example"));
            guard.verifyDatagrams(new InetSocketAddress(ip("10.1.2.3"), 9000), "backend.example");
            guard.checkDestination("backend.example:9000", true);
        }
        try (DestinationGuard.Scope own = guard.operator("127.0.0.1", 8080)) {
            guard.verifyDatagrams(new InetSocketAddress(ip("127.0.0.1"), 8080), "127.0.0.1");
            assertThrows(DestinationDeniedException.class, () -> guard.verifyDatagrams(new InetSocketAddress(ip("127.0.0.1"), 4433), "127.0.0.1"));
            guard.checkDestination("127.0.0.1:8080", true);
            assertThrows(DestinationDeniedException.class, () -> guard.checkDestination("127.0.0.1:8081", true));
        }
        try (DestinationGuard.Scope own = guard.operator("localhost", 7000)) {
            guard.checkDestination("localhost:7000", true);
            assertThrows(DestinationDeniedException.class, () -> guard.checkDestination("localhost:7001", true));
        }
        assertThrows(DestinationDeniedException.class, () -> guard.checkDestination("127.0.0.1:8080", true), "outside the scope");
    }

    @Test
    void theProxysTcpPortsAreNotWhereDatagramsGoAndTheOtherWayRound() throws Exception {
        DestinationGuard guard = guard(DestinationPolicy.builder().allow("127.0.0.0/8").build());
        guard.listensOn(() -> List.of(new InetSocketAddress(ip("0.0.0.0"), 8080)), () -> List.of(new InetSocketAddress(ip("0.0.0.0"), 4433)));
        guard.verifyDatagrams(new InetSocketAddress(ip("127.0.0.1"), 8080), null); // a UDP service that has the TCP port's number
        guard.verifyConnect(new InetSocketAddress(ip("127.0.0.1"), 4433), null);
        assertThrows(DestinationDeniedException.class, () -> guard.verifyConnect(new InetSocketAddress(ip("127.0.0.1"), 8080), null));
        assertEquals(Reason.SELF_DESTINATION, assertThrows(DestinationDeniedException.class,
                () -> guard.verifyDatagrams(new InetSocketAddress(ip("127.0.0.1"), 4433), null)).verdict().reason());
        guard.checkDestination("127.0.0.1:8080", false, true);
        assertThrows(DestinationDeniedException.class, () -> guard.checkDestination("127.0.0.1:4433", false, true));
        assertThrows(DestinationDeniedException.class, () -> guard.checkDestination("127.0.0.1:8080", false));
    }

    @Test
    void theUnspecifiedAddressIsNeverADestinationNotEvenWithPermitAll() throws Exception {
        for (DestinationPolicy policy : List.of(DestinationPolicy.denyInternal(), DestinationPolicy.permitAll(),
                DestinationPolicy.builder().allow("0.0.0.0/8", "::/128", "127.0.0.0/8").build())) {
            DestinationGuard guard = guard(policy);
            for (String address : List.of("0.0.0.0", "0.0.0.1", "0.255.255.255", "::", "::ffff:0.0.0.0")) {
                assertThrows(DestinationDeniedException.class, () -> guard.verifyConnect(new InetSocketAddress(ip(address), 80), null), address);
                assertThrows(DestinationDeniedException.class, () -> guard.verifyDatagrams(new InetSocketAddress(ip(address), 80), null), address);
                assertThrows(DestinationDeniedException.class, () -> guard.checkConnect(new InetSocketAddress(ip(address), 80), "x.example"), address);
            }
            // by every spelling the JDK reads as it: the resolver's answer is the address 0.0.0.0
            HostResolver jdk = (host, port) -> new InetSocketAddress(java.net.InetAddress.getByName(host), port);
            for (String host : List.of("0", "0.0.0.0", "[::]", "0x0", "0.0")) {
                assertThrows(java.io.IOException.class, () -> guard.verifyConnect(guard.around(jdk).resolve(host, 80), host), host);
            }
        }
    }

    @Test
    void theProxyIsReachedAtEveryLocalAddressWhateverItIsBoundTo() throws Exception {
        DestinationGuard guard = guard(DestinationPolicy.permitAll());
        InetAddress me = InetAddress.getLocalHost();
        guard.listensOn(() -> List.of(new InetSocketAddress(me, 8080)));
        for (InetAddress address : List.of(me, ip("127.0.0.1"), ip("::1"), ip("::ffff:127.0.0.1"))) {
            assertThrows(DestinationDeniedException.class, () -> guard.verifyConnect(new InetSocketAddress(address, 8080), null), address.toString());
        }
        guard.verifyConnect(new InetSocketAddress(me, 8081), null);
        guard.verifyConnect(new InetSocketAddress(ip("8.8.8.8"), 8080), null);
        java.util.Enumeration<java.net.NetworkInterface> interfaces = java.net.NetworkInterface.getNetworkInterfaces();
        while (interfaces.hasMoreElements()) {
            for (InetAddress address : java.util.Collections.list(interfaces.nextElement().getInetAddresses())) {
                assertThrows(DestinationDeniedException.class, () -> guard.verifyConnect(new InetSocketAddress(address, 8080), null), address.toString());
            }
        }
    }

    @Test
    void aConfiguredAddressOfInstanceMetadataStillNeedsACidr() throws Exception {
        DestinationGuard guard = guard(DestinationPolicy.denyInternal());
        guard.operatorConfigured("169.254.169.254", 80);
        guard.operatorConfigured("168.63.129.16", 80);
        guard.operatorConfigured("[fd00:ec2::254]", 80);
        guard.operatorConfigured("10.0.0.5", 80);
        for (String metadata : List.of("169.254.169.254", "168.63.129.16", "fd00:ec2::254")) {
            try (DestinationGuard.Scope own = guard.operator(metadata.contains(":") ? "[" + metadata + "]" : metadata, 80)) {
                assertThrows(DestinationDeniedException.class, () -> guard.verifyConnect(new InetSocketAddress(ip(metadata), 80), metadata), metadata);
                assertThrows(DestinationDeniedException.class, () -> guard.checkDestination("[" + metadata + "]:80", false), metadata);
            }
        }
        try (DestinationGuard.Scope own = guard.operator("10.0.0.5", 80)) {
            guard.verifyConnect(new InetSocketAddress(ip("10.0.0.5"), 80), "10.0.0.5");
        }
        DestinationGuard allowed = guard(DestinationPolicy.builder().allow("169.254.169.254/32", "168.63.129.16/32").build());
        allowed.operatorConfigured("169.254.169.254", 80);
        try (DestinationGuard.Scope own = allowed.operator("169.254.169.254", 80)) {
            allowed.verifyConnect(new InetSocketAddress(ip("169.254.169.254"), 80), "169.254.169.254");
            allowed.checkDestination("169.254.169.254:80", false);
            assertThrows(DestinationDeniedException.class, () -> allowed.checkDestination("169.254.169.253:80", false));
        }
    }

    @Test
    void aNameThatResolvedToADeniedAddressIsAnsweredAsAnUnresolvedNameIs() throws Exception {
        DestinationGuard guard = guard(DestinationPolicy.denyInternal());
        HostResolver internal = (host, port) -> new InetSocketAddress(ip("10.0.0.5"), port);
        DestinationDeniedException byName = assertThrows(DestinationDeniedException.class, () -> guard.around(internal).resolve("db.example.com", 80));
        assertTrue(byName.byName());
        assertEquals(Reason.PRIVATE_NETWORK, byName.verdict().reason(), "the real reason is kept for the log");
        // a literal, and a reserved name, may be told what they are
        assertTrue(!assertThrows(DestinationDeniedException.class, () -> guard.around(internal).resolve("10.0.0.5", 80)).byName());
        assertTrue(!assertThrows(DestinationDeniedException.class, () -> guard.around(internal).resolve("localhost", 80)).byName());
    }

    @Test
    void aConfiguredDestinationIsStillNotTheProxyItself() throws Exception {
        DestinationGuard guard = guard(DestinationPolicy.denyInternal());
        guard.operatorConfigured("127.0.0.1", 8080);
        guard.listensOn(() -> List.of(new InetSocketAddress(ip("0.0.0.0"), 8080)));
        try (DestinationGuard.Scope own = guard.operator("127.0.0.1", 8080)) {
            assertEquals(Reason.SELF_DESTINATION, assertThrows(DestinationDeniedException.class,
                    () -> guard.verifyConnect(guard.around(answering(java.util.Map.of())).resolve("127.0.0.1", 8080), "127.0.0.1"))
                    .verdict().reason());
            assertThrows(DestinationDeniedException.class, () -> guard.checkDestination("127.0.0.1:8080", true));
        }
        // ... which is a startup error when it can be seen then
        assertThrows(IllegalStateException.class, () -> guard.refuseConfiguredSelf(List.of(new InetSocketAddress(ip("0.0.0.0"), 8080))));
        assertThrows(IllegalStateException.class, () -> guard.refuseConfiguredSelf(List.of(new InetSocketAddress(ip("127.0.0.1"), 8080))));
        guard.refuseConfiguredSelf(List.of(new InetSocketAddress(ip("0.0.0.0"), 8081), new InetSocketAddress(ip("0.0.0.0"), 0)));
        guard.refuseConfiguredSelf(java.util.Arrays.asList(new InetSocketAddress(ip("10.1.2.3"), 8080), null));
        DestinationGuard named = guard(DestinationPolicy.permitAll());
        named.operatorConfigured("localhost", 9090);
        assertThrows(IllegalStateException.class, () -> named.refuseConfiguredSelf(List.of(new InetSocketAddress(ip("127.0.0.1"), 9090))));
    }

    @Test
    void denialsAreLoggedAtMostAfewTimesASecondAndTheRestAreCounted() throws Exception {
        long[] now = {1_000_000_000L};
        org.microproxy.stats.StatsRegistry registry = org.microproxy.stats.StatsRegistry.builder().build();
        DestinationGuard guard = new DestinationGuard(DestinationPolicy.denyInternal(),
                new ProtocolStats.DestinationStats(registry), () -> now[0], 3);
        for (int i = 0; i < 10; i++) {
            assertThrows(DestinationDeniedException.class, () -> guard.admit("127.0.0.1", 80));
        }
        assertEquals(3, guard.logLines()[0]);
        assertEquals(7, guard.logLines()[1]);
        now[0] += 400_000_000L;
        assertThrows(DestinationDeniedException.class, () -> guard.admit("127.0.0.1", 80));
        assertEquals(3, guard.logLines()[0], "still the same second");
        assertEquals(8, guard.logLines()[1]);
        now[0] += 2_000_000_000L;
        for (int i = 0; i < 5; i++) assertThrows(DestinationDeniedException.class, () -> guard.admit("169.254.169.254", 80));
        assertEquals(6, guard.logLines()[0]);
        assertEquals(10, guard.logLines()[1]);
        // every denial is counted, logged or not
        assertEquals(16, org.microproxy.MetricsAssertions.value(registry, "destination.denied"));
    }

    // ---------------------------------------------------------------------------------------
    // Fuzz
    // ---------------------------------------------------------------------------------------

    /**
     * Every address a host string can be read as, by readers that do not agree: an independent
     * (and deliberately simple) reading of {@code inet_aton}, of the JDK's decimal parser, and
     * the JDK's own parse of text with colons, of the text as it is and decoded or normalized.
     */
    private static List<InetAddress> readings(String host) {
        List<InetAddress> out = new ArrayList<>();
        for (String candidate : candidates(host)) {
            String c = candidate.startsWith("[") && candidate.endsWith("]") && candidate.length() > 2
                    ? candidate.substring(1, candidate.length() - 1) : candidate;
            if (c.endsWith(".")) c = c.substring(0, c.length() - 1);
            int zone = c.indexOf('%');
            if (c.indexOf(':') >= 0) {
                if (zone >= 0) c = c.substring(0, zone);
                if (c.matches("[0-9a-fA-F:.]+")) {
                    try {
                        out.add(InetAddress.getByName(c));
                    } catch (UnknownHostException e) {
                        // not an address
                    }
                }
                continue;
            }
            String[] parts = c.split("\\.", -1);
            if (parts.length < 1 || parts.length > 4) continue;
            for (boolean cStyle : new boolean[] {true, false}) {
                long[] v = new long[parts.length];
                boolean ok = true;
                for (int i = 0; i < parts.length && ok; i++) {
                    v[i] = number(parts[i], cStyle);
                    ok = v[i] >= 0;
                }
                if (!ok) continue;
                long address = 0;
                for (int i = 0; i < parts.length - 1 && ok; i++) {
                    ok = v[i] <= 255;
                    address = (address << 8) | v[i];
                }
                int rest = 4 - (parts.length - 1);
                ok = ok && v[parts.length - 1] < (1L << (8 * rest));
                if (!ok) continue;
                address = (address << (8 * rest)) | v[parts.length - 1];
                try {
                    out.add(InetAddress.getByAddress(new byte[] {(byte) (address >> 24), (byte) (address >> 16),
                            (byte) (address >> 8), (byte) address}));
                } catch (UnknownHostException e) {
                    throw new AssertionError(e);
                }
            }
        }
        return out;
    }

    private static long number(String s, boolean cStyle) {
        if (s.isEmpty() || !s.chars().allMatch(c -> c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
                || c == 'x' || c == 'X')) {
            return -1;
        }
        try {
            if (cStyle && s.length() > 2 && (s.startsWith("0x") || s.startsWith("0X"))) return Long.parseLong(s.substring(2), 16);
            if (cStyle && s.length() > 1 && s.startsWith("0")) return Long.parseLong(s.substring(1), 8);
            if (!s.chars().allMatch(c -> c >= '0' && c <= '9')) return -1;
            return Long.parseLong(s);
        } catch (NumberFormatException e) {
            return -1;
        }
    }

    private static List<String> candidates(String host) {
        List<String> out = new ArrayList<>();
        out.add(host);
        out.add(Normalizer.normalize(host.replace('。', '.').replace('．', '.').replace('｡', '.'),
                Normalizer.Form.NFKC));
        StringBuilder decoded = new StringBuilder();
        try {
            byte[] bytes = new byte[host.length()];
            int n = 0;
            for (int i = 0; i < host.length(); i++) {
                char c = host.charAt(i);
                if (c == '%' && i + 2 < host.length() + 0 && Character.digit(host.charAt(i + 1), 16) >= 0
                        && Character.digit(host.charAt(i + 2), 16) >= 0) {
                    bytes[n++] = (byte) Integer.parseInt(host.substring(i + 1, i + 3), 16);
                    i += 2;
                } else if (c < 128) {
                    bytes[n++] = (byte) c;
                } else {
                    return out;
                }
            }
            decoded.append(new String(bytes, 0, n, java.nio.charset.StandardCharsets.ISO_8859_1));
            out.add(decoded.toString());
        } catch (RuntimeException e) {
            // not decodable
        }
        return out;
    }

    private static final String[] TOKENS = {"127", "0", "1", "00", "0x7f", "0X7F", "0177", "169", "254", "255", "10", "8", "172", "16",
            "192", "168", "100", "64", "2130706433", "0x7f000001", "4294967295", "a9fe", "fe80", "ffff", "7f00", "64:ff9b", "2002",
            "2001", "::", ":", "0:0", ".", "..", ".", ".", "%2e", "%2E", "%31", "%37", "%25", "%40", "@", "[", "]", "%eth0", "localhost",
            "LOCALHOST", "example.com", "metadata.google.internal", "x", "-", "_", "１", "７", "。", "\u0000", " ", "/", "\\",
            "?", "#", "fd00:ec2::254", "::1", "::ffff:", "08", "09", "0x", "0xff", "0377", "3232235777", "2852039166"};

    @Test
    void noGeneratedHostReachesADeniedAddress() throws Exception {
        DestinationPolicy policy = DestinationPolicy.denyInternal();
        DestinationGuard guard = guard(policy);
        // Resolves as a resolver does: a literal is its address (any reading: the JDK's, here the first), a name is public.
        HostResolver resolver = (host, port) -> {
            InetAddress literal = DestinationPolicy.parseLiteral(host);
            if (literal != null) return new InetSocketAddress(literal, port);
            return new InetSocketAddress(ip("93.184.216.34"), port);
        };
        HostResolver guarded = guard.around(resolver);
        Random random = new Random(0x5EED_D35Fl);
        List<String> corpus = new ArrayList<>();
        for (DestinationCorpusTest.Entry e : DestinationCorpusTest.corpus()) corpus.add(e.spelling());
        int passed = 0;
        int total = 0;
        for (int i = 0; i < 300_000; i++) {
            String host = i % 3 == 0 ? mutate(corpus.get(random.nextInt(corpus.size())), random) : tokens(random);
            total++;
            InetSocketAddress remote;
            try {
                remote = guarded.resolve(host, 80);
            } catch (DestinationDeniedException e) {
                continue;
            } catch (UnknownHostException e) {
                continue;
            }
            passed++;
            assertTrue(policy.check(remote.getAddress()).allowed(), "connected to " + remote + " for " + show(host));
            for (InetAddress reading : readings(host)) {
                assertTrue(policy.check(reading).allowed(), show(host) + " passed, but reads as the denied " + reading);
            }
        }
        // the fuzz found its way past the checks sometimes, with names and literals that are fine
        assertTrue(passed > 100 && passed < total, passed + " of " + total);
    }

    private static String show(String host) {
        return host.chars().mapToObj(c -> c < 32 || c > 126 ? String.format("\\u%04x", c) : String.valueOf((char) c))
                .reduce("", String::concat);
    }

    private static String tokens(Random random) {
        int n = 1 + random.nextInt(9);
        StringBuilder b = new StringBuilder();
        for (int i = 0; i < n; i++) {
            b.append(TOKENS[random.nextInt(TOKENS.length)]);
            if (random.nextInt(3) > 0 && i < n - 1) b.append(random.nextBoolean() ? '.' : ':');
        }
        return b.toString();
    }

    private static String mutate(String s, Random random) {
        StringBuilder b = new StringBuilder(s);
        int edits = 1 + random.nextInt(3);
        for (int k = 0; k < edits; k++) {
            int at = b.length() == 0 ? 0 : random.nextInt(b.length() + 1);
            switch (random.nextInt(8)) {
                case 0 -> b.insert(at, TOKENS[random.nextInt(TOKENS.length)]);
                case 1 -> {
                    if (at < b.length()) b.deleteCharAt(at);
                }
                case 2 -> b.append('.');
                case 3 -> {
                    if (at < b.length()) {
                        char c = b.charAt(at);
                        b.replace(at, at + 1, c < 128 ? String.format("%%%02x", (int) c) : String.valueOf(c));
                    }
                }
                case 4 -> b.replace(0, b.length(), random.nextBoolean() ? b.toString().toUpperCase() : b.toString().toLowerCase());
                case 5 -> {
                    if (at < b.length() && b.charAt(at) >= '0' && b.charAt(at) <= '9') {
                        b.setCharAt(at, (char) ('０' + (b.charAt(at) - '0')));
                    }
                }
                case 6 -> b.insert(at, '0');
                default -> {
                    if (at < b.length() && b.charAt(at) == '.') b.setCharAt(at, '。');
                }
            }
        }
        return b.toString();
    }

    /** A name of this host whose lookup says what a test has it say. */
    private static final class Name implements java.util.concurrent.Callable<java.util.Set<InetAddress>> {
        final AtomicInteger lookups = new AtomicInteger();
        final List<Boolean> virtual = new java.util.concurrent.CopyOnWriteArrayList<>();
        volatile java.util.concurrent.CountDownLatch answers = new java.util.concurrent.CountDownLatch(1);
        volatile Exception fails;
        volatile List<InetAddress> addresses = List.of(ip("10.9.9.9"));

        @Override
        public java.util.Set<InetAddress> call() throws Exception {
            lookups.incrementAndGet();
            virtual.add(Thread.currentThread().isVirtual());
            answers.await();
            if (fails != null) throw fails;
            return java.util.Set.copyOf(addresses);
        }
    }

    private static final InetSocketAddress MINE = new InetSocketAddress(ip("10.9.9.9"), 8080);

    private static DestinationGuard listening(OwnName name) {
        DestinationGuard guard = guard(DestinationPolicy.builder().allow("10.0.0.0/8").build());
        guard.listensOn(() -> List.of(new InetSocketAddress(ip("0.0.0.0"), 8080)));
        guard.ownName = name;
        return guard;
    }

    private static void assertMine(DestinationGuard guard) {
        assertThrows(DestinationDeniedException.class, () -> guard.verifyConnect(MINE, "mine.test"));
    }

    /** No request waits for the lookup of this host's own name, and each sees what was found as soon as it is. */
    @Test
    void theHostsOwnNameIsLookedUpInTheBackground() throws Exception {
        Name name = new Name();
        OwnName own = new OwnName(name, Long.MAX_VALUE);
        DestinationGuard guard = listening(own);
        java.util.concurrent.CompletableFuture<Void> learned = own.learn();
        for (int i = 0; i < 3; i++) assertEquals(MINE, guard.verifyConnect(MINE, "mine.test"));
        name.answers.countDown();
        learned.join();
        assertEquals(1, name.lookups.get());
        assertEquals(List.of(false), name.virtual);
        assertMine(guard);
    }

    /** A DNS server that is away says nothing of the addresses this host has: the proxy stays unreachable through itself. */
    @Test
    void aFailedLookupKeepsWhatWasFound() throws Exception {
        Name name = new Name();
        name.answers.countDown();
        OwnName own = new OwnName(name, 0);
        DestinationGuard guard = listening(own);
        own.learn().join();
        assertMine(guard);
        for (Exception e : List.of(new UnknownHostException("mine"), new IllegalStateException("boom"))) {
            name.fails = e;
            own.learn().join();
            assertMine(guard);
        }
        // One that succeeds is believed.
        name.fails = null;
        name.addresses = List.of(ip("10.9.9.8"));
        own.learn().join();
        // (One begun before that may be the one waited for.)
        own.learn().join();
        assertEquals(MINE, guard.verifyConnect(MINE, "mine.test"));
    }

    /** One lookup for all, which a caller that gives up on it does not end for the others. */
    @Test
    void aLookupThatDoesNotEndIsTheOnlyOne() throws Exception {
        Name name = new Name();
        OwnName own = new OwnName(name, 0);
        own.learn(1, java.util.concurrent.TimeUnit.MILLISECONDS);
        // An interrupt ends the wait, and is kept.
        Thread.currentThread().interrupt();
        own.learn(1, java.util.concurrent.TimeUnit.DAYS);
        assertTrue(Thread.interrupted());
        // (Nor may one that joins it.)
        own.learn().complete(null);
        java.util.concurrent.CompletableFuture<Void> other = own.learn();
        for (int i = 0; i < 20; i++) listening(own).verifyConnect(MINE, "mine.test");
        assertFalse(other.isDone());
        name.answers.countDown();
        other.join();
        assertEquals(1, name.lookups.get());
    }
}

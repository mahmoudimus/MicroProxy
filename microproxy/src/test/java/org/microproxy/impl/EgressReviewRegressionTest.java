package org.microproxy.impl;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.microproxy.DefaultHostResolver;
import org.microproxy.DestinationPolicy;
import org.microproxy.DestinationPolicy.Reason;
import org.microproxy.HostResolver;

/**
 * The spellings an independent review tried against the guard (and its allowances), as assertions:
 * through the system's own resolver, no spelling of an internal address is connected to.
 */
class EgressReviewRegressionTest {

    private static final DestinationPolicy POLICY = DestinationPolicy.denyInternal();

    private static final List<String> HOSTS = List.of("0", "0.0.0.0", "[::]", "::", "::ffff:7f00:1", "[::ffff:7f00:1]",
            "0:0:0:0:0:ffff:127.0.0.1", "::127.0.0.1", "::ffff:0127.0.0.1", "::ffff:127.000.0.1", "[::1%25lo]", "[::1%lo]",
            "fe80::1%eth0", "::FFFF:7F00:1", "255.255.255.255", " 127.0.0.1", "127.0.0.1 ", "127.0.0.1\t",
            "%6c%6f%63%61%6c%68%6f%73%74", "127。0。0。1", "１２７.0.0.1", "Ⓛocalhost",
            "localhost.", "localhost..", "127.0.0.1.", "0x7f.1", "metadata.google.internal", "168.63.129.16",
            "[64:ff9b:1:7f00:1::]", "[2002:a9fe:a9fe::]", "[2001:0:0:0:0:0:80ff:fefe]", "[::ffff:0:7f00:1]",
            "[0:0:0:0:0:0:0:1]", "[0000::1]", "[00000::1]", "[::1]x", "127.0.0.1:80", "localhost%00", "LOCALHOST", "x.local",
            "ip6-localhost", "localhost.localdomain", "0177.1", "127.0.0.01", "127.0.0.1%2500", "a@127.0.0.1",
            "[::ffff:127.0.0.1%25eth0]", "[fd00:ec2::254]", "[::ffff:169.254.169.254]", "[64:ff9b::a9fe:a9fe]",
            "instance-data.ec2.internal", "127.0.0.1.nip.io", "1.0.0.127.in-addr.arpa", "100.100.100.200");

    private static HostResolver jdk() {
        return new DefaultHostResolver();
    }

    @Test
    void noSpellingOfAnInternalAddressIsConnectedTo() {
        DestinationGuard guard = DestinationCorpusTest.guard(POLICY);
        HostResolver resolver = guard.around(jdk());
        for (String host : HOSTS) {
            try {
                InetSocketAddress remote = resolver.resolve(host, 80);
                // whatever the resolver gave is public (a name of the review's list that a DNS answers, such as
                // 127.0.0.1.nip.io, is judged by what it resolved to)
                assertTrue(remote.getAddress() == null || POLICY.check(remote.getAddress()).allowed(), host + " -> " + remote);
            } catch (IOException e) {
                // refused, or not resolvable
            }
        }
        for (String internal : List.of("0", "0.0.0.0", "[::]", "::", "::ffff:7f00:1", "::127.0.0.1", "::ffff:127.000.0.1",
                "%6c%6f%63%61%6c%68%6f%73%74", "localhost.", "127.0.0.1.", "0x7f.1", "[::1%25lo]", "[::1%lo]", "0177.1", "127.0.0.01",
                "[fd00:ec2::254]", "[::ffff:169.254.169.254]", "168.63.129.16", "LOCALHOST", "ip6-localhost", "x.local")) {
            assertThrows(DestinationDeniedException.class, () -> resolver.resolve(internal, 80), internal);
        }
    }

    @Test
    void aConfiguredAllowanceIsExactlyWhatWasConfiguredInTheOperatorsScope() throws Exception {
        DestinationGuard guard = DestinationCorpusTest.guard(POLICY);
        guard.operatorConfigured("10.0.0.5", 8080);
        guard.operatorConfigured("backend.internal", 8080);
        guard.operatorConfigured("169.254.169.254", 80);
        InetSocketAddress configured = new InetSocketAddress(InetAddress.getByName("10.0.0.5"), 8080);
        assertThrows(DestinationDeniedException.class, () -> guard.checkDestination("10.0.0.5:8080", false), "a client's choice of it");
        try (DestinationGuard.Scope own = guard.operator("10.0.0.5", 8080)) {
            guard.checkDestination("10.0.0.5:8080", false);
            guard.verifyConnect(configured, "10.0.0.5");
            // another port of the same host (an agent's tcp ports are registered by themselves), and UDP on another port
            assertThrows(DestinationDeniedException.class, () -> guard.checkDestination("10.0.0.5:5432", false));
            assertThrows(DestinationDeniedException.class,
                    () -> guard.verifyDatagrams(new InetSocketAddress(InetAddress.getByName("10.0.0.5"), 11211), "10.0.0.5"));
            guard.verifyDatagrams(new InetSocketAddress(InetAddress.getByName("10.0.0.5"), 8080), "10.0.0.5");
        }
        // a configured name: any address but metadata's, whatever the case or trailing dot
        try (DestinationGuard.Scope own = guard.operator("backend.internal", 8080)) {
            guard.verifyConnect(new InetSocketAddress(InetAddress.getByName("127.0.0.1"), 8080), "BACKEND.internal.");
            assertThrows(DestinationDeniedException.class,
                    () -> guard.verifyConnect(new InetSocketAddress(InetAddress.getByName("169.254.169.254"), 8080), "backend.internal"));
        }
        // a configured literal of a metadata endpoint, in any spelling: refused
        try (DestinationGuard.Scope own = guard.operator("169.254.169.254", 80)) {
            assertThrows(DestinationDeniedException.class,
                    () -> guard.verifyConnect(new InetSocketAddress(InetAddress.getByName("169.254.169.254"), 80), "169.254.169.254"));
            assertThrows(DestinationDeniedException.class, () -> guard.checkDestination("[::ffff:a9fe:a9fe]:80", false));
        }
        assertEquals(Reason.PLATFORM_ENDPOINT, POLICY.check(InetAddress.getByName("168.63.129.16")).reason());
        assertEquals(Reason.RESERVED, POLICY.check(InetAddress.getByName("2001:10::1")).reason());
        assertEquals(Reason.RESERVED, POLICY.check(InetAddress.getByName("5f00::1")).reason());
    }

    @Test
    void aRelaysTunnelPortIsOneOfTheProxysOwn() throws Exception {
        try (org.microproxy.ReverseTunnelHarness h = org.microproxy.ReverseTunnelHarness.builder("http://127.0.0.1:9")
                .relay(b -> b.withDestinationPolicy(DestinationPolicy.permitAll())).start()) {
            DestinationGuard guard = ((DefaultHttpProxyServer) h.relay()).destinations;
            for (String address : List.of("127.0.0.1", "0.0.0.0", "::1")) {
                assertThrows(DestinationDeniedException.class, () -> guard.verifyConnect(
                        new InetSocketAddress(InetAddress.getByName(address), h.tunnelPort()), address), address);
            }
        }
    }
}

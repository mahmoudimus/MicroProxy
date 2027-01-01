package org.microproxy.impl;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.UnknownHostException;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.microproxy.DestinationPolicy;
import org.microproxy.DestinationPolicy.Allowance;
import org.microproxy.DestinationPolicy.Reason;
import org.microproxy.HostResolver;
import org.microproxy.MetricsAssertions;
import org.microproxy.PolicyLines;
import org.microproxy.stats.StatsRegistry;

/**
 * {@link DestinationGuard} with a per-exchange {@link Allowance}: every guard path (resolver
 * answer, {@code checkConnect}, {@code verifyConnect}, {@code verifyDatagrams}, {@code
 * checkDestination} for chained-proxy IP literals, {@code checkConnectTarget}), scoping/clearing,
 * self-destination refusal, stats counting, and debug decision logging.
 */
class DestinationGuardAllowanceTest {

    private static InetAddress ip(String text) {
        try {
            return InetAddress.getByName(text);
        } catch (UnknownHostException e) {
            throw new IllegalArgumentException(e);
        }
    }

    @Test
    void everyGuardPathAppliesTheExchangeAllowanceAndCountsAndLogsIt() throws Exception {
        StatsRegistry registry = StatsRegistry.builder().build();
        DestinationGuard guard = new DestinationGuard(DestinationPolicy.denyInternal(),
                new ProtocolStats.DestinationStats(registry),
                new DecisionLog(System::nanoTime, DecisionLog.LINES_PER_SECOND, (d, t) -> {}));
        HostResolver privateResolver = (host, port) -> new InetSocketAddress(ip("10.20.30.40"), port);
        HostResolver guarded = guard.around(privateResolver);

        // Without an allowance, every path refuses 10.20.30.40
        assertEquals(Reason.PRIVATE_NETWORK, assertThrows(DestinationDeniedException.class,
                () -> guarded.resolve("svc.example", 80)).verdict().reason());
        assertEquals(Reason.PRIVATE_NETWORK, assertThrows(DestinationDeniedException.class,
                () -> guard.checkConnect(new InetSocketAddress(ip("10.20.30.40"), 80), "svc.example")).verdict().reason());
        assertEquals(Reason.PRIVATE_NETWORK, assertThrows(DestinationDeniedException.class,
                () -> guard.verifyConnect(new InetSocketAddress(ip("10.20.30.40"), 80), "svc.example")).verdict().reason());
        assertEquals(Reason.PRIVATE_NETWORK, assertThrows(DestinationDeniedException.class,
                () -> guard.checkDestination("10.20.30.40:80", true)).verdict().reason());
        assertEquals(Reason.CONNECT_IP_LITERAL, assertThrows(DestinationDeniedException.class,
                () -> guard.checkConnectTarget("10.20.30.40:443", false)).verdict().reason());

        Allowance extra = Allowance.of("10.20.0.0/16");
        try (PolicyLines lines = new PolicyLines(false)) {
            guard.allowance(extra).run(() -> {
                // Resolver's answer
                InetSocketAddress resolved = guarded.resolve("svc.example", 80);
                assertEquals("10.20.30.40", resolved.getAddress().getHostAddress());

                // checkConnect (e.g. filter-supplied address or resolved ChainedProxy address)
                guard.checkConnect(new InetSocketAddress(ip("10.20.30.41"), 8080), "proxy.example");

                // verifyConnect / verifyDatagrams do not double-count
                guard.verifyConnect(resolved, "svc.example");
                guard.verifyDatagrams(new InetSocketAddress(ip("10.20.30.40"), 443), "svc.example");

                // IP literal handed to a chained proxy (and its IPv4-mapped IPv6 form)
                guard.checkDestination("10.20.30.42:80", true);
                guard.checkDestination("[::ffff:10.20.30.42]:80", true);

                // CONNECT IP literal on allowed port 443 (port 8080 still denied)
                guard.checkConnectTarget("10.20.30.40:443", false);
                assertEquals(Reason.CONNECT_PORT, assertThrows(DestinationDeniedException.class,
                        () -> guard.checkConnectTarget("10.20.30.40:8080", false)).verdict().reason());

                // Counted, and logged at INFO, with reason=allowed_by_exchange
                assertEquals(4, MetricsAssertions.value(registry, "destination.allowed_by_exchange"));
                assertEquals(4, MetricsAssertions.value(registry, "destination.allowed_by_operator"));
                List<String> allowed = lines.with("decision=allowed", "kind=destination", "reason=allowed_by_exchange");
                assertEquals(4, allowed.size(), lines.all().toString());
                Map<String, String> first = PolicyLines.fields(allowed.getFirst());
                assertEquals("svc.example", first.get("host"));
                assertEquals("10.20.30.40:80", first.get("upstream"));
            });
        }

        // Scope closed: allowance no longer applies
        assertEquals(Reason.PRIVATE_NETWORK, assertThrows(DestinationDeniedException.class,
                () -> guarded.resolve("svc.example", 80)).verdict().reason());
        assertEquals(Reason.PRIVATE_NETWORK, assertThrows(DestinationDeniedException.class,
                () -> guard.checkDestination("10.20.30.42:80", true)).verdict().reason());
    }

    @Test
    void nestedEmptyAllowanceClearsEnclosingAllowanceAndRestoresOnClose() throws Exception {
        DestinationGuard guard = DestinationCorpusTest.guard(DestinationPolicy.denyInternal());
        InetSocketAddress priv = new InetSocketAddress(ip("10.1.2.3"), 80);

        guard.allowance(Allowance.of("10.0.0.0/8")).run(() -> {
            guard.verifyConnect(priv, null);
            guard.allowance(null).run(() -> {
                assertEquals(Reason.PRIVATE_NETWORK, assertThrows(DestinationDeniedException.class,
                        () -> guard.verifyConnect(priv, null)).verdict().reason());
            });
            // Restored after inner closes
            guard.verifyConnect(priv, null);
        });
        assertEquals(Reason.PRIVATE_NETWORK, assertThrows(DestinationDeniedException.class,
                () -> guard.verifyConnect(priv, null)).verdict().reason());
    }

    @Test
    void allowanceNeverOpensSelfDestinationMetadataLoopbackOrDenylist() throws Exception {
        DestinationPolicy policy = DestinationPolicy.builder()
                .deny("10.9.0.0/16")
                .denyHost("platform.example")
                .build();
        DestinationGuard guard = DestinationCorpusTest.guard(policy);
        guard.listensOn(
                () -> List.of(new InetSocketAddress(ip("10.1.2.3"), 8080)),
                () -> List.of(new InetSocketAddress(ip("10.1.2.3"), 4433)));

        guard.allowance(Allowance.of("0.0.0.0/0", "::/0")).run(() -> {
            // Proxy's own TCP & UDP ports remain SELF_DESTINATION
            assertEquals(Reason.SELF_DESTINATION, assertThrows(DestinationDeniedException.class,
                    () -> guard.verifyConnect(new InetSocketAddress(ip("10.1.2.3"), 8080), null)).verdict().reason());
            assertEquals(Reason.SELF_DESTINATION, assertThrows(DestinationDeniedException.class,
                    () -> guard.verifyConnect(new InetSocketAddress(ip("::ffff:10.1.2.3"), 8080), null)).verdict().reason());
            assertEquals(Reason.SELF_DESTINATION, assertThrows(DestinationDeniedException.class,
                    () -> guard.checkDestination("10.1.2.3:8080", true)).verdict().reason());
            assertEquals(Reason.SELF_DESTINATION, assertThrows(DestinationDeniedException.class,
                    () -> guard.verifyDatagrams(new InetSocketAddress(ip("10.1.2.3"), 4433), null)).verdict().reason());
            // Other port on the same private address is allowed
            guard.verifyConnect(new InetSocketAddress(ip("10.1.2.3"), 8081), null);
            guard.verifyDatagrams(new InetSocketAddress(ip("10.1.2.3"), 8080), null);

            // Metadata, link-local, loopback, unspecified stay denied
            assertEquals(Reason.LINK_LOCAL, assertThrows(DestinationDeniedException.class,
                    () -> guard.verifyConnect(new InetSocketAddress(ip("169.254.169.254"), 80), null)).verdict().reason());
            assertEquals(Reason.PLATFORM_ENDPOINT, assertThrows(DestinationDeniedException.class,
                    () -> guard.verifyConnect(new InetSocketAddress(ip("168.63.129.16"), 80), null)).verdict().reason());
            assertEquals(Reason.UNIQUE_LOCAL, assertThrows(DestinationDeniedException.class,
                    () -> guard.verifyConnect(new InetSocketAddress(ip("fd00:ec2::254"), 80), null)).verdict().reason());
            assertEquals(Reason.LOOPBACK, assertThrows(DestinationDeniedException.class,
                    () -> guard.verifyConnect(new InetSocketAddress(ip("127.0.0.1"), 8081), null)).verdict().reason());
            assertEquals(Reason.LOOPBACK, assertThrows(DestinationDeniedException.class,
                    () -> guard.verifyConnect(new InetSocketAddress(ip("::1"), 8081), null)).verdict().reason());
            assertEquals(Reason.UNSPECIFIED, assertThrows(DestinationDeniedException.class,
                    () -> guard.verifyConnect(new InetSocketAddress(ip("0.0.0.0"), 8081), null)).verdict().reason());
            assertEquals(Reason.RESERVED_NAME, assertThrows(DestinationDeniedException.class,
                    () -> guard.checkDestination("localhost:8081", true)).verdict().reason());

            // Denylist beats the exchange allowance
            assertEquals(Reason.OWN_PLATFORM, assertThrows(DestinationDeniedException.class,
                    () -> guard.verifyConnect(new InetSocketAddress(ip("10.9.1.1"), 80), null)).verdict().reason());
            HostResolver resolver = guard.around((h, p) -> new InetSocketAddress(ip("10.2.2.2"), p));
            assertEquals(Reason.OWN_PLATFORM, assertThrows(DestinationDeniedException.class,
                    () -> resolver.resolve("platform.example", 80)).verdict().reason());
            assertTrue(resolver.resolve("ok.example", 80).getAddress().getHostAddress().equals("10.2.2.2"));
        });
    }
}

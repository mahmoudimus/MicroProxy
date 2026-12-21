package org.microproxy.impl;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.URI;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.microproxy.AgentOptions;
import org.microproxy.HashPolicy;
import org.microproxy.HttpProxyServer;
import org.microproxy.HttpProxyServerBootstrap;
import org.microproxy.MicroProxy;
import org.microproxy.RelayOptions;
import org.microproxy.ReverseProxyMode;
import org.microproxy.TestBootstrap;
import org.microproxy.TunnelTokens;

/** The admin's {@code /config_dump} of a reverse-tunnel relay or agent. */
class AdminConfigDumpTunnelTest {

    private final List<HttpProxyServer> started = new CopyOnWriteArrayList<>();

    @AfterEach
    void tearDown() {
        started.forEach(HttpProxyServer::abort);
    }

    /** A tunnel service that does nothing, since the relay's and agent's own are not built yet. */
    private static final class Idle implements TunnelService {
        @Override
        public void start() {}

        @Override
        public void stopAccepting() {}

        @Override
        public void stop(Duration drain) {}
    }

    @SuppressWarnings("unchecked")
    private String mode(HttpProxyServerBootstrap bootstrap) {
        DefaultHttpProxyServerBootstrap b = (DefaultHttpProxyServerBootstrap) bootstrap;
        b.tunnelServiceForTests = server -> new Idle();
        DefaultHttpProxyServer server = (DefaultHttpProxyServer) b.start();
        started.add(server);
        List<Map<String, Object>> configs = (List<Map<String, Object>>) AdminConfigDump.dump(server, null).get("configs");
        return (String) ((Map<String, Object>) configs.getFirst().get("bootstrap")).get("mode");
    }

    @SuppressWarnings("unchecked")
    private Map<String, Object> tunnelSettings(HttpProxyServerBootstrap bootstrap, String role) {
        DefaultHttpProxyServerBootstrap b = (DefaultHttpProxyServerBootstrap) bootstrap;
        b.tunnelServiceForTests = server -> new Idle();
        DefaultHttpProxyServer server = (DefaultHttpProxyServer) b.start();
        started.add(server);
        List<Map<String, Object>> configs = (List<Map<String, Object>>) AdminConfigDump.dump(server, null).get("configs");
        return (Map<String, Object>) ((Map<String, Object>) configs.getFirst().get("bootstrap")).get(role);
    }

    @Test
    void aRelaysHashPoliciesAndTunnelLimitsAndAnAgentsInstanceAreShown() {
        RelayOptions.Builder relay = RelayOptions.builder()
                .authenticator(TunnelTokens.parse("notebooks=t0ken", "test")).allowPlaintextForTests(true);
        relay.backend("notebooks").hashPolicies(List.of(HashPolicy.cookie("nb", Duration.ofMinutes(1), "/"),
                HashPolicy.sourceIp().asTerminal()));
        relay.backend("docs").hashPolicies(List.of(HashPolicy.header("x-session")));
        assertEquals(Map.of("docs", List.of("header=x-session"), "notebooks", List.of("cookie=nb;ttl_ms=60000;path=/",
                "source_ip;terminal")),
                tunnelSettings(TestBootstrap.bootstrap().withPort(0).withRelay(relay.build()), "relay").get("hash_policies"));
        Map<String, Object> plain = tunnelSettings(TestBootstrap.bootstrap().withPort(0).withRelay(RelayOptions.builder()
                .authenticator(TunnelTokens.parse("notebooks=t0ken", "test")).allowPlaintextForTests(true).build()),
                "relay");
        assertEquals(Map.of(), plain.get("hash_policies"));
        assertTrue(plain.containsKey("max_tunnels_per_backend") && plain.get("max_tunnels_per_backend") == null);
        assertEquals(java.util.Collections.singletonMap("notebooks", null), plain.get("backend_max_tunnels"), "no limit");
        assertEquals(Map.of("docs", 1024, "notebooks", 1024), tunnelSettings(TestBootstrap.bootstrap().withPort(0)
                .withRelay(relay.build()), "relay").get("backend_max_tunnels"), "what their hash policies give them");
        assertTrue(plain.containsKey("max_tunnels_per_agent") && plain.get("max_tunnels_per_agent") == null);
        relay.maxTunnelsPerBackend(9).maxTunnelsPerAgent(3).backend("docs").maxTunnels(5);
        Map<String, Object> limited = tunnelSettings(TestBootstrap.bootstrap().withPort(0).withRelay(relay.build()), "relay");
        assertEquals(9, limited.get("max_tunnels_per_backend"));
        assertEquals(Map.of("docs", 5, "notebooks", 9), limited.get("backend_max_tunnels"), "what is enforced");
        assertEquals(3, limited.get("max_tunnels_per_agent"));
        AgentOptions.Builder agent = AgentOptions.builder().relay(URI.create("https://relay.example.com"))
                .backend("notebooks").target(ReverseProxyMode.parse("http://localhost:8080"));
        assertEquals("nb-1", tunnelSettings(TestBootstrap.bootstrap().withPort(0)
                .withAgent(agent.instance("nb-1").build()), "agent").get("instance"));
        Map<String, Object> none = tunnelSettings(TestBootstrap.bootstrap().withPort(0)
                .withAgent(agent.instance(null).build()), "agent");
        assertTrue(none.containsKey("instance") && none.get("instance") == null, none.toString());
    }

    @Test
    void aRelayOrAnAgentIsShownAsOne() {
        assertEquals("relay", mode(TestBootstrap.bootstrap().withPort(0).withRelay(RelayOptions.builder()
                .authenticator(TunnelTokens.parse("notebooks=t0ken", "test")).allowPlaintextForTests(true).build())));
        assertEquals("agent", mode(TestBootstrap.bootstrap().withPort(0).withAgent(AgentOptions.builder()
                .relay(URI.create("https://relay.example.com")).backend("notebooks")
                .target(ReverseProxyMode.parse("http://localhost:8080")).build())));
        assertEquals("regular", mode(TestBootstrap.bootstrap().withPort(0)));
    }
}

package org.microproxy.impl;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.net.URI;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.microproxy.AgentOptions;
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

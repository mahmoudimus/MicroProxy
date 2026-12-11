package org.microproxy.impl;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.URI;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.microproxy.AgentOptions;
import org.microproxy.HttpProxyServer;
import org.microproxy.HttpProxyServerBootstrap;
import org.microproxy.MicroProxy;
import org.microproxy.RelayOptions;
import org.microproxy.ReverseProxyMode;
import org.microproxy.ServerState;
import org.microproxy.SslContextSource;
import org.microproxy.TunnelTokens;
import org.microproxy.tls.SelfSignedSslContextSource;

/**
 * Reverse tunnels at startup: what a relay ({@code withRelay}) and an agent ({@code withAgent})
 * are checked for before anything binds, and when the server starts and stops its {@link
 * TunnelService}.
 */
class TunnelBootstrapTest {

    private static final SslContextSource TLS = new SelfSignedSslContextSource();

    private final List<HttpProxyServer> started = new CopyOnWriteArrayList<>();

    @AfterEach
    void tearDown() {
        Http2Support.presentForTesting = null;
        started.forEach(HttpProxyServer::abort);
    }

    private static RelayOptions.Builder relay() {
        return RelayOptions.builder().authenticator(TunnelTokens.parse("notebooks=t0ken", "test"));
    }

    private static AgentOptions.Builder agent() {
        return AgentOptions.builder().relay(URI.create("https://relay.example.com")).backend("notebooks");
    }

    /** A plain proxy on any port, with a TLS listener so that a relay's agents have TLS. */
    private static HttpProxyServerBootstrap tlsProxy() {
        return MicroProxy.bootstrap().withPort(0).withSslContextSource(TLS);
    }

    private static String refused(HttpProxyServerBootstrap b) {
        return assertThrows(IllegalStateException.class, b::start).getMessage();
    }

    // ---- what a relay and an agent are checked for --------------------------------------------

    @Test
    void aValidRelayOrAgentPassesTheChecksButIsNotAvailableYet() {
        String relay = assertThrows(UnsupportedOperationException.class,
                () -> tlsProxy().withRelay(relay().build()).start()).getMessage();
        assertTrue(relay.contains("relay (withRelay)"), relay);
        String agent = assertThrows(UnsupportedOperationException.class, () -> MicroProxy.bootstrap().withPort(0)
                .withAgent(agent().target(ReverseProxyMode.parse("http://localhost:8080")).build()).start()).getMessage();
        assertTrue(agent.contains("agent (withAgent)"), agent);
    }

    @Test
    void aProxyIsARelayOrAnAgentNotBoth() {
        String e = refused(tlsProxy().withRelay(relay().build())
                .withAgent(agent().target(ReverseProxyMode.parse("http://localhost:8080")).build()));
        assertTrue(e.contains("not both"), e);
    }

    @Test
    void aRelayServesNoSocksOrTransparentClients() {
        assertTrue(refused(MicroProxy.bootstrap().withPort(0).withSocksServer(true)
                .withRelay(relay().allowPlaintextForTests(true).build())).contains("SOCKS"));
        assertTrue(refused(MicroProxy.bootstrap().withPort(0).withSocksDetection(true)
                .withRelay(relay().allowPlaintextForTests(true).build())).contains("SOCKS"));
        assertTrue(refused(MicroProxy.bootstrap().withPort(0).withTransparent(true)
                .withRelay(relay().allowPlaintextForTests(true).build())).contains("transparent"));
    }

    @Test
    void anAgentServesNoSocksClients() {
        String e = refused(MicroProxy.bootstrap().withPort(0).withSocksServer(true)
                .withAgent(agent().target(ReverseProxyMode.parse("http://localhost:8080")).build()));
        assertTrue(e.startsWith("an agent (withAgent)"), e);
    }

    @Test
    void aRelayHasNoReverseProxyUpstream() {
        String e = refused(tlsProxy().withReverseProxy("http://localhost:8080").withRelay(relay().build()));
        assertTrue(e.contains("withReverseProxy"), e);
    }

    @Test
    void aRelayTakesCredentialsOnlyInsideTlsUnlessATestAllowsPlaintext() {
        String e = refused(MicroProxy.bootstrap().withPort(0).withRelay(relay().build()));
        assertTrue(e.contains("only inside TLS"), e);
        // A tunnel port of its own, with TLS of its own, is enough.
        assertThrows(UnsupportedOperationException.class, () -> MicroProxy.bootstrap().withPort(0)
                .withRelay(relay().tunnelPort(0).tls(TLS).build()).start());
        assertThrows(UnsupportedOperationException.class, () -> MicroProxy.bootstrap().withPort(0)
                .withRelay(relay().allowPlaintextForTests(true).build()).start());
    }

    @Test
    void theRelaysOwnTlsNeedsATunnelPort() {
        String e = refused(tlsProxy().withRelay(relay().tls(TLS).build()));
        assertTrue(e.contains("separate tunnel port"), e);
    }

    @Test
    void agentsUpgradeWithHttp1SoAnH2cOnlyListenerNeedsATunnelPort() {
        String e = refused(MicroProxy.bootstrap().withPort(0).withHttp2CleartextOnly(true)
                .withRelay(relay().allowPlaintextForTests(true).build()));
        assertTrue(e.contains("h2c-only"), e);
    }

    @Test
    void theKeepaliveIntervalMustBeBelowTheIdleTimeout() {
        // The defaults: 20 s keepalive, 70 s idle timeout.
        assertThrows(UnsupportedOperationException.class, () -> tlsProxy().withRelay(relay().build()).start());
        String e = refused(tlsProxy().withIdleConnectionTimeout(Duration.ofSeconds(20)).withRelay(relay().build()));
        assertTrue(e.contains("keepalive interval (PT20S) must be below the idle timeout (PT20S)"), e);
        refused(tlsProxy().withIdleConnectionTimeout(Duration.ofSeconds(10)).withRelay(relay().build()));
        assertThrows(UnsupportedOperationException.class, () -> tlsProxy()
                .withIdleConnectionTimeout(Duration.ofSeconds(20))
                .withRelay(relay().keepaliveInterval(Duration.ofSeconds(19)).build()).start());
        // No idle timeout: nothing to stay below.
        assertThrows(UnsupportedOperationException.class, () -> tlsProxy()
                .withIdleConnectionTimeout(Duration.ZERO).withRelay(relay().build()).start());
    }

    @Test
    void anAgentNeedsATarget() {
        String e = refused(MicroProxy.bootstrap().withPort(0).withAgent(agent().build()));
        assertTrue(e.contains("needs a target"), e);
        // The reverse proxy's upstream will do, and so will the same one twice.
        assertThrows(UnsupportedOperationException.class, () -> MicroProxy.bootstrap().withPort(0)
                .withReverseProxy("http://localhost:8080").withAgent(agent().build()).start());
        assertThrows(UnsupportedOperationException.class, () -> MicroProxy.bootstrap().withPort(0)
                .withReverseProxy("http://localhost:8080")
                .withAgent(agent().target(ReverseProxyMode.parse("http://localhost:8080")).build()).start());
    }

    @Test
    void anAgentsTargetAndTheReverseProxyMustAgree() {
        String e = refused(MicroProxy.bootstrap().withPort(0).withReverseProxy("http://localhost:8081")
                .withAgent(agent().target(ReverseProxyMode.parse("http://localhost:8080")).build()));
        assertTrue(e.contains("differs"), e);
    }

    @Test
    void anAgentsTargetIsNoTcpUpstream() {
        String e = refused(MicroProxy.bootstrap().withPort(0).withReverseProxy("tcp://localhost:5432")
                .withAgent(agent().build()));
        assertTrue(e.contains("not reverse:tcp://localhost:5432"), e);
    }

    @Test
    void tunnelsNeedTheHttp2Codec() {
        Http2Support.presentForTesting = false;
        String relay = refused(tlsProxy().withRelay(relay().build()));
        assertTrue(relay.startsWith("a relay (withRelay) carries its tunnels over HTTP/2"), relay);
        assertTrue(relay.contains("http2-codec"), relay);
        String agent = refused(MicroProxy.bootstrap().withPort(0)
                .withAgent(agent().target(ReverseProxyMode.parse("http://localhost:8080")).build()));
        assertTrue(agent.contains("http2-codec"), agent);
    }

    @Test
    void theOptionsAreCopiedWithTheBootstrap() {
        RelayOptions relayOptions = relay().build();
        AgentOptions agentOptions = agent().build();
        DefaultHttpProxyServerBootstrap b = (DefaultHttpProxyServerBootstrap) MicroProxy.bootstrap()
                .withRelay(relayOptions).withAgent(agentOptions);
        DefaultHttpProxyServerBootstrap copy = b.copy();
        assertSame(relayOptions, copy.relay);
        assertSame(agentOptions, copy.agent);
        b.withRelay(null).withAgent(null);
        assertEquals(null, b.relay);
        assertSame(relayOptions, copy.relay, "the copy keeps its own");
    }

    // ---- when the server starts and stops its tunnels -----------------------------------------

    /** A {@link TunnelService} that records its calls, and what the server looked like at start. */
    private static final class Recorder implements TunnelService {
        final List<String> calls = new CopyOnWriteArrayList<>();
        final AtomicReference<DefaultHttpProxyServer> server = new AtomicReference<>();
        RuntimeException failStart;
        RuntimeException failStop;

        @Override
        public void start() {
            DefaultHttpProxyServer s = server.get();
            calls.add("start bound=" + (s.getListenAddress() != null) + " " + s.state());
            if (failStart != null) throw failStart;
        }

        @Override
        public void stop(Duration drain) {
            calls.add("stop " + drain);
            if (failStop != null) throw failStop;
        }
    }

    private HttpProxyServer start(Recorder recorder, Duration drainTime) {
        DefaultHttpProxyServerBootstrap b = (DefaultHttpProxyServerBootstrap) MicroProxy.bootstrap().withPort(0)
                .withDrainTime(drainTime);
        b.tunnelServiceForTests = server -> {
            recorder.server.set(server);
            return recorder;
        };
        HttpProxyServer server = b.start();
        started.add(server);
        return server;
    }

    @Test
    void theTunnelsStartOnceTheListenersAreBound() {
        Recorder recorder = new Recorder();
        HttpProxyServer server = start(recorder, Duration.ofSeconds(5));
        assertEquals(List.of("start bound=true LIVE"), recorder.calls);
        assertSame(server, recorder.server.get());
        assertSame(recorder, recorder.server.get().tunnel);
    }

    @Test
    void aGracefulStopDrainsTheTunnelsForTheDrainTimeThenClosesThem() {
        Recorder recorder = new Recorder();
        HttpProxyServer server = start(recorder, Duration.ofMillis(1500));
        server.stop();
        assertEquals(List.of("start bound=true LIVE", "stop PT1.5S", "stop PT0S"), recorder.calls);
        assertEquals(ServerState.STOPPED, server.state());
    }

    @Test
    void anAbortClosesTheTunnelsAtOnce() {
        Recorder recorder = new Recorder();
        HttpProxyServer server = start(recorder, Duration.ofSeconds(5));
        server.abort();
        assertEquals(List.of("start bound=true LIVE", "stop PT0S", "stop PT0S"), recorder.calls);
    }

    @Test
    void aDrainStopsTheTunnelsForItsTimeAndClosesThemWhenItEnds() {
        Recorder recorder = new Recorder();
        HttpProxyServer server = start(recorder, Duration.ofSeconds(5));
        server.drain(Duration.ofMillis(50));
        assertEquals(List.of("start bound=true LIVE", "stop PT0.05S", "stop PT0S"), recorder.calls);
        assertEquals(ServerState.DRAINING, server.state());
    }

    @Test
    void tunnelsThatFailToStartStopTheServer() {
        Recorder recorder = new Recorder();
        recorder.failStart = new IllegalStateException("cannot bind the tunnel port");
        DefaultHttpProxyServerBootstrap b = (DefaultHttpProxyServerBootstrap) MicroProxy.bootstrap().withPort(0);
        b.tunnelServiceForTests = server -> {
            recorder.server.set(server);
            return recorder;
        };
        IllegalStateException e = assertThrows(IllegalStateException.class, b::start);
        assertSame(recorder.failStart, e);
        DefaultHttpProxyServer server = recorder.server.get();
        assertNotNull(server);
        assertEquals(ServerState.STOPPED, server.state());
        assertEquals("start bound=true LIVE", recorder.calls.get(0));
        assertTrue(recorder.calls.subList(1, recorder.calls.size()).stream().allMatch("stop PT0S"::equals),
                recorder.calls.toString());
        assertTrue(recorder.calls.size() > 1, recorder.calls.toString());
    }

    @Test
    void tunnelsThatFailToStopDoNotKeepTheServerFromStopping() {
        Recorder recorder = new Recorder();
        recorder.failStop = new IllegalStateException("already closed");
        HttpProxyServer server = start(recorder, Duration.ofMillis(100));
        server.stop();
        assertEquals(ServerState.STOPPED, server.state());
        assertEquals(List.of("start bound=true LIVE", "stop PT0.1S", "stop PT0S"), recorder.calls);
    }

    @Test
    void aProxyWithoutTunnelsHasNoTunnelService() {
        DefaultHttpProxyServerBootstrap b = (DefaultHttpProxyServerBootstrap) MicroProxy.bootstrap().withPort(0);
        DefaultHttpProxyServer server = (DefaultHttpProxyServer) b.start();
        started.add(server);
        assertEquals(null, server.tunnel);
    }
}

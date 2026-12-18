package org.microproxy.impl;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.URI;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.microproxy.AgentOptions;
import org.microproxy.HttpFiltersChain;
import org.microproxy.HttpFiltersSource;
import org.microproxy.HttpFiltersSourceAdapter;
import org.microproxy.HttpProxyServer;
import org.microproxy.HttpProxyServerBootstrap;
import org.microproxy.MicroProxy;
import org.microproxy.RelayOptions;
import org.microproxy.ReverseProxyMode;
import org.microproxy.ProxyProtocolMode;
import org.microproxy.ServerState;
import org.microproxy.SslContextSource;
import org.microproxy.TestBootstrap;
import org.microproxy.TestSupport;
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

    /**
     * The relay the agents started here dial: a loopback socket that accepts and never answers, so
     * no test dials out of the machine, and the TLS handshake waits until the agent is stopped.
     */
    private static ServerSocket sink;
    private static final AtomicInteger SINK_DIALS = new AtomicInteger();
    private static final List<Socket> SINK_SOCKETS = new CopyOnWriteArrayList<>();

    @BeforeAll
    static void openSink() throws IOException {
        sink = new ServerSocket(0, 50, TestSupport.LOOPBACK);
        Thread.ofVirtual().start(() -> {
            while (!sink.isClosed()) {
                try {
                    SINK_SOCKETS.add(sink.accept());
                    SINK_DIALS.incrementAndGet();
                } catch (IOException e) {
                    return;
                }
            }
        });
    }

    @AfterAll
    static void closeSink() throws IOException {
        sink.close();
        for (Socket s : SINK_SOCKETS) s.close();
    }

    @AfterEach
    void tearDown() {
        Http2Support.presentForTesting = null;
        started.forEach(HttpProxyServer::abort);
    }

    private static RelayOptions.Builder relay() {
        return RelayOptions.builder().authenticator(TunnelTokens.parse("notebooks=t0ken", "test"));
    }

    private static AgentOptions.Builder agent() {
        return AgentOptions.builder().relay(URI.create("https://localhost:" + sink.getLocalPort()))
                .backend("notebooks");
    }

    /** A plain proxy on any port, with a TLS listener so that a relay's agents have TLS. */
    private static HttpProxyServerBootstrap tlsProxy() {
        return TestBootstrap.bootstrap().withPort(0).withSslContextSource(TLS);
    }

    private static String refused(HttpProxyServerBootstrap b) {
        return assertThrows(IllegalStateException.class, b::start).getMessage();
    }

    /**
     * Starts {@code b}, an agent's bootstrap, which goes LIVE and dials the {@link #sink} (it is
     * stopped after the test).
     */
    private void startsAsAgent(HttpProxyServerBootstrap b) {
        int before = SINK_DIALS.get();
        HttpProxyServer agent = b.start();
        started.add(agent);
        assertEquals(ServerState.LIVE, agent.state());
        TestSupport.eventually("the agent to dial its relay", () -> SINK_DIALS.get() > before);
    }

    // ---- what a relay and an agent are checked for --------------------------------------------

    @Test
    void aValidRelayOrAgentPassesTheChecksButIsNotAvailableYet() {
        String relay = assertThrows(UnsupportedOperationException.class,
                () -> tlsProxy().withRelay(relay().build()).start()).getMessage();
        assertTrue(relay.contains("relay (withRelay)"), relay);
        assertTrue(relay.contains("--tunnel-port, tunnel_port"), "names the flag and the property too: " + relay);
        // An agent is (T05): it starts, and dials its relay meanwhile.
        startsAsAgent(TestBootstrap.bootstrap().withPort(0)
                .withAgent(agent().target(ReverseProxyMode.parse("http://localhost:8080")).build()));
    }

    @Test
    void aProxyIsARelayOrAnAgentNotBoth() {
        String e = refused(tlsProxy().withRelay(relay().build())
                .withAgent(agent().target(ReverseProxyMode.parse("http://localhost:8080")).build()));
        assertTrue(e.contains("not both"), e);
    }

    @Test
    void aRelayServesNoSocksOrTransparentClients() {
        assertTrue(refused(TestBootstrap.bootstrap().withPort(0).withSocksServer(true)
                .withRelay(relay().allowPlaintextForTests(true).build())).contains("SOCKS"));
        assertTrue(refused(TestBootstrap.bootstrap().withPort(0).withSocksDetection(true)
                .withRelay(relay().allowPlaintextForTests(true).build())).contains("SOCKS"));
        assertTrue(refused(TestBootstrap.bootstrap().withPort(0).withTransparent(true)
                .withRelay(relay().allowPlaintextForTests(true).build())).contains("transparent"));
    }

    @Test
    void anAgentServesNoSocksClients() {
        String e = refused(TestBootstrap.bootstrap().withPort(0).withSocksServer(true)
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
        String e = refused(TestBootstrap.bootstrap().withPort(0).withRelay(relay().build()));
        assertTrue(e.contains("only inside TLS"), e);
        // A tunnel port of its own, with TLS of its own, is enough: such a relay starts, its user
        // requests going down the tunnels.
        DefaultHttpProxyServer server = (DefaultHttpProxyServer) TestBootstrap.bootstrap().withPort(0)
                .withRelay(relay().tunnelPort(0).tls(TLS).build()).start();
        started.add(server);
        assertTrue(server.tunnel instanceof TunnelListener, String.valueOf(server.tunnel));
        assertSame(((TunnelListener) server.tunnel).registry(), server.tunnels);
        // A relay with neither a tunnel port nor agents on the user listener (sameListener) does not start.
        String listener = assertThrows(UnsupportedOperationException.class, () -> TestBootstrap.bootstrap().withPort(0)
                .withRelay(relay().allowPlaintextForTests(true).build()).start()).getMessage();
        assertTrue(listener.contains("relay (withRelay)") && listener.contains("tunnelPort"), listener);
    }

    @Test
    void theRelaysOwnTlsNeedsATunnelPort() {
        String e = refused(tlsProxy().withRelay(relay().tls(TLS).build()));
        assertTrue(e.contains("separate tunnel port"), e);
    }

    @Test
    void agentsUpgradeWithHttp1SoAnH2cOnlyListenerNeedsATunnelPort() {
        String e = refused(TestBootstrap.bootstrap().withPort(0).withHttp2CleartextOnly(true)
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
    void aRelayWithAHeaderRouteTakesNoHttpCache() {
        // The cache keys its entries on the URL, which does not name the backend a header picks:
        // it would answer requests routed to one backend with another's responses.
        String e = refused(tlsProxy().withHttpCache(org.microproxy.cache.HttpCache.builder().build())
                .withRelay(relay().route(RelayOptions.Route.header()).defaultBackend("notebooks").build()));
        assertTrue(e.contains("header route") && e.contains("withHttpCache"), e);
        assertTrue(e.contains("--cache-dir") && e.contains("--tunnel-routes"), "names the flags too: " + e);
        // A cache among the filters is a cache too, and any header route counts.
        HttpFiltersSource cacheAmongFilters = HttpFiltersChain.of(new HttpFiltersSourceAdapter() {},
                org.microproxy.cache.HttpCache.builder().build());
        assertTrue(refused(tlsProxy().withFiltersSource(cacheAmongFilters)
                .withRelay(relay().route(RelayOptions.Route.hostSuffix(".relay.test"))
                        .route(RelayOptions.Route.header("X-Team")).build())).contains("header route"));
        // Host and path routes route by what the cache keys on: such a relay passes the checks.
        assertThrows(UnsupportedOperationException.class, () -> tlsProxy()
                .withHttpCache(org.microproxy.cache.HttpCache.builder().build())
                .withRelay(relay().route(RelayOptions.Route.hostSuffix(".relay.test"))
                        .route(RelayOptions.Route.pathPrefix("/nb/", "notebooks", true)).build()).start());
        // And a header route without a cache does too.
        assertThrows(UnsupportedOperationException.class, () -> tlsProxy().withFiltersSource(
                new HttpFiltersSourceAdapter() {}).withRelay(relay().route(RelayOptions.Route.header()).build()).start());
    }

    @Test
    void aRelayWithAFlowRouteTakesNoHttpCache() {
        // As a header's, the backend a filter or script asks for is not in the cache's key.
        String e = refused(tlsProxy().withHttpCache(org.microproxy.cache.HttpCache.builder().build())
                .withRelay(relay().route(RelayOptions.Route.flow()).defaultBackend("notebooks").build()));
        assertTrue(e.contains("flow route") && e.contains("withHttpCache") && e.contains("--tunnel-routes"), e);
        assertThrows(UnsupportedOperationException.class, () -> tlsProxy().withFiltersSource(
                new HttpFiltersSourceAdapter() {}).withRelay(relay().route(RelayOptions.Route.flow()).build()).start());
    }

    @Test
    void anAgentNeedsATarget() {
        String e = refused(TestBootstrap.bootstrap().withPort(0).withAgent(agent().build()));
        assertTrue(e.contains("needs a target"), e);
        // The reverse proxy's upstream will do, and so will the same one twice.
        startsAsAgent(TestBootstrap.bootstrap().withPort(0)
                .withReverseProxy("http://localhost:8080").withAgent(agent().build()));
        startsAsAgent(TestBootstrap.bootstrap().withPort(0)
                .withReverseProxy("http://localhost:8080")
                .withAgent(agent().target(ReverseProxyMode.parse("http://localhost:8080")).build()));
    }

    @Test
    void anAgentsBackendNameMustFitTheUpgradeHeader() {
        // A backend name may have '_' (TunnelPrincipal), but MicroProxy-Backend takes none.
        AgentOptions options = agent().backend("note_books").target(ReverseProxyMode.parse("http://localhost:8080"))
                .build();
        String e = refused(TestBootstrap.bootstrap().withPort(0).withAgent(options));
        assertTrue(e.contains("MicroProxy-Backend") && e.contains("'_' is not allowed") && e.contains("note_books"), e);
    }

    @Test
    void anAgentTakesNoProxyProtocol() {
        for (ProxyProtocolMode mode : List.of(ProxyProtocolMode.REQUIRED, ProxyProtocolMode.OPTIONAL)) {
            String e = refused(TestBootstrap.bootstrap().withPort(0).withAcceptProxyProtocol(mode)
                    .withAgent(agent().target(ReverseProxyMode.parse("http://localhost:8080")).build()));
            assertTrue(e.contains("PROXY protocol"), mode + ": " + e);
        }
        String e = refused(TestBootstrap.bootstrap().withPort(0).withAcceptProxyProtocol(true)
                .withAgent(agent().target(ReverseProxyMode.parse("http://localhost:8080")).build()));
        assertTrue(e.contains("PROXY protocol"), e);
    }

    @Test
    void anAgentsTargetAndTheReverseProxyMustAgree() {
        String e = refused(TestBootstrap.bootstrap().withPort(0).withReverseProxy("http://localhost:8081")
                .withAgent(agent().target(ReverseProxyMode.parse("http://localhost:8080")).build()));
        assertTrue(e.contains("differs"), e);
    }

    @Test
    void anAgentsTargetIsNoTcpUpstream() {
        String e = refused(TestBootstrap.bootstrap().withPort(0).withReverseProxy("tcp://localhost:5432")
                .withAgent(agent().build()));
        assertTrue(e.contains("not reverse:tcp://localhost:5432"), e);
    }

    @Test
    void anAgentTakesAnH2cTargetWithHttp2ToServersOn() {
        ReverseProxyMode h2c = ReverseProxyMode.parse("h2c://localhost:50051");
        startsAsAgent(TestBootstrap.bootstrap().withPort(0).withAgent(agent().target(h2c).build()));
        // HTTP/2 with prior knowledge or nothing: the error names the agent's target, not a reverse proxy.
        String e = refused(TestBootstrap.bootstrap().withPort(0).withHttp2Upstream(false)
                .withAgent(agent().target(h2c).build()));
        assertEquals("an agent's h2c:// target (AgentOptions.Builder.target, --tunnel-to, tunnel_to) is spoken to in"
                + " HTTP/2 only, so HTTP/2 to servers (withHttp2Upstream, --http2-upstream, http2_upstream) cannot be"
                + " off", e);
        String reverse = refused(TestBootstrap.bootstrap().withPort(0).withHttp2Upstream(false)
                .withReverseProxy("h2c://localhost:50051"));
        assertTrue(reverse.startsWith("an h2c:// reverse proxy upstream is spoken to in HTTP/2 only"), reverse);
    }

    @Test
    void tunnelsNeedTheHttp2Codec() {
        Http2Support.presentForTesting = false;
        String relay = refused(tlsProxy().withRelay(relay().build()));
        assertTrue(relay.startsWith("a relay (withRelay) carries its tunnels over HTTP/2"), relay);
        assertTrue(relay.contains("http2-codec"), relay);
        String agent = refused(TestBootstrap.bootstrap().withPort(0)
                .withAgent(agent().target(ReverseProxyMode.parse("http://localhost:8080")).build()));
        assertTrue(agent.contains("http2-codec"), agent);
    }

    @Test
    void theOptionsAreCopiedWithTheBootstrap() {
        RelayOptions relayOptions = relay().build();
        AgentOptions agentOptions = agent().build();
        DefaultHttpProxyServerBootstrap b = (DefaultHttpProxyServerBootstrap) TestBootstrap.bootstrap()
                .withRelay(relayOptions).withAgent(agentOptions);
        DefaultHttpProxyServerBootstrap copy = b.copy();
        assertSame(relayOptions, copy.relay);
        assertSame(agentOptions, copy.agent);
        b.withRelay(null).withAgent(null);
        assertEquals(null, b.relay);
        assertSame(relayOptions, copy.relay, "the copy keeps its own");
    }

    // ---- when the server starts and stops its tunnels -----------------------------------------

    /**
     * A {@link TunnelService} that records its calls, what the server looked like at start (bound,
     * its state, its health check's status), and whether two calls ever overlapped.
     */
    private static class Recorder implements TunnelService {
        final List<String> calls = new CopyOnWriteArrayList<>();
        final AtomicReference<DefaultHttpProxyServer> server = new AtomicReference<>();
        final AtomicInteger inCall = new AtomicInteger();
        final AtomicInteger overlaps = new AtomicInteger();
        RuntimeException failStart;
        RuntimeException failStop;

        @Override
        public void start() {
            enter();
            try {
                DefaultHttpProxyServer s = server.get();
                calls.add("start bound=" + (s.getListenAddress() != null) + " " + s.state() + " "
                        + s.healthCheckResponse().status().code());
                if (failStart != null) throw failStart;
            } finally {
                inCall.decrementAndGet();
            }
        }

        @Override
        public void stopAccepting() {
            enter();
            try {
                calls.add("stopAccepting");
            } finally {
                inCall.decrementAndGet();
            }
        }

        @Override
        public void stop(Duration drain) {
            enter();
            try {
                calls.add("stop " + drain);
                stopping(drain);
                if (failStop != null) throw failStop;
            } finally {
                inCall.decrementAndGet();
            }
        }

        /** Called inside {@link #stop}, while the call is in progress. */
        void stopping(Duration drain) {}

        private void enter() {
            if (inCall.incrementAndGet() > 1) overlaps.incrementAndGet();
        }
    }

    private HttpProxyServer start(Recorder recorder, Duration drainTime) {
        DefaultHttpProxyServerBootstrap b = (DefaultHttpProxyServerBootstrap) TestBootstrap.bootstrap().withPort(0)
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
    void theTunnelsStartOnceTheListenersAreBoundBeforeTheProxyIsReady() {
        Recorder recorder = new Recorder();
        HttpProxyServer server = start(recorder, Duration.ofSeconds(5));
        assertEquals(List.of("start bound=true INITIALIZING 503"), recorder.calls);
        assertSame(server, recorder.server.get());
        assertSame(recorder, recorder.server.get().tunnel);
        // Ready once the tunnels have started, not before.
        assertEquals(ServerState.LIVE, server.state());
        assertEquals(200, recorder.server.get().healthCheckResponse().status().code());
    }

    @Test
    void stoppingTheListenersStopsTheTunnelsAcceptingAndLeavesTheOpenOnes() {
        Recorder recorder = new Recorder();
        HttpProxyServer server = start(recorder, Duration.ofMillis(100));
        server.stopListeners();
        assertEquals(List.of("start bound=true INITIALIZING 503", "stopAccepting"), recorder.calls);
        assertEquals(ServerState.DRAINING, server.state());
        server.stop();
        assertEquals(List.of("start bound=true INITIALIZING 503", "stopAccepting", "stop PT0.1S", "stop PT0S"),
                recorder.calls);
    }

    @Test
    void theTunnelsAreNeverCalledConcurrently() throws Exception {
        // The drain's stop waits in the service until the abort's stop arrives, or a while.
        CountDownLatch inDrainStop = new CountDownLatch(1);
        CountDownLatch secondCall = new CountDownLatch(1);
        Recorder recorder = new Recorder() {
            @Override
            void stopping(Duration drain) {
                if (inDrainStop.getCount() == 0) {
                    secondCall.countDown();
                    return;
                }
                inDrainStop.countDown();
                try {
                    secondCall.await(500, TimeUnit.MILLISECONDS);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
            }
        };
        HttpProxyServer server = start(recorder, Duration.ofSeconds(5));
        Thread drain = Thread.ofVirtual().start(() -> server.drain(Duration.ofSeconds(30)));
        assertTrue(inDrainStop.await(10, TimeUnit.SECONDS));
        server.abort(); // from another thread, while the drain's stop is in progress
        drain.join(10_000);
        assertEquals(0, recorder.overlaps.get(), recorder.calls.toString());
        assertEquals("stop PT30S", recorder.calls.get(1));
        assertTrue(recorder.calls.subList(2, recorder.calls.size()).stream().allMatch("stop PT0S"::equals),
                recorder.calls.toString());
    }

    @Test
    void aRelaysIdleTimeoutStaysAboveItsKeepaliveIntervalWhileItRuns() {
        Recorder recorder = new Recorder();
        DefaultHttpProxyServerBootstrap b = (DefaultHttpProxyServerBootstrap) tlsProxy()
                .withRelay(relay().keepaliveInterval(Duration.ofSeconds(20)).build());
        b.tunnelServiceForTests = server -> {
            recorder.server.set(server);
            return recorder;
        };
        HttpProxyServer server = b.start();
        started.add(server);
        String e = assertThrows(IllegalArgumentException.class,
                () -> server.setIdleConnectionTimeout(Duration.ofSeconds(20))).getMessage();
        assertTrue(e.contains("keepalive interval (PT20S) must be below the idle timeout (PT20S)"), e);
        assertThrows(IllegalArgumentException.class, () -> server.setIdleConnectionTimeout(Duration.ofSeconds(5)));
        assertEquals(Duration.ofSeconds(70), server.getIdleConnectionTimeout(), "the refused timeouts were not set");
        server.setIdleConnectionTimeout(Duration.ofSeconds(21));
        assertEquals(Duration.ofSeconds(21), server.getIdleConnectionTimeout());
        server.setIdleConnectionTimeout(Duration.ZERO); // no idle timeout: nothing to stay below
        assertEquals(Duration.ZERO, server.getIdleConnectionTimeout());
        server.setIdleConnectionTimeout(null);
        assertEquals(Duration.ZERO, server.getIdleConnectionTimeout());
    }

    @Test
    void aProxyThatIsNoRelayTakesAnyIdleTimeout() {
        HttpProxyServer server = start(new Recorder(), Duration.ofSeconds(1));
        server.setIdleConnectionTimeout(Duration.ofSeconds(1));
        assertEquals(Duration.ofSeconds(1), server.getIdleConnectionTimeout());
    }

    @Test
    void aClonedRelayTakesAnyFreeTunnelPortForAFixedOne() {
        for (int port : new int[] {8443, 0, -1}) {
            Recorder recorder = new Recorder();
            RelayOptions options = relay().tunnelPort(port).build();
            DefaultHttpProxyServerBootstrap b = (DefaultHttpProxyServerBootstrap) tlsProxy().withRelay(options);
            b.tunnelServiceForTests = server -> {
                recorder.server.set(server);
                return recorder;
            };
            HttpProxyServer server = b.start();
            started.add(server);
            RelayOptions cloned = ((DefaultHttpProxyServerBootstrap) server.clone()).relay;
            if (port > 0) {
                assertEquals(0, cloned.tunnelPort());
                assertEquals(options.toBuilder().tunnelPort(0).build().toString(), cloned.toString(),
                        "only the port changes");
            } else {
                assertSame(options, cloned, "port " + port);
            }
        }
    }

    @Test
    void aGracefulStopDrainsTheTunnelsForTheDrainTimeThenClosesThem() {
        Recorder recorder = new Recorder();
        HttpProxyServer server = start(recorder, Duration.ofMillis(1500));
        server.stop();
        assertEquals(List.of("start bound=true INITIALIZING 503", "stop PT1.5S", "stop PT0S"), recorder.calls);
        assertEquals(ServerState.STOPPED, server.state());
    }

    @Test
    void anAbortClosesTheTunnelsAtOnce() {
        Recorder recorder = new Recorder();
        HttpProxyServer server = start(recorder, Duration.ofSeconds(5));
        server.abort();
        assertEquals(List.of("start bound=true INITIALIZING 503", "stop PT0S", "stop PT0S"), recorder.calls);
    }

    @Test
    void aDrainStopsTheTunnelsForItsTimeAndClosesThemWhenItEnds() {
        Recorder recorder = new Recorder();
        HttpProxyServer server = start(recorder, Duration.ofSeconds(5));
        server.drain(Duration.ofMillis(50));
        assertEquals(List.of("start bound=true INITIALIZING 503", "stop PT0.05S", "stop PT0S"), recorder.calls);
        assertEquals(ServerState.DRAINING, server.state());
    }

    @Test
    void tunnelsThatFailToStartStopTheServer() {
        Recorder recorder = new Recorder();
        recorder.failStart = new IllegalStateException("cannot bind the tunnel port");
        DefaultHttpProxyServerBootstrap b = (DefaultHttpProxyServerBootstrap) TestBootstrap.bootstrap().withPort(0);
        b.tunnelServiceForTests = server -> {
            recorder.server.set(server);
            return recorder;
        };
        IllegalStateException e = assertThrows(IllegalStateException.class, b::start);
        assertSame(recorder.failStart, e);
        DefaultHttpProxyServer server = recorder.server.get();
        assertNotNull(server);
        assertEquals(ServerState.STOPPED, server.state());
        assertEquals("start bound=true INITIALIZING 503", recorder.calls.get(0));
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
        assertEquals(List.of("start bound=true INITIALIZING 503", "stop PT0.1S", "stop PT0S"), recorder.calls);
    }

    @Test
    void aProxyWithoutTunnelsHasNoTunnelService() {
        DefaultHttpProxyServerBootstrap b = (DefaultHttpProxyServerBootstrap) TestBootstrap.bootstrap().withPort(0);
        DefaultHttpProxyServer server = (DefaultHttpProxyServer) b.start();
        started.add(server);
        assertEquals(null, server.tunnel);
    }
}

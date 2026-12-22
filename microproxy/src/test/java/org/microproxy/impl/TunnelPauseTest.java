package org.microproxy.impl;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.sun.net.httpserver.HttpServer;
import io.github.mahmoudimus.http2.Frame;
import io.github.mahmoudimus.http2.FrameReader;
import io.github.mahmoudimus.http2.FrameWriter;
import io.github.mahmoudimus.http2.HeaderField;
import io.github.mahmoudimus.http2.HpackEncoder;
import io.github.mahmoudimus.http2.Http2Settings;
import java.io.IOException;
import java.io.OutputStream;
import java.net.Socket;
import java.net.URI;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.microproxy.AgentOptions;
import org.microproxy.HttpProxyServer;
import org.microproxy.ReverseProxyMode;
import org.microproxy.TestBootstrap;
import org.microproxy.TestSupport;

/**
 * An agent tells its relays that its target's health changed ({@link TunnelAgent#healthChanged}); one of them
 * reads nothing.
 */
@Timeout(value = 60, unit = TimeUnit.SECONDS)
class TunnelPauseTest {

    private static final int MAX = Http2Settings.MAX_CONCURRENT_STREAMS;

    private final List<Socket> tunnels = new CopyOnWriteArrayList<>();
    private final CountDownLatch over = new CountDownLatch(1);
    private TestSupport.RawServer relay;
    private HttpServer target;
    private HttpProxyServer proxy;
    private TunnelAgent agent;

    @BeforeEach
    void start() {
        relay = TestSupport.rawServer(s -> {
            TunnelProbe.readUpgrade(s.getInputStream(), TunnelHandshake.PATH);
            TunnelProbe.accept(s.getOutputStream());
            FrameWriter w = new FrameWriter(s.getOutputStream());
            w.writeClientPreface();
            w.writeSettings(Map.of(Http2Settings.INITIAL_WINDOW_SIZE, (long) Integer.MAX_VALUE));
            w.writeWindowUpdate(0, Integer.MAX_VALUE - 65_535);
            w.flush();
            s.setSoTimeout(20_000);
            tunnels.add(s);
            over.await();
        });
        target = TestSupport.origin(exchange -> {
            exchange.sendResponseHeaders(200, 0);
            try (OutputStream out = exchange.getResponseBody()) {
                while (true) out.write(new byte[65_536]);
            }
        });
    }

    @AfterEach
    void stop() throws IOException {
        over.countDown();
        if (proxy != null) proxy.abort();
        for (Socket s : tunnels) s.close();
        relay.close();
        target.stop(0);
    }

    /** The agent's tunnels, once it serves them. */
    private List<ClientConnection> agent(int connections) {
        proxy = TestBootstrap.bootstrap().withPort(0).withAgent(AgentOptions.builder()
                .relay(URI.create("http://localhost:" + relay.port())).allowPlaintextForTests(true).backend("nb")
                .token(() -> "t0ken").connections(connections)
                .target(ReverseProxyMode.parse("http://127.0.0.1:" + target.getAddress().getPort())).build()).start();
        agent = (TunnelAgent) ((DefaultHttpProxyServer) proxy).tunnel;
        // (The relay's SETTINGS acknowledged: the preface went out before.)
        TestSupport.eventually("the tunnels", () -> tunnels.size() == connections && agent.tunnels.size() == connections
                && agent.tunnels.stream().allMatch(c -> c.http2 != null && c.http2.peerSettings.initialWindowSize() > 65_535));
        return List.copyOf(agent.tunnels);
    }

    /** Tells the agent of a change on another thread; it must not wait for a relay. */
    private void changed(boolean healthy) throws Exception {
        CompletableFuture<Void> told = new CompletableFuture<>();
        Thread.ofVirtual().start(() -> {
            agent.healthChanged(healthy);
            told.complete(null);
        });
        told.get(10, TimeUnit.SECONDS);
    }

    /** Whether {@code tunnel}'s relay was told {@code limit}, and no thread is left to tell it more. */
    private static boolean told(ClientConnection tunnel, int limit) {
        return !tunnel.tunnelStreamLimitSending.get() && tunnel.http2.streamLimit() == limit;
    }

    @ParameterizedTest
    @ValueSource(ints = {0, 1})
    void aRelayThatReadsNothingHoldsUpNoOtherAndIsToldTheLatest(int slow) throws Exception {
        List<ClientConnection> open = agent(2);
        ClientConnection stalled = open.get(slow);
        ClientConnection other = open.get(1 - slow);
        int limit = stalled.http2.streamLimit();
        assertTrue(limit > 0);
        stalled.http2.writeLock.lock(); // (as a write that waits for the relay)
        try {
            changed(false);
            TestSupport.eventually("the other tunnel paused", () -> other.http2.streamLimit() == 0);
            // (Set by the thread that sends it, before it waits to write.)
            TestSupport.eventually("the stalled one's SETTINGS wait", () -> stalled.http2.streamLimit() == 0);
            for (int i = 0; i < 100; i++) {
                changed(true);
                changed(false);
            }
            changed(true);
            TestSupport.eventually("the other tunnel resumed", () -> told(other, limit));
            assertEquals(0, stalled.tunnelStreamLimitLock.getQueueLength(), "one thread for the stalled one");
        } finally {
            stalled.http2.writeLock.unlock();
        }
        TestSupport.eventually("the stalled one told", () -> told(stalled, limit));
        Socket relays = tunnels.stream().filter(s -> s.getPort() == stalled.rawSocket.getLocalPort()).findFirst().orElseThrow();
        FrameReader reader = new FrameReader(relays.getInputStream());
        List<Long> limits = new ArrayList<>();
        while (limits.size() < 3) {
            if (reader.readFrame() instanceof Frame.Settings s && s.values().containsKey(MAX)) limits.add(s.values().get(MAX));
        }
        assertEquals(List.of((long) limit, 0L, (long) limit), limits, "the preface's, what waited, and the latest");
    }

    @Test
    void whatTellsARelayEndsWithTheTunnel() throws Exception {
        ClientConnection tunnel = agent(1).getFirst();
        Socket theirs = tunnels.getFirst();
        FrameWriter w = new FrameWriter(theirs.getOutputStream());
        w.writeHeaders(1, new HpackEncoder().encode(List.of(new HeaderField(":method", "GET"),
                new HeaderField(":scheme", "https"), new HeaderField(":authority", "nb.test"),
                new HeaderField(":path", "/"))), true);
        w.flush();
        // An endless response the relay does not read.
        TestSupport.eventually("a write waits for the relay", () -> {
            long since = tunnel.http2.writeStartedNanos;
            return since != 0 && System.nanoTime() - since > 300_000_000L;
        });
        changed(false);
        TestSupport.eventually("the SETTINGS wait", () -> tunnel.http2.streamLimit() == 0);
        assertTrue(tunnel.tunnelStreamLimitSending.get());
        theirs.close();
        TestSupport.eventually("the thread ended", () -> !tunnel.tunnelStreamLimitSending.get());
    }

    @Test
    void aTunnelWhoseRelayCannotBeToldIsClosedAndDialedAgain() throws Exception {
        ClientConnection tunnel = agent(1).getFirst();
        Http2Endpoint.writing = (endpoint, opening) -> {
            if (endpoint == tunnel.http2 && Thread.currentThread().getName().endsWith("-tunnel-limit")) {
                throw new IllegalStateException("thrown by the test");
            }
        };
        try {
            changed(false);
            TestSupport.eventually("another tunnel", () -> tunnels.size() == 2 && agent.tunnels.size() == 1
                    && !agent.tunnels.contains(tunnel));
        } finally {
            Http2Endpoint.writing = (endpoint, opening) -> { };
        }
        assertTrue(tunnels.getFirst().getInputStream().readAllBytes().length > 0, "the first one's end");
    }
}

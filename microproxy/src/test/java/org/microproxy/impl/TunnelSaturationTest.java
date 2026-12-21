package org.microproxy.impl;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.URI;
import java.net.http.HttpClient;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.microproxy.AgentOptions;
import org.microproxy.Http2Options;
import org.microproxy.HttpProxyServer;
import org.microproxy.HttpProxyServerBootstrap;
import org.microproxy.RelayOptions;
import org.microproxy.RetryBackoff;
import org.microproxy.ReverseProxyMode;
import org.microproxy.TestBootstrap;
import org.microproxy.TestSupport;
import org.microproxy.TunnelTokens;
import org.microproxy.tls.CertificateAuthority;

/**
 * A tunnel whose two directions are full at once, with a PING ahead of the bytes in each: each end has
 * an answer to write that waits for the other to read. Neither may stop reading for it.
 */
class TunnelSaturationTest {

    private static final CertificateAuthority CA = CertificateAuthority.generate("tunnel-saturation-test-ca");
    private static final InetAddress LOOPBACK = TestSupport.LOOPBACK;
    private static final int EACH = 300;
    private static final String BIG = "x".repeat(20_000);

    private final List<AutoCloseable> closing = new CopyOnWriteArrayList<>();

    @AfterEach
    void tearDown() {
        for (int i = closing.size() - 1; i >= 0; i--) {
            try {
                closing.get(i).close();
            } catch (Exception e) {
                // next
            }
        }
    }

    /** Forwards TCP connections to {@code port}, holding what it has while paused. */
    private final class Gate {
        final ServerSocket listener;
        private boolean paused;

        Gate(int port) throws IOException {
            listener = new ServerSocket();
            listener.setReceiveBufferSize(16_384);
            listener.bind(new InetSocketAddress(LOOPBACK, 0));
            closing.add(listener);
            Thread.ofPlatform().daemon().start(() -> {
                try {
                    while (true) {
                        Socket in = listener.accept();
                        in.setSendBufferSize(16_384);
                        Socket out = new Socket();
                        out.setReceiveBufferSize(16_384);
                        out.setSendBufferSize(16_384);
                        out.connect(new InetSocketAddress(LOOPBACK, port));
                        closing.add(in);
                        closing.add(out);
                        Thread.ofPlatform().daemon().start(() -> pump(in, out));
                        Thread.ofPlatform().daemon().start(() -> pump(out, in));
                    }
                } catch (IOException e) {
                    // closed
                }
            });
        }

        private void pump(Socket from, Socket to) {
            byte[] b = new byte[8192];
            try (from; to) {
                while (true) {
                    int n = from.getInputStream().read(b);
                    if (n < 0) return;
                    synchronized (this) {
                        while (paused) wait();
                    }
                    to.getOutputStream().write(b, 0, n);
                }
            } catch (IOException | InterruptedException e) {
                // the ends see it
            }
        }

        synchronized void pause(boolean pause) {
            paused = pause;
            notifyAll();
        }
    }

    private static boolean stalled(Http2Endpoint e) {
        long since = e.writeStartedNanos;
        return since != 0 && System.nanoTime() - since > TimeUnit.MILLISECONDS.toNanos(500);
    }

    @Test
    void bothDirectionsFullOverHttp2() throws Exception {
        saturate(true);
    }

    @Test
    void bothDirectionsFullOverAnUpgrade() throws Exception {
        saturate(false);
    }

    /**
     * The connection inside the tunnel is read by a thread that gives the tunnel's window back as it
     * reads, and so may wait for the outer connection's writer. That ends: the outer connection's
     * reader waits for no writer, so it reads on, and its writes go on once the network does.
     */
    @Test
    void theInnerReaderWaitsToGiveWindowBackAndAllGoesOn() throws Exception {
        start(true);
        TunnelHttp2 outer = (TunnelHttp2) ((StreamSocket) ((Http2Connection) far).socket).stream;
        List<CompletableFuture<Integer>> all = new ArrayList<>();
        // (Held here, as by a write that waits for the network, whatever the size of its buffers.)
        outer.writeLock.lock();
        try {
            for (int i = 0; i < EACH; i++) all.add(get("/x", BIG));
            TestSupport.eventually("the inner reader waits for the outer writer", () -> givesWindowBack(far));
            Http2Connection relays = ((TunnelListener) ((DefaultHttpProxyServer) relay).tunnel).http2Clients().getFirst().http2;
            for (int before = 0; before < 3; before++) {
                int waiting = outer.handed.size();
                relays.ping(before);
                TestSupport.eventually("the outer reader reads on", () -> outer.handed.size() > waiting);
            }
            assertTrue(givesWindowBack(far));
        } finally {
            outer.writeLock.unlock();
        }
        for (CompletableFuture<Integer> one : all) assertEquals(204, one.get(20, TimeUnit.SECONDS));
        assertEquals(1, TunnelProbe.agents(relay, "nb"));
        assertFalse(near.closed || far.closed, "the same tunnel");
    }

    /** Whether the thread that reads {@code e} waits to give window back to the tunnel it goes through. */
    private static boolean givesWindowBack(Http2Endpoint e) {
        Thread reading = e.reading;
        if (reading == null) return false;
        StackTraceElement[] stack = reading.getStackTrace();
        return java.util.Arrays.stream(stack)
                .anyMatch(f -> f.getClassName().endsWith("TunnelHttp2") && f.getMethodName().equals("credit"));
    }

    private HttpProxyServer relay;
    private Gate gate;
    /** The relay's end of the connection inside the tunnel, and the agent's. */
    private Http2Endpoint near;
    private Http2Endpoint far;
    private HttpClient user;
    /** How many requests for {@code /hold} came; they are answered from {@link #answer} on. */
    private final AtomicInteger held = new AtomicInteger();
    private final CountDownLatch answer = new CountDownLatch(1);

    /** Starts a relay and an agent with a tunnel through a {@link Gate}, and a user. */
    private void start(boolean http2) throws Exception {
        Http2Options options = Http2Options.builder().maxConcurrentStreams(1000).initialWindowSize(65_535)
                .connectionWindowSize(65_535).build();
        SocketBuffers small = new SocketBuffers(16_384, 16_384, 16_384, 16_384);
        HttpProxyServerBootstrap r = TestBootstrap.bootstrap().withPort(0).withMaxHeaderSize(65_536)
                .withHttp2Options(options).withRelay(RelayOptions.builder().tunnelPort(0)
                        .authenticator(TunnelTokens.parse("nb=t0ken", "test")).defaultBackend("nb").build())
                .withSslContextSource(() -> CA.serverContext("localhost"));
        ((DefaultHttpProxyServerBootstrap) r).socketBuffers = small;
        relay = r.start();
        closing.add(relay::abort);
        HttpServer origin = TestSupport.origin(exchange -> {
            if (exchange.getRequestURI().getPath().equals("/hold")) {
                held.incrementAndGet();
                try {
                    answer.await();
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
                exchange.getResponseHeaders().add("x-big", BIG);
            }
            exchange.sendResponseHeaders(204, -1);
            exchange.close();
        });
        closing.add(() -> origin.stop(0));
        gate = new Gate(TunnelProbe.tunnelPort(relay));
        HttpProxyServerBootstrap a = TestBootstrap.bootstrap().withMaxHeaderSize(65_536).withHttp2Options(options)
                .withAgent(AgentOptions.builder().relay(URI.create("https://localhost:" + gate.listener.getLocalPort()))
                        .backend("nb").token(() -> "t0ken").trust(CA.clientContext()).connections(1).http2(http2)
                        .target(ReverseProxyMode.parse("http://127.0.0.1:" + origin.getAddress().getPort()))
                        .backoff(RetryBackoff.fixed(Duration.ofMillis(50))).build());
        ((DefaultHttpProxyServerBootstrap) a).socketBuffers = small;
        List<Http2Endpoint> agents = new CopyOnWriteArrayList<>();
        Http2Endpoint.writing = (e, opening) -> {
            if (e instanceof Http2Connection && e.server.tunnel instanceof TunnelAgent) agents.add(e);
        };
        closing.add(() -> Http2Endpoint.writing = (e, opening) -> { });
        HttpProxyServer agent = a.start();
        closing.add(agent::abort);
        TestSupport.eventually("the tunnel", () -> TunnelProbe.agents(relay, "nb") == 1);
        assertEquals(http2 ? 1 : 0, TunnelProbe.streamTunnels(relay));
        TestSupport.eventually("the agent's end", () -> !agents.isEmpty());
        far = agents.getFirst();
        near = ((TunnelListener) ((DefaultHttpProxyServer) relay).tunnel).registry().tunnels("nb").getFirst();

        user = HttpClient.newBuilder().sslContext(CA.clientContext()).version(HttpClient.Version.HTTP_2).build();
        closing.add(user::shutdownNow);
    }

    private void saturate(boolean http2) throws Exception {
        start(http2);
        List<CompletableFuture<Integer>> all = new ArrayList<>();
        for (int i = 0; i < EACH; i++) all.add(get("/hold", "small"));
        TestSupport.eventually("held", () -> held.get() == EACH);
        gate.pause(true);
        near.ping(1);
        far.ping(2);
        answer.countDown();
        for (int i = 0; i < EACH; i++) all.add(get("/x", BIG));
        TestSupport.eventually("both ends' writes stalled", () -> stalled(near) && stalled(far));
        gate.pause(false);
        // (Before the relay's keepalive could end the tunnel, and have other connections made.)
        for (CompletableFuture<Integer> one : all) assertEquals(204, one.get(20, TimeUnit.SECONDS));
        assertEquals(1, TunnelProbe.agents(relay, "nb"));
        assertFalse(near.closed || far.closed, "the same tunnel");
    }

    private CompletableFuture<Integer> get(String path, String header) {
        URI uri = URI.create("https://localhost:" + relay.getListenAddress().getPort() + path);
        return user.sendAsync(java.net.http.HttpRequest.newBuilder(uri).header("x-big", header).build(),
                java.net.http.HttpResponse.BodyHandlers.discarding()).thenApply(java.net.http.HttpResponse::statusCode);
    }
}

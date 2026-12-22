package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;

import com.sun.net.httpserver.HttpServer;
import io.github.mahmoudimus.http2.Frame;
import io.github.mahmoudimus.http2.Http2Settings;
import java.io.IOException;
import java.io.OutputStream;
import java.net.Socket;
import java.net.URI;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;
import java.util.concurrent.locks.ReentrantLock;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.microproxy.http.HttpResponse;
import org.microproxy.impl.Http2Probe;
import org.microproxy.impl.TrackedBytesProbe;
import org.microproxy.impl.TunnelProbe;
import org.microproxy.tls.CertificateAuthority;

/** The streams of an agent's tunnel take turns to write, however much one of them has to say. */
@Timeout(value = 60, unit = TimeUnit.SECONDS)
class Http2WriteTurnsTest {

    private static final int LARGE = 1;
    /** The client gives window back in pieces of so many bytes, a small part of what it gave at first. */
    private static final int CREDIT = 16 << 20;
    /** Who is first is a race on a lock that is not fair: the large response wins it often enough in as many. */
    private static final int ROUNDS = 200;

    private final List<AutoCloseable> closing = new ArrayList<>();

    @AfterEach
    void close() throws Exception {
        TrackedBytesProbe.onWrote(false, null);
        for (AutoCloseable c : closing.reversed()) c.close();
    }

    /**
     * While a frame of an endless response is written, which takes the relay long, a small response comes
     * and waits. It is written next: no further frame of the endless one overtakes it.
     */
    @Test
    void aSmallResponseGetsInBetweenTheFramesOfALargeOne() throws Exception {
        TestSupport.RawServer origin = TestSupport.rawServer(s -> {
            for (String head; !(head = TestSupport.readUntil(s.getInputStream(), "\r\n\r\n")).isEmpty(); ) {
                OutputStream out = s.getOutputStream();
                if (head.startsWith("GET /small ")) {
                    TestSupport.write(out, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
                    continue;
                }
                TestSupport.write(out, "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n");
                while (true) out.write(new byte[65_536]);
            }
        });
        closing.add(origin);
        // The thread of the last exchange whose response came: the same writes it to the relay.
        AtomicReference<Thread> exchange = new AtomicReference<>();
        CompletableFuture<Socket> tunnel = new CompletableFuture<>();
        CountDownLatch over = new CountDownLatch(1);
        closing.add(over::countDown);
        TestSupport.RawServer relay = TestSupport.rawServer(s -> {
            TunnelProbe.readUpgrade(s.getInputStream(), "/.well-known/microproxy-tunnel");
            TunnelProbe.accept(s.getOutputStream());
            tunnel.complete(s);
            over.await();
        });
        closing.add(relay);
        HttpProxyServer proxy = TestBootstrap.bootstrap().withPort(0).withAgent(agent(relay.port(), origin.port()))
                .plusActivityTracker(new ActivityTrackerAdapter() {
                    @Override
                    public void responseReceivedFromServer(FullFlowContext ctx, HttpResponse response) {
                        exchange.set(Thread.currentThread());
                    }
                }).start();
        closing.add(proxy::abort);

        // The streams written from when the small response waits on.
        List<Integer> order = new CopyOnWriteArrayList<>();
        AtomicBoolean hold = new AtomicBoolean();
        AtomicBoolean waited = new AtomicBoolean();
        CyclicBarrier held = new CyclicBarrier(2);
        TrackedBytesProbe.onWrote(false, stream -> {
            if (stream == LARGE && hold.compareAndSet(true, false)) {
                try {
                    held.await(20, TimeUnit.SECONDS);
                } catch (Exception e) {
                    throw new AssertionError(e);
                }
                TestSupport.eventually("the small response waits to be written",
                        () -> exchange.get() != null && Http2Probe.waitsToWrite(proxy, exchange.get()));
                order.clear();
                waited.set(true);
            } else if (waited.get()) {
                order.add(stream);
            }
        });

        H2TestClient client = H2TestClient.cleartextOver(tunnel.get(20, TimeUnit.SECONDS), "nb.test").handshake();
        closing.add(client);
        client.writer.writeSettings(Map.of(Http2Settings.INITIAL_WINDOW_SIZE, (long) Integer.MAX_VALUE));
        client.writer.writeWindowUpdate(0, Integer.MAX_VALUE - 65_535);
        client.get(LARGE, "/large");
        TestSupport.eventually("the large response", () -> exchange.get() != null);
        BlockingQueue<Integer> ended = new LinkedBlockingQueue<>();
        ReentrantLock writing = new ReentrantLock(); // the client's writer, the requests' and the reader's
        Thread.ofVirtual().start(() -> {
            try {
                int taken = 0;
                for (Frame f; (f = client.reader.readFrame()) != null; ) {
                    if (ended(f)) ended.add(f.streamId());
                    if (!(f instanceof Frame.Data d) || d.streamId() != LARGE) continue;
                    // (All of the endless response's window is given back, so that it never waits for any.)
                    taken += d.flowControlledLength();
                    if (taken < CREDIT) continue;
                    writing.lock();
                    try {
                        client.writer.writeWindowUpdate(LARGE, taken);
                        client.writer.writeWindowUpdate(0, taken);
                        client.writer.flush();
                    } finally {
                        writing.unlock();
                    }
                    taken = 0;
                }
            } catch (IOException e) {
                // the test is over
            }
        });

        for (int round = 0, small = 3; round < ROUNDS; round++, small += 2) {
            waited.set(false);
            exchange.set(null);
            hold.set(true);
            held.await(20, TimeUnit.SECONDS);
            writing.lock();
            try {
                client.get(small, "/small");
            } finally {
                writing.unlock();
            }
            assertEquals(small, ended.poll(20, TimeUnit.SECONDS), "the small response complete");
            assertEquals(0, order.indexOf(small), "round " + round + ": frames of the large response that went first");
        }
    }

    private static AgentOptions agent(int relayPort, int targetPort) {
        return AgentOptions.builder().relay(URI.create("http://localhost:" + relayPort)).allowPlaintextForTests(true)
                .backend("nb").token(() -> "t0ken").connections(1)
                .target(ReverseProxyMode.parse("http://127.0.0.1:" + targetPort)).build();
    }

    /**
     * Both ends of a tunnel have a fair lock, whether it is an upgraded HTTP/1.1 connection or a stream of an
     * HTTP/2 one. That connection has none, nor has an ordinary client's or one to a server.
     */
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void onlyATunnelsWritersQueue(boolean onAStream) throws Exception {
        HttpServer origin = TestSupport.origin(TestSupport.echo());
        closing.add(() -> origin.stop(0));
        CertificateAuthority ca = CertificateAuthority.generate("write turns test CA");
        RelayOptions.Builder options = RelayOptions.builder().tunnelPort(0)
                .authenticator(TunnelTokens.parse("nb=t0ken", "test")).defaultBackend("nb");
        if (onAStream) options.tls(() -> ca.serverContext("localhost"));
        else options.allowPlaintextForTests(true);
        HttpProxyServer relay = start(TestBootstrap.bootstrap().withPort(0).withHttp2Cleartext(true)
                .withRelay(options.build()));
        int port = TunnelProbe.tunnelPort(relay);
        AgentOptions plain = agent(port, origin.getAddress().getPort());
        HttpProxyServer agent = start(TestBootstrap.bootstrap().withPort(0).withAgent(!onAStream ? plain
                : plain.toBuilder().relays(List.of(URI.create("https://localhost:" + port))).allowPlaintextForTests(false)
                        .trust(ca.clientContext()).http2(true).build()));
        HttpProxyServer front = start(TestBootstrap.bootstrap().withPort(0).withHttp2Cleartext(true)
                .withReverseProxy(ReverseProxyMode.parse("h2c://127.0.0.1:" + relay.getListenAddress().getPort())));
        TestSupport.eventually("the tunnel", () -> TunnelProbe.agents(relay, "nb") == 1);
        assertEquals(onAStream ? 1 : 0, TunnelProbe.streamTunnels(relay));
        H2TestClient client = H2TestClient.cleartext(front.getListenAddress(), "nb").handshake();
        closing.add(client);
        client.get(1, "/");
        assertEquals(200, client.response(1).status());
        // (Towards clients, then towards servers.)
        assertEquals(List.of(List.of(false), List.of(false)), Http2Probe.fairWriters(front));
        assertEquals(List.of(List.of(false), List.of(true)), Http2Probe.fairWriters(relay));
        assertEquals(List.of(List.of(true), List.of()), Http2Probe.fairWriters(agent));
        List<Boolean> carrying = onAStream ? List.of(false) : List.of();
        assertEquals(carrying, Http2Probe.fairCarriers(relay));
        assertEquals(carrying, Http2Probe.fairCarriers(agent));
    }

    private HttpProxyServer start(HttpProxyServerBootstrap b) {
        HttpProxyServer proxy = b.start();
        closing.add(proxy::abort);
        return proxy;
    }

    private static boolean ended(Frame f) {
        return f instanceof Frame.Data d && d.endStream() || f instanceof Frame.Headers h && h.endStream();
    }
}

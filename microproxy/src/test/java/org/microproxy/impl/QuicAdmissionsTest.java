package org.microproxy.impl;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.microproxy.TestSupport.eventually;

import com.sun.net.httpserver.HttpServer;
import io.github.mahmoudimus.quic.QuicClient;
import io.github.mahmoudimus.quic.QuicConnection;
import io.github.mahmoudimus.quic.connection.ClientConfig;
import io.github.mahmoudimus.quic.connection.ConnectionError;
import io.github.mahmoudimus.quic.tls.TlsConfig;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetSocketAddress;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.ScheduledThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.function.Consumer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.microproxy.H3TestClient;
import org.microproxy.HttpProxyServerBootstrap;
import org.microproxy.MetricsAssertions;
import org.microproxy.TestBootstrap;
import org.microproxy.TestSupport;
import org.microproxy.stats.Metric;
import org.microproxy.tls.SelfSignedSslContextSource;

/**
 * Clients of the HTTP/3 listener that never finish their handshakes ({@link QuicAdmissions}): each holds
 * a place from its first datagram on, for as long as a handshake may take, and those that may be forged
 * cannot keep others out. The first datagrams are real ones, caught from clients on their way elsewhere.
 */
@Timeout(value = 60, unit = TimeUnit.SECONDS)
class QuicAdmissionsTest {

    private final SelfSignedSslContextSource tls = new SelfSignedSslContextSource();
    private final List<AutoCloseable> closeables = new ArrayList<>();
    private HttpServer origin;
    private DefaultHttpProxyServer proxy;

    @AfterEach
    void tearDown() throws Exception {
        for (AutoCloseable c : closeables) c.close();
        if (proxy != null) proxy.abort();
        if (origin != null) origin.stop(0);
    }

    private void start(Consumer<HttpProxyServerBootstrap> custom) {
        origin = TestSupport.origin(TestSupport.echo());
        HttpProxyServerBootstrap b = TestBootstrap.bootstrap().withPort(0).withMetrics(true)
                .withReverseProxy("http://127.0.0.1:" + origin.getAddress().getPort())
                .withSslContextSource(tls).withHttp3(true);
        custom.accept(b);
        proxy = (DefaultHttpProxyServer) b.start();
    }

    private InetSocketAddress address() {
        return new InetSocketAddress(TestSupport.LOOPBACK, proxy.getListenAddress().getPort());
    }

    private H3TestClient client() throws Exception {
        H3TestClient c = H3TestClient.connect(address(), "localhost", tls.getCertificate());
        closeables.add(c);
        return c;
    }

    /** The first datagrams of {@code n} clients. */
    private static List<byte[]> initials(int n) throws Exception {
        List<byte[]> all = new ArrayList<>();
        for (int i = 0; i < n; i++) {
            try (DatagramSocket sink = new DatagramSocket(0, TestSupport.LOOPBACK);
                    QuicClient client = QuicClient.create(ClientConfig.builder(TlsConfig.builder().alpnProtocols("h3")
                            .trustAllCertificates(true).build()).build())) {
                sink.setSoTimeout(20_000);
                InetSocketAddress to = new InetSocketAddress(TestSupport.LOOPBACK, sink.getLocalPort());
                Thread.ofVirtual().start(() -> {
                    try {
                        client.connect(to, "localhost", Duration.ofSeconds(20));
                    } catch (java.io.IOException e) {
                        // nobody answers it
                    }
                });
                DatagramPacket p = new DatagramPacket(new byte[2048], 2048);
                sink.receive(p);
                all.add(Arrays.copyOf(p.getData(), p.getLength()));
            }
        }
        return all;
    }

    private DatagramSocket socket() throws Exception {
        DatagramSocket s = new DatagramSocket(0, TestSupport.LOOPBACK);
        s.setSoTimeout(20_000);
        closeables.add(s);
        return s;
    }

    private void send(DatagramSocket from, byte[] datagram) throws Exception {
        from.send(new DatagramPacket(datagram, datagram.length, address()));
    }

    private long stat(String end) {
        return proxy.getStats().metrics().stream().map(Metric::name).filter(n -> n.endsWith(end))
                .mapToLong(n -> MetricsAssertions.value(proxy.getStats(), n)).sum();
    }

    @Test
    void anUnfinishedHandshakeEndsInTime() throws Exception {
        start(b -> b.withTlsHandshakeTimeout(Duration.ofMillis(300)));
        send(socket(), initials(1).getFirst());
        eventually("a connection", () -> stat("quic.downstream.connections_total") == 1);
        eventually("which ends", () -> stat("quic.downstream.connections_active") == 0);
        eventually("and its place", () -> proxy.downstreamLimits.current() == 0);
    }

    /** The time may be up before whoever set it has noted that: the handshake ends all the same, and not with the idle timeout. */
    @Test
    void aDeadlineThatIsUpBeforeItIsNotedCounts() throws Exception {
        start(b -> b.withTlsHandshakeTimeout(Duration.ZERO));
        try (ScheduledThreadPoolExecutor atOnce = new ScheduledThreadPoolExecutor(1) {
            @Override
            public ScheduledFuture<?> schedule(Runnable command, long delay, TimeUnit unit) {
                command.run();
                return super.schedule(() -> { }, 0, unit);
            }
        }) {
            java.util.concurrent.CountDownLatch closed = new java.util.concurrent.CountDownLatch(1);
            proxy.http3Listener().quic.observe(QuicAdmissions.deadline(Duration.ofSeconds(1), atOnce, List.of(
                    proxy.http3Listener().admissions, new QuicConnection.Observer() {
                        @Override
                        public void closed(QuicConnection c, QuicConnection.Stats stats, ConnectionError reason, boolean completed) {
                            closed.countDown();
                        }
                    })));
            send(socket(), initials(1).getFirst());
            assertTrue(closed.await(20, TimeUnit.SECONDS), "the connection ends");
            eventually("and its place", () -> proxy.downstreamLimits.current() == 0 && proxy.http3Listener().admissions.pending() == 0);
        }
    }

    @Test
    void anUnfinishedHandshakeHasAPlace() throws Exception {
        start(b -> b.withGlobalDownstreamMaxConnections(1));
        try (DatagramSocket s = socket()) {
            send(s, initials(1).getFirst());
            eventually("its place", () -> proxy.downstreamLimits.current() == 1 && proxy.http3Listener().admissions.pending() == 1);
            send(s, initials(1).getFirst());
            eventually("the second is asked for its address", () -> stat("quic.downstream.retry_sent") == 1);
        }
        assertEquals(1, proxy.downstreamLimits.current());
        assertEquals(1, proxy.http3Listener().admissions.pending());
    }

    /** A client over its own share is told so at its first packet. */
    @Test
    void aClientOverItsShareIsRefusedAtOnce() throws Exception {
        start(b -> b.withMaxConnectionsPerClient(1));
        assertEquals(200, client().get("/").status());
        io.github.mahmoudimus.quic.QuicConnectionException e = org.junit.jupiter.api.Assertions.assertThrows(
                io.github.mahmoudimus.quic.QuicConnectionException.class, this::client);
        assertEquals(0x02, e.error().code(), "CONNECTION_REFUSED: " + e);
        assertEquals(1, stat(".downstream_cx_overflow_per_client"));
    }

    /** {@code initial} with {@code token} put in, which nobody gave: whoever forges addresses can send that. */
    private static byte[] withToken(byte[] initial, byte[] token) {
        int at = 5;
        at += 1 + initial[at]; // the connection IDs, each after its length
        at += 1 + initial[at];
        assertEquals(0, initial[at], "no token");
        byte[] all = new byte[initial.length + token.length];
        System.arraycopy(initial, 0, all, 0, at);
        all[at] = (byte) token.length;
        System.arraycopy(token, 0, all, at + 1, token.length);
        System.arraycopy(initial, at + 1, all, at + 1 + token.length, initial.length - at - 1);
        return all;
    }

    /** Nobody makes room for a packet whose sender's address is not proven, whatever it says of a token. */
    @Test
    void aForgedPacketCostsNobodyAPlace() throws Exception {
        start(b -> b.withGlobalDownstreamMaxConnections(1).withMaxConnectionsPerClient(5));
        ConnectionLimitsProbe.impatient(proxy);
        java.net.Socket idle = new java.net.Socket(TestSupport.LOOPBACK, proxy.getListenAddress().getPort());
        closeables.add(idle);
        eventually("the connection's place", () -> proxy.downstreamLimits.current() == 1);
        List<byte[]> packets = initials(4);
        for (int i = 0; i < 4; i++) send(socket(), i == 0 ? packets.get(i) : withToken(packets.get(i), new byte[20 * i]));
        DatagramSocket last = socket();
        send(last, initials(1).getFirst());
        last.receive(new DatagramPacket(new byte[2048], 2048)); // (Datagrams are taken in order.)
        assertEquals(0, stat(".downstream_cx_evicted"));
        assertEquals(1, proxy.downstreamLimits.current());
        assertEquals(0, proxy.http3Listener().admissions.pending());
        idle.setSoTimeout(200);
        org.junit.jupiter.api.Assertions.assertThrows(java.net.SocketTimeoutException.class, () -> idle.getInputStream().read());
    }

    /** One that shows its address, with a Retry and its handshake, has room made for it as a TCP client has. */
    @Test
    void aClientThatShowsItsAddressHasRoomMade() throws Exception {
        start(b -> b.withGlobalDownstreamMaxConnections(1).withMaxConnectionsPerClient(5));
        ConnectionLimitsProbe.impatient(proxy);
        java.net.Socket idle = new java.net.Socket(TestSupport.LOOPBACK, proxy.getListenAddress().getPort());
        closeables.add(idle);
        eventually("the connection's place", () -> proxy.downstreamLimits.current() == 1);
        H3TestClient c = client();
        assertEquals(200, c.get("/").status());
        assertEquals(1, stat(".downstream_cx_evicted"));
        assertEquals(1, stat("quic.downstream.retry_sent"));
        assertEquals(1, proxy.downstreamLimits.current());
        c.close();
        eventually("all is given back", () -> proxy.downstreamLimits.current() == 0 && proxy.downstreamLimits.bytes() == 0);
        assertEquals(0, proxy.http3Listener().admissions.pending());
    }

    /** A sender that repeats a connection ID from other addresses starts no connection that is not counted. */
    @Test
    void aConnectionIdFromAnotherAddressStartsNothing() throws Exception {
        start(b -> { });
        byte[] initial = initials(1).getFirst();
        send(socket(), initial);
        eventually("a connection", () -> stat("quic.downstream.connections_total") == 1);
        for (int i = 0; i < 3; i++) send(socket(), initial);
        send(socket(), initials(1).getFirst());
        eventually("another client's", () -> stat("quic.downstream.connections_total") > 1);
        assertEquals(2, stat("quic.downstream.connections_total"));
        assertEquals(2, proxy.http3Listener().admissions.pending());
    }

    /** The bytes of an Initial, but for its ends: no connection comes of it, and no place is kept. */
    @Test
    void aBrokenInitialKeepsNoPlace() throws Exception {
        start(b -> { });
        byte[] broken = initials(1).getFirst();
        Arrays.fill(broken, 100, 1000, (byte) 0);
        send(socket(), broken);
        // (Datagrams are taken in order: the client's come after it.)
        H3TestClient c = client();
        assertEquals(200, c.get("/").status());
        assertEquals(1, proxy.downstreamLimits.current());
        assertEquals(0, proxy.http3Listener().admissions.pending());
        c.close();
        eventually("all is given back", () -> proxy.downstreamLimits.current() == 0 && proxy.downstreamLimits.bytes() == 0);
    }

    @Test
    void oneAddressHasItsShareOfTheHandshakes() throws Exception {
        start(b -> { });
        proxy.http3Listener().admissions.perAddress = 2;
        for (byte[] initial : initials(5)) send(socket(), initial);
        eventually("the rest is dropped", () -> stat(".downstream_quic_handshakes_dropped") >= 3);
        assertEquals(2, proxy.http3Listener().admissions.pending());
        assertEquals(2, proxy.downstreamLimits.current());
    }

    /** Addresses that may be forged take no more places than the first few, and others are served meanwhile. */
    @Test
    void beyondAFewHandshakesAddressesAreValidated() throws Exception {
        start(b -> { });
        proxy.http3Listener().admissions.retryFrom = 4;
        List<byte[]> flood = initials(20);
        DatagramSocket last = null;
        for (byte[] initial : flood) send(last = socket(), initial);
        DatagramPacket answer = new DatagramPacket(new byte[2048], 2048);
        last.receive(answer);
        assertEquals(0xf0, answer.getData()[0] & 0xf0, "a long header packet of type Retry");
        assertTrue(proxy.http3Listener().admissions.pending() <= 4);
        assertEquals(200, client().get("/").status(), "a client that answers the Retry");
        assertTrue(stat("quic.downstream.retry_sent") >= 17);
        assertTrue(proxy.downstreamLimits.current() <= 5);
    }

    /** What the proxy lets {@code client} send ahead on the connection, as its transport parameters say. */
    private static long window(H3TestClient client) throws Exception {
        java.lang.reflect.Field quic = H3TestClient.class.getDeclaredField("quic");
        quic.setAccessible(true);
        java.lang.reflect.Method connection = io.github.mahmoudimus.quic.QuicConnection.class.getDeclaredMethod("connection");
        connection.setAccessible(true);
        return ((io.github.mahmoudimus.quic.connection.Connection) connection.invoke(quic.get(client))).peerParams().initialMaxData();
    }

    @Test
    void aClientHasTheLargeWindowOnlyWithMemoryToSpare() throws Exception {
        start(b -> ConnectionLimitsProbe.budget(b, 4 * 1024 * 1024));
        assertEquals(1 << 20, window(client()));
        assertEquals(192 * 1024 + (1 << 20) - (64 << 10), proxy.downstreamLimits.bytes(), "charged");
        // (Half of the memory may go to windows.)
        assertEquals(64 << 10, window(client()));
        assertEquals(2 * 192 * 1024 + (1 << 20) - (64 << 10), proxy.downstreamLimits.bytes());
    }

    /** Without memory to spare a client gets a small window, through which a large body passes too. */
    @Test
    void aBodyPassesThroughTheSmallWindow() throws Exception {
        start(b -> ConnectionLimitsProbe.budget(b, 192 * 1024));
        byte[] body = "b".repeat(300_000).getBytes();
        H3TestClient.Response r = client().post("/", body);
        assertEquals(200, r.status());
        assertEquals(body.length, TestSupport.echoedBody(r.text()).length());
        assertEquals(192 * 1024, proxy.downstreamLimits.bytes());
    }
}

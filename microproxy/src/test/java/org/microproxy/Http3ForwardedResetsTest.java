package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.microproxy.TestSupport.eventually;
import static org.microproxy.TestSupport.readUntil;
import static org.microproxy.TestSupport.write;

import io.github.mahmoudimus.http2.ErrorCode;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.UnknownHostException;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.microproxy.impl.Http2Probe;
import org.microproxy.impl.Http3Probe;
import org.microproxy.stats.StatsRegistry;
import org.microproxy.tls.CertificateAuthority;
import org.microproxy.tls.CertificateAuthorityMitmManager;

/**
 * Many clients' cancelled requests go on as cancels on the HTTP/3 connection to a server that they
 * share with other requests: a server that limits those (another MicroProxy here) closes none of its
 * connections, and the other requests on them are answered.
 */
@Timeout(value = 60, unit = TimeUnit.SECONDS)
class Http3ForwardedResetsTest {

    private static final CertificateAuthority CA = CertificateAuthority.generate("HTTP/3 Forwarded Resets CA");

    /** A request that {@link #behind} holds: the connection it is answered on. */
    private record Held(String path, Socket connection) {
        void answer() throws IOException {
            write(connection.getOutputStream(), "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
        }
    }

    private final StatsRegistry stats = StatsRegistry.create();
    private final StatsRegistry serverStats = StatsRegistry.create();
    private final BlockingQueue<Held> held = new LinkedBlockingQueue<>();
    private final AtomicLong clock = new AtomicLong(System.nanoTime());
    private final List<AutoCloseable> closing = new ArrayList<>();
    private final AtomicInteger resolved = new AtomicInteger();
    /** The proxy can connect to the server. */
    private volatile boolean reachable = true;
    /** Between the proxy and the server's HTTP/3. */
    private UdpDelayRelay relay;
    private HttpProxyServer proxy;

    @AfterEach
    void tearDown() throws Exception {
        for (AutoCloseable c : closing.reversed()) c.close();
        Http2Probe.rateClock(null);
        Http3Probe.endNewConnections(false, null);
    }

    /**
     * The server, a MicroProxy that takes {@code maxCancels} on a connection (100 is its default, here
     * in a window that does not end), and the proxy before it.
     */
    private void start(int maxCancels) throws Exception {
        Http2Probe.rateClock(clock::get);
        TestSupport.RawServer behind = TestSupport.rawServer(this::behind);
        closing.add(behind);
        HttpProxyServer server = TestBootstrap.bootstrap().withPort(0).withName("server").withStats(serverStats).withHttp3(true)
                .withHttp3Options(Http3Options.builder().maxRapidResets(maxCancels).zeroRtt(true).rateWindow(Duration.ofHours(1)).build())
                .withManInTheMiddle(new CertificateAuthorityMitmManager(CA, CA.clientContext()))
                .withReverseProxy("http://127.0.0.1:" + behind.port()).start();
        closing.add(server::abort);
        relay = new UdpDelayRelay(0, new InetSocketAddress(TestSupport.LOOPBACK, server.getListenAddress().getPort()), 0);
        closing.add(relay);
        proxy(relay.port());
    }

    private void proxy(int serverPort) {
        proxy = TestBootstrap.bootstrap().withPort(0).withStats(stats).withHttp2Cleartext(true)
                .withManInTheMiddle(new CertificateAuthorityMitmManager(CA, CA.clientContext()))
                .withReverseProxy("https://localhost:" + serverPort)
                .withHttp3Upstream(true).withHttp3UpstreamHosts("^localhost:")
                .withHttp3Options(Http3Options.builder().upstreamHandshakeTimeout(Duration.ofSeconds(1)).build())
                .withServerResolver((host, port) -> {
                    resolved.incrementAndGet();
                    if (!reachable) throw new UnknownHostException(host);
                    return new InetSocketAddress(TestSupport.LOOPBACK, port);
                }).start();
        closing.add(proxy::abort);
    }

    private void behind(Socket s) throws IOException {
        InputStream in = s.getInputStream();
        while (true) {
            String head = readUntil(in, "\r\n\r\n");
            if (!head.endsWith("\r\n\r\n")) return;
            Held h = new Held(head.split(" ")[1], s);
            // (An upload is held without its end, which does not come.)
            if (!h.path.equals("/upload")) TestSupport.readBody(in, head);
            if (h.path.equals("/now")) h.answer();
            else held.add(h);
        }
    }

    private H2StreamClient client() throws Exception {
        H2StreamClient h2 = H2StreamClient.cleartext(proxy.getListenAddress(), "localhost");
        closing.add(h2);
        return h2;
    }

    private Held held() throws InterruptedException {
        Held h = held.poll(30, TimeUnit.SECONDS);
        assertNotNull(h, "no request at the server");
        return h;
    }

    /** {@code n} requests, one after another, each cancelled once the server has it; 25 a client. */
    private void cancel(int n, String method) throws Exception {
        H2StreamClient h2 = null;
        for (int i = 0; i < n; i++) {
            if (i % 25 == 0) h2 = client();
            long before = MetricsAssertions.value(serverStats, "http3.downstream.rx_reset");
            H2StreamClient.Stream s = h2.open(h2.request(method, "/cancelled"), true);
            held();
            s.reset(ErrorCode.CANCEL);
            MetricsAssertions.awaitValue(serverStats, "http3.downstream.rx_reset", before + 1);
            // (Counted by the proxy, too.)
            MetricsAssertions.awaitValue(stats, "http3.upstream.streams_active", slowOnes);
        }
    }

    /** How many {@link #slow} requests wait for their answers. */
    private int slowOnes;

    /** A request that is with the server, one a client may not repeat. */
    private record Sent(H2StreamClient.Stream stream, Held atTheServer) {
        void answered() throws IOException {
            try {
                atTheServer.answer();
            } catch (IOException e) {
                // its end, as the status says
            }
            assertEquals(200, stream.status());
        }
    }

    private Sent slow() throws Exception {
        H2StreamClient h2 = client();
        slowOnes++;
        return new Sent(h2.open(h2.request("POST", "/slow"), true), held());
    }

    /** How many connections the server has had. */
    private long made() {
        return MetricsAssertions.value(serverStats, "quic.downstream.connections_total");
    }

    private long connected() {
        return MetricsAssertions.value(serverStats, "quic.downstream.connections_active");
    }

    private void now() throws Exception {
        H2StreamClient h2 = client();
        assertEquals(200, h2.open(h2.request("GET", "/now"), true).status());
    }

    @ParameterizedTest
    @ValueSource(strings = {"GET", "POST"})
    void otherRequestsAreAnswered(String method) throws Exception {
        start(100);
        Sent slow = slow();
        cancel(140, method);
        now();
        slow.answered();
        assertEquals(0, MetricsAssertions.value(stats, "http3.upstream.tcp_fallback"));
    }

    /** The tired ones keep their streams, and close once those are done. */
    @Test
    void atMostTwoMoreConnectionsAreMade() throws Exception {
        start(100_000);
        Sent first = slow();
        cancel(49, "GET");
        now();
        assertEquals(1, made());
        cancel(1, "GET");
        assertEquals(1, made());
        Sent second = slow();
        assertEquals(2, made());
        cancel(50, "GET");
        Sent third = slow();
        assertEquals(3, made());
        cancel(60, "GET");
        now();
        assertEquals(3, made(), "a fourth");
        first.answered();
        slowOnes--;
        eventually("the first closed", () -> connected() == 2 && Http3Probe.replacedConnections(proxy) == 1);
        now();
        assertEquals(4, made(), "in place of the one that closed");
        second.answered();
        third.answered();
        eventually("the others closed", () -> connected() == 1);
        assertEquals(0, MetricsAssertions.value(stats, "http3.upstream.tcp_fallback"));
    }

    /** Neither cancels of long ago count, nor requests that were answered. */
    @Test
    void aConnectionRecovers() throws Exception {
        start(100_000);
        cancel(49, "GET");
        for (int i = 0; i < 60; i++) now();
        clock.addAndGet(TimeUnit.SECONDS.toNanos(31));
        cancel(49, "GET");
        now();
        cancel(1, "GET");
        clock.addAndGet(TimeUnit.SECONDS.toNanos(31));
        now();
        assertEquals(1, made());
    }

    /** No other connection can be made: the tired one goes on, and another is not tried each time. */
    @Test
    void withoutAnotherItGoesOn() throws Exception {
        start(100_000);
        cancel(50, "GET");
        reachable = false;
        int before = resolved.get();
        for (int i = 0; i < 5; i++) now();
        assertEquals(1, resolved.get() - before);
        assertEquals(1, made());
        assertEquals(0, MetricsAssertions.value(stats, "http3.upstream.tcp_fallback"));
    }

    /** Nor does one take its place before its handshake is done, though it could send 0-RTT data. */
    @Test
    void anotherTakesItsPlaceOnceItIsConnected() throws Exception {
        start(100_000);
        cancel(50, "GET");
        relay.refusing = true;
        int before = resolved.get();
        for (int i = 0; i < 5; i++) now();
        assertEquals(1, resolved.get() - before);
        assertEquals(1, made());
        assertEquals(0, MetricsAssertions.value(stats, "http3.upstream.tcp_fallback"));
        assertEquals(0, Http3Probe.replacedConnections(proxy));
    }

    /** Nor does one that has ended, or takes no streams, before it could take the place. */
    @Test
    void anotherThatEndsAtOnceTakesNoPlace() throws Exception {
        start(100_000);
        cancel(50, "GET");
        AtomicInteger others = new AtomicInteger();
        Http3Probe.endNewConnections(true, others::incrementAndGet);
        for (int i = 0; i < 5; i++) now();
        assertEquals(1, others.get());
        assertEquals(0, Http3Probe.replacedConnections(proxy));
        assertEquals(1, Http3Probe.usableConnections(proxy));
        assertEquals(0, MetricsAssertions.value(stats, "http3.upstream.tcp_fallback"));
    }

    /** An open WebSocket that its client resets was no request given up: it does not count. */
    @Test
    void webSocketsDoNotCount() throws Exception {
        H3TestOrigin origin = new H3TestOrigin(CA);
        closing.add(origin);
        proxy(origin.port());
        for (int i = 0; i < 3; i++) {
            H2StreamClient h2 = client();
            for (int j = 0; j < 20; j++) {
                H2StreamClient.Stream s = h2.open(h2.webSocket("/chat"), false);
                assertEquals(200, s.status());
                s.reset(ErrorCode.CANCEL);
                MetricsAssertions.awaitValue(stats, "http3.upstream.streams_active", 0);
            }
        }
        H2StreamClient h2 = client();
        assertEquals(200, h2.open(h2.request("GET", "/hello"), true).status());
        assertEquals(60, origin.webSockets.get());
        assertEquals(1, origin.connections.get());
    }

    /** An upload is given up with both a reset and a stop of its stream: the server counts one cancel. */
    @Test
    void anUploadGivenUpCountsOnce() throws Exception {
        start(3);
        for (int i = 1; i <= 4; i++) {
            H2StreamClient h2 = client();
            H2StreamClient.Stream s = h2.open(h2.request("POST", "/upload", "content-length", "5"), false);
            write(s.out(), "12");
            held();
            s.reset(ErrorCode.CANCEL);
            int cancelled = i;
            eventually("cancelled", () -> MetricsAssertions.value(serverStats, "http3.downstream.rx_reset") == cancelled);
            if (i <= 3) {
                now();
                assertEquals(1, made());
            }
        }
        eventually("the limit reached", () -> connected() == 0);
    }
}

package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.microproxy.TestSupport.eventually;
import static org.microproxy.TestSupport.readUntil;
import static org.microproxy.TestSupport.write;

import io.github.mahmoudimus.http3.HeaderField;
import java.io.IOException;
import java.io.InputStream;
import java.net.Socket;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.Callable;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.microproxy.tls.SelfSignedSslContextSource;

/** Clients that take nothing, or little, of a response. */
@Timeout(value = 150, unit = TimeUnit.SECONDS)
class SlowReaderTest {

    private static final SelfSignedSslContextSource TLS = new SelfSignedSslContextSource();

    private final List<AutoCloseable> closing = new ArrayList<>();
    private final AtomicInteger sending = new AtomicInteger();
    private final java.util.concurrent.BlockingQueue<FlowRecord> ended = new java.util.concurrent.LinkedBlockingQueue<>();
    private HttpProxyServer proxy;

    @AfterEach
    void tearDown() throws Exception {
        for (AutoCloseable c : closing.reversed()) c.close();
    }

    private <T extends AutoCloseable> T closing(T c) {
        closing.add(c);
        return c;
    }

    private final AtomicInteger fields = new AtomicInteger();
    /** What the overload manager is told, of 1. */
    private volatile double pressure;

    /** {@code /big} is sent without end; other requests get an answer. */
    private void start(Duration idle) {
        TestSupport.RawServer server = closing(TestSupport.rawServer(s -> {
            for (String head; !(head = readUntil(s.getInputStream(), "\r\n\r\n")).isEmpty(); ) {
                if (head.contains("/slow")) {
                    write(s.getOutputStream(), "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n");
                    for (int i = 0; i < 5; i++) {
                        Thread.sleep(1_200);
                        write(s.getOutputStream(), "x");
                    }
                    continue;
                }
                if (head.contains("/fields")) {
                    // (Each is new to the proxy's table.)
                    write(s.getOutputStream(), "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nx-new: " + "n".repeat(400) + fields.incrementAndGet() + "\r\n\r\nok");
                    continue;
                }
                if (!head.contains("/big")) {
                    write(s.getOutputStream(), "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
                    continue;
                }
                sending.incrementAndGet();
                try {
                    write(s.getOutputStream(), "HTTP/1.1 200 OK\r\nContent-Length: 9000000000\r\n\r\n");
                    byte[] b = new byte[65_536];
                    while (true) s.getOutputStream().write(b);
                } finally {
                    sending.decrementAndGet();
                }
            }
        }));
        start(b -> b.withReverseProxy("http://127.0.0.1:" + server.port()), idle);
    }

    private void start(java.util.function.UnaryOperator<HttpProxyServerBootstrap> more, Duration idle) {
        proxy = more.apply(TestBootstrap.bootstrap().withPort(0).withHttp3(true).withSslContextSource(TLS).withIdleConnectionTimeout(idle))
                .withOverloadManager(OverloadManager.builder().monitor("test", () -> pressure).refreshInterval(Duration.ofMillis(20))
                        .action(OverloadAction.REDUCE_TIMEOUTS, OverloadManager.Trigger.threshold(0.5)).build())
                // (A client that stands still is no failure of the server's: one would eject it.)
                .withOutlierDetection(OutlierDetection.builder().consecutive5xx(1).consecutiveGatewayFailure(1).maxEjectionPercent(100).build())
                .plusActivityTracker(new ActivityTracker() {
                    @Override
                    public void flowEnded(FlowRecord record) {
                        if (record.request() != null && record.request().uri().endsWith("/big")) ended.add(record);
                    }
                })
                .start();
        closing.add(proxy::abort);
    }

    /** One that takes nothing of a response has it ended after the idle timeout, though its connection has other requests. */
    @ParameterizedTest
    @ValueSource(strings = {"h1", "h2", "h3"})
    void whoTakesNothingIsNotWaitedFor(String protocol) throws Exception {
        start(Duration.ofSeconds(2));
        pressure = 1; // (For HTTP/1; the others are never waited for.)
        Callable<Integer> small = big(protocol);
        long t = System.nanoTime();
        while (sending.get() == 1 && System.nanoTime() - t < TimeUnit.SECONDS.toNanos(20)) {
            assertEquals(200, small.call());
            Thread.sleep(200);
        }
        long millis = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - t);
        assertEquals(0, sending.get(), "still sent after " + millis + " ms");
        assertTrue(millis >= 1_000, millis + " ms");
        assertEquals(200, small.call(), "others go on");
        FlowRecord r = ended.poll(10, TimeUnit.SECONDS);
        assertEquals("stream_idle_timeout", r.responseCodeDetails());
        assertEquals(java.util.EnumSet.of(ResponseFlag.STREAM_IDLE_TIMEOUT), r.responseFlags());
    }

    /** Over HTTP/1 one is waited for while there is no need for what it holds; and no longer once there is, as that began before. */
    @Test
    void overHttp1ItIsWaitedForUntilThereIsNeed() throws Exception {
        start(Duration.ofSeconds(1));
        big("h1");
        Thread.sleep(4_000);
        assertEquals(1, sending.get(), "ended without need");
        pressure = 1;
        eventually("ended", () -> sending.get() == 0);
    }

    /** Once the pressure is over a client is waited for again, though the proxy had begun to look. */
    @Test
    void overHttp1ItIsWaitedForAgainOnceThereIsNoNeed() throws Exception {
        start(Duration.ofSeconds(1));
        pressure = 1;
        big("h1");
        eventually("ended", () -> sending.get() == 0);
        pressure = 0;
        Thread.sleep(200); // (More than ten refreshes.)
        big("h1");
        Thread.sleep(4_000);
        assertEquals(1, sending.get(), "ended without need");
    }

    /** Asks for {@code /big} and takes nothing of it; what it returns asks for something else, on the same connection where that can be. */
    private Callable<Integer> big(String protocol) throws Exception {
        Callable<Integer> small;
        switch (protocol) {
            case "h1" -> {
                Socket s = http1();
                write(s.getOutputStream(), "GET /big HTTP/1.1\r\nHost: x\r\n\r\n");
                small = () -> {
                    try (Socket other = http1()) {
                        write(other.getOutputStream(), "GET /small HTTP/1.1\r\nHost: x\r\n\r\n");
                        return Integer.parseInt(readUntil(other.getInputStream(), "\r\n\r\n").substring(9, 12));
                    }
                };
            }
            case "h2" -> {
                H2StreamClient c = closing(H2StreamClient.tls(proxy.getListenAddress(), H3TestClients.trust(TLS), "localhost"));
                c.open(c.request("GET", "/big"), true);
                small = () -> c.open(c.request("GET", "/small"), true).status();
            }
            default -> {
                H3TestClient c = closing(H3TestClient.connect(proxy.getListenAddress(), "localhost", TLS.getCertificate()));
                c.open(List.of(new HeaderField(":method", "GET"), new HeaderField(":scheme", "https"), new HeaderField(":authority", "localhost"),
                        new HeaderField(":path", "/big"))).end();
                small = () -> c.get("/small").status();
            }
        }
        eventually("it is sent", () -> sending.get() == 1);
        return small;
    }

    /** One that takes a little all the time, though less than comes, is no such client. */
    @ParameterizedTest
    @ValueSource(strings = {"h1", "h2", "h3"})
    void whoReadsSlowlyIsWaitedFor(String protocol) throws Exception {
        start(Duration.ofSeconds(2));
        pressure = 1;
        InputStream in;
        switch (protocol) {
            case "h1" -> {
                Socket s = http1();
                write(s.getOutputStream(), "GET /big HTTP/1.1\r\nHost: x\r\n\r\n");
                in = s.getInputStream();
            }
            case "h2" -> {
                H2StreamClient c = closing(H2StreamClient.tls(proxy.getListenAddress(), H3TestClients.trust(TLS), "localhost"));
                in = c.open(c.request("GET", "/big"), true).in();
            }
            default -> {
                H3TestClient c = closing(H3TestClient.connect(proxy.getListenAddress(), "localhost", TLS.getCertificate()));
                var stream = c.open(List.of(new HeaderField(":method", "GET"), new HeaderField(":scheme", "https"),
                        new HeaderField(":authority", "localhost"), new HeaderField(":path", "/big")));
                stream.end();
                in = stream.in();
            }
        }
        // (Some 1 MB/s for three times the timeout: the buffers between are full, and the kernel tells the writer often enough.)
        byte[] b = new byte[100_000];
        for (int i = 0; i < 60; i++) {
            assertEquals(b.length, in.readNBytes(b, 0, b.length));
            Thread.sleep(100);
        }
        assertEquals(1, sending.get());
    }

    /** One that waits for a slow server takes all there is: that is not its fault. */
    @ParameterizedTest
    @ValueSource(strings = {"h1", "h2", "h3"})
    void whoWaitsForTheServerIsNotSlow(String protocol) throws Exception {
        start(Duration.ofSeconds(2));
        pressure = 1;
        switch (protocol) {
            case "h1" -> {
                Socket s = http1();
                write(s.getOutputStream(), "GET /slow HTTP/1.1\r\nHost: x\r\n\r\n");
                readUntil(s.getInputStream(), "\r\n\r\n");
                assertEquals(5, s.getInputStream().readNBytes(5).length);
            }
            case "h2" -> {
                H2StreamClient c = closing(H2StreamClient.tls(proxy.getListenAddress(), H3TestClients.trust(TLS), "localhost"));
                assertEquals(5, c.open(c.request("GET", "/slow"), true).in().readNBytes(5).length);
            }
            default -> {
                H3TestClient c = closing(H3TestClient.connect(proxy.getListenAddress(), "localhost", TLS.getCertificate()));
                assertEquals(5, c.get("/slow").body().length);
            }
        }
    }

    /** A tunnel's client may pause: what it sends the other way shows that it is there. */
    @ParameterizedTest
    @ValueSource(strings = {"h1", "h3"})
    void whoPausesInATunnelIsWaitedFor(String protocol) throws Exception {
        AtomicInteger came = new AtomicInteger();
        TestSupport.RawServer server = closing(TestSupport.rawServer(s -> {
            Thread.ofVirtual().start(() -> {
                try {
                    byte[] b = new byte[65_536];
                    while (true) s.getOutputStream().write(b);
                } catch (IOException e) {
                    // the end
                }
            });
            while (s.getInputStream().read() >= 0) came.incrementAndGet();
            came.set(-1000);
        }));
        start(b -> b, Duration.ofSeconds(2));
        pressure = 1;
        String target = "127.0.0.1:" + server.port();
        java.io.OutputStream out;
        if (protocol.equals("h1")) {
            Socket s = http1();
            write(s.getOutputStream(), "CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\n\r\n");
            assertTrue(readUntil(s.getInputStream(), "\r\n\r\n").startsWith("HTTP/1.1 200"));
            out = s.getOutputStream();
        } else {
            H3TestClient c = closing(H3TestClient.connect(proxy.getListenAddress(), "localhost", TLS.getCertificate()));
            var stream = c.open(List.of(new HeaderField(":method", "CONNECT"), new HeaderField(":authority", target)));
            out = stream.out();
        }
        for (int i = 1; i <= 24; i++) {
            write(out, "x");
            out.flush();
            Thread.sleep(250);
            int n = i;
            assertTrue(came.get() >= 0, "the tunnel ended after " + n * 250 + " ms");
        }
        eventually("all came", () -> came.get() == 24);
    }

    /** A server that accepts WebSockets: {@code /long} is accepted with many fields. */
    private TestSupport.RawServer webSockets(AtomicInteger accepted) {
        return closing(TestSupport.rawServer(s -> {
            for (String head; !(head = readUntil(s.getInputStream(), "\r\n\r\n")).isEmpty(); ) {
                if (!head.toLowerCase(java.util.Locale.ROOT).contains("sec-websocket-key")) {
                    write(s.getOutputStream(), "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nx-new: " + "n".repeat(400) + fields.incrementAndGet() + "\r\n\r\nok");
                    continue;
                }
                String key = head.replaceAll("(?is).*sec-websocket-key: *([^\r]*).*", "$1");
                String accept = java.util.Base64.getEncoder().encodeToString(java.security.MessageDigest.getInstance("SHA-1")
                        .digest((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").getBytes(java.nio.charset.StandardCharsets.US_ASCII)));
                write(s.getOutputStream(), "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: "
                        + accept + "\r\nx-long: " + "n".repeat(20_000) + "\r\n\r\n");
                accepted.incrementAndGet();
                try {
                    while (s.getInputStream().read() >= 0) { }
                } finally {
                    accepted.decrementAndGet();
                }
                return;
            }
        }));
    }

    private static List<HeaderField> webSocket(String path) {
        return List.of(new HeaderField(":method", "CONNECT"), new HeaderField(":protocol", "websocket"), new HeaderField(":scheme", "https"),
                new HeaderField(":authority", "localhost"), new HeaderField(":path", path), new HeaderField("sec-websocket-version", "13"));
    }

    /** One whose client takes nothing, not even that it is accepted, but sends a little all the time. */
    private void busyTunnel(H3TestClient c, String path) throws Exception {
        java.io.OutputStream out = c.send(webSocket(path), false).getOutputStream();
        Thread.ofVirtual().start(() -> {
            try {
                while (true) {
                    out.write(new byte[] {0, 6, (byte) 0x8a, (byte) 0x80, 0, 0, 0, 0}); // (DATA with a PONG)
                    out.flush();
                    Thread.sleep(250);
                }
            } catch (IOException | InterruptedException e) {
                // the end
            }
        });
    }

    /**
     * A client that does not read a stream which all of its responses, or requests, depend on, holds them all up: over HTTP/3
     * the ones for the tables that header fields refer to. Its connection ends, as one that takes nothing over HTTP/2 does.
     */
    @ParameterizedTest
    @ValueSource(booleans = {true, false})
    void whoReadsNoTableInstructionsLosesTheConnection(boolean responses) throws Exception {
        TestSupport.RawServer server = webSockets(new AtomicInteger());
        start(b -> b.withReverseProxy("http://127.0.0.1:" + server.port()).withHttp3Options(Http3Options.builder().qpackMaxTableCapacity(65_536).build()),
                Duration.ofSeconds(2));
        H3TestClient.Options options = new H3TestClient.Options();
        options.streamWindow = 1000;
        // (Once none is answered, nothing else comes from it: QUIC's own idle timeout would end the connection.)
        options.keepAlive = Duration.ofMillis(200);
        options.qpackMaxTableCapacity = responses ? 65_536 : 0;
        H3TestClient c = closing(H3TestClient.connect(proxy.getListenAddress(), "localhost", TLS.getCertificate(), options));
        // (The tables are in use before.)
        for (int i = 0; i < 20; i++) assertEquals(200, c.get("/fields").status());
        c.unread = responses ? io.github.mahmoudimus.http3.Http3StreamType.QPACK_ENCODER : io.github.mahmoudimus.http3.Http3StreamType.QPACK_DECODER;
        AtomicInteger answered = new AtomicInteger();
        java.util.concurrent.atomic.AtomicReference<Exception> failed = new java.util.concurrent.atomic.AtomicReference<>();
        long t = System.nanoTime();
        java.util.concurrent.Semaphore atOnce = new java.util.concurrent.Semaphore(50);
        // (Until the stream's window is used up, and then as long as the proxy waits; it ends the connection, however fast that goes.)
        while (c.quic.isOpen() && System.nanoTime() - t < TimeUnit.SECONDS.toNanos(60)) {
            if (!atOnce.tryAcquire(100, TimeUnit.MILLISECONDS)) continue;
            Thread.ofVirtual().start(() -> {
                try {
                    c.get("/fields");
                    answered.incrementAndGet();
                } catch (IOException e) {
                    failed.set(e); // (the end, perhaps)
                } finally {
                    atOnce.release();
                }
            });
        }
        assertTrue(!c.quic.isOpen(), () -> "it goes on after " + answered + " answers, " + c.pretended + " acknowledgements, " + failed);
        assertEquals(io.github.mahmoudimus.http3.Http3ErrorCode.H3_EXCESSIVE_LOAD.code(), c.quic.closeReason().code(), c.quic.closeReason().toString());
    }

    /** The acceptance of a tunnel is a response still: a client that takes nothing of a long one is not waited for. */
    @Test
    void aTunnelThatIsNotTakenEnds() throws Exception {
        AtomicInteger open = new AtomicInteger();
        TestSupport.RawServer server = webSockets(open);
        start(b -> b.withMaxHeaderSize(60_000).withReverseProxy("http://127.0.0.1:" + server.port()), Duration.ofSeconds(2));
        H3TestClient.Options options = new H3TestClient.Options();
        options.streamWindow = 1000;
        H3TestClient c = closing(H3TestClient.connect(proxy.getListenAddress(), "localhost", TLS.getCertificate(), options));
        busyTunnel(c, "/long");
        eventually("accepted", () -> open.get() == 1);
        eventually("it is ended", () -> open.get() == 0);
        assertTrue(c.quic.isOpen(), "for its stream only");
    }

    /** A response that is written at once, as one from the cache, has the time for each part of it. */
    @Test
    void aLargeWriteIsNoStandstill() throws Exception {
        start(b -> b.withHttpCache(org.microproxy.cache.HttpCache.builder().maxEntrySize(64_000_000).build()), Duration.ofSeconds(1));
        byte[] big = new byte[40_000_000];
        TestSupport.RawServer server = closing(TestSupport.rawServer(s -> {
            readUntil(s.getInputStream(), "\r\n\r\n");
            write(s.getOutputStream(), "HTTP/1.1 200 OK\r\nCache-Control: max-age=100\r\nContent-Length: " + big.length + "\r\n\r\n");
            s.getOutputStream().write(big);
        }));
        for (int round = 0; round < 2; round++) {
            Socket s = http1();
            write(s.getOutputStream(), "GET http://127.0.0.1:" + server.port() + "/x HTTP/1.1\r\nHost: 127.0.0.1:" + server.port() + "\r\n\r\n");
            readUntil(s.getInputStream(), "\r\n\r\n");
            byte[] b = new byte[1_000_000];
            for (int i = 0; i < 40; i++) {
                if (i == 5) pressure = 1;
                assertEquals(b.length, s.getInputStream().readNBytes(b, 0, b.length), "part " + i + " of round " + round);
                if (round == 1) Thread.sleep(100);
            }
            pressure = 0;
            Thread.sleep(100);
        }
    }

    /** An HTTP/1 client of a CONNECT-UDP flow may pause, too, as a tunnel's. */
    @Test
    void whoPausesInAUdpFlowIsWaitedFor() throws Exception {
        java.net.DatagramSocket echo = closing(new java.net.DatagramSocket(0, TestSupport.LOOPBACK));
        java.util.concurrent.atomic.AtomicReference<java.net.SocketAddress> peer = new java.util.concurrent.atomic.AtomicReference<>();
        AtomicInteger came = new AtomicInteger();
        Thread.ofPlatform().daemon().start(() -> {
            try {
                while (true) {
                    java.net.DatagramPacket p = new java.net.DatagramPacket(new byte[2000], 2000);
                    echo.receive(p);
                    came.incrementAndGet();
                    // (Far more comes back than the client reads.)
                    for (int i = 0; i < 4000; i++) echo.send(new java.net.DatagramPacket(new byte[1200], 1200, p.getSocketAddress()));
                }
            } catch (IOException e) {
                // the end
            }
        });
        start(b -> b.withConnectUdp(true), Duration.ofSeconds(1));
        pressure = 1;
        Socket s = http1();
        write(s.getOutputStream(), "GET /.well-known/masque/udp/127.0.0.1/" + echo.getLocalPort() + "/ HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\n"
                + "Upgrade: connect-udp\r\nCapsule-Protocol: ?1\r\n\r\n");
        assertTrue(readUntil(s.getInputStream(), "\r\n\r\n").startsWith("HTTP/1.1 101"));
        for (int i = 1; i <= 20; i++) {
            s.getOutputStream().write(new byte[] {0, 2, 0, 'x'});
            s.getOutputStream().flush();
            Thread.sleep(250);
            int n = i;
            eventually("datagram " + i, () -> came.get() >= n);
        }
    }

    private Socket http1() throws Exception {
        Socket plain = new Socket(TestSupport.LOOPBACK, proxy.getListenAddress().getPort());
        return closing(H3TestClients.tls(plain, TLS));
    }
}

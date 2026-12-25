package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.microproxy.MetricsAssertions.awaitValue;
import static org.microproxy.TestSupport.eventually;

import com.sun.net.httpserver.HttpServer;
import io.github.mahmoudimus.http2.ErrorCode;
import io.github.mahmoudimus.http2.Frame;
import io.github.mahmoudimus.http3.HeaderField;
import io.github.mahmoudimus.http3.Http3ErrorCode;
import io.github.mahmoudimus.quic.QuicStream;
import io.github.mahmoudimus.quic.QuicStreamException;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.microproxy.frames.FrameDirection;
import org.microproxy.impl.ConnectionLimitsProbe;
import org.microproxy.tls.SelfSignedSslContextSource;

/**
 * What clients can make a proxy hold, with a login or without one, stays within its limits on every
 * way in; and what a connection held is given back whatever ends it.
 */
@Timeout(value = 60, unit = TimeUnit.SECONDS)
class ClientMemoryLimitsTest {

    /** What an HTTP/2 or HTTP/3 connection is charged with the default limits on a request's head. */
    private static final long CONNECTION = 192 * 1024;
    /** What the requests of one connection take of the clients' memory at a time. */
    private static final long PIECE = 32 * 1024;
    private static final String HEAD = "a".repeat(7000);

    private final CountDownLatch release = new CountDownLatch(1);
    private final AtomicInteger arrived = new AtomicInteger();
    private final List<AutoCloseable> closeables = new ArrayList<>();
    private HttpServer origin;
    private HttpProxyServer proxy;

    @AfterEach
    void tearDown() throws Exception {
        release.countDown();
        for (AutoCloseable c : closeables) c.close();
        if (proxy != null) proxy.abort();
        if (origin != null) origin.stop(0);
    }

    /** Its {@code /slow} waits for {@link #release}. */
    private String origin() {
        origin = TestSupport.origin(exchange -> {
            if (exchange.getRequestURI().getPath().equals("/slow")) {
                arrived.incrementAndGet();
                try {
                    TestSupport.await(release, 40, TimeUnit.SECONDS);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
            }
            TestSupport.echo().handle(exchange);
        });
        return "127.0.0.1:" + origin.getAddress().getPort();
    }

    private static HttpProxyServerBootstrap bootstrap() {
        return TestBootstrap.bootstrap().withPort(0).withMetrics(true).withHttp2Cleartext(true);
    }

    private H2TestClient http2(String authority) throws IOException {
        H2TestClient c = H2TestClient.cleartext(proxy.getListenAddress(), authority);
        closeables.add(c);
        return c.handshake();
    }

    private Socket open() throws IOException {
        Socket s = RawProxyClient.open(proxy.getListenAddress());
        closeables.add(s);
        return s;
    }

    private static boolean closed(Socket s) {
        try {
            return s.getInputStream().read() < 0;
        } catch (java.net.SocketTimeoutException e) {
            return false;
        } catch (IOException e) {
            return true; // reset
        }
    }

    @Test
    void requestsInProgressOverHttp2StayWithinTheBudget() throws Exception {
        String target = origin();
        HttpProxyServerBootstrap b = bootstrap();
        ConnectionLimitsProbe.budget(b, CONNECTION + PIECE);
        proxy = b.start();
        H2TestClient client = http2(target);
        // Each is charged 12 KB and its head half as much again: two fit in the connection's and one more piece.
        for (int i = 0; i < 2; i++) client.get(1 + 2 * i, "/slow", "x-a", HEAD);
        eventually("at the origin", () -> arrived.get() == 2);
        client.get(5, "/slow", "x-a", HEAD);
        assertEquals(ErrorCode.REFUSED_STREAM.code(), client.awaitReset(5).errorCode());
        awaitValue(proxy.getStats(), "http.MicroProxy.downstream_rq_memory_overflow", 1);
        assertEquals(2, arrived.get());
        assertEquals(CONNECTION + PIECE, ConnectionLimitsProbe.bytes(proxy));
        // The connection goes on, and has its room again once the others are done.
        release.countDown();
        for (int i = 0; i < 2; i++) assertEquals(200, client.response(1 + 2 * i).status());
        // (A stream gives back its room just after its answer has gone out.)
        eventually("room", () -> ConnectionLimitsProbe.idle(proxy));
        client.get(7, "/", "x-a", HEAD);
        assertEquals(200, client.response(7).status());
        client.close();
        eventually("all is given back", () -> ConnectionLimitsProbe.bytes(proxy) == 0 && ConnectionLimitsProbe.current(proxy) == 0);
    }

    /** Nor may a head with too many fields to be served, whose answer the client does not read. */
    @Test
    void refusedHeadsAreChargedToo() throws Exception {
        HttpProxyServerBootstrap b = bootstrap();
        ConnectionLimitsProbe.budget(b, CONNECTION);
        proxy = b.start();
        H2TestClient client = http2("x.test");
        client.writer.writeSettings(java.util.Map.of(4, 0L));
        client.writer.flush();
        String[] many = new String[2 * 150];
        for (int i = 0; i < many.length; i += 2) {
            many[i] = "x-" + i;
            many[i + 1] = "b";
        }
        for (int i = 0; i < 10; i++) client.get(1 + 2 * i, "/", many);
        client.get(21, "/", "x-a", "b");
        // Two fit in what the connection was charged; those after are refused in order.
        assertEquals(ErrorCode.REFUSED_STREAM.code(), client.awaitReset(5).errorCode());
        assertEquals(ErrorCode.REFUSED_STREAM.code(), client.awaitReset(21).errorCode());
        assertEquals(CONNECTION, ConnectionLimitsProbe.bytes(proxy));
    }

    @Test
    void requestsInProgressOverHttp3StayWithinTheBudget() throws Exception {
        String target = origin();
        SelfSignedSslContextSource tls = new SelfSignedSslContextSource();
        HttpProxyServerBootstrap b = bootstrap().withReverseProxy("http://" + target).withSslContextSource(tls).withHttp3(true);
        ConnectionLimitsProbe.budget(b, CONNECTION + PIECE);
        proxy = b.start();
        InetSocketAddress address = new InetSocketAddress(TestSupport.LOOPBACK, proxy.getListenAddress().getPort());
        H3TestClient client = H3TestClient.connect(address, "localhost", tls.getCertificate());
        closeables.add(client);
        List<QuicStream> streams = new ArrayList<>();
        for (int i = 0; i < 2; i++) {
            streams.add(client.send(client.head("GET", "/slow", List.of(new HeaderField("x-a", HEAD))), true));
        }
        eventually("at the origin", () -> arrived.get() == 2);
        QuicStreamException e = org.junit.jupiter.api.Assertions.assertThrows(QuicStreamException.class,
                () -> client.readResponse(client.send(client.head("GET", "/slow", List.of(new HeaderField("x-a", HEAD))), true)));
        assertEquals(Http3ErrorCode.H3_REQUEST_REJECTED.code(), e.errorCode());
        assertEquals(2, arrived.get());
        release.countDown();
        for (QuicStream s : streams) assertEquals(200, client.readResponse(s).status());
        assertEquals(200, client.get("/").status());
        client.close();
        eventually("all is given back", () -> ConnectionLimitsProbe.bytes(proxy) == 0 && ConnectionLimitsProbe.current(proxy) == 0);
    }

    /** {@code fields} for a server that does not speak TLS. */
    private static List<io.github.mahmoudimus.http2.HeaderField> plain(List<io.github.mahmoudimus.http2.HeaderField> fields) {
        return fields.stream().map(f -> f.name().equals(":scheme") ? new io.github.mahmoudimus.http2.HeaderField(":scheme", "http") : f).toList();
    }

    private static List<HeaderField> proxied(String method, String target) {
        return List.of(new HeaderField(":method", method), new HeaderField(":scheme", "http"), new HeaderField(":authority", target),
                new HeaderField(":path", "/"), new HeaderField("x-a", HEAD));
    }

    /** Whoever sets a limit as high as it goes means more, not fewer clients. */
    @Test
    void theLargestSettingsLetClientsIn() throws Exception {
        String target = origin();
        SelfSignedSslContextSource tls = new SelfSignedSslContextSource();
        int most = Integer.MAX_VALUE;
        proxy = bootstrap().withReverseProxy("http://" + target).withSslContextSource(tls).withHttp3(true)
                .withMaxHeaderSize(most).withMaxInitialLineLength(most).withMaxRequestHeadersKb(8192)
                .withHttp2Options(org.microproxy.Http2Options.builder().maxConcurrentStreams(most).initialWindowSize(most)
                        .connectionWindowSize(most).maxHeaderListSize(most).build())
                .withHttp3Options(org.microproxy.Http3Options.builder().maxConcurrentStreams(1 << 20).streamReceiveWindow(most)
                        .connectionReceiveWindow(most).maxFieldSectionSize(most).qpackMaxTableCapacity(1 << 20).build()).start();
        InetSocketAddress address = new InetSocketAddress(TestSupport.LOOPBACK, proxy.getListenAddress().getPort());
        for (int i = 0; i < 20; i++) {
            H2StreamClient h2 = H2StreamClient.tls(proxy.getListenAddress(),
                    org.microproxy.tls.SslContexts.systemDefaultPlus(tls.getCertificate()), "localhost");
            closeables.add(h2);
            assertEquals(200, h2.open(h2.request("GET", "/"), true).status());
            H3TestClient h3 = H3TestClient.connect(address, "localhost", tls.getCertificate());
            closeables.add(h3);
            assertEquals(200, h3.get("/").status());
        }
        assertEquals(40, ConnectionLimitsProbe.current(proxy));
    }

    private long refusedForMemory() {
        return MetricsAssertions.value(proxy.getStats(), "http.MicroProxy.downstream_rq_memory_overflow");
    }

    /** However large heads may be, those that come slowly, from many clients, stay within the budget; and one that fits passes. */
    @Test
    void largeHeadsAreChargedAsTheyCome() throws Exception {
        String target = origin();
        HttpProxyServerBootstrap b = bootstrap().withMaxHeaderSize(Integer.MAX_VALUE).withMaxInitialLineLength(1 << 30);
        long budget = 8 << 20;
        ConnectionLimitsProbe.budget(b, budget);
        proxy = b.start();
        List<Socket> all = new ArrayList<>();
        for (int i = 0; i < 100; i++) all.add(open());
        eventually("a place for each", () -> ConnectionLimitsProbe.current(proxy) == 100);
        for (int i = 0; i < 100; i++) {
            Socket s = all.get(i);
            // (Every other one in its request line.)
            try {
                TestSupport.write(s.getOutputStream(), i % 2 == 0 ? "GET http://" + target + "/" + "a".repeat(100_000)
                        : "GET http://" + target + "/ HTTP/1.1\r\nHost: x\r\n" + ("x-a: " + "a".repeat(1_000) + "\r\n").repeat(100));
            } catch (IOException e) {
                // refused meanwhile
            }
        }
        // (Each has a place, 32 KB, and three times what is over 24 KB: some twenty fit.)
        eventually("most are refused", () -> refusedForMemory() > 60);
        assertTrue(ConnectionLimitsProbe.bytes(proxy) <= budget);
        int answers = 0;
        for (Socket s : all) {
            s.setSoTimeout(50);
            try {
                if (TestSupport.readUntil(s.getInputStream(), "\r\n").startsWith("HTTP/1.1 431 ")) answers++;
            } catch (IOException e) {
                // one that goes on, or whose answer was lost with the rest it sent
            }
        }
        assertTrue(answers > 0, "told that the head is too large");
        for (Socket s : all) s.close();
        eventually("all is given back", () -> ConnectionLimitsProbe.bytes(proxy) == 0);
        Socket s = open();
        for (int i = 0; i < 2; i++) {
            TestSupport.write(s.getOutputStream(), "GET http://" + target + "/ HTTP/1.1\r\nHost: " + target + "\r\nx-a: " + "a".repeat(200_000) + "\r\n\r\n");
            assertEquals(200, RawProxyClient.read(s.getInputStream(), false).status());
        }
        eventually("a connection that idles holds no head", () -> ConnectionLimitsProbe.bytes(proxy) == 32 * 1024);
    }

    /** So with a field block that goes on in CONTINUATION frames. */
    @Test
    void largeFieldBlocksAreChargedAsTheyCome() throws Exception {
        String target = origin();
        HttpProxyServerBootstrap b = bootstrap()
                .withHttp2Options(org.microproxy.Http2Options.builder().maxHeaderListSize(Integer.MAX_VALUE).build());
        long budget = 8 << 20;
        ConnectionLimitsProbe.budget(b, budget);
        proxy = b.start();
        List<H2TestClient> all = new ArrayList<>();
        for (int i = 0; i < 20; i++) all.add(http2(target));
        for (H2TestClient c : all) {
            java.io.OutputStream out = c.raw.getOutputStream();
            try {
                for (int n = 0; n < 20; n++) {
                    byte[] frame = new byte[9 + 16_384];
                    frame[1] = 0x40; // 16,384 bytes
                    frame[3] = (byte) (n == 0 ? 0x1 : 0x9);
                    frame[8] = 1;
                    out.write(frame);
                }
                out.flush();
            } catch (IOException e) {
                // refused meanwhile
            }
        }
        // (192 KB for each connection, and three times what an array of 512 KB has over 64 KB: 1.3 MB, for a few.)
        eventually("most are refused", () -> refusedForMemory() > 12);
        assertTrue(ConnectionLimitsProbe.bytes(proxy) <= budget);
        for (H2TestClient c : all) c.close();
        eventually("all is given back", () -> ConnectionLimitsProbe.bytes(proxy) == 0);
        H2TestClient c = http2(target);
        c.get(1, "/", "x-a", "a".repeat(200_000));
        assertEquals(200, c.response(1).status());
        eventually("the block is not held any more", () -> ConnectionLimitsProbe.bytes(proxy) <= CONNECTION + 2 * PIECE);
    }

    /** And over HTTP/3, where each stream may have one that never ends: what has come of each is charged. */
    @Test
    void unfinishedHeadsOverHttp3AreChargedAsTheyCome() throws Exception {
        String target = origin();
        SelfSignedSslContextSource tls = new SelfSignedSslContextSource();
        HttpProxyServerBootstrap b = bootstrap().withReverseProxy("http://" + target).withSslContextSource(tls).withHttp3(true)
                .withHttp3Options(org.microproxy.Http3Options.builder().connectionReceiveWindow(64 << 10).build());
        long budget = 4 << 20;
        ConnectionLimitsProbe.budget(b, budget);
        proxy = b.start();
        InetSocketAddress address = new InetSocketAddress(TestSupport.LOOPBACK, proxy.getListenAddress().getPort());
        H3TestClient client = H3TestClient.connect(address, "localhost", tls.getCertificate());
        closeables.add(client);
        AtomicInteger sent = new AtomicInteger();
        List<QuicStream> open = new java.util.concurrent.CopyOnWriteArrayList<>();
        for (int i = 0; i < 60; i++) {
            Thread.ofVirtual().start(() -> {
                try {
                    QuicStream s = client.quic.openBidirectionalStream();
                    open.add(s);
                    // (HEADERS of 65,000 bytes, of which 50,000 come.)
                    s.getOutputStream().write(new byte[] {0x1, (byte) 0x80, 0, (byte) (65_000 >> 8), (byte) 65_000});
                    s.getOutputStream().write(new byte[50_000]);
                    s.getOutputStream().flush();
                    sent.incrementAndGet();
                } catch (IOException e) {
                    // refused
                }
            });
        }
        // (2 * 65,000 for each: some thirty fit.)
        eventually("some are refused", () -> refusedForMemory() > 10);
        eventually("more than the connection's window came, which is given back as they are read", () -> sent.get() * 50_000 > 1 << 20);
        assertTrue(ConnectionLimitsProbe.bytes(proxy) <= budget);
        for (QuicStream s : open) {
            try {
                s.reset(Http3ErrorCode.H3_REQUEST_CANCELLED.code());
            } catch (IOException e) {
                // refused already
            }
        }
        eventually("theirs is given back", () -> ConnectionLimitsProbe.bytes(proxy) <= CONNECTION + 2 * PIECE);
        assertEquals(200, client.get("/").status(), "the connection goes on");
        client.close();
        eventually("all is given back", () -> ConnectionLimitsProbe.bytes(proxy) == 0);
    }

    /** A HEADERS frame of {@code length} bytes, whose first {@code sent} are {@code fields} and zeros. */
    private static void headers(QuicStream s, byte[] fields, int length, int sent) throws IOException {
        java.io.OutputStream out = s.getOutputStream();
        out.write(new byte[] {0x1, (byte) (0x80 | length >> 24), (byte) (length >> 16), (byte) (length >> 8), (byte) length});
        out.write(java.util.Arrays.copyOf(fields, sent));
        out.flush();
    }

    /** The code that {@code s} ends with as {@link #headers} are sent on it, or as its answer is awaited. */
    private static long refusal(H3TestClient client, QuicStream s) throws IOException {
        try {
            headers(s, new byte[0], 10_000_000, 1_000_000);
            client.readResponse(s);
            throw new AssertionError("answered");
        } catch (QuicStreamException e) {
            return e.errorCode();
        }
    }

    private HttpProxyServer http3(String target, SelfSignedSslContextSource tls, long budget) {
        HttpProxyServerBootstrap b = bootstrap().withReverseProxy("http://" + target).withSslContextSource(tls).withHttp3(true)
                // (A larger window would be charged from the start.)
                .withHttp3Options(org.microproxy.Http3Options.builder().maxFieldSectionSize(1 << 24).connectionReceiveWindow(64 << 10).build());
        ConnectionLimitsProbe.budget(b, budget);
        return b.start();
    }

    private H3TestClient http3(SelfSignedSslContextSource tls) throws Exception {
        H3TestClient client = H3TestClient.connect(new InetSocketAddress(TestSupport.LOOPBACK, proxy.getListenAddress().getPort()),
                "localhost", tls.getCertificate());
        closeables.add(client);
        return client;
    }

    /**
     * Trailers without room end a request that went on already: its client must not be told that nothing
     * was done, or it would send a POST again.
     */
    @Test
    void trailersWithoutRoomDoNotInviteAnotherTry() throws Exception {
        String target = origin();
        SelfSignedSslContextSource tls = new SelfSignedSslContextSource();
        proxy = http3(target, tls, 2 << 20);
        H3TestClient client = http3(tls);
        QuicStream s = client.send(client.head("POST", "/slow", List.of()), false);
        eventually("at the origin", () -> arrived.get() == 1);
        assertEquals(Http3ErrorCode.H3_EXCESSIVE_LOAD.code(), refusal(client, s));
        // One whose head finds no room was not passed on, and may.
        assertEquals(Http3ErrorCode.H3_REQUEST_REJECTED.code(), refusal(client, client.quic.openBidirectionalStream()));
        assertEquals(1, arrived.get());
        client.close();
        eventually("all is given back", () -> ConnectionLimitsProbe.bytes(proxy) == 0);
    }

    /** What the head's frame took is settled as the exchange takes the head, and not what came after it. */
    @Test
    void trailersThatComeBeforeTheHeadIsTakenStayCharged() throws Exception {
        String target = origin();
        SelfSignedSslContextSource tls = new SelfSignedSslContextSource();
        proxy = http3(target, tls, 8 << 20);
        H3TestClient client = http3(tls);
        assertEquals(200, client.get("/").status());
        long before = ConnectionLimitsProbe.bytes(proxy);
        CountDownLatch takes = new CountDownLatch(1);
        org.microproxy.impl.StreamReadProbe.headTaken(() -> {
            try {
                TestSupport.await(takes, 20, TimeUnit.SECONDS);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        });
        try {
            QuicStream s = client.send(client.head("POST", "/slow", List.of(new HeaderField("x-a", "a".repeat(60_000)))), false);
            headers(s, new byte[0], 1_000_000, 300_000);
            // (An array of 512 KB, twice, and beside it the head's.)
            eventually("the trailers so far", () -> ConnectionLimitsProbe.bytes(proxy) - before >= 1_000_000);
            takes.countDown();
            eventually("at the origin", () -> arrived.get() == 1);
            assertTrue(ConnectionLimitsProbe.bytes(proxy) - before >= 1_000_000, "still: " + (ConnectionLimitsProbe.bytes(proxy) - before));
        } finally {
            org.microproxy.impl.StreamReadProbe.headTaken(null);
        }
        client.close();
        eventually("all is given back", () -> ConnectionLimitsProbe.bytes(proxy) == 0);
    }

    /** Trailers that are kept until the exchange is done count for as long, over each protocol. */
    @ParameterizedTest
    @ValueSource(ints = {1, 2, 3})
    void keptTrailersAreCharged(int version) throws Exception {
        // (The JDK's server reads no trailers.)
        TestSupport.RawServer server = TestSupport.rawServer(socket -> {
            TestSupport.readUntil(socket.getInputStream(), "\r\n\r\n");
            arrived.incrementAndGet();
            TestSupport.await(release, 40, TimeUnit.SECONDS);
            TestSupport.write(socket.getOutputStream(), "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
            socket.getInputStream().readAllBytes();
        });
        closeables.add(server);
        String target = "127.0.0.1:" + server.port();
        SelfSignedSslContextSource tls = new SelfSignedSslContextSource();
        if (version == 3) {
            proxy = http3(target, tls, 16 << 20);
        } else {
            // (With HTTP/2's own window: a larger one would be charged as the request is let in.)
            HttpProxyServerBootstrap b = bootstrap().withMaxHeaderSize(1 << 24).withHttp2Options(org.microproxy.Http2Options.builder()
                    .maxHeaderListSize(1 << 24).connectionWindowSize(65_535).build());
            ConnectionLimitsProbe.budget(b, 16 << 20);
            proxy = b.start();
        }
        // (No code of HPACK's or QPACK's makes it shorter.)
        String large = "|".repeat(200_000);
        String path = "/";
        java.util.concurrent.Callable<Integer> answer;
        if (version == 1) {
            Socket s = open();
            TestSupport.write(s.getOutputStream(), "POST http://" + target + path + " HTTP/1.1\r\nHost: " + target
                    + "\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nx-t: " + large + "\r\n\r\n");
            answer = () -> RawProxyClient.read(s.getInputStream(), false).status();
        } else if (version == 2) {
            H2TestClient c = http2(target);
            c.headers(1, c.request("POST", path), false);
            c.headers(1, List.of(new io.github.mahmoudimus.http2.HeaderField("x-t", large)), true);
            answer = () -> c.response(1).status();
        } else {
            H3TestClient client = http3(tls);
            QuicStream s = client.send(client.head("POST", path, List.of()), false);
            byte[] fields = client.encode(s.id(), List.of(new HeaderField("x-t", large)));
            headers(s, fields, fields.length, fields.length);
            s.getOutputStream().close();
            answer = () -> client.readResponse(s).status();
        }
        eventually("at the origin", () -> arrived.get() == 1);
        long place = version == 1 ? 32 * 1024 : CONNECTION;
        // (And not their frame, which came to twice its size.)
        eventually("the trailers, half as much again", () -> ConnectionLimitsProbe.bytes(proxy) - place >= 250_000
                && (version == 1 || ConnectionLimitsProbe.bytes(proxy) - place <= 340_000));
        long kept = ConnectionLimitsProbe.bytes(proxy) - place;
        for (int i = 0; i < 20; i++) {
            Thread.sleep(5);
            assertTrue(ConnectionLimitsProbe.bytes(proxy) - place >= kept / 2, "for as long as they are kept");
        }
        release.countDown();
        assertEquals(200, answer.call());
        eventually("they are given back, though the connection stays",
                () -> ConnectionLimitsProbe.current(proxy) == 1 && ConnectionLimitsProbe.bytes(proxy) - place <= 2 * PIECE);
    }

    /** A frame that nothing is made of counts while it comes, and no longer. */
    @Test
    void anUnknownFrameIsChargedAsItComes() throws Exception {
        String target = origin();
        SelfSignedSslContextSource tls = new SelfSignedSslContextSource();
        proxy = http3(target, tls, 8 << 20);
        H3TestClient client = http3(tls);
        QuicStream s = client.send(client.head("POST", "/slow", List.of()), false);
        eventually("at the origin", () -> arrived.get() == 1);
        java.io.OutputStream out = s.getOutputStream();
        for (int i = 0; i < 3; i++) {
            out.write(new byte[] {0x21, (byte) 0x80, 4, 0, 0}); // 256 KB
            out.write(new byte[200_000]);
            out.flush();
            eventually("while it comes", () -> ConnectionLimitsProbe.bytes(proxy) - CONNECTION >= 400_000);
            out.write(new byte[(256 << 10) - 200_000]);
            out.flush();
            eventually("no longer", () -> ConnectionLimitsProbe.bytes(proxy) - CONNECTION <= 2 * PIECE);
        }
        s.getOutputStream().close();
        release.countDown();
        assertEquals(200, client.readResponse(s).status());
    }

    /** The GOAWAY for a field block without room names the request that went on: only those after it may be sent again. */
    @Test
    void theGoAwayForAFieldBlockNamesWhatWentOn() throws Exception {
        String target = origin();
        HttpProxyServerBootstrap b = bootstrap()
                .withHttp2Options(org.microproxy.Http2Options.builder().maxHeaderListSize(1 << 24).build());
        ConnectionLimitsProbe.budget(b, 1 << 20);
        proxy = b.start();
        H2TestClient c = http2(target);
        c.headers(1, c.request("POST", "/slow"), false);
        eventually("at the origin", () -> arrived.get() == 1);
        java.io.OutputStream out = c.raw.getOutputStream();
        try {
            for (int n = 0; n < 40; n++) {
                byte[] frame = new byte[9 + 16_384];
                frame[1] = 0x40;
                frame[3] = (byte) (n == 0 ? 0x1 : 0x9);
                frame[8] = 3;
                out.write(frame);
            }
            out.flush();
        } catch (IOException e) {
            // refused meanwhile
        }
        assertEquals(1, c.awaitGoAway().lastStreamId());
    }

    /** A request that cannot be converted gives back what it was charged. */
    @Test
    void malformedRequestsKeepNothing() throws Exception {
        String target = origin();
        HttpProxyServerBootstrap b = bootstrap();
        ConnectionLimitsProbe.budget(b, CONNECTION + PIECE);
        proxy = b.start();
        H2TestClient c = http2(target);
        for (int i = 0; i < 30; i++) {
            int id = 1 + 2 * i;
            c.get(id, "/", "x-a", HEAD, "Connection", "close");
            assertEquals(ErrorCode.PROTOCOL_ERROR.code(), c.awaitReset(id).errorCode());
        }
        c.get(61, "/", "x-a", HEAD);
        assertEquals(200, c.response(61).status());
        assertTrue(ConnectionLimitsProbe.bytes(proxy) <= CONNECTION + PIECE);
    }

    /** A stream that ends because the hook that judges its frames failed gives back what it was charged, and a tunnel its place. */
    @ParameterizedTest
    @EnumSource(names = {"FROM_CLIENT", "TO_CLIENT"})
    void aStreamWhoseHookFailsKeepsNothing(FrameDirection failing) throws Exception {
        String target = origin();
        SelfSignedSslContextSource tls = new SelfSignedSslContextSource();
        java.util.concurrent.atomic.AtomicBoolean fails = new java.util.concurrent.atomic.AtomicBoolean();
        AtomicInteger failures = new AtomicInteger();
        proxy = bootstrap().withHttp3(true).withSslContextSource(tls).withFrameInterceptor((frame, direction, flow) -> {
            boolean message = frame instanceof org.microproxy.frames.Http2Frame.Data || frame instanceof org.microproxy.frames.Http3Frame.Data
                    || direction == FrameDirection.TO_CLIENT && (frame instanceof org.microproxy.frames.Http2Frame.Headers
                            || frame instanceof org.microproxy.frames.Http3Frame.Headers);
            if (fails.get() && direction == failing && message) {
                failures.incrementAndGet();
                throw new IllegalStateException("of a test");
            }
            return frame;
        }).start();
        release.countDown();
        InetSocketAddress address = new InetSocketAddress(TestSupport.LOOPBACK, proxy.getListenAddress().getPort());
        H3TestClient h3 = H3TestClient.connect(address, "localhost", tls.getCertificate());
        closeables.add(h3);
        try (H2StreamClient h2 = H2StreamClient.tls(proxy.getListenAddress(),
                org.microproxy.tls.SslContexts.systemDefaultPlus(tls.getCertificate()), target)) {
            // (The HTTP/3 connection has its large window from the start.)
            long before = ConnectionLimitsProbe.bytes(proxy);
            H2StreamClient.Stream first = h2.open(plain(h2.request("POST", "/")), false);
            eventually("the large window, which stays", () -> ConnectionLimitsProbe.bytes(proxy) > before + 900_000);
            first.end();
            assertEquals(200, first.status());
            assertEquals(200, h3.readResponse(h3.send(proxied("GET", target), true)).status());
            assertEquals(2, ConnectionLimitsProbe.current(proxy));
            // (A connection keeps up to two pieces it needed; the streams here come to three times that for each.)
            long most = ConnectionLimitsProbe.bytes(proxy) + 2 * 2 * PIECE;
            fails.set(true);
            for (int i = 0; i < 18; i++) {
                H2StreamClient.Stream s = h2.open(i % 3 == 0 ? H2StreamClient.connect(target)
                        : plain(h2.request("POST", "/", "x-a", HEAD)), false);
                org.junit.jupiter.api.Assertions.assertThrows(IOException.class, () -> {
                    s.out().write(new byte[10]);
                    s.end();
                    s.status();
                    s.in().readAllBytes();
                });
                org.junit.jupiter.api.Assertions.assertThrows(IOException.class, () -> {
                    QuicStream q = h3.send(proxied("POST", target), false);
                    new io.github.mahmoudimus.http3.Http3FrameWriter(q.getOutputStream()).writeData(new byte[10]);
                    q.getOutputStream().close();
                    h3.readResponse(q);
                });
            }
            assertTrue(failures.get() >= 36, failures + " failures");
            fails.set(false);
            eventually("all is given back", () -> ConnectionLimitsProbe.current(proxy) == 2 && ConnectionLimitsProbe.bytes(proxy) <= most);
            assertEquals(200, h2.open(plain(h2.request("GET", "/")), true).status(), "the connection goes on");
            assertEquals(200, h3.readResponse(h3.send(proxied("GET", target), true)).status(), "the connection goes on");
        }
        h3.close();
        eventually("all is given back", () -> ConnectionLimitsProbe.current(proxy) == 0 && ConnectionLimitsProbe.bytes(proxy) == 0);
    }

    /** A connection that would be HTTP/2 without the memory for one is closed. */
    @Test
    void anHttp2ConnectionWithoutRoomIsClosed() throws Exception {
        String target = origin();
        HttpProxyServerBootstrap b = bootstrap();
        ConnectionLimitsProbe.budget(b, CONNECTION - 1);
        proxy = b.start();
        Socket s = open();
        assertEquals(200, RawProxyClient.exchange(s, "GET http://" + target + "/ HTTP/1.1\r\nHost: " + target + "\r\n\r\n").status());
        H2TestClient client = H2TestClient.cleartext(proxy.getListenAddress(), target);
        closeables.add(client);
        client.writer.writeClientPreface();
        client.writer.writeSettings(java.util.Map.of());
        client.writer.flush();
        assertTrue(closed(client.raw));
        eventually("its place is given back", () -> ConnectionLimitsProbe.current(proxy) == 1);
    }

    /** Before a request passed authentication a client may send 64 KB ahead over HTTP/2, not a megabyte. */
    @Test
    void theLargeWindowComesWithTheLogin() throws Exception {
        String target = origin();
        proxy = bootstrap().withProxyAuthenticator((user, password) -> user.equals("alice")).start();
        H2TestClient client = http2(target);
        client.headers(1, client.request("POST", "/", "content-length", "5"), false);
        Frame first = client.awaitFrame(f -> f instanceof Frame.Headers || f instanceof Frame.WindowUpdate);
        assertInstanceOf(Frame.Headers.class, first, "no window before the refusal");
        String login = "Basic " + java.util.Base64.getEncoder().encodeToString("alice:x".getBytes());
        client.headers(3, client.request("POST", "/", "content-length", "5", "proxy-authorization", login), false);
        Frame.WindowUpdate w = (Frame.WindowUpdate) client.awaitFrame(f -> f instanceof Frame.WindowUpdate);
        assertEquals(0, w.streamId());
        assertEquals(1024 * 1024 - 65_535, w.increment());
        client.data(3, "hello".getBytes(), true);
        assertEquals(200, client.response(3).status());
    }

    /** A body larger than the small window arrives whole when there is no memory for the large one. */
    @Test
    void aBodyPassesThroughTheSmallWindow() throws Exception {
        String target = origin();
        HttpProxyServerBootstrap b = bootstrap();
        ConnectionLimitsProbe.budget(b, CONNECTION);
        proxy = b.start();
        try (H2StreamClient client = H2StreamClient.cleartext(proxy.getListenAddress(), target)) {
            H2StreamClient.Stream s = client.open(client.request("POST", "/"), false);
            byte[] body = "b".repeat(300_000).getBytes();
            s.out().write(body);
            s.end();
            assertEquals(200, s.status());
            assertEquals(new String(body), TestSupport.echoedBody(H2StreamClient.body(s)));
        }
    }

    /** A tunnel in a stream has a socket to a server as one of HTTP/1.1 has: it takes a place too. */
    @Test
    void tunnelsInStreamsCountAsConnections() throws Exception {
        String target = origin();
        proxy = bootstrap().withGlobalDownstreamMaxConnections(2).start();
        try (H2StreamClient client = H2StreamClient.cleartext(proxy.getListenAddress(), target)) {
            H2StreamClient.Stream first = client.open(H2StreamClient.connect(target), false);
            assertEquals(200, first.status());
            assertEquals(2, ConnectionLimitsProbe.current(proxy));
            H2StreamClient.Stream second = client.open(H2StreamClient.connect(target), false);
            assertEquals(503, second.status());
            // Requests go on.
            assertEquals(200, client.open(client.request("GET", "/"), true).status());
            first.reset(ErrorCode.CANCEL);
            eventually("the tunnel's place is given back", () -> ConnectionLimitsProbe.current(proxy) == 1);
            assertEquals(200, client.open(H2StreamClient.connect(target), false).status());
        }
        eventually("all is given back", () -> ConnectionLimitsProbe.current(proxy) == 0);
    }

    /** The client is the PROXY header's source, not the load balancer that sends it. */
    @Test
    void behindTheProxyProtocolTheSourceIsCounted() throws Exception {
        String target = origin();
        proxy = bootstrap().withAcceptProxyProtocol(ProxyProtocolMode.REQUIRED).withProxyProtocolTrustedSources("127.0.0.1")
                .withMaxConnectionsPerClient(1).start();
        String get = "GET http://" + target + "/ HTTP/1.1\r\nHost: " + target + "\r\n\r\n";
        Socket a = open();
        assertEquals(200, RawProxyClient.exchange(a, "PROXY TCP4 203.0.113.1 198.51.100.1 1000 80\r\n" + get).status());
        Socket b = open();
        assertEquals(200, RawProxyClient.exchange(b, "PROXY TCP4 203.0.113.2 198.51.100.1 1000 80\r\n" + get).status());
        Socket again = open();
        TestSupport.write(again.getOutputStream(), "PROXY TCP4 203.0.113.1 198.51.100.1 1001 80\r\n" + get);
        assertTrue(closed(again), "the first client's second connection");
        a.close();
        eventually("its place is given back", () -> ConnectionLimitsProbe.current(proxy) == 1);
        assertEquals(200, RawProxyClient.exchange(open(), "PROXY TCP4 203.0.113.1 198.51.100.1 1002 80\r\n" + get).status());
    }

    /** Whatever ends the end of a connection, no memory left for one, its place is free again. */
    @Test
    void anErrorAsAConnectionEndsKeepsNoPlace() throws Exception {
        String target = origin();
        AtomicInteger ends = new AtomicInteger();
        proxy = bootstrap().withGlobalDownstreamMaxConnections(1).plusActivityTracker(new ActivityTracker() {
            @Override
            public void clientDisconnected(FlowContext flow, javax.net.ssl.SSLSession session) {
                if (ends.getAndIncrement() == 0) throw new OutOfMemoryError("of a test");
            }
        }).start();
        String get = "GET http://" + target + "/ HTTP/1.1\r\nHost: " + target + "\r\n\r\n";
        Socket s = open();
        assertEquals(200, RawProxyClient.exchange(s, get).status());
        s.close();
        eventually("its place is given back", () -> ends.get() == 1 && ConnectionLimitsProbe.current(proxy) == 0);
        assertEquals(200, RawProxyClient.exchange(open(), get).status());
    }

    /** An agent that upgrades on the users' port takes a place among the agents', as on a port of theirs, and leaves the users'. */
    @Test
    void aTunnelOnTheUsersPortHasAnAgentsPlace() throws Exception {
        proxy = bootstrap().withGlobalDownstreamMaxConnections(1)
                .withRelay(RelayOptions.builder().authenticator(TunnelTokens.parse("nb=secret", "test"))
                .defaultBackend("nb").sameListener(true).allowPlaintextForTests(true).build()).start();
        Socket agent = open();
        org.microproxy.impl.TunnelProbe.upgrade(agent, "nb", "secret");
        io.github.mahmoudimus.http2.FrameWriter writer = new io.github.mahmoudimus.http2.FrameWriter(agent.getOutputStream());
        writer.writeSettings(java.util.Map.of());
        writer.flush();
        eventually("the tunnel", () -> org.microproxy.impl.TunnelProbe.agents(proxy, "nb") == 1);
        eventually("the connection that was upgraded has ended for its listener", () -> org.microproxy.impl.CloseProbe.clients(proxy) == 0);
        assertEquals(1, ConnectionLimitsProbe.agents(proxy));
        eventually("the user's place is given back", () -> ConnectionLimitsProbe.current(proxy) == 0);
        // Of theirs there is one too: another agent gets none, and a user does.
        Socket second = open();
        TestSupport.write(second.getOutputStream(), "GET " + RelayOptions.DEFAULT_TUNNEL_PATH + " HTTP/1.1\r\nHost: localhost\r\n"
                + "Connection: Upgrade\r\nUpgrade: microproxy-tunnel/1\r\nAuthorization: Bearer secret\r\nMicroProxy-Backend: nb\r\n\r\n");
        String refusal = TestSupport.readUntil(second.getInputStream(), "\r\n\r\n");
        assertTrue(refusal.startsWith("HTTP/1.1 503 "), refusal);
        assertEquals(1, ConnectionLimitsProbe.agents(proxy));
        eventually("its own is given back", () -> ConnectionLimitsProbe.current(proxy) == 0);
        Socket user = open();
        eventually("a user's connection", () -> ConnectionLimitsProbe.current(proxy) == 1);
        user.close();
        agent.close();
        eventually("the agent's place is given back", () -> ConnectionLimitsProbe.agents(proxy) == 0);
    }

    /** A relay with one place for users and their agents, whose agents are let in once {@code decided} opens. */
    private void relayWithOnePlace(CountDownLatch asked, CountDownLatch decided) {
        proxy = bootstrap().withGlobalDownstreamMaxConnections(1).withMaxConnectionsPerClient(5)
                .withRelay(RelayOptions.builder().defaultBackend("nb").sameListener(true).allowPlaintextForTests(true)
                        .authenticator(hello -> {
                            asked.countDown();
                            try {
                                TestSupport.await(decided, 40, TimeUnit.SECONDS);
                            } catch (InterruptedException e) {
                                return null;
                            }
                            return new TunnelPrincipal("nb", "agent");
                        }).build()).start();
        ConnectionLimitsProbe.impatient(proxy);
    }

    private static List<io.github.mahmoudimus.http2.HeaderField> tunnelRequest(H2TestClient c) {
        List<io.github.mahmoudimus.http2.HeaderField> fields = new ArrayList<>(c.request("CONNECT", RelayOptions.DEFAULT_TUNNEL_PATH,
                "microproxy-tunnel-version", "1", "microproxy-backend", "nb", "authorization", "Bearer secret"));
        fields.add(1, new io.github.mahmoudimus.http2.HeaderField(":protocol", "microproxy-tunnel"));
        return fields;
    }

    /** An agent's connection that made room while its credential was looked at gets no tunnel, and the place stays another's. */
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void anAgentWhosePlaceWentToAnotherGetsNoTunnel(boolean http2) throws Exception {
        CountDownLatch asked = new CountDownLatch(1);
        CountDownLatch decided = new CountDownLatch(1);
        relayWithOnePlace(asked, decided);
        Socket agent;
        if (http2) {
            H2TestClient c = http2("localhost");
            c.headers(1, tunnelRequest(c), false);
            agent = c.raw;
        } else {
            agent = open();
            agent.getOutputStream().write(org.microproxy.impl.TunnelProbe.upgradeRequest("localhost", "nb", "secret"));
        }
        assertTrue(asked.await(20, TimeUnit.SECONDS));
        Socket other = open();
        awaitValue(proxy.getStats(), "listener.127.0.0.1_" + proxy.getListenAddress().getPort() + ".downstream_cx_evicted", 1);
        decided.countDown();
        agent.setSoTimeout(20_000);
        StringBuilder answer = new StringBuilder();
        try {
            for (int b; (b = agent.getInputStream().read()) >= 0; ) answer.append((char) b);
        } catch (java.net.SocketTimeoutException e) {
            org.junit.jupiter.api.Assertions.fail("the agent's connection was left open", e);
        } catch (IOException e) {
            // reset
        }
        assertFalse(answer.toString().contains(" 101 "), answer.toString());
        eventually("no upgrade is under way", () -> !org.microproxy.impl.TunnelProbe.handshaking(proxy));
        assertEquals(0, org.microproxy.impl.TunnelProbe.agents(proxy, "nb"));
        assertEquals(1, ConnectionLimitsProbe.current(proxy));
        other.close();
        eventually("all is given back", () -> ConnectionLimitsProbe.current(proxy) == 0);
    }

    /** One that has its tunnel makes room for nobody, however long nothing comes of it. */
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void aConnectionWithATunnelMakesNoRoom(boolean http2) throws Exception {
        relayWithOnePlace(new CountDownLatch(1), new CountDownLatch(0));
        Socket agent;
        if (http2) {
            H2TestClient c = http2("localhost");
            c.headers(1, tunnelRequest(c), false);
            Frame.Headers h = (Frame.Headers) c.awaitFrame(f -> f instanceof Frame.Headers);
            assertEquals("200", c.fields(h).getFirst().value());
            agent = c.raw;
        } else {
            agent = open();
            org.microproxy.impl.TunnelProbe.upgrade(agent, "nb", "secret");
        }
        for (int i = 0; i < 3; i++) assertTrue(closed(open()), "refused");
        assertEquals(1, ConnectionLimitsProbe.current(proxy));
        agent.close();
        eventually("its place is given back", () -> ConnectionLimitsProbe.current(proxy) == 0);
    }

    /** With no place left a connection that says nothing makes room for one that asks. */
    @Test
    void aSilentConnectionMakesRoom() throws Exception {
        String target = origin();
        proxy = bootstrap().withGlobalDownstreamMaxConnections(4).withMaxConnectionsPerClient(4)
                .withAcceptProxyProtocol(ProxyProtocolMode.REQUIRED).withProxyProtocolTrustedSources("127.0.0.1").start();
        List<Socket> silent = new ArrayList<>();
        for (int i = 1; i <= 4; i++) {
            int n = i;
            Socket s = open();
            silent.add(s);
            TestSupport.write(s.getOutputStream(), "PROXY TCP4 203.0.113.1 198.51.100.1 " + (1000 + i) + " 80\r\n");
            eventually(n + " of one client", () -> ConnectionLimitsProbe.current(proxy, "203.0.113.1") == n);
        }
        ConnectionLimitsProbe.impatient(proxy);
        String get = "GET http://" + target + "/ HTTP/1.1\r\nHost: " + target + "\r\n\r\n";
        assertEquals(200, RawProxyClient.exchange(open(), "PROXY TCP4 203.0.113.2 198.51.100.1 1000 80\r\n" + get).status());
        assertTrue(closed(silent.get(0)), "the one that waited longest");
        awaitValue(proxy.getStats(), "listener." + "127.0.0.1_" + proxy.getListenAddress().getPort() + ".downstream_cx_evicted", 1);
    }

    /** A clone's own trusted proxies are left out of its limit per client, whoever began the counts. */
    @Test
    void aClonesNamedAddressesAreItsOwn() throws Exception {
        proxy = bootstrap().withAcceptProxyProtocol(ProxyProtocolMode.REQUIRED).withProxyProtocolTrustedSources("127.0.0.1")
                .withMaxConnectionsPerClient(1)
                .withSharedClientAddresses("203.0.113.0/24").start();
        HttpProxyServer clone = proxy.clone().withSharedClientAddresses("198.51.100.0/24").start();
        try {
            for (HttpProxyServer p : List.of(proxy, clone)) {
                for (int i = 0; i < 3; i++) {
                    Socket s = RawProxyClient.open(p.getListenAddress());
                    closeables.add(s);
                    TestSupport.write(s.getOutputStream(), "PROXY TCP4 " + (p == proxy ? "203.0.113.1" : "198.51.100.1") + " 192.0.2.1 1000 80\r\n");
                }
            }
            eventually("all six, of nobody", () -> ConnectionLimitsProbe.current(proxy) == 6
                    && ConnectionLimitsProbe.trackedClients(proxy) == 0);
            Socket s = RawProxyClient.open(clone.getListenAddress());
            closeables.add(s);
            TestSupport.write(s.getOutputStream(), "PROXY TCP4 203.0.113.1 192.0.2.1 1000 80\r\n");
            eventually("one client there", () -> ConnectionLimitsProbe.current(proxy, "203.0.113.1") == 1);
        } finally {
            clone.abort();
        }
    }

    /** Agents' connections have their own places: users cannot take them, nor they the users'. */
    @Test
    void aRelaysPortForAgentsHasPlacesOfItsOwn() throws Exception {
        proxy = bootstrap().withGlobalDownstreamMaxConnections(1)
                .withRelay(RelayOptions.builder().authenticator(TunnelTokens.parse("nb=secret", "test"))
                        .defaultBackend("nb").tunnelPort(0).allowPlaintextForTests(true).build()).start();
        Socket user = open();
        eventually("the user's place", () -> ConnectionLimitsProbe.current(proxy) == 1);
        Socket agent = new Socket(TestSupport.LOOPBACK, org.microproxy.impl.RelayProbe.tunnelAddress(proxy).getPort());
        closeables.add(agent);
        eventually("the agent's place", () -> ConnectionLimitsProbe.agents(proxy) == 1);
        Socket second = new Socket(TestSupport.LOOPBACK, org.microproxy.impl.RelayProbe.tunnelAddress(proxy).getPort());
        closeables.add(second);
        second.setSoTimeout(20_000);
        assertTrue(closed(second));
        assertFalse(user.isClosed());
        agent.close();
        eventually("the agent's place is given back", () -> ConnectionLimitsProbe.agents(proxy) == 0);
        assertEquals(1, ConnectionLimitsProbe.current(proxy));
    }
}

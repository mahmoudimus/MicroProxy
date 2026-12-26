package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.microproxy.TestSupport.eventually;
import static org.microproxy.TestSupport.readUntil;
import static org.microproxy.TestSupport.write;

import io.github.mahmoudimus.http3.HeaderField;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.Socket;
import java.util.ArrayList;
import java.util.List;
import java.util.Random;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.microproxy.impl.ConnectionLimitsProbe;
import org.microproxy.impl.RelayBuffersProbe;
import org.microproxy.tls.SelfSignedSslContextSource;

/** What the proxy holds for bodies that do not move: a client sends none of its upload, or takes none of its response. */
@Timeout(value = 60, unit = TimeUnit.SECONDS)
class WaitingBodiesTest {

    private static final SelfSignedSslContextSource TLS = new SelfSignedSslContextSource();
    private static final int REQUESTS = 40;

    private final List<AutoCloseable> closing = new ArrayList<>();
    /** So many bytes more come from {@link #startPieces}' servers then, which wait on. */
    private int later;
    /** The servers that wait do so until then. */
    private final java.util.concurrent.CountDownLatch leave = new java.util.concurrent.CountDownLatch(1);
    /** What ends each upload over HTTP/2 or HTTP/3. */
    private final List<AutoCloseable> uploadEnds = new ArrayList<>();
    /** The bodies whose end reached the server, where they come in chunks. */
    private final AtomicInteger ended = new AtomicInteger();
    private final AtomicInteger waiting = new AtomicInteger();
    /** The bytes of bodies that reached the server. */
    private final AtomicInteger came = new AtomicInteger();
    private final byte[] body = new byte[1_000_000];
    private HttpProxyServer proxy;

    @AfterEach
    void tearDown() throws Exception {
        leave.countDown();
        for (AutoCloseable c : closing.reversed()) c.close();
    }

    private <T extends AutoCloseable> T closing(T c) {
        closing.add(c);
        return c;
    }

    /** {@code /wait} reads and says nothing, {@code /big} has no end, {@code /echo} gives a body of a million bytes back. */
    private void start(long budget) throws IOException {
        new Random(1).nextBytes(body);
        TestSupport.RawServer server = closing(TestSupport.rawServer(s -> {
            InputStream in = s.getInputStream();
            OutputStream out = s.getOutputStream();
            String head = readUntil(in, "\r\n\r\n");
            if (head.contains("/wait")) {
                waiting.incrementAndGet();
                for (int b; (b = in.read()) >= 0; ) {
                    if (b == 'x') came.incrementAndGet();
                    if (b == '0') ended.incrementAndGet();
                }
            } else if (head.contains("/stop")) {
                write(out, "HTTP/1.1 200 OK\r\nContent-Length: 1000000\r\n\r\nx");
                waiting.incrementAndGet();
                while (in.read() >= 0) { }
            } else if (head.contains("/big")) {
                waiting.incrementAndGet();
                write(out, "HTTP/1.1 200 OK\r\nContent-Length: 9000000000\r\n\r\n");
                while (true) out.write(body);
            } else if (head.contains("/echo")) {
                byte[] got = in.readNBytes(body.length);
                write(out, "HTTP/1.1 200 OK\r\nContent-Length: " + got.length + "\r\n\r\n");
                out.write(got);
            }
        }));
        HttpProxyServerBootstrap b = TestBootstrap.bootstrap().withPort(0).withHttp2Cleartext(true).withHttp3(true).withSslContextSource(TLS)
                .withReverseProxy("http://127.0.0.1:" + server.port());
        if (budget > 0) ConnectionLimitsProbe.budget(b, budget);
        proxy = b.start();
        closing.add(proxy::abort);
    }

    private Socket http1() throws Exception {
        Socket plain = new Socket(TestSupport.LOOPBACK, proxy.getListenAddress().getPort());
        return closing(H3TestClients.tls(plain, TLS));
    }

    /** Sends the heads of {@link #REQUESTS} uploads, and then {@code some} of each. */
    private void uploads(String protocol, boolean chunked, String some) throws Exception {
        List<OutputStream> out = new ArrayList<>();
        switch (protocol) {
            case "h1" -> {
                for (int i = 0; i < REQUESTS; i++) {
                    Socket s = http1();
                    write(s.getOutputStream(), "POST /wait HTTP/1.1\r\nHost: x\r\n" + (chunked ? "Transfer-Encoding: chunked" : "Content-Length: 1000000")
                            + "\r\n\r\n");
                    out.add(s.getOutputStream());
                }
            }
            case "h2" -> {
                H2StreamClient c = closing(H2StreamClient.tls(proxy.getListenAddress(), H3TestClients.trust(TLS), "localhost"));
                for (int i = 0; i < REQUESTS; i++) {
                    H2StreamClient.Stream s = c.open(c.request("POST", "/wait"), false);
                    out.add(s.out());
                    uploadEnds.add(s::end);
                }
            }
            default -> {
                H3TestClient c = closing(H3TestClient.connect(proxy.getListenAddress(), "localhost", TLS.getCertificate()));
                for (int i = 0; i < REQUESTS; i++) {
                    OutputStream s = new H3TestClients.Upload(c, "/wait");
                    out.add(s);
                    uploadEnds.add(s);
                }
            }
        }
        eventually("all wait", () -> waiting.get() == REQUESTS);
        for (OutputStream o : out) {
            write(o, some);
            o.flush();
        }
    }

    /** Nothing has come of a body, or some and no more, or half a chunk's size: no buffer is held for it. */
    @ParameterizedTest
    @CsvSource({"h1, false, ''", "h1, false, x", "h1, true, ''", "h1, true, 'x'", "h2, false, ''", "h2, false, x", "h3, false, ''", "h3, false, x"})
    void anUploadThatStandsStillHoldsNoBuffer(String protocol, boolean chunked, String some) throws Exception {
        start(0);
        uploads(protocol, chunked, chunked && !some.isEmpty() ? "1\r\n" + some + "\r\n" : some);
        eventually("passed on", () -> some.isEmpty() || came.get() == REQUESTS);
        awaitLittleHeld();
    }

    /** Nor is one for a response of which no more comes. */
    @ParameterizedTest
    @ValueSource(strings = {"h1", "h2", "h3"})
    void aDownloadThatStandsStillHoldsNoBuffer(String protocol) throws Exception {
        start(0);
        List<java.io.InputStream> in = new ArrayList<>();
        switch (protocol) {
            case "h1" -> {
                for (int i = 0; i < REQUESTS; i++) {
                    Socket s = http1();
                    write(s.getOutputStream(), "GET /stop HTTP/1.1\r\nHost: x\r\n\r\n");
                    TestSupport.readUntil(s.getInputStream(), "\r\n\r\n");
                    in.add(s.getInputStream());
                }
            }
            case "h2" -> {
                H2StreamClient c = closing(H2StreamClient.tls(proxy.getListenAddress(), H3TestClients.trust(TLS), "localhost"));
                for (int i = 0; i < REQUESTS; i++) in.add(c.open(c.request("GET", "/stop"), true).in());
            }
            default -> {
                H3TestClient c = closing(H3TestClient.connect(proxy.getListenAddress(), "localhost", TLS.getCertificate()));
                for (int i = 0; i < REQUESTS; i++) {
                    Thread.ofVirtual().start(() -> {
                        try {
                            c.get("/stop");
                        } catch (IOException e) {
                            // the end of the test
                        }
                    });
                }
            }
        }
        eventually("all wait", () -> waiting.get() == REQUESTS);
        // (Each client has what there is.)
        for (java.io.InputStream i : in) assertEquals('x', i.read());
        awaitLittleHeld();
    }

    /** What HTTP/2's own reader and writer have is one connection's. */
    private void awaitLittleHeld() throws InterruptedException {
        Thread.sleep(200); // (Until a relay that takes one before there is anything has done so.)
        long held = 0;
        for (int i = 0; i < 400 && (held = RelayBuffersProbe.held(proxy)) > 2 * 16_384; i++) Thread.sleep(50);
        assertTrue(held <= 2 * 16_384, held + " bytes held: " + RelayBuffersProbe.kinds(proxy));
    }

    /** Where a line of the chunks is half there, its few bytes are kept: that is within what a connection is charged. */
    @Test
    void halfAChunksSizeIsKept() throws Exception {
        start(0);
        uploads("h1", true, "1");
        eventually("read", () -> RelayBuffersProbe.held(proxy) > 0);
        Thread.sleep(200);
        assertEquals(0, RelayBuffersProbe.large(proxy));
        assertTrue(RelayBuffersProbe.held(proxy) <= REQUESTS * 16_384L);
    }

    /** Clients that take nothing of long responses: the large buffers are charged, and the others are what each request is charged for. */
    @ParameterizedTest
    @ValueSource(strings = {"h1", "h2", "h3"})
    void whatAStoppedDownloadHoldsIsCharged(String protocol) throws Exception {
        start(0);
        switch (protocol) {
            case "h1" -> {
                for (int i = 0; i < REQUESTS; i++) write(http1().getOutputStream(), "GET /big HTTP/1.1\r\nHost: x\r\n\r\n");
            }
            case "h2" -> {
                H2StreamClient c = closing(H2StreamClient.tls(proxy.getListenAddress(), H3TestClients.trust(TLS), "localhost"));
                for (int i = 0; i < REQUESTS; i++) c.open(c.request("GET", "/big"), true);
            }
            default -> {
                H3TestClient c = closing(H3TestClient.connect(proxy.getListenAddress(), "localhost", TLS.getCertificate()));
                for (int i = 0; i < REQUESTS; i++) {
                    Thread.ofVirtual().start(() -> {
                        try {
                            closing(c.open(List.of(new HeaderField(":method", "GET"), new HeaderField(":scheme", "https"),
                                    new HeaderField(":authority", "localhost"), new HeaderField(":path", "/big")))::end);
                        } catch (IOException e) {
                            // the end
                        }
                    });
                }
            }
        }
        eventually("all wait", () -> waiting.get() == REQUESTS);
        eventually("charged", () -> ConnectionLimitsProbe.bytes(proxy) >= (protocol.equals("h1") ? 44L : 20L) * 1024 * REQUESTS);
        for (int i = 0; i < 20; i++) {
            Thread.sleep(20);
            long held = RelayBuffersProbe.held(proxy);
            long large = RelayBuffersProbe.large(proxy);
            assertTrue(held - large <= REQUESTS * (protocol.equals("h1") ? 24L : 8L) * 1024 + 2 * 16_384, held + " bytes held, " + large + " of them large");
            assertTrue(ConnectionLimitsProbe.bytes(proxy) >= large, large + " bytes");
        }
    }

    /** A server that sends {@code sizes} of a long response, one at a time, and then waits. */
    private void startPieces(boolean filtered, int... sizes) throws IOException {
        startPieces(b -> filtered ? b.withHttp2Cleartext(true).withFiltersSource((request, flow) -> new HttpFiltersAdapter(request, flow) {
            @Override
            public org.microproxy.http.HttpObject serverToProxyResponse(org.microproxy.http.HttpObject o) {
                return o;
            }
        }) : b.withHttp2Cleartext(true), sizes);
    }

    private void startPieces(java.util.function.UnaryOperator<HttpProxyServerBootstrap> more, int... sizes) throws IOException {
        startPieces(more, false, sizes);
    }

    /** @param whole whether the response ends as it should once the servers {@link #leave}; else it is cut */
    private void startPieces(java.util.function.UnaryOperator<HttpProxyServerBootstrap> more, boolean whole, int... sizes) throws IOException {
        TestSupport.RawServer server = closing(TestSupport.rawServer(s -> {
            readUntil(s.getInputStream(), "\r\n\r\n");
            s.setTcpNoDelay(true);
            write(s.getOutputStream(), "HTTP/1.1 200 OK\r\n" + (whole ? "Transfer-Encoding: chunked" : "Content-Length: 9000000") + "\r\n\r\n");
            for (int n : sizes) {
                if (whole) write(s.getOutputStream(), Integer.toHexString(n) + "\r\n");
                s.getOutputStream().write(new byte[n]);
                if (whole) write(s.getOutputStream(), "\r\n");
                try {
                    Thread.sleep(5);
                } catch (InterruptedException e) {
                    return;
                }
            }
            waiting.incrementAndGet();
            leave.await();
            if (whole) write(s.getOutputStream(), "0\r\n\r\n");
            if (later == 0) return;
            s.getOutputStream().write(new byte[later]);
            while (s.getInputStream().read() >= 0) { }
        }));
        HttpProxyServerBootstrap b = more.apply(TestBootstrap.bootstrap().withPort(0).withReverseProxy("http://127.0.0.1:" + server.port()));
        proxy = b.start();
        closing.add(proxy::abort);
    }

    /** Pieces of just a small buffer's size and smaller ones by turns: a long response counts as one, once. */
    @Test
    void aLongResponseCountsOnce() throws Exception {
        int[] sizes = new int[80];
        for (int i = 0; i < sizes.length; i++) sizes[i] = i % 2 == 0 ? 4096 : 100;
        startPieces(false, sizes);
        H2StreamClient c = closing(H2StreamClient.cleartext(proxy.getListenAddress(), "x"));
        H2StreamClient.Stream s = c.open(c.request("GET", "/"), true);
        Thread.ofVirtual().start(() -> {
            try {
                s.readAll();
            } catch (IOException e) {
                // the end
            }
        });
        eventually("all sent", () -> waiting.get() == 1);
        eventually("no buffer", () -> RelayBuffersProbe.large(proxy) == 0);
        long charged = ConnectionLimitsProbe.bytes(proxy);
        assertTrue(charged <= (236 + 64) * 1024, charged + " bytes charged");
    }

    /** However small its pieces are, and whoever looks at them. */
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void aResponseInSmallPiecesIsLongToo(boolean filtered) throws Exception {
        // (All within the window of a connection whose client reads nothing.)
        startPieces(filtered, 2000, 2000, 2000);
        H2StreamClient c = closing(H2StreamClient.cleartext(proxy.getListenAddress(), "x"));
        for (int i = 0; i < 10; i++) assertEquals(200, c.open(c.request("GET", "/"), true).status());
        eventually("all sent", () -> waiting.get() == 10);
        eventually("20 KB each", () -> ConnectionLimitsProbe.bytes(proxy) >= (236 - 32 + 10 * 20) * 1024);
    }

    /** Over HTTP/3 as well. */
    @Test
    void aLongHttp3ResponseCountsAsOne() throws Exception {
        assertChargedForTenOverHttp3(false, 100);
        assertChargedForTenOverHttp3(true, 2000, 2000, 2000);
    }

    private void assertChargedForTenOverHttp3(boolean asLong, int... sizes) throws Exception {
        waiting.set(0);
        startPieces(b -> b.withHttp3(true).withSslContextSource(TLS), sizes);
        try (H3TestClient c = H3TestClient.connect(proxy.getListenAddress(), "localhost", TLS.getCertificate())) {
            for (int i = 0; i < 10; i++) c.send(c.head("GET", "/", List.of()), true);
            eventually("all sent", () -> waiting.get() == 10);
            long each = price(c.head("GET", "/", List.of())) + (asLong ? BODY : 0);
            // (The end of a request may come after its head, and the response after both.)
            eventually(each + " bytes each", () -> ConnectionLimitsProbe.requests(proxy) == 10 * each);
            Thread.sleep(200);
            assertEquals(10 * each, ConnectionLimitsProbe.requests(proxy));
        }
    }

    /** What a request is charged besides for a body, or a long response. */
    private static final long BODY = 8 * 1024;

    /** What a request without either is. */
    private static long price(List<HeaderField> head) {
        return price(head.stream().mapToLong(f -> f.name().length() + f.value().length() + 32).sum());
    }

    private static long price(long headBytes) {
        return 12 * 1024 + headBytes * 3 / 2;
    }

    /** Ten requests whose heads leave open whether a body comes, on one connection. */
    private final class Open implements AutoCloseable {
        /** What each is charged without a body. */
        final long price;
        final List<InputStream> in = new ArrayList<>();
        final List<AutoCloseable> ends = new ArrayList<>();
        /** The same with trailers. */
        final List<AutoCloseable> endsWithTrailers = new ArrayList<>();
        final List<AutoCloseable> resets = new ArrayList<>();
        private final AutoCloseable client;
        private boolean over;

        Open(String protocol, String connectTo) throws Exception {
            if (protocol.equals("h2")) {
                H2StreamClient c = H2StreamClient.tls(proxy.getListenAddress(), H3TestClients.trust(TLS), "localhost");
                client = c;
                var head = connectTo != null ? H2StreamClient.connect(connectTo) : c.request("GET", "/");
                price = price(head.stream().mapToLong(f -> f.name().length() + f.value().length() + 32).sum());
                for (int i = 0; i < 10; i++) {
                    H2StreamClient.Stream s = c.open(head, false);
                    in.add(s.in());
                    // (An empty DATA frame with END_STREAM.)
                    ends.add(s::end);
                    endsWithTrailers.add(() -> s.trailers("x-t", "1"));
                    resets.add(() -> s.reset(io.github.mahmoudimus.http2.ErrorCode.CANCEL));
                }
            } else {
                H3TestClient c = H3TestClient.connect(proxy.getListenAddress(), "localhost", TLS.getCertificate());
                client = c;
                List<HeaderField> head = connectTo != null
                        ? List.of(new HeaderField(":method", "CONNECT"), new HeaderField(":authority", connectTo))
                        : c.head("GET", "/", List.of());
                price = price(head);
                for (int i = 0; i < 10; i++) {
                    io.github.mahmoudimus.quic.QuicStream s = c.send(head, false);
                    in.add(s.getInputStream());
                    ends.add(s.getOutputStream()::close);
                    endsWithTrailers.add(() -> {
                        c.trailers(s, List.of(new HeaderField("x-t", "1")));
                        s.getOutputStream().close();
                    });
                    resets.add(() -> {
                        s.stopSending(io.github.mahmoudimus.http3.Http3ErrorCode.H3_REQUEST_CANCELLED.code());
                        // (One that has ended has nothing left to reset.)
                        if (!over) s.reset(io.github.mahmoudimus.http3.Http3ErrorCode.H3_REQUEST_CANCELLED.code());
                    });
                }
            }
        }

        void end() throws Exception {
            over = true;
            for (AutoCloseable e : ends) e.close();
        }

        void charged(String what, long each) throws Exception {
            eventually(what, () -> ConnectionLimitsProbe.requests(proxy) == 10 * each);
        }

        @Override
        public void close() throws Exception {
            client.close();
            eventually("all is given back", () -> ConnectionLimitsProbe.requests(proxy) == 0 && ConnectionLimitsProbe.bytes(proxy) == 0);
        }
    }

    private Open open(String protocol, int... sizes) throws Exception {
        return open(protocol, false, sizes);
    }

    private Open open(String protocol, boolean whole, int... sizes) throws Exception {
        startPieces(b -> b.withHttp3(true).withSslContextSource(TLS), whole, sizes);
        Open open = new Open(protocol, null);
        eventually("all sent", () -> waiting.get() == 10);
        open.charged("each with a body", open.price + BODY);
        return open;
    }

    /** The end that comes after the head shows that there is no body: none is charged any more, whatever comes then. */
    @ParameterizedTest
    @CsvSource({"h2, ''", "h3, ''", "h2, reset", "h3, reset", "h2, cut", "h3, cut", "h2, answered", "h3, answered"})
    void aRequestThatEndsWithoutABodyIsChargedForNone(String protocol, String then) throws Exception {
        try (Open open = open(protocol, then.equals("answered"), 100)) {
            open.end();
            open.charged("each without a body", open.price);
            if (then.isEmpty()) return;
            if (then.equals("reset")) for (AutoCloseable r : open.resets) r.close();
            else leave.countDown();
            open.charged("nothing any more", 0);
        }
    }

    /** Trailers are charged as such, and are no body. */
    @ParameterizedTest
    @ValueSource(strings = {"h2", "h3"})
    void aRequestWithTrailersAloneIsChargedForNoBody(String protocol) throws Exception {
        try (Open open = open(protocol, 100)) {
            for (AutoCloseable e : open.endsWithTrailers) e.close();
            open.charged("each without a body", open.price + (3 + 1 + 32) * 3 / 2);
        }
    }

    /** One that is reset, or whose response is over, before its end has come gives all back, once. */
    @ParameterizedTest
    @CsvSource({"h2, reset", "h3, reset", "h2, cut", "h3, cut", "h2, answered", "h3, answered"})
    void aRequestThatIsOverBeforeItsEndIsChargedNothing(String protocol, String how) throws Exception {
        try (Open open = open(protocol, how.equals("answered"), 100)) {
            if (how.equals("reset")) for (AutoCloseable r : open.resets) r.close();
            else leave.countDown();
            open.charged("nothing any more", 0);
            try {
                open.end();
            } catch (IOException e) {
                // (Over here, too.)
            }
            Thread.sleep(100);
            assertEquals(0, ConnectionLimitsProbe.requests(proxy));
        }
    }

    /** An end that comes once much of the response has gone out leaves the charge: it is for that, too. */
    @ParameterizedTest
    @ValueSource(strings = {"h2", "h3"})
    void aLongResponseStaysChargedWhenTheRequestEnds(String protocol) throws Exception {
        try (Open open = open(protocol, 2000, 2000, 2000)) {
            for (InputStream i : open.in) assertEquals(5500, i.readNBytes(5500).length);
            open.end();
            for (int i = 0; i < 10; i++) {
                Thread.sleep(30);
                assertEquals(10 * (open.price + BODY), ConnectionLimitsProbe.requests(proxy));
            }
        }
    }

    /** A response that becomes a long one after that is charged as any. */
    @ParameterizedTest
    @ValueSource(strings = {"h2", "h3"})
    void aResponseThatIsLongOnlyAfterTheEndIsCharged(String protocol) throws Exception {
        later = 6000;
        try (Open open = open(protocol, 100)) {
            open.end();
            open.charged("each without a body", open.price);
            leave.countDown();
            open.charged("each with a long response", open.price + BODY);
        }
    }

    /** One that is refused for its head was charged for no body, so that its end gives none back. */
    @Test
    void theEndOfARefusedRequestGivesNothingBack() throws Exception {
        startPieces(false, 100);
        // (A client that lets no text out: the refusal waits.)
        try (H2StreamClient c = H2StreamClient.cleartext(proxy.getListenAddress(), "x", 0)) {
            String[] many = new String[400];
            for (int i = 0; i < many.length; i++) many[i] = i % 2 == 0 ? "x" + i : "";
            H2StreamClient.Stream s = c.open(c.request("GET", "/", many), false);
            assertEquals(431, s.status());
            assertEquals(12 * 1024, ConnectionLimitsProbe.requests(proxy));
            s.end();
            // (Answered once the end before it has been read.)
            assertEquals(200, c.open(c.request("GET", "/"), true).status());
            long next = price(c.request("GET", "/").stream().mapToLong(f -> f.name().length() + f.value().length() + 32).sum());
            assertEquals(12 * 1024 + next, ConnectionLimitsProbe.requests(proxy));
        }
    }

    /** One byte is a body, and what was taken for it stays. */
    @ParameterizedTest
    @ValueSource(strings = {"h2", "h3"})
    void aRequestWithABodyStaysCharged(String protocol) throws Exception {
        start(0);
        uploads(protocol, false, "x");
        eventually("passed on", () -> came.get() == REQUESTS);
        long before = ConnectionLimitsProbe.requests(proxy);
        assertTrue(before >= REQUESTS * (12 * 1024 + BODY), before + " bytes");
        for (AutoCloseable e : uploadEnds) e.close();
        eventually("all ended", () -> ended.get() == REQUESTS);
        assertEquals(before, ConnectionLimitsProbe.requests(proxy));
    }

    /** What a tunnel's client sends no more of is not its other direction. */
    @ParameterizedTest
    @ValueSource(strings = {"h2", "h3"})
    void aTunnelStaysChargedWhenItsClientHasNothingToSend(String protocol) throws Exception {
        TestSupport.RawServer server = closing(TestSupport.rawServer(s -> {
            waiting.incrementAndGet();
            leave.await();
        }));
        proxy = TestBootstrap.bootstrap().withPort(0).withHttp3(true).withSslContextSource(TLS).start();
        closing.add(proxy::abort);
        try (Open open = new Open(protocol, "127.0.0.1:" + server.port())) {
            eventually("connected", () -> waiting.get() == 10);
            open.charged("each with a body", open.price + BODY);
            open.end();
            for (int i = 0; i < 10; i++) {
                Thread.sleep(30);
                assertEquals(10 * (open.price + BODY), ConnectionLimitsProbe.requests(proxy));
            }
        }
    }

    /** With no room for a large buffer bodies pass all the same: a request that went on cannot be refused any more. */
    @ParameterizedTest
    @ValueSource(strings = {"h1", "h2", "h3"})
    void withoutRoomBodiesPass(String protocol) throws Exception {
        start(300 * 1024);
        // (The small window of an HTTP/2 connection, and the place, are all there is.)
        byte[] answer = switch (protocol) {
            case "h1" -> {
                Socket s = http1();
                Thread.ofVirtual().start(() -> {
                    try {
                        write(s.getOutputStream(), "POST /echo HTTP/1.1\r\nHost: x\r\nContent-Length: 1000000\r\n\r\n");
                        s.getOutputStream().write(body);
                    } catch (IOException e) {
                        // seen below
                    }
                });
                String head = readUntil(s.getInputStream(), "\r\n\r\n");
                assertTrue(head.startsWith("HTTP/1.1 200"), head);
                yield s.getInputStream().readNBytes(body.length);
            }
            case "h2" -> {
                H2StreamClient c = closing(H2StreamClient.tls(proxy.getListenAddress(), H3TestClients.trust(TLS), "localhost"));
                H2StreamClient.Stream s = c.open(c.request("POST", "/echo", "content-length", "1000000"), false);
                s.out().write(body);
                s.end();
                assertEquals(200, s.status());
                yield s.readAll();
            }
            default -> {
                H3TestClient c = closing(H3TestClient.connect(proxy.getListenAddress(), "localhost", TLS.getCertificate()));
                io.github.mahmoudimus.quic.QuicStream s = c.send(c.head("POST", "/echo", List.of(new HeaderField("content-length", "1000000"))), false);
                new io.github.mahmoudimus.http3.Http3FrameWriter(s.getOutputStream()).writeData(body, 0, body.length);
                s.getOutputStream().close();
                H3TestClient.Response r = c.readResponse(s);
                assertEquals(200, r.status());
                yield r.body();
            }
        };
        assertArrayEquals(body, answer);
        assertTrue(ConnectionLimitsProbe.bytes(proxy) <= 300 * 1024);
        eventually("nothing held", () -> RelayBuffersProbe.large(proxy) == 0);
    }
}

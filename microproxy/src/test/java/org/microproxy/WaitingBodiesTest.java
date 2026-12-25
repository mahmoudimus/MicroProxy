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
    private final AtomicInteger waiting = new AtomicInteger();
    /** The bytes of bodies that reached the server. */
    private final AtomicInteger came = new AtomicInteger();
    private final byte[] body = new byte[1_000_000];
    private HttpProxyServer proxy;

    @AfterEach
    void tearDown() throws Exception {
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
                for (int b; (b = in.read()) >= 0; ) if (b == 'x') came.incrementAndGet();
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
                for (int i = 0; i < REQUESTS; i++) out.add(c.open(c.request("POST", "/wait"), false).out());
            }
            default -> {
                H3TestClient c = closing(H3TestClient.connect(proxy.getListenAddress(), "localhost", TLS.getCertificate()));
                for (int i = 0; i < REQUESTS; i++) out.add(new H3TestClients.Upload(c, "/wait"));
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
        TestSupport.RawServer server = closing(TestSupport.rawServer(s -> {
            readUntil(s.getInputStream(), "\r\n\r\n");
            s.setTcpNoDelay(true);
            write(s.getOutputStream(), "HTTP/1.1 200 OK\r\nContent-Length: 9000000\r\n\r\n");
            for (int n : sizes) {
                s.getOutputStream().write(new byte[n]);
                try {
                    Thread.sleep(5);
                } catch (InterruptedException e) {
                    return;
                }
            }
            waiting.incrementAndGet();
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
        long few = chargedForTenOverHttp3(100);
        long many = chargedForTenOverHttp3(2000, 2000, 2000);
        assertTrue(many - few >= 10 * 8 * 1024 - 32 * 1024, few + " and " + many + " bytes");
    }

    private long chargedForTenOverHttp3(int... sizes) throws Exception {
        waiting.set(0);
        startPieces(b -> b.withHttp3(true).withSslContextSource(TLS), sizes);
        try (H3TestClient c = H3TestClient.connect(proxy.getListenAddress(), "localhost", TLS.getCertificate())) {
            for (int i = 0; i < 10; i++) {
                // (Its head ends the request: with an end that comes later it is charged for a body already.)
                Thread.ofVirtual().start(() -> {
                    try {
                        c.get("/");
                    } catch (IOException e) {
                        // the end of the test
                    }
                });
            }
            eventually("all sent", () -> waiting.get() == 10);
            Thread.sleep(200); // (Passed on, too.)
            return ConnectionLimitsProbe.bytes(proxy);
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

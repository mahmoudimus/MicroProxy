package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.microproxy.TestSupport.eventually;

import com.sun.net.httpserver.HttpServer;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Consumer;
import java.util.zip.GZIPOutputStream;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.microproxy.cache.HttpCache;
import org.microproxy.extras.ModifyBody;
import org.microproxy.http.HttpObject;
import org.microproxy.http.HttpRequest;
import org.microproxy.http.HttpResponse;
import org.microproxy.impl.HeldBytesProbe;
import org.microproxy.tls.SelfSignedSslContextSource;

/** The bodies a proxy holds whole stay within one budget, whoever sends them, and what does not fit is refused. */
@Timeout(value = 60, unit = TimeUnit.SECONDS)
class HeldBodiesTest {

    private static final int BUDGET = 1 << 20;

    private final List<AutoCloseable> closeables = new ArrayList<>();
    private final AtomicInteger requests = new AtomicInteger();
    private HttpServer origin;
    private HttpProxyServer proxy;
    private byte[] answer = "a small answer".getBytes();
    private String coding;
    /** The server answers a request, or ends its answer ({@link #inTwo}), once it is down. */
    private CountDownLatch goOn = new CountDownLatch(0);
    private boolean inTwo;
    private String vary;

    @AfterEach
    void tearDown() throws Exception {
        goOn.countDown();
        for (AutoCloseable c : closeables) c.close();
        if (proxy != null) proxy.abort();
        if (origin != null) origin.stop(0);
    }

    private String start(HttpFiltersSource filters, Consumer<HttpProxyServerBootstrap> custom) {
        origin = TestSupport.origin(exchange -> {
            requests.incrementAndGet();
            exchange.getRequestBody().readAllBytes();
            exchange.getResponseHeaders().set("Content-Type", "text/plain");
            exchange.getResponseHeaders().set("Cache-Control", "max-age=600");
            if (vary != null) exchange.getResponseHeaders().set("Vary", vary);
            if (coding != null) exchange.getResponseHeaders().set("Content-Encoding", coding);
            exchange.sendResponseHeaders(200, answer.length);
            int half = inTwo ? answer.length / 2 : 0;
            exchange.getResponseBody().write(answer, 0, half);
            exchange.getResponseBody().flush();
            try {
                goOn.await();
            } catch (InterruptedException e) {
                throw new IOException(e);
            }
            exchange.getResponseBody().write(answer, half, answer.length - half);
            exchange.close();
        });
        HttpProxyServerBootstrap b = TestBootstrap.bootstrap().withPort(0).withName("held").withMetrics(true)
                .withHttp2Cleartext(true).withMaxHeldBodyBytes(BUDGET).withFiltersSource(filters);
        custom.accept(b);
        proxy = b.start();
        return "127.0.0.1:" + origin.getAddress().getPort();
    }

    /** Holds every request's body, of 8 MB at most. */
    private static final HttpFiltersSource REQUESTS = (request, flow) -> new HttpFiltersAdapter(request, flow) {
        @Override
        public int requestBufferSizeInBytes(HttpRequest head) {
            return 8 << 20;
        }
    };

    private Socket open() throws IOException {
        Socket s = RawProxyClient.open(proxy.getListenAddress());
        closeables.add(s);
        return s;
    }

    private static byte[] gzip(byte[] body) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        try (GZIPOutputStream z = new GZIPOutputStream(out)) {
            z.write(body);
        }
        return out.toByteArray();
    }

    private void allGivenBack() {
        eventually("all is given back", () -> HeldBytesProbe.held(proxy) == 0);
    }

    private static String post(String target, int length) {
        return "POST http://" + target + "/ HTTP/1.1\r\nHost: " + target + "\r\nContent-Length: " + length + "\r\n\r\n";
    }

    private long overflow() {
        return MetricsAssertions.value(proxy.getStats(), "http.held.held_body_overflow");
    }

    @Test
    void aRequestBodyWithoutRoomIsRefused() throws Exception {
        String target = start(REQUESTS, b -> { });
        assertEquals(200, RawProxyClient.exchange(open(), post(target, 100_000) + "b".repeat(100_000)).status());
        Socket s = open();
        TestSupport.write(s.getOutputStream(), post(target, 600_000) + "b".repeat(540_000));
        assertEquals(413, RawProxyClient.read(s.getInputStream(), false).status(), "refused as it came, not at its end");
        assertEquals(1, overflow());
        assertEquals(1, requests.get());
        allGivenBack();
        assertEquals(200, RawProxyClient.exchange(open(), post(target, 100_000) + "b".repeat(100_000)).status());
    }

    /** Bodies that come slowly hold what has come, and take no room from a small one of somebody else's. */
    @Test
    void manyUnfinishedBodiesStayWithinTheBudget() throws Exception {
        String target = start(REQUESTS, b -> { });
        List<Socket> slow = new ArrayList<>();
        for (int i = 0; i < 10; i++) {
            Socket s = open();
            slow.add(s);
            TestSupport.write(s.getOutputStream(), post(target, 200_000) + "b".repeat(100_000));
        }
        eventually("some are refused", () -> overflow() > 0);
        // (And 16 KB for each connection.)
        assertTrue(HeldBytesProbe.held(proxy) <= BUDGET + 10 * (16 << 10));
        for (Socket s : slow) s.close();
        allGivenBack();
    }

    @Test
    void aRequestBodyWithoutRoomIsRefusedOverHttp2() throws Exception {
        String target = start(REQUESTS, b -> { });
        try (H2StreamClient client = H2StreamClient.cleartext(proxy.getListenAddress(), target)) {
            H2StreamClient.Stream s = client.open(client.request("POST", "/"), false);
            try {
                s.out().write(new byte[600_000]);
            } catch (IOException e) {
                // refused meanwhile
            }
            assertEquals(413, s.status());
            assertEquals(200, client.open(client.request("GET", "/"), true).status());
        }
        allGivenBack();
    }

    @Test
    void aRequestBodyWithoutRoomIsRefusedOverHttp3() throws Exception {
        SelfSignedSslContextSource tls = new SelfSignedSslContextSource();
        origin = TestSupport.origin(TestSupport.echo());
        proxy = TestBootstrap.bootstrap().withPort(0).withMetrics(true).withName("held").withFiltersSource(REQUESTS)
                .withMaxHeldBodyBytes(BUDGET).withSslContextSource(tls).withHttp3(true)
                .withReverseProxy("http://127.0.0.1:" + origin.getAddress().getPort()).start();
        InetSocketAddress address = new InetSocketAddress(TestSupport.LOOPBACK, proxy.getListenAddress().getPort());
        try (H3TestClient client = H3TestClient.connect(address, "localhost", tls.getCertificate())) {
            assertEquals(413, client.post("/", new byte[600_000]).status());
            assertEquals(200, client.post("/", new byte[1000]).status());
        }
        allGivenBack();
    }

    /** A small answer that unpacks to a large one is refused where a rule would have edited it: it does not pass unedited. */
    @Test
    void aBombIsRefusedAndTheRuleHolds() throws Exception {
        String target = start(ModifyBody.builder().add("|small|tiny").build(), b -> { });
        String get = "GET http://" + target + "/ HTTP/1.1\r\nHost: " + target + "\r\n\r\n";
        assertEquals("a tiny answer", RawProxyClient.exchange(open(), get).body());
        coding = "gzip";
        answer = gzip(new byte[4 << 20]);
        assertEquals(502, RawProxyClient.exchange(open(), get).status());
        assertTrue(overflow() > 0);
        allGivenBack();
        answer = gzip("a small answer".getBytes());
        assertEquals(200, RawProxyClient.exchange(open(), get).status());
        allGivenBack();
    }

    /** What is held only to be kept in the cache is passed on instead. */
    @Test
    void anAnswerForTheCacheIsStreamedWithoutRoom() throws Exception {
        String target = start(HttpCache.builder().build(), b -> { });
        answer = "c".repeat(900_000).getBytes();
        String get = "GET http://" + target + "/ HTTP/1.1\r\nHost: " + target + "\r\n\r\n";
        for (int i = 1; i <= 2; i++) {
            RawProxyClient.Response r = RawProxyClient.exchange(open(), get);
            assertEquals(200, r.status());
            assertEquals(900_000, r.body().length());
            assertEquals(i, requests.get(), "not cached");
        }
        allGivenBack();
        answer = "a small answer".getBytes();
        String other = get.replace("/ HTTP", "/small HTTP");
        for (int i = 0; i < 2; i++) assertEquals(200, RawProxyClient.exchange(open(), other).status());
        assertEquals(3, requests.get(), "cached");
    }

    /** A body that would be kept for a retry goes on without that. */
    @Test
    void aBodyKeptForRetriesIsStreamedWithoutRoom() throws Exception {
        String target = start(new HttpFiltersSourceAdapter(), b -> b.withRetryPolicy(RetryPolicy.builder()
                .retryOn(java.util.Set.of(RetryPolicy.RetryOn.RESET)).maxReplayBytes(8 << 20).build()));
        String put = post(target, 700_000).replace("POST", "PUT");
        assertEquals(200, RawProxyClient.exchange(open(), put + "b".repeat(700_000)).status());
        assertEquals(1, overflow());
        allGivenBack();
    }

    /** What was read ahead of a body that goes on after all is given back as it goes, not when the exchange ends. */
    @Test
    void whatWasReadAheadIsGivenBackAsItGoesOut() throws Exception {
        String target = start(HttpCache.builder().build(), b -> b.withRetryPolicy(RetryPolicy.builder()
                .retryOn(java.util.Set.of(RetryPolicy.RetryOn.RESET)).maxReplayBytes(8 << 20).build()));
        goOn = new CountDownLatch(1);
        Socket put = open();
        TestSupport.write(put.getOutputStream(), post(target, 700_000).replace("POST", "PUT") + "b".repeat(700_000));
        eventually("the request has gone out", () -> requests.get() == 1 && overflow() == 1);
        allGivenBack();
        goOn.countDown();
        assertEquals(200, RawProxyClient.read(put.getInputStream(), false).status());
        goOn = new CountDownLatch(1);
        inTwo = true;
        answer = "c".repeat(1_400_000).getBytes();
        Socket get = open();
        TestSupport.write(get.getOutputStream(), "GET http://" + target + "/ HTTP/1.1\r\nHost: " + target + "\r\n\r\n");
        eventually("the answer has begun", () -> overflow() == 2);
        get.getInputStream().readNBytes(600_000);
        allGivenBack();
        goOn.countDown();
    }

    /** A copy for a mirror outlives its exchange, and holds what it holds until it is gone itself. */
    @Test
    void aMirroredCopyHasAShareOfItsOwn() throws Exception {
        // (It takes the connections, and reads nothing. Its buffer is small from the start: one that has grown by the time a
        // connection is accepted takes megabytes.)
        java.net.ServerSocket mirror = new java.net.ServerSocket();
        closeables.add(mirror);
        mirror.setReceiveBufferSize(4096);
        mirror.bind(new InetSocketAddress(TestSupport.LOOPBACK, 0));
        List<Socket> copies = new java.util.concurrent.CopyOnWriteArrayList<>();
        closeables.add(() -> {
            for (Socket s : copies) s.close();
        });
        Thread.ofVirtual().start(() -> {
            try {
                while (true) copies.add(mirror.accept());
            } catch (IOException e) {
                // the test's end
            }
        });
        // (One copy fits. Two do not, though the proxy's side of each connection takes up to 4 MB, as Linux has it.)
        int most = 12 << 20;
        String target = start(new HttpFiltersSourceAdapter(), b -> b.withMaxHeldBodyBytes(most)
                .withRequestMirror(org.microproxy.extras.RequestMirror.builder().target("http://127.0.0.1:" + mirror.getLocalPort())
                        .bufferBytes(64 << 20).timeout(java.time.Duration.ofSeconds(50)).build()));
        String post = post(target, 12_000_000) + "b".repeat(12_000_000);
        assertEquals(200, RawProxyClient.exchange(open(), post).status());
        assertTrue(HeldBytesProbe.held(proxy) > 1 << 20, HeldBytesProbe.held(proxy) + " held for the copy");
        assertEquals(200, RawProxyClient.exchange(open(), post).status(), "without room there is no copy");
        assertTrue(overflow() > 0);
        assertTrue(HeldBytesProbe.held(proxy) <= most);
        mirror.close();
        for (Socket s : copies) s.close();
        allGivenBack();
    }

    /** What a request's decoder holds counts on whichever thread it runs, and is given back at the body's end. */
    @Test
    void aRequestsDecoderIsCounted() throws Exception {
        String target = start(new HttpFiltersSourceAdapter(),
                b -> b.withMaxHeldBodyBytes(20_000).withRequestDecompression(RequestDecompression.create()));
        byte[] random = new byte[200_000];
        new java.util.Random(1).nextBytes(random);
        byte[] body = gzip(random);
        String head = post(target, body.length).replace("\r\n\r\n", "\r\nContent-Encoding: gzip\r\n\r\n");
        goOn = new CountDownLatch(1);
        Socket first = open();
        TestSupport.write(first.getOutputStream(), head);
        first.getOutputStream().write(body, 0, 100_000);
        eventually("the decoder's window", () -> HeldBytesProbe.held(proxy) == 32 << 10);
        Socket second = open();
        TestSupport.write(second.getOutputStream(), head);
        second.getOutputStream().write(body, 0, 100_000);
        assertEquals(413, RawProxyClient.read(second.getInputStream(), false).status());
        first.getOutputStream().write(body, 100_000, body.length - 100_000);
        allGivenBack();
        assertEquals(1, goOn.getCount(), "with the exchange still under way");
        goOn.countDown();
        assertEquals(200, RawProxyClient.read(first.getInputStream(), false).status());
    }

    /** The cache's answers share the stored body, unless a filter asks for one that it may write into. */
    @Test
    void aFilterWithoutRoomForACachedAnswerGets502() throws Exception {
        java.util.concurrent.atomic.AtomicBoolean reads = new java.util.concurrent.atomic.AtomicBoolean();
        HttpFiltersSource reader = (request, flow) -> new HttpFiltersAdapter(request, flow) {
            @Override
            public HttpObject proxyToClientResponse(HttpObject o) {
                if (reads.get() && o instanceof org.microproxy.http.FullHttpResponse full) full.content()[0] = 'x';
                return o;
            }
        };
        String target = start(HttpFiltersChain.of(HttpCache.builder().build(), reader), b -> b.withMaxHeldBodyBytes(1_500_000));
        answer = "c".repeat(300_000).getBytes();
        String get = "GET http://" + target + "/ HTTP/1.1\r\nHost: " + target + "\r\n\r\n";
        for (int i = 0; i < 2; i++) assertEquals(200, RawProxyClient.exchange(open(), get).status());
        assertEquals(1, requests.get(), "cached");
        reads.set(true);
        assertTrue(RawProxyClient.exchange(open(), get).body().startsWith("xc"));
        reads.set(false);
        assertTrue(RawProxyClient.exchange(open(), get).body().startsWith("cc"), "the stored one is as it was");
        allGivenBack();
        reads.set(true);
        allGivenBack();
        try (var taken = HeldBytesProbe.take(proxy, 1_300_000)) {
            RawProxyClient.Response refused = RawProxyClient.exchange(open(), get);
            assertEquals(502, refused.status());
            assertEquals("", refused.body());
        }
        assertEquals(200, RawProxyClient.exchange(open(), get).status());
    }

    /** What a filter makes of a frame counts with its size, not with the size it had. */
    @Test
    void aMessageThatAFilterMakesLargerIsCounted() throws Exception {
        String unused = start((request, flow) -> new HttpFiltersAdapter(request, flow) {
            @Override
            public org.microproxy.http.WebSocketFrame filterWebSocketFrame(org.microproxy.http.WebSocketFrame f, boolean fromClient) {
                return f.isClose() || !fromClient ? f
                        : org.microproxy.http.WebSocketFrame.of(f.isFinal(), 0, f.opcode(), new byte[30_000]);
            }

            @Override
            public org.microproxy.http.WebSocketMessage filterWebSocketMessage(org.microproxy.http.WebSocketMessage m, boolean fromClient) {
                return m;
            }
        }, b -> { });
        try (WebSocketPeer.Server server = new WebSocketPeer.Server(null);
                WebSocketPeer client = WebSocketPeer.connect(proxy, server.port(), null)) {
            client.sendMessage(org.microproxy.http.WebSocketFrame.OPCODE_BINARY, new byte[30], false, 3);
            eventually("a message", () -> server.received.size() == 1);
            assertEquals(90_000, client.readMessage().payload().length, "sent back by the server");
            allGivenBack();
            try {
                client.sendMessage(org.microproxy.http.WebSocketFrame.OPCODE_BINARY, new byte[200], false, 20);
            } catch (IOException e) {
                // refused meanwhile
            }
            WebSocketPeer.Message end = client.readMessage();
            while (!end.isClose()) end = client.readMessage();
            assertEquals(1009, end.closeCode());
            assertEquals(1, overflow());
            assertEquals(1, server.received.stream().filter(m -> !m.isClose()).count(), "refused on its way to the server");
        }
        allGivenBack();
    }

    private enum Sees { FRAMES, MESSAGES, NOTHING_BUT_WATCHES }

    /** A frame's header may claim any length: only what has come is held, and counted. */
    @org.junit.jupiter.params.ParameterizedTest
    @org.junit.jupiter.params.provider.EnumSource
    void aFrameIsHeldAsItComes(Sees sees) throws Exception {
        start((request, flow) -> switch (sees) {
            case FRAMES -> new HttpFilters() {
                @Override
                public org.microproxy.http.WebSocketFrame filterWebSocketFrame(org.microproxy.http.WebSocketFrame f, boolean fromClient) {
                    return f;
                }
            };
            case MESSAGES -> new HttpFilters() {
                @Override
                public org.microproxy.http.WebSocketMessage filterWebSocketMessage(org.microproxy.http.WebSocketMessage m, boolean fromClient) {
                    return m;
                }
            };
            case NOTHING_BUT_WATCHES -> new HttpFilters() {
                @Override
                public void webSocketFrameReceived(org.microproxy.http.WebSocketFrame frame, boolean fromClient) {}
            };
        }, b -> { });
        int length = 900_000;
        int copies = sees == Sees.MESSAGES ? 2 : 1;
        byte[] header = java.nio.ByteBuffer.allocate(14).put((byte) 0x82).put((byte) 0xff).putLong(length).putInt(0).array();
        try (WebSocketPeer.Server server = new WebSocketPeer.Server(null)) {
            List<WebSocketPeer> many = new ArrayList<>();
            for (int i = 0; i < 10; i++) {
                WebSocketPeer client = WebSocketPeer.connect(proxy, server.port(), null);
                closeables.add(client);
                many.add(client);
                client.sendRaw(header);
            }
            eventually("their first pieces", () -> HeldBytesProbe.held(proxy) == 10L * copies * (16 << 10));
            for (WebSocketPeer client : many.subList(1, 10)) client.close();
            eventually("theirs is given back", () -> HeldBytesProbe.held(proxy) == copies * (16 << 10));
            assertEquals(0, overflow());
            WebSocketPeer client = many.getFirst();
            byte[] payload = new byte[length];
            new java.util.Random(1).nextBytes(payload);
            client.sendRaw(java.util.Arrays.copyOf(payload, 200_000));
            eventually("200,000 bytes", () -> HeldBytesProbe.held(proxy) == copies * (256 << 10));
            try {
                client.sendRaw(java.util.Arrays.copyOfRange(payload, 200_000, length));
            } catch (IOException e) {
                assertTrue(sees != Sees.NOTHING_BUT_WATCHES, "refused: " + e);
            }
            // (Once on its way to the server, and one that goes on perhaps on its way back too.)
            eventually("it is more than there is room for", () -> overflow() >= 1);
            if (sees == Sees.NOTHING_BUT_WATCHES) {
                eventually("nobody judges it: it goes on", () -> server.received.size() == 1);
                org.junit.jupiter.api.Assertions.assertArrayEquals(payload, server.received.getFirst().payload());
            } else {
                WebSocketPeer.Message end = client.readMessage();
                assertTrue(end.isClose());
                assertEquals(1009, end.closeCode());
                assertTrue(server.received.stream().allMatch(WebSocketPeer.Message::isClose));
            }
            client.close();
        }
        allGivenBack();
    }

    /** A cache on disk reads a body for each request: without room for it the server is asked. */
    @Test
    void aBodyReadFromTheCachesDiskIsCounted(@org.junit.jupiter.api.io.TempDir java.nio.file.Path dir) throws Exception {
        String target = start(HttpCache.builder().store(new org.microproxy.cache.DiskCacheStore(dir, 1 << 24)).build(),
                b -> b.withMaxHeldBodyBytes(1_500_000));
        answer = "c".repeat(300_000).getBytes();
        String get = "GET http://" + target + "/ HTTP/1.1\r\nHost: " + target + "\r\n\r\n";
        for (int i = 0; i < 2; i++) assertEquals(200, RawProxyClient.exchange(open(), get).status());
        assertEquals(1, requests.get(), "cached");
        allGivenBack();
        try (var taken = HeldBytesProbe.take(proxy, 1_300_000)) {
            RawProxyClient.Response r = RawProxyClient.exchange(open(), get);
            assertEquals(200, r.status());
            assertEquals(300_000, r.body().length());
            assertEquals(2, requests.get(), "no room to read it");
        }
        assertEquals(200, RawProxyClient.exchange(open(), get).status());
        assertEquals(2, requests.get(), "still cached");
    }

    private static HttpFiltersSource joining() {
        return (request, flow) -> new HttpFilters() {
            @Override
            public org.microproxy.http.WebSocketMessage filterWebSocketMessage(org.microproxy.http.WebSocketMessage m, boolean fromClient) {
                return m;
            }
        };
    }

    /** An inflated payload counts for each time it is there, however few bytes it came in. */
    @Test
    void anInflatedMessageIsCounted() throws Exception {
        start(joining(), b -> { });
        try (WebSocketPeer.Server server = new WebSocketPeer.Server("permessage-deflate");
                WebSocketPeer client = WebSocketPeer.connect(proxy, server.port(), "permessage-deflate")) {
            byte[] small = client.compress(new byte[100_000]);
            assertTrue(small.length < 1_000);
            client.send(org.microproxy.http.WebSocketFrame.of(false, 4, org.microproxy.http.WebSocketFrame.OPCODE_BINARY, small));
            eventually("three times, and the small one twice",
                    () -> HeldBytesProbe.held(proxy) == 3 * 100_000 + 2 * small.length + 32);
        }
        allGivenBack();
    }

    /** Many small fragments make a large message, and empty ones have a place in it too. */
    @org.junit.jupiter.params.ParameterizedTest
    @org.junit.jupiter.params.provider.CsvSource({"125, 1000, 282", "0, 5000, 32"})
    void smallFragmentsAreCounted(int length, int fragments, int each) throws Exception {
        start(joining(), b -> { });
        try (WebSocketPeer.Server server = new WebSocketPeer.Server(null);
                WebSocketPeer client = WebSocketPeer.connect(proxy, server.port(), null)) {
            for (int i = 0; i < fragments; i++) {
                client.send(org.microproxy.http.WebSocketFrame.of(false, 0, i == 0 ? org.microproxy.http.WebSocketFrame.OPCODE_BINARY
                        : org.microproxy.http.WebSocketFrame.OPCODE_CONTINUATION, new byte[length]));
            }
            eventually("all of them", () -> HeldBytesProbe.held(proxy) == (long) fragments * each);
        }
        allGivenBack();
    }

    /** Full because of others, the budget is no reason to show a frame of usual size without its payload. */
    @org.junit.jupiter.params.ParameterizedTest
    @org.junit.jupiter.params.provider.ValueSource(booleans = {false, true})
    void aJudgedFrameWithoutRoomEndsTheConnection(boolean allow) throws Exception {
        List<Boolean> truncated = new java.util.concurrent.CopyOnWriteArrayList<>();
        start((request, flow) -> new HttpFilters() {
            @Override
            public org.microproxy.http.WebSocketFrame filterWebSocketFrame(org.microproxy.http.WebSocketFrame f, boolean fromClient) {
                if (f.isBinary() && fromClient) truncated.add(f.isTruncated());
                return f;
            }

            @Override
            public boolean takesTruncatedWebSocketFrames() {
                return true;
            }
        }, b -> b.withHookFailureModeAllow(allow));
        try (WebSocketPeer.Server server = new WebSocketPeer.Server(null);
                WebSocketPeer client = WebSocketPeer.connect(proxy, server.port(), null);
                var taken = HeldBytesProbe.take(proxy, BUDGET)) {
            client.send(org.microproxy.http.WebSocketFrame.of(true, 0, org.microproxy.http.WebSocketFrame.OPCODE_BINARY, new byte[5_000]));
            // (Its echo may come while it is still held.)
            eventually("a small one always fits", () -> truncated.equals(List.of(false)));
            client.readMessage();
            client.send(org.microproxy.http.WebSocketFrame.of(true, 0, org.microproxy.http.WebSocketFrame.OPCODE_BINARY, new byte[100_000]));
            WebSocketPeer.Message answer = client.readMessage();
            assertEquals(allow ? 0 : 1009, answer.isClose() ? answer.closeCode() : 0);
            assertEquals(allow ? List.of(false, true) : List.of(false), truncated);
        }
        allGivenBack();
    }

    /** However full the budget is, a small body passes: each connection has 16 KB. */
    @Test
    void smallBodiesPassWhateverOthersHold() throws Exception {
        String target = start(REQUESTS, b -> { });
        allGivenBack();
        try (var taken = HeldBytesProbe.take(proxy, BUDGET)) {
            assertEquals(200, RawProxyClient.exchange(open(), post(target, 8_000) + "b".repeat(8_000)).status());
            assertEquals(413, RawProxyClient.exchange(open(), post(target, 9_000) + "b".repeat(9_000)).status());
            // All the streams of a connection have them together.
            try (H2StreamClient client = H2StreamClient.cleartext(proxy.getListenAddress(), target)) {
                H2StreamClient.Stream first = client.open(client.request("POST", "/"), false);
                first.out().write(new byte[8_000]);
                eventually("its bytes", () -> HeldBytesProbe.held(proxy) == BUDGET + 2 * 8_000);
                H2StreamClient.Stream second = client.open(client.request("POST", "/"), false);
                second.out().write(new byte[8_000]);
                assertEquals(413, second.status());
                first.end();
                assertEquals(200, first.status());
            }
        }
        allGivenBack();
    }

    /** Without a budget nothing is refused or counted. */
    @Test
    void aBudgetThatIsOffRefusesNothing(@org.junit.jupiter.api.io.TempDir java.nio.file.Path dir) throws Exception {
        String target = start(HttpFiltersChain.of(joining(), HttpCache.builder()
                .store(new org.microproxy.cache.DiskCacheStore(dir, 1 << 24)).build()), b -> b.withMaxHeldBodyBytes(0));
        answer = "c".repeat(2_000_000).getBytes();
        String get = "GET http://" + target + "/ HTTP/1.1\r\nHost: " + target + "\r\n\r\n";
        for (int i = 0; i < 2; i++) assertEquals(200, RawProxyClient.exchange(open(), get).status());
        assertEquals(1, requests.get(), "cached");
        try (WebSocketPeer.Server server = new WebSocketPeer.Server(null);
                WebSocketPeer client = WebSocketPeer.connect(proxy, server.port(), null)) {
            client.sendMessage(org.microproxy.http.WebSocketFrame.OPCODE_BINARY, new byte[3_000_000], false, 3);
            assertEquals(3_000_000, client.readMessage().payload().length);
            assertEquals(0, HeldBytesProbe.held(proxy));
        }
        assertEquals(0, overflow());
    }

    /** Of a page's variants on disk only the one that is sent is read. */
    @Test
    void onlyTheVariantThatIsSentIsRead(@org.junit.jupiter.api.io.TempDir java.nio.file.Path dir) throws Exception {
        var cache = new org.microproxy.cache.DiskCacheStore(dir, 1 << 24);
        String target = start(HttpCache.builder().store(cache).build(), b -> b.withMaxHeldBodyBytes(1_500_000));
        vary = "Accept";
        answer = "c".repeat(300_000).getBytes();
        String get = "GET http://" + target + "/ HTTP/1.1\r\nHost: " + target + "\r\nAccept: text/";
        for (String accept : List.of("a", "b", "c")) {
            assertEquals(200, RawProxyClient.exchange(open(), get + accept + "\r\n\r\n").status());
        }
        assertEquals(3, cache.count());
        allGivenBack();
        try (var taken = HeldBytesProbe.take(proxy, 1_100_000)) {
            for (String accept : List.of("a", "b", "c")) {
                assertEquals(200, RawProxyClient.exchange(open(), get + accept + "\r\n\r\n").status());
                eventually("it is given back", () -> HeldBytesProbe.held(proxy) == 1_100_000);
            }
            assertEquals(3, requests.get(), "there is room for one, not for three");
        }
        // Without room to read it a page is asked for again, and takes the place of the one there was.
        allGivenBack();
        try (var taken = HeldBytesProbe.take(proxy, 1_300_000)) {
            assertEquals(200, RawProxyClient.exchange(open(), get + "b\r\n\r\n").status());
            assertEquals(4, requests.get());
        }
        answer = "d".repeat(1_000).getBytes();
        String reload = get + "b\r\nCache-Control: no-cache\r\n\r\n";
        assertEquals(1_000, RawProxyClient.exchange(open(), reload).body().length());
        assertEquals(1_000, RawProxyClient.exchange(open(), get + "b\r\n\r\n").body().length(), "the new one is kept");
        assertEquals(300_000, RawProxyClient.exchange(open(), get + "a\r\n\r\n").body().length(), "beside the others");
        assertEquals(3, cache.count());
        // One that did not fit at its request is replaced too: it was there, though nobody read it.
        answer = "e".repeat(2_000).getBytes();
        allGivenBack();
        try (var taken = HeldBytesProbe.take(proxy, 1_300_000)) {
            assertEquals(2_000, RawProxyClient.exchange(open(), get + "a\r\n\r\n").body().length());
        }
        assertEquals(2_000, RawProxyClient.exchange(open(), get + "a\r\n\r\n").body().length());
        assertEquals(6, requests.get());
    }

    /** An exchange gives back what it took when its client leaves in the middle. */
    @Test
    void aClientThatLeavesKeepsNothing() throws Exception {
        String target = start(REQUESTS, b -> { });
        Socket s = open();
        TestSupport.write(s.getOutputStream(), post(target, 200_000) + "b".repeat(50_000));
        eventually("held", () -> HeldBytesProbe.held(proxy) >= 2 * 50_000);
        s.close();
        allGivenBack();
    }

    @Test
    void aNegativeBudgetIsRefused() {
        assertThrows(IllegalArgumentException.class, () -> TestBootstrap.bootstrap().withMaxHeldBodyBytes(-1));
    }
}

package org.microproxy.extras;

import static java.nio.charset.StandardCharsets.ISO_8859_1;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.microproxy.TestSupport.client;
import static org.microproxy.TestSupport.eventually;

import com.sun.net.httpserver.HttpServer;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.SequenceInputStream;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest.BodyPublishers;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.SplittableRandom;
import java.util.TreeMap;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.microproxy.HttpFilters;
import org.microproxy.HttpFiltersBuilder.Body;
import org.microproxy.HttpProxyServer;
import org.microproxy.HttpProxyServerBootstrap;
import org.microproxy.MetricsAssertions;
import org.microproxy.MicroProxy;
import org.microproxy.SelectiveFilters;
import org.microproxy.TestSupport;
import org.microproxy.http.DefaultHttpRequest;
import org.microproxy.http.HttpMethod;
import org.microproxy.http.HttpVersion;
import org.microproxy.stats.StatsRegistry;

class RequestMirrorTest {

    private final List<AutoCloseable> closeables = new ArrayList<>();
    /** Lets stalled mirrors go at the end of a test. */
    private final CountDownLatch release = new CountDownLatch(1);
    /** The Host header the real origin got last. */
    private final AtomicReference<String> originHost = new AtomicReference<>();

    @AfterEach
    void tearDown() throws Exception {
        release.countDown();
        for (AutoCloseable c : closeables.reversed()) c.close();
    }

    // ---------------------------------------------------------------------------------------
    // Test peers
    // ---------------------------------------------------------------------------------------

    /** One request as a mirror received it. */
    record Received(String requestLine, Map<String, String> headers, byte[] body) {
        String header(String name) {
            return headers.get(name.toLowerCase(Locale.ROOT));
        }
    }

    @FunctionalInterface
    interface MirrorHandler {
        void handle(Socket socket) throws Exception;
    }

    /** A mirror listening on loopback; {@code receiveBuffer} > 0 makes its socket buffer small. */
    private ServerSocket mirror(int receiveBuffer, MirrorHandler handler) throws IOException {
        ServerSocket server = new ServerSocket();
        if (receiveBuffer > 0) server.setReceiveBufferSize(receiveBuffer);
        server.bind(new InetSocketAddress(TestSupport.LOOPBACK, 0), 50);
        closeables.add(server);
        Thread.ofVirtual().start(() -> {
            while (!server.isClosed()) {
                try {
                    Socket s = server.accept();
                    closeables.add(s);
                    Thread.ofVirtual().start(() -> {
                        try (s) {
                            handler.handle(s);
                        } catch (Exception ignored) {
                            // a test peer
                        }
                    });
                } catch (IOException e) {
                    return;
                }
            }
        });
        return server;
    }

    /** A mirror that records every request it gets and answers {@code 204}. */
    private ServerSocket recordingMirror(BlockingQueue<Received> received) throws IOException {
        return mirror(0, s -> {
            InputStream in = s.getInputStream();
            Received r = readRequest(in);
            received.add(r);
            s.getOutputStream().write("HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n".getBytes(ISO_8859_1));
            s.getOutputStream().flush();
        });
    }

    private static String target(ServerSocket mirror) {
        return "http://127.0.0.1:" + mirror.getLocalPort();
    }

    /** The real origin: reads the whole body and answers with its length. */
    private HttpServer origin() {
        HttpServer origin = TestSupport.origin(exchange -> {
            originHost.set(exchange.getRequestHeaders().getFirst("Host"));
            byte[] body = exchange.getRequestBody().readAllBytes();
            byte[] out = Integer.toString(body.length).getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(200, out.length);
            exchange.getResponseBody().write(out);
            exchange.close();
        });
        closeables.add(() -> origin.stop(0));
        return origin;
    }

    private HttpProxyServer start(HttpProxyServerBootstrap bootstrap) {
        HttpProxyServer proxy = bootstrap.withPort(0).start();
        closeables.add(proxy::abort);
        return proxy;
    }

    private static Received readRequest(InputStream in) throws IOException {
        String requestLine = line(in);
        Map<String, String> headers = new TreeMap<>();
        for (String h = line(in); !h.isEmpty(); h = line(in)) {
            int colon = h.indexOf(':');
            headers.put(h.substring(0, colon).strip().toLowerCase(Locale.ROOT), h.substring(colon + 1).strip());
        }
        byte[] body;
        if ("chunked".equalsIgnoreCase(headers.get("transfer-encoding"))) {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            while (true) {
                int size = Integer.parseInt(line(in).strip(), 16);
                if (size == 0) break;
                out.write(in.readNBytes(size));
                line(in);
            }
            for (String t = line(in); !t.isEmpty(); t = line(in)) {
                int colon = t.indexOf(':');
                headers.put("trailer:" + t.substring(0, colon).strip().toLowerCase(Locale.ROOT),
                        t.substring(colon + 1).strip());
            }
            body = out.toByteArray();
        } else if (headers.containsKey("content-length")) {
            body = in.readNBytes(Integer.parseInt(headers.get("content-length")));
        } else {
            body = new byte[0];
        }
        return new Received(requestLine, headers, body);
    }

    private static String line(InputStream in) throws IOException {
        ByteArrayOutputStream b = new ByteArrayOutputStream();
        int c;
        while ((c = in.read()) >= 0 && c != '\n') b.write(c);
        if (c < 0) throw new IOException("closed");
        String s = b.toString(ISO_8859_1);
        return s.endsWith("\r") ? s.substring(0, s.length() - 1) : s;
    }

    private static byte[] bytes(int n, long seed) {
        byte[] b = new byte[n];
        new SplittableRandom(seed).nextBytes(b);
        return b;
    }

    private static HttpResponse<String> post(HttpClient client, String url, byte[] body, boolean streamed)
            throws Exception {
        java.net.http.HttpRequest.BodyPublisher publisher = streamed
                ? BodyPublishers.ofInputStream(() -> new ByteArrayInputStream(body))
                : BodyPublishers.ofByteArray(body);
        return client.send(java.net.http.HttpRequest.newBuilder(URI.create(url)).timeout(Duration.ofSeconds(20))
                .header("X-Test", "mirrored").POST(publisher).build(), HttpResponse.BodyHandlers.ofString());
    }

    private static DefaultHttpRequest request(HttpMethod method, String uri) {
        return new DefaultHttpRequest(HttpVersion.HTTP_1_1, method, uri);
    }

    // ---------------------------------------------------------------------------------------
    // What a copy is
    // ---------------------------------------------------------------------------------------

    @Test
    void theMirrorGetsTheRequestWithAShadowHostAndTheSameChunkedBody() throws Exception {
        BlockingQueue<Received> received = new LinkedBlockingQueue<>();
        ServerSocket mirrorServer = recordingMirror(received);
        HttpServer origin = origin();
        RequestMirror mirror = RequestMirror.builder().target(target(mirrorServer)).build();
        HttpProxyServer proxy = start(MicroProxy.bootstrap().withMetrics(true).withFiltersSource(mirror));

        byte[] body = bytes(1 << 20, 7);
        HttpResponse<String> response = post(client(proxy), TestSupport.url(origin, "/upload?x=1"), body, true);
        assertEquals(200, response.statusCode());
        assertEquals(Integer.toString(body.length), response.body(), "the real exchange is untouched");

        Received copy = received.poll(20, TimeUnit.SECONDS);
        assertNotNull(copy, "the mirror got a copy");
        assertEquals("POST /upload?x=1 HTTP/1.1", copy.requestLine());
        assertEquals(RequestMirror.shadowHost(originHost.get()), copy.header("Host"));
        assertTrue(copy.header("Host").endsWith("-shadow:" + origin.getAddress().getPort()), copy.header("Host"));
        assertEquals("mirrored", copy.header("X-Test"));
        assertEquals("chunked", copy.header("Transfer-Encoding"), "a body of unknown length stays chunked");
        assertNull(copy.header("Content-Length"));
        assertEquals("close", copy.header("Connection"));
        assertNull(copy.header("Proxy-Connection"));
        assertArrayEquals(body, copy.body(), "the whole 1 MiB body, unchanged");

        eventually("the copy to count as sent", () -> mirror.sent() == 1);
        assertEquals(0, mirror.dropped());
        assertEquals(0, mirror.failed());
        eventually("the copy's thread to end", () -> mirror.active() == 0);
        StatsRegistry stats = proxy.getStats();
        for (String name : List.of("mirror.sent", "mirror.dropped", "mirror.failed", "mirror.active")) {
            assertNotNull(stats.get(name), name + " is registered");
        }
        assertEquals(1, MetricsAssertions.value(stats, "mirror.sent"));
        assertEquals(0, MetricsAssertions.value(stats, "mirror.dropped"));
        assertEquals(0, MetricsAssertions.value(stats, "mirror.failed"));
        assertEquals(0, MetricsAssertions.value(stats, "mirror.active"));
    }

    @Test
    void aKnownContentLengthIsKeptAndABodilessRequestHasNoBody() throws Exception {
        BlockingQueue<Received> received = new LinkedBlockingQueue<>();
        ServerSocket mirrorServer = recordingMirror(received);
        HttpServer origin = origin();
        HttpProxyServer proxy = start(MicroProxy.bootstrap()
                .withFiltersSource(RequestMirror.builder().target(target(mirrorServer)).build()));
        HttpClient client = client(proxy);

        byte[] body = bytes(100_000, 3);
        assertEquals(200, post(client, TestSupport.url(origin, "/fixed"), body, false).statusCode());
        Received copy = received.poll(20, TimeUnit.SECONDS);
        assertNotNull(copy);
        assertEquals(Integer.toString(body.length), copy.header("Content-Length"));
        assertNull(copy.header("Transfer-Encoding"));
        assertArrayEquals(body, copy.body());

        assertEquals(200, TestSupport.get(client, TestSupport.url(origin, "/plain")).statusCode());
        Received get = received.poll(20, TimeUnit.SECONDS);
        assertNotNull(get);
        assertEquals("GET /plain HTTP/1.1", get.requestLine());
        assertNull(get.header("Content-Length"));
        assertNull(get.header("Transfer-Encoding"));
        assertEquals(0, get.body().length);
    }

    @Test
    void hostSuffixGoesBeforeAnyPortAsInEnvoy() {
        assertEquals("x-shadow", RequestMirror.shadowHost("x"));
        assertEquals("api.example.com-shadow:8443", RequestMirror.shadowHost("api.example.com:8443"));
        assertEquals("[::1]-shadow:80", RequestMirror.shadowHost("[::1]:80"));
        assertEquals("[::1]-shadow", RequestMirror.shadowHost("[::1]"));
    }

    @Test
    void hostSuffixFalseKeepsTheHost() throws Exception {
        BlockingQueue<Received> received = new LinkedBlockingQueue<>();
        ServerSocket mirrorServer = recordingMirror(received);
        HttpServer origin = origin();
        HttpProxyServer proxy = start(MicroProxy.bootstrap().withFiltersSource(
                RequestMirror.builder().target(target(mirrorServer)).hostSuffix(false).build()));
        assertEquals(200, TestSupport.get(client(proxy), TestSupport.url(origin, "/a")).statusCode());
        Received copy = received.poll(20, TimeUnit.SECONDS);
        assertNotNull(copy);
        assertEquals(originHost.get(), copy.header("Host"));
    }

    @Test
    void bodiesAreCopiedAsTheyStream() throws Exception {
        CountDownLatch firstPieceAtMirror = new CountDownLatch(1);
        BlockingQueue<Received> received = new LinkedBlockingQueue<>();
        ServerSocket mirrorServer = mirror(0, s -> {
            InputStream in = s.getInputStream();
            ByteArrayOutputStream seen = new ByteArrayOutputStream();
            int c;
            while (!seen.toString(ISO_8859_1).contains("first-piece") && (c = in.read()) >= 0) seen.write(c);
            firstPieceAtMirror.countDown();
            received.add(readRequest(new SequenceInputStream(new ByteArrayInputStream(seen.toByteArray()), in)));
            s.getOutputStream().write("HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n".getBytes(ISO_8859_1));
        });
        HttpServer origin = origin();
        RequestMirror mirror = RequestMirror.builder().target(target(mirrorServer)).build();
        HttpProxyServer proxy = start(MicroProxy.bootstrap().withFiltersSource(mirror));

        try (Socket client = new Socket(TestSupport.LOOPBACK, proxy.getListenAddress().getPort())) {
            client.setSoTimeout(20_000);
            OutputStream out = client.getOutputStream();
            TestSupport.write(out, "POST " + TestSupport.url(origin, "/stream") + " HTTP/1.1\r\nHost: x\r\n"
                    + "Transfer-Encoding: chunked\r\nConnection: close\r\n\r\nb\r\nfirst-piece\r\n");
            assertTrue(firstPieceAtMirror.await(20, TimeUnit.SECONDS),
                    "the mirror got the first piece while the client was still sending");
            TestSupport.write(out, "6\r\n-more-\r\n0\r\n\r\n");
            String response = new String(client.getInputStream().readAllBytes(), ISO_8859_1);
            assertTrue(response.startsWith("HTTP/1.1 200"), response);
            assertTrue(response.endsWith("\r\n17"), "the origin got all 17 bytes: " + response);
        }
        Received copy = received.poll(20, TimeUnit.SECONDS);
        assertNotNull(copy);
        assertEquals("first-piece-more-", new String(copy.body(), ISO_8859_1));
        eventually("the copy to count as sent", () -> mirror.sent() == 1);
    }

    // ---------------------------------------------------------------------------------------
    // Which requests are copied
    // ---------------------------------------------------------------------------------------

    @Test
    void sharesOfZeroAndHundredPercentNeverAndAlwaysCopy() {
        RequestMirror never = RequestMirror.builder().target("127.0.0.1:9").percent(0)
                .random(new SplittableRandom(1)).build();
        RequestMirror always = RequestMirror.builder().target("127.0.0.1:9").percent(100)
                .random(new SplittableRandom(1)).build();
        for (int i = 0; i < 1000; i++) {
            assertNull(never.filterRequest(request(HttpMethod.GET, "/" + i), null));
            assertNotNull(always.filterRequest(request(HttpMethod.GET, "/" + i), null));
        }
    }

    @Test
    void aSeededGeneratorMakesTheSampleRepeatable() {
        int copied = 0;
        int expected = 0;
        SplittableRandom reference = new SplittableRandom(42);
        RequestMirror mirror = RequestMirror.builder().target("127.0.0.1:9").percent(30)
                .random(new SplittableRandom(42)).build();
        for (int i = 0; i < 1000; i++) {
            if (mirror.filterRequest(request(HttpMethod.GET, "/" + i), null) != null) copied++;
            if (reference.nextDouble() * 100 < 30) expected++;
        }
        assertEquals(expected, copied);
        assertTrue(copied > 250 && copied < 350, "about 30% of 1000: " + copied);
    }

    @Test
    void connectUpgradesAndRequestsTheConditionRefusesAreNotCopied() {
        RequestMirror mirror = RequestMirror.builder().target("127.0.0.1:9")
                .when((request, flow) -> !request.uri().startsWith("/private")).build();
        assertNull(mirror.filterRequest(request(HttpMethod.CONNECT, "example.com:443"), null));
        DefaultHttpRequest upgrade = request(HttpMethod.GET, "/ws");
        upgrade.headers().set("Upgrade", "websocket");
        assertNull(mirror.filterRequest(upgrade, null));
        assertNull(mirror.filterRequest(request(HttpMethod.GET, "/private/x"), null));
        assertNotNull(mirror.filterRequest(request(HttpMethod.GET, "/public"), null));

        RequestMirror throwing = RequestMirror.builder().target("127.0.0.1:9")
                .when((request, flow) -> {
                    throw new IllegalStateException("boom");
                }).build();
        assertNull(throwing.filterRequest(request(HttpMethod.GET, "/"), null), "a failing condition copies nothing");
    }

    @Test
    void copiedRequestsReadOnlyRequestBodiesAndOthersKeepTheFastPath() {
        RequestMirror mirror = RequestMirror.builder().target("127.0.0.1:9").percent(0).build();
        assertNull(mirror.filterRequest(request(HttpMethod.POST, "/"), null),
                "no filters at all for a request that is not copied: its body is relayed raw");
        HttpFilters filters = RequestMirror.builder().target("127.0.0.1:9").build()
                .filterRequest(request(HttpMethod.POST, "/"), null);
        SelectiveFilters selective = assertInstanceOf(SelectiveFilters.class, filters);
        assertTrue(selective.sees(Body.REQUEST));
        assertFalse(selective.sees(Body.RESPONSE));
        assertFalse(selective.sees(Body.WEBSOCKET_FRAMES));
        assertFalse(selective.sees(Body.WEBSOCKET_MESSAGES));
        assertFalse(selective.sees(Body.OBSERVED_WEBSOCKET_FRAMES));
    }

    // ---------------------------------------------------------------------------------------
    // A mirror never slows or breaks the real exchange
    // ---------------------------------------------------------------------------------------

    @Test
    void aMirrorThatNeverReadsDoesNotSlowTheClientAndItsCopyIsDropped() throws Exception {
        CountDownLatch stalled = new CountDownLatch(1);
        ServerSocket mirrorServer = mirror(4096, s -> {
            stalled.countDown();
            // Reads nothing for up to 30 seconds (until the test ends).
            release.await(30, TimeUnit.SECONDS);
        });
        HttpServer origin = origin();
        RequestMirror mirror = RequestMirror.builder().target(target(mirrorServer)).bufferBytes(64 * 1024).build();
        HttpProxyServer proxy = start(MicroProxy.bootstrap().withFiltersSource(mirror));

        byte[] body = bytes(16 << 20, 11);
        long started = System.nanoTime();
        HttpResponse<String> response = post(client(proxy), TestSupport.url(origin, "/big"), body, false);
        long millis = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started);
        assertEquals(200, response.statusCode());
        assertEquals(Integer.toString(body.length), response.body());
        assertTrue(stalled.await(20, TimeUnit.SECONDS), "the mirror accepted the copy's connection");
        assertEquals(1, release.getCount(), "the mirror was still stalled when the real response came");
        assertTrue(millis < 10_000, "the real exchange took " + millis + " ms");
        eventually("the copy to be dropped", () -> mirror.dropped() == 1);
        eventually("the copy's thread to end", () -> mirror.active() == 0);
        assertEquals(0, mirror.sent());
        assertEquals(0, mirror.failed());
    }

    @Test
    void aMirrorThatIsDownChangesNothingForTheClient() throws Exception {
        HttpServer origin = origin();
        try (Socket refusing = TestSupport.refusingPort()) {
            RequestMirror mirror = RequestMirror.builder()
                    .target("http://127.0.0.1:" + refusing.getLocalPort()).build();
            HttpProxyServer proxy = start(MicroProxy.bootstrap().withMetrics(true).withFiltersSource(mirror));
            byte[] body = bytes(10_000, 5);
            HttpResponse<String> response = post(client(proxy), TestSupport.url(origin, "/x"), body, false);
            assertEquals(200, response.statusCode());
            assertEquals("10000", response.body());
            eventually("the copy to fail", () -> mirror.failed() == 1);
            assertEquals(0, mirror.sent());
            assertEquals(0, mirror.dropped());
            assertEquals(1, MetricsAssertions.value(proxy.getStats(), "mirror.failed"));
        }
    }

    @Test
    void aMirrorThatDoesNotAnswerInTimeFails() throws Exception {
        BlockingQueue<Received> received = new LinkedBlockingQueue<>();
        ServerSocket mirrorServer = mirror(0, s -> {
            received.add(readRequest(s.getInputStream()));
            release.await(30, TimeUnit.SECONDS);
        });
        HttpServer origin = origin();
        RequestMirror mirror = RequestMirror.builder().target(target(mirrorServer))
                .timeout(Duration.ofMillis(300)).build();
        HttpProxyServer proxy = start(MicroProxy.bootstrap().withFiltersSource(mirror));
        assertEquals(200, TestSupport.get(client(proxy), TestSupport.url(origin, "/slow")).statusCode());
        assertNotNull(received.poll(20, TimeUnit.SECONDS), "the copy arrived in full");
        eventually("the copy to time out", () -> mirror.failed() == 1);
        eventually("the copy's thread to end", () -> mirror.active() == 0);
        assertEquals(0, mirror.sent());
    }

    @Test
    void aRequestTheClientAbandonsHasItsCopyDropped() throws Exception {
        CountDownLatch headAtMirror = new CountDownLatch(1);
        ServerSocket mirrorServer = mirror(0, s -> {
            InputStream in = s.getInputStream();
            for (String h = line(in); !h.isEmpty(); h = line(in)) {
                // the head
            }
            headAtMirror.countDown();
            in.readAllBytes();
        });
        HttpServer origin = origin();
        RequestMirror mirror = RequestMirror.builder().target(target(mirrorServer)).build();
        HttpProxyServer proxy = start(MicroProxy.bootstrap().withFiltersSource(mirror));
        try (Socket client = new Socket(TestSupport.LOOPBACK, proxy.getListenAddress().getPort())) {
            TestSupport.write(client.getOutputStream(), "POST " + TestSupport.url(origin, "/cut")
                    + " HTTP/1.1\r\nHost: x\r\nContent-Length: 1000\r\n\r\n0123456789");
            assertTrue(headAtMirror.await(20, TimeUnit.SECONDS));
        }
        eventually("the copy to be dropped", () -> mirror.dropped() == 1);
        eventually("the copy's thread to end", () -> mirror.active() == 0);
        assertEquals(0, mirror.sent());
    }

    @Test
    void copiesOverMaxInFlightAreDropped() throws Exception {
        BlockingQueue<Received> received = new LinkedBlockingQueue<>();
        ServerSocket mirrorServer = mirror(0, s -> {
            received.add(readRequest(s.getInputStream()));
            release.await(30, TimeUnit.SECONDS);
        });
        HttpServer origin = origin();
        RequestMirror mirror = RequestMirror.builder().target(target(mirrorServer)).maxInFlight(1).build();
        HttpProxyServer proxy = start(MicroProxy.bootstrap().withFiltersSource(mirror));
        HttpClient client = client(proxy);
        assertEquals(200, TestSupport.get(client, TestSupport.url(origin, "/1")).statusCode());
        assertNotNull(received.poll(20, TimeUnit.SECONDS));
        assertEquals(1, mirror.active());
        assertEquals(200, TestSupport.get(client, TestSupport.url(origin, "/2")).statusCode());
        assertEquals(1, mirror.dropped(), "the second copy found the first still in flight");
        assertNull(received.poll(200, TimeUnit.MILLISECONDS), "and was never sent");
    }

    // ---------------------------------------------------------------------------------------
    // Configuration
    // ---------------------------------------------------------------------------------------

    @Test
    void specsParseIntoATargetAndAShare() {
        RequestMirror full = RequestMirror.of("http://shadow.internal:8080");
        assertEquals("shadow.internal:8080", full.target());
        assertEquals(100, full.percent());
        RequestMirror some = RequestMirror.of(" 10.0.0.5:9000 , 12.5 ");
        assertEquals("10.0.0.5:9000", some.target());
        assertEquals(12.5, some.percent());
        assertEquals("[::1]:81", RequestMirror.of("[::1]:81,0").target());
        assertEquals("example.com:80", RequestMirror.of("http://example.com/").target());
        assertEquals("mirror", full.statsPrefix());
    }

    @Test
    void badSpecsAndSettingsAreRejected() {
        for (String bad : List.of("", ",50", "example.com", "https://example.com", "http://example.com/path",
                "http://u:p@example.com:80", "http://example.com:80?q", "h:1,abc", "h:1,-1", "h:1,101", "h:1,NaN")) {
            assertThrows(IllegalArgumentException.class, () -> RequestMirror.of(bad), bad);
        }
        RequestMirror.Builder b = RequestMirror.builder();
        assertThrows(IllegalStateException.class, b::build, "no target");
        assertThrows(IllegalArgumentException.class, () -> b.bufferBytes(0));
        assertThrows(IllegalArgumentException.class, () -> b.maxInFlight(0));
        assertThrows(IllegalArgumentException.class, () -> b.timeout(Duration.ZERO));
        assertThrows(IllegalArgumentException.class, () -> b.timeout(Duration.ofSeconds(-1)));
        assertThrows(NullPointerException.class, () -> b.when(null));
        assertThrows(NullPointerException.class, () -> b.random(null));
    }

    @Test
    void statsRegisterUnderThePrefixGiven() {
        StatsRegistry registry = StatsRegistry.create();
        RequestMirror.of("127.0.0.1:9").registerStats(registry, "mirror_2");
        for (String name : List.of("mirror_2.sent", "mirror_2.dropped", "mirror_2.failed", "mirror_2.active")) {
            assertNotNull(registry.get(name), name);
            assertEquals(0, MetricsAssertions.value(registry, name), name);
        }
    }
}

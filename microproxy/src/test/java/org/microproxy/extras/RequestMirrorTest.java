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
import java.util.Objects;
import java.util.SplittableRandom;
import java.util.TreeMap;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.microproxy.HttpFilters;
import org.microproxy.HttpFiltersBuilder.Body;
import org.microproxy.HttpFiltersChain;
import org.microproxy.HttpFiltersSource;
import org.microproxy.HttpProxyServer;
import org.microproxy.HttpProxyServerBootstrap;
import org.microproxy.MetricsAssertions;
import org.microproxy.MicroProxy;
import org.microproxy.SelectiveFilters;
import org.microproxy.TestBootstrap;
import org.microproxy.TestSupport;
import org.microproxy.cache.HttpCache;
import org.microproxy.cache.MemoryCacheStore;
import org.microproxy.http.DefaultFullHttpResponse;
import org.microproxy.http.DefaultHttpRequest;
import org.microproxy.http.DefaultLastHttpContent;
import org.microproxy.http.HttpMethod;
import org.microproxy.http.HttpResponseStatus;
import org.microproxy.http.HttpVersion;
import org.microproxy.impl.BootstrapView;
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

    /** A recording mirror that also counts the connections it accepts in {@code accepted}. */
    private ServerSocket countingMirror(BlockingQueue<Received> received, AtomicInteger accepted) throws IOException {
        return mirror(0, s -> {
            accepted.incrementAndGet();
            Received r = readRequest(s.getInputStream());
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
        HttpProxyServer proxy = start(TestBootstrap.bootstrap().withMetrics(true).withFiltersSource(mirror));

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
        HttpProxyServer proxy = start(TestBootstrap.bootstrap()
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
        HttpProxyServer proxy = start(TestBootstrap.bootstrap().withFiltersSource(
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
        HttpProxyServer proxy = start(TestBootstrap.bootstrap().withFiltersSource(mirror));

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

    @Test
    void trailersOfAChunkedBodyAreCopied() throws Exception {
        BlockingQueue<Received> received = new LinkedBlockingQueue<>();
        ServerSocket mirrorServer = recordingMirror(received);
        // A raw origin (the JDK's server does not take request trailers), which gets them too.
        BlockingQueue<Received> atOrigin = new LinkedBlockingQueue<>();
        ServerSocket origin = mirror(0, s -> {
            atOrigin.add(readRequest(s.getInputStream()));
            s.getOutputStream().write("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
                    .getBytes(ISO_8859_1));
            s.getOutputStream().flush();
        });
        RequestMirror mirror = RequestMirror.builder().target(target(mirrorServer)).build();
        HttpProxyServer proxy = start(TestBootstrap.bootstrap().withRequestMirror(mirror));
        try (Socket client = new Socket(TestSupport.LOOPBACK, proxy.getListenAddress().getPort())) {
            client.setSoTimeout(20_000);
            TestSupport.write(client.getOutputStream(), "POST " + target(origin) + "/trailers"
                    + " HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\nTrailer: X-Checksum\r\n"
                    + "Connection: close\r\n\r\n5\r\nhello\r\n0\r\nX-Checksum: abc123\r\n\r\n");
            String response = new String(client.getInputStream().readAllBytes(), ISO_8859_1);
            assertTrue(response.startsWith("HTTP/1.1 200"), response);
        }
        assertEquals("abc123", atOrigin.poll(20, TimeUnit.SECONDS).header("trailer:x-checksum"));
        Received copy = received.poll(20, TimeUnit.SECONDS);
        assertNotNull(copy);
        assertEquals("chunked", copy.header("Transfer-Encoding"));
        assertEquals("hello", new String(copy.body(), ISO_8859_1));
        assertEquals("abc123", copy.header("trailer:x-checksum"), "the trailer follows the last chunk");
        assertNull(copy.header("Trailer"), "Trailer is hop by hop");
    }

    /**
     * Headers the request's {@code Connection} names are hop by hop, as are {@code Keep-Alive},
     * {@code TE} and {@code Expect}: the copy has none of them, whatever the filters before the
     * mirror left in the request (here, driven without a proxy, all of them).
     */
    @Test
    void headersNamedInConnectionAndOtherHopByHopHeadersAreNotCopied() throws Exception {
        BlockingQueue<Received> received = new LinkedBlockingQueue<>();
        ServerSocket mirrorServer = recordingMirror(received);
        RequestMirror mirror = RequestMirror.builder().target(target(mirrorServer)).build();
        DefaultHttpRequest request = request(HttpMethod.GET, "/hop");
        request.headers().set("Host", "api.example.com");
        request.headers().set("Connection", "keep-alive, X-Hop-Secret");
        request.headers().set("X-Hop-Secret", "for the next hop only");
        request.headers().set("Keep-Alive", "timeout=5");
        request.headers().set("TE", "trailers");
        request.headers().set("Expect", "100-continue");
        request.headers().set("Proxy-Authorization", "Basic dTpw");
        request.headers().set("X-Kept", "end to end");
        HttpFilters filters = mirror.filterRequest(request, null);
        // The hooks a request goes through, in the proxy's order.
        filters.clientToProxyRequest(request);
        filters.proxyToServerRequest(request);
        filters.clientToProxyRequest(new DefaultLastHttpContent());
        filters.proxyToServerRequest(new DefaultLastHttpContent());
        filters.exchangeEnded(true);
        Received copy = received.poll(20, TimeUnit.SECONDS);
        assertNotNull(copy);
        assertEquals("GET /hop HTTP/1.1", copy.requestLine());
        assertEquals("api.example.com-shadow", copy.header("Host"));
        assertEquals("end to end", copy.header("X-Kept"));
        for (String hop : List.of("X-Hop-Secret", "Keep-Alive", "TE", "Expect", "Proxy-Authorization")) {
            assertNull(copy.header(hop), hop + " is not copied");
        }
        assertEquals("close", copy.header("Connection"), "the copy's own");
    }

    // ---------------------------------------------------------------------------------------
    // A copy does not depend on the real server
    // ---------------------------------------------------------------------------------------

    /** Envoy starts the shadow request on its own: a bodiless request is copied in full even when the server cannot be reached. */
    @Test
    void aBodilessRequestIsCopiedWhenTheServerCannotBeReached() throws Exception {
        BlockingQueue<Received> received = new LinkedBlockingQueue<>();
        ServerSocket mirrorServer = recordingMirror(received);
        try (Socket refusing = TestSupport.refusingPort()) {
            RequestMirror mirror = RequestMirror.builder().target(target(mirrorServer)).build();
            HttpProxyServer proxy = start(TestBootstrap.bootstrap().withRequestMirror(mirror));
            HttpResponse<String> response = TestSupport.get(client(proxy),
                    "http://127.0.0.1:" + refusing.getLocalPort() + "/unreachable");
            assertEquals(502, response.statusCode());
            Received copy = received.poll(20, TimeUnit.SECONDS);
            assertNotNull(copy, "the mirror got the request");
            assertEquals("GET /unreachable HTTP/1.1", copy.requestLine());
            eventually("the copy to count as sent", () -> mirror.sent() == 1);
            eventually("the copy's thread to end", () -> mirror.active() == 0);
            assertEquals(0, mirror.dropped());
            assertEquals(0, mirror.failed());
        }
    }

    /**
     * The proxy reads a request body only while it sends it to the server: when the server cannot
     * be reached, the copy's head still reaches the mirror at once, and the copy is dropped
     * without its body.
     */
    @Test
    void aBodyTheProxyNeverReadsLeavesTheCopyWithItsHeadAndDropsIt() throws Exception {
        BlockingQueue<String> heads = new LinkedBlockingQueue<>();
        ServerSocket mirrorServer = mirror(0, s -> {
            InputStream in = s.getInputStream();
            StringBuilder head = new StringBuilder();
            for (String h = line(in); !h.isEmpty(); h = line(in)) head.append(h).append('\n');
            heads.add(head.toString());
            in.readAllBytes();
        });
        try (Socket refusing = TestSupport.refusingPort()) {
            RequestMirror mirror = RequestMirror.builder().target(target(mirrorServer)).build();
            HttpProxyServer proxy = start(TestBootstrap.bootstrap().withRequestMirror(mirror));
            HttpResponse<String> response = post(client(proxy),
                    "http://127.0.0.1:" + refusing.getLocalPort() + "/upload", "hello".getBytes(ISO_8859_1), false);
            assertEquals(502, response.statusCode());
            String head = heads.poll(20, TimeUnit.SECONDS);
            assertNotNull(head, "the copy's head reached the mirror");
            assertTrue(head.startsWith("POST /upload HTTP/1.1\n"), head);
            assertTrue(head.contains("Content-Length: 5\n"), head);
            eventually("the copy to be dropped", () -> mirror.dropped() == 1);
            eventually("the copy's thread to end", () -> mirror.active() == 0);
            assertEquals(0, mirror.sent());
            assertEquals(0, mirror.failed());
        }
    }

    /** The exchange can be over before the copy has even connected: the head still goes. */
    @Test
    void theHeadOfACopyWhoseBodyWasNotReadGoesEvenWhenTheExchangeEndsFirst() throws Exception {
        BlockingQueue<String> heads = new LinkedBlockingQueue<>();
        ServerSocket mirrorServer = mirror(0, s -> {
            InputStream in = s.getInputStream();
            heads.add(line(in));
            in.readAllBytes();
        });
        CountDownLatch ended = new CountDownLatch(1);
        RequestMirror mirror = RequestMirror.builder().target(target(mirrorServer)).build();
        mirror.resolveTargetsWith((host, port) -> {
            try {
                assertTrue(ended.await(20, TimeUnit.SECONDS));
            } catch (InterruptedException e) {
                throw new IOException(e);
            }
            return new InetSocketAddress(host, port);
        });
        DefaultHttpRequest request = new DefaultHttpRequest(HttpVersion.HTTP_1_1, HttpMethod.POST, "/early");
        request.headers().set("Host", "api.example.com");
        request.headers().set("Content-Length", "5");
        HttpFilters filters = mirror.filterRequest(request, null);
        filters.proxyToServerRequest(request);
        filters.exchangeEnded(true);
        ended.countDown();
        assertEquals("POST /early HTTP/1.1", heads.poll(20, TimeUnit.SECONDS));
        eventually("the copy's thread to end", () -> mirror.active() == 0);
        assertEquals(1, mirror.dropped());
        assertEquals(0, mirror.failed());
    }

    /** A resolver that throws as it is asked for a request: the copy fails, its place is given back, the request goes on. */
    @Test
    void aResolverThatThrowsForARequestCostsNothingButTheCopy() {
        AtomicInteger asked = new AtomicInteger();
        RequestMirror mirror = RequestMirror.builder().target("http://127.0.0.1:9").maxInFlight(1).build()
                .resolvingWith(new RequestMirror.TargetResolver() {
                    @Override
                    public InetSocketAddress resolve(String host, int port) throws IOException {
                        // (Failing here would look as a copy that failed as it is to.)
                        asked.incrementAndGet();
                        throw new IOException("not to be asked");
                    }

                    @Override
                    public RequestMirror.TargetResolver forThisRequest() {
                        throw new IllegalStateException("boom");
                    }
                });
        for (int i = 1; i <= 3; i++) {
            DefaultHttpRequest request = new DefaultHttpRequest(HttpVersion.HTTP_1_1, HttpMethod.GET, "/");
            request.headers().set("Host", "api.example.com");
            HttpFilters filters = mirror.filterRequest(request, null);
            assertNull(filters.proxyToServerRequest(request));
            filters.exchangeEnded(true);
            assertEquals(0, mirror.active());
            assertEquals(i, mirror.failed());
        }
        assertEquals(0, asked.get(), "asked for an address");
    }

    /** As in Envoy, whose cache filter runs before the router: a cache hit is not copied, and opens no connection to the mirror. */
    @Test
    void aCacheHitIsNotCopied() throws Exception {
        BlockingQueue<Received> received = new LinkedBlockingQueue<>();
        AtomicInteger accepted = new AtomicInteger();
        ServerSocket mirrorServer = countingMirror(received, accepted);
        HttpServer origin = TestSupport.origin(exchange -> {
            byte[] out = "cached".getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().set("Cache-Control", "max-age=600");
            exchange.sendResponseHeaders(200, out.length);
            exchange.getResponseBody().write(out);
            exchange.close();
        });
        closeables.add(() -> origin.stop(0));
        RequestMirror mirror = RequestMirror.builder().target(target(mirrorServer)).build();
        HttpProxyServer proxy = start(TestBootstrap.bootstrap().withRequestMirror(mirror)
                .withHttpCache(HttpCache.builder().store(new MemoryCacheStore(1 << 20)).build()));
        HttpClient client = client(proxy);
        assertEquals("cached", TestSupport.get(client, TestSupport.url(origin, "/c")).body());
        assertEquals("GET /c HTTP/1.1", received.poll(20, TimeUnit.SECONDS).requestLine());
        HttpResponse<String> hit = TestSupport.get(client, TestSupport.url(origin, "/c"));
        assertEquals("cached", hit.body());
        assertTrue(hit.headers().firstValue("Cache-Status").orElse("").contains("hit"), hit.headers().toString());
        assertEquals(200, TestSupport.get(client, TestSupport.url(origin, "/after")).statusCode());
        assertEquals("GET /after HTTP/1.1", received.poll(20, TimeUnit.SECONDS).requestLine());
        eventually("both copies to count as sent", () -> mirror.sent() == 2);
        eventually("the copies' threads to end", () -> mirror.active() == 0);
        assertEquals(0, mirror.dropped(), "the cache hit started no copy");
        assertEquals(2, accepted.get(), "the mirror saw no connection for the cache hit");
    }

    /** A request a filter after the mirror answers never leaves the filters: it is not copied. */
    @Test
    void aRequestAFilterAfterTheMirrorAnswersIsNotCopied() throws Exception {
        BlockingQueue<Received> received = new LinkedBlockingQueue<>();
        AtomicInteger accepted = new AtomicInteger();
        ServerSocket mirrorServer = countingMirror(received, accepted);
        HttpServer origin = origin();
        RequestMirror mirror = RequestMirror.builder().target(target(mirrorServer)).build();
        HttpFiltersSource answering = (request, flow) -> new HttpFilters() {
            @Override
            public org.microproxy.http.HttpResponse clientToProxyRequest(org.microproxy.http.HttpObject o) {
                return o instanceof org.microproxy.http.HttpRequest r && r.uri().endsWith("/answered")
                        ? new DefaultFullHttpResponse(HttpVersion.HTTP_1_1, HttpResponseStatus.OK) : null;
            }
        };
        HttpProxyServer proxy = start(TestBootstrap.bootstrap().plusFiltersSource(mirror).plusFiltersSource(answering));
        HttpClient client = client(proxy);
        assertEquals(200, TestSupport.get(client, TestSupport.url(origin, "/answered")).statusCode());
        assertEquals(200, TestSupport.get(client, TestSupport.url(origin, "/real")).statusCode());
        assertEquals("GET /real HTTP/1.1", received.poll(20, TimeUnit.SECONDS).requestLine());
        eventually("the copy to count as sent", () -> mirror.sent() == 1);
        eventually("the copies' threads to end", () -> mirror.active() == 0);
        assertEquals(0, mirror.dropped(), "the answered request started no copy");
        assertEquals(1, accepted.get());
    }

    // ---------------------------------------------------------------------------------------
    // Choices for one request, from filters and scripts
    // ---------------------------------------------------------------------------------------

    /**
     * A filter's choice comes before the mirror's share and condition, as Envoy's per-route
     * mirror policy: copy, do not copy, or copy elsewhere; it lasts one exchange.
     */
    @Test
    void filtersChooseWhetherAndWhereARequestIsCopied() throws Exception {
        BlockingQueue<Received> atMirror = new LinkedBlockingQueue<>();
        BlockingQueue<Received> atOther = new LinkedBlockingQueue<>();
        ServerSocket mirrorServer = recordingMirror(atMirror);
        ServerSocket otherServer = recordingMirror(atOther);
        HttpServer origin = origin();
        // The mirror's own condition: only /auto requests.
        RequestMirror mirror = RequestMirror.builder().target(target(mirrorServer))
                .when((request, flow) -> request.uri().contains("/auto")).build();
        List<RequestMirror.Choice> seen = new java.util.concurrent.CopyOnWriteArrayList<>();
        HttpFiltersSource choosing = (original, flow) -> new HttpFilters() {
            @Override
            public org.microproxy.http.HttpResponse clientToProxyRequest(org.microproxy.http.HttpObject o) {
                if (!(o instanceof org.microproxy.http.HttpRequest r)) return null;
                seen.add(Objects.requireNonNullElse(RequestMirror.choice(flow), RequestMirror.Choice.SKIP));
                if (r.uri().endsWith("/copy")) RequestMirror.choose(flow, RequestMirror.Choice.COPY);
                if (r.uri().endsWith("/auto-skip")) RequestMirror.choose(flow, RequestMirror.Choice.SKIP);
                if (r.uri().endsWith("/elsewhere")) {
                    RequestMirror.choose(flow, RequestMirror.Choice.copyTo(target(otherServer)));
                }
                return null;
            }
        };
        HttpProxyServer proxy = start(TestBootstrap.bootstrap().withRequestMirror(mirror).plusFiltersSource(choosing));
        HttpClient client = client(proxy);
        for (String path : List.of("/copy", "/plain", "/auto-skip", "/auto", "/elsewhere")) {
            assertEquals(200, TestSupport.get(client, TestSupport.url(origin, path)).statusCode(), path);
        }
        eventually("three copies to count as sent", () -> mirror.sent() == 3);
        eventually("the copies' threads to end", () -> mirror.active() == 0);
        List<String> lines = new ArrayList<>();
        for (Received r = atMirror.poll(); r != null; r = atMirror.poll()) lines.add(r.requestLine());
        lines.sort(null);
        assertEquals(List.of("GET /auto HTTP/1.1", "GET /copy HTTP/1.1"), lines,
                "/copy despite the condition; neither /plain after it nor /auto-skip");
        Received elsewhere = atOther.poll(20, TimeUnit.SECONDS);
        assertNotNull(elsewhere);
        assertEquals("GET /elsewhere HTTP/1.1", elsewhere.requestLine());
        assertNull(atOther.poll(), "only that one went elsewhere");
        assertEquals(0, mirror.dropped());
        assertEquals(List.of(RequestMirror.Choice.SKIP), seen.stream().distinct().toList(),
                "no exchange starts with an earlier exchange's choice");
    }

    @Test
    void choicesNameAValidTarget() {
        RequestMirror.Choice there = RequestMirror.Choice.copyTo("http://shadow.internal:8081");
        assertTrue(there.copies());
        assertEquals("shadow.internal:8081", there.target().orElseThrow());
        assertEquals(there, RequestMirror.Choice.copyTo("shadow.internal:8081"));
        assertEquals("[::1]:9", RequestMirror.Choice.copyTo("[::1]:9").target().orElseThrow());
        assertTrue(RequestMirror.Choice.COPY.copies());
        assertTrue(RequestMirror.Choice.COPY.target().isEmpty());
        assertFalse(RequestMirror.Choice.SKIP.copies());
        for (String bad : List.of("https://example.com", "example.com", "http://example.com/path", "")) {
            assertThrows(IllegalArgumentException.class, () -> RequestMirror.Choice.copyTo(bad), bad);
        }
        assertThrows(NullPointerException.class, () -> RequestMirror.choose(null, RequestMirror.Choice.COPY));
        assertNull(RequestMirror.choice(null));
    }

    // ---------------------------------------------------------------------------------------
    // The bootstrap method
    // ---------------------------------------------------------------------------------------

    /** {@code withRequestMirror} puts the mirror after the filters, whichever order they come in, and before the cache. */
    @Test
    void withRequestMirrorRunsAfterTheFiltersAndBeforeTheCache() throws Exception {
        RequestMirror mirror = RequestMirror.of("127.0.0.1:9,25");
        HttpFiltersSource first = (request, flow) -> null;
        HttpFiltersSource second = (request, flow) -> null;
        HttpCache cache = HttpCache.builder().store(new MemoryCacheStore(1 << 20)).build();
        HttpProxyServer proxy = start(TestBootstrap.bootstrap().withMetrics(true).plusFiltersSource(first)
                .withRequestMirror(mirror).plusFiltersSource(second).withHttpCache(cache)
                .withAdmin(new InetSocketAddress(TestSupport.LOOPBACK, 0)));
        HttpFiltersSource chain = BootstrapView.serverFilters(proxy);
        List<HttpFiltersSource> sources = assertInstanceOf(HttpFiltersChain.class, chain).sources();
        // (The mirror is the proxy's own view of it, with its resolver.)
        assertInstanceOf(RequestMirror.class, sources.get(2));
        assertEquals(List.of(first, second, sources.get(2), cache), sources);
        assertNotNull(proxy.getStats().get("mirror.sent"), "its stats are registered");

        InetSocketAddress admin = proxy.getAdminAddress();
        HttpResponse<String> dump = HttpClient.newHttpClient().send(java.net.http.HttpRequest.newBuilder(
                URI.create("http://127.0.0.1:" + admin.getPort() + "/config_dump")).timeout(Duration.ofSeconds(15))
                .build(), HttpResponse.BodyHandlers.ofString());
        List<?> configs = (List<?>) ((Map<?, ?>) Json.parse(dump.body())).get("configs");
        Map<?, ?> bootstrap = (Map<?, ?>) ((Map<?, ?>) configs.get(0)).get("bootstrap");
        assertEquals(Map.of("target", "127.0.0.1:9", "percent", 25.0), bootstrap.get("mirror"));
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
            assertFalse(RequestMirror.drawn(never.filterRequest(request(HttpMethod.GET, "/" + i), null)));
            assertTrue(RequestMirror.drawn(always.filterRequest(request(HttpMethod.GET, "/" + i), null)));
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
            if (RequestMirror.drawn(mirror.filterRequest(request(HttpMethod.GET, "/" + i), null))) copied++;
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
        assertFalse(RequestMirror.drawn(mirror.filterRequest(request(HttpMethod.GET, "/private/x"), null)));
        assertTrue(RequestMirror.drawn(mirror.filterRequest(request(HttpMethod.GET, "/public"), null)));

        RequestMirror throwing = RequestMirror.builder().target("127.0.0.1:9")
                .when((request, flow) -> {
                    throw new IllegalStateException("boom");
                }).build();
        assertFalse(RequestMirror.drawn(throwing.filterRequest(request(HttpMethod.GET, "/"), null)),
                "a failing condition copies nothing");
    }

    /**
     * The mirror's filters read a request body only while its copy waits for it: requests that
     * are not copied, and requests without a body, keep the fast path.
     */
    @Test
    void requestBodiesAreReadOnlyWhileACopyWaitsForThem() throws Exception {
        BlockingQueue<Received> received = new LinkedBlockingQueue<>();
        ServerSocket mirrorServer = recordingMirror(received);
        SelectiveFilters notCopied = assertInstanceOf(SelectiveFilters.class, RequestMirror.builder()
                .target(target(mirrorServer)).percent(0).build().filterRequest(request(HttpMethod.POST, "/"), null));
        assertFalse(notCopied.sees(Body.REQUEST), "a request that is not copied: its body is relayed raw");

        RequestMirror mirror = RequestMirror.builder().target(target(mirrorServer)).build();
        DefaultHttpRequest post = request(HttpMethod.POST, "/post");
        post.headers().set("Host", "example.com");
        post.headers().set("Content-Length", "5");
        SelectiveFilters copied = assertInstanceOf(SelectiveFilters.class, mirror.filterRequest(post, null));
        assertFalse(copied.sees(Body.REQUEST), "not before the request leaves the filters");
        assertNull(copied.proxyToServerRequest(post));
        assertTrue(copied.sees(Body.REQUEST), "while the copy waits for the body");
        assertFalse(copied.sees(Body.RESPONSE));
        assertFalse(copied.sees(Body.WEBSOCKET_FRAMES));
        assertFalse(copied.sees(Body.WEBSOCKET_MESSAGES));
        assertFalse(copied.sees(Body.OBSERVED_WEBSOCKET_FRAMES));
        copied.proxyToServerRequest(new DefaultLastHttpContent("hello".getBytes(ISO_8859_1)));
        assertFalse(copied.sees(Body.REQUEST), "not once the body is whole");
        copied.exchangeEnded(true);
        Received copy = received.poll(20, TimeUnit.SECONDS);
        assertNotNull(copy);
        assertEquals("hello", new String(copy.body(), ISO_8859_1));

        DefaultHttpRequest get = request(HttpMethod.GET, "/get");
        get.headers().set("Host", "example.com");
        SelectiveFilters bodiless = assertInstanceOf(SelectiveFilters.class, mirror.filterRequest(get, null));
        bodiless.proxyToServerRequest(get);
        assertFalse(bodiless.sees(Body.REQUEST), "a request without a body is whole with its head");
        bodiless.exchangeEnded(true);
        assertEquals("GET /get HTTP/1.1", received.poll(20, TimeUnit.SECONDS).requestLine());
        eventually("both copies to count as sent", () -> mirror.sent() == 2);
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
            TestSupport.await(release, 30, TimeUnit.SECONDS);
        });
        HttpServer origin = origin();
        RequestMirror mirror = RequestMirror.builder().target(target(mirrorServer)).bufferBytes(64 * 1024).build();
        HttpProxyServer proxy = start(TestBootstrap.bootstrap().withFiltersSource(mirror));

        byte[] body = bytes(16 << 20, 11);
        // The client sends the head and a first piece well under the copy's buffer, then holds the
        // rest until the mirror has accepted the copy's connection. Without the hold, a loaded
        // machine can fill the buffer before the copy's thread connects: the copy is then dropped
        // without ever reaching the mirror, which is correct but leaves the stalled path untested.
        int first = 8 * 1024;
        long millis;
        String response;
        try (Socket client = new Socket(TestSupport.LOOPBACK, proxy.getListenAddress().getPort())) {
            client.setSoTimeout(20_000);
            OutputStream out = client.getOutputStream();
            TestSupport.write(out, "POST " + TestSupport.url(origin, "/big") + " HTTP/1.1\r\nHost: x\r\n"
                    + "X-Test: mirrored\r\nContent-Length: " + body.length + "\r\nConnection: close\r\n\r\n");
            out.write(body, 0, first);
            out.flush();
            assertTrue(stalled.await(20, TimeUnit.SECONDS), "the mirror accepted the copy's connection");
            long started = System.nanoTime();
            out.write(body, first, body.length - first);
            out.flush();
            response = new String(client.getInputStream().readAllBytes(), ISO_8859_1);
            millis = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started);
        }
        assertTrue(response.startsWith("HTTP/1.1 200"), response);
        assertTrue(response.endsWith("\r\n" + body.length), "the origin got the whole body: " + response);
        assertEquals(1, release.getCount(), "the mirror was still stalled when the real response came");
        assertTrue(millis < 2_000, "the real exchange took " + millis + " ms while the mirror stalled");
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
            HttpProxyServer proxy = start(TestBootstrap.bootstrap().withMetrics(true).withFiltersSource(mirror));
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
            TestSupport.await(release, 30, TimeUnit.SECONDS);
        });
        HttpServer origin = origin();
        RequestMirror mirror = RequestMirror.builder().target(target(mirrorServer))
                .timeout(Duration.ofMillis(300)).build();
        HttpProxyServer proxy = start(TestBootstrap.bootstrap().withFiltersSource(mirror));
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
        HttpProxyServer proxy = start(TestBootstrap.bootstrap().withFiltersSource(mirror));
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
            TestSupport.await(release, 30, TimeUnit.SECONDS);
        });
        HttpServer origin = origin();
        RequestMirror mirror = RequestMirror.builder().target(target(mirrorServer)).maxInFlight(1).build();
        HttpProxyServer proxy = start(TestBootstrap.bootstrap().withFiltersSource(mirror));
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

    @Test
    void aMirrorThatRedirectsIsNotFollowed() throws Exception {
        // The mirror's answer is read and thrown away, a redirect included: the copy goes to the
        // target the operator named, and to no other.
        for (int status : new int[] {301, 302, 307, 308}) {
            try (org.microproxy.RedirectTarget target = new org.microproxy.RedirectTarget(status)) {
                HttpServer origin = origin();
                RequestMirror mirror = RequestMirror.builder().target("http://127.0.0.1:" + target.port()).build();
                HttpProxyServer proxy = start(TestBootstrap.bootstrap().withMetrics(true).withFiltersSource(mirror));
                HttpResponse<String> response = post(client(proxy), TestSupport.url(origin, "/copy"), bytes(100, 1), false);
                assertEquals(200, response.statusCode(), "the client only sees the real answer");
                eventually("the copy to count as sent", () -> mirror.sent() == 1);
                assertEquals(1, target.redirects());
                assertEquals(0, target.landings(), "status " + status + " was not followed");
                assertEquals(0, mirror.failed());
            }
        }
    }
}

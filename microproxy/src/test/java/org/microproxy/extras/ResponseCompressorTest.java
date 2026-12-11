package org.microproxy.extras;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import io.github.mahmoudimus.http3.HeaderField;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.zip.DataFormatException;
import java.util.zip.Inflater;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.microproxy.H3TestClient;
import org.microproxy.HttpFilters;
import org.microproxy.HttpFiltersBuilder.Body;
import org.microproxy.HttpProxyServer;
import org.microproxy.MicroProxy;
import org.microproxy.SelectiveFilters;
import org.microproxy.TestSupport;
import org.microproxy.http.DefaultFullHttpResponse;
import org.microproxy.http.DefaultHttpContent;
import org.microproxy.http.DefaultHttpRequest;
import org.microproxy.http.DefaultHttpResponse;
import org.microproxy.http.DefaultLastHttpContent;
import org.microproxy.http.FullHttpResponse;
import org.microproxy.http.HttpBodies;
import org.microproxy.http.HttpContent;
import org.microproxy.http.HttpMethod;
import org.microproxy.http.HttpResponseStatus;
import org.microproxy.http.HttpVersion;
import org.microproxy.stats.Counter;
import org.microproxy.stats.StatsRegistry;
import org.microproxy.thirdparty.jaybrotli.BrotliException;
import org.microproxy.thirdparty.jaybrotli.Decoder;
import org.microproxy.thirdparty.jaybrotli.config.DecoderOptions;
import org.microproxy.tls.SelfSignedSslContextSource;

class ResponseCompressorTest {

    /** 1 MiB of text that compresses well, but not to nothing. */
    private static final byte[] BIG = text(1 << 20);
    /** What the held origin sends before it waits. */
    private static final int HELD_PREFIX = 64 * 1024;

    private final List<AutoCloseable> closeables = new ArrayList<>();
    /** Released by the test to let the held origin send the rest of its body. */
    private final CountDownLatch release = new CountDownLatch(1);

    @AfterEach
    void tearDown() throws Exception {
        release.countDown();
        for (AutoCloseable c : closeables.reversed()) c.close();
    }

    private static byte[] text(int size) {
        StringBuilder sb = new StringBuilder(size + 100);
        for (int i = 0; sb.length() < size; i++) {
            sb.append("line ").append(i).append(": the quick brown fox ").append(i * 7919 % 1000)
                    .append(" jumps over the lazy dog\n");
        }
        return sb.substring(0, size).getBytes(StandardCharsets.US_ASCII);
    }

    // ---------------------------------------------------------------------------------------
    // Origin and proxy

    private HttpServer origin() {
        HttpServer origin = TestSupport.origin(this::serve);
        closeables.add(() -> origin.stop(0));
        return origin;
    }

    private void serve(HttpExchange exchange) throws IOException {
        exchange.getRequestBody().readAllBytes();
        String path = exchange.getRequestURI().getPath();
        var h = exchange.getResponseHeaders();
        h.set("Content-Type", "text/plain; charset=utf-8");
        switch (path) {
            case "/big" -> {
                // Chunked, in 16 KiB writes each flushed.
                exchange.sendResponseHeaders(200, 0);
                try (OutputStream out = exchange.getResponseBody()) {
                    for (int off = 0; off < BIG.length; off += 16384) {
                        out.write(BIG, off, Math.min(16384, BIG.length - off));
                        out.flush();
                    }
                }
            }
            case "/held" -> {
                exchange.sendResponseHeaders(200, 0);
                try (OutputStream out = exchange.getResponseBody()) {
                    out.write(BIG, 0, HELD_PREFIX);
                    out.flush();
                    try {
                        release.await(20, TimeUnit.SECONDS);
                    } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                    }
                    out.write(BIG, HELD_PREFIX, BIG.length - HELD_PREFIX);
                }
            }
            default -> {
                byte[] body = Arrays.copyOf(BIG, 4096);
                int status = 200;
                switch (path) {
                    case "/len29" -> body = Arrays.copyOf(BIG, 29);
                    case "/len30" -> body = Arrays.copyOf(BIG, 30);
                    case "/no-transform" -> h.set("Cache-Control", "public, No-Transform");
                    case "/encoded" -> {
                        body = HttpBodies.encode("gzip", body);
                        h.set("Content-Encoding", "gzip");
                    }
                    case "/partial" -> {
                        status = 206;
                        h.set("Content-Range", "bytes 0-4095/1048576");
                    }
                    case "/png" -> h.set("Content-Type", "image/png");
                    case "/untyped" -> h.remove("Content-Type");
                    case "/json" -> h.set("Content-Type", "Application/JSON; charset=utf-8");
                    case "/vary" -> h.set("Vary", "Origin");
                    case "/vary-ae" -> h.set("Vary", "origin, accept-encoding");
                    case "/etag-strong" -> {
                        h.set("ETag", "\"v1\"");
                        h.set("Accept-Ranges", "bytes");
                        h.set("Content-MD5", "bm90IHRoZSByZWFsIG1kNQ==");
                    }
                    case "/etag-weak" -> h.set("ETag", "W/\"v1\"");
                    case "/cacheable" -> h.set("Cache-Control", "max-age=600");
                    default -> { }
                }
                if (exchange.getRequestMethod().equals("HEAD")) {
                    h.set("Content-Length", Integer.toString(body.length));
                    exchange.sendResponseHeaders(status, -1);
                    exchange.close();
                    return;
                }
                exchange.sendResponseHeaders(status, body.length);
                try (OutputStream out = exchange.getResponseBody()) {
                    out.write(body);
                }
            }
        }
    }

    private static byte[] originBody(String path) {
        return switch (path) {
            case "/big", "/held" -> BIG;
            case "/len29" -> Arrays.copyOf(BIG, 29);
            case "/len30" -> Arrays.copyOf(BIG, 30);
            default -> Arrays.copyOf(BIG, 4096);
        };
    }

    private HttpProxyServer proxy(ResponseCompressor compressor) {
        HttpProxyServer proxy = MicroProxy.bootstrap().withPort(0).withMetrics(true).plusFiltersSource(compressor).start();
        closeables.add(proxy::abort);
        return proxy;
    }

    private static HttpResponse<byte[]> get(HttpClient client, String url, String acceptEncoding) throws Exception {
        HttpRequest.Builder request = HttpRequest.newBuilder(URI.create(url)).timeout(Duration.ofSeconds(20));
        if (acceptEncoding != null) request.header("Accept-Encoding", acceptEncoding);
        return client.send(request.build(), HttpResponse.BodyHandlers.ofByteArray());
    }

    private static String header(HttpResponse<?> response, String name) {
        return response.headers().firstValue(name).orElse(null);
    }

    private static long counter(StatsRegistry stats, String name) {
        return ((Counter) stats.get(name)).value();
    }

    // ---------------------------------------------------------------------------------------
    // Through the proxy

    @ParameterizedTest
    @ValueSource(strings = {"br", "gzip", "deflate"})
    void aChunkedMegabyteArrivesInTheCodingTheClientPrefersAndDecodesToTheOriginal(String coding) throws Exception {
        HttpServer origin = origin();
        ResponseCompressor compressor = ResponseCompressor.create();
        HttpProxyServer proxy = proxy(compressor);
        // The client's favourite (highest q) wins whatever the order it is listed in.
        String accept = switch (coding) {
            case "br" -> "gzip;q=0.8, deflate;q=0.5, br";
            case "gzip" -> "br;q=0.4, deflate;q=0.5, gzip;q=0.9";
            default -> "deflate, gzip;q=0.1";
        };
        HttpResponse<byte[]> r = get(TestSupport.client(proxy), TestSupport.url(origin, "/big"), accept);

        assertEquals(200, r.statusCode());
        assertEquals(coding, header(r, "Content-Encoding"));
        assertNull(header(r, "Content-Length"));
        assertEquals("chunked", header(r, "Transfer-Encoding"));
        assertEquals(List.of("Accept-Encoding"), r.headers().allValues("Vary"));
        assertArrayEquals(BIG, HttpBodies.decode(coding, r.body(), 4 << 20));
        assertTrue(r.body().length < BIG.length / 4, coding + " gave " + r.body().length + " bytes");

        ResponseCompressor.CodingStats counts = compressor.snapshot().codings().get(coding);
        assertEquals(new ResponseCompressor.CodingStats(1, 0, BIG.length, r.body().length), counts);
        StatsRegistry stats = proxy.getStats();
        assertEquals(1, counter(stats, "compressor." + coding + ".compressed"));
        assertEquals(BIG.length, counter(stats, "compressor." + coding + ".total_uncompressed_bytes"));
        assertEquals(r.body().length, counter(stats, "compressor." + coding + ".total_compressed_bytes"));
        assertEquals(0, counter(stats, "compressor." + coding + ".not_compressed"));
    }

    @ParameterizedTest
    @ValueSource(strings = {"br", "gzip", "deflate"})
    void compressedBytesReachTheClientBeforeTheOriginSendsItsLastChunk(String coding) throws Exception {
        HttpServer origin = origin();
        HttpProxyServer proxy = proxy(ResponseCompressor.create());
        HttpRequest request = HttpRequest.newBuilder(URI.create(TestSupport.url(origin, "/held")))
                .timeout(Duration.ofSeconds(30)).header("Accept-Encoding", coding).build();
        HttpResponse<InputStream> r = TestSupport.client(proxy).send(request, HttpResponse.BodyHandlers.ofInputStream());
        assertEquals(coding, header(r, "Content-Encoding"));

        Prefix decoder = new Prefix(coding);
        ByteArrayOutputStream all = new ByteArrayOutputStream();
        InputStream in = r.body();
        // Read while the origin is still held: what arrives must decode to the whole prefix.
        CompletableFuture<Void> prefix = CompletableFuture.runAsync(() -> {
            byte[] buf = new byte[8192];
            try {
                while (decoder.decoded.size() < HELD_PREFIX) {
                    int n = in.read(buf);
                    if (n < 0) throw new IOException("body ended early");
                    all.write(buf, 0, n);
                    decoder.feed(buf, n);
                }
            } catch (IOException | DataFormatException | BrotliException e) {
                throw new IllegalStateException(e);
            }
        });
        prefix.get(20, TimeUnit.SECONDS);
        assertEquals(1, release.getCount(), "the origin was still holding its last chunk");
        assertArrayEquals(Arrays.copyOf(BIG, HELD_PREFIX), Arrays.copyOf(decoder.decoded.toByteArray(), HELD_PREFIX));

        release.countDown();
        all.write(in.readAllBytes());
        assertArrayEquals(BIG, HttpBodies.decode(coding, all.toByteArray(), 4 << 20));
    }

    /** Decodes a compressed body as its bytes arrive. */
    private static final class Prefix {
        final ByteArrayOutputStream decoded = new ByteArrayOutputStream();
        private final String coding;
        private final Inflater inflater;
        private final Decoder brotli;
        private int headerLeft;

        Prefix(String coding) {
            this.coding = coding;
            inflater = coding.equals("br") ? null : new Inflater(coding.equals("gzip"));
            headerLeft = coding.equals("gzip") ? 10 : 0;
            if (coding.equals("br")) {
                brotli = new Decoder(DecoderOptions.defaults()).onContent((b, end) -> {
                    byte[] copy = new byte[b.remaining()];
                    b.get(copy);
                    decoded.writeBytes(copy);
                });
                brotli.setContentEmitThreshold(1);
            } else {
                brotli = null;
            }
        }

        void feed(byte[] buf, int n) throws DataFormatException, BrotliException {
            if (coding.equals("br")) {
                brotli.receive(ByteBuffer.wrap(buf, 0, n));
                return;
            }
            int skip = Math.min(headerLeft, n);
            headerLeft -= skip;
            inflater.setInput(buf, skip, n - skip);
            byte[] out = new byte[65536];
            int k;
            while ((k = inflater.inflate(out)) > 0) decoded.write(out, 0, k);
        }
    }

    @Test
    void theMinimumLengthIsInclusive() throws Exception {
        HttpServer origin = origin();
        ResponseCompressor compressor = ResponseCompressor.create();
        HttpProxyServer proxy = proxy(compressor);
        HttpClient client = TestSupport.client(proxy);

        HttpResponse<byte[]> short29 = get(client, TestSupport.url(origin, "/len29"), "gzip");
        assertNull(header(short29, "Content-Encoding"));
        assertEquals("29", header(short29, "Content-Length"));
        assertArrayEquals(originBody("/len29"), short29.body());
        assertEquals(List.of(), short29.headers().allValues("Vary"), "never compressed, whatever the client accepts");

        HttpResponse<byte[]> at30 = get(client, TestSupport.url(origin, "/len30"), "gzip");
        assertEquals("gzip", header(at30, "Content-Encoding"));
        assertArrayEquals(originBody("/len30"), HttpBodies.decode("gzip", at30.body(), 1 << 10));

        assertEquals(1, compressor.snapshot().contentLengthTooSmall());
        assertEquals(new ResponseCompressor.CodingStats(1, 1, 30, at30.body().length),
                compressor.snapshot().codings().get("gzip"));
        assertEquals(1, counter(proxy.getStats(), "compressor.content_length_too_small"));
    }

    @ParameterizedTest
    @ValueSource(strings = {"/no-transform", "/encoded", "/partial", "/png", "/untyped", "q=0"})
    void responsesThatMustNotBeCompressedPassUntouched(String which) throws Exception {
        HttpServer origin = origin();
        HttpProxyServer proxy = proxy(ResponseCompressor.create());
        String path = which.equals("q=0") ? "/plain" : which;
        String accept = which.equals("q=0") ? "gzip;q=0, identity" : "gzip, br";
        HttpResponse<byte[]> r = get(TestSupport.client(proxy), TestSupport.url(origin, path), accept);

        byte[] expected = which.equals("/encoded") ? HttpBodies.encode("gzip", originBody(path)) : originBody(path);
        assertEquals(which.equals("/partial") ? 206 : 200, r.statusCode());
        assertEquals(which.equals("/encoded") ? "gzip" : null, header(r, "Content-Encoding"));
        assertEquals(Integer.toString(expected.length), header(r, "Content-Length"));
        assertArrayEquals(expected, r.body());
        if (which.equals("/encoded")) assertArrayEquals(originBody(path), HttpBodies.decode("gzip", r.body(), 1 << 20));
    }

    @Test
    void headIsNeverCompressed() throws Exception {
        HttpServer origin = origin();
        ResponseCompressor compressor = ResponseCompressor.create();
        HttpProxyServer proxy = proxy(compressor);
        HttpResponse<byte[]> r = TestSupport.client(proxy).send(HttpRequest.newBuilder(
                URI.create(TestSupport.url(origin, "/plain"))).method("HEAD", HttpRequest.BodyPublishers.noBody())
                .header("Accept-Encoding", "gzip").timeout(Duration.ofSeconds(20)).build(),
                HttpResponse.BodyHandlers.ofByteArray());
        assertEquals(200, r.statusCode());
        assertNull(header(r, "Content-Encoding"));
        assertEquals("4096", header(r, "Content-Length"));
        assertEquals(new ResponseCompressor.CodingStats(0, 0, 0, 0), compressor.snapshot().codings().get("gzip"));
    }

    @Test
    void varyIsAddedOnceAndOnlyStrongETagsAreWeakened() throws Exception {
        HttpServer origin = origin();
        HttpProxyServer proxy = proxy(ResponseCompressor.create());
        HttpClient client = TestSupport.client(proxy);

        HttpResponse<byte[]> vary = get(client, TestSupport.url(origin, "/vary"), "gzip");
        assertEquals("gzip", header(vary, "Content-Encoding"));
        assertEquals(List.of("Origin", "Accept-Encoding"), elements(vary, "Vary"));

        HttpResponse<byte[]> already = get(client, TestSupport.url(origin, "/vary-ae"), "gzip");
        assertEquals("gzip", header(already, "Content-Encoding"));
        assertEquals(List.of("origin", "accept-encoding"), elements(already, "Vary"));

        HttpResponse<byte[]> strong = get(client, TestSupport.url(origin, "/etag-strong"), "deflate");
        assertEquals("deflate", header(strong, "Content-Encoding"));
        assertEquals("W/\"v1\"", header(strong, "ETag"));
        assertNull(header(strong, "Accept-Ranges"), "ranges of the compressed body are not served");
        assertNull(header(strong, "Content-MD5"), "it described the uncompressed body");

        HttpResponse<byte[]> weak = get(client, TestSupport.url(origin, "/etag-weak"), "br");
        assertEquals("br", header(weak, "Content-Encoding"));
        assertEquals("W/\"v1\"", header(weak, "ETag"));

        HttpResponse<byte[]> uncompressedStrong = get(client, TestSupport.url(origin, "/etag-strong"), null);
        assertNull(header(uncompressedStrong, "Content-Encoding"));
        assertEquals("\"v1\"", header(uncompressedStrong, "ETag"), "left alone when not compressed");
        assertEquals("bytes", header(uncompressedStrong, "Accept-Ranges"));
    }

    private static List<String> elements(HttpResponse<?> response, String name) {
        List<String> out = new ArrayList<>();
        for (String value : response.headers().allValues(name)) {
            for (String e : value.split(",")) out.add(e.strip());
        }
        return out;
    }

    @Test
    void withoutAcceptEncodingTheResponseIsSentAsItIsWithVary() throws Exception {
        HttpServer origin = origin();
        ResponseCompressor compressor = ResponseCompressor.create();
        HttpProxyServer proxy = proxy(compressor);
        HttpClient client = TestSupport.client(proxy);
        HttpResponse<byte[]> r = get(client, TestSupport.url(origin, "/json"), null);
        assertNull(header(r, "Content-Encoding"));
        assertArrayEquals(originBody("/json"), r.body());
        assertEquals(List.of("Accept-Encoding"), r.headers().allValues("Vary"));
        assertEquals(1, compressor.snapshot().noAcceptHeader());
        assertEquals(1, counter(proxy.getStats(), "compressor.no_accept_header"));

        // The listed type matches without its parameters and case.
        HttpResponse<byte[]> json = get(client, TestSupport.url(origin, "/json"), "gzip");
        assertEquals("gzip", header(json, "Content-Encoding"));
    }

    @Test
    void theHttpCacheKeepsCompressedAndPlainVariantsApart() throws Exception {
        HttpServer origin = origin();
        HttpProxyServer proxy = MicroProxy.bootstrap().withPort(0)
                .withHttpCache(org.microproxy.cache.HttpCache.builder()
                        .store(new org.microproxy.cache.MemoryCacheStore(8 << 20)).build())
                .plusFiltersSource(ResponseCompressor.create())
                .start();
        closeables.add(proxy::abort);
        HttpClient client = TestSupport.client(proxy);
        String url = TestSupport.url(origin, "/cacheable");
        byte[] plain = originBody("/cacheable");

        HttpResponse<byte[]> first = get(client, url, "gzip");
        assertEquals("gzip", header(first, "Content-Encoding"));
        assertTrue(header(first, "Cache-Status").endsWith("stored"), header(first, "Cache-Status"));
        HttpResponse<byte[]> hit = get(client, url, "gzip");
        assertTrue(header(hit, "Cache-Status").contains("hit"), header(hit, "Cache-Status"));
        assertEquals("gzip", header(hit, "Content-Encoding"));
        assertArrayEquals(plain, HttpBodies.decode("gzip", hit.body(), 1 << 20), "not compressed twice");

        HttpResponse<byte[]> other = get(client, url, "br");
        assertEquals("br", header(other, "Content-Encoding"), "another Accept-Encoding is another variant");
        assertArrayEquals(plain, HttpBodies.decode("br", other.body(), 1 << 20));
        HttpResponse<byte[]> none = get(client, url, null);
        assertNull(header(none, "Content-Encoding"));
        assertArrayEquals(plain, none.body());
    }

    @Test
    void anHttp10ClientGetsACloseDelimitedCompressedBody() throws Exception {
        HttpServer origin = origin();
        HttpProxyServer proxy = proxy(ResponseCompressor.create());
        InetSocketAddress address = proxy.getListenAddress();
        byte[] raw;
        try (Socket socket = new Socket(address.getAddress(), address.getPort())) {
            socket.setSoTimeout(20_000);
            OutputStream out = socket.getOutputStream();
            out.write(("GET " + TestSupport.url(origin, "/big") + " HTTP/1.0\r\nAccept-Encoding: gzip\r\n\r\n")
                    .getBytes(StandardCharsets.US_ASCII));
            out.flush();
            raw = socket.getInputStream().readAllBytes();
        }
        int end = indexOf(raw, "\r\n\r\n".getBytes(StandardCharsets.US_ASCII));
        assertTrue(end > 0);
        String head = new String(raw, 0, end, StandardCharsets.US_ASCII).toLowerCase(Locale.ROOT);
        assertTrue(head.startsWith("http/1.0 200") || head.startsWith("http/1.1 200"), head);
        assertTrue(head.contains("\r\ncontent-encoding: gzip"), head);
        assertFalse(head.contains("content-length"), head);
        assertFalse(head.contains("transfer-encoding"), head);
        byte[] body = Arrays.copyOfRange(raw, end + 4, raw.length);
        assertArrayEquals(BIG, HttpBodies.decode("gzip", body, 4 << 20));
    }

    private static int indexOf(byte[] data, byte[] needle) {
        outer:
        for (int i = 0; i + needle.length <= data.length; i++) {
            for (int j = 0; j < needle.length; j++) {
                if (data[i + j] != needle[j]) continue outer;
            }
            return i;
        }
        return -1;
    }

    @Test
    void http2AndHttp3ClientsGetCompressedResponses() throws Exception {
        HttpServer origin = origin();
        SelfSignedSslContextSource tls = new SelfSignedSslContextSource();
        HttpProxyServer proxy = MicroProxy.bootstrap()
                .withPort(0)
                .withReverseProxy("http://127.0.0.1:" + origin.getAddress().getPort())
                .withSslContextSource(tls)
                .withHttp3(true)
                .plusFiltersSource(ResponseCompressor.create())
                .start();
        closeables.add(proxy::abort);
        int port = proxy.getListenAddress().getPort();

        HttpClient h2 = HttpClient.newBuilder().version(HttpClient.Version.HTTP_2).sslContext(tls.getSslContext()).build();
        HttpResponse<byte[]> r = get(h2, "https://localhost:" + port + "/big", "br, gzip");
        assertEquals(HttpClient.Version.HTTP_2, r.version());
        assertEquals("br", header(r, "Content-Encoding"));
        assertNull(header(r, "Content-Length"));
        assertArrayEquals(BIG, HttpBodies.decode("br", r.body(), 4 << 20));

        try (H3TestClient h3 = H3TestClient.connect(new InetSocketAddress(TestSupport.LOOPBACK, port), "localhost",
                tls.getCertificate())) {
            H3TestClient.Response r3 = h3.request("GET", "/big", List.of(new HeaderField("accept-encoding", "gzip")),
                    null, List.of());
            assertEquals(200, r3.status());
            assertEquals("gzip", r3.header("content-encoding"));
            assertNull(r3.header("content-length"));
            assertArrayEquals(BIG, HttpBodies.decode("gzip", r3.body(), 4 << 20));
        }
    }

    // ---------------------------------------------------------------------------------------
    // The filters themselves

    private static HttpFilters filters(ResponseCompressor compressor, HttpMethod method, String acceptEncoding) {
        DefaultHttpRequest request = new DefaultHttpRequest(HttpVersion.HTTP_1_1, method, "/x");
        if (acceptEncoding != null) request.headers().set("Accept-Encoding", acceptEncoding);
        return compressor.filterRequest(request, null);
    }

    @Test
    void onlyCompressedResponsesLeaveTheFastPath() throws Exception {
        ResponseCompressor compressor = ResponseCompressor.create();
        SelectiveFilters compressing = (SelectiveFilters) filters(compressor, HttpMethod.GET, "gzip");
        assertFalse(compressing.sees(Body.RESPONSE), "undecided until the head");
        DefaultHttpResponse head = new DefaultHttpResponse(HttpVersion.HTTP_1_1, HttpResponseStatus.OK);
        head.headers().set("Content-Type", "text/html");
        compressing.serverToProxyResponse(head);
        assertTrue(compressing.sees(Body.RESPONSE));
        assertFalse(compressing.sees(Body.REQUEST));
        assertFalse(compressing.sees(Body.WEBSOCKET_FRAMES));

        // Pieces, an empty one among them, then the end with trailers.
        ByteArrayOutputStream wire = new ByteArrayOutputStream();
        HttpContent first = (HttpContent) compressing.serverToProxyResponse(new DefaultHttpContent(Arrays.copyOf(BIG, 1000)));
        wire.writeBytes(first.content());
        HttpContent empty = (HttpContent) compressing.serverToProxyResponse(new DefaultHttpContent(new byte[0]));
        assertEquals(0, empty.content().length);
        DefaultLastHttpContent end = new DefaultLastHttpContent(Arrays.copyOfRange(BIG, 1000, 2000));
        end.trailingHeaders().set("x-checksum", "1");
        HttpContent last = (HttpContent) compressing.serverToProxyResponse(end);
        assertSame(end, last);
        assertEquals("1", end.trailingHeaders().get("x-checksum"));
        wire.writeBytes(last.content());
        assertArrayEquals(Arrays.copyOf(BIG, 2000), HttpBodies.decode("gzip", wire.toByteArray(), 1 << 20));
        compressing.exchangeEnded(true);

        SelectiveFilters passing = (SelectiveFilters) filters(compressor, HttpMethod.GET, "gzip");
        DefaultHttpResponse png = new DefaultHttpResponse(HttpVersion.HTTP_1_1, HttpResponseStatus.OK);
        png.headers().set("Content-Type", "image/png");
        passing.serverToProxyResponse(png);
        assertFalse(passing.sees(Body.RESPONSE));

        assertNull(filters(compressor, HttpMethod.HEAD, "gzip"));
        assertNull(filters(compressor, HttpMethod.CONNECT, "gzip"));
    }

    @ParameterizedTest
    @ValueSource(strings = {"br", "gzip", "deflate"})
    void aBufferedResponseIsCompressedWhole(String coding) throws Exception {
        HttpFilters f = filters(ResponseCompressor.create(), HttpMethod.GET, coding);
        FullHttpResponse full = new DefaultFullHttpResponse(HttpVersion.HTTP_1_1, HttpResponseStatus.OK,
                Arrays.copyOf(BIG, 5000));
        full.headers().set("Content-Type", "text/css");
        full.headers().set("Content-Length", "5000");
        assertSame(full, f.serverToProxyResponse(full));
        assertEquals(coding, full.headers().get("Content-Encoding"));
        assertEquals(Integer.toString(full.content().length), full.headers().get("Content-Length"));
        assertArrayEquals(Arrays.copyOf(BIG, 5000), HttpBodies.decode(coding, full.content(), 1 << 20));
        assertFalse(((SelectiveFilters) f).sees(Body.RESPONSE), "no pieces follow");
    }

    @Test
    void statusesWithoutABodyAreLeftAlone() {
        ResponseCompressor compressor = ResponseCompressor.create();
        for (int code : new int[] {204, 304, 101}) {
            HttpFilters f = filters(compressor, HttpMethod.GET, "gzip");
            DefaultHttpResponse head = new DefaultHttpResponse(HttpVersion.HTTP_1_1, HttpResponseStatus.valueOf(code));
            head.headers().set("Content-Type", "text/plain");
            f.serverToProxyResponse(head);
            assertNull(head.headers().get("Content-Encoding"), "status " + code);
            assertFalse(((SelectiveFilters) f).sees(Body.RESPONSE));
        }
        HttpFilters empty = filters(ResponseCompressor.builder().minContentLength(0).build(), HttpMethod.GET, "gzip");
        DefaultHttpResponse noBytes = new DefaultHttpResponse(HttpVersion.HTTP_1_1, HttpResponseStatus.OK);
        noBytes.headers().set("Content-Type", "text/plain");
        noBytes.headers().set("Content-Length", "0");
        empty.serverToProxyResponse(noBytes);
        assertNull(noBytes.headers().get("Content-Encoding"), "an empty body stays empty");
        assertEquals("0", noBytes.headers().get("Content-Length"));

        HttpFilters f = filters(compressor, HttpMethod.GET, "gzip");
        DefaultHttpResponse gzipTransfer = new DefaultHttpResponse(HttpVersion.HTTP_1_1, HttpResponseStatus.OK);
        gzipTransfer.headers().set("Content-Type", "text/plain");
        gzipTransfer.headers().set("Transfer-Encoding", "gzip, chunked");
        f.serverToProxyResponse(gzipTransfer);
        assertNull(gzipTransfer.headers().get("Content-Encoding"));
    }

    @Test
    void theCodingFollowsQualityValuesThenPreference() {
        List<String> all = ResponseCompressor.CODINGS;
        assertEquals("br", ResponseCompressor.choose(List.of("gzip", "deflate", "br"), all));
        assertEquals("gzip", ResponseCompressor.choose(List.of("gzip;q=1", "br;q=0.5"), all));
        assertEquals("gzip", ResponseCompressor.choose(List.of("deflate;q=0.5", "gzip;q=0.5"), all), "a tie");
        assertNull(ResponseCompressor.choose(List.of("gzip;q=0"), all));
        assertNull(ResponseCompressor.choose(List.of("gzip;q=0.000", "identity"), all));
        assertNull(ResponseCompressor.choose(List.of(), all));
        assertNull(ResponseCompressor.choose(List.of("identity", "zstd"), all));
        assertEquals("gzip", ResponseCompressor.choose(List.of("br;q=0", "*"), all), "the wildcard for the rest");
        assertEquals("deflate", ResponseCompressor.choose(List.of("*;q=0", "deflate"), all));
        assertEquals("br", ResponseCompressor.choose(List.of("*"), all));
        assertEquals("gzip", ResponseCompressor.choose(List.of("X-GZIP"), all));
        assertNull(ResponseCompressor.choose(List.of("x-gzip", "gzip;q=0"), all), "an explicit gzip wins");
        assertEquals("deflate", ResponseCompressor.choose(List.of("gzip;q=abc", "br;q=1.5", "deflate;q=0.001"), all),
                "malformed elements are ignored");
        assertEquals("gzip", ResponseCompressor.choose(List.of("br", "gzip"), List.of("gzip", "br")),
                "the configured order breaks ties");
        assertNull(ResponseCompressor.choose(List.of("br"), List.of("gzip")));
    }

    @Test
    void theBuilderRejectsBadSettings() {
        assertThrows(IllegalArgumentException.class, () -> ResponseCompressor.builder().codings());
        assertThrows(IllegalArgumentException.class, () -> ResponseCompressor.builder().codings("zstd"));
        assertThrows(IllegalArgumentException.class, () -> ResponseCompressor.builder().codings("gzip", "GZIP"));
        assertThrows(IllegalArgumentException.class, () -> ResponseCompressor.builder().minContentLength(-1));
        assertThrows(IllegalArgumentException.class, () -> ResponseCompressor.builder().contentTypes(List.of()));
        assertThrows(IllegalArgumentException.class, () -> ResponseCompressor.builder().contentTypes(List.of("text")));
        assertThrows(IllegalArgumentException.class, () -> ResponseCompressor.builder().compressionLevel(0));
        assertThrows(IllegalArgumentException.class, () -> ResponseCompressor.builder().compressionLevel(10));
        assertThrows(IllegalArgumentException.class, () -> ResponseCompressor.builder().brotliQuality(12));
        assertThrows(IllegalArgumentException.class, () -> ResponseCompressor.builder().brotliWindowBits(9));
        assertThrows(IllegalArgumentException.class, () -> ResponseCompressor.builder().brotliWindowBits(25));
        ResponseCompressor c = ResponseCompressor.builder().codings(" GZIP ", "br").minContentLength(0).build();
        assertEquals(List.of("gzip", "br"), c.codings());
        assertEquals(0, c.minContentLength());
        assertEquals(List.of("gzip", "br"), List.copyOf(c.snapshot().codings().keySet()));
    }

    @Test
    void customContentTypesReplaceTheDefaults() {
        ResponseCompressor compressor = ResponseCompressor.builder().contentTypes(List.of("application/wasm", "font/*"))
                .build();
        for (String type : List.of("application/wasm", "font/woff", "text/html")) {
            HttpFilters f = filters(compressor, HttpMethod.GET, "gzip");
            DefaultHttpResponse head = new DefaultHttpResponse(HttpVersion.HTTP_1_1, HttpResponseStatus.OK);
            head.headers().set("Content-Type", type);
            f.serverToProxyResponse(head);
            assertEquals(type.equals("text/html") ? null : "gzip", head.headers().get("Content-Encoding"), type);
            f.exchangeEnded(false);
        }
    }

    @Test
    void brotliWindowsShrinkToKnownLengths() {
        assertEquals(18, ResponseCompressor.windowBits(18, -1));
        assertEquals(10, ResponseCompressor.windowBits(18, 30));
        assertEquals(10, ResponseCompressor.windowBits(18, 1008));
        assertEquals(11, ResponseCompressor.windowBits(18, 1009));
        assertEquals(18, ResponseCompressor.windowBits(18, 1L << 30));
    }
}

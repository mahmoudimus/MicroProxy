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
import io.github.mahmoudimus.zstd.ZstdInputStream;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.lang.reflect.InvocationTargetException;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.URI;
import java.net.URL;
import java.net.URLClassLoader;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CopyOnWriteArrayList;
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
import org.microproxy.TestBootstrap;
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
    /** The If-None-Match of each request for /revalidate ("null" when absent). */
    private final List<String> ifNoneMatch = new CopyOnWriteArrayList<>();
    /** The Content-Encoding of each request /echo got. */
    private final List<String> echoed = new CopyOnWriteArrayList<>();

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
        byte[] requestBody = exchange.getRequestBody().readAllBytes();
        String path = exchange.getRequestURI().getPath();
        var h = exchange.getResponseHeaders();
        h.set("Content-Type", "text/plain; charset=utf-8");
        switch (path) {
            case "/echo" -> {
                // What the server got: its Content-Encoding, then the body as it is.
                echoed.add(String.valueOf(exchange.getRequestHeaders().getFirst("Content-Encoding")));
                exchange.sendResponseHeaders(200, requestBody.length);
                try (OutputStream out = exchange.getResponseBody()) {
                    out.write(requestBody);
                }
            }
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
                        TestSupport.await(release, 20, TimeUnit.SECONDS);
                    } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                    }
                    out.write(BIG, HELD_PREFIX, BIG.length - HELD_PREFIX);
                }
            }
            case "/revalidate", "/revalidate-png", "/revalidate-tiny-304" -> {
                // Always stale; the validator answers a conditional request with 304, as origins do.
                String validator = exchange.getRequestHeaders().getFirst("If-None-Match");
                ifNoneMatch.add(String.valueOf(validator));
                h.set("ETag", "\"v1\"");
                h.set("Cache-Control", "max-age=0");
                if (path.equals("/revalidate-png")) h.set("Content-Type", "image/png");
                if (validator != null) {
                    if (path.equals("/revalidate")) h.remove("Content-Type");
                    if (path.equals("/revalidate-tiny-304")) h.set("Content-Length", "1");
                    exchange.sendResponseHeaders(304, -1);
                    exchange.close();
                    return;
                }
                byte[] body = Arrays.copyOf(BIG, 4096);
                exchange.sendResponseHeaders(200, body.length);
                try (OutputStream out = exchange.getResponseBody()) {
                    out.write(body);
                }
            }
            case "/empty-chunked", "/one-chunked" -> {
                // Chunked, so without Content-Length: the proxy learns the length only from the body.
                exchange.sendResponseHeaders(200, 0);
                try (OutputStream out = exchange.getResponseBody()) {
                    if (path.equals("/one-chunked")) out.write('x');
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
                    case "/encoded-zstd" -> {
                        body = io.github.mahmoudimus.zstd.encoder.ZstdCompressor.withWindowBits(12).compress(body);
                        h.set("Content-Encoding", "zstd");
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
        HttpProxyServer proxy = TestBootstrap.bootstrap().withPort(0).withMetrics(true).plusFiltersSource(compressor).start();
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
    @ValueSource(strings = {"br", "gzip", "deflate", "zstd"})
    void aChunkedMegabyteArrivesInTheCodingTheClientPrefersAndDecodesToTheOriginal(String coding) throws Exception {
        HttpServer origin = origin();
        ResponseCompressor compressor = ResponseCompressor.create();
        HttpProxyServer proxy = proxy(compressor);
        // The client's favourite (highest q) wins whatever the order it is listed in.
        String accept = switch (coding) {
            case "br" -> "gzip;q=0.8, deflate;q=0.5, br";
            case "gzip" -> "br;q=0.4, deflate;q=0.5, gzip;q=0.9";
            case "zstd" -> "br;q=0.9, gzip;q=0.9, zstd";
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
    @ValueSource(strings = {"br", "gzip", "deflate", "zstd"})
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
        private final ByteArrayOutputStream zstd = new ByteArrayOutputStream();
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
            if (coding.equals("zstd")) {
                // All of it again, as far as it goes.
                zstd.write(buf, 0, n);
                decoded.reset();
                try (InputStream in = new ZstdInputStream(new ByteArrayInputStream(zstd.toByteArray()))) {
                    in.transferTo(decoded);
                } catch (IOException e) {
                    // the rest has not arrived
                }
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

    /** By default {@code zstd} is for those who ask for it, so that others get what they got without it. */
    @Test
    void aBuilderFromACompressorKeepsEverySettingButThoseChanged() {
        ResponseCompressor c = ResponseCompressor.builder().codings("gzip", "br").minContentLength(64)
                .contentTypes(List.of("text/*", "application/x-thing")).compressionLevel(9).brotliQuality(5)
                .brotliWindowBits(20).zstdWindowBits(20).build();
        ResponseCompressor same = c.toBuilder().build();
        ResponseCompressor other = c.toBuilder().codings("deflate").build();
        for (ResponseCompressor r : List.of(same, other)) {
            assertEquals(64, r.minContentLength());
            assertEquals(List.of("text/*", "application/x-thing"), r.contentTypes());
            assertEquals(9, r.compressionLevel());
            assertEquals(5, r.brotliQuality());
            assertEquals(20, r.brotliWindowBits());
            assertEquals(20, r.zstdWindowBits());
        }
        assertEquals(List.of("gzip", "br"), same.codings());
        assertEquals(List.of("deflate"), other.codings());
        assertEquals(List.of("gzip", "br"), c.codings(), "the compressor itself is unchanged");
    }

    @Test
    void zstdIsChosenLastUnlessItIsPutFirst() throws Exception {
        assertEquals(List.of("br", "gzip", "deflate", "zstd"), ResponseCompressor.CODINGS);
        assertEquals(ResponseCompressor.CODINGS, ResponseCompressor.create().codings());
        HttpServer origin = origin();
        HttpClient client = TestSupport.client(proxy(ResponseCompressor.create()));
        assertEquals("br", header(get(client, TestSupport.url(origin, "/plain"), "gzip, deflate, br, zstd"), "Content-Encoding"));
        assertEquals("br", header(get(client, TestSupport.url(origin, "/plain"), "*"), "Content-Encoding"));
        assertEquals("zstd", header(get(client, TestSupport.url(origin, "/plain"), "zstd"), "Content-Encoding"));

        HttpClient first = TestSupport.client(proxy(ResponseCompressor.builder().codings("ZSTD", "br").build()));
        HttpResponse<byte[]> r = get(first, TestSupport.url(origin, "/plain"), "gzip, deflate, br, zstd");
        assertEquals("zstd", header(r, "Content-Encoding"));
        assertArrayEquals(originBody("/plain"), HttpBodies.decode("zstd", r.body(), 1 << 20));
    }

    /** A response the server sent in zstd goes on as it is, whatever the client prefers. */
    @Test
    void aZstdResponseIsNotEncodedAgain() throws Exception {
        HttpServer origin = origin();
        HttpProxyServer proxy = proxy(ResponseCompressor.builder().codings("zstd", "br", "gzip").build());
        byte[] sent = io.github.mahmoudimus.zstd.encoder.ZstdCompressor.withWindowBits(12)
                .compress(originBody("/encoded-zstd"));
        for (String accept : new String[] {"zstd", "br, gzip", "gzip;q=1, zstd;q=0.5"}) {
            HttpResponse<byte[]> r = get(TestSupport.client(proxy), TestSupport.url(origin, "/encoded-zstd"), accept);
            assertEquals("zstd", header(r, "Content-Encoding"), accept);
            assertArrayEquals(sent, r.body(), accept);
            assertArrayEquals(originBody("/encoded-zstd"), HttpBodies.decode("zstd", r.body(), 1 << 20), accept);
        }
    }

    /**
     * With request decompression (#311) too: a body the client sent in zstd reaches the server plain, and the
     * response is compressed in the coding the client accepts, each filter on its own direction.
     */
    @Test
    void aZstdRequestIsDecompressedAndItsResponseCompressed() throws Exception {
        HttpServer origin = origin();
        HttpProxyServer proxy = TestBootstrap.bootstrap().withPort(0).withMetrics(true)
                .withRequestDecompression(org.microproxy.RequestDecompression.create())
                .plusFiltersSource(ResponseCompressor.builder().codings("zstd", "gzip").build()).start();
        closeables.add(proxy::abort);
        byte[] plain = Arrays.copyOf(BIG, 100_000);
        byte[] body = io.github.mahmoudimus.zstd.encoder.ZstdCompressor.withWindowBits(17).compress(plain);
        HttpRequest request = HttpRequest.newBuilder(URI.create(TestSupport.url(origin, "/echo")))
                .timeout(Duration.ofSeconds(20)).header("Content-Encoding", "zstd").header("Accept-Encoding", "zstd")
                .header("Content-Type", "text/plain").POST(HttpRequest.BodyPublishers.ofByteArray(body)).build();
        HttpResponse<byte[]> r = TestSupport.client(proxy).send(request, HttpResponse.BodyHandlers.ofByteArray());
        assertEquals(200, r.statusCode());
        assertEquals(List.of("null"), echoed, "the server got the body plain, without Content-Encoding");
        assertEquals("zstd", header(r, "Content-Encoding"));
        assertArrayEquals(plain, HttpBodies.decode("zstd", r.body(), 1 << 20));
    }

    @Test
    void theZstdWindowIsLimitedAndNoLargerThanTheBodyNeeds() throws Exception {
        assertThrows(IllegalArgumentException.class, () -> ResponseCompressor.builder().zstdWindowBits(9));
        assertThrows(IllegalArgumentException.class, () -> ResponseCompressor.builder().zstdWindowBits(24));
        HttpServer origin = origin();
        HttpClient byDefault = TestSupport.client(proxy(ResponseCompressor.create()));
        HttpClient largest = TestSupport.client(proxy(ResponseCompressor.builder().zstdWindowBits(23).build()));
        // The byte after the magic number and the flags: the window's bits, less 10, times 8.
        assertEquals(18 - 10 << 3, get(byDefault, TestSupport.url(origin, "/big"), "zstd").body()[5]);
        assertEquals(23 - 10 << 3, get(largest, TestSupport.url(origin, "/big"), "zstd").body()[5]);
        assertEquals(13 - 10 << 3, get(largest, TestSupport.url(origin, "/plain"), "zstd").body()[5], "4096 bytes");
    }

    /** The proxy's own classes without the optional modules. */
    @Test
    void withoutItsModuleZstdIsNotOffered() throws Exception {
        URL classes = ResponseCompressor.class.getProtectionDomain().getCodeSource().getLocation();
        try (URLClassLoader isolated = new URLClassLoader(new URL[] {classes}, ClassLoader.getPlatformClassLoader())) {
            Class<?> type = isolated.loadClass(ResponseCompressor.class.getName());
            assertEquals(List.of("br", "gzip", "deflate"), type.getField("CODINGS").get(null));
            Object created = type.getMethod("create").invoke(null);
            assertEquals(List.of("br", "gzip", "deflate"), type.getMethod("codings").invoke(created));
            Object builder = type.getMethod("builder").invoke(null);
            InvocationTargetException refused = assertThrows(InvocationTargetException.class,
                    () -> builder.getClass().getMethod("codings", String[].class).invoke(builder, (Object) new String[] {"zstd"}));
            assertEquals("unsupported coding: zstd (it needs the zstd-encoder module on the class path)",
                    refused.getCause().getMessage());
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
        HttpProxyServer proxy = TestBootstrap.bootstrap().withPort(0)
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
    void aRevalidatedCachedResponseKeepsItsWeakETag() throws Exception {
        HttpServer origin = origin();
        HttpProxyServer proxy = TestBootstrap.bootstrap().withPort(0)
                .withHttpCache(org.microproxy.cache.HttpCache.builder()
                        .store(new org.microproxy.cache.MemoryCacheStore(8 << 20)).build())
                .plusFiltersSource(ResponseCompressor.create())
                .start();
        closeables.add(proxy::abort);
        HttpClient client = TestSupport.client(proxy);
        String url = TestSupport.url(origin, "/revalidate");
        byte[] plain = Arrays.copyOf(BIG, 4096);

        HttpResponse<byte[]> first = get(client, url, "gzip");
        assertEquals("gzip", header(first, "Content-Encoding"));
        assertEquals("W/\"v1\"", header(first, "ETag"));
        assertTrue(header(first, "Cache-Status").endsWith("stored"), header(first, "Cache-Status"));
        for (int i = 0; i < 2; i++) {
            // Stale: the cache asks with the stored validator, the origin answers 304 with its own.
            HttpResponse<byte[]> again = get(client, url, "gzip");
            assertTrue(header(again, "Cache-Status").contains("fwd-status=304"), header(again, "Cache-Status"));
            assertEquals("gzip", header(again, "Content-Encoding"));
            assertEquals("W/\"v1\"", header(again, "ETag"), "a gzip body never carries the plain body's strong ETag");
            assertArrayEquals(plain, HttpBodies.decode("gzip", again.body(), 1 << 20));
        }
        // The stored response kept the weak validator: the next revalidation sent it again.
        assertEquals(List.of("null", "W/\"v1\"", "W/\"v1\""), ifNoneMatch);

        HttpResponse<byte[]> none = get(client, url, null);
        assertNull(header(none, "Content-Encoding"));
        assertEquals("\"v1\"", header(none, "ETag"), "the plain variant keeps the strong ETag");
    }

    /**
     * A {@code 304} the compressor leaves alone (to a {@code HEAD}, or for a body too small to compress)
     * brings a compressed entry no strong tag back, with one compressor or two.
     */
    @ParameterizedTest
    @ValueSource(ints = {1, 2})
    void aCompressedCachedResponseKeepsItsWeakETagWhateverRevalidatesIt(int compressors) throws Exception {
        HttpServer origin = origin();
        org.microproxy.HttpProxyServerBootstrap b = TestBootstrap.bootstrap().withPort(0)
                .withHttpCache(org.microproxy.cache.HttpCache.builder()
                        .store(new org.microproxy.cache.MemoryCacheStore(8 << 20)).build());
        for (int i = 0; i < compressors; i++) b = b.plusFiltersSource(ResponseCompressor.create());
        HttpProxyServer proxy = b.start();
        closeables.add(proxy::abort);
        HttpClient client = TestSupport.client(proxy);
        for (String path : List.of("/revalidate", "/revalidate-tiny-304")) {
            String url = TestSupport.url(origin, path);
            HttpResponse<byte[]> first = get(client, url, "gzip");
            assertEquals("gzip", header(first, "Content-Encoding"));
            assertEquals("W/\"v1\"", header(first, "ETag"));
            HttpResponse<byte[]> head = client.send(HttpRequest.newBuilder(URI.create(url))
                    .method("HEAD", HttpRequest.BodyPublishers.noBody()).header("Accept-Encoding", "gzip").build(),
                    HttpResponse.BodyHandlers.ofByteArray());
            HttpResponse<byte[]> again = get(client, url, "gzip");
            for (HttpResponse<byte[]> r : List.of(head, again)) {
                assertTrue(header(r, "Cache-Status").contains("fwd-status=304"), header(r, "Cache-Status"));
                assertEquals("gzip", header(r, "Content-Encoding"));
                assertEquals("W/\"v1\"", header(r, "ETag"), path);
            }
            assertArrayEquals(first.body(), again.body());
        }
    }

    @Test
    void aRevalidatedPlainCachedResponseKeepsItsStrongETag() throws Exception {
        HttpServer origin = origin();
        HttpProxyServer proxy = TestBootstrap.bootstrap().withPort(0)
                .withHttpCache(org.microproxy.cache.HttpCache.builder()
                        .store(new org.microproxy.cache.MemoryCacheStore(8 << 20)).build())
                .plusFiltersSource(ResponseCompressor.create())
                .start();
        closeables.add(proxy::abort);
        HttpClient client = TestSupport.client(proxy);
        String url = TestSupport.url(origin, "/revalidate-png");

        // A type the compressor leaves alone: the client that allows gzip gets the plain body.
        HttpResponse<byte[]> first = get(client, url, "gzip");
        assertNull(header(first, "Content-Encoding"));
        assertEquals("\"v1\"", header(first, "ETag"));
        assertTrue(header(first, "Cache-Status").endsWith("stored"), header(first, "Cache-Status"));
        for (int i = 0; i < 2; i++) {
            HttpResponse<byte[]> again = get(client, url, "gzip");
            assertTrue(header(again, "Cache-Status").contains("fwd-status=304"), header(again, "Cache-Status"));
            assertNull(header(again, "Content-Encoding"));
            assertEquals("\"v1\"", header(again, "ETag"), "the server's own bytes keep its strong ETag");
            assertArrayEquals(Arrays.copyOf(BIG, 4096), again.body());
        }
        assertEquals(List.of("null", "\"v1\"", "\"v1\""), ifNoneMatch);
    }

    @ParameterizedTest
    @ValueSource(strings = {"off", "min_content_length 8192", "content_types image/png"})
    void anExchangeWithItsOwnCompressionSettingsBypassesTheCache(String override) throws Exception {
        ResponseCompressor.PerRoute config = switch (override) {
            case "off" -> ResponseCompressor.PerRoute.DISABLED;
            case "min_content_length 8192" -> ResponseCompressor.PerRoute.of(8192, null);
            default -> ResponseCompressor.PerRoute.of(null, List.of("image/png"));
        };
        HttpServer origin = origin();
        java.util.concurrent.atomic.AtomicBoolean routed = new java.util.concurrent.atomic.AtomicBoolean();
        HttpProxyServer proxy = TestBootstrap.bootstrap().withPort(0)
                .withHttpCache(org.microproxy.cache.HttpCache.builder()
                        .store(new org.microproxy.cache.MemoryCacheStore(8 << 20)).build())
                .plusFiltersSource(ResponseCompressor.create())
                .plusFiltersSource((request, flow) -> {
                    if (routed.get()) {
                        flow.setFilterConfig(ResponseCompressor.PerRoute.class, config);
                    }
                    return null;
                })
                .start();
        closeables.add(proxy::abort);
        HttpClient client = TestSupport.client(proxy);
        String url = TestSupport.url(origin, "/revalidate");
        byte[] plain = Arrays.copyOf(BIG, 4096);

        HttpResponse<byte[]> first = get(client, url, "gzip");
        assertEquals("gzip", header(first, "Content-Encoding"));
        assertEquals("W/\"v1\"", header(first, "ETag"));
        assertTrue(header(first, "Cache-Status").endsWith("stored"), header(first, "Cache-Status"));
        // The same URL under the route's own settings, which would not compress it: the cache is
        // neither asked nor filled, and the origin answers in full.
        routed.set(true);
        for (int i = 0; i < 2; i++) {
            HttpResponse<byte[]> bypassed = get(client, url, "gzip");
            assertEquals(200, bypassed.statusCode());
            assertEquals("MicroProxy; fwd=bypass; detail=route-compression", header(bypassed, "Cache-Status"));
            assertNull(header(bypassed, "Content-Encoding"));
            assertEquals("\"v1\"", header(bypassed, "ETag"));
            assertArrayEquals(plain, bypassed.body());
        }
        // A request for the cache's answer only gets none: 504, and the origin is not asked.
        HttpResponse<byte[]> onlyCached = client.send(HttpRequest.newBuilder(URI.create(url))
                .timeout(Duration.ofSeconds(20)).header("Accept-Encoding", "gzip")
                .header("Cache-Control", "only-if-cached").build(), HttpResponse.BodyHandlers.ofByteArray());
        assertEquals(504, onlyCached.statusCode());
        assertEquals("MicroProxy; fwd=bypass; detail=only-if-cached", header(onlyCached, "Cache-Status"));
        assertEquals(3, ifNoneMatch.size(), ifNoneMatch.toString());
        // Back under the compressor's own settings: the stored gzip variant is revalidated as before.
        routed.set(false);
        HttpResponse<byte[]> again = get(client, url, "gzip");
        assertTrue(header(again, "Cache-Status").contains("fwd-status=304"), header(again, "Cache-Status"));
        assertEquals("gzip", header(again, "Content-Encoding"));
        assertEquals("W/\"v1\"", header(again, "ETag"));
        assertArrayEquals(plain, HttpBodies.decode("gzip", again.body(), 1 << 20));
        assertEquals(List.of("null", "null", "null", "W/\"v1\""), ifNoneMatch, "the origin saw every request");
    }

    @ParameterizedTest
    @ValueSource(strings = {"br", "gzip", "deflate"})
    void anEmptyBodyWithoutContentLengthGetsNoCoding(String coding) throws Exception {
        HttpServer origin = origin();
        ResponseCompressor compressor = ResponseCompressor.create();
        HttpProxyServer proxy = proxy(compressor);
        HttpClient client = TestSupport.client(proxy);

        HttpResponse<byte[]> empty = get(client, TestSupport.url(origin, "/empty-chunked"), coding);
        assertEquals(200, empty.statusCode());
        assertNull(header(empty, "Content-Encoding"));
        assertEquals(0, empty.body().length);
        assertEquals(List.of("Accept-Encoding"), empty.headers().allValues("Vary"), "a body would have been compressed");

        // A body that is there, however short, is compressed: without Content-Length there is no minimum.
        HttpResponse<byte[]> one = get(client, TestSupport.url(origin, "/one-chunked"), coding);
        assertEquals(coding, header(one, "Content-Encoding"));
        assertArrayEquals(new byte[] {'x'}, HttpBodies.decode(coding, one.body(), 1 << 10));
        assertEquals(new ResponseCompressor.CodingStats(1, 1, 1, one.body().length),
                compressor.snapshot().codings().get(coding));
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
        HttpProxyServer proxy = TestBootstrap.bootstrap()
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

    private static DefaultHttpResponse head(int status, String type, String length) {
        DefaultHttpResponse head = new DefaultHttpResponse(HttpVersion.HTTP_1_1, HttpResponseStatus.valueOf(status));
        if (type != null) head.headers().set("Content-Type", type);
        if (length != null) head.headers().set("Content-Length", length);
        return head;
    }

    /** Runs {@code response} through a fresh exchange for a GET with {@code acceptEncoding}. */
    private static void respond(ResponseCompressor compressor, String acceptEncoding,
            org.microproxy.http.HttpResponse response) {
        HttpFilters f = filters(compressor, HttpMethod.GET, acceptEncoding);
        f.serverToProxyResponse(response);
        f.exchangeEnded(true);
    }

    @Test
    void aNotModifiedForAClientThatAcceptsACodingCarriesAWeakETag() {
        ResponseCompressor compressor = ResponseCompressor.create();
        // A 304 seldom says what it revalidates: the response held may be one this compressor compressed.
        DefaultHttpResponse bare = head(304, null, null);
        bare.headers().set("ETag", "\"v1\"");
        bare.headers().set("Accept-Ranges", "bytes");
        bare.headers().set("Repr-Digest", "sha-256=:AAAA:");
        respond(compressor, "gzip", bare);
        assertEquals("W/\"v1\"", bare.headers().get("ETag"));
        assertNull(bare.headers().get("Accept-Ranges"));
        assertNull(bare.headers().get("Repr-Digest"));
        assertNull(bare.headers().get("Content-Encoding"), "still a 304");
        assertNull(bare.headers().get("Content-Length"));

        DefaultHttpResponse typed = head(304, "text/html", null);
        typed.headers().set("ETag", "\"v2\"");
        respond(compressor, "br", typed);
        assertEquals("W/\"v2\"", typed.headers().get("ETag"));

        DefaultHttpResponse weak = head(304, null, null);
        weak.headers().set("ETag", "W/\"v3\"");
        respond(compressor, "gzip", weak);
        assertEquals("W/\"v3\"", weak.headers().get("ETag"));

        // Left strong when the client was sent the plain body, or the 304 itself rules compression out.
        DefaultHttpResponse noCoding = head(304, null, null);
        DefaultHttpResponse png = head(304, "image/png", null);
        DefaultHttpResponse noTransform = head(304, null, null);
        noTransform.headers().set("Cache-Control", "no-transform");
        DefaultHttpResponse encoded = head(304, null, null);
        encoded.headers().set("Content-Encoding", "br");
        DefaultHttpResponse tooShort = head(304, null, "29");
        for (DefaultHttpResponse r : List.of(noCoding, png, noTransform, encoded, tooShort)) {
            r.headers().set("ETag", "\"v1\"");
            r.headers().set("Accept-Ranges", "bytes");
            respond(compressor, r == noCoding ? "identity" : "gzip", r);
            assertEquals("\"v1\"", r.headers().get("ETag"), r.headers().toString());
            assertEquals("bytes", r.headers().get("Accept-Ranges"));
        }
        // Envoy counts a 304 as not compressed: it has no body.
        assertEquals(new ResponseCompressor.CodingStats(0, 6, 0, 0), compressor.snapshot().codings().get("gzip"));
    }

    @Test
    void noAcceptHeaderAndContentLengthTooSmallAreCountedAsEnvoyCountsThem() {
        ResponseCompressor compressor = ResponseCompressor.create();
        // Without Accept-Encoding: a response with a body long enough to compress counts, whatever its type...
        respond(compressor, null, head(200, "image/png", "4096"));
        respond(compressor, null, head(200, "text/plain", null));
        assertEquals(2, compressor.snapshot().noAcceptHeader());
        // ...but not one without a body, or one too short, which counts as too short instead.
        respond(compressor, null, head(304, "text/plain", null));
        respond(compressor, null, head(204, null, null));
        respond(compressor, null, head(200, "text/plain", "29"));
        respond(compressor, null, head(200, "text/plain", "0"));
        assertEquals(2, compressor.snapshot().noAcceptHeader());
        assertEquals(2, compressor.snapshot().contentLengthTooSmall());
        // Too short whatever the client accepts and whatever the type.
        respond(compressor, "zstd", head(200, "text/plain", "29"));
        respond(compressor, "gzip", head(200, "image/png", "29"));
        respond(compressor, "gzip", head(200, "text/plain", "30"));
        respond(compressor, "gzip", head(200, "text/plain", null));
        assertEquals(4, compressor.snapshot().contentLengthTooSmall());
        assertEquals(2, compressor.snapshot().noAcceptHeader());
        assertEquals(2, compressor.snapshot().codings().get("gzip").compressed());
    }

    @Test
    void aHeadWithoutContentLengthIsHeldUntilTheBodyShowsUp() {
        ResponseCompressor compressor = ResponseCompressor.create();
        assertEquals(1, filters(compressor, HttpMethod.GET, "gzip").responseBufferSizeInBytes(
                head(200, "text/plain", null)), "held for its first body bytes, as Envoy holds the headers");
        assertEquals(0, filters(compressor, HttpMethod.GET, "gzip").responseBufferSizeInBytes(
                head(200, "text/plain", "4096")), "the length is known");
        assertEquals(0, filters(compressor, HttpMethod.GET, null).responseBufferSizeInBytes(
                head(200, "text/plain", null)), "no coding to apply");
        assertEquals(0, filters(compressor, HttpMethod.GET, "gzip").responseBufferSizeInBytes(
                head(200, "image/png", null)));
        assertEquals(0, filters(compressor, HttpMethod.GET, "gzip").responseBufferSizeInBytes(
                head(304, "text/plain", null)));

        // The body was empty: the proxy hands over the whole response, which is left uncompressed.
        HttpFilters f = filters(compressor, HttpMethod.GET, "gzip");
        f.responseBufferSizeInBytes(head(200, "text/plain", null));
        FullHttpResponse empty = new DefaultFullHttpResponse(HttpVersion.HTTP_1_1, HttpResponseStatus.OK, new byte[0]);
        empty.headers().set("Content-Type", "text/plain");
        empty.headers().set("Content-Length", "0");
        assertSame(empty, f.serverToProxyResponse(empty));
        assertNull(empty.headers().get("Content-Encoding"));
        assertEquals("0", empty.headers().get("Content-Length"));
        assertEquals("Accept-Encoding", empty.headers().get("Vary"));
        assertEquals(new ResponseCompressor.CodingStats(0, 1, 0, 0), compressor.snapshot().codings().get("gzip"));
        assertEquals(0, compressor.snapshot().contentLengthTooSmall(), "the origin sent no Content-Length");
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
        assertNull(ResponseCompressor.choose(List.of("identity", "compress"), all));
        assertEquals("gzip", ResponseCompressor.choose(List.of("zstd", "gzip"), all), "zstd is the last by default");
        assertEquals("zstd", ResponseCompressor.choose(List.of("gzip;q=0.9", "zstd"), all));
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

    /**
     * For random {@code Accept-Encoding} fields and coding lists, the coding chosen is the one with the
     * highest quality value, ties going to the earlier coding, and none when every quality value is 0: the
     * quality value of a coding being its last element, gzip's that of {@code x-gzip} when it has none of its
     * own, and the wildcard's for the others.
     */
    @Test
    void theChosenCodingHasTheHighestQualityValue() {
        java.util.Random random = new java.util.Random(Long.getLong("compressor.seed", 2551));
        String[] names = {"br", "gzip", "deflate", "zstd", "x-gzip", "*", "identity", "compress", "BR", "Gzip"};
        String[] qs = {null, "1", "0", "0.5", "0.500", "0.001", "0.999", "1.000", "0.12", "2", "abc", "0.1234"};
        for (int round = 0; round < 5000; round++) {
            List<String> codings = new ArrayList<>(ResponseCompressor.CODINGS);
            java.util.Collections.shuffle(codings, random);
            codings = codings.subList(0, 1 + random.nextInt(codings.size()));
            List<String> accept = new ArrayList<>();
            int n = random.nextInt(7);
            for (int i = 0; i < n; i++) {
                String q = qs[random.nextInt(qs.length)];
                String param = q == null ? "" : (random.nextBoolean() ? ";q=" : " ; Q=") + q;
                accept.add(names[random.nextInt(names.length)] + param);
            }
            // The quality values, as the rules say, independently of the code under test.
            Map<String, Integer> last = new HashMap<>();
            Integer firstXGzip = null;
            for (String element : accept) {
                String[] parts = element.split(";", 2);
                String name = parts[0].strip().toLowerCase(Locale.ROOT);
                Integer q = parts.length == 1 ? Integer.valueOf(1000) : thousandths(parts[1]);
                if (q == null) continue;
                if (name.equals("x-gzip")) {
                    if (firstXGzip == null) firstXGzip = q;
                } else {
                    last.put(name, q);
                }
            }
            String expected = null;
            int best = 0;
            for (String coding : codings) {
                Integer q = last.containsKey(coding) ? last.get(coding)
                        : coding.equals("gzip") && firstXGzip != null ? firstXGzip : last.get("*");
                if (q != null && q > best) {
                    best = q;
                    expected = coding;
                }
            }
            assertEquals(expected, ResponseCompressor.choose(accept, codings), accept + " " + codings);
        }
    }

    /** {@code q=<value>}'s thousandths, or null when it is not a quality value. */
    private static Integer thousandths(String param) {
        String[] kv = param.split("=", 2);
        if (kv.length != 2 || !kv[0].strip().equalsIgnoreCase("q")) return null;
        java.math.BigDecimal v;
        try {
            v = new java.math.BigDecimal(kv[1].strip());
        } catch (NumberFormatException e) {
            return null;
        }
        if (v.scale() > 3 || v.signum() < 0 || v.compareTo(java.math.BigDecimal.ONE) > 0) return null;
        return v.movePointRight(3).intValueExact();
    }

    @Test
    void theBuilderRejectsBadSettings() {
        assertThrows(IllegalArgumentException.class, () -> ResponseCompressor.builder().codings());
        assertThrows(IllegalArgumentException.class, () -> ResponseCompressor.builder().codings("compress"));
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

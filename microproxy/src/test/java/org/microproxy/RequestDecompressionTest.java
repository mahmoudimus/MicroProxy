package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.sun.net.httpserver.HttpServer;
import io.github.mahmoudimus.http2.HeaderField;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.PrintStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.EnumSet;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.microproxy.extras.RequestMirror;
import org.microproxy.http.FullHttpRequest;
import org.microproxy.http.HttpBodies;
import org.microproxy.http.HttpContent;
import org.microproxy.http.HttpObject;
import org.microproxy.http.HttpRequest;
import org.microproxy.http.WebSocketFrame;
import org.microproxy.stats.Counter;
import org.microproxy.stats.StatsRegistry;
import org.microproxy.tls.CertificateAuthority;
import org.microproxy.tls.CertificateAuthorityMitmManager;
import org.microproxy.tls.SelfSignedSslContextSource;

/** Request decompression through the proxy: what filters and servers get, and what a client with a bad body gets. */
class RequestDecompressionTest {

    private static final byte[] PLAIN = "{\"name\": \"value\"}\n".repeat(3000).getBytes(StandardCharsets.US_ASCII);

    private final List<AutoCloseable> closeables = new ArrayList<>();
    private final RecordedFlows flows = new RecordedFlows();

    @AfterEach
    void tearDown() throws Exception {
        for (AutoCloseable c : closeables.reversed()) c.close();
    }

    private static byte[] gzip(byte[] plain) {
        try {
            return HttpBodies.encode("gzip", plain);
        } catch (IOException e) {
            throw new AssertionError(e);
        }
    }

    /** Zeros that compress to a thousandth of their size. */
    private static byte[] bomb() {
        return gzip(new byte[20 << 20]);
    }

    private HttpServer origin() {
        HttpServer origin = TestSupport.origin(TestSupport.echo());
        closeables.add(() -> origin.stop(0));
        return origin;
    }

    private static HttpProxyServerBootstrap decompressing() {
        return TestBootstrap.bootstrap().withRequestDecompression(RequestDecompression.create());
    }

    private HttpProxyServer start(HttpProxyServerBootstrap bootstrap) {
        HttpProxyServer proxy = bootstrap.withPort(0).plusActivityTracker(flows).withStats(StatsRegistry.builder().build()).start();
        closeables.add(proxy::abort);
        return proxy;
    }

    private static HttpResponse<String> post(HttpClient client, String url, byte[] body, String... headers) {
        java.net.http.HttpRequest.Builder b = java.net.http.HttpRequest.newBuilder(URI.create(url)).timeout(Duration.ofSeconds(60))
                .POST(java.net.http.HttpRequest.BodyPublishers.ofByteArray(body));
        for (int i = 0; i < headers.length; i += 2) b.header(headers[i], headers[i + 1]);
        return TestSupport.send(client, b.build());
    }

    private static long stat(HttpProxyServer proxy, String name) {
        return assertInstanceOf(Counter.class, proxy.getStats().get("request_decompressor." + name)).value();
    }

    private static void assertPlain(HttpResponse<String> response) {
        assertEquals(200, response.statusCode());
        String echo = response.body();
        assertEquals(new String(PLAIN, StandardCharsets.US_ASCII), TestSupport.echoedBody(echo));
        assertEquals(List.of(), TestSupport.echoedHeader(echo, "content-encoding"));
        assertEquals(List.of(), TestSupport.echoedHeader(echo, "content-length"));
        assertEquals(List.of("chunked"), TestSupport.echoedHeader(echo, "transfer-encoding"));
    }

    // ---- bodies that are decompressed ----------------------------------------------------------------

    @Test
    void theServerGetsThePlainBody() {
        HttpServer origin = origin();
        HttpProxyServer proxy = start(decompressing());
        byte[] body = gzip(PLAIN);
        HttpClient client = TestSupport.client(proxy);
        for (int i = 0; i < 2; i++) assertPlain(post(client, TestSupport.url(origin, "/"), body, "Content-Encoding", "gzip"));
        assertEquals(2, stat(proxy, "decompressed"));
        assertEquals(2L * body.length, stat(proxy, "total_compressed_bytes"));
        assertEquals(2L * PLAIN.length, stat(proxy, "total_uncompressed_bytes"));
        FlowRecord record = flows.await("a record", r -> r.responseCode() == 200);
        assertEquals(body.length, record.bytesReceived(), "the log has what the client sent");
        assertTrue(record.responseFlags().isEmpty());
    }

    @Test
    void itIsOffByDefaultAndLeavesOtherBodiesAlone() {
        HttpServer origin = origin();
        byte[] body = "not compressed at all".getBytes(StandardCharsets.US_ASCII);
        HttpResponse<String> off = post(TestSupport.client(start(TestBootstrap.bootstrap())), TestSupport.url(origin, "/"), body,
                "Content-Encoding", "gzip");
        assertEquals(List.of("gzip"), TestSupport.echoedHeader(off.body(), "content-encoding"));
        assertEquals("not compressed at all", TestSupport.echoedBody(off.body()));
        HttpProxyServer proxy = start(decompressing());
        HttpResponse<String> unknown = post(TestSupport.client(proxy), TestSupport.url(origin, "/"), body, "Content-Encoding", "gzip, dcb");
        assertEquals(List.of("gzip, dcb"), TestSupport.echoedHeader(unknown.body(), "content-encoding"));
        assertEquals(List.of("21"), TestSupport.echoedHeader(unknown.body(), "content-length"));
        assertEquals("not compressed at all", TestSupport.echoedBody(unknown.body()));
        assertEquals(1, stat(proxy, "not_decompressed"));
        assertEquals(0, stat(proxy, "decompressed"));
    }

    /** Filters that look at a request's body. */
    private final class Reading implements HttpFilters {
        final int buffer;
        final BlockingQueue<HttpRequest> heads = new LinkedBlockingQueue<>();
        final ByteArrayOutputStream seen = new ByteArrayOutputStream();

        Reading(int buffer) {
            this.buffer = buffer;
        }

        @Override
        public int requestBufferSizeInBytes(HttpRequest request) {
            return buffer;
        }

        @Override
        public org.microproxy.http.HttpResponse clientToProxyRequest(HttpObject o) {
            if (o instanceof HttpRequest head) heads.add(head);
            if (o instanceof HttpContent piece) seen.writeBytes(piece.content());
            return null;
        }
    }

    @ParameterizedTest
    @ValueSource(ints = {0, 1 << 20})
    void filtersSeeThePlainBody(int buffer) {
        HttpServer origin = origin();
        Reading filters = new Reading(buffer);
        List<HttpRequest> originals = new CopyOnWriteArrayList<>();
        HttpProxyServer proxy = start(decompressing().withFiltersSource(new HttpFiltersSourceAdapter() {
            @Override
            public HttpFilters filterRequest(HttpRequest original, FlowContext ctx) {
                originals.add(original);
                return filters;
            }
        }));
        HttpResponse<String> response = post(TestSupport.client(proxy), TestSupport.url(origin, "/"), gzip(PLAIN), "Content-Encoding", "gzip");
        assertArrayEquals(PLAIN, filters.seen.toByteArray());
        assertNull(originals.getFirst().headers().get("Content-Encoding"));
        HttpRequest head = filters.heads.remove();
        assertNull(head.headers().get("Content-Encoding"));
        if (buffer == 0) {
            assertPlain(response);
        } else {
            assertInstanceOf(FullHttpRequest.class, head);
            assertEquals(List.of("" + PLAIN.length), TestSupport.echoedHeader(response.body(), "content-length"));
            assertEquals(List.of(), TestSupport.echoedHeader(response.body(), "transfer-encoding"));
        }
    }

    @Test
    void aFiltersBufferIsForThePlainBody() {
        HttpServer origin = origin();
        HttpProxyServer proxy = start(decompressing().withFiltersSource((request, ctx) -> new Reading(PLAIN.length - 1)));
        assertEquals(413, post(TestSupport.client(proxy), TestSupport.url(origin, "/"), gzip(PLAIN), "Content-Encoding", "gzip").statusCode());
        assertEquals(0, stat(proxy, "too_large"), "the filter's limit, not the decompressor's");
        TestSupport.eventually("the decoders to be released", () -> stat(proxy, "total_compressed_bytes") > 0);
    }

    @Test
    void aMirrorGetsThePlainBody() throws Exception {
        HttpServer origin = origin();
        BlockingQueue<String> mirrored = new LinkedBlockingQueue<>();
        HttpServer mirror = TestSupport.origin(exchange -> {
            byte[] body = exchange.getRequestBody().readAllBytes();
            mirrored.add(exchange.getRequestHeaders().get("Content-Encoding") + " " + Arrays.equals(PLAIN, body));
            exchange.sendResponseHeaders(200, -1);
        });
        closeables.add(() -> mirror.stop(0));
        RequestMirror mirroring = RequestMirror.builder().target("http://127.0.0.1:" + mirror.getAddress().getPort()).build();
        HttpProxyServer proxy = start(decompressing().withFiltersSource(mirroring));
        assertEquals(200, post(TestSupport.client(proxy), TestSupport.url(origin, "/"), gzip(PLAIN), "Content-Encoding", "gzip").statusCode());
        assertEquals("null true", mirrored.poll(30, TimeUnit.SECONDS));
    }

    @Test
    void aRetrySendsThePlainBodyAgain() {
        List<String> got = new CopyOnWriteArrayList<>();
        HttpServer origin = TestSupport.origin(exchange -> {
            got.add(exchange.getRequestHeaders().get("Content-Encoding") + " "
                    + Arrays.equals(PLAIN, exchange.getRequestBody().readAllBytes()));
            exchange.sendResponseHeaders(got.size() == 1 ? 503 : 200, -1);
        });
        closeables.add(() -> origin.stop(0));
        HttpProxyServer proxy = start(decompressing().withRetryPolicy(retries(PLAIN.length)));
        assertEquals(200, post(TestSupport.client(proxy), TestSupport.url(origin, "/"), gzip(PLAIN), "Content-Encoding", "gzip").statusCode());
        assertEquals(List.of("null true", "null true"), got);
        // One over what is kept when it is plain is sent once.
        got.clear();
        HttpProxyServer less = start(decompressing().withRetryPolicy(retries(PLAIN.length - 1)));
        assertEquals(503, post(TestSupport.client(less), TestSupport.url(origin, "/"), gzip(PLAIN), "Content-Encoding", "gzip").statusCode());
        assertEquals(List.of("null true"), got);
    }

    private static RetryPolicy retries(int maxReplayBytes) {
        return RetryPolicy.builder().retryOn(RetryPolicy.RetryOn.FIVE_XX).retryNonIdempotent(true).maxReplayBytes(maxReplayBytes)
                .backoff(RetryBackoff.none()).build();
    }

    @Test
    void trailersFollowThePlainBody() throws Exception {
        BlockingQueue<String> got = new LinkedBlockingQueue<>();
        TestSupport.RawServer origin = server(got, "\r\nX-Sum: 1\r\n\r\n");
        HttpProxyServer proxy = start(decompressing());
        try (Socket client = connect(proxy)) {
            head(client, origin, "Content-Encoding: gzip\r\nTransfer-Encoding: chunked\r\nTrailer: X-Sum\r\n");
            chunk(client, gzip("hello".getBytes(StandardCharsets.US_ASCII)));
            write(client, "0\r\nX-Sum: 1\r\n\r\n");
            assertTrue(answer(client).startsWith("HTTP/1.1 200"));
        }
        String request = got.poll(30, TimeUnit.SECONDS);
        assertTrue(request.endsWith("\r\n\r\n5\r\nhello\r\n0\r\nX-Sum: 1\r\n\r\n"), request);
    }

    /** Whoever reads the whole body first: a filter, or the proxy to send it again. */
    @ParameterizedTest
    @EnumSource(How.class)
    void trailersAreKeptHoweverTheBodyIsRead(How how) throws Exception {
        BlockingQueue<String> got = new LinkedBlockingQueue<>();
        TestSupport.RawServer origin = server(got, "\r\nX-Sum: 1\r\n\r\n");
        HttpProxyServer proxy = start(how(how, decompressing()));
        try (Socket client = connect(proxy)) {
            head(client, origin, "Content-Encoding: gzip\r\nTransfer-Encoding: chunked\r\nTrailer: X-Sum\r\n");
            chunk(client, gzip("hello".getBytes(StandardCharsets.US_ASCII)));
            write(client, "0\r\nX-Sum: 1\r\n\r\n");
            assertTrue(answer(client).startsWith("HTTP/1.1 200"), how.toString());
        }
        String request = got.poll(30, TimeUnit.SECONDS);
        assertTrue(request.endsWith("\r\n\r\n5\r\nhello\r\n0\r\nX-Sum: 1\r\n\r\n"), request);
        assertFalse(request.toLowerCase(Locale.ROOT).contains("content-length"), request);
    }

    /** HTTP/1.0 has no chunks: the server gets a request of the version that has. */
    @Test
    void anHttp10RequestIsSentOnAsHttp11() throws Exception {
        BlockingQueue<String> got = new LinkedBlockingQueue<>();
        TestSupport.RawServer origin = server(got, "\r\n0\r\n\r\n");
        HttpProxyServer proxy = start(decompressing());
        byte[] body = gzip("hello".getBytes(StandardCharsets.US_ASCII));
        try (Socket client = connect(proxy)) {
            write(client, "POST http://127.0.0.1:" + origin.port() + "/ HTTP/1.0\r\nContent-Encoding: gzip\r\nContent-Length: "
                    + body.length + "\r\n\r\n");
            client.getOutputStream().write(body);
            String answer = new String(client.getInputStream().readAllBytes(), StandardCharsets.ISO_8859_1);
            assertTrue(answer.startsWith("HTTP/1."), answer);
            assertTrue(answer.contains(" 200 "), answer);
            assertFalse(answer.toLowerCase(Locale.ROOT).contains("chunked"), answer);
        }
        String request = got.poll(30, TimeUnit.SECONDS);
        assertTrue(request.startsWith("POST / HTTP/1.1\r\n"), request);
        assertTrue(request.endsWith("\r\n\r\n5\r\nhello\r\n0\r\n\r\n"), request);
    }

    /** The chunks hold a body in another transfer coding: it is not decompressed, and goes on as it came. */
    @ParameterizedTest
    @EnumSource(How.class)
    void aBodyInAnotherTransferCodingIsLeftAlone(How how) throws Exception {
        BlockingQueue<String> got = new LinkedBlockingQueue<>();
        TestSupport.RawServer origin = server(got, "\r\n0\r\n\r\n");
        HttpProxyServer proxy = start(how(how, decompressing()));
        byte[] body = gzip(HttpBodies.encode("br", "hello".getBytes(StandardCharsets.US_ASCII)));
        try (Socket client = connect(proxy)) {
            head(client, origin, "Content-Encoding: br\r\nTransfer-Encoding: gzip, chunked\r\n");
            chunk(client, body);
            write(client, "0\r\n\r\n");
            assertTrue(answer(client).startsWith("HTTP/1.1 200"), how.toString());
        }
        String request = got.poll(30, TimeUnit.SECONDS);
        String lower = request.toLowerCase(Locale.ROOT);
        assertTrue(lower.contains("content-encoding: br\r\n"), request);
        assertTrue(lower.contains("transfer-encoding: gzip, chunked\r\n"), request);
        assertFalse(lower.contains("content-length"), request);
        assertTrue(request.contains(new String(body, StandardCharsets.ISO_8859_1)), request);
        assertEquals(1, stat(proxy, "not_decompressed"));
    }

    /**
     * Over HTTP/2 a request whose Content-Length is 0 may still have trailers: once the request has been
     * read in full, they are sent. (Relayed as it comes, it keeps its Content-Length and loses them.)
     */
    @ParameterizedTest
    @EnumSource(value = How.class, names = "BUFFERED")
    void trailersOfAnEmptyBodyAreKept(How how) throws Exception {
        BlockingQueue<String> got = new LinkedBlockingQueue<>();
        TestSupport.RawServer origin = headAndChunks(got);
        HttpProxyServer proxy = start(how(how, decompressing().withHttp2Cleartext(true)
                .withReverseProxy("http://127.0.0.1:" + origin.port())));
        try (H2StreamClient client = H2StreamClient.cleartext(proxy.getListenAddress(), "a.test")) {
            H2StreamClient.Stream s = client.open(client.request("POST", "/", "content-length", "0"), false);
            s.trailers("x-sum", "1");
            assertEquals(200, s.status(), how.toString());
        }
        String request = got.poll(30, TimeUnit.SECONDS).toLowerCase(Locale.ROOT);
        assertTrue(request.endsWith("\r\n\r\n0\r\nx-sum: 1\r\n\r\n"), how + ": " + request);
        assertFalse(request.contains("content-length"), request);
    }

    /** An HTTP/1 origin: the request's head, and its chunks if it has them; answers 200 and closes. */
    private TestSupport.RawServer headAndChunks(BlockingQueue<String> got) {
        TestSupport.RawServer server = TestSupport.rawServer(s -> {
            InputStream in = s.getInputStream();
            String head = TestSupport.readUntil(in, "\r\n\r\n");
            String rest = head.toLowerCase(Locale.ROOT).contains("\r\ntransfer-encoding: chunked\r\n")
                    ? TestSupport.readUntil(in, "\r\n\r\n") : "";
            got.add(head + rest);
            s.getOutputStream().write("HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    .getBytes(StandardCharsets.US_ASCII));
        });
        closeables.add(server);
        return server;
    }

    /** HTTP/2 and HTTP/3 have no transfer codings: the server would take what is coded for the body. */
    @Test
    void aBodyInAnotherTransferCodingDoesNotGoToAnHttp2Server() throws Exception {
        H2TestOrigin.Options options = new H2TestOrigin.Options();
        options.cleartext = true;
        java.util.concurrent.atomic.AtomicInteger streams = new java.util.concurrent.atomic.AtomicInteger();
        H2TestOrigin origin = new H2TestOrigin(null, options, stream -> {
            streams.incrementAndGet();
            stream.respond(200, true);
        });
        closeables.add(origin);
        HttpProxyServer proxy = start(decompressing().withReverseProxy("h2c://127.0.0.1:" + origin.port()));
        try (Socket client = connect(proxy)) {
            write(client, "POST / HTTP/1.1\r\nHost: a.test\r\nTransfer-Encoding: gzip, chunked\r\n\r\n");
            chunk(client, gzip("hello".getBytes(StandardCharsets.US_ASCII)));
            write(client, "0\r\n\r\n");
            String answer = answer(client);
            assertTrue(answer.startsWith("HTTP/1.1 501 "), answer);
        }
        assertEquals(0, streams.get());
    }

    /** HTTP/1.1 needs a Host, which HTTP/1.0 may leave out. */
    @ParameterizedTest
    @ValueSource(strings = {"forward", "reverse", "reverse keeping the Host", "reverse to port 80 keeping the Host"})
    void anHttp10RequestWithoutAHostGetsOneAsHttp11(String mode) throws Exception {
        BlockingQueue<String> got = new LinkedBlockingQueue<>();
        TestSupport.RawServer origin = headAndChunks(got);
        boolean defaultPort = mode.contains("port 80");
        // (Port 80 is the origin's, as the resolver has it; the Host leaves the default port out.)
        String authority = defaultPort ? "a.test" : "127.0.0.1:" + origin.port();
        boolean reverse = !mode.equals("forward");
        HttpProxyServerBootstrap bootstrap = reverse ? decompressing().withReverseProxy("http://" + authority)
                .withKeepHostHeader(mode.endsWith("Host")) : decompressing();
        if (defaultPort) {
            bootstrap.withServerResolver((host, port) -> host.equals("a.test") && port == 80
                    ? new InetSocketAddress(InetAddress.getLoopbackAddress(), origin.port())
                    : new DefaultHostResolver().resolve(host, port));
        }
        HttpProxyServer proxy = start(bootstrap);
        byte[] body = gzip("hello".getBytes(StandardCharsets.US_ASCII));
        try (Socket client = connect(proxy)) {
            write(client, "POST " + (reverse ? "" : "http://" + authority) + "/ HTTP/1.0\r\nContent-Encoding: gzip\r\n"
                    + "Content-Length: " + body.length + "\r\n\r\n");
            client.getOutputStream().write(body);
            String answer = new String(client.getInputStream().readAllBytes(), StandardCharsets.ISO_8859_1);
            assertTrue(answer.contains(" 200 "), answer);
        }
        String request = got.poll(30, TimeUnit.SECONDS);
        assertTrue(request.startsWith("POST / HTTP/1.1\r\n"), request);
        assertTrue(request.toLowerCase(Locale.ROOT).contains("\r\nhost: " + authority + "\r\n"), request);
    }

    @Test
    void trailersAreRefusedAsWithoutIt() throws Exception {
        TestSupport.RawServer origin = server(new LinkedBlockingQueue<>(), "never");
        HttpProxyServer proxy = start(decompressing().withHeadersWithUnderscoresAction(HeadersWithUnderscoresAction.REJECT_REQUEST));
        try (Socket client = connect(proxy)) {
            head(client, origin, "Content-Encoding: gzip\r\nTransfer-Encoding: chunked\r\n");
            chunk(client, gzip("hello".getBytes(StandardCharsets.US_ASCII)));
            write(client, "0\r\nX_Sum: 1\r\n\r\n");
            assertTrue(answer(client).startsWith("HTTP/1.1 400"));
        }
        FlowRecord record = flows.await("a 400", r -> r.responseCode() == 400);
        assertEquals("unexpected_underscore", record.responseCodeDetails());
        assertEquals(0, stat(proxy, "malformed"));
    }

    @Test
    void aBodyIsRelayedAsItArrives() throws Exception {
        CountDownLatch first = new CountDownLatch(1);
        TestSupport.RawServer origin = TestSupport.rawServer(s -> {
            TestSupport.readUntil(s.getInputStream(), "\r\n\r\n");
            TestSupport.readUntil(s.getInputStream(), "rst");
            first.countDown();
            TestSupport.readUntil(s.getInputStream(), "second\r\n0\r\n\r\n");
            ok(s);
        });
        closeables.add(origin);
        HttpProxyServer proxy = start(decompressing());
        try (Socket client = connect(proxy)) {
            head(client, origin, "Content-Encoding: gzip\r\nTransfer-Encoding: chunked\r\nExpect: 100-continue\r\n");
            assertTrue(TestSupport.readUntil(client.getInputStream(), "\r\n\r\n").startsWith("HTTP/1.1 100"));
            ByteArrayOutputStream members = new ByteArrayOutputStream();
            members.writeBytes(gzip("fi".getBytes(StandardCharsets.US_ASCII)));
            members.writeBytes(gzip("rst".getBytes(StandardCharsets.US_ASCII)));
            chunk(client, members.toByteArray());
            assertTrue(first.await(30, TimeUnit.SECONDS), "before the next member is sent");
            chunk(client, gzip("second".getBytes(StandardCharsets.US_ASCII)));
            write(client, "0\r\n\r\n");
            assertTrue(answer(client).startsWith("HTTP/1.1 200"));
        }
    }

    // ---- bodies that are refused ---------------------------------------------------------------------

    /** How the body is read. */
    enum How { STREAMED, SEEN_BY_A_FILTER, BUFFERED, KEPT_FOR_RETRIES }

    private static HttpProxyServerBootstrap how(How how, HttpProxyServerBootstrap b) {
        return switch (how) {
            case STREAMED -> b;
            case SEEN_BY_A_FILTER -> b.withFiltersSource((request, ctx) -> HttpFilters.builder().onRequestBody(c -> { }).build());
            case BUFFERED -> b.withFiltersSource((request, ctx) -> HttpFilters.builder().bufferRequests(100 << 20).build());
            case KEPT_FOR_RETRIES -> b.withRetryPolicy(retries(100 << 20));
        };
    }

    @ParameterizedTest
    @EnumSource(How.class)
    void aBadBodyIsAnsweredAndTheServerNeverGetsItsEnd(How how) throws Exception {
        BlockingQueue<String> got = new LinkedBlockingQueue<>();
        TestSupport.RawServer origin = server(got, "\r\n0\r\n\r\n");
        HttpProxyServer proxy = start(how(how, decompressing()));
        byte[] good = gzip(PLAIN);
        byte[] badSum = good.clone();
        badSum[badSum.length - 5] ^= 1;
        refused(proxy, origin, badSum, 400, "Bad Request: the body's gzip checksum is wrong", "proxy_failure:bad_request");
        refused(proxy, origin, Arrays.copyOf(good, good.length - 1), 400, "Bad Request: the body's compressed data is cut short",
                "proxy_failure:bad_request");
        refused(proxy, origin, bomb(), 413, "Request Entity Too Large", "proxy_failure:request_too_large");
        assertEquals(2, stat(proxy, "malformed"));
        assertEquals(1, stat(proxy, "too_large"));
        assertEquals(3, stat(proxy, "decompressed"));
        String request;
        while ((request = got.poll()) != null) assertFalse(request.endsWith("\r\n0\r\n\r\n"), "the server got the end");
    }

    private void refused(HttpProxyServer proxy, TestSupport.RawServer origin, byte[] body, int status, String text, String details)
            throws Exception {
        flows.records.clear();
        try (Socket client = connect(proxy)) {
            head(client, origin, "Content-Encoding: gzip\r\nContent-Length: " + body.length + "\r\n");
            client.getOutputStream().write(body);
            client.getOutputStream().flush();
            String answer = new String(client.getInputStream().readAllBytes(), StandardCharsets.ISO_8859_1);
            assertTrue(answer.startsWith("HTTP/1.1 " + status), answer);
            assertTrue(answer.toLowerCase(Locale.ROOT).contains("\r\nconnection: close\r\n"), answer);
            assertTrue(answer.stripTrailing().endsWith(text), answer);
        }
        FlowRecord record = flows.await("a record", r -> r.responseCode() == status);
        assertEquals(details, record.responseCodeDetails());
        assertEquals(EnumSet.of(ResponseFlag.DOWNSTREAM_PROTOCOL_ERROR), record.responseFlags());
    }

    @Test
    void aFilterMayAnswerForTheFailure() {
        HttpServer origin = origin();
        List<ProxyFailure> failures = new CopyOnWriteArrayList<>();
        HttpProxyServer proxy = start(TestBootstrap.bootstrap()
                .withRequestDecompression(RequestDecompression.builder().maxDecompressedBytes(1000).build())
                .withFiltersSource((request, ctx) -> new HttpFilters() {
                    @Override
                    public org.microproxy.http.HttpResponse proxyToServerFailure(ProxyFailure failure) {
                        failures.add(failure);
                        return null;
                    }
                }));
        assertEquals(413, post(TestSupport.client(proxy), TestSupport.url(origin, "/"), gzip(PLAIN), "Content-Encoding", "gzip").statusCode());
        assertEquals(List.of(new ProxyFailure.RequestTooLarge(1000)), failures);
    }

    /** Too late for an answer: the connection ends without the rest of the response. */
    @Test
    void onceTheResponseHasStartedTheConnectionIsClosed() throws Exception {
        TestSupport.RawServer origin = TestSupport.rawServer(s -> {
            TestSupport.readUntil(s.getInputStream(), "first");
            TestSupport.write(s.getOutputStream(), "HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nstarted");
            s.getInputStream().readAllBytes();
        });
        closeables.add(origin);
        HttpProxyServer proxy = start(decompressing());
        try (Socket client = connect(proxy)) {
            head(client, origin, "Content-Encoding: gzip\r\nTransfer-Encoding: chunked\r\n");
            chunk(client, gzip("first".getBytes(StandardCharsets.US_ASCII)));
            TestSupport.readUntil(client.getInputStream(), "started");
            chunk(client, "what is no gzip member".getBytes(StandardCharsets.US_ASCII));
            int more;
            try {
                more = client.getInputStream().read();
            } catch (IOException e) {
                more = -1;
            }
            assertEquals(-1, more);
        }
        assertEquals(1, stat(proxy, "malformed"));
        assertEquals(EnumSet.of(ResponseFlag.DOWNSTREAM_PROTOCOL_ERROR),
                flows.await("a record", r -> true).responseFlags());
    }

    // ---- other protocols -----------------------------------------------------------------------------

    @Test
    void overHttp2OnBothSides() throws Exception {
        CertificateAuthority ca = CertificateAuthority.generate("Decompression Test CA");
        BlockingQueue<String> got = new LinkedBlockingQueue<>();
        AtomicInteger resets = new AtomicInteger();
        H2TestOrigin origin = new H2TestOrigin(ca.serverContext("localhost", "127.0.0.1"), s -> {
            byte[] body = s.readBody();
            if (s.reset) {
                resets.incrementAndGet();
                return;
            }
            List<String> names = s.headers.stream().map(HeaderField::name)
                    .filter(n -> n.equals("content-encoding") || n.equals("content-length") || n.equals("transfer-encoding")).toList();
            got.add(names + " " + Arrays.equals(PLAIN, body));
            s.respond(200, true);
        });
        closeables.add(origin);
        HttpProxyServer proxy = start(decompressing().withHttp2Upstream(true)
                .withManInTheMiddle(new CertificateAuthorityMitmManager(ca, ca.clientContext())));
        for (HttpClient client : List.of(Http2ProxyTest.h2Client(proxy, ca.clientContext()), TestSupport.client(proxy, ca.clientContext()))) {
            byte[] good = gzip(PLAIN);
            assertEquals(200, post(client, origin.url("/"), good, "Content-Encoding", "gzip").statusCode());
            assertEquals("[] true", got.poll(30, TimeUnit.SECONDS));
            HttpResponse<String> malformed = post(client, origin.url("/"), Arrays.copyOf(good, good.length - 1), "Content-Encoding", "gzip");
            assertEquals(400, malformed.statusCode());
            assertEquals(413, post(client, origin.url("/"), bomb(), "Content-Encoding", "gzip").statusCode());
            // The connections go on, to the client over HTTP/2 and to the server.
            assertEquals(200, post(client, origin.url("/"), good, "Content-Encoding", "gzip").statusCode());
            assertEquals("[] true", got.poll(30, TimeUnit.SECONDS));
            assertNull(got.poll(), "no end of a bad body");
        }
        TestSupport.eventually("a stream of a bad body to be reset", () -> resets.get() > 0);
    }

    @Test
    void overHttp3() throws Exception {
        HttpServer origin = origin();
        SelfSignedSslContextSource tls = new SelfSignedSslContextSource();
        HttpProxyServer proxy = start(decompressing().withReverseProxy("http://127.0.0.1:" + origin.getAddress().getPort())
                .withSslContextSource(tls).withHttp3(true));
        List<io.github.mahmoudimus.http3.HeaderField> gzip = List.of(new io.github.mahmoudimus.http3.HeaderField("content-encoding", "gzip"));
        byte[] good = gzip(PLAIN);
        try (H3TestClient client = H3TestClient.connect(new InetSocketAddress(TestSupport.LOOPBACK, proxy.getListenAddress().getPort()),
                "localhost", tls.getCertificate())) {
            H3TestClient.Response response = client.request("POST", "/", gzip, good, List.of());
            assertEquals(200, response.status());
            assertEquals(new String(PLAIN, StandardCharsets.US_ASCII), TestSupport.echoedBody(response.text()));
            assertEquals(List.of(), TestSupport.echoedHeader(response.text(), "content-encoding"));
            assertEquals(400, client.request("POST", "/", gzip, Arrays.copyOf(good, good.length - 1), List.of()).status());
            assertEquals(200, client.request("POST", "/", gzip, good, List.of()).status());
        }
        assertEquals(1, stat(proxy, "malformed"));
    }

    /** What goes through a tunnel is no body, whatever the request for it says. */
    @Test
    void tunnelsAreLeftAlone() throws Exception {
        HttpProxyServer proxy = start(decompressing().withHttp2Cleartext(true));
        try (WebSocketTestSupport.EchoServer server = new WebSocketTestSupport.EchoServer();
                H2StreamClient client = H2StreamClient.cleartext(proxy.getListenAddress(), "127.0.0.1:" + server.raw().port())) {
            H2StreamClient.Stream ws = client.open(client.webSocket("/", "content-encoding", "gzip"), false);
            assertEquals(200, ws.status());
            WebSocketTestSupport.sendFromClient(ws.out(), WebSocketFrame.text("ping"));
            assertEquals("echo:ping", WebSocketTestSupport.readFrame(ws.in()).payloadAsText());
        }
        TestSupport.RawServer origin = TestSupport.rawServer(s -> {
            TestSupport.readUntil(s.getInputStream(), "ping");
            TestSupport.write(s.getOutputStream(), "pong");
            s.getInputStream().readAllBytes();
        });
        closeables.add(origin);
        String authority = "127.0.0.1:" + origin.port();
        try (H2StreamClient client = H2StreamClient.cleartext(proxy.getListenAddress(), authority)) {
            H2StreamClient.Stream tunnel = client.open(List.of(new HeaderField(":method", "CONNECT"),
                    new HeaderField(":authority", authority), new HeaderField("content-encoding", "gzip")), false);
            assertEquals(200, tunnel.status());
            tunnel.out().write("ping".getBytes(StandardCharsets.US_ASCII));
            tunnel.out().flush();
            assertEquals("pong", new String(tunnel.in().readNBytes(4), StandardCharsets.US_ASCII));
        }
        assertEquals(0, stat(proxy, "decompressed"));
    }

    // ---- settings ------------------------------------------------------------------------------------

    @Test
    void propertiesTurnItOn(@TempDir Path dir) throws Exception {
        Path file = dir.resolve("p.properties");
        Files.writeString(file, "decompress_requests=true\ndecompress_requests_max_bytes=5000\ndecompress_requests_max_ratio=7\n"
                + "decompress_requests_ignore_no_transform=true\n");
        RequestDecompression settings = TestBootstrap.bootstrapFromFile(file).getRequestDecompression();
        assertEquals(5000, settings.maxDecompressedBytes());
        assertEquals(7, settings.maxRatio());
        assertTrue(settings.ignoreNoTransform());
        assertEquals(HttpBodies.DECODABLE, settings.codings());
        Files.writeString(file, "decompress_requests=true\n");
        assertEquals(RequestDecompression.create().toString(), TestBootstrap.bootstrapFromFile(file).getRequestDecompression().toString());
        for (String bad : List.of("decompress_requests_max_ratio=7", "decompress_requests=true\ndecompress_requests_max_bytes=0",
                "decompress_requests=true\ndecompress_requests_ignore_no_transform=yes")) {
            Files.writeString(file, bad + "\n");
            assertThrows(IllegalArgumentException.class, () -> TestBootstrap.bootstrapFromFile(file), bad);
        }
        Files.writeString(file, "");
        assertNull(TestBootstrap.bootstrapFromFile(file).getRequestDecompression());
    }

    private static RequestDecompression launched(String... args) throws IOException {
        return Launcher.parse(args, new PrintStream(OutputStream.nullOutputStream())).bootstrap().getRequestDecompression();
    }

    @Test
    void flagsTurnItOn(@TempDir Path dir) throws Exception {
        assertNull(launched());
        assertEquals(RequestDecompression.create().toString(), launched("--decompress-requests").toString());
        assertEquals(RequestDecompression.builder().maxDecompressedBytes(5000).maxRatio(7).ignoreNoTransform(true).build().toString(),
                launched("--decompress-requests", "--decompress-requests-max-bytes", "5000", "--decompress-requests-max-ratio", "7",
                        "--decompress-requests-ignore-no-transform").toString());
        assertThrows(IllegalArgumentException.class, () -> launched("--decompress-requests-max-ratio", "7"));
        assertThrows(IllegalArgumentException.class, () -> launched("--decompress-requests", "--decompress-requests-max-ratio", "x"));
        // Flags change what the file says, and only that.
        Path file = dir.resolve("p.properties");
        Files.writeString(file, "decompress_requests=true\ndecompress_requests_max_bytes=5000\n");
        RequestDecompression both = launched("--config", file.toString(), "--decompress-requests-max-ratio", "7");
        assertEquals(5000, both.maxDecompressedBytes());
        assertEquals(7, both.maxRatio());
    }

    // ---- raw clients and servers ---------------------------------------------------------------------

    /** A server that answers once the request ends with {@code end}, and tells what it got either way. */
    private TestSupport.RawServer server(BlockingQueue<String> got, String end) {
        TestSupport.RawServer server = TestSupport.rawServer(s -> {
            StringBuilder request = new StringBuilder();
            InputStream in = s.getInputStream();
            byte[] buf = new byte[8192];
            int n;
            try {
                while (request.indexOf(end, Math.max(0, request.length() - end.length())) < 0 && (n = in.read(buf)) >= 0) {
                    request.append(new String(buf, 0, n, StandardCharsets.ISO_8859_1));
                }
            } finally {
                got.add(request.toString());
            }
            ok(s);
        });
        closeables.add(server);
        return server;
    }

    private static void ok(Socket s) throws IOException {
        TestSupport.write(s.getOutputStream(), "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
    }

    private static Socket connect(HttpProxyServer proxy) throws IOException {
        Socket s = new Socket(TestSupport.LOOPBACK, proxy.getListenAddress().getPort());
        s.setSoTimeout(60_000);
        return s;
    }

    private static void write(Socket s, String text) throws IOException {
        s.getOutputStream().write(text.getBytes(StandardCharsets.ISO_8859_1));
        s.getOutputStream().flush();
    }

    private static void head(Socket client, TestSupport.RawServer origin, String fields) throws IOException {
        String authority = "127.0.0.1:" + origin.port();
        write(client, "POST http://" + authority + "/ HTTP/1.1\r\nHost: " + authority + "\r\n" + fields + "\r\n");
    }

    private static void chunk(Socket client, byte[] data) throws IOException {
        OutputStream out = client.getOutputStream();
        out.write((Integer.toHexString(data.length) + "\r\n").getBytes(StandardCharsets.US_ASCII));
        out.write(data);
        out.write("\r\n".getBytes(StandardCharsets.US_ASCII));
        out.flush();
    }

    private static String answer(Socket client) throws IOException {
        return TestSupport.readUntil(client.getInputStream(), "\r\n\r\n");
    }
}

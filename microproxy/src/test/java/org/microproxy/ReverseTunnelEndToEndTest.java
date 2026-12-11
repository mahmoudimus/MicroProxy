package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.sun.net.httpserver.HttpServer;
import io.github.mahmoudimus.http2.HeaderField;
import java.io.ByteArrayOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.lang.management.ManagementFactory;
import java.lang.management.MemoryMXBean;
import java.net.Socket;
import java.net.URI;
import java.net.http.HttpClient;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.time.Duration;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.TreeMap;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.stream.Stream;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.io.TempDir;
import org.microproxy.cache.HttpCache;
import org.microproxy.extras.ActivityLogger;
import org.microproxy.extras.LogFormat;
import org.microproxy.http.HttpObject;
import org.microproxy.http.HttpRequest;
import org.microproxy.tls.SelfSignedSslContextSource;
import org.microproxy.warc.WarcReader;
import org.microproxy.warc.WarcRecorder;

/**
 * Phase 1 of reverse tunnels (#94) end to end: a relay, an agent and an origin in one process
 * ({@link ReverseTunnelHarness}), with real users on the relay's listeners. Bodies stream both ways
 * at once and under flow control, response trailers cross, users on HTTP/1 and HTTP/2 (TLS or not)
 * are served, traffic resumes after the relay restarts, the agent's filters, cache, WARC recording
 * and access log apply to what crosses the tunnel, and the relay's user-side limits stop a request
 * before it reaches the tunnel. gRPC, WebSockets and HTTP/3 users have classes of their own
 * ({@link ReverseTunnelGrpcTest}, {@link ReverseTunnelWebSocketTest}, {@link ReverseTunnelHttp3Test}).
 */
@Timeout(value = 180, unit = TimeUnit.SECONDS)
class ReverseTunnelEndToEndTest {

    /** The host users name: the relay sends every request to its default backend, whatever the host. */
    static final String HOST = "notebooks.relay.test";
    private static final int MIB = 1 << 20;

    private final List<AutoCloseable> closing = new CopyOnWriteArrayList<>();
    private ReverseTunnelHarness tunnel;

    @TempDir
    Path dir;

    @AfterEach
    void tearDown() throws Exception {
        if (tunnel != null) tunnel.close();
        for (int i = closing.size() - 1; i >= 0; i--) closing.get(i).close();
    }

    // ---- origins -------------------------------------------------------------------------------

    /** Starts {@code origin}, closed after the test, and returns it as a target. */
    private String origin(HttpServer origin) {
        closing.add(() -> origin.stop(0));
        return "http://127.0.0.1:" + origin.getAddress().getPort();
    }

    /** The echo origin ({@link TestSupport#echo()}), counting its requests in {@code hits}. */
    private String echoOrigin(AtomicInteger hits) {
        return origin(TestSupport.origin(exchange -> {
            hits.incrementAndGet();
            TestSupport.echo().handle(exchange);
        }));
    }

    /** A raw HTTP/1.1 origin running {@code handler} on each connection, which it then closes. */
    private String rawOrigin(TestSupport.RawHandler handler) {
        TestSupport.RawServer origin = TestSupport.rawServer(handler);
        closing.add(origin);
        return "http://127.0.0.1:" + origin.port();
    }

    // ---- HTTP/1.1 on the wire ----------------------------------------------------------------

    /** One HTTP/1.1 response: status, fields (lower-case names), body and trailer fields. */
    record Response(int status, Map<String, String> headers, byte[] body, Map<String, String> trailers) {
        String text() {
            return new String(body, StandardCharsets.UTF_8);
        }
    }

    /** A user's connection to the relay's listener. */
    private Socket user() throws IOException {
        Socket s = new Socket(TestSupport.LOOPBACK, tunnel.userAddress().getPort());
        closing.add(s);
        s.setSoTimeout(30_000);
        return s;
    }

    /** Sends {@code request} (a whole message, CRLFs and all) to the relay and reads one response. */
    private Response exchange(String request) throws IOException {
        try (Socket s = user()) {
            TestSupport.write(s.getOutputStream(), request);
            return read(s.getInputStream());
        }
    }

    private Response get(String path) throws IOException {
        return exchange("GET " + path + " HTTP/1.1\r\nHost: " + HOST + "\r\n\r\n");
    }

    /** The fields of {@code lines} from index {@code from}, by lower-case name. */
    static Map<String, String> fields(String[] lines, int from) {
        Map<String, String> fields = new TreeMap<>();
        for (int i = from; i < lines.length; i++) {
            int colon = lines[i].indexOf(':');
            if (colon > 0) {
                fields.put(lines[i].substring(0, colon).strip().toLowerCase(Locale.ROOT),
                        lines[i].substring(colon + 1).strip());
            }
        }
        return fields;
    }

    /** Reads one response: a Content-Length or chunked body, and the trailer section of a chunked one. */
    static Response read(InputStream in) throws IOException {
        String head = TestSupport.readUntil(in, "\r\n\r\n");
        if (head.isEmpty()) throw new IOException("the connection closed without a response");
        String[] lines = head.split("\r\n");
        int status = Integer.parseInt(lines[0].split(" ")[1]);
        Map<String, String> headers = fields(lines, 1);
        String length = headers.get("content-length");
        ByteArrayOutputStream body = new ByteArrayOutputStream();
        Map<String, String> trailers = Map.of();
        if (length != null) {
            body.write(in.readNBytes(Integer.parseInt(length)));
        } else if ("chunked".equalsIgnoreCase(headers.get("transfer-encoding"))) {
            for (byte[] chunk; (chunk = readChunk(in)) != null; ) body.write(chunk);
            trailers = readTrailers(in);
        }
        return new Response(status, headers, body.toByteArray(), trailers);
    }

    /** Reads one chunk of a chunked body: its data, or null for the last chunk (the trailer section follows). */
    static byte[] readChunk(InputStream in) throws IOException {
        String line = TestSupport.readUntil(in, "\r\n");
        if (!line.endsWith("\r\n")) throw new EOFException("the connection ended inside a chunked body");
        line = line.strip();
        int semicolon = line.indexOf(';');
        int size = Integer.parseInt(semicolon < 0 ? line : line.substring(0, semicolon), 16);
        if (size == 0) return null;
        byte[] data = in.readNBytes(size);
        if (data.length < size || !TestSupport.readUntil(in, "\r\n").equals("\r\n")) {
            throw new EOFException("a chunk ended early");
        }
        return data;
    }

    /** Reads the trailer section after the last chunk, up to and with its empty line. */
    static Map<String, String> readTrailers(InputStream in) throws IOException {
        List<String> lines = new ArrayList<>();
        while (true) {
            String line = TestSupport.readUntil(in, "\r\n");
            if (!line.endsWith("\r\n")) throw new EOFException("the connection ended inside the trailers");
            if (line.equals("\r\n")) return fields(lines.toArray(String[]::new), 0);
            lines.add(line.strip());
        }
    }

    static void writeChunk(OutputStream out, byte[] data) throws IOException {
        out.write((Integer.toHexString(data.length) + "\r\n").getBytes(StandardCharsets.US_ASCII));
        out.write(data);
        out.write("\r\n".getBytes(StandardCharsets.US_ASCII));
        out.flush();
    }

    static String sha256(byte[] data) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(data));
        } catch (java.security.NoSuchAlgorithmException e) {
            throw new AssertionError(e);
        }
    }

    // ---- streaming bodies ----------------------------------------------------------------------

    /**
     * The user sends its body a piece at a time and reads the origin's answer to each piece before
     * it sends the next: the request body is still open while the response streams back, through
     * the relay, the tunnel and the agent, in both directions at once. The user and the origin speak
     * HTTP/2 (h2c), as gRPC's bidirectional streams do: an HTTP/1.1 hop on either end makes any
     * MicroProxy reverse proxy, a relay or not, send the whole request before it reads the response.
     */
    @Test
    void requestAndResponseBodiesStreamBothWaysAtOnce() throws Exception {
        List<String> pieces = new CopyOnWriteArrayList<>();
        H2TestOrigin.Options options = new H2TestOrigin.Options();
        options.cleartext = true;
        H2TestOrigin origin = new H2TestOrigin(null, options, stream -> {
            stream.respond(200, false, "content-type", "text/plain");
            for (byte[] piece; (piece = stream.read()) != null; ) {
                String text = new String(piece, StandardCharsets.UTF_8);
                pieces.add(text);
                stream.data(("echo:" + text + "\n").getBytes(StandardCharsets.UTF_8), false);
            }
            stream.data("end\n".getBytes(StandardCharsets.UTF_8), true);
        });
        closing.add(origin);
        tunnel = ReverseTunnelHarness.builder("h2c://127.0.0.1:" + origin.port())
                .relay(b -> b.withHttp2Cleartext(true)).start();

        try (H2StreamClient client = H2StreamClient.cleartext(tunnel.userAddress(), HOST)) {
            H2StreamClient.Stream stream = client.open(client.request("POST", "/duplex", "content-type", "text/plain"), false);
            for (int i = 1; i <= 5; i++) {
                String piece = "piece-" + i;
                stream.out().write(piece.getBytes(StandardCharsets.UTF_8));
                if (i == 1) assertEquals(200, stream.status());
                // The echo of this piece comes back before the user sends the next one.
                byte[] expected = ("echo:" + piece + "\n").getBytes(StandardCharsets.UTF_8);
                assertEquals(new String(expected, StandardCharsets.UTF_8),
                        new String(stream.in().readNBytes(expected.length), StandardCharsets.UTF_8));
                assertEquals(i, pieces.size());
            }
            stream.end();
            assertEquals("end\n", stream.text(), "the response ends once the request has");
            assertEquals(null, stream.awaitEnd());
        }
        assertEquals(List.of("piece-1", "piece-2", "piece-3", "piece-4", "piece-5"), pieces);
    }

    /**
     * 256 MiB from the user to the origin, whose reading stops at 16 MiB for a while: the user can
     * get only as far ahead as the flow-control windows and socket buffers on the way allow, and
     * the heap does not grow with the body. Then the rest arrives intact.
     */
    @Test
    void aLargeUploadIsStreamedUnderFlowControlAndTheHeapDoesNotGrowWithIt() throws Exception {
        long size = 256L * MIB;
        long pauseAt = 16L * MIB;
        // In flight while the origin reads nothing: every window and buffer between the two, which
        // are a few MiB each. A relay or agent that held the body would let the user send it all.
        long bound = 64L * MIB;
        AtomicLong received = new AtomicLong();
        CountDownLatch paused = new CountDownLatch(1);
        CountDownLatch resume = new CountDownLatch(1);
        String target = rawOrigin(socket -> {
            InputStream in = socket.getInputStream();
            String head = TestSupport.readUntil(in, "\r\n\r\n");
            long length = Long.parseLong(fields(head.split("\r\n"), 1).get("content-length"));
            MessageDigest sha = MessageDigest.getInstance("SHA-256");
            byte[] buffer = new byte[64 * 1024];
            for (long left = length; left > 0; ) {
                int n = in.read(buffer, 0, (int) Math.min(buffer.length, left));
                if (n < 0) throw new EOFException();
                sha.update(buffer, 0, n);
                left -= n;
                if (received.addAndGet(n) >= pauseAt && paused.getCount() > 0) {
                    paused.countDown();
                    resume.await();
                }
            }
            String answer = received.get() + " " + HexFormat.of().formatHex(sha.digest());
            TestSupport.write(socket.getOutputStream(), "HTTP/1.1 200 OK\r\nContent-Length: " + answer.length()
                    + "\r\nConnection: close\r\n\r\n" + answer);
            socket.getOutputStream().flush();
        });
        tunnel = ReverseTunnelHarness.builder(target).start();

        MemoryMXBean memory = ManagementFactory.getMemoryMXBean();
        System.gc();
        long baseline = memory.getHeapMemoryUsage().getUsed();
        AtomicLong sent = new AtomicLong();
        MessageDigest sentSha = MessageDigest.getInstance("SHA-256");
        Socket s = user();
        CompletableFuture<Void> upload = CompletableFuture.runAsync(() -> {
            try {
                OutputStream out = s.getOutputStream();
                TestSupport.write(out, "PUT /upload HTTP/1.1\r\nHost: " + HOST + "\r\nContent-Type: application/octet-stream\r\n"
                        + "Content-Length: " + size + "\r\n\r\n");
                byte[] block = new byte[256 * 1024];
                for (int i = 0; i < block.length; i++) block[i] = (byte) (i * 31 + 7);
                for (long off = 0; off < size; off += block.length) {
                    block[0] = (byte) (off >>> 18); // no two blocks alike
                    sentSha.update(block);
                    out.write(block);
                    sent.addAndGet(block.length);
                }
                out.flush();
            } catch (IOException e) {
                throw new java.io.UncheckedIOException(e);
            }
        }, java.util.concurrent.Executors.newVirtualThreadPerTaskExecutor());

        assertTrue(paused.await(60, TimeUnit.SECONDS), "the origin read " + pauseAt + " bytes");
        // The user stalls: its writes block once everything on the way is full.
        long ahead = 0;
        long last = -1;
        long since = System.nanoTime();
        long deadline = since + TimeUnit.SECONDS.toNanos(60);
        while (System.nanoTime() - since < TimeUnit.MILLISECONDS.toNanos(500)) {
            long now = sent.get();
            ahead = now - received.get();
            assertTrue(ahead <= bound, "the user got " + ahead + " bytes ahead of the origin");
            if (now != last) {
                last = now;
                since = System.nanoTime();
            }
            assertTrue(System.nanoTime() - deadline < 0, "the user never stalled; " + ahead + " bytes ahead");
            Thread.sleep(5);
        }
        assertTrue(sent.get() < size, "the user stalled before sending everything");
        System.gc();
        long grown = memory.getHeapMemoryUsage().getUsed() - baseline;
        assertTrue(grown < bound, "the heap grew by " + grown + " bytes with " + ahead + " bytes in flight");

        resume.countDown();
        upload.get(120, TimeUnit.SECONDS);
        Response r = read(s.getInputStream());
        assertEquals(200, r.status());
        assertEquals(size + " " + HexFormat.of().formatHex(sentSha.digest()), r.text(), "every byte, in order");
        System.out.println("[upload] " + size + " bytes; in flight while the origin paused: " + ahead
                + " bytes; heap growth then: " + grown + " bytes");
    }

    // ---- trailers --------------------------------------------------------------------------------

    /** An origin answering every request with a chunked body and two trailer fields. */
    private String trailersOrigin() {
        return rawOrigin(socket -> {
            TestSupport.readUntil(socket.getInputStream(), "\r\n\r\n");
            OutputStream out = socket.getOutputStream();
            TestSupport.write(out, "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\n"
                    + "Trailer: x-checksum, x-parts\r\nConnection: close\r\n\r\n");
            writeChunk(out, "hello".getBytes(StandardCharsets.UTF_8));
            writeChunk(out, " world".getBytes(StandardCharsets.UTF_8));
            TestSupport.write(out, "0\r\nx-checksum: " + sha256("hello world".getBytes(StandardCharsets.UTF_8))
                    + "\r\nx-parts: 2\r\n\r\n");
            out.flush();
        });
    }

    @Test
    void responseTrailersReachAnHttp1User() throws Exception {
        tunnel = ReverseTunnelHarness.builder(trailersOrigin()).start();
        Response r = exchange("GET /trailers HTTP/1.1\r\nHost: " + HOST + "\r\nTE: trailers\r\n\r\n");
        assertEquals(200, r.status());
        assertEquals("hello world", r.text());
        assertEquals(Map.of("x-checksum", sha256("hello world".getBytes(StandardCharsets.UTF_8)), "x-parts", "2"),
                r.trailers());
    }

    @Test
    void responseTrailersReachAnHttp2User() throws Exception {
        SelfSignedSslContextSource tls = new SelfSignedSslContextSource();
        tunnel = ReverseTunnelHarness.builder(trailersOrigin()).relay(b -> b.withSslContextSource(tls)).start();
        try (H2TestClient client = H2TestClient.directTls(tunnel.userAddress(), HOST, tls.getSslContext()).handshake()) {
            client.get(1, "/trailers", "te", "trailers");
            H2TestClient.Response r = client.response(1);
            assertEquals(200, r.status());
            assertEquals("hello world", r.text());
            assertEquals(List.of(new HeaderField("x-checksum", sha256("hello world".getBytes(StandardCharsets.UTF_8))),
                    new HeaderField("x-parts", "2")), r.trailers());
        }
    }

    // ---- users on HTTP/1 and HTTP/2 ------------------------------------------------------------

    @Test
    void usersOnAPlainListenerOverHttp1AndH2c() throws Exception {
        AtomicInteger hits = new AtomicInteger();
        tunnel = ReverseTunnelHarness.builder(echoOrigin(hits)).relay(b -> b.withHttp2Cleartext(true)).start();

        Response r = exchange("POST /h1 HTTP/1.1\r\nHost: " + HOST + "\r\nContent-Length: 7\r\n\r\nh1 body");
        assertEquals(200, r.status());
        assertTrue(r.text().startsWith("method: POST\n"), r.text());
        assertEquals("/h1", TestSupport.echoedUri(r.text()));
        assertEquals("h1 body", TestSupport.echoedBody(r.text()));

        try (H2TestClient client = H2TestClient.cleartext(tunnel.userAddress(), HOST).handshake()) {
            client.headers(1, client.request("POST", "/h2c", "content-length", "8"), false);
            client.data(1, "h2c body".getBytes(StandardCharsets.UTF_8), true);
            H2TestClient.Response h2 = client.response(1);
            assertEquals(200, h2.status());
            assertEquals("/h2c", TestSupport.echoedUri(h2.text()));
            assertEquals("h2c body", TestSupport.echoedBody(h2.text()));
        }
        assertEquals(2, hits.get());
    }

    @Test
    void usersOnATlsListenerOverHttp1AndHttp2() throws Exception {
        AtomicInteger hits = new AtomicInteger();
        SelfSignedSslContextSource tls = new SelfSignedSslContextSource();
        tunnel = ReverseTunnelHarness.builder(echoOrigin(hits)).relay(b -> b.withSslContextSource(tls)).start();
        for (HttpClient.Version version : List.of(HttpClient.Version.HTTP_1_1, HttpClient.Version.HTTP_2)) {
            HttpClient client = HttpClient.newBuilder().version(version).sslContext(tls.getSslContext()).build();
            String path = "/tls/" + version;
            java.net.http.HttpResponse<String> r = TestSupport.send(client, java.net.http.HttpRequest.newBuilder(
                    URI.create("https://localhost:" + tunnel.userAddress().getPort() + path))
                    .POST(java.net.http.HttpRequest.BodyPublishers.ofString("body over " + version)).build());
            assertEquals(200, r.statusCode());
            assertEquals(version, r.version());
            assertEquals(path, TestSupport.echoedUri(r.body()));
            assertEquals("body over " + version, TestSupport.echoedBody(r.body()));
        }
        assertEquals(2, hits.get());
    }

    // ---- reconnects ------------------------------------------------------------------------------

    /**
     * The agent redials the address it was given, the relay's tunnel port over TLS, with nothing of
     * the test's in between; the new relay takes that port back.
     */
    @Test
    void afterTheRelayRestartsTheAgentReconnectsAndTrafficResumes() throws Exception {
        AtomicInteger hits = new AtomicInteger();
        tunnel = ReverseTunnelHarness.builder(echoOrigin(hits)).start();
        int port = tunnel.tunnelPort();
        assertEquals(URI.create("https://localhost:" + port), tunnel.agentRelay(),
                "the agent dials the relay's tunnel port itself");
        assertEquals("/before", TestSupport.echoedUri(get("/before").text()));

        tunnel.restartRelay();

        assertEquals(port, tunnel.tunnelPort(), "the new relay listens where the agent redials");
        assertEquals(1, tunnel.agentsConnected());
        Response r = get("/after");
        assertEquals(200, r.status());
        assertEquals("/after", TestSupport.echoedUri(r.text()));
        assertEquals(2, hits.get());
    }

    // ---- the agent's features ----------------------------------------------------------------

    /**
     * Requests from the relay are served by the agent as by any reverse proxy: its filter adds a
     * field the origin sees, its HTTP cache answers a repeated request, its WARC recorder records
     * the exchanges and its access log has a line for each.
     */
    @Test
    void theAgentsFiltersCacheWarcRecordingAndAccessLogApplyToTunnelledRequests() throws Exception {
        AtomicInteger cachedHits = new AtomicInteger();
        String target = origin(TestSupport.origin(exchange -> {
            if (exchange.getRequestURI().getPath().equals("/cached")) {
                exchange.getRequestBody().readAllBytes();
                byte[] body = ("origin answer " + cachedHits.incrementAndGet()).getBytes(StandardCharsets.UTF_8);
                exchange.getResponseHeaders().set("Cache-Control", "max-age=600");
                exchange.sendResponseHeaders(200, body.length);
                exchange.getResponseBody().write(body);
                exchange.close();
            } else {
                TestSupport.echo().handle(exchange);
            }
        }));
        WarcRecorder warc = WarcRecorder.builder(dir).build();
        List<String> accessLog = new CopyOnWriteArrayList<>();
        HttpFiltersSource addField = new HttpFiltersSourceAdapter() {
            @Override
            public HttpFilters filterRequest(HttpRequest originalRequest, FlowContext ctx) {
                return new HttpFiltersAdapter(originalRequest, ctx) {
                    @Override
                    public org.microproxy.http.HttpResponse clientToProxyRequest(HttpObject o) {
                        if (o instanceof HttpRequest r) r.headers().set("x-agent-filter", "on");
                        return null;
                    }
                };
            }
        };
        tunnel = ReverseTunnelHarness.builder(target).agent(b -> b.withFiltersSource(addField).plusFiltersSource(warc)
                .withHttpCache(HttpCache.builder().build())
                .plusActivityTracker(ActivityLogger.builder()
                        .format(LogFormat.envoy("%REQ(:METHOD)% %REQ(:PATH)% %RESPONSE_CODE%"))
                        .sink(accessLog::add).build())).start();
        tunnel.agent().closeOnStop(warc);

        Response filtered = get("/filtered");
        assertEquals(200, filtered.status());
        assertEquals(List.of("on"), TestSupport.echoedHeader(filtered.text(), "x-agent-filter"));
        assertEquals("origin answer 1", get("/cached").text());
        assertEquals("origin answer 1", get("/cached").text(), "the agent's cache answered");
        assertEquals(1, cachedHits.get());

        // Lines are written as exchanges end, which may be after the user has its response: in any order.
        ReverseTunnelHarness.await("three access-log lines", () -> accessLog.size() == 3);
        assertEquals(List.of("GET /cached 200", "GET /cached 200", "GET /filtered 200"), accessLog.stream().sorted().toList());

        ReverseTunnelHarness.await("the WARC records", () -> warc.recordedExchanges() >= 2);
        tunnel.agent().stop(); // closes the recorder once its exchanges are written
        List<WarcReader.Record> records = new ArrayList<>();
        try (Stream<Path> files = Files.list(dir)) {
            for (Path file : files.filter(p -> p.toString().endsWith(".warc.gz")).sorted().toList()) {
                try (WarcReader reader = WarcReader.open(file)) {
                    for (WarcReader.Record r; (r = reader.next()) != null; ) records.add(r);
                }
            }
        }
        WarcReader.Record response = records.stream()
                .filter(r -> r.type().equals("response") && r.field("WARC-Target-URI").endsWith("/filtered"))
                .findFirst().orElseThrow(() -> new AssertionError("no response record for /filtered in "
                        + records.stream().map(r -> r.type() + " " + r.field("WARC-Target-URI")).toList()));
        String block = new String(response.block(), StandardCharsets.UTF_8);
        assertTrue(block.startsWith("HTTP/1.1 200"), block);
        assertTrue(block.contains("uri: /filtered\n") && block.contains("h:x-agent-filter: on\n"), block);
        assertTrue(records.stream().anyMatch(r -> r.type().equals("request")
                && r.field("WARC-Target-URI").endsWith("/filtered")), "a request record for /filtered");
    }

    // ---- the relay's user-side limits ------------------------------------------------------------

    @Test
    void anOversizeRequestHeaderIs431AtTheRelayAndNeverReachesTheAgent() throws Exception {
        AtomicInteger hits = new AtomicInteger();
        tunnel = ReverseTunnelHarness.builder(echoOrigin(hits)).relay(b -> b.withMaxHeaderSize(4096)).start();
        Response r = exchange("GET /big HTTP/1.1\r\nHost: " + HOST + "\r\nx-big: " + "a".repeat(8192) + "\r\n\r\n");
        assertEquals(431, r.status());
        assertEquals(0, hits.get());
        assertEquals(0, tunnel.activeStreams());
        // A request within the limit still crosses.
        assertEquals("/small", TestSupport.echoedUri(get("/small").text()));
        assertEquals(1, hits.get());
    }

    @Test
    void aRequestHeadThatIsNotFinishedInTimeIs408AtTheRelay() throws Exception {
        AtomicInteger hits = new AtomicInteger();
        tunnel = ReverseTunnelHarness.builder(echoOrigin(hits))
                .relay(b -> b.withRequestHeadTimeout(Duration.ofMillis(500))).start();
        try (Socket s = user()) {
            // A head that never ends: the relay answers once the head timeout is over.
            TestSupport.write(s.getOutputStream(), "GET /slow HTTP/1.1\r\nHost: " + HOST + "\r\nx-part: 1\r\n");
            s.getOutputStream().flush();
            Response r = read(s.getInputStream());
            assertEquals(408, r.status());
            assertEquals(-1, s.getInputStream().read(), "and closes the connection");
        }
        assertEquals(0, hits.get());
        assertEquals("/quick", TestSupport.echoedUri(get("/quick").text()));
    }
}

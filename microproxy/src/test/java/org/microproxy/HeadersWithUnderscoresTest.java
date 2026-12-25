package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.microproxy.MetricsAssertions.awaitValue;
import static org.microproxy.MetricsAssertions.value;
import static org.microproxy.TestSupport.echoedHeader;

import com.sun.net.httpserver.HttpServer;
import com.sun.net.httpserver.HttpsServer;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.microproxy.http.HttpObject;
import org.microproxy.http.HttpRequest;
import org.microproxy.http.LastHttpContent;
import org.microproxy.stats.StatsRegistry;
import org.microproxy.tls.CertificateAuthority;
import org.microproxy.tls.CertificateAuthorityMitmManager;
import org.microproxy.tls.SelfSignedSslContextSource;

/**
 * {@link HeadersWithUnderscoresAction}: request headers whose names contain an underscore pass
 * ({@code ALLOW}), are removed before anything else sees the request ({@code DROP_HEADER}), or get
 * the request refused with {@code 400} ({@code REJECT_REQUEST}), over HTTP/1, HTTP/2 and HTTP/3.
 */
@Timeout(value = 60, unit = TimeUnit.SECONDS)
class HeadersWithUnderscoresTest {

    private static final String DROPPED = "http.us.downstream_rq_headers_with_underscores_dropped";
    private static final String REJECTED = "http.us.downstream_rq_headers_with_underscores_rejected";

    private final SelfSignedSslContextSource tls = new SelfSignedSslContextSource();
    private final AtomicInteger originHits = new AtomicInteger();
    private final RecordedFlows flows = new RecordedFlows();
    /** The header names (lower-cased) the trackers' requestReceivedFromClient saw, request by request. */
    private final List<List<String>> trackerSaw = new CopyOnWriteArrayList<>();
    /** The header names (lower-cased) the filters' original request had, request by request. */
    private final List<List<String>> filtersSaw = new CopyOnWriteArrayList<>();
    private HttpServer origin;
    private HttpProxyServer proxy;

    @BeforeEach
    void startOrigin() {
        origin = TestSupport.origin(exchange -> {
            originHits.incrementAndGet();
            TestSupport.echo().handle(exchange);
        });
    }

    @AfterEach
    void tearDown() {
        if (proxy != null) proxy.abort();
        origin.stop(0);
    }

    private static List<String> names(HttpRequest request) {
        List<String> names = new ArrayList<>();
        request.headers().forEach(e -> names.add(e.getKey().toLowerCase(Locale.ROOT)));
        return names;
    }

    /** A forward proxy with metrics, a tracker and a filter that note what they see; HTTP/1 and h2c on one listener. */
    private HttpProxyServerBootstrap bootstrap() {
        return TestBootstrap.bootstrap().withPort(0).withName("us").withMetrics(true)
                .plusActivityTracker(flows)
                .plusActivityTracker(new ActivityTrackerAdapter() {
                    @Override
                    public void requestReceivedFromClient(FlowContext flowContext, HttpRequest request) {
                        trackerSaw.add(names(request));
                    }
                })
                .withFiltersSource(new HttpFiltersSourceAdapter() {
                    @Override
                    public HttpFilters filterRequest(HttpRequest originalRequest, FlowContext ctx) {
                        filtersSaw.add(names(originalRequest));
                        return null;
                    }
                });
    }

    private HttpProxyServer start(HeadersWithUnderscoresAction action) {
        proxy = bootstrap().withHeadersWithUnderscoresAction(action).withHttp2Cleartext(true).start();
        return proxy;
    }

    private HttpProxyServer startHttp3(HeadersWithUnderscoresAction action) {
        proxy = bootstrap().withHeadersWithUnderscoresAction(action).withSslContextSource(tls).withHttp3(true).start();
        return proxy;
    }

    private String authority() {
        return "127.0.0.1:" + origin.getAddress().getPort();
    }

    /** An HTTP/1.1 proxy request with {@code headers} (name, value, ...). */
    private HttpResponse<String> http1(String... headers) {
        HttpClient client = TestSupport.client(proxy);
        java.net.http.HttpRequest.Builder b = java.net.http.HttpRequest.newBuilder(
                URI.create(TestSupport.url(origin, "/h1"))).timeout(Duration.ofSeconds(20));
        for (int i = 0; i < headers.length; i += 2) b.header(headers[i], headers[i + 1]);
        return TestSupport.send(client, b.build());
    }

    private H2TestClient h2() throws IOException {
        return H2TestClient.cleartext(proxy.getListenAddress(), authority()).handshake();
    }

    private H3TestClient h3() throws Exception {
        H3TestClient.Options options = new H3TestClient.Options();
        options.authority = authority();
        InetSocketAddress address = new InetSocketAddress(TestSupport.LOOPBACK, proxy.getListenAddress().getPort());
        return H3TestClient.connect(address, "localhost", tls.getCertificate(), options);
    }

    /** An HTTP/3 proxy request for {@code path} with {@code headers} (name, value, ...). */
    private H3TestClient.Response h3Get(H3TestClient client, String path, String... headers) throws IOException {
        List<io.github.mahmoudimus.http3.HeaderField> head = new ArrayList<>(List.of(
                new io.github.mahmoudimus.http3.HeaderField(":method", "GET"),
                new io.github.mahmoudimus.http3.HeaderField(":scheme", "http"),
                new io.github.mahmoudimus.http3.HeaderField(":authority", authority()),
                new io.github.mahmoudimus.http3.HeaderField(":path", path)));
        for (int i = 0; i < headers.length; i += 2) {
            head.add(new io.github.mahmoudimus.http3.HeaderField(headers[i], headers[i + 1]));
        }
        return client.readResponse(client.send(head, true));
    }

    private FlowRecord rejectedRecord(FlowRecord.Kind kind) {
        return flows.await("a 400 " + kind.label() + " record", r -> r.kind() == kind && r.responseCode() == 400);
    }

    private static void assertRefusedForAnUnderscore(FlowRecord record) {
        assertEquals("unexpected_underscore", record.responseCodeDetails(), record.toString());
        assertTrue(record.responseFlags().contains(ResponseFlag.DOWNSTREAM_PROTOCOL_ERROR), record.toString());
        assertEquals(ResponseSource.PROXY, record.source());
        // The access log keeps what the client sent.
        assertEquals("1.2.3.4", record.request().headers().get("X_Forwarded_For"), record.toString());
    }

    @Test
    void allowForwardsUnderscoredHeadersUntouched() {
        start(HeadersWithUnderscoresAction.ALLOW);
        HttpResponse<String> r = http1("X_Forwarded_For", "1.2.3.4", "X-Forwarded-For", "5.6.7.8");
        assertEquals(200, r.statusCode(), r.body());
        assertEquals(List.of("1.2.3.4"), echoedHeader(r.body(), "x_forwarded_for"));
        assertEquals(List.of("5.6.7.8"), echoedHeader(r.body(), "x-forwarded-for"));
        assertTrue(trackerSaw.getFirst().contains("x_forwarded_for"), trackerSaw.toString());
        assertTrue(filtersSaw.getFirst().contains("x_forwarded_for"), filtersSaw.toString());
        assertEquals(0, value(proxy.getStats(), DROPPED));
        assertEquals(0, value(proxy.getStats(), REJECTED));
    }

    @Test
    void aForwardProxyForwardsThemByDefault() {
        proxy = bootstrap().start();
        assertEquals(List.of("1"), echoedHeader(http1("X_A", "1").body(), "X_A"));
        assertEquals(0, value(proxy.getStats(), DROPPED));
    }

    /** The servers behind it, and the rules on headers, are the operator's: a client must not name a header past them. */
    @Test
    void aReverseProxyDropsThemByDefaultOnEveryProtocol() throws Exception {
        proxy = bootstrap().withReverseProxy("http://" + authority()).withHttp2Cleartext(true).start();
        String head = "GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\nX_Forwarded_User: admin\r\nX-B: 2\r\n\r\n";
        String answer = TestSupport.rawExchange(proxy.getListenAddress(), head);
        assertTrue(answer.startsWith("HTTP/1.1 200"), answer);
        assertEquals(List.of(), echoedHeader(TestSupport.echoedBody(answer.replace("\r\n", "\n")), "X_Forwarded_User"));
        assertEquals(List.of("2"), echoedHeader(TestSupport.echoedBody(answer.replace("\r\n", "\n")), "X-B"));
        try (H2TestClient c = h2()) {
            c.get(1, "/", "x_forwarded_user", "admin", "x-b", "2");
            String echoed = c.response(1).text();
            assertEquals(List.of(), echoedHeader(echoed, "x_forwarded_user"));
            assertEquals(List.of("2"), echoedHeader(echoed, "x-b"));
        }
        awaitValue(proxy.getStats(), DROPPED, 2);
        filtersSaw.forEach(names -> assertFalse(names.contains("x_forwarded_user"), names.toString()));
        proxy.abort();
        proxy = bootstrap().withReverseProxy("http://" + authority()).withSslContextSource(tls).withHttp3(true).start();
        try (H3TestClient c = h3()) {
            assertEquals(List.of(), echoedHeader(h3Get(c, "/", "x_forwarded_user", "admin").text(), "x_forwarded_user"));
        }
        awaitValue(proxy.getStats(), DROPPED, 1);
    }

    @Test
    void aReverseProxysTrailersLoseThemToo() throws Exception {
        BlockingQueue<String> saw = new LinkedBlockingQueue<>();
        try (TestSupport.RawServer raw = recordingOrigin(saw, new AtomicInteger())) {
            proxy = bootstrap().withReverseProxy("http://127.0.0.1:" + raw.port()).start();
            String response = TestSupport.rawExchange(proxy.getListenAddress(), "POST /t HTTP/1.1\r\nHost: x\r\n"
                    + "Connection: close\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\nx_b: 1\r\nX-Keep: yes\r\n\r\n");
            assertTrue(response.startsWith("HTTP/1.1 200"), response);
            String seen = saw.poll(20, TimeUnit.SECONDS);
            assertTrue(seen.contains("X-Keep: yes"), seen);
            assertNoUnderscoredField(seen);
        }
    }

    @Test
    void whatTheOperatorSaysWinsInAReverseProxy() throws Exception {
        proxy = bootstrap().withReverseProxy("http://" + authority())
                .withHeadersWithUnderscoresAction(HeadersWithUnderscoresAction.ALLOW).start();
        String answer = TestSupport.rawExchange(proxy.getListenAddress(),
                "GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\nX_A: 1\r\n\r\n");
        assertEquals(List.of("1"), echoedHeader(TestSupport.echoedBody(answer.replace("\r\n", "\n")), "X_A"));
    }

    /** Asking for the default behaviour by its name does not take the protection away. */
    @Test
    void aPresetDoesNotAllowThemInAReverseProxy() throws Exception {
        for (ProtocolPolicy preset : List.of(ProtocolPolicy.defaults(), ProtocolPolicy.littleProxy())) {
            proxy = bootstrap().withReverseProxy("http://" + authority()).onAllProtocols(p -> p.preset(preset)).start();
            String answer = TestSupport.rawExchange(proxy.getListenAddress(),
                    "GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\nX_A: 1\r\n\r\n");
            assertEquals(List.of(), echoedHeader(TestSupport.echoedBody(answer.replace("\r\n", "\n")), "X_A"));
            proxy.abort();
        }
    }

    @Test
    void dropRemovesThemBeforeTheTrackersFiltersAndServerSeeTheRequest() {
        start(HeadersWithUnderscoresAction.DROP_HEADER);
        HttpResponse<String> r = http1("X_Forwarded_For", "1.2.3.4", "x_other", "a", "x_other", "b", "_", "c",
                "X-Forwarded-For", "5.6.7.8", "X-Keep", "yes");
        assertEquals(200, r.statusCode(), r.body());
        assertEquals(List.of(), echoedHeader(r.body(), "x_forwarded_for"));
        assertEquals(List.of(), echoedHeader(r.body(), "x_other"));
        assertEquals(List.of(), echoedHeader(r.body(), "_"));
        // Names without an underscore are untouched.
        assertEquals(List.of("5.6.7.8"), echoedHeader(r.body(), "x-forwarded-for"));
        assertEquals(List.of("yes"), echoedHeader(r.body(), "x-keep"));
        for (List<String> seen : List.of(trackerSaw.getFirst(), filtersSaw.getFirst())) {
            assertTrue(seen.stream().noneMatch(n -> n.contains("_")), seen.toString());
            assertTrue(seen.contains("x-forwarded-for") && seen.contains("x-keep"), seen.toString());
        }
        FlowRecord record = flows.await(FlowRecord.Kind.HTTP1);
        assertEquals(200, record.responseCode());
        assertTrue(names(record.request()).stream().noneMatch(n -> n.contains("_")), record.toString());
        // One per field removed: X_Forwarded_For, x_other twice and _.
        assertEquals(4, value(proxy.getStats(), DROPPED));
        assertEquals(0, value(proxy.getStats(), REJECTED));
    }

    @Test
    void dropOverHttp2AndHttp3() throws Exception {
        start(HeadersWithUnderscoresAction.DROP_HEADER);
        try (H2TestClient c = h2()) {
            c.get(1, "/h2", "x_forwarded_for", "1.2.3.4", "x-keep", "yes");
            H2TestClient.Response r = c.response(1);
            assertEquals(200, r.status(), r.text());
            assertEquals(List.of(), echoedHeader(r.text(), "x_forwarded_for"));
            assertEquals(List.of("yes"), echoedHeader(r.text(), "x-keep"));
            // The pseudo-headers did their work: the right server, path and Host.
            assertEquals("/h2", TestSupport.echoedUri(r.text()));
            assertEquals(List.of(authority()), echoedHeader(r.text(), "host"));
        }
        assertEquals(1, value(proxy.getStats(), DROPPED));
        proxy.abort();

        startHttp3(HeadersWithUnderscoresAction.DROP_HEADER);
        try (H3TestClient c = h3()) {
            H3TestClient.Response r = h3Get(c, "/h3", "x_forwarded_for", "1.2.3.4", "x-keep", "yes");
            assertEquals(200, r.status(), r.text());
            assertEquals(List.of(), echoedHeader(r.text(), "x_forwarded_for"));
            assertEquals(List.of("yes"), echoedHeader(r.text(), "x-keep"));
            assertEquals("/h3", TestSupport.echoedUri(r.text()));
        }
        assertEquals(1, value(proxy.getStats(), DROPPED));
        assertEquals(0, value(proxy.getStats(), REJECTED));
    }

    @Test
    void rejectAnswers400OverHttp1BeforeTheTrackersAndFilters() {
        start(HeadersWithUnderscoresAction.REJECT_REQUEST);
        HttpResponse<String> r = http1("X_Forwarded_For", "1.2.3.4");
        assertEquals(400, r.statusCode(), r.body());
        assertEquals(List.of("close"), r.headers().allValues("connection"));
        assertRefusedForAnUnderscore(rejectedRecord(FlowRecord.Kind.HTTP1));
        assertEquals(1, value(proxy.getStats(), REJECTED));
        assertEquals(0, value(proxy.getStats(), DROPPED));
        assertEquals(1, value(proxy.getStats(), "http.us.downstream_rq_4xx"));
        assertEquals(1, value(proxy.getStats(), "http.us.downstream_rq_response_flag.DPE"));
        assertEquals(List.of(), trackerSaw, "the trackers never saw the request");
        assertEquals(List.of(), filtersSaw, "the filters were never made");
        assertEquals(0, originHits.get());

        // A request whose header names have no underscore is served.
        HttpResponse<String> ok = http1("X-Forwarded-For", "1.2.3.4");
        assertEquals(200, ok.statusCode(), ok.body());
        assertEquals(List.of("1.2.3.4"), echoedHeader(ok.body(), "x-forwarded-for"));
        assertEquals(1, value(proxy.getStats(), REJECTED));
        assertEquals(1, originHits.get());
    }

    @Test
    void rejectAnswers400OnAnHttp2StreamAndTheConnectionGoesOn() throws Exception {
        start(HeadersWithUnderscoresAction.REJECT_REQUEST);
        try (H2TestClient c = h2()) {
            c.get(1, "/refused", "x_forwarded_for", "1.2.3.4");
            assertEquals(400, c.response(1).status());
            c.get(3, "/served", "x-forwarded-for", "1.2.3.4");
            H2TestClient.Response ok = c.response(3);
            assertEquals(200, ok.status(), ok.text());
            assertEquals("/served", TestSupport.echoedUri(ok.text()));
        }
        FlowRecord record = flows.await("a 400 HTTP/2 record",
                r -> r.kind() == FlowRecord.Kind.HTTP2 && r.responseCode() == 400);
        assertEquals("unexpected_underscore", record.responseCodeDetails(), record.toString());
        assertTrue(record.responseFlags().contains(ResponseFlag.DOWNSTREAM_PROTOCOL_ERROR), record.toString());
        assertEquals("1.2.3.4", record.request().headers().get("x_forwarded_for"), record.toString());
        assertEquals(1, value(proxy.getStats(), REJECTED));
        assertEquals(1, originHits.get(), "only the second stream reached the server");
        assertEquals(1, trackerSaw.size(), trackerSaw.toString());
        assertEquals(1, filtersSaw.size(), filtersSaw.toString());
    }

    @Test
    void rejectAnswers400OnAnHttp3Stream() throws Exception {
        startHttp3(HeadersWithUnderscoresAction.REJECT_REQUEST);
        try (H3TestClient c = h3()) {
            assertEquals(400, h3Get(c, "/refused", "x_forwarded_for", "1.2.3.4").status());
            H3TestClient.Response ok = h3Get(c, "/served", "x-forwarded-for", "1.2.3.4");
            assertEquals(200, ok.status(), ok.text());
            assertEquals("/served", TestSupport.echoedUri(ok.text()));
        }
        FlowRecord record = flows.await("a 400 HTTP/3 record",
                r -> r.kind() == FlowRecord.Kind.HTTP3 && r.responseCode() == 400);
        assertEquals("unexpected_underscore", record.responseCodeDetails(), record.toString());
        assertTrue(record.responseFlags().contains(ResponseFlag.DOWNSTREAM_PROTOCOL_ERROR), record.toString());
        awaitValue(proxy.getStats(), REJECTED, 1);
        assertEquals(1, originHits.get(), "only the second request reached the server");
    }

    @Test
    void eachProtocolFollowsItsOwnPolicy() throws Exception {
        // HTTP/1 refuses, HTTP/2 drops; both on the same listener.
        proxy = bootstrap().withHttp2Cleartext(true)
                .onHttp1(p -> p.headersWithUnderscoresAction(HeadersWithUnderscoresAction.REJECT_REQUEST))
                .onHttp2(p -> p.headersWithUnderscoresAction(HeadersWithUnderscoresAction.DROP_HEADER))
                .start();
        assertEquals(400, http1("x_a", "1").statusCode());
        try (H2TestClient c = h2()) {
            c.get(1, "/h2", "x_a", "1");
            H2TestClient.Response r = c.response(1);
            assertEquals(200, r.status(), r.text());
            assertEquals(List.of(), echoedHeader(r.text(), "x_a"));
        }
        StatsRegistry stats = proxy.getStats();
        assertEquals(1, value(stats, REJECTED));
        assertEquals(1, value(stats, DROPPED));
    }

    @Test
    void requestsInsideAnInterceptedSessionAreCoveredToo() {
        CertificateAuthority originCa = CertificateAuthority.generate("Underscore Origin CA");
        CertificateAuthority proxyCa = CertificateAuthority.generate("Underscore Proxy CA");
        HttpsServer secure = TestSupport.httpsOrigin(originCa.serverContext("127.0.0.1"), TestSupport.echo());
        try {
            proxy = bootstrap().withHeadersWithUnderscoresAction(HeadersWithUnderscoresAction.DROP_HEADER)
                    .withManInTheMiddle(new CertificateAuthorityMitmManager(proxyCa, originCa.clientContext())).start();
            HttpClient client = TestSupport.client(proxy, proxyCa.clientContext());
            HttpResponse<String> r = TestSupport.send(client, java.net.http.HttpRequest.newBuilder(
                            URI.create(TestSupport.url(secure, "/mitm"))).timeout(Duration.ofSeconds(20))
                    .header("X_Forwarded_For", "1.2.3.4").header("X-Keep", "yes").build());
            assertEquals(200, r.statusCode(), r.body());
            assertEquals(List.of(), echoedHeader(r.body(), "x_forwarded_for"));
            assertEquals(List.of("yes"), echoedHeader(r.body(), "x-keep"));
            assertEquals(1, value(proxy.getStats(), DROPPED));
        } finally {
            secure.stop(0);
        }
    }

    @Test
    void withoutAnyUnderscoreNothingIsCounted() throws Exception {
        start(HeadersWithUnderscoresAction.REJECT_REQUEST);
        assertEquals(200, http1("X-Forwarded-For", "1.2.3.4", "X-Value", "a_b").statusCode(),
                "an underscore in a value is no matter");
        try (H2TestClient c = h2()) {
            c.get(1, "/h2", "x-value", "a_b");
            assertEquals(200, c.response(1).status());
        }
        assertEquals(0, value(proxy.getStats(), REJECTED));
        assertEquals(0, value(proxy.getStats(), DROPPED));
        assertFalse(flows.records.stream().anyMatch(r -> r.responseCode() == 400), flows.records.toString());
    }

    // ---------------------------------------------------------------------------------------
    // Request trailers: checked as Envoy's codecs check every header block
    // ---------------------------------------------------------------------------------------

    /**
     * A raw HTTP/1.1 origin: each request it reads (head, chunks and trailer lines, as they came,
     * up to the end of the trailers or to where the proxy closed the connection) goes into {@code
     * saw}; complete ones are answered {@code 200}.
     */
    private static TestSupport.RawServer recordingOrigin(BlockingQueue<String> saw, AtomicInteger accepts) {
        return TestSupport.rawServer(s -> {
            accepts.incrementAndGet();
            s.setSoTimeout(20_000);
            InputStream in = s.getInputStream();
            while (true) {
                StringBuilder seen = new StringBuilder();
                boolean complete = readRequest(in, seen);
                if (!seen.isEmpty()) saw.add(seen.toString());
                if (!complete) return;
                TestSupport.write(s.getOutputStream(), "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
            }
        });
    }

    /** Reads one request into {@code seen}; false if the connection ended first. */
    private static boolean readRequest(InputStream in, StringBuilder seen) throws IOException {
        boolean chunked = false;
        while (true) {
            String line = TestSupport.readUntil(in, "\r\n");
            seen.append(line);
            if (!line.endsWith("\r\n")) return false;
            if (line.equals("\r\n")) break;
            String lower = line.toLowerCase(Locale.ROOT);
            chunked |= lower.startsWith("transfer-encoding:") && lower.contains("chunked");
        }
        if (!chunked) return true;
        while (true) {
            String size = TestSupport.readUntil(in, "\r\n");
            seen.append(size);
            if (!size.endsWith("\r\n")) return false;
            int n = Integer.parseInt(size.strip(), 16);
            if (n == 0) break;
            byte[] data = in.readNBytes(n + 2);
            seen.append(new String(data, StandardCharsets.ISO_8859_1));
            if (data.length < n + 2) return false;
        }
        while (true) {
            String trailer = TestSupport.readUntil(in, "\r\n");
            seen.append(trailer);
            if (!trailer.endsWith("\r\n")) return false;
            if (trailer.equals("\r\n")) return true;
        }
    }

    /** A chunked HTTP/1.1 proxy request to {@code origin} whose body {@code abc} ends with {@code trailerLines}. */
    private static String chunkedPost(TestSupport.RawServer origin, String trailerLines) {
        String authority = "127.0.0.1:" + origin.port();
        return "POST http://" + authority + "/t HTTP/1.1\r\nHost: " + authority + "\r\nConnection: close\r\n"
                + "Transfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n" + trailerLines + "\r\n";
    }

    private static io.github.mahmoudimus.http2.HeaderField h2Field(String name, String value) {
        return new io.github.mahmoudimus.http2.HeaderField(name, value);
    }

    /** POSTs {@code abc} on {@code streamId}, ending it with trailers {@code x_forwarded_for} and {@code x-keep}. */
    private static void postWithTrailers(H2TestClient c, int streamId) throws IOException {
        c.headers(streamId, c.request("POST", "/t", "content-type", "text/plain"), false);
        c.data(streamId, "abc".getBytes(StandardCharsets.US_ASCII), false);
        c.headers(streamId, List.of(h2Field("x_forwarded_for", "1.2.3.4"), h2Field("x-keep", "yes")), true);
    }

    private static void assertNoUnderscoredField(String seen) {
        String lower = seen.toLowerCase(Locale.ROOT);
        assertFalse(lower.contains("x_forwarded_for") || lower.contains("x_b:"), seen);
    }

    @Test
    void dropRemovesUnderscoredRequestTrailersOverHttp1() throws Exception {
        BlockingQueue<String> saw = new LinkedBlockingQueue<>();
        try (TestSupport.RawServer raw = recordingOrigin(saw, new AtomicInteger())) {
            start(HeadersWithUnderscoresAction.DROP_HEADER);
            String response = TestSupport.rawExchange(proxy.getListenAddress(),
                    chunkedPost(raw, "X_Forwarded_For: 1.2.3.4\r\nx_b: 1\r\nX-Keep: yes\r\n"));
            assertTrue(response.startsWith("HTTP/1.1 200"), response);
            String seen = saw.poll(20, TimeUnit.SECONDS);
            assertNotNull(seen, "the origin got the request");
            assertTrue(seen.contains("3\r\nabc\r\n0\r\nX-Keep: yes\r\n\r\n"), seen);
            assertNoUnderscoredField(seen);
        }
        assertEquals(200, flows.await(FlowRecord.Kind.HTTP1).responseCode());
        // One per trailer field removed: X_Forwarded_For and x_b.
        assertEquals(2, value(proxy.getStats(), DROPPED));
        assertEquals(0, value(proxy.getStats(), REJECTED));
    }

    @Test
    void rejectRefusesARequestWhoseTrailersHaveOneOverHttp1() throws Exception {
        BlockingQueue<String> saw = new LinkedBlockingQueue<>();
        try (TestSupport.RawServer raw = recordingOrigin(saw, new AtomicInteger())) {
            start(HeadersWithUnderscoresAction.REJECT_REQUEST);
            String response = TestSupport.rawExchange(proxy.getListenAddress(),
                    chunkedPost(raw, "X_Forwarded_For: 1.2.3.4\r\nX-Keep: yes\r\n"));
            assertTrue(response.startsWith("HTTP/1.1 400"), response);
            assertTrue(response.toLowerCase(Locale.ROOT).contains("\r\nconnection: close\r\n"), response);
            // The head and body had gone on; the request was cut off before its trailers.
            String seen = saw.poll(20, TimeUnit.SECONDS);
            assertNotNull(seen, "the origin got the request head");
            assertNoUnderscoredField(seen);
            assertFalse(seen.contains("\r\n0\r\n"), "the request never ended: " + seen);
        }
        FlowRecord record = rejectedRecord(FlowRecord.Kind.HTTP1);
        assertEquals("unexpected_underscore", record.responseCodeDetails(), record.toString());
        assertTrue(record.responseFlags().contains(ResponseFlag.DOWNSTREAM_PROTOCOL_ERROR), record.toString());
        assertFalse(record.responseFlags().contains(ResponseFlag.DOWNSTREAM_CONNECTION_TERMINATION), record.toString());
        assertEquals(ResponseSource.PROXY, record.source());
        assertEquals(1, value(proxy.getStats(), REJECTED));
        assertEquals(0, value(proxy.getStats(), DROPPED));
        assertEquals(1, value(proxy.getStats(), "http.us.downstream_rq_4xx"));
    }

    @Test
    void requestTrailersOverHttp2() throws Exception {
        BlockingQueue<String> saw = new LinkedBlockingQueue<>();
        AtomicInteger accepts = new AtomicInteger();
        try (TestSupport.RawServer raw = recordingOrigin(saw, accepts)) {
            String authority = "127.0.0.1:" + raw.port();
            start(HeadersWithUnderscoresAction.DROP_HEADER);
            try (H2TestClient c = H2TestClient.cleartext(proxy.getListenAddress(), authority).handshake()) {
                postWithTrailers(c, 1);
                assertEquals(200, c.response(1).status());
            }
            String seen = saw.poll(20, TimeUnit.SECONDS);
            assertNotNull(seen, "the origin got the request");
            assertTrue(seen.toLowerCase(Locale.ROOT).contains("\r\n0\r\nx-keep: yes\r\n\r\n"), seen);
            assertNoUnderscoredField(seen);
            assertEquals(1, value(proxy.getStats(), DROPPED));
            proxy.abort();

            start(HeadersWithUnderscoresAction.REJECT_REQUEST);
            try (H2TestClient c = H2TestClient.cleartext(proxy.getListenAddress(), authority).handshake()) {
                postWithTrailers(c, 1);
                assertEquals(400, c.response(1).status());
                // The connection carries on.
                c.get(3, "/served");
                assertEquals(200, c.response(3).status());
            }
            for (String request = saw.poll(20, TimeUnit.SECONDS); request != null && !request.startsWith("GET");
                    request = saw.poll(20, TimeUnit.SECONDS)) {
                assertNoUnderscoredField(request);
                assertFalse(request.contains("\r\n0\r\n"), "the refused request never ended: " + request);
            }
        }
        FlowRecord record = flows.await("a 400 HTTP/2 record",
                r -> r.kind() == FlowRecord.Kind.HTTP2 && r.responseCode() == 400);
        assertEquals("unexpected_underscore", record.responseCodeDetails(), record.toString());
        assertTrue(record.responseFlags().contains(ResponseFlag.DOWNSTREAM_PROTOCOL_ERROR), record.toString());
        assertEquals(1, value(proxy.getStats(), REJECTED));
    }

    @Test
    void requestTrailersOnAFullDuplexHttp2Exchange() throws Exception {
        // HTTP/2 at both ends: the request body is relayed on a thread of its own while the
        // response comes back.
        BlockingQueue<String> originTrailers = new LinkedBlockingQueue<>();
        List<String> origin = new ArrayList<>();
        try (H2TestOrigin h2Origin = new H2TestOrigin(Http2UpstreamTest.originContext(), s -> {
            s.readBody();
            List<String> names = new ArrayList<>();
            s.trailers.forEach(f -> names.add(f.name()));
            // (A stream the proxy reset ends as if complete, without trailers.)
            originTrailers.add(s.reset ? "reset" : String.join(",", names));
            s.respond(200, true, "content-type", "text/plain");
        })) {
            String target = "localhost:" + h2Origin.port();
            for (HeadersWithUnderscoresAction action : List.of(HeadersWithUnderscoresAction.DROP_HEADER,
                    HeadersWithUnderscoresAction.REJECT_REQUEST)) {
                if (proxy != null) proxy.abort();
                proxy = Http2UpstreamTest.mitm().withHttp2(true).withName("us").withMetrics(true)
                        .plusActivityTracker(flows).withHeadersWithUnderscoresAction(action).start();
                try (H2TestClient c = H2TestClient.connect(proxy.getListenAddress(), target,
                        Http2UpstreamTest.proxyCa.clientContext()).handshake()) {
                    postWithTrailers(c, 1);
                    assertEquals(action == HeadersWithUnderscoresAction.DROP_HEADER ? 200 : 400, c.response(1).status());
                }
                // What the origin's stream ended with (the client may have its answer first).
                origin.add(originTrailers.poll(20, TimeUnit.SECONDS));
            }
        }
        // The first request reached the origin with x-keep alone; the second was reset before its
        // trailers went on.
        assertEquals(List.of("x-keep", "reset"), origin);
        FlowRecord record = flows.await("a 400 HTTP/2 record",
                r -> r.kind() == FlowRecord.Kind.HTTP2 && r.responseCode() == 400);
        assertEquals("unexpected_underscore", record.responseCodeDetails(), record.toString());
        assertTrue(record.responseFlags().contains(ResponseFlag.DOWNSTREAM_PROTOCOL_ERROR), record.toString());
        assertEquals(1, value(proxy.getStats(), REJECTED));
    }

    @Test
    void requestTrailersOfABufferedRequestAndOfOneWhoseBodyFiltersSee() throws Exception {
        BlockingQueue<String> saw = new LinkedBlockingQueue<>();
        AtomicInteger accepts = new AtomicInteger();
        List<String> filterTrailers = new CopyOnWriteArrayList<>();
        try (TestSupport.RawServer raw = recordingOrigin(saw, accepts)) {
            // A filter source that buffers each request: refused once its trailers are read, before
            // the server is ever contacted.
            proxy = bootstrap().withHeadersWithUnderscoresAction(HeadersWithUnderscoresAction.REJECT_REQUEST)
                    .withFiltersSource(new HttpFiltersSourceAdapter() {
                        @Override
                        public int getMaximumRequestBufferSizeInBytes() {
                            return 1 << 20;
                        }
                    }).start();
            String response = TestSupport.rawExchange(proxy.getListenAddress(),
                    chunkedPost(raw, "X_Forwarded_For: 1.2.3.4\r\n"));
            assertTrue(response.startsWith("HTTP/1.1 400"), response);
            assertEquals(0, accepts.get(), "the server was never contacted");
            assertEquals(1, value(proxy.getStats(), REJECTED));
            FlowRecord record = rejectedRecord(FlowRecord.Kind.HTTP1);
            assertEquals("unexpected_underscore", record.responseCodeDetails(), record.toString());
            proxy.abort();

            // A filter that sees the body's pieces sees the trailers with the field removed.
            proxy = bootstrap().withHeadersWithUnderscoresAction(HeadersWithUnderscoresAction.DROP_HEADER)
                    .withFiltersSource(new HttpFiltersSourceAdapter() {
                        @Override
                        public HttpFilters filterRequest(HttpRequest originalRequest, FlowContext ctx) {
                            return new HttpFiltersAdapter(originalRequest, ctx) {
                                @Override
                                public org.microproxy.http.HttpResponse clientToProxyRequest(HttpObject httpObject) {
                                    if (httpObject instanceof LastHttpContent last) {
                                        List<String> names = new ArrayList<>();
                                        last.trailingHeaders().forEach(e -> names.add(e.getKey()));
                                        filterTrailers.add(String.join(",", names));
                                    }
                                    return null;
                                }
                            };
                        }
                    }).start();
            response = TestSupport.rawExchange(proxy.getListenAddress(),
                    chunkedPost(raw, "X_Forwarded_For: 1.2.3.4\r\nX-Keep: yes\r\n"));
            assertTrue(response.startsWith("HTTP/1.1 200"), response);
            String seen = saw.poll(20, TimeUnit.SECONDS);
            assertNotNull(seen, "the origin got the request");
            assertTrue(seen.contains("\r\n0\r\nX-Keep: yes\r\n\r\n"), seen);
            assertNoUnderscoredField(seen);
            assertEquals(List.of("X-Keep"), filterTrailers);
            assertEquals(1, value(proxy.getStats(), DROPPED));
        }
    }

    @Test
    void allowForwardsUnderscoredRequestTrailers() throws Exception {
        BlockingQueue<String> saw = new LinkedBlockingQueue<>();
        try (TestSupport.RawServer raw = recordingOrigin(saw, new AtomicInteger())) {
            start(HeadersWithUnderscoresAction.ALLOW);
            String response = TestSupport.rawExchange(proxy.getListenAddress(),
                    chunkedPost(raw, "X_Forwarded_For: 1.2.3.4\r\n"));
            assertTrue(response.startsWith("HTTP/1.1 200"), response);
            String seen = saw.poll(20, TimeUnit.SECONDS);
            assertNotNull(seen, "the origin got the request");
            assertTrue(seen.contains("\r\n0\r\nX_Forwarded_For: 1.2.3.4\r\n\r\n"), seen);
        }
        assertEquals(0, value(proxy.getStats(), DROPPED));
        assertEquals(0, value(proxy.getStats(), REJECTED));
    }
}

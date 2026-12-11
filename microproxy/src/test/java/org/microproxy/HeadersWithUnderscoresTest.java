package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.microproxy.MetricsAssertions.awaitValue;
import static org.microproxy.MetricsAssertions.value;
import static org.microproxy.TestSupport.echoedHeader;

import com.sun.net.httpserver.HttpServer;
import com.sun.net.httpserver.HttpsServer;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.microproxy.http.HttpRequest;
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
        return MicroProxy.bootstrap().withPort(0).withName("us").withMetrics(true)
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
    void theDefaultIsAllow() {
        proxy = bootstrap().start();
        HttpResponse<String> r = http1("X_Forwarded_For", "1.2.3.4");
        assertEquals(200, r.statusCode(), r.body());
        assertEquals(List.of("1.2.3.4"), echoedHeader(r.body(), "x_forwarded_for"));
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
}

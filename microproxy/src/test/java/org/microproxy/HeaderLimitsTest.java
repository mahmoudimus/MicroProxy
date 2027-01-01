package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.microproxy.MetricsAssertions.awaitValue;

import com.sun.net.httpserver.HttpsServer;
import io.github.mahmoudimus.http2.ErrorCode;
import io.github.mahmoudimus.http2.Http2Settings;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.http.HttpClient;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.TimeUnit;
import java.util.function.Consumer;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.FieldSource;
import org.microproxy.http.DefaultFullHttpResponse;
import org.microproxy.http.HttpObject;
import org.microproxy.http.HttpRequest;
import org.microproxy.http.HttpResponseStatus;
import org.microproxy.http.HttpVersion;
import org.microproxy.stats.StatsRegistry;
import org.microproxy.tls.CertificateAuthority;
import org.microproxy.tls.CertificateAuthorityMitmManager;
import org.microproxy.tls.SelfSignedSslContextSource;
import org.microproxy.tls.SslContexts;

/**
 * {@code max_headers_count} and {@code max_request_headers_kb} on HTTP/1, HTTP/2 and HTTP/3
 * clients (each limit firing, and each at its edge), and {@code max_headers_count} on HTTP/1,
 * HTTP/2 and HTTP/3 servers' responses ({@code 502}, {@code UPE}).
 */
@Timeout(value = 60, unit = TimeUnit.SECONDS)
class HeaderLimitsTest {

    private static final String NAME = "limits";
    private static final String TOO_MANY = "http." + NAME + ".downstream_rq_too_many_headers";

    private final SelfSignedSslContextSource tls = new SelfSignedSslContextSource();
    private final RecordedFlows flows = new RecordedFlows();
    private final List<AutoCloseable> closeables = new ArrayList<>();
    private HttpProxyServer proxy;

    @AfterEach
    void tearDown() throws Exception {
        if (proxy != null) proxy.abort();
        for (AutoCloseable c : closeables) c.close();
    }

    /**
     * A proxy on a TLS listener serving HTTP/1, HTTP/2 and HTTP/3, whose filter answers every
     * request itself: {@code fields=<n> check=<x-check>}, what it saw of the request head.
     */
    private void start(Consumer<HttpProxyServerBootstrap> configure) {
        HttpProxyServerBootstrap b = TestBootstrap.bootstrap().withPort(0).withName(NAME).withMetrics(true)
                .withSslContextSource(tls).withHttp2(true).withHttp3(true).plusActivityTracker(flows)
                .withFiltersSource((request, ctx) -> new HttpFiltersAdapter(request, ctx) {
                    @Override
                    public org.microproxy.http.HttpResponse clientToProxyRequest(HttpObject o) {
                        HttpRequest r = (HttpRequest) o;
                        // (A request over HTTP/3 whose end comes a while after its head is taken to have a body.)
                        int framing = r.headers().contains("transfer-encoding") ? 1 : 0;
                        String text = "fields=" + (r.headers().size() - framing) + " check=" + r.headers().get("x-check");
                        return new DefaultFullHttpResponse(HttpVersion.HTTP_1_1, HttpResponseStatus.OK,
                                text.getBytes(StandardCharsets.UTF_8));
                    }
                });
        configure.accept(b);
        proxy = b.start();
    }

    private SSLContext trust() {
        return SslContexts.trusting(tls.getCertificate());
    }

    // ---------------------------------------------------------------------------------------
    // Clients
    // ---------------------------------------------------------------------------------------

    /** Sends an HTTP/1.1 request head of {@code fields} (lines without their CRLF) and returns the whole answer. */
    private String h1(List<String> fields) throws IOException {
        try (SSLSocket s = (SSLSocket) trust().getSocketFactory().createSocket(
                proxy.getListenAddress().getAddress(), proxy.getListenAddress().getPort())) {
            s.setSoTimeout(20_000);
            SSLParameters parameters = s.getSSLParameters();
            parameters.setApplicationProtocols(new String[] {"http/1.1"});
            s.setSSLParameters(parameters);
            StringBuilder head = new StringBuilder("GET http://example.test/x HTTP/1.1\r\n");
            for (String f : fields) head.append(f).append("\r\n");
            head.append("\r\n");
            OutputStream out = s.getOutputStream();
            out.write(head.toString().getBytes(StandardCharsets.ISO_8859_1));
            out.flush();
            // Connection: close, or the 431: the proxy closes the connection after its answer.
            return new String(s.getInputStream().readAllBytes(), StandardCharsets.ISO_8859_1);
        }
    }

    /** {@code Host}, {@code Connection: close} and {@code x-check}, then fields up to {@code count} in all. */
    private static List<String> h1Fields(int count) {
        List<String> fields = new ArrayList<>(List.of("Host: example.test", "Connection: close", "x-check: h1"));
        for (int i = fields.size(); i < count; i++) fields.add("x-h-" + i + ": v");
        return fields;
    }

    private H2TestClient h2() throws IOException {
        return H2TestClient.directTls(proxy.getListenAddress(), "example.test", trust()).handshake();
    }

    /** {@code x-check: value}, then fields up to {@code count} in all (pseudo-header fields not counted). */
    private static String[] extra(int count, String check) {
        List<String> nameValues = new ArrayList<>(List.of("x-check", check));
        for (int i = 1; i < count; i++) {
            nameValues.add("x-h-" + i);
            nameValues.add("v");
        }
        return nameValues.toArray(String[]::new);
    }

    private H3TestClient h3() throws IOException {
        H3TestClient.Options careless = new H3TestClient.Options();
        careless.obeyFieldSectionSize = false;
        InetSocketAddress address = new InetSocketAddress(TestSupport.LOOPBACK, proxy.getListenAddress().getPort());
        return H3TestClient.connect(address, "localhost", tls.getCertificate(), careless);
    }

    /** {@code x-check}, then fields up to {@code count} in all, with the client's own {@code user-agent}. */
    private static List<io.github.mahmoudimus.http3.HeaderField> h3Fields(int count) {
        List<io.github.mahmoudimus.http3.HeaderField> fields = new ArrayList<>();
        fields.add(new io.github.mahmoudimus.http3.HeaderField("x-check", "h3"));
        for (int i = 2; i < count; i++) fields.add(new io.github.mahmoudimus.http3.HeaderField("x-h-" + i, "v"));
        return fields;
    }

    private FlowRecord awaitRecord(FlowRecord.Kind kind, int status) {
        return flows.await(kind.label() + " " + status, r -> r.kind() == kind && r.responseCode() == status);
    }

    private void assertRefused(FlowRecord.Kind kind, String details) {
        FlowRecord r = awaitRecord(kind, 431);
        assertEquals(details, r.responseCodeDetails());
        assertEquals(java.util.EnumSet.of(ResponseFlag.DOWNSTREAM_PROTOCOL_ERROR), r.responseFlags());
        assertNull(r.request(), "the request head was not read");
    }

    private StatsRegistry stats() {
        return proxy.getStats();
    }

    // ---------------------------------------------------------------------------------------
    // max_headers_count, requests
    // ---------------------------------------------------------------------------------------

    @Test
    void anHttp1RequestMayHave100FieldsByDefaultAndNoMore() throws Exception {
        start(b -> {});
        assertTrue(h1(h1Fields(100)).contains("fields=100 check=h1"));
        String refused = h1(h1Fields(101));
        assertTrue(refused.startsWith("HTTP/1.1 431 "), refused);
        assertRefused(FlowRecord.Kind.HTTP1, "http1.too_many_headers");
        awaitValue(stats(), TOO_MANY, 1);
    }

    @Test
    void anHttp2RequestOverTheCountIsAnswered431AndHpackStaysInStep() throws Exception {
        start(b -> {});
        try (H2TestClient h2 = h2()) {
            h2.get(1, "/ok", extra(100, "first"));
            assertEquals("fields=101 check=first", h2.response(1).text(), "the 100 fields and host");
            // The same fields again, and one more: the encoder refers to its dynamic table.
            h2.get(3, "/refused", extra(101, "second"));
            H2TestClient.Response refused = h2.response(3);
            assertEquals(431, refused.status());
            assertNull(refused.reset());
            // A request that refers to entries the refused block added decodes as it was sent.
            h2.get(5, "/after", extra(100, "third"));
            assertEquals("fields=101 check=third", h2.response(5).text());
        }
        assertRefused(FlowRecord.Kind.HTTP2, "http2.too_many_headers");
        awaitValue(stats(), TOO_MANY, 1);
    }

    @Test
    void anHttp2RequestStillSendingIsAnswered431ThenToldToStop() throws Exception {
        start(b -> b.withMaxHeadersCount(3));
        try (H2TestClient h2 = h2()) {
            h2.headers(1, h2.request("POST", "/upload", extra(4, "body follows")), false);
            assertEquals(431, h2.response(1).status());
            assertEquals(ErrorCode.NO_ERROR, h2.awaitReset(1).error());
            // DATA the client had in flight does not trouble the connection.
            h2.data(1, "late".getBytes(StandardCharsets.US_ASCII), true);
            h2.get(3, "/next", extra(3, "next"));
            assertEquals("fields=4 check=next", h2.response(3).text());
        }
    }

    @Test
    void aHeadRequestOverTheCountIsAnswered431WithoutABody() throws Exception {
        start(b -> b.withMaxHeadersCount(3));
        try (H2TestClient h2 = h2()) {
            h2.headers(1, h2.request("HEAD", "/x", extra(4, "head")), true);
            H2TestClient.Response r = h2.response(1);
            assertEquals(431, r.status());
            assertEquals(0, r.body().length);
            h2.headers(3, h2.request("GET", "/x", extra(4, "get")), true);
            assertTrue(h2.response(3).body().length > 0, "a GET's 431 has its text");
        }
        try (H3TestClient h3 = h3()) {
            H3TestClient.Response r = h3.request("HEAD", "/x", h3Fields(4), null, List.of());
            assertEquals(431, r.status());
            assertEquals(0, r.body().length);
        }
    }

    @Test
    void anHttp3RequestMayHave100FieldsByDefaultAndNoMore() throws Exception {
        start(b -> {});
        try (H3TestClient h3 = h3()) {
            H3TestClient.Response ok = h3.request("GET", "/ok", h3Fields(100), null, List.of());
            assertEquals(200, ok.status());
            assertEquals("fields=101 check=h3", new String(ok.body(), StandardCharsets.UTF_8), "the 100 fields and host");
            assertEquals(431, h3.request("GET", "/refused", h3Fields(101), null, List.of()).status());
            assertEquals(200, h3.get("/after").status(), "the connection goes on");
        }
        assertRefused(FlowRecord.Kind.HTTP3, "http3.too_many_headers");
        awaitValue(stats(), TOO_MANY, 1);
    }

    @Test
    void theCountCanBeSetPerProtocolOrTurnedOff() throws Exception {
        start(b -> b.withMaxHeadersCount(5).onHttp2(p -> p.maxHeadersCount(0)));
        assertTrue(h1(h1Fields(5)).contains("fields=5"));
        assertTrue(h1(h1Fields(6)).startsWith("HTTP/1.1 431 "));
        try (H2TestClient h2 = h2()) {
            h2.get(1, "/many", extra(300, "no limit"));
            assertEquals("fields=301 check=no limit", h2.response(1).text());
        }
        try (H3TestClient h3 = h3()) {
            assertEquals(431, h3.request("GET", "/refused", h3Fields(6), null, List.of()).status());
        }
    }

    @Test
    void littleProxysPresetHasNoCountLimit() throws Exception {
        start(HttpProxyServerBootstrap::withLittleProxyCompatibility);
        assertTrue(h1(h1Fields(500)).contains("fields=500 check=h1"));
    }

    // ---------------------------------------------------------------------------------------
    // max_request_headers_kb
    // ---------------------------------------------------------------------------------------

    /** HTTP/1 header fields whose lines (CRLF included) take exactly {@code bytes} bytes. */
    private static List<String> h1Sized(int bytes) {
        List<String> fields = new ArrayList<>(List.of("Host: example.test", "Connection: close"));
        int used = 0;
        for (String f : fields) used += f.length() + 2;
        String prefix = "x-pad: ";
        fields.add(prefix + "p".repeat(bytes - used - prefix.length() - 2));
        return fields;
    }

    @Test
    void anHttp1RequestHeadMayTakeMaxRequestHeadersKbAndNoMore() throws Exception {
        start(b -> b.withMaxRequestHeadersKb(20));
        assertTrue(h1(h1Sized(20 * 1024)).contains("fields=3"), "20 KiB, over the 16 KiB default");
        String refused = h1(h1Sized(20 * 1024 + 1));
        assertTrue(refused.startsWith("HTTP/1.1 431 "), refused);
        assertRefused(FlowRecord.Kind.HTTP1, "http1.headers_too_large");
    }

    @Test
    void withMaxHeaderSizeStaysHttp1sOwnLimit() throws Exception {
        start(b -> b.withMaxHeaderSize(4096).withMaxRequestHeadersKb(2));
        assertTrue(h1(h1Sized(4096)).contains("fields=3"));
        assertTrue(h1(h1Sized(4097)).startsWith("HTTP/1.1 431 "));
        // HTTP/2 and HTTP/3 take the KiB limit, which replaces the default derived from it: they
        // advertise it and hold requests to it, not to 4096 plus the request line's 8192.
        try (H2TestClient h2 = h2()) {
            assertEquals(2048L, h2.setting(Http2Settings.MAX_HEADER_LIST_SIZE));
            h2.headers(1, padded(h2.request("GET", "/x", "x-check", "over"), io.github.mahmoudimus.http2.HeaderField::size,
                    io.github.mahmoudimus.http2.HeaderField::new, 2049), true);
            assertEquals(431, h2.response(1).status());
        }
        try (H3TestClient h3 = h3()) {
            assertEquals(2048L, h3.serverSettings().maxFieldSectionSize());
            List<io.github.mahmoudimus.http3.HeaderField> over = padded(
                    h3.head("GET", "/x", List.of(new io.github.mahmoudimus.http3.HeaderField("x-check", "over"))),
                    io.github.mahmoudimus.http3.HeaderField::size, io.github.mahmoudimus.http3.HeaderField::new, 2049);
            assertEquals(431, h3.request("GET", "/x", over.subList(5, over.size()), null, List.of()).status());
        }
    }

    /** A request's fields padded with {@code x-pad} to {@code bytes}, counted as HTTP/2 and HTTP/3 count them. */
    private static <F> List<F> padded(List<F> head, java.util.function.ToIntFunction<F> size,
            java.util.function.BiFunction<String, String, F> field, int bytes) {
        int used = 0;
        for (F f : head) used += size.applyAsInt(f);
        List<F> all = new ArrayList<>(head);
        all.add(field.apply("x-pad", "p".repeat(bytes - used - "x-pad".length() - 32)));
        return all;
    }

    @Test
    void anHttp2HeaderListMayTakeMaxRequestHeadersKbAndNoMore() throws Exception {
        start(b -> b.withMaxRequestHeadersKb(2));
        try (H2TestClient h2 = h2()) {
            assertEquals(2048L, h2.setting(Http2Settings.MAX_HEADER_LIST_SIZE), "advertised in SETTINGS");
            List<io.github.mahmoudimus.http2.HeaderField> head = h2.request("GET", "/x", "x-check", "edge");
            h2.headers(1, padded(head, io.github.mahmoudimus.http2.HeaderField::size,
                    io.github.mahmoudimus.http2.HeaderField::new, 2048), true);
            assertEquals("fields=3 check=edge", h2.response(1).text());
            h2.headers(3, padded(head, io.github.mahmoudimus.http2.HeaderField::size,
                    io.github.mahmoudimus.http2.HeaderField::new, 2049), true);
            assertEquals(431, h2.response(3).status());
            h2.get(5, "/after", "x-check", "after");
            assertEquals("fields=2 check=after", h2.response(5).text());
        }
        assertRefused(FlowRecord.Kind.HTTP2, "http2.headers_too_large");
    }

    @Test
    void anExplicitMaxHeaderListSizeWinsOverTheKib() throws Exception {
        start(b -> b.withMaxRequestHeadersKb(2).withHttp2Options(Http2Options.builder().maxHeaderListSize(5000).build()));
        try (H2TestClient h2 = h2()) {
            assertEquals(5000L, h2.setting(Http2Settings.MAX_HEADER_LIST_SIZE));
        }
    }

    @Test
    void anHttp3FieldSectionMayTakeMaxRequestHeadersKbAndNoMore() throws Exception {
        start(b -> b.withMaxRequestHeadersKb(2));
        try (H3TestClient h3 = h3()) {
            assertEquals(2048L, h3.serverSettings().maxFieldSectionSize(), "advertised in SETTINGS");
            List<io.github.mahmoudimus.http3.HeaderField> head = h3.head("GET", "/x",
                    List.of(new io.github.mahmoudimus.http3.HeaderField("x-check", "edge")));
            List<io.github.mahmoudimus.http3.HeaderField> fit = padded(head, io.github.mahmoudimus.http3.HeaderField::size,
                    io.github.mahmoudimus.http3.HeaderField::new, 2048);
            // request() adds the pseudo-header fields and user-agent itself
            H3TestClient.Response ok = h3.request("GET", "/x", fit.subList(5, fit.size()), null, List.of());
            assertEquals("fields=4 check=edge", new String(ok.body(), StandardCharsets.UTF_8));
            List<io.github.mahmoudimus.http3.HeaderField> over = padded(head, io.github.mahmoudimus.http3.HeaderField::size,
                    io.github.mahmoudimus.http3.HeaderField::new, 2049);
            assertEquals(431, h3.request("GET", "/x", over.subList(5, over.size()), null, List.of()).status());
            assertEquals(200, h3.get("/after").status());
        }
        assertRefused(FlowRecord.Kind.HTTP3, "http3.headers_too_large");
    }

    @Test
    void aHeadOverTheSizeLimitIsAnswered431WithoutABody() throws Exception {
        // The method of a head over the size limit is not known, and a HEAD's answer has no
        // content (RFC 9110 section 9.3.2): every such 431 is bodiless, its content-length 0.
        start(b -> b.withMaxRequestHeadersKb(2));
        try (H2TestClient h2 = h2()) {
            int stream = 1;
            for (String method : List.of("HEAD", "GET")) {
                List<io.github.mahmoudimus.http2.HeaderField> head = h2.request(method, "/x", "x-check", method);
                h2.headers(stream, padded(head, io.github.mahmoudimus.http2.HeaderField::size,
                        io.github.mahmoudimus.http2.HeaderField::new, 3000), true);
                H2TestClient.Response r = h2.response(stream);
                assertEquals(431, r.status(), method);
                assertNull(r.reset(), method);
                assertEquals(0, r.body().length, method + ": no DATA");
                assertEquals("0", r.header("content-length"), method);
                stream += 2;
            }
            h2.get(stream, "/after", "x-check", "after");
            assertEquals("fields=2 check=after", h2.response(stream).text());
        }
        try (H3TestClient h3 = h3()) {
            for (String method : List.of("HEAD", "GET")) {
                List<io.github.mahmoudimus.http3.HeaderField> over = padded(
                        h3.head(method, "/x", List.of(new io.github.mahmoudimus.http3.HeaderField("x-check", method))),
                        io.github.mahmoudimus.http3.HeaderField::size, io.github.mahmoudimus.http3.HeaderField::new, 3000);
                // request() adds the pseudo-header fields and user-agent itself
                H3TestClient.Response r = h3.request(method, "/x", over.subList(5, over.size()), null, List.of());
                assertEquals(431, r.status(), method);
                assertEquals(0, r.body().length, method + ": no DATA");
                assertEquals("0", r.header("content-length"), method);
            }
            assertEquals(200, h3.get("/after").status());
        }
    }

    // ---------------------------------------------------------------------------------------
    // max_headers_count, responses
    // ---------------------------------------------------------------------------------------

    /** An HTTP/1.1 origin whose response head has {@code fields} fields, {@code content-length} included. */
    private TestSupport.RawServer h1Origin(int fields) {
        TestSupport.RawServer origin = TestSupport.rawServer(socket -> {
            TestSupport.readUntil(socket.getInputStream(), "\r\n\r\n");
            StringBuilder head = new StringBuilder("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n");
            for (int i = 1; i < fields; i++) head.append("X-F-").append(i).append(": v\r\n");
            head.append("\r\nok");
            socket.getOutputStream().write(head.toString().getBytes(StandardCharsets.ISO_8859_1));
            socket.getOutputStream().flush();
        });
        closeables.add(origin);
        return origin;
    }

    private static String rawGet(HttpProxyServer proxy, int originPort) throws IOException {
        String request = "GET http://127.0.0.1:" + originPort + "/ HTTP/1.1\r\nHost: 127.0.0.1:" + originPort
                + "\r\nConnection: close\r\n\r\n";
        return TestSupport.rawExchange(proxy.getListenAddress(), request);
    }

    private void assertBadGateway(FlowRecord.Kind kind) {
        FlowRecord r = awaitRecord(kind, 502);
        assertEquals(java.util.EnumSet.of(ResponseFlag.UPSTREAM_PROTOCOL_ERROR), r.responseFlags());
        assertEquals("proxy_failure:bad_server_response", r.responseCodeDetails());
    }

    @Test
    void anHttp1ResponseOverTheCountIsABadGateway() throws Exception {
        proxy = TestBootstrap.bootstrap().withPort(0).plusActivityTracker(flows).start();
        assertTrue(rawGet(proxy, h1Origin(100).port()).startsWith("HTTP/1.1 200 "));
        assertTrue(rawGet(proxy, h1Origin(101).port()).startsWith("HTTP/1.1 502 "));
        assertBadGateway(FlowRecord.Kind.HTTP1);
    }

    @Test
    void theResponseLimitFollowsHttp1sCount() throws Exception {
        proxy = TestBootstrap.bootstrap().withPort(0).withLittleProxyCompatibility().start();
        assertTrue(rawGet(proxy, h1Origin(300).port()).startsWith("HTTP/1.1 200 "), "no limit for LittleProxy");
        proxy.abort();
        proxy = TestBootstrap.bootstrap().withPort(0).withMaxHeadersCount(10).start();
        assertTrue(rawGet(proxy, h1Origin(10).port()).startsWith("HTTP/1.1 200 "));
        assertTrue(rawGet(proxy, h1Origin(11).port()).startsWith("HTTP/1.1 502 "));
    }

    static final CertificateAuthority originCa = CertificateAuthority.generate("Header Limits Origin CA");
    static final CertificateAuthority proxyCa = CertificateAuthority.generate("Header Limits Proxy CA");

    private HttpProxyServerBootstrap mitm() {
        return TestBootstrap.bootstrap().withPort(0).plusActivityTracker(flows)
                .withManInTheMiddle(new CertificateAuthorityMitmManager(proxyCa, originCa.clientContext()));
    }

    @Test
    void anHttp2ResponseOverTheCountIsABadGateway() throws Exception {
        // No content-length: the chunked framing the proxy adds for its HTTP/1 client is not counted.
        H2TestOrigin origin = new H2TestOrigin(originCa.serverContext("localhost", "127.0.0.1"), s -> {
            s.readBody();
            int n = Integer.parseInt(s.header(":path").substring(1));
            List<String> nameValues = new ArrayList<>();
            for (int i = 0; i < n; i++) {
                nameValues.add("x-f-" + i);
                nameValues.add("v");
            }
            s.respond(200, false, nameValues.toArray(String[]::new));
            s.data("ok".getBytes(StandardCharsets.US_ASCII), true);
        });
        closeables.add(origin);
        proxy = mitm().withHttp2Upstream(true).start();
        HttpClient client = TestSupport.client(proxy, proxyCa.clientContext());
        HttpResponse<String> ok = TestSupport.get(client, origin.url("/100"));
        assertEquals(200, ok.statusCode());
        assertEquals("ok", ok.body());
        assertEquals(502, TestSupport.get(client, origin.url("/101")).statusCode());
        assertBadGateway(FlowRecord.Kind.HTTP1);
    }

    @Test
    void anHttp3ResponseOverTheCountIsABadGateway() throws Exception {
        var origin = TestSupport.onSamePort(() -> {
            HttpsServer tcp = TestSupport.httpsOrigin(originCa.serverContext("localhost", "127.0.0.1"),
                    TestSupport.fixed(200, "over tcp"));
            closeables.add(() -> tcp.stop(0));
            return tcp;
        }, port -> {
            H3TestOrigin h3 = new H3TestOrigin(originCa, port);
            closeables.add(h3);
            return h3;
        });
        proxy = mitm().withHttp3Upstream(true).withHttp3UpstreamHosts("^localhost:").start();
        HttpClient client = TestSupport.client(proxy, proxyCa.clientContext());
        HttpResponse<String> ok = TestSupport.get(client, TestSupport.localhostUrl(origin.tcp(), "/fields/100"));
        assertEquals(200, ok.statusCode());
        assertEquals("hello over h3", ok.body());
        assertEquals(502, TestSupport.get(client, TestSupport.localhostUrl(origin.tcp(), "/fields/101")).statusCode());
        assertBadGateway(FlowRecord.Kind.HTTP1);
    }

    // ---------------------------------------------------------------------------------------
    // The largest limits
    // ---------------------------------------------------------------------------------------

    /** Sizes that any sum with another, or their double, takes past the largest {@code int}. */
    private static final int[] LARGEST = {Integer.MAX_VALUE, Integer.MAX_VALUE - 1, Integer.MAX_VALUE - 8192, 1 << 30};

    @ParameterizedTest
    @FieldSource("LARGEST")
    void theLargestLimitsRefuseNoRequest(int size) throws Exception {
        start(b -> b.withMaxHeaderSize(size).withMaxInitialLineLength(size));
        assertTrue(h1(h1Fields(5)).contains("fields=5 check=h1"));
        try (H2TestClient h2 = h2()) {
            h2.get(1, "/x", extra(5, "h2"));
            assertEquals("fields=6 check=h2", h2.response(1).text());
        }
        try (H3TestClient h3 = h3()) {
            assertEquals(200, h3.request("GET", "/x", h3Fields(5), null, List.of()).status());
        }
    }

    @ParameterizedTest
    @FieldSource("LARGEST")
    void theLargestHeaderListRefusesNoRequest(int size) throws Exception {
        start(b -> b.withHttp2Options(Http2Options.builder().maxHeaderListSize(size).build()));
        try (H2TestClient h2 = h2()) {
            h2.get(1, "/x", extra(5, "h2"));
            assertEquals("fields=6 check=h2", h2.response(1).text());
            // (More than the 64 KiB a field block may have at least.)
            h2.get(3, "/x", "x-check", "x".repeat(90_000));
            assertEquals(200, h2.response(3).status());
        }
    }

    @ParameterizedTest
    @FieldSource("LARGEST")
    void theLargestLimitsRefuseNoHttp1Response(int size) throws Exception {
        proxy = TestBootstrap.bootstrap().withPort(0).withMaxHeaderSize(size).withMaxInitialLineLength(size).start();
        assertTrue(rawGet(proxy, h1Origin(5).port()).startsWith("HTTP/1.1 200 "));
    }

    @ParameterizedTest
    @FieldSource("LARGEST")
    void theLargestLimitsRefuseNoHttp2Response(int size) throws Exception {
        H2TestOrigin origin = new H2TestOrigin(originCa.serverContext("localhost", "127.0.0.1"), s -> {
            s.readBody();
            s.respond(200, false, "x-f", "v");
            s.data("over h2".getBytes(StandardCharsets.US_ASCII), true);
        });
        closeables.add(origin);
        proxy = mitm().withHttp2Upstream(true).withMaxHeaderSize(size).start();
        HttpResponse<String> r = TestSupport.get(TestSupport.client(proxy, proxyCa.clientContext()), origin.url("/x"));
        assertEquals("200 over h2", r.statusCode() + " " + r.body());
    }

    @ParameterizedTest
    @FieldSource("LARGEST")
    void theLargestLimitsRefuseNoHttp3Response(int size) throws Exception {
        var origin = TestSupport.onSamePort(() -> {
            HttpsServer tcp = TestSupport.httpsOrigin(originCa.serverContext("localhost", "127.0.0.1"),
                    TestSupport.fixed(200, "over tcp"));
            closeables.add(() -> tcp.stop(0));
            return tcp;
        }, port -> {
            H3TestOrigin h3 = new H3TestOrigin(originCa, port);
            closeables.add(h3);
            return h3;
        });
        proxy = mitm().withHttp3Upstream(true).withHttp3UpstreamHosts("^localhost:").withMaxHeaderSize(size).start();
        HttpResponse<String> r = TestSupport.get(TestSupport.client(proxy, proxyCa.clientContext()),
                TestSupport.localhostUrl(origin.tcp(), "/hello"));
        assertEquals("200 hello over h3", r.statusCode() + " " + r.body());
    }
}

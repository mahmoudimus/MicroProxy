package org.microproxy.otel;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.sun.net.httpserver.HttpServer;
import com.sun.net.httpserver.HttpsServer;
import io.github.mahmoudimus.http3.HeaderField;
import java.net.InetSocketAddress;
import java.net.ProxySelector;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.microproxy.ChainedProxyAdapter;
import org.microproxy.H3TestClient;
import org.microproxy.HttpProxyServer;
import org.microproxy.HttpProxyServerBootstrap;
import org.microproxy.TestBootstrap;
import org.microproxy.TestSupport;
import org.microproxy.extras.HttpLogger;
import org.microproxy.tls.CertificateAuthority;
import org.microproxy.tls.CertificateAuthorityMitmManager;

/** What spans carry of a request's URL and its User-Agent, and what the options keep out of them. */
@Timeout(value = 120, unit = TimeUnit.SECONDS)
class SpanRedactionTest {

    /** How a request reaches the proxy and leaves it. */
    enum Way { HTTP1, HTTP1_CHAINED, INTERCEPTED_HTTP1, INTERCEPTED_HTTP2, HTTP3 }

    private static final String QUERY = "Token=s3cret-1&page=2&flag";
    private static final String AGENT = "agent-s3cret-2";
    private static final String MASK = HttpLogger.REDACTED;

    private TestCollector collector;
    private HttpServer origin;
    private HttpsServer tlsOrigin;
    private HttpProxyServer proxy;
    private HttpProxyServer chained;

    @BeforeEach
    void setUp() throws Exception {
        collector = new TestCollector();
        origin = TestSupport.origin(TestSupport.echo());
    }

    @AfterEach
    void tearDown() {
        if (proxy != null) proxy.stop();
        if (chained != null) chained.stop();
        origin.stop(0);
        if (tlsOrigin != null) tlsOrigin.stop(0);
        collector.close();
    }

    private Telemetry.Builder telemetry() {
        return Telemetry.builder().endpoint(collector.endpoint()).metrics(false).logs(false)
                .spanQueue(2048, 512, Duration.ofMillis(20)).logQueue(2048, 512, Duration.ofMillis(20));
    }

    private void start(Telemetry.Builder telemetry, HttpProxyServerBootstrap bootstrap) {
        proxy = telemetry.build().install(bootstrap.withPort(0)).start();
    }

    /** Sends {@code GET /items?}{@link #QUERY} the {@code way} given; the server sees all of it. */
    private void request(Way way, Telemetry.Builder telemetry) throws Exception {
        String target = "/items?" + QUERY;
        String seen;
        switch (way) {
            case HTTP1, HTTP1_CHAINED -> {
                HttpProxyServerBootstrap b = TestBootstrap.bootstrap();
                if (way == Way.HTTP1_CHAINED) {
                    chained = TestBootstrap.bootstrap().withPort(0).start();
                    b.withChainProxyManager((request, chain, flow) -> chain.add(new ChainedProxyAdapter() {
                        @Override
                        public InetSocketAddress getChainedProxyAddress() {
                            return chained.getListenAddress();
                        }
                    }));
                }
                start(telemetry, b);
                seen = OtelEndToEndTest.get(TestSupport.client(proxy), TestSupport.url(origin, target),
                        "User-Agent", AGENT).body();
            }
            case INTERCEPTED_HTTP1, INTERCEPTED_HTTP2 -> {
                boolean http2 = way == Way.INTERCEPTED_HTTP2;
                CertificateAuthority originCa = CertificateAuthority.generate("Redaction Origin CA");
                CertificateAuthority proxyCa = CertificateAuthority.generate("Redaction Proxy CA");
                tlsOrigin = TestSupport.httpsOrigin(originCa.serverContext("localhost", "127.0.0.1"), TestSupport.echo());
                start(telemetry, TestBootstrap.bootstrap().withHttp2(http2)
                        .withManInTheMiddle(new CertificateAuthorityMitmManager(proxyCa, originCa.clientContext())));
                try (HttpClient client = HttpClient.newBuilder()
                        .version(http2 ? HttpClient.Version.HTTP_2 : HttpClient.Version.HTTP_1_1)
                        .proxy(ProxySelector.of(proxy.getListenAddress())).sslContext(proxyCa.clientContext()).build()) {
                    seen = OtelEndToEndTest.get(client, "https://localhost:" + tlsOrigin.getAddress().getPort() + target,
                            "User-Agent", AGENT).body();
                }
            }
            case HTTP3 -> {
                CertificateAuthority ca = CertificateAuthority.generate("Redaction H3 CA");
                start(telemetry, TestBootstrap.bootstrap().withHttp3(true)
                        .withReverseProxy("http://127.0.0.1:" + origin.getAddress().getPort())
                        .withManInTheMiddle(new CertificateAuthorityMitmManager(ca)));
                InetSocketAddress address = new InetSocketAddress(TestSupport.LOOPBACK, proxy.getListenAddress().getPort());
                try (H3TestClient client = H3TestClient.connect(address, "localhost", ca.getCertificate())) {
                    seen = client.request("GET", target, List.<HeaderField>of(), null, List.of()).text();
                }
            }
            default -> throw new AssertionError(way);
        }
        assertTrue(seen.contains(QUERY), "the server gets the whole query: " + seen);
        String agent = way == Way.HTTP3 ? "h3-test-client" : AGENT;
        assertEquals(List.of(agent), TestSupport.echoedHeader(seen, "user-agent"));
    }

    private TestCollector.Span server() {
        return collector.awaitSpan("the server span", s -> s.kind() == 2 && "/items".equals(s.attr("url.path")));
    }

    private TestCollector.Span client(TestCollector.Span server) {
        return collector.awaitSpan("the client span", s -> s.kind() == 3 && server.spanId().equals(s.parentSpanId()));
    }

    /** All that was exported, as it went over the wire, once the proxy has stopped. */
    private String exported() {
        proxy.stop();
        StringBuilder all = new StringBuilder();
        for (TestCollector.Request r : collector.requests) all.append(new String(r.body(), StandardCharsets.UTF_8));
        assertFalse(all.isEmpty());
        return all.toString();
    }

    @ParameterizedTest
    @EnumSource(Way.class)
    void byDefaultSpansCarryTheQuerysNamesAndTheUserAgent(Way way) throws Exception {
        request(way, telemetry().logs(true));
        String query = "Token=" + MASK + "&page=" + MASK + "&" + MASK;
        TestCollector.Span server = server();
        assertEquals(query, server.attr("url.query"));
        assertFalse(exported().contains("s3cret-1"), "nor in the log records");
        assertEquals(way == Way.HTTP3 ? "h3-test-client" : AGENT, server.attr("user_agent.original"));
        if (way == Way.HTTP1 || way == Way.HTTP1_CHAINED) {
            assertEquals(TestSupport.url(origin, "/items?" + query), server.attr("url.full"));
        }
        assertTrue(client(server).attr("url.full").toString().endsWith("/items?" + query));
    }

    @ParameterizedTest
    @EnumSource(Way.class)
    void valuesAreShownOnRequest(Way way) throws Exception {
        request(way, telemetry().showQueryValues(true));
        TestCollector.Span server = server();
        assertEquals(QUERY, server.attr("url.query"));
        assertTrue(client(server).attr("url.full").toString().endsWith("/items?" + QUERY));
    }

    @ParameterizedTest
    @EnumSource(Way.class)
    void theQueryAndTheUserAgentCanBeLeftOut(Way way) throws Exception {
        request(way, telemetry().redactQuery(true).redactUserAgent(true));
        TestCollector.Span server = server();
        assertNull(server.attr("url.query"));
        assertNull(server.attr("user_agent.original"));
        if (way == Way.HTTP1 || way == Way.HTTP1_CHAINED) {
            assertEquals(TestSupport.url(origin, "/items"), server.attr("url.full"));
        }
        assertTrue(client(server).attr("url.full").toString().endsWith("/items"));
        String all = exported();
        for (String kept : List.of("s3cret", "page", "flag", "h3-test-client")) assertFalse(all.contains(kept), kept);
    }

    @ParameterizedTest
    @EnumSource(Way.class)
    void namedParametersCanBeRedacted(Way way) throws Exception {
        request(way, telemetry().logs(true).showQueryValues(true).redactQueryParams("TOKEN", "absent"));
        String redacted = "Token=" + MASK + "&page=2&flag";
        TestCollector.Span server = server();
        assertEquals(redacted, server.attr("url.query"));
        assertTrue(client(server).attr("url.full").toString().endsWith("/items?" + redacted));
        assertEquals(way == Way.HTTP3 ? "h3-test-client" : AGENT, server.attr("user_agent.original"), "not asked for");
        assertFalse(exported().contains("s3cret-1"));
    }

    /** The exported log records' attributes are the span's; their body is what its format says. */
    @Test
    void logRecordsHaveTheSpansAttributes() throws Exception {
        request(Way.HTTP1, telemetry().logs(true).redactQuery(true).redactUserAgent(true)
                .logFormat(org.microproxy.extras.AccessLogFormat.envoy("%REQ(:METHOD)% %RESPONSE_CODE%")));
        server();
        assertFalse(exported().contains("s3cret"));
        assertEquals("GET 200", collector.logs.getFirst().body());
        assertEquals("/items", collector.logs.getFirst().attributes().get("url.path"));
    }
}

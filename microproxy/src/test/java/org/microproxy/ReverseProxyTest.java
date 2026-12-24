package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.microproxy.TestSupport.echoedHeader;
import static org.microproxy.TestSupport.echoedUri;

import com.sun.net.httpserver.HttpServer;
import com.sun.net.httpserver.HttpsServer;
import java.io.IOException;
import java.io.OutputStream;
import java.io.PrintStream;
import java.net.Socket;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Collections;
import java.util.List;
import java.util.Properties;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.microproxy.http.HttpHeaderNames;
import org.microproxy.impl.BootstrapView;
import org.microproxy.tls.CertificateAuthority;
import org.microproxy.tls.CertificateAuthorityMitmManager;
import org.microproxy.tls.SelfSignedSslContextSource;
import org.microproxy.tls.SslContexts;

/** Reverse proxy mode: every request goes to one upstream, over HTTP, HTTPS or raw TCP. */
class ReverseProxyTest {

    private static CertificateAuthority originCa;
    private final ChainTestSupport.Proxies proxies = new ChainTestSupport.Proxies();
    private HttpServer origin;

    @BeforeAll
    static void authority() {
        originCa = CertificateAuthority.generate("Reverse Origin CA");
    }

    @AfterEach
    void tearDown() {
        proxies.close();
        if (origin != null) origin.stop(0);
    }

    /** Sends an origin-form GET straight to the proxy, as a client of a server would. */
    private static String get(HttpProxyServer proxy, String path, String host) throws Exception {
        return TestSupport.rawExchange(proxy.getListenAddress(),
                "GET " + path + " HTTP/1.1\r\nHost: " + host + "\r\nConnection: close\r\n\r\n");
    }

    private static String body(String response) {
        return response.substring(response.indexOf("\r\n\r\n") + 4);
    }

    @Test
    void parsesMitmproxysSpecificationSyntax() {
        assertEquals(new ReverseProxyMode("https", "example.com", 443), ReverseProxyMode.parse("example.com"));
        assertEquals(new ReverseProxyMode("http", "example.com", 80), ReverseProxyMode.parse("http://example.com/"));
        assertEquals(new ReverseProxyMode("https", "::1", 8443), ReverseProxyMode.parse("https://[::1]:8443"));
        assertEquals("[::1]:8443", ReverseProxyMode.parse("https://[::1]:8443").hostAndPort());
        assertEquals("example.com:8080", ReverseProxyMode.parse("http://example.com:8080").hostHeader());
        assertEquals("example.com", ReverseProxyMode.parse("https://example.com:443").hostHeader());
        assertEquals(new ReverseProxyMode("tcp", "10.0.0.1", 22), ReverseProxyMode.parseMode("reverse:tcp://10.0.0.1:22"));
        assertThrows(IllegalArgumentException.class, () -> ReverseProxyMode.parse("tcp://10.0.0.1"));
        assertThrows(IllegalArgumentException.class, () -> ReverseProxyMode.parse("https://example.com/path"));
        assertThrows(IllegalArgumentException.class, () -> ReverseProxyMode.parse("quic://example.com"));
        assertThrows(IllegalArgumentException.class, () -> ReverseProxyMode.parse("http://example.com:99999"));
        assertThrows(IllegalArgumentException.class, () -> ReverseProxyMode.parseMode("upstream:http://proxy"));
    }

    /** Every form of a host and port that a specification may have. */
    @ParameterizedTest
    @CsvSource({
        "example.com, https, example.com, 443",
        "example.com:81, https, example.com, 81",
        "example.com/, https, example.com, 443",
        "' http://example.com:81/ ', http, example.com, 81",
        "HTTP://Example.COM, http, Example.COM, 80",
        "localhost:8080, https, localhost, 8080",
        "http://note_book-1.internal., http, note_book-1.internal., 80",
        "http://m\u00fcnchen.test:81, http, m\u00fcnchen.test, 81",
        "http://xn--mnchen-3ya.test, http, xn--mnchen-3ya.test, 80",
        "10.0.0.1, https, 10.0.0.1, 443",
        "[::1], https, ::1, 443",
        "http://[::1]/, http, ::1, 80",
        "tcp://[2001:db8::1]:22, tcp, 2001:db8::1, 22",
        "http://[::ffff:10.0.0.1]:81, http, ::ffff:10.0.0.1, 81",
        "http://[fe80::1%eth0]:81, http, fe80::1%eth0, 81"})
    void aSpecificationIsAHostAndPort(String spec, String scheme, String host, int port) throws Exception {
        ReverseProxyMode mode = new ReverseProxyMode(scheme, host, port);
        assertEquals(mode, ReverseProxyMode.parse(spec));
        assertEquals(mode, ReverseProxyMode.parseMode("reverse:" + spec.strip()));
        assertEquals(mode, BootstrapView.reverseProxy(launcher("--reverse", spec)));
        assertEquals(mode, BootstrapView.reverseProxy(launcher("--mode", "reverse:" + spec.strip())));
        Properties p = new Properties();
        p.setProperty("mode", "reverse:" + spec.strip());
        assertEquals(mode, BootstrapView.reverseProxy(BootstrapView.fromProperties(p)));
        if (!scheme.equals("tcp")) {
            assertEquals(mode, BootstrapView.agent(launcher("--mode", "agent:https://r.example", "--tunnel-backend", "b",
                    "--tunnel-to", spec)).target());
        }
    }

    /** Anything more or less is refused, by a message with no more of it than the scheme, host and port. */
    @ParameterizedTest
    @CsvSource({
        "https://a.example?token=s3cret, https://a.example/...",
        "a.example?token=s3cret, a.example/...",
        "https://a.example:81?token=s3cret, https://a.example:81/...",
        "https://a.example/?token=s3cret, https://a.example/...",
        "https://a.example#s3cret, https://a.example/...",
        "https://a.example/s3cret, https://a.example/...",
        "https://a.example//, https://a.example/...",
        "https://s3cret@a.example, https://***@a.example",
        "s3cret@a.example, ***@a.example",
        "https://al:s3cret@a.example, https://***@a.example",
        "https://s3cret@[::1], https://***@[::1]",
        "https://a.example:s3cret, https://a.example:***",
        "https://a.example:, https://a.example:",
        "https://a.example:+81, https://a.example:***",
        "https://a.example:81:82, https://a.example:***",
        "https://a b.example, https://a b.example",
        "https:// a.example, https:// a.example",
        "'https://a\tb', 'https://a\tb'",
        "https://a\u00a0b.example, https://a\u00a0b.example",
        "'https://a.example,b.example', 'https://a.example,b.example'",
        "https://a\\b, https://a\\b",
        "https://<host>, https://<host>",
        "https://, https://",
        "https:///, https://",
        "'', ''",
        "/, ''",
        ":81, :81",
        "https://:81, https://:81",
        "https://., https://.",
        "https://.a.example, https://.a.example",
        "https://a..example, https://a..example",
        "https://::1, https://:***",
        "https://[], https://[]",
        "https://[a.example], https://[a.example]",
        "https://[10.0.0.1], https://[10.0.0.1]",
        "https://[::1::2], https://[::1::2]",
        "https://[::1%], https://[::1%]",
        "https://[::1, https://[:***",
        "https://[::1]81, https://[:***",
        "https://[::1]:[::2], https://[::1]:***"})
    void anythingElseIsRefused(String spec, String shown) {
        String message = "invalid server specification: " + shown
                + " (expected [scheme://]host[:port], without user information, a path, a query or white space)";
        assertEquals(message, refusal(() -> ReverseProxyMode.parse(spec)));
        assertEquals(message, refusal(() -> launcher("--reverse", spec)));
        assertEquals(message, refusal(() -> launcher("--mode", "reverse:" + spec)));
        assertEquals("--tunnel-to: " + message, refusal(() -> launcher("--mode", "agent:https://r.example",
                "--tunnel-backend", "b", "--tunnel-to", spec)));
        Properties p = new Properties();
        p.setProperty("mode", "reverse:" + spec);
        assertEquals(message, refusal(() -> BootstrapView.fromProperties(p)));
    }

    private static String refusal(Executable parsing) {
        return assertThrows(IllegalArgumentException.class, parsing).getMessage();
    }

    private static HttpProxyServerBootstrap launcher(String... args) throws IOException {
        return Launcher.parse(args, new PrintStream(OutputStream.nullOutputStream())).bootstrap();
    }

    @Test
    void originFormRequestsGoToAnHttpUpstreamWithItsHost() throws Exception {
        origin = TestSupport.origin(TestSupport.echo());
        String upstream = "127.0.0.1:" + origin.getAddress().getPort();
        HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap().withReverseProxy("http://" + upstream));
        String response = get(proxy, "/hello?x=1", "proxy.test");
        assertTrue(response.startsWith("HTTP/1.1 200"), response);
        assertEquals("/hello?x=1", echoedUri(body(response)));
        assertEquals(List.of(upstream), echoedHeader(body(response), "host"));

        // An absolute-form request (a client using it as a forward proxy) goes there too.
        HttpResponse<String> absolute = TestSupport.get(TestSupport.client(proxy), "http://elsewhere.invalid/abs");
        assertEquals(200, absolute.statusCode());
        assertEquals("/abs", echoedUri(absolute.body()));
        assertEquals(List.of(upstream), echoedHeader(absolute.body(), "host"));
    }

    @Test
    void anAbsoluteUriFromAFilterLeavesTheUpstream() throws Exception {
        origin = TestSupport.origin(TestSupport.echo());
        HttpServer other = TestSupport.origin(exchange -> {
            exchange.getResponseHeaders().set("X-Origin", "other");
            TestSupport.echo().handle(exchange);
        });
        try {
            String elsewhere = "http://127.0.0.1:" + other.getAddress().getPort();
            HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap()
                    .withReverseProxy("http://127.0.0.1:" + origin.getAddress().getPort())
                    .withFiltersSource(HttpFilters.builder().onRequest(req -> {
                        if (req.uri().startsWith("/elsewhere/")) {
                            req.setUri(elsewhere + req.uri().substring("/elsewhere".length()));
                        }
                        return null;
                    }).build()));
            // As in an intercepted session, a filter's absolute URI takes the request elsewhere ...
            String moved = get(proxy, "/elsewhere/moved", "proxy.test");
            assertTrue(moved.toLowerCase(java.util.Locale.ROOT).contains("x-origin: other"), moved);
            assertEquals("/moved", echoedUri(body(moved)));
            // ... and the others still go to the upstream.
            String stayed = get(proxy, "/stayed", "proxy.test");
            assertFalse(stayed.toLowerCase(java.util.Locale.ROOT).contains("x-origin"), stayed);
            assertEquals("/stayed", echoedUri(body(stayed)));
        } finally {
            other.stop(0);
        }
    }

    @Test
    void theClientsHostIsKeptOnRequest() throws Exception {
        origin = TestSupport.origin(TestSupport.echo());
        HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap()
                .withReverseProxy("http://127.0.0.1:" + origin.getAddress().getPort()).withKeepHostHeader(true));
        String response = get(proxy, "/kept", "proxy.test");
        assertEquals(List.of("proxy.test"), echoedHeader(body(response), "host"));
    }

    /** A kept Host with an unbracketed IPv6 address (its last group could be read as a port) is refused, not forwarded. */
    @Test
    void aKeptHostWithAnUnbracketedIpv6AddressIsRefused() throws Exception {
        java.util.concurrent.atomic.AtomicInteger reached = new java.util.concurrent.atomic.AtomicInteger();
        origin = TestSupport.origin(exchange -> {
            reached.incrementAndGet();
            TestSupport.echo().handle(exchange);
        });
        HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap()
                .withReverseProxy("http://127.0.0.1:" + origin.getAddress().getPort()).withKeepHostHeader(true));
        String response = get(proxy, "/v6", "::1:8080");
        assertTrue(response.startsWith("HTTP/1.1 400"), response);
        assertEquals(0, reached.get());
    }

    @Test
    void anHttpsUpstreamIsReachedOverTls() throws Exception {
        HttpsServer secure = TestSupport.httpsOrigin(originCa.serverContext("localhost", "127.0.0.1"), TestSupport.echo());
        origin = secure;
        int port = secure.getAddress().getPort();
        // The MITM manager's server context validates the upstream.
        HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap().withReverseProxy("https://localhost:" + port)
                .withManInTheMiddle(new CertificateAuthorityMitmManager(CertificateAuthority.generate("unused"),
                        originCa.clientContext())));
        String response = get(proxy, "/secure", "proxy.test");
        assertTrue(response.startsWith("HTTP/1.1 200"), response);
        assertEquals("/secure", echoedUri(body(response)));
        assertEquals(List.of("localhost:" + port), echoedHeader(body(response), "host"));

        // Without that trust, the JVM's default refuses the upstream: 502.
        HttpProxyServer untrusting = proxies.start(TestBootstrap.bootstrap().withReverseProxy("https://localhost:" + port));
        assertTrue(get(untrusting, "/secure", "proxy.test").startsWith("HTTP/1.1 502"));
    }

    @Test
    void filtersApply() throws Exception {
        origin = TestSupport.origin(TestSupport.echo());
        HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap()
                .withReverseProxy("http://127.0.0.1:" + origin.getAddress().getPort())
                .withFiltersSource((request, ctx) -> HttpFilters.builder()
                        .onRequest(r -> {
                            r.headers().set("X-Seen-Host", r.headers().get(HttpHeaderNames.HOST));
                            return r.uri().equals("/blocked")
                                    ? org.microproxy.impl.ProxyUtils.createFullHttpResponse(
                                            org.microproxy.http.HttpVersion.HTTP_1_1,
                                            org.microproxy.http.HttpResponseStatus.FORBIDDEN, "no")
                                    : null;
                        })
                        .onResponse(r -> {
                            r.headers().set("X-Filtered", "yes");
                            return r;
                        }).build()));
        String response = get(proxy, "/open", "proxy.test");
        assertTrue(response.toLowerCase().contains("x-filtered: yes"), response);
        // Filters see the Host the request goes upstream with.
        assertEquals(List.of("127.0.0.1:" + origin.getAddress().getPort()), echoedHeader(body(response), "x-seen-host"));
        assertTrue(get(proxy, "/blocked", "proxy.test").startsWith("HTTP/1.1 403"));
    }

    @Test
    void connectIsRefused() throws Exception {
        origin = TestSupport.origin(TestSupport.echo());
        HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap()
                .withReverseProxy("http://127.0.0.1:" + origin.getAddress().getPort()));
        assertEquals(400, ChainTestSupport.connectStatus(proxy.getListenAddress(), "example.com:443"));
    }

    @Test
    void aTcpUpstreamGetsTheRawBytes() throws Exception {
        try (TestSupport.RawServer echo = TestSupport.rawServer(ClientHelloInterceptionTest::echoBytes)) {
            HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap().withReverseProxy("tcp://127.0.0.1:" + echo.port()));
            try (Socket s = ChainTestSupport.open(proxy.getListenAddress())) {
                byte[] bytes = {0, 1, 2, 'n', 'o', 't', ' ', 'h', 't', 't', 'p'};
                s.getOutputStream().write(bytes);
                s.getOutputStream().flush();
                assertArrayEquals(bytes, s.getInputStream().readNBytes(bytes.length));
            }
        }
    }

    @Test
    void aTlsListenerTerminatesTlsWithHttp2() throws Exception {
        origin = TestSupport.origin(TestSupport.echo());
        SelfSignedSslContextSource listener = new SelfSignedSslContextSource(false, true, "localhost");
        HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap()
                .withReverseProxy("http://127.0.0.1:" + origin.getAddress().getPort())
                .withSslContextSource(listener).withHttp2(true));
        HttpClient client = HttpClient.newBuilder().version(HttpClient.Version.HTTP_2)
                .sslContext(SslContexts.trusting(listener.getCertificate())).connectTimeout(Duration.ofSeconds(10)).build();
        HttpResponse<String> response = client.send(HttpRequest.newBuilder(
                        URI.create("https://localhost:" + proxy.getListenAddress().getPort() + "/terminated"))
                .timeout(Duration.ofSeconds(20)).build(), HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
        assertEquals(200, response.statusCode());
        assertEquals(HttpClient.Version.HTTP_2, response.version());
        assertEquals("/terminated", echoedUri(response.body()));
        assertEquals(List.of("127.0.0.1:" + origin.getAddress().getPort()), echoedHeader(response.body(), "host"));
        assertFalse(echoedHeader(response.body(), "via").isEmpty(), "the proxy's Via");
    }

    // -------------------------------------------------------------------------------------------
    // The client never picks the server (SSRF)
    // -------------------------------------------------------------------------------------------

    /** A server the client names but must never reach: counts the connections it accepts. */
    private static TestSupport.RawServer forbidden(AtomicInteger reached) {
        return TestSupport.rawServer(s -> reached.incrementAndGet());
    }

    @Test
    void anAbsoluteUriFromTheClientNeverPicksTheServer() throws Exception {
        origin = TestSupport.origin(TestSupport.echo());
        String upstream = "127.0.0.1:" + origin.getAddress().getPort();
        AtomicInteger reached = new AtomicInteger();
        List<String> filtersSaw = new CopyOnWriteArrayList<>();
        try (TestSupport.RawServer other = forbidden(reached)) {
            String elsewhere = "127.0.0.1:" + other.port();
            for (boolean keepHost : new boolean[] {false, true}) {
                HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap().withReverseProxy("http://" + upstream)
                        .withKeepHostHeader(keepHost)
                        // Filters that leave the URI alone: the client's absolute URI is not theirs.
                        .withFiltersSource(HttpFilters.builder().onRequest(r -> {
                            filtersSaw.add(r.uri());
                            return null;
                        }).build()));
                for (String scheme : List.of("http", "https", "ws")) {
                    String response = TestSupport.rawExchange(proxy.getListenAddress(), "GET " + scheme + "://"
                            + elsewhere + "/secret HTTP/1.1\r\nHost: " + elsewhere + "\r\nConnection: close\r\n\r\n");
                    assertTrue(response.startsWith("HTTP/1.1 200"), response);
                    // The upstream got it, in origin-form; the authority only names the Host kept.
                    assertEquals("/secret", echoedUri(body(response)));
                    assertEquals(List.of(keepHost ? elsewhere : upstream), echoedHeader(body(response), "host"));
                }
            }
            assertEquals(Collections.nCopies(6, "/secret"), filtersSaw);
            assertEquals(0, reached.get());
        }
    }

    @Test
    void connectNeverPicksTheServer() throws Exception {
        origin = TestSupport.origin(TestSupport.echo());
        AtomicInteger reached = new AtomicInteger();
        try (TestSupport.RawServer other = forbidden(reached)) {
            HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap()
                    .withReverseProxy("http://127.0.0.1:" + origin.getAddress().getPort()));
            assertEquals(400, ChainTestSupport.connectStatus(proxy.getListenAddress(), "127.0.0.1:" + other.port()));
            // Nor does a MITM manager change that: there is no session to intercept.
            HttpProxyServer intercepting = proxies.start(TestBootstrap.bootstrap()
                    .withReverseProxy("http://127.0.0.1:" + origin.getAddress().getPort())
                    .withManInTheMiddle(new CertificateAuthorityMitmManager(CertificateAuthority.generate("unused"),
                            originCa.clientContext())));
            assertEquals(400, ChainTestSupport.connectStatus(intercepting.getListenAddress(), "127.0.0.1:" + other.port()));
            assertEquals(0, reached.get());
        }
    }

    @Test
    void anHttp2AuthorityNeverPicksTheServer() throws Exception {
        origin = TestSupport.origin(TestSupport.echo());
        String upstream = "127.0.0.1:" + origin.getAddress().getPort();
        AtomicInteger reached = new AtomicInteger();
        SelfSignedSslContextSource listener = new SelfSignedSslContextSource(false, true, "localhost");
        try (TestSupport.RawServer other = forbidden(reached)) {
            String elsewhere = "127.0.0.1:" + other.port();
            HttpProxyServer tls = proxies.start(TestBootstrap.bootstrap().withReverseProxy("http://" + upstream)
                    .withSslContextSource(listener).withHttp2(true));
            HttpProxyServer cleartext = proxies.start(TestBootstrap.bootstrap().withReverseProxy("http://" + upstream)
                    .withHttp2Cleartext(true));
            try (H2StreamClient overTls = H2StreamClient.tls(tls.getListenAddress(),
                            SslContexts.trusting(listener.getCertificate()), elsewhere);
                    H2StreamClient prior = H2StreamClient.cleartext(cleartext.getListenAddress(), elsewhere)) {
                for (H2StreamClient c : List.of(overTls, prior)) {
                    H2StreamClient.Stream get = c.open(c.request("GET", "/h2-secret"), true);
                    assertEquals(200, get.status());
                    String body = get.text();
                    assertEquals("/h2-secret", echoedUri(body));
                    assertEquals(List.of(upstream), echoedHeader(body, "host"));
                    // A CONNECT stream for it is refused.
                    assertEquals(400, c.open(H2StreamClient.connect(elsewhere), false).status());
                }
            }
            assertEquals(0, reached.get());
        }
    }
}

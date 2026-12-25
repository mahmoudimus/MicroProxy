package org.microproxy;

import static java.nio.charset.StandardCharsets.ISO_8859_1;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.BufferedReader;
import java.io.ByteArrayOutputStream;
import java.io.InputStreamReader;
import java.io.PrintStream;
import java.net.InetSocketAddress;
import java.util.List;
import java.util.Map;
import java.util.Properties;
import java.util.concurrent.CopyOnWriteArrayList;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.microproxy.extras.BlockList;
import org.microproxy.http.DefaultFullHttpResponse;
import org.microproxy.http.HttpResponseStatus;
import org.microproxy.http.HttpVersion;
import org.microproxy.impl.BootstrapView;
import org.microproxy.stats.Counter;

/**
 * Path normalization ({@code normalize_path}, {@code merge_slashes}, {@code
 * path_with_escaped_slashes_action}) happens before routing, filters and scripts see a request, so
 * a rule on a path prefix cannot be passed with {@code ..}, {@code //} or escaped slashes, on
 * HTTP/1 and HTTP/2. It is the default of a reverse proxy; off, requests are forwarded as sent.
 */
class PathNormalizationTest {

    private final ChainTestSupport.Proxies proxies = new ChainTestSupport.Proxies();
    /** The request lines the origin received. */
    private final List<String> originSaw = new CopyOnWriteArrayList<>();
    private final List<AutoCloseable> resources = new CopyOnWriteArrayList<>();
    private TestSupport.RawServer origin;

    @BeforeEach
    void origin() {
        // Answers each request with its request line, exactly as it arrived.
        origin = TestSupport.rawServer(s -> {
            BufferedReader in = new BufferedReader(new InputStreamReader(s.getInputStream(), ISO_8859_1));
            String line = in.readLine();
            for (String h = in.readLine(); h != null && !h.isEmpty(); h = in.readLine()) {
                // the request's header fields
            }
            originSaw.add(line);
            byte[] body = line.getBytes(ISO_8859_1);
            s.getOutputStream().write(("HTTP/1.1 200 OK\r\nContent-Length: " + body.length
                    + "\r\nConnection: close\r\n\r\n").getBytes(ISO_8859_1));
            s.getOutputStream().write(body);
            s.getOutputStream().flush();
        });
    }

    @AfterEach
    void tearDown() throws Exception {
        proxies.close();
        origin.close();
        for (AutoCloseable r : resources) r.close();
    }

    private String upstream() {
        return "http://127.0.0.1:" + origin.port();
    }

    private HttpProxyServerBootstrap reverse() {
        return TestBootstrap.bootstrap().withReverseProxy(upstream()).withMetrics(true);
    }

    /** Paths left alone, whatever the mode. */
    private static HttpProxyServerBootstrap raw(HttpProxyServerBootstrap b) {
        return b.withNormalizePath(false).withMergeSlashes(false)
                .withPathWithEscapedSlashesAction(PathWithEscapedSlashesAction.KEEP_UNCHANGED);
    }

    /** A rule as a filter writes it: anything under {@code /admin} is refused. */
    private static HttpFiltersSource adminRule() {
        return HttpFilters.builder().onRequest(req -> req.uri().startsWith("/admin")
                ? new DefaultFullHttpResponse(HttpVersion.HTTP_1_1, HttpResponseStatus.FORBIDDEN, new byte[0])
                : null).build();
    }

    /** Sends {@code target} in a GET straight to the proxy; returns the response. */
    private static String get(HttpProxyServer proxy, String target) throws Exception {
        return TestSupport.rawExchange(proxy.getListenAddress(),
                "GET " + target + " HTTP/1.1\r\nHost: proxy.test\r\nConnection: close\r\n\r\n");
    }

    private static int status(String response) {
        return Integer.parseInt(response.substring(9, 12));
    }

    /** The request line the origin answered with. */
    private static String body(String response) {
        return response.substring(response.indexOf("\r\n\r\n") + 4);
    }

    private static long counter(HttpProxyServer proxy, String name) {
        return ((Counter) proxy.getStats().get("http.MicroProxy." + name)).value();
    }

    /** Every spelling of {@code /admin/x} that a server may read so: a reverse proxy lets none past a rule by default. */
    @Test
    void aReverseProxyLetsNoSpellingPastARuleByDefault() throws Exception {
        HttpProxyServer proxy = proxies.start(reverse().withHttp2Cleartext(true).withFiltersSource(adminRule()));
        for (String path : List.of("/admin/x", "/a/../admin/x", "/a/%2e%2E/admin/x", "//admin/x", "/a/..//admin/x",
                "/a/..;v=1/admin/x", "/;/admin/x", "/;v=1/admin/x", "/a/..\\admin/x", "/%61dmin/x", "/%61%64min/x", "/%%36%31dmin/x", "http://proxy.test/%61dmin/x")) {
            assertEquals(403, status(get(proxy, path)), path);
        }
        for (String path : List.of("/admin%2Fx", "/a%2f..%2fadmin/x", "/a%5C..%5Cadmin/x", "/a/..%2%46admin/x")) {
            assertEquals(400, status(get(proxy, path)), path);
        }
        assertEquals(List.of(), originSaw);
        assertEquals("GET /a/b?p=//x/../%2F%61 HTTP/1.1", body(get(proxy, "/a//b?p=//x/../%2F%61")), "the query stays");
        try (H2TestClient h2 = H2TestClient.cleartext(proxy.getListenAddress(), "proxy.test").handshake()) {
            h2.get(1, "/a/../%61dmin/x");
            assertEquals(403, h2.response(1).status());
            h2.get(3, "/admin%2Fx");
            assertEquals(400, h2.response(3).status());
        }
    }

    /** Each of the three is still there to be set, on its own. */
    @Test
    void whatTheOperatorSaysWinsInAReverseProxy() throws Exception {
        HttpProxyServer proxy = proxies.start(reverse()
                .withPathWithEscapedSlashesAction(PathWithEscapedSlashesAction.KEEP_UNCHANGED));
        assertEquals("GET /projects/group%2Fname HTTP/1.1", body(get(proxy, "/x/..//projects/group%2Fname")));
    }

    /** The server is not the operator's, and its paths are not to be changed (RFC 9110 section 7.7). */
    @Test
    void aForwardProxyForwardsPathsAsSentByDefault() throws Exception {
        HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap());
        for (String path : List.of("/a/../b", "//a///b%2Fc", "/%61;x=1", "/@scope%2fname")) {
            assertEquals("GET " + path + " HTTP/1.1", body(get(proxy, upstream() + path)));
        }
    }

    @Test
    void offRequestsAreForwardedAsSent() throws Exception {
        ChainTestSupport.RequestLog trackers = new ChainTestSupport.RequestLog();
        HttpProxyServer proxy = proxies.start(raw(reverse()).withFiltersSource(adminRule()).plusActivityTracker(trackers));
        assertEquals(403, status(get(proxy, "/admin/x")));
        // The rule's prefix check is passed, and the origin resolves the dot segments itself.
        String passed = get(proxy, "/a/../admin/x");
        assertEquals(200, status(passed), passed);
        assertEquals("GET /a/../admin/x HTTP/1.1", body(passed));
        assertEquals("GET //a///b%2Fc HTTP/1.1", body(get(proxy, "//a///b%2Fc")));
        assertEquals(List.of("GET /admin/x", "GET /a/../admin/x", "GET //a///b%2Fc"), trackers.received);
    }

    @Test
    void aPrefixRuleSeesTheNormalizedPath() throws Exception {
        ChainTestSupport.RequestLog trackers = new ChainTestSupport.RequestLog();
        HttpProxyServer proxy = proxies.start(reverse().withNormalizePath(true).withFiltersSource(adminRule())
                .plusActivityTracker(trackers));
        assertEquals(403, status(get(proxy, "/a/../admin/x")));
        assertEquals(403, status(get(proxy, "/a/%2e%2E/admin")));
        assertEquals(403, status(get(proxy, "/../../admin")));
        assertEquals(List.of(), originSaw);
        // What is forwarded is what the rule saw; the query is left alone.
        assertEquals("GET /public?next=/../admin HTTP/1.1", body(get(proxy, "/a/./../public?next=/../admin")));
        // An absolute-form request is normalized before reverse mode makes it origin-form.
        assertEquals(403, status(get(proxy, "http://elsewhere.test/x/../admin")));
        // Trackers see the request as the client sent it.
        assertEquals("GET /a/../admin/x", trackers.received.get(0));
        assertEquals(0L, counter(proxy, "downstream_rq_failed_path_normalization"));
    }

    @Test
    void parametersBackslashesFragmentsAndNulsCannotPassAPrefixRule() throws Exception {
        HttpProxyServer proxy = proxies.start(reverse().withNormalizePath(true).withFiltersSource(adminRule()));
        // Tomcat, Jetty and Spring resolve "..;" as "..", IIS resolves "\" as "/": the rule sees /admin.
        assertEquals(403, status(get(proxy, "/public/..;/admin")));
        assertEquals(403, status(get(proxy, "/public/.;x/../admin")));
        assertEquals(403, status(get(proxy, "/public/..\\admin")));
        assertEquals("GET /public/x/ HTTP/1.1", body(get(proxy, "/public\\x\\.;y")));
        // A "#" is refused before normalization (invalid_request_target), and %00 by it, as Envoy refuses both.
        assertEquals(400, status(get(proxy, "/a/../b#/../admin")));
        assertEquals(400, status(get(proxy, "/xyz/.%00../admin")));
        assertEquals(1L, counter(proxy, "downstream_rq_failed_path_normalization"));
        // A path it would refuse, with two Host fields, is refused for them first (RFC 9112 section 3.2).
        assertEquals(400, status(TestSupport.rawExchange(proxy.getListenAddress(),
                "GET /xyz/.%00../admin HTTP/1.1\r\nHost: a.test\r\nHost: a.test\r\nConnection: close\r\n\r\n")));
        assertEquals(1L, counter(proxy, "downstream_rq_failed_path_normalization"));
        assertEquals(List.of("GET /public/x/ HTTP/1.1"), originSaw);

        HttpProxyServer unescape = proxies.start(reverse().withNormalizePath(true).withFiltersSource(adminRule())
                .withPathWithEscapedSlashesAction(PathWithEscapedSlashesAction.UNESCAPE_AND_FORWARD));
        assertEquals(403, status(get(unescape, "/public%5C..%5Cadmin")));
    }

    @Test
    void aBlockListRuleCannotBePassedWithDoubledSlashes() throws Exception {
        // A block list judges every reading itself, whatever is forwarded.
        BlockList admin = BlockList.of("|~u ^[a-z]+://[^/]+/admin|403");
        HttpProxyServer off = proxies.start(raw(reverse()).withFiltersSource(admin));
        for (String path : List.of("/a/../admin", "//admin", "/a%2F..%2Fadmin", "/a/..;x/admin", "/a//../admin", "/%61dmin",
                "/admin;x=1", "/a\\..\\admin", "/x/..%2fadmin?y=/z")) {
            assertEquals(403, status(get(off, path)), path);
        }
        assertEquals("GET //public%2Fx;y=1 HTTP/1.1", body(get(off, "//public%2Fx;y=1")));
        HttpProxyServer on = proxies.start(raw(reverse()).withFiltersSource(admin).withMergeSlashes(true));
        assertEquals(403, status(get(on, "//admin")));
        assertEquals(403, status(get(on, "///admin//x")));
        assertEquals("GET /public/x HTTP/1.1", body(get(on, "//public//x")));
    }

    @Test
    void http2PathsAreNormalizedToo() throws Exception {
        HttpProxyServer off = proxies.start(raw(reverse()).withHttp2Cleartext(true).withFiltersSource(adminRule()));
        try (H2TestClient c = H2TestClient.cleartext(off.getListenAddress(), "proxy.test").handshake()) {
            c.get(1, "/a/../admin");
            H2TestClient.Response passed = c.response(1);
            assertEquals(200, passed.status());
            assertEquals("GET /a/../admin HTTP/1.1", passed.text());
        }
        HttpProxyServer on = proxies.start(reverse().withHttp2Cleartext(true).withFiltersSource(adminRule())
                .withNormalizePath(true).withMergeSlashes(true));
        try (H2TestClient c = H2TestClient.cleartext(on.getListenAddress(), "proxy.test").handshake()) {
            c.get(1, "/a/../admin");
            c.get(3, "/a/..//public/./x");
            assertEquals(403, c.response(1).status());
            H2TestClient.Response forwarded = c.response(3);
            assertEquals(200, forwarded.status());
            assertEquals("GET /public/x HTTP/1.1", forwarded.text());
        }
    }

    @Test
    void escapedSlashesCanBeRedirected() throws Exception {
        HttpProxyServer proxy = proxies.start(reverse().withNormalizePath(true)
                .withPathWithEscapedSlashesAction(PathWithEscapedSlashesAction.UNESCAPE_AND_REDIRECT));
        String redirect = get(proxy, "/a%2F..%2Fadmin?x=%2F");
        assertTrue(redirect.startsWith("HTTP/1.1 307 Temporary Redirect\r\n"), redirect);
        assertTrue(redirect.contains("\r\nLocation: /admin?x=%2F\r\n"), redirect);
        assertEquals(List.of(), originSaw);
        assertEquals(1L, counter(proxy, "downstream_rq_redirected_with_normalized_path"));
        // Without escaped slashes the request is forwarded, normalized.
        assertEquals("GET /admin HTTP/1.1", body(get(proxy, "/a/../admin")));
        assertEquals(1L, counter(proxy, "downstream_rq_redirected_with_normalized_path"));
    }

    @Test
    void escapedSlashesCanBeRefusedOrUnescaped() throws Exception {
        HttpProxyServer reject = proxies.start(raw(reverse())
                .withPathWithEscapedSlashesAction(PathWithEscapedSlashesAction.REJECT_REQUEST));
        String refused = get(reject, "/files/a%2fb");
        assertEquals(400, status(refused), refused);
        assertEquals(1L, counter(reject, "downstream_rq_failed_path_normalization"));
        assertEquals(400, status(get(reject, "/files/a%5Cb")));
        assertEquals(List.of(), originSaw);
        // The query may hold them; and without normalize_path, dot segments are the server's business.
        assertEquals("GET /files/../a?x=%2F HTTP/1.1", body(get(reject, "/files/../a?x=%2F")));
        assertEquals(2L, counter(reject, "downstream_rq_failed_path_normalization"));

        HttpProxyServer unescape = proxies.start(raw(reverse())
                .withPathWithEscapedSlashesAction(PathWithEscapedSlashesAction.UNESCAPE_AND_FORWARD));
        assertEquals("GET /files/a/b\\c HTTP/1.1", body(get(unescape, "/files/a%2Fb%5cc")));
    }

    @Test
    void aTargetWithoutAPathIsRefusedWhenNormalizing() throws Exception {
        HttpProxyServer proxy = proxies.start(reverse().withNormalizePath(true));
        assertEquals(400, status(get(proxy, "a/../admin")));
        // (As any target that is not a path, before normalization.)
        assertEquals(0L, counter(proxy, "downstream_rq_failed_path_normalization"));
        assertEquals(List.of(), originSaw);
    }

    @Test
    void forwardProxyRequestsAndTheHealthCheckSeeTheNormalizedPath() throws Exception {
        HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap().withNormalizePath(true).withMergeSlashes(true)
                .withHealthCheckPath("/healthz", false));
        String target = "http://127.0.0.1:" + origin.port();
        assertEquals("GET /a/c?q=//x HTTP/1.1", body(get(proxy, target + "//a/./b/../c?q=//x")));
        String health = get(proxy, "/x/../healthz");
        assertEquals(200, status(health), health);
        assertEquals(1, originSaw.size());
    }

    @Test
    void commandLineFlags() throws Exception {
        Launcher.Parsed parsed = Launcher.parse(new String[] {"--allow-all-destinations", "--connect-any-port", "--connect-ip-literals", "--reverse", upstream(), "--normalize-path",
                "--merge-slashes", "--path-with-escaped-slashes", "reject", "--metrics"},
                new PrintStream(new ByteArrayOutputStream()));
        resources.addAll(parsed.resources());
        HttpProxyServer proxy = proxies.start(parsed.bootstrap());
        assertEquals("GET /public HTTP/1.1", body(get(proxy, "/a/..//public")));
        assertEquals(400, status(get(proxy, "/a%2Fb")));
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                () -> Launcher.parse(new String[] {"--path-with-escaped-slashes", "drop"},
                        new PrintStream(new ByteArrayOutputStream())));
        assertTrue(e.getMessage().contains("drop"), e.getMessage());
    }

    @Test
    void propertiesAndTheConfigDump() throws Exception {
        Properties p = new Properties();
        p.setProperty("mode", "reverse:" + upstream());
        p.setProperty("normalize_path", "true");
        p.setProperty("merge_slashes", "on");
        p.setProperty("path_with_escaped_slashes_action", "unescape_and_redirect");
        HttpProxyServer proxy = proxies.start(BootstrapView.fromProperties(p)
                .withAdmin(new InetSocketAddress(TestSupport.LOOPBACK, 0)));
        String redirect = get(proxy, "//a%2fb");
        assertEquals(307, status(redirect), redirect);
        assertTrue(redirect.contains("\r\nLocation: /a/b\r\n"), redirect);

        java.net.http.HttpClient http = java.net.http.HttpClient.newHttpClient();
        String dump = http.send(java.net.http.HttpRequest.newBuilder(java.net.URI.create(
                "http://127.0.0.1:" + proxy.getAdminAddress().getPort() + "/config_dump")).build(),
                java.net.http.HttpResponse.BodyHandlers.ofString()).body();
        Map<?, ?> bootstrap = (Map<?, ?>) ((Map<?, ?>) ((List<?>) ((Map<?, ?>) AdminTest.Json.parse(dump))
                .get("configs")).get(0)).get("bootstrap");
        assertEquals(Map.of("normalize_path", true, "merge_slashes", true, "path_with_escaped_slashes_action", "redirect"),
                bootstrap.get("path_normalization"));

        HttpProxyServer defaults = proxies.start(TestBootstrap.bootstrap()
                .withAdmin(new InetSocketAddress(TestSupport.LOOPBACK, 0)));
        String defaultDump = http.send(java.net.http.HttpRequest.newBuilder(java.net.URI.create(
                "http://127.0.0.1:" + defaults.getAdminAddress().getPort() + "/config_dump")).build(),
                java.net.http.HttpResponse.BodyHandlers.ofString()).body();
        Map<?, ?> defaultBootstrap = (Map<?, ?>) ((Map<?, ?>) ((List<?>) ((Map<?, ?>) AdminTest.Json.parse(defaultDump))
                .get("configs")).get(0)).get("bootstrap");
        assertEquals(Map.of("normalize_path", false, "merge_slashes", false, "path_with_escaped_slashes_action", "keep"),
                defaultBootstrap.get("path_normalization"));
    }
}

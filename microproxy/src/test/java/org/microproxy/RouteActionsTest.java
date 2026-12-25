package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.microproxy.MetricsAssertions.value;

import com.sun.net.httpserver.HttpServer;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.stream.Stream;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.microproxy.cache.HttpCache;
import org.microproxy.cache.MemoryCacheStore;
import org.microproxy.extras.AccessLogFormat;
import org.microproxy.http.WebSocketFrame;
import org.microproxy.stats.StatsRegistry;
import org.microproxy.tls.SelfSignedSslContextSource;

/**
 * What a reverse proxy's route does to a request besides sending it to a cluster: it rewrites its
 * path or {@code Host}, changes header fields, or answers it itself with a redirect or a fixed
 * response. The routes are in text form, as flags and properties give them.
 */
class RouteActionsTest {

    private final ChainTestSupport.Proxies proxies = new ChainTestSupport.Proxies();
    private final List<AutoCloseable> closeables = new ArrayList<>();
    private final StatsRegistry stats = StatsRegistry.create();
    private final RecordedFlows flows = new RecordedFlows();
    /** Each request the origin got: its target, {@code Host}, {@code x-envoy-original-path} and {@code X-A} values. */
    private final List<String> seen = new CopyOnWriteArrayList<>();
    private final HttpServer origin = TestSupport.origin(exchange -> {
        var h = exchange.getRequestHeaders();
        seen.add(exchange.getRequestURI() + " " + h.getFirst("Host") + " " + h.get("x-envoy-original-path") + " "
                + h.get("X-A"));
        exchange.getResponseHeaders().add("X-B", "server");
        if (!"plain".equals(exchange.getRequestURI().getQuery())) exchange.getResponseHeaders().add("Connection", "X-B");
        if (exchange.getRequestURI().getPath().endsWith("/cached")) {
            exchange.getResponseHeaders().add("Cache-Control", "max-age=60");
        }
        TestSupport.fixed(200, "ok").handle(exchange);
    });
    private final String address = "127.0.0.1:" + origin.getAddress().getPort();

    @AfterEach
    void tearDown() throws Exception {
        for (AutoCloseable c : closeables) c.close();
        proxies.close();
        origin.stop(0);
    }

    private HttpProxyServer start(HttpProxyServerBootstrap bootstrap, String... routes) {
        List<UpstreamCluster> clusters = List.of(
                UpstreamCluster.builder("api", "http").endpoint("127.0.0.1", origin.getAddress().getPort()).build());
        return proxies.start(bootstrap.withName("routes").withStats(stats).plusActivityTracker(flows).withReverseRoutes(ReverseRoutes.of(
                Stream.of(routes).map(r -> ReverseRoutes.Route.parse(r, clusters)).toList())));
    }

    /** With paths left as clients write them, but for what the routes themselves do. */
    private static HttpProxyServerBootstrap asWritten() {
        return MicroProxy.bootstrap().withNormalizePath(false).withMergeSlashes(false)
                .withPathWithEscapedSlashesAction(PathWithEscapedSlashesAction.KEEP_UNCHANGED);
    }

    private static String exchange(HttpProxyServer proxy, String line, String host, String... headers) throws Exception {
        StringBuilder sb = new StringBuilder((line.startsWith("/") ? "GET " + line : line) + " HTTP/1.1\r\nHost: " + host
                + "\r\nConnection: close\r\n");
        for (String h : headers) sb.append(h).append("\r\n");
        return TestSupport.rawExchange(proxy.getListenAddress(), sb + "\r\n");
    }

    private static int status(String response) {
        return Integer.parseInt(response.substring(9, 12));
    }

    private static String header(String response, String name) {
        String head = response.substring(0, response.indexOf("\r\n\r\n"));
        List<String> values = head.lines().skip(1).filter(l -> l.regionMatches(true, 0, name + ":", 0, name.length() + 1))
                .map(l -> l.substring(name.length() + 1).strip()).toList();
        return values.isEmpty() ? null : String.join("|", values);
    }

    private static String body(String response) {
        return response.substring(response.indexOf("\r\n\r\n") + 4);
    }

    /** What the origin got for {@code target}: its target and the original path, or the proxy's status. */
    private String rewritten(HttpProxyServer proxy, String target) throws Exception {
        seen.clear();
        long sent = value(stats, "cluster.api.upstream_rq_total");
        String response = exchange(proxy, target, "h.test");
        // (The test's origin has a 400 of its own for paths it cannot read.)
        if (value(stats, "cluster.api.upstream_rq_total") > sent && seen.isEmpty()) return "sent on";
        if (seen.isEmpty()) return Integer.toString(status(response));
        String[] got = seen.getFirst().split(" ");
        return got[0] + " " + got[2];
    }

    // ---- rewrites ------------------------------------------------------------------------------------

    @ParameterizedTest
    @CsvSource(delimiter = '|', quoteCharacter = '`', value = {
        // A prefix is whole segments, and so is what takes its place.
        "prefix:/api -> api prefix_rewrite:/v2 | /api/users?a=/api | /v2/users?a=/api [/api/users?a=/api]",
        "prefix:/api -> api prefix_rewrite:/v2 | /api | /v2 [/api]",
        "prefix:/api -> api prefix_rewrite:/v2/ | /api/ | /v2/ [/api/]",
        "prefix:/api -> api prefix_rewrite:/ | /api/users | /users [/api/users]",
        "prefix:/api -> api prefix_rewrite:/ | /api?q | /?q [/api?q]",
        "prefix:/ -> api prefix_rewrite:/v2 | /users | /v2/users [/users]",
        "any -> api prefix_rewrite:/v2 | /users | /v2/users [/users]",
        "path:/old -> api prefix_rewrite:/new | /old?q=1 | /new?q=1 [/old?q=1]",
        "regex:/o[a-z]+ -> api prefix_rewrite:/new | /old | /new [/old]",
        // The path as the routes saw it.
        "prefix:/api -> api prefix_rewrite:/v2 | /x/../%61pi/u | /v2/u [/api/u]",
        // An expression changes each match, on the path alone.
        "any -> api regex_rewrite:^/service/([^/]+)(/.*)$ substitution:\\2/instance/\\1 | /service/foo/v1/api?x | /v1/api/instance/foo?x [/service/foo/v1/api?x]",
        "any -> api regex_rewrite:one substitution:two | /xxx/one/yyy/one/zzz?one | /xxx/two/yyy/two/zzz?one [/xxx/one/yyy/one/zzz?one]",
        "any -> api regex_rewrite:^(.*?)one(.*)$ substitution:\\1two\\2 | /xxx/one/yyy/one/zzz | /xxx/two/yyy/one/zzz [/xxx/one/yyy/one/zzz]",
        "any -> api regex_rewrite:(?i)/xxx/ substitution:/yyy/ | /aaa/XxX/bbb | /aaa/yyy/bbb [/aaa/XxX/bbb]",
        "any -> api regex_rewrite:.* substitution:/$1\\0 | /a | /$1/a [/a]",
        "any -> api regex_rewrite:^/(a)?b substitution:/x\\1y | /b | /xy [/b]",
        // One that matches nothing leaves the path, and says so all the same.
        "any -> api regex_rewrite:^/none substitution:/x | /b | /b [/b]",
        // What a path must not become.
        "prefix:/api -> api prefix_rewrite:/ | /api//evil.test/x | 400",
        "any -> api regex_rewrite:^/api/(.*)$ substitution:/\\1 | /api//evil.test/x | 400",
        "any -> api regex_rewrite:^/api substitution: | /api | 400",
        "any -> api regex_rewrite:^/api/ substitution:x | /api/a | 400",
        "any -> api regex_rewrite:x substitution:. | /a/xx/b | 400",
        "any -> api regex_rewrite:x substitution:. | /a/.x;p/b | 400",
        "any -> api regex_rewrite:x substitution:e | /a/%2x%2x/b | 400",
        "any -> api regex_rewrite:x substitution:F | /a%2xb | 400",
        "any -> api regex_rewrite:x substitution:0 | /a%0xb | 400",
        // An escape of a plain letter, by which a rule on the path would be passed.
        "any -> api regex_rewrite:x substitution:1 | /%6xdmin | 400",
        "any -> api regex_rewrite:F substitution:G | /a%3Fb | 400",
        "any -> api regex_rewrite:A$ substitution: | /a%3A | 400",
        // An expression that does not match may match a path with its escaped slashes read as slashes.
        "any -> api regex_rewrite:^/a/b substitution:/x | /a%2Fb | 400",
        "any -> api regex_rewrite:^/c substitution:/x | /a%2Fb | /a%2Fb [/a%2Fb]",
        // Where an escaped slash is one to the server, the expression would have seen another path.
        "any -> api regex_rewrite:^/u/([^/]+)/(.*)$ substitution:/\\2/\\1 | /u/a%2Fb/c | 400",
        "prefix:/api -> api prefix_rewrite:/v2 | /api/a%2Fb | /v2/a%2Fb [/api/a%2Fb]",
        "prefix:/api -> api prefix_rewrite:/v2 | /api/..%2Fadmin | 400",
        // Too costly: an answer, not a busy thread.
        "any -> api regex_rewrite:/.*.*.*.*.*b$ substitution:/x | LONG | 400",
    })
    void aPathIsRewrittenOrRefused(String route, String target, String expected) throws Exception {
        if (target.equals("LONG")) target = "/" + "a".repeat(200);
        // (A second route: a path under another one is not refused for the lack of routes.)
        HttpProxyServer proxy = start(asWritten(), route, "any -> api");
        assertEquals(expected, rewritten(proxy, target));
    }

    /** The configured normalization holds for the path a rewrite makes. */
    @Test
    void aRewriteDoesNotUndoPathNormalization() throws Exception {
        String route = "any -> api regex_rewrite:x substitution:/";
        assertEquals("/a//b [/ax/b]", rewritten(start(asWritten(), route), "/ax/b"));
        assertEquals("400", rewritten(start(asWritten().withMergeSlashes(true), route), "/ax/b"));
    }

    @Test
    void theClientsOwnOriginalPathIsNeverPassedOn() throws Exception {
        HttpProxyServer proxy = start(MicroProxy.bootstrap(), "prefix:/api -> api prefix_rewrite:/v2", "any -> api");
        exchange(proxy, "/api/1", "h", "x-envoy-original-path: /forged", "Connection: x-envoy-original-path");
        exchange(proxy, "/other", "h", "X-Envoy-Original-Path: /forged");
        assertEquals(List.of("/v2/1 " + address + " [/api/1] null", "/other " + address + " null null"), seen);
        // Nor where no route rewrites: what a server may trust does not depend on the other routes.
        seen.clear();
        exchange(start(MicroProxy.bootstrap(), "any -> api"), "/x", "h", "x-envoy-original-path: /forged");
        assertEquals(List.of("/x " + address + " null null"), seen);
    }

    @Test
    void filtersAndLogsSeeTheClientsPathAndTheLastHookTheRewrittenOne() throws Exception {
        List<String> uris = new CopyOnWriteArrayList<>();
        HttpFiltersSource filter = HttpFilters.builder().onRequest(req -> {
            uris.add(req.uri());
            return null;
        }).beforeSending(req -> {
            uris.add(req.uri());
            return null;
        }).build();
        HttpProxyServer proxy = start(MicroProxy.bootstrap().withFiltersSource(filter), "prefix:/api -> api prefix_rewrite:/v2");
        assertEquals(200, status(exchange(proxy, "/api/1?q", "h")));
        assertEquals(List.of("/api/1?q", "/v2/1?q"), uris);
        FlowRecord record = flows.await("the record", r -> r.responseCode() == 200);
        assertEquals("/api/1?q", record.request().uri());
        assertEquals("/api/1?\u2588\u2588 /v2/1 /api/1 /api/1?\u2588\u2588", AccessLogFormat.envoy(
                "%REQ(:PATH)% %PATH(NQ:PATH)% %PATH(NQ)% %PATH(WQ:ORIG)%").format(record));
        exchange(start(MicroProxy.bootstrap(), "any -> direct_response:404"), "/x?q", "h");
        assertEquals("/x?\u2588\u2588 - /x?\u2588\u2588 -", AccessLogFormat.envoy("%PATH(WQ:PATH)% %PATH(WQ:ORIG)% %PATH()% %PATH(XX)%")
                .format(flows.await("the other", r -> r.responseCode() == 404)));
    }

    /** Those before the routes know the client's path, those after them the server's. */
    @Test
    void whoSeesWhichPath() throws Exception {
        List<String> asked = new CopyOnWriteArrayList<>();
        HttpServer service = TestSupport.origin(exchange -> {
            asked.add(exchange.getRequestURI().toString());
            TestSupport.fixed(200, "").handle(exchange);
        });
        closeables.add(() -> service.stop(0));
        List<String> traced = new CopyOnWriteArrayList<>();
        FlowTracer tracer = new FlowTracer() {
            @Override
            public FlowTrace startExchange(FlowContext flow, org.microproxy.http.HttpRequest request) {
                traced.add(request.uri());
                return FlowTrace.NONE;
            }

            @Override
            public void flowEnded(FlowRecord record) {
                traced.add(record.request().uri() + " " + record.rewrittenPath());
            }
        };
        String base = "http://127.0.0.1:" + service.getAddress().getPort();
        HttpProxyServer proxy = start(MicroProxy.bootstrap().withTracer(tracer)
                .plusFiltersSource(org.microproxy.extras.ExternalAuthorization.builder().service(URI.create(base + "/check"))
                        .timeout(java.time.Duration.ofSeconds(30)).build())
                .withRequestMirror(org.microproxy.extras.RequestMirror.builder().target(URI.create(base)).build()),
                "prefix:/api -> api prefix_rewrite:/v2");
        assertEquals(200, status(exchange(proxy, "/api/1?q", "h.test")));
        TestSupport.eventually("the check, the copy and the trace", () -> asked.size() == 2 && traced.size() == 2);
        assertTrue(asked.get(0).startsWith("/check") && asked.get(0).endsWith("/api/1?q") || asked.get(0).equals("/check"), asked.toString());
        assertEquals("/v2/1?q", asked.get(1), "a mirror gets what the server gets");
        assertEquals(List.of("/api/1?q", "/api/1?q /v2/1?q"), traced);
    }

    /** A redirect is an answer like any other: who may not ask gets none. */
    @Test
    void whatRunsBeforeARoutesAnswer() throws Exception {
        String redirect = "any -> path_redirect:/new";
        HttpProxyServer limited = start(MicroProxy.bootstrap().withFiltersSource(
                org.microproxy.extras.LocalRateLimiter.parse("1/1h").build()), redirect);
        assertEquals(301, status(exchange(limited, "/a", "h.test")));
        assertEquals(429, status(exchange(limited, "/a", "h.test")));
        HttpProxyServer login = start(MicroProxy.bootstrap().withProxyAuthenticator((user, password) -> false), redirect,
                "any -> api");
        assertEquals(407, status(exchange(login, "/a", "h.test")));
        HttpProxyServer checked = start(MicroProxy.bootstrap().plusFiltersSource(org.microproxy.extras.ExternalAuthorization.builder()
                .service(URI.create("http://" + address + "/x")).timeout(java.time.Duration.ofSeconds(30))
                .when((request, flow) -> false).build()), redirect);
        assertEquals(301, status(exchange(checked, "/a", "h.test")));
        HttpServer refusing = TestSupport.origin(TestSupport.fixed(403, "no"));
        closeables.add(() -> refusing.stop(0));
        HttpProxyServer refused = start(MicroProxy.bootstrap().plusFiltersSource(org.microproxy.extras.ExternalAuthorization.builder()
                .service(URI.create("http://127.0.0.1:" + refusing.getAddress().getPort() + "/x")).timeout(java.time.Duration.ofSeconds(30))
                .build()), redirect);
        assertEquals(403, status(exchange(refused, "/a", "h.test")));
        HttpProxyServer healthy = start(MicroProxy.bootstrap().withHealthCheckPath("/health", false), redirect);
        assertEquals(200, status(exchange(healthy, "/health", "h.test")));
    }

    /** A login asked for over http is a password in clear: the redirect to https comes first. */
    @Test
    void aRedirectToHttpsComesBeforeTheLogin() throws Exception {
        List<String> asked = new CopyOnWriteArrayList<>();
        HttpFiltersSource filter = HttpFilters.builder().onRequest(req -> {
            asked.add(req.uri());
            return null;
        }).build();
        HttpProxyServer proxy = start(MicroProxy.bootstrap().withTrustedProxies("127.0.0.1").withFiltersSource(filter)
                .withProxyAuthenticator((user, password) -> {
                    asked.add(user);
                    return false;
                }), "scheme:http path:/alone -> https_redirect:true", "scheme:http path:/port -> https_redirect:true port_redirect:8443 response_code:308",
                "scheme:http path:/more -> https_redirect:true path_redirect:/x", "any -> api");
        String login = "Proxy-Authorization: Basic YW5uOnNlY3JldA==";
        assertEquals("https://h.test/alone?q", header(exchange(proxy, "/alone?q", "h.test", login), "Location"));
        assertEquals("https://h.test:8443/port", header(exchange(proxy, "/a/../port", "h.test", login), "Location"));
        assertEquals(List.of(), asked);
        assertEquals(407, status(exchange(proxy, "/more", "h.test", login)), "any other redirect is for those who may ask");
        assertEquals(407, status(exchange(proxy, "/alone", "h.test", login, "X-Forwarded-Proto: https")));
        assertEquals(400, status(exchange(proxy, "/alone", "h.test/x", login)));
        assertEquals("direct_response", flows.await("a redirect", r -> r.responseCode() == 308).responseCodeDetails());
        assertEquals(2, value(stats, "http.routes.rq_direct_response"));
    }

    @Test
    void theCacheKnowsTheClientsPath() throws Exception {
        HttpProxyServer proxy = start(MicroProxy.bootstrap().withHttpCache(
                HttpCache.builder().store(new MemoryCacheStore(1 << 20)).build()),
                "prefix:/a -> api prefix_rewrite:/same", "prefix:/b -> api prefix_rewrite:/same");
        for (String target : List.of("/a/cached", "/a/cached", "/b/cached")) {
            assertEquals("ok", body(exchange(proxy, target, "h")));
        }
        assertEquals(2, seen.size(), "each path once: " + seen);
    }

    @Test
    void theHostCanBeRewrittenKeptOrTheServers() throws Exception {
        String[] routes = {"path:/literal -> api host_rewrite_literal:app.test:8080",
            "path:/own -> api auto_host_rewrite:true", "path:/kept -> api auto_host_rewrite:false", "any -> api"};
        for (boolean keep : new boolean[] {false, true}) {
            seen.clear();
            HttpProxyServer proxy = start(MicroProxy.bootstrap().withKeepHostHeader(keep), routes);
            for (String path : List.of("/literal", "/own", "/kept", "/other")) exchange(proxy, path, "h.test:81");
            assertEquals(List.of("/literal app.test:8080", "/own " + address, "/kept h.test:81",
                    "/other " + (keep ? "h.test:81" : address)),
                    seen.stream().map(s -> s.substring(0, s.indexOf(" null"))).toList());
        }
    }

    /** A literal {@code Host} that is one server's own name is not taken for that server's on a retry. */
    @Test
    void aRetryKeepsTheRewrittenPathAndHost() throws Exception {
        List<String> tried = new CopyOnWriteArrayList<>();
        HttpServer[] two = new HttpServer[2];
        for (int i = 0; i < 2; i++) {
            two[i] = TestSupport.origin(exchange -> {
                tried.add(exchange.getRequestURI() + " " + exchange.getRequestHeaders().getFirst("Host") + " "
                        + exchange.getRequestHeaders().get("x-envoy-original-path"));
                TestSupport.fixed(tried.size() == 1 ? 503 : 200, "two").handle(exchange);
            });
            HttpServer server = two[i];
            closeables.add(() -> server.stop(0));
        }
        String first = "127.0.0.1:" + two[0].getAddress().getPort();
        UpstreamCluster cluster = UpstreamCluster.parse("two=http://" + first + ",127.0.0.1:" + two[1].getAddress().getPort());
        for (String host : new String[] {first, "127.0.0.1:" + two[1].getAddress().getPort()}) {
            tried.clear();
            HttpProxyServer proxy = proxies.start(MicroProxy.bootstrap().withReverseRoutes(ReverseRoutes.of(List.of(
                    ReverseRoutes.Route.parse("prefix:/a -> two retry_on:5xx prefix_rewrite:/b host_rewrite_literal:"
                            + host, List.of(cluster))))));
            assertEquals("two", body(exchange(proxy, "/a/1", "h")));
            String got = "/b/1 " + host + " [/a/1]";
            assertEquals(List.of(got, got), tried);
        }
    }

    @Test
    void aRewrittenRequestGoesThroughAChainedProxy() throws Exception {
        List<String> targets = new CopyOnWriteArrayList<>();
        HttpServer chained = TestSupport.origin(exchange -> {
            targets.add(exchange.getRequestURI() + " " + exchange.getRequestHeaders().getFirst("Host"));
            TestSupport.fixed(200, "via").handle(exchange);
        });
        closeables.add(() -> chained.stop(0));
        HttpProxyServer proxy = start(MicroProxy.bootstrap().withChainProxyManager(
                new UpstreamProxyManager("http://127.0.0.1:" + chained.getAddress().getPort(), null, null)),
                "prefix:/api -> api prefix_rewrite:/v2 host_rewrite_literal:app.test");
        assertEquals("via", body(exchange(proxy, "/api/1?q", "h")));
        assertEquals(List.of("http://" + address + "/v2/1?q app.test"), targets);
    }

    @Test
    void aWebSocketsPathIsRewrittenToo() throws Exception {
        try (WebSocketTestSupport.EchoServer echo = new WebSocketTestSupport.EchoServer()) {
            HttpProxyServer proxy = proxies.start(MicroProxy.bootstrap().withReverseRoutes(ReverseRoutes.of(List.of(
                    ReverseRoutes.Route.parse("prefix:/ -> ws regex_rewrite:^/(.*)$ substitution:/ws/\\1",
                            List.of(UpstreamCluster.parse("ws=http://127.0.0.1:" + echo.raw().port())))))));
            try (Socket s = WebSocketTestSupport.connect(proxy, echo.raw())) {
                WebSocketTestSupport.sendFromClient(s.getOutputStream(), WebSocketFrame.text("ping"));
                assertEquals("echo:ping", WebSocketTestSupport.readFrame(s.getInputStream()).payloadAsText());
            }
            assertTrue(echo.upgradeRequest.startsWith("GET /ws/"), echo.upgradeRequest);
        }
    }

    /** Whatever normalizes paths first, by default or when told to, the routes and the rewrite go by the one path it gives. */
    @ParameterizedTest
    @org.junit.jupiter.params.provider.ValueSource(booleans = {true, false})
    void aNormalizedPathIsRoutedAndRewritten(boolean byDefault) throws Exception {
        HttpProxyServer proxy = start(byDefault ? MicroProxy.bootstrap() : MicroProxy.bootstrap().withNormalizePath(true)
                .withMergeSlashes(true).withPathWithEscapedSlashesAction(PathWithEscapedSlashesAction.REJECT_REQUEST),
                "prefix:/admin -> api prefix_rewrite:/v2", "any -> direct_response:404");
        for (String target : List.of("/admin/x", "/a/../admin/x", "/%61dmin/x", "//admin//x", "/a/%2e%2e/admin/x")) {
            assertEquals("/v2/x [/admin/x]", rewritten(proxy, target), target);
        }
        for (String target : List.of("/admin%2Fx", "/a%2F..%2Fadmin")) assertEquals("400", rewritten(proxy, target), target);
    }

    // ---- redirects -----------------------------------------------------------------------------------

    @ParameterizedTest
    @CsvSource(delimiter = '|', quoteCharacter = '`', value = {
        "any -> https_redirect:true | /a?b=c | h.test | 301 https://h.test/a?b=c",
        // A port serves the scheme it is of: it stays with that one, and goes with it.
        "any -> https_redirect:true | /a | h.test:80 | 301 https://h.test/a",
        "any -> https_redirect:true | /a | h.test:8080 | 301 https://h.test/a",
        "any -> https_redirect:true | /a | [2001:db8::1]:8080 | 301 https://[2001:db8::1]/a",
        "any -> https_redirect:true | /a | [2001:DB8::1] | 301 https://[2001:db8::1]/a",
        "any -> path_redirect:/b | /a | [::1]:8080 | 301 http://[::1]:8080/b",
        "any -> path_redirect:/b | /a | h.test:8080 | 301 http://h.test:8080/b",
        "any -> path_redirect:/b | /a | h.test:80 | 301 http://h.test/b",
        "any -> https_redirect:true port_redirect:443 | /a | h.test:8080 | 301 https://h.test/a",
        "any -> https_redirect:true port_redirect:8443 | /a | [::1]:80 | 301 https://[::1]:8443/a",
        "any -> scheme_redirect:https response_code:308 | /a | h.test | 308 https://h.test/a",
        "any -> host_redirect:new.test | /a?q | old.test:8080 | 301 http://new.test/a?q",
        "any -> host_redirect:new.test port_redirect:81 response_code:302 | /a | old.test | 302 http://new.test:81/a",
        "any -> path_redirect:/new | /old?q=1 | h.test | 301 http://h.test/new?q=1",
        "any -> path_redirect:/new?x=2 strip_query:true | /old?q=1 | h.test | 301 http://h.test/new?x=2",
        "any -> path_redirect:/new strip_query:true response_code:303 | /old?q=1 | h.test | 303 http://h.test/new",
        "any -> strip_query:true response_code:307 | /old?q=1 | h.test | 307 http://h.test/old",
        "prefix:/old -> prefix_rewrite:/new response_code:301 | /old/1?q | h.test | 301 http://h.test/new/1?q",
        "any -> regex_rewrite:^/(.*)[.]php$ substitution:/\\1 response_code:301 | /a.php?q | h.test | 301 http://h.test/a?q",
        // A path is never read as a host, nor a Host as more than one.
        "any -> https_redirect:true | //evil.test/a | h.test | 301 https://h.test//evil.test/a",
        "any -> regex_rewrite:^/r substitution: response_code:301 | /r//evil.test | h.test | 400",
        "any -> https_redirect:true | /a | h.test@evil.test | 400",
        "any -> https_redirect:true | /a | h.test/evil | 400",
        "any -> https_redirect:true | /a | h.test\\evil | 400",
        "any -> https_redirect:true | /a | `` | 400",
        // No loops.
        "any -> path_redirect:/a | /a | h.test | 508",
        "any -> scheme_redirect:http | /a | h.test:80 | 508",
    })
    void aRequestIsRedirected(String route, String target, String host, String expected) throws Exception {
        HttpProxyServer proxy = start(asWritten(), route);
        String response = exchange(proxy, target, host);
        String location = header(response, "Location");
        assertEquals(expected, status(response) + (location == null ? "" : " " + location));
        assertTrue(seen.isEmpty());
    }

    @Test
    void aRedirectIsCountedAndLogged() throws Exception {
        HttpProxyServer proxy = start(MicroProxy.bootstrap(), "any -> https_redirect:true response_headers_to_add:X-B=route");
        String response = exchange(proxy, "POST /a", "h.test", "Content-Length: 0");
        assertEquals(301, status(response));
        assertEquals("0", header(response, "Content-Length"));
        assertEquals("route", header(response, "X-B"));
        FlowRecord record = flows.await("the record", r -> r.responseCode() == 301);
        assertEquals("direct_response", record.responseCodeDetails());
        assertTrue(record.responseFlags().isEmpty());
        assertEquals(1, value(stats, "http.routes.rq_direct_response"));
    }

    @Test
    void optionsAsteriskHasNoPathToRedirectOrRewrite() throws Exception {
        List<String> lines = new CopyOnWriteArrayList<>();
        try (TestSupport.RawServer raw = TestSupport.rawServer(socket -> {
            lines.add(TestSupport.readUntil(socket.getInputStream(), "\r\n\r\n").lines().findFirst().orElseThrow());
            TestSupport.write(socket.getOutputStream(), "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        })) {
            HttpProxyServer proxy = proxies.start(MicroProxy.bootstrap().withReverseRoutes(ReverseRoutes.of(List.of(
                    ReverseRoutes.Route.parse("host:r.test -> https_redirect:true", List.of()),
                    ReverseRoutes.Route.parse("any -> raw prefix_rewrite:/v2",
                            List.of(UpstreamCluster.parse("raw=http://127.0.0.1:" + raw.port())))))));
            assertEquals(400, status(exchange(proxy, "OPTIONS *", "r.test")));
            assertEquals(200, status(exchange(proxy, "OPTIONS *", "h.test")));
        }
        assertEquals(List.of("OPTIONS * HTTP/1.1"), lines);
    }

    /** The route is known from the head: a body kept for a retry elsewhere is not waited for. */
    @Test
    void aRedirectDoesNotWaitForTheBody() throws Exception {
        HttpProxyServer proxy = start(MicroProxy.bootstrap().withRetryPolicy(
                RetryPolicy.builder().retryOn(RetryPolicy.RetryOn.FIVE_XX).numRetries(1).build()),
                "any -> path_redirect:/b");
        try (Socket s = ChainTestSupport.open(proxy.getListenAddress())) {
            TestSupport.write(s.getOutputStream(), "PUT /a HTTP/1.1\r\nHost: h.test\r\nContent-Length: 5\r\n\r\n");
            String head = TestSupport.readUntil(s.getInputStream(), "\r\n\r\n");
            assertEquals(301, status(head));
            assertEquals("close", header(head, "Connection"), "the body was not read");
        }
    }

    // ---- the scheme the client used ------------------------------------------------------------------------

    /** The guide's two routes: what comes over http is sent to https, and what comes over https is served. */
    private static final String[] SECURE = {"scheme:http -> https_redirect:true", "any -> api"};

    @Test
    void onAPlainListenerOnlyATrustedHopSaysWhichSchemeItWas() throws Exception {
        HttpProxyServer direct = start(MicroProxy.bootstrap(), SECURE);
        HttpProxyServer behind = start(MicroProxy.bootstrap().withTrustedProxies("127.0.0.0/8"), SECURE);
        HttpProxyServer others = start(MicroProxy.bootstrap().withTrustedProxies("10.0.0.0/8"), SECURE);
        String https = "X-Forwarded-Proto: https";
        assertEquals("https://h.test/a", header(exchange(direct, "/a", "h.test", https), "Location"), "a client's own");
        assertEquals("https://h.test/a", header(exchange(others, "/a", "h.test", https), "Location"), "of no trusted hop");
        assertEquals(200, status(exchange(behind, "/a", "h.test", https)));
        assertEquals(200, status(exchange(behind, "/a", "h.test", "X-Forwarded-Proto: http, HTTPS")), "the hop's is last");
        assertEquals("https://h.test/a", header(exchange(behind, "/a", "h.test", "X-Forwarded-Proto: http"), "Location"));
        assertEquals(301, status(exchange(behind, "/a", "h.test", https, "X-Forwarded-Proto: http")));
        // Without a scheme from the hop, it is the connection's.
        assertEquals(200, status(exchange(behind, "/a", "h.test", "X-Forwarded-Proto: WSS")));
        for (String none : new String[] {"X-None: 1", "X-Forwarded-Proto:", "X-Forwarded-Proto: https, ws", "X-Forwarded-Proto: https, x"}) {
            assertEquals(301, status(exchange(behind, "/a", "h.test", none)), none);
        }
        // Hops that write Forwarded are not asked for the other field, which a client may write.
        HttpProxyServer forwarded = start(MicroProxy.bootstrap().withTrustedProxies("127.0.0.1")
                .withTrustedProxyHeader("forwarded"), SECURE);
        assertEquals(301, status(exchange(forwarded, "/a", "h.test", https)));
        assertEquals(200, status(exchange(forwarded, "/a", "h.test", "Forwarded: proto=http, for=1.2.3.4;Proto=\"https\"")));
        assertEquals(301, status(exchange(forwarded, "/a", "h.test", "Forwarded: proto=https, for=1.2.3.4")));
        assertEquals(301, status(exchange(forwarded, "/a", "h.test", "Forwarded: proto=https;proto=https")));
        // Nor does a target's scheme count.
        assertEquals(301, status(exchange(direct, "GET https://h.test/a", "h.test")));
    }

    @Test
    void onATlsListenerRequestsAreHttps() throws Exception {
        SelfSignedSslContextSource tls = new SelfSignedSslContextSource();
        HttpProxyServer proxy = start(MicroProxy.bootstrap().withSslContextSource(tls), SECURE);
        try (HttpClient client = HttpClient.newBuilder().sslContext(tls.getSslContext()).build()) {
            for (HttpClient.Version version : HttpClient.Version.values()) {
                HttpResponse<String> r = client.send(HttpRequest.newBuilder(URI.create("https://localhost:"
                        + proxy.getListenAddress().getPort() + "/a")).version(version)
                        .header("X-Forwarded-Proto", "http").build(), HttpResponse.BodyHandlers.ofString());
                assertEquals(200, r.statusCode(), version.name());
            }
        }
    }

    /** A trusted hop that speaks TLS to the proxy, and says something else of its client, or nothing that can be read. */
    @Test
    void whatATrustedHopSaysIsNotOverruledByItsOwnConnection() throws Exception {
        SelfSignedSslContextSource tls = new SelfSignedSslContextSource();
        String[][] said = {{null, "200"}, {"https", "200"}, {"http", "301"}, {"https, http", "301"}, {"htps", "301"}, {" ", "301"}};
        HttpProxyServer proxy = start(MicroProxy.bootstrap().withSslContextSource(tls).withTrustedProxies("127.0.0.1"), SECURE);
        HttpProxyServer forwarded = start(MicroProxy.bootstrap().withSslContextSource(tls).withTrustedProxies("127.0.0.1")
                .withTrustedProxyHeader("forwarded"), SECURE);
        for (String[] s : said) {
            assertEquals(s[1], tlsStatus(tls, proxy, s[0] == null ? "X-None: 1" : "X-Forwarded-Proto: " + s[0]), s[0]);
        }
        assertEquals("200", tlsStatus(tls, forwarded, "Forwarded: for=192.0.2.1;proto=https"));
        assertEquals("200", tlsStatus(tls, forwarded, "Forwarded: for=192.0.2.1"), "says nothing: its connection counts");
        assertEquals("301", tlsStatus(tls, forwarded, "Forwarded: for=192.0.2.1;proto"), "says something that cannot be read");
        assertEquals("301", tlsStatus(tls, forwarded, "Forwarded: proto=\"https"));
        assertEquals("301", tlsStatus(tls, forwarded, "Forwarded: proto=https;proto=https"));
        assertEquals("200", tlsStatus(tls, forwarded, "X-Forwarded-Proto: http"), "not its header");
    }

    private static String tlsStatus(SelfSignedSslContextSource tls, HttpProxyServer proxy, String header) throws Exception {
        try (Socket s = tls.getSslContext().getSocketFactory().createSocket(TestSupport.LOOPBACK, proxy.getListenAddress().getPort())) {
            TestSupport.write(s.getOutputStream(), "GET /a HTTP/1.1\r\nHost: h.test\r\n" + header + "\r\nConnection: close\r\n\r\n");
            return TestSupport.readUntil(s.getInputStream(), "\r\n\r\n").substring(9, 12);
        }
    }

    /** What is behind a load balancer keeps the scheme it had in front of it. */
    @Test
    void anotherRedirectKeepsTheSchemeTheHopSays() throws Exception {
        HttpProxyServer behind = start(MicroProxy.bootstrap().withTrustedProxies("127.0.0.1"), "any -> path_redirect:/new");
        assertEquals("https://h.test:8443/new",
                header(exchange(behind, "/a", "h.test:8443", "X-Forwarded-Proto: https"), "Location"));
    }

    /** The cache answers before the routes, and cannot tell a trusted hop's https from http. */
    @Test
    void aSchemeOnlyTheRoutesKnowIsNotCombinedWithTheCache() throws Exception {
        HttpProxyServerBootstrap cached = MicroProxy.bootstrap().withHttpCache(
                HttpCache.builder().store(new MemoryCacheStore(1 << 20)).build());
        assertTrue(assertThrows(IllegalStateException.class, () -> start(cached.withTrustedProxies("127.0.0.1"), SECURE))
                .getMessage().contains("scheme:"));
        assertEquals(301, status(exchange(start(MicroProxy.bootstrap().withHttpCache(
                HttpCache.builder().store(new MemoryCacheStore(1 << 20)).build()), SECURE), "/a", "h")));
    }

    // ---- fixed answers -------------------------------------------------------------------------------

    @Test
    void aRouteAnswersItself() throws Exception {
        HttpProxyServer proxy = start(MicroProxy.bootstrap(),
                "path:/robots.txt -> direct_response:200 body:\"User-agent: *\"", "any -> direct_response:404");
        String response = exchange(proxy, "/robots.txt", "h");
        assertEquals(200, status(response));
        assertEquals("User-agent: *", body(response));
        assertEquals("text/plain; charset=utf-8", header(response, "Content-Type"));
        String head = exchange(proxy, "HEAD /robots.txt", "h");
        assertEquals("13", header(head, "Content-Length"));
        assertEquals("", body(head));
        String none = exchange(proxy, "/other", "h");
        assertEquals(404, status(none));
        assertEquals("", body(none));
        assertNull(header(none, "Location"));
        assertEquals(3, value(stats, "http.routes.rq_direct_response"));
    }

    // ---- header fields -------------------------------------------------------------------------------

    @Test
    void aRouteChangesHeaderFields() throws Exception {
        HttpProxyServer proxy = start(MicroProxy.bootstrap(),
                "path:/add -> api request_headers_to_add:X-A=1 request_headers_to_add:\"X-A=2 =3\" response_headers_to_add:X-B=route",
                "path:/append -> api request_headers_to_append:X-A=1 response_headers_to_append:X-B=route",
                "path:/set -> api request_headers_to_remove:x-a request_headers_to_add:X-A=1 response_headers_to_remove:x-b"
                        + " response_headers_to_add:X-B=route",
                "path:/remove -> api request_headers_to_remove:X-A response_headers_to_remove:X-B", "any -> api");
        List<String> b = new ArrayList<>();
        // (Without a Connection field, by which each end would take back what it sent itself.)
        for (String path : List.of("/add", "/append", "/set", "/remove", "/none")) {
            b.add(header(exchange(proxy, path + "?plain", "h", "X-A: client", "X-A: twice"), "X-B"));
        }
        assertEquals(List.of("[1, 2 =3]", "[client, twice, 1]", "[1]", "null", "[client, twice]"),
                seen.stream().map(s -> s.substring(s.indexOf(" null ") + 6)).toList(), "a server that reads the first reads the route's");
        assertEquals(java.util.Arrays.asList("route", "server|route", "route", null, "server"), b);
        seen.clear();
        for (String path : List.of("/add", "/append")) exchange(proxy, path, "h", "X-A: client", "Connection: X-A");
        assertEquals(List.of("[1, 2 =3]", "[1]"), seen.stream().map(s -> s.substring(s.indexOf(" null ") + 6)).toList(),
                "no Connection field takes it away");
    }

    /** Nor in a proxy that leaves headers alone, where the next hop would do as the client says. */
    @Test
    void aTransparentProxysRoutesAddFieldsNoClientRemoves() throws Exception {
        List<String> heads = new CopyOnWriteArrayList<>();
        try (TestSupport.RawServer raw = TestSupport.rawServer(socket -> {
            heads.add(TestSupport.readUntil(socket.getInputStream(), "\r\n\r\n"));
            TestSupport.write(socket.getOutputStream(), "HTTP/1.1 200 OK\r\nConnection: X-B, close\r\nContent-Length: 0\r\n\r\n");
        })) {
            HttpProxyServer proxy = proxies.start(MicroProxy.bootstrap().withTransparent(true).withReverseRoutes(ReverseRoutes.of(List.of(
                    ReverseRoutes.Route.parse("any -> raw request_headers_to_add:X-A=1 response_headers_to_add:X-B=route",
                            List.of(UpstreamCluster.parse("raw=http://127.0.0.1:" + raw.port())))))));
            String response = exchange(proxy, "/a", "h", "X-A: client", "Connection: X-A");
            assertEquals("1", header(heads.getFirst(), "X-A"));
            assertFalse(String.valueOf(header(heads.getFirst(), "Connection")).contains("X-A"), heads.getFirst());
            assertEquals("route", header(response, "X-B"));
            assertFalse(String.valueOf(header(response, "Connection")).contains("X-B"), response);
        }
    }

    @Test
    void theConfigDumpAndErrorsShowNoAddedValue() throws Exception {
        String route = "any -> api request_headers_to_add:\"Authorization=Bearer s3cret\" request_headers_to_add:X-Key=s3cret";
        HttpProxyServer proxy = start(MicroProxy.bootstrap().withAdmin(new InetSocketAddress("127.0.0.1", 0)), route);
        try (HttpClient client = HttpClient.newHttpClient()) {
            String dump = client.send(HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + proxy.getAdminAddress().getPort()
                    + "/config_dump")).build(), HttpResponse.BodyHandlers.ofString()).body();
            assertTrue(dump.contains("request_headers_to_add:Authorization=[redacted]"), dump);
            assertFalse(dump.contains("s3cret"));
        }
        for (String wrong : List.of(route + " num_retries:x", route.replace("X-Key", "X Key"),
                "any -> api request_header_to_add:X=s3cret", "any -> api request_headers_to_add:\"X=s3cret",
                "any -> api request_headers_to_add:Host=s3cret", "any -> nowhere request_headers_to_add:X=s3cret")) {
            String message = error(wrong);
            assertFalse(message.contains("s3cret"), message);
        }
    }

    /** What Java builds is what the text says. */
    @Test
    void theBuilderGivesTheSameRoutes() {
        UpstreamCluster api = UpstreamCluster.parse("api=http://a.test:80");
        List<ReverseRoutes.RouteBuilder> built = List.of(
                ReverseRoutes.route().scheme("http").redirect(ReverseRoutes.redirect().withScheme("https").withPort(8443)
                        .withResponseCode(308).withoutQuery()),
                ReverseRoutes.route().redirect(ReverseRoutes.redirect().withHost("b.test").withPath("/c?d")),
                ReverseRoutes.route().redirect(ReverseRoutes.redirect().withPathRewrite(ReverseRoutes.PathRewrite.prefix("/c"))),
                ReverseRoutes.route().path("/x").directResponse(200, "a b").responseHeadersToRemove("X-A"),
                ReverseRoutes.route().pathPrefix("/a").to(api).pathRewrite(ReverseRoutes.PathRewrite.regex("^/a", "/b\\0"))
                        .hostRewriteLiteral("c.test"),
                ReverseRoutes.route().to(api).autoHostRewrite(true).requestHeadersToRemove("X-A"));
        List<String> texts = List.of("scheme:http -> scheme_redirect:https port_redirect:8443 response_code:308 strip_query:true",
                "any -> host_redirect:b.test path_redirect:/c?d response_code:301", "any -> prefix_rewrite:/c response_code:301",
                "path:/x -> direct_response:200 body:\"a b\" response_headers_to_remove:X-A",
                "prefix:/a -> api regex_rewrite:^/a substitution:/b\\0 host_rewrite_literal:c.test",
                "any -> api auto_host_rewrite:true request_headers_to_remove:X-A");
        assertEquals(texts, built.stream().map(b -> b.build().toString()).toList());
        for (String text : texts) assertEquals(text, ReverseRoutes.Route.parse(text, List.of(api)).toString());
        ReverseRoutes.HeaderValue secret = ReverseRoutes.route().to(api).requestHeadersToAdd("X-Key", "s3cret").build()
                .requestHeadersToAdd().getFirst();
        assertEquals("s3cret", secret.value());
        assertFalse(secret.toString().contains("s3cret"));
    }

    /** A filter or script asked for the route as the request arrives gets the one it takes. */
    @Test
    void filtersAreToldTheRouteByScheme() throws Exception {
        List<String> routes = new CopyOnWriteArrayList<>();
        HttpFiltersSource source = new HttpFiltersSourceAdapter() {
            @Override
            public HttpFilters filterRequest(org.microproxy.http.HttpRequest request, FlowContext ctx) {
                routes.add(ctx.reverseRoute().orElseThrow().toString());
                return null;
            }
        };
        HttpProxyServer proxy = start(MicroProxy.bootstrap().withTrustedProxies("127.0.0.1").withFiltersSource(source),
                "scheme:http -> path_redirect:/x", "any -> api");
        exchange(proxy, "/a", "h", "X-Forwarded-Proto: https");
        exchange(proxy, "/a", "h");
        assertEquals(List.of("any -> api", "scheme:http -> path_redirect:/x response_code:301"), routes);
    }

    /** Every route in the guide's commands is one, to a cluster of the same command. */
    @Test
    void theGuidesRoutesAreRoutes() throws Exception {
        String guide = java.nio.file.Files.readString(DocsDriftTest.docsDir().resolve("guides/reverse-proxy.md"));
        int routes = 0;
        for (String block : guide.split("```")) {
            List<UpstreamCluster> clusters = new ArrayList<>(quoted(block, "--reverse-cluster '([^']*)'").stream()
                    .map(UpstreamCluster::parse).toList());
            if (clusters.isEmpty()) clusters.add(UpstreamCluster.parse("api=http://a.test:80"));
            for (String route : quoted(block, "--reverse-route '([^']*)'")) {
                ReverseRoutes.Route.parse(route, clusters);
                routes++;
            }
        }
        assertTrue(routes >= 18, routes + " routes");
    }

    private static List<String> quoted(String text, String regex) {
        return java.util.regex.Pattern.compile(regex).matcher(text).results().map(m -> m.group(1)).toList();
    }

    /** Whatever text a route is given, it is a route that reads back as it is, or an error. */
    @Test
    void anyTextIsARouteOrAnError() {
        List<UpstreamCluster> clusters = List.of(UpstreamCluster.parse("api=http://a.test:80"));
        String[] pieces = {"any", "->", "api", "prefix:/a", "path:/b", "scheme:http", "prefix_rewrite:/c", "regex_rewrite:(a|b)",
            "substitution:\\1", "substitution:\"\"", "https_redirect:true", "host_redirect:h.test", "path_redirect:/x?y=z",
            "port_redirect:81", "response_code:308", "strip_query:true", "direct_response:200", "body:\"a \"\"b\"", "body:x",
            "host_rewrite_literal:h:1", "auto_host_rewrite:false", "request_headers_to_remove:X-A", "\"", ":", "\\", "/", "=", ","};
        java.util.Random random = new java.util.Random(20261224);
        int routes = 0;
        for (int i = 0; i < 50_000; i++) {
            StringBuilder text = new StringBuilder(random.nextInt(4) > 0 ? "any ->" : "");
            for (int n = random.nextInt(6); n >= 0; n--) {
                text.append(random.nextInt(8) > 0 ? " " : "").append(pieces[random.nextInt(pieces.length)]);
            }
            ReverseRoutes.Route route;
            try {
                route = ReverseRoutes.Route.parse(text.toString(), clusters);
            } catch (IllegalArgumentException e) {
                continue;
            }
            routes++;
            assertEquals(route.toString(), ReverseRoutes.Route.parse(route.toString(), clusters).toString(), text.toString());
        }
        assertTrue(routes > 1000, routes + " routes");
    }

    // ---- the other protocols ---------------------------------------------------------------------------

    @Test
    void overHttp2() throws Exception {
        HttpProxyServer proxy = start(MicroProxy.bootstrap().withHttp2Cleartext(true),
                "prefix:/api -> api prefix_rewrite:/v2", "prefix:/up -> https_redirect:true", "any -> direct_response:200 body:hi");
        try (H2TestClient c = H2TestClient.cleartext(proxy.getListenAddress(), "x.test").handshake()) {
            c.get(1, "/api/1");
            assertEquals("ok", c.response(1).text());
            c.get(3, "/up?q");
            assertEquals("https://x.test/up?q", c.response(3).header("location"));
            c.get(5, "/", "content-type", "application/grpc", "te", "trailers");
            H2TestClient.Response fixed = c.response(5);
            assertEquals("hi", fixed.text());
            assertEquals("200", fixed.header(":status"));
        }
        assertEquals(List.of("/v2/1 " + address + " [/api/1] null"), seen);
    }

    @Test
    void toAnHttp2Server() throws Exception {
        List<String> got = new CopyOnWriteArrayList<>();
        H2TestOrigin.Options options = new H2TestOrigin.Options();
        options.cleartext = true;
        H2TestOrigin h2c = new H2TestOrigin(null, options, s -> {
            got.add(s.header(":path") + " " + s.header(":authority") + " " + s.header("x-envoy-original-path"));
            s.respond(200, false, "content-length", "2");
            s.data("h2".getBytes(java.nio.charset.StandardCharsets.US_ASCII), true);
        });
        closeables.add(() -> H2TestOrigin.closeQuietly(h2c));
        HttpProxyServer proxy = proxies.start(MicroProxy.bootstrap().withReverseRoutes(ReverseRoutes.of(List.of(
                ReverseRoutes.Route.parse("prefix:/api -> h2 prefix_rewrite:/v2 host_rewrite_literal:app.test",
                        List.of(UpstreamCluster.parse("h2=h2c://127.0.0.1:" + h2c.port())))))));
        assertEquals("h2", body(exchange(proxy, "/api/1?q", "h")));
        assertEquals(List.of("/v2/1?q app.test /api/1?q"), got);
    }

    /** A 2xx to an extended CONNECT says that the tunnel is open: an answer of the proxy's own is none to a WebSocket. */
    @Test
    void noAnswerOfItsOwnOpensAWebSocketOverHttp2() throws Exception {
        HttpFiltersSource filter = HttpFilters.builder().onRequest(req -> !req.uri().equals("/filter") ? null
                : new org.microproxy.http.DefaultFullHttpResponse(org.microproxy.http.HttpVersion.HTTP_1_1,
                        org.microproxy.http.HttpResponseStatus.OK, "hi".getBytes(java.nio.charset.StandardCharsets.US_ASCII))).build();
        HttpProxyServer proxy = start(MicroProxy.bootstrap().withHttp2Cleartext(true).withFiltersSource(filter),
                "path:/ok -> direct_response:200 body:hi", "path:/none -> direct_response:204", "path:/up -> https_redirect:true", "any -> direct_response:404");
        try (H2TestClient c = H2TestClient.cleartext(proxy.getListenAddress(), "x.test").handshake()) {
            int stream = 1;
            for (String[] each : new String[][] {{"/ok", "501"}, {"/none", "501"}, {"/filter", "501"}, {"/up", "301"}}) {
                c.headers(stream, List.of(new io.github.mahmoudimus.http2.HeaderField(":method", "CONNECT"),
                        new io.github.mahmoudimus.http2.HeaderField(":protocol", "websocket"), new io.github.mahmoudimus.http2.HeaderField(":scheme", "http"),
                        new io.github.mahmoudimus.http2.HeaderField(":authority", "x.test"), new io.github.mahmoudimus.http2.HeaderField(":path", each[0]),
                        new io.github.mahmoudimus.http2.HeaderField("sec-websocket-version", "13")), false);
                assertEquals(each[1], c.response(stream).header(":status"), each[0]);
                stream += 2;
            }
            c.get(stream, "/ok");
            assertEquals("200", c.response(stream).header(":status"));
        }
    }

    /** Requests over HTTP/3 are for https: a redirect there is one to itself. */
    @Test
    void overHttp3() throws Exception {
        SelfSignedSslContextSource tls = new SelfSignedSslContextSource();
        HttpProxyServer proxy = start(MicroProxy.bootstrap().withSslContextSource(tls).withHttp3(true),
                "prefix:/api -> api prefix_rewrite:/v2", "prefix:/up -> https_redirect:true",
                "prefix:/old -> host_redirect:new.test", "any -> direct_response:200 body:hi");
        try (H3TestClient c = H3TestClient.connect(new InetSocketAddress(TestSupport.LOOPBACK,
                proxy.getListenAddress().getPort()), "localhost", tls.getCertificate())) {
            assertEquals("ok", c.get("/api/1").text());
            assertEquals(508, c.get("/up").status());
            H3TestClient.Response moved = c.get("/old");
            assertEquals(301, moved.status());
            assertEquals("https://new.test/old", moved.header("location"));
            assertEquals("hi", c.get("/x").text());
        }
        assertEquals(List.of("/v2/1 " + address + " [/api/1] null"), seen);
    }

    // ---- configuration -------------------------------------------------------------------------------

    private static String error(String route) {
        List<UpstreamCluster> clusters = List.of(UpstreamCluster.parse("api=http://a.test:80"));
        return assertThrows(IllegalArgumentException.class, () -> ReverseRoutes.Route.parse(route, clusters), route).getMessage();
    }

    @ParameterizedTest
    @CsvSource(delimiter = '|', quoteCharacter = '`', value = {
        "any -> prefix_rewrite:/new | names no cluster",
        "any -> regex_rewrite:a substitution:b | names no cluster",
        "any -> api https_redirect:true | both a cluster and",
        "any -> api direct_response:200 | both a cluster and",
        "any -> https_redirect:true direct_response:200 | both a redirect and a direct_response",
        "any -> https_redirect:true scheme_redirect:https | https_redirect and scheme_redirect",
        "any -> https_redirect:yes | https_redirect is true or false",
        "any -> https_redirect:false | changes nothing",
        "any -> response_code:301 | changes nothing",
        "any -> scheme_redirect:ftp | http or https",
        "any -> response_code:304 https_redirect:true | 301, 302, 303, 307 or 308",
        "any -> host_redirect:a.test:81 | host_redirect",
        "any -> port_redirect:0 | port_redirect",
        "any -> path_redirect:new | path_redirect",
        "any -> path_redirect://evil.test | path_redirect",
        "any -> path_redirect:/a/../b | path_redirect",
        "any -> path_redirect:/a#b | path_redirect",
        "any -> path_redirect:/a prefix_rewrite:/b | one of path_redirect, prefix_rewrite and regex_rewrite",
        "any -> api prefix_rewrite:/a regex_rewrite:a substitution:b | one of",
        "any -> api prefix_rewrite:a | prefix_rewrite",
        "any -> api prefix_rewrite:/a?b | prefix_rewrite",
        "any -> api prefix_rewrite:/../a | prefix_rewrite",
        "any -> api regex_rewrite:a | substitution",
        "any -> api substitution:a | regex_rewrite",
        "any -> api regex_rewrite:( substitution:a | regular expression",
        "any -> api regex_rewrite:(a) substitution:\\2 | group 2",
        "any -> api regex_rewrite:(a) substitution:\\x | \\0 to \\9",
        "any -> api regex_rewrite:(a) substitution:/a?b | substitution",
        "any -> api regex_rewrite:(a) substitution:\"/a b\" | substitution",
        "any -> api host_rewrite_literal:a/b | host_rewrite_literal",
        "any -> api host_rewrite_literal:a@b | host_rewrite_literal",
        "any -> api host_rewrite_literal:a.test auto_host_rewrite:true | host_rewrite_literal and auto_host_rewrite",
        "any -> https_redirect:true host_rewrite_literal:a.test | answers itself",
        "any -> https_redirect:true retry_on:5xx | answers itself",
        "any -> direct_response:200 request_headers_to_add:X=1 | answers itself",
        "any -> direct_response:301 | direct_response",
        "any -> direct_response:199 | direct_response",
        "any -> direct_response:204 body:x | no body",
        "any -> api body:x | direct_response",
        "any -> api request_headers_to_add:X | <name>=<value>",
        "any -> api request_headers_to_add:Content-Length=1 | Content-Length",
        "any -> api request_headers_to_remove:host | host",
        "any -> api response_headers_to_add:Transfer-Encoding=x | Transfer-Encoding",
        "any -> api response_headers_to_remove:a:b | header name",
        "any -> api request_headers_to_add::path=/x | header name",
        "any -> api request_headers_to_add:Connection=close | Connection",
        "any -> api response_headers_to_add:Keep-Alive=1 | Keep-Alive",
        "any -> api response_headers_to_add:Proxy-Authorization=x | Proxy-Authorization",
        "any -> api request_headers_to_add:X-Envoy-Original-Path=/x | X-Envoy-Original-Path",
        "any -> api request_headers_to_remove:Upgrade | Upgrade",
        "any -> api response_headers_to_remove:Sec-WebSocket-Accept | Sec-WebSocket-Accept",
        "any -> api regex_rewrite:a substitution:%2F | substitution",
        "any -> api regex_rewrite:(a) substitution:%\\1 | substitution",
        "scheme:ftp -> api | http or https",
        "any -> api prefix_rewrite:/a prefix_rewrite:/b | given twice",
        "any -> api prefix_rewrite:\"/a | closing quote",
    })
    void whatMakesNoSenseIsRefused(String route, String problem) {
        String message = error(route);
        assertTrue(message.contains(problem), message);
    }

    @Test
    void aHeadersValueCannotEndItsLine() {
        for (String c : new String[] {"\r", "\n", "\0", "\u007f", "\u0100"}) {
            for (String option : new String[] {"request_headers_to_add", "response_headers_to_add"}) {
                String message = error("any -> api " + option + ":\"X=s3cret" + c + "Y: 1\"");
                assertTrue(message.contains("the value of the header X"), message);
                assertFalse(message.contains("s3cret"), message);
            }
        }
    }

    @Test
    void aRoutesTextIsReadBack() {
        List<UpstreamCluster> clusters = List.of(UpstreamCluster.parse("api=http://a.test:80"));
        for (String text : List.of(
                "prefix:/api -> api prefix_rewrite:/v2 host_rewrite_literal:app.test:81",
                "any -> api*2 regex_rewrite:\"^/a \"\"b\"\"(.*)\" substitution:\\1 auto_host_rewrite:false",
                "any -> scheme_redirect:https port_redirect:8443 response_code:308 strip_query:true",
                "any -> host_redirect:a.test path_redirect:/b?c=d response_code:301",
                "prefix:/a -> prefix_rewrite:/b response_code:301",
                "path:/x -> direct_response:200 body:\"a \"\"b\"\" -> c\" response_headers_to_add:X-A=[redacted]",
                "scheme:http host:a.test -> direct_response:404",
                "any -> api request_headers_to_remove:X-A request_headers_to_add:X-A=[redacted] response_headers_to_remove:X-C"
                        + " response_headers_to_append:X-D=[redacted]")) {
            ReverseRoutes.Route route = ReverseRoutes.Route.parse(text, clusters);
            assertEquals(route.toString(), ReverseRoutes.Route.parse(route.toString(), clusters).toString());
            assertEquals(text, route.toString());
        }
        assertEquals("any -> scheme_redirect:https response_code:301",
                ReverseRoutes.Route.parse("any -> https_redirect:true", clusters).toString());
    }
}

package org.microproxy.starlark;

import static java.nio.charset.StandardCharsets.ISO_8859_1;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.microproxy.TestSupport.client;
import static org.microproxy.TestSupport.eventually;
import static org.microproxy.TestSupport.get;
import static org.microproxy.TestSupport.url;

import com.sun.net.httpserver.HttpServer;
import java.io.BufferedInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.FileTime;
import java.time.Instant;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Queue;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.regex.Pattern;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.microproxy.ChainedProxy;
import org.microproxy.ChainedProxyAdapter;
import org.microproxy.DestinationPolicy;
import org.microproxy.HttpFiltersAdapter;
import org.microproxy.HttpFiltersChain;
import org.microproxy.HttpFiltersSource;
import org.microproxy.HttpProxyServer;
import org.microproxy.HttpProxyServerBootstrap;
import org.microproxy.ReverseRoutes;
import org.microproxy.TestBootstrap;
import org.microproxy.TestSupport;
import org.microproxy.UpstreamCluster;
import org.microproxy.extras.ExternalAuthorization;
import org.microproxy.extras.FaultInjection;
import org.microproxy.extras.FlowFilter;
import org.microproxy.extras.LocalRateLimiter;
import org.microproxy.extras.RequestMirror;
import org.microproxy.extras.ResponseCompressor;
import org.microproxy.http.HttpObject;
import org.microproxy.stats.Counter;
import org.microproxy.stats.StatsRegistry;

/**
 * A script's {@code filter_config(req, ctx)} gives each exchange per-route configs for the extras
 * filters, as Envoy's {@code typed_per_filter_config}: once per exchange, before any filter sees
 * the request; an invalid result sets nothing and is answered {@code 500}.
 */
class ScriptedFilterConfigTest {

    private final List<AutoCloseable> closeables = new ArrayList<>();
    private final StatsRegistry stats = StatsRegistry.create();

    @AfterEach
    void tearDown() throws Exception {
        for (AutoCloseable c : closeables.reversed()) c.close();
    }

    private HttpServer origin() {
        HttpServer origin = TestSupport.origin(TestSupport.echo());
        closeables.add(() -> origin.stop(0));
        return origin;
    }

    private ScriptedProxy script(String source) throws Exception {
        return ScriptedProxy.builder(source, "filter_config.star").stats(stats).build();
    }

    private HttpProxyServer start(HttpProxyServerBootstrap bootstrap) {
        HttpProxyServer proxy = bootstrap.withPort(0).withStats(stats).start();
        closeables.add(proxy::abort);
        return proxy;
    }

    private HttpProxyServer start(HttpFiltersSource... filters) {
        return start(TestBootstrap.bootstrap().withFiltersSource(HttpFiltersChain.of(filters)));
    }

    private HttpClient clientOf(HttpProxyServer proxy) {
        HttpClient client = client(proxy);
        closeables.add(client::close);
        return client;
    }

    private long counter(String name) {
        return ((Counter) stats.get(name)).value();
    }

    // ---------------------------------------------------------------------------------------
    // Each filter
    // ---------------------------------------------------------------------------------------

    @Test
    void aRouteGetsARateLimitOfItsOwnAndAnotherNone() throws Exception {
        HttpServer origin = origin();
        // The limiter's own config limits nothing; the routes choose.
        LocalRateLimiter limiter = LocalRateLimiter.builder().maxTokens(1).fillInterval(Duration.ofHours(1))
                .when((r, f) -> false).build();
        ScriptedProxy script = script("""
                def filter_config(req, ctx):
                    if req.path.startswith("/api"):
                        return {"local_rate_limit": {"name": "api", "rate": "2/1h", "headers": True}}
                    if req.path.startswith("/free"):
                        return {"local_rate_limit": False}
                    return None
                """);
        // The limiter before the script: the choice is made while the filters are made.
        HttpClient client = clientOf(start(limiter, script));
        assertEquals(200, get(client, url(origin, "/api/1")).statusCode());
        HttpResponse<String> second = get(client, url(origin, "/api/2"));
        assertEquals(200, second.statusCode());
        assertEquals("2", second.headers().firstValue("x-ratelimit-limit").orElse(null));
        HttpResponse<String> third = get(client, url(origin, "/api/3"));
        assertEquals(429, third.statusCode());
        for (int i = 0; i < 3; i++) assertEquals(200, get(client, url(origin, "/free/" + i)).statusCode());
        assertEquals(3, limiter.enabledCount(), "only the route's requests were counted");
    }

    @Test
    void aReloadedScriptsNewRateUnderTheSameNameStartsWithFullBuckets(@TempDir Path dir) throws Exception {
        HttpServer origin = origin();
        LocalRateLimiter limiter = LocalRateLimiter.builder().maxTokens(100).fillInterval(Duration.ofSeconds(1)).build();
        Path file = dir.resolve("filter_config.star");
        String source = """
                def filter_config(req, ctx):
                    return {"local_rate_limit": {"name": "api", "rate": "%s", "headers": True}}
                """;
        Files.writeString(file, source.formatted("1/1h"));
        ScriptedProxy script = ScriptedProxy.builder(file).stats(stats).build();
        HttpClient client = clientOf(start(limiter, script));
        assertEquals(200, get(client, url(origin, "/a")).statusCode());
        assertEquals(429, get(client, url(origin, "/a")).statusCode());
        Files.writeString(file, source.formatted("3/1h"));
        Files.setLastModifiedTime(file, FileTime.from(Instant.now().plusSeconds(5)));
        // Until the reload: 429 under the old rate, never 500.
        java.util.concurrent.atomic.AtomicReference<HttpResponse<String>> last =
                new java.util.concurrent.atomic.AtomicReference<>();
        eventually("the reloaded rate", () -> {
            HttpResponse<String> r = get(client, url(origin, "/a"));
            last.set(r);
            assertTrue(r.statusCode() == 429 || r.statusCode() == 200, r.statusCode() + " " + r.body());
            return "3".equals(r.headers().firstValue("x-ratelimit-limit").orElse(null));
        });
        HttpResponse<String> reloaded = last.get();
        assertEquals(200, reloaded.statusCode(), reloaded.body());
        assertEquals("2", reloaded.headers().firstValue("x-ratelimit-remaining").orElse(null));
    }

    @Test
    void aRouteGetsFaultsOfItsOwnWhereTheFilterHasNone() throws Exception {
        HttpServer origin = origin();
        FaultInjection fault = FaultInjection.builder().abort(100, 500).build();
        ScriptedProxy script = script("""
                def filter_config(req, ctx):
                    if req.path == "/abort":
                        return {"fault": {"abort": "100:503"}}
                    if req.path == "/calm":
                        return {"fault": False}
                    if req.path == "/own":
                        return {"fault": None, "mirror": None}
                    return None
                """);
        // The script first, so that its 500 for a result it cannot read would come before the fault.
        HttpClient client = clientOf(start(script, fault));
        assertEquals(503, get(client, url(origin, "/abort")).statusCode());
        assertEquals(200, get(client, url(origin, "/calm")).statusCode());
        HttpResponse<String> other = get(client, url(origin, "/other"));
        assertEquals(500, other.statusCode(), "the filter's own abort");
        assertEquals("fault filter abort", other.body());
        HttpResponse<String> own = get(client, url(origin, "/own"));
        assertEquals("fault filter abort", own.body(), "None keeps the filter's own config");
    }

    @Test
    void aRouteTurnsCompressionOffOrSetsItsOwnMinimum() throws Exception {
        HttpServer origin = TestSupport.origin(exchange -> {
            byte[] body = "x".repeat(200).getBytes(ISO_8859_1);
            exchange.getResponseHeaders().set("Content-Type", "text/plain");
            exchange.sendResponseHeaders(200, body.length);
            exchange.getResponseBody().write(body);
            exchange.close();
        });
        closeables.add(() -> origin.stop(0));
        ResponseCompressor compressor = ResponseCompressor.builder().codings("gzip").build();
        ScriptedProxy script = script("""
                def filter_config(req, ctx):
                    if req.path == "/off":
                        return {"compression": False}
                    if req.path == "/big-only":
                        return {"compression": {"min_content_length": 1000}}
                    return None
                """);
        HttpClient client = clientOf(start(script, compressor));
        assertEquals("gzip", encoding(client, url(origin, "/plain")));
        assertNull(encoding(client, url(origin, "/off")));
        assertNull(encoding(client, url(origin, "/big-only")));
    }

    private static String encoding(HttpClient client, String url) throws Exception {
        HttpResponse<byte[]> r = client.send(HttpRequest.newBuilder(URI.create(url)).header("Accept-Encoding", "gzip")
                .timeout(Duration.ofSeconds(30)).build(), HttpResponse.BodyHandlers.ofByteArray());
        assertEquals(200, r.statusCode());
        return r.headers().firstValue("Content-Encoding").orElse(null);
    }

    @Test
    void aRouteChoosesWhetherAndWhereItsRequestsAreCopied() throws Exception {
        BlockingQueue<String> atMirror = new LinkedBlockingQueue<>();
        BlockingQueue<String> atOther = new LinkedBlockingQueue<>();
        ServerSocket mirrorServer = mirror(atMirror);
        ServerSocket otherServer = mirror(atOther);
        HttpServer origin = origin();
        ScriptedProxy script = script("""
                def filter_config(req, ctx):
                    if req.path == "/copy":
                        return {"mirror": True}
                    if req.path == "/elsewhere":
                        return {"mirror": {"target": "127.0.0.1:%d", "percent": 100}}
                    if req.path == "/overridden":
                        return {"mirror": True}
                    if req.path == "/never":
                        return {"mirror": {"percent": 0}}
                    return {"mirror": False}

                def on_request(req, ctx):
                    if req.path == "/overridden":
                        req.mirror = False
                """.formatted(otherServer.getLocalPort()));
        // Every request copied by the mirror's own share: the routes choose otherwise.
        RequestMirror mirror = RequestMirror.builder().target("http://127.0.0.1:" + mirrorServer.getLocalPort())
                .percent(0).build();
        HttpClient client = clientOf(start(TestBootstrap.bootstrap().withFiltersSource(script).withRequestMirror(mirror)));
        for (String path : List.of("/skip", "/overridden", "/never", "/copy", "/elsewhere")) {
            assertEquals(200, get(client, url(origin, path)).statusCode(), path);
        }
        eventually("two copies to count as sent", () -> mirror.sent() == 2);
        eventually("the copies' threads to end", () -> mirror.active() == 0);
        assertEquals("GET /copy HTTP/1.1", atMirror.poll(20, TimeUnit.SECONDS));
        assertEquals("GET /elsewhere HTTP/1.1", atOther.poll(20, TimeUnit.SECONDS));
        assertNull(atMirror.poll(), "req.mirror comes after the route's config");
        assertNull(atOther.poll());
    }

    @Test
    void aMirrorChoiceSetBackToNoneGoesBackToTheRoutesChoice() throws Exception {
        BlockingQueue<String> atMirror = new LinkedBlockingQueue<>();
        ServerSocket mirrorServer = mirror(atMirror);
        HttpServer origin = origin();
        ScriptedProxy script = script("""
                def filter_config(req, ctx):
                    return {"mirror": True} if req.path == "/route-copies" else None

                def on_request(req, ctx):
                    req.mirror = False
                    req.mirror = None
                """);
        // The mirror's own share copies nothing: only the route's choice copies.
        RequestMirror mirror = RequestMirror.builder().target("http://127.0.0.1:" + mirrorServer.getLocalPort())
                .percent(0).build();
        HttpClient client = clientOf(start(TestBootstrap.bootstrap().withFiltersSource(script).withRequestMirror(mirror)));
        assertEquals(200, get(client, url(origin, "/own-share")).statusCode());
        assertEquals(200, get(client, url(origin, "/route-copies")).statusCode());
        eventually("the copy to count as sent", () -> mirror.sent() == 1);
        eventually("the copy's thread to end", () -> mirror.active() == 0);
        assertEquals("GET /route-copies HTTP/1.1", atMirror.poll(20, TimeUnit.SECONDS));
        assertNull(atMirror.poll(), "the mirror's own share for the other");
    }

    /** A mirror that records the request line of every request it gets and answers {@code 204}. */
    private ServerSocket mirror(BlockingQueue<String> lines) throws IOException {
        ServerSocket server = new ServerSocket();
        server.bind(new InetSocketAddress(TestSupport.LOOPBACK, 0), 50);
        closeables.add(server);
        Thread.ofVirtual().start(() -> {
            while (!server.isClosed()) {
                try {
                    Socket s = server.accept();
                    Thread.ofVirtual().start(() -> {
                        try (s) {
                            InputStream in = s.getInputStream();
                            String requestLine = line(in);
                            while (!line(in).isEmpty()) {
                                // the headers
                            }
                            lines.add(requestLine);
                            s.getOutputStream().write(
                                    "HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n".getBytes(ISO_8859_1));
                        } catch (IOException ignored) {
                            // a test peer
                        }
                    });
                } catch (IOException e) {
                    return;
                }
            }
        });
        return server;
    }

    private static String line(InputStream in) throws IOException {
        ByteArrayOutputStream b = new ByteArrayOutputStream();
        int c;
        while ((c = in.read()) >= 0 && c != '\n') b.write(c);
        if (c < 0) throw new IOException("closed");
        String s = b.toString(ISO_8859_1);
        return s.endsWith("\r") ? s.substring(0, s.length() - 1) : s;
    }

    /** An authorization service that denies every request, counting the checks. */
    private ExternalAuthorization denyingAuthz(AtomicInteger checks) {
        HttpServer service = TestSupport.origin(exchange -> {
            checks.incrementAndGet();
            exchange.sendResponseHeaders(403, -1);
            exchange.close();
        });
        closeables.add(() -> service.stop(0));
        ExternalAuthorization authz = ExternalAuthorization.builder().timeout(Duration.ofSeconds(20)).destinationPolicy(DestinationPolicy.permitAll())
                .service(URI.create(url(service, ""))).build();
        closeables.add(authz);
        return authz;
    }

    @Test
    void aRouteTurnsTheCheckOffThoughTheCheckComesBeforeTheScript() throws Exception {
        HttpServer origin = origin();
        AtomicInteger checks = new AtomicInteger();
        ExternalAuthorization authz = denyingAuthz(checks);
        ScriptedProxy script = script("""
                def filter_config(req, ctx):
                    if req.path.startswith("/public/"):
                        return {"ext_authz": False}
                    return None
                """);
        // As the launcher places it: the check first.
        HttpClient client = clientOf(start(TestBootstrap.bootstrap().withMetrics(true)
                .withFiltersSource(authz.placeIn(script))));
        assertEquals(200, get(client, url(origin, "/public/a")).statusCode());
        assertEquals(403, get(client, url(origin, "/private")).statusCode());
        assertEquals(200, get(client, url(origin, "/public/b")).statusCode());
        assertEquals(1, checks.get());
        assertEquals(2, authz.disabledByRouteCount());
        assertEquals(2, counter("ext_authz.disabled_by_route"));
    }

    /** Else a client could name itself the user, on a page for which nobody is asked. */
    @Test
    void aClientsOwnUserHeaderIsRemovedAlsoWhereTheCheckIsOff() throws Exception {
        HttpServer origin = TestSupport.origin(TestSupport.echo());
        closeables.add(() -> origin.stop(0));
        ExternalAuthorization authz = ExternalAuthorization.builder().timeout(Duration.ofSeconds(20)).destinationPolicy(DestinationPolicy.permitAll())
                .service(URI.create("http://127.0.0.1:9/")).allowedUpstreamHeaders("X-User").build();
        closeables.add(authz);
        ScriptedProxy script = script("""
                def filter_config(req, ctx):
                    return {"ext_authz": False}
                """);
        HttpProxyServer proxy = start(TestBootstrap.bootstrap().withReverseProxy("http://127.0.0.1:" + origin.getAddress().getPort())
                .withFiltersSource(authz.placeIn(script)));
        String answer = TestSupport.rawExchange(proxy.getListenAddress(), "GET /public/a HTTP/1.1\r\nHost: a\r\nConnection: close\r\n"
                + "X-User: admin\r\nx-user: root\r\nX_User: admin\r\nX-Other: 1\r\n\r\n");
        assertTrue(answer.startsWith("HTTP/1.1 200") && answer.contains("h:x-other: 1"), answer);
        assertFalse(answer.contains("admin") || answer.contains("root"), answer);
        assertEquals(1, authz.disabledByRouteCount());
    }

    @Test
    void aConfigLastsOneExchangeOfAKeptAliveConnection() throws Exception {
        HttpServer origin = origin();
        AtomicInteger checks = new AtomicInteger();
        ExternalAuthorization authz = denyingAuthz(checks);
        ScriptedProxy script = script("""
                def filter_config(req, ctx):
                    return {"ext_authz": False} if req.path == "/open" else None
                """);
        HttpProxyServer proxy = start(TestBootstrap.bootstrap().withFiltersSource(authz.placeIn(script)));
        String host = "127.0.0.1:" + origin.getAddress().getPort();
        try (Socket s = new Socket(TestSupport.LOOPBACK, proxy.getListenAddress().getPort())) {
            s.setSoTimeout(30_000);
            InputStream in = new BufferedInputStream(s.getInputStream());
            for (String path : List.of("/open", "/closed", "/open")) {
                TestSupport.write(s.getOutputStream(),
                        "GET http://" + host + path + " HTTP/1.1\r\nHost: " + host + "\r\n\r\n");
                String head = TestSupport.readUntil(in, "\r\n\r\n");
                int status = Integer.parseInt(head.split(" ", 3)[1]);
                assertEquals(path.equals("/open") ? 200 : 403, status, path + ": " + head);
                java.util.regex.Matcher m = Pattern.compile("(?i)content-length: *(\\d+)").matcher(head);
                if (m.find()) in.readNBytes(Integer.parseInt(m.group(1)));
            }
        }
        assertEquals(1, checks.get());
    }

    @Test
    void eachHttp2StreamHasItsOwnConfig() throws Exception {
        HttpServer origin = origin();
        AtomicInteger checks = new AtomicInteger();
        ExternalAuthorization authz = denyingAuthz(checks);
        ScriptedProxy script = script("""
                def filter_config(req, ctx):
                    return {"ext_authz": False} if req.path == "/open" else None
                """);
        String upstream = "127.0.0.1:" + origin.getAddress().getPort();
        HttpProxyServer proxy = start(TestBootstrap.bootstrap().withReverseProxy("http://" + upstream)
                .withHttp2Cleartext(true).withFiltersSource(authz.placeIn(script)));
        org.microproxy.H2StreamClient h2 = org.microproxy.H2StreamClient.cleartext(proxy.getListenAddress(), upstream);
        closeables.add(h2);
        org.microproxy.H2StreamClient.Stream open = h2.open(h2.request("GET", "/open"), true);
        org.microproxy.H2StreamClient.Stream closed = h2.open(h2.request("GET", "/closed"), true);
        org.microproxy.H2StreamClient.Stream openAgain = h2.open(h2.request("GET", "/open"), true);
        assertEquals(200, open.status());
        assertEquals(403, closed.status());
        assertEquals(200, openAgain.status());
        assertEquals(1, checks.get());
    }

    @Test
    void theHookSeesTheReverseRouteTheRequestMatched() throws Exception {
        HttpServer api = origin();
        HttpServer site = origin();
        UpstreamCluster apiCluster = UpstreamCluster.parse("api=http://127.0.0.1:" + api.getAddress().getPort());
        UpstreamCluster siteCluster = UpstreamCluster.parse("site=http://127.0.0.1:" + site.getAddress().getPort());
        ScriptedProxy script = script("""
                def filter_config(req, ctx):
                    route = ctx.route
                    if route == None:
                        return {"fault": {"abort": "100:599"}}
                    if route["cluster"] == "api" and route["clusters"] == ["api"]:
                        return {"fault": {"abort": "100:503"}}
                    if route["route"] == "prefix:/ -> site":
                        return {"fault": {"abort": "100:502"}}
                    return None
                """);
        FaultInjection fault = FaultInjection.builder().build();
        HttpProxyServer proxy = start(TestBootstrap.bootstrap().withFiltersSource(HttpFiltersChain.of(script, fault))
                .withReverseRoutes(ReverseRoutes.of(ReverseRoutes.route().pathPrefix("/api").to(apiCluster),
                        ReverseRoutes.route().pathPrefix("/").to(siteCluster))));
        String base = "http://127.0.0.1:" + proxy.getListenAddress().getPort();
        HttpClient plain = HttpClient.newHttpClient();
        closeables.add(plain::close);
        assertEquals(503, plain.send(HttpRequest.newBuilder(URI.create(base + "/api/x")).build(),
                HttpResponse.BodyHandlers.ofString()).statusCode());
        assertEquals(502, plain.send(HttpRequest.newBuilder(URI.create(base + "/page")).build(),
                HttpResponse.BodyHandlers.ofString()).statusCode());
    }

    @Test
    void ctxHasTheIdentityOfAVerifiedToken(@org.junit.jupiter.api.io.TempDir java.nio.file.Path dir) throws Exception {
        java.security.KeyPair keys = java.security.KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        java.util.Base64.Encoder url = java.util.Base64.getUrlEncoder().withoutPadding();
        byte[] encoded = keys.getPublic().getEncoded();
        java.nio.file.Path set = java.nio.file.Files.writeString(dir.resolve("keys.json"),
                "{\"keys\":[{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"x\":\"" + url.encodeToString(
                        java.util.Arrays.copyOfRange(encoded, encoded.length - 32, encoded.length)) + "\"}]}");
        String signed = url.encodeToString("{\"alg\":\"EdDSA\"}".getBytes()) + "." + url.encodeToString(
                "{\"iss\":\"i\",\"sub\":\"ann\",\"exp\":4102444800,\"n\":12345678901234567890,\"r\":{\"x\":[\"a\",null,1.50]}}"
                        .getBytes());
        java.security.Signature signer = java.security.Signature.getInstance("Ed25519");
        signer.initSign(keys.getPrivate());
        signer.update(signed.getBytes());
        String token = signed + "." + url.encodeToString(signer.sign());
        HttpServer origin = origin();
        ScriptedProxy script = script("""
                def filter_config(req, ctx):
                    i = ctx.identity
                    if i == None:
                        return {"fault": {"abort": "100:418"}}
                    ok = i == {"id": "corp/ann", "provider": "corp", "subject": "ann", "claims": {"iss": "i",
                        "sub": "ann", "exp": 4102444800, "n": 12345678901234567890, "r": {"x": ["a", None, "1.50"]}}}
                    return {"fault": {"abort": "100:503" if ok else "100:500"}}
                """);
        HttpProxyServer proxy = start(TestBootstrap.bootstrap()
                .withFiltersSource(HttpFiltersChain.of(script, FaultInjection.builder().build()))
                .withJwtProviders(org.microproxy.JwtProvider.builder("corp").issuer("i").audiences("*").localJwks(set).build())
                .withReverseRoutes(ReverseRoutes.of(ReverseRoutes.route().to(UpstreamCluster.parse(
                        "api=http://127.0.0.1:" + origin.getAddress().getPort()))
                        .jwt(new ReverseRoutes.JwtRule(List.of("corp"), true)))));
        URI uri = URI.create("http://127.0.0.1:" + proxy.getListenAddress().getPort() + "/x");
        HttpClient plain = HttpClient.newHttpClient();
        closeables.add(plain::close);
        assertEquals(503, plain.send(HttpRequest.newBuilder(uri).header("Authorization", "Bearer " + token).build(),
                HttpResponse.BodyHandlers.ofString()).statusCode());
        assertEquals(418, plain.send(HttpRequest.newBuilder(uri).build(), HttpResponse.BodyHandlers.ofString()).statusCode());
    }

    @Test
    void withoutReverseRoutesTheHooksRouteIsNone() throws Exception {
        HttpServer origin = origin();
        ScriptedProxy script = script("""
                def filter_config(req, ctx):
                    return {"fault": {"abort": "100:418"}} if ctx.route == None else None
                """);
        HttpClient client = clientOf(start(script, FaultInjection.builder().build()));
        assertEquals(418, get(client, url(origin, "/x")).statusCode());
    }

    static final String GUIDE_EXAMPLE = """
            def filter_config(req, ctx):
                route = ctx.route                      # the reverse route the request matched, or None
                if req.path == "/health" or req.path.startswith("/health/"):
                    return {"ext_authz": False, "local_rate_limit": False, "compression": False}
                if route != None and route["cluster"] == "api":
                    return {
                        "local_rate_limit": {"name": "api", "rate": "100/1s", "burst": 200,
                                             "key": "header:x-api-key", "headers": True},
                        "fault": {"delay": "1:200"},                   # 1% of API calls wait 200 ms
                        "mirror": {"target": "127.0.0.1:8081", "percent": 10},
                    }
                if req.path.startswith("/static/"):
                    return {"compression": {"min_content_length": 1024,
                                            "content_types": ["text/css", "application/javascript"]}}
                return None                            # every filter's own config
            """;

    @Test
    void theGuidesExampleRunsAsWritten() throws Exception {
        HttpServer api = origin();
        HttpServer site = origin();
        UpstreamCluster apiCluster = UpstreamCluster.parse("api=http://127.0.0.1:" + api.getAddress().getPort());
        UpstreamCluster siteCluster = UpstreamCluster.parse("site=http://127.0.0.1:" + site.getAddress().getPort());
        LocalRateLimiter limiter = LocalRateLimiter.builder().maxTokens(1).fillInterval(Duration.ofHours(1)).build();
        ScriptedProxy script = script(ScriptedReadmeTest.inDocs(GUIDE_EXAMPLE));
        HttpProxyServer proxy = start(TestBootstrap.bootstrap().withFiltersSource(HttpFiltersChain.of(script, limiter))
                .withReverseRoutes(ReverseRoutes.of(ReverseRoutes.route().pathPrefix("/api").to(apiCluster),
                        ReverseRoutes.route().to(siteCluster))));
        String base = "http://127.0.0.1:" + proxy.getListenAddress().getPort();
        HttpClient plain = HttpClient.newHttpClient();
        closeables.add(plain::close);
        for (int i = 0; i < 3; i++) {
            assertEquals(200, plain.send(HttpRequest.newBuilder(URI.create(base + "/health")).build(),
                    HttpResponse.BodyHandlers.ofString()).statusCode(), "the limiter is off for /health");
        }
        HttpResponse<String> call = plain.send(HttpRequest.newBuilder(URI.create(base + "/api/orders"))
                .header("x-api-key", "k").build(), HttpResponse.BodyHandlers.ofString());
        assertEquals(200, call.statusCode());
        assertEquals("200", call.headers().firstValue("x-ratelimit-limit").orElse(null), "the API route's burst");
        assertEquals(Map.of("api", "100/1000ms,burst=200,key=header:x-api-key,headers"),
                limiter.perRouteConfigs().entrySet().stream().collect(java.util.stream.Collectors.toMap(
                        Map.Entry::getKey, e -> e.getValue().toString())));
        // The limiter's own config elsewhere, /healthz included: one token. /health/../page is /page,
        // to the hook and the server, as a reverse proxy normalizes paths.
        assertEquals(200, plain.send(HttpRequest.newBuilder(URI.create(base + "/healthz")).build(),
                HttpResponse.BodyHandlers.ofString()).statusCode());
        assertEquals(429, plain.send(HttpRequest.newBuilder(URI.create(base + "/health/../page")).build(),
                HttpResponse.BodyHandlers.ofString()).statusCode(), "/health/../page is /page");
        assertEquals(429, plain.send(HttpRequest.newBuilder(URI.create(base + "/page")).build(),
                HttpResponse.BodyHandlers.ofString()).statusCode());
    }

    // ---------------------------------------------------------------------------------------
    // The path the hook sees
    // ---------------------------------------------------------------------------------------

    /** The body of the {@code 400} for a path a server may read as another one, with {@code filter_config} defined. */
    private static final String AMBIGUOUS =
            "a server may read the path as another one, which makes its filter config ambiguous\n";

    /** The status line and body of {@code GET target}, sent as written, one request per connection. */
    private static String[] send(HttpProxyServer proxy, String target, String host) throws IOException {
        try (Socket s = new Socket(TestSupport.LOOPBACK, proxy.getListenAddress().getPort())) {
            s.setSoTimeout(30_000);
            InputStream in = new BufferedInputStream(s.getInputStream());
            TestSupport.write(s.getOutputStream(), "GET " + target + " HTTP/1.1\r\nHost: " + host
                    + "\r\nConnection: close\r\n\r\n");
            String head = TestSupport.readUntil(in, "\r\n\r\n");
            java.util.regex.Matcher m = Pattern.compile("(?i)content-length: *(\\d+)").matcher(head);
            String body = m.find() ? new String(in.readNBytes(Integer.parseInt(m.group(1))), ISO_8859_1) : "";
            return new String[] {head.split(" ", 3)[1], body};
        }
    }

    @Test
    void theLineAboutAnAmbiguousPathHasNoSecretOfItsUrl() throws Exception {
        HttpProxyServer proxy = start(TestBootstrap.bootstrap().withFiltersSource(
                script("def filter_config(req, ctx):\n    return None\n")));
        java.util.logging.Logger logger = java.util.logging.Logger.getLogger(ScriptedProxy.class.getName());
        List<String> lines = new java.util.concurrent.CopyOnWriteArrayList<>();
        java.util.logging.Handler handler = new java.util.logging.Handler() {
            @Override
            public void publish(java.util.logging.LogRecord record) {
                if (record.getMessage().contains("may read the path")) lines.add(record.getMessage());
            }

            @Override
            public void flush() {}

            @Override
            public void close() {}
        };
        java.util.logging.Level before = logger.getLevel();
        handler.setLevel(java.util.logging.Level.ALL);
        logger.setLevel(java.util.logging.Level.FINE);
        logger.addHandler(handler);
        try {
            assertEquals("400", send(proxy, "http://alice:s3cret@a.example/x/../y?token=s3cret", "a.example")[0]);
        } finally {
            logger.removeHandler(handler);
            logger.setLevel(before);
        }
        assertEquals(1, lines.size(), lines.toString());
        assertTrue(lines.getFirst().contains("the path of http://a.example/x/../y as another"), lines.getFirst());
    }

    /** Paths with dot segments, plain and escaped, that are /admin once the segments are removed. */
    private static final List<String> DOT_PATHS = List.of("/health/../admin", "/health/%2E%2E/admin",
            "/health/./../admin", "/health/x/../../admin", "/health/.%2e/admin", "/health/%2e/../admin");

    @Test
    void withNormalizePathTheHookSeesThePathTheServerGets() throws Exception {
        HttpServer origin = origin();
        AtomicInteger checks = new AtomicInteger();
        ExternalAuthorization authz = denyingAuthz(checks);
        ScriptedProxy script = script("""
                def filter_config(req, ctx):
                    return {"ext_authz": False} if req.path.startswith("/health/") else None
                """);
        HttpProxyServer proxy = start(TestBootstrap.bootstrap().withNormalizePath(true)
                .withFiltersSource(authz.placeIn(script)));
        String host = "127.0.0.1:" + origin.getAddress().getPort();
        assertEquals("200", send(proxy, "http://" + host + "/health/live", host)[0]);
        for (String path : DOT_PATHS) {
            assertEquals("403", send(proxy, "http://" + host + path, host)[0], path + " is /admin");
        }
        assertEquals(DOT_PATHS.size(), checks.get());
    }

    @Test
    void withoutNormalizePathADotSegmentIsAnsweredFourHundredWithoutCallingTheHook() throws Exception {
        HttpServer origin = origin();
        String host = "127.0.0.1:" + origin.getAddress().getPort();
        FaultInjection fault = FaultInjection.builder().build();
        HttpProxyServer proxy = start(script(COUNTING_HOOK), fault);
        for (String path : DOT_PATHS) {
            String[] r = send(proxy, "http://" + host + path, host);
            assertEquals("400", r[0], path + ": " + r[1]);
            assertEquals(AMBIGUOUS, r[1], path);
        }
        assertEquals(0, counter("script.filter_config_calls"), "the hook is not given such a path");
        assertEquals(0, fault.abortsInjected());
    }

    /** Paths a server may read as other ones: merged slashes, stripped parameters, escaped slashes. */
    private static final List<String> AMBIGUOUS_PATHS = List.of("/health//../admin", "/health/..;/admin",
            "/pub//../admin/..;/../users", "/a%2Fb", "/health%2f..%5cadmin", "/app;jsessionid=X");

    /** A hook that counts its calls and chooses a fault for /health/. */
    private static final String COUNTING_HOOK = """
            CALLS = stats.counter("filter_config_calls")

            def filter_config(req, ctx):
                CALLS.inc()
                ctx.vars["seen"] = req.path
                return {"fault": {"abort": "100:418"}} if req.path.startswith("/health/") else None

            def on_request(req, ctx):
                req.headers["x-seen"] = ctx.vars["seen"]
            """;

    @Test
    void aPathAServerMayReadAsAnotherIsAnsweredFourHundredWithoutCallingTheHook() throws Exception {
        HttpServer origin = origin();
        String host = "127.0.0.1:" + origin.getAddress().getPort();
        FaultInjection fault = FaultInjection.builder().build();
        HttpProxyServer plain = start(script(COUNTING_HOOK), fault);
        UpstreamCluster site = UpstreamCluster.parse("site=http://" + host);
        FaultInjection routedFault = FaultInjection.builder().build();
        // (By default a reverse proxy normalizes such paths, or refuses them, before the hook.)
        HttpProxyServer routed = start(TestBootstrap.bootstrap().withNormalizePath(false).withMergeSlashes(false)
                .withPathWithEscapedSlashesAction(org.microproxy.PathWithEscapedSlashesAction.KEEP_UNCHANGED)
                .withFiltersSource(HttpFiltersChain.of(script(COUNTING_HOOK), routedFault))
                .withReverseRoutes(ReverseRoutes.of(ReverseRoutes.route().pathPrefix("/health").to(site),
                        ReverseRoutes.route().to(site))));
        String routedHost = "127.0.0.1:" + routed.getListenAddress().getPort();
        for (String path : AMBIGUOUS_PATHS) {
            // Without routes (the server gets the path as sent), and with a path route.
            String[] r = send(plain, "http://" + host + path, host);
            assertEquals("400", r[0], path + ": " + r[1]);
            assertEquals(AMBIGUOUS, r[1], path);
            // (The routes refuse some of them first, with their own 400.)
            r = send(routed, path, routedHost);
            assertEquals("400", r[0], path + ": " + r[1]);
        }
        assertEquals(0, counter("script.filter_config_calls"), "the hook is not given such a path");
        assertEquals(0, fault.abortsInjected() + routedFault.abortsInjected());
        assertEquals("418", send(plain, "http://" + host + "/health/live", host)[0]);
        assertEquals(1, counter("script.filter_config_calls"));
    }

    @ParameterizedTest
    @ValueSource(strings = {"/health%2%46..%2%46admin", "/health%2%66..%2%66admin", "/health%%32F..%%32Fadmin",
        "/health%5%43..%5%43admin", "/health%%35C..%%35Cadmin"})
    void aPathWithAMalformedEscapeIsAnsweredFourHundredWithoutCallingTheHook(String path) throws Exception {
        HttpServer origin = origin();
        String host = "127.0.0.1:" + origin.getAddress().getPort();
        FaultInjection fault = FaultInjection.builder().build();
        HttpProxyServer plain = start(script(COUNTING_HOOK), fault);
        String[] r = send(plain, "http://" + host + path, host);
        assertEquals("400", r[0], path + ": " + r[1]);
        assertEquals(AMBIGUOUS, r[1], path);
        // Behind a route for every path, which sends the server the normalized path.
        UpstreamCluster site = UpstreamCluster.parse("site=http://" + host);
        FaultInjection routedFault = FaultInjection.builder().build();
        HttpProxyServer routed = start(TestBootstrap.bootstrap()
                .withFiltersSource(HttpFiltersChain.of(script(COUNTING_HOOK), routedFault))
                .withReverseRoutes(ReverseRoutes.of(ReverseRoutes.route().pathPrefix("/").to(site))));
        r = send(routed, path, "127.0.0.1:" + routed.getListenAddress().getPort());
        assertEquals("400", r[0], path + ": " + r[1]);
        assertEquals(0, counter("script.filter_config_calls"), "the hook is not given such a path");
        assertEquals(0, fault.abortsInjected() + routedFault.abortsInjected());
    }

    @Test
    void withoutTheHookAPathAServerMayReadAsAnotherGoesThrough() throws Exception {
        HttpServer origin = origin();
        String host = "127.0.0.1:" + origin.getAddress().getPort();
        HttpProxyServer proxy = start(script("""
                def on_request(req, ctx):
                    req.headers["x-hooked"] = "yes"
                """));
        for (String path : AMBIGUOUS_PATHS) {
            String[] r = send(proxy, "http://" + host + path, host);
            assertEquals("200", r[0], path + ": " + r[1]);
            assertTrue(r[1].contains("h:x-hooked: yes\n"), path + ": " + r[1]);
        }
    }

    @Test
    void allowedAmbiguousPathsAreGivenToTheHookOnceNormalized() throws Exception {
        HttpServer origin = origin();
        String host = "127.0.0.1:" + origin.getAddress().getPort();
        FaultInjection fault = FaultInjection.builder().build();
        ScriptedProxy script = ScriptedProxy.builder(COUNTING_HOOK, "filter_config.star").stats(stats)
                .allowAmbiguousPathsInFilterConfig(true).build();
        HttpProxyServer proxy = start(script, fault);
        long calls = 0;
        for (String path : AMBIGUOUS_PATHS) {
            String seen = FlowFilter.normalizedPath(path);
            String[] r = send(proxy, "http://" + host + path, host);
            assertEquals(seen.startsWith("/health/") ? "418" : "200", r[0], path + ": " + r[1]);
            if (r[0].equals("200")) assertTrue(r[1].contains("h:x-seen: " + seen + "\n"), path + ": " + r[1]);
            assertEquals(++calls, counter("script.filter_config_calls"), path + ": called once");
        }
        assertEquals("200", send(proxy, "http://" + host + "/app;jsessionid=X", host)[0], "the session id case");
        assertEquals(++calls, counter("script.filter_config_calls"));
    }

    @Test
    void aHiddenSlashBeforeTheCheckLeavesTheCheckOn() throws Exception {
        HttpServer origin = origin();
        AtomicInteger checks = new AtomicInteger();
        ExternalAuthorization authz = denyingAuthz(checks);
        ScriptedProxy script = script("""
                def filter_config(req, ctx):
                    return {"ext_authz": False} if req.path.startswith("/health") else None
                """);
        HttpProxyServer proxy = start(TestBootstrap.bootstrap().withFiltersSource(authz.placeIn(script)));
        String host = "127.0.0.1:" + origin.getAddress().getPort();
        assertEquals("403", send(proxy, "http://" + host + "/health%2F..%2Fadmin", host)[0]);
        assertEquals(1, checks.get());
        assertEquals(0, authz.disabledByRouteCount());
    }

    @Test
    void aStrippedParameterBeforeTheCheckLeavesTheCheckOnBehindARoute() throws Exception {
        HttpServer origin = origin();
        AtomicInteger checks = new AtomicInteger();
        ExternalAuthorization authz = denyingAuthz(checks);
        ScriptedProxy script = script("""
                def filter_config(req, ctx):
                    return {"ext_authz": False} if req.path.startswith("/health/") else None
                """);
        UpstreamCluster site = UpstreamCluster.parse("site=http://127.0.0.1:" + origin.getAddress().getPort());
        HttpProxyServer proxy = start(TestBootstrap.bootstrap().withFiltersSource(authz.placeIn(script))
                .withReverseRoutes(ReverseRoutes.of(ReverseRoutes.route().to(site))));
        String host = "127.0.0.1:" + proxy.getListenAddress().getPort();
        assertEquals("403", send(proxy, "/health/..;/admin", host)[0]);
        assertEquals("200", send(proxy, "/health/live", host)[0]);
        assertEquals(1, checks.get());
        assertEquals(1, authz.disabledByRouteCount());
    }

    @Test
    void aRequestTheRoutesRefuseIsNotGivenToTheHook() throws Exception {
        HttpServer origin = origin();
        UpstreamCluster x = UpstreamCluster.parse("x=http://127.0.0.1:" + origin.getAddress().getPort());
        UpstreamCluster rest = UpstreamCluster.parse("rest=http://127.0.0.1:" + origin.getAddress().getPort());
        FaultInjection fault = FaultInjection.builder().build();
        ScriptedProxy script = script("""
                def filter_config(req, ctx):
                    return {"fault": {"abort": "100:418"}}
                """);
        HttpProxyServer proxy = start(TestBootstrap.bootstrap().withFiltersSource(HttpFiltersChain.of(script, fault))
                .withReverseRoutes(ReverseRoutes.of(ReverseRoutes.route().pathPrefix("/x").to(x),
                        ReverseRoutes.route().to(rest))));
        String host = "127.0.0.1:" + proxy.getListenAddress().getPort();
        // /x%2Fy is under /x only with %2F read as a slash: the routes refuse it.
        assertEquals("400", send(proxy, "/x%2Fy", host)[0]);
        assertEquals(0, fault.abortsInjected(), "the hook chose nothing for it");
        assertEquals("418", send(proxy, "/x/y", host)[0]);
    }

    // ---------------------------------------------------------------------------------------
    // Once per exchange
    // ---------------------------------------------------------------------------------------

    @Test
    void theHookRunsOncePerExchangeThroughAStaleResendAndARetry() throws Exception {
        // Request 0 is answered on a kept-alive connection; request 1, on that connection, finds it
        // closed (a stale connection, sent again on its own); then a 503 the policy retries.
        AtomicInteger n = new AtomicInteger();
        TestSupport.RawServer origin = TestSupport.rawServer(s -> {
            InputStream in = new BufferedInputStream(s.getInputStream());
            while (true) {
                String head = TestSupport.readUntil(in, "\r\n\r\n");
                if (!head.endsWith("\r\n\r\n")) return;
                switch (n.getAndIncrement()) {
                    case 0 -> TestSupport.write(s.getOutputStream(), "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nfirst");
                    case 1 -> {
                        s.close();
                        return;
                    }
                    case 2 -> {
                        TestSupport.write(s.getOutputStream(),
                                "HTTP/1.1 503 Busy\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbusy");
                        return;
                    }
                    default -> TestSupport.write(s.getOutputStream(), "HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nsecond");
                }
            }
        });
        closeables.add(origin);
        ScriptedProxy script = script("""
                CALLS = stats.counter("filter_config_calls")

                def upstream_policy(req, ctx):
                    return {"retry_on": "5xx", "num_retries": 1}

                def filter_config(req, ctx):
                    CALLS.inc()
                    return {"fault": False}
                """);
        HttpClient client = clientOf(start(TestBootstrap.bootstrap().withMetrics(true).withFiltersSource(script)));
        String base = "http://127.0.0.1:" + origin.port();
        assertEquals("first", get(client, base + "/a").body());
        HttpResponse<String> second = get(client, base + "/b");
        assertEquals("second", second.body());
        assertEquals(4, n.get(), "the stale resend and the retry reached the origin");
        assertEquals(2, counter("script.filter_config_calls"), "once for each of the two exchanges");
    }

    @Test
    void theHookRunsOnceThoughTheFirstProxyCannotBeReached() throws Exception {
        HttpServer origin = origin();
        Socket refusing = TestSupport.refusingPort();
        closeables.add(refusing);
        ChainedProxy unreachable = new ChainedProxyAdapter() {
            @Override
            public InetSocketAddress getChainedProxyAddress() {
                return (InetSocketAddress) refusing.getLocalSocketAddress();
            }
        };
        ScriptedProxy script = script("""
                CALLS = stats.counter("filter_config_calls")

                def filter_config(req, ctx):
                    CALLS.inc()
                    return None
                """);
        HttpClient client = clientOf(start(TestBootstrap.bootstrap().withMetrics(true).withFiltersSource(script)
                .withChainProxyManager((request, queue, details) -> {
                    queue.add(unreachable);
                    queue.add(ChainedProxyAdapter.FALLBACK_TO_DIRECT_CONNECTION);
                })));
        assertEquals(200, get(client, url(origin, "/hop")).statusCode());
        assertEquals(1, counter("script.filter_config_calls"));
    }

    // ---------------------------------------------------------------------------------------
    // Invalid results
    // ---------------------------------------------------------------------------------------

    @ParameterizedTest
    @ValueSource(strings = {
        "[]",
        "{1: False}",
        "{\"ratelimit\": False}",
        "{\"fault\": True}",
        "{\"fault\": \"100:503\"}",
        "{\"fault\": {\"disabled\": True}}",
        "{\"fault\": {\"abort\": \"100:700\"}}",
        "{\"fault\": {\"abort\": 503}}",
        "{\"fault\": {\"header_control\": True}}",
        "{\"fault\": {\"max_active_faults\": 1}}",
        "{\"local_rate_limit\": {\"rate\": \"1/1s\"}}",
        "{\"local_rate_limit\": {\"name\": \"a\"}}",
        "{\"local_rate_limit\": {\"name\": \"a\", \"rate\": \"1/1x\"}}",
        "{\"local_rate_limit\": {\"name\": \"a\", \"rate\": \"1/1s\", \"max_keys\": 5}}",
        "{\"local_rate_limit\": {\"name\": \"a\", \"rate\": \"1/1s\", \"status\": 302}}",
        "{\"local_rate_limit\": {\"name\": \"a\", \"rate\": \"1/1s\", \"status\": 9999999999}}",
        "{\"local_rate_limit\": {\"name\": \"a\", \"rate\": \"1/1s\", \"shadow\": 1}}",
        "{\"compression\": {\"codings\": [\"gzip\"]}}",
        "{\"compression\": {\"content_types\": [1]}}",
        "{\"compression\": {\"min_content_length\": -1}}",
        "{\"mirror\": 1}",
        "{\"mirror\": \"https://example.com\"}",
        "{\"mirror\": {\"percent\": 101}}",
        "{\"mirror\": {\"timeout_ms\": 5}}",
        "{\"ext_authz\": True}",
        "{\"ext_authz\": {}}",
        "{\"ext_authz\": {\"service\": \"http://other\"}}",
        "fail(\"no\")",
    })
    void aResultTheProxyCannotReadSetsNothingAndIsAnsweredFiveHundred(String result) throws Exception {
        HttpServer origin = origin();
        // The fault filter comes first and would abort with 503 if the valid part were applied.
        FaultInjection fault = FaultInjection.builder().build();
        ScriptedProxy script = script("""
                def filter_config(req, ctx):
                    choice = %s
                    if type(choice) == "dict":
                        choice["fault"] = choice.get("fault", {"abort": "100:503"})
                    return choice
                """.formatted(result));
        HttpClient client = clientOf(start(fault, script));
        HttpResponse<String> r = get(client, url(origin, "/x"));
        assertEquals(500, r.statusCode(), result + ": " + r.body());
        assertEquals("Proxy script error\n", r.body());
        assertEquals(0, fault.abortsInjected(), result);
    }

    // ---------------------------------------------------------------------------------------
    // Java filters and the dump
    // ---------------------------------------------------------------------------------------

    @Test
    void aConfigSetOnceTheFiltersAreMadeIsRefused() throws Exception {
        HttpServer origin = origin();
        Queue<Throwable> refused = new java.util.concurrent.ConcurrentLinkedQueue<>();
        HttpFiltersSource late = (request, flow) -> new HttpFiltersAdapter(request, flow) {
            @Override
            public org.microproxy.http.HttpResponse clientToProxyRequest(HttpObject httpObject) {
                if (!(httpObject instanceof org.microproxy.http.HttpRequest)) return null;
                try {
                    flow.setFilterConfig(FaultInjection.PerRoute.class, FaultInjection.PerRoute.of(null, "100:503"));
                } catch (IllegalStateException e) {
                    refused.add(e);
                }
                return null;
            }
        };
        HttpFiltersSource early = (request, flow) -> {
            if (request.uri().endsWith("/early")) {
                flow.setFilterConfig(FaultInjection.PerRoute.class, FaultInjection.PerRoute.of(null, "100:504"));
            }
            return null;
        };
        FaultInjection fault = FaultInjection.builder().build();
        HttpClient client = clientOf(start(fault, early, late));
        assertEquals(200, get(client, url(origin, "/late")).statusCode());
        assertEquals(1, refused.size());
        assertEquals(504, get(client, url(origin, "/early")).statusCode());
    }

    @Test
    void theConfigDumpShowsTheHookAndTheRoutesNamedConfigs() throws Exception {
        HttpServer origin = origin();
        LocalRateLimiter limiter = LocalRateLimiter.builder().maxTokens(100).fillInterval(Duration.ofSeconds(1)).build();
        ScriptedProxy script = script("""
                def filter_config(req, ctx):
                    return {"local_rate_limit": {"name": "api", "rate": "10/1s", "burst": 20}}
                """);
        HttpProxyServer proxy = start(TestBootstrap.bootstrap().withAdmin(new InetSocketAddress(TestSupport.LOOPBACK, 0))
                .withFiltersSource(HttpFiltersChain.of(script, limiter)));
        HttpClient client = clientOf(proxy);
        assertEquals(200, get(client, url(origin, "/x")).statusCode());
        HttpClient plain = HttpClient.newHttpClient();
        closeables.add(plain::close);
        String dump = plain.send(HttpRequest.newBuilder(URI.create("http://127.0.0.1:"
                + proxy.getAdminAddress().getPort() + "/config_dump")).build(), HttpResponse.BodyHandlers.ofString()).body();
        String flat = dump.replaceAll("\\s+", "");
        assertTrue(flat.contains("\"filter\":\"org.microproxy.starlark.ScriptedProxy\",\"script\":\"filter_config.star\","
                + "\"filter_config_hook\":true"), dump);
        assertTrue(flat.contains("\"filter\":\"org.microproxy.extras.LocalRateLimiter\",\"per_route\":[{\"name\":\"api\","
                + "\"config\":\"10/1000ms,burst=20,key=client\"}]"), dump);
    }
}

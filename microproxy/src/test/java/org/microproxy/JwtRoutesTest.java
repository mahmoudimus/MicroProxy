package org.microproxy;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.microproxy.JwtTestSupport.claims;
import static org.microproxy.JwtTestSupport.jwks;
import static org.microproxy.MetricsAssertions.value;

import com.sun.net.httpserver.HttpServer;
import io.github.mahmoudimus.http3.HeaderField;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicReference;
import java.util.stream.Stream;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.microproxy.JwtTestSupport.Signer;
import org.microproxy.cache.HttpCache;
import org.microproxy.cache.MemoryCacheStore;
import org.microproxy.extras.AccessLogFormat;
import org.microproxy.extras.LocalRateLimiter;
import org.microproxy.http.HttpRequest;
import org.microproxy.http.HttpResponse;
import org.microproxy.http.WebSocketFrame;
import org.microproxy.stats.StatsRegistry;
import org.microproxy.tls.CertificateAuthority;
import org.microproxy.tls.CertificateAuthorityMitmManager;
import org.microproxy.tls.SelfSignedSslContextSource;

/** A reverse proxy whose routes ask for JSON Web Tokens ({@link JwtProvider}): who gets through, and what goes on. */
class JwtRoutesTest {

    private static final Signer CORP = new Signer("c", "ES256");
    private static final Signer PARTNER = new Signer("p", "ES256");

    @TempDir
    Path dir;
    private final ChainTestSupport.Proxies proxies = new ChainTestSupport.Proxies();
    private final List<AutoCloseable> closeables = new ArrayList<>();
    private final StatsRegistry stats = StatsRegistry.create();
    private final RecordedFlows flows = new RecordedFlows();
    /** The head and body of each request the origin got. */
    private final List<String> seen = new CopyOnWriteArrayList<>();
    private final HttpServer origin = TestSupport.origin(exchange -> {
        StringBuilder sb = new StringBuilder(exchange.getRequestMethod() + " " + exchange.getRequestURI() + "\n");
        exchange.getRequestHeaders().forEach((k, v) -> v.forEach(x -> sb.append(k.toLowerCase(java.util.Locale.ROOT)).append(": ").append(x).append('\n')));
        exchange.getRequestBody().readAllBytes();
        seen.add(sb.toString());
        if (exchange.getRequestURI().getPath().endsWith("/cached")) exchange.getResponseHeaders().add("Cache-Control", "max-age=60");
        if (exchange.getRequestURI().getPath().endsWith("/public")) exchange.getResponseHeaders().add("Cache-Control", "public, max-age=60");
        TestSupport.fixed(200, "ok").handle(exchange);
    });
    private String corp;
    private String partner;

    @BeforeEach
    void setUp() throws Exception {
        Path corpKeys = Files.writeString(dir.resolve("corp.json"), CORP.jwks());
        Path partnerKeys = Files.writeString(dir.resolve("partner.json"), PARTNER.jwks());
        corp = "corp=issuer:https://corp.test audiences:api local_jwks:\"" + corpKeys + "\" claim_to_headers:X-User=sub";
        partner = "partner=issuer:https://partner.test audiences:api local_jwks:\"" + partnerKeys + "\" claim_to_headers:X-Partner=sub";
    }

    @AfterEach
    void tearDown() throws Exception {
        for (AutoCloseable c : closeables) c.close();
        proxies.close();
        origin.stop(0);
    }

    private static String corpToken(String sub) {
        return CORP.token(claims("https://corp.test", sub, "api", ""));
    }

    private static String partnerToken(String sub) {
        return PARTNER.token(claims("https://partner.test", sub, "api", ""));
    }

    private HttpProxyServerBootstrap bootstrap(String... providers) {
        return MicroProxy.bootstrap().withName("jwt").withStats(stats).plusActivityTracker(flows)
                .withJwtProviders(Stream.of(providers).map(JwtProvider::parse).toArray(JwtProvider[]::new));
    }

    private HttpProxyServer start(HttpProxyServerBootstrap bootstrap, String... routes) {
        List<UpstreamCluster> clusters = List.of(UpstreamCluster.parse("api=http://127.0.0.1:" + origin.getAddress().getPort()),
                UpstreamCluster.parse("same=http://127.0.0.1:" + origin.getAddress().getPort()),
                UpstreamCluster.parse("elsewhere=http://127.0.0.1:1"));
        return proxies.start(bootstrap.withReverseRoutes(ReverseRoutes.of(
                Stream.of(routes).map(r -> ReverseRoutes.Route.parse(r, clusters)).toList())));
    }

    private static String exchange(HttpProxyServer proxy, String line, String... headers) throws Exception {
        StringBuilder sb = new StringBuilder((line.startsWith("/") ? "GET " + line : line)
                + " HTTP/1.1\r\nHost: h.test\r\nConnection: close\r\n");
        for (String h : headers) sb.append(h).append("\r\n");
        return TestSupport.rawExchange(proxy.getListenAddress(), sb + "\r\n");
    }

    private static String bearer(String token) {
        return "Authorization: Bearer " + token;
    }

    private static int status(String response) {
        return Integer.parseInt(response.substring(9, 12));
    }

    private static String header(String response, String name) {
        return response.lines().filter(l -> l.regionMatches(true, 0, name + ":", 0, name.length() + 1))
                .map(l -> l.substring(name.length() + 1).strip()).findFirst().orElse(null);
    }

    // ---- answers ----------------------------------------------------------------------------------------------

    @Test
    void aRouteLetsItsProvidersTokensThroughAndNoOthers() throws Exception {
        HttpProxyServer proxy = start(bootstrap(corp, partner), "prefix:/corp -> api jwt:corp", "prefix:/both -> api jwt:corp,partner",
                "prefix:/maybe -> api jwt:corp,allow_missing", "any -> api jwt:none");
        String ann = bearer(corpToken("ann"));
        String bob = bearer(partnerToken("bob"));
        String[][] cases = {
            {"/corp", ann, "200"}, {"/corp", bob, "401"}, {"/corp", "X-None: 1", "401"}, {"/corp", "Authorization: Basic YTpi", "401"},
            {"/both", ann, "200"}, {"/both", bob, "200"}, {"/both", "X-None: 1", "401"},
            {"/maybe", ann, "200"}, {"/maybe", "X-None: 1", "200"}, {"/maybe", bob, "401"}, {"/maybe", bearer("x"), "401"},
            {"/open", "X-None: 1", "200"}, {"/open", bob, "200"},
        };
        for (String[] c : cases) assertEquals(Integer.parseInt(c[2]), status(exchange(proxy, c[0], c[1])), c[0] + " " + c[1]);
        assertEquals(5, value(stats, "http.jwt.jwt_authn.allowed"));
        assertEquals(6, value(stats, "http.jwt.jwt_authn.denied"));
        assertTrue(value(stats, "http.jwt.jwt_authn.jwt_cache_hit") >= 2);
        assertTrue(seen.getLast().contains("authorization: Bearer"), "where no token is asked for, it is the server's");
    }

    @Test
    void refusalsSayWhatIsWrongAndNothingOfTheToken() throws Exception {
        HttpProxyServer proxy = start(bootstrap(corp), "any -> api jwt:corp");
        String missing = exchange(proxy, "/a");
        assertEquals(401, status(missing));
        assertEquals("Bearer realm=\"jwt\"", header(missing, "WWW-Authenticate"));
        assertTrue(missing.endsWith("\r\n\r\nJwt is missing"), missing);
        String audience = exchange(proxy, "/a", bearer(CORP.token(claims("https://corp.test", "ann", "other", ""))));
        assertEquals(403, status(audience));
        assertEquals("Bearer realm=\"jwt\", error=\"invalid_token\"", header(audience, "WWW-Authenticate"));
        String forged = corpToken("s3cret-user");
        forged = forged.substring(0, forged.length() - 8) + "AAAAAAAA";
        String refused = exchange(proxy, "/a", bearer(forged));
        assertEquals(401, status(refused));
        assertFalse(refused.contains(forged.substring(0, 20)));
        FlowRecord record = flows.await("the refusal",
                r -> "jwt_authn_access_denied{Jwt_verification_fails}".equals(r.responseCodeDetails()));
        assertNull(record.request().headers().get("Authorization"), "nor does the log have it");
        assertEquals("jwt_authn_access_denied{Jwt_is_missing}",
                flows.await("the first", r -> r.responseCode() == 401).responseCodeDetails());
        assertEquals(400, status(exchange(proxy, "/a", bearer(corpToken("a")), bearer(corpToken("b")))));
        assertTrue(seen.isEmpty());
        assertEquals("", exchange(proxy, "HEAD /a").replaceAll("(?s).*\r\n\r\n", ""));
    }

    // ---- what goes on -----------------------------------------------------------------------------------------------

    @Test
    void theServerGetsTheClaimsAndNoForgedOnes() throws Exception {
        HttpProxyServer proxy = start(bootstrap(corp), "path:/open -> api jwt:none", "any -> api jwt:corp");
        String[] forged = {"X-User: root", "x_user: root", "Connection: X-User"};
        exchange(proxy, "/a", bearer(corpToken("ann")), forged[0], forged[1], forged[2]);
        exchange(proxy, "/open", forged);
        FlowRecord open = flows.await("the open one", r -> r.request().uri().equals("/open"));
        assertNull(open.request().headers().get("X-User"), "nor do trackers take the client's word");
        assertTrue(seen.get(0).contains("x-user: ann\n"), seen.get(0));
        for (String request : seen) {
            assertFalse(request.contains("root"), request);
            assertFalse(request.contains("authorization"), request);
        }
        // Nor in trailers, which some servers add to the header fields.
        try (TestSupport.RawServer raw = TestSupport.rawServer(socket -> {
            seen.add(TestSupport.readUntil(socket.getInputStream(), "\r\n0\r\n") + TestSupport.readUntil(socket.getInputStream(), "\r\n\r\n"));
            TestSupport.write(socket.getOutputStream(), "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        })) {
            HttpProxyServer trailers = proxies.start(bootstrap(corp).withReverseRoutes(ReverseRoutes.of(List.of(
                    ReverseRoutes.Route.parse("any -> raw jwt:corp", List.of(UpstreamCluster.parse("raw=http://127.0.0.1:" + raw.port())))))));
            seen.clear();
            assertEquals(200, status(TestSupport.rawExchange(trailers.getListenAddress(), "POST /t HTTP/1.1\r\nHost: h\r\n" + bearer(corpToken("ann"))
                    + "\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n1\r\na\r\n0\r\nX-User: root\r\nX-Other: 1\r\n\r\n")));
            assertTrue(seen.getFirst().contains("X-Other: 1"), seen.getFirst());
            assertFalse(seen.getFirst().contains("root"), seen.getFirst());
        }
    }

    @Test
    void aTokenInTheUrlOrACookieIsSeenByNoOneElse() throws Exception {
        List<String> filtered = new CopyOnWriteArrayList<>();
        List<String> tracked = new CopyOnWriteArrayList<>();
        HttpFiltersSource filter = HttpFilters.builder().onRequest(req -> {
            filtered.add(req.uri() + " " + req.headers());
            return null;
        }).beforeSending(req -> {
            filtered.add(req.uri() + " " + req.headers());
            return null;
        }).build();
        HttpProxyServer proxy = start(bootstrap(corp + " from_params:access_token from_cookies:sid from_headers:\"Authorization=Bearer \"")
                .withFiltersSource(filter).plusActivityTracker(new ActivityTrackerAdapter() {
                    @Override
                    public void requestReceivedFromClient(FlowContext flow, HttpRequest request) {
                        tracked.add(request.uri());
                    }
                }), "path:/old -> host_redirect:new.test", "path:/open -> api jwt:none", "any -> api jwt:corp prefix_rewrite:/v2");
        String token = corpToken("ann");
        for (String[] r : new String[][] {{"/a?x=1&access_token=" + token}, {"/a?x=1", "Cookie: a=b; sid=" + token + "; c=d"},
            {"/a?x=1", bearer(token)}}) {
            seen.clear();
            assertEquals(200, status(exchange(proxy, r[0], java.util.Arrays.copyOfRange(r, 1, r.length))));
            assertTrue(seen.getFirst().startsWith("GET /v2/a?x=1\n"), seen.getFirst());
            assertTrue(seen.getFirst().contains("x-envoy-original-path: /a?x=1\n"), seen.getFirst());
            assertFalse(seen.getFirst().contains(token), seen.getFirst());
            if (r.length > 1 && r[1].startsWith("Cookie")) assertTrue(seen.getFirst().contains("cookie: a=b; c=d\n"), seen.getFirst());
        }
        // On routes that ask for none, too: the URL would be logged there.
        assertEquals("http://new.test/old", header(exchange(proxy, "/old?access_token=" + token), "Location"));
        assertEquals(200, status(exchange(proxy, "/open?access_token=" + token)));
        assertEquals(401, status(exchange(proxy, "/a?access_token=x" + token)));
        TestSupport.eventually("the records", () -> flows.records.size() == 6);
        AccessLogFormat log = AccessLogFormat.envoy("%REQ(:PATH)% %PATH(WQ:PATH)% %MP_URL% %REQ(COOKIE)% %REQ(AUTHORIZATION)%");
        for (FlowRecord record : flows.records) assertFalse(log.format(record).contains(token), log.format(record));
        for (String s : filtered) assertFalse(s.contains(token), s);
        for (String s : tracked) assertFalse(s.contains(token), s);
    }

    /** What a client says of itself goes before its token is looked at: a provider's word in such a field stays. */
    @Test
    void aProvidersUserStaysWhereAClientsOwnIsRemoved() throws Exception {
        HttpProxyServer proxy = start(bootstrap(corp.replace("X-User=sub", "X-Forwarded-User=sub")), "prefix:/corp -> api jwt:corp",
                "any -> api jwt:none");
        String[] claims = {"X-Forwarded-User: admin", "X-Forwarded-For: 6.6.6.6"};
        assertEquals(200, status(exchange(proxy, "/corp", bearer(corpToken("ann")), claims[0], claims[1])));
        assertTrue(seen.getLast().contains("x-forwarded-user: ann\n") && seen.getLast().contains("x-forwarded-for: 127.0.0.1\n"), seen.getLast());
        assertFalse(seen.getLast().contains("admin") || seen.getLast().contains("6.6.6.6"), seen.getLast());
        assertEquals(200, status(exchange(proxy, "/open", claims)));
        assertFalse(seen.getLast().contains("x-forwarded-user") || seen.getLast().contains("6.6.6.6"), seen.getLast());
    }

    @Test
    void aForwardedTokenStaysWhereItWas() throws Exception {
        String token = corpToken("ann");
        HttpProxyServer proxy = start(bootstrap(corp + " forward:true from_cookies:sid from_headers:X-Token"), "any -> api jwt:corp");
        exchange(proxy, "/a", "X-Token: " + token);
        exchange(proxy, "/a", "Cookie: sid=" + token);
        assertTrue(seen.get(0).contains("x-token: " + token + "\n"));
        assertTrue(seen.get(1).contains("cookie: sid=" + token + "\n"));
        for (String name : new String[] {"X-Token", "Cookie"}) {
            assertNull(flows.await(name, r -> r.request().headers().get(name) == null).request().headers().get(name));
        }
        TestSupport.eventually("both records", () -> flows.records.size() == 2);
        for (FlowRecord r : flows.records) assertFalse(r.request().headers().toString().contains(token) || String.valueOf(
                r.request().headers().get("X-Token")).contains(token) || String.valueOf(r.request().headers().get("Cookie")).contains(token));
    }

    // ---- one reading of a path ---------------------------------------------------------------------------------------

    @ParameterizedTest
    @ValueSource(strings = {"//admin", "/admin/", "/./admin", "/x/../admin", "/%61dmin", "/admin;x=1/users", "/;x/admin", "/x/..;/admin",
        "/x/..;a=b/admin", "/x%2F..%2Fadmin", "/x/%2e%2e/admin", "/x\\..\\admin", "/%2Fadmin", "/%2fadmin", "/%5Cadmin", "//x/..//admin",
        "/admin//", "/;%2Fadmin", "/x/%2e%2e;y/admin", "/.;/admin", "//;//admin", "/x;/../admin", "/admin;", "/admin%2Fusers",
        "/x%2f%2e%2e;a%5cadmin"})
    void noSpellingOfAPathGetsRoundItsRoutesRule(String path) throws Exception {
        // As the proxy reads paths by itself, and with that turned off: the check does not rest on it.
        for (HttpProxyServerBootstrap b : List.of(bootstrap(corp), withPathsAsTheyCome(bootstrap(corp)))) {
            HttpProxyServer proxy = start(b, "prefix:/admin -> api jwt:corp", "any -> api jwt:none");
            int status = status(exchange(proxy, path));
            assertTrue(status == 401 || status == 400, path + " got " + status + ": " + seen);
            // (The test's origin has a 400 of its own for some.)
            assertEquals(0, value(stats, "cluster.api.upstream_rq_total"), path);
        }
    }

    private static HttpProxyServerBootstrap withPathsAsTheyCome(HttpProxyServerBootstrap b) {
        return b.withNormalizePath(false).withMergeSlashes(false).withPathWithEscapedSlashesAction(PathWithEscapedSlashesAction.KEEP_UNCHANGED);
    }

    @Test
    void pathsWithoutAnotherReadingAreLeftAlone() throws Exception {
        HttpProxyServer proxy = start(withPathsAsTheyCome(bootstrap(corp)), "prefix:/admin -> api jwt:corp", "any -> api jwt:none");
        for (String path : List.of("/a//b", "/a;v=1/b", "/a%2Fb", "/adminx", "/x/admin", "/x;/admin", "/x//..//admin")) {
            assertEquals(200, status(exchange(proxy, path)), path);
        }
        // Where every route asks for the same, there is nothing to get round.
        assertEquals(200, status(exchange(start(bootstrap(corp), "prefix:/admin -> api jwt:none", "any -> api jwt:none"), "/admin;x")));
    }

    // ---- rewrites into another route's paths ---------------------------------------------------------------------------

    private static final String ADMIN = "prefix:/admin -> api jwt:corp";

    /** What the server gets is what counts: a route without a rule cannot make a request of one with. */
    @ParameterizedTest
    @CsvSource(delimiter = '|', value = {
        "prefix:/public -> api regex_rewrite:^/public/(.*)$ substitution:/\\1 jwt:none | /public/admin/x | 403",
        "prefix:/public -> api regex_rewrite:^/public/(.*)$ substitution:/\\1 jwt:none | /public/adminx | 200",
        "prefix:/public -> api prefix_rewrite:/ jwt:none                     | /public/admin         | 403",
        "prefix:/public -> api prefix_rewrite:/ jwt:none                     | /public/admin;x/y     | 403",
        "prefix:/public -> api prefix_rewrite:/ jwt:none                     | /public/x             | 200",
        "prefix:/public -> api prefix_rewrite:/ jwt:none                     | /public/x;/../admin   | 403",
        "prefix:/public -> api prefix_rewrite:/ jwt:corp,allow_missing       | /public/admin         | 403",
        "prefix:/public -> api prefix_rewrite:/ jwt:partner                  | /public/admin         | 403",
        "prefix:/public -> api prefix_rewrite:/ jwt:corp                     | /public/admin         | 401",
        // One server in two clusters is one server, and another is another.
        "prefix:/public -> same prefix_rewrite:/ jwt:none                    | /public/admin         | 403",
        "prefix:/public -> elsewhere prefix_rewrite:/ jwt:none               | /public/admin         | 502"})
    void noRewriteLeadsPastARule(String route, String path, int status) throws Exception {
        for (HttpProxyServerBootstrap b : List.of(bootstrap(corp, partner), withPathsAsTheyCome(bootstrap(corp, partner)))) {
            seen.clear();
            String[] headers = route.contains("jwt:partner") ? new String[] {bearer(partnerToken("bob"))} : new String[0];
            HttpProxyServer proxy = start(b, ADMIN, route);
            assertEquals(status, status(exchange(proxy, path, headers)), path);
            assertTrue(seen.stream().noneMatch(s -> s.contains("/admin\n") || s.contains("/admin/") || s.contains("/admin;")), seen.toString());
            if (status != 403) continue;
            assertEquals("jwt_other_rule", flows.await("its record", r -> r.responseCodeDetails() != null
                    && r.responseCodeDetails().equals("jwt_other_rule")).responseCodeDetails());
            // With the token that is asked for there, it goes to the other route, not to this one.
            assertEquals(200, status(exchange(proxy, "/admin/x", bearer(corpToken("ann")))));
            assertTrue(seen.getLast().startsWith("GET /admin/x\n"), seen.getLast());
        }
    }

    /** Where a route before takes part of what a rewrite makes, the proxy starts, and each request is looked at. */
    @Test
    void aRewriteThatOnlySometimesLeadsPastARuleIsServed() throws Exception {
        HttpProxyServer proxy = start(bootstrap(corp), "prefix:/pages/open -> api jwt:none", "prefix:/public -> api prefix_rewrite:/pages jwt:none",
                "prefix:/pages -> api jwt:corp");
        assertEquals(403, status(exchange(proxy, "/public/x")));
        assertEquals(List.of(), seen);
        assertEquals(200, status(exchange(proxy, "/public/open")));
        assertTrue(seen.getLast().startsWith("GET /pages/open\n"), seen.getLast());
    }

    /** A rule for one host counts for a rewrite under any, if the server does not learn which it was. */
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void aRuleOfAHostCountsWhereTheServerDoesNotLearnIt(boolean told) throws Exception {
        HttpProxyServer proxy = start(bootstrap(corp).withKeepHostHeader(told), "host:admin.test prefix:/admin -> api jwt:corp",
                "prefix:/public -> api prefix_rewrite:/ jwt:none");
        assertEquals(told ? 200 : 403, status(exchange(proxy, "/public/admin")));
        // Told another name than the client's by its route, the server serves that one's.
        proxy = start(bootstrap(corp).withKeepHostHeader(true), "host:admin.test prefix:/admin -> api jwt:corp",
                "prefix:/public -> api prefix_rewrite:/ host_rewrite_literal:admin.test jwt:none");
        assertEquals(403, status(exchange(proxy, "/public/admin")));
    }

    /** The log says which routes it was, and nothing of the request. */
    @Test
    void theLogNamesBothRoutesByTheirNumbers() throws Exception {
        List<String> logged = new CopyOnWriteArrayList<>();
        java.util.logging.Logger logger = java.util.logging.Logger.getLogger("org.microproxy.impl.DecisionLog");
        java.util.logging.Handler handler = new java.util.logging.Handler() {
            @Override
            public void publish(java.util.logging.LogRecord r) {
                logged.add(new java.util.logging.SimpleFormatter().formatMessage(r));
            }

            @Override
            public void flush() {}

            @Override
            public void close() {}
        };
        java.util.logging.Level level = logger.getLevel();
        logger.setLevel(java.util.logging.Level.INFO);
        logger.addHandler(handler);
        try {
            HttpProxyServer proxy = start(bootstrap(corp), "path:/x -> api jwt:none", "prefix:/public -> api prefix_rewrite:/ jwt:none", ADMIN);
            assertEquals(403, status(exchange(proxy, "/public/admin?secret=1")));
            String line = logged.stream().filter(l -> l.contains("jwt_other_rule")).findFirst().orElseThrow();
            assertTrue(line.contains("decision=denied") && line.contains("route=2 leads_to=3") && !line.contains("secret"), line);
        } finally {
            logger.removeHandler(handler);
            logger.setLevel(level);
        }
    }

    /** The operator can mean it, for a page that is open under another name; and the token that the other route asks for will do. */
    @Test
    void aRewriteThatIsMeantIsAllowed() throws Exception {
        HttpProxyServer proxy = start(bootstrap(corp), ADMIN,
                "path:/help -> api prefix_rewrite:/admin/help jwt:none jwt_client_chooses:true", "prefix:/a -> api prefix_rewrite:/ jwt:corp");
        assertEquals(200, status(exchange(proxy, "/help")));
        assertTrue(seen.getLast().startsWith("GET /admin/help\n"), seen.getLast());
        assertEquals(200, status(exchange(proxy, "/a/admin/x", bearer(corpToken("ann")))));
        assertTrue(seen.getLast().startsWith("GET /admin/x\n"), seen.getLast());
    }

    /** A route as messages have it. */
    private static String shown(String route) {
        return ReverseRoutes.Route.parse(route, List.of(UpstreamCluster.parse("api=http://127.0.0.1:1"))).toString();
    }

    /** One that always leads there is not served; without need, nothing is refused. */
    @ParameterizedTest
    @CsvSource(delimiter = '|', value = {
        "prefix:/admin -> api jwt:corp | prefix:/public -> api prefix_rewrite:/admin/pages jwt:none | true",
        "prefix:/admin -> api jwt:corp | path:/help -> api prefix_rewrite:/admin jwt:none           | true",
        "any -> api jwt:corp           | prefix:/public -> api prefix_rewrite:/pages jwt:none       | true",
        "path:/admin -> api jwt:corp   | path:/help -> api prefix_rewrite:/admin jwt:none           | true",
        "path:/admin -> api jwt:corp   | path:/help -> api prefix_rewrite:/admin/x jwt:none         | false",
        "prefix:/admin -> api jwt:corp | prefix:/public -> api prefix_rewrite:/pages jwt:none       | false",
        "prefix:/admin -> elsewhere jwt:corp | prefix:/public -> api prefix_rewrite:/admin jwt:none     | false",
        "prefix:/admin -> api jwt:none | prefix:/public -> api prefix_rewrite:/admin jwt:corp       | false",
        "header:X-A=1 -> api jwt:none jwt_client_chooses:true | prefix:/public -> api prefix_rewrite:/pages jwt:none | false"})
    void aRewriteThatAlwaysLeadsPastARuleIsNotServed(String rule, String rewrite, boolean refused) throws Exception {
        // (Both ways round: a route that takes all is the last.)
        for (String[] routes : rule.startsWith("any") ? new String[][] {{rewrite, rule}} : new String[][] {{rule, rewrite}, {rewrite, rule}}) {
            if (!refused) {
                start(bootstrap(corp), routes);
                continue;
            }
            String message = assertThrows(IllegalStateException.class, () -> start(bootstrap(corp), routes)).getMessage();
            assertTrue(message.contains("the route \"" + shown(rewrite) + "\" rewrites its requests' paths into those of the route \"" + shown(rule)
                    + "\", which asks for other tokens"), message);
            assertTrue(message.contains("add jwt_client_chooses:true to the first"), message);
            start(bootstrap(corp), Stream.of(routes).map(r -> r.equals(rewrite) ? r + " jwt_client_chooses:true" : r).toArray(String[]::new));
        }
    }

    /** Whenever a filter changes the path, the request is what it is then: before its route is taken, and after. */
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void aFiltersRewriteMeetsTheRuleOfThePathThatIsSent(boolean afterTheRoute) throws Exception {
        HttpFiltersSource filter = new HttpFiltersSourceAdapter() {
            @Override
            public HttpFilters filterRequest(HttpRequest request, FlowContext ctx) {
                return new HttpFiltersAdapter(request, ctx) {
                    @Override
                    public HttpResponse clientToProxyRequest(org.microproxy.http.HttpObject o) {
                        if (!afterTheRoute && o instanceof HttpRequest r) change(r);
                        return null;
                    }

                    @Override
                    public HttpResponse proxyToServerRequest(org.microproxy.http.HttpObject o) {
                        if (afterTheRoute && o instanceof HttpRequest r) change(r);
                        return null;
                    }

                    private void change(HttpRequest r) {
                        if (r.uri().startsWith("/to/")) r.setUri(r.uri().substring(3));
                    }
                };
            }
        };
        HttpProxyServer proxy = start(bootstrap(corp).withFiltersSource(filter), ADMIN, "any -> api jwt:none");
        for (String path : List.of("/to/admin", "/to/admin/x", "/to/x;/../admin")) {
            assertEquals(afterTheRoute ? 403 : 401, status(exchange(proxy, path)), path);
        }
        assertEquals(List.of(), seen);
        assertEquals(200, status(exchange(proxy, "/to/x")));
        assertTrue(seen.getLast().startsWith("GET /x\n"), seen.getLast());
        assertEquals(afterTheRoute ? 403 : 200, status(exchange(proxy, "/to/admin", bearer(corpToken("ann")))), "nobody looked at its token");
    }

    // ---- filters, the cache, limits and logs ------------------------------------------------------------------------------

    @Test
    void aFilterCannotMoveARequestPastARule() throws Exception {
        List<String> ids = new CopyOnWriteArrayList<>();
        HttpFiltersSource filter = new HttpFiltersSourceAdapter() {
            @Override
            public HttpFilters filterRequest(HttpRequest request, FlowContext ctx) {
                ids.add(ctx.verifiedIdentity().flatMap(VerifiedIdentity::id).orElse("-"));
                return new HttpFiltersAdapter(request, ctx) {
                    @Override
                    public HttpResponse clientToProxyRequest(org.microproxy.http.HttpObject o) {
                        if (o instanceof HttpRequest r && r.uri().startsWith("/to/")) r.setUri(r.uri().substring(3));
                        return null;
                    }
                };
            }
        };
        HttpProxyServer proxy = start(bootstrap(corp, partner).withFiltersSource(filter), "prefix:/corp -> api jwt:corp",
                "prefix:/partner -> api jwt:partner", "any -> api jwt:none");
        assertEquals(401, status(exchange(proxy, "/to/corp")));
        assertEquals(401, status(exchange(proxy, "/to/corp", bearer(partnerToken("bob")))));
        assertEquals(List.of(), seen);
        assertEquals(200, status(exchange(proxy, "/to/corp", bearer(corpToken("ann")))));
        assertTrue(seen.getLast().contains("x-user: ann\n"));
        assertFalse(seen.getLast().contains("authorization"));
        assertEquals(200, status(exchange(proxy, "/corp", bearer(corpToken("ann")))));
        assertEquals(List.of("-", "-", "-", "corp/ann"), ids);
        // And from a rule to none: what the first had the request carry is not for the second's server.
        assertEquals(200, status(exchange(start(bootstrap(corp).withFiltersSource(HttpFilters.builder().onRequest(req -> {
            req.setUri("/open");
            return null;
        }).build()), "path:/open -> api jwt:none", "any -> api jwt:corp"), "/a", bearer(corpToken("ann")))));
        assertTrue(seen.getLast().startsWith("GET /open\n") && !seen.getLast().contains("ann"), seen.getLast());
    }

    /** What a filter is given before any rule was applied, or could be. */
    @Test
    void filtersAreGivenNothingAClientClaims() throws Exception {
        List<String> filtered = new CopyOnWriteArrayList<>();
        HttpFiltersSource filter = HttpFilters.builder().onRequest(req -> {
            filtered.add(req.uri() + " " + req.headers().get("X-User"));
            return new org.microproxy.http.DefaultFullHttpResponse(org.microproxy.http.HttpVersion.HTTP_1_1,
                    org.microproxy.http.HttpResponseStatus.OK, new byte[0]);
        }).build();
        HttpProxyServer proxy = start(withPathsAsTheyCome(bootstrap(corp)).withFiltersSource(filter), "prefix:/admin -> api jwt:corp", "prefix:/open -> api jwt:none");
        assertEquals(200, status(exchange(proxy, "/unknown", "X-User: root")));
        assertEquals(List.of("/unknown null"), filtered, "no route, so no rule took it out");
        // A path that hides its route is answered by no filter (nor by a cache, which is one).
        assertEquals(400, status(exchange(proxy, "/open%2F..%2Fadmin")));
        assertEquals(1, filtered.size(), filtered::toString);
    }

    /** A request that no rule was applied to is logged as no one's, whoever sent the one before it. */
    @Test
    void theNextRequestOfAConnectionIsNotLoggedAsTheLastOnes() throws Exception {
        HttpProxyServer proxy = start(bootstrap(corp), "prefix:/admin -> api jwt:corp");
        try (Socket s = ChainTestSupport.open(proxy.getListenAddress())) {
            TestSupport.write(s.getOutputStream(), "GET /admin HTTP/1.1\r\nHost: h\r\n" + bearer(corpToken("ann")) + "\r\n\r\n");
            assertEquals(200, status(TestSupport.readUntil(s.getInputStream(), "\r\n\r\n")));
            s.getInputStream().readNBytes(2);
            TestSupport.write(s.getOutputStream(), "GET /unknown HTTP/1.1\r\nHost: h\r\n\r\n");
            assertEquals(502, status(TestSupport.readUntil(s.getInputStream(), "\r\n\r\n")));
        }
        TestSupport.eventually("the records", () -> flows.records.size() == 2);
        AccessLogFormat log = AccessLogFormat.envoy("%RESPONSE_CODE% %MP_IDENTITY%");
        assertEquals(List.of("200 corp/ann", "502 -"), flows.records.stream().map(r -> log.format(r).strip()).toList());
    }

    @Test
    void theCacheGivesNoOneWhatATokenOpened() throws Exception {
        // (Without its X-User: the cache leaves out requests with such a field, whoever sent them.)
        String plain = corp.replace(" claim_to_headers:X-User=sub", "");
        HttpProxyServer proxy = start(bootstrap(plain + " from_cookies:sid").withHttpCache(
                HttpCache.builder().store(new MemoryCacheStore(1 << 20)).build()), "any -> api jwt:corp");
        String ann = "Cookie: sid=" + corpToken("ann");
        String bob = "Cookie: sid=" + corpToken("bob");
        for (int i = 0; i < 2; i++) assertEquals(200, status(exchange(proxy, "/cached", i == 0 ? ann : bob)));
        assertEquals(2, seen.size(), "each their own");
        assertEquals(200, status(exchange(proxy, "/public", ann)));
        assertEquals(200, status(exchange(proxy, "/public", bob)));
        assertEquals(3, seen.size(), "what the server calls public is shared");
        assertEquals(401, status(exchange(proxy, "/public")), "with those the route lets in");
        // A single user's cache gives everybody's to everybody: not with tokens, however it is given.
        HttpCache single = HttpCache.builder().store(new MemoryCacheStore(1 << 20)).shared(false).build();
        String message = assertThrows(IllegalStateException.class, () -> start(bootstrap(corp).withHttpCache(single), "any -> api jwt:corp")).getMessage();
        assertTrue(message.contains("tell users apart"), message);
        for (HttpCache cache : List.of(single, HttpCache.builder().store(new MemoryCacheStore(1 << 20)).build())) {
            HttpFiltersSource wrapped = new HttpFiltersSourceAdapter() {
                @Override
                public HttpFilters filterRequest(HttpRequest request, FlowContext ctx) {
                    return cache.filterRequest(request, ctx);
                }
            };
            proxy = start(bootstrap(plain).withFiltersSource(wrapped), "any -> api jwt:corp");
            seen.clear();
            for (String user : List.of("ann", "bob", "bob")) {
                assertEquals(200, status(exchange(proxy, "/cached", bearer(corpToken(user)))));
            }
            assertEquals(3, seen.size(), "shared: " + cache.isShared());
        }
    }

    @Test
    void limitsAndLogsGoByTheProviderAndTheClaim() throws Exception {
        HttpProxyServer proxy = start(bootstrap(corp, partner).withFiltersSource(LocalRateLimiter.parse("1/1h,key=jwt:corp.sub").build()),
                "any -> api jwt:corp,partner,allow_missing");
        assertEquals(200, status(exchange(proxy, "/a", bearer(corpToken("ann")))));
        assertEquals(429, status(exchange(proxy, "/a", bearer(corpToken("ann")), "X-User: other")));
        assertEquals(200, status(exchange(proxy, "/a", bearer(corpToken("bob")))));
        // Another provider's ann is not that one: she counts by her address, as whoever has no token.
        assertEquals(200, status(exchange(proxy, "/a", bearer(partnerToken("ann")))));
        assertEquals(429, status(exchange(proxy, "/a")));
        AccessLogFormat log = AccessLogFormat.envoy("%MP_IDENTITY% %MP_JWT(corp.sub)% %MP_JWT(partner.sub)% %MP_JWT(sub)%");
        TestSupport.eventually("the records", () -> flows.records.size() == 5);
        List<String> lines = flows.records.stream().map(log::format).sorted().toList();
        assertEquals(List.of("- - - -", "corp/ann ann - -", "corp/ann ann - -", "corp/bob bob - -", "partner/ann - ann -"), lines);
        assertThrows(IllegalArgumentException.class, () -> LocalRateLimiter.parse("1/1h,key=jwt:sub"));
    }

    // ---- a connection's requests ----------------------------------------------------------------------------------------------

    @Test
    void anIdentityIsOneRequestsAndNotItsConnections() throws Exception {
        List<String> ids = new CopyOnWriteArrayList<>();
        HttpFiltersSource source = new HttpFiltersSourceAdapter() {
            @Override
            public HttpFilters filterRequest(HttpRequest request, FlowContext ctx) {
                ids.add(request.uri() + ctx.verifiedIdentity().flatMap(VerifiedIdentity::id).orElse("-"));
                return null;
            }
        };
        HttpProxyServer proxy = start(bootstrap(corp).withHttp2Cleartext(true).withFiltersSource(source), "any -> api jwt:corp,allow_missing");
        try (Socket s = ChainTestSupport.open(proxy.getListenAddress())) {
            for (String head : new String[] {"GET /1 HTTP/1.1\r\nHost: h\r\n" + bearer(corpToken("ann")) + "\r\n\r\n", "GET /2 HTTP/1.1\r\nHost: h\r\n\r\n"}) {
                TestSupport.write(s.getOutputStream(), head);
                assertEquals(200, status(TestSupport.readUntil(s.getInputStream(), "\r\n\r\n")));
                s.getInputStream().readNBytes(2);
            }
        }
        try (H2TestClient c = H2TestClient.cleartext(proxy.getListenAddress(), "x.test").handshake()) {
            c.get(1, "/3", "authorization", "Bearer " + corpToken("bob"));
            assertEquals("ok", c.response(1).text());
            c.get(3, "/4");
            assertEquals("ok", c.response(3).text());
            c.get(5, "/5", "authorization", "Bearer x");
            assertEquals("401", c.response(5).header(":status"));
        }
        assertEquals(List.of("/1corp/ann", "/2-", "/3corp/bob", "/4-"), ids);
    }

    @Test
    void overHttp3() throws Exception {
        SelfSignedSslContextSource tls = new SelfSignedSslContextSource();
        HttpProxyServer proxy = start(bootstrap(corp).withSslContextSource(tls).withHttp3(true), "any -> api jwt:corp");
        try (H3TestClient c = H3TestClient.connect(new InetSocketAddress(TestSupport.LOOPBACK, proxy.getListenAddress().getPort()),
                "localhost", tls.getCertificate())) {
            assertEquals(401, c.get("/a").status());
            assertEquals("ok", c.request("GET", "/a", List.of(new HeaderField("authorization", "Bearer " + corpToken("ann")),
                    new HeaderField("x-user", "root")), null, List.of()).text());
            assertEquals(401, c.get("/a").status());
        }
        assertEquals(1, seen.size());
        assertTrue(seen.getFirst().contains("x-user: ann\n"), seen.getFirst());
    }

    @Test
    void aWebSocketIsCheckedAsItOpens() throws Exception {
        try (WebSocketTestSupport.EchoServer echo = new WebSocketTestSupport.EchoServer()) {
            HttpProxyServer proxy = proxies.start(bootstrap(corp + " from_params:t").withReverseRoutes(ReverseRoutes.of(List.of(
                    ReverseRoutes.Route.parse("any -> ws jwt:corp", List.of(UpstreamCluster.parse("ws=http://127.0.0.1:" + echo.raw().port())))))));
            String handshake = " HTTP/1.1\r\nHost: h\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\n"
                    + "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n";
            try (Socket s = ChainTestSupport.open(proxy.getListenAddress())) {
                TestSupport.write(s.getOutputStream(), "GET /ws" + handshake);
                assertEquals(401, status(TestSupport.readUntil(s.getInputStream(), "\r\n\r\n")));
            }
            try (Socket s = ChainTestSupport.open(proxy.getListenAddress())) {
                TestSupport.write(s.getOutputStream(), "GET /ws?t=" + corpToken("ann") + handshake);
                assertEquals(101, status(TestSupport.readUntil(s.getInputStream(), "\r\n\r\n")));
                WebSocketTestSupport.sendFromClient(s.getOutputStream(), WebSocketFrame.text("ping"));
                assertEquals("echo:ping", WebSocketTestSupport.readFrame(s.getInputStream()).payloadAsText());
            }
            assertTrue(echo.upgradeRequest.startsWith("GET /ws HTTP"), echo.upgradeRequest);
        }
    }

    @Test
    void preflightsPassOnlyIfToldTo() throws Exception {
        String[] preflight = {"Origin: https://app.test", "Access-Control-Request-Method: GET"};
        assertEquals(401, status(exchange(start(bootstrap(corp), "any -> api jwt:corp"), "OPTIONS /a", preflight)));
        HttpProxyServer proxy = start(bootstrap(corp).withJwtBypassCorsPreflight(true), "any -> api jwt:corp");
        assertEquals(200, status(exchange(proxy, "OPTIONS /a", "Origin: https://app.test", "Access-Control-Request-Method: GET", "X-User: root", bearer("x"))));
        assertFalse(seen.getLast().contains("root"));
        assertFalse(seen.getLast().contains("authorization"), "a token that was not looked at goes no further");
        assertEquals(1, value(stats, "http.jwt.jwt_authn.cors_preflight_bypassed"));
        assertEquals(200, status(exchange(start(bootstrap(corp + " forward:true").withJwtBypassCorsPreflight(true), "any -> api jwt:corp"),
                "OPTIONS /a", "Origin: https://app.test", "Access-Control-Request-Method: GET", bearer("x"))));
        assertFalse(seen.getLast().contains("authorization"), "nor does one that would be forwarded");
        assertEquals(401, status(exchange(proxy, "/a", preflight)), "a GET is none");
        // Nor is what a server may take for another method, or that brings something along.
        for (String more : List.of("X-HTTP-Method-Override: DELETE", "x-http-method: PUT", "X-Method-Override: POST", "Content-Length: 1\r\n\r\nx",
                "Transfer-Encoding: chunked\r\n\r\n1\r\nx\r\n0")) {
            assertEquals(401, status(exchange(proxy, "OPTIONS /a", preflight[0], preflight[1], more)), more);
        }
        assertEquals(200, status(exchange(proxy, "OPTIONS /a", preflight[0], preflight[1], "Content-Length: 0")));
        assertEquals(401, status(exchange(proxy, "OPTIONS /a", preflight[0])));
        assertEquals(401, status(exchange(proxy, "OPTIONS /a", preflight[1])));
    }

    // ---- keys from a URL -------------------------------------------------------------------------------------------------------------

    @Test
    void keysAreFetchedAsAServersAnswerIs() throws Exception {
        CertificateAuthority ca = CertificateAuthority.generate("Keys CA");
        AtomicReference<com.sun.net.httpserver.HttpHandler> answer = new AtomicReference<>(TestSupport.fixed(200, CORP.jwks()));
        List<String> asked = new CopyOnWriteArrayList<>();
        HttpServer keys = TestSupport.httpsOrigin(ca.serverContext("localhost"), x -> {
            asked.add(x.getRequestMethod() + " " + x.getRequestURI() + " " + x.getRequestHeaders().containsKey("Authorization"));
            answer.get().handle(x);
        });
        closeables.add(() -> keys.stop(0));
        String url = "https://localhost:" + keys.getAddress().getPort() + "/jwks?v=1";
        String anyCa = "corp=issuer:https://corp.test audiences:api remote_jwks:" + url;
        String remote = anyCa + " remote_jwks_ca_file:\"" + ca(ca) + "\"";
        // What the proxy trusts servers by is for requests: it may trust anyone.
        CertificateAuthorityMitmManager trust = new CertificateAuthorityMitmManager(CertificateAuthority.generate("unused"),
                org.microproxy.tls.SslContexts.trustAll()) {
            @Override
            public void configureServerSocket(javax.net.ssl.SSLSocket socket) {
                javax.net.ssl.SSLParameters anyName = socket.getSSLParameters();
                anyName.setEndpointIdentificationAlgorithm("");
                socket.setSSLParameters(anyName);
            }
        };
        HttpProxyServer proxy = start(bootstrap(remote).withManInTheMiddle(trust), "any -> api jwt:corp");
        assertEquals(List.of("GET /jwks?v=1 false"), asked, "before the proxy takes requests");
        assertEquals(200, status(exchange(proxy, "/a", bearer(corpToken("ann")))));
        // The keys' server is the operator's for this alone: no request goes there on a filter's word.
        HttpFiltersSource astray = HttpFilters.builder().onRequest(req -> {
            req.setUri(url);
            return null;
        }).build();
        assertEquals(403, status(exchange(start(bootstrap(remote).withManInTheMiddle(trust).withFiltersSource(astray), "any -> api jwt:corp"), "/a",
                bearer(corpToken("ann")))));
        assertEquals(2, asked.size(), "each proxy's own fetch");
        asked.removeLast();
        // The issuer has a new key: the first token with it has the keys fetched.
        Signer next = new Signer("c2", "ES256");
        answer.set(TestSupport.fixed(200, jwks(CORP.jwk(""), next.jwk(""))));
        assertEquals(200, status(exchange(proxy, "/a", bearer(next.token(claims("https://corp.test", "ann", "api", ""))))));
        assertEquals(2, asked.size());
        assertEquals(3, value(stats, "http.jwt.jwt_authn.jwks_fetch_success"));
        assertTrue(value(stats, "http.jwt.jwt_authn.jwks_age_seconds") < 60);

        // What is no key set is none: a redirect, an error, a page, too much of anything. The proxy starts, and lets no one in.
        for (com.sun.net.httpserver.HttpHandler bad : List.<com.sun.net.httpserver.HttpHandler>of(x -> {
            x.getResponseHeaders().add("Location", "https://127.0.0.1:" + keys.getAddress().getPort() + "/other");
            x.sendResponseHeaders(302, -1);
            x.close();
        }, TestSupport.fixed(500, CORP.jwks()), TestSupport.fixed(200, "<html>"), x -> {
            x.sendResponseHeaders(200, 0);
            try (var out = x.getResponseBody()) {
                byte[] spaces = " ".repeat(1 << 16).getBytes(UTF_8);
                for (int i = 0; i < 1000; i++) out.write(spaces);
            } catch (java.io.IOException e) {
                // The proxy has had enough.
            }
        })) {
            asked.clear();
            answer.set(bad);
            HttpProxyServer without = start(bootstrap(remote).withManInTheMiddle(trust), "any -> api jwt:corp");
            String refused = exchange(without, "/a", bearer(corpToken("ann")));
            assertEquals(401, status(refused), refused);
            assertTrue(refused.endsWith("Jwks remote fetch is failed"), refused);
            assertEquals("Bearer realm=\"jwt\"", header(refused, "WWW-Authenticate"), "not the token's fault");
            assertTrue(asked.stream().noneMatch(a -> a.contains("/other")), asked.toString());
            without.abort();
        }
        // A server whose certificate is not trusted is not asked.
        asked.clear();
        answer.set(TestSupport.fixed(200, CORP.jwks()));
        for (String untrusted : List.of(anyCa, anyCa + " remote_jwks_ca_file:\"" + ca(CertificateAuthority.generate("Other")) + "\"",
                remote.replace("//localhost:", "//127.0.0.1:"))) {
            assertEquals(401, status(exchange(start(bootstrap(untrusted).withManInTheMiddle(trust), "any -> api jwt:corp"), "/a",
                    bearer(corpToken("ann")))), untrusted);
        }
        assertEquals(List.of(), asked);
    }

    /** Through a chained proxy as requests go: over HTTP/1.1, and over HTTP/2 to one that takes that alone. */
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void keysAreFetchedThroughAChainedProxy(boolean http2) throws Exception {
        CertificateAuthority ca = CertificateAuthority.generate("Keys CA");
        HttpServer keys = TestSupport.httpsOrigin(ca.serverContext("localhost"), TestSupport.fixed(200, CORP.jwks()));
        closeables.add(() -> keys.stop(0));
        List<String> asked = new CopyOnWriteArrayList<>();
        HttpProxyServer next = proxies.start(TestBootstrap.bootstrap().withPort(0).withHttp2CleartextOnly(http2)
                .withFiltersSource(new HttpFiltersSourceAdapter() {
                    @Override
                    public HttpFilters filterRequest(HttpRequest request, FlowContext flow) {
                        asked.add(request.protocolVersion() + " " + request.method() + " " + request.uri());
                        return null;
                    }
                }));
        String target = "localhost:" + keys.getAddress().getPort();
        HttpProxyServer proxy = start(bootstrap("corp=issuer:https://corp.test audiences:api remote_jwks:https://" + target
                + "/jwks remote_jwks_ca_file:\"" + ca(ca) + "\"").withChainProxyManager(new UpstreamProxyManager(
                        (http2 ? "h2c" : "http") + "://127.0.0.1:" + next.getListenAddress().getPort(), null, NoProxyRules.parse("127.0.0.1"))),
                "any -> api jwt:corp");
        assertEquals(List.of((http2 ? "HTTP/2.0" : "HTTP/1.1") + " CONNECT " + target), asked);
        assertEquals(200, status(exchange(proxy, "/a", bearer(corpToken("ann")))));
    }

    /** A request whose token is refused is not let in: it gets no large window, nor the place of one that logged in. */
    @Test
    void aRefusedTokenLetsNobodyIn() throws Exception {
        // (With an address of its own: those on loopback are taken for several clients.)
        HttpProxyServer proxy = start(bootstrap(corp).withHttp2Cleartext(true).withAcceptProxyProtocol(ProxyProtocolMode.REQUIRED)
                .withProxyProtocolTrustedSources("127.0.0.1"), "prefix:/open -> api jwt:none", "any -> api jwt:corp,allow_missing");
        java.net.Socket raw = new java.net.Socket(TestSupport.LOOPBACK, proxy.getListenAddress().getPort());
        raw.setSoTimeout(30_000);
        TestSupport.write(raw.getOutputStream(), "PROXY TCP4 203.0.113.1 198.51.100.1 1000 80\r\n");
        try (H2TestClient client = H2TestClient.cleartextOver(raw, "h.test").handshake()) {
            client.headers(1, client.request("POST", "/a", "content-length", "5", "authorization", "Bearer x"), false);
            org.junit.jupiter.api.Assertions.assertInstanceOf(io.github.mahmoudimus.http2.Frame.Headers.class, client.awaitFrame(
                    f -> f instanceof io.github.mahmoudimus.http2.Frame.Headers || f instanceof io.github.mahmoudimus.http2.Frame.WindowUpdate),
                    "no window before the refusal");
            assertEquals(0, org.microproxy.impl.ConnectionLimitsProbe.users(proxy));
            // Nobody is known by a request that needs no token.
            client.get(5, "/open", "authorization", "Bearer " + corpToken("ann"));
            assertEquals("200", client.response(5).headers().getFirst().value());
            client.get(7, "/a");
            assertEquals("200", client.response(7).headers().getFirst().value());
            assertEquals(0, org.microproxy.impl.ConnectionLimitsProbe.users(proxy));
            client.get(9, "/a", "authorization", "Bearer " + corpToken("ann"));
            assertEquals("200", client.response(9).headers().getFirst().value());
            assertEquals(1, org.microproxy.impl.ConnectionLimitsProbe.users(proxy), "a token that counts is a login");
        }
    }

    /** A server that sends its keys a byte at a time has no more time than one that sends nothing. */
    private int cas;

    private Path ca(CertificateAuthority ca) throws Exception {
        return Files.writeString(dir.resolve("ca" + cas++ + ".pem"), "-----BEGIN CERTIFICATE-----\n"
                + java.util.Base64.getMimeEncoder().encodeToString(ca.getCertificate().getEncoded()) + "\n-----END CERTIFICATE-----\n");
    }

    /** The server of the keys is the one the URL names, whatever else the proxy has to do with its address. */
    @Test
    void aClustersNamesAreNotTheKeyServers() throws Exception {
        CertificateAuthority ca = CertificateAuthority.generate("Keys CA");
        List<String> asked = new CopyOnWriteArrayList<>();
        HttpServer keys = TestSupport.httpsOrigin(ca.serverContext("other.test"), x -> {
            asked.add(x.getRequestURI().toString());
            TestSupport.fixed(200, CORP.jwks()).handle(x);
        });
        closeables.add(() -> keys.stop(0));
        String at = "https://localhost:" + keys.getAddress().getPort();
        List<UpstreamCluster> clusters = List.of(UpstreamCluster.parse("api=http://127.0.0.1:" + origin.getAddress().getPort()),
                UpstreamCluster.parse("keys=" + at + " health_check:type=http,path=/health,sni=other.test"));
        HttpProxyServer proxy = proxies.start(bootstrap("corp=issuer:https://corp.test audiences:api remote_jwks:" + at + "/jwks remote_jwks_ca_file:\""
                + ca(ca) + "\"").withManInTheMiddle(new CertificateAuthorityMitmManager(CertificateAuthority.generate("unused"), ca.clientContext()))
                .withReverseRoutes(ReverseRoutes.of(List.of(ReverseRoutes.Route.parse("path:/keys -> keys jwt:none", clusters),
                        ReverseRoutes.Route.parse("any -> api jwt:corp", clusters)))));
        TestSupport.eventually("the cluster's check, by its name", () -> asked.contains("/health"));
        assertEquals(401, status(exchange(proxy, "/a", bearer(corpToken("ann")))));
        assertFalse(asked.contains("/jwks"), asked.toString());
    }

    @Test
    void theKeyServerIsShownNoClientCertificate() throws Exception {
        CertificateAuthority ca = CertificateAuthority.generate("Keys CA");
        javax.net.ssl.TrustManager[] anyone = {org.microproxy.tls.SslContexts.trustManagerOf(org.microproxy.tls.SslContexts.trustAll())};
        java.security.KeyPair pair = java.security.KeyPairGenerator.getInstance("RSA").generateKeyPair();
        javax.net.ssl.SSLContext withKey = org.microproxy.tls.SslContexts.withKey(pair.getPrivate(),
                new java.security.cert.X509Certificate[] {ca.issue(pair.getPublic(), List.of("localhost"))}, anyone);
        List<Boolean> shown = new CopyOnWriteArrayList<>();
        com.sun.net.httpserver.HttpsServer keys = com.sun.net.httpserver.HttpsServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        closeables.add(() -> keys.stop(0));
        keys.setHttpsConfigurator(new com.sun.net.httpserver.HttpsConfigurator(withKey) {
            @Override
            public void configure(com.sun.net.httpserver.HttpsParameters params) {
                javax.net.ssl.SSLParameters asks = withKey.getDefaultSSLParameters();
                asks.setWantClientAuth(true);
                params.setSSLParameters(asks);
            }
        });
        keys.createContext("/", x -> {
            try {
                shown.add(((com.sun.net.httpserver.HttpsExchange) x).getSSLSession().getPeerCertificates().length > 0);
            } catch (javax.net.ssl.SSLPeerUnverifiedException e) {
                shown.add(false);
            }
            TestSupport.fixed(200, CORP.jwks()).handle(x);
        });
        keys.start();
        java.net.URI url = java.net.URI.create("https://localhost:" + keys.getAddress().getPort() + "/");
        try (java.net.http.HttpClient client = java.net.http.HttpClient.newBuilder().sslContext(withKey).build()) {
            client.send(java.net.http.HttpRequest.newBuilder(url).build(), java.net.http.HttpResponse.BodyHandlers.discarding());
        }
        assertEquals(List.of(true), shown, "it asks for one, and sees the manager's");
        start(bootstrap("corp=issuer:https://corp.test audiences:api remote_jwks:" + url + " remote_jwks_ca_file:\"" + ca(ca) + "\"")
                .withManInTheMiddle(new CertificateAuthorityMitmManager(CertificateAuthority.generate("unused"), withKey)), "any -> api jwt:corp");
        assertEquals(List.of(true, false), shown);
    }

    /** What a claim says is one value in a log, a limit and a header, and a user's name is one line. */
    @Test
    void aClaimsLineBreakMakesNoSecondLine() throws Exception {
        List<String> ids = new CopyOnWriteArrayList<>();
        HttpFiltersSource source = new HttpFiltersSourceAdapter() {
            @Override
            public HttpFilters filterRequest(HttpRequest request, FlowContext ctx) {
                ids.add(ctx.verifiedIdentity().flatMap(VerifiedIdentity::id).orElse("-"));
                return null;
            }
        };
        HttpProxyServer proxy = start(bootstrap(corp).withFiltersSource(source), "any -> api jwt:corp");
        assertEquals(401, status(exchange(proxy, "/a", bearer(corpToken("ann\\nroot")))));
        assertEquals(List.of(), ids, "nor do filters, limits and scripts get it");
        assertEquals(List.of(), seen);
        assertEquals(200, status(exchange(proxy, "/a", bearer(CORP.token(claims("https://corp.test", "ann", "api", ",\"team\":\"a\\nb\""))))));
        TestSupport.eventually("the records", () -> flows.records.size() == 2);
        AccessLogFormat log = AccessLogFormat.envoy("%RESPONSE_CODE% %MP_IDENTITY% %MP_JWT(corp.team)%");
        assertEquals(List.of("401 - -", "200 corp/ann a\\nb"), flows.records.stream().map(r -> log.format(r).strip()).toList());
    }

    /** Routes, and so rules, go by the path as the proxy normalizes it. */
    @Test
    void aNormalizedPathHasItsRoutesRule() throws Exception {
        HttpProxyServer proxy = start(bootstrap(corp).withNormalizePath(true), "prefix:/admin -> api jwt:corp", "any -> api jwt:none");
        for (String path : List.of("/a/../admin", "/%61dmin", "/a/%2e%2e/admin/x")) assertEquals(401, status(exchange(proxy, path)), path);
        assertEquals(List.of(), seen);
        assertEquals(200, status(exchange(proxy, "/%61dmin/../b")));
    }

    @Test
    void aSlowServerOfKeysIsGivenUp() throws Exception {
        CertificateAuthority ca = CertificateAuthority.generate("Slow CA");
        java.util.concurrent.atomic.AtomicBoolean began = new java.util.concurrent.atomic.AtomicBoolean();
        java.util.concurrent.CountDownLatch cut = new java.util.concurrent.CountDownLatch(1);
        java.util.concurrent.CountDownLatch over = new java.util.concurrent.CountDownLatch(1);
        closeables.add(over::countDown);
        HttpServer keys = TestSupport.httpsOrigin(ca.serverContext("localhost"), x -> {
            x.sendResponseHeaders(200, 0);
            try (var out = x.getResponseBody()) {
                while (!over.await(10, java.util.concurrent.TimeUnit.MILLISECONDS)) {
                    out.write(' ');
                    out.flush();
                    began.set(true);
                }
            } catch (java.io.IOException e) {
                cut.countDown(); // (the other side closed the connection)
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        });
        closeables.add(() -> keys.stop(0));
        java.net.URI url = java.net.URI.create("https://localhost:" + keys.getAddress().getPort() + "/");
        HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap().withManInTheMiddle(
                new CertificateAuthorityMitmManager(CertificateAuthority.generate("unused"), ca.clientContext())));
        // (On a busy machine the time may be over before the server was asked: once more then, with more.)
        for (int seconds = 1; !began.get() && seconds <= 16; seconds *= 2) {
            java.time.Duration time = java.time.Duration.ofSeconds(seconds);
            assertThrows(java.net.SocketTimeoutException.class, () -> org.microproxy.impl.JwksProbe.body(proxy, url, time));
        }
        assertTrue(began.get(), "the server was sending");
        assertTrue(cut.await(20, java.util.concurrent.TimeUnit.SECONDS), "the time that was up closed the connection");
    }

    /** At every level, whatever becomes of the request. */
    @Test
    void noLogShowsATokenOrAClaim() throws Exception {
        List<String> logged = new CopyOnWriteArrayList<>();
        java.util.logging.Logger logger = java.util.logging.Logger.getLogger("org.microproxy");
        java.util.logging.Level level = logger.getLevel();
        java.util.logging.Handler handler = new java.util.logging.Handler() {
            @Override
            public void publish(java.util.logging.LogRecord r) {
                logged.add(new java.util.logging.SimpleFormatter().format(r));
            }

            @Override
            public void flush() {}

            @Override
            public void close() {}
        };
        handler.setLevel(java.util.logging.Level.ALL);
        logger.addHandler(handler);
        logger.setLevel(java.util.logging.Level.ALL);
        List<String> traced = new CopyOnWriteArrayList<>();
        try {
            HttpProxyServer proxy = start(bootstrap(corp + " from_params:t from_cookies:sid from_headers:\"Authorization=Bearer \"")
                    .withTracer(new FlowTracer() {
                        @Override
                        public FlowTrace startExchange(FlowContext flow, HttpRequest request) {
                            traced.add(request.uri());
                            return FlowTrace.NONE;
                        }
                    }), "any -> api jwt:corp");
            String good = corpToken("s3cret-user");
            String forged = good.substring(0, good.length() - 6) + "AAAAAA";
            String other = partnerToken("s3cret-user");
            for (String token : List.of(good, forged, other, good + "." + good, "s3cret")) {
                exchange(proxy, "/a?t=" + token);
                exchange(proxy, "/a", "Cookie: sid=" + token);
                exchange(proxy, "/a", bearer(token));
                exchange(proxy, "/a?t=" + token, bearer(token));
            }
            String signature = good.substring(good.lastIndexOf('.') + 1);
            assertFalse(logged.isEmpty(), "something is logged");
            for (String line : logged) {
                assertFalse(line.contains("s3cret") || line.contains(signature) || line.contains(good.substring(0, 30)), line);
            }
            for (String uri : traced) assertEquals("/a", uri);
        } finally {
            logger.removeHandler(handler);
            logger.setLevel(level);
        }
    }

    // ---- configuration ----------------------------------------------------------------------------------------------------------------

    @Test
    void aRouteThatMayHaveBeenLeftOpenIsNotServed() {
        String[][] wrong = {
            {"does not say which tokens it needs", "prefix:/a -> api jwt:corp", "any -> api"},
            {"names the JWT provider crop, which there is none of", "any -> api jwt:crop"},
            {"names the JWT provider Corp, which there is none of", "any -> api jwt:Corp"},
        };
        for (String[] w : wrong) {
            String message = assertThrows(IllegalStateException.class, () -> start(bootstrap(corp), java.util.Arrays.copyOfRange(w, 1, w.length)))
                    .getMessage();
            assertTrue(message.contains(w[0]), message);
        }
        assertTrue(assertThrows(IllegalStateException.class, () -> start(MicroProxy.bootstrap(), "any -> api jwt:corp")).getMessage()
                .contains("none of (withJwtProviders"));
        assertTrue(assertThrows(IllegalStateException.class, () -> proxies.start(bootstrap(corp).withReverseProxy("http://a.test")))
                .getMessage().contains("there are none"));
        // Redirects need no token, unless they say so.
        assertThrows(IllegalStateException.class, () -> start(bootstrap(corp.replace("corp.json", "none.json")), "any -> api jwt:corp"));
        start(bootstrap(corp), "scheme:https -> path_redirect:/x", "any -> api jwt:corp");
    }

    /** A rule that a client can walk round by what it sends is no rule: such routes are not served unless that is meant. */
    @ParameterizedTest
    @CsvSource(delimiter = '|', quoteCharacter = '`', value = {
        "header:X-In=1 -> api jwt:none | any -> api jwt:corp | a header",
        "header:X-Env -> api jwt:corp | any -> api jwt:none | a header",
        "prefix:/a header:X-Env=1 -> api jwt:corp,allow_missing | prefix:/a/b -> api jwt:corp | a header",
        "header:X-Env=1 -> web2 jwt:none | any -> api jwt:corp | a header",
        "scheme:http -> api jwt:none | any -> api jwt:corp | the scheme",
        "host:admin.test -> api jwt:corp | any -> api jwt:none | the Host",
        "host:a.test -> api jwt:none | host:b.test -> api jwt:corp | the Host",
        "host:a.test path:/x -> api jwt:none | host:b.test prefix:/ -> api jwt:corp | the Host",
        "host:a.test auto_host -> api jwt:none | host:b.test -> api jwt:corp | the Host",
        // What a client cannot use: another path, another server, or a Host the server gets.
        "prefix:/a header:X-Env=1 -> api jwt:none | prefix:/b -> api jwt:corp | ``",
        "path:/a header:X-Env=1 -> api jwt:none | prefix:/b -> api jwt:corp | ``",
        "path:/a header:X-Env=1 -> api jwt:none | path:/b -> api jwt:corp | ``",
        "header:X-Env=1 -> api jwt:corp | any -> api jwt:corp | ``",
        "host:a.test -> web2 jwt:none | any -> api jwt:corp | ``",
        "host:a.test -> api jwt:none auto_host_rewrite:false | any -> api jwt:corp auto_host_rewrite:false | ``",
        "scheme:http -> https_redirect:true | any -> api jwt:corp | ``",
        "prefix:/open -> api jwt:none | any -> api jwt:corp | ``",
        "any -> api jwt:corp | header:X-Env=1 -> api jwt:none | ``",
    })
    void aRuleThatAClientCanWalkRoundIsNotServed(String first, String second, String how) {
        List<UpstreamCluster> clusters = List.of(UpstreamCluster.parse("api=http://127.0.0.1:" + origin.getAddress().getPort()),
                UpstreamCluster.parse("web2=http://127.0.0.2:" + origin.getAddress().getPort()));
        first = first.replace("host:a.test auto_host ->", "host:a.test ->").concat(first.contains("auto_host ->") ? " auto_host_rewrite:false" : "");
        for (boolean meant : new boolean[] {false, true}) {
            ReverseRoutes routes = ReverseRoutes.of(List.of(
                    ReverseRoutes.Route.parse(first + (meant ? " jwt_client_chooses:true" : ""), clusters), ReverseRoutes.Route.parse(second, clusters)));
            if (!how.isEmpty() && !meant) {
                String message = assertThrows(IllegalStateException.class, () -> proxies.start(bootstrap(corp).withReverseRoutes(routes))).getMessage();
                assertTrue(message.contains("chooses between them by " + how + ": "), message);
            } else if (!meant || !first.contains("redirect")) {
                proxies.start(bootstrap(corp).withReverseRoutes(routes));
            }
        }
    }

    /** The host a rule is for is one, however it is written. */
    @Test
    void noSpellingOfAHostGetsRoundItsRoutesRule() throws Exception {
        HttpProxyServer proxy = start(bootstrap(corp).withKeepHostHeader(true), "host:admin.test -> api jwt:corp", "any -> api jwt:none");
        for (String host : List.of("admin.test", "ADMIN.test", "admin.test.", "admin.test:80", "Admin.Test.:8080", "\tadmin.test ", "admin%2Etest", "admin.test@x",
                "x@admin.test", "admin.test/", "admin.test\\")) {
            String response = TestSupport.rawExchange(proxy.getListenAddress(), "GET /a HTTP/1.1\r\nHost: " + host + "\r\nConnection: close\r\n\r\n");
            assertTrue(status(response) == 401 || status(response) == 400, host + " got " + status(response));
        }
        assertEquals(401, status(TestSupport.rawExchange(proxy.getListenAddress(),
                "GET http://admin.test/a HTTP/1.1\r\nHost: other.test\r\nConnection: close\r\n\r\n")));
        assertEquals(400, status(TestSupport.rawExchange(proxy.getListenAddress(),
                "GET /a HTTP/1.1\r\nHost: other.test\r\nHost: admin.test\r\nConnection: close\r\n\r\n")));
        assertEquals(0, value(stats, "cluster.api.upstream_rq_total"));
    }

    @Test
    void anAnswerCanNeedATokenToo() throws Exception {
        HttpProxyServer proxy = start(bootstrap(corp), "path:/secret -> direct_response:200 body:s3cret jwt:corp", "any -> api jwt:none");
        assertFalse(exchange(proxy, "/secret").contains("s3cret"));
        assertTrue(exchange(proxy, "/secret", bearer(corpToken("ann"))).endsWith("s3cret"));
    }

    @ParameterizedTest
    @CsvSource(delimiter = '|', quoteCharacter = '`', value = {
        "corp | <name>=<option>",
        "=issuer:a audiences:b local_jwks:c | name",
        "a.b=issuer:a audiences:b local_jwks:c | name",
        "a/b=issuer:a audiences:b local_jwks:c | name",
        "none=issuer:a audiences:b local_jwks:c | name",
        "c=audiences:b local_jwks:c | has no issuer",
        "c=issuer:a local_jwks:c | has no audiences",
        "c=issuer:a audiences:*,b local_jwks:c | the audience * and others",
        "c=issuer:a audiences:b, local_jwks:c | audience is empty",
        "c=issuer:a audiences:b | from one place",
        "c=issuer:a audiences:b local_jwks:c remote_jwks:https://a.test/ | from one place",
        "c=issuer:a audiences:b remote_jwks:http://a.test/ | https URL",
        "c=issuer:a audiences:b remote_jwks:https://u:s3cret@a.test/ | https URL",
        "c=issuer:a audiences:b remote_jwks:file:///etc/passwd | https URL",
        "c=issuer:a audiences:b local_jwks:c algorithms:none | not an algorithm",
        "c=issuer:a audiences:b local_jwks:c algorithms:RS256,HS256 | not an algorithm",
        "c=issuer:a audiences:b local_jwks:c forward:true from_params:t | cannot forward",
        "c=issuer:a audiences:b local_jwks:c forward:yes | true or false",
        "c=issuer:a audiences:b local_jwks:c clock_skew_seconds:3601 | 0 to 3600",
        "c=issuer:a audiences:b local_jwks:c cache_duration_ms:10 | cache_duration_ms",
        "c=issuer:a audiences:b local_jwks:c max_stale_ms:9999999999 | max_stale_ms",
        "c=issuer:a audiences:b local_jwks:c remote_jwks_ca_file:d | and no remote_jwks",
        "c=issuer:a audiences:b local_jwks:c claim_to_headers:X | <header>=<claim>",
        "c=issuer:a audiences:b local_jwks:c claim_to_headers:Host=sub | Host",
        "c=issuer:a audiences:b local_jwks:c claim_to_headers:Authorization=sub | Authorization",
        "c=issuer:a audiences:b local_jwks:c claim_to_headers:X-U=sub claim_to_headers:x_u=name | twice",
        "c=issuer:a audiences:b local_jwks:c claim_to_headers:X=a..b | empty part",
        "c=issuer:a audiences:b local_jwks:c from_headers:Host | Host",
        "c=issuer:a audiences:b local_jwks:c from_cookies:a from_cookies:a | twice",
        "c=issuer:a issuer:b audiences:b local_jwks:c | issuer is given twice",
        "c=issuer:a audience:b local_jwks:c | not an option",
        "c=issuer:a audiences:b local_jwks:c jwks | <option>:<value>",
    })
    void whatMakesNoSenseIsRefused(String text, String problem) {
        String message = assertThrows(IllegalArgumentException.class, () -> JwtProvider.parse(text), text).getMessage();
        assertTrue(message.contains(problem), message);
        assertFalse(message.contains("s3cret"), message);
    }

    @ParameterizedTest
    @ValueSource(strings = {"jwt:", "jwt:corp,corp", "jwt:allow_missing", "jwt:none,corp", "jwt:corp,", "jwt:allow_missing,corp", "jwt:corp jwt:none"})
    void aRuleIsOneRule(String rule) {
        assertThrows(IllegalArgumentException.class, () -> ReverseRoutes.Route.parse("any -> api " + rule,
                List.of(UpstreamCluster.parse("api=http://a.test:80"))), rule);
    }

    @Test
    void flagsAndPropertiesGiveTheSameProviders() throws Exception {
        String options = corp.substring(corp.indexOf('=') + 1);
        Path file = Files.writeString(dir.resolve("proxy.properties"), "port=0\njwt_provider.corp=" + options.replace("\\", "\\\\")
                + "\njwt_bypass_cors_preflight=true\nreverse_cluster.api=http://127.0.0.1:" + origin.getAddress().getPort()
                + "\nreverse_route.1=any -> api jwt:corp\n");
        var out = new java.io.PrintStream(java.io.OutputStream.nullOutputStream());
        for (String[] args : new String[][] {{"--config", file.toString()}, {"--port", "0", "--jwt-provider", corp, "--reverse-cluster",
            "api=http://127.0.0.1:" + origin.getAddress().getPort(), "--reverse-route", "any -> api jwt:corp", "--jwt-bypass-cors-preflight"}}) {
            HttpProxyServer proxy = Launcher.start(args, out);
            closeables.add(proxy::abort);
            assertEquals(401, status(exchange(proxy, "/a")));
            assertEquals(200, status(exchange(proxy, "/a", bearer(corpToken("ann")))));
            assertEquals(200, status(exchange(proxy, "OPTIONS /a", "Origin: https://a", "Access-Control-Request-Method: GET")));
        }
        for (String key : new String[] {"jwt-provider.corp", "jwt_providers.corp", "JWT_PROVIDER.corp", "jwt_provider"}) {
            Path wrong = Files.writeString(dir.resolve(key + ".properties"), key + "=" + options + "\n");
            assertTrue(assertThrows(IllegalArgumentException.class, () -> Launcher.parse(new String[] {"--config", wrong.toString()}, out))
                    .getMessage().contains("jwt_provider.<name>"), key);
        }
        JwtProvider provider = JwtProvider.parse(corp);
        assertEquals(provider, JwtProvider.parse(provider.toString()));
        provider = JwtProvider.parse("c=issuer:a audiences:b remote_jwks:https://a.test/ remote_jwks_ca_file:\"a b.pem\" cache_duration_ms:1000 max_stale_ms:0");
        assertEquals(provider, JwtProvider.parse(provider.toString()));
        assertEquals(java.time.Duration.ZERO, provider.maxStale());
        // Trust that is not there is not replaced by another.
        String missing = "c=issuer:a audiences:b remote_jwks:https://127.0.0.1:1/ remote_jwks_ca_file:" + dir.resolve("none.pem");
        String message = assertThrows(IllegalStateException.class, () -> start(bootstrap(missing), "any -> api jwt:c")).getMessage();
        assertTrue(message.contains("remote_jwks_ca_file of the JWT provider c"), message);
    }

    /** The guide's command line, properties and Java say the same. */
    @Test
    void theGuidesExamplesAgree() throws Exception {
        String guide = Files.readString(DocsDriftTest.docsDir().resolve("guides/jwt.md"));
        var command = java.util.regex.Pattern.compile("--jwt-provider '([^']*)'").matcher(guide);
        assertTrue(command.find());
        JwtProvider fromFlag = JwtProvider.parse(command.group(1));
        int from = guide.indexOf("```properties\n") + 14;
        java.util.Properties properties = new java.util.Properties();
        properties.load(new java.io.StringReader(guide.substring(from, guide.indexOf("```", from))));
        assertEquals(fromFlag, JwtProvider.parse("corp=" + properties.getProperty("jwt_provider.corp")));
        assertEquals(fromFlag, JwtProvider.builder("corp").issuer("https://id.example.com").audiences("api")
                .remoteJwks(java.net.URI.create("https://id.example.com/jwks.json")).claimToHeader("X-User", "sub").build());
        for (String route : new String[] {"reverse_route.1", "reverse_route.2"}) {
            assertTrue(guide.contains("--reverse-route '" + properties.getProperty(route) + "'"), route);
            ReverseRoutes.Route.parse(properties.getProperty(route), List.of(UpstreamCluster.parse("api=http://a.test:80")));
        }
    }

    @Test
    void theConfigDumpShowsProvidersWithoutAUrlsQuery() throws Exception {
        HttpProxyServer proxy = start(bootstrap(corp, "p=issuer:x audiences:y remote_jwks:https://127.0.0.1:1/jwks?key=s3cret")
                .withAdmin(new InetSocketAddress("127.0.0.1", 0)), "any -> api jwt:corp,p");
        String dump = TestSupport.rawExchange(proxy.getAdminAddress(), "GET /config_dump HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n");
        assertTrue(dump.contains("p=issuer:x audiences:y remote_jwks:https://127.0.0.1:1/jwks?[redacted]"), dump);
        assertFalse(dump.contains("s3cret"));
    }
}

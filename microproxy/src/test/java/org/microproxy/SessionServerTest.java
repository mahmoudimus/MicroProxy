package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.sun.net.httpserver.HttpServer;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;
import java.util.function.Consumer;
import java.util.function.Function;
import java.util.stream.Stream;
import javax.net.ssl.SNIHostName;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.MethodSource;
import org.microproxy.extras.MapRemote;
import org.microproxy.extras.ModifyBody;
import org.microproxy.extras.ModifyHeaders;
import org.microproxy.extras.RequestMirror;
import org.microproxy.extras.RewriteRules;
import org.microproxy.extras.StickyCookie;
import org.microproxy.http.HttpObject;
import org.microproxy.http.HttpRequest;
import org.microproxy.http.HttpResponse;
import org.microproxy.tls.CertificateAuthority;
import org.microproxy.tls.CertificateAuthorityMitmManager;

/**
 * What the operator has for one server is not sent to another. A client opens a session with a server of
 * its own, and names the bank in the requests inside it.
 */
@Timeout(value = 60, unit = TimeUnit.SECONDS)
class SessionServerTest {

    private static final CertificateAuthority ORIGIN_CA = CertificateAuthority.generate("Session Origin CA");
    private static final CertificateAuthority PROXY_CA = CertificateAuthority.generate("Session Proxy CA");
    private static final String SECRET = "OPERATORS-SECRET";

    private final List<AutoCloseable> closing = new ArrayList<>();
    /** Whole requests, heads and bodies, as the servers got them. */
    private final List<String> evilGot = new CopyOnWriteArrayList<>();
    private final List<String> bankGot = new CopyOnWriteArrayList<>();
    /** The targets that the authorization service was told. */
    private final List<String> authorizationUris = new CopyOnWriteArrayList<>();
    private HttpProxyServer proxy;
    private int evil;
    private int evilTls;
    private int bank;

    @BeforeEach
    void start() {
        evil = server(evilGot, "Set-Cookie: sid=EVIL-SID\r\n");
        bank = server(bankGot, "Set-Cookie: sid=BANK-SID\r\n");
        com.sun.net.httpserver.HttpsServer s = TestSupport.httpsOrigin(ORIGIN_CA.serverContext("127.0.0.1", "evil.test"),
                exchange -> {
                    evilGot.add(exchange.getRequestHeaders().entrySet() + new String(exchange.getRequestBody().readAllBytes()));
                    TestSupport.fixed(200, "ok").handle(exchange);
                });
        closing.add(() -> s.stop(0));
        evilTls = s.getAddress().getPort();
    }

    @AfterEach
    void tearDown() throws Exception {
        if (proxy != null) proxy.abort();
        for (AutoCloseable c : closing) c.close();
    }

    /** Answers any request, a CONNECT too, after which it goes on as the server named. */
    private int server(List<String> got, String fields) {
        TestSupport.RawServer s = TestSupport.rawServer(socket -> {
            String head;
            while ((head = TestSupport.readUntil(socket.getInputStream(), "\r\n\r\n")).endsWith("\r\n\r\n")) {
                java.util.regex.Matcher length = java.util.regex.Pattern.compile("(?i)content-length: (\\d+)").matcher(head);
                byte[] body = socket.getInputStream().readNBytes(length.find() ? Integer.parseInt(length.group(1)) : 0);
                got.add(head + new String(body));
                TestSupport.write(socket.getOutputStream(), head.startsWith("CONNECT ") ? "HTTP/1.1 200 OK\r\n\r\n"
                        : "HTTP/1.1 200 OK\r\n" + fields + "Content-Length: 2\r\n\r\nok");
                if (head.toLowerCase().contains("connection: close")) return;
            }
        });
        closing.add(s);
        return s.port();
    }

    private void proxy(Consumer<HttpProxyServerBootstrap> with) {
        HttpProxyServerBootstrap b = TestBootstrap.bootstrap().withPort(0).withSocksDetection(true)
                .withServerResolver((host, port) -> new InetSocketAddress(TestSupport.LOOPBACK, port))
                .withManInTheMiddle(new CertificateAuthorityMitmManager(PROXY_CA, ORIGIN_CA.clientContext()));
        with.accept(b);
        proxy = b.start();
    }

    private Socket client() throws Exception {
        Socket s = RawProxyClient.open(proxy.getListenAddress());
        closing.add(s);
        return s;
    }

    private Socket session(String target) throws Exception {
        Socket s = client();
        assertEquals(200, RawProxyClient.connect(s, target).status());
        return s;
    }

    private static String post(String uri, String host) {
        return "POST " + uri + " HTTP/1.1\r\n" + (host == null ? "" : "Host: " + host + "\r\n")
                + "Content-Length: 11\r\n\r\nPLACEHOLDER";
    }

    /** The ways to reach a server of the client's own with a request that names the bank. */
    enum By {
        /** {@code CONNECT} to its address, plain HTTP inside. */
        ADDRESS,
        /** SOCKS to its address, plain HTTP inside. */
        SOCKS_ADDRESS,
        /** {@code CONNECT} to its address, TLS without a server name inside. */
        TLS_ADDRESS,
        /** {@code CONNECT} to its name, and a request as to a proxy inside. */
        PROXY_FORM,
        /** {@code CONNECT} to its proxy, and inside a {@code CONNECT} to the bank, which that proxy answers itself. */
        TUNNEL_IN_SESSION,
        /** No session: an absolute URI with its own name, and the bank in {@code Host}, which the proxy replaces. */
        URI
    }

    /** Sends a request that names the bank to the client's own server. */
    private RawProxyClient.Response attack(By by) throws Exception {
        return attack(by, "HTTP/1.1 200");
    }

    private RawProxyClient.Response attack(By by, String status) throws Exception {
        String host = "bank.test";
        return switch (by) {
            case ADDRESS -> RawProxyClient.exchange(session("127.0.0.1:" + evil), post("/login", host));
            case SOCKS_ADDRESS -> {
                SocksClient c = new SocksClient(proxy);
                closing.add(c);
                c.greet(0);
                assertEquals(0, c.connect("127.0.0.1", evil));
                c.write(post("/login", host));
                assertEquals(status, c.read(12));
                yield null;
            }
            case TLS_ADDRESS -> RawProxyClient.exchange(tls(session("127.0.0.1:" + evilTls), null, evilTls), post("/login", host));
            case PROXY_FORM -> RawProxyClient.exchange(session("evil.test:" + evil), post("http://bank.test/login", host));
            case TUNNEL_IN_SESSION -> {
                Socket s = session("evil.test:" + evil);
                assertEquals(200, RawProxyClient.connect(s, "bank.test:80").status());
                yield RawProxyClient.exchange(s, post("/login", host));
            }
            case URI -> RawProxyClient.exchange(client(), post("http://evil.test:" + evil + "/login", host));
        };
    }

    private SSLSocket tls(Socket s, String sni, int port, String... alpn) throws Exception {
        SSLSocket tls = (SSLSocket) PROXY_CA.clientContext().getSocketFactory().createSocket(s, "127.0.0.1", port, true);
        SSLParameters p = tls.getSSLParameters();
        p.setServerNames(sni == null ? List.of() : List.of(new SNIHostName(sni)));
        p.setApplicationProtocols(alpn);
        tls.setSSLParameters(p);
        tls.startHandshake();
        closing.add(tls);
        return tls;
    }

    /** What an operator may have for the bank. */
    static Stream<org.junit.jupiter.params.provider.Arguments> rules() {
        List<org.junit.jupiter.params.provider.Arguments> all = new ArrayList<>();
        for (By by : By.values()) {
            for (String filter : List.of("~d bank.test", "~u //bank.test/", "!~d evil.test & !~d 127.0.0.1", "~hq 'Host: bank.test'")) {
                all.add(org.junit.jupiter.params.provider.Arguments.of(by, filter));
            }
        }
        return all.stream();
    }

    @ParameterizedTest
    @MethodSource("rules")
    void aHeaderOrBodyForTheBankIsNotSentToAnother(By by, String filter) throws Exception {
        proxy(b -> b.plusFiltersSource(ModifyBody.of("/" + filter.replace("/", "\\x2f") + "/PLACEHOLDER/" + SECRET + "-BODY"))
                .plusFiltersSource(ModifyHeaders.of("/" + filter.replace("/", "\\x2f") + "/Authorization/" + SECRET)));
        attack(by);
        assertFalse(evilGot.toString().contains(SECRET), evilGot.toString());
        assertTrue(evilGot.toString().contains("login") || evilGot.toString().contains("bank.test"), evilGot.toString());
    }

    @ParameterizedTest
    @EnumSource(By.class)
    void aRewriteRulesHeaderForTheBankIsNotSentToAnother(By by) throws Exception {
        proxy(b -> b.plusFiltersSource(RewriteRules.builder()
                .add(RewriteRules.Rule.matching("https?://bank\\.test/.*").setRequestHeader("Authorization", SECRET)).build()));
        attack(by);
        assertEquals(by == By.TUNNEL_IN_SESSION ? 2 : 1, evilGot.size());
        assertFalse(evilGot.toString().contains(SECRET), evilGot.toString());
    }

    @ParameterizedTest
    @EnumSource(By.class)
    void theBanksCookieIsNotSentToAnotherAndNoneIsPlanted(By by) throws Exception {
        StickyCookie sticky = StickyCookie.of("~all");
        proxy(b -> b.withServerResolver((host, port) -> new InetSocketAddress(TestSupport.LOOPBACK,
                host.equals("bank.test") ? bank : port)).plusFiltersSource(sticky));
        attack(by);
        assertFalse(sticky.cookies().toString().contains("EVIL-SID") && sticky.cookies().toString().contains("bank.test"),
                sticky.cookies().toString());
        assertEquals("ok", RawProxyClient.exchange(client(), post("http://bank.test/login", "bank.test")).body());
        assertTrue(sticky.cookies().toString().contains("BANK-SID"), sticky.cookies().toString());
        assertFalse(bankGot.toString().contains("EVIL-SID"), bankGot.toString());
        evilGot.clear();
        attack(by);
        assertFalse(evilGot.toString().contains("BANK-SID"), evilGot.toString());
        RawProxyClient.exchange(client(), post("http://bank.test/login", "bank.test"));
        assertTrue(bankGot.getLast().contains("BANK-SID"), bankGot.getLast());
    }

    @ParameterizedTest
    @EnumSource(By.class)
    void whatStandsInForTheBankIsNotReachedThroughAnother(By by) throws Exception {
        proxy(b -> b.plusFiltersSource(MapRemote.of("|//bank.test/|//localhost:" + bank + "/" + SECRET + "/")));
        // (By URI, the URL is the client's own server's: the rule is not about it.)
        attack(by);
        assertEquals(List.of(), bankGot);
        assertEquals("ok", RawProxyClient.exchange(client(), post("http://bank.test/login", "bank.test")).body());
        assertTrue(bankGot.getFirst().contains(SECRET), bankGot.toString());
    }

    @ParameterizedTest
    @EnumSource(By.class)
    void aRequestToAnotherIsNotMirroredAsTheBanks(By by) throws Exception {
        RequestMirror mirror = RequestMirror.of("127.0.0.1:" + bank);
        proxy(b -> b.withRequestMirror(mirror));
        attack(by);
        RawProxyClient.exchange(client(), post("http://evil.test:" + evil + "/honest", "evil.test:" + evil));
        TestSupport.eventually("the honest request's copy", () -> bankGot.toString().contains("/honest"));
        TestSupport.eventually("no copy on its way", () -> mirror.active() == 0);
        assertEquals(bankGot.size(), mirror.sent(), "copies");
        assertFalse(bankGot.toString().contains("Host: bank.test"), bankGot.toString());
    }

    /** What an operator has for all, or by path, goes to a server however it is reached: its own name would do, too. */
    @ParameterizedTest
    @EnumSource(By.class)
    void rulesThatNameNoServerApply(By by) throws Exception {
        proxy(b -> b.plusFiltersSource(ModifyHeaders.of("/X-Env/for-all", "/~m POST/X-Post/for-posts")));
        attack(by);
        assertTrue(evilGot.getLast().contains("for-all") && evilGot.getLast().contains("for-posts"), evilGot.getLast());
    }

    /** Names that a search for {@code bank.test} finds, and that anybody can have, or puts there in the URL. */
    static Stream<String> lookalikes() {
        return Stream.of("http://bank.test.evil.example/login", "http://evilbank.test/login", "http://bankXtest.example/login",
                "http://BANK.TEST.evil.example./login", "http://evil.test/bank.test", "http://evil.test/login?http://bank.test/",
                "http://bank.test@evil.test/login", "http://evil.test/login#bank.test");
    }

    @ParameterizedTest
    @MethodSource("lookalikes")
    void nothingForTheBankIsSentToAServerWithASimilarName(String url) throws Exception {
        StickyCookie sticky = StickyCookie.of("~d bank.test");
        proxy(b -> b.withServerResolver((host, port) -> new InetSocketAddress(TestSupport.LOOPBACK, evil))
                .plusFiltersSource(MapRemote.of("|~d bank.test|/login|/" + SECRET + "-PATH"))
                .plusFiltersSource(ModifyBody.of("|~d bank.test|PLACEHOLDER|" + SECRET + "-BODY"))
                .plusFiltersSource(ModifyHeaders.of("|~d bank.test|Authorization|" + SECRET,
                        "|~d bank\\.test|X-Escaped|" + SECRET, "|~u ^https?://bank\\.test/|X-Url|" + SECRET))
                .plusFiltersSource(sticky));
        String authority = java.net.URI.create(url).getRawAuthority();
        for (int i = 0; i < 2; i++) RawProxyClient.exchange(client(), post(url, authority.substring(authority.indexOf('@') + 1)));
        String got = evilGot.toString();
        assertFalse(got.contains(SECRET) || got.contains("Cookie:"), got);
        // (The proxy may refuse the last two itself.)
        assertTrue(evilGot.isEmpty() ? url.contains("@") || url.contains("#") : got.contains("PLACEHOLDER"), got);
    }

    @ParameterizedTest
    @org.junit.jupiter.params.provider.ValueSource(strings = {"bank.test", "BANK.Test", "bank.test.", "www.bank.test", "a.b.bank.test"})
    void whatIsForTheBankIsForItsSubdomainsToo(String host) throws Exception {
        proxy(b -> b.withServerResolver((h, port) -> new InetSocketAddress(TestSupport.LOOPBACK, bank))
                .plusFiltersSource(ModifyHeaders.of("|~d bank.test|Authorization|" + SECRET)));
        RawProxyClient.exchange(client(), post("http://" + host + "/login", host));
        assertTrue(bankGot.getFirst().contains(SECRET), bankGot.toString());
    }

    /** A rule that blocks goes on searching: there it is the safe side. */
    @ParameterizedTest
    @org.junit.jupiter.params.provider.ValueSource(strings = {"bank.test.evil.example", "evilbank.test", "bankXtest.example"})
    void aRuleThatBlocksFindsThemAll(String host) throws Exception {
        proxy(b -> b.withServerResolver((h, port) -> new InetSocketAddress(TestSupport.LOOPBACK, evil))
                .plusFiltersSource(org.microproxy.extras.BlockList.of("|~d bank.test|403")));
        assertEquals(403, RawProxyClient.exchange(client(), post("http://" + host + "/login", host)).status());
    }

    /** A connection that stays open keeps nothing of an exchange that is over. */
    @Test
    void anExchangeThatIsOverIsNotAskedAnyMore() throws Exception {
        List<FlowContext> contexts = new CopyOnWriteArrayList<>();
        List<HttpRequest> requests = new CopyOnWriteArrayList<>();
        proxy(b -> b.plusFiltersSource(new HttpFiltersSourceAdapter() {
            @Override
            public HttpFilters filterRequest(HttpRequest original, FlowContext ctx) {
                contexts.add(ctx);
                requests.add(original);
                return null;
            }
        }));
        Socket s = client();
        assertEquals("ok", RawProxyClient.exchange(s, post("http://evil.test:" + evil + "/", "evil.test:" + evil)).body());
        TestSupport.eventually("the exchange is over", () -> contexts.getFirst().getServerAuthority(requests.getFirst()).isEmpty()
                && contexts.getFirst().sharedCacheUrl(requests.getFirst()).isEmpty());
    }

    /** An authorization service that has a token for the bank. */
    private org.microproxy.extras.ExternalAuthorization authorization(List<String> asked, Consumer<org.microproxy.extras.ExternalAuthorization.Builder> with) {
        HttpServer service = TestSupport.origin(exchange -> {
            com.sun.net.httpserver.Headers h = exchange.getRequestHeaders();
            String host = h.getFirst("X-Forwarded-Host");
            asked.add(h.getFirst("X-Forwarded-Method") + " " + host + " " + h.get("MicroProxy-Requested-Host"));
            authorizationUris.add(h.getFirst("X-Forwarded-Uri"));
            if (host != null && host.startsWith("bank.test")) exchange.getResponseHeaders().set("X-Token", SECRET);
            TestSupport.fixed(200, "").handle(exchange);
        });
        closing.add(() -> service.stop(0));
        var b = org.microproxy.extras.ExternalAuthorization.builder().destinationPolicy(DestinationPolicy.permitAll())
                .service(java.net.URI.create("http://127.0.0.1:" + service.getAddress().getPort() + "/check"))
                .timeout(java.time.Duration.ofSeconds(20)).allowedUpstreamHeaders("x-token");
        with.accept(b);
        org.microproxy.extras.ExternalAuthorization authz = b.build();
        closing.add(authz);
        return authz;
    }

    /** What the service is asked, and what it adds, is for the server that the request reaches. */
    @ParameterizedTest
    @EnumSource(By.class)
    void anAuthorizationForTheBankIsNotSentToAnother(By by) throws Exception {
        List<String> asked = new CopyOnWriteArrayList<>();
        proxy(b -> b.plusFiltersSource(authorization(asked, a -> {})));
        attack(by);
        assertFalse(evilGot.toString().contains(SECRET), evilGot.toString());
        String expected = switch (by) {
            case ADDRESS, SOCKS_ADDRESS -> "127.0.0.1:" + evil + " [bank.test]";
            case TLS_ADDRESS -> "127.0.0.1:" + evilTls + " [bank.test]";
            case PROXY_FORM -> "evil.test:" + evil + " [bank.test]";
            case TUNNEL_IN_SESSION -> "unknown.invalid [bank.test]";
            case URI -> "evil.test:" + evil + " null";
        };
        assertEquals("POST " + expected, asked.getLast());
    }

    /** A CONNECT inside a session goes to the session's server, whatever its target and its Host say. */
    @ParameterizedTest
    @org.junit.jupiter.params.provider.ValueSource(strings = {"bank.test:80", "evil.test"})
    void anAuthorizationForATunnelInASessionIsTheSessionsServers(String host) throws Exception {
        List<String> asked = new CopyOnWriteArrayList<>();
        proxy(b -> b.plusFiltersSource(authorization(asked, a -> {})));
        Socket s = session("evil.test:" + evil);
        assertEquals(200, RawProxyClient.exchange(s, "CONNECT bank.test:80 HTTP/1.1\r\nHost: " + host + "\r\n\r\n").status());
        assertFalse(evilGot.toString().contains(SECRET), evilGot.toString());
        assertEquals(List.of("CONNECT evil.test:" + evil + " null", "CONNECT evil.test:" + evil + (host.startsWith("evil") ? " [evil.test, bank.test:80]" : " [bank.test:80]")), asked);
    }

    /** Outside a session, the target of a CONNECT is the server, and not its Host. */
    @Test
    void anAuthorizationForAConnectIsItsTargets() throws Exception {
        List<String> asked = new CopyOnWriteArrayList<>();
        proxy(b -> b.plusFiltersSource(authorization(asked, a -> {})));
        assertEquals(200, RawProxyClient.exchange(client(), "CONNECT evil.test:" + evil + " HTTP/1.1\r\nHost: bank.test\r\n\r\n").status());
        assertEquals(List.of("CONNECT evil.test:" + evil + " null"), asked);
    }

    /** An answer kept for the bank is not one for a server that a client calls the bank. */
    @ParameterizedTest
    @EnumSource(By.class)
    void aKeptAuthorizationForTheBankIsNotSentToAnother(By by) throws Exception {
        List<String> asked = new CopyOnWriteArrayList<>();
        proxy(b -> b.withServerResolver((host, port) -> new InetSocketAddress(TestSupport.LOOPBACK, host.equals("bank.test") ? bank : port))
                .plusFiltersSource(authorization(asked, a -> a.cacheKeyHeaders("x-user").cacheTtl(java.time.Duration.ofMinutes(5))
                        .when((r, ctx) -> !r.method().name().equals("CONNECT")))));
        for (int i = 0; i < 2; i++) RawProxyClient.exchange(client(), post("http://bank.test/login", "bank.test"));
        assertEquals(1, asked.size(), "kept");
        assertTrue(bankGot.getLast().contains(SECRET), bankGot.getLast());
        attack(by);
        assertFalse(evilGot.toString().contains(SECRET), evilGot.toString());
        int before = asked.size();
        RawProxyClient.exchange(client(), post("http://bank.test:8080/login", "bank.test:8080"));
        assertEquals(before + 1, asked.size(), "another port is another server");
        assertEquals("POST bank.test:8080 null", asked.getLast());
    }

    /** The field is the proxy's word: the service does not get a client's, however it is spelt. */
    @ParameterizedTest
    @org.junit.jupiter.params.provider.ValueSource(strings = {"MicroProxy-Requested-Host", "microproxy_requested_host", "MICROPROXY-requested_Host"})
    void aClientCannotSayWhatItRequested(String field) {
        assertThrows(IllegalArgumentException.class, () -> org.microproxy.extras.ExternalAuthorization.builder().allowedRequestHeaders(field));
    }

    /** What the client calls the server is in one field, and not in the target. Of two names, the URL's counts everywhere. */
    @Test
    void theTargetOfAProxyRequestInASessionTellsNoServer() throws Exception {
        List<String> asked = new CopyOnWriteArrayList<>();
        proxy(b -> b.plusFiltersSource(authorization(asked, a -> {})));
        RawProxyClient.exchange(session("evil.test:" + evil), post("http://bank.test/login?a=b", "other.test"));
        assertEquals("POST evil.test:" + evil + " [bank.test]", asked.getLast());
        assertEquals("/login?a=b", authorizationUris.getLast());
        RawProxyClient.exchange(client(), post("http://evil.test:" + evil + "/login?a=b", "evil.test:" + evil));
        assertEquals("http://evil.test:" + evil + "/login?a=b", authorizationUris.getLast(), "as the client sent it");
    }

    /** A server that is blocked is not reached under another's name, nor another under the name of one that is not. */
    @ParameterizedTest
    @MethodSource("blocks")
    void aRuleThatBlocksCountsForBothServers(By by, String filter) throws Exception {
        proxy(b -> b.plusFiltersSource(org.microproxy.extras.BlockList.of("|" + filter + "|403")));
        RawProxyClient.Response r = attack(by, "HTTP/1.1 403");
        if (r != null) assertEquals(403, r.status());
        assertFalse(evilGot.toString().contains("/login"), evilGot.toString());
    }

    /** Nor by spelling its path another way: both URLs are looked at in every way a server may read them. */
    @ParameterizedTest
    @org.junit.jupiter.params.provider.ValueSource(strings = {"127\\.0\\.0\\.1", "bank\\.test"})
    void aRuleThatBlocksReadsThePathForBothServers(String host) throws Exception {
        proxy(b -> b.plusFiltersSource(org.microproxy.extras.BlockList.of("|~u ^https?://" + host + "[:0-9]*/login$|403")));
        assertEquals(403, RawProxyClient.exchange(session("127.0.0.1:" + evil), post("/;x//%6cogin", "bank.test")).status());
        assertEquals(List.of(), evilGot);
    }

    static Stream<org.junit.jupiter.params.provider.Arguments> blocks() {
        List<org.junit.jupiter.params.provider.Arguments> all = new ArrayList<>();
        for (By by : By.values()) {
            // Only the bank may be reached; and, where the proxy can tell the server, that one is blocked.
            all.add(org.junit.jupiter.params.provider.Arguments.of(by, "!~d ^bank\\.test$"));
            all.add(org.junit.jupiter.params.provider.Arguments.of(by, "!~u ^https?://bank\\.test/"));
            if (by == By.TUNNEL_IN_SESSION) continue;
            String own = by == By.PROXY_FORM || by == By.URI ? "evil\\.test" : "127\\.0\\.0\\.1";
            all.add(org.junit.jupiter.params.provider.Arguments.of(by, "~d ^" + own + "$"));
            all.add(org.junit.jupiter.params.provider.Arguments.of(by, "~u ^https?://" + own + "[:/] & ~bq HOLDER"));
        }
        return all.stream();
    }

    /** Ever new names for one server are one server to a limit. */
    @Test
    void aLimitPerServerCountsTheServerReached() throws Exception {
        proxy(b -> b.plusFiltersSource(org.microproxy.extras.LocalRateLimiter.parse("3/1h,key=host").build()));
        Socket s = session("127.0.0.1:" + evil); // (The CONNECT counts for it, too.)
        assertEquals(200, RawProxyClient.exchange(s, post("/", "name-1.test")).status());
        assertEquals(200, RawProxyClient.exchange(s, post("/", "name-2.test")).status());
        assertEquals(429, RawProxyClient.exchange(s, post("/", "name-3.test")).status());
        assertEquals(429, RawProxyClient.connect(client(), "127.0.0.1:" + evil).status());
        assertEquals(200, RawProxyClient.connect(client(), "evil.test:" + evil).status());
    }

    @Test
    void aConcurrencyLimitPerServerIsForTheServerReached() throws Exception {
        List<String> keys = new CopyOnWriteArrayList<>();
        proxy(b -> b.plusFiltersSource(new HttpFiltersSourceAdapter() {
            @Override
            public HttpFilters filterRequest(HttpRequest original, FlowContext ctx) {
                keys.add(org.microproxy.extras.ConcurrencyLimiter.byTargetHost().apply(original, ctx));
                return null;
            }
        }));
        attack(By.ADDRESS);
        attack(By.TUNNEL_IN_SESSION);
        RawProxyClient.exchange(client(), post("http://evil.test:" + evil + "/", "evil.test:" + evil));
        assertEquals(List.of("127.0.0.1", "127.0.0.1", "evil.test", "evil.test", "unknown.invalid", "evil.test"), keys);
    }

    /** The records of a request, for logs, a HAR and a WARC, have the server that was reached next to the one it named. */
    @ParameterizedTest
    @EnumSource(By.class)
    void theRecordsHaveTheServerThatWasReached(By by, @org.junit.jupiter.api.io.TempDir java.nio.file.Path dir) throws Exception {
        RecordedFlows flows = new RecordedFlows();
        java.nio.file.Path har = dir.resolve("a.har");
        org.microproxy.extras.HarRecorder hars = org.microproxy.extras.HarRecorder.builder(har).build();
        org.microproxy.warc.WarcRecorder warcs = org.microproxy.warc.WarcRecorder.builder(dir.resolve("warc")).compress(false).build();
        proxy(b -> b.plusActivityTracker(flows).plusFiltersSource(hars).plusFiltersSource(warcs));
        attack(by);
        FlowRecord r = flows.await("the request", f -> f.request() != null && f.request().method().name().equals("POST"));
        String server = switch (by) {
            case ADDRESS, SOCKS_ADDRESS -> "127.0.0.1:" + evil;
            case TLS_ADDRESS -> "127.0.0.1:" + evilTls;
            case PROXY_FORM, URI -> "evil.test:" + evil;
            case TUNNEL_IN_SESSION -> null;
        };
        assertEquals(server, r.serverAuthority());
        assertEquals(by == By.URI, r.serverVerified());
        proxy.abort();
        hars.close();
        warcs.close();
        String entry = java.nio.file.Files.readString(har);
        entry = entry.substring(entry.lastIndexOf("\"POST\""));
        assertTrue(entry.contains("\"_serverVerified\":" + (by == By.URI)) || entry.contains("\"_serverVerified\": " + (by == By.URI)), entry);
        assertEquals(server != null, entry.contains("\"_server\""), entry);
        assertTrue(server == null || entry.contains(server), entry);
        String warc;
        try (Stream<java.nio.file.Path> files = java.nio.file.Files.list(dir.resolve("warc"))) {
            warc = java.nio.file.Files.readString(files.findFirst().orElseThrow());
        }
        assertEquals(server == null ? 0 : 2, warc.split("MicroProxy-Server: ", -1).length - 1, warc);
        assertTrue(server == null || warc.contains("MicroProxy-Server: " + server + "\r\n"), warc);
        assertTrue(warc.contains("MicroProxy-Server-Verified: " + (by == By.URI) + "\r\n"), warc);
    }

    /** What the last filter leaves counts, for each record: here one that has the request name another server after all. */
    @Test
    void theRecordsHaveTheRequestAsItWasSent(@org.junit.jupiter.api.io.TempDir java.nio.file.Path dir) throws Exception {
        RecordedFlows flows = new RecordedFlows();
        org.microproxy.extras.HarRecorder hars = org.microproxy.extras.HarRecorder.builder(dir.resolve("a.har")).build();
        org.microproxy.warc.WarcRecorder warcs = org.microproxy.warc.WarcRecorder.builder(dir.resolve("warc")).compress(false).build();
        proxy(b -> b.plusActivityTracker(flows).plusFiltersSource(hars).plusFiltersSource(warcs).plusFiltersSource((request, flow) -> new HttpFilters() {
            @Override
            public HttpResponse proxyToServerRequest(HttpObject o) {
                if (o instanceof HttpRequest r) r.headers().set("Host", "bank.test");
                return null;
            }
        }));
        RawProxyClient.exchange(client(), post("http://evil.test:" + evil + "/login", "evil.test:" + evil));
        assertTrue(evilGot.getFirst().contains("Host: bank.test"), evilGot.getFirst());
        assertFalse(flows.await("the request", f -> f.request() != null).serverVerified());
        proxy.abort();
        hars.close();
        warcs.close();
        assertTrue(java.nio.file.Files.readString(dir.resolve("a.har")).replace(" ", "").contains("\"_serverVerified\":false"));
        try (Stream<java.nio.file.Path> files = java.nio.file.Files.list(dir.resolve("warc"))) {
            String warc = java.nio.file.Files.readString(files.findFirst().orElseThrow());
            assertTrue(warc.contains("MicroProxy-Server-Verified: false\r\n"), warc);
            assertTrue(warc.contains("MicroProxy-Server: evil.test:" + evil + "\r\n"), warc);
        }
    }

    /** A CONNECT goes where it was going when its last filter ran: one that changes the target then changes no way. */
    @Test
    void aTunnelsRecordHasTheServerThatWasConnectedTo() throws Exception {
        RecordedFlows flows = new RecordedFlows();
        proxy(b -> b.plusActivityTracker(flows).plusFiltersSource((request, flow) -> new HttpFilters() {
            @Override
            public HttpResponse proxyToServerRequest(HttpObject o) {
                if (o instanceof HttpRequest r && r.method().name().equals("CONNECT")) r.setUri("bank.test:443");
                return null;
            }

            @Override
            public boolean proxyToServerAllowMitm() {
                return false;
            }
        }));
        try (Socket s = session("evil.test:" + evil)) {
            TestSupport.write(s.getOutputStream(), "GET /tunnelled HTTP/1.1\r\n\r\n");
            TestSupport.eventually("the client's server has it", () -> evilGot.toString().contains("/tunnelled"));
        }
        FlowRecord r = flows.await("the tunnel", f -> f.request() != null && f.request().method().name().equals("CONNECT"));
        assertEquals("evil.test:" + evil, r.serverAuthority());
        assertFalse(r.serverVerified());
    }

    /** A HAR has the address of the server reached, also over an open connection; and none that is another's. */
    @Test
    void aHarHasNoOtherServersAddress(@org.junit.jupiter.api.io.TempDir java.nio.file.Path dir) throws Exception {
        java.nio.file.Path har = dir.resolve("a.har");
        org.microproxy.extras.HarRecorder hars = org.microproxy.extras.HarRecorder.builder(har).build();
        proxy(b -> b.withServerResolver((host, port) -> new InetSocketAddress(TestSupport.LOOPBACK, host.equalsIgnoreCase("bank.test") ? bank : port))
                .withSharedServerConnectionPool(true).plusFiltersSource(hars));
        // The client's own server is known from a request that names it; the bank has not been reached yet.
        RawProxyClient.exchange(client(), post("http://evil.test:" + evil + "/honest", "evil.test:" + evil));
        attack(By.PROXY_FORM);
        // (The second request of each goes over the first one's connection: its address is known from that.)
        for (String name : List.of("Bank.Test", "bank.test")) {
            Socket s = client();
            for (int i = 0; i < 2; i++) RawProxyClient.exchange(s, post("http://" + name + "/honest", name));
        }
        attack(By.TUNNEL_IN_SESSION);
        proxy.abort();
        hars.close();
        String all = java.nio.file.Files.readString(har);
        List<String> attacks = new ArrayList<>();
        int honest = 0;
        for (String e : all.split("\"startedDateTime\"")) {
            if (e.contains("/login")) attacks.add(e);
            if (!e.contains("/honest")) continue;
            honest++;
            assertTrue(e.contains("\"serverIPAddress\""), e);
        }
        assertEquals(5, honest, all);
        assertEquals(2, attacks.size(), all);
        assertTrue(attacks.get(0).contains("\"serverIPAddress\""), "by the server that was reached: " + attacks.get(0));
        assertFalse(attacks.get(1).contains("\"serverIPAddress\""), "nobody knows which: " + attacks.get(1));
    }

    /** Without a filter, too: nobody asks before the record is made. */
    @Test
    void theAccessLogHasTheServerWithoutFilters() throws Exception {
        RecordedFlows flows = new RecordedFlows();
        proxy(b -> b.plusActivityTracker(flows));
        attack(By.ADDRESS);
        RawProxyClient.exchange(client(), post("http://evil.test:" + evil + "/honest", "evil.test:" + evil));
        FlowRecord attack = flows.await("the attack", f -> f.request() != null && f.request().uri().equals("/login"));
        FlowRecord honest = flows.await("the honest one", f -> f.request() != null && f.request().uri().endsWith("/honest"));
        org.microproxy.extras.AccessLogFormat format =
                org.microproxy.extras.AccessLogFormat.envoy("%REQ(:AUTHORITY)% %MP_SERVER_AUTHORITY% %MP_SERVER_VERIFIED%");
        assertEquals("bank.test 127.0.0.1:" + evil + " false", format.format(attack).strip());
        assertEquals("evil.test:" + evil + " evil.test:" + evil + " true", format.format(honest).strip());
    }

    /** What a rule removes, or replaces, is removed also where the server may be another. */
    @Test
    void aRuleStillRemovesWhereItMayNotInsert() throws Exception {
        proxy(b -> b.plusFiltersSource(ModifyHeaders.of("/~d bank.test/Authorization/" + SECRET, "/~d bank.test/X-Gone/"))
                .plusFiltersSource(ModifyBody.of("/~d bank.test/PLACE/" + SECRET)));
        RawProxyClient.exchange(session("127.0.0.1:" + evil), "POST / HTTP/1.1\r\nHost: bank.test\r\nAuthorization: CLIENTS\r\n"
                + "X-Gone: CLIENTS\r\nContent-Length: 11\r\n\r\nPLACEHOLDER");
        assertFalse(evilGot.getFirst().contains("CLIENTS"), evilGot.getFirst());
        assertTrue(evilGot.getFirst().endsWith("\r\n\r\nHOLDER"), evilGot.getFirst());
    }

    /** The ways to reach the bank itself. */
    enum Honest { URL, SESSION, SESSION_WITH_PORT, SOCKS_NAME, MAPPED }

    @ParameterizedTest
    @EnumSource(Honest.class)
    void whatIsForTheBankReachesTheBank(Honest how) throws Exception {
        StickyCookie sticky = StickyCookie.of("~all");
        proxy(b -> {
            b.withServerResolver((host, port) -> new InetSocketAddress(TestSupport.LOOPBACK, bank));
            b.plusFiltersSource(MapRemote.of("|//mapped.test/|//bank.test/"));
            b.plusFiltersSource(ModifyHeaders.of("/~d bank.test/Authorization/" + SECRET)).plusFiltersSource(sticky);
        });
        for (int i = 0; i < 2; i++) {
            switch (how) {
                case URL -> RawProxyClient.exchange(client(), post("http://bank.test/login", "bank.test"));
                case SESSION -> RawProxyClient.exchange(session("bank.test:80"), post("/login", "BANK.test."));
                case SESSION_WITH_PORT -> RawProxyClient.exchange(session("bank.test:8080"), post("/login", "bank.test:8080"));
                case SOCKS_NAME -> {
                    SocksClient c = new SocksClient(proxy);
                    closing.add(c);
                    c.greet(0);
                    assertEquals(0, c.connect("bank.test", 80));
                    c.write(post("/login", "bank.test"));
                    assertEquals("HTTP/1.1 200", c.read(12));
                }
                case MAPPED -> RawProxyClient.exchange(session("mapped.test:80"), post("/login", "mapped.test"));
            }
        }
        assertEquals(2, bankGot.size());
        assertTrue(bankGot.get(0).contains(SECRET), bankGot.get(0));
        assertTrue(bankGot.get(1).contains("BANK-SID"), bankGot.get(1));
    }

    /** What the context says in each hook: source, request hook, last hook, response. */
    private List<String> asked(Function<String, String> uri) {
        List<String> said = new CopyOnWriteArrayList<>();
        proxy(b -> b.plusFiltersSource(new HttpFiltersSourceAdapter() {
            @Override
            public HttpFilters filterRequest(HttpRequest original, FlowContext ctx) {
                if (original.method().name().equals("CONNECT")) return null;
                say(original, ctx);
                return new HttpFiltersAdapter(original, ctx) {
                    private HttpRequest sent;

                    @Override
                    public HttpResponse clientToProxyRequest(HttpObject o) {
                        if (!(o instanceof HttpRequest r)) return null;
                        if (uri != null) r.setUri(uri.apply(r.uri()));
                        say(r, ctx);
                        return null;
                    }

                    @Override
                    public HttpResponse proxyToServerRequest(HttpObject o) {
                        if (o instanceof HttpRequest r) say(sent = r, ctx);
                        return null;
                    }

                    @Override
                    public HttpObject serverToProxyResponse(HttpObject o) {
                        if (o instanceof HttpResponse) say(sent, ctx);
                        return o;
                    }
                };
            }

            private void say(HttpRequest r, FlowContext ctx) {
                Optional<String> server = ctx.getServerAuthority(r);
                said.add((ctx.isServerVerified(r) ? "+" : "-") + server.orElse("?"));
            }
        }));
        return said;
    }

    @ParameterizedTest
    @EnumSource(By.class)
    void theContextTellsAnotherServerInEveryHook(By by) throws Exception {
        List<String> said = asked(null);
        attack(by);
        String server = switch (by) {
            case ADDRESS, SOCKS_ADDRESS -> "127.0.0.1:" + evil;
            case TLS_ADDRESS -> "127.0.0.1:" + evilTls;
            case PROXY_FORM, URI -> "evil.test:" + evil;
            case TUNNEL_IN_SESSION -> "?";
        };
        TestSupport.eventually("four answers", () -> said.size() == 4);
        assertEquals(java.util.Collections.nCopies(4, (by == By.URI ? "+" : "-") + server), said);
    }

    @Test
    void theContextTellsTheServerThatAFilterChose() throws Exception {
        List<String> said = asked(u -> "http://evil.test:" + evil + "/chosen");
        RawProxyClient.exchange(session("bank.test:" + bank), post("/login", "bank.test:" + bank));
        // (The Host is still the bank's when the filter asks: not the server's.)
        TestSupport.eventually("four answers", () -> said.size() == 4);
        assertEquals(List.of("+bank.test:" + bank, "-evil.test:" + evil), said.subList(0, 2));
        assertTrue(said.get(2).endsWith("evil.test:" + evil) && said.get(3).endsWith("evil.test:" + evil), said.toString());
        assertEquals(1, evilGot.size());
    }

    /** A session that was opened by name is with that server: a request for another one is refused. */
    @Test
    void aSessionWithANameRefusesARequestForAnother() throws Exception {
        RecordedFlows flows = new RecordedFlows();
        proxy(b -> b.plusActivityTracker(flows));
        assertEquals(421, RawProxyClient.exchange(session("evil.test:" + evil), post("/login", "bank.test")).status());
        assertEquals(List.of(), evilGot.stream().filter(r -> r.contains("login")).toList());
        // (Refused before its filters were made: its record has the server all the same.)
        FlowRecord r = flows.await("the refusal", f -> f.responseCode() == 421);
        assertEquals("evil.test:" + evil, r.serverAuthority());
        assertFalse(r.serverVerified());
    }

    /** Over HTTP/2, a session with an address takes no other name either. */
    @Test
    void anHttp2SessionWithAnAddressRefusesARequestForAnother() throws Exception {
        proxy(b -> {});
        H2TestClient h2 = H2TestClient.over(tls(session("127.0.0.1:" + evilTls), null, evilTls, "h2"), "bank.test").handshake();
        closing.add(h2);
        h2.get(1, "/login");
        assertTrue(h2.response(1).headers().toString().contains("421"));
        assertEquals(List.of(), evilGot);
    }

    /** A request without a Host says nothing of its server: no rule may take it for a named one's. */
    @Test
    void aRequestWithoutAHostIsNobodys() throws Exception {
        List<String> said = asked(null);
        RawProxyClient.exchange(session("evil.test:" + evil), "GET /login HTTP/1.0\r\n\r\n");
        assertEquals("-evil.test:" + evil, said.getFirst());
    }

    /** A TLS server name is the client's own word, too. */
    @Test
    void aServerNameDoesNotVouchForAnAddress() throws Exception {
        proxy(b -> b.plusFiltersSource(ModifyHeaders.of("/~d evil.test/Authorization/" + SECRET)));
        RawProxyClient.exchange(tls(session("127.0.0.1:" + evilTls), "evil.test", evilTls), post("/login", "evil.test"));
        assertFalse(evilGot.toString().contains(SECRET), evilGot.toString());
    }
}

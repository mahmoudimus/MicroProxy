package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.microproxy.MetricsAssertions.value;
import static org.microproxy.ReverseRoutes.route;

import com.sun.net.httpserver.HttpServer;
import java.time.Duration;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.microproxy.UpstreamCluster.LoadBalancing;
import org.microproxy.stats.StatsRegistry;

/** Clusters that balance by the request's hash ({@link HashPolicy}): ring hash and Maglev, end to end. */
class ReverseRoutesHashTest {

    private final ChainTestSupport.Proxies proxies = new ChainTestSupport.Proxies();
    private final List<AutoCloseable> closeables = new ArrayList<>();
    private final StatsRegistry stats = StatsRegistry.create();

    @AfterEach
    void tearDown() throws Exception {
        for (AutoCloseable c : closeables) c.close();
        proxies.close();
    }

    private HttpServer origin(String name) {
        HttpServer server = TestSupport.origin(TestSupport.fixed(200, name));
        closeables.add(() -> server.stop(0));
        return server;
    }

    private UpstreamCluster cluster(LoadBalancing policy, int origins) {
        UpstreamCluster.Builder b = UpstreamCluster.builder("web", "http").loadBalancing(policy);
        for (int i = 0; i < origins; i++) b.endpoint("127.0.0.1", origin("o" + i).getAddress().getPort());
        return b.build();
    }

    private HttpProxyServer start(ReverseRoutes.RouteBuilder... routes) {
        return proxies.start(MicroProxy.bootstrap().withStats(stats).withReverseRoutes(ReverseRoutes.of(routes)));
    }

    private static String exchange(HttpProxyServer proxy, String target, String... headers) throws Exception {
        StringBuilder sb = new StringBuilder("GET " + target + " HTTP/1.1\r\nHost: www.example.test\r\nConnection: close\r\n");
        for (String h : headers) sb.append(h).append("\r\n");
        return TestSupport.rawExchange(proxy.getListenAddress(), sb + "\r\n");
    }

    private static String body(String response) {
        return response.substring(response.indexOf("\r\n\r\n") + 4);
    }

    @Test
    void aHeadersValueGoesToTheSameOriginEveryTimeAndDifferentValuesSpread() throws Exception {
        for (LoadBalancing policy : new LoadBalancing[] {LoadBalancing.RING_HASH, LoadBalancing.MAGLEV}) {
            HttpProxyServer proxy = start(route().to(cluster(policy, 4)).hashPolicy(HashPolicy.header("x-user")));
            Set<String> reached = new HashSet<>();
            for (int user = 0; user < 40; user++) {
                String first = body(exchange(proxy, "/", "x-user: u" + user));
                for (int i = 0; i < 3; i++) assertEquals(first, body(exchange(proxy, "/", "x-user: u" + user)), policy + " u" + user);
                reached.add(first);
            }
            assertEquals(4, reached.size(), policy + ": " + reached);
            proxy.stop();
        }
    }

    @Test
    void aRequestWithoutAHashIsDrawnAtRandomAndCounted() throws Exception {
        HttpProxyServer proxy = start(route().to(cluster(LoadBalancing.MAGLEV, 2)).hashPolicy(HashPolicy.header("x-user")));
        exchange(proxy, "/");
        exchange(proxy, "/", "x-user: a");
        TestSupport.eventually("one random", () -> value(stats, "cluster.web.lb_hash_random") == 1);
        assertEquals(0, value(stats, "cluster.web.lb_hash_walked"));
        // 65537 entries, the two members taking turns.
        assertEquals(32768, value(stats, "cluster.web.maglev_lb.min_entries_per_host"));
        assertEquals(32769, value(stats, "cluster.web.maglev_lb.max_entries_per_host"));
    }

    @Test
    void aRingsStatsSayItsSize() {
        start(route().to(cluster(LoadBalancing.RING_HASH, 3)).hashPolicy(HashPolicy.sourceIp()));
        // 1024 points for 3 members of one weight: 342 each (a third of 1024, rounded up).
        assertEquals(1026, value(stats, "cluster.web.ring_hash_lb.size"));
        assertEquals(342, value(stats, "cluster.web.ring_hash_lb.min_hashes_per_host"));
        assertEquals(342, value(stats, "cluster.web.ring_hash_lb.max_hashes_per_host"));
    }

    @Test
    void aCookieThePolicyGivesKeepsTheClientOnOneOrigin() throws Exception {
        HttpProxyServer proxy = start(route().to(cluster(LoadBalancing.RING_HASH, 4))
                .hashPolicy(HashPolicy.cookie("sid", Duration.ofMinutes(5), "/")));
        Set<String> firsts = new HashSet<>();
        for (int client = 0; client < 30; client++) {
            String response = exchange(proxy, "/");
            Matcher m = Pattern.compile("(?i)\r\nset-cookie: (sid=([^;]+); Max-Age=300; Path=/; HttpOnly)\r\n").matcher(response);
            assertTrue(m.find(), response);
            String origin = body(response);
            firsts.add(origin);
            String again = exchange(proxy, "/", "Cookie: sid=" + m.group(2));
            assertEquals(origin, body(again), "the cookie's value keeps it there");
            assertFalse(again.toLowerCase(java.util.Locale.ROOT).contains("set-cookie"), "one it has is not given again");
        }
        assertTrue(firsts.size() > 1, "new clients spread: " + firsts);
    }

    /**
     * The cookie is added after the filters, the last of them ({@code proxyToClientResponse})
     * included: none sees it, so none (a cache among them) keeps it for other clients.
     */
    @Test
    void theCookieIsAddedAfterTheFiltersWhichDoNotSeeIt() throws Exception {
        List<String> seen = new java.util.concurrent.CopyOnWriteArrayList<>();
        HttpFiltersSource filter = new HttpFiltersSourceAdapter() {
            @Override
            public HttpFilters filterRequest(org.microproxy.http.HttpRequest request, FlowContext ctx) {
                return new HttpFiltersAdapter(request, ctx) {
                    @Override
                    public org.microproxy.http.HttpObject serverToProxyResponse(org.microproxy.http.HttpObject o) {
                        if (o instanceof org.microproxy.http.HttpResponse res) {
                            seen.add("server " + res.headers().get("Set-Cookie"));
                        }
                        return o;
                    }

                    @Override
                    public org.microproxy.http.HttpObject proxyToClientResponse(org.microproxy.http.HttpObject o) {
                        if (o instanceof org.microproxy.http.HttpResponse res) {
                            seen.add("client " + res.headers().get("Set-Cookie"));
                        }
                        return o;
                    }
                };
            }
        };
        HttpProxyServer proxy = proxies.start(MicroProxy.bootstrap().withStats(stats).withFiltersSource(filter)
                .withReverseRoutes(ReverseRoutes.of(route().to(cluster(LoadBalancing.MAGLEV, 2))
                        .hashPolicy(HashPolicy.cookie("sid", Duration.ofSeconds(60), null)))));
        String response = exchange(proxy, "/");
        assertTrue(response.contains("\r\nSet-Cookie: sid="), response);
        assertTrue(response.contains("; Max-Age=60; Path=/; HttpOnly\r\n"), response);
        assertEquals(List.of("server null", "client null"), seen);
    }

    /**
     * A filter that answers every client with one response object, as a cache may, has it left as
     * it is: each client gets its own cookie, and the next is not given the one before.
     */
    @Test
    void aResponseAFilterGivesEveryClientKeepsNoClientsCookie() throws Exception {
        org.microproxy.http.FullHttpResponse shared = new org.microproxy.http.DefaultFullHttpResponse(
                org.microproxy.http.HttpVersion.HTTP_1_1, org.microproxy.http.HttpResponseStatus.OK, "shared");
        shared.headers().set("Content-Length", 6);
        shared.trailingHeaders().set("X-T", "1");
        HttpFiltersSource filter = new HttpFiltersSourceAdapter() {
            @Override
            public HttpFilters filterRequest(org.microproxy.http.HttpRequest request, FlowContext ctx) {
                return new HttpFiltersAdapter(request, ctx) {
                    @Override
                    public org.microproxy.http.HttpObject proxyToClientResponse(org.microproxy.http.HttpObject o) {
                        return o instanceof org.microproxy.http.HttpResponse ? shared : o;
                    }
                };
            }
        };
        HttpProxyServer proxy = proxies.start(MicroProxy.bootstrap().withStats(stats).withFiltersSource(filter)
                .withReverseRoutes(ReverseRoutes.of(route().to(cluster(LoadBalancing.MAGLEV, 2))
                        .hashPolicy(HashPolicy.cookie("sid", Duration.ofSeconds(60), null)))));
        Pattern cookie = Pattern.compile("(?i)\r\nset-cookie: sid=([^;]+);");
        Set<String> given = new HashSet<>();
        for (int client = 0; client < 3; client++) {
            String response = exchange(proxy, "/");
            Matcher m = cookie.matcher(response);
            assertTrue(m.find(), response);
            given.add(m.group(1));
            assertFalse(m.find(), "one cookie: " + response);
            assertEquals("shared", body(response));
        }
        assertEquals(3, given.size(), "each client its own");
        assertEquals(List.of(), shared.headers().getAll("Set-Cookie"), "the filter's response is left as it was");
        assertEquals("1", shared.trailingHeaders().get("X-T"));
    }

    /** The server's response, given a cookie, is still the server's: where it came from is unchanged. */
    @Test
    void aResponseGivenTheCookieIsStillTheServers() throws Exception {
        List<String> sent = new java.util.concurrent.CopyOnWriteArrayList<>();
        HttpProxyServer proxy = proxies.start(MicroProxy.bootstrap().withStats(stats)
                .plusActivityTracker(new ActivityTrackerAdapter() {
                    @Override
                    public void responseSentToClient(FlowContext flowContext, org.microproxy.http.HttpResponse response,
                            ResponseSource source) {
                        sent.add(source + " " + response.headers().contains("Set-Cookie"));
                    }
                })
                .withReverseRoutes(ReverseRoutes.of(route().to(cluster(LoadBalancing.MAGLEV, 2))
                        .hashPolicy(HashPolicy.cookie("sid", Duration.ofSeconds(60), null)))));
        String response = exchange(proxy, "/");
        assertTrue(response.contains("\r\nSet-Cookie: sid="), response);
        TestSupport.eventually("the response sent", () -> !sent.isEmpty());
        assertEquals(List.of("SERVER true"), sent);
    }

    /** A response that sets the cookie itself gets no other: the server's is the one the client keeps. */
    @Test
    void aResponseThatSetsTheCookieItselfGetsNoOther() throws Exception {
        HttpServer setting = TestSupport.origin(exchange -> {
            exchange.getResponseHeaders().add("Set-Cookie", "sid=from-the-server; Path=/");
            exchange.getResponseHeaders().add("Set-Cookie", "other=1");
            TestSupport.fixed(200, "s").handle(exchange);
        });
        closeables.add(() -> setting.stop(0));
        UpstreamCluster c = UpstreamCluster.builder("web", "http").loadBalancing(LoadBalancing.MAGLEV)
                .endpoint("127.0.0.1", setting.getAddress().getPort()).build();
        HttpProxyServer proxy = start(route().to(c).hashPolicy(HashPolicy.cookie("sid", Duration.ofSeconds(60), null)));
        String response = exchange(proxy, "/");
        List<String> cookies = new ArrayList<>();
        Matcher m = Pattern.compile("(?i)\r\nset-cookie: ([^\r]*)").matcher(response);
        while (m.find()) cookies.add(m.group(1));
        assertEquals(List.of("sid=from-the-server; Path=/", "other=1"), cookies, response);
    }

    /** A route gives at most one cookie: two policies that would are refused. */
    @Test
    void aRouteWithTwoPoliciesThatGiveCookiesIsRefused() {
        IllegalArgumentException e = org.junit.jupiter.api.Assertions.assertThrows(IllegalArgumentException.class,
                () -> ReverseRoutes.of(route().to(cluster(LoadBalancing.MAGLEV, 1))
                        .hashPolicy(HashPolicy.cookie("a", Duration.ofSeconds(60), null))
                        .hashPolicy(HashPolicy.cookie("b", Duration.ofSeconds(60), null))));
        assertTrue(e.getMessage().contains("more than one hash policy that gives a cookie"), e.getMessage());
        // (One that gives one, and others that only read theirs, are fine.)
        ReverseRoutes.of(route().to(cluster(LoadBalancing.MAGLEV, 1)).hashPolicy(HashPolicy.cookie("a"))
                .hashPolicy(HashPolicy.cookie("b", Duration.ofSeconds(60), null)));
    }

    /** Over HTTP/3, which is always TLS, the cookie is {@code Secure}. */
    @Test
    void overHttp3TheCookieIsSecure() throws Exception {
        org.microproxy.tls.SelfSignedSslContextSource tls = new org.microproxy.tls.SelfSignedSslContextSource();
        HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap().withPort(0).withStats(stats)
                .withSslContextSource(tls).withHttp3(true)
                .withReverseRoutes(ReverseRoutes.of(route().to(cluster(LoadBalancing.MAGLEV, 2))
                        .hashPolicy(HashPolicy.cookie("sid", Duration.ofSeconds(60), null)))));
        try (H3TestClient client = H3TestClient.connect(new java.net.InetSocketAddress(TestSupport.LOOPBACK,
                proxy.getListenAddress().getPort()), "localhost", tls.getCertificate())) {
            H3TestClient.Response r = client.get("/");
            assertEquals(200, r.status());
            String cookie = r.header("set-cookie");
            assertTrue(cookie != null && cookie.matches("sid=[A-Za-z0-9_-]{22}; Max-Age=60; Path=/; HttpOnly; Secure"),
                    String.valueOf(cookie));
        }
    }

    /** Behind a hop that ends TLS the client's connection is that hop's: what it says counts, and no other client's word. */
    @org.junit.jupiter.params.ParameterizedTest
    @org.junit.jupiter.params.provider.CsvSource({"true, X-Forwarded-Proto: https, true", "true, X-Forwarded-Proto: http, false",
            "true, X-Other: 1, false", "false, X-Forwarded-Proto: https, false"})
    void theCookieIsSecureIfTheClientUsesHttpsToATrustedHop(boolean trusted, String says, boolean secure) throws Exception {
        HttpProxyServerBootstrap b = TestBootstrap.bootstrap().withPort(0).withStats(stats).withReverseRoutes(ReverseRoutes.of(
                route().to(cluster(LoadBalancing.MAGLEV, 2)).hashPolicy(HashPolicy.cookie("sid", Duration.ofSeconds(60), null))));
        if (trusted) b.withTrustedProxies("127.0.0.1");
        String response = exchange(proxies.start(b), "/", "X-Forwarded-For: 203.0.113.1", says);
        Matcher m = Pattern.compile("(?i)\r\nset-cookie: sid=[^;]+; Max-Age=60; Path=/; HttpOnly(; Secure)?\r\n").matcher(response);
        assertTrue(m.find(), response);
        assertEquals(secure, m.group(1) != null, response);
    }

    @Test
    void aRouteHashesOnlyForItsClustersThatDo() throws Exception {
        UpstreamCluster hashing = cluster(LoadBalancing.MAGLEV, 3);
        UpstreamCluster plain = UpstreamCluster.builder("plain", "http")
                .endpoint("127.0.0.1", origin("plain").getAddress().getPort()).build();
        HttpProxyServer proxy = start(route().pathPrefix("/h").to(hashing).hashPolicy(HashPolicy.header("x-user")),
                route().to(plain));
        assertEquals("plain", body(exchange(proxy, "/p", "x-user: a")));
        String first = body(exchange(proxy, "/h", "x-user: a"));
        assertNotEquals("plain", first);
        assertEquals(first, body(exchange(proxy, "/h", "x-user: a")));
    }
}

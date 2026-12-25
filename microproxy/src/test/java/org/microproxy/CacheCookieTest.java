package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.net.Socket;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.microproxy.cache.HttpCache;

/**
 * What a server answered one client's cookie, or key, is not given to another client by the shared
 * cache, also not when the server fails, which a client may bring about: a request with {@code Crash}
 * has this one hang up.
 */
@Timeout(value = 60, unit = TimeUnit.SECONDS)
class CacheCookieTest {

    private final List<AutoCloseable> closing = new ArrayList<>();
    /** The fields of the server's answers, each with its line's end. */
    private volatile String fields = "";
    private HttpCache cache;
    private HttpProxyServer proxy;
    private String url;

    private void start(HttpCache.Builder builder) {
        TestSupport.RawServer server = TestSupport.rawServer(s -> {
            String head;
            while ((head = TestSupport.readUntil(s.getInputStream(), "\r\n\r\n")).endsWith("\r\n\r\n")) {
                if (head.contains("Crash")) return;
                if (head.contains("Fail")) {
                    TestSupport.write(s.getOutputStream(), "HTTP/1.1 500 No\r\nContent-Length: 2\r\n\r\nno");
                    continue;
                }
                String who = field(head, "Cookie");
                if (who == null) who = field(head, "Api-Key");
                String body = "page of " + who;
                TestSupport.write(s.getOutputStream(), "HTTP/1.1 200 OK\r\n" + fields + "Content-Length: " + body.length()
                        + "\r\n\r\n" + body);
            }
        });
        closing.add(server);
        url = "http://127.0.0.1:" + server.port() + "/account";
        cache = builder.build();
        proxy = TestBootstrap.bootstrap().withPort(0).withHttpCache(cache).start();
        closing.add(proxy::abort);
    }

    private static String field(String head, String name) {
        for (String line : head.split("\r\n")) {
            if (line.regionMatches(true, 0, name + ": ", 0, name.length() + 2)) return line.substring(name.length() + 2);
        }
        return null;
    }

    @AfterEach
    void tearDown() throws Exception {
        for (AutoCloseable c : closing.reversed()) c.close();
    }

    private RawProxyClient.Response get(String... lines) throws IOException {
        StringBuilder b = new StringBuilder("GET ").append(url).append(" HTTP/1.1\r\nHost: ")
                .append(java.net.URI.create(url).getAuthority()).append("\r\n");
        for (String line : lines) b.append(line).append("\r\n");
        try (Socket s = RawProxyClient.open(proxy.getListenAddress())) {
            return RawProxyClient.exchange(s, b.append("\r\n").toString());
        }
    }

    /** Whatever makes a response keepable, one to a cookie is the cookie's unless it says it is for all. */
    @ParameterizedTest
    @ValueSource(strings = {"", "ETag: \"1\"\r\n", "Last-Modified: Mon, 01 Jan 2024 00:00:00 GMT\r\n",
            "Cache-Control: max-age=600\r\n",
            "Cache-Control: max-age=600, must-revalidate\r\n", "Expires: Fri, 01 Jan 2100 00:00:00 GMT\r\n"})
    void aCookiesPageIsNotGivenToAnother(String fields) throws Exception {
        this.fields = fields;
        start(HttpCache.builder());
        assertEquals("page of ALICE", get("Cookie: ALICE").body());
        assertEquals("page of BOB", get("Cookie: BOB").body());
        assertEquals("page of null", get().body());
        for (String who : List.of("Cookie: BOB", "Other: 1")) {
            RawProxyClient.Response crashed = get(who, "Crash: 1");
            assertFalse(crashed.body().contains("ALICE"), crashed.toString());
            assertFalse(crashed.body().contains("BOB"), crashed.toString());
        }
        assertFalse(get("Cookie: BOB", "Crash: 1").body().startsWith("page"), "nor the anonymous page to a cookie");
    }

    @ParameterizedTest
    @ValueSource(strings = {"public, max-age=600", "s-maxage=600"})
    void aResponseThatSaysItIsForAllIsKept(String control) throws Exception {
        fields = "Cache-Control: " + control + "\r\n";
        start(HttpCache.builder());
        assertEquals("page of ALICE", get("Cookie: ALICE").body());
        assertEquals("page of ALICE", get("Cookie: BOB").body());
    }

    /** One that says neither how long it lasts nor what it is could only cover for a server that fails: for whom, nobody knows. */
    @ParameterizedTest
    @org.junit.jupiter.params.provider.CsvSource({"'', 0", "'ETag: \"1\"', 1", "'Last-Modified: Mon, 01 Jan 2024 00:00:00 GMT', 1", "'Cache-Control: max-age=600', 1"})
    void aResponseThatSaysNothingIsNotStored(String field, int stored) throws Exception {
        fields = field.isEmpty() ? "" : field + "\r\n";
        start(HttpCache.builder());
        // (On one connection: the second request is served when the first one is over, and with it what is stored.)
        try (Socket s = RawProxyClient.open(proxy.getListenAddress())) {
            String request = "GET " + url + " HTTP/1.1\r\nHost: " + java.net.URI.create(url).getAuthority() + "\r\n";
            assertEquals("page of null", RawProxyClient.exchange(s, request + "\r\n").body());
            RawProxyClient.exchange(s, request + "Fail: 1\r\n\r\n"); // (whose answer is not stored)
        }
        assertEquals(stored, cache.stats().stores());
    }

    /** A key in a field of the server's own invention: the cache cannot know it, so it keeps nothing it is not told to. */
    @ParameterizedTest
    @ValueSource(strings = {"", "ETag: \"1\"\r\n", "Cache-Control: no-cache\r\nETag: \"1\"\r\n", "Cache-Control: max-age=0\r\n"})
    void whatNeverWasForAllIsNotGivenOutWhenTheServerFails(String fields) throws Exception {
        this.fields = fields;
        start(HttpCache.builder());
        assertEquals("page of ALICE", get("Api-Key: ALICE").body());
        assertFalse(get("Api-Key: BOB", "Crash: 1").body().contains("ALICE"));
    }

    /** A server that cannot be reached is covered for, with what was for all. */
    @Test
    void aStalePageForAllCoversForAServerThatIsGone() throws Exception {
        fields = "Cache-Control: max-age=1\r\nAge: 1\r\n";
        start(HttpCache.builder());
        assertEquals("page of null", get().body());
        assertEquals(502, get("Crash: 1").status(), "the server was reached: what it does with this request is its answer");
        closing.getFirst().close();
        RawProxyClient.Response r = get();
        assertEquals("page of null", r.body());
        assertTrue(r.header("cache-status").contains("server-unreachable"), r.toString());
        assertEquals(502, get("Cookie: BOB").status());
    }

    /** A cookie is one client's, whatever the response says of itself: a session of everybody's else. */
    @ParameterizedTest
    @ValueSource(strings = {"public, max-age=600", "s-maxage=600", "max-age=600, must-revalidate"})
    void aCookieIsNotGivenToAnother(String control) throws Exception {
        fields = "Cache-Control: " + control + "\r\nSet-Cookie: sid=ALICE\r\n";
        start(HttpCache.builder());
        assertEquals("sid=ALICE", get().header("set-cookie"));
        assertEquals(0, cache.stats().stores());
    }

    /** Nor one that comes with a 304 for what is stored. */
    @Test
    void aCookieOfANotModifiedIsNotKept() throws Exception {
        java.util.concurrent.atomic.AtomicInteger sent = new java.util.concurrent.atomic.AtomicInteger();
        TestSupport.RawServer server = TestSupport.rawServer(s -> {
            String head;
            while ((head = TestSupport.readUntil(s.getInputStream(), "\r\n\r\n")).endsWith("\r\n\r\n")) {
                String common = "Cache-Control: public, max-age=0\r\nETag: \"1\"\r\n";
                TestSupport.write(s.getOutputStream(), head.contains("If-None-Match") ? "HTTP/1.1 304 Not Modified\r\n" + common
                        + (sent.incrementAndGet() == 1 ? "Set-Cookie: sid=ALICE\r\n" : "") + "\r\n"
                        : "HTTP/1.1 200 OK\r\n" + common + "Content-Length: 4\r\n\r\npage");
            }
        });
        closing.add(server);
        start(HttpCache.builder());
        url = "http://127.0.0.1:" + server.port() + "/";
        assertEquals("page", get().body());
        assertEquals("sid=ALICE", get().header("set-cookie"), "to the client it was sent to");
        RawProxyClient.Response next = get();
        assertEquals("page", next.body());
        assertEquals(null, next.header("set-cookie"));
    }

    /** A body that ends with the connection may have been cut off. */
    @Test
    void whatEndsWithTheConnectionIsNotKept() throws Exception {
        java.util.concurrent.atomic.AtomicInteger sent = new java.util.concurrent.atomic.AtomicInteger();
        TestSupport.RawServer server = TestSupport.rawServer(s -> {
            TestSupport.readUntil(s.getInputStream(), "\r\n\r\n");
            TestSupport.write(s.getOutputStream(), "HTTP/1.1 200 OK\r\nCache-Control: public, max-age=600\r\n\r\npart "
                    + sent.incrementAndGet());
        });
        closing.add(server);
        start(HttpCache.builder());
        url = "http://127.0.0.1:" + server.port() + "/";
        assertEquals("part 1", get().body());
        assertEquals("part 2", get().body());
        assertEquals(0, cache.stats().stores());
    }

    /** The end of an HTTP/2 stream is told: its response needs no length. */
    @Test
    void anHttp2ServersResponseWithoutALengthIsKept() throws Exception {
        org.microproxy.tls.CertificateAuthority ca = org.microproxy.tls.CertificateAuthority.generate("Length CA");
        H2TestOrigin origin = new H2TestOrigin(ca.serverContext("localhost", "127.0.0.1"), stream -> {
            stream.respond(200, false, "cache-control", "public, max-age=600");
            stream.data("whole".getBytes(), true);
        });
        closing.add(origin);
        start(HttpCache.builder());
        proxy.abort();
        proxy = bootstrap(cache).withManInTheMiddle(new org.microproxy.tls.CertificateAuthorityMitmManager(ca, ca.clientContext())).start();
        closing.add(proxy::abort);
        url = "https://127.0.0.1:" + origin.port() + "/";
        assertEquals("whole", get().body());
        assertEquals(1, cache.stats().stores());
    }

    /** A server error is covered for only by what may be served stale at all (RFC 9111 section 4.2.4). */
    @ParameterizedTest
    @ValueSource(strings = {"must-revalidate", "proxy-revalidate", "s-maxage=0", "no-cache", ""})
    void staleIfErrorDoesNotOverrideRevalidation(String directive) throws Exception {
        fields = "Cache-Control: max-age=0, stale-if-error=600" + (directive.isEmpty() ? "" : ", " + directive)
                + "\r\nETag: \"1\"\r\n";
        start(HttpCache.builder());
        assertEquals("page of null", get().body());
        RawProxyClient.Response r = get("Fail: 1");
        assertEquals(directive.isEmpty() ? 200 : 500, r.status(), r.toString());
        if (directive.isEmpty()) return;
        // Nor does the client's own word for it.
        assertEquals(500, get("Fail: 1", "Cache-Control: stale-if-error=600").status());
    }

    /** One rule for each use of a stale response: what a client asks for, a server that is gone, a server's error. */
    @Test
    void theRulesForStaleResponsesAreTheSameForEveryUse() throws Exception {
        fields = "ETag: \"1\"\r\n";
        start(HttpCache.builder());
        assertEquals("page of ALICE", get("Api-Key: ALICE").body());
        assertEquals("page of BOB", get("Api-Key: BOB", "Cache-Control: max-stale").body(), "an ETag alone is no permission");

        fields = "Cache-Control: max-age=0, stale-if-error=600\r\n";
        url += "2";
        assertEquals("page of null", get().body());
        assertEquals(200, get("Fail: 1").status());
        assertEquals(500, get("Fail: 1", "Cache-Control: no-cache").status(), "the client wants the server's answer");
        proxy.abort();

        start(HttpCache.builder().serveStaleOnError(false));
        assertEquals("page of null", get().body());
        assertEquals(500, get("Fail: 1").status(), "turned off");
        assertEquals("page of null", get("Cache-Control: max-stale").body());
        assertEquals(1, cache.stats().staleServed(), "the client's own wish");
    }

    @Test
    void aPrivateCacheIsMadeOnPurpose() throws Exception {
        java.io.PrintStream none = new java.io.PrintStream(new java.io.ByteArrayOutputStream());
        fields = "Cache-Control: max-age=600\r\n";
        start(HttpCache.builder());
        HttpProxyServer flag = Launcher.start(TestBootstrap.permissive("--port", "0", "--cache-memory", "1", "--cache-single-user"), none);
        closing.add(flag::abort);
        proxy = flag;
        get("Cookie: ALICE");
        assertEquals("page of ALICE", get("Cookie: BOB").body());
        IllegalArgumentException e = org.junit.jupiter.api.Assertions.assertThrows(IllegalArgumentException.class,
                () -> Launcher.start(new String[] {"--port", "0", "--cache-single-user"}, none));
        assertEquals("--cache-single-user needs --cache-dir or --cache-memory", e.getMessage());
    }

    /** Where the proxy may have more users than one, it does not start; one user is one by login, or on loopback. */
    @Test
    void aSingleUsersCacheIsRefusedWhereOthersMayAsk() throws Exception {
        HttpCache one = HttpCache.builder().shared(false).build();
        org.microproxy.extras.BasicCredentials user = org.microproxy.extras.BasicCredentials.parse("test", List.of("alice:pw"));
        org.microproxy.extras.BasicCredentials users = org.microproxy.extras.BasicCredentials.parse("test", List.of("alice:pw", "bob:pw"));
        assertRefused("beyond loopback", bootstrap(one).withAllowLocalOnly(false));
        assertRefused("beyond loopback", TestBootstrap.bootstrap().withPort(0).withAllowLocalOnly(false).withFiltersSource(one));
        assertRefused("beyond loopback", TestBootstrap.bootstrap().withPort(0).withAllowLocalOnly(false)
                .withFiltersSource(HttpFiltersChain.of(one, one)));
        assertRefused("load balancer", bootstrap(one).withAcceptProxyProtocol(true));
        assertRefused("relay's users", bootstrap(one).withAgent(AgentOptions.builder()
                .relay(java.net.URI.create("https://relay.test")).backend("web").token(() -> "t").build())
                .withReverseProxy(ReverseProxyMode.parse("http://127.0.0.1:1")));
        assertRefused("2 users", bootstrap(one).withProxyAuthenticator(users));
        assertRefused("does not say who its users are", bootstrap(one).withProxyAuthenticator((name, password) -> true));
        for (HttpProxyServerBootstrap b : List.of(bootstrap(one), bootstrap(one).withAllowLocalOnly(false).withProxyAuthenticator(user),
                bootstrap(HttpCache.builder().build()).withAllowLocalOnly(false).withProxyAuthenticator(users))) {
            b.start().abort();
        }
    }

    private static HttpProxyServerBootstrap bootstrap(HttpCache cache) {
        return TestBootstrap.bootstrap().withPort(0).withHttpCache(cache);
    }

    private static void assertRefused(String why, HttpProxyServerBootstrap b) {
        IllegalStateException e = org.junit.jupiter.api.Assertions.assertThrows(IllegalStateException.class, () -> b.start().abort());
        assertTrue(e.getMessage().contains(why), e.getMessage());
    }

    /** Within a filter source of somebody's own the start check does not see it: it keeps nothing then. */
    @Test
    void aSingleUsersCacheThatIsWrappedKeepsNothingForOthers() throws Exception {
        fields = "Cache-Control: max-age=600\r\n";
        start(HttpCache.builder());
        proxy.abort();
        HttpCache one = HttpCache.builder().shared(false).build();
        org.microproxy.extras.BasicCredentials users = org.microproxy.extras.BasicCredentials.parse("test", List.of("alice:pw", "bob:pw"));
        proxy = TestBootstrap.bootstrap().withPort(0).withProxyAuthenticator(users)
                .withFiltersSource((request, flow) -> one.filterRequest(request, flow)).start();
        closing.add(proxy::abort);
        String login = "Proxy-Authorization: Basic " + java.util.Base64.getEncoder().encodeToString("alice:pw".getBytes());
        assertEquals("page of ALICE", get("Cookie: ALICE", login).body());
        assertEquals("page of BOB", get("Cookie: BOB", login).body());
        assertEquals(0, one.stats().stores());
        proxy = TestBootstrap.bootstrap().withPort(0).withFiltersSource((request, flow) -> one.filterRequest(request, flow)).start();
        closing.add(proxy::abort);
        get("Cookie: ALICE");
        assertEquals(1, one.stats().stores(), "on loopback, without a login");
    }

    /** One directory, first a single user's, then a shared cache's. */
    @Test
    void aSharedCacheDoesNotSeeASingleUsersPages() throws Exception {
        fields = "Cache-Control: max-age=600\r\n";
        org.microproxy.cache.MemoryCacheStore store = new org.microproxy.cache.MemoryCacheStore(1 << 20);
        start(HttpCache.builder().store(store).shared(false));
        get("Cookie: ALICE");
        assertEquals("page of ALICE", get().body());
        proxy.abort();
        proxy = bootstrap(HttpCache.builder().store(store).build()).start();
        closing.add(proxy::abort);
        assertEquals("page of null", get().body());
    }

    @Test
    void aPrivateCacheKeepsCookiesPages() throws Exception {
        start(HttpCache.builder().shared(false));
        fields = "Cache-Control: max-age=600\r\n";
        get("Cookie: ALICE");
        assertEquals("page of ALICE", get("Cookie: ALICE").body());
        assertEquals(1, cache.stats().hits());
    }
}

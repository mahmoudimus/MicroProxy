package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.microproxy.cache.DiskCacheStore;
import org.microproxy.cache.HttpCache;
import org.microproxy.extras.BasicCredentials;

/**
 * A client gets nothing out of the cache of a server that it may not reach: by its credential's
 * binding, or by the destination policy, which may have been another one when the response was stored.
 */
@Timeout(value = 60, unit = TimeUnit.SECONDS)
class CacheDestinationTest {

    private final List<AutoCloseable> closing = new ArrayList<>();
    private String control = "public, max-age=600";
    private HttpProxyServer proxy;
    private String url;
    private int port;

    @BeforeEach
    void startServer() {
        HttpServer bank = TestSupport.origin(exchange -> {
            exchange.getResponseHeaders().set("Cache-Control", control);
            if (control.equals("max-age=1")) exchange.getResponseHeaders().set("Age", "1");
            TestSupport.fixed(200, "the bank's page").handle(exchange);
        });
        closing.add(() -> bank.stop(0));
        port = bank.getAddress().getPort();
        url = "http://bank.test:" + port + "/page";
    }

    @AfterEach
    void tearDown() throws Exception {
        if (proxy != null) proxy.abort();
        for (AutoCloseable c : closing) c.close();
    }

    private static HttpProxyServerBootstrap bootstrap(HttpCache cache) {
        return TestBootstrap.bootstrap().withPort(0).withMetrics(true).withHttpCache(cache)
                .withServerResolver((host, p) -> new InetSocketAddress(TestSupport.LOOPBACK, p));
    }

    private static String basic(String user) {
        return "Basic " + Base64.getEncoder().encodeToString((user + ":pw").getBytes(StandardCharsets.UTF_8));
    }

    private RawProxyClient.Response get(String user, String... lines) throws IOException {
        StringBuilder b = new StringBuilder("GET ").append(url).append(" HTTP/1.1\r\nHost: bank.test:").append(port).append("\r\n");
        if (user != null) b.append("Proxy-Authorization: ").append(basic(user)).append("\r\n");
        for (String line : lines) b.append(line).append("\r\n");
        try (Socket s = RawProxyClient.open(proxy.getListenAddress())) {
            return RawProxyClient.exchange(s, b.append("\r\n").toString());
        }
    }

    private static void assertNothingOfIt(int status, RawProxyClient.Response r) {
        assertEquals(status, r.status(), r.toString());
        assertFalse(r.body().contains("bank"), r.toString());
    }

    @ParameterizedTest
    @ValueSource(strings = {"upstream=other.test", "upstream=*.other.test", "ports=1", "upstream=other.test,::1/128", "upstream=::1/128"})
    void aBoundCredentialGetsNoPageOfAServerItMayNotReach(String binding) throws Exception {
        proxy = bootstrap(HttpCache.builder().build()).withHttp2Cleartext(true)
                .withProxyAuthenticator(BasicCredentials.parse("test", List.of("alice:pw", "bob:pw " + binding))).start();
        // (An address is looked up, and its refusal is that of a name that does not resolve.)
        int refused = binding.contains("::1") ? 502 : 403;
        assertNothingOfIt(refused, get("bob"));
        assertEquals(200, get("alice").status());
        assertTrue(get("alice").header("cache-status").contains("hit"));
        long before = denied();
        assertNothingOfIt(refused, get("bob"));
        assertEquals(before + 1, denied(), "counted once");
        assertFalse(get("bob", "Cache-Control: only-if-cached").body().contains("bank"));
        try (H2TestClient c = H2TestClient.cleartext(proxy.getListenAddress(), "bank.test:" + port).handshake()) {
            c.get(1, "/page", "proxy-authorization", basic("bob"));
            H2TestClient.Response r = c.response(1);
            assertEquals(refused, r.status());
            assertFalse(r.text().contains("bank"), r.text());
        }
    }

    private long denied() {
        return MetricsAssertions.value(proxy.getStats(), "destination.denied.credential_upstream");
    }

    @Test
    void aBoundCredentialGetsNoPageOffline() throws Exception {
        HttpCache cache = HttpCache.builder().build();
        proxy = bootstrap(cache).start();
        assertEquals(200, get(null).status());
        proxy.abort();
        HttpCache offline = HttpCache.builder().store(cache.store()).offline(true).build();
        proxy = bootstrap(offline).withProxyAuthenticator(BasicCredentials.parse("test",
                List.of("alice:pw", "bob:pw upstream=other.test", "carol:pw upstream=127.0.0.0/8"))).start();
        assertEquals("the bank's page", get("alice").body());
        assertNothingOfIt(504, get("bob"));
        assertNothingOfIt(504, get("carol"));
    }

    /** What a credential may reach by address goes to the server, which its address is judged of. */
    @Test
    void aCredentialBoundToAddressesGoesPastTheCache() throws Exception {
        proxy = bootstrap(HttpCache.builder().build()).withProxyAuthenticator(BasicCredentials.parse("test",
                List.of("alice:pw", "carol:pw upstream=127.0.0.0/8", "dave:pw upstream=bank.test ports=" + port))).start();
        get("alice");
        assertTrue(get("dave").header("cache-status").contains("hit"), "bound by name, and may reach it");
        RawProxyClient.Response r = get("carol");
        assertEquals("the bank's page", r.body());
        assertTrue(r.header("cache-status").contains("fwd=bypass"), r.toString());
    }

    /** The entries of a directory are older than the policy. */
    @Test
    void aPolicySetLaterHoldsForWhatWasStoredBefore(@TempDir Path dir) throws Exception {
        control = "max-age=1"; // (stale at once, and served if the server is unreachable)
        proxy = bootstrap(HttpCache.builder().store(new DiskCacheStore(dir, 1 << 20)).build()).start();
        assertEquals(200, get(null).status());
        url = "http://bank.test:" + port + "/fresh";
        control = "public, max-age=600";
        assertEquals(200, get(null).status());
        proxy.abort();

        proxy = bootstrap(HttpCache.builder().store(new DiskCacheStore(dir, 1 << 20)).build())
                .withDestinationPolicy(TestBootstrap.policy().toBuilder().denyHost("bank.test").build()).start();
        assertNothingOfIt(403, get(null));
        url = "http://bank.test:" + port + "/page";
        assertNothingOfIt(403, get(null));
        proxy.abort();
        // A block: known when the name is looked up, and no reason to serve the old page for a server that is gone.
        proxy = bootstrap(HttpCache.builder().store(new DiskCacheStore(dir, 1 << 20)).build())
                .withDestinationPolicy(TestBootstrap.policy().toBuilder().deny("127.0.0.0/8").build()).start();
        assertNothingOfIt(502, get(null));
    }

    /** A request that fails before the filters see it: its body is too large for a filter that wants it whole. */
    @Test
    void aBodyThatIsTooLargeIsAnsweredAsSuch() throws Exception {
        proxy = bootstrap(HttpCache.builder().build()).withFiltersSource((request, flow) -> new HttpFilters() {
            @Override
            public int requestBufferSizeInBytes(org.microproxy.http.HttpRequest r) {
                return 10;
            }
        }).start();
        try (Socket s = RawProxyClient.open(proxy.getListenAddress())) {
            assertEquals(413, RawProxyClient.exchange(s, "POST " + url + " HTTP/1.1\r\nHost: bank.test:" + port
                    + "\r\nContent-Length: 100\r\n\r\n" + "x".repeat(100)).status());
        }
    }

    /** Routes by a field refuse a cache at start. One that the check does not see is passed by. */
    @Test
    void aWrappedCacheIsPassedByWithRoutesByHeader() throws Exception {
        HttpServer other = TestSupport.origin(TestSupport.fixed(200, "the other's page"));
        closing.add(() -> other.stop(0));
        HttpCache cache = HttpCache.builder().build();
        proxy = MicroProxy.bootstrap().withPort(0).withFiltersSource((request, flow) -> cache.filterRequest(request, flow))
                .withReverseRoutes(ReverseRoutes.of(
                        ReverseRoutes.route().header("Tenant", "b").to(UpstreamCluster.parse(
                                "b=http://127.0.0.1:" + other.getAddress().getPort())),
                        ReverseRoutes.route().to(UpstreamCluster.parse("a=http://127.0.0.1:" + port)))).start();
        for (int i = 0; i < 2; i++) {
            try (Socket s = RawProxyClient.open(proxy.getListenAddress())) {
                String request = "GET /page HTTP/1.1\r\nHost: shop.test\r\n";
                assertEquals("the bank's page", RawProxyClient.exchange(s, request + "\r\n").body());
                assertEquals("the other's page", RawProxyClient.exchange(s, request + "Tenant: b\r\n\r\n").body());
            }
        }
        assertEquals(0, cache.stats().stores());
    }

    /** A scheme that a trusted hop tells is not in the URL: of two routes by it, neither gets the other's pages. */
    @Test
    void aWrappedCacheIsPassedByWithRoutesByScheme() throws Exception {
        HttpServer other = TestSupport.origin(exchange -> {
            exchange.getResponseHeaders().set("Cache-Control", "public, max-age=600");
            TestSupport.fixed(200, "the other's page").handle(exchange);
        });
        closing.add(() -> other.stop(0));
        HttpCache cache = HttpCache.builder().harmlessFields("X-Forwarded-Proto").build();
        proxy = MicroProxy.bootstrap().withPort(0).withFiltersSource((request, flow) -> cache.filterRequest(request, flow))
                .withTrustedProxies("127.0.0.0/8", "::1/128").withReverseRoutes(ReverseRoutes.of(
                        ReverseRoutes.route().scheme("https").to(UpstreamCluster.parse(
                                "b=http://127.0.0.1:" + other.getAddress().getPort())),
                        ReverseRoutes.route().to(UpstreamCluster.parse("a=http://127.0.0.1:" + port)))).start();
        for (int i = 0; i < 2; i++) {
            try (Socket s = RawProxyClient.open(proxy.getListenAddress())) {
                String request = "GET /page HTTP/1.1\r\nHost: shop.test\r\nX-Forwarded-Proto: ";
                assertEquals("the bank's page", RawProxyClient.exchange(s, request + "http\r\n\r\n").body());
                assertEquals("the other's page", RawProxyClient.exchange(s, request + "https\r\n\r\n").body());
            }
        }
        assertEquals(0, cache.stats().stores());
    }

    /** By host, a filter may pick the cluster: it is the key's then. */
    @Test
    void aClusterThatAFilterPicksByHostHasItsOwnEntries() throws Exception {
        HttpServer other = TestSupport.origin(exchange -> {
            exchange.getResponseHeaders().set("Cache-Control", "public, max-age=600");
            TestSupport.fixed(200, "the other's page").handle(exchange);
        });
        closing.add(() -> other.stop(0));
        HttpCache cache = HttpCache.builder().build();
        proxy = MicroProxy.bootstrap().withPort(0).withFiltersSource((original, flow) -> new HttpFilters() {
            @Override
            public org.microproxy.http.HttpResponse clientToProxyRequest(org.microproxy.http.HttpObject o) {
                if (o instanceof org.microproxy.http.HttpRequest r && r.headers().contains("Tenant")) {
                    r.headers().set("Host", "b.test");
                }
                return null;
            }
        }).withHttpCache(cache).withReverseRoutes(ReverseRoutes.of(
                ReverseRoutes.route().host("b.test").to(UpstreamCluster.parse(
                        "b=http://127.0.0.1:" + other.getAddress().getPort())),
                ReverseRoutes.route().to(UpstreamCluster.parse("a=http://127.0.0.1:" + port)))).start();
        for (int i = 0; i < 2; i++) {
            try (Socket s = RawProxyClient.open(proxy.getListenAddress())) {
                String request = "GET /page HTTP/1.1\r\nHost: shop.test\r\n";
                assertEquals("the bank's page", RawProxyClient.exchange(s, request + "\r\n").body());
                assertEquals("the other's page", RawProxyClient.exchange(s, request + "Tenant: b\r\n\r\n").body());
            }
        }
        assertEquals(2, cache.stats().stores());
        assertEquals(2, cache.stats().hits());
    }

    /** A request that names no server goes nowhere: what may be stored under its URL does not answer it. */
    @Test
    void aRequestForNoServerIsNotAnswered() throws Exception {
        org.microproxy.cache.MemoryCacheStore store = new org.microproxy.cache.MemoryCacheStore(1 << 20);
        org.microproxy.http.HttpHeaders fields = new org.microproxy.http.HttpHeaders();
        fields.set("Cache-Control", "public, max-age=600");
        long now = System.currentTimeMillis();
        store.put(new org.microproxy.cache.CachedResponse("http:///page", java.util.Map.of(), 200, "OK", fields,
                "the bank's page".getBytes(), now, now));
        proxy = bootstrap(HttpCache.builder().store(store).build()).withFiltersSource((request, flow) -> new HttpFilters() {
            @Override
            public org.microproxy.http.HttpResponse clientToProxyRequest(org.microproxy.http.HttpObject o) {
                if (o instanceof org.microproxy.http.HttpRequest r) r.setUri("http:///page");
                return null;
            }
        }).start();
        assertNothingOfIt(502, get(null));
    }

    /** A reverse proxy's own server is internal, and is not judged: neither as the client names it, nor as a filter edits it. */
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void aReverseProxysCacheStillAnswers(boolean rewritten) throws Exception {
        HttpProxyServerBootstrap b = MicroProxy.bootstrap().withPort(0)
                .withReverseProxy(ReverseProxyMode.parse("http://127.0.0.1:" + port));
        if (rewritten) {
            b.withFiltersSource((request, flow) -> new HttpFilters() {
                @Override
                public org.microproxy.http.HttpResponse clientToProxyRequest(org.microproxy.http.HttpObject o) {
                    if (o instanceof org.microproxy.http.HttpRequest r) {
                        r.setUri("http://" + r.headers().get("Host") + "/edited");
                    }
                    return null;
                }
            });
        }
        proxy = b.withHttpCache(HttpCache.builder().build()).start();
        String request = "GET /page HTTP/1.1\r\nHost: shop.test\r\n\r\n";
        try (Socket s = RawProxyClient.open(proxy.getListenAddress())) {
            assertEquals(200, RawProxyClient.exchange(s, request).status());
            assertTrue(RawProxyClient.exchange(s, request).header("cache-status").contains("hit"));
        }
    }
}

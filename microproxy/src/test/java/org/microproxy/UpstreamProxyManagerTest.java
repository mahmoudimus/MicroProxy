package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.microproxy.TestSupport.client;
import static org.microproxy.TestSupport.echo;
import static org.microproxy.TestSupport.get;
import static org.microproxy.TestSupport.url;

import com.sun.net.httpserver.HttpServer;
import java.util.ArrayDeque;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.microproxy.http.DefaultHttpRequest;
import org.microproxy.http.HttpMethod;
import org.microproxy.http.HttpVersion;

class UpstreamProxyManagerTest {

    @Test
    void noProxyRules() {
        NoProxyRules rules = NoProxyRules.parse("localhost, .corp.example, *.internal, 10.0.0.0/8, ::1, fd00::/8, api.test:8443");
        assertTrue(rules.matches("localhost", 80));
        assertTrue(rules.matches("corp.example", 80));
        assertTrue(rules.matches("a.b.corp.example", 443));
        assertFalse(rules.matches("notcorp.example", 80));
        assertTrue(rules.matches("svc.internal", 80));
        assertTrue(rules.matches("10.20.30.40", 80));
        assertFalse(rules.matches("11.0.0.1", 80));
        assertTrue(rules.matches("[::1]", 80));
        assertTrue(rules.matches("fd12:3456::1", 80));
        assertTrue(rules.matches("api.test", 8443));
        assertFalse(rules.matches("api.test", 443));
        assertTrue(NoProxyRules.parse("*").matches("anything", 1));
        assertFalse(NoProxyRules.parse("").matches("anything", 1));
    }

    @Test
    void proxyUrls() {
        ChainedProxy p = UpstreamProxyManager.proxy("http://us%40er:p%3Ass@proxy.corp:3128");
        assertEquals("proxy.corp", p.getChainedProxyAddress().getHostString());
        assertEquals(3128, p.getChainedProxyAddress().getPort());
        assertEquals("us@er", p.getUsername());
        assertEquals("p:ss", p.getPassword());
        assertEquals(ChainedProxyType.HTTP, p.getChainedProxyType());
        assertFalse(p.requiresEncryption());
        assertFalse(p.toString().contains("p%3Ass"), "credentials must not leak into toString");

        ChainedProxy tls = UpstreamProxyManager.proxy("https://secure.proxy");
        assertTrue(tls.requiresEncryption());
        assertEquals(443, tls.getChainedProxyAddress().getPort());
        assertEquals(ChainedProxyType.SOCKS5, UpstreamProxyManager.proxy("socks5h://s:1081").getChainedProxyType());
        assertEquals(ChainedProxyType.SOCKS4, UpstreamProxyManager.proxy("socks4a://s").getChainedProxyType());
        assertEquals(1080, UpstreamProxyManager.proxy("socks5://s").getChainedProxyAddress().getPort());
        assertEquals(80, UpstreamProxyManager.proxy("plainhost").getChainedProxyAddress().getPort());
        assertThrows(IllegalArgumentException.class, () -> UpstreamProxyManager.proxy("ftp://x"));
        assertFalse(p.http2());
        assertFalse(tls.http2());
    }

    /** What it is, not how it is written: a path, which nothing uses, neither. */
    @ParameterizedTest
    @CsvSource({"http://a.test, HTTP://A.test:80/, http://a.test", "u:p@a.test, http://%75:p@A.test:80/x?y=z, http://***@a.test",
        "h2://a.test, h2://a.test:443, h2://a.test", "socks5://[::1], socks5://[::1]:1080, socks5://[::1]",
        "https://a.test:80, https://a.test:80/, https://a.test:80",
        // (A zone is an interface's name, which has its case.)
        "http://[FE80::A%ETH0], http://[fe80::a%ETH0]:80, http://[fe80::a%ETH0]"})
    void aProxyIsOneHoweverItIsWritten(String one, String other, String shown) {
        ChainedProxy proxy = UpstreamProxyManager.proxy(one);
        assertEquals(proxy, UpstreamProxyManager.proxy(other));
        assertEquals(proxy.hashCode(), UpstreamProxyManager.proxy(other).hashCode());
        assertEquals(shown, proxy.toString());
        assertEquals(shown, UpstreamProxyManager.proxy(other).toString());
        for (String another : List.of("http://a.test:81", "https://a.test", "http://b.test", "http://u:q@a.test", "h2c://a.test", "http://[fe80::a%eth0]",
                "http://v:p@a.test")) {
            assertFalse(proxy.equals(UpstreamProxyManager.proxy(another)), another);
        }
    }

    @Test
    void http2ProxyUrls() {
        ChainedProxy h2 = UpstreamProxyManager.proxy("h2://user:pw@proxy.corp");
        assertEquals(ChainedProxyType.HTTP, h2.getChainedProxyType());
        assertTrue(h2.http2());
        assertTrue(h2.requiresEncryption());
        assertEquals(443, h2.getChainedProxyAddress().getPort());
        assertEquals("user", h2.getUsername());
        assertEquals("pw", h2.getPassword());
        // One TLS context for every URL proxy: their HTTP/2 connections are shared by it.
        assertSame(h2.getSslContext(), UpstreamProxyManager.proxy("h2://other.proxy:8443").getSslContext());
        assertSame(h2.getSslContext(), UpstreamProxyManager.proxy("https://other.proxy").getSslContext());

        ChainedProxy h2c = UpstreamProxyManager.proxy("h2c://proxy.corp:3128");
        assertTrue(h2c.http2());
        assertFalse(h2c.requiresEncryption());
        assertNull(h2c.getSslContext());
        assertEquals(3128, h2c.getChainedProxyAddress().getPort());
        assertEquals(80, UpstreamProxyManager.proxy("H2C://proxy.corp").getChainedProxyAddress().getPort());
        assertEquals("h2c://proxy.corp:3128", h2c.toString());

        assertTrue(new UpstreamProxyManager("h2c://p:1", null, null).usesHttp2());
        assertTrue(new UpstreamProxyManager("http://p:1", "h2://p:2", null).usesHttp2());
        assertFalse(new UpstreamProxyManager("http://p:1", "https://p:2", null).usesHttp2());
        // The same URL for both kinds of request is one proxy.
        UpstreamProxyManager same = new UpstreamProxyManager("h2://p:1", "h2://p:1", null);
        assertSame(route(same, HttpMethod.GET, "http://x/").get(0), route(same, HttpMethod.CONNECT, "x:443").get(0));
    }

    private static List<ChainedProxy> route(ChainedProxyManager m, HttpMethod method, String uri) {
        ArrayDeque<ChainedProxy> q = new ArrayDeque<>();
        m.lookupChainedProxies(new DefaultHttpRequest(HttpVersion.HTTP_1_1, method, uri), q, new ClientDetails());
        return List.copyOf(q);
    }

    @Test
    void upstreamCredentialsKeepHttpAndHttpsRoutesDistinct() {
        UpstreamProxyManager manager = new UpstreamProxyManager(
                "h2://alice:same-password@proxy.corp", "h2://bob:same-password@proxy.corp", null);
        assertEquals("alice", route(manager, HttpMethod.GET, "http://x/").getFirst().getUsername());
        assertEquals("bob", route(manager, HttpMethod.CONNECT, "x:443").getFirst().getUsername(),
                "redacted URLs must not merge accounts and reuse the first account's HTTP/2 connection");
    }

    @Test
    void upstreamCredentialEqualityHandlesFullUtf8Values() {
        ChainedProxy expected = UpstreamProxyManager.proxy("h2://us%C3%A9r:p%C3%A4ss@proxy.corp");
        assertEquals(expected, UpstreamProxyManager.proxy("h2://us%C3%A9r:p%C3%A4ss@proxy.corp"));
        assertFalse(expected.equals(UpstreamProxyManager.proxy("h2://us%C3%A9r:p%C3%A4st@proxy.corp")));
        assertFalse(expected.equals(UpstreamProxyManager.proxy("h2://us%C3%A9r:p%C3%A4ss-extra@proxy.corp")));
        assertFalse(expected.equals(UpstreamProxyManager.proxy("h2://other:p%C3%A4ss@proxy.corp")));
        assertEquals(UpstreamProxyManager.proxy("h2://proxy.corp"), UpstreamProxyManager.proxy("h2://proxy.corp"));
        assertFalse(UpstreamProxyManager.proxy("h2://proxy.corp").equals(UpstreamProxyManager.proxy("h2://:@proxy.corp")));
    }

    @Test
    void environmentFollowsCurl() {
        assertNull(UpstreamProxyManager.fromEnvironment(Map.of()));
        // Upper-case HTTP_PROXY is ignored, as in curl.
        assertNull(UpstreamProxyManager.fromEnvironment(Map.of("HTTP_PROXY", "http://evil:1")));
        UpstreamProxyManager m = UpstreamProxyManager.fromEnvironment(Map.of(
                "http_proxy", "http://plain:8080", "HTTPS_PROXY", "http://secure:8443", "NO_PROXY", "skip.me"));
        assertEquals(8080, route(m, HttpMethod.GET, "http://a.example/").get(0).getChainedProxyAddress().getPort());
        assertEquals(8443, route(m, HttpMethod.CONNECT, "a.example:443").get(0).getChainedProxyAddress().getPort());
        assertEquals(8443, route(m, HttpMethod.GET, "https://a.example/").get(0).getChainedProxyAddress().getPort());
        assertSame(ChainedProxyAdapter.FALLBACK_TO_DIRECT_CONNECTION, route(m, HttpMethod.GET, "http://www.skip.me/x").get(0));
        assertSame(ChainedProxyAdapter.FALLBACK_TO_DIRECT_CONNECTION, route(m, HttpMethod.CONNECT, "skip.me:443").get(0));

        UpstreamProxyManager all = UpstreamProxyManager.fromEnvironment(Map.of("ALL_PROXY", "socks5://s:1080"));
        assertEquals(ChainedProxyType.SOCKS5, route(all, HttpMethod.CONNECT, "x:443").get(0).getChainedProxyType());
    }

    @Test
    void fallbackToDirectIsOptional() {
        UpstreamProxyManager m = new UpstreamProxyManager("http://p:1", null, null);
        assertEquals(1, route(m, HttpMethod.GET, "http://x/").size());
        assertEquals(2, route(m.withFallbackToDirect(true), HttpMethod.GET, "http://x/").size());
    }

    @Test
    void routesThroughUpstreamExceptNoProxyHosts() {
        HttpServer origin = TestSupport.origin(echo());
        List<String> upstreamSaw = new CopyOnWriteArrayList<>();
        HttpProxyServer upstream = TestBootstrap.bootstrap().withPort(0)
                .withProxyAuthenticator((u, p) -> u.equals("me") && p.equals("pw"))
                .withFiltersSource(new HttpFiltersSourceAdapter() {
                    @Override
                    public HttpFilters filterRequest(org.microproxy.http.HttpRequest req, FlowContext ctx) {
                        upstreamSaw.add(req.uri());
                        return null;
                    }
                }).start();
        int upstreamPort = upstream.getListenAddress().getPort();
        HttpProxyServer proxy = TestBootstrap.bootstrap().withPort(0)
                .withChainProxyManager(new UpstreamProxyManager("http://me:pw@127.0.0.1:" + upstreamPort, null,
                        NoProxyRules.parse("localhost")))
                .start();
        try {
            assertEquals(200, get(client(proxy), url(origin, "/via-upstream")).statusCode());
            assertEquals(List.of(url(origin, "/via-upstream")), upstreamSaw);
            assertEquals(200, get(client(proxy), TestSupport.localhostUrl(origin, "/direct")).statusCode());
            assertEquals(1, upstreamSaw.size(), "localhost is in no_proxy");
        } finally {
            proxy.abort();
            upstream.abort();
            origin.stop(0);
        }
    }
}

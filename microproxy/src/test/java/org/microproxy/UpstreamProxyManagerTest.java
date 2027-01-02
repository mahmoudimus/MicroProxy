package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.microproxy.TestSupport.client;
import static org.microproxy.TestSupport.echo;
import static org.microproxy.TestSupport.get;
import static org.microproxy.TestSupport.url;

import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.net.Socket;
import java.util.ArrayDeque;
import java.util.List;
import java.util.Map;
import java.util.Properties;
import java.util.concurrent.CopyOnWriteArrayList;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.microproxy.http.DefaultHttpRequest;
import org.microproxy.http.HttpMethod;
import org.microproxy.http.HttpVersion;
import org.microproxy.impl.BootstrapView;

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

    /** Two names of one scheme are one proxy: a list may not have both, and each is shown as it was written. */
    @ParameterizedTest
    @CsvSource({"socks4a://a.test, socks4://a.test:1080", "socks5h://a.test, socks5://a.test", "socks5h://u:p@a.test, socks://u:p@a.test",
        "socks5://a.test, socks://a.test"})
    void twoNamesOfASchemeAreOneProxy(String one, String other) {
        assertEquals(UpstreamProxyManager.proxy(one), UpstreamProxyManager.proxy(other));
        assertEquals(UpstreamProxyManager.proxy(one).hashCode(), UpstreamProxyManager.proxy(other).hashCode());
        assertEquals(one.replace("u:p", "***"), UpstreamProxyManager.proxy(one).toString());
        assertThrows(IllegalArgumentException.class, () -> UpstreamProxyManager.of(List.of(one, other), List.of(), null));
        assertFalse(UpstreamProxyManager.proxy("socks4://a.test").equals(UpstreamProxyManager.proxy("socks5://a.test")));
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

    private static final String THREE = "http://a:1, socks5://us,er:p,w@b:2,h2c://c:3";

    private static List<String> names(ChainedProxyManager m, HttpMethod method, String uri) {
        return route(m, method, uri).stream().map(p -> p == ChainedProxyAdapter.FALLBACK_TO_DIRECT_CONNECTION ? "direct" : p.toString())
                .toList();
    }

    private static ChainedProxyManager flags(String... args) throws IOException {
        return BootstrapView.of(Launcher.parse(args, new java.io.PrintStream(java.io.OutputStream.nullOutputStream())).bootstrap())
                .chainProxyManager();
    }

    private static ChainedProxyManager properties(String... keysAndValues) {
        Properties p = new Properties();
        for (int i = 0; i < keysAndValues.length; i += 2) p.setProperty(keysAndValues[i], keysAndValues[i + 1]);
        return BootstrapView.of(BootstrapView.fromProperties(p)).chainProxyManager();
    }

    /** As they are written: with commas, which a password may have too. (Of an option given twice, the last counts.) */
    @Test
    void severalProxiesAreTriedInTheirOrder() throws Exception {
        List<String> three = List.of("http://a:1", "socks5://***@b:2", "h2c://c:3");
        for (ChainedProxyManager m : List.of(flags("--upstream-proxy", THREE),
                flags("--upstream-proxy", "http://z:1,http://y:2", "--upstream-proxy", THREE),
                properties("upstream_proxy", THREE),
                UpstreamProxyManager.of(List.of("http://a:1", "socks5://us,er:p,w@b:2", "h2c://c:3"), List.of(), null))) {
            assertEquals(three, names(m, HttpMethod.GET, "http://x/"));
            assertEquals(three, names(m, HttpMethod.CONNECT, "x:443"), "and for HTTPS, without proxies of its own");
            assertEquals("p,w", route(m, HttpMethod.GET, "http://x/").get(1).getPassword());
            assertTrue(((UpstreamProxyManager) m).usesHttp2(), "one of them");
        }
    }

    @Test
    void httpsMayHaveAListOfItsOwn() throws Exception {
        for (ChainedProxyManager m : List.of(
                flags("--upstream-proxy", "h2c://a:1,http://b:2", "--upstream-https-proxy", "http://c:3,h2c://a:1"),
                properties("upstream_proxy", "h2c://a:1,http://b:2", "upstream_https_proxy", "http://c:3,h2c://a:1"))) {
            assertEquals(List.of("h2c://a:1", "http://b:2"), names(m, HttpMethod.GET, "http://x/"));
            assertEquals(List.of("http://c:3", "h2c://a:1"), names(m, HttpMethod.CONNECT, "x:443"));
            assertSame(route(m, HttpMethod.GET, "http://x/").getFirst(), route(m, HttpMethod.CONNECT, "x:443").getLast(),
                    "one proxy, whose connections both share");
            assertEquals("UpstreamProxyManager[http=[h2c://a:1, http://b:2], https=[http://c:3, h2c://a:1], fallbackToDirect=false]",
                    m.toString());
        }
        for (String[] lists : new String[][] {{"http://a:1,h2c://b:2", "http://c:3"}, {"http://c:3", "http://a:1,h2c://b:2"}}) {
            assertTrue(((UpstreamProxyManager) flags("--upstream-proxy", lists[0], "--upstream-https-proxy", lists[1])).usesHttp2());
        }
        ChainedProxyManager only = flags("--upstream-https-proxy", "http://c:3,http://d:4");
        assertEquals(List.of("direct"), names(only, HttpMethod.GET, "http://x/"));
        assertEquals(List.of("http://c:3", "http://d:4"), names(only, HttpMethod.CONNECT, "x:443"));
    }

    /** Going direct is the last resort, and none unless it is asked for. */
    @Test
    void theDirectFallbackComesAfterAllProxies() {
        assertEquals(List.of("http://a:1", "http://b:2", "direct"), names(properties("upstream_proxy", "http://a:1,http://b:2",
                "upstream_fallback_to_direct", "true", "no_proxy", "skip.me"), HttpMethod.GET, "http://x/"));
        assertEquals(List.of("direct"), names(properties("upstream_proxy", "http://a:1,http://b:2", "no_proxy", "skip.me"),
                HttpMethod.GET, "http://skip.me/"));
    }

    @Test
    void oneProxyIsWhatItWas() throws Exception {
        for (String url : List.of("http://a:1", "a:1", " http://a:1 ", "http://us,er:p,w@a:1", "http://a:1/x,y")) {
            assertEquals(List.of(UpstreamProxyManager.proxy(url)), route(flags("--upstream-proxy", url), HttpMethod.GET, "http://x/"), url);
            assertEquals(List.of(UpstreamProxyManager.proxy(url)), route(properties("upstream_proxy", url), HttpMethod.GET, "http://x/"), url);
        }
        // (An empty one is none.)
        assertEquals(List.of("direct"), names(flags("--upstream-proxy", ""), HttpMethod.GET, "http://x/"));
        assertEquals(List.of("direct"), names(properties("upstream_proxy", " "), HttpMethod.GET, "http://x/"));
    }

    @Test
    void aProxyListedTwiceIsRefused() throws Exception {
        for (Executable twice : List.<Executable>of(
                () -> flags("--upstream-proxy", "http://u:s3cret@a:1,http://b:1,http://u:s3cret@a:1"),
                () -> properties("upstream_https_proxy", "http://u:s3cret@a:1,http://u:s3cret@a:1"),
                // (Also if it is written in another way.)
                () -> flags("--upstream-proxy", "u:s3cret@a:1,HTTP://%75:s3cret@A:1/"))) {
            assertEquals("a proxy is listed twice, with the same login", assertThrows(IllegalArgumentException.class, twice).getMessage());
        }
        // (With another login it is another.)
        assertEquals(2, route(flags("--upstream-proxy", "http://u:1@a:1,http://u:2@a:1"), HttpMethod.GET, "http://x/").size());
    }

    /** A reload with an equal one keeps what goes through the proxies; another order is another way to go. */
    @Test
    void theOrderAndTheLoginsTellTwoListsApart() {
        UpstreamProxyManager two = UpstreamProxyManager.of(List.of("http://u:1@a:1", "http://b:2"), List.of(), null);
        UpstreamProxyManager same = UpstreamProxyManager.of(List.of("http://u:1@a:1", "http://b:2"), List.of(), null);
        assertEquals(two, same);
        assertEquals(two.hashCode(), same.hashCode());
        for (List<String> other : List.of(List.of("http://b:2", "http://u:1@a:1"), List.of("http://u:2@a:1", "http://b:2"),
                List.of("http://u:1@a:1"))) {
            assertNotEquals(two, UpstreamProxyManager.of(other, List.of(), null));
            assertNotEquals(two, UpstreamProxyManager.of(List.of("http://u:1@a:1", "http://b:2"), other, null));
        }
        assertEquals(UpstreamProxyManager.of(List.of("http://a:1"), List.of("http://b:2"), null),
                UpstreamProxyManager.of(List.of("http://a:1"), List.of("http://b:2"), null));
    }

    /** The next one is asked only once the first fails, and nothing goes past them when all do. */
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void theNextProxyServesWhenOneFails(boolean connect) throws Exception {
        HttpServer origin = TestSupport.origin(echo());
        List<String> saw = new CopyOnWriteArrayList<>();
        HttpProxyServer second = TestBootstrap.bootstrap().withPort(0).withFiltersSource(new HttpFiltersSourceAdapter() {
            @Override
            public HttpFilters filterRequest(org.microproxy.http.HttpRequest req, FlowContext ctx) {
                saw.add(req.uri());
                return null;
            }
        }).start();
        try (Socket dead = TestSupport.refusingPort()) {
            ChainedProxyManager both = properties("upstream_proxy", "http://127.0.0.1:" + dead.getLocalPort() + ",http://127.0.0.1:"
                    + second.getListenAddress().getPort());
            HttpProxyServer proxy = TestBootstrap.bootstrap().withPort(0).withChainProxyManager(both).start();
            try {
                String target = "127.0.0.1:" + origin.getAddress().getPort();
                assertEquals(200, ask(proxy, connect, target));
                assertEquals(1, saw.size());
                second.abort();
                assertEquals(502, ask(proxy, connect, target), "the server itself is there");
                assertEquals(1, saw.size());
            } finally {
                proxy.abort();
            }
        } finally {
            second.abort();
            origin.stop(0);
        }
    }

    private static int ask(HttpProxyServer proxy, boolean connect, String target) throws Exception {
        try (Socket client = new Socket(TestSupport.LOOPBACK, proxy.getListenAddress().getPort())) {
            client.setSoTimeout(30_000);
            TestSupport.write(client.getOutputStream(), (connect ? "CONNECT " + target : "GET http://" + target + "/")
                    + " HTTP/1.1\r\nHost: " + target + "\r\n\r\n");
            return Integer.parseInt(TestSupport.readUntil(client.getInputStream(), "\r\n\r\n").split(" ")[1]);
        }
    }
}

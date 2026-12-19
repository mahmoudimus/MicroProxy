package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.microproxy.ReverseRoutes.route;

import com.sun.net.httpserver.HttpServer;
import java.time.Duration;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.microproxy.ReverseRoutes.HashPolicy;
import org.microproxy.RetryPolicy.RetryOn;
import org.microproxy.UpstreamCluster.LoadBalancing;
import org.microproxy.impl.OutlierDetectionProbe;

/**
 * End-to-end tests for {@link LoadBalancing#RING_HASH} and {@link LoadBalancing#MAGLEV} load
 * balancing with Envoy-style {@link HashPolicy} rules, random 128-bit sticky cookies, clockwise
 * outlier-ejection walking, retries, mixed weighted routes, and {@code /config_dump}.
 */
@Timeout(value = 60, unit = TimeUnit.SECONDS)
class ReverseRoutesHashingTest {

    private static final Pattern HEX_128 = Pattern.compile("[0-9a-f]{32}");

    private final ChainTestSupport.Proxies proxies = new ChainTestSupport.Proxies();
    private final List<AutoCloseable> closeables = new ArrayList<>();

    @AfterEach
    void tearDown() throws Exception {
        for (int i = closeables.size() - 1; i >= 0; i--) closeables.get(i).close();
        proxies.close();
    }

    private final class Origin {
        final String name;
        final AtomicInteger status = new AtomicInteger(200);
        volatile String extraSetCookie;
        final HttpServer server;

        Origin(String name) {
            this.name = name;
            this.server = TestSupport.origin(exchange -> {
                if (extraSetCookie != null) {
                    exchange.getResponseHeaders().add("Set-Cookie", extraSetCookie);
                }
                TestSupport.fixed(status.get(), name).handle(exchange);
            });
            closeables.add(() -> server.stop(0));
        }

        int port() {
            return server.getAddress().getPort();
        }
    }

    private static UpstreamCluster cluster(String name, LoadBalancing policy, Origin... origins) {
        UpstreamCluster.Builder b = UpstreamCluster.builder(name, "http").loadBalancing(policy);
        for (Origin o : origins) b.endpoint("127.0.0.1", o.port());
        return b.build();
    }

    private HttpProxyServer start(HttpProxyServerBootstrap bootstrap, ReverseRoutes.RouteBuilder... routes) {
        return proxies.start(bootstrap.withReverseRoutes(ReverseRoutes.of(routes)));
    }

    private static String exchange(HttpProxyServer proxy, String target, String... headers) throws Exception {
        StringBuilder sb = new StringBuilder("GET " + target + " HTTP/1.1\r\nHost: app.test\r\nConnection: close\r\n");
        for (String h : headers) sb.append(h).append("\r\n");
        return TestSupport.rawExchange(proxy.getListenAddress(), sb + "\r\n");
    }

    private static int status(String response) {
        return Integer.parseInt(response.substring(9, 12));
    }

    private static String body(String response) {
        return response.substring(response.indexOf("\r\n\r\n") + 4);
    }

    private static List<String> setCookies(String response) {
        String head = response.substring(0, response.indexOf("\r\n\r\n"));
        List<String> out = new ArrayList<>();
        for (String line : head.split("\r\n")) {
            if (line.regionMatches(true, 0, "Set-Cookie:", 0, "Set-Cookie:".length())) {
                out.add(line.substring("Set-Cookie:".length()).strip());
            }
        }
        return out;
    }

    @ParameterizedTest
    @EnumSource(value = LoadBalancing.class, names = {"RING_HASH", "MAGLEV"})
    void headerHashPolicySticksKeysAndSpreadsAcrossEndpoints(LoadBalancing policy) throws Exception {
        Origin a = new Origin("a");
        Origin b = new Origin("b");
        Origin c = new Origin("c");
        HttpProxyServer proxy = start(MicroProxy.bootstrap(),
                route().hashPolicy(HashPolicy.header("X-User-Id")).to(cluster("api", policy, a, b, c)));

        Map<String, String> assigned = new HashMap<>();
        for (int i = 0; i < 30; i++) {
            String key = "user-" + i;
            String first = body(exchange(proxy, "/", "X-User-Id: " + key));
            assigned.put(key, first);
            for (int rep = 0; rep < 3; rep++) {
                assertEquals(first, body(exchange(proxy, "/", "X-User-Id: " + key)), "key " + key);
            }
        }
        assertEquals(Set.of("a", "b", "c"), new HashSet<>(assigned.values()), "keys spread across all endpoints");
    }

    @ParameterizedTest
    @EnumSource(value = LoadBalancing.class, names = {"RING_HASH", "MAGLEV"})
    void stickyCookieIsRandom128BitValueAndSticksWithoutLeakingUpstreamAddress(LoadBalancing policy) throws Exception {
        Origin a = new Origin("a");
        Origin b = new Origin("b");
        Origin c = new Origin("c");
        a.extraSetCookie = "app=from-origin; Path=/";
        b.extraSetCookie = "app=from-origin; Path=/";
        c.extraSetCookie = "app=from-origin; Path=/";

        HttpProxyServer proxy = start(MicroProxy.bootstrap(),
                route().pathPrefix("/api")
                        .hashPolicy(HashPolicy.cookie("sid", Duration.ofSeconds(300), "/api"))
                        .to(cluster("api", policy, a, b, c)));

        String r1 = exchange(proxy, "/api/home");
        assertEquals(200, status(r1));
        String backend1 = body(r1);
        List<String> cookies1 = setCookies(r1);
        assertEquals(2, cookies1.size(), "upstream Set-Cookie and proxy sticky cookie both present: " + cookies1);
        assertTrue(cookies1.contains("app=from-origin; Path=/"), cookies1.toString());
        String proxyCookie1 = cookies1.stream().filter(v -> v.startsWith("sid=")).findFirst().orElseThrow();
        assertTrue(proxyCookie1.endsWith("; Max-Age=300; Path=/api; HttpOnly"), proxyCookie1);
        String val1 = proxyCookie1.substring(4, proxyCookie1.indexOf(';'));
        assertTrue(HEX_128.matcher(val1).matches(), "128-bit random hex expected: " + val1);
        // Must not embed endpoint address or port.
        assertFalse(val1.contains("127"));
        assertFalse(val1.contains(String.valueOf(a.port())));
        assertFalse(val1.contains(String.valueOf(b.port())));
        assertFalse(val1.contains(String.valueOf(c.port())));

        // Second fresh client gets a distinct random 128-bit cookie.
        String r2 = exchange(proxy, "/api/home");
        String proxyCookie2 = setCookies(r2).stream().filter(v -> v.startsWith("sid=")).findFirst().orElseThrow();
        String val2 = proxyCookie2.substring(4, proxyCookie2.indexOf(';'));
        assertTrue(HEX_128.matcher(val2).matches());
        assertNotEquals(val1, val2);

        // Returning the cookie sticks to the exact same backend and does not re-emit Set-Cookie.
        for (int i = 0; i < 8; i++) {
            String follow = exchange(proxy, "/api/page/" + i, "Cookie: other=1; sid=" + val1);
            assertEquals(backend1, body(follow));
            List<String> followCookies = setCookies(follow);
            assertEquals(List.of("app=from-origin; Path=/"), followCookies, "proxy must not re-set existing cookie");
        }
    }

    @Test
    void terminalHeaderShortCircuitsStickyCookieAndSessionCookieOmitsMaxAge() throws Exception {
        Origin a = new Origin("a");
        Origin b = new Origin("b");
        HttpProxyServer proxy = start(MicroProxy.bootstrap(),
                route().hashPolicy(HashPolicy.header("X-Api-Key", true))
                        .hashPolicy(HashPolicy.cookie("sess", Duration.ZERO))
                        .to(cluster("api", LoadBalancing.RING_HASH, a, b)));

        // With X-Api-Key: terminal hit, no cookie generated.
        String withKey = exchange(proxy, "/", "X-Api-Key: tenant-42");
        assertTrue(setCookies(withKey).isEmpty(), "terminal header must skip cookie generation");
        String backend = body(withKey);
        for (int i = 0; i < 5; i++) {
            assertEquals(backend, body(exchange(proxy, "/", "X-Api-Key: tenant-42")));
        }

        // Without X-Api-Key: falls through to session cookie (no Max-Age).
        String withoutKey = exchange(proxy, "/");
        List<String> cookies = setCookies(withoutKey);
        assertEquals(1, cookies.size());
        assertTrue(cookies.getFirst().endsWith("; HttpOnly") && !cookies.getFirst().contains("Max-Age"),
                cookies.getFirst());
        String val = cookies.getFirst().substring(5, cookies.getFirst().indexOf(';'));
        assertTrue(HEX_128.matcher(val).matches());
        String cookieBackend = body(withoutKey);
        for (int i = 0; i < 5; i++) {
            assertEquals(cookieBackend, body(exchange(proxy, "/", "Cookie: sess=" + val)));
        }
    }

    @Test
    void queryParameterAndSourceIpHashPoliciesStickAcrossRequests() throws Exception {
        Origin a = new Origin("a");
        Origin b = new Origin("b");
        Origin c = new Origin("c");
        HttpProxyServer proxy = start(MicroProxy.bootstrap()
                        .withTrustedProxies("127.0.0.1"),
                route().pathPrefix("/q")
                        .hashPolicy(HashPolicy.queryParameter("tenant"))
                        .to(cluster("q", LoadBalancing.MAGLEV, a, b, c)),
                route().pathPrefix("/ip")
                        .hashPolicy(HashPolicy.sourceIp())
                        .to(cluster("ip", LoadBalancing.RING_HASH, a, b, c)));

        // Query parameter affinity across varying paths and extra params.
        Set<String> querySeen = new HashSet<>();
        for (int i = 0; i < 20; i++) {
            String t = "t" + i;
            String first = body(exchange(proxy, "/q/one?x=1&tenant=" + t));
            querySeen.add(first);
            assertEquals(first, body(exchange(proxy, "/q/two?tenant=" + t + "&y=2")));
        }
        assertEquals(Set.of("a", "b", "c"), querySeen);

        // Source IP affinity via trusted proxy X-Forwarded-For across separate client connections (different ports).
        Set<String> ipSeen = new HashSet<>();
        for (int i = 1; i <= 25; i++) {
            String ip = "198.51.100." + i;
            String first = body(exchange(proxy, "/ip/a", "X-Forwarded-For: " + ip));
            ipSeen.add(first);
            for (int rep = 0; rep < 3; rep++) {
                assertEquals(first, body(exchange(proxy, "/ip/b", "X-Forwarded-For: " + ip)));
            }
        }
        assertEquals(Set.of("a", "b", "c"), ipSeen);
    }

    @ParameterizedTest
    @EnumSource(value = LoadBalancing.class, names = {"RING_HASH", "MAGLEV"})
    void outlierEjectionWalksClockwiseAndKeyReturnsWhenHealthRecovers(LoadBalancing policy) throws Exception {
        Origin a = new Origin("a");
        Origin b = new Origin("b");
        Origin c = new Origin("c");
        AtomicLong clock = new AtomicLong(1_000_000_000L);
        OutlierDetection detection = OutlierDetection.builder()
                .consecutive5xx(2)
                .enforcingConsecutive5xx(100)
                .baseEjectionTime(Duration.ofSeconds(10))
                .maxEjectionPercent(100)
                .build();
        HttpProxyServer proxy = start(MicroProxy.bootstrap().withOutlierDetection(detection),
                route().hashPolicy(HashPolicy.header("X-Key")).to(cluster("api", policy, a, b, c)));
        OutlierDetectionProbe.clock(proxy, clock::get);

        // Find a key whose primary endpoint is "a".
        String keyForA = null;
        for (int i = 0; i < 200; i++) {
            String k = "probe-" + i;
            if ("a".equals(body(exchange(proxy, "/", "X-Key: " + k)))) {
                keyForA = k;
                break;
            }
        }
        assertNotNull(keyForA, "expected some key to hash to a");

        // Trigger consecutive 5xx ejection of "a".
        a.status.set(503);
        assertEquals(503, status(exchange(proxy, "/", "X-Key: " + keyForA)));
        assertEquals(503, status(exchange(proxy, "/", "X-Key: " + keyForA)));

        // While "a" is ejected, keyForA consistently walks to one specific healthy neighbor.
        String fallback = body(exchange(proxy, "/", "X-Key: " + keyForA));
        assertNotEquals("a", fallback);
        for (int i = 0; i < 5; i++) {
            assertEquals(fallback, body(exchange(proxy, "/", "X-Key: " + keyForA)));
        }

        // Recover "a" and advance synthetic clock past baseEjectionTime: key returns to "a".
        a.status.set(200);
        clock.addAndGet(Duration.ofSeconds(15).toNanos());
        for (int i = 0; i < 5; i++) {
            assertEquals("a", body(exchange(proxy, "/", "X-Key: " + keyForA)),
                    "key must return to its primary endpoint once health recovers");
        }
    }

    @Test
    void retryWalksToNextEndpointWithoutRepeatingFailedOne() throws Exception {
        Origin a = new Origin("a");
        Origin b = new Origin("b");
        Origin c = new Origin("c");
        a.status.set(503);
        b.status.set(503);
        RetryPolicy retries = RetryPolicy.builder()
                .retryOn(RetryOn.FIVE_XX)
                .numRetries(2)
                .backoff(RetryBackoff.none())
                .build();
        HttpProxyServer proxy = start(MicroProxy.bootstrap().withRetryPolicy(retries),
                route().hashPolicy(HashPolicy.header("X-Key")).to(cluster("api", LoadBalancing.RING_HASH, a, b, c)));

        for (int i = 0; i < 10; i++) {
            String resp = exchange(proxy, "/", "X-Key: k-" + i);
            assertEquals(200, status(resp));
            assertEquals("c", body(resp));
        }
    }

    @Test
    void mixedWeightedRouteEmitsStickyCookieOnlyWhenHashingClusterIsChosen() throws Exception {
        Origin hashed = new Origin("hashed");
        Origin rr = new Origin("rr");
        UpstreamCluster ringCluster = cluster("ring", LoadBalancing.RING_HASH, hashed);
        UpstreamCluster rrCluster = cluster("rr", LoadBalancing.ROUND_ROBIN, rr);

        HttpProxyServer proxy = start(MicroProxy.bootstrap(),
                route().hashPolicy(HashPolicy.cookie("sid", Duration.ofSeconds(60)))
                        .to(ringCluster, 50).to(rrCluster, 50));

        int hashedHits = 0;
        int rrHits = 0;
        for (int i = 0; i < 60; i++) {
            String resp = exchange(proxy, "/");
            String who = body(resp);
            List<String> cookies = setCookies(resp);
            if ("hashed".equals(who)) {
                hashedHits++;
                assertEquals(1, cookies.size(), "hashing cluster must emit sticky cookie");
            } else {
                assertEquals("rr", who);
                rrHits++;
                assertTrue(cookies.isEmpty(), "non-hashing cluster on weighted route must not emit sticky cookie");
            }
        }
        assertTrue(hashedHits > 0 && rrHits > 0, "both weighted clusters should be hit: " + hashedHits + "/" + rrHits);
    }

    @Test
    void hashPolicyOnRouteWithNoHashingClusterIsRefusedAtConfigTime() {
        UpstreamCluster rr = UpstreamCluster.builder("rr", "http").endpoint("127.0.0.1", 8080).build();
        assertThrows(IllegalArgumentException.class,
                () -> route().hashPolicy(HashPolicy.header("X-Key")).to(rr).build());
    }

    @Test
    void http2ClientSplitCookiesMaintainStickiness() throws Exception {
        Origin a = new Origin("a");
        Origin b = new Origin("b");
        HttpProxyServer proxy = start(MicroProxy.bootstrap().withHttp2Cleartext(true),
                route().hashPolicy(HashPolicy.cookie("sid", Duration.ofSeconds(120)))
                        .to(cluster("api", LoadBalancing.MAGLEV, a, b)));

        try (H2TestClient client = H2TestClient.cleartext(proxy.getListenAddress(), "app.test").handshake()) {
            client.get(1, "/");
            H2TestClient.Response first = client.response(1);
            assertEquals(200, first.status());
            String setCookie = first.headers().stream()
                    .filter(h -> h.name().equals("set-cookie"))
                    .map(h -> h.value())
                    .findFirst()
                    .orElseThrow();
            Matcher m = Pattern.compile("sid=([0-9a-f]{32}); Max-Age=120; HttpOnly").matcher(setCookie);
            assertTrue(m.matches(), setCookie);
            String val = m.group(1);
            String backend = first.text();

            for (int id = 3; id <= 11; id += 2) {
                client.get(id, "/", "cookie", "a=1", "cookie", "sid=" + val);
                H2TestClient.Response r = client.response(id);
                assertEquals(backend, r.text());
                assertTrue(r.headers().stream().noneMatch(h -> h.name().equals("set-cookie")));
            }
        }
    }

    @Test
    void configDumpReportsRingHashAndMaglevSettings() throws Exception {
        Origin a = new Origin("a");
        Origin b = new Origin("b");
        UpstreamCluster ring = UpstreamCluster.builder("ring", "http")
                .endpoint("127.0.0.1", a.port()).endpoint("127.0.0.1", b.port())
                .loadBalancing(LoadBalancing.RING_HASH)
                .minimumRingSize(2048).maximumRingSize(65536).build();
        UpstreamCluster mag = UpstreamCluster.builder("mag", "http")
                .endpoint("127.0.0.1", a.port()).endpoint("127.0.0.1", b.port())
                .loadBalancing(LoadBalancing.MAGLEV)
                .maglevTableSize(1009).build();

        HttpProxyServer proxy = start(MicroProxy.bootstrap()
                        .withAdmin(new java.net.InetSocketAddress("127.0.0.1", 0)),
                route().pathPrefix("/r").hashPolicy(HashPolicy.header("X-Key")).to(ring),
                route().pathPrefix("/m").hashPolicy(HashPolicy.sourceIp()).to(mag));

        String dump = TestSupport.rawExchange(proxy.getAdminAddress(),
                "GET /config_dump HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        assertTrue(dump.contains("\"load_balancing\": \"ring_hash\""), dump);
        assertTrue(dump.contains("\"minimum_ring_size\": 2048"), dump);
        assertTrue(dump.contains("\"maximum_ring_size\": 65536"), dump);
        assertTrue(dump.contains("\"load_balancing\": \"maglev\""), dump);
        assertTrue(dump.contains("\"maglev_table_size\": 1009"), dump);
        assertTrue(dump.contains("hash:header=X-Key"), dump);
        assertTrue(dump.contains("hash:source_ip"), dump);
    }
}

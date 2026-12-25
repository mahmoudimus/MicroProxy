package org.microproxy.impl;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.microproxy.ChainedProxy;
import org.microproxy.ChainedProxyAdapter;
import org.microproxy.CircuitBreakers;
import org.microproxy.CircuitBreakers.Thresholds;
import org.microproxy.HttpProxyServer;
import org.microproxy.MetricsAssertions;
import org.microproxy.TestBootstrap;
import org.microproxy.TestSupport;
import org.microproxy.extras.ConcurrencyLimiter;
import org.microproxy.extras.LocalRateLimiter;
import org.microproxy.extras.RewriteRules;
import org.microproxy.http.DefaultHttpRequest;
import org.microproxy.http.HttpMethod;
import org.microproxy.http.HttpVersion;
import org.microproxy.stats.StatsRegistry;

/** What limits, rules and records keep by host: every spelling of one host is that host. */
@Timeout(value = 60, unit = TimeUnit.SECONDS)
class HostKeysTest {

    private final List<AutoCloseable> closeables = new ArrayList<>();

    @AfterEach
    void tearDown() throws Exception {
        for (AutoCloseable c : closeables.reversed()) c.close();
    }

    private HttpProxyServer start(org.microproxy.HttpProxyServerBootstrap bootstrap) {
        HttpProxyServer proxy = bootstrap.withPort(0)
                .withServerResolver((host, port) -> new InetSocketAddress(TestSupport.LOOPBACK, port)).start();
        closeables.add(proxy::abort);
        return proxy;
    }

    private static String get(HttpProxyServer proxy, String url, String host) throws Exception {
        return TestSupport.rawExchange(proxy.getListenAddress(),
                "GET " + url + " HTTP/1.1\r\nHost: " + host + "\r\nConnection: close\r\n\r\n");
    }

    private int echo() {
        var origin = TestSupport.origin(TestSupport.echo());
        closeables.add(() -> origin.stop(0));
        return origin.getAddress().getPort();
    }

    @Test
    void aRateLimitByHost() throws Exception {
        String at = ":" + echo();
        HttpProxyServer proxy = start(TestBootstrap.bootstrap().withFiltersSource(LocalRateLimiter.parse("1/1h,key=host").build()));
        assertTrue(get(proxy, "http://x.test" + at + "/", "x.test" + at).startsWith("HTTP/1.1 200"));
        for (String host : List.of("x.test", "x.test.", "X.TEST", "X.Test.")) {
            assertTrue(get(proxy, "http://" + host + at + "/", host + at).startsWith("HTTP/1.1 429"), host);
        }
        assertTrue(get(proxy, "http://y.test" + at + "/", "y.test" + at).startsWith("HTTP/1.1 200"));
    }

    @Test
    void aConcurrencyLimitByHost() {
        List<String> keys = new ArrayList<>();
        for (String host : List.of("x.test", "X.Test.:80", "[::1]:80", "[0:0:0:0:0:0:0:1]", "[fe80::1%25Eth0]", "")) {
            var request = new DefaultHttpRequest(HttpVersion.HTTP_1_1, HttpMethod.GET, "/");
            request.headers().set("Host", host);
            keys.add(ConcurrencyLimiter.byTargetHost().apply(request, null));
        }
        assertEquals(List.of("x.test", "x.test", "[::1]", "[::1]", "[fe80::1%Eth0]", ""), keys);
    }

    /** A rule that masks a body does so however the client writes the URL. */
    @ParameterizedTest
    @ValueSource(strings = {"http://x.test:P/a", "http://x.test.:P/a", "http://X.TEST:P/a", "HTTP://x.test:P/a", "http://x.test:0P/a",
            "http://x.test:P/%61"})
    void aRewriteRule(String url) throws Exception {
        String port = String.valueOf(echo());
        HttpProxyServer proxy = start(TestBootstrap.bootstrap().withFiltersSource(RewriteRules.builder()
                .add(RewriteRules.Rule.prefix("http://x.test:" + port + "/").replaceInBody("GET", "[masked]"))
                // (A rule written as the client writes the URL goes on matching.)
                .add(RewriteRules.Rule.matching("http://X\\.TEST:.*").setResponseHeader("X-As-Sent", "yes")).build()));
        String target = url.replace("P", port).replace("HTT" + port, "HTTP");
        String answer = get(proxy, target, "x.test:" + port);
        assertTrue(answer.startsWith("HTTP/1.1 200") && answer.contains("[masked]"), answer);
        assertEquals(url.contains("X.TEST"), answer.contains("X-As-Sent: yes"), answer);
        assertTrue(get(proxy, "http://y.test:" + port + "/a", "y.test:" + port).contains("method: GET"));
    }

    @Test
    void circuitBreakersAndOutlierDetection() {
        Thresholds few = new Thresholds(1, 1, 1, 1);
        CircuitBreakers breakers = CircuitBreakers.unlimited().forHost("X.Test:80", few).forHost("[2001:DB8:0::1]:80", few);
        for (String host : List.of("x.test:80", "x.test.:80", "X.TEST.:80", "[2001:db8::1]:80", "[2001:db8:0:0:0:0:0:1]:80")) {
            assertEquals(few, breakers.thresholdsForHost(host), host);
        }
        assertEquals(few, CircuitBreakers.unlimited().forHost("x.test.:80", few).thresholdsForHost("x.test:80"));
        for (String host : List.of("x.test.:80", "X.TEST:80")) {
            assertEquals(UpstreamCircuitBreakers.upstreamKey(null, "x.test:80"), UpstreamCircuitBreakers.upstreamKey(null, host));
            assertEquals(OutlierDetector.key(null, "x.test:80"), OutlierDetector.key(null, host));
        }
    }

    private static ChainedProxy proxyAt(InetSocketAddress address) {
        return new ChainedProxyAdapter() {
            @Override
            public InetSocketAddress getChainedProxyAddress() {
                return address;
            }
        };
    }

    /** A chained proxy's thresholds are found, its use counted and its stats named by one form of its address. */
    @Test
    void chainedProxies() throws Exception {
        Thresholds few = new Thresholds(1, 1, 1, 1);
        byte[] linkLocal = InetAddress.getByName("fe80::a").getAddress();
        ProxyStats stats = new ProxyStats(StatsRegistry.create(), "main");
        for (String[] c : new String[][] {{"proxy.test:3128", "PROXY.Test.:3128"}, {"[fe80::a]:3128", "[FE80:0::A%eth0]:3128"}}) {
            boolean name = c[0].startsWith("p");
            ChainedProxy one = proxyAt(name ? InetSocketAddress.createUnresolved("Proxy.Test.", 3128)
                    : new InetSocketAddress(Inet6Address.getByAddress(null, linkLocal, 7), 3128));
            ChainedProxy other = proxyAt(name ? InetSocketAddress.createUnresolved("proxy.test", 3128)
                    : new InetSocketAddress(InetAddress.getByAddress(linkLocal), 3128));
            assertEquals(c[0], UpstreamCircuitBreakers.proxyAddress(one));
            for (String configured : c) {
                CircuitBreakers breakers = CircuitBreakers.unlimited().forChainedProxy(configured, few);
                for (String asked : List.of(c[0], c[1], UpstreamCircuitBreakers.proxyAddress(one))) {
                    assertEquals(few, breakers.thresholdsForChainedProxy(asked), configured + " " + asked);
                }
            }
            assertEquals(UpstreamCircuitBreakers.upstreamKey(other, "x:80"), UpstreamCircuitBreakers.upstreamKey(one, "x:80"));
            assertEquals(OutlierDetector.key(other, "x:80"), OutlierDetector.key(one, "x:80"));
            assertSame(stats.cluster(other, "x:80"), stats.cluster(one, "x:80"));
            assertEquals(name ? "proxy_test_3128" : "fe80__a_3128", stats.cluster(one, "x:80").name);
        }
    }

    /** A server's stats are one cluster's, as its circuit breaker is one: its gauges are where its requests count. */
    @Test
    void statsForAHost() throws Exception {
        StatsRegistry stats = StatsRegistry.builder().perHostClusters(true).build();
        String at = ":" + echo();
        HttpProxyServer proxy = start(TestBootstrap.bootstrap().withStats(stats)
                .withCircuitBreakers(CircuitBreakers.unlimited().forHost("x.test" + at, new Thresholds(8, 8, 8, 8))));
        for (String host : List.of("x.test", "x.test.", "X.TEST")) {
            assertTrue(get(proxy, "http://" + host + at + "/", host + at).startsWith("HTTP/1.1 200"), host);
        }
        assertEquals(3, MetricsAssertions.value(stats, "cluster.x_test_" + at.substring(1) + ".upstream_rq_total"));
        assertEquals(List.of(), stats.metrics().stream().map(m -> m.name())
                .filter(n -> n.startsWith("cluster.X_") || n.startsWith("cluster.x_test__")).toList());
    }

    /** Connections are kept by the name they were made for: {@code db} and {@code db.} may be two servers. */
    @Test
    void thePoolsConnections() throws Exception {
        AtomicInteger connections = new AtomicInteger();
        TestSupport.RawServer server = TestSupport.rawServer(s -> {
            int number = connections.incrementAndGet();
            while (!TestSupport.readUntil(s.getInputStream(), "\r\n\r\n").isEmpty()) {
                TestSupport.write(s.getOutputStream(), "HTTP/1.1 200 OK\r\nX-Connection: " + number + "\r\nContent-Length: 0\r\n\r\n");
            }
        });
        closeables.add(server);
        HttpProxyServer proxy = start(TestBootstrap.bootstrap().withSharedServerConnectionPool(true).withMaxConnectionsPerHost(4));
        String at = ":" + server.port();
        List<String> used = new ArrayList<>();
        for (String host : List.of("db", "db", "db.", "db.", "db")) {
            String answer = get(proxy, "http://" + host + at + "/", host + at);
            used.add(answer.replaceAll("(?s).*X-Connection: (\\d+).*", "$1"));
        }
        assertEquals(List.of("1", "1", "2", "2", "1"), used);
    }

    @Test
    void hostsRelayedAsTcpOrQuic() {
        TcpHosts hosts = TcpHosts.of(List.of("^x\\.test$"));
        for (String host : List.of("x.test", "x.test.", "X.TEST.")) {
            assertTrue(hosts.matches(host, null, () -> true), host);
            assertTrue(hosts.matches("192.0.2.1", host, () -> true), host);
        }
        assertEquals(false, hosts.matches("y.test", null, () -> true));
        // An address by its shortest form, or as the rule and the client both write it.
        for (String rule : List.of("^::1$", "^0:0:0:0:0:0:0:1$")) {
            assertTrue(TcpHosts.of(List.of(rule)).matches("0:0:0:0:0:0:0:1", null, () -> true), rule);
        }
    }

    @Test
    void aNameWithAPercentSignIsNoZone() {
        Thresholds one = new Thresholds(1, 1, 1, 1);
        assertEquals(one, CircuitBreakers.unlimited().forChainedProxy("a%b:80", one).thresholdsForChainedProxy("a%b:80"));
    }

    /** One connection for each host: another spelling does not get another. */
    @Test
    void thePoolsLimitForAHost() throws Exception {
        CountDownLatch arrived = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        TestSupport.RawServer server = TestSupport.rawServer(s -> {
            TestSupport.readUntil(s.getInputStream(), "\r\n\r\n");
            arrived.countDown();
            release.await();
            TestSupport.write(s.getOutputStream(), "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
        });
        closeables.add(server);
        closeables.add(release::countDown);
        HttpProxyServer proxy = start(TestBootstrap.bootstrap().withSharedServerConnectionPool(true)
                .withMaxConnectionsPerHost(1).withConnectTimeout(300));
        String at = ":" + server.port();
        try (Socket first = new Socket(proxy.getListenAddress().getAddress(), proxy.getListenAddress().getPort())) {
            TestSupport.write(first.getOutputStream(), "GET http://x.test" + at + "/ HTTP/1.1\r\nHost: x.test" + at + "\r\n\r\n");
            assertTrue(arrived.await(20, TimeUnit.SECONDS));
            for (String host : List.of("x.test", "x.test.", "X.TEST")) {
                assertTrue(get(proxy, "http://" + host + at + "/", host + at).startsWith("HTTP/1.1 503"), host);
            }
            release.countDown();
            assertTrue(TestSupport.readUntil(first.getInputStream(), "\r\n\r\n").startsWith("HTTP/1.1 200"));
        }
    }
}

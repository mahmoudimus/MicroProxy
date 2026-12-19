package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.microproxy.MetricsAssertions.awaitValue;
import static org.microproxy.MetricsAssertions.value;
import static org.microproxy.ReverseRoutes.route;

import com.sun.net.httpserver.HttpServer;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.microproxy.CircuitBreakers.Thresholds;
import org.microproxy.stats.StatsRegistry;

/**
 * A reverse proxy's clusters ({@link ReverseRoutes}) by name: the stats of each request count in
 * the cluster it was routed to, and a cluster's circuit breakers ({@link
 * CircuitBreakers#forCluster}) limit it as a whole, across its endpoints.
 */
@Timeout(value = 60, unit = TimeUnit.SECONDS)
class ReverseRoutesClusterStatsTest {

    private final ChainTestSupport.Proxies proxies = new ChainTestSupport.Proxies();
    private final List<AutoCloseable> closeables = new ArrayList<>();
    private final StatsRegistry stats = StatsRegistry.create();
    /** A request on {@code /hold} has arrived, at either origin; it is answered once {@link #go} is. */
    private final CountDownLatch holding = new CountDownLatch(1);
    private final CountDownLatch go = new CountDownLatch(1);

    @AfterEach
    void tearDown() throws Exception {
        go.countDown();
        for (int i = closeables.size() - 1; i >= 0; i--) closeables.get(i).close();
        proxies.close();
    }

    /** Answers with its name; notes the client port of each request; {@code /hold} waits for {@link #go}. */
    private final class Origin {
        final List<Integer> ports = new CopyOnWriteArrayList<>();
        final HttpServer server;

        Origin(String name) {
            server = TestSupport.origin(exchange -> {
                ports.add(exchange.getRemoteAddress().getPort());
                if (exchange.getRequestURI().getPath().equals("/hold")) {
                    holding.countDown();
                    try {
                        go.await();
                    } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                    }
                }
                TestSupport.fixed(200, name).handle(exchange);
            });
            closeables.add(() -> server.stop(0));
        }

        int port() {
            return server.getAddress().getPort();
        }
    }

    private static UpstreamCluster cluster(String name, Origin... origins) {
        UpstreamCluster.Builder b = UpstreamCluster.builder(name, "http");
        for (Origin o : origins) b.endpoint("127.0.0.1", o.port());
        return b.build();
    }

    private HttpProxyServer start(HttpProxyServerBootstrap bootstrap, ReverseRoutes.RouteBuilder... routes) {
        return proxies.start(bootstrap.withStats(stats).withReverseRoutes(ReverseRoutes.of(routes)));
    }

    /** The response to a request on a client connection of its own. */
    private static String exchange(HttpProxyServer proxy, String path, String... headers) throws Exception {
        StringBuilder sb = new StringBuilder("GET " + path + " HTTP/1.1\r\nHost: www.example.test\r\nConnection: close\r\n");
        for (String h : headers) sb.append(h).append("\r\n");
        return TestSupport.rawExchange(proxy.getListenAddress(), sb + "\r\n");
    }

    private static void ok(String response, String body) {
        assertTrue(response.startsWith("HTTP/1.1 200") && response.endsWith(body), response);
    }

    @Test
    void aRequestsStatsCountInTheClusterItWasRoutedTo() throws Exception {
        Origin shared = new Origin("shared");
        HttpProxyServer proxy = start(MicroProxy.bootstrap(),
                route().header("X-Env", "canary").to(cluster("canary", shared)),
                route().to(cluster("api", shared)));
        // Known from the start, before any request.
        assertEquals(0, value(stats, "cluster.api.upstream_rq_total"));
        assertTrue(stats.get("cluster.api.upstream_rq_total") != null, "registered at start");
        assertTrue(stats.get("cluster.canary.upstream_rq_total") != null, "registered at start");

        ok(exchange(proxy, "/a"), "shared");
        ok(exchange(proxy, "/b"), "shared");
        ok(exchange(proxy, "/c", "X-Env: canary"), "shared");
        awaitValue(stats, "cluster.api.upstream_rq_total", 2);
        awaitValue(stats, "cluster.canary.upstream_rq_total", 1);
        awaitValue(stats, "cluster.api.upstream_rq_2xx", 2);
        awaitValue(stats, "cluster.canary.upstream_rq_2xx", 1);
        assertEquals(0, value(stats, "cluster.direct.upstream_rq_total"), "a routed request is its cluster's");
    }

    @Test
    void aPooledConnectionCountsInTheClusterThatOpenedIt() throws Exception {
        Origin shared = new Origin("shared");
        HttpProxyServer proxy = start(MicroProxy.bootstrap().withSharedServerConnectionPool(true)
                        .withCircuitBreakers(CircuitBreakers.unlimited()
                                .forCluster("api", new Thresholds(1, 1024, 1024, 3))
                                .forCluster("canary", new Thresholds(1, 1024, 1024, 3))),
                route().header("X-Env", "canary").to(cluster("canary", shared)),
                route().to(cluster("api", shared)));

        ok(exchange(proxy, "/a"), "shared");
        TestSupport.eventually("the connection back in the pool",
                () -> proxy.getServerConnectionPoolMetrics().activeConnections() == 0);
        ok(exchange(proxy, "/c", "X-Env: canary"), "shared");
        assertEquals(2, shared.ports.size());
        assertEquals(shared.ports.get(0), shared.ports.get(1), "canary's request took api's pooled connection");

        // The connection is api's, for its stats and its breaker, while canary's request was canary's.
        awaitValue(stats, "cluster.api.upstream_cx_total", 1);
        assertEquals(0, value(stats, "cluster.canary.upstream_cx_total"));
        awaitValue(stats, "cluster.canary.upstream_rq_total", 1);
        assertEquals(1, value(stats, "cluster.api.upstream_rq_total"));
        assertEquals(1, value(stats, "cluster.api.circuit_breakers.default.cx_open"),
                "api's one connection is open, pooled");
        assertEquals(0, value(stats, "cluster.canary.circuit_breakers.default.cx_open"));
    }

    @Test
    void aFullClusterRefusesARequestItsEndpointHasRoomFor() throws Exception {
        Origin first = new Origin("first");
        Origin second = new Origin("second");
        HttpProxyServer proxy = start(MicroProxy.bootstrap()
                        .withCircuitBreakers(CircuitBreakers.unlimited().forCluster("api", new Thresholds(1024, 1024, 1, 3))),
                route().to(cluster("api", first, second)));

        CompletableFuture<String> held = CompletableFuture.supplyAsync(() -> {
            try {
                return exchange(proxy, "/hold");
            } catch (Exception e) {
                throw new RuntimeException(e);
            }
        });
        assertTrue(holding.await(30, TimeUnit.SECONDS), "the first request reached an endpoint");
        // The other endpoint is next, with nothing in progress (no endpoint has limits of its
        // own): the cluster's max_requests is 1.
        String refused = exchange(proxy, "/x");
        assertTrue(refused.startsWith("HTTP/1.1 503"), refused);
        assertEquals(1, first.ports.size() + second.ports.size(), "it reached no endpoint");
        assertEquals(1, value(stats, "cluster.api.upstream_rq_pending_overflow"));
        assertEquals(1, value(stats, "cluster.api.circuit_breakers.default.rq_open"));

        go.countDown();
        assertTrue(held.get(30, TimeUnit.SECONDS).startsWith("HTTP/1.1 200"));
        awaitValue(stats, "cluster.api.circuit_breakers.default.rq_open", 0);
        String after = exchange(proxy, "/y");
        assertTrue(after.startsWith("HTTP/1.1 200"), after);
    }
}

package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.net.Socket;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.microproxy.CircuitBreakers.Thresholds;

/** Limits that change while the proxy runs: what is in use stays counted, and nobody in progress is thrown out. */
@Timeout(value = 60, unit = TimeUnit.SECONDS)
class ReloadLimitsTest {

    private final List<AutoCloseable> closing = new CopyOnWriteArrayList<>();
    private final AtomicInteger slow = new AtomicInteger();
    private final CountDownLatch answer = new CountDownLatch(1);
    private HttpProxyServer proxy;
    private int port;

    @AfterEach
    void tearDown() throws Exception {
        for (AutoCloseable c : closing.reversed()) c.close();
    }

    private void start(CircuitBreakers breakers) {
        TestSupport.RawServer origin = TestSupport.rawServer(s -> {
            String head = TestSupport.readUntil(s.getInputStream(), "\r\n\r\n");
            if (head.startsWith("GET /slow ")) {
                slow.incrementAndGet();
                try {
                    TestSupport.await(answer, 30, TimeUnit.SECONDS);
                } catch (InterruptedException e) {
                    return;
                }
            }
            TestSupport.write(s.getOutputStream(), "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        });
        closing.add(origin);
        port = origin.port();
        proxy = TestBootstrap.bootstrap().withPort(0).withMetrics(true).withCircuitBreakers(breakers)
                .withReverseRoutes(ReverseRoutes.of(ReverseRoutes.route().to(UpstreamCluster.parse("web=http://127.0.0.1:" + port)))).start();
        closing.add(proxy::abort);
    }

    private int get(String path) {
        try {
            return Integer.parseInt(TestSupport.rawExchange(proxy.getListenAddress(),
                    "GET " + path + " HTTP/1.1\r\nHost: client.test\r\nConnection: close\r\n\r\n").substring(9, 12));
        } catch (IOException e) {
            throw new java.io.UncheckedIOException(e);
        }
    }

    private List<CompletableFuture<Integer>> slow(int n) {
        List<CompletableFuture<Integer>> all = new java.util.ArrayList<>();
        for (int i = 0; i < n; i++) all.add(CompletableFuture.supplyAsync(() -> get("/slow"), r -> Thread.ofVirtual().start(r)));
        TestSupport.eventually("at the server", () -> slow.get() == n);
        return all;
    }

    private static Thresholds requests(int max) {
        return Thresholds.parse("max_requests=" + max);
    }

    private long open() {
        return proxy.getStats().metrics().stream().filter(m -> m.name().endsWith("circuit_breakers.default.rq_open"))
                .mapToLong(m -> MetricsAssertions.value(proxy.getStats(), m.name())).sum();
    }

    /**
     * Fewer requests allowed than are in progress: those go on, others are refused until there is room again. More: at
     * once. By upstream, and for the cluster as a whole.
     */
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void aLowerLimitCountsWhatIsInUse(boolean cluster) throws Exception {
        java.util.function.IntFunction<CircuitBreakers> max = n -> cluster
                ? CircuitBreakers.defaults().forCluster("web", requests(n)) : CircuitBreakers.of(requests(n));
        start(max.apply(3));
        List<CompletableFuture<Integer>> two = slow(2);
        assertEquals(200, get("/"));
        // (Three were in use as that was answered, which is the limit.)
        TestSupport.eventually("none open", () -> open() == 0);
        proxy.reload(b -> b.withCircuitBreakers(max.apply(1)));
        assertEquals(503, get("/"));
        TestSupport.eventually("open", () -> open() == 1);
        proxy.reload(b -> b.withCircuitBreakers(max.apply(3)));
        assertEquals(200, get("/"));
        TestSupport.eventually("closed", () -> open() == 0);
        proxy.reload(b -> b.withCircuitBreakers(max.apply(1)));
        answer.countDown();
        for (var r : two) assertEquals(200, r.get(20, TimeUnit.SECONDS));
        TestSupport.eventually("room again", () -> get("/") == 200);
        TestSupport.eventually("closed with the last", () -> open() == 0);
        TestSupport.eventually("nothing in use", () -> org.microproxy.impl.CircuitBreakerProbe.upstreamsInUse(proxy) == 0);
    }

    /** Down to none and back: no gauge is left open. */
    @Test
    void aLimitOfNoneLeavesNothingOpen() throws Exception {
        start(CircuitBreakers.of(requests(5)));
        List<CompletableFuture<Integer>> two = slow(2);
        proxy.reload(b -> b.withCircuitBreakers(CircuitBreakers.of(requests(0))));
        assertEquals(503, get("/"));
        answer.countDown();
        for (var r : two) assertEquals(200, r.get(20, TimeUnit.SECONDS));
        proxy.reload(b -> b.withCircuitBreakers(CircuitBreakers.of(requests(5))));
        assertEquals(200, get("/"));
        TestSupport.eventually("closed", () -> open() == 0);
    }

    /** Breakers for a cluster that no route has: refused as at a start. */
    @Test
    void breakersOfAnUnknownClusterAreRefused() {
        start(CircuitBreakers.defaults());
        assertThrows(IllegalArgumentException.class,
                () -> proxy.reload(b -> b.withCircuitBreakers(CircuitBreakers.defaults().forCluster("other", requests(1)))));
    }

    /** The timeouts and the throttle, which can be set while it runs too: what was set so stays, unless it is changed. */
    @Test
    void timeoutsAndTheThrottleFollow() throws Exception {
        start(CircuitBreakers.defaults());
        proxy.setConnectTimeout(1234);
        proxy.setIdleConnectionTimeout(Duration.ofSeconds(33));
        proxy.setThrottle(1_000_000, 2_000_000);
        proxy.reload(b -> b.withAllowTrace(true));
        assertEquals("1234 PT33S [1000000, 2000000]", timeouts());
        proxy.reload(b -> b.withConnectTimeout(2345).withThrottling(3_000_000, 0));
        assertEquals("2345 PT33S [3000000, 0]", timeouts());
        try (Socket idle = new Socket(proxy.getListenAddress().getAddress(), proxy.getListenAddress().getPort())) {
            idle.setSoTimeout(20_000);
            proxy.reload(b -> b.withIdleConnectionTimeout(Duration.ofSeconds(1)));
            TestSupport.write(idle.getOutputStream(), "GET / HTTP/1.1\r\nHost: client.test\r\n\r\n");
            assertTrue(TestSupport.readUntil(idle.getInputStream(), "\r\n\r\n").startsWith("HTTP/1.1 200"));
            long begun = System.nanoTime();
            assertEquals(-1, idle.getInputStream().read());
            assertTrue(System.nanoTime() - begun < TimeUnit.SECONDS.toNanos(15), "the timeout of before");
        }
    }

    /** A connection that has been accepted and has said nothing yet has the idle timeout of a reload that comes between, whatever may come. */
    @ParameterizedTest
    @ValueSource(strings = {"requests", "socks", "socks or requests", "http2", "transparent"})
    void theIdleTimeoutFollowsForAConnectionThatHasJustCome(String takes) throws Exception {
        HttpProxyServerBootstrap b = TestBootstrap.bootstrap().withPort(0).plusActivityTracker(new ActivityTrackerAdapter() {
            @Override
            public void clientConnected(FlowContext flowContext) {
                proxy.reload(next -> next.withIdleConnectionTimeout(Duration.ofSeconds(1)));
            }
        });
        switch (takes) {
            case "socks" -> b.withSocksServer(true);
            case "socks or requests" -> b.withSocksDetection(true);
            case "http2" -> b.withHttp2Cleartext(true);
            case "transparent" -> b.withTransparent(true);
            default -> { }
        }
        proxy = b.start();
        closing.add(proxy::abort);
        try (Socket idle = new Socket(proxy.getListenAddress().getAddress(), proxy.getListenAddress().getPort())) {
            idle.setSoTimeout(20_000);
            assertEquals(-1, idle.getInputStream().read());
        }
    }

    private String timeouts() {
        return proxy.getConnectTimeout() + " " + proxy.getIdleConnectionTimeout() + " "
                + org.microproxy.impl.ReloadProbe.throttle(proxy);
    }

    /** How many connections there may be is for a start to say: refused by name. */
    @Test
    void connectionLimitsNeedARestart() {
        start(CircuitBreakers.defaults());
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                () -> proxy.reload(b -> b.withMaxConnectionsPerClient(3).withGlobalDownstreamMaxConnections(5)));
        assertTrue(e.getMessage().endsWith("globalDownstreamMaxConnections, maxConnectionsPerClient"), e.getMessage());
    }
}

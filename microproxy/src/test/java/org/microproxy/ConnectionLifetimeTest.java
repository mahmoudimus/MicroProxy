package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.microproxy.TestSupport.eventually;

import com.sun.net.httpserver.HttpServer;
import java.net.InetSocketAddress;
import java.time.Duration;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.function.UnaryOperator;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.microproxy.DrainTest.Client;
import org.microproxy.DrainTest.Response;
import org.microproxy.stats.Counter;
import org.microproxy.stats.StatsRegistry;

/**
 * The lifetime limits of HTTP/1 client connections: {@code max_requests_per_connection} answers
 * the last request with {@code Connection: close}, and {@code max_connection_duration} closes an
 * idle connection at once and a busy one after its exchange, or after {@code drain_timeout}.
 */
@Timeout(value = 60, unit = TimeUnit.SECONDS)
class ConnectionLifetimeTest {

    private static final String REACHED = "http.MicroProxy.downstream_cx_max_requests_reached";
    private static final String DURATION = "http.MicroProxy.downstream_cx_max_duration_reached";
    private static final String DRAIN_CLOSE = "http.MicroProxy.downstream_cx_drain_close";

    private HttpServer origin;
    /** Released to let the origin's slow responses go. */
    private final CountDownLatch release = new CountDownLatch(1);
    private final CountDownLatch slowArrived = new CountDownLatch(1);
    private final StatsRegistry stats = StatsRegistry.create();
    private final RecordedFlows flows = new RecordedFlows();
    private HttpProxyServer proxy;

    @BeforeEach
    void startOrigin() {
        origin = TestSupport.origin(exchange -> {
            if (exchange.getRequestURI().getPath().equals("/slow")) {
                slowArrived.countDown();
                try {
                    release.await(30, TimeUnit.SECONDS);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
            }
            TestSupport.fixed(200, "done " + exchange.getRequestURI().getPath()).handle(exchange);
        });
    }

    @AfterEach
    void tearDown() {
        release.countDown();
        if (proxy != null) proxy.abort();
        origin.stop(0);
    }

    private InetSocketAddress start(UnaryOperator<HttpProxyServerBootstrap> configure) {
        proxy = configure.apply(MicroProxy.bootstrap().withPort(0).withStats(stats).plusActivityTracker(flows)).start();
        return proxy.getListenAddress();
    }

    private String url(String path) {
        return "http://127.0.0.1:" + origin.getAddress().getPort() + path;
    }

    private long value(String name) {
        return ((Counter) stats.get(name)).value();
    }

    @Test
    void theLastRequestIsAnsweredWithConnectionCloseAndTheConnectionEnds() throws Exception {
        InetSocketAddress address = start(b -> b.withMaxRequestsPerConnection(3));
        try (Client c = new Client(address)) {
            for (int i = 1; i <= 2; i++) {
                Response r = c.get(url("/" + i));
                assertEquals("done /" + i, r.body());
                assertNull(r.headers().get("connection"), "request " + i + " keeps the connection");
            }
            Response last = c.get(url("/3"));
            assertEquals("done /3", last.body());
            assertEquals("close", last.headers().get("connection"));
            assertTrue(c.closedByProxy(), "the connection ends after the third response");
        }
        // A new connection starts its own count.
        try (Client c = new Client(address)) {
            assertNull(c.get(url("/again")).headers().get("connection"));
        }
        assertEquals(1, value(REACHED));
        assertEquals(0, value(DRAIN_CLOSE), "retired for its requests, not drained");
    }

    @Test
    void aLimitOfOneClosesAfterTheFirstRequest() throws Exception {
        InetSocketAddress address = start(b -> b.withMaxRequestsPerConnection(1));
        try (Client c = new Client(address)) {
            Response r = c.get(url("/only"));
            assertEquals(200, r.status());
            assertEquals("close", r.headers().get("connection"));
            assertTrue(c.closedByProxy());
        }
        assertEquals(1, value(REACHED));
    }

    @Test
    void withoutALimitTenRequestsShareOneConnection() throws Exception {
        InetSocketAddress address = start(b -> b.withMaxRequestsPerConnection(0));
        try (Client c = new Client(address)) {
            for (int i = 0; i < 10; i++) {
                assertNull(c.get(url("/" + i)).headers().get("connection"), "request " + i);
            }
        }
        assertEquals(0, value(REACHED));
    }

    @Test
    void anotherProtocolsLimitLeavesHttp1Alone() throws Exception {
        InetSocketAddress address = start(b -> b.onHttp2(p -> p.maxRequestsPerConnection(1))
                .onHttp3(p -> p.maxRequestsPerConnection(1).maxConnectionDuration(Duration.ofMillis(1))));
        try (Client c = new Client(address)) {
            for (int i = 0; i < 3; i++) {
                assertNull(c.get(url("/" + i)).headers().get("connection"), "request " + i);
            }
        }
        assertEquals(0, value(REACHED));
        assertEquals(0, value(DURATION));
    }

    @Test
    void anIdleConnectionClosesWhenItsDurationIsUp() throws Exception {
        InetSocketAddress address = start(b -> b.withMaxConnectionDuration(Duration.ofMillis(300)));
        long started = System.nanoTime();
        try (Client c = new Client(address)) {
            assertEquals(200, c.get(url("/one")).status());
            assertTrue(c.closedByProxy(), "the idle connection is closed");
            assertTrue(System.nanoTime() - started >= Duration.ofMillis(250).toNanos(), "not before its duration");
        }
        eventually("counted", () -> value(DURATION) == 1);
        assertEquals(0, value(REACHED));
        assertEquals(0, value(DRAIN_CLOSE));
    }

    @Test
    void aBusyConnectionFinishesItsExchangeWhenItsDurationIsUp() throws Exception {
        // drain_timeout (5 s by default) is far longer than the exchange takes after the duration.
        InetSocketAddress address = start(b -> b.withMaxConnectionDuration(Duration.ofMillis(300)));
        try (Client c = new Client(address)) {
            c.send(url("/slow"));
            assertTrue(slowArrived.await(10, TimeUnit.SECONDS));
            eventually("the duration to be up", () -> value(DURATION) == 1);
            release.countDown();
            Response r = c.read();
            assertEquals(200, r.status());
            assertEquals("done /slow", r.body());
            assertTrue(c.closedByProxy(), "closed after its exchange");
        }
        FlowRecord record = flows.await("the slow exchange", r -> r.responseCode() == 200);
        assertTrue(record.responseFlags().isEmpty(), record.responseFlags().toString());
    }

    @Test
    void theDrainTimeoutCutsOffAnExchangeThatOutlivesTheDuration() throws Exception {
        InetSocketAddress address = start(b -> b.withMaxConnectionDuration(Duration.ofMillis(200))
                .withDrainTimeout(Duration.ofMillis(300)));
        try (Client c = new Client(address)) {
            c.send(url("/slow"));
            assertTrue(slowArrived.await(10, TimeUnit.SECONDS));
            // Never released: the proxy closes the connection after the duration and the drain timeout.
            assertTrue(c.closedByProxy(), "cut off within the client's read timeout");
        }
        FlowRecord record = flows.await("the cut-off exchange", r -> r.responseFlags().contains(ResponseFlag.DURATION_TIMEOUT));
        assertEquals("max_connection_duration_reached", record.responseCodeDetails());
        assertFalse(record.responseFlags().contains(ResponseFlag.UPSTREAM_CONNECTION_TERMINATION)
                || record.responseFlags().contains(ResponseFlag.UPSTREAM_PROTOCOL_ERROR),
                "the proxy cut the server off, not the server: " + record.responseFlags());
        assertEquals(1, value(DURATION));
    }

    @Test
    void aDrainTimeoutOfZeroCutsOffTheExchangeWhenTheDurationIsUp() throws Exception {
        InetSocketAddress address = start(b -> b.withMaxConnectionDuration(Duration.ofMillis(300))
                .withDrainTimeout(Duration.ZERO));
        try (Client c = new Client(address)) {
            c.send(url("/slow"));
            assertTrue(slowArrived.await(10, TimeUnit.SECONDS));
            assertTrue(c.closedByProxy(), "cut off at once");
        }
        flows.await("the cut-off exchange", r -> r.responseFlags().contains(ResponseFlag.DURATION_TIMEOUT));
        assertEquals(1, value(DURATION));
    }

    @Test
    void aRetiredConnectionCountsOnceWhenTheProxyDrainsItToo() throws Exception {
        InetSocketAddress address = start(b -> b.withMaxRequestsPerConnection(2)
                .withDrainStrategy(DrainStrategy.IMMEDIATE));
        try (Client c = new Client(address)) {
            assertNull(c.get(url("/first")).headers().get("connection"));
            c.send(url("/slow"));
            assertTrue(slowArrived.await(10, TimeUnit.SECONDS));
            eventually("retired", () -> value(REACHED) == 1);
            // The drain finds the connection retired already: it does not count it again. (Long
            // enough not to cut the exchange off; stop() ends it.)
            CompletableFuture<Void> drain = CompletableFuture.runAsync(() -> proxy.drain(Duration.ofMinutes(1)));
            eventually("draining", () -> proxy.state() == ServerState.DRAINING);
            release.countDown();
            Response r = c.read();
            assertEquals("done /slow", r.body());
            assertEquals("close", r.headers().get("connection"));
            assertTrue(c.closedByProxy());
            proxy.stop();
            drain.get(10, TimeUnit.SECONDS);
        }
        assertEquals(1, value(REACHED));
        assertEquals(0, value(DRAIN_CLOSE));
        assertEquals(0, value(DURATION));
    }
}

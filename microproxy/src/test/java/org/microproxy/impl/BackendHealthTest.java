package org.microproxy.impl;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.net.ServerSocket;
import java.net.Socket;
import java.time.Duration;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.microproxy.AgentOptions;
import org.microproxy.HttpProxyServer;
import org.microproxy.MicroProxy;
import org.microproxy.ReverseProxyMode;
import org.microproxy.TestSupport;

/**
 * An agent's health checks of its target ({@link BackendHealth}): the thresholds, a probe that
 * takes too long, and the probe itself against real targets over HTTP/1.1 and h2c.
 */
class BackendHealthTest {

    private final List<AutoCloseable> closing = new CopyOnWriteArrayList<>();
    /** What the listener was told, in order. */
    private final List<Boolean> changes = new CopyOnWriteArrayList<>();

    @AfterEach
    void tearDown() throws Exception {
        for (int i = closing.size() - 1; i >= 0; i--) {
            try {
                closing.get(i).close();
            } catch (Exception e) {
                // next
            }
        }
    }

    private static AgentOptions.HealthCheck check(int unhealthy, int healthy) {
        return new AgentOptions.HealthCheck("/healthz", Duration.ofMillis(20), Duration.ofSeconds(5), unhealthy, healthy);
    }

    /** A probe answering with the statuses given, in turn (an exception for -1), then 200. */
    private static BackendHealth.Probe answers(Integer... statuses) {
        Deque<Integer> queue = new ArrayDeque<>(List.of(statuses));
        return timeout -> {
            Integer next;
            synchronized (queue) {
                next = queue.poll();
            }
            if (next == null) return 200;
            if (next < 0) throw new IOException("connection refused");
            return next;
        };
    }

    private BackendHealth health(AgentOptions.HealthCheck check, BackendHealth.Probe probe) {
        return new BackendHealth(check, probe, changes::add, "test");
    }

    // ---- thresholds ------------------------------------------------------------------------------

    @Test
    void aTargetStartsHealthyAndTurnsUnhealthyAtTheThresholdOnly() {
        BackendHealth health = health(check(3, 2), answers(500, 500, 500, 500));
        assertTrue(health.healthy(), "healthy before any check");
        assertFalse(health.check());
        assertFalse(health.check());
        assertTrue(health.healthy(), "two failures of three");
        assertEquals(List.of(), changes);
        assertFalse(health.check());
        assertFalse(health.healthy(), "the third failure in a row");
        assertEquals(List.of(false), changes);
        assertFalse(health.check());
        assertEquals(List.of(false), changes, "told once");
    }

    @Test
    void aPassBetweenFailuresStartsTheCountAgain() {
        BackendHealth health = health(check(2, 1), answers(500, 200, 500, 200, 500, 500));
        for (int i = 0; i < 4; i++) health.check();
        assertTrue(health.healthy(), "never two failures in a row");
        health.check();
        health.check();
        assertFalse(health.healthy());
        assertEquals(List.of(false), changes);
    }

    @Test
    void anUnhealthyTargetTurnsHealthyAfterThePassesInARow() {
        BackendHealth health = health(check(1, 3), answers(503, 200, 200, 500, 200, 200));
        health.check();
        assertFalse(health.healthy());
        health.check();
        health.check();
        health.check(); // a failure: the passes count again
        health.check();
        health.check();
        assertFalse(health.healthy(), "two passes in a row of three");
        assertTrue(health.check());
        assertTrue(health.healthy(), "the third pass in a row");
        assertEquals(List.of(false, true), changes);
    }

    @Test
    void onlyA2xxPasses() {
        BackendHealth health = health(check(1, 1), answers());
        AtomicInteger status = new AtomicInteger();
        BackendHealth byStatus = health(check(1, 1), timeout -> status.get());
        for (int s : new int[] {200, 204, 299}) {
            status.set(s);
            assertTrue(byStatus.check(), s + " passes");
        }
        for (int s : new int[] {101, 199, 301, 404, 500, 503}) {
            status.set(s);
            assertFalse(byStatus.check(), s + " fails");
        }
        assertTrue(health.check());
    }

    @Test
    void anErrorIsAFailure() {
        BackendHealth health = health(check(2, 1), answers(-1, -1));
        health.check();
        health.check();
        assertFalse(health.healthy());
    }

    @Test
    void aProbeThatTakesLongerThanTheTimeoutIsAFailureAndIsInterrupted() throws Exception {
        CountDownLatch interrupted = new CountDownLatch(1);
        BackendHealth health = new BackendHealth(
                new AgentOptions.HealthCheck("/healthz", Duration.ofMillis(20), Duration.ofMillis(200), 1, 1),
                timeout -> {
                    try {
                        new CountDownLatch(1).await(30, TimeUnit.SECONDS);
                    } catch (InterruptedException e) {
                        interrupted.countDown();
                    }
                    return 200;
                }, changes::add, "test");
        long start = System.nanoTime();
        assertFalse(health.check(), "no answer in time");
        long took = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - start);
        assertTrue(took < 10_000, "the check gave up after its timeout, not the probe's 30 s: " + took + " ms");
        assertTrue(interrupted.await(10, TimeUnit.SECONDS), "the probe was interrupted");
        assertFalse(health.healthy());
        assertEquals(List.of(false), changes);
    }

    @Test
    void theLoopProbesEveryIntervalAndTellsTheListenerUntilStopped() throws Exception {
        AtomicInteger probes = new AtomicInteger();
        AtomicInteger status = new AtomicInteger(500);
        BackendHealth health = health(check(2, 2), timeout -> {
            probes.incrementAndGet();
            return status.get();
        });
        health.start();
        closing.add(health::stop);
        TestSupport.eventually("unhealthy", () -> !health.healthy());
        status.set(200);
        TestSupport.eventually("healthy again", health::healthy);
        assertEquals(List.of(false, true), changes);
        assertTrue(probes.get() >= 4, "probed again and again: " + probes.get());
        health.stop();
        status.set(500);
        // A probe that ends after the stop changes nothing the listener hears of.
        health.check();
        health.check();
        assertEquals(List.of(false, true), changes, "nothing more after stop");
    }

    @Test
    void aHealthCheckIsValidated() {
        Duration s = Duration.ofSeconds(1);
        assertThrows(IllegalArgumentException.class, () -> new AgentOptions.HealthCheck("healthz", s, s, 1, 1));
        assertThrows(IllegalArgumentException.class, () -> new AgentOptions.HealthCheck("/a b", s, s, 1, 1));
        assertThrows(IllegalArgumentException.class, () -> new AgentOptions.HealthCheck("/a\r\nX: y", s, s, 1, 1));
        assertThrows(IllegalArgumentException.class, () -> new AgentOptions.HealthCheck("/", Duration.ZERO, s, 1, 1));
        assertThrows(IllegalArgumentException.class, () -> new AgentOptions.HealthCheck("/", s, Duration.ofMillis(-1), 1, 1));
        assertThrows(IllegalArgumentException.class, () -> new AgentOptions.HealthCheck("/", s, s, 0, 1));
        assertThrows(IllegalArgumentException.class, () -> new AgentOptions.HealthCheck("/", s, s, 1, 0));
        assertThrows(NullPointerException.class, () -> new AgentOptions.HealthCheck(null, s, s, 1, 1));
        AgentOptions.HealthCheck ok = new AgentOptions.HealthCheck("/healthz?deep=1", s, s, 3, 2);
        AgentOptions options = AgentOptions.builder().relay(java.net.URI.create("https://relay.test")).backend("nb")
                .healthCheck("/healthz?deep=1", s, s, 3, 2).build();
        assertEquals(ok, options.healthCheck());
        assertEquals(ok, options.toBuilder().build().healthCheck());
        assertTrue(options.toString().contains("healthCheck=HealthCheck[path=/healthz?deep=1"), options.toString());
        assertEquals(null, AgentOptions.builder().relay(java.net.URI.create("https://relay.test")).backend("nb").build()
                .healthCheck(), "off by default");
    }

    // ---- the probe of a real target ----------------------------------------------------------------

    private DefaultHttpProxyServer server() {
        HttpProxyServer server = MicroProxy.bootstrap().withPort(0).start();
        closing.add(server::abort);
        return (DefaultHttpProxyServer) server;
    }

    /** An origin answering {@code status.get()} on /healthz, recording what it was asked. */
    private HttpServer origin(AtomicInteger status, AtomicReference<String> asked) {
        HttpServer origin = TestSupport.origin(exchange -> {
            asked.set(exchange.getRequestMethod() + " " + exchange.getRequestURI() + " host="
                    + exchange.getRequestHeaders().getFirst("Host") + " ua="
                    + exchange.getRequestHeaders().getFirst("User-Agent"));
            exchange.sendResponseHeaders(status.get(), -1);
            exchange.close();
        });
        closing.add(() -> origin.stop(0));
        return origin;
    }

    @Test
    void theHttpProbeGetsThePathFromTheTarget() throws Exception {
        AtomicInteger status = new AtomicInteger(204);
        AtomicReference<String> asked = new AtomicReference<>();
        HttpServer origin = origin(status, asked);
        ReverseProxyMode target = ReverseProxyMode.parse("http://127.0.0.1:" + origin.getAddress().getPort());
        BackendHealth.Probe probe = BackendHealth.http(server(), target, "/healthz?x=1");
        assertEquals(204, probe.probe(Duration.ofSeconds(5)));
        assertEquals("GET /healthz?x=1 host=127.0.0.1:" + origin.getAddress().getPort() + " ua="
                + BackendHealth.USER_AGENT, asked.get());
        status.set(500);
        assertEquals(500, probe.probe(Duration.ofSeconds(5)));
    }

    @Test
    void theH2cProbeSpeaksHttp2WithPriorKnowledge() throws Exception {
        AtomicInteger status = new AtomicInteger(200);
        AtomicReference<String> asked = new AtomicReference<>();
        HttpServer origin = origin(status, asked);
        // An h2c-only target: a reverse proxy to the origin that speaks HTTP/2 with prior knowledge alone.
        HttpProxyServer h2c = MicroProxy.bootstrap().withPort(0).withHttp2CleartextOnly(true)
                .withReverseProxy("http://127.0.0.1:" + origin.getAddress().getPort()).start();
        closing.add(h2c::abort);
        ReverseProxyMode target = ReverseProxyMode.parse("h2c://127.0.0.1:" + h2c.getListenAddress().getPort());
        BackendHealth.Probe probe = BackendHealth.http(server(), target, "/healthz");
        assertEquals(200, probe.probe(Duration.ofSeconds(5)));
        assertTrue(asked.get().startsWith("GET /healthz "), asked.get());
        status.set(503);
        assertEquals(503, probe.probe(Duration.ofSeconds(5)));
    }

    @Test
    void aTargetThatAcceptsButNeverAnswersFailsTheCheckWithinItsTimeout() throws Exception {
        ServerSocket silent = new ServerSocket(0, 50, TestSupport.LOOPBACK);
        closing.add(silent);
        List<Socket> held = new CopyOnWriteArrayList<>();
        Thread.ofVirtual().start(() -> {
            try {
                while (true) {
                    Socket s = silent.accept();
                    held.add(s);
                    closing.add(s);
                }
            } catch (IOException e) {
                // closed
            }
        });
        ReverseProxyMode target = ReverseProxyMode.parse("http://127.0.0.1:" + silent.getLocalPort());
        AgentOptions.HealthCheck check = new AgentOptions.HealthCheck("/healthz", Duration.ofMillis(20),
                Duration.ofMillis(300), 1, 1);
        BackendHealth health = new BackendHealth(check, BackendHealth.http(server(), target, "/healthz"), changes::add,
                "test");
        long start = System.nanoTime();
        assertFalse(health.check());
        assertTrue(TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - start) < 10_000);
        assertFalse(health.healthy());
        TestSupport.eventually("the probe's connection", () -> held.size() == 1);
    }

    @Test
    void aRefusedConnectionFailsTheCheck() throws Exception {
        int port;
        try (ServerSocket s = new ServerSocket(0, 1, TestSupport.LOOPBACK)) {
            port = s.getLocalPort();
        }
        BackendHealth health = health(check(1, 1),
                BackendHealth.http(server(), ReverseProxyMode.parse("http://127.0.0.1:" + port), "/healthz"));
        assertFalse(health.check());
        assertEquals(List.of(false), changes);
    }
}

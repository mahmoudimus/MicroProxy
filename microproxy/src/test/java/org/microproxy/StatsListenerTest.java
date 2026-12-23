package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.sun.net.httpserver.HttpServer;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.UncheckedIOException;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.microproxy.stats.StatsFormatter;
import org.microproxy.stats.StatsRegistry;

/** The read-only stats listener: its paths, extra paths, readiness and liveness, and what it refuses. */
class StatsListenerTest {

    private static final HttpClient HTTP = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(10)).build();
    private static final InetSocketAddress ANY_LOOPBACK_PORT = new InetSocketAddress(TestSupport.LOOPBACK, 0);
    private static final Map<String, String> ACTUATOR = Map.of("/metrics", "/stats/prometheus",
            "/health", "/ready", "/health/liveness", "/live", "/health/readiness", "/ready");

    private HttpServer origin;
    private HttpProxyServer proxy;

    @BeforeEach
    void startOrigin() {
        origin = TestSupport.origin(TestSupport.fixed(200, "done"));
    }

    @AfterEach
    void tearDown() {
        if (proxy != null) proxy.abort();
        origin.stop(0);
    }

    private static HttpProxyServerBootstrap withStats() {
        return TestBootstrap.bootstrap().withPort(0).withStatsListener(ANY_LOOPBACK_PORT);
    }

    private HttpResponse<String> stats(String method, String path) throws Exception {
        return send(proxy.getStatsListenerAddress(), method, path);
    }

    private static HttpResponse<String> send(InetSocketAddress a, String method, String path) throws Exception {
        return HTTP.send(HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + a.getPort() + path))
                .timeout(Duration.ofSeconds(15)).method(method, HttpRequest.BodyPublishers.noBody()).build(),
                HttpResponse.BodyHandlers.ofString());
    }

    private HttpResponse<String> get(String path) throws Exception {
        return stats("GET", path);
    }

    @Test
    void servesOnlyTheStatsAndTheHealth() throws Exception {
        proxy = withStats().start();
        HttpResponse<String> index = get("/");
        assertEquals(200, index.statusCode());
        assertTrue(index.body().startsWith("stats listener paths are:\n"), index.body());
        for (String path : List.of("/stats", "/stats/prometheus", "/ready", "/live")) {
            assertTrue(index.body().contains("  " + path + ": "), path + " in " + index.body());
        }
        for (String path : List.of("/server_info", "/config_dump", "/listeners", "/clusters", "/logging",
                "/healthcheck/fail", "/drain_listeners", "/quitquitquit")) {
            assertEquals(404, get(path).statusCode(), path);
            assertEquals(404, stats("POST", path).statusCode(), path);
        }
        HttpResponse<String> post = stats("POST", "/stats");
        assertEquals(405, post.statusCode());
        assertEquals("GET, HEAD", post.headers().firstValue("allow").orElse(null));
        assertEquals(ServerState.LIVE, proxy.state(), "nothing it answers changes the proxy");
        assertEquals(200, stats("HEAD", "/stats/prometheus").statusCode());
    }

    @Test
    void needsNoTokenWhenTheAdminListenerHasOne() throws Exception {
        proxy = withStats().withAdmin(ANY_LOOPBACK_PORT).withAdminToken("secret").start();
        assertEquals(401, send(proxy.getAdminAddress(), "GET", "/stats/prometheus").statusCode());
        HttpResponse<String> metrics = get("/stats/prometheus");
        assertEquals(200, metrics.statusCode());
        assertEquals(StatsFormatter.PROMETHEUS_CONTENT_TYPE, metrics.headers().firstValue("content-type").orElse(null));
    }

    @Test
    void extraPathsAnswerAsTheirTargets() throws Exception {
        proxy = withStats().withStatsListenerPaths(ACTUATOR).start();
        TestSupport.get(TestSupport.client(proxy), TestSupport.url(origin, "/"));
        HttpResponse<String> metrics = get("/metrics");
        assertEquals(200, metrics.statusCode());
        assertEquals(StatsFormatter.PROMETHEUS_CONTENT_TYPE, metrics.headers().firstValue("content-type").orElse(null));
        assertTrue(metrics.body().contains("http_downstream_cx_total"), metrics.body());
        assertEquals(get("/stats/prometheus?filter=downstream_cx_total").body(),
                get("/metrics?filter=downstream_cx_total").body(), "the query carries over");
        assertEquals("LIVE\n", get("/health/readiness").body());
        assertEquals("LIVE\n", get("/health").body());
        assertEquals("ALIVE\n", get("/health/liveness").body());
        assertTrue(get("/").body().contains("  /metrics: as /stats/prometheus\n"));
    }

    @Test
    void extraPathsAreChecked() {
        HttpProxyServerBootstrap b = TestBootstrap.bootstrap();
        assertThrows(IllegalArgumentException.class, () -> b.withStatsListenerPaths(Map.of("metrics", "/stats")));
        assertThrows(IllegalArgumentException.class, () -> b.withStatsListenerPaths(Map.of("/ready", "/live")));
        assertThrows(IllegalArgumentException.class, () -> b.withStatsListenerPaths(Map.of("/", "/live")));
        assertThrows(IllegalArgumentException.class, () -> b.withStatsListenerPaths(Map.of("/quit", "/quitquitquit")));
    }

    @Test
    void theReadinessCheckGatesReadyOnBothListenersButNotLive() throws Exception {
        AtomicBoolean ready = new AtomicBoolean();
        proxy = withStats().withAdmin(ANY_LOOPBACK_PORT).withReadinessCheck(ready::get).start();
        assertEquals(503, get("/ready").statusCode());
        assertEquals("NOT_READY\n", get("/ready").body());
        assertEquals("NOT_READY\n", send(proxy.getAdminAddress(), "GET", "/ready").body());
        assertEquals(200, get("/live").statusCode());
        assertEquals(ServerState.LIVE, proxy.state());

        ready.set(true);
        assertEquals("LIVE\n", get("/ready").body());
        assertEquals("LIVE\n", send(proxy.getAdminAddress(), "GET", "/ready").body());
    }

    @Test
    void aReadinessCheckThatThrowsIsNotReady() throws Exception {
        proxy = withStats().withReadinessCheck(() -> {
            throw new IllegalStateException("boom");
        }).start();
        assertEquals("NOT_READY\n", get("/ready").body());
        assertEquals(200, get("/live").statusCode());
    }

    @Test
    void aDrainingProxyIsAliveButNotReady() throws Exception {
        proxy = withStats().start();
        proxy.stopListeners();
        assertEquals("DRAINING\n", get("/ready").body());
        HttpResponse<String> live = get("/live");
        assertEquals(200, live.statusCode(), "a liveness probe must not restart a proxy finishing its exchanges");
        assertEquals("ALIVE\n", live.body());
    }

    @Test
    void probesOpenNoConnectionToTheProxy() throws Exception {
        proxy = withStats().start();
        for (int i = 0; i < 5; i++) {
            assertEquals(200, get("/live").statusCode());
            assertEquals(200, get("/ready").statusCode());
        }
        String counts = get("/stats?filter=downstream_cx_total").body();
        assertTrue(counts.contains("downstream_cx_total: "), counts);
        for (String line : counts.split("\n")) {
            assertTrue(line.endsWith(": 0"), "a probe counts no downstream connection: " + line);
        }
    }

    @Test
    void aRequestBodyIsNeverRead() throws Exception {
        proxy = withStats().start();
        try (Socket socket = new Socket(TestSupport.LOOPBACK, proxy.getStatsListenerAddress().getPort())) {
            socket.setSoTimeout(10_000);
            OutputStream out = socket.getOutputStream();
            // Announces a gigabyte, sends a kilobyte: the answer must not wait for the rest.
            out.write(("POST /stats HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 1073741824\r\n\r\n")
                    .getBytes(StandardCharsets.US_ASCII));
            out.write(new byte[1024]);
            out.flush();
            String status = statusLine(socket.getInputStream());
            assertTrue(status.startsWith("HTTP/1.1 405"), status);
        }
        assertEquals(200, get("/ready").statusCode(), "it still answers");
    }

    @Test
    void aStatsListenerThatCannotBindStopsTheStartAndReleasesTheAdminListener() throws Exception {
        int adminPort;
        try (ServerSocket free = new ServerSocket(0, 50, TestSupport.LOOPBACK)) {
            adminPort = free.getLocalPort();
        }
        try (ServerSocket taken = new ServerSocket(0, 50, TestSupport.LOOPBACK)) {
            HttpProxyServerBootstrap b = TestBootstrap.bootstrap().withPort(0)
                    .withAdmin(new InetSocketAddress(TestSupport.LOOPBACK, adminPort))
                    .withStatsListener(new InetSocketAddress(TestSupport.LOOPBACK, taken.getLocalPort()));
            UncheckedIOException e = assertThrows(UncheckedIOException.class, b::start);
            assertTrue(e.getMessage().contains("stats listener"), e.getMessage());
        }
        try (ServerSocket again = new ServerSocket()) {
            again.bind(new InetSocketAddress(TestSupport.LOOPBACK, adminPort));
        }
    }

    /**
     * A start that fails (the stats listener's port, or the proxy's, taken) on an interrupted
     * thread leaves it interrupted: stopping the admin listener that had started does not take
     * the interrupt.
     */
    @org.junit.jupiter.params.ParameterizedTest
    @org.junit.jupiter.params.provider.ValueSource(strings = {"stats port taken", "proxy port taken", "upstream is itself"})
    void aStartThatFailsKeepsTheInterrupt(String failure) throws Exception {
        int free;
        try (ServerSocket socket = new ServerSocket(0, 1, TestSupport.LOOPBACK)) {
            free = socket.getLocalPort();
        }
        try (ServerSocket taken = new ServerSocket(0, 50, TestSupport.LOOPBACK)) {
            HttpProxyServerBootstrap b = TestBootstrap.bootstrap()
                    .withAdmin(new InetSocketAddress(TestSupport.LOOPBACK, 0));
            b = switch (failure) {
                case "stats port taken" ->
                    b.withPort(0).withStatsListener(new InetSocketAddress(TestSupport.LOOPBACK, taken.getLocalPort()));
                case "proxy port taken" -> b.withAddress(new InetSocketAddress(TestSupport.LOOPBACK, taken.getLocalPort()));
                default -> b.withPort(free).withAllowLocalOnly(true).withReverseProxy("http://127.0.0.1:" + free);
            };
            HttpProxyServerBootstrap bootstrap = b;
            java.util.concurrent.atomic.AtomicReference<String> outcome = new java.util.concurrent.atomic.AtomicReference<>();
            Thread starting = Thread.ofPlatform().start(() -> {
                Thread.currentThread().interrupt();
                try {
                    bootstrap.start().abort();
                    outcome.set("started");
                } catch (RuntimeException e) {
                    outcome.set(Thread.interrupted() ? "failed, still interrupted" : "failed: " + e);
                }
            });
            starting.join();
            assertEquals("failed, still interrupted", outcome.get());
        }
    }

    /** Filters whose search never ends where every way to match is tried in turn. */
    private static final List<String> COSTLY_FILTERS = List.of("(([a-z_.0-9]+)+)+!",
            "(?:(?:(?:(?:){1000}){1000}){1000}){1000}!", "\\z" + "(?:|)".repeat(60) + "^");

    private static String filter(String regex) {
        return "/stats?filter=" + URLEncoder.encode(regex, StandardCharsets.UTF_8);
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void aCostlyFilterIsAnsweredAndTheHealthMeanwhile(boolean admin) throws Exception {
        proxy = (admin ? TestBootstrap.bootstrap().withPort(0).withAdmin(ANY_LOOPBACK_PORT) : withStats()).start();
        InetSocketAddress a = admin ? proxy.getAdminAddress() : proxy.getStatsListenerAddress();
        List<CompletableFuture<HttpResponse<String>>> answers = new ArrayList<>();
        for (int i = 0; i < 2; i++) {
            for (String costly : COSTLY_FILTERS) {
                answers.add(HTTP.sendAsync(HttpRequest.newBuilder(
                        URI.create("http://127.0.0.1:" + a.getPort() + filter(costly))).build(),
                        HttpResponse.BodyHandlers.ofString()));
            }
        }
        assertEquals("LIVE\n", send(a, "GET", "/ready").body());
        assertEquals("ALIVE\n", send(a, "GET", "/live").body());
        for (CompletableFuture<HttpResponse<String>> answer : answers) {
            HttpResponse<String> r = answer.get(15, TimeUnit.SECONDS);
            // (A machine that is busy may take too long for the last of them, which says so.)
            assertTrue(r.statusCode() == 200 && r.body().isEmpty() || r.statusCode() == 503, r.body());
        }
    }

    @Test
    void aFilterTooLongOrTooDeeplyNestedIsRefused() throws Exception {
        proxy = withStats().start();
        for (String regex : List.of("a".repeat(1025), "(".repeat(200) + "a" + "|x)*".repeat(200),
                "(".repeat(500) + "a" + "|x)*".repeat(500))) {
            HttpResponse<String> r = get(filter(regex));
            assertEquals(400, r.statusCode(), r.body());
            assertTrue(r.body().startsWith("invalid regex in filter: "), r.body());
        }
        assertEquals("server.live: 1\n", get(filter("^server\\.live$")).body());
    }

    /** The time runs from the request's arrival, and no answer blames a filter that did not take it: here a gauge does. */
    @Test
    void aFilteredDumpThatTakesTooLongIsUnavailable() throws Exception {
        StatsRegistry registry = StatsRegistry.create();
        registry.gauge("a.slow", "", () -> {
            long until = System.nanoTime() + 2_100_000_000L;
            while (System.nanoTime() - until < 0) Thread.onSpinWait();
            return 1;
        });
        proxy = TestBootstrap.bootstrap().withPort(0).withStats(registry).withStatsListener(ANY_LOOPBACK_PORT).start();
        // (The second: read last, by which time the names have been looked at.)
        for (String path : List.of(filter("server"), "/stats/prometheus?filter=slow")) {
            HttpResponse<String> r = get(path);
            assertEquals(503, r.statusCode(), r.body());
            assertEquals("the stats were not ready within 2 s: the listener is busy, or the filter costly\n", r.body());
        }
        assertEquals(200, get("/stats").statusCode(), "without a filter it takes what it takes");
    }

    /** Dumps past those that may wait are refused at once, and those whose turn comes too late when it does. */
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void theDumpsThatWaitAreFewAndWaitNotLong(boolean admin) throws Exception {
        StatsRegistry registry = StatsRegistry.create();
        CountDownLatch go = new CountDownLatch(1);
        CountDownLatch reading = new CountDownLatch(2);
        registry.gauge("test.waits", "", () -> {
            reading.countDown();
            try {
                go.await();
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            return 1;
        });
        HttpProxyServerBootstrap b = TestBootstrap.bootstrap().withPort(0).withStats(registry);
        proxy = (admin ? b.withAdmin(ANY_LOOPBACK_PORT).withAdminToken("t") : b.withStatsListener(ANY_LOOPBACK_PORT)).start();
        InetSocketAddress a = admin ? proxy.getAdminAddress() : proxy.getStatsListenerAddress();
        HttpRequest dump = HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + a.getPort() + "/stats"))
                .header("Authorization", "Bearer t").build();
        List<CompletableFuture<HttpResponse<String>>> made = new ArrayList<>();
        List<CompletableFuture<HttpResponse<String>>> others = new ArrayList<>();
        try {
            for (int i = 0; i < 2; i++) made.add(HTTP.sendAsync(dump, HttpResponse.BodyHandlers.ofString()));
            assertTrue(reading.await(15, TimeUnit.SECONDS), "two are made at once");
            for (int i = 0; i < 16 + 5; i++) others.add(HTTP.sendAsync(dump, HttpResponse.BodyHandlers.ofString()));
            TestSupport.eventually("five refused at once", () -> others.stream().filter(o -> o.isDone()
                    && o.join().statusCode() == 503 && o.join().body().startsWith("too many requests")).count() == 5);
            if (admin) assertEquals(401, send(a, "GET", "/stats").statusCode(), "who has no token does not wait");
            for (String bad : List.of(filter("("), "/stats/prometheus?filter=%28", "/stats?format=none")) {
                HttpResponse<String> r = HTTP.send(HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + a.getPort() + bad))
                        .header("Authorization", "Bearer t").build(), HttpResponse.BodyHandlers.ofString());
                assertEquals(400, r.statusCode(), "nor does one that is not valid: " + r.body());
            }
            Thread.sleep(2_500); // until the others have waited too long
        } finally {
            go.countDown();
        }
        for (CompletableFuture<HttpResponse<String>> m : made) assertEquals(200, m.get(15, TimeUnit.SECONDS).statusCode());
        for (CompletableFuture<HttpResponse<String>> o : others) {
            HttpResponse<String> r = o.get(15, TimeUnit.SECONDS);
            assertEquals(503, r.statusCode(), r.body());
            assertTrue(r.body().startsWith("the stats were not ready within 2 s: ")
                    || r.body().startsWith("too many requests for the stats wait: "), r.body());
        }
    }

    /** Dumps that take their time (here, ones that read a gauge that waits) keep no health check waiting. */
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void theHealthIsAnsweredWhileDumpsAreMade(boolean admin) throws Exception {
        StatsRegistry registry = StatsRegistry.create();
        CountDownLatch go = new CountDownLatch(1);
        CountDownLatch reading = new CountDownLatch(1);
        registry.gauge("test.waits", "", () -> {
            reading.countDown();
            try {
                go.await();
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            return 1;
        });
        HttpProxyServerBootstrap b = TestBootstrap.bootstrap().withPort(0).withStats(registry);
        proxy = (admin ? b.withAdmin(ANY_LOOPBACK_PORT) : b.withStatsListener(ANY_LOOPBACK_PORT)
                .withStatsListenerPaths(ACTUATOR)).start();
        InetSocketAddress a = admin ? proxy.getAdminAddress() : proxy.getStatsListenerAddress();
        List<CompletableFuture<HttpResponse<String>>> dumps = new ArrayList<>();
        try {
            for (int i = 0; i < 8; i++) {
                String path = i % 2 == 0 ? "/stats" : admin ? "/stats/prometheus" : "/metrics";
                dumps.add(HTTP.sendAsync(HttpRequest.newBuilder(
                        URI.create("http://127.0.0.1:" + a.getPort() + path)).build(), HttpResponse.BodyHandlers.ofString()));
            }
            assertTrue(reading.await(15, TimeUnit.SECONDS));
            for (int i = 0; i < 3; i++) {
                assertEquals("LIVE\n", send(a, "GET", "/ready").body());
                assertEquals("ALIVE\n", send(a, "GET", admin || i > 0 ? "/live" : "/health/liveness").body());
            }
        } finally {
            go.countDown();
        }
        for (CompletableFuture<HttpResponse<String>> dump : dumps) {
            HttpResponse<String> r = dump.get(15, TimeUnit.SECONDS);
            assertEquals(200, r.statusCode());
            assertTrue(r.body().contains("waits"), r.body());
        }
    }

    @Test
    void stoppingClosesIt() throws Exception {
        proxy = withStats().start();
        InetSocketAddress a = proxy.getStatsListenerAddress();
        proxy.stop();
        assertNull(proxy.getStatsListenerAddress());
        assertThrows(java.io.IOException.class, () -> send(a, "GET", "/ready"));
    }

    @Test
    void theFlagsAndPropertiesConfigureIt(@TempDir Path dir) throws Exception {
        Path props = dir.resolve("p.properties");
        Files.writeString(props, "port=0\nstats_address=127.0.0.1:0\n"
                + "stats_paths=/metrics=/stats/prometheus, /health/liveness=/live\n");
        proxy = TestBootstrap.bootstrapFromFile(props).start();
        assertEquals(200, get("/metrics").statusCode());
        assertEquals("ALIVE\n", get("/health/liveness").body());
        assertEquals(Map.of("/metrics", "/stats/prometheus", "/health/liveness", "/live"),
                Launcher.statsPaths("/metrics=/stats/prometheus,/health/liveness=/live"));
        assertThrows(IllegalArgumentException.class, () -> Launcher.statsPaths("/metrics"));
    }

    private static String statusLine(InputStream in) throws Exception {
        ByteArrayOutputStream line = new ByteArrayOutputStream();
        int c;
        while ((c = in.read()) >= 0 && c != '\n') line.write(c);
        return line.toString(StandardCharsets.US_ASCII).strip();
    }
}

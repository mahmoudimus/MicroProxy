package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.microproxy.MetricsAssertions.value;

import java.io.BufferedInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.PrintStream;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.URI;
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
import java.util.Optional;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import io.github.mahmoudimus.http2.ErrorCode;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.microproxy.RetryPolicy.Budget;
import org.microproxy.RetryPolicy.RetryOn;
import org.microproxy.stats.StatsRegistry;
import org.microproxy.tls.CertificateAuthorityMitmManager;

/**
 * The limits on retries in progress: Envoy's retry budget ({@link RetryPolicy#budget()}), a share
 * of the requests in progress to an upstream with a minimum, and the upstream's {@code
 * max_retries} circuit breaker. A retry either refuses is not sent: the attempt's response
 * stands, with {@code UO} and {@code upstream_rq_retry_overflow}. Also a request's own retry
 * policy ({@link HttpFilters#retryPolicy()}), and the budget's settings from the CLI, properties
 * and {@code /config_dump}.
 */
class RetryBudgetTest {

    private final List<AutoCloseable> closeables = new ArrayList<>();
    private final RecordedFlows flows = new RecordedFlows();
    private final StatsRegistry stats = StatsRegistry.create();

    @AfterEach
    void tearDown() throws Exception {
        for (AutoCloseable c : closeables.reversed()) c.close();
    }

    // ---------------------------------------------------------------------------------------
    // An origin whose first wave of requests fails together, and whose retries wait
    // ---------------------------------------------------------------------------------------

    /**
     * An HTTP/1.1 origin, one request per connection. Its first {@code wave} requests wait until
     * all of them have arrived, then each gets {@code 503}: every request is in progress when its
     * retry is decided. Later requests (the retries) wait for {@link #releaseRetries()}, then get
     * {@code 200}, so every retry stays in progress until the test lets it end. A path starting
     * with {@code /once} is outside the waves: its first request gets {@code 503} at once, and
     * the ones after it {@code 200}.
     */
    final class Origin implements AutoCloseable {
        final ServerSocket server = new ServerSocket(0, 100, TestSupport.LOOPBACK);
        final AtomicInteger arrivals = new AtomicInteger();
        private final java.util.Set<String> seen = java.util.concurrent.ConcurrentHashMap.newKeySet();
        private final int wave;
        private final CountDownLatch firstWave;
        private final CountDownLatch retries = new CountDownLatch(1);

        Origin(int wave) throws IOException {
            this.wave = wave;
            this.firstWave = new CountDownLatch(wave);
            closeables.add(this);
            Thread.ofVirtual().start(() -> {
                while (!server.isClosed()) {
                    try {
                        Socket s = server.accept();
                        Thread.ofVirtual().start(() -> serve(s));
                    } catch (IOException e) {
                        return;
                    }
                }
            });
        }

        private void serve(Socket s) {
            try (s) {
                InputStream in = new BufferedInputStream(s.getInputStream());
                String requestLine = line(in);
                if (requestLine == null) return;
                for (String header = line(in); header != null && !header.isEmpty(); header = line(in)) {
                    // the headers: the requests have no body
                }
                String path = URI.create(requestLine.split(" ")[1]).getPath();
                int n = arrivals.getAndIncrement();
                if (path.startsWith("/once")) {
                    respond(s.getOutputStream(), seen.add(path) ? 503 : 200);
                } else if (n < wave) {
                    firstWave.countDown();
                    if (!firstWave.await(20, TimeUnit.SECONDS)) return;
                    respond(s.getOutputStream(), 503);
                } else {
                    if (!retries.await(20, TimeUnit.SECONDS)) return;
                    respond(s.getOutputStream(), 200);
                }
            } catch (IOException | InterruptedException ignored) {
                // a test origin
            }
        }

        void releaseRetries() {
            retries.countDown();
        }

        String url(String path) {
            return "http://127.0.0.1:" + server.getLocalPort() + path;
        }

        @Override
        public void close() throws IOException {
            retries.countDown();
            server.close();
        }
    }

    private static String line(InputStream in) throws IOException {
        StringBuilder sb = new StringBuilder();
        int b;
        while ((b = in.read()) >= 0 && b != '\n') {
            if (b != '\r') sb.append((char) b);
        }
        return b < 0 && sb.isEmpty() ? null : sb.toString();
    }

    private static void respond(OutputStream out, int status) throws IOException {
        byte[] body = Integer.toString(status).getBytes(StandardCharsets.US_ASCII);
        out.write(("HTTP/1.1 " + status + " Scripted\r\nContent-Length: " + body.length + "\r\nConnection: close\r\n\r\n")
                .getBytes(StandardCharsets.US_ASCII));
        out.write(body);
        out.flush();
    }

    /** What a {@link #scripted} origin does with a request for {@code path}, the {@code n}th for it (from 0). */
    @FunctionalInterface
    interface Script {
        void serve(String path, int n, Socket socket, OutputStream out) throws Exception;
    }

    /** An HTTP/1.1 origin, one request per connection, that answers as {@code script} says. */
    private TestSupport.RawServer scripted(Script script) {
        Map<String, AtomicInteger> seen = new java.util.concurrent.ConcurrentHashMap<>();
        TestSupport.RawServer origin = TestSupport.rawServer(s -> {
            InputStream in = new BufferedInputStream(s.getInputStream());
            String head = TestSupport.readUntil(in, "\r\n\r\n");
            if (!head.endsWith("\r\n\r\n")) return;
            String path = URI.create(head.split(" ", 3)[1]).getPath();
            script.serve(path, seen.computeIfAbsent(path, k -> new AtomicInteger()).getAndIncrement(), s,
                    s.getOutputStream());
        });
        closeables.add(origin);
        return origin;
    }

    private static String url(TestSupport.RawServer origin, String path) {
        return "http://127.0.0.1:" + origin.port() + path;
    }

    // ---------------------------------------------------------------------------------------
    // The proxy and its clients
    // ---------------------------------------------------------------------------------------

    private HttpProxyServer start(HttpProxyServerBootstrap bootstrap) {
        return startUncounted(bootstrap.withStats(stats).plusActivityTracker(flows));
    }

    /** Starts a proxy without the test's stats and flow records. */
    private HttpProxyServer startUncounted(HttpProxyServerBootstrap bootstrap) {
        HttpProxyServer proxy = bootstrap.withPort(0).withConnectTimeout(5_000).start();
        closeables.add(proxy::abort);
        return proxy;
    }

    /** Retries {@code 5xx} once, without waiting. */
    private static RetryPolicy.Builder retry5xx() {
        return RetryPolicy.builder().retryOn(RetryOn.FIVE_XX).backoff(RetryBackoff.none());
    }

    /** Sends {@code count} requests for {@code url} at once, each on a connection of its own. */
    private List<CompletableFuture<HttpResponse<String>>> sendAll(HttpProxyServer proxy, String url, int count) {
        HttpClient client = TestSupport.client(proxy);
        closeables.add(client::close);
        List<CompletableFuture<HttpResponse<String>>> sent = new ArrayList<>();
        for (int i = 0; i < count; i++) {
            sent.add(client.sendAsync(HttpRequest.newBuilder(URI.create(url)).timeout(Duration.ofSeconds(30)).build(),
                    HttpResponse.BodyHandlers.ofString()));
        }
        return sent;
    }

    private HttpResponse<String> get(HttpProxyServer proxy, String url) throws Exception {
        return sendAll(proxy, url, 1).getFirst().get(30, TimeUnit.SECONDS);
    }

    private static long done(List<CompletableFuture<HttpResponse<String>>> sent, int status) {
        return sent.stream().filter(f -> f.isDone() && !f.isCompletedExceptionally() && f.join().statusCode() == status)
                .count();
    }

    private static List<Integer> statuses(List<CompletableFuture<HttpResponse<String>>> sent) throws Exception {
        List<Integer> out = new ArrayList<>();
        for (CompletableFuture<HttpResponse<String>> f : sent) out.add(f.get(30, TimeUnit.SECONDS).statusCode());
        out.sort(null);
        return out;
    }

    private long stat(String name) {
        return value(stats, "cluster.direct." + name);
    }

    private long overflowedRecords() {
        return flows.records.stream().filter(r -> r.responseFlags().contains(ResponseFlag.UPSTREAM_OVERFLOW)).count();
    }

    /**
     * Sends {@code concurrent} requests that all fail together, waits for {@code refused} of them
     * to get their {@code 503} while the retries are held, then lets the retries end: the
     * statuses, sorted.
     */
    private List<Integer> failTogether(HttpProxyServer proxy, Origin origin, int concurrent, int retried)
            throws Exception {
        List<CompletableFuture<HttpResponse<String>>> sent = sendAll(proxy, origin.url("/fail"), concurrent);
        int refused = concurrent - retried;
        TestSupport.eventually(refused + " refused retries answered 503", () -> done(sent, 503) == refused);
        TestSupport.eventually("the " + retried + " retries at the origin",
                () -> origin.arrivals.get() == concurrent + retried);
        assertEquals(retried, stat("upstream_rq_retry"), "retries sent while they are in progress");
        origin.releaseRetries();
        List<Integer> statuses = statuses(sent);
        assertEquals(concurrent + retried, origin.arrivals.get(), "no retry once others ended");
        return statuses;
    }

    private static List<Integer> sorted(int ok, int refused) {
        List<Integer> out = new ArrayList<>();
        for (int i = 0; i < ok; i++) out.add(200);
        for (int i = 0; i < refused; i++) out.add(503);
        return out;
    }

    // ---------------------------------------------------------------------------------------
    // The retry budget
    // ---------------------------------------------------------------------------------------

    @Test
    void aTwentyPercentBudgetRetriesTwoOfTenRequestsFailingTogether() throws Exception {
        Origin origin = new Origin(10);
        HttpProxyServer proxy = start(TestBootstrap.bootstrap().withRetryPolicy(retry5xx().budget(20, 0).build()));
        assertEquals(sorted(2, 8), failTogether(proxy, origin, 10, 2));
        assertEquals(2, stat("upstream_rq_retry"));
        assertEquals(8, stat("upstream_rq_retry_overflow"));
        assertEquals(2, stat("upstream_rq_retry_success"));
        assertEquals(0, stat("upstream_rq_retry_limit_exceeded"));
        TestSupport.eventually("ten records", () -> flows.records.size() == 10);
        assertEquals(8, overflowedRecords(), flows.records.toString());
        for (FlowRecord r : flows.records) {
            assertFalse(r.responseFlags().contains(ResponseFlag.UPSTREAM_RETRY_LIMIT_EXCEEDED), r.toString());
            assertEquals(r.responseCode() == 503, r.responseFlags().contains(ResponseFlag.UPSTREAM_OVERFLOW), r.toString());
        }
    }

    @Test
    void theMinimumRetryConcurrencyHoldsWhereTheShareIsSmaller() throws Exception {
        // 20% of 4 requests in progress is 0 retries; the minimum of 3 lets 3 through, and no more.
        Origin origin = new Origin(4);
        HttpProxyServer proxy = start(TestBootstrap.bootstrap().withRetryPolicy(retry5xx().budget(Budget.defaults()).build()));
        assertEquals(sorted(3, 1), failTogether(proxy, origin, 4, 3));
        assertEquals(1, stat("upstream_rq_retry_overflow"));
        TestSupport.eventually("four records", () -> flows.records.size() == 4);
        assertEquals(1, overflowedRecords());
    }

    @Test
    void withoutABudgetEveryRequestFailingTogetherIsRetried() throws Exception {
        Origin origin = new Origin(10);
        HttpProxyServer proxy = start(TestBootstrap.bootstrap().withRetryPolicy(retry5xx().build()));
        assertEquals(sorted(10, 0), failTogether(proxy, origin, 10, 10));
        assertEquals(0, stat("upstream_rq_retry_overflow"));
    }

    @Test
    void aRetryEndsItsShareOfTheBudget() throws Exception {
        // A budget that allows one retry at a time: each request in turn gets one.
        Origin origin = new Origin(0);
        HttpProxyServer proxy = start(TestBootstrap.bootstrap().withRetryPolicy(retry5xx().budget(0, 1).build()));
        assertEquals(200, get(proxy, origin.url("/once")).statusCode());
        assertEquals(200, get(proxy, origin.url("/once/again")).statusCode());
        assertEquals(4, origin.arrivals.get());
        assertEquals(2, stat("upstream_rq_retry"));
        assertEquals(0, stat("upstream_rq_retry_overflow"));
    }

    @Test
    void aBudgetOfNothingRefusesEveryRetry() throws Exception {
        Origin origin = new Origin(0);
        HttpProxyServer proxy = start(TestBootstrap.bootstrap().withRetryPolicy(retry5xx().budget(0, 0).build()));
        HttpResponse<String> response = get(proxy, origin.url("/once"));
        assertEquals(503, response.statusCode());
        assertEquals("503", response.body(), "the server's own answer");
        assertEquals(1, origin.arrivals.get());
        assertEquals(0, stat("upstream_rq_retry"));
        assertEquals(1, stat("upstream_rq_retry_overflow"));
        FlowRecord r = flows.await("the 503 record", x -> x.responseCode() == 503);
        assertTrue(r.responseFlags().contains(ResponseFlag.UPSTREAM_OVERFLOW), r.toString());
        assertEquals("via_upstream", r.responseCodeDetails());
    }

    // ---------------------------------------------------------------------------------------
    // The max_retries circuit breaker
    // ---------------------------------------------------------------------------------------

    @Test
    void aMaxRetriesBreakerOfOneRetriesOneOfThreeRequestsFailingTogether() throws Exception {
        Origin origin = new Origin(3);
        HttpProxyServer proxy = start(TestBootstrap.bootstrap().withRetryPolicy(retry5xx().build())
                .withCircuitBreakers(CircuitBreakers.of(new CircuitBreakers.Thresholds(1024, 1024, 1024, 1))));
        List<CompletableFuture<HttpResponse<String>>> sent = sendAll(proxy, origin.url("/fail"), 3);
        TestSupport.eventually("2 refused retries answered 503", () -> done(sent, 503) == 2);
        TestSupport.eventually("the retry at the origin", () -> origin.arrivals.get() == 4);
        assertEquals(1, value(stats, "cluster.direct.circuit_breakers.default.rq_retry_open"),
                "open while the retry is in progress");
        origin.releaseRetries();
        assertEquals(sorted(1, 2), statuses(sent));
        assertEquals(1, stat("upstream_rq_retry"));
        assertEquals(2, stat("upstream_rq_retry_overflow"));
        TestSupport.eventually("the breaker closed", () -> value(stats,
                "cluster.direct.circuit_breakers.default.rq_retry_open") == 0);
        TestSupport.eventually("three records", () -> flows.records.size() == 3);
        assertEquals(2, overflowedRecords());
    }

    @Test
    void aMaxRetriesBreakerOfOneRetriesRequestsOneAfterAnother() throws Exception {
        Origin origin = new Origin(0);
        HttpProxyServer proxy = start(TestBootstrap.bootstrap().withRetryPolicy(retry5xx().numRetries(2).build())
                .withCircuitBreakers(CircuitBreakers.of(new CircuitBreakers.Thresholds(1024, 1024, 1024, 1))));
        assertEquals(200, get(proxy, origin.url("/once")).statusCode());
        assertEquals(200, get(proxy, origin.url("/once/next")).statusCode());
        assertEquals(2, stat("upstream_rq_retry"));
        assertEquals(0, stat("upstream_rq_retry_overflow"));
        assertEquals(0, value(stats, "cluster.direct.circuit_breakers.default.rq_retry_open"));
    }

    @Test
    void aMaxRetriesBreakerOfZeroRefusesEveryRetry() throws Exception {
        Origin origin = new Origin(0);
        HttpProxyServer proxy = start(TestBootstrap.bootstrap().withRetryPolicy(retry5xx().build())
                .withCircuitBreakers(CircuitBreakers.of(new CircuitBreakers.Thresholds(1024, 1024, 1024, 0))));
        assertEquals(503, get(proxy, origin.url("/once")).statusCode());
        assertEquals(1, stat("upstream_rq_retry_overflow"));
        assertEquals(0, stat("upstream_rq_retry"));
    }

    /**
     * Under {@code max_retries=0}, the retry {@code policy} would send after the first attempt at
     * {@code url} is refused: that attempt's failure ({@code status}) stands, with {@code UO} and
     * {@code upstream_rq_retry_overflow}, and the request goes to the origin once.
     */
    private void aMaxRetriesBreakerOfZeroRefusesTheRetryOf(String url, RetryPolicy policy, int status,
            AtomicInteger arrivals) throws Exception {
        HttpProxyServer proxy = start(TestBootstrap.bootstrap().withRetryPolicy(policy)
                .withCircuitBreakers(CircuitBreakers.of(new CircuitBreakers.Thresholds(1024, 1024, 1024, 0))));
        assertEquals(status, get(proxy, url).statusCode());
        assertEquals(0, stat("upstream_rq_retry"));
        assertEquals(1, stat("upstream_rq_retry_overflow"));
        if (arrivals != null) assertEquals(1, arrivals.get(), "sent once");
        FlowRecord r = flows.await("the " + status + " record", x -> x.responseCode() == status);
        assertTrue(r.responseFlags().contains(ResponseFlag.UPSTREAM_OVERFLOW), r.toString());
        assertEquals(0, retryOpen());
    }

    @Test
    void aMaxRetriesBreakerOfZeroRefusesTheRetryOfAConnectFailure() throws Exception {
        int port;
        try (ServerSocket closed = new ServerSocket(0, 1, TestSupport.LOOPBACK)) {
            port = closed.getLocalPort();
        }
        aMaxRetriesBreakerOfZeroRefusesTheRetryOf("http://127.0.0.1:" + port + "/refused",
                RetryPolicy.builder().retryOn(RetryOn.CONNECT_FAILURE).backoff(RetryBackoff.none()).build(), 502,
                null);
    }

    @Test
    void aMaxRetriesBreakerOfZeroRefusesTheRetryOfAReset() throws Exception {
        AtomicInteger arrivals = new AtomicInteger();
        TestSupport.RawServer origin = scripted((path, n, s, out) -> {
            arrivals.incrementAndGet();
            if (n == 0) {
                s.close();
            } else {
                TestSupport.write(out, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
            }
        });
        aMaxRetriesBreakerOfZeroRefusesTheRetryOf(url(origin, "/reset"),
                RetryPolicy.builder().retryOn(RetryOn.RESET).backoff(RetryBackoff.none()).build(), 502, arrivals);
    }

    @Test
    void aMaxRetriesBreakerOfZeroRefusesTheRetryOfAPerTryTimeout() throws Exception {
        CountDownLatch never = new CountDownLatch(1);
        closeables.add(never::countDown);
        AtomicInteger arrivals = new AtomicInteger();
        TestSupport.RawServer origin = scripted((path, n, s, out) -> {
            arrivals.incrementAndGet();
            if (n == 0) {
                never.await(20, TimeUnit.SECONDS);
                s.close();
            } else {
                TestSupport.write(out, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
            }
        });
        aMaxRetriesBreakerOfZeroRefusesTheRetryOf(url(origin, "/slow"),
                RetryPolicy.builder().retryOn(RetryOn.RESET).perTryTimeout(Duration.ofMillis(300))
                        .backoff(RetryBackoff.none()).build(), 504, arrivals);
        assertEquals(1, stat("upstream_rq_per_try_timeout"));
    }

    // ---------------------------------------------------------------------------------------
    // The max_retries circuit breaker over HTTP/2 (h2, h2c) and HTTP/3 upstreams
    // ---------------------------------------------------------------------------------------

    private static CircuitBreakers maxRetries(int n) {
        return CircuitBreakers.of(new CircuitBreakers.Thresholds(1024, 1024, 1024, n));
    }

    /** An HTTP/2 origin ({@code h2c} when {@code cleartext}) whose streams answer {@code 503} the first time, {@code 200} after. */
    private H2TestOrigin h2FailingOnce(boolean cleartext, AtomicInteger streams) throws IOException {
        H2TestOrigin.Options options = new H2TestOrigin.Options();
        options.cleartext = cleartext;
        H2TestOrigin origin = new H2TestOrigin(cleartext ? null : Http2UpstreamTest.originContext(), options, s -> {
            s.readBody();
            if (streams.getAndIncrement() == 0) {
                s.respond(503, true);
            } else {
                s.respond(200, false);
                s.data("ok".getBytes(StandardCharsets.UTF_8), true);
            }
        });
        closeables.add(origin);
        return origin;
    }

    /** A {@code 503}'s retry to an HTTP/2 origin over TLS (ALPN {@code h2}), through the MITM proxy with {@code max_retries}. */
    private HttpResponse<String> h2Retry(int maxRetries, AtomicInteger streams) throws Exception {
        H2TestOrigin origin = h2FailingOnce(false, streams);
        HttpProxyServer proxy = start(Http2UpstreamTest.mitm().withRetryPolicy(retry5xx().build())
                .withCircuitBreakers(maxRetries(maxRetries)));
        HttpClient client = TestSupport.client(proxy, Http2UpstreamTest.proxyCa.clientContext());
        closeables.add(client::close);
        return TestSupport.get(client, origin.url("/once"));
    }

    @Test
    void aMaxRetriesBreakerOfZeroRefusesTheRetryOfAStreamToAnHttp2Upstream() throws Exception {
        AtomicInteger streams = new AtomicInteger();
        assertEquals(503, h2Retry(0, streams).statusCode());
        assertEquals(1, streams.get(), "no second stream");
        assertEquals(1, stat("upstream_rq_retry_overflow"));
        assertEquals(0, stat("upstream_rq_retry"));
        TestSupport.eventually("the request's record flagged UO", () -> overflowedRecords() == 1);
    }

    @Test
    void aMaxRetriesBreakerOfOneRetriesAStreamToAnHttp2Upstream() throws Exception {
        AtomicInteger streams = new AtomicInteger();
        HttpResponse<String> response = h2Retry(1, streams);
        assertEquals(200, response.statusCode());
        assertEquals("ok", response.body());
        assertEquals(2, streams.get());
        assertEquals(1, stat("upstream_rq_retry"));
        assertEquals(0, stat("upstream_rq_retry_overflow"));
        TestSupport.eventually("the breaker closed", () -> retryOpen() == 0);
    }

    /** A {@code 503}'s retry to an {@code h2c://} upstream (HTTP/2 with prior knowledge) of a reverse proxy with {@code max_retries}. */
    private HttpResponse<String> h2cRetry(int maxRetries, AtomicInteger streams) throws Exception {
        H2TestOrigin origin = h2FailingOnce(true, streams);
        HttpProxyServer proxy = start(TestBootstrap.bootstrap().withReverseProxy("h2c://127.0.0.1:" + origin.port())
                .withRetryPolicy(retry5xx().build()).withCircuitBreakers(maxRetries(maxRetries)));
        HttpClient client = HttpClient.newBuilder().version(HttpClient.Version.HTTP_1_1).build();
        closeables.add(client::close);
        return TestSupport.get(client, "http://127.0.0.1:" + proxy.getListenAddress().getPort() + "/once");
    }

    @Test
    void aMaxRetriesBreakerOfZeroRefusesTheRetryOfAStreamToAnH2cUpstream() throws Exception {
        AtomicInteger streams = new AtomicInteger();
        assertEquals(503, h2cRetry(0, streams).statusCode());
        assertEquals(1, streams.get(), "no second stream");
        assertEquals(1, stat("upstream_rq_retry_overflow"));
        assertEquals(0, stat("upstream_rq_retry"));
        TestSupport.eventually("the request's record flagged UO", () -> overflowedRecords() == 1);
    }

    @Test
    void aMaxRetriesBreakerOfOneRetriesAStreamToAnH2cUpstream() throws Exception {
        AtomicInteger streams = new AtomicInteger();
        HttpResponse<String> response = h2cRetry(1, streams);
        assertEquals(200, response.statusCode());
        assertEquals("ok", response.body());
        assertEquals(2, streams.get());
        assertEquals(1, stat("upstream_rq_retry"));
        assertEquals(0, stat("upstream_rq_retry_overflow"));
        TestSupport.eventually("the breaker closed", () -> retryOpen() == 0);
    }

    /**
     * An HTTP/2 origin (over TLS, ALPN {@code h2}) through the MITM proxy with {@code max_retries=0}
     * and a policy retrying a refused stream: its first {@code refusals} streams are refused
     * ({@code REFUSED_STREAM}), those after answered {@code 200}.
     */
    private HttpResponse<String> h2Refusing(int refusals, AtomicInteger streams) throws Exception {
        H2TestOrigin origin = new H2TestOrigin(Http2UpstreamTest.originContext(), s -> {
            s.readBody();
            if (streams.incrementAndGet() <= refusals) {
                s.reset(ErrorCode.REFUSED_STREAM);
                return;
            }
            s.respond(200, false);
            s.data("ok".getBytes(StandardCharsets.UTF_8), true);
        });
        closeables.add(origin);
        HttpProxyServer proxy = start(Http2UpstreamTest.mitm()
                .withRetryPolicy(RetryPolicy.builder().retryOn(RetryOn.REFUSED_STREAM).backoff(RetryBackoff.none()).build())
                .withCircuitBreakers(maxRetries(0)));
        HttpClient client = TestSupport.client(proxy, Http2UpstreamTest.proxyCa.clientContext());
        closeables.add(client::close);
        return TestSupport.get(client, origin.url("/refused"));
    }

    @Test
    void theProxysOwnResendsOfARefusedHttp2StreamTakeNoMaxRetriesSlot() throws Exception {
        // The proxy sends a refused stream again three times on its own: not the policy's retries,
        // so max_retries=0 lets them all go.
        AtomicInteger streams = new AtomicInteger();
        HttpResponse<String> response = h2Refusing(3, streams);
        assertEquals(200, response.statusCode());
        assertEquals("ok", response.body());
        assertEquals(4, streams.get());
        assertEquals(0, stat("upstream_rq_retry_overflow"));
        assertEquals(3, stat("upstream_rq_retry"), "the resends count as retries all the same");
        assertEquals(0, overflowedRecords());
    }

    @Test
    void aMaxRetriesBreakerOfZeroRefusesThePolicysRetryOfARefusedHttp2Stream() throws Exception {
        // Refused a fourth time, the stream is the policy's to retry: that retry needs a
        // max_retries slot, and there is none, so the refusal is the answer (UO).
        AtomicInteger streams = new AtomicInteger();
        assertEquals(502, h2Refusing(4, streams).statusCode());
        assertEquals(4, streams.get(), "the first stream and its three resends; no retry");
        assertEquals(1, stat("upstream_rq_retry_overflow"));
        assertEquals(3, stat("upstream_rq_retry"));
        TestSupport.eventually("the request's record flagged UO", () -> overflowedRecords() == 1);
    }

    /**
     * A {@code 404}'s retry (a retriable status code) to an HTTP/3 origin, which the MITM proxy with
     * {@code max_retries} learns from the Alt-Svc of the same origin over TCP: the {@code 404} is
     * the HTTP/3 origin's for a path it does not serve.
     */
    private HttpResponse<String> h3Retry(int maxRetries, H3TestOrigin h3) throws Exception {
        com.sun.net.httpserver.HttpsServer tcp = TestSupport.httpsOrigin(
                Http2UpstreamTest.originCa.serverContext("localhost", "127.0.0.1"), exchange -> {
                    exchange.getRequestBody().readAllBytes();
                    exchange.getResponseHeaders().set("Alt-Svc", "h3=\":" + h3.port() + "\"; ma=60");
                    exchange.sendResponseHeaders(200, -1);
                    exchange.close();
                });
        closeables.add(() -> tcp.stop(0));
        HttpProxyServer proxy = start(TestBootstrap.bootstrap()
                .withManInTheMiddle(new CertificateAuthorityMitmManager(Http2UpstreamTest.proxyCa,
                        Http2UpstreamTest.originCa.clientContext()))
                .withHttp3Upstream(true)
                .withRetryPolicy(RetryPolicy.builder().retryOn(RetryOn.RETRIABLE_STATUS_CODES)
                        .retriableStatusCodes(404).backoff(RetryBackoff.none()).build())
                .withCircuitBreakers(maxRetries(maxRetries)));
        HttpClient client = TestSupport.client(proxy, Http2UpstreamTest.proxyCa.clientContext());
        closeables.add(client::close);
        // Over TCP: the proxy learns HTTP/3.
        assertEquals(200, TestSupport.get(client, TestSupport.localhostUrl(tcp, "/learn")).statusCode());
        assertEquals(0, h3.requests.get());
        return TestSupport.get(client, TestSupport.localhostUrl(tcp, "/missing"));
    }

    private H3TestOrigin h3Origin() throws IOException {
        H3TestOrigin h3 = new H3TestOrigin(Http2UpstreamTest.originCa);
        closeables.add(h3);
        return h3;
    }

    @Test
    void aMaxRetriesBreakerOfZeroRefusesTheRetryOfAStreamToAnHttp3Upstream() throws Exception {
        H3TestOrigin h3 = h3Origin();
        assertEquals(404, h3Retry(0, h3).statusCode());
        assertEquals(List.of("GET /missing"), h3.requestLines(), "no second stream");
        assertEquals(1, stat("upstream_rq_retry_overflow"));
        assertEquals(0, stat("upstream_rq_retry"));
        TestSupport.eventually("the request's record flagged UO", () -> overflowedRecords() == 1);
    }

    @Test
    void aMaxRetriesBreakerOfOneRetriesAStreamToAnHttp3Upstream() throws Exception {
        H3TestOrigin h3 = h3Origin();
        assertEquals(404, h3Retry(1, h3).statusCode());
        assertEquals(List.of("GET /missing", "GET /missing"), h3.requestLines(), "the retry went over HTTP/3");
        assertEquals(1, stat("upstream_rq_retry"));
        assertEquals(0, stat("upstream_rq_retry_overflow"));
        TestSupport.eventually("the breaker closed", () -> retryOpen() == 0);
    }

    /** Reads {@code in} up to {@code marker}; what came before it, if it does not come in time. */
    private static String readUntil(InputStream in, String marker) throws IOException {
        StringBuilder read = new StringBuilder();
        try {
            for (int b; !read.toString().endsWith(marker) && (b = in.read()) >= 0; ) read.append((char) b);
        } catch (java.net.SocketTimeoutException e) {
            throw new AssertionError("no " + marker.strip() + " after: " + read, e);
        }
        return read.toString();
    }

    private long retryOpen() {
        return value(stats, "cluster.direct.circuit_breakers.default.rq_retry_open");
    }

    /**
     * {@code /stream}: {@code 503} the first time; after, ({@code /stream/hints}: a {@code 103}
     * then) a {@code 200} whose chunked body sends {@code first} and ends only once {@code
     * bodyEnds} opens. Any other path: {@code 503} the first time, {@code 200} after.
     */
    private Script streamsTheRetriedBody(CountDownLatch bodyEnds) {
        return (path, n, s, out) -> {
            if (n == 0) {
                TestSupport.write(out, "HTTP/1.1 503 Unavailable\r\nContent-Length: 3\r\nConnection: close\r\n\r\n503");
            } else if (path.startsWith("/stream")) {
                if (path.endsWith("/hints")) {
                    TestSupport.write(out, "HTTP/1.1 103 Early Hints\r\nLink: </a.css>; rel=preload\r\n\r\n");
                }
                TestSupport.write(out, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
                        + "5\r\nfirst\r\n");
                if (bodyEnds.await(20, TimeUnit.SECONDS)) TestSupport.write(out, "0\r\n\r\n");
            } else {
                TestSupport.write(out, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
            }
        };
    }

    /**
     * Sends a request for {@code path} whose retry answers with a body that streams until {@code
     * bodyEnds}, and, while it streams, a request for another path that needs a retry too: under
     * {@code max_retries=1}, it gets one only if the first retry gave its slot back at its head.
     */
    private void aSecondRetryWhileTheFirstsBodyStreams(String path) throws Exception {
        CountDownLatch bodyEnds = new CountDownLatch(1);
        closeables.add(bodyEnds::countDown);
        TestSupport.RawServer origin = scripted(streamsTheRetriedBody(bodyEnds));
        HttpProxyServer proxy = start(TestBootstrap.bootstrap().withRetryPolicy(retry5xx().build())
                .withCircuitBreakers(CircuitBreakers.of(new CircuitBreakers.Thresholds(1024, 1024, 1024, 1))));
        try (Socket a = new Socket(TestSupport.LOOPBACK, proxy.getListenAddress().getPort())) {
            a.setSoTimeout(20_000);
            TestSupport.write(a.getOutputStream(), "GET " + url(origin, path) + " HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
            InputStream in = new BufferedInputStream(a.getInputStream());
            // The 200's head has reached the client (its body has not ended: the origin holds it).
            String head = readUntil(in, "HTTP/1.1 200") + readUntil(in, "\r\n\r\n");
            assertEquals(path.endsWith("/hints"), head.startsWith("HTTP/1.1 103"), head);
            assertEquals(1, stat("upstream_rq_retry"));
            assertEquals(0, retryOpen(), "the retry's slot is back while its body streams");

            HttpResponse<String> b = get(proxy, url(origin, "/other"));
            assertEquals(200, b.statusCode(), "retried: max_retries had room");
            assertEquals(2, stat("upstream_rq_retry"));
            assertEquals(0, stat("upstream_rq_retry_overflow"));

            bodyEnds.countDown();
            String body = readUntil(in, "0\r\n\r\n");
            assertTrue(body.contains("first") && body.endsWith("0\r\n\r\n"), body);
        }
        TestSupport.eventually("no retry in progress", () -> retryOpen() == 0);
        TestSupport.eventually("two records", () -> flows.records.size() == 2);
        assertEquals(0, overflowedRecords(), flows.records.toString());
    }

    @Test
    void aRetryGivesItsSlotBackAtTheHeadItsPolicyLetsThrough() throws Exception {
        aSecondRetryWhileTheFirstsBodyStreams("/stream");
    }

    @Test
    void aRetryGivesItsSlotBackAtAnInterimResponse() throws Exception {
        // Relayed, a 1xx ends any chance of a retry (Envoy drops the retry state): the retry before
        // it is over, not held until the final response's body ends.
        aSecondRetryWhileTheFirstsBodyStreams("/stream/hints");
    }

    @Test
    void aRetryWhoseAttemptFailsGivesItsSlotToTheNextRetry() throws Exception {
        // max_retries=1 and two retries of one request: the second needs the first's slot.
        TestSupport.RawServer origin = scripted((path, n, s, out) -> {
            if (n < 2) {
                s.close();
            } else {
                TestSupport.write(out, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
            }
        });
        HttpProxyServer proxy = start(TestBootstrap.bootstrap()
                .withRetryPolicy(RetryPolicy.builder().retryOn(RetryOn.RESET).numRetries(2).backoff(RetryBackoff.none())
                        .build())
                .withCircuitBreakers(CircuitBreakers.of(new CircuitBreakers.Thresholds(1024, 1024, 1024, 1))));
        HttpResponse<String> response = get(proxy, url(origin, "/reset"));
        assertEquals(200, response.statusCode());
        assertEquals("ok", response.body());
        assertEquals(2, stat("upstream_rq_retry"));
        assertEquals(0, stat("upstream_rq_retry_overflow"));
        TestSupport.eventually("no retry in progress", () -> retryOpen() == 0);
        // The next request's retry finds the slot free too.
        assertEquals(200, get(proxy, url(origin, "/reset/again")).statusCode());
        assertEquals(4, stat("upstream_rq_retry"));
        assertEquals(0, stat("upstream_rq_retry_overflow"));
    }

    @Test
    void aRetryBudgetOverridesTheMaxRetriesBreaker() throws Exception {
        // Envoy: "If this field is set, the retry budget will override any configured retry
        // circuit breaker." max_retries=1, and the budget's minimum of 3 retries 3 of 10.
        Origin origin = new Origin(10);
        HttpProxyServer proxy = start(TestBootstrap.bootstrap()
                .withRetryPolicy(retry5xx().budget(Budget.defaults()).build())
                .withCircuitBreakers(CircuitBreakers.of(new CircuitBreakers.Thresholds(1024, 1024, 1024, 1))));
        List<CompletableFuture<HttpResponse<String>>> sent = sendAll(proxy, origin.url("/fail"), 10);
        TestSupport.eventually("7 refused retries answered 503", () -> done(sent, 503) == 7);
        TestSupport.eventually("the 3 retries at the origin", () -> origin.arrivals.get() == 13);
        assertEquals(1, retryOpen(), "at or over max_retries while they are in progress");
        origin.releaseRetries();
        assertEquals(sorted(3, 7), statuses(sent));
        assertEquals(3, stat("upstream_rq_retry"));
        assertEquals(7, stat("upstream_rq_retry_overflow"));
        TestSupport.eventually("the breaker closed", () -> retryOpen() == 0);
    }

    // ---------------------------------------------------------------------------------------
    // A request's own retry policy
    // ---------------------------------------------------------------------------------------

    /** Filters that give requests whose path starts with {@code prefix} {@code policy}, and others none. */
    private static HttpFiltersSource policyFor(String prefix, RetryPolicy policy) {
        return new HttpFiltersSourceAdapter() {
            @Override
            public HttpFilters filterRequest(org.microproxy.http.HttpRequest request, FlowContext ctx) {
                boolean match = URI.create(request.uri()).getPath().startsWith(prefix);
                return new HttpFiltersAdapter(request, ctx) {
                    @Override
                    public RetryPolicy retryPolicy() {
                        return match ? policy : null;
                    }
                };
            }
        };
    }

    @Test
    void theFiltersRetryPolicyReplacesTheServers() throws Exception {
        Origin origin = new Origin(0);
        // The server retries 5xx; /once/off has a policy that retries nothing.
        HttpProxyServer proxy = start(TestBootstrap.bootstrap().withRetryPolicy(retry5xx().build())
                .withFiltersSource(policyFor("/once/off", RetryPolicy.builder().build())));
        assertEquals(503, get(proxy, origin.url("/once/off")).statusCode());
        assertEquals(0, stat("upstream_rq_retry"));
        assertEquals(200, get(proxy, origin.url("/once/on")).statusCode(), "the server's policy");
        assertEquals(1, stat("upstream_rq_retry"));
        assertEquals(3, origin.arrivals.get());
    }

    @Test
    void theFiltersRetryPolicyAppliesWithoutOneOfTheServers() throws Exception {
        Origin origin = new Origin(0);
        HttpProxyServer proxy = start(TestBootstrap.bootstrap()
                .withFiltersSource(policyFor("/once/retried", retry5xx().build())));
        assertEquals(503, get(proxy, origin.url("/once/plain")).statusCode(), "no policy: not retried");
        assertEquals(200, get(proxy, origin.url("/once/retried")).statusCode());
        assertEquals(1, stat("upstream_rq_retry"));
    }

    @Test
    void aChainForwardsTheFirstFiltersRetryPolicy() throws Exception {
        Origin origin = new Origin(0);
        HttpFiltersSource none = new HttpFiltersSourceAdapter() {
            @Override
            public HttpFilters filterRequest(org.microproxy.http.HttpRequest request, FlowContext ctx) {
                return new HttpFiltersAdapter(request, ctx);
            }
        };
        HttpFiltersSource builder = HttpFilters.builder().retryPolicy(retry5xx().build()).build();
        HttpFiltersSource later = policyFor("/", RetryPolicy.builder().build());
        HttpProxyServer proxy = start(TestBootstrap.bootstrap().withFiltersSource(HttpFiltersChain.of(none, builder, later)));
        assertEquals(200, get(proxy, origin.url("/once")).statusCode(), "the builder's policy, not the later filter's");
        assertEquals(1, stat("upstream_rq_retry"));
    }

    @Test
    void theFiltersPolicyWithoutABudgetKeepsTheServersBudget() throws Exception {
        Origin origin = new Origin(0);
        HttpFiltersSource policies = HttpFiltersChain.of(policyFor("/once/own", retry5xx().budget(100, 1).build()),
                policyFor("/once/kept", retry5xx().build()));
        HttpProxyServer proxy = start(TestBootstrap.bootstrap()
                .withRetryPolicy(RetryPolicy.builder().budget(0, 0).build()).withFiltersSource(policies));
        assertEquals(503, get(proxy, origin.url("/once/kept")).statusCode(), "the server's budget refuses it");
        assertEquals(1, stat("upstream_rq_retry_overflow"));
        assertEquals(200, get(proxy, origin.url("/once/own")).statusCode(), "its own budget");
        assertEquals(1, stat("upstream_rq_retry"));
        assertEquals(1, stat("upstream_rq_retry_overflow"));
    }

    @Test
    void aFilterWhoseRetryPolicyThrowsLeavesTheServers() throws Exception {
        Origin origin = new Origin(0);
        HttpProxyServer proxy = start(TestBootstrap.bootstrap().withRetryPolicy(retry5xx().build())
                .withFiltersSource(new HttpFiltersSourceAdapter() {
                    @Override
                    public HttpFilters filterRequest(org.microproxy.http.HttpRequest request, FlowContext ctx) {
                        return new HttpFiltersAdapter(request, ctx) {
                            @Override
                            public RetryPolicy retryPolicy() {
                                throw new IllegalStateException("broken filter");
                            }
                        };
                    }
                }));
        assertEquals(200, get(proxy, origin.url("/once")).statusCode());
        assertEquals(1, stat("upstream_rq_retry"));
    }

    @Test
    void theFiltersRetryPolicyIsHeldToTheMaxRetriesBreaker() throws Exception {
        // No server policy: the filter's alone retries, and max_retries=0 refuses it as overflow.
        Origin origin = new Origin(0);
        HttpProxyServer proxy = start(TestBootstrap.bootstrap()
                .withFiltersSource(policyFor("/once", retry5xx().numRetries(3).build()))
                .withCircuitBreakers(CircuitBreakers.of(new CircuitBreakers.Thresholds(1024, 1024, 1024, 0))));
        HttpResponse<String> response = get(proxy, origin.url("/once"));
        assertEquals(503, response.statusCode());
        assertEquals("503", response.body(), "the origin's own answer");
        assertEquals(1, origin.arrivals.get(), "no retry sent");
        assertEquals(0, stat("upstream_rq_retry"));
        assertEquals(1, stat("upstream_rq_retry_overflow"));
        assertEquals(0, retryOpen());
        FlowRecord r = flows.await("the 503 record", x -> x.responseCode() == 503);
        assertTrue(r.responseFlags().contains(ResponseFlag.UPSTREAM_OVERFLOW), r.toString());
    }

    @Test
    void theFiltersRetryPolicyTakesAMaxRetriesSlotForEachRetry() throws Exception {
        // max_retries=1 and the filter's policy: one of three requests failing together is retried.
        Origin origin = new Origin(3);
        HttpProxyServer proxy = start(TestBootstrap.bootstrap()
                .withFiltersSource(policyFor("/fail", retry5xx().build()))
                .withCircuitBreakers(CircuitBreakers.of(new CircuitBreakers.Thresholds(1024, 1024, 1024, 1))));
        List<CompletableFuture<HttpResponse<String>>> sent = sendAll(proxy, origin.url("/fail"), 3);
        TestSupport.eventually("2 refused retries answered 503", () -> done(sent, 503) == 2);
        TestSupport.eventually("the retry at the origin", () -> origin.arrivals.get() == 4);
        assertEquals(1, retryOpen(), "open while the retry is in progress");
        origin.releaseRetries();
        assertEquals(sorted(1, 2), statuses(sent));
        assertEquals(1, stat("upstream_rq_retry"));
        assertEquals(2, stat("upstream_rq_retry_overflow"));
        TestSupport.eventually("the breaker closed", () -> retryOpen() == 0);
    }

    @Test
    void aPerTryTimeoutTooLongToCountInNanosecondsNeverRunsOut() throws Exception {
        // 10^13 ms is past Long.MAX_VALUE ns (about 292 years): it saturates, as the other timeouts do.
        Origin origin = new Origin(0);
        HttpProxyServer proxy = start(TestBootstrap.bootstrap().withFiltersSource(
                policyFor("/once", retry5xx().perTryTimeout(Duration.ofMillis(10_000_000_000_000L)).build())));
        HttpResponse<String> response = get(proxy, origin.url("/once"));
        assertEquals(200, response.statusCode());
        assertEquals("200", response.body());
        assertEquals(1, stat("upstream_rq_retry"));
        assertEquals(0, stat("upstream_rq_per_try_timeout"));
        HttpProxyServer forever = start(TestBootstrap.bootstrap().withRetryPolicy(retry5xx()
                .perTryTimeout(Duration.ofSeconds(Long.MAX_VALUE)).build()));
        assertEquals(200, get(forever, origin.url("/once/forever")).statusCode());
        assertEquals(0, stat("upstream_rq_per_try_timeout"));
    }

    // ---------------------------------------------------------------------------------------
    // Settings
    // ---------------------------------------------------------------------------------------

    @Test
    void theBudgetIsEnvoys() {
        assertEquals(Optional.empty(), RetryPolicy.builder().build().budget(), "none by default");
        Budget defaults = Budget.defaults();
        assertEquals(20.0, defaults.percent());
        assertEquals(3, defaults.minRetryConcurrency());
        // max(min, floor(percent * active)), as Envoy's.
        assertEquals(3, defaults.maxRetries(0));
        assertEquals(3, defaults.maxRetries(19));
        assertEquals(4, defaults.maxRetries(20));
        assertEquals(4, defaults.maxRetries(24));
        assertEquals(200, defaults.maxRetries(1000));
        assertEquals(2, new Budget(20, 0).maxRetries(10));
        assertEquals(1, new Budget(20, 0).maxRetries(9));
        assertEquals(0, new Budget(0, 0).maxRetries(1000));
        assertEquals(10, new Budget(100, 0).maxRetries(10));
        assertEquals(1, new Budget(12.5, 0).maxRetries(8));

        assertThrows(IllegalArgumentException.class, () -> new Budget(-1, 3));
        assertThrows(IllegalArgumentException.class, () -> new Budget(100.5, 3));
        assertThrows(IllegalArgumentException.class, () -> new Budget(Double.NaN, 3));
        assertThrows(IllegalArgumentException.class, () -> new Budget(20, -1));
    }

    @Test
    void theBudgetParsesAndRoundTrips() {
        assertEquals(new Budget(20, 3), Budget.parse("20,3"));
        assertEquals(new Budget(25, 3), Budget.parse("25"));
        assertEquals(new Budget(12.5, 0), Budget.parse(" 12.5 , 0 "));
        assertEquals(Budget.defaults(), Budget.parse("default"));
        assertEquals("20,3", Budget.defaults().spec());
        assertEquals("12.5,0", new Budget(12.5, 0).spec());
        assertEquals(new Budget(12.5, 0), Budget.parse(new Budget(12.5, 0).spec()));
        for (String bad : new String[] {"", "x", "20,x", "20,3,1", "101", "-5", "20,-1"}) {
            assertThrows(IllegalArgumentException.class, () -> Budget.parse(bad), bad);
        }
        RetryPolicy p = retry5xx().budget(30, 2).build();
        assertEquals(Optional.of(new Budget(30, 2)), p.budget());
        assertEquals(p, p.toBuilder().build());
        assertFalse(p.equals(retry5xx().build()));
        assertTrue(p.toString().contains("retry_budget=30,2"), p.toString());
        assertEquals(Optional.empty(), p.toBuilder().budget(null).build().budget());
    }

    private static PrintStream quiet() {
        return new PrintStream(OutputStream.nullOutputStream(), true, StandardCharsets.UTF_8);
    }

    private static RetryPolicy fromArgs(String... args) throws IOException {
        return Launcher.parse(args, quiet()).bootstrap().getRetryPolicy();
    }

    @Test
    void theRetryBudgetFlagSetsTheBudget() throws Exception {
        assertEquals(Optional.of(new Budget(20, 3)), fromArgs("--retry-budget", "default").budget());
        RetryPolicy p = fromArgs("--retry-on", "5xx", "--retry-budget", "10,1");
        assertEquals(Optional.of(new Budget(10, 1)), p.budget());
        assertEquals(java.util.Set.of(RetryOn.FIVE_XX), p.retryOn(), "the flags build one policy");
        assertEquals(Optional.empty(), fromArgs("--retry-budget", "10", "--retry-budget", "off").budget());
        assertThrows(IllegalArgumentException.class, () -> fromArgs("--retry-budget", "lots"));
    }

    @Test
    void theRetryBudgetPropertySetsTheBudget(@TempDir Path dir) throws Exception {
        Path config = dir.resolve("proxy.properties");
        Files.writeString(config, "retry_on = gateway-error\nretry_budget = 15,2\n");
        RetryPolicy p = TestBootstrap.bootstrapFromFile(config).getRetryPolicy();
        assertEquals(Optional.of(new Budget(15, 2)), p.budget());
        Path off = dir.resolve("off.properties");
        Files.writeString(off, "retry_on = gateway-error\nretry_budget = off\n");
        assertEquals(Optional.empty(), TestBootstrap.bootstrapFromFile(off).getRetryPolicy().budget());
        Path bad = dir.resolve("bad.properties");
        Files.writeString(bad, "retry_budget = 200\n");
        assertThrows(IllegalArgumentException.class, () -> TestBootstrap.bootstrapFromFile(bad));
    }

    @Test
    void theConfigDumpShowsTheBudget() throws Exception {
        HttpProxyServer proxy = startUncounted(TestBootstrap.bootstrap()
                .withAdmin(new InetSocketAddress(TestSupport.LOOPBACK, 0)).withRetryPolicy(retry5xx().budget(25, 4).build()));
        HttpProxyServer without = startUncounted(TestBootstrap.bootstrap()
                .withAdmin(new InetSocketAddress(TestSupport.LOOPBACK, 0)).withRetryPolicy(retry5xx().build()));
        Map<?, ?> budget = (Map<?, ?>) retryPolicy(proxy).get("retry_budget");
        assertEquals(25.0, ((Number) budget.get("budget_percent")).doubleValue());
        assertEquals(4L, ((Number) budget.get("min_retry_concurrency")).longValue());
        assertTrue(retryPolicy(without).containsKey("retry_budget"));
        assertNull(retryPolicy(without).get("retry_budget"), "none configured");
    }

    private static Map<?, ?> retryPolicy(HttpProxyServer proxy) throws Exception {
        String body;
        try (HttpClient http = HttpClient.newHttpClient()) {
            body = http.send(HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + proxy.getAdminAddress().getPort()
                    + "/config_dump")).timeout(Duration.ofSeconds(15)).build(), HttpResponse.BodyHandlers.ofString()).body();
        }
        Map<?, ?> dump = (Map<?, ?>) AdminTest.Json.parse(body);
        Map<?, ?> bootstrap = (Map<?, ?>) ((Map<?, ?>) ((List<?>) dump.get("configs")).get(0)).get("bootstrap");
        return (Map<?, ?>) bootstrap.get("retry_policy");
    }
}

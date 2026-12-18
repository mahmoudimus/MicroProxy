package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.microproxy.MetricsAssertions.awaitValue;
import static org.microproxy.MetricsAssertions.value;

import io.github.mahmoudimus.http2.ErrorCode;
import java.io.BufferedInputStream;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.URI;
import java.net.UnknownHostException;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.microproxy.RetryPolicy.RetryOn;
import org.microproxy.stats.StatsRegistry;

/**
 * Envoy's retry policy ({@link RetryPolicy}) against scripted origins: each {@code retry_on}
 * condition firing and not firing, {@code num_retries} at its edge with {@code URX} and its stats,
 * the per-try timeout, the backoff between attempts, and the safety rules (idempotent methods,
 * replayable bodies, nothing after the response has started).
 */
class RetryPolicyTest {

    private final List<AutoCloseable> closeables = new ArrayList<>();
    private final List<HttpClient> clients = new ArrayList<>();
    private final RecordedFlows flows = new RecordedFlows();
    private final StatsRegistry stats = StatsRegistry.create();
    private final ChainTestSupport.Proxies proxies = new ChainTestSupport.Proxies();

    @AfterEach
    void tearDown() throws Exception {
        clients.forEach(HttpClient::close);
        proxies.close();
        for (AutoCloseable c : closeables) c.close();
    }

    // ---------------------------------------------------------------------------------------
    // A scripted HTTP/1.1 origin
    // ---------------------------------------------------------------------------------------

    /** A request as the origin received it, with the trailer lines of a chunked body. */
    record Received(String method, String target, byte[] body, int connection, long nanos, List<String> trailers) {}

    /** What the origin does with its {@code n}th request (counted from 0 across connections). */
    @FunctionalInterface
    interface Script {
        void act(int n, Received request, OutputStream out, Socket socket) throws Exception;
    }

    /** An HTTP/1.1 origin that reads each request in full (with or without chunked framing) and runs a script on it. */
    final class ScriptedOrigin implements AutoCloseable {
        final ServerSocket server;
        final List<Received> received = new CopyOnWriteArrayList<>();
        final AtomicInteger connections = new AtomicInteger();
        private final Script script;

        ScriptedOrigin(Script script) throws IOException {
            this.script = script;
            this.server = new ServerSocket(0, 50, TestSupport.LOOPBACK);
            closeables.add(this);
            Thread.ofVirtual().start(() -> {
                while (!server.isClosed()) {
                    try {
                        Socket s = server.accept();
                        int c = connections.getAndIncrement();
                        Thread.ofVirtual().start(() -> serve(s, c));
                    } catch (IOException e) {
                        return;
                    }
                }
            });
        }

        private void serve(Socket s, int connection) {
            try (s) {
                InputStream in = new BufferedInputStream(s.getInputStream());
                OutputStream out = s.getOutputStream();
                while (true) {
                    Received r = read(in, connection);
                    if (r == null) return;
                    int n;
                    synchronized (received) {
                        n = received.size();
                        received.add(r);
                    }
                    script.act(n, r, out, s);
                    if (s.isClosed()) return;
                }
            } catch (Exception ignored) {
                // test origin
            }
        }

        String url(String path) {
            return "http://127.0.0.1:" + server.getLocalPort() + path;
        }

        InetSocketAddress address() {
            return new InetSocketAddress(TestSupport.LOOPBACK, server.getLocalPort());
        }

        @Override
        public void close() throws IOException {
            server.close();
        }
    }

    private static Received read(InputStream in, int connection) throws IOException {
        String requestLine = line(in);
        if (requestLine == null || requestLine.isEmpty()) return null;
        long length = 0;
        boolean chunked = false;
        for (String header = line(in); header != null && !header.isEmpty(); header = line(in)) {
            String lower = header.toLowerCase(Locale.ROOT);
            if (lower.startsWith("content-length:")) length = Long.parseLong(header.substring(15).strip());
            if (lower.startsWith("transfer-encoding:") && lower.contains("chunked")) chunked = true;
        }
        ByteArrayOutputStream body = new ByteArrayOutputStream();
        List<String> trailers = new ArrayList<>();
        if (chunked) {
            while (true) {
                int size = Integer.parseInt(line(in).split(";")[0].strip(), 16);
                if (size == 0) {
                    for (String trailer = line(in); !trailer.isEmpty(); trailer = line(in)) {
                        trailers.add(trailer);
                    }
                    break;
                }
                body.write(in.readNBytes(size));
                line(in);
            }
        } else {
            body.write(in.readNBytes((int) length));
        }
        String[] parts = requestLine.split(" ");
        return new Received(parts[0], parts[1], body.toByteArray(), connection, System.nanoTime(), trailers);
    }

    private static String line(InputStream in) throws IOException {
        StringBuilder sb = new StringBuilder();
        int b;
        while ((b = in.read()) >= 0 && b != '\n') {
            if (b != '\r') sb.append((char) b);
        }
        return b < 0 && sb.isEmpty() ? null : sb.toString();
    }

    private static void respond(OutputStream out, int status, String body) throws IOException {
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        out.write(("HTTP/1.1 " + status + " Scripted\r\nContent-Type: text/plain\r\nContent-Length: " + bytes.length
                + "\r\n\r\n").getBytes(StandardCharsets.US_ASCII));
        out.write(bytes);
        out.flush();
    }

    /** Answers {@code statuses[n]} to the {@code n}th request (the last status for any after), with its body {@code "<status> #n"}. */
    private static Script statuses(int... statuses) {
        return (n, r, out, s) -> {
            int status = statuses[Math.min(n, statuses.length - 1)];
            respond(out, status, status + " #" + n);
        };
    }

    // ---------------------------------------------------------------------------------------
    // The proxy and its clients
    // ---------------------------------------------------------------------------------------

    private HttpProxyServer start(RetryPolicy policy) {
        return start(TestBootstrap.bootstrap().withRetryPolicy(policy));
    }

    private HttpProxyServer start(HttpProxyServerBootstrap bootstrap) {
        return proxies.start(bootstrap.withStats(stats).withConnectTimeout(5_000).plusActivityTracker(flows));
    }

    private static RetryPolicy.Builder policy(RetryOn... on) {
        // No waiting, unless a test is about the backoff.
        return RetryPolicy.builder().retryOn(on).backoff(RetryBackoff.none());
    }

    private HttpClient client(HttpProxyServer proxy) {
        HttpClient client = TestSupport.client(proxy);
        clients.add(client);
        return client;
    }

    private HttpResponse<String> send(HttpProxyServer proxy, HttpRequest request) throws Exception {
        return client(proxy).send(request, HttpResponse.BodyHandlers.ofString());
    }

    private HttpResponse<String> get(HttpProxyServer proxy, String url) throws Exception {
        return send(proxy, HttpRequest.newBuilder(URI.create(url)).timeout(Duration.ofSeconds(30)).build());
    }

    private FlowRecord record(int status) {
        return flows.await("the " + status + " record", r -> r.responseCode() == status);
    }

    private long stat(String name) {
        return value(stats, "cluster.direct." + name);
    }

    // ---------------------------------------------------------------------------------------
    // retry_on
    // ---------------------------------------------------------------------------------------

    @Test
    void connectFailureIsRetriedOnTheNextAttempt() throws Exception {
        ScriptedOrigin origin = new ScriptedOrigin(statuses(200));
        Socket refusing = TestSupport.refusingPort();
        closeables.add(refusing);
        InetSocketAddress refused = new InetSocketAddress(TestSupport.LOOPBACK, refusing.getLocalPort());
        AtomicInteger resolutions = new AtomicInteger();
        // The name resolves to a refusing port the first time, to the origin afterwards.
        HttpFiltersSource resolver = new HttpFiltersSourceAdapter() {
            @Override
            public HttpFilters filterRequest(org.microproxy.http.HttpRequest request, FlowContext ctx) {
                return new HttpFiltersAdapter(request, ctx) {
                    @Override
                    public InetSocketAddress proxyToServerResolutionStarted(String hostAndPort) {
                        return resolutions.getAndIncrement() == 0 ? refused : origin.address();
                    }
                };
            }
        };
        HttpProxyServer proxy = start(TestBootstrap.bootstrap().withFiltersSource(resolver)
                .withRetryPolicy(policy(RetryOn.CONNECT_FAILURE).build()));
        HttpResponse<String> response = get(proxy, "http://retry.test/connect");
        assertEquals(200, response.statusCode(), response.body());
        assertEquals(2, resolutions.get());
        assertEquals(1, origin.received.size());
        assertEquals(1, stat("upstream_rq_retry"));
        assertEquals(1, stat("upstream_rq_retry_success"));
        assertFalse(record(200).responseFlags().contains(ResponseFlag.UPSTREAM_RETRY_LIMIT_EXCEEDED));
    }

    @Test
    void connectFailureIsNotRetriedWithoutTheCondition() throws Exception {
        Socket refusing = TestSupport.refusingPort();
        closeables.add(refusing);
        String url = "http://127.0.0.1:" + refusing.getLocalPort() + "/refused";
        HttpProxyServer proxy = start(policy(RetryOn.RETRIABLE_4XX).build());
        assertEquals(502, get(proxy, url).statusCode());
        assertEquals(0, stat("upstream_rq_retry"));
        assertEquals(1, stat("upstream_cx_connect_fail"));
        assertFalse(record(502).responseFlags().contains(ResponseFlag.UPSTREAM_RETRY_LIMIT_EXCEEDED));
    }

    @Test
    void aNameThatDoesNotResolveIsNotRetried() throws Exception {
        AtomicInteger resolutions = new AtomicInteger();
        HttpProxyServer proxy = start(TestBootstrap.bootstrap().withServerResolver((host, port) -> {
            resolutions.incrementAndGet();
            throw new UnknownHostException(host);
        }).withRetryPolicy(policy(RetryOn.CONNECT_FAILURE).numRetries(3).build()));
        assertEquals(502, get(proxy, "http://unresolved.test/df").statusCode());
        assertEquals(1, resolutions.get(), "resolved again");
        assertEquals(0, stat("upstream_rq_retry"));
        FlowRecord record = record(502);
        assertTrue(record.responseFlags().contains(ResponseFlag.DNS_RESOLUTION_FAILED), record.toString());
        assertFalse(record.responseFlags().contains(ResponseFlag.UPSTREAM_RETRY_LIMIT_EXCEEDED), record.toString());
    }

    @Test
    void anOpenCircuitBreakerIsNotRetried() throws Exception {
        ScriptedOrigin origin = new ScriptedOrigin(statuses(200));
        HttpProxyServer proxy = start(TestBootstrap.bootstrap()
                .withCircuitBreakers(CircuitBreakers.of(new CircuitBreakers.Thresholds(1, 1024, 1024, 3)))
                .withRetryPolicy(policy(RetryOn.CONNECT_FAILURE).numRetries(3).build()));
        String target = "127.0.0.1:" + origin.server.getLocalPort();
        try (Socket keeping = ChainTestSupport.open(proxy.getListenAddress())) {
            // A client connection that stays open keeps the one server connection max_connections allows.
            TestSupport.write(keeping.getOutputStream(),
                    "GET http://" + target + "/kept HTTP/1.1\r\nHost: " + target + "\r\n\r\n");
            String head = TestSupport.readUntil(keeping.getInputStream(), "\r\n\r\n");
            assertTrue(head.startsWith("HTTP/1.1 200"), head);
            HttpResponse<String> refused = get(proxy, origin.url("/refused"));
            assertEquals(503, refused.statusCode(), refused.body());
        }
        assertEquals(1, origin.received.size());
        assertEquals(0, stat("upstream_rq_retry"));
        FlowRecord record = record(503);
        assertTrue(record.responseFlags().contains(ResponseFlag.UPSTREAM_OVERFLOW), record.toString());
        assertFalse(record.responseFlags().contains(ResponseFlag.UPSTREAM_RETRY_LIMIT_EXCEEDED), record.toString());
    }

    @Test
    void aRetryThatSucceedsClearsTheUrxOfTheAttemptBefore() throws Exception {
        ScriptedOrigin origin = new ScriptedOrigin(statuses(200));
        Socket first = TestSupport.refusingPort();
        Socket second = TestSupport.refusingPort();
        closeables.add(first);
        closeables.add(second);
        HttpProxyServer upstream = proxies.start(TestBootstrap.bootstrap());
        AtomicInteger lookups = new AtomicInteger();
        // The first attempt's route is two refusing chained proxies: it runs out of them (URX).
        // The retry's route is a working one.
        ChainedProxyManager chains = (request, queue, details) -> {
            if (lookups.getAndIncrement() == 0) {
                queue.add(ChainTestSupport.http(new InetSocketAddress("127.0.0.1", first.getLocalPort())));
                queue.add(ChainTestSupport.http(new InetSocketAddress("127.0.0.1", second.getLocalPort())));
            } else {
                queue.add(ChainTestSupport.http(upstream.getListenAddress()));
            }
        };
        HttpProxyServer proxy = start(TestBootstrap.bootstrap().withChainProxyManager(chains)
                .withRetryPolicy(policy(RetryOn.CONNECT_FAILURE).build()));
        HttpResponse<String> response = get(proxy, origin.url("/urx"));
        assertEquals(200, response.statusCode(), response.body());
        assertEquals(1, origin.received.size());
        assertEquals(1, value(stats, "cluster.127_0_0_1_" + second.getLocalPort() + ".upstream_rq_retry"));
        FlowRecord record = record(200);
        assertFalse(record.responseFlags().contains(ResponseFlag.UPSTREAM_RETRY_LIMIT_EXCEEDED), record.toString());
    }

    @Test
    void aServerThatClosesBeforeTheHeadIsRetriedUnderReset() throws Exception {
        Script closeFirst = (n, r, out, s) -> {
            if (n == 0) {
                s.close();
            } else {
                respond(out, 200, "second");
            }
        };
        ScriptedOrigin origin = new ScriptedOrigin(closeFirst);
        HttpProxyServer proxy = start(policy(RetryOn.RESET).build());
        HttpResponse<String> response = get(proxy, origin.url("/reset"));
        assertEquals(200, response.statusCode());
        assertEquals("second", response.body());
        assertEquals(2, origin.received.size());
        assertEquals(2, origin.connections.get(), "each attempt on a connection of its own");
        assertEquals(1, stat("upstream_rq_retry"));
    }

    @Test
    void aServerThatClosesBeforeTheHeadIsA502WithoutAPolicy() throws Exception {
        ScriptedOrigin origin = new ScriptedOrigin((n, r, out, s) -> s.close());
        HttpProxyServer proxy = start(TestBootstrap.bootstrap());
        assertEquals(502, get(proxy, origin.url("/reset")).statusCode());
        assertEquals(1, origin.received.size());
        // Nor does connect-failure alone retry it.
        ScriptedOrigin again = new ScriptedOrigin((n, r, out, s) -> s.close());
        HttpProxyServer narrow = start(policy(RetryOn.CONNECT_FAILURE).build());
        assertEquals(502, get(narrow, again.url("/reset")).statusCode());
        assertEquals(1, again.received.size());
    }

    @Test
    void fiveXxRetriesAnyServerError() throws Exception {
        ScriptedOrigin origin = new ScriptedOrigin(statuses(500, 200));
        HttpProxyServer proxy = start(policy(RetryOn.FIVE_XX).build());
        HttpResponse<String> response = get(proxy, origin.url("/5xx"));
        assertEquals(200, response.statusCode());
        assertEquals("200 #1", response.body());
        assertEquals(1, stat("upstream_rq_retry"));
        assertEquals(1, stat("upstream_rq_retry_success"));
        assertEquals(1, stat("upstream_rq_5xx"), "the retried attempt's 500 counts as its status");
        // Counted when the exchange ends, which may be just after the client has the response.
        awaitValue(stats, "cluster.direct.upstream_rq_2xx", 1);
    }

    @Test
    void gatewayErrorRetriesOnly502To504() throws Exception {
        for (int status : new int[] {502, 503, 504}) {
            ScriptedOrigin origin = new ScriptedOrigin(statuses(status, 200));
            HttpProxyServer proxy = start(policy(RetryOn.GATEWAY_ERROR).build());
            assertEquals(200, get(proxy, origin.url("/gw")).statusCode(), "after " + status);
            assertEquals(2, origin.received.size());
        }
        ScriptedOrigin internal = new ScriptedOrigin(statuses(500, 200));
        HttpProxyServer proxy = start(policy(RetryOn.GATEWAY_ERROR).build());
        HttpResponse<String> response = get(proxy, internal.url("/gw"));
        assertEquals(500, response.statusCode());
        assertEquals("500 #0", response.body());
        assertEquals(1, internal.received.size());
    }

    @Test
    void retriable4xxRetriesAConflictOnly() throws Exception {
        ScriptedOrigin origin = new ScriptedOrigin(statuses(409, 200));
        HttpProxyServer proxy = start(policy(RetryOn.RETRIABLE_4XX).build());
        assertEquals(200, get(proxy, origin.url("/409")).statusCode());
        assertEquals(2, origin.received.size());

        // Without it a 409 is relayed; with it, other 4xx are.
        ScriptedOrigin without = new ScriptedOrigin(statuses(409, 200));
        HttpProxyServer fiveXx = start(policy(RetryOn.FIVE_XX).build());
        assertEquals(409, get(fiveXx, without.url("/409")).statusCode());
        assertEquals(1, without.received.size());
        ScriptedOrigin tooMany = new ScriptedOrigin(statuses(429, 200));
        assertEquals(429, get(proxy, tooMany.url("/429")).statusCode());
        assertEquals(1, tooMany.received.size());
    }

    @Test
    void retriableStatusCodesRetriesTheListedOnes() throws Exception {
        ScriptedOrigin origin = new ScriptedOrigin(statuses(429, 200));
        HttpProxyServer proxy = start(policy(RetryOn.RETRIABLE_STATUS_CODES).retriableStatusCodes(429, 418).build());
        assertEquals(200, get(proxy, origin.url("/429")).statusCode());
        assertEquals(2, origin.received.size());
        ScriptedOrigin unlisted = new ScriptedOrigin(statuses(503, 200));
        assertEquals(503, get(proxy, unlisted.url("/503")).statusCode());
        assertEquals(1, unlisted.received.size());
        // As in Envoy, listed codes need the condition.
        ScriptedOrigin noCondition = new ScriptedOrigin(statuses(429, 200));
        HttpProxyServer other = start(policy(RetryOn.RESET).retriableStatusCodes(429).build());
        assertEquals(429, get(other, noCondition.url("/429")).statusCode());
        assertEquals(1, noCondition.received.size());
    }

    @Test
    void aRefusedStreamIsRetriedOnceTheProxysOwnResendsAreSpent() throws Exception {
        // The proxy sends a refused stream again up to three times on its own; the policy takes over after.
        AtomicInteger streams = new AtomicInteger();
        H2TestOrigin.Handler refuseFour = s -> {
            s.readBody();
            if (streams.incrementAndGet() <= 4) {
                s.reset(ErrorCode.REFUSED_STREAM);
                return;
            }
            s.respond(200, false);
            s.data("served".getBytes(StandardCharsets.UTF_8), true);
        };
        try (H2TestOrigin origin = new H2TestOrigin(Http2UpstreamTest.originContext(), refuseFour)) {
            HttpProxyServer proxy = start(Http2UpstreamTest.mitm().withRetryPolicy(policy(RetryOn.REFUSED_STREAM).build()));
            HttpClient client = TestSupport.client(proxy, Http2UpstreamTest.proxyCa.clientContext());
            clients.add(client);
            HttpResponse<String> response = client.send(HttpRequest.newBuilder(URI.create(origin.url("/refused")))
                    .timeout(Duration.ofSeconds(30)).build(), HttpResponse.BodyHandlers.ofString());
            assertEquals(200, response.statusCode());
            assertEquals("served", response.body());
            assertEquals(5, streams.get());
        }
        // Without the condition, the fourth refusal is the client's 502.
        AtomicInteger refusedOnly = new AtomicInteger();
        H2TestOrigin.Handler refuseAlways = s -> {
            s.readBody();
            refusedOnly.incrementAndGet();
            s.reset(ErrorCode.REFUSED_STREAM);
        };
        try (H2TestOrigin origin = new H2TestOrigin(Http2UpstreamTest.originContext(), refuseAlways)) {
            HttpProxyServer proxy = start(Http2UpstreamTest.mitm().withRetryPolicy(policy(RetryOn.RETRIABLE_4XX).build()));
            HttpClient client = TestSupport.client(proxy, Http2UpstreamTest.proxyCa.clientContext());
            clients.add(client);
            HttpResponse<String> response = client.send(HttpRequest.newBuilder(URI.create(origin.url("/refused")))
                    .timeout(Duration.ofSeconds(30)).build(), HttpResponse.BodyHandlers.ofString());
            assertEquals(502, response.statusCode());
            assertEquals(4, refusedOnly.get());
        }
    }

    // ---------------------------------------------------------------------------------------
    // num_retries, URX and the stats
    // ---------------------------------------------------------------------------------------

    @Test
    void numRetriesIsTheMostRetriesAndItsExhaustionIsUrx() throws Exception {
        ScriptedOrigin origin = new ScriptedOrigin(statuses(503));
        HttpProxyServer proxy = start(policy(RetryOn.FIVE_XX).numRetries(2).build());
        HttpResponse<String> response = get(proxy, origin.url("/always"));
        assertEquals(503, response.statusCode());
        assertEquals("503 #2", response.body(), "the last attempt's response");
        assertEquals(3, origin.received.size(), "the first attempt and two retries");
        assertEquals(2, stat("upstream_rq_retry"));
        assertEquals(1, stat("upstream_rq_retry_limit_exceeded"));
        assertEquals(0, stat("upstream_rq_retry_success"));
        assertTrue(record(503).responseFlags().contains(ResponseFlag.UPSTREAM_RETRY_LIMIT_EXCEEDED));
    }

    @Test
    void zeroRetriesSendsOnceAndStillSaysTheLimitWasReached() throws Exception {
        ScriptedOrigin origin = new ScriptedOrigin(statuses(503, 200));
        HttpProxyServer proxy = start(policy(RetryOn.FIVE_XX).numRetries(0).build());
        assertEquals(503, get(proxy, origin.url("/once")).statusCode());
        assertEquals(1, origin.received.size());
        assertEquals(0, stat("upstream_rq_retry"));
        assertEquals(1, stat("upstream_rq_retry_limit_exceeded"));
        assertTrue(record(503).responseFlags().contains(ResponseFlag.UPSTREAM_RETRY_LIMIT_EXCEEDED));
    }

    @Test
    void aSuccessfulFirstAttemptCountsNoRetryStats() throws Exception {
        ScriptedOrigin origin = new ScriptedOrigin(statuses(200));
        HttpProxyServer proxy = start(policy(RetryOn.FIVE_XX, RetryOn.RESET).build());
        assertEquals(200, get(proxy, origin.url("/fine")).statusCode());
        assertEquals(0, stat("upstream_rq_retry"));
        assertEquals(0, stat("upstream_rq_retry_success"));
        assertEquals(0, stat("upstream_rq_retry_limit_exceeded"));
    }

    @Test
    void staleConnectionResendsDoNotUseUpNumRetries() throws Exception {
        // Request 0 is answered on a kept-alive connection; request 1, on that connection, finds it
        // closed (a stale connection, sent again on its own); then a 503 the policy retries.
        Script script = (n, r, out, s) -> {
            switch (n) {
                case 0 -> respond(out, 200, "first");
                case 1 -> s.close();
                case 2 -> respond(out, 503, "busy");
                default -> respond(out, 200, "second");
            }
        };
        ScriptedOrigin origin = new ScriptedOrigin(script);
        HttpProxyServer proxy = start(policy(RetryOn.FIVE_XX).numRetries(1).build());
        HttpClient client = client(proxy);
        assertEquals("first", client.send(HttpRequest.newBuilder(URI.create(origin.url("/a"))).build(),
                HttpResponse.BodyHandlers.ofString()).body());
        HttpResponse<String> second = client.send(HttpRequest.newBuilder(URI.create(origin.url("/b"))).build(),
                HttpResponse.BodyHandlers.ofString());
        assertEquals(200, second.statusCode());
        assertEquals("second", second.body());
        assertEquals(4, origin.received.size());
        assertEquals(0, origin.received.get(1).connection(), "the stale request went on the kept-alive connection");
        assertEquals(2, stat("upstream_rq_retry"), "the stale resend and the policy's retry");
        assertEquals(0, stat("upstream_rq_retry_limit_exceeded"));
        assertEquals(1, stat("upstream_rq_retry_success"));
    }

    // ---------------------------------------------------------------------------------------
    // per_try_timeout
    // ---------------------------------------------------------------------------------------

    @Test
    void aPerTryTimeoutEndsTheAttemptAndTheNextOneAnswers() throws Exception {
        Script slowFirst = (n, r, out, s) -> {
            if (n == 0) {
                Thread.sleep(10_000);
                s.close();
            } else {
                respond(out, 200, "in time");
            }
        };
        ScriptedOrigin origin = new ScriptedOrigin(slowFirst);
        HttpProxyServer proxy = start(policy(RetryOn.RESET).perTryTimeout(Duration.ofMillis(300)).build());
        long start = System.nanoTime();
        HttpResponse<String> response = get(proxy, origin.url("/slow"));
        long took = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - start);
        assertEquals(200, response.statusCode());
        assertEquals("in time", response.body());
        assertTrue(took >= 300 && took < 5_000, "took " + took + " ms");
        assertEquals(1, stat("upstream_rq_per_try_timeout"));
        assertEquals(1, stat("upstream_rq_retry"));
    }

    /**
     * A response head that arrives whole in the first read, which the read throttle holds for far
     * longer than the per-try timeout: the throttled wait ends at the timeout.
     */
    @Test
    void aHeadThrottledInItsFirstReadEndsAtThePerTryTimeout() throws Exception {
        String padding = "x".repeat(6_000);
        ScriptedOrigin origin = new ScriptedOrigin((n, r, out, s) -> {
            out.write(("HTTP/1.1 200 OK\r\nX-Padding: " + padding + "\r\nContent-Length: 0\r\n\r\n")
                    .getBytes(StandardCharsets.US_ASCII));
            out.flush();
        });
        // A byte a second, read: some 6,000 s for the head without the bound.
        HttpProxyServer proxy = start(TestBootstrap.bootstrap().withThrottling(1, 0)
                .withRetryPolicy(policy(RetryOn.GATEWAY_ERROR).perTryTimeout(Duration.ofMillis(300)).build()));
        org.junit.jupiter.api.Assertions.assertTimeoutPreemptively(Duration.ofSeconds(30),
                () -> assertEquals(504, get(proxy, origin.url("/throttled")).statusCode()));
    }

    @Test
    void theLastAttemptsPerTryTimeoutIsA504WithUtAndUrx() throws Exception {
        ScriptedOrigin origin = new ScriptedOrigin((n, r, out, s) -> {
            Thread.sleep(10_000);
            s.close();
        });
        HttpProxyServer proxy = start(policy(RetryOn.GATEWAY_ERROR).perTryTimeout(Duration.ofMillis(200)).build());
        long start = System.nanoTime();
        assertEquals(504, get(proxy, origin.url("/never")).statusCode());
        long took = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - start);
        assertTrue(took >= 400 && took < 5_000, "two attempts of 200 ms took " + took + " ms");
        assertEquals(2, origin.received.size());
        assertEquals(2, stat("upstream_rq_per_try_timeout"));
        FlowRecord record = record(504);
        assertTrue(record.responseFlags().contains(ResponseFlag.UPSTREAM_REQUEST_TIMEOUT), record.toString());
        assertTrue(record.responseFlags().contains(ResponseFlag.UPSTREAM_RETRY_LIMIT_EXCEEDED), record.toString());
    }

    // ---------------------------------------------------------------------------------------
    // Safety
    // ---------------------------------------------------------------------------------------

    @Test
    void aPostIsNotRetriedUnlessThePolicyOptsIn() throws Exception {
        byte[] body = H2TestOrigin.bytes(5_000, 7);
        ScriptedOrigin origin = new ScriptedOrigin(statuses(503, 200));
        HttpProxyServer proxy = start(policy(RetryOn.FIVE_XX).build());
        HttpResponse<String> refused = send(proxy, HttpRequest.newBuilder(URI.create(origin.url("/post")))
                .POST(HttpRequest.BodyPublishers.ofByteArray(body)).build());
        assertEquals(503, refused.statusCode());
        assertEquals(1, origin.received.size());
        assertEquals(0, stat("upstream_rq_retry_limit_exceeded"), "a POST is not the policy's to retry");

        ScriptedOrigin again = new ScriptedOrigin(statuses(503, 200));
        HttpProxyServer optIn = start(policy(RetryOn.FIVE_XX).retryNonIdempotent(true).build());
        HttpResponse<String> retried = send(optIn, HttpRequest.newBuilder(URI.create(again.url("/post")))
                .POST(HttpRequest.BodyPublishers.ofByteArray(body)).build());
        assertEquals(200, retried.statusCode());
        assertEquals(2, again.received.size());
        for (Received r : again.received) {
            assertEquals("POST", r.method());
            assertArrayEquals(body, r.body(), "sent again byte for byte");
        }
    }

    @Test
    void aChunkedBodyWithinTheLimitIsReplayedByteForByte() throws Exception {
        byte[] body = H2TestOrigin.bytes(20_000, 3);
        ScriptedOrigin origin = new ScriptedOrigin(statuses(503, 200));
        HttpProxyServer proxy = start(policy(RetryOn.FIVE_XX).maxReplayBytes(20_000).build());
        // A body of unknown length: chunked.
        HttpResponse<String> response = send(proxy, HttpRequest.newBuilder(URI.create(origin.url("/put")))
                .PUT(HttpRequest.BodyPublishers.ofInputStream(() -> new ByteArrayInputStream(body))).build());
        assertEquals(200, response.statusCode());
        assertEquals(2, origin.received.size());
        for (Received r : origin.received) assertArrayEquals(body, r.body());
    }

    @Test
    void requestTrailersReachAnHttp1ServerOnEveryAttempt() throws Exception {
        ScriptedOrigin origin = new ScriptedOrigin(statuses(503, 200));
        HttpProxyServer proxy = start(policy(RetryOn.FIVE_XX).build());
        String response = TestSupport.rawExchange(proxy.getListenAddress(), "PUT " + origin.url("/trailers")
                + " HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
                + "5\r\nhello\r\n0\r\nX-Checksum: abc123\r\n\r\n");
        assertTrue(response.startsWith("HTTP/1.1 200"), response);
        assertEquals(2, origin.received.size());
        for (Received r : origin.received) {
            assertArrayEquals("hello".getBytes(StandardCharsets.US_ASCII), r.body());
            assertEquals(List.of("X-Checksum: abc123"), r.trailers());
        }
        // Without trailers, a body read for replay still goes with its length.
        ScriptedOrigin plain = new ScriptedOrigin(statuses(503, 200));
        TestSupport.rawExchange(proxy.getListenAddress(), "PUT " + plain.url("/plain")
                + " HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
                + "5\r\nhello\r\n0\r\n\r\n");
        assertEquals(2, plain.received.size());
        for (Received r : plain.received) assertArrayEquals("hello".getBytes(StandardCharsets.US_ASCII), r.body());
    }

    @Test
    void aMalformedBodyReadForReplayIsA400AndReachesNoServer() throws Exception {
        ScriptedOrigin origin = new ScriptedOrigin(statuses(200));
        HttpProxyServer proxy = start(policy(RetryOn.FIVE_XX).build());
        String response = TestSupport.rawExchange(proxy.getListenAddress(), "PUT " + origin.url("/bad")
                + " HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
                + "zz\r\nhello\r\n0\r\n\r\n");
        assertTrue(response.startsWith("HTTP/1.1 400"), response);
        FlowRecord record = flows.await("the malformed request's record", r -> true);
        assertTrue(record.responseFlags().contains(ResponseFlag.DOWNSTREAM_CONNECTION_TERMINATION), record.toString());
        assertEquals(0, origin.received.size());
    }

    @Test
    void aClientThatLeavesWhileItsBodyIsReadForReplayIsADownstreamDisconnect() throws Exception {
        ScriptedOrigin origin = new ScriptedOrigin(statuses(200));
        HttpProxyServer proxy = start(policy(RetryOn.FIVE_XX).build());
        try (Socket s = ChainTestSupport.open(proxy.getListenAddress())) {
            TestSupport.write(s.getOutputStream(), "PUT " + origin.url("/gone")
                    + " HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 100\r\n\r\nonly part of it");
        }
        FlowRecord record = flows.await("the abandoned request's record", r -> true);
        assertTrue(record.responseFlags().contains(ResponseFlag.DOWNSTREAM_CONNECTION_TERMINATION), record.toString());
        assertEquals(0, origin.received.size());
    }

    @Test
    void aBodyOverTheReplayLimitIsStreamedAndNotRetried() throws Exception {
        byte[] body = H2TestOrigin.bytes(50_000, 5);
        ScriptedOrigin declared = new ScriptedOrigin(statuses(503, 200));
        HttpProxyServer proxy = start(policy(RetryOn.FIVE_XX).maxReplayBytes(20_000).build());
        HttpResponse<String> response = send(proxy, HttpRequest.newBuilder(URI.create(declared.url("/put")))
                .PUT(HttpRequest.BodyPublishers.ofByteArray(body)).build());
        assertEquals(503, response.statusCode());
        assertEquals(1, declared.received.size());
        assertArrayEquals(body, declared.received.getFirst().body());

        // Of unknown length: found too large as it is read, and still sent whole.
        ScriptedOrigin chunked = new ScriptedOrigin(statuses(503, 200));
        HttpResponse<String> streamed = send(proxy, HttpRequest.newBuilder(URI.create(chunked.url("/put")))
                .PUT(HttpRequest.BodyPublishers.ofInputStream(() -> new ByteArrayInputStream(body))).build());
        assertEquals(503, streamed.statusCode());
        assertEquals(1, chunked.received.size());
        assertArrayEquals(body, chunked.received.getFirst().body());
        assertEquals(0, stat("upstream_rq_retry"));
        // A body at the limit exactly is replayed.
        byte[] atLimit = H2TestOrigin.bytes(20_000, 6);
        ScriptedOrigin edge = new ScriptedOrigin(statuses(503, 200));
        assertEquals(200, send(proxy, HttpRequest.newBuilder(URI.create(edge.url("/put")))
                .PUT(HttpRequest.BodyPublishers.ofByteArray(atLimit)).build()).statusCode());
        assertEquals(2, edge.received.size());
    }

    @Test
    void aBodyTheFiltersBufferedOverTheReplayLimitIsNotRetried() throws Exception {
        HttpFiltersSource buffering = new HttpFiltersSourceAdapter() {
            @Override
            public int getMaximumRequestBufferSizeInBytes() {
                return 1 << 20;
            }
        };
        HttpProxyServer proxy = start(TestBootstrap.bootstrap().withFiltersSource(buffering)
                .withRetryPolicy(policy(RetryOn.FIVE_XX).maxReplayBytes(1_000).build()));
        ScriptedOrigin large = new ScriptedOrigin(statuses(503, 200));
        byte[] body = H2TestOrigin.bytes(5_000, 9);
        assertEquals(503, send(proxy, HttpRequest.newBuilder(URI.create(large.url("/put")))
                .PUT(HttpRequest.BodyPublishers.ofByteArray(body)).build()).statusCode());
        assertEquals(1, large.received.size());
        ScriptedOrigin small = new ScriptedOrigin(statuses(503, 200));
        assertEquals(200, send(proxy, HttpRequest.newBuilder(URI.create(small.url("/put")))
                .PUT(HttpRequest.BodyPublishers.ofByteArray(H2TestOrigin.bytes(1_000, 9))).build()).statusCode());
        assertEquals(2, small.received.size());
    }

    @Test
    void aResetAfterTheHeadIsNotRetriedAndTheClientSeesTheTruncation() throws Exception {
        ScriptedOrigin origin = new ScriptedOrigin((n, r, out, s) -> {
            out.write("HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n0123456789".getBytes(StandardCharsets.US_ASCII));
            out.flush();
            s.close();
        });
        HttpProxyServer proxy = start(policy(RetryOn.RESET, RetryOn.FIVE_XX).numRetries(3).build());
        assertThrows(IOException.class, () -> get(proxy, origin.url("/cut")));
        TestSupport.eventually("the cut exchange's record", () -> !flows.records.isEmpty());
        assertEquals(1, origin.received.size());
        assertEquals(0, stat("upstream_rq_retry"));
    }

    @Test
    void anInterimResponseRelayedToTheClientEndsTheChanceOfARetry() throws Exception {
        ScriptedOrigin origin = new ScriptedOrigin((n, r, out, s) -> {
            if (n == 0) {
                out.write("HTTP/1.1 103 Early Hints\r\nLink: </a.css>; rel=preload\r\n\r\n"
                        .getBytes(StandardCharsets.US_ASCII));
            }
            respond(out, n == 0 ? 503 : 200, "#" + n);
        });
        HttpProxyServer proxy = start(policy(RetryOn.FIVE_XX).build());
        String response = TestSupport.rawExchange(proxy.getListenAddress(), "GET " + origin.url("/hints")
                + " HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n");
        assertTrue(response.startsWith("HTTP/1.1 103"), response);
        assertTrue(response.contains("HTTP/1.1 503"), response);
        assertEquals(1, origin.received.size());
    }

    // ---------------------------------------------------------------------------------------
    // Backoff and chained proxies
    // ---------------------------------------------------------------------------------------

    @Test
    void theWaitsBetweenAttemptsFollowTheBackoff() throws Exception {
        ScriptedOrigin origin = new ScriptedOrigin(statuses(503));
        RetryBackoff backoff = RetryBackoff.exponential(Duration.ofMillis(100), Duration.ofMillis(250));
        HttpProxyServer proxy = start(RetryPolicy.builder().retryOn(RetryOn.FIVE_XX).numRetries(3).backoff(backoff).build());
        assertEquals(503, get(proxy, origin.url("/backoff")).statusCode());
        assertEquals(4, origin.received.size());
        for (int i = 1; i < 4; i++) {
            long gap = origin.received.get(i).nanos() - origin.received.get(i - 1).nanos();
            Duration ceiling = backoff.ceiling(i);
            assertTrue(gap >= ceiling.toNanos(), "gap " + i + " was " + TimeUnit.NANOSECONDS.toMillis(gap)
                    + " ms, under " + ceiling.toMillis() + " ms");
        }
    }

    @Test
    void chainedProxyFailoverStillWorksWithAPolicy() throws Exception {
        ScriptedOrigin origin = new ScriptedOrigin(statuses(200));
        Socket refusing = TestSupport.refusingPort();
        closeables.add(refusing);
        HttpProxyServer upstream = proxies.start(TestBootstrap.bootstrap());
        HttpProxyServer proxy = start(TestBootstrap.bootstrap()
                .withChainProxyManager(ChainTestSupport.always(
                        ChainTestSupport.http(new InetSocketAddress(TestSupport.LOOPBACK, refusing.getLocalPort())),
                        ChainTestSupport.http(upstream.getListenAddress())))
                .withRetryPolicy(policy(RetryOn.CONNECT_FAILURE, RetryOn.FIVE_XX).build()));
        HttpResponse<String> response = get(proxy, origin.url("/chained"));
        assertEquals(200, response.statusCode());
        assertEquals(1, origin.received.size());
        FlowRecord record = record(200);
        assertFalse(record.responseFlags().contains(ResponseFlag.UPSTREAM_RETRY_LIMIT_EXCEEDED), record.toString());
    }

    @Test
    void withoutAPolicyNothingNewIsRetried() throws Exception {
        assertEquals(null, TestBootstrap.bootstrap().getRetryPolicy(), "off by default");
        ScriptedOrigin origin = new ScriptedOrigin(statuses(503, 200));
        HttpProxyServer proxy = start(TestBootstrap.bootstrap());
        assertEquals(503, get(proxy, origin.url("/off")).statusCode());
        assertEquals(1, origin.received.size());
        // A policy that names no condition retries nothing either.
        ScriptedOrigin none = new ScriptedOrigin(statuses(503, 200));
        HttpProxyServer empty = start(RetryPolicy.builder().numRetries(3).build());
        assertEquals(503, get(empty, none.url("/none")).statusCode());
        assertEquals(1, none.received.size());
    }
}

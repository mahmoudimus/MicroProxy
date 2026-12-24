package org.microproxy.starlark;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.microproxy.MetricsAssertions.value;

import com.sun.net.httpserver.HttpServer;
import java.io.BufferedInputStream;
import java.io.InputStream;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.microproxy.CircuitBreakers;
import org.microproxy.FlowRecord;
import org.microproxy.H2StreamClient;
import org.microproxy.HttpProxyServer;
import org.microproxy.HttpProxyServerBootstrap;
import org.microproxy.MicroProxy;
import org.microproxy.RecordedFlows;
import org.microproxy.ResponseFlag;
import org.microproxy.RetryBackoff;
import org.microproxy.RetryPolicy;
import org.microproxy.TestBootstrap;
import org.microproxy.TestSupport;
import org.microproxy.stats.StatsRegistry;

/**
 * A script's {@code upstream_policy(req, ctx)} sets an exchange's retry policy, {@code
 * max_stream_duration} and {@code stream_idle_timeout}, as Envoy's per-route values; a dict it
 * cannot read fails the hook, and the proxy's settings stand.
 */
class ScriptedUpstreamPolicyTest {

    private final List<AutoCloseable> closeables = new ArrayList<>();
    private final RecordedFlows flows = new RecordedFlows();
    private final StatsRegistry stats = StatsRegistry.create();

    @AfterEach
    void tearDown() throws Exception {
        for (AutoCloseable c : closeables.reversed()) c.close();
    }

    /**
     * An HTTP/1.1 origin, one request per connection: {@code /stall} answers nothing until the
     * proxy closes the connection (at most 20 s), {@code /slow} answers {@code 200} after 600 ms,
     * and any other path {@code 503} the first time and {@code 200} after.
     */
    private static final class Origin implements AutoCloseable {
        final AtomicInteger arrivals = new AtomicInteger();
        private final Set<String> seen = ConcurrentHashMap.newKeySet();
        final TestSupport.RawServer server = TestSupport.rawServer(this::serve);

        private void serve(Socket s) throws Exception {
            InputStream in = new BufferedInputStream(s.getInputStream());
            String head = TestSupport.readUntil(in, "\r\n\r\n");
            if (!head.endsWith("\r\n\r\n")) return;
            String path = URI.create(head.split(" ", 3)[1]).getPath();
            arrivals.incrementAndGet();
            if (path.equals("/stall")) {
                s.setSoTimeout(20_000);
                try {
                    while (in.read() >= 0) {
                        // until the proxy closes it
                    }
                } catch (SocketTimeoutException ignored) {
                    // not closed: answer late
                }
            } else if (path.equals("/slow")) {
                Thread.sleep(600);
            } else if (seen.add(path)) {
                TestSupport.write(s.getOutputStream(), "HTTP/1.1 503 Unavailable\r\nContent-Length: 3\r\n"
                        + "Connection: close\r\n\r\n503");
                return;
            }
            TestSupport.write(s.getOutputStream(), "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
        }

        String url(String path) {
            return "http://127.0.0.1:" + server.port() + path;
        }

        @Override
        public void close() throws Exception {
            server.close();
        }
    }

    private Origin origin() {
        Origin origin = new Origin();
        closeables.add(origin);
        return origin;
    }

    private HttpProxyServer start(String script, HttpProxyServerBootstrap bootstrap) throws Exception {
        ScriptedProxy scripted = ScriptedProxy.builder(script, "upstream_policy.star").build();
        HttpProxyServer proxy = bootstrap.withPort(0).withStats(stats).plusActivityTracker(flows)
                .withFiltersSource(scripted).start();
        closeables.add(proxy::abort);
        return proxy;
    }

    private HttpResponse<String> get(HttpProxyServer proxy, String url) throws Exception {
        HttpClient client = TestSupport.client(proxy);
        closeables.add(client::close);
        return client.send(HttpRequest.newBuilder(URI.create(url)).timeout(Duration.ofSeconds(30)).build(),
                HttpResponse.BodyHandlers.ofString());
    }

    private long stat(String name) {
        return value(stats, "cluster.direct." + name);
    }

    private static RetryPolicy retry5xx() {
        return RetryPolicy.builder().retryOn(RetryPolicy.RetryOn.FIVE_XX).backoff(RetryBackoff.none()).build();
    }

    // ---------------------------------------------------------------------------------------
    // The retry policy
    // ---------------------------------------------------------------------------------------

    @Test
    void aScriptRetriesFiveHundredsForOnePathOnly() throws Exception {
        Origin origin = origin();
        HttpProxyServer proxy = start("""
                def upstream_policy(req, ctx):
                    if req.path.startswith("/flaky"):
                        return {"retry_on": "5xx", "num_retries": 1, "per_try_timeout_ms": 5000}
                    if req.path.startswith("/listed"):
                        return {"retry_on": ["retriable-status-codes"], "retriable_status_codes": [503]}
                    return None
                """, TestBootstrap.bootstrap());
        HttpResponse<String> flaky = get(proxy, origin.url("/flaky"));
        assertEquals(200, flaky.statusCode(), flaky.body());
        assertEquals(2, origin.arrivals.get());
        assertEquals(1, stat("upstream_rq_retry"));

        HttpResponse<String> other = get(proxy, origin.url("/other"));
        assertEquals(503, other.statusCode(), "not retried: the proxy has no retry policy");
        assertEquals(3, origin.arrivals.get());
        assertEquals(1, stat("upstream_rq_retry"));

        assertEquals(200, get(proxy, origin.url("/listed")).statusCode(), "lists of names and codes");
        assertEquals(2, stat("upstream_rq_retry"));
    }

    @Test
    void aPerTryTimeoutTooLongToCountInNanosecondsIsAcceptedAndNeverRunsOut() throws Exception {
        // 10^13 ms is past what a long counts in nanoseconds (about 292 years): it saturates.
        Origin origin = origin();
        HttpProxyServer proxy = start("""
                def upstream_policy(req, ctx):
                    return {"retry_on": "5xx", "per_try_timeout_ms": 10000000000000}
                """, TestBootstrap.bootstrap());
        HttpResponse<String> response = get(proxy, origin.url("/huge"));
        assertEquals(200, response.statusCode(), response.body());
        assertEquals("ok", response.body());
        assertEquals(2, origin.arrivals.get());
        assertEquals(1, stat("upstream_rq_retry"));
        assertEquals(0, stat("upstream_rq_per_try_timeout"));
    }

    @Test
    void aScriptsPolicyReplacesTheProxys() throws Exception {
        Origin origin = origin();
        HttpProxyServer proxy = start("""
                def upstream_policy(req, ctx):
                    if req.path == "/off":
                        return {"retry_on": ""}
                    return None
                """, TestBootstrap.bootstrap().withRetryPolicy(retry5xx()));
        assertEquals(503, get(proxy, origin.url("/off")).statusCode(), "a policy that retries nothing");
        assertEquals(200, get(proxy, origin.url("/on")).statusCode(), "the proxy's policy");
        assertEquals(1, stat("upstream_rq_retry"));
    }

    @Test
    void aDictTheProxyCannotReadFailsTheHookAndTheProxysPolicyStands() throws Exception {
        Origin origin = origin();
        // Each would turn retries off if it were read; instead each fails the hook.
        HttpProxyServer proxy = start("""
                def upstream_policy(req, ctx):
                    if req.path == "/unknown":
                        return {"retry_on": "", "bogus": 1}
                    if req.path == "/type":
                        return {"retry_on": "", "num_retries": "two"}
                    if req.path == "/name":
                        return {"retry_on": "sometimes"}
                    if req.path == "/negative":
                        return {"retry_on": "", "max_stream_duration_ms": -1}
                    if req.path == "/code":
                        return {"retry_on": "", "retriable_status_codes": [99]}
                    if req.path == "/list":
                        return [{"retry_on": ""}]
                    if req.path == "/error":
                        return {"retry_on": ""} if 1 // 0 else None
                    return None
                """, TestBootstrap.bootstrap().withRetryPolicy(retry5xx()));
        List<String> paths = List.of("/unknown", "/type", "/name", "/negative", "/code", "/list", "/error");
        for (String path : paths) {
            HttpResponse<String> response = get(proxy, origin.url(path));
            assertEquals(200, response.statusCode(), path + ": retried by the proxy's policy: " + response.body());
        }
        assertEquals(paths.size(), stat("upstream_rq_retry"));
        assertEquals(2 * paths.size(), origin.arrivals.get());
    }

    @Test
    void aScriptsRetryPolicyIsHeldToTheMaxRetriesBreaker() throws Exception {
        Origin origin = origin();
        // No proxy policy: the script's alone retries, and max_retries=0 refuses it as overflow.
        HttpProxyServer proxy = start("""
                def upstream_policy(req, ctx):
                    return {"retry_on": "5xx", "num_retries": 3}
                """, TestBootstrap.bootstrap()
                .withCircuitBreakers(CircuitBreakers.of(new CircuitBreakers.Thresholds(1024, 1024, 1024, 0))));
        HttpResponse<String> response = get(proxy, origin.url("/refused"));
        assertEquals(503, response.statusCode(), response.body());
        assertEquals(1, origin.arrivals.get(), "no retry sent");
        assertEquals(0, stat("upstream_rq_retry"));
        assertEquals(1, stat("upstream_rq_retry_overflow"));
        FlowRecord r = flows.await("the 503 record", x -> x.responseCode() == 503);
        assertTrue(r.responseFlags().contains(ResponseFlag.UPSTREAM_OVERFLOW), r.toString());
    }

    @Test
    void aScriptsRetryPolicyKeepsTheProxysRetryBudget() throws Exception {
        Origin origin = origin();
        // The script's policy has no budget: the proxy's budget of nothing refuses its retry.
        HttpProxyServer proxy = start("""
                def upstream_policy(req, ctx):
                    return {"retry_on": "5xx", "num_retries": 3}
                """, TestBootstrap.bootstrap().withRetryPolicy(RetryPolicy.builder().budget(0, 0).build()));
        HttpResponse<String> response = get(proxy, origin.url("/budget"));
        assertEquals(503, response.statusCode(), response.body());
        assertEquals(1, origin.arrivals.get(), "no retry sent");
        assertEquals(0, stat("upstream_rq_retry"));
        assertEquals(1, stat("upstream_rq_retry_overflow"));
    }

    // ---------------------------------------------------------------------------------------
    // max_stream_duration and stream_idle_timeout
    // ---------------------------------------------------------------------------------------

    @Test
    void aScriptsMaxStreamDurationEndsTheExchange() throws Exception {
        Origin origin = origin();
        HttpProxyServer proxy = start("""
                def upstream_policy(req, ctx):
                    return {"max_stream_duration_ms": 300} if req.path == "/stall" else None
                """, TestBootstrap.bootstrap());
        long started = System.nanoTime();
        HttpResponse<String> response = get(proxy, origin.url("/stall"));
        long elapsed = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started);
        assertEquals(408, response.statusCode(), response.body());
        assertTrue(elapsed >= 250 && elapsed < 10_000, "408 after " + elapsed + " ms");
        FlowRecord r = flows.await("the 408 record", x -> x.responseCode() == 408);
        assertTrue(r.responseFlags().contains(ResponseFlag.DURATION_TIMEOUT), r.toString());
        assertEquals("max_duration_timeout", r.responseCodeDetails());
    }

    /** For a {@code CONNECT} it is the time its tunnel has to open in. */
    @Test
    void aScriptsMaxStreamDurationEndsAConnectBeingSetUp() throws Exception {
        HttpProxyServer proxy = start("""
                def upstream_policy(req, ctx):
                    return {"max_stream_duration_ms": 300} if req.method == "CONNECT" else None
                """, TestBootstrap.bootstrap().withServerResolver((host, port) -> {
                    try {
                        Thread.sleep(20_000);
                    } catch (InterruptedException e) {
                        // the limit
                    }
                    throw new java.net.UnknownHostException(host);
                }));
        try (Socket client = new Socket(proxy.getListenAddress().getAddress(), proxy.getListenAddress().getPort())) {
            client.setSoTimeout(30_000);
            TestSupport.write(client.getOutputStream(), "CONNECT slow.test:443 HTTP/1.1\r\nHost: slow.test:443\r\n\r\n");
            String head = TestSupport.readUntil(client.getInputStream(), "\r\n\r\n");
            assertTrue(head.startsWith("HTTP/1.1 408 "), head);
        }
        FlowRecord r = flows.await("the 408 record", x -> x.responseCode() == 408);
        assertEquals("max_duration_timeout", r.responseCodeDetails());
    }

    @Test
    void aScriptsZeroMaxStreamDurationLiftsTheProxysLimit() throws Exception {
        Origin origin = origin();
        HttpProxyServer proxy = start("""
                def upstream_policy(req, ctx):
                    return {"max_stream_duration_ms": 0} if req.path == "/slow" else None
                """, TestBootstrap.bootstrap().withMaxStreamDuration(Duration.ofMillis(300)));
        HttpResponse<String> slow = get(proxy, origin.url("/slow"));
        assertEquals(200, slow.statusCode(), "the script lifted the limit");
        assertEquals("ok", slow.body());
        assertEquals(408, get(proxy, origin.url("/stall")).statusCode(), "the proxy's limit");
    }

    @Test
    void aScriptsStreamIdleTimeoutFiresBeforeTheProxys() throws Exception {
        HttpServer echo = TestSupport.origin(TestSupport.echo());
        closeables.add(() -> echo.stop(0));
        String upstream = "127.0.0.1:" + echo.getAddress().getPort();
        HttpProxyServer proxy = start("""
                def upstream_policy(req, ctx):
                    return {"stream_idle_timeout_ms": 300} if req.path == "/stalled" else None
                """, TestBootstrap.bootstrap().withReverseProxy("http://" + upstream).withHttp2Cleartext(true)
                .withIdleConnectionTimeout(Duration.ofSeconds(30)).withStreamIdleTimeout(Duration.ofSeconds(30)));
        H2StreamClient client = H2StreamClient.cleartext(proxy.getListenAddress(), upstream);
        closeables.add(client);
        long started = System.nanoTime();
        H2StreamClient.Stream stalled = client.open(client.request("POST", "/stalled", "content-length", "10"), false);
        stalled.out().write("ab".getBytes(StandardCharsets.US_ASCII));
        assertEquals(408, stalled.status());
        long elapsed = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started);
        assertTrue(elapsed >= 250 && elapsed < 10_000, "408 after " + elapsed + " ms");
        FlowRecord r = flows.await("the 408 record", x -> x.responseCode() == 408);
        assertTrue(r.responseFlags().contains(ResponseFlag.STREAM_IDLE_TIMEOUT), r.toString());
        // Another stream keeps the proxy's.
        assertEquals(200, client.open(client.request("GET", "/other"), true).status());
    }
}

package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.microproxy.ReverseRoutes.route;

import com.sun.net.httpserver.HttpServer;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

/**
 * A reverse proxy's routes and clusters ({@link ReverseRoutes}) with settings of their own: a
 * route's retry policy and duration limit, over the proxy's and under a filter's, and a cluster's
 * connect timeout.
 */
@Timeout(value = 60, unit = TimeUnit.SECONDS)
class ReverseRoutesSettingsTest {

    private final ChainTestSupport.Proxies proxies = new ChainTestSupport.Proxies();
    private final List<AutoCloseable> closeables = new ArrayList<>();
    /** Released when the test ends: what an origin holds until then. */
    private final CountDownLatch end = new CountDownLatch(1);

    @AfterEach
    void tearDown() throws Exception {
        end.countDown();
        for (int i = closeables.size() - 1; i >= 0; i--) closeables.get(i).close();
        proxies.close();
    }

    /**
     * Answers {@code 503} to the first {@link #failures} requests, then {@code 200}; {@code /hold}
     * waits for the test's end.
     */
    private final class Origin {
        final AtomicInteger failures = new AtomicInteger();
        final AtomicInteger requests = new AtomicInteger();
        final java.util.Queue<String> bodies = new java.util.concurrent.ConcurrentLinkedQueue<>();
        /** Each request's Content-Length: "-" for none, as a body streamed in chunks has. */
        final java.util.Queue<String> lengths = new java.util.concurrent.ConcurrentLinkedQueue<>();
        final HttpServer server;

        Origin() {
            server = TestSupport.origin(exchange -> {
                requests.incrementAndGet();
                String length = exchange.getRequestHeaders().getFirst("Content-Length");
                lengths.add(length == null ? "-" : length);
                bodies.add(new String(exchange.getRequestBody().readAllBytes(), java.nio.charset.StandardCharsets.UTF_8));
                if (exchange.getRequestURI().getPath().startsWith("/hold")) {
                    try {
                        end.await();
                    } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                    }
                }
                boolean fail = failures.getAndUpdate(n -> Math.max(0, n - 1)) > 0;
                TestSupport.fixed(fail ? 503 : 200, fail ? "failed" : "ok").handle(exchange);
            });
            closeables.add(() -> server.stop(0));
        }

        UpstreamCluster cluster(String name) {
            return UpstreamCluster.builder(name, "http").endpoint("127.0.0.1", server.getAddress().getPort()).build();
        }
    }

    private HttpProxyServer start(HttpProxyServerBootstrap bootstrap, ReverseRoutes.RouteBuilder... routes) {
        return proxies.start(bootstrap.withReverseRoutes(ReverseRoutes.of(routes)));
    }

    private static String get(HttpProxyServer proxy, String path) throws Exception {
        return TestSupport.rawExchange(proxy.getListenAddress(),
                "GET " + path + " HTTP/1.1\r\nHost: www.example.test\r\nConnection: close\r\n\r\n");
    }

    /** A {@code PUT} of {@code hello} in chunks. */
    private static String putChunked(HttpProxyServer proxy, String path) throws Exception {
        return TestSupport.rawExchange(proxy.getListenAddress(), "PUT " + path + " HTTP/1.1\r\nHost: www.example.test\r\n"
                + "Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\nhello\r\n0\r\n\r\n");
    }

    private static int status(String response) {
        return Integer.parseInt(response.substring(9, 12));
    }

    private static RetryPolicy oneRetryOn5xx() {
        return RetryPolicy.builder().retryOn(RetryPolicy.RetryOn.FIVE_XX).numRetries(1).backoff(RetryBackoff.none()).build();
    }

    @Test
    void aRoutesRetryPolicyRetriesItsRequestsOnly() throws Exception {
        Origin origin = new Origin();
        HttpProxyServer proxy = start(MicroProxy.bootstrap(),
                route().pathPrefix("/r").to(origin.cluster("retried")).retryPolicy(oneRetryOn5xx()),
                route().to(origin.cluster("plain")));

        origin.failures.set(1);
        assertEquals(200, status(get(proxy, "/r/x")), "the route's policy sent it again");
        assertEquals(2, origin.requests.get());

        origin.failures.set(1);
        assertEquals(503, status(get(proxy, "/other")), "the proxy has no policy");
        assertEquals(3, origin.requests.get());
    }

    @Test
    void aRoutesRetryPolicySendsABodyAgainThoughTheProxyHasNoPolicy() throws Exception {
        Origin origin = new Origin();
        HttpProxyServer proxy = start(MicroProxy.bootstrap(),
                route().to(origin.cluster("retried")).retryPolicy(oneRetryOn5xx()));
        origin.failures.set(1);
        String response = TestSupport.rawExchange(proxy.getListenAddress(), "PUT /r HTTP/1.1\r\nHost: www.example.test\r\n"
                + "Content-Length: 5\r\nConnection: close\r\n\r\nhello");
        assertEquals(200, status(response), response);
        assertEquals(List.of("hello", "hello"), List.copyOf(origin.bodies));
    }

    @Test
    void aRouteWithoutRetriesStreamsItsBodyNextToOneWithRetries() throws Exception {
        Origin origin = new Origin();
        HttpProxyServer proxy = start(MicroProxy.bootstrap(),
                route().pathPrefix("/r").to(origin.cluster("retried")).retryPolicy(oneRetryOn5xx()),
                route().to(origin.cluster("plain")));
        assertEquals(200, status(putChunked(proxy, "/plain")));
        assertEquals(200, status(putChunked(proxy, "/r")));
        // Streamed on, in chunks; read in full for replay, and sent with its length.
        assertEquals(List.of("-", "5"), List.copyOf(origin.lengths));
        assertEquals(List.of("hello", "hello"), List.copyOf(origin.bodies));
    }

    @Test
    void aRoutesRetryPolicyWithoutABudgetKeepsTheProxysBudget() throws Exception {
        Origin origin = new Origin();
        // The proxy's budget allows no retry at all; a route's own budget does.
        RetryPolicy proxys = RetryPolicy.builder().retryOn(RetryPolicy.RetryOn.RESET).budget(0, 0).build();
        HttpProxyServer proxy = start(MicroProxy.bootstrap().withRetryPolicy(proxys),
                route().pathPrefix("/own").to(origin.cluster("own"))
                        .retryPolicy(oneRetryOn5xx().toBuilder().budget(100, 1).build()),
                route().to(origin.cluster("kept")).retryPolicy(oneRetryOn5xx()));

        origin.failures.set(1);
        assertEquals(503, status(get(proxy, "/kept")), "the proxy's budget, kept by the route's policy");
        assertEquals(1, origin.requests.get());

        origin.failures.set(1);
        assertEquals(200, status(get(proxy, "/own")), "the route's own budget");
        assertEquals(3, origin.requests.get());
    }

    @Test
    void aRoutesRetryPolicyReplacesTheProxysAndAFiltersReplacesTheRoutes() throws Exception {
        Origin origin = new Origin();
        RetryPolicy none = RetryPolicy.builder().retryOn(RetryPolicy.RetryOn.FIVE_XX).numRetries(0).build();
        HttpFiltersSource filters = new HttpFiltersSourceAdapter() {
            @Override
            public HttpFilters filterRequest(org.microproxy.http.HttpRequest request, FlowContext ctx) {
                return new HttpFiltersAdapter(request, ctx) {
                    @Override
                    public RetryPolicy retryPolicy() {
                        return request.uri().startsWith("/own") ? none : null;
                    }
                };
            }
        };
        HttpProxyServer proxy = start(MicroProxy.bootstrap().withRetryPolicy(oneRetryOn5xx()).withFiltersSource(filters),
                route().pathPrefix("/never").to(origin.cluster("never")).retryPolicy(none),
                route().to(origin.cluster("rest")));

        origin.failures.set(1);
        assertEquals(503, status(get(proxy, "/never")), "the route retries nothing, whatever the proxy's");
        assertEquals(1, origin.requests.get());

        origin.failures.set(1);
        assertEquals(200, status(get(proxy, "/else")), "the proxy's policy, for a route without one");
        assertEquals(3, origin.requests.get());

        origin.failures.set(1);
        assertEquals(503, status(get(proxy, "/own")), "the filter's policy, over the proxy's");
        assertEquals(4, origin.requests.get());
    }

    @Test
    void aFiltersPolicyComesBeforeTheRoutes() throws Exception {
        Origin origin = new Origin();
        HttpFiltersSource filters = new HttpFiltersSourceAdapter() {
            @Override
            public HttpFilters filterRequest(org.microproxy.http.HttpRequest request, FlowContext ctx) {
                return new HttpFiltersAdapter(request, ctx) {
                    @Override
                    public RetryPolicy retryPolicy() {
                        return RetryPolicy.builder().numRetries(0).build();
                    }
                };
            }
        };
        HttpProxyServer proxy = start(MicroProxy.bootstrap().withFiltersSource(filters),
                route().to(origin.cluster("retried")).retryPolicy(oneRetryOn5xx()));
        origin.failures.set(1);
        assertEquals(503, status(get(proxy, "/x")));
        assertEquals(1, origin.requests.get());
        // Nor is its body read for the route's policy to send again.
        assertEquals(200, status(putChunked(proxy, "/x")));
        assertEquals(List.of("-", "-"), List.copyOf(origin.lengths));
    }

    @Test
    void aRoutesDurationLimitEndsItsExchangesOnly() throws Exception {
        Origin origin = new Origin();
        HttpProxyServer proxy = start(MicroProxy.bootstrap(),
                route().pathPrefix("/hold").to(origin.cluster("limited")).maxStreamDuration(Duration.ofMillis(200)),
                route().to(origin.cluster("unlimited")));
        String response = get(proxy, "/hold");
        assertTrue(response.startsWith("HTTP/1.1 408"), response);
        assertEquals(200, status(get(proxy, "/fine")));
    }

    @Test
    void aRoutesDurationLimitCountsOverItsBodyReadAhead() throws Exception {
        Origin origin = new Origin();
        HttpProxyServer proxy = start(MicroProxy.bootstrap(), route().to(origin.cluster("limited"))
                .retryPolicy(oneRetryOn5xx()).maxStreamDuration(Duration.ofMillis(200)));
        // Half the body, then nothing: read ahead for replay, it never ends; the route's limit does.
        String response = TestSupport.rawExchange(proxy.getListenAddress(), "PUT /r HTTP/1.1\r\nHost: www.example.test\r\n"
                + "Content-Length: 10\r\n\r\nhello");
        assertTrue(response.startsWith("HTTP/1.1 408"), response);
        assertEquals(0, origin.requests.get());
    }

    /** A filter moves the request off the route it first matched: that route's limit no longer holds. */
    @Test
    void aRouteWithoutALimitTakenAfterAFilterHasTheProtocolsLimit() throws Exception {
        Origin origin = new Origin();
        HttpFiltersSource filters = new HttpFiltersSourceAdapter() {
            @Override
            public HttpFilters filterRequest(org.microproxy.http.HttpRequest request, FlowContext ctx) {
                return new HttpFiltersAdapter(request, ctx) {
                    @Override
                    public org.microproxy.http.HttpResponse clientToProxyRequest(org.microproxy.http.HttpObject object) {
                        if (object instanceof org.microproxy.http.HttpRequest r) r.headers().remove("X-Route");
                        return null;
                    }
                };
            }
        };
        // The request first matches "off", which turns the protocol's limit off; it goes to "rest".
        HttpProxyServer proxy = start(MicroProxy.bootstrap().withMaxStreamDuration(Duration.ofMillis(200))
                        .withFiltersSource(filters),
                route().header("X-Route", "off").to(origin.cluster("off")).maxStreamDuration(Duration.ZERO),
                route().to(origin.cluster("rest")));
        String response = TestSupport.rawExchange(proxy.getListenAddress(),
                "GET /hold HTTP/1.1\r\nHost: www.example.test\r\nX-Route: off\r\nConnection: close\r\n\r\n");
        assertTrue(response.startsWith("HTTP/1.1 408"), response);
        assertEquals(1, origin.requests.get(), "it reached the route's cluster");
    }

    @Test
    void durationsMustBeWholeMillisecondsAndNotTooLong() {
        org.junit.jupiter.api.Assertions.assertThrows(IllegalArgumentException.class,
                () -> route().maxStreamDuration(Duration.ofMillis(ReverseRoutes.RouteBuilder.MAX_DURATION_MILLIS + 1)));
        String huge = org.junit.jupiter.api.Assertions.assertThrows(IllegalArgumentException.class,
                () -> route().maxStreamDuration(Duration.ofDays(Long.MAX_VALUE / 86_400 / 2))).getMessage();
        assertTrue(huge.contains("max_stream_duration is at most 9223372036854 ms"), huge);
        route().maxStreamDuration(Duration.ofMillis(ReverseRoutes.RouteBuilder.MAX_DURATION_MILLIS));
        String text = org.junit.jupiter.api.Assertions.assertThrows(IllegalArgumentException.class,
                () -> ReverseRoutes.Route.parse("any -> a max_stream_duration_ms:9223372036855",
                        List.of(UpstreamCluster.parse("a=http://a.test:80")))).getMessage();
        assertTrue(text.contains("max_stream_duration_ms"), text);
        // A policy's per-try timeout may be any duration; a route's is whole milliseconds, as its text.
        RetryPolicy fine = RetryPolicy.builder().retryOn(RetryPolicy.RetryOn.FIVE_XX)
                .perTryTimeout(Duration.ofNanos(1_500_000)).build();
        assertEquals(Duration.ofNanos(1_500_000), fine.perTryTimeout().orElseThrow());
        String perTry = org.junit.jupiter.api.Assertions.assertThrows(IllegalArgumentException.class,
                () -> route().retryPolicy(fine)).getMessage();
        assertTrue(perTry.contains("a route's per_try_timeout is in whole milliseconds"), perTry);
        route().retryPolicy(RetryPolicy.builder().retryOn(RetryPolicy.RetryOn.FIVE_XX).perTryTimeout(Duration.ofMillis(2))
                .build());
    }

    @Test
    void aFiltersDurationLimitComesBeforeTheRoutes() throws Exception {
        Origin origin = new Origin();
        HttpFiltersSource filters = new HttpFiltersSourceAdapter() {
            @Override
            public HttpFilters filterRequest(org.microproxy.http.HttpRequest request, FlowContext ctx) {
                return new HttpFiltersAdapter(request, ctx) {
                    @Override
                    public Duration maxStreamDuration() {
                        return Duration.ofMillis(200);
                    }
                };
            }
        };
        // The route turns the limit off; the filter's limit still ends the exchange.
        HttpProxyServer proxy = start(MicroProxy.bootstrap().withFiltersSource(filters),
                route().to(origin.cluster("off")).maxStreamDuration(Duration.ZERO));
        String response = get(proxy, "/hold");
        assertTrue(response.startsWith("HTTP/1.1 408"), response);
    }

    @Test
    void aClustersConnectTimeoutIsItsEndpointsOwn() throws Exception {
        // A listener that accepts nothing, its queue full: a connection to it neither succeeds nor fails.
        ServerSocket stuck = new ServerSocket(0, 1, TestSupport.LOOPBACK);
        closeables.add(stuck);
        for (int i = 0; i < 4; i++) {
            Socket s = new Socket();
            closeables.add(s);
            try {
                s.connect(new InetSocketAddress(TestSupport.LOOPBACK, stuck.getLocalPort()), 200);
            } catch (java.io.IOException queueFull) {
                // (Once the queue is full, connections wait: what the proxy's will do.)
                break;
            }
        }
        UpstreamCluster cluster = UpstreamCluster.builder("stuck", "http").endpoint("127.0.0.1", stuck.getLocalPort())
                .connectTimeout(Duration.ofMillis(300)).build();
        // The proxy's own connect timeout is longer than the test may take.
        HttpProxyServer proxy = start(MicroProxy.bootstrap().withConnectTimeout(600_000), route().to(cluster));
        int code = status(get(proxy, "/x"));
        assertTrue(code == 502 || code == 503 || code == 504, "the cluster's timeout ended the attempt: " + code);
    }
}

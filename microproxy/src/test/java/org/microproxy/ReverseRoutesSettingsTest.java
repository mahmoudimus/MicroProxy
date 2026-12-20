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
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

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

    /** A filter sends the request to an absolute URI, off the routes: the route it first matched sets nothing. */
    @Test
    void aRequestAFilterSendsOffTheRoutesHasTheProtocolsLimit() throws Exception {
        Origin origin = new Origin();
        String elsewhere = "http://127.0.0.1:" + origin.server.getAddress().getPort() + "/hold";
        HttpFiltersSource filters = new HttpFiltersSourceAdapter() {
            @Override
            public HttpFilters filterRequest(org.microproxy.http.HttpRequest request, FlowContext ctx) {
                return new HttpFiltersAdapter(request, ctx) {
                    @Override
                    public org.microproxy.http.HttpResponse clientToProxyRequest(org.microproxy.http.HttpObject object) {
                        if (object instanceof org.microproxy.http.HttpRequest r) r.setUri(elsewhere);
                        return null;
                    }
                };
            }
        };
        // The request first matches "off", which turns the protocol's limit off; it goes elsewhere.
        HttpProxyServer proxy = start(TestBootstrap.bootstrap().withMaxStreamDuration(Duration.ofMillis(200))
                        .withFiltersSource(filters),
                route().to(origin.cluster("off")).maxStreamDuration(Duration.ZERO));
        String response = get(proxy, "/anything");
        assertTrue(response.startsWith("HTTP/1.1 408"), response);
        assertEquals(1, origin.requests.get(), "it reached the filter's server");
    }

    /** A route policy of no retries sends nothing again: its body streams on, as on a route without one. */
    @Test
    void aRouteThatRetriesNothingStreamsItsBody() throws Exception {
        Origin origin = new Origin();
        HttpProxyServer proxy = start(MicroProxy.bootstrap(), route().to(origin.cluster("none"))
                .retryPolicy(RetryPolicy.builder().retryOn(RetryPolicy.RetryOn.FIVE_XX).numRetries(0).build()));
        assertEquals(200, status(putChunked(proxy, "/r")));
        assertEquals(List.of("-"), List.copyOf(origin.lengths), "in chunks: not read ahead");
        assertEquals(List.of("hello"), List.copyOf(origin.bodies));
    }

    /**
     * A body read whole for replay loses its {@code Transfer-Encoding} (and {@code Expect}) and
     * gains a {@code Content-Length}: the route is still chosen on the headers the client sent.
     */
    @Test
    void aBodyReadForReplayIsRoutedOnTheHeadersTheClientSent() throws Exception {
        Origin chunked = new Origin();
        Origin other = new Origin();
        HttpProxyServer proxy = start(MicroProxy.bootstrap(),
                route().header("Transfer-Encoding", "chunked").to(chunked.cluster("chunked")).retryPolicy(oneRetryOn5xx()),
                route().header("Expect", "100-continue").to(chunked.cluster("expecting")).retryPolicy(oneRetryOn5xx()),
                route().to(other.cluster("elsewhere")));
        assertEquals(200, status(putChunked(proxy, "/r")));
        String response = TestSupport.rawExchange(proxy.getListenAddress(), "PUT /e HTTP/1.1\r\nHost: www.example.test\r\n"
                + "Content-Length: 5\r\nExpect: 100-continue\r\nConnection: close\r\n\r\nhello");
        assertTrue(response.endsWith("ok"), response);
        assertEquals(2, chunked.requests.get(), "both on the routes their headers took");
        assertEquals(0, other.requests.get());
        // Read whole, and sent with its length.
        assertEquals(List.of("5", "5"), List.copyOf(chunked.lengths));
    }

    /**
     * A framing field a filter sets otherwise than the read ahead left it is what the routes see:
     * here an {@code Expect} the client did not send, on a body read whole for replay.
     */
    @Test
    void aFiltersOwnFramingHeadersAreWhatTheRoutesSee() throws Exception {
        Origin plain = new Origin();
        Origin expecting = new Origin();
        HttpFiltersSource filter = HttpFilters.builder().onRequest(req -> {
            if (req.uri().equals("/set")) req.headers().set("Expect", "100-continue");
            if (req.uri().equals("/other")) req.headers().set("Expect", "100-Continue");
            return null;
        }).build();
        HttpProxyServer proxy = start(MicroProxy.bootstrap().withFiltersSource(filter),
                route().header("Expect", "100-continue").to(expecting.cluster("expecting")).retryPolicy(oneRetryOn5xx()),
                route().to(plain.cluster("plain")).retryPolicy(oneRetryOn5xx()));
        // (The origin answers the filter's Expect with a 100 first.)
        String set = putChunked(proxy, "/set");
        assertTrue(set.endsWith("ok"), set);
        assertEquals(1, expecting.requests.get(), "the filter's Expect");
        // The client's Expect, which the read ahead dropped, routes as it was sent.
        String response = TestSupport.rawExchange(proxy.getListenAddress(), "PUT /e HTTP/1.1\r\nHost: www.example.test\r\n"
                + "Content-Length: 5\r\nExpect: 100-continue\r\nConnection: close\r\n\r\nhello");
        assertTrue(response.endsWith("ok"), response);
        assertEquals(2, expecting.requests.get());
        assertEquals(0, plain.requests.get());
        // One the read ahead dropped and a filter set again, otherwise: the filter's.
        String other = TestSupport.rawExchange(proxy.getListenAddress(), "PUT /other HTTP/1.1\r\nHost: www.example.test\r\n"
                + "Content-Length: 5\r\nExpect: 100-continue\r\nConnection: close\r\n\r\nhello");
        assertTrue(other.endsWith("ok"), other);
        assertEquals(1, plain.requests.get(), "100-Continue is not the route's 100-continue");
    }

    /**
     * A path the routes refuse as ambiguous is answered {@code 400} without its body being read
     * ahead for a route's retries: the client that sent only its head gets it.
     */
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void aPathTheRoutesRefuseIsAnsweredWithoutWaitingForItsBody(boolean proxyPolicy) throws Exception {
        Origin origin = new Origin();
        // The route's retries, or the proxy's.
        HttpProxyServerBootstrap bootstrap = MicroProxy.bootstrap();
        if (proxyPolicy) bootstrap.withRetryPolicy(oneRetryOn5xx());
        HttpProxyServer proxy = start(bootstrap,
                route().pathPrefix("/admin").to(origin.cluster("admin")),
                proxyPolicy ? route().to(origin.cluster("site")) : route().to(origin.cluster("site")).retryPolicy(oneRetryOn5xx()));
        try (Socket client = ChainTestSupport.open(proxy.getListenAddress())) {
            TestSupport.write(client.getOutputStream(), "PUT /x%2F..%2Fadmin HTTP/1.1\r\nHost: www.example.test\r\n"
                    + "Content-Length: 5\r\n\r\n");
            String head = TestSupport.readUntil(client.getInputStream(), "\r\n\r\n");
            assertTrue(head.startsWith("HTTP/1.1 400"), head);
        }
        assertEquals(0, origin.requests.get());
    }

    /**
     * A route's duration limit that comes during a retry's backoff ends the exchange as it would
     * anywhere else ({@code 408}): the wait stops at the limit, and no attempt follows it.
     */
    @Test
    void aRoutesDurationLimitCutsARetrysBackoffShort() throws Exception {
        // An origin that closes each connection after its answer: an attempt needs a new one.
        AtomicInteger requests = new AtomicInteger();
        HttpServer closing = TestSupport.origin(exchange -> {
            requests.incrementAndGet();
            exchange.getResponseHeaders().set("Connection", "close");
            TestSupport.fixed(503, "failed").handle(exchange);
        });
        closeables.add(() -> closing.stop(0));
        org.microproxy.stats.StatsRegistry stats = org.microproxy.stats.StatsRegistry.create();
        RetryPolicy slow = RetryPolicy.builder().retryOn(RetryPolicy.RetryOn.FIVE_XX).numRetries(1)
                .backoff(RetryBackoff.fixed(Duration.ofSeconds(20))).build();
        HttpProxyServer proxy = start(MicroProxy.bootstrap().withStats(stats), route()
                .to(UpstreamCluster.builder("slow", "http").endpoint("127.0.0.1", closing.getAddress().getPort()).build())
                .retryPolicy(slow).maxStreamDuration(Duration.ofMillis(500)));
        List<Long> waits = new java.util.concurrent.CopyOnWriteArrayList<>();
        org.microproxy.impl.BackoffProbe.sleeper(proxy, nanos -> {
            waits.add(nanos);
            if (nanos > TimeUnit.MILLISECONDS.toNanos(500)) return;
            // (The wait the proxy asks for, and no longer: it ends with the route's limit.)
            long until = System.nanoTime() + nanos;
            for (long left = nanos; left > 0; left = until - System.nanoTime()) {
                java.util.concurrent.locks.LockSupport.parkNanos(left);
            }
        });
        String response = get(proxy, "/r");
        assertEquals(408, status(response), response);
        assertEquals(1, requests.get(), "no attempt after the limit");
        assertEquals(1, MetricsAssertions.value(stats, "cluster.slow.upstream_cx_total"), "nor a connection for one");
        assertEquals(1, waits.size());
        assertTrue(waits.getFirst() <= TimeUnit.MILLISECONDS.toNanos(500), "at most what was left: " + waits);
    }

    /**
     * As {@link #aRoutesDurationLimitCutsARetrysBackoffShort}, with the proxy's own wait, the
     * client's next request already read: the wait still lasts until the limit, and no attempt
     * follows it.
     */
    @Test
    void aRoutesDurationLimitCutsARetrysBackoffShortWithTheNextRequestRead() throws Exception {
        AtomicInteger first = new AtomicInteger();
        HttpServer closing = TestSupport.origin(exchange -> {
            if (exchange.getRequestURI().getPath().equals("/first")) first.incrementAndGet();
            exchange.getResponseHeaders().set("Connection", "close");
            TestSupport.fixed(503, "failed").handle(exchange);
        });
        closeables.add(() -> closing.stop(0));
        RetryPolicy slow = RetryPolicy.builder().retryOn(RetryPolicy.RetryOn.FIVE_XX).numRetries(1)
                .backoff(RetryBackoff.fixed(Duration.ofSeconds(20))).build();
        HttpProxyServer proxy = start(MicroProxy.bootstrap(), route()
                .to(UpstreamCluster.builder("slow", "http").endpoint("127.0.0.1", closing.getAddress().getPort()).build())
                .retryPolicy(slow).maxStreamDuration(Duration.ofMillis(300)));
        // Both requests in one write: the second is read with the first.
        String response = TestSupport.rawExchange(proxy.getListenAddress(),
                "GET /first HTTP/1.1\r\nHost: www.example.test\r\n\r\n"
                        + "GET /second HTTP/1.1\r\nHost: www.example.test\r\nConnection: close\r\n\r\n");
        assertEquals(408, status(response), response);
        assertEquals(1, first.get(), "no attempt after the limit");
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
        // As long as a route's text can say, and no longer: its text reads back the same.
        String perTryHuge = org.junit.jupiter.api.Assertions.assertThrows(IllegalArgumentException.class,
                () -> route().retryPolicy(RetryPolicy.builder().retryOn(RetryPolicy.RetryOn.FIVE_XX)
                        .perTryTimeout(Duration.ofSeconds(Long.MAX_VALUE)).build())).getMessage();
        assertTrue(perTryHuge.contains("a route's per_try_timeout is at most 9223372036854 ms"), perTryHuge);
        List<UpstreamCluster> a = List.of(UpstreamCluster.parse("a=http://a.test:80"));
        String longest = "any -> a retry_on:5xx num_retries:1 per_try_timeout_ms:9223372036854"
                + " max_stream_duration_ms:9223372036854";
        ReverseRoutes.Route read = ReverseRoutes.Route.parse(longest, a);
        Duration longestMillis = Duration.ofMillis(ReverseRoutes.RouteBuilder.MAX_DURATION_MILLIS);
        assertEquals(longestMillis, read.maxStreamDuration().orElseThrow());
        assertEquals(longestMillis,
                read.retryPolicy().orElseThrow().perTryTimeout().orElseThrow());
        assertEquals(read.toString(), ReverseRoutes.Route.parse(read.toString(), a).toString());
        for (String over : List.of("per_try_timeout_ms:9223372036855", "per_try_timeout_ms:99999999999999")) {
            org.junit.jupiter.api.Assertions.assertThrows(IllegalArgumentException.class,
                    () -> ReverseRoutes.Route.parse("any -> a retry_on:5xx " + over, a), over);
        }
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

package org.microproxy.extras;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicLong;
import java.util.logging.Handler;
import java.util.logging.LogRecord;
import java.util.logging.Logger;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.microproxy.ClientDetails;
import org.microproxy.FlowContext;
import org.microproxy.HttpFilters;
import org.microproxy.http.DefaultFullHttpResponse;
import org.microproxy.http.DefaultHttpRequest;
import org.microproxy.http.FullHttpResponse;
import org.microproxy.http.HttpHeaderNames;
import org.microproxy.http.HttpMethod;
import org.microproxy.http.HttpRequest;
import org.microproxy.http.HttpResponse;
import org.microproxy.http.HttpResponseStatus;
import org.microproxy.http.HttpVersion;

/**
 * The extras filters' per-route configs ({@link FlowContext#setFilterConfig}), from Java: each
 * replaces or overlays its filter's own config for one exchange, or turns the filter off.
 */
class PerRouteFilterConfigTest {

    private static final long SECOND = Duration.ofSeconds(1).toNanos();

    private final AtomicLong now = new AtomicLong(1_000 * SECOND);
    private final List<Runnable> cleanups = new ArrayList<>();

    @AfterEach
    void tearDown() {
        for (Runnable r : cleanups.reversed()) r.run();
    }

    private static HttpRequest request(String uri) {
        return new DefaultHttpRequest(HttpVersion.HTTP_1_1, HttpMethod.GET, uri);
    }

    private static FlowContext flow(String ip) throws Exception {
        InetSocketAddress address = new InetSocketAddress(InetAddress.getByName(ip), 40000);
        return new FlowContext(1, () -> address, () -> null, new ClientDetails());
    }

    private static FlowContext flow(Class<?> type, Object config) throws Exception {
        FlowContext flow = flow("10.0.0.1");
        set(flow, type, config);
        return flow;
    }

    @SuppressWarnings("unchecked")
    private static <T> void set(FlowContext flow, Class<T> type, Object config) {
        flow.setFilterConfig(type, (T) config);
    }

    private LocalRateLimiter limiter(long tokens) {
        return LocalRateLimiter.builder().maxTokens(tokens).fillInterval(Duration.ofHours(1)).clock(now::get).build();
    }

    /** One request through the filters {@code source} makes for {@code flow}: the answer, or null. */
    private static HttpResponse send(org.microproxy.HttpFiltersSource source, FlowContext flow, String uri) {
        HttpRequest request = request(uri);
        HttpFilters filters = source.filterRequest(request, flow);
        return filters == null ? null : filters.clientToProxyRequest(request);
    }

    /** The warnings {@code logger} logs while the test runs. */
    private List<String> warnings(Class<?> logger) {
        List<String> seen = new java.util.concurrent.CopyOnWriteArrayList<>();
        Logger jul = Logger.getLogger(logger.getName());
        Handler handler = new Handler() {
            @Override
            public void publish(LogRecord record) {
                if (record.getLevel().intValue() >= java.util.logging.Level.WARNING.intValue()) {
                    seen.add(record.getMessage());
                }
            }

            @Override
            public void flush() {}

            @Override
            public void close() {}
        };
        jul.addHandler(handler);
        cleanups.add(() -> jul.removeHandler(handler));
        return seen;
    }

    // ---------------------------------------------------------------------------------------
    // FlowContext
    // ---------------------------------------------------------------------------------------

    @Test
    void aContextKeepsOneConfigOfEachTypeUntilItIsRemoved() throws Exception {
        FlowContext flow = flow("10.0.0.1");
        assertTrue(flow.filterConfig(FaultInjection.PerRoute.class).isEmpty());
        flow.setFilterConfig(FaultInjection.PerRoute.class, FaultInjection.PerRoute.DISABLED);
        flow.setFilterConfig(ExternalAuthorization.PerRoute.class, ExternalAuthorization.PerRoute.DISABLED);
        assertEquals(FaultInjection.PerRoute.DISABLED, flow.filterConfig(FaultInjection.PerRoute.class).orElseThrow());
        flow.setFilterConfig(FaultInjection.PerRoute.class, null);
        assertTrue(flow.filterConfig(FaultInjection.PerRoute.class).isEmpty());
        assertTrue(flow.filterConfig(ExternalAuthorization.PerRoute.class).isPresent());
    }

    @Test
    void aConfigMustBeOfItsType() throws Exception {
        FlowContext flow = flow("10.0.0.1");
        @SuppressWarnings({"unchecked", "rawtypes"})
        Class<Object> wrong = (Class) FaultInjection.PerRoute.class;
        assertThrows(IllegalArgumentException.class, () -> flow.setFilterConfig(wrong, "abort"));
        assertTrue(flow.filterConfig(FaultInjection.PerRoute.class).isEmpty());
    }

    // ---------------------------------------------------------------------------------------
    // Local rate limit
    // ---------------------------------------------------------------------------------------

    @Test
    void aPerRouteRateLimitHasBucketsOfItsOwnAndIgnoresTheLimitersCondition() throws Exception {
        LocalRateLimiter limiter = LocalRateLimiter.builder().maxTokens(1).fillInterval(Duration.ofHours(1))
                .clock(now::get).when((r, f) -> false).build();
        LocalRateLimiter.PerRoute api = LocalRateLimiter.PerRoute.builder("api", "2/1h").build();
        assertNull(send(limiter, flow("10.0.0.1"), "/x"), "the limiter's own config: not counted");
        assertNull(send(limiter, flow("10.0.0.1"), "/x"));
        assertNull(send(limiter, flow(LocalRateLimiter.PerRoute.class, api), "/api"));
        assertNull(send(limiter, flow(LocalRateLimiter.PerRoute.class, api), "/api"));
        HttpResponse third = send(limiter, flow(LocalRateLimiter.PerRoute.class, api), "/api");
        assertNotNull(third, "the route's two tokens are gone");
        assertEquals(429, third.status().code());
        LocalRateLimiter.PerRoute other = LocalRateLimiter.PerRoute.builder("other", "2/1h").build();
        assertNull(send(limiter, flow(LocalRateLimiter.PerRoute.class, other), "/other"), "another name, other buckets");
        assertEquals(4, limiter.enabledCount(), "the route's requests, counted in the limiter's counters");
        assertEquals(1, limiter.enforcedCount());
    }

    @Test
    void aPerRouteRateLimitSetsItsOwnStatusHeadersAndShadowMode() throws Exception {
        LocalRateLimiter limiter = limiter(100);
        LocalRateLimiter.PerRoute strict = LocalRateLimiter.PerRoute.builder("strict", "1/1h").status(503)
                .responseHeaders(true).build();
        assertNull(send(limiter, flow(LocalRateLimiter.PerRoute.class, strict), "/s"));
        HttpResponse refused = send(limiter, flow(LocalRateLimiter.PerRoute.class, strict), "/s");
        assertEquals(503, refused.status().code());
        assertEquals("1", refused.headers().get("x-ratelimit-limit"), "the route's bucket size");
        assertEquals("0", refused.headers().get("x-ratelimit-remaining"));
        LocalRateLimiter.PerRoute shadow = LocalRateLimiter.PerRoute.builder("shadow", "1/1h").shadow(true).build();
        assertNull(send(limiter, flow(LocalRateLimiter.PerRoute.class, shadow), "/t"));
        assertNull(send(limiter, flow(LocalRateLimiter.PerRoute.class, shadow), "/t"), "counted, let through");
        assertEquals(2, limiter.rateLimitedCount());
        assertEquals(1, limiter.enforcedCount());
    }

    @Test
    void aPerRouteRateLimitKeysByItsOwnKey() throws Exception {
        LocalRateLimiter limiter = limiter(100);
        LocalRateLimiter.PerRoute byKey = LocalRateLimiter.PerRoute.builder("keys", "1/1h").key("header:x-api-key").build();
        FlowContext a = flow(LocalRateLimiter.PerRoute.class, byKey);
        HttpRequest withA = request("/k");
        withA.headers().set("x-api-key", "a");
        assertNull(limiter.filterRequest(withA, a).clientToProxyRequest(withA));
        HttpRequest withB = request("/k");
        withB.headers().set("x-api-key", "b");
        assertNull(limiter.filterRequest(withB, flow(LocalRateLimiter.PerRoute.class, byKey)).clientToProxyRequest(withB),
                "another key's bucket");
        HttpRequest againA = request("/k");
        againA.headers().set("x-api-key", "a");
        assertNotNull(limiter.filterRequest(againA, flow(LocalRateLimiter.PerRoute.class, byKey))
                .clientToProxyRequest(againA));
    }

    @Test
    void aDisabledRateLimitLeavesTheExchangeUnlimitedAndUncounted() throws Exception {
        LocalRateLimiter limiter = limiter(1);
        assertNull(send(limiter, flow("10.0.0.1"), "/a"));
        assertNotNull(send(limiter, flow("10.0.0.1"), "/a"), "the limiter's own bucket is empty");
        for (int i = 0; i < 3; i++) {
            assertNull(send(limiter, flow(LocalRateLimiter.PerRoute.class, LocalRateLimiter.PerRoute.DISABLED), "/a"));
        }
        assertEquals(2, limiter.enabledCount());
    }

    @Test
    void aConfigThatChangesUnderANameStartsWithFullBuckets() throws Exception {
        LocalRateLimiter limiter = limiter(100);
        LocalRateLimiter.PerRoute first = LocalRateLimiter.PerRoute.builder("api", "1/1h").build();
        LocalRateLimiter.PerRoute second = LocalRateLimiter.PerRoute.builder("api", "2/1h").build();
        assertNull(send(limiter, flow(LocalRateLimiter.PerRoute.class, first), "/api"));
        assertEquals(429, send(limiter, flow(LocalRateLimiter.PerRoute.class, first), "/api").status().code());
        // As after a script's reload: the new rate, with buckets of its own.
        assertNull(send(limiter, flow(LocalRateLimiter.PerRoute.class, second), "/api"));
        assertNull(send(limiter, flow(LocalRateLimiter.PerRoute.class, second), "/api"));
        assertEquals(429, send(limiter, flow(LocalRateLimiter.PerRoute.class, second), "/api").status().code());
        assertEquals(Map.of("api", second), limiter.perRouteConfigs());
        // Going back does not refill the first config's buckets: two configs never share them.
        assertEquals(429, send(limiter, flow(LocalRateLimiter.PerRoute.class,
                LocalRateLimiter.PerRoute.builder("api", "1/1h").build()), "/api").status().code());
        assertEquals(Map.of("api", first), limiter.perRouteConfigs());
    }

    @Test
    void aNewNamePastTheListedOnesIsLimitedAndTakesAnOldOnesPlace() throws Exception {
        LocalRateLimiter limiter = limiter(100);
        for (int i = 0; i < LocalRateLimiter.MAX_ROUTES; i++) {
            LocalRateLimiter.PerRoute route = LocalRateLimiter.PerRoute.builder("r" + i, "5/1s").build();
            assertNull(send(limiter, flow(LocalRateLimiter.PerRoute.class, route), "/r"), "name " + i);
        }
        LocalRateLimiter.PerRoute past = LocalRateLimiter.PerRoute.builder("past", "1/1h").build();
        assertNull(send(limiter, flow(LocalRateLimiter.PerRoute.class, past), "/r"));
        assertEquals(429, send(limiter, flow(LocalRateLimiter.PerRoute.class, past), "/r").status().code());
        assertEquals(LocalRateLimiter.MAX_ROUTES, limiter.perRouteConfigs().size());
        assertEquals(past, limiter.perRouteConfigs().get("past"));
    }

    @Test
    void perRouteBucketsCountTowardTheLimitersKeys() throws Exception {
        LocalRateLimiter limiter = LocalRateLimiter.builder().maxTokens(1).fillInterval(Duration.ofHours(1))
                .clock(now::get).maxKeys(10).build();
        for (int i = 0; i < 30; i++) {
            LocalRateLimiter.PerRoute route = LocalRateLimiter.PerRoute.builder("n" + i, "1/1h").build();
            send(limiter, flow(LocalRateLimiter.PerRoute.class, route), "/x");
        }
        assertTrue(limiter.trackedKeys() <= 10, "tracked " + limiter.trackedKeys());
    }

    @Test
    void aPerRouteKeyIsNeverStoredAsTheLimitersOwn() {
        String route = LocalRateLimiter.routeKey("api", "10.0.0.1");
        assertEquals('\0', route.charAt(0));
        assertFalse(LocalRateLimiter.storedKey(route).equals(route), "a key that looks like one is hashed");
        assertEquals('#', LocalRateLimiter.storedKey("\0api\0" + "10.0.0.1").charAt(0));
    }

    @Test
    void perRouteRateLimitsCheckWhatTheyAreGiven() {
        assertThrows(IllegalArgumentException.class, () -> LocalRateLimiter.PerRoute.builder("", "1/1s"));
        assertThrows(IllegalArgumentException.class, () -> LocalRateLimiter.PerRoute.builder("a\nb", "1/1s"));
        assertThrows(IllegalArgumentException.class, () -> LocalRateLimiter.PerRoute.builder("x".repeat(65), "1/1s"));
        assertThrows(IllegalArgumentException.class, () -> LocalRateLimiter.PerRoute.builder("a", "0/1s"));
        assertThrows(IllegalArgumentException.class, () -> LocalRateLimiter.PerRoute.builder("a", "1/0s"));
        assertThrows(IllegalArgumentException.class, () -> LocalRateLimiter.PerRoute.builder("a", "5/1s").burst(4));
        assertThrows(IllegalArgumentException.class, () -> LocalRateLimiter.PerRoute.builder("a", "5/1s").key("cookie"));
        assertThrows(IllegalArgumentException.class, () -> LocalRateLimiter.PerRoute.builder("a", "5/1s").status(302));
        assertEquals("5/1000ms,burst=9,key=header:X-Key,shadow,headers,status=503",
                LocalRateLimiter.PerRoute.builder("a", "5/s").burst(9).key("Header:X-Key").shadow(true)
                        .responseHeaders(true).status(503).build().toString());
        assertEquals("5/60000ms,key=client", LocalRateLimiter.PerRoute.builder("a", "5/m").build().toString());
    }

    // ---------------------------------------------------------------------------------------
    // Fault injection
    // ---------------------------------------------------------------------------------------

    @Test
    void aPerRouteFaultReplacesTheFiltersAndIgnoresItsCondition() throws Exception {
        FaultInjection none = FaultInjection.builder().build();
        assertNull(send(none, flow("10.0.0.1"), "/f"));
        HttpResponse aborted = send(none, flow(FaultInjection.PerRoute.class,
                FaultInjection.PerRoute.of(null, "100:418")), "/f");
        assertNotNull(aborted, "a filter with no faults of its own still applies a route's");
        assertEquals(418, aborted.status().code());

        FaultInjection never = FaultInjection.builder().abort(100, 503).when((r, f) -> false).build();
        assertNull(send(never, flow("10.0.0.1"), "/f"));
        assertEquals(502, send(never, flow(FaultInjection.PerRoute.class, FaultInjection.PerRoute.of(null, "100:502")), "/f")
                .status().code(), "the route's abort, whatever the condition");
        assertNull(send(never, flow(FaultInjection.PerRoute.class, FaultInjection.PerRoute.of(null, null)), "/f"),
                "a route without faults replaces the filter's with none");
    }

    @Test
    void aDisabledFaultInjectsNothingNotEvenByHeader() throws Exception {
        FaultInjection always = FaultInjection.builder().abort(100, 503).headerControl(true).build();
        assertEquals(503, send(always, flow("10.0.0.1"), "/f").status().code());
        assertNull(send(always, flow(FaultInjection.PerRoute.class, FaultInjection.PerRoute.DISABLED), "/f"));
        HttpRequest asked = request("/f");
        asked.headers().set(FaultInjection.ABORT_REQUEST, "500");
        FlowContext off = flow(FaultInjection.PerRoute.class, FaultInjection.PerRoute.DISABLED);
        assertNull(always.filterRequest(asked, off).clientToProxyRequest(asked));
        assertEquals(0, always.abortsInjected() - 1, "only the first request was aborted");
    }

    @Test
    void perRouteFaultsCheckTheirSpecs() {
        assertThrows(IllegalArgumentException.class, () -> FaultInjection.PerRoute.of("101:5", null));
        assertThrows(IllegalArgumentException.class, () -> FaultInjection.PerRoute.of(null, "50:700"));
        assertThrows(IllegalArgumentException.class, () -> FaultInjection.PerRoute.of("x", null));
        assertEquals("delay=10.0:500,abort=5.0:503", FaultInjection.PerRoute.of("10:500", "5:503").toString());
        assertEquals(FaultInjection.PerRoute.of("10:500", null), FaultInjection.PerRoute.of("10:500", null));
    }

    // ---------------------------------------------------------------------------------------
    // Compression
    // ---------------------------------------------------------------------------------------

    /** The response {@code compressor} sends for a {@code GET} with {@code Accept-Encoding: gzip} on {@code flow}. */
    private static HttpResponse compress(ResponseCompressor compressor, FlowContext flow, String type, int length) {
        HttpRequest request = request("/c");
        request.headers().set(HttpHeaderNames.ACCEPT_ENCODING, "gzip");
        HttpFilters filters = compressor.filterRequest(request, flow);
        FullHttpResponse response = new DefaultFullHttpResponse(HttpVersion.HTTP_1_1, HttpResponseStatus.OK,
                "a".repeat(length).getBytes(java.nio.charset.StandardCharsets.US_ASCII));
        response.headers().set(HttpHeaderNames.CONTENT_TYPE, type);
        response.headers().set(HttpHeaderNames.CONTENT_LENGTH, length);
        filters.responseBufferSizeInBytes(response);
        return (HttpResponse) filters.serverToProxyResponse(response);
    }

    @Test
    void aPerRouteCompressionConfigOverlaysTheCompressors() throws Exception {
        ResponseCompressor compressor = ResponseCompressor.builder().codings("gzip").minContentLength(10).build();
        assertEquals("gzip", compress(compressor, flow("10.0.0.1"), "text/plain", 100).headers().get("Content-Encoding"));
        FlowContext longer = flow(ResponseCompressor.PerRoute.class, ResponseCompressor.PerRoute.of(1000, null));
        assertNull(compress(compressor, longer, "text/plain", 100).headers().get("Content-Encoding"),
                "the route's minimum");
        FlowContext images = flow(ResponseCompressor.PerRoute.class,
                ResponseCompressor.PerRoute.of(null, List.of("image/*")));
        assertEquals("gzip", compress(compressor, images, "image/svg+xml", 100).headers().get("Content-Encoding"));
        FlowContext images2 = flow(ResponseCompressor.PerRoute.class,
                ResponseCompressor.PerRoute.of(null, List.of("image/*")));
        assertNull(compress(compressor, images2, "text/plain", 100).headers().get("Content-Encoding"),
                "the route's types replace the compressor's");
        FlowContext images3 = flow(ResponseCompressor.PerRoute.class,
                ResponseCompressor.PerRoute.of(null, List.of("image/*")));
        assertNull(compress(compressor, images3, "image/svg+xml", 5).headers().get("Content-Encoding"),
                "the compressor's minimum stays");
    }

    @Test
    void aDisabledCompressionLeavesTheResponseAsItIs() throws Exception {
        ResponseCompressor compressor = ResponseCompressor.builder().codings("gzip").build();
        HttpResponse off = compress(compressor,
                flow(ResponseCompressor.PerRoute.class, ResponseCompressor.PerRoute.DISABLED), "text/plain", 100);
        assertNull(off.headers().get("Content-Encoding"));
        assertNull(off.headers().get("Vary"), "not even Vary");
        assertEquals(0, compressor.snapshot().codings().get("gzip").notCompressed());
        assertThrows(IllegalArgumentException.class, () -> ResponseCompressor.PerRoute.of(-1, null));
        assertThrows(IllegalArgumentException.class, () -> ResponseCompressor.PerRoute.of(null, List.of("text")));
    }

    // ---------------------------------------------------------------------------------------
    // Mirror and external authorization
    // ---------------------------------------------------------------------------------------

    @Test
    void mirrorChoicesWithAShareCheckIt() {
        assertEquals(50, RequestMirror.Choice.share(50).percent());
        assertEquals(100, RequestMirror.Choice.COPY.percent());
        assertThrows(IllegalArgumentException.class, () -> RequestMirror.Choice.share(101));
        assertThrows(IllegalArgumentException.class, () -> RequestMirror.Choice.copyTo("127.0.0.1:1", -1));
        assertEquals("copy to 127.0.0.1:1 25.0%", RequestMirror.Choice.copyTo("127.0.0.1:1", 25).toString());
        assertFalse(RequestMirror.Choice.share(50).equals(RequestMirror.Choice.COPY));
    }

    @Test
    void aDisabledCheckIsNotMadeAndIsCounted() throws Exception {
        java.util.concurrent.atomic.AtomicInteger checks = new java.util.concurrent.atomic.AtomicInteger();
        com.sun.net.httpserver.HttpServer service = org.microproxy.TestSupport.origin(exchange -> {
            checks.incrementAndGet();
            exchange.sendResponseHeaders(403, -1);
            exchange.close();
        });
        cleanups.add(() -> service.stop(0));
        ExternalAuthorization authz = ExternalAuthorization.builder().timeout(Duration.ofSeconds(20))
                .destinationPolicy(org.microproxy.DestinationPolicy.permitAll())
                .service(java.net.URI.create(org.microproxy.TestSupport.url(service, "")))
                .allowedUpstreamHeaders("x-user").build();
        cleanups.add(authz::close);
        assertEquals(403, send(authz, flow("10.0.0.1"), "/a").status().code());
        HttpRequest smuggled = request("/a");
        smuggled.headers().set("x-user", "admin");
        FlowContext off = flow(ExternalAuthorization.PerRoute.class, ExternalAuthorization.PerRoute.DISABLED);
        assertNull(authz.filterRequest(smuggled, off).clientToProxyRequest(smuggled));
        assertNull(smuggled.headers().get("x-user"), "an upstream-only header is still removed");
        assertEquals(1, checks.get());
        assertEquals(1, authz.disabledByRouteCount());
    }
}

package org.microproxy.extras;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.microproxy.TestSupport.client;
import static org.microproxy.TestSupport.get;

import com.sun.net.httpserver.HttpServer;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.http.HttpClient;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.List;
import java.util.concurrent.ThreadLocalRandom;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.microproxy.ClientDetails;
import org.microproxy.FlowContext;
import org.microproxy.FlowRecord;
import org.microproxy.HttpFilters;
import org.microproxy.HttpProxyServer;
import org.microproxy.MicroProxy;
import org.microproxy.RecordedFlows;
import org.microproxy.ResponseFlag;
import org.microproxy.ResponseSource;
import org.microproxy.TestBootstrap;
import org.microproxy.TestSupport;
import org.microproxy.http.DefaultFullHttpResponse;
import org.microproxy.http.DefaultHttpRequest;
import org.microproxy.http.FullHttpResponse;
import org.microproxy.http.HttpMethod;
import org.microproxy.http.HttpObject;
import org.microproxy.http.HttpRequest;
import org.microproxy.http.HttpResponse;
import org.microproxy.http.HttpResponseStatus;
import org.microproxy.http.HttpVersion;
import org.microproxy.stats.Counter;
import org.microproxy.stats.StatsRegistry;

class LocalRateLimiterTest {

    private static final long SECOND = Duration.ofSeconds(1).toNanos();

    private final List<AutoCloseable> closeables = new ArrayList<>();
    /** The limiter's clock, moved by the tests. */
    private final AtomicLong now = new AtomicLong(1_000 * SECOND);

    @AfterEach
    void tearDown() throws Exception {
        for (AutoCloseable c : closeables.reversed()) c.close();
    }

    private LocalRateLimiter.Builder limiter(long tokens, Duration interval) {
        return LocalRateLimiter.builder().maxTokens(tokens).fillInterval(interval).clock(now::get);
    }

    /** One request through {@code limiter}'s filters: the answer, or null when it passes. */
    private static HttpResponse send(LocalRateLimiter limiter, HttpRequest request, FlowContext flow) {
        HttpFilters filters = limiter.filterRequest(request, flow);
        return filters.clientToProxyRequest(request);
    }

    private static HttpRequest request(String uri) {
        return new DefaultHttpRequest(HttpVersion.HTTP_1_1, HttpMethod.GET, uri);
    }

    private static FlowContext flow(String ip) throws Exception {
        InetSocketAddress address = new InetSocketAddress(InetAddress.getByName(ip), 40000);
        return new FlowContext(1, () -> address, () -> null, new ClientDetails()) {
            @Override
            public boolean isServerVerified(HttpRequest request) {
                return true; // (There is no session.)
            }
        };
    }

    @Test
    void aBucketOfThreeLetsThreeThroughAndRefusesTheFourthWithRlAndHeaders() throws Exception {
        LocalRateLimiter limiter = limiter(3, Duration.ofSeconds(10)).responseHeaders(true).build();
        HttpRequest request = request("http://example.com/");
        for (int i = 0; i < 3; i++) {
            FlowContext flow = flow("10.0.0.1");
            HttpFilters filters = limiter.filterRequest(request, flow);
            assertNull(filters.clientToProxyRequest(request), "request " + (i + 1) + " of 3");
            FullHttpResponse ok = new DefaultFullHttpResponse(HttpVersion.HTTP_1_1, HttpResponseStatus.OK, "ok");
            HttpObject out = filters.proxyToClientResponse(ok);
            assertEquals("3", ok.headers().get("x-ratelimit-limit"));
            assertEquals(Integer.toString(2 - i), ok.headers().get("x-ratelimit-remaining"));
            assertEquals("10", ok.headers().get("x-ratelimit-reset"));
            assertEquals(ok, out);
        }
        FlowContext fourth = flow("10.0.0.1");
        HttpResponse refused = send(limiter, request, fourth);
        assertNotNull(refused, "the fourth request is over the limit");
        assertEquals(429, refused.status().code());
        assertEquals("local_rate_limited",
                new String(((FullHttpResponse) refused).content(), StandardCharsets.UTF_8));
        assertEquals("3", refused.headers().get("x-ratelimit-limit"));
        assertEquals("0", refused.headers().get("x-ratelimit-remaining"));
        assertEquals("10", refused.headers().get("x-ratelimit-reset"));

        assertEquals(4, limiter.enabledCount());
        assertEquals(3, limiter.okCount());
        assertEquals(1, limiter.rateLimitedCount());
        assertEquals(1, limiter.enforcedCount());
    }

    @Test
    void withoutResponseHeadersNoneAreSentAndTheStatusIsConfigurable() throws Exception {
        LocalRateLimiter limiter = limiter(1, Duration.ofSeconds(1)).status(503).build();
        HttpRequest request = request("http://example.com/");
        HttpFilters first = limiter.filterRequest(request, flow("10.0.0.1"));
        assertNull(first.clientToProxyRequest(request));
        FullHttpResponse ok = new DefaultFullHttpResponse(HttpVersion.HTTP_1_1, HttpResponseStatus.OK, "ok");
        first.proxyToClientResponse(ok);
        assertNull(ok.headers().get("x-ratelimit-remaining"));
        HttpResponse refused = send(limiter, request, flow("10.0.0.1"));
        assertEquals(503, refused.status().code());
        assertNull(refused.headers().get("x-ratelimit-limit"));
    }

    @Test
    void bucketsRefillEveryIntervalUpToTheirSize() throws Exception {
        LocalRateLimiter limiter = limiter(4, Duration.ofSeconds(2)).tokensPerFill(1).build();
        FlowContext flow = flow("10.0.0.1");
        HttpRequest request = request("http://example.com/");
        for (int i = 0; i < 4; i++) assertNull(send(limiter, request, flow));
        assertNotNull(send(limiter, request, flow), "the bucket is empty");

        now.addAndGet(2 * SECOND - 1);
        assertNotNull(send(limiter, request, flow), "a nanosecond before the fill");
        assertEquals(1, limiter.take("10.0.0.1").resetSeconds(), "one nanosecond to the fill, rounded up");
        now.addAndGet(1);
        assertNull(send(limiter, request, flow), "the fill brought one token");
        assertNotNull(send(limiter, request, flow), "only one");

        now.addAndGet(3 * 2 * SECOND + SECOND);
        for (int i = 0; i < 3; i++) assertNull(send(limiter, request, flow), "three fills, token " + (i + 1));
        assertNotNull(send(limiter, request, flow));
        assertEquals(1, limiter.take("10.0.0.1").resetSeconds(), "the half interval left over counts");

        now.addAndGet(1_000 * SECOND);
        for (int i = 0; i < 4; i++) assertNull(send(limiter, request, flow), "capped at the size, token " + (i + 1));
        assertNotNull(send(limiter, request, flow));
    }

    @Test
    void keysAreIsolatedByClientIpAndByHeader() throws Exception {
        LocalRateLimiter byIp = limiter(1, Duration.ofMinutes(1)).build();
        HttpRequest request = request("http://example.com/");
        assertNull(send(byIp, request, flow("10.0.0.1")));
        assertNotNull(send(byIp, request, flow("10.0.0.1")));
        assertNull(send(byIp, request, flow("10.0.0.2")), "another client has its own bucket");
        assertNull(send(byIp, request, flow("::1")));

        LocalRateLimiter byHeader = limiter(1, Duration.ofMinutes(1)).key(LocalRateLimiter.byHeader("X-Api-Key")).build();
        HttpRequest alice = request("http://example.com/");
        alice.headers().set("x-api-key", "alice");
        HttpRequest bob = request("http://example.com/");
        bob.headers().set("X-API-KEY", "bob");
        FlowContext sameClient = flow("10.0.0.1");
        assertNull(send(byHeader, alice, sameClient));
        assertNotNull(send(byHeader, alice, sameClient));
        assertNull(send(byHeader, bob, sameClient), "the same client with another key");
        assertNotNull(send(byHeader, bob, sameClient));
        HttpRequest none = request("http://example.com/");
        for (int i = 0; i < 5; i++) assertNull(send(byHeader, none, sameClient), "no header, no limit");
        assertEquals(4, byHeader.enabledCount(), "requests without a key are not counted");
    }

    @Test
    void keysByHostAndByUser() throws Exception {
        LocalRateLimiter byHost = limiter(1, Duration.ofMinutes(1)).key(LocalRateLimiter.byHost()).build();
        FlowContext flow = flow("10.0.0.1");
        assertNull(send(byHost, request("http://A.example:8080/x"), flow));
        assertNotNull(send(byHost, request("http://a.example/y"), flow), "the same host, case and port aside");
        assertNull(send(byHost, request("http://b.example/"), flow));

        LocalRateLimiter byUser = limiter(1, Duration.ofMinutes(1)).key(LocalRateLimiter.byUser()).build();
        ClientDetails alice = new ClientDetails();
        alice.setUserName("alice");
        InetSocketAddress address = new InetSocketAddress(InetAddress.getByName("10.0.0.1"), 1);
        FlowContext aliceFlow = new FlowContext(1, () -> address, () -> null, alice);
        assertNull(send(byUser, request("http://a.example/"), aliceFlow));
        assertNotNull(send(byUser, request("http://a.example/"), aliceFlow));
        assertNull(send(byUser, request("http://a.example/"), flow), "anonymous: keyed by the client's address");
    }

    @Test
    void shadowModePassesEverythingAndCountsWhatWouldBeLimited() throws Exception {
        LocalRateLimiter limiter = limiter(2, Duration.ofSeconds(1)).shadow(true).build();
        HttpRequest request = request("http://example.com/");
        for (int i = 0; i < 5; i++) {
            FlowContext flow = flow("10.0.0.1");
            assertNull(send(limiter, request, flow), "shadow mode never refuses");
        }
        assertTrue(limiter.shadow());
        assertEquals(5, limiter.enabledCount());
        assertEquals(2, limiter.okCount());
        assertEquals(3, limiter.rateLimitedCount());
        assertEquals(0, limiter.enforcedCount());
    }

    @Test
    void whenExemptsRequestsItRejects() throws Exception {
        LocalRateLimiter limiter = limiter(1, Duration.ofMinutes(1))
                .when((request, flow) -> !request.uri().endsWith("/health")).build();
        FlowContext flow = flow("10.0.0.1");
        for (int i = 0; i < 5; i++) assertNull(send(limiter, request("http://example.com/health"), flow));
        assertNull(send(limiter, request("http://example.com/api"), flow));
        assertNotNull(send(limiter, request("http://example.com/api"), flow));
        assertNull(send(limiter, request("http://example.com/health"), flow), "still exempt once the bucket is empty");
        assertEquals(2, limiter.enabledCount(), "exempt requests are not counted");
    }

    @Test
    void failingKeyFunctionsLeaveTheRequestUnlimited() throws Exception {
        LocalRateLimiter limiter = limiter(1, Duration.ofMinutes(1)).key((request, flow) -> {
            throw new IllegalStateException("boom");
        }).build();
        FlowContext flow = flow("10.0.0.1");
        assertNull(send(limiter, request("http://example.com/"), flow));
        assertNull(send(limiter, request("http://example.com/"), flow));
        assertEquals(0, limiter.enabledCount());
    }

    @Test
    void theKeyMapStaysBoundedAfterTenThousandDistinctKeys() throws Exception {
        LocalRateLimiter limiter = limiter(1, Duration.ofSeconds(1)).maxKeys(1_000)
                .key((request, flow) -> request.uri()).build();
        FlowContext flow = flow("10.0.0.1");
        for (int i = 0; i < 10_000; i++) {
            now.incrementAndGet();
            assertNull(send(limiter, request("/k" + i), flow), "a new key's bucket is full");
            assertTrue(limiter.trackedKeys() <= 1_000, "tracked " + limiter.trackedKeys() + " after " + (i + 1));
        }
        assertEquals(10_000, limiter.okCount());

        // The least recently used go first: a key just used keeps its emptied bucket.
        now.incrementAndGet();
        assertNull(send(limiter, request("/recent"), flow));
        // 200 newer keys make the map evict at least once (it keeps 900 to 1000 keys).
        for (int i = 0; i < 200; i++) {
            now.incrementAndGet();
            assertNull(send(limiter, request("/more" + i), flow));
        }
        assertTrue(limiter.trackedKeys() <= 1_000);
        assertNotNull(send(limiter, request("/recent"), flow), "/recent kept its emptied bucket");
        assertNull(send(limiter, request("/k9000"), flow), "an old key was dropped, and starts full again");

        // Buckets full again are dropped before any other.
        LocalRateLimiter fresh = limiter(1, Duration.ofSeconds(1)).maxKeys(10).key((request, f) -> request.uri())
                .build();
        for (int i = 0; i < 10; i++) send(fresh, request("/old" + i), flow);
        now.addAndGet(SECOND);
        assertNull(send(fresh, request("/busy"), flow), "an eleventh key: the full ones go");
        assertEquals(1, fresh.trackedKeys(), "every refilled bucket was dropped, none that were not full");
        assertNotNull(send(fresh, request("/busy"), flow), "/busy kept its emptied bucket");
    }

    @Test
    void evictionWorksWhileOtherRequestsKeepUsingTheirKeys() throws Exception {
        // The real clock, so every take() moves its bucket's lastUsed while an eviction orders the
        // buckets by it; a sort on the live values fails with "Comparison method violates its
        // general contract!". Buckets that are never full again: all of them are candidates.
        LocalRateLimiter limiter = LocalRateLimiter.builder().maxTokens(1_000_000).fillInterval(Duration.ofHours(1))
                .maxKeys(20_000).key((request, flow) -> request.uri()).build();
        FlowContext flow = flow("10.0.0.1");
        int old = 19_999;
        for (int i = 0; i < old; i++) assertNull(send(limiter, request("/old" + i), flow));
        AtomicBoolean stop = new AtomicBoolean();
        AtomicReference<Throwable> usersFailure = new AtomicReference<>();
        List<Thread> users = new ArrayList<>();
        for (int t = 0; t < 4; t++) {
            users.add(Thread.ofPlatform().daemon().start(() -> {
                ThreadLocalRandom random = ThreadLocalRandom.current();
                while (!stop.get()) {
                    try {
                        limiter.take("/old" + random.nextInt(old));
                    } catch (Throwable e) {
                        usersFailure.compareAndSet(null, e);
                    }
                }
            }));
        }
        int fresh = 100_000;
        try {
            for (int i = 0; i < fresh; i++) {
                assertNull(send(limiter, request("/new" + i), flow), "a new key's bucket is full");
            }
        } finally {
            stop.set(true);
            for (Thread user : users) user.join();
        }
        assertNull(usersFailure.get(), () -> "take() failed: " + usersFailure.get());
        assertEquals(old + fresh, limiter.enabledCount(), "every new key got a token; none failed open");
        assertTrue(limiter.trackedKeys() <= 20_000, "tracked " + limiter.trackedKeys());
    }

    @Test
    void aFailureWhileTakingATokenLetsTheRequestThroughUncounted() throws Exception {
        AtomicBoolean broken = new AtomicBoolean();
        LocalRateLimiter limiter = LocalRateLimiter.builder().maxTokens(1).fillInterval(Duration.ofMinutes(1))
                .clock(() -> {
                    if (broken.get()) throw new IllegalStateException("the clock failed");
                    return now.get();
                }).build();
        FlowContext flow = flow("10.0.0.1");
        assertNull(send(limiter, request("http://example.com/"), flow));
        broken.set(true);
        assertNull(send(limiter, request("http://example.com/"), flow), "the limiter fails open");
        assertEquals(1, limiter.enabledCount(), "a request the limiter could not decide on is not counted");
        broken.set(false);
        assertNotNull(send(limiter, request("http://example.com/"), flow), "the bucket is still empty");
    }

    @Test
    void longKeysAreTrackedByTheirDigestSoEachKeyTakesBoundedMemory() throws Exception {
        LocalRateLimiter limiter = limiter(1, Duration.ofMinutes(1)).key(LocalRateLimiter.byHeader("x-api-key"))
                .build();
        FlowContext flow = flow("10.0.0.1");
        String longKey = "k".repeat(16_000);
        for (int i = 0; i < 100; i++) {
            HttpRequest request = request("http://example.com/");
            request.headers().set("x-api-key", longKey + i);
            assertNull(send(limiter, request, flow), "each long key has a bucket of its own");
            assertNotNull(send(limiter, request, flow), "and the same long key finds it again");
        }
        assertEquals(100, limiter.trackedKeys());
        assertTrue(limiter.trackedKeyChars() <= 100L * LocalRateLimiter.MAX_KEY_CHARS,
                "the map holds " + limiter.trackedKeyChars() + " key chars for 100 keys of 16000");

        assertEquals("alice", LocalRateLimiter.storedKey("alice"), "short keys are kept as they are");
        String digest = LocalRateLimiter.storedKey(longKey + 0);
        assertTrue(digest.length() <= LocalRateLimiter.MAX_KEY_CHARS, digest);
        assertNotEquals(digest, LocalRateLimiter.storedKey(digest), "a key spelled like a digest is hashed too");
        HttpRequest forged = request("http://example.com/");
        forged.headers().set("x-api-key", digest);
        assertNull(send(limiter, forged, flow), "so it cannot share a long key's bucket");
    }

    @Test
    void statsAreRegisteredUnderHttpLocalRateLimitAndTheProxyAnswers429WithRl() throws Exception {
        HttpServer origin = TestSupport.origin(TestSupport.fixed(200, "ok"));
        closeables.add(() -> origin.stop(0));
        LocalRateLimiter limiter = LocalRateLimiter.builder().maxTokens(1).fillInterval(Duration.ofHours(1))
                .responseHeaders(true).build();
        RecordedFlows flows = new RecordedFlows();
        HttpProxyServer proxy = TestBootstrap.bootstrap().withPort(0).withMetrics(true).withFiltersSource(limiter)
                .plusActivityTracker(flows).start();
        closeables.add(proxy::abort);
        HttpClient client = client(proxy);

        java.net.http.HttpResponse<String> passed = get(client, TestSupport.url(origin, "/"));
        assertEquals(200, passed.statusCode());
        assertEquals("1", passed.headers().firstValue("x-ratelimit-limit").orElse(null));
        assertEquals("0", passed.headers().firstValue("x-ratelimit-remaining").orElse(null));
        java.net.http.HttpResponse<String> refused = get(client, TestSupport.url(origin, "/"));
        assertEquals(429, refused.statusCode());
        assertEquals("local_rate_limited", refused.body());
        assertEquals("0", refused.headers().firstValue("x-ratelimit-remaining").orElse(null));
        assertTrue(Long.parseLong(refused.headers().firstValue("x-ratelimit-reset").orElse("-1")) > 3500);
        FlowRecord record = flows.await("the 429's record", f -> f.responseCode() == 429);
        assertEquals(EnumSet.of(ResponseFlag.RATE_LIMITED), record.responseFlags());
        assertEquals("local_rate_limited", record.responseCodeDetails());
        assertEquals(ResponseSource.FILTER, record.source());
        assertTrue(flows.await("the 200's record", f -> f.responseCode() == 200).responseFlags().isEmpty());

        StatsRegistry r = proxy.getStats();
        assertEquals(2, value(r, "http_local_rate_limit.enabled"));
        assertEquals(1, value(r, "http_local_rate_limit.ok"));
        assertEquals(1, value(r, "http_local_rate_limit.rate_limited"));
        assertEquals(1, value(r, "http_local_rate_limit.enforced"));
        assertEquals("http_local_rate_limit", limiter.statsPrefix());
    }

    @Test
    void shadowModeThroughTheProxyRefusesNothingAndSetsNoFlag() throws Exception {
        HttpServer origin = TestSupport.origin(TestSupport.fixed(200, "ok"));
        closeables.add(() -> origin.stop(0));
        LocalRateLimiter limiter = LocalRateLimiter.builder().maxTokens(1).fillInterval(Duration.ofHours(1))
                .shadow(true).build();
        RecordedFlows flows = new RecordedFlows();
        HttpProxyServer proxy = TestBootstrap.bootstrap().withPort(0).withMetrics(true).withFiltersSource(limiter)
                .plusActivityTracker(flows).start();
        closeables.add(proxy::abort);
        HttpClient client = client(proxy);
        for (int i = 0; i < 3; i++) assertEquals(200, get(client, TestSupport.url(origin, "/" + i)).statusCode());
        for (int i = 0; i < 3; i++) {
            String path = "/" + i;
            FlowRecord record = flows.await(path, f -> f.request() != null && f.request().uri().endsWith(path));
            assertTrue(record.responseFlags().isEmpty(), record.toString());
        }
        StatsRegistry r = proxy.getStats();
        assertEquals(2, value(r, "http_local_rate_limit.rate_limited"));
        assertEquals(0, value(r, "http_local_rate_limit.enforced"));
    }

    private static long value(StatsRegistry registry, String name) {
        return ((Counter) registry.get(name)).value();
    }

    @Test
    void specsParse() throws Exception {
        LocalRateLimiter plain = LocalRateLimiter.parse("100/1s").build();
        assertEquals(100, plain.maxTokens());
        assertEquals(100, plain.tokensPerFill());
        assertEquals(Duration.ofSeconds(1), plain.fillInterval());
        assertFalse(plain.responseHeaders());
        assertFalse(plain.shadow());

        assertEquals(Duration.ofSeconds(1), LocalRateLimiter.parse("5/s").build().fillInterval());
        assertEquals(Duration.ofSeconds(30), LocalRateLimiter.parse("5/30").build().fillInterval());
        assertEquals(Duration.ofMillis(500), LocalRateLimiter.parse("5/500ms").build().fillInterval());
        assertEquals(Duration.ofMinutes(1), LocalRateLimiter.parse(" 5 / m ").build().fillInterval());
        assertEquals(Duration.ofHours(2), LocalRateLimiter.parse("5/2h").build().fillInterval());

        LocalRateLimiter full = LocalRateLimiter.parse("10/1m, key=header:X-Api-Key, burst=50, headers").build();
        assertEquals(50, full.maxTokens());
        assertEquals(10, full.tokensPerFill());
        assertTrue(full.responseHeaders());
        HttpRequest keyed = request("http://example.com/");
        keyed.headers().set("x-api-key", "k1");
        assertNull(send(full, keyed, flow("10.0.0.1")));
        assertEquals(1, full.enabledCount(), "keyed by the header");
        for (String key : List.of("client", "host", "user", "CLIENT")) {
            assertNotNull(LocalRateLimiter.parse("1/1s,key=" + key).build());
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {"", "100", "/1s", "x/1s", "0/1s", "-1/1s", "10/0s", "10/1d", "10/1.5s", "10/",
            "10/1s,key=cookie", "10/1s,key=header:", "10/1s,burst=5", "10/1s,burst=x", "10/1s,shadow"})
    void badSpecsAreRefused(String spec) {
        assertThrows(IllegalArgumentException.class, () -> LocalRateLimiter.parse(spec));
    }

    @Test
    void theBuilderChecksItsSettings() {
        assertThrows(IllegalStateException.class, () -> LocalRateLimiter.builder().maxTokens(1).build());
        assertThrows(IllegalStateException.class, () -> LocalRateLimiter.builder().fillInterval(Duration.ofSeconds(1))
                .build());
        assertThrows(IllegalStateException.class, () -> LocalRateLimiter.builder().maxTokens(1).tokensPerFill(2)
                .fillInterval(Duration.ofSeconds(1)).build());
        assertThrows(IllegalArgumentException.class, () -> LocalRateLimiter.builder().maxTokens(0));
        assertThrows(IllegalArgumentException.class, () -> LocalRateLimiter.builder().tokensPerFill(-1));
        assertThrows(IllegalArgumentException.class, () -> LocalRateLimiter.builder().fillInterval(Duration.ZERO));
        assertThrows(IllegalArgumentException.class, () -> LocalRateLimiter.builder().status(200));
        assertThrows(IllegalArgumentException.class, () -> LocalRateLimiter.builder().maxKeys(0));
        assertThrows(IllegalArgumentException.class, () -> LocalRateLimiter.byHeader(" "));
    }
}

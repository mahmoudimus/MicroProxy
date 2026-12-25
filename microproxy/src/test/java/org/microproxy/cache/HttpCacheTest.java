package org.microproxy.cache;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.microproxy.TestSupport.client;
import static org.microproxy.TestSupport.get;
import static org.microproxy.TestSupport.send;
import static org.microproxy.TestSupport.url;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.net.URI;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.microproxy.FlowContext;
import org.microproxy.HttpFilters;
import org.microproxy.HttpFiltersSource;
import org.microproxy.HttpFiltersSourceAdapter;
import org.microproxy.HttpProxyServer;
import org.microproxy.TestBootstrap;
import org.microproxy.http.HttpHeaders;
import org.microproxy.http.HttpObject;
import org.microproxy.MicroProxy;
import org.microproxy.TestSupport;

class HttpCacheTest {

    /** A clock tests move forward by hand. */
    static final class MutableClock extends Clock {
        final AtomicLong millis = new AtomicLong(System.currentTimeMillis());

        void advance(Duration d) {
            millis.addAndGet(d.toMillis());
        }

        @Override
        public long millis() {
            return millis.get();
        }

        @Override
        public Instant instant() {
            return Instant.ofEpochMilli(millis());
        }

        @Override
        public java.time.ZoneId getZone() {
            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(java.time.ZoneId zone) {
            return this;
        }
    }

    private final Map<String, AtomicInteger> hits = new ConcurrentHashMap<>();
    private final MutableClock clock = new MutableClock();
    private MemoryCacheStore store;
    private HttpServer origin;
    private HttpProxyServer proxy;
    private HttpCache cache;

    @BeforeEach
    void setUp() {
        origin = TestSupport.origin(this::handle);
        store = new MemoryCacheStore(1 << 20);
        start(HttpCache.builder().store(store).clock(clock).maxEntrySize(4096));
    }

    @AfterEach
    void tearDown() {
        if (proxy != null) proxy.abort();
        origin.stop(0);
    }

    private void start(HttpCache.Builder builder) {
        if (proxy != null) proxy.abort();
        cache = builder.build();
        // The JDK's server stamps responses with the real time; restamp them with the test clock,
        // ahead of the cache, so ages are not skewed.
        HttpFiltersSource restamp = new HttpFiltersSourceAdapter() {
            @Override
            public HttpFilters filterRequest(org.microproxy.http.HttpRequest originalRequest, FlowContext ctx) {
                return new HttpFilters() {
                    @Override
                    public HttpObject serverToProxyResponse(HttpObject o) {
                        if (o instanceof org.microproxy.http.HttpResponse r) {
                            r.headers().set("Date", CachedResponse.formatDate(clock.millis()));
                        }
                        return o;
                    }
                };
            }
        };
        proxy = TestBootstrap.bootstrap().withPort(0).withFiltersSource(restamp).withHttpCache(cache).start();
    }

    private void handle(HttpExchange exchange) throws IOException {
        String path = exchange.getRequestURI().getPath();
        int n = hits.computeIfAbsent(path, k -> new AtomicInteger()).incrementAndGet();
        exchange.getRequestBody().readAllBytes();
        var h = exchange.getResponseHeaders();
        String body = path + " #" + n;
        int status = 200;
        String inm = exchange.getRequestHeaders().getFirst("If-None-Match");
        switch (path) {
            case "/fresh" -> h.set("Cache-Control", "max-age=60");
            case "/no-store" -> h.set("Cache-Control", "no-store, max-age=60");
            case "/private" -> h.set("Cache-Control", "private, max-age=60");
            case "/etag", "/stale-ok", "/must-revalidate" -> {
                h.set("ETag", "\"v1\"");
                h.set("Cache-Control", path.equals("/must-revalidate") ? "max-age=10, must-revalidate" : "max-age=10");
                if ("\"v1\"".equals(inm)) status = 304;
            }
            case "/strong-304" -> {
                h.set("Cache-Control", "max-age=10");
                h.set("ETag", "\"v1\"");
                h.set("Accept-Ranges", "bytes");
                h.set("Digest", "sha-256=AAAA");
                if (inm != null) status = 304;
            }
            case "/vary" -> {
                h.set("Cache-Control", "max-age=60");
                h.set("Vary", "Accept-Language");
                body += " " + exchange.getRequestHeaders().getFirst("Accept-Language");
            }
            case "/heuristic" -> h.set("Last-Modified", CachedResponse.formatDate(clock.millis() - Duration.ofDays(10).toMillis()));
            case "/big" -> {
                h.set("Cache-Control", "max-age=60");
                body = "x".repeat(10_000);
            }
            case "/cookie" -> {
                h.set("Cache-Control", "max-age=60");
                h.set("Set-Cookie", "session=1");
            }
            case "/error" -> {
                h.set("Cache-Control", "max-age=10, stale-if-error=600");
                if (n > 1) status = 500;
            }
            default -> h.set("Cache-Control", "max-age=60");
        }
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        if (status == 304) {
            exchange.sendResponseHeaders(304, -1);
        } else {
            exchange.sendResponseHeaders(status, bytes.length);
            exchange.getResponseBody().write(bytes);
        }
        exchange.close();
    }

    /** Whichever way a stored page is given out, the store is told. */
    @org.junit.jupiter.api.Test
    void aStalePageThatIsSentIsUsed() {
        AtomicInteger used = new AtomicInteger();
        MemoryCacheStore kept = new MemoryCacheStore(1 << 20);
        start(HttpCache.builder().clock(clock).store(new CacheStore() {
            @Override
            public java.util.List<CachedResponse> get(String key) {
                return kept.get(key);
            }

            @Override
            public void put(CachedResponse response) {
                kept.put(response);
            }

            @Override
            public void remove(String key) {
                kept.remove(key);
            }

            @Override
            public long size() {
                return kept.size();
            }

            @Override
            public int count() {
                return kept.count();
            }

            @Override
            public void used(CachedResponse response) {
                used.incrementAndGet();
            }
        }));
        assertEquals(200, fetch("/error").statusCode());
        assertEquals(0, used.get());
        assertEquals(200, fetch("/error").statusCode());
        assertEquals(1, used.get(), "a hit");
        clock.advance(Duration.ofSeconds(60));
        assertEquals(200, fetch("/error").statusCode(), "in place of a 500");
        assertEquals(2, used.get());
        origin.stop(0);
        clock.advance(Duration.ofSeconds(60));
        assertEquals(200, fetch("/error").statusCode(), "in place of a server that cannot be reached");
        assertEquals(3, used.get());
    }

    private HttpResponse<String> fetch(String path, String... headers) {
        HttpRequest.Builder b = HttpRequest.newBuilder(URI.create(url(origin, path))).timeout(Duration.ofSeconds(20));
        if (headers.length > 0) b.headers(headers);
        return send(client(proxy), b.build());
    }

    private static void describedAsStored(HttpResponse<?> r, boolean weak) {
        assertEquals(weak ? "W/\"v1\"" : "\"v1\"", r.headers().firstValue("ETag").orElse(null));
        assertEquals(weak ? null : "sha-256=AAAA", r.headers().firstValue("Digest").orElse(null));
        assertEquals(weak ? null : "bytes", r.headers().firstValue("Accept-Ranges").orElse(null));
    }

    /**
     * An entry with a weak tag, as one the proxy compressed has, keeps it through the server's strong
     * {@code 304}, on disk as in memory, for {@code GET} and {@code HEAD}; one with a strong tag takes all.
     */
    @ParameterizedTest
    @CsvSource({"true, true", "true, false", "false, false"})
    void aWeakTagStaysWeakThroughA304(boolean weak, boolean onDisk, @TempDir Path dir) throws Exception {
        CacheStore entries = onDisk ? new DiskCacheStore(dir, 1 << 20) : store;
        HttpHeaders h = new HttpHeaders();
        h.set("Date", CachedResponse.formatDate(clock.millis()));
        h.set("Cache-Control", "max-age=10");
        h.set("ETag", weak ? "W/\"v1\"" : "\"v1\"");
        entries.put(new CachedResponse(url(origin, "/strong-304"), Map.of(), 200, "OK", h,
                "stored".getBytes(StandardCharsets.UTF_8), clock.millis(), clock.millis()));
        start(HttpCache.builder().store(onDisk ? new DiskCacheStore(dir, 1 << 20) : entries).clock(clock));
        for (int i = 1; i <= 3; i++) {
            clock.advance(Duration.ofSeconds(100));
            // The client's own condition: the server's 304 goes on to it, about what it may have from here.
            HttpResponse<String> own = fetch("/strong-304", "If-None-Match", "W/\"v1\"");
            assertEquals(304, own.statusCode());
            describedAsStored(own, weak);
            clock.advance(Duration.ofSeconds(100));
            HttpResponse<String> head = send(client(proxy), HttpRequest.newBuilder(URI.create(url(origin, "/strong-304")))
                    .timeout(Duration.ofSeconds(20)).HEAD().build());
            describedAsStored(head, weak);
            clock.advance(Duration.ofSeconds(100));
            HttpResponse<String> get = fetch("/strong-304");
            assertEquals("stored", get.body());
            assertTrue(cacheStatus(get).contains("fwd-status=304"), cacheStatus(get));
            describedAsStored(get, weak);
            describedAsStored(fetch("/strong-304"), weak);
            assertEquals(3 * i, originHits("/strong-304"));
        }
    }

    private int originHits(String path) {
        return hits.getOrDefault(path, new AtomicInteger()).get();
    }

    private static String cacheStatus(HttpResponse<?> r) {
        return r.headers().firstValue("cache-status").orElse("");
    }

    @Test
    void freshResponsesAreServedFromTheCache() {
        HttpResponse<String> first = fetch("/fresh");
        assertEquals("/fresh #1", first.body());
        assertTrue(cacheStatus(first).contains("fwd=miss; stored"), cacheStatus(first));
        clock.advance(Duration.ofSeconds(30));
        HttpResponse<String> second = fetch("/fresh");
        assertEquals("/fresh #1", second.body());
        assertTrue(cacheStatus(second).startsWith("MicroProxy; hit"), cacheStatus(second));
        assertEquals("30", second.headers().firstValue("age").orElseThrow());
        assertEquals(1, originHits("/fresh"));
        clock.advance(Duration.ofSeconds(31));
        assertEquals("/fresh #2", fetch("/fresh").body());
        assertEquals(2, cache.stats().stores());
        assertEquals(1, cache.stats().hits());
    }

    @Test
    void requestDirectivesAreHonoured() {
        fetch("/fresh");
        clock.advance(Duration.ofSeconds(20));
        assertEquals("/fresh #2", fetch("/fresh", "Cache-Control", "max-age=10").body());
        assertEquals("/fresh #3", fetch("/fresh", "Cache-Control", "no-cache").body());
        assertEquals("/fresh #4", fetch("/fresh", "Pragma", "no-cache").body());
        assertEquals("/fresh #4", fetch("/fresh", "Cache-Control", "min-fresh=30").body());
        assertEquals("/fresh #5", fetch("/fresh", "Cache-Control", "min-fresh=61").body());
        HttpResponse<String> onlyIfCached = fetch("/missing", "Cache-Control", "only-if-cached");
        assertEquals(504, onlyIfCached.statusCode());
        assertEquals(0, originHits("/missing"));
        // What the cache never answers is not sent to the server either.
        for (String path : List.of("/fresh", "/missing")) {
            int before = originHits(path);
            HttpResponse<String> range = fetch(path, "Range", "bytes=0-3", "Cache-Control", "only-if-cached");
            HttpResponse<String> post = send(client(proxy), HttpRequest.newBuilder(URI.create(url(origin, path)))
                    .timeout(Duration.ofSeconds(20)).header("Cache-Control", "only-if-cached")
                    .POST(HttpRequest.BodyPublishers.ofString("x")).build());
            for (HttpResponse<String> r : List.of(range, post)) {
                assertEquals(504, r.statusCode());
                assertEquals("MicroProxy; fwd=bypass; detail=only-if-cached", cacheStatus(r));
            }
            assertEquals(before, originHits(path));
        }
        assertEquals("/fresh #5", fetch("/fresh").body(), "nor does the refused POST remove an entry");
        clock.advance(Duration.ofSeconds(100));
        assertEquals("/fresh #5", fetch("/fresh", "Cache-Control", "max-stale=60").body());
        assertTrue(cacheStatus(fetch("/fresh", "Cache-Control", "max-stale")).contains("stale"));
    }

    @Test
    void uncacheableResponsesAreNotStored() {
        for (String path : new String[] {"/no-store", "/private", "/cookie", "/big"}) {
            fetch(path);
            fetch(path);
            assertEquals(2, originHits(path), path);
        }
        assertEquals(10_000, fetch("/big").body().length());
        fetch("/fresh", "Authorization", "Basic dXNlcjpwdw==");
        fetch("/fresh", "Authorization", "Basic dXNlcjpwdw==");
        assertEquals(2, originHits("/fresh"));
        fetch("/fresh", "Cache-Control", "no-store");
        fetch("/fresh");
        assertEquals(4, originHits("/fresh"));
    }

    @Test
    void staleEntriesAreRevalidated() {
        assertEquals("/etag #1", fetch("/etag").body());
        clock.advance(Duration.ofSeconds(20));
        HttpResponse<String> revalidated = fetch("/etag");
        assertEquals(200, revalidated.statusCode());
        assertEquals("/etag #1", revalidated.body());
        assertTrue(cacheStatus(revalidated).contains("fwd=stale; fwd-status=304"), cacheStatus(revalidated));
        assertEquals(2, originHits("/etag"));
        // The 304 refreshed the entry.
        assertEquals("/etag #1", fetch("/etag").body());
        assertEquals(2, originHits("/etag"));
        assertEquals(1, cache.stats().revalidations());
    }

    @Test
    void heuristicFreshnessUsesLastModified() {
        fetch("/heuristic");
        clock.advance(Duration.ofHours(12));
        assertEquals("/heuristic #1", fetch("/heuristic").body());
        clock.advance(Duration.ofHours(13));
        assertEquals("/heuristic #2", fetch("/heuristic").body());
    }

    @Test
    void variantsAreKeptPerVaryValue() {
        assertEquals("/vary #1 en", fetch("/vary", "Accept-Language", "en").body());
        assertEquals("/vary #2 fr", fetch("/vary", "Accept-Language", "fr").body());
        assertEquals("/vary #1 en", fetch("/vary", "Accept-Language", "en").body());
        assertEquals("/vary #2 fr", fetch("/vary", "Accept-Language", "fr").body());
        assertEquals("/vary #3 null", fetch("/vary").body());
        assertEquals(3, store.count());
    }

    @ParameterizedTest
    @CsvSource({
            "HTTP://Bank.TEST:80/a?b=C, http://bank.test/a?b=C",
            "https://bank.test:443, https://bank.test/",
            "https://bank.test:0443/, https://bank.test/",
            "https://bank.test:80/A/../b, https://bank.test:80/A/../b",
            "http://bank.test:/x, http://bank.test/x",
            "http://bank.test?q, http://bank.test/?q",
            "http://bank.test./x, http://bank.test./x",
            "http://b\u00fccher.test/x, http://xn--bcher-kva.test/x",
            "http://[2001:DB8::1]:80/x, http://[2001:db8:0:0:0:0:0:1]/x",
            "http://[2001:db8:0:0::1]:81/x, http://[2001:db8:0:0:0:0:0:1]:81/x",
            "http://bank.test:x/, http://bank.test:x/",
            "http://bank.test/%41, http://bank.test/%41",
            "http:///x, http:///x"})
    void aResourceHasOneKey(String url, String key) {
        assertEquals(key, HttpCache.canonicalUrl(url));
        assertEquals(key, HttpCache.canonicalUrl(key), "the canonical form stays");
    }

    @Test
    void unsafeRequestsInvalidate() {
        fetch("/fresh");
        send(client(proxy), HttpRequest.newBuilder(URI.create(url(origin, "/fresh")))
                .POST(HttpRequest.BodyPublishers.ofString("x")).build());
        assertEquals("/fresh #3", fetch("/fresh").body());
    }

    @Test
    void headIsAnsweredFromAStoredGet() {
        fetch("/fresh");
        HttpResponse<String> head = send(client(proxy), HttpRequest.newBuilder(URI.create(url(origin, "/fresh")))
                .method("HEAD", HttpRequest.BodyPublishers.noBody()).build());
        assertEquals(200, head.statusCode());
        assertEquals("", head.body());
        assertEquals(String.valueOf("/fresh #1".length()), head.headers().firstValue("content-length").orElseThrow());
        assertEquals(1, originHits("/fresh"));
    }

    @Test
    void staleEntriesCoverForAnUnreachableServer() {
        fetch("/stale-ok");
        fetch("/must-revalidate");
        clock.advance(Duration.ofMinutes(5));
        origin.stop(0);
        HttpResponse<String> stale = fetch("/stale-ok");
        assertEquals(200, stale.statusCode());
        assertEquals("/stale-ok #1", stale.body());
        assertTrue(cacheStatus(stale).contains("server-unreachable"), cacheStatus(stale));
        assertEquals(502, fetch("/must-revalidate").statusCode());
        assertEquals(502, fetch("/never-cached").statusCode());
    }

    @Test
    void serverErrorsAreReplacedWithinStaleIfError() {
        assertEquals("/error #1", fetch("/error").body());
        clock.advance(Duration.ofSeconds(60));
        HttpResponse<String> r = fetch("/error");
        assertEquals(200, r.statusCode());
        assertEquals("/error #1", r.body());
        clock.advance(Duration.ofHours(1));
        assertEquals(500, fetch("/error").statusCode());
    }

    @Test
    void offlineModeAnswersOnlyFromTheCache() {
        fetch("/fresh");
        fetch("/etag");
        clock.advance(Duration.ofDays(30));
        start(HttpCache.builder().store(store).clock(clock).offline(true));
        assertEquals("/fresh #1", fetch("/fresh").body());
        assertEquals("/etag #1", fetch("/etag", "Cache-Control", "no-cache").body());
        HttpResponse<String> miss = fetch("/missing");
        assertEquals(504, miss.statusCode());
        assertEquals(1, originHits("/fresh"));
        assertEquals(0, originHits("/missing"));
        HttpResponse<String> post = send(client(proxy), HttpRequest.newBuilder(URI.create(url(origin, "/fresh")))
                .POST(HttpRequest.BodyPublishers.ofString("x")).build());
        assertEquals(504, post.statusCode());
        assertFalse(hits.containsKey("/missing"));
    }
}

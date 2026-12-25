package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.net.Socket;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.microproxy.cache.CacheStore;
import org.microproxy.cache.DiskCacheStore;
import org.microproxy.cache.HttpCache;
import org.microproxy.cache.MemoryCacheStore;

/** What a server's {@code 304} does to a stored response, which others are given afterwards. */
@Timeout(value = 60, unit = TimeUnit.SECONDS)
class CacheRevalidationTest {

    private final List<AutoCloseable> closing = new ArrayList<>();
    /** The fields of a 200, and of a 304. */
    private volatile String full = "Cache-Control: max-age=0\r\n";
    private volatile String notModified = "";
    private volatile String page = "first";
    /** The requests that had a condition. */
    private final List<String> conditional = new java.util.concurrent.CopyOnWriteArrayList<>();
    /** While the page is this one, answers wait for {@link #answer}; and are never a 304 if {@link #changes}. */
    private volatile String slow = "";
    private volatile boolean changes;
    /** An answer waits for it, once {@link #asked}. */
    private volatile CountDownLatch answer = new CountDownLatch(0);
    private volatile CountDownLatch asked = new CountDownLatch(1);
    private HttpCache cache;
    private HttpProxyServer proxy;
    private String url;

    private void start(CacheStore store) {
        TestSupport.RawServer server = TestSupport.rawServer(s -> {
            String head;
            while ((head = TestSupport.readUntil(s.getInputStream(), "\r\n\r\n")).endsWith("\r\n\r\n")) {
                String now = page;
                boolean late = now.equals(slow);
                boolean same = head.contains("If-None-Match: \"" + now + "\"") && !(late && changes);
                String fields = same ? notModified : full;
                if (head.contains("If-None-Match")) conditional.add(head);
                if (late) {
                    asked.countDown();
                    answer.await();
                }
                if (same) {
                    TestSupport.write(s.getOutputStream(), "HTTP/1.1 304 Not Modified\r\n" + fields + "\r\n");
                } else {
                    TestSupport.write(s.getOutputStream(), "HTTP/1.1 200 OK\r\n" + fields + "ETag: \"" + now
                            + "\"\r\nContent-Length: " + now.length()
                            + "\r\n\r\n" + (head.startsWith("HEAD") ? "" : now));
                }
            }
        });
        closing.add(server);
        url = "http://127.0.0.1:" + server.port() + "/page";
        cache = HttpCache.builder().store(store).build();
        proxy = TestBootstrap.bootstrap().withPort(0).withHttpCache(cache).start();
        closing.add(proxy::abort);
    }

    private CacheStore store(boolean onDisk, Path dir) throws IOException {
        return onDisk ? new DiskCacheStore(dir, 1 << 20) : new MemoryCacheStore(1 << 20);
    }

    @AfterEach
    void tearDown() throws Exception {
        answer.countDown();
        for (AutoCloseable c : closing.reversed()) c.close();
    }

    private RawProxyClient.Response send(String method, String... lines) throws IOException {
        StringBuilder b = new StringBuilder(method + " ").append(url).append(" HTTP/1.1\r\nHost: x\r\n");
        for (String line : lines) b.append(line).append("\r\n");
        try (Socket s = RawProxyClient.open(proxy.getListenAddress())) {
            TestSupport.write(s.getOutputStream(), b.append("\r\n").toString());
            if (!method.equals("HEAD")) return RawProxyClient.read(s.getInputStream(), false);
            // (An answer to HEAD has no body, whatever its status and length.)
            String head = TestSupport.readUntil(s.getInputStream(), "\r\n\r\n");
            return RawProxyClient.read(new java.io.ByteArrayInputStream(head.replaceFirst("(?i)content-length: ", "Length: ")
                    .getBytes()), true);
        }
    }

    private RawProxyClient.Response get(String... lines) throws IOException {
        return send("GET", lines);
    }

    private static boolean hit(RawProxyClient.Response r) {
        return r.header("cache-status").contains("; hit");
    }

    /** The server says now that its answers differ by language: the stored one is that of the request that asked. */
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void aVaryThatComesWithA304Counts(boolean onDisk, @TempDir Path dir) throws Exception {
        start(store(onDisk, dir));
        assertEquals("first", get("Accept-Language: en").body());
        notModified = "Cache-Control: max-age=600\r\nVary: Accept-Language\r\n";
        assertEquals("first", get("Accept-Language: en").body());
        assertTrue(hit(get("Accept-Language: en")));
        full = notModified;
        page = "zweite";
        assertEquals("zweite", get("Accept-Language: de").body(), "another language's page");
        assertEquals("first", get("Accept-Language: en").body());
        assertEquals(2, cache.store().count());
    }

    /** Without such a request the variant's old value would be kept, and another's answer with it. */
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void aVaryThatA304ChangesReplacesTheOldVariant(boolean onDisk, @TempDir Path dir) throws Exception {
        full = "Cache-Control: max-age=0\r\nVary: Accept-Language\r\n";
        start(store(onDisk, dir));
        get("Accept-Language: en", "Tenant: a");
        notModified = "Cache-Control: max-age=600\r\nVary: Tenant\r\n";
        get("Accept-Language: en", "Tenant: a");
        assertEquals(1, cache.store().count(), "the old variant is gone");
        page = "b's";
        assertEquals("b's", get("Accept-Language: en", "Tenant: b").body());
        assertEquals("first", get("Accept-Language: de", "Tenant: a").body());
    }

    @ParameterizedTest
    @ValueSource(strings = {"Cache-Control: no-store", "Cache-Control: private", "Vary: *"})
    void whatA304ForbidsToKeepIsRemoved(String field) throws Exception {
        for (String method : List.of("GET", "HEAD")) {
            for (AutoCloseable c : closing.reversed()) c.close();
            closing.clear();
            full = "Cache-Control: max-age=0, stale-if-error=600\r\n";
            start(store(false, null));
            assertEquals("first", get().body());
            notModified = field + "\r\n";
            send(method);
            assertEquals(0, cache.store().count(), method);
        }
    }

    /** One client's own wish removes nothing for the others. */
    @Test
    void aRequestThatWantsNothingStoredLeavesTheEntry() throws Exception {
        start(store(false, null));
        get();
        notModified = "Cache-Control: max-age=600\r\n";
        assertEquals("first", get("Cache-Control: no-store").body());
        assertEquals(1, cache.store().count());
    }

    /**
     * The page is asked for; before the server answers, it is removed, or a new one is stored. What comes then
     * is an answer to that request alone: a 304, a 200 for the page as it was, or a 200 where nothing was stored.
     */
    @ParameterizedTest
    @org.junit.jupiter.params.provider.CsvSource({
            "304, false, false", "304, false, true", "304, true, false", "304, true, true",
            "200, false, false", "200, false, true", "200, true, false", "200, true, true",
            "miss, false, false", "miss, false, true", "miss, true, false", "miss, true, true"})
    void aLateAnswerBringsNoOldPageBack(String what, boolean onDisk, boolean replaced, @TempDir Path dir) throws Exception {
        start(store(onDisk, dir));
        if (!what.equals("miss")) get();
        notModified = "Cache-Control: max-age=600\r\n";
        full = notModified;
        slow = "first";
        changes = !what.equals("304");
        answer = new CountDownLatch(1);
        CompletableFuture<RawProxyClient.Response> late = new CompletableFuture<>();
        Thread.ofVirtual().start(() -> {
            try {
                late.complete(get());
            } catch (IOException e) {
                late.completeExceptionally(e);
            }
        });
        assertTrue(asked.await(20, TimeUnit.SECONDS));
        slow = "";
        page = "second";
        full = "Cache-Control: max-age=600\r\n";
        if (replaced) assertEquals("second", get("Cache-Control: no-cache").body());
        else send("DELETE");
        answer.countDown();
        assertEquals("first", late.get(20, TimeUnit.SECONDS).body(), "the server's answer to that request");
        assertEquals(replaced ? 1 : 0, cache.store().count());
        assertEquals("second", get().body());
    }

    /** A 304 with another strong ETag is of another page: none of its fields are put on the bytes stored. */
    @ParameterizedTest
    @ValueSource(strings = {"ETag: \"other\"", "Last-Modified: Tue, 02 Jan 2024 00:00:00 GMT"})
    void a304OfAnotherPageChangesNothingOfThisOne(String validator) throws Exception {
        full = "Cache-Control: max-age=0\r\nLast-Modified: Mon, 01 Jan 2024 00:00:00 GMT\r\n";
        start(store(false, null));
        get();
        notModified = validator + "\r\nCache-Control: max-age=600\r\nX-New: 1\r\n";
        RawProxyClient.Response r = get();
        assertEquals("first", r.body());
        assertEquals(null, r.header("x-new"));
        assertEquals("\"first\"", r.header("etag"));
        assertEquals(0, cache.store().count(), "the next request asks for the page anew");
        conditional.clear();
        get();
        assertEquals(List.of(), conditional);
    }

    /** What a server says to a client's own conditions holds for the page stored, if it is about that. */
    @Test
    void a304ToTheClientsOwnConditionsCountsToo() throws Exception {
        for (String field : List.of("Cache-Control: private", "Cache-Control: no-store", "Vary: *")) {
            for (AutoCloseable c : closing.reversed()) c.close();
            closing.clear();
            page = "first";
            start(store(false, null));
            get();
            notModified = field + "\r\n";
            assertEquals(304, get("If-None-Match: \"first\"").status());
            assertEquals(0, cache.store().count(), field);
        }
        // A change of Vary: the page is that of the request that asked.
        get("Accept-Language: en");
        notModified = "Cache-Control: max-age=600\r\nVary: Accept-Language\r\n";
        assertEquals(304, get("Accept-Language: en", "If-None-Match: \"first\"").status());
        full = notModified;
        page = "zweite";
        assertEquals("zweite", get("Accept-Language: de").body());
        assertEquals("first", get("Accept-Language: en").body());
        // One that is about another page, which the client has, says nothing of the one stored.
        cache.store().remove(url);
        full = "Cache-Control: max-age=0\r\n";
        page = "old";
        get();
        page = "new";
        notModified = "ETag: \"new\"\r\nCache-Control: no-store\r\n";
        assertEquals(304, get("If-None-Match: \"new\"").status());
        assertEquals(1, cache.store().count());
    }

    /** A HEAD that goes to the server tells whether the page stored is outdated. */
    @ParameterizedTest
    @org.junit.jupiter.params.provider.CsvSource(delimiter = '|', value = {
            // what is stored                      | what the HEAD gets                        | stays
            "200 | ETag: \"1\"                   | 200 | ETag: \"1\", Content-Length: 4  | true",
            "200 | ETag: \"1\"                   | 200 | ETag: \"2\", Content-Length: 4  | false",
            "200 | ETag: \"1\"                   | 200 | ETag: \"1\", Content-Length: 99 | false",
            "200 | ETag: W/\"1\"                 | 200 | ETag: W/\"1\", Content-Length: 99 | false",
            "200 | ETag: W/\"1\", Content-Encoding: gzip | 200 | ETag: \"1\", Content-Length: 99 | true",
            "200 | ETag: \"1\", Content-Encoding: gzip   | 200 | ETag: \"1\", Content-Length: 99 | false",
            "200 | Last-Modified: Mon, 01 Jan 2024 00:00:00 GMT | 200 | Last-Modified: Tue, 02 Jan 2024 00:00:00 GMT | false",
            "200 | ETag: \"1\"                   | 304 | ETag: \"1\"                     | true",
            "200 | ETag: \"1\"                   | 404 | Content-Length: 4                 | false",
            "404 | ETag: \"1\"                   | 404 | ETag: \"1\", Content-Length: 4  | true",
            "404 | ETag: \"1\"                   | 200 | ETag: \"1\", Content-Length: 4  | false",
            // what the server makes of the request, or its own trouble
            "200 | ETag: \"1\"                   | 400 | Content-Length: 4                 | true",
            "200 | ETag: \"1\"                   | 405 | Content-Length: 4                 | true",
            "200 | ETag: \"1\"                   | 503 | Content-Length: 4                 | true"})
    void aHeadsAnswerUpdatesOrRemovesThePage(int stored, String fields, int status, String answer, boolean stays) throws Exception {
        TestSupport.RawServer server = told(stored, fields + ", Cache-Control: max-age=0", status, answer + ", Cache-Control: max-age=0");
        start(store(false, null));
        url = "http://127.0.0.1:" + server.port() + "/page";
        assertEquals(stored, get().status());
        send("HEAD");
        assertEquals(stays ? 1 : 0, cache.store().count());
    }

    /** A server that answers its first request with a page of 4 bytes, and each one after it with a head alone. */
    private TestSupport.RawServer told(int status, String fields, int then, String thenFields) {
        java.util.concurrent.atomic.AtomicInteger requests = new java.util.concurrent.atomic.AtomicInteger();
        TestSupport.RawServer server = TestSupport.rawServer(s -> {
            while (TestSupport.readUntil(s.getInputStream(), "\r\n\r\n").endsWith("\r\n\r\n")) {
                boolean first = requests.incrementAndGet() == 1;
                TestSupport.write(s.getOutputStream(), "HTTP/1.1 " + (first ? status : then) + " Told\r\n"
                        + String.join("\r\n", (first ? fields : thenFields).split(", (?=[A-Z][A-Za-z]*(-[A-Za-z]+)*:)"))
                        + (first ? "\r\nContent-Length: 4\r\n\r\npage" : "\r\n\r\n"));
            }
        });
        closing.add(server);
        return server;
    }

    /** Which page a 304 to the cache's own question is about (RFC 9111 section 4.3.4). */
    @ParameterizedTest
    @org.junit.jupiter.params.provider.CsvSource(delimiter = '|', value = {
            "ETag: \"1\"   | ETag: \"1\"   | true",
            "ETag: \"1\"   | ETag: \"2\"   | false",
            "ETag: \"1\"   | ETag: W/\"1\" | true",
            "ETag: \"1\"   | ETag: W/\"2\" | false",
            // (the proxy may have made it weak)
            "ETag: W/\"1\" | ETag: \"1\"   | true",
            "ETag: W/\"1\" | ETag: \"2\"   | false",
            "Last-Modified: Mon, 01 Jan 2024 00:00:00 GMT | Last-Modified: Mon, 01 Jan 2024 00:00:00 GMT | true",
            "Last-Modified: Mon, 01 Jan 2024 00:00:00 GMT | Last-Modified: Tue, 02 Jan 2024 00:00:00 GMT | false",
            "Last-Modified: Mon, 01 Jan 2024 00:00:00 GMT | ETag: \"1\", Last-Modified: Mon, 01 Jan 2024 00:00:00 GMT | false",
            "Last-Modified: Mon, 01 Jan 2024 00:00:00 GMT | ETag: W/\"1\", Last-Modified: Mon, 01 Jan 2024 00:00:00 GMT | true",
            "Last-Modified: Mon, 01 Jan 2024 00:00:00 GMT | ETag: W/\"1\" | false",
            "ETag: \"1\"   | Last-Modified: Mon, 01 Jan 2024 00:00:00 GMT | false",
            // none: the server was asked about this one
            "ETag: \"1\"   | Server: x   | true",
            "Last-Modified: Mon, 01 Jan 2024 00:00:00 GMT | Server: x | true"})
    void a304IsAboutThePageThatItsValidatorsName(String fields, String answer, boolean about) throws Exception {
        TestSupport.RawServer server = told(200, fields + ", Cache-Control: max-age=0", 304, answer + ", Cache-Control: max-age=600, New: 1");
        start(store(false, null));
        url = "http://127.0.0.1:" + server.port() + "/page";
        get();
        RawProxyClient.Response r = get();
        assertEquals("page", r.body());
        assertEquals(about ? "1" : null, r.header("new"), "its fields");
        assertEquals(about ? 1 : 0, cache.store().count());
    }

    /** A 304 without a validator that forbids to keep the page counts: the server was asked about this one. */
    @Test
    void a304WithoutAValidatorCanForbidToo() throws Exception {
        TestSupport.RawServer server = told(200, "Last-Modified: Mon, 01 Jan 2024 00:00:00 GMT, Cache-Control: max-age=0", 304,
                "Cache-Control: no-store");
        start(store(false, null));
        url = "http://127.0.0.1:" + server.port() + "/page";
        get();
        get();
        assertEquals(0, cache.store().count());
    }

    /** The page moves to another variant, where a newer one came meanwhile: that one stays. */
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void aPageThatMovesToAnotherVariantLeavesANewerOneThere(boolean onDisk, @TempDir Path dir) throws Exception {
        CacheStore store = store(onDisk, dir);
        org.microproxy.http.HttpHeaders none = new org.microproxy.http.HttpHeaders();
        java.util.function.BiFunction<String, String, org.microproxy.cache.CachedResponse> variant = (field, body) ->
                new org.microproxy.cache.CachedResponse("http://a/", java.util.Map.of(field, "x"), 200, "OK", none, body.getBytes(), 5, 5);
        org.microproxy.cache.CachedResponse old = variant.apply("a", "old");
        org.microproxy.cache.CachedResponse there = variant.apply("b", "there");
        store.put(old);
        store.put(there);
        assertTrue(store.replace(old, variant.apply("b", "moved"), java.util.Set.of(old.id())));
        assertEquals(1, store.count());
        assertEquals("there", new String(store.get("http://a/").getFirst().body()));
        assertTrue(store.replace(there, variant.apply("c", "moved"), java.util.Set.of(there.id())));
        assertEquals("moved", new String(store.get("http://a/").getFirst().body()));
        assertEquals(1, store.count());
    }

    /**
     * A page is being stored as a DELETE for its URL is answered. Once the DELETE's client has its answer, nobody
     * gets the page.
     */
    @Test
    void nobodyGetsAPageAfterItsRemovalWasAnswered() throws Exception {
        CountDownLatch deleted = new CountDownLatch(1);
        List<String> seen = new java.util.concurrent.CopyOnWriteArrayList<>();
        CacheStore inner = new MemoryCacheStore(1 << 20);
        CacheStore slowStore = new CacheStore() {
            private boolean once;

            @Override
            public boolean put(org.microproxy.cache.CachedResponse r, java.util.Set<Long> known) {
                if (once) return inner.put(r, known);
                once = true;
                Thread.ofVirtual().start(() -> {
                    try {
                        send("DELETE");
                        deleted.countDown();
                    } catch (IOException e) {
                        // The test is over.
                    }
                });
                try {
                    // (It cannot be, now: this only gives a wrong cache the time to be so.)
                    boolean before = deleted.await(1, TimeUnit.SECONDS);
                    boolean stored = inner.put(r, known);
                    if (before) {
                        page = "second";
                        seen.add(CacheRevalidationTest.this.get().body());
                    }
                    return stored;
                } catch (InterruptedException | IOException e) {
                    throw new IllegalStateException(e);
                }
            }

            @Override
            public boolean replace(org.microproxy.cache.CachedResponse old, org.microproxy.cache.CachedResponse updated,
                    java.util.Set<Long> known) {
                return inner.replace(old, updated, known);
            }

            @Override
            public List<org.microproxy.cache.CachedResponse> get(String key) {
                return inner.get(key);
            }

            @Override
            public void put(org.microproxy.cache.CachedResponse r) {
                inner.put(r);
            }

            @Override
            public void remove(String key) {
                inner.remove(key);
            }

            @Override
            public long size() {
                return inner.size();
            }

            @Override
            public int count() {
                return inner.count();
            }
        };
        full = "Cache-Control: max-age=600\r\n";
        start(slowStore);
        assertEquals("first", get().body());
        assertTrue(deleted.await(20, TimeUnit.SECONDS));
        page = "second";
        assertEquals("second", get().body());
        assertTrue(!seen.contains("first"), "after the DELETE was answered: " + seen);
    }

    /** Two responses with the same bytes at the same time are two. */
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void responsesAreToldApartByMoreThanTheirBytes(boolean onDisk, @TempDir Path dir) throws Exception {
        CacheStore store = store(onDisk, dir);
        org.microproxy.http.HttpHeaders fresh = new org.microproxy.http.HttpHeaders();
        fresh.set("Cache-Control", "max-age=600");
        org.microproxy.cache.CachedResponse a = new org.microproxy.cache.CachedResponse("http://a/", java.util.Map.of(), 200, "OK",
                fresh, new byte[] {1}, 5, 5);
        org.microproxy.cache.CachedResponse b = new org.microproxy.cache.CachedResponse("http://a/", java.util.Map.of(), 404, "No",
                new org.microproxy.http.HttpHeaders(), new byte[] {1}, 5, 5);
        store.put(a);
        assertEquals(a.id(), store.get("http://a/").getFirst().id());
        if (onDisk) assertEquals(a.id(), new DiskCacheStore(dir, 1 << 20).get("http://a/").getFirst().id());
        store.put(b);
        assertEquals(false, store.replace(a, null, java.util.Set.of()), "a is not there any more");
        assertEquals(404, store.get("http://a/").getFirst().status());
        assertEquals(false, store.put(a, java.util.Set.of(a.id())), "nor known to whoever stored b meanwhile");
        assertEquals(true, store.put(a, java.util.Set.of(b.id())));
    }

    /** A site that sends a cookie with every answer: it is each client's own, and the page stays. */
    @Test
    void aCookieOfA304GoesToItsClientAlone() throws Exception {
        start(store(false, null));
        get();
        notModified = "Set-Cookie: sid=ALICE\r\nCache-Control: max-age=600\r\n";
        RawProxyClient.Response r = get("Cache-Control: no-cache");
        assertEquals("first", r.body());
        assertEquals("sid=ALICE", r.header("set-cookie"));
        r = get();
        assertTrue(hit(r), r.toString());
        assertEquals(null, r.header("set-cookie"));
    }

    /** HEAD is answered from the page, and with its rules; a range goes past it, and leaves it. */
    @Test
    void headAndRangesLeaveAnEntryAsItIs() throws Exception {
        full = "Cache-Control: max-age=600\r\n";
        start(store(false, null));
        get();
        RawProxyClient.Response head = send("HEAD");
        assertTrue(hit(head));
        assertEquals("5", head.header("length"));
        page = "second";
        assertEquals("second", get("Range: bytes=0-1").body(), "the server's own answer, whole here");
        assertEquals("second", get("Range: bytes=0-1", "If-Range: \"first\"").body());
        assertEquals("first", get().body(), "still the stored page");
        assertEquals(1, cache.store().count());
    }
}

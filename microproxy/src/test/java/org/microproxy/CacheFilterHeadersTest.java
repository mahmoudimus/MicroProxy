package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.sun.net.httpserver.HttpServer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Consumer;
import java.util.logging.Handler;
import java.util.logging.LogRecord;
import java.util.logging.Logger;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.microproxy.cache.DiskCacheStore;
import org.microproxy.cache.HttpCache;
import org.microproxy.http.HttpRequest;

/**
 * A filter makes a request header of something the client sent, and the server's page depends on it without a
 * word in {@code Vary}: a client gets no page that was made for another's value.
 */
@Timeout(value = 60, unit = TimeUnit.SECONDS)
class CacheFilterHeadersTest {

    private final List<AutoCloseable> closing = new ArrayList<>();
    private final AtomicInteger pages = new AtomicInteger();

    private final java.util.concurrent.atomic.AtomicLong now = new java.util.concurrent.atomic.AtomicLong(1_000_000_000_000L);

    /** A clock that stands at {@link #now}. */
    private java.time.Clock clock() {
        return new java.time.Clock() {
            @Override
            public java.time.ZoneId getZone() {
                return java.time.ZoneOffset.UTC;
            }

            @Override
            public java.time.Clock withZone(java.time.ZoneId zone) {
                return this;
            }

            @Override
            public java.time.Instant instant() {
                return java.time.Instant.ofEpochMilli(now.get());
            }
        };
    }

    @AfterEach
    void stop() throws Exception {
        for (AutoCloseable c : closing.reversed()) c.close();
    }

    /** A proxy whose filter is {@code filter}, before a server that shows {@code field} in pages that are for all by {@code control}. */
    private HttpProxyServer proxy(HttpCache cache, String field, String control, Consumer<HttpRequest> filter) {
        return proxy(cache, server(field, control), filter);
    }

    private HttpServer server(String field, String control) {
        HttpServer server = TestSupport.origin(x -> {
            byte[] page = (pages.incrementAndGet() + " " + x.getRequestHeaders().getFirst(field)).getBytes(StandardCharsets.UTF_8);
            if (control != null) x.getResponseHeaders().set("Cache-Control", control);
            x.getResponseHeaders().set("ETag", "\"" + x.getRequestHeaders().getFirst(field) + "\"");
            boolean same = ("\"" + x.getRequestHeaders().getFirst(field) + "\"").equals(x.getRequestHeaders().getFirst("If-None-Match"));
            x.sendResponseHeaders(same ? 304 : 200, same ? -1 : page.length);
            if (!same) x.getResponseBody().write(page);
            x.close();
        });
        closing.add(() -> server.stop(0));
        return server;
    }

    private HttpProxyServer proxy(HttpCache cache, HttpServer server, Consumer<HttpRequest> filter) {
        HttpProxyServer proxy = TestBootstrap.bootstrap().withPort(0).withReverseProxy("http://127.0.0.1:" + server.getAddress().getPort())
                .withFiltersSource(HttpFilters.builder().onRequest(r -> {
                    filter.accept(r);
                    return null;
                }).build()).withHttpCache(cache).start();
        closing.add(proxy::abort);
        return proxy;
    }

    private static String answer(HttpProxyServer proxy, String method, String... fields) throws Exception {
        return TestSupport.rawExchange(proxy.getListenAddress(), method + " /page HTTP/1.1\r\nHost: a\r\nConnection: close\r\n"
                + String.join("", java.util.stream.Stream.of(fields).map(f -> f + "\r\n").toList()) + "\r\n");
    }

    private static String page(HttpProxyServer proxy, String... fields) throws Exception {
        String answer = answer(proxy, "GET", fields);
        return answer.substring(answer.indexOf("\r\n\r\n") + 4);
    }

    @ParameterizedTest
    @ValueSource(strings = {"X-Forwarded-Host", "Forwarded", "X-Group", "Group", "Remote-User", "Accept-Language", "User-Agent"})
    void aPageMadeForOneValueIsNotGivenToAnother(String field) throws Exception {
        HttpProxyServer proxy = proxy(HttpCache.builder().build(), field, "public, max-age=600",
                r -> r.headers().set(field, r.headers().get("Cookie")));
        assertEquals("1 evil", page(proxy, "Cookie: evil"));
        assertEquals("2 good", page(proxy, "Cookie: good"));
        assertEquals("1 evil", page(proxy, "Cookie: evil"));
        assertEquals("2 good", page(proxy, "Cookie: good"));
        // A change of the page is one for both.
        answer(proxy, "DELETE", "Cookie: good");
        assertEquals("4 evil", page(proxy, "Cookie: evil"));
        assertEquals("5 good", page(proxy, "Cookie: good"));
    }

    @Test
    void aClientForWhomTheFilterSetsNothingGetsNoneOfThem() throws Exception {
        HttpProxyServer proxy = proxy(HttpCache.builder().build(), "Group", "public, max-age=600", r -> {
            if (r.headers().contains("Cookie")) r.headers().set("Group", r.headers().get("Cookie"));
        });
        assertEquals("1 evil", page(proxy, "Cookie: evil"));
        assertEquals("2 null", page(proxy));
        assertEquals("1 evil", page(proxy, "Cookie: evil"));
        assertEquals("2 null", page(proxy));
    }

    @Test
    void aValueForAllCostsNothing() throws Exception {
        HttpProxyServer proxy = proxy(HttpCache.builder().build(), "Group", "public, max-age=600", r -> r.headers().set("Group", "all"));
        assertEquals("1 all", page(proxy, "Cookie: a"));
        assertEquals("1 all", page(proxy, "Cookie: b"));
    }

    /** What the server got counts, and not what came. */
    @Test
    void aHeaderThatAFilterRemovedSaysNothing() throws Exception {
        HttpProxyServer proxy = proxy(HttpCache.builder().build(), "X-Group", "public, max-age=600", r -> r.headers().remove("X-Group"));
        assertEquals("1 null", page(proxy));
        assertEquals("1 null", page(proxy, "X-Group: evil"));
        assertEquals("1 null", page(proxy, "X-Group: worse"));
    }

    @Test
    void ofAHeaderInVaryTheFiltersValueCounts() throws Exception {
        HttpServer server = TestSupport.origin(x -> {
            x.getResponseHeaders().set("Cache-Control", "public, max-age=600");
            // (The names the cache has for its own things are none for a server to use.)
            x.getResponseHeaders().set("Vary", "Accept-Language, :filters");
            byte[] page = (pages.incrementAndGet() + " " + x.getRequestHeaders().getFirst("Accept-Language")).getBytes(StandardCharsets.UTF_8);
            x.sendResponseHeaders(200, page.length);
            x.getResponseBody().write(page);
            x.close();
        });
        closing.add(() -> server.stop(0));
        HttpProxyServer proxy = TestBootstrap.bootstrap().withPort(0).withReverseProxy("http://127.0.0.1:" + server.getAddress().getPort())
                .withFiltersSource(HttpFilters.builder().onRequest(r -> {
                    if (r.headers().contains("Cookie")) r.headers().set("Accept-Language", "de");
                    if (r.headers().contains("Save-Data")) r.headers().remove("Accept-Language");
                    return null;
                }).build()).withHttpCache(HttpCache.builder().build()).start();
        closing.add(proxy::abort);
        assertEquals("1 fr", page(proxy, "Accept-Language: fr"));
        assertEquals("1 fr", page(proxy, "Accept-Language: fr"));
        assertEquals("2 de", page(proxy, "Accept-Language: fr", "Cookie: 1"));
        assertEquals("2 de", page(proxy, "Accept-Language: en", "Cookie: 1"));
        assertEquals("3 null", page(proxy, "Accept-Language: fr", "Save-Data: on"));
        assertEquals("3 null", page(proxy));
        assertEquals("1 fr", page(proxy, "Accept-Language: fr"));
    }

    @Test
    void aLoginThatAFilterAddsIsSharedNoMoreThanAClientsOwn() throws Exception {
        for (String login : List.of("Authorization", "Cookie")) {
            HttpCache cache = HttpCache.builder().build();
            pages.set(0);
            HttpProxyServer proxy = proxy(cache, login, "max-age=600", r -> r.headers().set(login, r.headers().get("From")));
            assertEquals("1 a", page(proxy, "From: a"));
            assertEquals("2 b", page(proxy, "From: b"));
            assertEquals("3 a", page(proxy, "From: a"));
            assertEquals(0, cache.stats().stores(), "no word that it is for all");
            // Nor does a login get what was stored without one.
            HttpProxyServer open = proxy(cache, login, "public, max-age=600", r -> {
                if (r.headers().contains("From")) r.headers().set(login, r.headers().get("From"));
            });
            assertEquals("4 null", page(open));
            assertEquals("5 a", page(open, "From: a"));
            assertEquals("6 b", page(open, "From: b"));
            assertEquals("5 a", page(open, "From: a"));
        }
    }

    @Test
    void whatOnlyNamesARequestSaysNothing() throws Exception {
        HttpProxyServer proxy = proxy(HttpCache.builder().harmlessFields("X-Time").build(), "Group", "public, max-age=600", r -> {
            for (String name : List.of("X-Request-Id", "traceparent", "tracestate", "b3", "X-B3-TraceId", "X-Time")) {
                r.headers().set(name, "n" + System.nanoTime());
            }
        });
        for (int i = 0; i < 3; i++) assertEquals("1 null", page(proxy));
    }

    @Test
    void aValueThatIsAnotherEachTimeDoesNotFillTheStore() throws Exception {
        List<String> said = new CopyOnWriteArrayList<>();
        Handler handler = new Handler() {
            @Override
            public void publish(LogRecord record) {
                if (record.getLevel().intValue() >= java.util.logging.Level.WARNING.intValue()) said.add(record.getMessage());
            }

            @Override
            public void flush() {}

            @Override
            public void close() {}
        };
        Logger logger = Logger.getLogger(HttpCache.class.getName());
        logger.addHandler(handler);
        closing.add(() -> logger.removeHandler(handler));
        HttpCache cache = HttpCache.builder().clock(clock()).build();
        AtomicInteger n = new AtomicInteger();
        HttpProxyServer proxy = proxy(cache, "Signature", "public, max-age=86400",
                r -> r.headers().set("Signature", r.headers().contains("Cookie") ? "group" : "s3cret-" + n.incrementAndGet()));
        String group = page(proxy, "Cookie: 1");
        for (int i = 0; i < 20; i++) page(proxy);
        assertEquals(8, cache.stats().stores());
        assertTrue(answer(proxy, "GET").contains("detail=many-variants"));
        assertEquals(1, said.size(), said.toString());
        assertTrue(said.getFirst().contains("signature") && !said.getFirst().contains("s3cret"), said.toString());
        assertEquals(group, page(proxy, "Cookie: 1"), "what is stored is still given out");
        // An hour later others have their turn.
        now.addAndGet(3_600_000);
        page(proxy);
        assertEquals(9, cache.stats().stores());
    }

    /** A server that answers with {@code vary}, once as many requests wait for it as {@code together} says. */
    private HttpServer varying(String vary, java.util.concurrent.CyclicBarrier together) {
        HttpServer server = TestSupport.origin(x -> {
            byte[] page = (pages.incrementAndGet() + " " + x.getRequestHeaders().getFirst("X-Key") + " "
                    + x.getRequestHeaders().getFirst("Accept-Language")).getBytes(StandardCharsets.UTF_8);
            try {
                if (together != null) together.await(30, TimeUnit.SECONDS);
            } catch (Exception e) {
                throw new java.io.IOException(e);
            }
            x.getResponseHeaders().set("Cache-Control", "public, max-age=86400");
            if (vary != null) x.getResponseHeaders().set("Vary", vary);
            x.sendResponseHeaders(200, page.length);
            x.getResponseBody().write(page);
            x.close();
        });
        closing.add(() -> server.stop(0));
        return server;
    }

    /** The filter's key: what {@code From} says. */
    private static void key(HttpRequest r) {
        if (r.headers().contains("From")) r.headers().set("X-Key", r.headers().get("From"));
    }

    /** Else a login that a filter adds stood beside its hash. */
    @Test
    void aHeaderInVaryThatAFilterSetIsNotInTheStoreEither(@TempDir Path dir) throws Exception {
        HttpCache cache = HttpCache.builder().store(new DiskCacheStore(dir, 1 << 20)).build();
        HttpProxyServer proxy = proxy(cache, varying("X-Key, Accept-Language", null), CacheFilterHeadersTest::key);
        assertEquals("1 s3cret-1 de", page(proxy, "From: s3cret-1", "Accept-Language: de"));
        assertEquals("2 s3cret-2 de", page(proxy, "From: s3cret-2", "Accept-Language: de"));
        assertEquals("3 s3cret-1 fr", page(proxy, "From: s3cret-1", "Accept-Language: fr"));
        assertEquals("4 null de", page(proxy, "Accept-Language: de"));
        assertEquals("1 s3cret-1 de", page(proxy, "From: s3cret-1", "Accept-Language: de"));
        assertEquals("2 s3cret-2 de", page(proxy, "From: s3cret-2", "Accept-Language: de"));
        assertEquals("3 s3cret-1 fr", page(proxy, "From: s3cret-1", "Accept-Language: fr"));
        assertEquals("4 null de", page(proxy, "Accept-Language: de"));
        assertEquals(4, cache.stats().stores());
        try (java.util.stream.Stream<Path> files = Files.walk(dir)) {
            for (Path file : files.filter(Files::isRegularFile).toList()) {
                String kept = new String(Files.readAllBytes(file), StandardCharsets.ISO_8859_1);
                // (The page shows it. What the cache wrote of the request does not.)
                assertFalse(kept.replaceFirst("\\d s3cret-\\d (de|fr)", "").contains("s3cret"), kept);
            }
        }
    }

    @Test
    void requestsAtOnceGetNoMorePagesThanOthers() throws Exception {
        HttpCache cache = HttpCache.builder().build();
        int n = 16;
        HttpProxyServer proxy = proxy(cache, varying(null, new java.util.concurrent.CyclicBarrier(n)), CacheFilterHeadersTest::key);
        List<Thread> clients = new ArrayList<>();
        List<Object> failed = new CopyOnWriteArrayList<>();
        for (int i = 0; i < n; i++) {
            String from = "From: k" + i;
            clients.add(Thread.ofVirtual().start(() -> {
                try {
                    if (!page(proxy, from).contains(" k")) failed.add(from);
                } catch (Exception e) {
                    failed.add(e);
                }
            }));
        }
        for (Thread client : clients) client.join();
        assertEquals(List.of(), failed);
        assertEquals(8, cache.stats().stores());
    }

    /** Nobody can get the pages of the process before: they take no room from this one's. */
    @Test
    void whatAnotherProcessKeptDoesNotCount(@TempDir Path dir) throws Exception {
        HttpServer server = varying(null, null);
        for (int i = 0; i < 2; i++) {
            HttpCache cache = HttpCache.builder().store(new DiskCacheStore(dir, 1 << 20)).build();
            HttpProxyServer proxy = proxy(cache, server, CacheFilterHeadersTest::key);
            for (int k = 0; k < 10; k++) page(proxy, "From: k" + k);
            assertEquals(8, cache.stats().stores());
            proxy.abort();
        }
    }

    @Test
    void valuesCountAndNotTheirPages() throws Exception {
        HttpCache cache = HttpCache.builder().build();
        HttpProxyServer proxy = proxy(cache, varying("Accept-Language", null), CacheFilterHeadersTest::key);
        for (int i = 0; i < 9; i++) page(proxy, "From: a", "Accept-Language: l" + i);
        assertEquals(9, cache.stats().stores());
        page(proxy, "From: b", "Accept-Language: l0");
        assertEquals(10, cache.stats().stores(), "a second value");
        // One that is there already may have another page, also with no room for a ninth value.
        for (int i = 0; i < 8; i++) page(proxy, "From: c" + i, "Accept-Language: l0");
        long stores = cache.stats().stores();
        page(proxy, "From: c0", "Accept-Language: l1");
        assertEquals(stores + 1, cache.stats().stores());
    }

    /** Else a client that sends eight values kept everybody's page out once it had expired. */
    @Test
    void aValueThatHasItsPageGetsANewOneWhateverOthersSend() throws Exception {
        HttpServer server = TestSupport.origin(x -> {
            // (Another page each time: a server that is asked again does not say 304.)
            byte[] page = (pages.incrementAndGet() + " " + x.getRequestHeaders().getFirst("X-Key")).getBytes(StandardCharsets.UTF_8);
            x.getResponseHeaders().set("Cache-Control", "public, max-age=600");
            x.sendResponseHeaders(200, page.length);
            x.getResponseBody().write(page);
            x.close();
        });
        closing.add(() -> server.stop(0));
        HttpProxyServer proxy = proxy(HttpCache.builder().clock(clock()).build(), server, CacheFilterHeadersTest::key);
        assertEquals("1 all", page(proxy, "From: all"));
        now.addAndGet(3_600_000);
        for (int i = 0; i < 12; i++) page(proxy, "From: k" + i);
        assertEquals("14 all", page(proxy, "From: all"));
        assertEquals("14 all", page(proxy, "From: all"));
    }

    /** A filter may write on the request it was given as the one that arrived. */
    @Test
    void whatArrivedIsWhatArrived() throws Exception {
        HttpProxyServer proxy = TestBootstrap.bootstrap().withPort(0)
                .withReverseProxy("http://127.0.0.1:" + varying(null, null).getAddress().getPort())
                .withFiltersSource((original, flow) -> new HttpFilters() {
                    @Override
                    public org.microproxy.http.HttpResponse clientToProxyRequest(org.microproxy.http.HttpObject o) {
                        if (o instanceof HttpRequest r) {
                            key(r);
                            key(original);
                        }
                        return null;
                    }
                }).withHttpCache(HttpCache.builder().build()).start();
        closing.add(proxy::abort);
        assertEquals("1 a null", page(proxy, "From: a"));
        assertEquals("2 b null", page(proxy, "From: b"));
    }

    /** An ETag is one page's: the server that is asked again says of which. */
    @Test
    void aPageThatTheServerConfirmsStaysThatOfItsValue() throws Exception {
        HttpProxyServer proxy = proxy(HttpCache.builder().build(), "Group", "public, no-cache", r -> r.headers().set("Group", r.headers().get("Cookie")));
        for (int i = 0; i < 3; i++) {
            assertEquals("1 a", page(proxy, "Cookie: a"));
            assertTrue(page(proxy, "Cookie: b").endsWith(" b"));
        }
    }

    @Test
    void nothingOfTheValueIsInTheStore(@TempDir Path dir) throws Exception {
        HttpCache cache = HttpCache.builder().store(new DiskCacheStore(dir, 1 << 20)).build();
        HttpServer server = server("Other", "public, max-age=600");
        HttpProxyServer proxy = proxy(cache, server, r -> r.headers().set("X-Api-Key", "s3cret"));
        page(proxy);
        assertEquals(1, cache.stats().stores());
        java.util.Set<String> hashes = hashes(dir);
        assertEquals(1, hashes.size(), hashes.toString());
        // It is another cache's hash, too: somebody with the files cannot try values.
        HttpProxyServer second = proxy(HttpCache.builder().store(new DiskCacheStore(dir, 1 << 20)).build(), server,
                r -> r.headers().set("X-Api-Key", "s3cret"));
        assertEquals("2 null", page(second));
        assertEquals("2 null", page(second));
        assertEquals(2, hashes(dir).size(), hashes(dir).toString());
    }

    /** The hashes in the files of {@code dir}, which have nothing of the value. */
    private static java.util.Set<String> hashes(Path dir) throws java.io.IOException {
        java.util.Set<String> hashes = new java.util.HashSet<>();
        try (java.util.stream.Stream<Path> files = Files.walk(dir)) {
            for (Path file : files.filter(Files::isRegularFile).toList()) {
                String kept = new String(Files.readAllBytes(file), StandardCharsets.ISO_8859_1);
                assertFalse(kept.contains("s3cret"), kept);
                java.util.regex.Matcher m = java.util.regex.Pattern.compile("(?<=:)[0-9a-f]{64}").matcher(kept);
                while (m.find()) hashes.add(m.group());
            }
        }
        return hashes;
    }

    /** In a cache that has one user every page is that user's, also after a restart. */
    @Test
    void aSingleUsersCacheIsAsBefore(@TempDir Path dir) throws Exception {
        HttpServer server = server("Group", "max-age=600");
        for (int i = 0; i < 2; i++) {
            HttpProxyServer proxy = proxy(HttpCache.builder().shared(false).store(new DiskCacheStore(dir, 1 << 20)).build(), server,
                    r -> r.headers().set("Group", "mine"));
            assertEquals("1 mine", page(proxy));
            if (i == 0) proxy.abort();
        }
    }
}

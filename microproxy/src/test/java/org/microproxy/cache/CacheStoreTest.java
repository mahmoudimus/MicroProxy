package org.microproxy.cache;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.microproxy.http.HttpHeaders;

class CacheStoreTest {

    private static CachedResponse response(String key, String lang, String body, long time) {
        HttpHeaders h = new HttpHeaders();
        h.set("Content-Type", "text/plain");
        h.set("Cache-Control", "max-age=60");
        h.set("Connection", "keep-alive");
        Map<String, String> vary = new HashMap<>();
        if (lang != null) vary.put("accept-language", lang);
        return new CachedResponse(key, vary, 200, "OK", h, body.getBytes(StandardCharsets.UTF_8), time, time);
    }

    @Test
    void hopByHopFieldsAreNotStored() {
        assertEquals(null, response("http://a/", null, "x", 1).headers().get("Connection"));
    }

    @Test
    void memoryStoreKeepsVariantsAndEvictsLeastRecentlyUsed() {
        MemoryCacheStore store = new MemoryCacheStore(3 * response("http://x/0", null, "y".repeat(100), 0).weight());
        store.put(response("http://x/1", "en", "a".repeat(100), 1));
        store.put(response("http://x/1", "fr", "b".repeat(100), 2));
        assertEquals(2, store.get("http://x/1").size());
        assertEquals("fr", store.get("http://x/1").get(0).vary().get("accept-language"));
        store.put(response("http://x/1", "fr", "c".repeat(100), 3));
        assertEquals(2, store.count());
        store.put(response("http://x/2", null, "d".repeat(100), 4));
        store.get("http://x/1");
        store.put(response("http://x/3", null, "e".repeat(100), 5));
        // x/2 was least recently used.
        assertEquals(List.of(), store.get("http://x/2"));
        assertEquals(2, store.get("http://x/1").size());
        store.remove("http://x/1");
        assertEquals(1, store.count());
        assertTrue(store.size() > 0);
    }

    @Test
    void diskStoreSurvivesRestartsAndEvicts(@TempDir Path dir) throws IOException {
        long weight = response("http://x/0", null, "y".repeat(1000), 0).weight();
        DiskCacheStore store = new DiskCacheStore(dir, 3 * weight);
        store.put(response("http://x/1", "en", "a".repeat(1000), 1));
        store.put(response("http://x/1", "fr", "b".repeat(1000), 2));
        store.put(response("http://x/2", null, "c".repeat(1000), 3));
        assertEquals(3, store.count());

        DiskCacheStore reopened = new DiskCacheStore(dir, 3 * weight);
        assertEquals(3, reopened.count());
        List<CachedResponse> variants = reopened.get("http://x/1");
        assertEquals(2, variants.size());
        assertEquals("fr", variants.get(0).vary().get("accept-language"));
        assertArrayEquals("b".repeat(1000).getBytes(StandardCharsets.UTF_8), variants.get(0).body());
        assertEquals("max-age=60", variants.get(0).headers().get("Cache-Control"));

        reopened.get("http://x/2");
        reopened.put(response("http://x/3", null, "d".repeat(1000), 4));
        assertEquals(3, reopened.count());
        assertEquals(1, reopened.get("http://x/1").size());
        reopened.remove("http://x/2");
        try (var files = Files.list(dir)) {
            assertEquals(2, files.count());
        }
    }

    @Test
    void damagedFilesAreDropped(@TempDir Path dir) throws IOException {
        DiskCacheStore store = new DiskCacheStore(dir, 1 << 20);
        store.put(response("http://x/1", null, "a", 1));
        try (var files = Files.list(dir)) {
            Path file = files.findFirst().orElseThrow();
            byte[] entry = Files.readAllBytes(file);
            Files.write(file, java.util.Arrays.copyOf(entry, 20));
            // (Left by a crash: half written, just marked, and not even that.)
            Files.write(dir.resolve(file.getFileName() + ".7.tmp"), java.util.Arrays.copyOf(entry, 10));
            Files.write(dir.resolve(file.getFileName() + ".8.tmp"), java.util.Arrays.copyOf(entry, 4));
            Files.write(dir.resolve(file.getFileName() + ".9.tmp"), new byte[0]);
        }
        DiskCacheStore reopened = new DiskCacheStore(dir, 1 << 20);
        assertEquals(0, reopened.count());
        try (var files = Files.list(dir)) {
            assertEquals(0, files.count());
        }
    }

    /** A directory of somebody's files is given by mistake: whatever is not the cache's own stays as it is. */
    @Test
    void filesOfOthersAreLeftAlone(@TempDir Path dir) throws IOException {
        String own = "0123456789abcdef0123456789abcdef01234567";
        Map<String, String> files = Map.of("report.entry", "mine", "draft.tmp", "mine", "MPC1.entry", "MPC1 by its mark only",
                own + ".entry", "by its name only", own + ".entry.7.tmp", "mine", own + ".entry.bak", "MPC1");
        for (Map.Entry<String, String> f : files.entrySet()) Files.writeString(dir.resolve(f.getKey()), f.getValue());
        Files.createDirectory(dir.resolve(own.replace('0', '1') + ".entry"));
        DiskCacheStore store = new DiskCacheStore(dir, 1 << 20);
        store.put(response("http://x/1", null, "a", 1));
        assertEquals(1, new DiskCacheStore(dir, 1 << 20).count());
        for (Map.Entry<String, String> f : files.entrySet()) {
            assertEquals(f.getValue(), Files.readString(dir.resolve(f.getKey())), f.getKey());
        }
        assertTrue(Files.isDirectory(dir.resolve(own.replace('0', '1') + ".entry")));
    }

    /** Nor is a file of others written over, though it has the name of an entry or of one being written. */
    @Test
    void storingWritesOverNoFileOfOthers(@TempDir Path dir, @TempDir Path names) throws IOException {
        CachedResponse r = response("http://x/1", null, "a", 1);
        new DiskCacheStore(names, 1 << 20).put(r);
        String name;
        try (var files = Files.list(names)) {
            name = files.findFirst().orElseThrow().getFileName().toString();
        }
        String temporary = name + "." + Thread.currentThread().threadId() + ".tmp";
        Files.writeString(dir.resolve(temporary), "mine");
        DiskCacheStore store = new DiskCacheStore(dir, 1 << 20);
        store.put(r);
        assertEquals(1, store.get("http://x/1").size());
        assertEquals("mine", Files.readString(dir.resolve(temporary)));

        store.remove("http://x/1");
        Files.writeString(dir.resolve(name), "mine too");
        store.put(r);
        assertEquals("mine too", Files.readString(dir.resolve(name)));
        assertEquals(List.of(), store.get("http://x/1"));
        assertEquals(0, store.count());
        assertEquals(0, store.size());
        try (var files = Files.list(dir)) {
            assertEquals(2, files.count(), "nothing is left of the attempt");
        }
    }

    /** Entries that were stored under older, laxer rules are not served any more. */
    @Test
    void entriesOfAnotherFormatVersionAreRemoved(@TempDir Path dir) throws IOException {
        DiskCacheStore store = new DiskCacheStore(dir, 1 << 20);
        store.put(response("http://x/1", null, "a", 1));
        Path file;
        try (var files = Files.list(dir)) {
            file = files.findFirst().orElseThrow();
        }
        byte[] entry = Files.readAllBytes(file);
        assertEquals(1, new DiskCacheStore(dir, 1 << 20).count(), "its own are kept");
        entry[3] = '1';
        Files.write(file, entry);
        DiskCacheStore reopened = new DiskCacheStore(dir, 1 << 20);
        assertEquals(List.of(), reopened.get("http://x/1"));
        assertEquals(0, reopened.count());
        assertTrue(Files.notExists(file));
    }
}

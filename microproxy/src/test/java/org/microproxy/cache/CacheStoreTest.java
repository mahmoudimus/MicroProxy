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
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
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
        MemoryCacheStore store = new MemoryCacheStore(3 * response("http://x/0", "en", "y".repeat(100), 0).weight());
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
        long weight = response("http://x/0", "en", "y".repeat(1000), 0).weight();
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

    /**
     * A client asks for one URL with ever new values of a field that its response varies on: the store
     * stays within its limit, a lookup reads a bounded number of variants, the others' entries stay,
     * and so does the variant in use.
     */
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void theVariantsOfOneUrlAreBounded(boolean onDisk, @TempDir Path dir) throws IOException {
        long weight = response("http://x/1", "v1000", "y".repeat(1000), 0).weight();
        long max = 40 * weight;
        CacheStore store = onDisk ? new DiskCacheStore(dir, max) : new MemoryCacheStore(max);
        for (int i = 0; i < 20; i++) store.put(response("http://other/" + i, null, "o".repeat(500), i));
        store.put(response("http://x/1", "en", "a".repeat(1000), 1));
        for (int i = 0; i < 300; i++) {
            store.put(response("http://x/1", "v" + i, "y".repeat(1000), i));
            // (Everybody else's: used all the time.)
            store.used(store.get("http://x/1").stream().filter(r -> "en".equals(r.vary().get("accept-language"))).findFirst()
                    .orElseThrow());
            assertTrue(store.size() <= max, "within its limit: " + store.size());
        }
        assertEquals(CacheStore.MAX_VARIANTS, store.get("http://x/1").size());
        assertEquals("v299", store.get("http://x/1").getFirst().vary().get("accept-language"));
        assertEquals(20 + CacheStore.MAX_VARIANTS, store.count(), "the other URLs' entries stay");
        if (onDisk) {
            try (var files = Files.list(dir)) {
                assertEquals(store.count(), files.count());
            }
        }
        store.remove("http://x/1");
        for (int i = 0; i < 20; i++) store.remove("http://other/" + i);
        assertEquals(0, store.size());
        assertEquals(0, store.count());
    }

    /** A variant that was only looked at, and not given out, is not the one used last. */
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void aVariantThatWasFoundIsNotUsedYet(boolean used, @TempDir Path dir) throws IOException {
        DiskCacheStore store = new DiskCacheStore(dir, 1 << 20);
        for (int i = 0; i < CacheStore.MAX_VARIANTS; i++) store.put(response("http://x/1", "v" + i, "y", i));
        CachedResponse first = store.find("http://x/1", vary -> "v0".equals(vary.get("accept-language"))).response();
        assertEquals("v0", first.vary().get("accept-language"));
        if (used) store.used(first);
        store.put(response("http://x/1", "new", "y", 100));
        assertEquals(used, store.find("http://x/1", vary -> "v0".equals(vary.get("accept-language"))).response() != null);
        assertEquals(!used, store.find("http://x/1", vary -> "v1".equals(vary.get("accept-language"))).response() != null);
    }

    /** Large variants of a URL, fewer than the bound, stay within the limit too. */
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void aUrlAloneStaysWithinTheLimit(boolean onDisk, @TempDir Path dir) throws IOException {
        long weight = response("http://x/1", "v1", "y".repeat(1000), 0).weight();
        CacheStore store = onDisk ? new DiskCacheStore(dir, 3 * weight) : new MemoryCacheStore(3 * weight);
        for (int i = 0; i < 9; i++) store.put(response("http://x/1", "v" + i, "y".repeat(1000), i));
        assertEquals(3, store.count());
        assertEquals("v8", store.get("http://x/1").getFirst().vary().get("accept-language"));
    }

    /** A limit that was made smaller holds from the start, and the oldest go. */
    @Test
    void aSmallerLimitHoldsFromTheStart(@TempDir Path dir) throws IOException {
        long weight = response("http://x/1", null, "y".repeat(1000), 0).weight();
        DiskCacheStore store = new DiskCacheStore(dir, 100 * weight);
        for (int i = 0; i < 8; i++) {
            store.put(response("http://x/" + i, null, "y".repeat(1000), i));
            try (var files = Files.list(dir)) {
                // (The order is that of the files' times.)
                for (Path p : files.toList()) {
                    if (Files.getLastModifiedTime(p).toMillis() > 1_000_000) {
                        Files.setLastModifiedTime(p, java.nio.file.attribute.FileTime.fromMillis(1000 * i));
                    }
                }
            }
        }
        DiskCacheStore smaller = new DiskCacheStore(dir, 3 * weight);
        assertEquals(3, smaller.count());
        assertTrue(smaller.size() <= 3 * weight);
        assertEquals(1, smaller.get("http://x/7").size());
        assertEquals(List.of(), smaller.get("http://x/0"));
        try (var files = Files.list(dir)) {
            assertEquals(3, files.count());
        }
    }

    /** The field values that a variant was asked for with take room as well. */
    @Test
    void theValuesOfVaryCount() {
        long small = response("http://x/1", "v", "y", 0).weight();
        assertEquals(small + 9_999, response("http://x/1", "v".repeat(10_000), "y", 0).weight());
    }
}

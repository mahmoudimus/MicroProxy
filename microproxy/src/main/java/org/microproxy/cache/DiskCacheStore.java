package org.microproxy.cache;

import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.lang.System.Logger.Level;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.FileTime;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.Predicate;
import java.util.regex.Pattern;
import org.microproxy.extras.HttpLogger;
import org.microproxy.http.HttpHeaders;
import org.microproxy.impl.HeldBytes;

/**
 * Keeps responses as files in a directory, so the cache survives restarts (and can serve while
 * offline). Each variant is one file named after a hash of its URL and {@code Vary} values,
 * written to a temporary file and moved into place. The index of what is stored lives in memory,
 * rebuilt from the files' headers at startup; the least recently used files go first when the
 * size limit is reached. One store should own its directory.
 */
public final class DiskCacheStore implements CacheStore {

    private static final System.Logger LOG = System.getLogger(DiskCacheStore.class.getName());
    /** The format's version, "MPC2": raised when entries of the version before may not be served any more. */
    private static final int MAGIC = 0x4D504332;
    /** The name of an entry, or of one being written. */
    private static final Pattern OWN_NAME = Pattern.compile("[0-9a-f]{40}\\.entry(\\.[0-9]+\\.tmp)?");
    private static final String SUFFIX = ".entry";

    private final Path dir;
    private final long maxSize;
    private final ReentrantLock lock = new ReentrantLock();
    /** URL to its variants' files, by vary signature. */
    private final Map<String, Map<String, Meta>> index = new HashMap<>();
    /** Every file, least recently used first. */
    private final LinkedHashMap<Path, Meta> lru = new LinkedHashMap<>(16, 0.75f, true);
    private long size;
    private int count;

    // @value-candidate: becomes a value class in the valhalla build profile
    private record Meta(String key, String signature, Path file, long weight, long id, Map<String, String> vary, long responseTime) {}

    /**
     * Opens (creating if needed) a store in {@code dir}, indexing the entries already there. Entries
     * that another version of the format wrote are removed, and never served. Files that are not the
     * cache's are left alone, with a warning.
     *
     * @param maxSize the most {@link CachedResponse#weight()} to hold, in bytes
     *
     * @param dir the directory backing the response cache
     * @throws IOException if the cache directory cannot be created or read
     */
    public DiskCacheStore(Path dir, long maxSize) throws IOException {
        if (maxSize <= 0) throw new IllegalArgumentException("maxSize must be positive");
        this.dir = dir;
        this.maxSize = maxSize;
        Files.createDirectories(dir);
        List<Path> files = new ArrayList<>();
        int older = 0;
        int foreign = 0;
        try (DirectoryStream<Path> stream = Files.newDirectoryStream(dir)) {
            for (Path p : stream) {
                int version = version(p);
                if (version < 0) {
                    foreign++;
                } else if (p.getFileName().toString().endsWith(".tmp")) {
                    Files.deleteIfExists(p);
                } else if (version != (MAGIC & 0xFF)) {
                    Files.deleteIfExists(p);
                    older++;
                } else {
                    files.add(p);
                }
            }
        }
        // Oldest first, so the access order reflects modification times.
        files.sort(Comparator.comparing(DiskCacheStore::modified));
        for (Path p : files) {
            try {
                // (Whoever opens the store: indexing is nobody's exchange, and lack of room no damage.)
                index(read(p, false), p);
            } catch (IOException e) {
                LOG.log(Level.WARNING, "dropping unreadable cache file " + p + ": " + e);
                Files.deleteIfExists(p);
            }
        }
        // (A smaller limit than the last time's holds from now on.)
        for (Map<String, Meta> variants : List.copyOf(index.values())) {
            List<Meta> of = List.copyOf(variants.values()); // (Oldest first: that is the order they were read in.)
            for (Meta m : of.subList(0, Math.max(0, of.size() - MAX_VARIANTS))) discard(m);
        }
        for (Meta m : List.copyOf(lru.values())) {
            if (size <= maxSize) break;
            discard(m);
        }
        if (older > 0) {
            LOG.log(Level.INFO, "removed " + older + " cache entries of another format version from " + dir
                    + ": the cache starts without them");
        }
        if (foreign > 0) {
            LOG.log(Level.WARNING, "the cache directory " + dir + " holds " + foreign
                    + " files that are not the cache's: they are left alone");
        }
    }

    /**
     * The format version of a file of the cache's own, or -1 for any other file, which is none of its
     * business: a file has both a name as {@link #fileName} makes them (or a temporary one of {@link
     * #put}) and the mark that entries begin with. A temporary one that is empty is the cache's by its
     * name: it was left as it was made.
     */
    private static int version(Path file) {
        if (!OWN_NAME.matcher(file.getFileName().toString()).matches()
                || !Files.isRegularFile(file, LinkOption.NOFOLLOW_LINKS)) {
            return -1;
        }
        try (DataInputStream in = new DataInputStream(Files.newInputStream(file))) {
            if (file.getFileName().toString().endsWith(".tmp") && Files.size(file) == 0) return MAGIC & 0xFF;
            int magic = in.readInt();
            int version = magic & 0xFF;
            return magic >>> 8 == MAGIC >>> 8 && version >= '1' && version <= '9' ? version : -1;
        } catch (IOException e) {
            return -1;
        }
    }

    private static FileTime modified(Path p) {
        try {
            return Files.getLastModifiedTime(p);
        } catch (IOException e) {
            return FileTime.fromMillis(0);
        }
    }

    @Override
    public List<CachedResponse> get(String key) {
        List<Meta> metas;
        lock.lock();
        try {
            Map<String, Meta> variants = index.get(key);
            if (variants == null) return List.of();
            metas = new ArrayList<>(variants.values());
            // (Of several, the one used is told by used().)
            if (metas.size() == 1) lru.get(metas.getFirst().file());
        } finally {
            lock.unlock();
        }
        List<CachedResponse> out = new ArrayList<>(metas.size());
        for (Meta m : metas) {
            try {
                CachedResponse r = read(m.file(), true);
                if (r.key().equals(key)) out.add(r);
            } catch (IOException e) {
                // Evicted or replaced meanwhile, damaged, or without room for its body: treat as a miss.
                LOG.log(Level.DEBUG, "cannot read " + m.file() + ": " + e.getMessage());
            }
        }
        out.sort(Comparator.comparingLong(CachedResponse::responseTime).reversed());
        return out;
    }

    /** What is known of a variant without its file. */
    record Kept(Map<String, String> vary, long responseTime) {}

    /** {@code key}'s variants; no file is read. */
    List<Kept> kept(String key) {
        lock.lock();
        try {
            return index.getOrDefault(key, Map.of()).values().stream().map(m -> new Kept(m.vary(), m.responseTime())).toList();
        } finally {
            lock.unlock();
        }
    }

    /** @param response null for none; @param ids the {@linkplain CachedResponse#id ids} of all variants there are, read or not */
    record Found(CachedResponse response, Set<Long> ids) {}

    /** The newest of {@code key}'s variants whose {@code vary} values {@code matches} takes: only its file is read. It is not {@link #used} yet. */
    Found find(String key, Predicate<Map<String, String>> matches) {
        Meta newest = null;
        Set<Long> ids = new HashSet<>();
        lock.lock();
        try {
            for (Meta m : index.getOrDefault(key, Map.of()).values()) {
                ids.add(m.id());
                if ((newest == null || m.responseTime() > newest.responseTime()) && matches.test(m.vary())) newest = m;
            }
            if (newest == null) return new Found(null, ids);
        } finally {
            lock.unlock();
        }
        try {
            CachedResponse r = read(newest.file(), true);
            if (r.key().equals(key) && matches.test(r.vary())) {
                ids.add(r.id()); // (Another took its place meanwhile, perhaps: it is known now.)
                return new Found(r, ids);
            }
        } catch (IOException e) {
            // As above.
            LOG.log(Level.DEBUG, "cannot read " + newest.file() + ": " + e.getMessage());
        }
        return new Found(null, ids);
    }

    @Override
    public void used(CachedResponse response) {
        lock.lock();
        try {
            Map<String, Meta> variants = index.get(response.key());
            Meta m = variants == null ? null : variants.get(signature(response.vary()));
            if (m != null) lru.get(m.file());
        } finally {
            lock.unlock();
        }
    }

    @Override
    public void put(CachedResponse response) {
        put(response, there -> true);
    }

    @Override
    public boolean put(CachedResponse response, java.util.Set<Long> known) {
        return put(response, there -> there == null || known.contains(there.id()));
    }

    @Override
    public boolean replace(CachedResponse old, CachedResponse updated, java.util.Set<Long> known) {
        if (updated != null && updated.weight() <= maxSize) {
            if (updated.vary().equals(old.vary())) return put(updated, there -> there != null && there.id() == old.id());
            boolean[] dropped = new boolean[1];
            put(updated, there -> (dropped[0] = drop(old)) && (there == null || known.contains(there.id())));
            return dropped[0];
        }
        lock.lock();
        try {
            return drop(old);
        } finally {
            lock.unlock();
        }
    }

    /** Removes {@code old} if it is stored still. Returns whether it was. Holds the lock. */
    private boolean drop(CachedResponse old) {
        String signature = signature(old.vary());
        Map<String, Meta> variants = index.get(old.key());
        Meta there = variants == null ? null : variants.get(signature);
        if (there == null || there.id() != old.id()) return false;
        unindex(old.key(), signature);
        delete(there.file());
        return true;
    }

    /**
     * Stores {@code response} if {@code may} says so, under the lock, of the variant with its {@code vary}
     * values that is there (null for none).
     */
    private boolean put(CachedResponse response, java.util.function.Predicate<Meta> may) {
        if (response.weight() > maxSize) return false;
        Path file = dir.resolve(fileName(response.key(), response.vary()));
        Path tmp = null;
        try {
            // (A new file, whatever is there: its name is one that OWN_NAME knows.)
            tmp = Files.createTempFile(dir, file.getFileName() + ".", ".tmp");
            try (DataOutputStream out = new DataOutputStream(new BufferedOutputStream(Files.newOutputStream(tmp)))) {
                write(response, out);
            }
            lock.lock();
            try {
                Map<String, Meta> variants = index.get(response.key());
                if (!may.test(variants == null ? null : variants.get(signature(response.vary())))) {
                    Files.deleteIfExists(tmp);
                    return false;
                }
                if (Files.exists(file, LinkOption.NOFOLLOW_LINKS) && version(file) < 0) {
                    throw new IOException(file + " is not the cache's, and is left alone");
                }
                try {
                    Files.move(tmp, file, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
                } catch (AtomicMoveNotSupportedException e) {
                    Files.move(tmp, file, StandardCopyOption.REPLACE_EXISTING);
                }
                unindex(response.key(), signature(response.vary()));
                index(response, file);
                evict(response.key(), signature(response.vary()));
            } finally {
                lock.unlock();
            }
            return true;
        } catch (IOException e) {
            LOG.log(Level.WARNING, "cannot store " + HttpLogger.loggedUrl(response.key()) + ": " + e.getMessage());
            try {
                if (tmp != null) Files.deleteIfExists(tmp);
            } catch (IOException ignored) {
                // nothing more to do
            }
            return false;
        }
    }

    @Override
    public void remove(String key) {
        lock.lock();
        try {
            Map<String, Meta> variants = index.remove(key);
            if (variants == null) return;
            for (Meta m : variants.values()) {
                size -= m.weight();
                count--;
                lru.remove(m.file());
                delete(m.file());
            }
        } finally {
            lock.unlock();
        }
    }

    @Override
    public long size() {
        lock.lock();
        try {
            return size;
        } finally {
            lock.unlock();
        }
    }

    @Override
    public int count() {
        lock.lock();
        try {
            return count;
        } finally {
            lock.unlock();
        }
    }

    // ---------------------------------------------------------------------------------------

    private void index(CachedResponse r, Path file) {
        Meta m = new Meta(r.key(), signature(r.vary()), file, r.weight(), r.id(), r.vary(), r.responseTime());
        index.computeIfAbsent(r.key(), k -> new LinkedHashMap<>()).put(m.signature(), m);
        lru.put(file, m);
        size += m.weight();
        count++;
    }

    private void unindex(String key, String signature) {
        Map<String, Meta> variants = index.get(key);
        if (variants == null) return;
        Meta old = variants.remove(signature);
        if (old != null) {
            size -= old.weight();
            count--;
            lru.remove(old.file());
        }
        if (variants.isEmpty()) index.remove(key);
    }

    /**
     * Deletes the least recently used variants of {@code key} beyond {@link #MAX_VARIANTS}, then the
     * least recently used files until the store fits: {@code key}'s own last, and never the one of
     * {@code signature}, just stored.
     */
    private void evict(String key, String signature) {
        int more = index.get(key).size() - MAX_VARIANTS;
        if (size <= maxSize && more <= 0) return;
        List<Meta> own = new ArrayList<>();
        List<Meta> others = new ArrayList<>();
        for (Meta m : lru.values()) {
            if (!m.key().equals(key)) others.add(m);
            else if (!m.signature().equals(signature)) own.add(m);
        }
        List<Meta> victims = new ArrayList<>(more > 0 ? own.subList(0, more) : List.of());
        own.removeAll(victims);
        long excess = size - maxSize;
        for (Meta m : victims) excess -= m.weight();
        others.addAll(own);
        for (Meta m : others) {
            if (excess <= 0) break;
            victims.add(m);
            excess -= m.weight();
        }
        victims.forEach(this::discard);
    }

    private void discard(Meta m) {
        unindex(m.key(), m.signature());
        delete(m.file());
    }

    private static void delete(Path file) {
        try {
            Files.deleteIfExists(file);
        } catch (IOException e) {
            LOG.log(Level.DEBUG, "cannot delete " + file + ": " + e.getMessage());
        }
    }

    static String signature(Map<String, String> vary) {
        StringBuilder sb = new StringBuilder();
        for (Map.Entry<String, String> e : new TreeMap<>(vary).entrySet()) {
            sb.append(e.getKey()).append('\0').append(e.getValue() == null ? "\1" : e.getValue()).append('\0');
        }
        return sb.toString();
    }

    private static String fileName(String key, Map<String, String> vary) {
        try {
            MessageDigest sha = MessageDigest.getInstance("SHA-256");
            sha.update(key.getBytes(StandardCharsets.UTF_8));
            sha.update((byte) 0);
            sha.update(signature(vary).getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(sha.digest(), 0, 20) + SUFFIX;
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    // ---------------------------------------------------------------------------------------
    // File format: magic, then length-prefixed fields; the body last.
    // ---------------------------------------------------------------------------------------

    private static void write(CachedResponse r, DataOutputStream out) throws IOException {
        out.writeInt(MAGIC);
        out.flush(); // (At once: a file that is left half written is known as the cache's by it.)
        out.writeLong(r.id());
        writeString(out, r.key());
        out.writeLong(r.requestTime());
        out.writeLong(r.responseTime());
        out.writeInt(r.status());
        writeString(out, r.reason());
        out.writeInt(r.vary().size());
        for (Map.Entry<String, String> e : r.vary().entrySet()) {
            writeString(out, e.getKey());
            out.writeBoolean(e.getValue() != null);
            if (e.getValue() != null) writeString(out, e.getValue());
        }
        List<Map.Entry<String, String>> headers = r.headersUnsafe().entries();
        out.writeInt(headers.size());
        for (Map.Entry<String, String> e : headers) {
            writeString(out, e.getKey());
            writeString(out, e.getValue());
        }
        out.writeInt(r.bodyLength());
        out.write(r.bodyUnsafe());
    }

    /** @param counted whether the body counts among those held, for the exchange that this thread serves */
    private static CachedResponse read(Path file, boolean counted) throws IOException {
        try (InputStream raw = Files.newInputStream(file);
                DataInputStream in = new DataInputStream(new BufferedInputStream(raw))) {
            if (in.readInt() != MAGIC) throw new IOException("not a cache entry");
            long id = in.readLong();
            String key = readString(in);
            long requestTime = in.readLong();
            long responseTime = in.readLong();
            int status = in.readInt();
            String reason = readString(in);
            int varyCount = in.readInt();
            if (varyCount < 0 || varyCount > 1000) throw new IOException("bad vary count");
            Map<String, String> vary = new HashMap<>();
            for (int i = 0; i < varyCount; i++) {
                String name = readString(in);
                vary.put(name, in.readBoolean() ? readString(in) : null);
            }
            int headerCount = in.readInt();
            if (headerCount < 0 || headerCount > 10_000) throw new IOException("bad header count");
            HttpHeaders headers = new HttpHeaders();
            for (int i = 0; i < headerCount; i++) {
                headers.add(readString(in), readString(in));
            }
            int length = in.readInt();
            if (length < 0) throw new IOException("bad body length");
            if (counted && !HeldBytes.offer(length)) throw new IOException("no room for the body (max_held_body_bytes)");
            byte[] body = in.readNBytes(length);
            if (body.length != length) throw new IOException("truncated body");
            return new CachedResponse(id, key, vary, status, reason, headers, body, requestTime, responseTime);
        } catch (IllegalArgumentException e) {
            throw new IOException("invalid cache entry: " + e.getMessage(), e);
        }
    }

    private static void writeString(DataOutputStream out, String s) throws IOException {
        byte[] b = s.getBytes(StandardCharsets.UTF_8);
        out.writeInt(b.length);
        out.write(b);
    }

    private static String readString(DataInputStream in) throws IOException {
        int n = in.readInt();
        if (n < 0 || n > 1 << 20) throw new IOException("bad string length");
        byte[] b = in.readNBytes(n);
        if (b.length != n) throw new IOException("truncated entry");
        return new String(b, StandardCharsets.UTF_8);
    }
}

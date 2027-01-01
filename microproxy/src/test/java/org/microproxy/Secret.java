package org.microproxy;

import com.sun.management.HotSpotDiagnosticMXBean;
import java.io.IOException;
import java.io.OutputStream;
import java.lang.management.ManagementFactory;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.ThreadLocalRandom;

/** A password that is itself nowhere in memory, but for as long as somebody has {@link #plain}: {@link #inMemory} finds who kept it. */
public final class Secret {

    private final byte[] key = new byte[24];
    private final byte[] hidden = new byte[24];

    public Secret() {
        ThreadLocalRandom random = ThreadLocalRandom.current();
        random.nextBytes(key);
        for (int i = 0; i < key.length; i++) hidden[i] = (byte) (random.nextInt('a', 'z' + 1) ^ key[i]);
    }

    public byte[] plain() {
        byte[] plain = new byte[key.length];
        for (int i = 0; i < key.length; i++) plain[i] = (byte) (hidden[i] ^ key[i]);
        return plain;
    }

    /** Writes a file with the login {@code alice}, whose password this is, and {@code more}. */
    public void writeTo(Path file, String more) throws IOException {
        byte[] plain = plain();
        try (OutputStream out = Files.newOutputStream(file)) {
            out.write("alice:".getBytes(StandardCharsets.UTF_8));
            out.write(plain);
            out.write(("\n" + more).getBytes(StandardCharsets.UTF_8));
        }
        Arrays.fill(plain, (byte) 0);
    }

    /** Which of these a dump of all live objects has, as bytes, in a string or in an array of characters. */
    public static List<Boolean> inMemory(Path folder, Secret... secrets) throws IOException {
        Path dump = folder.resolve("heap-" + System.nanoTime() + ".hprof");
        ManagementFactory.getPlatformMXBean(HotSpotDiagnosticMXBean.class).dumpHeap(dump.toString(), true);
        List<Boolean> found = new ArrayList<>();
        try (FileChannel in = FileChannel.open(dump)) {
            for (Secret s : secrets) {
                byte[] plain = s.plain();
                found.add(has(in, plain));
                Arrays.fill(plain, (byte) 0);
            }
        } finally {
            Files.delete(dump);
        }
        return found;
    }

    private static boolean has(FileChannel in, byte[] text) throws IOException {
        int part = 1 << 28;
        int most = 2 * text.length;
        for (long at = 0; at < in.size(); at += part) {
            // (Mapped: what is read into an array is in the next dump.)
            ByteBuffer all = in.map(FileChannel.MapMode.READ_ONLY, at, Math.min(in.size() - at, part + most));
            for (int i = 0; i < all.limit(); i++) {
                if (all.get(i) == text[0] && (has(all, i, 1, text) || has(all, i, 2, text))) return true;
            }
        }
        return false;
    }

    /** Whether it is at {@code from}, each character {@code step} bytes after the last. */
    private static boolean has(ByteBuffer all, int from, int step, byte[] text) {
        if (from + (text.length - 1) * step >= all.limit()) return false;
        for (int i = 0; i < text.length; i++) if (all.get(from + i * step) != text[i]) return false;
        return true;
    }
}

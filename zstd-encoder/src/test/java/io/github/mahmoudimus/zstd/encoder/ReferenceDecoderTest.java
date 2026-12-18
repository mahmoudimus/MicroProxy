package io.github.mahmoudimus.zstd.encoder;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Random;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * The {@code zstd} command, when it is installed, reads what is written, whole, streamed and flushed anywhere.
 * Without it the test is skipped, unless {@code -Dzstd.reference.required=true} (as CI runs it), where it fails.
 */
class ReferenceDecoderTest {

    private static boolean installed() {
        try {
            return new ProcessBuilder("zstd", "--version").redirectErrorStream(true).start().waitFor() == 0;
        } catch (IOException e) {
            return false;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return false;
        }
    }

    @Test
    void framesOfEveryKind(@TempDir Path dir) throws Exception {
        if (Boolean.getBoolean("zstd.reference.required")) {
            assertTrue(installed(), "zstd is not installed, and -Dzstd.reference.required=true");
        }
        assumeTrue(installed(), "zstd is not installed");
        Random random = new Random(Long.getLong("zstd.seed", 8878));
        // One frame after another, so that the command runs once.
        ByteArrayOutputStream plain = new ByteArrayOutputStream();
        ByteArrayOutputStream frames = new ByteArrayOutputStream();
        for (byte[] data : Inputs.all().values()) {
            ZstdCompressor compressor = ZstdCompressor.withWindowBits(10 + random.nextInt(14));
            plain.writeBytes(data);
            frames.writeBytes(compressor.compress(data));

            plain.writeBytes(data);
            ZstdOutputStream stream = compressor.outputStream(frames);
            int mostAtOnce = 1 + random.nextInt(1 << random.nextInt(8, 18));
            for (int at = 0; at < data.length; ) {
                int n = Math.min(data.length - at, 1 + random.nextInt(mostAtOnce));
                stream.write(data, at, n);
                at += n;
                if (random.nextInt(3) == 0) stream.flush();
            }
            stream.finish();
        }
        Path file = dir.resolve("frames.zst");
        Path out = dir.resolve("plain");
        Files.write(file, frames.toByteArray());
        // (Windows of more than 8 MiB are refused.)
        Process zstd = new ProcessBuilder("zstd", "-d", "-q", "--memory=8MB", "-o", out.toString(), file.toString())
                .redirectErrorStream(true).start();
        String errors = new String(zstd.getInputStream().readAllBytes());
        assertEquals(0, zstd.waitFor(), errors);
        assertArrayEquals(plain.toByteArray(), Files.readAllBytes(out));
    }
}

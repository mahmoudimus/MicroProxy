package io.github.mahmoudimus.zstd.encoder;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.mahmoudimus.zstd.ZstdDecompressor;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.util.HexFormat;
import org.junit.jupiter.api.Test;

/** The frame around the blocks, the streams, and what is kept in memory. */
class FrameTest {

    private static String head(byte[] frame, int bytes) {
        return HexFormat.of().formatHex(frame, 4, 4 + bytes);
    }

    @Test
    void theHeaderSaysHowLongTheDataIs() {
        ZstdCompressor compressor = ZstdCompressor.withWindowBits(17);
        assertEquals("28b52ffd", HexFormat.of().formatHex(compressor.compress(new byte[0]), 0, 4));
        // A segment of its own, with 1, 2 or 4 bytes.
        assertEquals("2000", head(compressor.compress(new byte[0]), 2));
        assertEquals("20ff", head(compressor.compress(new byte[255]), 2));
        assertEquals("600000", head(compressor.compress(new byte[256]), 3));
        assertEquals("60ffff", head(compressor.compress(new byte[65_791]), 3));
        assertEquals("a000010100", head(compressor.compress(new byte[65_792]), 5));
        assertEquals("a000000200", head(compressor.compress(new byte[1 << 17]), 5));
        // Longer than the window, which is named then.
        assertEquals("803801000200", head(compressor.compress(new byte[(1 << 17) + 1]), 6));
        assertEquals("40000103", head(ZstdCompressor.withWindowBits(10).compress(new byte[1025]), 4));
    }

    @Test
    void aStreamNamesOnlyTheWindow() throws Exception {
        for (int bits = ZstdCompressor.MIN_WINDOW_BITS; bits <= ZstdCompressor.MAX_WINDOW_BITS; bits++) {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            ZstdCompressor compressor = ZstdCompressor.withWindowBits(bits);
            assertEquals(bits, compressor.windowBits());
            compressor.outputStream(out).close();
            // No data: one empty block, the last.
            assertEquals("28b52ffd00%02x010000".formatted(bits - 10 << 3), HexFormat.of().formatHex(out.toByteArray()));
        }
    }

    /** A decoder that keeps no more than the window can read it all. */
    @Test
    void nothingIsTakenFromBeyondTheWindow() throws Exception {
        byte[] data = Inputs.mixed(3_000_000, 1);
        for (int bits : new int[] {10, 13, 17, 20}) {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            try (OutputStream stream = ZstdCompressor.withWindowBits(bits).outputStream(out)) {
                stream.write(data);
            }
            ZstdDecompressor strict = ZstdDecompressor.builder().maxWindowSize(1 << bits).build();
            assertArrayEquals(data, strict.decompress(out.toByteArray()));
        }
    }

    @Test
    void windowsOutOfRangeAreRefused() {
        assertThrows(IllegalArgumentException.class, () -> ZstdCompressor.withWindowBits(9));
        assertThrows(IllegalArgumentException.class, () -> ZstdCompressor.withWindowBits(24));
        assertEquals(21, ZstdCompressor.create().windowBits());
    }

    private static final class Recording extends OutputStream {
        final ByteArrayOutputStream out = new ByteArrayOutputStream();
        int flushes;
        int closes;

        @Override
        public void write(int b) {
            out.write(b);
        }

        @Override
        public void write(byte[] b, int off, int len) {
            out.write(b, off, len);
        }

        @Override
        public void flush() {
            flushes++;
        }

        @Override
        public void close() {
            closes++;
        }
    }

    @Test
    void finishLeavesTheOtherStreamOpenAndCloseDoesNot() throws Exception {
        Recording to = new Recording();
        ZstdOutputStream stream = new ZstdOutputStream(to);
        stream.write(Inputs.text(100, 1));
        assertEquals(0, to.out.size(), "kept until there is a block");
        stream.flush();
        assertEquals(1, to.flushes);
        int flushed = to.out.size();
        assertTrue(flushed > 20);
        stream.flush();
        assertEquals(flushed, to.out.size(), "nothing new to flush");
        stream.finish();
        assertEquals(flushed + 3, to.out.size());
        assertEquals(0, to.closes);
        assertThrows(IOException.class, () -> stream.write(1));
        stream.finish();
        stream.flush();
        stream.close();
        stream.close();
        assertEquals(flushed + 3, to.out.size());
        assertEquals(1, to.closes);
        assertThrows(IndexOutOfBoundsException.class, () -> new ZstdOutputStream(to).write(new byte[3], 2, 2));
        assertThrows(IndexOutOfBoundsException.class, () -> new ZstdOutputStream(to).write(new byte[3], 2, -1));
    }

    /** A long write goes on as it is compressed. */
    @Test
    void littleIsKeptOfALongWrite() throws Exception {
        int[] most = new int[1];
        int[] total = new int[1];
        OutputStream to = new OutputStream() {
            @Override
            public void write(int b) {
                throw new AssertionError();
            }

            @Override
            public void write(byte[] b, int off, int len) {
                most[0] = Math.max(most[0], len);
                total[0] += len;
            }
        };
        byte[] random = Inputs.random(3_000_000, 3);
        try (OutputStream stream = new ZstdOutputStream(to)) {
            stream.write(random);
        }
        assertTrue(total[0] > random.length);
        assertTrue(most[0] <= (128 << 10) + 20, most[0] + " at once");
    }

    @Test
    void aFlushAfterCloseTouchesNothing() throws IOException {
        int[] after = new int[1];
        boolean[] closed = new boolean[1];
        OutputStream sink = new OutputStream() {
            @Override
            public void write(int b) {
                if (closed[0]) after[0]++;
            }

            @Override
            public void write(byte[] b, int off, int len) {
                if (closed[0]) after[0]++;
            }

            @Override
            public void flush() {
                if (closed[0]) after[0]++;
            }

            @Override
            public void close() {
                closed[0] = true;
            }
        };
        ZstdOutputStream zstd = new ZstdOutputStream(sink);
        zstd.write(new byte[] {1, 2, 3});
        zstd.close();
        zstd.flush();
        zstd.close();
        assertEquals(0, after[0], "writes and flushes of the closed sink");
    }

    @Test
    void memoryGrowsWithTheDataUpToALimit() {
        Matcher matcher = new Matcher(1 << 18, 1 << 17, -1);
        assertTrue(matcher.memory() < 10_000, "before there is data: " + matcher.memory());
        byte[] piece = Inputs.text(1 << 14, 4);
        long most = 0;
        for (int i = 0; i < 300; i++) {
            matcher.add(piece, 0, piece.length);
            matcher.next();
            most = Math.max(most, matcher.memory());
            if (i == 0) assertTrue(most < 150_000, "16 KiB take " + most);
        }
        // Twice the window, a block, and two tables of 65536 positions.
        assertEquals((2 << 18) + (1 << 17) + 2 * 4 * (1 << 16), most);
        assertEquals(1 << 20, new Matcher(1 << 23, 1 << 17, 1 << 23).memory() - (1 << 23), "the largest tables");
    }
}

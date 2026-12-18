package io.github.mahmoudimus.zstd.encoder;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.mahmoudimus.zstd.ZstdDecompressor;
import io.github.mahmoudimus.zstd.ZstdInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.util.Arrays;
import java.util.Random;
import java.util.zip.Deflater;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/** What is written is read back by {@code zstd-decoder}, which checks every table and length. */
class RoundTripTest {

    private static byte[] decompress(byte[] frame) throws IOException {
        return ZstdDecompressor.create().decompress(frame);
    }

    @ParameterizedTest
    @ValueSource(ints = {10, 14, 18, 21, 23})
    void everyKindOfDataInEveryWindow(int windowBits) throws Exception {
        ZstdCompressor compressor = ZstdCompressor.withWindowBits(windowBits);
        for (var input : Inputs.all().entrySet()) {
            byte[] data = input.getValue();
            byte[] frame = compressor.compress(data);
            assertArrayEquals(data, decompress(frame), input.getKey());
            assertTrue(frame.length <= data.length + 14 + 3 * (data.length >> Math.min(windowBits, 17)),
                    input.getKey() + " takes " + frame.length);
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            try (ZstdOutputStream stream = compressor.outputStream(out)) {
                stream.write(data);
            }
            assertArrayEquals(data, decompress(out.toByteArray()), input.getKey() + " as a stream");
        }
    }

    @Test
    void everyLengthUpToAFewHundred() throws Exception {
        byte[] text = Inputs.text(400, 1);
        byte[] random = Inputs.random(400, 2);
        byte[] few = Inputs.skewed(400, 5, 3, 3);
        for (int length = 0; length <= 400; length++) {
            for (byte[] from : new byte[][] {text, random, few}) {
                byte[] data = Arrays.copyOf(from, length);
                assertArrayEquals(data, decompress(ZstdCompressor.create().compress(data)), "length " + length);
            }
        }
    }

    /** Bytes as they arrive: what was decoded can be taken out while there is no more. */
    private static final class Arriving extends InputStream {
        byte[] data = new byte[0];
        int at;

        void add(byte[] more) {
            data = Inputs.concat(Arrays.copyOfRange(data, at, data.length), more);
            at = 0;
        }

        @Override
        public int read() {
            if (at == data.length) throw new IllegalStateException("more is needed than was flushed");
            return data[at++] & 0xff;
        }

        @Override
        public int read(byte[] b, int off, int len) {
            if (len == 0) return 0;
            if (at == data.length) throw new IllegalStateException("more is needed than was flushed");
            int n = Math.min(len, data.length - at);
            System.arraycopy(data, at, b, off, n);
            at += n;
            return n;
        }
    }

    /** Writes {@code data} in pieces, some flushed; after each flush all written so far has to be there. */
    private static int flushed(byte[] data, int windowBits, int maxPiece, int flushOneIn, long seed) throws Exception {
        Random random = new Random(seed);
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        Arriving arriving = new Arriving();
        int size = 0;
        try (ZstdOutputStream stream = ZstdCompressor.withWindowBits(windowBits).outputStream(out);
                ZstdInputStream in = ZstdDecompressor.create().inputStream(arriving)) {
            int written = 0;
            int read = 0;
            while (written < data.length) {
                int n = Math.min(data.length - written, 1 + random.nextInt(maxPiece));
                if (n == 1) stream.write(data[written]);
                else stream.write(data, written, n);
                written += n;
                if (random.nextInt(flushOneIn) != 0) continue;
                stream.flush();
                stream.flush();
                size += out.size();
                arriving.add(out.toByteArray());
                out.reset();
                byte[] got = in.readNBytes(written - read);
                assertArrayEquals(Arrays.copyOfRange(data, read, written), got, "from " + read);
                read = written;
            }
            stream.finish();
            size += out.size();
            arriving.add(out.toByteArray());
            assertArrayEquals(Arrays.copyOfRange(data, read, data.length), in.readNBytes(data.length - read));
        }
        return size;
    }

    @Test
    void whatWasFlushedCanBeDecoded() throws Exception {
        byte[] text = Inputs.text(400_000, 7);
        byte[] mixed = Inputs.mixed(2_000_000, 8);
        for (int windowBits : new int[] {10, 12, 16, 18, 21}) {
            flushed(Arrays.copyOf(text, 3_000), windowBits, 1, 1, 1);
            flushed(Arrays.copyOf(mixed, 30_000), windowBits, 40, 1, 2);
            flushed(text, windowBits, 5_000, 1, 3);
            flushed(text, windowBits, 5_000, 4, 4);
            flushed(mixed, windowBits, 20_000, 2, 5);
            flushed(mixed, windowBits, 400_000, 1, 6);
            flushed(new byte[300_000], windowBits, 20_000, 2, 7);
        }
        flushed(new byte[0], 18, 1, 1, 8);
    }

    /** Blocks stored as they are leave no tables for the next, though there were some for them. */
    @Test
    void smallBlocksOfEveryKind() throws Exception {
        for (int symbols : new int[] {2, 5, 12, 40, 90}) {
            for (int most : new int[] {12, 30, 70, 200}) {
                flushed(Inputs.skewed(60_000, symbols, 2, most), 16, most, 1, symbols);
                flushed(Inputs.mixed(60_000, symbols + most), 16, most, 1, symbols);
            }
        }
        // The first blocks, before there are tables.
        for (int seed = 0; seed < 4_000; seed++) {
            flushed(Inputs.skewed(150, 3 + seed % 30, 1 + seed % 3, seed), 16, 60, 1, seed);
        }
        Matcher matcher = new Matcher(1 << 10, 1 << 10, -1);
        matcher.offsetHistory(new int[] {7, 11, 13});
        assertArrayEquals(new int[] {7, 11, 13}, matcher.offsetHistory());
    }

    /** Two offsets that take turns, 4 bytes each time: the count of the sequences takes 3 bytes. */
    @Test
    void asManySequencesAsABlockHolds() throws Exception {
        int before = 140_000;
        byte[] data = Arrays.copyOf(Inputs.random(before, 1), before + (128 << 10));
        int last = 139_000;
        int next = 136_000;
        for (int at = before, copied = -200; at < data.length; at++, copied++) {
            if (copied >= 4 && data[at - last] != data[at - next]) {
                int swap = last;
                last = next;
                next = swap;
                copied = at < before + 300 ? -200 : 0; // long enough to be found at first
            }
            data[at] = data[at - last];
        }
        Matcher matcher = new Matcher(1 << 18, 128 << 10, -1);
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        try (ZstdOutputStream stream = ZstdCompressor.withWindowBits(18).outputStream(out)) {
            for (int at = 0; at < before; at += 2_000) {
                stream.write(data, at, 2_000);
                stream.flush();
                matcher.add(data, at, 2_000);
                matcher.search();
                matcher.next();
            }
            stream.write(data, before, 128 << 10);
        }
        matcher.add(data, before, 128 << 10);
        matcher.search();
        assertTrue(matcher.count >= 0x7f00, "only " + matcher.count);
        assertArrayEquals(data, decompress(out.toByteArray()));
    }

    /** What these took when this was written. More means that something no longer does its part; less is fine. */
    @Test
    void nothingTakesMoreThanItDid() throws Exception {
        byte[] text = Inputs.text(1_000_000, 10);
        byte[] far = Inputs.random(60_000, 11);
        byte[] repeated = new byte[600_000];
        for (int i = 0; i < repeated.length; i++) repeated[i] = far[i % far.length];
        byte[] window = Inputs.random(1 << 16, 12);
        long[] sizes = {
            ZstdCompressor.create().compress(text).length,
            ZstdCompressor.withWindowBits(14).compress(text).length,
            ZstdCompressor.create().compress(Arrays.copyOf(text, 600)).length,
            ZstdCompressor.create().compress(Arrays.copyOf(text, 128 << 10)).length,
            ZstdCompressor.withWindowBits(16).compress(repeated).length,
            ZstdCompressor.withWindowBits(16).compress(Inputs.concat(window, window)).length,
            ZstdCompressor.create().compress(Inputs.mixed(1_000_000, 13)).length,
            flushed(Arrays.copyOf(text, 100_000), 18, 600, 1, 14),
            flushed(Arrays.copyOf(text, 100_000), 18, 60, 1, 15),
            flushed(Inputs.mixed(400_000, 16), 18, 3_000, 1, 17),
            flushed(repeated, 16, 100_000, 1, 18),
            flushed(Inputs.skewed(50_000, 30, 3, 19), 18, 1_000, 1, 20)};
        long[] before = {204_066, 203_420, 225, 26_783, 60_125, 65_562, 312_162, 28_685, 58_170, 129_905, 60_207, 28_211};
        for (int i = 0; i < sizes.length; i++) {
            assertTrue(sizes[i] <= before[i], "now " + Arrays.toString(sizes));
        }
    }

    /** Blocks use the tables and offsets of those before, so small ones cost little. */
    @Test
    void flushingCostsLittle() throws Exception {
        byte[] text = Inputs.text(400_000, 7);
        int whole = ZstdCompressor.create().compress(text).length;
        int pieces = flushed(text, 21, 4_000, 1, 9);
        assertTrue(pieces < whole * 1.12, pieces + " and not " + whole);
    }

    private static int deflated(byte[] data, int level) {
        Deflater deflater = new Deflater(level);
        deflater.setInput(data);
        deflater.finish();
        byte[] out = new byte[data.length + 100];
        int n = deflater.deflate(out);
        deflater.end();
        return n;
    }

    @Test
    void itCompressesAsWellAsItShould() {
        byte[] text = Inputs.text(1_000_000, 10);
        assertTrue(ZstdCompressor.create().compress(text).length < deflated(text, 1) * 0.92);
        // What repeats further back than deflate sees.
        byte[] far = Inputs.random(1_000_000, 11);
        byte[] twice = Inputs.concat(far, far);
        assertTrue(ZstdCompressor.create().compress(twice).length < 1_001_000);
        assertTrue(ZstdCompressor.withWindowBits(18).compress(twice).length > 2_000_000, "out of the window");
        // Only the literals' code helps.
        byte[] skewed = Inputs.skewed(100_000, 64, 4, 12);
        assertTrue(ZstdCompressor.create().compress(skewed).length < deflated(skewed, 6) * 1.01);
        assertEquals(10, ZstdCompressor.create().compress(new byte[100]).length, "one byte repeated");
    }
}

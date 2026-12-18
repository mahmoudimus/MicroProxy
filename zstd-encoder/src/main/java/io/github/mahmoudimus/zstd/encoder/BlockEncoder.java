package io.github.mahmoudimus.zstd.encoder;

import java.util.Arrays;

/** Writes blocks (RFC 8878 section 3.1.1.2), each in the way that takes the fewest bytes. */
final class BlockEncoder {

    static final int MAX_BLOCK = 128 << 10;

    private static final int RAW = 0;
    private static final int RLE = 1;
    private static final int COMPRESSED = 2;

    /** Literals that compress to almost as much are left as they are, which is faster to read. */
    private static final int MIN_GAIN_SHIFT = 6;

    private final Matcher matcher;
    private byte[] work = new byte[0];
    private final int[] histogram = new int[256];

    /** The literals' code as of the last block that had one, to be used again. */
    private HuffmanEncoder huffman;
    private HuffmanEncoder newHuffman;
    private final Codes literalLengths = new Codes(36, 9, Codes.LITERAL_LENGTHS);
    private final Codes offsets = new Codes(32, 8, Codes.OFFSETS);
    private final Codes matchLengths = new Codes(53, 9, Codes.MATCH_LENGTHS);

    BlockEncoder(Matcher matcher) {
        this.matcher = matcher;
    }

    /** Writes the matcher's pending block to {@code out}. */
    void write(Output out, boolean last) {
        int size = matcher.pending();
        if (size > 2 && matcher.uniform()) {
            header(out, last, RLE, size);
            matcher.copy(out.reserve(1), out.size, 1);
            out.size++;
        } else {
            int[] history = matcher.offsetHistory();
            int compressed = size > 8 ? compress() : size;
            if (compressed < size) {
                huffman = newHuffman;
                literalLengths.keep();
                offsets.keep();
                matchLengths.keep();
                header(out, last, COMPRESSED, compressed);
                out.write(work, compressed);
            } else {
                matcher.offsetHistory(history);
                header(out, last, RAW, size);
                matcher.copy(out.reserve(size), out.size, size);
                out.size += size;
            }
        }
        matcher.next();
    }

    private static void header(Output out, boolean last, int type, int size) {
        out.writeLittleEndian(size << 3 | type << 1 | (last ? 1 : 0), 3);
    }

    /** Writes the block's sections to {@link #work}; returns their size. */
    private int compress() {
        matcher.search();
        int most = matcher.literalCount * 3 / 2 + matcher.count * 12 + 1024;
        if (work.length < most) work = new byte[most];
        return sequences(literals());
    }

    // ---- literals (section 3.1.1.3.1) ----------------------------------------------------------------

    private int literals() {
        byte[] data = matcher.literals;
        int size = matcher.literalCount;
        newHuffman = huffman;
        Arrays.fill(histogram, 0);
        for (int i = 0; i < size; i++) histogram[data[i] & 0xff]++;
        int most = 0;
        for (int n : histogram) most = Math.max(most, n);
        if (most == size && size > 1) {
            int at = plainHeader(RLE, size);
            work[at] = data[0];
            return at + 1;
        }
        // (With every byte as often as the others there is nothing to gain.)
        if (size >= 16 && (size < 256 || most > (size >>> 7) + 4)) {
            int at = huffman(data, size);
            if (at > 0) return at;
        }
        int at = plainHeader(RAW, size);
        System.arraycopy(data, 0, work, at, size);
        return at + size;
    }

    private int plainHeader(int type, int size) {
        if (size < 32) {
            work[0] = (byte) (size << 3 | type);
            return 1;
        }
        if (size < 4096) {
            littleEndian(work, 0, size << 4 | 1 << 2 | type, 2);
            return 2;
        }
        littleEndian(work, 0, size << 4 | 3 << 2 | type, 3);
        return 3;
    }

    /** Writes the literals with a Huffman code; returns the position after them, or -1 if that saves too little. */
    private int huffman(byte[] data, int size) {
        boolean one = size < 1024;
        int sizeBits = one ? 10 : size < 1 << 14 ? 14 : 18;
        int start = one ? 3 : sizeBits == 14 ? 4 : 5;

        HuffmanEncoder code = new HuffmanEncoder(histogram);
        int at = code.describe(work, start);
        long again = huffman == null ? -1 : huffman.cost(histogram);
        boolean reuse = again >= 0 && (at < 0 || again <= code.cost(histogram) + 8L * (at - start));
        if (reuse) {
            code = huffman;
            at = start;
        } else if (at < 0) {
            return -1;
        }
        if (one) {
            at = code.encode(data, 0, size, work, at);
        } else {
            int quarter = (size + 3) / 4;
            int table = at;
            at += 6;
            for (int i = 0; i < 4; i++) {
                int stream = at;
                at = code.encode(data, i * quarter, Math.min(size, (i + 1) * quarter), work, at);
                if (i < 3) littleEndian(work, table + 2 * i, at - stream, 2);
            }
        }
        if (at >= size - (size >>> MIN_GAIN_SHIFT)) return -1;
        newHuffman = code;
        int format = one ? 0 : sizeBits == 14 ? 2 : 3;
        long header = (reuse ? 3 : 2) | format << 2 | (long) size << 4 | (long) (at - start) << 4 + sizeBits;
        littleEndian(work, 0, header, start);
        return at;
    }

    static void littleEndian(byte[] out, int at, long value, int bytes) {
        for (int i = 0; i < bytes; i++) out[at + i] = (byte) (value >>> 8 * i);
    }

    // ---- sequences (section 3.1.1.3.2) ---------------------------------------------------------------

    private int sequences(int at) {
        int n = matcher.count;
        if (n < 128) {
            work[at++] = (byte) n;
        } else if (n < 0x7f00) {
            work[at++] = (byte) (n >>> 8 | 0x80);
            work[at++] = (byte) n;
        } else {
            work[at++] = (byte) 0xff;
            littleEndian(work, at, n - 0x7f00, 2);
            at += 2;
        }
        literalLengths.clear();
        offsets.clear();
        matchLengths.clear();
        if (n == 0) return at;

        byte[] ll = literalLengths.of(n);
        byte[] of = offsets.of(n);
        byte[] ml = matchLengths.of(n);
        for (int i = 0; i < n; i++) {
            literalLengths.histogram[ll[i] = (byte) Codes.literalLength(matcher.literalLengths[i])]++;
            offsets.histogram[of[i] = (byte) FseEncoder.highBit(matcher.offsets[i])]++;
            matchLengths.histogram[ml[i] = (byte) Codes.matchLength(matcher.matchLengths[i])]++;
        }
        int modes = at++;
        at = literalLengths.choose(work, at, n);
        at = offsets.choose(work, at, n);
        at = matchLengths.choose(work, at, n);
        work[modes] = (byte) (literalLengths.mode << 6 | offsets.mode << 4 | matchLengths.mode << 2);

        FseEncoder llTable = literalLengths.table;
        FseEncoder ofTable = offsets.table;
        FseEncoder mlTable = matchLengths.table;
        BitWriter w = new BitWriter(work, at);
        // The last is written first, and each part after those that are read before it.
        int llState = llTable.start(ll[n - 1]);
        int ofState = ofTable.start(of[n - 1]);
        int mlState = mlTable.start(ml[n - 1]);
        for (int i = n - 1; ; i--) {
            w.add(matcher.literalLengths[i] - Codes.LITERAL_LENGTH_BASE[ll[i]], Codes.LITERAL_LENGTH_BITS[ll[i]]);
            w.add(matcher.matchLengths[i] - Codes.MATCH_LENGTH_BASE[ml[i]], Codes.MATCH_LENGTH_BITS[ml[i]]);
            w.flush();
            w.add(matcher.offsets[i], of[i]);
            w.flush();
            if (i == 0) break;
            ofState = ofTable.encode(w, ofState, of[i - 1]);
            mlState = mlTable.encode(w, mlState, ml[i - 1]);
            llState = llTable.encode(w, llState, ll[i - 1]);
            w.flush();
        }
        mlTable.finish(w, mlState);
        ofTable.finish(w, ofState);
        llTable.finish(w, llState);
        w.flush();
        return w.endBackward();
    }
}

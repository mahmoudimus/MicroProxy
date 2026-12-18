package io.github.mahmoudimus.zstd.encoder;

import java.util.Arrays;

/** One of the three kinds of codes that sequences are made of, and the tables it is written with. */
final class Codes {

    // ---- what the codes stand for (RFC 8878 section 3.1.1.3.2.1.1) -----------------------------------

    static final byte[] LITERAL_LENGTH_BITS = {
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 3, 3, 4, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};
    static final int[] LITERAL_LENGTH_BASE = bases(0, LITERAL_LENGTH_BITS);
    static final byte[] MATCH_LENGTH_BITS = {
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        1, 1, 1, 1, 2, 2, 3, 3, 4, 4, 5, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};
    static final int[] MATCH_LENGTH_BASE = bases(3, MATCH_LENGTH_BITS);

    private static final byte[] SHORT_LITERAL_LENGTHS = codes(64, LITERAL_LENGTH_BASE);
    private static final byte[] SHORT_MATCH_LENGTHS = codes(131, MATCH_LENGTH_BASE);

    // ---- the predefined tables (section 3.1.1.3.2.2) -------------------------------------------------

    static final FseEncoder LITERAL_LENGTHS = new FseEncoder(new short[] {
        4, 3, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 1, 1, 1, 2, 2, 2, 2, 2, 2, 2, 2, 2, 3, 2, 1, 1, 1, 1, 1, -1, -1, -1, -1}, 6);
    static final FseEncoder OFFSETS = new FseEncoder(new short[] {
        1, 1, 1, 1, 1, 1, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, -1, -1, -1, -1, -1}, 5);
    static final FseEncoder MATCH_LENGTHS = new FseEncoder(new short[] {
        1, 4, 3, 2, 2, 2, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
        1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, -1, -1, -1, -1, -1, -1, -1}, 6);

    private static final int PREDEFINED = 0;
    private static final int RLE = 1;
    private static final int FSE = 2;
    private static final int REPEAT = 3;

    final int[] histogram;
    private final int maxAccuracyLog;
    private final FseEncoder predefined;
    private byte[] codes = new byte[0];
    /** The table the last block with sequences was written with, if it may be used again. */
    private FseEncoder previous;

    int mode;
    /** The table for this block; null if it has no sequences. */
    FseEncoder table;

    Codes(int symbols, int maxAccuracyLog, FseEncoder predefined) {
        this.histogram = new int[symbols];
        this.maxAccuracyLog = maxAccuracyLog;
        this.predefined = predefined;
    }

    private static int[] bases(int first, byte[] bits) {
        int[] bases = new int[bits.length];
        for (int i = 0, next = first; i < bits.length; i++) {
            bases[i] = next;
            next += 1 << bits[i];
        }
        return bases;
    }

    private static byte[] codes(int values, int[] bases) {
        byte[] codes = new byte[values];
        for (int value = bases[0], code = 0; value < values; value++) {
            if (value == bases[code + 1]) code++;
            codes[value] = (byte) code;
        }
        return codes;
    }

    static int literalLength(int length) {
        return length < 64 ? SHORT_LITERAL_LENGTHS[length] : FseEncoder.highBit(length) + 19;
    }

    static int matchLength(int length) {
        return length < 131 ? SHORT_MATCH_LENGTHS[length] : FseEncoder.highBit(length - 3) + 36;
    }

    void clear() {
        Arrays.fill(histogram, 0);
        table = null;
    }

    /** Space for the codes of {@code n} sequences. */
    byte[] of(int n) {
        if (codes.length < n) codes = new byte[n];
        return codes;
    }

    /** Chooses the table that takes the fewest bits for {@code n} codes, and describes it at {@code at}. */
    int choose(byte[] out, int at, int n) {
        int symbols = histogram.length;
        while (histogram[symbols - 1] == 0) symbols--;
        if (histogram[symbols - 1] == n && n > 2) {
            mode = RLE;
            table = FseEncoder.rle(symbols - 1);
            out[at] = (byte) (symbols - 1);
            return at + 1;
        }
        mode = PREDEFINED;
        table = predefined;
        long least = predefined.cost(histogram, symbols);
        long again = previous == null ? -1 : previous.cost(histogram, symbols);
        if (again >= 0 && again < least) {
            mode = REPEAT;
            table = previous;
            least = again;
        }
        if (histogram[symbols - 1] == n) return at;
        FseEncoder own = FseEncoder.of(histogram, symbols, n, maxAccuracyLog);
        int end = own.describe(out, at);
        if (own.cost(histogram, symbols) + (end - at) * (8L << 8) >= least) return at;
        mode = FSE;
        table = own;
        return end;
    }

    /** The block was written: its table can be used again. */
    void keep() {
        if (table != null) previous = mode == RLE ? null : table;
    }
}

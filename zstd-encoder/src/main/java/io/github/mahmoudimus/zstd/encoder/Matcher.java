package io.github.mahmoudimus.zstd.encoder;

import java.lang.invoke.MethodHandles;
import java.lang.invoke.VarHandle;
import java.nio.ByteOrder;
import java.util.Arrays;

/**
 * The data of a frame as far back as its window reaches, and what in it repeats. Each block becomes
 * sequences of literals and a match, found with two hash tables, one of 8 bytes and one of 5, as in the
 * reference encoder's "dfast" strategy: the first match found is taken.
 *
 * <p>Both the data kept and the tables start small and grow with the frame.
 */
final class Matcher {

    private static final VarHandle INT = MethodHandles.byteArrayViewVarHandle(int[].class, ByteOrder.LITTLE_ENDIAN);

    private static final int MIN_TABLE_LOG = 10;
    private static final int MAX_TABLE_LOG = 17;

    private final int window;
    private final int maxTableLog;
    /** Twice the window and a block, so that what is kept is moved once for each window of data. */
    private final int most;

    /** What was added and is still in reach. */
    private byte[] data;
    /** Where in {@link #data} the block starts that is not compressed yet, and where the data ends. */
    private int start;
    private int end;

    /** Positions in {@link #data}; 0 also where there is none, which is found out by comparing. */
    private int[] longs;
    private int[] shorts;
    private int tableLog;

    /**
     * The last three offsets, which take the fewest bits to name again (RFC 8878 section 3.1.1.5). They
     * never reach to before {@link #data}: what they reached before is in it or out of the window.
     */
    private int rep1 = 1;
    private int rep2 = 4;
    private int rep3 = 8;

    // The block's sequences.
    byte[] literals = new byte[0];
    int literalCount;
    int[] literalLengths = new int[0];
    int[] matchLengths = new int[0];
    /** 1 to 3 for one of the last offsets, else the offset and 3. */
    int[] offsets = new int[0];
    int count;

    /** Memory for {@code size} bytes is taken at once, as that many are expected; the rest as it is needed. */
    Matcher(int window, int maxBlock, long size) {
        this.window = window;
        this.maxTableLog = Math.clamp(FseEncoder.highBit(window) - 2, MIN_TABLE_LOG, MAX_TABLE_LOG);
        this.most = 2 * window + maxBlock;
        data = new byte[Math.clamp(size, 256, most)];
        newTables();
    }

    private void newTables() {
        tableLog = Math.clamp(FseEncoder.highBit(data.length), MIN_TABLE_LOG, maxTableLog);
        longs = new int[1 << tableLog];
        shorts = new int[1 << tableLog];
    }

    /** {@return the bytes taken by the data kept and the tables} */
    long memory() {
        return data.length + 4L * (longs.length + shorts.length);
    }

    /** The bytes added since the last block. */
    int pending() {
        return end - start;
    }

    void add(byte[] from, int offset, int length) {
        if (length > data.length - end) makeRoom(length);
        System.arraycopy(from, offset, data, end, length);
        end += length;
    }

    private void makeRoom(int length) {
        if (length <= most - end) {
            data = Arrays.copyOf(data, Math.min(Math.max(2 * data.length, end + length), most));
            growTables();
            return;
        }
        int gone = start - window;
        System.arraycopy(data, gone, data, 0, end - gone);
        start -= gone;
        end -= gone;
        for (int[] table : new int[][] {longs, shorts}) {
            for (int i = 0; i < table.length; i++) table[i] = Math.max(table[i] - gone, 0);
        }
    }

    private void growTables() {
        int[] oldLongs = longs;
        int[] oldShorts = shorts;
        int old = tableLog;
        if (Math.min(FseEncoder.highBit(data.length), maxTableLog) <= old) return;
        newTables();
        for (int at : oldLongs) if (at > 0) longs[hashLong(longAt(at))] = at;
        for (int at : oldShorts) if (at > 0) shorts[hashShort(longAt(at))] = at;
    }

    private long longAt(int at) {
        return (long) BitWriter.LONG.get(data, at);
    }

    private int intAt(int at) {
        return (int) INT.get(data, at);
    }

    private int hashLong(long v) {
        return (int) (v * 0xCF1BBCDCB7A56463L >>> 64 - tableLog);
    }

    /** Of the first 5 bytes. */
    private int hashShort(long v) {
        return (int) ((v << 24) * 889523592379L >>> 64 - tableLog);
    }

    /** How many bytes are the same at {@code a} and, further on, at {@code b}, before {@code limit}. */
    private int same(int a, int b, int limit) {
        int from = b;
        while (b <= limit - 8) {
            long differ = longAt(a) ^ longAt(b);
            if (differ != 0) return b - from + (Long.numberOfTrailingZeros(differ) >>> 3);
            a += 8;
            b += 8;
        }
        while (b < limit && data[a] == data[b]) {
            a++;
            b++;
        }
        return b - from;
    }

    /** Whether the pending block is one byte repeated. */
    boolean uniform() {
        return same(start, start + 1, end) == end - start - 1;
    }

    /** The pending block as it is, at {@code to} in {@code out}. */
    void copy(byte[] out, int to, int length) {
        System.arraycopy(data, start, out, to, length);
    }

    /** The pending block was written; it is history now. */
    void next() {
        start = end;
    }

    /** The last offsets, to go back to if the block is written without its sequences. */
    int[] offsetHistory() {
        return new int[] {rep1, rep2, rep3};
    }

    void offsetHistory(int[] saved) {
        rep1 = saved[0];
        rep2 = saved[1];
        rep3 = saved[2];
    }

    /** Finds the pending block's sequences. */
    void search() {
        int size = pending();
        if (literals.length < size) {
            int room = Math.max(size, Math.min(2 * literals.length, BlockEncoder.MAX_BLOCK));
            literals = new byte[room];
            literalLengths = new int[room / 4 + 1];
            matchLengths = new int[room / 4 + 1];
            offsets = new int[room / 4 + 1];
        }
        literalCount = 0;
        count = 0;
        int anchor = start;
        int at = start;
        // Where 8 bytes can be read, and 8 at the next byte.
        int limit = end - 9;
        while (at <= limit) {
            long v = longAt(at);
            int h8 = hashLong(v);
            int h5 = hashShort(v);
            int from8 = longs[h8];
            int from5 = shorts[h5];
            longs[h8] = at;
            shorts[h5] = at;

            int from;
            int length;
            if (intAt(at + 1 - rep1) == (int) (v >>> 8)) {
                at++;
                from = at - rep1;
                length = 4 + same(from + 4, at + 4, end);
            } else if (reaches(from8, at) && longAt(from8) == v) {
                from = from8;
                length = 8 + same(from + 8, at + 8, end);
            } else if (reaches(from5, at) && intAt(from5) == (int) v) {
                from = from5;
                length = 4 + same(from + 4, at + 4, end);
                // A longer one may start at the next byte.
                long v1 = longAt(at + 1);
                int h1 = hashLong(v1);
                int from1 = longs[h1];
                longs[h1] = at + 1;
                if (reaches(from1, at + 1) && longAt(from1) == v1) {
                    int length1 = 8 + same(from1 + 8, at + 9, end);
                    if (length1 > length) {
                        at++;
                        from = from1;
                        length = length1;
                    }
                }
            } else {
                // Faster through what does not repeat.
                at += (at - anchor >> 8) + 1;
                continue;
            }
            while (at > anchor && from > 0 && data[at - 1] == data[from - 1]) {
                at--;
                from--;
                length++;
            }
            add(anchor, at - anchor, at - from, length);
            int matched = at;
            at += length;
            anchor = at;
            if (at > limit) break;

            remember(matched + 2);
            remember(at - 2);
            // Often the offset before the last comes back at once.
            while (at <= limit && intAt(at) == intAt(at - rep2)) {
                length = 4 + same(at + 4 - rep2, at + 4, end);
                remember(at);
                add(at, 0, rep2, length);
                at += length;
                anchor = at;
            }
        }
        System.arraycopy(data, anchor, literals, literalCount, end - anchor);
        literalCount += end - anchor;
    }

    private boolean reaches(int from, int at) {
        return from < at && at - from <= window;
    }

    private void remember(int at) {
        long v = longAt(at);
        longs[hashLong(v)] = at;
        shorts[hashShort(v)] = at;
    }

    private void add(int anchor, int literal, int offset, int length) {
        System.arraycopy(data, anchor, literals, literalCount, literal);
        literalCount += literal;
        literalLengths[count] = literal;
        matchLengths[count] = length;
        offsets[count++] = name(offset, literal == 0);
    }

    /** What stands for {@code offset}; it is the last one from now on. (Without literals the last is not repeated.) */
    private int name(int offset, boolean noLiterals) {
        int name;
        if (offset == rep1 && !noLiterals) return 1;
        if (offset == rep2) {
            name = noLiterals ? 1 : 2;
            rep2 = rep1;
            rep1 = offset;
            return name;
        }
        if (offset == rep3) {
            name = noLiterals ? 2 : 3;
        } else if (noLiterals && offset == rep1 - 1) {
            name = 3;
        } else {
            name = offset + 3;
        }
        rep3 = rep2;
        rep2 = rep1;
        rep1 = offset;
        return name;
    }
}

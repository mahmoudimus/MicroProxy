package io.github.mahmoudimus.zstd.encoder;

/**
 * A finite state entropy coding table (RFC 8878 section 4.1) as the one who writes uses it: for each
 * symbol, how many bits of the state to write and which state follows.
 */
final class FseEncoder {

    /** 8 bits of fraction in {@link #cost}. */
    private static final double BIT = 256 / Math.log(2);

    final int accuracyLog;
    /** Normalized counts, where -1 is "less than 1". */
    private final short[] counts;
    private final short[] states;
    private final int[] deltaBits;
    private final int[] deltaState;

    /** A table in which {@code counts} (as many as there are symbols) add up to {@code 1 << accuracyLog}. */
    FseEncoder(short[] counts, int accuracyLog) {
        this.accuracyLog = accuracyLog;
        this.counts = counts;
        int size = 1 << accuracyLog;
        int symbols = counts.length;
        states = new short[size];
        deltaBits = new int[symbols];
        deltaState = new int[symbols];

        // The decoder's table: which symbol each state stands for.
        byte[] symbol = new byte[size];
        int[] next = new int[symbols];
        int high = size - 1;
        for (int s = 0, total = 0; s < symbols; s++) {
            next[s] = total;
            if (counts[s] == -1) symbol[high--] = (byte) s;
            total += Math.abs(counts[s]);
        }
        int step = (size >>> 1) + (size >>> 3) + 3;
        for (int s = 0, position = 0; s < symbols; s++) {
            for (int i = 0; i < counts[s]; i++) {
                symbol[position] = (byte) s;
                do {
                    position = position + step & size - 1;
                } while (position > high);
            }
        }
        for (int state = 0; state < size; state++) states[next[symbol[state]]++] = (short) (size + state);
        for (int s = 0, total = 0; s < symbols; s++) {
            int count = Math.abs(counts[s]);
            if (count == 0) continue;
            int most = count == 1 ? accuracyLog : accuracyLog - highBit(count - 1);
            deltaBits[s] = (most << 16) - (count << most);
            deltaState[s] = total - count;
            total += count;
        }
    }

    /** A table for one symbol, which takes no bits ("RLE"). */
    static FseEncoder rle(int symbol) {
        short[] counts = new short[symbol + 1];
        counts[symbol] = 1;
        return new FseEncoder(counts, 0);
    }

    static int highBit(int value) {
        return 31 - Integer.numberOfLeadingZeros(value);
    }

    /** The state to start with, which is the last one read, so that {@code symbol} takes the fewest bits. */
    int start(int symbol) {
        int bits = deltaBits[symbol] + (1 << 15) >>> 16;
        int value = (bits << 16) - deltaBits[symbol];
        return states[(value >>> bits) + deltaState[symbol]];
    }

    /** Writes what leads from the state for {@code symbol} to {@code state}; returns the former. */
    int encode(BitWriter out, int state, int symbol) {
        int bits = state + deltaBits[symbol] >>> 16;
        out.add(state, bits);
        return states[(state >>> bits) + deltaState[symbol]];
    }

    void finish(BitWriter out, int state) {
        out.add(state, accuracyLog);
    }

    /** About how many bits symbols with these counts take, times 256; -1 if one of them has no code. */
    long cost(int[] histogram, int symbols) {
        double cost = 0;
        for (int s = 0; s < symbols; s++) {
            if (histogram[s] == 0) continue;
            if (s >= counts.length || counts[s] == 0) return -1;
            cost += histogram[s] * ((accuracyLog << 8) - Math.log(Math.abs(counts[s])) * BIT);
        }
        return (long) cost;
    }

    /**
     * Makes a table for symbols with the counts {@code histogram} (two or more of them not 0) that add
     * up to {@code total}.
     */
    static FseEncoder of(int[] histogram, int symbols, int total, int maxAccuracyLog) {
        int log = Math.min(highBit(total - 1) - 2, maxAccuracyLog);
        log = Math.max(log, Math.min(highBit(total), highBit(symbols - 1) + 1) + 1);
        log = Math.clamp(log, 5, maxAccuracyLog);
        int size = 1 << log;
        short[] counts = new short[symbols];
        int left = size;
        for (int s = 0; s < symbols; s++) {
            if (histogram[s] == 0) continue;
            counts[s] = (short) Math.max(1, Math.round((double) histogram[s] * size / total));
            left -= counts[s];
        }
        while (left != 0) {
            // One more or less where it changes the length least.
            int best = -1;
            double least = Double.POSITIVE_INFINITY;
            for (int s = 0; s < symbols; s++) {
                if (counts[s] == 0) continue;
                // (Infinite if 1 became 0.)
                double change = histogram[s] * Math.log((double) counts[s] / (counts[s] + Integer.signum(left)));
                if (change < least) {
                    least = change;
                    best = s;
                }
            }
            counts[best] += (short) Integer.signum(left);
            left -= Integer.signum(left);
        }
        return new FseEncoder(counts, log);
    }

    /** Writes the table's description (RFC 8878 section 4.1.1); returns the position after it. */
    int describe(byte[] out, int position) {
        BitWriter w = new BitWriter(out, position);
        w.add(accuracyLog - 5, 4);
        int remaining = 1 << accuracyLog;
        for (int s = 0; remaining > 0; s++) {
            int count = counts[s];
            // A value up to remaining + 1, in one bit less if it is a small one.
            int value = count + 1;
            int bits = highBit(remaining + 1) + 1;
            int small = (1 << bits) - 1 - (remaining + 1);
            if (value < small) {
                w.add(value, bits - 1);
            } else {
                w.add(value < 1 << bits - 1 ? value : value + small, bits);
            }
            remaining -= Math.abs(count);
            if (count == 0) {
                int zeros = 0;
                while (counts[s + 1 + zeros] == 0) zeros++;
                s += zeros;
                for (; zeros >= 3; zeros -= 3) {
                    w.add(3, 2);
                    w.flush();
                }
                w.add(zeros, 2);
            }
            w.flush();
        }
        return w.end();
    }
}

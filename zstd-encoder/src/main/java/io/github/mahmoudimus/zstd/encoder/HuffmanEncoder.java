package io.github.mahmoudimus.zstd.encoder;

import java.util.Arrays;

/** A Huffman code for literals (RFC 8878 section 4.2), of at most 11 bits. */
final class HuffmanEncoder {

    private static final int MAX_BITS = 11;

    /** Each symbol's length, 0 for one that has no code. */
    private final byte[] lengths = new byte[256];
    private final short[] codes = new short[256];
    private int longest;
    /** The highest symbol with a code. */
    private int last;

    /** The best code for symbols with the counts {@code histogram}, two or more of them not 0. */
    HuffmanEncoder(int[] histogram) {
        // Symbols by their count, in the low 8 bits.
        long[] order = new long[256];
        int n = 0;
        for (int s = 0; s < 256; s++) {
            if (histogram[s] == 0) continue;
            order[n++] = (long) histogram[s] << 8 | s;
            last = s;
        }
        Arrays.sort(order, 0, n);

        // Huffman's algorithm with two queues: the symbols, and the nodes made of two, which come sorted.
        long[] weight = new long[2 * n - 1];
        int[] parent = new int[2 * n - 1];
        for (int i = 0; i < n; i++) weight[i] = order[i] >>> 8;
        int leaf = 0;
        int node = n;
        for (int made = n; made < weight.length; made++) {
            for (int i = 0; i < 2; i++) {
                int least = leaf < n && (node == made || weight[leaf] <= weight[node]) ? leaf++ : node++;
                weight[made] += weight[least];
                parent[least] = made;
            }
        }
        int[] depth = new int[2 * n - 1];
        for (int i = depth.length - 2; i >= 0; i--) depth[i] = depth[parent[i]] + 1;

        // No code may be longer than 11 bits; in units of the shortest share, they must add up to all of them.
        int space = 1 << MAX_BITS;
        for (int i = 0; i < n; i++) {
            depth[i] = Math.min(depth[i], MAX_BITS);
            space -= 1 << MAX_BITS - depth[i];
        }
        // (The rarest come first, with the longest codes.)
        while (space < 0) {
            int i = 0;
            while (depth[i] == MAX_BITS) i++;
            depth[i]++;
            space += 1 << MAX_BITS - depth[i];
        }
        for (int i = n - 1; space > 0; i--) {
            while (depth[i] > 1 && 1 << MAX_BITS - depth[i] <= space) {
                space -= 1 << MAX_BITS - depth[i];
                depth[i]--;
            }
        }

        int[] ofLength = new int[MAX_BITS + 2];
        for (int i = 0; i < n; i++) {
            lengths[(int) order[i] & 0xff] = (byte) depth[i];
            ofLength[depth[i]]++;
            longest = Math.max(longest, depth[i]);
        }
        int[] next = new int[MAX_BITS + 2];
        for (int bits = longest, code = 0; bits > 0; bits--) {
            next[bits] = code;
            code = code + ofLength[bits] >>> 1;
        }
        for (int s = 0; s <= last; s++) {
            if (lengths[s] != 0) codes[s] = (short) next[lengths[s]]++;
        }
    }

    /** How many bits symbols with these counts take; -1 if one of them has no code. */
    long cost(int[] histogram) {
        long bits = 0;
        for (int s = 0; s < 256; s++) {
            if (histogram[s] == 0) continue;
            if (lengths[s] == 0) return -1;
            bits += (long) histogram[s] * lengths[s];
        }
        return bits;
    }

    /** Writes the code's description (section 4.2.1); returns the position after it, or -1 if it has none. */
    int describe(byte[] out, int position) {
        // The last symbol's weight follows from the others.
        byte[] weights = new byte[last];
        int[] histogram = new int[MAX_BITS + 2];
        int most = 0;
        for (int s = 0; s < last; s++) {
            weights[s] = (byte) (lengths[s] == 0 ? 0 : longest + 1 - lengths[s]);
            most = Math.max(most, ++histogram[weights[s]]);
        }
        int direct = last <= 128 ? (last + 1) / 2 : Integer.MAX_VALUE;
        if (last > 2 && most < last && most > 1) {
            int symbols = histogram.length;
            while (histogram[symbols - 1] == 0) symbols--;
            FseEncoder table = FseEncoder.of(histogram, symbols, last, 6);
            BitWriter w = new BitWriter(out, table.describe(out, position + 1));
            // Two states take turns, the first for the even ones.
            int[] state = new int[2];
            for (int i = last - 1; i >= 0; i--) {
                state[i & 1] = i >= last - 2 ? table.start(weights[i]) : table.encode(w, state[i & 1], weights[i]);
                w.flush();
            }
            table.finish(w, state[1]);
            table.finish(w, state[0]);
            int size = w.endBackward() - position - 1;
            if (size < 128 && size < direct) {
                out[position] = (byte) size;
                return position + 1 + size;
            }
        }
        if (last > 128) return -1;
        out[position++] = (byte) (127 + last);
        for (int s = 0; s < last; s += 2) {
            out[position++] = (byte) (weights[s] << 4 | (s + 1 < last ? weights[s + 1] : 0));
        }
        return position;
    }

    /** Writes the codes of {@code data[from..to)}, the last first; returns the position after them. */
    int encode(byte[] data, int from, int to, byte[] out, int position) {
        BitWriter w = new BitWriter(out, position);
        int i = to;
        for (; i - 4 >= from; i -= 4) {
            add(w, data[i - 1]);
            add(w, data[i - 2]);
            add(w, data[i - 3]);
            add(w, data[i - 4]);
            w.flush();
        }
        while (i > from) add(w, data[--i]);
        w.flush();
        return w.endBackward();
    }

    private void add(BitWriter w, byte symbol) {
        w.add(codes[symbol & 0xff], lengths[symbol & 0xff]);
    }
}

package org.microproxy.impl;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.util.PriorityQueue;
import java.util.Arrays;
import java.util.List;

/**
 * A cluster's members by hash, built once for one set of members ({@link ClusterBalancer}): a ring
 * of points ({@link Ring}, Envoy's ring hash) or a Maglev table ({@link Maglev}). A lookup gives a
 * member's index; it takes no lock. When that member cannot take the request, {@link #fallback}
 * picks among those that can, by the same hash, looking at each of them once.
 */
abstract sealed class HashTable permits HashTable.Ring, HashTable.Maglev {

    /** How many points or entries each member has. */
    final int[] perMember;
    /** Each member's seed for {@link #fallback}. */
    private final long[] seeds;

    private HashTable(List<String> keys) {
        this.perMember = new int[keys.size()];
        this.seeds = new long[keys.size()];
        for (int i = 0; i < seeds.length; i++) seeds[i] = Xxh64.hash(bytes(keys.get(i)), 2);
    }

    /** {@return the index of the member {@code hash} falls to} */
    abstract int member(long hash);

    /** {@return the points or entries in all} */
    abstract int size();

    /** {@return the fewest points or entries a member has} */
    int min() {
        return Arrays.stream(perMember).min().orElse(0);
    }

    /** {@return the most points or entries a member has} */
    int max() {
        return Arrays.stream(perMember).max().orElse(0);
    }

    /**
     * The member among the {@code count} first of {@code from} (indexes) that {@code hash} picks
     * when the member it falls to cannot be had: weighted rendezvous hashing, each member scored by
     * the hash and its own seed, the highest winning. The same hash picks the same member while the
     * candidates stay; one leaving moves only its own picks.
     */
    int fallback(long hash, int[] from, int count, int[] weights) {
        int best = from[0];
        double bestScore = -1;
        for (int i = 0; i < count; i++) {
            int m = from[i];
            // (A number in (0, 1) from the hash and the member, and its weight over -ln of it.)
            double u = ((mix(hash ^ seeds[m]) >>> 11) + 0.5) * 0x1.0p-53;
            double score = weights[m] / -Math.log(u);
            if (score > bestScore) {
                bestScore = score;
                best = m;
            }
        }
        return best;
    }

    /** SplitMix64's finalizer. */
    private static long mix(long z) {
        z = (z ^ (z >>> 30)) * 0xBF58476D1CE4E5B9L;
        z = (z ^ (z >>> 27)) * 0x94D049BB133111EBL;
        return z ^ (z >>> 31);
    }

    static byte[] bytes(String s) {
        return s.getBytes(StandardCharsets.UTF_8);
    }

    /**
     * Envoy's ring hash: each member gets points by its share of the weights, the least weight at
     * least {@code minimum / members} of them (scaled up to reach {@code minimum} points in all,
     * but not past {@code maximum}); a point is the hash of {@code <host:port>_<n>}. A hash falls
     * to the first point at or after it, around the ring.
     *
     * <p>The points are counted as Envoy counts them ({@code RingHashLoadBalancer::Ring} in its
     * {@code ring_hash_lb.cc}: the members' running total of points is the least whole number at or
     * over their running share of the scale), but in exact integer arithmetic, where Envoy's is in
     * doubles. A member whose share comes to no point gets one, taken from the members with the
     * most, when the maximum has room for every member; when it has not (a {@code strict_dns}
     * cluster's names answering more addresses than that), such a member takes no request.
     */
    static final class Ring extends HashTable {
        /** The points, sorted unsigned (stored with the sign bit flipped), the member's index in their low bits. */
        private final long[] points;
        private final long mask;

        Ring(List<String> keys, int[] weights, int minimum, int maximum) {
            super(keys);
            int n = keys.size();
            int bits = 32 - Integer.numberOfLeadingZeros(Math.max(1, n - 1));
            this.mask = (1L << bits) - 1;
            int[] counts = counts(weights, minimum, maximum);
            int size = 0;
            for (int c : counts) size += c;
            long[] made = new long[size];
            size = 0;
            for (int i = 0; i < n; i++) {
                String prefix = keys.get(i) + "_";
                for (int c = 0; c < counts[i]; c++) {
                    long h = Xxh64.hash(bytes(prefix + perMember[i]), 0);
                    // The point's low bits carry the member's index, in place of the hash's own. Two
                    // points can then sort, or a request's hash fall between them, otherwise than by
                    // their full hashes only within 2^bits of each other: for a request, a chance of
                    // about one in 2^40 with 1024 members; or when a client sends as its value a
                    // point's own name, which moves only its own requests.
                    made[size++] = ((h & ~mask) | i) ^ Long.MIN_VALUE;
                    perMember[i]++;
                }
            }
            this.points = made;
            Arrays.sort(points);
        }

        /**
         * Each member's points. With {@code W} the running total of the weights, {@code T} their
         * total and {@code L} the least weight: the scale is {@code k * T / L} for {@code k = ceil(minimum
         * * L / T)}, the least weight's points, unless that is over {@code maximum}, which it is then;
         * the members' running total of points is {@code ceil(scale * W / T)}, that is {@code ceil(k *
         * W / L)} or {@code ceil(maximum * W / T)}.
         */
        static int[] counts(int[] weights, int minimum, int maximum) {
            int n = weights.length;
            int[] counts = new int[n];
            if (n == 0) return counts;
            long total = 0;
            long least = Long.MAX_VALUE;
            for (int w : weights) {
                total += w;
                least = Math.min(least, w);
            }
            long k = ceilDiv(minimum, least, total);
            boolean scaled = BigInteger.valueOf(k).multiply(BigInteger.valueOf(total))
                    .compareTo(BigInteger.valueOf(maximum).multiply(BigInteger.valueOf(least))) <= 0;
            long running = 0;
            long before = 0;
            for (int i = 0; i < n; i++) {
                running += weights[i];
                long upTo = scaled ? ceilDiv(k, running, least) : ceilDiv(maximum, running, total);
                counts[i] = (int) (upTo - before);
                before = upTo;
            }
            if (maximum >= n) givePoints(counts, before, maximum);
            return counts;
        }

        /**
         * Gives a member with no point one, from the first of the members with the most, while the
         * {@code size} points are over the {@code maximum}, at least the members' number. Over it,
         * the members have more points than there are members, so the most is two or more: the
         * members with two or more are a heap's, the most and then the first on top.
         */
        static void givePoints(int[] counts, long size, int maximum) {
            int n = counts.length;
            java.util.PriorityQueue<Integer> donors = null;
            for (int i = 0; i < n; i++) {
                if (counts[i] > 0) continue;
                counts[i] = 1;
                if (++size <= maximum) continue;
                if (donors == null) {
                    donors = new java.util.PriorityQueue<>((a, b) -> counts[a] != counts[b]
                            ? Integer.compare(counts[b], counts[a]) : Integer.compare(a, b));
                    for (int j = 0; j < n; j++) {
                        if (counts[j] > 1) donors.add(j);
                    }
                }
                int most = donors.poll();
                if (--counts[most] > 1) donors.add(most);
                size--;
            }
        }

        /** {@code ceil(a * b / c)}, exactly, for {@code a, b >= 0} and {@code c > 0}. */
        static long ceilDiv(long a, long b, long c) {
            long high = Math.multiplyHigh(a, b);
            if (high == 0 && a * b >= 0) return Math.ceilDiv(a * b, c);
            return BigInteger.valueOf(a).multiply(BigInteger.valueOf(b)).add(BigInteger.valueOf(c - 1))
                    .divide(BigInteger.valueOf(c)).longValueExact();
        }

        @Override
        int member(long hash) {
            long key = hash ^ Long.MIN_VALUE;
            int lo = 0;
            int hi = points.length;
            while (lo < hi) {
                int mid = (lo + hi) >>> 1;
                if (points[mid] < key) lo = mid + 1;
                else hi = mid;
            }
            return (int) (points[lo == points.length ? 0 : lo] & mask);
        }

        @Override
        int size() {
            return points.length;
        }
    }

    /**
     * Maglev (Eisenbud et al., as Envoy builds it): each member fills the table along its own
     * permutation of the entries (an offset and a skip from its hashes), taking turns as often as
     * its weight says, until every entry is a member's. A hash falls to entry {@code hash mod size}.
     */
    static final class Maglev extends HashTable {
        private final int[] table;

        Maglev(List<String> keys, int[] weights, int size) {
            super(keys);
            int n = keys.size();
            table = new int[size];
            Arrays.fill(table, -1);
            long[] offset = new long[n];
            long[] skip = new long[n];
            long[] next = new long[n];
            int most = 0;
            for (int i = 0; i < n; i++) {
                byte[] key = bytes(keys.get(i));
                offset[i] = Long.remainderUnsigned(Xxh64.hash(key, 0), size);
                skip[i] = Long.remainderUnsigned(Xxh64.hash(key, 1), size - 1) + 1;
                most = Math.max(most, weights[i]);
            }
            // Envoy's turns, as events: a member of the most weight takes every turn, one of a third of
            // it every third. Its j-th take (from 0) comes at the turn max(1, ceil(j * most / w)), in
            // the members' order within a turn: the same table as turn by turn, with no turn passed
            // over one by one (which, with weights a million apart, would be a million per entry).
            PriorityQueue<long[]> due = new PriorityQueue<>((a, b) -> a[0] != b[0] ? Long.compare(a[0], b[0])
                    : Long.compare(a[1], b[1]));
            for (int i = 0; i < n; i++) {
                if (weights[i] > 0) due.add(new long[] {1, i});
            }
            int filled = 0;
            while (filled < size && !due.isEmpty()) {
                long[] take = due.poll();
                int i = (int) take[1];
                int c = (int) ((offset[i] + skip[i] * next[i]) % size);
                while (table[c] >= 0) {
                    next[i]++;
                    c = (int) ((offset[i] + skip[i] * next[i]) % size);
                }
                table[c] = i;
                next[i]++;
                perMember[i]++;
                filled++;
                take[0] = Math.max(take[0] + 1, Math.ceilDiv((long) perMember[i] * most, weights[i]));
                due.add(take);
            }
        }

        @Override
        int member(long hash) {
            return table[(int) Long.remainderUnsigned(hash, table.length)];
        }

        @Override
        int size() {
            return table.length;
        }
    }
}

package org.microproxy.impl;

import java.util.Arrays;
import java.util.BitSet;
import java.util.List;
import java.util.function.Predicate;

/**
 * Consistent-hashing lookup structures for {@link ClusterBalancer}: a Ketama-style
 * {@linkplain #ringHash ring hash} and Google's {@linkplain #maglev Maglev} lookup table.
 *
 * <p>Neither structure is rebuilt when an endpoint's health changes: an endpoint out of service (or
 * already tried on a retry) is skipped by walking clockwise to the next eligible endpoint on the
 * ring or table, so a key stays on its primary endpoint across health flaps.
 *
 * <p>To avoid scanning up to a million ring points or 65,537 Maglev slots when the primary endpoint
 * is out of service (for example under skewed weights), every table carries a compact CSR index of
 * each endpoint's sorted slot positions. When the primary slot and its immediate clockwise neighbor
 * are ineligible, the walk checks at most one step per endpoint (finding the exact minimum clockwise
 * distance to each eligible endpoint via binary search on its sorted positions), yielding the exact
 * same endpoint as a full clockwise scan in O(endpoints * log(slots / endpoints)) time.
 *
 * <p>Immutable and thread-safe.
 */
abstract class ConsistentHashTable {

    /** Primary slot -> endpoint index, of length {@link #size}. */
    final int[] slotEndpoint;
    final int size;
    /** Number of endpoints in the cluster. */
    final int endpointCount;
    /** CSR offsets into {@link #positions}, length {@code endpointCount + 1}. */
    private final int[] offsets;
    /** Strictly ascending slot indices for each endpoint {@code e} in {@code [offsets[e], offsets[e + 1])}. */
    private final int[] positions;

    private ConsistentHashTable(int[] slotEndpoint, int endpointCount) {
        this.slotEndpoint = slotEndpoint;
        this.size = slotEndpoint.length;
        this.endpointCount = endpointCount;
        int[] counts = new int[endpointCount];
        for (int e : slotEndpoint) counts[e]++;
        this.offsets = new int[endpointCount + 1];
        for (int e = 0; e < endpointCount; e++) offsets[e + 1] = offsets[e] + counts[e];
        this.positions = new int[size];
        int[] cursor = Arrays.copyOf(offsets, endpointCount);
        for (int slot = 0; slot < size; slot++) {
            int e = slotEndpoint[slot];
            positions[cursor[e]++] = slot;
        }
    }

    /** {@return the starting slot in {@code [0, size)} for {@code hash}} */
    abstract int startSlot(long hash);

    /**
     * Picks the first endpoint clockwise from {@link #startSlot(long)} accepted by {@code
     * inService}, preferring one not in {@code tried}; returns {@code -1} when none is in service.
     */
    final int pick(long hash, BitSet tried, Predicate<String> inService, List<String> hostsAndPorts) {
        return pick(hash, tried, inService, hostsAndPorts, null);
    }

    /**
     * Same as {@link #pick(long, BitSet, Predicate, List)}, recording the number of endpoint walk
     * steps taken after checking the primary endpoint into {@code stepsOut[0]} when non-null (for
     * tests verifying the O(endpoints) bound).
     */
    final int pick(long hash, BitSet tried, Predicate<String> inService, List<String> hostsAndPorts, int[] stepsOut) {
        int start = startSlot(hash);
        int e0 = slotEndpoint[start];
        boolean e0Healthy = inService.test(hostsAndPorts.get(e0));
        if (e0Healthy && !tried.get(e0)) {
            if (stepsOut != null) stepsOut[0] = 0;
            return e0;
        }
        if (endpointCount == 1) {
            if (stepsOut != null) stepsOut[0] = 0;
            return e0Healthy ? e0 : -1;
        }

        int steps = 0;
        // Fast clockwise neighbor check: distance 1 is the minimum possible, so if the immediate
        // next slot belongs to a different untried healthy endpoint it is guaranteed exact in O(1).
        int nextSlot = start + 1 == size ? 0 : start + 1;
        int e1 = slotEndpoint[nextSlot];
        int bestFresh = -1;
        int bestFreshDist = Integer.MAX_VALUE;
        int bestTried = e0Healthy ? e0 : -1;
        int bestTriedDist = e0Healthy ? 0 : Integer.MAX_VALUE;
        int checkedSecond = -1;
        if (e1 != e0) {
            checkedSecond = e1;
            steps++;
            boolean e1Tried = tried.get(e1);
            if (!e1Tried) {
                if (inService.test(hostsAndPorts.get(e1))) {
                    if (stepsOut != null) stepsOut[0] = steps;
                    return e1;
                }
            } else if (bestTried < 0 && inService.test(hostsAndPorts.get(e1))) {
                bestTried = e1;
                bestTriedDist = 1;
            }
        }

        // General O(endpoints) clockwise minimum-distance walk: at most one check per remaining endpoint.
        for (int e = 0; e < endpointCount; e++) {
            if (e == e0 || e == checkedSecond) continue;
            if (offsets[e] == offsets[e + 1]) continue;
            boolean isTried = tried.get(e);
            if (isTried && bestFresh >= 0) continue;
            steps++;
            if (!inService.test(hostsAndPorts.get(e))) continue;
            int dist = clockwiseDistance(e, start);
            if (!isTried) {
                if (dist < bestFreshDist) {
                    bestFreshDist = dist;
                    bestFresh = e;
                }
            } else if (dist < bestTriedDist) {
                bestTriedDist = dist;
                bestTried = e;
            }
        }
        if (stepsOut != null) stepsOut[0] = steps;
        return bestFresh >= 0 ? bestFresh : bestTried;
    }

    /** Clockwise distance in {@code [1, size)} from {@code start} to the next slot of {@code endpoint}. */
    private int clockwiseDistance(int endpoint, int start) {
        int from = offsets[endpoint];
        int to = offsets[endpoint + 1];
        int lo = from;
        int hi = to;
        while (lo < hi) {
            int mid = (lo + hi) >>> 1;
            if (positions[mid] <= start) lo = mid + 1;
            else hi = mid;
        }
        int pos = lo < to ? positions[lo] : positions[from];
        int dist = pos - start;
        return dist > 0 ? dist : dist + size;
    }

    /**
     * Builds a weighted Ketama-style ring hash table using XXH64.
     *
     * <p>Sizing follows Envoy's ring hash: scale up from {@code minRingSize} so the lowest-weight
     * endpoint receives at least one point, capped at {@code maxRingSize}, while guaranteeing every
     * endpoint receives at least one point whenever {@code hostsAndPorts.size() <= maxRingSize}.
     * Virtual nodes are hashed from {@code "<host:port>_<index>"} and sorted in-place on primitive
     * arrays (0 extra heap during sort; ~16 MiB total at 1,048,576 points).
     */
    static ConsistentHashTable ringHash(List<String> hostsAndPorts, int[] weights, int minRingSize, int maxRingSize) {
        int n = hostsAndPorts.size();
        int[] counts = ringCounts(hostsAndPorts, weights, minRingSize, maxRingSize);
        int totalPoints = 0;
        for (int c : counts) totalPoints += c;

        long[] hashes = new long[totalPoints];
        int[] endpoints = new int[totalPoints];
        int pos = 0;
        for (int e = 0; e < n; e++) {
            String prefix = hostsAndPorts.get(e) + "_";
            int count = counts[e];
            for (int j = 0; j < count; j++) {
                hashes[pos] = XxHash64.hash(prefix + j, 0L);
                endpoints[pos] = e;
                pos++;
            }
        }
        // Order-independent tie-breaking key for identical 64-bit hashes.
        int[] rank = lexicalRank(hostsAndPorts);
        introsort(hashes, endpoints, rank, 0, totalPoints - 1, 2 * (31 - Integer.numberOfLeadingZeros(Math.max(1, totalPoints))));
        return new RingHash(hashes, endpoints, n);
    }

    /**
     * Builds a weighted Maglev lookup table of prime size {@code tableSize} using XXH64 (seed 0 for
     * offset, seed 1 for skip). Endpoints are ordered canonically by {@code host:port} so table
     * construction is independent of endpoint list order, and exact integer weight accumulation
     * avoids floating-point drift while guaranteeing every endpoint at least one slot.
     */
    static ConsistentHashTable maglev(List<String> hostsAndPorts, int[] weights, int tableSize) {
        int n = hostsAndPorts.size();
        Integer[] orderObj = new Integer[n];
        for (int i = 0; i < n; i++) orderObj[i] = i;
        Arrays.sort(orderObj, (a, b) -> hostsAndPorts.get(a).compareTo(hostsAndPorts.get(b)));
        int[] order = new int[n];
        for (int i = 0; i < n; i++) order[i] = orderObj[i];

        int[] cur = new int[n];
        int[] skip = new int[n];
        long maxWeight = 0;
        for (int k = 0; k < n; k++) {
            int e = order[k];
            String key = hostsAndPorts.get(e);
            cur[k] = (int) Long.remainderUnsigned(XxHash64.hash(key, 0L), tableSize);
            skip[k] = (int) Long.remainderUnsigned(XxHash64.hash(key, 1L), tableSize - 1) + 1;
            if (weights[e] > maxWeight) maxWeight = weights[e];
        }

        // Start each endpoint at maxWeight - weight so every endpoint claims one slot on round 1
        // (guaranteed >= 1 slot even under extreme skew), while equal weights start at 0 (classic Maglev).
        long[] acc = new long[n];
        for (int k = 0; k < n; k++) {
            acc[k] = maxWeight - weights[order[k]];
        }

        int[] table = new int[tableSize];
        Arrays.fill(table, -1);
        int filled = 0;
        while (filled < tableSize) {
            for (int k = 0; k < n && filled < tableSize; k++) {
                int e = order[k];
                acc[k] += weights[e];
                if (acc[k] < maxWeight) continue;
                acc[k] -= maxWeight;
                int c = cur[k];
                while (table[c] >= 0) {
                    c += skip[k];
                    if (c >= tableSize) c -= tableSize;
                }
                table[c] = e;
                c += skip[k];
                if (c >= tableSize) c -= tableSize;
                cur[k] = c;
                filled++;
            }
        }
        return new Maglev(table, n);
    }

    /** Apportions ring points across endpoints proportionally by weight, with at least 1 each. */
    private static int[] ringCounts(List<String> hostsAndPorts, int[] weights, int minRingSize, int maxRingSize) {
        int n = weights.length;
        long totalWeight = 0;
        int minWeight = Integer.MAX_VALUE;
        for (int w : weights) {
            totalWeight += w;
            if (w < minWeight) minWeight = w;
        }
        double minNorm = (double) minWeight / totalWeight;
        double desired = Math.ceil(minNorm * minRingSize) / minNorm;
        int target = (int) Math.min(Math.round(desired), maxRingSize);
        target = Math.max(target, Math.min(minRingSize, maxRingSize));
        target = Math.max(target, n);

        int[] counts = new int[n];
        long minFloor = ((long) target * minWeight) / totalWeight;
        int budget;
        if (minFloor >= 1) {
            budget = target;
        } else {
            Arrays.fill(counts, 1);
            budget = target - n;
        }

        long assigned = 0;
        long[] remainders = new long[n];
        for (int i = 0; i < n; i++) {
            long scaled = (long) budget * weights[i];
            int share = (int) (scaled / totalWeight);
            counts[i] += share;
            assigned += share;
            remainders[i] = scaled % totalWeight;
        }
        int leftover = (int) (budget - assigned);
        if (leftover > 0) {
            Integer[] idx = new Integer[n];
            for (int i = 0; i < n; i++) idx[i] = i;
            Arrays.sort(idx, (a, b) -> {
                int cmp = Long.compare(remainders[b], remainders[a]);
                return cmp != 0 ? cmp : hostsAndPorts.get(a).compareTo(hostsAndPorts.get(b));
            });
            for (int i = 0; i < leftover; i++) counts[idx[i]]++;
        }
        return counts;
    }

    /** Maps each endpoint index to its lexicographic rank by {@code host:port} for deterministic tie-breaking. */
    private static int[] lexicalRank(List<String> hostsAndPorts) {
        int n = hostsAndPorts.size();
        Integer[] order = new Integer[n];
        for (int i = 0; i < n; i++) order[i] = i;
        Arrays.sort(order, (a, b) -> hostsAndPorts.get(a).compareTo(hostsAndPorts.get(b)));
        int[] rank = new int[n];
        for (int r = 0; r < n; r++) rank[order[r]] = r;
        return rank;
    }

    // ---- in-place primitive Introsort for (long[] hashes, int[] endpoints) ----------------------------

    private static int compare(long hA, int rA, long hB, int rB) {
        int cmp = Long.compareUnsigned(hA, hB);
        return cmp != 0 ? cmp : Integer.compare(rA, rB);
    }

    private static void swap(long[] hashes, int[] endpoints, int i, int j) {
        long th = hashes[i];
        hashes[i] = hashes[j];
        hashes[j] = th;
        int te = endpoints[i];
        endpoints[i] = endpoints[j];
        endpoints[j] = te;
    }

    private static void introsort(long[] hashes, int[] endpoints, int[] rank, int lo, int hi, int depthLimit) {
        while (hi - lo > 24) {
            if (depthLimit == 0) {
                heapsort(hashes, endpoints, rank, lo, hi);
                return;
            }
            depthLimit--;
            int mid = (lo + hi) >>> 1;
            // Median-of-three pivot placement into hi.
            if (compare(hashes[mid], rank[endpoints[mid]], hashes[lo], rank[endpoints[lo]]) < 0) {
                swap(hashes, endpoints, lo, mid);
            }
            if (compare(hashes[hi], rank[endpoints[hi]], hashes[lo], rank[endpoints[lo]]) < 0) {
                swap(hashes, endpoints, lo, hi);
            }
            if (compare(hashes[mid], rank[endpoints[mid]], hashes[hi], rank[endpoints[hi]]) < 0) {
                swap(hashes, endpoints, mid, hi);
            }
            long pivotH = hashes[hi];
            int pivotR = rank[endpoints[hi]];

            int i = lo - 1;
            int j = hi;
            while (true) {
                do {
                    i++;
                } while (compare(hashes[i], rank[endpoints[i]], pivotH, pivotR) < 0);
                do {
                    j--;
                } while (j > lo && compare(hashes[j], rank[endpoints[j]], pivotH, pivotR) > 0);
                if (i >= j) break;
                swap(hashes, endpoints, i, j);
            }
            swap(hashes, endpoints, i, hi);

            if (i - lo < hi - i) {
                introsort(hashes, endpoints, rank, lo, i - 1, depthLimit);
                lo = i + 1;
            } else {
                introsort(hashes, endpoints, rank, i + 1, hi, depthLimit);
                hi = i - 1;
            }
        }
        insertionSort(hashes, endpoints, rank, lo, hi);
    }

    private static void insertionSort(long[] hashes, int[] endpoints, int[] rank, int lo, int hi) {
        for (int i = lo + 1; i <= hi; i++) {
            long h = hashes[i];
            int e = endpoints[i];
            int r = rank[e];
            int j = i - 1;
            while (j >= lo && compare(hashes[j], rank[endpoints[j]], h, r) > 0) {
                hashes[j + 1] = hashes[j];
                endpoints[j + 1] = endpoints[j];
                j--;
            }
            hashes[j + 1] = h;
            endpoints[j + 1] = e;
        }
    }

    private static void heapsort(long[] hashes, int[] endpoints, int[] rank, int lo, int hi) {
        int len = hi - lo + 1;
        for (int i = (len >>> 1) - 1; i >= 0; i--) siftDown(hashes, endpoints, rank, lo, i, len);
        for (int i = len - 1; i > 0; i--) {
            swap(hashes, endpoints, lo, lo + i);
            siftDown(hashes, endpoints, rank, lo, 0, i);
        }
    }

    private static void siftDown(long[] hashes, int[] endpoints, int[] rank, int base, int root, int len) {
        while (true) {
            int child = (root << 1) + 1;
            if (child >= len) return;
            int right = child + 1;
            if (right < len && compare(hashes[base + right], rank[endpoints[base + right]],
                    hashes[base + child], rank[endpoints[base + child]]) > 0) {
                child = right;
            }
            if (compare(hashes[base + root], rank[endpoints[base + root]],
                    hashes[base + child], rank[endpoints[base + child]]) >= 0) {
                return;
            }
            swap(hashes, endpoints, base + root, base + child);
            root = child;
        }
    }

    // ---- concrete tables ------------------------------------------------------------------------------

    private static final class RingHash extends ConsistentHashTable {
        private final long[] hashes;

        RingHash(long[] hashes, int[] endpoints, int endpointCount) {
            super(endpoints, endpointCount);
            this.hashes = hashes;
        }

        @Override
        int startSlot(long hash) {
            int lo = 0;
            int hi = size;
            while (lo < hi) {
                int mid = (lo + hi) >>> 1;
                if (Long.compareUnsigned(hashes[mid], hash) < 0) lo = mid + 1;
                else hi = mid;
            }
            return lo < size ? lo : 0;
        }
    }

    private static final class Maglev extends ConsistentHashTable {
        Maglev(int[] table, int endpointCount) {
            super(table, endpointCount);
        }

        @Override
        int startSlot(long hash) {
            return (int) Long.remainderUnsigned(hash, size);
        }
    }
}

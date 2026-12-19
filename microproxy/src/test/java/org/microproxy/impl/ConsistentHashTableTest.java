package org.microproxy.impl;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.ArrayList;
import java.util.BitSet;
import java.util.Collections;
import java.util.List;
import java.util.Random;
import java.util.function.Predicate;
import org.junit.jupiter.api.Test;
import org.microproxy.UpstreamCluster;

/**
 * Unit, distribution, consistency, and O(endpoints) walk-bound tests for {@link XxHash64} and
 * {@link ConsistentHashTable} ({@code RING_HASH} and {@code MAGLEV}).
 */
class ConsistentHashTableTest {

    private static final Predicate<String> ALL = e -> true;

    // ---- XXH64 reference vectors (verified against xxhsum -H64 & official xxhash.c) ------------------

    @Test
    void xxHash64MatchesReferenceVectors() {
        assertEquals(0xef46db3751d8e999L, XxHash64.hash(""));
        assertEquals(0xd24ec4f1a98c6e5bL, XxHash64.hash("a"));
        assertEquals(0x65f708ca92d04a61L, XxHash64.hash("ab"));
        assertEquals(0x44bc2cf5ad770999L, XxHash64.hash("abc"));
        assertEquals(0xd3a46e9108289359L, XxHash64.hash("1234567"));
        assertEquals(0xd2d02f08cf7cfd4aL, XxHash64.hash("12345678"));
        assertEquals(0x5c5b90c34e376d0bL, XxHash64.hash("0123456789abcdef"));
        assertEquals(0x1fdfc63febacfde7L, XxHash64.hash("0123456789abcdef0123456789abcde"));
        assertEquals(0x642a94958e71e6c5L, XxHash64.hash("0123456789abcdef0123456789abcdef"));
        assertEquals(0xe87684f08d6d0816L, XxHash64.hash("0123456789abcdef0123456789abcdef0"));
        assertEquals(0x0b242d361fda71bcL, XxHash64.hash("The quick brown fox jumps over the lazy dog"));
        assertEquals(0x23a29ae775dfd4a3L, XxHash64.hash("10.0.0.1:8080_0"));
        assertEquals(0x9a40a9b974d85a6aL, XxHash64.hash("caf\u00e9"));
        // Official xxHash64 empty-buffer seeded test vector (PRIME32_1 = 2654435761).
        assertEquals(0xac75fda2929b17efL, XxHash64.hash("", 2654435761L));
    }

    // ---- helpers -------------------------------------------------------------------------------------

    private static List<String> hosts(int n) {
        List<String> list = new ArrayList<>(n);
        for (int i = 0; i < n; i++) list.add("10.0.0." + (i + 1) + ":8080");
        return list;
    }

    private static int[] equalWeights(int n) {
        int[] w = new int[n];
        java.util.Arrays.fill(w, 1);
        return w;
    }

    /** Brute-force O(tableSize) clockwise reference walk to verify exact equivalence. */
    private static int naiveClockwiseWalk(ConsistentHashTable table, long hash, BitSet tried,
            Predicate<String> inService, List<String> hosts) {
        int start = table.startSlot(hash);
        int firstTried = -1;
        for (int k = 0; k < table.size; k++) {
            int e = table.slotEndpoint[(start + k) % table.size];
            if (!inService.test(hosts.get(e))) continue;
            if (!tried.get(e)) return e;
            if (firstTried < 0) firstTried = e;
        }
        return firstTried;
    }

    // ---- Ring Hash -----------------------------------------------------------------------------------

    @Test
    void ringHashSizingAndWeightApportionment() {
        // Equal weights (1,1,1) with min=1024 -> ceil(1024/3)*3 = 1026 (342 each).
        ConsistentHashTable equal = ConsistentHashTable.ringHash(hosts(3), new int[] {1, 1, 1}, 1024, 1_048_576);
        assertEquals(1026, equal.size);

        // Skewed weights (1, 10000) -> scales up to 10001 so weight-1 gets 1 point.
        ConsistentHashTable skewed = ConsistentHashTable.ringHash(hosts(2), new int[] {1, 10_000}, 1024, 1_048_576);
        assertEquals(10_001, skewed.size);

        // Extreme skew capped by maxRingSize: every endpoint still gets at least 1 point regardless of order.
        for (int[] w : List.of(new int[] {1, 1_000_000}, new int[] {1_000_000, 1})) {
            List<String> h = hosts(2);
            ConsistentHashTable capped = ConsistentHashTable.ringHash(h, w, 100, 1_000);
            assertEquals(1_000, capped.size);
            int[] counts = new int[2];
            for (int e : capped.slotEndpoint) counts[e]++;
            assertEquals(w[0] == 1 ? 1 : 999, counts[0]);
            assertEquals(w[1] == 1 ? 1 : 999, counts[1]);
        }
    }

    @Test
    void ringHashIsDeterministicAndOrderIndependent() {
        List<String> forward = List.of("10.0.0.1:8080", "10.0.0.2:8080", "10.0.0.3:8080", "10.0.0.4:8080");
        int[] forwardW = {1, 2, 3, 4};
        List<String> reversed = new ArrayList<>(forward);
        Collections.reverse(reversed);
        int[] reversedW = {4, 3, 2, 1};

        ConsistentHashTable t1 = ConsistentHashTable.ringHash(forward, forwardW, 1024, 1_048_576);
        ConsistentHashTable t2 = ConsistentHashTable.ringHash(reversed, reversedW, 1024, 1_048_576);
        BitSet none = new BitSet();
        for (int i = 0; i < 2_000; i++) {
            long h = XxHash64.hash("key-" + i);
            int e1 = t1.pick(h, none, ALL, forward);
            int e2 = t2.pick(h, none, ALL, reversed);
            assertEquals(forward.get(e1), reversed.get(e2), "key-" + i);
        }
    }

    @Test
    void ringHashDistributesByWeightAndMinimizesDisruption() {
        List<String> h5 = hosts(5);
        ConsistentHashTable equal = ConsistentHashTable.ringHash(h5, equalWeights(5), 4096, 1_048_576);
        int keys = 50_000;
        int[] hits = new int[5];
        BitSet none = new BitSet();
        for (int i = 0; i < keys; i++) hits[equal.pick(XxHash64.hash("u:" + i), none, ALL, h5)]++;
        for (int i = 0; i < 5; i++) {
            double share = (double) hits[i] / keys;
            assertTrue(share > 0.17 && share < 0.23, "equal share " + i + ": " + share);
        }

        // Weighted (1, 2, 5) -> 12.5%, 25%, 62.5%.
        List<String> h3 = hosts(3);
        ConsistentHashTable weighted = ConsistentHashTable.ringHash(h3, new int[] {1, 2, 5}, 4096, 1_048_576);
        int[] whits = new int[3];
        for (int i = 0; i < keys; i++) whits[weighted.pick(XxHash64.hash("w:" + i), none, ALL, h3)]++;
        assertEquals(0.125, (double) whits[0] / keys, 0.02);
        assertEquals(0.250, (double) whits[1] / keys, 0.02);
        assertEquals(0.625, (double) whits[2] / keys, 0.02);

        // Removing 1 of 5 endpoints with per-host points preserved (5000 -> 4000) moves 0 survivor keys.
        List<String> h4 = hosts(4);
        ConsistentHashTable fivePerThousand = ConsistentHashTable.ringHash(h5, equalWeights(5), 5_000, 1_048_576);
        ConsistentHashTable fourPerThousand = ConsistentHashTable.ringHash(h4, equalWeights(4), 4_000, 1_048_576);
        int survivorMoved = 0;
        int totalMoved = 0;
        for (int i = 0; i < 10_000; i++) {
            long hash = XxHash64.hash("k:" + i);
            int before = fivePerThousand.pick(hash, none, ALL, h5);
            int after = fourPerThousand.pick(hash, none, ALL, h4);
            if (!h5.get(before).equals(h4.get(after))) {
                totalMoved++;
                if (before != 4) survivorMoved++;
            }
        }
        assertEquals(0, survivorMoved, "removing an endpoint must not move keys on surviving endpoints");
        assertTrue(totalMoved > 1_500 && totalMoved < 2_500, "expected ~20% moved, got " + totalMoved);

        // Ejecting 1 of 5 endpoints (without rebuilding) moves 0 survivor keys and ~20% total.
        int ejectedSurvivorMoved = 0;
        int ejectedMoved = 0;
        Predicate<String> withoutLast = addr -> !addr.equals(h5.get(4));
        for (int i = 0; i < 10_000; i++) {
            long hash = XxHash64.hash("ej:" + i);
            int before = equal.pick(hash, none, ALL, h5);
            int after = equal.pick(hash, none, withoutLast, h5);
            if (before != after) {
                ejectedMoved++;
                if (before != 4) ejectedSurvivorMoved++;
            }
        }
        assertEquals(0, ejectedSurvivorMoved, "ejecting an endpoint must not move keys on healthy endpoints");
        assertTrue(ejectedMoved > 1_500 && ejectedMoved < 2_500, "expected ~20% walked, got " + ejectedMoved);
    }

    @Test
    void ringHashWalkMatchesExactClockwiseScanAndRecoversOnHealthFlap() {
        List<String> h = hosts(6);
        ConsistentHashTable table = ConsistentHashTable.ringHash(h, new int[] {1, 3, 2, 5, 1, 4}, 1024, 1_048_576);
        Random rng = new Random(42);
        for (int trial = 0; trial < 500; trial++) {
            long hash = rng.nextLong();
            int mask = rng.nextInt(1 << 6);
            int triedMask = rng.nextInt(1 << 6);
            Predicate<String> inService = addr -> ((mask >>> h.indexOf(addr)) & 1) != 0;
            BitSet tried = new BitSet();
            for (int e = 0; e < 6; e++) if (((triedMask >>> e) & 1) != 0) tried.set(e);

            int[] steps = new int[1];
            int actual = table.pick(hash, tried, inService, h, steps);
            int expected = naiveClockwiseWalk(table, hash, tried, inService, h);
            assertEquals(expected, actual, "trial " + trial);
            assertTrue(steps[0] <= h.size() - 1, "walk steps exceeded endpoint count: " + steps[0]);
        }

        // Health flap stability: keys on endpoint 0 walk away when unhealthy and return when healthy.
        BitSet none = new BitSet();
        int tested = 0;
        for (int i = 0; i < 1_000 && tested < 50; i++) {
            long hash = XxHash64.hash("flap-" + i);
            if (table.pick(hash, none, ALL, h) != 0) continue;
            tested++;
            int fallback = table.pick(hash, none, addr -> !addr.equals(h.get(0)), h);
            assertNotEquals(0, fallback);
            assertEquals(0, table.pick(hash, none, ALL, h), "key must return to primary once healthy again");
        }
        assertEquals(50, tested);
    }

    @Test
    void ringHashUnhealthyWalkCostsAtMostOneStepPerEndpointOnMaxDefaultRing() {
        // Default maximum ring size (1,048,576 points) with extreme skew:
        // endpoints 0 and 1 own 1,048,575 points combined, endpoint 2 owns 1 point.
        List<String> h = hosts(3);
        ConsistentHashTable table = ConsistentHashTable.ringHash(
                h, new int[] {1_000_000, 1_000_000, 1}, UpstreamCluster.DEFAULT_MINIMUM_RING_SIZE,
                UpstreamCluster.DEFAULT_MAXIMUM_RING_SIZE);
        assertEquals(UpstreamCluster.DEFAULT_MAXIMUM_RING_SIZE, table.size);
        Predicate<String> onlyThird = addr -> addr.equals(h.get(2));
        BitSet none = new BitSet();
        int[] steps = new int[1];
        for (int i = 0; i < 200; i++) {
            long hash = XxHash64.hash("skew-" + i);
            assertEquals(2, table.pick(hash, none, onlyThird, h, steps));
            assertTrue(steps[0] <= 2, "expected at most 2 steps (N-1), got " + steps[0]);
        }

        // 20 endpoints where 19 are unhealthy and the single healthy one owns only a small slice.
        int n = 20;
        List<String> h20 = hosts(n);
        int[] w20 = new int[n];
        java.util.Arrays.fill(w20, 5_000);
        w20[19] = 1;
        ConsistentHashTable table20 = ConsistentHashTable.ringHash(h20, w20, 1024, 100_000);
        Predicate<String> onlyLast = addr -> addr.equals(h20.get(19));
        for (int i = 0; i < 100; i++) {
            long hash = XxHash64.hash("many-" + i);
            assertEquals(19, table20.pick(hash, none, onlyLast, h20, steps));
            assertTrue(steps[0] <= n - 1, "expected <= " + (n - 1) + " steps, got " + steps[0]);
        }
    }

    // ---- Maglev --------------------------------------------------------------------------------------

    @Test
    void maglevIsDeterministicAndOrderIndependent() {
        List<String> forward = List.of("10.0.0.1:8080", "10.0.0.2:8080", "10.0.0.3:8080", "10.0.0.4:8080");
        int[] forwardW = {1, 2, 3, 4};
        List<String> reversed = new ArrayList<>(forward);
        Collections.reverse(reversed);
        int[] reversedW = {4, 3, 2, 1};

        ConsistentHashTable t1 = ConsistentHashTable.maglev(forward, forwardW, 65_537);
        ConsistentHashTable t2 = ConsistentHashTable.maglev(reversed, reversedW, 65_537);
        BitSet none = new BitSet();
        for (int i = 0; i < 2_000; i++) {
            long h = XxHash64.hash("mkey-" + i);
            int e1 = t1.pick(h, none, ALL, forward);
            int e2 = t2.pick(h, none, ALL, reversed);
            assertEquals(forward.get(e1), reversed.get(e2), "mkey-" + i);
        }
    }

    @Test
    void maglevDistributesByWeightAndMinimizesDisruption() {
        List<String> h5 = hosts(5);
        ConsistentHashTable equal = ConsistentHashTable.maglev(h5, equalWeights(5), 65_537);
        int keys = 50_000;
        int[] hits = new int[5];
        BitSet none = new BitSet();
        for (int i = 0; i < keys; i++) hits[equal.pick(XxHash64.hash("mu:" + i), none, ALL, h5)]++;
        for (int i = 0; i < 5; i++) {
            double share = (double) hits[i] / keys;
            assertTrue(share > 0.185 && share < 0.215, "maglev equal share " + i + ": " + share);
        }

        // Weighted (1, 2, 5) -> 12.5%, 25%, 62.5%.
        List<String> h3 = hosts(3);
        ConsistentHashTable weighted = ConsistentHashTable.maglev(h3, new int[] {1, 2, 5}, 65_537);
        int[] whits = new int[3];
        for (int i = 0; i < keys; i++) whits[weighted.pick(XxHash64.hash("mw:" + i), none, ALL, h3)]++;
        assertEquals(0.125, (double) whits[0] / keys, 0.01);
        assertEquals(0.250, (double) whits[1] / keys, 0.01);
        assertEquals(0.625, (double) whits[2] / keys, 0.01);

        // Removing 1 of 5 endpoints moves roughly 20% of keys (minimal disruption).
        List<String> h4 = hosts(4);
        ConsistentHashTable afterRemove = ConsistentHashTable.maglev(h4, equalWeights(4), 65_537);
        int moved = 0;
        for (int i = 0; i < 10_000; i++) {
            long hash = XxHash64.hash("mk:" + i);
            int before = equal.pick(hash, none, ALL, h5);
            int after = afterRemove.pick(hash, none, ALL, h4);
            if (!h5.get(before).equals(h4.get(after))) moved++;
        }
        assertTrue(moved > 1_600 && moved < 2_600, "expected ~20% moved, got " + moved);
    }

    @Test
    void maglevWalkMatchesExactClockwiseScanAndCostsAtMostOneStepPerEndpoint() {
        List<String> h = hosts(6);
        ConsistentHashTable table = ConsistentHashTable.maglev(h, new int[] {1, 3, 2, 5, 1, 4}, 1009);
        Random rng = new Random(99);
        for (int trial = 0; trial < 500; trial++) {
            long hash = rng.nextLong();
            int mask = rng.nextInt(1 << 6);
            int triedMask = rng.nextInt(1 << 6);
            Predicate<String> inService = addr -> ((mask >>> h.indexOf(addr)) & 1) != 0;
            BitSet tried = new BitSet();
            for (int e = 0; e < 6; e++) if (((triedMask >>> e) & 1) != 0) tried.set(e);

            int[] steps = new int[1];
            int actual = table.pick(hash, tried, inService, h, steps);
            int expected = naiveClockwiseWalk(table, hash, tried, inService, h);
            assertEquals(expected, actual, "trial " + trial);
            assertTrue(steps[0] <= h.size() - 1, "walk steps exceeded endpoint count: " + steps[0]);
        }

        // Extreme skew on default 65,537 Maglev table: weight-1 endpoint still has a slot and is found in <= 1 step.
        List<String> h2 = hosts(2);
        ConsistentHashTable skewed = ConsistentHashTable.maglev(h2, new int[] {1_000_000, 1}, 65_537);
        Predicate<String> onlySecond = addr -> addr.equals(h2.get(1));
        BitSet none = new BitSet();
        int[] steps = new int[1];
        for (int i = 0; i < 200; i++) {
            long hash = XxHash64.hash("mskew-" + i);
            assertEquals(1, skewed.pick(hash, none, onlySecond, h2, steps));
            assertTrue(steps[0] <= 1, "expected <= 1 step, got " + steps[0]);
        }
    }

    @Test
    void clusterBalancerDelegatesRingHashAndMaglevAndSupportsSingleEndpoint() {
        UpstreamCluster singleRing = UpstreamCluster.builder("one", "http")
                .endpoint("10.0.0.1", 8080).loadBalancing(UpstreamCluster.LoadBalancing.RING_HASH).build();
        ClusterBalancer b1 = new ClusterBalancer(singleRing, bound -> 0);
        assertTrue(b1.hashing());
        try (ClusterBalancer.Lease lease = b1.pick(new BitSet(), ALL, 12345L)) {
            assertEquals(0, lease.index());
        }
        assertEquals(null, b1.pick(new BitSet(), e -> false, 12345L));
    }
}

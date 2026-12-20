package org.microproxy.impl;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.ArrayList;
import java.util.List;
import java.util.SplittableRandom;
import org.junit.jupiter.api.Test;

class HashTableTest {

    private static List<String> keys(int n) {
        List<String> keys = new ArrayList<>();
        for (int i = 0; i < n; i++) keys.add("10.0.0." + (i + 1) + ":80");
        return keys;
    }

    private static int[] ones(int n) {
        int[] w = new int[n];
        java.util.Arrays.fill(w, 1);
        return w;
    }

    /** Each member's share of {@code requests} hashes drawn from a fixed seed. */
    private static double[] shares(HashTable table, int members, int requests) {
        SplittableRandom random = new SplittableRandom(7);
        int[] hits = new int[members];
        for (int i = 0; i < requests; i++) hits[table.member(random.nextLong())]++;
        double[] shares = new double[members];
        for (int i = 0; i < members; i++) shares[i] = (double) hits[i] / requests;
        return shares;
    }

    @Test
    void aRingGivesPointsByWeightTheLeastWeightItsShareOfTheMinimum() {
        HashTable.Ring ring = new HashTable.Ring(keys(3), new int[] {1, 2, 3}, 1024, 1 << 20);
        // The least share, a sixth, of 1024 is 170.7 points: 171, and the others by weight.
        assertArrayEquals(new int[] {171, 342, 513}, ring.perMember);
        assertEquals(1026, ring.size());
        assertEquals(171, ring.min());
        assertEquals(513, ring.max());
        // The maximum caps it.
        assertEquals(600, new HashTable.Ring(keys(3), new int[] {1, 2, 3}, 1024, 600).size());
    }

    /**
     * The points are counted in exact arithmetic: in doubles, as Envoy counts them, the least weight
     * of 7 and 10 gets 6 points where its share of the minimum is 5, and 1, 2, 2, 1 get 101 points
     * where the maximum is 100.
     */
    @Test
    void aRingsPointsAreCountedExactly() {
        assertArrayEquals(new int[] {5, 8}, new HashTable.Ring(keys(2), new int[] {7, 10}, 10, 1 << 20).perMember);
        HashTable.Ring capped = new HashTable.Ring(keys(4), new int[] {1, 2, 2, 1}, 100, 100);
        assertArrayEquals(new int[] {17, 33, 34, 16}, capped.perMember);
        assertEquals(100, capped.size());
        assertEquals(1L << 20, HashTable.Ring.ceilDiv(1L << 40, 1L << 40, 1L << 60), "past 64 bits");
        assertEquals(3, HashTable.Ring.ceilDiv(5, 1, 2));
        assertEquals(2, HashTable.Ring.ceilDiv(4, 1, 2));
    }

    /**
     * A member whose share comes to no point gets one, from the member with the most, when the
     * maximum has room for every member; without room it has none.
     */
    @Test
    void aMemberWhoseShareIsNoPointGetsOneWhenThereIsRoom() {
        int[] weights = {1_000_000, 1, 1, 1_000_000};
        HashTable.Ring ring = new HashTable.Ring(keys(4), weights, 1, 10);
        assertArrayEquals(new int[] {4, 1, 1, 4}, ring.perMember);
        assertEquals(10, ring.size());
        HashTable.Ring full = new HashTable.Ring(keys(4), weights, 1, 3);
        assertArrayEquals(new int[] {2, 0, 0, 1}, full.perMember);
        assertEquals(3, full.size());
    }

    /**
     * The points for members with none come from the first of those with the most: the counts the
     * scan of every member for each gave, on many small clusters.
     */
    @Test
    void theMembersWithNoPointGetThemFromTheFirstWithTheMost() {
        SplittableRandom random = new SplittableRandom(11);
        for (int round = 0; round < 20_000; round++) {
            int n = 1 + random.nextInt(12);
            int[] counts = new int[n];
            long size = 0;
            for (int i = 0; i < n; i++) {
                counts[i] = random.nextInt(3) == 0 ? 0 : random.nextInt(6);
                size += counts[i];
            }
            int maximum = (int) Math.max(n, size - random.nextInt(n + 1));
            int[] expected = counts.clone();
            scan(expected, size, maximum);
            int[] got = counts.clone();
            HashTable.Ring.givePoints(got, size, maximum);
            assertArrayEquals(expected, got, java.util.Arrays.toString(counts) + " " + maximum);
        }
    }

    /** The scan of every member for the one with the most, for each member with no point. */
    private static void scan(int[] counts, long size, int maximum) {
        int n = counts.length;
        for (int i = 0; i < n; i++) {
            if (counts[i] > 0) continue;
            counts[i] = 1;
            if (++size <= maximum) continue;
            int most = 0;
            for (int j = 1; j < n; j++) {
                if (counts[j] > counts[most]) most = j;
            }
            counts[most]--;
            size--;
        }
    }

    /**
     * Four million members with the maximum four million, one of them weighing four million: half
     * have no point of their own, and each is given one without a scan of all the others, which made
     * it 8e12 comparisons, far more than the bound gives time for.
     */
    @Test
    @org.junit.jupiter.api.Timeout(value = 120, threadMode = org.junit.jupiter.api.Timeout.ThreadMode.SEPARATE_THREAD)
    void millionsOfMembersWithNoPointAreGivenThemWithoutAScanEach() {
        int n = 4_000_000;
        int[] weights = ones(n);
        weights[0] = n;
        int[] counts = HashTable.Ring.counts(weights, 1, n);
        long total = 0;
        int least = Integer.MAX_VALUE;
        for (int c : counts) {
            total += c;
            least = Math.min(least, c);
        }
        assertEquals(n, total);
        assertEquals(1, least);
        assertEquals(1, counts[0], "the heaviest gave all but its last point");
    }

    /**
     * Maglev's table, built by events, is the one Envoy's turn-by-turn filling builds: each turn,
     * each member in order takes an entry if its weight has earned one.
     */
    @Test
    void aMaglevTableIsTheOneTurnByTurnFillingMakes() {
        SplittableRandom random = new SplittableRandom(11);
        for (int round = 0; round < 200; round++) {
            int n = 1 + random.nextInt(12);
            int[] weights = new int[n];
            for (int i = 0; i < n; i++) weights[i] = 1 + random.nextInt(round % 2 == 0 ? 5 : 1000);
            int size = new int[] {13, 101, 257, 1031}[random.nextInt(4)];
            List<String> keys = keys(n);
            HashTable.Maglev maglev = new HashTable.Maglev(keys, weights, size);
            int[] expected = turnByTurn(keys, weights, size);
            for (int h = 0; h < size; h++) {
                assertEquals(expected[h], maglev.member(h), "entry " + h + " of " + java.util.Arrays.toString(weights));
            }
        }
    }

    /** Envoy's Maglev filling, turn by turn: what {@link HashTable.Maglev} builds. */
    private static int[] turnByTurn(List<String> keys, int[] weights, int size) {
        int n = keys.size();
        int[] table = new int[size];
        java.util.Arrays.fill(table, -1);
        long[] offset = new long[n];
        long[] skip = new long[n];
        long[] next = new long[n];
        long[] target = new long[n];
        int most = 0;
        for (int i = 0; i < n; i++) {
            byte[] key = HashTable.bytes(keys.get(i));
            offset[i] = Long.remainderUnsigned(Xxh64.hash(key, 0), size);
            skip[i] = Long.remainderUnsigned(Xxh64.hash(key, 1), size - 1) + 1;
            most = Math.max(most, weights[i]);
        }
        int filled = 0;
        for (long turn = 1; filled < size; turn++) {
            for (int i = 0; i < n && filled < size; i++) {
                if (turn * weights[i] < target[i]) continue;
                target[i] += most;
                int c = (int) ((offset[i] + skip[i] * next[i]) % size);
                while (table[c] >= 0) {
                    next[i]++;
                    c = (int) ((offset[i] + skip[i] * next[i]) % size);
                }
                table[c] = i;
                next[i]++;
                filled++;
            }
        }
        return table;
    }

    @Test
    void aHashPastTheLastPointGoesAroundToTheFirst() {
        HashTable.Ring ring = new HashTable.Ring(keys(10), ones(10), 1024, 1 << 20);
        // The largest hash (unsigned) is past every point; zero is before the first.
        assertEquals(ring.member(0L), ring.member(-1L));
    }

    @Test
    void aRingSpreadsRequestsByWeight() {
        HashTable.Ring ring = new HashTable.Ring(keys(3), new int[] {1, 2, 3}, 1 << 16, 1 << 20);
        double[] shares = shares(ring, 3, 200_000);
        for (int i = 0; i < 3; i++) {
            assertEquals((i + 1) / 6.0, shares[i], 0.02, "member " + i + ": " + java.util.Arrays.toString(shares));
        }
    }

    @Test
    void aMaglevTableGivesEntriesByWeight() {
        HashTable.Maglev maglev = new HashTable.Maglev(keys(3), new int[] {1, 2, 3}, 65537);
        assertEquals(65537, java.util.Arrays.stream(maglev.perMember).sum());
        for (int i = 0; i < 3; i++) {
            assertEquals((i + 1) / 6.0, maglev.perMember[i] / 65537.0, 0.01,
                    "member " + i + ": " + java.util.Arrays.toString(maglev.perMember));
        }
        // Equal weights: within one entry of each other.
        HashTable.Maglev even = new HashTable.Maglev(keys(7), ones(7), 65537);
        assertTrue(even.max() - even.min() <= 1, even.min() + " to " + even.max());
    }

    /** Hashes {@code requests} keys with {@code before} and {@code after}: the share of those not on {@code gone} that moved. */
    private static double moved(HashTable before, List<String> keysBefore, HashTable after, List<String> keysAfter,
            String gone, int requests) {
        SplittableRandom random = new SplittableRandom(11);
        int stayed = 0;
        int movedOthers = 0;
        for (int i = 0; i < requests; i++) {
            long h = random.nextLong();
            String was = keysBefore.get(before.member(h));
            if (was.equals(gone)) continue;
            stayed++;
            if (!keysAfter.get(after.member(h)).equals(was)) movedOthers++;
        }
        return (double) movedOthers / stayed;
    }

    /**
     * The others keep their points, but each gets more (the least share is larger): a few of their
     * requests move to the new points, as in Envoy.
     */
    @Test
    void aMemberLeavingARingMovesFewOfTheOthers() {
        List<String> all = keys(10);
        List<String> less = new ArrayList<>(all);
        String gone = less.remove(3);
        HashTable before = new HashTable.Ring(all, ones(10), 1024, 1 << 20);
        HashTable after = new HashTable.Ring(less, ones(9), 1024, 1 << 20);
        double moved = moved(before, all, after, less, gone, 100_000);
        assertTrue(moved < 0.1, "moved " + moved);
        // With the points each the same (103 of 1030, and of 927), none of theirs moves.
        HashTable same = new HashTable.Ring(less, ones(9), 927, 927);
        assertEquals(103, same.min());
        assertEquals(0.0, moved(before, all, same, less, gone, 100_000));
    }

    @Test
    void aMemberLeavingAMaglevTableMovesFewOfTheOthers() {
        List<String> all = keys(10);
        List<String> less = new ArrayList<>(all);
        String gone = less.remove(3);
        HashTable before = new HashTable.Maglev(all, ones(10), 65537);
        HashTable after = new HashTable.Maglev(less, ones(9), 65537);
        double moved = moved(before, all, after, less, gone, 100_000);
        assertTrue(moved < 0.05, "moved " + moved);
    }

    @Test
    void theFallbackMovesOnlyTheRequestsOfTheMemberLeftOut() {
        HashTable table = new HashTable.Maglev(keys(5), ones(5), 251);
        int[] weights = ones(5);
        int[] all = {0, 1, 2, 3, 4};
        int[] without2 = {0, 1, 3, 4};
        SplittableRandom random = new SplittableRandom(3);
        int[] hits = new int[5];
        for (int i = 0; i < 50_000; i++) {
            long h = random.nextLong();
            int a = table.fallback(h, all, 5, weights);
            int b = table.fallback(h, without2, 4, weights);
            hits[a]++;
            if (a != 2) assertEquals(a, b, "a request not on member 2 stays");
            assertTrue(b != 2);
        }
        for (int i = 0; i < 5; i++) assertEquals(0.2, hits[i] / 50_000.0, 0.02, java.util.Arrays.toString(hits));
        // Weighted: member 4 three times as many.
        int[] heavy = {1, 1, 1, 1, 3};
        int[] heavyHits = new int[5];
        for (int i = 0; i < 70_000; i++) heavyHits[table.fallback(random.nextLong(), all, 5, heavy)]++;
        assertEquals(3 / 7.0, heavyHits[4] / 70_000.0, 0.02, java.util.Arrays.toString(heavyHits));
    }
}

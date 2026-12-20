package org.microproxy.impl;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.Set;
import java.util.Deque;
import java.util.List;
import java.util.function.Predicate;
import org.junit.jupiter.api.Test;
import org.microproxy.UpstreamCluster;
import org.microproxy.UpstreamCluster.LoadBalancing;

/** How a cluster picks its endpoints ({@link ClusterBalancer}), with the random choices given by the test. */
class ClusterBalancerTest {

    private static final Predicate<String> ALL = e -> true;

    /** The random numbers to hand out, and the bounds they were asked for. */
    private final Deque<Integer> numbers = new ArrayDeque<>();
    private final List<Integer> bounds = new ArrayList<>();

    private ClusterBalancer balancer(LoadBalancing policy, int... weights) {
        UpstreamCluster.Builder b = UpstreamCluster.builder("c", "http").loadBalancing(policy);
        for (int i = 0; i < weights.length; i++) b.endpoint("e" + i, 80, weights[i]);
        return new ClusterBalancer(b.build(), bound -> {
            bounds.add(Math.toIntExact(bound));
            return numbers.remove();
        });
    }

    private static int pick(ClusterBalancer b, Predicate<String> inService, int... tried) {
        Set<String> set = new HashSet<>();
        for (int t : tried) set.add("e" + t + ":80");
        try (ClusterBalancer.Lease lease = b.pick(set, inService)) {
            return lease.index();
        }
    }

    private static String picks(ClusterBalancer b, int n, Predicate<String> inService) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < n; i++) sb.append(pick(b, inService));
        return sb.toString();
    }

    private static int pickByHash(ClusterBalancer b, long hash, Predicate<String> inService, int... tried) {
        Set<String> set = new HashSet<>();
        for (int t : tried) set.add("e" + t + ":80");
        try (ClusterBalancer.Lease lease = b.pick(set, inService, hash, true)) {
            return lease.index();
        }
    }

    /**
     * The member a hash falls to is picked as any pick is: when healthy, or in panic (and the pick
     * counted then), and otherwise another by the same hash.
     */
    /**
     * A member the hash falls to that is out of service is asked once in a pick: the walk to another
     * does not ask again, which could answer otherwise (a chained proxy manager is asked each time).
     */
    @Test
    void theMemberAHashFallsToIsAskedOnceWhetherItIsInService() {
        UpstreamCluster.Builder c = UpstreamCluster.builder("c", "http").loadBalancing(LoadBalancing.MAGLEV);
        for (int i = 0; i < 4; i++) c.endpoint("e" + i, 80);
        ClusterBalancer b = new ClusterBalancer(c.build(), bound -> 0);
        long hash = 0x9E3779B97F4A7C15L;
        int at = b.table().member(hash);
        String key = "e" + at + ":80";
        java.util.Map<String, Integer> asked = new java.util.HashMap<>();
        // (Out of service the first time it is asked, in service after.)
        int picked = pickByHash(b, hash, k -> asked.merge(k, 1, Integer::sum) > 1 || !k.equals(key));
        assertNotEquals(at, picked);
        assertEquals(1, asked.get(key), "asked " + asked);
    }

    @Test
    void theMemberAHashFallsToIsPickedByItsHealthAsAnyIs() {
        UpstreamCluster.Builder c = UpstreamCluster.builder("c", "http").loadBalancing(LoadBalancing.MAGLEV)
                .healthCheck(UpstreamCluster.HealthCheck.http("/h"));
        for (int i = 0; i < 4; i++) c.endpoint("e" + i, 80);
        ClusterBalancer b = new ClusterBalancer(c.build(), bound -> 0);
        long hash = 0x9E3779B97F4A7C15L;
        int at = b.table().member(hash);
        for (ClusterBalancer.Member m : b.members()) m.health().healthy = true;
        assertEquals(at, pickByHash(b, hash, ALL));
        assertEquals(0, b.panics());
        // (Only it healthy: one of four, panic; it is picked, and the pick counted.)
        for (ClusterBalancer.Member m : b.members()) m.health().healthy = false;
        b.members().get(at).health().healthy = true;
        assertEquals(at, pickByHash(b, hash, ALL));
        assertEquals(1, b.panics());
        // (It alone unhealthy: no panic, another by the same hash.)
        for (ClusterBalancer.Member m : b.members()) m.health().healthy = true;
        b.members().get(at).health().healthy = false;
        int other = pickByHash(b, hash, ALL);
        assertTrue(other != at, "another than " + at);
        assertEquals(1, b.panics());
        assertEquals(1, b.hashWalked());
        // (It ejected: another, as by the arrays.)
        b.members().get(at).health().healthy = true;
        String key = "e" + at + ":80";
        assertTrue(pickByHash(b, hash, e -> !e.equals(key)) != at);
        assertEquals(at, pickByHash(b, hash, ALL, other), "a member tried is not where it goes while it is not");
    }

    @Test
    void aClusterThatHashesSendsAHashToItsMemberEveryTime() {
        for (LoadBalancing policy : new LoadBalancing[] {LoadBalancing.RING_HASH, LoadBalancing.MAGLEV}) {
            ClusterBalancer b = balancer(policy, 1, 1, 1, 1);
            for (long h = 0; h < 200; h++) {
                long hash = h * 0x9E3779B97F4A7C15L;
                int member = b.table().member(hash);
                assertEquals(member, pickByHash(b, hash, ALL), policy + " " + h);
                assertEquals(member, pickByHash(b, hash, ALL), policy + " " + h + " again");
            }
            assertEquals(0, b.hashWalked());
            assertTrue(bounds.isEmpty(), "no draw");
        }
    }

    @Test
    void aHashWhoseMemberIsOutOrTriedGoesToTheSameOtherEveryTime() {
        for (LoadBalancing policy : new LoadBalancing[] {LoadBalancing.RING_HASH, LoadBalancing.MAGLEV}) {
            ClusterBalancer b = balancer(policy, 1, 1, 1, 1);
            for (long h = 0; h < 200; h++) {
                long hash = h * 0x9E3779B97F4A7C15L;
                int member = b.table().member(hash);
                String key = "e" + member + ":80";
                int out = pickByHash(b, hash, e -> !e.equals(key));
                assertTrue(out != member);
                assertEquals(out, pickByHash(b, hash, e -> !e.equals(key)));
                // Tried: another while there is one; the same as when out.
                assertEquals(out, pickByHash(b, hash, ALL, member));
                // All tried: the member again.
                assertEquals(member, pickByHash(b, hash, ALL, 0, 1, 2, 3));
            }
            assertEquals(600, b.hashWalked());
        }
    }

    @Test
    void aRequestWithoutAHashIsDrawnAtRandomByWeight() {
        ClusterBalancer b = balancer(LoadBalancing.MAGLEV, 1, 3);
        numbers.add(0);
        numbers.add(1);
        try (ClusterBalancer.Lease lease = b.pick(Set.of(), ALL, 0, false)) {
            assertEquals(0, lease.index());
        }
        try (ClusterBalancer.Lease lease = b.pick(Set.of(), ALL, 0, false)) {
            assertEquals(1, lease.index());
        }
        assertEquals(List.of(4, 4), bounds);
        assertEquals(2, b.hashRandom());
    }

    @Test
    void weightsMayAddUpPastAnInt() {
        UpstreamCluster.Builder b = UpstreamCluster.builder("c", "http").loadBalancing(LoadBalancing.RANDOM);
        for (int i = 0; i < 2_200; i++) b.endpoint("e" + i, 80, UpstreamCluster.MAX_WEIGHT);
        assertEquals(2_199, pick(new ClusterBalancer(b.build(), bound -> bound - 1), ALL));
        assertEquals(1_100, pick(new ClusterBalancer(b.build(), bound -> bound / 2), ALL));
    }

    /** A cluster of checked members, healthy as {@code healthy} says, with the panic threshold {@code panic} (null: the default). */
    private static ClusterBalancer checked(Integer panic, boolean... healthy) {
        UpstreamCluster.Builder b = UpstreamCluster.builder("c", "http")
                .healthCheck(UpstreamCluster.HealthCheck.http("/h"));
        if (panic != null) b.healthyPanicThreshold(panic);
        for (int i = 0; i < healthy.length; i++) b.endpoint("e" + i, 80);
        ClusterBalancer balancer = new ClusterBalancer(b.build(), bound -> 0);
        for (int i = 0; i < healthy.length; i++) balancer.members().get(i).health().healthy = healthy[i];
        return balancer;
    }

    @Test
    void onlyHealthyMembersArePicked() {
        ClusterBalancer b = checked(null, true, false, true);
        assertEquals("020202", picks(b, 6, ALL));
        assertEquals(0, b.panics());
        assertEquals(2, b.healthy());
        assertEquals("2", picks(b, 1, e -> !e.equals("e0:80")), "nor one ejected");
    }

    @Test
    void belowThePanicThresholdHealthIsIgnored() {
        // One of three is 33%, below the default 50: every member is picked, and the picks counted.
        ClusterBalancer b = checked(null, false, true, false);
        assertEquals("012012", picks(b, 6, ALL));
        assertEquals(6, b.panics());
        assertNull(b.pick(Set.of(), e -> false), "outlier ejection still counts in panic");
        assertEquals(6, b.panics(), "a request that finds no member in service is no panic pick");
        // Two of four is 50%, not below it.
        ClusterBalancer half = checked(null, true, false, true, false);
        assertEquals("0202", picks(half, 4, ALL));
        assertEquals(0, half.panics());
        // Above a threshold of 60, two of three healthy is enough; at 70 it is panic.
        assertEquals("0202", picks(checked(60, true, false, true), 4, ALL));
        assertEquals("0120", picks(checked(70, true, false, true), 4, ALL));
    }

    /**
     * Whether a member picked may still be picked, as a stale connection's retry asks: one of the
     * members, and healthy unless in panic.
     */
    @Test
    void aMemberIsEligibleWhileThereAndHealthyOrInPanic() {
        ClusterBalancer b = checked(null, true, false, true);
        assertTrue(b.eligible(b.members().get(0)));
        assertFalse(b.eligible(b.members().get(1)), "unhealthy");
        // (One of three healthy: panic, every member is.)
        b.members().get(2).health().healthy = false;
        assertTrue(b.eligible(b.members().get(1)), "in panic");
        assertEquals(0, b.panics(), "asking is not picking");
        ClusterBalancer.Member gone = new ClusterBalancer.Member(
                new org.microproxy.ReverseProxyMode("http", "e9", 80), null, 1, new java.util.concurrent.atomic.AtomicInteger());
        assertFalse(b.eligible(gone), "no member");
        ClusterBalancer unchecked = new ClusterBalancer(UpstreamCluster.builder("u", "http").endpoint("e0", 80).build(),
                bound -> 0);
        assertTrue(unchecked.eligible(unchecked.members().getFirst()));
    }

    @Test
    void aPanicThresholdOfZeroNeverPanics() {
        ClusterBalancer b = checked(0, false, false, false);
        assertNull(b.pick(Set.of(), ALL), "no healthy member: none is picked");
        assertEquals(0, b.panics());
        assertEquals("2", picks(checked(0, false, false, true), 1, ALL));
    }

    @Test
    void healthCarriesAcrossSnapshotsAndANewMemberIsPending() {
        ClusterBalancer b = new ClusterBalancer(UpstreamCluster.parse(
                "c=http://web.test:80 discovery:strict_dns health_check:type=tcp"), bound -> 0);
        org.microproxy.ReverseProxyMode one = new org.microproxy.ReverseProxyMode("http", "10.0.0.1", 80);
        org.microproxy.ReverseProxyMode two = new org.microproxy.ReverseProxyMode("http", "10.0.0.2", 80);
        b.replace(List.of(new ClusterBalancer.Member(one, "web.test", 1, new java.util.concurrent.atomic.AtomicInteger())));
        ClusterBalancer.Health health = b.members().getFirst().health();
        assertTrue(health.pending);
        health.healthy = true;
        b.replace(List.of(new ClusterBalancer.Member(one, "web.test", 2, new java.util.concurrent.atomic.AtomicInteger()),
                new ClusterBalancer.Member(two, "web.test", 2, new java.util.concurrent.atomic.AtomicInteger())));
        assertSame(health, b.members().getFirst().health(), "the member that stays keeps its health");
        assertTrue(b.members().get(1).health().pending);
        assertFalse(b.members().get(1).health().healthy);
        assertTrue(b.hasHealth(health));
        assertFalse(b.hasHealth(new ClusterBalancer.Health()));
    }

    @Test
    void aClusterWithoutChecksHasNoHealth() {
        ClusterBalancer b = balancer(LoadBalancing.ROUND_ROBIN, 1, 1);
        assertNull(b.members().getFirst().health());
        assertEquals(2, b.healthy());
        assertEquals("0101", picks(b, 4, ALL));
    }

    @Test
    void roundRobinTakesTurns() {
        assertEquals("012012", picks(balancer(LoadBalancing.ROUND_ROBIN, 1, 1, 1), 6, ALL));
    }

    @Test
    void roundRobinSpreadsTurnsByWeight() {
        // (nginx's example: 5, 1, 1 without five of the first in a row.)
        assertEquals("00102000010200", picks(balancer(LoadBalancing.ROUND_ROBIN, 5, 1, 1), 14, ALL));
    }

    @Test
    void anEndpointOutOfServiceIsPassedOver() {
        ClusterBalancer b = balancer(LoadBalancing.ROUND_ROBIN, 1, 1, 1);
        assertEquals("0202", picks(b, 4, e -> !e.equals("e1:80")));
        assertNull(b.pick(Set.of(), e -> false), "none in service");
    }

    @Test
    void anEndpointNotTriedYetIsPreferredAndATriedOneBetterThanNone() {
        ClusterBalancer b = balancer(LoadBalancing.ROUND_ROBIN, 100, 1, 1);
        assertEquals(1, pick(b, ALL, 0));
        assertEquals(2, pick(b, ALL, 0, 1));
        assertEquals(0, pick(b, ALL, 0, 1, 2), "all were tried: by turn again");
        assertEquals(1, pick(b, e -> e.equals("e1:80"), 1), "tried, but the only one in service");
    }

    @Test
    void randomDrawsByWeight() {
        ClusterBalancer b = balancer(LoadBalancing.RANDOM, 2, 1, 3);
        numbers.addAll(List.of(0, 1, 2, 3, 4, 5));
        assertEquals("001222", picks(b, 6, ALL));
        assertEquals(List.of(6, 6, 6, 6, 6, 6), bounds);
        // Without the first, the others' weights are the whole.
        bounds.clear();
        numbers.addAll(List.of(0, 1));
        assertEquals("12", picks(b, 2, e -> !e.equals("e0:80")));
        assertEquals(List.of(4, 4), bounds);
    }

    @Test
    void leastRequestTakesTheLessBusyOfTwoDrawn() {
        ClusterBalancer b = balancer(LoadBalancing.LEAST_REQUEST, 1, 1, 1);
        numbers.addAll(List.of(0, 0));
        ClusterBalancer.Lease held = b.pick(Set.of(), ALL);
        assertEquals(0, held.index(), "idle both: the first drawn");
        assertEquals(1, b.active(0));
        // Draws 0 (busy) and then, of the other two, 1 (idle).
        numbers.addAll(List.of(0, 0));
        assertEquals(1, pick(b, ALL));
        // The second draw never takes the first's endpoint again.
        assertEquals(List.of(3, 2, 3, 2), bounds);
        held.close();
        held.close();
        assertEquals(0, b.active(0), "closing twice gives back one");
        numbers.addAll(List.of(0, 0));
        assertEquals(0, pick(b, ALL), "idle again");
    }

    @Test
    void leastRequestWeighsTheRequestsInProgress() {
        ClusterBalancer b = balancer(LoadBalancing.LEAST_REQUEST, 1, 3);
        Predicate<String> second = e -> e.equals("e1:80");
        ClusterBalancer.Lease one = b.pick(Set.of(), second);
        ClusterBalancer.Lease two = b.pick(Set.of(), second);
        ClusterBalancer.Lease other = b.pick(Set.of(), e -> e.equals("e0:80"));
        // Two for a weight of 3 is less than one for a weight of 1.
        numbers.addAll(List.of(0, 0));
        assertEquals(1, pick(b, ALL));
        ClusterBalancer.Lease three = b.pick(Set.of(), second);
        // Three for 3 is as much as one for 1: the first drawn.
        numbers.addAll(List.of(0, 0));
        assertEquals(0, pick(b, ALL));
        for (ClusterBalancer.Lease l : List.of(one, two, three, other)) l.close();
        assertEquals(0, b.active(0) + b.active(1));
    }
}

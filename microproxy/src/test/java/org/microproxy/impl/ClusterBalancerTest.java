package org.microproxy.impl;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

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

    @Test
    void weightsMayAddUpPastAnInt() {
        UpstreamCluster.Builder b = UpstreamCluster.builder("c", "http").loadBalancing(LoadBalancing.RANDOM);
        for (int i = 0; i < 2_200; i++) b.endpoint("e" + i, 80, UpstreamCluster.MAX_WEIGHT);
        assertEquals(2_199, pick(new ClusterBalancer(b.build(), bound -> bound - 1), ALL));
        assertEquals(1_100, pick(new ClusterBalancer(b.build(), bound -> bound / 2), ALL));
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

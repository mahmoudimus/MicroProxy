package org.microproxy.impl;

import java.util.ArrayList;
import java.util.BitSet;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.Predicate;
import org.microproxy.ReverseProxyMode;
import org.microproxy.UpstreamCluster;

/**
 * Picks the endpoint of each request to an {@link UpstreamCluster}, by its {@link
 * UpstreamCluster.LoadBalancing}, and counts the requests each endpoint has in progress. One per
 * cluster and proxy, shared by the routes that name the cluster. Thread-safe.
 */
final class ClusterBalancer {

    /** Where random choices come from; tests replace it. */
    @FunctionalInterface
    interface Random {
        /** A number from 0 to {@code bound - 1}. */
        long next(long bound);
    }

    /** A request's hold on its endpoint, counted there until it is closed (once; closing again does nothing). */
    final class Lease implements AutoCloseable {
        private final int index;
        private boolean closed;

        private Lease(int index) {
            this.index = index;
            active[index].incrementAndGet();
        }

        int index() {
            return index;
        }

        /** The endpoint, as a reverse proxy's single upstream is described. */
        ReverseProxyMode endpoint() {
            return endpoints.get(index);
        }

        @Override
        public void close() {
            if (closed) return;
            closed = true;
            active[index].decrementAndGet();
        }
    }

    private final UpstreamCluster cluster;
    private final List<ReverseProxyMode> endpoints;
    private final List<String> hostsAndPorts;
    private final int[] weights;
    private final AtomicInteger[] active;
    private final Random random;
    /** Guards {@link #credit}. */
    private final ReentrantLock turn = new ReentrantLock();
    /** Round robin's credit of each endpoint: the one with the most goes next. */
    private final long[] credit;
    /** Consistent-hashing table for {@code RING_HASH} or {@code MAGLEV} with &gt; 1 endpoint; null otherwise. */
    private final ConsistentHashTable consistentHash;

    ClusterBalancer(UpstreamCluster cluster, Random random) {
        this.cluster = cluster;
        this.random = random;
        List<ReverseProxyMode> modes = new ArrayList<>();
        for (UpstreamCluster.Endpoint e : cluster.endpoints()) {
            modes.add(new ReverseProxyMode(cluster.scheme(), e.host(), e.port()));
        }
        this.endpoints = List.copyOf(modes);
        this.hostsAndPorts = endpoints.stream().map(ReverseProxyMode::hostAndPort).toList();
        int n = endpoints.size();
        this.weights = cluster.endpoints().stream().mapToInt(UpstreamCluster.Endpoint::weight).toArray();
        this.active = new AtomicInteger[n];
        for (int i = 0; i < n; i++) active[i] = new AtomicInteger();
        this.credit = new long[n];
        this.consistentHash = n > 1 ? switch (cluster.loadBalancing()) {
            case RING_HASH -> ConsistentHashTable.ringHash(hostsAndPorts, weights, cluster.minimumRingSize(),
                    cluster.maximumRingSize());
            case MAGLEV -> ConsistentHashTable.maglev(hostsAndPorts, weights, cluster.maglevTableSize());
            default -> null;
        } : null;
    }

    String name() {
        return cluster.name();
    }

    /** Whether this cluster routes by a per-request hash ({@code RING_HASH} or {@code MAGLEV}). */
    boolean hashing() {
        return cluster.loadBalancing().hashing();
    }

    /** The consistent-hashing table, or null when not hashing or only one endpoint. */
    ConsistentHashTable consistentHash() {
        return consistentHash;
    }

    /** The endpoints as {@code host:port}: the group outlier detection's {@code max_ejection_percent} is of. */
    List<String> hostsAndPorts() {
        return hostsAndPorts;
    }

    /** How many requests the endpoint {@code index} has in progress. */
    int active(int index) {
        return active[index].get();
    }

    /**
     * Picks an endpoint among those {@code inService} accepts (by {@code host:port}), and of them
     * one not in {@code tried} if there is one.
     *
     * @return the request's hold on it, or null when none is in service
     */
    Lease pick(BitSet tried, Predicate<String> inService) {
        return pick(tried, inService, 0L);
    }

    /**
     * Picks an endpoint as {@link #pick(BitSet, Predicate)} does, using {@code hash} when this
     * cluster uses {@code RING_HASH} or {@code MAGLEV}.
     */
    Lease pick(BitSet tried, Predicate<String> inService, long hash) {
        if (cluster.loadBalancing().hashing()) {
            if (endpoints.size() == 1) {
                return inService.test(hostsAndPorts.getFirst()) ? new Lease(0) : null;
            }
            int chosen = consistentHash.pick(hash, tried, inService, hostsAndPorts);
            return chosen < 0 ? null : new Lease(chosen);
        }
        int n = endpoints.size();
        int[] fresh = new int[n];
        int[] again = new int[n];
        int freshCount = 0;
        int againCount = 0;
        for (int i = 0; i < n; i++) {
            if (!inService.test(hostsAndPorts.get(i))) continue;
            if (tried.get(i)) again[againCount++] = i;
            else fresh[freshCount++] = i;
        }
        int[] from = freshCount > 0 ? fresh : again;
        int count = freshCount > 0 ? freshCount : againCount;
        if (count == 0) return null;
        return new Lease(count == 1 ? from[0] : switch (cluster.loadBalancing()) {
            case ROUND_ROBIN -> next(from, count);
            case RANDOM -> draw(from, count, -1);
            case LEAST_REQUEST -> {
                int a = draw(from, count, -1);
                int b = draw(from, count, a);
                // (active/weight compared without dividing; on a tie the first drawn, so idle endpoints share by weight.)
                yield (long) active[b].get() * weights[a] < (long) active[a].get() * weights[b] ? b : a;
            }
            case RING_HASH, MAGLEV -> throw new AssertionError();
        });
    }

    /** Smooth weighted round robin: every endpoint gains its weight, and the richest pays for all. */
    private int next(int[] from, int count) {
        turn.lock();
        try {
            long total = 0;
            int best = -1;
            for (int i = 0; i < count; i++) {
                int e = from[i];
                credit[e] += weights[e];
                total += weights[e];
                if (best < 0 || credit[e] > credit[best]) best = e;
            }
            credit[best] -= total;
            return best;
        } finally {
            turn.unlock();
        }
    }

    /** An endpoint of {@code from} drawn by weight, other than {@code except} (-1 for none). */
    private int draw(int[] from, int count, int except) {
        long total = 0;
        for (int i = 0; i < count; i++) {
            if (from[i] != except) total += weights[from[i]];
        }
        long at = random.next(total);
        int last = -1;
        for (int i = 0; i < count; i++) {
            if (from[i] == except) continue;
            last = from[i];
            at -= weights[last];
            if (at < 0) return last;
        }
        return last;
    }
}

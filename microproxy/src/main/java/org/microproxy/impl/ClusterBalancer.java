package org.microproxy.impl;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.Predicate;
import org.microproxy.ReverseProxyMode;
import org.microproxy.UpstreamCluster;

/**
 * Picks the member of each request to an {@link UpstreamCluster}, by its {@link
 * UpstreamCluster.LoadBalancing}, and counts the requests each member has in progress. One per
 * cluster and proxy, shared by the routes that name the cluster. Thread-safe.
 *
 * <p>The members are a snapshot: a static cluster's endpoints, set once; a {@link
 * UpstreamCluster.Discovery#STRICT_DNS} cluster's addresses, none until its names are first
 * looked up, and replaced by each lookup that answers another set ({@link #replace}) with one
 * volatile write. A request holds the member it leased whatever replaces it.
 */
final class ClusterBalancer {

    /** Where random choices come from; tests replace it. */
    @FunctionalInterface
    interface Random {
        /** A number from 0 to {@code bound - 1}. */
        long next(long bound);
    }

    /**
     * One server a request may go to: an endpoint, or one of the addresses a strict DNS endpoint's
     * name has.
     *
     * @param mode where the connection goes, as a reverse proxy's single upstream is described:
     *     its host is the address for a looked-up name
     * @param name the endpoint's name, when {@code mode} is an address it was looked up to: what
     *     the requests carry (the {@code Host} header, the TLS server name); null for an endpoint as
     *     it was given
     * @param weight its share
     * @param active the requests in progress to it, kept across snapshots
     */
    record Member(ReverseProxyMode mode, String name, int weight, AtomicInteger active) {

        Member {
            Objects.requireNonNull(mode, "mode");
            Objects.requireNonNull(active, "active");
        }

        /** {@return its {@code host:port}: what it is known by (circuit breakers, outlier detection, stats, the pool)} */
        String key() {
            return mode.hostAndPort();
        }

        /** {@return as the requests to it name their server: the endpoint by its name} */
        ReverseProxyMode named() {
            return name == null ? mode : new ReverseProxyMode(mode.scheme(), name, mode.port());
        }

        /** Whether {@code other} is the same member, but for its count of requests. */
        boolean same(Member other) {
            return mode.equals(other.mode) && Objects.equals(name, other.name) && weight == other.weight;
        }
    }

    /** The members at one time, and round robin's credit of each: replaced whole. */
    private static final class Members {
        final List<Member> list;
        final List<String> keys;
        final Set<String> keySet;
        final long[] credit;

        Members(List<Member> list) {
            this.list = List.copyOf(list);
            this.keys = this.list.stream().map(Member::key).toList();
            this.keySet = Set.copyOf(keys);
            this.credit = new long[list.size()];
        }
    }

    /** A request's hold on its member, counted there until it is closed (once; closing again does nothing). */
    final class Lease implements AutoCloseable {
        private final int index;
        private final Member member;
        private boolean closed;

        private Lease(Members of, int index) {
            this.index = index;
            this.member = of.list.get(index);
            member.active().incrementAndGet();
        }

        /** {@return its place among the members it was picked from} */
        int index() {
            return index;
        }

        Member member() {
            return member;
        }

        /** The member, as a reverse proxy's single upstream is described. */
        ReverseProxyMode endpoint() {
            return member.mode();
        }

        @Override
        public void close() {
            if (closed) return;
            closed = true;
            member.active().decrementAndGet();
        }
    }

    private final UpstreamCluster cluster;
    private final Random random;
    /** Guards the credit of {@link #members}. */
    private final ReentrantLock turn = new ReentrantLock();
    /** Read once per pick, written once per change. */
    private volatile Members members;

    ClusterBalancer(UpstreamCluster cluster, Random random) {
        this.cluster = cluster;
        this.random = random;
        List<Member> list = new ArrayList<>();
        if (cluster.discovery() == UpstreamCluster.Discovery.STATIC) {
            for (UpstreamCluster.Endpoint e : cluster.endpoints()) {
                list.add(new Member(new ReverseProxyMode(cluster.scheme(), e.host(), e.port()), null, e.weight(),
                        new AtomicInteger()));
            }
        }
        this.members = new Members(list);
    }

    String name() {
        return cluster.name();
    }

    /** {@return the cluster, for its own settings} */
    UpstreamCluster cluster() {
        return cluster;
    }

    /** The members as {@code host:port}: the group outlier detection's {@code max_ejection_percent} is of. */
    List<String> hostsAndPorts() {
        return members.keys;
    }

    /** Whether {@code hostAndPort} is a member now. */
    boolean has(String hostAndPort) {
        return members.keySet.contains(hostAndPort);
    }

    /** The members now. */
    List<Member> members() {
        return members.list;
    }

    /** How many requests the member {@code index} has in progress. */
    int active(int index) {
        return members.list.get(index).active().get();
    }

    /**
     * Makes {@code next} the members, unless they are the same as now (in the same order): a
     * member that stays keeps its count of requests in progress.
     *
     * @param next the members, whose counts are replaced
     * @return whether they changed
     */
    boolean replace(List<Member> next) {
        Members now = members;
        if (now.list.size() == next.size()) {
            boolean same = true;
            for (int i = 0; i < next.size() && same; i++) same = now.list.get(i).same(next.get(i));
            if (same) return false;
        }
        Map<String, AtomicInteger> counts = new HashMap<>();
        for (Member m : now.list) counts.put(m.key(), m.active());
        List<Member> list = new ArrayList<>(next.size());
        for (Member m : next) {
            AtomicInteger active = counts.get(m.key());
            list.add(active == null ? m : new Member(m.mode(), m.name(), m.weight(), active));
        }
        members = new Members(list);
        return true;
    }

    /**
     * Picks a member among those {@code inService} accepts (by {@code host:port}), and of them one
     * not in {@code tried} (by {@code host:port}) if there is one.
     *
     * @return the request's hold on it, or null when none is in service
     */
    Lease pick(Set<String> tried, Predicate<String> inService) {
        Members m = members;
        int n = m.list.size();
        int[] fresh = new int[n];
        int[] again = new int[n];
        int freshCount = 0;
        int againCount = 0;
        for (int i = 0; i < n; i++) {
            String key = m.keys.get(i);
            if (!inService.test(key)) continue;
            if (tried.contains(key)) again[againCount++] = i;
            else fresh[freshCount++] = i;
        }
        int[] from = freshCount > 0 ? fresh : again;
        int count = freshCount > 0 ? freshCount : againCount;
        if (count == 0) return null;
        return new Lease(m, count == 1 ? from[0] : switch (cluster.loadBalancing()) {
            case ROUND_ROBIN -> next(m, from, count);
            case RANDOM -> draw(m, from, count, -1);
            case LEAST_REQUEST -> {
                int a = draw(m, from, count, -1);
                int b = draw(m, from, count, a);
                // (active/weight compared without dividing; on a tie the first drawn, so idle members share by weight.)
                Member ma = m.list.get(a);
                Member mb = m.list.get(b);
                yield (long) mb.active().get() * ma.weight() < (long) ma.active().get() * mb.weight() ? b : a;
            }
        });
    }

    /** Smooth weighted round robin: every member gains its weight, and the richest pays for all. */
    private int next(Members m, int[] from, int count) {
        turn.lock();
        try {
            long[] credit = m.credit;
            long total = 0;
            int best = -1;
            for (int i = 0; i < count; i++) {
                int e = from[i];
                int weight = m.list.get(e).weight();
                credit[e] += weight;
                total += weight;
                if (best < 0 || credit[e] > credit[best]) best = e;
            }
            credit[best] -= total;
            return best;
        } finally {
            turn.unlock();
        }
    }

    /** A member of {@code from} drawn by weight, other than {@code except} (-1 for none). */
    private int draw(Members m, int[] from, int count, int except) {
        long total = 0;
        for (int i = 0; i < count; i++) {
            if (from[i] != except) total += m.list.get(from[i]).weight();
        }
        long at = random.next(total);
        int last = -1;
        for (int i = 0; i < count; i++) {
            if (from[i] == except) continue;
            last = from[i];
            at -= m.list.get(last).weight();
            if (at < 0) return last;
        }
        return last;
    }
}

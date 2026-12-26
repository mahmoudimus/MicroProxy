package org.microproxy.impl;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.LongAdder;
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
 *
 * <p>In a cluster with a {@linkplain UpstreamCluster#healthCheck() health check}, only the healthy
 * members are picked ({@link Health}), unless fewer than the {@linkplain
 * UpstreamCluster#healthyPanicThreshold() panic threshold} are: then health is ignored.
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
     * @param health what its health checks found, kept across snapshots; null in a cluster without
     *     checks
     */
    record Member(ReverseProxyMode mode, String name, int weight, AtomicInteger active, Health health) {

        Member {
            Objects.requireNonNull(mode, "mode");
            Objects.requireNonNull(active, "active");
        }

        /** A member without health (given one by the balancer whose cluster has checks). */
        Member(ReverseProxyMode mode, String name, int weight, AtomicInteger active) {
            this(mode, name, weight, active, null);
        }

        /** Whether it may be picked, by its health alone. */
        boolean healthy() {
            return health == null || health.healthy;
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

    /**
     * A member's health, as its active health checks find it ({@link ClusterHealth}). It starts
     * unhealthy and pending, until its first check.
     */
    static final class Health {
        /** Whether it takes requests. */
        volatile boolean healthy;
        /** Not yet checked. */
        volatile boolean pending = true;
        /** Why its last check failed; null if it passed. */
        volatile String lastFailure;
        /** Failed checks in a row while healthy, passed ones while not: the check in progress's alone. */
        volatile int failures;
        volatile int passes;
        /** A check is in progress. */
        final AtomicBoolean checking = new AtomicBoolean();
        /** Its checks have been started. */
        final AtomicBoolean scheduled = new AtomicBoolean();
        /** Counted down when its first check ends, or cannot start ({@link ClusterHealth#start} waits for it). */
        final java.util.concurrent.CountDownLatch firstDone = new java.util.concurrent.CountDownLatch(1);
        /** It is no member's any more: its checks end ({@link ClusterHealth#joined}). */
        volatile boolean retired;
        /** The thread of its check in progress (or waiting for room), interrupted when it is retired; null for none. */
        volatile Thread thread;
        /**
         * Held while its next check is planned, or taken away as its member or its cluster goes: so that each check in the timer is
         * {@link #next}, or is none of a member's. And while a verdict is given on it, or it is handed on ({@link #handOn}): the
         * next cluster knows a verdict, or it is none.
         */
        final ReentrantLock planning = new ReentrantLock();
        /** Its next check, cancelled when it is retired; null before the first is scheduled. */
        volatile java.util.concurrent.ScheduledFuture<?> next;

        /**
         * {@return one that begins as this is now, for a cluster that takes the member over} Nothing is planned for it yet; it has
         * had its first check if there is a verdict. No more verdicts are given on this one.
         */
        Health handOn() {
            Health h = new Health();
            planning.lock();
            try {
                retired = true;
                h.healthy = healthy;
                h.pending = pending;
                h.lastFailure = lastFailure;
                h.failures = failures;
                h.passes = passes;
            } finally {
                planning.unlock();
            }
            if (!h.pending) {
                h.scheduled.set(true);
                h.firstDone.countDown();
            }
            return h;
        }

        /**
         * Envoy's {@code health_flags} for it: {@code healthy}, {@code /failed_active_hc}, with
         * {@code /pending_active_hc} before its first check.
         */
        String flags() {
            if (healthy) return "healthy";
            return pending ? "/failed_active_hc/pending_active_hc" : "/failed_active_hc";
        }
    }

    /**
     * The members at one time, round robin's credit of each, and, in a cluster that balances by
     * hash, their table ({@link HashTable}), built with them: replaced whole.
     */
    private static final class Members {
        final List<Member> list;
        final List<String> keys;
        final Set<String> keySet;
        final long[] credit;
        final int[] weights;
        /** Null unless the cluster balances by hash and has members. */
        final HashTable table;

        /** The same members, who have another health each: all that goes by who they are stays. */
        Members(Members as, List<Member> list) {
            this.list = List.copyOf(list);
            this.keys = as.keys;
            this.keySet = as.keySet;
            this.credit = as.credit;
            this.weights = as.weights;
            this.table = as.table;
        }

        Members(List<Member> list, UpstreamCluster cluster) {
            this.list = List.copyOf(list);
            this.keys = this.list.stream().map(Member::key).toList();
            this.keySet = Set.copyOf(keys);
            this.credit = new long[list.size()];
            this.weights = this.list.stream().mapToInt(Member::weight).toArray();
            this.table = this.list.isEmpty() ? null : switch (cluster.loadBalancing()) {
                case RING_HASH -> new HashTable.Ring(keys, weights, cluster.minimumRingSize(), cluster.maximumRingSize());
                case MAGLEV -> new HashTable.Maglev(keys, weights, cluster.maglevTableSize());
                default -> null;
            };
            int room = cluster.loadBalancing() == UpstreamCluster.LoadBalancing.RING_HASH ? cluster.maximumRingSize()
                    : cluster.maglevTableSize();
            if (table != null && this.list.size() > room) {
                // (A strict_dns cluster's names answering more addresses than there is room for: a static
                // cluster with as many endpoints is refused.)
                System.getLogger(ClusterBalancer.class.getName()).log(System.Logger.Level.WARNING, "the cluster "
                        + cluster.name() + " has " + this.list.size() + " members, more than its "
                        + (cluster.loadBalancing() == UpstreamCluster.LoadBalancing.RING_HASH ? "maximum ring size"
                                : "Maglev table size") + " (" + room + "): " + (this.list.size() - room)
                        + " or more of them take no request");
            }
        }
    }

    /** Picks made while too few members were healthy for health to count. */
    private final LongAdder panics;
    /** Picks by hash for requests with no hash: drawn at random. */
    private final LongAdder hashRandom;
    /** Picks by hash whose member could not be had, made among those that could ({@link HashTable#fallback}). */
    private final LongAdder hashWalked;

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
    /** Held while the members change ({@link #replace}), and while a check's verdict is acted on ({@link #whileMember}). */
    private final ReentrantLock changing = new ReentrantLock();

    ClusterBalancer(UpstreamCluster cluster, Random random) {
        this(cluster, random, null);
    }

    /**
     * @param before the cluster of that name as it was, or null: a member that stays keeps its count of requests in
     *     progress, and its health if it is checked as before
     */
    ClusterBalancer(UpstreamCluster cluster, Random random, ClusterBalancer before) {
        this.cluster = cluster;
        this.random = random;
        this.panics = before != null ? before.panics : new LongAdder();
        this.hashRandom = before != null ? before.hashRandom : new LongAdder();
        this.hashWalked = before != null ? before.hashWalked : new LongAdder();
        this.before = before;
        List<Member> list = new ArrayList<>();
        if (cluster.discovery() == UpstreamCluster.Discovery.STATIC) {
            for (UpstreamCluster.Endpoint e : cluster.endpoints()) {
                list.add(new Member(new ReverseProxyMode(cluster.scheme(), e.host(), e.port()), null, e.weight(),
                        new AtomicInteger()));
            }
        }
        this.members = new Members(keeping(list, List.of()), cluster);
    }

    /** The cluster of that name before a reload, until this one has members; null for none. */
    private ClusterBalancer before;

    /** {@code next}, with what is known of those that are among {@code now}, or were in {@link #before}. */
    private List<Member> keeping(List<Member> next, List<Member> now) {
        Map<String, Member> was = new HashMap<>();
        ClusterBalancer from = before;
        if (from != null) {
            boolean checkedAlike = from.cluster.scheme().equals(cluster.scheme())
                    && Objects.equals(from.cluster.healthCheck(), cluster.healthCheck());
            for (Member m : from.members.list) {
                was.put(m.key(), checkedAlike ? m : new Member(m.mode(), m.name(), m.weight(), m.active(), newHealth()));
            }
        }
        for (Member m : now) was.put(m.key(), m);
        List<Member> list = new ArrayList<>(next.size());
        for (Member m : next) {
            Member stays = was.get(m.key());
            list.add(stays != null ? new Member(m.mode(), m.name(), m.weight(), stays.active(), stays.health())
                    : new Member(m.mode(), m.name(), m.weight(), m.active(), newHealth()));
        }
        // (Not kept longer: a chain of reloads would keep them all.)
        if (!list.isEmpty()) before = null;
        return list;
    }

    String name() {
        return cluster.name();
    }

    /** A new member's health: pending, in a cluster with checks; none otherwise. */
    private Health newHealth() {
        return cluster.healthCheck() == null ? null : new Health();
    }

    /** {@return how many members are healthy now} */
    int healthy() {
        int n = 0;
        for (Member m : members.list) {
            if (m.healthy()) n++;
        }
        return n;
    }

    /** {@return the picks made while too few members were healthy for health to count} */
    long panics() {
        return panics.sum();
    }

    /** {@return the picks by hash for requests that had none} */
    long hashRandom() {
        return hashRandom.sum();
    }

    /** {@return the picks by hash whose member could not be had} */
    long hashWalked() {
        return hashWalked.sum();
    }

    /** {@return the members' table by hash now; null without one} */
    HashTable table() {
        return members.table;
    }

    /** Whether {@code health} is a member's now. */
    boolean hasHealth(Health health) {
        return member(health) != null;
    }

    /**
     * The member whose health {@code health} is now; null if none's. A strict DNS cluster's address
     * that another name answers now keeps its health, under that name.
     */
    Member member(Health health) {
        if (health == null) return null;
        for (Member m : members.list) {
            if (m.health() == health) return m;
        }
        return null;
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
     * member that stays keeps its count of requests in progress, and its health; a new one, in a
     * cluster with checks, is pending until its first check.
     *
     * @param next the members, whose counts are replaced
     * @return whether they changed
     */
    boolean replace(List<Member> next) {
        changing.lock();
        try {
            Members now = members;
            if (now.list.size() == next.size()) {
                boolean same = true;
                for (int i = 0; i < next.size() && same; i++) same = now.list.get(i).same(next.get(i));
                if (same) return false;
            }
            members = new Members(keeping(next, now.list), cluster);
            return true;
        } finally {
            changing.unlock();
        }
    }

    /**
     * Has each member whose health is not one of {@code own} begin with a copy of that ({@link Health#handOn}): the cluster before
     * this one may have the member still, be told that it left, or have a check of it in progress, and none of that is about this
     * one's.
     *
     * @return those that have another now
     */
    List<Member> ownHealths(Predicate<Health> own) {
        changing.lock();
        try {
            List<Member> list = new ArrayList<>(members.list.size());
            List<Member> made = new ArrayList<>();
            for (Member m : members.list) {
                if (m.health() != null && !own.test(m.health())) {
                    m = new Member(m.mode(), m.name(), m.weight(), m.active(), m.health().handOn());
                    made.add(m);
                }
                list.add(m);
            }
            if (!made.isEmpty()) members = new Members(members, list);
            return made;
        } finally {
            changing.unlock();
        }
    }

    /**
     * Runs {@code action} with the member whose health {@code health} is, if one's is, and with the
     * members kept as they are until it returns: what a check found is acted on for the member it
     * checked, not for another that came to have its address since.
     *
     * @return whether it ran
     */
    boolean whileMember(Health health, java.util.function.Consumer<Member> action) {
        changing.lock();
        try {
            Member m = member(health);
            if (m == null) return false;
            action.accept(m);
            return true;
        } finally {
            changing.unlock();
        }
    }

    /**
     * Whether {@code member} may be picked now by its health: it is one of the members, and the
     * cluster has no checks, the member is healthy, or the cluster is in panic (counted by {@link
     * #pick} alone).
     */
    boolean eligible(Member member) {
        Members m = members;
        Member now = null;
        for (Member candidate : m.list) {
            if (candidate.key().equals(member.key()) && Objects.equals(candidate.name(), member.name())) {
                now = candidate;
                break;
            }
        }
        if (now == null) return false;
        if (cluster.healthCheck() == null || now.healthy()) return true;
        int healthy = 0;
        for (Member candidate : m.list) {
            if (candidate.healthy()) healthy++;
        }
        return (long) healthy * 100 < (long) cluster.healthyPanicThreshold() * m.list.size();
    }

    /**
     * Picks a member among the healthy ones (all of them, in panic) that {@code inService} accepts
     * (by {@code host:port}), and of them one not in {@code tried} (by {@code host:port}) if there
     * is one. In panic, when fewer than the cluster's healthy panic threshold of its members are
     * healthy, health is ignored; the pick is counted ({@link #panics}).
     *
     * @return the request's hold on it, or null when none is in service
     */
    Lease pick(Set<String> tried, Predicate<String> inService) {
        return pick(tried, inService, 0, false);
    }

    /**
     * Picks a member as {@link #pick(Set, Predicate)} does; in a cluster that balances by hash,
     * the one {@code hash} falls to ({@link HashTable}) if it may be picked (and is not tried, while
     * another is not), else the one the same hash picks among those that may ({@link
     * HashTable#fallback}). Without a hash, one drawn at random by weight.
     *
     * @param hash the request's hash
     * @param hashed whether it has one
     */
    Lease pick(Set<String> tried, Predicate<String> inService, long hash, boolean hashed) {
        Members m = members;
        int n = m.list.size();
        boolean checked = cluster.healthCheck() != null;
        // (The member the fast path found out of service: not asked again, which could answer otherwise.)
        int outOfService = -1;
        if (hashed && m.table != null) {
            // The member the hash falls to, when it may be had and is not tried: the usual case, with
            // no arrays made. (Panic as below: health read once, the pick counted when it is in panic.)
            int at = m.table.member(hash);
            String key = m.keys.get(at);
            if (!tried.contains(key)) {
                boolean panicNow = false;
                boolean healthyAt = true;
                if (checked) {
                    int healthy = 0;
                    for (int i = 0; i < n; i++) {
                        boolean h = m.list.get(i).healthy();
                        if (h) healthy++;
                        if (i == at) healthyAt = h;
                    }
                    panicNow = (long) healthy * 100 < (long) cluster.healthyPanicThreshold() * n;
                }
                if (healthyAt || panicNow) {
                    if (inService.test(key)) {
                        if (panicNow) panics.increment();
                        return new Lease(m, at);
                    }
                    outOfService = at;
                }
            }
        }
        boolean panic = false;
        // (Read once: a check may change a member's health meanwhile.)
        boolean[] healthyNow = new boolean[n];
        if (checked && n > 0) {
            int healthy = 0;
            for (int i = 0; i < n; i++) {
                healthyNow[i] = m.list.get(i).healthy();
                if (healthyNow[i]) healthy++;
            }
            panic = (long) healthy * 100 < (long) cluster.healthyPanicThreshold() * n;
        }
        int[] fresh = new int[n];
        int[] again = new int[n];
        int freshCount = 0;
        int againCount = 0;
        for (int i = 0; i < n; i++) {
            String key = m.keys.get(i);
            if (checked && !panic && !healthyNow[i]) continue;
            if (i == outOfService || !inService.test(key)) continue;
            if (tried.contains(key)) again[againCount++] = i;
            else fresh[freshCount++] = i;
        }
        int[] from = freshCount > 0 ? fresh : again;
        int count = freshCount > 0 ? freshCount : againCount;
        if (count == 0) return null;
        // (Counted once a member is picked in panic: a request that finds none in service is not a panic pick.)
        if (panic) panics.increment();
        if (m.table != null) {
            if (!hashed) {
                hashRandom.increment();
                return new Lease(m, count == 1 ? from[0] : draw(m, from, count, -1));
            }
            int at = m.table.member(hash);
            for (int i = 0; i < count; i++) {
                if (from[i] == at) return new Lease(m, at);
            }
            hashWalked.increment();
            return new Lease(m, m.table.fallback(hash, from, count, m.weights));
        }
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
            // (A cluster that balances by hash has its table: never here.)
            case RING_HASH, MAGLEV -> draw(m, from, count, -1);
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

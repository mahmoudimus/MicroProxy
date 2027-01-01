package org.microproxy.impl;

import java.lang.System.Logger.Level;
import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.UnknownHostException;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Comparator;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.ScheduledThreadPoolExecutor;
import java.util.concurrent.ThreadLocalRandom;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.locks.ReentrantLock;
import org.microproxy.DefaultHostResolver;
import org.microproxy.DestinationPolicy;
import org.microproxy.HostResolver;
import org.microproxy.ReverseProxyMode;
import org.microproxy.UpstreamCluster;
import org.microproxy.dns.DnssecHostResolver;
import org.microproxy.stats.StatsRegistry;
import org.microproxy.stats.TagExtractor;

/**
 * Looks up the names of the {@link UpstreamCluster.Discovery#STRICT_DNS} clusters in the
 * background and makes their answers the clusters' members ({@link ClusterBalancer#replace}).
 *
 * <p>Every address a name answers, of the cluster's {@link UpstreamCluster.DnsFamily}, is a member
 * on the endpoint's port with the endpoint's weight; an address two endpoints answer is one member
 * with their weights added (up to {@link UpstreamCluster#MAX_WEIGHT}), named as the first of them.
 * A cluster has at most {@link #MAX_MEMBERS}: the lowest addresses. An address the destination
 * policy would refuse a connection to is no member ({@link Admission}).
 *
 * <p>A lookup that fails, or answers no address of the family, keeps what that name answered
 * last; a cluster none of whose names has answered yet has no members, and its requests are
 * answered {@code 503}. Lookups are tried again sooner after a failure: one second, doubling, up
 * to the refresh interval.
 *
 * <p>Threads: the lookups run on a pool of at most {@link #MAX_LOOKUP_THREADS} daemon threads,
 * never on a request's, and each cluster has at most one lookup in progress: the next is scheduled
 * when the last ends. A change of members is one volatile write; the members that left are then
 * retired from the connection pools ({@link Retirer}), unless another cluster has them.
 */
final class ClusterDns implements AutoCloseable {

    private static final System.Logger LOG = System.getLogger(ClusterDns.class.getName());

    /** The most members a cluster has. */
    static final int MAX_MEMBERS = 256;

    /** The most threads that look names up. */
    static final int MAX_LOOKUP_THREADS = 4;

    /** How long the proxy waits at start for the first lookups before it accepts requests. */
    static final Duration FIRST_LOOKUP_WAIT = Duration.ofSeconds(5);

    /** The first wait after a failed lookup, doubling with each failure in a row, up to the refresh interval. */
    static final Duration FIRST_RETRY = Duration.ofSeconds(1);

    /** Looks up every address of a name. */
    @FunctionalInterface
    interface Lookup {
        /**
         * @throws UnknownHostException if the name has no address
         */
        List<InetAddress> addresses(String name) throws UnknownHostException;

        /**
         * Every address of a name a cluster of {@code family} may take: those a lookup that asks
         * for only the records the family uses answers; all of them unless overridden.
         *
         * @throws UnknownHostException if the name has no address
         */
        default List<InetAddress> addresses(String name, UpstreamCluster.DnsFamily family) throws UnknownHostException {
            return addresses(name);
        }
    }

    /** Whether a connection to an address a name was looked up to would be allowed. */
    @FunctionalInterface
    interface Admission {
        boolean admits(String name, InetSocketAddress address);
    }

    /** What is done with the connections to members that left every cluster. */
    @FunctionalInterface
    interface Retirer {
        /**
         * {@code hostsAndPorts} are no cluster's members now: chooses the connections to them there
         * are, at once (no member changes meanwhile, so none made for a cluster that takes one on
         * next is chosen), and returns what retires those, run once the change is over.
         */
        Runnable retiring(Gone hostsAndPorts);
    }

    /**
     * What left every cluster: {@code addresses} ({@code host:port}), and, at addresses still
     * there, the names that no member there has now ({@code names}, by address): the connections
     * made with such a name's TLS identity serve no member.
     */
    record Gone(Set<String> addresses, java.util.Map<String, Set<String>> names) {

        /** Only {@code addresses}. */
        static Gone addresses(Set<String> addresses) {
            return new Gone(addresses, java.util.Map.of());
        }

        boolean isEmpty() {
            return addresses.isEmpty() && names.isEmpty();
        }

        /** Whether {@code address} left. */
        boolean contains(String address) {
            return addresses.contains(address);
        }

        /**
         * Whether a connection to {@code address}, kept under {@code keys}, serves no member now: its
         * address left, or the name whose TLS identity its keys carry left it.
         */
        boolean of(String address, String... keys) {
            if (addresses.contains(address)) return true;
            Set<String> left = names.get(address);
            if (left == null) return false;
            for (String name : left) {
                String identity = ClientConnection.identityKey(ClientConnection.memberIdentity(name));
                for (String key : keys) {
                    if (key != null && (key.endsWith(identity) || key.contains(identity + "|"))) return true;
                }
            }
            return false;
        }

        /** The same, its addresses as {@code map} writes them. */
        Gone mapAddresses(java.util.function.UnaryOperator<String> map) {
            Set<String> a = new LinkedHashSet<>();
            for (String h : addresses) a.add(map.apply(h));
            java.util.Map<String, Set<String>> n = new java.util.LinkedHashMap<>();
            names.forEach((h, s) -> n.computeIfAbsent(map.apply(h), k -> new LinkedHashSet<>()).addAll(s));
            return new Gone(a, n);
        }

        @Override
        public String toString() {
            return names.isEmpty() ? addresses.toString() : addresses + " " + names;
        }
    }

    /** The names of {@code b}'s members, by address; none for a member given by its address. */
    private static java.util.Map<String, Set<String>> names(ClusterBalancer b) {
        java.util.Map<String, Set<String>> names = new java.util.LinkedHashMap<>();
        for (ClusterBalancer.Member m : b.members()) {
            if (m.name() != null) names.computeIfAbsent(m.key(), k -> new LinkedHashSet<>()).add(normalName(m.name()));
        }
        return names;
    }

    /** A member's name as its TLS identity has it: lower case, without a trailing dot. */
    static String normalName(String name) {
        try {
            org.microproxy.TlsServerIdentity identity = ClientConnection.memberIdentity(name);
            return identity.serverName() != null ? identity.serverName() : identity.verificationHost();
        } catch (IllegalArgumentException e) {
            return name.toLowerCase(java.util.Locale.ROOT);
        }
    }

    /** Run once a change of members is made, before its retirement, with {@link Tls#TEST_HOOKS}. */
    static volatile Runnable changed;

    /** Run once a lookup's answers have been judged, before they are the cluster's members, with {@link Tls#TEST_HOOKS}. */
    static volatile Runnable judged;

    /** A strict DNS cluster's lookups. */
    static final class Target {
        final ClusterBalancer balancer;
        final UpstreamCluster cluster;
        /** What each endpoint answered last, null until it has. Written by the lookup in progress only. */
        private final List<List<InetAddress>> answered;
        private final AtomicBoolean inFlight = new AtomicBoolean();
        /** Failed lookups in a row. Written by the lookup in progress only. */
        private volatile int failuresInARow;
        private volatile String lastError;
        private volatile boolean capped;
        /** Its next lookup, cancelled if its cluster goes. */
        private volatile ScheduledFuture<?> next;
        final AtomicLong attempts;
        final AtomicLong successes;
        final AtomicLong failures;
        final AtomicLong noRebuild;
        /**
         * The answers the destination policy refused last time, as {@code name|address:port}: not
         * judged again (and so not counted or logged again) while the name keeps answering them, by the
         * same policy ({@link #policyChanged}). Written by who has {@link #inFlight}.
         */
        private Set<String> refused = Set.of();
        /** The {@link #policies} its members were judged by last. */
        private volatile long judgedBy;

        Target(ClusterBalancer balancer) {
            this(balancer, null);
        }

        /** @param before the lookups of the cluster of that name as it was, or null: what a name answered then goes on */
        Target(ClusterBalancer balancer, Target before) {
            this.balancer = balancer;
            this.cluster = balancer.cluster();
            this.attempts = before != null ? before.attempts : new AtomicLong();
            this.successes = before != null ? before.successes : new AtomicLong();
            this.failures = before != null ? before.failures : new AtomicLong();
            this.noRebuild = before != null ? before.noRebuild : new AtomicLong();
            this.answered = new java.util.concurrent.CopyOnWriteArrayList<>();
            for (UpstreamCluster.Endpoint e : cluster.endpoints()) {
                List<InetAddress> answer = null;
                if (before != null && before.cluster.dnsFamily() == cluster.dnsFamily()) {
                    List<UpstreamCluster.Endpoint> were = before.cluster.endpoints();
                    for (int i = 0; i < were.size() && answer == null; i++) {
                        if (were.get(i).host().equalsIgnoreCase(e.host())) answer = before.answered.get(i);
                    }
                }
                answered.add(answer);
            }
        }

        /** {@return why its last lookup failed; null if it did not} */
        String lastError() {
            return lastError;
        }

        int failuresInARow() {
            return failuresInARow;
        }
    }

    /** Both change with the routes, while {@link #changes} is held. */
    private volatile List<Target> targets;
    private volatile List<ClusterBalancer> all;
    private final Lookup lookup;
    private final Admission admission;
    private final Retirer retirer;
    /** Told of each cluster whose members changed, after the change ({@link #onChange}). */
    private volatile java.util.function.Consumer<ClusterBalancer> listener = b -> { };
    /** Taken by the lookups only, never by a request: one change of members is made at a time. */
    private final ReentrantLock changes = new ReentrantLock();
    private final ScheduledThreadPoolExecutor timer;
    private final ExecutorService lookups;
    private volatile boolean closed;

    /**
     * @param all every cluster of the routes: a member that leaves one is retired only if none has it
     * @return the lookups of the strict DNS clusters among {@code all}; null if there are none
     */
    static ClusterDns of(Collection<ClusterBalancer> all, Lookup lookup, Admission admission, Retirer retirer) {
        ClusterDns dns = ofAny(all, lookup, admission, retirer);
        return dns.targets.isEmpty() ? null : dns;
    }

    /** As {@link #of}, also if there are no such clusters: a reload may bring some ({@link #prepare}). */
    static ClusterDns ofAny(Collection<ClusterBalancer> all, Lookup lookup, Admission admission, Retirer retirer) {
        List<Target> targets = new ArrayList<>();
        for (ClusterBalancer b : all) {
            if (b.cluster().discovery() == UpstreamCluster.Discovery.STRICT_DNS) targets.add(new Target(b));
        }
        return new ClusterDns(targets, all, lookup, admission, retirer);
    }

    /** What the next routes need looked up: those {@code targets}, of which {@code made} are new, for {@code all} their clusters. */
    record Prepared(List<Target> targets, List<Target> made, List<ClusterBalancer> all) {}

    /**
     * Makes the strict DNS clusters among {@code next} ready, which are not in use yet: looks up the names of those
     * that are not as they were, for up to {@link #FIRST_LOOKUP_WAIT}. Changes nothing that is in use.
     *
     * @param by judges the addresses, by the settings that come with these clusters
     * @throws IllegalStateException if one of them would have no members
     */
    Prepared prepare(Collection<ClusterBalancer> next, Admission by) {
        List<Target> then = new ArrayList<>();
        List<Target> made = new ArrayList<>();
        for (ClusterBalancer b : next) {
            if (b.cluster().discovery() != UpstreamCluster.Discovery.STRICT_DNS) continue;
            Target t = target(b.name());
            if (t == null || t.balancer != b) made.add(t = new Target(b, t));
            then.add(t);
        }
        if (made.size() > 0) resize(then.size());
        CountDownLatch first = new CountDownLatch(made.size());
        for (Target t : made) {
            t.judgedBy = policies.get();
            t.balancer.replace(members(t, by));
            t.inFlight.set(true);
            try {
                lookups.execute(() -> {
                    try {
                        String failure = lookUp(t);
                        boolean used;
                        changes.lock();
                        try {
                            used = targets.contains(t);
                            if (!used) t.balancer.replace(members(t, by));
                        } finally {
                            changes.unlock();
                        }
                        // (It came late, and the routes are in use: a change as any other.)
                        if (used) judge(t);
                        ended(t, failure);
                    } finally {
                        t.inFlight.set(false);
                        first.countDown();
                    }
                });
            } catch (RejectedExecutionException e) {
                first.countDown(); // stopping
            }
        }
        try {
            first.await(FIRST_LOOKUP_WAIT.toNanos(), TimeUnit.NANOSECONDS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException("nothing was changed: interrupted while the clusters' names were looked up", e);
        }
        for (Target t : made) {
            if (t.balancer.members().isEmpty()) {
                throw new NoMembersException("nothing was changed: the cluster " + t.cluster.name() + " would have no members: "
                        + (t.lastError != null ? t.lastError : "its names have not answered, or no address that is allowed"));
            }
        }
        return new Prepared(List.copyOf(then), made, List.copyOf(next));
    }

    /** Refuses clusters whose names have no address now. */
    static final class NoMembersException extends IllegalStateException {
        private static final long serialVersionUID = 1;

        NoMembersException(String message) {
            super(message);
        }
    }

    /**
     * The routes that {@code next} was made for are in use: looks after its clusters from now on, and no more after
     * those that are gone. Returns what retires the connections to members that left every cluster.
     */
    Runnable use(Prepared next) {
        Runnable retire;
        List<Target> dropped;
        changes.lock();
        try {
            List<ClusterBalancer> were = all;
            dropped = new ArrayList<>(targets);
            dropped.removeAll(next.targets());
            targets = next.targets();
            all = next.all();
            Gone gone = left(were, all);
            retire = gone.isEmpty() ? () -> { } : retirer.retiring(gone);
        } finally {
            changes.unlock();
        }
        for (Target t : dropped) {
            ScheduledFuture<?> due = t.next;
            if (due != null) due.cancel(false);
        }
        resize(targets.size());
        for (Target t : next.made()) schedule(t);
        return retire;
    }

    /** What is a member of {@code before}'s clusters, and of none of {@code after}'s. */
    private static Gone left(List<ClusterBalancer> before, List<ClusterBalancer> after) {
        Set<String> addresses = new LinkedHashSet<>();
        for (ClusterBalancer b : before) addresses.addAll(b.hostsAndPorts());
        java.util.Map<String, Set<String>> names = new java.util.LinkedHashMap<>();
        for (ClusterBalancer b : before) names(b).forEach((h, n) -> names.computeIfAbsent(h, k -> new LinkedHashSet<>()).addAll(n));
        for (ClusterBalancer b : after) {
            addresses.removeAll(b.hostsAndPorts());
            names(b).forEach((h, n) -> names.getOrDefault(h, new HashSet<>()).removeAll(n));
        }
        names.keySet().removeAll(addresses); // (retired whole)
        names.values().removeIf(Set::isEmpty);
        return new Gone(addresses, names);
    }

    private void resize(int targets) {
        ThreadPoolExecutor pool = (ThreadPoolExecutor) lookups;
        int threads = Math.max(1, Math.min(targets, MAX_LOOKUP_THREADS));
        if (threads > pool.getMaximumPoolSize()) {
            pool.setMaximumPoolSize(threads);
            pool.setCorePoolSize(threads);
        } else {
            pool.setCorePoolSize(threads);
            pool.setMaximumPoolSize(threads);
        }
    }

    /** {@return the lookups scheduled and not yet due, with any that were cancelled and are kept (for tests)} */
    int scheduled() {
        return timer.getQueue().size();
    }

    private ClusterDns(List<Target> targets, Collection<ClusterBalancer> all, Lookup lookup, Admission admission,
            Retirer retirer) {
        this.targets = List.copyOf(targets);
        this.all = List.copyOf(all);
        this.lookup = lookup;
        this.admission = admission;
        this.retirer = retirer;
        AtomicInteger n = new AtomicInteger();
        this.timer = new ScheduledThreadPoolExecutor(1, r -> daemon(r, "cluster-dns-timer"));
        // (Else the lookup of a cluster that is gone keeps all of that until it would have been due.)
        timer.setRemoveOnCancelPolicy(true);
        int threads = Math.max(1, Math.min(targets.size(), MAX_LOOKUP_THREADS));
        this.lookups = new ThreadPoolExecutor(threads, threads, 0, TimeUnit.NANOSECONDS, new LinkedBlockingQueue<>(),
                r -> daemon(r, "cluster-dns-" + n.incrementAndGet()));
    }

    private static Thread daemon(Runnable r, String name) {
        Thread t = new Thread(r, name);
        t.setDaemon(true);
        return t;
    }

    /**
     * The lookup of the proxy's {@code resolver}: every address the DNSSEC resolver or the JDK
     * answers; one address of any other resolver, which answers one.
     */
    static Lookup lookupOf(HostResolver resolver) {
        if (resolver instanceof DnssecHostResolver dnssec) {
            // (A DNSSEC lookup of a name for a connection asks for IPv6 only without IPv4: here the
            // records the family uses, both for those that take either, one failing family not
            // failing the other's answer.)
            return new Lookup() {
                @Override
                public List<InetAddress> addresses(String name) throws UnknownHostException {
                    return dnssec.lookupAll(name).addresses();
                }

                @Override
                public List<InetAddress> addresses(String name, UpstreamCluster.DnsFamily family)
                        throws UnknownHostException {
                    return dnssec.lookup(name, switch (family) {
                        case V4_ONLY -> DnssecHostResolver.Families.IPV4;
                        case V6_ONLY -> DnssecHostResolver.Families.IPV6;
                        default -> DnssecHostResolver.Families.BOTH;
                    }).addresses();
                }
            };
        }
        if (resolver == null || resolver.getClass() == DefaultHostResolver.class) {
            return name -> List.of(InetAddress.getAllByName(name));
        }
        return name -> {
            InetSocketAddress at = resolver.resolve(name, 1);
            if (at == null || at.getAddress() == null) throw new UnknownHostException(name);
            return List.of(at.getAddress());
        };
    }

    List<Target> targets() {
        return targets;
    }

    /**
     * Has {@code listener} told of each cluster whose members change from now on, after the
     * change (its new members' health checks start).
     */
    void onChange(java.util.function.Consumer<ClusterBalancer> listener) {
        this.listener = java.util.Objects.requireNonNull(listener, "listener");
    }

    /** The lookups of the cluster named {@code name}; null for none. */
    Target target(String name) {
        for (Target t : targets) {
            if (t.cluster.name().equals(name)) return t;
        }
        return null;
    }

    /** Registers each cluster's {@code cluster.<name>.update_*} counters and its {@code membership_total}. */
    void register(StatsRegistry registry) {
        register(registry, targets);
    }

    /** What {@link #register} registers for a cluster, after its {@code cluster.<name>.}. */
    static final List<String> METRICS = List.of("update_attempt", "update_success", "update_failure", "update_no_rebuild",
            "membership_total");

    static void register(StatsRegistry registry, List<Target> targets) {
        for (Target t : targets) {
            String p = "cluster." + TagExtractor.sanitize(t.cluster.name()) + ".";
            registry.counter(p + "update_attempt", "DNS lookups of the cluster's names", t.attempts::get);
            registry.counter(p + "update_success", "DNS lookups that every name of the cluster answered",
                    t.successes::get);
            registry.counter(p + "update_failure", "DNS lookups that a name of the cluster failed", t.failures::get);
            registry.counter(p + "update_no_rebuild", "DNS lookups that left the cluster's members as they were",
                    t.noRebuild::get);
            registry.gauge(p + "membership_total", "The cluster's members", () -> t.balancer.members().size());
        }
    }

    /**
     * Looks every cluster's names up, waiting up to {@link #FIRST_LOOKUP_WAIT} for the answers, and
     * then again every refresh interval. A cluster whose names have not answered by then starts
     * with no members, and gets them when they do.
     */
    void start() {
        CountDownLatch first = new CountDownLatch(targets.size());
        for (Target t : targets) {
            submit(t, first);
        }
        try {
            if (!first.await(FIRST_LOOKUP_WAIT.toNanos(), TimeUnit.NANOSECONDS)) {
                LOG.log(Level.WARNING, "the DNS lookups of the strict DNS clusters did not all end in "
                        + FIRST_LOOKUP_WAIT.toSeconds() + " seconds: starting, and the clusters that have no members yet"
                        + " get them when their names answer");
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
        for (Target t : targets) {
            if (t.balancer.members().isEmpty()) {
                LOG.log(Level.WARNING, "the cluster " + t.cluster.name() + " has no members: "
                        + (t.lastError != null ? t.lastError : "its names have not answered yet")
                        + "; its requests are answered 503 until they do");
            }
        }
    }

    private void submit(Target t, CountDownLatch first) {
        if (!targets.contains(t)) return; // (its cluster is gone)
        try {
            lookups.execute(() -> {
                try {
                    refresh(t);
                } finally {
                    if (first != null) first.countDown();
                    schedule(t);
                }
            });
        } catch (RejectedExecutionException e) {
            if (first != null) first.countDown();
        }
    }

    private void schedule(Target t) {
        if (closed || !targets.contains(t)) return;
        long refresh = t.cluster.dnsRefresh().toNanos();
        long base = delayNanos(refresh, t.failuresInARow);
        long delay = base + ThreadLocalRandom.current().nextLong(base / 10 + 1);
        try {
            ScheduledFuture<?> next = timer.schedule(() -> submit(t, null), delay, TimeUnit.NANOSECONDS);
            t.next = next;
            if (!targets.contains(t)) next.cancel(false);
        } catch (RejectedExecutionException e) {
            // (Closed meanwhile.)
        }
    }

    /**
     * How long to wait before the next lookup, before jitter (up to a tenth more): the refresh
     * interval, or after {@code failuresInARow} failures, {@link #FIRST_RETRY} doubled for each
     * failure but the first, up to the refresh interval.
     */
    static long delayNanos(long refreshNanos, int failuresInARow) {
        if (failuresInARow <= 0) return refreshNanos;
        long first = Math.min(FIRST_RETRY.toNanos(), refreshNanos);
        int doublings = Math.min(failuresInARow - 1, 40);
        long delay = first << doublings;
        return delay <= 0 || delay > refreshNanos ? refreshNanos : delay;
    }

    /**
     * Looks the cluster's names up now, on the calling thread, unless a lookup of them is in
     * progress, and makes the answers its members if they differ from them.
     *
     * @return whether it looked them up
     */
    boolean refresh(Target t) {
        if (!t.inFlight.compareAndSet(false, true)) return false;
        try {
            String failure = lookUp(t);
            judge(t);
            ended(t, failure);
            return true;
        } finally {
            t.inFlight.set(false);
            // (The policy changed as this ended: nobody else judges by the new one.)
            if (t.judgedBy != policies.get()) judgeAgain(t);
        }
    }

    /** Asks for the names of {@code t}'s cluster, whose answers it keeps. Returns what failed, or null. */
    private String lookUp(Target t) {
        t.attempts.incrementAndGet();
        String failure = null;
        List<UpstreamCluster.Endpoint> endpoints = t.cluster.endpoints();
        for (int i = 0; i < endpoints.size(); i++) {
            UpstreamCluster.Endpoint e = endpoints.get(i);
            InetAddress literal = DestinationPolicy.parseLiteral(e.host());
            if (literal != null) {
                t.answered.set(i, List.of(literal));
                continue;
            }
            try {
                List<InetAddress> answer = family(lookup.addresses(e.host(), t.cluster.dnsFamily()), t.cluster.dnsFamily());
                if (answer.isEmpty()) {
                    throw new UnknownHostException(e.host() + " has no address of the family "
                            + t.cluster.dnsFamily().name().toLowerCase(java.util.Locale.ROOT));
                }
                t.answered.set(i, answer);
            } catch (UnknownHostException | RuntimeException ex) {
                if (failure == null) failure = "the lookup of " + e.host() + " failed: " + ex.getMessage();
            }
        }
        return failure;
    }

    /** A lookup of {@code t} is over, with {@code failure}, or null for none: counted, and said once. */
    private void ended(Target t, String failure) {
        if (failure == null) {
            t.successes.incrementAndGet();
            if (t.failuresInARow > 0) {
                LOG.log(Level.INFO, "the cluster " + t.cluster.name() + "'s names answer again");
            }
            t.failuresInARow = 0;
            t.lastError = null;
        } else {
            t.failures.incrementAndGet();
            if (t.failuresInARow == 0) {
                LOG.log(Level.WARNING, "the cluster " + t.cluster.name() + ": " + failure + "; keeping what it"
                        + " answered last (" + t.balancer.members().size() + " members)");
            }
            t.failuresInARow = t.failuresInARow + 1;
            t.lastError = failure;
        }
    }

    /** How often the destination policy has changed. */
    private final AtomicLong policies = new AtomicLong();

    /** The destination policy is another one now: what the names answered last is judged by it, with no lookup. */
    void policyChanged() {
        policies.incrementAndGet();
        for (Target t : targets) judgeAgain(t);
    }

    /** Unless a lookup of {@code t} is in progress, which does it. */
    private void judgeAgain(Target t) {
        while (t.judgedBy != policies.get() && t.inFlight.compareAndSet(false, true)) {
            try {
                judge(t);
            } finally {
                t.inFlight.set(false);
            }
        }
    }

    /** Makes what the names of {@code t} answered its members, as far as the policy in use admits it. Has {@code inFlight}. */
    private void judge(Target t) {
        long by;
        do {
            by = policies.get();
            if (t.judgedBy != by) t.refused = Set.of();
            List<ClusterBalancer.Member> next = members(t);
            Runnable hook = judged;
            if (Tls.TEST_HOOKS && hook != null) hook.run();
            update(t, next);
            t.judgedBy = by;
        } while (policies.get() != by);
    }

    /**
     * Makes {@code next} the members of {@code t}, and retires those that left every cluster: the
     * set is made under {@link #changes}, and retired once it is let go, so that no retirement (a
     * pool's connections closed) holds up another cluster's change.
     */
    private void update(Target t, List<ClusterBalancer.Member> next) {
        Runnable retire = null;
        changes.lock();
        try {
            if (!targets.contains(t)) return; // (its cluster is gone)
            Set<String> before = new LinkedHashSet<>(t.balancer.hostsAndPorts());
            java.util.Map<String, Set<String>> namesBefore = names(t.balancer);
            if (!t.balancer.replace(next)) {
                t.noRebuild.incrementAndGet();
                return;
            }
            Set<String> after = new LinkedHashSet<>(t.balancer.hostsAndPorts());
            Set<String> left = new LinkedHashSet<>(before);
            left.removeAll(after);
            Set<String> came = new LinkedHashSet<>(after);
            came.removeAll(before);
            if (!left.isEmpty()) {
                Set<String> elsewhere = new HashSet<>();
                for (ClusterBalancer b : all) {
                    if (b != t.balancer) elsewhere.addAll(b.hostsAndPorts());
                }
                left.removeAll(elsewhere);
            }
            // Names that left an address still there (another name's now): their connections, made
            // with their TLS identity, serve no member.
            java.util.Map<String, Set<String>> namesLeft = new java.util.LinkedHashMap<>();
            java.util.Map<String, Set<String>> namesNow = names(t.balancer);
            for (ClusterBalancer b : all) {
                if (b != t.balancer) names(b).forEach((h, s) -> namesNow.computeIfAbsent(h, k -> new HashSet<>()).addAll(s));
            }
            namesBefore.forEach((h, s) -> {
                // (An address that left is retired whole; one another cluster keeps, by name.)
                if (left.contains(h)) return;
                Set<String> gone = new LinkedHashSet<>(s);
                gone.removeAll(namesNow.getOrDefault(h, Set.of()));
                if (!gone.isEmpty()) namesLeft.put(h, gone);
            });
            Gone gone = new Gone(left, namesLeft);
            LOG.log(Level.INFO, "the cluster " + t.cluster.name() + " has " + after.size() + " members"
                    + (came.isEmpty() ? "" : "; new: " + came) + (gone.isEmpty() ? "" : "; gone: " + gone));
            // (Chosen now, by identity: a connection another cluster makes to one of them once it
            // takes it on is not one of these.)
            if (!gone.isEmpty()) retire = retirer.retiring(gone);
            listener.accept(t.balancer);
        } finally {
            changes.unlock();
        }
        Runnable hook = changed;
        if (Tls.TEST_HOOKS && hook != null) hook.run();
        if (retire != null) retire.run();
    }

    /** The members the answers of {@code t}'s endpoints make. */
    private List<ClusterBalancer.Member> members(Target t) {
        return members(t, admission);
    }

    private List<ClusterBalancer.Member> members(Target t, Admission admission) {
        Map<String, ClusterBalancer.Member> byKey = new LinkedHashMap<>();
        Map<String, InetAddress> addresses = new LinkedHashMap<>();
        List<UpstreamCluster.Endpoint> endpoints = t.cluster.endpoints();
        Set<String> refused = new HashSet<>();
        for (int i = 0; i < endpoints.size(); i++) {
            List<InetAddress> answer = t.answered.get(i);
            if (answer == null) continue;
            UpstreamCluster.Endpoint e = endpoints.get(i);
            boolean named = DestinationPolicy.parseLiteral(e.host()) == null;
            for (InetAddress a : answer) {
                ReverseProxyMode mode = new ReverseProxyMode(t.cluster.scheme(), literal(a), e.port());
                // (A literal the operator wrote is its own destination, as in a static cluster.)
                if (named) {
                    String judged = e.host() + "|" + mode.hostAndPort();
                    if (t.refused.contains(judged) || !admission.admits(e.host(), new InetSocketAddress(a, e.port()))) {
                        refused.add(judged);
                        continue;
                    }
                }
                String key = mode.hostAndPort();
                ClusterBalancer.Member was = byKey.get(key);
                if (was == null) {
                    byKey.put(key, new ClusterBalancer.Member(mode, named ? e.host() : null, e.weight(),
                            new AtomicInteger()));
                    addresses.put(key, a);
                } else {
                    int weight = (int) Math.min(UpstreamCluster.MAX_WEIGHT, (long) was.weight() + e.weight());
                    byKey.put(key, new ClusterBalancer.Member(was.mode(), was.name(), weight, was.active()));
                }
            }
        }
        t.refused = refused;
        List<ClusterBalancer.Member> list = new ArrayList<>(byKey.values());
        list.sort(Comparator.comparing((ClusterBalancer.Member m) -> addresses.get(m.key()), ClusterDns::compare)
                .thenComparingInt(m -> m.mode().port()));
        if (list.size() > MAX_MEMBERS) {
            if (!t.capped) {
                LOG.log(Level.WARNING, "the cluster " + t.cluster.name() + "'s names answer " + list.size()
                        + " addresses: it takes the lowest " + MAX_MEMBERS);
            }
            t.capped = true;
            list = list.subList(0, MAX_MEMBERS);
        } else {
            t.capped = false;
        }
        return list;
    }

    /** IPv4 before IPv6, then by their bytes, unsigned. */
    static int compare(InetAddress a, InetAddress b) {
        byte[] x = a.getAddress();
        byte[] y = b.getAddress();
        if (x.length != y.length) return Integer.compare(x.length, y.length);
        return java.util.Arrays.compareUnsigned(x, y);
    }

    /** The addresses of {@code all} that {@code family} takes, each once, in their order. */
    static List<InetAddress> family(List<InetAddress> all, UpstreamCluster.DnsFamily family) {
        List<InetAddress> v4 = new ArrayList<>();
        List<InetAddress> v6 = new ArrayList<>();
        for (InetAddress a : new LinkedHashSet<>(all)) {
            if (a instanceof Inet4Address) v4.add(a);
            else if (a instanceof Inet6Address) v6.add(a);
        }
        return switch (family) {
            case V4_ONLY -> v4;
            case V6_ONLY -> v6;
            case V4_PREFERRED -> v4.isEmpty() ? v6 : v4;
            case AUTO -> v6.isEmpty() ? v4 : v6;
            case ALL -> {
                List<InetAddress> both = new ArrayList<>(v4);
                both.addAll(v6);
                yield both;
            }
        };
    }

    /**
     * {@code address} as an IP literal: dotted decimal, or IPv6 in its shortest form (RFC 5952: in
     * lower case, the longest run of two or more zero groups, the first of equal runs, as {@code
     * ::}), without a zone.
     */
    static String literal(InetAddress address) {
        byte[] b = address.getAddress();
        if (b.length == 4) return address.getHostAddress();
        int[] groups = new int[8];
        for (int i = 0; i < 8; i++) groups[i] = (b[2 * i] & 0xff) << 8 | (b[2 * i + 1] & 0xff);
        int bestStart = -1;
        int bestLength = 1;
        for (int i = 0; i < 8; ) {
            if (groups[i] != 0) {
                i++;
                continue;
            }
            int j = i;
            while (j < 8 && groups[j] == 0) j++;
            if (j - i > bestLength) {
                bestStart = i;
                bestLength = j - i;
            }
            i = j;
        }
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < 8; i++) {
            if (i == bestStart) {
                sb.append("::");
                i += bestLength - 1;
                continue;
            }
            if (sb.length() > 0 && sb.charAt(sb.length() - 1) != ':') sb.append(':');
            sb.append(Integer.toHexString(groups[i]));
        }
        return sb.toString();
    }

    @Override
    public void close() {
        closed = true;
        timer.shutdownNow();
        lookups.shutdownNow();
    }
}

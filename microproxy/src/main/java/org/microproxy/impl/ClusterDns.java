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
import java.util.concurrent.ScheduledExecutorService;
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
        final AtomicLong attempts = new AtomicLong();
        final AtomicLong successes = new AtomicLong();
        final AtomicLong failures = new AtomicLong();
        final AtomicLong noRebuild = new AtomicLong();
        /**
         * The answers the destination policy refused last time, as {@code name|address:port}: not
         * judged again (and so not counted or logged again) while the name keeps answering them.
         * The policy does not change while the proxy runs. Written by the lookup in progress only.
         */
        private Set<String> refused = Set.of();

        Target(ClusterBalancer balancer) {
            this.balancer = balancer;
            this.cluster = balancer.cluster();
            this.answered = new ArrayList<>();
            for (int i = 0; i < cluster.endpoints().size(); i++) answered.add(null);
        }

        /** {@return why its last lookup failed; null if it did not} */
        String lastError() {
            return lastError;
        }

        int failuresInARow() {
            return failuresInARow;
        }
    }

    private final List<Target> targets;
    private final List<ClusterBalancer> all;
    private final Lookup lookup;
    private final Admission admission;
    private final Retirer retirer;
    /** Told of each cluster whose members changed, after the change ({@link #onChange}). */
    private volatile java.util.function.Consumer<ClusterBalancer> listener = b -> { };
    /** Taken by the lookups only, never by a request: one change of members is made at a time. */
    private final ReentrantLock changes = new ReentrantLock();
    private final ScheduledExecutorService timer;
    private final ExecutorService lookups;
    private volatile boolean closed;

    /**
     * @param all every cluster of the routes: a member that leaves one is retired only if none has it
     * @return the lookups of the strict DNS clusters among {@code all}; null if there are none
     */
    static ClusterDns of(Collection<ClusterBalancer> all, Lookup lookup, Admission admission, Retirer retirer) {
        List<Target> targets = new ArrayList<>();
        for (ClusterBalancer b : all) {
            if (b.cluster().discovery() == UpstreamCluster.Discovery.STRICT_DNS) targets.add(new Target(b));
        }
        return targets.isEmpty() ? null : new ClusterDns(targets, all, lookup, admission, retirer);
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
        int threads = Math.min(targets.size(), MAX_LOOKUP_THREADS);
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
        if (closed) return;
        long refresh = t.cluster.dnsRefresh().toNanos();
        long base = delayNanos(refresh, t.failuresInARow);
        long delay = base + ThreadLocalRandom.current().nextLong(base / 10 + 1);
        try {
            timer.schedule(() -> submit(t, null), delay, TimeUnit.NANOSECONDS);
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
            List<ClusterBalancer.Member> next = members(t);
            update(t, next);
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
            return true;
        } finally {
            t.inFlight.set(false);
        }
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

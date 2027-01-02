package org.microproxy.impl;

import java.io.IOException;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ThreadLocalRandom;
import java.util.concurrent.atomic.AtomicLongArray;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.BiFunction;
import java.util.function.BooleanSupplier;
import java.util.function.LongSupplier;
import java.util.function.Supplier;
import org.microproxy.ChainedProxy;
import org.microproxy.ChainedProxyAdapter;
import org.microproxy.HostNames;
import org.microproxy.OutlierDetection;

/**
 * The proxy's {@link OutlierDetection} at work: each upstream's consecutive failures, and which
 * upstreams are ejected until when. Upstreams are keyed as {@link UpstreamCircuitBreakers} keys
 * them: a chained proxy by its address, a destination {@code host:port} for what goes straight to
 * the server.
 *
 * <p>As in Envoy, without its split of local and external errors: every result is an HTTP status
 * ({@link #result}), a failed connection a {@code 503} and a timeout a {@code 504}; a {@code 5xx}
 * adds to the {@code consecutive_5xx} count, a {@code 502}, {@code 503} or {@code 504} to the
 * {@code consecutive_gateway_failure} one too, anything else resets both. A count that reaches its
 * threshold is a detection: it resets, and ejects the upstream unless that would eject more than
 * {@code max_ejection_percent} of the request's routes, or the detection is not enforced.
 *
 * <p>Unlike Envoy, which looks every {@code interval}, an ejection ends when its time is up, found
 * when the upstream is next asked about; the count of ejections that multiplies the next ejection
 * time goes down by one for each whole {@code interval} since the last one ended. Results that
 * come in while an upstream is ejected (from exchanges already under way) are not counted, as in
 * Envoy, where they cannot trigger a detection either; the counts start afresh once it returns.
 *
 * <p>An upstream is kept only while something about it is worth keeping: a failure count, an
 * ejection, or an ejection count still to wear off. Those idle for longer than the ejection times
 * are dropped once many are kept, so a forward proxy keeps state for the upstreams failing lately,
 * not for every one it ever met. And no more than {@link #MAX_UPSTREAMS} at once: when that many
 * are kept, a new upstream's failure first drops the servers that have a failure count and nothing
 * more (their counts start afresh); when the ejected and backed-off ones still fill the room, new
 * upstreams go uncounted until some wear off, looked at again once an {@code interval} has passed.
 *
 * <p>Success rate and failure percentage judge an upstream within a group ({@link Group}): a
 * cluster's endpoints, or the routes a chained proxy manager gave a request. A group counts each
 * member's requests and failures over the current {@code interval}; the first result after the
 * interval ends judges it, once, under the group's own lock (taken only to close the window), and
 * starts the next. The judging is outside any other lock and takes time in the group's size.
 * Statistics are by group, ejections by upstream: an upstream judged an outlier in one group is
 * ejected from all of them. At most {@link #MAX_GROUPS} groups are counted at once.
 */
final class OutlierDetector {

    private static final System.Logger LOG = System.getLogger(OutlierDetector.class.getName());

    /** Why an upstream was ejected, with Envoy's name for it in stats. */
    enum Type {
        CONSECUTIVE_5XX("consecutive_5xx"),
        CONSECUTIVE_GATEWAY_FAILURE("consecutive_gateway_failure"),
        SUCCESS_RATE("success_rate"),
        FAILURE_PERCENTAGE("failure_percentage");

        final String statName;

        Type(String statName) {
            this.statName = statName;
        }
    }

    /** An upstream passed over because it is ejected: the request is answered {@code 503} {@code UH} when every one is. */
    static final class Ejected extends IOException {
        Ejected(String upstream) {
            super("outlier detection ejected " + upstream);
        }
    }

    /** The counts {@link OutlierDetector} keeps in a cluster's stats ({@code cluster.<name>.outlier_detection.*}). */
    interface Counters {
        /** A detection of {@code type}, enforced or not ({@code ejections_detected_<type>}, and the deprecated {@code ejections_consecutive_5xx}). */
        void detected(Type type);

        /** An ejection made ({@code ejections_enforced_total} and {@code ejections_enforced_<type>}). */
        void enforced(Type type);

        /** An ejection not made because of {@code max_ejection_percent} ({@code ejections_overflow}). */
        void overflow();

        /** A chained proxy was asked whether it answers ({@link ProxyChecks}), and whether it did ({@code proxy_checks}, {@code proxy_checks_failed}). */
        default void checked(boolean answered) {}
    }

    /** How many upstreams are kept before idle ones are dropped. */
    private static final int SWEEP_AT = 1024;

    /** The most upstreams kept at once. */
    static final int MAX_UPSTREAMS = 16_384;

    /** The most groups counted at once ({@link Group}). */
    static final int MAX_GROUPS = 4096;

    private final OutlierDetection config;
    private final long baseNanos;
    private final long maxNanos;
    private final long intervalNanos;
    /** The cluster stats name of an upstream through a chained proxy (null for none) to {@code host:port}. */
    private final BiFunction<ChainedProxy, String, String> clusterName;
    /** The counters of an upstream's cluster. */
    private final BiFunction<ChainedProxy, String, Counters> counters;
    private final Map<String, Upstream> upstreams = new ConcurrentHashMap<>();
    /** The groups counted now, by a cluster's endpoints or the keys of a request's routes. */
    private final Map<List<String>, Group> groups = new ConcurrentHashMap<>();
    /** The fewest members a group must have to be counted: fewer can never be judged. */
    private final int groupMinimum;
    /** The keys of the upstreams ejected now (or until next asked about): what {@link #active} counts. */
    private final Set<String> ejected = ConcurrentHashMap.newKeySet();
    /** Taken to decide an ejection, so that two at once cannot both pass {@code max_ejection_percent}. */
    private final ReentrantLock ejecting = new ReentrantLock();
    private volatile int sweepAt = SWEEP_AT;
    /** The most upstreams kept at once ({@link #MAX_UPSTREAMS}; tests use fewer). */
    private final int maxUpstreams;
    /** Whether the last look for room found little ({@link #room}): the next waits for {@link #fullUntil}. */
    private volatile boolean full;
    private volatile long fullUntil;
    /** Whether the last look for room for a group found none ({@link #roomForGroup}): the next waits. */
    private volatile boolean groupsFull;
    private volatile long groupsFullUntil;
    /** How many times the groups were looked over for room, for tests. */
    private volatile int prunes;
    /** The time, in nanoseconds; tests replace it ({@link #clock(LongSupplier)}). */
    private volatile LongSupplier clock = System::nanoTime;

    OutlierDetector(OutlierDetection config, BiFunction<ChainedProxy, String, String> clusterName,
            BiFunction<ChainedProxy, String, Counters> counters) {
        this(config, clusterName, counters, MAX_UPSTREAMS);
    }

    /** As above, keeping at most {@code maxUpstreams} upstreams at once, for tests. */
    OutlierDetector(OutlierDetection config, BiFunction<ChainedProxy, String, String> clusterName,
            BiFunction<ChainedProxy, String, Counters> counters, int maxUpstreams) {
        this.maxUpstreams = maxUpstreams;
        this.config = config;
        this.baseNanos = config.baseEjectionTime().toNanos();
        this.maxNanos = config.maxEjectionTime().toNanos();
        this.intervalNanos = config.interval().toNanos();
        if (intervalNanos <= 0 || baseNanos <= 0 || maxNanos <= 0) {
            // (The builder refuses them: an interval of 0 would divide by 0 in refresh.)
            throw new IllegalArgumentException("outlier detection's times must be positive: " + config);
        }
        this.clusterName = clusterName;
        this.counters = counters;
        this.groupMinimum = Math.max(1, Math.min(config.successRateMinimumHosts(), config.failurePercentageMinimumHosts()));
    }

    OutlierDetection config() {
        return config;
    }

    /** Replaces the clock, for tests. */
    void clock(LongSupplier nanoTime) {
        this.clock = nanoTime;
    }

    /** Whether the upstream through {@code proxy} (null or the direct connection for none) to {@code hostAndPort} is ejected now. */
    boolean ejected(ChainedProxy proxy, String hostAndPort) {
        return ejected(key(proxy, hostAndPort));
    }

    /** Whether the upstream of {@code key} ({@link #key}) is ejected now. */
    boolean ejected(String key) {
        if (!ejected.contains(key)) return false;
        return isEjected(key, clock.getAsLong());
    }

    /**
     * Ends the ejection of the server {@code hostAndPort}, reached directly, if it is ejected: an
     * active health check of it passed (Envoy's {@code successful_active_health_check_uneject_host}).
     * Its failure counts start afresh; its count of ejections wears off as after any ejection.
     *
     * @return whether it was ejected
     */
    boolean uneject(String hostAndPort) {
        return unejectKey(key(null, hostAndPort));
    }

    /** {@link #uneject}, for the upstream of {@code key} ({@link #key}): a chained proxy too. */
    boolean unejectKey(String key) {
        if (!ejected.contains(key)) return false;
        long now = clock.getAsLong();
        boolean[] out = new boolean[1];
        upstreams.computeIfPresent(key, (k, u) -> {
            refresh(k, u, now);
            if (u.ejectedUntil != 0) {
                u.unejectedAt = now;
                u.returnedAt = now;
                u.ejectedUntil = 0;
                u.consecutive5xx = 0;
                u.consecutiveGatewayFailure = 0;
                ejected.remove(k);
                out[0] = true;
            }
            return u;
        });
        return out[0];
    }

    /**
     * {@code route} without the upstreams ejected now: {@code route} itself when none is, null
     * when every one is.
     */
    List<ChainedProxy> healthy(List<ChainedProxy> route, String hostAndPort) {
        if (ejected.isEmpty()) return route;
        List<ChainedProxy> healthy = null;
        for (int i = 0; i < route.size(); i++) {
            ChainedProxy candidate = route.get(i);
            if (ejected(candidate, hostAndPort)) {
                if (healthy == null) healthy = new ArrayList<>(route.subList(0, i));
            } else if (healthy != null) {
                healthy.add(candidate);
            }
        }
        if (healthy == null) return route;
        return healthy.isEmpty() ? null : healthy;
    }

    /**
     * Counts {@code status}, the result of an exchange with the upstream through {@code proxy}
     * (null or the direct connection for none) to {@code hostAndPort}: a response's status, or
     * what a failure counts as ({@code 503} for a failed connection or a reset, {@code 504} for a
     * timeout, {@code 200} for a tunnel made). {@code route} gives the request's routes, asked
     * for only when the upstream is to be ejected ({@code max_ejection_percent}).
     */
    void result(ChainedProxy proxy, String hostAndPort, int status, Supplier<List<ChainedProxy>> route) {
        result(proxy, hostAndPort, status, route, List.of());
    }

    /**
     * Counts a result as {@link #result(ChainedProxy, String, int, Supplier)} does, for a request
     * that could have gone to any of {@code endpoints} ({@code host:port}), its cluster's: they,
     * not its routes, are what {@code max_ejection_percent} is of when it went straight to one.
     */
    void result(ChainedProxy proxy, String hostAndPort, int status, Supplier<List<ChainedProxy>> route,
            List<String> endpoints) {
        result(proxy, hostAndPort, status, route, endpoints, null);
    }

    /**
     * The chained proxies a request's routes give, as a group of upstreams judged next to each
     * other ({@link #routeGroup}): their keys sorted, which name the group, and the proxies with
     * their keys and stand-ins, in the routes' order. A stand-in has only the address the proxy
     * gave, taken with its key: a detection, which may come as a connection is held, finds the
     * proxy's cluster stats by it, and asks the proxy nothing.
     */
    record RouteGroup(List<String> id, List<ChainedProxy> proxies, List<String> keys, List<ChainedProxy> standIns) {

        /** The key taken with {@code proxy}, this very object, or null when it is not one of them. */
        String keyOf(ChainedProxy proxy) {
            for (int i = 0; i < proxies.size(); i++) {
                if (proxies.get(i) == proxy) return keys.get(i);
            }
            return null;
        }
    }

    /**
     * The group of the chained proxies among {@code given}, a request's routes, made once for
     * them and kept with the request. The direct connection is left out: it is another upstream
     * for each destination, and would make a group of each. The keys are in order, so a manager
     * that gives the routes in turns still makes one group. Null when there is none: no routes,
     * too few proxies to judge, or a proxy whose address could not be had (its getter threw),
     * whose results are then counted in no group.
     */
    RouteGroup routeGroup(List<ChainedProxy> given) {
        if (given == null) return null;
        List<ChainedProxy> proxies = new ArrayList<>(given.size());
        for (ChainedProxy candidate : given) {
            if (!direct(candidate)) proxies.add(candidate);
        }
        if (proxies.size() < groupMinimum) return null;
        List<String> keys = new ArrayList<>(proxies.size());
        List<ChainedProxy> standIns = new ArrayList<>(proxies.size());
        try {
            // (A chained proxy's key is its address, whatever the destination.)
            for (ChainedProxy candidate : proxies) {
                keys.add(key(candidate, ""));
                java.net.InetSocketAddress address = candidate.getChainedProxyAddress();
                standIns.add(() -> address);
            }
        } catch (RuntimeException e) {
            LOG.log(System.Logger.Level.DEBUG, "outlier detection: a route's chained proxy address failed; its "
                    + "results are counted in no group", e);
            return null;
        }
        List<String> sorted = new ArrayList<>(keys);
        sorted.sort(null);
        return new RouteGroup(List.copyOf(sorted), List.copyOf(proxies), List.copyOf(keys), List.copyOf(standIns));
    }

    /**
     * Counts a result as {@link #result(ChainedProxy, String, int, Supplier, List)} does, and in
     * the group the upstream is one of for success rate and failure percentage: {@code endpoints}
     * when it went straight to one of them, else {@code given}, the group of the routes a
     * chained proxy manager gave the request ({@link #routeGroup}; null for none).
     */
    void result(ChainedProxy proxy, String hostAndPort, int status, Supplier<List<ChainedProxy>> route,
            List<String> endpoints, RouteGroup given) {
        result(proxy, hostAndPort, status, route, endpoints, given, null);
    }

    /**
     * Counts a result as {@link #result(ChainedProxy, String, int, Supplier, List, RouteGroup)}
     * does, for an attempt on a connection to {@code proxy} made through another spelling of it,
     * under {@code carrierKey} ({@link #key}; null for none): not in the group while that key is
     * ejected, as for a result counted on the connection.
     */
    void result(ChainedProxy proxy, String hostAndPort, int status, Supplier<List<ChainedProxy>> route,
            List<String> endpoints, RouteGroup given, String carrierKey) {
        ChainedProxy via = direct(proxy) ? null : proxy;
        String key = key(via, hostAndPort);
        count(key, via == null, hostAndPort, () -> clusterName.apply(via, hostAndPort),
                () -> counters.apply(via, hostAndPort), status, route, endpoints, given, key,
                carrierKey != null ? carrierKey : key);
    }

    /**
     * Counts a result as {@link #result(ChainedProxy, String, int, Supplier, List)} does, for the
     * upstream a connection went through as it was made: by its {@code key} ({@link #key}) and its
     * cluster's {@code name} and {@code stats}, recorded then, so that no chained proxy's code runs
     * while the connection is held.
     */
    void result(String key, String hostAndPort, String name, Counters stats, int status,
            Supplier<List<ChainedProxy>> route, List<String> endpoints) {
        result(key, hostAndPort, name, stats, status, route, endpoints, null);
    }

    /**
     * Counts a result as {@link #result(String, String, String, Counters, int, Supplier, List,
     * RouteGroup, String)} does, in the group under {@code key}.
     */
    void result(String key, String hostAndPort, String name, Counters stats, int status,
            Supplier<List<ChainedProxy>> route, List<String> endpoints, RouteGroup given) {
        result(key, hostAndPort, name, stats, status, route, endpoints, given, key);
    }

    /**
     * Counts a result as {@link #result(String, String, String, Counters, int, Supplier, List)}
     * does, and in the group of {@code endpoints} or {@code given}, as {@link
     * #result(ChainedProxy, String, int, Supplier, List, RouteGroup)} does: there under {@code
     * groupKey}, the key the group has the upstream under. That is {@code key} but for a connection
     * made through another spelling of the route it was taken for ({@code localhost:3128} for
     * {@code 127.0.0.1:3128}): the route's key then ({@link RouteGroup#keyOf}), so that it counts
     * once, as that member.
     */
    void result(String key, String hostAndPort, String name, Counters stats, int status,
            Supplier<List<ChainedProxy>> route, List<String> endpoints, RouteGroup given, String groupKey) {
        count(key, key.startsWith(DIRECT_KEY), hostAndPort, () -> name, () -> stats, status, route, endpoints, given,
                groupKey, key);
    }

    /**
     * Counts a failure through the chained proxy {@code key} that turned out to be the proxy's only
     * later ({@link ProxyChecks}): as of {@code at}, when it happened, unless it is {@code over}.
     * One of an interval or of a time in service that has ended since counts in none.
     *
     * @param route the request's routes, null if it was given none
     * @param own the key of the connection it came on, not counted in the group while that is ejected
     */
    void failed(String key, String hostAndPort, String name, Counters stats, int status, Supplier<List<ChainedProxy>> route,
            RouteGroup given, String groupKey, String own, long at, BooleanSupplier over) {
        count(key, false, hostAndPort, () -> name, () -> stats, status, route, List.of(), given, groupKey, own, at, over);
    }

    /** The checks of chained proxies that requests failed through. */
    final ProxyChecks checks = new ProxyChecks(() -> clock.getAsLong());

    private void count(String key, boolean direct, String hostAndPort, Supplier<String> name,
            Supplier<Counters> stats, int status, Supplier<List<ChainedProxy>> route, List<String> endpoints,
            RouteGroup given, String groupKey, String own) {
        count(key, direct, hostAndPort, name, stats, status, route, endpoints, given, groupKey, own, clock.getAsLong(), null);
    }

    /** As above, for a result of {@code now}, or of before it, with {@code over} then ({@link #failed}). */
    private void count(String key, boolean direct, String hostAndPort, Supplier<String> name,
            Supplier<Counters> stats, int status, Supplier<List<ChainedProxy>> route, List<String> endpoints,
            RouteGroup given, String groupKey, String own, long now, BooleanSupplier over) {
        if (over != null && over.getAsBoolean()) return;
        countInGroup(direct, hostAndPort, own, groupKey, status >= 500 && status <= 599, now, over != null, endpoints, given);
        if (status < 500 || status > 599) {
            // (First: a failure from before that is counted just now looks at this as it is.)
            if (!direct) checks.succeeded(key);
            upstreams.computeIfPresent(key, (k, u) -> {
                refresh(k, u, now);
                u.consecutive5xx = 0;
                u.consecutiveGatewayFailure = 0;
                u.lastSeen = now;
                return u.idle() ? null : u;
            });
            return;
        }
        // (A new upstream is counted only if there is room for it.)
        if (upstreams.size() >= maxUpstreams && !upstreams.containsKey(key) && !room(now)) return;
        boolean gateway = status == 502 || status == 503 || status == 504;
        boolean[] detected = new boolean[2];
        upstreams.compute(key, (k, u) -> {
            if (over != null && (over.getAsBoolean() || u != null && u.returnedAt != 0 && now - u.returnedAt < 0)) return u;
            if (u == null) u = new Upstream(name.get());
            refresh(k, u, now);
            u.lastSeen = now;
            if (u.ejectedUntil != 0) return u;
            if (gateway) {
                if (config.consecutiveGatewayFailure() > 0
                        && ++u.consecutiveGatewayFailure >= config.consecutiveGatewayFailure()) {
                    u.consecutiveGatewayFailure = 0;
                    detected[0] = true;
                }
            } else {
                u.consecutiveGatewayFailure = 0;
            }
            if (config.consecutive5xx() > 0 && ++u.consecutive5xx >= config.consecutive5xx()) {
                u.consecutive5xx = 0;
                detected[1] = true;
            }
            return u;
        });
        List<String> peers = direct ? endpoints : List.of();
        if (detected[0]) detected(key, hostAndPort, name, stats, Type.CONSECUTIVE_GATEWAY_FAILURE, route, peers, null, over);
        if (detected[1]) detected(key, hostAndPort, name, stats, Type.CONSECUTIVE_5XX, route, peers, null, over);
        if (upstreams.size() >= sweepAt) sweep(now);
    }

    /**
     * A detection of {@code type} for the upstream under {@code key}: counted, then an ejection,
     * unless the upstream is ejected already, the ejection would go over {@code
     * max_ejection_percent} of the request's routes ({@code endpoints} instead, when not empty; or
     * {@code members}, upstreams' keys, when not null: a group's), or the detection is not enforced.
     *
     * @param over whether the failure counts no more ({@link #failed}); null if it does
     */
    private void detected(String key, String hostAndPort, Supplier<String> name, Supplier<Counters> counted, Type type,
            Supplier<List<ChainedProxy>> route, List<String> endpoints, List<String> members, BooleanSupplier over) {
        Counters stats = counted.get();
        // The request's routes, as the upstreams that may not all be ejected: Envoy's cluster.
        // (Asked for before the lock: it may call the chained proxy manager.)
        Set<String> group = new HashSet<>();
        group.add(key);
        for (String endpoint : endpoints) group.add(key(null, endpoint));
        if (members != null) group.addAll(members);
        List<ChainedProxy> routes = route == null || !endpoints.isEmpty() ? null : route.get();
        if (routes != null) {
            for (ChainedProxy candidate : routes) group.add(key(candidate, hostAndPort));
        }
        ejecting.lock();
        try {
            long now = clock.getAsLong();
            if (isEjected(key, now) || over != null && over.getAsBoolean()) return;
            stats.detected(type);
            int active = 0;
            for (String other : group) {
                if (!other.equals(key) && isEjected(other, now)) active++;
            }
            boolean eject = 100.0 * (active + 1) / group.size() <= config.maxEjectionPercent()
                    || config.alwaysEjectOneHost() && active == 0;
            if (!eject) {
                stats.overflow();
                return;
            }
            int enforcing = switch (type) {
                case CONSECUTIVE_5XX -> config.enforcingConsecutive5xx();
                case CONSECUTIVE_GATEWAY_FAILURE -> config.enforcingConsecutiveGatewayFailure();
                case SUCCESS_RATE -> config.enforcingSuccessRate();
                case FAILURE_PERCENTAGE -> config.enforcingFailurePercentage();
            };
            if (enforcing < 100 && (enforcing <= 0 || ThreadLocalRandom.current().nextInt(100) >= enforcing)) return;
            long[] until = new long[1];
            upstreams.compute(key, (k, u) -> {
                if (over != null && over.getAsBoolean()) return u;
                if (u == null) u = new Upstream(name.get());
                refresh(k, u, now);
                // Envoy's backoff: one more ejection, as long as the time it multiplies is under the cap.
                if (times(baseNanos, u.ejections) < maxNanos + baseNanos) u.ejections++;
                long time = Math.min(times(baseNanos, u.ejections), maxNanos);
                // (Never 0, which means not ejected.)
                u.ejectedUntil = now + time == 0 ? 1 : now + time;
                u.consecutive5xx = 0;
                u.consecutiveGatewayFailure = 0;
                ejected.add(k);
                until[0] = time;
                return u;
            });
            if (until[0] == 0) return;
            stats.enforced(type);
            if (LOG.isLoggable(System.Logger.Level.DEBUG)) {
                LOG.log(System.Logger.Level.DEBUG, "outlier detection: ejecting "
                        + (key.startsWith(DIRECT_KEY) ? hostAndPort : "chained proxy " + key.substring(PROXY_KEY.length()))
                        + " for " + until[0] / 1_000_000 + " ms (" + type.statName + ")");
            }
        } finally {
            ejecting.unlock();
        }
    }

    /**
     * Counts a result of the upstream under {@code key} in its group ({@link Group}), first
     * judging the group's last interval if it is over. Not while the upstream is ejected, as in
     * Envoy: under {@code key}, or under {@code own}, the key of the connection the result came on
     * when it was made through another spelling of the route; not for a group too small to be
     * judged, or when {@link #MAX_GROUPS} are counted.
     */
    private void countInGroup(boolean direct, String hostAndPort, String own, String key, boolean failure, long now, boolean late,
            List<String> endpoints, RouteGroup given) {
        List<String> id;
        if (direct) {
            if (endpoints.size() < groupMinimum) return;
            id = endpoints;
        } else {
            if (given == null) return;
            id = given.id();
        }
        if (ejected.contains(key) && isEjected(key, now)) return;
        if (!own.equals(key) && ejected.contains(own) && isEjected(own, now)) return;
        Group group = groups.get(id);
        if (group == null) {
            if (groups.size() >= MAX_GROUPS && !roomForGroup(now)) return;
            group = groups.computeIfAbsent(id, k -> direct ? Group.ofEndpoints(endpoints, now)
                    : Group.ofRoutes(given, hostAndPort, now));
        }
        Integer member = group.index.get(key);
        if (member == null) return;
        if (late && now - group.windowStart < 0) return;
        judge(group, now);
        // (A result that comes in as another thread ends the interval may count in either: one
        // request either way, which the comparison does not need to be exact about.)
        group.requests.incrementAndGet(member);
        if (failure) group.failures.incrementAndGet(member);
    }

    /**
     * Judges {@code group}'s interval if it is over, once: the counts are taken and the next
     * interval starts under the group's lock, then compared outside it. An interval judged an
     * interval or more after its end is dropped instead.
     */
    void judge(Group group, long now) {
        if (now - group.windowStart < intervalNanos) return;
        int n = group.keys.length;
        long[] requests = new long[n];
        long[] failures = new long[n];
        group.judging.lock();
        try {
            long start = group.windowStart;
            if (now - start < intervalNanos) return;
            for (int i = 0; i < n; i++) {
                requests[i] = group.requests.getAndSet(i, 0);
                failures[i] = group.failures.getAndSet(i, 0);
            }
            // (After the counts are taken: a result that sees the new interval counts in it.)
            group.windowStart = now;
            if (now - start >= 2 * intervalNanos) return;
            group.judged++;
        } finally {
            group.judging.unlock();
        }
        for (int i : successRateOutliers(requests, failures)) detected(group, i, Type.SUCCESS_RATE);
        for (int i : failurePercentageOutliers(requests, failures)) detected(group, i, Type.FAILURE_PERCENTAGE);
    }

    /**
     * A detection of {@code type} for {@code group}'s {@code member}, judged next to the group's
     * members ({@code max_ejection_percent} is of them). One member's failure (its stats, its
     * chained proxy's code) is logged, and leaves the others' detections be.
     */
    private void detected(Group group, int member, Type type) {
        String key = group.keys[member];
        ChainedProxy via = group.vias[member];
        String host = group.hosts[member];
        try {
            detected(key, host, () -> clusterName.apply(via, host), () -> counters.apply(via, host), type, null,
                    List.of(), group.memberKeys, null);
        } catch (RuntimeException e) {
            LOG.log(System.Logger.Level.WARNING, "outlier detection: a " + type.statName + " detection failed", e);
        }
    }

    /**
     * The members whose success rate is below the mean of those with {@code
     * success_rate_request_volume} requests or more, less {@code success_rate_stdev_factor}
     * thousandths of their standard deviation, when there are {@code success_rate_minimum_hosts}
     * of them.
     */
    List<Integer> successRateOutliers(long[] requests, long[] failures) {
        int counted = 0;
        double sum = 0;
        double[] rate = new double[requests.length];
        for (int i = 0; i < requests.length; i++) {
            if (requests[i] < config.successRateRequestVolume() || requests[i] == 0) continue;
            rate[i] = 100.0 * (requests[i] - failures[i]) / requests[i];
            sum += rate[i];
            counted++;
        }
        if (counted == 0 || counted < config.successRateMinimumHosts()) return List.of();
        double mean = sum / counted;
        double squares = 0;
        for (int i = 0; i < requests.length; i++) {
            if (requests[i] < config.successRateRequestVolume() || requests[i] == 0) continue;
            squares += (rate[i] - mean) * (rate[i] - mean);
        }
        double threshold = mean - config.successRateStdevFactor() / 1000.0 * Math.sqrt(squares / counted);
        List<Integer> outliers = new ArrayList<>();
        for (int i = 0; i < requests.length; i++) {
            if (requests[i] >= config.successRateRequestVolume() && requests[i] > 0 && rate[i] < threshold) {
                outliers.add(i);
            }
        }
        return outliers;
    }

    /**
     * The members with {@code failure_percentage_request_volume} requests or more whose failures
     * are {@code failure_percentage_threshold} percent of them or more, when there are {@code
     * failure_percentage_minimum_hosts} members with that many requests.
     */
    List<Integer> failurePercentageOutliers(long[] requests, long[] failures) {
        int counted = 0;
        for (long r : requests) {
            if (r >= config.failurePercentageRequestVolume() && r > 0) counted++;
        }
        if (counted == 0 || counted < config.failurePercentageMinimumHosts()) return List.of();
        List<Integer> outliers = new ArrayList<>();
        for (int i = 0; i < requests.length; i++) {
            if (requests[i] >= config.failurePercentageRequestVolume() && requests[i] > 0
                    && 100.0 * failures[i] / requests[i] >= config.failurePercentageThreshold()) {
                outliers.add(i);
            }
        }
        return outliers;
    }

    /**
     * Makes room for one more group when {@link #MAX_GROUPS} are counted: drops those whose last
     * interval ended an interval or more ago. Returns whether there is room. When there is none,
     * the next look waits an {@code interval}, so that a full map does not cost a look at every
     * result.
     */
    private boolean roomForGroup(long now) {
        if (groupsFull && now - groupsFullUntil < 0) return groups.size() < MAX_GROUPS;
        groups.values().removeIf(g -> now - g.windowStart >= 2 * intervalNanos);
        prunes++;
        groupsFull = groups.size() >= MAX_GROUPS;
        groupsFullUntil = now + intervalNanos;
        return !groupsFull;
    }

    /** How many groups are counted, and how many times they were looked over for room, for tests. */
    int groups() {
        return groups.size();
    }

    int prunes() {
        return prunes;
    }

    /** The groups counted now, for tests. */
    List<Group> groupsNow() {
        return List.copyOf(groups.values());
    }

    /** The group counted for {@code id} ({@link #count}), for tests; null for none. */
    Group group(List<String> id) {
        return groups.get(id);
    }

    /** Whether the upstream under {@code key} is ejected at {@code now}, ending an ejection whose time is up. */
    private boolean isEjected(String key, long now) {
        boolean[] out = new boolean[1];
        // (Kept even when idle: a detection asks just before it ejects.)
        upstreams.computeIfPresent(key, (k, u) -> {
            refresh(k, u, now);
            out[0] = u.ejectedUntil != 0;
            return u;
        });
        // (refresh has forgotten an ejection that ended, under its lock: out here it might be a new one.)
        return out[0];
    }

    /**
     * Brings {@code u} to {@code now}: an ejection whose time is up ends (its counts start
     * afresh), and the ejection count wears off by one for every whole interval in service.
     * Called under {@code u}'s map entry.
     */
    private void refresh(String key, Upstream u, long now) {
        if (u.ejectedUntil != 0 && now - u.ejectedUntil >= 0) {
            u.unejectedAt = u.ejectedUntil;
            u.returnedAt = u.ejectedUntil;
            u.ejectedUntil = 0;
            u.consecutive5xx = 0;
            u.consecutiveGatewayFailure = 0;
            ejected.remove(key);
        }
        if (u.ejectedUntil == 0 && u.ejections > 0) {
            long intervals = (now - u.unejectedAt) / intervalNanos;
            if (intervals > 0) {
                long worn = Math.min(u.ejections, intervals);
                u.ejections -= worn;
                u.unejectedAt += worn * intervalNanos;
            }
        }
    }

    /** Drops the upstreams that are not ejected and have seen nothing for longer than any ejection lasts. */
    private void sweep(long now) {
        long stale = Math.max(maxNanos, intervalNanos) + intervalNanos;
        for (String key : List.copyOf(upstreams.keySet())) {
            upstreams.computeIfPresent(key, (k, u) -> {
                refresh(k, u, now);
                return u.ejectedUntil == 0 && (u.idle() || now - u.lastSeen > stale) ? null : u;
            });
        }
        sweepAt = Math.max(SWEEP_AT, upstreams.size() * 2);
    }

    /**
     * Makes room for one more upstream when {@link #maxUpstreams} are kept: drops the idle ones
     * ({@link #sweep}), then, if over three quarters are still kept, the servers that have only a
     * failure count. Returns whether there is room. When over three quarters are still kept
     * (ejected, with an ejection count still to wear off, or chained proxies), the next look waits
     * an {@code interval}, so that a full map does not cost a look at every new upstream.
     */
    private boolean room(long now) {
        if (full && now - fullUntil < 0) return upstreams.size() < maxUpstreams;
        sweep(now);
        int enough = maxUpstreams - maxUpstreams / 4;
        if (upstreams.size() > enough) {
            for (String key : List.copyOf(upstreams.keySet())) {
                // (Chained proxies are kept: few, and shared by every destination.)
                if (key.startsWith("proxy|")) continue;
                upstreams.computeIfPresent(key, (k, u) -> {
                    refresh(k, u, now);
                    return u.ejectedUntil == 0 && u.ejections == 0 ? null : u;
                });
            }
        }
        int kept = upstreams.size();
        full = kept > enough;
        fullUntil = now + intervalNanos;
        if (full) {
            LOG.log(System.Logger.Level.DEBUG, "outlier detection: " + kept
                    + " upstreams kept, most of them ejected or backed off; new ones are not counted for a while");
        }
        return kept < maxUpstreams;
    }

    /** How many upstreams counted in the cluster {@code cluster} are ejected now: its {@code ejections_active} gauge. */
    int active(String cluster) {
        if (ejected.isEmpty()) return 0;
        long now = clock.getAsLong();
        int n = 0;
        for (String key : List.copyOf(ejected)) {
            Upstream u = upstreams.get(key);
            if (u != null && u.cluster.equals(cluster) && isEjected(key, now)) n++;
        }
        return n;
    }

    /** How many upstreams are kept now, for tests. */
    int upstreams() {
        return upstreams.size();
    }

    private static boolean direct(ChainedProxy proxy) {
        return proxy == null || proxy == ChainedProxyAdapter.FALLBACK_TO_DIRECT_CONNECTION;
    }

    /** {@code nanos} times {@code n}, or {@link Long#MAX_VALUE} past it. */
    static long times(long nanos, long n) {
        return n > 0 && nanos > Long.MAX_VALUE / n ? Long.MAX_VALUE : nanos * n;
    }

    /** The upstream's key, as {@link UpstreamCircuitBreakers} keys it. */
    static String key(ChainedProxy proxy, String hostAndPort) {
        if (direct(proxy)) return DIRECT_KEY + HostNames.ofAuthority(hostAndPort);
        String address = UpstreamCircuitBreakers.proxyAddress(proxy);
        return PROXY_KEY + (address == null ? "?" : address);
    }

    /** What begins the key of an upstream reached directly, and of one through a chained proxy. */
    private static final String DIRECT_KEY = "host|";
    private static final String PROXY_KEY = "proxy|";

    /** Whether {@code key} ({@link #key}) is a chained proxy's. */
    static boolean isProxy(String key) {
        return key.startsWith(PROXY_KEY);
    }

    /**
     * Upstreams judged next to each other by success rate and failure percentage: a cluster's
     * endpoints, or the routes a chained proxy manager gave a request, Envoy's cluster. It counts
     * each member's requests and failures over the interval that started at {@link #windowStart}.
     */
    static final class Group {
        /** The members' keys ({@link #key}). */
        final String[] keys;
        /**
         * The members' chained proxies' stand-ins ({@link RouteGroup#standIns}; null for a server's),
         * and the {@code host:port} each was counted for.
         */
        final ChainedProxy[] vias;
        final String[] hosts;
        final Map<String, Integer> index = new java.util.HashMap<>();
        /** The members' keys, what {@code max_ejection_percent} is of. */
        final List<String> memberKeys;
        final AtomicLongArray requests;
        final AtomicLongArray failures;
        /** Taken to close an interval ({@link #judge}). */
        final ReentrantLock judging = new ReentrantLock();
        volatile long windowStart;
        /** How many intervals have been judged, for tests; under {@link #judging}. */
        int judged;

        private Group(String[] keys, long now) {
            int size = keys.length;
            this.keys = keys;
            this.memberKeys = List.of(keys);
            this.vias = new ChainedProxy[size];
            this.hosts = new String[size];
            this.requests = new AtomicLongArray(size);
            this.failures = new AtomicLongArray(size);
            this.windowStart = now;
        }

        static Group ofEndpoints(List<String> endpoints, long now) {
            List<String> copy = List.copyOf(endpoints);
            String[] keys = new String[copy.size()];
            for (int i = 0; i < keys.length; i++) keys[i] = key(null, copy.get(i));
            Group g = new Group(keys, now);
            for (int i = 0; i < copy.size(); i++) {
                g.hosts[i] = copy.get(i);
                g.index.putIfAbsent(g.keys[i], i);
            }
            return g;
        }

        /**
         * The group of {@code given}'s chained proxies, under the keys taken with them ({@link
         * RouteGroup#keys()}): no chained proxy's code runs here.
         */
        static Group ofRoutes(RouteGroup given, String hostAndPort, long now) {
            Group g = new Group(given.keys().toArray(new String[0]), now);
            for (int i = 0; i < g.keys.length; i++) {
                g.vias[i] = given.standIns().get(i);
                g.hosts[i] = hostAndPort;
                g.index.putIfAbsent(g.keys[i], i);
            }
            return g;
        }

        /** {@return the intervals judged so far} */
        int judged() {
            judging.lock();
            try {
                return judged;
            } finally {
                judging.unlock();
            }
        }
    }

    /** What is known of one upstream; guarded by its map entry ({@link ConcurrentHashMap#compute}). */
    private static final class Upstream {
        final String cluster;
        int consecutive5xx;
        int consecutiveGatewayFailure;
        /** When its ejection ends ({@link System#nanoTime()} clock), or 0 while it is in service. */
        long ejectedUntil;
        /** How many times it has been ejected, less what has worn off: what multiplies the next ejection time. */
        long ejections;
        /** When its last ejection ended, and 0 before one has. */
        long returnedAt;
        /** Since when the ejection count has been wearing off. */
        long unejectedAt;
        long lastSeen;

        Upstream(String cluster) {
            this.cluster = cluster;
        }

        /** Whether nothing about it is worth keeping. */
        boolean idle() {
            return consecutive5xx == 0 && consecutiveGatewayFailure == 0 && ejectedUntil == 0 && ejections == 0;
        }
    }
}

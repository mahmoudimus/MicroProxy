package org.microproxy.impl;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicIntegerArray;
import java.util.function.BiFunction;
import org.microproxy.ChainedProxy;
import org.microproxy.ChainedProxyAdapter;
import org.microproxy.CircuitBreakers;
import org.microproxy.HostNames;
import org.microproxy.RetryPolicy;
import org.microproxy.stats.TagExtractor;

/**
 * The proxy's {@link CircuitBreakers} at work: what each upstream has in use now, by resource,
 * against its thresholds. An upstream is a destination {@code host:port} for what goes straight to
 * the server, and a chained proxy (by its address) for what goes through one, whatever cluster
 * its stats are counted in.
 *
 * <p>Every {@link #tryAcquire} that returns a slot must have the slot {@link Slot#release()
 * released} exactly once, on every path (releasing again does nothing). An upstream with nothing
 * in use is forgotten, so a forward proxy keeps state only for the upstreams it is using now.
 *
 * <p>A breaker is open while its resource is at its limit. Which upstreams' breakers are open is
 * summed per cluster stats name ({@link OpenCounts}), for the {@code circuit_breakers.default.*_open}
 * gauges, which are as bounded as the clusters are.
 *
 * <p>A retry holds a {@link Resource#RETRIES} slot of the upstream its request is charged to
 * ({@link #tryAcquireRetry}), which a retry budget ({@link RetryPolicy.Budget}) weighs against
 * that upstream's requests in progress. Breakers that are all off count nothing, until a retry
 * budget needs the counts ({@link #countRequests()}).
 *
 * <p>A slot taken for a request routed to a reverse proxy's cluster with thresholds of its own
 * ({@link CircuitBreakers#forCluster}) also holds a slot of the cluster as a whole: refused when
 * either is full, and both given back by its one {@link Slot#release()}. A connection's slot
 * holds its cluster's for as long as the connection is open, whichever cluster's requests it then
 * serves.
 */
final class UpstreamCircuitBreakers {

    /** A resource a breaker limits, with the threshold's name and its gauge's. */
    enum Resource {
        CONNECTIONS("max_connections", "cx_open"),
        PENDING_REQUESTS("max_pending_requests", "rq_pending_open"),
        REQUESTS("max_requests", "rq_open"),
        RETRIES("max_retries", "rq_retry_open");

        final String threshold;
        final String gauge;

        Resource(String threshold, String gauge) {
            this.threshold = threshold;
            this.gauge = gauge;
        }

        int max(CircuitBreakers.Thresholds t) {
            return switch (this) {
                case CONNECTIONS -> t.maxConnections();
                case PENDING_REQUESTS -> t.maxPendingRequests();
                case REQUESTS -> t.maxRequests();
                case RETRIES -> t.maxRetries();
            };
        }
    }

    /** A connection refused because the upstream's {@code max_connections} breaker is open. */
    static final class Overflow extends IOException {
        final Resource resource;

        Overflow(Resource resource, String upstream) {
            super("circuit breaker open: " + resource.threshold + " reached for " + upstream);
            this.resource = resource;
        }
    }

    /**
     * How many upstreams have each breaker open, per cluster stats name: what the cluster's {@code
     * circuit_breakers.default.*_open} gauges read (1 while any is open). A cluster is kept only
     * while one of its breakers is open, so the state is bounded by the upstreams at a limit now,
     * not by every cluster that ever reached one.
     */
    static class OpenCounts {
        private final Map<String, AtomicIntegerArray> byCluster = new ConcurrentHashMap<>();

        /** How many upstreams counted in {@code cluster} have {@code resource}'s breaker open. */
        int open(String cluster, Resource resource) {
            AtomicIntegerArray counts = byCluster.get(cluster);
            return counts == null ? 0 : counts.get(resource.ordinal());
        }

        void add(String cluster, Resource resource, int delta) {
            // (Under the entry's lock: an entry is dropped only when no breaker of the cluster is open.)
            byCluster.compute(cluster, (k, counts) -> {
                if (counts == null) counts = new AtomicIntegerArray(Resource.values().length);
                counts.addAndGet(resource.ordinal(), delta);
                for (int i = 0; i < counts.length(); i++) {
                    if (counts.get(i) != 0) return counts;
                }
                return null;
            });
        }

        /** How many clusters have a breaker open now. */
        int clusters() {
            return byCluster.size();
        }
    }

    /** A slot that releases nothing: the breakers are off. */
    static final Slot NONE = new Slot(null, null, null);

    /** Changes with a reload ({@link #change}), as the two after it. */
    private volatile CircuitBreakers config;
    /** No upstream has a limit: nothing is counted, unless {@link #counting}. */
    private volatile boolean off;
    /** What is in use is counted even with no limits, for retry budgets ({@link #countRequests()}). */
    private volatile boolean counting;
    private final OpenCounts open;
    /** The cluster stats name of an upstream, for {@link #open}. */
    private final BiFunction<ChainedProxy, String, String> clusterName;
    /** The thresholds of the clusters as a whole ({@link CircuitBreakers#clusters()}), by their names in lower case. */
    private volatile Map<String, CircuitBreakers.Thresholds> clusterThresholds;
    private final Map<String, Upstream> upstreams = new ConcurrentHashMap<>();

    /**
     * @param config the thresholds
     * @param open where open breakers are summed per cluster
     * @param clusterName the cluster stats name of the upstream through a chained proxy (null for a
     *     direct one) to {@code host:port}
     */
    UpstreamCircuitBreakers(CircuitBreakers config, OpenCounts open, BiFunction<ChainedProxy, String, String> clusterName) {
        this.config = config;
        this.off = config.isUnlimited();
        this.open = open;
        this.clusterName = clusterName;
        this.clusterThresholds = byName(config);
    }

    /** The thresholds of whole clusters: a cluster's name is one whatever its case, as the routes name it. */
    private static Map<String, CircuitBreakers.Thresholds> byName(CircuitBreakers config) {
        Map<String, CircuitBreakers.Thresholds> byCluster = new java.util.HashMap<>();
        config.clusters().forEach((name, t) -> byCluster.put(name.toLowerCase(Locale.ROOT), t));
        return byCluster;
    }

    /**
     * Limits by {@code next} from now on. What is in use stays counted, and in use: under a lower limit nothing more is
     * admitted until there is room. What was not counted, as nothing limited it, is not until it ends.
     */
    void change(CircuitBreakers next) {
        config = next;
        clusterThresholds = byName(next);
        off = next.isUnlimited();
        for (String key : upstreams.keySet()) {
            upstreams.computeIfPresent(key, (k, u) -> {
                CircuitBreakers.Thresholds then = thresholds(k);
                for (Resource r : Resource.values()) {
                    int n = u.inUse[r.ordinal()];
                    boolean was = isOpen(n, r.max(u.thresholds));
                    boolean is = isOpen(n, r.max(then));
                    if (was != is) open.add(u.cluster, r, is ? 1 : -1);
                }
                u.thresholds = then;
                return u;
            });
        }
    }

    /** The thresholds of the entry {@code key}, by the {@link #config} there is now. */
    private CircuitBreakers.Thresholds thresholds(String key) {
        CircuitBreakers by = config;
        String of = key.substring(key.indexOf('|') + 1);
        if (key.startsWith("host|")) return by.thresholdsForHost(of);
        if (key.startsWith("proxy|")) return of.equals("?") ? by.thresholds() : by.thresholdsForChainedProxy(of);
        CircuitBreakers.Thresholds t = clusterThresholds.get(of);
        return t != null ? t : CircuitBreakers.unlimited().thresholds();
    }

    /** Whether a gauge says that {@code n} in use have reached {@code max}: never for a limit of none, which none reach. */
    private static boolean isOpen(int n, int max) {
        return max > 0 && n >= max;
    }

    CircuitBreakers config() {
        return config;
    }

    /** The thresholds of the cluster {@code cluster} as a whole, whatever the case of its name; null for none. */
    CircuitBreakers.Thresholds clusterThresholds(String cluster) {
        return clusterThresholds.get(cluster.toLowerCase(Locale.ROOT));
    }

    /**
     * Takes one of {@code resource} of the upstream that {@code proxy} (null or {@link
     * ChainedProxyAdapter#FALLBACK_TO_DIRECT_CONNECTION} for none) leads to on the way to {@code
     * hostAndPort}.
     *
     * @return the slot to release once the resource is no longer used, or null when the
     *     upstream's breaker for it is open
     */
    Slot tryAcquire(Resource resource, ChainedProxy proxy, String hostAndPort) {
        return tryAcquire(resource, proxy, hostAndPort, null);
    }

    /**
     * As {@link #tryAcquire(Resource, ChainedProxy, String)}, for a request routed to the
     * reverse proxy's cluster {@code cluster}: with thresholds of its own, the slot holds one of
     * the cluster's too, and is refused when either the upstream's or the cluster's breaker is
     * open.
     *
     * @param cluster the routes cluster's name, or null for a request routed to none
     */
    Slot tryAcquire(Resource resource, ChainedProxy proxy, String hostAndPort, String cluster) {
        return tryAcquire(resource, proxy, hostAndPort, cluster, null);
    }

    /**
     * As {@link #tryAcquire(Resource, ChainedProxy, String, String)}, telling in {@code
     * byCluster[0]} (when given) whether a refusal was the cluster's: then no other upstream of
     * the request would be admitted either. The cluster's slot is taken first, so a full cluster
     * leaves the upstream's counts alone.
     */
    Slot tryAcquire(Resource resource, ChainedProxy proxy, String hostAndPort, String cluster, boolean[] byCluster) {
        if (off && !counting) return NONE;
        ChainedProxy via = proxy == ChainedProxyAdapter.FALLBACK_TO_DIRECT_CONNECTION ? null : proxy;
        // (Before the cluster's slot: a chained proxy's getter may throw.)
        String key = key(via, hostAndPort);
        Slot whole = null;
        if (cluster != null) {
            whole = acquireCluster(cluster, resource);
            if (whole == null) {
                if (byCluster != null) byCluster[0] = true;
                return null;
            }
        }
        Slot slot;
        try {
            slot = acquire(key, resource,
                    () -> new Upstream(thresholds(via, hostAndPort), clusterName.apply(via, hostAndPort)));
        } catch (RuntimeException | Error e) {
            // (The thresholds or the stats name of a new upstream: a chained proxy's getter threw.)
            if (whole != null) whole.release();
            throw e;
        }
        if (slot == null) {
            if (whole != null) whole.release();
            return null;
        }
        if (whole == null) return slot;
        slot.cluster = cluster;
        slot.whole = whole;
        return slot;
    }

    /** A slot of the cluster {@code cluster} as a whole: {@link #NONE} without thresholds of its own, null when full. */
    private Slot acquireCluster(String cluster, Resource resource) {
        CircuitBreakers.Thresholds t = clusterThresholds(cluster);
        if (t == null) return NONE;
        return acquire(clusterKey(cluster), resource, () -> new Upstream(t, TagExtractor.sanitize(cluster)));
    }

    private Slot acquire(String key, Resource resource, java.util.function.Supplier<Upstream> make) {
        boolean[] admitted = new boolean[1];
        upstreams.compute(key, (k, u) -> {
            if (u == null) u = make.get();
            int i = resource.ordinal();
            int max = resource.max(u.thresholds);
            if (u.inUse[i] >= max) return u.idle() ? null : u;
            if (++u.inUse[i] == max) open.add(u.cluster, resource, 1);
            admitted[0] = true;
            return u;
        });
        return admitted[0] ? new Slot(this, key, resource) : null;
    }

    /** The key of a cluster as a whole, which no upstream's ({@code host|}, {@code proxy|}) equals. */
    private static String clusterKey(String cluster) {
        return "cluster|" + cluster.toLowerCase(Locale.ROOT);
    }

    /**
     * Charges {@code held}, a slot of {@code resource}, to the upstream that {@code proxy} (as for
     * {@link #tryAcquire}) leads to on the way to {@code hostAndPort}: {@code held} itself if it is
     * that upstream's already, else a new slot of that upstream, {@code held} being released.
     *
     * @return the slot now held, or null when the upstream's breaker for {@code resource} is open
     *     ({@code held} is kept then)
     */
    Slot move(Slot held, Resource resource, ChainedProxy proxy, String hostAndPort) {
        return move(held, resource, proxy, hostAndPort, null);
    }

    /**
     * As {@link #move(Slot, Resource, ChainedProxy, String)}, for a request routed to the cluster
     * {@code cluster} ({@link #tryAcquire(Resource, ChainedProxy, String, String)}): the cluster's
     * slot {@code held} has stays with the request, moved to the new slot, when only the upstream
     * changes.
     */
    Slot move(Slot held, Resource resource, ChainedProxy proxy, String hostAndPort, String cluster) {
        return move(held, resource, proxy, hostAndPort, cluster, null);
    }

    /**
     * As {@link #move(Slot, Resource, ChainedProxy, String, String)}, telling as {@link
     * #tryAcquire(Resource, ChainedProxy, String, String, boolean[])} does.
     */
    Slot move(Slot held, Resource resource, ChainedProxy proxy, String hostAndPort, String cluster, boolean[] byCluster) {
        boolean ours = held != null && held.breakers == this && held.resource == resource;
        if (ours && sameCluster(held.cluster, cluster)
                && held.key.equals(key(proxy == ChainedProxyAdapter.FALLBACK_TO_DIRECT_CONNECTION ? null : proxy,
                        hostAndPort))) {
            return held;
        }
        if (!ours || cluster == null || !sameCluster(cluster, held.cluster)) {
            Slot slot = tryAcquire(resource, proxy, hostAndPort, cluster, byCluster);
            if (slot != null && held != null) held.release();
            return slot;
        }
        // (The same cluster: its slot passes from held to the new one, never given back between.)
        Slot slot = tryAcquire(resource, proxy, hostAndPort, null);
        if (slot == null) return null;
        if (slot != NONE) {
            slot.cluster = cluster;
            slot.whole = held.whole;
            held.whole = null;
        }
        held.release();
        return slot;
    }

    /** Whether {@code a} and {@code b} name the same cluster: as its thresholds are found, in any case. */
    private static boolean sameCluster(String a, String b) {
        return a == null ? b == null : b != null && a.toLowerCase(Locale.ROOT).equals(b.toLowerCase(Locale.ROOT));
    }

    /**
     * Counts what upstreams use from now on even when no breaker limits anything, so that a retry
     * budget can weigh a retry against the requests in progress ({@link #tryAcquireRetry}). Slots
     * taken before were not counted and release nothing, so until those exchanges end an
     * upstream's requests in progress read low, and a budget is stricter than it says (its
     * minimum still holds). Idempotent.
     */
    void countRequests() {
        counting = true;
    }

    /** Whether what upstreams use is counted ({@link #countRequests()}, or a breaker limits something). */
    boolean counts() {
        return !off || counting;
    }

    /**
     * Takes a {@link Resource#RETRIES} slot of the upstream that {@code request}, a {@link
     * Resource#REQUESTS} slot, is charged to: refused, without {@code budget}, when that
     * upstream's {@code max_retries} breaker is open, or, with it, when its retries in progress
     * have reached {@link RetryPolicy.Budget#maxRetries(long) what the budget allows} for its
     * requests in progress. A budget replaces {@code max_retries}, as Envoy's {@code retry_budget}
     * overrides the retry circuit breaker; the retries it admits still count, so a retry without
     * one sees them.
     *
     * @param request the retrying request's slot; null or uncounted ({@link #NONE}) admits the
     *     retry without counting it
     * @param budget the retry budget, or null for none
     * @return the slot to release once the retry is over, or null when it is refused
     */
    Slot tryAcquireRetry(Slot request, RetryPolicy.Budget budget) {
        if (request == null || request.breakers != this || request.resource != Resource.REQUESTS
                || request.released.get()) {
            return NONE;
        }
        // The cluster's retries first, weighed against the cluster's requests in progress: a retry
        // the cluster refuses never holds the endpoint's slot, which other clusters' requests share.
        Slot whole = request.whole;
        Slot wholeRetry = whole == null || whole == NONE ? NONE : retry(whole.key, budget);
        if (wholeRetry == null) return null;
        Slot retry = retry(request.key, budget);
        if (retry == null || retry == NONE || wholeRetry == NONE) {
            if (wholeRetry != NONE) wholeRetry.release();
            return retry;
        }
        retry.cluster = request.cluster;
        retry.whole = wholeRetry;
        return retry;
    }

    /** A retry slot of the entry {@code key}: {@link #NONE} when it has none, null when refused. */
    private Slot retry(String key, RetryPolicy.Budget budget) {
        boolean[] admitted = new boolean[1];
        boolean[] present = new boolean[1];
        upstreams.computeIfPresent(key, (k, u) -> {
            present[0] = true;
            int i = Resource.RETRIES.ordinal();
            int max = Resource.RETRIES.max(u.thresholds);
            long limit = budget == null ? max : budget.maxRetries(u.inUse[Resource.REQUESTS.ordinal()]);
            if (u.inUse[i] >= limit) return u;
            // (The gauge says max_retries is reached when the count gets to it, budget or not; it
            // stays open past it, and closes when the count falls back under it: release.)
            if (++u.inUse[i] == max) open.add(u.cluster, Resource.RETRIES, 1);
            admitted[0] = true;
            return u;
        });
        // (The request's slot keeps its upstream's entry; were it gone, there would be nothing to weigh against.)
        if (!present[0]) return NONE;
        return admitted[0] ? new Slot(this, key, Resource.RETRIES) : null;
    }

    private void release(String key, Resource resource) {
        upstreams.computeIfPresent(key, (k, u) -> {
            int i = resource.ordinal();
            if (u.inUse[i] == resource.max(u.thresholds)) open.add(u.cluster, resource, -1);
            u.inUse[i]--;
            return u.idle() ? null : u;
        });
    }

    /** The thresholds of the upstream through {@code proxy} (null for none) to {@code hostAndPort}. */
    CircuitBreakers.Thresholds thresholds(ChainedProxy proxy, String hostAndPort) {
        if (proxy == null || proxy == ChainedProxyAdapter.FALLBACK_TO_DIRECT_CONNECTION) {
            return config.thresholdsForHost(hostAndPort);
        }
        String address = proxyAddress(proxy);
        return address == null ? config.thresholds() : config.thresholdsForChainedProxy(address);
    }

    /** How much of {@code resource} the upstream through {@code proxy} (null for none) to {@code hostAndPort} uses now. */
    int inUse(Resource resource, ChainedProxy proxy, String hostAndPort) {
        ChainedProxy via = proxy == ChainedProxyAdapter.FALLBACK_TO_DIRECT_CONNECTION ? null : proxy;
        int[] n = new int[1];
        // (Read under the entry's lock, as it is written.)
        upstreams.computeIfPresent(key(via, hostAndPort), (k, u) -> {
            n[0] = u.inUse[resource.ordinal()];
            return u;
        });
        return n[0];
    }

    /** How many upstreams use something now. */
    int upstreams() {
        return upstreams.size();
    }

    /**
     * What the breakers count {@code proxy}'s use of as one upstream ({@code
     * FALLBACK_TO_DIRECT_CONNECTION} or null for none) to {@code hostAndPort}: two candidates whose
     * keys are equal are refused alike.
     */
    static String upstreamKey(ChainedProxy proxy, String hostAndPort) {
        return key(proxy == ChainedProxyAdapter.FALLBACK_TO_DIRECT_CONNECTION ? null : proxy, hostAndPort);
    }

    private static String key(ChainedProxy proxy, String hostAndPort) {
        if (proxy == null) return "host|" + HostNames.ofAuthority(hostAndPort);
        String address = proxyAddress(proxy);
        return "proxy|" + (address == null ? "?" : address);
    }

    /**
     * A chained proxy's address as {@code host:port} ({@code [v6]:port}) in one spelling ({@link
     * HostNames}), without a zone, as {@link CircuitBreakers} keep it; null without one.
     */
    static String proxyAddress(ChainedProxy proxy) {
        InetSocketAddress address = proxy.getChainedProxyAddress();
        if (address == null) return null;
        return HostNames.authority(withoutZone(address.getHostString()), address.getPort());
    }

    /** {@code host}, an IPv6 address without its zone. */
    static String withoutZone(String host) {
        int zone = host.indexOf('%');
        return zone < 0 ? host : host.substring(0, zone);
    }

    /** What one upstream uses now; guarded by its map entry ({@link ConcurrentHashMap#compute}). */
    private static final class Upstream {
        /** Set anew by {@link UpstreamCircuitBreakers#change}. */
        CircuitBreakers.Thresholds thresholds;
        final String cluster;
        final int[] inUse = new int[Resource.values().length];

        Upstream(CircuitBreakers.Thresholds thresholds, String cluster) {
            this.thresholds = thresholds;
            this.cluster = cluster;
        }

        boolean idle() {
            for (int n : inUse) {
                if (n != 0) return false;
            }
            return true;
        }
    }

    /**
     * One resource of one upstream, held until {@link #release()}, with, for a request routed to a
     * cluster with thresholds of its own, one of the cluster as a whole.
     */
    static final class Slot {
        private final UpstreamCircuitBreakers breakers;
        private final String key;
        private final Resource resource;
        private final AtomicBoolean released = new AtomicBoolean();
        /** The routes cluster the slot was taken for, or null. */
        private volatile String cluster;
        /** The cluster's slot this one holds too, or null (or {@link #NONE} when the cluster has no limit). */
        private volatile Slot whole;

        private Slot(UpstreamCircuitBreakers breakers, String key, Resource resource) {
            this.breakers = breakers;
            this.key = key;
            this.resource = resource;
        }

        /** Gives the resource back; only the first call does anything. */
        void release() {
            if (breakers != null && released.compareAndSet(false, true)) {
                try {
                    breakers.release(key, resource);
                } finally {
                    Slot w = whole;
                    if (w != null) w.release();
                }
            }
        }

        @Override
        public String toString() {
            return "Slot[" + key + " " + resource + (released.get() ? ", released" : "") + "]";
        }
    }
}

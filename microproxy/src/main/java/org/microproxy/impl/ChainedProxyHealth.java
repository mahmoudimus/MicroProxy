package org.microproxy.impl;

import java.io.IOException;
import java.io.EOFException;
import java.io.InterruptedIOException;
import java.lang.System.Logger.Level;
import java.lang.ref.WeakReference;
import java.net.ConnectException;
import java.net.SocketException;
import java.net.UnknownHostException;
import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.HashMap;
import java.util.HashSet;
import java.util.WeakHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.ScheduledThreadPoolExecutor;
import java.util.concurrent.Semaphore;
import java.util.concurrent.ThreadLocalRandom;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.Consumer;
import javax.net.ssl.SSLException;
import org.microproxy.ChainedProxy;
import org.microproxy.ChainedProxyAdapter;
import org.microproxy.ChainedProxyHealthCheck;
import org.microproxy.stats.StatsRegistry;

/**
 * The active health checks of the chained proxies that the operator lists ({@link
 * ChainedProxyHealthCheck}), and what they change of a request's route ({@link #order}): the order of
 * its proxies, and nothing else.
 *
 * <p>A proxy is one by its address, as for outlier detection ({@link OutlierDetector#key}); listed with
 * several logins, it is checked with the first. It is healthy until enough checks failed. One timer
 * thread (a daemon) schedules the checks. Each runs on a virtual thread of its own, one at a time for a
 * proxy and at most {@link #MAX_CHECKS} at once; one that finds no room is skipped, and counted. It
 * takes no place in the proxy's circuit breaker or connection limit.
 *
 * <p>A reload may bring other proxies ({@link #use}). One that stays is as healthy as it was; one that is
 * gone is checked no more, and what a check of it still finds counts for nothing.
 *
 * <p>Thread-safe.
 */
final class ChainedProxyHealth implements AutoCloseable {

    private static final System.Logger LOG = System.getLogger(ChainedProxyHealth.class.getName());

    /** The most checks in progress at once. */
    static final int MAX_CHECKS = 64;

    /** Opens a tunnel through one proxy, and closes it. */
    @FunctionalInterface
    interface Probe {
        /**
         * @param target where the tunnel goes, {@code host:port}
         * @param deadline when it must stand, on {@link System#nanoTime}'s clock
         * @throws IOException if it did not
         */
        void open(ChainedProxy proxy, String target, long deadline) throws IOException;
    }

    /** What the names of the checks' stats begin with: a space of their own, which no cluster has a part in. */
    static final String STATS = "chained_proxy.";

    /** One proxy, and what its checks said. */
    static final class Checked {
        final String key;
        /** Its name in the stats: that of the cluster of what goes through it, which a cluster of a reverse proxy may have too. */
        final String cluster;
        /** Guards what follows, and {@link #sick}'s part in it: a check's verdict, and a reload. */
        final ReentrantLock lock = new ReentrantLock();
        /** As it is listed now: a reload may bring it with another login. */
        private volatile ChainedProxy proxy;
        /** Counts the logins it was listed with: one that comes back is another, to a check that began before. */
        private volatile int listing;
        /** Whether no list has it any more: nothing counts from then on. */
        private volatile boolean gone;
        /** The next check, in the timer. */
        private ScheduledFuture<?> next;
        /** The check in progress, interrupted when the proxy goes, or gets another login. */
        private Thread thread;
        /** Whether its server has stopped: its stats stay until another server has the proxy checked. */
        private boolean stopped;
        volatile boolean healthy = true;
        volatile String lastFailure;
        private int failures;
        private int passes;
        /** The target that the last check that passed reached: asked first. */
        private String reached;
        private final AtomicBoolean checking = new AtomicBoolean();
        final AtomicLong attempts = new AtomicLong();
        final AtomicLong successes = new AtomicLong();
        final AtomicLong failed = new AtomicLong();
        final AtomicLong skipped = new AtomicLong();

        private Checked(String key, ChainedProxy proxy) {
            this.key = key;
            this.proxy = proxy;
            this.cluster = ProxyStats.chainedCluster(proxy.getChainedProxyAddress());
        }

        ChainedProxy proxy() {
            return proxy;
        }

        /**
         * Shows its stats in {@code registry}. Another server may share that, a clone say, and have the same proxy
         * checked: the stats are those of the first that is there, and stay until the last is gone.
         */
        void register(StatsRegistry registry) {
            synchronized (SHOWN) {
                Map<String, WeakReference<Shown>> shown = SHOWN.computeIfAbsent(registry, r -> new HashMap<>());
                WeakReference<Shown> held = shown.get(cluster);
                Shown there = held == null ? null : held.get();
                if (there != null) {
                    if (!there.by.contains(this)) there.by.add(this);
                    there.by.removeIf(c -> c.stopped);
                    return;
                }
                Shown now = new Shown(new CopyOnWriteArrayList<>(List.of(this)));
                shown.put(cluster, new WeakReference<>(now));
                String p = stats();
                registry.counter(p + "attempt", "Active health checks made of the chained proxy", () -> now.first().attempts.get());
                registry.counter(p + "success", "Active health checks that passed", () -> now.first().successes.get());
                registry.counter(p + "failure", "Active health checks that failed", () -> now.first().failed.get());
                registry.counter(p + "skipped", "Active health checks not made: the last was still in progress, or too many were",
                        () -> now.first().skipped.get());
                registry.gauge(p + "healthy", "Whether the chained proxy is healthy: 1 or 0", () -> now.first().healthy ? 1 : 0);
            }
        }

        /** Takes its stats out of {@code registry}, unless another has the proxy checked; with {@code stays}, if none has, they stay. */
        void unregister(StatsRegistry registry, boolean stays) {
            synchronized (SHOWN) {
                Map<String, WeakReference<Shown>> shown = SHOWN.getOrDefault(registry, Map.of());
                WeakReference<Shown> held = shown.get(cluster);
                Shown there = held == null ? null : held.get();
                if (there == null || !there.by.contains(this)) return;
                if (there.by.size() > 1) {
                    there.by.remove(this);
                } else if (!stays) {
                    for (String m : List.of("attempt", "success", "failure", "skipped", "healthy")) registry.remove(stats() + m);
                    shown.remove(cluster);
                } else {
                    stopped = true;
                }
            }
        }

        private String stats() {
            return STATS + cluster + ".health_check.";
        }

        /** As the admin listener says it, in Envoy's words. */
        String flags() {
            return healthy ? "healthy" : "/failed_active_hc";
        }
    }

    /** Whose stats a name shows, the first's: never empty. */
    private record Shown(List<Checked> by) {
        Checked first() {
            return by.getFirst();
        }
    }

    /** What each registry shows, by the names of the proxies' clusters. (Only the registry itself holds it.) */
    private static final Map<StatsRegistry, Map<String, WeakReference<Shown>>> SHOWN = new WeakHashMap<>();

    private final ChainedProxyHealthCheck check;
    /** By their keys. Replaced as a whole ({@link #use}). */
    private volatile Map<String, Checked> proxies;
    private final Probe probe;
    /** Told the key of a proxy that passed, to end its ejection. */
    private final Consumer<String> uneject;
    private final ScheduledThreadPoolExecutor timer;
    final Semaphore room = new Semaphore(MAX_CHECKS);
    /** The checks in progress, interrupted when the proxy stops. */
    final Set<Thread> running = ConcurrentHashMap.newKeySet();
    /** How many proxies are unhealthy: a request's route is looked at only if any is. */
    private final AtomicInteger sick = new AtomicInteger();
    private volatile boolean closed;
    /** Guards {@link #started}, {@link #closed}, and the change of {@link #proxies} and of what the stats show. */
    private final ReentrantLock changing = new ReentrantLock();
    private boolean started;

    /**
     * @throws IllegalArgumentException if there is no proxy, or one has no address
     */
    ChainedProxyHealth(ChainedProxyHealthCheck check, Collection<ChainedProxy> listed, Probe probe, Consumer<String> uneject) {
        this.check = check;
        this.probe = probe;
        this.uneject = uneject;
        Map<String, Checked> all = new LinkedHashMap<>();
        listed(listed).forEach((key, proxy) -> all.put(key, new Checked(key, proxy)));
        proxies = Map.copyOf(all);
        timer = new ScheduledThreadPoolExecutor(1, r -> {
            Thread t = new Thread(r, "chained-proxy-health-checks");
            t.setDaemon(true);
            return t;
        });
        timer.setRemoveOnCancelPolicy(true);
    }

    /**
     * What a reload brings: the proxies of its list by their keys, as if all were new, and the keys of those that are
     * listed with another login than now.
     */
    record Prepared(Map<String, Checked> proxies, Set<String> relisted) {}

    /**
     * Asks {@code listed}, which a reload brings, for all that {@link #use} needs to know of it: that runs no code of the
     * proxies. Changes nothing.
     *
     * @throws IllegalArgumentException if there is no proxy, or one has no address
     */
    Prepared prepare(Collection<ChainedProxy> listed) {
        Map<String, Checked> fresh = new LinkedHashMap<>();
        Set<String> relisted = new HashSet<>();
        listed(listed).forEach((key, proxy) -> {
            fresh.put(key, new Checked(key, proxy));
            Checked now = proxies.get(key);
            if (now != null && !now.proxy.equals(proxy)) relisted.add(key);
        });
        return new Prepared(fresh, relisted);
    }

    /** The proxies of a list by their keys, the first of each. */
    private static Map<String, ChainedProxy> listed(Collection<ChainedProxy> listed) {
        Map<String, ChainedProxy> all = new LinkedHashMap<>();
        for (ChainedProxy proxy : listed) {
            if (proxy.getChainedProxyAddress() == null) {
                throw new IllegalArgumentException("a chained proxy without an address cannot be checked");
            }
            all.putIfAbsent(OutlierDetector.key(proxy, null), proxy);
        }
        if (all.isEmpty()) {
            throw new IllegalArgumentException("the chained proxy health check has no proxy to check: list those of a"
                    + " ChainedProxyManager or a script (chained_proxy_health_check_for)");
        }
        return all;
    }

    /** What {@link #use} changed: the proxies that are checked no more, those that are now, and those with another login. */
    record Changed(List<Checked> gone, List<Checked> made, List<Checked> relisted) {
        /** (Not as it is changed: a log handler is anybody's code.) */
        void log() {
            for (Checked c : relisted) LOG.log(Level.DEBUG, "the chained proxy " + c.cluster + " is checked as it is listed now");
        }
    }

    /**
     * Has the proxies of {@code next} checked from now on, and no other. Waits for no check, and for nothing else: it runs
     * as the settings that bring the list are put in use, before anybody sees them.
     */
    Changed use(Prepared next) {
        changing.lock();
        try {
            Map<String, Checked> before = proxies;
            Map<String, Checked> then = new LinkedHashMap<>();
            List<Checked> made = new ArrayList<>();
            List<Checked> relisted = new ArrayList<>();
            // (They are gone before the new list is seen: nothing is found out of one that is not on it.)
            List<Checked> gone = before.values().stream().filter(c -> !next.proxies().containsKey(c.key)).toList();
            gone.forEach(this::leave);
            next.proxies().forEach((key, fresh) -> {
                Checked c = before.get(key);
                if (c == null) made.add(c = fresh);
                else if (next.relisted().contains(key)) {
                    listedAs(c, fresh.proxy);
                    relisted.add(c);
                }
                then.put(key, c);
            });
            proxies = Map.copyOf(then);
            if (started) made.forEach(this::first);
            return new Changed(gone, made, relisted);
        } finally {
            changing.unlock();
        }
    }

    /** {@code c} is listed as {@code proxy} now. With another login it is as healthy as it was, until a check with that says more. */
    private void listedAs(Checked c, ChainedProxy proxy) {
        c.lock.lock();
        try {
            c.proxy = proxy;
            c.listing++;
            if (c.thread != null) c.thread.interrupt();
        } finally {
            c.lock.unlock();
        }
    }

    /** No list has {@code c} any more. */
    private void leave(Checked c) {
        c.lock.lock();
        try {
            c.gone = true;
            if (c.next != null) c.next.cancel(false);
            if (!c.healthy) sick.decrementAndGet();
            if (c.thread != null) c.thread.interrupt();
        } finally {
            c.lock.unlock();
        }
    }

    /**
     * Has {@code registry} show the stats of the proxies that are checked, and no more those of {@code gone}. Once the
     * checks have stopped nothing is shown that was not before.
     */
    void show(StatsRegistry registry, List<Checked> gone) {
        changing.lock();
        try {
            gone.forEach(c -> c.unregister(registry, false));
            if (!closed) proxies.values().forEach(c -> c.register(registry));
        } finally {
            changing.unlock();
        }
    }

    Collection<Checked> proxies() {
        return proxies.values();
    }

    /** Begins the checks: the first of each proxy within a tenth of the interval. Waits for none. */
    void start() {
        changing.lock();
        try {
            started = true;
            proxies.values().forEach(this::first);
        } finally {
            changing.unlock();
        }
    }

    private void first(Checked c) {
        schedule(c, ThreadLocalRandom.current().nextLong(check.interval().toNanos() / 10 + 1));
    }

    private void schedule(Checked c, long delayNanos) {
        c.lock.lock();
        try {
            if (!c.gone) c.next = timer.schedule(() -> fire(c), delayNanos, TimeUnit.NANOSECONDS);
        } catch (RejectedExecutionException e) {
            // stopping
        } finally {
            c.lock.unlock();
        }
    }

    /** {@return the checks that are in the timer} For tests. */
    int scheduled() {
        return timer.getQueue().size();
    }

    private void fire(Checked c) {
        if (closed || c.gone) return;
        schedule(c, ClusterHealth.nextDelay(check.interval()));
        begin(c);
    }

    /** Starts a check of {@code c}, unless one is in progress or there is no room. */
    void begin(Checked c) {
        if (!c.checking.compareAndSet(false, true)) {
            c.skipped.incrementAndGet();
            return;
        }
        boolean started = false;
        boolean roomy = room.tryAcquire();
        try {
            if (roomy) {
                Thread.ofVirtual().name("chained-proxy-health").inheritInheritableThreadLocals(false).start(() -> {
                    try {
                        check(c);
                    } finally {
                        room.release();
                        c.checking.set(false);
                    }
                });
                started = true;
            }
        } catch (RuntimeException | OutOfMemoryError e) {
            LOG.log(Level.WARNING, "a health check of the chained proxy " + c.cluster + " could not start: " + e);
        } finally {
            if (!started) {
                if (roomy) room.release();
                c.skipped.incrementAndGet();
                c.checking.set(false);
            }
        }
    }

    /** Checks {@code c} once on this thread, and counts what came of it. */
    private void check(Checked c) {
        Thread self = Thread.currentThread();
        running.add(self);
        ScheduledFuture<?> stop = null;
        ChainedProxy asked;
        int listing;
        c.lock.lock();
        try {
            c.thread = self;
            asked = c.proxy;
            listing = c.listing;
        } finally {
            c.lock.unlock();
        }
        String failure;
        try {
            // (Looked at once the thread is known: close() and leave() interrupt what they find.)
            if (over(c, listing)) return;
            long deadline = System.nanoTime() + check.timeout().toNanos();
            // (For an operator's code that hangs: the sockets have timeouts of their own.)
            stop = timer.schedule(self::interrupt, check.timeout().toNanos(), TimeUnit.NANOSECONDS);
            failure = ask(c, asked, listing, deadline);
        } catch (HealthLookups.NoPlace e) {
            // (Nothing was found out about the proxy.)
            c.skipped.incrementAndGet();
            return;
        } catch (RejectedExecutionException e) {
            return; // stopping
        } finally {
            if (stop != null) stop.cancel(false);
            c.lock.lock();
            c.thread = null;
            c.lock.unlock();
            running.remove(self);
            Thread.interrupted();
        }
        c.lock.lock();
        try {
            // (What a stop cut short says nothing, nor what was found out of a proxy that is gone, or with a login it has no more.)
            if (over(c, listing)) return;
            c.attempts.incrementAndGet();
            if (failure == null) passed(c);
            else failed(c, failure);
        } finally {
            c.lock.unlock();
        }
    }

    /** Whether nothing that a check of {@code c}, begun at its {@code listing}, finds out counts any more. */
    private boolean over(Checked c, int listing) {
        return closed || c.gone || c.listing != listing;
    }

    /**
     * Whether a tunnel through {@code proxy}, which is {@code c}'s, to one of the targets stands by {@code deadline}: each is
     * given its share of the time that is left, the one that was reached last first.
     *
     * @return null if so, else why not
     */
    private String ask(Checked c, ChainedProxy proxy, int listing, long deadline) throws HealthLookups.NoPlace {
        List<String> targets = new ArrayList<>(check.targets());
        if (c.reached != null && targets.remove(c.reached)) targets.addFirst(c.reached);
        List<String> why = new ArrayList<>();
        for (int i = 0; i < targets.size(); i++) {
            String target = targets.get(i);
            long now = System.nanoTime();
            // (One that is over asks for nothing more, nor one whose time is up.)
            if (over(c, listing) || i > 0 && now - deadline >= 0) break;
            long until = now + (deadline - now) / (targets.size() - i);
            String failure;
            try {
                probe.open(proxy, target, until);
                failure = System.nanoTime() - deadline >= 0 ? late() : null;
            } catch (HealthLookups.NoPlace e) {
                throw e;
            } catch (IOException | RuntimeException e) {
                failure = e instanceof IOException && System.nanoTime() - until >= 0 ? late() : why(e);
            }
            if (failure == null) {
                c.reached = target;
                return null;
            }
            why.add(target + ": " + failure);
        }
        return String.join("; ", why);
    }

    /**
     * Why a check failed, in words of our own: an exception's may be what the proxy sent, which may be the login it was
     * sent, or an operator's code's.
     */
    private static String why(Exception e) {
        return switch (e) {
            case HealthProbes.Refused r when r.status >= 100 && r.status <= 999 -> "the proxy answered with status " + r.status;
            case HealthProbes.Refused r -> "no valid answer";
            case Socks.Refused r -> "the proxy refused";
            case InterruptedIOException i -> late();
            case DestinationDeniedException d -> "denied by the destination policy";
            case UnknownHostException u -> "a name was not found";
            case SSLException s -> "no TLS with the proxy";
            case ConnectException c -> "no connection";
            case SocketException s -> "the connection broke";
            case EOFException f -> "the connection broke";
            case RuntimeException r -> "the proxy's own code failed";
            default -> "no valid answer";
        };
    }

    private static String late() {
        return "no answer in time";
    }

    private void passed(Checked c) {
        c.successes.incrementAndGet();
        c.failures = 0;
        c.lastFailure = null;
        if (!c.healthy && ++c.passes >= check.healthyThreshold()) {
            c.passes = 0;
            c.healthy = true;
            sick.decrementAndGet();
            LOG.log(Level.INFO, "the chained proxy " + c.cluster + " is healthy");
        }
        if (check.uneject()) uneject.accept(c.key);
    }

    private void failed(Checked c, String failure) {
        c.failed.incrementAndGet();
        c.passes = 0;
        c.lastFailure = failure;
        if (c.healthy && ++c.failures >= check.unhealthyThreshold()) {
            c.failures = 0;
            sick.incrementAndGet();
            c.healthy = false;
            LOG.log(Level.WARNING, "the chained proxy " + c.cluster + " is unhealthy after " + check.unhealthyThreshold()
                    + " failed health check(s), the last: " + failure);
        }
    }

    /** Whether {@code candidate} of a route is a proxy whose checks found it unhealthy. */
    private boolean unhealthy(ChainedProxy candidate) {
        if (direct(candidate)) return false;
        String key;
        try {
            key = OutlierDetector.key(candidate, null);
        } catch (RuntimeException e) {
            return false; // (its getters throw: what takes the route finds that out)
        }
        Checked c = proxies.get(key);
        return c != null && !c.healthy;
    }

    private static boolean direct(ChainedProxy candidate) {
        return candidate == null || candidate == ChainedProxyAdapter.FALLBACK_TO_DIRECT_CONNECTION;
    }

    /**
     * {@code route} with its unhealthy proxies after the healthy ones; {@code route} itself if that changes
     * nothing. None is left out: an unhealthy one is still tried when all others failed. And none moves past
     * a direct connection, so that a request goes direct only after every proxy before it really failed,
     * unless the check says {@link ChainedProxyHealthCheck#toDirect()}.
     */
    List<ChainedProxy> order(List<ChainedProxy> route) {
        if (sick.get() == 0 || route.size() < 2) return route;
        List<ChainedProxy> ordered = new ArrayList<>(route.size());
        List<ChainedProxy> last = new ArrayList<>();
        for (ChainedProxy candidate : route) {
            if (direct(candidate) && !check.toDirect()) {
                ordered.addAll(last);
                last.clear();
            }
            (unhealthy(candidate) ? last : ordered).add(candidate);
        }
        ordered.addAll(last);
        for (int i = 0; i < ordered.size(); i++) if (ordered.get(i) != route.get(i)) return ordered;
        return route;
    }

    /**
     * Takes the unhealthy proxies out of {@code candidates}, those of the {@linkplain #order ordered} {@code
     * route} whose connections at hand a request may take, if a healthy one is to be tried before them.
     */
    void giveWay(Collection<ChainedProxy> candidates, List<ChainedProxy> route) {
        if (sick.get() == 0 || route.isEmpty() || unhealthy(route.getFirst())) return;
        candidates.removeIf(this::unhealthy);
    }

    /**
     * Stops the checks: none begins from now on, and those in progress are interrupted and count for
     * nothing. What they found last stays, for the requests that are still served.
     */
    @Override
    public void close() {
        changing.lock();
        try {
            closed = true;
        } finally {
            changing.unlock();
        }
        timer.shutdownNow();
        for (Thread t : running) t.interrupt();
        // (A verdict that was being noted is, and none comes after it.)
        for (Checked c : proxies.values()) {
            c.lock.lock();
            c.lock.unlock();
        }
    }
}

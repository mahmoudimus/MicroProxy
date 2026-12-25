package org.microproxy.impl;

import com.sun.management.GarbageCollectionNotificationInfo;
import com.sun.management.GcInfo;
import java.lang.System.Logger.Level;
import java.lang.management.GarbageCollectorMXBean;
import java.lang.management.ManagementFactory;
import java.lang.management.MemoryMXBean;
import java.lang.management.MemoryPoolMXBean;
import java.lang.management.MemoryType;
import java.lang.management.MemoryUsage;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ThreadLocalRandom;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.LongAdder;
import java.util.concurrent.locks.Condition;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.BooleanSupplier;
import java.util.function.LongSupplier;
import java.util.function.Supplier;
import javax.management.ListenerNotFoundException;
import javax.management.Notification;
import javax.management.NotificationEmitter;
import javax.management.NotificationListener;
import javax.management.openmbean.CompositeData;
import org.microproxy.OverloadAction;
import org.microproxy.OverloadManager;
import org.microproxy.OverloadManager.Trigger;
import org.microproxy.stats.Counter;
import org.microproxy.stats.StatsRegistry;

/**
 * A server's running {@link OverloadManager}: measures its monitors' pressures every refresh
 * interval, on a thread of its own, and after each garbage collection, on the JVM's notification
 * thread; works out each action's scale from its triggers; and keeps both in one immutable {@link
 * State}, which the data path reads with a single volatile read ({@link #scale}, {@link
 * #saturated}). A refresh is a few arithmetic operations per monitor and action, under a lock that
 * only refreshes take.
 *
 * <p>The heap monitor's pressure is the heap in use at the end of the most recent garbage
 * collection, as the collection's notification records it ({@link GcInfo#getMemoryUsageAfterGc()},
 * summed over the heap's pools), over its maximum; before the first collection it is the heap in use
 * now. Notifications that record no usage, such as ZGC's and Shenandoah's pauses, are ignored. A
 * server without an overload manager has an instance with no monitors, whose scales are always 0
 * and which starts nothing.
 */
final class Overload implements NotificationListener {

    private static final System.Logger LOG = System.getLogger(Overload.class.getName());
    /** The type of the JVM's garbage collection notifications ({@code GarbageCollectionNotificationInfo}). */
    static final String GC_NOTIFICATION = "com.sun.management.gc.notification";
    private static final OverloadAction[] ACTIONS = OverloadAction.values();

    /**
     * What the monitors measured (their pressures, and what {@code /overload} shows of each besides,
     * from the same reading) and the actions' scales, at one refresh.
     */
    record State(double[] pressures, List<Map<String, Object>> details, double[] scales) {}

    /** A monitor's reading: its pressure, and what {@code /overload} shows of it besides. */
    private record Reading(double pressure, Map<String, Object> details) {}

    /** A monitor: its name, and how to read it. */
    private record Monitor(String name, Supplier<Reading> read) {}

    /** A configured trigger, with the index of the monitor it watches, or -1 for every monitor. */
    private record Watch(Trigger trigger, int monitor) {}

    private final OverloadManager config;
    private final String name;
    private final Monitor[] monitors;
    /** Each action's triggers, by ordinal; null for an action not configured. */
    private final Watch[][] watches = new Watch[ACTIONS.length][];
    private final LongSupplier heapUsed;
    /** The names of the JVM's heap memory pools, whose after-GC usage the heap monitor sums. */
    private final Set<String> heapPools;
    private final long heapMax;
    /** The heap in use after the latest garbage collection, or -1 before the first. */
    private volatile long heapAfterGc = -1;
    /** The requests in progress, counted only with the active requests monitor. */
    private final LongAdder activeRequests;
    private final ReentrantLock lock = new ReentrantLock();
    /** What acceptors held by {@code stop_accepting_connections} wait on. */
    private final ReentrantLock acceptLock = new ReentrantLock();
    private final Condition acceptCleared = acceptLock.newCondition();
    private volatile State state;
    private volatile Counter[] failedUpdates;
    /** Runs when the scale of {@code reduce_timeouts} has changed; null for nothing. */
    private volatile Runnable timeoutsScaled;
    private final CountDownLatch stopped = new CountDownLatch(1);
    /** Callbacks that follow a garbage collection's refresh and have not ended: stop() waits for them. */
    private int callbacks;
    private final ReentrantLock callbacksLock = new ReentrantLock();
    private final Condition callbacksEnded = callbacksLock.newCondition();
    private final List<NotificationEmitter> emitters = new ArrayList<>();
    private Thread timer;

    /**
     * @param config the overload manager, or null for none
     * @param name the server's name, for logs and the thread
     * @param limits the server's client connection limits, which the connections monitor weighs
     * @param heapUsed the heap in use now
     * @param heapPools the names of the heap's memory pools
     * @param jvmMaxHeap the JVM's maximum heap, or -1 if it has none
     * @throws IllegalStateException if a monitor cannot work: the connections monitor without a
     *     global connection limit, the heap monitor against the JVM's maximum without one
     */
    Overload(OverloadManager config, String name, DownstreamConnectionLimits limits, LongSupplier heapUsed,
            Set<String> heapPools, long jvmMaxHeap) {
        this.config = config;
        this.name = name;
        this.heapUsed = heapUsed;
        this.heapPools = Set.copyOf(heapPools);
        List<Monitor> list = new ArrayList<>();
        long max = 0;
        if (config != null && config.monitorsHeap()) {
            if (config.heapMaxBytes() > 0) {
                max = config.heapMaxBytes();
            } else {
                if (jvmMaxHeap <= 0) {
                    throw new IllegalStateException("the overload manager's heap monitor needs a maximum heap: the JVM"
                            + " reports none, so give one (heapMonitor(maxBytes), --overload-heap-max <bytes>,"
                            + " overload.heap_max) or start the JVM with -Xmx");
                }
                max = Math.max(1, (long) (jvmMaxHeap * config.heapMaxFraction()));
            }
            long heapMaxBytes = max;
            list.add(new Monitor(OverloadManager.HEAP, () -> {
                long afterGc = heapAfterGc;
                long used = afterGc >= 0 ? afterGc : heapUsed.getAsLong();
                Map<String, Object> d = new LinkedHashMap<>();
                d.put("used_bytes", used);
                d.put("max_bytes", heapMaxBytes);
                d.put("sampled_after_gc", afterGc >= 0);
                return new Reading((double) used / heapMaxBytes, d);
            }));
        }
        this.heapMax = max;
        if (config != null && config.monitorsConnections()) {
            if (limits.limit() <= 0) {
                throw new IllegalStateException("the overload manager's connections monitor (connectionsMonitor,"
                        + " --overload-connections, overload.connections) weighs the client connections against their"
                        + " limit, which is off (withGlobalDownstreamMaxConnections,"
                        + " --global-downstream-max-connections, global_downstream_max_connections)");
            }
            list.add(new Monitor(OverloadManager.CONNECTIONS, () -> {
                var current = limits.current();
                var limit = limits.limit();
                Map<String, Object> d = new LinkedHashMap<>();
                d.put("current", current);
                d.put("limit", limit);
                if (limits.limits().bytes() > 0) {
                    d.put("charged_bytes", limits.bytes());
                    d.put("max_bytes", limits.limits().bytes());
                }
                return new Reading(limits.pressure(), d);
            }));
        }
        if (config != null && config.maxActiveRequests() > 0) {
            this.activeRequests = new LongAdder();
            long maxRequests = config.maxActiveRequests();
            LongAdder active = this.activeRequests;
            list.add(new Monitor(OverloadManager.ACTIVE_REQUESTS, () -> {
                long current = active.sum();
                return new Reading((double) current / maxRequests, Map.of("current", current, "max", maxRequests));
            }));
        } else {
            this.activeRequests = null;
        }
        if (config != null) {
            config.customMonitors().forEach((n, p) -> list.add(new Monitor(n, () -> new Reading(p.getAsDouble(), Map.of()))));
        }
        this.monitors = list.toArray(Monitor[]::new);
        if (config != null) {
            config.actions().forEach((action, triggers) -> {
                Watch[] w = new Watch[triggers.size()];
                for (int i = 0; i < w.length; i++) {
                    Trigger t = triggers.get(i);
                    w[i] = new Watch(t, t.monitor() == null ? -1 : indexOf(t.monitor()));
                }
                watches[action.ordinal()] = w;
            });
        }
        this.state = new State(new double[monitors.length], Collections.nCopies(monitors.length, Map.of()),
                new double[ACTIONS.length]);
    }

    /** The overload manager of a server: {@code config} (or none, if null) over the JVM's heap. */
    static Overload of(OverloadManager config, String name, DownstreamConnectionLimits limits) {
        MemoryMXBean memory = ManagementFactory.getMemoryMXBean();
        boolean heap = config != null && config.monitorsHeap();
        return new Overload(config, name, limits, () -> memory.getHeapMemoryUsage().getUsed(),
                heap ? heapPools() : Set.of(), heap ? memory.getHeapMemoryUsage().getMax() : -1);
    }

    /** {@return the names of the JVM's heap memory pools} */
    static Set<String> heapPools() {
        Set<String> names = new HashSet<>();
        for (MemoryPoolMXBean pool : ManagementFactory.getMemoryPoolMXBeans()) {
            if (pool.getType() == MemoryType.HEAP) names.add(pool.getName());
        }
        return names;
    }

    private int indexOf(String monitor) {
        for (int i = 0; i < monitors.length; i++) {
            if (monitors[i].name.equals(monitor)) return i;
        }
        // OverloadManager.build() checks that every trigger's monitor is configured.
        throw new IllegalStateException("no overload monitor " + monitor);
    }

    /** {@return whether an overload manager is configured} */
    boolean enabled() {
        return config != null;
    }

    /** {@return the overload manager, or null for none} */
    OverloadManager config() {
        return config;
    }

    /** {@return the heap the heap monitor counts as full, or 0 without it} */
    long heapMax() {
        return heapMax;
    }

    // ---------------------------------------------------------------------------------------
    // The data path
    // ---------------------------------------------------------------------------------------

    /** {@return {@code action}'s scale, 0 (off) to 1 (full)} A volatile read and an array load. */
    double scale(OverloadAction action) {
        return state.scales[action.ordinal()];
    }

    /** {@return whether {@code action} is at full scale} */
    boolean saturated(OverloadAction action) {
        return scale(action) >= 1;
    }

    /** {@return whether {@code /ready} fails: configured to, and {@code stop_accepting_requests} is at full scale} */
    boolean failsReadiness() {
        return config != null && config.failsReadinessOnStopAcceptingRequests()
                && saturated(OverloadAction.STOP_ACCEPTING_REQUESTS);
    }

    /**
     * Whether {@code action} acts on the request (or connection) at hand: always at full scale,
     * never at 0, and in between by a chance equal to the scale, as Envoy's {@code bernoulli} has
     * it for {@code stop_accepting_requests} and {@code disable_http_keepalive}.
     */
    boolean acts(OverloadAction action) {
        double s = scale(action);
        return s >= 1 || (s > 0 && ThreadLocalRandom.current().nextDouble() < s);
    }

    /** {@return whether {@code reduce_timeouts} has a trigger, so the timeouts may be scaled} */
    boolean reducesTimeouts() {
        return watches[OverloadAction.REDUCE_TIMEOUTS.ordinal()] != null;
    }

    /** {@return whether {@code reduce_timeouts} acts now, to whatever scale} */
    boolean timeoutsReduced() {
        return config != null && scale(OverloadAction.REDUCE_TIMEOUTS) > 0;
    }

    /**
     * Has {@code changed} run after each refresh that changed the scale of {@code reduce_timeouts}, on
     * the refreshing thread: for waits in progress that are to follow it.
     */
    void onTimeoutsScaled(Runnable changed) {
        timeoutsScaled = changed;
    }

    /**
     * {@code timer}'s timeout as {@code reduce_timeouts} makes it now: {@code nanos} less the scale's
     * share of the way down to the timer's minimum. {@code nanos} itself when the action is at 0,
     * when it is 0 or less (none), or when it is at its minimum already.
     *
     * @param timer the timer
     * @param nanos the timeout as configured, in nanoseconds
     * @return the timeout to wait, in nanoseconds
     */
    long reduceNanos(OverloadManager.Timer timer, long nanos) {
        if (nanos <= 0 || config == null) return nanos;
        double s = scale(OverloadAction.REDUCE_TIMEOUTS);
        if (!(s > 0)) return nanos;
        long min = config.timerMinimum(timer).minimumNanos(nanos);
        if (min >= nanos) return nanos;
        double reduced = nanos - Math.min(1, s) * (double) (nanos - min);
        return Math.max(min, Math.min(nanos, (long) Math.ceil(reduced)));
    }

    /** {@link #reduceNanos} in milliseconds, 0 or less for none; at least 1 for a timeout. */
    int reduceMillis(OverloadManager.Timer timer, int millis) {
        if (millis <= 0 || config == null) return millis;
        long nanos = reduceNanos(timer, TimeUnit.MILLISECONDS.toNanos(millis));
        return (int) Math.max(1, Math.min(millis, (nanos + 999_999) / 1_000_000));
    }

    /** {@link #reduceNanos} for a {@link Duration}; null, zero and negative (none) stay as they are. */
    Duration reduce(OverloadManager.Timer timer, Duration timeout) {
        if (timeout == null || timeout.isZero() || timeout.isNegative() || config == null) return timeout;
        long nanos;
        try {
            nanos = timeout.toNanos();
        } catch (ArithmeticException tooLong) {
            nanos = Long.MAX_VALUE;
        }
        long reduced = reduceNanos(timer, nanos);
        return reduced == nanos ? timeout : Duration.ofNanos(reduced);
    }

    /**
     * Waits while {@code stop_accepting_connections} is saturated: an acceptor holds the connection it
     * accepted last, and the listener's backlog the rest, until it clears or {@code giveUp} says to
     * stop waiting (the listener closes), which is checked at least every 100 ms.
     *
     * @return whether the action cleared: false if {@code giveUp} ended the wait
     */
    boolean awaitAcceptingConnections(BooleanSupplier giveUp) throws InterruptedException {
        if (!saturated(OverloadAction.STOP_ACCEPTING_CONNECTIONS)) return true;
        acceptLock.lock();
        try {
            while (saturated(OverloadAction.STOP_ACCEPTING_CONNECTIONS)) {
                if (giveUp.getAsBoolean()) return false;
                acceptCleared.await(100, TimeUnit.MILLISECONDS);
            }
            return true;
        } finally {
            acceptLock.unlock();
        }
    }

    /** Wakes the acceptors {@link #awaitAcceptingConnections} holds. */
    private void wakeAcceptors() {
        acceptLock.lock();
        try {
            acceptCleared.signalAll();
        } finally {
            acceptLock.unlock();
        }
    }

    /** Counts a request starting, for the active requests monitor. */
    void requestStarted() {
        LongAdder a = activeRequests;
        if (a != null) a.increment();
    }

    /** Counts a request {@link #requestStarted} counted ending. */
    void requestEnded() {
        LongAdder a = activeRequests;
        if (a != null) a.decrement();
    }

    /** {@return the pressure of the monitor named {@code monitor} at the latest refresh, or NaN if there is no such monitor} */
    double pressure(String monitor) {
        State s = state;
        for (int i = 0; i < monitors.length; i++) {
            if (monitors[i].name.equals(monitor)) return s.pressures[i];
        }
        return Double.NaN;
    }

    // ---------------------------------------------------------------------------------------
    // Refreshing
    // ---------------------------------------------------------------------------------------

    /**
     * A garbage collection has ended: takes the heap in use at its end, as its notification records
     * it, and refreshes. A notification that records no usage (ZGC's and Shenandoah's pauses, which
     * reclaim nothing) is ignored, as is one delivered after {@link #stop}. On the JVM's
     * notification thread.
     */
    @Override
    public void handleNotification(Notification notification, Object handback) {
        if (!GC_NOTIFICATION.equals(notification.getType())) return;
        try {
            long afterGc = heapAfterGc(notification, heapPools);
            if (afterGc < 0) return;
            boolean timeoutsChanged;
            lock.lock();
            try {
                // A notification already on its way when stop() removed the listener.
                if (stopped.getCount() == 0) return;
                heapAfterGc = afterGc;
                timeoutsChanged = measure();
                if (timeoutsChanged) {
                    callbacksLock.lock();
                    try {
                        callbacks++;
                    } finally {
                        callbacksLock.unlock();
                    }
                }
            } finally {
                lock.unlock();
            }
            if (timeoutsChanged) {
                try {
                    timeoutsScaled();
                } finally {
                    callbacksLock.lock();
                    try {
                        if (--callbacks == 0) callbacksEnded.signalAll();
                    } finally {
                        callbacksLock.unlock();
                    }
                }
            }
        } catch (RuntimeException e) {
            LOG.log(Level.DEBUG, "the overload manager's refresh after a garbage collection failed", e);
        }
    }

    /**
     * The heap in use at the end of the collection a garbage collection notification reports: the
     * used bytes of the heap's pools in its {@link GcInfo#getMemoryUsageAfterGc()}, summed. Not the
     * heap in use when the notification arrives: the notification comes after the collection, and
     * after a concurrent collector's pause the garbage is still there.
     *
     * @param notification a {@link #GC_NOTIFICATION}
     * @param heapPools the names of the heap's memory pools
     * @return the bytes, or -1 if the notification records no usage of a heap pool: no {@link
     *     GcInfo}, or every heap pool's usage zero, committed included (as ZGC's and Shenandoah's
     *     pause notifications have it)
     */
    static long heapAfterGc(Notification notification, Set<String> heapPools) {
        if (!(notification.getUserData() instanceof CompositeData data)) return -1;
        GcInfo gc = GarbageCollectionNotificationInfo.from(data).getGcInfo();
        if (gc == null) return -1;
        long used = 0;
        boolean recorded = false;
        for (Map.Entry<String, MemoryUsage> pool : gc.getMemoryUsageAfterGc().entrySet()) {
            if (!heapPools.contains(pool.getKey())) continue;
            MemoryUsage usage = pool.getValue();
            if (usage.getCommitted() > 0 || usage.getUsed() > 0) recorded = true;
            used += usage.getUsed();
        }
        return recorded ? used : -1;
    }

    /** Measures every monitor and works out every action's scale, now. */
    void refresh() {
        if (config != null && measure()) timeoutsScaled();
    }

    /** Refreshes; whether the scale of {@code reduce_timeouts} changed, for {@link #timeoutsScaled()} without the lock. */
    private boolean measure() {
        lock.lock();
        try {
            State old = state;
            double[] pressures = new double[monitors.length];
            List<Map<String, Object>> details = new ArrayList<>(monitors.length);
            double highest = 0;
            for (int i = 0; i < monitors.length; i++) {
                double p;
                try {
                    Reading r = monitors[i].read.get();
                    p = r.pressure;
                    if (!(p >= 0)) p = 0; // negative, or not a number
                    details.add(r.details);
                } catch (RuntimeException e) {
                    p = old.pressures[i];
                    details.add(old.details.get(i));
                    Counter[] failed = failedUpdates;
                    if (failed != null) failed[i].inc();
                    LOG.log(Level.DEBUG, "the overload monitor " + monitors[i].name + " failed", e);
                }
                pressures[i] = p;
                highest = Math.max(highest, p);
            }
            double[] scales = new double[ACTIONS.length];
            for (int a = 0; a < ACTIONS.length; a++) {
                Watch[] w = watches[a];
                if (w == null) continue;
                double scale = 0;
                for (Watch watch : w) {
                    scale = Math.max(scale, watch.trigger.scale(watch.monitor < 0 ? highest : pressures[watch.monitor]));
                }
                scales[a] = scale;
            }
            state = new State(pressures, List.copyOf(details), scales);
            int reduceTimeouts = OverloadAction.REDUCE_TIMEOUTS.ordinal();
            int stopAccepting = OverloadAction.STOP_ACCEPTING_CONNECTIONS.ordinal();
            if (old.scales[stopAccepting] >= 1 && scales[stopAccepting] < 1) wakeAcceptors();
            for (int a = 0; a < ACTIONS.length; a++) {
                boolean was = old.scales[a] >= 1;
                boolean is = scales[a] >= 1;
                if (was != is) {
                    LOG.log(is ? Level.WARNING : Level.INFO, "{0} overload action {1} {2}", name, ACTIONS[a].shortName(),
                            is ? "saturated" : "no longer saturated");
                }
            }
            return old.scales[reduceTimeouts] != scales[reduceTimeouts];
        } finally {
            lock.unlock();
        }
    }

    private void timeoutsScaled() {
        Runnable changed = timeoutsScaled;
        if (changed != null) changed.run();
    }

    /**
     * Registers the gauges, under Envoy's names: {@code overload.<monitor>.pressure} (a
     * percentage) and {@code overload.<monitor>.failed_updates} per monitor, {@code
     * overload.<action>.active} and {@code overload.<action>.scale_percent} per configured action.
     */
    void registerStats(StatsRegistry registry) {
        if (config == null) return;
        Counter[] failed = new Counter[monitors.length];
        for (int i = 0; i < monitors.length; i++) {
            int index = i;
            String p = "overload." + monitors[i].name + ".";
            registry.gauge(p + "pressure", "Resource pressure as a percentage (100 = the monitor's maximum)",
                    () -> percent(state.pressures[index]));
            failed[i] = registry.counter(p + "failed_updates", "Times the resource monitor failed to measure");
        }
        failedUpdates = failed;
        for (OverloadAction action : config.actions().keySet()) {
            String p = "overload." + action.envoyName() + ".";
            registry.gauge(p + "active", "1 while the overload action is at full scale (saturated), else 0",
                    () -> saturated(action) ? 1 : 0);
            registry.gauge(p + "scale_percent", "The overload action's scale as a percentage (0-99 scaling, 100 saturated)",
                    () -> scalePercent(scale(action)));
        }
    }

    /** {@code pressure} as a rounded percentage. */
    static long percent(double pressure) {
        return Math.round(pressure * 100);
    }

    /** {@code scale} as Envoy's {@code scale_percent}: 100 only when saturated, else at most 99. */
    static long scalePercent(double scale) {
        return scale >= 1 ? 100 : Math.min(99, Math.round(scale * 100));
    }

    /**
     * Starts refreshing: once now, then every refresh interval on a daemon thread, and after each
     * garbage collection when the heap is monitored. Does nothing without an overload manager.
     */
    void start() {
        if (config == null) return;
        refresh();
        if (config.monitorsHeap()) {
            for (GarbageCollectorMXBean gc : ManagementFactory.getGarbageCollectorMXBeans()) {
                if (gc instanceof NotificationEmitter emitter) {
                    emitter.addNotificationListener(this, n -> GC_NOTIFICATION.equals(n.getType()), null);
                    emitters.add(emitter);
                }
            }
        }
        long interval = config.refreshInterval().toNanos();
        // A platform thread: under overload, virtual threads may all be busy, and this must run.
        timer = Thread.ofPlatform().name(name + "-overload").daemon(true).start(() -> {
            while (true) {
                try {
                    if (stopped.await(interval, TimeUnit.NANOSECONDS)) return;
                    refresh();
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    return;
                } catch (Throwable e) {
                    // (An Error too: without this thread the actions in force would stay so for good.)
                    try {
                        LOG.log(Level.WARNING, "the overload manager's refresh failed: " + e);
                    } catch (Throwable another) {
                        // no memory for the line, say
                    }
                }
            }
        });
    }

    /**
     * Stops refreshing and stops listening to garbage collections; once it returns, a collection
     * notified late refreshes nothing.
     */
    void stop() {
        stopped.countDown();
        for (NotificationEmitter emitter : emitters) {
            try {
                emitter.removeNotificationListener(this);
            } catch (ListenerNotFoundException e) {
                // gone already
            }
        }
        emitters.clear();
        wakeAcceptors();
        // Waits out a refresh a notification started before the count down, and what follows it.
        lock.lock();
        lock.unlock();
        callbacksLock.lock();
        try {
            // (An interrupt of the server's stop may come: waited out all the same, and kept.)
            while (callbacks > 0) callbacksEnded.awaitUninterruptibly();
        } finally {
            callbacksLock.unlock();
        }
        Thread t = timer;
        if (t != null) {
            try {
                t.join(5000);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }
    }

    /** {@return what stop() waits on for callbacks to end} For tests. */
    Object callbacksEnded() {
        return callbacksEnded;
    }

    /** {@return how many garbage collectors this listens to} For tests. */
    int gcListeners() {
        return emitters.size();
    }

    /**
     * What the admin's {@code /overload} shows: the monitors' pressures and what each read besides
     * ({@code used_bytes}, {@code current}, ...), and the actions' scales, all at the latest refresh.
     */
    Map<String, Object> describe() {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("enabled", config != null);
        if (config == null) {
            m.put("monitors", List.of());
            m.put("actions", List.of());
            return m;
        }
        State s = state;
        m.put("refresh_interval", config.refreshInterval().toString());
        m.put("fail_readiness_on_stop_accepting_requests", config.failsReadinessOnStopAcceptingRequests());
        m.put("readiness_failed", failsReadiness());
        List<Map<String, Object>> list = new ArrayList<>();
        for (int i = 0; i < monitors.length; i++) {
            Map<String, Object> monitor = new LinkedHashMap<>();
            monitor.put("name", monitors[i].name);
            monitor.put("pressure", round(s.pressures[i]));
            monitor.put("pressure_percent", percent(s.pressures[i]));
            monitor.putAll(s.details.get(i));
            list.add(monitor);
        }
        m.put("monitors", list);
        List<Map<String, Object>> actions = new ArrayList<>();
        config.actions().forEach((action, triggers) -> {
            Map<String, Object> a = new LinkedHashMap<>();
            a.put("name", action.envoyName());
            a.put("triggers", triggers.stream().map(Trigger::toString).toList());
            double scale = s.scales[action.ordinal()];
            a.put("scale", round(scale));
            a.put("scale_percent", scalePercent(scale));
            a.put("active", scale >= 1);
            actions.add(a);
        });
        m.put("actions", actions);
        return m;
    }

    /** What the admin's {@code /config_dump} shows of the overload manager: its settings, or null for none. */
    Map<String, Object> configDump() {
        if (config == null) return null;
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("refresh_interval", config.refreshInterval().toString());
        m.put("monitors", config.monitorNames());
        m.put("heap_max_bytes", config.monitorsHeap() ? heapMax : null);
        m.put("max_active_requests", config.maxActiveRequests() > 0 ? config.maxActiveRequests() : null);
        Map<String, Object> actions = new LinkedHashMap<>();
        config.actions().forEach((action, triggers) ->
                actions.put(action.shortName(), triggers.stream().map(Trigger::toString).toList()));
        m.put("actions", actions);
        m.put("fail_readiness_on_stop_accepting_requests", config.failsReadinessOnStopAcceptingRequests());
        if (config.actions().containsKey(OverloadAction.REDUCE_TIMEOUTS)) {
            Map<String, Object> minimums = new LinkedHashMap<>();
            config.timerMinimums().forEach((timer, min) -> minimums.put(timer.shortName(), min.toString()));
            m.put("timer_minimums", minimums);
        }
        return m;
    }

    private static double round(double v) {
        return Math.round(v * 10_000) / 10_000.0;
    }
}

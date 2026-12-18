package org.microproxy.impl;

import com.sun.management.GarbageCollectionNotificationInfo;
import com.sun.management.GarbageCollectorMXBean;
import com.sun.management.GcInfo;
import java.lang.management.ManagementFactory;
import java.lang.management.MemoryUsage;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.LongSupplier;
import javax.management.Notification;
import javax.management.openmbean.CompositeData;
import javax.management.openmbean.CompositeDataSupport;
import javax.management.openmbean.CompositeType;
import javax.management.openmbean.OpenDataException;
import javax.management.openmbean.TabularDataSupport;
import javax.management.openmbean.TabularType;
import org.microproxy.HttpProxyServer;
import org.microproxy.OverloadAction;
import org.microproxy.OverloadManager;
import org.microproxy.stats.StatsRegistry;

/** A running proxy's overload manager ({@link Overload}), and stand-alone ones, for tests outside this package. */
public final class OverloadProbe {

    private OverloadProbe() {}

    private static Overload overload(HttpProxyServer proxy) {
        return ((DefaultHttpProxyServer) proxy).overload;
    }

    /** Measures {@code proxy}'s monitors and works out its actions' scales now. */
    public static void refresh(HttpProxyServer proxy) {
        overload(proxy).refresh();
    }

    /** {@code proxy}'s monitor {@code monitor}'s pressure at the latest refresh, NaN without such a monitor. */
    public static double pressure(HttpProxyServer proxy, String monitor) {
        return overload(proxy).pressure(monitor);
    }

    /** {@code proxy}'s action {@code action}'s scale at the latest refresh. */
    public static double scale(HttpProxyServer proxy, OverloadAction action) {
        return overload(proxy).scale(action);
    }

    /** {@code proxy}'s idle connection timeout of client connections now, in ms, as {@code reduce_timeouts} makes it. */
    public static int clientIdleTimeoutMillis(HttpProxyServer proxy) {
        return ((DefaultHttpProxyServer) proxy).clientIdleTimeoutMillis();
    }

    /** {@code proxy}'s HTTP/1 {@code request_head_timeout} now, as {@code reduce_timeouts} makes it. */
    public static java.time.Duration requestHeadTimeout(HttpProxyServer proxy) {
        return ((DefaultHttpProxyServer) proxy).requestHeadTimeout();
    }

    /**
     * The idle timeout, in ms, a client stream of HTTP {@code version} (2 or 3) of {@code proxy}
     * waits for its body now: its policy's {@code stream_idle_timeout} (the idle connection timeout
     * when unset), as {@code reduce_timeouts} makes it.
     */
    public static long streamIdleTimeoutMillis(HttpProxyServer proxy, int version) {
        DefaultHttpProxyServer server = (DefaultHttpProxyServer) proxy;
        int configured = Http2StreamChannel.readTimeoutMillis(server.policy(version).streamIdleTimeout(),
                server.idleTimeoutMillis());
        return configured <= 0 ? configured
                : java.util.concurrent.TimeUnit.NANOSECONDS.toMillis(
                        server.streamIdleTimeoutNanos(java.util.concurrent.TimeUnit.MILLISECONDS.toNanos(configured)));
    }

    /** How many garbage collectors {@code proxy}'s overload manager listens to. */
    public static int gcListeners(HttpProxyServer proxy) {
        return overload(proxy).gcListeners();
    }

    /**
     * An overload manager running on its own, not started: refreshed only when told, over a heap
     * whose use {@code heapUsed} gives, the JVM's maximum being {@code jvmMaxHeap}, and client
     * connection limits of {@code globalLimit}.
     */
    public static Handle create(OverloadManager config, int globalLimit, LongSupplier heapUsed, long jvmMaxHeap,
            StatsRegistry registry) {
        DownstreamConnectionLimits limits = new DownstreamConnectionLimits(globalLimit, 0);
        Overload overload = new Overload(config, "probe", limits, heapUsed, Overload.heapPools(), jvmMaxHeap);
        overload.registerStats(registry);
        return new Handle(overload, limits);
    }

    /** {@link Overload#GC_NOTIFICATION}, the type of the JVM's garbage collection notifications. */
    public static final String GC_NOTIFICATION = Overload.GC_NOTIFICATION;

    /** {@return the names of the JVM's heap memory pools} */
    public static Set<String> heapPools() {
        return Overload.heapPools();
    }

    /** {@return what the heap monitor takes from a garbage collection notification: the heap after it, or -1} */
    public static long heapAfterGc(Notification notification) {
        return Overload.heapAfterGc(notification, Overload.heapPools());
    }

    /**
     * A garbage collection notification as the JVM sends one: of the collector {@code gcName}, with
     * {@code gcAction}, its {@link GcInfo} recording {@code afterGc}, by memory pool, as the usage
     * after the collection (and before it). Built on the shape of a real {@link GcInfo}.
     */
    public static Notification gcNotification(String gcName, String gcAction, Map<String, MemoryUsage> afterGc) {
        try {
            CompositeData real = lastGcInfo().toCompositeData(null);
            CompositeType type = real.getCompositeType();
            List<String> names = new ArrayList<>(type.keySet());
            Object[] values = new Object[names.size()];
            for (int i = 0; i < values.length; i++) {
                String item = names.get(i);
                values[i] = item.equals("memoryUsageAfterGc") || item.equals("memoryUsageBeforeGc")
                        ? usages((TabularType) type.getType(item), afterGc) : real.get(item);
            }
            GcInfo info = GcInfo.from(new CompositeDataSupport(type, names.toArray(String[]::new), values));
            Notification n = new Notification(GC_NOTIFICATION, "probe", 1);
            n.setUserData(new GarbageCollectionNotificationInfo(gcName, gcAction, "probe", info).toCompositeData(null));
            return n;
        } catch (OpenDataException e) {
            throw new IllegalStateException(e);
        }
    }

    /** {@return {@code used} bytes of the first heap pool in use and committed, other heap pools empty} */
    public static Map<String, MemoryUsage> heapUsage(long used) {
        Map<String, MemoryUsage> m = new LinkedHashMap<>();
        for (String pool : Overload.heapPools().stream().sorted().toList()) {
            m.put(pool, m.isEmpty() ? new MemoryUsage(0, used, Math.max(used, 1), -1) : new MemoryUsage(0, 0, 0, -1));
        }
        return m;
    }

    private static GcInfo lastGcInfo() {
        for (int attempt = 0; attempt < 10; attempt++) {
            for (GarbageCollectorMXBean gc : ManagementFactory.getPlatformMXBeans(GarbageCollectorMXBean.class)) {
                GcInfo info = gc.getLastGcInfo();
                if (info != null) return info;
            }
            System.gc();
        }
        throw new IllegalStateException("no garbage collector reports a collection");
    }

    private static TabularDataSupport usages(TabularType type, Map<String, MemoryUsage> usages) throws OpenDataException {
        CompositeType row = type.getRowType();
        CompositeType usage = (CompositeType) row.getType("value");
        TabularDataSupport table = new TabularDataSupport(type);
        for (Map.Entry<String, MemoryUsage> e : usages.entrySet()) {
            MemoryUsage u = e.getValue();
            CompositeData value = new CompositeDataSupport(usage, new String[] {"init", "used", "committed", "max"},
                    new Object[] {u.getInit(), u.getUsed(), u.getCommitted(), u.getMax()});
            table.put(new CompositeDataSupport(row, new String[] {"key", "value"}, new Object[] {e.getKey(), value}));
        }
        return table;
    }

    /** A stand-alone overload manager and its connection limits. */
    public static final class Handle {
        private final Overload overload;
        private final DownstreamConnectionLimits limits;
        private final List<DownstreamConnectionLimits.Permit> permits = new ArrayList<>();
        private long sequence;

        private Handle(Overload overload, DownstreamConnectionLimits limits) {
            this.overload = overload;
            this.limits = limits;
        }

        public void refresh() {
            overload.refresh();
        }

        public void onTimeoutsScaled(Runnable changed) {
            overload.onTimeoutsScaled(changed);
        }

        public double scale(OverloadAction action) {
            return overload.scale(action);
        }

        public boolean saturated(OverloadAction action) {
            return overload.saturated(action);
        }

        /** Whether {@code action} acts on one request, by the chance its scale gives. */
        public boolean acts(OverloadAction action) {
            return overload.acts(action);
        }

        /** {@code timer}'s timeout of {@code millis} as {@code reduce_timeouts} makes it now. */
        public int reduceMillis(OverloadManager.Timer timer, int millis) {
            return overload.reduceMillis(timer, millis);
        }

        public double pressure(String monitor) {
            return overload.pressure(monitor);
        }

        public boolean failsReadiness() {
            return overload.failsReadiness();
        }

        public Map<String, Object> describe() {
            return overload.describe();
        }

        public Map<String, Object> configDump() {
            return overload.configDump();
        }

        public long heapMax() {
            return overload.heapMax();
        }

        public void requestStarted() {
            overload.requestStarted();
        }

        public void requestEnded() {
            overload.requestEnded();
        }

        /** Delivers a notification of {@code type}, with nothing attached, as an emitter would. */
        public void notify(String type) {
            overload.handleNotification(new Notification(type, "probe", ++sequence), null);
        }

        /** Delivers {@code notification}, as a garbage collector's emitter would. */
        public void notify(Notification notification) {
            overload.handleNotification(notification, null);
        }

        /**
         * Delivers a garbage collection notification (of G1's young collector) recording {@code
         * heapAfterGc} bytes of the heap in use when the collection ended.
         */
        public void notifyGc(long heapAfterGc) {
            notify(gcNotification("G1 Young Generation", "end of minor GC", heapUsage(heapAfterGc)));
        }

        /** Admits {@code n} client connections; whether each was admitted. */
        public List<Boolean> admit(int n) {
            List<Boolean> admitted = new ArrayList<>();
            for (int i = 0; i < n; i++) {
                DownstreamConnectionLimits.Permit p = limits.admit(null);
                if (p.admitted()) permits.add(p);
                admitted.add(p.admitted());
            }
            return admitted;
        }

        /** Releases one admitted connection. */
        public void release() {
            permits.removeLast().release();
        }

        public void start() {
            overload.start();
        }

        public void stop() {
            overload.stop();
        }

        /** Whether {@code thread} waits in stop() for a callback to end. */
        public boolean waitsForCallbacks(Thread thread) {
            java.lang.management.ThreadInfo info = java.lang.management.ManagementFactory.getThreadMXBean()
                    .getThreadInfo(thread.threadId());
            return info != null && info.getThreadState() == Thread.State.WAITING && info.getLockInfo() != null
                    && info.getLockInfo().getIdentityHashCode() == System.identityHashCode(overload.callbacksMonitor());
        }

        public int gcListeners() {
            return overload.gcListeners();
        }
    }

    /** The limits that QUIC's idle timeout has on the proxy's HTTP/3 connections, in ms, 0 for none. */
    public static java.util.List<Integer> idleLimits(HttpProxyServer proxy) {
        return ((DefaultHttpProxyServer) proxy).http3IdleLimits();
    }
}

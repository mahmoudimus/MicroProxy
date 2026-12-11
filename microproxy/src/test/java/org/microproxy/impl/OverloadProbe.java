package org.microproxy.impl;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.function.LongSupplier;
import javax.management.Notification;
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
        Overload overload = new Overload(config, "probe", limits, heapUsed, jvmMaxHeap);
        overload.registerStats(registry);
        return new Handle(overload, limits);
    }

    /** {@link Overload#GC_NOTIFICATION}, the type of the JVM's garbage collection notifications. */
    public static final String GC_NOTIFICATION = Overload.GC_NOTIFICATION;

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

        public double scale(OverloadAction action) {
            return overload.scale(action);
        }

        public boolean saturated(OverloadAction action) {
            return overload.saturated(action);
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

        /** Delivers a notification of {@code type} as a garbage collector's emitter would. */
        public void notify(String type) {
            overload.handleNotification(new Notification(type, "probe", ++sequence), null);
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

        public int gcListeners() {
            return overload.gcListeners();
        }
    }
}

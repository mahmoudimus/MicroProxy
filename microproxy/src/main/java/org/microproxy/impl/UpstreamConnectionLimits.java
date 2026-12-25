package org.microproxy.impl;

import java.io.IOException;
import java.time.Duration;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.ScheduledThreadPoolExecutor;
import java.util.concurrent.TimeUnit;

/**
 * The limits on the life of a connection to a server or chained proxy (Envoy's cluster {@code
 * max_requests_per_connection} and {@code max_connection_duration}, with its {@code
 * drain_timeout}): {@link org.microproxy.HttpProxyServerBootstrap#withUpstreamMaxRequestsPerConnection},
 * {@link org.microproxy.HttpProxyServerBootstrap#withUpstreamMaxConnectionDuration} and {@link
 * org.microproxy.HttpProxyServerBootstrap#withUpstreamDrainTimeout}.
 *
 * <p>A connection past either limit is retired: it takes no new request, and closes once the
 * requests it carries are done. An HTTP/1.1 connection carries one at a time, so it is closed
 * rather than kept or pooled when its exchange ends ({@link ServerConnection#retireIfDue}), or
 * at its age if it is kept idle then ({@link ServerConnection#kept}). An HTTP/2 or HTTP/3
 * connection stops taking streams, so new exchanges go to a new connection while its streams in
 * progress finish; retired for its age, if they are not done within the drain timeout, it closes
 * with them, all but the tunnels and WebSockets, which are not cut. A connection is retired once, and counted once in its cluster's {@code
 * upstream_cx_max_requests} or {@code upstream_cx_max_duration_reached}.
 *
 * @param maxRequests the most requests (streams) a connection may carry; 0 for no limit
 * @param maxDurationNanos the longest a connection may live, in nanoseconds; 0 for no limit
 * @param drainNanos how long an HTTP/2 or HTTP/3 connection retired for its age keeps its streams
 *     in progress before it closes anyway, in nanoseconds; 0 waits for them however long they take
 */
record UpstreamConnectionLimits(int maxRequests, long maxDurationNanos, long drainNanos) {

    /** No limit: connections live until they are idle too long, or the server ends them. */
    static final UpstreamConnectionLimits NONE = new UpstreamConnectionLimits(0, 0, 0);

    /** Why a connection was retired: the stat it counts in. */
    enum Reason {
        /** It carried {@link #maxRequests} requests ({@code upstream_cx_max_requests}). */
        MAX_REQUESTS("max requests per connection"),
        /** It lived {@link #maxDurationNanos} ({@code upstream_cx_max_duration_reached}). */
        MAX_DURATION("max connection duration"),
        /** Its server's address left the cluster's DNS answer: counted by the cluster's discovery, not here. */
        REMOVED("its address left the cluster"),
        /** Many of its streams were cancelled lately, and another has taken its place ({@link Http3Origins}): not counted. */
        CANCELS("many cancelled streams"),
        /** Requests waited in vain for a stream on it, and another has taken its place ({@link Http3Origins}): not counted. */
        FULL("its server's streams are all in use"),
        /** Its trust manager is not remembered any more ({@link Http3Origins}): not counted. */
        FORGOTTEN("its trust manager made room for others"),
        /** Another was made for all while filters decided about it ({@link Http3Origins}): not counted. */
        ALONE("another was made before its filters agreed to it");

        private final String description;

        Reason(String description) {
            this.description = description;
        }

        /** Counts a connection retired for this reason in {@code cluster}. */
        void count(ProxyStats.ClusterStats cluster) {
            switch (this) {
                case MAX_REQUESTS -> cluster.cxMaxRequests.inc();
                case MAX_DURATION -> cluster.cxMaxDurationReached.inc();
                case REMOVED, CANCELS, FULL, FORGOTTEN, ALONE -> {}
            }
        }

        @Override
        public String toString() {
            return description;
        }
    }

    UpstreamConnectionLimits {
        if (maxRequests < 0 || maxDurationNanos < 0 || drainNanos < 0) {
            throw new IllegalArgumentException("upstream connection limits must not be negative");
        }
    }

    /** The limits of a bootstrap's settings; zero or null durations for none. */
    static UpstreamConnectionLimits of(int maxRequests, Duration maxDuration, Duration drainTimeout) {
        long duration = maxDuration == null ? 0 : maxDuration.toNanos();
        long drain = drainTimeout == null ? 0 : drainTimeout.toNanos();
        return maxRequests == 0 && duration == 0 ? NONE : new UpstreamConnectionLimits(maxRequests, duration, drain);
    }

    /** Whether any connection is ever retired. */
    boolean any() {
        return maxRequests > 0 || maxDurationNanos > 0;
    }

    /** Whether a connection opened at {@code openedAt} ({@link System#nanoTime()}) has lived too long by {@code now}. */
    boolean expired(long openedAt, long now) {
        return maxDurationNanos > 0 && now - openedAt >= maxDurationNanos;
    }

    /** Whether a connection that has carried {@code requests} may carry no more. */
    boolean exhausted(int requests) {
        return maxRequests > 0 && requests >= maxRequests;
    }

    /**
     * Why a connection opened at {@code openedAt} that has carried {@code requests} must be retired
     * by {@code now}, or null if it need not be. Its requests come first, as they are the more
     * precise reason.
     */
    Reason due(int requests, long openedAt, long now) {
        if (exhausted(requests)) return Reason.MAX_REQUESTS;
        return expired(openedAt, now) ? Reason.MAX_DURATION : null;
    }

    /** Nanoseconds left before a connection opened at {@code openedAt} expires (at least 1); only with a duration. */
    long untilExpiry(long openedAt, long now) {
        return Math.max(1, maxDurationNanos - (now - openedAt));
    }

    /**
     * What a stream that the drain timeout of its retired HTTP/2 or HTTP/3 connection cut fails
     * with: the proxy ended it, not the server, so outlier detection does not count it ({@link
     * #drainCut}).
     */
    static final class DrainTimedOut extends IOException {
        DrainTimedOut(String message) {
            super(message);
        }
    }

    /** Whether {@code e} is, or was caused by, a {@link DrainTimedOut}. */
    static boolean drainCut(Throwable e) {
        for (Throwable t = e; t != null; t = t.getCause() == t ? null : t.getCause()) {
            if (t instanceof DrainTimedOut) return true;
        }
        return false;
    }

    /**
     * Runs {@code task} on a virtual thread of its own after {@code nanos}: retiring and closing a
     * connection may write to it and take its locks, which the timer's thread must not wait on.
     */
    static ScheduledFuture<?> schedule(Runnable task, long nanos) {
        return Timer.TIMER.schedule(() -> Thread.ofVirtual().name("microproxy-upstream-limit").start(task),
                nanos, TimeUnit.NANOSECONDS);
    }

    /** The timer, made on first use; a connection that closes cancels its timers, which go at once. */
    private static final class Timer {
        static final ScheduledThreadPoolExecutor TIMER = timer();

        private static ScheduledThreadPoolExecutor timer() {
            ScheduledThreadPoolExecutor timer = new ScheduledThreadPoolExecutor(1, r -> {
                Thread t = new Thread(r, "microproxy-upstream-limits-timer");
                t.setDaemon(true);
                return t;
            });
            timer.setRemoveOnCancelPolicy(true);
            return timer;
        }
    }
}

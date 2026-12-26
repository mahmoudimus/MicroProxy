package org.microproxy.impl;

import java.time.Duration;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.ScheduledThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.locks.ReentrantLock;

/**
 * The timers of client connections' lifetime limits, one scheduler per server: when a connection's
 * {@link org.microproxy.ProtocolPolicy#maxConnectionDuration() max_connection_duration} is up, and
 * when the {@link org.microproxy.ProtocolPolicy#drainTimeout() drain_timeout} after that is (see
 * {@link ClientConnection#retire}).
 *
 * <p>The scheduler's one thread starts with the first timer, so a proxy without these limits has
 * none, and stops with the server ({@link #close}). A timer only hands its task to a virtual thread
 * of its own: retiring and closing a connection write to it and run pool and tracker code, which
 * must not hold up the other timers. A cancelled timer leaves the queue at once, so a busy proxy
 * whose connections close long before their duration does not keep them queued.
 */
final class ConnectionLifetimes {

    private final String name;
    /** Guards the fields below. */
    private final ReentrantLock lock = new ReentrantLock();
    private ScheduledThreadPoolExecutor timer;
    private boolean closed;

    /** @param name the server's name, for the scheduler's thread */
    ConnectionLifetimes(String name) {
        this.name = name;
    }

    /**
     * Runs {@code task} on a virtual thread of its own after {@code delay} (at once when zero).
     *
     * @return the timer, to cancel when the connection closes first; null once the server stopped
     */
    ScheduledFuture<?> schedule(Runnable task, Duration delay) {
        lock.lock();
        try {
            if (closed) return null;
            if (timer == null) {
                timer = new ScheduledThreadPoolExecutor(1, r -> {
                    Thread t = new Thread(r, name + "-lifetimes");
                    t.setDaemon(true);
                    return t;
                });
                timer.setRemoveOnCancelPolicy(true);
            }
            return timer.schedule(() -> {
                Thread.ofVirtual().name(name + "-lifetime").start(task);
            }, nanos(delay), TimeUnit.NANOSECONDS);
        } finally {
            lock.unlock();
        }
    }

    /** {@return the tasks that are planned} For tests. */
    int scheduled() {
        lock.lock();
        try {
            return timer == null ? 0 : timer.getQueue().size();
        } finally {
            lock.unlock();
        }
    }

    /** Stops the scheduler: its timers are cancelled, and no more are made. */
    void close() {
        lock.lock();
        try {
            closed = true;
            if (timer == null) return;
            for (Runnable pending : timer.shutdownNow()) {
                if (pending instanceof ScheduledFuture<?> f) f.cancel(false);
            }
        } finally {
            lock.unlock();
        }
    }

    /** {@code d} in nanoseconds, the longest when it does not fit. */
    static long nanos(Duration d) {
        try {
            return Math.max(0, d.toNanos());
        } catch (ArithmeticException e) {
            return Long.MAX_VALUE;
        }
    }
}

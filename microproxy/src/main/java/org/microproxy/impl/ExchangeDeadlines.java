package org.microproxy.impl;

import java.time.Duration;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.ScheduledThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.locks.ReentrantLock;

/**
 * The timers of the exchanges' {@code max_stream_duration} ({@link
 * org.microproxy.ProtocolPolicy#maxStreamDuration()}): one scheduler thread per server, made when
 * the first timer is armed, so a server without the limit has none. A timer that expires runs its
 * action on a virtual thread of its own: an action may wait (closing a connection that a writer
 * holds), and the scheduler thread must never.
 *
 * <p>A cancelled timer leaves the queue at once, so exchanges that end in time leave nothing
 * behind ({@link #scheduled()}).
 */
final class ExchangeDeadlines implements AutoCloseable {

    private final String name;
    /** Guards the fields below. */
    private final ReentrantLock lock = new ReentrantLock();
    private ScheduledThreadPoolExecutor scheduler;
    private boolean closed;

    /** {@code name} is the server's, for the scheduler thread's name. */
    ExchangeDeadlines(String name) {
        this.name = name;
    }

    /**
     * Runs {@code action} once {@code limit} has passed since {@code startedNanos} ({@link
     * System#nanoTime()}), at once if it has already. Returns the timer, to {@link
     * ScheduledFuture#cancel cancel} when the exchange ends in time; null when the server has stopped.
     */
    ScheduledFuture<?> arm(long startedNanos, Duration limit, Runnable action) {
        ScheduledThreadPoolExecutor s = scheduler();
        if (s == null) return null;
        long delay = ByteReader.nanos(limit) - (System.nanoTime() - startedNanos);
        Runnable onVirtualThread = () -> Thread.ofVirtual().name(name + "-max-stream-duration").start(action);
        try {
            return s.schedule(onVirtualThread, Math.max(0, delay), TimeUnit.NANOSECONDS);
        } catch (java.util.concurrent.RejectedExecutionException stopped) {
            return null;
        }
    }

    /** Holds the timers up until {@code release} counts down, or 30 seconds pass: for tests. */
    void hold(java.util.concurrent.CountDownLatch release) {
        ScheduledThreadPoolExecutor s = scheduler();
        if (s == null) return;
        s.execute(() -> {
            try {
                release.await(30, TimeUnit.SECONDS);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        });
    }

    /** How many timers wait: armed, and neither expired nor cancelled (for tests and monitoring). */
    int scheduled() {
        lock.lock();
        try {
            return scheduler == null ? 0 : scheduler.getQueue().size();
        } finally {
            lock.unlock();
        }
    }

    private ScheduledThreadPoolExecutor scheduler() {
        lock.lock();
        try {
            if (closed) return null;
            if (scheduler == null) {
                ScheduledThreadPoolExecutor s = new ScheduledThreadPoolExecutor(1,
                        Thread.ofPlatform().daemon().name(name + "-exchange-deadlines").factory());
                s.setRemoveOnCancelPolicy(true);
                s.setExecuteExistingDelayedTasksAfterShutdownPolicy(false);
                scheduler = s;
            }
            return scheduler;
        } finally {
            lock.unlock();
        }
    }

    /** Stops the scheduler: timers still waiting never run. */
    @Override
    public void close() {
        lock.lock();
        try {
            closed = true;
            if (scheduler != null) scheduler.shutdownNow();
        } finally {
            lock.unlock();
        }
    }
}

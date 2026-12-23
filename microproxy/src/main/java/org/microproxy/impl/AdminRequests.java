package org.microproxy.impl;

import java.io.InterruptedIOException;
import java.time.Duration;
import java.util.Iterator;
import java.util.LinkedHashSet;
import java.util.Set;
import java.util.concurrent.Executor;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.ScheduledThreadPoolExecutor;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.locks.ReentrantLock;

/**
 * The requests an admin listener serves, for its {@code com.sun.net.httpserver.HttpServer} as the
 * executor: each on a thread of its own, from its first byte until it is answered, and at most so
 * many at once. The JDK's server reads heads and writes answers without a limit on their time (but
 * for system properties, which would hold for every such server in the JVM), so a client that stalls
 * would keep its thread.
 *
 * <p>A request <em>waits</em> while its client is to send or to read, or a dump of the stats is
 * made; it may be interrupted then, which closes its connection (its channel is interruptible).
 * That happens once it has waited as long as it may, however many bytes went by; and when one more
 * comes than are served at once, to the first whose head has yet to come, or else to the first that
 * waits.
 *
 * <p>Platform threads, not virtual ones: the JDK's server reads and writes in synchronized methods,
 * which on JDK 21 pin a virtual thread to its carrier while it blocks. Stalled clients would hold
 * the carriers, and with them every virtual thread of the proxy.
 */
final class AdminRequests implements Executor {

    private final int max;
    private final Duration headTime;
    private final ThreadPoolExecutor threads;
    private final ScheduledThreadPoolExecutor timer;
    private final ThreadLocal<Request> current = new ThreadLocal<>();
    /** Guards the fields below, and the requests' state. */
    private final ReentrantLock lock = new ReentrantLock();
    /** The requests served now, the first come first. */
    private final Set<Request> served = new LinkedHashSet<>();

    /**
     * @param name for the threads' names
     * @param max how many requests are served at once
     * @param headTime how long a request's head may take from its first byte on
     */
    AdminRequests(String name, int max, Duration headTime) {
        this.max = max;
        this.headTime = headTime;
        // (What waits in the queue is only for a thread of one that was cut off, which ends at once. If they
        // come faster than that, one more is refused.)
        this.threads = new ThreadPoolExecutor(max, max, 10, TimeUnit.SECONDS, new LinkedBlockingQueue<>(1_000),
                Thread.ofPlatform().name(name, 0).daemon(true).factory());
        threads.allowCoreThreadTimeOut(true);
        this.timer = new ScheduledThreadPoolExecutor(1, Thread.ofPlatform().name(name + "timer").daemon(true).factory());
        timer.setRemoveOnCancelPolicy(true);
        // (Once stopped, every connection is closed anyway.)
        timer.setRejectedExecutionHandler(new ThreadPoolExecutor.DiscardPolicy());
    }

    /**
     * Serves a request.
     *
     * @throws RejectedExecutionException if as many as may be are served, and none of them waits (the
     *     JDK's server then closes the connection)
     */
    @Override
    public void execute(Runnable exchange) {
        Request request = new Request(exchange);
        lock.lock();
        try {
            if (served.size() >= max && !cutOffFirst(true) && !cutOffFirst(false)) throw new RejectedExecutionException("too many requests");
            served.add(request);
            request.waits(headTime);
        } finally {
            lock.unlock();
        }
        try {
            threads.execute(request);
        } catch (RejectedExecutionException | OutOfMemoryError e) {
            request.ended();
            throw e;
        }
    }

    /** Cuts off the first request that waits, if there is one: for its head, if {@code heads}. */
    private boolean cutOffFirst(boolean heads) {
        for (Iterator<Request> i = served.iterator(); i.hasNext(); ) {
            Request r = i.next();
            if (!r.waiting || heads && r.headRead) continue;
            i.remove();
            r.cutOff();
            return true;
        }
        return false;
    }

    /**
     * The request on this thread waits from now on, for up to {@code limit} (null for no limit but
     * the number of requests).
     */
    void waiting(Duration limit) {
        lock.lock();
        try {
            current.get().waits(limit);
        } finally {
            lock.unlock();
        }
    }

    /**
     * The request on this thread waits no more: it is not interrupted from now on.
     *
     * @throws InterruptedIOException if it has been cut off
     */
    void working() throws InterruptedIOException {
        lock.lock();
        try {
            Request r = current.get();
            if (r.cutOff) throw new InterruptedIOException("the client took too long");
            r.headRead = true;
            r.waits(null);
            r.waiting = false;
        } finally {
            lock.unlock();
        }
    }

    /** How many deadlines are set, for tests. */
    int deadlines() {
        return timer.getQueue().size();
    }

    void stop() {
        threads.shutdownNow();
        timer.shutdownNow();
    }

    private final class Request implements Runnable {
        private final Runnable exchange;
        // Guarded by lock.
        private Thread thread;
        private boolean waiting;
        private boolean headRead;
        private boolean cutOff;
        private ScheduledFuture<?> deadline;

        Request(Runnable exchange) {
            this.exchange = exchange;
        }

        @Override
        public void run() {
            lock.lock();
            try {
                thread = Thread.currentThread();
                // (Cut off before it began: its first read closes the connection.)
                if (cutOff) thread.interrupt();
            } finally {
                lock.unlock();
            }
            current.set(this);
            try {
                exchange.run();
            } finally {
                current.remove();
                ended();
            }
        }

        private void waits(Duration limit) {
            if (deadline != null) deadline.cancel(false);
            waiting = true;
            deadline = limit == null ? null
                    : timer.schedule(this::expired, limit.toNanos(), TimeUnit.NANOSECONDS);
        }

        private void expired() {
            lock.lock();
            try {
                // (Not if the wait ended as its time did: the timer of a wait that ended is done or cancelled.)
                if (waiting && deadline != null && deadline.getDelay(TimeUnit.NANOSECONDS) <= 0 && served.remove(this)) {
                    cutOff();
                }
            } finally {
                lock.unlock();
            }
        }

        private void cutOff() {
            cutOff = true;
            if (thread != null) thread.interrupt();
        }

        private void ended() {
            lock.lock();
            try {
                waits(null);
                waiting = false;
                thread = null;
                served.remove(this);
            } finally {
                lock.unlock();
            }
        }
    }
}

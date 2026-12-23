package org.microproxy.impl;

import java.util.HashSet;
import java.util.Set;
import java.util.concurrent.locks.Condition;
import java.util.concurrent.locks.ReentrantLock;

/**
 * The threads that may still close one of the proxy's HTTP/2 connections to servers, or tell trackers
 * and chained proxies of its end: each connection's reader, from before it starts, and whoever closes
 * one, meanwhile. A stopping proxy waits for them.
 */
final class ClosingThreads {

    private final ReentrantLock lock = new ReentrantLock();
    private final Condition left = lock.newCondition();
    /** Guarded by lock. */
    private final Set<Thread> threads = new HashSet<>();

    /** Starts a virtual thread that is one of these until {@code action} has ended. */
    void start(String name, Runnable action) {
        start(Thread.ofVirtual().name(name).unstarted(() -> {
            try {
                action.run();
            } finally {
                remove(Thread.currentThread());
            }
        }));
    }

    /** Starts {@code thread}, one of these from now on, which is to {@link #remove} itself; if it does not start, it is none. */
    void start(Thread thread) {
        add(thread);
        boolean started = false;
        try {
            thread.start();
            started = true;
        } finally {
            if (!started) remove(thread);
        }
    }

    /** Runs {@code close} on the calling thread, one of these meanwhile. */
    void run(Runnable close) {
        boolean added = add(Thread.currentThread()); // (A reader closes its connection itself: it stays one.)
        try {
            close.run();
        } finally {
            if (added) remove(Thread.currentThread());
        }
    }

    boolean add(Thread thread) {
        lock.lock();
        try {
            return threads.add(thread);
        } finally {
            lock.unlock();
        }
    }

    void remove(Thread thread) {
        lock.lock();
        try {
            threads.remove(thread);
            left.signalAll();
        } finally {
            lock.unlock();
        }
    }

    /**
     * Waits, until {@code deadline} ({@link System#nanoTime()}), for there to be none but the calling
     * thread, which may be one: a hook that it runs stops the proxy.
     */
    void await(long deadline) throws InterruptedException {
        lock.lockInterruptibly();
        try {
            while (threads.size() > (threads.contains(Thread.currentThread()) ? 1 : 0)) {
                long nanos = deadline - System.nanoTime();
                if (nanos <= 0) return;
                left.awaitNanos(nanos);
            }
        } finally {
            lock.unlock();
        }
    }

    /** Whether a thread waits for these now (for tests). */
    boolean awaited() {
        lock.lock();
        try {
            return lock.hasWaiters(left);
        } finally {
            lock.unlock();
        }
    }

    /** These threads (for tests). */
    Set<Thread> now() {
        lock.lock();
        try {
            return Set.copyOf(threads);
        } finally {
            lock.unlock();
        }
    }
}

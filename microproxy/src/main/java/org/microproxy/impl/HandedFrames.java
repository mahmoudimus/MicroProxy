package org.microproxy.impl;

import java.io.IOException;
import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.Supplier;

/**
 * The frames an HTTP/2 connection's reading thread has to answer with (PING and SETTINGS
 * acknowledgements, WINDOW_UPDATE, RST_STREAM, GOAWAY), left for whoever writes. The reading thread
 * itself must never wait for the socket, nor for a lock held while writing: a peer that waits the same
 * way, with both directions full, would never read what this end is waiting to write, nor this end what
 * the peer is.
 *
 * <p>They are written in their order, by whoever holds the connection's write lock when it takes it
 * and before it lets it go; when nobody does, by a virtual thread started for it, which ends once
 * none are left. That is so even when the lock is free: the socket may be full all the same.
 */
final class HandedFrames {

    /**
     * How many may wait. A peer that sends what must be answered and reads no answers would fill
     * memory otherwise. Envoy's default for the control frames it queues ({@code
     * max_outbound_control_frames}).
     */
    static final int MAX = 1000;

    /** How long the last frames of a connection that is closing have to be written. */
    static final long LAST_WRITE_MILLIS = 250;

    /** {@link #LAST_WRITE_MILLIS}, for tests to change; an {@link Http2Endpoint} has its own. */
    static volatile long lastWriteMillis = LAST_WRITE_MILLIS;

    /** Writes frames, with the write lock held. */
    @FunctionalInterface
    interface Frames {
        void write() throws IOException;
    }

    /**
     * @param frames writes them
     * @param done run once, with no lock of a connection held, when they were written or dropped; may be null
     * @param answer their length, if they are an answer the peer can ask for any number of; or else 0
     * @param asked whether the peer brought them about: {@link #offer}ed
     */
    record Entry(Frames frames, Runnable done, int answer, boolean asked) {
        Entry(Frames frames, Runnable done) {
            this(frames, done, 0, false);
        }
    }

    private final ConcurrentLinkedQueue<Entry> queue = new ConcurrentLinkedQueue<>();
    private final AtomicInteger size = new AtomicInteger();
    /** Those of them that were {@link #offer}ed. */
    private final AtomicInteger asked = new AtomicInteger();
    /** Whether the thread started to write them runs. */
    private final AtomicBoolean writing = new AtomicBoolean();
    private final ReentrantLock writeLock;
    private final Supplier<Runnable> write;

    /**
     * @param writeLock held while frames are written
     * @param write takes the lock, writes what is queued and lets the lock go; returns what is to
     *     run after that, once another thread may be started for frames added meanwhile: it may wait
     *     for one of those
     */
    HandedFrames(ReentrantLock writeLock, Supplier<Runnable> write) {
        this.writeLock = writeLock;
        this.write = write;
    }

    /** Adds {@code entry}, waiting for nothing; false, and it is not added, if {@link #MAX} that came so wait. */
    boolean offer(Entry entry) {
        if (asked.incrementAndGet() > MAX) {
            asked.decrementAndGet();
            return false;
        }
        add(new Entry(entry.frames, entry.done, entry.answer, true));
        return true;
    }

    /** {@link #offer}, for what the peer did not bring about, and a connection's last frame: added however many wait. */
    void add(Entry entry) {
        size.incrementAndGet();
        queue.add(entry);
        wake();
    }

    /** Takes the first, to write or drop it; null if there is none. */
    Entry poll() {
        Entry entry = queue.poll();
        if (entry != null) {
            size.decrementAndGet();
            if (entry.asked) asked.decrementAndGet();
        }
        return entry;
    }

    boolean isEmpty() {
        return queue.isEmpty();
    }

    /** Whether nothing waits, nor is being written. */
    boolean idle() {
        return queue.isEmpty() && !writing.get() && !writeLock.isLocked();
    }

    int size() {
        return size.get();
    }

    /**
     * Sees to it that what is queued is written. Called after each addition, and by whoever wrote
     * once it has let the lock go: one of the two finds what was added as the lock was let go.
     */
    void wake() {
        if (queue.isEmpty() || writeLock.isLocked() || !writing.compareAndSet(false, true)) return;
        boolean started = false;
        try {
            Thread.ofVirtual().name("microproxy-h2-writer").start(() -> {
                Runnable after = () -> { };
                try {
                    after = write.get();
                } finally {
                    writing.set(false);
                    wake();
                    after.run();
                }
            });
            started = true;
        } finally {
            if (!started) writing.set(false);
        }
    }

    /** Waits for {@code latch}, for up to {@code millis}, whether interrupted or not; whether it opened. */
    static boolean await(CountDownLatch latch, long millis) {
        long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(millis);
        boolean interrupted = false;
        try {
            while (true) {
                try {
                    return latch.await(Math.max(0, deadline - System.nanoTime()), TimeUnit.NANOSECONDS);
                } catch (InterruptedException e) {
                    interrupted = true;
                }
            }
        } finally {
            if (interrupted) Thread.currentThread().interrupt();
        }
    }
}

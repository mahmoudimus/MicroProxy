package org.microproxy.impl;

import java.io.FilterInputStream;
import java.io.FilterOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.InterruptedIOException;
import java.io.OutputStream;
import java.net.SocketTimeoutException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.LongSupplier;

/**
 * A global bytes-per-second limiter shared by all connections. Waiting happens with {@link
 * Thread#sleep}, which only parks a virtual thread. A {@link ReentrantLock} (not {@code
 * synchronized}) guards state so carriers are never pinned on JDK 21.
 */
final class RateLimiter {

    private static final long MAX_BURST_NANOS = TimeUnit.MILLISECONDS.toNanos(100);

    private final ReentrantLock lock = new ReentrantLock();
    private volatile long bytesPerSecond;
    private final LongSupplier clock;
    private long nextFreeNanos;

    /** The most of a {@link Share} that is there in one go. */
    private static final long MAX_SHARE_NANOS = TimeUnit.SECONDS.toNanos(1);

    /** Half the rate, and a second of it in one go. Guarded by {@link #lock}. */
    private final class Share {
        private long left = MAX_SHARE_NANOS;
        private long since = clock.getAsLong();

        /** What is left of it at {@code now}. */
        long left(long now) {
            left = Math.min(MAX_SHARE_NANOS, left + (now - since) / 2);
            since = now;
            return left;
        }
    }

    /**
     * How much more of what goes {@link #atOnce} is accounted for: the rest has half the rate at least. What is over
     * that is sent, and nobody waits for it.
     */
    private final Share atOnce;
    /** What the answers that servers ask for may take ({@link #answerAtOnce}): apart, so that no download takes it from them. */
    private final Share answers;

    RateLimiter(long bytesPerSecond) {
        this(bytesPerSecond, System::nanoTime);
    }

    /** @param clock {@link System#nanoTime}, or a test's */
    RateLimiter(long bytesPerSecond, LongSupplier clock) {
        this.bytesPerSecond = Math.max(0, bytesPerSecond);
        this.clock = clock;
        nextFreeNanos = clock.getAsLong();
        atOnce = new Share();
        answers = new Share();
    }

    void setRate(long bytesPerSecond) {
        this.bytesPerSecond = Math.max(0, bytesPerSecond);
    }

    long rate() {
        return bytesPerSecond;
    }

    /**
     * The absolute deadline ({@link System#nanoTime}) of what the current thread reads or writes, 0
     * for none: throttling holds it back no longer ({@link #bound}). Then that of {@link #turnBy}. Then whether
     * it is not held back at all ({@link #atOnce}).
     */
    private static final ThreadLocal<long[]> DEADLINE = ThreadLocal.withInitial(() -> new long[3]);

    /**
     * Bounds this thread's throttling waits by {@code deadlineNanos} until the returned scope closes, or
     * by the scope's around it if that is sooner.
     */
    static Bound bound(long deadlineNanos) {
        long[] d = DEADLINE.get();
        long previous = d[0];
        if (previous == 0 || deadlineNanos - previous < 0) d[0] = deadlineNanos;
        return () -> d[0] = previous;
    }

    /**
     * {@link #bound}, and also until when this thread waits for its turn to write on a connection it
     * shares ({@link #turnBy}), by the same rule: for all that sets a request's server connection up, and
     * sends it.
     */
    static Bound boundTurns(long deadlineNanos) {
        long[] d = DEADLINE.get();
        long previous = d[1];
        if (previous == 0 || deadlineNanos - previous < 0) d[1] = deadlineNanos;
        Bound waits = bound(deadlineNanos);
        return () -> {
            waits.close();
            d[1] = previous;
        };
    }

    /** Until the returned scope closes, no bound around it holds for this thread. */
    static Bound unbounded() {
        long[] d = DEADLINE.get();
        long waits = d[0];
        long turns = d[1];
        d[0] = d[1] = 0;
        return () -> {
            d[0] = waits;
            d[1] = turns;
        };
    }

    /** Until when ({@link System#nanoTime}) the current thread waits for its turn to write; 0 for no limit. */
    static long turnBy() {
        return DEADLINE.get()[1];
    }

    /** Has {@link #turnBy} say {@code nanos} from now on; returns what it said. */
    static long turnBy(long nanos) {
        long[] d = DEADLINE.get();
        long previous = d[1];
        d[1] = nanos;
        return previous;
    }

    /**
     * What this thread writes waits for no throttling until the returned scope closes. It is accounted for, so that what
     * comes after it waits for it too, but only up to a limit ({@link #atOnce}): a peer can ask for any number
     * of answers. For the few bytes that end a stream or a connection, or keep it going.
     */
    static Bound atOnce() {
        return atOnce(1);
    }

    /** Until the returned scope closes, no {@link #atOnce} around it holds for this thread. */
    static Bound inTurn() {
        return atOnce(0);
    }

    private static Bound atOnce(long is) {
        long[] d = DEADLINE.get();
        long previous = d[2];
        d[2] = is;
        return () -> d[2] = previous;
    }

    /** The scope of a {@link #bound}. */
    interface Bound extends AutoCloseable {
        @Override
        void close();
    }

    /** {@link TimeUnit#sleep}, for nanoseconds. */
    interface Sleeper {
        void sleep(long nanos) throws InterruptedException;
    }

    /** Replaceable by tests. */
    static volatile Sleeper sleeper = TimeUnit.NANOSECONDS::sleep;

    /**
     * Accounts for {@code bytes}, sleeping as needed to keep the average under the rate, but not past the
     * thread's deadline ({@link #bound}).
     *
     * @param gives whether the caller gives up if that cuts the wait short: the bytes are not accounted for
     *     then, as nobody is to wait for what is never sent
     * @return false if it did
     */
    boolean acquire(int bytes, boolean gives) throws InterruptedIOException {
        long rate = bytesPerSecond;
        if (rate <= 0 || bytes <= 0) return true;
        long cost = (long) (bytes * 1_000_000_000.0 / rate);
        long[] d = DEADLINE.get();
        if (d[2] != 0) {
            sentAtOnce(cost);
            return true;
        }
        long deadline = d[0];
        long wait;
        boolean cut;
        lock.lock();
        try {
            long now = clock.getAsLong();
            long free = Math.max(nextFreeNanos, now - MAX_BURST_NANOS) + cost;
            wait = free - now - MAX_BURST_NANOS;
            // (Past a read's deadline the wait ends: the read that follows fails at it.)
            long left = deadline == 0 ? Long.MAX_VALUE : deadline - now;
            cut = wait > left;
            if (cut) wait = left;
            if (!cut || !gives) nextFreeNanos = free;
        } finally {
            lock.unlock();
        }
        if (wait > 0) {
            try {
                sleeper.sleep(wait);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new InterruptedIOException("interrupted while throttling");
            }
        }
        return !cut;
    }

    /**
     * Whether {@code bytes} that answer a server may go {@link #atOnce}, which takes them from the answers' share. A server
     * can ask for any number of them: when it is used up they go {@link #inTurn}.
     */
    boolean answerAtOnce(int bytes) {
        long rate = bytesPerSecond;
        if (rate <= 0) return true;
        long cost = (long) (bytes * 1_000_000_000.0 / rate);
        lock.lock();
        try {
            if (answers.left(clock.getAsLong()) < cost) return false;
            answers.left -= cost;
            return true;
        } finally {
            lock.unlock();
        }
    }

    private void sentAtOnce(long cost) {
        lock.lock();
        try {
            long now = clock.getAsLong();
            long counted = Math.min(cost, atOnce.left(now));
            atOnce.left -= counted;
            nextFreeNanos = Math.max(nextFreeNanos, now - MAX_BURST_NANOS) + counted;
        } finally {
            lock.unlock();
        }
    }

    InputStream wrap(InputStream in) {
        return new FilterInputStream(in) {
            @Override
            public int read() throws IOException {
                int b = super.read();
                if (b >= 0) acquire(1, false);
                return b;
            }

            @Override
            public int read(byte[] b, int off, int len) throws IOException {
                if (rate() > 0) len = Math.min(len, 8192);
                int n = in.read(b, off, len);
                if (n > 0) acquire(n, false);
                return n;
            }
        };
    }

    /** {@code out}, throttled: a write that would have to wait past the thread's deadline ({@link #bound}) fails at it. */
    OutputStream wrap(OutputStream out) {
        return wrap(out, true);
    }

    /** {@link #wrap}, for a connection others share: a write goes on past the deadline, unthrottled, so that no frame is cut. */
    OutputStream wrapShared(OutputStream out) {
        return wrap(out, false);
    }

    private OutputStream wrap(OutputStream out, boolean fails) {
        return new FilterOutputStream(out) {
            private void await(int bytes) throws IOException {
                if (!acquire(bytes, fails) && fails) throw new SocketTimeoutException("throttled past the time to write");
            }

            @Override
            public void write(int b) throws IOException {
                await(1);
                out.write(b);
            }

            @Override
            public void write(byte[] b, int off, int len) throws IOException {
                while (len > 0) {
                    int n = rate() > 0 ? Math.min(len, 8192) : len;
                    await(n);
                    out.write(b, off, n);
                    off += n;
                    len -= n;
                }
            }
        };
    }
}

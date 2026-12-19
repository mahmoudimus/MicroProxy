package org.microproxy.impl;

import java.io.FilterInputStream;
import java.io.FilterOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.util.IdentityHashMap;
import java.util.Map;
import java.util.concurrent.locks.ReentrantLock;
import org.microproxy.FlowContext;

/**
 * The bytes of a connection that carries several exchanges (an HTTP/2 or HTTP/3 client
 * connection, an HTTP/2 connection to a server), counted for the activity trackers frame by frame
 * and reported against the flow each belongs to: a stream's ({@link Account}) or the connection's.
 *
 * <p>A count is added where it is made, under whatever lock its connection holds then, to the
 * flow's pending total for its direction, and reported by {@link #drain} once that lock is
 * released: no tracker runs under a connection's lock. What is pending is one total per flow and
 * direction, so it takes room for the flows with bytes not yet reported, not for the frames. One
 * thread reports at a time; a thread that finds another reporting leaves what it added to that
 * one, or to the next drain. A drain reports what was pending when it started, and once more what
 * was added meanwhile: it does not keep reporting for as long as other threads add. What is left
 * is reported by the next drain: the next count on the connection, a stream's {@link
 * Account#end}, which waits for a drain in progress, or {@link #close}. A total larger than
 * {@link Integer#MAX_VALUE} is reported in several calls.
 */
final class TrackedBytes {

    /** How a count is reported: {@code received} from the peer, or sent to it. */
    interface Sink {
        void report(FlowContext flow, boolean received, int n);
    }

    /**
     * How many of the connections' own locks (a SETTINGS or GOAWAY being written, a stream's tunnel
     * output) the thread holds: while it holds one, its drains leave what is pending to the drain
     * after it lets them go ({@link #deferDrains}).
     */
    private static final ThreadLocal<int[]> DEFERRED = ThreadLocal.withInitial(() -> new int[1]);

    private final FlowContext connection;
    private final Sink sink;
    /** Each flow's bytes not yet reported: received, then sent. Guarded by {@link #pendingLock}. */
    private Map<FlowContext, long[]> pending = new IdentityHashMap<>();
    private final Object pendingLock = new Object();
    /** Held while counts are reported: one drain at a time. */
    private final ReentrantLock draining = new ReentrantLock();
    /** The connection has closed: a drain reports until nothing is pending. */
    private volatile boolean closed;

    /**
     * @param connection the connection's flow, which bytes of no stream are reported against
     * @param sink reports a count to the trackers
     */
    TrackedBytes(FlowContext connection, Sink sink) {
        this.connection = connection;
        this.sink = sink;
    }

    /** The connection's flow. */
    FlowContext connection() {
        return connection;
    }

    /** Adds {@code n} bytes of the connection's own (frames of no stream). */
    void connection(boolean received, long n) {
        queue(connection, received, n);
    }

    /** Adds {@code n} bytes of {@code flow}, whose user is known for as long as it carries them. */
    void queue(FlowContext flow, boolean received, long n) {
        if (n <= 0) return;
        synchronized (pendingLock) {
            pending.computeIfAbsent(flow, f -> new long[2])[received ? 0 : 1] += n;
        }
    }

    private boolean pending() {
        synchronized (pendingLock) {
            return !pending.isEmpty();
        }
    }

    /** An account of the bytes of the stream whose flow is {@code flow}, whose user is not known yet. */
    Account account(FlowContext flow) {
        return new Account(flow);
    }

    /** An account of the bytes of the stream whose flow is {@code flow}, whose user is known. */
    Account settledAccount(FlowContext flow) {
        Account a = new Account(flow);
        a.settled = true;
        return a;
    }

    /**
     * Reports what is pending, unless another thread is reporting already: at most twice, what was
     * pending when it started and what was added meanwhile (until nothing is, once the connection
     * has closed). Called with no lock of the connection held.
     */
    void drain() {
        if (DEFERRED.get()[0] > 0) return;
        for (int round = 0; (round < 2 || closed) && pending() && draining.tryLock(); round++) {
            try {
                report();
            } finally {
                draining.unlock();
            }
        }
    }

    /**
     * Reports what is pending, waiting for a drain in progress: everything added before is reported
     * when it returns.
     */
    void drainAll() {
        draining.lock();
        try {
            report();
        } finally {
            draining.unlock();
        }
        // (What another thread added while this one reported, and left to it.)
        drain();
    }

    /**
     * The calling thread takes a lock of a connection's, under which it may write: until {@link
     * #resumeDrains}, its {@link #drain}s report nothing, so that no tracker runs under that lock.
     * The caller drains once it has let the lock go.
     */
    static void deferDrains() {
        DEFERRED.get()[0]++;
    }

    /** The calling thread let go of the lock it took after {@link #deferDrains}. */
    static void resumeDrains() {
        DEFERRED.get()[0]--;
    }

    /** The connection has closed: reports what is pending, now or by the drain in progress. */
    void close() {
        closed = true;
        drain();
    }

    private void report() {
        Map<FlowContext, long[]> taken;
        synchronized (pendingLock) {
            if (pending.isEmpty()) return;
            taken = pending;
            pending = new IdentityHashMap<>();
        }
        for (Map.Entry<FlowContext, long[]> e : taken.entrySet()) {
            report(e.getKey(), true, e.getValue()[0]);
            report(e.getKey(), false, e.getValue()[1]);
        }
    }

    private void report(FlowContext flow, boolean received, long n) {
        for (long left = n; left > 0; left -= Integer.MAX_VALUE) {
            sink.report(flow, received, (int) Math.min(left, Integer.MAX_VALUE));
        }
    }

    /**
     * A stream's bytes. Until its user is known ({@link #settle}) they are held, then reported
     * against its flow with that user; once its exchange has ended ({@link #end}) they are the
     * connection's, so that none is reported after the stream's {@code flowEnded}.
     */
    final class Account {
        private final FlowContext flow;
        private long heldReceived;
        private long heldSent;
        private boolean settled;
        private boolean ended;

        private Account(FlowContext flow) {
            this.flow = flow;
        }

        /** Adds {@code n} bytes of the stream's. */
        synchronized void count(boolean received, long n) {
            if (n <= 0) return;
            if (ended) {
                queue(connection, received, n);
            } else if (settled) {
                queue(flow, received, n);
            } else if (received) {
                heldReceived += n;
            } else {
                heldSent += n;
            }
        }

        /** The stream's user is known: what it held is reported against its flow, and what follows as it comes. */
        void settle() {
            synchronized (this) {
                if (settled) return;
                release();
            }
            drain();
        }

        /**
         * The stream's exchange has ended: what it holds or added is reported before this returns,
         * so before its {@code flowEnded}, and later bytes are the connection's. Called with no lock
         * of the connection held.
         */
        void end() {
            synchronized (this) {
                if (ended) return;
                if (!settled) release();
                ended = true;
            }
            drainAll();
        }

        private void release() {
            settled = true;
            queue(flow, true, heldReceived);
            queue(flow, false, heldSent);
            heldReceived = 0;
            heldSent = 0;
        }
    }

    /**
     * Counts the bytes read through it: a connection's input above its buffer, so that what each
     * frame took is known. The first {@code credit} bytes, counted by the layer that read them before
     * this one took over (HTTP/1, before an h2c connection), are not counted again. Read by one thread.
     */
    static final class CountingInput extends FilterInputStream {
        private long count;
        private long credit;

        CountingInput(InputStream in, long credit) {
            super(in);
            this.credit = credit;
        }

        @Override
        public int read() throws IOException {
            int b = in.read();
            if (b >= 0) add(1);
            return b;
        }

        @Override
        public int read(byte[] b, int off, int len) throws IOException {
            int n = in.read(b, off, len);
            if (n > 0) add(n);
            return n;
        }

        @Override
        public long skip(long n) throws IOException {
            long skipped = in.skip(n);
            if (skipped > 0) add(skipped);
            return skipped;
        }

        private void add(long n) {
            long credited = Math.min(credit, n);
            credit -= credited;
            count += n - credited;
        }

        /** The bytes read since the last call. */
        long take() {
            long n = count;
            count = 0;
            return n;
        }
    }

    /** Counts the bytes written through it, above the buffer: those the frame writer accepted. Guarded by the write lock. */
    static final class CountingOutput extends FilterOutputStream {
        private long count;

        CountingOutput(OutputStream out) {
            super(out);
        }

        @Override
        public void write(int b) throws IOException {
            out.write(b);
            count++;
        }

        @Override
        public void write(byte[] b, int off, int len) throws IOException {
            out.write(b, off, len);
            count += len;
        }

        /** The bytes written since the last call. */
        long take() {
            long n = count;
            count = 0;
            return n;
        }
    }
}

package org.microproxy.impl;

import java.io.FilterInputStream;
import java.io.FilterOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Executor;
import java.util.concurrent.locks.ReentrantLock;
import org.microproxy.FlowContext;
import org.microproxy.FullFlowContext;

/**
 * The bytes of a connection that carries several exchanges (an HTTP/2 or HTTP/3 client
 * connection, an HTTP/2 connection to a server), counted for the activity trackers frame by frame
 * and reported against the flow each belongs to: a stream's ({@link Account}) or the connection's.
 *
 * <p>The thread that moved the bytes reports them: the connection's reader what it read (before it
 * acts on the frame, so that a reply is reported after what it answers), a stream's thread what it
 * wrote. A count made under a lock of the connection (a write's) is kept for the calling thread,
 * one total per flow and direction, and reported by its {@link #drain} once it holds none of them
 * ({@link #deferDrains}), so that no tracker runs under such a lock; nothing is kept past that. A
 * total larger than {@link Integer#MAX_VALUE} is reported in several calls.
 *
 * <p>What a stream's thread writes over HTTP/2 is not kept so: it takes its place among the stream's
 * counts before it goes to the peer ({@link Account#sending}). The writer reports it once it drains, or,
 * if the answer to it is read before that, a thread of its own does, with the answer: the request is
 * reported before the response, the reader waits for no writer, and it runs no tracker for one. The
 * connection's own bytes have no such order between threads.
 *
 * <p>A stream's bytes are reported one report at a time, and before its exchange ends ({@link
 * Account#end}), so a byte reported after the end is the connection's. A thread with bytes of a
 * stream being reported on another thread hands them to that one, which reports them next, and
 * goes on: the connection's reader is never held up by a tracker that blocks on a stream's thread.
 * The end waits for a report in progress. A tracker's callback must therefore be quick, and must
 * never wait for an event of the flow it is told of (its {@code flowEnded}, say) or of another
 * flow of the connection.
 */
final class TrackedBytes {

    private static final System.Logger LOG = System.getLogger(TrackedBytes.class.getName());

    /** How a count is reported: {@code received} from the peer, or sent to it. */
    interface Sink {
        void report(FlowContext flow, boolean received, int n);
    }

    /**
     * How many of the connections' own locks (a SETTINGS or GOAWAY being written, a stream's tunnel
     * output) the thread holds: while it holds one, its drains leave what it counted to the drain
     * after it lets them go ({@link #deferDrains}).
     */
    private static final ThreadLocal<int[]> DEFERRED = ThreadLocal.withInitial(() -> new int[1]);

    /**
     * What the calling thread counted and has not reported, in the order the flows were first
     * counted: by account for a stream's bytes, else by connection and flow.
     */
    private static final ThreadLocal<Map<Object, Pending>> PENDING = ThreadLocal.withInitial(LinkedHashMap::new);

    private final FlowContext connection;
    private final Sink sink;
    private final Executor reporters;

    /** Run by a thread done reporting a stream's bytes, before it lets the stream go, with {@link Tls#TEST_HOOKS}. */
    static volatile Runnable beforeLettingGo;

    /** A flow's bytes the thread has not reported, received and sent. */
    private static final class Pending {
        final TrackedBytes tracked;
        final FlowContext flow;
        /** The stream whose bytes they are, or null for a flow with no account (the connection's). */
        final Account account;
        long received;
        long sent;
        /** Whether the first of them were sent: those are reported first. */
        final boolean sentFirst;

        Pending(TrackedBytes tracked, FlowContext flow, Account account, boolean sentFirst) {
            this.tracked = tracked;
            this.flow = flow;
            this.account = account;
            this.sentFirst = sentFirst;
        }
    }

    /** Counts of a stream's that wait to be reported, in their place. */
    private static final class Handed {
        long received;
        long sent;
        final boolean sentFirst;
        /** The thread that is sending them, null if they are not on their way still ({@link Account#sending}). */
        Thread sender;

        Handed(long received, long sent, boolean sentFirst) {
            this.received = received;
            this.sent = sent;
            this.sentFirst = sentFirst;
        }

        /** Whether another thread than this one is sending them. */
        boolean anothers() {
            return sender != null && sender != Thread.currentThread();
        }
    }

    /** The key of a flow with no account: its connection's bytes, and the flow. */
    private record Key(TrackedBytes tracked, FlowContext flow) {
        @Override
        public boolean equals(Object o) {
            return o instanceof Key k && k.tracked == tracked && k.flow == flow;
        }

        @Override
        public int hashCode() {
            return System.identityHashCode(tracked) * 31 + System.identityHashCode(flow);
        }
    }

    /**
     * @param connection the connection's flow, which bytes of no stream are reported against
     * @param sink reports a count to the trackers
     */
    TrackedBytes(FlowContext connection, Sink sink) {
        this(connection, sink, reporter -> Thread.ofVirtual().name("microproxy-sent-bytes").start(reporter));
    }

    /** @param reporters starts a thread that reports what others are sending */
    TrackedBytes(FlowContext connection, Sink sink, Executor reporters) {
        this.connection = connection;
        this.sink = sink;
        this.reporters = reporters;
    }

    /** The connection's flow. */
    FlowContext connection() {
        return connection;
    }

    /** Adds {@code n} bytes of the connection's own (frames of no stream), for the calling thread to report. */
    void connection(boolean received, long n) {
        queue(connection, received, n);
    }

    /** Adds {@code n} bytes of {@code flow}, whose user is known, for the calling thread to report. */
    void queue(FlowContext flow, boolean received, long n) {
        add(new Key(this, flow), flow, null, received, n);
    }

    private void add(Object key, FlowContext flow, Account account, boolean received, long n) {
        if (n <= 0) return;
        Pending p = PENDING.get().computeIfAbsent(key, k -> new Pending(this, flow, account, !received));
        if (received) {
            p.received += n;
        } else {
            p.sent += n;
        }
    }

    /** {@return whether the calling thread has counts it has not reported, for the tests} */
    static boolean pendingOnThisThread() {
        return !PENDING.get().isEmpty();
    }

    /** An account of the bytes of the stream whose flow is {@code flow}, whose user is not known yet. */
    Account account(FlowContext flow) {
        return new Account(flow, null);
    }

    /**
     * An account of the bytes of the stream to a server whose flow is {@code flow}, whose user is known. They count in
     * the record of its client's exchange too, until that ends.
     */
    Account settledAccount(FlowContext flow) {
        Account a = new Account(flow, flow instanceof FullFlowContext f && f.getClientContext() instanceof ClientFlowContext c
                ? c : null);
        a.settled = true;
        return a;
    }

    /**
     * Reports what the calling thread counted, of every connection, unless it holds a lock of a
     * connection's ({@link #deferDrains}): the drain after it lets that go reports it.
     */
    void drain() {
        drainThread();
    }

    /** {@link #drain}, for a thread that holds no tracker's bytes in hand. */
    static void drainThread() {
        if (DEFERRED.get()[0] > 0) return;
        Map<Object, Pending> pending = PENDING.get();
        while (!pending.isEmpty()) {
            // (Taken out before it is reported: a tracker that throws loses that count, and leaves nothing behind.)
            List<Pending> now = new ArrayList<>(pending.values());
            pending.clear();
            for (Pending p : now) {
                try {
                    p.tracked.report(p);
                } catch (RuntimeException e) {
                    LOG.log(System.Logger.Level.WARNING, "an activity tracker failed on a byte count", e);
                }
            }
        }
    }

    /**
     * Reports {@code p}: a stream's through its account (by the thread reporting the stream's
     * bytes, if another is), against the connection once the stream has ended.
     */
    private void report(Pending p) {
        if (p.account == null) {
            reportBoth(p.flow, p.received, p.sent, p.sentFirst);
        } else {
            p.account.handOver(p.received, p.sent, p.sentFirst);
            p.account.flush();
        }
    }

    private void reportBoth(FlowContext flow, long received, long sent, boolean sentFirst) {
        if (sentFirst) {
            report(flow, false, sent);
            report(flow, true, received);
        } else {
            report(flow, true, received);
            report(flow, false, sent);
        }
    }

    /**
     * The calling thread takes a lock of a connection's, under which it may write: until {@link
     * #resumeDrains}, its {@link #drain}s report nothing, so that no tracker runs under that lock.
     * The caller drains once it has let the lock go.
     */
    static void deferDrains() {
        DEFERRED.get()[0]++;
    }

    /** {@return whether the calling thread holds a lock of a connection's ({@link #deferDrains})} */
    static boolean deferred() {
        return DEFERRED.get()[0] > 0;
    }

    /** The calling thread let go of the lock it took after {@link #deferDrains}. */
    static void resumeDrains() {
        DEFERRED.get()[0]--;
    }

    /**
     * The connection has closed: the closing thread reports what it counted. It does not wait for
     * other threads: bytes a writer still holds as the connection closes (a write in progress then)
     * may be reported after the connection's end ({@code clientDisconnected} or {@code
     * serverDisconnected}).
     */
    void close() {
        drainThread();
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
        /** Whose record the bytes count in until the exchange ends: it may be the next exchange's after. Null for none. */
        private final ClientFlowContext exchange;
        /** Held for the counts, the held bytes and those handed over only, never while a tracker runs. */
        private final Object state = new Object();
        /**
         * Held while a tracker is told of the stream's bytes, and to end it: nothing is taken under
         * it but {@link #state}. Only {@link #end} waits for it.
         */
        private final ReentrantLock reporting = new ReentrantLock();
        /** Counts to report. Guarded by {@link #state}. */
        private final ArrayDeque<Handed> handedOver = new ArrayDeque<>();
        /** A {@link #reporter} was started and has yet to take {@link #reporting}. Guarded by {@link #state}. */
        private boolean reporterStarted;
        private long heldReceived;
        private long heldSent;
        private boolean settled;
        /** Counts from now on are the connection's. Guarded by {@link #state}. */
        private boolean ended;
        /** Reports from now on are the connection's. Guarded by {@link #reporting}. */
        private boolean reportedEnded;

        private Account(FlowContext flow, ClientFlowContext exchange) {
            this.flow = flow;
            this.exchange = exchange;
        }

        /** The stream's flow. */
        FlowContext flow() {
            return flow;
        }

        /** Adds {@code n} bytes of the stream's, for the calling thread to report (held until its user is known). */
        void count(boolean received, long n) {
            if (n <= 0) return;
            synchronized (state) {
                record(received, n);
                if (ended) {
                    queue(connection, received, n);
                } else if (settled) {
                    add(this, flow, this, received, n);
                } else if (received) {
                    heldReceived += n;
                } else {
                    heldSent += n;
                }
            }
        }

        /**
         * Adds {@code n} bytes of the stream's that go to the peer next. They take their place now,
         * after what was counted before and before any answer, and are reported as this thread
         * drains, or with what another counts before it does. Bytes sent with nothing received
         * between them are added up.
         */
        void sending(long n) {
            if (n <= 0) return;
            synchronized (state) {
                record(false, n);
                if (!settled) {
                    heldSent += n;
                } else {
                    // (With nothing in it, it has the calling thread's drain report what was handed over.)
                    Pending before = PENDING.get().put(this, new Pending(TrackedBytes.this, flow, this, true));
                    if (before != null) handOver(before.received, before.sent, before.sentFirst);
                    Handed last = handedOver.peekLast();
                    if (last == null || last.received > 0) handedOver.add(last = new Handed(0, 0, true));
                    last.sent += n;
                    last.sender = Thread.currentThread();
                }
            }
        }

        /** Holds {@link #state}. */
        private void record(boolean received, long n) {
            if (ended || exchange == null) return;
            if (received) exchange.addUpstreamReceived(n);
            else exchange.addUpstreamSent(n);
        }

        /**
         * The stream's user is known: what it held is reported against its flow by the calling
         * thread, received before sent, and what follows as it comes.
         */
        void settle() {
            synchronized (state) {
                if (settled) return;
                release();
            }
            drainThread();
        }

        /**
         * The stream's exchange has ended: what it held, and what the calling thread counted, is
         * reported before this returns, so before its {@code flowEnded}, and later bytes are the
         * connection's. Waits only for a report of the stream's bytes in progress on another thread.
         * Called with no lock of the connection held.
         */
        void end() {
            synchronized (state) {
                if (ended) return;
                if (!settled) release();
                ended = true;
            }
            drainThread();
            reporting.lock();
            try {
                reportHandedOver(true);
                reportedEnded = true;
                Runnable hook = beforeLettingGo;
                if (Tls.TEST_HOOKS && hook != null) hook.run();
            } finally {
                reporting.unlock();
            }
            // (Handed over as the lock was let go: reported, the connection's now, as flush does.)
            flush();
        }

        /**
         * Adds counts for the thread reporting the stream's bytes (whichever it is) to report. Bytes
         * received with nothing sent between them are added up, so that a tracker that blocks lets
         * no more than what alternates pile up.
         */
        private void handOver(long received, long sent, boolean sentFirst) {
            if (received == 0 && sent == 0) return;
            synchronized (state) {
                Handed last = handedOver.peekLast();
                if (sent == 0 && last != null && last.sent == 0) last.received += received;
                else handedOver.add(new Handed(received, sent, sentFirst));
            }
        }

        /**
         * Reports what was handed over, unless another thread is reporting the stream's bytes:
         * that one reports it before it stops, so this one waits for nothing. Where it comes to
         * bytes another thread is sending, it leaves the rest to a {@link #reporter}: a tracker may
         * block on those.
         */
        private void flush() {
            flush(false);
        }

        /** @param everyones whether this is a thread that may report what another is sending */
        private void flush(boolean everyones) {
            while (reporting.tryLock()) {
                try {
                    reportHandedOver(everyones);
                    Runnable hook = beforeLettingGo;
                    if (Tls.TEST_HOOKS && hook != null) hook.run();
                } finally {
                    reporting.unlock();
                }
                // (Handed over as the lock was let go, by a thread that found it held: reported here.)
                synchronized (state) {
                    if (handedOver.isEmpty()) return;
                    if (everyones || !handedOver.peek().anothers()) continue;
                    if (reporterStarted) return;
                    reporterStarted = true;
                }
                reporters.execute(this::reporter);
                return;
            }
        }

        /** Reports what was handed over, whoever's it is, on a thread started for that. */
        private void reporter() {
            reporting.lock();
            try {
                synchronized (state) {
                    reporterStarted = false;
                }
                reportHandedOver(true);
            } finally {
                reporting.unlock();
            }
            flush(true);
        }

        /**
         * With {@link #reporting} held: up to what another thread is sending, or, for a thread that
         * may report that ({@code everyones}), all of it.
         */
        private void reportHandedOver(boolean everyones) {
            while (true) {
                Handed next;
                synchronized (state) {
                    next = handedOver.peek();
                    if (next == null || !everyones && next.anothers()) return;
                    handedOver.remove();
                }
                try {
                    reportBoth(reportedEnded ? connection : flow, next.received, next.sent, next.sentFirst);
                } catch (RuntimeException e) {
                    LOG.log(System.Logger.Level.WARNING, "an activity tracker failed on a byte count", e);
                }
            }
        }

        private void release() {
            settled = true;
            add(this, flow, this, true, heldReceived);
            add(this, flow, this, false, heldSent);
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

    /**
     * Counts the bytes written through it, above the buffer, before it passes them on: those the
     * frame writer accepted. Guarded by the write lock.
     */
    static final class CountingOutput extends FilterOutputStream {
        private long count;

        CountingOutput(OutputStream out) {
            super(out);
        }

        @Override
        public void write(int b) throws IOException {
            count++;
            out.write(b);
        }

        @Override
        public void write(byte[] b, int off, int len) throws IOException {
            count += len;
            out.write(b, off, len);
        }

        /** The bytes written since the last call. */
        long take() {
            long n = count;
            count = 0;
            return n;
        }
    }
}

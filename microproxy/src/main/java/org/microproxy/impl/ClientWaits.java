package org.microproxy.impl;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.locks.Condition;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.Consumer;

/**
 * What the exchange of an HTTP/2 or HTTP/3 stream waits for while it has no connection to a server that could be closed
 * as its client leaves ({@link ClientChannel#serverConnectionInUse}): a place in the pool, a connection that another
 * makes, a lookup, or its own connection. The client's leaving ends the wait under way, and any that would follow.
 *
 * <p>The stream's thread has it as its current one while it serves the stream, also for a session inside the stream's
 * tunnel. Other threads have none, and what they wait for is not ended. Nor is the making of a connection that others may
 * share ({@link #forOthers}).
 *
 * <p>A request that its group may not make any more ends all of it ({@link #endAll}), the making of such a connection too:
 * whoever may share it is of that group. So it is for an HTTP/1.1 client's, whose leaving is not seen here.
 */
final class ClientWaits {

    private static final ThreadLocal<ClientWaits> CURRENT = new ThreadLocal<>();

    /** Held for a moment only: what ends a wait under it waits for nothing. */
    private final ReentrantLock lock = new ReentrantLock();
    /** Those under way. Guarded by {@link #lock}. */
    private final List<Wait> waits = new ArrayList<>(1);
    /** The client has left, or is known to be about to ({@link #leaving}). */
    private volatile boolean over;
    /** Its request is not allowed any more, which is why it ends. */
    private volatile boolean refused;
    /** Nobody is to have what its thread waits for, whoever may share it. Written with {@link #lock}. */
    private volatile boolean overForAll;
    /** How many connections that others may share its thread makes, each through the next. That thread's alone. */
    private int forOthers;

    /** Until it closes, the calling thread's waits are another's. */
    interface Scope extends AutoCloseable {
        @Override
        void close();
    }

    /** The calling thread serves this one's stream until the returned scope closes. */
    Scope enter() {
        ClientWaits before = CURRENT.get();
        CURRENT.set(this);
        return () -> CURRENT.set(before);
    }

    /** What the calling thread waits for until the returned scope closes is for others too: no client's leaving ends it. */
    static Scope forOthers() {
        ClientWaits current = CURRENT.get();
        if (current == null) return () -> {};
        current.forOthers++;
        return () -> current.forOthers--;
    }

    /** {@return the calling thread's; null for none} */
    static ClientWaits ofThread() {
        return CURRENT.get();
    }

    /** Whether the client that the calling thread waits for has left, or its request is over for another reason. */
    static boolean over() {
        ClientWaits current = CURRENT.get();
        return current != null && current.over;
    }

    /** {@link #over}, for the first stream of a connection just made: not if another that others may share goes through it. */
    static boolean overForStream() {
        return over() && (CURRENT.get().overForAll || CURRENT.get().forOthers <= 1);
    }

    /** Whether nobody is to have a connection that the calling thread makes, though others may share it. */
    static boolean overForAll() {
        ClientWaits current = CURRENT.get();
        return current != null && current.overForAll;
    }

    /** Whether the client has left, and what comes next is for nobody else. */
    static boolean ended() {
        ClientWaits current = CURRENT.get();
        return current != null && current.ends(current.forOthers > 0);
    }

    private boolean ends(boolean forOthers) {
        return overForAll || over && !forOthers;
    }

    /**
     * Also right before something is taken (a place, a stream, the making of a connection), with the lock it is taken
     * under: what is taken in vain would count against a limit, or others would wait for it.
     *
     * @throws ClientConnection.ClientFailure if {@link #ended}
     */
    static void check() throws ClientConnection.ClientFailure {
        if (ended()) throw left();
    }

    static ClientConnection.ClientFailure left() {
        ClientWaits current = CURRENT.get();
        return current != null && current.refused ? notAllowed() : new ClientConnection.ClientFailure(new IOException("the client left"));
    }

    /** What a request fails with that the settings of now do not allow. */
    static ClientConnection.ClientFailure notAllowed() {
        return new ClientConnection.ClientFailure(
                new java.net.SocketException("the settings changed, and do not allow the request any more"));
    }

    /**
     * {@link #end} comes: what is looked at from now on is over, and nothing is taken any more. This waits for nothing, and
     * may be called with any lock held.
     */
    void leaving() {
        over = true;
    }

    /** The client has left, or the stream ends for another reason. Called with no lock of the client's connection held. */
    void end() {
        lock.lock();
        try {
            over = true;
            endWaits();
        } finally {
            lock.unlock();
        }
    }

    /** The request is not allowed any more: what ends from now on ends for that. */
    void refuse() {
        refused = true;
    }

    /** As {@link #end}, and the making of a connection that others may share ends too. */
    void endAll() {
        lock.lock();
        try {
            if (overForAll) return;
            over = overForAll = true;
            endWaits();
        } finally {
            lock.unlock();
        }
    }

    /** Holds lock. */
    private void endWaits() {
        for (Wait w : waits) {
            if (w.ended || !ends(w.forOthers)) continue;
            w.ended = true;
            w.end.run();
        }
    }

    /** A wait under way, until it closes. */
    static final class Wait implements AutoCloseable {
        /** Null if nothing ends it. */
        private final ClientWaits of;
        private final Runnable end;
        private final boolean forOthers;
        /** Guarded by the lock of {@link #of}, and read by the thread that waits once it has closed this. */
        private volatile boolean ended;

        private Wait(ClientWaits of, Runnable end) {
            this.of = of;
            this.end = end;
            this.forOthers = of != null && of.forOthers > 0;
        }

        /** @throws ClientConnection.ClientFailure if the client left: what it waited for is ended */
        void check() throws ClientConnection.ClientFailure {
            if (over()) throw left();
        }

        private boolean over() {
            return ended || of != null && of.ends(forOthers);
        }

        /** Ends the wait, which had what it waited for: {@link #close}, then {@link #check}. */
        void done() throws ClientConnection.ClientFailure {
            close();
            check();
        }

        /** It is not ended any more once this returns. */
        @Override
        public void close() {
            if (of == null) return;
            of.lock.lock();
            try {
                of.waits.remove(this);
            } finally {
                of.lock.unlock();
            }
        }
    }

    /**
     * The calling thread begins to wait for something that {@code end}, which waits for nothing, ends.
     *
     * @throws ClientConnection.ClientFailure if the client has left
     */
    static Wait begin(Runnable end) throws ClientConnection.ClientFailure {
        ClientWaits current = CURRENT.get();
        Wait wait = new Wait(current, end);
        if (current == null) return wait;
        current.lock.lock();
        try {
            if (current.ends(wait.forOthers)) throw left();
            current.waits.add(wait);
        } finally {
            current.lock.unlock();
        }
        return wait;
    }

    /** {@link Condition#awaitNanos}, ended by the client's leaving: also if it was signalled first. */
    static long await(Condition condition, long nanos) throws InterruptedException, ClientConnection.ClientFailure {
        Wait wait = begin(Thread.currentThread()::interrupt);
        long left;
        try {
            left = condition.awaitNanos(nanos);
        } catch (InterruptedException e) {
            wait.check();
            throw e;
        } finally {
            closeInterrupted(wait);
        }
        wait.check();
        return left;
    }

    /** {@link Future#get(long, TimeUnit)}, ended by the client's leaving. */
    static <T> T get(Future<T> future, long nanos)
            throws InterruptedException, ExecutionException, TimeoutException, ClientConnection.ClientFailure {
        Wait wait = begin(Thread.currentThread()::interrupt);
        try {
            return future.get(nanos, TimeUnit.NANOSECONDS);
        } catch (InterruptedException e) {
            wait.check();
            throw e;
        } finally {
            closeInterrupted(wait);
        }
    }

    /** Run once it has been looked at whether the client of an {@link #interruptibly} step has left, with {@link Tls#TEST_HOOKS}. */
    static volatile Runnable looked;

    /** What may wait, and does nothing else that an interrupt would harm. */
    interface Step<T> {
        T run() throws IOException;
    }

    /**
     * {@code step}, ended by the client's leaving: it heeds an interrupt. What it gives (not null) to a client that left
     * {@code back} takes; that it gives nothing then says nothing of the server.
     */
    static <T> T interruptibly(Step<T> step, Consumer<T> back) throws IOException {
        Wait wait = begin(Thread.currentThread()::interrupt);
        T given;
        try {
            given = step.run();
        } catch (IOException e) {
            wait.check();
            throw e;
        } finally {
            closeInterrupted(wait);
        }
        // (Looked at once: what is not taken back here is the caller's, whenever its client leaves.)
        boolean over = wait.over();
        Runnable hook = looked;
        if (Tls.TEST_HOOKS && hook != null) hook.run();
        if (!over) return given;
        if (given != null) back.accept(given);
        throw left();
    }

    /** Ends {@code wait}, and the interrupt that ended it with it: whatever the thread does next is not interrupted. */
    private static void closeInterrupted(Wait wait) {
        wait.close();
        if (wait.ended) Thread.interrupted();
    }
}

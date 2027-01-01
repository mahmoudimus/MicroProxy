package org.microproxy.impl;

import java.io.EOFException;
import java.io.IOException;
import java.lang.System.Logger;
import java.lang.System.Logger.Level;
import java.net.Socket;
import java.net.SocketException;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.locks.Condition;
import java.util.concurrent.locks.LockSupport;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.BiConsumer;
import java.util.function.BooleanSupplier;
import java.util.function.Consumer;
import javax.net.ssl.SSLSocket;

/**
 * Notices that an HTTP/1.x client left while its request waits (for the server's response, or to be
 * tried again). Nobody reads the client's socket then, so nobody would see its end.
 *
 * <p>A wait ({@link #begin} to {@link #end}) that lasts {@link #AFTER_NANOS} gets a virtual thread
 * that reads the socket, through the connection's {@link ByteReader}: what the client sends meanwhile
 * (a pipelined request) stays buffered there, in order. The client's end, or a reset, ends the wait.
 * Shorter waits cost an entry in a set, which one daemon thread looks through every second.
 *
 * <p><b>Who has the reader.</b> A blocked read cannot be ended without closing the socket, and the
 * response must not wait for it. So {@link #end} leaves the thread reading, and the response is
 * written meanwhile. The thread gives the reader back at the client's next bytes or, at the latest,
 * at the end of its read's timeout ({@link #TICK_MILLIS}, or {@link #KEPT_TICK_MILLIS} with bytes of
 * the client's to be served). Whoever reads the client next first waits for that with {@link
 * #takeBack}: a thread reads for the wait it was started for only, as the next one's request may
 * still be read by another.
 */
final class ClientWatch {

    private static final Logger LOG = System.getLogger(ClientWatch.class.getName());

    /** How long a wait lasts before the client is watched (up to a sweep more). */
    static final long AFTER_NANOS = TimeUnit.SECONDS.toNanos(1);
    /** That, for tests, with {@link Tls#TEST_HOOKS}. */
    static volatile long watchedAfter = AFTER_NANOS;
    /** The read timeout of the watching thread. */
    static final int TICK_MILLIS = 1000;
    /** That timeout once the client has sent something, which may be its next request, whole. */
    static final int KEPT_TICK_MILLIS = 100;

    /**
     * Those whose waits may have to be watched. One stays here when its wait is over, until {@link #SWEEPER}
     * finds it without one: a long response is a wait for each of its parts, which come one after another.
     */
    private static final Set<ClientWatch> WAITS = ConcurrentHashMap.newKeySet();
    /** Whether {@link #SWEEPER} sleeps until a wait begins. */
    private static volatile boolean resting;
    private static final Thread SWEEPER = Thread.ofPlatform().daemon().name("MicroProxy-client-watch")
            .start(ClientWatch::sweep);

    /** Starts a virtual thread; a test may have it fail, as it does out of memory. */
    static volatile BiConsumer<String, Runnable> threads = (name, task) -> Thread.ofVirtual().name(name).start(task);
    /** A test hook: told of each wait that begins. */
    static volatile Consumer<ClientWatch> begun = w -> { };

    final Socket socket;
    private final ByteReader in;
    /** What {@link #in}'s TLS reads its records from; null for a plain client. */
    private final DeadlineInput records;
    /** Whether the end of the client's output is not its leaving (it still reads). */
    private final boolean halfCloses;
    /** False if reading the client's end would keep the response from being written. */
    private final boolean watchable;
    /** Who ended the connection: this may be the first to find that the client did. */
    private final EndedBy endedBy;
    /** The proxy closes the connection: reads fail by that. (A reset has TLS sockets closed as well.) */
    private volatile boolean closing;

    private final ReentrantLock lock = new ReentrantLock();
    private final Condition returned = lock.newCondition();

    // Guarded by lock.
    /** The number of the wait in progress, or of the last one. */
    private long wait;
    /** The wait the watching thread reads for. */
    private long watched;
    /** Whether {@link #WAITS} has it. */
    private boolean listed;
    /** What ends the wait in progress; null without one. */
    private Runnable gone;
    /** Whether the wait's exchange reads no more of the client's request. */
    private BooleanSupplier requestRead;
    private long since;
    /** When the wait ends by itself, if {@link #ends}. */
    private long until;
    boolean ends;
    /** How the client left; null while it has not. */
    private IOException left;
    /** That was the proxy's doing: it ended the stream the client's connection runs in ({@link Tls#endedByProxy}). */
    private volatile boolean byProxy;
    /** The wait in progress was ended for it. */
    private boolean ended;
    /** The socket's own read timeout, while {@link #reading}. */
    private int readTimeout;
    /** Whether the watching thread has the reader. */
    private volatile boolean reading;
    /** Whether bytes of the client's were buffered when that thread last looked. */
    private volatile boolean kept;

    ClientWatch(Socket socket, ByteReader in, boolean halfCloses, EndedBy endedBy) {
        this.endedBy = endedBy;
        this.socket = socket;
        this.in = in;
        this.records = Tls.records(socket);
        this.halfCloses = halfCloses;
        // (The JDK ends its own output too as it reads a close_notify, before TLS 1.3.)
        watchable = !(halfCloses && socket instanceof SSLSocket tls && !"TLSv1.3".equals(tls.getSession().getProtocol()));
    }

    /**
     * The proxy is about to close the connection: what reads fail with from here on is not the
     * client's doing. A wait {@link #beginUntil} began ends here; what one for the server waits
     * for is closed with the connection.
     */
    void closing() {
        closing = true;
        Runnable here = null;
        lock.lock();
        try {
            if (ends) here = endWait();
        } finally {
            lock.unlock();
        }
        if (here != null) here.run();
    }

    /**
     * The proxy ended the stream the client's connection runs in ({@link
     * StreamSocket.Stream#onEndedByProxy}). A watch reads that too, but not every wait has one: not a
     * client that is not {@link #watchable}, nor one with enough kept. Only hands over.
     */
    void endedUnderneath() {
        lock.lock();
        try {
            // (What the client did first counts, and the close of its connection is no end underneath.)
            if (closing || left != null || endedBy.by(EndedBy.Side.PROXY) != EndedBy.Side.PROXY) return;
            left = new EOFException("the stream of the client's connection was ended");
            byProxy = true;
            // (A request still being read fails by itself, or the wait ends once it is looked at.)
            if (gone == null || !requestRead.getAsBoolean() || endWait() == null) return;
            // (No thread can be started, and it may not run here: the sweeper runs it.)
            ended = false;
            list();
        } finally {
            lock.unlock();
        }
    }

    /** Has {@link #SWEEPER} look at the wait. Holds the lock. */
    private void list() {
        if (listed) return;
        listed = true;
        WAITS.add(this);
        if (resting) LockSupport.unpark(SWEEPER);
    }

    /** {@link #SWEEPER} looks at it no more. Holds the lock. */
    private void unlist() {
        listed = false;
        WAITS.remove(this);
    }

    /**
     * A wait begins, for the server.
     *
     * @param requestRead whether the client's request has been read, or is read no more: until
     *     then another thread reads the client, and sees its end
     * @param gone ends the wait if the client leaves, or if the proxy ended the connection
     *     underneath ({@link #endedByProxy}), at most once; runs on a thread of its own, or if none can
     *     be started on the watch's, the sweeper's, or the caller's if that was so before
     */
    void begin(BooleanSupplier requestRead, Runnable gone) {
        Runnable here = null;
        lock.lock();
        try {
            wait++;
            this.requestRead = requestRead;
            this.gone = gone;
            ends = false;
            ended = false;
            since = System.nanoTime();
            list();
            if (byProxy && requestRead.getAsBoolean()) here = endWait();
        } finally {
            lock.unlock();
        }
        if (here != null) here.run();
        if (Tls.TEST_HOOKS) begun.accept(this);
    }

    /**
     * As {@link #begin}, for a wait until {@code deadline} ({@link System#nanoTime()}) that is
     * watched at once, and that the proxy's own close ends too ({@link #closing}).
     */
    void beginUntil(long deadline, Runnable gone) {
        Runnable here;
        lock.lock();
        try {
            wait++;
            this.gone = gone;
            requestRead = () -> true;
            until = deadline;
            ends = true;
            ended = false;
            since = System.nanoTime();
            here = closing ? endWait() : watch();
        } finally {
            lock.unlock();
        }
        if (here != null) here.run();
        if (Tls.TEST_HOOKS) begun.accept(this);
    }

    /** Whether the proxy ended the connection underneath, seen as the client's leaving would be. */
    boolean endedByProxy() {
        return byProxy;
    }

    /** The wait is over. Returns how the client left if that ended it, else null. */
    IOException end() {
        lock.lock();
        try {
            gone = null;
            requestRead = null;
            return ended && !byProxy ? left : null;
        } finally {
            lock.unlock();
        }
    }

    /**
     * Whether the client has ended its connection by now, for the thread that has the reader and no wait in progress: nobody
     * has read the socket for a while, so nobody has seen its end. Reads for a millisecond at most; what the client has sent
     * stays buffered, in order.
     *
     * @return how it left; null if it has not, or if that cannot be told
     */
    IOException leftByNow() {
        lock.lock();
        try {
            if (left != null) return byProxy ? null : left;
            if (!watchable || reading || closing) return null;
            try {
                readTimeout = socket.getSoTimeout();
            } catch (SocketException e) {
                return null; // closed by the proxy
            }
            reading = true;
        } finally {
            lock.unlock();
        }
        IOException end = null;
        boolean proxys = false;
        try {
            if (in.buffered() < Http1ClientChannel.MAX_KEPT_WHILE_WAITING) {
                socket.setSoTimeout(1);
                if (records != null) records.until(System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(1));
                int n = in.watch(Http1ClientChannel.MAX_KEPT_WHILE_WAITING);
                if (n < 0 && !closing && (!halfCloses || Tls.endedByProxy(socket))) {
                    proxys = ended() == EndedBy.Side.PROXY;
                    end = new EOFException("client disconnected before it had its response");
                }
            }
        } catch (IOException e) {
            if (!closing) {
                proxys = ended() == EndedBy.Side.PROXY;
                end = e;
            }
        } finally {
            Runnable here = giveBack(end, proxys);
            if (here != null) here.run();
        }
        return proxys ? null : end;
    }

    /** Whether the watching thread has the reader: nobody else may touch it. */
    boolean reading() {
        return reading;
    }

    /** Whether the client has sent bytes that the watching thread keeps. */
    boolean kept() {
        return kept;
    }

    /** Waits until the reader is the caller's again. */
    void takeBack() {
        if (!reading) return;
        lock.lock();
        try {
            while (reading) returned.awaitUninterruptibly();
        } finally {
            lock.unlock();
        }
    }

    /** As {@link #takeBack()}, for {@code millis} at most (0 for no limit). Returns whether it is. */
    boolean takeBack(long millis) {
        if (millis <= 0) {
            takeBack();
            return true;
        }
        long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(millis);
        lock.lock();
        try {
            while (reading) {
                long left = deadline - System.nanoTime();
                if (left <= 0) return false;
                returned.awaitNanos(left);
            }
            return true;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return false;
        } finally {
            lock.unlock();
        }
    }

    /** The socket's read timeout: its own, not the watching thread's. */
    int readTimeout() throws SocketException {
        lock.lock();
        try {
            return reading ? readTimeout : socket.getSoTimeout();
        } finally {
            lock.unlock();
        }
    }

    /** Sets the socket's read timeout, once the watching thread is done with it. */
    void readTimeout(int millis) throws SocketException {
        lock.lock();
        try {
            if (reading) readTimeout = millis;
            else socket.setSoTimeout(millis);
        } finally {
            lock.unlock();
        }
    }

    /** Every second while there are waits, has those watched that have lasted long enough. */
    private static void sweep() {
        while (true) {
            if (WAITS.isEmpty()) {
                resting = true;
                while (WAITS.isEmpty()) LockSupport.park(WAITS);
                resting = false;
            }
            LockSupport.parkNanos(WAITS, AFTER_NANOS);
            long now = System.nanoTime();
            for (ClientWatch w : WAITS) {
                try {
                    w.look(now);
                } catch (Throwable t) {
                    // This wait's, which is looked at no more: the others are.
                    logNotWatched(t);
                }
            }
        }
    }

    static void logNotWatched(Throwable t) {
        try {
            LOG.log(Level.WARNING, "a waiting HTTP/1 client is not watched", t);
        } catch (Throwable again) {
            // out of memory, say: the sweeper goes on
        }
    }

    /** Has the wait watched if it has lasted long enough at {@code now}. */
    void look(long now) {
        Runnable here;
        lock.lock();
        try {
            if (gone == null) {
                unlist();
                return;
            }
            if (now - since < (Tls.TEST_HOOKS ? watchedAfter : AFTER_NANOS) || !requestRead.getAsBoolean()) return;
            unlist();
            here = watch();
        } catch (Throwable t) {
            // (With the lock held: the wait removed is this one, not one that begins now.)
            unlist();
            throw t;
        } finally {
            lock.unlock();
        }
        if (here != null) here.run();
    }

    /**
     * Has the client watched, unless it is, or has left already. Holds the lock. Returns what the
     * caller is to run without it, or null ({@link #endWait}).
     */
    private Runnable watch() {
        watched = wait;
        if (left != null) {
            return endWait();
        } else if (watchable && !reading) {
            try {
                readTimeout = socket.getSoTimeout();
            } catch (SocketException e) {
                return null; // closed by the proxy, which ends the wait too
            }
            kept = in.buffered() > 0;
            reading = true;
            try {
                threads.accept("MicroProxy-client-watch", this::read);
            } catch (Throwable t) {
                reading = false;
                throw t;
            }
        }
        return null;
    }

    /**
     * Ends the wait in progress: the client left. Holds the lock. What ends it may wait to write to
     * the server, so it runs on a thread of its own; returned if none can be started, for the caller
     * to run once it has released the lock.
     */
    private Runnable endWait() {
        if (gone == null || ended) return null;
        ended = true;
        try {
            threads.accept("MicroProxy-client-gone", gone);
            return null;
        } catch (Throwable t) {
            return gone;
        }
    }

    private void read() {
        IOException end = null;
        boolean proxys = false; // (decided at once: the proxy may end it too, a moment later)
        boolean has = true;
        try {
            while (true) {
                int timeout = tick();
                if (timeout == 0) {
                    has = false;
                    return;
                }
                socket.setSoTimeout(timeout);
                // (A record in pieces keeps the reader no longer than a client that sends nothing.)
                if (records != null) records.until(System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(timeout));
                int n = in.watch(Http1ClientChannel.MAX_KEPT_WHILE_WAITING);
                if (n < 0) {
                    // (Closing TLS may end the read like the client's end.)
                    if (!closing && (!halfCloses || Tls.endedByProxy(socket))) {
                        proxys = ended() == EndedBy.Side.PROXY;
                        end = new EOFException("client disconnected while its request waited");
                    }
                    return;
                }
                if (n > 0) kept = true;
            }
        } catch (IOException e) {
            if (!closing) {
                proxys = ended() == EndedBy.Side.PROXY;
                end = e;
            }
        } finally {
            Runnable here = has ? giveBack(end, proxys) : null;
            if (here != null) here.run();
        }
    }

    /** A read found the connection ended: by the client, unless the proxy ended it before, or the stream it runs in. */
    private EndedBy.Side ended() {
        return endedBy.by(EndedBy.Side.PEER);
    }

    /** How long the next read may last; 0 for none, the reader given back: the wait is over, or enough is kept. */
    private int tick() {
        lock.lock();
        try {
            long remaining = ends ? until - System.nanoTime() : Long.MAX_VALUE;
            // (Decided and given back at once: a wait that begins now finds a watch that goes on, or none.)
            if (gone == null || watched != wait || remaining <= 0
                    || in.buffered() >= Http1ClientChannel.MAX_KEPT_WHILE_WAITING) {
                giveBack(null, false);
                return 0;
            }
            int most = kept ? KEPT_TICK_MILLIS : TICK_MILLIS;
            return ends ? (int) Math.min(most, TimeUnit.NANOSECONDS.toMillis(remaining + 999_999)) : most;
        } finally {
            lock.unlock();
        }
    }

    /**
     * The watching thread is done with the reader. The client left with {@code end}, unless null, or its stream was ended by the proxy ({@code proxys}).
     * Returns what is to be run without the lock, or null ({@link #endWait}).
     */
    private Runnable giveBack(IOException end, boolean proxys) {
        Runnable here = null;
        lock.lock();
        if (records != null) records.unbounded();
        try {
            if (!socket.isClosed()) socket.setSoTimeout(readTimeout);
        } catch (SocketException e) {
            // closed meanwhile: there is nothing more to read
        } finally {
            try {
                reading = false;
                returned.signalAll();
                if (end != null) {
                    left = end;
                    byProxy = proxys;
                    // (Another wait, whose request may still be read, ends once it is looked at.)
                    if (watched == wait) here = endWait();
                }
            } finally {
                lock.unlock();
            }
        }
        return here;
    }
}

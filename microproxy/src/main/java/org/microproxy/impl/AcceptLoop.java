package org.microproxy.impl;

import java.io.IOException;
import java.lang.System.Logger.Level;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.nio.channels.SocketChannel;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.locks.LockSupport;
import java.util.function.BooleanSupplier;
import java.util.function.Consumer;

/**
 * Accepts a listener's connections until the listener is closed. An accept that fails ends nothing:
 * with no file descriptor left, say, every accept fails until connections close, and then works
 * again. An error while a connection is handed to its thread costs that connection alone.
 *
 * <p>While accepting fails, or {@link #REPEATED} handovers in a row have, the loop pauses between
 * two tries, and {@link #failing} is true: the proxy is not ready. It is well again once nothing
 * has failed for {@link #HOLD_NANOS}: whoever holds all descriptors could otherwise choose what a
 * probe sees, by letting one go for a moment. As a proxy that is not ready may get no connection,
 * the loop tries itself meanwhile whether a descriptor can be taken, every {@link #PAUSE_MILLIS} in
 * which none came.
 *
 * <p>The thread that runs it for a {@link ServerSocket} is a platform thread: the JDK closes the
 * socket when a virtual thread that waits in its accept is interrupted. And when the socket is
 * closed while a virtual thread is on its way back into its accept, the JDK now and then leaves the
 * port listening until the process ends (seen on Linux with JDK 21 and 25).
 *
 * <p>It logs one line in {@link #LOG_EVERY_NANOS}, so that a flood of connections takes neither a
 * CPU nor the disk. If the loop ends while its listener should be open, it says so, and is failing
 * for good.
 *
 * @param <C> a connection
 */
final class AcceptLoop<C> {

    private static final System.Logger LOG = System.getLogger(AcceptLoop.class.getName());

    /** Between two tries while accepting fails, and how long an accept waits for a connection then. */
    static final int PAUSE_MILLIS = 100;
    /** Between two lines on failures, at least. */
    static final long LOG_EVERY_NANOS = TimeUnit.SECONDS.toNanos(10);
    /**
     * How long after the last failure the listener still counts as failing: as long as the shortest
     * common time between two probes of a load balancer, and long enough that a port that fails every
     * few tries never looks well. For tests to change.
     */
    static final long HOLD_NANOS = TimeUnit.SECONDS.toNanos(5);
    static volatile long holdNanos = HOLD_NANOS;
    /** So many handovers that fail in a row are no matter of one connection. */
    static final int REPEATED = 3;
    /** How long {@link #awaitEnd} waits, at most. */
    private static final long END_MILLIS = 5_000;
    /** Takes a descriptor and gives it back; throws if there is none. For tests to change. */
    static final Probe DESCRIPTOR = () -> SocketChannel.open().close();
    static volatile Probe probe = DESCRIPTOR;

    /** Whether there is what an accept needs. */
    interface Probe {
        void run() throws IOException;
    }

    /** Where the connections come from and go. */
    interface Source<C> {

        /** Waits for a connection, for {@code millis} at most, or for ever if 0; null if none came. */
        C accept(int millis) throws IOException;

        /** Hands {@code connection} over, which must not wait for it. */
        void serve(C connection) throws InterruptedException;

        /** Closes a connection that could not be handed over. */
        void drop(C connection);

        /** Whether it is closed, and no accept can work again. */
        boolean isClosed();
    }

    private final String listener;
    private final BooleanSupplier open;
    private final Runnable count;
    private volatile boolean failing;
    private volatile boolean ended;
    /** Runs the loop, and nothing after it; null before. */
    private volatile Thread thread;
    // (Of the accepting thread alone.)
    private long lastFailure;
    private int handoversFailed;
    private long failures;
    private long loggedAt;
    private boolean logged;
    private boolean told;

    /**
     * @param listener what the listener is called in the log
     * @param open whether it is still to accept; false before its socket is closed
     * @param count counts a failure
     */
    AcceptLoop(String listener, BooleanSupplier open, Runnable count) {
        this.listener = listener;
        this.open = open;
        this.count = count;
    }

    /** {@return whether accepting fails, or did just now, or the loop ended early} */
    boolean failing() {
        return ended || failing;
    }

    /** Runs {@link #run(Source)} on {@code socket}'s connections. */
    static void run(AcceptLoop<Socket> loop, ServerSocket socket, Consumer<Socket> serve) {
        loop.run(new Source<>() {
            @Override
            public Socket accept(int millis) throws IOException {
                if (socket.getSoTimeout() != millis) socket.setSoTimeout(millis);
                try {
                    return socket.accept();
                } catch (SocketTimeoutException e) {
                    return null;
                }
            }

            @Override
            public void serve(Socket s) {
                serve.accept(s);
            }

            @Override
            public void drop(Socket s) {
                Tls.closeQuietly(s);
            }

            @Override
            public boolean isClosed() {
                return socket.isClosed();
            }
        });
    }

    /** Hands over each connection of {@code source} until the listener is closed. */
    void run(Source<C> source) {
        thread = Thread.currentThread();
        try {
            while (open.getAsBoolean() && !source.isClosed()) {
                try {
                    next(source);
                } catch (Throwable e) {
                    // (Of the handling of a failure: no memory for it, say.)
                    lastFailure = System.nanoTime();
                    failing = true;
                    pause();
                }
            }
        } finally {
            if (open.getAsBoolean()) ended();
        }
    }

    private void next(Source<C> source) {
        C connection;
        try {
            // An interrupt is not what ends the loop, and would end every wait of it at once.
            Thread.interrupted();
            connection = source.accept(failing ? PAUSE_MILLIS : 0);
            if (connection == null) probe.run();
        } catch (Throwable e) {
            if (!open.getAsBoolean() || source.isClosed()) return;
            failed(e, true);
            return;
        }
        if (connection == null) {
            works();
            return;
        }
        try {
            source.serve(connection);
            works();
        } catch (Throwable e) {
            drop(source, connection);
            if (open.getAsBoolean()) failed(e, ++handoversFailed >= REPEATED);
        }
    }

    private void drop(Source<C> source, C connection) {
        try {
            source.drop(connection);
        } catch (Throwable e) {
            // the failure that led here is told
        }
    }

    private void works() {
        handoversFailed = 0;
        if (!failing || System.nanoTime() - lastFailure < holdNanos) return;
        failing = false;
        if (!told) return;
        told = false;
        LOG.log(Level.INFO, "{0} accepts connections again", listener);
    }

    /** Counts a failure and says so unless it did just now. One of the listener, not of a connection, sets {@link #failing}. */
    private void failed(Throwable e, boolean ofListener) {
        if (ofListener) {
            lastFailure = System.nanoTime();
            failing = true;
        }
        try {
            failures++;
            count.run();
            long now = System.nanoTime();
            if (!logged || now - loggedAt >= LOG_EVERY_NANOS) {
                logged = true;
                loggedAt = now;
                if (ofListener) told = true;
                LOG.log(Level.WARNING, listener + (ofListener ? " cannot accept connections: " : " dropped a connection: ") + e
                        + " (failures: " + failures + "); it goes on");
                failures = 0;
            }
        } catch (Throwable another) {
            // (No memory for the line, say. A later one gives the count.)
        }
        if (ofListener) pause();
    }

    /** Waits for {@link #PAUSE_MILLIS}, whoever wakes or interrupts it, while the listener is open. It allocates nothing. */
    private void pause() {
        long end = System.nanoTime() + PAUSE_MILLIS * 1_000_000L;
        for (long left = PAUSE_MILLIS * 1_000_000L; left > 0 && open.getAsBoolean(); left = end - System.nanoTime()) {
            Thread.interrupted();
            LockSupport.parkNanos(left);
        }
    }

    /** {@return the thread that runs the loop; null before} */
    Thread thread() {
        return thread;
    }

    /**
     * Waits until the loop has left {@code accept}, once its socket is closed: until then the kernel
     * still lets connections in, which are dropped. An interrupt ends the wait, and stays the thread's.
     */
    void awaitEnd() {
        Thread t = thread;
        if (t == null || t == Thread.currentThread()) return;
        try {
            t.join(END_MILLIS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    private void ended() {
        ended = true;
        LOG.log(Level.ERROR, "{0} has stopped accepting connections for good: restart the proxy", listener);
    }
}

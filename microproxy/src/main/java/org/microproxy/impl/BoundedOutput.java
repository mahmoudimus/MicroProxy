package org.microproxy.impl;

import java.io.FilterOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.lang.ref.WeakReference;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.BiConsumer;
import java.util.function.LongSupplier;

/**
 * The output of a connection to a server, or of an HTTP/3 stream to one, whose writes can have a time
 * limit. A write to a socket waits for as long as the server reads nothing; when the thread that writes a
 * request's body is the one that would read the response (as filters see the body), nobody else would
 * notice.
 *
 * <p>Within {@link #limit}, a write that takes longer than that ends: the socket's output is shut down (the
 * stream reset), and the write fails with {@link Stalled}. Its input stays open, so an answer the server
 * gave before it stopped reading can still be read. The connection takes no further request.
 *
 * <p>The limit is for one write of at most {@link #PIECE} bytes, so a server that reads slowly but
 * steadily is not cut. What happens between two writes, or in the streams above this one (throttling),
 * does not count.
 *
 * <p>A write costs four volatile writes and a clock reading. One timer looks after a connection: it is set
 * by the first write that finds none, and looks once in the time of the limit, until it finds no write in
 * progress. Each write has a number, and either its end or the timer's cut takes that number, never both:
 * so a cut hits the write it was meant for, or nothing.
 */
final class BoundedOutput extends FilterOutputStream {

    /**
     * A write failed since its peer took nothing for the time there was: {@link #limit}, or for a stream of
     * an HTTP/2 connection, which waits for flow-control window or the connection's socket, the idle timeout.
     */
    static final class Stalled extends SocketTimeoutException {
        Stalled(String message) {
            super(message);
        }

        Stalled(long millis, IOException cause) {
            this("the server read nothing of the request for " + millis + " ms");
            if (cause != null) initCause(cause);
        }
    }

    /** Ends {@link #limit}. */
    interface Limit extends AutoCloseable {
        @Override
        void close();
    }

    /** What an unlimited relay writes at once, too. */
    static final int PIECE = 65_536;

    private static final long NONE = 0;
    private static final long CUT = -1;

    /** The limit of the calling thread's writes in milliseconds; null for none. */
    private static final ThreadLocal<Integer> LIMIT = new ThreadLocal<>();
    private static final Limit END = LIMIT::remove;
    private static final Limit NO_LIMIT = () -> { };

    /** Ends the output, so that a write in progress fails. */
    private final Runnable end;
    /** The number of the write in progress, {@link #NONE}, or {@link #CUT}. */
    private final AtomicLong writing = new AtomicLong();
    /** Whether the timer is set. */
    private final AtomicBoolean timed = new AtomicBoolean();
    // Of the last write.
    private long number;
    private volatile long startedNanos;
    private volatile long limitNanos;

    private final LongSupplier clock;
    private final BiConsumer<Runnable, Long> timer;

    /** @param socket a server's, or the TLS over it */
    BoundedOutput(Socket socket) throws IOException {
        this(socket.getOutputStream(), () -> Tls.endOutput(socket));
    }

    /** @param end ends {@code out} at once: a write in progress fails */
    BoundedOutput(OutputStream out, Runnable end) {
        // (Not Http2Endpoint's timer: that class needs the HTTP/2 module, which a proxy may be without.)
        this(out, end, System::nanoTime, UpstreamConnectionLimits::schedule);
    }

    /**
     * For tests.
     *
     * @param clock like {@link System#nanoTime}
     * @param timer runs what it is given after so many nanoseconds
     */
    BoundedOutput(OutputStream out, Runnable end, LongSupplier clock, BiConsumer<Runnable, Long> timer) {
        super(out);
        this.end = end;
        this.clock = clock;
        this.timer = timer;
    }

    /**
     * Until it is closed, the calling thread's writes to servers fail if one takes longer than {@code
     * millis}; 0 for no limit. A write to a stream of an HTTP/2 connection has the idle timeout anyway, as it
     * waits for flow-control window.
     */
    static Limit limit(int millis) {
        if (millis <= 0) return NO_LIMIT;
        LIMIT.set(millis);
        return END;
    }

    /** The {@link #limit} of the calling thread's writes, in milliseconds; 0 for none. */
    static int limitMillis() {
        Integer limit = LIMIT.get();
        return limit == null ? 0 : limit;
    }

    @Override
    public void write(int b) throws IOException {
        write(new byte[] {(byte) b}, 0, 1);
    }

    @Override
    public void write(byte[] b, int off, int len) throws IOException {
        Integer limit = LIMIT.get();
        if (limit == null) {
            out.write(b, off, len);
            return;
        }
        for (int n; len > 0; off += n, len -= n) {
            n = Math.min(len, PIECE);
            writeWithin(limit, b, off, n);
        }
    }

    private void writeWithin(int millis, byte[] b, int off, int len) throws IOException {
        if (writing.get() == CUT) throw new Stalled(millis, null);
        long mine = ++number;
        limitNanos = TimeUnit.MILLISECONDS.toNanos(millis);
        startedNanos = clock.getAsLong();
        writing.set(mine);
        if (!timed.get() && timed.compareAndSet(false, true)) time(limitNanos);
        IOException failure = null;
        boolean cut;
        try {
            out.write(b, off, len);
        } catch (IOException e) {
            failure = e;
        } finally {
            cut = !writing.compareAndSet(mine, NONE);
        }
        if (cut) throw new Stalled(millis, failure);
        if (failure != null) throw failure;
    }

    /** Has the timer look in {@code nanos}. It keeps no connection that nobody else does. */
    private void time(long nanos) {
        WeakReference<BoundedOutput> output = new WeakReference<>(this);
        timer.accept(() -> {
            BoundedOutput o = output.get();
            if (o != null) o.look();
        }, nanos);
    }

    /** Run as the timer is up. */
    private void look() {
        long mine = writing.get();
        if (mine == CUT) return;
        if (mine == NONE) {
            timed.set(false);
            // (A write that began before that has seen the timer set.)
            if (writing.get() != NONE && timed.compareAndSet(false, true)) time(limitNanos);
            return;
        }
        // (If this write is over by now, the start is a later one's, or its number is gone.)
        long left = limitNanos - (clock.getAsLong() - startedNanos);
        if (left > 0) {
            time(left);
        } else if (writing.compareAndSet(mine, CUT)) {
            Thread.ofVirtual().name("microproxy-write-limit").start(end);
        } else {
            time(limitNanos);
        }
    }

    /**
     * Whether {@code e} is a server's failure to take the request in time ({@link Stalled}), and not another
     * timeout: a connection that others share and that ended by one is one that failed.
     */
    static boolean stalled(Throwable e) {
        for (Throwable t = e; t != null; t = t.getCause() == t ? null : t.getCause()) {
            if (t instanceof Stalled) return true;
        }
        return false;
    }
}

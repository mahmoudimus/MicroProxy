package org.microproxy.impl;

/**
 * The memory for a request's head on one client connection. The connection's place covers a head of an
 * ordinary size ({@link DownstreamConnectionLimits.Limits#ORDINARY_HEAD}, or what HTTP/2 takes at least); what
 * is beyond, where the limits on heads allow it, is charged to the client as it comes, and refused without
 * room.
 */
final class HeadRoom {

    /** A byte of a head is there up to three times: in a buffer of twice the size, and as the head's strings. */
    static final int COPIES = 3;
    private static final long PIECE = 32 * 1024;

    private final DefaultHttpProxyServer server;
    private final java.util.function.Supplier<DownstreamConnectionLimits.Permit> permit;
    private final long covered;
    /** (The thread that reads a body, and its trailers, may not be the one whose exchange ends.) */
    private final java.util.concurrent.locks.ReentrantLock lock = new java.util.concurrent.locks.ReentrantLock();
    private DownstreamConnectionLimits.Permit from;
    private long taken;

    /**
     * @param permit gives the connection's permit, or null for one that no limit counts
     * @param covered the size of a head that the connection's place covers
     */
    HeadRoom(DefaultHttpProxyServer server, java.util.function.Supplier<DownstreamConnectionLimits.Permit> permit, long covered) {
        this.server = server;
        this.permit = permit;
        this.covered = covered;
    }

    /** The head has {@code size} bytes now; false without room for them, which is counted. */
    boolean grow(long size) {
        lock.lock();
        try {
            if (grows(size)) return true;
        } finally {
            lock.unlock();
        }
        server.requestOverflowed(from);
        return false;
    }

    private boolean grows(long size) {
        long missing = (size - covered) * COPIES - taken;
        if (missing <= 0) return true;
        if (from == null && (from = permit.get()) == null) return true;
        // (In steps that grow with it, so that a long head does not ask for each line.)
        long more = Math.max(missing, Math.max(PIECE, taken / 4));
        if (from.take(more) || more > missing && from.take(more = missing)) {
            taken += more;
            return true;
        }
        return false;
    }

    /** The head is not held any more. */
    void done() {
        lock.lock();
        try {
            if (taken == 0) return;
            from.give(taken);
            taken = 0;
        } finally {
            lock.unlock();
        }
    }
}

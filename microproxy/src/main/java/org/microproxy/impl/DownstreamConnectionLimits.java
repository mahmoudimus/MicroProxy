package org.microproxy.impl;

import java.net.InetAddress;
import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.locks.ReentrantLock;

/**
 * The limits on client connections a proxy server holds open at once: Envoy's {@code
 * global_downstream_max_connections}, across the TCP listener and the HTTP/3 listener, and a limit
 * per client address. A connection is admitted when it is accepted, before anything is read from
 * it, by {@link #admit}; the {@link Permit} it gets is given back once, when the connection has
 * closed. A refused connection is closed at once by the caller.
 *
 * <p>Only the connections the listeners accept count: the TCP listener's (HTTP, SOCKS, transparent
 * TLS, with or without a PROXY header) and the HTTP/3 listener's QUIC connections. Connections the
 * proxy makes up inside them (an intercepted HTTP/2 {@code CONNECT} stream, QUIC inside a
 * CONNECT-UDP flow) and the transparent QUIC listener's flows do not.
 *
 * <p>A server and its clones share one instance, so its counts cover all their listeners.
 *
 * <p>The client address is the TCP or UDP peer's, as accepted: behind a load balancer that sends a
 * PROXY header, every client is the load balancer, since the header has not been read yet.
 *
 * <p>Admissions and releases take a lock, so the counts are exact at every moment: a connection is
 * never refused for a slot another connection is still giving back. {@link #current()} reads
 * without it.
 */
final class DownstreamConnectionLimits {

    /** Why a connection was refused. */
    enum Refusal {
        /** The proxy holds {@link #limit()} connections already ({@code downstream_cx_overflow}). */
        GLOBAL,
        /** The client holds {@link #perClientLimit()} connections already ({@code downstream_cx_overflow_per_client}). */
        PER_CLIENT
    }

    private final int globalLimit;
    private final int perClientLimit;
    private final AtomicInteger current = new AtomicInteger();
    /** Each client address's connections, for the per-client limit; an address leaves at zero. Guarded by {@link #lock}. */
    private final Map<InetAddress, int[]> perClient = new HashMap<>();
    private final ReentrantLock lock = new ReentrantLock();

    /**
     * @param globalLimit the most connections at once, or 0 for no limit
     * @param perClientLimit the most connections at once from one client address, or 0 for no limit
     */
    DownstreamConnectionLimits(int globalLimit, int perClientLimit) {
        if (globalLimit < 0) throw new IllegalArgumentException("must not be negative: " + globalLimit);
        if (perClientLimit < 0) throw new IllegalArgumentException("must not be negative: " + perClientLimit);
        this.globalLimit = globalLimit;
        this.perClientLimit = perClientLimit;
    }

    /** The most client connections at once from one address, or 0 for no limit. */
    int perClientLimit() {
        return perClientLimit;
    }

    /** {@return the most client connections at once, or 0 for no limit} Resource monitors weigh {@link #current()} against it. */
    int limit() {
        return globalLimit;
    }

    /** {@return the admitted connections not yet released} Counted with or without a limit. */
    int current() {
        return current.get();
    }

    /** {@return the connections from {@code client} not yet released} Tracked only with a per-client limit. */
    int current(InetAddress client) {
        lock.lock();
        try {
            int[] n = perClient.get(client);
            return n == null ? 0 : n[0];
        } finally {
            lock.unlock();
        }
    }

    /** {@return how many client addresses hold connections} Tracked only with a per-client limit. */
    int trackedClients() {
        lock.lock();
        try {
            return perClient.size();
        } finally {
            lock.unlock();
        }
    }

    /**
     * Admits a connection from {@code client} if neither limit is reached: the permit's {@link
     * Permit#refusal()} is null then, and the connection counts until {@link Permit#release()}.
     * Otherwise the permit says which limit refused it, and releasing it does nothing.
     *
     * @param client the connection's peer address; null counts against the global limit only
     */
    Permit admit(InetAddress client) {
        boolean perClientTracked = perClientLimit > 0 && client != null;
        lock.lock();
        try {
            if (globalLimit > 0 && current.get() >= globalLimit) return new Permit(this, null, Refusal.GLOBAL);
            if (perClientTracked) {
                int[] n = perClient.get(client);
                if (n != null && n[0] >= perClientLimit) return new Permit(this, null, Refusal.PER_CLIENT);
                if (n == null) perClient.put(client, n = new int[1]);
                // (Made before it is counted: were there no memory for it, nobody would give it back.)
                Permit permit = new Permit(this, client, null);
                n[0]++;
                current.incrementAndGet();
                return permit;
            }
            Permit permit = new Permit(this, null, null);
            current.incrementAndGet();
            return permit;
        } finally {
            lock.unlock();
        }
    }

    private void release(InetAddress client) {
        lock.lock();
        try {
            current.decrementAndGet();
            if (client != null) {
                int[] n = perClient.get(client);
                if (n != null && --n[0] <= 0) perClient.remove(client);
            }
        } finally {
            lock.unlock();
        }
    }

    /**
     * What {@link #admit} decided for one connection. An admitted connection's permit gives its
     * slot back on the first {@link #release()} only, however many of the connection's closing
     * paths call it.
     */
    static final class Permit {
        private final DownstreamConnectionLimits limits;
        /** The address counted against the per-client limit; null when none was. */
        private final InetAddress client;
        private final Refusal refusal;
        private final AtomicBoolean released;

        private Permit(DownstreamConnectionLimits limits, InetAddress client, Refusal refusal) {
            this.limits = limits;
            this.client = client;
            this.refusal = refusal;
            // A refused permit holds no slot: it is released already.
            this.released = new AtomicBoolean(refusal != null);
        }

        /** {@return whether the connection was admitted} */
        boolean admitted() {
            return refusal == null;
        }

        /** {@return the limit that refused the connection, or null if it was admitted} */
        Refusal refusal() {
            return refusal;
        }

        /** Gives the connection's slot back, the first time only; does nothing for a refused connection. */
        void release() {
            if (released.compareAndSet(false, true)) limits.release(client);
        }
    }
}

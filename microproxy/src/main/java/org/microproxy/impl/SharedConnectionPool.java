package org.microproxy.impl;

import java.io.IOException;
import java.io.InterruptedIOException;
import java.lang.System.Logger.Level;
import java.time.Duration;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.locks.Condition;
import java.util.concurrent.locks.ReentrantLock;
import org.microproxy.PoolMetrics;

/**
 * Server connections shared by all client connections. A connection is leased exclusively (one
 * exchange, or one intercepted TLS session) and returned when its response completes with
 * keep-alive. Idle connections are kept per pool key (mode, target and route); limits apply to
 * the total and per target. When the pool is full, a lease waits for a connection to be returned
 * or closed. A connection the upstream limits retire ({@link UpstreamConnectionLimits}: its
 * requests, or its age) is closed rather than kept, and never handed out.
 *
 * <p>All state is guarded by a {@link ReentrantLock}; connections are only closed outside it.
 */
final class SharedConnectionPool {

    private static final System.Logger LOG = System.getLogger(SharedConnectionPool.class.getName());

    /** No connection could be leased within the wait time. */
    static final class PoolExhaustedException extends IOException {
        PoolExhaustedException(String message) {
            super(message);
        }
    }

    private final int maxPerHost;
    private final int maxTotal;
    private final Duration idleTimeout;
    private final UpstreamConnectionLimits limits;

    final ReentrantLock lock = new ReentrantLock();
    private final Condition changed = lock.newCondition();
    private final Map<String, ArrayDeque<ServerConnection>> idle = new HashMap<>();
    private final Map<ServerConnection, Long> idleSince = new IdentityHashMap<>();
    private final Map<String, Integer> liveByHost = new HashMap<>();
    private int live;
    private boolean closed;

    private final AtomicLong borrows = new AtomicLong();
    private final AtomicLong returns = new AtomicLong();
    private final AtomicLong evictions = new AtomicLong();
    private final AtomicLong validationFailures = new AtomicLong();
    private final Thread evictor;

    SharedConnectionPool(int maxPerHost, int maxTotal, Duration idleTimeout) {
        this(maxPerHost, maxTotal, idleTimeout, UpstreamConnectionLimits.NONE);
    }

    /**
     * @param limits when connections are retired: those past them are closed as they come back,
     *     or as they are found idle, by the evictor too when there is a duration limit
     */
    SharedConnectionPool(int maxPerHost, int maxTotal, Duration idleTimeout, UpstreamConnectionLimits limits) {
        this.maxPerHost = maxPerHost;
        this.maxTotal = maxTotal;
        this.idleTimeout = idleTimeout == null || idleTimeout.isZero() || idleTimeout.isNegative() ? null : idleTimeout;
        this.limits = limits;
        this.evictor = this.idleTimeout == null && limits.maxDurationNanos() == 0 ? null
                : Thread.ofVirtual().name("microproxy-pool-evictor").start(this::evictLoop);
    }

    /**
     * Leases a connection for {@code poolKey}.
     *
     * @return an idle connection to reuse, or {@code null}: the caller then holds a reservation
     *     and must either {@link #register} the connection it creates or {@link #cancel}
     * @throws ClientConnection.ClientFailure if the client left before it had any ({@link ClientWaits})
     */
    ServerConnection acquire(String poolKey, String hostKey, long waitMillis, Object owner) throws IOException {
        return acquire(poolKey, hostKey, waitMillis, owner, false);
    }

    /** {@link #acquire(String, String, long, Object)}, but with {@code fresh} always a reservation. */
    ServerConnection acquire(String poolKey, String hostKey, long waitMillis, Object owner, boolean fresh)
            throws IOException {
        long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(Math.max(0, waitMillis));
        List<ServerConnection> toClose = new ArrayList<>();
        lock.lock();
        try {
            while (true) {
                if (closed) {
                    throw new PoolExhaustedException("pool closed");
                }
                ClientWaits.check();
                evictExpired(toClose);
                ArrayDeque<ServerConnection> candidates = fresh ? null : idle.get(poolKey);
                while (candidates != null && !candidates.isEmpty()) {
                    ServerConnection c = candidates.pollFirst();
                    // (No key is kept without idle connections: addresses come and go.)
                    if (candidates.isEmpty()) idle.remove(poolKey);
                    idleSince.remove(c);
                    if (c.isOpen() && !c.take(limits)) {
                        // Past its upstream max_connection_duration while it was idle.
                        forget(c);
                        evictions.incrementAndGet();
                        toClose.add(c);
                        continue;
                    }
                    if (c.isOpen()) {
                        c.handedOut(owner);
                        borrows.incrementAndGet();
                        return c;
                    }
                    validationFailures.incrementAndGet();
                    forget(c);
                }
                if (live < maxTotal && liveByHost.getOrDefault(hostKey, 0) < maxPerHost) {
                    live++;
                    liveByHost.merge(hostKey, 1, Integer::sum);
                    borrows.incrementAndGet();
                    return null;
                }
                boolean hostFull = liveByHost.getOrDefault(hostKey, 0) >= maxPerHost;
                if (hostFull || live >= maxTotal) {
                    // Make room by closing the longest-idle connection: one to this host when the host's limit is
                    // what is in the way (its idle connections are for another TLS identity or allowance, which
                    // this request cannot use), else one to any target.
                    ServerConnection oldest = oldestIdle(hostFull ? hostKey : null);
                    if (oldest != null) {
                        removeIdle(oldest);
                        forget(oldest);
                        evictions.incrementAndGet();
                        toClose.add(oldest);
                        continue;
                    }
                }
                long remaining = deadline - System.nanoTime();
                if (remaining <= 0) {
                    throw new PoolExhaustedException("no server connection available for " + hostKey
                            + " (" + live + "/" + maxTotal + " total, " + liveByHost.getOrDefault(hostKey, 0)
                            + "/" + maxPerHost + " for host)");
                }
                try {
                    ClientWaits.await(changed, remaining);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    throw new InterruptedIOException("interrupted waiting for a pooled connection");
                }
            }
        } finally {
            lock.unlock();
            // (Each on its own: one that throws loses neither the others nor the acquisition.)
            ServerConnection.forEachOnItsOwn(toClose, ServerConnection::close);
        }
    }

    /** How many threads wait for a place (for tests). */
    int waiting() {
        lock.lock();
        try {
            return lock.getWaitQueueLength(changed);
        } finally {
            lock.unlock();
        }
    }

    /** Binds a newly created connection to the reservation made by {@link #acquire}. */
    void register(ServerConnection connection, String poolKey, String hostKey) {
        connection.poolKey = poolKey;
        connection.hostKey = hostKey;
        connection.pool = this;
    }

    /**
     * Turns {@code connection}, a leased connection about to be closed (a failed attempt), back
     * into a bare reservation that its replacement takes over: it stops counting, but its place in
     * the limits stays taken, so that no other request can take it meanwhile. The caller must
     * {@link #register} the replacement under that reservation, or {@link #cancel} it.
     *
     * @return whether {@code connection} held a place in this pool, now a reservation
     */
    boolean handOver(ServerConnection connection) {
        lock.lock();
        try {
            if (connection.pool != this) return false;
            removeIdle(connection);
            connection.pool = null;
            return true;
        } finally {
            lock.unlock();
        }
    }

    /** Releases a reservation whose connection could not be created. */
    void cancel(String hostKey) {
        lock.lock();
        try {
            live--;
            liveByHost.computeIfPresent(hostKey, (k, v) -> v <= 1 ? null : v - 1);
            changed.signalAll();
        } finally {
            lock.unlock();
        }
    }

    /** {@return one of the idle connections, which stays in the pool; null for none} For tests. */
    ServerConnection anyIdle() {
        lock.lock();
        try {
            return idleSince.keySet().stream().findAny().orElse(null);
        } finally {
            lock.unlock();
        }
    }

    /** Returns a leased connection; closed or unusable connections are discarded instead. */
    void release(ServerConnection connection) {
        connection.onDetach = null;
        connection.perRequestLease = false;
        boolean keep;
        lock.lock();
        try {
            // (One whose TLS handshake is deferred is no pooled TLS connection: never to be reused as one.)
            keep = !closed && connection.pool == this && connection.isOpen() && !connection.tlsPending
                    && !connection.retireIfDue(limits);
            if (keep) {
                idle.computeIfAbsent(connection.poolKey, k -> new ArrayDeque<>()).addFirst(connection);
                idleSince.put(connection, System.nanoTime());
                returns.incrementAndGet();
                changed.signalAll();
            }
        } finally {
            lock.unlock();
        }
        if (!keep) {
            connection.close();
        }
    }

    /** Called when a pooled connection closes, whoever closed it. */
    void discarded(ServerConnection connection) {
        lock.lock();
        try {
            if (connection.pool == this) {
                removeIdle(connection);
                forget(connection);
            }
        } finally {
            lock.unlock();
        }
    }

    /**
     * {@code hostsAndPorts} left their clusters: their idle connections are taken out of the pool
     * now, and the returned action closes them. Those in use are not kept when they are given back
     * ({@link ServerConnection#stillMember}).
     */
    Runnable retiring(ClusterDns.Gone hostsAndPorts) {
        if (hostsAndPorts.isEmpty()) return () -> {};
        return retiring(c -> hostsAndPorts.of(c.hostAndPort, c.poolKey, c.key));
    }

    /** As {@link #retiring(ClusterDns.Gone)}, of those that {@code leave}. */
    Runnable retiring(java.util.function.Predicate<ServerConnection> leave) {
        List<ServerConnection> toClose = new ArrayList<>();
        lock.lock();
        try {
            for (ServerConnection c : List.copyOf(idleSince.keySet())) {
                if (leave.test(c)) {
                    removeIdle(c);
                    forget(c);
                    toClose.add(c);
                }
            }
        } finally {
            lock.unlock();
        }
        return () -> ServerConnection.forEachOnItsOwn(toClose, ServerConnection::close);
    }

    /** How many keys have idle connections (for tests): none is kept with none. */
    int idleKeys() {
        lock.lock();
        try {
            return idle.size();
        } finally {
            lock.unlock();
        }
    }

    PoolMetrics metrics() {
        lock.lock();
        try {
            int idleCount = idleSince.size();
            return new PoolMetrics(live, live - idleCount, idleCount, borrows.get(), returns.get(),
                    evictions.get(), validationFailures.get());
        } finally {
            lock.unlock();
        }
    }

    void closeAll() {
        List<ServerConnection> toClose;
        lock.lock();
        try {
            closed = true;
            toClose = new ArrayList<>(idleSince.keySet());
            changed.signalAll();
        } finally {
            lock.unlock();
        }
        ServerConnection.forEachOnItsOwn(toClose, ServerConnection::close);
        if (evictor != null) {
            evictor.interrupt();
        }
    }

    // --- under lock -----------------------------------------------------------------------

    /** Stops counting {@code c}; it no longer refers to this pool. */
    private void forget(ServerConnection c) {
        if (c.pool != this) return;
        c.pool = null;
        live--;
        liveByHost.computeIfPresent(c.hostKey, (k, v) -> v <= 1 ? null : v - 1);
        changed.signalAll();
    }

    private void removeIdle(ServerConnection c) {
        if (idleSince.remove(c) != null) {
            ArrayDeque<ServerConnection> q = idle.get(c.poolKey);
            if (q != null) {
                q.remove(c);
                if (q.isEmpty()) idle.remove(c.poolKey);
            }
        }
    }

    /** The connection idle the longest, of those to {@code hostKey} unless it is null; null if there is none. */
    private ServerConnection oldestIdle(String hostKey) {
        ServerConnection oldest = null;
        long oldestSince = Long.MAX_VALUE;
        for (Map.Entry<ServerConnection, Long> e : idleSince.entrySet()) {
            if (e.getValue() < oldestSince && (hostKey == null || hostKey.equals(e.getKey().hostKey))) {
                oldestSince = e.getValue();
                oldest = e.getKey();
            }
        }
        return oldest;
    }

    /** Takes out the connections idle too long, or that the upstream limits retire (their age). */
    private void evictExpired(List<ServerConnection> toClose) {
        if (idleTimeout == null && limits.maxDurationNanos() == 0 || idleSince.isEmpty()) return;
        long cutoff = idleTimeout == null ? Long.MIN_VALUE : System.nanoTime() - idleTimeout.toNanos();
        for (ServerConnection c : List.copyOf(idleSince.keySet())) {
            if (idleTimeout != null && idleSince.get(c) < cutoff || c.retireIfDue(limits)) {
                removeIdle(c);
                forget(c);
                evictions.incrementAndGet();
                toClose.add(c);
            }
        }
    }

    private void evictLoop() {
        long sleepMillis = Long.MAX_VALUE;
        if (idleTimeout != null) sleepMillis = idleTimeout.toMillis() / 2;
        if (limits.maxDurationNanos() > 0) {
            sleepMillis = Math.min(sleepMillis, TimeUnit.NANOSECONDS.toMillis(limits.maxDurationNanos()) / 2);
        }
        sleepMillis = Math.max(100, sleepMillis);
        while (true) {
            try {
                Thread.sleep(sleepMillis);
            } catch (InterruptedException e) {
                return;
            }
            List<ServerConnection> toClose = new ArrayList<>();
            lock.lock();
            try {
                if (closed) return;
                evictExpired(toClose);
            } finally {
                lock.unlock();
            }
            if (!toClose.isEmpty()) {
                LOG.log(Level.DEBUG, "evicting {0} idle pooled connections", toClose.size());
                ServerConnection.forEachOnItsOwn(toClose, ServerConnection::close);
            }
        }
    }
}

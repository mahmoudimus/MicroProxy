package org.microproxy.impl;

import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentLinkedDeque;

/**
 * The server connections of one client connection's HTTP/2 streams. An HTTP/1.1 server connection
 * carries one exchange at a time, so a stream takes an idle one for its exchange ({@link #take})
 * and gives it back afterwards ({@link #release}); concurrent streams use different connections,
 * made as they are needed. Idle connections are kept per target, at most as many as streams may
 * run at once; more are closed (or returned to the shared pool they came from).
 *
 * <p>Thread-safe: streams take and release connections from their own threads, and a connection
 * that closes removes itself from any thread.
 */
final class StreamServerConnections {

    private static final System.Logger LOG = System.getLogger(StreamServerConnections.class.getName());

    /** Every connection owned: in use by a stream, or idle. */
    private final Set<ServerConnection> owned = ConcurrentHashMap.newKeySet();
    /** Idle connections per key, most recently used first. */
    private final Map<String, ConcurrentLinkedDeque<ServerConnection>> idle = new ConcurrentHashMap<>();
    private final int maxIdlePerKey;
    /** The client connection that keeps them ({@link ServerConnection#own}). */
    private final Object owner;
    /** The client connection closed ({@link #releaseAll}): no connection is owned from then on. */
    private volatile boolean sealed;

    StreamServerConnections(Object owner, int maxIdlePerKey) {
        this.owner = owner;
        this.maxIdlePerKey = maxIdlePerKey;
    }

    /**
     * Takes an idle, open connection for {@code key} for one exchange; null if there is none. The
     * exchange {@linkplain ServerConnection#claim claims} it before it uses it.
     */
    ServerConnection take(String key) {
        ConcurrentLinkedDeque<ServerConnection> deque = idle.get(key);
        if (deque == null) return null;
        try {
            ServerConnection c;
            while ((c = deque.pollFirst()) != null) {
                if (c.isOpen()) return c;
                owned.remove(c);
            }
            return null;
        } finally {
            dropIfEmpty(key);
        }
    }

    /**
     * Forgets the idle connections of {@code key} if there are none left: addresses come and go
     * (strict DNS clusters), and no key is kept without connections. Under the map's lock for the
     * key, as every addition is ({@link #release}): none is added to a list forgotten.
     */
    private void dropIfEmpty(String key) {
        idle.computeIfPresent(key, (k, deque) -> deque.isEmpty() ? null : deque);
    }

    /**
     * Owns a connection just made (or leased) for a stream's exchange, or one the client connection
     * kept already. False, the connection closed, once the client connection has closed ({@link
     * #releaseAll}): one made too late for it is no one's, and its exchange fails.
     */
    boolean add(ServerConnection c) {
        c.own(owner);
        owned.add(c);
        // (Added, then the seal read: a releaseAll that sealed before this read sees it in owned.)
        if (!sealed) return true;
        if (owned.remove(c)) c.close();
        return false;
    }

    /** A stream's exchange is done with {@code c}, which is open and reusable. */
    void release(ServerConnection c) {
        if (!owned.contains(c)) {
            // Closed (and forgotten) meanwhile.
            return;
        }
        Runnable hook = releasing;
        if (Tls.TEST_HOOKS && hook != null) hook.run();
        boolean[] full = new boolean[1];
        // (Owned still, looked at under the key's update, which a removal takes too: one that
        // forgot it meanwhile has it out of the deque after, or this sees it gone.)
        idle.compute(c.key, (k, deque) -> {
            if (!owned.contains(c)) return deque == null || deque.isEmpty() ? null : deque;
            if (deque == null) deque = new ConcurrentLinkedDeque<>();
            if (deque.size() >= maxIdlePerKey) {
                full[0] = true;
            } else {
                deque.addFirst(c);
            }
            return deque.isEmpty() ? null : deque;
        });
        if (full[0] && owned.remove(c)) giveUp(c, owner);
    }

    /**
     * Forgets a connection that closed, or that goes back to the pool: another client may use it
     * from then on, so this one must not close it when it leaves.
     *
     * @return whether it was owned; if not, whoever forgot it decides what becomes of it
     */
    boolean remove(ServerConnection c) {
        if (!owned.remove(c)) return false;
        forgetIdle(c);
        return true;
    }

    /** Takes {@code c}, forgotten, out of its key's idle connections, under the key's update ({@link #release}). */
    private void forgetIdle(ServerConnection c) {
        idle.computeIfPresent(c.key, (k, deque) -> {
            deque.remove(c);
            return deque.isEmpty() ? null : deque;
        });
    }

    /**
     * The client connection is closing: idle pooled connections go back to the pool, the others
     * close (streams still using one fail).
     */
    void releaseAll() {
        sealed = true;
        ServerConnection.forEachOnItsOwn(List.copyOf(owned), c -> {
            // Given back to the pool since the copy was made: perhaps another client's by now.
            if (!owned.remove(c)) return;
            forgetIdle(c);
            giveUp(c, owner);
        });
    }

    /**
     * {@code hostsAndPorts} left their clusters: the idle connections to them are given up now, and
     * the returned action closes them; those in use close as their exchanges end ({@link
     * ServerConnection#leaveCluster}).
     */
    Runnable leftClusters(ClusterDns.Gone hostsAndPorts) {
        return leftClusters(c -> hostsAndPorts.of(c.hostAndPort, c.key));
    }

    /** As {@link #leftClusters(ClusterDns.Gone)}, of those that {@code leave}. */
    Runnable leftClusters(java.util.function.Predicate<ServerConnection> leave) {
        List<ServerConnection> closing = new java.util.ArrayList<>();
        for (ServerConnection c : List.copyOf(owned)) {
            if (!leave.test(c)) continue;
            // (Given up by this, it is this one's to close, whoever forgets it.)
            if (!c.leaveCluster(owner)) continue;
            leaving(c);
            remove(c);
            closing.add(c);
        }
        return () -> ServerConnection.forEachOnItsOwn(closing, ServerConnection::close);
    }

    /** Run by {@link #release} once it found the connection owned, with {@link Tls#TEST_HOOKS}. */
    static volatile Runnable releasing;

    /** Told of each connection {@link #leftClusters} has given up, before it forgets it, with {@link Tls#TEST_HOOKS}. */
    static volatile java.util.function.Consumer<ServerConnection> leaving;

    private static void leaving(ServerConnection c) {
        java.util.function.Consumer<ServerConnection> hook = leaving;
        if (Tls.TEST_HOOKS && hook != null) hook.accept(c);
    }

    /** How many keys have idle connections (for tests): none is kept with none. */
    int idleKeys() {
        return idle.size();
    }

    /** Connections owned now, idle or in use (for tests). */
    int size() {
        return owned.size();
    }

    /**
     * Gives {@code c} up: back to its pool, or closed, if no exchange has it; closed if one has it
     * (the exchange fails); left alone if it is no longer {@code owner}'s (another client's by now).
     */
    static void giveUp(ServerConnection c, Object owner) {
        switch (c.giveUp(owner)) {
            case IDLE -> {
                if (c.pool != null && c.isOpen() && !c.tlsPending) {
                    c.pool.release(c);
                } else {
                    c.close();
                }
            }
            case IN_EXCHANGE -> c.close();
            case NOT_OWNER -> { }
        }
    }
}

package org.microproxy.impl;

import org.microproxy.HttpProxyServer;
import org.microproxy.HttpProxyServerBootstrap;

/**
 * What a running proxy's client connection limits ({@link DownstreamConnectionLimits}) count, for
 * tests outside this package.
 */
public final class ConnectionLimitsProbe {

    private ConnectionLimitsProbe() {}

    /** The client connections {@code proxy} has admitted and not yet released. */
    public static int current(HttpProxyServer proxy) {
        return ((DefaultHttpProxyServer) proxy).downstreamLimits.current();
    }

    /** The bytes its client connections are charged. */
    public static long bytes(HttpProxyServer proxy) {
        return ((DefaultHttpProxyServer) proxy).downstreamLimits.bytes();
    }

    /** The bytes that uploads to HTTP/3 servers hold beyond what those connections begin with. */
    public static long uploads(HttpProxyServer proxy) {
        return ((DefaultHttpProxyServer) proxy).downstreamLimits.uploads().bytes();
    }

    /** To how many servers' connections the client at {@code address} has uploads that hold some of that. */
    public static int uploads(HttpProxyServer proxy, String address) throws java.net.UnknownHostException {
        return ((DefaultHttpProxyServer) proxy).downstreamLimits.uploads().current(java.net.InetAddress.getByName(address));
    }

    /** How many of its client connections hold no place, nor run in one that does. */
    public static long withoutPlace(HttpProxyServer proxy) {
        return ((DefaultHttpProxyServer) proxy).connections.stream().filter(c -> c.permit() == null).count();
    }

    /** Whether none of its clients' connections has a request in progress. */
    public static boolean idle(HttpProxyServer proxy) {
        return ((DefaultHttpProxyServer) proxy).connections.stream().allMatch(ClientConnection::isIdle);
    }

    /** Has the servers of {@code b} work out their limits for a process of so many file descriptors. */
    public static void descriptors(HttpProxyServerBootstrap b, long descriptors) {
        descriptors(b, descriptors, 1L << 30);
    }

    /** {@link #descriptors(HttpProxyServerBootstrap, long)} with a heap of {@code heap} bytes, half of which is for clients. */
    public static void descriptors(HttpProxyServerBootstrap b, long descriptors, long heap) {
        ((DefaultHttpProxyServerBootstrap) b).sharedDownstreamLimits = new DownstreamConnectionLimits(
                DownstreamConnectionLimits.Limits.of(-1, -1, heap, descriptors, 16_384));
    }

    /** The connections to servers that are open for {@code proxy}'s clients. */
    public static int servers(HttpProxyServer proxy) {
        return ((DefaultHttpProxyServer) proxy).downstreamLimits.servers();
    }

    /** How many connections to servers count for the client at {@code address}. */
    public static int servers(HttpProxyServer proxy, String address) {
        try {
            return ((DefaultHttpProxyServer) proxy).downstreamLimits.servers(java.net.InetAddress.getByName(address));
        } catch (java.net.UnknownHostException e) {
            throw new IllegalArgumentException(e);
        }
    }

    /**
     * Takes all the connections to servers that the client at {@code address} may still have, or with null that there is room
     * for, until it is closed.
     */
    public static AutoCloseable fill(HttpProxyServer proxy, String address) throws java.net.UnknownHostException {
        return fill(proxy, address, 0);
    }

    /** {@link #fill(HttpProxyServer, String)}, but for {@code but} of them. */
    public static AutoCloseable fill(HttpProxyServer proxy, String address, int but) throws java.net.UnknownHostException {
        DownstreamConnectionLimits limits = ((DefaultHttpProxyServer) proxy).downstreamLimits;
        DownstreamConnectionLimits.Permit place = limits.admit(address == null ? null : java.net.InetAddress.getByName(address));
        java.util.List<DownstreamConnectionLimits.Server> taken = new java.util.ArrayList<>();
        for (DownstreamConnectionLimits.Server s; taken.size() < 100_000 && (s = place.server(false, false)) != null; ) taken.add(s);
        for (int i = 0; i < but; i++) taken.removeLast().release();
        return () -> {
            taken.forEach(DownstreamConnectionLimits.Server::release);
            place.release();
        };
    }

    /** Whether {@code proxy} holds nothing for any client: no place, no memory, no connection to a server, and no name of one. */
    public static boolean holdNothing(HttpProxyServer proxy) {
        DownstreamConnectionLimits limits = ((DefaultHttpProxyServer) proxy).downstreamLimits;
        return limits.holdNothing() && limits.uploads().holdNothing();
    }

    /**
     * Whether the only, idle, HTTP/2 connection to a server gives way to others of the client at {@code address}, when somebody has
     * its lock as they ask, and gives that back.
     */
    public static boolean closedThoughLocked(HttpProxyServer proxy, String address) throws Exception {
        DefaultHttpProxyServer server = (DefaultHttpProxyServer) proxy;
        java.util.concurrent.locks.ReentrantLock lock = server.http2Origins.connections().iterator().next().stateLock;
        java.util.concurrent.atomic.AtomicBoolean asked = new java.util.concurrent.atomic.AtomicBoolean();
        Thread asks;
        lock.lock();
        try {
            asks = Thread.ofVirtual().start(() -> {
                try {
                    // (As many as there is room for, and one more, with that connection closed.)
                    fill(proxy, address).close();
                } catch (Exception e) {
                    throw new IllegalStateException(e);
                }
                asked.set(true);
            });
            for (int i = 0; i < 5000 && !lock.hasQueuedThreads() && !asked.get(); i++) Thread.sleep(1);
        } finally {
            lock.unlock();
        }
        asks.join();
        return server.downstreamLimits.servers(java.net.InetAddress.getByName(address)) == 0;
    }

    /** Has the time stand still for {@code proxy}'s limits: what they remember they remember until they are told better. */
    public static void stopClock(HttpProxyServer proxy) {
        long now = System.nanoTime();
        ((DefaultHttpProxyServer) proxy).downstreamLimits.clock = () -> now;
    }

    /** Whether nobody looks for an idle connection of the client at {@code address}, as all were busy. */
    public static boolean knownBusy(HttpProxyServer proxy, String address) {
        try {
            return ((DefaultHttpProxyServer) proxy).downstreamLimits.knownBusy(java.net.InetAddress.getByName(address));
        } catch (java.net.UnknownHostException e) {
            throw new IllegalArgumentException(e);
        }
    }

    /** The agents' connections {@code proxy} has admitted on a relay's ports and not yet released. */
    public static int agents(HttpProxyServer proxy) {
        return ((DefaultHttpProxyServer) proxy).agentLimits.current();
    }

    /** Has the servers of {@code b} hold at most {@code bytes} for their clients' connections, with the default limits on a head. */
    public static void budget(HttpProxyServerBootstrap b, long bytes) {
        DownstreamConnectionLimits.Limits usual = DownstreamConnectionLimits.Limits.of(-1, -1, 1L << 30, -1, 16_384);
        ((DefaultHttpProxyServerBootstrap) b).sharedDownstreamLimits = new DownstreamConnectionLimits(
                new DownstreamConnectionLimits.Limits(1000, 0, bytes, 0, usual.connectionBytes(), usual.multiplexedBytes(), false));
    }

    /** The client connections of {@code address} that {@code proxy} has admitted and not yet released. */
    public static int current(HttpProxyServer proxy, String address) {
        try {
            return ((DefaultHttpProxyServer) proxy).downstreamLimits.current(java.net.InetAddress.getByName(address));
        } catch (java.net.UnknownHostException e) {
            throw new IllegalArgumentException(e);
        }
    }

    /** Lets connections of {@code proxy} make room at once. */
    public static void impatient(HttpProxyServer proxy) {
        java.util.concurrent.atomic.AtomicLong now = new java.util.concurrent.atomic.AtomicLong(System.nanoTime());
        ((DefaultHttpProxyServer) proxy).downstreamLimits.clock = () -> now.addAndGet(DownstreamConnectionLimits.PATIENCE_NANOS);
    }

    /** The client addresses {@code proxy} counts connections of, for its per-client limit. */
    public static int trackedClients(HttpProxyServer proxy) {
        return ((DefaultHttpProxyServer) proxy).downstreamLimits.trackedClients();
    }

    /** {@return how many users have logged in on {@code proxy}'s client connections, by a password or a token} */
    public static int users(HttpProxyServer proxy) {
        return ((DefaultHttpProxyServer) proxy).downstreamLimits.trackedUsers();
    }
}

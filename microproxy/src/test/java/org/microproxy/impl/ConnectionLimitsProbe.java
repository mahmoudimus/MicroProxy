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

package org.microproxy.impl;

import org.microproxy.HttpProxyServer;

/** What a running proxy's HTTP/2 connections to servers are, for the tests of {@code org.microproxy}. */
public final class Http2Probe {

    private Http2Probe() {}

    /** Has the rate limits of HTTP/2 connections tell the time by {@code clock}; null for the system's. */
    public static void rateClock(java.util.function.LongSupplier clock) {
        Http2Connection.rateClock = clock != null ? clock : System::nanoTime;
    }

    /** How many HTTP/2 connections' write locks the calling thread holds (with test hooks on). */
    public static int writeLocksHeld() {
        return Http2Endpoint.WRITE_LOCKS_HELD.get()[0];
    }

    /** How many streams the proxy's HTTP/2 connections to servers have reserved or open now. */
    public static int streams(HttpProxyServer proxy) {
        Http2Origins origins = ((DefaultHttpProxyServer) proxy).http2Origins;
        return origins == null ? 0 : origins.connections().stream().mapToInt(Http2UpstreamConnection::streamCount).sum();
    }

    /** How many HTTP/2 connections to servers the proxy may open streams on now. */
    public static int connections(HttpProxyServer proxy) {
        Http2Origins origins = ((DefaultHttpProxyServer) proxy).http2Origins;
        return origins == null ? 0 : origins.connections().size();
    }

    /** Whether {@code thread} waits to write to one of the proxy's HTTP/2 clients. */
    public static boolean waitsToWrite(HttpProxyServer proxy, Thread thread) {
        return ((DefaultHttpProxyServer) proxy).connections.stream().map(c -> c.http2)
                .anyMatch(h2 -> h2 != null && h2.writeLock.hasQueuedThread(thread));
    }

    /** How many threads wait to write to the proxy's HTTP/2 clients. */
    public static int waitingToWrite(HttpProxyServer proxy) {
        return ((DefaultHttpProxyServer) proxy).connections.stream().map(c -> c.http2)
                .mapToInt(h2 -> h2 == null ? 0 : h2.writeLock.getQueueLength()).sum();
    }

    /** Whether each HTTP/2 connection's write lock is fair: first those to clients, then those to servers or agents. */
    public static java.util.List<java.util.List<Boolean>> fairWriters(HttpProxyServer proxy) {
        DefaultHttpProxyServer server = (DefaultHttpProxyServer) proxy;
        java.util.stream.Stream<Http2UpstreamConnection> up = java.util.stream.Stream.concat(
                server.http2Origins == null ? java.util.stream.Stream.of() : server.http2Origins.connections().stream(),
                server.tunnels == null ? java.util.stream.Stream.of() : server.tunnels.membersNow("nb").stream());
        return java.util.List.of(
                server.connections.stream().map(c -> c.http2).filter(java.util.Objects::nonNull)
                        .map(h -> h.writeLock.isFair()).toList(),
                up.map(h -> h.writeLock.isFair()).toList());
    }

    /** Whether the write lock of each HTTP/2 connection that carries a tunnel on a stream is fair, at {@code proxy}'s end. */
    public static java.util.List<Boolean> fairCarriers(HttpProxyServer proxy) {
        if (((DefaultHttpProxyServer) proxy).tunnel instanceof TunnelListener relay) {
            return relay.http2Clients().stream().map(c -> c.http2.writeLock.isFair()).toList();
        }
        return ((TunnelAgent) ((DefaultHttpProxyServer) proxy).tunnel).tunnels.stream().map(c -> c.rawSocket)
                .filter(s -> s instanceof StreamSocket).map(s -> ((TunnelHttp2) ((StreamSocket) s).stream).writeLock.isFair())
                .toList();
    }
}

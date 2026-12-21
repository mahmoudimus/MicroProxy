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
}

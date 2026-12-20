package org.microproxy.impl;

import org.microproxy.HttpProxyServer;

/** What a running proxy's HTTP/3 connections to servers are, for the tests of {@code org.microproxy}. */
public final class Http3Probe {

    private Http3Probe() {}

    /** How many HTTP/3 message writers' locks the calling thread holds (with test hooks on). */
    public static int writerLocksHeld() {
        return Http3MessageWriter.LOCKS_HELD.get()[0];
    }

    /** How many of the proxy's HTTP/3 connections to servers take new streams now. */
    public static int usableConnections(HttpProxyServer proxy) {
        Http3Origins origins = ((DefaultHttpProxyServer) proxy).http3Origins;
        return origins == null ? 0 : (int) origins.connections().stream().filter(Http3UpstreamConnection::usable).count();
    }
}

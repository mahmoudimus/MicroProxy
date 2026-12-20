package org.microproxy.impl;

import org.microproxy.HttpProxyServer;

/** A running proxy's HTTP/2 upstream connections, for the tests of {@code org.microproxy}. */
public final class Http2OriginsProbe {

    private Http2OriginsProbe() {}

    /** How many of the proxy's HTTP/2 connections to servers are being made now. */
    public static int claims(HttpProxyServer proxy) {
        return ((DefaultHttpProxyServer) proxy).http2Origins.claims();
    }
}

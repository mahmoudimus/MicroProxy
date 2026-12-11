package org.microproxy.impl;

import org.microproxy.HttpProxyServer;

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

    /** The client addresses {@code proxy} counts connections of, for its per-client limit. */
    public static int trackedClients(HttpProxyServer proxy) {
        return ((DefaultHttpProxyServer) proxy).downstreamLimits.trackedClients();
    }
}

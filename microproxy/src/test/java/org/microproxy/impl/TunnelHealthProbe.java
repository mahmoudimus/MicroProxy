package org.microproxy.impl;

import org.microproxy.HttpProxyServer;

/** An agent's health checks ({@link BackendHealth}), for tests outside this package. */
public final class TunnelHealthProbe {

    private TunnelHealthProbe() {}

    /** {@return whether {@code agent}, a proxy started with {@code withAgent}, checks its target's health} */
    public static boolean checksHealth(HttpProxyServer agent) {
        return ((DefaultHttpProxyServer) agent).tunnel instanceof TunnelAgent t && t.health() != null;
    }
}

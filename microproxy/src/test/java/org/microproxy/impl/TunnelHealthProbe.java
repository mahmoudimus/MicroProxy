package org.microproxy.impl;

import java.io.IOException;
import java.time.Duration;
import org.microproxy.HttpProxyServer;
import org.microproxy.ReverseProxyMode;

/** An agent's health checks ({@link BackendHealth}), for tests outside this package. */
public final class TunnelHealthProbe {

    private TunnelHealthProbe() {}

    /** {@return whether {@code agent}, a proxy started with {@code withAgent}, checks its target's health} */
    public static boolean checksHealth(HttpProxyServer agent) {
        return ((DefaultHttpProxyServer) agent).tunnel instanceof TunnelAgent t && t.health() != null;
    }

    /**
     * Probes {@code target} once as {@code server}'s health checks do ({@link BackendHealth#http}).
     *
     * @return the answer's status
     * @throws IOException if there was no answer
     */
    public static int probe(HttpProxyServer server, ReverseProxyMode target, String path, Duration timeout)
            throws IOException {
        return BackendHealth.http((DefaultHttpProxyServer) server, target, path).probe(timeout);
    }
}

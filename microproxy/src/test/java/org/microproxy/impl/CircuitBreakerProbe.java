package org.microproxy.impl;

import org.microproxy.HttpProxyServer;

/** What a running proxy's circuit breakers hold, for the tests of {@code org.microproxy}. */
public final class CircuitBreakerProbe {

    private CircuitBreakerProbe() {}

    /** How many upstreams hold any circuit breaker slot now (0 once everything is released). */
    public static int upstreamsInUse(HttpProxyServer proxy) {
        return ((DefaultHttpProxyServer) proxy).circuitBreakers.upstreams();
    }

    /** How many connections the chained proxy {@code via} holds slots for now. */
    public static int connections(HttpProxyServer proxy, org.microproxy.ChainedProxy via) {
        return ((DefaultHttpProxyServer) proxy).circuitBreakers.inUse(UpstreamCircuitBreakers.Resource.CONNECTIONS, via,
                "any:1");
    }

    /** How many connections the server {@code hostAndPort} holds slots for now. */
    public static int connections(HttpProxyServer proxy, String hostAndPort) {
        return ((DefaultHttpProxyServer) proxy).circuitBreakers.inUse(UpstreamCircuitBreakers.Resource.CONNECTIONS, null,
                hostAndPort);
    }
}

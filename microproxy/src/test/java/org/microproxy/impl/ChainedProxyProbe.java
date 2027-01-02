package org.microproxy.impl;

import java.io.IOException;
import java.util.concurrent.TimeUnit;
import org.microproxy.ChainedProxy;
import org.microproxy.HttpProxyServer;
import org.microproxy.ReverseProxyMode;

/** Test access to the two ways that health checks reach chained proxies ({@link HealthProbes}). */
public final class ChainedProxyProbe {

    private ChainedProxyProbe() {}

    /** Whether {@code proxy} itself answers. */
    public static boolean answers(HttpProxyServer server, ChainedProxy proxy) throws IOException {
        return HealthProbes.answers((DefaultHttpProxyServer) server, proxy, System.nanoTime() + TimeUnit.SECONDS.toNanos(20));
    }

    /** The status of {@code url}'s server, by the route that {@code server} has to it. */
    public static int get(HttpProxyServer server, String url) throws IOException {
        DefaultHttpProxyServer s = (DefaultHttpProxyServer) server;
        return HealthProbes.http(s, HealthProbes.Dial.of(s, ReverseProxyMode.parse(url)), "/", null,
                System.nanoTime() + TimeUnit.SECONDS.toNanos(20));
    }
}

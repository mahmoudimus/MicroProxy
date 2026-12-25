package org.microproxy.impl;

import java.io.IOException;
import java.net.URI;
import java.time.Duration;
import org.microproxy.HttpProxyServer;

/** A running proxy's fetch of keys, for the tests of {@code org.microproxy}. */
public final class JwksProbe {

    private JwksProbe() {}

    /** The body at {@code url}, as the proxy gets it, within {@code limit}. */
    public static byte[] body(HttpProxyServer proxy, URI url, Duration limit) throws IOException {
        return HealthProbes.body((DefaultHttpProxyServer) proxy, url, org.microproxy.tls.SslContexts.trustAll(), JwtKeys.MAX_BYTES, System.nanoTime() + limit.toNanos());
    }
}

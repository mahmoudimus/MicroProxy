package org.microproxy.impl;

import org.microproxy.HttpProxyServer;

/** What a running proxy holds of bodies ({@link HeldBytes}), for tests outside this package. */
public final class HeldBytesProbe {

    private HeldBytesProbe() {}

    /** Takes {@code n} bytes of {@code proxy}'s, until it is closed. */
    public static AutoCloseable take(HttpProxyServer proxy, long n) {
        HeldBytes.Share share = ((DefaultHttpProxyServer) proxy).heldBytes.share(java.util.List.of(), () -> false);
        if (!share.offer(n)) throw new AssertionError("no room for " + n);
        return share;
    }

    /** The bytes {@code proxy} holds now. */
    public static long held(HttpProxyServer proxy) {
        return ((DefaultHttpProxyServer) proxy).heldBytes.held();
    }
}

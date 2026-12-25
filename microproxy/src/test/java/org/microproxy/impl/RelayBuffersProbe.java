package org.microproxy.impl;

import org.microproxy.HttpProxyServer;

/** Lets tests see what buffers a proxy's connections hold. */
public final class RelayBuffersProbe {

    private RelayBuffersProbe() {}

    /** The bytes of all buffers that are lent out. */
    public static long held(HttpProxyServer proxy) {
        DefaultHttpProxyServer server = (DefaultHttpProxyServer) proxy;
        return server.relayBuffers.bytes() + (long) server.ioBuffers.outstanding() * server.ioBuffers.size()
                + (long) server.headBuffers.outstanding() * server.headBuffers.size();
    }

    /** How many of each kind are. */
    public static String kinds(HttpProxyServer proxy) {
        DefaultHttpProxyServer server = (DefaultHttpProxyServer) proxy;
        return "relays' " + server.relayBuffers.outstanding() + ", writers' " + server.ioBuffers.outstanding() + ", readers' "
                + server.headBuffers.outstanding();
    }

    /** The bytes of large buffers among them, which are charged. */
    public static long large(HttpProxyServer proxy) {
        return ((DefaultHttpProxyServer) proxy).relayBuffers.largeBytes();
    }
}

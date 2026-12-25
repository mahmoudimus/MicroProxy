package org.microproxy.impl;

import io.github.mahmoudimus.quic.QuicConnection;
import java.lang.reflect.Field;
import org.microproxy.HttpProxyServer;

/** Lets tests see what the proxy keeps of what it sent over QUIC, until it is acknowledged. */
public final class SendWindowProbe {

    private SendWindowProbe() {}

    /** The bytes kept for the clients of {@code proxy}'s HTTP/3 connections. */
    public static long buffered(HttpProxyServer proxy) throws ReflectiveOperationException {
        long n = 0;
        for (ClientConnection c : ((DefaultHttpProxyServer) proxy).connections) {
            if (c.http3 != null) n += (long) streams(c.http3.quic, "bufferedData");
        }
        return n;
    }

    /** The bytes of datagrams that wait to be sent to clients. */
    public static long datagrams(HttpProxyServer proxy) throws ReflectiveOperationException {
        long n = 0;
        for (ClientConnection c : ((DefaultHttpProxyServer) proxy).connections) {
            if (c.http3 != null) n += ((Number) field(field(field(field(c.http3.quic, "driver"), "conn"), "datagrams"), "outgoingBytes")).longValue();
        }
        return n;
    }

    /** The bytes kept for servers. */
    public static long bufferedForServers(HttpProxyServer proxy) throws ReflectiveOperationException {
        long n = 0;
        for (Http3UpstreamConnection c : ((DefaultHttpProxyServer) proxy).http3Origins.connections()) n += (long) streams(c.quic, "bufferedData");
        return n;
    }

    private static Object streams(QuicConnection quic, String name) throws ReflectiveOperationException {
        return field(field(field(field(quic, "driver"), "conn"), "streams"), name);
    }

    private static Object field(Object of, String name) throws ReflectiveOperationException {
        Field f = of.getClass().getDeclaredField(name);
        f.setAccessible(true);
        return f.get(of);
    }
}

package org.microproxy.impl;

import java.util.Objects;
import java.util.concurrent.locks.ReentrantLock;
import java.util.stream.Stream;
import org.microproxy.HttpProxyServer;

/** What a running proxy's requests wait for, for the tests of {@code org.microproxy}. */
public final class WaitsProbe {

    private WaitsProbe() {}

    /** How many requests wait for a connection to a server that others have, or that another makes. */
    public static int waiting(HttpProxyServer proxy) {
        DefaultHttpProxyServer server = (DefaultHttpProxyServer) proxy;
        return (server.pool == null ? 0 : server.pool.waiting()) + (server.http3Origins == null ? 0 : server.http3Origins.waiting())
                + Stream.of(server.http2Origins, server.http2Proxies).filter(Objects::nonNull).mapToInt(Http2Origins::waiting).sum();
    }

    /** Runs {@code then} whenever HTTP/2 has started on a connection to a server that nobody can find yet. */
    public static void onServerStarted(HttpProxyServer proxy, Runnable then) {
        ((DefaultHttpProxyServer) proxy).http2Origins.started = then;
    }

    /** Runs {@code then} whenever a request is about to take a stream on an HTTP/2 connection to a server. */
    public static void onStreamTaken(HttpProxyServer proxy, Runnable then) {
        ((DefaultHttpProxyServer) proxy).http2Origins.reserving = then;
    }

    /** As {@link #onStreamTaken}, on one to a chained proxy. */
    public static void onChainedProxyStreamTaken(HttpProxyServer proxy, Runnable then) {
        ((DefaultHttpProxyServer) proxy).http2Proxies.reserving = then;
    }

    /** As {@link #onServerStarted}, on one to a chained proxy. */
    public static void onChainedProxyStarted(HttpProxyServer proxy, Runnable then) {
        ((DefaultHttpProxyServer) proxy).http2Proxies.started = then;
    }

    /** How many servers and chained proxies outlier detection keeps an account of. */
    public static int blamed(HttpProxyServer proxy) {
        return ((DefaultHttpProxyServer) proxy).outlierDetector.upstreams();
    }

    /** What every look at the HTTP/2 connections to servers needs. */
    public static ReentrantLock http2Lock(HttpProxyServer proxy) {
        return ((DefaultHttpProxyServer) proxy).http2Origins.lock;
    }

    /** What a stream on the only HTTP/2 connection to a server is reserved with. */
    public static ReentrantLock http2StreamsLock(HttpProxyServer proxy) {
        return ((DefaultHttpProxyServer) proxy).http2Origins.connections().getFirst().stateLock;
    }

    /** What a stream on the only HTTP/3 connection to a server needs, before it is opened. */
    public static ReentrantLock http3StreamsLock(HttpProxyServer proxy) {
        return ((DefaultHttpProxyServer) proxy).http3Origins.connections().getFirst().stateLock;
    }

    /** How many HTTP/2 connections to servers requests can find, ended or not. */
    public static int http2Listed(HttpProxyServer proxy) {
        return ((DefaultHttpProxyServer) proxy).http2Origins.connections().size();
    }

    /** Runs {@code then} whenever a request's wait for a stream on an HTTP/3 connection has ended by itself; null for no more. */
    public static void onHttp3StreamWaited(Runnable then) {
        Http3UpstreamConnection.waited = then;
    }
}

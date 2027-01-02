package org.microproxy.impl;

import java.util.HashSet;
import java.util.Set;
import java.util.stream.Stream;
import org.microproxy.HttpProxyServer;

/** A running proxy's HTTP/2 upstream connections, for the tests of {@code org.microproxy}. */
public final class Http2OriginsProbe {

    private Http2OriginsProbe() {}

    /** How many of the proxy's HTTP/2 connections to servers are being made now. */
    public static int claims(HttpProxyServer proxy) {
        return ((DefaultHttpProxyServer) proxy).http2Origins.claims();
    }

    /** The threads that read or close HTTP/2 connections to servers and chained proxies now. */
    public static Set<Thread> closing(HttpProxyServer proxy) {
        Set<Thread> all = new HashSet<>();
        origins(proxy).forEach(o -> all.addAll(o.closing.now()));
        return all;
    }

    /** Whether the proxy, stopping, has closed its HTTP/2 connections to servers. */
    public static boolean closed(HttpProxyServer proxy) {
        return ((DefaultHttpProxyServer) proxy).http2Origins.isClosed();
    }

    /** Whether the proxy, stopping, waits for {@link #closing}. */
    public static boolean closingAwaited(HttpProxyServer proxy) {
        return origins(proxy).anyMatch(o -> o.closing.awaited());
    }

    /** Has the proxy know of a thread like a connection's reader, which the result starts, and which runs {@code action}. */
    public static Runnable aboutToStart(HttpProxyServer proxy, Runnable action) {
        ClosingThreads closing = ((DefaultHttpProxyServer) proxy).http2Origins.closing;
        Thread thread = Thread.ofVirtual().unstarted(() -> {
            action.run();
            closing.remove(Thread.currentThread());
        });
        closing.add(thread);
        return thread::start;
    }

    private static Stream<Http2Origins> origins(HttpProxyServer proxy) {
        DefaultHttpProxyServer p = (DefaultHttpProxyServer) proxy;
        return Stream.of(p.http2Origins, p.http2Proxies);
    }

    /** How many HTTP/2 connections to servers and chained proxies take requests now. */
    public static int open(HttpProxyServer proxy) {
        return origins(proxy).mapToInt(o -> o.connections().size()).sum();
    }

    /** How many streams those have for requests, open or about to be. */
    public static int streams(HttpProxyServer proxy) {
        return origins(proxy).flatMap(o -> o.connections().stream()).mapToInt(c -> c.streamCount()).sum();
    }

    /** Has the proxy measure by {@code clock} how long ago a limit interrupted the making of a shared connection. */
    public static void clock(HttpProxyServer proxy, java.util.function.LongSupplier clock) {
        origins(proxy).forEach(o -> o.clock = clock);
        Http3Origins http3 = ((DefaultHttpProxyServer) proxy).http3Origins;
        if (http3 != null) http3.clock = clock;
    }

    /** How many requests wait for an HTTP/2 connection to a server that another request makes. */
    public static int waiting(HttpProxyServer proxy) {
        return ((DefaultHttpProxyServer) proxy).http2Origins.waiting();
    }

    /** How many requests wait for a place among the shared pool's connections. */
    public static int waitingForAPlace(HttpProxyServer proxy) {
        return ((DefaultHttpProxyServer) proxy).pool.waiting();
    }

    /** How many requests in progress count against the circuit breakers of {@code hostAndPort}, reached directly. */
    public static int directRequests(HttpProxyServer proxy, String hostAndPort) {
        return ((DefaultHttpProxyServer) proxy).circuitBreakers.inUse(UpstreamCircuitBreakers.Resource.REQUESTS, null,
                hostAndPort);
    }

    /** Takes a stream on the only HTTP/2 connection to a server, as a request that has found it does; says whether it had one. */
    public static java.util.function.BooleanSupplier stream(HttpProxyServer proxy) {
        Http2UpstreamConnection c = ((DefaultHttpProxyServer) proxy).http2Origins.connections().getFirst();
        return () -> c.reserve(false, false, "", null) != null;
    }
}

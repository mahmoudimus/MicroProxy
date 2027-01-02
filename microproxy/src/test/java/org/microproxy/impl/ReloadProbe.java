package org.microproxy.impl;

import java.util.concurrent.atomic.AtomicBoolean;

/** Lets tests reload at the worst moment. */
public final class ReloadProbe {

    private ReloadProbe() {}

    public static long version(org.microproxy.HttpProxyServer proxy) {
        return ((DefaultHttpProxyServer) proxy).version();
    }

    public static org.microproxy.ProxyAuthenticator authenticator(org.microproxy.HttpProxyServer proxy) {
        return ((DefaultHttpProxyServer) proxy).live().proxyAuthenticator;
    }

    public static boolean allowsTrace(org.microproxy.HttpProxyServer proxy) {
        return ((DefaultHttpProxyServer) proxy).live().allowTrace;
    }

    /** The requests in progress that {@code cluster} has counted for its member {@code hostAndPort}. */
    public static int active(org.microproxy.HttpProxyServer proxy, String cluster, String hostAndPort) {
        return ((DefaultHttpProxyServer) proxy).live().routes.cluster(cluster).members().stream()
                .filter(m -> m.key().equals(hostAndPort)).findFirst().orElseThrow().active().get();
    }

    public static java.util.List<Long> throttle(org.microproxy.HttpProxyServer proxy) {
        DefaultHttpProxyServer server = (DefaultHttpProxyServer) proxy;
        return java.util.List.of(server.readLimiter.rate(), server.writeLimiter.rate());
    }

    /** The requests that wait for a place in the pool of connections to servers. */
    public static int waitingForAConnection(org.microproxy.HttpProxyServer proxy) {
        return ((DefaultHttpProxyServer) proxy).pool.waiting();
    }

    /** The requests that wait for an HTTP/2 connection that another one makes. */
    public static int waitingForASharedConnection(org.microproxy.HttpProxyServer proxy) {
        return ((DefaultHttpProxyServer) proxy).http2Origins.waiting();
    }

    /** Whether {@code b} allows TRACE, its connect timeout and its throttle. */
    public static String seen(org.microproxy.HttpProxyServerBootstrap b) {
        DefaultHttpProxyServerBootstrap d = (DefaultHttpProxyServerBootstrap) b;
        return d.allowTrace + " " + d.connectTimeoutMs + " " + d.readThrottleBytesPerSecond + " " + d.writeThrottleBytesPerSecond;
    }

    /** The open HTTP/3 connections to servers that requests share. */
    public static int sharedHttp3Connections(org.microproxy.HttpProxyServer proxy) {
        return ((DefaultHttpProxyServer) proxy).http3Origins.connections().size();
    }

    /** Has {@code act} run once, as an HTTP/3 connection to a server has started and nobody can find it yet. */
    public static AutoCloseable asHttp3Starts(Runnable act) {
        AtomicBoolean once = new AtomicBoolean();
        Http3Origins.made = c -> {
            if (once.compareAndSet(false, true)) act.run();
        };
        return () -> Http3Origins.made = null;
    }

    /** Has {@code act} run once, as a request has an HTTP/3 connection to a server and is about to open its stream there. */
    public static AutoCloseable asHttp3IsFound(Runnable act) {
        AtomicBoolean once = new AtomicBoolean();
        Http3Origins.found = c -> {
            if (once.compareAndSet(false, true)) act.run();
        };
        return () -> Http3Origins.found = null;
    }

    /** The idle and the connect timeout of {@code b}, in milliseconds. */
    public static long[] timeouts(org.microproxy.HttpProxyServerBootstrap b) {
        DefaultHttpProxyServerBootstrap d = (DefaultHttpProxyServerBootstrap) b;
        return new long[] {d.idleConnectionTimeout.toMillis(), d.connectTimeoutMs};
    }

    /** How many JWT providers of the settings in use have their keys fetched. */
    public static long keysFetched(org.microproxy.HttpProxyServer proxy) {
        JwtAuthentication jwt = ((DefaultHttpProxyServer) proxy).live().jwt;
        return jwt == null || !jwt.fetches() ? 0 : 1;
    }

    /** Has the keys of a JWT provider in use fetched now, as they are from time to time. */
    public static java.util.concurrent.CompletableFuture<Void> fetchKeys(org.microproxy.HttpProxyServer proxy, String provider) {
        return ((DefaultHttpProxyServer) proxy).live().jwt.fetch(provider);
    }

    /** The settings in use, for whoever wants to know when they are gone. */
    public static Object state(org.microproxy.HttpProxyServer proxy) {
        return ((DefaultHttpProxyServer) proxy).live();
    }

    /** What would be judged again by a reload now. */
    public static int held(org.microproxy.HttpProxyServer proxy) {
        return ((DefaultHttpProxyServer) proxy).held.size();
    }

    /** Whether the destination rules in use refuse {@code address}, though it is no internal one. */
    public static boolean denies(org.microproxy.HttpProxyServer proxy, String address) throws java.io.IOException {
        return !((DefaultHttpProxyServer) proxy).live().destinations.check(null, java.net.InetAddress.getByName(address)).allowed();
    }

    public static int checksScheduled(org.microproxy.HttpProxyServer proxy) {
        return ((DefaultHttpProxyServer) proxy).clusterHealth.scheduled();
    }

    public static int lookupsScheduled(org.microproxy.HttpProxyServer proxy) {
        return ((DefaultHttpProxyServer) proxy).clusterDns.scheduled();
    }

    /** Whether {@code host:port} is one of the operator's own destinations by the settings in use. */
    public static boolean operators(org.microproxy.HttpProxyServer proxy, String host, int port) {
        return ((DefaultHttpProxyServer) proxy).destinations.operator(host, port) != ScopedState.Within.HERE;
    }

    /** How many questions the authenticator in use has been asked about clients that another had let in. */
    public static int loginsAskedAgain(org.microproxy.HttpProxyServer proxy) {
        return ((DefaultHttpProxyServer) proxy).live().loginsAgain.asked();
    }

    /** Has {@code act} run once, as an exchange has been judged for {@code step}, and holds nothing by it yet. */
    public static AutoCloseable asItWasJudged(String step, Runnable act) {
        AtomicBoolean once = new AtomicBoolean();
        ClientConnection.judged = s -> {
            if (s.equals(step) && once.compareAndSet(false, true)) act.run();
        };
        return () -> ClientConnection.judged = null;
    }
}

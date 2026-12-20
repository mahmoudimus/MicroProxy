package org.microproxy.impl;

import java.util.ArrayList;
import java.util.List;
import org.microproxy.HttpProxyServer;

/** Test access to a proxy's active health checks ({@link ClusterHealth}). */
public final class ClusterHealthProbe {

    private ClusterHealthProbe() {}

    private static ClusterHealth.Target target(HttpProxyServer proxy, String cluster) {
        ClusterHealth health = ((DefaultHttpProxyServer) proxy).clusterHealth;
        ClusterHealth.Target t = health == null ? null : health.target(cluster);
        if (t == null) throw new IllegalArgumentException("no health check for the cluster " + cluster);
        return t;
    }

    /** Checks each of {@code cluster}'s members once, now, on the calling thread. */
    public static void checkAll(HttpProxyServer proxy, String cluster) {
        ClusterHealth health = ((DefaultHttpProxyServer) proxy).clusterHealth;
        ClusterHealth.Target t = target(proxy, cluster);
        for (ClusterBalancer.Member m : t.balancer.members()) health.check(t, m);
    }

    /** {@code cluster}'s members' health flags, in their order, separated by spaces. */
    public static String flags(HttpProxyServer proxy, String cluster) {
        List<String> flags = new ArrayList<>();
        for (ClusterBalancer.Member m : target(proxy, cluster).balancer.members()) flags.add(m.health().flags());
        return String.join(" ", flags);
    }

    /**
     * The server {@code bootstrap} starts, not started yet: {@link #start} starts it, and the test
     * may look at it meanwhile.
     */
    public static HttpProxyServer unstarted(org.microproxy.HttpProxyServerBootstrap bootstrap) {
        DefaultHttpProxyServerBootstrap config = ((DefaultHttpProxyServerBootstrap) bootstrap).copy();
        config.agentDefaults();
        return new DefaultHttpProxyServer(config);
    }

    /** Has a server {@link #unstarted} gave wait for its first checks as long as they take, not 5 seconds. */
    public static void waitForTheFirstChecks(HttpProxyServer proxy) {
        ((DefaultHttpProxyServer) proxy).clusterHealth.firstRoundWait = java.time.Duration.ofDays(1);
    }

    /** Starts a server {@link #unstarted} gave, on the calling thread, as its bootstrap would. */
    public static void start(HttpProxyServer proxy) {
        ((DefaultHttpProxyServer) proxy).start();
    }

    /** Whether the proxy's HTTP/3 listener takes connections. */
    public static boolean http3Accepting(HttpProxyServer proxy) {
        return ((DefaultHttpProxyServer) proxy).http3Accepting();
    }

    /** The UDP address of the proxy's HTTP/3 listener, once bound; null before. */
    public static java.net.InetSocketAddress http3Address(HttpProxyServer proxy) {
        return ((DefaultHttpProxyServer) proxy).http3Address();
    }

    /** Why the last check of {@code cluster}'s member {@code i} failed; null if it passed. */
    public static String lastFailure(HttpProxyServer proxy, String cluster, int i) {
        return target(proxy, cluster).balancer.members().get(i).health().lastFailure;
    }
}

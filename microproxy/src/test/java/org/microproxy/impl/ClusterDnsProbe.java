package org.microproxy.impl;

import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;
import org.microproxy.HttpProxyServer;
import org.microproxy.HttpProxyServerBootstrap;
import org.microproxy.ReverseProxyMode;

/** A running proxy's strict DNS clusters, for the tests of {@code org.microproxy}. */
public final class ClusterDnsProbe {

    private ClusterDnsProbe() {}

    /** What the test's names answer. */
    @FunctionalInterface
    public interface Answers {
        /** The addresses of {@code name}. */
        List<InetAddress> of(String name) throws UnknownHostException;
    }

    /** {@code bootstrap}, whose strict DNS clusters look their names up in {@code answers}. */
    public static HttpProxyServerBootstrap lookingUp(HttpProxyServerBootstrap bootstrap, Answers answers) {
        ((DefaultHttpProxyServerBootstrap) bootstrap).clusterLookup = answers::of;
        return bootstrap;
    }

    private static DefaultHttpProxyServer server(HttpProxyServer proxy) {
        return (DefaultHttpProxyServer) proxy;
    }

    /** Looks {@code cluster}'s names up now, on the calling thread. */
    public static void refresh(HttpProxyServer proxy, String cluster) {
        ClusterDns dns = server(proxy).clusterDns;
        if (!dns.refresh(dns.target(cluster))) throw new IllegalStateException("a lookup of " + cluster + " is in progress");
    }

    /** Runs {@code hook} once each change of members is made, before its retirement (null: none). */
    public static void changed(Runnable hook) {
        ClusterDns.changed = hook;
    }

    /** Has {@code hook} run once, as a lookup's answers have been judged, before they are the cluster's members. */
    public static AutoCloseable judgedOnce(Runnable hook) {
        java.util.concurrent.atomic.AtomicBoolean once = new java.util.concurrent.atomic.AtomicBoolean();
        ClusterDns.judged = () -> {
            if (once.compareAndSet(false, true)) hook.run();
        };
        return () -> ClusterDns.judged = null;
    }

    /** {@code cluster}'s members, as {@code host:port}. */
    public static List<String> members(HttpProxyServer proxy, String cluster) {
        return server(proxy).live().routes.cluster(cluster).hostsAndPorts();
    }

    /** Why {@code cluster}'s last lookup failed; null if it did not. */
    public static String lastError(HttpProxyServer proxy, String cluster) {
        return server(proxy).clusterDns.target(cluster).lastError();
    }

    /**
     * Makes {@code address:port} the one member of {@code cluster}, as {@code name} answered it
     * (null for a literal endpoint), with no lookup and so no judgement: as if it had been judged
     * when the policy allowed it.
     */
    public static void member(HttpProxyServer proxy, String cluster, String address, String name, int port) {
        ClusterBalancer b = server(proxy).live().routes.cluster(cluster);
        b.replace(List.of(new ClusterBalancer.Member(new ReverseProxyMode(b.cluster().scheme(), address, port), name, 1,
                new AtomicInteger())));
    }
}

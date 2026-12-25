package org.microproxy.impl;

import org.microproxy.HttpProxyServer;

/** A running proxy's clusters, for the tests of {@code org.microproxy}. */
public final class RouteTableProbe {

    private RouteTableProbe() {}

    /** How many requests {@code cluster}'s endpoints have in progress, in their order. */
    public static java.util.List<Integer> active(HttpProxyServer proxy, String cluster) {
        ClusterBalancer b = ((DefaultHttpProxyServer) proxy).live().routes.cluster(cluster);
        return java.util.stream.IntStream.range(0, b.hostsAndPorts().size()).mapToObj(b::active).toList();
    }
}

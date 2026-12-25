package org.microproxy.impl;

import java.util.function.LongSupplier;
import org.microproxy.ChainedProxy;
import org.microproxy.HttpProxyServer;

/** A running proxy's outlier detection, for the tests of {@code org.microproxy}. */
public final class OutlierDetectionProbe {

    private OutlierDetectionProbe() {}

    /** Makes the proxy's outlier detection tell the time by {@code nanoTime} ({@link System#nanoTime()} units). */
    public static void clock(HttpProxyServer proxy, LongSupplier nanoTime) {
        ((DefaultHttpProxyServer) proxy).outlierDetector.clock(nanoTime);
    }

    /** Whether the upstream through {@code via} (null for none) to {@code hostAndPort} is ejected now. */
    public static boolean ejected(HttpProxyServer proxy, ChainedProxy via, String hostAndPort) {
        return ((DefaultHttpProxyServer) proxy).outlierDetector.ejected(via, hostAndPort);
    }

    /**
     * Counts {@code status} as an exchange's result with the upstream through {@code via} (null for
     * none) to {@code hostAndPort}, the request's routes being {@code route}.
     */
    public static void result(HttpProxyServer proxy, ChainedProxy via, String hostAndPort, int status,
            java.util.List<ChainedProxy> route) {
        ((DefaultHttpProxyServer) proxy).outlierDetector.result(via, hostAndPort, status, () -> route);
    }

    /**
     * How many results outlier detection has counted for {@code member}, one of {@code routes}, in
     * the group of those routes this interval (0 without such a group).
     */
    public static long groupRequests(HttpProxyServer proxy, java.util.List<ChainedProxy> routes, ChainedProxy member) {
        OutlierDetector d = ((DefaultHttpProxyServer) proxy).outlierDetector;
        OutlierDetector.RouteGroup given = d.routeGroup(routes);
        OutlierDetector.Group group = given == null ? null : d.group(given.id());
        Integer index = group == null ? null : group.index.get(given.keyOf(member));
        return index == null ? 0 : group.requests.get(index);
    }

    /** What every group has counted this interval, for a test's message: each member's key, failures and requests. */
    public static String counts(HttpProxyServer proxy) {
        StringBuilder sb = new StringBuilder();
        for (OutlierDetector.Group g : ((DefaultHttpProxyServer) proxy).outlierDetector.groupsNow()) {
            sb.append(sb.isEmpty() ? "" : "; ");
            for (int i = 0; i < g.keys.length; i++) {
                sb.append(i == 0 ? "" : ", ").append(g.keys[i]).append(' ').append(g.failures.get(i)).append('/')
                        .append(g.requests.get(i));
            }
        }
        return sb.isEmpty() ? "no group" : sb.toString();
    }

    /** Whether the proxy has outlier detection at all. */
    public static boolean enabled(HttpProxyServer proxy) {
        return ((DefaultHttpProxyServer) proxy).outlierDetector != null;
    }

    /** Has {@code proxy} count {@code times} failed connections of the chained proxy {@code via}. */
    public static void fail(HttpProxyServer proxy, ChainedProxy via, String hostAndPort, int times) {
        OutlierDetector outliers = ((DefaultHttpProxyServer) proxy).outlierDetector;
        for (int i = 0; i < times; i++) outliers.result(via, hostAndPort, 503, () -> null);
    }
}

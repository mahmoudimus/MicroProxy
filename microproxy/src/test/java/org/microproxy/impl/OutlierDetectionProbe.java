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

    /** Whether the proxy has outlier detection at all. */
    public static boolean enabled(HttpProxyServer proxy) {
        return ((DefaultHttpProxyServer) proxy).outlierDetector != null;
    }
}

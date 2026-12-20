package org.microproxy.impl;

import java.util.function.LongConsumer;
import org.microproxy.HttpProxyServer;

/** A running proxy's backoff waits, for the tests of {@code org.microproxy}. */
public final class BackoffProbe {

    private BackoffProbe() {}

    /** Has {@code sleeper} wait each backoff wait, in nanoseconds, instead of the proxy. */
    public static void sleeper(HttpProxyServer proxy, LongConsumer sleeper) {
        ((DefaultHttpProxyServer) proxy).backoffSleeper = sleeper;
    }
}

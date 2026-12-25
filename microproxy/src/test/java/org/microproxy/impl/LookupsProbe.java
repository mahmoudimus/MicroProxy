package org.microproxy.impl;

import java.net.InetAddress;
import java.time.Duration;
import java.util.List;
import org.microproxy.HttpProxyServer;

/** The bounds of a running proxy's name lookups, for the tests of {@code org.microproxy}. */
public final class LookupsProbe {

    private LookupsProbe() {}

    private static TimedLookups lookups(HttpProxyServer proxy) {
        return ((DefaultHttpProxyServer) proxy).lookups;
    }

    /** How long a request waits for a name, and how long a name that had no answer is left alone. */
    public static void times(HttpProxyServer proxy, Duration limit, Duration again) {
        lookups(proxy).limitNanos = limit.toNanos();
        lookups(proxy).againNanos = again.toNanos();
    }

    /** How many lookups may run at once, and how many may run or wait: clients' and, apart, the configuration's. */
    public static void bounds(HttpProxyServer proxy, int running, int pending) {
        TimedLookups.Bound any = new TimedLookups.Bound(1000, 1000);
        TimedLookups.Bound bound = new TimedLookups.Bound(running, pending);
        lookups(proxy).bounds = new TimedLookups.Bounds(any, List.of(any, any), bound, bound);
    }

    /** The bounds of lookups for names of the configuration. */
    public static void configuredBounds(HttpProxyServer proxy, int running, int pending) {
        TimedLookups.Bounds b = lookups(proxy).bounds;
        lookups(proxy).bounds = new TimedLookups.Bounds(b.client(), b.networks(), b.clients(),
                new TimedLookups.Bound(running, pending));
    }

    /** The bounds a proxy has by default. */
    public static void defaultBounds(HttpProxyServer proxy) {
        lookups(proxy).bounds = TimedLookups.Bounds.DEFAULT;
    }

    /** For whom names are being looked up: a user, an address, {@code configured}, or {@code nobody} known. */
    public static List<String> askers(HttpProxyServer proxy) {
        return lookups(proxy).clients().stream().map(TimedLookups.Asker::id).map(id ->
                id instanceof InetAddress a ? a.getHostAddress() : id instanceof String s ? s : "nobody").toList();
    }
}

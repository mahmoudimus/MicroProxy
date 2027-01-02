package org.microproxy.impl;

import org.microproxy.HttpProxyServer;

/** Has a proxy's checks of its chained proxies begin, and tells when none runs. */
public final class ChainedProxyHealthProbe {

    private ChainedProxyHealthProbe() {}

    /** Begins a check of every chained proxy of {@code proxy}. */
    public static void begin(HttpProxyServer proxy) {
        ChainedProxyHealth health = ((DefaultHttpProxyServer) proxy).chainedProxyHealth;
        health.proxies().forEach(health::begin);
    }

    /**
     * {@return the password that the one proxy is checked with at the moment that {@code change} puts settings in use, as
     * whoever sees those settings finds it}
     */
    public static String loginWhenInUse(HttpProxyServer proxy, Runnable change) throws InterruptedException {
        DefaultHttpProxyServer server = (DefaultHttpProxyServer) proxy;
        LiveSettings before = server.live();
        ChainedProxyHealth.Checked checked = server.chainedProxyHealth.proxies().iterator().next();
        // (Held so that the change stands still between the two, if it does not do them together.)
        checked.lock.lock();
        Thread changing = new Thread(change);
        try {
            changing.start();
            while (changing.isAlive() && !checked.lock.hasQueuedThread(changing)) Thread.sleep(1);
            if (server.live() != before) return checked.proxy().getPassword();
        } finally {
            checked.lock.unlock();
        }
        changing.join();
        return checked.proxy().getPassword();
    }

    /** {@return the password that requests give the one proxy, by the settings in use} */
    public static String loginOfRequests(HttpProxyServer proxy) {
        return ((org.microproxy.UpstreamProxyManager) ((DefaultHttpProxyServer) proxy).live().config.chainProxyManager).proxies().iterator().next().getPassword();
    }

    /** {@return whether no check of {@code proxy}'s is in progress} */
    public static boolean idle(HttpProxyServer proxy) {
        ChainedProxyHealth health = ((DefaultHttpProxyServer) proxy).chainedProxyHealth;
        return health.running.isEmpty() && health.room.availablePermits() == ChainedProxyHealth.MAX_CHECKS;
    }
}

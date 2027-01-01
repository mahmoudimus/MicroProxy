package org.microproxy.impl;

import java.util.Properties;
import java.util.Set;
import org.microproxy.HttpProxyServer;
import org.microproxy.HttpProxyServerBootstrap;

/** The reloads of a configuration file, for tests. */
public final class ConfigReloadProbe {

    private ConfigReloadProbe() {}

    /** Has {@code act} run each time a file has been read, before it is looked at again. */
    public static AutoCloseable asItIsRead(Runnable act) {
        ConfigReloader.fileRead = act;
        return () -> ConfigReloader.fileRead = null;
    }

    /** Has {@code act} run each time the settings of a reload are made, before they are taken. */
    public static AutoCloseable asItIsPrepared(Runnable act) {
        ConfigReloader.prepared = act;
        return () -> ConfigReloader.prepared = null;
    }

    /** Has {@code act} run after each look at a watched file. */
    public static AutoCloseable asItIsLookedAt(Runnable act) {
        ConfigReloader.looked = act;
        return () -> ConfigReloader.looked = null;
    }

    public static AutoCloseable looksEvery(long millis) {
        ConfigReloader.lookMillis = millis;
        return () -> ConfigReloader.lookMillis = 1000;
    }

    /** Has what was refused said again every so many milliseconds. */
    public static AutoCloseable remindsEvery(long millis) {
        ConfigReloader.remindMillis = millis;
        return () -> ConfigReloader.remindMillis = 600_000;
    }

    public static ConfigReloader of(HttpProxyServer proxy) {
        return ((DefaultHttpProxyServer) proxy).configReloader();
    }

    public static int turns(HttpProxyServer proxy) {
        return of(proxy).turns();
    }

    public static boolean live(String key) {
        return ConfigReloader.live(key);
    }

    public static boolean known(String key) {
        return ConfigReloader.known(key);
    }

    public static Set<String> restartKeys() {
        return ConfigReloader.RESTART_KEYS;
    }

    public static Set<String> liveKeys() {
        return ConfigReloader.LIVE_KEYS;
    }

    public static HttpProxyServerBootstrap parse(Properties p) {
        return DefaultHttpProxyServerBootstrap.fromProperties(p);
    }

    /** The settings a reload can change in which the two differ. */
    public static Set<String> differing(HttpProxyServerBootstrap a, HttpProxyServerBootstrap b) {
        return LiveFields.differing((DefaultHttpProxyServerBootstrap) a, (DefaultHttpProxyServerBootstrap) b);
    }
}

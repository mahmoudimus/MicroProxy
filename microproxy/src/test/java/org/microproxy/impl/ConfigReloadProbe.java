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

    /** Has {@code act} run each time the files with logins have been read, before they are looked at again. */
    public static AutoCloseable asLoginsAreRead(Runnable act) {
        ConfigReloader.loginsRead = act;
        return () -> ConfigReloader.loginsRead = null;
    }

    /** Has {@code act} run each time the settings of a reload are made, before they are taken. */
    public static AutoCloseable asItIsPrepared(Runnable act) {
        ConfigReloader.prepared = act;
        return () -> ConfigReloader.prepared = null;
    }

    /** Has {@code act} run after each look at a watched file, or nothing for null; what was run before is returned. */
    public static Runnable looked(Runnable act) {
        Runnable before = ConfigReloader.looked;
        ConfigReloader.looked = act;
        return before;
    }

    /** Has {@code act} run each time it is about to be logged what became of a reload. */
    public static AutoCloseable asItIsTold(Runnable act) {
        ConfigReloader.told = act;
        return () -> ConfigReloader.told = null;
    }

    /** Has {@code act} run each time the thread of a reload is about to be made. */
    public static AutoCloseable asAReloadBegins(Runnable act) {
        ConfigReloader.starts = act;
        return () -> ConfigReloader.starts = null;
    }

    /** Has {@code act} run after each look at a watched file. */
    public static AutoCloseable asItIsLookedAt(Runnable act) {
        ConfigReloader.looked = act;
        return () -> ConfigReloader.looked = null;
    }

    /** Has {@code act} run each time a file has been looked at, before anything more is done with it. */
    public static AutoCloseable asAFileIsLookedAt(Runnable act) {
        ConfigReloader.lookedAt = f -> act.run();
        return () -> ConfigReloader.lookedAt = null;
    }

    /** Has {@code act} run, with its name, each time a reload has looked at a file, before anything more is done with it. */
    public static AutoCloseable asAReloadLooksAt(java.util.function.Consumer<String> act) {
        ConfigReloader.lookedAt = f -> {
            if (Thread.currentThread().getName().equals("microproxy-reload")) act.accept(f.getFileName().toString());
        };
        return () -> ConfigReloader.lookedAt = null;
    }

    /** As {@link #asAReloadLooksAt}, of the watcher. */
    public static AutoCloseable asAWatcherLooksAt(java.util.function.Consumer<String> act) {
        ConfigReloader.lookedAt = f -> {
            if (Thread.currentThread().getName().equals("microproxy-config-watch")) act.accept(f.getFileName().toString());
        };
        return () -> ConfigReloader.lookedAt = null;
    }

    /** Run with the name of each file that is about to be read. */
    public interface Reads {
        void of(String name) throws java.io.IOException;
    }

    public static AutoCloseable asAReloadReads(Reads act) {
        ConfigReloader.opened = f -> act.of(f.getFileName().toString());
        return () -> ConfigReloader.opened = null;
    }

    /** Has {@code act} run once, as it is known where a file called {@code name} is and nothing else of it. */
    public static AutoCloseable asItIsFound(String name, Reads act) {
        java.util.concurrent.atomic.AtomicBoolean once = new java.util.concurrent.atomic.AtomicBoolean(true);
        ConfigReloader.found = f -> {
            if (f.getFileName().toString().equals(name) && once.getAndSet(false)) act.of(name);
        };
        return () -> ConfigReloader.found = null;
    }

    /** Has the next read of a file called {@code name} fail. */
    public static AutoCloseable failsToRead(String name) {
        java.util.concurrent.atomic.AtomicBoolean once = new java.util.concurrent.atomic.AtomicBoolean(true);
        ConfigReloader.opened = f -> {
            if (f.getFileName().toString().equals(name) && once.getAndSet(false)) throw new java.io.IOException("for a test");
        };
        return () -> ConfigReloader.opened = null;
    }

    /** Whether the keys in use are those that {@code file} has. */
    public static boolean usesKeysOf(HttpProxyServer proxy, java.nio.file.Path file) {
        JwtAuthentication now = ((DefaultHttpProxyServer) proxy).live().jwt;
        return now != null && now.files().containsValue(JwtAuthentication.digest(file));
    }

    public static long attempts(HttpProxyServer proxy) {
        return of(proxy).attempts();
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

    public static boolean pending(HttpProxyServer proxy) {
        return of(proxy).pending();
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

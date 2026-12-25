package org.microproxy.impl;

import java.lang.System.Logger;
import java.lang.System.Logger.Level;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.TimeUnit;
import java.util.function.LongSupplier;

/**
 * Logs failures that a client can cause as often as it likes: at most one line per interval for each
 * key, which says how many were left out before it. Those left out are logged at {@code DEBUG}, without
 * a stack trace; the stats count them all.
 */
public final class FailureLog {

    private static final long INTERVAL_NANOS = TimeUnit.SECONDS.toNanos(10);

    private final Map<String, Entry> entries = new ConcurrentHashMap<>();
    private final LongSupplier clock;

    /** What became of one key's failures. Guarded by itself. */
    private static final class Entry {
        boolean logged;
        long at;
        long leftOut;
    }

    /** Creates a log with no failures yet. */
    public FailureLog() {
        this(System::nanoTime);
    }

    FailureLog(LongSupplier clock) {
        this.clock = clock;
    }

    /**
     * Logs a failure as a warning, unless one with {@code key} was logged less than ten seconds ago.
     *
     * @param log where to
     * @param key what failed: a hook and its script, never anything that a client chose
     * @param line the line to log
     * @param e the failure, logged with the line, or null when the line says it all
     */
    public void warn(Logger log, String key, String line, Throwable e) {
        Entry entry = entries.computeIfAbsent(key, k -> new Entry());
        long before;
        synchronized (entry) {
            long now = clock.getAsLong();
            if (entry.logged && now - entry.at < INTERVAL_NANOS) {
                entry.leftOut++;
                before = -1;
            } else {
                before = entry.leftOut;
                entry.logged = true;
                entry.at = now;
                entry.leftOut = 0;
            }
        }
        if (before < 0) {
            log.log(Level.DEBUG, e == null ? line : line + ": " + e);
        } else {
            log.log(Level.WARNING, before == 0 ? line : line + " (" + before + " more since the last line)", e);
        }
    }
}

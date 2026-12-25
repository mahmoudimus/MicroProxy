package org.microproxy.impl;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.util.ArrayList;
import java.util.List;
import java.util.ResourceBundle;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Test;

/** One line per key and interval, and none lost from the count. */
class FailureLogTest {

    private final List<String> lines = new ArrayList<>();
    private final System.Logger logger = new System.Logger() {
        @Override
        public String getName() {
            return "test";
        }

        @Override
        public boolean isLoggable(Level level) {
            return true;
        }

        @Override
        public void log(Level level, ResourceBundle bundle, String msg, Throwable thrown) {
            lines.add(level + " " + msg + (thrown == null ? "" : " + " + thrown.getMessage()));
        }

        @Override
        public void log(Level level, ResourceBundle bundle, String format, Object... params) {
            lines.add(level + " " + format);
        }
    };

    @Test
    void oneLinePerIntervalAndKey() {
        long[] now = {Long.MAX_VALUE - 5}; // (System.nanoTime may wrap)
        FailureLog log = new FailureLog(() -> now[0]);
        Exception e = new Exception("why");
        log.warn(logger, "a", "a failed", e);
        for (int i = 0; i < 3; i++) log.warn(logger, "a", "a failed", e);
        log.warn(logger, "b", "b failed", null);
        assertEquals(List.of("WARNING a failed + why", "WARNING b failed"),
                lines.stream().filter(l -> l.startsWith("W")).toList());
        now[0] += TimeUnit.SECONDS.toNanos(10) - 1;
        log.warn(logger, "a", "a failed", e);
        lines.clear();
        now[0] += 1;
        log.warn(logger, "a", "a failed", e);
        log.warn(logger, "a", "a failed", e);
        assertEquals(List.of("WARNING a failed (4 more since the last line) + why",
                "DEBUG a failed: java.lang.Exception: why"), lines);
        now[0] += TimeUnit.SECONDS.toNanos(20);
        lines.clear();
        log.warn(logger, "a", "a failed", e);
        assertEquals(List.of("WARNING a failed (1 more since the last line) + why"), lines);
    }
}

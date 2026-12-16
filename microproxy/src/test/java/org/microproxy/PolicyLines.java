package org.microproxy;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.logging.Handler;
import java.util.logging.Level;
import java.util.logging.LogRecord;
import java.util.logging.Logger;

/**
 * Captures the proxy's log of policy decisions ({@code policy decision=... kind=... reason=...}),
 * one entry per line, for tests that assert one line per decision. With {@code debug}, the lines of
 * connections the policy let through (DEBUG) are captured too.
 */
public final class PolicyLines implements AutoCloseable {

    /** The logger of {@code org.microproxy.impl.DecisionLog}. */
    public static final String LOGGER = "org.microproxy.impl.DecisionLog";

    private final Logger logger = Logger.getLogger(LOGGER);
    private final Level previousLevel = logger.getLevel();
    private final boolean previousParents = logger.getUseParentHandlers();
    private final List<String> lines = new CopyOnWriteArrayList<>();
    private final Handler handler = new Handler() {
        @Override
        public void publish(LogRecord record) {
            lines.add(record.getMessage());
        }

        @Override
        public void flush() {}

        @Override
        public void close() {}
    };

    public PolicyLines(boolean debug) {
        logger.setLevel(debug ? Level.ALL : Level.INFO);
        handler.setLevel(Level.ALL);
        logger.addHandler(handler);
        logger.setUseParentHandlers(false);
    }

    /** {@return every line captured so far} */
    public List<String> all() {
        return List.copyOf(lines);
    }

    /** {@return the lines that have every one of the {@code key=value} pairs given, such as {@code "reason=loopback"}} */
    public List<String> with(String... pairs) {
        List<String> found = new ArrayList<>();
        for (String line : lines) {
            Map<String, String> f = fields(line);
            boolean all = true;
            for (String pair : pairs) {
                int eq = pair.indexOf('=');
                all &= pair.substring(eq + 1).equals(f.get(pair.substring(0, eq)));
            }
            if (all) found.add(line);
        }
        return found;
    }

    public void clear() {
        lines.clear();
    }

    /** {@return the {@code key=value} pairs of a line} */
    public static Map<String, String> fields(String line) {
        Map<String, String> m = new LinkedHashMap<>();
        int i = line.indexOf(' ');
        while (i >= 0 && i < line.length()) {
            while (i < line.length() && line.charAt(i) == ' ') i++;
            int eq = line.indexOf('=', i);
            if (eq < 0) break;
            String key = line.substring(i, eq);
            StringBuilder v = new StringBuilder();
            int j = eq + 1;
            if (j < line.length() && line.charAt(j) == '"') {
                j++;
                while (j < line.length() && line.charAt(j) != '"') {
                    if (line.charAt(j) == '\\' && j + 1 < line.length()) j++;
                    v.append(line.charAt(j++));
                }
                j++;
            } else {
                while (j < line.length() && line.charAt(j) != ' ') v.append(line.charAt(j++));
            }
            m.put(key, v.toString());
            i = j;
        }
        return m;
    }

    @Override
    public void close() {
        logger.removeHandler(handler);
        logger.setLevel(previousLevel);
        logger.setUseParentHandlers(previousParents);
    }
}

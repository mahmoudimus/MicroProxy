package org.microproxy;

import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.logging.Handler;
import java.util.logging.Level;
import java.util.logging.LogRecord;
import java.util.logging.Logger;

/** What a class logs, at any level, until this is closed. */
final class LogLines implements AutoCloseable {

    private final List<String> lines = new CopyOnWriteArrayList<>();
    private final Logger logger;
    private final Level before;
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

    LogLines(String type) {
        logger = Logger.getLogger(type);
        before = logger.getLevel();
        handler.setLevel(Level.ALL);
        logger.setLevel(Level.ALL);
        logger.addHandler(handler);
    }

    /** The first line with {@code text}, from there on. */
    String await(String text) {
        TestSupport.eventually(text + " in the log", () -> lines.stream().anyMatch(l -> l.contains(text)));
        String line = lines.stream().filter(l -> l.contains(text)).findFirst().orElseThrow();
        return line.substring(line.indexOf(text));
    }

    /** All there has been so far. */
    @Override
    public String toString() {
        return String.join("\n", lines);
    }

    @Override
    public void close() {
        logger.removeHandler(handler);
        logger.setLevel(before);
    }
}

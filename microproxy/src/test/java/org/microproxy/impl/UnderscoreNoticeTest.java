package org.microproxy.impl;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicLong;
import java.util.logging.Handler;
import java.util.logging.Level;
import java.util.logging.LogRecord;
import java.util.logging.Logger;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.microproxy.http.HttpHeaders;

/** Headers that are dropped leave a trace, and clients cannot fill the log with it. */
class UnderscoreNoticeTest {

    private final List<LogRecord> logged = new ArrayList<>();
    private final Logger logger = Logger.getLogger(HeaderNameRules.class.getName());
    private final Handler handler = new Handler() {
        @Override
        public void publish(LogRecord record) {
            if (record.getLevel() == Level.WARNING) logged.add(record);
        }

        @Override
        public void flush() {}

        @Override
        public void close() {}
    };

    @BeforeEach
    void listen() {
        logger.addHandler(handler);
    }

    @AfterEach
    void stop() {
        logger.removeHandler(handler);
    }

    @Test
    void theFirstIsAWarningThatNamesTheOptionAndTheNextOneComesTenMinutesLater() {
        AtomicLong now = new AtomicLong(Long.MAX_VALUE - 5);
        HeaderNameRules.Notice notice = new HeaderNameRules.Notice(now::get);
        HttpHeaders headers = new HttpHeaders();
        headers.add("access_token", "s3cret");
        headers.add("X-Fine", "1");
        for (int i = 0; i < 100; i++) notice.dropped(1, headers);
        assertEquals(1, logged.size());
        String line = logged.getFirst().getMessage();
        assertTrue(line.contains("access_token") && line.contains("--headers-with-underscores allow"), line);
        assertFalse(line.contains("s3cret") || line.contains("X-Fine"), line);
        now.addAndGet(HeaderNameRules.Notice.EVERY_NANOS - 1);
        notice.dropped(1, headers);
        assertEquals(1, logged.size());
        now.addAndGet(1);
        notice.dropped(1, headers);
        assertEquals(2, logged.size());
    }

    @Test
    void whatAClientNamesHasABound() {
        HttpHeaders headers = new HttpHeaders();
        for (int i = 0; i < 100; i++) headers.add("a_" + "x".repeat(1000) + i, "1");
        new HeaderNameRules.Notice(() -> 1).dropped(100, headers);
        assertTrue(logged.getFirst().getMessage().length() < 700, logged.getFirst().getMessage());
    }
}

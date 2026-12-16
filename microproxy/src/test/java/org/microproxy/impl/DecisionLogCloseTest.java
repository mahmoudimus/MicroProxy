package org.microproxy.impl;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.util.List;
import org.junit.jupiter.api.Test;
import org.microproxy.PolicyLines;

/** What {@link DecisionLog#close()} says about the lines the rate limit left out. */
class DecisionLogCloseTest {

    @Test
    void closeSaysWhatWasLeftOutAndLaterDenialsAreAllLogged() {
        DecisionLog log = new DecisionLog(() -> 0L, 2, (delay, task) -> {});
        try (PolicyLines lines = new PolicyLines(false)) {
            for (int i = 0; i < 5; i++) log.denied(DecisionLog.Kind.DESTINATION, "loopback", "before", null);
            assertEquals(2, count(lines.all(), "decision=denied"));
            log.close();
            assertEquals(1, count(lines.all(), "decision=suppressed kind=destination count=3"));
            for (int i = 0; i < 5; i++) log.denied(DecisionLog.Kind.DESTINATION, "loopback", "after", null);
            assertEquals(7, count(lines.all(), "decision=denied"), "nothing would report a suppression after the close");
            assertEquals(1, count(lines.all(), "decision=suppressed"));
        }
    }

    private static long count(List<String> lines, String text) {
        return lines.stream().filter(l -> l.contains(text)).count();
    }
}

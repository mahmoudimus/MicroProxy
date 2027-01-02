package org.microproxy.impl;

import static org.junit.jupiter.api.Assertions.assertThrows;

import java.time.Duration;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.Test;
import org.microproxy.Group;
import org.microproxy.TestSupport;

/** What {@link GroupConnections} does by itself. */
class InboundGroupsWatchTest {

    /** Whatever a look throws, the next one comes. */
    @Test
    void nothingThrownEndsTheWatch() {
        long every = GroupConnections.everyNanos;
        AtomicInteger looks = new AtomicInteger();
        GroupConnections groups = new GroupConnections(() -> {
            looks.incrementAndGet();
            throw new InternalError("for a test");
        });
        GroupRulesProbe.watch(Duration.ofMillis(20), Duration.ofMinutes(10));
        try {
            // (Bound first, and then asked for.)
            assertThrows(InternalError.class, () -> groups.bind(null, new GroupConnections.Named("red.test", false, new Group("red"), null), (g, why) -> { }));
            TestSupport.eventually("more looks", () -> looks.get() > 5);
        } finally {
            groups.stop();
            GroupConnections.everyNanos = every;
        }
    }
}

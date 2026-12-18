package org.microproxy.impl;

import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;

import java.time.Duration;
import org.junit.jupiter.api.Test;

/** A throttled read's wait ends at the deadline its thread reads by ({@link RateLimiter#bound}). */
class RateLimiterDeadlineTest {

    @Test
    void aWaitPastTheDeadlineEndsAtIt() {
        // A byte a second: a megabyte would wait some eleven days without the deadline.
        RateLimiter limiter = new RateLimiter(1);
        assertTimeoutPreemptively(Duration.ofSeconds(30), () -> {
            try (RateLimiter.Bound bound = RateLimiter.bound(System.nanoTime() - 1)) {
                limiter.acquire(1_000_000);
            }
        });
    }
}

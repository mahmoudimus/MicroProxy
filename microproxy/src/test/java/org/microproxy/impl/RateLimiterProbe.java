package org.microproxy.impl;

import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

/** The waits of throttled reads and writes, for the tests of {@code org.microproxy}. */
public final class RateLimiterProbe {

    private RateLimiterProbe() {}

    /** Ends every wait, those in progress too, once {@code over} counts down; null for whole waits again. */
    public static void endWaits(CountDownLatch over) {
        RateLimiter.sleeper = over == null ? TimeUnit.NANOSECONDS::sleep : nanos -> over.await(nanos, TimeUnit.NANOSECONDS);
    }
}

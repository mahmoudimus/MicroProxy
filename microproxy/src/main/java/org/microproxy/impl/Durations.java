package org.microproxy.impl;

import java.time.Duration;

/** Settings that are durations. */
public final class Durations {

    /** As long as anybody waits. {@link Duration#toNanos} fails for what is longer than 292 years. */
    private static final Duration LONGEST = Duration.ofDays(36_500);

    private Durations() {}

    /**
     * {@code d}, or 100 years if that is longer, so that a deadline can be reckoned from it in nanoseconds
     * wherever it is used: while a connection is served there is nobody to tell of a setting too large.
     *
     * @param d a duration, or null
     * @return the duration to use; null for null
     */
    public static Duration capped(Duration d) {
        return d != null && d.compareTo(LONGEST) > 0 ? LONGEST : d;
    }
}

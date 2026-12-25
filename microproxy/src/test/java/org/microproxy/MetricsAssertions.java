package org.microproxy;

import static org.microproxy.TestSupport.eventually;

import org.microproxy.stats.Counter;
import org.microproxy.stats.Gauge;
import org.microproxy.stats.Histogram;
import org.microproxy.stats.Metric;
import org.microproxy.stats.StatsRegistry;

/**
 * Reading metrics in tests: a counter's or gauge's value, a histogram's count. Public for the
 * tests of {@code org.microproxy.impl}.
 */
public final class MetricsAssertions {

    private MetricsAssertions() {}

    /** A counter's or gauge's value, a histogram's count; 0 for a metric not registered. */
    public static long value(StatsRegistry r, String name) {
        Metric m = r.get(name);
        return switch (m) {
            case null -> 0;
            case Counter c -> c.value();
            case Gauge g -> g.value();
            case Histogram h -> h.snapshot().count();
            default -> throw new AssertionError(m);
        };
    }

    /** Waits for the metric {@code name} to be {@code expected}. */
    public static void awaitValue(StatsRegistry r, String name, long expected) {
        await(r, name, " = " + expected, v -> v == expected);
    }

    /** Waits for the metric {@code name} to be at least {@code least}. */
    public static void awaitAtLeast(StatsRegistry r, String name, long least) {
        await(r, name, " >= " + least, v -> v >= least);
    }

    private static void await(StatsRegistry r, String name, String what, java.util.function.LongPredicate done) {
        try {
            eventually(name + what, () -> done.test(value(r, name)));
        } catch (AssertionError e) {
            throw new AssertionError(e.getMessage() + ", but it is " + value(r, name), e);
        }
    }
}

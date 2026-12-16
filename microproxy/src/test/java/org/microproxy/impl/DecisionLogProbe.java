package org.microproxy.impl;

/** Reaches {@link DecisionLog} from {@code org.microproxy} tests. */
public final class DecisionLogProbe {

    private final DecisionLog log;

    public DecisionLogProbe(java.util.function.LongSupplier clock, int linesPerSecond) {
        this.log = new DecisionLog(clock, linesPerSecond);
    }

    /** As above, with a timer that only keeps what it is asked to run, and when: the test runs it when it says so. */
    public DecisionLogProbe(java.util.function.LongSupplier clock, int linesPerSecond, java.util.List<Runnable> tasks,
            java.util.List<Long> delays) {
        this.log = new DecisionLog(clock, linesPerSecond, (delay, task) -> {
            delays.add(delay);
            tasks.add(task);
        });
    }

    /** Logs a denial with more {@code key, value} pairs. */
    public void deny(String kind, String reason, String host, String... extra) {
        log.denied(DecisionLog.Kind.valueOf(kind.toUpperCase(java.util.Locale.ROOT)), reason, host, null, extra);
    }

    /** Logs a denial of {@code kind} ({@code destination}, {@code host}, {@code auth}, ...). */
    public void deny(String kind, String reason, String host) {
        log.denied(DecisionLog.Kind.valueOf(kind.toUpperCase(java.util.Locale.ROOT)), reason, host, null);
    }

    /** {@return how many lines of {@code kind} were written, and how many were suppressed} */
    public long[] lines(String kind) {
        return log.logLines(DecisionLog.Kind.valueOf(kind.toUpperCase(java.util.Locale.ROOT)));
    }
}

package org.microproxy.impl;

import java.io.IOException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import java.util.function.BooleanSupplier;
import java.util.function.LongSupplier;

/**
 * Finds out whose failure it was when a request failed through a chained proxy that had been
 * reached: the proxy's, or its server's. The two look alike, a silence, a close or nonsense, and
 * the client chooses the server. So the proxy is asked something of its own ({@link
 * HealthProbes#answers}): if it answers, it is alive, and the failures that wait for that count for
 * nothing; if not, each counts, as of when it happened, unless the proxy has served a request since.
 *
 * <p>Thread-safe. One check of a proxy is made at a time, on a thread of its own, and its result
 * holds for {@link #HOLDS_NANOS}.
 */
final class ProxyChecks implements AutoCloseable {

    /** How long a proxy may take at most to answer: nothing it is asked for takes it time. */
    private static final int LIMIT_MILLIS = 10_000;
    /** How much longer than its question may take a check is waited for: it runs an operator's code too. */
    private static final int GRACE_MILLIS = 1_000;
    /** How long a check's result holds. */
    static final long HOLDS_NANOS = 5_000_000_000L;
    /** The most proxies whose checks are kept; a failure through another counts for nothing then. */
    static final int MAX_PROXIES = 1024;
    /** The most failures that wait for one check: more than make an ejection. */
    static final int MAX_WAITING = 100;

    /** Asks a proxy whether it is there. */
    @FunctionalInterface
    interface Question {
        /**
         * Whether it answered.
         *
         * @throws IOException if it could not be asked, which says nothing of it
         */
        boolean answered() throws IOException;
    }

    /** Counts one failure. */
    @FunctionalInterface
    interface Count {
        /**
         * @param at when it happened, by the clock
         * @param over whether the proxy has served a request since: it counts no more then
         */
        void failed(long at, BooleanSupplier over);
    }

    /** A failure that waits for a check, and its place among the proxy's failures and successes. */
    private record Waiting(Count count, long at, long place) {}

    private static final class Check {
        final String key;
        Thread thread;
        boolean done;
        boolean answered;
        long doneAt;
        /** How many threads are counting failures by its result: it is not replaced meanwhile, as they look at it. */
        int counting;
        List<Waiting> waiting = new ArrayList<>();
        /** The place of the proxy's last success; 0 for none. */
        volatile long success;

        Check(String key) {
            this.key = key;
        }

        BooleanSupplier over(long place) {
            return () -> success > place;
        }
    }

    private final Map<String, Check> checks = new HashMap<>();
    private final LongSupplier clock;
    private long places;
    private boolean closed;

    ProxyChecks(LongSupplier clock) {
        this.clock = clock;
    }

    /** How long a proxy may take to answer, if connecting to one may take {@code connectMillis}, 0 for no limit. */
    static int limitMillis(int connectMillis) {
        return connectMillis > 0 ? Math.min(connectMillis, LIMIT_MILLIS) : LIMIT_MILLIS;
    }

    /**
     * A request failed through the proxy {@code key}.
     *
     * @param question asks the proxy, within {@code limitMillis}
     * @param count counts the failure, if the proxy does not answer; perhaps on another thread
     */
    void failed(String key, int limitMillis, Question question, Count count) {
        long at = clock.getAsLong();
        Check check;
        long place;
        boolean fresh = false;
        synchronized (this) {
            if (closed) return;
            place = ++places;
            check = checks.get(key);
            if (check != null && expired(check, at)) {
                checks.remove(key);
                check = null;
            }
            if (check == null) {
                if (checks.size() >= MAX_PROXIES) checks.values().removeIf(c -> expired(c, at));
                if (checks.size() >= MAX_PROXIES) return;
                check = new Check(key);
                check.waiting.add(new Waiting(count, at, place));
                checks.put(key, check);
                fresh = true;
            } else if (!check.done) {
                if (check.waiting.size() < MAX_WAITING) check.waiting.add(new Waiting(count, at, place));
                return;
            } else {
                if (check.answered) return;
                check.counting++;
            }
        }
        if (fresh) start(check, limitMillis, question);
        else count(check, List.of(new Waiting(count, at, place)));
    }

    private void start(Check check, int limitMillis, Question question) {
        boolean started = false;
        try {
            // (Nothing of the request's thread goes with it: what it would inherit runs anybody's code.)
            Thread thread = Thread.ofVirtual().name("microproxy-proxy-check").inheritInheritableThreadLocals(false)
                    .unstarted(() -> ask(check, question));
            synchronized (this) {
                check.thread = thread;
            }
            Http2Endpoint.TIMERS.schedule(() -> overdue(check), (long) limitMillis + GRACE_MILLIS, TimeUnit.MILLISECONDS);
            thread.start();
            started = true;
        } finally {
            if (!started) end(check, true, true);
        }
    }

    /** Counts {@code failures} by {@code check}'s result; {@link Check#counting} has been raised for it. */
    private void count(Check check, List<Waiting> failures) {
        try {
            for (Waiting w : failures) w.count.failed(w.at, check.over(w.place));
        } finally {
            synchronized (this) {
                check.counting--;
            }
        }
    }

    /** Whether {@code check}'s result holds no more. (That of one whose thread goes on does: it would only get another.) */
    private static boolean expired(Check check, long now) {
        return check.done && check.thread == null && check.counting == 0 && now - check.doneAt >= HOLDS_NANOS;
    }

    /** The proxy {@code key} has served a request: the failures before it count no more, and it need not be asked about them. */
    void succeeded(String key) {
        synchronized (this) {
            Check check = checks.get(key);
            if (check == null) return;
            check.success = ++places;
            if (!check.done) check.waiting.clear();
            else if (check.thread == null && check.counting == 0) checks.remove(key);
        }
    }

    private void ask(Check check, Question question) {
        // (What fails otherwise says nothing of the proxy.)
        boolean answered = true;
        try {
            boolean over;
            synchronized (this) {
                over = closed;
            }
            if (!over) answered = question.answered();
        } catch (IOException | RuntimeException e) {
            // said by the question
        } finally {
            end(check, answered, true);
        }
    }

    /** A check that has not ended in time, by the operator's code that hangs, say, is over for those that wait for it. */
    private void overdue(Check check) {
        Thread thread;
        synchronized (this) {
            thread = check.done ? null : check.thread;
        }
        if (thread == null) return;
        end(check, true, false);
        thread.interrupt();
    }

    private void end(Check check, boolean answered, boolean byItself) {
        List<Waiting> waiting;
        synchronized (this) {
            if (byItself) check.thread = null;
            if (check.done) return;
            check.done = true;
            check.answered = answered || closed;
            check.doneAt = clock.getAsLong();
            waiting = check.answered ? List.of() : check.waiting;
            check.waiting = List.of();
            check.counting++;
        }
        count(check, waiting);
    }

    /** Ends the checks in progress, which count nothing then. */
    @Override
    public synchronized void close() {
        closed = true;
        for (Check c : checks.values()) {
            if (c.thread != null) c.thread.interrupt();
        }
    }
}

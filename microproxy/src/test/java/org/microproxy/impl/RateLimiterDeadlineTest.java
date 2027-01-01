package org.microproxy.impl;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.net.SocketTimeoutException;
import java.time.Duration;
import org.junit.jupiter.api.Test;

/** A throttled read's or write's wait ends at the deadline its thread has ({@link RateLimiter#bound}). */
class RateLimiterDeadlineTest {

    @Test
    void aWaitPastTheDeadlineEndsAtIt() {
        // A byte a second: a megabyte would wait some eleven days without the deadline.
        RateLimiter limiter = new RateLimiter(1);
        assertTimeoutPreemptively(Duration.ofSeconds(30), () -> {
            try (RateLimiter.Bound bound = RateLimiter.bound(System.nanoTime() - 1)) {
                limiter.acquire(1_000_000, false);
            }
        });
    }

    /** A later deadline inside a sooner one, a per-try timeout's in an exchange's limit, does not put it off. */
    @Test
    void theSoonerOfTwoDeadlinesEndsAWait() {
        RateLimiter limiter = new RateLimiter(1);
        assertTimeoutPreemptively(Duration.ofSeconds(30), () -> {
            long now = System.nanoTime();
            try (RateLimiter.Bound sooner = RateLimiter.bound(now - 1);
                    RateLimiter.Bound later = RateLimiter.bound(now + Duration.ofDays(1).toNanos())) {
                limiter.acquire(1_000_000, false);
            }
        });
    }

    /** What a write that fails at its deadline never sent holds nobody else up; what is written past it does. */
    @Test
    void onlyWhatIsWrittenIsPaidFor() throws IOException {
        java.util.List<Long> waits = new java.util.ArrayList<>();
        RateLimiter.sleeper = waits::add;
        try {
            RateLimiter limiter = new RateLimiter(1);
            try (RateLimiter.Bound bound = RateLimiter.bound(System.nanoTime() - 1)) {
                assertThrows(SocketTimeoutException.class,
                        () -> limiter.wrap(OutputStream.nullOutputStream()).write(new byte[8_192], 0, 8_192));
            }
            limiter.acquire(1, false);
            assertEquals(1, waits.size());
            // (A byte's second, and nothing for the 8192.)
            assertTrue(waits.getFirst() <= Duration.ofSeconds(1).toNanos(), waits::toString);
            try (RateLimiter.Bound bound = RateLimiter.bound(System.nanoTime() - 1)) {
                limiter.wrapShared(OutputStream.nullOutputStream()).write(new byte[8_192], 0, 8_192);
            }
            limiter.acquire(1, false);
            assertTrue(waits.getLast() > Duration.ofSeconds(8_000).toNanos(), waits::toString);
        } finally {
            RateLimiter.sleeper = java.util.concurrent.TimeUnit.NANOSECONDS::sleep;
        }
    }

    /** The sooner of two holds for a turn to write as well. */
    @Test
    void theSoonerOfTwoTurns() {
        long now = System.nanoTime();
        try (RateLimiter.Bound limit = RateLimiter.boundTurns(now)) {
            try (RateLimiter.Bound later = RateLimiter.boundTurns(now + 1_000)) {
                assertEquals(now, RateLimiter.turnBy());
            }
            try (RateLimiter.Bound sooner = RateLimiter.boundTurns(now - 1_000)) {
                assertEquals(now - 1_000, RateLimiter.turnBy());
            }
            assertEquals(now, RateLimiter.turnBy());
        }
        assertEquals(0, RateLimiter.turnBy());
    }

    /** A connection made to the end waits as if there were no deadline around it, which holds again after. */
    @Test
    void noBoundWhileUnbounded() throws IOException {
        long past = System.nanoTime() - 1;
        java.util.List<Long> waits = new java.util.ArrayList<>();
        RateLimiter.sleeper = waits::add;
        try (RateLimiter.Bound limit = RateLimiter.boundTurns(past)) {
            try (RateLimiter.Bound none = RateLimiter.unbounded()) {
                assertEquals(0, RateLimiter.turnBy());
                new RateLimiter(1).wrap(new ByteArrayOutputStream()).write(new byte[10_000], 0, 10_000);
                assertTrue(waits.getLast() > Duration.ofSeconds(9_000).toNanos(), waits::toString);
            }
            assertEquals(past, RateLimiter.turnBy());
        } finally {
            RateLimiter.sleeper = java.util.concurrent.TimeUnit.NANOSECONDS::sleep;
        }
    }

    /** A write that would wait past the deadline fails; on a connection others share it goes on whole. */
    @Test
    void aWritePastTheDeadline() throws IOException {
        RateLimiter limiter = new RateLimiter(1);
        try (RateLimiter.Bound bound = RateLimiter.bound(System.nanoTime() - 1)) {
            ByteArrayOutputStream own = new ByteArrayOutputStream();
            assertThrows(SocketTimeoutException.class, () -> limiter.wrap(own).write(new byte[10_000], 0, 10_000));
            assertEquals(0, own.size());
            ByteArrayOutputStream shared = new ByteArrayOutputStream();
            limiter.wrapShared(shared).write(new byte[10_000], 0, 10_000);
            assertEquals(10_000, shared.size());
        }
    }

    /** What goes at once waits for nothing. What comes after it waits for it as well, for a second of it at most. */
    @Test
    void whatGoesAtOnceIsAccountedFor() throws IOException {
        java.util.List<Long> waits = new java.util.ArrayList<>();
        RateLimiter.sleeper = waits::add;
        try {
            for (int bytes : new int[] {5, 50_000}) {
                waits.clear();
                // (Ten bytes a second: nothing here takes long enough to matter.)
                RateLimiter limiter = new RateLimiter(10);
                ByteArrayOutputStream sent = new ByteArrayOutputStream();
                OutputStream out = limiter.wrapShared(sent);
                try (RateLimiter.Bound now = RateLimiter.atOnce()) {
                    for (int i = 0; i < bytes; i++) out.write(0);
                }
                assertEquals(bytes, sent.size());
                assertTrue(waits.isEmpty(), waits::toString);
                out.write(new byte[1_000]);
                assertEquals(1, waits.size());
                // 100 s of its own, less a burst's 0.1 s.
                long more = waits.getFirst() - Duration.ofMillis(99_900).toNanos();
                long most = Duration.ofMillis(bytes == 5 ? 500 : 1_000).toNanos();
                assertTrue(more <= most, bytes + ": " + more);
                // (Less the time that the loop above took.)
                assertTrue(more > 0, bytes + ": " + more);
            }
        } finally {
            RateLimiter.sleeper = java.util.concurrent.TimeUnit.NANOSECONDS::sleep;
        }
    }

    /** However much goes at once all the time, what waits has half the rate. */
    @Test
    void whatWaitsHasHalfTheRate() throws IOException {
        long[] now = {0};
        RateLimiter.sleeper = nanos -> now[0] += nanos;
        try {
            RateLimiter limiter = new RateLimiter(1_000, () -> now[0]);
            OutputStream out = limiter.wrapShared(OutputStream.nullOutputStream());
            for (int i = 0; i < 1_000; i++) {
                try (RateLimiter.Bound none = RateLimiter.atOnce()) {
                    out.write(new byte[10_000]);
                }
                out.write(new byte[100]);
            }
        } finally {
            RateLimiter.sleeper = java.util.concurrent.TimeUnit.NANOSECONDS::sleep;
        }
        // (100 s alone. What counts of the rest is a second, and half the time: twice the 101 s.)
        assertTrue(now[0] <= Duration.ofSeconds(202).toNanos(), now[0] + " ns");
        assertTrue(now[0] >= Duration.ofSeconds(190).toNanos(), now[0] + " ns: what went at once did not count");
    }
}

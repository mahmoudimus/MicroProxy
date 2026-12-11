package org.microproxy.impl;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Duration;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import org.junit.jupiter.api.Test;

/** The scheduler of client connections' lifetime timers. */
class ConnectionLifetimesTest {

    @Test
    void aTaskRunsOnAVirtualThreadOfItsOwn() throws Exception {
        ConnectionLifetimes lifetimes = new ConnectionLifetimes("lifetimes-test");
        try {
            CountDownLatch ran = new CountDownLatch(1);
            AtomicBoolean virtual = new AtomicBoolean();
            assertNotNull(lifetimes.schedule(() -> {
                virtual.set(Thread.currentThread().isVirtual());
                ran.countDown();
            }, Duration.ZERO));
            assertTrue(ran.await(10, TimeUnit.SECONDS));
            assertTrue(virtual.get(), "not on the scheduler's own thread");
        } finally {
            lifetimes.close();
        }
    }

    @Test
    void closingStopsTheTimersAndRefusesNewOnes() throws Exception {
        ConnectionLifetimes lifetimes = new ConnectionLifetimes("lifetimes-test");
        AtomicBoolean ran = new AtomicBoolean();
        ScheduledFuture<?> pending = lifetimes.schedule(() -> ran.set(true), Duration.ofMillis(200));
        assertNotNull(pending);
        lifetimes.close();
        assertTrue(pending.isCancelled(), "the pending timer will not run");
        assertNull(lifetimes.schedule(() -> ran.set(true), Duration.ZERO), "no timer once closed");
        assertFalse(ran.get());
    }

    @Test
    void aCancelledTimerDoesNotRun() throws Exception {
        ConnectionLifetimes lifetimes = new ConnectionLifetimes("lifetimes-test");
        try {
            AtomicBoolean ran = new AtomicBoolean();
            CountDownLatch later = new CountDownLatch(1);
            ScheduledFuture<?> cancelled = lifetimes.schedule(() -> ran.set(true), Duration.ofMillis(100));
            assertTrue(cancelled.cancel(false));
            lifetimes.schedule(later::countDown, Duration.ofMillis(200));
            assertTrue(later.await(10, TimeUnit.SECONDS));
            assertFalse(ran.get());
        } finally {
            lifetimes.close();
        }
    }

    @Test
    void aDurationTooLongForNanosecondsIsTheLongest() {
        assertEquals(Long.MAX_VALUE, ConnectionLifetimes.nanos(Duration.ofSeconds(Long.MAX_VALUE)));
        assertEquals(0, ConnectionLifetimes.nanos(Duration.ofMillis(-1)));
        assertEquals(5_000_000, ConnectionLifetimes.nanos(Duration.ofMillis(5)));
    }
}

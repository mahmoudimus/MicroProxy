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

    /**
     * A connection that closes as it is told to go away for its age: what ends it later is planned then, on another thread than its
     * own, and does not hold the whole connection until its time is up.
     */
    @Test
    void aConnectionThatClosesAsItsDrainIsPlannedLeavesNone() throws Exception {
        DefaultHttpProxyServer server = (DefaultHttpProxyServer) org.microproxy.TestBootstrap.bootstrap().withPort(0).withHttp2Cleartext(true)
                .onAllProtocols(p -> p.maxConnectionDuration(Duration.ofMillis(200)).drainTimeout(Duration.ofHours(1))).start();
        java.util.concurrent.atomic.AtomicInteger planned = new java.util.concurrent.atomic.AtomicInteger();
        ClientConnection.lifetimePlanned = () -> {
            // (The first is its age, on its own thread.)
            if (planned.incrementAndGet() != 2) return;
            server.connections.forEach(ClientConnection::close);
            org.microproxy.TestSupport.eventually("closed", server.connections::isEmpty);
            planned.incrementAndGet();
        };
        try (java.net.Socket client = new java.net.Socket(server.getListenAddress().getAddress(), server.getListenAddress().getPort())) {
            // (HTTP/2, whose connection is not closed by being told so: its preface, and SETTINGS with nothing.)
            client.getOutputStream().write("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\0\0\0\4\0\0\0\0\0".getBytes(java.nio.charset.StandardCharsets.ISO_8859_1));
            org.microproxy.TestSupport.eventually("told to go away, and closed", () -> planned.get() == 3);
            org.microproxy.TestSupport.eventually("cancelled", () -> server.lifetimes.scheduled() == 0);
        } finally {
            ClientConnection.lifetimePlanned = null;
            server.abort();
        }
    }
}

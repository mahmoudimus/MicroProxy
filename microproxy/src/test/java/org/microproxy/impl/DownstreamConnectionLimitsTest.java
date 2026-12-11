package org.microproxy.impl;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.microproxy.impl.DownstreamConnectionLimits.Permit;
import org.microproxy.impl.DownstreamConnectionLimits.Refusal;

/**
 * {@link DownstreamConnectionLimits}: the global and per-client limits at and past their edges,
 * with synthetic client addresses (no second loopback address is needed), and release exactly
 * once.
 */
@Timeout(value = 60, unit = TimeUnit.SECONDS)
class DownstreamConnectionLimitsTest {

    private static InetAddress address(String literal) {
        try {
            return InetAddress.getByName(literal);
        } catch (UnknownHostException e) {
            throw new AssertionError(e);
        }
    }

    private static final InetAddress A = address("10.0.0.1");
    private static final InetAddress B = address("10.0.0.2");
    private static final InetAddress V6 = address("2001:db8::1");

    @Test
    void theGlobalLimitAdmitsUpToItAndRefusesTheNext() {
        DownstreamConnectionLimits limits = new DownstreamConnectionLimits(2, 0);
        assertEquals(2, limits.limit());
        Permit first = limits.admit(A);
        Permit second = limits.admit(B);
        assertTrue(first.admitted());
        assertNull(first.refusal());
        assertTrue(second.admitted());
        assertEquals(2, limits.current());
        Permit third = limits.admit(V6);
        assertFalse(third.admitted());
        assertEquals(Refusal.GLOBAL, third.refusal());
        assertEquals(2, limits.current(), "a refused connection holds no slot");
        first.release();
        assertEquals(1, limits.current());
        assertTrue(limits.admit(V6).admitted(), "a released slot is free again");
        assertEquals(2, limits.current());
    }

    @Test
    void aPermitIsReleasedOnceHoweverOftenItIsReleased() {
        DownstreamConnectionLimits limits = new DownstreamConnectionLimits(1, 1);
        Permit permit = limits.admit(A);
        permit.release();
        permit.release();
        permit.release();
        assertEquals(0, limits.current(), "not below zero");
        assertEquals(0, limits.current(A));
        assertTrue(limits.admit(A).admitted());
        assertFalse(limits.admit(B).admitted(), "the extra releases freed no extra slot");
    }

    @Test
    void releasingARefusedPermitDoesNothing() {
        DownstreamConnectionLimits limits = new DownstreamConnectionLimits(1, 0);
        Permit held = limits.admit(A);
        Permit refused = limits.admit(B);
        refused.release();
        assertEquals(1, limits.current(), "the refused permit gave back the admitted connection's slot");
        assertFalse(limits.admit(B).admitted());
        held.release();
        assertEquals(0, limits.current());
    }

    @Test
    void thePerClientLimitCountsEachAddressApart() {
        DownstreamConnectionLimits limits = new DownstreamConnectionLimits(0, 2);
        assertEquals(2, limits.perClientLimit());
        Permit a1 = limits.admit(A);
        Permit a2 = limits.admit(A);
        assertTrue(a1.admitted());
        assertTrue(a2.admitted());
        Permit a3 = limits.admit(A);
        assertEquals(Refusal.PER_CLIENT, a3.refusal());
        assertEquals(2, limits.current(A));
        Permit b1 = limits.admit(B);
        Permit v1 = limits.admit(V6);
        assertTrue(b1.admitted(), "another client has its own count");
        assertTrue(v1.admitted(), "IPv6 too");
        assertEquals(1, limits.current(B));
        assertEquals(4, limits.current());
        assertEquals(3, limits.trackedClients());
        a1.release();
        assertTrue(limits.admit(A).admitted(), "the client's released slot is free again");
        assertEquals(Refusal.PER_CLIENT, limits.admit(A).refusal());
    }

    @Test
    void anAddressIsForgottenWhenItsLastConnectionCloses() {
        DownstreamConnectionLimits limits = new DownstreamConnectionLimits(0, 3);
        List<Permit> permits = new ArrayList<>();
        for (int i = 1; i <= 50; i++) permits.add(limits.admit(address("10.1.0." + i)));
        permits.add(limits.admit(A));
        permits.add(limits.admit(A));
        assertEquals(51, limits.trackedClients());
        permits.forEach(Permit::release);
        assertEquals(0, limits.trackedClients(), "no entry left behind at zero");
        assertEquals(0, limits.current());
    }

    @Test
    void aPerClientRefusalHoldsNoGlobalSlotAndAGlobalOneNoPerClientSlot() {
        DownstreamConnectionLimits limits = new DownstreamConnectionLimits(2, 1);
        Permit a = limits.admit(A);
        assertEquals(Refusal.PER_CLIENT, limits.admit(A).refusal());
        assertEquals(1, limits.current(), "the per-client refusal took no global slot");
        Permit b = limits.admit(B);
        assertTrue(b.admitted(), "so B still fits under the global limit");
        assertEquals(Refusal.GLOBAL, limits.admit(V6).refusal());
        assertEquals(0, limits.current(V6), "the global refusal took no per-client slot");
        assertEquals(2, limits.trackedClients());
        a.release();
        b.release();
        assertEquals(0, limits.trackedClients());
    }

    @Test
    void theGlobalLimitIsCheckedFirst() {
        DownstreamConnectionLimits limits = new DownstreamConnectionLimits(1, 1);
        limits.admit(A);
        assertEquals(Refusal.GLOBAL, limits.admit(A).refusal(), "both limits are reached; the global one is named");
    }

    @Test
    void zeroMeansNoLimitButConnectionsAreStillCounted() {
        DownstreamConnectionLimits limits = new DownstreamConnectionLimits(0, 0);
        List<Permit> permits = new ArrayList<>();
        for (int i = 0; i < 10_000; i++) {
            Permit p = limits.admit(A);
            assertTrue(p.admitted());
            permits.add(p);
        }
        assertEquals(10_000, limits.current(), "counted for resource monitors even without a limit");
        assertEquals(0, limits.trackedClients(), "addresses are not tracked without a per-client limit");
        assertEquals(0, limits.current(A));
        permits.forEach(Permit::release);
        assertEquals(0, limits.current());
    }

    @Test
    void aConnectionWithoutAnAddressCountsGloballyOnly() {
        DownstreamConnectionLimits limits = new DownstreamConnectionLimits(2, 1);
        Permit first = limits.admit(null);
        Permit second = limits.admit(null);
        assertTrue(first.admitted());
        assertTrue(second.admitted(), "no address, no per-client limit");
        assertEquals(Refusal.GLOBAL, limits.admit(null).refusal());
        assertEquals(0, limits.trackedClients());
        first.release();
        second.release();
        assertEquals(0, limits.current());
    }

    @Test
    void negativeLimitsAreRejected() {
        assertThrows(IllegalArgumentException.class, () -> new DownstreamConnectionLimits(-1, 0));
        assertThrows(IllegalArgumentException.class, () -> new DownstreamConnectionLimits(0, -1));
    }

    /**
     * Many threads admitting and releasing at once from a few addresses: the limits hold at every
     * moment, and every count is back to zero once all have released.
     */
    @Test
    void theLimitsHoldUnderConcurrentAdmissionsAndReleases() throws InterruptedException {
        int global = 8;
        int perClient = 3;
        DownstreamConnectionLimits limits = new DownstreamConnectionLimits(global, perClient);
        InetAddress[] clients = {A, B, V6, address("10.0.0.3")};
        AtomicInteger inside = new AtomicInteger();
        AtomicInteger[] insidePerClient = {new AtomicInteger(), new AtomicInteger(), new AtomicInteger(), new AtomicInteger()};
        AtomicInteger maxInside = new AtomicInteger();
        AtomicInteger maxPerClient = new AtomicInteger();
        AtomicInteger admitted = new AtomicInteger();
        AtomicInteger refused = new AtomicInteger();
        int threads = 32;
        CountDownLatch start = new CountDownLatch(1);
        CountDownLatch done = new CountDownLatch(threads);
        for (int t = 0; t < threads; t++) {
            int client = t % clients.length;
            Thread.ofVirtual().start(() -> {
                try {
                    start.await();
                    for (int i = 0; i < 2_000; i++) {
                        Permit p = limits.admit(clients[client]);
                        if (!p.admitted()) {
                            refused.incrementAndGet();
                            continue;
                        }
                        admitted.incrementAndGet();
                        maxInside.accumulateAndGet(inside.incrementAndGet(), Math::max);
                        maxPerClient.accumulateAndGet(insidePerClient[client].incrementAndGet(), Math::max);
                        Thread.yield();
                        insidePerClient[client].decrementAndGet();
                        inside.decrementAndGet();
                        p.release();
                        p.release();
                    }
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                } finally {
                    done.countDown();
                }
            });
        }
        start.countDown();
        assertTrue(done.await(30, TimeUnit.SECONDS));
        assertEquals(threads * 2_000, admitted.get() + refused.get());
        assertTrue(admitted.get() > 0);
        assertTrue(maxInside.get() <= global, "at most " + global + " at once, saw " + maxInside.get());
        assertTrue(maxPerClient.get() <= perClient, "at most " + perClient + " per client, saw " + maxPerClient.get());
        assertEquals(0, limits.current());
        assertEquals(0, limits.trackedClients());
    }
}

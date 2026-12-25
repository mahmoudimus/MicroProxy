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
import org.microproxy.impl.DownstreamConnectionLimits.Limits;
import org.microproxy.impl.DownstreamConnectionLimits.Listener;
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

    /** What a machine's heap and file descriptors come to. */
    @Test
    void theFiguresFollowTheHeapAndTheDescriptors() {
        long mb = 1 << 20;
        int head = 16 * 1024;
        assertEquals(new Limits(1024, 256, 32 * mb, 8 * mb, 32 * 1024, 160 * 1024, true, (1 << 20) - 1024), Limits.of(-1, -1, 64 * mb, 1 << 20, head));
        assertEquals(new Limits(4096, 1024, 128 * mb, 32 * mb, 32 * 1024, 160 * 1024, true, 65_536 - 1024), Limits.of(-1, -1, 256 * mb, 65_536, head));
        assertEquals(50_000, Limits.of(-1, -1, 8192 * mb, 1 << 20, head).global());
        assertEquals((1024 - 256) / 2, Limits.of(-1, -1, 8192 * mb, 1024, head).global(), "the descriptors, less a quarter");
        assertEquals((65_536 - 1024) / 2, Limits.of(-1, -1, 8192 * mb, 65_536, head).global());
        assertEquals(16, Limits.of(-1, -1, mb, 40, head).global(), "never less");
        Limits most = Limits.of(-1, -1, 256 * mb, -1, 24 << 10);
        assertEquals(new Limits(2978, 744, 128 * mb, 32 * mb, 44 << 10, 192 << 10, true), most, "larger heads, fewer");
        for (long larger : new long[] {(24 << 10) + 1, 1 << 20, 1 << 30, Integer.MAX_VALUE, 2L * Integer.MAX_VALUE, Long.MAX_VALUE}) {
            assertEquals(most, Limits.of(-1, -1, 256 * mb, -1, larger), "but no fewer for heads that few send");
        }
    }

    @Test
    void aLimitSetByHandStandsAndNoneMeansNoBudgetEither() {
        long mb = 1 << 20;
        assertEquals(new Limits(0, 0, 0, 0, 32 * 1024, 160 * 1024, true), Limits.of(0, -1, 256 * mb, 1024, 16_384));
        assertEquals(7, Limits.of(0, 7, 256 * mb, 1024, 16_384).perClient());
        Limits many = Limits.of(20_000, -1, 256 * mb, 1024, 16_384);
        assertEquals(20_000, many.global());
        assertEquals(20_000L * 32 * 1024, many.bytes(), "room for as many as were asked for");
        assertEquals(128 * mb, Limits.of(10, -1, 256 * mb, 1024, 16_384).bytes());
        Limits client = Limits.of(-1, 3000, 256 * mb, 65_536, 16_384);
        assertEquals(3000, client.perClient());
        assertEquals(3000L * 32 * 1024, client.clientBytes());
        assertEquals(0, Limits.of(-1, 0, 256 * mb, 65_536, 16_384).clientBytes());
    }

    @Test
    void anIpv6ClientIsItsSlash64() {
        DownstreamConnectionLimits limits = new DownstreamConnectionLimits(0, 1);
        assertTrue(limits.admit(V6).admitted());
        assertEquals(Refusal.PER_CLIENT, limits.admit(address("2001:db8::ffff:1")).refusal());
        assertTrue(limits.admit(address("2001:db8:0:1::1")).admitted());
        assertEquals(Refusal.PER_CLIENT, limits.admit(A).refusal() == null
                ? limits.admit(address("::ffff:10.0.0.1")).refusal() : null, "an IPv4 address written as an IPv6 one");
    }

    private static final Limits SMALL = new Limits(10, 2, 1000, 400, 100, 0, false);

    /** What a client at {@code address} gets that asks for more until it is refused. */
    private static List<Permit> takeAll(DownstreamConnectionLimits limits, InetAddress address) {
        List<Permit> all = new ArrayList<>();
        for (Permit p; (p = limits.admit(address)).admitted(); ) all.add(p);
        return all;
    }

    private static DownstreamConnectionLimits places(int n) {
        DownstreamConnectionLimits limits = new DownstreamConnectionLimits(new Limits(n, n / 4, 0, 0, 0, 0, true));
        limits.clock = () -> 0; // nobody waits long enough to make room
        return limits;
    }

    /** Strangers that take all they can leave something for the next, however many they are. */
    @Test
    void aStrangersShareDependsOnWhatIsFree() {
        DownstreamConnectionLimits limits = places(1466);
        List<List<Permit>> took = new ArrayList<>();
        for (int i = 1; i <= 20; i++) took.add(takeAll(limits, address("10.2.0." + i)));
        assertEquals(366, took.get(0).size(), "a quarter");
        assertEquals(275, took.get(1).size(), "a quarter of the rest");
        assertEquals(21, took.get(10).size());
        assertTrue(limits.current() < 1466);
        assertTrue(limits.admit(address("10.3.0.1")).admitted(), "another gets in");
        took.get(0).forEach(Permit::release);
        assertTrue(limits.admit(address("10.2.0.20")).admitted(), "what one gives back the others may take");
    }

    /** One whose login succeeded is not pressed out of its quarter by strangers. */
    @Test
    void aClientThatLoggedInHasItsQuarterWhateverStrangersHold() {
        DownstreamConnectionLimits limits = places(1000);
        long[] now = {0};
        limits.clock = () -> now[0];
        Permit login = limits.admit(A);
        login.login("alice");
        for (int i = 1; i <= 3; i++) takeAll(limits, address("10.2.0." + i));
        List<Permit> all = takeAll(limits, A);
        assertEquals(249, all.size());
        all.forEach(Permit::release);
        login.release();
        now[0] += DownstreamConnectionLimits.KNOWN_NANOS - 1;
        all = takeAll(limits, A);
        assertEquals(250, all.size(), "for a while after its last connection too");
        all.forEach(Permit::release);
        now[0] += DownstreamConnectionLimits.KNOWN_NANOS;
        limits.clock = () -> now[0];
        assertTrue(limits.trackedClients() == 3);
        DownstreamConnectionLimits other = places(1000);
        other.clock = () -> now[0];
        Permit once = other.admit(A);
        once.login("alice");
        once.release();
        now[0] += DownstreamConnectionLimits.KNOWN_NANOS;
        for (int i = 1; i <= 3; i++) takeAll(other, address("10.2.0." + i));
        assertEquals(106, takeAll(other, A).size(), "then it is a stranger again");
    }

    /** Agents that share an address have its share of a relay port only until they have shown their credentials. */
    @Test
    void anAgentLetInCountsForItsAddressNoMore() {
        DownstreamConnectionLimits limits = places(100);
        List<Permit> strangers = takeAll(limits, A);
        assertEquals(25, strangers.size());
        assertTrue(strangers.getFirst().client(null, false));
        assertEquals(24, limits.current(A));
        assertTrue(limits.admit(A).admitted());
        assertEquals(26, limits.current());
    }

    @Test
    void whoeverHoldsNothingGetsOneConnection() {
        Limits usual = Limits.of(-1, -1, 64 << 20, -1, 24_576);
        DownstreamConnectionLimits limits = new DownstreamConnectionLimits(usual);
        limits.clock = () -> 0;
        int n = 0;
        while (limits.bytes() + usual.connectionBytes() + usual.multiplexedBytes() <= usual.bytes()) {
            Permit p = limits.admit(address("10.4." + n / 250 + "." + n % 250));
            assertTrue(p.admitted(), "client " + n);
            assertTrue(p.take(usual.multiplexedBytes()), "client " + n);
            n++;
        }
        assertTrue(n > 130, "clients: " + n);
        assertEquals(Refusal.MEMORY, limits.admit(A).take(usual.multiplexedBytes()) ? null : Refusal.MEMORY);
    }

    @Test
    void theMemoryIsSharedOutAlike() {
        long mb = 1 << 20;
        DownstreamConnectionLimits limits = new DownstreamConnectionLimits(new Limits(1000, 250, 128 * mb, 32 * mb, 0, 0, true));
        long free = 128 * mb;
        for (int i = 1; i <= 10; i++) {
            Permit p = limits.admit(address("10.2.0." + i));
            long took = 0;
            while (p.take(1024)) took += 1024;
            assertEquals(free / 4.0, took, 2048, "client " + i);
            free -= took;
        }
        assertTrue(limits.admit(address("10.3.0.1")).take(mb));
    }

    private static Permit evictable(DownstreamConnectionLimits limits, InetAddress address, String name, List<String> closed) {
        Permit p = limits.admit(address);
        assertTrue(p.admitted(), name);
        p.evictable(() -> closed.add(name));
        return p;
    }

    /** With no place left, the connection idle for longest makes room, whoever's it is, and none that does something. */
    @Test
    void theConnectionIdleLongestMakesRoom() {
        DownstreamConnectionLimits limits = new DownstreamConnectionLimits(new Limits(6, 4, 0, 0, 0, 0, false));
        long[] now = {1};
        limits.clock = () -> now[0];
        List<String> closed = new ArrayList<>();
        List<Permit> all = new ArrayList<>();
        for (int i = 0; i < 6; i++) {
            all.add(evictable(limits, address("10.0.1." + i % 3), "c" + i, closed));
            now[0]++;
        }
        InetAddress d = address("10.0.0.3");
        assertEquals(Refusal.GLOBAL, limits.admit(d).refusal(), "none was idle for long");
        now[0] += DownstreamConnectionLimits.PATIENCE_NANOS;
        all.get(0).requestLetIn();
        all.get(1).requestEnded(false); // a 407, say
        Permit first = evictable(limits, d, "d", closed);
        assertEquals(List.of("c2"), closed);
        assertEquals(6, limits.current());
        all.get(2).release();
        assertEquals(6, limits.current(), "its place is another's now");
        all.get(3).keep();
        assertFalse(all.get(2).keep(), "too late to keep it");
        evictable(limits, d, "d2", closed);
        assertEquals(List.of("c2", "c4"), closed);
        now[0] += DownstreamConnectionLimits.PATIENCE_NANOS;
        all.get(0).requestEnded(true);
        evictable(limits, d, "d3", closed);
        assertEquals(3, closed.size());
        assertFalse(closed.contains("c0"), "it did something last");
        first.release();
    }

    /** What a client does to its other connections shields none, and however many are busy the search ends. */
    @Test
    void aClientThatComesAndGoesDoesNotHoldEvictionUp() {
        DownstreamConnectionLimits limits = new DownstreamConnectionLimits(new Limits(500, 400, 0, 0, 0, 0, false));
        long[] now = {1};
        limits.clock = () -> now[0];
        List<String> closed = new ArrayList<>();
        for (int i = 0; i < 100; i++) evictable(limits, B, "old", closed);
        now[0] += DownstreamConnectionLimits.PATIENCE_NANOS;
        // The one with most connections, all of them new.
        for (int i = 0; i < 400; i++) evictable(limits, A, "new", closed);
        assertTrue(limits.admit(address("10.0.0.3")).admitted());
        assertEquals(List.of("old"), closed);
    }

    /** Of a connection's request and its eviction one wins, whichever thread is first, and the other knows. */
    @Test
    void aRequestAndAnEvictionDoNotBothHaveAConnection() throws Exception {
        for (int round = 0; round < 3000; round++) {
            DownstreamConnectionLimits limits = new DownstreamConnectionLimits(new Limits(1, 1, 0, 0, 0, 0, false));
            java.util.concurrent.atomic.AtomicLong now = new java.util.concurrent.atomic.AtomicLong();
            limits.clock = () -> now.addAndGet(DownstreamConnectionLimits.PATIENCE_NANOS);
            java.util.concurrent.atomic.AtomicBoolean closed = new java.util.concurrent.atomic.AtomicBoolean();
            Permit p = limits.admit(A);
            p.evictable(() -> closed.set(true));
            java.util.concurrent.CyclicBarrier both = new java.util.concurrent.CyclicBarrier(2);
            java.util.concurrent.CompletableFuture<Boolean> letIn = java.util.concurrent.CompletableFuture.supplyAsync(() -> {
                try {
                    both.await();
                } catch (Exception e) {
                    throw new IllegalStateException(e);
                }
                return p.requestLetIn();
            });
            both.await();
            boolean admitted = limits.admit(B).admitted();
            assertEquals(!admitted, letIn.get(), "round " + round);
            assertEquals(admitted, closed.get());
            assertEquals(1, limits.current());
        }
    }

    /** A connection answered lately stays behind those that are idle longer, whenever they came. */
    @Test
    void theOrderIsThatOfIdlenessNotOfArrival() {
        DownstreamConnectionLimits limits = new DownstreamConnectionLimits(new Limits(3, 3, 0, 0, 0, 0, false));
        long[] now = {0};
        limits.clock = () -> now[0];
        List<String> closed = new ArrayList<>();
        Permit a = evictable(limits, address("10.0.1.1"), "a", closed);
        now[0] = 10;
        a.requestEnded(false);
        now[0] = 20;
        evictable(limits, address("10.0.1.2"), "b", closed);
        now[0] = 30;
        evictable(limits, address("10.0.1.3"), "c", closed);
        now[0] = 2 * DownstreamConnectionLimits.PATIENCE_NANOS;
        for (int i = 1; i <= 3; i++) limits.admit(address("10.0.2." + i));
        assertEquals(List.of("a", "b", "c"), closed);
    }

    /** A stolen login that uses up its user's quarter elsewhere takes nothing from an address that others use too. */
    @Test
    void anotherUserOfAnAddressSparesItToo() {
        DownstreamConnectionLimits limits = places(1000);
        limits.admit(A).login("alice");
        for (int i = 1; i <= 3; i++) {
            limits.admit(address("10.2.0." + i)).login("alice");
            takeAll(limits, address("10.2.0." + i));
        }
        int alone = takeAll(limits, A).size();
        assertTrue(alone < 249, "alice's quarter is taken: " + alone);
        DownstreamConnectionLimits again = places(1000);
        Permit first = again.admit(A);
        first.login("alice");
        again.admit(A).login("bob");
        for (int i = 1; i <= 3; i++) {
            again.admit(address("10.2.0." + i)).login("alice");
            takeAll(again, address("10.2.0." + i));
        }
        assertEquals(248, takeAll(again, A).size(), "bob has room");
    }

    /** However far over the limit the connections are, one that is admitted takes few places and few looks. */
    @Test
    void oneAdmissionEvictsAFewAtMost() {
        DownstreamConnectionLimits limits = new DownstreamConnectionLimits(new Limits(10_000, 5000, 1000, 500, 1, 500, true));
        long[] now = {1};
        limits.clock = () -> now[0];
        List<String> closed = new ArrayList<>();
        for (int i = 0; i < 1000; i++) evictable(limits, address("10." + (i / 250) + ".7." + i % 250), "x", closed);
        now[0] += DownstreamConnectionLimits.PATIENCE_NANOS;
        // Room for 500 more would take 500 of them.
        Permit crowd = limits.admit(null);
        assertTrue(crowd.admitted());
        assertEquals(1, closed.size());
        assertFalse(crowd.takeForConnection(500));
        assertTrue(closed.size() <= 1 + 8, "closed: " + closed.size());
    }

    /** Behind the PROXY protocol nobody makes room before the header says for whom. */
    @Test
    void nobodyMakesRoomForAPeerThatHasNotSaidWhoItIs() {
        DownstreamConnectionLimits limits = places(32);
        long[] now = {1};
        limits.clock = () -> now[0];
        List<String> closed = new ArrayList<>();
        for (int i = 0; limits.current() < 32; i++) evictable(limits, address("10.5.0." + i), "s" + i, closed);
        now[0] += DownstreamConnectionLimits.PATIENCE_NANOS;
        InetAddress balancer = address("10.9.9.9");
        Permit a = limits.admitAwaitingHeader(balancer, Listener.PLAIN);
        Permit b = limits.admitAwaitingHeader(balancer, Listener.PLAIN);
        assertTrue(a.admitted() && b.admitted(), "a sixteenth more");
        assertEquals(Refusal.GLOBAL, limits.admitAwaitingHeader(balancer, Listener.PLAIN).refusal());
        assertFalse(a.client(address("10.5.0.31"), true), "one that has its share");
        assertEquals(List.of(), closed);
        a.release();
        assertTrue(b.client(address("10.6.0.1"), true));
        assertEquals(1, closed.size());
        assertEquals(32, limits.current());
    }

    /** A login, on whichever connection of its, spares a client's connections, as far as its user has a quarter at most. */
    @Test
    void connectionsOfAClientThatLoggedInMakeNoRoom() {
        DownstreamConnectionLimits limits = new DownstreamConnectionLimits(new Limits(16, 16, 0, 0, 0, 0, false));
        long[] now = {1};
        limits.clock = () -> now[0];
        List<String> closed = new ArrayList<>();
        List<Permit> a = new ArrayList<>();
        for (int i = 0; i < 3; i++) a.add(evictable(limits, A, "a", closed));
        for (int i = 0; i < 12; i++) limits.admit(null);
        Permit other = limits.admit(null);
        now[0] += DownstreamConnectionLimits.PATIENCE_NANOS;
        a.get(1).login("alice");
        InetAddress c = address("10.0.0.3");
        for (int i = 0; i < 5; i++) assertEquals(Refusal.GLOBAL, limits.admit(c).refusal());
        assertEquals(List.of(), closed);
        // With a quarter of the places its user has as many as a login spares.
        other.release();
        evictable(limits, A, "a", closed);
        now[0] += 2 * DownstreamConnectionLimits.PATIENCE_NANOS;
        assertTrue(limits.admit(c).admitted());
        assertEquals(List.of("a"), closed);
    }

    /** One that its own share refuses costs nobody a place. */
    @Test
    void aStrangerOverItsShareEvictsNobody() {
        DownstreamConnectionLimits limits = places(40);
        long[] now = {1};
        limits.clock = () -> now[0];
        List<String> closed = new ArrayList<>();
        for (int i = 0; limits.current() < 40; i++) evictable(limits, address("10.5.0." + i), "s" + i, closed);
        now[0] += DownstreamConnectionLimits.PATIENCE_NANOS;
        assertEquals(Refusal.GLOBAL, limits.admit(address("10.5.0.39")).refusal());
        assertEquals(List.of(), closed);
        assertTrue(limits.admit(address("10.6.0.1")).admitted());
        assertEquals(1, closed.size());
    }

    /** One account does not make many addresses known: together they have a quarter, and beyond it a stranger's share. */
    @Test
    void theAddressesOfOneUserHaveAQuarterTogether() {
        DownstreamConnectionLimits limits = places(1000);
        int all = 0;
        for (int i = 1; i <= 4; i++) {
            Permit p = limits.admit(address("10.2.0." + i));
            p.login("mallory");
            all += 1 + takeAll(limits, address("10.2.0." + i)).size();
        }
        assertTrue(all < 700, "of 1000: " + all);
        Permit alice = limits.admit(A);
        assertTrue(alice.admitted());
        alice.login("alice");
        assertEquals(249, takeAll(limits, A).size(), "another user's address has its quarter");
    }

    /** A site with many IPv6 networks is no crowd: a /56 has a third at most, a /48 half. */
    @Test
    void largerIpv6NetworksHaveLimitsToo() {
        DownstreamConnectionLimits limits = places(1000);
        int one = 0;
        for (int i = 0; i < 256; i++) one += takeAll(limits, address("2001:db8:0:" + Integer.toHexString(i) + "::1")).size();
        assertEquals(333, one);
        int all = one;
        for (int i = 256; i < 65_536; i += 255) all += takeAll(limits, address("2001:db8:0:" + Integer.toHexString(i) + "::1")).size();
        assertEquals(500, all);
        assertTrue(limits.admit(A).admitted());
    }

    /** Figures by hand, or a huge limit on heads, overflow nothing. */
    @Test
    void hugeFiguresAreCapped() {
        for (int global : new int[] {-1, Integer.MAX_VALUE}) {
            for (int client : new int[] {-1, Integer.MAX_VALUE}) {
                Limits l = Limits.of(global, client, 8L << 30, -1, Long.MAX_VALUE);
                assertTrue(l.global() > 0 && l.bytes() > 0 && l.clientBytes() > 0 && l.connectionBytes() > 0
                        && l.multiplexedBytes() > 0 && l.bytes() + l.connectionBytes() + l.multiplexedBytes() > 0, l.toString());
                Permit p = new DownstreamConnectionLimits(l).admit(A);
                if (global > 0) assertTrue(p.admitted() && p.take(l.multiplexedBytes()), l.toString());
            }
        }
    }

    @Test
    void anAddressOfManyClientsCountsGloballyOnly() {
        DownstreamConnectionLimits limits = new DownstreamConnectionLimits(SMALL);
        Listener crowd = new Listener(A::equals);
        for (int i = 0; i < 10; i++) assertTrue(limits.admit(A, crowd).admitted());
        assertEquals(Refusal.GLOBAL, limits.admit(A, crowd).refusal());
    }

    @Test
    void theBudgetIsTakenAndGivenBack() {
        DownstreamConnectionLimits limits = new DownstreamConnectionLimits(SMALL);
        Permit a = limits.admit(A);
        assertTrue(a.take(300));
        assertFalse(a.take(1));
        assertEquals(Refusal.PER_CLIENT_MEMORY, a.refusal());
        assertEquals(Refusal.PER_CLIENT_MEMORY, limits.admit(A).refusal());
        Permit b = limits.admit(B);
        assertTrue(b.take(300));
        Permit c = limits.admit(null);
        assertTrue(c.take(100));
        assertEquals(1.0, limits.pressure());
        assertEquals(Refusal.MEMORY, limits.admit(V6).refusal());
        a.give(300);
        assertTrue(limits.admit(A).admitted());
        a.release();
        a.give(100);
        a.release();
        assertTrue(a.take(100), "nothing is charged to a connection that is over");
        assertEquals(400 + 200 + 100, limits.bytes());
    }

    @Test
    void aProxyHeadersSourceTakesThePeersPlace() {
        DownstreamConnectionLimits limits = new DownstreamConnectionLimits(SMALL);
        Listener listener = new Listener(InetAddress::isLoopbackAddress);
        InetAddress balancer = address("10.9.9.9");
        List<Permit> waiting = new ArrayList<>();
        for (int i = 0; i < 5; i++) waiting.add(limits.admitAwaitingHeader(balancer, listener));
        assertTrue(waiting.stream().allMatch(Permit::admitted));
        assertEquals(Refusal.PER_CLIENT, limits.admitAwaitingHeader(balancer, listener).refusal(), "half of the places are the most");
        assertTrue(waiting.get(0).client(A, true));
        assertTrue(waiting.get(1).client(A, true));
        assertFalse(waiting.get(2).client(A, true));
        assertEquals(Refusal.PER_CLIENT, waiting.get(2).refusal());
        waiting.get(2).release();
        assertEquals(2, limits.current(A));
        assertTrue(waiting.get(3).client(address("127.0.0.1"), true));
        assertEquals(1, limits.current(address("127.0.0.1")), "one a header names is a client, wherever it is");
        assertTrue(waiting.get(4).client(address("127.0.0.1"), false));
        assertEquals(1, limits.current(address("127.0.0.1")));
        assertEquals(4, limits.current());
        waiting.forEach(Permit::release);
        assertEquals(0, limits.current() + limits.trackedClients() + limits.bytes());
    }

    @Test
    void aTunnelCountsForItsConnectionsClient() {
        DownstreamConnectionLimits limits = new DownstreamConnectionLimits(SMALL);
        Permit connection = limits.admit(A);
        Permit tunnel = connection.tunnel();
        assertTrue(tunnel.admitted());
        assertEquals(Refusal.PER_CLIENT, connection.tunnel().refusal());
        tunnel.release();
        assertEquals(1, limits.current(A));
    }

    /** One line at once, and one more in ten seconds however many were refused, with the option that helps. */
    @Test
    void refusalsAreLoggedOnceInAWhile() {
        List<String> lines = new ArrayList<>();
        java.util.logging.Handler handler = new java.util.logging.Handler() {
            @Override
            public void publish(java.util.logging.LogRecord r) {
                lines.add(java.text.MessageFormat.format(r.getMessage(), r.getParameters() == null ? new Object[0] : r.getParameters()));
            }

            @Override
            public void flush() {}

            @Override
            public void close() {}
        };
        java.util.logging.Logger logger = java.util.logging.Logger.getLogger(LimitLog.class.getName());
        logger.addHandler(handler);
        try {
            LimitLog log = new LimitLog("edge", true);
            long[] now = {-5};
            log.clock = () -> now[0];
            for (int i = 0; i < 100; i++) log.refused(Refusal.GLOBAL, SMALL);
            assertEquals(1, lines.size());
            now[0] += LimitLog.EVERY_NANOS;
            log.refused(Refusal.PER_CLIENT, SMALL);
            log.refused(Refusal.PER_CLIENT, SMALL);
        } finally {
            logger.removeHandler(handler);
        }
        assertEquals(2, lines.size());
        assertTrue(lines.get(0).contains("all 10 places") && lines.get(0).contains("--global-downstream-max-connections"), lines.get(0));
        assertTrue(lines.get(1).contains("(100 since") && lines.get(1).contains("holds 2 connections") && lines.get(1).contains("--max-connections-per-client"), lines.get(1));
    }

    /** Few requests ask nothing of the shared budget, and what many took goes back with them. */
    @Test
    void aConnectionsRequestsTakeWhatIsBeyondItsOwnCharge() {
        DownstreamConnectionLimits limits = new DownstreamConnectionLimits(new Limits(10, 0, 200_000, 0, 0, 0, false));
        StreamCharge charge = new StreamCharge(limits.admit(A));
        for (int i = 0; i < 4; i++) assertTrue(charge.add(8192));
        assertEquals(0, limits.bytes());
        int more = 0;
        while (charge.add(8192)) more++;
        assertEquals(200_000 / 8192, more);
        assertEquals(more * 8192L, limits.bytes(), StreamCharge.PIECE);
        for (int i = 0; i < more + 4; i++) charge.remove(8192);
        assertTrue(limits.bytes() <= 2 * StreamCharge.PIECE, "at most two pieces are kept: " + limits.bytes());
        assertTrue(new StreamCharge(null).add(Long.MAX_VALUE / 2), "an agent's connection has no limit here");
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

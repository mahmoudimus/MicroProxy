package org.microproxy.impl;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.InetAddress;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.locks.LockSupport;
import jdk.jfr.Recording;
import jdk.jfr.consumer.RecordingFile;
import org.junit.jupiter.api.Test;
import org.microproxy.impl.DownstreamConnectionLimits.Limits;
import org.microproxy.impl.DownstreamConnectionLimits.Permit;
import org.microproxy.impl.DownstreamConnectionLimits.Refusal;
import org.microproxy.impl.DownstreamConnectionLimits.Server;

/** The file descriptors that clients may have the proxy use: for their connections, and for those to servers for them. */
class ServerFilesTest {

    private static final long MB = 1 << 20;

    private static DownstreamConnectionLimits limits(long descriptors) {
        return new DownstreamConnectionLimits(Limits.of(-1, -1, 512 * MB, descriptors, 24 * 1024));
    }

    private static InetAddress address(int n) throws Exception {
        return InetAddress.getByAddress(new byte[] {(byte) 198, 51, (byte) (n >> 8), (byte) n});
    }

    @Test
    void theFigures() {
        assertEquals(768, limits(1024).limits().files());
        assertEquals(384, limits(1024).limits().global());
        assertEquals(64_512, limits(65_536).limits().files());
        assertEquals(0, limits(-1).limits().files(), "a limit that cannot be read is none");
        // A limit on connections set by hand stands.
        assertEquals(20_000, Limits.of(10_000, -1, 512 * MB, 1024, 24 * 1024).files());
        assertEquals(0, Limits.of(0, -1, 512 * MB, 1024, 24 * 1024).files());
    }

    /** Opens as many as there is room for. */
    private static List<Server> all(Permit place) {
        List<Server> open = new ArrayList<>();
        for (Server s; open.size() < 100_000 && (s = place.server(false, false)) != null; ) open.add(s);
        return open;
    }

    /** One client has a quarter at most, and the next always something. */
    @Test
    void aClientLeavesOthersTheirs() throws Exception {
        DownstreamConnectionLimits limits = limits(1024);
        Permit first = limits.admit(address(1));
        List<Server> open = all(first);
        // Its connection is one of the 192.
        assertEquals(191, open.size());
        List<Integer> others = new ArrayList<>();
        for (int i = 2; i < 15; i++) {
            Permit next = limits.admit(address(i));
            assertTrue(next.admitted(), i + ". client");
            Server s = next.server(false, false);
            assertNotNull(s, i + ". client");
            others.add(1 + all(next).size());
        }
        assertTrue(others.getFirst() > 100, others.toString());
        // Leaving gives nothing back that is open still.
        int before = limits.servers();
        first.release();
        assertEquals(before, limits.servers());
        Permit back = limits.admit(address(1));
        assertNull(back.admitted() ? back.server(false, false) : null);
        open.forEach(Server::release);
        open.getFirst().release();
        assertEquals(before - 191, limits.servers());
    }

    /** An idle one of its own gives way; a busy one never does, nor one that is being taken. */
    @Test
    void idleOnesGiveWay() throws Exception {
        DownstreamConnectionLimits limits = limits(1024);
        Permit place = limits.admit(address(1));
        List<Server> open = all(place);
        AtomicInteger closed = new AtomicInteger();
        Server idle = open.get(150);
        idle.closeable(nanos -> {
            if (closed.getAndIncrement() > 0) return false;
            idle.release();
            return true;
        });
        idle.idle();
        // (Not among the first that are looked at: those are busy, and others have their turn next.)
        Server more = null;
        for (int i = 0; i < 4 && more == null; i++) more = place.server(false, false);
        assertNotNull(more);
        assertEquals(1, closed.get());
        assertNull(place.server(false, false));
    }

    /** What a request needs besides the one it has, for a retry, it gets; and it counts. */
    @Test
    void aRetryGoesOn() throws Exception {
        DownstreamConnectionLimits limits = limits(1024);
        Permit place = limits.admit(address(1));
        List<Server> open = all(place);
        Server retry = place.server(false, true);
        assertNotNull(retry);
        open.getFirst().release();
        assertNull(place.server(false, false), "it has as many as before");
        retry.release();
        assertNotNull(place.server(false, false));
    }

    /** A place covers one connection to a server. */
    @Test
    void whoHasOneForEachConnectionPaysNothing() throws Exception {
        DownstreamConnectionLimits limits = limits(1024);
        List<Permit> places = new ArrayList<>();
        for (int i = 0; i < 90; i++) places.add(limits.admit(address(1)));
        assertTrue(places.stream().allMatch(Permit::admitted));
        for (Permit p : places) assertNotNull(p.server(false, false));
    }

    /** With servers' connections on all files a new client is refused, rather than failing to be accepted. */
    @Test
    void whenAllAreInUse() throws Exception {
        DownstreamConnectionLimits limits = limits(1024);
        List<Server> open = all(limits.admit((InetAddress) null));
        assertEquals(767, open.size());
        Permit next = limits.admit(address(1));
        assertEquals(Refusal.FILES, next.refusal());
        open.removeLast().release();
        open.removeLast().release();
        assertTrue(limits.admit(address(1)).admitted());
    }

    /** TLS takes memory, too. */
    @Test
    void tlsIsCharged() throws Exception {
        DownstreamConnectionLimits limits = limits(65_536);
        Permit place = limits.admit(address(1));
        long before = limits.bytes();
        Server tls = place.server(true, false);
        assertEquals(before + 24 * 1024, limits.bytes());
        place.release();
        assertEquals(24 * 1024, limits.bytes());
        tls.release();
        assertEquals(0, limits.bytes());
        assertEquals(0, limits.trackedClients());
    }

    /** What a request needs besides is little: a client cannot have its requests go beyond its share one by one. */
    @Test
    void whatIsNotRefusedIsLittle() throws Exception {
        DownstreamConnectionLimits limits = limits(1024);
        Permit place = limits.admit(address(1));
        int share = all(place).size();
        int more = 0;
        while (more < 10_000 && place.server(false, true) != null) more++;
        assertTrue(more > 0 && more <= 24, more + " beyond " + share);
        // Nor all of them together, beyond what the proxy keeps for itself.
        List<Permit> users = users(limits(1024));
        for (Permit p : users) for (int j = 0; j < 300 && p.server(false, true) != null; j++) { }
        DownstreamConnectionLimits all = limitsOf;
        assertEquals(768 + 48, all.current() + all.servers());
    }

    private DownstreamConnectionLimits limitsOf;

    /** Users enough to want more than there is, whose shares are a quarter each whatever is free. */
    private List<Permit> users(DownstreamConnectionLimits limits) throws Exception {
        limitsOf = limits;
        List<Permit> users = new ArrayList<>();
        for (int i = 0; i < 6; i++) {
            Permit p = limits.admit(address(10 + i));
            p.login("user" + i);
            users.add(p);
        }
        return users;
    }

    /** One user at two addresses is known as long as one of them is there. */
    @Test
    void aUserLeavesOneOfTwoAddresses() throws Exception {
        DownstreamConnectionLimits limits = limits(1024);
        Permit one = limits.admit(address(1));
        one.login("alice");
        Permit two = limits.admit(address(2));
        two.login("alice");
        one.release();
        // (What the other does is counted for the user, too.)
        Server s = two.server(true, false);
        assertNotNull(s);
        s.release();
        two.release();
        assertTrue(limits.holdNothing());
    }

    /** A user's address may have connections to servers when it has none itself: the pool keeps them. */
    @Test
    void aUserLeavesConnectionsBehind() throws Exception {
        DownstreamConnectionLimits limits = limits(1024);
        Permit place = limits.admit(address(1));
        place.login("alice");
        Server kept = place.server(true, false);
        place.release();
        Permit back = limits.admit(address(1));
        assertTrue(back.admitted());
        Server another = back.server(false, false);
        assertNotNull(another);
        back.release();
        another.release();
        kept.release();
        assertTrue(limits.holdNothing());
        assertEquals(0, limits.trackedClients());
        assertEquals(0, limits.bytes());
        assertTrue(limits.admit(address(1)).admitted());
    }

    /** An idle one gives its place when it is closed, not when it begins to. */
    @Test
    void whoNeedsThePlaceWaitsForItsEnd() throws Exception {
        DownstreamConnectionLimits limits = limits(1024);
        Permit place = limits.admit(address(1));
        List<Server> open = all(place);
        int most = limits.servers();
        Server idle = open.getFirst();
        AtomicInteger seen = new AtomicInteger();
        idle.closeable(nanos -> {
            if (!seen.compareAndSet(0, 1)) return false;
            Thread.ofVirtual().start(() -> {
                try {
                    Thread.sleep(50);
                } catch (InterruptedException e) {
                    throw new IllegalStateException(e);
                }
                seen.set(limits.servers());
                idle.release();
            });
            return true;
        });
        idle.idle();
        assertNotNull(place.server(false, false));
        assertEquals(most, seen.get(), "it counted until it was closed");
        assertEquals(most, limits.servers());
    }

    /** With all in use, a client that is refused has idle ones closed for those that come after it. */
    @Test
    void idleOnesGiveWayToClients() throws Exception {
        DownstreamConnectionLimits limits = limits(1024);
        Permit many = limits.admit((InetAddress) null);
        List<Server> open = all(many);
        AtomicInteger closed = new AtomicInteger();
        for (Server s : open.subList(0, 3)) {
            s.closeable(nanos -> {
                closed.incrementAndGet();
                s.release();
                return true;
            });
            s.idle();
        }
        InetAddress next = address(1);
        org.microproxy.TestSupport.eventually("one is closed", () -> {
            limits.admit(next).release();
            return closed.get() > 0;
        });
        org.microproxy.TestSupport.eventually("the next is let in", () -> limits.admit(next).admitted());
    }

    /** Nor is it more memory than an eighth beyond the client's. */
    @Test
    void whatIsNotRefusedTakesLittleMemory() throws Exception {
        DownstreamConnectionLimits limits = new DownstreamConnectionLimits(DownstreamConnectionLimits.Limits.of(-1, -1, 128L << 20, 65_536, 16_384));
        long all = limits.limits().bytes();
        Permit place = limits.admit(address(1));
        place.login("alice"); // (Its share is a quarter, whatever is free.)
        for (int i = 0; i < 10_000 && place.server(true, true) != null; i++) { }
        assertTrue(limits.bytes() > all / 4, limits.bytes() + " of " + all);
        assertTrue(limits.bytes() <= all / 4 + all / 32, limits.bytes() + " of " + all);
        DownstreamConnectionLimits others = new DownstreamConnectionLimits(limits.limits());
        for (Permit p : users(others)) for (int j = 0; j < 10_000 && p.server(true, true) != null; j++) { }
        assertTrue(others.bytes() > all && others.bytes() <= all + all / 16, others.bytes() + " of " + all);
    }

    /** What a network has too many of is looked for in all of it. */
    @Test
    void anIdleOneOfTheNetworkGivesWay() throws Exception {
        DownstreamConnectionLimits limits = limits(1024);
        // Addresses of one /56, in networks of their own: one has none, the others have all that they may.
        Permit asks = limits.admit(InetAddress.getByName("2001:db8:0:ff::1"));
        asks.login("alice");
        List<Server> theirs = new ArrayList<>();
        for (int i = 0; i < 40; i++) {
            Permit p = limits.admit(InetAddress.getByName("2001:db8:0:" + Integer.toHexString(i) + "::1"));
            if (!p.admitted()) break;
            p.login("alice" + i);
            theirs.addAll(all(p));
        }
        for (int i = 0; i < 100 && asks.server(false, false) != null; i++) { }
        assertNull(asks.server(false, false));
        AtomicInteger closed = new AtomicInteger();
        Server idle = theirs.getFirst();
        idle.closeable(nanos -> {
            closed.incrementAndGet();
            idle.release();
            return true;
        });
        idle.idle();
        assertNotNull(asks.server(false, false));
        assertEquals(1, closed.get());
    }

    /** One whose close stands in a last write, to a server that reads nothing, is cut. */
    @Test
    void whatDoesNotCloseIsCut() throws Exception {
        DownstreamConnectionLimits limits = limits(1024);
        Permit place = limits.admit(address(1));
        List<Server> open = all(place);
        AtomicInteger left = new AtomicInteger(3);
        List<CountedSocket> sockets = new ArrayList<>();
        for (Server s : open.subList(0, 3)) {
            sockets.add(new CountedSocket(s));
            java.util.concurrent.atomic.AtomicBoolean closing = new java.util.concurrent.atomic.AtomicBoolean();
            s.closeable(nanos -> closing.compareAndSet(false, true) && left.getAndDecrement() > 0);
            s.idle();
        }
        long t = System.nanoTime();
        for (int i = 0; i < 3; i++) assertNotNull(place.server(false, false), i + ".");
        long millis = (System.nanoTime() - t) / 1_000_000;
        assertTrue(sockets.stream().allMatch(CountedSocket::isClosed));
        assertTrue(millis >= 250 && millis < 10_000, millis + " ms");
    }

    /** With all busy, a client that asks on and on is not looked for an idle one each time; the first that is idle is found at once. */
    @Test
    void whoseConnectionsAreAllBusyIsRemembered() throws Exception {
        DownstreamConnectionLimits limits = limits(1024);
        Permit place = limits.admit(address(1));
        List<Server> open = all(place);
        AtomicInteger asked = new AtomicInteger();
        java.util.concurrent.atomic.AtomicBoolean idle = new java.util.concurrent.atomic.AtomicBoolean();
        Server one = open.get(100);
        for (Server s : open) {
            s.closeable(nanos -> {
                asked.incrementAndGet();
                if (s != one || !idle.compareAndSet(true, false)) return false;
                s.release();
                return true;
            });
        }
        for (int i = 0; i < 1000; i++) assertNull(place.server(false, false));
        assertTrue(asked.get() <= 1000, asked + " questions"); // (Without, 191 for each.)
        asked.set(0);
        idle.set(true);
        one.idle();
        assertNotNull(place.server(false, false));
        assertEquals(1, asked.get());
    }

    /** Of several idle ones the one that was used least lately goes, though another became idle as they were asked. */
    @Test
    void theOneUsedLastStays() throws Exception {
        DownstreamConnectionLimits limits = limits(1024);
        Permit place = limits.admit(address(1));
        List<Server> open = all(place);
        List<Server> closed = new ArrayList<>();
        for (Server s : open) {
            s.closeable(nanos -> {
                // (Meanwhile the last one's request ends.)
                if (closed.isEmpty()) open.getLast().idle();
                closed.add(s);
                s.release();
                return true;
            });
        }
        open.getFirst().idle();
        for (int i = 0; i < 5; i++) assertNotNull(place.server(false, false));
        assertEquals(5, closed.size());
        org.junit.jupiter.api.Assertions.assertFalse(closed.contains(open.getLast()));
    }

    /** Of very many not all are looked at each time, but others the next; and again after a while, though none says that it is idle. */
    @Test
    void allAreLookedAtInTheEnd() throws Exception {
        DownstreamConnectionLimits limits = limits(65_536);
        java.util.concurrent.atomic.AtomicLong now = new java.util.concurrent.atomic.AtomicLong();
        limits.clock = now::get;
        Permit place = limits.admit(address(1));
        place.login("alice");
        List<Server> open = all(place);
        assertTrue(open.size() > 1000);
        java.util.Set<Server> asked = new java.util.HashSet<>();
        for (Server s : open) {
            s.closeable(nanos -> {
                asked.add(s);
                return false;
            });
        }
        for (int i = 0; i < open.size() / 256 + 2; i++) {
            now.addAndGet(java.util.concurrent.TimeUnit.MILLISECONDS.toNanos(100));
            assertNull(place.server(false, false));
        }
        assertEquals(open.size(), asked.size());
    }

    /** One user at many addresses, as with a token that is passed on, leaves others something too. */
    @Test
    void aUserAtManyAddressesLeavesOthersTheirs() throws Exception {
        DownstreamConnectionLimits limits = limits(1024);
        List<Server> open = new ArrayList<>();
        Permit last = null;
        for (int i = 0; i < 12; i++) {
            last = limits.admit(address(100 + i));
            assertTrue(last.admitted(), i + ". address");
            last.login("alice");
            open.addAll(all(last));
        }
        Permit another = limits.admit(address(1));
        assertTrue(another.admitted(), limits.servers() + " open");
        assertNotNull(another.server(false, false));
        assertNotNull(another.server(false, false));
        // What is closed the user may have again, wherever: a share that does not depend on what others leave.
        open.forEach(Server::release);
        for (Permit p : users(limits).subList(0, 2)) all(p);
        int again = all(last).size();
        assertTrue(again >= 165 && again < 192, again + " beside twelve places");
    }

    /** What an address had before the login counts for the user, too. */
    @Test
    void whatWasThereBeforeTheLoginIsTheUsers() throws Exception {
        DownstreamConnectionLimits limits = limits(1024);
        Permit one = limits.admit(address(1));
        assertEquals(191, all(one).size());
        one.login("alice");
        for (Permit p : users(limits).subList(0, 2)) all(p);
        Permit two = limits.admit(address(2));
        two.login("alice");
        int more = all(two).size();
        assertTrue(more < 90, more + " more: a third of what is free, as for a stranger");
    }

    /** A virtual thread that waits for the limits lets its carrier go: before JDK 24 it does not if it holds a monitor. */
    @Test
    void whoWaitsForTheLimitsHoldsNoMonitor() throws Exception {
        DownstreamConnectionLimits limits = limits(1024);
        Permit one = limits.admit(address(1));
        Permit two = limits.admit(address(2));
        Server shared = one.server(false, false);
        List<String> pinned;
        Server.Using[] using = new Server.Using[2];
        try (Recording recording = new Recording()) {
            // (The threshold of the recording of all tests: a lower one would hold for that too.)
            recording.enable("jdk.VirtualThreadPinned").withStackTrace().withThreshold(Duration.ofNanos(100_000));
            recording.start();
            // (It has been one place's alone, and is not from now on.)
            whileLimitsAreHeld(limits, () -> using[1] = shared.begin(two));
            assertEquals(1, limits.servers(address(2)));
            using[0] = shared.begin(one);
            whileLimitsAreHeld(limits, () -> shared.end(using[1]));
            assertEquals(1, limits.servers(address(1)));
            // One that does hold a monitor, to see that it would be recorded.
            Object monitor = new Object();
            Thread.ofVirtual().name("waits with a monitor").start(() -> {
                synchronized (monitor) {
                    LockSupport.parkNanos(5_000_000);
                }
            }).join();
            recording.stop();
            Path file = Files.createTempFile("pinned", ".jfr");
            try {
                recording.dump(file);
                pinned = RecordingFile.readAllEvents(file).stream().map(e -> e.getThread().getJavaName())
                        .filter(name -> name.startsWith("waits ")).toList();
            } finally {
                Files.delete(file);
            }
        }
        assertEquals(Runtime.version().feature() < 24 ? List.of("waits with a monitor") : List.of(), pinned);
        shared.end(using[0]);
        shared.release();
        one.release();
        two.release();
        assertTrue(limits.holdNothing());
    }

    /** Runs {@code action} on a virtual thread, which finds the lock of the limits held and waits for it. */
    private static void whileLimitsAreHeld(DownstreamConnectionLimits limits, Runnable action) throws Exception {
        CountDownLatch held = new CountDownLatch(1);
        CountDownLatch go = new CountDownLatch(1);
        var clock = limits.clock;
        // (It is asked for the time with the lock held.)
        limits.clock = () -> {
            held.countDown();
            try {
                go.await();
            } catch (InterruptedException e) {
                throw new IllegalStateException(e);
            }
            return clock.getAsLong();
        };
        InetAddress any = address(1);
        Thread holder = Thread.ofPlatform().start(() -> limits.knownBusy(any));
        held.await();
        Thread waits = Thread.ofVirtual().name("waits for the limits").start(action);
        try {
            org.microproxy.TestSupport.eventually("waiting for the limits", () -> waits.getState() == Thread.State.WAITING);
            Thread.sleep(5);
        } finally {
            go.countDown();
        }
        waits.join();
        holder.join();
        limits.clock = clock;
    }
}

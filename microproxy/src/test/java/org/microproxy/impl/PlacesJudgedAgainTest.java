package org.microproxy.impl;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.InetAddress;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.microproxy.impl.DownstreamConnectionLimits.Permit;
import org.microproxy.impl.DownstreamConnectionLimits.Permit.Again;
import org.microproxy.impl.DownstreamConnectionLimits.Server;

/** A place among the client connections whose address stands for somebody else than before: all it has goes there, and comes back. */
class PlacesJudgedAgainTest {

    private final DownstreamConnectionLimits limits = new DownstreamConnectionLimits(
            DownstreamConnectionLimits.Limits.of(16, -1, 1L << 30, 1000, 8192));
    private InetAddress hop;
    private InetAddress other;
    private volatile InetAddress many;
    private final DownstreamConnectionLimits.Listener listener = new DownstreamConnectionLimits.Listener(a -> a.equals(many), () -> many);

    @BeforeEach
    void addresses() throws Exception {
        hop = InetAddress.getByName("192.0.2.1");
        other = InetAddress.getByName("192.0.2.2");
        many = hop;
    }

    @AfterEach
    void nothingIsLeft() {
        assertNull(limits.wrong());
        assertTrue(limits.holdNothing(), "something is held");
    }

    private Permit admitted(InetAddress address) {
        Permit p = limits.admit(address, listener);
        assertTrue(p.admitted());
        return p;
    }

    /** A connection to a server that clients share counts for one that has a request on it: also as a request ends whose place has moved. */
    @Test
    void aRequestOnASharedConnectionEndsAsItBegan() {
        Permit a = admitted(hop);
        Permit b = admitted(other);
        Server shared = a.server(true, false);
        Server.Using first = shared.begin(a);
        Server.Using second = shared.begin(b);
        many = null;
        assertEquals(Again.MOVED, a.judgeAgain());
        assertNull(limits.wrong());
        shared.end(first);
        // (Only the other has one on it now.)
        assertEquals(1, limits.servers(other));
        assertEquals(0, limits.servers(hop));
        // (Nor does it go where the place goes that it was made for.)
        for (InetAddress stands : new InetAddress[] {hop, null}) {
            many = stands;
            assertEquals(Again.MOVED, a.judgeAgain());
            assertEquals(1, limits.servers(other));
        }
        Server.Using third = shared.begin(a);
        shared.end(second);
        assertEquals(1, limits.servers(hop));
        assertEquals(0, limits.servers(other));
        shared.end(third);
        shared.release();
        a.release();
        b.release();
    }

    /** A user who logged in on it: known with the next request, as the client was nobody's before, and counted once. */
    @Test
    void aLoginIsSaidAgain() {
        Permit a = admitted(hop);
        a.login("ann");
        assertEquals(0, limits.trackedUsers());
        many = null;
        assertEquals(Again.MOVED, a.judgeAgain());
        a.login("ann");
        a.login("ann");
        assertEquals(1, limits.trackedUsers());
        assertNull(limits.wrong());
        a.take(1000);
        many = hop;
        assertEquals(Again.MOVED, a.judgeAgain());
        assertEquals(0, limits.trackedUsers());
        a.release();
    }

    /** The places of tunnels in its streams go with it, those that come later begin where it is, and one that ended is no more. */
    @Test
    void theTunnelsInItGoWithIt() {
        Permit a = admitted(hop);
        Permit ended = a.tunnel();
        Permit open = a.tunnel();
        ended.release();
        many = null;
        assertEquals(Again.MOVED, a.judgeAgain());
        assertEquals(2, limits.current(hop));
        Permit later = a.tunnel();
        assertEquals(3, limits.current(hop));
        many = hop;
        a.judgeAgain();
        assertEquals(0, limits.current(hop));
        assertEquals(3, limits.current());
        open.release();
        later.release();
        a.release();
    }

    /** More than one client's share: all of it counts, and what came last is told so; the next one is refused as any client's. */
    @Test
    void allOfItCountsWhereItIsTooMuch() {
        Permit[] all = new Permit[6];
        for (int i = 0; i < all.length; i++) all[i] = admitted(hop);
        many = null;
        int beyond = 0;
        for (Permit p : all) if (p.judgeAgain() == Again.BEYOND_ITS_SHARE) beyond++;
        assertEquals(6, limits.current(hop));
        assertTrue(beyond >= 2 && beyond < 6, "" + beyond);
        assertTrue(!limits.admit(hop, listener).admitted());
        for (Permit p : all) assertEquals(Again.SAME, p.judgeAgain());
        for (Permit p : all) p.release();
    }

    /** Judged by settings that others follow before the place counts so: by those that are in use then, whichever looked first. */
    @Test
    void theLastSettingsCount() throws Exception {
        Permit a = admitted(hop);
        many = null;
        try (AutoCloseable hook = ConnectionLimitsProbe.asAPlaceIsJudged(() -> {
            many = hop;
            assertEquals(Again.SAME, a.judgeAgain());
        })) {
            assertEquals(Again.SAME, a.judgeAgain());
        }
        assertEquals(0, limits.current(hop));
        // (And with its PROXY header.)
        Permit named = limits.admitAwaitingHeader(other, listener);
        many = null;
        try (AutoCloseable hook = ConnectionLimitsProbe.asAPlaceIsJudged(() -> many = hop)) {
            assertTrue(named.client(hop, true));
        }
        assertEquals(0, limits.current(hop));
        assertEquals(2, limits.current());
        a.release();
        named.release();
    }

    /** With no memory left for anybody, a client that has too much is told so all the same. */
    @Test
    void aLackForAllHidesNoClientsOwn() {
        Permit nobody = limits.admit(null, listener);
        Permit[] all = new Permit[6];
        for (int i = 0; i < all.length; i++) all[i] = admitted(hop);
        assertTrue(nobody.take(limits.limits().bytes() - limits.bytes()));
        // (A retry's goes a little beyond.)
        Server more = nobody.server(true, true);
        assertTrue(limits.bytes() > limits.limits().bytes());
        many = null;
        int beyond = 0;
        for (Permit p : all) if (p.judgeAgain() == Again.BEYOND_ITS_SHARE) beyond++;
        assertTrue(beyond >= 2 && beyond < 6, "" + beyond);
        more.release();
        for (Permit p : all) p.release();
        nobody.release();
    }

    /** What a place holds counts once as it moves: a client that has room for exactly that much has room. */
    @Test
    void whatItHoldsCountsOnce() {
        Permit a = admitted(hop);
        long share = limits.limits().bytes() / 4;
        assertTrue(a.take(share - limits.bytes()));
        many = null;
        assertEquals(Again.MOVED, a.judgeAgain());
        many = hop;
        assertEquals(Again.MOVED, a.judgeAgain());
        assertTrue(a.take(1));
        many = null;
        assertEquals(Again.BEYOND_ITS_SHARE, a.judgeAgain());
        a.release();
    }

    /** A connection to a server that is still being made goes with the place, as one that is there; not one that another has now. */
    @Test
    void itsConnectionsToServersGoWithIt() {
        Permit a = admitted(hop);
        Permit b = admitted(other);
        Server pending = a.server(true, false);
        Server lent = a.server(true, false);
        lent.usedBy(b);
        Server ended = a.server(false, false);
        ended.release();
        many = null;
        assertEquals(Again.MOVED, a.judgeAgain());
        assertEquals(1, limits.servers(hop));
        assertEquals(1, limits.servers(other));
        assertNull(limits.wrong());
        // (One that outlives the place counts on for whom it did.)
        a.release();
        many = hop;
        assertEquals(1, limits.servers(hop));
        pending.release();
        assertEquals(0, limits.servers(hop));
        lent.release();
        b.release();
    }

    /** Its connections to servers are of what the client may have, as files and as memory. */
    @Test
    void itsConnectionsToServersAreOfItsShare() {
        Permit few = admitted(hop);
        Permit much = admitted(hop);
        List<Server> open = new ArrayList<>();
        for (int i = 0; i < 300; i++) open.add(much.server(false, false));
        many = null;
        assertEquals(Again.MOVED, few.judgeAgain());
        assertEquals(Again.BEYOND_ITS_SHARE, much.judgeAgain());
        open.forEach(Server::release);
        // (Those that are closed count no more.)
        for (InetAddress stands : new InetAddress[] {hop, null}) {
            many = stands;
            assertEquals(Again.MOVED, few.judgeAgain());
            assertEquals(Again.MOVED, much.judgeAgain());
        }
        few.release();
        much.release();

        // (Half a megabyte is one client's, and no figure for files.)
        DownstreamConnectionLimits small = new DownstreamConnectionLimits(DownstreamConnectionLimits.Limits.of(16, -1, 4 << 20, -1, 8192));
        for (int n : new int[] {10, 30}) {
            many = hop;
            Permit p = small.admit(hop, listener);
            for (int i = 0; i < n; i++) open.add(p.server(true, false));
            many = null;
            assertEquals(n == 10 ? Again.MOVED : Again.BEYOND_ITS_SHARE, p.judgeAgain());
            assertNull(small.wrong());
            open.forEach(Server::release);
            p.release();
        }
        assertTrue(small.holdNothing());
    }

    /** The first of a client's is exempt with a connection to a server, and not with whatever it has of them. */
    @Test
    void theFirstOfAClientsIsAskedForItsConnectionsToServers() {
        for (int n : new int[] {0, 1, 300}) {
            many = hop;
            Permit p = admitted(hop);
            List<Server> open = new ArrayList<>();
            for (int i = 0; i < n; i++) open.add(p.server(false, false));
            many = null;
            assertEquals(n == 300 ? Again.BEYOND_ITS_SHARE : Again.MOVED, p.judgeAgain(), n + " to servers");
            open.forEach(Server::release);
            p.release();
        }
    }

    /** So it is when others have taken all the files: the connection and the one to a server are there. */
    @Test
    void theFirstOfAClientsIsExemptWithOneConnectionToAServer() {
        Permit p = admitted(hop);
        Server its = p.server(false, false);
        Permit nobody = limits.admit(null, listener);
        List<Server> open = new ArrayList<>();
        for (Server s; (s = nobody.server(false, false)) != null; ) open.add(s);
        many = null;
        assertEquals(Again.MOVED, p.judgeAgain());
        open.forEach(Server::release);
        its.release();
        p.release();
        nobody.release();
    }

    /** Of those who have requests on a shared connection to a server it counts for one whose account is there. */
    @Test
    void aSharedConnectionCountsForOneWhoIsThere() throws Exception {
        many = null;
        Permit b = admitted(other);
        Server shared = b.server(false, false);
        Server.Using ofB = shared.begin(b);
        List<Server.Using> using = new ArrayList<>();
        // (Among several that have left, on either side of it in whatever order they are kept.)
        InetAddress there = InetAddress.getByName("192.0.2.14");
        Permit c = admitted(there);
        for (int i = 10; i < 19; i++) {
            Permit p = i == 14 ? c : admitted(InetAddress.getByName("192.0.2." + i));
            using.add(shared.begin(p));
            if (p != c) p.release();
        }
        shared.end(ofB);
        assertEquals(1, limits.servers(there));
        assertEquals(0, limits.servers(other));
        using.forEach(shared::end);
        shared.release();
        b.release();
        c.release();
    }

    /** A shared connection to a server counts for nobody who is done with it, also if the other's client is no more. */
    @Test
    void aSharedConnectionLeavesWhoIsDoneWithIt() {
        many = null;
        Permit a = admitted(hop);
        Permit b = admitted(other);
        Server shared = b.server(true, false);
        Server.Using ofB = shared.begin(b);
        Server.Using ofA = shared.begin(a);
        assertEquals(1, limits.servers(other));
        many = hop;
        assertEquals(Again.MOVED, a.judgeAgain());
        shared.end(ofB);
        assertEquals(0, limits.servers(other));
        assertNull(limits.wrongShared());
        assertEquals(1, limits.servers());
        // (And counts for the next who has a request on it.)
        ofB = shared.begin(b);
        assertEquals(1, limits.servers(other));
        shared.end(ofA);
        shared.end(ofB);
        shared.release();
        a.release();
        b.release();
    }

    /** A tunnel that has its place as the connection's moves is told so if it is too much there. */
    @Test
    void aTunnelThatComesMeanwhileMayBeTooMuch() throws Exception {
        Permit[] three = {limits.admit(hop), limits.admit(hop), limits.admit(hop)};
        Permit a = admitted(hop);
        Permit[] tunnel = new Permit[1];
        try (AutoCloseable hook = ConnectionLimitsProbe.asATunnelIsAdmitted(() -> {
            many = null;
            assertEquals(Again.MOVED, a.judgeAgain());
        })) {
            tunnel[0] = a.tunnel();
        }
        assertTrue(tunnel[0].admitted());
        assertTrue(tunnel[0].beyondItsShare());
        assertEquals(5, limits.current(hop));
        tunnel[0].release();
        a.release();
        for (Permit p : three) p.release();
    }

    /** A tunnel in a session that is itself in a tunnel goes along too. */
    @Test
    void tunnelsInTunnelsGoAlong() {
        Permit a = admitted(hop);
        Permit outer = a.tunnel();
        Permit inner = outer.tunnel();
        Server its = inner.server(false, false);
        many = null;
        assertEquals(Again.MOVED, a.judgeAgain());
        assertEquals(3, limits.current(hop));
        assertEquals(1, limits.servers(hop));
        its.release();
        inner.release();
        outer.release();
        a.release();
    }

    /** The place moves while it waits for another connection to a server to be closed: the new one counts for the new client. */
    @Test
    void oneThatWaitsForRoomCountsForTheNewClient() {
        Permit a = admitted(hop);
        List<Server> open = new ArrayList<>();
        for (Server s; (s = a.server(false, false)) != null; ) open.add(s);
        limits.clock = () -> System.nanoTime() + 1_000_000_000L;
        // (The search in vain has looked at the first 256: the next begins behind them.)
        Server idle = open.get(256);
        idle.closeable(nanos -> {
            many = null;
            a.judgeAgain();
            // (As many go as make room for one in the client's own share.)
            while (limits.servers(hop) > 100) open.removeLast().release();
            idle.release();
            return true;
        });
        Server made = a.server(false, false);
        assertEquals(101, limits.servers(hop));
        assertEquals(101, limits.servers());
        assertNull(limits.wrong());
        made.release();
        open.forEach(Server::release);
        a.release();
    }

    /** One that waits for its PROXY header is judged by that, and one that is over holds nothing. */
    @Test
    void whatIsNotJudgedYetOrOverStaysAsItIs() {
        Permit waits = limits.admitAwaitingHeader(hop, listener);
        many = null;
        assertEquals(Again.SAME, waits.judgeAgain());
        assertTrue(waits.client(other, true));
        assertEquals(1, limits.current(other));
        many = other;
        assertEquals(Again.MOVED, waits.judgeAgain());
        waits.release();
        many = null;
        assertEquals(Again.SAME, waits.judgeAgain());
    }
}

package org.microproxy.impl;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.microproxy.impl.ServerConnection.Claim;
import org.microproxy.impl.ServerConnection.Finish;
import org.microproxy.impl.ServerConnection.GiveUp;

/**
 * Who has a server connection kept by a client: its owner's exchanges, one at a time, claim it; the
 * owner's teardown gives it up, on another thread, at any point of an exchange. Each test takes the
 * steps of the two in one order, the one a race would.
 */
class ServerConnectionOwnershipTest {

    private static final String POOL_KEY = "TLS|a.test:443|direct";
    private static final String HOST_KEY = "TLS|a.test:443";

    private final Object clientA = new Object();
    private final Object clientB = new Object();
    /** The client an acquire hands a pooled connection to, where the test does not name one. */
    private final Object OWNER = new Object();
    private final List<Socket> sockets = new ArrayList<>();
    private ServerSocket listener;
    private SharedConnectionPool pool;

    @BeforeEach
    void setUp() throws IOException {
        listener = new ServerSocket(0, 50, InetAddress.getLoopbackAddress());
        pool = new SharedConnectionPool(10, 10, null);
    }

    @AfterEach
    void tearDown() throws IOException {
        pool.closeAll();
        for (Socket s : sockets) s.close();
        listener.close();
    }

    /** A connection leased from the pool, as a client's exchange gets one. */
    private ServerConnection leased() throws IOException {
        assertNull(pool.acquire(POOL_KEY, HOST_KEY, 0, OWNER));
        Socket client = new Socket(listener.getInetAddress(), listener.getLocalPort());
        sockets.add(client);
        sockets.add(listener.accept());
        ServerConnection c = new ServerConnection("k", "a.test:443", null, false, client,
                new ByteReader(client.getInputStream(), 1024), client.getOutputStream(),
                (InetSocketAddress) client.getRemoteSocketAddress(), null, new Trackers());
        pool.register(c, POOL_KEY, HOST_KEY);
        return c;
    }

    /** The teardown's step: given up, and pooled if no exchange has it. */
    private GiveUp teardown(ServerConnection c, Object owner) {
        GiveUp result = c.giveUp(owner);
        if (result == GiveUp.IDLE) pool.release(c);
        return result;
    }

    /**
     * An exchange found the connection in its client's map; the teardown gave it up to the pool
     * before the exchange claimed it: the claim fails, then, and after another client has it.
     */
    @Test
    void aClaimAfterTheTeardownGaveItUpFails() throws IOException {
        ServerConnection c = leased();
        c.own(clientA);
        assertEquals(GiveUp.IDLE, teardown(c, clientA));
        assertEquals(Claim.NOT_OWNER, c.claim(clientA));
        assertSame(c, pool.acquire(POOL_KEY, HOST_KEY, 0, clientB), "pooled");
        // Handed out to B, for the exchange that acquired it: not the old client's.
        assertEquals(Claim.NOT_OWNER, c.claim(clientA));
        assertEquals(Claim.BUSY, c.claim(clientB), "the acquiring exchange has it");
        assertEquals(Finish.KEPT, c.finish(clientB, UpstreamConnectionLimits.NONE, true));
        assertEquals(Claim.NOT_OWNER, c.claim(clientA));
        assertEquals(Claim.CLAIMED, c.claim(clientB));
        // The old client's teardown, or a late finish of its, leaves it be.
        assertEquals(GiveUp.NOT_OWNER, c.giveUp(clientA));
        assertEquals(Finish.NOT_OWNER, c.finish(clientA, UpstreamConnectionLimits.NONE, true));
        assertTrue(c.isOpen());
    }

    /**
     * A connection just made or leased for an exchange is in it before it is published: the
     * teardown before the request is sent leaves it to the exchange, which closes it.
     */
    @Test
    void aFreshConnectionGivenUpBeforeItsRequestIsClosedNotPooled() throws IOException {
        ServerConnection c = leased();
        c.ownForExchange(clientA);
        assertEquals(GiveUp.IN_EXCHANGE, teardown(c, clientA));
        assertNull(pool.acquire(POOL_KEY, HOST_KEY, 0, OWNER), "not pooled: a new reservation");
        pool.cancel(HOST_KEY);
        assertEquals(Finish.CLOSE, c.finish(clientA, UpstreamConnectionLimits.NONE, true));
        assertEquals(Claim.NOT_OWNER, c.claim(clientA));
    }

    /** The teardown while an exchange has a kept connection: the end of the exchange closes it, whether it counts or not. */
    @Test
    void aConnectionGivenUpInAnExchangeIsClosedAsItEnds() throws IOException {
        for (boolean counted : new boolean[] {true, false}) {
            ServerConnection c = leased();
            c.own(clientA);
            assertEquals(Claim.CLAIMED, c.claim(clientA));
            assertEquals(GiveUp.IN_EXCHANGE, teardown(c, clientA));
            assertEquals(Finish.CLOSE, c.finish(clientA, UpstreamConnectionLimits.NONE, counted));
        }
    }

    /**
     * Retired at max_requests_per_connection 1 as its exchange ends: the exchange closes it, and the
     * teardown just after neither pools it nor touches it.
     */
    @Test
    void aConnectionRetiredAsItsExchangeEndsIsTheExchangesToClose() throws IOException {
        ServerConnection c = leased();
        c.own(clientA);
        assertEquals(Claim.CLAIMED, c.claim(clientA));
        assertEquals(Finish.CLOSE, c.finish(clientA, UpstreamConnectionLimits.of(1, null, Duration.ZERO), true));
        assertEquals(GiveUp.NOT_OWNER, teardown(c, clientA));
        assertTrue(c.isOpen(), "the exchange closes it");
    }

    /** Kept after its exchange: idle, then the teardown pools it. Not before. */
    @Test
    void aConnectionKeptAfterItsExchangeIsPooledByTheTeardown() throws IOException {
        ServerConnection c = leased();
        c.ownForExchange(clientA);
        assertEquals(Finish.KEPT, c.finish(clientA, UpstreamConnectionLimits.of(2, null, Duration.ZERO), true));
        assertEquals(GiveUp.IDLE, teardown(c, clientA));
        assertSame(c, pool.acquire(POOL_KEY, HOST_KEY, 0, OWNER));
    }

    /**
     * A per-request lease goes back to the pool as its exchange ends; the teardown, at the same
     * time, finds it no longer its own: exactly one of the two gives it back.
     */
    @Test
    void aPerRequestLeaseIsGivenBackOnce() throws IOException {
        ServerConnection c = leased();
        c.ownForExchange(clientA);
        assertEquals(Finish.KEPT, c.finish(clientA, UpstreamConnectionLimits.NONE, true));
        assertEquals(GiveUp.IDLE, teardown(c, clientA));
        assertEquals(GiveUp.NOT_OWNER, teardown(c, clientA));
        assertSame(c, pool.acquire(POOL_KEY, HOST_KEY, 0, OWNER));
        assertNull(pool.acquire(POOL_KEY, HOST_KEY, 0, OWNER), "pooled once: the next is a new reservation");
        pool.cancel(HOST_KEY);
    }

    /**
     * Client A gave its idle connection back to the pool and client B acquired it at once: A, a step
     * behind, never claims, holds, finishes or gives up what is now B's, though B has not used it yet.
     */
    @Test
    void aStaleOwnerCannotTouchAConnectionAnotherClientJustAcquired() throws IOException {
        ServerConnection c = leased();
        c.own(clientA);
        assertEquals(GiveUp.IDLE, teardown(c, clientA));
        assertSame(c, pool.acquire(POOL_KEY, HOST_KEY, 0, clientB));
        assertEquals(Claim.NOT_OWNER, c.claim(clientA));
        assertFalse(c.hold(clientA), "B's: A holds no tunnel on it");
        assertEquals(Finish.NOT_OWNER, c.finish(clientA, UpstreamConnectionLimits.NONE, true));
        assertEquals(GiveUp.NOT_OWNER, c.giveUp(clientA));
        assertEquals(Finish.KEPT, c.finish(clientB, UpstreamConnectionLimits.NONE, true), "B's exchange had it");
        assertEquals(Claim.CLAIMED, c.claim(clientB));
    }

    /**
     * Client A's stream took its idle connection, and A's teardown pooled it before the stream
     * claimed it; another stream of A then acquired it from the pool. The first stream's reference
     * claims nothing: the connection is in the second's exchange from its acquisition on.
     */
    @Test
    void aConnectionJustAcquiredIsInTheAcquiringExchange() throws IOException {
        ServerConnection c = leased();
        c.own(clientA);
        assertEquals(GiveUp.IDLE, teardown(c, clientA));
        assertSame(c, pool.acquire(POOL_KEY, HOST_KEY, 0, clientA));
        assertEquals(Claim.BUSY, c.claim(clientA), "the stale reference");
        c.ownForExchange(clientA);
        assertEquals(Finish.KEPT, c.finish(clientA, UpstreamConnectionLimits.NONE, true));
        assertEquals(Claim.CLAIMED, c.claim(clientA));
    }

    /** Another exchange of the owner never claims a connection one has. */
    @Test
    void anExchangeClaimsAConnectionInUseByNoOther() throws IOException {
        ServerConnection c = leased();
        c.own(clientA);
        assertEquals(Claim.CLAIMED, c.claim(clientA));
        assertEquals(Claim.BUSY, c.claim(clientA));
        assertEquals(Finish.KEPT, c.finish(clientA, UpstreamConnectionLimits.NONE, false));
        assertEquals(Claim.CLAIMED, c.claim(clientA));
        c.close();
        assertEquals(Finish.KEPT, c.finish(clientA, UpstreamConnectionLimits.NONE, false));
        assertEquals(Claim.CLOSED, c.claim(clientA));
    }

    /**
     * A connection whose TLS handshake is deferred (a {@code CONNECT}'s, its server handshake not run
     * yet) is no pooled TLS connection: given back, it is closed, and the next lease is a new one.
     */
    @Test
    void aConnectionWithItsTlsPendingIsNeverPooled() throws IOException {
        ServerConnection c = leased();
        c.tlsPending = true;
        pool.release(c);
        assertFalse(c.isOpen());
        assertNull(pool.acquire(POOL_KEY, HOST_KEY, 0, OWNER), "not pooled: a new reservation");
        pool.cancel(HOST_KEY);
    }

    /** Nor does the teardown pool one it gives up with its TLS pending. */
    @Test
    void aConnectionGivenUpWithItsTlsPendingIsClosed() throws IOException {
        ServerConnection c = leased();
        c.own(clientA);
        c.tlsPending = true;
        StreamServerConnections.giveUp(c, clientA);
        assertFalse(c.isOpen());
        assertNull(pool.acquire(POOL_KEY, HOST_KEY, 0, OWNER), "not pooled: a new reservation");
        pool.cancel(HOST_KEY);
    }

    /** The pool closing closes each idle connection on its own: one whose close throws leaves no other open. */
    @Test
    void aClosingPoolClosesEveryIdleConnectionThoughOneThrows() throws IOException {
        ServerConnection a = leased();
        ServerConnection b = leased();
        pool.release(a);
        pool.release(b);
        a.onDetach = () -> {
            throw new IllegalStateException("a hook failed");
        };
        b.onDetach = a.onDetach;
        pool.closeAll();
        assertFalse(a.isOpen());
        assertFalse(b.isOpen());
    }

    /**
     * A stream's connection made after its client connection closed (slower to connect than the
     * teardown was to come) is not owned: closed, and its exchange fails, never left in use.
     */
    @Test
    void aStreamsConnectionAddedAfterTheTeardownIsClosed() throws IOException {
        StreamServerConnections streams = new StreamServerConnections(clientA, 2);
        streams.releaseAll();
        ServerConnection c = leased();
        c.key = "k";
        c.ownForExchange(clientA);
        assertFalse(streams.add(c));
        assertFalse(c.isOpen());
        assertEquals(0, streams.size());
    }

    /**
     * A stream's idle connection whose member left its cluster, given up by the retirement as the
     * client's teardown gives up the client's connections: the retirement closes it, and nothing
     * keeps it.
     */
    @Test
    void aStreamsIdleConnectionRetiredAsTheTeardownRunsIsClosed() throws IOException {
        StreamServerConnections streams = new StreamServerConnections(clientA, 2);
        ServerConnection c = leased();
        c.key = "k";
        c.ownForExchange(clientA);
        streams.add(c);
        assertEquals(Finish.KEPT, c.finish(clientA, UpstreamConnectionLimits.NONE, true));
        streams.release(c);
        // (The teardown runs once the retirement has given the connection up, before it forgets it.)
        StreamServerConnections.leaving = left -> streams.releaseAll();
        try {
            streams.leftClusters(ClusterDns.Gone.addresses(java.util.Set.of("a.test:443"))).run();
        } finally {
            StreamServerConnections.leaving = null;
        }
        assertFalse(c.isOpen(), "closed by the retirement");
        assertEquals(0, streams.size());
    }

    /**
     * A client that gave its connection back to the pool, which another client has by now, does
     * not have it leave its cluster: the retirement leaves it to the one that has it.
     */
    @Test
    void aStaleOwnerCannotRetireAConnectionAnotherClientHas() throws IOException {
        ServerConnection c = leased();
        c.own(clientA);
        assertEquals(GiveUp.IDLE, teardown(c, clientA));
        assertSame(c, pool.acquire(POOL_KEY, HOST_KEY, 0, clientB));
        // (Kept by that client, idle between its exchanges.)
        assertEquals(Finish.KEPT, c.finish(clientB, UpstreamConnectionLimits.NONE, true));
        assertFalse(c.leaveCluster(clientA), "another client's");
        assertTrue(c.isOpen());
        assertEquals(Claim.CLAIMED, c.claim(clientB), "still that client's");
    }

    /** The last idle connection of a key taken from the pool takes the key with it. */
    @Test
    void thePoolKeepsNoKeyWithoutIdleConnections() throws IOException {
        ServerConnection c = leased();
        c.own(clientA);
        assertEquals(GiveUp.IDLE, teardown(c, clientA));
        assertEquals(1, pool.idleKeys());
        assertSame(c, pool.acquire(POOL_KEY, HOST_KEY, 0, OWNER));
        assertEquals(0, pool.idleKeys());
    }

    /** A stream's last idle connection of a key, taken or forgotten, takes the key with it. */
    @Test
    void aClientsStreamsKeepNoKeyWithoutIdleConnections() throws IOException {
        StreamServerConnections streams = new StreamServerConnections(clientA, 2);
        ServerConnection c = leased();
        c.key = "k";
        c.ownForExchange(clientA);
        streams.add(c);
        assertEquals(Finish.KEPT, c.finish(clientA, UpstreamConnectionLimits.NONE, true));
        streams.release(c);
        assertEquals(1, streams.idleKeys());
        assertSame(c, streams.take("k"));
        assertEquals(0, streams.idleKeys(), "taken");
        streams.release(c);
        assertTrue(streams.remove(c));
        assertEquals(0, streams.idleKeys(), "forgotten");
    }

    /**
     * A stream's exchange gives its connection back as the connection's member leaves its cluster,
     * which forgets and closes it: it is not kept idle after, nor its key.
     */
    @Test
    void aConnectionForgottenAsItIsReleasedIsNotKeptIdle() throws IOException {
        StreamServerConnections streams = new StreamServerConnections(clientA, 2);
        ServerConnection c = leased();
        c.key = "k";
        c.ownForExchange(clientA);
        streams.add(c);
        assertEquals(Finish.KEPT, c.finish(clientA, UpstreamConnectionLimits.NONE, true));
        StreamServerConnections.releasing = () -> {
            StreamServerConnections.releasing = null;
            streams.leftClusters(ClusterDns.Gone.addresses(java.util.Set.of(c.hostAndPort))).run();
        };
        try {
            streams.release(c);
        } finally {
            StreamServerConnections.releasing = null;
        }
        assertFalse(c.isOpen(), "closed as its member left");
        assertEquals(0, streams.idleKeys(), "a closed connection kept idle, and its key");
        assertNull(streams.take("k"));
    }

    /**
     * An idle pooled connection made with a name's TLS identity is retired when the name leaves its
     * address, which another name keeps; one made with the other name's is kept.
     */
    @Test
    void thePoolRetiresTheConnectionsOfANameThatLeftItsAddress() throws IOException {
        ServerConnection gone = leased();
        ServerConnection kept = leased();
        String identity = ClientConnection.identityKey(ClientConnection.memberIdentity("a.test"));
        String other = ClientConnection.identityKey(ClientConnection.memberIdentity("b.test"));
        pool.register(gone, POOL_KEY + identity, HOST_KEY);
        pool.register(kept, POOL_KEY + other, HOST_KEY);
        pool.release(gone);
        pool.release(kept);
        pool.retiring(new ClusterDns.Gone(java.util.Set.of(),
                java.util.Map.of("a.test:443", java.util.Set.of("a.test")))).run();
        assertFalse(gone.isOpen(), "a.test's, retired");
        assertTrue(kept.isOpen(), "b.test's, kept");
    }

    /** A tunnel holds its connection: the teardown then closes it rather than pool it. */
    @Test
    void aTunnelsConnectionIsNeverPooled() throws IOException {
        ServerConnection c = leased();
        c.own(clientA);
        assertTrue(c.hold(clientA));
        assertEquals(GiveUp.IN_EXCHANGE, teardown(c, clientA));
        assertFalse(c.hold(clientA), "given up: not the tunnel's");
    }

    /**
     * A stream's exchange took a client's idle connection, and the client's teardown gave it up
     * before the exchange claimed it: pooled, and the claim fails.
     */
    @Test
    void aStreamsConnectionTakenAsTheTeardownGivesItUpIsNotClaimed() throws IOException {
        StreamServerConnections streams = new StreamServerConnections(clientA, 2);
        ServerConnection c = leased();
        c.key = "k";
        c.ownForExchange(clientA);
        streams.add(c);
        assertEquals(Finish.KEPT, c.finish(clientA, UpstreamConnectionLimits.NONE, true));
        streams.release(c);
        assertSame(c, streams.take("k"));
        streams.releaseAll();
        assertEquals(Claim.NOT_OWNER, c.claim(clientA));
        assertSame(c, pool.acquire(POOL_KEY, HOST_KEY, 0, OWNER));
    }
}

package org.microproxy.impl;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.microproxy.PoolMetrics;
import org.microproxy.TestSupport;

/**
 * {@link SharedConnectionPool} on its own: keys, limits, validation, eviction and closing. The
 * connections are real loopback sockets with no traffic.
 */
class SharedConnectionPoolUnitTest {

    private static final String HOST_A = "PLAIN|a.test:80";
    private static final String HOST_B = "PLAIN|b.test:80";
    private static final String DIRECT_A = HOST_A + "|direct";
    /** The client an acquire hands a pooled connection to. */
    private static final Object OWNER = new Object();

    private ServerSocket listener;
    private final List<Socket> sockets = new ArrayList<>();
    private SharedConnectionPool pool;

    @BeforeEach
    void setUp() throws IOException {
        listener = new ServerSocket(0, 50, InetAddress.getLoopbackAddress());
    }

    @AfterEach
    void tearDown() throws IOException {
        if (pool != null) pool.closeAll();
        for (Socket s : sockets) s.close();
        listener.close();
    }

    private ServerConnection connection() throws IOException {
        Socket client = new Socket(listener.getInetAddress(), listener.getLocalPort());
        sockets.add(client);
        sockets.add(listener.accept());
        return new ServerConnection("k", "a.test:80", null, false, client,
                new ByteReader(client.getInputStream(), 1024), client.getOutputStream(),
                (InetSocketAddress) client.getRemoteSocketAddress(), null, new Trackers());
    }

    /** Reserves a slot for {@code poolKey} and registers a new connection in it. */
    private ServerConnection leaseNew(String poolKey, String hostKey) throws IOException {
        assertNull(pool.acquire(poolKey, hostKey, 0, OWNER), "expected a reservation, not a pooled connection");
        ServerConnection c = connection();
        pool.register(c, poolKey, hostKey);
        return c;
    }

    /**
     * One Error thrown both by the chained proxy's {@code disconnected()} and by a tracker's {@code
     * serverDisconnected} is thrown once, and what comes after them, the tunnel it runs through, is
     * still closed.
     */
    @Test
    void oneErrorThrownTwiceAsAConnectionClosesStillClosesItsTunnel() throws IOException {
        AssertionError shared = new AssertionError("shared");
        org.microproxy.ChainedProxy proxy = new org.microproxy.ChainedProxyAdapter() {
            @Override
            public void disconnected() {
                throw shared;
            }
        };
        Trackers trackers = new Trackers();
        trackers.add(new org.microproxy.ActivityTrackerAdapter() {
            @Override
            public void serverDisconnected(org.microproxy.FullFlowContext flowContext, InetSocketAddress serverAddress) {
                throw shared;
            }
        });
        Socket client = new Socket(listener.getInetAddress(), listener.getLocalPort());
        sockets.add(client);
        sockets.add(listener.accept());
        ServerConnection c = new ServerConnection("k", "a.test:80", proxy, false, client,
                new ByteReader(client.getInputStream(), 1024), client.getOutputStream(),
                (InetSocketAddress) client.getRemoteSocketAddress(), null, trackers);
        ServerConnection tunnel = connection();
        c.through = tunnel;
        org.junit.jupiter.api.Assertions.assertSame(shared, assertThrows(AssertionError.class, c::close));
        assertEquals(0, shared.getSuppressed().length, "not a failure to itself");
        assertTrue(tunnel.socket.isClosed(), "the tunnel it runs through, closed");
    }

    /** An idle connection evicted for room whose closing throws loses the acquisition nothing. */
    @Test
    void anEvictedConnectionThatThrowsAsItClosesLeavesTheAcquisition() throws IOException {
        pool = new SharedConnectionPool(1, 1, null);
        assertNull(pool.acquire(DIRECT_A, HOST_A, 0, OWNER));
        Socket client = new Socket(listener.getInetAddress(), listener.getLocalPort());
        sockets.add(client);
        sockets.add(listener.accept());
        org.microproxy.ChainedProxy throwing = new org.microproxy.ChainedProxyAdapter() {
            @Override
            public void disconnected() {
                throw new IllegalStateException("disconnected");
            }
        };
        ServerConnection c = new ServerConnection("k", "a.test:80", throwing, false, client,
                new ByteReader(client.getInputStream(), 1024), client.getOutputStream(),
                (InetSocketAddress) client.getRemoteSocketAddress(), null, new Trackers());
        pool.register(c, DIRECT_A, HOST_A);
        pool.release(c);
        // Another key for the same host: the idle one is evicted to make room.
        assertNull(pool.acquire(DIRECT_A + "|other", HOST_A, 0, OWNER), "a reservation");
        assertFalse(c.isOpen());
    }

    /**
     * A leased connection whose socket throws as it closes (a TLS tunnel over an HTTP/2 stream,
     * whose carrier closes with it and whose chained proxy's disconnected() throws): its place in
     * the pool comes back, and its own chained proxy and detach are still told, before the failure
     * is thrown.
     */
    @Test
    void aConnectionWhoseSocketThrowsAsItClosesStillLeavesThePool() throws IOException {
        pool = new SharedConnectionPool(1, 1, null);
        assertNull(pool.acquire(DIRECT_A, HOST_A, 0, OWNER));
        java.util.concurrent.atomic.AtomicBoolean throwing = new java.util.concurrent.atomic.AtomicBoolean(true);
        Socket client = new Socket(listener.getInetAddress(), listener.getLocalPort()) {
            @Override
            public synchronized void close() throws IOException {
                super.close();
                // (Once: the test's own teardown closes it again.)
                if (throwing.getAndSet(false)) throw new IllegalStateException("the carrier's disconnected()");
            }
        };
        sockets.add(client);
        sockets.add(listener.accept());
        java.util.concurrent.atomic.AtomicInteger disconnected = new java.util.concurrent.atomic.AtomicInteger();
        org.microproxy.ChainedProxy proxy = new org.microproxy.ChainedProxyAdapter() {
            @Override
            public void disconnected() {
                disconnected.incrementAndGet();
            }
        };
        ServerConnection c = new ServerConnection("k", "a.test:80", proxy, false, client,
                new ByteReader(client.getInputStream(), 1024), client.getOutputStream(),
                (InetSocketAddress) client.getRemoteSocketAddress(), null, new Trackers());
        java.util.concurrent.atomic.AtomicInteger detached = new java.util.concurrent.atomic.AtomicInteger();
        c.onDetach = detached::incrementAndGet;
        pool.register(c, DIRECT_A, HOST_A);
        assertEquals("the carrier's disconnected()", assertThrows(IllegalStateException.class, c::close).getMessage());
        assertEquals(List.of(1, 1), List.of(disconnected.get(), detached.get()));
        assertNull(pool.acquire(DIRECT_A, HOST_A, 0, OWNER), "the host's one place is free again");
    }

    @Test
    void returnedConnectionIsReusedForTheSameKey() throws IOException {
        pool = new SharedConnectionPool(10, 200, null);
        ServerConnection c = leaseNew(DIRECT_A, HOST_A);
        assertEquals(new PoolMetrics(1, 1, 0, 1, 0, 0, 0), pool.metrics());

        pool.release(c);
        assertEquals(new PoolMetrics(1, 0, 1, 1, 1, 0, 0), pool.metrics());

        assertSame(c, pool.acquire(DIRECT_A, HOST_A, 0, OWNER));
        assertEquals(new PoolMetrics(1, 1, 0, 2, 1, 0, 0), pool.metrics());
    }

    @Test
    void differentRoutesAndModesDoNotShareConnections() throws IOException {
        pool = new SharedConnectionPool(10, 200, null);
        ServerConnection direct = leaseNew(DIRECT_A, HOST_A);
        pool.release(direct);

        // Same target through a chained proxy, through another chained proxy, or over TLS: all new.
        ServerConnection viaProxy = leaseNew(HOST_A + "|HTTP:10.0.0.1:3128", HOST_A);
        ServerConnection viaOther = leaseNew(HOST_A + "|HTTP:10.0.0.2:3128", HOST_A);
        ServerConnection viaTlsProxy = leaseNew(HOST_A + "|HTTP:10.0.0.1:3128:tls", HOST_A);
        ServerConnection tls = leaseNew("TLS|a.test:80|direct", "TLS|a.test:80");
        assertEquals(5, pool.metrics().totalConnections());
        assertEquals(1, pool.metrics().idleConnections(), "the direct connection stayed in the pool");

        for (ServerConnection c : List.of(viaProxy, viaOther, viaTlsProxy, tls)) pool.release(c);
        assertSame(direct, pool.acquire(DIRECT_A, HOST_A, 0, OWNER));
        assertSame(viaOther, pool.acquire(HOST_A + "|HTTP:10.0.0.2:3128", HOST_A, 0, OWNER));
        assertSame(tls, pool.acquire("TLS|a.test:80|direct", "TLS|a.test:80", 0, OWNER));
    }

    @Test
    void perHostLimitBlocksOnlyThatHost() throws IOException {
        pool = new SharedConnectionPool(1, 200, null);
        ServerConnection a = leaseNew(DIRECT_A, HOST_A);
        long start = System.nanoTime();
        assertThrows(SharedConnectionPool.PoolExhaustedException.class, () -> pool.acquire(DIRECT_A, HOST_A, 100, OWNER));
        assertTrue(Duration.ofNanos(System.nanoTime() - start).toMillis() >= 80, "waited for a connection first");
        // Routes to the same host count against the same limit.
        assertThrows(SharedConnectionPool.PoolExhaustedException.class,
                () -> pool.acquire(HOST_A + "|HTTP:10.0.0.1:3128", HOST_A, 0, OWNER));
        assertNull(pool.acquire(HOST_B + "|direct", HOST_B, 0, OWNER), "other hosts are not limited");
        pool.cancel(HOST_B);

        a.close();
        assertNull(pool.acquire(DIRECT_A, HOST_A, 0, OWNER), "a closed connection frees its slot");
    }

    /** One host's connections are split by TLS identity and destination allowance, but share the host's limit. */
    @Test
    void perHostLimitEvictsAnIdleConnectionOfAnotherKeyToThatHost() throws IOException {
        pool = new SharedConnectionPool(2, 200, null);
        ServerConnection other = leaseNew(HOST_B + "|direct", HOST_B);
        pool.release(other);
        ServerConnection oldest = leaseNew(DIRECT_A + "|allow=1", HOST_A);
        ServerConnection newer = leaseNew(DIRECT_A + "|allow=2", HOST_A);
        pool.release(oldest);
        pool.release(newer);

        assertNull(pool.acquire(DIRECT_A, HOST_A, 0, OWNER), "room was made for a connection of its own");
        assertFalse(oldest.isOpen(), "the one idle the longest");
        assertTrue(newer.isOpen());
        assertTrue(other.isOpen(), "closing another host's would not help");
        assertEquals(1, pool.metrics().evictionCount());
        assertSame(newer, pool.acquire(DIRECT_A + "|allow=2", HOST_A, 0, OWNER));
        assertThrows(SharedConnectionPool.PoolExhaustedException.class, () -> pool.acquire(DIRECT_A, HOST_A, 0, OWNER),
                "connections in use are never closed for it");
    }

    @Test
    void aRequestWaitingAtThePerHostLimitTakesTheRoomOfAReturnedConnectionItCannotUse() throws Exception {
        pool = new SharedConnectionPool(1, 200, null);
        ServerConnection inUse = leaseNew(DIRECT_A + "|allow=1", HOST_A);
        CompletableFuture<ServerConnection> waiting = CompletableFuture.supplyAsync(() -> {
            try {
                return pool.acquire(DIRECT_A, HOST_A, 10_000, OWNER);
            } catch (IOException e) {
                throw new java.io.UncheckedIOException(e);
            }
        });
        pool.release(inUse);
        assertNull(waiting.get(5, TimeUnit.SECONDS));
        TestSupport.eventually("the returned connection is closed", () -> !inUse.isOpen());
    }

    @Test
    void cancelledReservationFreesItsSlot() throws IOException {
        pool = new SharedConnectionPool(1, 1, null);
        assertNull(pool.acquire(DIRECT_A, HOST_A, 0, OWNER));
        assertEquals(1, pool.metrics().totalConnections());
        pool.cancel(HOST_A);
        assertEquals(0, pool.metrics().totalConnections());
        assertNull(pool.acquire(DIRECT_A, HOST_A, 0, OWNER));
    }

    @Test
    void totalLimitEvictsTheOldestIdleConnection() throws IOException {
        pool = new SharedConnectionPool(10, 1, null);
        ServerConnection a = leaseNew(DIRECT_A, HOST_A);
        pool.release(a);
        ServerConnection b = leaseNew(HOST_B + "|direct", HOST_B);
        assertFalse(a.isOpen(), "the idle connection to a.test made room");
        assertTrue(b.isOpen());
        assertEquals(new PoolMetrics(1, 1, 0, 2, 1, 1, 0), pool.metrics());
    }

    @Test
    void idleConnectionClosedByTheServerIsNotHandedOut() throws IOException {
        pool = new SharedConnectionPool(10, 200, null);
        ServerConnection c = leaseNew(DIRECT_A, HOST_A);
        pool.release(c);
        c.socket.close(); // as if the server had closed it while idle
        assertNull(pool.acquire(DIRECT_A, HOST_A, 0, OWNER), "a stale connection is discarded, a new one reserved");
        PoolMetrics m = pool.metrics();
        assertEquals(1, m.validationFailureCount());
        assertEquals(1, m.totalConnections(), "only the new reservation is counted");
        assertEquals(0, m.idleConnections());
    }

    @Test
    void releasingAClosedConnectionDropsIt() throws IOException {
        pool = new SharedConnectionPool(10, 200, null);
        ServerConnection c = leaseNew(DIRECT_A, HOST_A);
        c.close();
        pool.release(c);
        assertEquals(new PoolMetrics(0, 0, 0, 1, 0, 0, 0), pool.metrics());
    }

    @Test
    void waitingLeaseGetsTheReturnedConnection() throws Exception {
        pool = new SharedConnectionPool(1, 1, null);
        ServerConnection c = leaseNew(DIRECT_A, HOST_A);
        CompletableFuture<ServerConnection> waiter = new CompletableFuture<>();
        Thread.ofVirtual().start(() -> {
            try {
                waiter.complete(pool.acquire(DIRECT_A, HOST_A, 5000, OWNER));
            } catch (Throwable t) {
                waiter.completeExceptionally(t);
            }
        });
        Thread.sleep(50);
        assertFalse(waiter.isDone(), "the second lease waits while the only connection is leased");
        pool.release(c);
        assertSame(c, waiter.get(5, TimeUnit.SECONDS));
    }

    @Test
    void idleConnectionsExpire() throws Exception {
        pool = new SharedConnectionPool(10, 200, Duration.ofMillis(100));
        ServerConnection c = leaseNew(DIRECT_A, HOST_A);
        pool.release(c);
        // Eviction removes the connection from metrics before closing its socket.
        for (int i = 0; i < 100 && (pool.metrics().totalConnections() > 0 || c.isOpen()); i++) {
            Thread.sleep(20);
        }
        assertEquals(0, pool.metrics().totalConnections());
        assertEquals(1, pool.metrics().evictionCount());
        assertFalse(c.isOpen());
    }

    @Test
    void aConnectionPastTheMaxConnectionDurationIsNeverHandedOut() throws Exception {
        Duration max = Duration.ofMillis(500);
        pool = new SharedConnectionPool(10, 200, null, UpstreamConnectionLimits.of(0, max, Duration.ZERO));
        ServerConnection c = leaseNew(DIRECT_A, HOST_A);
        pool.release(c);
        assertSame(c, pool.acquire(DIRECT_A, HOST_A, 0, OWNER), "still young: handed out");
        pool.release(c);

        // The limit is a duration: the wait is what is tested.
        long left = c.openedAt + max.toNanos() - System.nanoTime();
        if (left > 0) TimeUnit.NANOSECONDS.sleep(left);
        assertNull(pool.acquire(DIRECT_A, HOST_A, 0, OWNER), "too old: a reservation for a new connection instead");
        // (The evictor, if it took it first, closes it just after it stops counting it.)
        TestSupport.eventually("the expired connection closed", () -> !c.isOpen());
        assertEquals(1, pool.metrics().totalConnections(), "only the new reservation counts");
        assertEquals(1, pool.metrics().evictionCount());
        assertTrue(c.retireIfDue(UpstreamConnectionLimits.NONE), "it stays retired");
    }

    @Test
    void theEvictorRetiresAnIdleConnectionAtTheMaxConnectionDuration() throws Exception {
        pool = new SharedConnectionPool(10, 200, null, UpstreamConnectionLimits.of(0, Duration.ofMillis(200), Duration.ZERO));
        ServerConnection c = leaseNew(DIRECT_A, HOST_A);
        pool.release(c);
        TestSupport.eventually("the evictor closed the expired connection",
                () -> !c.isOpen() && pool.metrics().totalConnections() == 0);
        assertEquals(1, pool.metrics().evictionCount());
    }

    @Test
    void aConnectionThatCarriedItsMaxRequestsIsClosedInsteadOfPooled() throws IOException {
        UpstreamConnectionLimits limits = UpstreamConnectionLimits.of(2, Duration.ZERO, Duration.ZERO);
        pool = new SharedConnectionPool(10, 200, null, limits);
        ServerConnection c = leaseNew(DIRECT_A, HOST_A);
        assertFalse(c.exchangeEnded(limits), "one request of two");
        pool.release(c);
        assertSame(c, pool.acquire(DIRECT_A, HOST_A, 0, OWNER));
        c.requests = 2; // as if its exchange had ended without the check
        pool.release(c);
        assertFalse(c.isOpen());
        assertEquals(0, pool.metrics().totalConnections());
        assertEquals(0, pool.metrics().idleConnections());
    }

    @Test
    void theLimitsRetireAtTheirEdges() {
        UpstreamConnectionLimits limits = UpstreamConnectionLimits.of(3, Duration.ofSeconds(10), Duration.ofSeconds(5));
        long opened = 1_000;
        long ten = Duration.ofSeconds(10).toNanos();
        assertNull(limits.due(2, opened, opened + ten - 1));
        assertEquals(UpstreamConnectionLimits.Reason.MAX_REQUESTS, limits.due(3, opened, opened));
        assertEquals(UpstreamConnectionLimits.Reason.MAX_DURATION, limits.due(0, opened, opened + ten));
        assertEquals(UpstreamConnectionLimits.Reason.MAX_REQUESTS, limits.due(3, opened, opened + ten),
                "its requests come first");
        assertEquals(1, limits.untilExpiry(opened, opened + ten + 5));
        assertEquals(Duration.ofSeconds(5).toNanos(), limits.drainNanos());
        assertSame(UpstreamConnectionLimits.NONE, UpstreamConnectionLimits.of(0, Duration.ZERO, Duration.ofSeconds(5)));
        assertFalse(UpstreamConnectionLimits.NONE.any());
        assertNull(UpstreamConnectionLimits.NONE.due(Integer.MAX_VALUE, 0, Long.MAX_VALUE));
        assertThrows(IllegalArgumentException.class, () -> new UpstreamConnectionLimits(-1, 0, 0));
    }

    @Test
    void closeAllClosesIdleConnectionsAndRefusesNewLeases() throws IOException {
        pool = new SharedConnectionPool(10, 200, Duration.ofMinutes(1));
        ServerConnection idle = leaseNew(DIRECT_A, HOST_A);
        pool.release(idle);
        ServerConnection leased = leaseNew(HOST_B + "|direct", HOST_B);

        pool.closeAll();
        assertFalse(idle.isOpen());
        assertTrue(leased.isOpen(), "a connection in use is left to finish its exchange");
        assertThrows(SharedConnectionPool.PoolExhaustedException.class, () -> pool.acquire(DIRECT_A, HOST_A, 1000, OWNER));

        pool.release(leased);
        assertFalse(leased.isOpen(), "returned after closeAll, it is closed instead of pooled");
        assertEquals(0, pool.metrics().totalConnections());
        pool.closeAll(); // idempotent
    }
}

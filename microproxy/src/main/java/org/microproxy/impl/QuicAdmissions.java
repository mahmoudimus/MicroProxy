package org.microproxy.impl;

import io.github.mahmoudimus.quic.ConnectionId;
import io.github.mahmoudimus.quic.QuicConnection;
import io.github.mahmoudimus.quic.QuicServer;
import io.github.mahmoudimus.quic.connection.ConnectionError;
import io.github.mahmoudimus.quic.connection.ServerConfig;
import io.github.mahmoudimus.quic.packet.PacketDecodeException;
import io.github.mahmoudimus.quic.packet.PacketType;
import io.github.mahmoudimus.quic.packet.ProtectedPacket;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import java.util.concurrent.locks.ReentrantLock;

/**
 * Admits the HTTP/3 listener's connections, at their first datagram: a QUIC connection holds memory
 * from then on, long before its handshake is complete and the proxy is given it. Each takes a place
 * among the client connections ({@link DownstreamConnectionLimits}), which the connection the listener
 * accepts keeps ({@link #accepted}), and which comes back if the handshake never completes.
 *
 * <p>The source of a first datagram may be forged. So once {@link #retryFrom} handshakes are under way,
 * clients are first asked to repeat an address-bound token (Retry, RFC 9000 section 8.1.2), which holds
 * nothing here: forged addresses cannot take more places than those. One address may have at most {@link
 * #PER_ADDRESS} handshakes under way, and all together {@link #MOST}; datagrams beyond them are dropped,
 * and clients send them again.
 *
 * <p>Nor does anybody make room for an address before it is proven. With no place free a client gets a
 * Retry too, and once it has answered that it goes on without a place, as few as {@link #retryFrom} at a
 * time; when its handshake is complete it is admitted as a TCP connection is, whoever has to make room.
 *
 * <p>A connection starts with a receive window of {@link #SMALL_WINDOW} when there is not memory to spare
 * for the options': QUIC lets a client fill it before anything it sent is looked at.
 */
final class QuicAdmissions implements QuicServer.DatagramFilter, QuicConnection.Observer {

    /** With as many handshakes under way, clients' addresses are validated. */
    static final int RETRY_FROM = 64;
    /** {@link #RETRY_FROM}, or a sixteenth of the places if those are fewer; for tests to change. */
    volatile int retryFrom;
    /** The most handshakes under way from one address, or one IPv6 {@code /64}. */
    static final int PER_ADDRESS = 256;
    /** {@link #PER_ADDRESS}, for tests to change. */
    volatile int perAddress = PER_ADDRESS;
    /** The most handshakes under way. */
    static final int MOST = 2048;
    static final long SMALL_WINDOW = 64 * 1024;
    /** The smallest datagram a client's first Initial comes in (RFC 9000 section 14.1). */
    private static final int MIN_INITIAL_DATAGRAM = 1200;

    /** How a connection is accepted: with the options' window or the small one, after a Retry or at once. */
    interface Configs {
        /** @param named takes the group that the handshake finds; null for one that may find none */
        ServerConfig of(long window, boolean retry, AtomicReference<GroupConnections.Named> named);
    }

    /**
     * A handshake under way: whose it is, and its place; null for one that has none yet.
     *
     * @param named whose the server name is that it asked for; null without groups
     */
    record Handshake(InetAddress address, DownstreamConnectionLimits.Permit permit, AtomicReference<GroupConnections.Named> named) {}

    private final DefaultHttpProxyServer server;
    private final long window;
    private final boolean alwaysRetry;
    private final ServerConfig[] configs = new ServerConfig[4];
    private final Configs make;
    private final ReentrantLock lock = new ReentrantLock();
    /**
     * The handshakes under way, by the connection ID that each began with, which is random and stays the
     * connection's wherever its client moves. Guarded by lock.
     */
    private final Map<ConnectionId, Handshake> pending = new HashMap<>();
    /** How many of them have no place. Guarded by lock. */
    private int unplaced;
    /** How many of them each address has. Guarded by lock. */
    private final Map<InetAddress, Integer> pendingOf = new HashMap<>();
    private QuicServer quic;

    QuicAdmissions(DefaultHttpProxyServer server, Configs configs) {
        this.server = server;
        this.make = configs;
        this.window = server.http3Options.connectionReceiveWindow();
        this.alwaysRetry = server.http3Options.retry();
        int places = server.downstreamLimits.limit();
        this.retryFrom = places == 0 ? RETRY_FROM : Math.clamp(places / 16, 1, RETRY_FROM);
        long small = Math.min(window, SMALL_WINDOW);
        for (int i = 0; i < 4; i++) this.configs[i] = configs.of((i & 1) == 0 ? window : small, i >= 2, null);
    }

    /** The configuration of the listener itself, for what this does not take. */
    ServerConfig config() {
        return configs[alwaysRetry ? 2 : 0];
    }

    /** Sees {@code quic}'s new clients from now on; those before are the listener's to refuse. */
    void start(QuicServer quic) {
        lock.lock();
        try {
            this.quic = quic;
        } finally {
            lock.unlock();
        }
    }

    @Override
    public boolean filter(InetSocketAddress from, ByteBuffer datagram) {
        ConnectionId destination;
        boolean token;
        try {
            ProtectedPacket first = ProtectedPacket.parse(datagram.duplicate(), 0);
            if (first.type() != PacketType.INITIAL || datagram.remaining() < MIN_INITIAL_DATAGRAM) return false;
            destination = first.destinationId();
            token = first.token().length > 0;
        } catch (PacketDecodeException e) {
            return false;
        }
        InetAddress address = TunnelListener.key(from.getAddress());
        QuicServer quic;
        boolean retry;
        lock.lock();
        try {
            quic = this.quic;
            if (quic == null) return false;
            retry = alwaysRetry || pending.size() >= retryFrom;
            if (!retry || token) {
                // (The endpoint takes what is for a connection it has. One that is just ending is not to be started again uncounted.)
                if (pending.containsKey(destination) || pending.size() >= MOST || pendingOf.getOrDefault(address, 0) >= perAddress) {
                    server.stats.listener().quicHandshakesDropped.inc();
                    return true;
                }
            }
        } finally {
            lock.unlock();
        }
        if (retry && !token) {
            // Answered without a trace of it here.
            quic.inject(from, datagram, configs[2]);
            return true;
        }
        DownstreamConnectionLimits.Permit permit = server.admitUnprovenQuic(from);
        if (!permit.admitted()) {
            if (permit.refusal().perClient()) {
                server.overflowed(permit, from);
                refuse(quic, from, datagram);
                return true;
            }
            permit = null;
            retry = true;
            if (!token) {
                quic.inject(from, datagram, configs[2]);
                return true;
            }
        }
        // (What one handshake found is no other's: with groups each has a configuration of its own.)
        AtomicReference<GroupConnections.Named> named = server.groupConnections == null || server.groupsLogIn ? null : new AtomicReference<>();
        boolean large = window <= SMALL_WINDOW || permit != null && permit.takeSpare(window - SMALL_WINDOW);
        lock.lock();
        try {
            if (permit == null) {
                if (unplaced >= retryFrom) {
                    server.stats.listener().quicHandshakesDropped.inc();
                    return true;
                }
                unplaced++;
            }
            pending.put(destination, new Handshake(address, permit, named));
            pendingOf.merge(address, 1, Integer::sum);
        } finally {
            lock.unlock();
        }
        ByteBuffer copy = ByteBuffer.allocate(datagram.remaining()).put(datagram.duplicate()).flip();
        boolean begun = false;
        try {
            quic.inject(from, datagram, named == null ? configs[(large ? 0 : 1) + (retry ? 2 : 0)]
                    : make.of(large ? window : Math.min(window, SMALL_WINDOW), retry, named));
            begun = quic.knows(from, copy);
        } finally {
            // No connection came of it: a packet that did not decrypt, a token that was not ours.
            if (!begun) forget(destination);
        }
        return true;
    }

    /** Tells the client that the proxy is full, which it need not wait to find out; by a server's answer that holds nothing. */
    private void refuse(QuicServer quic, InetSocketAddress from, ByteBuffer datagram) {
        if (quic.connectionCount() > 0) quic.inject(from, datagram, configs[0].toBuilder().maxConnections(1).build());
    }

    private void forget(ConnectionId began) {
        Handshake handshake = remove(began);
        if (handshake != null && handshake.permit() != null) handshake.permit().release();
    }

    private Handshake remove(ConnectionId began) {
        lock.lock();
        try {
            Handshake handshake = pending.remove(began);
            if (handshake == null) return null;
            if (handshake.permit() == null) unplaced--;
            pendingOf.computeIfPresent(handshake.address(), (a, n) -> n > 1 ? n - 1 : null);
            return handshake;
        } finally {
            lock.unlock();
        }
    }

    /** The handshake of a connection that the listener has accepted; null if it is not known here. */
    Handshake accepted(QuicConnection connection) {
        return remove(connection.initialDestinationId());
    }

    /** {@return how many handshakes are under way} */
    int pending() {
        lock.lock();
        try {
            return pending.size();
        } finally {
            lock.unlock();
        }
    }

    @Override
    public void closed(QuicConnection connection, QuicConnection.Stats stats, ConnectionError reason, boolean handshakeCompleted) {
        // (Accepted, the place is the client connection's.)
        forget(connection.initialDestinationId());
    }

    /** Tells {@code others} of a QUIC server's connections, and gives their handshakes the time that TLS over TCP has. */
    static QuicConnection.Observer deadline(DefaultHttpProxyServer server, List<QuicConnection.Observer> others) {
        return deadline(server.tlsHandshakeTimeout, Http2Endpoint.TIMERS, others);
    }

    static QuicConnection.Observer deadline(Duration limit, ScheduledExecutorService timers, List<QuicConnection.Observer> others) {
        return new QuicConnection.Observer() {
            private final ConcurrentHashMap<QuicConnection, ScheduledFuture<?>> deadlines = new ConcurrentHashMap<>();

            @Override
            public void opened(QuicConnection c) {
                for (QuicConnection.Observer o : others) o.opened(c);
                if (limit.isZero()) return;
                // (A connection tells of itself on one thread, in order: its end, which takes this away, cannot come before. The time
                // may be up before it is noted here, so that it asks the connection and not this.)
                deadlines.put(c, timers.schedule(() -> {
                    // (Not on the timers' thread: each of these takes the connection's lock.)
                    Thread.ofVirtual().start(() -> {
                        if (!c.isHandshakeComplete()) c.close(0x0100, "handshake timeout");
                    });
                }, limit.toNanos(), TimeUnit.NANOSECONDS));
            }

            private void cancel(QuicConnection c) {
                ScheduledFuture<?> deadline = deadlines.remove(c);
                if (deadline != null) deadline.cancel(false);
            }

            @Override
            public void handshakeCompleted(QuicConnection c, Duration elapsed) {
                cancel(c);
                for (QuicConnection.Observer o : others) o.handshakeCompleted(c, elapsed);
            }

            @Override
            public void closed(QuicConnection c, QuicConnection.Stats stats, ConnectionError reason, boolean completed) {
                cancel(c);
                for (QuicConnection.Observer o : others) o.closed(c, stats, reason, completed);
            }
        };
    }
}

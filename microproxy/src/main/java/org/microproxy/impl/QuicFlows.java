package org.microproxy.impl;

import io.github.mahmoudimus.quic.ConnectionId;
import io.github.mahmoudimus.quic.QuicConnection;
import io.github.mahmoudimus.quic.QuicServer;
import io.github.mahmoudimus.quic.connection.ServerConfig;
import io.github.mahmoudimus.quic.connection.TransportConfig;
import io.github.mahmoudimus.quic.packet.PacketDecodeException;
import io.github.mahmoudimus.quic.packet.PacketType;
import io.github.mahmoudimus.quic.packet.ProtectedPacket;
import io.github.mahmoudimus.quic.tls.CertifiedKey;
import io.github.mahmoudimus.quic.tls.TlsConfig;
import java.io.IOException;
import java.lang.System.Logger.Level;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.PortUnreachableException;
import java.net.ProtocolException;
import java.net.StandardProtocolFamily;
import java.nio.ByteBuffer;
import java.nio.channels.ClosedChannelException;
import java.nio.channels.DatagramChannel;
import java.time.Duration;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.Iterator;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.locks.Condition;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.Function;
import org.microproxy.ClientHello;
import org.microproxy.FullFlowContext;
import org.microproxy.Http3Options;
import org.microproxy.KeyMaterial;
import org.microproxy.impl.ScopedState.Within;

/**
 * The client flows of QUIC that reaches the proxy without being sent to it, flow by flow: their
 * datagrams held while {@link QuicClientHello} reads the ClientHello, the decision ({@link
 * ClientConnection#decideTransparentQuic}), then the flow intercepted as HTTP/3, intercepted
 * stream by stream ({@link QuicSession}), or relayed untouched. Shared by the transparent QUIC
 * listener ({@link TransparentQuicListener}, whose datagrams come from one UDP socket) and by QUIC
 * inside CONNECT-UDP flows ({@link MasqueQuic}, whose datagrams come from the flows and whose QUIC
 * server has no socket): an {@link Origin} says where each flow's server is and how it is relayed.
 *
 * <p><b>Demultiplexing.</b> The datagrams reach a {@link QuicServer}, whose endpoint routes those
 * of intercepted connections by the connection IDs the proxy issued, before anything else sees
 * them (so a client that moves to new connection IDs after the handshake stays on its
 * connection). The server's {@link QuicServer.DatagramFilter} ({@link #filter}) gets every other
 * datagram, and keeps flows by client address: each flow knows the Destination Connection ID of
 * the client's Initial packets and, once relayed from a socket of its own, the connection IDs its
 * server chose (the Source Connection IDs of the server's long header packets). A short header
 * packet that names none of those (the server issued more IDs in encrypted frames) goes to the
 * client address's most recently active relayed flow, and so do packets of versions the proxy
 * cannot read.
 *
 * <p><b>Clients that move.</b> An intercepted connection follows its client to a new address
 * itself (RFC 9000 section 9): the QUIC server routes by the connection IDs the proxy issued,
 * whatever the source, validates the new path, and answers there. A relayed flow cannot: the proxy
 * cannot read the client's packets, nor the NEW_CONNECTION_ID frames in which the server gave the
 * client the IDs it moves to. A short header packet from an address with no flow goes, in order, to
 * the relayed flow that knows its Destination Connection ID (from any address: the client kept its
 * ID, or the proxy learned it), to the flow of the same client IP address whose known server IDs
 * share the longest prefix of at least {@value #MIN_CID_PREFIX} bytes with it (servers that encode
 * routing information in their IDs), or else to the most recently active relayed flow of that IP
 * address, which covers a NAT rebinding (a new port). The flow then takes the new address: the
 * server's datagrams go there, as a NAT sends replies to the latest mapping. When a flow's server
 * IDs all have one length, the IDs a client switches to are learned at that length, so later
 * packets match exactly. The limits: a client that changes IP address and connection ID at once is
 * found only by prefix; between several flows of one IP address the fallback can pick the wrong
 * one; and since the proxy can neither validate the new path nor tell a newer packet from a
 * replayed one, anyone who can send from the client's IP address with a connection ID of the flow
 * can turn its replies elsewhere until the client sends again (the end-to-end connection itself
 * stays the client's, and the server validates nothing, since its path to the proxy is unchanged).
 *
 * <p><b>New flows.</b> A client's first Initial starts a pending flow: its datagrams are held while
 * {@link QuicClientHello} reads the ClientHello from them (decrypting the Initial packets), then
 * {@link ClientConnection#decideTransparentQuic} decides, on a thread of its own, with the server
 * its origin names. An intercepted flow's datagrams are then {@linkplain QuicServer#inject
 * injected} into the QUIC server, whose handshake presents a certificate for the SNI; the
 * connection it accepts is served by the {@link ClientConnection} that decided ({@link #acceptLoop},
 * by client address and the Initials' Destination Connection ID): HTTP/3, or, for QUIC
 * intercepted stream by stream, a {@link QuicSession} with the connection to the server made
 * while deciding, whose ALPN and datagram support the client's connection is accepted with (a
 * {@link ServerConfig} of its own). A relayed flow goes back to its origin when the origin relays
 * it (a CONNECT-UDP flow's socket), else gets a UDP socket to its server, which its client's
 * datagrams are written to, and a virtual thread that sends the server's datagrams back to the
 * client from the QUIC server's socket (so that the NAT that redirected the client maps the replies
 * back to the address the client sent to).
 *
 * <p><b>Bounds.</b> Pending flows, in total and per client IP address; the datagrams and bytes
 * each holds, and the bytes all hold together; how long one may stay pending; relayed flows, in
 * total and per client IP address, and how long one lives idle ({@link Http3Options}).
 *
 * <p><b>Threads and locks.</b> The QUIC server's receiving thread (or the CONNECT-UDP flows'
 * threads) runs the filter; {@link #lock} guards the flows, and is held while datagrams are
 * injected or written to a relay socket, so that they keep their order. Trackers and the client
 * connections' callbacks run outside it. No {@code synchronized}.
 */
final class QuicFlows implements AutoCloseable {

    private static final System.Logger LOG = System.getLogger(QuicFlows.class.getName());

    /** The datagrams a pending flow holds, retransmissions included. */
    private static final int MAX_HELD_DATAGRAMS = 2 * QuicClientHello.MAX_DATAGRAMS;
    /** The bytes a pending flow holds. */
    private static final int MAX_HELD_BYTES = 64 * 1024;
    /** The smallest datagram a client's first Initial comes in (RFC 9000 section 14.1). */
    private static final int MIN_INITIAL_DATAGRAM = 1200;
    /** Server connection IDs a relayed flow remembers. */
    private static final int MAX_SERVER_CIDS = 8;
    /** The shortest prefix a short header packet's Destination Connection ID must share with a flow's server ID. */
    static final int MIN_CID_PREFIX = 4;
    /** How long an intercepted connection may take to complete its handshake. */
    private static final long HANDSHAKE_NANOS = TimeUnit.SECONDS.toNanos(10);
    /** Streams of each kind a client of QUIC intercepted stream by stream may open at once. */
    private static final int STREAMS = 100;
    /** The DATAGRAM frames such a client may send ahead of the proxy, in bytes. */
    private static final int DATAGRAM_BUFFER = 1024 * 1024;

    /**
     * Where a flow comes from: who its server is, how it is relayed, and who serves it. The
     * transparent listener has one for every flow; a CONNECT-UDP flow is one of its own.
     */
    interface Origin {

        /** The server a flow with {@code hello} goes to; null when none can be told (the flow is dropped). */
        HostAndPort destination(ClientHello hello);

        /** The server's address, to relay to or connect to. */
        InetSocketAddress address(HostAndPort destination) throws IOException;

        /** A client connection that decides on a flow from {@code client}, and serves it if intercepted. */
        ClientConnection connection(InetSocketAddress client);

        /** Whether the flow is a CONNECT-UDP flow's. */
        boolean masque();

        /**
         * Relays a flow itself, its {@code held} datagrams first, and from then on every datagram
         * its client sends; {@code connection} (null when nothing was decided: the ClientHello was
         * unreadable) is told when the flow ends ({@link ClientConnection#endTransparentQuic}).
         * False to have the flow relayed from a socket of its own (or dropped, when nothing was
         * decided). Holds the flows' lock.
         */
        boolean relay(ClientConnection connection, List<ByteBuffer> held);

        /**
         * A datagram of no flow that the origin relays itself, once it has decided to: true when
         * the origin took it (a datagram that raced the decision). Holds the flows' lock.
         */
        default boolean takeRelayed(ByteBuffer datagram) {
            return false;
        }

        /**
         * The proxy intercepted the flow's connection, which the origin closes when it ends first
         * (unless the client moved the connection elsewhere meanwhile).
         */
        default void intercepted(QuicConnection connection) {}
    }

    private enum State {
        /** Reading the ClientHello. */
        PENDING,
        /** The ClientHello is read; the decision is being made. */
        DECIDING,
        /** Its datagrams go to the QUIC server, until it routes them itself. */
        INTERCEPTED,
        /** Its datagrams go to the server. */
        RELAYED
    }

    /** A client flow: a client address and the Destination Connection ID of its Initials. */
    private record FlowKey(InetSocketAddress client, ConnectionId destinationId) {}

    /**
     * An intercepted flow whose QUIC handshake is under way: who serves it once accepted, the
     * configuration it is accepted with (null for HTTP/3's), and, when it is relayed stream by
     * stream, the connection to its server.
     */
    private record Accepting(ClientConnection client, String sni, long deadline, Origin origin, ServerConfig config,
            QuicSession.Upstream upstream) {}

    private final class Flow {
        /** The client's address: where a relayed flow's replies go; it follows a client that moves. */
        volatile InetSocketAddress client;
        final ConnectionId destinationId;
        final Origin origin;
        State state = State.PENDING;
        /** Whether the flow counts as pending, against the bounds. */
        boolean counted = true;
        QuicClientHello reader;
        final ArrayDeque<ByteBuffer> held = new ArrayDeque<>();
        int heldBytes;
        /** Until when the flow may stay pending, or keeps routing to the QUIC server. */
        long deadline;
        /** When a datagram last went either way, for a relayed flow. */
        long lastActive;
        final Set<ConnectionId> serverIds = new LinkedHashSet<>();
        /** How the QUIC server accepts the intercepted connection; null for its own configuration. */
        ServerConfig config;
        DatagramChannel upstream;
        ClientConnection connection;
        FullFlowContext serverFlow;
        /** Bytes relayed from the client and from the server, counted when the relay ends. */
        long relayedIn;
        long relayedOut;

        Flow(InetSocketAddress client, ConnectionId destinationId, Origin origin, QuicClientHello reader, long now) {
            this.client = client;
            this.destinationId = destinationId;
            this.origin = origin;
            this.reader = reader;
            this.deadline = now + options.transparentPendingTimeout().toNanos();
        }

        boolean pending() {
            return state == State.PENDING || state == State.DECIDING;
        }

        String log() {
            return (origin.masque() ? "QUIC in CONNECT-UDP " : "transparent QUIC ") + client + " (" + destinationId + "): ";
        }
    }

    private final DefaultHttpProxyServer server;
    private final Http3Options options;
    /** The certificate for a server name; null when nothing can be intercepted. */
    private final Function<String, KeyMaterial> keys;
    /** The origin of a new client's flow; null for a client that has none (its datagrams are dropped). */
    private final Function<InetSocketAddress, Origin> origins;
    private final String name;
    /** {@code quic_transparent.*} or {@code masque.quic.*}. */
    private final ProtocolStats.QuicFlowStats stats;
    private final ReentrantLock lock = new ReentrantLock();
    private final Condition stopped = lock.newCondition();
    // Guarded by lock.
    private final Map<InetSocketAddress, List<Flow>> flows = new HashMap<>();
    private final Map<InetAddress, Integer> pendingBySource = new HashMap<>();
    private final Map<InetAddress, Integer> relayedBySource = new HashMap<>();
    private final Map<FlowKey, Accepting> accepting = new HashMap<>();
    /** Relayed flows by client IP address, for clients that move. */
    private final Map<InetAddress, List<Flow>> relayedByIp = new HashMap<>();
    /** Relayed flows by the server connection IDs they know. */
    private final Map<ConnectionId, Flow> byServerId = new HashMap<>();
    /** How many known server IDs have each length. */
    private final int[] serverIdLengths = new int[ConnectionId.MAX_LENGTH + 1];
    private int pending;
    private int relayed;
    private long heldBytes;
    private volatile boolean closed;

    /** Datagrams dropped: past a bound, unreadable Initials, refused flows. */
    private final AtomicLong dropped = new AtomicLong();
    /** Relayed flows whose client moved to a new address. */
    private final AtomicLong moves = new AtomicLong();
    private final ServerConfig smallWindow;
    private volatile QuicServer quic;
    private Thread acceptor;
    private final AcceptLoop<QuicConnection> accepts;
    private Thread sweeper;

    /**
     * @param keys the certificate for a server name, or null when no flow can be intercepted
     * @param origins the origin of a new client's flow, or null when it has none
     * @param name names the threads
     * @param stats counts the flows
     */
    QuicFlows(DefaultHttpProxyServer server, Function<String, KeyMaterial> keys, Function<InetSocketAddress, Origin> origins,
            String name, ProtocolStats.QuicFlowStats stats) {
        this.server = server;
        this.stats = stats;
        this.options = server.http3Options;
        this.keys = keys;
        this.origins = origins;
        this.name = name;
        // (How a flow is accepted without memory to spare for the options' receive window.)
        this.smallWindow = keys == null || options.connectionReceiveWindow() <= QuicAdmissions.SMALL_WINDOW ? null
                : Http3Listener.serverConfig(server, keys, false, null, null, QuicAdmissions.SMALL_WINDOW, options.retry());
        this.accepts = new AcceptLoop<>(name, () -> !closed, server::acceptFailed);
    }

    /** Starts serving the flows of {@code quic}, whose filter is {@link #filter}. */
    void start(QuicServer quic) {
        this.quic = quic;
        this.acceptor = Thread.ofVirtual().name(name + "-acceptor").start(this::acceptLoop);
        this.sweeper = Thread.ofVirtual().name(name + "-sweeper").start(this::sweepLoop);
    }

    /** Whether the acceptor runs. */
    boolean acceptWorks() {
        Thread t = acceptor;
        return !accepts.failing() && t != null && t.isAlive();
    }

    /** Whether flows can be intercepted at all: a CA issues the certificates. */
    boolean canIntercept() {
        return keys != null;
    }

    // ---------------------------------------------------------------------------------------
    // Datagrams from clients
    // ---------------------------------------------------------------------------------------

    /** Every datagram the QUIC server's connections do not claim: true when the flows took it. */
    boolean filter(InetSocketAddress from, ByteBuffer datagram) {
        Flow relay;
        lock.lock();
        try {
            if (closed) return true;
            Flow flow = find(from, datagram);
            if (flow == null) {
                Origin origin = origins.apply(from);
                if (origin != null && origin.takeRelayed(datagram)) return true;
                return newFlow(from, datagram, origin);
            }
            switch (flow.state) {
                case PENDING, DECIDING -> {
                    hold(flow, datagram);
                    if (flow.state == State.PENDING) read(flow, datagram);
                    return true;
                }
                case INTERCEPTED -> {
                    quic.inject(from, datagram, flow.config);
                    return true;
                }
                case RELAYED -> {
                    flow.lastActive = System.nanoTime();
                    flow.relayedIn += datagram.remaining();
                    write(flow, datagram);
                    relay = flow;
                }
                default -> throw new IllegalStateException();
            }
        } finally {
            lock.unlock();
        }
        if (!server.trackers.isEmpty()) {
            int n = datagram.remaining();
            ClientFlowContext flow = relay.connection.connectionFlowContext();
            flow.addBytesReceived(n);
            flow.addUpstreamSent(n);
            server.trackers.fire(t -> t.bytesReceivedFromClient(flow, n));
            server.trackers.fire(t -> t.bytesSentToServer(relay.serverFlow, n));
        }
        return true;
    }

    /**
     * The flow of a client's datagram: by the Destination Connection ID of a long header packet,
     * or the first bytes of a short header one; else, for anything but a new Initial, the client
     * address's most recently active relayed flow. A short header packet from an address with no
     * flow may be a relayed flow's client that moved ({@link #moved}). Holds lock.
     */
    private Flow find(InetSocketAddress from, ByteBuffer datagram) {
        if (!datagram.hasRemaining()) return null;
        List<Flow> list = flows.get(from);
        if (list == null) return moved(from, datagram);
        int at = datagram.position();
        boolean longHeader = (datagram.get(at) & 0x80) != 0;
        for (Flow f : list) {
            if (longHeader) {
                if (datagram.remaining() < 6) break;
                int length = datagram.get(at + 5) & 0xff;
                if (matches(datagram, at + 6, length, f.destinationId)) return f;
                for (ConnectionId id : f.serverIds) {
                    if (matches(datagram, at + 6, length, id)) return f;
                }
            } else {
                for (ConnectionId id : f.serverIds) {
                    if (matches(datagram, at + 1, id.length(), id)) return f;
                }
            }
        }
        if (longHeader && isInitial(datagram)) return null;
        Flow latest = latestRelayed(list);
        if (latest != null && !longHeader) learnClientId(latest, datagram);
        return latest;
    }

    private static Flow latestRelayed(List<Flow> list) {
        Flow latest = null;
        for (Flow f : list) {
            if (f.state == State.RELAYED && (latest == null || f.lastActive - latest.lastActive > 0)) latest = f;
        }
        return latest;
    }

    /**
     * The relayed flow a short header packet from an address without flows belongs to, if its
     * client moved there: by a server connection ID it knows, from any address; by prefix among the
     * flows of the client's IP address; or the most recently active of those. The flow then takes
     * the new address. Holds lock.
     */
    private Flow moved(InetSocketAddress from, ByteBuffer datagram) {
        int at = datagram.position();
        if ((datagram.get(at) & 0x80) != 0) return null; // migration happens after the handshake
        Flow flow = byKnownId(datagram);
        String how = "its connection ID";
        if (flow == null) {
            List<Flow> sameIp = relayedByIp.get(from.getAddress());
            if (sameIp == null || sameIp.isEmpty()) return null;
            flow = byPrefix(sameIp, datagram);
            how = "a connection ID prefix";
            if (flow == null) {
                flow = latestRelayed(sameIp);
                how = "its IP address";
            }
            if (flow == null) return null;
            learnClientId(flow, datagram);
        }
        Flow f = flow;
        String by = how;
        InetSocketAddress old = f.client;
        LOG.log(Level.DEBUG, () -> f.log() + "the client moved to " + from + " (found by " + by + "); relaying its replies there");
        rekey(f, from);
        moves.incrementAndGet();
        if (!old.getAddress().equals(from.getAddress())) {
            decrement(relayedBySource, old.getAddress());
            relayedBySource.merge(from.getAddress(), 1, Integer::sum);
        }
        return f;
    }

    /** The relayed flow that knows the Destination Connection ID of a short header packet. Holds lock. */
    private Flow byKnownId(ByteBuffer datagram) {
        int at = datagram.position();
        for (int length = 1; length <= ConnectionId.MAX_LENGTH; length++) {
            if (serverIdLengths[length] == 0 || at + 1 + length > datagram.limit()) continue;
            Flow f = byServerId.get(ConnectionId.of(bytes(datagram, at + 1, length)));
            if (f != null && f.state == State.RELAYED) return f;
        }
        return null;
    }

    /**
     * The flow whose server IDs share the longest prefix, of at least {@value #MIN_CID_PREFIX}
     * bytes, with the Destination Connection ID of a short header packet; ties go to the most
     * recently active. Holds lock.
     */
    private static Flow byPrefix(List<Flow> candidates, ByteBuffer datagram) {
        int at = datagram.position() + 1;
        Flow best = null;
        int bestPrefix = MIN_CID_PREFIX - 1;
        for (Flow f : candidates) {
            if (f.state != State.RELAYED) continue;
            for (ConnectionId id : f.serverIds) {
                int n = 0;
                while (n < id.length() && at + n < datagram.limit() && datagram.get(at + n) == id.get(n)) n++;
                if (n > bestPrefix || n == bestPrefix && best != null && n >= MIN_CID_PREFIX
                        && f.lastActive - best.lastActive > 0) {
                    best = f;
                    bestPrefix = n;
                }
            }
        }
        return best;
    }

    /** Moves a flow to another client address. Holds lock. */
    private void rekey(Flow f, InetSocketAddress to) {
        List<Flow> list = flows.get(f.client);
        if (list != null && list.remove(f) && list.isEmpty()) flows.remove(f.client);
        if (f.state == State.RELAYED) unindexIp(f);
        f.client = to;
        flows.computeIfAbsent(to, k -> new ArrayList<>(1)).add(f);
        if (f.state == State.RELAYED) relayedByIp.computeIfAbsent(to.getAddress(), k -> new ArrayList<>(1)).add(f);
    }

    private void unindexIp(Flow f) {
        List<Flow> sameIp = relayedByIp.get(f.client.getAddress());
        if (sameIp != null && sameIp.remove(f) && sameIp.isEmpty()) relayedByIp.remove(f.client.getAddress());
    }

    /**
     * Learns the Destination Connection ID of a client's short header packet that matched none of
     * its relayed flow's server IDs (the client switched to one the server gave it in a
     * NEW_CONNECTION_ID frame), when those IDs all have one length, which the new one presumably
     * has too. Holds lock.
     */
    private void learnClientId(Flow flow, ByteBuffer datagram) {
        if (flow.serverIds.isEmpty()) return;
        int length = -1;
        for (ConnectionId id : flow.serverIds) {
            if (length >= 0 && id.length() != length) return; // lengths vary: the ID cannot be told
            length = id.length();
        }
        int at = datagram.position();
        if (length <= 0 || at + 1 + length + 1 + 16 > datagram.limit()) return;
        remember(flow, ConnectionId.of(bytes(datagram, at + 1, length)));
    }

    /** Adds a server connection ID to a relayed flow's, forgetting its oldest past the bound. Holds lock. */
    private void remember(Flow flow, ConnectionId id) {
        if (id.isEmpty() || flow.serverIds.contains(id)) return;
        if (flow.serverIds.size() >= MAX_SERVER_CIDS) {
            ConnectionId oldest = flow.serverIds.iterator().next();
            flow.serverIds.remove(oldest);
            unindex(flow, oldest);
        }
        flow.serverIds.add(id);
        if (flow.state == State.RELAYED) index(flow, id);
    }

    private void index(Flow flow, ConnectionId id) {
        Flow previous = byServerId.put(id, flow);
        if (previous == null) serverIdLengths[id.length()]++;
    }

    private void unindex(Flow flow, ConnectionId id) {
        if (byServerId.remove(id, flow)) serverIdLengths[id.length()]--;
    }

    private static byte[] bytes(ByteBuffer datagram, int at, int length) {
        byte[] b = new byte[length];
        datagram.get(at, b);
        return b;
    }

    private static boolean matches(ByteBuffer datagram, int at, int length, ConnectionId id) {
        if (id.length() != length || at + length > datagram.limit()) return false;
        for (int i = 0; i < length; i++) {
            if (datagram.get(at + i) != id.get(i)) return false;
        }
        return true;
    }

    /** Whether the datagram starts with an Initial packet of a version the proxy reads. */
    static boolean isInitial(ByteBuffer datagram) {
        try {
            return ProtectedPacket.parse(datagram.duplicate(), 0).type() == PacketType.INITIAL;
        } catch (PacketDecodeException e) {
            return false;
        }
    }

    /**
     * A datagram of no known flow: a new client's first Initial starts a pending flow, within the
     * bounds. Anything else is the QUIC server's to answer (Version Negotiation for unknown
     * versions, a stateless reset for unknown connections). Holds lock.
     */
    private boolean newFlow(InetSocketAddress from, ByteBuffer datagram, Origin origin) {
        QuicClientHello reader;
        try {
            reader = QuicClientHello.start(datagram);
        } catch (QuicClientHello.UnknownVersion e) {
            // Nowhere to relay it: the destination is in the ClientHello, which the proxy cannot
            // read. The server's Version Negotiation makes the client try a version it can.
            LOG.log(Level.DEBUG, () -> "QUIC " + from + ": " + e.getMessage() + "; Version Negotiation");
            return false;
        } catch (TlsClientHello.Malformed e) {
            return false;
        }
        if (origin == null || datagram.remaining() < MIN_INITIAL_DATAGRAM || server.refusesNewConnections()) {
            dropped.incrementAndGet();
            (datagram.remaining() < MIN_INITIAL_DATAGRAM ? stats.droppedMalformed : stats.droppedRefused).inc();
            return true;
        }
        InetAddress source = from.getAddress();
        if (pending >= options.transparentMaxPending()
                || pendingBySource.getOrDefault(source, 0) >= options.transparentMaxPendingPerSource()
                || heldBytes + datagram.remaining() > options.transparentMaxBufferedBytes()) {
            dropped.incrementAndGet();
            stats.droppedCap.inc();
            LOG.log(Level.DEBUG, () -> "QUIC " + from + ": too many new clients; dropping an Initial");
            return true;
        }
        Flow flow = new Flow(from, reader.destinationId(), origin, reader, System.nanoTime());
        flows.computeIfAbsent(from, k -> new ArrayList<>(1)).add(flow);
        stats.flowsActive.inc();
        stats.pendingInitials.inc();
        pending++;
        pendingBySource.merge(source, 1, Integer::sum);
        hold(flow, datagram);
        read(flow, datagram);
        return true;
    }

    /** Holds a pending flow's datagram, within the bounds. Holds lock. */
    private void hold(Flow flow, ByteBuffer datagram) {
        int n = datagram.remaining();
        if (flow.held.size() >= MAX_HELD_DATAGRAMS || flow.heldBytes + n > MAX_HELD_BYTES
                || heldBytes + n > options.transparentMaxBufferedBytes()) {
            dropped.incrementAndGet();
            stats.droppedCap.inc();
            return;
        }
        flow.held.add(datagram);
        flow.heldBytes += n;
        heldBytes += n;
    }

    /** Reads a pending flow's datagram for the ClientHello; once it is complete, decides. Holds lock. */
    private void read(Flow flow, ByteBuffer datagram) {
        ClientHello hello;
        try {
            hello = flow.reader.offer(datagram);
        } catch (TlsClientHello.Malformed | TlsClientHello.TooLarge e) {
            if (flow.origin.relay(null, new ArrayList<>(flow.held))) {
                // An origin that knows the destination without the ClientHello passes the flow on.
                LOG.log(Level.DEBUG, () -> flow.log() + "no readable ClientHello (" + e.getMessage() + "); relaying");
            } else {
                LOG.log(Level.DEBUG, () -> flow.log() + "no readable ClientHello (" + e.getMessage() + "); dropping");
                dropped.addAndGet(flow.held.size());
                stats.droppedMalformed.add(flow.held.size());
            }
            forget(flow);
            return;
        }
        if (hello == null) return;
        flow.reader = null;
        flow.state = State.DECIDING;
        Accepting retried = options.retry() ? retried(flow, hello) : null;
        if (retried != null) {
            // The client's Initials again, after the QUIC server's Retry: decided already.
            intercepted(flow, retried);
            return;
        }
        Thread.ofVirtual().name(name + "-decide").start(() -> decide(flow, hello));
    }

    /**
     * The decision on the client's flow that the QUIC server answered with a Retry: an intercepted
     * flow of the same client address and SNI whose handshake has not completed. Holds lock.
     */
    private Accepting retried(Flow flow, ClientHello hello) {
        for (Iterator<Map.Entry<FlowKey, Accepting>> it = accepting.entrySet().iterator(); it.hasNext(); ) {
            Map.Entry<FlowKey, Accepting> e = it.next();
            if (e.getKey().client().equals(flow.client) && e.getValue().sni().equalsIgnoreCase(String.valueOf(hello.sni()))) {
                it.remove();
                return e.getValue();
            }
        }
        return null;
    }

    // ---------------------------------------------------------------------------------------
    // Deciding
    // ---------------------------------------------------------------------------------------

    /** Decides on a flow whose ClientHello is read, on a thread of its own. */
    private void decide(Flow flow, ClientHello hello) {
        if (!flow.origin.masque() && server.overloadRefusesQuicFlow()) {
            drop(flow);
            return;
        }
        ClientConnection client = flow.origin.connection(flow.client);
        HostAndPort destination = flow.origin.destination(hello);
        if (destination == null) {
            LOG.log(Level.DEBUG, () -> flow.log() + "a ClientHello without SNI: the server cannot be told; dropping");
            ProtocolException e = new ProtocolException("transparent QUIC flow with a ClientHello without SNI");
            server.trackers.fire(t -> t.connectionExceptionCaught(client.connectionFlowContext(), e));
            drop(flow);
            return;
        }
        String hostAndPort = destination.toString();
        ClientConnection.QuicDecision decision = client.decideTransparentQuic(hello, hostAndPort, keys != null,
                flow.origin.masque());
        switch (decision.verdict()) {
            case INTERCEPT -> {
                LOG.log(Level.DEBUG, () -> flow.log() + "intercepting " + hostAndPort);
                accept(flow, client, hello, spareWindow(client) ? null : smallWindow, null);
            }
            case STREAMS -> {
                LOG.log(Level.DEBUG, () -> flow.log() + "intercepting " + hostAndPort + " stream by stream: "
                        + decision.reason());
                QuicSession.Upstream upstream = connect(flow, client, hello, destination);
                if (upstream == null) return;
                accept(flow, client, hello, streamsConfig(upstream), upstream);
            }
            case RELAY -> {
                LOG.log(Level.DEBUG, () -> flow.log() + "relaying to " + hostAndPort + ": " + decision.reason());
                relay(flow, client, destination);
            }
            case DROP -> {
                LOG.log(Level.DEBUG, () -> flow.log() + "dropping: " + decision.reason());
                drop(flow);
                client.endTransparentQuic(false);
            }
        }
    }

    /**
     * Whether as many handshakes are under way as flows may be pending, in all or from {@code source}: they
     * hold no place among the client connections yet, as their addresses may be forged. Holds lock.
     */
    private boolean handshakesFull(InetAddress source) {
        if (accepting.size() >= options.transparentMaxPending()) return true;
        int n = 0;
        for (FlowKey key : accepting.keySet()) if (key.client().getAddress().equals(source)) n++;
        return n >= options.transparentMaxPendingPerSource();
    }

    /** Whether there is memory for the options' receive window, which the client may fill before its handshake is done. */
    private boolean spareWindow(ClientConnection client) {
        if (smallWindow == null) return true;
        DownstreamConnectionLimits.Permit permit = client.permit();
        // (A flow of the transparent listener has no place yet, and is charged with it: acceptLoop.)
        if (permit == null) return server.downstreamLimits.pressure() < 0.5;
        return permit.takeSpare(options.connectionReceiveWindow() - QuicAdmissions.SMALL_WINDOW);
    }

    /** Hands an intercepted flow to the QUIC server, unless it was forgotten while being decided on. */
    private void accept(Flow flow, ClientConnection client, ClientHello hello, ServerConfig config,
            QuicSession.Upstream upstream) {
        lock.lock();
        try {
            if (!isGone(flow) && handshakesFull(flow.client.getAddress())) {
                LOG.log(Level.DEBUG, () -> flow.log() + "too many handshakes under way; dropping");
                dropped.addAndGet(flow.held.size());
                stats.droppedCap.add(flow.held.size());
                forget(flow);
            } else if (!isGone(flow)) {
                stats.interceptedTotal.inc();
                intercepted(flow, new Accepting(client, hello.sni(),
                        System.nanoTime() + options.transparentPendingTimeout().toNanos() + HANDSHAKE_NANOS,
                        flow.origin, config, upstream));
                return;
            }
        } finally {
            lock.unlock();
        }
        if (upstream != null) upstream.close();
        client.endTransparentQuic(false);
    }

    /** {@return what has the calling thread act as for {@code client}'s own request: its credential's binding and exchange allowance apply} */
    private Within asRequestOf(ClientConnection client) {
        return server.decisions.enter(client.connectionFlowContext(), server.live())
                .and(() -> server.destinations.allowance(client.quicDestinationAllowance()));
    }

    /** A socket for what is relayed to {@code remote}. */
    private record RelaySocket(InetSocketAddress remote, DatagramChannel channel) {}

    /**
     * The proxy's connection to the server of a flow intercepted stream by stream, made before the
     * client's handshake so that it can mirror the server's ALPN and datagram support; null when it
     * failed (the flow is dropped, as one that cannot be relayed is).
     */
    private QuicSession.Upstream connect(Flow flow, ClientConnection client, ClientHello hello, HostAndPort destination) {
        String hostAndPort = destination.toString();
        // (Known to the catch below once there is one.)
        InetSocketAddress[] found = new InetSocketAddress[1];
        try {
            return asRequestOf(client).call(() -> {
                InetSocketAddress address = flow.origin.address(destination);
                found[0] = address;
                server.destinations.verifyDatagrams(address, destination.host());
                Duration timeout = options.transparentPendingTimeout();
                QuicSession.Upstream upstream = client.connectQuic(hello, destination, address, timeout);
                if (!client.holdQuic(hostAndPort, address, flow.origin.masque(), () -> {
                    upstream.close();
                    client.close();
                })) {
                    upstream.close();
                    throw new IOException("the settings changed, and do not allow it any more");
                }
                return upstream;
            });
        } catch (IOException | RuntimeException e) {
            LOG.log(Level.DEBUG, () -> flow.log() + "cannot connect to " + hostAndPort + " (" + e + "); dropping");
            FullFlowContext serverFlow = new FullFlowContext(client.connectionFlowContext(), hostAndPort, null, found[0]);
            server.trackers.fire(t -> t.serverConnectionExceptionCaught(serverFlow, e));
            drop(flow);
            client.endTransparentQuic(false);
            return null;
        }
    }

    /**
     * How the client's connection of a flow intercepted stream by stream is accepted: a certificate
     * for its SNI, the ALPN protocol the server chose, DATAGRAM frames when the server takes them,
     * room for the streams of both kinds that either side opens, the options' congestion
     * controller, and no session tickets: what its streams carry is opaque, so no early data could
     * be judged safe to replay.
     */
    private ServerConfig streamsConfig(QuicSession.Upstream upstream) {
        String alpn = upstream.connection().alpn();
        TlsConfig tls = TlsConfig.builder()
                .alpnSelector(hello -> alpn != null && hello.alpnProtocols().contains(alpn) ? alpn : null)
                .certificateSelector(hello -> {
                    KeyMaterial key = keys.apply(hello.serverName());
                    return key == null ? null : new CertifiedKey(key.chain(), key.privateKey());
                })
                .build();
        int idle = server.idleTimeoutMillis();
        TransportConfig transport = TransportConfig.builder()
                .maxIdleTimeout(idle > 0 ? Duration.ofMillis(idle) : Duration.ZERO)
                .maxConcurrentBidiStreams(STREAMS)
                .maxConcurrentUniStreams(STREAMS)
                .streamReceiveWindow(options.streamReceiveWindow())
                .receiveWindow(options.connectionReceiveWindow())
                .sendWindow(Http3Listener.SEND_WINDOW)
                .datagramReceiveBufferSize(upstream.connection().maxDatagramSize() >= 0 ? DATAGRAM_BUFFER : 0)
                .congestionControl(Http3Listener.congestionControl(options))
                .qlog(QlogWriter.sink(server, true))
                .build();
        return ServerConfig.builder(tls).transport(transport).retry(options.retry()).build();
    }

    /** Whether the flow was forgotten while it was decided on (timed out, or the flows closed). Holds lock. */
    private boolean isGone(Flow flow) {
        if (closed) return true;
        List<Flow> list = flows.get(flow.client);
        return list == null || !list.contains(flow);
    }

    /**
     * Hands an intercepted flow's datagrams to the QUIC server, in order, and those that follow
     * until the server routes them itself; the connection it accepts goes to {@code a}'s client.
     * Holds lock.
     */
    private void intercepted(Flow flow, Accepting a) {
        unpend(flow);
        flow.state = State.INTERCEPTED;
        flow.config = a.config();
        flow.deadline = System.nanoTime() + options.transparentPendingTimeout().toNanos();
        Accepting displaced = accepting.put(new FlowKey(flow.client, flow.destinationId), a);
        // (A flow of the same key whose handshake outlived it. Not under the lock: it tells the trackers.)
        if (displaced != null) Thread.ofVirtual().name(name + "-abandon").start(() -> abandon(displaced));
        for (ByteBuffer datagram : flow.held) quic.inject(flow.client, datagram, a.config());
        release(flow);
    }

    /** Relays a flow to its server: by its origin, or from a socket of its own, its held datagrams first. */
    private void relay(Flow flow, ClientConnection client, HostAndPort destination) {
        String hostAndPort = destination.toString();
        boolean byOrigin = false;
        lock.lock();
        try {
            if (!isGone(flow) && flow.origin.relay(client, new ArrayList<>(flow.held))) {
                byOrigin = true;
                stats.relayedTotal.inc();
                forget(flow);
            }
        } finally {
            lock.unlock();
        }
        if (byOrigin) return;
        RelaySocket socket;
        try {
            socket = asRequestOf(client).call(() -> {
                InetSocketAddress to = flow.origin.address(destination);
                server.destinations.verifyDatagrams(to, destination.host());
                DatagramChannel opened = DatagramChannel.open(to.getAddress() instanceof Inet6Address
                        ? StandardProtocolFamily.INET6 : StandardProtocolFamily.INET);
                try {
                    opened.connect(to);
                } catch (IOException | RuntimeException e) {
                    opened.close();
                    throw e;
                }
                return new RelaySocket(to, opened);
            });
        } catch (IOException | RuntimeException e) {
            LOG.log(Level.DEBUG, () -> flow.log() + "cannot relay to " + hostAndPort + " (" + e + "); dropping");
            FullFlowContext serverFlow = new FullFlowContext(client.connectionFlowContext(), hostAndPort, null, null);
            server.trackers.fire(t -> t.serverConnectionExceptionCaught(serverFlow, e));
            drop(flow);
            client.endTransparentQuic(false);
            return;
        }
        InetSocketAddress remote = socket.remote();
        DatagramChannel channel = socket.channel();
        boolean started = false;
        lock.lock();
        try {
            InetAddress source = flow.client.getAddress();
            if (isGone(flow)) {
                // forgotten meanwhile
            } else if (relayed >= options.transparentMaxRelayFlows()
                    || relayedBySource.getOrDefault(source, 0) >= options.transparentMaxRelayFlowsPerSource()) {
                LOG.log(Level.DEBUG, () -> flow.log() + "too many relayed flows; dropping");
                dropped.addAndGet(flow.held.size());
                stats.droppedCap.add(flow.held.size());
                forget(flow);
            } else {
                unpend(flow);
                flow.state = State.RELAYED;
                flow.upstream = channel;
                flow.connection = client;
                flow.serverFlow = new FullFlowContext(client.connectionFlowContext(), hostAndPort, null, remote);
                flow.lastActive = System.nanoTime();
                relayed++;
                relayedBySource.merge(source, 1, Integer::sum);
                stats.relayedTotal.inc();
                relayedByIp.computeIfAbsent(source, k -> new ArrayList<>(1)).add(flow);
                for (ConnectionId id : flow.serverIds) index(flow, id);
                for (ByteBuffer datagram : flow.held) {
                    flow.relayedIn += datagram.remaining();
                    write(flow, datagram);
                }
                release(flow);
                started = true;
            }
        } finally {
            lock.unlock();
        }
        if (!started) {
            closeQuietly(channel);
            client.endTransparentQuic(false);
            return;
        }
        if (!client.holdQuic(hostAndPort, remote, flow.origin.masque(), () -> endNow(flow))) {
            endNow(flow);
            return;
        }
        InetSocketAddress local = null;
        try {
            if (channel.getLocalAddress() instanceof InetSocketAddress bound) local = bound;
        } catch (IOException e) {
            // closed meanwhile: the relay ends at once
        }
        client.connectionFlowContext().upstream(remote, local, hostAndPort, null);
        server.trackers.fire(t -> t.serverConnected(flow.serverFlow, remote));
        Thread.ofVirtual().name(name + "-relay").start(() -> relayReplies(flow));
    }

    /** Drops a flow that was refused or cannot go anywhere. */
    private void drop(Flow flow) {
        lock.lock();
        try {
            dropped.addAndGet(flow.held.size());
            stats.droppedRefused.add(flow.held.size());
            if (!isGone(flow)) forget(flow);
        } finally {
            lock.unlock();
        }
    }

    // ---------------------------------------------------------------------------------------
    // Relaying
    // ---------------------------------------------------------------------------------------

    /** Writes a client's datagram to a relayed flow's server. Holds lock, which keeps them in order. */
    private void write(Flow flow, ByteBuffer datagram) {
        try {
            flow.upstream.write(datagram.duplicate());
        } catch (PortUnreachableException e) {
            // ICMP from an earlier datagram; the server may come up, or the flow idles out.
        } catch (IOException e) {
            LOG.log(Level.DEBUG, () -> flow.log() + "relaying to the server failed: " + e);
        }
    }

    /** Sends a relayed flow's server datagrams to its client through the QUIC server, until it closes. */
    private void relayReplies(Flow flow) {
        ByteBuffer buf = ByteBuffer.allocate(65536);
        while (true) {
            buf.clear();
            try {
                flow.upstream.read(buf);
            } catch (PortUnreachableException e) {
                continue;
            } catch (ClosedChannelException e) {
                return;
            } catch (IOException e) {
                LOG.log(Level.DEBUG, () -> flow.log() + "reading from the server failed: " + e);
                return;
            }
            buf.flip();
            int n = buf.remaining();
            InetSocketAddress to;
            lock.lock();
            try {
                if (flow.upstream == null || !flow.upstream.isOpen()) return;
                flow.lastActive = System.nanoTime();
                flow.relayedOut += n;
                learnServerId(flow, buf);
                to = flow.client;
            } finally {
                lock.unlock();
            }
            quic.send(buf, to);
            if (!server.trackers.isEmpty()) {
                ClientFlowContext client = flow.connection.connectionFlowContext();
                client.addUpstreamReceived(n);
                client.addBytesSent(n);
                server.trackers.fire(t -> t.bytesReceivedFromServer(flow.serverFlow, n));
                server.trackers.fire(t -> t.bytesSentToClient(client, n));
            }
        }
    }

    /**
     * Remembers the connection ID a server chose, from the Source Connection ID of its long header
     * packets: the client's packets carry it as their Destination Connection ID. Holds lock.
     */
    private void learnServerId(Flow flow, ByteBuffer datagram) {
        int at = datagram.position();
        if (datagram.remaining() < 7 || (datagram.get(at) & 0x80) == 0) return;
        int dcidLength = datagram.get(at + 5) & 0xff;
        int scidAt = at + 6 + dcidLength;
        if (dcidLength > ConnectionId.MAX_LENGTH || scidAt >= datagram.limit()) return;
        int scidLength = datagram.get(scidAt) & 0xff;
        if (scidLength > ConnectionId.MAX_LENGTH || scidAt + 1 + scidLength > datagram.limit()) return;
        remember(flow, ConnectionId.of(bytes(datagram, scidAt + 1, scidLength)));
    }

    // ---------------------------------------------------------------------------------------
    // Accepting intercepted connections
    // ---------------------------------------------------------------------------------------

    private void acceptLoop() {
        accepts.run(new AcceptLoop.Source<>() {
            private boolean gone;

            @Override
            public QuicConnection accept(int millis) throws IOException {
                try {
                    return millis == 0 ? quic.accept() : quic.accept(Duration.ofMillis(millis));
                } catch (ClosedChannelException e) {
                    gone = true;
                    throw e;
                }
            }

            @Override
            public void serve(QuicConnection connection) {
                accepted(connection);
            }

            @Override
            public void drop(QuicConnection connection) {
                connection.close();
            }

            @Override
            public boolean isClosed() {
                return gone;
            }
        });
    }

    private void accepted(QuicConnection connection) {
        Accepting a;
        lock.lock();
        try {
            a = accepting.remove(new FlowKey(connection.remoteAddress(), connection.initialDestinationId()));
        } finally {
            lock.unlock();
        }
        if (a == null) {
            // Not one the flows decided to intercept (its decision has expired).
            connection.close(0x0100, "");
            return;
        }
        if (server.refusesNewConnections()) {
            connection.close(0x0100, "the proxy is stopping");
            abandon(a);
            return;
        }
        try {
            // The handshake proved the client's address: from now on it has a place. (A flow in a
            // CONNECT-UDP tunnel has that one's.)
            if (!a.origin().masque()) {
                DownstreamConnectionLimits.Permit permit = server.admitQuic(connection.remoteAddress());
                if (permit == null) {
                    connection.close(0x0107, "too many connections"); // H3_EXCESSIVE_LOAD
                    abandon(a);
                    return;
                }
                a.client().admitted(permit);
                if (a.config() == null && smallWindow != null) {
                    permit.takeSpare(options.connectionReceiveWindow() - QuicAdmissions.SMALL_WINDOW);
                }
                if (a.upstream() != null) permit.keep(); // no request will show its use
            }
            a.origin().intercepted(connection);
            if (a.upstream() != null) {
                server.acceptQuicStreams(connection, a.client(), a.upstream(), a.origin().masque());
            } else {
                server.acceptTransparentQuic(connection, a.client());
            }
        } catch (RuntimeException | Error e) {
            abandon(a);
            throw e;
        }
    }

    /** Gives up an intercepted flow that will not be served: its client connection ends, its server connection closes. */
    private static void abandon(Accepting a) {
        if (a.upstream() != null) a.upstream().close();
        a.client().endTransparentQuic(false);
    }

    // ---------------------------------------------------------------------------------------
    // Ending flows
    // ---------------------------------------------------------------------------------------

    /** Forgets flows past their time, every half second or so, until the flows close. */
    private void sweepLoop() {
        long period = Math.min(TimeUnit.MILLISECONDS.toNanos(500), options.transparentPendingTimeout().toNanos() / 2);
        while (true) {
            List<Flow> idle = new ArrayList<>();
            List<Accepting> abandoned = new ArrayList<>();
            lock.lock();
            try {
                if (!closed) stopped.awaitNanos(period);
                if (closed) return;
                long now = System.nanoTime();
                long idleNanos = options.transparentRelayIdleTimeout().toNanos();
                for (List<Flow> list : new ArrayList<>(flows.values())) {
                    for (Flow f : new ArrayList<>(list)) {
                        if (f.state == State.RELAYED) {
                            if (now - f.lastActive - idleNanos > 0) {
                                idle.add(f);
                                endRelay(f);
                            }
                        } else if (now - f.deadline > 0) {
                            if (f.pending()) {
                                LOG.log(Level.DEBUG, () -> f.log() + "still pending after "
                                        + options.transparentPendingTimeout().toMillis() + " ms; dropping");
                                dropped.addAndGet(f.held.size());
                                stats.droppedTimeout.add(f.held.size());
                            }
                            forget(f);
                        }
                    }
                }
                for (Iterator<Accepting> it = accepting.values().iterator(); it.hasNext(); ) {
                    Accepting a = it.next();
                    if (now - a.deadline() > 0) {
                        it.remove();
                        abandoned.add(a);
                    }
                }
            } catch (InterruptedException e) {
                return;
            } finally {
                lock.unlock();
            }
            for (Flow f : idle) relayEnded(f);
            for (Accepting a : abandoned) abandon(a);
        }
    }

    /**
     * Forgets the flows of {@code origin}, which ended (its CONNECT-UDP flow closed): pending ones,
     * those still routed to the QUIC server, and handshakes not yet accepted.
     */
    void forget(Origin origin) {
        List<Accepting> abandoned = new ArrayList<>();
        lock.lock();
        try {
            for (List<Flow> list : new ArrayList<>(flows.values())) {
                for (Flow f : new ArrayList<>(list)) {
                    if (f.origin != origin) continue;
                    if (f.state == State.RELAYED) {
                        endRelay(f);
                    } else {
                        forget(f);
                    }
                }
            }
            for (Iterator<Accepting> it = accepting.values().iterator(); it.hasNext(); ) {
                Accepting a = it.next();
                if (a.origin() == origin) {
                    it.remove();
                    abandoned.add(a);
                }
            }
        } finally {
            lock.unlock();
        }
        for (Accepting a : abandoned) abandon(a);
    }

    /** Takes a relayed flow out of the flows and closes its socket. Holds lock. */
    private void endRelay(Flow f) {
        closeQuietly(f.upstream);
        stats.relayRxBytes.add(f.relayedIn);
        stats.relayTxBytes.add(f.relayedOut);
        f.relayedIn = 0;
        f.relayedOut = 0;
        relayed--;
        decrement(relayedBySource, f.client.getAddress());
        unindexIp(f);
        for (ConnectionId id : f.serverIds) unindex(f, id);
        remove(f);
    }

    /** Ends a relayed flow, if it has not ended. */
    private void endNow(Flow f) {
        lock.lock();
        try {
            if (isGone(f)) return;
            endRelay(f);
        } finally {
            lock.unlock();
        }
        relayEnded(f);
    }

    /** Tells trackers and filters that a relayed flow ended. */
    private void relayEnded(Flow f) {
        LOG.log(Level.DEBUG, () -> f.log() + "relay closed");
        server.trackers.fire(t -> t.serverDisconnected(f.serverFlow, f.serverFlow.getRemoteAddress()));
        f.connection.endTransparentQuic(true);
    }

    /** Takes a pending or intercepted flow out of the flows. Holds lock. */
    private void forget(Flow flow) {
        unpend(flow);
        release(flow);
        remove(flow);
    }

    /** Stops counting a flow as pending. Holds lock. */
    private void unpend(Flow flow) {
        if (!flow.counted) return;
        flow.counted = false;
        stats.pendingInitials.dec();
        pending--;
        decrement(pendingBySource, flow.client.getAddress());
    }

    /** Lets go of the datagrams a flow held. Holds lock. */
    private void release(Flow flow) {
        heldBytes -= flow.heldBytes;
        flow.heldBytes = 0;
        flow.held.clear();
        flow.reader = null;
    }

    private void remove(Flow flow) {
        List<Flow> list = flows.get(flow.client);
        if (list == null || !list.remove(flow)) return;
        stats.flowsActive.dec();
        if (list.isEmpty()) flows.remove(flow.client);
    }

    private static void decrement(Map<InetAddress, Integer> counts, InetAddress key) {
        counts.computeIfPresent(key, (k, n) -> n > 1 ? n - 1 : null);
    }

    private static void closeQuietly(DatagramChannel channel) {
        if (channel == null) return;
        try {
            channel.close();
        } catch (IOException e) {
            // closing anyway
        }
    }

    // ---------------------------------------------------------------------------------------
    // For tests and monitoring
    // ---------------------------------------------------------------------------------------

    /** The flows pending: ClientHellos being read or decided on. */
    int pendingFlows() {
        lock.lock();
        try {
            return pending;
        } finally {
            lock.unlock();
        }
    }

    /** The flows relayed from sockets of their own. */
    int relayedFlows() {
        lock.lock();
        try {
            return relayed;
        } finally {
            lock.unlock();
        }
    }

    /** The bytes of datagrams pending flows hold. */
    long heldBytes() {
        lock.lock();
        try {
            return heldBytes;
        } finally {
            lock.unlock();
        }
    }

    /** The datagrams dropped so far. */
    long droppedDatagrams() {
        return dropped.get();
    }

    /** How often a relayed flow's client moved to a new address. */
    long relayMoves() {
        return moves.get();
    }

    /** Closes the relays and the QUIC server (and with it the intercepted connections). */
    @Override
    public void close() {
        List<Flow> relays = new ArrayList<>();
        List<Accepting> abandoned = new ArrayList<>();
        lock.lock();
        try {
            if (closed) return;
            closed = true;
            stopped.signalAll();
            for (List<Flow> list : new ArrayList<>(flows.values())) {
                for (Flow f : new ArrayList<>(list)) {
                    if (f.state == State.RELAYED) {
                        relays.add(f);
                        endRelay(f);
                    } else {
                        forget(f);
                    }
                }
            }
            abandoned.addAll(accepting.values());
            accepting.clear();
        } finally {
            lock.unlock();
        }
        for (Flow f : relays) relayEnded(f);
        for (Accepting a : abandoned) abandon(a);
        QuicServer q = quic;
        if (q != null) q.close();
        try {
            if (acceptor != null) acceptor.join(5000);
            if (sweeper != null) sweeper.join(5000);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }
}

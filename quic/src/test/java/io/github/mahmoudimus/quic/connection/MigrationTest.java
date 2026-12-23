/*
 * Ported in part from quinn-proto src/tests/mod.rs (migration,
 * migrate_detects_new_mtu_and_respects_original_peer_max_udp_payload_size,
 * path_changes_unblock_oversized_datagrams) (Apache-2.0), with tests of RFC 9000 sections 8.2, 9
 * and 9.6 that quinn does not have.
 */
package io.github.mahmoudimus.quic.connection;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.mahmoudimus.quic.ConnectionId;
import io.github.mahmoudimus.quic.congestion.RttEstimator;
import io.github.mahmoudimus.quic.crypto.Keys;
import io.github.mahmoudimus.quic.frame.Frame;
import io.github.mahmoudimus.quic.frame.FrameDecoder;
import io.github.mahmoudimus.quic.packet.Packet;
import io.github.mahmoudimus.quic.packet.PacketBuilder;
import io.github.mahmoudimus.quic.packet.PacketHeader;
import io.github.mahmoudimus.quic.packet.PacketNumber;
import io.github.mahmoudimus.quic.packet.PacketType;
import io.github.mahmoudimus.quic.packet.ProtectedPacket;
import java.io.ByteArrayOutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.Set;
import java.util.function.BooleanSupplier;
import org.junit.jupiter.api.Test;

/**
 * Connection migration between {@link Pair}s on a fake clock: a NAT rebinding in the middle of a
 * transfer, a change of address, failed path validation, the anti-amplification limit of a new
 * path, a spoofed source address, a client that probes a new path and one whose probe fails, the
 * preferred address, and {@code disable_active_migration} in both directions.
 */
class MigrationTest {

    private static final long MS = 1_000_000L;

    /** A transfer on one stream, driven a step at a time. */
    private static final class Transfer {
        final Pair pair;
        final Connection from;
        final Connection to;
        final ByteBuffer src;
        final StreamId stream;
        final ByteArrayOutputStream received = new ByteArrayOutputStream();
        final ByteBuffer buf = ByteBuffer.allocate(256 * 1024);
        StreamId accepted;
        boolean finished;
        boolean ended;

        Transfer(Pair pair, Connection from, Connection to, byte[] data) {
            this.pair = pair;
            this.from = from;
            this.to = to;
            this.src = ByteBuffer.wrap(data);
            this.stream = from.openStream(Dir.UNI);
        }

        void pump() throws StreamException {
            while (src.hasRemaining()) {
                try {
                    from.write(stream, src);
                } catch (StreamException e) {
                    assertEquals(StreamException.Kind.BLOCKED, e.kind());
                    break;
                }
            }
            if (!src.hasRemaining() && !finished) {
                from.finish(stream);
                finished = true;
            }
            if (accepted == null) {
                accepted = to.acceptStream(Dir.UNI);
            }
            while (accepted != null && !ended) {
                buf.clear();
                int n;
                try {
                    n = to.read(accepted, buf);
                } catch (StreamException e) {
                    assertEquals(StreamException.Kind.BLOCKED, e.kind());
                    break;
                }
                if (n < 0) {
                    ended = true;
                    break;
                }
                received.write(buf.array(), 0, n);
            }
        }

        /** Steps the pair until the condition holds or the transfer ends. */
        void runUntil(BooleanSupplier condition) throws StreamException {
            for (int i = 0; i < 1_000_000; i++) {
                pump();
                if (ended || condition.getAsBoolean()) {
                    return;
                }
                if (!pair.step()) {
                    pump();
                    if (!ended && !condition.getAsBoolean()) {
                        throw new AssertionError("stalled at " + received.size() + " bytes");
                    }
                    return;
                }
            }
            throw new AssertionError("never done");
        }

        byte[] finish() throws StreamException {
            runUntil(() -> false);
            assertTrue(ended, "the transfer ended");
            return received.toByteArray();
        }
    }

    private static byte[] data(int size) {
        byte[] data = new byte[size];
        new Random(size).nextBytes(data);
        return data;
    }

    private static Connection[] connected(Pair pair, ClientConfig clientConfig) {
        Connection client = pair.connect(clientConfig);
        Connection server = pair.serverConnection();
        pair.drive();
        return new Connection[] {client, server};
    }

    private static Connection[] connected(Pair pair) {
        return connected(pair, Pair.clientConfig());
    }

    private static Pair pair(ServerConfig.Builder server) {
        Pair pair = new Pair(EndpointConfig.defaults(), server.build(), EndpointConfig.defaults());
        pair.latency = 5 * MS;
        return pair;
    }

    private static Pair pair() {
        return pair(ServerConfig.builder(Pair.serverTls()));
    }

    private static <T extends ConnectionEvent> List<T> events(Connection c, Class<T> type) {
        List<T> out = new ArrayList<>();
        for (ConnectionEvent e : Pair.drainEvents(c)) {
            if (type.isInstance(e)) {
                out.add(type.cast(e));
            }
        }
        return out;
    }

    private static InetSocketAddress address(String ip, int port) throws Exception {
        return new InetSocketAddress(InetAddress.getByName(ip), port);
    }

    /** quinn's {@code migration}: a ping from a new port moves the server, and its bytes count. */
    @Test
    void migration() {
        Pair pair = new Pair();
        Connection client = pair.connect();
        Connection server = pair.serverConnection();
        pair.drive();
        pair.client.rebind(Pair.address(pair.client.address.getPort() + 1));
        client.ping();
        pair.driveClient();
        pair.driveServer();
        assertTrue(server.path().totalReceived > 0, "the ping counts for the new path's anti-amplification budget");
        pair.drive();
        assertEquals(pair.client.address, server.remoteAddress());
        assertTrue(server.path().isValidated());
    }

    /**
     * quinn's {@code migrate_detects_new_mtu_and_respects_original_peer_max_udp_payload_size}, with
     * a new IP address, which is what makes quinn start a fresh path there (its client is on IPv6).
     */
    @Test
    void migrationDetectsTheNewMtuAndKeepsThePeersMaxUdpPayloadSize() throws Exception {
        Pair pair = new Pair();
        pair.mtu = 1300;
        Connection client = pair.connect(ClientConfig.builder(Pair.clientTls())
                .transport(TransportConfig.builder().maxUdpPayloadSize(1400).build()).build());
        Connection server = pair.serverConnection();
        pair.drive();
        assertEquals(1293, client.currentMtu());
        assertEquals(1300, server.currentMtu());

        pair.mtu = 1500;
        pair.client.rebind(address("127.0.0.2", 50001));
        client.ping();
        pair.drive();
        assertEquals(pair.client.address, server.remoteAddress());
        assertEquals(1400, server.currentMtu(), "discovery ran again on the new path, up to the client's limit");
        assertEquals(1293, client.currentMtu(), "the client, which did not see a new path, keeps its MTU");
    }

    /** quinn's {@code path_changes_unblock_oversized_datagrams}: a smaller path MTU drops the datagrams that no longer fit. */
    @Test
    void pathChangesDropOversizedDatagrams() throws Exception {
        TransportConfig transport = TransportConfig.builder().datagramReceiveBufferSize(1 << 20).build();
        Pair pair = new Pair(EndpointConfig.defaults(), Pair.serverConfig(transport), EndpointConfig.defaults());
        Connection client = pair.connect(Pair.clientConfig(transport));
        Connection server = pair.serverConnection();
        pair.drive();
        int oldMax = server.maxDatagramSize();
        assertTrue(oldMax > 1200, "MTU discovery raised it: " + oldMax);
        server.sendDatagram(ByteBuffer.wrap(new byte[oldMax]));
        pair.mtu = 1200;
        pair.client.rebind(address("127.0.0.2", 50001));
        client.ping();
        pair.driveClient();
        pair.time += 1;
        pair.server.drive(pair.time); // the migration, then the server sends what fits
        assertEquals(pair.client.address, server.remoteAddress());
        assertTrue(server.maxDatagramSize() < oldMax);
        server.sendDatagram(ByteBuffer.wrap("small".getBytes(java.nio.charset.StandardCharsets.US_ASCII)));
        pair.drive();
        ByteBuffer got = client.receiveDatagram();
        assertNotNull(got);
        assertEquals(5, got.remaining(), "the oversized datagram was dropped, the small one arrived");
        assertEquals(null, client.receiveDatagram());
    }

    @Test
    void natRebindingMidTransferKeepsTheCongestionState() throws Exception {
        Pair pair = pair();
        Connection[] c = connected(pair);
        Connection client = c[0];
        Connection server = c[1];
        InetSocketAddress before = pair.client.address;
        byte[] data = data(3 << 20);
        Transfer t = new Transfer(pair, server, client, data);
        t.runUntil(() -> t.received.size() > data.length / 3);
        Pair.drainEvents(server);
        long window = server.congestionWindow();
        long rtt = server.rtt();
        ConnectionId cid = server.remoteCid();

        InetSocketAddress after = Pair.address(before.getPort() + 1);
        pair.client.rebind(after); // same IP, new port
        t.runUntil(() -> server.remoteAddress().equals(after));
        PathData path = server.path();
        assertEquals(after, path.remote());
        assertTrue(path.isValidating(), "the new path is being validated");
        assertTrue(server.congestionWindow() >= window, "a NAT rebinding keeps the congestion window");
        assertTrue(server.rtt() < 2 * rtt, "and the RTT");
        assertNotEquals(cid, server.remoteCid(), "a new connection ID of the client's, against linkability");
        assertEquals(List.of(new ConnectionEvent.PathUpdated(after, null)),
                events(server, ConnectionEvent.PathUpdated.class));

        t.runUntil(() -> server.path().isValidated());
        assertFalse(server.path().isValidating());
        assertArrayEquals(data, t.finish(), "every byte arrived");
        assertEquals(after, server.remoteAddress());
        assertTrue(server.isEstablished() && client.isEstablished());
    }

    /**
     * A NAT rebinding keeps the old path's RTT, so a validation timeout made from it alone is a few
     * of that path's PTOs. A client slower than that to answer from its new address (one busy, or
     * behind a loaded link) is waited for: RFC 9000 section 8.2.4 makes the timeout three times
     * the larger of the current PTO and the new path's as one without RTT samples would have it.
     */
    @Test
    void aRebindingClientSlowToAnswerIsWaitedFor() throws Exception {
        Pair pair = pair();
        Connection[] c = connected(pair);
        Connection client = c[0];
        Connection server = c[1];
        InetSocketAddress home = pair.client.address;
        byte[] data = data(2 << 20);
        Transfer t = new Transfer(pair, server, client, data);
        t.runUntil(() -> t.received.size() > data.length / 3);
        Pair.drainEvents(server);
        long pto = server.recovery().pto(SpaceId.DATA);
        // quiet for longer than three of the path's PTOs, far shorter than three new-path ones
        long quiet = 4 * pto;
        assertTrue(quiet < 3 * RttEstimator.DEFAULT_INITIAL_RTT, "a fast path's PTO: " + pto);

        InetSocketAddress after = Pair.address(home.getPort() + 1);
        pair.client.rebind(after);
        long[] firstFromAfter = {-1};
        pair.dropFromClient = d -> {
            if (firstFromAfter[0] < 0) {
                firstFromAfter[0] = pair.time; // the packet that moves the server
                return false;
            }
            return pair.time - firstFromAfter[0] < quiet;
        };
        t.runUntil(() -> server.remoteAddress().equals(after));
        t.runUntil(() -> server.path().isValidated() && server.remoteAddress().equals(after));
        assertEquals(List.of(new ConnectionEvent.PathUpdated(after, null)),
                events(server, ConnectionEvent.PathUpdated.class), "the server never went back to the old address");
        assertTrue(pair.time - firstFromAfter[0] >= quiet);
        pair.dropFromClient = d -> false;
        assertArrayEquals(data, t.finish(), "every byte arrived");
    }

    @Test
    void addressChangeValidatesThePathAndResetsCongestion() throws Exception {
        Pair pair = pair();
        Connection[] c = connected(pair);
        Connection client = c[0];
        Connection server = c[1];
        byte[] data = data(2 << 20);
        Transfer t = new Transfer(pair, server, client, data);
        t.runUntil(() -> t.received.size() > data.length / 3);
        long window = server.congestionWindow();
        ConnectionId cid = server.remoteCid();
        long initialWindow = server.recovery().congestion().initialWindow();
        assertNotEquals(initialWindow, window, "the window grew during the transfer");

        InetSocketAddress after = address("127.0.0.2", 51000); // another host: not a NAT rebinding
        pair.client.rebind(after);
        t.runUntil(() -> server.remoteAddress().equals(after));
        assertEquals(RttEstimator.DEFAULT_INITIAL_RTT, server.rtt(), "the RTT starts over");
        assertTrue(server.congestionWindow() <= initialWindow, "the congestion window starts over");
        assertEquals(RecoveryConfig.MIN_MTU, server.currentMtu(), "and so does the MTU");
        assertNotEquals(cid, server.remoteCid(), "a new connection ID of the client's");
        assertFalse(server.path().isValidated());

        t.runUntil(() -> server.path().isValidated());
        assertArrayEquals(data, t.finish());
        assertEquals(after, server.remoteAddress());
        assertTrue(server.rtt() < RttEstimator.DEFAULT_INITIAL_RTT, "measured on the new path");
    }

    /**
     * The client sends one packet from a new address, which it then loses: the server moves
     * there, gets no PATH_RESPONSE, and goes back to the old path, which it validated. Meanwhile it
     * sent the new address no more than three times what it got from there.
     */
    @Test
    void failedValidationFallsBackAndRespectsTheAmplificationLimit() throws Exception {
        Pair pair = pair();
        Connection[] c = connected(pair);
        Connection client = c[0];
        Connection server = c[1];
        InetSocketAddress home = pair.client.address;
        byte[] data = data(2 << 20);
        Transfer t = new Transfer(pair, server, client, data);
        t.runUntil(() -> t.received.size() > data.length / 3);
        Pair.drainEvents(server);

        InetSocketAddress away = Pair.address(home.getPort() + 7);
        pair.client.rebind(away);
        boolean[] sentOne = new boolean[1];
        pair.dropFromClient = d -> {
            if (sentOne[0]) {
                return true; // silent from now on: no PATH_RESPONSE, no PING
            }
            sentOne[0] = true;
            return false;
        };
        pair.driveClient();
        assertTrue(sentOne[0]);
        pair.client.rebind(home); // the new address is gone again: whatever goes there is lost
        t.runUntil(() -> server.remoteAddress().equals(away));
        long received = pair.serverBytesFrom.getOrDefault(away, 0L);
        assertTrue(received > 0);
        t.runUntil(() -> server.remoteAddress().equals(home));
        long sent = pair.serverBytesTo.getOrDefault(away, 0L);
        assertTrue(sent > 0, "the server challenged the new address");
        assertTrue(sent <= 3 * received, sent + " bytes sent to an unvalidated address after receiving " + received);
        assertEquals(List.of(new ConnectionEvent.PathUpdated(away, null), new ConnectionEvent.PathUpdated(home, null)),
                events(server, ConnectionEvent.PathUpdated.class));
        assertTrue(server.path().isValidated(), "back on the path validated before");

        pair.dropFromClient = d -> false;
        assertArrayEquals(data, t.finish());
        assertEquals(home, server.remoteAddress());
    }

    /** A new path that keeps sending gets no more than three times what came from it until validated. */
    @Test
    void unvalidatedPathIsLimitedToThreeTimesWhatItSent() throws Exception {
        Pair pair = pair();
        Connection[] c = connected(pair);
        Connection client = c[0];
        Connection server = c[1];
        byte[] data = data(1 << 20);
        Transfer t = new Transfer(pair, server, client, data);
        t.runUntil(() -> t.received.size() > data.length / 4);
        InetSocketAddress away = address("127.0.0.3", 40000);
        pair.client.rebind(away);
        // The client hears nothing on its new address: the server's datagrams there are lost, so
        // its path never validates while the client keeps acknowledging what arrived before
        pair.dropFromServer = d -> true;
        for (int i = 0; i < 200 && !server.remoteAddress().equals(away); i++) {
            pair.step();
        }
        assertEquals(away, server.remoteAddress());
        for (int i = 0; i < 50; i++) {
            client.ping();
            pair.step();
            long sent = pair.serverBytesTo.getOrDefault(away, 0L);
            long received = pair.serverBytesFrom.getOrDefault(away, 0L);
            assertTrue(sent <= 3 * received, sent + " > 3 * " + received);
        }
        assertTrue(pair.serverBytesTo.getOrDefault(away, 0L) > 0);
        assertFalse(server.path().isValidated());
    }

    /**
     * An attacker replays a client's datagram from another address. A replay that comes after the
     * original is a duplicate and moves nothing; one that overtakes it moves the server, which
     * challenges both paths and returns to the client's, whose answer is a newer packet.
     */
    @Test
    void spoofedSourceAddressDoesNotHijackTheConnection() throws Exception {
        Pair pair = pair();
        Connection[] c = connected(pair);
        Connection client = c[0];
        Connection server = c[1];
        InetSocketAddress home = pair.client.address;
        InetSocketAddress attacker = address("192.0.2.66", 6666);
        byte[] data = data(1 << 20);
        Transfer t = new Transfer(pair, client, server, data);
        t.runUntil(() -> t.received.size() > data.length / 4);
        Pair.drainEvents(server);

        // A replay after the original: a duplicate
        List<ByteBuffer> captured = new ArrayList<>();
        pair.dropFromClient = d -> {
            if (captured.isEmpty()) {
                captured.add(ByteBuffer.allocate(d.remaining()).put(d.duplicate()).flip());
            }
            return false;
        };
        t.runUntil(() -> !captured.isEmpty());
        pair.dropFromClient = d -> false;
        pair.time += pair.latency; // the original arrives
        pair.driveServer();
        pair.server.inbound.add(new Pair.Inbound(pair.time, pair.server.sequence++, attacker, captured.get(0).duplicate()));
        pair.driveServer();
        assertEquals(home, server.remoteAddress(), "a duplicate moves nothing");
        assertEquals(0L, pair.serverBytesTo.getOrDefault(attacker, 0L), "nor elicits anything");

        // A replay that overtakes the original
        captured.clear();
        pair.dropFromClient = d -> {
            if (captured.isEmpty()) {
                captured.add(ByteBuffer.allocate(d.remaining()).put(d.duplicate()).flip());
                return true;
            }
            return false;
        };
        t.runUntil(() -> !captured.isEmpty());
        pair.dropFromClient = d -> false;
        ByteBuffer original = captured.get(0);
        pair.server.inbound.add(new Pair.Inbound(pair.time, pair.server.sequence++, attacker, original.duplicate()));
        pair.server.inbound.add(new Pair.Inbound(pair.time + MS, pair.server.sequence++, home, original.duplicate()));
        pair.driveServer();
        assertEquals(attacker, server.remoteAddress(), "the overtaking replay moved the server");
        assertFalse(server.path().isValidated());

        assertArrayEquals(data, t.finish());
        assertEquals(home, server.remoteAddress(), "back with the client");
        assertTrue(server.path().isValidated());
        long sent = pair.serverBytesTo.getOrDefault(attacker, 0L);
        assertTrue(sent <= 3L * original.remaining(), "at most three times the replayed datagram: " + sent);
    }

    @Test
    void clientProbesANewPathAndMovesThere() throws Exception {
        Pair pair = pair();
        Connection[] c = connected(pair);
        Connection client = c[0];
        Connection server = c[1];
        byte[] data = data(2 << 20);
        Transfer t = new Transfer(pair, client, server, data);
        t.runUntil(() -> t.received.size() > data.length / 3);
        Pair.drainEvents(client);
        ConnectionId cid = client.remoteCid();
        long window = client.congestionWindow();
        InetSocketAddress next = Pair.address(pair.client.address.getPort() + 100);
        pair.client.addresses.add(next);
        client.probePath(pair.time, next);
        assertTrue(client.isProbingPath());
        assertThrows(IllegalStateException.class, () -> client.probePath(pair.time, next), "one probe at a time");
        t.runUntil(() -> !client.isProbingPath());
        assertEquals(List.of(new ConnectionEvent.PathUpdated(Pair.address(4433), next)),
                events(client, ConnectionEvent.PathUpdated.class));
        assertEquals(next, client.localAddress());
        assertNotEquals(cid, client.remoteCid(), "a connection ID not used on the old path");
        assertTrue(client.congestionWindow() >= window, "only the port changed: the window carried over");
        t.runUntil(() -> server.remoteAddress().equals(next));
        assertArrayEquals(data, t.finish());
        assertEquals(next, server.remoteAddress());
        pair.driveUntil(() -> server.path().isValidated());
    }

    /** A client that rebinds without probing: the server sees a NAT rebinding with a new connection ID. */
    @Test
    void clientRebindsWithoutProbing() throws Exception {
        Pair pair = pair();
        Connection[] c = connected(pair);
        Connection client = c[0];
        Connection server = c[1];
        byte[] data = data(1 << 20);
        Transfer t = new Transfer(pair, client, server, data);
        t.runUntil(() -> t.received.size() > data.length / 3);
        Pair.drainEvents(client);
        ConnectionId cid = client.remoteCid();
        InetSocketAddress next = Pair.address(pair.client.address.getPort() + 300);
        pair.client.addresses.add(next);
        client.rebind(pair.time, next);
        assertFalse(client.isProbingPath());
        assertEquals(next, client.localAddress());
        assertNotEquals(cid, client.remoteCid());
        assertEquals(List.of(new ConnectionEvent.PathUpdated(Pair.address(4433), next)),
                events(client, ConnectionEvent.PathUpdated.class));
        t.runUntil(() -> server.remoteAddress().equals(next));
        assertArrayEquals(data, t.finish());
        pair.driveUntil(() -> server.path().isValidated());
        assertEquals(next, server.remoteAddress());
    }

    /**
     * The server answers the client's probe on the path it uses, not the probed one, as aioquic's
     * would if it answered: the PATH_RESPONSE reaches the client's old socket and still validates
     * the new path, by its data (RFC 9000 section 8.2.2).
     */
    @Test
    void probeAnsweredOnTheOldPathValidatesTheNewOne() throws Exception {
        Pair pair = pair();
        Connection[] c = connected(pair);
        Connection client = c[0];
        Connection server = c[1];
        InetSocketAddress home = pair.client.address;
        InetSocketAddress next = Pair.address(home.getPort() + 400);
        pair.client.addresses.add(next);
        // Whatever the server sends the new address while the client probes lands on the old one
        pair.serverRoute = a -> client.isProbingPath() && a.equals(next) ? home : a;
        Pair.drainEvents(client);
        client.probePath(pair.time, next);
        pair.driveUntil(() -> !client.isProbingPath());
        assertEquals(List.of(new ConnectionEvent.PathUpdated(Pair.address(4433), next)),
                events(client, ConnectionEvent.PathUpdated.class));
        assertEquals(next, client.localAddress());
        byte[] data = data(300_000);
        assertArrayEquals(data, new Transfer(pair, client, server, data).finish());
        assertEquals(next, server.remoteAddress());
    }

    /**
     * The client's answer to the server's PATH_CHALLENGE on its new address comes from another
     * address (its old one): it validates the new path all the same, by its data.
     */
    @Test
    void serverValidatesAPathByAResponseFromAnotherAddress() throws Exception {
        Pair pair = pair();
        Connection[] c = connected(pair);
        Connection client = c[0];
        Connection server = c[1];
        InetSocketAddress home = pair.client.address;
        InetSocketAddress away = Pair.address(home.getPort() + 500);
        pair.client.rebind(away);
        pair.client.addresses.add(home);
        // The server's datagrams to the new address reach the client at the old one, which then
        // answers the challenge off its path, from there
        pair.serverRoute = a -> a.equals(away) ? home : a;
        client.ping();
        pair.driveUntil(() -> away.equals(server.remoteAddress()));
        pair.driveUntil(() -> server.path().isValidated());
        assertEquals(away, server.remoteAddress(), "validated, and no fallback");
        assertTrue(pair.serverBytesFrom.getOrDefault(home, 0L) > 0, "the answer came from the old address");
    }

    @Test
    void clientProbeWithoutAnAnswerKeepsTheOldPath() throws Exception {
        Pair pair = pair();
        Connection[] c = connected(pair);
        Connection client = c[0];
        Connection server = c[1];
        InetSocketAddress home = pair.client.address;
        InetSocketAddress nowhere = Pair.address(home.getPort() + 200); // the server's answers are lost
        Pair.drainEvents(client);
        client.probePath(pair.time, nowhere);
        byte[] data = data(256 * 1024);
        Transfer t = new Transfer(pair, client, server, data);
        assertArrayEquals(data, t.finish());
        pair.driveUntil(() -> !client.isProbingPath());
        assertEquals(List.of(new ConnectionEvent.PathProbeFailed(Pair.address(4433), nowhere)),
                events(client, ConnectionEvent.PathProbeFailed.class));
        assertEquals(home, server.remoteAddress());
        assertEquals(null, client.localAddress());
        byte[] more = data(100_000);
        assertArrayEquals(more, new Transfer(pair, client, server, more).finish(), "still connected");
    }

    @Test
    void clientMovesToThePreferredAddress() throws Exception {
        InetSocketAddress preferred = Pair.address(4434);
        Pair pair = pair(ServerConfig.builder(Pair.serverTls()).preferredAddress(preferred, null));
        pair.server.addresses.add(preferred);
        Connection[] c = connected(pair);
        Connection client = c[0];
        Connection server = c[1];
        assertNotNull(client.peerParams().preferredAddress());
        pair.driveUntil(() -> client.remoteAddress().equals(preferred) && preferred.equals(server.localAddress()));
        assertEquals(preferred, client.remoteAddress(), "the client moved");
        assertEquals(preferred, server.localAddress(), "the server sends from its preferred address");
        assertEquals(pair.client.address, server.remoteAddress());
        assertTrue(server.path().isValidated());
        byte[] data = data(1 << 20);
        assertArrayEquals(data, new Transfer(pair, server, client, data).finish());
        assertArrayEquals(data, new Transfer(pair, client, server, data).finish());
    }

    @Test
    void clientMayIgnoreThePreferredAddress() throws Exception {
        InetSocketAddress preferred = Pair.address(4434);
        Pair pair = pair(ServerConfig.builder(Pair.serverTls()).preferredAddress(preferred, null));
        pair.server.addresses.add(preferred);
        Connection[] c = connected(pair, ClientConfig.builder(Pair.clientTls()).preferredAddress(false).build());
        assertEquals(Pair.address(4433), c[0].remoteAddress());
        assertEquals(null, c[1].localAddress());
        byte[] data = data(100_000);
        assertArrayEquals(data, new Transfer(pair, c[1], c[0], data).finish());
    }

    /**
     * RFC 9000 section 9.6.2: a server whose client moves to its preferred address in the middle of
     * a transfer "MUST send non-probing packets from its original address until it receives a
     * non-probing packet from the client at its preferred address and until the server has
     * validated the new path", and "MUST probe on the path toward the client from its preferred
     * address". From there it sends path validation alone until then, no more than three times what
     * arrived there (sections 8 and 9.3.1); once the client answered, it sends from the preferred
     * address alone, and the client took what came from the original address meanwhile.
     */
    @Test
    void serverValidatesItsPreferredPathBeforeSendingFromIt() throws Exception {
        InetSocketAddress preferred = Pair.address(4434);
        List<String> serverQlog = new ArrayList<>();
        Pair pair = pair(ServerConfig.builder(Pair.serverTls()).preferredAddress(preferred, null)
                .transport(TransportConfig.builder().qlog((id, time, name, data) -> serverQlog.add(name + " " + data))
                        .build()));
        pair.server.addresses.add(preferred);
        Connection client = pair.beginConnect(Pair.clientConfig());
        pair.driveUntil(() -> !pair.server.connections.isEmpty() && pair.server.connections.get(0).isEstablished());
        Connection server = pair.serverConnection();
        byte[] data = data(1 << 20);
        Transfer t = new Transfer(pair, server, client, data);
        t.runUntil(() -> {
            if (preferred.equals(server.localAddress())) {
                return true;
            }
            long sent = pair.server.bytesSentFrom.getOrDefault(preferred, 0L);
            long received = pair.server.bytesReceivedAt.getOrDefault(preferred, 0L);
            assertTrue(sent <= 3 * received,
                    sent + " bytes sent from the unvalidated preferred path after " + received + " arrived there");
            return false;
        });
        assertEquals(preferred, server.localAddress(), "the server moved before the transfer ended");
        assertTrue(client.pathChallengesReceived() >= 1, "the server never challenged its preferred path");
        assertTrue(server.path().isValidated());
        assertEquals(preferred, client.remoteAddress());
        long fromOriginal = pair.server.bytesSentFrom.getOrDefault(pair.server.address, 0L);
        assertTrue(fromOriginal > 0);
        assertArrayEquals(data, t.finish());
        assertEquals(fromOriginal, pair.server.bytesSentFrom.getOrDefault(pair.server.address, 0L),
                "nothing more from the original address once moved");
        assertEquals(0, client.strayDatagrams(), "the client took the server's packets from its original address");
        String validated = "connectivity:path_validated {\"remote\":\"" + pair.client.address + "\",\"local\":\"/"
                + preferred.getAddress().getHostAddress() + ":" + preferred.getPort() + "\"}";
        assertTrue(serverQlog.contains(validated), validated + " in " + serverQlog);
    }

    /**
     * RFC 9000 section 9.6.2: the server's probe from its preferred address "helps to guard against
     * spurious migration initiated by an attacker". A copy of the client's packet that reaches the
     * preferred address first does not move the server: it challenges the client from there, sends
     * from there no more than three times what arrived there, gets no answer (this client never
     * uses the preferred address, so it drops what comes from there), gives up, and stays where it
     * was (section 8.2.4).
     */
    @Test
    void spuriousMoveToThePreferredAddressIsNotFollowed() throws Exception {
        InetSocketAddress preferred = Pair.address(4434);
        Pair pair = pair(ServerConfig.builder(Pair.serverTls()).preferredAddress(preferred, null));
        pair.server.addresses.add(preferred);
        Connection[] c = connected(pair, ClientConfig.builder(Pair.clientTls()).preferredAddress(false).build());
        Connection client = c[0];
        Connection server = c[1];
        InetSocketAddress home = pair.client.address;
        byte[] data = data(1 << 20);
        Transfer t = new Transfer(pair, client, server, data);
        t.runUntil(() -> t.received.size() > data.length / 4);
        Pair.drainEvents(server);
        List<ByteBuffer> captured = new ArrayList<>();
        pair.dropFromClient = d -> {
            if (captured.isEmpty()) {
                captured.add(ByteBuffer.allocate(d.remaining()).put(d.duplicate()).flip());
                return true;
            }
            return false;
        };
        t.runUntil(() -> !captured.isEmpty());
        pair.dropFromClient = d -> false;
        pair.server.inbound.add(new Pair.Inbound(pair.time, pair.server.sequence++, home, preferred,
                captured.get(0).duplicate()));
        pair.driveServer();
        assertNull(server.localAddress(), "a packet at the preferred address does not move the server by itself");
        assertTrue(pair.server.bytesSentFrom.getOrDefault(preferred, 0L) > 0, "the server challenged the client from there");
        t.runUntil(() -> {
            long sent = pair.server.bytesSentFrom.getOrDefault(preferred, 0L);
            long received = pair.server.bytesReceivedAt.getOrDefault(preferred, 0L);
            assertTrue(sent <= 3 * received, sent + " bytes sent from the preferred address after " + received);
            return false;
        });
        assertArrayEquals(data, t.finish());
        pair.drive();
        long sent = pair.server.bytesSentFrom.getOrDefault(preferred, 0L);
        long received = pair.server.bytesReceivedAt.getOrDefault(preferred, 0L);
        assertTrue(sent <= 3 * received, sent + " bytes sent from the preferred address after " + received);
        assertEquals(1, server.pathValidationFailures(), "the validation failed");
        assertNull(server.localAddress(), "and the server stayed at its original address");
        assertEquals(home, server.remoteAddress());
        assertTrue(events(server, ConnectionEvent.PathUpdated.class).isEmpty());
        byte[] more = data(100_000);
        assertArrayEquals(more, new Transfer(pair, server, client, more).finish(), "still connected");
    }

    /**
     * Once a server moved to its preferred address, a newer packet of its client's at the original
     * address takes it back there at once, to a path it validated (RFC 9000 sections 9.3 and
     * 9.3.3: a move back on the newest packet, without validating again); the client's next
     * packets at the preferred address take it there again. RFC 9000 section 9.6.2 lets the server
     * drop such packets ("SHOULD"); it does not, since a move that an off-path attacker forged
     * would otherwise strand it where the client does not send (see {@link
     * #offPathCopiesDoNotStrandTheServerAtItsPreferredAddress}).
     */
    @Test
    void serverThatMovedToItsPreferredAddressFollowsANewerPacketBack() throws Exception {
        InetSocketAddress preferred = Pair.address(4434);
        Pair pair = pair(ServerConfig.builder(Pair.serverTls()).preferredAddress(preferred, null));
        pair.server.addresses.add(preferred);
        Connection[] c = connected(pair);
        Connection client = c[0];
        Connection server = c[1];
        assertEquals(preferred, server.localAddress());
        InetSocketAddress home = pair.client.address;
        byte[] data = data(1 << 20);
        Transfer t = new Transfer(pair, client, server, data);
        t.runUntil(() -> t.received.size() > data.length / 4);
        ByteBuffer copy = holdNextFromClient(t);
        long stray = server.strayDatagrams();
        pair.server.inbound.add(new Pair.Inbound(pair.time, pair.server.sequence++, home, copy));
        pair.driveServer();
        assertNull(server.localAddress(), "the newest packet came to the original address: the server went back");
        assertTrue(server.path().isValidated(), "to the path it validated before");
        t.runUntil(() -> preferred.equals(server.localAddress()));
        assertEquals(preferred, server.localAddress(), "and returned with the client's next packets");
        assertArrayEquals(data, t.finish());
        assertEquals(stray, server.strayDatagrams(), "nothing dropped");
        assertNoConnectionIdOnTwoPaths(pair);
    }

    /**
     * An off-path attacker (RFC 9000 section 21.1.3.3) that copies a client's packet to the
     * server's preferred address, relays the server's PATH_CHALLENGE from there to the client as if
     * it came from the original address (the client answers it, and "A PATH_RESPONSE frame received
     * on any network path validates the path on which the PATH_CHALLENGE was sent", section
     * 8.2.3), then copies a newer packet there, may move the server, but the client's next packet
     * at the original address takes it back (section 9.3.3), and the transfer completes.
     */
    @Test
    void offPathCopiesDoNotStrandTheServerAtItsPreferredAddress() throws Exception {
        InetSocketAddress preferred = Pair.address(4434);
        List<String> serverQlog = new ArrayList<>();
        Pair pair = pair(ServerConfig.builder(Pair.serverTls()).preferredAddress(preferred, null)
                .transport(TransportConfig.builder().qlog((id, time, name, d) -> serverQlog.add(name + " " + d)).build()));
        pair.server.addresses.add(preferred);
        Connection[] c = connected(pair, ClientConfig.builder(Pair.clientTls()).preferredAddress(false).build());
        Connection client = c[0];
        Connection server = c[1];
        byte[] data = data(1 << 20);
        Transfer t = new Transfer(pair, client, server, data);
        t.runUntil(() -> t.received.size() > data.length / 4);
        relayValidation(pair, t, preferred, serverQlog);
        assertNull(server.localAddress(), "validated, but the client's newest packets come to the original address");
        ByteBuffer copy = holdNextFromClient(t);
        pair.server.inbound.add(new Pair.Inbound(pair.time, pair.server.sequence++, pair.client.address, preferred, copy));
        pair.driveServer();
        assertArrayEquals(data, t.finish(), "the server followed the client back");
        assertNull(server.localAddress());
        assertEquals(0, server.strayDatagrams());
        assertFalse(server.isClosed());
    }

    /**
     * RFC 9000 section 9.6.2: the server moves once it "has completed its path validation and has
     * received a non-probing packet with a new largest packet number on its preferred address", not
     * on validation alone: here the client answers, but its newest packets come to the original
     * address.
     */
    @Test
    void validationAloneDoesNotMoveTheServer() throws Exception {
        InetSocketAddress preferred = Pair.address(4434);
        List<String> serverQlog = new ArrayList<>();
        Pair pair = pair(ServerConfig.builder(Pair.serverTls()).preferredAddress(preferred, null)
                .transport(TransportConfig.builder().qlog((id, time, name, d) -> serverQlog.add(name + " " + d)).build()));
        pair.server.addresses.add(preferred);
        Connection[] c = connected(pair, ClientConfig.builder(Pair.clientTls()).preferredAddress(false).build());
        Connection client = c[0];
        Connection server = c[1];
        byte[] data = data(1 << 20);
        Transfer t = new Transfer(pair, client, server, data);
        t.runUntil(() -> t.received.size() > data.length / 4);
        relayValidation(pair, t, preferred, serverQlog);
        assertNull(server.localAddress(), "validated alone: the server stays");
        assertArrayEquals(data, t.finish());
        assertNull(server.localAddress());
        assertEquals(0, server.migrations());
    }

    /**
     * A probe of the path from the preferred address that the client answered but never moved to
     * ends at its deadline (three PTOs, RFC 9000 section 8.2.4), so a copy of a client's packet
     * there long after cannot move the server on that old validation.
     */
    @Test
    void validatedProbeTheClientNeverMovesToExpires() throws Exception {
        InetSocketAddress preferred = Pair.address(4434);
        List<String> serverQlog = new ArrayList<>();
        Pair pair = pair(ServerConfig.builder(Pair.serverTls()).preferredAddress(preferred, null)
                .transport(TransportConfig.builder().qlog((id, time, name, d) -> serverQlog.add(name + " " + d)).build()));
        pair.server.addresses.add(preferred);
        Connection[] c = connected(pair, ClientConfig.builder(Pair.clientTls()).preferredAddress(false).build());
        Connection client = c[0];
        Connection server = c[1];
        byte[] data = data(1 << 20);
        Transfer t = new Transfer(pair, client, server, data);
        t.runUntil(() -> t.received.size() > data.length / 4);
        relayValidation(pair, t, preferred, serverQlog);
        assertArrayEquals(data, t.finish());
        pair.drive();
        assertFalse(server.isProbingPath(), "the validated probe ended");
        byte[] more = data(200_000);
        Transfer later = new Transfer(pair, client, server, more);
        later.runUntil(() -> later.received.size() > 0);
        ByteBuffer copy = holdNextFromClient(later);
        pair.server.inbound.add(new Pair.Inbound(pair.time, pair.server.sequence++, pair.client.address, preferred, copy));
        pair.driveServer();
        assertNull(server.localAddress(), "a copy long after does not move the server");
        assertArrayEquals(more, later.finish());
        assertNull(server.localAddress());
    }

    /**
     * RFC 9000 section 9.5: "An endpoint MUST NOT reuse a connection ID when sending from more than
     * one local address", nor "to more than one destination address". The server probes from its
     * preferred address with a connection ID of the client's that its original path does not use,
     * and moves with it: no connection ID goes on two paths.
     */
    @Test
    void serverUsesConnectionIdsOfTheirOwnOnItsPreferredPath() throws Exception {
        InetSocketAddress preferred = Pair.address(4434);
        Pair pair = pair(ServerConfig.builder(Pair.serverTls()).preferredAddress(preferred, null));
        pair.server.addresses.add(preferred);
        Connection client = pair.beginConnect(Pair.clientConfig());
        pair.driveUntil(() -> !pair.server.connections.isEmpty() && pair.server.connections.get(0).isEstablished());
        Connection server = pair.serverConnection();
        byte[] data = data(1 << 20);
        assertArrayEquals(data, new Transfer(pair, server, client, data).finish());
        assertEquals(preferred, server.localAddress());
        Map<String, Set<List<InetSocketAddress>>> paths = serverCidPaths(pair);
        assertTrue(paths.values().stream().anyMatch(p -> p.contains(List.of(preferred, pair.client.address))));
        assertTrue(paths.values().stream().anyMatch(p -> p.contains(List.of(pair.server.address, pair.client.address))));
        assertNoConnectionIdOnTwoPaths(pair);
    }

    /**
     * RFC 9000 section 9.5: the connection ID of the client's that a probe from the preferred
     * address used goes nowhere else when the probe ends without a move: here the client moves to
     * a new address of its own, which abandons the probe (section 9.3).
     */
    @Test
    void connectionIdOfAnAbandonedProbeIsNotReused() throws Exception {
        InetSocketAddress preferred = Pair.address(4434);
        Pair pair = pair(ServerConfig.builder(Pair.serverTls()).preferredAddress(preferred, null));
        pair.server.addresses.add(preferred);
        Connection[] c = connected(pair, ClientConfig.builder(Pair.clientTls()).preferredAddress(false).build());
        Connection client = c[0];
        Connection server = c[1];
        InetSocketAddress home = pair.client.address;
        byte[] data = data(1 << 20);
        Transfer t = new Transfer(pair, client, server, data);
        t.runUntil(() -> t.received.size() > data.length / 4);
        ByteBuffer copy = holdNextFromClient(t);
        pair.server.inbound.add(new Pair.Inbound(pair.time, pair.server.sequence++, home, preferred, copy));
        pair.driveServer();
        assertTrue(server.isProbingPath(), "the server probes from its preferred address");
        assertTrue(pair.server.bytesSentFrom.getOrDefault(preferred, 0L) > 0);
        InetSocketAddress next = Pair.address(home.getPort() + 7);
        pair.client.rebind(next);
        t.runUntil(() -> next.equals(server.remoteAddress()));
        assertFalse(server.isProbingPath(), "the migration abandoned the probe");
        assertArrayEquals(data, t.finish());
        assertNoConnectionIdOnTwoPaths(pair);
    }

    /** As {@link #connectionIdOfAnAbandonedProbeIsNotReused}, for a probe that timed out. */
    @Test
    void connectionIdOfAProbeThatTimedOutIsNotReused() throws Exception {
        InetSocketAddress preferred = Pair.address(4434);
        Pair pair = pair(ServerConfig.builder(Pair.serverTls()).preferredAddress(preferred, null));
        pair.server.addresses.add(preferred);
        Connection[] c = connected(pair, ClientConfig.builder(Pair.clientTls()).preferredAddress(false).build());
        Connection client = c[0];
        Connection server = c[1];
        InetSocketAddress home = pair.client.address;
        byte[] data = data(1 << 20);
        Transfer t = new Transfer(pair, client, server, data);
        t.runUntil(() -> t.received.size() > data.length / 4);
        ByteBuffer copy = holdNextFromClient(t);
        pair.server.inbound.add(new Pair.Inbound(pair.time, pair.server.sequence++, home, preferred, copy));
        pair.driveServer();
        assertArrayEquals(data, t.finish());
        pair.drive();
        assertEquals(1, server.pathValidationFailures(), "the probe timed out");
        InetSocketAddress next = Pair.address(home.getPort() + 7);
        pair.client.rebind(next);
        byte[] more = data(200_000);
        Transfer later = new Transfer(pair, client, server, more);
        later.runUntil(() -> next.equals(server.remoteAddress()));
        assertArrayEquals(more, later.finish());
        assertNoConnectionIdOnTwoPaths(pair);
    }

    /** Holds back the client's next datagram, as if an attacker's copy of it overtook it, and returns it. */
    private static ByteBuffer holdNextFromClient(Transfer t) throws StreamException {
        List<ByteBuffer> captured = new ArrayList<>();
        t.pair.dropFromClient = d -> {
            if (captured.isEmpty()) {
                captured.add(ByteBuffer.allocate(d.remaining()).put(d.duplicate()).flip());
                return true;
            }
            return false;
        };
        t.runUntil(() -> !captured.isEmpty());
        t.pair.dropFromClient = d -> false;
        assertEquals(1, captured.size());
        return captured.get(0);
    }

    /**
     * The off-path attack's first steps: a copy of the client's packet reaches the preferred
     * address first, and what the server sends from there reaches the client with the original
     * address as its source, so that the client answers the server's PATH_CHALLENGE on its own path;
     * until the server logs the validation.
     */
    private static void relayValidation(Pair pair, Transfer t, InetSocketAddress preferred, List<String> serverQlog)
            throws StreamException {
        ByteBuffer copy = holdNextFromClient(t);
        InetSocketAddress original = pair.server.address;
        pair.serverSource = a -> preferred.equals(a) ? original : a;
        pair.server.inbound.add(new Pair.Inbound(pair.time, pair.server.sequence++, pair.client.address, preferred, copy));
        t.runUntil(() -> serverQlog.stream().anyMatch(e -> e.startsWith("connectivity:path_validated")));
        pair.serverSource = a -> a;
        assertTrue(serverQlog.stream().anyMatch(e -> e.startsWith("connectivity:path_validated")), "the client answered");
    }

    /** The paths (source, destination) on which the server sent each Destination Connection ID of the client's. */
    private static Map<String, Set<List<InetSocketAddress>>> serverCidPaths(Pair pair) {
        int length = EndpointConfig.defaults().cidLength();
        Map<String, Set<List<InetSocketAddress>>> paths = new HashMap<>();
        for (Pair.Sent s : pair.server.sent) {
            String dcid = s.shortHeaderDcid(length);
            if (dcid != null) {
                paths.computeIfAbsent(dcid, k -> new HashSet<>()).add(List.of(s.source(), s.destination()));
            }
        }
        return paths;
    }

    private static void assertNoConnectionIdOnTwoPaths(Pair pair) {
        Map<String, Set<List<InetSocketAddress>>> paths = serverCidPaths(pair);
        for (Map.Entry<String, Set<List<InetSocketAddress>>> e : paths.entrySet()) {
            assertTrue(e.getValue().size() <= 1, "connection ID " + e.getKey() + " sent on " + e.getValue()
                    + " (RFC 9000 section 9.5); all: " + paths);
        }
    }

    /**
     * A client's probe that succeeds is in its qlog as {@code connectivity:path_validated}, as a
     * server's validation is, before the {@code connectivity:path_updated} of the switch.
     */
    @Test
    void clientQlogsThePathItValidated() throws Exception {
        List<String> qlog = new ArrayList<>();
        Pair pair = pair();
        Connection[] c = connected(pair, Pair.clientConfig(TransportConfig.builder()
                .qlog((id, time, name, data) -> qlog.add(name + " " + data)).build()));
        Connection client = c[0];
        InetSocketAddress next = Pair.address(pair.client.address.getPort() + 100);
        pair.client.addresses.add(next);
        client.probePath(pair.time, next);
        pair.driveUntil(() -> !client.isProbingPath());
        assertEquals(next, client.localAddress());
        List<String> path = qlog.stream().filter(e -> e.startsWith("connectivity:path_")).toList();
        assertEquals(List.of("connectivity:path_probe", "connectivity:path_validated", "connectivity:path_updated"),
                path.stream().map(e -> e.substring(0, e.indexOf(' '))).toList());
        assertEquals("connectivity:path_validated {\"remote\":\"" + Pair.address(4433) + "\",\"local\":\"" + next
                + "\"}", path.get(1));
    }

    @Test
    void serverThatDisablesMigrationDropsPacketsFromNewAddresses() throws Exception {
        Pair pair = pair(ServerConfig.builder(Pair.serverTls()).migration(false));
        Connection[] c = connected(pair);
        Connection client = c[0];
        Connection server = c[1];
        assertTrue(client.peerParams().disableActiveMigration(), "the server says so");
        assertThrows(IllegalStateException.class, () -> client.probePath(pair.time, Pair.address(50123)),
                "the client honours it");
        InetSocketAddress home = pair.client.address;
        byte[] data = data(256 * 1024);
        Transfer t = new Transfer(pair, client, server, data);
        t.runUntil(() -> t.received.size() > 0);
        pair.client.rebind(Pair.address(home.getPort() + 3));
        for (int i = 0; i < 20; i++) {
            t.pump();
            pair.step();
        }
        assertEquals(home, server.remoteAddress(), "the server did not follow");
        assertEquals(0L, pair.serverBytesTo.getOrDefault(pair.client.address, 0L));
        pair.client.rebind(home);
        assertArrayEquals(data, t.finish(), "back on the address of the handshake");
    }

    @Test
    void clientThatDisablesMigrationSaysSoAndDoesNotMigrate() {
        Pair pair = pair();
        Connection[] c = connected(pair, ClientConfig.builder(Pair.clientTls()).activeMigration(false).build());
        assertTrue(c[1].peerParams().disableActiveMigration(), "the client says so");
        assertFalse(c[0].peerParams().disableActiveMigration(), "the server allows migration");
        assertThrows(IllegalStateException.class, () -> c[0].probePath(pair.time, Pair.address(50123)));
    }

    @Test
    void probingRequiresAConfirmedHandshake() {
        Pair pair = pair();
        Connection client = pair.beginConnect(Pair.clientConfig());
        assertThrows(IllegalStateException.class, () -> client.probePath(pair.time, Pair.address(50123)));
        pair.drive();
        Connection server = pair.serverConnection();
        assertThrows(IllegalStateException.class, () -> server.probePath(pair.time, Pair.address(4435)),
                "a server does not migrate");
    }

    /**
     * Reproduces the {@code cli_quicgo rebind-port} Handshake-PTO deadlock (RFC 9002 section
     * 6.2.4): the client sends Handshake Finished and a 1-RTT request, the server confirms,
     * discards Handshake keys (RFC 9001 section 4.9.2), and sends {@code HANDSHAKE_DONE} and the
     * 1-RTT response; a NAT rebinds the client's port before those reach it, dropping {@code
     * HANDSHAKE_DONE} and any Handshake ACK. The client's Handshake PTO must also emit a
     * non-probing 1-RTT probe so the server migrates to the new port and resends {@code
     * HANDSHAKE_DONE} and the response instead of deadlocking until idle timeout.
     */
    @Test
    void clientRebindPortBeforeHandshakeConfirmedRecoversFromHandshakePtoDeadlock() throws Exception {
        Pair pair = pair();
        Connection client = pair.beginConnect(Pair.clientConfig());
        // Client Initial -> Server Initial + Handshake -> Client finishes TLS (1-RTT keys ready,
        // Handshake Finished queued, HANDSHAKE_DONE not yet received).
        pair.driveClient();
        pair.time += pair.latency;
        pair.driveServer();
        pair.time += pair.latency;
        pair.client.drive(pair.time);
        assertTrue(client.isEstablished(), "client completed TLS handshake");
        assertFalse(client.isHandshakeConfirmed(), "client has not received HANDSHAKE_DONE");
        assertNotNull(client.recovery().space(SpaceId.HANDSHAKE).keys(), "client still holds Handshake keys");

        // Client sends a 1-RTT request before handshake confirmation (advance past pacing if needed).
        StreamId req = client.openStream(Dir.BI);
        byte[] request = "GET /file".getBytes(java.nio.charset.StandardCharsets.US_ASCII);
        assertEquals(request.length, client.write(req, ByteBuffer.wrap(request)));
        client.finish(req);
        pair.driveClient();
        while (client.streamsState().canSendStreamData()) {
            long t = client.pollTimeout();
            if (t != NanoClock.NONE && t > pair.time) {
                pair.time = t;
            }
            pair.driveClient();
        }

        // Server receives Handshake Finished + 1-RTT GET, confirms, discards Handshake keys, and
        // responds with HANDSHAKE_DONE + 1-RTT response data to the client's original port.
        pair.time += pair.latency;
        pair.server.drive(pair.time);
        Connection server = pair.serverConnection();
        assertTrue(server.isHandshakeConfirmed(), "server confirmed handshake");
        assertNull(server.recovery().space(SpaceId.HANDSHAKE).keys(), "server discarded Handshake keys");
        assertEquals(req, server.acceptStream(Dir.BI));
        ByteBuffer reqBuf = ByteBuffer.allocate(64);
        assertEquals(request.length, server.read(req, reqBuf));
        assertEquals(-1, server.read(req, reqBuf));

        byte[] response = data(32 * 1024);
        ByteBuffer respSrc = ByteBuffer.wrap(response);
        while (respSrc.hasRemaining()) {
            try {
                server.write(req, respSrc);
            } catch (StreamException e) {
                assertEquals(StreamException.Kind.BLOCKED, e.kind());
                break;
            }
        }
        boolean serverFinished = !respSrc.hasRemaining();
        if (serverFinished) {
            server.finish(req);
        }
        pair.server.drive(pair.time);

        // NAT rebinds client's port before HANDSHAKE_DONE, Handshake ACK, and response arrive:
        // everything addressed to the old port is dropped.
        InetSocketAddress oldAddr = pair.client.address;
        InetSocketAddress newAddr = Pair.address(oldAddr.getPort() + 1);
        pair.client.rebind(newAddr);
        pair.driveServer();
        assertTrue(pair.misaddressed > 0, "server's HANDSHAKE_DONE and response to old port were dropped");
        assertFalse(client.isHandshakeConfirmed(), "client still awaits HANDSHAKE_DONE");
        assertNotNull(client.recovery().space(SpaceId.HANDSHAKE).keys(), "client still holds Handshake keys");

        // Drive until client receives the full response and confirms handshake (or stalls/closes).
        ByteArrayOutputStream got = new ByteArrayOutputStream();
        ByteBuffer readBuf = ByteBuffer.allocate(64 * 1024);
        boolean eof = false;
        for (int i = 0; i < 100_000 && !eof && !client.isClosed() && !server.isClosed(); i++) {
            while (respSrc.hasRemaining()) {
                try {
                    server.write(req, respSrc);
                } catch (StreamException e) {
                    assertEquals(StreamException.Kind.BLOCKED, e.kind());
                    break;
                }
            }
            if (!respSrc.hasRemaining() && !serverFinished) {
                server.finish(req);
                serverFinished = true;
            }
            while (!eof) {
                readBuf.clear();
                int n;
                try {
                    n = client.read(req, readBuf);
                } catch (StreamException e) {
                    assertEquals(StreamException.Kind.BLOCKED, e.kind());
                    break;
                }
                if (n < 0) {
                    eof = true;
                    break;
                }
                got.write(readBuf.array(), 0, n);
            }
            if (eof) {
                break;
            }
            if (!pair.step()) {
                break;
            }
        }

        assertFalse(client.isClosed(), "client must not time out in Handshake-PTO deadlock: " + client.closeReason());
        assertFalse(server.isClosed(), "server must not time out: " + server.closeReason());
        assertTrue(client.recovery().probeTimeouts() >= 1, "recovered via Handshake PTO emitting a 1-RTT probe");
        assertTrue(eof, "client must receive full response after NAT port rebind");
        assertArrayEquals(response, got.toByteArray());
        assertTrue(client.isHandshakeConfirmed(), "client received HANDSHAKE_DONE on new port");
        assertNull(client.recovery().space(SpaceId.HANDSHAKE).keys(), "client discarded Handshake keys");
        assertEquals(newAddr, server.remoteAddress(), "server migrated to client's rebound port");
        pair.driveUntil(() -> server.path().isValidated());
        assertTrue(server.path().isValidated());
    }

    @Test
    void handshakePtoInEstablishedBeforeConfirmationCapsAtTwoDatagrams() throws Exception {
        // RFC 9002 section 6.2.4: a single PTO expiry emits at most two datagrams. When a client's
        // Handshake PTO fires in State.ESTABLISHED before HANDSHAKE_DONE with ack-eliciting packets
        // in flight, each of the two datagrams carries the Handshake CRYPTO (Finished) followed by a padded 1-RTT probe.
        Pair pair = pair();
        Connection client = pair.beginConnect(Pair.clientConfig());
        pair.driveClient();
        pair.time += pair.latency;
        pair.driveServer();
        pair.time += pair.latency;
        pair.client.drive(pair.time);
        assertTrue(client.isEstablished());
        assertFalse(client.isHandshakeConfirmed());
        assertNotNull(client.recovery().space(SpaceId.HANDSHAKE).keys());

        // Send a 1-RTT request so ack-eliciting packets are in flight and drop server replies
        StreamId req = client.openStream(Dir.BI);
        client.write(req, ByteBuffer.wrap("GET /".getBytes(java.nio.charset.StandardCharsets.US_ASCII)));
        client.finish(req);
        pair.dropFromServer = d -> true;
        Connection server = pair.serverConnection();
        pair.driveClient();
        while (client.streamsState().canSendStreamData()) {
            long t = client.pollTimeout();
            if (t != NanoClock.NONE && t > pair.time) {
                pair.time = t;
            }
            pair.driveClient();
        }
        assertEquals(0, client.pollTransmit(pair.time, 16).size(), "no unsent packets before PTO");
        assertEquals(0, client.recovery().probeTimeouts());

        long pto = client.pollTimeout();
        assertNotEquals(NanoClock.NONE, pto);
        pair.time = pto;
        client.handleTimeout(pair.time);
        assertEquals(1, client.recovery().probeTimeouts(), "single Handshake PTO fired");

        List<Transmit> probes = client.pollTransmit(pair.time, 16);
        assertEquals(2, probes.size(), "Handshake PTO before confirmation must emit exactly 2 datagrams");
        int cidLen = EndpointConfig.defaults().cidLength();
        Keys serverHandshakeKeys = server.recovery().space(SpaceId.HANDSHAKE).keys();
        assertNotNull(serverHandshakeKeys, "server has not confirmed yet");
        for (int i = 0; i < probes.size(); i++) {
            ByteBuffer datagram = probes.get(i).datagram();
            assertTrue(datagram.remaining() >= Connection.MIN_INITIAL_SIZE,
                    "PTO datagram " + i + " must be padded to at least 1200 bytes");
            List<ProtectedPacket> packets = ProtectedPacket.splitDatagram(datagram, cidLen, false);
            assertEquals(2, packets.size(), "datagram " + i + " is Handshake + 1-RTT");
            assertEquals(PacketType.HANDSHAKE, packets.get(0).type());
            assertEquals(PacketType.ONE_RTT, packets.get(1).type());
            Packet handshake = packets.get(0).unprotect(serverHandshakeKeys.remote(),
                    server.recovery().space(SpaceId.HANDSHAKE).rxPacket());
            assertNotNull(handshake);
            boolean crypto = false;
            for (Frame f : FrameDecoder.decodeAll(handshake.payload(), PacketType.HANDSHAKE, false)) {
                crypto |= f instanceof Frame.Crypto;
            }
            assertTrue(crypto, "Handshake packet of PTO datagram " + i + " carries CRYPTO (Finished)");
        }
        assertEquals(0, client.pollTransmit(pair.time, 16).size(), "no third datagram queued");
    }

    /**
     * Regression for the quic-go handshakeloss failure: the client is ESTABLISHED on a long path (the harness gives it
     * an RTT sample from the Initial ACK, so the PTO is about a second rather than the 999 ms
     * default), every server reply is lost so it never confirms, and the network drops the first Handshake-bearing
     * datagram of every send burst (the only Finished copy when a PTO sends one Finished datagram
     * and then a bare 1-RTT PING). quic-go abandons a stalled handshake 5 s after its last
     * processed packet, so the server must see the Finished within that window; this needs two
     * Finished copies per PTO.
     */
    @Test
    void clientPtoDeliversFinishedWithinServerHandshakeWindowWhenFirstCopyIsLost() throws Exception {
        Pair pair = pair();
        pair.latency = 250_000_000L; // a long path keeps the PTO near a second
        int cidLen = EndpointConfig.defaults().cidLength();
        long[] lastDropTime = {-1};
        boolean[] serverSilenced = {false};
        pair.dropFromServer = d -> serverSilenced[0];
        pair.dropFromClient = d -> {
            if (!serverSilenced[0]) {
                return false;
            }
            try {
                for (ProtectedPacket pp : ProtectedPacket.splitDatagram(d, cidLen, false)) {
                    if (pp.type() == PacketType.HANDSHAKE) {
                        if (lastDropTime[0] == pair.time) {
                            return false; // a second copy in the same burst gets through
                        }
                        lastDropTime[0] = pair.time;
                        return true;
                    }
                }
            } catch (Exception e) {
                // not parseable: let it through
            }
            return false;
        };
        Connection client = pair.beginConnect(Pair.clientConfig());
        pair.driveClient();
        pair.time += pair.latency;
        pair.driveServer();
        pair.time += pair.latency;
        pair.client.drive(pair.time);
        assertTrue(client.isEstablished());
        assertFalse(client.isHandshakeConfirmed());
        serverSilenced[0] = true;
        Connection server = pair.serverConnection();
        long established = pair.time;
        long serverWindow = 5_000_000_000L; // quic-go: 5 s after its last processed packet
        long confirmedAt = -1;
        for (int i = 0; i < 10_000 && pair.time - established < 2 * serverWindow; i++) {
            pair.driveClient();
            pair.driveServer();
            if (server.isHandshakeConfirmed()) {
                confirmedAt = pair.time;
                break;
            }
            long next = Math.min(pair.client.nextWakeup(), pair.server.nextWakeup());
            if (next == Long.MAX_VALUE) {
                break;
            }
            pair.time = Math.max(pair.time + 1, next);
        }
        assertTrue(confirmedAt >= 0, "server never received the Finished");
        assertTrue(confirmedAt - established < serverWindow,
                "server confirmed after " + (confirmedAt - established) / 1_000_000L + " ms, past quic-go's 5 s window");
    }

    @Test
    void multipleDistinctPathChallengesInOneBatchAreAllEchoedWithoutOverwriting() throws Exception {
        // (Seeded: the client's first key update, after a random number of packets, would come between.)
        Pair pair = Pair.seeded(1, TransportConfig.defaults());
        Connection client = pair.connect(pair.client(TransportConfig.defaults()));
        Connection server = pair.serverConnection();
        pair.drive();

        Keys serverKeys = server.recovery().space(SpaceId.DATA).keys();
        long[] tokens = {0x0cedce309c5d8344L, 0xa02c72b295817040L, 0x07babaec15b0a5abL};
        for (long token : tokens) {
            long pn = server.recovery().nextPacketNumber(SpaceId.DATA);
            int pnLen = PacketNumber.encodedLength(pn, server.recovery().space(SpaceId.DATA).largestAckedPacket());
            PacketBuilder builder = new PacketBuilder(ByteBuffer.allocate(128), 128);
            ByteBuffer frames = builder.begin(
                    new PacketHeader.Short(false, server.keyPhase(), server.remoteCid(), pn, pnLen),
                    serverKeys.local());
            new Frame.PathChallenge(token).encode(frames);
            builder.finish();
            client.handleDatagram(pair.time, pair.server.address, 0, builder.datagram());
        }

        List<Transmit> replies = client.pollTransmit(pair.time, 16);
        assertFalse(replies.isEmpty(), "client must emit PATH_RESPONSE packet");
        List<Long> echoed = new ArrayList<>();
        int cidLen = EndpointConfig.defaults().cidLength();
        for (Transmit tx : replies) {
            ProtectedPacket pp = ProtectedPacket.parse(tx.datagram().duplicate(), cidLen);
            Packet pkt = pp.unprotect(serverKeys.remote(), server.recovery().space(SpaceId.DATA).rxPacket());
            assertNotNull(pkt);
            for (Frame f : FrameDecoder.decodeAll(pkt.payload(), PacketType.ONE_RTT, false)) {
                if (f instanceof Frame.PathResponse pr) {
                    echoed.add(pr.data());
                }
            }
        }
        assertEquals(List.of(tokens[0], tokens[1], tokens[2]), echoed,
                "every distinct PATH_CHALLENGE token in a receive batch must be echoed in FIFO order");

        // Off-path multi-challenge stuffing in a single small datagram must not exceed 3x amplification.
        InetSocketAddress spoofed = new InetSocketAddress(InetAddress.getByName("198.51.100.99"), 54321);
        long pn = server.recovery().nextPacketNumber(SpaceId.DATA);
        int pnLen = PacketNumber.encodedLength(pn, server.recovery().space(SpaceId.DATA).largestAckedPacket());
        PacketBuilder stuffed = new PacketBuilder(ByteBuffer.allocate(128), 128);
        ByteBuffer frames = stuffed.begin(
                new PacketHeader.Short(false, server.keyPhase(), server.remoteCid(), pn, pnLen),
                serverKeys.local());
        new Frame.PathChallenge(0x1111111111111111L).encode(frames);
        new Frame.PathChallenge(0x2222222222222222L).encode(frames);
        new Frame.PathChallenge(0x3333333333333333L).encode(frames);
        stuffed.finish();
        ByteBuffer raw = stuffed.datagram();
        int inboundBytes = raw.remaining();
        client.handleDatagram(pair.time, spoofed, 0, raw);
        // Client ignores off-path packets from unknown server addresses; test server side off-path probing:
        Keys clientKeys = client.recovery().space(SpaceId.DATA).keys();
        long cpn = client.recovery().nextPacketNumber(SpaceId.DATA);
        int cpnLen = PacketNumber.encodedLength(cpn, client.recovery().space(SpaceId.DATA).largestAckedPacket());
        PacketBuilder clientProbe = new PacketBuilder(ByteBuffer.allocate(128), 128);
        ByteBuffer cframes = clientProbe.begin(
                new PacketHeader.Short(false, client.keyPhase(), client.remoteCid(), cpn, cpnLen),
                clientKeys.local());
        new Frame.PathChallenge(0x1111111111111111L).encode(cframes);
        new Frame.PathChallenge(0x2222222222222222L).encode(cframes);
        new Frame.PathChallenge(0x3333333333333333L).encode(cframes);
        clientProbe.finish();
        ByteBuffer probeDgram = clientProbe.datagram();
        int probeLen = probeDgram.remaining();
        server.handleDatagram(pair.time, spoofed, 0, probeDgram);
        List<Transmit> serverReplies = server.pollTransmit(pair.time, 16);
        int offPathBytes = serverReplies.stream()
                .filter(t -> t.destination().equals(spoofed))
                .mapToInt(t -> t.datagram().remaining())
                .sum();
        assertTrue(offPathBytes > 0 && offPathBytes <= 3 * probeLen,
                "off-path PATH_RESPONSE bytes (" + offPathBytes + ") must not exceed 3x inbound (" + (3 * probeLen) + ")");
        assertTrue(inboundBytes > 0);

        // Stuffing > MAX_PATH_RESPONSES distinct challenges in a single off-path datagram must transfer
        // the datagram's byte credit across FIFO eviction rather than zeroing it out.
        InetSocketAddress spoofed2 = new InetSocketAddress(InetAddress.getByName("198.51.100.100"), 54322);
        long cpn2 = client.recovery().nextPacketNumber(SpaceId.DATA);
        int cpnLen2 = PacketNumber.encodedLength(cpn2, client.recovery().space(SpaceId.DATA).largestAckedPacket());
        PacketBuilder bigProbe = new PacketBuilder(ByteBuffer.allocate(600), 600);
        ByteBuffer bframes = bigProbe.begin(
                new PacketHeader.Short(false, client.keyPhase(), client.remoteCid(), cpn2, cpnLen2),
                clientKeys.local());
        for (int i = 0; i < PathResponses.MAX_PATH_RESPONSES + 4; i++) {
            new Frame.PathChallenge(0x5000L + i).encode(bframes);
        }
        bigProbe.finish();
        ByteBuffer bigDgram = bigProbe.datagram();
        int bigLen = bigDgram.remaining();
        server.handleDatagram(pair.time, spoofed2, 0, bigDgram);
        List<Transmit> bigReplies = server.pollTransmit(pair.time, 16);
        int bigReplyBytes = bigReplies.stream()
                .filter(t -> t.destination().equals(spoofed2))
                .mapToInt(t -> t.datagram().remaining())
                .sum();
        assertTrue(bigReplyBytes > 0 && bigReplyBytes <= 3 * bigLen,
                "evicted single-packet credit must still emit bounded response (" + bigReplyBytes + " vs " + (3 * bigLen) + ")");
    }
}

package io.github.mahmoudimus.quic.connection;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;

/**
 * Issue #267: a client's NAT rebinds after its first Initial reached the server and before the
 * server's first flight got back, so that flight goes to the old address and every later Initial
 * comes from the new one. A server that allows migration follows the authenticated Initial or
 * Handshake packet with the largest number so far to its new address (RFC 9000 section 9.3), with
 * an anti-amplification limit and a path validation of that address (sections 8.1 and 9).
 */
class HandshakeRebindTest {
    private static final long MS = 1_000_000L;

    private final List<String> serverQlog = new ArrayList<>();

    private Pair pair(boolean migration) {
        ServerConfig server = ServerConfig.builder(Pair.serverTls()).migration(migration)
                .transport(TransportConfig.builder().qlog((id, time, name, data) -> serverQlog.add(name + " " + data))
                        .build())
                .build();
        Pair pair = new Pair(EndpointConfig.defaults(), server, EndpointConfig.defaults());
        pair.latency = 15 * MS;
        return pair;
    }

    /**
     * The client's NAT rebinds after its first Initial is on its way, so before the server's answer
     * gets back; the handshake then runs until the client is connected and the server's path
     * validation ended.
     */
    private void rebindBeforeTheFirstFlightArrives(boolean addressToo) {
        Pair pair = pair(true);
        Connection client = pair.beginConnect(Pair.clientConfig());
        pair.driveClient(); // the first Initial, from the old address
        InetSocketAddress old = pair.client.address;
        InetSocketAddress next = addressToo ? new InetSocketAddress("127.0.0.9", old.getPort() + 1)
                : Pair.address(old.getPort() + 1);
        pair.client.rebind(next);
        long start = pair.time;
        for (int i = 0; i < 100_000 && !client.isEstablished() && !client.isClosed()
                && pair.time - start < 10_000 * MS; i++) {
            Connection server = pair.server.connections.isEmpty() ? null : pair.server.connections.get(0);
            if (server != null && !server.path().isValidated()) {
                assertTrue(pair.serverBytesTo.getOrDefault(next, 0L) <= 3 * pair.serverBytesFrom.getOrDefault(next, 0L),
                        "the server sent more than three times what came from the unvalidated new address");
            }
            if (!pair.step()) {
                break;
            }
        }
        long took = pair.time - start;
        assertTrue(client.isEstablished(), "the handshake completes after a rebinding before it");
        assertTrue(took < 5_000 * MS, "within a few PTOs: " + took / 1e9 + " s");
        assertTrue(pair.misaddressed > 0, "the server's first flight went to the old address");
        Connection server = pair.serverConnection();
        pair.driveUntil(() -> server.isEstablished() && !server.path().isValidating());
        assertEquals(next, server.remoteAddress());
        assertEquals(1, server.migrations());
        assertEquals(addressToo ? 0 : 1, server.natRebindings());
        assertEquals(0, server.strayDatagrams(), "nothing came from an address the server did not follow");
        assertTrue(client.pathChallengesReceived() >= 1, "the server challenged the new address");
        assertEquals(0, server.pathValidationFailures());
        assertTrue(server.path().isValidated());
        assertTrue(serverQlog.stream().anyMatch(e -> e.startsWith("connectivity:path_validated")
                && e.contains(next.toString())), "the client answered: " + serverQlog);
        assertEquals(next, server.path().remote());
        assertFalse(server.isClosed());
    }

    @Test
    void portRebindingBeforeTheServerFirstFlightArrives() {
        rebindBeforeTheFirstFlightArrives(false);
    }

    @Test
    void addressRebindingBeforeTheServerFirstFlightArrives() {
        rebindBeforeTheFirstFlightArrives(true);
    }

    /** An Initial whose AEAD tag is wrong, from a third address, moves nothing (RFC 9000 section 9.3). */
    @Test
    void forgedInitialFromAThirdAddressDoesNotMoveTheServer() {
        Pair pair = pair(true);
        Connection client = pair.beginConnect(Pair.clientConfig());
        pair.driveClient();
        Pair.Inbound first = pair.server.inbound.peek();
        InetSocketAddress thief = Pair.address(61000);
        ByteBuffer forged = ByteBuffer.allocate(first.datagram().remaining()).put(first.datagram().duplicate()).flip();
        for (int i = forged.limit() - 16; i < forged.limit(); i++) {
            forged.put(i, (byte) (forged.get(i) ^ 0x5a));
        }
        pair.server.inbound.add(new Pair.Inbound(first.time() + MS, 1_000, thief, forged));
        for (int i = 0; i < 100 && pair.time <= first.time() + 2 * MS; i++) {
            pair.step();
        }
        Connection server = pair.serverConnection();
        assertEquals(1, server.strayDatagrams(), "the forged datagram reached the connection and was counted");
        assertEquals(pair.client.address, server.remoteAddress());
        assertEquals(0, server.migrations());
        pair.drive();
        assertTrue(client.isEstablished());
        assertEquals(pair.client.address, server.remoteAddress(), "nor did it later");
        assertEquals(0, server.migrations());
        assertEquals(0, client.pathChallengesReceived());
        assertEquals(0L, pair.serverBytesTo.getOrDefault(thief, 0L));
    }

    /**
     * An Initial packet that is not the newest, delivered late from a new address, authenticates but
     * moves nothing: the client's newest packet came from the old address (RFC 9000 section 9.3).
     */
    @Test
    void reorderedOlderInitialFromANewAddressDoesNotMoveTheServer() {
        Pair pair = pair(true);
        List<ByteBuffer> dropped = new ArrayList<>();
        pair.dropFromClient = d -> {
            if (dropped.isEmpty()) {
                dropped.add(ByteBuffer.allocate(d.remaining()).put(d).flip()); // packet number 0 never arrives
                return true;
            }
            return false;
        };
        Connection client = pair.beginConnect(Pair.clientConfig());
        pair.driveClient();
        assertEquals(1, dropped.size());
        // The client's probe timeout sends its Initial again, with the next packet number
        for (int i = 0; i < 1000 && pair.server.connections.isEmpty(); i++) {
            pair.step();
        }
        Connection server = pair.serverConnection();
        InetSocketAddress old = pair.client.address;
        InetSocketAddress other = Pair.address(old.getPort() + 7);
        pair.server.inbound.add(new Pair.Inbound(pair.time + MS, 1_000, other, dropped.get(0)));
        long until = pair.time + 3 * MS;
        for (int i = 0; i < 100 && pair.time <= until; i++) {
            pair.step();
        }
        assertEquals(1, server.strayDatagrams(), "the older packet reached the connection and was counted");
        assertEquals(old, server.remoteAddress());
        assertEquals(0, server.migrations());
        pair.drive();
        assertTrue(client.isEstablished());
        assertEquals(old, server.remoteAddress());
        assertEquals(0, server.migrations());
        assertEquals(0L, pair.serverBytesTo.getOrDefault(other, 0L));
    }

    /** A server that does not allow migration still drops what comes from a new address in the handshake. */
    @Test
    void serverThatDisablesMigrationStillDropsDatagramsFromNewAddressesInTheHandshake() {
        Pair pair = pair(false);
        Connection client = pair.beginConnect(Pair.clientConfig());
        pair.driveClient();
        InetSocketAddress old = pair.client.address;
        pair.client.rebind(Pair.address(old.getPort() + 1));
        long start = pair.time;
        for (int i = 0; i < 100_000 && pair.time - start < 3_000 * MS; i++) {
            if (!pair.step()) {
                break;
            }
        }
        Connection server = pair.serverConnection();
        assertFalse(client.isEstablished(), "the client's Initials from the new address are not answered");
        assertTrue(server.strayDatagrams() >= 1);
        assertEquals(old, server.remoteAddress());
        assertEquals(0, server.migrations());
        assertNotEquals(0, pair.misaddressed);
    }
}

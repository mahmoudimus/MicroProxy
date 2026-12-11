/*
 * Written from RFC 9368 (sections 2, 4 and 8) and RFC 9369 (section 4.1); driven through quinn-style
 * Pair tests (quinn-proto src/tests/util.rs, Apache-2.0).
 */
package io.github.mahmoudimus.quic.connection;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.mahmoudimus.quic.ConnectionId;
import io.github.mahmoudimus.quic.QuicException;
import io.github.mahmoudimus.quic.QuicVersion;
import io.github.mahmoudimus.quic.crypto.Keys;
import io.github.mahmoudimus.quic.frame.Frame;
import io.github.mahmoudimus.quic.packet.Packet;
import io.github.mahmoudimus.quic.packet.PacketBuilder;
import io.github.mahmoudimus.quic.packet.PacketDecodeException;
import io.github.mahmoudimus.quic.packet.PacketHeader;
import io.github.mahmoudimus.quic.packet.PacketType;
import io.github.mahmoudimus.quic.packet.ProtectedPacket;
import io.github.mahmoudimus.quic.packet.UnsupportedVersionException;
import io.github.mahmoudimus.quic.params.VersionInformation;
import java.nio.ByteBuffer;
import java.util.List;
import java.util.function.Function;
import java.util.function.Predicate;
import org.junit.jupiter.api.Test;

/**
 * Client version negotiation (RFC 9368, RFC 9369): following a server to a compatible version it
 * was offered, checking the server's authenticated {@code version_information}, dropping packets
 * of versions it may not move to, and the one restart a Version Negotiation packet allows, with
 * its downgrade check. Each test checks the final version and how the connection ended.
 *
 * <p>The server does not select compatible versions yet, so the tests that need one play it: the
 * network hands the client's version 1 Initials to the server re-encrypted as version 2, which
 * makes the server's connection a version 2 one, and {@link Endpoint#serverVersionInformation}
 * gives the server the {@code version_information} under test.
 */
class CompatibleVersionNegotiationTest {

    private static final long VERSION_NEGOTIATION_ERROR = 0x11;

    /** The client's first Initial: its Destination (the Initial keys) and Source Connection IDs. */
    private static final class FirstFlight {
        ConnectionId initialDcid;
        ConnectionId clientCid;
    }

    // ---------------------------------------------------------------------------------------
    // Compatible version negotiation

    @Test
    void offeredVersion2SwitchEndsInVersion2WithTheHandshakeConfirmed() {
        Pair pair = switchingPair(v -> new VersionInformation(v.wireValue(),
                List.of(QuicVersion.V2.wireValue(), QuicVersion.V1.wireValue())));
        Connection client = pair.connect(offering(QuicVersion.V2));
        Connection server = pair.serverConnection();

        assertEquals(QuicVersion.V2, client.version());
        assertEquals(QuicVersion.V1, client.originalVersion());
        assertEquals(QuicVersion.V2, client.authenticatedVersion());
        assertTrue(client.isHandshakeConfirmed());
        assertFalse(client.isClosed());
        assertNull(client.closeReason());
        assertEquals(QuicVersion.V2, server.version());
        assertTrue(server.isHandshakeConfirmed());
        // The client's version_information: its first version chosen, version 2 preferred
        VersionInformation sent = server.peerParams().versionInformation();
        assertNotNull(sent);
        assertEquals(QuicVersion.V1.wireValue(), sent.chosenVersion());
        assertEquals(List.of(QuicVersion.V2.wireValue(), QuicVersion.V1.wireValue()), sent.availableVersions());
    }

    @Test
    void listingTheConfiguredVersionFirstPrefersIt() {
        Pair pair = new Pair();
        Connection client = pair.connect(offering(QuicVersion.V1, QuicVersion.V2));
        VersionInformation sent = pair.serverConnection().peerParams().versionInformation();
        assertEquals(QuicVersion.V1.wireValue(), sent.chosenVersion());
        assertEquals(List.of(QuicVersion.V1.wireValue(), QuicVersion.V2.wireValue()), sent.availableVersions());
        // The server kept version 1 and sent no version_information: nothing to authenticate
        assertEquals(QuicVersion.V1, client.version());
        assertNull(client.authenticatedVersion());
        assertTrue(client.isHandshakeConfirmed());
    }

    @Test
    void switchWithoutTheServersVersionInformationClosesWithVersionNegotiationError() {
        Pair pair = switchingPair(v -> null);
        Connection client = pair.connect(offering(QuicVersion.V2));

        assertEquals(QuicVersion.V2, client.version());
        assertNull(client.authenticatedVersion());
        assertClosedByClient(client, pair.serverConnection(), VERSION_NEGOTIATION_ERROR);
    }

    @Test
    void chosenVersionOtherThanTheVersionInUseClosesWithVersionNegotiationError() {
        Pair pair = switchingPair(v -> new VersionInformation(QuicVersion.V1.wireValue(),
                List.of(QuicVersion.V1.wireValue(), QuicVersion.V2.wireValue())));
        Connection client = pair.connect(offering(QuicVersion.V2));

        assertEquals(QuicVersion.V2, client.version());
        assertNull(client.authenticatedVersion());
        assertClosedByClient(client, pair.serverConnection(), VERSION_NEGOTIATION_ERROR);
    }

    @Test
    void unofferedVersionIsDroppedAndTheVersionStays() {
        Pair pair = switchingPair(v -> new VersionInformation(v.wireValue(), List.of(v.wireValue())));
        Connection client = pair.connect(Pair.clientConfig());
        expire(pair, client);

        assertEquals(QuicVersion.V1, client.version());
        assertNull(client.authenticatedVersion());
        assertFalse(client.isHandshakeComplete());
        assertTrue(client.otherVersionPacketsDropped() > 0, "the server's version 2 packets were dropped");
        assertEquals(ConnectionError.Kind.TIMED_OUT, client.closeReason().kind());
    }

    @Test
    void clientWithoutCompatibleVersionsSendsNoVersionInformation() {
        Pair pair = new Pair();
        Connection client = pair.connect(Pair.clientConfig());
        assertTrue(client.isHandshakeConfirmed());
        assertNull(pair.serverConnection().peerParams().versionInformation());
        assertNull(client.authenticatedVersion());
        assertEquals(QuicVersion.V1, client.version());
    }

    @Test
    void onlyVersions1And2AreCompatible() {
        assertTrue(Connection.areCompatible(QuicVersion.V1, QuicVersion.V2));
        assertTrue(Connection.areCompatible(QuicVersion.V2, QuicVersion.V1));
        assertFalse(Connection.areCompatible(QuicVersion.V1, QuicVersion.V1));
        assertFalse(Connection.areCompatible(QuicVersion.V2, QuicVersion.V2));
        assertFalse(Connection.areCompatible(QuicVersion.V1, null));
    }

    @Test
    void unknownVersionLongHeaderIsIgnored() {
        Pair pair = new Pair();
        FirstFlight first = recordFirstFlight(pair);
        Connection client = pair.beginConnect(offering(QuicVersion.V2));
        pair.driveClient();
        // A long header in a version neither QUIC version knows, as if the server had sent it
        ByteBuffer grease = ByteBuffer.allocate(1200);
        grease.put((byte) 0xc0).putInt(0x0a1a2a3a);
        grease.put((byte) first.clientCid.length()).put(first.clientCid.toByteArray());
        grease.put((byte) 8).put(new byte[8]);
        grease.position(1200).flip();
        assertNull(pair.client.endpoint.handle(pair.time, pair.server.address, 0, grease.duplicate()));
        client.handleDatagram(pair.time, pair.server.address, 0, grease);
        pair.drive();

        assertEquals(QuicVersion.V1, client.version());
        assertTrue(client.isHandshakeConfirmed());
        assertNull(client.closeReason());
    }

    @Test
    void compatibleVersionMustBeEnabled() {
        Endpoint v1Only = new Endpoint(EndpointConfig.builder().supportedVersions(QuicVersion.V1).build(), null, true);
        ClientConfig config = offering(QuicVersion.V2);
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                () -> v1Only.connect(0, config, Pair.address(4433), "localhost"));
        assertTrue(e.getMessage().contains("compatible version"), e.getMessage());
    }

    // ---------------------------------------------------------------------------------------
    // Packets of other versions

    @Test
    void secondSwitchBackToTheOriginalVersionIsDropped() {
        Pair pair = switchingPair(v -> new VersionInformation(v.wireValue(),
                List.of(QuicVersion.V2.wireValue(), QuicVersion.V1.wireValue())));
        FirstFlight first = recordFirstFlight(pair);
        Connection client = pair.beginConnect(offering(QuicVersion.V2));
        pair.driveUntil(() -> client.version() == QuicVersion.V2);
        long dropped = client.otherVersionPacketsDropped();
        // An Initial in the original version that authenticates with its keys: a second switch
        deliverToClient(pair, initialToClient(QuicVersion.V1, first, false));
        assertEquals(dropped + 1, client.otherVersionPacketsDropped());
        pair.drive();

        assertEquals(QuicVersion.V2, client.version());
        assertEquals(QuicVersion.V2, client.authenticatedVersion());
        assertTrue(client.isHandshakeConfirmed());
        assertNull(client.closeReason());
    }

    @Test
    void forgedVersion2InitialBeforeHandshakeKeysIsDropped() {
        Pair pair = new Pair();
        FirstFlight first = recordFirstFlight(pair);
        Connection client = pair.beginConnect(offering(QuicVersion.V2));
        pair.driveClient();
        // Arrives before the server's answer, but does not authenticate with version 2's keys
        deliverToClient(pair, initialToClient(QuicVersion.V2, first, true));
        assertEquals(1, client.otherVersionPacketsDropped());
        assertEquals(QuicVersion.V1, client.version());
        assertEquals(0, client.receivedPackets());
        pair.drive();

        assertEquals(QuicVersion.V1, client.version());
        assertNull(client.authenticatedVersion(), "the server sent no version_information");
        assertTrue(client.isHandshakeConfirmed());
        assertNull(client.closeReason());
    }

    @Test
    void version2InitialOnceTheServerAnsweredInVersion1IsDropped() {
        Pair pair = new Pair();
        FirstFlight first = recordFirstFlight(pair);
        Connection client = pair.beginConnect(offering(QuicVersion.V2));
        // Only the server's first datagram arrives: its version 1 Initial (CRYPTO frames) settles
        // the version and gives Handshake keys, and the handshake stays unfinished
        long[] serverDatagrams = {0};
        pair.dropFromServer = d -> serverDatagrams[0]++ > 0;
        pair.driveUntil(() -> client.receivedPackets() > 0);
        assertTrue(client.isHandshaking());
        deliverToClient(pair, initialToClient(QuicVersion.V2, first, false));
        assertEquals(1, client.otherVersionPacketsDropped());
        assertEquals(QuicVersion.V1, client.version());
        pair.dropFromServer = d -> false;
        pair.drive();

        assertEquals(QuicVersion.V1, client.version());
        assertTrue(client.isHandshakeConfirmed());
        assertNull(client.closeReason());
    }

    @Test
    void version2InitialAfterAuthenticationIsDropped() {
        Pair pair = new Pair();
        FirstFlight first = recordFirstFlight(pair);
        Connection client = pair.connect(offering(QuicVersion.V2));
        assertTrue(client.isHandshakeConfirmed());
        long received = client.receivedPackets();
        // Straight to the connection: its first connection ID may be retired by now
        client.handleDatagram(pair.time, pair.server.address, 0, initialToClient(QuicVersion.V2, first, false));
        pair.drive();

        assertEquals(1, client.otherVersionPacketsDropped());
        assertEquals(received, client.receivedPackets());
        assertEquals(QuicVersion.V1, client.version());
        assertFalse(client.isClosed());
    }

    @Test
    void forgedValidVersion2InitialBeforeTheServerCannotCompleteTheHandshake() {
        // Initial keys come from the client's Destination Connection ID, so an attacker that sees
        // it can make an Initial that authenticates and moves the client to version 2. The
        // version 1 server's packets are then dropped: the handshake never completes in a version
        // the server did not choose.
        Pair pair = new Pair();
        FirstFlight first = recordFirstFlight(pair);
        Connection client = pair.beginConnect(offering(QuicVersion.V2));
        pair.driveClient();
        deliverToClient(pair, initialToClient(QuicVersion.V2, first, false));
        assertEquals(QuicVersion.V2, client.version());
        pair.drive();
        expire(pair, client);

        assertEquals(QuicVersion.V2, client.version());
        assertNull(client.authenticatedVersion());
        assertFalse(client.isHandshakeComplete());
        assertTrue(client.otherVersionPacketsDropped() > 0);
        assertEquals(ConnectionError.Kind.TIMED_OUT, client.closeReason().kind());
    }

    // ---------------------------------------------------------------------------------------
    // Version Negotiation and the restart it allows

    @Test
    void versionNegotiationWithRestartOffEndsTheAttemptWithVersionMismatch() {
        Pair pair = v1OnlyServer(null);
        Connection client = pair.connect(ClientConfig.builder(Pair.clientTls()).version(QuicVersion.V2).build());

        assertEquals(ConnectionError.Kind.VERSION_MISMATCH,
                Pair.nextEvent(client, ConnectionEvent.ConnectionLost.class).reason().kind());
        assertEquals(QuicVersion.V2, client.version());
        assertTrue(client.versionNegotiationVersions().contains(QuicVersion.V1.wireValue()));
        assertNull(pair.client.endpoint.restartAfterVersionNegotiation(pair.time, client));
        assertEquals(0, pair.client.endpoint.versionNegotiationRestarts());
        assertEquals(0, pair.server.connections.size());
    }

    @Test
    void versionNegotiationWithRestartOnMakesExactlyOneAttemptThatCompletes() {
        Pair pair = v1OnlyServer(null);
        Connection failed = pair.connect(restarting(QuicVersion.V2));
        assertEquals(ConnectionError.Kind.VERSION_MISMATCH, failed.closeReason().kind());

        Connection retry = restart(pair, failed);
        pair.drive();

        assertEquals(1, pair.client.endpoint.versionNegotiationRestarts());
        assertTrue(retry.isVersionNegotiationRestart());
        assertFalse(failed.isVersionNegotiationRestart());
        assertEquals(QuicVersion.V1, retry.version());
        assertEquals(QuicVersion.V1, retry.originalVersion());
        assertTrue(retry.isHandshakeConfirmed());
        assertNull(retry.closeReason());
        // RFC 9368 section 8: a version 1 server without version_information supports version 1 only
        assertNull(retry.authenticatedVersion());
        assertEquals(1, pair.server.connections.size());
        // Bounded: neither attempt restarts again
        assertNull(pair.client.endpoint.restartAfterVersionNegotiation(pair.time, failed));
        assertNull(pair.client.endpoint.restartAfterVersionNegotiation(pair.time, retry));
        assertEquals(1, pair.client.endpoint.versionNegotiationRestarts());
    }

    @Test
    void restartAuthenticatesTheServersVersionInformation() {
        Pair pair = v1OnlyServer(v -> new VersionInformation(v.wireValue(), List.of(QuicVersion.V1.wireValue())));
        Connection failed = pair.connect(restarting(QuicVersion.V2));
        Connection retry = restart(pair, failed);
        pair.drive();

        assertEquals(QuicVersion.V1, retry.version());
        assertEquals(QuicVersion.V1, retry.authenticatedVersion());
        assertTrue(retry.isHandshakeConfirmed());
        assertNull(retry.closeReason());
    }

    @Test
    void restartedAttemptIgnoresFurtherVersionNegotiation() {
        Pair pair = v1OnlyServer(null);
        Connection failed = pair.connect(restarting(QuicVersion.V2));
        FirstFlight first = recordFirstFlight(pair);
        Connection retry = restart(pair, failed);
        pair.driveClient();
        deliverToClient(pair, versionNegotiation(first, QuicVersion.V2));
        assertFalse(retry.isClosed());
        pair.drive();

        assertEquals(QuicVersion.V1, retry.version());
        assertTrue(retry.isHandshakeConfirmed());
    }

    @Test
    void forgedVersionNegotiationThatRemovesThePreferredVersionClosesAfterAuthentication() {
        // The server supports both versions and says so; an attacker answers the client's version
        // 2 Initial with a Version Negotiation packet listing version 1 only
        Pair pair = new Pair();
        pair.server.endpoint.serverVersionInformation = v -> new VersionInformation(v.wireValue(),
                List.of(QuicVersion.V1.wireValue(), QuicVersion.V2.wireValue()));
        FirstFlight first = new FirstFlight();
        pair.dropFromClient = d -> {
            ProtectedPacket p = parse(d);
            if (p != null && p.version() == QuicVersion.V2) {
                first.initialDcid = p.destinationId();
                first.clientCid = p.sourceId();
                return true; // the attacker keeps it from the server
            }
            return false;
        };
        Connection failed = pair.beginConnect(restarting(QuicVersion.V2));
        pair.driveClient();
        deliverToClient(pair, versionNegotiation(first, QuicVersion.V1));
        assertEquals(ConnectionError.Kind.VERSION_MISMATCH, failed.closeReason().kind());
        pair.drive();

        Connection retry = restart(pair, failed);
        pair.drive();

        assertEquals(QuicVersion.V1, retry.version());
        assertNull(retry.authenticatedVersion());
        assertClosedByClient(retry, pair.serverConnection(), VERSION_NEGOTIATION_ERROR);
        assertTrue(retry.closeReason().reason().contains("would have given V2"), retry.closeReason().reason());
    }

    @Test
    void restartWithNoVersionInCommonMakesNoAttempt() {
        Pair pair = new Pair();
        FirstFlight first = recordFirstFlight(pair);
        ClientConfig config = ClientConfig.builder(Pair.clientTls()).versionNegotiationRestart(true).build();
        pair.dropFromClient = pair.dropFromClient.or(d -> true);
        Connection failed = pair.beginConnect(config);
        pair.driveClient();
        deliverToClient(pair, versionNegotiation(first, 0x0a1a2a3a));
        assertEquals(ConnectionError.Kind.VERSION_MISMATCH, failed.closeReason().kind());

        assertNull(pair.client.endpoint.restartAfterVersionNegotiation(pair.time, failed));
        assertEquals(0, pair.client.endpoint.versionNegotiationRestarts());
    }

    @Test
    void versionNegotiationListingTheOriginalVersionIsIgnoredWithRestartOn() {
        Pair pair = new Pair();
        FirstFlight first = recordFirstFlight(pair);
        Connection client = pair.beginConnect(restarting(QuicVersion.V1));
        pair.driveClient();
        deliverToClient(pair, versionNegotiation(first, QuicVersion.V1));
        assertFalse(client.isClosed());
        assertEquals(List.of(), client.versionNegotiationVersions());
        pair.drive();
        assertTrue(client.isHandshakeConfirmed());
    }

    // ---------------------------------------------------------------------------------------
    // Helpers

    private static ClientConfig offering(QuicVersion... versions) {
        return ClientConfig.builder(Pair.clientTls()).compatibleVersions(versions).build();
    }

    private static ClientConfig restarting(QuicVersion version) {
        return ClientConfig.builder(Pair.clientTls()).version(version).versionNegotiationRestart(true).build();
    }

    /** A pair whose server supports version 1 only, sending {@code info}'s version_information. */
    private static Pair v1OnlyServer(Function<QuicVersion, VersionInformation> info) {
        Pair pair = new Pair(EndpointConfig.builder().supportedVersions(QuicVersion.V1).build(),
                Pair.serverConfig(TransportConfig.defaults()), EndpointConfig.defaults());
        pair.server.endpoint.serverVersionInformation = info;
        return pair;
    }

    private static Connection restart(Pair pair, Connection failed) {
        Connection retry = pair.client.endpoint.restartAfterVersionNegotiation(pair.time, failed);
        assertNotNull(retry, "a new attempt");
        pair.client.connections.add(retry);
        return retry;
    }

    /**
     * A pair whose server moves version 1 connections to version 2: the network re-encrypts the
     * client's version 1 Initials as version 2 ones, so the server's connection is in version 2.
     */
    private static Pair switchingPair(Function<QuicVersion, VersionInformation> info) {
        Pair pair = new Pair();
        pair.server.endpoint.serverVersionInformation = info;
        pair.dropFromClient = d -> {
            ByteBuffer v2 = asVersion2(d);
            if (v2 == null) {
                return false;
            }
            pair.server.inbound.add(new Pair.Inbound(pair.time + pair.latency, pair.server.sequence++,
                    pair.client.address, v2));
            return true;
        };
        return pair;
    }

    /** A datagram of one version 1 Initial, re-encrypted as version 2; null for anything else. */
    private static ByteBuffer asVersion2(ByteBuffer d) {
        ByteBuffer copy = ByteBuffer.allocate(d.remaining()).put(d.duplicate()).flip();
        ProtectedPacket p = parse(copy);
        if (p == null || p.type() != PacketType.INITIAL || p.version() != QuicVersion.V1 || p.end() != copy.limit()) {
            return null;
        }
        Packet packet;
        try {
            packet = p.unprotect(Keys.initial(QuicVersion.V1, p.destinationId(), true).remote(), -1);
        } catch (QuicException e) {
            return null;
        }
        if (packet == null) {
            return null;
        }
        PacketHeader.Initial h = (PacketHeader.Initial) packet.header();
        PacketBuilder b = new PacketBuilder(ByteBuffer.allocate(copy.limit() + 64), copy.limit() + 64);
        ByteBuffer frames = b.begin(new PacketHeader.Initial(QuicVersion.V2, h.destinationId(), h.sourceId(), h.token(),
                h.packetNumber(), h.packetNumberLength()), Keys.initial(QuicVersion.V2, p.destinationId(), false).local());
        frames.put(packet.payload());
        b.finish();
        return b.datagram();
    }

    private static ProtectedPacket parse(ByteBuffer d) {
        try {
            return ProtectedPacket.parse(d.duplicate(), EndpointConfig.defaults().cidLength());
        } catch (PacketDecodeException e) {
            return null;
        }
    }

    /** Records the connection IDs of the client's next first Initial, passing it on. */
    private static FirstFlight recordFirstFlight(Pair pair) {
        FirstFlight first = new FirstFlight();
        Predicate<ByteBuffer> drop = pair.dropFromClient;
        pair.dropFromClient = d -> {
            ProtectedPacket p = parse(d);
            if (first.initialDcid == null && p != null && p.type() == PacketType.INITIAL) {
                first.initialDcid = p.destinationId();
                first.clientCid = p.sourceId();
            }
            return drop.test(d);
        };
        return first;
    }

    /** A padded Initial from the server's side with a PING, in {@code version}; corrupt fails authentication. */
    private static ByteBuffer initialToClient(QuicVersion version, FirstFlight first, boolean corrupt) {
        assertNotNull(first.initialDcid, "the client's first Initial was seen");
        Keys keys = Keys.initial(version, first.initialDcid, true);
        PacketBuilder b = new PacketBuilder(ByteBuffer.allocate(1500), 1500);
        ByteBuffer frames = b.begin(new PacketHeader.Initial(version, first.clientCid,
                ConnectionId.of(new byte[] {1, 2, 3, 4, 5, 6, 7, 8}), new byte[0], 7, 2), keys.local());
        new Frame.Ping().encode(frames);
        b.finish(PacketBuilder.MIN_INITIAL_DATAGRAM);
        ByteBuffer d = b.datagram();
        if (corrupt) {
            int last = d.limit() - 1;
            d.put(last, (byte) (d.get(last) ^ 0x01));
        }
        return d;
    }

    /** A Version Negotiation packet answering the client's first Initial, listing {@code versions}. */
    private static ByteBuffer versionNegotiation(FirstFlight first, Object... versions) {
        assertNotNull(first.initialDcid, "the client's first Initial was seen");
        int[] wire = new int[versions.length];
        for (int i = 0; i < versions.length; i++) {
            wire[i] = versions[i] instanceof QuicVersion v ? v.wireValue() : (Integer) versions[i];
        }
        return ByteBuffer.wrap(new UnsupportedVersionException(0x0a0a0a0a, first.initialDcid.toByteArray(),
                first.clientCid.toByteArray()).versionNegotiation(wire));
    }

    /** Runs the clock on until a connection that cannot finish its handshake times out. */
    private static void expire(Pair pair, Connection c) {
        for (int i = 0; i < 100 && !c.isClosed(); i++) {
            long t = c.pollTimeout();
            assertTrue(t != NanoClock.NONE, "a timer runs");
            pair.time = Math.max(pair.time, t);
            pair.drive();
        }
        assertTrue(c.isClosed(), "closed");
    }

    private static void deliverToClient(Pair pair, ByteBuffer datagram) {
        Endpoint.DatagramEvent e = pair.client.endpoint.handle(pair.time, pair.server.address, 0, datagram.duplicate());
        Endpoint.DatagramEvent.Deliver deliver = (Endpoint.DatagramEvent.Deliver) e;
        assertNotNull(deliver, "routed to a client connection");
        deliver.connection().handleDatagram(pair.time, pair.server.address, 0, datagram);
    }

    /** The client closed with {@code code}, and the server learned it from its CONNECTION_CLOSE. */
    private static void assertClosedByClient(Connection client, Connection server, long code) {
        ConnectionError error = client.closeReason();
        assertNotNull(error, "the client closed");
        assertSame(ConnectionError.Kind.TRANSPORT_ERROR, error.kind(), error.toString());
        assertEquals(code, error.code(), error.toString());
        ConnectionError seen = server.closeReason();
        assertNotNull(seen, "the server closed");
        assertEquals(ConnectionError.Kind.CONNECTION_CLOSED, seen.kind(), seen.toString());
        assertEquals(code, seen.code(), seen.toString());
    }
}

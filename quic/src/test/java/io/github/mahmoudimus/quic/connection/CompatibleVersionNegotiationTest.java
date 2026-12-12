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
import io.github.mahmoudimus.quic.tls.ClientSessionMemoryCache;
import io.github.mahmoudimus.quic.tls.NamedGroup;
import io.github.mahmoudimus.quic.tls.TestCerts;
import io.github.mahmoudimus.quic.tls.Ticketer;
import io.github.mahmoudimus.quic.tls.TlsConfig;
import io.github.mahmoudimus.quic.token.TokenMemoryCache;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.time.InstantSource;
import java.util.ArrayList;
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
        byte[] token;
    }

    /** A wall clock for tickets that stands still. */
    private static final InstantSource CLOCK = InstantSource.fixed(Instant.parse("2026-01-01T00:00:00Z"));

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
        // Default v2-capable server keeps version 1 and authenticates it via version_information
        assertEquals(QuicVersion.V1, client.version());
        assertEquals(QuicVersion.V1, client.authenticatedVersion());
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
        // A version-1-only client endpoint without compatibleVersions is not a v2 endpoint (RFC 9369
        // section 4 does not apply) and sends no version_information.
        EndpointConfig v1Only = EndpointConfig.builder().supportedVersions(QuicVersion.V1).build();
        Pair pair = new Pair(v1Only, Pair.serverConfig(TransportConfig.defaults()), v1Only);
        Connection client = pair.connect(Pair.clientConfig());
        assertTrue(client.isHandshakeConfirmed());
        assertNull(pair.serverConnection().peerParams().versionInformation());
        assertNull(client.authenticatedVersion());
        assertEquals(QuicVersion.V1, client.version());
    }

    @Test
    void defaultV2CapableClientWithoutCompatibleVersionsSendsAndValidatesVersionInformation() {
        // RFC 9369 section 4: an endpoint that supports version 2 (EndpointConfig.defaults()) sends,
        // processes and validates version_information even on a version 1 connection without switching.
        Pair pair = new Pair();
        Connection client = pair.connect(Pair.clientConfig());
        assertTrue(client.isHandshakeConfirmed());
        assertEquals(new VersionInformation(QuicVersion.V1.wireValue(), List.of(QuicVersion.V1.wireValue())),
                pair.serverConnection().peerParams().versionInformation());
        assertEquals(new VersionInformation(QuicVersion.V1.wireValue(),
                List.of(QuicVersion.V1.wireValue(), QuicVersion.V2.wireValue())),
                client.peerParams().versionInformation());
        assertEquals(QuicVersion.V1, client.authenticatedVersion());
        assertEquals(QuicVersion.V1, client.version());

        // Mismatched Chosen Version from the server is rejected with VERSION_NEGOTIATION_ERROR (0x11)
        Pair badServer = new Pair();
        badServer.server.endpoint.serverVersionInformation = v -> new VersionInformation(QuicVersion.V2.wireValue(),
                List.of(QuicVersion.V2.wireValue(), QuicVersion.V1.wireValue()));
        Connection rejected = badServer.connect(Pair.clientConfig());
        assertNull(rejected.authenticatedVersion());
        assertClosedByClient(rejected, badServer.serverConnection(), VERSION_NEGOTIATION_ERROR);
    }

    @Test
    void version2ClientWithoutCompatibleVersionsSendsVersionInformation() {
        // RFC 9369 section 4: an endpoint that supports version 2 sends version_information
        Pair pair = new Pair();
        Connection client = pair.connect(ClientConfig.builder(Pair.clientTls()).version(QuicVersion.V2).build());
        assertTrue(client.isHandshakeConfirmed());
        assertEquals(new VersionInformation(QuicVersion.V2.wireValue(), List.of(QuicVersion.V2.wireValue())),
                pair.serverConnection().peerParams().versionInformation());
        assertEquals(QuicVersion.V2, client.version());
    }

    @Test
    void version2ClientValidatesTheServersChosenVersion() {
        // RFC 9369 section 4 (and RFC 9368 section 4): the server's Chosen Version is validated
        // too when the client offered no other version
        Pair pair = new Pair();
        pair.server.endpoint.serverVersionInformation = v -> new VersionInformation(QuicVersion.V1.wireValue(),
                List.of(QuicVersion.V1.wireValue(), QuicVersion.V2.wireValue()));
        Connection client = pair.connect(ClientConfig.builder(Pair.clientTls()).version(QuicVersion.V2).build());

        assertEquals(QuicVersion.V2, client.version());
        assertNull(client.authenticatedVersion());
        assertClosedByClient(client, pair.serverConnection(), VERSION_NEGOTIATION_ERROR);
    }

    @Test
    void zeroRttAfterASwitchStaysInTheOriginalVersion() throws Exception {
        // RFC 9369 section 4.1: the client MUST NOT send 0-RTT packets in the negotiated version;
        // its 0-RTT keys are the original version's
        SessionCache cache = new SessionCache(new ClientSessionMemoryCache(), new TokenMemoryCache());
        Pair pair = ticketingPair();
        connectAndClose(pair, caching(cache, QuicVersion.V1));
        List<ByteBuffer> sent = new ArrayList<>();
        pair.dropFromClient = d -> {
            sent.add(ByteBuffer.allocate(d.remaining()).put(d.duplicate()).flip());
            return true; // the server's Handshake packets are slow: only the switch arrives
        };
        FirstFlight first = recordFirstFlight(pair);
        Connection client = pair.beginConnect(caching(cache, QuicVersion.V1, QuicVersion.V2));
        assertTrue(client.isZeroRtt(), "0-RTT keys from the version 1 ticket");
        pair.driveClient();
        deliverToClient(pair, initialToClient(QuicVersion.V2, first, false));
        assertEquals(QuicVersion.V2, client.version());
        assertTrue(client.isZeroRtt(), "still no 1-RTT keys");

        sent.clear();
        StreamId s = client.openStream(Dir.BI);
        assertNotNull(s);
        client.write(s, ByteBuffer.wrap("GET /".getBytes(StandardCharsets.US_ASCII)));
        pair.driveClient();

        List<QuicVersion> versions = zeroRttVersions(sent);
        assertFalse(versions.isEmpty(), "the request went out as 0-RTT data");
        assertEquals(List.of(QuicVersion.V1), versions.stream().distinct().toList());
    }

    @Test
    void ticketsAndTokensOfAVersion2ConnectionDoNotStartAVersion1One() {
        // RFC 9369 section 5: tickets and tokens belong to the negotiated version
        SessionCache cache = new SessionCache(new ClientSessionMemoryCache(), new TokenMemoryCache());
        Pair pair = switching(ticketingPair(), v -> new VersionInformation(v.wireValue(),
                List.of(QuicVersion.V2.wireValue(), QuicVersion.V1.wireValue())));
        Connection switched = connectAndClose(pair, caching(cache, QuicVersion.V1, QuicVersion.V2));
        assertEquals(QuicVersion.V2, switched.version());
        assertFalse(switched.isResumed());

        pair.dropFromClient = d -> false; // no more switching
        FirstFlight v1Flight = recordFirstFlight(pair);
        Connection v1 = connectAndClose(pair, caching(cache, QuicVersion.V1));
        assertEquals(QuicVersion.V1, v1.version());
        assertFalse(v1.isResumed(), "no version 2 ticket for a version 1 connection");
        assertEquals(0, v1Flight.token.length, "no version 2 token for a version 1 connection");

        pair.dropFromClient = d -> false;
        FirstFlight v2Flight = recordFirstFlight(pair);
        Connection v2 = connectAndClose(pair, caching(cache, QuicVersion.V2));
        assertEquals(QuicVersion.V2, v2.version());
        assertTrue(v2.isResumed(), "the version 2 connection's ticket");
        assertTrue(v2Flight.token.length > 0, "the version 2 connection's token");
        assertEquals("localhost", Connection.cacheKey("localhost", QuicVersion.V1));
        assertEquals("localhost v6b3343cf", Connection.cacheKey("localhost", QuicVersion.V2));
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
        assertEquals(QuicVersion.V1, client.authenticatedVersion());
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
    void version2InitialAfterAHelloRetryRequestInVersion1IsDropped() {
        // RFC 9369 section 4.1: a CRYPTO frame in the original version settles it, even when it
        // gives no Handshake keys (a HelloRetryRequest)
        Pair pair = new Pair(EndpointConfig.defaults(), ServerConfig.builder(TlsConfig.builder()
                .certificate(TestCerts.CA.issue(TestCerts.KeyType.P256, "localhost"))
                .alpnProtocols(Pair.ALPN)
                .groups(NamedGroup.SECP256R1)
                .build()).build(), EndpointConfig.defaults());
        ClientConfig config = ClientConfig.builder(TlsConfig.builder()
                .serverName("localhost")
                .trustManager(TestCerts.CA.trustManager())
                .alpnProtocols(Pair.ALPN)
                .groups(NamedGroup.X25519, NamedGroup.SECP256R1)
                .build()).compatibleVersions(QuicVersion.V2).build();
        FirstFlight first = recordFirstFlight(pair);
        Connection client = pair.beginConnect(config);
        long[] serverDatagrams = {0};
        pair.dropFromServer = d -> serverDatagrams[0]++ > 0; // the HelloRetryRequest only
        pair.driveUntil(() -> client.receivedPackets() > 0);
        assertNull(client.recovery().space(SpaceId.HANDSHAKE).keys(), "no Handshake keys after a HelloRetryRequest");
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
    void restartAcceptsAServerThatLeavesTheNegotiatedVersionOutOfItsAvailableVersions() {
        // RFC 9368 sections 3 and 4: a server removing version 1 may list only versions the client
        // does not know; with the Negotiated Version added the client still picks version 1
        Pair pair = v1OnlyServer(v -> new VersionInformation(v.wireValue(), List.of(0xff00001d)));
        Connection failed = pair.connect(restarting(QuicVersion.V2));
        Connection retry = restart(pair, failed);
        pair.drive();

        assertEquals(QuicVersion.V1, retry.version());
        assertEquals(QuicVersion.V1, retry.authenticatedVersion());
        assertTrue(retry.isHandshakeConfirmed());
        assertNull(retry.closeReason());
    }

    @Test
    void restartClosesWhenTheServersAvailableVersionsAreEmpty() {
        // RFC 9368 section 4: "if the server's Available Versions field is empty, the client MUST
        // close the connection"
        Pair pair = v1OnlyServer(v -> new VersionInformation(v.wireValue(), List.of()));
        Connection failed = pair.connect(restarting(QuicVersion.V2));
        Connection retry = restart(pair, failed);
        pair.drive();

        assertEquals(QuicVersion.V1, retry.version());
        assertNull(retry.authenticatedVersion());
        assertClosedByClient(retry, pair.serverConnection(), VERSION_NEGOTIATION_ERROR);
    }

    @Test
    void restartedAttemptSendsVersionInformation() {
        // RFC 9368 section 4: the server's Chosen Version must be one the client listed, so the
        // attempt Version Negotiation caused lists its own (RFC 9369 section 4 for version 2)
        Pair pair = onlyServer(QuicVersion.V2, v -> new VersionInformation(v.wireValue(),
                List.of(QuicVersion.V2.wireValue())));
        Connection failed = pair.connect(restarting(QuicVersion.V1));
        Connection retry = restart(pair, failed);
        pair.drive();

        assertEquals(QuicVersion.V2, retry.version());
        assertEquals(QuicVersion.V2, retry.authenticatedVersion());
        assertTrue(retry.isHandshakeConfirmed());
        assertEquals(new VersionInformation(QuicVersion.V2.wireValue(), List.of(QuicVersion.V2.wireValue())),
                pair.serverConnection().peerParams().versionInformation());
    }

    @Test
    void restartedVersion1AttemptSendsVersionInformation() {
        Pair pair = v1OnlyServer(v -> new VersionInformation(v.wireValue(), List.of(QuicVersion.V1.wireValue())));
        Connection failed = pair.connect(restarting(QuicVersion.V2));
        Connection retry = restart(pair, failed);
        pair.drive();

        assertTrue(retry.isHandshakeConfirmed());
        assertEquals(new VersionInformation(QuicVersion.V1.wireValue(), List.of(QuicVersion.V1.wireValue())),
                pair.serverConnection().peerParams().versionInformation());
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

    @Test
    void forgedVersion2RetryWithValidV2TagIsDiscardedByVersion1Client() {
        // RFC 9000 section 17.2.5.2, RFC 9369 section 4.1: a Retry packet of another version must
        // be silently discarded even when it carries a valid integrity tag for that other version.
        for (ClientConfig config : new ClientConfig[] {Pair.clientConfig(), offering(QuicVersion.V2)}) {
            Pair pair = new Pair();
            FirstFlight first = recordFirstFlight(pair);
            List<byte[]> clientTokens = new ArrayList<>();
            Predicate<ByteBuffer> prevDrop = pair.dropFromClient;
            pair.dropFromClient = d -> {
                ProtectedPacket p = parse(d);
                if (p != null && p.type() == PacketType.INITIAL) {
                    clientTokens.add(p.token());
                }
                return prevDrop.test(d);
            };
            Connection client = pair.beginConnect(config);
            pair.driveClient();
            ConnectionId forgedScid = ConnectionId.of(new byte[] {9, 8, 7, 6, 5, 4, 3, 2});
            byte[] forgedToken = new byte[] {1, 2, 3, 4, 5, 6};
            deliverToClient(pair, retryToClient(QuicVersion.V2, first, forgedScid, forgedToken));

            assertEquals(first.initialDcid, client.remoteCid(), "must not adopt forged v2 Retry SCID");
            assertEquals(QuicVersion.V1, client.version(), "must not switch version on Retry");
            assertEquals(1, client.otherVersionPacketsDropped(), "wrong-version Retry counted as dropped");
            assertFalse(client.isClosed());

            pair.drive();
            assertTrue(client.isHandshakeConfirmed(), String.valueOf(client.closeReason()));
            assertEquals(QuicVersion.V1, client.version());
            assertNull(client.closeReason());
            for (byte[] seenToken : clientTokens) {
                assertFalse(java.util.Arrays.equals(forgedToken, seenToken), "must not adopt forged Retry token");
            }
        }

        // Symmetric check: a v2 client discards a forged v1 Retry carrying a valid v1 integrity tag
        Pair v2Pair = new Pair();
        FirstFlight v2First = recordFirstFlight(v2Pair);
        Connection v2Client = v2Pair.beginConnect(ClientConfig.builder(Pair.clientTls()).version(QuicVersion.V2).build());
        v2Pair.driveClient();
        ConnectionId forgedV1Scid = ConnectionId.of(new byte[] {8, 7, 6, 5, 4, 3, 2, 1});
        deliverToClient(v2Pair, retryToClient(QuicVersion.V1, v2First, forgedV1Scid, new byte[] {7, 8, 9}));
        assertEquals(v2First.initialDcid, v2Client.remoteCid(), "v2 client must not adopt forged v1 Retry SCID");
        assertEquals(QuicVersion.V2, v2Client.version());
        assertEquals(1, v2Client.otherVersionPacketsDropped());
        v2Pair.drive();
        assertTrue(v2Client.isHandshakeConfirmed(), String.valueOf(v2Client.closeReason()));
        assertEquals(QuicVersion.V2, v2Client.version());
    }

    @Test
    void secondRetryAndRetryAfterInitialAreDiscarded() {
        // RFC 9000 section 17.2.5.2: a client discards a second Retry and any Retry after an Initial
        ServerConfig retryServer = ServerConfig.builder(Pair.serverTls()).retry(true).build();
        Pair pair = new Pair(EndpointConfig.defaults(), retryServer, EndpointConfig.defaults());
        FirstFlight first = recordFirstFlight(pair);
        Connection client = pair.beginConnect(Pair.clientConfig());
        pair.driveClient();
        pair.driveServer();
        pair.client.drive(pair.time);
        ConnectionId acceptedRetryCid = client.remoteCid();
        assertFalse(acceptedRetryCid.equals(first.initialDcid));
        // Second valid v1 Retry (signed against the current remoteCid) must be discarded
        ConnectionId secondScid = ConnectionId.of(new byte[] {1, 3, 5, 7, 9, 11, 13, 15});
        deliverToClient(pair, retryToClient(QuicVersion.V1, first.clientCid, secondScid,
                new byte[] {4, 5, 6}, acceptedRetryCid));
        assertEquals(acceptedRetryCid, client.remoteCid(), "second Retry must be discarded");
        pair.drive();
        assertTrue(client.isHandshakeConfirmed());

        // Retry arriving after an authenticated Initial packet is discarded (signed against
        // serverCid so verifyRetry(remoteCids.active()) passes and totalAuthedPackets > 0 guards it)
        Pair plainPair = new Pair();
        FirstFlight plainFirst = recordFirstFlight(plainPair);
        Connection plainClient = plainPair.beginConnect(Pair.clientConfig());
        long[] serverDatagrams = {0};
        plainPair.dropFromServer = d -> serverDatagrams[0]++ > 0;
        plainPair.driveUntil(() -> plainClient.receivedPackets() > 0);
        ConnectionId serverCid = plainClient.remoteCid();
        assertFalse(serverCid.equals(plainFirst.initialDcid), "client adopted server Initial SCID");
        deliverToClient(plainPair, retryToClient(QuicVersion.V1, plainFirst.clientCid, secondScid,
                new byte[] {4, 5, 6}, serverCid));
        assertEquals(serverCid, plainClient.remoteCid(), "Retry after authenticated packet must be discarded");
        deliverToClient(plainPair, retryToClient(QuicVersion.V1, plainFirst, secondScid, new byte[] {4, 5, 6}));
        assertEquals(serverCid, plainClient.remoteCid(), "Retry signed with initialDcid also discarded");
        plainPair.dropFromServer = d -> false;
        plainPair.drive();
        assertTrue(plainClient.isHandshakeConfirmed());
    }

    @Test
    void versionNegotiationAfterValidRetryIsIgnored() {
        // RFC 9000 section 6.2: a client MUST discard any Version Negotiation packet after it has
        // received and processed any other packet, including a valid Retry before any authenticated
        // Initial or Handshake packet arrives.
        ServerConfig retryServer = ServerConfig.builder(Pair.serverTls()).retry(true).build();
        Pair pair = new Pair(EndpointConfig.defaults(), retryServer, EndpointConfig.defaults());
        FirstFlight first = recordFirstFlight(pair);
        Connection client = pair.beginConnect(Pair.clientConfig());
        pair.driveClient(); // client Initial -> server
        pair.driveServer(); // server Retry -> client
        pair.client.drive(pair.time); // client processes valid Retry, queues retried Initial
        assertEquals(0, client.receivedPackets(), "no authenticated packet processed yet");
        assertFalse(client.remoteCid().equals(first.initialDcid), "client adopted Retry SCID");

        deliverToClient(pair, versionNegotiation(first, 0x0a1a2a3a, QuicVersion.V2));
        assertFalse(client.isClosed(), "VN after valid Retry must be discarded: " + client.closeReason());
        assertNull(client.closeReason());
        assertEquals(List.of(), client.versionNegotiationVersions());

        pair.drive();
        assertTrue(client.isHandshakeConfirmed(), String.valueOf(client.closeReason()));
        assertEquals(QuicVersion.V1, client.version());
        assertNull(client.closeReason());
    }

    @Test
    void versionNegotiationAfterProcessedInitialOrHandshakeIsIgnored() {
        // RFC 9000 section 6.2: discard VN after any processed Initial or Handshake packet.
        Pair pair = new Pair();
        FirstFlight first = recordFirstFlight(pair);
        Connection client = pair.beginConnect(Pair.clientConfig());
        long[] serverDatagrams = {0};
        pair.dropFromServer = d -> serverDatagrams[0]++ > 0;
        pair.driveUntil(() -> client.receivedPackets() > 0);
        assertTrue(client.isHandshaking());

        deliverToClient(pair, versionNegotiation(first, 0x0a1a2a3a, QuicVersion.V2));
        assertFalse(client.isClosed(), "VN after Initial/Handshake must be discarded");
        assertNull(client.closeReason());
        assertEquals(List.of(), client.versionNegotiationVersions());

        pair.dropFromServer = d -> false;
        pair.drive();
        assertTrue(client.isHandshakeConfirmed());
        // Still ignored once established
        client.handleDatagram(pair.time, pair.server.address, 0,
                versionNegotiation(first, 0x0a1a2a3a, QuicVersion.V2));
        assertFalse(client.isClosed());
        assertNull(client.closeReason());
    }

    @Test
    void versionNegotiationWithMismatchedConnectionIdsIsDiscarded() {
        // RFC 9000 sections 6.2 & 17.2.1: a client MUST discard a Version Negotiation packet whose
        // Source CID does not echo its Initial DCID or whose Destination CID does not echo its SCID.
        Pair pair = new Pair();
        FirstFlight first = recordFirstFlight(pair);
        Connection client = pair.beginConnect(Pair.clientConfig());
        pair.driveClient();

        // Bogus SCID (matching DCID so Endpoint routes to the client connection)
        byte[] bogusScid = new byte[] {(byte) 0xde, (byte) 0xad, (byte) 0xbe, (byte) 0xef, 1, 2, 3, 4};
        assertFalse(ConnectionId.of(bogusScid).equals(first.initialDcid));
        ByteBuffer wrongScidVn = ByteBuffer.wrap(new UnsupportedVersionException(0x0a0a0a0a, bogusScid,
                first.clientCid.toByteArray()).versionNegotiation(0x0a1a2a3a, QuicVersion.V2.wireValue()));
        deliverToClient(pair, wrongScidVn);
        assertFalse(client.isClosed(), "VN with bogus SCID must be discarded: " + client.closeReason());
        assertNull(client.closeReason());
        assertEquals(List.of(), client.versionNegotiationVersions());

        // Bogus DCID (matching SCID, delivered directly to the connection)
        byte[] bogusDcid = new byte[] {(byte) 0xfe, (byte) 0xed, (byte) 0xfa, (byte) 0xce, 1, 2, 3, 4};
        assertFalse(ConnectionId.of(bogusDcid).equals(first.clientCid));
        ByteBuffer wrongDcidVn = ByteBuffer.wrap(new UnsupportedVersionException(0x0a0a0a0a,
                first.initialDcid.toByteArray(), bogusDcid).versionNegotiation(0x0a1a2a3a, QuicVersion.V2.wireValue()));
        client.handleDatagram(pair.time, pair.server.address, 0, wrongDcidVn);
        assertFalse(client.isClosed(), "VN with bogus DCID must be discarded: " + client.closeReason());
        assertNull(client.closeReason());
        assertEquals(List.of(), client.versionNegotiationVersions());

        pair.drive();
        assertTrue(client.isHandshakeConfirmed(), String.valueOf(client.closeReason()));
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
        return onlyServer(QuicVersion.V1, info);
    }

    /** A pair whose server supports {@code version} only, sending {@code info}'s version_information. */
    private static Pair onlyServer(QuicVersion version, Function<QuicVersion, VersionInformation> info) {
        Pair pair = new Pair(EndpointConfig.builder().supportedVersions(version).build(),
                Pair.serverConfig(TransportConfig.defaults()), EndpointConfig.defaults());
        pair.server.endpoint.serverVersionInformation = info;
        return pair;
    }

    /** A pair whose server issues session tickets that allow 0-RTT, and NEW_TOKEN tokens. */
    private static Pair ticketingPair() {
        TlsConfig tls = TlsConfig.builder()
                .certificate(TestCerts.CA.issue(TestCerts.KeyType.P256, "localhost"))
                .alpnProtocols(Pair.ALPN)
                .clock(CLOCK)
                .sessionTickets(Ticketer.create(Duration.ofHours(1), CLOCK))
                .earlyData(true)
                .build();
        return new Pair(EndpointConfig.defaults(), ServerConfig.builder(tls).build(), EndpointConfig.defaults());
    }

    /** A client in {@code version} that remembers tickets and tokens in {@code cache} and may send 0-RTT data. */
    private static ClientConfig caching(SessionCache cache, QuicVersion version, QuicVersion... offered) {
        TlsConfig tls = TlsConfig.builder()
                .serverName("localhost")
                .trustManager(TestCerts.CA.trustManager())
                .alpnProtocols(Pair.ALPN)
                .clock(CLOCK)
                .earlyData(true)
                .build();
        return ClientConfig.builder(tls).version(version).compatibleVersions(offered).sessionCache(cache).build();
    }

    /** A full connection that leaves the server's tickets and tokens in the client's cache. */
    private static Connection connectAndClose(Pair pair, ClientConfig config) {
        Connection c = pair.connect(config);
        assertTrue(c.isHandshakeConfirmed());
        pair.drive(); // the tickets and tokens arrive after the handshake
        c.close(pair.time, 0, "");
        pair.drive();
        return c;
    }

    /** The versions of the 0-RTT packets in {@code datagrams}, coalesced ones included. */
    private static List<QuicVersion> zeroRttVersions(List<ByteBuffer> datagrams) {
        List<QuicVersion> versions = new ArrayList<>();
        for (ByteBuffer d : datagrams) {
            ByteBuffer in = d.duplicate();
            while (in.hasRemaining()) {
                ProtectedPacket p;
                try {
                    p = ProtectedPacket.parse(in, EndpointConfig.defaults().cidLength());
                } catch (PacketDecodeException e) {
                    break;
                }
                if (p.type() == PacketType.ZERO_RTT) {
                    versions.add(p.version());
                }
            }
        }
        return versions;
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
        return switching(new Pair(), info);
    }

    /** Makes {@code pair}'s network move its server's version 1 connections to version 2, as above. */
    private static Pair switching(Pair pair, Function<QuicVersion, VersionInformation> info) {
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
                first.token = p.token();
            }
            return drop.test(d);
        };
        return first;
    }

    /** A padded Initial from the server's side with a PING, in {@code version}; corrupt fails authentication. */
    private static ByteBuffer initialToClient(QuicVersion version, FirstFlight first, boolean corrupt) {
        return initialToClient(version, first, corrupt, new Frame.Ping());
    }

    /** A padded Initial from the server's side with {@code frame}, in {@code version}. */
    private static ByteBuffer initialToClient(QuicVersion version, FirstFlight first, boolean corrupt, Frame frame) {
        assertNotNull(first.initialDcid, "the client's first Initial was seen");
        Keys keys = Keys.initial(version, first.initialDcid, true);
        PacketBuilder b = new PacketBuilder(ByteBuffer.allocate(1500), 1500);
        ByteBuffer frames = b.begin(new PacketHeader.Initial(version, first.clientCid,
                ConnectionId.of(new byte[] {1, 2, 3, 4, 5, 6, 7, 8}), new byte[0], 7, 2), keys.local());
        frame.encode(frames);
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

    /** A Retry packet in {@code version} with a valid integrity tag for that version. */
    private static ByteBuffer retryToClient(QuicVersion version, FirstFlight first, ConnectionId serverCid,
            byte[] token) {
        assertNotNull(first.initialDcid, "the client's first Initial was seen");
        return retryToClient(version, first.clientCid, serverCid, token, first.initialDcid);
    }

    /** A Retry packet in {@code version} signed against {@code originalDcid}. */
    private static ByteBuffer retryToClient(QuicVersion version, ConnectionId clientCid, ConnectionId serverCid,
            byte[] token, ConnectionId originalDcid) {
        PacketHeader.Retry retry = PacketHeader.Retry.create(version, clientCid, serverCid, token, originalDcid);
        ByteBuffer out = ByteBuffer.allocate(64 + token.length + 2 * ConnectionId.MAX_LENGTH);
        retry.encode(out);
        return out.flip();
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

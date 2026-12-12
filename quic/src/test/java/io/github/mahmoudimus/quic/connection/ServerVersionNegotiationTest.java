/*
 * Written from RFC 9368 (sections 2.3, 3, 4 and 5) and RFC 9369 (sections 4.1 and 5); driven through
 * quinn-style Pair tests (quinn-proto src/tests/util.rs, Apache-2.0).
 */
package io.github.mahmoudimus.quic.connection;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.mahmoudimus.quic.ConnectionId;
import io.github.mahmoudimus.quic.QuicClientProfile;
import io.github.mahmoudimus.quic.QuicException;
import io.github.mahmoudimus.quic.QuicVersion;
import io.github.mahmoudimus.quic.crypto.Keys;
import io.github.mahmoudimus.quic.frame.Frame;
import io.github.mahmoudimus.quic.frame.FrameDecoder;
import io.github.mahmoudimus.quic.packet.Packet;
import io.github.mahmoudimus.quic.packet.PacketBuilder;
import io.github.mahmoudimus.quic.packet.PacketDecodeException;
import io.github.mahmoudimus.quic.packet.PacketHeader;
import io.github.mahmoudimus.quic.packet.PacketType;
import io.github.mahmoudimus.quic.packet.ProtectedPacket;
import io.github.mahmoudimus.quic.params.VersionInformation;
import io.github.mahmoudimus.quic.tls.CertificateDecompressor;
import io.github.mahmoudimus.quic.tls.ClientSessionMemoryCache;
import io.github.mahmoudimus.quic.tls.NamedGroup;
import io.github.mahmoudimus.quic.tls.SessionTicket;
import io.github.mahmoudimus.quic.tls.TestCerts;
import io.github.mahmoudimus.quic.tls.Ticketer;
import io.github.mahmoudimus.quic.tls.TlsConfig;
import io.github.mahmoudimus.quic.token.TokenMemoryCache;
import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.time.InstantSource;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;

/**
 * Server compatible version negotiation (RFC 9368, RFC 9369) with {@link
 * ServerConfig.Builder#compatibleVersionNegotiation} on: the version the server chooses from the
 * client's authenticated {@code version_information}, the version of every packet it then sends
 * (read from the long headers, and the Initial keys that open them), the client's Initials in the
 * original version it still accepts, its check of the client's Chosen Version, and how Retry,
 * HelloRetryRequest, ALPN failure, session tickets and 0-RTT interact with a switch.
 */
class ServerVersionNegotiationTest {

    private static final long VERSION_NEGOTIATION_ERROR = 0x11;
    /** {@code CRYPTO_ERROR} for TLS's {@code no_application_protocol} alert (120). */
    private static final long NO_APPLICATION_PROTOCOL = 0x100 + 120;
    private static final byte[] REQUEST = "GET /index.html".getBytes(StandardCharsets.US_ASCII);
    /** A wall clock for tickets that stands still. */
    private static final InstantSource CLOCK = InstantSource.fixed(Instant.parse("2026-01-01T00:00:00Z"));

    // ---------------------------------------------------------------------------------------
    // Selection

    @Test
    void version1FirstFlightOfferingVersion2EndsInVersion2() {
        Pair pair = negotiating(QuicVersion.V2, QuicVersion.V1);
        Wiretap tap = Wiretap.on(pair);
        Connection client = pair.connect(offering(QuicVersion.V2));
        Connection server = pair.serverConnection();

        assertEquals(QuicVersion.V2, server.version());
        assertEquals(QuicVersion.V1, server.originalVersion());
        assertEquals(QuicVersion.V2, client.version());
        assertEquals(QuicVersion.V1, client.originalVersion());
        assertEquals(QuicVersion.V2, client.authenticatedVersion(), "the client checked the server's choice");
        assertTrue(client.isHandshakeConfirmed());
        assertTrue(server.isHandshakeConfirmed());
        assertNull(client.closeReason());
        // The server's version_information: its choice, and its Fully Deployed Versions
        assertEquals(new VersionInformation(QuicVersion.V2.wireValue(),
                List.of(QuicVersion.V2.wireValue(), QuicVersion.V1.wireValue())),
                client.peerParams().versionInformation());

        // Every long header packet the server sent is version 2, its Initials included: the
        // ClientHello fit one packet, so nothing went out before the switch
        List<Seen> fromServer = tap.fromServer();
        assertFalse(fromServer.isEmpty());
        assertEquals(List.of(QuicVersion.V2), versions(fromServer, null));
        assertTrue(count(fromServer, PacketType.INITIAL) > 0);
        assertTrue(count(fromServer, PacketType.HANDSHAKE) > 0);
        // ... and its Initials open with version 2's Initial keys only
        ConnectionId initialDcid = tap.fromClient().get(0).destinationId();
        for (Seen s : fromServer) {
            if (s.type() == PacketType.INITIAL) {
                assertNotNull(openInitial(s, QuicVersion.V2, initialDcid, false), "opens with version 2's keys");
                assertNull(openInitial(s, QuicVersion.V1, initialDcid, false), "does not open with version 1's");
            }
        }
        // The client's first Initial is version 1; once it learned the switch, all it sends is version 2
        assertEquals(QuicVersion.V1, tap.fromClient().get(0).version());
        assertEquals(List.of(QuicVersion.V2), versions(tap.fromClient(), PacketType.HANDSHAKE));
        assertEquals(0, server.otherVersionPacketsDropped());
        assertEquals(0, client.otherVersionPacketsDropped());
    }

    @Test
    void version2FirstFlightOfferingVersion1EndsInVersion1() {
        // Compatible negotiation works the same in either direction (RFC 9369 section 4.1)
        Pair pair = negotiating(QuicVersion.V1, QuicVersion.V2);
        Wiretap tap = Wiretap.on(pair);
        Connection client = pair.connect(ClientConfig.builder(Pair.clientTls()).version(QuicVersion.V2)
                .compatibleVersions(QuicVersion.V1).build());
        Connection server = pair.serverConnection();

        assertEquals(QuicVersion.V1, server.version());
        assertEquals(QuicVersion.V2, server.originalVersion());
        assertEquals(QuicVersion.V1, client.version());
        assertEquals(QuicVersion.V1, client.authenticatedVersion());
        assertTrue(client.isHandshakeConfirmed());
        assertEquals(List.of(QuicVersion.V1), versions(tap.fromServer(), null));
    }

    @Test
    void clientThatOffersNoOtherVersionKeepsItsVersion() {
        Pair pair = negotiating(QuicVersion.V2, QuicVersion.V1);
        Wiretap tap = Wiretap.on(pair);
        Connection client = pair.connect(Pair.clientConfig());
        Connection server = pair.serverConnection();

        assertEquals(new VersionInformation(QuicVersion.V1.wireValue(), List.of(QuicVersion.V1.wireValue())),
                server.peerParams().versionInformation(),
                "default v2-capable client lists only V1 when compatibleVersions is empty");
        assertEquals(QuicVersion.V1, server.version());
        assertEquals(QuicVersion.V1, client.version());
        assertEquals(QuicVersion.V1, client.authenticatedVersion());
        assertTrue(client.isHandshakeConfirmed());
        // The server still names its choice and its versions
        assertEquals(new VersionInformation(QuicVersion.V1.wireValue(),
                List.of(QuicVersion.V2.wireValue(), QuicVersion.V1.wireValue())),
                client.peerParams().versionInformation());
        assertEquals(List.of(QuicVersion.V1), versions(tap.fromServer(), null));
    }

    @Test
    void clientThatListsOnlyItsOwnVersionKeepsIt() {
        // RFC 9368 section 2.3: a client disables compatible negotiation by listing only its Chosen
        // Version; the server prefers version 1 but must not move a version 2 client there
        Pair pair = negotiating(QuicVersion.V1, QuicVersion.V2);
        Connection client = pair.connect(ClientConfig.builder(Pair.clientTls()).version(QuicVersion.V2).build());
        assertEquals(new VersionInformation(QuicVersion.V2.wireValue(), List.of(QuicVersion.V2.wireValue())),
                pair.serverConnection().peerParams().versionInformation());
        assertEquals(QuicVersion.V2, pair.serverConnection().version());
        assertEquals(QuicVersion.V2, client.version());
        assertEquals(QuicVersion.V2, client.authenticatedVersion());
        assertTrue(client.isHandshakeConfirmed());
    }

    @Test
    void serverThatPrefersVersion1KeepsIt() {
        Pair pair = negotiating(QuicVersion.V1, QuicVersion.V2);
        Connection client = pair.connect(offering(QuicVersion.V2));
        assertEquals(QuicVersion.V1, pair.serverConnection().version());
        assertEquals(QuicVersion.V1, client.version());
        assertEquals(QuicVersion.V1, client.authenticatedVersion());
        assertTrue(client.isHandshakeConfirmed());
    }

    @Test
    void versionNotFullyDeployedIsNotChosen() {
        // RFC 9368 section 5: version 2 is accepted but not yet on every instance
        Pair pair = negotiating(ServerConfig.builder(Pair.serverTls()).compatibleVersionNegotiation(true)
                .fullyDeployedVersions(QuicVersion.V1), QuicVersion.V2, QuicVersion.V1);
        Connection client = pair.connect(offering(QuicVersion.V2));
        assertEquals(QuicVersion.V1, pair.serverConnection().version());
        assertEquals(QuicVersion.V1, client.version());
        assertEquals(new VersionInformation(QuicVersion.V1.wireValue(), List.of(QuicVersion.V1.wireValue())),
                client.peerParams().versionInformation());
        assertTrue(client.isHandshakeConfirmed());
    }

    @Test
    void deploymentPreferenceChangeBetweenConnectionsChangesTheOutcome() {
        Pair pair = negotiating(QuicVersion.V2, QuicVersion.V1);
        Connection first = pair.connect(offering(QuicVersion.V2));
        assertEquals(QuicVersion.V2, first.version());
        first.close(pair.time, 0, "");
        pair.drive();

        // The operator now prefers version 1 (same certificate and client)
        pair.server.endpoint = new Endpoint(EndpointConfig.builder().supportedVersions(QuicVersion.V1, QuicVersion.V2)
                .build(), compatible(ServerConfig.builder(Pair.serverTls())), true);
        pair.server.connections.clear();
        Connection second = pair.connect(offering(QuicVersion.V2));
        assertEquals(QuicVersion.V1, second.version());
        assertEquals(QuicVersion.V1, pair.serverConnection().version());
        assertTrue(second.isHandshakeConfirmed());
    }

    @Test
    void unknownVersionsInTheClientsAvailableVersionsArePassedOver() {
        // Firefox's profile lists a GREASE version first (as neqo does), then version 2 and version 1
        QuicClientProfile firefox = QuicClientProfile.firefox159();
        TlsConfig.Builder tls = TlsConfig.builder().serverName("localhost").trustManager(TestCerts.CA.trustManager())
                .alpnProtocols(Pair.ALPN);
        firefox.applyTo(tls, CertificateDecompressor.ZLIB);
        ClientConfig config = firefox.applyTo(ClientConfig.builder(tls.build())
                .transport(firefox.applyTo(TransportConfig.builder()).build())).build();
        Pair pair = new Pair(EndpointConfig.builder().supportedVersions(QuicVersion.V2, QuicVersion.V1).build(),
                compatible(ServerConfig.builder(Pair.serverTls())), firefox.endpointConfig());
        Wiretap tap = Wiretap.on(pair);
        Connection client = pair.connect(config);
        Connection server = pair.serverConnection();

        List<Integer> offered = server.peerParams().versionInformation().availableVersions();
        assertTrue(isGrease(offered.get(0)), "a GREASE version first: " + offered);
        assertEquals(List.of(QuicVersion.V2.wireValue(), QuicVersion.V1.wireValue()), offered.subList(1, 3));
        assertEquals(QuicVersion.V2, server.version());
        assertEquals(QuicVersion.V2, client.version());
        assertTrue(client.isHandshakeConfirmed());
        assertNull(client.closeReason());
        // Firefox's ClientHello spans more than one Initial: whatever the server acknowledged before
        // it had the transport parameters went out in version 1 (RFC 9368 section 2.3), and no
        // CRYPTO frame did
        for (Seen s : tap.fromServer()) {
            if (s.version() == QuicVersion.V1) {
                assertSame(PacketType.INITIAL, s.type());
                Packet p = openInitial(s, QuicVersion.V1, tap.fromClient().get(0).destinationId(), false);
                assertNotNull(p);
                assertFalse(hasCrypto(p), "no CRYPTO frame in the original version");
            }
        }
        assertEquals(List.of(QuicVersion.V2), versions(tap.fromServer(), PacketType.HANDSHAKE));
    }

    @Test
    void defaultServerKeepsTheClientsVersionAndSendsNoVersionInformation() {
        // Version-1-only server endpoint with compatibleVersionNegotiation off sends no version_information.
        Pair pair = new Pair(EndpointConfig.builder().supportedVersions(QuicVersion.V1).build(),
                ServerConfig.builder(Pair.serverTls()).build(), EndpointConfig.defaults());
        Connection client = pair.connect(offering(QuicVersion.V2));
        assertEquals(QuicVersion.V1, pair.serverConnection().version());
        assertEquals(QuicVersion.V1, client.version());
        assertNull(client.peerParams().versionInformation());
        assertNull(client.authenticatedVersion());
        assertTrue(client.isHandshakeConfirmed());
    }

    @Test
    void defaultV2CapableServerKeepsTheClientsVersionAndSendsAndValidatesVersionInformation() {
        // RFC 9369 section 4: a server endpoint that supports version 2 sends and validates
        // version_information even with compatibleVersionNegotiation off, while keeping the client's
        // Initial version rather than switching to V2.
        Pair pair = new Pair(EndpointConfig.builder().supportedVersions(QuicVersion.V2, QuicVersion.V1).build(),
                ServerConfig.builder(Pair.serverTls()).build(), EndpointConfig.defaults());
        Connection client = pair.connect(offering(QuicVersion.V2));
        assertEquals(QuicVersion.V1, pair.serverConnection().version());
        assertEquals(QuicVersion.V1, client.version());
        assertEquals(new VersionInformation(QuicVersion.V1.wireValue(),
                List.of(QuicVersion.V2.wireValue(), QuicVersion.V1.wireValue())),
                client.peerParams().versionInformation());
        assertEquals(QuicVersion.V1, client.authenticatedVersion());
        assertTrue(client.isHandshakeConfirmed());

        // And a forged/mismatched client Chosen Version is rejected with VERSION_NEGOTIATION_ERROR (0x11):
        // re-encrypt the client's V1 Initial (whose version_information says Chosen Version = V1) as V2.
        Pair mismatched = new Pair(EndpointConfig.builder().supportedVersions(QuicVersion.V2, QuicVersion.V1).build(),
                ServerConfig.builder(Pair.serverTls()).build(), EndpointConfig.defaults());
        mismatched.dropFromClient = d -> {
            ByteBuffer v2 = asVersion2(d);
            if (v2 == null) {
                return false;
            }
            mismatched.server.inbound.add(new Pair.Inbound(
                    mismatched.time, mismatched.server.sequence++, mismatched.client.address, v2));
            return true;
        };
        Connection badClient = mismatched.connect(offering(QuicVersion.V2));
        Connection srv = mismatched.serverConnection();
        assertNotNull(srv);
        assertTrue(srv.isClosed());
        assertEquals(ConnectionError.Kind.TRANSPORT_ERROR, srv.closeReason().kind());
        assertEquals(VERSION_NEGOTIATION_ERROR, srv.closeReason().code());
        assertEquals(ConnectionError.Kind.CONNECTION_CLOSED, badClient.closeReason().kind());
        assertEquals(VERSION_NEGOTIATION_ERROR, badClient.closeReason().code());
    }

    // ---------------------------------------------------------------------------------------
    // The client's Initials in the original version

    @Test
    void clientsRetransmittedOriginalVersionInitialIsAcceptedAfterTheSwitch() {
        Pair pair = negotiating(QuicVersion.V2, QuicVersion.V1);
        Wiretap tap = Wiretap.on(pair);
        Connection client = pair.beginConnect(offering(QuicVersion.V2));
        pair.driveClient();
        boolean[] lose = {true};
        java.util.function.Predicate<ByteBuffer> record = pair.dropFromServer;
        pair.dropFromServer = d -> record.test(d) || lose[0]; // the server's first flight is lost
        pair.driveServer();
        Connection server = pair.serverConnection();
        assertEquals(QuicVersion.V2, server.version(), "switched on the client's first Initial");
        long received = server.receivedPackets();

        // The client never heard: its probe resends its Initial, still in version 1
        int sent = tap.fromClient().size();
        pair.time = client.pollTimeout();
        pair.driveClient();
        List<Seen> resent = tap.fromClient().subList(sent, tap.fromClient().size());
        assertFalse(resent.isEmpty(), "the client probed");
        assertEquals(List.of(QuicVersion.V1), versions(resent, PacketType.INITIAL));
        pair.driveServer();
        assertTrue(server.receivedPackets() > received, "the version 1 Initial was opened with version 1's keys");
        assertEquals(0, server.otherVersionPacketsDropped());
        assertEquals(1, pair.server.connections.size(), "both versions' Initials reach the one connection");

        lose[0] = false;
        pair.drive();
        assertEquals(QuicVersion.V2, client.version());
        assertTrue(client.isHandshakeConfirmed());
        assertTrue(server.isHandshakeConfirmed());
    }

    @Test
    void originalVersionHandshakePacketIsDropped() {
        // RFC 9369 section 4.1: Handshake packets only in the negotiated version
        Pair pair = negotiating(QuicVersion.V2, QuicVersion.V1);
        Connection client = pair.beginConnect(offering(QuicVersion.V2));
        pair.driveClient();
        pair.driveServer();
        Connection server = pair.serverConnection();
        assertEquals(QuicVersion.V2, server.version());
        ByteBuffer handshake = longHeader(0xe0, QuicVersion.V1, server.handshakeCid()); // Handshake in version 1
        server.handleDatagram(pair.time, pair.client.address, 0, handshake);
        assertEquals(1, server.otherVersionPacketsDropped());
        assertFalse(server.isClosed());
        pair.drive();
        assertTrue(client.isHandshakeConfirmed());
    }

    @Test
    void zeroRttPacketInTheNegotiatedVersionIsDropped() {
        // RFC 9369 section 4.1: a client never sends 0-RTT in the negotiated version
        Pair pair = negotiating(QuicVersion.V2, QuicVersion.V1);
        Connection client = pair.beginConnect(offering(QuicVersion.V2));
        pair.driveClient();
        pair.driveServer();
        Connection server = pair.serverConnection();
        assertEquals(QuicVersion.V2, server.version());
        server.handleDatagram(pair.time, pair.client.address, 0,
                longHeader(0xe0, QuicVersion.V2, server.handshakeCid())); // 0-RTT in version 2 (type bits 0b10)
        assertEquals(1, server.otherVersionPacketsDropped());
        assertFalse(server.zeroRttRejected(), "not counted as refused 0-RTT");
        pair.drive();
        assertTrue(client.isHandshakeConfirmed());
    }

    // ---------------------------------------------------------------------------------------
    // The client's version_information

    @Test
    void chosenVersionOtherThanTheInitialVersionClosesWithVersionNegotiationError() {
        // The network turns the client's version 1 Initial into a version 2 one: its
        // version_information still says version 1 (RFC 9368 section 4)
        Pair pair = negotiating(QuicVersion.V2, QuicVersion.V1);
        pair.dropFromClient = d -> {
            ByteBuffer v2 = asVersion2(d);
            if (v2 == null) {
                return false;
            }
            pair.server.inbound.add(new Pair.Inbound(pair.time, pair.server.sequence++, pair.client.address, v2));
            return true;
        };
        Connection client = pair.connect(offering(QuicVersion.V2));
        Connection server = pair.serverConnection();

        ConnectionError error = server.closeReason();
        assertNotNull(error, "the server closed");
        assertSame(ConnectionError.Kind.TRANSPORT_ERROR, error.kind(), error.toString());
        assertEquals(VERSION_NEGOTIATION_ERROR, error.code(), error.toString());
        ConnectionError seen = client.closeReason();
        assertNotNull(seen, "the client learned it");
        assertEquals(ConnectionError.Kind.CONNECTION_CLOSED, seen.kind(), seen.toString());
        assertEquals(VERSION_NEGOTIATION_ERROR, seen.code(), seen.toString());
        assertFalse(client.isHandshakeComplete());
    }

    // ---------------------------------------------------------------------------------------
    // Retry, HelloRetryRequest and ALPN

    @Test
    void retryInTheOriginalVersionThenSwitch() {
        // RFC 9369 section 4.1: the Retry is in the original version, and so is the Initial
        // that carries its token; the switch comes after
        Pair pair = negotiating(compatible(ServerConfig.builder(Pair.serverTls()).retry(true)), QuicVersion.V2,
                QuicVersion.V1);
        Wiretap tap = Wiretap.on(pair);
        Connection client = pair.connect(offering(QuicVersion.V2));
        Connection server = pair.serverConnection();

        List<Seen> retries = new ArrayList<>();
        for (ByteBuffer r : pair.server.responses) {
            retries.addAll(Seen.parse(r));
        }
        assertEquals(1, retries.size());
        assertSame(PacketType.RETRY, retries.get(0).type());
        assertEquals(QuicVersion.V1, retries.get(0).version());
        List<Seen> clientInitials = tap.fromClient().stream().filter(s -> s.type() == PacketType.INITIAL).toList();
        assertEquals(QuicVersion.V1, clientInitials.get(1).version(), "the Initial with the Retry token");
        assertTrue(clientInitials.get(1).token().length > 0);
        assertEquals(QuicVersion.V2, server.version());
        assertEquals(QuicVersion.V2, client.version());
        assertEquals(QuicVersion.V2, client.authenticatedVersion());
        assertTrue(client.isHandshakeConfirmed(), "retry_source_connection_id authenticated after the switch");
        assertEquals(1, pair.server.connections.size());
    }

    @Test
    void helloRetryRequestKeepsTheClientsVersion() {
        // The HelloRetryRequest is a CRYPTO frame in the original version, which settles it
        Pair pair = negotiating(compatible(ServerConfig.builder(TlsConfig.builder()
                .certificate(TestCerts.CA.issue(TestCerts.KeyType.P256, "localhost"))
                .alpnProtocols(Pair.ALPN)
                .groups(NamedGroup.SECP256R1)
                .build())), QuicVersion.V2, QuicVersion.V1);
        Wiretap tap = Wiretap.on(pair);
        Connection client = pair.connect(ClientConfig.builder(TlsConfig.builder()
                .serverName("localhost")
                .trustManager(TestCerts.CA.trustManager())
                .alpnProtocols(Pair.ALPN)
                .groups(NamedGroup.X25519, NamedGroup.SECP256R1)
                .build()).compatibleVersions(QuicVersion.V2).build());
        Connection server = pair.serverConnection();

        // Two server Initials with CRYPTO frames in version 1: the HelloRetryRequest, then the ServerHello
        ConnectionId initialDcid = tap.fromClient().get(0).destinationId();
        int withCrypto = 0;
        for (Seen s : tap.fromServer()) {
            if (s.type() == PacketType.INITIAL) {
                Packet p = openInitial(s, QuicVersion.V1, initialDcid, false);
                assertNotNull(p);
                withCrypto += hasCrypto(p) ? 1 : 0;
            }
        }
        assertTrue(withCrypto >= 2, "a HelloRetryRequest and a ServerHello: " + withCrypto);
        assertEquals(QuicVersion.V1, server.version());
        assertEquals(QuicVersion.V1, client.version());
        assertEquals(QuicVersion.V1, client.authenticatedVersion());
        assertTrue(client.isHandshakeConfirmed());
        assertEquals(List.of(QuicVersion.V1), versions(tap.fromServer(), null));
    }

    @Test
    void alpnMismatchStillFailsWithNoApplicationProtocol() {
        Pair pair = negotiating(QuicVersion.V2, QuicVersion.V1);
        Connection client = pair.connect(ClientConfig.builder(TlsConfig.builder()
                .serverName("localhost")
                .trustManager(TestCerts.CA.trustManager())
                .alpnProtocols("not-offered")
                .build()).compatibleVersions(QuicVersion.V2).build());
        Connection server = pair.serverConnection();

        assertEquals(NO_APPLICATION_PROTOCOL, server.closeReason().code(), server.closeReason().toString());
        assertEquals(QuicVersion.V1, server.version(), "no switch for a handshake that failed");
        ConnectionError seen = client.closeReason();
        assertNotNull(seen);
        assertEquals(ConnectionError.Kind.CONNECTION_CLOSED, seen.kind(), seen.toString());
        assertEquals(NO_APPLICATION_PROTOCOL, seen.code(), seen.toString());
    }

    // ---------------------------------------------------------------------------------------
    // Tickets and 0-RTT across a switch

    @Test
    void zeroRttInTheOriginalVersionIsAcceptedAcrossTheSwitch() throws Exception {
        SessionCache cache = newCache();
        Pair pair = ticketing();
        Connection first = connectAndClose(pair, caching(cache, QuicVersion.V1));
        assertEquals(QuicVersion.V1, first.version(), "the ticket is version 1's");

        Wiretap tap = Wiretap.on(pair);
        Connection client = pair.beginConnect(caching(cache, QuicVersion.V1, QuicVersion.V2));
        assertTrue(client.isZeroRtt(), "0-RTT keys from the version 1 ticket");
        StreamId s = request(client);
        pair.driveClient();
        assertTrue(count(tap.fromClient(), PacketType.ZERO_RTT) > 0);
        pair.driveServer();
        Connection server = pair.server.connections.get(1);
        assertEquals(QuicVersion.V2, server.version(), "switched");
        assertTrue(server.earlyDataAccepted());
        assertEquals(s, server.acceptStream(Dir.BI));
        assertArrayEquals(REQUEST, readAvailable(server, s), "the 0-RTT request, opened with version 1's 0-RTT keys");
        assertTrue(server.receivedEarlyData(s));

        pair.drive();
        assertTrue(client.isResumed());
        assertTrue(client.earlyDataAccepted());
        assertFalse(server.zeroRttRejected());
        assertEquals(QuicVersion.V2, client.version());
        assertEquals(List.of(QuicVersion.V1), versions(tap.fromClient(), PacketType.ZERO_RTT),
                "0-RTT stays in the original version");
        assertEquals(List.of(QuicVersion.V2), versions(tap.fromServer(), PacketType.HANDSHAKE));
    }

    @Test
    void ticketOfAnotherVersionIsRefusedWithItsZeroRtt() throws Exception {
        // RFC 9369 section 5: the first connection switched, so its tickets are version 2's. A
        // client that offers one in version 1 anyway gets a full handshake, without 0-RTT.
        SessionCache cache = newCache();
        Pair pair = ticketing();
        Connection first = connectAndClose(pair, caching(cache, QuicVersion.V1, QuicVersion.V2));
        assertEquals(QuicVersion.V2, first.version());
        ClientSessionMemoryCache tickets = (ClientSessionMemoryCache) cache.tickets();
        assertEquals(0, tickets.size("localhost"));
        SessionTicket v2Ticket = tickets.take(Connection.cacheKey("localhost", QuicVersion.V2));
        assertNotNull(v2Ticket, "the switched connection's ticket, kept as version 2's");
        tickets.put("localhost", v2Ticket); // as if the client ignored the ticket's version

        Connection client = pair.beginConnect(caching(cache, QuicVersion.V1, QuicVersion.V2));
        assertTrue(client.isZeroRtt(), "the client tries 0-RTT with it");
        StreamId s = request(client);
        pair.drive();
        Connection server = pair.server.connections.get(1);

        assertFalse(server.isResumed(), "the version 2 ticket was not resumed in version 1");
        assertFalse(server.earlyDataAccepted());
        assertFalse(client.isResumed());
        assertFalse(client.earlyDataAccepted());
        assertTrue(client.zeroRttRejected());
        assertTrue(client.isHandshakeConfirmed());
        assertEquals(QuicVersion.V2, client.version());
        // The request went again in 1-RTT packets
        assertEquals(s, server.acceptStream(Dir.BI));
        assertArrayEquals(REQUEST, readAvailable(server, s));
        assertFalse(server.receivedEarlyData(s));
    }

    @Test
    void ticketWithoutVersionInformationCountsAsVersion1s() throws Exception {
        // A ticket issued with negotiation off (so without version_information) still records the
        // version it was issued in: it resumes in version 1 only
        SessionCache cache = newCache();
        TlsConfig tls = ticketingTls(); // one ticket key for both configurations
        Pair pair = ticketing(ServerConfig.builder(tls));
        connectAndClose(pair, caching(cache, QuicVersion.V1));
        ClientSessionMemoryCache tickets = (ClientSessionMemoryCache) cache.tickets();
        assertEquals(2, tickets.size("localhost"));
        SessionTicket ticket = tickets.take("localhost");
        tickets.put(Connection.cacheKey("localhost", QuicVersion.V2), ticket); // as if issued in version 2

        pair.server.endpoint = new Endpoint(EndpointConfig.builder().supportedVersions(QuicVersion.V2, QuicVersion.V1)
                .build(), compatible(ServerConfig.builder(tls)), true);
        pair.server.connections.clear();
        Connection v1 = pair.connect(caching(cache, QuicVersion.V1));
        assertTrue(v1.isResumed(), "a version 1 connection resumes it");

        pair.server.connections.clear();
        Connection v2 = pair.connect(caching(cache, QuicVersion.V2));
        assertEquals(QuicVersion.V2, v2.originalVersion());
        assertTrue(v2.isHandshakeConfirmed());
        assertFalse(v2.isResumed(), "a version 2 connection does not");
    }

    @Test
    void serverWithNegotiationOffRefusesATicketOfAnotherVersion() throws Exception {
        // RFC 9369 section 5 binds every server that supports both versions, not only one that negotiates
        SessionCache cache = newCache();
        Pair pair = ticketing(ServerConfig.builder(ticketingTls()));
        Connection first = connectAndClose(pair, caching(cache, QuicVersion.V2));
        assertEquals(QuicVersion.V2, first.version());
        ClientSessionMemoryCache tickets = (ClientSessionMemoryCache) cache.tickets();
        SessionTicket v2Ticket = tickets.take(Connection.cacheKey("localhost", QuicVersion.V2));
        assertNotNull(v2Ticket);
        tickets.put("localhost", v2Ticket); // as if the client ignored the ticket's version

        pair.server.connections.clear();
        Connection v1 = pair.beginConnect(caching(cache, QuicVersion.V1));
        assertTrue(v1.isZeroRtt(), "the client tries 0-RTT with it");
        StreamId s = request(v1);
        pair.drive();
        Connection server = pair.serverConnection();
        assertEquals(QuicVersion.V1, server.version());
        assertTrue(v1.isHandshakeConfirmed());
        assertFalse(server.isResumed(), "the version 2 ticket was not resumed in version 1");
        assertFalse(server.earlyDataAccepted());
        assertTrue(v1.zeroRttRejected());
        assertEquals(s, server.acceptStream(Dir.BI));
        assertArrayEquals(REQUEST, readAvailable(server, s), "sent again in 1-RTT packets");
        assertFalse(server.receivedEarlyData(s));

        // Its own version still resumes it
        tickets.put(Connection.cacheKey("localhost", QuicVersion.V2), v2Ticket);
        pair.server.connections.clear();
        Connection v2 = pair.connect(caching(cache, QuicVersion.V2));
        assertTrue(v2.isResumed(), "a version 2 connection resumes the version 2 ticket");
    }

    @Test
    void newTokenOfAnotherVersionDoesNotValidateTheAddress() {
        // RFC 9369 section 5: the first connection switched, so its NEW_TOKEN tokens are version 2's
        // and the server must not accept one in a version 1 Initial: a Retry follows, as for no token
        SessionCache cache = newCache();
        Pair pair = negotiating(compatible(ServerConfig.builder(ticketingTls()).retry(true)), QuicVersion.V2,
                QuicVersion.V1);
        Connection first = connectAndClose(pair, caching(cache, QuicVersion.V1, QuicVersion.V2));
        assertEquals(QuicVersion.V2, first.version());
        assertEquals(1, pair.server.endpoint.retriesSent(), "the first connection had no token");
        byte[] v2Token = cache.tokens().take(Connection.cacheKey("localhost", QuicVersion.V2));
        assertNotNull(v2Token, "the switched connection's token, kept as version 2's");
        assertNull(cache.tokens().take("localhost"));
        cache.tokens().put("localhost", v2Token); // as if the client ignored the token's version

        pair.server.connections.clear();
        Wiretap tap = Wiretap.on(pair);
        Connection v1 = connectAndClose(pair, caching(cache, QuicVersion.V1));
        assertEquals(QuicVersion.V1, v1.version());
        assertArrayEquals(v2Token, tap.fromClient().get(0).token(), "the client presented the version 2 token");
        assertEquals(2, pair.server.endpoint.retriesSent(), "the version 2 token did not validate a version 1 Initial");

        // Unused, it still validates a version 2 Initial
        while (cache.tokens().take(Connection.cacheKey("localhost", QuicVersion.V2)) != null) {
            // drop the first connection's other token, so this one is presented
        }
        cache.tokens().put(Connection.cacheKey("localhost", QuicVersion.V2), v2Token);
        pair.server.connections.clear();
        Connection v2 = connectAndClose(pair, caching(cache, QuicVersion.V2));
        assertEquals(QuicVersion.V2, v2.version());
        assertEquals(2, pair.server.endpoint.retriesSent(), "no Retry for a version 2 Initial with it");
    }

    @Test
    void retryTokenOfAnotherVersionClosesWithInvalidToken() {
        // The client's Initial after a version 1 Retry arrives as version 2 with the Retry's token:
        // the token is authentic but not this version's (RFC 9369 section 5), and the client takes
        // no second Retry, so the server refuses it with INVALID_TOKEN (RFC 9000 section 8.1.2)
        Pair pair = new Pair(EndpointConfig.builder().supportedVersions(QuicVersion.V2, QuicVersion.V1).build(),
                ServerConfig.builder(Pair.serverTls()).retry(true).build(), EndpointConfig.defaults());
        ConnectionId[] rewrittenDcid = new ConnectionId[1];
        pair.dropFromClient = d -> {
            List<Seen> seen = Seen.parse(d);
            if (seen.isEmpty() || seen.get(0).type() != PacketType.INITIAL || seen.get(0).token().length == 0) {
                return false;
            }
            ByteBuffer v2 = asVersion2(d);
            assertNotNull(v2);
            rewrittenDcid[0] = seen.get(0).destinationId();
            pair.server.inbound.add(new Pair.Inbound(pair.time, pair.server.sequence++, pair.client.address, v2));
            return true;
        };
        pair.beginConnect(offering());
        pair.drive();

        assertEquals(1, pair.server.endpoint.retriesSent());
        assertNotNull(rewrittenDcid[0], "the Initial with the Retry token went as version 2");
        assertTrue(pair.server.connections.isEmpty(), "no connection from another version's Retry token");
        assertTrue(pair.server.endpoint.connectionsRefused() >= 1, "refused, again for each retransmission");
        List<Seen> responses = new ArrayList<>();
        for (ByteBuffer r : pair.server.responses) {
            responses.addAll(Seen.parse(r));
        }
        assertSame(PacketType.RETRY, responses.get(0).type());
        Seen close = responses.get(1);
        assertSame(PacketType.INITIAL, close.type());
        assertEquals(QuicVersion.V2, close.version(), "the close is in the version of the Initial it answers");
        Packet packet = openInitial(close, QuicVersion.V2, rewrittenDcid[0], false);
        assertNotNull(packet);
        Frame.ConnectionClose frame = null;
        try {
            for (Frame f : FrameDecoder.decodeAll(packet.payload().duplicate(), PacketType.INITIAL, false)) {
                if (f instanceof Frame.ConnectionClose c) {
                    frame = c;
                }
            }
        } catch (QuicException e) {
            throw new AssertionError(e);
        }
        assertNotNull(frame);
        assertEquals(QuicException.INVALID_TOKEN, frame.errorCode());
    }

    // ---------------------------------------------------------------------------------------
    // Configuration

    @Test
    void configurationDefaultsAndChecks() {
        ServerConfig plain = ServerConfig.builder(Pair.serverTls()).build();
        assertFalse(plain.compatibleVersionNegotiation());
        assertNull(plain.fullyDeployedVersions());
        ServerConfig set = ServerConfig.builder(Pair.serverTls()).compatibleVersionNegotiation(true)
                .fullyDeployedVersions(QuicVersion.V2).build();
        ServerConfig copy = set.toBuilder().build();
        assertTrue(copy.compatibleVersionNegotiation());
        assertEquals(List.of(QuicVersion.V2), copy.fullyDeployedVersions());
        assertEquals(List.of(), ServerConfig.builder(Pair.serverTls()).fullyDeployedVersions().build()
                .fullyDeployedVersions());
        assertThrows(IllegalArgumentException.class,
                () -> ServerConfig.builder(Pair.serverTls()).fullyDeployedVersions(QuicVersion.V1, QuicVersion.V1));
        assertThrows(NullPointerException.class,
                () -> ServerConfig.builder(Pair.serverTls()).fullyDeployedVersions(QuicVersion.V1, null));
    }

    @Test
    void fullyDeployedVersionTheEndpointDoesNotSupportIsLeftOut() {
        Pair pair = negotiating(ServerConfig.builder(Pair.serverTls()).compatibleVersionNegotiation(true)
                .fullyDeployedVersions(QuicVersion.V2, QuicVersion.V1), QuicVersion.V1);
        Connection client = pair.connect(offering(QuicVersion.V2));
        assertEquals(new VersionInformation(QuicVersion.V1.wireValue(), List.of(QuicVersion.V1.wireValue())),
                client.peerParams().versionInformation());
        assertEquals(QuicVersion.V1, client.version());
    }

    // ---------------------------------------------------------------------------------------
    // Helpers

    /** A packet seen on the wire: its type, version, connection IDs and token, and a copy of its bytes. */
    record Seen(PacketType type, QuicVersion version, ConnectionId destinationId, byte[] token, byte[] bytes) {

        static List<Seen> parse(ByteBuffer datagram) {
            List<Seen> out = new ArrayList<>();
            ByteBuffer in = datagram.duplicate();
            while (in.hasRemaining()) {
                int start = in.position();
                ProtectedPacket p;
                try {
                    p = ProtectedPacket.parse(in, EndpointConfig.defaults().cidLength());
                } catch (PacketDecodeException e) {
                    break;
                }
                byte[] bytes = new byte[in.position() - start];
                datagram.duplicate().position(start).get(bytes);
                boolean initial = p.type() == PacketType.INITIAL;
                out.add(new Seen(p.type(), p.type().isLongHeader() ? p.version() : null, p.destinationId(),
                        initial ? p.token() : new byte[0], bytes));
            }
            return out;
        }
    }

    /** Records every packet each side sends, passing it on (it wraps the pair's drop predicates). */
    static final class Wiretap {
        private final List<Seen> client = new ArrayList<>();
        private final List<Seen> server = new ArrayList<>();

        static Wiretap on(Pair pair) {
            Wiretap tap = new Wiretap();
            java.util.function.Predicate<ByteBuffer> fromClient = pair.dropFromClient;
            java.util.function.Predicate<ByteBuffer> fromServer = pair.dropFromServer;
            pair.dropFromClient = d -> {
                tap.client.addAll(Seen.parse(d));
                return fromClient.test(d);
            };
            pair.dropFromServer = d -> {
                tap.server.addAll(Seen.parse(d));
                return fromServer.test(d);
            };
            return tap;
        }

        List<Seen> fromClient() {
            return client;
        }

        List<Seen> fromServer() {
            return server;
        }
    }

    /** The distinct versions of the long header packets of {@code type} (any, for null), in order. */
    private static List<QuicVersion> versions(List<Seen> seen, PacketType type) {
        List<QuicVersion> out = new ArrayList<>();
        for (Seen s : seen) {
            if (s.version() != null && (type == null || s.type() == type) && s.type() != PacketType.RETRY
                    && !out.contains(s.version())) {
                out.add(s.version());
            }
        }
        return out;
    }

    private static int count(List<Seen> seen, PacketType type) {
        return (int) seen.stream().filter(s -> s.type() == type).count();
    }

    /**
     * Opens an Initial with {@code version}'s Initial keys for {@code dcid}: one the server sent
     * ({@code fromClient} false) or the client did; null if it does not authenticate.
     */
    private static Packet openInitial(Seen s, QuicVersion version, ConnectionId dcid, boolean fromClient) {
        ByteBuffer copy = ByteBuffer.wrap(s.bytes().clone());
        try {
            ProtectedPacket p = ProtectedPacket.parse(copy, EndpointConfig.defaults().cidLength());
            return p.unprotect(Keys.initial(version, dcid, fromClient).remote(), -1);
        } catch (PacketDecodeException | QuicException | RuntimeException e) {
            return null;
        }
    }

    private static boolean hasCrypto(Packet p) {
        try {
            for (Frame f : FrameDecoder.decodeAll(p.payload().duplicate(), PacketType.INITIAL, false)) {
                if (f instanceof Frame.Crypto) {
                    return true;
                }
            }
            return false;
        } catch (QuicException e) {
            throw new AssertionError(e);
        }
    }

    /** A long header packet with {@code firstByte}, whose payload never authenticates. */
    private static ByteBuffer longHeader(int firstByte, QuicVersion version, ConnectionId dcid) {
        ByteBuffer b = ByteBuffer.allocate(128);
        b.put((byte) firstByte).putInt(version.wireValue());
        b.put((byte) dcid.length()).put(dcid.toByteArray());
        b.put((byte) 8).put(new byte[8]);
        b.put((byte) 0x40).put((byte) 40); // the length, then 40 bytes: a packet number and no valid tag
        b.position(b.position() + 40);
        return b.flip();
    }

    private static boolean isGrease(int version) {
        return (version & 0x0f0f0f0f) == 0x0a0a0a0a;
    }

    /** A datagram of one version 1 Initial, re-encrypted as version 2; null for anything else. */
    private static ByteBuffer asVersion2(ByteBuffer d) {
        ByteBuffer copy = ByteBuffer.allocate(d.remaining()).put(d.duplicate()).flip();
        ProtectedPacket p;
        try {
            p = ProtectedPacket.parse(copy.duplicate(), EndpointConfig.defaults().cidLength());
        } catch (PacketDecodeException e) {
            return null;
        }
        if (p.type() != PacketType.INITIAL || p.version() != QuicVersion.V1 || p.end() != copy.limit()) {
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

    private static ServerConfig compatible(ServerConfig.Builder b) {
        return b.compatibleVersionNegotiation(true).build();
    }

    /** A pair whose server negotiates, preferring {@code preference} in order. */
    private static Pair negotiating(QuicVersion... preference) {
        return negotiating(ServerConfig.builder(Pair.serverTls()).compatibleVersionNegotiation(true), preference);
    }

    private static Pair negotiating(ServerConfig.Builder server, QuicVersion... preference) {
        return negotiating(server.build(), preference);
    }

    private static Pair negotiating(ServerConfig server, QuicVersion... preference) {
        return new Pair(EndpointConfig.builder().supportedVersions(preference).build(), server,
                EndpointConfig.defaults());
    }

    private static ClientConfig offering(QuicVersion... versions) {
        return ClientConfig.builder(Pair.clientTls()).compatibleVersions(versions).build();
    }

    private static TlsConfig ticketingTls() {
        return TlsConfig.builder()
                .certificate(TestCerts.CA.issue(TestCerts.KeyType.P256, "localhost"))
                .alpnProtocols(Pair.ALPN)
                .clock(CLOCK)
                .sessionTickets(Ticketer.create(Duration.ofHours(1), CLOCK))
                .earlyData(true)
                .build();
    }

    /** A negotiating pair, preferring version 2, whose server issues tickets that allow 0-RTT. */
    private static Pair ticketing() {
        return ticketing(ServerConfig.builder(ticketingTls()).compatibleVersionNegotiation(true));
    }

    private static Pair ticketing(ServerConfig.Builder server) {
        return negotiating(server, QuicVersion.V2, QuicVersion.V1);
    }

    private static SessionCache newCache() {
        return new SessionCache(new ClientSessionMemoryCache(), new TokenMemoryCache());
    }

    /** A client in {@code version} offering {@code offered}, with a ticket cache, that may send 0-RTT data. */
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

    /** A full connection that leaves the server's tickets in the client's cache. */
    private static Connection connectAndClose(Pair pair, ClientConfig config) {
        Connection c = pair.connect(config);
        assertTrue(c.isHandshakeConfirmed());
        pair.drive(); // the tickets arrive after the handshake
        c.close(pair.time, 0, "");
        pair.drive();
        return c;
    }

    private static StreamId request(Connection client) throws StreamException {
        StreamId s = client.openStream(Dir.BI);
        assertNotNull(s);
        assertEquals(REQUEST.length, client.write(s, ByteBuffer.wrap(REQUEST)));
        client.finish(s);
        return s;
    }

    private static byte[] readAvailable(Connection c, StreamId id) throws StreamException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        ByteBuffer buf = ByteBuffer.allocate(64 * 1024);
        while (true) {
            buf.clear();
            int n;
            try {
                n = c.read(id, buf);
            } catch (StreamException e) {
                if (e.kind() == StreamException.Kind.BLOCKED) {
                    break;
                }
                throw e;
            }
            if (n < 0) {
                break;
            }
            out.write(buf.array(), 0, n);
        }
        return out.toByteArray();
    }
}

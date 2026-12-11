package io.github.mahmoudimus.quic.connection;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.mahmoudimus.quic.QuicException;
import io.github.mahmoudimus.quic.crypto.Keys;
import io.github.mahmoudimus.quic.frame.Frame;
import io.github.mahmoudimus.quic.packet.PacketBuilder;
import io.github.mahmoudimus.quic.packet.PacketHeader;
import io.github.mahmoudimus.quic.packet.PacketNumber;
import io.github.mahmoudimus.quic.params.TransportParameterProfile;
import io.github.mahmoudimus.quic.params.TransportParameters;
import io.github.mahmoudimus.quic.tls.ClientSessionMemoryCache;
import io.github.mahmoudimus.quic.tls.ClientSessionStore;
import io.github.mahmoudimus.quic.tls.SessionTicket;
import io.github.mahmoudimus.quic.tls.TestCerts;
import io.github.mahmoudimus.quic.tls.TestTickets;
import io.github.mahmoudimus.quic.tls.Ticketer;
import io.github.mahmoudimus.quic.tls.TlsConfig;
import io.github.mahmoudimus.quic.token.TokenMemoryCache;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.time.InstantSource;
import org.junit.jupiter.api.Test;

/**
 * Negotiation of RESET_STREAM_AT (draft-ietf-quic-reliable-stream-reset-11 section 3) between
 * in-memory endpoints: the default configuration never advertises {@code reset_stream_at}; an
 * endpoint that did not advertise it closes on the frame with {@code FRAME_ENCODING_ERROR}; and the
 * parameter is remembered for 0-RTT on both sides.
 */
class ResetStreamAtNegotiationTest {

    private static final byte[] DATA = "0123456789".getBytes(StandardCharsets.US_ASCII);

    private static TransportConfig advertising() {
        return TransportConfig.builder().resetStreamAt(true).build();
    }

    private static Pair pair(TransportConfig server) {
        return new Pair(EndpointConfig.defaults(), Pair.serverConfig(server), EndpointConfig.defaults());
    }

    /** Sends frames from the client to the server in a 1-RTT packet, outside the client's own state machine. */
    private static void inject(Pair pair, Connection client, Connection server, Frame... frames) {
        inject(pair, client, server, pair.client.address, frames);
    }

    /** Sends frames in a 1-RTT packet protected with the sender's keys, bypassing its state machine. */
    private static void inject(Pair pair, Connection from, Connection to, InetSocketAddress fromAddress,
            Frame... frames) {
        Keys keys = from.recovery().space(SpaceId.DATA).keys();
        long pn = from.recovery().nextPacketNumber(SpaceId.DATA);
        ByteBuffer buf = ByteBuffer.allocate(Pair.DEFAULT_MTU);
        PacketBuilder builder = new PacketBuilder(buf, Pair.DEFAULT_MTU);
        ByteBuffer out = builder.begin(new PacketHeader.Short(false, from.keyPhase(), from.remoteCid(), pn,
                PacketNumber.encodedLength(pn, from.recovery().space(SpaceId.DATA).largestAckedPacket())),
                keys.local());
        for (Frame f : frames) {
            f.encode(out);
        }
        builder.finish();
        to.handleDatagram(pair.time, fromAddress, 0, builder.datagram());
    }

    /** Opens a bidirectional stream from the client and delivers its data to the server. */
    private static StreamId streamWithData(Pair pair, Connection client) throws StreamException {
        StreamId s = client.openStream(Dir.BI);
        assertEquals(DATA.length, client.write(s, ByteBuffer.wrap(DATA)));
        pair.drive();
        return s;
    }

    /** Asserts the receiver closed with a transport error and the sender got its CONNECTION_CLOSE. */
    private static void assertClosedBy(Connection receiver, Connection sender, Pair pair, long code, long frameType) {
        ConnectionError reason = receiver.closeReason();
        assertNotNull(reason, "the receiver closed");
        assertEquals(ConnectionError.Kind.TRANSPORT_ERROR, reason.kind(), reason.toString());
        assertEquals(code, reason.code(), reason.toString());
        assertEquals(frameType, reason.frameType(), reason.toString());
        pair.drive();
        ConnectionError seen = sender.closeReason();
        assertNotNull(seen, "the sender got the CONNECTION_CLOSE");
        assertEquals(ConnectionError.Kind.CONNECTION_CLOSED, seen.kind(), seen.toString());
        assertEquals(code, seen.code(), seen.toString());
        assertEquals(frameType, seen.frameType(), seen.toString());
    }

    @Test
    void defaultConfigurationNeverAdvertisesIt() {
        assertFalse(TransportConfig.defaults().resetStreamAt);
        assertFalse(TransportConfig.builder().build().resetStreamAt);
        assertTrue(advertising().toBuilder().build().resetStreamAt, "toBuilder keeps the switch");
        Pair pair = new Pair();
        Connection client = pair.connect();
        Connection server = pair.serverConnection();
        assertTrue(client.isEstablished());
        // Each side's parameters as decoded from the other's encoded quic_transport_parameters:
        // 0x1d is neither interpreted nor kept as an unknown parameter, so it was not on the wire
        for (TransportParameters peer : new TransportParameters[] {client.peerParams(), server.peerParams()}) {
            assertFalse(peer.resetStreamAt());
            assertTrue(peer.unknownParameters().stream().noneMatch(u -> u.id() == 0x1d), peer.toString());
        }
    }

    @Test
    void theSwitchAdvertisesOnlyItsOwnSide() {
        Pair pair = pair(advertising());
        Connection client = pair.connect();
        Connection server = pair.serverConnection();
        assertTrue(client.isEstablished());
        assertTrue(client.peerParams().resetStreamAt(), "the server advertised reset_stream_at");
        assertFalse(server.peerParams().resetStreamAt(), "the default client did not");
    }

    @Test
    void unnegotiatedReceiptClosesWithFrameEncodingError() throws Exception {
        Pair pair = new Pair();
        Connection client = pair.connect();
        Connection server = pair.serverConnection();
        StreamId s = streamWithData(pair, client);
        inject(pair, client, server, new Frame.ResetStreamAt(s.value(), 7, DATA.length, 0));
        assertClosedBy(server, client, pair, QuicException.FRAME_ENCODING_ERROR, 0x24);
    }

    @Test
    void receiptDependsOnTheReceiversAdvertisementNotTheSenders() throws Exception {
        // The client advertises it, so the server could send it; the server did not, so the client may not
        Pair pair = new Pair();
        Connection client = pair.connect(Pair.clientConfig(advertising()));
        Connection server = pair.serverConnection();
        assertTrue(server.peerParams().resetStreamAt());
        assertFalse(client.peerParams().resetStreamAt());
        StreamId s = streamWithData(pair, client);
        inject(pair, client, server, new Frame.ResetStreamAt(s.value(), 7, DATA.length, 0));
        assertClosedBy(server, client, pair, QuicException.FRAME_ENCODING_ERROR, 0x24);
    }

    @Test
    void firefoxProfileClientAdvertisesItButStillRejectsTheFrame() throws Exception {
        // The captured profile sends an empty reset_stream_at whatever the configuration says; the
        // receive gate is the configuration, so the client closes as one that never advertised it
        Pair pair = new Pair();
        Connection client = pair.connect(ClientConfig.builder(Pair.clientTls())
                .transportParameterProfile(TransportParameterProfile.firefox159()).build());
        Connection server = pair.serverConnection();
        assertTrue(client.isEstablished(), String.valueOf(client.closeReason()));
        assertTrue(server.peerParams().resetStreamAt(), "the profile put 0x1d on the wire");
        StreamId s = streamWithData(pair, client);
        inject(pair, server, client, pair.server.address, new Frame.ResetStreamAt(s.value(), 7, 0, 0));
        assertClosedBy(client, server, pair, QuicException.FRAME_ENCODING_ERROR, 0x24);
    }

    @Test
    void negotiatedZeroReliableSizeResetsLikeResetStream() throws Exception {
        Pair pair = pair(advertising());
        Connection client = pair.connect();
        Connection server = pair.serverConnection();
        StreamId s = streamWithData(pair, client);
        assertEquals(s, server.acceptStream(Dir.BI));
        inject(pair, client, server, new Frame.ResetStreamAt(s.value(), 7, DATA.length, 0));
        assertFalse(server.isClosed(), String.valueOf(server.closeReason()));
        StreamException e = assertThrows(StreamException.class, () -> server.read(s, ByteBuffer.allocate(64)));
        assertEquals(StreamException.Kind.RESET, e.kind());
        assertEquals(7, e.errorCode());
    }

    @Test
    void negotiatedFinalSizeCannotChange() throws Exception {
        Pair pair = pair(advertising());
        Connection client = pair.connect();
        Connection server = pair.serverConnection();
        StreamId s = streamWithData(pair, client);
        client.finish(s);
        pair.drive(); // the FIN fixes the final size at DATA.length
        inject(pair, client, server, new Frame.ResetStreamAt(s.value(), 7, DATA.length + 1, 0));
        ConnectionError reason = server.closeReason();
        assertNotNull(reason);
        assertEquals(QuicException.FINAL_SIZE_ERROR, reason.code(), reason.toString());
    }

    @Test
    void negotiatedNonzeroReliableSizeFailsClosedUntilDeliveryExists() throws Exception {
        Pair pair = pair(advertising());
        Connection client = pair.connect();
        Connection server = pair.serverConnection();
        StreamId s = streamWithData(pair, client);
        inject(pair, client, server, new Frame.ResetStreamAt(s.value(), 7, DATA.length, 4));
        ConnectionError reason = server.closeReason();
        assertNotNull(reason);
        assertEquals(QuicException.INTERNAL_ERROR, reason.code(), reason.toString());
    }

    // 0-RTT: both endpoints remember reset_stream_at (section 3)

    /** A wall clock for ticket ages. */
    private static final class Clock implements InstantSource {
        final Instant now = Instant.parse("2026-01-01T00:00:00Z");

        @Override
        public Instant instant() {
            return now;
        }
    }

    private final Clock clock = new Clock();
    private final Ticketer ticketer = Ticketer.create(Duration.ofHours(1), clock);

    private Pair resumingPair(TransportConfig server) {
        TlsConfig tls = TlsConfig.builder()
                .certificate(TestCerts.CA.issue(TestCerts.KeyType.P256, "localhost"))
                .alpnProtocols(Pair.ALPN)
                .clock(clock)
                .sessionTickets(ticketer)
                .earlyData(true)
                .build();
        return new Pair(EndpointConfig.defaults(), ServerConfig.builder(tls).transport(server).build(),
                EndpointConfig.defaults());
    }

    private ClientConfig resumingClient(SessionCache cache) {
        return ClientConfig.builder(TlsConfig.builder()
                .serverName("localhost")
                .trustManager(TestCerts.CA.trustManager())
                .alpnProtocols(Pair.ALPN)
                .clock(clock)
                .earlyData(true)
                .build()).sessionCache(cache).build();
    }

    private void firstConnection(TransportConfig server, SessionCache cache) {
        Pair pair = resumingPair(server);
        Connection client = pair.connect(resumingClient(cache));
        assertTrue(client.isEstablished());
        pair.drive(); // the tickets arrive after the handshake
        client.close(pair.time, 0, "");
        pair.drive();
    }

    /** Opens a stream and writes to it at once, as 0-RTT data when the client has 0-RTT keys. */
    private static void earlyRequest(Connection client) throws StreamException {
        assertTrue(client.isZeroRtt());
        StreamId s = client.openStream(Dir.BI);
        assertNotNull(s);
        client.write(s, ByteBuffer.wrap(DATA));
    }

    @Test
    void serverThatWithdrawsItRejectsZeroRtt() throws Exception {
        SessionCache cache = new SessionCache(new ClientSessionMemoryCache(), new TokenMemoryCache());
        firstConnection(advertising(), cache);
        // The same ticketer, now without reset_stream_at
        Pair pair = resumingPair(TransportConfig.defaults());
        Connection client = pair.beginConnect(resumingClient(cache));
        earlyRequest(client);
        pair.drive();
        Connection server = pair.serverConnection();
        assertTrue(client.isEstablished(), String.valueOf(client.closeReason()));
        assertTrue(client.isResumed());
        assertTrue(client.zeroRttAttempted());
        assertFalse(server.earlyDataAccepted(), "section 3: accepting 0-RTT would disable the extension");
        assertFalse(client.earlyDataAccepted());
        assertFalse(client.peerParams().resetStreamAt());
    }

    @Test
    void serverThatKeepsItAcceptsZeroRtt() throws Exception {
        SessionCache cache = new SessionCache(new ClientSessionMemoryCache(), new TokenMemoryCache());
        firstConnection(advertising(), cache);
        Pair pair = resumingPair(advertising());
        Connection client = pair.beginConnect(resumingClient(cache));
        earlyRequest(client);
        pair.drive();
        assertTrue(client.isEstablished(), String.valueOf(client.closeReason()));
        assertTrue(pair.serverConnection().earlyDataAccepted());
        assertTrue(client.earlyDataAccepted());
        assertTrue(client.peerParams().resetStreamAt());
    }

    /** Hands out tickets that remember reset_stream_at whatever the server sent. */
    private static final class RememberResetStreamAt implements ClientSessionStore {
        final ClientSessionMemoryCache tickets = new ClientSessionMemoryCache();

        @Override
        public void put(String key, SessionTicket ticket) {
            tickets.put(key, ticket);
        }

        @Override
        public SessionTicket take(String key) {
            SessionTicket t = tickets.take(key);
            if (t == null) {
                return null;
            }
            try {
                TransportParameters p = TransportParameters.decode(t.transportParameters(), true);
                return TestTickets.withTransportParameters(t, p.toBuilder().resetStreamAt(true).build().encode());
            } catch (QuicException e) {
                throw new AssertionError(e);
            }
        }
    }

    @Test
    void clientClosesWhenAcceptedZeroRttDropsIt() throws Exception {
        // The server never advertised it, so its own ticket lets it accept 0-RTT; the client
        // remembers reset_stream_at and must refuse the server's parameters without it
        SessionCache cache = new SessionCache(new RememberResetStreamAt(), new TokenMemoryCache());
        firstConnection(TransportConfig.defaults(), cache);
        Pair pair = resumingPair(TransportConfig.defaults());
        Connection client = pair.beginConnect(resumingClient(cache));
        earlyRequest(client);
        assertTrue(client.peerParams().resetStreamAt(), "the remembered parameters apply to 0-RTT");
        pair.drive();
        assertTrue(pair.serverConnection().earlyDataAccepted());
        ConnectionError reason = client.closeReason();
        assertNotNull(reason, "the client refused the server's parameters");
        assertEquals(ConnectionError.Kind.TRANSPORT_ERROR, reason.kind(), reason.toString());
        assertEquals(QuicException.PROTOCOL_VIOLATION, reason.code(), reason.toString());
        assertTrue(reason.reason().contains("reset_stream_at"), reason.reason());
        assertFalse(client.isEstablished());
        // No partial state: the server's new parameters were never applied
        assertTrue(client.peerParams().resetStreamAt(), "still the remembered parameters");
    }
}

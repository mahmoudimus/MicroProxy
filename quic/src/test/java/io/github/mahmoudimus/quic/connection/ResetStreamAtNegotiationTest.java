package io.github.mahmoudimus.quic.connection;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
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
 * endpoint whose encoded transport parameters did not carry it rejects the frame's packet as one of
 * an unknown frame type, {@code FRAME_ENCODING_ERROR}, in any packet type and before any of the
 * packet's frames apply; one whose parameters carried it, including through a browser profile,
 * takes it; the draft's error rules for repeated resets (section 5.2) and flow control (section 4)
 * hold; and the parameter is remembered for 0-RTT on both sides.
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
    void unadvertisedReceiptInAHandshakePacketIsFrameEncodingError() throws Exception {
        // As before the frame type existed: 0x24 is unknown, so the decoder rejects it before the
        // packet type check that would make it a PROTOCOL_VIOLATION
        Pair pair = new Pair();
        Connection client = pair.beginConnect(Pair.clientConfig());
        pair.driveClient(); // the client's Initial
        pair.driveServer(); // the server's Initial and Handshake flight
        pair.client.drive(pair.time); // the client takes it; its Finished is not delivered yet
        Connection server = pair.serverConnection();
        Keys keys = client.recovery().space(SpaceId.HANDSHAKE).keys();
        assertNotNull(keys, "the client has Handshake keys");
        assertNotNull(server.recovery().space(SpaceId.HANDSHAKE).keys(), "the server still has Handshake keys");
        long pn = client.recovery().nextPacketNumber(SpaceId.HANDSHAKE);
        ByteBuffer buf = ByteBuffer.allocate(Pair.DEFAULT_MTU);
        PacketBuilder builder = new PacketBuilder(buf, Pair.DEFAULT_MTU);
        ByteBuffer out = builder.begin(new PacketHeader.Handshake(client.version(), client.remoteCid(),
                client.handshakeCid(), pn, 4), keys.local());
        new Frame.ResetStreamAt(0, 7, 0, 0).encode(out);
        builder.finish();
        server.handleDatagram(pair.time, pair.client.address, 0, builder.datagram());
        ConnectionError reason = server.closeReason();
        assertNotNull(reason, "the server closed");
        assertEquals(ConnectionError.Kind.TRANSPORT_ERROR, reason.kind(), reason.toString());
        assertEquals(QuicException.FRAME_ENCODING_ERROR, reason.code(), reason.toString());
        assertEquals(0x24, reason.frameType(), reason.toString());
    }

    @Test
    void unadvertisedReceiptRejectsTheWholePacket() throws Exception {
        // The STREAM frame before the RESET_STREAM_AT must not apply: the packet is malformed
        Pair pair = new Pair();
        Connection client = pair.connect();
        Connection server = pair.serverConnection();
        StreamId s = new StreamId(0); // the client's first bidirectional stream, not yet opened
        assertNull(server.recvState(s));
        inject(pair, client, server, new Frame.Stream(s.value(), 0, ByteBuffer.wrap(DATA), false),
                new Frame.MaxData(1L << 40), new Frame.ResetStreamAt(s.value(), 7, DATA.length, 0));
        assertClosedBy(server, client, pair, QuicException.FRAME_ENCODING_ERROR, 0x24);
        assertNull(server.recvState(s), "the STREAM frame of the rejected packet was not applied");
    }

    @Test
    void firefoxProfileClientTakesTheFrameItAdvertised() throws Exception {
        // The captured profile sends an empty reset_stream_at whatever the configuration says, so a
        // server may send RESET_STREAM_AT (section 3); the receive gate is what went on the wire
        Pair pair = new Pair();
        Connection client = pair.connect(ClientConfig.builder(Pair.clientTls())
                .transportParameterProfile(TransportParameterProfile.firefox159()).build());
        Connection server = pair.serverConnection();
        assertTrue(client.isEstablished(), String.valueOf(client.closeReason()));
        assertFalse(TransportConfig.defaults().resetStreamAt, "the configuration does not advertise it");
        assertTrue(server.peerParams().resetStreamAt(), "the profile put 0x1d on the wire");
        StreamId s = streamWithData(pair, client);
        inject(pair, server, client, pair.server.address, new Frame.ResetStreamAt(s.value(), 7, 0, 0));
        assertFalse(client.isClosed(), String.valueOf(client.closeReason()));
        StreamException e = assertThrows(StreamException.class, () -> client.read(s, ByteBuffer.allocate(64)));
        assertEquals(StreamException.Kind.RESET, e.kind());
        assertEquals(7, e.errorCode());
    }

    @Test
    void profileThatLeavesItOutRejectsTheFrameWhateverTheConfiguration() throws Exception {
        // The switch is on, but Chrome's profile lists no 0x1d: nothing was advertised, so nothing is taken
        Pair pair = new Pair();
        Connection client = pair.connect(ClientConfig.builder(Pair.clientTls()).transport(advertising())
                .transportParameterProfile(TransportParameterProfile.chrome156()).build());
        Connection server = pair.serverConnection();
        assertTrue(client.isEstablished(), String.valueOf(client.closeReason()));
        assertFalse(server.peerParams().resetStreamAt(), "the profile left 0x1d off the wire");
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
    void negotiatedNonzeroReliableSizeDeliversThePrefixThenTheReset() throws Exception {
        // Until #116 F6 this closed the connection with INTERNAL_ERROR; now the prefix is read first
        Pair pair = pair(advertising());
        Connection client = pair.connect();
        Connection server = pair.serverConnection();
        StreamId s = streamWithData(pair, client);
        inject(pair, client, server, new Frame.ResetStreamAt(s.value(), 7, DATA.length, 4));
        assertFalse(server.isClosed(), String.valueOf(server.closeReason()));
        assertEquals(s, server.acceptStream(Dir.BI));
        ByteBuffer got = ByteBuffer.allocate(64);
        assertEquals(4, server.read(s, got));
        assertEquals("0123", new String(got.array(), 0, got.position(), StandardCharsets.US_ASCII));
        StreamException e = assertThrows(StreamException.class, () -> server.read(s, ByteBuffer.allocate(64)));
        assertEquals(StreamException.Kind.RESET, e.kind());
        assertEquals(7, e.errorCode());
    }

    /** Injects frames on an advertising pair's stream with data and returns the server's close reason. */
    private static ConnectionError afterResets(boolean fin, Frame... frames) throws Exception {
        Pair pair = pair(advertising());
        Connection client = pair.connect();
        Connection server = pair.serverConnection();
        StreamId s = streamWithData(pair, client);
        if (fin) {
            client.finish(s);
            pair.drive();
        }
        for (Frame f : frames) {
            inject(pair, client, server, f);
        }
        return server.closeReason();
    }

    private static void assertTransportError(ConnectionError reason, long code) {
        assertNotNull(reason, "closed");
        assertEquals(ConnectionError.Kind.TRANSPORT_ERROR, reason.kind(), reason.toString());
        assertEquals(code, reason.code(), reason.toString());
    }

    @Test
    void negotiatedErrorCodeCannotChange() throws Exception {
        // Section 5.2: a changed Application Protocol Error Code is a STREAM_STATE_ERROR, whichever
        // of the two frames carries it
        long id = 0;
        assertTransportError(afterResets(false, new Frame.ResetStreamAt(id, 7, DATA.length, 0),
                new Frame.ResetStreamAt(id, 8, DATA.length, 0)), QuicException.STREAM_STATE_ERROR);
        assertTransportError(afterResets(false, new Frame.ResetStreamAt(id, 7, DATA.length, 0),
                new Frame.ResetStream(id, 9, DATA.length)), QuicException.STREAM_STATE_ERROR);
        assertTransportError(afterResets(false, new Frame.ResetStream(id, 7, DATA.length),
                new Frame.ResetStreamAt(id, 8, DATA.length, 0)), QuicException.STREAM_STATE_ERROR);
        // A RESET_STREAM_AT left without effect because every byte arrived still fixes the code
        assertTransportError(afterResets(true, new Frame.ResetStreamAt(id, 7, DATA.length, 4),
                new Frame.ResetStream(id, 8, DATA.length)), QuicException.STREAM_STATE_ERROR);
        // The same code again is a duplicate, and two RESET_STREAMs stay RFC 9000's business
        assertNull(afterResets(false, new Frame.ResetStreamAt(id, 7, DATA.length, 0),
                new Frame.ResetStreamAt(id, 7, DATA.length, 0), new Frame.ResetStream(id, 7, DATA.length)));
        assertNull(afterResets(false, new Frame.ResetStream(id, 7, DATA.length),
                new Frame.ResetStream(id, 8, DATA.length)));
    }

    @Test
    void negotiatedNonzeroReliableSizeChecksFlowControlFirst() throws Exception {
        // Section 4: a Final Size beyond the receiver's limits is a FLOW_CONTROL_ERROR, whatever the
        // Reliable Size
        long beyond = TransportConfig.defaults().streamReceiveWindow + 1;
        assertTransportError(afterResets(false, new Frame.ResetStreamAt(0, 7, beyond, 4)),
                QuicException.FLOW_CONTROL_ERROR);
        assertTransportError(afterResets(false, new Frame.ResetStreamAt(0, 7, beyond, 0)),
                QuicException.FLOW_CONTROL_ERROR);
    }

    @Test
    void negotiatedNonzeroReliableSizeChecksTheFinalSizeFirst() throws Exception {
        // Section 5.2 and RFC 9000 section 4.5: a Final Size other than the FIN's, or below data
        // already received, is a FINAL_SIZE_ERROR
        assertTransportError(afterResets(true, new Frame.ResetStreamAt(0, 7, DATA.length + 1, 4)),
                QuicException.FINAL_SIZE_ERROR);
        assertTransportError(afterResets(false, new Frame.ResetStreamAt(0, 7, DATA.length - 1, 4)),
                QuicException.FINAL_SIZE_ERROR);
    }

    @Test
    void negotiatedReliableSizeIncreaseIsIgnored() throws Exception {
        // Section 5.2: the receiver ignores an increase and keeps the smallest Reliable Size
        Pair pair = pair(advertising());
        Connection client = pair.connect();
        Connection server = pair.serverConnection();
        StreamId s = streamWithData(pair, client);
        assertEquals(s, server.acceptStream(Dir.BI));
        inject(pair, client, server, new Frame.ResetStreamAt(s.value(), 7, DATA.length, 0));
        inject(pair, client, server, new Frame.ResetStreamAt(s.value(), 7, DATA.length, 4));
        assertFalse(server.isClosed(), String.valueOf(server.closeReason()));
        StreamException e = assertThrows(StreamException.class, () -> server.read(s, ByteBuffer.allocate(64)));
        assertEquals(StreamException.Kind.RESET, e.kind());
        assertEquals(7, e.errorCode());
    }

    @Test
    void negotiatedReliableSizeAlreadyDeliveredResetsAtOnce() throws Exception {
        // The application read past the Reliable Size: the promised prefix is delivered, so the
        // reset applies as RESET_STREAM's does
        Pair pair = pair(advertising());
        Connection client = pair.connect();
        Connection server = pair.serverConnection();
        StreamId s = streamWithData(pair, client);
        assertEquals(s, server.acceptStream(Dir.BI));
        assertEquals(DATA.length, server.read(s, ByteBuffer.allocate(64)));
        inject(pair, client, server, new Frame.ResetStreamAt(s.value(), 7, DATA.length, 4));
        assertFalse(server.isClosed(), String.valueOf(server.closeReason()));
        StreamException e = assertThrows(StreamException.class, () -> server.read(s, ByteBuffer.allocate(64)));
        assertEquals(StreamException.Kind.RESET, e.kind());
        assertEquals(7, e.errorCode());
    }

    @Test
    void negotiatedResetAtAfterEveryByteArrivedLeavesTheDataReadable() throws Exception {
        // Section 5.1: RESET_STREAM_AT may follow the FIN. With every byte received the reliable
        // prefix is already here, and RFC 9000 section 3.2 lets the receiver deliver all of it
        Pair pair = pair(advertising());
        Connection client = pair.connect();
        Connection server = pair.serverConnection();
        StreamId s = streamWithData(pair, client);
        client.finish(s);
        pair.drive();
        assertEquals(RecvState.DATA_RECVD, server.recvState(s));
        inject(pair, client, server, new Frame.ResetStreamAt(s.value(), 7, DATA.length, 4));
        assertFalse(server.isClosed(), String.valueOf(server.closeReason()));
        assertEquals(s, server.acceptStream(Dir.BI));
        ByteBuffer got = ByteBuffer.allocate(64);
        assertEquals(DATA.length, server.read(s, got));
        assertEquals(new String(DATA, StandardCharsets.US_ASCII),
                new String(got.array(), 0, got.position(), StandardCharsets.US_ASCII));
    }

    @Test
    void negotiatedResetAtOnAStoppedStreamResetsIt() throws Exception {
        // The application stopped reading, so there is no prefix to deliver
        Pair pair = pair(advertising());
        Connection client = pair.connect();
        Connection server = pair.serverConnection();
        StreamId s = streamWithData(pair, client);
        assertEquals(s, server.acceptStream(Dir.BI));
        server.stopSending(s, 3);
        inject(pair, client, server, new Frame.ResetStreamAt(s.value(), 7, DATA.length, 4));
        assertFalse(server.isClosed(), String.valueOf(server.closeReason()));
        assertNull(server.recvState(s), "a stopped stream goes when it is reset");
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

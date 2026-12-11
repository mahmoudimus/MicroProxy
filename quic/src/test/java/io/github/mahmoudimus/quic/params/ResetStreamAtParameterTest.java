package io.github.mahmoudimus.quic.params;

import static io.github.mahmoudimus.quic.TestVectors.hex;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.mahmoudimus.quic.ConnectionId;
import io.github.mahmoudimus.quic.QuicException;
import io.github.mahmoudimus.quic.VarInt;
import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.List;
import java.util.Random;
import org.junit.jupiter.api.Test;

/**
 * The {@code reset_stream_at} transport parameter (0x1d) of draft-ietf-quic-reliable-stream-reset-11
 * section 3: empty when sent, a {@code TRANSPORT_PARAMETER_ERROR} with a value, and remembered for
 * 0-RTT so that a server accepting 0-RTT cannot withdraw it.
 */
class ResetStreamAtParameterTest {

    private static TransportParameters serverParams(boolean resetStreamAt) {
        return TransportParameters.builder()
                .originalDestinationConnectionId(ConnectionId.of(hex("0102")))
                .initialSourceConnectionId(ConnectionId.of(hex("0304")))
                .initialMaxData(1 << 20)
                .initialMaxStreamDataBidiRemote(1 << 16)
                .initialMaxStreamsBidi(10)
                .resetStreamAt(resetStreamAt)
                .build();
    }

    private static QuicException assertRejected(String encoded, boolean sentByServer) {
        QuicException e = assertThrows(QuicException.class, () -> TransportParameters.decode(hex(encoded), sentByServer));
        assertEquals(QuicException.TRANSPORT_PARAMETER_ERROR, e.code(), encoded);
        return e;
    }

    /** The ids of encoded parameters, in order. */
    private static List<Long> ids(byte[] encoded) {
        List<Long> ids = new ArrayList<>();
        ByteBuffer in = ByteBuffer.wrap(encoded);
        while (in.hasRemaining()) {
            ids.add(VarInt.read(in));
            int length = (int) VarInt.read(in);
            in.position(in.position() + length);
        }
        return ids;
    }

    @Test
    void emptyValueRoundTrips() throws QuicException {
        TransportParameters p = TransportParameters.builder().resetStreamAt(true).build();
        assertTrue(p.resetStreamAt());
        assertArrayEquals(hex("1d 00"), p.encode());
        assertEquals(2, p.encodedLength());
        for (boolean sentByServer : new boolean[] {false, true}) {
            TransportParameters decoded = TransportParameters.decode(hex("1d 00"), sentByServer);
            assertTrue(decoded.resetStreamAt());
            assertEquals(List.of(), decoded.unknownParameters(), "interpreted, not kept as unknown");
            assertEquals(p, decoded);
            assertArrayEquals(hex("1d 00"), decoded.encode());
        }
        assertEquals(p, p.toBuilder().build());
        assertFalse(p.toBuilder().resetStreamAt(false).build().resetStreamAt());
    }

    @Test
    void absentMeansUnsupportedAndIsNotEncoded() throws QuicException {
        assertFalse(TransportParameters.defaults().resetStreamAt());
        assertFalse(TransportParameters.decode(new byte[0], true).resetStreamAt());
        assertFalse(ids(serverParams(false).encode()).contains(0x1dL));
        assertTrue(ids(serverParams(true).encode()).contains(0x1dL));
    }

    @Test
    void encodedInIdOrder() {
        TransportParameters p = TransportParameters.builder()
                .initialSourceConnectionId(ConnectionId.of(hex("aa")))
                .versionInformation(new VersionInformation(1, List.of(1)))
                .resetStreamAt(true)
                .maxDatagramFrameSize(1200)
                .greaseQuicBit(true)
                .build();
        byte[] encoded = p.encode();
        assertEquals(encoded.length, p.encodedLength());
        assertEquals(List.of(0x0fL, 0x11L, 0x1dL, 0x20L, 0x2ab2L), ids(encoded));
    }

    @Test
    void nonEmptyValueIsTransportParameterError() {
        for (boolean sentByServer : new boolean[] {false, true}) {
            for (String bad : List.of("1d 01 00", "1d 01 01", "1d 02 4001", "1d 08 0000000000000000")) {
                QuicException e = assertRejected(bad, sentByServer);
                assertTrue(e.getMessage().contains("reset_stream_at"), e.getMessage());
            }
        }
        // Also after other valid parameters, and when repeated
        assertRejected("04 01 0a 1d 01 00", true);
        assertRejected("1d 00 1d 00", true);
        // A length past the end of the extension
        assertRejected("1d 02 00", false);
    }

    @Test
    void keptForZeroRtt() throws QuicException {
        TransportParameters remembered = TransportParameters.decode(serverParams(true).encode(), true).forZeroRtt();
        assertTrue(remembered.resetStreamAt(), "section 3: both endpoints remember it for 0-RTT");
        assertFalse(TransportParameters.decode(serverParams(false).encode(), true).forZeroRtt().resetStreamAt());
    }

    @Test
    void serverAcceptingZeroRttMayNotWithdrawIt() {
        TransportParameters with = serverParams(true);
        TransportParameters without = serverParams(false);
        assertFalse(without.allowsResumptionFrom(with.forZeroRtt()), "withdrawn: no 0-RTT");
        assertTrue(with.allowsResumptionFrom(with.forZeroRtt()));
        assertTrue(with.allowsResumptionFrom(without.forZeroRtt()), "newly offered: 0-RTT still fine");
        assertTrue(without.allowsResumptionFrom(without.forZeroRtt()));
    }

    @Test
    void clientRejectsAcceptedZeroRttThatDroppedIt() throws QuicException {
        // The client remembered reset_stream_at; the server accepted 0-RTT and sent no 0x1d
        TransportParameters remembered = TransportParameters.decode(serverParams(true).encode(), true).forZeroRtt();
        TransportParameters accepted = TransportParameters.decode(serverParams(false).encode(), true);
        byte[] rememberedBefore = remembered.encode();
        byte[] acceptedBefore = accepted.encode();
        QuicException e = assertThrows(QuicException.class, () -> accepted.validateResumptionFrom(remembered));
        assertEquals(QuicException.PROTOCOL_VIOLATION, e.code());
        assertTrue(e.getMessage().contains("reset_stream_at"), e.getMessage());
        // No partial state: both sides are as they were, and the same check passes once it is kept
        assertArrayEquals(rememberedBefore, remembered.encode());
        assertArrayEquals(acceptedBefore, accepted.encode());
        assertTrue(remembered.resetStreamAt());
        assertFalse(accepted.resetStreamAt());
        assertDoesNotThrow(() -> accepted.toBuilder().resetStreamAt(true).build().validateResumptionFrom(remembered));
        // A lowered limit keeps its own error
        TransportParameters lowered = serverParams(true).toBuilder().initialMaxData(1).build();
        QuicException limit = assertThrows(QuicException.class, () -> lowered.validateResumptionFrom(remembered));
        assertEquals(QuicException.PROTOCOL_VIOLATION, limit.code());
        assertEquals("0-RTT accepted with incompatible transport parameters", limit.getMessage());
    }

    @Test
    void firefoxProfileStillSendsItAndServersNowReadIt() throws QuicException {
        // The captured profile is unchanged: it sends an empty 0x1d whatever the connection's own
        // parameters say, and a server decodes that as the parameter rather than an unknown one
        TransportParameters local = TransportParameters.builder()
                .initialSourceConnectionId(ConnectionId.of(hex("aa")))
                .initialMaxData(1 << 20)
                .build();
        assertFalse(local.resetStreamAt());
        byte[] wire = TransportParameterProfile.firefox159().encode(local, 1, new Random(3));
        assertTrue(ids(wire).contains(0x1dL));
        TransportParameters decoded = TransportParameters.decode(wire, false);
        assertTrue(decoded.resetStreamAt());
        assertTrue(decoded.unknownParameters().stream().noneMatch(u -> u.id() == 0x1d));
        assertFalse(ids(TransportParameterProfile.chrome156().encode(local, 1, new Random(3))).contains(0x1dL));
    }
}

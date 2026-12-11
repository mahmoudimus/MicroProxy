package io.github.mahmoudimus.quic.frame;

import static io.github.mahmoudimus.quic.TestVectors.hex;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.mahmoudimus.quic.QuicException;
import io.github.mahmoudimus.quic.VarInt;
import io.github.mahmoudimus.quic.packet.PacketType;
import java.nio.BufferOverflowException;
import java.nio.ByteBuffer;
import java.util.Arrays;
import java.util.List;
import org.junit.jupiter.api.Test;

/**
 * The RESET_STREAM_AT frame of draft-ietf-quic-reliable-stream-reset-11 section 4: type 0x24,
 * four varints, a Reliable Size above the Final Size is a {@code FRAME_ENCODING_ERROR}, and only
 * 0-RTT and 1-RTT packets may carry it.
 */
class ResetStreamAtFrameTest {

    private static final long[] EDGES = {0, 1, 63, 64, 16383, 16384, (1L << 30) - 1, 1L << 30, VarInt.MAX};

    private static byte[] encode(Frame f) {
        ByteBuffer out = ByteBuffer.allocate(f.encodedLength());
        f.encode(out);
        assertFalse(out.hasRemaining(), "encodedLength matches for " + f);
        return out.array();
    }

    private static FrameException decodeError(byte[] bytes) {
        return assertThrows(FrameException.class, () -> FrameDecoder.decode(ByteBuffer.wrap(bytes)));
    }

    @Test
    void wireFormat() throws FrameException {
        Frame.ResetStreamAt f = new Frame.ResetStreamAt(1, 2, 5, 3);
        assertArrayEquals(hex("24 01 02 05 03"), encode(f));
        assertEquals(0x24, f.typeCode());
        assertSame(FrameType.RESET_STREAM_AT, f.type());
        assertSame(FrameType.RESET_STREAM_AT, FrameType.forCode(0x24));
        assertEquals(0x24, FrameType.RESET_STREAM_AT.code());
        assertEquals(0x24, FrameType.RESET_STREAM_AT.lastCode());
        assertTrue(f.isAckEliciting(), "section 4: RESET_STREAM_AT frames are ack-eliciting");
        assertEquals(f, FrameDecoder.decode(ByteBuffer.wrap(hex("24 01 02 05 03"))));
        // Two-, four- and eight-byte varints in each field
        assertEquals(new Frame.ResetStreamAt(64, 16384, 1L << 30, 63),
                FrameDecoder.decode(ByteBuffer.wrap(hex("24 4040 80004000 c000000040000000 3f"))));
    }

    @Test
    void roundTripsAtVarintEdges() throws FrameException {
        for (long streamId : EDGES) {
            for (long finalSize : EDGES) {
                for (long reliableSize : new long[] {0, finalSize / 2, finalSize}) {
                    Frame f = new Frame.ResetStreamAt(streamId, VarInt.MAX - streamId, finalSize, reliableSize);
                    ByteBuffer in = ByteBuffer.wrap(encode(f));
                    assertEquals(f, FrameDecoder.decode(in));
                    assertFalse(in.hasRemaining());
                }
            }
        }
    }

    @Test
    void reliableSizeAboveFinalSizeIsFrameEncodingError() throws FrameException {
        for (String bad : List.of("24 01 02 03 05", "24 00 00 00 01", "24 00 00 3f 4040",
                "24 00 00 80004000 c000000040000000", "24 00 00 00 ffffffffffffffff")) {
            FrameException e = decodeError(hex(bad));
            assertEquals(QuicException.FRAME_ENCODING_ERROR, e.code(), bad);
            assertEquals(0x24, e.frameType(), bad);
            assertTrue(e.getMessage().contains("Reliable Size") && e.getMessage().contains("above Final Size"),
                    e.getMessage());
        }
        // The same inside a packet payload, after a valid frame
        FrameException e = assertThrows(FrameException.class,
                () -> FrameDecoder.decodeAll(ByteBuffer.wrap(hex("01 24 01 02 03 05")), PacketType.ONE_RTT));
        assertEquals(QuicException.FRAME_ENCODING_ERROR, e.code());
        assertEquals(0x24, e.frameType());
        // Equal sizes and a zero Reliable Size are valid (section 5)
        assertEquals(new Frame.ResetStreamAt(1, 2, 3, 3), assertDecodes("24 01 02 03 03"));
        assertEquals(new Frame.ResetStreamAt(1, 2, 3, 0), assertDecodes("24 01 02 03 00"));
        assertEquals(new Frame.ResetStreamAt(1, 2, 0, 0), assertDecodes("24 01 02 00 00"));
    }

    private static Frame assertDecodes(String h) throws FrameException {
        ByteBuffer in = ByteBuffer.wrap(hex(h));
        Frame f = FrameDecoder.decode(in);
        assertFalse(in.hasRemaining());
        return f;
    }

    @Test
    void constructorRejectsWhatTheDecoderRejects() {
        assertThrows(IllegalArgumentException.class, () -> new Frame.ResetStreamAt(0, 0, 3, 4));
        assertThrows(IllegalArgumentException.class, () -> new Frame.ResetStreamAt(0, 0, 0, VarInt.MAX));
        assertThrows(IllegalArgumentException.class, () -> new Frame.ResetStreamAt(-1, 0, 0, 0));
        assertThrows(IllegalArgumentException.class, () -> new Frame.ResetStreamAt(0, VarInt.MAX + 1, 0, 0));
        assertThrows(IllegalArgumentException.class, () -> new Frame.ResetStreamAt(0, 0, VarInt.MAX + 1, 0));
        assertThrows(IllegalArgumentException.class, () -> new Frame.ResetStreamAt(0, 0, 5, -1));
    }

    @Test
    void truncatedVarintsAreFrameEncodingErrors() {
        byte[] full = encode(new Frame.ResetStreamAt(16384, 1L << 30, VarInt.MAX, 64));
        assertEquals(1 + 4 + 8 + 8 + 2, full.length);
        for (int n = 1; n < full.length; n++) {
            byte[] prefix = Arrays.copyOf(full, n);
            FrameException e = decodeError(prefix);
            assertEquals(QuicException.FRAME_ENCODING_ERROR, e.code(), "prefix of " + n);
            assertEquals(0x24, e.frameType(), "prefix of " + n);
        }
        // Each field missing in turn
        for (String h : List.of("24", "24 01", "24 01 02", "24 01 02 05", "24 c0", "24 01 02 05 40")) {
            FrameException e = decodeError(hex(h));
            assertEquals(QuicException.FRAME_ENCODING_ERROR, e.code(), h);
            assertEquals(0x24, e.frameType(), h);
            assertTrue(e.getMessage().startsWith("truncated RESET_STREAM_AT"), e.getMessage());
        }
    }

    @Test
    void allowedOnlyInTheApplicationDataSpace() throws FrameException {
        FrameType t = FrameType.RESET_STREAM_AT;
        assertFalse(t.isAllowedIn(PacketType.INITIAL));
        assertFalse(t.isAllowedIn(PacketType.HANDSHAKE));
        assertTrue(t.isAllowedIn(PacketType.ZERO_RTT));
        assertTrue(t.isAllowedIn(PacketType.ONE_RTT));
        assertFalse(t.isAllowedIn(PacketType.RETRY));
        assertFalse(t.isAllowedIn(PacketType.VERSION_NEGOTIATION));
        byte[] frame = encode(new Frame.ResetStreamAt(4, 9, 100, 10));
        for (PacketType p : new PacketType[] {PacketType.INITIAL, PacketType.HANDSHAKE}) {
            FrameException e = assertThrows(FrameException.class,
                    () -> FrameDecoder.decodeAll(ByteBuffer.wrap(frame), p));
            assertEquals(QuicException.PROTOCOL_VIOLATION, e.code(), p.toString());
            assertEquals(0x24, e.frameType(), p.toString());
        }
        for (PacketType p : new PacketType[] {PacketType.ZERO_RTT, PacketType.ONE_RTT}) {
            assertEquals(List.of(new Frame.ResetStreamAt(4, 9, 100, 10)),
                    FrameDecoder.decodeAll(ByteBuffer.wrap(frame), p));
        }
    }

    @Test
    void unadvertisedItIsAnUnknownFrameTypeInEveryPacketType() throws FrameException {
        // A receiver that did not advertise reset_stream_at decodes 0x24 as before the frame
        // existed: FRAME_ENCODING_ERROR for the whole payload, ahead of the packet type check
        byte[] frame = encode(new Frame.ResetStreamAt(4, 9, 100, 10));
        byte[] afterPing = new byte[frame.length + 1];
        afterPing[0] = 0x01;
        System.arraycopy(frame, 0, afterPing, 1, frame.length);
        for (PacketType p : new PacketType[] {PacketType.INITIAL, PacketType.HANDSHAKE, PacketType.ZERO_RTT,
                PacketType.ONE_RTT}) {
            for (byte[] payload : List.of(frame, afterPing)) {
                FrameException e = assertThrows(FrameException.class,
                        () -> FrameDecoder.decodeAll(ByteBuffer.wrap(payload), p, false));
                assertEquals(QuicException.FRAME_ENCODING_ERROR, e.code(), p.toString());
                assertEquals(0x24, e.frameType(), p.toString());
                assertTrue(e.getMessage().startsWith("unknown frame type"), e.getMessage());
            }
        }
        // Advertised, it decodes as the two-argument form does
        assertEquals(List.of(new Frame.Ping(), new Frame.ResetStreamAt(4, 9, 100, 10)),
                FrameDecoder.decodeAll(ByteBuffer.wrap(afterPing), PacketType.ONE_RTT, true));
        FrameException e = assertThrows(FrameException.class,
                () -> FrameDecoder.decodeAll(ByteBuffer.wrap(frame), PacketType.HANDSHAKE, true));
        assertEquals(QuicException.PROTOCOL_VIOLATION, e.code());
        // Other frames are unaffected
        assertEquals(List.of(new Frame.Ping()), FrameDecoder.decodeAll(ByteBuffer.wrap(new byte[] {1}),
                PacketType.HANDSHAKE, false));
    }

    @Test
    void onlyCode0x24IsRecognized() {
        assertNull(FrameType.forCode(0x20));
        assertNull(FrameType.forCode(0x23));
        assertNull(FrameType.forCode(0x25));
        for (String h : List.of("23 01 02 05 03", "25 01 02 05 03")) {
            FrameException e = decodeError(hex(h));
            assertEquals(QuicException.FRAME_ENCODING_ERROR, e.code());
            assertTrue(e.getMessage().startsWith("unknown frame type"), e.getMessage());
        }
        // The type itself must be minimally encoded (RFC 9000 section 12.4)
        FrameException e = decodeError(hex("4024 01 02 05 03"));
        assertEquals(QuicException.PROTOCOL_VIOLATION, e.code());
    }

    @Test
    void encodingIntoTooSmallABufferWritesNothing() {
        Frame f = new Frame.ResetStreamAt(16384, 1, VarInt.MAX, 0);
        ByteBuffer out = ByteBuffer.allocate(f.encodedLength() - 1);
        assertThrows(BufferOverflowException.class, () -> f.encode(out));
        assertEquals(0, out.position());
    }
}

package io.github.mahmoudimus.quic.connection;

import static io.github.mahmoudimus.quic.connection.StreamsStateTest.code;
import static io.github.mahmoudimus.quic.connection.StreamsStateTest.kind;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.mahmoudimus.quic.QuicException;
import io.github.mahmoudimus.quic.frame.Frame;
import io.github.mahmoudimus.quic.frame.FrameDecoder;
import io.github.mahmoudimus.quic.packet.PacketType;
import io.github.mahmoudimus.quic.params.TransportParameters;
import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.List;
import java.util.Random;
import org.junit.jupiter.api.Test;

/**
 * Reliable stream resets (RESET_STREAM_AT, draft-ietf-quic-reliable-stream-reset-11 sections 4 and
 * 5): the sender keeps, retransmits and completes a reliable prefix and lowers its Reliable Size but
 * never raises it; the receiver delivers the prefix before reporting the reset, keeps the smallest
 * Reliable Size, checks the final size and error code, and counts the final size against flow
 * control. First on {@link StreamsState} alone, then between in-memory endpoints that lose, reorder
 * and duplicate datagrams.
 */
class PartialResetTest {

    private static final long WINDOW = 1000;
    private static final byte[] DATA = "0123456789".getBytes(StandardCharsets.US_ASCII);

    // ---------------------------------------------------------------------------------------
    // Helpers

    private static TransportParameters peer(boolean resetStreamAt) {
        return TransportParameters.builder().initialMaxStreamsBidi(4).initialMaxStreamsUni(4)
                .initialMaxData(4 * WINDOW).initialMaxStreamDataBidiRemote(WINDOW)
                .initialMaxStreamDataBidiLocal(WINDOW).initialMaxStreamDataUni(WINDOW)
                .resetStreamAt(resetStreamAt).build();
    }

    /** A client whose peer did or did not advertise {@code reset_stream_at}. */
    private static StreamsState sender(boolean peerAdvertised) {
        StreamsState s = new StreamsState(Side.CLIENT, 4, 4, 1 << 20, 4 * WINDOW, WINDOW);
        s.setParams(peer(peerAdvertised));
        return s;
    }

    /** A server taking stream 0, the client's first bidirectional stream. */
    private static StreamsState receiver() {
        StreamsState s = new StreamsState(Side.SERVER, 4, 4, 1 << 20, 4 * WINDOW, WINDOW);
        s.setParams(peer(false));
        return s;
    }

    private static final StreamId S0 = new StreamId(0);

    private static List<Frame> control(StreamsState s, Retransmits pending, Retransmits sent) throws Exception {
        ByteBuffer buf = ByteBuffer.allocate(1200);
        s.writeControlFrames(buf, pending, sent, 1200);
        buf.flip();
        return FrameDecoder.decodeAll(buf, PacketType.ONE_RTT);
    }

    /** The data of the STREAM frames in a packet payload, concatenated. */
    private static String streamData(ByteBuffer buf) throws Exception {
        buf.flip();
        StringBuilder sb = new StringBuilder();
        for (Frame f : FrameDecoder.decodeAll(buf, PacketType.ONE_RTT)) {
            sb.append(StandardCharsets.US_ASCII.decode(((Frame.Stream) f).data()));
        }
        return sb.toString();
    }

    private static Frame.Stream stream(long offset, String data, boolean fin) {
        return new Frame.Stream(0, offset, ByteBuffer.wrap(data.getBytes(StandardCharsets.US_ASCII)), fin);
    }

    /**
     * What a reader got before it stopped.
     *
     * @param data the bytes read
     * @param end null at the end of the stream, else why it stopped: BLOCKED or RESET
     * @param code the reset's error code, or -1
     */
    record Read(byte[] data, StreamException.Kind end, long code) {
        String text() {
            return new String(data, StandardCharsets.US_ASCII);
        }
    }

    /** Reads stream 0 of a {@link StreamsState} in order, or not, until it blocks, ends or is reset. */
    private static Read read(StreamsState s, boolean ordered, Retransmits pending) throws StreamException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        try (Chunks chunks = s.read(S0, ordered, pending)) {
            while (true) {
                Chunk chunk;
                try {
                    chunk = chunks.next(1000);
                } catch (StreamException e) {
                    return new Read(out.toByteArray(), e.kind(), e.errorCode());
                }
                if (chunk == null) {
                    return new Read(out.toByteArray(), null, -1);
                }
                out.writeBytes(chunk.toByteArray());
            }
        }
    }

    /** Reads a connection's stream, as the blocking stream layer does, until it blocks, ends or is reset. */
    private static Read read(Connection c, StreamId id, ByteArrayOutputStream out) {
        byte[] buf = new byte[700];
        while (true) {
            int n;
            try {
                n = c.read(id, ByteBuffer.wrap(buf));
            } catch (StreamException e) {
                return new Read(out.toByteArray(), e.kind(), e.errorCode());
            }
            if (n < 0) {
                return new Read(out.toByteArray(), null, -1);
            }
            out.write(buf, 0, n);
        }
    }

    private static Read read(Connection c, StreamId id) {
        return read(c, id, new ByteArrayOutputStream());
    }

    private static byte[] bytes(long seed, int n) {
        byte[] b = new byte[n];
        new Random(seed).nextBytes(b);
        return b;
    }

    private static void writeAll(Connection c, StreamId id, byte[] data) throws StreamException {
        ByteBuffer buf = ByteBuffer.wrap(data);
        while (buf.hasRemaining()) {
            c.write(id, buf);
        }
    }

    private static TransportConfig advertising() {
        return TransportConfig.builder().resetStreamAt(true).build();
    }

    /** A pair whose server advertises reset_stream_at, so the client may send RESET_STREAM_AT. */
    private static Pair advertisingServer() {
        return new Pair(EndpointConfig.defaults(), Pair.serverConfig(advertising()), EndpointConfig.defaults());
    }

    // ---------------------------------------------------------------------------------------
    // The send buffer's truncation

    private static SendBuffer tenBytesSent() {
        SendBuffer b = new SendBuffer();
        b.write(ByteBuffer.wrap("01234".getBytes(StandardCharsets.US_ASCII)));
        b.write(ByteBuffer.wrap("56789".getBytes(StandardCharsets.US_ASCII)));
        assertEquals(new SendBuffer.Transmit(0, 10, true), b.pollTransmit(100));
        return b;
    }

    @Test
    void truncationKeepsTheRangesBelowTheCut() {
        SendBuffer b = tenBytesSent();
        b.ack(6, 8); // selectively acknowledged, past the cut
        b.retransmit(2, 9);
        b.truncate(7);
        assertEquals(7, b.offset());
        assertArrayEquals("0123456".getBytes(StandardCharsets.US_ASCII), b.unackedBytes());
        assertEquals(7, b.buffered());
        assertEquals(new SendBuffer.Transmit(2, 7, true), b.pollTransmit(100), "the lost range, cut");
        assertFalse(b.hasUnsentData());
        b.ack(0, 10); // a late acknowledgement reaching past the cut
        assertTrue(b.isFullyAcked());
        assertTrue(b.acksEmpty());
        assertEquals(0, b.buffered());
    }

    @Test
    void truncationOfUnsentDataLeavesThePrefixToSend() {
        SendBuffer b = new SendBuffer();
        b.write(ByteBuffer.wrap(DATA));
        assertEquals(new SendBuffer.Transmit(0, 8, true), b.pollTransmit(16));
        b.truncate(9);
        assertEquals(new SendBuffer.Transmit(8, 9, true), b.pollTransmit(100));
        assertFalse(b.hasUnsentData());
        assertThrows(IllegalArgumentException.class, () -> b.truncate(10), "past the data kept");
        assertThrows(IllegalArgumentException.class, () -> b.truncate(-1));
    }

    @Test
    void truncationBelowTheAcknowledgedPrefixKeepsNothing() {
        SendBuffer b = tenBytesSent();
        b.ack(0, 6);
        b.truncate(3);
        assertEquals(6, b.offset(), "the buffer ends where the acknowledged prefix does");
        assertTrue(b.isFullyAcked());
        assertEquals(0, b.buffered());
        b.retransmit(0, 10); // a frame lost after its data was acknowledged elsewhere
        assertFalse(b.hasUnsentData(), "released data is not sent again");
    }

    // ---------------------------------------------------------------------------------------
    // Sending

    @Test
    void resetAtKeepsThePrefixForRetransmissionAndReleasesTheRest() throws Exception {
        StreamsState s = sender(true);
        Retransmits pending = new Retransmits();
        StreamId id = s.open(Dir.UNI);
        assertEquals(10, s.write(id, ByteBuffer.wrap(DATA), pending));
        List<StreamMeta> sent = s.writeStreamFrames(ByteBuffer.allocate(1200), 1200, true);
        assertEquals(List.of(new StreamMeta(id, 0, 10, false)), sent);
        assertEquals(10, s.bufferedData);

        assertTrue(s.resetAt(id, 7, 4, pending));
        assertEquals(SendState.DATA_SENT, s.sendState(id), "draft section 5.3");
        assertEquals(4, s.bufferedData, "the bytes past the Reliable Size no longer hold the send window");
        assertArrayEquals("0123".getBytes(StandardCharsets.US_ASCII), s.send.get(id).pending.unackedBytes());
        assertEquals(StreamException.Kind.CLOSED_STREAM, kind(() -> s.write(id, ByteBuffer.wrap(DATA), pending)));
        assertEquals(StreamException.Kind.CLOSED_STREAM, kind(() -> s.finish(id)));
        Retransmits sentFrames = new Retransmits();
        assertEquals(List.of(new Frame.ResetStreamAt(id.value(), 7, 10, 4)), control(s, pending, sentFrames));
        assertEquals(List.of(new Retransmits.PendingReset(id, 7, 4)), sentFrames.resetStream);

        // The STREAM frame sent before the reset is lost: the prefix alone goes again
        s.retransmit(sent.get(0));
        assertTrue(s.canSendStreamData());
        ByteBuffer buf = ByteBuffer.allocate(1200);
        List<StreamMeta> again = s.writeStreamFrames(buf, 1200, true);
        assertEquals(List.of(new StreamMeta(id, 0, 4, false)), again);
        assertEquals("0123", streamData(buf));
        assertFalse(s.canSendStreamData());

        // Neither the frame's acknowledgement nor the data's alone completes the reset
        s.resetAcked(id, 4);
        assertEquals(SendState.DATA_SENT, s.sendState(id));
        ByteBuffer none = ByteBuffer.allocate(1200);
        s.writeControlFrames(none, pending, new Retransmits(), 1200);
        assertEquals(0, none.position(), "no frame once the reset frame is acknowledged");
        s.receivedAckOf(again.get(0));
        assertNull(s.sendState(id), "released in DATA_RECVD");
        assertEquals(0, s.bufferedData);
        assertEquals(0, s.sendStreams());
        assertNull(s.poll(), "a reset stream reports no Finished");
    }

    @Test
    void lossPastThePrefixIsNotRetransmitted() throws Exception {
        StreamsState s = sender(true);
        Retransmits pending = new Retransmits();
        StreamId id = s.open(Dir.UNI);
        s.write(id, ByteBuffer.wrap(DATA), pending);
        Send send = s.send.get(id);
        assertEquals(new SendBuffer.Transmit(0, 8, true), send.pending.pollTransmit(16));
        assertEquals(new SendBuffer.Transmit(8, 10, true), send.pending.pollTransmit(16));
        s.resetAt(id, 7, 5, pending);
        s.retransmit(new StreamMeta(id, 8, 10, false));
        assertFalse(s.canSendStreamData(), "draft section 5: data past the Reliable Size is not sent again");
        s.retransmit(new StreamMeta(id, 0, 8, false));
        ByteBuffer buf = ByteBuffer.allocate(1200);
        assertEquals(List.of(new StreamMeta(id, 0, 5, false)), s.writeStreamFrames(buf, 1200, true));
        assertEquals("01234", streamData(buf));
        // A late acknowledgement of a frame reaching past the prefix counts for the prefix only
        s.receivedAckOf(new StreamMeta(id, 0, 8, false));
        s.resetAcked(id, 5);
        assertNull(s.sendState(id));
        assertEquals(0, s.bufferedData);
    }

    @Test
    void unsentPrefixDataIsSentAfterTheReset() throws Exception {
        StreamsState s = sender(true);
        Retransmits pending = new Retransmits();
        StreamId id = s.open(Dir.UNI);
        s.write(id, ByteBuffer.wrap(DATA), pending);
        assertTrue(s.resetAt(id, 7, 6, pending));
        assertEquals(SendState.DATA_SENT, s.sendState(id));
        ByteBuffer buf = ByteBuffer.allocate(1200);
        assertEquals(List.of(new StreamMeta(id, 0, 6, false)), s.writeStreamFrames(buf, 1200, true));
        assertEquals("012345", streamData(buf));
        assertEquals(SendState.DATA_SENT, s.sendState(id), "a reset stream keeps its state while sending");
        assertFalse(s.canSendStreamData());
    }

    @Test
    void onlyTheCurrentReliableSizesAcknowledgementCompletesTheReset() throws Exception {
        StreamsState s = sender(true);
        Retransmits pending = new Retransmits();
        StreamId id = s.open(Dir.UNI);
        s.write(id, ByteBuffer.wrap(DATA), pending);
        List<StreamMeta> sent = s.writeStreamFrames(ByteBuffer.allocate(1200), 1200, true);
        assertTrue(s.resetAt(id, 7, 8, pending));
        Retransmits first = new Retransmits();
        assertEquals(List.of(new Frame.ResetStreamAt(id.value(), 7, 10, 8)), control(s, pending, first));
        assertTrue(s.resetAt(id, 7, 3, pending), "section 5.2: a smaller Reliable Size may follow");
        assertEquals(3, s.bufferedData);
        Retransmits second = new Retransmits();
        assertEquals(List.of(new Frame.ResetStreamAt(id.value(), 7, 10, 3)), control(s, pending, second));
        s.receivedAckOf(sent.get(0));
        // The older frame's acknowledgement: the peer may not know of the smaller size yet
        s.resetAcked(id, 8);
        assertEquals(SendState.DATA_SENT, s.sendState(id));
        // Either frame lost goes again with the current Reliable Size
        pending.merge(first);
        Retransmits third = new Retransmits();
        assertEquals(List.of(new Frame.ResetStreamAt(id.value(), 7, 10, 3)), control(s, pending, third));
        assertEquals(List.of(new Retransmits.PendingReset(id, 7, 3)), third.resetStream);
        s.resetAcked(id, 3);
        assertNull(s.sendState(id));
        assertEquals(0, s.bufferedData);
    }

    @Test
    void repeatedResetAtQueuesOneFrame() throws Exception {
        StreamsState s = sender(true);
        Retransmits pending = new Retransmits();
        StreamId id = s.open(Dir.UNI);
        s.write(id, ByteBuffer.wrap(DATA), pending);
        assertTrue(s.resetAt(id, 7, 4, pending));
        assertTrue(s.resetAt(id, 7, 4, pending), "the same reset again is accepted");
        assertTrue(s.resetAt(id, 7, 2, pending));
        assertEquals(1, pending.resetStream.size(), "one queued frame stands for the current reset");
        assertEquals(List.of(new Frame.ResetStreamAt(id.value(), 7, 10, 2)), control(s, pending, new Retransmits()));
        assertTrue(s.resetAt(id, 7, 2, pending));
        assertTrue(pending.resetStream.isEmpty(), "an unchanged reset queues nothing");
    }

    @Test
    void largerReliableSizeOrChangedErrorCodeIsRejectedAndChangesNothing() throws Exception {
        StreamsState s = sender(true);
        Retransmits pending = new Retransmits();
        StreamId id = s.open(Dir.UNI);
        s.write(id, ByteBuffer.wrap(DATA), pending);
        s.resetAt(id, 7, 4, pending);
        control(s, pending, new Retransmits());
        Send send = s.send.get(id);
        assertThrows(IllegalArgumentException.class, () -> s.resetAt(id, 7, 5, pending), "section 5.2: no increase");
        assertThrows(IllegalArgumentException.class, () -> s.resetAt(id, 8, 2, pending), "section 5.2: same code");
        assertThrows(IllegalArgumentException.class, () -> s.reset(id, 8, pending));
        assertEquals(4, send.reliableSize);
        assertEquals(7, send.resetErrorCode);
        assertEquals(SendState.DATA_SENT, s.sendState(id));
        assertEquals(4, s.bufferedData);
        assertArrayEquals("0123".getBytes(StandardCharsets.US_ASCII), send.pending.unackedBytes());
        assertTrue(pending.resetStream.isEmpty());
    }

    @Test
    void reliableSizeAboveTheBytesWrittenIsRejectedAndChangesNothing() throws Exception {
        StreamsState s = sender(true);
        Retransmits pending = new Retransmits();
        StreamId id = s.open(Dir.UNI);
        s.write(id, ByteBuffer.wrap(DATA), pending);
        s.writeStreamFrames(ByteBuffer.allocate(1200), 1200, true);
        Send send = s.send.get(id);
        for (long[] bad : new long[][] {{7, 11}, {7, -1}, {-1, 4}, {1L << 62, 4}}) {
            assertThrows(IllegalArgumentException.class, () -> s.resetAt(id, bad[0], bad[1], pending),
                    Arrays.toString(bad));
            assertEquals(SendState.SEND, s.sendState(id));
            assertEquals(-1, send.reliableSize);
            assertEquals(10, send.offset());
            assertEquals(10, s.dataSent);
            assertEquals(10, s.bufferedData);
            assertArrayEquals(DATA, send.pending.unackedBytes());
            assertTrue(pending.resetStream.isEmpty());
        }
        // The stream is still open: it takes more data and resets with the new length
        assertEquals(1, s.write(id, ByteBuffer.wrap(new byte[] {'!'}), pending));
        assertTrue(s.resetAt(id, 7, 11, pending));
        assertEquals(List.of(new Frame.ResetStreamAt(id.value(), 7, 11, 11)), control(s, pending, new Retransmits()));
    }

    @Test
    void zeroReliableSizeIsResetStream() throws Exception {
        StreamsState s = sender(true);
        Retransmits pending = new Retransmits();
        StreamId id = s.open(Dir.UNI);
        s.write(id, ByteBuffer.wrap(DATA), pending);
        List<StreamMeta> sent = s.writeStreamFrames(ByteBuffer.allocate(1200), 1200, true);
        assertFalse(s.resetAt(id, 7, 0, pending));
        assertEquals(SendState.RESET_SENT, s.sendState(id));
        assertEquals(0, s.bufferedData);
        Retransmits sentFrames = new Retransmits();
        assertEquals(List.of(new Frame.ResetStream(id.value(), 7, 10)), control(s, pending, sentFrames));
        assertEquals(List.of(new Retransmits.PendingReset(id, 7)), sentFrames.resetStream);
        s.retransmit(sent.get(0));
        assertFalse(s.canSendStreamData());
        assertEquals(StreamException.Kind.CLOSED_STREAM, kind(() -> s.resetAt(id, 7, 0, pending)));
        s.resetAcked(id, 0);
        assertNull(s.sendState(id), "released in RESET_RECVD");
    }

    @Test
    void resetLowersAReliableSizeToZero() throws Exception {
        StreamsState s = sender(true);
        Retransmits pending = new Retransmits();
        StreamId id = s.open(Dir.UNI);
        s.write(id, ByteBuffer.wrap(DATA), pending);
        s.writeStreamFrames(ByteBuffer.allocate(1200), 1200, true);
        s.resetAt(id, 7, 6, pending);
        Retransmits first = new Retransmits();
        control(s, pending, first);
        s.reset(id, 7, pending);
        assertEquals(SendState.RESET_SENT, s.sendState(id));
        assertEquals(0, s.bufferedData);
        assertEquals(List.of(new Frame.ResetStream(id.value(), 7, 10)), control(s, pending, new Retransmits()));
        s.resetAcked(id, 6); // the earlier RESET_STREAM_AT
        assertEquals(SendState.RESET_SENT, s.sendState(id));
        s.resetAcked(id, 0);
        assertNull(s.sendState(id));
        assertEquals(StreamException.Kind.CLOSED_STREAM, kind(() -> s.reset(id, 7, pending)));
    }

    @Test
    void withoutThePeersParameterItIsResetStream() throws Exception {
        // Section 3: no RESET_STREAM_AT to a peer that did not advertise reset_stream_at
        StreamsState s = sender(false);
        Retransmits pending = new Retransmits();
        StreamId id = s.open(Dir.UNI);
        s.write(id, ByteBuffer.wrap(DATA), pending);
        assertFalse(s.resetAt(id, 7, 4, pending));
        assertEquals(SendState.RESET_SENT, s.sendState(id));
        assertEquals(List.of(new Frame.ResetStream(id.value(), 7, 10)), control(s, pending, new Retransmits()));
        assertFalse(s.canSendStreamData());
    }

    @Test
    void afterStopSendingTheReliableSizeIsZero() throws Exception {
        // Section 5.4 & RFC 9000 section 3.5: in Ready/Send, STOP_SENDING immediately resets with
        // Reliable Size 0 (RESET_STREAM) even when the peer advertised reset_stream_at.
        StreamsState s = sender(true);
        Retransmits pending = new Retransmits();
        StreamId ready = s.open(Dir.BI);
        s.write(ready, ByteBuffer.wrap(DATA), pending);
        s.receivedStopSending(new Frame.StopSending(ready.value(), 3), pending);
        assertEquals(new StreamEvent.Stopped(ready, 3), s.poll());
        assertEquals(SendState.RESET_SENT, s.sendState(ready));
        assertEquals(List.of(new Frame.ResetStream(ready.value(), 3, 10)), control(s, pending, new Retransmits()));

        // In Data Sent (after FIN was sent), STOP_SENDING defers reset; a later resetAt still uses
        // Reliable Size 0 (RESET_STREAM) because the peer said it will not read the data.
        StreamId dataSent = s.open(Dir.BI);
        s.write(dataSent, ByteBuffer.wrap(DATA), pending);
        s.finish(dataSent);
        s.writeStreamFrames(ByteBuffer.allocate(1200), 1200, true);
        assertEquals(SendState.DATA_SENT, s.sendState(dataSent));
        s.receivedStopSending(new Frame.StopSending(dataSent.value(), 3), pending);
        assertEquals(new StreamEvent.Stopped(dataSent, 3), s.poll());
        assertFalse(s.resetAt(dataSent, 7, 4, pending));
        assertEquals(List.of(new Frame.ResetStream(dataSent.value(), 7, 10)), control(s, pending, new Retransmits()));
    }

    @Test
    void finThenResetAtSendsThePrefixWithoutTheFin() throws Exception {
        // Section 5.1: RESET_STREAM_AT may follow the FIN; the final size stays the FIN's
        StreamsState s = sender(true);
        Retransmits pending = new Retransmits();
        StreamId id = s.open(Dir.UNI);
        s.write(id, ByteBuffer.wrap(DATA), pending);
        s.finish(id);
        List<StreamMeta> sent = s.writeStreamFrames(ByteBuffer.allocate(1200), 1200, true);
        assertEquals(List.of(new StreamMeta(id, 0, 10, true)), sent);
        assertTrue(s.resetAt(id, 7, 6, pending));
        assertEquals(List.of(new Frame.ResetStreamAt(id.value(), 7, 10, 6)), control(s, pending, new Retransmits()));
        s.retransmit(sent.get(0));
        ByteBuffer buf = ByteBuffer.allocate(1200);
        assertEquals(List.of(new StreamMeta(id, 0, 6, false)), s.writeStreamFrames(buf, 1200, true));
        buf.flip();
        Frame.Stream f = (Frame.Stream) FrameDecoder.decodeAll(buf, PacketType.ONE_RTT).get(0);
        assertFalse(f.fin(), "a FIN at the Reliable Size would change the final size");
    }

    @Test
    void zeroRttRejectionByAServerWithoutTheParameterFallsBackToResetStream() throws Exception {
        // A client may use RESET_STREAM_AT in 0-RTT from remembered parameters (section 3); a server
        // that rejects 0-RTT and no longer advertises it gets a RESET_STREAM instead
        StreamsState s = sender(true);
        Retransmits pending = new Retransmits();
        StreamId id = s.open(Dir.UNI);
        s.write(id, ByteBuffer.wrap(DATA), pending);
        s.writeStreamFrames(ByteBuffer.allocate(1200), 1200, true);
        assertTrue(s.resetAt(id, 7, 4, pending));
        assertTrue(s.retransmitAfterZeroRttRejected(peer(false)));
        assertEquals(SendState.RESET_SENT, s.sendState(id));
        assertEquals(0, s.bufferedData);
        assertFalse(s.canSendStreamData());
        assertEquals(List.of(new Frame.ResetStream(id.value(), 7, 10)), control(s, pending, new Retransmits()));
    }

    @Test
    void zeroRttRejectionByAServerWithTheParameterResendsThePrefix() throws Exception {
        StreamsState s = sender(true);
        Retransmits pending = new Retransmits();
        StreamId id = s.open(Dir.UNI);
        s.write(id, ByteBuffer.wrap(DATA), pending);
        s.writeStreamFrames(ByteBuffer.allocate(1200), 1200, true);
        assertTrue(s.resetAt(id, 7, 4, pending));
        assertTrue(s.retransmitAfterZeroRttRejected(peer(true)));
        ByteBuffer buf = ByteBuffer.allocate(1200);
        assertEquals(List.of(new StreamMeta(id, 0, 4, false)), s.writeStreamFrames(buf, 1200, true));
        assertEquals("0123", streamData(buf));
        assertEquals(List.of(new Frame.ResetStreamAt(id.value(), 7, 10, 4)), control(s, pending, new Retransmits()));
    }

    // ---------------------------------------------------------------------------------------
    // Receiving

    @Test
    void thePrefixIsReadBeforeTheReset() throws Exception {
        StreamsState s = receiver();
        Retransmits pending = new Retransmits();
        long credit = s.localMaxData;
        s.received(stream(0, "012", false), 3);
        assertFalse(s.receivedResetAt(new Frame.ResetStreamAt(0, 7, 10, 6)));
        assertEquals(RecvState.SIZE_KNOWN, s.recvState(S0), "section 5.3");
        assertEquals(10, s.dataRecvd, "the final size counts against connection flow control at once");
        assertEquals(-1, s.takeReset(S0, pending), "the reset is not reported before the prefix");
        Read r = read(s, true, pending);
        assertEquals("012", r.text());
        assertEquals(StreamException.Kind.BLOCKED, r.end(), "neither the end of the stream nor the reset");
        assertNotNull(s.recvState(S0));

        s.received(stream(3, "34567", false), 5);
        assertEquals(RecvState.DATA_RECVD, s.recvState(S0), "every byte below the Reliable Size arrived");
        assertEquals(10, s.dataRecvd);
        r = read(s, true, pending);
        assertEquals("345", r.text(), "nothing past the Reliable Size");
        assertEquals(StreamException.Kind.RESET, r.end());
        assertEquals(7, r.code());
        assertNull(s.recvState(S0), "released once the reset is read");
        assertEquals(credit + 10, s.localMaxData, "credit for the whole final size, read or not");
    }

    @Test
    void plainResetStreamLosesTheUnreadPrefix() throws Exception {
        // The behaviour RESET_STREAM_AT exists to avoid: RFC 9000 section 3.2 lets RESET_STREAM drop
        // data that arrived but was not read
        StreamsState s = receiver();
        Retransmits pending = new Retransmits();
        s.received(stream(0, "012345", false), 6);
        s.receivedReset(new Frame.ResetStream(0, 7, 10));
        Read r = read(s, true, pending);
        assertEquals("", r.text());
        assertEquals(StreamException.Kind.RESET, r.end());
    }

    @Test
    void theSmallestReliableSizeCounts() throws Exception {
        StreamsState s = receiver();
        Retransmits pending = new Retransmits();
        long credit = s.localMaxData;
        s.received(stream(0, "0123456789", false), 10);
        s.receivedResetAt(new Frame.ResetStreamAt(0, 7, 10, 8));
        s.receivedResetAt(new Frame.ResetStreamAt(0, 7, 10, 4));
        s.receivedResetAt(new Frame.ResetStreamAt(0, 7, 10, 9)); // section 5.2: an increase is ignored
        s.receivedResetAt(new Frame.ResetStreamAt(0, 7, 10, 4)); // a duplicate
        s.received(stream(0, "0123456789", false), 10); // a duplicate STREAM frame
        Read r = read(s, true, pending);
        assertEquals("0123", r.text());
        assertEquals(StreamException.Kind.RESET, r.end());
        assertEquals(credit + 10, s.localMaxData);
    }

    @Test
    void aReliableSizeAlreadyReadResetsAtOnce() throws Exception {
        StreamsState s = receiver();
        Retransmits pending = new Retransmits();
        s.received(stream(0, "012345", false), 6);
        assertEquals("012345", read(s, true, pending).text());
        s.receivedResetAt(new Frame.ResetStreamAt(0, 7, 10, 8));
        s.receivedResetAt(new Frame.ResetStreamAt(0, 7, 10, 5)); // now at most what was read
        assertEquals(RecvState.RESET_RECVD, s.recvState(S0));
        assertEquals(7, s.takeReset(S0, pending));
    }

    @Test
    void resetStreamAfterResetStreamAtDropsThePrefix() throws Exception {
        // Section 5.2: RESET_STREAM is a Reliable Size of 0
        StreamsState s = receiver();
        Retransmits pending = new Retransmits();
        long credit = s.localMaxData;
        s.received(stream(0, "012", false), 3);
        s.receivedResetAt(new Frame.ResetStreamAt(0, 7, 10, 6));
        s.receivedReset(new Frame.ResetStream(0, 7, 10));
        Read r = read(s, true, pending);
        assertEquals("", r.text());
        assertEquals(StreamException.Kind.RESET, r.end());
        assertEquals(credit + 10, s.localMaxData);
    }

    @Test
    void finAfterResetAtDeliversOnlyThePrefix() throws Exception {
        // Section 5.1: the RESET_STREAM_AT overtook the FIN; the reset still follows the prefix
        StreamsState s = receiver();
        Retransmits pending = new Retransmits();
        s.received(stream(0, "01234", false), 5);
        s.receivedResetAt(new Frame.ResetStreamAt(0, 7, 10, 7));
        s.received(stream(5, "56789", true), 5);
        Read r = read(s, true, pending);
        assertEquals("0123456", r.text());
        assertEquals(StreamException.Kind.RESET, r.end(), "not the end of the stream");
    }

    @Test
    void changedFinalSizeOrErrorCodeIsAConnectionError() throws Exception {
        Frame first = new Frame.ResetStreamAt(0, 7, 10, 6);
        Object[][] cases = {
            {stream(8, "0123", false), QuicException.FINAL_SIZE_ERROR}, // past the final size
            {stream(3, "34", true), QuicException.FINAL_SIZE_ERROR}, // a FIN elsewhere
            {new Frame.ResetStreamAt(0, 7, 11, 6), QuicException.FINAL_SIZE_ERROR},
            {new Frame.ResetStream(0, 7, 9), QuicException.FINAL_SIZE_ERROR},
            {new Frame.ResetStreamAt(0, 8, 10, 6), QuicException.STREAM_STATE_ERROR}, // section 5.2
            {new Frame.ResetStreamAt(0, 8, 10, 2), QuicException.STREAM_STATE_ERROR},
            {new Frame.ResetStream(0, 8, 10), QuicException.STREAM_STATE_ERROR},
        };
        for (Object[] c : cases) {
            StreamsState s = receiver();
            s.received(stream(0, "012", false), 3);
            s.receivedResetAt((Frame.ResetStreamAt) first);
            Frame next = (Frame) c[0];
            long got = code(() -> {
                switch (next) {
                    case Frame.Stream f -> s.received(f, f.data().remaining());
                    case Frame.ResetStreamAt f -> s.receivedResetAt(f);
                    case Frame.ResetStream f -> s.receivedReset(f);
                    default -> throw new AssertionError(next);
                }
            });
            assertEquals((long) c[1], got, next.toString());
        }
    }

    @Test
    void stoppingWhileThePrefixIsPendingReturnsAllCredit() throws Exception {
        StreamsState s = receiver();
        Retransmits pending = new Retransmits();
        long credit = s.localMaxData;
        s.received(stream(0, "012", false), 3);
        s.receivedResetAt(new Frame.ResetStreamAt(0, 7, 10, 6));
        s.stop(S0, 3, pending);
        assertEquals(List.of(new Frame.StopSending(0, 3)), pending.stopSending, "the sender may stop retransmitting");
        assertNull(s.recvState(S0));
        assertEquals(credit + 10, s.localMaxData);
        assertFalse(s.receivedResetAt(new Frame.ResetStreamAt(0, 7, 10, 6)));
        s.received(stream(3, "345", false), 3);
        assertEquals(10, s.dataRecvd);
    }

    @Test
    void unorderedReadsGetThePrefixThenTheReset() throws Exception {
        StreamsState s = receiver();
        Retransmits pending = new Retransmits();
        long credit = s.localMaxData;
        s.received(stream(5, "56789", false), 5);
        s.received(stream(0, "01", false), 2);
        s.receivedResetAt(new Frame.ResetStreamAt(0, 7, 12, 4));
        Read r = read(s, false, pending);
        assertEquals(7, r.data().length, "section 5: data past the Reliable Size may be delivered too");
        assertEquals(StreamException.Kind.BLOCKED, r.end(), "bytes 2 and 3 are missing");
        s.received(stream(2, "23", false), 2);
        r = read(s, false, pending);
        assertEquals("23", r.text());
        assertEquals(StreamException.Kind.RESET, r.end());
        assertEquals(credit + 12, s.localMaxData);
    }

    // ---------------------------------------------------------------------------------------
    // Between endpoints

    @Test
    void thePrefixSurvivesLossOfTheStreamFramesSentBeforeTheReset() throws Exception {
        Pair pair = advertisingServer();
        Connection client = pair.connect();
        Connection server = pair.serverConnection();
        byte[] data = bytes(1, 5000);
        StreamId s = client.openStream(Dir.BI);
        writeAll(client, s, data);
        pair.dropFromClient = d -> true;
        pair.driveClient(); // every STREAM frame is lost
        pair.dropFromClient = d -> false;
        assertTrue(client.resetStreamAt(s, 7, 3000));
        pair.drive();
        Read r = read(server, s);
        assertArrayEquals(Arrays.copyOf(data, 3000), r.data());
        assertEquals(StreamException.Kind.RESET, r.end());
        assertEquals(7, r.code());
        pair.drive();
        assertNull(client.streamsState().sendState(s), "the reset completed");
        assertFalse(client.isClosed(), String.valueOf(client.closeReason()));
        assertFalse(server.isClosed(), String.valueOf(server.closeReason()));
    }

    @Test
    void plainResetStreamLosesThePrefixUnderTheSameLoss() throws Exception {
        // The same exchange with RESET_STREAM: none of the prefix reaches the application
        Pair pair = advertisingServer();
        Connection client = pair.connect();
        Connection server = pair.serverConnection();
        byte[] data = bytes(1, 5000);
        StreamId s = client.openStream(Dir.BI);
        writeAll(client, s, data);
        pair.dropFromClient = d -> true;
        pair.driveClient();
        pair.dropFromClient = d -> false;
        client.resetStream(s, 7);
        pair.drive();
        Read r = read(server, s);
        assertEquals(0, r.data().length);
        assertEquals(StreamException.Kind.RESET, r.end());
    }

    @Test
    void aResetBeforeTheMissingPrefixIsNotTheEndOfTheStream() throws Exception {
        Pair pair = advertisingServer();
        Connection client = pair.connect();
        Connection server = pair.serverConnection();
        byte[] data = bytes(2, 1000);
        StreamId s = client.openStream(Dir.BI);
        writeAll(client, s, data);
        pair.dropFromClient = d -> true;
        pair.driveClient();
        pair.dropFromClient = d -> false;
        assertTrue(client.resetStreamAt(s, 9, 600));
        pair.driveUntil(() -> server.recvState(s) != null); // the RESET_STREAM_AT, before any data
        assertEquals(s, server.acceptStream(Dir.BI));
        assertEquals(RecvState.SIZE_KNOWN, server.recvState(s));
        Read early = read(server, s);
        assertEquals(0, early.data().length);
        assertEquals(StreamException.Kind.BLOCKED, early.end(), "no premature end of stream or reset");
        pair.drive();
        Read r = read(server, s);
        assertArrayEquals(Arrays.copyOf(data, 600), r.data());
        assertEquals(StreamException.Kind.RESET, r.end());
        assertEquals(9, r.code());
    }

    @Test
    void connectionCreditForAResetStreamIsItsFinalSize() throws Exception {
        Pair pair = advertisingServer();
        Connection client = pair.connect();
        Connection server = pair.serverConnection();
        StreamsState streams = server.streamsState();
        long credit = streams.localMaxData;
        byte[] data = bytes(3, 4000);
        StreamId s = client.openStream(Dir.BI);
        writeAll(client, s, data);
        pair.dropFromClient = d -> true;
        pair.driveClient(); // the receiver never gets bytes past the prefix
        pair.dropFromClient = d -> false;
        assertTrue(client.resetStreamAt(s, 7, 1500));
        pair.drive();
        assertEquals(4000, streams.dataRecvd, "the final size, not the bytes that arrived");
        Read r = read(server, s);
        assertEquals(1500, r.data().length);
        assertEquals(StreamException.Kind.RESET, r.end());
        assertEquals(credit + 4000, streams.localMaxData);
        pair.drive();
        assertFalse(server.isClosed(), String.valueOf(server.closeReason()));
    }

    @Test
    void aPeerThatDidNotAdvertiseItGetsResetStream() throws Exception {
        Pair pair = new Pair();
        Connection client = pair.connect();
        Connection server = pair.serverConnection();
        StreamId s = client.openStream(Dir.BI);
        writeAll(client, s, DATA);
        pair.drive();
        assertFalse(client.resetStreamAt(s, 7, 4), "section 3");
        pair.drive();
        assertFalse(server.isClosed(), "no RESET_STREAM_AT went to a peer that would reject it");
        Read r = read(server, s);
        assertEquals(StreamException.Kind.RESET, r.end());
        assertEquals(7, r.code());
    }

    @Test
    void stopSendingWhileThePrefixIsInFlightEndsTheStreamOnBothSides() throws Exception {
        Pair pair = advertisingServer();
        Connection client = pair.connect();
        Connection server = pair.serverConnection();
        long credit = server.streamsState().localMaxData;
        StreamId s = client.openStream(Dir.BI);
        writeAll(client, s, bytes(4, 3000));
        pair.dropFromClient = d -> true;
        pair.driveClient();
        pair.dropFromClient = d -> false;
        assertTrue(client.resetStreamAt(s, 7, 2000));
        pair.driveUntil(() -> server.recvState(s) != null);
        assertEquals(RecvState.SIZE_KNOWN, server.recvState(s));
        server.stopSending(s, 5);
        pair.drive();
        assertNull(server.recvState(s));
        assertNull(client.streamsState().sendState(s), "the prefix and reset were acknowledged");
        assertEquals(credit + 3000, server.streamsState().localMaxData);
        assertFalse(client.isClosed(), String.valueOf(client.closeReason()));
        assertFalse(server.isClosed(), String.valueOf(server.closeReason()));
    }

    @Test
    void prefixesSurviveLossReorderingAndDuplication() throws Exception {
        for (long seed = 1; seed <= 16; seed++) {
            Pair pair = Pair.seeded(seed, advertising());
            Connection client = pair.connect(pair.client(advertising()));
            Connection server = pair.serverConnection();
            assertTrue(client.isEstablished(), "seed " + seed);
            Random random = new Random(seed);
            pair.lossRate = 0.15;
            pair.reorderRate = 0.2;
            pair.duplicateRate = 0.2;
            byte[] data = bytes(seed, 1 + random.nextInt(30_000));
            StreamId s = client.openStream(Dir.BI);
            writeAll(client, s, data);
            pair.driveBounded(random.nextInt(30));
            long reliable = random.nextInt(data.length + 1);
            assertEquals(reliable > 0, client.resetStreamAt(s, 9, reliable), "seed " + seed);
            if (reliable > 0 && random.nextBoolean()) {
                reliable /= 2;
                client.resetStreamAt(s, 9, reliable);
            }
            // The receiver reads while frames arrive, so it may read past a Reliable Size it has
            // not seen yet; it must never stop short of it
            pair.driveUntil(() -> server.recvState(s) != null);
            ByteArrayOutputStream got = new ByteArrayOutputStream();
            Read r = read(server, s, got);
            while (r.end() == StreamException.Kind.BLOCKED && pair.step()) {
                r = read(server, s, got);
            }
            r = r.end() == StreamException.Kind.BLOCKED ? read(server, s, got) : r;
            assertEquals(StreamException.Kind.RESET, r.end(), "seed " + seed);
            assertEquals(9, r.code(), "seed " + seed);
            assertTrue(r.data().length >= reliable, "seed " + seed + ": " + r.data().length + " < " + reliable);
            assertArrayEquals(Arrays.copyOf(data, r.data().length), r.data(), "seed " + seed);
            pair.drive();
            assertNull(client.streamsState().sendState(s), "seed " + seed + ": the reset completed");
            assertFalse(client.isClosed(), "seed " + seed + ": " + client.closeReason());
            assertFalse(server.isClosed(), "seed " + seed + ": " + server.closeReason());
        }
    }
}

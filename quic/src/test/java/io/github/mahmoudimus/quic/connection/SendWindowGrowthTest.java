package io.github.mahmoudimus.quic.connection;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.mahmoudimus.quic.SendWindowBudget;
import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

/**
 * The send window that grows with the congestion window, at the expense of a budget: what a peer that acknowledges
 * nothing, or too much, has buffered for it, and what an honest one far away loses. On the in-memory pair's clock.
 */
class SendWindowGrowthTest {

    private static final int LEAST = 64 * 1024;
    private static final int MOST = 10_000_000;
    private static final long MS = 1_000_000L;

    /** Lets a connection hold up to {@code most} bytes, and knows what it holds. */
    private static final class Budget implements SendWindowBudget {
        long most;
        long streams;
        long datagrams;
        /** How often more was wanted. */
        int asked;

        Budget(long most) {
            this.most = most;
        }

        @Override
        public long hold(long stream, long held, long wanted) {
            assertEquals(stream == DATAGRAMS ? datagrams : streams, held);
            if (wanted > held) asked++;
            long may = Math.max(0, Math.min(wanted, most - (stream == DATAGRAMS ? streams : datagrams)));
            if (stream == DATAGRAMS) datagrams = Math.max(held, may);
            else streams = Math.max(held, may);
            return may;
        }

        @Override
        public void give(long stream, long bytes) {
            assertTrue(bytes > 0 && bytes <= (stream == DATAGRAMS ? datagrams : streams), bytes + " given back");
            if (stream == DATAGRAMS) datagrams -= bytes;
            else streams -= bytes;
        }
    }

    private static TransportConfig transport(long sendWindow, TransportConfig.CongestionControl control) {
        return TransportConfig.builder().congestionControl(control).streamReceiveWindow(64 << 20).receiveWindow(256 << 20)
                .sendWindow(sendWindow).build();
    }

    private final Pair pair = Pair.seeded(3, transport(LEAST, TransportConfig.CongestionControl.CUBIC));
    private Connection client;
    private Connection server;

    /** Connects a client far away, with the server's window growing by {@code budget}, unless that is null. */
    private void connect(Pair pair, Budget budget) {
        pair.latency = 50 * MS;
        client = pair.connect(pair.client(transport(LEAST, TransportConfig.CongestionControl.CUBIC)));
        server = pair.serverConnection();
        pair.drive();
        Pair.drainEvents(client);
        Pair.drainEvents(server);
        if (budget != null) server.growSendWindow(MOST, budget);
    }

    /** Writes of {@code left} bytes to {@code s} what is let in; returns how many are left. */
    private long write(StreamId s, long left) throws StreamException {
        while (left > 0) {
            try {
                left -= server.write(s, ByteBuffer.allocate((int) Math.min(left, 16_384)));
            } catch (StreamException e) {
                assertEquals(StreamException.Kind.BLOCKED, e.kind());
                break;
            }
        }
        return left;
    }

    /** Has the client read all there is of {@code s}. */
    private void read(StreamId s) {
        ByteBuffer b = ByteBuffer.allocate(1 << 20);
        try {
            while (client.read(s, b.clear()) >= 0) { }
        } catch (StreamException e) {
            // no more now, or not there yet
        }
    }

    /** No more is buffered than is held, but for each stream's little. */
    private void assertHeld(Budget budget) {
        assertEquals(budget.streams, server.sendWindowHeld());
        assertTrue(server.streams().sendWindow() <= LEAST + budget.streams);
        assertTrue(server.streams().bufferedData <= LEAST + budget.streams + Connection.STREAM_RESERVE,
                server.streams().bufferedData + " buffered, " + budget.streams + " held");
    }

    /** Sends {@code bytes} on a new stream, to its last acknowledgement; returns the milliseconds that took. */
    private long send(Pair pair, long bytes, Budget budget) throws Exception {
        StreamId s = server.openStream(Dir.UNI);
        long start = pair.time;
        long left = bytes;
        while (true) {
            left = write(s, left);
            if (left == 0) break;
            assertTrue(pair.step(), "stalled with " + left + " left");
            read(s);
            if (budget != null) assertHeld(budget);
        }
        server.finish(s);
        while (server.streams().bufferedData > 0) {
            assertTrue(pair.step() || server.streams().bufferedData == 0, "never acknowledged");
            read(s);
        }
        return (pair.time - start) / MS;
    }

    /** It may grant all it likes. */
    @Test
    void aPeerThatAcknowledgesNothingHasTheLeastBuffered() throws Exception {
        Budget budget = new Budget(Long.MAX_VALUE / 2);
        connect(pair, budget);
        pair.dropFromClient = d -> true;
        List<StreamId> streams = new ArrayList<>();
        for (int i = 0; i < 4; i++) streams.add(server.openStream(Dir.UNI));
        long left = 4L * MOST;
        for (int i = 0; i < 2000; i++) {
            for (StreamId s : streams) left -= MOST - write(s, MOST);
            if (!pair.step()) break;
        }
        assertEquals(0, budget.asked);
        assertTrue(4L * MOST - left <= LEAST + 4 * Connection.STREAM_RESERVE, "" + (4L * MOST - left));
    }

    /** Has the server send without end on {@code s} until its window has grown to {@code window}. */
    private void growTo(StreamId s, long window) throws Exception {
        for (long until = pair.time + 60_000 * MS; server.streams().sendWindow() < window; ) {
            assertTrue(pair.time < until, "a window of " + server.streams().sendWindow() + " after a minute");
            write(s, MOST);
            assertTrue(pair.step());
            read(s);
        }
    }

    /** One that acknowledged much before has what is held for it, until the connection ends; then nothing is taken again. */
    @Test
    void allIsGivenBackAsTheConnectionEnds() throws Exception {
        Budget budget = new Budget(Long.MAX_VALUE / 2);
        connect(pair, budget);
        StreamId s = server.openStream(Dir.BI);
        growTo(s, 2_000_000);
        pair.dropFromClient = d -> true;
        long window = server.streams().sendWindow();
        assertEquals(window - LEAST, budget.streams);
        write(s, MOST);
        assertEquals(window, server.streams().sendWindow());
        for (int i = 0; i < 200; i++) server.sendDatagram(ByteBuffer.allocate(1000));
        assertTrue(budget.datagrams > 0);
        server.endSendWindow();
        assertEquals(0, budget.streams + budget.datagrams);
        assertEquals(LEAST, server.streams().sendWindow());
        server.endSendWindow();
        server.growSendWindow(MOST, budget);
        for (int i = 0; i < 200; i++) server.sendDatagram(ByteBuffer.allocate(1000));
        assertEquals(0, budget.streams + budget.datagrams);
    }

    /** Whom to give back what the first gave? */
    @Test
    void thereIsOneBudget() throws Exception {
        connect(pair, new Budget(0));
        Budget budget = new Budget(Long.MAX_VALUE / 2);
        server.growSendWindow(MOST, budget);
        StreamId s = server.openStream(Dir.BI);
        growTo(s, 1_000_000);
        assertThrows(IllegalStateException.class, () -> server.growSendWindow(MOST, new Budget(0)));
        assertEquals(server.streams().sendWindow() - LEAST, budget.streams);
    }

    /** What others need is given back as it is acknowledged; and so is what a smaller congestion window does not. */
    @Test
    void theWindowBecomesSmaller() throws Exception {
        Budget budget = new Budget(Long.MAX_VALUE / 2);
        connect(pair, budget);
        StreamId s = server.openStream(Dir.BI);
        growTo(s, 3_000_000);
        budget.most = 1_000_000;
        for (long until = pair.time + 1000 * MS; pair.time < until; ) {
            write(s, MOST);
            assertTrue(pair.step());
            read(s);
            assertHeld(budget);
        }
        assertEquals(LEAST + 1_000_000, server.streams().sendWindow());
        assertEquals(1_000_000, budget.streams);

        budget.most = Long.MAX_VALUE / 2;
        growTo(s, 3_000_000);
        long before = server.streams().sendWindow();
        pair.lossRate = 0.02;
        for (long until = pair.time + 3000 * MS; pair.time < until; ) {
            write(s, MOST);
            assertTrue(pair.step());
            read(s);
        }
        long now = server.streams().sendWindow();
        assertTrue(now < before / 2, before + " before, now " + now + ", congestion window " + server.congestionWindow());
    }

    /** With no request open and all acknowledged, the room is others'; the next answer has it again without a round trip. */
    @Test
    void anIdleConnectionGivesBack() throws Exception {
        Budget budget = new Budget(Long.MAX_VALUE / 2);
        connect(pair, budget);
        send(pair, 20_000_000, budget);
        assertEquals(0, budget.streams);
        assertEquals(LEAST, server.streams().sendWindow());
        write(server.openStream(Dir.UNI), 1_000_000);
        assertTrue(server.streams().bufferedData >= 1_000_000, "" + server.streams().bufferedData);
    }

    /** Without room it takes longer, and that is all. */
    @Test
    void withoutRoomItIsSlower() throws Exception {
        Budget none = new Budget(0);
        connect(pair, none);
        send(pair, 2_000_000, none);
        assertEquals(0, none.streams);
        // (64 KB for a round trip of 100 ms, and no more often than that.)
        assertTrue(none.asked > 0 && none.asked <= 40, none.asked + " times asked");
    }

    /** A download that fills the window keeps no other stream's few bytes waiting. */
    @Test
    void aFullWindowLeavesEachStreamALittle() throws Exception {
        connect(pair, new Budget(0));
        write(server.openStream(Dir.UNI), MOST);
        StreamId small = server.openStream(Dir.UNI);
        assertEquals(1000, write(small, Connection.STREAM_RESERVE + 1000));
        assertEquals(10, write(small, 10));
    }

    /** Who waits to write learns of its own little room, though others keep the window full. */
    @Test
    void aStreamBesideAFullWindowGoesOn() throws Exception {
        connect(pair, new Budget(0));
        StreamId big = server.openStream(Dir.UNI);
        write(big, MOST);
        StreamId small = server.openStream(Dir.UNI);
        long left = write(small, 5 * Connection.STREAM_RESERVE);
        assertEquals(4 * Connection.STREAM_RESERVE, left);
        int woken = 0;
        for (long until = pair.time + 2000 * MS; left > 0 && pair.time < until; ) {
            assertTrue(pair.step());
            // (It has more than anybody takes, and is quicker.)
            write(big, MOST);
            read(big);
            for (ConnectionEvent e; (e = server.pollEvent()) != null; ) {
                if (e instanceof ConnectionEvent.Stream st && st.event() instanceof StreamEvent.Writable w && w.id().equals(small)) {
                    woken++;
                    left = write(small, left);
                }
            }
            write(big, MOST);
        }
        assertEquals(0, left, woken + " times woken");
    }

    /** Datagrams that wait beyond some are the budget's until they are sent, whether or not they arrive. */
    @Test
    void datagramsTakeWhatTheyNeed() throws Exception {
        Budget budget = new Budget(Long.MAX_VALUE / 2);
        connect(pair, budget);
        for (int i = 0; i < 60; i++) server.sendDatagram(ByteBuffer.allocate(1000));
        assertEquals(0, budget.asked);
        for (int i = 0; i < 840; i++) server.sendDatagram(ByteBuffer.allocate(1000));
        long waits = 900 * 1032;
        assertTrue(budget.datagrams >= waits - Connection.DATAGRAMS_FREE && budget.datagrams < waits, budget.datagrams + " held");
        // A queue that never empties gives back what it does not need.
        while (budget.datagrams > 200_000) assertTrue(pair.step());
        server.sendDatagram(ByteBuffer.allocate(1000));
        assertTrue(budget.datagrams <= 200_000 && budget.datagrams > 0, budget.datagrams + " held");
        pair.drive();
        int got = 0;
        while (client.receiveDatagram() != null) got++;
        assertEquals(901, got);
        assertEquals(0, budget.datagrams);

        for (int i = 0; i < 80; i++) server.sendDatagram(ByteBuffer.allocate(1000));
        assertTrue(budget.datagrams > 0);
        pair.dropFromServer = d -> true;
        pair.dropFromClient = d -> true;
        pair.driveBounded(50);
        assertEquals(0, budget.datagrams, "sent, though not acknowledged");
    }

    @Test
    void withoutRoomFewerDatagramsWait() throws Exception {
        Budget none = new Budget(0);
        connect(pair, none);
        for (int i = 0; i < 2000; i++) server.sendDatagram(ByteBuffer.allocate(1000));
        assertEquals(1, none.asked);
        pair.drive();
        int got = 0;
        while (client.receiveDatagram() != null) got++;
        assertTrue(got > 50 && got <= Connection.DATAGRAMS_FREE / 1000, got + " arrived");
    }

    /** A peer that acknowledges packets which were never sent gets no window but the end of the connection. */
    @Test
    void anAcknowledgementOfWhatWasNotSentEndsIt() throws Exception {
        Budget budget = new Budget(Long.MAX_VALUE / 2);
        connect(pair, budget);
        PacketSpace space = server.recovery().space(SpaceId.DATA);
        long next = space.nextPacketNumber;
        io.github.mahmoudimus.quic.QuicException e = org.junit.jupiter.api.Assertions.assertThrows(
                io.github.mahmoudimus.quic.QuicException.class, () -> server.recovery().onAckReceived(pair.time, SpaceId.DATA,
                        new io.github.mahmoudimus.quic.frame.Frame.Ack(List.of(new io.github.mahmoudimus.quic.frame.Frame.AckRange(0, next)), 0, null),
                        Recovery.Listener.forStreams(server.streams())));
        assertEquals(io.github.mahmoudimus.quic.QuicException.PROTOCOL_VIOLATION, e.code());
        assertEquals(0, budget.asked);
    }

    /** The work of a download whose writers, as threads do, write when they are told that they may, and not before. */
    private record Work(long steps, long datagrams, long wakes, long vain, long asked, long millis) {}

    private Work work(TransportConfig.CongestionControl control, boolean growing, int streams, long latency, long each) throws Exception {
        Pair pair = Pair.seeded(3, transport(growing ? LEAST : MOST, control));
        pair.bandwidth = 100_000_000;
        pair.queueLimit = 10_000_000;
        Budget budget = growing ? new Budget(Long.MAX_VALUE / 2) : null;
        connect(pair, budget);
        pair.latency = latency;
        java.util.Map<StreamId, Long> left = new java.util.LinkedHashMap<>();
        long start = pair.time;
        long datagrams = pair.datagramsFromServer;
        for (int i = 0; i < streams; i++) {
            StreamId s = server.openStream(Dir.UNI);
            left.put(s, write(s, each));
        }
        long steps = 0;
        long wakes = 0;
        long vain = 0;
        // (To the last acknowledgement: a fixed window takes all at once.)
        while (server.streams().bufferedData > 0 || left.values().stream().anyMatch(n -> n > 0)) {
            assertTrue(pair.step() || server.streams().bufferedData == 0, "stalled");
            steps++;
            for (StreamId s : left.keySet()) read(s);
            for (ConnectionEvent e; (e = server.pollEvent()) != null; ) {
                if (!(e instanceof ConnectionEvent.Stream st) || !(st.event() instanceof StreamEvent.Writable w)) continue;
                Long before = left.get(w.id());
                if (before == null || before == 0) continue;
                wakes++;
                long now = write(w.id(), before);
                if (now == before) vain++;
                left.put(w.id(), now);
            }
        }
        return new Work(steps, pair.datagramsFromServer - datagrams, wakes, vain, budget == null ? 0 : budget.asked, (pair.time - start) / MS);
    }

    /** No writer is woken in vain, nor the budget asked for each packet; near and far, for one stream and many. */
    @ParameterizedTest
    @EnumSource
    void itTakesLittleMoreWork(TransportConfig.CongestionControl control) throws Exception {
        for (long latency : new long[] {MS / 10, 50 * MS}) {
            for (int streams : new int[] {1, 8}) {
                Work fixed = work(control, false, streams, latency, 5_000_000 / streams);
                Work growing = work(control, true, streams, latency, 5_000_000 / streams);
                String both = control + ", " + latency / 1e6 + " ms, " + streams + " streams: fixed " + fixed + ", growing " + growing;
                assertEquals(0, growing.vain(), both);
                assertTrue(growing.asked() <= 50, both);
                assertTrue(growing.steps() <= fixed.steps() * 1.1 && growing.datagrams() <= fixed.datagrams() * 1.05, both);
                assertTrue(growing.millis() <= fixed.millis() * 1.05, both);
            }
        }
    }

    /** 100 ms away at 800 Mbit/s: as fast as with the largest window from the start. */
    @ParameterizedTest
    @EnumSource
    void farAwayNothingIsLost(TransportConfig.CongestionControl control) throws Exception {
        long[] took = new long[2];
        for (int i = 0; i < 2; i++) {
            Pair pair = Pair.seeded(3, transport(i == 0 ? MOST : LEAST, control));
            pair.bandwidth = 100_000_000;
            pair.queueLimit = 10_000_000;
            Budget budget = i == 0 ? null : new Budget(Long.MAX_VALUE / 2);
            connect(pair, budget);
            took[i] = send(pair, 50_000_000, budget);
        }
        assertTrue(took[1] <= took[0] * 1.02, "fixed " + took[0] + " ms, growing " + took[1] + " ms");
    }
}

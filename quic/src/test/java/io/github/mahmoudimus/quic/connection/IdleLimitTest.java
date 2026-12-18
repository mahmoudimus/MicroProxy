package io.github.mahmoudimus.quic.connection;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.mahmoudimus.quic.VarInt;
import io.github.mahmoudimus.quic.params.TransportParameterProfile;
import io.github.mahmoudimus.quic.QuicClient;
import io.github.mahmoudimus.quic.QuicConnection;
import io.github.mahmoudimus.quic.QuicServer;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/** {@link Connection#limitIdleTimeout}: one side shortens the negotiated idle timeout (RFC 9000 section 10.1). */
class IdleLimitTest {

    private static final long SECOND = 1_000_000_000L;
    private static final long CODE = 0x100;
    /** When the client acknowledges a lone packet: the last packet of an exchange. */
    private static final long ACK_DELAY = 25_000_000L;

    private Pair pair;
    private Connection client;
    private Connection server;
    /** When the connection became idle. */
    private long idleSince;

    private void connect(Duration timeout) {
        TransportConfig transport = TransportConfig.builder().maxIdleTimeout(timeout).build();
        // Seeded: a packet number skipped at random is acknowledged at once, without the delay.
        pair = Pair.seeded(1, transport);
        client = pair.connect(pair.client(transport));
        server = pair.serverConnection();
        idleSince = pair.time;
        Pair.drainEvents(client);
        Pair.drainEvents(server);
    }

    /** Lets time pass until {@code until}, or the server's connection closes: returns when that was, or -1. */
    private long run(long until) {
        while (true) {
            while (pair.client.inbound.size() + pair.server.inbound.size() > 0 | drive()) {
                // datagrams on their way
            }
            if (server.isClosed()) return pair.time;
            long next = Math.min(pair.client.nextWakeup(), pair.server.nextWakeup());
            if (next > until) {
                pair.time = until;
                drive();
                return server.isClosed() ? until : -1;
            }
            pair.time = Math.max(pair.time, next);
        }
    }

    /** Whether either side sent something. */
    private boolean drive() {
        long sent = pair.datagramsFromClient + pair.datagramsFromServer;
        pair.driveClient();
        pair.driveServer();
        return pair.datagramsFromClient + pair.datagramsFromServer > sent;
    }

    private void read(StreamId id) throws StreamException {
        ByteBuffer buffer = ByteBuffer.allocate(100);
        while (server.read(id, buffer) >= 0) {
            // to the end
        }
    }

    private static ConnectionError lost(Connection c) {
        ConnectionEvent.ConnectionLost lost = Pair.nextEvent(c, ConnectionEvent.ConnectionLost.class);
        return lost == null ? null : lost.reason();
    }

    @Test
    void thePeerIsToldWhenTheLimitEndsTheConnection() {
        connect(Duration.ofSeconds(30));
        server.limitIdleTimeout(5 * SECOND, CODE, "idle");
        assertEquals(idleSince + 5 * SECOND, run(idleSince + 60 * SECOND));
        pair.driveClient();
        assertEquals(new ConnectionError(ConnectionError.Kind.APPLICATION_CLOSED, CODE, 0, "idle"), lost(client));
        assertEquals(ConnectionError.Kind.TIMED_OUT, lost(server).kind());
        assertEquals(30 * SECOND, server.idleTimeout(), "what was negotiated");
    }

    @Test
    void theTimeoutNegotiatedStillEndsItSilently() {
        connect(Duration.ofSeconds(30));
        server.limitIdleTimeout(40 * SECOND, CODE, "idle");
        long sent = pair.datagramsFromServer;
        assertEquals(idleSince + 30 * SECOND, run(idleSince + 60 * SECOND));
        assertEquals(sent, pair.datagramsFromServer);
        assertEquals(ConnectionError.Kind.TIMED_OUT, lost(server).kind());
        assertEquals(ConnectionError.Kind.TIMED_OUT, lost(client).kind());
    }

    @Test
    void aConnectionIdleForLongerAlreadyClosesAtOnce() {
        connect(Duration.ofSeconds(30));
        assertEquals(-1, run(idleSince + 20 * SECOND));
        server.limitIdleTimeout(5 * SECOND, CODE, "idle");
        assertEquals(idleSince + 20 * SECOND, run(idleSince + 60 * SECOND));
        pair.driveClient();
        assertEquals(ConnectionError.Kind.APPLICATION_CLOSED, lost(client).kind());
    }

    @Test
    void nobodyIsToldOfAConnectionBothHaveForgotten() {
        connect(Duration.ofSeconds(30));
        long sent = pair.datagramsFromServer;
        server.limitIdleTimeout(5 * SECOND, CODE, "idle");
        pair.time = idleSince + 31 * SECOND; // the server did not run in between
        pair.driveServer();
        assertTrue(server.isClosed());
        assertEquals(sent, pair.datagramsFromServer);
        assertEquals(ConnectionError.Kind.TIMED_OUT, lost(server).kind());
    }

    @Test
    void withoutTheLimitTheFullTimeoutCountsAgain() {
        connect(Duration.ofSeconds(30));
        server.limitIdleTimeout(5 * SECOND, CODE, "idle");
        assertEquals(-1, run(idleSince + 4 * SECOND));
        server.limitIdleTimeout(0, 0, "");
        assertEquals(idleSince + 30 * SECOND, server.timers().get(Timer.IDLE));
        assertEquals(idleSince + 30 * SECOND, run(idleSince + 60 * SECOND));
        assertEquals(ConnectionError.Kind.TIMED_OUT, lost(client).kind());
    }

    @Test
    void aPacketFromThePeerStartsTheTimeAgain() {
        connect(Duration.ofSeconds(30));
        server.limitIdleTimeout(5 * SECOND, CODE, "idle");
        assertEquals(-1, run(idleSince + 4 * SECOND));
        client.ping();
        assertEquals(idleSince + 9 * SECOND, run(idleSince + 60 * SECOND));
    }

    @Test
    void threeProbeTimeoutsAreTheLeast() {
        connect(Duration.ofSeconds(30));
        server.limitIdleTimeout(1, CODE, "idle");
        long least = 3 * server.recovery().pto(SpaceId.DATA);
        assertTrue(least > 1_000_000, "a timeout of " + least + " ns");
        assertEquals(idleSince + least, run(idleSince + 60 * SECOND));
    }

    @Test
    void aStreamOfThePeersKeepsTheFullTimeout() throws Exception {
        connect(Duration.ofSeconds(30));
        server.limitIdleTimeout(5 * SECOND, CODE, "idle");
        StreamId id = client.openStream(Dir.BI);
        client.write(id, ByteBuffer.wrap(new byte[10]));
        client.finish(id);
        assertEquals(-1, run(idleSince + 4 * SECOND));
        assertEquals(1, server.streamsState().remoteOpenStreams(Dir.BI));
        // Nothing for 24 seconds, and the answer then.
        assertEquals(-1, run(idleSince + 28 * SECOND));
        assertNull(lost(server));
        assertFalse(client.isClosed());

        read(id);
        server.finish(id);
        assertEquals(idleSince + 33 * SECOND + ACK_DELAY, run(idleSince + 100 * SECOND));
        assertEquals(0, server.streamsState().remoteOpenStreams(Dir.BI));
        pair.driveClient();
        assertEquals(CODE, lost(client).code());
    }

    /** The timer was set before the packet's frames were read. */
    @Test
    void aStreamThatOpenedInTheMeantimeKeepsTheConnection() throws Exception {
        connect(Duration.ofSeconds(30));
        server.limitIdleTimeout(5 * SECOND, CODE, "idle");
        StreamId id = client.openStream(Dir.BI);
        client.write(id, ByteBuffer.wrap(new byte[10]));
        pair.driveClient();
        pair.driveServer();
        server.handleTimeout(idleSince + 6 * SECOND);
        assertFalse(server.isClosed());
        assertEquals(idleSince + 30 * SECOND, server.timers().get(Timer.IDLE));
    }

    @Test
    void withoutTheLimitNothingEndsAConnectionThatNegotiatedNoTimeout() throws Exception {
        connect(Duration.ZERO);
        server.limitIdleTimeout(5 * SECOND, CODE, "idle");
        assertTrue(server.timers().isSet(Timer.IDLE));
        server.limitIdleTimeout(0, 0, "");
        assertFalse(server.timers().isSet(Timer.IDLE));
        server.handleTimeout(idleSince + 100 * SECOND);
        assertFalse(server.isClosed());
    }

    @Test
    void aLimitWithoutANegotiatedTimeout() throws Exception {
        connect(Duration.ZERO);
        StreamId id = client.openStream(Dir.BI);
        client.finish(id);
        server.limitIdleTimeout(5 * SECOND, CODE, "idle");
        assertFalse(client.timers().isSet(Timer.IDLE));
        assertEquals(-1, run(idleSince + 100 * SECOND), "the stream is open");
        assertFalse(server.timers().isSet(Timer.IDLE));
        read(id);
        server.finish(id);
        assertEquals(idleSince + 105 * SECOND + ACK_DELAY, run(idleSince + 1000 * SECOND));
        pair.driveClient();
        assertEquals(ConnectionError.Kind.APPLICATION_CLOSED, lost(client).kind());
    }

    /** A limit or a timeout past the end of the clock is one that never ends the connection, not one that is over. */
    @Test
    void theLongestTimesAreNotOver() {
        Duration longest = Duration.ofNanos(Long.MAX_VALUE);
        connect(Duration.ZERO);
        server.limitIdleTimeout(Long.MAX_VALUE, CODE, "idle");
        assertEquals(-1, run(idleSince + 1000 * SECOND));
        connect(longest);
        assertEquals(-1, run(idleSince + 1000 * SECOND));
        TransportConfig ours = TransportConfig.builder().maxIdleTimeout(longest).build();
        pair = new Pair(EndpointConfig.defaults(), Pair.serverConfig(ours), EndpointConfig.defaults());
        client = pair.connect(Pair.clientConfig(TransportConfig.builder().maxIdleTimeout(Duration.ZERO).build()));
        server = pair.serverConnection();
        idleSince = pair.time;
        Pair.drainEvents(server);
        assertEquals(-1, run(idleSince + 1000 * SECOND));
        server.limitIdleTimeout(5 * SECOND, CODE, "idle");
        assertEquals(idleSince + 1000 * SECOND, run(idleSince + 2000 * SECOND));
    }

    /** Durations past what nanoseconds a long counts. */
    @Test
    void theLongestDurationsAreTaken() throws Exception {
        connect(Duration.ofSeconds(Long.MAX_VALUE));
        assertEquals(-1, run(idleSince + 1000 * SECOND));
        TransportConfig transport = TransportConfig.builder().maxIdleTimeout(Duration.ofSeconds(Long.MAX_VALUE)).build();
        try (QuicServer s = QuicServer.bind(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0),
                        Pair.serverConfig(transport));
                QuicClient c = QuicClient.create(Pair.clientConfig(transport));
                QuicConnection connection = c.connect(s.localAddress(), "localhost", Duration.ofSeconds(10))) {
            connection.limitIdleTimeout(Duration.ofSeconds(Long.MAX_VALUE), CODE, "idle");
            assertTrue(connection.isOpen());
        }
    }

    /** An initial RTT as long as is accepted: three PTOs are past what a long counts, not before the idle time. */
    @Test
    void aVeryLongInitialRttDoesNotShortenTheIdleTime() {
        TransportConfig transport = TransportConfig.builder().maxIdleTimeout(Duration.ofSeconds(30))
                .initialRtt(Duration.ofNanos(1L << 60)).build();
        pair = Pair.seeded(1, transport);
        pair.dropFromClient = d -> true;
        client = pair.beginConnect(pair.client(transport));
        pair.driveClient();
        pair.time += 60 * SECOND;
        pair.driveClient();
        assertFalse(client.isClosed());
    }

    /** Nor does a local limit of the idle time cut it below three PTOs. */
    @Test
    void aVeryLongInitialRttOutlastsTheIdleLimit() {
        TransportConfig transport = TransportConfig.builder().maxIdleTimeout(Duration.ofSeconds(30))
                .initialRtt(Duration.ofNanos(1L << 60)).build();
        pair = Pair.seeded(1, transport);
        pair.dropFromClient = d -> true;
        client = pair.beginConnect(pair.client(transport));
        client.limitIdleTimeout(5 * SECOND, CODE, "idle");
        pair.driveClient();
        pair.time += 40 * SECOND;
        pair.driveClient();
        assertFalse(client.isClosed());
    }

    /** And closing lasts three PTOs. */
    @Test
    void aVeryLongInitialRttKeepsTheConnectionClosing() {
        TransportConfig transport = TransportConfig.builder().initialRtt(Duration.ofNanos(1L << 60)).build();
        pair = Pair.seeded(1, transport);
        pair.dropFromClient = d -> true;
        client = pair.beginConnect(pair.client(transport));
        pair.driveClient();
        client.close(pair.time, 42, "whee");
        pair.driveClient();
        pair.time += SECOND;
        pair.driveClient();
        assertTrue(client.isClosed());
        assertFalse(client.isDrained());
    }

    /** The nanoseconds of a duration, as near as a long comes. */
    @Test
    void durationsInNanoseconds() {
        assertEquals(9_223_372_036_000_000_000L, Connection.nanos(Duration.ofSeconds(9_223_372_036L)));
        assertEquals(Long.MAX_VALUE, Connection.nanos(Duration.ofSeconds(9_223_372_037L)));
        assertEquals(Long.MIN_VALUE, Connection.nanos(Duration.ofSeconds(-9_223_372_037L)));
        assertEquals(-5, Connection.nanos(Duration.ofNanos(-5)));
    }

    /** A clock may start anywhere: one near the end of a long, as the idle time is added to it. */
    @Test
    void aClockNearItsEndDoesNotEndTheConnection() {
        TransportConfig transport = TransportConfig.builder().maxIdleTimeout(Duration.ofSeconds(30)).build();
        pair = Pair.seeded(1, transport);
        pair.time = Long.MAX_VALUE - 20 * SECOND;
        client = pair.connect(pair.client(transport));
        server = pair.serverConnection();
        idleSince = pair.time;
        Pair.drainEvents(client);
        Pair.drainEvents(server);
        assertEquals(-1, run(Long.MAX_VALUE - SECOND));
    }

    /** The peer's max_idle_timeout is in milliseconds and may be up to 2^62 - 1: more than nanoseconds are counted to. */
    @ParameterizedTest
    @ValueSource(longs = {Long.MAX_VALUE / 1_000_000 + 1, 1L << 58, 1L << 61, (1L << 62) - 1})
    void thePeersTimeoutDoesNotUndoOurs(long millis) {
        ByteBuffer value = ByteBuffer.allocate(8);
        VarInt.write(value, millis);
        TransportParameterProfile hostile = new TransportParameterProfile("long", List.of(0x1L, 0x3L, 0x4L, 0x5L, 0x6L, 0x7L,
                0x8L, 0x9L, 0xfL), false, Map.of(0x1L, value.array()));
        for (int ours : new int[] {30, 0}) {
            TransportConfig transport = TransportConfig.builder().maxIdleTimeout(Duration.ofSeconds(ours)).build();
            pair = new Pair(EndpointConfig.defaults(), Pair.serverConfig(transport), EndpointConfig.defaults());
            client = pair.connect(ClientConfig.builder(Pair.clientTls()).transport(transport)
                    .transportParameterProfile(hostile).build());
            server = pair.serverConnection();
            idleSince = pair.time;
            Pair.drainEvents(server);
            if (ours == 0) {
                assertEquals(-1, run(idleSince + 1000 * SECOND));
                continue;
            }
            assertEquals(30 * SECOND, server.idleTimeout());
            long end = run(idleSince + 1000 * SECOND);
            assertTrue(end > 0 && end <= idleSince + 31 * SECOND, "closed at " + end);
            assertEquals(ConnectionError.Kind.TIMED_OUT, lost(server).kind());
        }
    }

    @Test
    void aClosedConnectionStaysAsItIs() {
        connect(Duration.ofSeconds(30));
        server.close(pair.time, 7, "done");
        server.limitIdleTimeout(1, CODE, "idle");
        pair.driveServer();
        pair.driveClient();
        assertEquals(new ConnectionError(ConnectionError.Kind.APPLICATION_CLOSED, 7, 0, "done"), lost(client));
        assertEquals(ConnectionError.Kind.LOCALLY_CLOSED, lost(server).kind());
    }
}

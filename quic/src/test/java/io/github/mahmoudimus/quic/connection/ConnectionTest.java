/*
 * Ported from quinn-proto src/tests/mod.rs and src/tests/token.rs (Apache-2.0): the connection
 * tests that map onto this implementation, run on the in-memory pair with a fake clock.
 */
package io.github.mahmoudimus.quic.connection;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.mahmoudimus.quic.CipherSuite;
import io.github.mahmoudimus.quic.QuicException;
import io.github.mahmoudimus.quic.QuicVersion;
import io.github.mahmoudimus.quic.crypto.DirectionalKeys;
import io.github.mahmoudimus.quic.crypto.HeaderKey;
import io.github.mahmoudimus.quic.crypto.Keys;
import io.github.mahmoudimus.quic.crypto.PacketKey;
import io.github.mahmoudimus.quic.frame.Frame;
import io.github.mahmoudimus.quic.frame.FrameDecoder;
import io.github.mahmoudimus.quic.packet.Packet;
import io.github.mahmoudimus.quic.packet.PacketBuilder;
import io.github.mahmoudimus.quic.packet.PacketDecodeException;
import io.github.mahmoudimus.quic.packet.PacketHeader;
import io.github.mahmoudimus.quic.packet.PacketNumber;
import io.github.mahmoudimus.quic.packet.PacketType;
import io.github.mahmoudimus.quic.packet.ProtectedPacket;
import io.github.mahmoudimus.quic.packet.UnsupportedVersionException;
import io.github.mahmoudimus.quic.tls.TestCerts;
import io.github.mahmoudimus.quic.tls.TlsAlert;
import io.github.mahmoudimus.quic.tls.TlsConfig;
import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;
import java.util.Random;
import org.junit.jupiter.api.Test;

class ConnectionTest {

    private static final byte[] MSG = "hello".getBytes(StandardCharsets.US_ASCII);
    private static final long MS = 1_000_000L;

    /** Reads everything available on a stream: the bytes, and whether the FIN was seen. */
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

    /** Whether a datagram holds a 1-RTT packet. */
    private static boolean hasOneRtt(ByteBuffer datagram) {
        ByteBuffer in = datagram.duplicate();
        while (in.hasRemaining()) {
            try {
                if (ProtectedPacket.parse(in, 8).type() == PacketType.ONE_RTT) {
                    return true;
                }
            } catch (PacketDecodeException e) {
                return false;
            }
        }
        return false;
    }

    private static boolean hasHandshake(ByteBuffer datagram) {
        ByteBuffer in = datagram.duplicate();
        while (in.hasRemaining()) {
            try {
                if (ProtectedPacket.parse(in, 8).type() == PacketType.HANDSHAKE) {
                    return true;
                }
            } catch (PacketDecodeException e) {
                return false;
            }
        }
        return false;
    }

    /** Whether a client's handshake is confirmed: it discards its Handshake keys then. */
    private static boolean confirmed(Connection client) {
        return client.isEstablished() && client.recovery().space(SpaceId.HANDSHAKE).keys() == null;
    }

    /**
     * A pair for a test that starts key updates itself, seeded: a connection also starts one by itself,
     * after 10 to 999 packets, chosen at random, and refuses another meanwhile.
     */
    private static Pair forKeyUpdates() {
        return Pair.seeded(1, TransportConfig.defaults());
    }

    private static Connection[] connected(Pair pair) {
        Connection client = pair.connect(pair.client(TransportConfig.defaults()));
        Connection server = pair.serverConnection();
        Pair.assertConnected(client, server);
        pair.drive();
        Pair.drainEvents(client);
        Pair.drainEvents(server);
        return new Connection[] {client, server};
    }

    @Test
    void lifecycle() {
        Pair pair = new Pair();
        Connection client = pair.connect();
        Connection server = pair.serverConnection();
        Pair.assertConnected(client, server);
        assertNull(client.pollEvent());
        assertEquals(Pair.ALPN, client.alpn());
        assertEquals(Pair.ALPN, server.alpn());
        assertEquals("localhost", server.serverName());
        assertFalse(client.peerCertificates().isEmpty());
        assertEquals(0, client.recovery().bytesInFlight());

        client.close(pair.time, 42, "whee");
        pair.drive();
        ConnectionEvent.ConnectionLost lost = Pair.nextEvent(server, ConnectionEvent.ConnectionLost.class);
        assertNotNull(lost);
        assertEquals(new ConnectionError(ConnectionError.Kind.APPLICATION_CLOSED, 42, 0, "whee"), lost.reason());
        assertEquals(ConnectionError.Kind.LOCALLY_CLOSED,
                Pair.nextEvent(client, ConnectionEvent.ConnectionLost.class).reason().kind());
        assertNull(client.pollEvent());
        assertEquals(0, pair.client.endpoint.openConnections());
        assertEquals(0, pair.client.endpoint.knownCids());
        assertEquals(0, pair.server.endpoint.openConnections());
        assertEquals(0, pair.server.endpoint.knownCids());
    }

    @Test
    void handshakeWithEveryCipherSuiteAndVersion() {
        for (QuicVersion version : QuicVersion.values()) {
            for (io.github.mahmoudimus.quic.CipherSuite suite : io.github.mahmoudimus.quic.CipherSuite.values()) {
                Pair pair = new Pair();
                TlsConfig tls = TlsConfig.builder().serverName("localhost")
                        .trustManager(TestCerts.CA.trustManager()).alpnProtocols(Pair.ALPN)
                        .cipherSuites(suite).build();
                Connection client = pair.connect(ClientConfig.builder(tls).version(version).build());
                Connection server = pair.serverConnection();
                Pair.assertConnected(client, server);
                assertEquals(suite, client.tlsSession().cipherSuite());
                assertEquals(version, server.version());
                StreamId s = client.openStream(Dir.BI);
                assertDoesNotThrow(() -> client.write(s, ByteBuffer.wrap(MSG)));
                pair.drive();
                assertEquals(s, server.acceptStream(Dir.BI));
                assertArrayEquals(MSG, assertDoesNotThrow(() -> readAvailable(server, s)));
            }
        }
    }

    private interface ThrowingSupplier<T> {
        T get() throws Exception;
    }

    private interface ThrowingRunnable {
        void run() throws Exception;
    }

    private static <T> T assertDoesNotThrow(ThrowingSupplier<T> s) {
        try {
            return s.get();
        } catch (Exception e) {
            throw new AssertionError(e);
        }
    }

    private static void assertDoesNotThrow(ThrowingRunnable r) {
        try {
            r.run();
        } catch (Exception e) {
            throw new AssertionError(e);
        }
    }

    @Test
    void versionNegotiateServer() {
        Endpoint server = new Endpoint(EndpointConfig.defaults(), Pair.serverConfig(TransportConfig.defaults()), true);
        byte[] header = HexFormat.of().parseHex("800a1a2a3a04000000000400000000" + "00");
        // RFC 9000 section 5.2.2: packets too small to start a connection are dropped
        assertNull(server.handle(0, Pair.address(7890), 0, ByteBuffer.wrap(header)));
        byte[] packet = Arrays.copyOf(header, 1200);
        Endpoint.DatagramEvent e = server.handle(0, Pair.address(7890), 0, ByteBuffer.wrap(packet));
        ByteBuffer vn = assertInstanceOf(Endpoint.DatagramEvent.Response.class, e).datagram();
        byte[] b = new byte[vn.remaining()];
        vn.get(b);
        assertTrue((b[0] & 0x80) != 0);
        assertArrayEquals(HexFormat.of().parseHex("0000000004000000000400000000"), Arrays.copyOfRange(b, 1, 15));
        boolean supported = false;
        for (int i = 15; i + 4 <= b.length; i += 4) {
            supported |= ByteBuffer.wrap(b, i, 4).getInt() == QuicVersion.V1.wireValue();
        }
        assertTrue(supported);
    }

    @Test
    void versionNegotiateClient() {
        EndpointConfig zeroLength = EndpointConfig.builder().cidLength(0).build();
        Endpoint client = new Endpoint(zeroLength, null, true);
        Connection conn = client.connect(0, Pair.clientConfig(), Pair.address(7890), "localhost");
        // RFC 9000 sections 6.2 & 17.2.1: a VN whose SCID does not echo the Initial DCID is discarded
        byte[] spoofed = HexFormat.of().parseHex("8000000000" + "00" + "0400000000" + "0a1a2a3a");
        conn.handleDatagram(0, Pair.address(7890), 0, ByteBuffer.wrap(spoofed));
        assertFalse(conn.isClosed(), "VN with mismatched SCID must be discarded");
        assertNull(conn.closeReason());

        // A Version Negotiation packet for a reserved version, echoing Initial DCID and empty SCID
        byte[] vn = new UnsupportedVersionException(QuicVersion.V1.wireValue(), conn.remoteCid().toByteArray(),
                new byte[0]).versionNegotiation(0x0a1a2a3a);
        Endpoint.DatagramEvent e = client.handle(0, Pair.address(7890), 0, ByteBuffer.wrap(vn));
        assertEquals(conn, assertInstanceOf(Endpoint.DatagramEvent.Deliver.class, e).connection());
        conn.handleDatagram(0, Pair.address(7890), 0, ByteBuffer.wrap(vn));
        ConnectionEvent.ConnectionLost lost = Pair.nextEvent(conn, ConnectionEvent.ConnectionLost.class);
        assertEquals(ConnectionError.Kind.VERSION_MISMATCH, lost.reason().kind());
    }

    @Test
    void versionNegotiationListingOurVersionIsIgnored() {
        EndpointConfig zeroLength = EndpointConfig.builder().cidLength(0).build();
        Endpoint client = new Endpoint(zeroLength, null, true);
        Connection conn = client.connect(0, Pair.clientConfig(), Pair.address(7890), "localhost");
        byte[] vn = new UnsupportedVersionException(QuicVersion.V1.wireValue(), conn.remoteCid().toByteArray(),
                new byte[0]).versionNegotiation(QuicVersion.V1.wireValue());
        conn.handleDatagram(0, Pair.address(7890), 0, ByteBuffer.wrap(vn));
        assertFalse(conn.isClosed());
    }

    @Test
    void serverRespondsToUnknownVersionWithNegotiationAndClientConnectsWithV2() {
        EndpointConfig v1Only = EndpointConfig.builder().supportedVersions(QuicVersion.V1).build();
        Pair pair = new Pair(v1Only, Pair.serverConfig(TransportConfig.defaults()), EndpointConfig.defaults());
        Connection client = pair.connect(ClientConfig.builder(Pair.clientTls()).version(QuicVersion.V2).build());
        assertEquals(ConnectionError.Kind.VERSION_MISMATCH,
                Pair.nextEvent(client, ConnectionEvent.ConnectionLost.class).reason().kind());
        assertEquals(0, pair.server.connections.size());
    }

    @Test
    void serverStatelessReset() {
        byte[] resetKey = new byte[64];
        new Random(1).nextBytes(resetKey);
        EndpointConfig config = EndpointConfig.builder().resetKey(resetKey).build();
        Pair pair = new Pair(config, Pair.serverConfig(TransportConfig.defaults()), config);
        Connection client = connected(pair)[0];
        // The server restarts and forgets the connection
        pair.server.endpoint = new Endpoint(config, Pair.serverConfig(TransportConfig.defaults()), true);
        pair.server.connections.clear();
        client.ping();
        pair.drive();
        assertEquals(ConnectionError.Kind.RESET,
                Pair.nextEvent(client, ConnectionEvent.ConnectionLost.class).reason().kind());
        assertTrue(client.isDrained());
    }

    @Test
    void clientStatelessReset() {
        byte[] resetKey = new byte[64];
        new Random(2).nextBytes(resetKey);
        EndpointConfig config = EndpointConfig.builder().resetKey(resetKey).build();
        Pair pair = new Pair(config, Pair.serverConfig(TransportConfig.defaults()), config);
        Connection server = connected(pair)[1];
        pair.client.endpoint = new Endpoint(config, Pair.serverConfig(TransportConfig.defaults()), true);
        pair.client.connections.clear();
        // Something big enough to leave room for a smaller stateless reset
        server.close(pair.time, 42, "x".repeat(128));
        pair.drive();
        assertEquals(ConnectionError.Kind.RESET,
                Pair.nextEvent(server, ConnectionEvent.ConnectionLost.class).reason().kind());
    }

    @Test
    void statelessResetLimit() {
        EndpointConfig config = EndpointConfig.defaults();
        Endpoint endpoint = new Endpoint(config, Pair.serverConfig(TransportConfig.defaults()), true);
        byte[] junk = new byte[1024];
        junk[0] = 0x40; // a short header for an unknown connection
        long t = 5_000_000_000L;
        assertInstanceOf(Endpoint.DatagramEvent.Response.class,
                endpoint.handle(t, Pair.address(42), 0, ByteBuffer.wrap(junk)));
        assertNull(endpoint.handle(t, Pair.address(42), 0, ByteBuffer.wrap(junk)));
        assertNull(endpoint.handle(t + 20 * MS - 1, Pair.address(42), 0, ByteBuffer.wrap(junk)));
        ByteBuffer reset = assertInstanceOf(Endpoint.DatagramEvent.Response.class,
                endpoint.handle(t + 20 * MS, Pair.address(42), 0, ByteBuffer.wrap(junk))).datagram();
        assertTrue(reset.remaining() < junk.length);
        // Too small to answer without amplification
        assertNull(endpoint.handle(t + 40 * MS, Pair.address(42), 0, ByteBuffer.wrap(Arrays.copyOf(junk, 21))));
    }

    @Test
    void finishStreamSimple() throws Exception {
        Pair pair = new Pair();
        Connection[] c = connected(pair);
        Connection client = c[0];
        Connection server = c[1];
        StreamId s = client.openStream(Dir.UNI);
        client.write(s, ByteBuffer.wrap(MSG));
        assertEquals(1, client.sendStreams());
        client.finish(s);
        pair.drive();
        assertEquals(new ConnectionEvent.Stream(new StreamEvent.Finished(s)), client.pollEvent());
        assertNull(client.pollEvent());
        assertEquals(0, client.sendStreams());
        assertEquals(new ConnectionEvent.Stream(new StreamEvent.Opened(Dir.UNI)), server.pollEvent());
        assertEquals(new ConnectionEvent.Stream(new StreamEvent.Readable(s)), server.pollEvent());
        assertEquals(s, server.acceptStream(Dir.UNI));
        assertNull(server.pollEvent());
        ByteBuffer buf = ByteBuffer.allocate(100);
        assertEquals(MSG.length, server.read(s, buf));
        assertEquals(-1, server.read(s, buf));
    }

    @Test
    void resetStream() throws Exception {
        Pair pair = new Pair();
        Connection[] c = connected(pair);
        StreamId s = c[0].openStream(Dir.UNI);
        c[0].write(s, ByteBuffer.wrap(MSG));
        pair.drive();
        c[0].resetStream(s, 42);
        pair.drive();
        assertEquals(new ConnectionEvent.Stream(new StreamEvent.Opened(Dir.UNI)), c[1].pollEvent());
        assertEquals(s, c[1].acceptStream(Dir.UNI));
        StreamException e = assertThrows(StreamException.class, () -> c[1].read(s, ByteBuffer.allocate(10)));
        assertEquals(StreamException.Kind.RESET, e.kind());
        assertEquals(42, e.errorCode());
        assertNull(c[0].pollEvent());
    }

    @Test
    void stopStream() throws Exception {
        Pair pair = new Pair();
        Connection[] c = connected(pair);
        StreamId s = c[0].openStream(Dir.UNI);
        c[0].write(s, ByteBuffer.wrap(MSG));
        pair.drive();
        c[1].stopSending(s, 42);
        pair.drive();
        assertEquals(new ConnectionEvent.Stream(new StreamEvent.Opened(Dir.UNI)), c[1].pollEvent());
        assertEquals(s, c[1].acceptStream(Dir.UNI));
        StreamException e = assertThrows(StreamException.class, () -> c[0].write(s, ByteBuffer.wrap(MSG)));
        assertEquals(StreamException.Kind.STOPPED, e.kind());
        assertEquals(42, e.errorCode());
        e = assertThrows(StreamException.class, () -> c[0].finish(s));
        assertEquals(StreamException.Kind.STOPPED, e.kind());
    }

    @Test
    void rejectUntrustedServerCertificate() {
        Pair pair = new Pair();
        TlsConfig tls = TlsConfig.builder().serverName("localhost").trustManager(TestCerts.OTHER_CA.trustManager())
                .alpnProtocols(Pair.ALPN).build();
        Connection client = pair.connect(ClientConfig.builder(tls).build());
        ConnectionError reason = Pair.nextEvent(client, ConnectionEvent.ConnectionLost.class).reason();
        assertEquals(ConnectionError.Kind.TRANSPORT_ERROR, reason.kind());
        assertEquals(QuicException.CRYPTO_ERROR + TlsAlert.UNKNOWN_CA, reason.code());
        ConnectionError serverSide = Pair.nextEvent(pair.serverConnection(), ConnectionEvent.ConnectionLost.class)
                .reason();
        assertEquals(ConnectionError.Kind.CONNECTION_CLOSED, serverSide.kind());
        assertEquals(QuicException.CRYPTO_ERROR + TlsAlert.UNKNOWN_CA, serverSide.code());
    }

    @Test
    void alpnMismatch() {
        Pair pair = new Pair();
        TlsConfig tls = TlsConfig.builder().serverName("localhost").trustManager(TestCerts.CA.trustManager())
                .alpnProtocols("something-else").build();
        Connection client = pair.connect(ClientConfig.builder(tls).build());
        ConnectionError reason = Pair.nextEvent(client, ConnectionEvent.ConnectionLost.class).reason();
        assertEquals(ConnectionError.Kind.CONNECTION_CLOSED, reason.kind());
        assertEquals(QuicException.CRYPTO_ERROR + TlsAlert.NO_APPLICATION_PROTOCOL, reason.code());
    }

    @Test
    void congestion() throws Exception {
        Pair pair = new Pair();
        Connection client = connected(pair)[0];
        long target = 2048;
        assertTrue(window(client) > target);
        StreamId s = client.openStream(Dir.UNI);
        // Send without receiving ACKs until the window falls below the target
        while (window(client) > target) {
            assertEquals(1024, client.write(s, ByteBuffer.wrap(new byte[1024])));
            pair.driveClient();
        }
        pair.drive();
        assertTrue(window(client) >= target);
        client.write(s, ByteBuffer.wrap(new byte[1024]));
    }

    private static long window(Connection c) {
        return c.congestionWindow() - c.recovery().bytesInFlight();
    }

    @Test
    void highLatencyHandshake() {
        Pair pair = new Pair();
        pair.latency = 200 * MS;
        Connection client = pair.connect();
        Connection server = pair.serverConnection();
        Pair.assertConnected(client, server);
        assertEquals(0, client.recovery().bytesInFlight());
        assertEquals(0, server.recovery().bytesInFlight());
        assertTrue(client.rtt() >= 400 * MS);
    }

    @Test
    void streamIdLimit() throws Exception {
        Pair pair = new Pair(EndpointConfig.defaults(),
                Pair.serverConfig(TransportConfig.builder().maxConcurrentUniStreams(1).build()),
                EndpointConfig.defaults());
        Connection[] c = connected(pair);
        Connection client = c[0];
        Connection server = c[1];
        StreamId s = client.openStream(Dir.UNI);
        assertNotNull(s);
        assertNull(client.openStream(Dir.UNI), "only one stream at a time");
        client.write(s, ByteBuffer.wrap(MSG));
        client.finish(s);
        pair.drive();
        assertEquals(new ConnectionEvent.Stream(new StreamEvent.Finished(s)), client.pollEvent());
        assertNull(client.openStream(Dir.UNI), "no credit until the server reads");
        assertEquals(new ConnectionEvent.Stream(new StreamEvent.Opened(Dir.UNI)), server.pollEvent());
        assertEquals(new ConnectionEvent.Stream(new StreamEvent.Readable(s)), server.pollEvent());
        assertEquals(s, server.acceptStream(Dir.UNI));
        assertArrayEquals(MSG, readAvailable(server, s));
        pair.drive();
        assertEquals(new ConnectionEvent.Stream(new StreamEvent.Available(Dir.UNI)), client.pollEvent());
        StreamId s2 = client.openStream(Dir.UNI);
        assertNotNull(s2);
        client.finish(s2);
        pair.drive();
        assertEquals(new ConnectionEvent.Stream(new StreamEvent.Opened(Dir.UNI)), server.pollEvent());
        assertEquals(s2, server.acceptStream(Dir.UNI));
        assertEquals(-1, server.read(s2, ByteBuffer.allocate(10)));
    }

    @Test
    void keyUpdateSimple() throws Exception {
        Pair pair = forKeyUpdates();
        Connection[] c = connected(pair);
        Connection client = c[0];
        Connection server = c[1];
        StreamId s = client.openStream(Dir.BI);
        client.write(s, ByteBuffer.wrap("hello1".getBytes(StandardCharsets.US_ASCII)));
        pair.drive();
        assertEquals(s, server.acceptStream(Dir.BI));
        assertEquals("hello1", new String(readAvailable(server, s), StandardCharsets.US_ASCII));
        long updates = client.keyUpdates();
        assertTrue(client.forceKeyUpdate());
        client.write(s, ByteBuffer.wrap("hello2".getBytes(StandardCharsets.US_ASCII)));
        pair.drive();
        assertEquals("hello2", new String(readAvailable(server, s), StandardCharsets.US_ASCII));
        assertEquals(updates + 1, client.keyUpdates());
        assertEquals(client.keyPhase(), server.keyPhase());
        assertEquals(0, client.recovery().lostPackets());
        assertEquals(0, server.recovery().lostPackets());
        // Several more, once the previous one is confirmed
        for (int i = 0; i < 3; i++) {
            pair.time += 2_000 * MS;
            pair.drive();
            assertTrue(server.forceKeyUpdate());
            server.write(s, ByteBuffer.wrap(MSG));
            pair.drive();
            assertArrayEquals(MSG, readAvailable(client, s));
        }
        assertEquals(client.keyPhase(), server.keyPhase());
    }

    /**
     * A key update derives the next secret with the version's label (RFC 9001 section 6.1, RFC 9369
     * section 3.3.2): "quic ku" in version 1, "quicv2 ku" in version 2. The client's packets after
     * an update must open with keys derived here from its first 1-RTT secret, apart from the
     * connection's own derivation: two endpoints sharing a wrong label would agree with each other.
     */
    @Test
    void keyUpdateDerivesTheNextSecretWithTheVersionsLabel() throws Exception {
        for (QuicVersion version : QuicVersion.values()) {
            for (CipherSuite suite : CipherSuite.values()) {
                Pair pair = new Pair();
                byte[][] first = new byte[1][];
                KeyLog log = (label, random, secret) -> {
                    if (label.equals("CLIENT_TRAFFIC_SECRET_0")) {
                        first[0] = secret.clone();
                    }
                };
                TlsConfig tls = TlsConfig.builder().serverName("localhost")
                        .trustManager(TestCerts.CA.trustManager()).alpnProtocols(Pair.ALPN)
                        .cipherSuites(suite).build();
                Connection client = pair.connect(ClientConfig.builder(tls).version(version)
                        .transport(TransportConfig.builder().keyLog(log).build()).build());
                Connection server = pair.serverConnection();
                Pair.assertConnected(client, server);
                pair.drive();
                assertEquals(version, client.version());
                assertNotNull(first[0], "the client's first 1-RTT secret");
                HeaderKey header = server.recovery().space(SpaceId.DATA).keys().remote().header();

                List<ByteBuffer> captured = new ArrayList<>();
                pair.dropFromClient = d -> {
                    captured.add(ByteBuffer.allocate(d.remaining()).put(d.duplicate()).flip());
                    return false;
                };
                assertTrue(client.forceKeyUpdate());
                StreamId s = client.openStream(Dir.BI);
                client.write(s, ByteBuffer.wrap(MSG));
                pair.drive();
                pair.dropFromClient = d -> false;
                assertEquals(s, server.acceptStream(Dir.BI));
                assertArrayEquals(MSG, readAvailable(server, s));

                String label = version == QuicVersion.V1 ? "quic ku" : "quicv2 ku";
                byte[] next = suite.hkdf().expandLabel(first[0], label, new byte[0], suite.hkdf().hashLength());
                DirectionalKeys expected = new DirectionalKeys(header, PacketKey.fromSecret(suite, next, version));
                int opened = 0;
                for (ByteBuffer d : captured) {
                    ProtectedPacket pp = ProtectedPacket.parse(d.duplicate(), EndpointConfig.defaults().cidLength());
                    if (pp.type() == PacketType.ONE_RTT && pp.unprotect(expected, -1) != null) {
                        opened++;
                    }
                }
                assertTrue(opened > 0, version + " " + suite + ": no packet of " + captured.size()
                        + " opened with the keys from \"" + label + "\"");
            }
        }
    }

    @Test
    void keyUpdateReordered() throws Exception {
        Pair pair = forKeyUpdates();
        Connection[] c = connected(pair);
        Connection client = c[0];
        Connection server = c[1];
        StreamId s = client.openStream(Dir.BI);
        client.write(s, ByteBuffer.wrap("1".getBytes(StandardCharsets.US_ASCII)));
        pair.client.drive(pair.time);
        assertFalse(pair.client.outbound.isEmpty());
        pair.client.delayOutbound();
        assertTrue(client.forceKeyUpdate());
        client.write(s, ByteBuffer.wrap("two".getBytes(StandardCharsets.US_ASCII)));
        pair.client.drive(pair.time);
        pair.client.finishDelay();
        pair.drive();
        assertEquals(0, client.recovery().lostPackets());
        assertEquals(s, server.acceptStream(Dir.BI));
        assertEquals("1two", new String(readAvailable(server, s), StandardCharsets.US_ASCII));
        assertEquals(0, server.recovery().lostPackets());
    }

    @Test
    void keyUpdateWaitsThreeCurrentPtosNotThreeHandshakePtos() throws Exception {
        // The server's first flight reaches the client 900 ms late, as when it is lost on the
        // loopback and sent again: the client's first RTT sample, and so its PTO, starts out large
        Pair pair = forKeyUpdates();
        Connection client = pair.beginConnect(pair.client(TransportConfig.defaults()));
        pair.driveClient();
        pair.server.drive(pair.time);
        pair.server.delayOutbound();
        pair.time += 900 * MS;
        pair.server.finishDelay();
        pair.drive();
        Connection server = pair.serverConnection();
        Pair.assertConnected(client, server);
        pair.drive();
        Pair.drainEvents(client);
        Pair.drainEvents(server);
        long handshakePto = client.recovery().pto(SpaceId.DATA);
        assertTrue(handshakePto > 2_000 * MS, "PTO after the handshake " + handshakePto / MS + " ms");

        // A key update is acknowledged at once, and data both ways crosses it on a 1 ms path,
        // bringing the RTT estimate down
        pair.latency = MS;
        assertTrue(client.forceKeyUpdate());
        byte[] data = new byte[200_000];
        new Random(5).nextBytes(data);
        assertArrayEquals(data, transfer(pair, client, server, data));
        assertArrayEquals(data, transfer(pair, server, client, data));
        long pto = client.recovery().pto(SpaceId.DATA);
        assertTrue(pto < 100 * MS, "PTO after the transfer " + pto / MS + " ms");

        // The old keys go, and the next update may start, three PTOs after the update was
        // acknowledged (RFC 9001 section 6.5): three of the current PTOs, not of the handshake's
        long limit = pair.time + 3 * pto;
        for (int i = 0; !client.forceKeyUpdate(); i++) {
            assertTrue(i < 100_000 && pair.time <= limit, "no key update " + 3 * pto / MS + " ms after the transfer");
            if (!pair.step()) {
                // Idle but for the key discard timer, which the pair does not wait for
                long discard = client.timers().get(Timer.KEY_DISCARD);
                assertTrue(discard <= limit, "the old keys stay " + (discard - pair.time) / MS
                        + " ms more, with a PTO of " + pto / MS + " ms");
                pair.time = Math.max(pair.time, discard);
            }
        }
        assertEquals(2, client.keyUpdates());
        assertArrayEquals(data, transfer(pair, client, server, data));
        assertEquals(client.keyPhase(), server.keyPhase());
        assertEquals(0, client.recovery().lostPackets());
    }

    @Test
    void routineKeyUpdatesDuringLongTransfer() throws Exception {
        Pair pair = new Pair();
        Connection[] c = connected(pair);
        byte[] data = new byte[3_000_000];
        new Random(3).nextBytes(data);
        byte[] got = transfer(pair, c[0], c[1], data);
        assertArrayEquals(data, got);
        // quinn's first key phase lasts 10 to 1000 packets, so a 3 MB transfer updates keys
        assertTrue(c[0].keyUpdates() + c[1].keyUpdates() > 0);
    }

    /** Sends data from one side to the other on a new stream, driving until all is read. */
    private static byte[] transfer(Pair pair, Connection from, Connection to, byte[] data) throws Exception {
        StreamId s = from.openStream(Dir.UNI);
        ByteBuffer src = ByteBuffer.wrap(data);
        ByteArrayOutputStream received = new ByteArrayOutputStream();
        boolean finished = false;
        StreamId accepted = null;
        ByteBuffer buf = ByteBuffer.allocate(256 * 1024);
        for (int i = 0; i < 1_000_000; i++) {
            while (src.hasRemaining()) {
                try {
                    from.write(s, src);
                } catch (StreamException e) {
                    assertEquals(StreamException.Kind.BLOCKED, e.kind());
                    break;
                }
            }
            if (!src.hasRemaining() && !finished) {
                from.finish(s);
                finished = true;
            }
            if (!pair.step() && src.hasRemaining()) {
                throw new AssertionError("stalled");
            }
            if (accepted == null) {
                accepted = to.acceptStream(Dir.UNI);
            }
            if (accepted != null) {
                while (true) {
                    buf.clear();
                    int n;
                    try {
                        n = to.read(accepted, buf);
                    } catch (StreamException e) {
                        assertEquals(StreamException.Kind.BLOCKED, e.kind());
                        break;
                    }
                    if (n < 0) {
                        return received.toByteArray();
                    }
                    received.write(buf.array(), 0, n);
                }
            }
        }
        throw new AssertionError("transfer did not finish");
    }

    @Test
    void lossyReorderingTransfer() throws Exception {
        Pair pair = new Pair();
        Connection[] c = connected(pair);
        pair.lossRate = 0.05;
        pair.reorderRate = 0.1;
        pair.latency = 10 * MS;
        byte[] data = new byte[500_000];
        new Random(4).nextBytes(data);
        assertArrayEquals(data, transfer(pair, c[0], c[1], data));
        assertTrue(c[0].recovery().lostPackets() > 0);
        assertArrayEquals(data, transfer(pair, c[1], c[0], data));
    }

    @Test
    void initialRetransmit() {
        Pair pair = new Pair();
        Connection client = pair.beginConnect(Pair.clientConfig());
        pair.client.drive(pair.time);
        pair.client.outbound.clear(); // drop the Initial
        pair.drive();
        assertEquals(new ConnectionEvent.HandshakeDataReady(), client.pollEvent());
        assertEquals(new ConnectionEvent.Connected(), client.pollEvent());
    }

    @Test
    void instantClose1() {
        Pair pair = new Pair();
        Connection client = pair.beginConnect(Pair.clientConfig());
        client.close(pair.time, 0, "");
        pair.drive();
        Connection server = pair.serverConnection();
        ConnectionError reason = Pair.nextEvent(server, ConnectionEvent.ConnectionLost.class).reason();
        assertEquals(ConnectionError.Kind.CONNECTION_CLOSED, reason.kind());
        assertEquals(QuicException.APPLICATION_ERROR, reason.code());
    }

    @Test
    void instantClose2() {
        Pair pair = new Pair();
        Connection client = pair.beginConnect(Pair.clientConfig());
        // The server sees a valid Initial first
        pair.driveClient();
        client.close(pair.time, 42, "");
        pair.drive();
        Connection server = pair.serverConnection();
        assertEquals(new ConnectionEvent.HandshakeDataReady(), server.pollEvent());
        ConnectionError reason = Pair.nextEvent(server, ConnectionEvent.ConnectionLost.class).reason();
        assertEquals(ConnectionError.Kind.CONNECTION_CLOSED, reason.kind());
        assertEquals(QuicException.APPLICATION_ERROR, reason.code());
    }

    @Test
    void instantServerClose() {
        Pair pair = new Pair();
        Connection client = pair.beginConnect(Pair.clientConfig());
        pair.driveClient();
        pair.server.drive(pair.time);
        pair.server.outbound.clear();
        Connection server = pair.serverConnection();
        server.close(pair.time, 42, "");
        pair.drive();
        ConnectionError reason = Pair.nextEvent(client, ConnectionEvent.ConnectionLost.class).reason();
        assertEquals(ConnectionError.Kind.CONNECTION_CLOSED, reason.kind());
        assertEquals(QuicException.APPLICATION_ERROR, reason.code());
    }

    @Test
    void idleTimeout() {
        Pair pair = new Pair(EndpointConfig.defaults(),
                Pair.serverConfig(TransportConfig.builder().maxIdleTimeout(Duration.ofMillis(100)).build()),
                EndpointConfig.defaults());
        Connection[] c = connected(pair);
        assertEquals(100 * MS, c[0].idleTimeout());
        assertEquals(100 * MS, c[1].idleTimeout());
        c[0].ping();
        long start = pair.time;
        while (!c[0].isClosed() || !c[1].isClosed()) {
            if (!pair.step()) {
                long t = Math.min(pair.client.nextWakeup(), pair.server.nextWakeup());
                if (t != Long.MAX_VALUE) {
                    pair.time = t;
                }
            }
            pair.client.inbound.clear(); // total server-to-client loss
        }
        assertTrue(pair.time - start < 200 * MS + 3 * c[0].recovery().pto(SpaceId.DATA));
        assertEquals(ConnectionError.Kind.TIMED_OUT, Pair.nextEvent(c[0], ConnectionEvent.ConnectionLost.class)
                .reason().kind());
        assertEquals(ConnectionError.Kind.TIMED_OUT, Pair.nextEvent(c[1], ConnectionEvent.ConnectionLost.class)
                .reason().kind());
    }

    @Test
    void idleTimeoutIsTheMinimumOfBothSides() {
        Pair pair = new Pair(EndpointConfig.defaults(),
                Pair.serverConfig(TransportConfig.builder().maxIdleTimeout(Duration.ofSeconds(5)).build()),
                EndpointConfig.defaults());
        Connection client = pair.connect(Pair.clientConfig(
                TransportConfig.builder().maxIdleTimeout(Duration.ofSeconds(3)).build()));
        assertEquals(3_000 * MS, client.idleTimeout());
        assertEquals(3_000 * MS, pair.serverConnection().idleTimeout());
        Pair noTimeout = new Pair(EndpointConfig.defaults(),
                Pair.serverConfig(TransportConfig.builder().maxIdleTimeout(Duration.ZERO).build()),
                EndpointConfig.defaults());
        Connection c2 = noTimeout.connect(Pair.clientConfig(
                TransportConfig.builder().maxIdleTimeout(Duration.ofSeconds(7)).build()));
        assertEquals(7_000 * MS, c2.idleTimeout());
    }

    @Test
    void connectionCloseWhileCongestionBlocked() throws Exception {
        Pair pair = new Pair();
        Connection[] c = connected(pair);
        StreamId s = c[0].openStream(Dir.UNI);
        c[0].write(s, ByteBuffer.wrap(new byte[1 << 20]));
        pair.driveClient();
        long closeTime = pair.time;
        c[0].close(pair.time, 42, "whee");
        ConnectionError result = null;
        long deliveredAt = -1;
        while (true) {
            pair.driveClient();
            pair.driveServer();
            ConnectionEvent.ConnectionLost lost = Pair.nextEvent(c[1], ConnectionEvent.ConnectionLost.class);
            if (lost != null) {
                result = lost.reason();
                deliveredAt = pair.time;
            }
            if (result != null || !pair.step()) {
                break;
            }
        }
        assertEquals(new ConnectionError(ConnectionError.Kind.APPLICATION_CLOSED, 42, 0, "whee"), result);
        assertEquals(closeTime, deliveredAt);
    }

    @Test
    void serverHandshakeRetransmit() {
        Pair pair = new Pair();
        Connection client = pair.beginConnect(Pair.clientConfig());
        pair.step();
        assertFalse(pair.client.inbound.isEmpty());
        pair.client.inbound.clear();
        pair.drive();
        assertEquals(new ConnectionEvent.HandshakeDataReady(), client.pollEvent());
        assertEquals(new ConnectionEvent.Connected(), client.pollEvent());
    }

    private void flowControl(TransportConfig config, int window) throws Exception {
        Pair pair = new Pair(EndpointConfig.defaults(), Pair.serverConfig(config), EndpointConfig.defaults());
        Connection[] c = connected(pair);
        Connection client = c[0];
        Connection server = c[1];
        byte[] msg = new byte[window + 10];
        Arrays.fill(msg, (byte) 0xab);

        // Reset before read
        StreamId s = client.openStream(Dir.UNI);
        assertEquals(window, client.write(s, ByteBuffer.wrap(msg)));
        assertEquals(StreamException.Kind.BLOCKED, assertThrows(StreamException.class,
                () -> client.write(s, ByteBuffer.wrap(msg, window, 10))).kind());
        pair.drive();
        client.resetStream(s, 42);
        pair.drive();
        StreamException e = assertThrows(StreamException.class, () -> server.read(s, ByteBuffer.allocate(window * 2)));
        assertEquals(StreamException.Kind.RESET, e.kind());

        // Happy path
        StreamId s2 = client.openStream(Dir.UNI);
        assertEquals(window, client.write(s2, ByteBuffer.wrap(msg)));
        assertEquals(StreamException.Kind.BLOCKED, assertThrows(StreamException.class,
                () -> client.write(s2, ByteBuffer.wrap(msg, window, 10))).kind());
        pair.drive();
        assertEquals(window, readAvailable(server, s2).length);
        pair.drive();
        assertEquals(window, client.write(s2, ByteBuffer.wrap(msg)));
        assertEquals(StreamException.Kind.BLOCKED, assertThrows(StreamException.class,
                () -> client.write(s2, ByteBuffer.wrap(msg, window, 10))).kind());
        pair.drive();
        assertEquals(window, readAvailable(server, s2).length);
    }

    @Test
    void streamFlowControl() throws Exception {
        flowControl(TransportConfig.builder().streamReceiveWindow(2000).build(), 2000);
    }

    @Test
    void connectionFlowControl() throws Exception {
        flowControl(TransportConfig.builder().receiveWindow(2000).build(), 2000);
    }

    @Test
    void stopOpensBidi() throws Exception {
        Pair pair = new Pair();
        Connection[] c = connected(pair);
        Connection client = c[0];
        Connection server = c[1];
        assertEquals(0, client.sendStreams());
        StreamId s = client.openStream(Dir.BI);
        assertEquals(1, client.sendStreams());
        client.stopSending(s, 42);
        pair.drive();
        assertEquals(new ConnectionEvent.Stream(new StreamEvent.Opened(Dir.BI)), server.pollEvent());
        assertEquals(s, server.acceptStream(Dir.BI));
        assertEquals(StreamException.Kind.BLOCKED,
                assertThrows(StreamException.class, () -> server.read(s, ByteBuffer.allocate(10))).kind());
        StreamException e = assertThrows(StreamException.class, () -> server.write(s, ByteBuffer.wrap(MSG)));
        assertEquals(StreamException.Kind.STOPPED, e.kind());
        assertEquals(new ConnectionEvent.Stream(new StreamEvent.Stopped(s, 42)), server.pollEvent());
    }

    @Test
    void implicitOpen() throws Exception {
        Pair pair = new Pair();
        Connection[] c = connected(pair);
        StreamId s1 = c[0].openStream(Dir.UNI);
        StreamId s2 = c[0].openStream(Dir.UNI);
        c[0].write(s2, ByteBuffer.wrap(MSG));
        pair.drive();
        assertEquals(new ConnectionEvent.Stream(new StreamEvent.Opened(Dir.UNI)), c[1].pollEvent());
        assertEquals(s1, c[1].acceptStream(Dir.UNI));
        assertEquals(s2, c[1].acceptStream(Dir.UNI));
        assertNull(c[1].acceptStream(Dir.UNI));
    }

    @Test
    void zeroLengthCid() throws Exception {
        EndpointConfig zero = EndpointConfig.builder().cidLength(0).build();
        Pair pair = new Pair(zero, Pair.serverConfig(TransportConfig.defaults()), zero);
        Connection[] c = connected(pair);
        assertTrue(c[0].handshakeCid().isEmpty());
        assertTrue(c[0].remoteCid().isEmpty());
        byte[] data = new byte[100_000];
        new Random(5).nextBytes(data);
        assertArrayEquals(data, transfer(pair, c[0], c[1], data));
        c[0].close(pair.time, 42, "");
        pair.drive();
        c[1].close(pair.time, 42, "");
        pair.drive();
        assertEquals(0, pair.server.endpoint.openConnections());
        // A new connection from the same address works once the old one is gone
        pair.server.connections.clear();
        Connection again = pair.connect();
        Pair.assertConnected(again, pair.serverConnection());
    }

    @Test
    void keepAlive() {
        Pair pair = new Pair(EndpointConfig.defaults(), Pair.serverConfig(TransportConfig.builder()
                .keepAliveInterval(Duration.ofMillis(5)).maxIdleTimeout(Duration.ofMillis(10)).build()),
                EndpointConfig.defaults());
        Connection[] c = connected(pair);
        long end = pair.time + 200 * MS;
        while (pair.time < end) {
            if (!pair.step()) {
                long t = Math.min(pair.client.nextWakeup(), pair.server.nextWakeup());
                if (t != Long.MAX_VALUE) {
                    pair.time = t;
                }
            }
            assertFalse(c[0].isClosed());
            assertFalse(c[1].isClosed());
        }
    }

    @Test
    void cidRotation() {
        long lifetime = 2_000 * MS;
        EndpointConfig rotating = EndpointConfig.builder()
                .cidGenerator(new RandomConnectionIdGenerator(8, lifetime, new java.security.SecureRandom())).build();
        Pair pair = new Pair(rotating, Pair.serverConfig(TransportConfig.defaults()), EndpointConfig.defaults());
        long start = pair.time;
        Connection[] c = connected(pair);
        Connection server = c[1];
        long activeCount = Math.min(RemoteCidQueue.DEFAULT_LIMIT, LocalCidState.LOC_CID_COUNT);
        for (int round = 0; round < 5; round++) {
            // Halfway through a lifetime: each batch of IDs expired and was replaced at once
            long stop = start + round * lifetime + lifetime / 2;
            while (pair.time < stop) {
                if (!pair.step()) {
                    long t = Math.min(pair.client.nextWakeup(), pair.server.nextWakeup());
                    pair.time = t == Long.MAX_VALUE ? stop : Math.min(t, stop);
                }
            }
            List<Long> seqs = new ArrayList<>(server.localCids().keySet());
            assertEquals(round * activeCount, seqs.get(0), "round " + round + ": " + seqs);
            assertEquals(round * activeCount + activeCount - 1, seqs.get(seqs.size() - 1), "round " + round + ": " + seqs);
            assertFalse(c[0].isClosed());
            // Routes follow: the server endpoint knows exactly the active IDs
            assertEquals(server.localCids().size(), pair.server.endpoint.knownCids());
        }
    }

    @Test
    void cidRetirement() {
        Pair pair = new Pair();
        Connection[] c = connected(pair);
        Connection client = c[0];
        Connection server = c[1];
        server.rotateLocalCid(1, pair.time);
        pair.drive();
        assertFalse(client.isClosed());
        assertFalse(server.isClosed());
        assertEquals(1, client.remoteCidSequence());
        long next = Math.min(RemoteCidQueue.DEFAULT_LIMIT, LocalCidState.LOC_CID_COUNT) + 1;
        client.ping();
        server.rotateLocalCid(next, pair.time);
        pair.drive();
        assertFalse(client.isClosed());
        assertFalse(server.isClosed());
        assertEquals(next, client.remoteCidSequence());
        assertEquals(server.localCids().size(), pair.server.endpoint.knownCids());
    }

    @Test
    void finishStreamFlowControlReordered() throws Exception {
        Pair pair = new Pair();
        Connection[] c = connected(pair);
        Connection client = c[0];
        Connection server = c[1];
        StreamId s = client.openStream(Dir.UNI);
        client.write(s, ByteBuffer.wrap(MSG));
        pair.driveClient();
        pair.server.drive(pair.time);
        assertArrayEquals(MSG, readAvailable(server, s));
        pair.server.drive(pair.time);
        pair.server.delayOutbound();
        client.finish(s);
        pair.driveClient();
        pair.server.drive(pair.time);
        pair.server.finishDelay();
        pair.drive();
        assertEquals(new ConnectionEvent.Stream(new StreamEvent.Finished(s)), client.pollEvent());
        assertNull(client.pollEvent());
        assertEquals(new ConnectionEvent.Stream(new StreamEvent.Opened(Dir.UNI)), server.pollEvent());
        assertEquals(s, server.acceptStream(Dir.UNI));
        assertEquals(-1, server.read(s, ByteBuffer.allocate(10)));
    }

    @Test
    void handshake1rttHandling() throws Exception {
        Pair pair = new Pair();
        Connection client = pair.beginConnect(Pair.clientConfig());
        pair.driveClient();
        pair.driveServer();
        Connection server = pair.serverConnection();
        // The server has 1-RTT keys but waits for the client's Finished; hold that back
        pair.client.drive(pair.time);
        pair.client.delayOutbound();
        StreamId s = client.openStream(Dir.UNI);
        client.write(s, ByteBuffer.wrap(MSG));
        client.finish(s);
        pair.client.drive(pair.time);
        int early = pair.client.outbound.size();
        assertTrue(early > 0);
        pair.client.finishDelay();
        pair.driveClient();
        // Deliver only the 1-RTT data first
        List<Pair.Inbound> all = new ArrayList<>(pair.server.inbound);
        all.sort(java.util.Comparator.comparingLong(Pair.Inbound::sequence));
        pair.server.inbound.clear();
        pair.server.inbound.addAll(all.subList(0, early));
        pair.driveServer();
        assertTrue(server.isHandshaking());
        assertNull(server.acceptStream(Dir.UNI));
        pair.server.inbound.addAll(all.subList(early, all.size()));
        pair.drive();
        assertEquals(0, client.recovery().lostPackets());
        assertEquals(s, server.acceptStream(Dir.UNI));
        assertArrayEquals(MSG, readAvailable(server, s));
    }

    @Test
    void dataSentBeforeTheHandshakeIsConfirmedIsSentAgainWhenLost() throws Exception {
        // A client sends 1-RTT data as soon as its handshake completes, before HANDSHAKE_DONE
        // confirms it, when the probe timeout still ignores the application data space. Once
        // confirmed, loss detection must cover that data, or a lost packet of it is never sent
        // again and its stream stalls until the idle timeout.
        Pair pair = new Pair();
        Connection client = pair.beginConnect(Pair.clientConfig());
        pair.driveClient();
        pair.driveServer();
        pair.client.drive(pair.time);
        assertTrue(client.isEstablished(), "the client's handshake is complete");
        StreamId s = client.openStream(Dir.BI);
        client.write(s, ByteBuffer.wrap(MSG));
        client.finish(s);
        // Every 1-RTT packet the client sends until the handshake is confirmed is lost: the
        // request, and the connection IDs it issues
        int[] dropped = {0};
        pair.dropFromClient = d -> {
            // A PTO coalesces a 1-RTT probe behind the Handshake Finished; losing that datagram
            // would also lose the Finished, which this test does not model
            if (!confirmed(client) && hasOneRtt(d) && !hasHandshake(d)) {
                dropped[0]++;
                return true;
            }
            return false;
        };
        pair.drive();
        assertTrue(dropped[0] > 0);
        assertTrue(confirmed(client));
        Connection server = pair.serverConnection();
        assertEquals(s, server.acceptStream(Dir.BI));
        assertArrayEquals(MSG, readAvailable(server, s));
        assertTrue(client.recovery().lostPackets() > 0, "found lost, and sent again");
    }

    @Test
    void stopBeforeFinish() throws Exception {
        Pair pair = new Pair();
        Connection[] c = connected(pair);
        StreamId s = c[0].openStream(Dir.UNI);
        c[0].write(s, ByteBuffer.wrap(MSG));
        pair.drive();
        c[1].stopSending(s, 42);
        pair.drive();
        StreamException e = assertThrows(StreamException.class, () -> c[0].finish(s));
        assertEquals(StreamException.Kind.STOPPED, e.kind());
        assertEquals(42, e.errorCode());
    }

    @Test
    void stopDuringFinish() throws Exception {
        Pair pair = new Pair();
        Connection[] c = connected(pair);
        StreamId s = c[0].openStream(Dir.UNI);
        c[0].write(s, ByteBuffer.wrap(MSG));
        pair.drive();
        assertEquals(s, c[1].acceptStream(Dir.UNI));
        c[1].stopSending(s, 42);
        pair.driveServer();
        c[0].finish(s);
        pair.driveClient();
        assertEquals(new ConnectionEvent.Stream(new StreamEvent.Stopped(s, 42)),
                Pair.nextEvent(c[0], ConnectionEvent.Stream.class));
    }

    @Test
    void congestedTailLoss() throws Exception {
        Pair pair = new Pair();
        Connection client = connected(pair)[0];
        long target = 2048;
        StreamId s = client.openStream(Dir.UNI);
        while (window(client) > target) {
            client.write(s, ByteBuffer.wrap(new byte[1024]));
            pair.driveClient();
        }
        assertFalse(pair.server.inbound.isEmpty());
        pair.server.inbound.clear(); // the tail is lost
        pair.drive();
        assertTrue(window(client) >= target);
        client.write(s, ByteBuffer.wrap(new byte[1024]));
    }

    @Test
    void datagramSendReceive() {
        Pair pair = new Pair();
        Connection[] c = connected(pair);
        assertTrue(c[0].maxDatagramSize() > 0);
        c[0].sendDatagram(ByteBuffer.wrap("whee".getBytes(StandardCharsets.US_ASCII)));
        pair.drive();
        assertEquals(new ConnectionEvent.DatagramReceived(), c[1].pollEvent());
        assertEquals(ByteBuffer.wrap("whee".getBytes(StandardCharsets.US_ASCII)), c[1].receiveDatagram());
        assertNull(c[1].receiveDatagram());
    }

    @Test
    void datagramReceiveBufferOverflow() {
        int window = 100 + 2 * 32;
        Pair pair = new Pair(EndpointConfig.defaults(),
                Pair.serverConfig(TransportConfig.builder().datagramReceiveBufferSize(window).build()),
                EndpointConfig.defaults());
        Connection[] c = connected(pair);
        assertEquals(window - DatagramState.SIZE_BOUND, c[0].maxDatagramSize());
        byte[] d1 = new byte[34];
        Arrays.fill(d1, (byte) 0xab);
        byte[] d2 = new byte[34];
        Arrays.fill(d2, (byte) 0xbc);
        byte[] d3 = new byte[34];
        Arrays.fill(d3, (byte) 0xcd);
        c[0].sendDatagram(ByteBuffer.wrap(d1));
        c[0].sendDatagram(ByteBuffer.wrap(d2));
        c[0].sendDatagram(ByteBuffer.wrap(d3));
        pair.drive();
        assertEquals(new ConnectionEvent.DatagramReceived(), c[1].pollEvent());
        assertEquals(ByteBuffer.wrap(d2), c[1].receiveDatagram());
        assertEquals(ByteBuffer.wrap(d3), c[1].receiveDatagram());
        assertNull(c[1].receiveDatagram());
        c[0].sendDatagram(ByteBuffer.wrap(d1));
        pair.drive();
        assertEquals(ByteBuffer.wrap(d1), c[1].receiveDatagram());
    }

    @Test
    void datagramLargerThanSendBufferIsTooLarge() {
        Pair pair = new Pair();
        Connection client = pair.connect(Pair.clientConfig(TransportConfig.builder().datagramSendBufferSize(1).build()));
        assertThrows(IllegalArgumentException.class, () -> client.sendDatagram(ByteBuffer.allocate(2)));
    }

    @Test
    void maxDatagramSizeIncludesSendBufferCap() {
        int cap = 100; // well under what the path and the peer allow
        Pair pair = new Pair();
        Connection client = pair.connect(Pair.clientConfig(TransportConfig.builder().datagramSendBufferSize(cap).build()));
        Connection server = pair.serverConnection();
        Pair.assertConnected(client, server);
        pair.drive();
        assertEquals(cap, client.maxDatagramSize());
        client.sendDatagram(ByteBuffer.allocate(cap));
        IllegalArgumentException e =
                assertThrows(IllegalArgumentException.class, () -> client.sendDatagram(ByteBuffer.allocate(cap + 1)));
        assertEquals("datagram of " + (cap + 1) + " bytes exceeds " + cap, e.getMessage());
        pair.drive();
        Pair.drainEvents(server);
        assertEquals(ByteBuffer.allocate(cap), server.receiveDatagram());
        assertNull(server.receiveDatagram());
    }

    @Test
    void datagramUnsupported() {
        Pair pair = new Pair(EndpointConfig.defaults(),
                Pair.serverConfig(TransportConfig.builder().datagramReceiveBufferSize(0).build()),
                EndpointConfig.defaults());
        Connection[] c = connected(pair);
        assertEquals(-1, c[0].maxDatagramSize());
        assertThrows(IllegalStateException.class, () -> c[0].sendDatagram(ByteBuffer.allocate(0)));
    }

    @Test
    void largeInitial() {
        // A ClientHello with 1000 ALPN protocols spans several Initial packets
        TlsConfig serverTls = TlsConfig.builder().certificate(TestCerts.CA.issue(TestCerts.KeyType.P256, "localhost"))
                .alpnProtocols("p999").build();
        String[] protocols = new String[1000];
        for (int i = 0; i < protocols.length; i++) {
            protocols[i] = "p" + i;
        }
        TlsConfig clientTls = TlsConfig.builder().serverName("localhost").trustManager(TestCerts.CA.trustManager())
                .alpnProtocols(protocols).build();
        Pair pair = new Pair(EndpointConfig.defaults(), ServerConfig.builder(serverTls).build(),
                EndpointConfig.defaults());
        Connection client = pair.connect(ClientConfig.builder(clientTls).build());
        Pair.assertConnected(client, pair.serverConnection());
        assertEquals("p999", client.alpn());
    }

    @Test
    void finishAcked() throws Exception {
        Pair pair = new Pair();
        Connection[] c = connected(pair);
        StreamId s = c[0].openStream(Dir.UNI);
        c[0].write(s, ByteBuffer.wrap(MSG));
        pair.drive();
        // Send the FIN, then lose the ACK
        c[0].finish(s);
        pair.driveClient();
        pair.server.drive(pair.time);
        pair.server.outbound.clear();
        assertNull(Pair.nextEvent(c[0], ConnectionEvent.Stream.class), "no Finished before the FIN is acked");
        pair.drive();
        assertEquals(new ConnectionEvent.Stream(new StreamEvent.Finished(s)),
                Pair.nextEvent(c[0], ConnectionEvent.Stream.class));
        assertEquals(s, c[1].acceptStream(Dir.UNI));
        assertArrayEquals(MSG, readAvailable(c[1], s));
    }

    @Test
    void finishRetransmit() throws Exception {
        Pair pair = new Pair();
        Connection[] c = connected(pair);
        StreamId s = c[0].openStream(Dir.UNI);
        c[0].write(s, ByteBuffer.wrap(MSG));
        pair.drive();
        c[0].finish(s);
        pair.client.drive(pair.time);
        pair.client.outbound.clear(); // lose the FIN
        pair.drive();
        assertEquals(new ConnectionEvent.Stream(new StreamEvent.Finished(s)),
                Pair.nextEvent(c[0], ConnectionEvent.Stream.class));
        assertEquals(s, c[1].acceptStream(Dir.UNI));
        ByteBuffer buf = ByteBuffer.allocate(100);
        assertEquals(MSG.length, c[1].read(s, buf));
        assertEquals(-1, c[1].read(s, buf));
    }

    @Test
    void repeatedRequestResponse() throws Exception {
        Pair pair = new Pair(EndpointConfig.defaults(),
                Pair.serverConfig(TransportConfig.builder().maxConcurrentBidiStreams(1).build()),
                EndpointConfig.defaults());
        Connection[] c = connected(pair);
        byte[] request = "request".getBytes(StandardCharsets.US_ASCII);
        byte[] response = "response".getBytes(StandardCharsets.US_ASCII);
        for (int i = 0; i < 3; i++) {
            StreamId s = c[0].openStream(Dir.BI);
            assertNotNull(s, "round " + i);
            c[0].write(s, ByteBuffer.wrap(request));
            c[0].finish(s);
            pair.drive();
            assertEquals(s, c[1].acceptStream(Dir.BI));
            assertArrayEquals(request, readAvailable(c[1], s));
            c[1].write(s, ByteBuffer.wrap(response));
            c[1].finish(s);
            pair.drive();
            assertArrayEquals(response, readAvailable(c[0], s));
            pair.drive();
        }
    }

    @Test
    void handshakeAntiDeadlockProbe() {
        // The server's first flight is lost and it cannot resend for the anti-amplification limit:
        // the client's probe unblocks it
        Pair pair = new Pair();
        Connection client = pair.beginConnect(Pair.clientConfig());
        pair.driveClient();
        pair.server.drive(pair.time);
        pair.server.outbound.clear();
        pair.drive();
        assertEquals(new ConnectionEvent.HandshakeDataReady(), client.pollEvent());
        assertEquals(new ConnectionEvent.Connected(), client.pollEvent());
    }

    @Test
    void serverRespectsAntiAmplificationLimit() {
        // A large certificate chain cannot go out in one flight before the client is validated
        Pair pair = new Pair();
        Connection client = pair.beginConnect(Pair.clientConfig());
        pair.driveClient();
        long received = pair.datagramsFromClient;
        pair.server.drive(pair.time);
        long sent = 0;
        for (ByteBuffer d : pair.server.outbound) {
            sent += d.remaining();
        }
        assertTrue(sent <= 3 * 1200L * received, sent + " bytes after " + received + " datagrams");
        pair.drive();
        assertEquals(new ConnectionEvent.HandshakeDataReady(), client.pollEvent());
    }

    @Test
    void clientInitialsArePadded() {
        Pair pair = new Pair();
        pair.beginConnect(Pair.clientConfig());
        pair.client.drive(pair.time);
        for (ByteBuffer d : pair.client.outbound) {
            assertTrue(d.remaining() >= 1200, "client datagram of " + d.remaining());
        }
        pair.drive();
        Pair.assertConnected(pair.client.connections.get(0), pair.serverConnection());
    }

    @Test
    void connectDetectsMtu() throws Exception {
        Pair pair = new Pair();
        pair.mtu = 1400;
        Connection[] c = connected(pair);
        pair.drive();
        // Probes larger than the path are lost; the search settles below it
        byte[] data = new byte[200_000];
        transfer(pair, c[0], c[1], data);
        pair.drive();
        assertTrue(c[0].currentMtu() > 1200 && c[0].currentMtu() <= 1400, "MTU " + c[0].currentMtu());
    }

    @Test
    void mtuDiscoveryOff() throws Exception {
        Pair pair = new Pair();
        Connection client = pair.connect(Pair.clientConfig(TransportConfig.builder().mtuDiscovery(false).build()));
        Connection server = pair.serverConnection();
        Pair.drainEvents(server);
        transfer(pair, client, server, new byte[100_000]);
        assertEquals(1200, client.currentMtu());
    }

    @Test
    void rejectShortInitialDcid() {
        Endpoint client = new Endpoint(EndpointConfig.defaults(), null, true);
        Connection conn = client.connect(0, ClientConfig.builder(Pair.clientTls()).build(), Pair.address(4433),
                "localhost");
        ByteBuffer initial = conn.pollTransmit(0, 1).get(0).datagram();
        // Rewrite the 20-byte DCID length to 7 is not possible after protection; build an Initial
        // with a 7-byte DCID from scratch instead
        io.github.mahmoudimus.quic.ConnectionId shortDcid = io.github.mahmoudimus.quic.ConnectionId.of(new byte[7]);
        io.github.mahmoudimus.quic.crypto.Keys keys = io.github.mahmoudimus.quic.crypto.Keys.initial(QuicVersion.V1,
                shortDcid, false);
        ByteBuffer buf = ByteBuffer.allocate(1200);
        io.github.mahmoudimus.quic.packet.PacketBuilder b = new io.github.mahmoudimus.quic.packet.PacketBuilder(buf, 1200);
        ByteBuffer f = b.begin(new PacketHeader.Initial(QuicVersion.V1, shortDcid,
                io.github.mahmoudimus.quic.ConnectionId.of(new byte[8]), new byte[0], 0, 1), keys.local());
        f.put((byte) 0x01);
        b.finish(1200);
        Endpoint server = new Endpoint(EndpointConfig.defaults(), Pair.serverConfig(TransportConfig.defaults()), true);
        Endpoint.DatagramEvent e = server.handle(0, Pair.address(5000), 0, b.datagram());
        assertInstanceOf(Endpoint.DatagramEvent.Response.class, e);
        assertEquals(0, server.openConnections());
        assertTrue(initial.remaining() >= 1200);
    }

    @Test
    void connectionCap() {
        ServerConfig capped = ServerConfig.builder(Pair.serverTls()).maxConnections(1).build();
        Pair pair = new Pair(EndpointConfig.defaults(), capped, EndpointConfig.defaults());
        Connection first = pair.connect();
        Pair.assertConnected(first, pair.serverConnection());
        Connection second = pair.connect();
        ConnectionError reason = Pair.nextEvent(second, ConnectionEvent.ConnectionLost.class).reason();
        assertEquals(ConnectionError.Kind.CONNECTION_CLOSED, reason.kind());
        assertEquals(QuicException.CONNECTION_REFUSED, reason.code());
        assertEquals(1, pair.server.endpoint.openConnections());
    }

    @Test
    void statelessRetry() {
        ServerConfig retry = ServerConfig.builder(Pair.serverTls()).retry(true).build();
        Pair pair = new Pair(EndpointConfig.defaults(), retry, EndpointConfig.defaults());
        Connection client = pair.connect();
        Connection server = pair.serverConnection();
        Pair.assertConnected(client, server);
        assertEquals(1, pair.server.responses.size(), "one Retry");
        byte[] first = new byte[pair.server.responses.get(0).remaining()];
        pair.server.responses.get(0).duplicate().get(first);
        assertEquals(0xf0, first[0] & 0xf0, "a Retry packet");
    }

    @Test
    void retryTokenExpired() {
        java.time.Instant[] now = {java.time.Instant.parse("2026-01-01T00:00:00Z")};
        ServerConfig retry = ServerConfig.builder(Pair.serverTls()).retry(true).clock(() -> now[0]).build();
        Pair pair = new Pair(EndpointConfig.defaults(), retry, EndpointConfig.defaults());
        Connection client = pair.beginConnect(Pair.clientConfig());
        pair.driveClient();
        pair.driveServer(); // the Retry
        now[0] = now[0].plusSeconds(60); // the token expires before the client returns
        pair.drive();
        ConnectionError reason = Pair.nextEvent(client, ConnectionEvent.ConnectionLost.class).reason();
        assertEquals(ConnectionError.Kind.CONNECTION_CLOSED, reason.kind());
        assertEquals(QuicException.INVALID_TOKEN, reason.code());
    }

    @Test
    void retryWithLossAndSmallCids() {
        EndpointConfig small = EndpointConfig.builder().cidLength(4).build();
        ServerConfig retry = ServerConfig.builder(Pair.serverTls()).retry(true).build();
        Pair pair = new Pair(small, retry, small);
        pair.lossRate = 0.2;
        Connection client = pair.connect();
        Pair.assertConnected(client, pair.serverConnection());
    }

    @Test
    void connectionCloseInEveryHandshakeSpace() {
        // A server error during the handshake closes in Initial and Handshake packets
        TlsConfig requireClientCert = TlsConfig.builder()
                .certificate(TestCerts.CA.issue(TestCerts.KeyType.P256, "localhost"))
                .alpnProtocols(Pair.ALPN).clientAuth(io.github.mahmoudimus.quic.tls.ClientAuth.REQUIRE)
                .clientTrustManager(TestCerts.CA.trustManager()).build();
        Pair pair = new Pair(EndpointConfig.defaults(), ServerConfig.builder(requireClientCert).build(),
                EndpointConfig.defaults());
        Connection client = pair.connect();
        ConnectionError reason = Pair.nextEvent(client, ConnectionEvent.ConnectionLost.class).reason();
        assertEquals(ConnectionError.Kind.CONNECTION_CLOSED, reason.kind());
        assertTrue(reason.code() >= QuicException.CRYPTO_ERROR, Long.toHexString(reason.code()));
    }

    @Test
    void manyStreamsInterleaved() throws Exception {
        Pair pair = new Pair();
        Connection[] c = connected(pair);
        int count = 40;
        byte[][] payloads = new byte[count][];
        StreamId[] ids = new StreamId[count];
        Random r = new Random(6);
        for (int i = 0; i < count; i++) {
            payloads[i] = new byte[1000 + r.nextInt(20_000)];
            r.nextBytes(payloads[i]);
            ids[i] = c[0].openStream(Dir.BI);
            assertEquals(payloads[i].length, c[0].write(ids[i], ByteBuffer.wrap(payloads[i])));
            c[0].finish(ids[i]);
        }
        pair.drive();
        for (int i = 0; i < count; i++) {
            StreamId s = c[1].acceptStream(Dir.BI);
            assertNotNull(s);
            int index = (int) s.index();
            assertArrayEquals(payloads[index], readAvailable(c[1], s));
        }
    }

    @Test
    void keyLogWritesEverySecret() {
        List<String> lines = new ArrayList<>();
        KeyLog log = (label, random, secret) -> {
            addLine(lines, KeyLog.line(label, random, secret));
        };
        Pair pair = new Pair();
        Connection client = pair.connect(Pair.clientConfig(TransportConfig.builder().keyLog(log).build()));
        Pair.assertConnected(client, pair.serverConnection());
        assertEquals(4, lines.size(), lines.toString());
        assertTrue(lines.get(0).startsWith("CLIENT_HANDSHAKE_TRAFFIC_SECRET "));
        assertTrue(lines.get(3).startsWith("SERVER_TRAFFIC_SECRET_0 "));
    }

    private static void addLine(List<String> list, String s) {
        list.add(s);
    }

    @Test
    void qlogReportsPackets() {
        List<String> names = new ArrayList<>();
        Pair pair = new Pair();
        Connection client = pair.connect(Pair.clientConfig(TransportConfig.builder()
                .qlog((id, time, name, data) -> names.add(name)).build()));
        Pair.assertConnected(client, pair.serverConnection());
        assertTrue(names.contains("transport:packet_sent"));
        assertTrue(names.contains("transport:packet_received"));
    }

    @Test
    void newRenoCongestionControl() throws Exception {
        TransportConfig reno = TransportConfig.builder().congestionControl(TransportConfig.CongestionControl.NEW_RENO)
                .build();
        Pair pair = new Pair(EndpointConfig.defaults(), Pair.serverConfig(reno), EndpointConfig.defaults());
        Connection client = pair.connect(Pair.clientConfig(reno));
        Connection server = pair.serverConnection();
        Pair.drainEvents(server);
        pair.lossRate = 0.02;
        byte[] data = new byte[300_000];
        new Random(7).nextBytes(data);
        assertArrayEquals(data, transfer(pair, client, server, data));
        assertInstanceOf(io.github.mahmoudimus.quic.congestion.NewReno.class, client.recovery().congestion());
    }

    /**
     * A poll that sends everything the application wrote leaves the connection application
     * limited, as quinn's last poll_transmit, which builds nothing, does; a poll the congestion
     * window stops does not.
     */
    @Test
    void appLimitedAfterAPollRunsOutOfData() throws Exception {
        Pair pair = new Pair();
        Connection client = connected(pair)[0];
        StreamId s = client.openStream(Dir.UNI);
        client.write(s, ByteBuffer.wrap(new byte[3000]));
        List<Transmit> sent = client.pollTransmit(pair.time, 64);
        assertFalse(sent.isEmpty());
        assertTrue(client.recovery().isAppLimited(), "ran out of data");

        // Fill the window: the poll stops at the window, not for lack of data
        client.write(s, ByteBuffer.wrap(new byte[(int) client.congestionWindow() * 2]));
        while (!client.pollTransmit(pair.time, 64).isEmpty()) {
            assertFalse(client.recovery().isAppLimited());
        }
        assertFalse(client.recovery().isAppLimited(), "blocked by the window");
    }

    /** Sends frames in a 1-RTT packet protected with {@code keys} and {@code keyPhase}. */
    private static void injectOneRtt(Pair pair, Connection from, Connection to, DirectionalKeys keys, boolean keyPhase,
            long pn, Frame... frames) {
        ByteBuffer buf = ByteBuffer.allocate(Pair.DEFAULT_MTU);
        PacketBuilder builder = new PacketBuilder(buf, Pair.DEFAULT_MTU);
        int pnLen = PacketNumber.encodedLength(pn, from.recovery().space(SpaceId.DATA).largestAckedPacket());
        ByteBuffer out = builder.begin(new PacketHeader.Short(false, keyPhase, from.remoteCid(), pn, pnLen), keys);
        for (Frame f : frames) {
            f.encode(out);
        }
        builder.finish();
        to.handleDatagram(pair.time, pair.client.address, 0, builder.datagram());
    }

    @Test
    void stopSendingInReadyOrSendTransmitsResetStreamWithoutApplicationReset() throws Exception {
        // RFC 9000 section 3.5: receiving STOP_SENDING in Ready or Send MUST transmit RESET_STREAM
        // with the peer's error code without waiting for the application to call reset().
        Pair pair = new Pair();
        Connection[] c = connected(pair);
        Connection client = c[0];
        Connection server = c[1];

        // Case 1: Send state (client sent STREAM data, did not finish or reset)
        stopSendingInSendState(pair, client, server, null);

        // Case 2: Ready state (client sends STOP_SENDING on a fresh bidi stream before server sends)
        StreamId sReady = client.openStream(Dir.BI);
        client.stopSending(sReady, 77);
        pair.drive();
        assertNull(client.recvState(sReady), "server transmitted RESET_STREAM from Ready and client freed recv state");
        assertNull(server.sendState(sReady), "server RESET_STREAM acknowledged and send state released");
        assertEquals(sReady, server.acceptStream(Dir.BI));
        assertEquals(77, server.stopped(sReady));
        StreamException readyWrite = assertThrows(StreamException.class,
                () -> server.write(sReady, ByteBuffer.wrap(MSG)));
        assertEquals(StreamException.Kind.STOPPED, readyWrite.kind());
        assertEquals(77, readyWrite.errorCode());
        assertEquals(0, server.sendStreams(), "sendStreams stayed balanced after pre-accept STOP_SENDING reset");
    }

    @Test
    void stopSendingInSendStateTransmitsResetStreamAcrossKeyUpdate() throws Exception {
        // Either side may start a key update (RFC 9001 section 6) while the RESET_STREAM is in
        // flight; a routine one comes after a random number of packets. Here the client starts
        // one just before it sends the frame, or the server just as the frame reaches it.
        for (boolean byServer : new boolean[] {false, true}) {
            String who = byServer ? "server-initiated" : "client-initiated";
            Pair pair = forKeyUpdates();
            Connection[] c = connected(pair);
            Connection client = c[0];
            Connection server = c[1];
            stopSendingInSendState(pair, client, server, byServer ? server : client);
            assertEquals(1, client.keyUpdates(), who);
            assertEquals(1, server.keyUpdates(), who);
            assertEquals(client.keyPhase(), server.keyPhase(), who);
        }
    }

    /**
     * The client's stream is in Send when the server's STOP_SENDING arrives: the client must
     * answer with RESET_STREAM carrying the server's error code, checked in both endpoints' state
     * and on the wire.
     *
     * @param updater the side that starts a key update around the client's answer (the client
     *     just before it sends it, the server as it arrives), or null for none
     */
    private static void stopSendingInSendState(Pair pair, Connection client, Connection server, Connection updater)
            throws Exception {
        StreamId sSend = client.openStream(Dir.UNI);
        client.write(sSend, ByteBuffer.wrap(MSG));
        pair.drive();
        assertEquals(SendState.SEND, client.sendState(sSend));
        assertEquals(sSend, server.acceptStream(Dir.UNI));
        Pair.drainEvents(client);
        if (updater == client) {
            assertTrue(client.forceKeyUpdate());
        }

        // Capture the client's datagrams before the server consumes them, with the server's
        // receive keys at that moment. A key update during drive() (a routine one, or the one
        // forced here) means the keys read after it no longer open a packet sent before it, and
        // the keys read before it do not open a packet sent after it.
        List<ByteBuffer> captured = new ArrayList<>();
        List<DirectionalKeys> rxOnArrival = new ArrayList<>();
        pair.dropFromClient = d -> {
            captured.add(ByteBuffer.allocate(d.remaining()).put(d.duplicate()).flip());
            rxOnArrival.add(server.recovery().space(SpaceId.DATA).keys().remote());
            if (updater == server) {
                server.forceKeyUpdate();
            }
            return false;
        };
        server.stopSending(sSend, 42);
        pair.drive();
        pair.dropFromClient = d -> false;

        assertNull(server.recvState(sSend), "server received RESET_STREAM and freed receive state");
        assertNull(client.sendState(sSend), "client RESET_STREAM was acknowledged and send state released");
        assertEquals(new ConnectionEvent.Stream(new StreamEvent.Stopped(sSend, 42)),
                Pair.nextEvent(client, ConnectionEvent.Stream.class));
        assertEquals(42, client.stopped(sSend));
        StreamException writeErr = assertThrows(StreamException.class, () -> client.write(sSend, ByteBuffer.wrap(MSG)));
        assertEquals(StreamException.Kind.STOPPED, writeErr.kind());
        assertEquals(42, writeErr.errorCode());
        StreamException finishErr = assertThrows(StreamException.class, () -> client.finish(sSend));
        assertEquals(StreamException.Kind.STOPPED, finishErr.kind());
        assertEquals(42, finishErr.errorCode());

        // Verify the wire frame sent by client carried RESET_STREAM(sSend, 42, MSG.length)
        boolean sawResetStream = false;
        DirectionalKeys rxAfter = server.recovery().space(SpaceId.DATA).keys().remote();
        for (int i = 0; i < captured.size(); i++) {
            ByteBuffer d = captured.get(i);
            for (DirectionalKeys rx : List.of(rxOnArrival.get(i), rxAfter)) {
                ByteBuffer copy = ByteBuffer.allocate(d.remaining()).put(d.duplicate()).flip();
                ProtectedPacket pp = ProtectedPacket.parse(copy, EndpointConfig.defaults().cidLength());
                Packet dec = pp.type() == PacketType.ONE_RTT ? pp.unprotect(rx, -1) : null;
                if (dec != null) {
                    for (Frame f : FrameDecoder.decodeAll(dec.payload(), PacketType.ONE_RTT)) {
                        if (f instanceof Frame.ResetStream r && r.streamId() == sSend.value()
                                && r.errorCode() == 42 && r.finalSize() == MSG.length) {
                            sawResetStream = true;
                        }
                    }
                    break;
                }
            }
        }
        assertTrue(sawResetStream, "client must transmit RESET_STREAM with peer's STOP_SENDING error code");
    }

    @Test
    void outOfOrderCryptoPastBufferLimitClosesWithCryptoBufferExceeded() {
        // RFC 9000 section 7.5: out-of-order CRYPTO data past cryptoBufferSize closes with
        // CRYPTO_BUFFER_EXCEEDED; right at the bound stays open.
        int bound = 512;
        TransportConfig limited = TransportConfig.builder().cryptoBufferSize(bound).build();

        // In 1-RTT (established connection): right at the bound stays alive, 1 byte past closes
        Pair pair = new Pair(EndpointConfig.defaults(), Pair.serverConfig(limited), EndpointConfig.defaults());
        Connection[] c = connected(pair);
        Connection client = c[0];
        Connection server = c[1];
        assertEquals(0, server.recovery().space(SpaceId.DATA).cryptoStream().bytesRead());
        DirectionalKeys tx = client.recovery().space(SpaceId.DATA).keys().local();

        long pn1 = client.recovery().nextPacketNumber(SpaceId.DATA);
        injectOneRtt(pair, client, server, tx, client.keyPhase(), pn1,
                new Frame.Crypto(bound - 4, ByteBuffer.wrap(new byte[4])));
        assertFalse(server.isClosed(), "out-of-order CRYPTO ending right at cryptoBufferSize stays alive");

        long pn2 = client.recovery().nextPacketNumber(SpaceId.DATA);
        injectOneRtt(pair, client, server, tx, client.keyPhase(), pn2,
                new Frame.Crypto(bound, ByteBuffer.wrap(new byte[1])));
        ConnectionError reason = server.closeReason();
        assertNotNull(reason, "server closed when out-of-order CRYPTO exceeded cryptoBufferSize");
        assertEquals(ConnectionError.Kind.TRANSPORT_ERROR, reason.kind(), reason.toString());
        assertEquals(QuicException.CRYPTO_BUFFER_EXCEEDED, reason.code(), reason.toString());
        pair.drive();
        ConnectionError seen = client.closeReason();
        assertNotNull(seen, "client received CONNECTION_CLOSE");
        assertEquals(ConnectionError.Kind.CONNECTION_CLOSED, seen.kind(), seen.toString());
        assertEquals(QuicException.CRYPTO_BUFFER_EXCEEDED, seen.code(), seen.toString());

        // During the handshake (Handshake encryption level): right at bound stays alive, past closes
        Pair hsPair = new Pair(EndpointConfig.defaults(), Pair.serverConfig(limited), EndpointConfig.defaults());
        Connection hsClient = hsPair.beginConnect(Pair.clientConfig());
        hsPair.driveClient();
        hsPair.driveServer();
        hsPair.client.drive(hsPair.time); // client now has Handshake keys; Finished not delivered yet
        Connection hsServer = hsPair.serverConnection();
        assertTrue(hsServer.isHandshaking());
        assertEquals(0, hsServer.recovery().space(SpaceId.HANDSHAKE).cryptoStream().bytesRead());
        DirectionalKeys hsTx = hsClient.recovery().space(SpaceId.HANDSHAKE).keys().local();

        long hpn1 = hsClient.recovery().nextPacketNumber(SpaceId.HANDSHAKE);
        ByteBuffer b1 = ByteBuffer.allocate(Pair.DEFAULT_MTU);
        PacketBuilder pb1 = new PacketBuilder(b1, Pair.DEFAULT_MTU);
        ByteBuffer out1 = pb1.begin(new PacketHeader.Handshake(hsClient.version(), hsClient.remoteCid(),
                hsClient.handshakeCid(), hpn1, 2), hsTx);
        new Frame.Crypto(bound - 1, ByteBuffer.wrap(new byte[1])).encode(out1);
        pb1.finish();
        hsServer.handleDatagram(hsPair.time, hsPair.client.address, 0, pb1.datagram());
        assertFalse(hsServer.isClosed(), "Handshake CRYPTO right at bound stays alive");

        long hpn2 = hsClient.recovery().nextPacketNumber(SpaceId.HANDSHAKE);
        ByteBuffer b2 = ByteBuffer.allocate(Pair.DEFAULT_MTU);
        PacketBuilder pb2 = new PacketBuilder(b2, Pair.DEFAULT_MTU);
        ByteBuffer out2 = pb2.begin(new PacketHeader.Handshake(hsClient.version(), hsClient.remoteCid(),
                hsClient.handshakeCid(), hpn2, 2), hsTx);
        new Frame.Crypto(bound, ByteBuffer.wrap(new byte[1])).encode(out2);
        pb2.finish();
        hsServer.handleDatagram(hsPair.time, hsPair.client.address, 0, pb2.datagram());
        ConnectionError hsReason = hsServer.closeReason();
        assertNotNull(hsReason, "server closed during handshake on CRYPTO_BUFFER_EXCEEDED");
        assertEquals(ConnectionError.Kind.TRANSPORT_ERROR, hsReason.kind(), hsReason.toString());
        assertEquals(QuicException.CRYPTO_BUFFER_EXCEEDED, hsReason.code(), hsReason.toString());
    }

    @Test
    void secondKeyUpdateBeforeFirstIsAcknowledgedClosesWithKeyUpdateError() {
        // RFC 9001 section 6.7: a peer MUST NOT initiate a subsequent key update before the
        // previous one is acknowledged; receiving one closes with KEY_UPDATE_ERROR.
        byte[][] clientSecret0 = new byte[1][];
        KeyLog log = (label, random, secret) -> {
            if ("CLIENT_TRAFFIC_SECRET_0".equals(label)) {
                clientSecret0[0] = secret.clone();
            }
        };
        Pair pair = new Pair();
        Connection client = pair.connect(Pair.clientConfig(TransportConfig.builder().keyLog(log).build()));
        Connection server = pair.serverConnection();
        Pair.assertConnected(client, server);
        pair.drive();
        assertNotNull(clientSecret0[0], "captured CLIENT_TRAFFIC_SECRET_0");

        CipherSuite suite = client.tlsSession().cipherSuite();
        QuicVersion v = client.version();
        var headerKey = client.recovery().space(SpaceId.DATA).keys().local().header();
        byte[] secret1 = Keys.nextSecret(suite, clientSecret0[0], v);
        byte[] secret2 = Keys.nextSecret(suite, secret1, v);
        DirectionalKeys gen1 = new DirectionalKeys(headerKey, PacketKey.fromSecret(suite, secret1, v));
        DirectionalKeys gen2 = new DirectionalKeys(headerKey, PacketKey.fromSecret(suite, secret2, v));

        // First key update from client (key phase true): accepted by server, not yet acked by server
        long pn1 = client.recovery().nextPacketNumber(SpaceId.DATA);
        injectOneRtt(pair, client, server, gen1, true, pn1, new Frame.Ping());
        assertFalse(server.isClosed(), "first key update is valid");
        assertEquals(1, server.keyUpdates());
        assertTrue(server.keyPhase());

        // Second key update from client (key phase false) before server sends any packet in gen 1
        long pn2 = client.recovery().nextPacketNumber(SpaceId.DATA);
        injectOneRtt(pair, client, server, gen2, false, pn2, new Frame.Ping());
        ConnectionError reason = server.closeReason();
        assertNotNull(reason, "server closed on premature second key update");
        assertEquals(ConnectionError.Kind.TRANSPORT_ERROR, reason.kind(), reason.toString());
        assertEquals(QuicException.KEY_UPDATE_ERROR, reason.code(), reason.toString());
        pair.drive();
        ConnectionError seen = client.closeReason();
        assertNotNull(seen, "client received CONNECTION_CLOSE(KEY_UPDATE_ERROR)");
        assertEquals(ConnectionError.Kind.CONNECTION_CLOSED, seen.kind(), seen.toString());
        assertEquals(QuicException.KEY_UPDATE_ERROR, seen.code(), seen.toString());
    }

    @Test
    void forgedPacketsPastAeadIntegrityLimitCloseWithAeadLimitReached() throws Exception {
        // RFC 9001 section 6.6 & Appendix B: exceeding the AEAD integrity limit closes immediately
        // with AEAD_LIMIT_REACHED; staying at or below the limit keeps the connection alive.
        for (CipherSuite suite : new CipherSuite[] {CipherSuite.TLS_AES_128_GCM_SHA256,
                CipherSuite.TLS_CHACHA20_POLY1305_SHA256}) {
            Pair pair = new Pair();
            TlsConfig tls = TlsConfig.builder().serverName("localhost")
                    .trustManager(TestCerts.CA.trustManager()).alpnProtocols(Pair.ALPN)
                    .cipherSuites(suite).build();
            Connection client = pair.connect(ClientConfig.builder(tls).build());
            Connection server = pair.serverConnection();
            Pair.assertConnected(client, server);
            pair.drive();
            Pair.drainEvents(server);

            long limit = server.recovery().space(SpaceId.DATA).keys().local().packet().integrityLimit();
            long expectedLimit = suite.aes() ? PacketKey.AES_GCM_INTEGRITY_LIMIT
                    : PacketKey.CHACHA20_POLY1305_INTEGRITY_LIMIT;
            assertEquals(expectedLimit, limit, suite.toString());
            server.setAuthenticationFailuresForTest(limit - 2);

            // Build a real 1-RTT packet and corrupt its authentication tag to forge an invalid packet
            DirectionalKeys tx = client.recovery().space(SpaceId.DATA).keys().local();
            ByteBuffer forgedTemplate = ByteBuffer.allocate(Pair.DEFAULT_MTU);
            PacketBuilder pb = new PacketBuilder(forgedTemplate, Pair.DEFAULT_MTU);
            long pn = client.recovery().nextPacketNumber(SpaceId.DATA);
            ByteBuffer out = pb.begin(new PacketHeader.Short(false, client.keyPhase(), client.remoteCid(), pn, 4), tx);
            out.put((byte) 0x01); // PING
            pb.finish(64);
            ByteBuffer raw = pb.datagram();
            raw.put(raw.limit() - 1, (byte) (raw.get(raw.limit() - 1) ^ 0xff));

            // Failures limit-1 and limit: connection stays alive and still processes valid packets
            for (int i = 0; i < 2; i++) {
                ByteBuffer copy = ByteBuffer.allocate(raw.remaining()).put(raw.duplicate()).flip();
                server.handleDatagram(pair.time, pair.client.address, 0, copy);
                assertFalse(server.isClosed(), suite + " must stay alive at failure " + (limit - 1 + i));
            }
            long receivedBefore = server.receivedPackets();
            client.ping();
            pair.drive();
            assertTrue(server.receivedPackets() > receivedBefore, suite + " still accepts valid packets at the limit");
            assertFalse(server.isClosed());

            // Build a valid 1-RTT packet to verify no further packets are processed after AEAD_LIMIT_REACHED
            ByteBuffer validTemplate = ByteBuffer.allocate(Pair.DEFAULT_MTU);
            PacketBuilder validPb = new PacketBuilder(validTemplate, Pair.DEFAULT_MTU);
            long validPn = client.recovery().nextPacketNumber(SpaceId.DATA);
            ByteBuffer validOut = validPb.begin(
                    new PacketHeader.Short(false, client.keyPhase(), client.remoteCid(), validPn, 4), tx);
            validOut.put((byte) 0x01); // PING
            validPb.finish(64);
            ByteBuffer validRaw = validPb.datagram();

            // Failure limit+1: exceeds integrity limit -> immediate close sending CONNECTION_CLOSE(0x0f)
            ByteBuffer finalForged = ByteBuffer.allocate(raw.remaining()).put(raw.duplicate()).flip();
            server.handleDatagram(pair.time, pair.client.address, 0, finalForged);
            assertTrue(server.isClosed(), suite + " closed past integrity limit");
            assertFalse(server.isDrained(), suite + " enters closing state to send CONNECTION_CLOSE(0x0f)");
            ConnectionError reason = server.closeReason();
            assertNotNull(reason);
            assertEquals(ConnectionError.Kind.TRANSPORT_ERROR, reason.kind(), reason.toString());
            assertEquals(QuicException.AEAD_LIMIT_REACHED, reason.code(), reason.toString());
            ConnectionEvent.ConnectionLost lost = Pair.nextEvent(server, ConnectionEvent.ConnectionLost.class);
            assertNotNull(lost);
            assertEquals(QuicException.AEAD_LIMIT_REACHED, lost.reason().code());

            // Subsequent valid or forged packets are ignored while in State.CLOSED (RFC 9001 s6.6)
            long receivedAfter = server.receivedPackets();
            server.handleDatagram(pair.time, pair.client.address, 0,
                    ByteBuffer.allocate(validRaw.remaining()).put(validRaw.duplicate()).flip());
            server.handleDatagram(pair.time, pair.client.address, 0,
                    ByteBuffer.allocate(raw.remaining()).put(raw.duplicate()).flip());
            assertEquals(receivedAfter, server.receivedPackets(),
                    suite + " must not process packets after AEAD_LIMIT_REACHED");

            // Peer receives CONNECTION_CLOSE(AEAD_LIMIT_REACHED) and server drains at close timer
            long serverDatagramsBefore = pair.datagramsFromServer;
            pair.drive();
            assertTrue(pair.datagramsFromServer > serverDatagramsBefore,
                    suite + " server transmitted CONNECTION_CLOSE(AEAD_LIMIT_REACHED)");
            assertTrue(client.isClosed(), suite + " client received CONNECTION_CLOSE(AEAD_LIMIT_REACHED)");
            ConnectionError seen = client.closeReason();
            assertNotNull(seen, suite + " client closeReason populated");
            assertEquals(ConnectionError.Kind.CONNECTION_CLOSED, seen.kind(), seen.toString());
            assertEquals(QuicException.AEAD_LIMIT_REACHED, seen.code(), seen.toString());
            assertTrue(server.isDrained(), suite + " server drained after close timer");
            assertEquals(receivedAfter, server.receivedPackets(), "no more packets processed after AEAD_LIMIT_REACHED");
        }
    }
}

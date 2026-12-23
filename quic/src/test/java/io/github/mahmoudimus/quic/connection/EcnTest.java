package io.github.mahmoudimus.quic.connection;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.mahmoudimus.quic.crypto.Keys;
import io.github.mahmoudimus.quic.frame.Frame;
import io.github.mahmoudimus.quic.frame.FrameDecoder;
import io.github.mahmoudimus.quic.packet.Packet;
import io.github.mahmoudimus.quic.packet.PacketType;
import io.github.mahmoudimus.quic.packet.ProtectedPacket;
import java.io.ByteArrayOutputStream;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Random;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.Test;

/**
 * Sans-I/O ECN marking, {@code ACK_ECN} validation, CE congestion response, bleaching/corruption
 * disabling, PTO blackhole fallback, and path-migration ECN re-validation (RFC 9000 section 13.4,
 * RFC 9002 section 7.1).
 */
class EcnTest {

    private static final long MS = 1_000_000L;

    private static byte[] readAll(Connection c, StreamId id) throws StreamException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        ByteBuffer buf = ByteBuffer.allocate(16 * 1024);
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

    private static byte[] randomBytes(long seed, int size) {
        byte[] b = new byte[size];
        new Random(seed).nextBytes(b);
        return b;
    }

    @Test
    void ect0MarkedAndAckEcnValidatedAcrossSpaces() throws Exception {
        Pair pair = Pair.withEcn();
        pair.latency = 5 * MS;
        Connection client = pair.connect();
        Connection server = pair.serverConnection();
        Pair.assertConnected(client, server);

        assertTrue(client.recovery().sendingEcn());
        assertTrue(server.recovery().sendingEcn());
        assertTrue(pair.client.sent.stream().allMatch(s -> s.ecn() == 2), "client marked all packets ECT(0)");
        assertTrue(pair.server.sent.stream().allMatch(s -> s.ecn() == 2), "server marked all packets ECT(0)");

        byte[] payload = randomBytes(1, 32 * 1024);
        StreamId s = client.openStream(Dir.BI);
        client.write(s, ByteBuffer.wrap(payload));
        client.finish(s);
        pair.drive();

        assertEquals(s, server.acceptStream(Dir.BI));
        assertArrayEquals(payload, readAll(server, s));
        assertTrue(client.recovery().sendingEcn());
        assertTrue(server.recovery().sendingEcn());
        assertTrue(server.recovery().space(SpaceId.DATA).ecnCounters().ect0() > 0);
        assertEquals(0, server.recovery().space(SpaceId.DATA).ecnCounters().ect1());
        assertEquals(0, server.recovery().space(SpaceId.DATA).ecnCounters().ce());
        assertTrue(client.recovery().space(SpaceId.DATA).ecnCounters().ect0() > 0);
        assertTrue(client.recovery().path().ecnValidated);
        assertTrue(server.recovery().path().ecnValidated);
    }

    @Test
    void ceMarkingTriggersCongestionReductionWithoutPacketLoss() throws Exception {
        Pair pair = Pair.withEcn();
        pair.latency = 10 * MS;
        Connection client = pair.connect();
        Connection server = pair.serverConnection();
        Pair.assertConnected(client, server);

        long windowBefore = client.recovery().congestion().window();
        AtomicInteger ceInjected = new AtomicInteger();
        pair.clientEcn = ecn -> (ecn == 2 && ceInjected.incrementAndGet() <= 2) ? 3 : ecn;

        byte[] payload = randomBytes(2, 2048);
        StreamId s = client.openStream(Dir.BI);
        client.write(s, ByteBuffer.wrap(payload));
        client.finish(s);
        pair.drive();

        assertEquals(s, server.acceptStream(Dir.BI));
        assertArrayEquals(payload, readAll(server, s));
        assertTrue(server.recovery().space(SpaceId.DATA).ecnCounters().ce() >= 1);
        assertTrue(client.recovery().congestionEvents() >= 1, "CE feedback triggers congestion event");
        assertTrue(client.recovery().congestion().window() < windowBefore, "congestion window reduced on CE");
        assertEquals(0, client.recovery().lostPackets(), "no packet loss occurred");
        assertTrue(client.recovery().sendingEcn(), "valid CE feedback keeps ECN enabled");
    }

    @Test
    void bleachingDisablesOutboundEcnOnlyOnBleachedDirection() throws Exception {
        Pair pair = Pair.withEcn();
        pair.latency = 5 * MS;
        // Network bleaches client -> server ECN to Not-ECT (0), leaves server -> client ECT(0) intact.
        pair.clientEcn = ecn -> 0;

        Connection client = pair.connect();
        Connection server = pair.serverConnection();
        Pair.assertConnected(client, server);

        assertFalse(client.recovery().sendingEcn(), "client disabled ECN after bleaching");
        assertTrue(client.recovery().path().ecnFailed);
        assertTrue(server.recovery().sendingEcn(), "server keeps ECN enabled on unbleached return path");

        int sentBefore = pair.client.sent.size();
        StreamId s = client.openStream(Dir.BI);
        client.write(s, ByteBuffer.wrap("after-bleach".getBytes(StandardCharsets.US_ASCII)));
        client.finish(s);
        pair.drive();

        List<Pair.Sent> later = pair.client.sent.subList(sentBefore, pair.client.sent.size());
        assertFalse(later.isEmpty());
        assertTrue(later.stream().allMatch(pkt -> pkt.ecn() == 0), "subsequent client packets send Not-ECT");
        assertTrue(server.recovery().sendingEcn());
    }

    @Test
    void ect1CorruptionDisablesOutboundEcn() {
        Pair pair = Pair.withEcn();
        pair.latency = 5 * MS;
        pair.clientEcn = ecn -> ecn == 2 ? 1 : ecn;

        Connection client = pair.connect();
        Connection server = pair.serverConnection();
        Pair.assertConnected(client, server);

        assertFalse(client.recovery().sendingEcn(), "ECT(1) remarking is rejected as ECN corruption");
        assertTrue(client.recovery().path().ecnFailed);
        assertTrue(server.recovery().sendingEcn());
    }

    @Test
    void ackWithoutEcnCountsOnlyDisablesEcnWhenMarkedPacketIsAcked() throws Exception {
        RecoveryTest.FakeClock clock = new RecoveryTest.FakeClock();
        TimerTable timers = new TimerTable();
        RecoveryTest.Recorder rec = new RecoveryTest.Recorder();
        Recovery r = new Recovery(Side.CLIENT, RecoveryConfig.DEFAULT, timers, new Random(3), clock.now);
        r.packetNumberFilter = PacketNumberFilter.disabled();
        r.setHandshakeConfirmed(true);

        // Packet 0 sent while ECN is disabled -> ecnMarked == false
        r.setSendingEcn(false);
        long pn0 = r.nextPacketNumber(SpaceId.DATA);
        SentPacket p0 = SentPacket.of(clock.now, 1200, true);
        r.onPacketSent(clock.now, SpaceId.DATA, pn0, p0);
        assertFalse(p0.ecnMarked());

        // Re-enable ECN before ACK of packet 0 arrives (e.g. path change)
        r.setSendingEcn(true);
        clock.advance(10 * MS);
        r.onAckReceived(clock.now, SpaceId.DATA, Frame.Ack.of(0, null, pn0), rec);
        assertTrue(r.sendingEcn(), "ACK without ECN counts for unmarked packet must not disable ECN");

        // Packet 1 sent while ECN is enabled -> ecnMarked == true
        long pn1 = r.nextPacketNumber(SpaceId.DATA);
        SentPacket p1 = SentPacket.of(clock.now, 1200, true);
        r.onPacketSent(clock.now, SpaceId.DATA, pn1, p1);
        assertTrue(p1.ecnMarked());
        clock.advance(10 * MS);
        r.onAckReceived(clock.now, SpaceId.DATA, Frame.Ack.of(0, null, pn1), rec);
        assertFalse(r.sendingEcn(), "ACK without ECN counts for ECN-marked packet disables ECN");
    }

    @Test
    void handshakeEcnBlackholeFallsBackToNotEctAfterTwoPtos() throws Exception {
        Pair pair = Pair.withEcn();
        pair.latency = 10 * MS;
        // Drop every ECN-marked packet in both directions (total ECN blackhole).
        pair.clientEcn = ecn -> ecn != 0 ? -1 : 0;
        pair.serverEcn = ecn -> ecn != 0 ? -1 : 0;

        Connection client = pair.connect();
        Connection server = pair.serverConnection();
        Pair.assertConnected(client, server);

        assertFalse(client.recovery().sendingEcn(), "client fell back to Not-ECT");
        assertFalse(server.recovery().sendingEcn(), "server fell back to Not-ECT");
        assertTrue(client.recovery().probeTimeouts() >= 2, "client took 2 PTOs before disabling ECN");
        assertTrue(server.recovery().probeTimeouts() >= 2, "server took 2 PTOs before disabling ECN");

        byte[] msg = "survived-blackhole".getBytes(StandardCharsets.US_ASCII);
        StreamId s = client.openStream(Dir.BI);
        client.write(s, ByteBuffer.wrap(msg));
        client.finish(s);
        pair.drive();

        assertEquals(s, server.acceptStream(Dir.BI));
        assertArrayEquals(msg, readAll(server, s));
    }

    @Test
    void midConnectionEcnBlackholeFallsBackAfterThreePtos() throws Exception {
        Pair pair = Pair.withEcn();
        pair.latency = 10 * MS;
        Connection client = pair.connect();
        Connection server = pair.serverConnection();
        Pair.assertConnected(client, server);
        assertTrue(client.recovery().path().ecnValidated);

        // Route shifts mid-connection onto a link that blackholes ECN-marked packets.
        pair.clientEcn = ecn -> ecn != 0 ? -1 : 0;

        byte[] payload = randomBytes(7, 16 * 1024);
        StreamId s = client.openStream(Dir.BI);
        client.write(s, ByteBuffer.wrap(payload));
        client.finish(s);
        pair.drive();

        assertFalse(client.recovery().sendingEcn(), "validated path fell back to Not-ECT after 3 PTOs");
        assertTrue(client.recovery().probeTimeouts() >= 3);
        assertEquals(s, server.acceptStream(Dir.BI));
        assertArrayEquals(payload, readAll(server, s));
    }

    @Test
    void pathMigrationRevalidatesEcnAfterCorruptionOnPreviousPath() throws Exception {
        Pair pair = Pair.withEcn();
        pair.latency = 5 * MS;
        Connection client = pair.connect();
        Connection server = pair.serverConnection();
        Pair.assertConnected(client, server);
        assertTrue(client.recovery().sendingEcn());

        // Path 0 starts corrupting ECT(0) -> ECT(1): client disables ECN on Path 0.
        pair.clientEcn = ecn -> ecn == 2 ? 1 : ecn;
        StreamId s1 = client.openStream(Dir.BI);
        client.write(s1, ByteBuffer.wrap("on-corrupt-path".getBytes(StandardCharsets.US_ASCII)));
        client.finish(s1);
        pair.drive();
        assertFalse(client.recovery().sendingEcn());

        // Send another stream while ECN is disabled on Path 0 so peer keeps reporting historical ect1 > 0.
        StreamId s2 = client.openStream(Dir.BI);
        client.write(s2, ByteBuffer.wrap("unmarked-on-path0".getBytes(StandardCharsets.US_ASCII)));
        client.finish(s2);
        pair.drive();
        assertFalse(client.recovery().sendingEcn());

        // Client migrates to a new local address on a clean ECN-capable path.
        InetSocketAddress newClientAddr = Pair.address(50099);
        pair.client.addresses.add(newClientAddr);
        pair.clientEcn = ecn -> ecn;
        client.rebind(pair.time, newClientAddr);
        assertTrue(client.recovery().sendingEcn(), "new path re-arms ECN validation");

        int sentBefore = pair.client.sent.size();
        byte[] msg3 = "clean-new-path".getBytes(StandardCharsets.US_ASCII);
        StreamId s3 = client.openStream(Dir.BI);
        client.write(s3, ByteBuffer.wrap(msg3));
        client.finish(s3);
        pair.drive();

        assertTrue(client.recovery().sendingEcn(), "ECN validated cleanly on new path despite prior ect1 count");
        assertTrue(client.recovery().path().ecnValidated);
        List<Pair.Sent> newPathPackets = pair.client.sent.subList(sentBefore, pair.client.sent.size());
        assertTrue(newPathPackets.stream().anyMatch(p -> p.ecn() == 2));
        assertEquals(s1, server.acceptStream(Dir.BI));
        assertEquals(s2, server.acceptStream(Dir.BI));
        assertEquals(s3, server.acceptStream(Dir.BI));
        assertArrayEquals(msg3, readAll(server, s3));
    }

    @Test
    void transportConfigEcnFalseDisablesOutboundMarkingWhileStillCountingInboundEcn() {
        TransportConfig noOutboundEcn = TransportConfig.builder().ecn(false).build();
        Pair pair = new Pair(
                EndpointConfig.defaults(),
                Pair.serverConfig(TransportConfig.defaults()),
                EndpointConfig.defaults(),
                true);
        Connection client = pair.connect(Pair.clientConfig(noOutboundEcn));
        Connection server = pair.serverConnection();
        Pair.assertConnected(client, server);

        assertFalse(client.recovery().sendingEcn(), "client TransportConfig.ecn(false) never marks ECN");
        assertTrue(pair.client.sent.stream().allMatch(p -> p.ecn() == 0));
        assertTrue(server.recovery().sendingEcn(), "server still sends ECT(0) and receives ACK_ECN from client");
        assertTrue(client.recovery().space(SpaceId.DATA).ecnCounters().ect0() > 0);
    }

    @Test
    void closePacketBundlesAckEcnWhenPendingAcksExist() throws Exception {
        // (Seeded: the client's first key update, after a random number of packets, would come between.)
        Pair pair = Pair.seeded(1, TransportConfig.defaults(), true);
        Connection client = pair.connect(pair.client(TransportConfig.defaults()));
        Connection server = pair.serverConnection();
        Pair.assertConnected(client, server);
        pair.drive();

        // Deliver one 1-RTT packet from server to client with ECT(0), then immediately close client
        // before max_ack_delay expires so writeCloseFrames bundles the pending ACK with ECN counts.
        server.ping();
        List<Transmit> serverOut = server.pollTransmit(pair.time, 4);
        assertEquals(1, serverOut.size());
        assertEquals(2, serverOut.get(0).ecn());
        client.handleDatagram(pair.time, server.remoteAddress(), 2, serverOut.get(0).datagram());
        client.close(pair.time, 0, "done");

        List<Transmit> closeOut = client.pollTransmit(pair.time, 4);
        assertEquals(1, closeOut.size());
        ProtectedPacket pp = ProtectedPacket.parse(closeOut.get(0).datagram().duplicate(), 8);
        assertEquals(PacketType.ONE_RTT, pp.type());
        Keys serverDataKeys = server.recovery().space(SpaceId.DATA).keys();
        assertNotNull(serverDataKeys);
        Packet decrypted = pp.unprotect(serverDataKeys.remote(),
                server.recovery().space(SpaceId.DATA).rxPacket);
        assertNotNull(decrypted);
        List<Frame> frames = FrameDecoder.decodeAll(decrypted.payload(), PacketType.ONE_RTT);
        Frame.Ack bundledAck = frames.stream()
                .filter(Frame.Ack.class::isInstance)
                .map(Frame.Ack.class::cast)
                .findFirst()
                .orElseThrow();
        assertNotNull(bundledAck.ecn(), "ACK bundled in CONNECTION_CLOSE carries ACK_ECN counts");
        assertTrue(bundledAck.ecn().ect0() > 0);
    }

    @Test
    void earlyOneRttBeforeHandshakeFinishedPreservesInboundEcn() throws Exception {
        Pair pair = Pair.withEcn();
        Connection client = pair.beginConnect(Pair.clientConfig());
        // Step 1: client sends Initial -> server replies Initial + Handshake
        pair.driveClient();
        pair.driveServer();
        // Step 2: client processes server flight, completes TLS, and becomes ESTABLISHED
        pair.client.drive(pair.time);
        assertTrue(client.isEstablished());

        // Queue 1-RTT stream data on client so pollTransmit emits a Handshake Finished datagram
        // followed by a 1-RTT application datagram (or split them across two datagrams).
        byte[] msg = new byte[1300];
        new Random(9).nextBytes(msg);
        StreamId s = client.openStream(Dir.BI);
        client.write(s, ByteBuffer.wrap(msg));
        client.finish(s);

        List<Transmit> flight = client.pollTransmit(pair.time, 8);
        assertTrue(flight.size() >= 2, "expected Handshake Finished + separate 1-RTT datagram, got " + flight.size());
        Connection server = pair.serverConnection();

        // Deliver the 1-RTT packet (flight.get(1)) BEFORE Handshake Finished (flight.get(0))!
        server.handleDatagram(pair.time, pair.client.address, flight.get(1).ecn(), flight.get(1).datagram());
        server.handleDatagram(pair.time, pair.client.address, flight.get(0).ecn(), flight.get(0).datagram());
        for (int i = 2; i < flight.size(); i++) {
            server.handleDatagram(pair.time, pair.client.address, flight.get(i).ecn(), flight.get(i).datagram());
        }
        pair.drive();

        assertEquals(s, server.acceptStream(Dir.BI));
        assertArrayEquals(msg, readAll(server, s));
        assertTrue(server.recovery().space(SpaceId.DATA).ecnCounters().ect0() >= 1,
                "early 1-RTT packet replayed with its received ECN codepoint");
        assertTrue(client.recovery().sendingEcn(),
                "client ECN must not fail with false bleaching when early 1-RTT overtakes Finished");
    }

    @Test
    void mixedPathAckDoesNotPoisonNewPathWithOldPathCorruption() throws Exception {
        RecoveryTest.FakeClock clock = new RecoveryTest.FakeClock();
        TimerTable timers = new TimerTable();
        RecoveryTest.Recorder rec = new RecoveryTest.Recorder();
        Recovery r = new Recovery(Side.CLIENT, RecoveryConfig.DEFAULT, timers, new Random(5), clock.now);
        r.packetNumberFilter = PacketNumberFilter.disabled();
        r.setHandshakeConfirmed(true);

        // Send P0 on path generation 0 (ecnMarked = true)
        long pn0 = r.nextPacketNumber(SpaceId.DATA);
        r.onPacketSent(clock.now, SpaceId.DATA, pn0, SentPacket.of(clock.now, 1200, true));

        // Switch to path generation 1 before P0 is acknowledged
        clock.advance(5 * MS);
        PathData path1 = PathData.create(RecoveryConfig.DEFAULT, Pair.address(4433), Pair.address(50001), -1, 1, clock.now);
        path1.validated = true;
        r.setPath(path1, true);

        // Send P1 on path generation 1 (ecnMarked = true)
        long pn1 = r.nextPacketNumber(SpaceId.DATA);
        r.onPacketSent(clock.now, SpaceId.DATA, pn1, SentPacket.of(clock.now, 1200, true));

        // Combined ACK for [pn0 (corrupted to ECT(1) on old path), pn1 (clean ECT(0) on new path)]
        clock.advance(10 * MS);
        r.onAckReceived(clock.now, SpaceId.DATA,
                Frame.Ack.of(0, new Frame.EcnCounts(1, 1, 0), pn0, pn1), rec);
        assertTrue(r.sendingEcn(), "mixed-path ACK must advance baseline without poisoning new path");
        assertFalse(r.path().ecnValidated, "mixed-path ACK does not yet mark new path validated");

        // Next pure new-path packet P2 validates cleanly against the advanced baseline (1, 1, 0) -> (2, 1, 0)
        long pn2 = r.nextPacketNumber(SpaceId.DATA);
        r.onPacketSent(clock.now, SpaceId.DATA, pn2, SentPacket.of(clock.now, 1200, true));
        clock.advance(10 * MS);
        r.onAckReceived(clock.now, SpaceId.DATA,
                Frame.Ack.of(0, new Frame.EcnCounts(2, 1, 0), pn2), rec);
        assertTrue(r.sendingEcn(), "pure new-path ACK validates ECN cleanly");
        assertTrue(r.path().ecnValidated);
    }
}

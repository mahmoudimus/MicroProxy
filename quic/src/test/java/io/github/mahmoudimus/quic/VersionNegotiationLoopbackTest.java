package io.github.mahmoudimus.quic;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.mahmoudimus.quic.connection.ClientConfig;
import io.github.mahmoudimus.quic.connection.EndpointConfig;
import io.github.mahmoudimus.quic.connection.ServerConfig;
import io.github.mahmoudimus.quic.packet.PacketDecodeException;
import io.github.mahmoudimus.quic.packet.PacketType;
import io.github.mahmoudimus.quic.packet.ProtectedPacket;
import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.SocketAddress;
import java.nio.ByteBuffer;
import java.nio.channels.ClosedChannelException;
import java.nio.channels.DatagramChannel;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

/**
 * Server compatible version negotiation over real UDP sockets: a {@link QuicClient} in version 1
 * that offers version 2 against a {@link QuicServer} with {@link
 * ServerConfig.Builder#compatibleVersionNegotiation} on, through a relay that records the version
 * of every long header packet each way. The outcome is read from the packets, not only from the
 * connections: the server's packets are all version 2 and the client's first Initial version 1
 * (a forced version 2 handshake would show version 2 from the start).
 */
@Timeout(value = 60, unit = TimeUnit.SECONDS)
class VersionNegotiationLoopbackTest {

    private static final Duration TIMEOUT = Duration.ofSeconds(20);

    /** A long header packet seen by the relay. */
    record Seen(PacketType type, QuicVersion version) {}

    /**
     * A UDP relay on loopback between one client and a server: what reaches {@link #address()}
     * goes to the server from a socket of its own, and what the server answers goes back to the
     * client. It records every long header packet each way.
     */
    static final class Relay implements AutoCloseable {
        private final DatagramChannel front;
        private final DatagramChannel back;
        private volatile SocketAddress client;
        final List<Seen> toServer = new CopyOnWriteArrayList<>();
        final List<Seen> toClient = new CopyOnWriteArrayList<>();

        Relay(InetSocketAddress server) throws IOException {
            InetSocketAddress loopback = new InetSocketAddress(InetAddress.getLoopbackAddress(), 0);
            front = DatagramChannel.open().bind(loopback);
            back = DatagramChannel.open().bind(loopback).connect(server);
            Thread.ofVirtual().name("relay-to-server").start(() -> pump(front, true));
            Thread.ofVirtual().name("relay-to-client").start(() -> pump(back, false));
        }

        InetSocketAddress address() throws IOException {
            return (InetSocketAddress) front.getLocalAddress();
        }

        private void pump(DatagramChannel from, boolean toServerSide) {
            ByteBuffer buf = ByteBuffer.allocate(65536);
            try {
                while (true) {
                    buf.clear();
                    SocketAddress sender = from.receive(buf);
                    buf.flip();
                    record(buf, toServerSide ? toServer : toClient);
                    if (toServerSide) {
                        client = sender;
                        back.write(buf);
                    } else if (client != null) {
                        front.send(buf, client);
                    }
                }
            } catch (ClosedChannelException e) {
                // closed
            } catch (IOException e) {
                // the test fails on its own if packets stop flowing
            }
        }

        private static void record(ByteBuffer datagram, List<Seen> into) {
            ByteBuffer in = datagram.duplicate();
            while (in.hasRemaining()) {
                ProtectedPacket p;
                try {
                    p = ProtectedPacket.parse(in, EndpointConfig.defaults().cidLength());
                } catch (PacketDecodeException e) {
                    return;
                }
                if (!p.type().isLongHeader()) {
                    return;
                }
                into.add(new Seen(p.type(), p.version()));
            }
        }

        @Override
        public void close() throws IOException {
            front.close();
            back.close();
        }
    }

    private static EchoServer server(ServerConfig.Builder config, QuicVersion... preference) throws IOException {
        return new EchoServer(config.compatibleVersionNegotiation(true).build(),
                EndpointConfig.builder().supportedVersions(preference).build());
    }

    private static ServerConfig.Builder serverConfig() {
        return LoopbackTest.serverConfig(LoopbackTest.fastTransport()).toBuilder();
    }

    private static ClientConfig offeringVersion2() {
        ClientConfig base = LoopbackTest.clientConfig(LoopbackTest.fastTransport());
        return ClientConfig.builder(base.tls()).transport(base.transport()).compatibleVersions(QuicVersion.V2).build();
    }

    private static QuicClient client(ClientConfig config) throws IOException {
        return QuicClient.create(config, new InetSocketAddress("127.0.0.1", 0), EndpointConfig.defaults());
    }

    private static List<QuicVersion> versions(List<Seen> seen, PacketType type) {
        List<QuicVersion> out = new ArrayList<>();
        for (Seen s : seen) {
            if ((type == null ? s.type() != PacketType.RETRY : s.type() == type) && !out.contains(s.version())) {
                out.add(s.version());
            }
        }
        return out;
    }

    @Test
    void serverMovesAVersion1ClientThatOffersVersion2ToVersion2() throws Exception {
        try (EchoServer server = server(serverConfig(), QuicVersion.V2, QuicVersion.V1);
                Relay relay = new Relay(server.address());
                QuicClient client = client(offeringVersion2())) {
            QuicConnection c = client.connect(relay.address(), "localhost", TIMEOUT);
            byte[] d = LoopbackTest.data(5, 200_000);
            assertArrayEquals(EchoServer.sha256().digest(d), LoopbackTest.echo(c, d));

            assertEquals(QuicVersion.V2, c.version());
            assertEquals(QuicVersion.V1, c.withLock(() -> c.connection().originalVersion()));
            assertEquals(QuicVersion.V2, c.withLock(() -> c.connection().authenticatedVersion()));
            QuicConnection accepted = server.accepted.poll(10, TimeUnit.SECONDS);
            assertEquals(QuicVersion.V2, accepted.version());
            assertEquals(QuicVersion.V1, accepted.withLock(() -> accepted.connection().originalVersion()));
            assertEquals(0, server.accepted.size(), "one connection");

            assertEquals(new Seen(PacketType.INITIAL, QuicVersion.V1), relay.toServer.get(0));
            assertEquals(List.of(QuicVersion.V2), versions(relay.toClient, null), "every server packet in version 2");
            assertTrue(versions(relay.toClient, PacketType.HANDSHAKE).contains(QuicVersion.V2));
            assertEquals(List.of(QuicVersion.V2), versions(relay.toServer, PacketType.HANDSHAKE));
            c.close();
            assertTrue(server.errors().isEmpty(), server.errors().toString());
        }
    }

    @Test
    void retryStaysInVersion1AndTheServerSwitchesAfterIt() throws Exception {
        try (EchoServer server = server(serverConfig().retry(true), QuicVersion.V2, QuicVersion.V1);
                Relay relay = new Relay(server.address());
                QuicClient client = client(offeringVersion2())) {
            QuicConnection c = client.connect(relay.address(), "localhost", TIMEOUT);
            byte[] d = LoopbackTest.data(6, 50_000);
            assertArrayEquals(EchoServer.sha256().digest(d), LoopbackTest.echo(c, d));

            assertEquals(QuicVersion.V2, c.version());
            assertEquals(List.of(QuicVersion.V1), versions(relay.toClient, PacketType.RETRY));
            List<Seen> initials = relay.toServer.stream().filter(s -> s.type() == PacketType.INITIAL).toList();
            assertEquals(QuicVersion.V1, initials.get(0).version());
            assertEquals(QuicVersion.V1, initials.get(1).version(), "the Initial with the Retry token");
            assertEquals(List.of(QuicVersion.V2), versions(relay.toClient, null));
            assertEquals(1, server.server.endpointStats().retriesSent());
            c.close();
        }
    }

    @Test
    void serverThatPrefersVersion1KeepsAClientThatOffersVersion2() throws Exception {
        try (EchoServer server = server(serverConfig(), QuicVersion.V1, QuicVersion.V2);
                Relay relay = new Relay(server.address());
                QuicClient client = client(offeringVersion2())) {
            QuicConnection c = client.connect(relay.address(), "localhost", TIMEOUT);
            byte[] d = LoopbackTest.data(7, 20_000);
            assertArrayEquals(EchoServer.sha256().digest(d), LoopbackTest.echo(c, d));

            assertEquals(QuicVersion.V1, c.version());
            assertEquals(QuicVersion.V1, c.withLock(() -> c.connection().authenticatedVersion()));
            assertEquals(List.of(QuicVersion.V1), versions(relay.toClient, null));
            assertFalse(relay.toClient.isEmpty());
            c.close();
        }
    }
}

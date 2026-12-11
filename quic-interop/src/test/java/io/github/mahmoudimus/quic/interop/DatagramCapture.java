package io.github.mahmoudimus.quic.interop;

import io.github.mahmoudimus.quic.CipherSuite;
import io.github.mahmoudimus.quic.QuicVersion;
import io.github.mahmoudimus.quic.crypto.DirectionalKeys;
import io.github.mahmoudimus.quic.frame.Frame;
import io.github.mahmoudimus.quic.frame.FrameDecoder;
import io.github.mahmoudimus.quic.packet.PacketType;
import io.github.mahmoudimus.quic.packet.ProtectedPacket;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.nio.channels.DatagramChannel;
import java.util.ArrayList;
import java.util.BitSet;
import java.util.HashMap;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;

/** Records real UDP traffic while forwarding it immediately, without scheduling or RTT delays. */
final class DatagramCapture implements AutoCloseable {
    private final DatagramChannel socket;
    private final List<byte[]> clientPackets = new CopyOnWriteArrayList<>();
    private final List<byte[]> serverPackets = new CopyOnWriteArrayList<>();
    private final Thread receiver;

    DatagramCapture(InetSocketAddress server) throws IOException {
        socket = DatagramChannel.open();
        socket.bind(new InetSocketAddress(server.getAddress(), 0));
        receiver = Thread.ofVirtual().start(() -> {
            InetSocketAddress client = null;
            try {
                while (socket.isOpen()) {
                    ByteBuffer packet = ByteBuffer.allocate(65_535);
                    InetSocketAddress from = (InetSocketAddress) socket.receive(packet);
                    packet.flip();
                    if (from.equals(server)) {
                        if (client != null) {
                            serverPackets.add(copy(packet));
                            socket.send(packet, client);
                        }
                    } else {
                        client = from;
                        clientPackets.add(copy(packet));
                        socket.send(packet, server);
                    }
                }
            } catch (IOException closed) {
                // close() releases the blocking receive.
            }
        });
    }

    private static byte[] copy(ByteBuffer packet) {
        byte[] copy = new byte[packet.remaining()];
        packet.duplicate().get(copy);
        return copy;
    }

    int port() throws IOException { return ((InetSocketAddress) socket.getLocalAddress()).getPort(); }

    record Bytes(long zeroRttStream, long oneRttPackets) {}

    Bytes bytes(CipherSuite suite, byte[] earlySecret) throws Exception {
        var received = new HashMap<Long, BitSet>();
        long largestEarly = -1;
        long oneRtt = 0;
        for (byte[] datagram : clientPackets) {
            ByteBuffer input = ByteBuffer.wrap(datagram.clone());
            while (input.hasRemaining()) {
                ProtectedPacket protectedPacket = ProtectedPacket.parse(input, 8);
                if (protectedPacket.type() == PacketType.ONE_RTT) oneRtt += protectedPacket.length();
                if (protectedPacket.type() != PacketType.ZERO_RTT) continue;
                var keys = DirectionalKeys.fromSecret(suite, earlySecret, protectedPacket.version());
                var packet = protectedPacket.unprotect(keys, largestEarly);
                if (packet == null) throw new IOException("could not decrypt captured 0-RTT packet");
                largestEarly = Math.max(largestEarly, packet.header().packetNumber());
                for (Frame frame : FrameDecoder.decodeAll(packet.payload(), PacketType.ZERO_RTT)) {
                    if (frame instanceof Frame.Stream stream) {
                        int offset = Math.toIntExact(stream.offset());
                        received.computeIfAbsent(stream.streamId(), unused -> new BitSet())
                                .set(offset, offset + stream.data().remaining());
                    }
                }
            }
        }
        return new Bytes(received.values().stream().mapToLong(BitSet::cardinality).sum(), oneRtt);
    }

    /** A long-header packet as it crossed the wire: its type and the version in its header. */
    record LongHeader(PacketType type, QuicVersion version) {}

    /**
     * The long-header packets one side sent, in the order the capture forwarded them, coalesced
     * packets in datagram order. Parsing stops at a datagram's first short header, which runs to
     * the datagram's end.
     *
     * @param fromClient the client's packets, or else the server's
     */
    List<LongHeader> longHeaders(boolean fromClient) throws Exception {
        List<LongHeader> headers = new ArrayList<>();
        for (byte[] datagram : fromClient ? clientPackets : serverPackets) {
            ByteBuffer input = ByteBuffer.wrap(datagram.clone());
            while (input.hasRemaining() && (input.get(input.position()) & 0x80) != 0) {
                ProtectedPacket packet = ProtectedPacket.parse(input, 8, true);
                headers.add(new LongHeader(packet.type(), packet.version()));
            }
        }
        return headers;
    }

    @Override public void close() throws IOException {
        socket.close();
        try { receiver.join(5000); }
        catch (InterruptedException e) { Thread.currentThread().interrupt(); }
    }
}

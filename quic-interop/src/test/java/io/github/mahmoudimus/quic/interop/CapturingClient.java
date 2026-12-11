package io.github.mahmoudimus.quic.interop;

import io.github.mahmoudimus.quic.ConnectionId;
import io.github.mahmoudimus.quic.connection.ClientConfig;
import io.github.mahmoudimus.quic.connection.Connection;
import io.github.mahmoudimus.quic.connection.ConnectionEvent;
import io.github.mahmoudimus.quic.connection.Dir;
import io.github.mahmoudimus.quic.connection.Endpoint;
import io.github.mahmoudimus.quic.connection.EndpointConfig;
import io.github.mahmoudimus.quic.connection.EndpointEvent;
import io.github.mahmoudimus.quic.connection.NanoClock;
import io.github.mahmoudimus.quic.connection.StreamException;
import io.github.mahmoudimus.quic.connection.StreamId;
import io.github.mahmoudimus.quic.connection.Transmit;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetSocketAddress;
import java.net.SocketTimeoutException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Objects;
import java.util.function.BooleanSupplier;
import java.util.function.Predicate;

/**
 * A sans-I/O QUIC client on one real UDP socket, for fixtures that must see the wire: it records
 * every datagram the client puts on the socket, with its destination, so a fixture can read the
 * Destination Connection ID the client used on each path. Every path shares the one socket, so a
 * server sees the client at one address while its own address changes. A fixture can drop the
 * datagrams to an address (an unreachable path) or hold back those from one until a condition
 * holds (a late PATH_RESPONSE). The caller's thread drives everything; each wait ends at the
 * connection's next timer or after a short bounded poll.
 */
final class CapturingClient implements AutoCloseable {
    private static final Duration POLL = Duration.ofMillis(20);

    /**
     * One datagram the client sent.
     *
     * @param to where it went
     * @param datagram its bytes
     * @param dropped whether the fixture dropped it instead of sending it
     * @param afterConfirmation whether the handshake was confirmed when it was sent
     */
    record Sent(InetSocketAddress to, byte[] datagram, boolean dropped, boolean afterConfirmation) {
        /** Whether the first packet has a short (1-RTT) header. */
        boolean shortHeader() {
            return (datagram[0] & 0x80) == 0;
        }

        /** The first packet's Destination Connection ID, for a short header of the given ID length. */
        ConnectionId dcid(int length) {
            return ConnectionId.of(datagram, 1, length);
        }
    }

    private final DatagramSocket socket;
    private final Endpoint endpoint;
    final Connection connection;
    final List<Sent> sent = new ArrayList<>();
    final List<ConnectionEvent> events = new ArrayList<>();
    private final List<DatagramPacket> held = new ArrayList<>();
    private Predicate<InetSocketAddress> dropTo = address -> false;
    private Predicate<InetSocketAddress> holdFrom = address -> false;
    private BooleanSupplier releaseWhen = () -> true;
    private int heldTotal;
    private int deliveredSinceHold;

    CapturingClient(InetSocketAddress server, ClientConfig config) throws IOException {
        socket = new DatagramSocket(new InetSocketAddress(server.getAddress(), 0));
        endpoint = new Endpoint(EndpointConfig.defaults(), null, false);
        connection = endpoint.connect(System.nanoTime(), config, server, "localhost");
    }

    /** Datagrams to matching addresses are recorded but not sent, as if the path were unreachable. */
    void dropTo(Predicate<InetSocketAddress> addresses) {
        dropTo = addresses;
    }

    /** Datagrams from matching addresses wait until {@code release} holds, then arrive in order. */
    void holdFrom(Predicate<InetSocketAddress> addresses, BooleanSupplier release) {
        holdFrom = addresses;
        releaseWhen = release;
    }

    /** The number of datagrams held back so far, including those already released. */
    int heldCount() {
        return heldTotal;
    }

    /** Whether held datagrams still wait. */
    boolean holding() {
        return !held.isEmpty();
    }

    /** The number of datagrams delivered from other addresses while the first held one waited. */
    int deliveredSinceHold() {
        return deliveredSinceHold;
    }

    boolean sawEvent(Class<? extends ConnectionEvent> type) {
        return events.stream().anyMatch(type::isInstance);
    }

    /**
     * Downloads a file with an hq-interop request on a new bidirectional stream.
     *
     * @param path the request path
     * @param limit how long the download may take
     * @return the response body
     */
    byte[] get(String path, Duration limit) throws IOException {
        drive(connection::isHandshakeComplete, limit);
        StreamId id = Objects.requireNonNull(connection.openStream(Dir.BI), "no stream credit");
        ByteBuffer request = ByteBuffer.wrap(("GET " + path + "\r\n").getBytes(StandardCharsets.US_ASCII));
        ByteArrayOutputStream body = new ByteArrayOutputStream();
        ByteBuffer buffer = ByteBuffer.allocate(64 * 1024);
        boolean[] state = new boolean[2]; // finished, end of data
        drive(() -> {
            try {
                if (request.hasRemaining()) {
                    connection.write(id, request);
                }
                if (!request.hasRemaining() && !state[0]) {
                    connection.finish(id);
                    state[0] = true;
                }
                for (int n; !state[1] && (n = connection.read(id, buffer.clear())) != 0;) {
                    if (n < 0) {
                        state[1] = true;
                    } else {
                        body.write(buffer.array(), 0, n);
                    }
                }
            } catch (StreamException e) {
                if (e.kind() != StreamException.Kind.BLOCKED) {
                    throw new IllegalStateException("stream failed: " + e.kind(), e);
                }
            }
            return state[1];
        }, limit);
        connection.releaseRead(id);
        return body.toByteArray();
    }

    /**
     * Runs the connection until {@code done} holds.
     *
     * @throws IOException if {@code limit} passes first or the connection closes
     */
    void drive(BooleanSupplier done, Duration limit) throws IOException {
        long end = System.nanoTime() + limit.toNanos();
        byte[] buffer = new byte[65_535];
        while (true) {
            long now = System.nanoTime();
            long timer = connection.pollTimeout();
            if (timer != NanoClock.NONE && timer - now <= 0) {
                connection.handleTimeout(now);
            }
            flush(now);
            if (done.getAsBoolean()) {
                return;
            }
            if (connection.isClosed()) {
                throw new IOException("connection closed: " + connection.closeReason() + ", events " + events);
            }
            if (now - end > 0) {
                throw new IOException("timed out; events " + events);
            }
            long wait = POLL.toNanos();
            if (timer != NanoClock.NONE) {
                wait = Math.max(1_000_000, Math.min(wait, timer - now));
            }
            socket.setSoTimeout((int) Math.max(1, wait / 1_000_000));
            DatagramPacket packet = new DatagramPacket(buffer, buffer.length);
            try {
                socket.receive(packet);
            } catch (SocketTimeoutException e) {
                continue;
            }
            DatagramPacket copy = new DatagramPacket(Arrays.copyOf(packet.getData(), packet.getLength()),
                    packet.getLength(), packet.getSocketAddress());
            InetSocketAddress from = (InetSocketAddress) copy.getSocketAddress();
            if (holdFrom.test(from) && (!held.isEmpty() || !releaseWhen.getAsBoolean())) {
                held.add(copy);
                heldTotal++;
            } else {
                if (!held.isEmpty()) {
                    deliveredSinceHold++;
                }
                deliver(System.nanoTime(), copy);
            }
        }
    }

    private void flush(long now) throws IOException {
        if (!held.isEmpty() && releaseWhen.getAsBoolean()) {
            for (DatagramPacket packet : held) {
                deliver(now, packet);
            }
            held.clear();
        }
        while (true) {
            List<Transmit> transmits = connection.pollTransmit(now, 16);
            if (transmits.isEmpty()) {
                break;
            }
            for (Transmit t : transmits) {
                byte[] bytes = new byte[t.datagram().remaining()];
                t.datagram().duplicate().get(bytes);
                boolean drop = dropTo.test(t.destination());
                sent.add(new Sent(t.destination(), bytes, drop, connection.isHandshakeConfirmed()));
                if (!drop) {
                    socket.send(new DatagramPacket(bytes, bytes.length, t.destination()));
                }
            }
        }
        for (ConnectionEvent e; (e = connection.pollEvent()) != null;) {
            if (!(e instanceof ConnectionEvent.Stream)) {
                events.add(e);
            }
        }
        for (EndpointEvent e; (e = connection.pollEndpointEvent()) != null;) {
            endpoint.handleEvent(connection, e);
        }
    }

    private void deliver(long now, DatagramPacket packet) {
        connection.handleDatagram(now, (InetSocketAddress) packet.getSocketAddress(), 0,
                ByteBuffer.wrap(packet.getData(), 0, packet.getLength()));
    }

    @Override
    public void close() {
        if (!connection.isClosed()) {
            connection.close(System.nanoTime(), 0, "");
            try {
                flush(System.nanoTime());
            } catch (IOException ignored) {
                // The server's idle timeout ends its side.
            }
        }
        socket.close();
    }
}

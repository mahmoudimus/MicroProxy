package org.microproxy;

import java.io.IOException;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetSocketAddress;
import java.net.SocketAddress;

/** Forwards the datagrams of one QUIC client to a server and back, until its receiver falls {@link #silent}. */
final class UdpRelay implements AutoCloseable {

    private final DatagramSocket front;
    private final DatagramSocket back = new DatagramSocket(new InetSocketAddress(TestSupport.LOOPBACK, 0));
    private volatile SocketAddress client;
    /** Whether nothing of the client's gets through any more, nor anything to it. */
    volatile boolean silent;
    /** Whether that holds for the server. */
    volatile boolean serverSilent;

    /** @param port to listen on; 0 for any */
    UdpRelay(int port, InetSocketAddress server) throws IOException {
        front = new DatagramSocket(new InetSocketAddress(TestSupport.LOOPBACK, port));
        forward(front, true, server);
        forward(back, false, null);
    }

    InetSocketAddress address() {
        return new InetSocketAddress(TestSupport.LOOPBACK, front.getLocalPort());
    }

    private void forward(DatagramSocket from, boolean clients, InetSocketAddress server) {
        Thread.ofVirtual().start(() -> {
            DatagramPacket p = new DatagramPacket(new byte[65_536], 65_536);
            try {
                while (true) {
                    p.setLength(65_536);
                    from.receive(p);
                    if (clients) client = p.getSocketAddress();
                    if (silent || !clients && serverSilent) continue;
                    p.setSocketAddress(clients ? server : client);
                    (clients ? back : front).send(p);
                }
            } catch (IOException e) {
                // closed
            }
        });
    }

    @Override
    public void close() {
        front.close();
        back.close();
    }
}

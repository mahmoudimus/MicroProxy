package org.microproxy.impl;

import java.io.IOException;
import java.net.ServerSocket;
import java.net.Socket;

/**
 * The TCP socket buffer sizes of the proxy's connections, in bytes; zero leaves a size to the
 * operating system, whose autotuning a fixed size turns off for the socket. They are applied
 * before the connect (upstream) or the bind (the listener, whose receive buffer accepted
 * connections inherit), so that the TCP window scale is negotiated for them.
 */
class SocketBuffers {

    static final SocketBuffers UNSET = new SocketBuffers(0, 0, 0, 0);

    private final int upstreamReceive;
    private final int upstreamSend;
    private final int clientReceive;
    private final int clientSend;
    /** Which of them somebody has set, to 0 perhaps: a bit for each, in this order. */
    private final int given;

    SocketBuffers(int upstreamReceive, int upstreamSend, int clientReceive, int clientSend) {
        this(upstreamReceive, upstreamSend, clientReceive, clientSend, 0);
    }

    private SocketBuffers(int upstreamReceive, int upstreamSend, int clientReceive, int clientSend, int given) {
        this.upstreamReceive = nonNegative(upstreamReceive);
        this.upstreamSend = nonNegative(upstreamSend);
        this.clientReceive = nonNegative(clientReceive);
        this.clientSend = nonNegative(clientSend);
        this.given = given | (upstreamReceive > 0 ? 1 : 0) | (upstreamSend > 0 ? 2 : 0) | (clientReceive > 0 ? 4 : 0) | (clientSend > 0 ? 8 : 0);
    }

    private static int nonNegative(int bytes) {
        if (bytes < 0) throw new IllegalArgumentException("must not be negative: " + bytes);
        return bytes;
    }

    int upstreamReceive() {
        return upstreamReceive;
    }

    int upstreamSend() {
        return upstreamSend;
    }

    int clientReceive() {
        return clientReceive;
    }

    int clientSend() {
        return clientSend;
    }

    /** These, with {@code receive} and {@code send} for what nobody has set; 0 leaves it to the system. */
    SocketBuffers orElse(int receive, int send) {
        return new SocketBuffers((given & 1) != 0 ? upstreamReceive : receive, (given & 2) != 0 ? upstreamSend : send,
                (given & 4) != 0 ? clientReceive : receive, (given & 8) != 0 ? clientSend : send, given);
    }

    /** Whether {@code other} has the same sizes, whoever set them. */
    boolean sameSizes(SocketBuffers other) {
        return upstreamReceive == other.upstreamReceive && upstreamSend == other.upstreamSend && clientReceive == other.clientReceive
                && clientSend == other.clientSend;
    }

    SocketBuffers withUpstreamReceive(int bytes) {
        return new SocketBuffers(bytes, upstreamSend, clientReceive, clientSend, given | 1);
    }

    SocketBuffers withUpstreamSend(int bytes) {
        return new SocketBuffers(upstreamReceive, bytes, clientReceive, clientSend, given | 2);
    }

    SocketBuffers withClientReceive(int bytes) {
        return new SocketBuffers(upstreamReceive, upstreamSend, bytes, clientSend, given | 4);
    }

    SocketBuffers withClientSend(int bytes) {
        return new SocketBuffers(upstreamReceive, upstreamSend, clientReceive, bytes, given | 8);
    }

    /** The listening socket, before it binds: accepted connections inherit its receive buffer. */
    void listener(ServerSocket socket) throws IOException {
        if (clientReceive > 0) socket.setReceiveBufferSize(clientReceive);
    }

    /** An accepted client connection: the receive buffer came from the listener. */
    void client(Socket socket) throws IOException {
        if (clientSend > 0) socket.setSendBufferSize(clientSend);
    }

    /** A connection to a server or chained proxy, before it connects. */
    void upstream(Socket socket) throws IOException {
        if (upstreamReceive > 0) socket.setReceiveBufferSize(upstreamReceive);
        if (upstreamSend > 0) socket.setSendBufferSize(upstreamSend);
    }
}

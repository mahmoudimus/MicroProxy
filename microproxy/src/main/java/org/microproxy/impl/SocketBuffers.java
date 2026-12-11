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

    SocketBuffers(int upstreamReceive, int upstreamSend, int clientReceive, int clientSend) {
        this.upstreamReceive = nonNegative(upstreamReceive);
        this.upstreamSend = nonNegative(upstreamSend);
        this.clientReceive = nonNegative(clientReceive);
        this.clientSend = nonNegative(clientSend);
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

    SocketBuffers withUpstreamReceive(int bytes) {
        return new SocketBuffers(bytes, upstreamSend, clientReceive, clientSend);
    }

    SocketBuffers withUpstreamSend(int bytes) {
        return new SocketBuffers(upstreamReceive, bytes, clientReceive, clientSend);
    }

    SocketBuffers withClientReceive(int bytes) {
        return new SocketBuffers(upstreamReceive, upstreamSend, bytes, clientSend);
    }

    SocketBuffers withClientSend(int bytes) {
        return new SocketBuffers(upstreamReceive, upstreamSend, clientReceive, bytes);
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

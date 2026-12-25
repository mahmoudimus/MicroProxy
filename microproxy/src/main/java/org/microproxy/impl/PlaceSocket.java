package org.microproxy.impl;

import java.io.IOException;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketImpl;

/**
 * A connection to one of the proxy's TCP ports, which can have a place under the {@link
 * DownstreamConnectionLimits} of its own: it gives that back as it closes. So an agent's connection does,
 * which many may have in turn (an upgrade that is refused, a tunnel, a port's HTTP/2 connection): whoever
 * has it in the end closes the socket, and need not know. A client's place is its {@link
 * ClientConnection}'s.
 */
final class PlaceSocket extends Socket {

    /** A port that accepts such connections. */
    static final class Port extends ServerSocket {

        Port() throws IOException {
            super();
        }

        @Override
        public Socket accept() throws IOException {
            PlaceSocket s = new PlaceSocket(null);
            try {
                implAccept(s);
            } catch (IOException | RuntimeException | Error e) {
                s.close();
                throw e;
            }
            return s;
        }
    }

    private volatile DownstreamConnectionLimits.Permit place;

    /** Without an implementation of its own, it gets the one a plain port's connections have. */
    private PlaceSocket(SocketImpl none) throws IOException {
        super(none);
    }

    /** {@return whether {@code socket} is a TCP connection itself, with nothing of the proxy or of TLS around it} */
    static boolean tcp(Socket socket) {
        return socket.getClass() == Socket.class || socket instanceof PlaceSocket || socket instanceof CountedSocket;
    }

    /** {@code socket} has {@code place} from now on; false if it cannot keep one. */
    static boolean give(Socket socket, DownstreamConnectionLimits.Permit place) {
        if (!(socket instanceof PlaceSocket s)) return false;
        s.place = place;
        // (Closed meanwhile, it gave back none.)
        if (s.isClosed()) place.release();
        return true;
    }

    /**
     * The agent on {@code socket}, a relay's port's, has shown its credential: its connection counts as
     * one among all agents', and no more for its address, which many agents may share.
     */
    static void agent(Socket socket) {
        if (socket instanceof PlaceSocket s && s.place != null) s.place.client(null, false);
    }

    @Override
    public void close() throws IOException {
        try {
            super.close();
        } finally {
            DownstreamConnectionLimits.Permit held = place;
            if (held != null) held.release();
        }
    }
}

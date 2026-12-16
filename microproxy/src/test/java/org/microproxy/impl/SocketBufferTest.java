package org.microproxy.impl;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import org.junit.jupiter.api.Test;
import org.microproxy.HttpProxyServer;
import org.microproxy.MicroProxy;
import org.microproxy.TestBootstrap;
import org.microproxy.TestSupport;

/**
 * The socket buffer options reach the sockets they name, before the bind or the connect, and leave
 * the others to the operating system. A fixed size is read back from the socket right when it is
 * applied: the system rounds it (Linux doubles it), and may change it once the connection is
 * established (macOS does), so a size is only compared before that.
 */
class SocketBufferTest {

    private static final int REQUESTED = 8192;

    /** What {@code SocketBuffers} did to which kind of socket, and what the system reported then. */
    private record Call(String kind, boolean connectedOrBound, int receiveBefore, int receiveAfter, int sendBefore,
            int sendAfter) {}

    /** The real thing, recording each socket it is given. */
    private static final class Recording extends SocketBuffers {
        final List<Call> calls = new CopyOnWriteArrayList<>();

        Recording(int upstreamReceive, int upstreamSend, int clientReceive, int clientSend) {
            super(upstreamReceive, upstreamSend, clientReceive, clientSend);
        }

        @Override
        void listener(ServerSocket s) throws IOException {
            int before = s.getReceiveBufferSize();
            super.listener(s);
            calls.add(new Call("listener", s.isBound(), before, s.getReceiveBufferSize(), 0, 0));
        }

        @Override
        void client(Socket s) throws IOException {
            int receive = s.getReceiveBufferSize();
            int before = s.getSendBufferSize();
            super.client(s);
            calls.add(new Call("client", s.isConnected(), receive, s.getReceiveBufferSize(), before,
                    s.getSendBufferSize()));
        }

        @Override
        void upstream(Socket s) throws IOException {
            int receive = s.getReceiveBufferSize();
            int send = s.getSendBufferSize();
            super.upstream(s);
            calls.add(new Call("upstream", s.isConnected(), receive, s.getReceiveBufferSize(), send,
                    s.getSendBufferSize()));
        }

        Call only(String kind) {
            List<Call> of = calls.stream().filter(c -> c.kind().equals(kind)).toList();
            assertEquals(1, of.size(), kind + " calls: " + calls);
            return of.get(0);
        }
    }

    /** One keep-alive request through a proxy using {@code buffers}; returns once it has the response. */
    private static void requestThrough(Recording buffers) throws Exception {
        HttpServer origin = TestSupport.origin(exchange -> {
            byte[] body = "ok".getBytes(StandardCharsets.US_ASCII);
            exchange.sendResponseHeaders(200, body.length);
            exchange.getResponseBody().write(body);
            exchange.close();
        });
        var bootstrap = TestBootstrap.bootstrap().withPort(0);
        ((DefaultHttpProxyServerBootstrap) bootstrap).socketBuffers = buffers;
        HttpProxyServer proxy = bootstrap.start();
        try (Socket client = new Socket(InetAddress.getLoopbackAddress(), proxy.getListenAddress().getPort())) {
            client.setSoTimeout(10_000);
            String target = "http://127.0.0.1:" + origin.getAddress().getPort() + "/";
            client.getOutputStream().write(("GET " + target + " HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
                    .getBytes(StandardCharsets.US_ASCII));
            InputStream in = client.getInputStream();
            StringBuilder response = new StringBuilder();
            while (!response.toString().endsWith("\r\n\r\nok")) {
                int b = in.read();
                assertTrue(b >= 0, "the response ended early: " + response);
                response.append((char) b);
            }
            assertTrue(response.toString().startsWith("HTTP/1.1 200"), response.toString());
        } finally {
            proxy.stop();
            origin.stop(0);
        }
    }

    /** The system's rounding of {@code REQUESTED}: at least it, and at most twice it. */
    private static void assertFixed(int actual, String what) {
        assertTrue(actual >= REQUESTED && actual <= 2 * REQUESTED, what + " is " + actual + ", not " + REQUESTED);
    }

    @Test
    void unsetTouchesNoSocket() throws Exception {
        Recording buffers = new Recording(0, 0, 0, 0);
        requestThrough(buffers);
        for (String kind : List.of("listener", "client", "upstream")) {
            Call c = buffers.only(kind);
            assertEquals(c.receiveBefore(), c.receiveAfter(), kind + " receive buffer");
            assertEquals(c.sendBefore(), c.sendAfter(), kind + " send buffer");
        }
    }

    @Test
    void upstreamBuffersAreSetOnTheUpstreamConnectionBeforeItConnects() throws Exception {
        Recording buffers = new Recording(REQUESTED, REQUESTED, 0, 0);
        requestThrough(buffers);
        Call upstream = buffers.only("upstream");
        assertFalse(upstream.connectedOrBound(), "set before the connect");
        assertFixed(upstream.receiveAfter(), "upstream receive");
        assertFixed(upstream.sendAfter(), "upstream send");
        Call listener = buffers.only("listener");
        assertEquals(listener.receiveBefore(), listener.receiveAfter(), "the listener is left alone");
        Call client = buffers.only("client");
        assertEquals(client.receiveBefore(), client.receiveAfter(), "the client's receive buffer is left alone");
        assertEquals(client.sendBefore(), client.sendAfter(), "the client's send buffer is left alone");
    }

    @Test
    void clientSendBufferIsSetOnTheAcceptedConnectionOnly() throws Exception {
        Recording buffers = new Recording(0, 0, 0, REQUESTED);
        requestThrough(buffers);
        Call client = buffers.only("client");
        assertTrue(client.connectedOrBound());
        assertFixed(client.sendAfter(), "client send");
        assertEquals(client.receiveBefore(), client.receiveAfter(), "the client's receive buffer is left alone");
        Call upstream = buffers.only("upstream");
        assertEquals(upstream.receiveBefore(), upstream.receiveAfter(), "the upstream receive buffer is left alone");
        assertEquals(upstream.sendBefore(), upstream.sendAfter(), "the upstream send buffer is left alone");
        Call listener = buffers.only("listener");
        assertEquals(listener.receiveBefore(), listener.receiveAfter(), "the listener is left alone");
    }

    @Test
    void clientReceiveBufferIsSetOnTheListenerBeforeItBinds() throws Exception {
        Recording buffers = new Recording(0, 0, REQUESTED, 0);
        requestThrough(buffers);
        Call listener = buffers.only("listener");
        assertFalse(listener.connectedOrBound(), "set before the bind");
        assertFixed(listener.receiveAfter(), "listener receive");
        Call client = buffers.only("client");
        assertEquals(client.sendBefore(), client.sendAfter(), "the client's send buffer is left alone");
        Call upstream = buffers.only("upstream");
        assertEquals(upstream.receiveBefore(), upstream.receiveAfter(), "the upstream receive buffer is left alone");
        assertEquals(upstream.sendBefore(), upstream.sendAfter(), "the upstream send buffer is left alone");
    }

    @Test
    void theBootstrapMethodsReachTheServerAndAreUnsetByDefault() throws Exception {
        assertEquals(List.of(0, 0, 0, 0), sizes(((DefaultHttpProxyServerBootstrap) TestBootstrap.bootstrap()).socketBuffers),
                "unset by default");
        var bootstrap = TestBootstrap.bootstrap().withPort(0).withUpstreamReceiveBufferSize(1)
                .withUpstreamSendBufferSize(2).withClientReceiveBufferSize(3).withClientSendBufferSize(4);
        assertEquals(List.of(1, 2, 3, 4), sizes(((DefaultHttpProxyServerBootstrap) bootstrap).socketBuffers));
        HttpProxyServer proxy = bootstrap.start();
        try {
            assertEquals(List.of(1, 2, 3, 4), sizes(((DefaultHttpProxyServer) proxy).socketBuffers));
        } finally {
            proxy.stop();
        }
    }

    private static List<Integer> sizes(SocketBuffers b) {
        return List.of(b.upstreamReceive(), b.upstreamSend(), b.clientReceive(), b.clientSend());
    }

    @Test
    void negativeSizesAreRejectedAndZeroIsUnset() {
        var bootstrap = TestBootstrap.bootstrap();
        assertThrows(IllegalArgumentException.class, () -> bootstrap.withUpstreamReceiveBufferSize(-1));
        assertThrows(IllegalArgumentException.class, () -> bootstrap.withUpstreamSendBufferSize(-1));
        assertThrows(IllegalArgumentException.class, () -> bootstrap.withClientSendBufferSize(-1));
        assertThrows(IllegalArgumentException.class, () -> bootstrap.withClientReceiveBufferSize(-1));
        bootstrap.withUpstreamReceiveBufferSize(0).withClientSendBufferSize(0);
    }
}

package org.microproxy.impl;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.mahmoudimus.http2.HeaderField;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.SocketException;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.microproxy.ChainedProxyConnectException;
import org.microproxy.HttpProxyServer;
import org.microproxy.MicroProxy;
import org.microproxy.ProxyFailure.ConnectFailed.Reason;
import org.microproxy.TestBootstrap;

/**
 * A write to a chained HTTP/2 proxy that fails (the {@code CONNECT}'s own HEADERS), decided by
 * {@code writeFailed()} and {@code open()} alone: the socket's input delivers the proxy's SETTINGS
 * and then blocks until the socket is closed, so the reader never sees a reset, and its output
 * throws what each test says. No timing: the failure is thrown by the write itself.
 */
@Timeout(value = 60, unit = TimeUnit.SECONDS)
class Http2UpstreamWriteFailureTest {

    private static final byte[] EMPTY_SETTINGS = {0, 0, 0, 4, 0, 0, 0, 0, 0};

    private HttpProxyServer server;
    private Http2UpstreamConnection connection;

    @AfterEach
    void tearDown() {
        if (connection != null) connection.close(new IOException("test over"));
        if (server != null) server.abort();
    }

    /** A socket that is the chained proxy's, as far as the connection can tell. */
    private static final class FakeSocket extends Socket {
        final CountDownLatch closed = new CountDownLatch(1);
        volatile Runnable beforeWrite = () -> {};
        volatile SocketException writeFailure;

        @Override
        public InputStream getInputStream() {
            return new InputStream() {
                final ByteArrayInputStream settings = new ByteArrayInputStream(EMPTY_SETTINGS);

                @Override
                public int read() throws IOException {
                    int b = settings.read();
                    if (b >= 0) return b;
                    return awaitClose();
                }

                @Override
                public int read(byte[] dst, int off, int len) throws IOException {
                    int n = settings.read(dst, off, len);
                    if (n > 0) return n;
                    return awaitClose();
                }

                private int awaitClose() throws IOException {
                    try {
                        closed.await();
                    } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                    }
                    return -1;
                }
            };
        }

        @Override
        public OutputStream getOutputStream() {
            return new OutputStream() {
                @Override
                public void write(int b) throws IOException {
                    write(new byte[] {(byte) b}, 0, 1);
                }

                @Override
                public void write(byte[] bytes, int off, int len) throws IOException {
                    beforeWrite.run();
                    SocketException failure = writeFailure;
                    if (failure != null) throw failure;
                }
            };
        }

        @Override
        public void setSoTimeout(int timeout) {}

        @Override
        public void setTcpNoDelay(boolean on) {}

        @Override
        public synchronized void close() {
            closed.countDown();
        }

        @Override
        public boolean isClosed() {
            return closed.getCount() == 0;
        }
    }

    private FakeSocket start() throws Exception {
        server = TestBootstrap.bootstrap().withPort(0).start();
        DefaultHttpProxyServer impl = (DefaultHttpProxyServer) server;
        assertNotNull(impl.http2Proxies, "the http2-codec module");
        FakeSocket socket = new FakeSocket();
        ServerConnection carrier = new ServerConnection("k", "proxy.test:3128", null, false, socket, null, null,
                new InetSocketAddress("127.0.0.1", 3128), null, impl.trackers);
        connection = new Http2UpstreamConnection(impl, impl.http2Proxies, carrier,
                new Http2Origins.Key("test", "proxy.test:3128"), null);
        connection.start();
        return socket;
    }

    /** Opens a stream with a {@code CONNECT}, whose HEADERS write is the one that fails. */
    private IOException openConnect() {
        Http2UpstreamConnection.StreamState stream = connection.reserve(false, "[test] ", null);
        assertNotNull(stream);
        return assertThrows(IOException.class, () -> connection.open(stream, List.of(
                new HeaderField(":method", "CONNECT"), new HeaderField(":authority", "origin.test:443")), false));
    }

    @Test
    void aConnectsOwnHeadersWriteThatTheProxyResetIsAReset() throws Exception {
        FakeSocket socket = start();
        SocketException reset = new SocketException("Connection reset");
        socket.writeFailure = reset;

        IOException e = openConnect();
        Http2UpstreamConnection.PeerEnded ended = assertInstanceOf(Http2UpstreamConnection.PeerEnded.class, e);
        assertEquals(Http2UpstreamConnection.PeerEnded.Kind.RESET, ended.kind);
        // What tunnelOverHttp2 makes of it: the typed exception, with the socket's in its cause chain.
        IOException typed = ClientConnection.chainedProxyEnded(e);
        ChainedProxyConnectException connect = assertInstanceOf(ChainedProxyConnectException.class, typed);
        assertEquals(ChainedProxyConnectException.Outcome.RESET, connect.outcome());
        assertEquals(Reason.CHAINED_PROXY_RESET, Reason.of(typed));
        Throwable root = typed;
        while (root.getCause() != null && root != reset) root = root.getCause();
        assertEquals(reset, root);
        assertTrue(connection.isClosed());
    }

    @Test
    void aWriteThatFailsOnceTheProxyIsClosingStaysOther() throws Exception {
        FakeSocket socket = start();
        // The connection starts closing (as when the proxy stops or aborts) as the write begins,
        // and the write then fails on the socket it closed.
        AtomicReference<Boolean> done = new AtomicReference<>(false);
        socket.beforeWrite = () -> {
            if (done.getAndSet(true)) return;
            connection.close(new IOException("the proxy is stopping"));
            socket.writeFailure = new SocketException("Socket closed");
        };
        // (The preface was written before the hook was set.)
        IOException e = openConnect();
        assertInstanceOf(SocketException.class, e);
        assertFalse(e instanceof Http2UpstreamConnection.PeerEnded);
        IOException typed = ClientConnection.chainedProxyEnded(e);
        assertFalse(typed instanceof ChainedProxyConnectException, String.valueOf(typed));
        assertEquals(Reason.OTHER, Reason.of(typed));
    }
}

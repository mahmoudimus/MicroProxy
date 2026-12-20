package org.microproxy.impl;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.microproxy.HttpProxyServer;
import org.microproxy.HttpProxyServerBootstrap;
import org.microproxy.TestBootstrap;
import org.microproxy.frames.FrameDirection;
import org.microproxy.frames.Http2Frame;

/**
 * An HTTP/2 connection to a server that fails to start ({@link Http2UpstreamConnection#start}):
 * however it fails, it is closed, and its carrier with it, so that what the carrier holds (its
 * circuit breaker slot, its place in the limits) goes back.
 */
@Timeout(value = 30, unit = TimeUnit.SECONDS)
class Http2UpstreamStartTest {

    private HttpProxyServer server;

    @AfterEach
    void tearDown() {
        if (server != null) server.abort();
    }

    /** A server's socket: what it has sent is {@code input}; with {@code broken}, it has no input stream. */
    private static final class FakeSocket extends Socket {
        final byte[] input;
        final boolean broken;
        final ByteArrayOutputStream written = new ByteArrayOutputStream();
        volatile boolean closed;

        FakeSocket(byte[] input, boolean broken) {
            this.input = input;
            this.broken = broken;
        }

        @Override
        public InputStream getInputStream() throws IOException {
            if (broken) throw new IOException("no input stream");
            return new ByteArrayInputStream(input);
        }

        @Override
        public OutputStream getOutputStream() {
            return written;
        }

        @Override
        public void setSoTimeout(int timeout) {}

        @Override
        public void setTcpNoDelay(boolean on) {}

        @Override
        public synchronized void close() {
            closed = true;
        }

        @Override
        public boolean isClosed() {
            return closed;
        }
    }

    private Http2UpstreamConnection connection(HttpProxyServerBootstrap bootstrap, FakeSocket socket) {
        server = bootstrap.withPort(0).start();
        DefaultHttpProxyServer impl = (DefaultHttpProxyServer) server;
        ServerConnection carrier = new ServerConnection("k", "server.test:443", null, false, socket, null, null,
                new InetSocketAddress("127.0.0.1", 443), null, impl.trackers);
        return new Http2UpstreamConnection(impl, impl.http2Origins, carrier,
                new Http2Origins.Key("test", "server.test:443"), null);
    }

    /** A failure before the preface is written (the socket's streams) closes the carrier too. */
    @Test
    void aConnectionWhoseSocketFailsBeforeThePrefaceIsClosed() throws Exception {
        FakeSocket socket = new FakeSocket(new byte[0], true);
        Http2UpstreamConnection connection = connection(TestBootstrap.bootstrap().withHttp2Upstream(true), socket);
        IOException e = assertThrows(IOException.class, connection::start);
        assertEquals("no input stream", e.getMessage());
        assertTrue(connection.isClosed(), "the connection");
        assertTrue(socket.isClosed(), "its carrier");
    }

    /**
     * A server preface that is no SETTINGS is answered with a GOAWAY; a frame interceptor that
     * throws an Error on it does not keep the connection, or its carrier, from closing. The Error
     * is thrown, with the connection's failure.
     */
    @Test
    void aGoAwayWhoseInterceptorThrowsAnErrorStillClosesTheConnection() throws Exception {
        // A PING, not SETTINGS: the server's preface is wrong.
        byte[] ping = {0, 0, 8, 6, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0};
        FakeSocket socket = new FakeSocket(ping, false);
        Http2UpstreamConnection connection = connection(TestBootstrap.bootstrap().withHttp2Upstream(true)
                .withFrameInterceptor((frame, direction, context) -> {
                    if (direction == FrameDirection.TO_SERVER && frame instanceof Http2Frame.GoAway) {
                        throw new AssertionError("interceptor failed on the GOAWAY");
                    }
                    return frame;
                }), socket);
        AssertionError e = assertThrows(AssertionError.class, connection::start);
        assertEquals("interceptor failed on the GOAWAY", e.getMessage());
        assertEquals(1, e.getSuppressed().length, "the connection's failure, kept");
        assertInstanceOf(io.github.mahmoudimus.http2.Http2Exception.class, e.getSuppressed()[0]);
        assertTrue(connection.isClosed(), "the connection");
        assertTrue(socket.isClosed(), "its carrier");
    }

    /**
     * One Error instance thrown by the GOAWAY's interceptor and again by the carrier's close is
     * thrown once, and the connection's bytes are still reported.
     */
    @Test
    void oneErrorThrownTwiceIsThrownAndTheBytesAreReported() throws Exception {
        byte[] ping = {0, 0, 8, 6, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0};
        FakeSocket socket = new FakeSocket(ping, false);
        AssertionError shared = new AssertionError("shared");
        java.util.concurrent.atomic.AtomicLong received = new java.util.concurrent.atomic.AtomicLong();
        org.microproxy.ChainedProxy throwing = new org.microproxy.ChainedProxyAdapter() {
            @Override
            public InetSocketAddress getChainedProxyAddress() {
                return new InetSocketAddress("127.0.0.1", 3128);
            }

            @Override
            public void disconnected() {
                throw shared;
            }
        };
        server = TestBootstrap.bootstrap().withHttp2Upstream(true).withPort(0)
                .withFrameInterceptor((frame, direction, context) -> {
                    if (direction == FrameDirection.TO_SERVER && frame instanceof Http2Frame.GoAway) throw shared;
                    return frame;
                })
                .plusActivityTracker(new org.microproxy.ActivityTracker() {
                    @Override
                    public void bytesReceivedFromServer(org.microproxy.FullFlowContext flow, int n) {
                        received.addAndGet(n);
                    }
                }).start();
        DefaultHttpProxyServer impl = (DefaultHttpProxyServer) server;
        ServerConnection carrier = new ServerConnection("k", "server.test:443", throwing, false, socket, null, null,
                new InetSocketAddress("127.0.0.1", 443), null, impl.trackers);
        Http2UpstreamConnection connection = new Http2UpstreamConnection(impl, impl.http2Origins, carrier,
                new Http2Origins.Key("test", "server.test:443"), null);
        AssertionError e = assertThrows(AssertionError.class, connection::start);
        org.junit.jupiter.api.Assertions.assertSame(shared, e);
        assertTrue(connection.isClosed(), "the connection");
        assertTrue(socket.isClosed(), "its carrier");
        assertEquals(ping.length, received.get(), "the server's bytes, reported");
    }

    /**
     * A carrier whose close fails (its chained proxy's {@code disconnected()} throws) neither hides
     * the connection's failure nor keeps its bytes from being reported.
     */
    @Test
    void aCarrierWhoseCloseFailsKeepsTheFailureAndReportsTheBytes() throws Exception {
        byte[] ping = {0, 0, 8, 6, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0};
        FakeSocket socket = new FakeSocket(ping, false);
        java.util.concurrent.atomic.AtomicLong received = new java.util.concurrent.atomic.AtomicLong();
        org.microproxy.ChainedProxy throwing = new org.microproxy.ChainedProxyAdapter() {
            @Override
            public InetSocketAddress getChainedProxyAddress() {
                return new InetSocketAddress("127.0.0.1", 3128);
            }

            @Override
            public void disconnected() {
                throw new IllegalStateException("disconnected failed");
            }
        };
        server = TestBootstrap.bootstrap().withHttp2Upstream(true).withPort(0)
                .plusActivityTracker(new org.microproxy.ActivityTracker() {
                    @Override
                    public void bytesReceivedFromServer(org.microproxy.FullFlowContext flow, int n) {
                        received.addAndGet(n);
                    }
                }).start();
        DefaultHttpProxyServer impl = (DefaultHttpProxyServer) server;
        ServerConnection carrier = new ServerConnection("k", "server.test:443", throwing, false, socket, null, null,
                new InetSocketAddress("127.0.0.1", 443), null, impl.trackers);
        Http2UpstreamConnection connection = new Http2UpstreamConnection(impl, impl.http2Origins, carrier,
                new Http2Origins.Key("test", "server.test:443"), null);
        IOException e = assertThrows(IOException.class, connection::start);
        assertInstanceOf(io.github.mahmoudimus.http2.Http2Exception.class, e);
        assertTrue(java.util.Arrays.stream(e.getSuppressed()).anyMatch(s -> "disconnected failed".equals(s.getMessage())),
                java.util.Arrays.toString(e.getSuppressed()));
        assertTrue(connection.isClosed(), "the connection");
        assertTrue(socket.isClosed(), "its carrier");
        assertEquals(ping.length, received.get(), "the server's bytes, reported");
    }
}

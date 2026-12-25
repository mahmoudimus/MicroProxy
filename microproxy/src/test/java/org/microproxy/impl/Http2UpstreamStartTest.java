package org.microproxy.impl;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.mahmoudimus.http2.Http2Exception;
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
    private static class FakeSocket extends Socket {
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

    private ServerConnection adopt(FakeSocket socket) throws IOException {
        DefaultHttpProxyServer impl = (DefaultHttpProxyServer) server;
        Http2Origins.Key key = new Http2Origins.Key("test", "server.test:443");
        return impl.http2Origins.adopt(new ServerConnection("k", "server.test:443", null, false, socket, null, null,
                new InetSocketAddress("127.0.0.1", 443), null, impl.trackers), key, key, null, null, "server.test:443", "", false, 0);
    }

    /** Once the proxy has closed its connections, HTTP/2 is started on none. */
    @Test
    void aConnectionMadeAfterTheProxyClosedThemIsNotStarted() {
        server = TestBootstrap.bootstrap().withHttp2Upstream(true).withPort(0).start();
        Http2Origins origins = ((DefaultHttpProxyServer) server).http2Origins;
        origins.closeAll();
        FakeSocket socket = new FakeSocket(new byte[] {0, 0, 0, 4, 0, 0, 0, 0, 0}, false);
        IOException e = assertThrows(IOException.class, () -> adopt(socket));
        assertEquals("the proxy is stopping", e.getMessage());
        assertEquals(0, socket.written.size(), "nothing sent");
        assertTrue(socket.isClosed(), "the carrier");
        assertEquals(java.util.Set.of(), origins.closing.now());
    }

    /** A stopping proxy waits for a thread that starts one, before there is a reader. */
    @Test
    void aThreadThatStartsAConnectionIsKnown() {
        server = TestBootstrap.bootstrap().withHttp2Upstream(true).withPort(0).start();
        Http2Origins origins = ((DefaultHttpProxyServer) server).http2Origins;
        java.util.Set<Thread> during = new java.util.HashSet<>();
        assertThrows(IOException.class, () -> adopt(new FakeSocket(new byte[0], true) {
            @Override
            public InputStream getInputStream() throws IOException {
                during.addAll(origins.closing.now());
                return super.getInputStream();
            }
        }));
        assertEquals(java.util.Set.of(Thread.currentThread()), during);
        assertEquals(java.util.Set.of(), origins.closing.now());
    }

    /** The limit comes as the connection is about to be kept: its exchange takes no stream of it. */
    @Test
    void aLimitThatComesBeforeTheStreamIsTakenIsSeen() throws Exception {
        server = TestBootstrap.bootstrap().withHttp2Upstream(true).withUpstreamMaxRequestsPerConnection(1).withPort(0).start();
        DefaultHttpProxyServer impl = (DefaultHttpProxyServer) server;
        Http2Origins origins = impl.http2Origins;
        Http2Origins.Key key = new Http2Origins.Key("test", "server.test:443");
        java.util.concurrent.CountDownLatch settings = new java.util.concurrent.CountDownLatch(1);
        java.util.concurrent.CountDownLatch over = new java.util.concurrent.CountDownLatch(1);
        FakeSocket socket = new FakeSocket(new byte[0], false) {
            private final ByteArrayInputStream sent = new ByteArrayInputStream(new byte[] {0, 0, 0, 4, 0, 0, 0, 0, 0});

            @Override
            public InputStream getInputStream() {
                return new InputStream() {
                    @Override
                    public int read() {
                        await(sent.available() > 0 ? settings : over);
                        return sent.read();
                    }

                    @Override
                    public int read(byte[] b, int off, int len) {
                        await(sent.available() > 0 ? settings : over);
                        return sent.read(b, off, len);
                    }
                };
            }
        };
        java.util.concurrent.atomic.AtomicLong left = new java.util.concurrent.atomic.AtomicLong(TimeUnit.HOURS.toNanos(1));
        java.util.concurrent.CompletableFuture<Object> made = new java.util.concurrent.CompletableFuture<>();
        ClientFlowContext flow = new ClientFlowContext(1, () -> null, () -> null, new org.microproxy.ClientDetails());
        Thread adopting = Thread.ofPlatform().unstarted(() -> {
            try {
                made.complete(origins.adopt(new ServerConnection("k", "server.test:443", null, false, socket, null, null,
                        new InetSocketAddress("127.0.0.1", 443), null, impl.trackers), key, key, null, flow,
                        "server.test:443", "", false, 0, false, left::get));
            } catch (Throwable e) {
                made.complete(e);
            }
        });
        try {
            adopting.start();
            org.microproxy.TestSupport.eventually("it waits for the SETTINGS", () -> among(adopting, "startUp", "read"));
            origins.locked(() -> {
                settings.countDown();
                org.microproxy.TestSupport.eventually("it waits to keep the connection",
                        () -> adopting.getState() == Thread.State.WAITING && among(adopting, "adopting", "lock"));
                left.set(0);
                return null;
            });
            assertTrue(made.get(10, TimeUnit.SECONDS) instanceof Http2Origins.TooLate, () -> "" + made.join());
            assertEquals(1, origins.connections().size(), "the connection is there for another");
        } finally {
            over.countDown();
        }
    }

    private static void await(java.util.concurrent.CountDownLatch latch) {
        try {
            latch.await();
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    /** Whether {@code thread} is in each of {@code methods} now. */
    private static boolean among(Thread thread, String... methods) {
        java.util.Set<String> now = new java.util.HashSet<>();
        for (StackTraceElement e : thread.getStackTrace()) now.add(e.getMethodName());
        return now.containsAll(java.util.List.of(methods));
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
     * throws an Error on it keeps neither the GOAWAY from being sent nor the connection, or its
     * carrier, from closing. The connection's own failure is thrown, and the Error counted as the
     * interceptor's (and logged).
     */
    @Test
    void aGoAwayWhoseInterceptorThrowsAnErrorStillClosesTheConnection() throws Exception {
        // A PING, not SETTINGS: the server's preface is wrong.
        byte[] ping = {0, 0, 8, 6, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0};
        FakeSocket socket = new FakeSocket(ping, false);
        Http2UpstreamConnection connection = connection(TestBootstrap.bootstrap().withHttp2Upstream(true).withMetrics(true)
                .withFrameInterceptor((frame, direction, context) -> {
                    if (direction == FrameDirection.TO_SERVER && frame instanceof Http2Frame.GoAway) {
                        throw new AssertionError("interceptor failed on the GOAWAY");
                    }
                    return frame;
                }), socket);
        Http2Exception e = assertThrows(Http2Exception.class, connection::start);
        assertTrue(e.isConnectionError(), e.toString());
        assertEquals(1, org.microproxy.MetricsAssertions.value(server.getStats(), "hooks.frame_interceptor.errors"));
        // (A GOAWAY: type 7 on stream 0, for the last stream 0, with the failure's code.)
        String sent = java.util.HexFormat.of().formatHex(socket.written.toByteArray());
        assertTrue(sent.contains("0700" + "00000000" + "00000000" + "%08x".formatted(e.errorCode().code())), sent);
        assertTrue(connection.isClosed(), "the connection");
        assertTrue(socket.isClosed(), "its carrier");
    }

    /**
     * An Error thrown by the GOAWAY's interceptor and again by the carrier's close is kept once, with the
     * connection's failure, and the connection's bytes are still reported.
     */
    @Test
    void anErrorOfTheClosesIsKeptAndTheBytesAreReported() throws Exception {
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
        Http2Exception e = assertThrows(Http2Exception.class, connection::start);
        assertEquals(java.util.List.of(shared), java.util.List.of(e.getSuppressed()));
        assertTrue(connection.isClosed(), "the connection");
        assertTrue(socket.isClosed(), "its carrier");
        assertEquals(ping.length, received.get(), "the server's bytes, reported");
    }

    /**
     * A first SETTINGS whose write fails, on a carrier whose close then fails too, fails with the
     * write's failure, the close's kept with it.
     */
    @Test
    void aFailedFirstWriteKeepsItsFailureWhenTheCloseFails() throws Exception {
        FakeSocket socket = new FakeSocket(new byte[0], false) {
            @Override
            public OutputStream getOutputStream() {
                return new OutputStream() {
                    @Override
                    public void write(int b) throws IOException {
                        throw new IOException("the write failed");
                    }

                    @Override
                    public void write(byte[] b, int off, int len) throws IOException {
                        throw new IOException("the write failed");
                    }
                };
            }
        };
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
        server = TestBootstrap.bootstrap().withHttp2Upstream(true).withPort(0).start();
        DefaultHttpProxyServer impl = (DefaultHttpProxyServer) server;
        ServerConnection carrier = new ServerConnection("k", "server.test:443", throwing, false, socket, null, null,
                new InetSocketAddress("127.0.0.1", 443), null, impl.trackers);
        Http2UpstreamConnection connection = new Http2UpstreamConnection(impl, impl.http2Origins, carrier,
                new Http2Origins.Key("test", "server.test:443"), null);
        IOException e = assertThrows(IOException.class, connection::start);
        assertTrue(String.valueOf(e.getMessage()).contains("the write failed")
                || e.getCause() != null && "the write failed".equals(e.getCause().getMessage()), String.valueOf(e));
        assertTrue(java.util.Arrays.stream(e.getSuppressed()).anyMatch(s -> "disconnected failed".equals(s.getMessage())),
                java.util.Arrays.toString(e.getSuppressed()));
        assertTrue(connection.isClosed(), "the connection");
        assertTrue(socket.isClosed(), "its carrier");
    }

    /**
     * The server's last bytes are reported before it is told disconnected: {@code serverDisconnected}
     * is the connection's last event.
     */
    @Test
    void theLastBytesAreReportedBeforeTheServerIsDisconnected() throws Exception {
        byte[] ping = {0, 0, 8, 6, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0};
        FakeSocket socket = new FakeSocket(ping, false);
        java.util.List<String> events = new java.util.concurrent.CopyOnWriteArrayList<>();
        server = TestBootstrap.bootstrap().withHttp2Upstream(true).withPort(0)
                .plusActivityTracker(new org.microproxy.ActivityTracker() {
                    @Override
                    public void bytesReceivedFromServer(org.microproxy.FullFlowContext flow, int n) {
                        events.add("received " + n);
                    }

                    @Override
                    public void serverDisconnected(org.microproxy.FullFlowContext flow, InetSocketAddress address) {
                        events.add("disconnected");
                    }
                }).start();
        DefaultHttpProxyServer impl = (DefaultHttpProxyServer) server;
        ServerConnection carrier = new ServerConnection("k", "server.test:443", null, false, socket, null, null,
                new InetSocketAddress("127.0.0.1", 443), null, impl.trackers);
        Http2UpstreamConnection connection = new Http2UpstreamConnection(impl, impl.http2Origins, carrier,
                new Http2Origins.Key("test", "server.test:443"), null);
        assertThrows(IOException.class, connection::start);
        assertEquals(java.util.List.of("received " + ping.length, "disconnected"), events);
    }

    /**
     * A started connection that the server ends (its SETTINGS, then the end of the stream): the
     * reading thread reports the server's bytes, then tells the trackers it is disconnected, once.
     */
    @Test
    void aConnectionTheServerEndsReportsItsBytesThenIsDisconnected() throws Exception {
        byte[] settings = {0, 0, 0, 4, 0, 0, 0, 0, 0};
        FakeSocket socket = new FakeSocket(settings, false);
        java.util.List<String> events = new java.util.concurrent.CopyOnWriteArrayList<>();
        server = TestBootstrap.bootstrap().withHttp2Upstream(true).withPort(0)
                .plusActivityTracker(new org.microproxy.ActivityTracker() {
                    @Override
                    public void bytesReceivedFromServer(org.microproxy.FullFlowContext flow, int n) {
                        events.add("received " + n);
                    }

                    @Override
                    public void serverDisconnected(org.microproxy.FullFlowContext flow, InetSocketAddress address) {
                        events.add("disconnected");
                    }
                }).start();
        DefaultHttpProxyServer impl = (DefaultHttpProxyServer) server;
        ServerConnection carrier = new ServerConnection("k", "server.test:443", null, false, socket, null, null,
                new InetSocketAddress("127.0.0.1", 443), null, impl.trackers);
        Http2UpstreamConnection connection = new Http2UpstreamConnection(impl, impl.http2Origins, carrier,
                new Http2Origins.Key("test", "server.test:443"), null);
        connection.start();
        org.microproxy.TestSupport.eventually("told disconnected", () -> events.contains("disconnected"));
        assertEquals(java.util.List.of("received " + settings.length, "disconnected"), events);
        assertTrue(connection.isClosed(), "the connection");
        assertTrue(socket.isClosed(), "its carrier");
    }

    /**
     * A started connection over a chained proxy whose {@code disconnected()} throws, which the
     * server ends: its bytes are still reported and the trackers told it is disconnected.
     */
    @Test
    void aConnectionWhoseCloseFailsAsTheServerEndsItIsStillDisconnected() throws Exception {
        byte[] settings = {0, 0, 0, 4, 0, 0, 0, 0, 0};
        FakeSocket socket = new FakeSocket(settings, false);
        java.util.List<String> events = new java.util.concurrent.CopyOnWriteArrayList<>();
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
                        events.add("received " + n);
                    }

                    @Override
                    public void serverDisconnected(org.microproxy.FullFlowContext flow, InetSocketAddress address) {
                        events.add("disconnected");
                    }
                }).start();
        DefaultHttpProxyServer impl = (DefaultHttpProxyServer) server;
        ServerConnection carrier = new ServerConnection("k", "server.test:443", throwing, false, socket, null, null,
                new InetSocketAddress("127.0.0.1", 443), null, impl.trackers);
        Http2UpstreamConnection connection = new Http2UpstreamConnection(impl, impl.http2Origins, carrier,
                new Http2Origins.Key("test", "server.test:443"), null);
        connection.start();
        org.microproxy.TestSupport.eventually("told disconnected", () -> events.contains("disconnected"));
        assertEquals(java.util.List.of("received " + settings.length, "disconnected"), events);
    }

    /**
     * A first write that fails on a carrier whose close then throws an Error fails with that Error,
     * the write's failure kept with it: an Error is not set aside under an IOException.
     */
    @Test
    void aFailedFirstWriteWhoseCloseThrowsAnErrorThrowsTheError() throws Exception {
        FakeSocket socket = new FakeSocket(new byte[0], false) {
            @Override
            public OutputStream getOutputStream() {
                return new OutputStream() {
                    @Override
                    public void write(int b) throws IOException {
                        throw new IOException("the write failed");
                    }

                    @Override
                    public void write(byte[] b, int off, int len) throws IOException {
                        throw new IOException("the write failed");
                    }
                };
            }
        };
        org.microproxy.ChainedProxy throwing = new org.microproxy.ChainedProxyAdapter() {
            @Override
            public InetSocketAddress getChainedProxyAddress() {
                return new InetSocketAddress("127.0.0.1", 3128);
            }

            @Override
            public void disconnected() {
                throw new AssertionError("disconnected failed");
            }
        };
        server = TestBootstrap.bootstrap().withHttp2Upstream(true).withPort(0).start();
        DefaultHttpProxyServer impl = (DefaultHttpProxyServer) server;
        ServerConnection carrier = new ServerConnection("k", "server.test:443", throwing, false, socket, null, null,
                new InetSocketAddress("127.0.0.1", 443), null, impl.trackers);
        Http2UpstreamConnection connection = new Http2UpstreamConnection(impl, impl.http2Origins, carrier,
                new Http2Origins.Key("test", "server.test:443"), null);
        AssertionError e = assertThrows(AssertionError.class, connection::start);
        assertEquals("disconnected failed", e.getMessage());
        assertTrue(java.util.Arrays.stream(e.getSuppressed()).anyMatch(s -> s instanceof IOException),
                java.util.Arrays.toString(e.getSuppressed()));
        assertTrue(connection.isClosed(), "the connection");
        assertTrue(socket.isClosed(), "its carrier");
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

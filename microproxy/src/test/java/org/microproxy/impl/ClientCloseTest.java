package org.microproxy.impl;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayInputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.Socket;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.microproxy.TestBootstrap;
import org.microproxy.tls.CertificateAuthority;

/** Client connections closed at a bad moment, or that fail to close. */
class ClientCloseTest {

    private DefaultHttpProxyServer server;

    @BeforeEach
    void start() {
        server = (DefaultHttpProxyServer) TestBootstrap.bootstrap().withPort(0).start();
    }

    @AfterEach
    void stop() {
        HandedFrames.lastWriteMillis = HandedFrames.LAST_WRITE_MILLIS;
        server.abort();
    }

    /** One that was closed as it started to be served, before its timer was there to be cancelled. */
    @Test
    void anHttp2ConnectionClosedAsItStartsLeavesNoTimer() throws Exception {
        Socket socket = new Socket() {
            @Override
            public InputStream getInputStream() {
                return new ByteArrayInputStream(new byte[0]);
            }

            @Override
            public OutputStream getOutputStream() {
                return OutputStream.nullOutputStream();
            }
        };
        ClientConnection client = new ClientConnection(server, socket);
        Http2Connection connection = new Http2Connection(server, client, socket, new byte[0],
                client.connectionFlowContext(), "", new HostAndPort("localhost", 443));
        connection.closed();
        connection.serve();
        assertTrue(connection.watchdog.isCancelled());
    }

    @Test
    void oneThatFailsToCloseLeavesNoneOfTheOthersOpen() {
        Socket failing = new Socket() {
            @Override
            public void close() {
                throw new IllegalStateException("will not close");
            }
        };
        Socket first = new Socket();
        Socket last = new Socket();
        ClientConnection.closeAll(List.of(new ClientConnection(server, first), new ClientConnection(server, failing),
                new ClientConnection(server, last)));
        assertTrue(first.isClosed() && last.isClosed());
    }

    /** What a client connection closes, though its socket fails to: its raw socket and its server connections. */
    @Test
    void oneThatFailsToCloseLeavesNoServerConnectionOpen() throws Exception {
        java.util.concurrent.atomic.AtomicInteger closes = new java.util.concurrent.atomic.AtomicInteger();
        Socket failing = new Socket() {
            @Override
            public void close() {
                closes.incrementAndGet();
                throw new IllegalStateException("will not close");
            }
        };
        ClientConnection client = new ClientConnection(server, failing);
        try (Pair to = new Pair()) {
            ServerConnection conn = to.connection(to.near);
            conn.own(client);
            client.serverConnections.put("k", conn);
            assertThrows(IllegalStateException.class, client::close);
            assertTrue(to.near.isClosed());
        }
        assertTrue(closes.get() >= 2, "both closed: the client's stream and the socket itself");
    }

    /** A connection to a server whose TLS another thread waits to write to, the server reading nothing. */
    @Test
    void aServerConnectionClosesThoughAWriteWaitsForTheServer() throws Exception {
        try (Pair pair = new Pair()) {
            javax.net.ssl.SSLSocket tls = pair.tls();
            ServerConnection conn = pair.connection(tls);
            CompletableFuture<Throwable> writer = pair.fill(tls);
            org.microproxy.TestSupport.runAsync(conn::close).get(30, TimeUnit.SECONDS);
            assertInstanceOf(java.io.IOException.class, writer.get(30, TimeUnit.SECONDS));
            assertTrue(pair.near.isClosed(), "the transport cut");
        }
    }

    /** The same for a client, over TLS with HTTP/1: a stop is not to wait for one that reads nothing. */
    @Test
    void aClientConnectionClosesThoughAWriteWaitsForTheClient() throws Exception {
        try (Pair pair = new Pair()) {
            javax.net.ssl.SSLSocket tls = pair.tls();
            ClientConnection client = new ClientConnection(server, pair.near);
            client.http1.attach(tls);
            CompletableFuture<Throwable> writer = pair.fill(tls);
            org.microproxy.TestSupport.runAsync(client::close).get(30, TimeUnit.SECONDS);
            assertInstanceOf(java.io.IOException.class, writer.get(30, TimeUnit.SECONDS));
        }
    }

    /** A stop waits for its slowest client, not for each in turn. */
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void clientsCloseTogether(boolean graceful) throws Exception {
        CountDownLatch both = new CountDownLatch(2);
        java.util.concurrent.atomic.AtomicInteger met = new java.util.concurrent.atomic.AtomicInteger();
        final class Meets extends Socket {
            private final java.util.concurrent.atomic.AtomicBoolean first = new java.util.concurrent.atomic.AtomicBoolean(true);

            @Override
            public void close() {
                if (!first.compareAndSet(true, false)) return;
                both.countDown();
                if (HandedFrames.await(both, 20_000)) met.incrementAndGet();
            }
        }
        HandedFrames.lastWriteMillis = 60_000;
        List<ClientConnection> clients = List.of(new ClientConnection(server, new Meets()),
                new ClientConnection(server, new Meets()));
        if (graceful) {
            clients.forEach(c -> c.idle = true);
            ClientConnection.stopAll(clients);
        } else {
            ClientConnection.closeAll(clients);
        }
        assertEquals(2, met.get(), "closes under way at the same time, both over when it returns");
    }

    /** Two whose threads get nowhere, neither closing nor cutting: the closing thread cuts them itself. */
    @Test
    void whatDoesNotCloseInTimeIsCut() {
        Thread closing = Thread.currentThread();
        CountDownLatch over = new CountDownLatch(1);
        java.util.Set<Socket> cut = java.util.concurrent.ConcurrentHashMap.newKeySet();
        class Stuck extends Socket {
            @Override
            public void close() {
                if (Thread.currentThread() == closing) cut.add(this);
                else HandedFrames.await(over, 60_000);
            }
        }
        HandedFrames.lastWriteMillis = 20;
        try {
            ClientConnection.closeAll(List.of(new ClientConnection(server, new Stuck()),
                    new ClientConnection(server, new Stuck())));
            assertEquals(2, cut.size());
        } finally {
            over.countDown();
        }
    }

    /** Whoever of two that close it comes second finds it closed: its flows end, and its bytes are told, once. */
    @Test
    void anHttp2ConnectionIsClosedOnce() throws Exception {
        for (int i = 0; i < 200; i++) {
            Socket socket = new Socket();
            ClientConnection client = new ClientConnection(server, socket);
            Http2Connection connection = new Http2Connection(server, client, new Socket() {
                @Override
                public InputStream getInputStream() {
                    return InputStream.nullInputStream();
                }

                @Override
                public OutputStream getOutputStream() {
                    return OutputStream.nullOutputStream();
                }
            }, new byte[0], client.connectionFlowContext(), "", new HostAndPort("localhost", 443));
            java.util.concurrent.CyclicBarrier both = new java.util.concurrent.CyclicBarrier(2);
            java.util.function.Supplier<Boolean> close = () -> {
                try {
                    both.await(30, TimeUnit.SECONDS);
                } catch (Exception e) {
                    throw new IllegalStateException(e);
                }
                return connection.beginClosed();
            };
            CompletableFuture<Boolean> other = org.microproxy.TestSupport.supplyAsync(close);
            assertTrue(close.get() ^ other.get(30, TimeUnit.SECONDS), "one of them");
        }
    }

    /** What closing calls (a chained proxy, a tracker) may need a lock that the closing thread holds. */
    @ParameterizedTest
    @ValueSource(ints = {1, 2, 5})
    void whatClosingCallsRunsOnTheClosingThread(int count) throws Exception {
        List<Thread> told = new java.util.concurrent.CopyOnWriteArrayList<>();
        List<ClientConnection> clients = new java.util.ArrayList<>();
        List<Pair> pairs = new java.util.ArrayList<>();
        try {
            for (int i = 0; i < count; i++) {
                Pair pair = new Pair();
                pairs.add(pair);
                ServerConnection conn = pair.connection(pair.near);
                conn.onDetach = () -> told.add(Thread.currentThread());
                ClientConnection client = new ClientConnection(server, new Socket());
                conn.own(client);
                client.serverConnections.put("k", conn);
                clients.add(client);
            }
            ClientConnection.closeAll(clients);
            assertEquals(java.util.Collections.nCopies(count, Thread.currentThread()), told);
        } finally {
            for (Pair pair : pairs) pair.close();
        }
    }

    /** A stream's socket whose close waits for its connection is cut; one that has closed is left alone. */
    @Test
    void aStreamsSocketIsCutWhileItsCloseWaits() throws Exception {
        CountDownLatch cut = new CountDownLatch(1);
        CountDownLatch closed = new CountDownLatch(1);
        StreamSocket waits = new StreamSocket(new Ends(() -> {
            HandedFrames.await(cut, 60_000);
            closed.countDown();
        }, cut::countDown), InputStream.nullInputStream(), OutputStream.nullOutputStream(), null, null);
        org.microproxy.TestSupport.runAsync(() -> Tls.closeSoon(waits)).get(30, TimeUnit.SECONDS);
        assertTrue(closed.await(30, TimeUnit.SECONDS), "cut");

        java.util.concurrent.atomic.AtomicInteger cuts = new java.util.concurrent.atomic.AtomicInteger();
        StreamSocket ends = new StreamSocket(new Ends(() -> { }, cuts::incrementAndGet),
                InputStream.nullInputStream(), OutputStream.nullOutputStream(), null, null);
        ends.close();
        ends.cut();
        assertEquals(0, cuts.get(), "it closed: its stream is not to be reset");
    }

    private record Ends(Runnable closing, Runnable cutting) implements StreamSocket.Stream {
        @Override
        public void setReadTimeout(int millis) {}

        @Override
        public int readTimeout() {
            return 0;
        }

        @Override
        public void endTunnelOutput() {}

        @Override
        public void closeTunnel() {
            closing.run();
        }

        @Override
        public void cutTunnel() {
            cutting.run();
        }

        @Override
        public String logPrefix() {
            return "";
        }
    }

    /** One the server reads ends with a close_notify, as before: the server reads an end, not a failure. */
    @Test
    void aServerConnectionNothingHoldsUpSaysItCloses() throws Exception {
        try (Pair pair = new Pair()) {
            pair.connection(pair.tls()).close();
            assertEquals(-1, pair.farTls.getInputStream().read());
        }
    }

    /** What closing a socket throws reaches the caller, though another thread closes it. */
    @Test
    void whatClosingThrowsIsThrown() {
        Socket failing = new Socket() {
            @Override
            public void close() {
                throw new IllegalStateException("will not close");
            }
        };
        assertThrows(IllegalStateException.class, () -> Tls.closeSoon(failing));
    }

    /** Its timer would keep it, and tick, for good. */
    @Test
    void aConnectionToAServerClosedAsItStartsLeavesNoTimer() throws Exception {
        Http2UpstreamConnection[] made = new Http2UpstreamConnection[1];
        try (Pair pair = new Pair();
                Socket near = new Socket(pair.listener.getInetAddress(), pair.listener.getLocalPort()) {
                    @Override
                    public void setSoTimeout(int millis) throws java.net.SocketException {
                        super.setSoTimeout(millis);
                        // (No limit any more: the server's SETTINGS came, and the timer is what is left to start.)
                        if (millis == 0) made[0].close(new java.io.IOException("closed"));
                    }
                };
                Socket far = pair.listener.accept()) {
            DefaultHttpProxyServer h2 = (DefaultHttpProxyServer) TestBootstrap.bootstrap().withPort(0)
                    .withHttp2Upstream(true).start();
            try {
                made[0] = new Http2UpstreamConnection(h2, h2.http2Origins, pair.connection(near),
                        new Http2Origins.Key("", "localhost:1"), null);
                far.getOutputStream().write(new byte[] {0, 0, 6, 4, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0, 9});
                made[0].start();
                assertTrue(made[0].watchdog.isCancelled());
            } finally {
                h2.abort();
            }
        }
    }

    /** A stop whose GOAWAY to one client fails tells the others, and ends. */
    @Test
    void aStopGoesOnThoughOneClientFailsToStop() throws Exception {
        ClientConnection failing = new ClientConnection(server, new Socket() {
            @Override
            public void close() {
                throw new IllegalStateException("will not close");
            }
        });
        Socket other = new Socket();
        ClientConnection last = new ClientConnection(server, other);
        failing.idle = true;
        last.idle = true;
        server.connections.add(failing);
        server.connections.add(last);
        org.microproxy.TestSupport.runAsync(server::stop).get(60, TimeUnit.SECONDS);
        assertTrue(other.isClosed());
    }

    /** A TCP connection, and TLS over it. */
    private static final class Pair implements AutoCloseable {
        private static final CertificateAuthority CA = CertificateAuthority.generate("close test CA");
        final java.net.ServerSocket listener = new java.net.ServerSocket(0, 1, java.net.InetAddress.getLoopbackAddress());
        final Socket near = new Socket(listener.getInetAddress(), listener.getLocalPort());
        final Socket far = listener.accept();
        javax.net.ssl.SSLSocket farTls;

        Pair() throws java.io.IOException {}

        /** The near end's TLS, as the proxy makes it, the handshake done. */
        javax.net.ssl.SSLSocket tls() throws Exception {
            farTls = (javax.net.ssl.SSLSocket) CA.serverContext("localhost").getSocketFactory()
                    .createSocket(far, null, far.getPort(), true);
            farTls.setUseClientMode(false);
            CompletableFuture<Void> accepted = org.microproxy.TestSupport.runAsync(() -> {
                try {
                    farTls.startHandshake();
                } catch (java.io.IOException e) {
                    throw new java.io.UncheckedIOException(e);
                }
            });
            javax.net.ssl.SSLSocket tls = Tls.clientHandshake(CA.clientContext(), near, "localhost", near.getPort(),
                    "localhost", true, null, null, java.time.Duration.ofSeconds(30),
                    new TlsLog.Peer("", "server", "localhost"));
            accepted.get(30, TimeUnit.SECONDS);
            return tls;
        }

        ServerConnection connection(Socket socket) throws java.io.IOException {
            return new ServerConnection("k", "localhost:1", null, true, socket, null,
                    null, new java.net.InetSocketAddress("localhost", 1), null, new Trackers());
        }

        /** Writes to {@code socket} on a thread of its own until it fails, with what: waiting, once this returns. */
        CompletableFuture<Throwable> fill(Socket socket) throws Exception {
            java.util.concurrent.atomic.AtomicLong wrote = new java.util.concurrent.atomic.AtomicLong();
            CompletableFuture<Throwable> ended = new CompletableFuture<>();
            Thread.ofVirtual().start(() -> {
                byte[] some = new byte[65_536];
                try {
                    while (true) {
                        socket.getOutputStream().write(some);
                        wrote.set(System.nanoTime());
                    }
                } catch (Throwable e) {
                    ended.complete(e);
                }
            });
            // (Not before it has written: a writer that has yet to start waits for nothing.)
            org.microproxy.TestSupport.eventually("a write that waits",
                    () -> wrote.get() != 0 && System.nanoTime() - wrote.get() > 500_000_000L);
            return ended;
        }

        @Override
        public void close() throws java.io.IOException {
            far.close();
            near.close();
            listener.close();
        }
    }
}

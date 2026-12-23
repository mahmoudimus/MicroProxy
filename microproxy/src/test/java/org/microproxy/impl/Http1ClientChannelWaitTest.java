package org.microproxy.impl;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.io.OutputStream;
import java.io.UncheckedIOException;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import javax.net.ssl.SSLSocket;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.microproxy.TestBootstrap;
import org.microproxy.TestSupport;
import org.microproxy.tls.CertificateAuthority;

/** {@link Http1ClientChannel#awaitUnlessClientLeaves}: the wait before a retry, over HTTP/1. */
@Timeout(value = 30, unit = TimeUnit.SECONDS)
class Http1ClientChannelWaitTest {

    private DefaultHttpProxyServer proxy;

    @AfterEach
    void tearDown() {
        if (proxy != null) proxy.abort();
    }

    /**
     * With the client's next bytes already read, there is nothing to watch: the wait still lasts
     * until its deadline, to the nanosecond, not to the whole millisecond before it.
     */
    @Test
    void aWaitWithTheClientsNextBytesReadLastsUntilItsDeadline() throws Exception {
        proxy = (DefaultHttpProxyServer) TestBootstrap.bootstrap().withPort(0).start();
        try (ServerSocket listener = new ServerSocket(0, 1, TestSupport.LOOPBACK);
                Socket client = new Socket(TestSupport.LOOPBACK, listener.getLocalPort());
                Socket accepted = listener.accept()) {
            Http1ClientChannel channel = new Http1ClientChannel(proxy, accepted, null, "", () -> {});
            channel.attach(accepted);
            OutputStream out = client.getOutputStream();
            out.write("GET /next HTTP/1.1\r\nHost: x\r\n\r\n".getBytes(StandardCharsets.US_ASCII));
            out.flush();
            assertTrue(channel.input().awaitData(), "the client's bytes");
            assertTrue(channel.input().buffered() > 0, "read ahead");
            // Most of a millisecond past a whole number of them: what a wait cut to milliseconds loses.
            long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(20) + 999_000;
            channel.awaitUnlessClientLeaves(deadline);
            long early = deadline - System.nanoTime();
            assertTrue(early <= 0, "returned " + early + " ns before its deadline");
        }
    }

    private static final byte[] FIRST = "GET /next HTTP/1.1\r\nHost: x\r\n\r\n".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] SECOND = "GET /after HTTP/1.1\r\nHost: x\r\n\r\n".getBytes(StandardCharsets.US_ASCII);

    /** A channel on {@code accepted} whose client's first request is read ahead already. */
    private Http1ClientChannel readAhead(Socket client, Socket accepted) throws Exception {
        proxy = (DefaultHttpProxyServer) TestBootstrap.bootstrap().withPort(0).start();
        Http1ClientChannel channel = new Http1ClientChannel(proxy, accepted, null, "", () -> {});
        channel.attach(accepted);
        OutputStream out = client.getOutputStream();
        out.write(FIRST);
        out.flush();
        assertTrue(channel.input().awaitData(), "the client's bytes");
        assertEquals(FIRST.length, channel.input().buffered(), "read ahead");
        return channel;
    }

    /**
     * A client that leaves after a pipelined request, during a long wait, ends it at once: the
     * wait watches the socket though the client's next bytes are read already.
     */
    @Test
    void aClientThatLeavesAfterAPipelinedRequestEndsTheWait() throws Exception {
        try (ServerSocket listener = new ServerSocket(0, 1, TestSupport.LOOPBACK);
                Socket client = new Socket(TestSupport.LOOPBACK, listener.getLocalPort());
                Socket accepted = listener.accept()) {
            Http1ClientChannel channel = readAhead(client, accepted);
            client.close();
            ClientConnection.ClientFailure e = assertThrows(ClientConnection.ClientFailure.class,
                    () -> channel.awaitUnlessClientLeaves(System.nanoTime() + TimeUnit.MINUTES.toNanos(10)));
            assertInstanceOf(java.io.EOFException.class, e.getCause());
        }
    }

    /** A client that resets its connection after a pipelined request ends the wait too. */
    @Test
    void aClientThatResetsAfterAPipelinedRequestEndsTheWait() throws Exception {
        try (ServerSocket listener = new ServerSocket(0, 1, TestSupport.LOOPBACK);
                Socket client = new Socket(TestSupport.LOOPBACK, listener.getLocalPort());
                Socket accepted = listener.accept()) {
            Http1ClientChannel channel = readAhead(client, accepted);
            client.setSoLinger(true, 0);
            client.close();
            assertThrows(ClientConnection.ClientFailure.class,
                    () -> channel.awaitUnlessClientLeaves(System.nanoTime() + TimeUnit.MINUTES.toNanos(10)));
        }
    }

    /**
     * What the client sends during the wait is kept, after what was read ahead: the next requests
     * are read whole and in order once the wait ends.
     */
    @Test
    void whatTheClientSendsDuringTheWaitIsKept() throws Exception {
        try (ServerSocket listener = new ServerSocket(0, 1, TestSupport.LOOPBACK);
                Socket client = new Socket(TestSupport.LOOPBACK, listener.getLocalPort());
                Socket accepted = listener.accept()) {
            Http1ClientChannel channel = readAhead(client, accepted);
            OutputStream out = client.getOutputStream();
            out.write(SECOND);
            out.flush();
            channel.awaitUnlessClientLeaves(System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(200));
            byte[] expected = new byte[FIRST.length + SECOND.length];
            System.arraycopy(FIRST, 0, expected, 0, FIRST.length);
            System.arraycopy(SECOND, 0, expected, FIRST.length, SECOND.length);
            // (Whatever the wait did not read is read now: the stream holds nothing else.)
            assertTrue(channel.input().ensureBuffered(expected.length));
            assertArrayEquals(expected, channel.input().peekBuffered());
        }
    }

    /** Over TLS as well: what the client sends is kept, its end ends the wait. */
    @Test
    void aTlsClientIsWatchedAfterItsNextBytesWereRead() throws Exception {
        org.microproxy.tls.CertificateAuthority ca = org.microproxy.tls.CertificateAuthority.generate("Wait CA");
        try (ServerSocket listener = new ServerSocket(0, 1, TestSupport.LOOPBACK);
                javax.net.ssl.SSLSocket client = (javax.net.ssl.SSLSocket) ca.clientContext().getSocketFactory()
                        .createSocket(TestSupport.LOOPBACK, listener.getLocalPort());
                Socket raw = listener.accept();
                javax.net.ssl.SSLSocket accepted = (javax.net.ssl.SSLSocket) ca.serverContext("127.0.0.1")
                        .getSocketFactory().createSocket(raw, null, raw.getPort(), true)) {
            accepted.setUseClientMode(false);
            Thread handshake = Thread.ofVirtual().start(() -> {
                try {
                    client.startHandshake();
                } catch (java.io.IOException e) {
                    throw new java.io.UncheckedIOException(e);
                }
            });
            accepted.startHandshake();
            handshake.join();
            Http1ClientChannel channel = readAhead(client, accepted);
            long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(200);
            channel.awaitUnlessClientLeaves(deadline);
            assertTrue(deadline - System.nanoTime() <= 0, "to its deadline");
            OutputStream out = client.getOutputStream();
            out.write(SECOND);
            out.flush();
            client.close();
            assertThrows(ClientConnection.ClientFailure.class,
                    () -> channel.awaitUnlessClientLeaves(System.nanoTime() + TimeUnit.MINUTES.toNanos(10)));
            byte[] expected = new byte[FIRST.length + SECOND.length];
            System.arraycopy(FIRST, 0, expected, 0, FIRST.length);
            System.arraycopy(SECOND, 0, expected, FIRST.length, SECOND.length);
            assertArrayEquals(expected, channel.input().peekBuffered());
        }
    }

    /**
     * Past the most it keeps, the wait reads no more and lasts to its deadline: a client that
     * sends a lot meanwhile is not read without bound.
     */
    @Test
    void pastTheMostKeptTheWaitReadsNoMore() throws Exception {
        try (ServerSocket listener = new ServerSocket(0, 1, TestSupport.LOOPBACK);
                Socket client = new Socket(TestSupport.LOOPBACK, listener.getLocalPort());
                Socket accepted = listener.accept()) {
            Http1ClientChannel channel = readAhead(client, accepted);
            byte[] lots = new byte[Http1ClientChannel.MAX_KEPT_WHILE_WAITING * 2];
            Arrays.fill(lots, (byte) 'x');
            Thread writer = Thread.ofVirtual().start(() -> {
                try {
                    client.getOutputStream().write(lots);
                } catch (java.io.IOException e) {
                    // the test closes it
                }
            });
            long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(500);
            channel.awaitUnlessClientLeaves(deadline);
            assertTrue(deadline - System.nanoTime() <= 0, "to its deadline");
            assertTrue(channel.input().buffered() <= Http1ClientChannel.MAX_KEPT_WHILE_WAITING,
                    "kept " + channel.input().buffered());
            client.close();
            writer.join();
        }
    }

    /** A watch that still reads after its wait has the reader: who wants it waits. */
    @Test
    void theReaderIsTheWatchsUntilItsReadIsOver() throws Exception {
        try (ServerSocket listener = new ServerSocket(0, 1, TestSupport.LOOPBACK);
                Socket client = new Socket(TestSupport.LOOPBACK, listener.getLocalPort());
                Socket accepted = listener.accept()) {
            Http1ClientChannel channel = readAhead(client, accepted);
            ClientWatch watch = channel.watch();
            watch.beginUntil(System.nanoTime() + TimeUnit.MINUTES.toNanos(1), () -> { });
            assertTrue(watch.reading());
            assertNull(watch.end());
            assertEquals(FIRST.length, channel.input().buffered());
            assertFalse(watch.reading());
        }
    }

    /** The idle time between requests, or before a request's body, includes what the watch's last read takes of it. */
    @org.junit.jupiter.params.ParameterizedTest
    @org.junit.jupiter.params.provider.ValueSource(booleans = {false, true})
    void theIdleTimeRunsWhileTheWatchStillReads(boolean ofABody) throws Exception {
        java.util.List<Integer> timeouts = new java.util.concurrent.CopyOnWriteArrayList<>();
        class Accepted extends Socket {
            Accepted() throws java.net.SocketException {
                super((java.net.SocketImpl) null);
            }

            @Override
            public void setSoTimeout(int millis) throws java.net.SocketException {
                timeouts.add(millis);
                super.setSoTimeout(millis);
            }
        }
        class Listener extends ServerSocket {
            Listener() throws java.io.IOException {
                super(0, 1, TestSupport.LOOPBACK);
            }

            @Override
            public Socket accept() throws java.io.IOException {
                Socket s = new Accepted();
                implAccept(s);
                return s;
            }
        }
        proxy = (DefaultHttpProxyServer) TestBootstrap.bootstrap().withPort(0).start();
        try (ServerSocket listener = new Listener();
                Socket client = new Socket(TestSupport.LOOPBACK, listener.getLocalPort());
                Socket accepted = listener.accept()) {
            accepted.setSoTimeout(60_000);
            Http1ClientChannel channel = new Http1ClientChannel(proxy, accepted, null, "", () -> {});
            channel.attach(accepted);
            org.microproxy.http.HttpRequest post = new org.microproxy.http.DefaultHttpRequest(
                    org.microproxy.http.HttpVersion.HTTP_1_1, org.microproxy.http.HttpMethod.POST, "/");
            post.headers().set("Content-Length", FIRST.length);
            MessageBody body = channel.requestBody(post);
            ClientWatch watch = channel.watch();
            // (Without an end it reads on, a second at a time.)
            watch.beginUntil(System.nanoTime() + TimeUnit.MINUTES.toNanos(5), () -> { });
            java.util.concurrent.CompletableFuture<Boolean> next = new java.util.concurrent.CompletableFuture<>();
            Thread waiting = Thread.ofPlatform().daemon().start(() -> {
                try {
                    next.complete(ofABody ? body.read(new byte[100], 0, 100) == FIRST.length : channel.awaitRequest());
                } catch (Throwable e) {
                    next.completeExceptionally(e);
                }
            });
            TestSupport.eventually("the reader waited for", () -> waiting.getState() == Thread.State.TIMED_WAITING);
            long since = System.nanoTime();
            TestSupport.eventually("some of the idle time over",
                    () -> System.nanoTime() - since >= TimeUnit.MILLISECONDS.toNanos(20));
            assertNull(watch.end());
            TestSupport.eventually("the rest of the idle time",
                    () -> timeouts.stream().anyMatch(t -> t > ClientWatch.TICK_MILLIS && t <= 60_000 - 20));
            client.getOutputStream().write(FIRST);
            assertTrue(next.get(20, TimeUnit.SECONDS));
            assertEquals(60_000, accepted.getSoTimeout());
        }
    }

    /**
     * A request sent during the wait is served, however short the idle timeout, though the watch
     * still reads; and that read is a short one.
     */
    @Test
    void aRequestKeptByTheWatchIsNoIdleTime() throws Exception {
        proxy = (DefaultHttpProxyServer) TestBootstrap.bootstrap().withPort(0).start();
        try (ServerSocket listener = new ServerSocket(0, 1, TestSupport.LOOPBACK);
                Socket client = new Socket(TestSupport.LOOPBACK, listener.getLocalPort());
                Socket accepted = listener.accept()) {
            Http1ClientChannel channel = new Http1ClientChannel(proxy, accepted, null, "", () -> {});
            channel.attach(accepted);
            accepted.setSoTimeout(1);
            ClientWatch watch = channel.watch();
            watch.beginUntil(System.nanoTime() + TimeUnit.MINUTES.toNanos(5), () -> { });
            client.getOutputStream().write(FIRST);
            TestSupport.eventually("a short read", () -> {
                try {
                    return accepted.getSoTimeout() == ClientWatch.KEPT_TICK_MILLIS;
                } catch (java.net.SocketException e) {
                    throw new java.io.UncheckedIOException(e);
                }
            });
            assertTrue(watch.kept());
            assertNull(watch.end());
            assertTrue(channel.awaitRequest());
            assertEquals(1, accepted.getSoTimeout());
            assertArrayEquals(FIRST, channel.input().peekBuffered());
        }
    }

    /** The proxy's own close, also one that takes the TCP connection from under TLS, is no client's leaving. */
    @org.junit.jupiter.params.ParameterizedTest
    @org.junit.jupiter.params.provider.ValueSource(booleans = {false, true})
    void theProxysOwnCloseIsNotTheClientsLeaving(boolean abort) throws Exception {
        org.microproxy.tls.CertificateAuthority ca = org.microproxy.tls.CertificateAuthority.generate("Wait CA");
        proxy = (DefaultHttpProxyServer) TestBootstrap.bootstrap().withPort(0).start();
        try (ServerSocket listener = new ServerSocket(0, 1, TestSupport.LOOPBACK);
                javax.net.ssl.SSLSocket client = (javax.net.ssl.SSLSocket) ca.clientContext().getSocketFactory()
                        .createSocket(TestSupport.LOOPBACK, listener.getLocalPort());
                Socket raw = listener.accept();
                javax.net.ssl.SSLSocket accepted = (javax.net.ssl.SSLSocket) ca.serverContext("127.0.0.1")
                        .getSocketFactory().createSocket(raw, null, raw.getPort(), true)) {
            accepted.setUseClientMode(false);
            Thread handshake = Thread.ofVirtual().start(() -> {
                try {
                    client.startHandshake();
                } catch (java.io.IOException e) {
                    throw new java.io.UncheckedIOException(e);
                }
            });
            accepted.startHandshake();
            handshake.join();
            Http1ClientChannel channel = new Http1ClientChannel(proxy, raw, null, "", () -> {});
            channel.attach(accepted);
            ClientWatch watch = channel.watch();
            java.util.concurrent.atomic.AtomicBoolean gone = new java.util.concurrent.atomic.AtomicBoolean();
            watch.begin(() -> true, () -> gone.set(true));
            watch.look(System.nanoTime() + ClientWatch.AFTER_NANOS);
            TestSupport.eventually("it reads", () -> {
                try {
                    return raw.getSoTimeout() == ClientWatch.TICK_MILLIS;
                } catch (java.net.SocketException e) {
                    throw new java.io.UncheckedIOException(e);
                }
            });
            if (abort) channel.abortSocket();
            else channel.closeSocket();
            watch.takeBack();
            assertNull(watch.end());
            assertFalse(gone.get());
        }
    }

    /** The proxy's own close ends the wait before a retry, one that has begun or begins now. */
    @Test
    void theProxysOwnCloseEndsTheWait() throws Exception {
        try (ServerSocket listener = new ServerSocket(0, 1, TestSupport.LOOPBACK);
                Socket client = new Socket(TestSupport.LOOPBACK, listener.getLocalPort());
                Socket accepted = listener.accept()) {
            Http1ClientChannel channel = readAhead(client, accepted);
            channel.watch(); // (made here: the wait's thread and this one would each make one)
            java.util.concurrent.CompletableFuture<Object> wait = new java.util.concurrent.CompletableFuture<>();
            Thread.ofVirtual().start(() -> {
                try {
                    channel.awaitUnlessClientLeaves(System.nanoTime() + TimeUnit.MINUTES.toNanos(10));
                    wait.complete("over");
                } catch (Throwable e) {
                    wait.complete(e);
                }
            });
            TestSupport.eventually("the wait", () -> channel.watch().reading());
            channel.closing(); // (before the socket is closed)
            assertInstanceOf(ClientConnection.ClientFailure.class, wait.get(20, TimeUnit.SECONDS));
            assertThrows(ClientConnection.ClientFailure.class,
                    () -> channel.awaitUnlessClientLeaves(System.nanoTime() + TimeUnit.MINUTES.toNanos(10)));
        }
    }

    /**
     * A TLS client that sends a record a byte at a time, each well before any read of the socket times
     * out, does not hold the wait past its deadline. The record comes to the next read, whole.
     *
     * @param sent how much of the record has come before: part of its header, or of its body
     */
    @ParameterizedTest
    @ValueSource(ints = {1, 100})
    void aTlsRecordInPiecesDoesNotHoldTheWait(int sent) throws Exception {
        proxy = (DefaultHttpProxyServer) TestBootstrap.bootstrap().withPort(0).start();
        CertificateAuthority ca = CertificateAuthority.generate("Pieces CA");
        try (ServerSocket listener = new ServerSocket(0, 1, TestSupport.LOOPBACK);
                Socket toProxy = new Socket(TestSupport.LOOPBACK, listener.getLocalPort());
                Socket accepted = listener.accept();
                TlsRecordInPieces between = new TlsRecordInPieces(toProxy);
                SSLSocket client = (SSLSocket) ca.clientContext().getSocketFactory()
                        .createSocket(TestSupport.LOOPBACK, between.port())) {
            accepted.setSoTimeout(30_000);
            Http1ClientChannel channel = new Http1ClientChannel(proxy, accepted, null, "", () -> { });
            channel.attach(accepted);
            CompletableFuture<Void> handshake = CompletableFuture.runAsync(() -> {
                try {
                    client.startHandshake();
                } catch (IOException e) {
                    throw new UncheckedIOException(e);
                }
            });
            SSLSocket tls = channel.startTls(ca.serverContext("127.0.0.1"), false, null,
                    new TlsLog.Peer("", "client", "127.0.0.1"));
            handshake.get(20, TimeUnit.SECONDS);
            // A head's time runs from the first byte of its first record, not from when that was whole.
            client.getOutputStream().write('G');
            assertTrue(channel.awaitRequest());
            assertTrue(Tls.records(tls).begun() != 0);
            assertEquals(Tls.records(tls).begun(), channel.requestHeadStartedNanos());
            channel.input().drainBuffered();

            byte[] bytes = new byte[1_000]; // (a record of 20 s at the pace of its pieces)
            Arrays.fill(bytes, (byte) 'x');
            between.nextInPieces(sent);
            client.getOutputStream().write(bytes);
            between.begun.get(20, TimeUnit.SECONDS);
            long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(250);
            channel.awaitUnlessClientLeaves(deadline);
            assertTrue(deadline - System.nanoTime() <= 0, "returned before its deadline");
            assertTrue(between.rest() > 0, "the wait lasted until the record was whole");

            ByteReader in = channel.input();
            assertEquals(30_000, accepted.getSoTimeout(), "the socket's own read timeout, once the reader is back");
            assertTrue(in.ensureBuffered(bytes.length));
            assertArrayEquals(bytes, in.peekBuffered());
        }
    }

    /** A stream that a client's connection runs in, over a TCP connection of its own. */
    private static final class CarryingStream implements StreamSocket.Stream {
        final StreamSocket.Told told = new StreamSocket.Told();
        final java.util.concurrent.atomic.AtomicInteger asked = new java.util.concurrent.atomic.AtomicInteger();
        volatile boolean ended;

        void end() {
            ended = true;
            told.tell();
        }

        @Override
        public boolean endedByProxy() {
            return ended;
        }

        @Override
        public void onEndedByProxy(Runnable run) {
            asked.incrementAndGet();
            told.add(this, run);
        }

        @Override
        public void setReadTimeout(int millis) {}

        @Override
        public int readTimeout() {
            return 0;
        }

        @Override
        public void endTunnelOutput() {}

        @Override
        public void closeTunnel() {}

        @Override
        public void cutTunnel() {}

        @Override
        public String logPrefix() {
            return "";
        }
    }

    /** The stream is asked once for a connection's end, however many requests it has, and under any TLS. */
    @org.junit.jupiter.params.ParameterizedTest
    @org.junit.jupiter.params.provider.CsvSource({"0, TLSv1.3, false", "0, TLSv1.3, true", "1, TLSv1.2, false",
        "1, TLSv1.2, true", "2, TLSv1.3, false", "2, TLSv1.3, true"})
    void theStreamAConnectionRunsInTellsOfItsEnd(int tls, String version, boolean before) throws Exception {
        // (So that no watch reads a TLS 1.2 client.)
        proxy = (DefaultHttpProxyServer) TestBootstrap.bootstrap().withPort(0).withHalfClosedClients(true).start();
        org.microproxy.tls.CertificateAuthority ca = org.microproxy.tls.CertificateAuthority.generate("Carrier CA");
        try (ServerSocket listener = new ServerSocket(0, 1, TestSupport.LOOPBACK);
                Socket client = new Socket(TestSupport.LOOPBACK, listener.getLocalPort());
                Socket accepted = listener.accept()) {
            CarryingStream stream = new CarryingStream();
            Http1ClientChannel channel = new Http1ClientChannel(proxy, accepted, null, "", () -> {});
            channel.attach(new StreamSocket(stream, accepted.getInputStream(), accepted.getOutputStream(), null, null));
            Thread handshakes = Thread.ofVirtual().start(() -> {
                try {
                    Socket s = client;
                    for (int i = 0; i < tls; i++) {
                        s = ca.clientContext().getSocketFactory().createSocket(s, "localhost", 443, true);
                        ((javax.net.ssl.SSLSocket) s).setEnabledProtocols(new String[] {version});
                        ((javax.net.ssl.SSLSocket) s).startHandshake();
                    }
                } catch (java.io.IOException e) {
                    throw new java.io.UncheckedIOException(e);
                }
            });
            for (int i = 0; i < tls; i++) {
                channel.startTls(ca.serverContext("localhost"), false, s -> { },
                        new TlsLog.Peer("", "client", "localhost"));
            }
            handshakes.join();
            if (before) stream.end();
            for (int i = 0; i < 100 && !before; i++) {
                channel.awaitingServer(() -> true, () -> { });
                assertNull(channel.serverAnswered());
            }
            java.util.concurrent.CountDownLatch gone = new java.util.concurrent.CountDownLatch(1);
            channel.awaitingServer(() -> true, gone::countDown);
            if (!before) stream.end();
            assertTrue(gone.await(20, TimeUnit.SECONDS), "the wait goes on");
            assertNull(channel.serverAnswered());
            assertTrue(channel.watch().endedByProxy());
            // Nor does a wait before a retry last.
            long far = System.nanoTime() + TimeUnit.MINUTES.toNanos(10);
            org.junit.jupiter.api.Assertions.assertThrows(ClientConnection.ClientFailure.class,
                    () -> channel.awaitUnlessClientLeaves(far));
            assertEquals(1, stream.asked.get());
        }
    }

    /** Each connection that ran in the stream is told once, whether it asks before the end or after. */
    @Test
    void whoAsksForAStreamsEndIsToldOnce() {
        CarryingStream stream = new CarryingStream();
        int[] told = new int[3];
        stream.onEndedByProxy(() -> {
            told[0]++;
            throw new InternalError("a test's"); // (which neither the others nor the stream's end is to see)
        });
        stream.onEndedByProxy(() -> told[1]++);
        assertEquals(0, told[0] + told[1]);
        stream.end();
        stream.end();
        stream.onEndedByProxy(() -> told[2]++);
        stream.end();
        org.junit.jupiter.api.Assertions.assertArrayEquals(new int[] {1, 1, 1}, told);
    }
}

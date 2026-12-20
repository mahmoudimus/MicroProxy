package org.microproxy.impl;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.OutputStream;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.microproxy.TestBootstrap;
import org.microproxy.TestSupport;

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

    /**
     * A TLS client's wait reads nothing more once its next bytes are read: one read of a TLS record
     * may take several reads of the socket, each given the whole timeout, which would hold the wait
     * past its deadline. What the client sent meanwhile is read once the wait ends, whole.
     */
    @Test
    void aTlsClientsWaitReadsNoMoreOnceItsNextBytesAreRead() throws Exception {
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
            OutputStream out = client.getOutputStream();
            out.write(SECOND);
            out.flush();
            long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(200);
            channel.awaitUnlessClientLeaves(deadline);
            assertTrue(deadline - System.nanoTime() <= 0, "to its deadline");
            assertEquals(FIRST.length, channel.input().buffered(), "nothing read during the wait");
            byte[] expected = new byte[FIRST.length + SECOND.length];
            System.arraycopy(FIRST, 0, expected, 0, FIRST.length);
            System.arraycopy(SECOND, 0, expected, FIRST.length, SECOND.length);
            assertTrue(channel.input().ensureBuffered(expected.length));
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
            java.util.Arrays.fill(lots, (byte) 'x');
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
}

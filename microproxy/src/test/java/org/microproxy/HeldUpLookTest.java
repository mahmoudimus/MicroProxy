package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.io.IOException;
import java.net.Socket;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocket;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.microproxy.impl.IdleLookProbe;
import org.microproxy.tls.CertificateAuthority;
import org.microproxy.tls.CertificateAuthorityMitmManager;

/**
 * Before a request that may not go twice, a kept connection is looked at, for a millisecond: whether its server has
 * closed it. A thread that is held up for longer than that before it reads has to look all the same.
 */
@Timeout(60)
class HeldUpLookTest {

    /** How the server ends the connection: the TLS first, as most do, the TCP connection alone, or with a record that it never ends. */
    private enum End { TLS, TCP, HALF }

    private HttpProxyServer proxy;
    private TestSupport.RawServer server;
    /** The proxy closed the connection with the half record, and sent nothing on it. */
    private final CountDownLatch halfClosed = new CountDownLatch(1);

    @AfterEach
    void close() throws Exception {
        IdleLookProbe.beforeRead(null);
        IdleLookProbe.always(false);
        IdleLookProbe.recordMillis(0);
        if (proxy != null) proxy.abort();
        if (server != null) server.close();
    }

    @ParameterizedTest
    @EnumSource(End.class)
    void aLookThatIsHeldUpLooksAllTheSame(End end) throws Exception {
        CertificateAuthority ca = CertificateAuthority.generate("Look CA");
        SSLContext context = ca.serverContext("localhost");
        CopyOnWriteArrayList<String> requests = new CopyOnWriteArrayList<>();
        CountDownLatch leave = new CountDownLatch(1);
        CountDownLatch left = new CountDownLatch(1);
        AtomicBoolean first = new AtomicBoolean(true);
        server = TestSupport.rawServer(plain -> {
            boolean leaves = first.getAndSet(false);
            SSLSocket tls = (SSLSocket) context.getSocketFactory().createSocket(plain, null, plain.getPort(), true);
            tls.setUseClientMode(false);
            while (true) {
                String head = TestSupport.readUntil(tls.getInputStream(), "\r\n\r\n");
                if (head.isEmpty()) return;
                requests.add(head.split(" ")[0] + (leaves ? " first" : " second"));
                TestSupport.write(tls.getOutputStream(), "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
                if (!leaves) continue;
                leave.await();
                if (end == End.HALF) {
                    // (Whatever was sent on it would be answered in the middle of that record.)
                    plain.getOutputStream().write(23);
                    left.countDown();
                    if (plain.getInputStream().read() < 0) halfClosed.countDown();
                    return;
                }
                if (end == End.TLS) tls.close();
                plain.close();
                left.countDown();
                return;
            }
        });
        proxy = TestBootstrap.bootstrap().withPort(0).withReverseProxy("https://localhost:" + server.port())
                .withManInTheMiddle(new CertificateAuthorityMitmManager(CertificateAuthority.generate("unused"), ca.clientContext()))
                .withHttp2Upstream(false).start();
        IdleLookProbe.always(true);
        try (Socket client = new Socket(TestSupport.LOOPBACK, proxy.getListenAddress().getPort())) {
            client.setSoTimeout(30_000);
            assertEquals(200, ask(client, "GET"));
            leave.countDown();
            left.await();
            // Each look, as the request is looked at twice here (by default not again within a tenth of a second): the first
            // one long enough for what the server sent to arrive, the others for their time to be over many times.
            AtomicBoolean held = new AtomicBoolean();
            IdleLookProbe.beforeRead(() -> hold(held.getAndSet(true) ? 20 : 500));
            assertEquals(200, ask(client, "POST"), "the closed connection was taken for an open one");
            assertEquals(true, held.get(), "the look was held up");
        }
        assertEquals(java.util.List.of("GET first", "POST second"), requests);
        if (end == End.HALF) assertEquals(true, halfClosed.await(10, TimeUnit.SECONDS));
    }

    /** Only the look gives a record time of its own: any other wait is over when it is, whatever comes in pieces. */
    @Test
    void aRecordInPiecesHasNoMoreTimeThanTheWait() throws Exception {
        CertificateAuthority ca = CertificateAuthority.generate("Look CA");
        SSLContext context = ca.serverContext("localhost");
        CountDownLatch pieces = new CountDownLatch(1);
        CountDownLatch over = new CountDownLatch(1);
        server = TestSupport.rawServer(plain -> {
            SSLSocket tls = (SSLSocket) context.getSocketFactory().createSocket(plain, null, plain.getPort(), true);
            tls.setUseClientMode(false);
            TestSupport.readUntil(tls.getInputStream(), "\r\n\r\n");
            TestSupport.write(tls.getOutputStream(), "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
            pieces.await();
            // (A record of 16 KB, a byte at a time: over a minute.)
            plain.getOutputStream().write(new byte[] {23, 3, 3, 0x40, 0});
            while (!over.await(5, TimeUnit.MILLISECONDS)) plain.getOutputStream().write(0);
        });
        proxy = TestBootstrap.bootstrap().withPort(0).withReverseProxy("https://localhost:" + server.port())
                .withManInTheMiddle(new CertificateAuthorityMitmManager(CertificateAuthority.generate("unused"), ca.clientContext()))
                .withHttp2Upstream(false).start();
        IdleLookProbe.recordMillis(20_000);
        try (Socket client = new Socket(TestSupport.LOOPBACK, proxy.getListenAddress().getPort())) {
            client.setSoTimeout(30_000);
            assertEquals(200, ask(client, "GET"));
            IdleLookProbe.awaitKept(server.port());
            pieces.countDown();
            long began = System.nanoTime();
            assertEquals(false, IdleLookProbe.awaitResponse(server.port(), 300));
            long took = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - began);
            assertEquals(true, took < 10_000, took + " ms");
        } finally {
            over.countDown();
        }
    }

    /** The part of a record that a chained proxy sent, on the TLS with it, counts as one of the server's does. */
    @Test
    void halfARecordOfAChainedProxysEndsTheConnectionToo() throws Exception {
        CertificateAuthority ca = CertificateAuthority.generate("Look CA");
        SSLContext context = ca.serverContext("localhost", "127.0.0.1");
        CopyOnWriteArrayList<String> requests = new CopyOnWriteArrayList<>();
        server = TestSupport.rawServer(plain -> {
            SSLSocket tls = (SSLSocket) context.getSocketFactory().createSocket(plain, null, plain.getPort(), true);
            tls.setUseClientMode(false);
            for (String head; !(head = TestSupport.readUntil(tls.getInputStream(), "\r\n\r\n")).isEmpty(); ) {
                requests.add(head.split(" ")[0] + " " + plain.getPort());
                TestSupport.write(tls.getOutputStream(), "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
            }
        });
        HttpProxyServer next = TestBootstrap.bootstrap().withPort(0).withSslContextSource(() -> context).withHttp2(false).start();
        CopyOnWriteArrayList<Socket> toProxy = new CopyOnWriteArrayList<>();
        CountDownLatch closed = new CountDownLatch(1);
        TestSupport.RawServer relay = TestSupport.rawServer(s -> {
            toProxy.add(s);
            boolean first = toProxy.size() == 1;
            try (Socket to = new Socket(TestSupport.LOOPBACK, next.getListenAddress().getPort())) {
                Thread.ofVirtual().start(() -> {
                    try {
                        to.getInputStream().transferTo(s.getOutputStream());
                    } catch (IOException e) {
                        // over
                    }
                });
                s.getInputStream().transferTo(to.getOutputStream());
            } finally {
                if (first) closed.countDown();
            }
        });
        try {
            proxy = TestBootstrap.bootstrap().withPort(0).withReverseProxy("https://localhost:" + server.port())
                    .withManInTheMiddle(new CertificateAuthorityMitmManager(CertificateAuthority.generate("unused"), ca.clientContext()))
                    .withChainProxyManager(ChainTestSupport.always(ChainTestSupport.encrypted(
                            new java.net.InetSocketAddress("127.0.0.1", relay.port()), ca.clientContext())))
                    .withHttp2Upstream(false).start();
            IdleLookProbe.always(true);
            try (Socket client = new Socket(TestSupport.LOOPBACK, proxy.getListenAddress().getPort())) {
                client.setSoTimeout(30_000);
                assertEquals(200, ask(client, "GET"));
                toProxy.getFirst().getOutputStream().write(23);
                // (For the byte to arrive.)
                AtomicBoolean held = new AtomicBoolean();
                IdleLookProbe.beforeRead(() -> hold(held.getAndSet(true) ? 0 : 500));
                assertEquals(200, ask(client, "POST"));
                assertEquals(true, closed.await(10, TimeUnit.SECONDS), "the connection with the half record");
                assertEquals(2, toProxy.size());
            }
            assertEquals(2, requests.stream().distinct().count(), requests.toString());
        } finally {
            relay.close();
            next.abort();
        }
    }

    private static void hold(int millis) {
        try {
            TimeUnit.MILLISECONDS.sleep(millis);
        } catch (InterruptedException e) {
            throw new AssertionError(e);
        }
    }

    private static int ask(Socket client, String method) throws IOException {
        return RawProxyClient.exchange(client, method + " / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\n\r\n").status();
    }
}

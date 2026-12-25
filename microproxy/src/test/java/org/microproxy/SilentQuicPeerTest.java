package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.microproxy.TestSupport.eventually;
import static org.microproxy.TestSupport.readUntil;
import static org.microproxy.TestSupport.write;

import com.sun.net.httpserver.HttpsServer;
import io.github.mahmoudimus.http3.HeaderField;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.microproxy.impl.ConnectionLimitsProbe;
import org.microproxy.impl.SendWindowProbe;
import org.microproxy.tls.CertificateAuthority;
import org.microproxy.tls.CertificateAuthorityMitmManager;
import org.microproxy.tls.SelfSignedSslContextSource;

/** Peers over QUIC that let the proxy send as much as it likes and acknowledge nothing: what it keeps for them is charged. */
@Timeout(value = 60, unit = TimeUnit.SECONDS)
class SilentQuicPeerTest {

    private static final SelfSignedSslContextSource TLS = new SelfSignedSslContextSource();
    /** Requests on a connection; each lets 1.25 MB come, and all of them 10 MB. */
    private static final int STREAMS = 8;
    /** What a connection starts with, and a stream has beside that. */
    private static final long LEAST = 64 * 1024 + (STREAMS + 3) * 4096;

    private final List<AutoCloseable> closing = new ArrayList<>();
    private final AtomicLong downloaded = new AtomicLong();
    private HttpProxyServer proxy;

    @AfterEach
    void tearDown() throws Exception {
        for (AutoCloseable c : closing.reversed()) c.close();
    }

    private <T extends AutoCloseable> T closing(T c) {
        closing.add(c);
        return c;
    }

    /** A server whose {@code /big} has no end. */
    private String origin() throws IOException {
        TestSupport.RawServer server = closing(TestSupport.rawServer(s -> {
            String head = readUntil(s.getInputStream(), "\r\n\r\n");
            if (!head.contains("/big")) {
                write(s.getOutputStream(), "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
                return;
            }
            write(s.getOutputStream(), "HTTP/1.1 200 OK\r\nContent-Length: 9000000000\r\n\r\n");
            byte[] piece = new byte[65_536];
            while (true) s.getOutputStream().write(piece);
        }));
        return "http://127.0.0.1:" + server.port();
    }

    private void start(HttpProxyServerBootstrap b) {
        proxy = b.start();
        closing.add(proxy::abort);
    }

    /** A client that asks for {@link #STREAMS} endless downloads, and falls silent once it has read {@code bytes} of them. */
    private void silentAfter(long bytes) throws Exception {
        UdpRelay relay = closing(new UdpRelay(0, proxy.getListenAddress()));
        H3TestClient client = closing(H3TestClient.connect(relay.address(), "localhost", TLS.getCertificate()));
        CountDownLatch answered = new CountDownLatch(STREAMS);
        CountDownLatch enough = new CountDownLatch(1);
        AtomicLong read = new AtomicLong();
        for (int i = 0; i < STREAMS; i++) {
            Thread.ofVirtual().start(() -> {
                try {
                    InputStream in = client.open(List.of(new HeaderField(":method", "GET"), new HeaderField(":scheme", "https"),
                            new HeaderField(":authority", "localhost"), new HeaderField(":path", "/big"))).in();
                    answered.countDown();
                    byte[] b = new byte[16_384];
                    for (int n; read.get() < bytes && (n = in.read(b)) >= 0; ) read.addAndGet(n);
                    enough.countDown();
                } catch (IOException e) {
                    // the end
                }
            });
        }
        assertTrue(answered.await(20, TimeUnit.SECONDS));
        assertTrue(enough.await(20, TimeUnit.SECONDS));
        relay.silent = true;
    }

    private void anotherIsServed() throws Exception {
        try (H3TestClient c = H3TestClient.connect(proxy.getListenAddress(), "localhost", TLS.getCertificate())) {
            assertEquals("ok", c.get("/").text());
        }
    }

    /** At once, or once its acknowledgements have made the window large. */
    @ParameterizedTest
    @ValueSource(longs = {0, 4_000_000})
    void whatIsKeptForSilentClientsIsCharged(long read) throws Exception {
        start(TestBootstrap.bootstrap().withPort(0).withSslContextSource(TLS).withHttp3(true).withReverseProxy(origin())
                .withIdleConnectionTimeout(Duration.ofSeconds(5)));
        int clients = 4;
        for (int i = 0; i < clients; i++) silentAfter(read);
        long places = ConnectionLimitsProbe.current(proxy) * 236L * 1024;
        for (int i = 0; i < 10; i++) {
            long charged = ConnectionLimitsProbe.bytes(proxy);
            long kept = SendWindowProbe.buffered(proxy);
            assertTrue(kept <= clients * LEAST + charged - places, kept + " bytes kept, " + charged + " charged, " + places + " of them for places");
            if (read == 0) assertTrue(kept <= clients * 1_000_000L, kept + " bytes kept");
            Thread.sleep(50);
        }
        anotherIsServed();
        eventually("all is given back", () -> ConnectionLimitsProbe.current(proxy) == 0 && ConnectionLimitsProbe.bytes(proxy) == 0);
    }

    /** What a UDP flow brings waits in a queue, of which a connection's place covers 256 KB. */
    @Test
    void theDatagramsThatWaitForASilentClientAreCharged() throws Exception {
        start(TestBootstrap.bootstrap().withPort(0).withSslContextSource(TLS).withHttp3(true));
        java.net.DatagramSocket server = closing(new java.net.DatagramSocket(new InetSocketAddress(TestSupport.LOOPBACK, 0)));
        UdpRelay relay = closing(new UdpRelay(0, proxy.getListenAddress()));
        H3TestClient client = closing(H3TestClient.connect(relay.address(), "localhost", TLS.getCertificate()));
        H3TestClient.Tunnel flow = client.open(H3TestClient.extendedConnect("connect-udp", "https", "localhost",
                "/.well-known/masque/udp/127.0.0.1/" + server.getLocalPort() + "/", new HeaderField("capsule-protocol", "?1")));
        assertEquals(200, flow.status);
        flow.sendDatagram(new byte[] {0, 1});
        java.net.DatagramPacket asked = new java.net.DatagramPacket(new byte[10], 10);
        server.receive(asked);
        relay.silent = true;
        long before = ConnectionLimitsProbe.bytes(proxy);
        long most = 0;
        for (int i = 0; i < 3000; i++) {
            server.send(new java.net.DatagramPacket(new byte[1000], 1000, asked.getSocketAddress()));
            if (i % 10 == 0) {
                Thread.sleep(1);
                most = Math.max(most, SendWindowProbe.datagrams(proxy));
            }
        }
        long charged = ConnectionLimitsProbe.bytes(proxy) - before;
        assertTrue(most > 500 * 1024 && most <= 256 * 1024 + charged, most + " bytes wait, " + charged + " charged");
    }

    /** With no room for more than its place a client is served all the same. */
    @Test
    void withoutRoomADownloadGoesOn() throws Exception {
        HttpProxyServerBootstrap b = TestBootstrap.bootstrap().withPort(0).withSslContextSource(TLS).withHttp3(true).withReverseProxy(origin());
        ConnectionLimitsProbe.budget(b, 300 * 1024);
        start(b);
        try (H3TestClient client = H3TestClient.connect(proxy.getListenAddress(), "localhost", TLS.getCertificate())) {
            InputStream in = client.open(List.of(new HeaderField(":method", "GET"), new HeaderField(":scheme", "https"),
                    new HeaderField(":authority", "localhost"), new HeaderField(":path", "/big"))).in();
            assertEquals(3_000_000, in.readNBytes(3_000_000).length);
            assertTrue(ConnectionLimitsProbe.bytes(proxy) <= 300 * 1024);
        }
    }

    /** A proxy to an HTTP/3 server that acknowledges what it gets until its relay, returned, is silent. */
    private UdpRelay toHttp3Server() throws Exception {
        return toHttp3Server(b -> { });
    }

    private UdpRelay toHttp3Server(java.util.function.Consumer<HttpProxyServerBootstrap> more) throws Exception {
        CertificateAuthority ca = CertificateAuthority.generate("Silent Origin CA");
        TestSupport.SamePort<UdpRelay> origin = TestSupport.onSamePort(
                () -> TestSupport.httpsOrigin(ca.serverContext("localhost", "127.0.0.1"), TestSupport.fixed(200, "ok")), port -> {
                    H3TestOrigin h3 = closing(new H3TestOrigin(ca, 0));
                    return new UdpRelay(port, new InetSocketAddress(TestSupport.LOOPBACK, h3.port()));
                });
        HttpsServer tcp = origin.tcp();
        closing.add(() -> tcp.stop(0));
        closing.add(origin.udp());
        HttpProxyServerBootstrap b = TestBootstrap.bootstrap().withPort(0).withReverseProxy("https://localhost:" + tcp.getAddress().getPort())
                .withManInTheMiddle(new CertificateAuthorityMitmManager(CertificateAuthority.generate("Silent Proxy CA"), ca.clientContext()))
                .withIdleConnectionTimeout(Duration.ofSeconds(4)).withHttp3Upstream(true).withHttp3UpstreamHosts("localhost");
        more.accept(b);
        start(b);
        assertEquals("hello over h3", TestSupport.rawExchange(proxy.getListenAddress(),
                "GET /hello HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").split("\r\n\r\n", 2)[1].replaceAll("(?s)^[0-9a-f]+\r\n|\r\n.*", ""));
        return origin.udp();
    }

    /** Sends an endless upload until the proxy keeps {@code bytes} for the server; returns the client. */
    private Socket upload(long bytes) throws IOException {
        return upload(bytes, "");
    }

    /** @param first what the client sends before */
    private Socket upload(long bytes, String first) throws IOException {
        Socket client = closing(new Socket(TestSupport.LOOPBACK, proxy.getListenAddress().getPort()));
        Thread.ofVirtual().start(() -> {
            try {
                write(client.getOutputStream(), first + "POST /echo HTTP/1.1\r\nHost: localhost\r\nContent-Length: 1000000000\r\n\r\n");
                byte[] piece = new byte[65_536];
                while (true) client.getOutputStream().write(piece);
            } catch (IOException e) {
                // the end
            }
        });
        eventually("an upload", () -> {
            try {
                return SendWindowProbe.bufferedForServers(proxy) >= bytes;
            } catch (ReflectiveOperationException e) {
                throw new AssertionError(e);
            }
        });
        return client;
    }

    /** An upload to a server that grants much and acknowledges nothing. */
    @Test
    void whatIsKeptForASilentServerIsLittle() throws Exception {
        toHttp3Server().serverSilent = true;
        upload(64 * 1024);
        Thread.sleep(500);
        long kept = SendWindowProbe.bufferedForServers(proxy);
        assertTrue(kept <= LEAST, kept + " bytes kept");
    }

    /**
     * What the server's acknowledgements let in is held by the client that uploads, beside the memory of the clients'
     * connections, in which it would take others' places; and until the server's connection ends.
     */
    @Test
    void whatWasKeptForAServerIsGivenBack() throws Exception {
        UdpRelay server = toHttp3Server();
        Socket client = upload(500_000);
        server.serverSilent = true;
        long held = ConnectionLimitsProbe.uploads(proxy);
        assertTrue(held >= SendWindowProbe.bufferedForServers(proxy) - LEAST, held + " bytes held");
        // (Its place, and a buffer.)
        assertTrue(ConnectionLimitsProbe.bytes(proxy) < 200_000, ConnectionLimitsProbe.bytes(proxy) + " bytes charged for the connection");
        client.close();
        eventually("the client is gone", () -> ConnectionLimitsProbe.current(proxy) == 0 && ConnectionLimitsProbe.bytes(proxy) == 0);
        eventually("all is given back", () -> ConnectionLimitsProbe.uploads(proxy) == 0);
    }

    /** Whoever the PROXY header names is the one that holds it, as with places. */
    @Test
    void whoUploadsHoldsIt() throws Exception {
        toHttp3Server(b -> b.withAcceptProxyProtocol(org.microproxy.ProxyProtocolMode.OPTIONAL)
                .withProxyProtocolTrustedSources("127.0.0.1"));
        Socket client = upload(500_000, "PROXY TCP4 203.0.113.7 192.0.2.1 40000 80\r\n");
        assertEquals(1, ConnectionLimitsProbe.uploads(proxy, "203.0.113.7"));
        client.close();
        eventually("given back", () -> ConnectionLimitsProbe.uploads(proxy) == 0);
        assertEquals(0, ConnectionLimitsProbe.uploads(proxy, "203.0.113.7"));
    }
}

package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.mahmoudimus.quic.connection.TransportConfig;
import java.io.IOException;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.UnaryOperator;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.X509TrustManager;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.microproxy.impl.Http3Probe;
import org.microproxy.impl.Http3TrustProbe;
import org.microproxy.tls.BrowserProfile;
import org.microproxy.tls.CertificateAuthority;
import org.microproxy.tls.CertificateAuthorityMitmManager;
import org.microproxy.tls.SslContexts;

/**
 * An HTTP/3 server is checked for each request by the trust of its own MITM manager and client: what
 * a client that trusts any server got from one (a connection, a session ticket) does not let it
 * through for another. The server's certificate here is of an authority that only {@code lax} takes.
 */
@Timeout(60)
class Http3TrustTest {

    private static final CertificateAuthority ORIGIN_CA = CertificateAuthority.generate("Unknown Origin CA");
    private static final CertificateAuthority TRUSTED_CA = CertificateAuthority.generate("Trusted Origin CA");
    private static final CertificateAuthority PROXY_CA = CertificateAuthority.generate("Trust Proxy CA");
    private static final SSLContext LAX = SslContexts.trustAll();
    private static final SSLContext STRICT = TRUSTED_CA.clientContext();

    private final List<AutoCloseable> closing = new ArrayList<>();
    /** Whether the client connection made next trusts any server. */
    private volatile boolean lax;
    private UnaryOperator<HttpProxyServerBootstrap> more = b -> b;
    private H3TestOrigin origin;
    private HttpProxyServer proxy;

    @AfterEach
    void tearDown() throws Exception {
        if (proxy != null) proxy.abort();
        for (AutoCloseable c : closing.reversed()) c.close();
    }

    private void start(MitmManager manager, boolean zeroRtt, boolean browser) throws IOException {
        origin = new H3TestOrigin(ORIGIN_CA, 0, zeroRtt);
        closing.add(origin);
        Http3Options.Builder options = Http3Options.builder().upstreamZeroRtt(zeroRtt);
        if (browser) options.upstreamProfile(BrowserProfile.chrome156());
        proxy = more.apply(TestBootstrap.bootstrap()).withPort(0).withManInTheMiddle(manager).withHttp3Upstream(true)
                .withHttp3Options(options.build()).withHttp3UpstreamHosts("^(origin\\.test|localhost):")
                .withServerResolver((host, port) -> new InetSocketAddress(TestSupport.LOOPBACK, port)).start();
    }

    private int status(boolean trustsAny) throws IOException {
        return status(trustsAny, origin.port());
    }

    private int status(boolean trustsAny, int port) throws IOException {
        lax = trustsAny;
        return status("origin.test", port);
    }

    private int status(String host, int port) throws IOException {
        try (Socket s = RawProxyClient.open(proxy.getListenAddress())) {
            return RawProxyClient.exchange(s, "GET https://" + host + ":" + port + "/hello HTTP/1.1\r\nHost: "
                    + host + ":" + port + "\r\n\r\n").status();
        }
    }

    /** A manager of the proxy's own for each client connection. */
    private MitmManager chosenByConnection() {
        MitmManager any = new CertificateAuthorityMitmManager(PROXY_CA, LAX);
        MitmManager strict = new CertificateAuthorityMitmManager(PROXY_CA, STRICT);
        return new CertificateAuthorityMitmManager(PROXY_CA, STRICT) {
            @Override
            public MitmManager forConnection(FlowContext flow) {
                return lax ? any : strict;
            }
        };
    }

    /** A ticket of the lax client's connection would resume its session, whose certificate is not checked again. */
    @ParameterizedTest
    @CsvSource({"false,false", "true,false", "false,true"})
    void noSessionOfAnotherManagers(boolean zeroRtt, boolean browser) throws Exception {
        start(chosenByConnection(), zeroRtt, browser);
        assertEquals(200, status(true));
        awaitTickets();
        assertEquals(502, status(false), "served by a server that is not trusted");
        assertEquals(1, origin.requests.get());
        assertEquals(0, origin.resumed.get());
        assertEquals(List.of(), origin.earlyRequestLines(), "sent before the server was checked");
    }

    /** One manager, whose context depends on the client. */
    @Test
    void noConnectionOfAnotherClientsTrust() throws Exception {
        start(new CertificateAuthorityMitmManager(PROXY_CA, STRICT) {
            @Override
            public SSLContext serverSslContext(String host, int port, FlowContext flow) {
                return lax ? LAX : STRICT;
            }
        }, false, false);
        assertEquals(200, status(true));
        assertEquals(502, status(false), "served by a server that is not trusted");
        assertEquals(200, status(true));
        assertEquals(2, origin.requests.get());
        assertEquals(1, origin.connections.get(), "clients of the same trust share it");
    }

    /** A server is trusted on one port of its name, and not on another. */
    @Test
    void noSessionOfAnotherPorts() throws Exception {
        AtomicInteger trusted = new AtomicInteger();
        start(new CertificateAuthorityMitmManager(PROXY_CA, STRICT) {
            @Override
            public SSLContext serverSslContext(String host, int port) {
                return port == trusted.get() ? LAX : STRICT;
            }
        }, false, false);
        trusted.set(origin.port());
        assertEquals(200, status(true));
        awaitTickets();
        UdpDelayRelay other = new UdpDelayRelay(0, new InetSocketAddress(TestSupport.LOOPBACK, origin.port()), 0);
        closing.add(other);
        assertEquals(502, status(true, other.port()), "served by a server that is not trusted");
        assertEquals(1, origin.requests.get());
    }

    /** Checks are off for one host only: another host at the same server is checked. */
    @Test
    void noTrustOfAnotherHosts() throws Exception {
        start(new CertificateAuthorityMitmManager(PROXY_CA, STRICT) {
            @Override
            public SSLContext serverSslContext(String host, int port) {
                return host.equals("origin.test") ? LAX : STRICT;
            }
        }, true, false);
        assertEquals(200, status(true));
        awaitTickets();
        assertEquals(502, status("localhost", origin.port()), "served by a server that is not trusted");
        assertEquals(200, status(true));
        assertEquals(2, origin.requests.get());
    }

    /** A strict client whose requests go through a chained proxy gets nothing of the direct connection. */
    @Test
    void nothingThroughAChainedProxy() throws Exception {
        try (TestSupport.RawServer tcp = TestSupport.rawServer(s -> {
                    SSLSocket tls = (SSLSocket) ORIGIN_CA.serverContext("origin.test").getSocketFactory()
                            .createSocket(s, null, s.getPort(), true);
                    tls.setUseClientMode(false);
                    TestSupport.readUntil(tls.getInputStream(), "\r\n\r\n");
                });
                HttpProxyServerCloser chained = new HttpProxyServerCloser(TestBootstrap.bootstrap().withPort(0)
                        .withServerResolver((host, port) -> tcp.address()).start())) {
            more = b -> b.withChainProxyManager((request, proxies, client) -> proxies.add(lax
                    ? ChainedProxyAdapter.FALLBACK_TO_DIRECT_CONNECTION : ChainTestSupport.http(chained.proxy().getListenAddress())));
            start(chosenByConnection(), true, false);
            assertEquals(200, status(true));
            awaitTickets();
            assertEquals(502, status(false));
            assertEquals(1, origin.requests.get());
        }
    }

    private record HttpProxyServerCloser(HttpProxyServer proxy) implements AutoCloseable {
        @Override
        public void close() {
            proxy.abort();
        }
    }

    /** Over TCP, connections that clients share are kept apart by trust as well. */
    @ParameterizedTest
    @CsvSource({"false,false", "false,true", "true,false", "true,true"})
    void noPooledConnectionOfAnothersTrust(boolean http2, boolean oneManager) throws Exception {
        AtomicInteger requests = new AtomicInteger();
        SSLContext certificate = ORIGIN_CA.serverContext("origin.test");
        InetSocketAddress at;
        if (http2) {
            H2TestOrigin server = new H2TestOrigin(certificate, stream -> {
                requests.incrementAndGet();
                stream.respond(200, true);
            });
            closing.add(server);
            at = server.address();
        } else {
            TestSupport.RawServer server = TestSupport.rawServer(s -> {
                SSLSocket tls = (SSLSocket) certificate.getSocketFactory().createSocket(s, null, s.getPort(), true);
                tls.setUseClientMode(false);
                while (TestSupport.readUntil(tls.getInputStream(), "\r\n\r\n").endsWith("\r\n\r\n")) {
                    requests.incrementAndGet();
                    TestSupport.write(tls.getOutputStream(), "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
                }
            });
            closing.add(server);
            at = server.address();
        }
        MitmManager one = new CertificateAuthorityMitmManager(PROXY_CA, STRICT) {
            @Override
            public SSLContext serverSslContext(String host, int port, FlowContext flow) {
                return lax ? LAX : STRICT;
            }
        };
        proxy = TestBootstrap.bootstrap().withPort(0).withManInTheMiddle(oneManager ? one : chosenByConnection())
                .withSharedServerConnectionPool(true).withPoolSharedMitmConnections(true).withPoolPerRequestInMitm(true)
                .withServerResolver((host, port) -> at).start();
        assertEquals(200, status(true, at.getPort()));
        assertEquals(502, status(false, at.getPort()), "served by a server that is not trusted");
        assertEquals(200, status(true, at.getPort()));
        assertEquals(2, requests.get());
    }

    /** With the same trust the next connection does resume. */
    @Test
    void aSessionOfTheSameTrust() throws Exception {
        start(new CertificateAuthorityMitmManager(PROXY_CA, LAX), false, false);
        assertEquals(200, status(true));
        awaitTickets();
        UdpDelayRelay other = new UdpDelayRelay(0, new InetSocketAddress(TestSupport.LOOPBACK, origin.port()), 0);
        closing.add(other);
        assertEquals(200, status(true, other.port()));
        assertEquals(1, origin.resumed.get());
    }

    private void awaitTickets() {
        TestSupport.eventually("the server's tickets", () -> Http3TrustProbe.tickets(proxy, "origin.test") > 0);
    }

    /** The manager's answer for a host changes: what was made under the former one is not used any more. */
    @Test
    void noConnectionOfAFormerTrust() throws Exception {
        start(new CertificateAuthorityMitmManager(PROXY_CA, STRICT) {
            @Override
            public SSLContext serverSslContext(String host, int port) {
                return lax ? LAX : STRICT;
            }
        }, false, false);
        assertEquals(200, status(true));
        assertEquals(502, status(false), "served by a server that is not trusted");
        assertEquals(200, status(true));
        assertEquals(1, origin.connections.get());
        assertEquals(2, origin.requests.get());
    }

    /** A manager that makes another trust manager for each call leaves no endpoint behind for each: with a browser's, one of its own too. */
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void trustManagersAreForgotten(boolean browser) throws Exception {
        start(new CertificateAuthorityMitmManager(PROXY_CA, STRICT) {
            @Override
            public SSLContext serverSslContext(String host, int port, FlowContext flow) {
                return SslContexts.trusting(ORIGIN_CA.getCertificate());
            }
        }, false, browser);
        for (int i = 0; i < 100; i++) assertEquals(200, status(false, origin.port()));
        assertEquals(100, origin.connections.get());
        // (No other connection has to be made for those over the bound to go.)
        TestSupport.eventually("those over the bound go", () -> Http3TrustProbe.trusts(proxy) == 64
                && Http3TrustProbe.openConnections(proxy) == 64);
    }

    /** One that is used stays while a request is on its connection, though others take its place. */
    @Test
    void aForgottenTrustEndsWithItsLastRequest() throws Exception {
        AtomicReference<SSLContext> next = new AtomicReference<>(SslContexts.trusting(ORIGIN_CA.getCertificate()));
        start(new CertificateAuthorityMitmManager(PROXY_CA, STRICT) {
            @Override
            public SSLContext serverSslContext(String host, int port, FlowContext flow) {
                return next.get();
            }
        }, false, false);
        try (Socket held = RawProxyClient.open(proxy.getListenAddress())) {
            TestSupport.write(held.getOutputStream(), "GET https://origin.test:" + origin.port() + "/hold HTTP/1.1\r\nHost: x\r\n\r\n");
            assertTrue(origin.held.await(20, TimeUnit.SECONDS));
            for (int i = 0; i < 70; i++) {
                next.set(SslContexts.trusting(ORIGIN_CA.getCertificate()));
                assertEquals(200, status(false, origin.port()));
            }
            TestSupport.eventually("the others over the bound go", () -> Http3TrustProbe.trusts(proxy) == 65);
            origin.release.countDown();
            assertEquals(200, RawProxyClient.read(held.getInputStream(), false).status());
        }
        TestSupport.eventually("it goes too", () -> Http3TrustProbe.trusts(proxy) == 64);
    }

    /** The server's streams are all in use: the connections that gave their place to another end with their requests too. */
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void aForgottenTrustsFullConnectionsEnd(boolean browser) throws Exception {
        TestSupport.SamePort<H3TestOrigin> server = busy(1, browser);
        List<Socket> held = new ArrayList<>();
        for (int n = 1; n <= 3; n++) {
            int streams = n;
            held.add(send("/hold"));
            TestSupport.eventually("stream " + n, () -> server.udp().requests.get() == streams);
        }
        assertEquals("over tcp", body(send("/hello")), "with three");
        assertEquals(2, Http3Probe.replacedConnections(proxy));
        for (int i = 0; i < 64; i++) Http3TrustProbe.look(proxy, new Unasked());
        assertEquals(65, Http3TrustProbe.trusts(proxy), "the connections' trust has requests");
        assertThrows(IOException.class, () -> Http3TrustProbe.lookForNobody(proxy, new Unasked()));
        server.udp().release.countDown();
        for (Socket s : held) assertEquals("hello over h3", body(s));
        TestSupport.eventually("nothing is left of it", () -> Http3TrustProbe.trusts(proxy) == 64
                && Http3Probe.replacedConnections(proxy) == 0 && Http3TrustProbe.openConnections(proxy) == 0);
    }

    /** One is forgotten as a request waits for a stream: the connection that this makes then serves the next of the same trust. */
    @Test
    void forgottenDuringTheWaitForAStream() throws Exception {
        TestSupport.SamePort<H3TestOrigin> server = busy(1, false);
        Socket holds = send("/hold");
        TestSupport.eventually("the stream in use", () -> server.udp().requests.get() == 1);
        Socket waits = send("/hello");
        TestSupport.eventually("it waits", () -> Http3TrustProbe.waiting(proxy) == 1);
        for (int i = 0; i < 64; i++) Http3TrustProbe.look(proxy, new Unasked());
        assertEquals("hello over h3", body(waits));
        assertEquals("hello over h3", body(send("/hello")));
        assertEquals(2, server.udp().connections.get());
        server.udp().release.countDown();
        assertEquals("hello over h3", body(holds));
    }

    /**
     * What a server does to everybody (it allows no stream, or its UDP port does not answer) is found
     * out once, not again for each trust manager.
     */
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void aServerWithoutHttp3IsLeftForTcpWhateverTheTrust(boolean answers) throws Exception {
        MitmManager another = new CertificateAuthorityMitmManager(PROXY_CA, STRICT) {
            @Override
            public SSLContext serverSslContext(String host, int port, FlowContext flow) {
                return SslContexts.trusting(ORIGIN_CA.getCertificate());
            }
        };
        if (answers) {
            TestSupport.SamePort<H3TestOrigin> server = tcpToo(port -> new H3TestOrigin(ORIGIN_CA, port, streams(0)));
            startBusy(another, server.tcp().getAddress().getPort(), false);
            for (int i = 0; i < 3; i++) assertEquals("over tcp", body(send("/" + i)));
            assertEquals(1, server.udp().connections.get());
            return;
        }
        TestSupport.SamePort<DatagramSocket> server = tcpToo(port -> new DatagramSocket(port, TestSupport.LOOPBACK));
        startBusy(another, server.tcp().getAddress().getPort(), false);
        assertEquals("over tcp", body(send("/")));
        DatagramPacket hello = new DatagramPacket(new byte[2048], 2048);
        server.udp().setSoTimeout(20_000);
        server.udp().receive(hello);
        java.net.SocketAddress first = hello.getSocketAddress();
        assertEquals("over tcp", body(send("/")));
        // (Each trust manager has a socket of its own. This is the last datagram: those of the second request came before.)
        try (DatagramSocket last = new DatagramSocket()) {
            last.send(new DatagramPacket(new byte[1], 1, server.udp().getLocalSocketAddress()));
            do {
                hello.setLength(2048);
                server.udp().receive(hello);
                assertTrue(hello.getLength() == 1 || first.equals(hello.getSocketAddress()), "tried again");
            } while (hello.getLength() > 1);
        }
    }

    private static TransportConfig streams(int streams) {
        return TransportConfig.builder().maxConcurrentBidiStreams(streams).keepAliveInterval(Duration.ofMillis(200)).build();
    }

    /** A server on the same port over TCP, which says so. */
    private <U extends AutoCloseable> TestSupport.SamePort<U> tcpToo(TestSupport.UdpBinder<U> udp) throws Exception {
        TestSupport.SamePort<U> server = TestSupport.onSamePort(() -> TestSupport.httpsOrigin(ORIGIN_CA.serverContext("localhost"),
                TestSupport.fixed(200, "over tcp")), udp);
        closing.add(() -> server.tcp().stop(0));
        closing.add(server.udp());
        return server;
    }

    /** A proxy before a server that allows each connection {@code streams} at a time. */
    private TestSupport.SamePort<H3TestOrigin> busy(int streams, boolean browser) throws Exception {
        TestSupport.SamePort<H3TestOrigin> server = tcpToo(port -> new H3TestOrigin(ORIGIN_CA, port, streams(streams)));
        closing.add(server.udp().release::countDown);
        startBusy(new CertificateAuthorityMitmManager(PROXY_CA, ORIGIN_CA.clientContext()), server.udp().port(), browser);
        return server;
    }

    private void startBusy(MitmManager manager, int port, boolean browser) {
        Http3Options.Builder options = Http3Options.builder();
        if (browser) options.upstreamProfile(BrowserProfile.chrome156());
        proxy = TestBootstrap.bootstrap().withPort(0).withConnectTimeout(700).withManInTheMiddle(manager)
                .withReverseProxy("https://localhost:" + port).withHttp3Upstream(true)
                .withHttp3Options(options.build()).withHttp3UpstreamHosts("^localhost:").start();
    }

    private Socket send(String path) throws IOException {
        Socket client = RawProxyClient.open(proxy.getListenAddress());
        closing.add(client);
        TestSupport.write(client.getOutputStream(), "GET " + path + " HTTP/1.1\r\nHost: localhost\r\n\r\n");
        return client;
    }

    private static String body(Socket client) throws IOException {
        RawProxyClient.Response r = RawProxyClient.read(client.getInputStream(), false);
        assertEquals(200, r.status());
        return r.body();
    }

    /** Servers that speak no HTTP/3 leave nothing behind, however many trust managers there are. */
    @Test
    void nothingIsKeptForServersWithoutHttp3() throws Exception {
        TestSupport.RawServer tcp = TestSupport.rawServer(s -> {
            SSLSocket tls = (SSLSocket) ORIGIN_CA.serverContext("other.test").getSocketFactory()
                    .createSocket(s, null, s.getPort(), true);
            tls.setUseClientMode(false);
            while (TestSupport.readUntil(tls.getInputStream(), "\r\n\r\n").endsWith("\r\n\r\n")) {
                TestSupport.write(tls.getOutputStream(), "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
            }
        });
        closing.add(tcp);
        AtomicInteger asked = new AtomicInteger();
        start(new CertificateAuthorityMitmManager(PROXY_CA, LAX) {
            @Override
            public X509TrustManager serverTrustManager(String host, int port, FlowContext flow) {
                asked.incrementAndGet();
                return new Unasked();
            }
        }, false, false);
        try (Socket s = RawProxyClient.open(proxy.getListenAddress())) {
            for (int i = 0; i < 200; i++) {
                assertEquals(200, RawProxyClient.exchange(s, "GET https://other.test:" + tcp.port()
                        + "/ HTTP/1.1\r\nHost: other.test:" + tcp.port() + "\r\n\r\n").status());
            }
        }
        assertEquals(0, Http3TrustProbe.trusts(proxy), "after " + asked.get() + " trust managers");
    }

    /** Ten thousand trust managers, asked for with a server that speaks HTTP/3: 64 are kept. */
    @Test
    void aNewOneTakesTheOldestsPlace() throws Exception {
        start(new CertificateAuthorityMitmManager(PROXY_CA, LAX), false, false);
        for (int i = 0; i < 10_000; i++) Http3TrustProbe.look(proxy, new Unasked());
        assertEquals(64, Http3TrustProbe.trusts(proxy));
    }

    /** A trust manager whose verdict no test asks for. */
    private static final class Unasked implements X509TrustManager {
        @Override
        public void checkClientTrusted(java.security.cert.X509Certificate[] chain, String type) {}

        @Override
        public void checkServerTrusted(java.security.cert.X509Certificate[] chain, String type) {}

        @Override
        public java.security.cert.X509Certificate[] getAcceptedIssuers() {
            return new java.security.cert.X509Certificate[0];
        }
    }
}

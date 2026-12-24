package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.sun.net.httpserver.HttpServer;
import io.github.mahmoudimus.quic.QuicConnectionException;
import io.github.mahmoudimus.quic.QuicException;
import io.github.mahmoudimus.quic.connection.ConnectionError;
import io.github.mahmoudimus.quic.connection.SessionCache;
import io.github.mahmoudimus.quic.tls.TlsAlert;
import io.github.mahmoudimus.quic.tls.TlsConfig;
import java.io.IOException;
import java.lang.management.ManagementFactory;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManager;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.microproxy.tls.CertificateAuthority;
import org.microproxy.tls.CertificateAuthorityMitmManager;
import org.microproxy.tls.CertificateBuilder;
import org.microproxy.tls.SelfSignedSslContextSource;
import org.microproxy.tls.SslContexts;

/**
 * {@link HttpProxyServerBootstrap#withAuthenticateSslClients} over every protocol of the listener:
 * who gets no answer over TCP gets none over HTTP/3 either.
 */
class Http3ClientCertificateTest {

    /** The listener's certificate, which is also the only one it trusts: a client that has it is let in. */
    private final SelfSignedSslContextSource tls = new SelfSignedSslContextSource();
    private final AtomicInteger served = new AtomicInteger();
    private HttpServer origin;
    private HttpProxyServer proxy;

    @BeforeEach
    void setUp() {
        origin = TestSupport.origin(exchange -> {
            served.incrementAndGet();
            TestSupport.fixed(200, "served").handle(exchange);
        });
    }

    @AfterEach
    void tearDown() {
        if (proxy != null) proxy.abort();
        origin.stop(0);
    }

    /** A reverse or a forward proxy that requires certificates, and takes 0-RTT data. */
    private HttpProxyServerBootstrap requiring(SslContextSource source, boolean reverse) {
        HttpProxyServerBootstrap b = TestBootstrap.bootstrap().withPort(0).withSslContextSource(source)
                .withAuthenticateSslClients(true).withHttp3(true)
                .withHttp3Options(Http3Options.builder().zeroRtt(true).build());
        return reverse ? b.withReverseProxy("http://127.0.0.1:" + origin.getAddress().getPort()) : b;
    }

    private H3TestClient.Response overHttp3(H3TestClient.Options options) throws Exception {
        options.authority = "127.0.0.1:" + origin.getAddress().getPort();
        try (H3TestClient client = H3TestClient.connect(new InetSocketAddress(TestSupport.LOOPBACK,
                proxy.getListenAddress().getPort()), "localhost", tls.getCertificate(), options)) {
            // (A forward proxy takes http:// requests only so.)
            return client.readResponse(client.send(List.of(
                    new io.github.mahmoudimus.http3.HeaderField(":method", "GET"),
                    new io.github.mahmoudimus.http3.HeaderField(":scheme", "http"),
                    new io.github.mahmoudimus.http3.HeaderField(":authority", options.authority),
                    new io.github.mahmoudimus.http3.HeaderField(":path", "/")), true));
        }
    }

    @ParameterizedTest
    @ValueSource(booleans = {true, false})
    void aClientWithoutACertificateIsNotServedOverHttp3(boolean reverse) throws Exception {
        proxy = requiring(tls, reverse).start();
        assertRefused("certificate_required", new H3TestClient.Options());
        assertEquals(0, served.get());
    }

    /** The proxy ends the connection with {@code alert}, and for no other reason. */
    private void assertRefused(String alert, H3TestClient.Options options) {
        assertEquals(alert, TlsAlert.name((int) (closedWith(options) - QuicException.CRYPTO_ERROR)));
    }

    /** The code of the transport error with which the proxy closes a connection made with {@code options}. */
    private long closedWith(H3TestClient.Options options) {
        Throwable e = assertThrows(IOException.class, () -> overHttp3(options));
        String all = e.toString();
        while (e != null && !(e instanceof QuicConnectionException)) e = e.getCause();
        assertNotNull(e, all);
        ConnectionError error = ((QuicConnectionException) e).error();
        assertEquals(ConnectionError.Kind.CONNECTION_CLOSED, error.kind(), all);
        return error.code();
    }

    @ParameterizedTest
    @EnumSource(value = HttpClient.Version.class, names = {"HTTP_1_1", "HTTP_2"})
    void norOverTcp(HttpClient.Version version) throws Exception {
        proxy = requiring(tls, true).start();
        HttpRequest get = HttpRequest.newBuilder(
                URI.create("https://localhost:" + proxy.getListenAddress().getPort() + "/")).build();
        for (boolean certificate : new boolean[] {false, true}) {
            SSLContext context = certificate ? tls.getSslContext() : SslContexts.trusting(tls.getCertificate());
            HttpClient client = HttpClient.newBuilder().version(version).sslContext(context).build();
            if (certificate) assertEquals(version, TestSupport.send(client, get).version());
            else assertThrows(IOException.class, () -> client.send(get, java.net.http.HttpResponse.BodyHandlers.ofString()));
            assertEquals(certificate ? 1 : 0, served.get());
        }
    }

    @ParameterizedTest
    @ValueSource(booleans = {true, false})
    void aTrustedCertificateIsServedAndAnotherIsNot(boolean reverse) throws Exception {
        proxy = requiring(tls, reverse).start();
        H3TestClient.Options stranger = new H3TestClient.Options();
        stranger.certificate = new SelfSignedSslContextSource().getKeyMaterial(null);
        assertRefused("certificate_unknown", stranger);
        assertEquals(0, served.get());
        H3TestClient.Options trusted = new H3TestClient.Options();
        trusted.certificate = tls.getKeyMaterial(null);
        assertEquals("served", overHttp3(trusted).text());
    }

    /** A relay's user listener is no different. */
    @Test
    void aRelaysUsersNeedACertificateToo() throws Exception {
        proxy = requiring(tls, false).withRelay(RelayOptions.builder().tunnelPort(0).defaultBackend("web").backends(java.util.List.of("web"))
                .authenticator(TunnelTokens.parse("web=t0ken-t0ken-t0ken", "test")).build()).start();
        assertRefused("certificate_required", new H3TestClient.Options());
        assertThrows(IOException.class, () -> {
            try (java.net.Socket plain = RawProxyClient.open(proxy.getListenAddress())) {
                RawProxyClient.exchange(RawProxyClient.tls(plain, SslContexts.trusting(tls.getCertificate()), "localhost",
                        proxy.getListenAddress().getPort()), "GET / HTTP/1.1\r\nHost: web\r\n\r\n");
            }
        });
        H3TestClient.Options trusted = new H3TestClient.Options();
        trusted.certificate = tls.getKeyMaterial(null);
        assertEquals(503, overHttp3(trusted).status(), "no agent is connected");
    }

    /** No ticket is given, so none can stand in for the certificate, with 0-RTT data or without. */
    @Test
    void everyConnectionPresentsItsCertificate() throws Exception {
        proxy = requiring(tls, true).start();
        H3TestClient.Options options = new H3TestClient.Options();
        options.sessions = SessionCache.memory();
        options.certificate = tls.getKeyMaterial(null);
        assertEquals("served", overHttp3(options).text());
        options.certificate = null;
        options.earlyData = true;
        assertRefused("certificate_required", options);
        assertEquals(1, served.get());
    }

    /** What a stolen, expired or wrong certificate gets over TCP it gets over HTTP/3 too: nothing. */
    @ParameterizedTest
    @ValueSource(strings = {"good", "stolen", "expired", "early", "for servers", "signed by a client"})
    void aCertificateThatProvesNothingIsRefused(String what) throws Exception {
        CertificateAuthority ca = CertificateAuthority.generate("clients CA");
        KeyMaterial server = tls.getKeyMaterial(null);
        SSLContext context = SslContexts.withKey(server.privateKey(), server.chain().toArray(X509Certificate[]::new),
                new TrustManager[] {SslContexts.trustManagerOf(SslContexts.trusting(ca.getCertificate()))});
        proxy = requiring(source(() -> context), true).start();
        KeyPair key = newKey();
        Instant now = Instant.now();
        CertificateBuilder b = new CertificateBuilder().subject("client", "test").issuer(ca.getCertificate())
                .publicKey(key.getPublic()).extendedKeyUsage(what.equals("for servers"), !what.equals("for servers"))
                .validity(now.plus(Duration.ofHours(what.equals("early") ? 1 : -2)), now.plus(Duration.ofHours(what.equals("expired") ? -1 : 2)));
        List<X509Certificate> chain = List.of(b.sign(ca.getPrivateKey()));
        PrivateKey its = key.getPrivate();
        if (what.equals("stolen")) its = newKey().getPrivate();
        if (what.equals("signed by a client")) {
            KeyPair next = newKey();
            chain = List.of(new CertificateBuilder().subject("admin", "test").issuer(chain.getFirst())
                    .publicKey(next.getPublic()).extendedKeyUsage(false, true).sign(key.getPrivate()), chain.getFirst());
            its = next.getPrivate();
        }
        KeyMaterial presented = new KeyMaterial(chain, its);
        H3TestClient.Options options = new H3TestClient.Options();
        options.certificate = presented;
        if (what.equals("good")) {
            assertEquals("served", overHttp3(options).text());
            return;
        }
        assertRefused(switch (what) {
            case "stolen" -> "decrypt_error";
            case "expired", "early" -> "certificate_expired";
            default -> "certificate_unknown";
        }, options);
        assertEquals(0, served.get());
    }

    /** What a client sends as its certificate, before anybody knows who it is, is bounded. */
    @Test
    void aHugeCertificateMessageEndsTheConnection() throws Exception {
        proxy = requiring(tls, true).start();
        KeyMaterial mine = tls.getKeyMaterial(null);
        H3TestClient.Options options = new H3TestClient.Options();
        int size = mine.chain().getFirst().getEncoded().length;
        options.certificate = new KeyMaterial(java.util.Collections.nCopies(TlsConfig.DEFAULT_MAX_HANDSHAKE_MESSAGE_SIZE / size + 1,
                mine.chain().getFirst()), mine.privateKey());
        assertEquals(QuicException.CRYPTO_BUFFER_EXCEEDED, closedWith(options));
        assertEquals(0, served.get());
    }

    private static KeyPair newKey() throws Exception {
        return KeyPairGenerator.getInstance("EC").generateKeyPair();
    }

    /** What {@link SslContextSource#configure} of a source does with client certificates. */
    enum Configure { NEEDS, WANTS, FAILS }

    /** A source that asks TCP clients for certificates by itself, or may, would leave QUIC open. */
    @ParameterizedTest
    @CsvSource({"NEEDS,true", "WANTS,true", "FAILS,true", "NEEDS,false", "FAILS,false"})
    void aRequirementOfTheSourceAloneIsRefusedAtStart(Configure does, boolean http3) {
        SslContextSource own = new SslContextSource() {
            @Override
            public SSLContext getSslContext() {
                return tls.getSslContext();
            }

            @Override
            public KeyMaterial getKeyMaterial(String serverName) {
                return tls.getKeyMaterial(serverName);
            }

            @Override
            public void configure(SSLSocket socket, boolean clientMode) {
                switch (does) {
                    case NEEDS -> socket.setNeedClientAuth(true);
                    case WANTS -> socket.setWantClientAuth(true);
                    case FAILS -> throw new IllegalStateException("not connected");
                }
            }
        };
        HttpProxyServerBootstrap b = http3 ? requiring(own, true).withAuthenticateSslClients(false)
                : transparentQuic(own);
        if (does == Configure.WANTS) {
            proxy = b.start(); // (a wish is none: who has no certificate is served over TCP too)
            return;
        }
        IllegalStateException e = assertThrows(IllegalStateException.class, () -> proxy = b.start());
        assertTrue(e.getMessage().contains("withAuthenticateSslClients(true)"), e.getMessage());
        assertTrue(e.getMessage().contains(does == Configure.NEEDS ? "requires client certificates" : "not connected"), e.getMessage());
    }

    private static HttpProxyServerBootstrap transparentQuic(SslContextSource source) {
        return TestBootstrap.bootstrap().withPort(0).withSslContextSource(source).withTransparent(true).withTransparentQuicPort(0)
                .withManInTheMiddle(new CertificateAuthorityMitmManager(CertificateAuthority.generate("CA")));
    }

    /** A start that is refused has started nothing: no thread of a connection pool, say. */
    @Test
    void aRefusedStartLeavesNoThreadBehind(@TempDir Path dir) throws Exception {
        SSLContext unknown = unknown();
        for (HttpProxyServerBootstrap b : List.of(requiring(source(() -> unknown), true),
                transparentQuic(tls).withAuthenticateSslClients(true),
                TestBootstrap.bootstrap().withPort(0).withReverseProxy("http://127.0.0.1:1").withHttp3(true))) {
            b.withSharedServerConnectionPool(true).withPoolIdleTimeout(Duration.ofMinutes(5));
            assertThrows(IllegalStateException.class, () -> proxy = b.start());
        }
        assertEquals(0, evictors(dir.resolve("refused")));
        proxy = TestBootstrap.bootstrap().withPort(0).withSharedServerConnectionPool(true)
                .withPoolIdleTimeout(Duration.ofMinutes(5)).start();
        assertEquals(1, evictors(dir.resolve("started")), "what is looked for is seen when it is there");
    }

    /** How many threads of shared connection pools run. */
    private static long evictors(Path dump) throws IOException {
        ManagementFactory.getPlatformMXBean(com.sun.management.HotSpotDiagnosticMXBean.class).dumpThreads(dump.toString(),
                com.sun.management.HotSpotDiagnosticMXBean.ThreadDumpFormat.TEXT_PLAIN);
        return Files.readAllLines(dump).stream().filter(l -> l.contains("\"microproxy-pool-evictor\"")).count();
    }

    /** The trust is the context's in use, as it is for a TCP client, when the source changes it. */
    @Test
    void theTrustIsThatOfTheContextInUse() throws Exception {
        SelfSignedSslContextSource next = new SelfSignedSslContextSource();
        java.util.concurrent.atomic.AtomicReference<SSLContext> context = new java.util.concurrent.atomic.AtomicReference<>(tls.getSslContext());
        proxy = requiring(source(context::get), true).start();
        H3TestClient.Options options = new H3TestClient.Options();
        options.certificate = tls.getKeyMaterial(null);
        assertEquals("served", overHttp3(options).text());
        context.set(next.getSslContext());
        assertRefused("certificate_unknown", options);
        options.certificate = next.getKeyMaterial(null);
        assertEquals("served", overHttp3(options).text());
        // One whose trust cannot be told lets nobody in.
        context.set(unknown());
        assertRefused("certificate_unknown", options);
    }

    @Test
    void aContextWhoseTrustIsUnknownIsRefusedAtStart() throws Exception {
        SSLContext unknown = unknown();
        IllegalStateException e = assertThrows(IllegalStateException.class, () -> proxy = requiring(source(() -> unknown), true).start());
        assertTrue(e.getMessage().contains("withAuthenticateSslClients"), e.getMessage());
    }

    /** A flow redirected to the transparent QUIC port has no TLS of the proxy's to present a certificate in. */
    @Test
    void theTransparentQuicPortIsRefusedNextToAListenerThatRequiresCertificates() {
        HttpProxyServerBootstrap b = transparentQuic(tls).withAuthenticateSslClients(true);
        IllegalStateException e = assertThrows(IllegalStateException.class, () -> proxy = b.start());
        assertTrue(e.getMessage().contains("withAuthenticateSslClients"), e.getMessage());
    }

    /** A context made without {@link SslContexts}. */
    private static SSLContext unknown() throws Exception {
        SSLContext context = SSLContext.getInstance("TLS");
        context.init(null, null, null);
        return context;
    }

    /** This test's certificate, and the context that {@code context} gives. */
    private SslContextSource source(java.util.function.Supplier<SSLContext> context) {
        return new SslContextSource() {
            @Override
            public SSLContext getSslContext() {
                return context.get();
            }

            @Override
            public KeyMaterial getKeyMaterial(String serverName) {
                return tls.getKeyMaterial(serverName);
            }
        };
    }
}

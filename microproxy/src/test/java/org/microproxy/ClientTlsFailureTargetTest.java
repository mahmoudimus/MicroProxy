package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.sun.net.httpserver.HttpsServer;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.EnumSource;
import org.microproxy.tls.CertificateAuthority;
import org.microproxy.tls.CertificateAuthorityMitmManager;
import org.microproxy.tls.SelfSignedSslContextSource;

/**
 * A client that does not complete the TLS handshake of an intercepted {@code CONNECT}, because it
 * does not trust the proxy's certificate say: {@code tlsHandshakeFailed} names the host and port it
 * asked for, and the tunnel's flow record, whose status stays the {@code 200} sent, says that it failed.
 */
@Timeout(60)
class ClientTlsFailureTargetTest {

    private static final CertificateAuthority originCa = CertificateAuthority.generate("Rejecting Origin CA");
    private static final CertificateAuthority proxyCa = CertificateAuthority.generate("Rejecting Proxy CA");
    /** What a client that pins certificates trusts: anything but the proxy's. */
    private static final CertificateAuthority otherCa = CertificateAuthority.generate("Rejecting Other CA");

    /** How the client reaches the proxy. */
    enum Over { HTTP1, HTTP2, HTTP3, SOCKS5 }

    private record Failed(FlowContext context, boolean clientSide, Throwable cause) {}

    private final RecordedFlows flows = new RecordedFlows();
    private final List<Failed> failures = new CopyOnWriteArrayList<>();
    private final List<FlowContext> started = new CopyOnWriteArrayList<>();
    private final List<AutoCloseable> closing = new ArrayList<>();
    private final SelfSignedSslContextSource listener = new SelfSignedSslContextSource();
    private HttpProxyServer proxy;

    @AfterEach
    void tearDown() throws Exception {
        if (proxy != null) proxy.abort();
        for (AutoCloseable c : closing.reversed()) c.close();
    }

    private <T extends AutoCloseable> T closing(T c) {
        closing.add(c);
        return c;
    }

    private int origin() {
        HttpsServer origin = TestSupport.httpsOrigin(originCa.serverContext("localhost", "127.0.0.1"),
                TestSupport.fixed(200, "ok"));
        closing.add(() -> origin.stop(0));
        return origin.getAddress().getPort();
    }

    private HttpProxyServerBootstrap bootstrap() {
        return TestBootstrap.bootstrap().withPort(0).plusActivityTracker(flows)
                .withManInTheMiddle(new CertificateAuthorityMitmManager(proxyCa, originCa.clientContext()))
                .plusActivityTracker(new ActivityTracker() {
                    @Override
                    public void clientSSLHandshakeStarted(FlowContext flowContext) {
                        started.add(flowContext);
                    }

                    @Override
                    public void tlsHandshakeFailed(FlowContext flowContext, boolean clientSide, Throwable cause) {
                        failures.add(new Failed(flowContext, clientSide, cause));
                    }
                });
    }

    private void start(HttpProxyServerBootstrap b, Over over) {
        switch (over) {
            case HTTP2 -> b.withHttp2Cleartext(true);
            case HTTP3 -> b.withSslContextSource(listener).withHttp3(true);
            case SOCKS5 -> b.withSocksServer(true);
            default -> { }
        }
        proxy = b.start();
    }

    /** A tunnel to {@code host:port}, open. */
    private Socket tunnel(Over over, String host, int port) throws IOException {
        InetSocketAddress at = proxy.getListenAddress();
        String target = (host.indexOf(':') >= 0 ? "[" + host + "]" : host) + ":" + port;
        switch (over) {
            case HTTP2 -> {
                H2StreamClient.Stream stream = closing(H2StreamClient.cleartext(at, target))
                        .open(H2StreamClient.connect(target), false);
                assertEquals(200, stream.status());
                return stream.asSocket();
            }
            case HTTP3 -> {
                H3TestClient.Tunnel stream = closing(H3TestClient.connect(
                        new InetSocketAddress(TestSupport.LOOPBACK, at.getPort()), "localhost", listener.getCertificate()))
                        .open(H3TestClient.connect(target));
                assertEquals(200, stream.status);
                return stream.asSocket();
            }
            case SOCKS5 -> {
                Socket s = closing(RawProxyClient.open(at));
                s.getOutputStream().write(new byte[] {5, 1, 0});
                s.getInputStream().readNBytes(2);
                byte[] name = host.getBytes(java.nio.charset.StandardCharsets.US_ASCII);
                java.io.ByteArrayOutputStream ask = new java.io.ByteArrayOutputStream();
                ask.writeBytes(new byte[] {5, 1, 0, 3, (byte) name.length});
                ask.writeBytes(name);
                ask.writeBytes(new byte[] {(byte) (port >> 8), (byte) port});
                s.getOutputStream().write(ask.toByteArray());
                assertEquals(0, s.getInputStream().readNBytes(10)[1]);
                return s;
            }
            default -> {
                Socket s = closing(RawProxyClient.open(at));
                assertEquals(200, RawProxyClient.connect(s, target).status());
                return s;
            }
        }
    }

    private Failed failure() {
        TestSupport.eventually("the client's failed handshake", () -> failures.stream().anyMatch(Failed::clientSide));
        return failures.stream().filter(Failed::clientSide).findFirst().orElseThrow();
    }

    private FullFlowContext assertNames(String target) {
        FullFlowContext context = assertInstanceOf(FullFlowContext.class, failure().context());
        assertEquals(target, context.getServerHostAndPort());
        // The client's context still, to any program that tells flows apart by it.
        assertEquals(started.getLast(), context);
        assertEquals(started.getLast().getConnectionId(), context.getConnectionId());
        assertSame(started.getLast(), context.getClientContext());
        return context;
    }

    private void assertRecorded(String target, ResponseFlag flag) {
        FlowRecord r = flows.await("the tunnel's record", x -> x.kind() == FlowRecord.Kind.TUNNEL
                || x.kind() == FlowRecord.Kind.SOCKS);
        ProxyFailure.TlsFailed failure = assertInstanceOf(ProxyFailure.TlsFailed.class, r.failure().orElseThrow());
        assertEquals(target, failure.hostAndPort());
        assertSame(failure().cause(), failure.cause());
        assertEquals(Set.of(flag), r.responseFlags());
        assertEquals("downstream_tls_failed", r.responseCodeDetails());
        // It is no failure of the server's.
        assertNull(r.upstreamTransportFailureReason());
    }

    @ParameterizedTest
    @EnumSource(Over.class)
    void aClientThatRejectsTheCertificate(Over over) throws Exception {
        int port = origin();
        start(bootstrap(), over);
        Socket tunnel = tunnel(over, "127.0.0.1", port);
        assertThrows(IOException.class, () -> RawProxyClient.tls(tunnel, otherCa.clientContext(), "127.0.0.1", port));
        FullFlowContext context = assertNames("127.0.0.1:" + port);
        assertNull(context.getChainedProxy());
        assertEquals("127.0.0.1", context.getRemoteAddress().getAddress().getHostAddress());
        assertEquals(port, context.getRemoteAddress().getPort());
        assertRecorded("127.0.0.1:" + port, ResponseFlag.DOWNSTREAM_CONNECTION_TERMINATION);
        if (over != Over.SOCKS5) assertEquals(200, flows.records.getFirst().responseCode());
    }

    /** A name without a dot, as sent; through a chained proxy, which the context names too. */
    @ParameterizedTest
    @EnumSource(value = Over.class, names = {"HTTP1", "HTTP2", "HTTP3"})
    void throughAChainedProxy(Over over) throws Exception {
        int port = origin();
        HttpProxyServer chained = TestBootstrap.bootstrap().withPort(0).start();
        closing.add(chained::abort);
        ChainedProxy via = ChainTestSupport.http(chained.getListenAddress());
        start(bootstrap().withChainProxyManager(ChainTestSupport.always(via)), over);
        Socket tunnel = tunnel(over, "localhost", port);
        assertThrows(IOException.class, () -> RawProxyClient.tls(tunnel, otherCa.clientContext(), "localhost", port));
        FullFlowContext context = assertNames("localhost:" + port);
        assertSame(via, context.getChainedProxy());
        assertEquals(chained.getListenAddress().getPort(), context.getRemoteAddress().getPort());
        assertRecorded("localhost:" + port, ResponseFlag.DOWNSTREAM_CONNECTION_TERMINATION);
    }

    /** With no connection to the server, whose handshake failed first: that stays the record's failure. */
    @Test
    void withNoConnectionToTheServer() throws Exception {
        TestSupport.RawServer closes = closing(TestSupport.rawServer(s -> s.getInputStream().read()));
        start(bootstrap(), Over.HTTP1);
        Socket tunnel = tunnel(Over.HTTP1, "127.0.0.1", closes.port());
        assertThrows(IOException.class, () -> RawProxyClient.tls(tunnel, otherCa.clientContext(), "127.0.0.1", closes.port()));
        FullFlowContext context = assertNames("127.0.0.1:" + closes.port());
        assertNull(context.getRemoteAddress());
        assertNull(context.getServerSslSession());
        FlowRecord r = flows.await(FlowRecord.Kind.TUNNEL);
        assertEquals(Set.of(ResponseFlag.UPSTREAM_CONNECTION_FAILURE, ResponseFlag.DOWNSTREAM_CONNECTION_TERMINATION),
                r.responseFlags());
        assertEquals("proxy_failure:tls_failed", r.responseCodeDetails());
        assertFalse(failure().cause() == ((ProxyFailure.TlsFailed) r.failure().orElseThrow()).cause());
    }

    /** A client that stops in the middle of the handshake: timed out, as other clients that stop are, by either timeout. */
    @ParameterizedTest
    @CsvSource({"HTTP1, 700, 30000", "HTTP2, 700, 30000", "HTTP1, 0, 700"})
    void aClientThatStopsInItsHandshake(Over over, int handshakeMillis, int idleMillis) throws Exception {
        int port = origin();
        start(bootstrap().withTlsHandshakeTimeout(Duration.ofMillis(handshakeMillis))
                .withIdleConnectionTimeout(Duration.ofMillis(idleMillis)), over);
        Socket tunnel = tunnel(over, "127.0.0.1", port);
        tunnel.getOutputStream().write(clientHello());
        assertNames("127.0.0.1:" + port);
        assertRecorded("127.0.0.1:" + port, ResponseFlag.STREAM_IDLE_TIMEOUT);
    }

    /**
     * The drain of the client's connection cuts its handshake: the record says that, and no failure of a
     * handshake, which nothing would tell from the server's.
     */
    @Test
    void aDrainThatCutsTheHandshake() throws Exception {
        int port = origin();
        start(bootstrap().withTlsHandshakeTimeout(Duration.ofSeconds(30)).withMaxConnectionDuration(Duration.ofSeconds(3))
                .withDrainTimeout(Duration.ofMillis(100)), Over.HTTP2);
        tunnel(Over.HTTP2, "127.0.0.1", port).getOutputStream().write(clientHello());
        assertNames("127.0.0.1:" + port);
        FlowRecord r = flows.await(FlowRecord.Kind.TUNNEL);
        assertEquals(Set.of(ResponseFlag.DURATION_TIMEOUT), r.responseFlags());
        assertEquals("max_connection_duration_reached", r.responseCodeDetails());
        assertFalse(r.failure().isPresent(), () -> "" + r.failure());
    }

    /** The bytes of a ClientHello, whole. */
    private static byte[] clientHello() throws Exception {
        javax.net.ssl.SSLEngine engine = proxyCa.clientContext().createSSLEngine("127.0.0.1", 443);
        engine.setUseClientMode(true);
        java.nio.ByteBuffer out = java.nio.ByteBuffer.allocate(engine.getSession().getPacketBufferSize());
        engine.wrap(java.nio.ByteBuffer.allocate(0), out);
        return java.util.Arrays.copyOf(out.array(), out.position());
    }

    /** The TLS listener's own handshake is for no server: its context is the client's alone, as ever. */
    @Test
    void theListenersHandshakeNamesNoServer() throws Exception {
        proxy = bootstrap().withSslContextSource(listener).start();
        Socket client = closing(RawProxyClient.open(proxy.getListenAddress()));
        assertThrows(IOException.class, () -> RawProxyClient.tls(client, otherCa.clientContext(), "localhost", 1));
        assertFalse(failure().context() instanceof FullFlowContext);
        assertSame(started.getLast(), failure().context());
    }

    /** What the callback is for: a program that stops intercepting a server whose client rejected the certificate. */
    @Test
    void aProgramStopsInterceptingWhatTheClientPins() throws Exception {
        int port = origin();
        Set<String> pinned = java.util.concurrent.ConcurrentHashMap.newKeySet();
        proxy = bootstrap().plusActivityTracker(new ActivityTracker() {
            @Override
            public void tlsHandshakeFailed(FlowContext context, boolean clientSide, Throwable cause) {
                if (clientSide && context instanceof FullFlowContext full) pinned.add(full.getServerHostAndPort());
            }
        }).withFiltersSource((request, flow) -> new HttpFilters() {
            @Override
            public boolean proxyToServerAllowMitm() {
                return !pinned.contains(request.uri());
            }
        }).start();
        Socket first = tunnel(Over.HTTP1, "localhost", port);
        assertThrows(IOException.class, () -> RawProxyClient.tls(first, originCa.clientContext(), "localhost", port));
        TestSupport.eventually("the pinned server is known", () -> !pinned.isEmpty());
        Socket second = tunnel(Over.HTTP1, "localhost", port);
        Socket tls = RawProxyClient.tls(second, originCa.clientContext(), "localhost", port);
        assertEquals(200, RawProxyClient.exchange(tls, "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n").status());
        assertTrue(failures.stream().filter(Failed::clientSide).count() == 1);
    }
}

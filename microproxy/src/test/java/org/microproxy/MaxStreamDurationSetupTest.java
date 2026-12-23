package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.io.IOException;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.net.UnknownHostException;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.microproxy.impl.Http2OriginsProbe;
import org.microproxy.stats.Counter;
import org.microproxy.tls.CertificateAuthority;
import org.microproxy.tls.CertificateAuthorityMitmManager;
import org.microproxy.tls.SelfSignedSslContextSource;

/**
 * {@code max_stream_duration} while an exchange's server connection is being set up: it ends at its
 * limit wherever it waits, with the {@code 408} of the limit, the connection it was making closed.
 * What it held of the pool and the circuit breakers (one of each here) goes back, so that the
 * request after it gets through. Every other timeout is far longer than the limit.
 */
@Timeout(60)
class MaxStreamDurationSetupTest {

    private static final long LIMIT_MILLIS = 500;
    /** The most the end may be late: far less than any other timeout. */
    private static final long LATE_MILLIS = 10_000;
    private static final Duration OTHERS = Duration.ofSeconds(25);
    /** A request with this field is under {@link #LIMIT_MILLIS} (or another number of them); any other is under no limit. */
    private static final String LIMITED = "X-Limited: " + LIMIT_MILLIS + "\r\n";

    private static final CertificateAuthority originCa = CertificateAuthority.generate("Setup Origin CA");
    private static final CertificateAuthority proxyCa = CertificateAuthority.generate("Setup Proxy CA");
    private static final SSLContext originTls = originCa.serverContext("localhost", "127.0.0.1");

    private final RecordedFlows flows = new RecordedFlows();
    private final List<AutoCloseable> closing = new ArrayList<>();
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

    // ---------------------------------------------------------------------------------------
    // The proxy, its clients and its servers
    // ---------------------------------------------------------------------------------------

    private HttpProxyServerBootstrap bootstrap() {
        return TestBootstrap.bootstrap().withPort(0).withMetrics(true).plusActivityTracker(flows)
                .withIdleConnectionTimeout(OTHERS).withConnectTimeout((int) OTHERS.toMillis())
                .withTlsHandshakeTimeout(OTHERS)
                .withManInTheMiddle(new CertificateAuthorityMitmManager(proxyCa, originCa.clientContext()))
                .withCircuitBreakers(CircuitBreakers.of(new CircuitBreakers.Thresholds(1, 1, 1, 3)))
                .withFiltersSource((request, flow) -> new HttpFilters() {
                    @Override
                    public Duration maxStreamDuration() {
                        String limit = request.headers().get("X-Limited");
                        return limit == null ? null : Duration.ofMillis(Long.parseLong(limit));
                    }
                });
    }

    /** A server whose first connection says nothing until the proxy closes it, while the others are {@code later}'s. */
    private final class Silent {
        final AtomicInteger connections = new AtomicInteger();
        final CountDownLatch reached = new CountDownLatch(1);
        final CountDownLatch closed = new CountDownLatch(1);
        final TestSupport.RawServer server;

        Silent(TestSupport.RawHandler later) {
            this(s -> {}, later);
        }

        /** @param before what the first connection does before it falls silent */
        Silent(TestSupport.RawHandler before, TestSupport.RawHandler later) {
            server = closing(TestSupport.rawServer(s -> {
                if (connections.incrementAndGet() > 1) {
                    later.handle(s);
                    return;
                }
                before.handle(s);
                reached.countDown();
                try {
                    s.getInputStream().readAllBytes();
                } catch (IOException reset) {
                    // closed all the same
                }
                closed.countDown();
            }));
        }

        String authority() {
            return "127.0.0.1:" + server.port();
        }

        void assertClosed() throws InterruptedException {
            assertTrue(closed.await(LATE_MILLIS, TimeUnit.MILLISECONDS), "the connection being set up was not closed");
        }
    }

    /** Answers {@code 200 ok} to every request of a connection. */
    private static void ok(Socket s) throws IOException {
        while (TestSupport.readUntil(s.getInputStream(), "\r\n\r\n").endsWith("\r\n\r\n")) {
            TestSupport.write(s.getOutputStream(), "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
        }
    }

    private static SSLSocket tls(Socket s, String... alpn) throws IOException {
        SSLSocket tls = (SSLSocket) originTls.getSocketFactory().createSocket(s, null, s.getPort(), true);
        tls.setUseClientMode(false);
        SSLParameters params = tls.getSSLParameters();
        params.setApplicationProtocols(alpn);
        tls.setSSLParameters(params);
        tls.startHandshake();
        return tls;
    }

    private static void okOverTls(Socket s) throws IOException {
        ok(tls(s));
    }

    /** An HTTP proxy that accepts a {@code CONNECT} and is the TLS server behind it itself. */
    private static void tunnelToTls(Socket s) throws IOException {
        TestSupport.readUntil(s.getInputStream(), "\r\n\r\n");
        TestSupport.write(s.getOutputStream(), "HTTP/1.1 200 OK\r\n\r\n");
        okOverTls(s);
    }

    /** Serves HTTP/2 over TLS, {@code 200} to every stream, and waits for the connection's end. */
    private void http2OverTls(Socket s) throws Exception {
        serveHttp2(tls(s, "h2"));
    }

    private void serveHttp2(Socket s) throws Exception {
        CountDownLatch over = new CountDownLatch(1);
        H2TestOrigin origin = new H2TestOrigin(new H2TestOrigin.Options(), stream -> stream.respond(200, true));
        origin.serve(new java.net.Socket() {
            @Override
            public java.io.InputStream getInputStream() throws IOException {
                return s.getInputStream();
            }

            @Override
            public java.io.OutputStream getOutputStream() throws IOException {
                return s.getOutputStream();
            }

            @Override
            public void close() throws IOException {
                over.countDown();
                s.close();
            }
        });
        over.await();
    }

    private Socket client() throws IOException {
        Socket client = closing(new Socket(proxy.getListenAddress().getAddress(), proxy.getListenAddress().getPort()));
        client.setSoTimeout((int) OTHERS.toMillis() * 2);
        return client;
    }

    private static String get(String url, String fields) {
        return "GET " + url + " HTTP/1.1\r\nHost: " + java.net.URI.create(url).getAuthority() + "\r\n" + fields + "\r\n";
    }

    private long counter(String name) {
        return ((Counter) proxy.getStats().get("http.MicroProxy." + name)).value();
    }

    /** Sends a limited request on {@code client}: it is answered {@code 408} at its limit. */
    private void assertEndsAtItsLimit(Socket client, String request) throws IOException {
        long started = System.nanoTime();
        RawProxyClient.Response response = RawProxyClient.exchange(client, request);
        long took = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started);
        assertEquals(408, response.status(), "after " + took + " ms");
        assertEquals("downstream duration timeout", response.body());
        assertAtTheLimit(took);
        assertRecord();
    }

    private static void assertAtTheLimit(long took) {
        assertTrue(took >= LIMIT_MILLIS - 50 && took < LATE_MILLIS, "ended after " + took + " ms");
    }

    /** The limit's flag alone: not a connection failure's, nor that of retries used up. */
    private void assertRecord() {
        FlowRecord r = flows.await("a 408 record", x -> x.responseCode() == 408);
        assertEquals(Set.of(ResponseFlag.DURATION_TIMEOUT), Set.copyOf(r.responseFlags()));
        assertEquals("max_duration_timeout", r.responseCodeDetails());
        assertEquals(1, counter("downstream_rq_max_duration_reached"));
    }

    /** A request under no limit gets its answer: nothing the one before held is left taken. */
    private void assertAnswered(String url) throws IOException {
        int before = flows.records.size();
        assertEquals(200, RawProxyClient.exchange(client(), get(url, "")).status());
        // (Its own places are given back after its answer, before its record.)
        TestSupport.eventually("its record", () -> flows.records.size() > before);
    }

    // ---------------------------------------------------------------------------------------
    // Each wait
    // ---------------------------------------------------------------------------------------

    /** A resolver that holds {@code slow.test} until it is interrupted, once. */
    private static final class SlowResolver implements HostResolver {
        final InetSocketAddress address;
        final AtomicReference<Thread> thread = new AtomicReference<>();

        SlowResolver(InetSocketAddress address) {
            this.address = address;
        }

        @Override
        public InetSocketAddress resolve(String host, int port) throws UnknownHostException {
            if (!host.equals("slow.test")) return new DefaultHostResolver().resolve(host, port);
            if (thread.compareAndSet(null, Thread.currentThread())) {
                try {
                    Thread.sleep(OTHERS.toMillis());
                } catch (InterruptedException e) {
                    throw new UnknownHostException("interrupted");
                }
            }
            return address;
        }
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void aNameLookup(boolean ofAChainedProxy) throws Exception {
        TestSupport.RawServer server = closing(TestSupport.rawServer(MaxStreamDurationSetupTest::ok));
        SlowResolver resolver = new SlowResolver(server.address());
        HttpProxyServerBootstrap b = bootstrap().withServerResolver(resolver);
        if (ofAChainedProxy) {
            b.withChainProxyManager(ChainTestSupport.always(ChainTestSupport.http(
                    InetSocketAddress.createUnresolved("slow.test", server.port()))));
        }
        proxy = b.start();
        String url = ofAChainedProxy ? "http://origin.test/" : "http://slow.test/";
        assertEndsAtItsLimit(client(), get(url, LIMITED));
        assertTrue(resolver.thread.get().join(Duration.ofMillis(LATE_MILLIS)), "the lookup's thread is left behind");
        assertAnswered(url);
    }

    /** A lookup that ends in time gives what it found, or the failure it had. */
    @Test
    void aNameLookupInTime() throws Exception {
        TestSupport.RawServer server = closing(TestSupport.rawServer(MaxStreamDurationSetupTest::ok));
        proxy = bootstrap().withServerResolver((host, port) -> {
            if (host.equals("none.test")) throw new UnknownHostException(host);
            return server.address();
        }).start();
        assertEquals(200, RawProxyClient.exchange(client(), get("http://here.test/", LIMITED)).status());
        assertEquals(502, RawProxyClient.exchange(client(), get("http://none.test/", LIMITED)).status());
        FlowRecord r = flows.await("a 502 record", x -> x.responseCode() == 502);
        assertEquals(Set.of(ResponseFlag.DNS_RESOLUTION_FAILED), Set.copyOf(r.responseFlags()));
    }

    @Test
    void aTcpConnectNobodyAnswers() throws Exception {
        ServerSocket full = closing(new ServerSocket(0, 1, TestSupport.LOOPBACK));
        boolean saturated = false;
        for (int i = 0; i < 16 && !saturated; i++) {
            Socket s = closing(new Socket());
            try {
                s.connect(full.getLocalSocketAddress(), 200);
            } catch (SocketTimeoutException e) {
                saturated = true;
            }
        }
        assumeTrue(saturated, "connections to a full backlog do not hang on this OS");
        proxy = bootstrap().start();
        assertEndsAtItsLimit(client(), get("http://127.0.0.1:" + full.getLocalPort() + "/", LIMITED));
        // The one server there is again: its breakers let the next request try.
        Thread accepting = Thread.ofVirtual().start(() -> {
            try {
                while (true) {
                    Socket s = full.accept();
                    Thread.ofVirtual().start(() -> {
                        try (s) {
                            ok(s);
                        } catch (IOException e) {
                            // over
                        }
                    });
                }
            } catch (IOException e) {
                // closed
            }
        });
        assertAnswered("http://127.0.0.1:" + full.getLocalPort() + "/");
        full.close();
        accepting.join();
    }

    @Test
    void theServersTlsHandshake() throws Exception {
        Silent server = new Silent(MaxStreamDurationSetupTest::okOverTls);
        proxy = bootstrap().start();
        String url = "https://" + server.authority() + "/";
        assertEndsAtItsLimit(client(), get(url, LIMITED));
        server.assertClosed();
        assertAnswered(url);
    }

    @Test
    void theTlsHandshakeOfAChainedProxy() throws Exception {
        Silent chained = new Silent(MaxStreamDurationSetupTest::okOverTls);
        proxy = bootstrap().withChainProxyManager(ChainTestSupport.always(
                ChainTestSupport.encrypted(chained.server.address(), originCa.clientContext()))).start();
        assertEndsAtItsLimit(client(), get("http://origin.test/", LIMITED));
        chained.assertClosed();
        assertAnswered("http://origin.test/");
    }

    @Test
    void theServersTlsHandshakeThroughAChainedProxy() throws Exception {
        Silent chained = new Silent(s -> {
            TestSupport.readUntil(s.getInputStream(), "\r\n\r\n");
            TestSupport.write(s.getOutputStream(), "HTTP/1.1 200 OK\r\n\r\n");
        }, MaxStreamDurationSetupTest::tunnelToTls);
        proxy = bootstrap().withChainProxyManager(ChainTestSupport.always(
                ChainTestSupport.http(chained.server.address()))).start();
        assertEndsAtItsLimit(client(), get("https://localhost/", LIMITED));
        chained.assertClosed();
        assertAnswered("https://localhost/");
    }

    @Test
    void theConnectAnswerOfAChainedProxy() throws Exception {
        Silent chained = new Silent(MaxStreamDurationSetupTest::tunnelToTls);
        proxy = bootstrap().withChainProxyManager(ChainTestSupport.always(
                ChainTestSupport.http(chained.server.address()))).start();
        assertEndsAtItsLimit(client(), get("https://localhost/", LIMITED));
        chained.assertClosed();
        assertAnswered("https://localhost/");
    }

    /** With no idle timeout, nothing else would end the wait. */
    @Test
    void theConnectAnswerOfAChainedProxyWithNoIdleTimeout() throws Exception {
        Silent chained = new Silent(MaxStreamDurationSetupTest::tunnelToTls);
        proxy = bootstrap().withIdleConnectionTimeout(Duration.ZERO).withChainProxyManager(ChainTestSupport.always(
                ChainTestSupport.http(chained.server.address()))).start();
        assertEndsAtItsLimit(client(), get("https://localhost/", LIMITED));
        chained.assertClosed();
        assertAnswered("https://localhost/");
    }

    /** An upgrade is timed until it is answered: its connection's setup too. */
    @Test
    void theConnectAnswerForAnUpgrade() throws Exception {
        Silent chained = new Silent(MaxStreamDurationSetupTest::ok);
        proxy = bootstrap().withChainProxyManager(ChainTestSupport.always(
                ChainTestSupport.http(chained.server.address()))).start();
        assertEndsAtItsLimit(client(), get("https://localhost/", LIMITED + "Connection: Upgrade\r\nUpgrade: websocket\r\n"
                + "Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: AAAAAAAAAAAAAAAAAAAAAA==\r\n"));
        chained.assertClosed();
    }

    /** The stream of a shared HTTP/2 connection to the chained proxy is reset; the connection goes on. */
    @Test
    void theConnectAnswerOfAnHttp2ChainedProxy() throws Exception {
        H2TestOrigin.Options options = new H2TestOrigin.Options();
        options.cleartext = true;
        H2TestOrigin chained = closing(new H2TestOrigin(null, options, stream -> {
            if (!"CONNECT".equals(stream.header(":method"))) stream.respond(200, true);
        }));
        proxy = bootstrap().withChainProxyManager(ChainTestSupport.always(
                Http2ChainedProxyTest.chained(chained.address(), true, false, null, null))).start();
        assertAnswered("http://origin.test/");
        assertEndsAtItsLimit(client(), get("https://localhost/", LIMITED));
        TestSupport.eventually("the stream is reset", () -> chained.resets.size() == 1);
        assertAnswered("http://origin.test/");
        assertEquals(1, chained.accepts.get(), "one connection to the chained proxy");
    }

    @ParameterizedTest
    @EnumSource(value = ChainedProxyType.class, names = {"SOCKS4", "SOCKS5"})
    void aSocksNegotiation(ChainedProxyType type) throws Exception {
        Silent chained = new Silent(s -> {
            if (type == ChainedProxyType.SOCKS4) {
                s.getInputStream().readNBytes(8);
                TestSupport.readUntil(s.getInputStream(), "\0");
                s.getOutputStream().write(new byte[] {0, 0x5a, 0, 0, 0, 0, 0, 0});
            } else {
                s.getInputStream().readNBytes(3);
                s.getOutputStream().write(new byte[] {5, 0});
                s.getInputStream().readNBytes(4 + 4 + 2);
                s.getOutputStream().write(new byte[] {5, 0, 0, 1, 0, 0, 0, 0, 0, 0});
            }
            ok(s);
        });
        proxy = bootstrap().withChainProxyManager(ChainTestSupport.always(
                ChainTestSupport.socks(chained.server.address(), type, null, null))).start();
        assertEndsAtItsLimit(client(), get("http://127.0.0.1:81/", LIMITED));
        chained.assertClosed();
        assertAnswered("http://127.0.0.1:81/");
    }

    @Test
    void aPlaceInThePool() throws Exception {
        Held held = new Held();
        String url = "http://" + held.authority() + "/";
        proxy = bootstrap().withCircuitBreakers(CircuitBreakers.of(new CircuitBreakers.Thresholds(9, 1, 2, 3)))
                .withSharedServerConnectionPool(true).withMaxConnectionsPerHost(1).start();
        Socket first = client();
        TestSupport.write(first.getOutputStream(), get(url, ""));
        held.reached.await();
        assertEndsAtItsLimit(client(), get(url, LIMITED));
        // The request that has the place is let be, and the place goes to the next.
        held.answer.countDown();
        assertEquals(200, RawProxyClient.read(first.getInputStream(), false).status());
        assertAnswered(url);
        TestSupport.eventually("the place is given back", () -> proxy.getServerConnectionPoolMetrics().activeConnections() == 0);
        assertEquals(1, proxy.getServerConnectionPoolMetrics().totalConnections());
    }

    /** The connection being made has the pool's one place, and gives it back. */
    @Test
    void theTlsHandshakeOfAPooledConnection() throws Exception {
        Silent server = new Silent(MaxStreamDurationSetupTest::okOverTls);
        proxy = bootstrap().withReverseProxy("https://localhost:" + server.server.port())
                .withSharedServerConnectionPool(true).withPoolSharedMitmConnections(true).withMaxConnectionsPerHost(1).start();
        assertEndsAtItsLimit(client(), get("http://localhost/", LIMITED));
        server.assertClosed();
        assertAnswered("http://localhost/");
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void aBackoff(boolean ofTheRetryPolicy) throws Exception {
        try (Socket refusing = TestSupport.refusingPort()) {
            InetSocketAddress refused = new InetSocketAddress(TestSupport.LOOPBACK, refusing.getLocalPort());
            TestSupport.RawServer good = closing(TestSupport.rawServer(MaxStreamDurationSetupTest::ok));
            RetryBackoff backoff = RetryBackoff.fixed(Duration.ofSeconds(20));
            HttpProxyServerBootstrap b = bootstrap();
            proxy = (ofTheRetryPolicy
                    ? b.withRetryPolicy(RetryPolicy.builder().retryOn(RetryPolicy.RetryOn.CONNECT_FAILURE).numRetries(3)
                            .backoff(backoff).build())
                    : b.withChainedProxyRetryBackoff(backoff).withChainProxyManager(ChainTestSupport.always(
                            ChainTestSupport.http(refused), ChainTestSupport.http(good.address())))).start();
            assertEndsAtItsLimit(client(), get("http://127.0.0.1:" + refused.getPort() + "/", LIMITED));
        }
    }

    // ---------------------------------------------------------------------------------------
    // A connection other requests wait for
    // ---------------------------------------------------------------------------------------

    private HttpProxyServerBootstrap sharingHttp2(String upstream) {
        return bootstrap().withCircuitBreakers(CircuitBreakers.unlimited()).withReverseProxy(upstream)
                .withHttp2Upstream(true).withSharedServerConnectionPool(true).withPoolSharedMitmConnections(true);
    }

    private CompletableFuture<Integer> answered(String url) {
        CompletableFuture<Integer> status = new CompletableFuture<>();
        Thread.ofVirtual().start(() -> {
            try {
                status.complete(RawProxyClient.exchange(client(), get(url, "")).status());
            } catch (Throwable t) {
                status.completeExceptionally(t);
            }
        });
        return status;
    }

    /** Another request makes the connection: this one ends, and that one's goes on. */
    @Test
    void anHttp2ConnectionAnotherRequestIsMaking() throws Exception {
        CountDownLatch reached = new CountDownLatch(1);
        CountDownLatch go = new CountDownLatch(1);
        AtomicInteger connections = new AtomicInteger();
        TestSupport.RawServer server = closing(TestSupport.rawServer(s -> {
            connections.incrementAndGet();
            reached.countDown();
            go.await();
            http2OverTls(s);
        }));
        proxy = sharingHttp2("https://localhost:" + server.port()).start();
        CompletableFuture<Integer> making = answered("http://localhost/");
        assertTrue(reached.await(LATE_MILLIS, TimeUnit.MILLISECONDS));
        assertEndsAtItsLimit(client(), get("http://localhost/", LIMITED));
        assertFalse(making.isDone());
        go.countDown();
        assertEquals(200, making.get(LATE_MILLIS, TimeUnit.MILLISECONDS));
        assertAnswered("http://localhost/");
        assertEquals(1, connections.get(), "the connection being made is the one all use");
    }

    /** This request makes the connection another waits for: that one makes its own, and is answered. */
    @Test
    void anHttp2ConnectionAnotherRequestWaitsFor() throws Exception {
        Silent server = new Silent(this::http2OverTls);
        proxy = sharingHttp2("https://localhost:" + server.server.port()).start();
        Socket limited = client();
        long started = System.nanoTime();
        // (Long enough for the other request to be waiting before it.)
        TestSupport.write(limited.getOutputStream(), get("http://localhost/", "X-Limited: 5000\r\n"));
        assertTrue(server.reached.await(LATE_MILLIS, TimeUnit.MILLISECONDS));
        CompletableFuture<Integer> waiting = answered("http://localhost/");
        TestSupport.eventually("it waits for that connection", () -> Http2OriginsProbe.waiting(proxy) == 1);
        assertEquals(1, server.closed.getCount(), "the limit came first");
        assertEquals(408, RawProxyClient.read(limited.getInputStream(), false).status());
        assertTrue(TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started) >= 4_950);
        server.assertClosed();
        assertEquals(200, waiting.get(LATE_MILLIS, TimeUnit.MILLISECONDS));
        assertEquals(2, server.connections.get());
        TestSupport.eventually("no claim is left", () -> Http2OriginsProbe.claims(proxy) == 0);
    }

    /** The same for a connection to a chained HTTP/2 proxy, whose streams its requests are. */
    @Test
    void anHttp2ConnectionToAChainedProxyAnotherRequestIsMaking() throws Exception {
        CountDownLatch reached = new CountDownLatch(1);
        CountDownLatch go = new CountDownLatch(1);
        AtomicInteger connections = new AtomicInteger();
        TestSupport.RawServer chained = closing(TestSupport.rawServer(s -> {
            connections.incrementAndGet();
            reached.countDown();
            go.await();
            serveHttp2(s);
        }));
        proxy = bootstrap().withCircuitBreakers(CircuitBreakers.unlimited()).withChainProxyManager(ChainTestSupport.always(
                Http2ChainedProxyTest.chained(chained.address(), true, false, null, null))).start();
        CompletableFuture<Integer> making = answered("http://origin.test/");
        assertTrue(reached.await(LATE_MILLIS, TimeUnit.MILLISECONDS));
        assertEndsAtItsLimit(client(), get("http://origin.test/", LIMITED));
        go.countDown();
        assertEquals(200, making.get(LATE_MILLIS, TimeUnit.MILLISECONDS));
        assertEquals(1, connections.get());
    }

    /** The server chose HTTP/2 and never sends its SETTINGS. */
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void theSettingsOfAnHttp2Server(boolean priorKnowledge) throws Exception {
        Silent server = priorKnowledge ? new Silent(this::serveHttp2) : new Silent(s -> tls(s, "h2"), this::http2OverTls);
        proxy = sharingHttp2((priorKnowledge ? "h2c" : "https") + "://localhost:" + server.server.port()).start();
        assertEndsAtItsLimit(client(), get("http://localhost/", LIMITED));
        server.assertClosed();
        assertAnswered("http://localhost/");
    }

    /**
     * A QUIC handshake nobody answers, this request's or another's: this one ends at its limit, and
     * the server is not taken for one that does not speak HTTP/3.
     */
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void anHttp3Handshake(boolean ofAnotherRequest) throws Exception {
        H3TestOrigin origin = closing(new H3TestOrigin(originCa));
        UdpDelayRelay way = closing(new UdpDelayRelay(0, new InetSocketAddress(TestSupport.LOOPBACK, origin.port()), 0));
        way.dropping = true;
        proxy = toHttp3(way.port(), OTHERS).start();
        CompletableFuture<Integer> other = null;
        if (ofAnotherRequest) {
            other = answered("http://localhost/hello");
            assertTrue(way.dropped.await(LATE_MILLIS, TimeUnit.MILLISECONDS));
        }
        assertEndsAtItsLimit(client(), get("http://localhost/hello", LIMITED));
        way.dropping = false;
        // (The handshake under way is retransmitted, and goes on now.)
        if (other != null) assertEquals(200, other.get(LATE_MILLIS, TimeUnit.MILLISECONDS));
        assertAnswered("http://localhost/hello");
        assertEquals(1, origin.connections.get());
        assertEquals(ofAnotherRequest ? 2 : 1, origin.requests.get());
    }

    private HttpProxyServerBootstrap toHttp3(int port, Duration handshakeTimeout) {
        return bootstrap().withCircuitBreakers(CircuitBreakers.unlimited()).withReverseProxy("https://localhost:" + port)
                .withHttp3Upstream(true).withHttp3UpstreamHosts("^localhost:")
                .withHttp3Options(Http3Options.builder().upstreamHandshakeTimeout(handshakeTimeout).build());
    }

    /**
     * An HTTP/3 server that allows none of the streams a connection starts with (the control stream,
     * QPACK's): a request ends at its limit; one without a limit goes over TCP after the handshake
     * timeout (here there is no such server).
     */
    @ParameterizedTest
    @ValueSource(booleans = {true, false})
    void theStreamsAnHttp3ConnectionStartsWith(boolean limited) throws Exception {
        H3TestOrigin origin = closing(new H3TestOrigin(originCa,
                io.github.mahmoudimus.quic.connection.TransportConfig.builder().maxConcurrentUniStreams(0).build()));
        origin.noSettings = true;
        proxy = toHttp3(origin.port(), limited ? OTHERS : Duration.ofSeconds(1)).start();
        if (limited) {
            assertEndsAtItsLimit(client(), get("http://localhost/hello", LIMITED));
            assertEquals(0, MetricsAssertions.value(proxy.getStats(), "http3.upstream.tcp_fallback"));
        } else {
            long started = System.nanoTime();
            assertEquals(502, RawProxyClient.exchange(client(), get("http://localhost/hello", "")).status());
            assertTrue(TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started) < LATE_MILLIS);
        }
        origin.awaitConnectionsOver();
        assertEquals(0, org.microproxy.impl.Http3Probe.usableConnections(proxy));
    }

    /**
     * The limit comes while the request waits for HTTP/3: it does not go over TCP then, so none is
     * counted, and the idle connection it would have taken from the pool stays there.
     */
    @Test
    void noFallbackToTcpAfterTheLimit() throws Exception {
        AtomicInteger connections = new AtomicInteger();
        AtomicInteger toServer = new AtomicInteger();
        H3TestOrigin origin = closing(new H3TestOrigin(originCa));
        UdpDelayRelay way = closing(new UdpDelayRelay(0, new InetSocketAddress(TestSupport.LOOPBACK, origin.port()), 0));
        way.dropping = true;
        TestSupport.RawServer server = closing(TestSupport.rawServer(s -> {
            connections.incrementAndGet();
            SSLSocket tls = tls(s);
            while (TestSupport.readUntil(tls.getInputStream(), "\r\n\r\n").endsWith("\r\n\r\n")) {
                TestSupport.write(tls.getOutputStream(), "HTTP/1.1 200 OK\r\nAlt-Svc: h3=\":" + way.port()
                        + "\"; ma=60\r\nContent-Length: 2\r\n\r\nok");
            }
        }));
        proxy = bootstrap().withCircuitBreakers(CircuitBreakers.unlimited())
                .withReverseProxy("https://localhost:" + server.port()).withSharedServerConnectionPool(true)
                .withPoolSharedMitmConnections(true).withPoolPerRequestInMitm(true).withHttp3Upstream(true)
                .withHttp3Options(Http3Options.builder().upstreamHandshakeTimeout(OTHERS).build())
                .plusFiltersSource((request, flow) -> new HttpFilters() {
                    @Override
                    public org.microproxy.http.HttpResponse proxyToServerRequest(org.microproxy.http.HttpObject object) {
                        toServer.incrementAndGet();
                        return null;
                    }
                }).start();
        assertAnswered("http://localhost/");
        TestSupport.eventually("a pooled connection", () -> proxy.getServerConnectionPoolMetrics().idleConnections() == 1);
        int asked = toServer.get();
        assertEndsAtItsLimit(client(), get("http://localhost/", LIMITED));
        assertEquals(0, MetricsAssertions.value(proxy.getStats(), "http3.upstream.tcp_fallback"));
        assertEquals(1, proxy.getServerConnectionPoolMetrics().idleConnections());
        assertEquals(1, connections.get());
        assertEquals(asked, toServer.get(), "a filter was asked about it after its limit");
    }

    /** What is throttled in the setup, at a byte a second: the sleep for it ends at the limit too. */
    enum Throttled {
        /** The preface and SETTINGS the proxy writes. */
        HTTP2_WRITES,
        /** The server's SETTINGS. */
        HTTP2_READS,
        /** The CONNECT to a chained proxy over HTTP/1.1. */
        CONNECT_WRITES,
        /** Its answer. */
        CONNECT_READS,
        /** The CONNECT to a chained proxy over HTTP/2, its preface and SETTINGS before it. */
        HTTP2_CONNECT_WRITES
    }

    @ParameterizedTest
    @EnumSource(Throttled.class)
    void aThrottledWait(Throttled throttled) throws Exception {
        boolean writes = throttled.name().endsWith("WRITES");
        TestSupport.RawServer server = closing(TestSupport.rawServer(
                throttled.name().startsWith("HTTP2") ? this::serveHttp2 : MaxStreamDurationSetupTest::tunnelToTls));
        HttpProxyServerBootstrap b = bootstrap().withThrottling(writes ? 0 : 1, writes ? 1 : 0);
        HttpProxyServerBootstrap throttling = switch (throttled) {
            case HTTP2_WRITES, HTTP2_READS -> b.withReverseProxy("h2c://127.0.0.1:" + server.port());
            case CONNECT_WRITES, CONNECT_READS -> b.withChainProxyManager(ChainTestSupport.always(
                    ChainTestSupport.http(server.address())));
            case HTTP2_CONNECT_WRITES -> b.withChainProxyManager(ChainTestSupport.always(
                    Http2ChainedProxyTest.chained(server.address(), true, false, null, null)));
        };
        proxy = throttling.start();
        String url = throttled == Throttled.HTTP2_WRITES || throttled == Throttled.HTTP2_READS ? "http://localhost/"
                : "https://localhost/";
        long started = System.nanoTime();
        assertEndsAtItsLimit(client(), get(url, LIMITED));
        // (The least of these takes nine bytes, so nine seconds.)
        assertTrue(TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started) < 5_000);
    }

    /**
     * A stream of a shared connection to a chained HTTP/2 proxy, which another request's bytes, throttled,
     * have the writer of: the CONNECT, or the ClientHello in its tunnel, waits for its turn no longer
     * than the limit, nor does the reset.
     */
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void aTurnToWriteOnASharedConnection(boolean inTheTunnel) throws Exception {
        H2TestOrigin.Options options = new H2TestOrigin.Options();
        options.cleartext = true;
        CountDownLatch uploading = new CountDownLatch(1);
        CountDownLatch connecting = new CountDownLatch(1);
        CountDownLatch taken = new CountDownLatch(1);
        H2TestOrigin chained = closing(new H2TestOrigin(null, options, stream -> {
            switch (stream.header(":method")) {
                case "GET" -> stream.respond(200, true);
                case "CONNECT" -> {
                    connecting.countDown();
                    taken.await();
                    stream.respond(200, false);
                }
                default -> {
                    uploading.countDown();
                    stream.readBody();
                }
            }
        }));
        proxy = bootstrap().withCircuitBreakers(CircuitBreakers.unlimited()).withChainProxyManager(ChainTestSupport.always(
                Http2ChainedProxyTest.chained(chained.address(), true, false, null, null))).start();
        assertAnswered("http://origin.test/");
        Socket upload = client();
        TestSupport.write(upload.getOutputStream(), "POST http://origin.test/ HTTP/1.1\r\nHost: origin.test\r\n"
                + "Content-Length: 100000\r\n\r\n");
        assertTrue(uploading.await(LATE_MILLIS, TimeUnit.MILLISECONDS));
        Socket limited = client();
        // (Long enough for what is to happen before it.)
        long started = System.nanoTime();
        String request = get("https://localhost/", "X-Limited: 3000\r\n");
        if (inTheTunnel) {
            TestSupport.write(limited.getOutputStream(), request);
            assertTrue(connecting.await(LATE_MILLIS, TimeUnit.MILLISECONDS));
        }
        // (A piece of the body takes 16 seconds from here on.)
        proxy.setThrottle(0, 500);
        upload.getOutputStream().write(new byte[60_000]);
        TestSupport.eventually("the writer is taken", () -> org.microproxy.impl.Http2Probe.writerTaken(proxy));
        taken.countDown();
        if (!inTheTunnel) TestSupport.write(limited.getOutputStream(), request);
        assertEquals(408, RawProxyClient.read(limited.getInputStream(), false).status());
        assertTrue(TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started) < LATE_MILLIS);
        assertRecord();
        assertTrue(org.microproxy.impl.Http2Probe.writerTaken(proxy), "the writer was free meanwhile");
    }

    /** Another stream has the writer once the ClientHello is written and not flushed yet: the flush waits as a write does. */
    @Test
    void aTurnToFlushOnASharedConnection() throws Exception {
        H2TestOrigin.Options options = new H2TestOrigin.Options();
        options.cleartext = true;
        H2TestOrigin chained = closing(new H2TestOrigin(null, options, stream -> stream.respond(200, false)));
        proxy = bootstrap().withChainProxyManager(ChainTestSupport.always(
                Http2ChainedProxyTest.chained(chained.address(), true, false, null, null))).start();
        CountDownLatch release = new CountDownLatch(1);
        // (Let go late, if nothing ends the wait.)
        Thread.ofVirtual().start(() -> {
            try {
                Thread.sleep(LATE_MILLIS + 2_000);
            } catch (InterruptedException e) {
                // the test's end
            }
            release.countDown();
        });
        org.microproxy.impl.Http2Probe.takeWriterAfterData(release);
        assertEndsAtItsLimit(client(), get("https://localhost/", LIMITED));
        assertTrue(org.microproxy.impl.Http2Probe.writerTaken(proxy), "the writer was free meanwhile");
        release.countDown();
    }

    /** A chained HTTP/2 proxy that opens no window for the tunnel, whose first bytes are a PROXY header: that stream fails. */
    @Test
    void aWindowInTheTunnel() throws Exception {
        H2TestOrigin.Options options = new H2TestOrigin.Options();
        options.cleartext = true;
        options.initialWindowSize = 0;
        H2TestOrigin chained = closing(new H2TestOrigin(null, options,
                stream -> stream.respond(200, !"CONNECT".equals(stream.header(":method")))));
        proxy = bootstrap().withSendProxyProtocol(true).withChainProxyManager(ChainTestSupport.always(
                Http2ChainedProxyTest.chained(chained.address(), true, false, null, null))).start();
        assertAnswered("http://origin.test/");
        assertEndsAtItsLimit(client(), get("https://localhost/", LIMITED));
        assertAnswered("http://origin.test/");
        assertEquals(1, chained.accepts.get(), "the connection goes on");
    }

    /** A timeout of a TLS handshake under a millisecond is one still. */
    @Test
    void aTlsHandshakeTimeoutUnderAMillisecondIsNotNone() throws Exception {
        Silent server = new Silent(MaxStreamDurationSetupTest::okOverTls);
        proxy = bootstrap().withTlsHandshakeTimeout(Duration.ofNanos(500_000)).start();
        long started = System.nanoTime();
        assertEquals(502, RawProxyClient.exchange(client(), get("https://" + server.authority() + "/", "")).status());
        assertTrue(TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started) < LATE_MILLIS);
        server.assertClosed();
    }

    /** A resolver of one's own may take its time over anything it is asked for, an address too. */
    @ParameterizedTest
    @org.junit.jupiter.params.provider.CsvSource({"1.2.3, false", "127.0.0.1, false", "127.0.0.1, true"})
    void aLookupOfWhatLooksLikeAnAddress(String host, boolean extendsTheDefault) throws Exception {
        TestSupport.RawServer server = closing(TestSupport.rawServer(MaxStreamDurationSetupTest::ok));
        AtomicReference<Thread> thread = new AtomicReference<>();
        HostResolver slow = (name, port) -> {
            if (thread.compareAndSet(null, Thread.currentThread())) {
                try {
                    Thread.sleep(OTHERS.toMillis());
                } catch (InterruptedException e) {
                    throw new UnknownHostException("interrupted");
                }
            }
            return server.address();
        };
        proxy = bootstrap().withServerResolver(!extendsTheDefault ? slow : new DefaultHostResolver() {
            @Override
            public InetSocketAddress resolve(String name, int port) throws UnknownHostException {
                return slow.resolve(name, port);
            }
        }).start();
        assertEndsAtItsLimit(client(), get("http://" + host + "/", LIMITED));
        assertTrue(thread.get().join(Duration.ofMillis(LATE_MILLIS)), "the lookup's thread is left behind");
    }

    /** A chained proxy is told of its own failures alone: one that steps back then would, for a client's short limit. */
    @Test
    void aChainedProxyIsNotToldOfAnAttemptTheLimitCut() throws Exception {
        Silent silent = new Silent(MaxStreamDurationSetupTest::tunnelToTls);
        AtomicInteger failed = new AtomicInteger();
        AtomicInteger succeeded = new AtomicInteger();
        ChainedProxy chained = new ChainedProxyAdapter() {
            @Override
            public InetSocketAddress getChainedProxyAddress() {
                return silent.server.address();
            }

            @Override
            public void connectionFailed(Throwable cause) {
                failed.incrementAndGet();
            }

            @Override
            public void connectionSucceeded() {
                succeeded.incrementAndGet();
            }
        };
        proxy = bootstrap().withChainProxyManager(ChainTestSupport.always(chained)).start();
        assertEndsAtItsLimit(client(), get("https://localhost/", LIMITED));
        assertEquals(0, failed.get());
        assertAnswered("https://localhost/");
        assertEquals(1, succeeded.get());
        // (The stats count it as the attempt that timed out it was.)
        assertEquals(1, MetricsAssertions.value(proxy.getStats(), "cluster." + org.microproxy.stats.TagExtractor.sanitize(
                silent.server.address().getHostString() + "_" + silent.server.port()) + ".upstream_cx_connect_timeout"));
    }

    /** Room for a stream on an HTTP/3 connection whose server allows no further one. */
    @Test
    void aStreamOnAFullHttp3Connection() throws Exception {
        Held held = new Held();
        SelfSignedSslContextSource certificate = new SelfSignedSslContextSource();
        HttpProxyServer server = TestBootstrap.bootstrap().withPort(0).withMetrics(true)
                .withReverseProxy("http://" + held.authority())
                .withSslContextSource(certificate).withHttp3(true)
                .withHttp3Options(Http3Options.builder().maxConcurrentStreams(1).build()).start();
        closing.add(server::abort);
        proxy = bootstrap().withCircuitBreakers(CircuitBreakers.unlimited())
                .withManInTheMiddle(new CertificateAuthorityMitmManager(proxyCa, org.microproxy.tls.SslContexts.trusting(
                        certificate.getCertificate())))
                .withReverseProxy("https://localhost:" + server.getListenAddress().getPort())
                .withHttp3Upstream(true).withHttp3UpstreamHosts("^localhost:").start();
        CompletableFuture<Integer> first = answered("http://localhost/");
        assertTrue(held.reached.await(LATE_MILLIS, TimeUnit.MILLISECONDS));
        assertEndsAtItsLimit(client(), get("http://localhost/", LIMITED));
        held.answer.countDown();
        assertEquals(200, first.get(LATE_MILLIS, TimeUnit.MILLISECONDS));
        assertAnswered("http://localhost/");
        assertEquals(1, org.microproxy.impl.Http3Probe.usableConnections(proxy));
        // (A wait left behind would have taken a stream before, only to reset it.)
        assertEquals(0, MetricsAssertions.value(server.getStats(), "http3.downstream.rx_reset"));
        assertEquals(1, held.connections.get(), "the server saw no other request meanwhile");
    }

    /** Whether an HTTP/3 server takes WebSockets: its SETTINGS never come. */
    @Test
    void theSettingsOfAnHttp3Server() throws Exception {
        H3TestOrigin origin = closing(new H3TestOrigin(originCa));
        origin.noSettings = true;
        proxy = bootstrap().withReverseProxy("https://localhost:" + origin.port())
                .withHttp3Upstream(true).withHttp3UpstreamHosts("^localhost:")
                .withHttp3Options(Http3Options.builder().upstreamHandshakeTimeout(OTHERS).build()).start();
        assertEndsAtItsLimit(client(), get("http://localhost/", LIMITED + "Connection: Upgrade\r\nUpgrade: websocket\r\n"
                + "Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: AAAAAAAAAAAAAAAAAAAAAA==\r\n"));
        assertAnswered("http://localhost/hello");
    }

    /** Room for a stream on a relay's tunnels, whose agents allow no further one. */
    @Test
    void aStreamOnARelaysTunnel() throws Exception {
        Held held = new Held();
        proxy = bootstrap().withCircuitBreakers(CircuitBreakers.unlimited()).withManInTheMiddle(null)
                .withRelay(RelayOptions.builder().authenticator(TunnelTokens.parse("nb=t0ken", "test")).defaultBackend("nb")
                        .sameListener(true).build())
                .withSslContextSource(() -> originTls).start();
        HttpProxyServer agent = TestBootstrap.bootstrap().withAgent(AgentOptions.builder()
                        .relay(java.net.URI.create("https://localhost:" + proxy.getListenAddress().getPort())).backend("nb")
                        .target(ReverseProxyMode.parse("http://" + held.authority())).token(() -> "t0ken")
                        .trust(originCa.clientContext()).connections(1).build())
                .withHttp2Options(Http2Options.builder().maxConcurrentStreams(1).build()).start();
        closing.add(agent::abort);
        TestSupport.eventually("the tunnel", () -> org.microproxy.impl.TunnelProbe.agents(proxy, "nb") == 1);
        Socket first = overTls();
        TestSupport.write(first.getOutputStream(), get("http://localhost/", ""));
        assertTrue(held.reached.await(LATE_MILLIS, TimeUnit.MILLISECONDS));
        assertEndsAtItsLimit(overTls(), get("http://localhost/", LIMITED));
        held.answer.countDown();
        assertEquals(200, RawProxyClient.read(first.getInputStream(), false).status());
        assertEquals(200, RawProxyClient.exchange(overTls(), get("http://localhost/", "")).status());
    }

    private Socket overTls() throws IOException {
        return RawProxyClient.tls(client(), originCa.clientContext(), "localhost", proxy.getListenAddress().getPort());
    }

    /** A server that holds its first request until {@link #answer}. */
    private final class Held {
        final AtomicInteger connections = new AtomicInteger();
        final CountDownLatch reached = new CountDownLatch(1);
        final CountDownLatch answer = new CountDownLatch(1);
        final TestSupport.RawServer server = closing(TestSupport.rawServer(s -> {
            connections.incrementAndGet();
            TestSupport.readUntil(s.getInputStream(), "\r\n\r\n");
            reached.countDown();
            answer.await();
            TestSupport.write(s.getOutputStream(), "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
            ok(s);
        }));

        String authority() {
            return "127.0.0.1:" + server.port();
        }
    }

    /** A browser profile's QUIC connection has a socket of its own, which goes with it. */
    @Test
    void theSocketOfABrowsersHttp3Handshake() throws Exception {
        try (DatagramSocket nobody = new DatagramSocket(0, TestSupport.LOOPBACK)) {
            proxy = bootstrap().withReverseProxy("https://localhost:" + nobody.getLocalPort())
                    .withHttp3Upstream(true).withHttp3UpstreamHosts("^localhost:")
                    .withHttp3Options(Http3Options.builder().upstreamHandshakeTimeout(OTHERS)
                            .upstreamProfile(org.microproxy.tls.BrowserProfile.chrome156()).build()).start();
            assertEndsAtItsLimit(client(), get("http://localhost/", LIMITED));
            // (While it is open, its port is taken.)
            DatagramPacket hello = new DatagramPacket(new byte[2048], 2048);
            nobody.receive(hello);
            TestSupport.eventually("the socket is closed", () -> {
                try (DatagramSocket same = new DatagramSocket(hello.getPort())) {
                    return true;
                } catch (IOException inUse) {
                    return false;
                }
            });
        }
    }

    // ---------------------------------------------------------------------------------------
    // Each client protocol, and an intercepted session
    // ---------------------------------------------------------------------------------------

    @Test
    void ofAnHttp2Stream() throws Exception {
        Silent server = new Silent(MaxStreamDurationSetupTest::okOverTls);
        proxy = bootstrap().withReverseProxy("https://localhost:" + server.server.port()).withHttp2Cleartext(true).start();
        H2StreamClient client = closing(H2StreamClient.cleartext(proxy.getListenAddress(), "localhost"));
        long started = System.nanoTime();
        H2StreamClient.Stream limited = client.open(client.request("GET", "/", "x-limited", Long.toString(LIMIT_MILLIS)), true);
        assertEquals(408, limited.status());
        assertAtTheLimit(TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started));
        assertRecord();
        server.assertClosed();
        assertEquals(200, client.open(client.request("GET", "/"), true).status());
    }

    @Test
    void ofAnHttp3Stream() throws Exception {
        Silent server = new Silent(MaxStreamDurationSetupTest::okOverTls);
        SelfSignedSslContextSource listener = new SelfSignedSslContextSource();
        proxy = bootstrap().withReverseProxy("https://localhost:" + server.server.port()).withSslContextSource(listener)
                .withHttp3(true).start();
        H3TestClient client = closing(H3TestClient.connect(new InetSocketAddress(TestSupport.LOOPBACK,
                proxy.getListenAddress().getPort()), "localhost", listener.getCertificate()));
        long started = System.nanoTime();
        assertEquals(408, client.readResponse(client.send(client.head("GET", "/",
                List.of(new io.github.mahmoudimus.http3.HeaderField("x-limited", Long.toString(LIMIT_MILLIS)))), true)).status());
        assertAtTheLimit(TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started));
        assertRecord();
        server.assertClosed();
        assertEquals(200, client.get("/").status());
    }

    /** A request inside an intercepted session, whose {@code CONNECT} made a connection that has gone. */
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void insideAnInterceptedSession(boolean throughAChainedProxy) throws Exception {
        AtomicInteger connections = new AtomicInteger();
        CountDownLatch closed = new CountDownLatch(1);
        TestSupport.RawServer server = closing(TestSupport.rawServer(s -> {
            int n = connections.incrementAndGet();
            if (n == 2) {
                try {
                    s.getInputStream().readAllBytes();
                } finally {
                    closed.countDown();
                }
                return;
            }
            if (throughAChainedProxy) {
                TestSupport.readUntil(s.getInputStream(), "\r\n\r\n");
                TestSupport.write(s.getOutputStream(), "HTTP/1.1 200 OK\r\n\r\n");
            }
            SSLSocket tls = tls(s);
            TestSupport.readUntil(tls.getInputStream(), "\r\n\r\n");
            TestSupport.write(tls.getOutputStream(), "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
        }));
        HttpProxyServerBootstrap b = bootstrap();
        if (throughAChainedProxy) {
            b.withChainProxyManager(ChainTestSupport.always(ChainTestSupport.http(server.address())));
        }
        proxy = b.start();
        String target = "localhost:" + server.port();
        Socket client = client();
        assertEquals(200, RawProxyClient.connect(client, target).status());
        SSLSocket session = RawProxyClient.tls(client, proxyCa.clientContext(), "localhost", server.port());
        assertEquals(200, RawProxyClient.exchange(session, "GET / HTTP/1.1\r\nHost: " + target + "\r\n\r\n").status());
        assertEndsAtItsLimit(session, "GET / HTTP/1.1\r\nHost: " + target + "\r\n" + LIMITED + "\r\n");
        assertTrue(closed.await(LATE_MILLIS, TimeUnit.MILLISECONDS), "the connection being set up was not closed");
        assertAnswered("https://" + target + "/");
    }

    /** A request in the tunnel that a session's server, the client's own proxy, opened: it goes through that proxy. */
    @Test
    void throughTheProxyASessionIsWith() throws Exception {
        AtomicInteger connections = new AtomicInteger();
        CountDownLatch closed = new CountDownLatch(1);
        TestSupport.RawServer clientsProxy = closing(TestSupport.rawServer(s -> {
            if (connections.incrementAndGet() == 2) {
                try {
                    s.getInputStream().readAllBytes();
                } finally {
                    closed.countDown();
                }
                return;
            }
            TestSupport.readUntil(s.getInputStream(), "\r\n\r\n");
            TestSupport.write(s.getOutputStream(), "HTTP/1.1 200 OK\r\n\r\n");
            TestSupport.readUntil(s.getInputStream(), "\r\n\r\n");
            TestSupport.write(s.getOutputStream(), "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
        }));
        proxy = bootstrap().start();
        Socket client = client();
        assertEquals(200, RawProxyClient.connect(client, "127.0.0.1:" + clientsProxy.port()).status());
        assertEquals(200, RawProxyClient.connect(client, "origin.test:80").status());
        assertEquals(200, RawProxyClient.exchange(client, "GET / HTTP/1.1\r\nHost: origin.test\r\n\r\n").status());
        assertEndsAtItsLimit(client, "GET / HTTP/1.1\r\nHost: origin.test\r\n" + LIMITED + "\r\n");
        assertTrue(closed.await(LATE_MILLIS, TimeUnit.MILLISECONDS), "the connection being set up was not closed");
    }

    // ---------------------------------------------------------------------------------------
    // What the limit is not
    // ---------------------------------------------------------------------------------------

    /** The limit ends the exchange, not its route: no other is tried, no retry made or counted, no upstream blamed. */
    @Test
    void theLimitIsNoFailureOfTheRoute() throws Exception {
        try (Socket refusing = TestSupport.refusingPort()) {
            Silent chained = new Silent(MaxStreamDurationSetupTest::ok);
            AtomicInteger third = new AtomicInteger();
            TestSupport.RawServer last = closing(TestSupport.rawServer(s -> {
                third.incrementAndGet();
                ok(s);
            }));
            proxy = bootstrap().withOutlierDetection(OutlierDetection.builder().consecutive5xx(1).maxEjectionPercent(100)
                            .build())
                    .withRetryPolicy(RetryPolicy.builder().retryOn(RetryPolicy.RetryOn.CONNECT_FAILURE).numRetries(1)
                            .backoff(RetryBackoff.none()).build())
                    .withChainProxyManager((request, queue, details) -> {
                        if (request.headers().contains("X-Limited")) {
                            queue.add(ChainTestSupport.http(new InetSocketAddress(TestSupport.LOOPBACK, refusing.getLocalPort())));
                        }
                        queue.add(ChainTestSupport.http(chained.server.address()));
                        if (request.headers().contains("X-Limited")) queue.add(ChainTestSupport.http(last.address()));
                    }).start();
            assertEndsAtItsLimit(client(), get("https://localhost/", LIMITED));
            chained.assertClosed();
            assertEquals(0, third.get(), "a route was tried after the limit");
            // (Ejected, it would be 503.)
            assertAnswered("http://origin.test/");
        }
    }

    /** Nor of a server reached directly: one failure would eject it, and the next request get {@code 503}. */
    @Test
    void theLimitIsNoFailureOfTheServer() throws Exception {
        Silent server = new Silent(MaxStreamDurationSetupTest::okOverTls);
        proxy = bootstrap().withOutlierDetection(OutlierDetection.builder().consecutive5xx(1).maxEjectionPercent(100)
                .build()).start();
        assertEndsAtItsLimit(client(), get("https://" + server.authority() + "/", LIMITED));
        server.assertClosed();
        assertAnswered("https://" + server.authority() + "/");
    }

    /** One failure would eject the server. */
    private HttpProxyServerBootstrap pooling(int port) {
        return bootstrap().withReverseProxy("https://localhost:" + port).withSharedServerConnectionPool(true)
                .withPoolSharedMitmConnections(true).withOutlierDetection(OutlierDetection.builder().consecutive5xx(1)
                        .maxEjectionPercent(100).build());
    }

    private long toServer(String name) {
        return MetricsAssertions.value(proxy.getStats(), "cluster.direct.upstream_rq_" + name);
    }

    /**
     * A kept connection the server had closed, and the one made in its place never set up. A {@code POST}
     * is not written to the closed one, so it is no request to the server; a {@code GET} may be, and is sent again.
     */
    @ParameterizedTest
    @ValueSource(strings = {"POST", "GET"})
    void afterAConnectionFoundClosed(String method) throws Exception {
        org.microproxy.impl.IdleLookProbe.always(true);
        try {
            AtomicInteger connections = new AtomicInteger();
            CountDownLatch leave = new CountDownLatch(1);
            CountDownLatch left = new CountDownLatch(1);
            CountDownLatch closed = new CountDownLatch(1);
            TestSupport.RawServer server = closing(TestSupport.rawServer(s -> {
                switch (connections.incrementAndGet()) {
                    case 1 -> {
                        SSLSocket tls = tls(s);
                        TestSupport.readUntil(tls.getInputStream(), "\r\n\r\n");
                        TestSupport.write(tls.getOutputStream(), "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
                        leave.await();
                        s.close();
                        left.countDown();
                    }
                    case 2 -> {
                        try {
                            s.getInputStream().readAllBytes();
                        } finally {
                            closed.countDown();
                        }
                    }
                    default -> okOverTls(s);
                }
            }));
            proxy = pooling(server.port()).start();
            Socket client = client();
            assertEquals(200, RawProxyClient.exchange(client, get("http://localhost/", "")).status());
            leave.countDown();
            left.await();
            assertEndsAtItsLimit(client, get("http://localhost/", LIMITED + "Content-Length: 0\r\n").replaceFirst("GET", method));
            assertTrue(closed.await(LATE_MILLIS, TimeUnit.MILLISECONDS), "the connection being set up was not closed");
            if (method.equals("POST")) {
                assertEquals(1, toServer("total"));
                assertEquals(0, toServer("retry"));
            }
            assertEquals(0, toServer("active"));
            assertAnswered("http://localhost/");
        } finally {
            org.microproxy.impl.IdleLookProbe.always(false);
        }
    }

    /** The limit comes while a filter takes its time, with a connection at hand: the request is not sent on it. */
    @Test
    void aRequestTooLateToBeSentIsNoneToTheServer() throws Exception {
        TestSupport.RawServer server = closing(TestSupport.rawServer(MaxStreamDurationSetupTest::okOverTls));
        proxy = pooling(server.port()).plusFiltersSource((request, flow) -> new HttpFilters() {
            @Override
            public org.microproxy.http.HttpResponse proxyToServerRequest(org.microproxy.http.HttpObject object) {
                if (!request.headers().contains("X-Limited")) return null;
                try {
                    Thread.sleep(LIMIT_MILLIS + 100);
                } catch (InterruptedException e) {
                    throw new AssertionError(e);
                }
                return null;
            }
        }).start();
        Socket client = client();
        assertEquals(200, RawProxyClient.exchange(client, get("http://localhost/", "")).status());
        assertEndsAtItsLimit(client, get("http://localhost/", LIMITED));
        assertEquals(1, toServer("total"));
        assertEquals(0, toServer("active"));
        assertAnswered("http://localhost/");
    }

    /** The limit closes the kept connection a request is on: that is no server's close, after which it would go again. */
    @Test
    void aKeptConnectionTheLimitClosesIsNoResend() throws Exception {
        AtomicInteger connections = new AtomicInteger();
        TestSupport.RawServer server = closing(TestSupport.rawServer(s -> {
            SSLSocket tls = tls(s);
            if (connections.incrementAndGet() > 1) {
                ok(tls);
                return;
            }
            TestSupport.readUntil(tls.getInputStream(), "\r\n\r\n");
            TestSupport.write(tls.getOutputStream(), "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
            tls.getInputStream().readAllBytes();
        }));
        proxy = pooling(server.port()).start();
        Socket client = client();
        assertEquals(200, RawProxyClient.exchange(client, get("http://localhost/", "")).status());
        assertEndsAtItsLimit(client, get("http://localhost/", LIMITED));
        assertEquals(0, toServer("retry"));
        assertEquals(1, connections.get());
        assertAnswered("http://localhost/");
    }

    /** A {@code CONNECT} is never timed, its setup neither: the idle timeout ends this one. */
    @Test
    void aConnectIsNotTimed() throws Exception {
        Silent chained = new Silent(MaxStreamDurationSetupTest::ok);
        proxy = bootstrap().withIdleConnectionTimeout(Duration.ofMillis(3 * LIMIT_MILLIS))
                .withChainProxyManager(ChainTestSupport.always(ChainTestSupport.http(chained.server.address()))).start();
        RawProxyClient.Response response = RawProxyClient.connect(client(), "localhost:443", LIMITED.strip());
        assertNotEquals(408, response.status());
        assertEquals(0, counter("downstream_rq_max_duration_reached"));
    }
}

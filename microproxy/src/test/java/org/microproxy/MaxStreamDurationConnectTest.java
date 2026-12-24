package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import io.github.mahmoudimus.http3.HeaderField;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.net.UnknownHostException;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.stream.Stream;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.microproxy.http.HttpObject;
import org.microproxy.http.HttpResponse;
import org.microproxy.impl.ClientWatchProbe;
import org.microproxy.impl.ExchangeDeadlinesView;
import org.microproxy.impl.Http2Probe;
import org.microproxy.impl.TunnelProbe;
import org.microproxy.stats.Counter;
import org.microproxy.tls.CertificateAuthority;
import org.microproxy.tls.CertificateAuthorityMitmManager;
import org.microproxy.tls.SelfSignedSslContextSource;

/**
 * {@code max_stream_duration} of a {@code CONNECT}: from its first byte until it is answered. At the
 * limit the client gets {@code 408}, as for any other request, and what was being set up is closed.
 * The tunnel, once open, is under no limit. Every other timeout is far longer than the limit, and
 * the breakers let one connection through at a time, so that one left behind fails the next.
 */
@Timeout(60)
class MaxStreamDurationConnectTest {

    private static final long LIMIT_MILLIS = 500;
    /** The most the end may be late: far less than any other timeout. */
    private static final long LATE_MILLIS = 10_000;
    private static final Duration OTHERS = Duration.ofSeconds(25);
    private static final String LIMITED = Long.toString(LIMIT_MILLIS);

    private static final CertificateAuthority originCa = CertificateAuthority.generate("Connect Limit Origin CA");
    private static final CertificateAuthority proxyCa = CertificateAuthority.generate("Connect Limit Proxy CA");
    private static final SSLContext originTls = originCa.serverContext("localhost", "127.0.0.1");

    private final RecordedFlows flows = new RecordedFlows();
    private final List<AutoCloseable> closing = new ArrayList<>();
    private final SelfSignedSslContextSource listener = new SelfSignedSslContextSource();
    /** The next request, whatever it is, is under the limit: for clients that send no fields. */
    private final AtomicBoolean limitNext = new AtomicBoolean();
    /** Run by the filters once a request is routed, before anything is connected for it. */
    private volatile Runnable beforeConnecting = () -> {};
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
    // The proxy
    // ---------------------------------------------------------------------------------------

    /** A proxy that intercepts nothing. */
    private HttpProxyServerBootstrap tunnelling() {
        return TestBootstrap.bootstrap().withPort(0).withMetrics(true).plusActivityTracker(flows)
                .withIdleConnectionTimeout(OTHERS).withConnectTimeout((int) OTHERS.toMillis())
                .withTlsHandshakeTimeout(OTHERS)
                .withCircuitBreakers(CircuitBreakers.of(new CircuitBreakers.Thresholds(1, 1, 1, 3)))
                .withFiltersSource((request, flow) -> {
                    String field = request.headers().get("X-Limited");
                    boolean next = limitNext.getAndSet(false);
                    return new HttpFilters() {
                        @Override
                        public Duration maxStreamDuration() {
                            return field != null ? Duration.ofMillis(Long.parseLong(field))
                                    : next ? Duration.ofMillis(LIMIT_MILLIS) : null;
                        }

                        @Override
                        public HttpResponse proxyToServerRequest(HttpObject object) {
                            beforeConnecting.run();
                            return null;
                        }
                    };
                });
    }

    private HttpProxyServerBootstrap intercepting() {
        return tunnelling().withManInTheMiddle(new CertificateAuthorityMitmManager(proxyCa, originCa.clientContext()));
    }

    /** One that is through its TLS with the server before it answers. */
    private HttpProxyServerBootstrap interceptingEagerly() {
        return intercepting().onAllProtocols(p -> p.mitmServerHandshake(MitmServerHandshake.EAGER));
    }

    // ---------------------------------------------------------------------------------------
    // Its clients
    // ---------------------------------------------------------------------------------------

    /** An answered {@code CONNECT}: its tunnel, or the body of its refusal. */
    private record Answer(int status, InputStream in, OutputStream out) {
        String body(int length) throws IOException {
            return new String(in.readNBytes(length), StandardCharsets.UTF_8);
        }
    }

    private enum Client {
        HTTP1, HTTP2, HTTP3;

        HttpProxyServerBootstrap listen(HttpProxyServerBootstrap b, SelfSignedSslContextSource listener) {
            return switch (this) {
                case HTTP1 -> b;
                case HTTP2 -> b.withHttp2Cleartext(true);
                case HTTP3 -> b.withSslContextSource(listener).withHttp3(true);
            };
        }
    }

    private void start(Client client, HttpProxyServerBootstrap b) {
        proxy = client.listen(b, listener).start();
    }

    private Socket client() throws IOException {
        Socket client = closing(new Socket(proxy.getListenAddress().getAddress(), proxy.getListenAddress().getPort()));
        client.setSoTimeout((int) OTHERS.toMillis() * 2);
        return client;
    }

    private H3TestClient http3() throws IOException {
        return closing(H3TestClient.connect(new InetSocketAddress(TestSupport.LOOPBACK,
                proxy.getListenAddress().getPort()), "localhost", listener.getCertificate()));
    }

    /** Sends a {@code CONNECT} on a connection of its own, and reads its answer's head. */
    private Answer connect(Client client, String target, String limit) throws IOException {
        return switch (client) {
            case HTTP1 -> connect(client(), target, limit);
            case HTTP2 -> connect(closing(H2StreamClient.cleartext(proxy.getListenAddress(), "unused:1")), target, limit);
            case HTTP3 -> {
                H3TestClient.Tunnel t = http3().open(limit == null ? H3TestClient.connect(target)
                        : H3TestClient.connect(target, new HeaderField("x-limited", limit)));
                yield new Answer(t.status, t.in(), t.out());
            }
        };
    }

    private static String head(String target, String limit) {
        return "CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\n"
                + (limit == null ? "" : "X-Limited: " + limit + "\r\n") + "\r\n";
    }

    private static Answer connect(Socket s, String target, String limit) throws IOException {
        TestSupport.write(s.getOutputStream(), head(target, limit));
        return answer(s);
    }

    private static Answer answer(Socket s) throws IOException {
        String head = TestSupport.readUntil(s.getInputStream(), "\r\n\r\n");
        if (!head.startsWith("HTTP/1.1 ")) throw new IOException("no answer: " + head);
        return new Answer(Integer.parseInt(head.split(" ", 3)[1]), s.getInputStream(), s.getOutputStream());
    }

    private static Answer connect(H2StreamClient client, String target, String limit) throws IOException {
        H2StreamClient.Stream s = client.open(limit == null ? H2StreamClient.connect(target)
                : H2StreamClient.connect(target, "x-limited", limit), false);
        return new Answer(s.status(), s.in(), s.out());
    }

    // ---------------------------------------------------------------------------------------
    // What is looked at
    // ---------------------------------------------------------------------------------------

    private static final String BODY = "downstream duration timeout";

    private long ended() {
        return ((Counter) proxy.getStats().get("http.MicroProxy.downstream_rq_max_duration_reached")).value();
    }

    /** {@code cluster.direct.upstream_<name>}, in which tunnels to agents count too. */
    private long upstream(String name) {
        return ((Counter) proxy.getStats().get("cluster.direct.upstream_" + name)).value();
    }

    /** What sends a limited {@code CONNECT} and reads its answer. */
    @FunctionalInterface
    private interface Sends {
        Answer send() throws Exception;
    }

    /** It is answered {@code 408} at the limit. */
    private void assertEndsAtItsLimit(Sends limited) throws Exception {
        long started = System.nanoTime();
        Answer answer = limited.send();
        long took = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started);
        assertEquals(408, answer.status, "after " + took + " ms");
        assertEquals(BODY, answer.body(BODY.length()));
        assertAtTheLimit(took);
        // (The proxy lets an HTTP/1 client read its 408 before it ends the exchange: this one has.)
        try {
            answer.out.close();
        } catch (IOException e) {
            // an HTTP/3 stream, which the proxy reads no further
        }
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
        assertEquals(1, ended());
        assertEquals(0, ExchangeDeadlinesView.scheduled(proxy));
    }

    /** A tunnel that is open has no timer left, and carries bytes both ways. */
    private void assertOpen(Answer tunnel) throws IOException {
        assertEquals(200, tunnel.status);
        assertEquals(0, ExchangeDeadlinesView.scheduled(proxy), "the tunnel is timed");
        echo(tunnel.in, tunnel.out, "ping");
        assertEquals(0, ended());
    }

    private static void echo(InputStream in, OutputStream out, String text) throws IOException {
        TestSupport.write(out, text);
        assertEquals(text, new String(in.readNBytes(text.length()), StandardCharsets.UTF_8));
    }

    // ---------------------------------------------------------------------------------------
    // Its servers
    // ---------------------------------------------------------------------------------------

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

    private static void echo(Socket s) throws IOException {
        s.getInputStream().transferTo(s.getOutputStream());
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

    /** An HTTP proxy's part: it takes a {@code CONNECT} and opens the tunnel. */
    private static void open(Socket s) throws IOException {
        TestSupport.readUntil(s.getInputStream(), "\r\n\r\n");
        TestSupport.write(s.getOutputStream(), "HTTP/1.1 200 OK\r\n\r\n");
    }

    /** An HTTP proxy that is the echo server behind it itself. */
    private static void openToEcho(Socket s) throws IOException {
        open(s);
        echo(s);
    }

    private static void openToTls(Socket s) throws IOException {
        open(s);
        okOverTls(s);
    }

    private static void socksToEcho(ChainedProxyType type, Socket s) throws IOException {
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
        echo(s);
    }

    // ---------------------------------------------------------------------------------------
    // Each wait, for a client of each protocol
    // ---------------------------------------------------------------------------------------

    /** What a {@code CONNECT} waits for. */
    private enum Wait {
        LOOKUP, PROXY_LOOKUP, PROXY_TLS, PROXY_CONNECT, HTTP2_PROXY_CONNECT, SOCKS4_PROXY, SOCKS5_PROXY,
        /** The second proxy of the route, as the first refused its connection. */
        SECOND_PROXY,
        /** A proxy behind the chained one. */
        PROXY_OF_THE_PROXY,
        SERVER_TLS, SERVER_TLS_THROUGH_A_PROXY
    }

    static Stream<Arguments> waits() {
        return Stream.of(Client.values()).flatMap(c -> Stream.of(Wait.values()).map(w -> Arguments.of(c, w)));
    }

    @ParameterizedTest
    @MethodSource("waits")
    void endsAtItsLimit(Client client, Wait wait) throws Exception {
        String target = "127.0.0.1:81";
        boolean tls = wait == Wait.SERVER_TLS || wait == Wait.SERVER_TLS_THROUGH_A_PROXY;
        HttpProxyServerBootstrap b = tls ? interceptingEagerly() : tunnelling();
        Silent silent = null;
        H2TestOrigin http2 = null;
        CompletableFuture<Void> lookedUp = new CompletableFuture<>();
        switch (wait) {
            case LOOKUP, PROXY_LOOKUP -> {
                TestSupport.RawServer server = closing(TestSupport.rawServer(
                        wait == Wait.LOOKUP ? MaxStreamDurationConnectTest::echo : MaxStreamDurationConnectTest::openToEcho));
                AtomicBoolean slow = new AtomicBoolean(true);
                b.withServerResolver((host, port) -> {
                    if (!slow.getAndSet(false)) return server.address();
                    try {
                        Thread.sleep(OTHERS.toMillis());
                    } catch (InterruptedException e) {
                        lookedUp.complete(null);
                        throw new UnknownHostException("interrupted");
                    }
                    return server.address();
                });
                target = "slow.test:81";
                if (wait == Wait.PROXY_LOOKUP) {
                    b.withChainProxyManager(ChainTestSupport.always(ChainTestSupport.http(
                            InetSocketAddress.createUnresolved("slow.test", server.port()))));
                }
            }
            case PROXY_TLS -> {
                silent = new Silent(s -> openToEcho(tls(s)));
                b.withChainProxyManager(ChainTestSupport.always(
                        ChainTestSupport.encrypted(silent.server.address(), originCa.clientContext())));
            }
            case PROXY_CONNECT -> {
                silent = new Silent(MaxStreamDurationConnectTest::openToEcho);
                b.withChainProxyManager(ChainTestSupport.always(ChainTestSupport.http(silent.server.address())));
            }
            case HTTP2_PROXY_CONNECT -> {
                H2TestOrigin.Options options = new H2TestOrigin.Options();
                options.cleartext = true;
                AtomicBoolean first = new AtomicBoolean(true);
                http2 = closing(new H2TestOrigin(null, options, stream -> {
                    if (!first.getAndSet(false)) stream.respond(200, false);
                }));
                b.withChainProxyManager(ChainTestSupport.always(
                        Http2ChainedProxyTest.chained(http2.address(), true, false, null, null)));
            }
            case SOCKS4_PROXY, SOCKS5_PROXY -> {
                ChainedProxyType type = wait == Wait.SOCKS4_PROXY ? ChainedProxyType.SOCKS4 : ChainedProxyType.SOCKS5;
                silent = new Silent(s -> socksToEcho(type, s));
                b.withChainProxyManager(ChainTestSupport.always(
                        ChainTestSupport.socks(silent.server.address(), type, null, null)));
            }
            case SECOND_PROXY -> {
                Socket refusing = closing(TestSupport.refusingPort());
                silent = new Silent(MaxStreamDurationConnectTest::openToEcho);
                AtomicInteger third = new AtomicInteger();
                TestSupport.RawServer last = closing(TestSupport.rawServer(s -> third.incrementAndGet()));
                closing.add(() -> assertEquals(0, third.get(), "a route was tried after the limit"));
                b.withChainProxyManager(ChainTestSupport.always(
                        ChainTestSupport.http(new InetSocketAddress(TestSupport.LOOPBACK, refusing.getLocalPort())),
                        ChainTestSupport.http(silent.server.address()), ChainTestSupport.http(last.address())));
            }
            case PROXY_OF_THE_PROXY -> {
                silent = new Silent(MaxStreamDurationConnectTest::openToEcho);
                HttpProxyServer between = TestBootstrap.bootstrap().withPort(0).withChainProxyManager(ChainTestSupport.always(
                        ChainTestSupport.http(silent.server.address()))).start();
                closing.add(between::abort);
                b.withChainProxyManager(ChainTestSupport.always(ChainTestSupport.http(between.getListenAddress())));
                // (The one between goes on by itself, until its own timeout.)
                closing.remove(closing.size() - 1);
                closing.addFirst(between::abort);
            }
            case SERVER_TLS -> {
                silent = new Silent(MaxStreamDurationConnectTest::okOverTls);
                target = silent.authority();
            }
            case SERVER_TLS_THROUGH_A_PROXY -> {
                silent = new Silent(MaxStreamDurationConnectTest::open, MaxStreamDurationConnectTest::openToTls);
                target = "localhost:443";
                b.withChainProxyManager(ChainTestSupport.always(ChainTestSupport.http(silent.server.address())));
            }
        }
        start(client, b);
        String to = target;
        assertEndsAtItsLimit(() -> connect(client, to, LIMITED));
        if (wait == Wait.LOOKUP || wait == Wait.PROXY_LOOKUP) lookedUp.get(LATE_MILLIS, TimeUnit.MILLISECONDS);
        if (silent != null && wait != Wait.PROXY_OF_THE_PROXY) silent.assertClosed();
        if (http2 != null) {
            H2TestOrigin origin = http2;
            TestSupport.eventually("the stream is reset", () -> origin.resets.size() == 1);
        }
        // Under no limit, the next gets through: nothing the first held is left taken.
        assertEquals(200, connect(client, to, null).status);
        if (http2 != null) assertEquals(1, http2.accepts.get(), "one connection to the chained proxy");
    }

    @ParameterizedTest
    @EnumSource(Client.class)
    void aTcpConnectNobodyAnswers(Client client) throws Exception {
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
        start(client, tunnelling());
        assertEndsAtItsLimit(() -> connect(client, "127.0.0.1:" + full.getLocalPort(), LIMITED));
    }

    /** The TCP connection of an intercepted {@code CONNECT} is made before its answer, whenever the TLS on it is. */
    @Test
    void anInterceptedOneThatWaitsForItsProxy() throws Exception {
        Silent chained = new Silent(MaxStreamDurationConnectTest::openToTls);
        start(Client.HTTP1, intercepting().withChainProxyManager(ChainTestSupport.always(
                ChainTestSupport.http(chained.server.address()))));
        assertEndsAtItsLimit(() -> connect(Client.HTTP1, "localhost:443", LIMITED));
        chained.assertClosed();
        assertEquals(200, connect(Client.HTTP1, "localhost:443", null).status);
    }

    /** The limit is no failure of the server's, for which a filter would have the session served without one. */
    @Test
    void aSessionThatNeedsNoServer() throws Exception {
        Silent server = new Silent(MaxStreamDurationConnectTest::okOverTls);
        AtomicInteger opened = new AtomicInteger();
        start(Client.HTTP1, interceptingEagerly().plusFiltersSource((request, flow) -> new HttpFilters() {
            @Override
            public HttpObject serverToProxyResponse(HttpObject object) {
                opened.incrementAndGet();
                return object;
            }

            @Override
            public boolean proxyToServerAllowOfflineMitm() {
                return true;
            }
        }));
        assertEndsAtItsLimit(() -> connect(Client.HTTP1, server.authority(), LIMITED));
        assertEquals(0, opened.get(), "a filter saw a 200");
        server.assertClosed();
    }

    @Test
    void aPlaceInThePool() throws Exception {
        CountDownLatch reached = new CountDownLatch(1);
        CountDownLatch go = new CountDownLatch(1);
        TestSupport.RawServer server = closing(TestSupport.rawServer(s -> {
            SSLSocket tls = tls(s);
            TestSupport.readUntil(tls.getInputStream(), "\r\n\r\n");
            reached.countDown();
            go.await();
            TestSupport.write(tls.getOutputStream(), "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
            ok(tls);
        }));
        start(Client.HTTP1, interceptingEagerly().withCircuitBreakers(CircuitBreakers.unlimited())
                .withSharedServerConnectionPool(true).withPoolSharedMitmConnections(true).withMaxConnectionsPerHost(1));
        String target = "localhost:" + server.port();
        Socket first = client();
        TestSupport.write(first.getOutputStream(), "GET https://" + target + "/ HTTP/1.1\r\nHost: " + target + "\r\n\r\n");
        assertTrue(reached.await(LATE_MILLIS, TimeUnit.MILLISECONDS));
        assertEndsAtItsLimit(() -> connect(Client.HTTP1, target, LIMITED));
        assertEquals(0, upstream("cx_pool_overflow"));
        go.countDown();
        assertEquals(200, RawProxyClient.read(first.getInputStream(), false).status());
        // (The connection, and its place, are the first client's until it leaves.)
        first.close();
        assertEquals(200, connect(Client.HTTP1, target, null).status);
    }

    @Test
    void aBackoff() throws Exception {
        try (Socket refusing = TestSupport.refusingPort()) {
            TestSupport.RawServer good = closing(TestSupport.rawServer(MaxStreamDurationConnectTest::openToEcho));
            start(Client.HTTP1, tunnelling().withChainedProxyRetryBackoff(RetryBackoff.fixed(Duration.ofSeconds(20)))
                    .withChainProxyManager(ChainTestSupport.always(
                            ChainTestSupport.http(new InetSocketAddress(TestSupport.LOOPBACK, refusing.getLocalPort())),
                            ChainTestSupport.http(good.address()))));
            assertEndsAtItsLimit(() -> connect(Client.HTTP1, "origin.test:443", LIMITED));
        }
    }

    /** What is throttled, at a byte a second: the {@code CONNECT} to a chained proxy, or its answer. */
    @ParameterizedTest
    @org.junit.jupiter.params.provider.CsvSource({"false, true", "false, false", "true, true"})
    void aThrottledWait(boolean http2, boolean writes) throws Exception {
        TestSupport.RawServer chained = closing(TestSupport.rawServer(http2 ? this::serveHttp2
                : MaxStreamDurationConnectTest::openToEcho));
        start(Client.HTTP1, tunnelling().withThrottling(writes ? 0 : 1, writes ? 1 : 0).withChainProxyManager(
                ChainTestSupport.always(http2 ? Http2ChainedProxyTest.chained(chained.address(), true, false, null, null)
                        : ChainTestSupport.http(chained.address()))));
        long started = System.nanoTime();
        assertEndsAtItsLimit(() -> connect(Client.HTTP1, "origin.test:443", LIMITED));
        assertTrue(TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started) < 5_000);
    }

    /** Serves HTTP/2, {@code 200} to every stream, and waits for the connection's end. */
    private void serveHttp2(Socket s) throws Exception {
        CountDownLatch over = new CountDownLatch(1);
        H2TestOrigin origin = new H2TestOrigin(new H2TestOrigin.Options(), stream -> stream.respond(200, true));
        origin.serve(new Socket() {
            @Override
            public InputStream getInputStream() throws IOException {
                return s.getInputStream();
            }

            @Override
            public OutputStream getOutputStream() throws IOException {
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

    /** Another request's throttled bytes have the writer of the shared connection to the chained proxy. */
    @Test
    void aTurnToWriteOnASharedConnection() throws Exception {
        H2TestOrigin.Options options = new H2TestOrigin.Options();
        options.cleartext = true;
        CountDownLatch uploading = new CountDownLatch(1);
        H2TestOrigin chained = closing(new H2TestOrigin(null, options, stream -> {
            uploading.countDown();
            stream.readBody();
        }));
        start(Client.HTTP1, tunnelling().withCircuitBreakers(CircuitBreakers.unlimited())
                .withChainProxyManager(ChainTestSupport.always(
                        Http2ChainedProxyTest.chained(chained.address(), true, false, null, null))));
        Socket upload = client();
        TestSupport.write(upload.getOutputStream(), "POST http://origin.test/ HTTP/1.1\r\nHost: origin.test\r\n"
                + "Content-Length: 100000\r\n\r\n");
        assertTrue(uploading.await(LATE_MILLIS, TimeUnit.MILLISECONDS));
        // (A piece of the body takes 16 seconds from here on.)
        proxy.setThrottle(0, 500);
        upload.getOutputStream().write(new byte[60_000]);
        TestSupport.eventually("the writer is taken", () -> Http2Probe.writerTaken(proxy));
        assertEndsAtItsLimit(() -> connect(Client.HTTP1, "origin.test:443", LIMITED));
        assertTrue(Http2Probe.writerTaken(proxy), "the writer was free meanwhile");
    }

    private HttpProxyServerBootstrap sharingHttp2() {
        return interceptingEagerly().withCircuitBreakers(CircuitBreakers.unlimited()).withHttp2Upstream(true)
                .withSharedServerConnectionPool(true).withPoolSharedMitmConnections(true);
    }

    /** Another request makes the connection the session would share: this one ends, and that one's goes on. */
    @Test
    void anHttp2ConnectionAnotherRequestIsMaking() throws Exception {
        CountDownLatch reached = new CountDownLatch(1);
        CountDownLatch go = new CountDownLatch(1);
        AtomicInteger connections = new AtomicInteger();
        TestSupport.RawServer server = closing(TestSupport.rawServer(s -> {
            connections.incrementAndGet();
            reached.countDown();
            go.await();
            serveHttp2(tls(s, "h2"));
        }));
        start(Client.HTTP1, sharingHttp2());
        String target = "localhost:" + server.port();
        Socket making = client();
        TestSupport.write(making.getOutputStream(), "GET https://" + target + "/ HTTP/1.1\r\nHost: " + target + "\r\n\r\n");
        assertTrue(reached.await(LATE_MILLIS, TimeUnit.MILLISECONDS));
        assertEndsAtItsLimit(() -> connect(Client.HTTP1, target, LIMITED));
        assertEquals(1, connections.get(), "it made a connection of its own after its limit");
        assertEquals(0, upstream("cx_pool_overflow"));
        go.countDown();
        assertEquals(200, RawProxyClient.read(making.getInputStream(), false).status());
    }

    /** The server chose HTTP/2 for the session, and never sends its SETTINGS, or has the proxy's throttled. */
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void theSettingsOfAnHttp2Server(boolean throttled) throws Exception {
        AtomicInteger connections = new AtomicInteger();
        Silent server = new Silent(s -> {
            connections.incrementAndGet();
            tls(s, "h2");
        }, s -> serveHttp2(tls(s, "h2")));
        start(Client.HTTP1, sharingHttp2());
        // (What TLS writes is not under it: the preface and SETTINGS are.)
        if (throttled) proxy.setThrottle(0, 1);
        long started = System.nanoTime();
        assertEndsAtItsLimit(() -> connect(Client.HTTP1, "localhost:" + server.server.port(), LIMITED));
        assertTrue(TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started) < 5_000);
        server.assertClosed();
    }

    // ---------------------------------------------------------------------------------------
    // The answer ends the limit
    // ---------------------------------------------------------------------------------------

    static Stream<Arguments> tunnels() {
        return Stream.of(Client.values()).flatMap(c -> Stream.of(false, true).map(m -> Arguments.of(c, m)));
    }

    /** No timer is left once the {@code 200} is there, though an intercepted session has yet to begin. */
    @ParameterizedTest
    @MethodSource("tunnels")
    void theTunnelIsNotTimed(Client client, boolean intercepted) throws Exception {
        TestSupport.RawServer server = closing(TestSupport.rawServer(
                intercepted ? MaxStreamDurationConnectTest::okOverTls : MaxStreamDurationConnectTest::echo));
        start(client, (intercepted ? intercepting() : tunnelling()));
        String target = "localhost:" + server.port();
        Answer tunnel = connect(client, target, "5000");
        if (!intercepted) {
            assertOpen(tunnel);
            return;
        }
        assertEquals(200, tunnel.status);
        assertEquals(0, ExchangeDeadlinesView.scheduled(proxy), "the session is timed");
        SSLSocket session = RawProxyClient.tls(socket(tunnel), proxyCa.clientContext(), "localhost", server.port());
        assertEquals(200, RawProxyClient.exchange(session, "GET / HTTP/1.1\r\nHost: " + target + "\r\n\r\n").status());
    }

    /** A tunnel's streams as a socket, for TLS over it. */
    private static Socket socket(Answer tunnel) {
        return new Socket() {
            @Override
            public InputStream getInputStream() {
                return tunnel.in;
            }

            @Override
            public OutputStream getOutputStream() {
                return tunnel.out;
            }

            @Override
            public boolean isConnected() {
                return true;
            }

            @Override
            public void setSoTimeout(int timeout) {}

            @Override
            public void setTcpNoDelay(boolean on) {}
        };
    }

    /** The limit has passed when the tunnel's first bytes come, or a session's ClientHello: they are served. */
    @ParameterizedTest
    @MethodSource("tunnels")
    void aTunnelUsedAfterTheLimit(Client client, boolean intercepted) throws Exception {
        TestSupport.RawServer server = closing(TestSupport.rawServer(
                intercepted ? MaxStreamDurationConnectTest::okOverTls : MaxStreamDurationConnectTest::echo));
        start(client, (intercepted ? intercepting() : tunnelling()));
        String target = "localhost:" + server.port();
        long started = System.nanoTime();
        Answer tunnel = connect(client, target, "1000");
        assertEquals(200, tunnel.status);
        TestSupport.eventually("the limit has passed", () -> System.nanoTime() - started > TimeUnit.MILLISECONDS.toNanos(1100));
        if (intercepted) {
            SSLSocket session = RawProxyClient.tls(socket(tunnel), proxyCa.clientContext(), "localhost", server.port());
            assertEquals(200, RawProxyClient.exchange(session, "GET / HTTP/1.1\r\nHost: " + target + "\r\n\r\n").status());
        } else {
            echo(tunnel.in, tunnel.out, "ping");
        }
        assertEquals(0, ended());
    }

    /** After the {@code 200}, TLS with the server has its own timeout: the session's request gets {@code 502} then. */
    @Test
    void theServersTlsAfterTheAnswer() throws Exception {
        Silent server = new Silent(MaxStreamDurationConnectTest::okOverTls);
        start(Client.HTTP1, intercepting().withTlsHandshakeTimeout(Duration.ofMillis(3 * LIMIT_MILLIS)));
        Socket client = client();
        assertEquals(200, connect(client, server.authority(), LIMITED).status);
        SSLSocket session = RawProxyClient.tls(client, proxyCa.clientContext(), "127.0.0.1", server.server.port());
        assertEquals(502, RawProxyClient.exchange(session, "GET / HTTP/1.1\r\nHost: " + server.authority() + "\r\n\r\n").status());
        assertEquals(0, ended());
    }

    /**
     * The limit comes while a filter looks at the {@code 200}, before the client has it: it gets the
     * {@code 408} alone, though the timer has yet to run, and the connection made is closed.
     */
    @ParameterizedTest
    @MethodSource("tunnels")
    void anAnswerThatIsTooLate(Client client, boolean intercepted) throws Exception {
        Silent server = new Silent(MaxStreamDurationConnectTest::echo);
        start(client, (intercepted ? intercepting() : tunnelling()).plusFiltersSource((request, flow) -> new HttpFilters() {
            @Override
            public HttpObject proxyToClientResponse(HttpObject object) {
                if (object instanceof HttpResponse r && r.status().code() == 200 && request.headers().contains("X-Limited")) {
                    outlastTheLimit();
                }
                return object;
            }
        }));
        CountDownLatch release = new CountDownLatch(1);
        ExchangeDeadlinesView.hold(proxy, release);
        try {
            long started = System.nanoTime();
            Answer answer = connect(client, server.authority(), LIMITED);
            assertEquals(408, answer.status);
            assertEquals(BODY, answer.body(BODY.length()));
            assertAtTheLimit(TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started));
        } finally {
            release.countDown();
        }
        server.assertClosed();
        TestSupport.eventually("no timer is left", () -> ExchangeDeadlinesView.scheduled(proxy) == 0);
        assertRecord();
        assertEquals(200, connect(client, server.authority(), null).status);
    }

    /** A filter's own answer ends the limit before it is written, as the {@code 200} does: no timer may cut it. */
    @ParameterizedTest
    @EnumSource(Client.class)
    void aFiltersAnswer(Client client) throws Exception {
        List<Integer> timers = new java.util.concurrent.CopyOnWriteArrayList<>();
        start(client, refusing(() -> {}).plusActivityTracker(new ActivityTrackerAdapter() {
            @Override
            public void responseSentToClient(FlowContext flow, HttpResponse response) {
                timers.add(ExchangeDeadlinesView.scheduled(proxy));
            }
        }));
        Answer answer = connect(client, "origin.test:443", "20000");
        assertEquals(403, answer.status);
        flows.await("its record", x -> x.responseCode() == 403);
        assertEquals(List.of(0), timers);
    }

    /** One it gives after the limit is too late, whatever the client speaks. */
    @ParameterizedTest
    @EnumSource(Client.class)
    void aFiltersAnswerThatIsTooLate(Client client) throws Exception {
        start(client, refusing(MaxStreamDurationConnectTest::outlastTheLimit));
        assertEndsAtItsLimit(() -> connect(client, "origin.test:443", LIMITED));
    }

    @ParameterizedTest
    @ValueSource(ints = {4, 5})
    void aFiltersAnswerToASocksClientThatIsTooLate(int version) throws Exception {
        start(Client.HTTP1, refusing(MaxStreamDurationConnectTest::outlastTheLimit).withSocksServer(true));
        limitNext.set(true);
        assertEquals(version == 4 ? 0x5b : 0x06, socks(closing(new SocksClient(proxy)), version, "origin.test", 443));
        assertRecord();
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void aFiltersRefusalOfAConnectionThatIsTooLate(boolean transparent) throws Exception {
        HttpProxyServerBootstrap b = refusing(MaxStreamDurationConnectTest::outlastTheLimit);
        start(Client.HTTP1, transparent ? b.withTransparent(true) : b.withReverseProxy("tcp://127.0.0.1:81"));
        limitNext.set(true);
        sendAndSeeItClosed(transparent);
        FlowRecord r = flows.await("its record", x -> true);
        assertEquals(Set.of(ResponseFlag.DURATION_TIMEOUT), Set.copyOf(r.responseFlags()));
        assertEquals("max_duration_timeout", r.responseCodeDetails());
        assertEquals(1, ended());
    }

    /** A proxy whose filters answer each {@code CONNECT} {@code 403}, after {@code before}. */
    private HttpProxyServerBootstrap refusing(Runnable before) {
        return tunnelling().plusFiltersSource((request, flow) -> new HttpFilters() {
            @Override
            public HttpResponse proxyToServerRequest(HttpObject object) {
                before.run();
                org.microproxy.http.DefaultFullHttpResponse refusal = new org.microproxy.http.DefaultFullHttpResponse(
                        org.microproxy.http.HttpVersion.HTTP_1_1, org.microproxy.http.HttpResponseStatus.FORBIDDEN);
                refusal.headers().set("Content-Length", "0");
                return refusal;
            }
        });
    }

    private static void outlastTheLimit() {
        try {
            Thread.sleep(LIMIT_MILLIS + 100);
        } catch (InterruptedException e) {
            throw new AssertionError(e);
        }
    }

    // ---------------------------------------------------------------------------------------
    // A client that does not wait for its answer
    // ---------------------------------------------------------------------------------------

    @Test
    void bytesRightAfterTheConnect() throws Exception {
        Silent chained = new Silent(MaxStreamDurationConnectTest::openToEcho);
        start(Client.HTTP1, tunnelling().withChainProxyManager(ChainTestSupport.always(
                ChainTestSupport.http(chained.server.address()))));
        String early = "early".repeat(10_000);
        Socket refused = client();
        TestSupport.write(refused.getOutputStream(), head("origin.test:443", LIMITED) + early);
        Answer answer = answer(refused);
        assertEquals(408, answer.status);
        assertEquals(BODY, answer.body(BODY.length()));
        assertEquals(-1, answer.in.read(), "nothing after the 408");
        assertRecord();
        Socket client = client();
        TestSupport.write(client.getOutputStream(), head("origin.test:443", "20000") + early);
        Answer tunnel = answer(client);
        assertEquals(200, tunnel.status);
        assertEquals(early, tunnel.body(early.length()));
        assertEquals(0, ExchangeDeadlinesView.scheduled(proxy));
    }

    /** One that leaves meanwhile holds nothing past the limit. */
    @ParameterizedTest
    @EnumSource(value = Client.class, names = {"HTTP1", "HTTP2"})
    void aClientThatLeaves(Client client) throws Exception {
        Silent chained = new Silent(MaxStreamDurationConnectTest::openToEcho);
        start(client, tunnelling().withChainProxyManager(ChainTestSupport.always(
                ChainTestSupport.http(chained.server.address()))));
        if (client == Client.HTTP1) {
            Socket s = client();
            TestSupport.write(s.getOutputStream(), head("origin.test:443", LIMITED));
            assertTrue(chained.reached.await(LATE_MILLIS, TimeUnit.MILLISECONDS));
            s.close();
        } else {
            H2StreamClient h2 = closing(H2StreamClient.cleartext(proxy.getListenAddress(), "unused:1"));
            H2StreamClient.Stream s = h2.open(H2StreamClient.connect("origin.test:443", "x-limited", LIMITED), false);
            assertTrue(chained.reached.await(LATE_MILLIS, TimeUnit.MILLISECONDS));
            s.reset(io.github.mahmoudimus.http2.ErrorCode.CANCEL);
        }
        chained.assertClosed();
        TestSupport.eventually("its record", () -> flows.records.size() == 1);
        assertEquals(200, connect(client, "origin.test:443", null).status);
        assertEquals(0, ExchangeDeadlinesView.scheduled(proxy));
    }

    /** A client whose connection has gone before the first connection is made: none is. */
    @ParameterizedTest
    @EnumSource(Client.class)
    void aClientThatHasGoneIsConnectedNowhere(Client client) throws Exception {
        AtomicInteger connections = new AtomicInteger();
        TestSupport.RawServer server = closing(TestSupport.rawServer(s -> {
            connections.incrementAndGet();
            echo(s);
        }));
        start(client, tunnelling());
        CountDownLatch go = holdTheNext();
        Thread.ofVirtual().start(() -> {
            try {
                connect(client, "127.0.0.1:" + server.port(), null);
            } catch (IOException | RuntimeException closed) {
                // as it is to be
            }
        });
        assertTrue(held.await(LATE_MILLIS, TimeUnit.MILLISECONDS));
        ClientWatchProbe.closeClients(proxy);
        go.countDown();
        assertEquals(0, flows.await(FlowRecord.Kind.TUNNEL).responseCode());
        assertEquals(0, connections.get());
        assertEquals(0, upstream("cx_total"));
    }

    /** An HTTP/2 client of a relay has reset its stream, which the proxy has read: the agent gets no stream for it. */
    @Test
    void aRelaysClientThatHasGone() throws Exception {
        AtomicInteger connections = new AtomicInteger();
        TestSupport.RawServer server = closing(TestSupport.rawServer(s -> {
            connections.incrementAndGet();
            echo(s);
        }));
        AtomicInteger asked = new AtomicInteger();
        agent(server.port(), b -> b.withFiltersSource((request, flow) -> {
            asked.incrementAndGet();
            return null;
        }));
        H2StreamClient h2 = closing(H2StreamClient.tls(proxy.getListenAddress(), originCa.clientContext(), "localhost"));
        CountDownLatch go = holdTheNext();
        H2StreamClient.Stream gone = h2.open(H2StreamClient.connect("nb:" + server.port()), false);
        assertTrue(held.await(LATE_MILLIS, TimeUnit.MILLISECONDS));
        gone.reset(io.github.mahmoudimus.http2.ErrorCode.CANCEL);
        // (The answer to a later stream: the reset has been read.)
        assertEquals(200, connect(h2, "nb:" + server.port(), null).status);
        go.countDown();
        FlowRecord r = flows.await("its record", x -> x.responseCode() == 0);
        assertEquals(Set.of(ResponseFlag.DOWNSTREAM_REMOTE_RESET), Set.copyOf(r.responseFlags()));
        assertEquals(200, connect(h2, "nb:" + server.port(), null).status);
        assertEquals(2, asked.get());
        // (The server counts a connection once it takes it, which may be after the 200.)
        TestSupport.eventually("both are at the server", () -> connections.get() == 2);
    }

    private final CountDownLatch held = new CountDownLatch(1);

    /** Has the next request held once it is routed, which counts {@link #held} down, until the latch returned opens. */
    private CountDownLatch holdTheNext() {
        CountDownLatch go = new CountDownLatch(1);
        AtomicBoolean next = new AtomicBoolean(true);
        beforeConnecting = () -> {
            if (!next.getAndSet(false)) return;
            held.countDown();
            try {
                go.await();
            } catch (InterruptedException e) {
                throw new AssertionError(e);
            }
        };
        return go;
    }

    // ---------------------------------------------------------------------------------------
    // Clients without a CONNECT of their own
    // ---------------------------------------------------------------------------------------

    private int socks(SocksClient client, int version, String host, int port) throws IOException {
        return version == 4 ? client.socks4(SocksClient.CONNECT, host, port, "") : client.open(host, port);
    }

    /** A SOCKS client gets what it does at a connect timeout. */
    @ParameterizedTest
    @ValueSource(ints = {4, 5})
    void aSocksClient(int version) throws Exception {
        Silent chained = new Silent(MaxStreamDurationConnectTest::openToEcho);
        start(Client.HTTP1, tunnelling().withSocksServer(true).withChainProxyManager(ChainTestSupport.always(
                ChainTestSupport.http(chained.server.address()))));
        limitNext.set(true);
        SocksClient limited = closing(new SocksClient(proxy));
        long started = System.nanoTime();
        assertEquals(version == 4 ? 0x5b : 0x06, socks(limited, version, "origin.test", 443));
        assertAtTheLimit(TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started));
        assertEquals(-1, limited.in.read());
        assertRecord();
        assertEquals(FlowRecord.Kind.SOCKS, flows.records.getFirst().kind());
        chained.assertClosed();
        SocksClient next = closing(new SocksClient(proxy));
        assertEquals(version == 4 ? 0x5a : 0, socks(next, version, "origin.test", 443));
        echo(next.in, next.out, "ping");
    }

    /** Its tunnel is under no limit once it has its reply, whatever it turns out to carry. */
    @Test
    void aSocksTunnelIsNotTimed() throws Exception {
        TestSupport.RawServer server = closing(TestSupport.rawServer(MaxStreamDurationConnectTest::echo));
        start(Client.HTTP1, tunnelling().withSocksServer(true).withMaxStreamDuration(OTHERS));
        SocksClient client = closing(new SocksClient(proxy));
        assertEquals(0, socks(client, 5, "127.0.0.1", server.port()));
        assertEquals(0, ExchangeDeadlinesView.scheduled(proxy));
        echo(client.in, client.out, "ping");
    }

    /** A connection redirected to the proxy, or one to a {@code tcp://} upstream, has no answer: it closes. */
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void aConnectionThatAsksForNothing(boolean transparent) throws Exception {
        Silent chained = new Silent(MaxStreamDurationConnectTest::openToEcho);
        HttpProxyServerBootstrap b = tunnelling().withChainProxyManager(ChainTestSupport.always(
                ChainTestSupport.http(chained.server.address())));
        start(Client.HTTP1, transparent ? b.withTransparent(true) : b.withReverseProxy("tcp://127.0.0.1:81"));
        limitNext.set(true);
        long started = System.nanoTime();
        sendAndSeeItClosed(transparent);
        assertAtTheLimit(TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started));
        FlowRecord r = flows.await("its record", x -> true);
        assertEquals(Set.of(ResponseFlag.DURATION_TIMEOUT), Set.copyOf(r.responseFlags()));
        assertEquals("max_duration_timeout", r.responseCodeDetails());
        assertEquals(1, ended());
        chained.assertClosed();
        // The next is relayed, with no timer left.
        if (!transparent) {
            Socket next = client();
            echo(next.getInputStream(), next.getOutputStream(), "ping");
            assertEquals(0, ExchangeDeadlinesView.scheduled(proxy));
        }
    }

    /** Sends a ClientHello, or a byte, on a connection that the proxy then closes. */
    private void sendAndSeeItClosed(boolean transparent) throws IOException {
        Socket client = client();
        if (transparent) {
            try {
                RawProxyClient.tls(client, originCa.clientContext(), "origin.test", 443);
                throw new AssertionError("a handshake with nobody");
            } catch (IOException closed) {
                // as it is to be
            }
        } else {
            client.getOutputStream().write('x');
            assertClosed(client);
        }
    }

    private static void assertClosed(Socket s) throws IOException {
        try {
            assertEquals(-1, s.getInputStream().read());
        } catch (java.net.SocketException reset) {
            // closed all the same
        }
    }

    // ---------------------------------------------------------------------------------------
    // Forwarded to the proxy a session is with, and through a relay
    // ---------------------------------------------------------------------------------------

    /** How the client's own proxy, which it reaches through this one, is spoken to. */
    private enum Forwarded { PLAIN, HTTP1, HTTP2, HTTP2_CLIENT }

    /** The client's session with its proxy, as what sends a {@code CONNECT} in it. */
    private Sends session(Forwarded way, int port, String limit) throws IOException {
        String target = "localhost:" + port;
        if (way == Forwarded.HTTP2_CLIENT) {
            H2StreamClient h2 = closing(H2StreamClient.intercepted(proxy.getListenAddress(), target, proxyCa.clientContext()));
            return () -> connect(h2, "origin.test:443", limit);
        }
        Socket client = client();
        assertEquals(200, connect(client, target, null).status);
        Socket session = way == Forwarded.PLAIN ? client
                : RawProxyClient.tls(client, proxyCa.clientContext(), "localhost", port);
        return () -> connect(session, "origin.test:443", limit);
    }

    /** The client's proxy: the first {@code CONNECT} to it is never answered, unless {@code answers}. */
    private int clientsProxy(Forwarded way, boolean answers, CountDownLatch over) throws Exception {
        if (way == Forwarded.HTTP2 || way == Forwarded.HTTP2_CLIENT) {
            H2TestOrigin origin = closing(new H2TestOrigin(originTls, stream -> {
                if (answers) stream.respond(200, false);
            }));
            closing.add(() -> assertTrue(answers || !origin.resets.isEmpty(), "the stream was not reset"));
            over.countDown();
            return origin.port();
        }
        return closing(TestSupport.rawServer(s -> {
            Socket session = way == Forwarded.PLAIN ? s : tls(s);
            TestSupport.readUntil(session.getInputStream(), "\r\n\r\n");
            if (answers) TestSupport.write(session.getOutputStream(), "HTTP/1.1 200 OK\r\n\r\n");
            try {
                session.getInputStream().readAllBytes();
            } catch (IOException closed) {
                // all the same
            }
            over.countDown();
        })).port();
    }

    private HttpProxyServerBootstrap forwarding() {
        return intercepting().withCircuitBreakers(CircuitBreakers.unlimited()).withHttp2Upstream(true)
                .withSharedServerConnectionPool(true).withPoolSharedMitmConnections(true);
    }

    @ParameterizedTest
    @EnumSource(Forwarded.class)
    void forwardedToTheProxyASessionIsWith(Forwarded way) throws Exception {
        CountDownLatch over = new CountDownLatch(1);
        int port = clientsProxy(way, false, over);
        start(Client.HTTP1, forwarding());
        Sends limited = session(way, port, LIMITED);
        assertEndsAtItsLimit(limited);
        assertTrue(over.await(LATE_MILLIS, TimeUnit.MILLISECONDS), "the connection to the client's proxy was not closed");
    }

    /** The answer of the client's proxy ends the limit too, or comes too late for it. */
    @ParameterizedTest
    @EnumSource(Forwarded.class)
    void forwardedAndAnswered(Forwarded way) throws Exception {
        int port = clientsProxy(way, true, new CountDownLatch(1));
        AtomicBoolean slow = new AtomicBoolean();
        start(Client.HTTP1, forwarding().plusFiltersSource((request, flow) -> new HttpFilters() {
            @Override
            public HttpObject proxyToClientResponse(HttpObject object) {
                if (object instanceof HttpResponse r && r.status().code() == 200 && slow.get()) {
                    outlastTheLimit();
                }
                return object;
            }
        }));
        assertEquals(200, session(way, port, "20000").send().status);
        assertEquals(0, ExchangeDeadlinesView.scheduled(proxy));
        Sends late = session(way, port, LIMITED);
        slow.set(true);
        assertEndsAtItsLimit(late);
    }

    /**
     * The limit comes once the client's proxy has opened the tunnel, before it is the client's: a
     * tracker takes its time over the {@code 200}, and the timer closes the connection meanwhile.
     */
    @ParameterizedTest
    @EnumSource(Forwarded.class)
    void forwardedAndOpenedTooLate(Forwarded way) throws Exception {
        int port = clientsProxy(way, true, new CountDownLatch(1));
        AtomicBoolean slow = new AtomicBoolean();
        start(Client.HTTP1, forwarding().plusActivityTracker(new ActivityTrackerAdapter() {
            @Override
            public void responseReceivedFromServer(FullFlowContext flow, HttpResponse response) {
                if (!slow.get()) return;
                TestSupport.eventually("the timer has run", () -> ExchangeDeadlinesView.scheduled(proxy) == 0);
                try {
                    Thread.sleep(100);
                } catch (InterruptedException e) {
                    throw new AssertionError(e);
                }
            }
        }));
        Sends late = session(way, port, LIMITED);
        slow.set(true);
        assertEndsAtItsLimit(late);
    }

    /** The session's connection has gone: the one made for the {@code CONNECT} starts HTTP/2, throttled to a byte a second. */
    @Test
    void forwardedOnAnHttp2ConnectionOfItsOwn() throws Exception {
        java.util.concurrent.BlockingQueue<Socket> connections = new java.util.concurrent.LinkedBlockingQueue<>();
        TestSupport.RawServer clientsProxy = closing(TestSupport.rawServer(s -> {
            connections.add(s);
            serveHttp2(tls(s, "h2"));
        }));
        start(Client.HTTP1, forwarding());
        String target = "localhost:" + clientsProxy.port();
        Socket client = client();
        assertEquals(200, connect(client, target, null).status);
        SSLSocket session = RawProxyClient.tls(client, proxyCa.clientContext(), "localhost", clientsProxy.port());
        assertEquals(200, RawProxyClient.exchange(session, "GET / HTTP/1.1\r\nHost: " + target + "\r\n\r\n").status());
        connections.take().close();
        TestSupport.eventually("the proxy has seen it", () -> Http2Probe.connections(proxy) == 0);
        proxy.setThrottle(0, 1);
        long started = System.nanoTime();
        assertEndsAtItsLimit(() -> connect(session, "origin.test:443", LIMITED));
        assertTrue(TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started) < 5_000);
        assertEquals(1, connections.size());
    }

    private HttpProxyServer agent(int tcpPort, java.util.function.UnaryOperator<HttpProxyServerBootstrap> more) {
        proxy = tunnelling().withCircuitBreakers(CircuitBreakers.unlimited())
                .withRelay(RelayOptions.builder().authenticator(TunnelTokens.parse("nb=t0ken", "test")).defaultBackend("nb")
                        .sameListener(true).build())
                .withSslContextSource(() -> originTls).start();
        HttpProxyServer agent = more.apply(TestBootstrap.bootstrap().withAgent(AgentOptions.builder()
                        .relay(java.net.URI.create("https://localhost:" + proxy.getListenAddress().getPort())).backend("nb")
                        .target(ReverseProxyMode.parse("http://127.0.0.1:9")).token(() -> "t0ken")
                        .trust(originCa.clientContext()).connections(1).tcpPorts(Set.of(tcpPort)).build())
                .withConnectTimeout((int) OTHERS.toMillis()).withIdleConnectionTimeout(OTHERS)).start();
        closing.add(agent::abort);
        TestSupport.eventually("the tunnel", () -> TunnelProbe.agents(proxy, "nb") == 1);
        return agent;
    }

    private Socket overTls() throws IOException {
        return RawProxyClient.tls(client(), originCa.clientContext(), "localhost", proxy.getListenAddress().getPort());
    }

    /** What a relay's {@code CONNECT} waits for: room for a stream on the tunnel, or its agent's answer. */
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void onARelaysTunnel(boolean full) throws Exception {
        TestSupport.RawServer server = closing(TestSupport.rawServer(MaxStreamDurationConnectTest::echo));
        CountDownLatch go = new CountDownLatch(1);
        AtomicBoolean first = new AtomicBoolean(!full);
        closing.add(go::countDown);
        agent(server.port(), b -> b.withHttp2Options(Http2Options.builder().maxConcurrentStreams(full ? 1 : 10).build())
                .withFiltersSource((request, flow) -> new HttpFilters() {
                    @Override
                    public HttpResponse proxyToServerRequest(HttpObject object) {
                        if (!first.getAndSet(false)) return null;
                        try {
                            go.await();
                        } catch (InterruptedException e) {
                            throw new AssertionError(e);
                        }
                        return null;
                    }
                }));
        String target = "nb:" + server.port();
        Answer open = null;
        if (full) {
            open = connect(overTls(), target, "20000");
            assertOpen(open);
        }
        assertEndsAtItsLimit(() -> connect(overTls(), target, LIMITED));
        assertEquals(0, upstream("cx_pool_overflow"));
        go.countDown();
        if (full) {
            echo(open.in, open.out, "pong");
        } else {
            assertEquals(200, connect(overTls(), target, null).status);
        }
    }

    /** Another has the writer of the tunnel: the {@code CONNECT} waits for its turn no longer than its limit. */
    @Test
    void aTurnToWriteOnARelaysTunnel() throws Exception {
        TestSupport.RawServer server = closing(TestSupport.rawServer(MaxStreamDurationConnectTest::echo));
        agent(server.port(), b -> b);
        Socket client = overTls();
        CountDownLatch release = new CountDownLatch(1);
        closing.add(release::countDown);
        TunnelProbe.takeWriter(proxy, "nb", release);
        long started = System.nanoTime();
        assertEndsAtItsLimit(() -> connect(client, "nb:" + server.port(), LIMITED));
        assertTrue(TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started) < 5_000);
        assertEquals(0, upstream("rq_retry"));
        release.countDown();
        assertEquals(200, connect(overTls(), "nb:" + server.port(), null).status);
    }

    /** The agent's own limit: its {@code 408} reaches the relay's client as any refusal of the agent's does. */
    @Test
    void anAgentsOwnLimit() throws Exception {
        ServerSocket full = closing(new ServerSocket(0, 1, TestSupport.LOOPBACK));
        CountDownLatch go = new CountDownLatch(1);
        closing.add(go::countDown);
        HttpProxyServer agent = agent(full.getLocalPort(), b -> b.withMetrics(true)
                .withMaxStreamDuration(Duration.ofMillis(LIMIT_MILLIS)).withServerResolver((host, port) -> {
                    try {
                        go.await();
                    } catch (InterruptedException e) {
                        throw new UnknownHostException("interrupted");
                    }
                    return new InetSocketAddress(TestSupport.LOOPBACK, port);
                }));
        assertEquals(408, connect(overTls(), "nb:" + full.getLocalPort(), null).status);
        assertEquals(1, ((Counter) agent.getStats().get("http.MicroProxy.downstream_rq_max_duration_reached")).value());
        assertEquals(0, ended());
    }

    // ---------------------------------------------------------------------------------------
    // Upgrades, which were under it
    // ---------------------------------------------------------------------------------------

    /** CONNECT-UDP: its set-up is the name lookup. */
    @ParameterizedTest
    @EnumSource(Client.class)
    void connectUdp(Client client) throws Exception {
        Http3MasqueTest.UdpEcho server = closing(new Http3MasqueTest.UdpEcho());
        AtomicBoolean slow = new AtomicBoolean(true);
        start(client, tunnelling().withConnectUdp(true).withServerResolver((host, port) -> {
            if (slow.getAndSet(false)) {
                try {
                    Thread.sleep(OTHERS.toMillis());
                } catch (InterruptedException e) {
                    throw new UnknownHostException("interrupted");
                }
            }
            return new InetSocketAddress(TestSupport.LOOPBACK, port);
        }));
        String path = "/.well-known/masque/udp/slow.test/" + server.port() + "/";
        assertEndsAtItsLimit(() -> udp(client, path, LIMITED));
        assertEquals(client == Client.HTTP1 ? 101 : 200, udp(client, path, "20000").status);
        TestSupport.eventually("the flow is not timed", () -> ExchangeDeadlinesView.scheduled(proxy) == 0);
        assertEquals(1, ended());
    }

    private Answer udp(Client client, String path, String limit) throws IOException {
        return switch (client) {
            case HTTP1 -> {
                Socket s = client();
                TestSupport.write(s.getOutputStream(), "GET " + path + " HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\n"
                        + "Upgrade: connect-udp\r\nCapsule-Protocol: ?1\r\nX-Limited: " + limit + "\r\n\r\n");
                yield answer(s);
            }
            case HTTP2 -> {
                H2StreamClient h2 = closing(H2StreamClient.cleartext(proxy.getListenAddress(), "localhost"));
                H2StreamClient.Stream s = h2.open(h2.connectUdp(path, "x-limited", limit), false);
                yield new Answer(s.status(), s.in(), s.out());
            }
            case HTTP3 -> {
                H3TestClient.Tunnel t = http3().open(H3TestClient.extendedConnect("connect-udp", "https", "localhost", path,
                        new HeaderField("capsule-protocol", "?1"), new HeaderField("x-limited", limit)));
                yield new Answer(t.status, t.in(), t.out());
            }
        };
    }

    /** A WebSocket's extended {@code CONNECT} over HTTP/3 (that over HTTP/2: {@link MaxStreamDurationTest}). */
    @Test
    void aWebSocketOverHttp3() throws Exception {
        Silent server = new Silent(MaxStreamDurationConnectTest::ok);
        start(Client.HTTP3, tunnelling().withReverseProxy("http://" + server.authority()));
        assertEndsAtItsLimit(() -> {
            H3TestClient.Tunnel t = http3().open(H3TestClient.extendedConnect("websocket", "https", "localhost", "/ws",
                    new HeaderField("sec-websocket-version", "13"), new HeaderField("x-limited", LIMITED)));
            return new Answer(t.status, t.in(), t.out());
        });
        server.assertClosed();
    }

    // ---------------------------------------------------------------------------------------
    // Which limit counts
    // ---------------------------------------------------------------------------------------

    /** The policy's, unless a filter has its own, zero for none; and any timeout that is sooner. */
    @Test
    void theSoonerOneCounts() throws Exception {
        Silent chained = new Silent(MaxStreamDurationConnectTest::openToEcho);
        start(Client.HTTP1, tunnelling().withIdleConnectionTimeout(Duration.ofMillis(3 * LIMIT_MILLIS))
                .onHttp1(p -> p.maxStreamDuration(Duration.ofMillis(LIMIT_MILLIS)))
                .withChainProxyManager(ChainTestSupport.always(ChainTestSupport.http(chained.server.address()))));
        // No limit: the idle timeout ends the wait for the proxy's answer.
        assertEquals(502, connect(Client.HTTP1, "origin.test:443", "0").status);
        assertEquals(0, ended());
        chained.assertClosed();
        proxy.abort();
        flows.records.clear();

        Silent again = new Silent(MaxStreamDurationConnectTest::openToEcho);
        start(Client.HTTP1, tunnelling().onHttp1(p -> p.maxStreamDuration(Duration.ofMillis(LIMIT_MILLIS)))
                .withChainProxyManager(ChainTestSupport.always(ChainTestSupport.http(again.server.address()))));
        assertEndsAtItsLimit(() -> connect(Client.HTTP1, "origin.test:443", null));
        again.assertClosed();
    }
}

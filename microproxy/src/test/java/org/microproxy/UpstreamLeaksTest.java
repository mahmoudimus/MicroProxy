package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.mahmoudimus.http2.HeaderField;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.microproxy.http.DefaultFullHttpResponse;
import org.microproxy.http.HttpObject;
import org.microproxy.http.HttpRequest;
import org.microproxy.http.HttpResponse;
import org.microproxy.http.HttpResponseStatus;
import org.microproxy.http.HttpVersion;
import org.microproxy.impl.CircuitBreakerProbe;
import org.microproxy.impl.Http2OriginsProbe;
import org.microproxy.stats.StatsRegistry;
import org.microproxy.tls.CertificateAuthorityMitmManager;

/**
 * An exchange that ends on the way, because the client left, a hook threw or a filter answered, gives
 * back its connection to the server, and the place that holds in the upstream's limits. One connection
 * is all the upstream may have here: one that is lost refuses every later request.
 */
@Timeout(value = 60, unit = TimeUnit.SECONDS)
class UpstreamLeaksTest {

    private final ChainTestSupport.Proxies proxies = new ChainTestSupport.Proxies();
    private final AtomicInteger connections = new AtomicInteger();
    private final TestSupport.RawServer origin = TestSupport.rawServer(s -> {
        connections.incrementAndGet();
        while (!TestSupport.readUntil(s.getInputStream(), "\r\n\r\n").isEmpty()) {
            TestSupport.write(s.getOutputStream(), "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
        }
    });
    private final String authority = "127.0.0.1:" + origin.port();

    @AfterEach
    void tearDown() throws Exception {
        proxies.close();
        origin.close();
    }

    private HttpProxyServerBootstrap oneConnection() {
        return TestBootstrap.bootstrap().withHttp2Cleartext(true)
                .withCircuitBreakers(CircuitBreakers.of(new CircuitBreakers.Thresholds(1, 1024, 1024, 3)));
    }

    /** One request on a client connection of its own. */
    private int get(HttpProxyServer proxy) throws Exception {
        return ChainTestSupport.status(TestSupport.rawExchange(proxy.getListenAddress(),
                "GET http://" + authority + "/ HTTP/1.1\r\nHost: " + authority + "\r\nConnection: close\r\n\r\n"));
    }

    @Test
    void aClientThatLeavesDuringTheBackoffLeavesNoSlot() throws Exception {
        try (Socket refusing = TestSupport.refusingPort()) {
            CountDownLatch failed = new CountDownLatch(1);
            AtomicBoolean down = new AtomicBoolean(true);
            ChainedProxy first = new ChainedProxyAdapter() {
                @Override
                public InetSocketAddress getChainedProxyAddress() {
                    return new InetSocketAddress(TestSupport.LOOPBACK, refusing.getLocalPort());
                }

                @Override
                public void connectionFailed(Throwable cause) {
                    failed.countDown();
                }
            };
            HttpProxyServer proxy = proxies.start(oneConnection()
                    .withChainedProxyRetryBackoff(RetryBackoff.exponential(Duration.ofSeconds(50), Duration.ofSeconds(50)))
                    .withChainProxyManager((request, queue, details) -> {
                        if (down.get()) queue.add(first);
                        queue.add(ChainedProxyAdapter.FALLBACK_TO_DIRECT_CONNECTION);
                    }));
            try (Socket client = ChainTestSupport.open(proxy.getListenAddress())) {
                TestSupport.write(client.getOutputStream(),
                        "GET http://" + authority + "/ HTTP/1.1\r\nHost: " + authority + "\r\n\r\n");
                failed.await();
            }
            TestSupport.eventually("the slots released", () -> CircuitBreakerProbe.upstreamsInUse(proxy) == 0);
            down.set(false);
            assertEquals(200, get(proxy));
        }
    }

    @Test
    void aChainedProxysHookThatThrowsLeavesNoConnection() throws Exception {
        AtomicBoolean broken = new AtomicBoolean(true);
        ChainedProxy throwing = new ChainedProxyAdapter() {
            @Override
            public InetSocketAddress getChainedProxyAddress() {
                return origin.address();
            }

            @Override
            public void connectionSucceeded() {
                if (broken.get()) throw new IllegalStateException("connectionSucceeded");
            }
        };
        HttpProxyServer proxy = proxies.start(oneConnection().withChainProxyManager(ChainTestSupport.always(throwing)));
        try (Socket client = ChainTestSupport.open(proxy.getListenAddress())) {
            TestSupport.write(client.getOutputStream(),
                    "GET http://" + authority + "/ HTTP/1.1\r\nHost: " + authority + "\r\n\r\n");
            TestSupport.readUntil(client.getInputStream(), "\r\n\r\n");
        }
        TestSupport.eventually("the slots released", () -> CircuitBreakerProbe.upstreamsInUse(proxy) == 0);
        broken.set(false);
        assertEquals(200, get(proxy));
    }

    /**
     * A chained proxy's hook that throws as a stream's request is about to go (its credentials, or
     * its filter) leaves no connection of the stream's behind: the next stream gets one.
     */
    @ParameterizedTest
    @ValueSource(strings = {"filterRequest", "getUsername"})
    void aChainedProxysHookThatThrowsBeforeTheRequestLeavesNoStreamConnection(String hook) throws Exception {
        AtomicBoolean broken = new AtomicBoolean(true);
        ChainedProxy throwing = new ChainedProxyAdapter() {
            @Override
            public InetSocketAddress getChainedProxyAddress() {
                return origin.address();
            }

            @Override
            public String getUsername() {
                // (As the request's credentials are added: what the proxy is was read before.)
                if (hook.equals("getUsername") && calledFrom("addUpstreamProxyAuthorization")
                        && broken.getAndSet(false)) {
                    throw new IllegalStateException(hook);
                }
                return "user";
            }

            @Override
            public String getPassword() {
                return "secret";
            }

            @Override
            public void filterRequest(HttpObject httpObject) {
                if (hook.equals("filterRequest") && broken.getAndSet(false)) throw new IllegalStateException(hook);
            }
        };
        HttpProxyServer proxy = proxies.start(oneConnection().withChainProxyManager(ChainTestSupport.always(throwing)));
        try (H2TestClient c = H2TestClient.cleartext(proxy.getListenAddress(), authority).handshake()) {
            get(c, 1);
            try {
                c.response(1);
            } catch (Exception failed) {
                // (The exchange failed with the hook.)
            }
            TestSupport.eventually("the slot released", () -> CircuitBreakerProbe.upstreamsInUse(proxy) == 0);
            get(c, 3);
            assertEquals(200, c.response(3).status());
        }
    }

    /** An Error in a hook leaves no reservation in the shared pool's count of the host's connections. */
    @Test
    void anErrorInAHookLeavesNoPoolReservation() throws Exception {
        AtomicBoolean broken = new AtomicBoolean(true);
        HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap().withSharedServerConnectionPool(true)
                .withMaxConnectionsPerHost(1).withFiltersSource(throwing(Hook.CONNECTION_SUCCEEDED, broken, true)));
        try {
            get(proxy);
        } catch (AssertionError | java.io.IOException failed) {
            // (The exchange failed with the hook.)
        }
        broken.set(false);
        assertEquals(200, get(proxy));
    }

    /** A tracer that throws as an attempt starts leaves no slot behind. */
    @Test
    void aTracerThatThrowsLeavesNoSlot() throws Exception {
        AtomicBoolean broken = new AtomicBoolean(true);
        HttpProxyServer proxy = proxies.start(oneConnection().withTracer(new FlowTracer() {
            @Override
            public FlowTrace startExchange(FlowContext flow, HttpRequest request) {
                return new FlowTrace() {
                    @Override
                    public void attemptStarted(String hostAndPort, ChainedProxy chainedProxy, boolean tls) {
                        if (broken.getAndSet(false)) throw new IllegalStateException("attemptStarted");
                    }
                };
            }
        }));
        try {
            get(proxy);
        } catch (AssertionError | java.io.IOException failed) {
            // (The exchange failed with the tracer.)
        }
        TestSupport.eventually("the slots released", () -> CircuitBreakerProbe.upstreamsInUse(proxy) == 0);
        assertEquals(200, get(proxy));
    }

    /** Where a filter throws, once. */
    enum Hook {
        PROXY_TO_SERVER_REQUEST, RESOLUTION_SUCCEEDED, CONNECTION_STARTED, CONNECTION_SUCCEEDED, REQUEST_SENDING,
        REQUEST_SENT, RESPONSE_RECEIVING, SERVER_TO_PROXY_RESPONSE, RESPONSE_RECEIVED, PROXY_TO_CLIENT_RESPONSE
    }

    /** Filters that throw at {@code hook} as long as {@code broken}. */
    private static HttpFiltersSource throwing(Hook hook, AtomicBoolean broken) {
        return throwing(hook, broken, false);
    }

    /** The same, throwing an {@link Error} with {@code error}. */
    private static HttpFiltersSource throwing(Hook hook, AtomicBoolean broken, boolean error) {
        return new HttpFiltersSourceAdapter() {
            @Override
            public HttpFilters filterRequest(HttpRequest original, FlowContext flow) {
                return new HttpFiltersAdapter(original, flow) {
                    private void at(Hook here) {
                        if (here != hook || !broken.get()) return;
                        if (error) throw new AssertionError(hook.name());
                        throw new IllegalStateException(hook.name());
                    }

                    @Override
                    public HttpResponse proxyToServerRequest(HttpObject object) {
                        at(Hook.PROXY_TO_SERVER_REQUEST);
                        return null;
                    }

                    @Override
                    public void proxyToServerResolutionSucceeded(String hostAndPort, InetSocketAddress address) {
                        at(Hook.RESOLUTION_SUCCEEDED);
                    }

                    @Override
                    public void proxyToServerConnectionStarted() {
                        at(Hook.CONNECTION_STARTED);
                    }

                    @Override
                    public void proxyToServerConnectionSucceeded(FullFlowContext context) {
                        at(Hook.CONNECTION_SUCCEEDED);
                    }

                    @Override
                    public void proxyToServerRequestSending() {
                        at(Hook.REQUEST_SENDING);
                    }

                    @Override
                    public void proxyToServerRequestSent() {
                        at(Hook.REQUEST_SENT);
                    }

                    @Override
                    public void serverToProxyResponseReceiving() {
                        at(Hook.RESPONSE_RECEIVING);
                    }

                    @Override
                    public HttpObject serverToProxyResponse(HttpObject object) {
                        at(Hook.SERVER_TO_PROXY_RESPONSE);
                        return object;
                    }

                    @Override
                    public void serverToProxyResponseReceived() {
                        at(Hook.RESPONSE_RECEIVED);
                    }

                    @Override
                    public HttpObject proxyToClientResponse(HttpObject object) {
                        at(Hook.PROXY_TO_CLIENT_RESPONSE);
                        return object;
                    }
                };
            }
        };
    }

    private void get(H2TestClient client, int stream) throws Exception {
        client.headers(stream, List.of(new HeaderField(":method", "GET"), new HeaderField(":scheme", "http"),
                new HeaderField(":authority", authority), new HeaderField(":path", "/")), true);
    }

    /** The first request of the connection, and one that finds a connection at hand. */
    @ParameterizedTest
    @EnumSource(Hook.class)
    void aHookThatThrowsLeavesNoConnection(Hook hook) throws Exception {
        AtomicBoolean broken = new AtomicBoolean(true);
        HttpProxyServer proxy = proxies.start(oneConnection().withFiltersSource(throwing(hook, broken)));
        try (H2TestClient c = H2TestClient.cleartext(proxy.getListenAddress(), authority).handshake()) {
            get(c, 1);
            c.response(1);
            broken.set(false);
            get(c, 3);
            assertEquals(200, c.response(3).status(), "after the first request's");
            broken.set(true);
            get(c, 5);
            c.response(5);
            broken.set(false);
            get(c, 7);
            assertEquals(200, c.response(7).status(), "after that on a connection at hand");
        }
        TestSupport.eventually("the slots released", () -> CircuitBreakerProbe.upstreamsInUse(proxy) == 0);
    }

    /** So it is for tunnels, with and without interception. */
    @ParameterizedTest
    @EnumSource(Hook.class)
    void aTunnelsHookThatThrowsLeavesNoConnection(Hook hook) throws Exception {
        for (boolean mitm : new boolean[] {false, true}) {
            AtomicBoolean broken = new AtomicBoolean(true);
            HttpProxyServerBootstrap b = oneConnection().withFiltersSource(throwing(hook, broken));
            if (mitm) {
                b.withManInTheMiddle(new CertificateAuthorityMitmManager(Http2ChainedProxyTest.proxyCa,
                        Http2ChainedProxyTest.originCa.clientContext()));
            }
            HttpProxyServer proxy = proxies.start(b);
            try (H2TestClient c = H2TestClient.cleartext(proxy.getListenAddress(), authority).handshake()) {
                c.headers(1, List.of(new HeaderField(":method", "CONNECT"), new HeaderField(":authority", authority)), false);
                c.awaitFrame(f -> f.streamId() == 1);
                c.rst(1, io.github.mahmoudimus.http2.ErrorCode.CANCEL);
                TestSupport.eventually("the slots released, mitm " + mitm,
                        () -> CircuitBreakerProbe.upstreamsInUse(proxy) == 0);
            }
        }
    }

    /**
     * A request that a filter keeps from its server leaves nothing of HTTP/3: no connection if it ends
     * in {@code proxyToServerRequest}, which comes before one is made, else no stream. The breakers admit
     * one request at a time: another gets through after it, on the connection there is.
     */
    @ParameterizedTest
    @org.junit.jupiter.params.provider.CsvSource({"answers,false", "answers,true", "PROXY_TO_SERVER_REQUEST,false",
            "PROXY_TO_SERVER_REQUEST,true", "CONNECTION_SUCCEEDED,false", "CONNECTION_SUCCEEDED,true", "error,false",
            "REQUEST_SENDING,false", "REQUEST_SENDING,true"})
    void anHttp3StreamIsNotLeft(String how, boolean resolvesFirst) throws Exception {
        AtomicBoolean on = new AtomicBoolean(true);
        StatsRegistry stats = StatsRegistry.create();
        HttpFiltersSource filters = how.equals("answers") ? new HttpFiltersSourceAdapter() {
            @Override
            public HttpFilters filterRequest(HttpRequest original, FlowContext flow) {
                return new HttpFiltersAdapter(original, flow) {
                    @Override
                    public HttpResponse proxyToServerRequest(HttpObject object) {
                        return !on.get() ? null : new DefaultFullHttpResponse(
                                HttpVersion.HTTP_1_1, HttpResponseStatus.valueOf(418), "");
                    }
                };
            }
        } : how.equals("error") ? throwing(Hook.CONNECTION_SUCCEEDED, on, true) : throwing(Hook.valueOf(how), on);
        // (Before a connection is made, or once the stream is had.)
        boolean before = how.equals("answers") || how.equals("PROXY_TO_SERVER_REQUEST");
        try (H3TestOrigin http3 = new H3TestOrigin(Http2ChainedProxyTest.originCa)) {
            HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap().withStats(stats).withHttp3Upstream(true)
                    .withHttp3UpstreamHosts("^localhost:").withFiltersSource(filters)
                    .withCircuitBreakers(CircuitBreakers.of(new CircuitBreakers.Thresholds(1, 1, 1, 3)))
                    .onAllProtocols(p -> p.resolveBeforeProxyToServerRequest(resolvesFirst))
                    .withManInTheMiddle(new CertificateAuthorityMitmManager(Http2ChainedProxyTest.proxyCa,
                            Http2ChainedProxyTest.originCa.clientContext())));
            // First with no connection yet, then with the one there is: not for a hook that is told of a new one only.
            int rounds = before || how.equals("REQUEST_SENDING") ? 2 : 1;
            for (int round = 0; round < rounds; round++) {
                on.set(true);
                getOverHttp3(proxy, http3);
                TestSupport.eventually("the slots released", () -> CircuitBreakerProbe.upstreamsInUse(proxy) == 0);
                // (The proxy counts a connection as it makes it, before the exchange is over.)
                assertEquals(before && round == 0 ? 0 : 1,
                        MetricsAssertions.value(stats, "cluster.direct.upstream_cx_http3_total"));
                MetricsAssertions.awaitValue(stats, "http3.upstream.streams_active", 0);
                on.set(false);
                assertTrue(getOverHttp3(proxy, http3).startsWith("HTTP/1.1 200 "), "the request after it");
                assertEquals(round + 1, http3.requests.get(), "only that one went to the server");
            }
            // (A connection that the hook refused is nobody's: the request after it has one of its own.)
            assertEquals(how.equals("CONNECTION_SUCCEEDED") || how.equals("error") ? 2 : 1,
                    MetricsAssertions.value(stats, "cluster.direct.upstream_cx_http3_total"));
        }
    }

    /** The head of the answer to a request over TLS without a {@code CONNECT}, which would look for the server over TCP. */
    private static String getOverHttp3(HttpProxyServer proxy, H3TestOrigin http3) throws java.io.IOException {
        try (Socket client = ChainTestSupport.open(proxy.getListenAddress())) {
            TestSupport.write(client.getOutputStream(), "GET https://localhost:" + http3.port()
                    + "/hello HTTP/1.1\r\nHost: localhost\r\n\r\n");
            return TestSupport.readUntil(client.getInputStream(), "\r\n\r\n");
        }
    }

    /**
     * A tunnel through the client's own proxy closes when the hook told of it throws: the first one,
     * forwarded, or one opened again.
     */
    @ParameterizedTest
    @org.junit.jupiter.params.provider.CsvSource({"true,false", "false,false", "true,true"})
    void aTunnelThroughTheClientsProxyIsNotLeft(boolean first, boolean error) throws Exception {
        AtomicInteger open = new AtomicInteger();
        AtomicInteger tunnels = new AtomicInteger();
        AtomicBoolean broken = new AtomicBoolean(first);
        try (TestSupport.RawServer target = TestSupport.rawServer(s -> {
            open.incrementAndGet();
            try {
                if (!TestSupport.readUntil(s.getInputStream(), "\r\n\r\n").startsWith("CONNECT ")) return;
                tunnels.incrementAndGet();
                TestSupport.write(s.getOutputStream(), "HTTP/1.1 200 OK\r\n\r\n");
                if (TestSupport.readUntil(s.getInputStream(), "\r\n\r\n").isEmpty()) return;
                broken.set(true);
                TestSupport.write(s.getOutputStream(), "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                // (Until the proxy closes the connection.)
                if (first) s.getInputStream().readAllBytes();
            } finally {
                open.decrementAndGet();
            }
        })) {
            HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap()
                    .withManInTheMiddle(new CertificateAuthorityMitmManager(Http2ChainedProxyTest.proxyCa,
                            Http2ChainedProxyTest.originCa.clientContext()))
                    .withFiltersSource(new HttpFiltersSourceAdapter() {
                        @Override
                        public HttpFilters filterRequest(HttpRequest original, FlowContext flow) {
                            return new HttpFiltersAdapter(original, flow) {
                                @Override
                                public void proxyToServerConnectionSucceeded(FullFlowContext context) {
                                    if (!context.getServerHostAndPort().startsWith("inner.test")) return;
                                    if (broken.get()) {
                                        if (error) throw new AssertionError("connectionSucceeded");
                                        throw new IllegalStateException("connectionSucceeded");
                                    }
                                }
                            };
                        }
                    }));
            try (Socket client = ChainTestSupport.open(proxy.getListenAddress())) {
                assertEquals(200, ChainTestSupport.status(ChainTestSupport.connect(client, "127.0.0.1:" + target.port())));
                String inner = ChainTestSupport.connect(client, "inner.test:80");
                if (first) {
                    // The tunnel the hook was told of closes while the client is still there.
                    TestSupport.eventually("the forwarded tunnel closed", () -> open.get() == 0);
                    return;
                }
                assertEquals(200, ChainTestSupport.status(inner));
                for (int i = 0; i < (first ? 0 : 2); i++) {
                    TestSupport.write(client.getOutputStream(), "GET / HTTP/1.1\r\nHost: inner.test\r\n\r\n");
                    TestSupport.readUntil(client.getInputStream(), "\r\n\r\n");
                }
            }
            assertEquals(2, tunnels.get());
            TestSupport.eventually("the tunnels closed", () -> open.get() == 0);
        }
    }

    /**
     * A tracer that throws as the attempt of a forwarded {@code CONNECT} starts, or ends with the
     * tunnel open, leaves no connection to the client's proxy: no one keeps it.
     */
    @ParameterizedTest
    @ValueSource(strings = {"attemptStarted", "attemptEnded"})
    void aTracerThatThrowsOnAForwardedConnectLeavesNoConnection(String hook) throws Exception {
        AtomicInteger open = new AtomicInteger();
        try (TestSupport.RawServer target = TestSupport.rawServer(s -> {
            open.incrementAndGet();
            try {
                if (!TestSupport.readUntil(s.getInputStream(), "\r\n\r\n").startsWith("CONNECT ")) return;
                TestSupport.write(s.getOutputStream(), "HTTP/1.1 200 OK\r\n\r\n");
                s.getInputStream().readAllBytes();
            } finally {
                open.decrementAndGet();
            }
        })) {
            HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap()
                    .withManInTheMiddle(new CertificateAuthorityMitmManager(Http2ChainedProxyTest.proxyCa,
                            Http2ChainedProxyTest.originCa.clientContext()))
                    .withTracer(new FlowTracer() {
                        @Override
                        public FlowTrace startExchange(FlowContext flow, HttpRequest request) {
                            if (!request.uri().startsWith("inner.test")) return FlowTrace.NONE;
                            return new FlowTrace() {
                                @Override
                                public void attemptStarted(String hostAndPort, ChainedProxy chainedProxy, boolean tls) {
                                    if (hook.equals("attemptStarted")) throw new IllegalStateException(hook);
                                }

                                @Override
                                public void attemptEnded(int status, String error) {
                                    if (hook.equals("attemptEnded")) throw new IllegalStateException(hook);
                                }
                            };
                        }
                    }));
            try (Socket client = ChainTestSupport.open(proxy.getListenAddress())) {
                assertEquals(200, ChainTestSupport.status(ChainTestSupport.connect(client, "127.0.0.1:" + target.port())));
                TestSupport.write(client.getOutputStream(), "CONNECT inner.test:80 HTTP/1.1\r\nHost: inner.test:80\r\n\r\n");
                TestSupport.eventually("the forwarded tunnel closed", () -> open.get() == 0);
            }
        }
    }

    /** A connection given back after a filter answered is idle again: it closes at its age. */
    @Test
    void aConnectionGivenBackClosesAtItsAge() throws Exception {
        AtomicInteger open = new AtomicInteger();
        AtomicBoolean answering = new AtomicBoolean();
        try (TestSupport.RawServer aging = TestSupport.rawServer(s -> {
            open.incrementAndGet();
            try {
                while (!TestSupport.readUntil(s.getInputStream(), "\r\n\r\n").isEmpty()) {
                    TestSupport.write(s.getOutputStream(), "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
                }
            } finally {
                open.decrementAndGet();
            }
        })) {
            String at = "127.0.0.1:" + aging.port();
            HttpProxyServer proxy = proxies.start(oneConnection()
                    .withUpstreamMaxConnectionDuration(java.time.Duration.ofMillis(300))
                    .withFiltersSource(new HttpFiltersSourceAdapter() {
                        @Override
                        public HttpFilters filterRequest(HttpRequest original, FlowContext flow) {
                            return new HttpFiltersAdapter(original, flow) {
                                @Override
                                public HttpResponse proxyToServerRequest(HttpObject object) {
                                    return answering.get() ? new DefaultFullHttpResponse(HttpVersion.HTTP_1_1,
                                            HttpResponseStatus.valueOf(418), "") : null;
                                }
                            };
                        }
                    }));
            try (H2TestClient c = H2TestClient.cleartext(proxy.getListenAddress(), at).handshake()) {
                c.headers(1, List.of(new HeaderField(":method", "GET"), new HeaderField(":scheme", "http"),
                        new HeaderField(":authority", at), new HeaderField(":path", "/")), true);
                assertEquals(200, c.response(1).status());
                answering.set(true);
                c.headers(3, List.of(new HeaderField(":method", "GET"), new HeaderField(":scheme", "http"),
                        new HeaderField(":authority", at), new HeaderField(":path", "/")), true);
                assertEquals(418, c.response(3).status());
                // (The client stays: only the connection's age closes it.)
                TestSupport.eventually("the connection closed at its age", () -> open.get() == 0);
            }
        }
    }

    /** A TLS origin that answers every request with 200 and counts the connections it accepted and has open. */
    private static java.net.ServerSocket tlsOrigin(AtomicInteger accepted, AtomicInteger open) throws Exception {
        java.net.ServerSocket ss = Http2ChainedProxyTest.originCa.serverContext("127.0.0.1", "localhost")
                .getServerSocketFactory().createServerSocket(0, 50, TestSupport.LOOPBACK);
        Thread.ofVirtual().start(() -> {
            while (!ss.isClosed()) {
                Socket s;
                try {
                    s = ss.accept();
                } catch (java.io.IOException e) {
                    return;
                }
                accepted.incrementAndGet();
                open.incrementAndGet();
                Thread.ofVirtual().start(() -> {
                    try (s) {
                        while (!TestSupport.readUntil(s.getInputStream(), "\r\n\r\n").isEmpty()) {
                            TestSupport.write(s.getOutputStream(), "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
                        }
                    } catch (Exception ignored) {
                        // test origin
                    } finally {
                        open.decrementAndGet();
                    }
                });
            }
        });
        return ss;
    }

    private static CertificateAuthorityMitmManager mitm() {
        return new CertificateAuthorityMitmManager(Http2ChainedProxyTest.proxyCa,
                Http2ChainedProxyTest.originCa.clientContext());
    }

    /** A session's connection given back after a filter answered is watched again while idle. */
    @Test
    void aConnectionGivenBackAfterAFilterAnsweredIsWatched() throws Exception {
        AtomicInteger open = new AtomicInteger();
        CountDownLatch junk = new CountDownLatch(1);
        AtomicBoolean answering = new AtomicBoolean();
        try (TestSupport.RawServer watched = TestSupport.rawServer(s -> {
            open.incrementAndGet();
            try {
                Thread.ofVirtual().start(() -> {
                    try {
                        junk.await();
                        TestSupport.write(s.getOutputStream(), "junk");
                    } catch (Exception ignored) {
                        // closed meanwhile
                    }
                });
                while (!TestSupport.readUntil(s.getInputStream(), "\r\n\r\n").isEmpty()) {
                    TestSupport.write(s.getOutputStream(), "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
                }
            } finally {
                open.decrementAndGet();
            }
        })) {
            String at = "127.0.0.1:" + watched.port();
            HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap().withFiltersSource(new HttpFiltersSourceAdapter() {
                @Override
                public HttpFilters filterRequest(HttpRequest original, FlowContext flow) {
                    return new HttpFiltersAdapter(original, flow) {
                        @Override
                        public HttpResponse proxyToServerRequest(HttpObject object) {
                            return answering.get() ? new DefaultFullHttpResponse(HttpVersion.HTTP_1_1,
                                    HttpResponseStatus.valueOf(418), "") : null;
                        }
                    };
                }
            }));
            try (Socket client = ChainTestSupport.open(proxy.getListenAddress())) {
                TestSupport.write(client.getOutputStream(), "GET http://" + at + "/ HTTP/1.1\r\nHost: " + at + "\r\n\r\n");
                assertEquals(200, ChainTestSupport.status(TestSupport.readUntil(client.getInputStream(), "\r\n\r\nok")));
                answering.set(true);
                TestSupport.write(client.getOutputStream(), "GET http://" + at + "/ HTTP/1.1\r\nHost: " + at + "\r\n\r\n");
                assertEquals(418, ChainTestSupport.status(TestSupport.readUntil(client.getInputStream(), "\r\n\r\n")));
                // The server sends what no request asked for: the idle connection is closed for it.
                junk.countDown();
                TestSupport.eventually("the poisoned idle connection closed", () -> open.get() == 0);
            }
        }
    }

    /** A session's connection that a filter holds is the exchange's: a teardown meanwhile closes it rather than pool it. */
    @Test
    void aConnectionAFilterHoldsIsNotPooledByTheClientsTeardown() throws Exception {
        AtomicInteger accepted = new AtomicInteger();
        AtomicInteger open = new AtomicInteger();
        AtomicInteger requests = new AtomicInteger();
        CountDownLatch held = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        RecordedFlows flows = new RecordedFlows();
        try (java.net.ServerSocket origin = tlsOrigin(accepted, open)) {
            String target = "127.0.0.1:" + origin.getLocalPort();
            // The client connection's age retires it, and its drain timeout closes it on the timer's
            // thread, while the filter holds the exchange.
            HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap().withManInTheMiddle(mitm())
                    .plusActivityTracker(flows)
                    .withSharedServerConnectionPool(true).withPoolSharedMitmConnections(true)
                    .withMaxConnectionDuration(Duration.ofSeconds(3)).withDrainTimeout(Duration.ofMillis(10))
                    .withFiltersSource(new HttpFiltersSourceAdapter() {
                        @Override
                        public HttpFilters filterRequest(HttpRequest original, FlowContext flow) {
                            return new HttpFiltersAdapter(original, flow) {
                                @Override
                                public HttpResponse proxyToServerRequest(HttpObject object) {
                                    if (object instanceof HttpRequest r && !r.method().name().equals("CONNECT")
                                            && requests.incrementAndGet() == 2) {
                                        held.countDown();
                                        try {
                                            release.await();
                                        } catch (InterruptedException e) {
                                            Thread.currentThread().interrupt();
                                        }
                                    }
                                    return null;
                                }
                            };
                        }
                    }));
            try (Socket client = ChainTestSupport.open(proxy.getListenAddress())) {
                assertEquals(200, ChainTestSupport.status(ChainTestSupport.connect(client, target)));
                javax.net.ssl.SSLSocket tls = RawProxyClient.tls(client, Http2ChainedProxyTest.proxyCa.clientContext(),
                        "127.0.0.1", origin.getLocalPort());
                assertEquals(200, RawProxyClient.exchange(tls, "GET /1 HTTP/1.1\r\nHost: " + target + "\r\n\r\n").status());
                TestSupport.write(tls.getOutputStream(), "GET /2 HTTP/1.1\r\nHost: " + target + "\r\n\r\n");
                held.await();
                // (The client leaves: the proxy's TLS close of its side does not wait for it.)
                client.close();
                TestSupport.eventually("the held connection closed, not pooled", () -> open.get() == 0);
            } finally {
                release.countDown();
            }
            // Its client is gone: the request goes nowhere, and no other connection is made for it.
            FlowRecord record = flows.await("/2", x -> x.request() != null && x.request().uri().endsWith("/2"));
            assertEquals(java.util.EnumSet.of(ResponseFlag.DURATION_TIMEOUT, ResponseFlag.DOWNSTREAM_CONNECTION_TERMINATION),
                    record.responseFlags());
            assertEquals(1, accepted.get());
        }
    }

    /**
     * A connection made (or leased) for a session's request is the exchange's before the request is
     * sent: a teardown while the exchange waits closes it, with each request leasing its own too.
     */
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void aConnectionMadeForARequestIsNotPooledBeforeItIsSent(boolean perRequest) throws Exception {
        AtomicInteger accepted = new AtomicInteger();
        AtomicInteger open = new AtomicInteger();
        CountDownLatch held = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        try (java.net.ServerSocket origin = tlsOrigin(accepted, open)) {
            String target = "127.0.0.1:" + origin.getLocalPort();
            // As above: the client connection is closed on the drain timer's thread while the
            // tracer holds the exchange, its connection made and kept, its request not yet sent.
            HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap().withManInTheMiddle(mitm())
                    .withSharedServerConnectionPool(true).withPoolSharedMitmConnections(true)
                    .withPoolPerRequestInMitm(perRequest)
                    .withMaxConnectionDuration(Duration.ofSeconds(3)).withDrainTimeout(Duration.ofMillis(10))
                    .withTracer(new FlowTracer() {
                        @Override
                        public FlowTrace startExchange(FlowContext flow, HttpRequest request) {
                            if (request.method().name().equals("CONNECT")) return FlowTrace.NONE;
                            return new FlowTrace() {
                                @Override
                                public void attemptStarted(String hostAndPort, ChainedProxy chainedProxy, boolean tls) {
                                    held.countDown();
                                    try {
                                        release.await();
                                    } catch (InterruptedException e) {
                                        Thread.currentThread().interrupt();
                                    }
                                }
                            };
                        }
                    }));
            try (Socket client = ChainTestSupport.open(proxy.getListenAddress())) {
                assertEquals(200, ChainTestSupport.status(ChainTestSupport.connect(client, target)));
                javax.net.ssl.SSLSocket tls = RawProxyClient.tls(client, Http2ChainedProxyTest.proxyCa.clientContext(),
                        "127.0.0.1", origin.getLocalPort());
                TestSupport.write(tls.getOutputStream(), "GET /1 HTTP/1.1\r\nHost: " + target + "\r\n\r\n");
                held.await();
                client.close();
                TestSupport.eventually("the connection closed, not pooled", () -> open.get() == 0);
            } finally {
                release.countDown();
            }
        }
    }

    /** A session's connection that went to the pool as its client left is the next session's to keep. */
    @Test
    void aPooledSessionConnectionIsTheNextSessionsToKeep() throws Exception {
        AtomicInteger accepted = new AtomicInteger();
        AtomicInteger open = new AtomicInteger();
        try (java.net.ServerSocket origin = tlsOrigin(accepted, open)) {
            String target = "127.0.0.1:" + origin.getLocalPort();
            HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap().withManInTheMiddle(mitm())
                    .withSharedServerConnectionPool(true).withPoolSharedMitmConnections(true));
            for (int requests : new int[] {1, 2}) {
                try (Socket client = ChainTestSupport.open(proxy.getListenAddress())) {
                    assertEquals(200, ChainTestSupport.status(ChainTestSupport.connect(client, target)));
                    javax.net.ssl.SSLSocket tls = RawProxyClient.tls(client, Http2ChainedProxyTest.proxyCa.clientContext(),
                            "127.0.0.1", origin.getLocalPort());
                    for (int i = 0; i < requests; i++) {
                        assertEquals(200, RawProxyClient.exchange(tls, "GET / HTTP/1.1\r\nHost: " + target + "\r\n\r\n")
                                .status());
                    }
                }
                // The client left: its idle connection to the server is the pool's.
                TestSupport.eventually("pooled", () -> proxy.getServerConnectionPoolMetrics().idleConnections() == 1);
            }
            assertEquals(1, accepted.get());
        }
    }

    /** A tracer that throws as an exchange starts on a connection at hand gives the connection back. */
    @Test
    void aTracerThatThrowsOnAConnectionAtHandGivesItBack() throws Exception {
        AtomicInteger attempts = new AtomicInteger();
        HttpProxyServer proxy = proxies.start(oneConnection().withTracer(new FlowTracer() {
            @Override
            public FlowTrace startExchange(FlowContext flow, HttpRequest request) {
                return new FlowTrace() {
                    @Override
                    public void attemptStarted(String hostAndPort, ChainedProxy chainedProxy, boolean tls) {
                        if (attempts.incrementAndGet() == 2) throw new IllegalStateException("attemptStarted");
                    }
                };
            }
        }));
        try (H2TestClient c = H2TestClient.cleartext(proxy.getListenAddress(), authority).handshake()) {
            get(c, 1);
            assertEquals(200, c.response(1).status());
            get(c, 3);
            try {
                c.response(3);
            } catch (Exception failed) {
                // (The exchange failed with the tracer.)
            }
            get(c, 5);
            assertEquals(200, c.response(5).status());
        }
        assertEquals(1, connections.get());
    }

    /** An Error as the TLS handshake with the server starts leaves no socket to the server. */
    @Test
    void anErrorAsTheServersHandshakeStartsLeavesNoSocket() throws Exception {
        AtomicInteger accepted = new AtomicInteger();
        AtomicInteger open = new AtomicInteger();
        try (java.net.ServerSocket origin = tlsOrigin(accepted, open)) {
            String target = "127.0.0.1:" + origin.getLocalPort();
            HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap().withManInTheMiddle(mitm())
                    .withFiltersSource(new HttpFiltersSourceAdapter() {
                        @Override
                        public HttpFilters filterRequest(HttpRequest original, FlowContext flow) {
                            return new HttpFiltersAdapter(original, flow) {
                                @Override
                                public void proxyToServerConnectionSSLHandshakeStarted() {
                                    throw new AssertionError("handshake started");
                                }
                            };
                        }
                    }));
            try (Socket client = ChainTestSupport.open(proxy.getListenAddress())) {
                TestSupport.write(client.getOutputStream(), "CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\n\r\n");
                TestSupport.readUntil(client.getInputStream(), "\r\n\r\n");
                try {
                    RawProxyClient.exchange(RawProxyClient.tls(client, Http2ChainedProxyTest.proxyCa.clientContext(),
                            "127.0.0.1", origin.getLocalPort()), "GET / HTTP/1.1\r\nHost: " + target + "\r\n\r\n");
                } catch (java.io.IOException | RuntimeException failed) {
                    // (The session failed with the hook.)
                }
                TestSupport.eventually("the server's socket closed", () -> accepted.get() > 0 && open.get() == 0);
            }
        }
    }

    /** A chained proxy whose methods throw once it is connected leaves no connection, nor its place in the pool. */
    @Test
    void aChainedProxyThatThrowsOnceConnectedLeavesNoConnection() throws Exception {
        AtomicInteger open = new AtomicInteger();
        AtomicBoolean connected = new AtomicBoolean();
        AtomicBoolean broken = new AtomicBoolean(true);
        try (TestSupport.RawServer chained = TestSupport.rawServer(s -> {
            open.incrementAndGet();
            try {
                while (!TestSupport.readUntil(s.getInputStream(), "\r\n\r\n").isEmpty()) {
                    TestSupport.write(s.getOutputStream(), "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
                }
            } finally {
                open.decrementAndGet();
            }
        })) {
            ChainedProxy throwing = new ChainedProxyAdapter() {
                @Override
                public InetSocketAddress getChainedProxyAddress() {
                    return new InetSocketAddress(TestSupport.LOOPBACK, chained.port());
                }

                @Override
                public void filterRequest(HttpObject httpObject) {
                    // (Once: the next request's connection is kept. What the proxy is was read before
                    // it was connected to: its hooks are what runs once it is.)
                    if (connected.get() && broken.getAndSet(false)) {
                        throw new IllegalStateException("filterRequest");
                    }
                }
            };
            HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap().withHttp2Cleartext(true)
                    .withSharedServerConnectionPool(true).withMaxConnectionsPerHost(1)
                    .withChainProxyManager(ChainTestSupport.always(throwing))
                    .withFiltersSource(new HttpFiltersSourceAdapter() {
                        @Override
                        public HttpFilters filterRequest(HttpRequest original, FlowContext flow) {
                            return new HttpFiltersAdapter(original, flow) {
                                @Override
                                public void proxyToServerConnectionSucceeded(FullFlowContext context) {
                                    connected.set(true);
                                }
                            };
                        }
                    }));
            // (Over a client connection that stays: its teardown would close the connection too.)
            try (H2TestClient c = H2TestClient.cleartext(proxy.getListenAddress(), authority).handshake()) {
                get(c, 1);
                try {
                    c.response(1);
                } catch (Exception failed) {
                    // (The exchange failed with the chained proxy.)
                }
                TestSupport.eventually("the connection to the chained proxy closed", () -> open.get() == 0);
                get(c, 3);
                assertEquals(200, c.response(3).status());
            }
        }
    }

    /**
     * A chained proxy's type that throws as the connection at hand is judged for the next stream's
     * request (whether it hands the request to the origin): the connection goes, its slot with it,
     * while the client connection stays.
     */
    @Test
    void aChainedProxysTypeThatThrowsOnTheConnectionAtHandLeavesNoConnection() throws Exception {
        AtomicBoolean armed = new AtomicBoolean();
        ChainedProxy throwing = new ChainedProxyAdapter() {
            @Override
            public InetSocketAddress getChainedProxyAddress() {
                return origin.address();
            }

            @Override
            public org.microproxy.ChainedProxyType getChainedProxyType() {
                if (armed.get() && java.util.Arrays.stream(Thread.currentThread().getStackTrace()).anyMatch(
                        f -> f.getClassName().endsWith("ServerConnection") && f.getMethodName().equals("nextHopIsOrigin"))
                        && armed.getAndSet(false)) {
                    throw new IllegalStateException("getChainedProxyType");
                }
                return org.microproxy.ChainedProxyType.HTTP;
            }
        };
        HttpProxyServer proxy = proxies.start(oneConnection().withChainProxyManager(ChainTestSupport.always(throwing)));
        try (H2TestClient c = H2TestClient.cleartext(proxy.getListenAddress(), authority).handshake()) {
            get(c, 1);
            assertEquals(200, c.response(1).status());
            armed.set(true);
            get(c, 3);
            try {
                c.response(3);
            } catch (Exception failed) {
                // (The exchange failed with the chained proxy.)
            }
            assertFalse(armed.get(), "thrown");
            TestSupport.eventually("the slot released", () -> CircuitBreakerProbe.upstreamsInUse(proxy) == 0);
            get(c, 5);
            assertEquals(200, c.response(5).status());
            assertEquals(2, connections.get());
        }
    }

    /** A filter that answers in the server's place leaves the connection at hand for the next request. */
    @Test
    void aShortCircuitGivesTheConnectionAtHandBack() throws Exception {
        AtomicBoolean answering = new AtomicBoolean();
        HttpProxyServer proxy = proxies.start(oneConnection().withFiltersSource(new HttpFiltersSourceAdapter() {
            @Override
            public HttpFilters filterRequest(HttpRequest original, FlowContext flow) {
                return new HttpFiltersAdapter(original, flow) {
                    @Override
                    public HttpResponse proxyToServerRequest(HttpObject object) {
                        return answering.get() ? new DefaultFullHttpResponse(HttpVersion.HTTP_1_1,
                                HttpResponseStatus.valueOf(418), "") : null;
                    }
                };
            }
        }));
        try (H2TestClient c = H2TestClient.cleartext(proxy.getListenAddress(), authority).handshake()) {
            for (int i = 0; i < 3; i++) {
                answering.set(i == 1);
                get(c, 2 * i + 1);
                assertEquals(i == 1 ? 418 : 200, c.response(2 * i + 1).status());
            }
        }
        assertEquals(1, connections.get());
    }

    /**
     * A response's result counts for outlier detection by the upstream its connection went through
     * as it was made: the chained proxy is not asked for its address while the connection is held.
     * One whose address throws then fails no request and leaves no connection.
     */
    @Test
    void anOutlierResultAsksTheChainedProxyNothing() throws Exception {
        AtomicInteger asked = new AtomicInteger();
        ChainedProxy chained = () -> {
            if (calledFrom("outlierResult")) {
                asked.incrementAndGet();
                throw new IllegalStateException("getChainedProxyAddress");
            }
            return origin.address();
        };
        HttpProxyServer proxy = proxies.start(oneConnection().withChainProxyManager(ChainTestSupport.always(chained))
                .withOutlierDetection(OutlierDetection.builder().consecutive5xx(1).maxEjectionPercent(100).build()));
        try (H2TestClient c = H2TestClient.cleartext(proxy.getListenAddress(), authority).handshake()) {
            for (int i = 0; i < 2; i++) {
                get(c, 2 * i + 1);
                assertEquals(200, c.response(2 * i + 1).status());
            }
        }
        assertEquals(0, asked.get(), "asked while the connection was held");
        assertEquals(1, connections.get());
        TestSupport.eventually("the slots released", () -> CircuitBreakerProbe.upstreamsInUse(proxy) == 0);
    }

    /**
     * A chained proxy's address that throws as the request on the connection at hand is charged to
     * its upstream's limits, before it is sent: the connection goes back, and the next request takes it.
     */
    @Test
    void aChargeThatThrowsOnTheConnectionAtHandGivesItBack() throws Exception {
        AtomicBoolean armed = new AtomicBoolean();
        ChainedProxy chained = () -> {
            if (armed.get() && calledFrom("chargeUpstream") && armed.getAndSet(false)) {
                throw new IllegalStateException("getChainedProxyAddress");
            }
            return origin.address();
        };
        HttpProxyServer proxy = proxies.start(oneConnection().withChainProxyManager(ChainTestSupport.always(chained)));
        try (H2TestClient c = H2TestClient.cleartext(proxy.getListenAddress(), authority).handshake()) {
            get(c, 1);
            assertEquals(200, c.response(1).status());
            armed.set(true);
            get(c, 3);
            try {
                c.response(3);
            } catch (Exception failed) {
                // (The exchange failed with the chained proxy.)
            }
            assertFalse(armed.get(), "thrown");
            get(c, 5);
            assertEquals(200, c.response(5).status());
        }
        assertEquals(1, connections.get());
        TestSupport.eventually("the slots released", () -> CircuitBreakerProbe.upstreamsInUse(proxy) == 0);
    }

    /**
     * An HTTP/3 client's request a filter answers, or whose filter throws, before it is sent gives
     * back the connection it took: the next request takes it.
     */
    @Test
    void anHttp3ClientsShortCircuitGivesTheConnectionBack() throws Exception {
        AtomicInteger how = new AtomicInteger();
        org.microproxy.tls.SelfSignedSslContextSource tls = new org.microproxy.tls.SelfSignedSslContextSource();
        HttpProxyServer proxy = proxies.start(oneConnection().withSslContextSource(tls).withHttp3(true)
                .withFiltersSource(new HttpFiltersSourceAdapter() {
                    @Override
                    public HttpFilters filterRequest(HttpRequest original, FlowContext flow) {
                        return new HttpFiltersAdapter(original, flow) {
                            @Override
                            public HttpResponse proxyToServerRequest(HttpObject object) {
                                if (how.get() == 2) throw new IllegalStateException("proxyToServerRequest");
                                return how.get() == 1 ? new DefaultFullHttpResponse(HttpVersion.HTTP_1_1,
                                        HttpResponseStatus.valueOf(418), "") : null;
                            }
                        };
                    }
                }));
        H3TestClient.Options options = new H3TestClient.Options();
        options.authority = authority;
        InetSocketAddress address = new InetSocketAddress(TestSupport.LOOPBACK, proxy.getListenAddress().getPort());
        try (H3TestClient client = H3TestClient.connect(address, "localhost", tls.getCertificate(), options)) {
            List<io.github.mahmoudimus.http3.HeaderField> head = List.of(
                    new io.github.mahmoudimus.http3.HeaderField(":method", "GET"),
                    new io.github.mahmoudimus.http3.HeaderField(":scheme", "http"),
                    new io.github.mahmoudimus.http3.HeaderField(":authority", authority),
                    new io.github.mahmoudimus.http3.HeaderField(":path", "/"));
            for (int step : new int[] {0, 1, 0, 2, 0}) {
                how.set(step);
                int status;
                try {
                    status = client.readResponse(client.send(head, true)).status();
                } catch (java.io.IOException reset) {
                    status = -1;
                }
                if (step != 2) assertEquals(step == 1 ? 418 : 200, status, "step " + step);
            }
        }
        assertEquals(1, connections.get());
        TestSupport.eventually("the slots released", () -> CircuitBreakerProbe.upstreamsInUse(proxy) == 0);
    }

    /** Whether the current call comes from {@code method} of the proxy's client connection. */
    private static boolean calledFrom(String method) {
        return java.util.Arrays.stream(Thread.currentThread().getStackTrace())
                .anyMatch(f -> f.getClassName().endsWith("ClientConnection") && f.getMethodName().equals(method));
    }

    /**
     * A chained proxy's accessor that throws as the {@code CONNECT}'s tunnel is recorded, before
     * the client connection owns the tunnel: the tunnel closes, and its place in the chained
     * proxy's limits with it.
     */
    @Test
    void aTunnelWhoseRecordThrowsIsClosed() throws Exception {
        HttpProxyServer chained = proxies.start(TestBootstrap.bootstrap());
        AtomicBoolean thrown = new AtomicBoolean();
        ChainedProxy throwing = new ChainedProxyAdapter() {
            @Override
            public InetSocketAddress getChainedProxyAddress() {
                if (calledFrom("recordUpstream") && calledFrom("answerConnect") && thrown.compareAndSet(false, true)) {
                    throw new IllegalStateException("the address is gone");
                }
                return chained.getListenAddress();
            }
        };
        HttpProxyServer proxy = proxies.start(oneConnection().withChainProxyManager(ChainTestSupport.always(throwing)));
        try (Socket client = ChainTestSupport.open(proxy.getListenAddress())) {
            ChainTestSupport.connect(client, authority);
        }
        org.junit.jupiter.api.Assertions.assertTrue(thrown.get());
        // The one connection the chained proxy may have is free again.
        TestSupport.eventually("the tunnel's place given back", () -> {
            try (Socket client = ChainTestSupport.open(proxy.getListenAddress())) {
                return ChainTestSupport.status(ChainTestSupport.connect(client, authority)) == 200;
            } catch (java.io.IOException e) {
                return false;
            }
        });
    }

    /**
     * A chained proxy's accessor that throws once the connection through it is made, before the
     * exchange on it begins: the connection closes, and its place in the chained proxy's limits.
     */
    @Test
    void aConnectionWhoseChainedProxyThrowsBeforeTheExchangeIsClosed() throws Exception {
        HttpProxyServer chained = proxies.start(TestBootstrap.bootstrap());
        AtomicBoolean thrown = new AtomicBoolean();
        ChainedProxy throwing = new ChainedProxyAdapter() {
            @Override
            public InetSocketAddress getChainedProxyAddress() {
                return chained.getListenAddress();
            }

            @Override
            public org.microproxy.ChainedProxyType getChainedProxyType() {
                if (calledFrom("proxyRequest") && java.util.Arrays.stream(Thread.currentThread().getStackTrace()).anyMatch(f -> f.getMethodName().equals("nextHopIsOrigin")) && thrown.compareAndSet(false, true)) {
                    throw new IllegalStateException("the type is gone");
                }
                return super.getChainedProxyType();
            }
        };
        HttpProxyServer proxy = proxies.start(oneConnection().withChainProxyManager(ChainTestSupport.always(throwing)));
        // (The client connection the hook threw on closes unanswered.)
        org.junit.jupiter.api.Assertions.assertThrows(Throwable.class, () -> get(proxy));
        org.junit.jupiter.api.Assertions.assertTrue(thrown.get());
        TestSupport.eventually("the connection's place given back", () -> {
            try {
                return get(proxy) == 200;
            } catch (Exception e) {
                return false;
            }
        });
    }

    /**
     * A {@code serverToProxyResponseTimedOut} that throws, on a stream to a chained HTTP/2 proxy
     * that no client connection keeps: the stream still closes, and its place in the breaker's
     * limits with it.
     */
    @Test
    void aTimedOutHookThatThrowsOnAStreamToAnHttp2ProxyLeavesNoSlot() throws Exception {
        CountDownLatch release = new CountDownLatch(1);
        try (TestSupport.RawServer silent = TestSupport.rawServer(s -> {
            TestSupport.readUntil(s.getInputStream(), "\r\n\r\n");
            release.await();
        })) {
            HttpProxyServer chained = proxies.start(TestBootstrap.bootstrap().withHttp2Cleartext(true));
            AtomicInteger thrown = new AtomicInteger();
            HttpProxyServer proxy = proxies.start(oneConnection().withIdleConnectionTimeout(Duration.ofMillis(300))
                    .withChainProxyManager(ChainTestSupport.always(
                            Http2ChainedProxyTest.chained(chained.getListenAddress(), true, false, null, null)))
                    .withFiltersSource(new HttpFiltersSourceAdapter() {
                        @Override
                        public HttpFilters filterRequest(HttpRequest original, FlowContext flow) {
                            return new HttpFiltersAdapter(original, flow) {
                                @Override
                                public void serverToProxyResponseTimedOut() {
                                    thrown.incrementAndGet();
                                    throw new IllegalStateException("the hook is broken");
                                }
                            };
                        }
                    }));
            String target = "127.0.0.1:" + silent.port();
            // (Answered with a failure, or closed unanswered: the hook's error is the proxy's to report.)
            try {
                TestSupport.rawExchange(proxy.getListenAddress(), "GET http://" + target + "/ HTTP/1.1\r\nHost: "
                        + target + "\r\nConnection: close\r\n\r\n");
            } catch (java.io.IOException | AssertionError ignored) {
                // closed unanswered
            }
            assertEquals(1, thrown.get());
            TestSupport.eventually("the slot released", () -> CircuitBreakerProbe.upstreamsInUse(proxy) == 0);
        } finally {
            release.countDown();
        }
    }

    /**
     * The proxy stops while it has HTTP/2 connections to two chained proxies, and the first
     * one's {@code disconnected()} throws: the other closes too.
     */
    @Test
    void aStoppingProxyClosesEveryHttp2ConnectionThoughOneThrows() throws Exception {
        HttpProxyServer one = proxies.start(TestBootstrap.bootstrap().withHttp2Cleartext(true));
        HttpProxyServer two = proxies.start(TestBootstrap.bootstrap().withHttp2Cleartext(true));
        AtomicInteger disconnected = new AtomicInteger();
        java.util.function.Function<HttpProxyServer, ChainedProxy> throwing = p -> {
            ChainedProxy h2 = Http2ChainedProxyTest.chained(p.getListenAddress(), true, false, null, null);
            return new ChainedProxyAdapter() {
                @Override
                public InetSocketAddress getChainedProxyAddress() {
                    return h2.getChainedProxyAddress();
                }

                @Override
                public boolean http2() {
                    return true;
                }

                @Override
                public void disconnected() {
                    disconnected.incrementAndGet();
                    throw new IllegalStateException("the hook is broken");
                }
            };
        };
        ChainedProxy toOne = throwing.apply(one);
        ChainedProxy toTwo = throwing.apply(two);
        String other = "localhost:" + origin.port();
        HttpProxyServer proxy = TestBootstrap.bootstrap().withPort(0)
                .withChainProxyManager((request, queue, details) -> queue.add(
                        request.headers().get("Host").startsWith("localhost") ? toTwo : toOne))
                .start();
        try {
            assertEquals(200, get(proxy));
            assertEquals(200, ChainTestSupport.status(TestSupport.rawExchange(proxy.getListenAddress(),
                    "GET http://" + other + "/ HTTP/1.1\r\nHost: " + other + "\r\nConnection: close\r\n\r\n")));
        } finally {
            proxy.stop();
        }
        assertEquals(2, disconnected.get(), "each connection closed");
    }

    /** Holds the hook it is until let go, on a proxy that is then stopped. */
    private static final class HeldHook implements Runnable, AutoCloseable {
        final CompletableFuture<Thread> called = new CompletableFuture<>();
        private final CountDownLatch goOn = new CountDownLatch(1);
        private final AtomicBoolean over = new AtomicBoolean();

        @Override
        public void run() {
            called.complete(Thread.currentThread());
            awaitQuietly(goOn);
            over.set(true);
        }

        /** Stops {@code proxy}, and lets the hook go once that waits, or is done without. */
        void assertStopWaits(HttpProxyServer proxy, boolean graceful) throws Exception {
            AtomicBoolean overWhenStopped = new AtomicBoolean();
            Thread stopping = Thread.ofPlatform().daemon().start(() -> {
                if (graceful) proxy.stop();
                else proxy.abort();
                overWhenStopped.set(over.get());
            });
            TestSupport.eventually("stopped, or waiting",
                    () -> !stopping.isAlive() || Http2OriginsProbe.closingAwaited(proxy));
            close();
            stopping.join();
            assertTrue(called.isDone(), "the hook called");
            assertTrue(overWhenStopped.get(), "stopped while the hook ran");
            assertEquals(java.util.Set.of(), Http2OriginsProbe.closing(proxy), "threads kept");
            assertEquals(ServerState.STOPPED, proxy.state());
        }

        @Override
        public void close() {
            goOn.countDown();
        }
    }

    /**
     * The thread that reads an HTTP/2 connection closes it when its server ends it, and always tells
     * the trackers. A stopping proxy waits for what that thread calls: a chained proxy's {@code
     * disconnected()}, a tracker's {@code serverDisconnected}.
     */
    @ParameterizedTest
    @CsvSource({"disconnected, true", "disconnected, false", "serverDisconnected, true", "serverDisconnected, false"})
    void aStoppingProxyWaitsForTheReadersOfItsHttp2Connections(String hook, boolean graceful) throws Exception {
        try (H2TestOrigin h2 = new H2TestOrigin(Http2UpstreamTest.originContext(), s -> s.respond(200, true));
                HeldHook held = new HeldHook()) {
            HttpProxyServer proxy;
            if (hook.equals("disconnected")) {
                HttpProxyServer chained = proxies.start(TestBootstrap.bootstrap().withHttp2Cleartext(true));
                proxy = proxies.start(oneConnection().withChainProxyManager(
                        ChainTestSupport.always(http2Proxy(chained.getListenAddress(), held))));
                assertEquals(200, get(proxy));
                chained.stop();
                held.called.get();
            } else {
                proxy = proxies.start(Http2UpstreamTest.mitm().withHttp2(true).plusActivityTracker(new ActivityTrackerAdapter() {
                    @Override
                    public void serverDisconnected(FullFlowContext flow, InetSocketAddress address) {
                        held.run();
                    }
                }));
                try (H2TestClient c = H2TestClient.connect(proxy.getListenAddress(), "localhost:" + h2.port(),
                        Http2UpstreamTest.proxyCa.clientContext()).handshake()) {
                    c.get(1, "/");
                    assertEquals(200, c.response(1).status());
                }
            }
            held.assertStopWaits(proxy, graceful);
        }
    }

    /** An idle connection is closed by a thread of its own, which may go on after the reader has ended. */
    @ParameterizedTest
    @ValueSource(booleans = {true, false})
    void aStoppingProxyWaitsForTheThreadThatClosesAnIdleHttp2Connection(boolean graceful) throws Exception {
        H2TestOrigin.Options options = new H2TestOrigin.Options();
        options.cleartext = true;
        options.closeOnGoAway = false; // (or the reader may be the one to close)
        try (H2TestOrigin h2 = new H2TestOrigin(null, options, s -> s.respond(200, true)); HeldHook held = new HeldHook()) {
            HttpProxyServer proxy = proxies.start(oneConnection().withIdleConnectionTimeout(Duration.ofMillis(300))
                    .withChainProxyManager(ChainTestSupport.always(
                            http2Proxy(new InetSocketAddress(TestSupport.LOOPBACK, h2.port()), held))));
            assertEquals(200, get(proxy));
            Thread closer = held.called.get();
            TestSupport.eventually("the reader gone", () -> Http2OriginsProbe.closing(proxy).stream().allMatch(closer::equals));
            held.assertStopWaits(proxy, graceful);
        }
    }

    /** A reader about to start is waited for like the others. */
    @Test
    void aStoppingProxyWaitsForAReaderAboutToStart() throws Exception {
        try (HeldHook held = new HeldHook()) {
            HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap());
            Runnable start = Http2OriginsProbe.aboutToStart(proxy, held);
            CountDownLatch closed = new CountDownLatch(1);
            proxy.closeOnStop(closed::countDown);
            CompletableFuture<Void> stopped = CompletableFuture.runAsync(proxy::stop);
            TestSupport.eventually("stopped, or waiting", () -> stopped.isDone() || Http2OriginsProbe.closingAwaited(proxy));
            if (stopped.isDone()) stopped.get(); // (what it failed with)
            start.run();
            held.called.get();
            assertFalse(stopped.isDone(), "stopped while the reader ran");
            held.close();
            stopped.get();
            assertEquals(0, closed.getCount());
            assertEquals(ServerState.STOPPED, proxy.state());
        }
    }

    /** An interrupt ends the wait, and the stop still does the rest. */
    @Test
    void aStopInterruptedAsItWaitsStillEnds() throws Exception {
        try (HeldHook held = new HeldHook()) {
            HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap());
            Http2OriginsProbe.aboutToStart(proxy, held).run();
            held.called.get();
            CountDownLatch closed = new CountDownLatch(1);
            proxy.closeOnStop(closed::countDown);
            AtomicBoolean interrupted = new AtomicBoolean();
            Thread stopping = Thread.ofPlatform().daemon().start(() -> {
                proxy.stop();
                interrupted.set(Thread.interrupted());
            });
            TestSupport.eventually("waiting", () -> Http2OriginsProbe.closingAwaited(proxy));
            stopping.interrupt();
            stopping.join();
            assertEquals(0, closed.getCount());
            assertEquals(ServerState.STOPPED, proxy.state());
            assertTrue(interrupted.get(), "the interrupt kept");
        }
    }

    /** A hook on such a thread may stop the proxy, which then does not wait for that thread. */
    @Test
    void aProxyStoppedByAnHttp2ConnectionsHookDoesNotWaitForItself() throws Exception {
        HttpProxyServer chained = proxies.start(TestBootstrap.bootstrap().withHttp2Cleartext(true));
        java.util.concurrent.atomic.AtomicReference<HttpProxyServer> proxy = new java.util.concurrent.atomic.AtomicReference<>();
        CountDownLatch stopped = new CountDownLatch(1);
        proxy.set(proxies.start(oneConnection().withChainProxyManager(ChainTestSupport.always(
                http2Proxy(chained.getListenAddress(), () -> {
                    proxy.get().stop();
                    stopped.countDown();
                })))));
        assertEquals(200, get(proxy.get()));
        chained.stop();
        AtomicBoolean waited = new AtomicBoolean();
        TestSupport.eventually("stopped", () -> {
            if (Http2OriginsProbe.closingAwaited(proxy.get())) waited.set(true);
            return waited.get() || stopped.getCount() == 0;
        });
        assertFalse(waited.get(), "the reader waits for itself");
    }

    private static void awaitQuietly(CountDownLatch latch) {
        try {
            latch.await();
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    /** The HTTP/2 chained proxy at {@code address}, whose {@code disconnected()} runs {@code hook}. */
    private static ChainedProxy http2Proxy(InetSocketAddress address, Runnable hook) {
        return new ChainedProxyAdapter() {
            @Override
            public InetSocketAddress getChainedProxyAddress() {
                return address;
            }

            @Override
            public boolean http2() {
                return true;
            }

            @Override
            public void disconnected() {
                hook.run();
            }
        };
    }
}

package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import io.github.mahmoudimus.http2.ErrorCode;
import io.github.mahmoudimus.http3.Http3ErrorCode;
import io.github.mahmoudimus.http3.Http3FrameWriter;
import io.github.mahmoudimus.quic.QuicStream;
import io.github.mahmoudimus.quic.connection.TransportConfig;
import java.io.IOException;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.BooleanSupplier;
import java.util.function.UnaryOperator;
import java.util.stream.Stream;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.microproxy.http.DefaultFullHttpResponse;
import org.microproxy.http.HttpMethod;
import org.microproxy.http.HttpObject;
import org.microproxy.http.HttpRequest;
import org.microproxy.http.HttpResponse;
import org.microproxy.http.HttpResponseStatus;
import org.microproxy.http.HttpVersion;
import org.microproxy.impl.ConnectionLimitsProbe;
import org.microproxy.impl.Http2OriginsProbe;
import org.microproxy.impl.Http2Probe;
import org.microproxy.impl.Http3Probe;
import org.microproxy.impl.Http3TrustProbe;
import org.microproxy.impl.LookupsProbe;
import org.microproxy.impl.OutlierDetectionProbe;
import org.microproxy.impl.WaitsProbe;
import org.microproxy.stats.StatsRegistry;
import org.microproxy.tls.CertificateAuthority;
import org.microproxy.tls.CertificateAuthorityMitmManager;
import org.microproxy.tls.SelfSignedSslContextSource;

/**
 * A client whose HTTP/2 or HTTP/3 connection ends takes all its requests with it, as if it had reset each: also those on a
 * connection to the server that other clients share, and those that have no connection yet.
 */
@Timeout(value = 60, unit = TimeUnit.SECONDS)
class ClientClosesTest {

    /** How the client's connection ends, or the last request on it. */
    private enum Closes {
        H2_CLOSE, H2_HALF_CLOSE, H2_GOAWAY, H2_TCP_RESET, H2_RESET, H3_CLOSE, H3_VANISHES, H3_RESET;

        boolean http3() {
            return name().startsWith("H3");
        }

        boolean resets() {
            return this == H2_RESET || this == H3_RESET;
        }

        void check(FlowRecord record) {
            assertEquals(java.util.Set.of(resets() ? ResponseFlag.DOWNSTREAM_REMOTE_RESET
                    : ResponseFlag.DOWNSTREAM_CONNECTION_TERMINATION), record.responseFlags());
            assertEquals(resets() ? "downstream_remote_reset" : "downstream_remote_disconnect", record.responseCodeDetails());
        }
    }

    /** What the request waits for. */
    private enum Waits { FOR_THE_HEAD, FOR_ITS_OWN_BODY, FOR_THE_ANSWERS_BODY }

    /** How the proxy reaches the server: on a connection of all clients, or of one; through a chained HTTP/2 proxy. */
    private enum Upstream { SHARED, OWN, CHAINED }

    private final RecordedFlows flows = new RecordedFlows();
    private final List<AutoCloseable> closing = new CopyOnWriteArrayList<>();
    private final SelfSignedSslContextSource listener = new SelfSignedSslContextSource();
    private final CountDownLatch release = new CountDownLatch(1);
    private final List<String> arrived = new CopyOnWriteArrayList<>();
    private final H2TestOrigin.Options options = new H2TestOrigin.Options();
    private H2TestOrigin server;
    private HttpProxyServer proxy;
    /** Whether clients share connections to servers. */
    private boolean shared = true;

    @AfterEach
    void tearDown() throws Exception {
        release.countDown();
        for (AutoCloseable c : new ArrayList<>(closing).reversed()) c.close();
    }

    /** Answers {@code /now}, begins to answer {@code /body}, and leaves all else unanswered. */
    private void answer(H2TestOrigin.Stream s) throws Exception {
        String path = s.header(":path");
        path = path.substring(path.lastIndexOf('/'));
        if (path.equals("/now")) {
            s.respond(200, true);
            return;
        }
        arrived.add(path);
        if (path.equals("/body")) {
            s.respond(200, false);
            s.data(new byte[10], false);
        }
        release.await();
    }

    private void start(boolean http3, Upstream upstream, UnaryOperator<HttpProxyServerBootstrap> more) throws Exception {
        options.cleartext = true;
        server = new H2TestOrigin(null, options, this::answer);
        closing.add(server);
        HttpProxyServerBootstrap b = TestBootstrap.bootstrap().withPort(0).plusActivityTracker(flows)
                .withSharedServerConnectionPool(upstream != Upstream.OWN)
                .withOutlierDetection(OutlierDetection.builder().consecutive5xx(1).maxEjectionPercent(100).build());
        if (upstream == Upstream.CHAINED) {
            b.withChainProxyManager(ChainTestSupport.always(new ChainedProxyAdapter() {
                @Override
                public InetSocketAddress getChainedProxyAddress() {
                    return server.address();
                }

                @Override
                public boolean http2() {
                    return true;
                }
            })).withReverseProxy("http://origin.test:80");
        } else {
            b.withReverseProxy("h2c://localhost:" + server.port());
        }
        if (http3) b.withSslContextSource(listener).withHttp3(true);
        else b.withHttp2Cleartext(true);
        proxy = more.apply(b).start();
        closing.add(proxy::abort);
    }

    /** A client's connection. */
    private interface Client {
        /** Sends a request; returns once the head of the answer is there, if it {@code reads}. */
        void send(String method, String path, boolean reads) throws Exception;

        /** Asks for a tunnel to {@code target}. */
        void connect(String target) throws Exception;

        /** Returns once the tunnel stands. */
        void connected() throws Exception;

        int status(String path) throws Exception;

        void end(Closes how) throws Exception;
    }

    private Client client(Closes how) throws Exception {
        if (!how.http3()) {
            H2StreamClient h2 = H2StreamClient.cleartext(proxy.getListenAddress(), "localhost");
            closing.add(h2);
            return new Client() {
                private H2StreamClient.Stream last;

                @Override
                public void send(String method, String path, boolean reads) throws Exception {
                    H2StreamClient.Stream s = h2.open(h2.request(method, path), method.equals("GET"));
                    if (method.equals("POST")) TestSupport.write(s.out(), "12");
                    if (reads) assertEquals(200, s.status());
                    last = s;
                }

                @Override
                public void connect(String target) throws Exception {
                    last = h2.open(H2StreamClient.connect(target), false);
                }

                @Override
                public void connected() throws Exception {
                    assertEquals(200, last.status());
                }

                @Override
                public int status(String path) throws Exception {
                    return h2.open(h2.request("GET", path), true).status();
                }

                @Override
                public void end(Closes how) throws Exception {
                    switch (how) {
                        case H2_HALF_CLOSE -> h2.halfClose();
                        case H2_GOAWAY -> {
                            h2.sendGoAway();
                            h2.close();
                        }
                        case H2_TCP_RESET -> h2.abort();
                        case H2_RESET -> last.reset(ErrorCode.CANCEL);
                        default -> h2.close();
                    }
                }
            };
        }
        H3TestClient.Options o = new H3TestClient.Options();
        if (how == Closes.H3_VANISHES) o.idleTimeout = Duration.ofSeconds(1);
        H3TestClient h3 = H3TestClient.connect(new InetSocketAddress(TestSupport.LOOPBACK, proxy.getListenAddress().getPort()),
                "localhost", listener.getCertificate(), o);
        closing.add(h3);
        return new Client() {
            private QuicStream last;
            private boolean ended;

            @Override
            public void send(String method, String path, boolean reads) throws Exception {
                QuicStream s = h3.send(h3.head(method, path, List.of()), method.equals("GET"));
                if (method.equals("POST")) {
                    new Http3FrameWriter(s.getOutputStream()).writeData("12".getBytes(StandardCharsets.US_ASCII), 0, 2);
                    s.getOutputStream().flush();
                }
                if (reads) assertTrue(s.getInputStream().read() >= 0);
                last = s;
                ended = method.equals("GET");
            }

            @Override
            public void connect(String target) throws Exception {
                last = h3.send(H3TestClient.connect(target), false);
            }

            @Override
            public void connected() throws Exception {
                assertTrue(last.getInputStream().read() >= 0);
            }

            @Override
            public int status(String path) throws Exception {
                return h3.get(path).status();
            }

            @Override
            public void end(Closes how) throws Exception {
                // (One that vanishes says nothing any more, and answers nothing.)
                if (how == Closes.H3_CLOSE) h3.close();
                if (how == Closes.H3_RESET) {
                    last.stopSending(Http3ErrorCode.H3_REQUEST_CANCELLED.code());
                    if (!ended) last.reset(Http3ErrorCode.H3_REQUEST_CANCELLED.code());
                }
            }
        };
    }

    private int streams() {
        return Http2Probe.streamsToAll(proxy);
    }

    static Stream<Arguments> closes() {
        List<Arguments> all = new ArrayList<>();
        for (Closes c : Closes.values()) {
            for (Waits w : Waits.values()) {
                for (Upstream u : Upstream.values()) all.add(Arguments.of(c, w, u));
            }
        }
        return all.stream();
    }

    @ParameterizedTest
    @MethodSource("closes")
    void itsRequestEnds(Closes how, Waits waits, Upstream upstream) throws Exception {
        start(how.http3(), upstream, b -> b);
        Client client = client(how);
        switch (waits) {
            case FOR_THE_HEAD -> client.send("GET", "/hold", false);
            case FOR_ITS_OWN_BODY -> client.send("POST", "/hold", false);
            case FOR_THE_ANSWERS_BODY -> client.send("GET", "/body", true);
        }
        TestSupport.eventually("the request", () -> arrived.size() == 1);
        client.end(how);
        FlowRecord record = flows.await("the record", r -> true);
        TestSupport.eventually("the stream given back", () -> streams() == 0);
        if (upstream != Upstream.OWN) {
            TestSupport.eventually("the server told", () -> server.resets.equals(List.of(ErrorCode.CANCEL)));
            assertEquals(1, server.accepts.get());
            assertFalse(server.connections.getFirst().transport.isClosed(), "the connection of others closed");
        }
        assertFalse(OutlierDetectionProbe.ejected(proxy, null, "localhost:" + server.port()), "the server's fault");
        how.check(record);
        assertEquals(200, client(how).status("/now"));
        assertEquals(1, flows.records.stream().filter(r -> !r.request().uri().endsWith("/now")).count());
    }

    /** Clients that asked for all the streams there are, and left: another is answered. */
    @ParameterizedTest
    @EnumSource(value = Closes.class, names = {"H2_CLOSE", "H3_CLOSE"})
    void anotherClientIsAnswered(Closes how) throws Exception {
        options.maxConcurrentStreams = 50;
        start(how.http3(), Upstream.SHARED, b -> b.withMaxConnectionsPerHost(2).withStats(stats));
        List<Client> clients = new ArrayList<>();
        for (int i = 0; i < 4; i++) clients.add(client(how));
        for (Client c : clients) {
            for (int i = 0; i < 25; i++) c.send("GET", "/hold", false);
        }
        TestSupport.eventually("all of them", () -> arrived.size() == 100);
        // (Each stream counts until its thread is done.)
        String threads = (how.http3() ? "http3" : "http2") + ".downstream.streams_active";
        assertEquals(100, MetricsAssertions.value(stats, threads));
        for (Client c : clients) c.end(how);
        TestSupport.eventually("all streams given back", () -> streams() == 0);
        assertEquals(200, client(how).status("/now"));
        TestSupport.eventually("all records", () -> flows.records.size() == 101);
        MetricsAssertions.awaitValue(stats, threads, 0);
        TestSupport.eventually("no request counted", () -> Http2OriginsProbe.directRequests(proxy, "localhost:" + server.port()) == 0);
    }

    private int connectTimeout = 50_000;
    /** The connections to servers that trackers were told of. */
    private final List<String> serversTold = new java.util.concurrent.CopyOnWriteArrayList<>();

    /** What a request waits for that no server has yet, or that a server was sent and may be sent again. */
    private enum Waiting {
        /** A place among the connections to an HTTP/1.1 server. */
        PLACE,
        /** A stream on an HTTP/2 or HTTP/3 connection that has no room. */
        STREAM, HTTP3_STREAM,
        /** An HTTP/2 connection that another client's request makes. */
        ANOTHERS_CONNECTION,
        /** A connection, and what comes after it. */
        CONNECT, SERVER_TLS, HTTP2_START, HTTP_PROXY, SOCKS_PROXY, HTTP3_START,
        LOOKUP,
        /** The pause before a retry. */
        RETRY,
        /** A tunnel through a chained HTTP/2 proxy, to be opened, or open. */
        TUNNEL_ANSWER, TUNNEL
    }

    static Stream<Arguments> waits() {
        List<Arguments> all = new ArrayList<>();
        for (Closes c : List.of(Closes.H2_CLOSE, Closes.H2_RESET, Closes.H3_CLOSE, Closes.H3_RESET)) {
            for (Waiting w : Waiting.values()) all.add(Arguments.of(c, w));
        }
        return all.stream();
    }

    /** Connections that the silent server has had, and those that have ended. */
    private final AtomicInteger connected = new AtomicInteger();
    private final AtomicInteger disconnected = new AtomicInteger();

    /** A server that reads all it is sent, and says nothing. */
    private TestSupport.RawServer silent() {
        TestSupport.RawServer raw = TestSupport.rawServer(socket -> {
            connected.incrementAndGet();
            try {
                while (socket.getInputStream().read() >= 0) {
                    // nothing
                }
            } catch (IOException e) {
                // (Reset.)
            } finally {
                disconnected.incrementAndGet();
            }
        });
        closing.add(raw);
        return raw;
    }

    /** What trackers, filters and the stats were told of failures of servers. */
    private final List<String> failures = new CopyOnWriteArrayList<>();
    /** The attempts to connect that filters, and trackers, were told are over, for the client's leaving. */
    private final AtomicInteger attemptsFailed = new AtomicInteger();
    private final AtomicInteger attemptsTold = new AtomicInteger();
    /** What the trace of {@code /late}, or of a tunnel, was told of its attempts. */
    private final List<String> traced = new CopyOnWriteArrayList<>();
    /** Run as that trace is told that an attempt is over. */
    private volatile Runnable attemptOver = () -> { };
    private final FlowTracer tracer = new FlowTracer() {
        @Override
        public FlowTrace startExchange(FlowContext flow, HttpRequest request) {
            if (!request.uri().endsWith("/late") && !request.method().equals(HttpMethod.CONNECT)) return FlowTrace.NONE;
            return new FlowTrace() {
                @Override
                public void attemptStarted(String hostAndPort, ChainedProxy chainedProxy, boolean tls) {
                    traced.add("begun");
                }

                @Override
                public void attemptEnded(int status, String error) {
                    traced.add(error);
                    attemptOver.run();
                }
            };
        }
    };
    private final StatsRegistry stats = StatsRegistry.create();
    /** Run once a server's name is known. */
    private volatile Runnable resolved = () -> {};
    /** Run before a request's server is looked for. */
    private volatile Runnable chosen = () -> {};
    /** Clients' connections that have ended. */
    private final AtomicInteger left = new AtomicInteger();
    private final ActivityTracker leaving = new ActivityTracker() {
        @Override
        public void clientDisconnected(FlowContext flow, javax.net.ssl.SSLSession session) {
            left.incrementAndGet();
        }
    };

    private void listen(HttpProxyServerBootstrap b, boolean http3) {
        ActivityTracker failed = new ActivityTracker() {
            @Override
            public void tlsHandshakeFailed(FlowContext flow, boolean clientSide, Throwable cause) {
                if (!clientSide) failures.add("TLS: " + cause);
            }

            @Override
            public void serverConnected(FullFlowContext flow, InetSocketAddress address) {
                serversTold.add(flow.getServerHostAndPort() + " " + address.getPort());
            }

            @Override
            public void serverConnectionExceptionCaught(FullFlowContext flow, Throwable cause) {
                // (Of an attempt that the client's leaving ended, trackers hear too: it is over.)
                if (cause.getMessage().equals("the client left")) attemptsTold.incrementAndGet();
                else failures.add("connection: " + cause);
            }
        };
        HttpFiltersSource filters = new HttpFiltersSourceAdapter() {
            @Override
            public HttpFilters filterRequest(HttpRequest request, FlowContext flow) {
                return new HttpFiltersAdapter(request, flow) {
                    @Override
                    public void proxyToServerConnectionFailed() {
                        attemptsFailed.incrementAndGet();
                    }

                    @Override
                    public void proxyToServerResolutionFailed(String hostAndPort) {
                        failures.add("lookup of " + hostAndPort);
                    }

                    @Override
                    public HttpResponse proxyToServerFailure(ProxyFailure failure) {
                        failures.add(failure.toString());
                        return null;
                    }

                    @Override
                    public void proxyToServerResolutionSucceeded(String hostAndPort, InetSocketAddress address) {
                        resolved.run();
                    }

                    @Override
                    public HttpResponse proxyToServerRequest(HttpObject o) {
                        chosen.run();
                        return null;
                    }

                    @Override
                    public HttpResponse clientToProxyRequest(HttpObject o) {
                        return request.uri().endsWith("/own") ? new DefaultFullHttpResponse(HttpVersion.HTTP_1_1,
                                HttpResponseStatus.OK, new byte[0]) : null;
                    }
                };
            }
        };
        b.withPort(0).withTracer(tracer).plusActivityTracker(flows).plusActivityTracker(failed).plusActivityTracker(leaving).withFiltersSource(filters)
                .withStats(stats).withSharedServerConnectionPool(shared).withConnectTimeout(connectTimeout)
                .withTlsHandshakeTimeout(Duration.ofSeconds(50))
                .withOutlierDetection(OutlierDetection.builder().consecutive5xx(2).maxEjectionPercent(100).build());
        if (http3) b.withSslContextSource(listener).withHttp3(true);
        else b.withHttp2Cleartext(true);
        proxy = b.start();
        closing.add(proxy::abort);
    }

    private static ChainedProxy chained(InetSocketAddress address, ChainedProxyType type, boolean http2) {
        return new ChainedProxyAdapter() {
            @Override
            public InetSocketAddress getChainedProxyAddress() {
                return address;
            }

            @Override
            public ChainedProxyType getChainedProxyType() {
                return type;
            }

            @Override
            public boolean http2() {
                return http2;
            }
        };
    }

    /** A port where connections hang: its backlog is full. */
    private int hanging() throws IOException {
        ServerSocket full = new ServerSocket(0, 1, TestSupport.LOOPBACK);
        closing.add(full);
        boolean saturated = false;
        for (int i = 0; i < 16 && !saturated; i++) {
            Socket s = new Socket();
            closing.add(s);
            try {
                s.connect(full.getLocalSocketAddress(), 200);
            } catch (SocketTimeoutException e) {
                saturated = true;
            }
        }
        assumeTrue(saturated, "connections to a full backlog do not hang on this OS");
        return full.getLocalPort();
    }

    /** Starts a proxy whose next request waits so; returns what says that it does. */
    private BooleanSupplier startWaiting(Waiting waiting, boolean http3) throws Exception {
        // (Else the connection is for all, and made to its end: aConnectionForOthersIsMadeToItsEnd.)
        shared = !java.util.Set.of(Waiting.SERVER_TLS, Waiting.HTTP2_START, Waiting.HTTP_PROXY, Waiting.SOCKS_PROXY).contains(waiting);
        HttpProxyServerBootstrap b = TestBootstrap.bootstrap();
        switch (waiting) {
            case PLACE -> {
                TestSupport.RawServer raw = TestSupport.rawServer(socket -> {
                    while (true) {
                        String head = TestSupport.readUntil(socket.getInputStream(), "\r\n\r\n");
                        if (head.isEmpty()) return;
                        arrived.add(head.split(" ")[1]);
                        if (!head.startsWith("GET /now ")) release.await();
                        TestSupport.write(socket.getOutputStream(), "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
                    }
                }).mayFail();
                closing.add(raw);
                listen(b.withReverseProxy("http://localhost:" + raw.port()).withMaxConnectionsPerHost(1), http3);
                return () -> WaitsProbe.waiting(proxy) == 1;
            }
            case STREAM, RETRY -> {
                options.cleartext = true;
                if (waiting == Waiting.STREAM) options.maxConcurrentStreams = 1;
                server = new H2TestOrigin(null, options, s -> {
                    if (waiting == Waiting.RETRY && !s.header(":path").endsWith("/now")) {
                        arrived.add(s.header(":path"));
                        s.respond(503, true);
                    } else {
                        answer(s);
                    }
                });
                closing.add(server);
                if (waiting == Waiting.RETRY) {
                    b.withRetryPolicy(RetryPolicy.builder().retryOn(RetryPolicy.RetryOn.FIVE_XX).numRetries(1)
                            .backoff(RetryBackoff.fixed(Duration.ofSeconds(40)).unbudgeted()).build());
                }
                listen(b.withReverseProxy("h2c://localhost:" + server.port()).withMaxConnectionsPerHost(1), http3);
                return waiting == Waiting.RETRY ? () -> arrived.size() == 1 && streams() == 0 : () -> WaitsProbe.waiting(proxy) == 1;
            }
            case HTTP3_STREAM, HTTP3_START -> {
                CertificateAuthority ca = CertificateAuthority.generate("Client Closes CA");
                TestSupport.SamePort<AutoCloseable> both = TestSupport.onSamePort(() -> TestSupport.httpsOrigin(
                        ca.serverContext("localhost"), exchange -> {
                            arrived.add(exchange.getRequestURI().getPath());
                            TestSupport.fixed(200, "over tcp").handle(exchange);
                        }), port -> waiting == Waiting.HTTP3_START
                                ? new DatagramSocket(port, TestSupport.LOOPBACK)
                                : new H3TestOrigin(ca, port, TransportConfig.builder().maxConcurrentBidiStreams(0).build()));
                closing.add(both.udp());
                closing.add(() -> both.tcp().stop(0));
                listen(b.withReverseProxy("https://localhost:" + both.tcp().getAddress().getPort())
                        .withManInTheMiddle(new CertificateAuthorityMitmManager(ca, ca.clientContext()))
                        .withHttp3Upstream(true).withHttp3UpstreamHosts("localhost")
                        // (A handshake that is answered may take its time, under load: else the request goes over TCP.)
                        .withHttp3Options(Http3Options.builder().upstreamHandshakeTimeout(
                                Duration.ofSeconds(waiting == Waiting.HTTP3_STREAM ? 20 : 1)).build()), http3);
                if (waiting == Waiting.HTTP3_STREAM) return () -> Http3TrustProbe.waiting(proxy) == 1;
                DatagramSocket udp = (DatagramSocket) both.udp();
                udp.setSoTimeout(10_000);
                return () -> {
                    try {
                        udp.receive(new DatagramPacket(new byte[2048], 2048));
                        return true;
                    } catch (IOException e) {
                        throw new java.io.UncheckedIOException(e);
                    }
                };
            }
            case CONNECT -> {
                CountDownLatch begun = new CountDownLatch(1);
                int port = hanging();
                listen(b.withReverseProxy("http://localhost:" + port).withServerResolver((host, p) -> {
                    begun.countDown();
                    return new InetSocketAddress(TestSupport.LOOPBACK, p);
                }), http3);
                return () -> begun.getCount() == 0;
            }
            case LOOKUP -> {
                CountDownLatch begun = new CountDownLatch(1);
                listen(b.withReverseProxy("http://origin.test:80").withServerResolver((host, p) -> {
                    begun.countDown();
                    try {
                        release.await();
                    } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                    }
                    return new InetSocketAddress(TestSupport.LOOPBACK, p);
                }), http3);
                LookupsProbe.times(proxy, Duration.ofSeconds(50), Duration.ofSeconds(50));
                return () -> begun.getCount() == 0;
            }
            case HTTP_PROXY, SOCKS_PROXY -> {
                listen(b.withReverseProxy("https://localhost:443").withChainProxyManager(ChainTestSupport.always(chained(silent().address(),
                        waiting == Waiting.SOCKS_PROXY ? ChainedProxyType.SOCKS5 : ChainedProxyType.HTTP, false))), http3);
                return () -> connected.get() == 1;
            }
            case TUNNEL_ANSWER, TUNNEL -> {
                options.cleartext = true;
                server = new H2TestOrigin(null, options, s -> {
                    if (waiting == Waiting.TUNNEL) s.respond(200, false);
                    arrived.add(s.header(":authority"));
                    release.await();
                });
                closing.add(server);
                listen(b.withChainProxyManager(ChainTestSupport.always(chained(server.address(), ChainedProxyType.HTTP, true))), http3);
                return () -> arrived.size() == 1;
            }
            case ANOTHERS_CONNECTION, HTTP2_START, SERVER_TLS -> {
                listen(b.withReverseProxy((waiting == Waiting.SERVER_TLS ? "https" : "h2c") + "://localhost:" + silent().port()), http3);
                return waiting == Waiting.ANOTHERS_CONNECTION ? () -> WaitsProbe.waiting(proxy) == 1 : () -> connected.get() == 1;
            }
        }
        throw new AssertionError();
    }

    @ParameterizedTest
    @MethodSource("waits")
    void itWaitsNoLonger(Closes how, Waiting waiting) throws Exception {
        BooleanSupplier waits = startWaiting(waiting, how.http3());
        boolean behind = waiting == Waiting.PLACE || waiting == Waiting.STREAM || waiting == Waiting.ANOTHERS_CONNECTION;
        Client first = behind ? client(how) : null;
        if (behind) {
            first.send("GET", "/hold", false);
            TestSupport.eventually("the first", () -> arrived.size() + connected.get() == 1);
        }
        Client client = client(how);
        boolean tunnel = waiting == Waiting.TUNNEL || waiting == Waiting.TUNNEL_ANSWER;
        if (tunnel) client.connect("origin.test:443");
        else client.send("GET", "/late", false);
        TestSupport.eventually("it waits", waits);
        // (Until the proxy has the answer, it is as TUNNEL_ANSWER.)
        if (waiting == Waiting.TUNNEL) client.connected();
        assertEquals(List.of(), flows.records);
        client.end(how);
        FlowRecord record = flows.await("the record", r -> true);
        if (waiting != Waiting.TUNNEL) how.check(record);
        TestSupport.eventually("nobody waits", () -> WaitsProbe.waiting(proxy) == 0);
        if (waiting != Waiting.RETRY) assertEquals(0, WaitsProbe.blamed(proxy));
        assertEquals(List.of(), failures);
        boolean attempt = switch (waiting) {
            case CONNECT, SERVER_TLS, HTTP_PROXY, SOCKS_PROXY, TUNNEL_ANSWER -> true;
            default -> false;
        };
        assertEquals(attempt ? "1 1" : "0 0", attemptsFailed + " " + attemptsTold, "attempts told to filters and trackers as over");
        // (That of a tunnel which stands lasts as long as the tunnel.)
        if (waiting != Waiting.RETRY && waiting != Waiting.TUNNEL) {
            assertEquals(Collections.nCopies(Collections.frequency(traced, "begun"), "downstream_disconnect"),
                    traced.stream().filter(t -> !t.equals("begun")).toList(), "attempts that the trace was told are over");
        }
        if (waiting == Waiting.CONNECT || waiting == Waiting.SERVER_TLS) {
            assertEquals(0, MetricsAssertions.value(stats, "cluster.direct.upstream_cx_connect_fail"));
        }
        if (waiting == Waiting.HTTP3_STREAM) assertEquals(0, MetricsAssertions.value(stats, "http3.upstream.tcp_fallback"));
        switch (waiting) {
            case SERVER_TLS, HTTP2_START, HTTP_PROXY, SOCKS_PROXY ->
                    TestSupport.eventually("its connection closed", () -> disconnected.get() == 1);
            case TUNNEL, TUNNEL_ANSWER -> {
                TestSupport.eventually("the proxy told", () -> server.resets.equals(List.of(ErrorCode.CANCEL)));
                TestSupport.eventually("the stream given back", () -> streams() == 0);
                assertFalse(server.connections.getFirst().transport.isClosed());
            }
            case ANOTHERS_CONNECTION -> assertEquals(0, disconnected.get(), "the other's connection");
            case PLACE, STREAM, RETRY -> {
                // What it waited for comes, and is another's.
                if (behind) first.end(how);
                // (A request that finds no room waits for a connection, which a stream given back is not.)
                TestSupport.eventually("the streams given back", () -> streams() == 0);
                assertEquals(200, client(how).status("/now"));
                assertEquals(1, arrived.stream().filter(a -> !a.endsWith("/now")).count(), arrived.toString());
            }
            // (Not sent over TCP instead. A QUIC handshake under way goes on for its second.)
            case HTTP3_STREAM, HTTP3_START -> assertEquals(List.of(), arrived);
            default -> {}
        }
        if (!behind) assertEquals(1, flows.records.stream().filter(r -> tunnel || !r.request().uri().endsWith("/now")).count());
    }

    /** Holds up each thread that runs it, until the test goes on. */
    private static final class Pause implements Runnable {
        final AtomicInteger runs = new AtomicInteger();
        private final CountDownLatch begun = new CountDownLatch(1);
        private final CountDownLatch goesOn = new CountDownLatch(1);

        @Override
        public void run() {
            runs.incrementAndGet();
            begun.countDown();
            try {
                goesOn.await();
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }

        void await() throws InterruptedException {
            assertTrue(begun.await(20, TimeUnit.SECONDS));
        }

        void goOn() {
            goesOn.countDown();
        }
    }

    /** When the client leaves whose request makes the connection that others wait for. */
    private enum Stage {
        /** While the server's name is looked up: it has several addresses. */
        LOOKUP,
        /** While the server does not go on with HTTP/2, or with TLS. */
        START, TLS,
        /** HTTP/2 has started, and nobody has found the connection yet. */
        STARTED,
        /** As {@link #STARTED}, of the connection to a chained proxy, through which the one to the server goes. */
        CHAINED
    }

    static Stream<Arguments> makers() {
        List<Arguments> all = new ArrayList<>();
        for (Closes c : List.of(Closes.H2_CLOSE, Closes.H2_RESET, Closes.H3_CLOSE, Closes.H3_RESET)) {
            for (Stage s : Stage.values()) all.add(Arguments.of(c, s));
        }
        return all.stream();
    }

    /** Ends {@code client}; returns once the proxy knows. */
    private void leave(Client client, Closes how) throws Exception {
        int before = left.get();
        client.end(how);
        // (It has read what the client sent after the reset, or has closed the connection.)
        if (how.resets()) assertEquals(200, client.status("/own"));
        else TestSupport.eventually("the client left", () -> left.get() == before + 1);
    }

    /** A connection for all is made to its end, whoever leaves: others get it, and the one that left takes no stream of it. */
    @ParameterizedTest
    @MethodSource("makers")
    void aConnectionForOthersIsMadeToItsEnd(Closes how, Stage stage) throws Exception {
        boolean tls = stage == Stage.TLS || stage == Stage.CHAINED;
        CertificateAuthority ca = CertificateAuthority.generate("Client Closes CA");
        options.cleartext = !tls;
        server = new H2TestOrigin(tls ? ca.serverContext("localhost") : null, options, this::answer);
        closing.add(server);
        Pause pause = new Pause();
        closing.add(pause::goOn);
        // (Between the proxy and the server: it has the first connection wait.)
        TestSupport.RawServer raw = TestSupport.rawServer(socket -> {
            connected.incrementAndGet();
            if (stage == Stage.START || stage == Stage.TLS) pause.run();
            try (Socket to = new Socket(TestSupport.LOOPBACK, server.port())) {
                Thread back = Thread.ofVirtual().start(() -> copy(to, socket));
                copy(socket, to);
                back.join();
            }
        }).mayFail();
        closing.add(raw);
        HttpProxyServerBootstrap b = TestBootstrap.bootstrap().withReverseProxy((tls ? "https" : "h2c") + "://localhost:" + raw.port());
        if (tls) {
            b.withPoolSharedMitmConnections(true).withManInTheMiddle(new CertificateAuthorityMitmManager(ca, ca.clientContext()));
        }
        if (stage == Stage.LOOKUP) {
            b.withServerResolver(new HostResolver() {
                @Override
                public InetSocketAddress resolve(String host, int port) {
                    return resolveAll(host, port).getFirst();
                }

                @Override
                public List<InetSocketAddress> resolveAll(String host, int port) {
                    pause.run();
                    return List.of(new InetSocketAddress("::1", port), new InetSocketAddress(TestSupport.LOOPBACK, port));
                }
            });
        }
        if (stage == Stage.CHAINED) {
            HttpProxyServer chain = TestBootstrap.bootstrap().withPort(0).withHttp2Cleartext(true).start();
            closing.add(chain::abort);
            b.withChainProxyManager(ChainTestSupport.always(chained(chain.getListenAddress(), ChainedProxyType.HTTP, true)));
        }
        listen(b, how.http3());
        LookupsProbe.times(proxy, Duration.ofSeconds(50), Duration.ofSeconds(50));
        if (stage == Stage.STARTED) WaitsProbe.onServerStarted(proxy, pause);
        if (stage == Stage.CHAINED) WaitsProbe.onChainedProxyStarted(proxy, pause);

        Client maker = client(how);
        maker.send("GET", "/late", false);
        pause.await();
        Client other = client(how);
        java.util.concurrent.FutureTask<Integer> status = new java.util.concurrent.FutureTask<>(() -> other.status("/now"));
        Thread.ofVirtual().start(status);
        TestSupport.eventually("the other waits", () -> WaitsProbe.waiting(proxy) == 1);
        leave(maker, how);
        pause.goOn();
        assertEquals(200, status.get(20, TimeUnit.SECONDS));
        how.check(flows.await("the record", f -> f.request().uri().endsWith("/late")));
        // (The connection to the server itself may be one, to the chained proxy.)
        TestSupport.eventually("the streams given back", () -> streams() == (stage == Stage.CHAINED ? 1 : 0));
        assertEquals(200, client(how).status("/now"));
        assertEquals(1, pause.runs.get(), "makings");
        assertEquals(1, connected.get());
        assertEquals(1, server.accepts.get());
        assertEquals(List.of(), arrived);
        assertEquals(List.of(), server.resets);
        assertEquals(List.of("begun", "downstream_disconnect"), traced);
        if (stage != Stage.CHAINED) assertEquals(2, MetricsAssertions.value(stats, "cluster.direct.upstream_rq_total"), "requests");
        assertEquals(List.of(), failures);
        assertEquals(0, WaitsProbe.blamed(proxy));
        assertEquals(1, flows.records.stream().filter(f -> f.request().uri().endsWith("/late")).count());
    }

    private static void copy(Socket from, Socket to) {
        try {
            from.getInputStream().transferTo(to.getOutputStream());
            to.shutdownOutput();
        } catch (IOException e) {
            // (Closed.)
        }
    }

    /** A connection for one client alone that is ready once that client has closed its own is nobody's: it is closed. */
    @ParameterizedTest
    @EnumSource(value = Closes.class, names = {"H2_CLOSE", "H3_CLOSE"})
    void aConnectionOfItsOwnIsClosedWithIt(Closes how) throws Exception {
        start(how.http3(), Upstream.OWN, b -> b.plusActivityTracker(leaving));
        Pause pause = new Pause();
        closing.add(pause::goOn);
        WaitsProbe.onServerStarted(proxy, pause);
        Client client = client(how);
        client.send("GET", "/late", false);
        pause.await();
        leave(client, how);
        pause.goOn();
        how.check(flows.await("the record", f -> true));
        TestSupport.eventually("its connection closed", () -> server.connections.getFirst().transport.isClosed());
        assertEquals(0, Http2Probe.connections(proxy));
        assertEquals(List.of(), arrived);
    }

    /** The client leaves once the server's name is known, and before the connection is begun: no failure to connect. */
    @ParameterizedTest
    @EnumSource(value = Closes.class, names = {"H2_CLOSE", "H2_RESET", "H3_CLOSE", "H3_RESET"})
    void noConnectionIsBegunForOneThatLeft(Closes how) throws Exception {
        Pause pause = new Pause();
        closing.add(pause::goOn);
        resolved = pause;
        listen(TestBootstrap.bootstrap().withReverseProxy("http://localhost:" + silent().port()), how.http3());
        Client client = client(how);
        client.send("GET", "/late", false);
        pause.await();
        leave(client, how);
        pause.goOn();
        how.check(flows.await("the record", f -> f.request().uri().endsWith("/late")));
        assertEquals(0, connected.get());
        assertEquals(0, MetricsAssertions.value(stats, "cluster.direct.upstream_cx_connect_fail"));
        assertEquals(List.of(), failures);
        assertEquals(0, WaitsProbe.blamed(proxy));
    }

    /** So it is if the connection would be for others too: nothing has been begun that they could wait for. */
    @ParameterizedTest
    @EnumSource(value = Closes.class, names = {"H2_CLOSE", "H2_RESET", "H3_CLOSE", "H3_RESET"})
    void noConnectionForOthersIsBegunByOneThatLeft(Closes how) throws Exception {
        Pause pause = new Pause();
        closing.add(pause::goOn);
        chosen = pause;
        listen(TestBootstrap.bootstrap().withReverseProxy("h2c://localhost:" + silent().port()), how.http3());
        Client client = client(how);
        client.send("GET", "/late", false);
        pause.await();
        leave(client, how);
        pause.goOn();
        how.check(flows.await("the record", f -> f.request().uri().endsWith("/late")));
        assertEquals(0, connected.get());
        assertEquals(List.of(), failures);
    }

    /** The client leaves as the server allows its request the only stream: the next one has it, and nothing goes over TCP. */
    @ParameterizedTest
    @EnumSource(value = Closes.class, names = {"H2_CLOSE", "H2_RESET", "H3_CLOSE", "H3_RESET"})
    void anHttp3StreamThatCameAsItLeftIsGivenBack(Closes how) throws Exception {
        CertificateAuthority ca = CertificateAuthority.generate("Client Closes CA");
        H3TestOrigin origin = http3(ca, how, b -> b);
        Pause pause = new Pause();
        closing.add(pause::goOn);
        Http3Probe.onStreamAllowed(pause);
        try {
            Client client = client(how);
            client.send("GET", "/late", false);
            pause.await();
            leave(client, how);
        } finally {
            Http3Probe.onStreamAllowed(null);
            pause.goOn();
        }
        how.check(flows.await("the record", f -> f.request().uri().endsWith("/late")));
        assertEquals(200, client(how).status("/hello"));
        assertEquals(List.of(), arrived);
        assertEquals(1, MetricsAssertions.value(stats, "cluster.direct.upstream_rq_total"), "requests to the server");
        assertEquals(0, MetricsAssertions.value(stats, "http3.upstream.tcp_fallback"));
        assertEquals(1, origin.connections.get());
        assertEquals(List.of(), failures);
    }

    /** A server over HTTP/3 that allows one stream at a time (or {@code streams}), and a proxy that knows it does; over TCP, it notes each request. */
    private H3TestOrigin http3(CertificateAuthority ca, Closes how, UnaryOperator<HttpProxyServerBootstrap> more) throws Exception {
        return http3(ca, 1, how, more);
    }

    private H3TestOrigin http3(CertificateAuthority ca, int streams, Closes how, UnaryOperator<HttpProxyServerBootstrap> more)
            throws Exception {
        TestSupport.SamePort<H3TestOrigin> both = TestSupport.onSamePort(() -> TestSupport.httpsOrigin(
                ca.serverContext("localhost"), exchange -> {
                    arrived.add("over tcp");
                    exchange.getResponseHeaders().add("Alt-Svc", "h3=\":" + exchange.getLocalAddress().getPort() + "\"");
                    TestSupport.fixed(200, "over tcp").handle(exchange);
                }), port -> new H3TestOrigin(ca, port, TransportConfig.builder().maxConcurrentBidiStreams(streams).build()));
        closing.add(both.udp());
        closing.add(() -> both.tcp().stop(0));
        listen(more.apply(TestBootstrap.bootstrap().withReverseProxy("https://localhost:" + both.tcp().getAddress().getPort())
                .withManInTheMiddle(new CertificateAuthorityMitmManager(ca, ca.clientContext()))
                .withHttp3Upstream(true).withHttp3UpstreamHosts("localhost")
                .withHttp3Options(Http3Options.builder().upstreamHandshakeTimeout(Duration.ofSeconds(20)).build())), how.http3());
        return both.udp();
    }

    /** As {@link #aConnectionForOthersIsMadeToItsEnd}, over HTTP/3: the client leaves during the lookup for it. */
    @ParameterizedTest
    @EnumSource(value = Closes.class, names = {"H2_CLOSE", "H2_RESET", "H3_CLOSE", "H3_RESET"})
    void anHttp3ConnectionIsMadeToItsEnd(Closes how) throws Exception {
        Pause pause = new Pause();
        closing.add(pause::goOn);
        H3TestOrigin origin = http3(CertificateAuthority.generate("Client Closes CA"), how, b -> b.withServerResolver((host, port) -> {
            pause.run();
            return new InetSocketAddress(TestSupport.LOOPBACK, port);
        }));
        LookupsProbe.times(proxy, Duration.ofSeconds(50), Duration.ofSeconds(50));
        Client maker = client(how);
        maker.send("GET", "/late", false);
        pause.await();
        Client other = client(how);
        java.util.concurrent.FutureTask<Integer> status = new java.util.concurrent.FutureTask<>(() -> other.status("/hello"));
        Thread.ofVirtual().start(status);
        TestSupport.eventually("the other waits", () -> WaitsProbe.waiting(proxy) == 1);
        leave(maker, how);
        // (The maker is at it still: the other waits for its connection.)
        assertEquals(1, WaitsProbe.waiting(proxy));
        assertEquals(List.of(), flows.records.stream().filter(f -> f.request().uri().endsWith("/late")).toList());
        pause.goOn();
        assertEquals(200, status.get(20, TimeUnit.SECONDS));
        how.check(flows.await("the record", f -> f.request().uri().endsWith("/late")));
        assertEquals(1, pause.runs.get(), "lookups");
        assertEquals(1, origin.connections.get());
        assertEquals(List.of("localhost:" + origin.port() + " " + origin.port()), serversTold);
        assertEquals(List.of(), arrived);
        assertEquals(List.of(), failures);
    }

    /** The connection that it leaves behind, which nobody has used, gives its file descriptor to another that needs it. */
    @ParameterizedTest
    @EnumSource(value = Closes.class, names = {"H2_CLOSE", "H2_RESET", "H3_CLOSE", "H3_RESET"})
    void anHttp3ConnectionThatNobodyUsedGivesWay(Closes how) throws Exception {
        Pause pause = new Pause();
        closing.add(pause::goOn);
        H3TestOrigin origin = http3(CertificateAuthority.generate("Client Closes CA"), how, b -> {
            ConnectionLimitsProbe.descriptors(b, 64);
            // (With a profile each connection has a socket of its own.)
            return b.withHttp3Options(Http3Options.builder().upstreamProfile(org.microproxy.tls.BrowserProfile.chrome156())
                    .upstreamHandshakeTimeout(Duration.ofSeconds(20)).build()).withServerResolver((host, port) -> {
                        pause.run();
                        return new InetSocketAddress(TestSupport.LOOPBACK, port);
                    });
        });
        LookupsProbe.times(proxy, Duration.ofSeconds(50), Duration.ofSeconds(50));
        Client maker = client(how);
        maker.send("GET", "/late", false);
        pause.await();
        leave(maker, how);
        pause.goOn();
        how.check(flows.await("the record", f -> f.request().uri().endsWith("/late")));
        // (Its own end of the handshake comes after the proxy has done with it.)
        TestSupport.eventually("the server has it", () -> origin.connections.get() == 1);
        assertEquals(1, ConnectionLimitsProbe.servers(proxy));
        ConnectionLimitsProbe.fill(proxy, null).close();
        TestSupport.eventually("it is closed", () -> ConnectionLimitsProbe.servers(proxy) == 0);
        assertEquals(List.of(), arrived);
    }

    /** One whose client left as the HTTP/3 connection was made does not go to the server over an idle TCP connection instead. */
    @ParameterizedTest
    @EnumSource(value = Closes.class, names = {"H2_CLOSE", "H2_RESET", "H3_CLOSE", "H3_RESET"})
    void itTakesNoIdleTcpConnectionInstead(Closes how) throws Exception {
        Pause pause = new Pause();
        closing.add(pause::goOn);
        H3TestOrigin origin = http3(CertificateAuthority.generate("Client Closes CA"), how, b -> b.withHttp3UpstreamHosts()
                .withServerResolver((host, port) -> {
                    // (The first is for TCP, whose answer says that the server speaks HTTP/3.)
                    if (!arrived.isEmpty()) pause.run();
                    return new InetSocketAddress(TestSupport.LOOPBACK, port);
                }));
        LookupsProbe.times(proxy, Duration.ofSeconds(50), Duration.ofSeconds(50));
        assertEquals(200, client(how).status("/hello"));
        assertEquals(List.of("over tcp"), arrived);
        Client maker = client(how);
        maker.send("GET", "/late", false);
        pause.await();
        leave(maker, how);
        pause.goOn();
        how.check(flows.await("the record", f -> f.request().uri().endsWith("/late")));
        assertEquals(200, client(how).status("/hello"));
        assertEquals(List.of("over tcp"), arrived);
        assertEquals(1, origin.connections.get());
        assertEquals(2, MetricsAssertions.value(stats, "cluster.direct.upstream_rq_total"), "requests to the server");
        assertEquals(List.of(), failures);
    }

    private interface Step {
        void run() throws Exception;
    }

    /** Resets {@code client}'s request as it waits for {@code lock}, once {@code goesOn} has it go there. */
    private void resetAt(ReentrantLock lock, Client client, Closes how, Step goesOn) throws Exception {
        lock.lock();
        try {
            goesOn.run();
            TestSupport.eventually("it waits for the lock", lock::hasQueuedThreads);
            leave(client, how);
        } finally {
            lock.unlock();
        }
        how.check(flows.await("the record", f -> f.request().uri().endsWith("/late")));
    }

    /** A stream taken for one that has left would count against the two that the connection may have: others get both. */
    @ParameterizedTest
    @CsvSource({"H2_RESET, false", "H2_RESET, true", "H3_RESET, false", "H3_RESET, true"})
    void noStreamIsTakenForOneThatLeftAtTheLock(Closes how, boolean ofTheConnection) throws Exception {
        options.cleartext = true;
        server = new H2TestOrigin(null, options, this::answer);
        closing.add(server);
        listen(TestBootstrap.bootstrap().withReverseProxy("h2c://localhost:" + server.port())
                .withUpstreamMaxRequestsPerConnection(2), how.http3());
        assertEquals(200, client(how).status("/now"));
        Client client = client(how);
        resetAt(ofTheConnection ? WaitsProbe.http2StreamsLock(proxy) : WaitsProbe.http2Lock(proxy), client, how, () -> client.send("GET", "/late", false));
        assertEquals(200, client(how).status("/now"));
        assertEquals(1, server.accepts.get());
        assertEquals(2, MetricsAssertions.value(stats, "cluster.direct.upstream_rq_total"), "requests to the server");
        assertEquals(List.of(), failures);
    }

    /** Nor the first and only one of the connection that its request made, also if it left just before it took that one. */
    @ParameterizedTest
    @CsvSource({"H2_RESET, false", "H2_RESET, true", "H3_RESET, false", "H3_RESET, true"})
    void theOnlyStreamIsLeftToOthersByAMakerThatLeftAtTheLock(Closes how, boolean later) throws Exception {
        options.cleartext = true;
        server = new H2TestOrigin(null, options, this::answer);
        closing.add(server);
        listen(TestBootstrap.bootstrap().withReverseProxy("h2c://localhost:" + server.port())
                .withUpstreamMaxRequestsPerConnection(1), how.http3());
        Pause pause = new Pause();
        closing.add(pause::goOn);
        if (later) WaitsProbe.onStreamTaken(proxy, pause);
        else WaitsProbe.onServerStarted(proxy, pause);
        Client client = client(how);
        client.send("GET", "/late", false);
        pause.await();
        if (later) {
            leave(client, how);
            pause.goOn();
            how.check(flows.await("the record", f -> f.request().uri().endsWith("/late")));
        } else {
            resetAt(WaitsProbe.http2Lock(proxy), client, how, pause::goOn);
        }
        assertEquals(200, client(how).status("/now"));
        assertEquals(1, server.accepts.get());
        assertEquals(1, MetricsAssertions.value(stats, "cluster.direct.upstream_rq_total"), "requests to the server");
        assertEquals(List.of(), failures);
    }

    /** A maker that left takes a stream all the same for the tunnel through a chained proxy whose connection is there already. */
    @ParameterizedTest
    @EnumSource(value = Closes.class, names = {"H2_RESET", "H3_RESET"})
    void aConnectionForOthersIsMadeThroughOneThatIsThere(Closes how) throws Exception {
        CertificateAuthority ca = CertificateAuthority.generate("Client Closes CA");
        server = new H2TestOrigin(ca.serverContext("localhost"), options, this::answer);
        closing.add(server);
        HttpProxyServer chain = TestBootstrap.bootstrap().withPort(0).withHttp2Cleartext(true).start();
        closing.add(chain::abort);
        listen(TestBootstrap.bootstrap().withReverseProxy("https://localhost:" + server.port()).withPoolSharedMitmConnections(true)
                .withManInTheMiddle(new CertificateAuthorityMitmManager(ca, ca.clientContext()))
                .withChainProxyManager(ChainTestSupport.always(chained(chain.getListenAddress(), ChainedProxyType.HTTP, true))), how.http3());
        assertEquals(200, client(how).status("/now"));
        server.connections.getFirst().goAway(Integer.MAX_VALUE, ErrorCode.NO_ERROR);
        TestSupport.eventually("its connection is gone", () -> WaitsProbe.http2Listed(proxy) == 0);
        Pause pause = new Pause();
        closing.add(pause::goOn);
        WaitsProbe.onChainedProxyStreamTaken(proxy, pause);
        Client maker = client(how);
        maker.send("GET", "/late", false);
        pause.await();
        leave(maker, how);
        pause.goOn();
        how.check(flows.await("the record", f -> f.request().uri().endsWith("/late")));
        // (Nobody else has asked for one.)
        TestSupport.eventually("it is made", () -> WaitsProbe.http2Listed(proxy) == 1);
        assertEquals(200, client(how).status("/now"));
        assertEquals(2, server.accepts.get());
        assertEquals(1, pause.runs.get(), "makings");
        assertEquals(List.of(), failures);
    }

    /** As {@link #noStreamIsTakenForOneThatLeftAtTheLock}, on an HTTP/3 connection. */
    @ParameterizedTest
    @EnumSource(value = Closes.class, names = {"H2_RESET", "H3_RESET"})
    void noHttp3StreamIsTakenForOneThatLeftAtTheLock(Closes how) throws Exception {
        H3TestOrigin origin = http3(CertificateAuthority.generate("Client Closes CA"), how, b -> b.withUpstreamMaxRequestsPerConnection(2));
        assertEquals(200, client(how).status("/hello"));
        Client client = client(how);
        resetAt(WaitsProbe.http3StreamsLock(proxy), client, how, () -> client.send("GET", "/late", false));
        assertEquals(200, client(how).status("/hello"));
        assertEquals(1, origin.connections.get());
        assertEquals(List.of(), arrived);
        assertEquals(List.of(), failures);
    }

    /** As {@link #theOnlyStreamIsLeftToOthersByAMakerThatLeftAtTheLock}, over HTTP/3: it left just before the connection was there for all. */
    @ParameterizedTest
    @EnumSource(value = Closes.class, names = {"H2_CLOSE", "H2_RESET", "H3_CLOSE", "H3_RESET"})
    void theOnlyHttp3StreamIsLeftToOthersByAMakerThatLeft(Closes how) throws Exception {
        H3TestOrigin origin = http3(CertificateAuthority.generate("Client Closes CA"), how, b -> b.withUpstreamMaxRequestsPerConnection(1));
        Pause pause = new Pause();
        closing.add(pause::goOn);
        org.microproxy.impl.Http3Probe.onNewConnection(pause);
        try {
            Client client = client(how);
            client.send("GET", "/late", false);
            pause.await();
            leave(client, how);
            pause.goOn();
            how.check(flows.await("the record", f -> f.request().uri().endsWith("/late")));
        } finally {
            org.microproxy.impl.Http3Probe.onNewConnection(null);
        }
        assertEquals(200, client(how).status("/hello"));
        assertEquals(1, origin.connections.get());
        assertEquals(List.of(), arrived);
        assertEquals(List.of(), failures);
    }

    /** Taken, and the client left before it was opened: the connection, which has no other, does not wait for it. */
    @ParameterizedTest
    @CsvSource({"H2_RESET, false", "H2_RESET, true", "H3_RESET, false", "H3_RESET, true"})
    void anHttp3StreamThatIsNotOpenedIsGivenBack(Closes how, boolean later) throws Exception {
        Pause pause = new Pause();
        closing.add(pause::goOn);
        H3TestOrigin origin = http3(CertificateAuthority.generate("Client Closes CA"), how, b -> {
            b.withUpstreamMaxRequestsPerConnection(1);
            return later ? b : b.plusActivityTracker(new ActivityTracker() {
                @Override
                public void serverConnected(FullFlowContext flow, InetSocketAddress address) {
                    pause.run();
                }
            });
        });
        if (later) org.microproxy.impl.Http3Probe.onConnectionFound(spent -> pause.run());
        try {
            Client client = client(how);
            client.send("GET", "/late", false);
            pause.await();
            leave(client, how);
            pause.goOn();
            how.check(flows.await("the record", f -> f.request().uri().endsWith("/late")));
        } finally {
            org.microproxy.impl.Http3Probe.onConnectionFound(null);
        }
        MetricsAssertions.awaitValue(stats, "cluster.direct.upstream_cx_active", 0);
        assertEquals(200, client(how).status("/hello"));
        assertEquals(2, origin.connections.get());
        assertEquals(List.of(), arrived);
        assertEquals(List.of(), failures);
    }

    /** A connection that the server ended as it started is kept for nobody, whether its maker is still there or not. */
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void aConnectionThatEndedAsItStartedIsNotKept(boolean leaves) throws Exception {
        options.cleartext = true;
        server = new H2TestOrigin(null, options, this::answer);
        closing.add(server);
        listen(TestBootstrap.bootstrap().withReverseProxy("h2c://localhost:" + server.port()), false);
        Pause pause = new Pause();
        closing.add(pause::goOn);
        WaitsProbe.onServerStarted(proxy, pause);
        Client client = client(Closes.H2_RESET);
        client.send("GET", "/late", false);
        pause.await();
        server.connections.getFirst().transport.close();
        MetricsAssertions.awaitValue(stats, "cluster.direct.upstream_cx_active", 0);
        if (leaves) leave(client, Closes.H2_RESET);
        pause.goOn();
        FlowRecord record = flows.await("the record", f -> f.request().uri().endsWith("/late"));
        if (leaves) Closes.H2_RESET.check(record);
        else assertEquals(502, record.responseCode());
        assertEquals(0, WaitsProbe.http2Listed(proxy));
        assertEquals(200, client(Closes.H2_RESET).status("/now"));
        assertEquals(2, server.accepts.get());
    }

    /** The server allowed no stream in time, and the client left as its request was about to learn that: no fault of the server's. */
    @ParameterizedTest
    @EnumSource(value = Closes.class, names = {"H2_CLOSE", "H2_RESET", "H3_CLOSE", "H3_RESET"})
    void anHttp3ServerIsNotToBlameForOneThatLeftAsItsWaitEnded(Closes how) throws Exception {
        connectTimeout = 1000;
        H3TestOrigin origin = http3(CertificateAuthority.generate("Client Closes CA"), 0, how, b -> b);
        Pause pause = new Pause();
        closing.add(pause::goOn);
        WaitsProbe.onHttp3StreamWaited(pause);
        try {
            Client client = client(how);
            client.send("GET", "/late", false);
            pause.await();
            leave(client, how);
        } finally {
            WaitsProbe.onHttp3StreamWaited(null);
            pause.goOn();
        }
        how.check(flows.await("the record", f -> f.request().uri().endsWith("/late")));
        assertEquals(0, MetricsAssertions.value(stats, "http3.upstream.tcp_fallback"));
        assertEquals(0, MetricsAssertions.value(stats, "cluster.direct.upstream_cx_connect_fail"));
        assertEquals(1, Http3Probe.usableConnections(proxy));
        assertEquals(1, origin.connections.get());
        assertEquals(List.of(), arrived);
        assertEquals(List.of(), failures);
    }

    /** An address of a server that refuses connections, and that nobody else gets meanwhile. */
    private InetSocketAddress refusing() throws IOException {
        Socket bound = new Socket();
        closing.add(bound);
        bound.bind(new InetSocketAddress(TestSupport.LOOPBACK, 0));
        return (InetSocketAddress) bound.getLocalSocketAddress();
    }

    /** What a request does next whose attempt to connect has failed. */
    private enum Next { ASKS_FOR_A_STREAM, WAITS }

    private static Stream<Arguments> afterAFailure() {
        return Stream.of(Closes.H2_CLOSE, Closes.H2_RESET, Closes.H3_CLOSE, Closes.H3_RESET)
                .flatMap(how -> Stream.of(Next.values()).map(next -> Arguments.of(how, next)));
    }

    /** An attempt that failed before the client left has failed: filters, trackers and the trace hear of it, once, and of no other. */
    @ParameterizedTest
    @MethodSource("afterAFailure")
    void anAttemptThatHasFailedIsToldAsSuch(Closes how, Next next) throws Exception {
        Pause pause = new Pause();
        closing.add(pause::goOn);
        HttpProxyServerBootstrap b = TestBootstrap.bootstrap();
        if (next == Next.ASKS_FOR_A_STREAM) {
            b.withReverseProxy("h2c://localhost:" + refusing().getPort());
            attemptOver = pause;
        } else {
            b.withReverseProxy("http://origin.test:80").withChainedProxyRetryBackoff(RetryBackoff.fixed(Duration.ofSeconds(50)))
                    .withChainProxyManager(ChainTestSupport.always(chained(refusing(), ChainedProxyType.HTTP, false),
                            chained(refusing(), ChainedProxyType.HTTP, false)));
        }
        listen(b, how.http3());
        Client client = client(how);
        client.send("GET", "/late", false);
        if (next == Next.ASKS_FOR_A_STREAM) pause.await();
        else TestSupport.eventually("it waits", () -> traced.size() == 2);
        leave(client, how);
        pause.goOn();
        how.check(flows.await("the record", f -> f.request().uri().endsWith("/late")));
        assertEquals(1, failures.size(), failures.toString());
        assertTrue(failures.getFirst().startsWith("connection: "), failures.toString());
        assertEquals("1 0", attemptsFailed + " " + attemptsTold);
        assertEquals(2, traced.size(), traced.toString());
        assertEquals("begun", traced.getFirst());
        assertNotEquals("downstream_disconnect", traced.getLast());
    }

    /** A handshake with the server that began with the client's ends with the client's leaving, and is no failure of the server's. */
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void aHandshakeWithinATunnelEndsWithIt(boolean resets) throws Exception {
        CountDownLatch hello = new CountDownLatch(1);
        CountDownLatch ended = new CountDownLatch(1);
        TestSupport.RawServer raw = TestSupport.rawServer(socket -> {
            try {
                while (socket.getInputStream().read() >= 0) hello.countDown();
            } finally {
                ended.countDown();
            }
        }).mayFail();
        closing.add(raw);
        CertificateAuthority ca = CertificateAuthority.generate("Client Closes CA");
        listen(TestBootstrap.bootstrap().withManInTheMiddle(new CertificateAuthorityMitmManager(ca, ca.clientContext()))
                .onAllProtocols(p -> p.mitmServerHandshake(MitmServerHandshake.DEFERRED)), false);
        H2StreamClient client = H2StreamClient.cleartext(proxy.getListenAddress(), "localhost");
        closing.add(client);
        H2StreamClient.Stream tunnel = client.open(H2StreamClient.connect("localhost:" + raw.port()), false);
        assertEquals(200, tunnel.status());
        tunnel.out().write(TlsHellos.fromJdkClient("localhost"));
        assertTrue(hello.await(20, TimeUnit.SECONDS));
        if (resets) tunnel.reset(ErrorCode.CANCEL);
        else client.close();
        assertTrue(ended.await(20, TimeUnit.SECONDS));
        flows.await("the record", f -> f.request().method().equals(HttpMethod.CONNECT));
        assertEquals(List.of(), failures);
        assertEquals("0 0", attemptsFailed + " " + attemptsTold);
        assertEquals(List.of("begun", "downstream_disconnect"), traced);
        assertEquals(0, WaitsProbe.blamed(proxy));
    }

    /** The server failed once the client had left: the record says that the client did. */
    @ParameterizedTest
    @EnumSource(value = Closes.class, names = {"H2_CLOSE", "H2_RESET", "H3_CLOSE", "H3_RESET"})
    void aServerThatFailsAfterItLeftIsNotItsEnd(Closes how) throws Exception {
        Pause pause = new Pause();
        closing.add(pause::goOn);
        TestSupport.RawServer raw = TestSupport.rawServer(socket -> pause.run()).mayFail();
        closing.add(raw);
        listen(TestBootstrap.bootstrap().withReverseProxy("h2c://localhost:" + raw.port()), how.http3());
        Client client = client(how);
        client.send("GET", "/late", false);
        pause.await();
        leave(client, how);
        pause.goOn();
        how.check(flows.await("the record", f -> f.request().uri().endsWith("/late")));
        assertEquals(List.of(), failures.stream().filter(f -> !f.startsWith("connection: ")).toList());
    }
}

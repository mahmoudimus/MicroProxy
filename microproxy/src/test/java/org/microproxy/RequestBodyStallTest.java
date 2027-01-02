package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.mahmoudimus.http2.FrameWriter;
import io.github.mahmoudimus.http3.Http3FrameWriter;
import io.github.mahmoudimus.http3.Http3Settings;
import io.github.mahmoudimus.http3.Http3StreamType;
import io.github.mahmoudimus.quic.QuicConnection;
import io.github.mahmoudimus.quic.QuicServer;
import io.github.mahmoudimus.quic.QuicStream;
import io.github.mahmoudimus.quic.connection.ServerConfig;
import io.github.mahmoudimus.quic.connection.TransportConfig;
import io.github.mahmoudimus.quic.tls.CertifiedKey;
import io.github.mahmoudimus.quic.tls.TlsConfig;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.locks.LockSupport;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.EnumSource;
import org.microproxy.http.HttpObject;
import org.microproxy.impl.OutlierDetectionProbe;
import org.microproxy.impl.StallProbe;
import org.microproxy.tls.CertificateAuthority;
import org.microproxy.tls.CertificateAuthorityMitmManager;

/**
 * A server that stops reading a request whose body filters see: the exchange ends at the idle timeout, as
 * one without filters does, over every way to the server.
 */
@Timeout(value = 60, unit = TimeUnit.SECONDS)
class RequestBodyStallTest {

    private static final CertificateAuthority CA = CertificateAuthority.generate("Stall CA");
    /** More than the sockets on the way hold. */
    private static final int LARGE = 24_000_000;

    /** How the filters see the body: a piece at a time, or whole. */
    enum Seen { IN_PIECES, WHOLE }

    private final List<AutoCloseable> closing = new CopyOnWriteArrayList<>();
    private final ChainTestSupport.Proxies proxies = new ChainTestSupport.Proxies();
    private final RecordedFlows flows = new RecordedFlows();
    /** The idle timeout that a proxy starts with, and has again as a client connects: enough for one on a machine that stands still. */
    private static final Duration PATIENT = Duration.ofSeconds(30);
    /** The proxy that a request was sent to last. */
    private volatile HttpProxyServer tested;
    /** The idle timeout that it has once it has a request's head; null for the one it started with. */
    private volatile Duration fromHead;

    @AfterEach
    void close() throws Exception {
        StallProbe.answerBeforeStall(null);
        proxies.close();
        for (AutoCloseable c : closing) c.close();
    }

    private <T extends AutoCloseable> T closing(T c) {
        closing.add(c);
        return c;
    }

    /** An HTTP/1.1 server that reads a request's head, sends {@code answer}, and reads nothing more. */
    private int server(boolean tls, String answer) throws IOException {
        ServerSocket listener = closing(tls ? CA.serverContext("localhost").getServerSocketFactory().createServerSocket()
                : new ServerSocket());
        listener.setReceiveBufferSize(16_384);
        listener.bind(new InetSocketAddress(TestSupport.LOOPBACK, 0));
        Thread.ofVirtual().start(() -> {
            while (true) {
                try {
                    Socket s = closing(listener.accept());
                    Thread.ofVirtual().start(() -> {
                        try {
                            TestSupport.readUntil(s.getInputStream(), "\r\n\r\n");
                            TestSupport.write(s.getOutputStream(), answer);
                        } catch (IOException e) {
                            // the test's end
                        }
                    });
                } catch (IOException e) {
                    return;
                }
            }
        });
        return listener.getLocalPort();
    }

    /** An HTTP/2 server with windows for more than a request has, which reads no more than the proxy's first frame. */
    private int http2ServerThatReadsNothing() throws IOException {
        ServerSocket listener = closing(new ServerSocket());
        listener.setReceiveBufferSize(16_384);
        listener.bind(new InetSocketAddress(TestSupport.LOOPBACK, 0));
        Thread.ofVirtual().start(() -> {
            try {
                Socket s = closing(listener.accept());
                s.getInputStream().readNBytes(24 + 9);
                FrameWriter writer = new FrameWriter(s.getOutputStream());
                writer.writeSettings(Map.of(4, (long) Integer.MAX_VALUE)); // INITIAL_WINDOW_SIZE
                writer.writeSettingsAck();
                writer.writeWindowUpdate(0, Integer.MAX_VALUE - 65_535);
                writer.flush();
            } catch (IOException e) {
                // the test's end
            }
        });
        return listener.getLocalPort();
    }

    /** An HTTP/2 server that gives a stream its first window, and no more. */
    private int http2Server() throws Exception {
        CountDownLatch end = new CountDownLatch(1);
        H2TestOrigin.Options options = new H2TestOrigin.Options();
        options.cleartext = true;
        options.eagerCredit = false;
        H2TestOrigin origin = closing(new H2TestOrigin(null, options, stream -> end.await()));
        closing(end::countDown);
        return origin.port();
    }

    /**
     * An HTTP/3 server that reads no stream, and its TCP listener, which advertises it.
     *
     * @param idle its idle timeout
     * @param answersFirst whether a connection's first request is answered, with a body that goes on for ever
     */
    private int http3Server(boolean answersFirst, Duration idle) throws Exception {
        KeyPairGenerator keys = KeyPairGenerator.getInstance("EC");
        keys.initialize(256);
        KeyPair key = keys.generateKeyPair();
        CertifiedKey certified = new CertifiedKey(List.of(CA.issue(key.getPublic(), List.of("localhost")), CA.getCertificate()),
                key.getPrivate());
        ServerConfig config = ServerConfig.builder(TlsConfig.builder().alpnProtocols("h3").certificate(certified).build())
                .transport(TransportConfig.builder().maxIdleTimeout(idle).build()).build();
        TestSupport.SamePort<QuicServer> server = TestSupport.onSamePort(
                () -> TestSupport.httpsOrigin(CA.serverContext("localhost"), exchange -> {
                    exchange.getResponseHeaders().set("Alt-Svc", "h3=\":" + exchange.getLocalAddress().getPort() + "\"; ma=60");
                    exchange.sendResponseHeaders(200, -1);
                    exchange.close();
                }), port -> QuicServer.bind(new InetSocketAddress(TestSupport.LOOPBACK, port), config));
        closing(() -> server.tcp().stop(0));
        QuicServer quic = closing(server.udp());
        Thread.ofVirtual().start(() -> {
            while (true) {
                try {
                    QuicConnection connection = quic.accept();
                    if (answersFirst) Thread.ofVirtual().start(() -> answerFirst(connection));
                    QuicStream control = connection.openUnidirectionalStream();
                    Http3FrameWriter writer = new Http3FrameWriter(control.getOutputStream());
                    writer.writeStreamType(Http3StreamType.CONTROL);
                    writer.writeSettings(Http3Settings.builder().build());
                    writer.flush();
                } catch (IOException e) {
                    return;
                }
            }
        });
        return server.tcp().getAddress().getPort();
    }

    private static void answerFirst(QuicConnection connection) {
        try {
            QuicStream request = connection.acceptStream();
            while (!request.isBidirectional()) request = connection.acceptStream();
            Http3FrameWriter writer = new Http3FrameWriter(request.getOutputStream());
            writer.writeHeaders(new byte[] {0, 0, (byte) 0xd9}); // :status 200
            while (true) {
                writer.writeData(new byte[1]);
                writer.flush();
                LockSupport.parkNanos(TimeUnit.MILLISECONDS.toNanos(100));
            }
        } catch (IOException e) {
            // the test's end
        }
    }

    /**
     * A proxy whose idle timeout is {@code idleSeconds} for the server. A client connection takes its limit as it is
     * accepted and keeps it; the ways to servers take theirs later. So a short timeout begins as the proxy has a
     * request's head ({@link #headRead}), and a client has the long one ({@link #patient}): it may be late with its
     * head or its body, which is not what these tests are about.
     */
    private HttpProxyServerBootstrap proxy(Seen seen, int idleSeconds) {
        Duration idle = Duration.ofSeconds(idleSeconds);
        boolean shortOne = idleSeconds > 0 && idle.compareTo(PATIENT) < 0;
        fromHead = shortOne ? idle : null;
        HttpProxyServerBootstrap b = TestBootstrap.bootstrap().plusActivityTracker(flows)
                .withManInTheMiddle(new CertificateAuthorityMitmManager(CA, CA.clientContext()))
                .withIdleConnectionTimeout(shortOne ? PATIENT : idle);
        return seen == Seen.WHOLE ? b.withFiltersSource(new HttpFiltersSourceAdapter() {
            @Override
            public HttpFilters filterRequest(org.microproxy.http.HttpRequest request, FlowContext flow) {
                headRead();
                return super.filterRequest(request, flow);
            }

            @Override
            public int getMaximumRequestBufferSizeInBytes() {
                return LARGE;
            }
        }) : b.withFiltersSource((request, flow) -> {
            headRead();
            return new HttpFiltersAdapter(request, flow) {
                @Override
                public org.microproxy.http.HttpResponse clientToProxyRequest(HttpObject httpObject) {
                    return null;
                }
            };
        });
    }

    /** The proxy has a request's head, and no connection for it yet: the idle timeout of the test begins. */
    private void headRead() {
        HttpProxyServer proxy = tested;
        Duration idle = fromHead;
        if (proxy != null && idle != null) proxy.setIdleConnectionTimeout(idle);
    }

    /**
     * Has the answer of a server that stopped reading waited for: the server may be late with it as well, and it is
     * the answer that a test is about, not the moment it comes at.
     */
    private static void answersMayBeLate() {
        StallProbe.answerBeforeStall(PATIENT);
    }

    /** Before a client connects to {@code proxy}: its connection gets the long limit. */
    private void patient(HttpProxyServer proxy) {
        tested = proxy;
        if (fromHead != null) proxy.setIdleConnectionTimeout(PATIENT);
    }

    /** {@link #proxy} for {@link #http3Server}. After a longer handshake a request goes over TCP, and is answered there. */
    private HttpProxyServerBootstrap http3Proxy(Seen seen, int idleSeconds, int port) {
        return proxy(seen, idleSeconds).withHttp3Upstream(true)
                .withHttp3Options(Http3Options.builder().upstreamHandshakeTimeout(Duration.ofSeconds(30)).build())
                .withReverseProxy("https://localhost:" + port);
    }

    /** Sends a large POST; returns the status it is answered with. */
    private int post(HttpProxyServer proxy, String uri, String... lines) throws Exception {
        patient(proxy);
        Socket client = closing(new Socket(TestSupport.LOOPBACK, proxy.getListenAddress().getPort()));
        client.setSoTimeout(40_000);
        Thread.ofVirtual().start(() -> {
            try {
                TestSupport.write(client.getOutputStream(), "POST " + uri + " HTTP/1.1\r\nHost: localhost\r\nContent-Length: "
                        + LARGE + "\r\n" + String.join("", lines) + "\r\n");
                client.getOutputStream().write(new byte[LARGE]);
            } catch (IOException e) {
                // answered before all of it was sent
            }
        });
        while (true) {
            int status = ChainTestSupport.status(TestSupport.readUntil(client.getInputStream(), "\r\n\r\n"));
            if (status >= 200 || status == 101) return status;
        }
    }

    private FlowRecord posted() {
        return flows.await("the POST's record", r -> r.request() != null && r.request().method().name().equals("POST"));
    }

    private void timedOut(HttpProxyServer proxy, String uri) throws Exception {
        assertEquals(504, post(proxy, uri));
        FlowRecord r = posted();
        assertEquals("proxy_failure:server_timeout", r.responseCodeDetails());
        assertEquals(Set.of(ResponseFlag.UPSTREAM_REQUEST_TIMEOUT), Set.copyOf(r.responseFlags()));
    }

    /** {@link #timedOut} after one idle timeout: nothing is waited for once more, which would make it two. */
    private void timedOutOnce(HttpProxyServer proxy, String uri, String... lines) throws Exception {
        assertEquals(504, post(proxy, uri, lines));
        FlowRecord r = posted();
        assertEquals("proxy_failure:server_timeout", r.responseCodeDetails());
        Duration took = r.duration().orElseThrow();
        assertTrue(took.compareTo(Duration.ofSeconds(2 * IDLE_ONCE)) < 0, "after " + took);
    }

    /** The idle timeout of {@link #timedOutOnce}, in seconds: so long that a slow machine does not take a second one. */
    private static final int IDLE_ONCE = 4;

    /** The ways to an HTTP/1.1 server; {@code _TLS}: with TLS to the server itself. */
    enum Route { PLAIN, TLS, HTTP_PROXY, HTTP_PROXY_TLS, TLS_PROXY_TLS, SOCKS_PROXY, HTTP2_PROXY_TLS }

    private ChainedProxy chained(Route route) {
        return switch (route) {
            case PLAIN, TLS -> null;
            case HTTP_PROXY, HTTP_PROXY_TLS ->
                ChainTestSupport.http(proxies.start(TestBootstrap.bootstrap()).getListenAddress());
            case TLS_PROXY_TLS -> ChainTestSupport.encrypted(proxies.start(TestBootstrap.bootstrap()
                    .withSslContextSource(() -> CA.serverContext("localhost")).withAuthenticateSslClients(false))
                    .getListenAddress(), CA.clientContext());
            case SOCKS_PROXY -> ChainTestSupport.socks(proxies.start(TestBootstrap.bootstrap().withSocksServer(true))
                    .getListenAddress(), ChainedProxyType.SOCKS5, null, null);
            case HTTP2_PROXY_TLS -> Http2ChainedProxyTest.chained(proxies.start(TestBootstrap.bootstrap()
                    .withHttp2Cleartext(true)).getListenAddress(), true, false, null, null);
        };
    }

    private HttpProxyServer to(Route route, HttpProxyServerBootstrap b, String answer) throws Exception {
        boolean tls = route.name().endsWith("TLS");
        ChainedProxy chained = chained(route);
        if (chained != null) b = b.withChainProxyManager(ChainTestSupport.always(chained));
        return proxies.start(b.withReverseProxy((tls ? "https" : "http") + "://localhost:" + server(tls, answer)));
    }

    @ParameterizedTest
    @EnumSource
    void aBodyInPiecesEndsAtTheIdleTimeout(Route route) throws Exception {
        timedOut(to(route, proxy(Seen.IN_PIECES, 1), ""), "/");
    }

    @ParameterizedTest
    @EnumSource
    void aWholeBodyEndsAtTheIdleTimeout(Route route) throws Exception {
        timedOut(to(route, proxy(Seen.WHOLE, 1), ""), "/");
    }

    @ParameterizedTest
    @EnumSource
    void anHttp2ServersWindowThatStaysShutIsATimeout(Seen seen) throws Exception {
        timedOutOnce(proxies.start(proxy(seen, IDLE_ONCE).withReverseProxy("h2c://127.0.0.1:" + http2Server())), "/");
    }

    /** With window enough it is the connection's socket that takes no more: the exchange that writes to it timed out. */
    @ParameterizedTest
    @EnumSource
    void anHttp2ServerThatReadsNoFramesIsATimeout(Seen seen) throws Exception {
        timedOut(proxies.start(proxy(seen, 1).withReverseProxy("h2c://127.0.0.1:" + http2ServerThatReadsNothing())), "/");
    }

    /** Over HTTP/3 too, also while another stream keeps the connection from idling. */
    @ParameterizedTest
    @CsvSource({"IN_PIECES, false", "IN_PIECES, true", "WHOLE, false", "WHOLE, true"})
    void overHttp3TooItIsATimeout(Seen seen, boolean busy) throws Exception {
        HttpProxyServer http3 = proxies.start(http3Proxy(seen, 1, http3Server(busy, Duration.ofSeconds(30))));
        assertEquals(200, ChainTestSupport.status(TestSupport.rawExchange(http3.getListenAddress(),
                "GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")));
        if (busy) {
            Socket other = closing(new Socket(TestSupport.LOOPBACK, http3.getListenAddress().getPort()));
            other.setSoTimeout(20_000);
            TestSupport.write(other.getOutputStream(), "GET /other HTTP/1.1\r\nHost: localhost\r\n\r\n");
            assertEquals(200, ChainTestSupport.status(TestSupport.readUntil(other.getInputStream(), "\r\n\r\n")));
        }
        timedOut(http3, "/");
    }

    /** What the server answered before it stopped reading reaches the client, over TLS as over TCP. */
    @ParameterizedTest
    @CsvSource({"PLAIN, IN_PIECES", "PLAIN, WHOLE", "TLS, IN_PIECES", "TLS, WHOLE", "HTTP_PROXY_TLS, IN_PIECES"})
    void anEarlyAnswerIsRelayed(Route route, Seen seen) throws Exception {
        answersMayBeLate();
        HttpProxyServer proxy = to(route, proxy(seen, 1), "HTTP/1.1 413 Too Large\r\nContent-Length: 0\r\n\r\n");
        assertEquals(413, post(proxy, "/"));
        assertEquals("via_upstream", posted().responseCodeDetails());
        flows.records.clear();
        assertEquals(413, post(proxy, "/"), "on another connection: the first takes no more");
    }

    /** An answer that comes as the write is ended counts as well, by whatever time there is for it. */
    @ParameterizedTest
    @EnumSource
    void anAnswerToTheEndIsRelayed(Seen seen) throws Exception {
        ServerSocket listener = closing(new ServerSocket());
        listener.setReceiveBufferSize(16_384);
        listener.bind(new InetSocketAddress(TestSupport.LOOPBACK, 0));
        CountDownLatch ended = new CountDownLatch(1);
        Thread.ofVirtual().start(() -> {
            try {
                Socket s = closing(listener.accept());
                ended.await();
                s.getInputStream().transferTo(java.io.OutputStream.nullOutputStream());
                LockSupport.parkNanos(TimeUnit.MILLISECONDS.toNanos(200)); // (Not at once: a look would not do.)
                TestSupport.write(s.getOutputStream(), "HTTP/1.1 413 Too Large\r\nContent-Length: 0\r\n\r\n");
            } catch (IOException | InterruptedException e) {
                // the test's end
            }
        });
        StallProbe.answerBeforeStall(Duration.ofSeconds(30));
        try {
            HttpProxyServer proxy = proxies.start(proxy(seen, 1)
                    .withReverseProxy("http://localhost:" + listener.getLocalPort()));
            StallProbe.onAnswerBeforeStall(ended::countDown);
            assertEquals(413, post(proxy, "/"));
        } finally {
            StallProbe.onAnswerBeforeStall(null);
            StallProbe.answerBeforeStall(null);
        }
    }

    /**
     * A connection that others share fails for them, for whatever reason the one that wrote timed out: for
     * one that waits for its response, and for one that waits for window to write.
     */
    @ParameterizedTest
    @CsvSource({"CARRIER_STALLED, false", "CARRIER_STALLED, true", "ANOTHER_STALLED, false", "ANOTHER_STALLED, true"})
    void aStallIsTheTimeoutOfTheOneThatWrote(StallProbe.Failure failure, boolean otherWrites) throws Exception {
        CountDownLatch end = new CountDownLatch(1);
        CountDownLatch waits = new CountDownLatch(1);
        H2TestOrigin.Options options = new H2TestOrigin.Options();
        options.cleartext = true;
        options.eagerCredit = false;
        try (H2TestOrigin origin = new H2TestOrigin(null, options, stream -> {
            // (Taken, but not read: that would give window back.)
            TestSupport.eventually("the first window used up", () -> !otherWrites
                    || stream.inbound.stream().mapToInt(o -> o instanceof byte[] b ? b.length : 0).sum() == 65_535);
            waits.countDown();
            end.await();
        })) {
            HttpProxyServer proxy = proxies.start(proxy(Seen.WHOLE, 30).withHttp2Cleartext(true)
                    .withReverseProxy("h2c://127.0.0.1:" + origin.port()));
            // (One client's streams share a connection to the server.)
            try (H2TestClient c = H2TestClient.cleartext(proxy.getListenAddress(), "localhost").handshake()) {
                c.headers(1, c.request(otherWrites ? "POST" : "GET", "/other"), !otherWrites);
                for (int n = 1; otherWrites && n <= 5; n++) c.data(1, new byte[16_384], n == 5);
                waits.await();
                StallProbe.nextWriteFails(failure);
                c.headers(3, c.request("POST", "/"), false);
                c.data(3, new byte[10], true);
                assertEquals(failure == StallProbe.Failure.CARRIER_STALLED ? 504 : 502, c.response(3).status());
                assertEquals(502, c.response(1).status(), "its connection failed, it did not time out");
            }
        } finally {
            StallProbe.nextWriteFails(null);
            end.countDown();
        }
    }

    /** The client's next request does not go to the connection whose output has ended, though its answer was whole. */
    @Test
    void theNextRequestGoesToAnotherConnection() throws Exception {
        answersMayBeLate();
        AtomicInteger attempts = new AtomicInteger();
        int port = server(false, "HTTP/1.1 413 Too Large\r\nContent-Length: 0\r\n\r\n");
        HttpProxyServer proxy = proxies.start(proxy(Seen.WHOLE, 1).withReverseProxy("http://localhost:" + port)
                .withFiltersSource(new HttpFiltersSourceAdapter() {
                    @Override
                    public HttpFilters filterRequest(org.microproxy.http.HttpRequest request, FlowContext flow) {
                        // (The short time is for the server of the first request, which stops reading.)
                        if (attempts.get() == 0) headRead();
                        return new HttpFiltersAdapter(request, flow) {
                            @Override
                            public void proxyToServerRequestSending() {
                                // (The connection to the server is made, with its time. The client's next wait takes
                                // the proxy's anew, and the second request's server only answers: the long one.)
                                patient(tested);
                                attempts.incrementAndGet();
                            }
                        };
                    }

                    @Override
                    public int getMaximumRequestBufferSizeInBytes() {
                        return LARGE;
                    }
                }));
        patient(proxy);
        try (Socket client = new Socket(TestSupport.LOOPBACK, proxy.getListenAddress().getPort())) {
            client.setSoTimeout(40_000);
            for (int request = 1; request <= 2; request++) {
                int length = request == 1 ? LARGE : 0;
                TestSupport.write(client.getOutputStream(), "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: "
                        + length + "\r\n\r\n");
                client.getOutputStream().write(new byte[length]);
                assertEquals(413, ChainTestSupport.status(TestSupport.readUntil(client.getInputStream(), "\r\n\r\n")));
                assertEquals(request, attempts.get(), "a request was tried on a connection that takes none");
            }
        }
    }

    /** QUIC's own idle time may end the connection before the limit ends the write: that is the same timeout. */
    @ParameterizedTest
    @EnumSource
    void quicsIdleTimeIsTheSameTimeout(Seen seen) throws Exception {
        HttpProxyServer http3 = proxies.start(http3Proxy(seen, 20, http3Server(false, Duration.ofSeconds(1))));
        assertEquals(200, ChainTestSupport.status(TestSupport.rawExchange(http3.getListenAddress(),
                "GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")));
        timedOut(http3, "/");
    }

    /** What came of an answer is not waited for again: the idle timeout is over. */
    @ParameterizedTest
    @CsvSource({"IN_PIECES, HTTP/1.1 103 Early Hints||", "WHOLE, HTTP/1.1 103 Early Hints||",
        "IN_PIECES, HTTP/1.1 200 OK|Content-", "WHOLE, HTTP/1.1 200 OK|Content-"})
    void halfAnAnswerIsNone(Seen seen, String answer) throws Exception {
        timedOutOnce(to(Route.PLAIN, proxy(seen, IDLE_ONCE), answer.replace("|", "\r\n")), "/");
    }

    /** A tunnel to a server that reads nothing would be one without a way there. */
    @ParameterizedTest
    @EnumSource
    void noTunnelOpensToAServerThatReadsNothing(Seen seen) throws Exception {
        HttpProxyServer proxy = to(Route.PLAIN, proxy(seen, 1),
                "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: other\r\n\r\n");
        assertEquals(504, post(proxy, "/", "Connection: Upgrade\r\n", "Upgrade: other\r\n"));
        assertEquals("proxy_failure:server_timeout", posted().responseCodeDetails());
    }

    /** Trackers are not told that a request was sent whose body the server did not take. */
    @Test
    void aWholeBodyThatWasNotSentIsNotSaidToBe() throws Exception {
        answersMayBeLate();
        AtomicInteger sent = new AtomicInteger();
        HttpProxyServer proxy = to(Route.PLAIN, proxy(Seen.WHOLE, 1).plusActivityTracker(new ActivityTracker() {
            @Override
            public void requestSentToServer(FullFlowContext flow, org.microproxy.http.HttpRequest request) {
                sent.incrementAndGet();
            }
        }), "HTTP/1.1 413 Too Large\r\nContent-Length: 0\r\n\r\n");
        assertEquals(413, post(proxy, "/"));
        assertTrue(posted().timings().requestSentNanos() < 0);
        assertEquals(0, sent.get());
    }

    /** One failure for outlier detection, a gateway's, not one for the write and one for the timeout. */
    @ParameterizedTest
    @EnumSource
    void itIsOneFailureOfTheServers(Seen seen) throws Exception {
        // (The server that the proxy speaks to: a chained proxy that takes no body, nor answers whether it is there.)
        ChainedProxy chained = ChainTestSupport.http(new InetSocketAddress(TestSupport.LOOPBACK, server(false, "")));
        String target = "one.test:80";
        HttpProxyServer proxy = proxies.start(proxy(seen, 1).withChainProxyManager((request, queue, details) -> {
            queue.add(chained);
            queue.add(ChainedProxyAdapter.FALLBACK_TO_DIRECT_CONNECTION);
        }).withMetrics(true).withConnectTimeout(300)
                .withOutlierDetection(OutlierDetection.builder().consecutive5xx(2).maxEjectionPercent(100).build()));
        assertEquals(504, post(proxy, "http://" + target + "/"));
        String checked = "cluster.localhost_" + chained.getChainedProxyAddress().getPort() + ".outlier_detection.proxy_checks_failed";
        MetricsAssertions.awaitValue(proxy.getStats(), checked, 1);
        assertFalse(OutlierDetectionProbe.ejected(proxy, chained, target), "after one");
        assertEquals(504, post(proxy, "http://" + target + "/"));
        TestSupport.eventually("ejected after two", () -> OutlierDetectionProbe.ejected(proxy, chained, target));
    }

    /** Without an idle timeout nothing bounds the write: {@code max_stream_duration} ends the exchange. */
    @Test
    void withoutAnIdleTimeoutThereIsNoLimit() throws Exception {
        HttpProxyServer proxy = to(Route.PLAIN, proxy(Seen.IN_PIECES, 0).withMaxStreamDuration(Duration.ofSeconds(2)), "");
        assertEquals(408, post(proxy, "/"));
        assertEquals("max_duration_timeout", posted().responseCodeDetails());
    }
}

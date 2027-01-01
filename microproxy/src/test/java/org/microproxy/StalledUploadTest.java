package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.microproxy.TestSupport.eventually;
import static org.microproxy.TestSupport.readUntil;
import static org.microproxy.TestSupport.write;

import com.sun.net.httpserver.HttpsServer;
import io.github.mahmoudimus.http2.ErrorCode;
import io.github.mahmoudimus.http3.HeaderField;
import io.github.mahmoudimus.http3.Http3FrameWriter;
import io.github.mahmoudimus.http3.QpackEncoder;
import io.github.mahmoudimus.quic.connection.TransportConfig;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManagerFactory;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.microproxy.http.HttpMethod;
import org.microproxy.http.HttpObject;
import org.microproxy.http.HttpRequest;
import org.microproxy.http.HttpResponse;
import org.microproxy.impl.UploadProbe;
import org.microproxy.stats.StatsRegistry;
import org.microproxy.tls.CertificateAuthority;
import org.microproxy.tls.CertificateAuthorityMitmManager;
import org.microproxy.tls.SelfSignedSslContextSource;

/**
 * A client that leaves its request unfinished is what the proxy waits for, and not the server: a timeout
 * meanwhile is the client's, whichever ends first. Otherwise any client could have a healthy server
 * ejected for everybody. A server that does not answer a whole request, or does not read one, is to blame.
 */
@Timeout(90)
class StalledUploadTest {

    private static final SelfSignedSslContextSource TLS = new SelfSignedSslContextSource();
    private static CertificateAuthority originCa;
    private static CertificateAuthority proxyCa;

    private final List<AutoCloseable> closeables = new CopyOnWriteArrayList<>();
    private final List<FlowRecord> records = new CopyOnWriteArrayList<>();
    private final AtomicInteger uploads = new AtomicInteger();
    private HttpProxyServer proxy;

    @BeforeAll
    static void authorities() {
        originCa = CertificateAuthority.generate("Stalled Upload Origin CA");
        proxyCa = CertificateAuthority.generate("Stalled Upload Proxy CA");
    }

    @AfterEach
    void tearDown() throws Exception {
        UploadProbe.pumpStarted(null);
        UploadProbe.ending(null);
        UploadProbe.overdue(Duration.ofSeconds(3), Duration.ofSeconds(1));
        for (AutoCloseable c : closeables.reversed()) c.close();
    }

    /** A reverse proxy on TLS for every client's protocol, to a server that speaks {@code upstream}, with outlier detection. */
    private HttpProxyServerBootstrap proxyTo(String upstream) throws Exception {
        HttpProxyServerBootstrap b = TestBootstrap.bootstrap().withPort(0).withSslContextSource(TLS).withHttp3(true).withMetrics(true)
                .withOutlierDetection(OutlierDetection.builder().consecutive5xx(1).consecutiveGatewayFailure(1)
                        .baseEjectionTime(Duration.ofMinutes(5)).maxEjectionPercent(100).build())
                .plusActivityTracker(new ActivityTracker() {
                    @Override
                    public void flowEnded(FlowRecord record) {
                        records.add(record);
                    }
                });
        switch (upstream) {
            case "h1" -> {
                TestSupport.RawServer server = TestSupport.rawServer(s -> {
                    while (true) {
                        String head = readUntil(s.getInputStream(), "\r\n\r\n");
                        if (head.isEmpty()) return;
                        if (head.startsWith("GET ")) {
                            write(s.getOutputStream(), "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
                            continue;
                        }
                        uploads.incrementAndGet();
                        while (s.getInputStream().read() >= 0) { } // (never answers)
                        return;
                    }
                });
                closeables.add(server);
                b.withReverseProxy("http://127.0.0.1:" + server.port());
            }
            case "h2" -> {
                H2TestOrigin.Options options = new H2TestOrigin.Options();
                options.cleartext = true;
                H2TestOrigin server = new H2TestOrigin(null, options, s -> {
                    if (s.headers.stream().anyMatch(h -> h.name().equals(":method") && h.value().equals("GET"))) {
                        s.respond(200, false);
                        s.data("ok".getBytes(StandardCharsets.US_ASCII), true);
                        return;
                    }
                    uploads.incrementAndGet();
                    s.readBody();
                    Thread.sleep(60_000);
                });
                closeables.add(server);
                b.withReverseProxy("h2c://127.0.0.1:" + server.port());
            }
            default -> {
                TestSupport.SamePort<H3TestOrigin> origin = TestSupport.onSamePort(
                        () -> TestSupport.httpsOrigin(originCa.serverContext("localhost", "127.0.0.1"), TestSupport.fixed(200, "ok")),
                        port -> new H3TestOrigin(originCa, port));
                HttpsServer tcp = origin.tcp();
                closeables.add(() -> tcp.stop(0));
                closeables.add(origin.udp()::close);
                b.withReverseProxy("https://localhost:" + tcp.getAddress().getPort())
                        .withManInTheMiddle(new CertificateAuthorityMitmManager(proxyCa, originCa.clientContext()))
                        .withHttp3Upstream(true).withHttp3UpstreamHosts("localhost");
            }
        }
        return b;
    }

    private void start(HttpProxyServerBootstrap b) {
        proxy = b.start();
        closeables.add(proxy::abort);
    }

    private InetSocketAddress address() {
        return new InetSocketAddress(TestSupport.LOOPBACK, proxy.getListenAddress().getPort());
    }

    /** What the client of {@code protocol} gets for a request that declares ten bytes and sends {@code body}: a status, or none. */
    private String upload(String protocol, String body) throws Exception {
        return upload(protocol, "PUT", body);
    }

    private String upload(String protocol, String method, String body) throws Exception {
        switch (protocol) {
            case "h1" -> {
                Socket plain = new Socket(address().getAddress(), address().getPort());
                try (SSLSocket s = (SSLSocket) trust().getSocketFactory().createSocket(plain, "localhost",
                        address().getPort(), true)) {
                    s.setSoTimeout(30_000);
                    write(s.getOutputStream(), method + " /stall HTTP/1.1\r\nHost: localhost\r\nContent-Length: 10\r\n\r\n" + body);
                    String answer = readUntil(s.getInputStream(), "\r\n\r\n");
                    if (answer.isEmpty()) return "none";
                    // (To its end: a client that leaves before is one that left, on the record too.)
                    String length = WebSocketTestSupport.header(answer, "Content-Length");
                    if (length != null) s.getInputStream().readNBytes(Integer.parseInt(length));
                    return answer.substring(9, 12);
                }
            }
            case "h2" -> {
                try (H2StreamClient c = H2StreamClient.tls(address(), trust(), "localhost")) {
                    H2StreamClient.Stream s = c.open(c.request(method, "/stall", "content-length", "10"), false);
                    byte[] bytes = body.getBytes(StandardCharsets.US_ASCII);
                    if (bytes.length == 10) {
                        s.end(bytes);
                    } else if (bytes.length > 0) {
                        s.out().write(bytes);
                        s.out().flush();
                    }
                    String status = "" + s.status();
                    // (Its end, the proxy's doing, comes before the client closes.)
                    s.awaitEnd();
                    return status;
                }
            }
            default -> {
                try (H3TestClient c = H3TestClient.connect(address(), "localhost", TLS.getCertificate())) {
                    // (QUIC's idle timeout is the proxy's: other requests keep the connection.)
                    AtomicBoolean over = new AtomicBoolean();
                    Thread others = Thread.ofVirtual().start(() -> {
                        try {
                            while (!over.get()) {
                                c.get("/hello");
                                Thread.sleep(50);
                            }
                        } catch (IOException | InterruptedException e) {
                            // the test is over
                        }
                    });
                    closeables.add(others::interrupt);
                    try {
                        H3TestClient.Tunnel s = c.open(List.of(new HeaderField(":method", method), new HeaderField(":scheme", "https"),
                                new HeaderField(":authority", "localhost"), new HeaderField(":path", "/stall"),
                                new HeaderField("content-length", "10")));
                        return "" + s.status;
                    } finally {
                        // (None of them is left amid its answer.)
                        over.set(true);
                        others.join();
                    }
                }
            }
        }
    }

    private static SSLContext trust() throws Exception {
        KeyStore store = KeyStore.getInstance(KeyStore.getDefaultType());
        store.load(null, null);
        store.setCertificateEntry("proxy", TLS.getCertificate());
        TrustManagerFactory trust = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        trust.init(store);
        SSLContext context = SSLContext.getInstance("TLS");
        context.init(null, trust.getTrustManagers(), null);
        return context;
    }

    private long stats(String suffix) {
        StatsRegistry r = proxy.getStats();
        return r.metrics().stream().map(m -> m.name()).filter(n -> n.startsWith("cluster.") && n.endsWith("." + suffix))
                .mapToLong(n -> MetricsAssertions.value(r, n)).sum();
    }

    /** The server serves the next client, and nothing was counted against it. */
    private void assertServerBlameless() throws Exception {
        assertServerBlameless(true);
    }

    private void assertServerBlameless(boolean asked) throws Exception {
        if (asked) try (H2StreamClient c = H2StreamClient.tls(address(), trust(), "localhost")) {
            H2StreamClient.Stream s = c.open(c.request("GET", "/hello"), true);
            assertEquals(200, s.status());
            s.awaitEnd();
        }
        for (String s : List.of("upstream_rq_timeout", "upstream_rq_per_try_timeout", "upstream_rq_retry", "upstream_rq_rx_reset",
                "ejections_detected_consecutive_5xx", "ejections_detected_consecutive_gateway_failure")) {
            assertEquals(0, stats(s), s);
        }
    }

    private FlowRecord record() {
        eventually("the record", () -> records.stream().anyMatch(r -> r.request() != null && r.request().uri().endsWith("/stall")));
        return records.stream().filter(r -> r.request() != null && r.request().uri().endsWith("/stall")).findFirst().orElseThrow();
    }

    /** Equal limits, and the client's wait begins later: the server's ends first. */
    @ParameterizedTest
    @CsvSource({"h1,h1", "h1,h2", "h1,h3", "h2,h1", "h2,h2", "h2,h3", "h3,h1", "h3,h2", "h3,h3"})
    void theServersIdleTimeoutEndsFirst(String client, String upstream) throws Exception {
        UploadProbe.pumpStarted(() -> {
            try {
                Thread.sleep(400);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        });
        start(proxyTo(upstream).withIdleConnectionTimeout(Duration.ofMillis(800)));
        String status = upload(client, "");
        // (An HTTP/3 connection that ends for its own idle timeout does so while the client's may still go on.)
        if (!client.equals("h1") || !upstream.equals("h3") || !status.equals("408")) {
            assertEquals(client.equals("h1") ? "none" : "408", status);
        }
        FlowRecord r = record();
        assertEquals("[STREAM_IDLE_TIMEOUT]", r.responseFlags().toString());
        assertEquals("stream_idle_timeout", r.responseCodeDetails());
        assertServerBlameless();
    }

    /** A client allowed longer pauses than the server's idle timeout keeps them; and one without any limit is not waited for for ever. */
    @ParameterizedTest
    @CsvSource({"h2,h1,1500", "h2,h2,1500", "h3,h1,1500", "h3,h3,1500", "h2,h1,0", "h3,h1,0"})
    void aLongerStreamIdleTimeout(String client, String upstream, int streamIdle) throws Exception {
        start(proxyTo(upstream).withIdleConnectionTimeout(Duration.ofMillis(300))
                .withStreamIdleTimeout(Duration.ofMillis(streamIdle)));
        long started = System.nanoTime();
        assertEquals("408", upload(client, ""));
        assertTrue(System.nanoTime() - started >= Math.max(300, streamIdle) * 900_000L, "ended before its time");
        assertEquals("stream_idle_timeout", record().responseCodeDetails());
        assertServerBlameless();
    }

    /** A try's time begins once the request is whole: a retry policy has it read first. */
    @ParameterizedTest
    @ValueSource(strings = {"h1", "h2", "h3"})
    void aPerTryTimeoutIsNotTheClients(String client) throws Exception {
        start(proxyTo("h1").withIdleConnectionTimeout(Duration.ofMillis(900)).withRetryPolicy(RetryPolicy.builder()
                .retryOn(RetryPolicy.RetryOn.RESET, RetryPolicy.RetryOn.FIVE_XX).numRetries(2).perTryTimeout(Duration.ofMillis(100)).build()));
        assertEquals(client.equals("h1") ? "none" : "408", upload(client, "abc"));
        assertServerBlameless();
    }

    /** A server that gets the whole request and does not answer has timed out, however late the request's end came. */
    @ParameterizedTest
    @CsvSource({"h1,h1", "h2,h1", "h1,h2"})
    void aServerThatDoesNotAnswer(String client, String upstream) throws Exception {
        start(proxyTo(upstream).withIdleConnectionTimeout(Duration.ofMillis(300)));
        assertEquals("504", upload(client, "0123456789"));
        assertEquals("[UPSTREAM_REQUEST_TIMEOUT]", record().responseFlags().toString());
        assertEquals(1, stats("upstream_rq_timeout"));
        assertEquals(1, stats("ejections_detected_consecutive_gateway_failure"));
    }

    /** A client without any limit that goes on now and then is not cut off at the server's idle timeout. */
    @Test
    void aSlowClientWithoutALimit() throws Exception {
        TestSupport.RawServer server = TestSupport.rawServer(s -> {
            readUntil(s.getInputStream(), "\r\n\r\n");
            s.getInputStream().readNBytes(10);
            write(s.getOutputStream(), "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
        });
        closeables.add(server);
        start(proxyTo("h1").withReverseProxy("http://127.0.0.1:" + server.port()).withIdleConnectionTimeout(Duration.ofSeconds(2))
                .withStreamIdleTimeout(Duration.ZERO));
        try (H2StreamClient c = H2StreamClient.tls(address(), trust(), "localhost")) {
            H2StreamClient.Stream s = c.open(c.request("PUT", "/stall", "content-length", "10"), false);
            for (int i = 0; i < 9; i++) {
                Thread.sleep(300);
                s.out().write('x');
                s.out().flush();
            }
            Thread.sleep(300);
            s.end(new byte[] {'x'});
            assertEquals(200, s.status());
        }
    }

    /** The server has the whole of its time from the request's end: nothing of the client's pause is counted. */
    @Test
    void aServerThatAnswersInTimeAfterALateEnd() throws Exception {
        TestSupport.RawServer server = TestSupport.rawServer(s -> {
            readUntil(s.getInputStream(), "\r\n\r\n");
            s.getInputStream().readNBytes(10);
            Thread.sleep(900);
            write(s.getOutputStream(), "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
        });
        closeables.add(server);
        start(proxyTo("h1").withReverseProxy("http://127.0.0.1:" + server.port()).withIdleConnectionTimeout(Duration.ofMillis(1500)));
        try (H2StreamClient c = H2StreamClient.tls(address(), trust(), "localhost")) {
            H2StreamClient.Stream s = c.open(c.request("PUT", "/stall", "content-length", "10"), false);
            Thread.sleep(1000);
            s.end("0123456789".getBytes(StandardCharsets.US_ASCII));
            assertEquals(200, s.status());
        }
        assertServerBlameless(false);
    }

    /** Silence on both sides once the response has begun: the request is what is missing. */
    @Test
    void aResponseThatHasBegun() throws Exception {
        TestSupport.RawServer server = TestSupport.rawServer(s -> {
            readUntil(s.getInputStream(), "\r\n\r\n");
            write(s.getOutputStream(), "HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nab");
            while (s.getInputStream().read() >= 0) { }
        });
        closeables.add(server);
        start(proxyTo("h1").withReverseProxy("http://127.0.0.1:" + server.port()).withIdleConnectionTimeout(Duration.ofMillis(300))
                .withStreamIdleTimeout(Duration.ofSeconds(30)));
        assertEquals("200", upload("h2", ""));
        FlowRecord r = record();
        assertEquals("[STREAM_IDLE_TIMEOUT]", r.responseFlags().toString());
        assertEquals("stream_idle_timeout", r.responseCodeDetails());
        assertEquals(0, stats("upstream_rq_rx_reset"));
    }

    /** Nor does a server that stops reading get away with it, while the client has more to send, however long the request has taken. */
    @Test
    void aServerThatDoesNotRead() throws Exception {
        UploadProbe.overdue(Duration.ofMillis(100), Duration.ofSeconds(1));
        TestSupport.RawServer server = TestSupport.rawServer(s -> {
            readUntil(s.getInputStream(), "\r\n\r\n");
            Thread.sleep(60_000);
        });
        closeables.add(server);
        start(TestBootstrap.bootstrap().withPort(0).withReverseProxy("http://127.0.0.1:" + server.port()).withMetrics(true)
                .withIdleConnectionTimeout(Duration.ofMillis(500))
                .withOutlierDetection(OutlierDetection.builder().consecutiveGatewayFailure(1).build()));
        try (Socket s = new Socket(address().getAddress(), address().getPort())) {
            s.setSoTimeout(30_000);
            write(s.getOutputStream(), "PUT /stall HTTP/1.1\r\nHost: localhost\r\nContent-Length: 1000000000\r\n\r\n");
            Thread writer = Thread.ofVirtual().start(() -> {
                try {
                    byte[] piece = new byte[1 << 16];
                    while (true) s.getOutputStream().write(piece);
                } catch (IOException e) {
                    // the proxy closed
                }
            });
            String answer = readUntil(s.getInputStream(), "\r\n\r\n");
            assertTrue(answer.startsWith("HTTP/1.1 504"), answer);
            s.close();
            writer.join();
        }
        assertEquals(1, stats("upstream_rq_timeout"));
        assertFalse(stats("ejections_detected_consecutive_gateway_failure") == 0);
    }

    // A server that gives up on a request the client leaves unfinished, before the proxy does.

    /** What a server does once it has waited for {@code waitMillis}; {@code how} is one of the ways to give up on a request. */
    private String givesUp(String how, int waitMillis) throws Exception {
        String protocol = how.substring(0, 2);
        switch (protocol) {
            case "h1" -> {
                TestSupport.RawServer server = TestSupport.rawServer(s -> {
                    while (true) {
                        String head = readUntil(s.getInputStream(), "\r\n\r\n");
                        if (head.isEmpty()) return;
                        if (head.startsWith("GET ")) {
                            write(s.getOutputStream(), "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
                            continue;
                        }
                        Thread.sleep(waitMillis);
                        switch (how) {
                            case "h1-408" -> write(s.getOutputStream(), "HTTP/1.1 408 Request Timeout\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                            case "h1-503" -> write(s.getOutputStream(), "HTTP/1.1 503 Busy\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                            case "h1-reset" -> s.setSoLinger(true, 0);
                            default -> { }
                        }
                        gaveUp.countDown();
                        return;
                    }
                });
                closeables.add(server);
                return "http://127.0.0.1:" + server.port();
            }
            case "h2" -> {
                H2TestOrigin.Options options = new H2TestOrigin.Options();
                options.cleartext = true;
                H2TestOrigin server = new H2TestOrigin(null, options, s -> {
                    if (s.header(":method").equals("GET")) {
                        s.respond(200, false);
                        s.data("ok".getBytes(StandardCharsets.US_ASCII), true);
                        return;
                    }
                    Thread.sleep(waitMillis);
                    switch (how) {
                        case "h2-reset" -> s.reset(ErrorCode.INTERNAL_ERROR);
                        case "h2-cancel" -> s.reset(ErrorCode.CANCEL);
                        // (It covers the stream, and the connection closes; or it does not cover it.)
                        case "h2-goaway" -> {
                            s.conn.goAway(s.id, ErrorCode.NO_ERROR);
                            s.reset(ErrorCode.CANCEL);
                        }
                        default -> s.conn.goAway(0, ErrorCode.NO_ERROR);
                    }
                    gaveUp.countDown();
                });
                closeables.add(server);
                return "h2c://127.0.0.1:" + server.port();
            }
            default -> {
                if (how.equals("h3-idle")) {
                    // (Its idle timeout, shorter than the proxy's, ends the connection.)
                    H3TestOrigin idle = new H3TestOrigin(originCa, TransportConfig.builder().maxIdleTimeout(Duration.ofMillis(waitMillis)).build());
                    closeables.add(idle::close);
                    idle.stalled = (connection, stream) -> { };
                    return "https://localhost:" + idle.port();
                }
                TestSupport.SamePort<H3TestOrigin> origin = TestSupport.onSamePort(
                        () -> TestSupport.httpsOrigin(originCa.serverContext("localhost", "127.0.0.1"), TestSupport.fixed(200, "ok")),
                        port -> new H3TestOrigin(originCa, port));
                closeables.add(() -> origin.tcp().stop(0));
                closeables.add(origin.udp()::close);
                origin.udp().stalled = (connection, stream) -> {
                    Thread.sleep(waitMillis);
                    if (how.equals("h3-reset")) stream.reset(0x0102);
                    else connection.close();
                    gaveUp.countDown();
                };
                return "https://localhost:" + origin.tcp().getAddress().getPort();
            }
        }
    }

    /** Counted down once the server gave up. */
    private final CountDownLatch gaveUp = new CountDownLatch(1);

    private HttpProxyServerBootstrap proxyToOneThatGivesUp(String how, int waitMillis) throws Exception {
        String url = givesUp(how, waitMillis);
        HttpProxyServerBootstrap b = proxyTo("h1").withReverseProxy(url).withIdleConnectionTimeout(Duration.ofSeconds(30));
        if (how.startsWith("h3")) {
            b.withManInTheMiddle(new CertificateAuthorityMitmManager(proxyCa, originCa.clientContext()))
                    .withHttp3Upstream(true).withHttp3UpstreamHosts("localhost");
        }
        return b;
    }

    /** Nothing that has the server ejected, or the request sent again; the next client is served. */
    private void assertNotCounted() throws Exception {
        for (String s : List.of("ejections_detected_consecutive_5xx", "ejections_detected_consecutive_gateway_failure", "upstream_rq_retry")) {
            assertEquals(0, stats(s), s);
        }
        try (H2StreamClient c = H2StreamClient.tls(address(), trust(), "localhost")) {
            H2StreamClient.Stream s = c.open(c.request("GET", "/hello"), true);
            assertEquals(200, s.status());
            s.awaitEnd();
        }
    }

    /** Its own timeout for a request's body may be shorter than the proxy's: the client is no less to blame. */
    @ParameterizedTest
    @CsvSource({"h1,h1-close", "h2,h1-close", "h3,h1-close", "h2,h1-reset", "h2,h1-408", "h2,h1-503", "h1,h2-reset", "h2,h2-reset", "h2,h2-cancel",
            "h2,h2-goaway", "h2,h2-unprocessed", "h1,h3-reset", "h2,h3-reset", "h2,h3-close"})
    void aServerThatGivesUpFirst(String client, String how) throws Exception {
        UploadProbe.overdue(Duration.ofMillis(200), Duration.ofSeconds(1));
        start(proxyToOneThatGivesUp(how, 1200));
        String status = upload(client, "");
        assertEquals(how.equals("h1-408") ? "408" : how.equals("h1-503") ? "503" : "502", status);
        assertNotCounted();
    }

    /**
     * An HTTP/3 connection ends for being idle once either end's limit is up, long before the proxy's own or the time a request
     * may be unfinished: that is the client's pause, also where the proxy finds out only as the client goes on.
     */
    @ParameterizedTest
    @CsvSource({"h1,false", "h2,false", "h2,true"})
    void aConnectionThatIdlesWhileTheClientPauses(String client, boolean filtered) throws Exception {
        UploadProbe.overdue(Duration.ofMinutes(1), Duration.ofMinutes(1));
        HttpProxyServerBootstrap b = proxyToOneThatGivesUp("h3-idle", 1000);
        if (filtered) b.withFiltersSource(SEES_BODIES);
        start(b);
        if (filtered) {
            try (H2StreamClient c = H2StreamClient.tls(address(), trust(), "localhost")) {
                H2StreamClient.Stream s = c.open(c.request("PUT", "/stall", "content-length", "100000"), false);
                Thread.sleep(3000);
                s.out().write('x');
                s.out().flush();
                assertEquals(408, s.status());
            }
        } else {
            assertEquals("408", upload(client, ""));
        }
        assertEquals("[STREAM_IDLE_TIMEOUT]", record().responseFlags().toString());
        assertNotCounted();
    }

    /**
     * The end of an HTTP/3 connection is learnt twice, by its stream and by the connection, in any order: here the other one
     * waits until the client has its answer. Whichever is first, only a connection that idled is the client's pause; one that the
     * server closed at the same moment is the server's.
     */
    @ParameterizedTest
    @CsvSource({"true,h3-idle,false", "false,h3-idle,false", "true,h3-idle,true", "false,h3-idle,true",
            "true,h3-close,false", "false,h3-close,false", "true,h3-close,true", "false,h3-close,true"})
    void whoLearnsFirstThatTheConnectionEnded(boolean streamFirst, String how, boolean filtered) throws Exception {
        UploadProbe.overdue(Duration.ofMinutes(1), Duration.ofMinutes(1));
        CountDownLatch first = new CountDownLatch(1);
        CountDownLatch answered = new CountDownLatch(1);
        closeables.add(answered::countDown);
        UploadProbe.ending(stream -> {
            if (stream == streamFirst) {
                first.countDown();
                return;
            }
            try {
                answered.await();
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        });
        HttpProxyServerBootstrap b = proxyToOneThatGivesUp(how, 1000);
        if (filtered) b.withFiltersSource(SEES_BODIES);
        start(b);
        try (H2StreamClient c = H2StreamClient.tls(address(), trust(), "localhost")) {
            H2StreamClient.Stream s = c.open(c.request("PUT", "/stall", "content-length", "100000"), false);
            if (filtered) {
                // (It is read only once the client goes on.)
                assertTrue(first.await(30, TimeUnit.SECONDS));
                s.out().write('x');
                s.out().flush();
            }
            assertEquals(how.equals("h3-idle") ? 408 : 502, s.status());
        }
        answered.countDown();
        assertEquals(how.equals("h3-idle") ? 0 : 1, stats("ejections_detected_consecutive_gateway_failure"));
    }

    /** Nor is it a reset by the server amid its response. */
    @Test
    void aConnectionThatIdlesAmidTheResponse() throws Exception {
        H3TestOrigin idle = new H3TestOrigin(originCa, TransportConfig.builder().maxIdleTimeout(Duration.ofSeconds(1)).build());
        closeables.add(idle::close);
        idle.stalled = (connection, stream) -> {
            Http3FrameWriter w = new Http3FrameWriter(stream.getOutputStream());
            w.writeHeaders(new QpackEncoder().encode(stream.id(),
                    List.of(new HeaderField(":status", "200"), new HeaderField("content-length", "10"))));
            w.writeData("ab".getBytes(StandardCharsets.US_ASCII));
            w.flush();
        };
        start(proxyTo("h1").withReverseProxy("https://localhost:" + idle.port()).withIdleConnectionTimeout(Duration.ofSeconds(30))
                .withManInTheMiddle(new CertificateAuthorityMitmManager(proxyCa, originCa.clientContext()))
                .withHttp3Upstream(true).withHttp3UpstreamHosts("localhost"));
        assertEquals("200", upload("h2", ""));
        assertEquals("[STREAM_IDLE_TIMEOUT]", record().responseFlags().toString());
        assertEquals(0, stats("upstream_rq_rx_reset"));
    }

    /** The end came as the connection idled: that is no failure of the server's to answer. */
    @Test
    void anEndThatCrossesAnIdleConnection() throws Exception {
        UploadProbe.overdue(Duration.ofMillis(300), Duration.ofMinutes(1));
        start(proxyToOneThatGivesUp("h3-idle", 1000));
        assertEquals(504, uploadAfter(700));
        assertNotCounted();
    }

    /** The server's time began with the head, before the wait for its {@code 100 (Continue)}. */
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void aServerThatIsAskedToContinue(boolean filtered) throws Exception {
        UploadProbe.overdue(Duration.ofMillis(1500), Duration.ofSeconds(1));
        HttpProxyServerBootstrap b = proxyToOneThatGivesUp("h1-reset", 2000);
        if (filtered) b.withFiltersSource(SEES_BODIES);
        start(b);
        try (H2StreamClient c = H2StreamClient.tls(address(), trust(), "localhost")) {
            H2StreamClient.Stream s = c.open(c.request("PUT", "/stall", "content-length", "100000", "expect", "100-continue"), false);
            // (The proxy waits a second for it.)
            gaveUp.await();
            Thread sender = Thread.ofVirtual().start(() -> {
                try {
                    while (true) {
                        s.out().write('x');
                        s.out().flush();
                        Thread.sleep(20);
                    }
                } catch (IOException | InterruptedException e) {
                    // the stream is over
                }
            });
            assertEquals(502, s.status());
            sender.interrupt();
            sender.join();
        }
        assertNotCounted();
    }

    /** One that ends each request at once is at fault. */
    @ParameterizedTest
    @CsvSource({"h1,h1-close", "h2,h1-close", "h2,h1-reset", "h2,h1-503", "h2,h2-reset", "h2,h2-goaway", "h2,h3-reset", "h2,h3-close"})
    void aServerThatEndsEachRequestAtOnce(String client, String how) throws Exception {
        UploadProbe.overdue(Duration.ofMinutes(1), Duration.ofMinutes(1));
        start(proxyToOneThatGivesUp(how, 0));
        upload(client, "");
        assertEquals(1, stats("ejections_detected_consecutive_gateway_failure"));
    }

    /** A server may want a rate, or the whole request in time: how fast the client sends makes no difference. */
    @ParameterizedTest
    @CsvSource({"1,4500", "120,3500", "120,4500", "1000000,4500"})
    void aClientThatGoesOnSending(int bytes, int waitMillis) throws Exception {
        start(proxyToOneThatGivesUp("h1-reset", waitMillis));
        try (H2StreamClient c = H2StreamClient.tls(address(), trust(), "localhost")) {
            H2StreamClient.Stream s = c.open(c.request("PUT", "/stall", "content-length", "1000000000"), false);
            // (As fast as the server takes it, which reads none, or some more than 1 KiB a second.)
            Thread sender = Thread.ofVirtual().start(() -> {
                try {
                    while (true) {
                        s.out().write(new byte[bytes]);
                        s.out().flush();
                        Thread.sleep(100);
                    }
                } catch (IOException | InterruptedException e) {
                    // the stream is over
                }
            });
            assertEquals(502, s.status());
            sender.interrupt();
            sender.join();
        }
        assertNotCounted();
    }

    private static final HttpFiltersSource SEES_BODIES = new HttpFiltersSourceAdapter() {
        @Override
        public HttpFilters filterRequest(HttpRequest request, FlowContext context) {
            return new HttpFiltersAdapter(request) {
                @Override
                public HttpResponse clientToProxyRequest(HttpObject o) {
                    return null;
                }
            };
        }
    };

    /** Where filters see the body, the proxy finds out only as it sends the server more of it. */
    @Test
    void aServerThatGaveUpBeforeTheClientWentOn() throws Exception {
        start(proxyToOneThatGivesUp("h1-reset", 3500).withFiltersSource(SEES_BODIES));
        try (H2StreamClient c = H2StreamClient.tls(address(), trust(), "localhost")) {
            H2StreamClient.Stream s = c.open(c.request("PUT", "/stall", "content-length", "100000"), false);
            gaveUp.await();
            Thread answered = Thread.ofVirtual().start(() -> {
                try {
                    s.status();
                } catch (IOException e) {
                    // (looked at below)
                }
            });
            while (!answered.join(Duration.ofMillis(20))) {
                s.out().write('x');
                s.out().flush();
            }
            assertEquals(502, s.status());
        }
        assertNotCounted();
    }

    /** The server's time was up as the last piece came: the one that came too late is the client. */
    @Test
    void anEndThatCameTooLate() throws Exception {
        UploadProbe.overdue(Duration.ofSeconds(1), Duration.ofMinutes(1));
        TestSupport.RawServer server = endsAfterTheBody(0);
        start(proxyTo("h1").withReverseProxy("http://127.0.0.1:" + server.port()).withIdleConnectionTimeout(Duration.ofSeconds(30)));
        assertEquals(502, uploadAfter(1500));
        assertNotCounted();
    }

    /** A server that has had the whole request for a while is at fault, late as the client was. */
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void aServerThatFailsLongAfterALateEnd(boolean filtered) throws Exception {
        UploadProbe.overdue(Duration.ofMillis(300), Duration.ofSeconds(1));
        TestSupport.RawServer server = endsAfterTheBody(1500);
        HttpProxyServerBootstrap b = proxyTo("h1");
        if (filtered) b.withFiltersSource(SEES_BODIES);
        start(b.withReverseProxy("http://127.0.0.1:" + server.port()).withIdleConnectionTimeout(Duration.ofSeconds(30)));
        assertEquals(502, uploadAfter(700));
        assertEquals(1, stats("ejections_detected_consecutive_gateway_failure"));
    }

    /** A server that closes {@code waitMillis} after it has read a body of ten bytes. */
    private TestSupport.RawServer endsAfterTheBody(int waitMillis) throws Exception {
        TestSupport.RawServer server = TestSupport.rawServer(s -> {
            if (readUntil(s.getInputStream(), "\r\n\r\n").startsWith("GET ")) {
                write(s.getOutputStream(), "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
                return;
            }
            s.getInputStream().readNBytes(10);
            Thread.sleep(waitMillis);
        });
        closeables.add(server);
        return server;
    }

    /** The status of an upload whose body comes {@code pauseMillis} after its head. */
    private int uploadAfter(int pauseMillis) throws Exception {
        try (H2StreamClient c = H2StreamClient.tls(address(), trust(), "localhost")) {
            H2StreamClient.Stream s = c.open(c.request("PUT", "/stall", "content-length", "10"), false);
            Thread.sleep(pauseMillis);
            s.end("0123456789".getBytes(StandardCharsets.US_ASCII));
            return s.status();
        }
    }

    // Whose turn it is.

    /** A body too long to be kept for a retry is relayed as it comes: a try's time does not run while the client pauses either. */
    @ParameterizedTest
    @ValueSource(strings = {"h1", "h2", "h3"})
    void aPerTryTimeoutOfABodyTooLongToKeep(String client) throws Exception {
        start(proxyTo("h1").withIdleConnectionTimeout(Duration.ofMillis(900)).withRetryPolicy(RetryPolicy.builder()
                .retryOn(RetryPolicy.RetryOn.RESET, RetryPolicy.RetryOn.FIVE_XX).numRetries(2).maxReplayBytes(4)
                .perTryTimeout(Duration.ofMillis(100)).build()));
        assertEquals(client.equals("h1") ? "none" : "408", upload(client, "abcde"));
        assertServerBlameless();
    }

    /** Nor does it for a short body that was not read ahead: the policy came to apply only as a filter changed the method. */
    @ParameterizedTest
    @ValueSource(strings = {"h1", "h2", "h3"})
    void aPerTryTimeoutOfABodyNotReadAhead(String client) throws Exception {
        AtomicInteger relayed = new AtomicInteger();
        UploadProbe.pumpStarted(relayed::incrementAndGet);
        start(proxyTo("h1").withIdleConnectionTimeout(Duration.ofMillis(900)).withFiltersSource(HttpFilters.builder().onRequest(r -> {
            if (r.method().equals(HttpMethod.PATCH)) r.setMethod(HttpMethod.PUT);
            return null;
        }).build()).withRetryPolicy(RetryPolicy.builder().retryOn(RetryPolicy.RetryOn.RESET, RetryPolicy.RetryOn.FIVE_XX).numRetries(2)
                .perTryTimeout(Duration.ofMillis(100)).build()));
        assertEquals(client.equals("h1") ? "none" : "408", upload(client, "PATCH", "abc"));
        assertEquals(1, relayed.get());
        assertServerBlameless();
    }

    /** Half a response head, then nothing until the request is whole. */
    @Test
    void aServerThatPausesInItsHead() throws Exception {
        TestSupport.RawServer server = TestSupport.rawServer(s -> {
            readUntil(s.getInputStream(), "\r\n\r\n");
            write(s.getOutputStream(), "HTTP/1.1 200 OK\r\nX-Half: a");
            s.getInputStream().readNBytes(10);
            write(s.getOutputStream(), "b\r\nContent-Length: 2\r\n\r\nok");
        });
        closeables.add(server);
        start(proxyTo("h1").withReverseProxy("http://127.0.0.1:" + server.port()).withIdleConnectionTimeout(Duration.ofMillis(600))
                .withStreamIdleTimeout(Duration.ofSeconds(30)));
        assertEquals(200, uploadAfter(1500));
        assertServerBlameless(false);
    }

    /** One that goes on with its head, if slowly, has not timed out. */
    @Test
    void aServerWhoseHeadComesInPieces() throws Exception {
        TestSupport.RawServer server = TestSupport.rawServer(s -> {
            readUntil(s.getInputStream(), "\r\n\r\n");
            for (String piece : List.of("HTTP/1.1 2", "00 OK\r\n", "X-A: b\r\n", "X-B: c\r\n", "Content-Length: 2\r\n", "\r\nok")) {
                Thread.sleep(500);
                write(s.getOutputStream(), piece);
            }
            while (s.getInputStream().read() >= 0) { }
        });
        closeables.add(server);
        start(proxyTo("h1").withReverseProxy("http://127.0.0.1:" + server.port()).withIdleConnectionTimeout(Duration.ofMillis(1500)));
        assertEquals(200, uploadAfter(100));
    }

    /** One that does not go on with its head then has timed out. */
    @Test
    void aServerThatStopsInItsHead() throws Exception {
        TestSupport.RawServer server = TestSupport.rawServer(s -> {
            readUntil(s.getInputStream(), "\r\n\r\n");
            write(s.getOutputStream(), "HTTP/1.1 200 OK\r\nX-Half: a");
            while (s.getInputStream().read() >= 0) { }
        });
        closeables.add(server);
        start(proxyTo("h1").withReverseProxy("http://127.0.0.1:" + server.port()).withIdleConnectionTimeout(Duration.ofMillis(600)));
        assertEquals(504, uploadAfter(100));
        assertEquals(1, stats("upstream_rq_timeout"));
    }

    /** The server has its time from the request's end, and no more than that. */
    @Test
    void aServersTimeIsNotTwiceAsLong() throws Exception {
        start(proxyTo("h1").withIdleConnectionTimeout(Duration.ofSeconds(3)));
        long started = System.nanoTime();
        assertEquals(504, uploadAfter(200));
        long millis = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started);
        assertTrue(millis >= 3200 && millis < 5500, millis + " ms");
    }

    /** An answer that came before the upload's end stops the upload: what is missing then is the rest of the answer. */
    @Test
    void anEarlyAnswerThatStops() throws Exception {
        TestSupport.RawServer server = TestSupport.rawServer(s -> {
            readUntil(s.getInputStream(), "\r\n\r\n");
            write(s.getOutputStream(), "HTTP/1.1 413 Too Large\r\nContent-Length: 10\r\n\r\nab");
            while (s.getInputStream().read() >= 0) { }
        });
        closeables.add(server);
        start(proxyTo("h1").withReverseProxy("http://127.0.0.1:" + server.port()).withIdleConnectionTimeout(Duration.ofMillis(300))
                .withStreamIdleTimeout(Duration.ofSeconds(30)));
        assertEquals("413", upload("h2", ""));
        assertEquals("[UPSTREAM_REMOTE_RESET]", record().responseFlags().toString());
        assertEquals(1, stats("upstream_rq_rx_reset"));
    }

    /** Nor is a client stalled that sends all the while, when it is the server that stops amid its response. */
    @Test
    void aResponseThatStopsWhileTheClientSends() throws Exception {
        TestSupport.RawServer server = TestSupport.rawServer(s -> {
            readUntil(s.getInputStream(), "\r\n\r\n");
            write(s.getOutputStream(), "HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nab");
            while (s.getInputStream().read() >= 0) { }
        });
        closeables.add(server);
        start(proxyTo("h1").withReverseProxy("http://127.0.0.1:" + server.port()).withIdleConnectionTimeout(Duration.ofMillis(1500)));
        try (H2StreamClient c = H2StreamClient.tls(address(), trust(), "localhost")) {
            H2StreamClient.Stream s = c.open(c.request("PUT", "/stall", "content-length", "100000"), false);
            Thread sender = Thread.ofVirtual().start(() -> {
                try {
                    while (true) {
                        s.out().write('x');
                        s.out().flush();
                        Thread.sleep(50);
                    }
                } catch (IOException | InterruptedException e) {
                    // the stream is over
                }
            });
            assertEquals(200, s.status());
            assertEquals("[UPSTREAM_REMOTE_RESET]", record().responseFlags().toString());
            sender.interrupt();
            sender.join();
        }
        assertEquals(1, stats("upstream_rq_rx_reset"));
    }
}

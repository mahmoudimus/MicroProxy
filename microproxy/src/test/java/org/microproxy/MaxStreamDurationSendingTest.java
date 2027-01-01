package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.mahmoudimus.http2.FrameWriter;
import io.github.mahmoudimus.http3.HeaderField;
import io.github.mahmoudimus.quic.QuicStream;
import io.github.mahmoudimus.quic.connection.TransportConfig;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.UnaryOperator;
import java.util.logging.Handler;
import java.util.logging.Level;
import java.util.logging.LogRecord;
import java.util.logging.Logger;
import javax.net.ssl.SSLSocket;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.microproxy.frames.Http2Frame;
import org.microproxy.http.HttpObject;
import org.microproxy.http.HttpRequest;
import org.microproxy.http.HttpResponse;
import org.microproxy.impl.ConnectionLimitsProbe;
import org.microproxy.impl.ExchangeDeadlinesView;
import org.microproxy.impl.Http2Probe;
import org.microproxy.impl.RateLimiterProbe;
import org.microproxy.tls.CertificateAuthority;
import org.microproxy.tls.CertificateAuthorityMitmManager;
import org.microproxy.tls.SelfSignedSslContextSource;

/**
 * {@code max_stream_duration} while an exchange's request is being sent: it ends at its limit
 * whatever its bytes wait for, with the {@code 408} of the limit, and a connection it shares goes on.
 * Every other timeout is far longer than the limit.
 */
@Timeout(60)
class MaxStreamDurationSendingTest {

    /** The most the end may be late: far less than any other timeout, or any wait here. */
    private static final int LATE_MILLIS = 10_000;
    private static final Duration OTHERS = Duration.ofSeconds(40);
    /** More than the sockets on the way hold. */
    private static final int LARGE = 24_000_000;

    private static final CertificateAuthority CA = CertificateAuthority.generate("Sending CA");

    private static final String GET = "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n";

    /** How the filters see the limited request's body, which decides what thread sends it. */
    enum Seen { NOT, IN_PIECES, WHOLE }

    /** What the request is sent on. {@code TUNNEL}: HTTP/1.1 over TLS, in a stream of a chained HTTP/2 proxy's. */
    enum To { HTTP1, TLS, HTTP2, HTTP2_PROXY, TUNNEL }

    private final RecordedFlows flows = new RecordedFlows();
    private final List<AutoCloseable> closing = new CopyOnWriteArrayList<>();
    private final CountDownLatch waitsOver = new CountDownLatch(1);
    /** The server may send {@code /large}. */
    private final CountDownLatch large = new CountDownLatch(1);
    /** The requests the server has the head of. */
    private final AtomicInteger heads = new AtomicInteger();
    /** The first window of {@link #http2}'s streams; null for the default. */
    private Integer window;
    private H2TestOrigin http2;
    private HttpProxyServer proxy;

    @BeforeEach
    void waits() {
        RateLimiterProbe.endWaits(waitsOver);
    }

    @AfterEach
    void close() throws Exception {
        waitsOver.countDown();
        if (proxy != null) proxy.abort();
        for (AutoCloseable c : closing.reversed()) c.close();
        RateLimiterProbe.endWaits(null);
    }

    private <T extends AutoCloseable> T closing(T c) {
        closing.add(c);
        return c;
    }

    // ---------------------------------------------------------------------------------------
    // The proxy, its clients and its servers
    // ---------------------------------------------------------------------------------------

    private static class Limited implements HttpFilters {
        private final HttpRequest request;

        Limited(HttpRequest request) {
            this.request = request;
        }

        @Override
        public Duration maxStreamDuration() {
            String limit = request.headers().get("X-Limited");
            return limit == null ? null : Duration.ofMillis(Long.parseLong(limit));
        }
    }

    private static HttpFilters filters(HttpRequest request, Seen seen) {
        return switch (seen) {
            case NOT -> new Limited(request);
            case IN_PIECES -> new Limited(request) {
                @Override
                public HttpResponse clientToProxyRequest(HttpObject object) {
                    return null;
                }
            };
            case WHOLE -> new Limited(request) {
                @Override
                public int requestBufferSizeInBytes(HttpRequest head) {
                    return LARGE;
                }
            };
        };
    }

    private HttpProxyServerBootstrap bootstrap(Seen seen) {
        return TestBootstrap.bootstrap().withPort(0).plusActivityTracker(flows).withIdleConnectionTimeout(OTHERS)
                .withManInTheMiddle(new CertificateAuthorityMitmManager(CA, CA.clientContext()))
                .withSharedServerConnectionPool(true).withPoolSharedMitmConnections(true)
                .withFiltersSource((request, flow) -> filters(request,
                        request.headers().contains("X-Limited") ? seen : Seen.NOT));
    }

    private void start(To to, Seen seen) throws Exception {
        start(to, seen, b -> b);
    }

    private void start(To to, Seen seen, UnaryOperator<HttpProxyServerBootstrap> with) throws Exception {
        HttpProxyServerBootstrap b = with.apply(bootstrap(seen));
        proxy = (switch (to) {
            case HTTP1 -> b.withReverseProxy("http://localhost:" + http1(false));
            case TLS -> b.withReverseProxy("https://localhost:" + http1(true));
            case HTTP2 -> b.withReverseProxy("h2c://127.0.0.1:" + http2());
            case HTTP2_PROXY -> b.withReverseProxy("http://origin.test").withChainProxyManager(ChainTestSupport.always(
                    chained(new InetSocketAddress(TestSupport.LOOPBACK, http2()))));
            case TUNNEL -> {
                HttpProxyServer chained = TestBootstrap.bootstrap().withPort(0).withHttp2Cleartext(true).start();
                closing.add(chained::abort);
                yield b.withReverseProxy("https://localhost:" + http1(true))
                        .withChainProxyManager(ChainTestSupport.always(chained(chained.getListenAddress())));
            }
        }).start();
    }

    /** Starts the proxy to an HTTP/2 server, which answers after {@code answer}, through a chained HTTP/2 proxy. */
    private void startInATunnel(CountDownLatch answer) throws Exception {
        http2 = closing(new H2TestOrigin(CA.serverContext("localhost"), stream -> {
            heads.incrementAndGet();
            answer.await();
            stream.respond(200, true);
        }));
        HttpProxyServer outer = TestBootstrap.bootstrap().withPort(0).withHttp2Cleartext(true).start();
        closing.add(outer::abort);
        proxy = bootstrap(Seen.NOT).withHttp2Upstream(true).withReverseProxy("https://localhost:" + http2.port())
                .withChainProxyManager(ChainTestSupport.always(chained(outer.getListenAddress()))).start();
    }

    private static ChainedProxy chained(InetSocketAddress address) {
        return Http2ChainedProxyTest.chained(address, true, false, null, null);
    }

    private static SSLSocket tls(Socket s) throws IOException {
        SSLSocket tls = (SSLSocket) CA.serverContext("localhost").getSocketFactory().createSocket(s, null, s.getPort(), true);
        tls.setUseClientMode(false);
        return tls;
    }

    /** An HTTP/1.1 server that reads each request whole, then answers it. */
    private int http1(boolean tls) {
        return closing(TestSupport.rawServer(s -> {
            Socket socket = tls ? tls(s) : s;
            InputStream in = socket.getInputStream();
            for (String head; (head = TestSupport.readUntil(in, "\r\n\r\n")).endsWith("\r\n\r\n"); ) {
                heads.incrementAndGet();
                if (head.startsWith("POST /early ")) {
                    TestSupport.write(socket.getOutputStream(), "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n");
                }
                java.util.regex.Matcher length = java.util.regex.Pattern.compile("(?i)content-length: *(\\d+)").matcher(head);
                if (length.find()) in.readNBytes(Integer.parseInt(length.group(1)));
                TestSupport.write(socket.getOutputStream(), "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
            }
        })).port();
    }

    /** An HTTP/2 server, or chained proxy, that does the same. */
    private int http2() throws IOException {
        H2TestOrigin.Options options = cleartext();
        options.initialWindowSize = window;
        http2 = closing(new H2TestOrigin(null, options, stream -> {
            heads.incrementAndGet();
            String path = stream.header(":path").replaceFirst("^http://[^/]*", "");
            if (path.equals("/held")) {
                waitsOver.await();
                return;
            }
            if (path.equals("/large")) {
                large.await();
                stream.respond(200, false, "content-length", Integer.toString(LARGE));
                stream.data(new byte[LARGE], true);
                return;
            }
            boolean early = "/early".equals(stream.header(":path"));
            if (early) stream.respond(200, false);
            stream.readBody();
            if (!early) stream.respond(200, true);
        }));
        return http2.port();
    }

    private static H2TestOrigin.Options cleartext() {
        H2TestOrigin.Options options = new H2TestOrigin.Options();
        options.cleartext = true;
        return options;
    }

    private Socket client() throws IOException {
        Socket client = closing(new Socket(proxy.getListenAddress().getAddress(), proxy.getListenAddress().getPort()));
        client.setSoTimeout(LATE_MILLIS);
        return client;
    }

    private static String post(int length, String... fields) {
        return "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: " + length + "\r\n" + String.join("", fields) + "\r\n";
    }

    private static String limited(int millis) {
        return "X-Limited: " + millis + "\r\n";
    }

    private void write(Socket client, int length) {
        Thread.ofVirtual().start(() -> {
            try {
                client.getOutputStream().write(new byte[length]);
            } catch (IOException e) {
                // answered before all of it was sent
            }
        });
    }

    /** The limited request on {@code client} is answered {@code 408}, and has ended, long before what it waits for. */
    private void assertEnds(Socket client) throws IOException {
        RawProxyClient.Response response = RawProxyClient.read(client.getInputStream(), false);
        assertEquals(408, response.status());
        assertEquals("downstream duration timeout", response.body());
        client.close();
        assertRecord(408);
    }

    private void assertRecord(int status) {
        FlowRecord r = flows.await("a " + status + " record", x -> x.responseFlags().contains(ResponseFlag.DURATION_TIMEOUT));
        assertEquals(status, r.responseCode());
        assertEquals(Set.of(ResponseFlag.DURATION_TIMEOUT), Set.copyOf(r.responseFlags()));
        assertEquals("max_duration_timeout", r.responseCodeDetails());
    }

    private void assertAnswered(Socket client) throws IOException {
        assertEquals(200, RawProxyClient.exchange(client, post(10) + "0123456789").status());
    }

    /** A connection to a server that is shared, on which the limit came amid a frame maybe, carries the requests after it. */
    private void assertGoesOn() throws IOException {
        waitsOver.countDown();
        assertAnswered(client());
        if (http2 != null) assertEquals(1, http2.accepts.get(), "one connection");
    }

    // ---------------------------------------------------------------------------------------
    // --throttle
    // ---------------------------------------------------------------------------------------

    /** The head, and the body with it if it is whole. */
    @ParameterizedTest
    @CsvSource({"HTTP1, NOT", "HTTP1, WHOLE", "TLS, WHOLE", "HTTP2, NOT", "HTTP2, WHOLE", "HTTP2_PROXY, WHOLE",
        "TUNNEL, NOT", "TUNNEL, WHOLE"})
    void aThrottledHead(To to, Seen seen) throws Exception {
        start(to, seen);
        Socket client = client();
        assertAnswered(client);
        proxy.setThrottle(0, 1);
        TestSupport.write(client.getOutputStream(), post(10, limited(500)) + "0123456789");
        assertEnds(client);
        assertGoesOn();
    }

    @ParameterizedTest
    @CsvSource({"HTTP1, NOT, 100", "HTTP1, NOT, 60000", "HTTP1, IN_PIECES, 100", "HTTP1, IN_PIECES, 60000",
        "TLS, NOT, 60000", "HTTP2, NOT, 100", "HTTP2, IN_PIECES, 60000", "HTTP2_PROXY, NOT, 60000",
        "HTTP2_PROXY, IN_PIECES, 100", "TUNNEL, NOT, 60000", "TUNNEL, IN_PIECES, 100"})
    void aThrottledBody(To to, Seen seen, int length) throws Exception {
        start(to, seen);
        Socket client = client();
        assertAnswered(client);
        TestSupport.write(client.getOutputStream(), post(length, limited(2_000)));
        TestSupport.eventually("the head", () -> heads.get() == 2);
        proxy.setThrottle(0, 1);
        write(client, length);
        assertEnds(client);
        assertGoesOn();
    }

    /**
     * The client sends no body, and the limit's timer runs late: the thread that reads the client finds the limit up
     * and ends the request to the server. Nothing waits for throttling to let that go: not the record, nor the client's
     * connection, nor that thread.
     */
    @ParameterizedTest
    @EnumSource
    void aThrottledEndByTheBodysThread(To to) throws Exception {
        start(to, Seen.NOT);
        Socket client = client();
        assertAnswered(client);
        CountDownLatch timer = new CountDownLatch(1);
        closing.add(timer::countDown);
        ExchangeDeadlinesView.hold(proxy, timer);
        TestSupport.write(client.getOutputStream(), post(10, limited(1_000)));
        TestSupport.eventually("the head", () -> heads.get() == 2);
        proxy.setThrottle(0, 1);
        owe();
        assertEnds(client);
        assertHoldsNothing();
        timer.countDown();
        assertGoesOn();
    }

    /** Has throttling hold back what is written from now on, as another client's upload does. */
    private void owe() {
        RateLimiterProbe.owe(proxy, 60_000);
    }

    /** No client's connection is left, nor a thread for a request's body. */
    private void assertHoldsNothing() {
        TestSupport.eventually("the client's connection is over", () -> ConnectionLimitsProbe.current(proxy) == 0);
        TestSupport.eventually("no thread for a body", () -> bodyThreads() == 0);
    }

    private static long bodyThreads() {
        try {
            java.nio.file.Path file = java.nio.file.Files.createTempDirectory("threads").resolve("dump.txt");
            try {
                java.lang.management.ManagementFactory.getPlatformMXBean(com.sun.management.HotSpotDiagnosticMXBean.class)
                        .dumpThreads(file.toString(), com.sun.management.HotSpotDiagnosticMXBean.ThreadDumpFormat.TEXT_PLAIN);
                try (var lines = java.nio.file.Files.lines(file)) {
                    return lines.filter(l -> l.contains("-request-body-")).count();
                }
            } finally {
                java.nio.file.Files.deleteIfExists(file);
                java.nio.file.Files.delete(file.getParent());
            }
        } catch (IOException e) {
            throw new java.io.UncheckedIOException(e);
        }
    }

    /** The server does not answer in time, and its stream is reset: the client has its 504 before throttling lets that go. */
    @ParameterizedTest
    @EnumSource(names = {"HTTP2", "HTTP2_PROXY"})
    void aThrottledResetAfterTheServersTimeout(To to) throws Exception {
        start(to, Seen.NOT, b -> b.withIdleConnectionTimeout(Duration.ofSeconds(1)));
        Socket client = unansweredAndThrottled();
        assertEquals(504, RawProxyClient.read(client.getInputStream(), false).status());
        client.close();
        assertEquals(504, flows.await("a 504 record", r -> r.responseCode() == 504).responseCode());
        assertHoldsNothing();
        assertGoesOn();
    }

    /** The client leaves, and the stream to the server is reset for it. */
    @ParameterizedTest
    @EnumSource(names = {"HTTP2", "HTTP2_PROXY"})
    void aThrottledResetAfterTheClientLeft(To to) throws Exception {
        start(to, Seen.NOT);
        unansweredAndThrottled().close();
        flows.await("the record", r -> r.request() != null && r.request().uri().endsWith("/held"));
        assertHoldsNothing();
        assertGoesOn();
    }

    /** A request that the server has, and does not answer, on a connection where throttling holds writes back from now on. */
    private Socket unansweredAndThrottled() throws IOException {
        Socket client = client();
        assertAnswered(client);
        TestSupport.write(client.getOutputStream(), "GET /held HTTP/1.1\r\nHost: localhost\r\n\r\n");
        TestSupport.eventually("the head", () -> heads.get() == 2);
        proxy.setThrottle(0, 1);
        owe();
        return client;
    }

    /** What is owed for one client's upload does not keep the server from hearing that another's stream is reset. */
    @Test
    void theServerHearsOfAResetAtOnce() throws Exception {
        start(To.HTTP2, Seen.NOT);
        unansweredAndThrottled().close();
        TestSupport.eventually("the reset", () -> http2.resets.size() == 1);
        assertGoesOn();
    }

    /** Another's frame has the writer, and waits for throttling: whoever gives up a stream does not wait for its turn. */
    @Test
    void aResetWhileAnotherWaitsWithTheWriter() throws Exception {
        start(To.HTTP2, Seen.NOT);
        Socket other = client();
        TestSupport.write(other.getOutputStream(), post(60_000));
        TestSupport.eventually("the other request", () -> heads.get() == 1);
        Socket client = client();
        TestSupport.write(client.getOutputStream(), "GET /held HTTP/1.1\r\nHost: localhost\r\n\r\n");
        TestSupport.eventually("the head", () -> heads.get() == 2);
        proxy.setThrottle(0, 1);
        write(other, 60_000);
        TestSupport.eventually("the writer is taken", () -> Http2Probe.writerTaken(proxy));
        client.close();
        flows.await("the record", r -> r.request() != null && r.request().uri().endsWith("/held"));
        assertTrue(Http2Probe.writerTaken(proxy), "the writer was free meanwhile");
        waitsOver.countDown();
        assertEquals(200, RawProxyClient.read(other.getInputStream(), false).status());
        TestSupport.eventually("the reset", () -> http2.resets.size() == 1);
        assertGoesOn();
    }

    /** What the proxy owes the server's window for a response's body does not wait, though uploads do. */
    @Test
    void aResponseGoesOnThoughWritesAreThrottled() throws Exception {
        start(To.HTTP2, Seen.NOT);
        Socket client = client();
        assertAnswered(client);
        TestSupport.write(client.getOutputStream(), "GET /large HTTP/1.1\r\nHost: localhost\r\n\r\n");
        TestSupport.eventually("the head", () -> heads.get() == 2);
        proxy.setThrottle(0, 1);
        owe();
        large.countDown();
        RawProxyClient.Response response = RawProxyClient.read(client.getInputStream(), false);
        assertEquals(LARGE, response.body().length());
        assertGoesOn();
    }

    /**
     * A client's tunnel goes on a stream to a chained proxy, and the client leaves, or ends what it sends: what ends
     * the stream does not wait for throttling, and neither do the record and the client's connection. While another
     * client's tunnel has the writer they wait as long as its frame does, as the server is to hear of the end first.
     */
    @ParameterizedTest
    @CsvSource({"true, false, false", "false, false, false", "true, true, false", "true, true, true", "true, false, true",
        "false, false, true", "false, true, false"})
    void aThrottledEndOfATunnel(boolean leaves, boolean behindAnother, boolean intercepted) throws Exception {
        HttpProxyServer outer = TestBootstrap.bootstrap().withPort(0).withHttp2Cleartext(true).start();
        closing.add(outer::abort);
        HttpProxyServerBootstrap b = TestBootstrap.bootstrap().withPort(0).plusActivityTracker(flows)
                .withIdleConnectionTimeout(OTHERS)
                .withChainProxyManager(ChainTestSupport.always(chained(outer.getListenAddress())));
        if (intercepted) b = b.withFrameInterceptor((frame, direction, context) -> frame);
        proxy = b.start();
        int server = http1(false);
        Socket client = client();
        assertEquals(200, RawProxyClient.connect(client, "localhost:" + server).status());
        assertAnswered(client);
        Socket other = behindAnother ? client() : null;
        if (behindAnother) assertEquals(200, RawProxyClient.connect(other, "localhost:" + server).status());
        proxy.setThrottle(0, 1);
        owe();
        if (behindAnother) {
            TestSupport.write(other.getOutputStream(), GET);
            TestSupport.eventually("the writer is taken", () -> Http2Probe.writerTaken(proxy));
        }
        if (leaves) {
            if (behindAnother) client.setSoLinger(true, 0);
            client.close();
        } else {
            client.shutdownOutput();
        }
        if (behindAnother) {
            TestSupport.eventually("the end waits", () -> Http2Probe.writersWait(proxy));
            assertTrue(flows.records.isEmpty());
            waitsOver.countDown();
        }
        if (!leaves) assertEquals(-1, client.getInputStream().read(), "the server's end, once it has the client's");
        flows.await("the tunnel's record", r -> r.responseCode() == 200 || leaves);
        TestSupport.eventually("the client's connection is over",
                () -> ConnectionLimitsProbe.current(proxy) == (behindAnother ? 1 : 0));
    }

    /** The proxy stops, and does not wait for what throttling holds back. */
    @Test
    void aStopWhileWritesAreThrottled() throws Exception {
        start(To.HTTP2, Seen.NOT);
        Socket other = client();
        TestSupport.write(other.getOutputStream(), post(60_000));
        TestSupport.eventually("the other request", () -> heads.get() == 1);
        proxy.setThrottle(0, 1);
        write(other, 60_000);
        TestSupport.eventually("the writer is taken", () -> Http2Probe.writerTaken(proxy));
        Thread stopping = Thread.ofVirtual().start(proxy::abort);
        assertTrue(stopping.join(Duration.ofMillis(LATE_MILLIS)), "the stop waits");
    }

    /** The answer to a request sent, held back in the same way. */
    @ParameterizedTest
    @EnumSource(names = {"HTTP1", "TLS"})
    void aThrottledAnswer(To to) throws Exception {
        start(to, Seen.NOT);
        Socket client = client();
        assertAnswered(client);
        proxy.setThrottle(1, 0);
        TestSupport.write(client.getOutputStream(), post(10, limited(500)) + "0123456789");
        assertEnds(client);
        assertGoesOn();
    }

    /**
     * Once the answer has begun, the client's connection closes at the limit, and the exchange has ended. If the
     * limit's timer runs late, no more of the body is sent meanwhile, so the exchange is not completed.
     */
    @ParameterizedTest
    @EnumSource(names = {"HTTP1", "HTTP2", "TUNNEL"})
    void aThrottledBodyOnceTheAnswerHasBegun(To to) throws Exception {
        start(to, Seen.NOT);
        Socket client = client();
        assertAnswered(client);
        TestSupport.write(client.getOutputStream(), "POST /early HTTP/1.1\r\nHost: localhost\r\nContent-Length: 60000\r\n"
                + limited(3_000) + "\r\n");
        assertTrue(TestSupport.readUntil(client.getInputStream(), "\r\n\r\n").startsWith("HTTP/1.1 200"));
        CountDownLatch timer = new CountDownLatch(1);
        closing.add(timer::countDown);
        ExchangeDeadlinesView.hold(proxy, timer);
        proxy.setThrottle(0, 1);
        CountDownLatch given = new CountDownLatch(1);
        Logger logger = Logger.getLogger("org.microproxy.impl.ClientConnection");
        Level level = logger.getLevel();
        Handler seen = new Handler() {
            @Override
            public void publish(LogRecord record) {
                if (record.getMessage().contains("server stopped reading the request body")) given.countDown();
            }

            @Override
            public void flush() {}

            @Override
            public void close() {}
        };
        seen.setLevel(Level.ALL);
        logger.addHandler(seen);
        logger.setLevel(Level.FINE);
        try {
            write(client, 60_000);
            assertTrue(given.await(LATE_MILLIS, TimeUnit.MILLISECONDS), "the body is still sent");
        } finally {
            logger.removeHandler(seen);
            logger.setLevel(level);
        }
        timer.countDown();
        try {
            client.getInputStream().readAllBytes();
        } catch (SocketTimeoutException e) {
            throw e;
        } catch (IOException e) {
            // closed all the same
        }
        assertRecord(200);
        assertGoesOn();
    }

    // ---------------------------------------------------------------------------------------
    // A connection to a server that others share
    // ---------------------------------------------------------------------------------------

    /** Another request's frame, held back by {@code --throttle}, has its writer. */
    @ParameterizedTest
    @CsvSource({"HTTP2, NOT, true", "HTTP2, WHOLE, true", "HTTP2, NOT, false", "HTTP2, IN_PIECES, false",
        "HTTP2_PROXY, WHOLE, true", "HTTP2_PROXY, IN_PIECES, false", "TUNNEL, WHOLE, true", "TUNNEL, NOT, false"})
    void aTurnToWrite(To to, Seen seen, boolean head) throws Exception {
        start(to, seen);
        Socket limited = client();
        assertAnswered(limited);
        Socket other = client();
        TestSupport.write(other.getOutputStream(), post(60_000));
        TestSupport.eventually("the other request", () -> heads.get() == 2);
        if (!head) {
            TestSupport.write(limited.getOutputStream(), post(10, limited(3_000)));
            TestSupport.eventually("its head", () -> heads.get() == 3);
        }
        proxy.setThrottle(0, 1);
        write(other, 60_000);
        TestSupport.eventually("the writer is taken", () -> Http2Probe.writerTaken(proxy));
        TestSupport.write(limited.getOutputStream(), (head ? post(10, limited(500)) : "") + "0123456789");
        assertEnds(limited);
        assertTrue(Http2Probe.writerTaken(proxy), "the writer was free meanwhile");
        waitsOver.countDown();
        assertEquals(200, RawProxyClient.read(other.getInputStream(), false).status());
        assertGoesOn();
    }

    /** The limit's timer has yet to run: the exchange ends itself, and does not wait for a turn to reset its stream. */
    @Test
    void aTurnToResetItsStream() throws Exception {
        window = 0;
        AtomicInteger resets = new AtomicInteger();
        start(To.HTTP2, Seen.WHOLE, b -> b.withFrameInterceptor((frame, direction, context) -> {
            if (frame instanceof Http2Frame.RstStream) resets.incrementAndGet();
            return frame;
        }));
        CountDownLatch timer = new CountDownLatch(1);
        closing.add(timer::countDown);
        ExchangeDeadlinesView.hold(proxy, timer);
        Socket limited = client();
        TestSupport.write(limited.getOutputStream(), post(10, limited(3_000)) + "0123456789");
        TestSupport.eventually("its head", () -> heads.get() == 1);
        proxy.setThrottle(0, 1);
        Socket other = client();
        TestSupport.write(other.getOutputStream(), GET);
        TestSupport.eventually("the writer is taken", () -> Http2Probe.writerTaken(proxy));
        assertEnds(limited);
        assertTrue(Http2Probe.writerTaken(proxy), "the writer was free meanwhile");
        waitsOver.countDown();
        assertEquals(200, RawProxyClient.read(other.getInputStream(), false).status());
        TestSupport.eventually("the reset", () -> http2.resets.size() == 1);
        assertEquals(1, resets.get(), "the interceptor sees it once");
        assertEquals(1, http2.accepts.get(), "one connection");
    }

    /**
     * A frame interceptor takes the head of the request past its limit, or fails with an {@code Error}, once the
     * stream has its id: the server hears nothing of a stream it never saw, which would end the connection. A
     * request that the interceptor failed on is answered {@code 502}: it never went to the server.
     */
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void aStreamThatWaitsBeforeItIsOpened(boolean fails) throws Exception {
        CountDownLatch answer = new CountDownLatch(1);
        http2 = closing(new H2TestOrigin(null, cleartext(), stream -> {
            heads.incrementAndGet();
            answer.await();
            stream.respond(200, true);
        }));
        proxy = bootstrap(Seen.NOT).withReverseProxy("h2c://127.0.0.1:" + http2.port())
                .withFrameInterceptor((frame, direction, context) -> {
                    if (frame instanceof Http2Frame.Headers h
                            && h.fields().stream().anyMatch(f -> f.name().equals("x-limited"))) {
                        if (fails) throw new AssertionError("a broken interceptor");
                        TestSupport.eventually("the limit", () -> Http2Probe.cancelled(proxy) == 1);
                    }
                    return frame;
                }).start();
        Socket other = client();
        TestSupport.write(other.getOutputStream(), GET);
        TestSupport.eventually("the other request", () -> heads.get() == 1);
        Socket limited = client();
        TestSupport.write(limited.getOutputStream(), "GET / HTTP/1.1\r\nHost: localhost\r\n"
                + limited(fails ? 20_000 : 500) + "\r\n");
        if (fails) {
            assertEquals(502, RawProxyClient.read(limited.getInputStream(), false).status());
            assertEquals(1, heads.get(), "the server saw the other request alone");
        } else {
            assertEnds(limited);
        }
        answer.countDown();
        assertEquals(200, RawProxyClient.read(other.getInputStream(), false).status());
        assertGoesOn();
    }

    /**
     * The shared connection is in a tunnel through a chained HTTP/2 proxy, whose own connection another's write
     * holds: a frame of the limited request's that waits there goes on past the limit, as the connection would
     * end with it, for the other request on it too.
     */
    @Test
    void aFrameInATunnelsConnection() throws Exception {
        CountDownLatch answer = new CountDownLatch(1);
        startInATunnel(answer);
        Socket other = client();
        TestSupport.write(other.getOutputStream(), GET);
        TestSupport.eventually("the other request", () -> heads.get() == 1);
        CountDownLatch release = new CountDownLatch(1);
        closing.add(release::countDown);
        Http2Probe.takeWriter(proxy, release);
        Socket limited = client();
        TestSupport.write(limited.getOutputStream(), "GET / HTTP/1.1\r\nHost: localhost\r\n" + limited(500) + "\r\n");
        TestSupport.eventually("the limit", () -> Http2Probe.cancelled(proxy) == 1 || Http2Probe.connections(proxy) == 0);
        release.countDown();
        assertEnds(limited);
        answer.countDown();
        assertEquals(200, RawProxyClient.read(other.getInputStream(), false).status());
        assertGoesOn();
    }

    /** The same with no other request: a frame that waits for its turn there is not one that the server does not read. */
    @Test
    void aTurnInATunnelIsNotAServerThatReadsNothing() throws Exception {
        Http2Probe.stuckAfter(Duration.ofMillis(20));
        AtomicInteger looks = new AtomicInteger();
        Http2Probe.onStuckLook(looks::incrementAndGet);
        try {
            startInATunnel(new CountDownLatch(0));
            assertEquals(200, RawProxyClient.exchange(client(), GET).status());
            CountDownLatch release = new CountDownLatch(1);
            closing.add(release::countDown);
            Http2Probe.takeWriter(proxy, release);
            Socket limited = client();
            TestSupport.write(limited.getOutputStream(), "GET / HTTP/1.1\r\nHost: localhost\r\n" + limited(500) + "\r\n");
            TestSupport.eventually("the limit", () -> Http2Probe.cancelled(proxy) == 1 || Http2Probe.connections(proxy) == 0);
            int before = looks.get();
            TestSupport.eventually("looks at it", () -> looks.get() >= before + 5 || Http2Probe.connections(proxy) == 0);
            assertEquals(1, Http2Probe.connections(proxy), "closed as stuck");
            Http2Probe.stuckAfter(Duration.ofHours(1));
            release.countDown();
            assertEnds(limited);
            assertGoesOn();
        } finally {
            Http2Probe.stuckAfter(null);
            Http2Probe.onStuckLook(null);
        }
    }

    /** No window is opened for its stream's body. */
    @ParameterizedTest
    @CsvSource({"HTTP2, NOT", "HTTP2, IN_PIECES", "HTTP2, WHOLE", "HTTP2_PROXY, WHOLE"})
    void aWindow(To to, Seen seen) throws Exception {
        window = 0;
        start(to, seen);
        // (A connection made before: that takes none of the limit's time.)
        assertEquals(200, RawProxyClient.exchange(client(), GET).status());
        for (int length : new int[] {10, 60_000}) {
            flows.records.clear();
            Socket client = client();
            TestSupport.write(client.getOutputStream(), post(length, limited(500)));
            write(client, length);
            assertEnds(client);
        }
        assertEquals(200, RawProxyClient.exchange(client(), GET).status());
        assertEquals(1, http2.accepts.get(), "one connection");
    }

    @ParameterizedTest
    @EnumSource
    void aWindowOverHttp3(Seen seen) throws Exception {
        H3TestOrigin origin = closing(new H3TestOrigin(CA, TransportConfig.builder().streamReceiveWindow(4_096).build()));
        closing.add(origin.release::countDown);
        proxy = bootstrap(seen).withReverseProxy("https://localhost:" + origin.port()).withHttp3Upstream(true)
                .withHttp3UpstreamHosts("^localhost:").start();
        assertEquals(200, RawProxyClient.exchange(client(), "GET /hello HTTP/1.1\r\nHost: localhost\r\n\r\n").status());
        Socket client = client();
        TestSupport.write(client.getOutputStream(), "POST /unread HTTP/1.1\r\nHost: localhost\r\nContent-Length: 60000\r\n"
                + limited(500) + "\r\n");
        write(client, 60_000);
        assertEnds(client);
        assertEquals(200, RawProxyClient.exchange(client(), "GET /hello HTTP/1.1\r\nHost: localhost\r\n\r\n").status());
        assertEquals(1, origin.connections.get(), "one connection");
    }

    // ---------------------------------------------------------------------------------------
    // A server that reads nothing
    // ---------------------------------------------------------------------------------------

    /** Its socket takes no more of the body. A connection over HTTP/2 closes then, as nobody else uses it. */
    @ParameterizedTest
    @CsvSource({"HTTP1, IN_PIECES", "TLS, NOT", "TLS, WHOLE", "HTTP2, NOT", "HTTP2, IN_PIECES", "HTTP2, WHOLE"})
    void aSocket(To to, Seen seen) throws Exception {
        startUnread(to, seen, new CountDownLatch(0));
        Socket client = client();
        TestSupport.write(client.getOutputStream(), post(LARGE, limited(2_000)));
        write(client, LARGE);
        assertEnds(client);
    }

    /** The answer to another request comes on the connection first: it closes after that. */
    @Test
    void aSocketOfAConnectionThatAnotherUses() throws Exception {
        Http2Probe.stuckAfter(Duration.ofMillis(20));
        AtomicInteger looks = new AtomicInteger();
        Http2Probe.onStuckLook(looks::incrementAndGet);
        try {
            CountDownLatch answer = new CountDownLatch(1);
            CountDownLatch answered = startUnread(To.HTTP2, Seen.WHOLE, answer);
            Socket other = client();
            TestSupport.write(other.getOutputStream(), GET);
            assertTrue(answered.await(LATE_MILLIS, TimeUnit.MILLISECONDS));
            Socket client = client();
            TestSupport.write(client.getOutputStream(), post(LARGE, limited(3_000)));
            write(client, LARGE);
            TestSupport.eventually("its stream is cancelled", () -> Http2Probe.cancelled(proxy) == 1);
            // (Those before may have been too soon after the write began.)
            int before = looks.get();
            TestSupport.eventually("looks at it", () -> looks.get() >= before + 5);
            answer.countDown();
            assertEquals(200, RawProxyClient.read(other.getInputStream(), false).status());
            assertEnds(client);
        } finally {
            Http2Probe.stuckAfter(null);
            Http2Probe.onStuckLook(null);
        }
    }

    /**
     * Starts the proxy to a server that reads no body; over HTTP/2, it gives window for one, and reads its first
     * request's head alone, which it answers after {@code answer}. Returns what counts down as it has that head.
     */
    private CountDownLatch startUnread(To to, Seen seen, CountDownLatch answer) throws Exception {
        CountDownLatch head = new CountDownLatch(1);
        ServerSocket listener = closing(new ServerSocket());
        listener.setReceiveBufferSize(16_384);
        listener.bind(new InetSocketAddress(TestSupport.LOOPBACK, 0));
        Thread.ofVirtual().start(() -> {
            try {
                Socket s = closing(listener.accept());
                if (to == To.HTTP2) {
                    InputStream in = s.getInputStream();
                    in.readNBytes(24);
                    FrameWriter writer = new FrameWriter(s.getOutputStream());
                    writer.writeSettings(Map.of(4, (long) Integer.MAX_VALUE)); // INITIAL_WINDOW_SIZE
                    writer.writeSettingsAck();
                    writer.writeWindowUpdate(0, Integer.MAX_VALUE - 65_535);
                    writer.flush();
                    byte[] frame;
                    do {
                        frame = in.readNBytes(9);
                        in.readNBytes((frame[0] & 0xff) << 16 | (frame[1] & 0xff) << 8 | frame[2] & 0xff);
                    } while (frame[3] != 1); // HEADERS
                    head.countDown();
                    if ((frame[4] & 1) == 0) return; // no END_STREAM
                    answer.await();
                    writer.writeHeaders(1, new byte[] {(byte) 0x88}, true); // :status 200
                    writer.flush();
                } else if (to == To.TLS) {
                    tls(s).startHandshake();
                }
            } catch (IOException | InterruptedException e) {
                // the test's end
            }
        });
        proxy = bootstrap(seen).withReverseProxy((to == To.HTTP2 ? "h2c" : to == To.TLS ? "https" : "http") + "://localhost:"
                + listener.getLocalPort()).start();
        return head;
    }

    // ---------------------------------------------------------------------------------------
    // Each client protocol, and an intercepted session
    // ---------------------------------------------------------------------------------------

    @Test
    void ofAnHttp2Stream() throws Exception {
        start(To.HTTP2, Seen.NOT, b -> b.withHttp2Cleartext(true));
        H2StreamClient client = closing(H2StreamClient.cleartext(proxy.getListenAddress(), "localhost"));
        assertEquals(200, client.open(client.request("GET", "/"), true).status());
        proxy.setThrottle(0, 1);
        H2StreamClient.Stream limited = client.open(client.request("GET", "/", "x-limited", "500"), true);
        TestSupport.eventually("a 408", () -> !flows.records.isEmpty() && flows.records.getLast().responseCode() == 408);
        assertEquals(408, limited.status());
        assertRecord(408);
        waitsOver.countDown();
        assertEquals(200, client.open(client.request("GET", "/"), true).status());
        assertGoesOn();
    }

    @Test
    void ofAnHttp3Stream() throws Exception {
        SelfSignedSslContextSource listener = new SelfSignedSslContextSource();
        start(To.HTTP2, Seen.NOT, b -> b.withSslContextSource(listener).withHttp3(true));
        H3TestClient client = closing(H3TestClient.connect(new InetSocketAddress(TestSupport.LOOPBACK,
                proxy.getListenAddress().getPort()), "localhost", listener.getCertificate()));
        assertEquals(200, client.get("/").status());
        proxy.setThrottle(0, 1);
        QuicStream limited = client.send(client.head("GET", "/", List.of(new HeaderField("x-limited", "500"))), true);
        TestSupport.eventually("a 408", () -> !flows.records.isEmpty() && flows.records.getLast().responseCode() == 408);
        assertEquals(408, client.readResponse(limited).status());
        assertRecord(408);
        waitsOver.countDown();
        assertEquals(200, client.get("/").status());
        assertEquals(1, http2.accepts.get(), "one connection");
    }

    @ParameterizedTest
    @EnumSource
    void insideAnInterceptedSession(Seen seen) throws Exception {
        proxy = bootstrap(seen).start();
        String target = "localhost:" + http1(true);
        Socket client = client();
        assertEquals(200, RawProxyClient.connect(client, target).status());
        SSLSocket session = RawProxyClient.tls(client, CA.clientContext(), "localhost", proxy.getListenAddress().getPort());
        assertAnswered(session);
        proxy.setThrottle(0, 1);
        TestSupport.write(session.getOutputStream(), post(10, limited(500)) + "0123456789");
        assertEnds(session);
    }
}

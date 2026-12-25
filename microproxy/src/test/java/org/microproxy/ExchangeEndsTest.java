package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.microproxy.TestSupport.eventually;
import static org.microproxy.TestSupport.readUntil;
import static org.microproxy.TestSupport.write;

import io.github.mahmoudimus.http2.ErrorCode;
import io.github.mahmoudimus.http2.Frame;
import io.github.mahmoudimus.http2.HeaderField;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.time.Duration;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.stream.Stream;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocket;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.MethodSource;
import org.microproxy.http.HttpRequest;
import org.microproxy.http.HttpResponse;
import org.microproxy.impl.CircuitBreakerProbe;
import org.microproxy.impl.ClientWatchProbe;
import org.microproxy.impl.OutlierDetectionProbe;
import org.microproxy.tls.CertificateAuthority;
import org.microproxy.tls.CertificateAuthorityMitmManager;
import org.microproxy.tls.SelfSignedSslContextSource;
import org.microproxy.tls.SslContexts;

/**
 * How an exchange that one side ends before its response is complete is recorded, and that nothing of
 * it stays: whoever ends it, the client or the proxy, wherever it is then, and whatever the client
 * speaks. The idle timeout is off, so that nothing else would ever end it, and the server is silent.
 */
@Timeout(value = 60, unit = TimeUnit.SECONDS)
class ExchangeEndsTest {

    private static final CertificateAuthority CA = CertificateAuthority.generate("Exchange Ends CA");
    private static final SSLContext SERVER_TLS = CA.serverContext("localhost", "127.0.0.1");

    /** What the client speaks: the last two are HTTP/1.1 in an intercepted {@code CONNECT} stream. */
    enum Speaks { HTTP1, HTTP2, HTTP3, HTTP1_IN_HTTP2, HTTP1_IN_HTTP3 }

    /** What the exchange waits for: the response's head, its next bytes, the client to read, or the time of the retry. */
    enum At { SERVER, BODY, CLIENT, RETRY }

    enum Ends { CLIENT, PROXY }

    private final RecordedFlows flows = new RecordedFlows();
    private final SelfSignedSslContextSource listener = new SelfSignedSslContextSource();
    private final List<AutoCloseable> closing = new CopyOnWriteArrayList<>();
    private final CountDownLatch arrived = new CountDownLatch(1);
    private final CountDownLatch ended = new CountDownLatch(1);
    /** The head of a response to the client's request has gone to it. */
    private final CountDownLatch relaying = new CountDownLatch(1);
    /** The connections made to the server, or to what is before it. */
    private final AtomicInteger accepted = new AtomicInteger();
    private final AtomicLong written = new AtomicLong();
    private boolean halfClosed;
    private Duration idle = Duration.ZERO;
    private HttpProxyServer proxy;
    private int originPort;

    @AfterEach
    void tearDown() throws Exception {
        List<AutoCloseable> all = new ArrayList<>(closing);
        for (AutoCloseable c : all.reversed()) c.close();
    }

    /** What a server does with its one connection, once a request's head (or a tunnel's first bytes) has come. */
    private interface Serves {
        void serve(Socket s) throws IOException;
    }

    private void origin(boolean tls, String until, Serves serves) throws IOException {
        ServerSocket server = tls ? SERVER_TLS.getServerSocketFactory().createServerSocket(0, 50, TestSupport.LOOPBACK)
                : new ServerSocket(0, 50, TestSupport.LOOPBACK);
        closing.add(server);
        originPort = server.getLocalPort();
        Thread.ofVirtual().start(() -> {
            while (true) {
                Socket s;
                try {
                    s = server.accept();
                } catch (IOException e) {
                    return; // the test's end
                }
                closing.add(s);
                accepted.incrementAndGet();
                Thread.ofVirtual().start(() -> {
                    try {
                        if (!readUntil(s.getInputStream(), until).endsWith(until)) return;
                        try {
                            serves.serve(s);
                            arrived.countDown();
                            s.getInputStream().transferTo(OutputStream.nullOutputStream());
                        } finally {
                            ended.countDown();
                        }
                    } catch (IOException e) {
                        // ended
                    }
                });
            }
        });
    }

    private static boolean inStream(Speaks speaks) {
        return speaks == Speaks.HTTP1_IN_HTTP2 || speaks == Speaks.HTTP1_IN_HTTP3;
    }

    private HttpProxyServerBootstrap bootstrap() {
        return TestBootstrap.bootstrap().withPort(0).withName("ends").withMetrics(true)
                .plusActivityTracker(flows).plusActivityTracker(new ActivityTracker() {
                    @Override
                    public void responseSentToClient(FlowContext flow, HttpResponse response, ResponseSource source) {
                        if (response.headers().contains("Content-Length")) relaying.countDown();
                    }
                }).withHalfClosedClients(halfClosed).withIdleConnectionTimeout(idle)
                .withSslContextSource(listener).withHttp2(true).withHttp3(true)
                .withRetryPolicy(RetryPolicy.builder().retryOn(RetryPolicy.RetryOn.FIVE_XX).numRetries(1)
                        .backoff(RetryBackoff.fixed(Duration.ofMinutes(10)).unbudgeted()).build());
    }

    private void start(boolean intercepting, boolean reverse) {
        HttpProxyServerBootstrap b = bootstrap();
        if (reverse) b.withReverseProxy("http://127.0.0.1:" + originPort);
        if (intercepting) b.withManInTheMiddle(new CertificateAuthorityMitmManager(CA, CA.clientContext()));
        proxy = b.start();
        closing.add(proxy::abort);
    }

    /** What the client reads the response from; null for HTTP/3. */
    private InputStream response;

    /** Returns once the first part of the response has been relayed, and the rest is waited for. */
    private void half() throws Exception {
        assertTrue(relaying.await(20, TimeUnit.SECONDS));
        if (response != null) assertTrue(readUntil(response, "half").endsWith("half"));
    }

    /** Ends the client's connection. */
    private AutoCloseable leave;
    /** What the client speaks, for the messages. */
    private Speaks spoken;
    /** Resets the stream the client is in, if it is in one. */
    private AutoCloseable reset;

    private InetSocketAddress address() {
        return new InetSocketAddress(TestSupport.LOOPBACK, proxy.getListenAddress().getPort());
    }

    private Socket http1() throws IOException {
        Socket tcp = new Socket(address().getAddress(), address().getPort());
        SSLSocket s = (SSLSocket) SslContexts.trusting(listener.getCertificate()).getSocketFactory()
                .createSocket(tcp, "localhost", 443, true);
        s.startHandshake();
        closing.add(s);
        // (With a response not read, closing TLS waits: a client that is gone does not.)
        leave = tcp::close;
        return s;
    }

    /** A tunnel to the server in a stream of an HTTP/2 or HTTP/3 connection. */
    private Socket tunnel(boolean http3) throws IOException {
        String target = "localhost:" + originPort;
        if (http3) {
            H3TestClient h3 = H3TestClient.connect(address(), "localhost", listener.getCertificate());
            closing.add(h3);
            H3TestClient.Tunnel t = h3.open(H3TestClient.connect(target));
            leave = h3;
            reset = () -> t.reset(0x10c); // H3_REQUEST_CANCELLED
            return t.asSocket();
        }
        H2StreamClient h2 = H2StreamClient.tls(address(), SslContexts.trusting(listener.getCertificate()), target);
        closing.add(h2);
        H2StreamClient.Stream t = h2.open(H2StreamClient.connect(target), false);
        assertEquals(200, t.status());
        leave = h2;
        reset = () -> t.reset(ErrorCode.CANCEL);
        return t.asSocket();
    }

    private static Socket tls(Socket over) throws IOException {
        SSLSocket s = (SSLSocket) CA.clientContext().getSocketFactory().createSocket(over, "localhost", 443, true);
        s.startHandshake();
        return s;
    }

    /** Sends a request whose response the client does not read. */
    private void request(Speaks speaks) throws IOException {
        spoken = speaks;
        switch (speaks) {
            case HTTP1, HTTP1_IN_HTTP2, HTTP1_IN_HTTP3 -> {
                Socket s = speaks == Speaks.HTTP1 ? http1() : tls(tunnel(speaks == Speaks.HTTP1_IN_HTTP3));
                write(s.getOutputStream(), "GET /x HTTP/1.1\r\nHost: localhost:" + originPort + "\r\n\r\n");
                response = s.getInputStream();
            }
            case HTTP2 -> {
                H2StreamClient h2 = H2StreamClient.tls(address(), SslContexts.trusting(listener.getCertificate()), "localhost");
                closing.add(h2);
                H2StreamClient.Stream s = h2.open(h2.request("GET", "/x"), true);
                leave = h2;
                response = s.in();
                reset = () -> s.reset(ErrorCode.CANCEL);
            }
            case HTTP3 -> {
                H3TestClient h3 = H3TestClient.connect(address(), "localhost", listener.getCertificate());
                closing.add(h3);
                var s = h3.send(h3.head("GET", "/x", List.of()), true);
                leave = h3;
                reset = () -> s.stopSending(0x10c); // H3_REQUEST_CANCELLED
            }
        }
    }

    private void answer(At at, Socket s) throws IOException {
        OutputStream out = s.getOutputStream();
        switch (at) {
            case SERVER -> { }
            case BODY -> write(out, "HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\nhalf");
            case RETRY -> write(out, "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n");
            case CLIENT -> {
                write(out, "HTTP/1.1 200 OK\r\nContent-Length: 1000000000\r\n\r\n");
                Thread.ofVirtual().start(() -> {
                    byte[] some = new byte[16 * 1024];
                    try {
                        while (true) {
                            out.write(some);
                            written.addAndGet(some.length);
                        }
                    } catch (IOException e) {
                        // ended
                    }
                });
            }
        }
    }

    static Stream<Arguments> all() {
        List<Arguments> all = new ArrayList<>();
        for (Speaks speaks : Speaks.values()) {
            for (At at : At.values()) {
                for (Ends ends : Ends.values()) all.add(Arguments.of(speaks, at, ends));
            }
        }
        return all.stream();
    }

    @ParameterizedTest
    @MethodSource("all")
    void theRecordSaysWhoEndedTheExchangeAndNothingStays(Speaks speaks, At at, Ends ends) throws Exception {
        origin(inStream(speaks), "\r\n\r\n", s -> answer(at, s));
        start(inStream(speaks), !inStream(speaks));
        request(speaks);
        assertTrue(arrived.await(20, TimeUnit.SECONDS), "no request at the server");
        switch (at) {
            case SERVER -> { }
            case BODY -> half();
            case RETRY -> eventually("the retry decided", () -> stat("upstream_rq_retry") == 1);
            case CLIENT -> {
                // (Until the client's flow control, or its buffers, let no more through.)
                long[] before = {-1};
                eventually("the server held up", () -> {
                    long now = written.get();
                    boolean still = now > 0 && now == before[0];
                    before[0] = now;
                    if (!still) pause();
                    return still;
                });
            }
        }
        end(ends);
        FlowRecord r = flows.await("/x", x -> x.request() != null && x.request().uri().endsWith("/x"));
        assertEquals((ends == Ends.PROXY ? "downstream_local_disconnect" : "downstream_remote_disconnect") + " "
                + EnumSet.of(ResponseFlag.DOWNSTREAM_CONNECTION_TERMINATION), r.responseCodeDetails() + " " + r.responseFlags());
        nothingStays();
    }

    /** A client that resets the stream it runs HTTP/1.1 in, whose connection goes on. */
    @ParameterizedTest
    @MethodSource("inStreams")
    void aResetOfTheStreamEndsTheExchangeInIt(Speaks speaks, At at) throws Exception {
        origin(true, "\r\n\r\n", s -> answer(at, s));
        start(true, false);
        request(speaks);
        assertTrue(arrived.await(20, TimeUnit.SECONDS), "no request at the server");
        if (at == At.BODY) half();
        reset.close();
        FlowRecord r = flows.await("/x", x -> x.request() != null && x.request().uri().endsWith("/x"));
        assertEquals("downstream_remote_disconnect", r.responseCodeDetails());
        nothingStays();
    }

    static Stream<Arguments> inStreams() {
        return Stream.of(Speaks.HTTP1_IN_HTTP2, Speaks.HTTP1_IN_HTTP3)
                .flatMap(s -> Stream.of(Arguments.of(s, At.SERVER), Arguments.of(s, At.BODY)));
    }

    /** A tunnel in a stream whose server says nothing. */
    @ParameterizedTest
    @MethodSource("tunnels")
    void aTunnelInAStreamEndsToo(boolean http3, boolean webSocket, Ends ends) throws Exception {
        if (webSocket) {
            origin(true, "\r\n\r\n", s -> write(s.getOutputStream(), "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n"
                    + "Connection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n"));
            start(true, false);
            Socket s = tls(tunnel(http3));
            write(s.getOutputStream(), "GET /x HTTP/1.1\r\nHost: localhost:" + originPort + "\r\nUpgrade: websocket\r\n"
                    + "Connection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n");
            assertTrue(readUntil(s.getInputStream(), "\r\n\r\n").startsWith("HTTP/1.1 101"));
        } else {
            origin(false, "hello", s -> { });
            start(false, false);
            write(tunnel(http3).getOutputStream(), "hello");
        }
        assertTrue(arrived.await(20, TimeUnit.SECONDS), "nothing at the server");
        end(ends);
        nothingStays();
    }

    static Stream<Arguments> tunnels() {
        List<Arguments> all = new ArrayList<>();
        for (boolean http3 : new boolean[] {false, true}) {
            for (boolean webSocket : new boolean[] {false, true}) {
                for (Ends ends : Ends.values()) all.add(Arguments.of(http3, webSocket, ends));
            }
        }
        return all.stream();
    }

    /** A client that stays gets the rest of a slow response, though it has been watched meanwhile, and may have sent more. */
    @ParameterizedTest
    @CsvSource({"HTTP1, false", "HTTP1, true", "HTTP1_IN_HTTP2, false"})
    void aClientThatStaysGetsTheRest(Speaks speaks, boolean endsItsOutput) throws Exception {
        halfClosed = endsItsOutput;
        CountDownLatch rest = new CountDownLatch(1);
        origin(inStream(speaks), "\r\n\r\n", s -> {
            write(s.getOutputStream(), "HTTP/1.1 200 OK\r\nContent-Length: 8\r\n\r\nhalf");
            try {
                TestSupport.await(rest, 20, TimeUnit.SECONDS);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            write(s.getOutputStream(), "rest");
        });
        start(inStream(speaks), !inStream(speaks));
        Socket s = speaks == Speaks.HTTP1 ? http1() : tls(tunnel(false));
        write(s.getOutputStream(), "GET /x HTTP/1.1\r\nHost: localhost:" + originPort + "\r\n\r\n");
        assertTrue(readUntil(s.getInputStream(), "half").endsWith("half"));
        if (endsItsOutput) s.shutdownOutput();
        else write(s.getOutputStream(), "GET /y HTTP/1.1\r\n");
        // (Longer than a wait lasts before the client is watched.)
        Thread.sleep(2500);
        rest.countDown();
        assertTrue(readUntil(s.getInputStream(), "rest").endsWith("rest"));
    }

    /** A client that ends its output after its request, and whose response comes without a pause, gets all of it, long as it is. */
    @ParameterizedTest
    @EnumSource(value = Speaks.class, names = "HTTP1")
    void aClientThatEndsItsOutputGetsALongResponse(Speaks speaks) throws Exception {
        int length = 50_000_000;
        origin(false, "\r\n\r\n", s -> {
            write(s.getOutputStream(), "HTTP/1.1 200 OK\r\nContent-Length: " + length + "\r\n\r\n");
            byte[] some = new byte[10_000];
            for (int i = 0; i < length / some.length; i++) s.getOutputStream().write(some);
        });
        start(false, true);
        // (A pause that a busy machine makes is none of the server's.)
        try (AutoCloseable late = ClientWatchProbe.pausesNever()) {
            Socket s = http1();
            write(s.getOutputStream(), "GET /x HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
            s.shutdownOutput();
            readUntil(s.getInputStream(), "\r\n\r\n");
            long got = 0;
            byte[] buf = new byte[64 * 1024];
            for (int n; (n = s.getInputStream().read(buf)) > 0; ) got += n;
            assertEquals(length, got);
        }
    }

    /**
     * A client that sent more than is kept of it while it waits is read no further, and may leave
     * unnoticed: the idle timeout ends its exchange.
     */
    @ParameterizedTest
    @EnumSource(value = At.class, names = {"SERVER", "BODY"})
    void theIdleTimeoutEndsTheExchangeOfAClientNotReadAnyMore(At at) throws Exception {
        idle = Duration.ofSeconds(4);
        origin(false, "\r\n\r\n", s -> answer(at, s));
        start(false, true);
        Socket s = http1();
        write(s.getOutputStream(), "GET /x HTTP/1.1\r\nHost: x\r\n\r\n");
        response = s.getInputStream();
        assertTrue(arrived.await(20, TimeUnit.SECONDS), "no request at the server");
        if (at == At.BODY) half();
        Thread sending = Thread.ofVirtual().start(() -> {
            try {
                s.getOutputStream().write(new byte[100_000]);
            } catch (IOException e) {
                // the connection's end
            }
        });
        sending.join(10_000);
        leave.close();
        nothingStays();
    }

    /** The proxy before the server that the attempt to connect goes to; none for the server itself. */
    enum Through { NONE, HTTP, SOCKS5 }

    /** An attempt to connect that the proxy's abort ends is no failure of the server's, nor of a chained proxy. */
    @ParameterizedTest
    @CsvSource({"HTTP1, NONE, true", "HTTP2, NONE, true", "HTTP3, NONE, true", "HTTP1, HTTP, true", "HTTP1, SOCKS5, false",
        "HTTP2, SOCKS5, false", "HTTP3, SOCKS5, false"})
    void anAbortWhileConnectingBlamesNobody(Speaks speaks, Through through, boolean toTls) throws Exception {
        CountDownLatch connecting = new CountDownLatch(1);
        // (It takes the connection, and says nothing: no TLS handshake, CONNECT or SOCKS5 greeting ends.)
        ServerSocket silent = new ServerSocket(0, 50, TestSupport.LOOPBACK);
        closing.add(silent);
        originPort = silent.getLocalPort();
        Thread.ofVirtual().start(() -> {
            try {
                Socket s = silent.accept();
                closing.add(s);
                if (s.getInputStream().read() >= 0) connecting.countDown();
                s.getInputStream().transferTo(OutputStream.nullOutputStream());
            } catch (IOException e) {
                // ended
            }
        });
        List<String> blamed = new CopyOnWriteArrayList<>();
        ChainedProxy proxyBefore = new ChainedProxyAdapter() {
            @Override
            public InetSocketAddress getChainedProxyAddress() {
                return new InetSocketAddress(TestSupport.LOOPBACK, originPort);
            }

            @Override
            public ChainedProxyType getChainedProxyType() {
                return through == Through.SOCKS5 ? ChainedProxyType.SOCKS5 : ChainedProxyType.HTTP;
            }

            @Override
            public void connectionFailed(Throwable cause) {
                blamed.add("chained proxy: " + cause);
            }
        };
        // (Not all clients' threads are interrupted: their attempts go on until this, a SOCKS proxy's answer.)
        idle = Duration.ofSeconds(4);
        HttpProxyServerBootstrap b = countingAttempts(bootstrap()).withReverseProxy((toTls ? "https" : "http") + "://127.0.0.1:" + originPort)
                .withOutlierDetection(OutlierDetection.builder().consecutive5xx(1).maxEjectionPercent(100).build());
        if (through != Through.NONE) b.withChainProxyManager((request, proxies, details) -> proxies.add(proxyBefore));
        proxy = b.start();
        closing.add(proxy::abort);
        request(speaks);
        assertTrue(connecting.await(20, TimeUnit.SECONDS), "no connection to the server");
        proxy.abort();
        FlowRecord r = flows.await("/x", x -> x.request() != null && x.request().uri().endsWith("/x"));
        assertEquals("downstream_local_disconnect " + EnumSet.of(ResponseFlag.DOWNSTREAM_CONNECTION_TERMINATION),
                r.responseCodeDetails() + " " + r.responseFlags());
        assertEquals(List.of(), blamed);
        oneAttemptIsOver();
        assertFalse(OutlierDetectionProbe.ejected(proxy, through != Through.NONE ? proxyBefore : null, "127.0.0.1:" + originPort), "ejected");
    }

    private final AtomicInteger attemptsStarted = new AtomicInteger();
    private final AtomicInteger attemptsFailed = new AtomicInteger();
    private final AtomicInteger attemptsTold = new AtomicInteger();

    /** Counts the attempts to connect that filters and trackers hear of. */
    private HttpProxyServerBootstrap countingAttempts(HttpProxyServerBootstrap b) {
        return b.withFiltersSource((request, flow) -> new HttpFilters() {
            @Override
            public void proxyToServerConnectionStarted() {
                attemptsStarted.incrementAndGet();
            }

            @Override
            public void proxyToServerConnectionFailed() {
                attemptsFailed.incrementAndGet();
            }
        }).plusActivityTracker(new ActivityTracker() {
            @Override
            public void serverConnectionExceptionCaught(FullFlowContext server, Throwable cause) {
                attemptsTold.incrementAndGet();
            }
        });
    }

    /** One attempt was made, and filters and trackers that count them know that it is over. */
    private void oneAttemptIsOver() {
        assertEquals("1 started, 1 failed, 1 told", attemptsStarted + " started, " + attemptsFailed + " failed, " + attemptsTold + " told");
    }

    /** An abort that interrupts an exchange's thread before the wait it is in has been told of the close. */
    @ParameterizedTest
    @EnumSource(value = At.class, names = {"SERVER", "BODY", "RETRY"})
    void anAbortWhoseInterruptComesFirstIsTheProxys(At at) throws Exception {
        origin(false, "\r\n\r\n", s -> answer(at, s));
        start(false, true);
        ClientWatchProbe.Wait retry = at == At.RETRY ? ClientWatchProbe.nextRetryWait(proxy) : null;
        request(Speaks.HTTP1);
        assertTrue(arrived.await(20, TimeUnit.SECONDS), "no request at the server");
        if (at == At.BODY) half();
        if (retry != null) retry.begins();
        try (AutoCloseable late = ClientWatchProbe.waitsEndLate()) {
            proxy.abort();
            wasGone(Gone.CLOSED_BY_PROXY);
        }
    }

    /** An exchange that finds its connection's close begun, before the sockets are closed: the proxy's doing too. */
    @ParameterizedTest
    @EnumSource(value = Speaks.class, names = {"HTTP1", "HTTP2", "HTTP3"})
    void anExchangeThatMeetsTheCloseIsEndedByTheProxy(Speaks speaks) throws Exception {
        CountDownLatch answering = new CountDownLatch(1);
        origin(false, "\r\n\r\n", s -> {
            Thread.ofVirtual().start(() -> {
                try {
                    TestSupport.await(answering, 20, TimeUnit.SECONDS);
                    answer(At.RETRY, s);
                } catch (IOException | InterruptedException e) {
                    // ended
                }
            });
        });
        start(false, true);
        request(speaks);
        assertTrue(arrived.await(20, TimeUnit.SECONDS), "no request at the server");
        try (AutoCloseable hook = ClientWatchProbe.asACloseHasBegun(() -> {
            // (The server's 503 comes now: the exchange would try again, and looks whether anybody waits.)
            answering.countDown();
            wasGone(Gone.CLOSED_BY_PROXY);
        })) {
            ClientWatchProbe.closeClients(proxy);
        }
        nothingStays();
    }

    /** How a client is gone, or its connection, while the other streams of it may go on. */
    enum Gone { LEFT, RESET, CLOSED_BY_PROXY }

    private java.util.function.Consumer<java.util.function.BooleanSupplier> goneBefore(Gone gone) {
        return isGone -> {
            try {
                switch (gone) {
                    case LEFT -> leave.close();
                    case RESET -> reset.close();
                    case CLOSED_BY_PROXY -> ClientWatchProbe.closeClients(proxy);
                }
            } catch (Exception e) {
                throw new AssertionError(e);
            }
            eventually("the client gone", isGone::getAsBoolean);
        };
    }

    private void wasGone(Gone gone) {
        FlowRecord r = flows.await("/x", x -> x.request() != null && x.request().uri().endsWith("/x"));
        assertEquals(switch (gone) {
            case LEFT -> "downstream_remote_disconnect [DOWNSTREAM_CONNECTION_TERMINATION]";
            case RESET -> "downstream_remote_reset [DOWNSTREAM_REMOTE_RESET]";
            case CLOSED_BY_PROXY -> "downstream_local_disconnect [DOWNSTREAM_CONNECTION_TERMINATION]";
        }, r.responseCodeDetails() + " " + r.responseFlags(), spoken + ", " + gone);
    }

    private static final String GONE = """
            HTTP2, LEFT
            HTTP2, RESET
            HTTP2, CLOSED_BY_PROXY
            HTTP3, LEFT
            HTTP3, RESET
            HTTP3, CLOSED_BY_PROXY
            HTTP1, CLOSED_BY_PROXY""";

    /** A server that is too slow for a client that was gone before: no timeout to count, and nothing to try again. */
    @ParameterizedTest
    @CsvSource(textBlock = GONE)
    void aTimeoutAfterTheClientIsGoneIsNotTheServers(Speaks speaks, Gone gone) throws Exception {
        // (Not the idle timeout: the client's own connection has that too, and HTTP/3's may end by it first.)
        origin(false, "\r\n\r\n", s -> { });
        HttpProxyServerBootstrap b = bootstrap().withReverseProxy("http://127.0.0.1:" + originPort)
                .withRetryPolicy(RetryPolicy.builder().retryOn(RetryPolicy.RetryOn.FIVE_XX).numRetries(1)
                        .perTryTimeout(Duration.ofSeconds(1)).build())
                .withOutlierDetection(OutlierDetection.builder().consecutive5xx(1).maxEjectionPercent(100).build());
        proxy = b.start();
        closing.add(proxy::abort);
        try (AutoCloseable hook = ClientWatchProbe.asAServerFails(goneBefore(gone))) {
            request(speaks);
            wasGone(gone);
        }
        assertFalse(OutlierDetectionProbe.ejected(proxy, null, "127.0.0.1:" + originPort), "ejected");
        assertEquals(0, stat("upstream_rq_per_try_timeout"));
        assertEquals(0, stat("upstream_rq_retry"));
        assertEquals(1, accepted.get(), "tried again");
        nothingStays();
    }

    /** An attempt to connect that fails for a client that was gone before: nobody's failure, and the next is not tried. */
    @ParameterizedTest
    @CsvSource(textBlock = GONE)
    void aFailedAttemptAfterTheClientIsGoneBlamesNobody(Speaks speaks, Gone gone) throws Exception {
        // (Proxies that take the connection, and close it at the SOCKS5 greeting.)
        origin(false, "\5\1\0", Socket::close);
        List<String> blamed = new CopyOnWriteArrayList<>();
        List<ChainedProxy> two = new ArrayList<>();
        for (int i = 0; i < 2; i++) {
            two.add(new ChainedProxyAdapter() {
                @Override
                public InetSocketAddress getChainedProxyAddress() {
                    return new InetSocketAddress(TestSupport.LOOPBACK, originPort);
                }

                @Override
                public ChainedProxyType getChainedProxyType() {
                    return ChainedProxyType.SOCKS5;
                }

                @Override
                public void connectionFailed(Throwable cause) {
                    blamed.add("" + cause);
                }
            });
        }
        proxy = countingAttempts(bootstrap()).withReverseProxy("http://127.0.0.1:1")
                .withOutlierDetection(OutlierDetection.builder().consecutive5xx(1).maxEjectionPercent(100).build())
                .withChainProxyManager((request, proxies, details) -> proxies.addAll(two)).start();
        closing.add(proxy::abort);
        try (AutoCloseable hook = ClientWatchProbe.asAServerFails(goneBefore(gone))) {
            request(speaks);
            wasGone(gone);
        }
        assertEquals(List.of(), blamed);
        oneAttemptIsOver();
        assertFalse(OutlierDetectionProbe.ejected(proxy, two.getFirst(), "127.0.0.1:1"), "ejected");
        assertEquals(1, accepted.get(), "the next one tried");
        eventually("the upstream's places given back", () -> CircuitBreakerProbe.upstreamsInUse(proxy) == 0);
    }

    /** A client that leaves as a failed attempt has been counted: that one failed, and the next proxy is not tried. */
    @ParameterizedTest
    @CsvSource({"HTTP2, LEFT", "HTTP2, RESET", "HTTP3, RESET", "HTTP1, CLOSED_BY_PROXY"})
    void noFurtherAttemptIsMadeForAClientThatIsGone(Speaks speaks, Gone gone) throws Exception {
        origin(false, "\5\1\0", Socket::close);
        List<java.util.function.BooleanSupplier> isGone = new CopyOnWriteArrayList<>();
        AtomicInteger failed = new AtomicInteger();
        proxy = countingAttempts(bootstrap()).withReverseProxy("http://127.0.0.1:1").withChainProxyManager((request, proxies, details) -> {
            for (int i = 0; i < 2; i++) {
                proxies.add(new ChainedProxyAdapter() {
                    @Override
                    public InetSocketAddress getChainedProxyAddress() {
                        return new InetSocketAddress(TestSupport.LOOPBACK, originPort);
                    }

                    @Override
                    public ChainedProxyType getChainedProxyType() {
                        return ChainedProxyType.SOCKS5;
                    }

                    @Override
                    public void connectionFailed(Throwable cause) {
                        if (failed.incrementAndGet() == 1) goneBefore(gone).accept(isGone.getFirst());
                    }
                });
            }
        }).start();
        closing.add(proxy::abort);
        try (AutoCloseable hook = ClientWatchProbe.asAServerFails(isGone::add)) {
            request(speaks);
            wasGone(gone);
        }
        assertEquals(1, failed.get());
        oneAttemptIsOver();
        assertEquals(1, accepted.get(), "the next one tried");
    }

    /** Sends half of a request's body, and no more. */
    private void upload(Speaks speaks) throws IOException {
        spoken = speaks;
        byte[] half = new byte[500];
        switch (speaks) {
            case HTTP2 -> {
                H2StreamClient h2 = H2StreamClient.tls(address(), SslContexts.trusting(listener.getCertificate()), "localhost");
                closing.add(h2);
                H2StreamClient.Stream s = h2.open(h2.request("POST", "/x", "content-length", "1000"), false);
                s.out().write(half);
                s.out().flush();
                leave = h2;
                reset = () -> s.reset(ErrorCode.CANCEL);
            }
            case HTTP3 -> {
                H3TestClient h3 = H3TestClient.connect(address(), "localhost", listener.getCertificate());
                closing.add(h3);
                var s = h3.send(h3.head("POST", "/x", List.of(
                        new io.github.mahmoudimus.http3.HeaderField("content-length", "1000"))), false);
                new io.github.mahmoudimus.http3.Http3FrameWriter(s.getOutputStream()).writeData(half, 0, half.length);
                s.getOutputStream().flush();
                leave = h3;
                reset = () -> {
                    s.reset(0x10c); // H3_REQUEST_CANCELLED
                    s.stopSending(0x10c);
                };
            }
            default -> {
                Socket s = http1();
                write(s.getOutputStream(), "POST /x HTTP/1.1\r\nHost: x\r\nContent-Length: 1000\r\n\r\n");
                s.getOutputStream().write(half);
            }
        }
    }

    /**
     * A client that is gone amid its request's body, while the server waits for the rest: that is not a client that
     * pauses (its stream idle timeout), nor a server that does not answer.
     */
    @ParameterizedTest
    @CsvSource(textBlock = GONE + "\nHTTP1, LEFT")
    void anUploadLeftUnfinishedEnds(Speaks speaks, Gone gone) throws Exception {
        origin(false, "\r\n\r\n" + "\0".repeat(500), s -> { });
        proxy = bootstrap().withReverseProxy("http://127.0.0.1:" + originPort)
                .withOutlierDetection(OutlierDetection.builder().consecutive5xx(1).maxEjectionPercent(100).build()).start();
        closing.add(proxy::abort);
        upload(speaks);
        assertTrue(arrived.await(20, TimeUnit.SECONDS), "no request at the server");
        switch (gone) {
            case LEFT -> leave.close();
            case RESET -> reset.close();
            case CLOSED_BY_PROXY -> ClientWatchProbe.closeClients(proxy);
        }
        wasGone(gone);
        assertFalse(OutlierDetectionProbe.ejected(proxy, null, "127.0.0.1:" + originPort), "ejected");
        assertEquals(1, accepted.get(), "tried again");
        nothingStays();
    }

    /** A client that left first, though the proxy closes its connection before that is recorded. */
    @ParameterizedTest
    @CsvSource({"HTTP1, SERVER", "HTTP1, BODY", "HTTP1, CLIENT", "HTTP1_IN_HTTP2, SERVER", "HTTP1_IN_HTTP2, BODY",
        "HTTP2, SERVER", "HTTP2, BODY", "HTTP3, SERVER", "HTTP3, BODY"})
    void whoeverEndedItFirstIsRecorded(Speaks speaks, At at) throws Exception {
        origin(inStream(speaks), "\r\n\r\n", s -> answer(at, s));
        start(inStream(speaks), !inStream(speaks));
        try (AutoCloseable hook = ClientWatchProbe.asAClientHasLeft(() -> ClientWatchProbe.closeClients(proxy))) {
            request(speaks);
            assertTrue(arrived.await(20, TimeUnit.SECONDS), "no request at the server");
            if (at == At.BODY) half();
            leave.close();
            wasGone(Gone.LEFT);
        }
        nothingStays();
    }

    /**
     * What the client did counts from when it was read: here the proxy closes the connection right after that, with
     * nothing yet made of the client's end, as when an answer to another stream is still being written.
     */
    @ParameterizedTest
    @CsvSource({"HTTP1, true", "HTTP2, true", "HTTP2, false", "HTTP3, true", "HTTP3, false", "HTTP1_IN_HTTP2, false",
        "HTTP1_IN_HTTP3, false"})
    void anEndThatHasBeenReadIsTheClients(Speaks speaks, boolean uploads) throws Exception {
        origin(inStream(speaks), "\r\n\r\n", s -> { });
        start(inStream(speaks), !inStream(speaks));
        try (AutoCloseable hook = ClientWatchProbe.asAClientsEndIsRead(() -> ClientWatchProbe.closeClients(proxy))) {
            if (uploads) upload(speaks);
            else request(speaks);
            assertTrue(arrived.await(20, TimeUnit.SECONDS), "no request at the server");
            leave.close();
            wasGone(Gone.LEFT);
        }
        nothingStays();
    }

    /** Five requests of one client, all of them at the server. */
    private void five(Speaks speaks) throws Exception {
        spoken = speaks;
        origin(false, "\r\n\r\n", s -> { });
        start(false, true);
        if (speaks == Speaks.HTTP2) {
            H2StreamClient h2 = H2StreamClient.tls(address(), SslContexts.trusting(listener.getCertificate()), "localhost");
            closing.add(h2);
            for (int i = 0; i < 5; i++) h2.open(h2.request("GET", "/" + i + "/x"), true);
            leave = h2;
        } else {
            H3TestClient h3 = H3TestClient.connect(address(), "localhost", listener.getCertificate());
            closing.add(h3);
            for (int i = 0; i < 5; i++) h3.send(h3.head("GET", "/" + i + "/x", List.of()), true);
            leave = h3;
        }
        eventually("all at the server", () -> stat("upstream_rq_active") == 5);
    }

    private void allEndedAs(String details) {
        for (int i = 0; i < 5; i++) {
            String path = "/" + i + "/x";
            flows.await(path, x -> x.request() != null && x.request().uri().endsWith(path));
        }
        assertEquals(java.util.Collections.nCopies(5, details), flows.records.stream().filter(r -> r.request() != null)
                .map(FlowRecord::responseCodeDetails).toList(), spoken.toString());
    }

    /** The proxy closes the connection as its reader has found that the client did, but has not said so: one of them was first. */
    @org.junit.jupiter.api.Test
    void allStreamsOfAConnectionEndedByTheSameSide() throws Exception {
        five(Speaks.HTTP2);
        try (AutoCloseable hooks = ClientWatchProbe.closesAsAClientsEndIsFound(proxy)) {
            leave.close();
            allEndedAs("downstream_local_disconnect");
        }
        nothingStays();
    }

    @ParameterizedTest
    @CsvSource({"HTTP2", "HTTP3"})
    void allStreamsOfAClientThatLeftWereEndedByIt(Speaks speaks) throws Exception {
        five(speaks);
        try (AutoCloseable hook = ClientWatchProbe.asAClientsEndIsRead(() -> ClientWatchProbe.closeClients(proxy))) {
            leave.close();
            allEndedAs("downstream_remote_disconnect");
        }
        nothingStays();
    }

    /** An error that QUIC finds, or has, ends the connection as one of HTTP/3 does: by the proxy. */
    @org.junit.jupiter.api.Test
    void anErrorOfQuicIsNotTheClientsLeaving() throws Exception {
        five(Speaks.HTTP3);
        ClientWatchProbe.quicFails(proxy);
        allEndedAs("downstream_local_disconnect");
        nothingStays();
    }

    /** A client that closes as it reads why the proxy will: the proxy ended it, and said so. */
    @org.junit.jupiter.api.Test
    void aClientThatClosesForAGoAwayHasNotLeft() throws Exception {
        spoken = Speaks.HTTP2;
        origin(false, "\r\n\r\n", s -> { });
        proxy = bootstrap().withReverseProxy("http://127.0.0.1:" + originPort)
                .withHttp2Options(Http2Options.builder().settingsAckTimeout(Duration.ofSeconds(2)).build()).start();
        closing.add(proxy::abort);
        SSLSocket tls = (SSLSocket) SslContexts.trusting(listener.getCertificate()).getSocketFactory()
                .createSocket(address().getAddress(), address().getPort());
        javax.net.ssl.SSLParameters alpn = tls.getSSLParameters();
        alpn.setApplicationProtocols(new String[] {"h2"});
        tls.setSSLParameters(alpn);
        try (AutoCloseable hooks = ClientWatchProbe.closesAfterItsClient();
                H2TestClient h2 = H2TestClient.cleartextOver(tls, "localhost")) {
            h2.writer.writeClientPreface();
            h2.writer.writeSettings(java.util.Map.of());
            h2.headers(1, List.of(new HeaderField(":method", "GET"), new HeaderField(":scheme", "https"),
                    new HeaderField(":authority", "localhost"), new HeaderField(":path", "/x")), true);
            h2.writer.flush();
            assertTrue(arrived.await(20, TimeUnit.SECONDS), "no request at the server");
            // (Its SETTINGS are not acknowledged.)
            assertEquals(ErrorCode.SETTINGS_TIMEOUT, ((Frame.GoAway) h2.awaitFrame(f -> f instanceof Frame.GoAway)).error());
            tls.close();
            wasGone(Gone.CLOSED_BY_PROXY);
        }
        nothingStays();
    }

    /** A client that answers no PING is cut off, though it closes just then. */
    @org.junit.jupiter.api.Test
    void aClientThatIsSilentTooLongHasNotLeft() throws Exception {
        origin(false, "\r\n\r\n", s -> { });
        start(false, true);
        request(Speaks.HTTP2);
        assertTrue(arrived.await(20, TimeUnit.SECONDS), "no request at the server");
        AutoCloseable leaving = leave;
        try (AutoCloseable hooks = ClientWatchProbe.closesAfterItsClient(() -> {
            try {
                leaving.close();
            } catch (Exception e) {
                throw new AssertionError(e);
            }
        })) {
            // (Ticks are further apart than both times together: mostly it is cut off before any PING.)
            ClientWatchProbe.keepalive(proxy);
            wasGone(Gone.CLOSED_BY_PROXY);
        }
        nothingStays();
    }

    /** A client that is told 408, and closes for it at once, had not left: the timeout ended its request. */
    @ParameterizedTest
    @CsvSource({"true", "false"})
    void aClientThatClosesForA408HasNotLeft(boolean inTheHead) throws Exception {
        spoken = Speaks.HTTP1;
        origin(false, "\r\n\r\n", s -> { });
        HttpProxyServerBootstrap b = bootstrap().withReverseProxy("http://127.0.0.1:" + originPort);
        proxy = (inTheHead ? b.withRequestHeadTimeout(Duration.ofSeconds(1)) : b.withRequestTimeout(Duration.ofSeconds(1))).start();
        closing.add(proxy::abort);
        Socket s = http1();
        write(s.getOutputStream(), "POST /x HTTP/1.1\r\nHost: x\r\nContent-Length: 1000\r\n" + (inTheHead ? "" : "\r\nhalf"));
        assertTrue(readUntil(s.getInputStream(), "\r\n\r\n").startsWith("HTTP/1.1 408"));
        leave.close();
        FlowRecord r = flows.await("a record", x -> true);
        assertEquals(inTheHead ? "downstream_rq_head_timeout" : "request_overall_timeout", r.responseCodeDetails());
        assertFalse(r.responseFlags().contains(ResponseFlag.DOWNSTREAM_CONNECTION_TERMINATION), r.responseFlags().toString());
    }

    /** A reset that comes as the proxy has begun to close is counted, but the record says who was first. */
    @ParameterizedTest
    @CsvSource({"HTTP2, false", "HTTP2, true", "HTTP3, false", "HTTP3, true"})
    void aResetAfterTheProxysCloseIsNotRecordedAsTheEnd(Speaks speaks, boolean uploads) throws Exception {
        origin(false, "\r\n\r\n", s -> { });
        start(false, true);
        if (uploads) upload(speaks);
        else request(speaks);
        assertTrue(arrived.await(20, TimeUnit.SECONDS), "no request at the server");
        ClientWatchProbe.beginsToClose(proxy);
        reset.close();
        wasGone(Gone.CLOSED_BY_PROXY);
        eventually("the reset counted", () -> stat("rx_reset") == 1);
        nothingStays();
    }

    /** Who reads the request's body before a server is chosen, having let the client send it. */
    enum Buffers { RETRIES, FILTER }

    /** A client that is gone as it is to be told to go on (100 Continue), or amid the body that is waited for then. */
    @ParameterizedTest
    @CsvSource({"RETRIES, false", "RETRIES, true", "FILTER, false", "FILTER, true"})
    void aClientThatLeavesABufferedUploadHasLeft(Buffers buffers, boolean amid) throws Exception {
        spoken = Speaks.HTTP1;
        CountDownLatch filtered = new CountDownLatch(1);
        CountDownLatch goOn = new CountDownLatch(1);
        proxy = bootstrap().withReverseProxy("http://127.0.0.1:1").withFiltersSource(new HttpFiltersSourceAdapter() {
            @Override
            public int getMaximumRequestBufferSizeInBytes() {
                return buffers == Buffers.FILTER ? 100_000 : 0;
            }

            @Override
            public HttpFilters filterRequest(HttpRequest request, FlowContext flow) {
                filtered.countDown();
                try {
                    assertTrue(goOn.await(20, TimeUnit.SECONDS));
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
                return new HttpFiltersAdapter(request, flow);
            }
        }).start();
        closing.add(proxy::abort);
        try (Socket s = new Socket(address().getAddress(), address().getPort())) {
            SSLSocket tls = (SSLSocket) SslContexts.trusting(listener.getCertificate()).getSocketFactory()
                    .createSocket(s, "localhost", 443, false);
            tls.startHandshake();
            write(tls.getOutputStream(), "PUT /x HTTP/1.1\r\nHost: x\r\nContent-Length: 1000\r\n"
                    + (amid ? "" : "Expect: 100-continue\r\n") + "\r\n" + (amid ? "half" : ""));
            assertTrue(filtered.await(20, TimeUnit.SECONDS));
            s.setSoLinger(true, 0); // (a reset: what is written to it fails)
        }
        try (AutoCloseable hook = ClientWatchProbe.asAClientsEndIsRead(() -> ClientWatchProbe.closeClients(proxy))) {
            goOn.countDown();
            wasGone(Gone.LEFT);
        }
    }

    /** A malformed body is refused by the proxy, which closes the connection for it: the client is still there. */
    @org.junit.jupiter.api.Test
    void aMalformedBodyIsNotTheClientsLeaving() throws Exception {
        spoken = Speaks.HTTP1;
        origin(false, "\r\n\r\n", s -> { });
        start(false, true);
        Socket s = http1();
        write(s.getOutputStream(), "POST /x HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\nZZ\r\n");
        assertTrue(readUntil(s.getInputStream(), "\r\n\r\n").startsWith("HTTP/1.1 400"));
        FlowRecord r = flows.await("/x", x -> x.request() != null && x.request().uri().endsWith("/x"));
        assertFalse(r.responseCodeDetails().startsWith("downstream_remote"), r.responseCodeDetails() + " " + r.responseFlags());
    }

    /**
     * The exchange finds its server's connection closed, which was for the client's leaving, before the thread that
     * relays the upload has said that the client left. It gives the upload up: that is not the proxy ending the stream.
     */
    @ParameterizedTest
    @CsvSource({"HTTP2", "HTTP3"})
    void anUploadGivenUpForItsClientIsNotEndedByTheProxy(Speaks speaks) throws Exception {
        origin(false, "\r\n\r\n" + "\0".repeat(500), s -> { });
        start(false, true);
        try (AutoCloseable late = ClientWatchProbe.uploadsFailLate()) {
            upload(speaks);
            assertTrue(arrived.await(20, TimeUnit.SECONDS), "no request at the server");
            leave.close();
            wasGone(Gone.LEFT);
        }
        nothingStays();
    }

    private void end(Ends ends) throws Exception {
        if (ends == Ends.PROXY) proxy.abort();
        else leave.close();
    }

    private static void pause() {
        try {
            Thread.sleep(300);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    /** The sum of all clusters' {@code name}. */
    private long stat(String name) {
        return proxy.getStats().metrics().stream().map(m -> m.name()).filter(n -> n.endsWith("." + name))
                .mapToLong(n -> MetricsAssertions.value(proxy.getStats(), n)).sum();
    }

    /** The server's connection, and its places in the upstream's circuit breakers. */
    private void nothingStays() throws Exception {
        assertTrue(ended.await(20, TimeUnit.SECONDS), "the server's connection stays open");
        eventually("the upstream's places given back", () -> CircuitBreakerProbe.upstreamsInUse(proxy) == 0);
        eventually("no connection to a server", () -> stat("upstream_cx_active") == 0);
        eventually("no request to a server", () -> stat("upstream_rq_active") == 0);
    }
}

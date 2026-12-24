package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.microproxy.TestSupport.eventually;
import static org.microproxy.TestSupport.readUntil;
import static org.microproxy.TestSupport.write;

import io.github.mahmoudimus.http2.ErrorCode;
import io.github.mahmoudimus.http3.HeaderField;
import io.github.mahmoudimus.http3.Http3ErrorCode;
import io.github.mahmoudimus.http3.Http3FrameWriter;
import io.github.mahmoudimus.quic.QuicStream;
import io.github.mahmoudimus.quic.connection.ConnectionError;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.List;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.EnumSource;
import org.microproxy.impl.Http3Probe;
import org.microproxy.impl.Http3Probe.Stop;
import org.microproxy.stats.StatsRegistry;
import org.microproxy.tls.CertificateAuthority;
import org.microproxy.tls.CertificateAuthorityMitmManager;
import org.microproxy.tls.SelfSignedSslContextSource;

/**
 * HTTP/3 clients that have sent their whole request and then only ask the proxy to stop sending
 * (STOP_SENDING): there is nothing left of the request to reset, and its response is not wanted.
 */
@Timeout(value = 60, unit = TimeUnit.SECONDS)
class Http3ClientStopsTest {

    private static final CertificateAuthority CA = CertificateAuthority.generate("HTTP/3 Client Stops CA");
    private static final String OK = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";

    /** Whom the client takes the proxy for; {@code CHAINED}: a forward proxy with a proxy after it. */
    private enum Role { REVERSE, FORWARD, CHAINED, INTERCEPTED }

    /** A request the server holds: its body, and the end of its connection. */
    private record Arrived(String body, Socket connection, CountDownLatch ended) {}

    private final RecordedFlows flows = new RecordedFlows();
    private final StatsRegistry stats = StatsRegistry.create();
    private final BlockingQueue<Arrived> arrivals = new LinkedBlockingQueue<>();
    private final List<AutoCloseable> closing = new ArrayList<>();
    private final SelfSignedSslContextSource listener = new SelfSignedSslContextSource();
    private HttpProxyServer proxy;
    private int serverPort;

    @AfterEach
    void tearDown() throws Exception {
        Http3Probe.onStop(null);
        Http3Probe.onResponseSent(null);
        Http3Probe.onResponseEnding(null);
        Http3Probe.onResponseFrame(null);
        for (AutoCloseable c : closing.reversed()) c.close();
    }

    /** A server (or proxy) that answers {@code /now}, begins to answer {@code /begun} and {@code /chunked}, never ends the answer to {@code /endless}, and holds the rest. */
    private void server(boolean tls) throws IOException {
        ServerSocket l = tls ? CA.serverContext(TransparentQuicTest.HOST).getServerSocketFactory()
                .createServerSocket(0, 50, TestSupport.LOOPBACK) : new ServerSocket(0, 50, TestSupport.LOOPBACK);
        closing.add(l);
        serverPort = l.getLocalPort();
        Thread.ofVirtual().start(() -> {
            try {
                while (true) {
                    Socket s = l.accept();
                    closing.add(s);
                    Thread.ofVirtual().start(() -> serve(s));
                }
            } catch (IOException e) {
                // the test's end
            }
        });
    }

    private void serve(Socket s) {
        CountDownLatch ended = new CountDownLatch(1);
        try {
            InputStream in = s.getInputStream();
            while (true) {
                String head = readUntil(in, "\r\n\r\n");
                if (!head.endsWith("\r\n\r\n")) return;
                if (head.split("\r\n")[0].contains("/now")) {
                    write(s.getOutputStream(), OK);
                    continue;
                }
                String body = head.startsWith("POST") ? readUntil(in, "12345") : "";
                if (head.split("\r\n")[0].contains("/begun")) {
                    write(s.getOutputStream(), "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n12");
                }
                if (head.split("\r\n")[0].contains("/chunked")) {
                    write(s.getOutputStream(), "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n");
                }
                if (head.split("\r\n")[0].contains("/endless")) {
                    write(s.getOutputStream(), "HTTP/1.1 200 OK\r\nContent-Length: 1000000000000\r\n\r\n");
                    arrivals.add(new Arrived(body, s, ended));
                    while (true) s.getOutputStream().write(new byte[16_384]);
                }
                arrivals.add(new Arrived(body, s, ended));
            }
        } catch (IOException e) {
            // ended
        } finally {
            ended.countDown();
        }
    }

    private Arrived arrival() throws InterruptedException {
        Arrived a = arrivals.poll(30, TimeUnit.SECONDS);
        assertNotNull(a, "no request at the server");
        return a;
    }

    private HttpProxyServerBootstrap bootstrap() {
        return TestBootstrap.bootstrap().withPort(0).withName("stops").withStats(stats).plusActivityTracker(flows);
    }

    private HttpProxyServerBootstrap reverse(String upstream) {
        return bootstrap().withSslContextSource(listener).withHttp3(true).withReverseProxy(upstream);
    }

    private HttpProxyServerBootstrap forward() {
        return bootstrap().withSslContextSource(listener).withHttp3(true);
    }

    private void start(HttpProxyServerBootstrap b) {
        proxy = b.start();
        closing.add(proxy::abort);
    }

    private H3TestClient client() throws IOException {
        H3TestClient h3 = H3TestClient.connect(new InetSocketAddress(TestSupport.LOOPBACK, proxy.getListenAddress().getPort()),
                "localhost", listener.getCertificate());
        closing.add(h3);
        return h3;
    }

    private H3TestClient client(Role role) throws Exception {
        server(role == Role.INTERCEPTED);
        switch (role) {
            case REVERSE -> start(reverse("http://localhost:" + serverPort));
            case FORWARD -> start(forward());
            case CHAINED -> start(forward().withChainProxyManager((request, chain, details) -> chain.add(new ChainedProxyAdapter() {
                @Override
                public InetSocketAddress getChainedProxyAddress() {
                    return new InetSocketAddress(TestSupport.LOOPBACK, serverPort);
                }
            })));
            case INTERCEPTED -> {
                start(bootstrap().withTransparent(true).withTransparentTlsPort(serverPort).withTransparentQuicPort(0)
                        .withServerResolver(TransparentQuicTest.TEST_HOSTS)
                        .withManInTheMiddle(new CertificateAuthorityMitmManager(CA, CA.clientContext())));
                H3TestClient h3 = H3TestClient.connect(new InetSocketAddress(TestSupport.LOOPBACK,
                        proxy.getTransparentQuicAddress().getPort()), TransparentQuicTest.HOST, CA.getCertificate());
                closing.add(h3);
                return h3;
            }
        }
        return client();
    }

    /** Sends a whole request; one to a forward proxy names the server. */
    private QuicStream send(H3TestClient h3, Role role, String method, String path) throws IOException {
        List<HeaderField> head = role != Role.FORWARD && role != Role.CHAINED ? h3.head(method, path, List.of())
                : List.of(new HeaderField(":method", method), new HeaderField(":scheme", "http"),
                        new HeaderField(":authority", "localhost:" + serverPort), new HeaderField(":path", path));
        if (method.equals("GET")) return h3.send(head, true);
        QuicStream s = h3.send(head, false);
        new Http3FrameWriter(s.getOutputStream()).writeData("12345".getBytes(StandardCharsets.US_ASCII), 0, 5);
        s.getOutputStream().close();
        return s;
    }

    private static void stop(QuicStream s) throws IOException {
        s.stopSending(Http3ErrorCode.H3_REQUEST_CANCELLED.code());
    }

    private FlowRecord record(String path) {
        return flows.await(path, r -> r.request() != null && r.request().uri().endsWith(path));
    }

    /** {@code path}'s request was cancelled by its client, and counted so. */
    private void cancelled(String path) {
        FlowRecord r = record(path);
        assertEquals(EnumSet.of(ResponseFlag.DOWNSTREAM_REMOTE_RESET), r.responseFlags());
        assertEquals("downstream_remote_reset", r.responseCodeDetails());
        MetricsAssertions.awaitValue(stats, "http.stops.downstream_rq_rx_reset", 1);
        MetricsAssertions.awaitValue(stats, "http3.downstream.rx_reset", 1);
    }

    @ParameterizedTest
    @CsvSource({"REVERSE, GET", "REVERSE, POST", "FORWARD, GET", "FORWARD, POST", "CHAINED, GET", "CHAINED, POST",
        "INTERCEPTED, GET", "INTERCEPTED, POST"})
    void aClientThatStopsEndsItsRequest(Role role, String method) throws Exception {
        H3TestClient h3 = client(role);
        QuicStream s = send(h3, role, method, "/slow");
        Arrived a = arrival();
        stop(s);
        assertTrue(a.ended.await(30, TimeUnit.SECONDS), "the request to the server goes on");
        assertEquals(method.equals("POST"), a.body.endsWith("12345"));
        cancelled("/slow");
        assertEquals(200, h3.readResponse(send(h3, role, "GET", "/now")).status(), "the connection goes on");
    }

    /** Whatever its error code says: H3_NO_ERROR too. */
    @Test
    void withNoErrorToo() throws Exception {
        QuicStream s = send(client(Role.REVERSE), Role.REVERSE, "GET", "/slow");
        Arrived a = arrival();
        s.stopSending(Http3ErrorCode.H3_NO_ERROR.code());
        assertTrue(a.ended.await(30, TimeUnit.SECONDS), "the request to the server goes on");
        cancelled("/slow");
    }

    /** The server is silent in the middle of its response, so that no write to the client fails. */
    @Test
    void aClientThatStopsInTheMiddleOfTheResponseEndsItsRequest() throws Exception {
        QuicStream s = send(client(Role.REVERSE), Role.REVERSE, "GET", "/begun");
        Arrived a = arrival();
        assertTrue(s.getInputStream().read() >= 0, "no response");
        stop(s);
        assertTrue(a.ended.await(30, TimeUnit.SECONDS), "the request to the server goes on");
        assertTrue(record("/begun").responseFlags().contains(ResponseFlag.DOWNSTREAM_REMOTE_RESET));
    }

    @Test
    void theStreamToAnHttp2ServerIsReset() throws Exception {
        CountDownLatch arrived = new CountDownLatch(1);
        H2TestOrigin.Options options = new H2TestOrigin.Options();
        options.cleartext = true;
        H2TestOrigin server = new H2TestOrigin(null, options, s -> arrived.countDown());
        closing.add(server);
        start(reverse("h2c://localhost:" + server.port()));
        QuicStream s = send(client(), Role.REVERSE, "GET", "/slow");
        assertTrue(arrived.await(30, TimeUnit.SECONDS));
        stop(s);
        eventually("the stream reset", () -> server.resets.equals(List.of(ErrorCode.CANCEL)));
        cancelled("/slow");
    }

    /** The proxy, too, only stops the stream of a request it has sent whole: a second one behind it learns of it. */
    @Test
    void aSecondProxyOverHttp3EndsItToo() throws Exception {
        server(false);
        StatsRegistry innerStats = StatsRegistry.create();
        HttpProxyServer inner = TestBootstrap.bootstrap().withPort(0).withName("inner").withStats(innerStats).withHttp3(true)
                .withManInTheMiddle(new CertificateAuthorityMitmManager(CA, CA.clientContext()))
                .withReverseProxy("http://localhost:" + serverPort).start();
        closing.add(inner::abort);
        start(reverse("https://localhost:" + inner.getListenAddress().getPort())
                .withManInTheMiddle(new CertificateAuthorityMitmManager(CA, CA.clientContext()))
                .withHttp3Upstream(true).withHttp3UpstreamHosts("^localhost:"));
        QuicStream s = send(client(), Role.REVERSE, "GET", "/slow");
        Arrived a = arrival();
        assertEquals(1, MetricsAssertions.value(innerStats, "http3.downstream.streams_active"), "not over HTTP/3");
        stop(s);
        assertTrue(a.ended.await(30, TimeUnit.SECONDS), "the request to the server goes on");
        cancelled("/slow");
    }

    /** No request is in progress then: the wait itself has to end. */
    @Test
    void theWaitBeforeARetryEnds() throws Exception {
        CountDownLatch failed = new CountDownLatch(1);
        TestSupport.RawServer server = TestSupport.rawServer(s -> {
            readUntil(s.getInputStream(), "\r\n\r\n");
            write(s.getOutputStream(), "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n");
            failed.countDown();
        });
        closing.add(server);
        start(reverse("http://localhost:" + server.port()).withRetryPolicy(RetryPolicy.builder()
                .retryOn(RetryPolicy.RetryOn.FIVE_XX).numRetries(1)
                .backoff(RetryBackoff.fixed(Duration.ofHours(10)).unbudgeted()).build()));
        QuicStream s = send(client(), Role.REVERSE, "GET", "/slow");
        assertTrue(failed.await(30, TimeUnit.SECONDS));
        MetricsAssertions.awaitValue(stats, "cluster.direct.upstream_rq_retry", 1);
        stop(s);
        cancelled("/slow");
    }

    /** They cost the server what resets do: past {@code maxRapidResets} the connection closes. */
    @Test
    void manyCountAsRapidResets() throws Exception {
        server(false);
        start(reverse("http://localhost:" + serverPort).withHttp3Options(
                Http3Options.builder().maxRapidResets(3).rateWindow(Duration.ofHours(1)).build()));
        H3TestClient h3 = client();
        for (int i = 0; i < 4; i++) {
            QuicStream s = send(h3, Role.REVERSE, "GET", "/slow");
            arrival();
            stop(s);
        }
        ConnectionError e = h3.quic.awaitClosed(Duration.ofSeconds(30));
        assertNotNull(e, "the connection is still open");
        assertEquals(Http3ErrorCode.H3_EXCESSIVE_LOAD.code(), e.code());
    }

    /** A response read to its end, or complete and not read, was not given up on. */
    @ParameterizedTest
    @CsvSource({"true", "false"})
    void stoppingACompleteResponseIsNoCancel(boolean read) throws Exception {
        H3TestClient h3 = client(Role.REVERSE);
        QuicStream s = send(h3, Role.REVERSE, "GET", "/now");
        if (read) assertEquals(200, h3.readResponse(s).status());
        assertEquals(EnumSet.noneOf(ResponseFlag.class), record("/now").responseFlags());
        try {
            stop(s);
        } catch (IOException e) {
            // the stream is over
        }
        assertEquals(200, h3.readResponse(send(h3, Role.REVERSE, "GET", "/now")).status());
        MetricsAssertions.awaitValue(stats, "http3.downstream.streams_active", 0);
        assertEquals(0, MetricsAssertions.value(stats, "http3.downstream.rx_reset"));
        assertEquals(0, MetricsAssertions.value(stats, "http.stops.downstream_rq_rx_reset"));
    }

    /** The FIN is out, but the thread that sent it has not gone on yet: the response is complete all the same. */
    @Test
    void aStopRightAfterTheEndIsNoCancel() throws Exception {
        server(false);
        start(reverse("http://localhost:" + serverPort));
        UdpDelayRelay relay = new UdpDelayRelay(0, new InetSocketAddress(TestSupport.LOOPBACK,
                proxy.getListenAddress().getPort()), 0);
        closing.add(relay);
        H3TestClient h3 = H3TestClient.connect(relay.address(), "localhost", listener.getCertificate());
        closing.add(h3);
        QuicStream s = send(h3, Role.REVERSE, "GET", "/slow");
        Arrived a = arrival();
        CountDownLatch sent = new CountDownLatch(1);
        CountDownLatch over = new CountDownLatch(1);
        Http3Probe.onStop((at, awaited) -> {
            if (at == Stop.DONE) over.countDown();
        });
        Http3Probe.onResponseSent(() -> {
            sent.countDown();
            await(over);
        });
        // (The client does not get the end: it would have nothing to stop.)
        relay.mute = true;
        write(a.connection.getOutputStream(), OK);
        assertTrue(sent.await(30, TimeUnit.SECONDS));
        stop(s);
        assertEquals(EnumSet.noneOf(ResponseFlag.class), record("/slow").responseFlags());
        assertEquals(0, over.getCount(), "the stop not seen");
        assertEquals(0, MetricsAssertions.value(stats, "http3.downstream.rx_reset"));
        assertEquals(0, MetricsAssertions.value(stats, "http.stops.downstream_rq_rx_reset"));
    }

    private static void await(CountDownLatch latch) {
        try {
            latch.await(30, TimeUnit.SECONDS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    /**
     * The response is about to end as the client's cancel is being handled, a stop, or a reset and a
     * stop of a request not sent whole: the end cannot be sent any more, and it is one cancel.
     */
    @ParameterizedTest
    @CsvSource({"false", "true"})
    void aCancelAsTheResponseEndsIsOne(boolean resets) throws Exception {
        H3TestClient h3 = client(Role.REVERSE);
        QuicStream s = h3.send(h3.head("GET", "/chunked", List.of()), !resets);
        Arrived a = arrival();
        InputStream in = s.getInputStream();
        for (String got = ""; !got.endsWith("ok"); got += (char) in.read()) { }
        CountDownLatch ending = new CountDownLatch(1);
        CountDownLatch looked = new CountDownLatch(1);
        AtomicBoolean first = new AtomicBoolean(true);
        Http3Probe.onStop((at, awaited) -> {
            if (at == Stop.LEFT) looked.countDown();
            if (at != Stop.HANDLED || !first.getAndSet(false)) return;
            try {
                write(a.connection.getOutputStream(), "0\r\n\r\n");
            } catch (IOException e) {
                throw new java.io.UncheckedIOException(e);
            }
            await(ending);
        });
        Http3Probe.onResponseEnding(() -> {
            ending.countDown();
            await(looked);
        });
        stop(s);
        if (resets) s.reset(Http3ErrorCode.H3_REQUEST_CANCELLED.code());
        cancelled("/chunked");
    }

    private void onlyTheClientLeft(String path) {
        FlowRecord r = record(path);
        assertTrue(r.responseFlags().contains(ResponseFlag.DOWNSTREAM_REMOTE_RESET), r.toString());
        assertFalse(r.responseFlags().contains(ResponseFlag.DOWNSTREAM_CONNECTION_TERMINATION), r.toString());
    }

    /** All of the response but its end is out, and the end is what fails: the response was not complete. */
    @Test
    void aStopBeforeTheEndIsACancel() throws Exception {
        CountDownLatch seen = new CountDownLatch(1);
        CountDownLatch recorded = new CountDownLatch(1);
        Http3Probe.onStop((at, awaited) -> {
            if (at != Stop.SEEN) return;
            seen.countDown();
            await(recorded);
        });
        QuicStream s = send(client(Role.REVERSE), Role.REVERSE, "GET", "/chunked");
        Arrived a = arrival();
        InputStream in = s.getInputStream();
        for (String got = ""; !got.endsWith("ok"); got += (char) in.read()) { }
        stop(s);
        assertTrue(seen.await(30, TimeUnit.SECONDS));
        write(a.connection.getOutputStream(), "0\r\n\r\n");
        try {
            cancelled("/chunked");
        } finally {
            recorded.countDown();
        }
    }

    /** So is one of an answer the proxy gives by itself, when it has not read the request to its end. */
    @Test
    void aStopOfAnAnswerToATooLargeHeadIsACancel() throws Exception {
        server(false);
        start(reverse("http://localhost:" + serverPort).withMaxHeaderSize(2048).withMaxInitialLineLength(1024));
        H3TestClient.Options careless = new H3TestClient.Options();
        careless.obeyFieldSectionSize = false;
        H3TestClient h3 = H3TestClient.connect(new InetSocketAddress(TestSupport.LOOPBACK, proxy.getListenAddress().getPort()),
                "localhost", listener.getCertificate(), careless);
        closing.add(h3);
        AtomicBoolean first = new AtomicBoolean(true);
        CompletableFuture<QuicStream> sent = new CompletableFuture<>();
        CompletableFuture<Integer> next = new CompletableFuture<>();
        Http3Probe.onResponseEnding(() -> {
            if (!first.getAndSet(false)) return;
            try {
                stop(sent.join());
                // (The proxy has the stop once it has a request sent after it.)
                next.complete(h3.readResponse(send(h3, Role.REVERSE, "GET", "/now")).status());
            } catch (Exception e) {
                next.completeExceptionally(e);
            }
        });
        sent.complete(h3.send(h3.head("GET", "/large", List.of(new HeaderField("x-large", "x".repeat(5000)))), true));
        assertEquals(200, next.get(30, TimeUnit.SECONDS));
        MetricsAssertions.awaitValue(stats, "http3.downstream.rx_reset", 1);
    }

    /** Who finds the stop while the response is written: its writer alone, or both that and the thread that waits for it. */
    private enum Finds { THE_WRITER, BOTH }

    @ParameterizedTest
    @EnumSource(Finds.class)
    void aStopOfAResponseBeingWrittenIsOneCancel(Finds finds) throws Exception {
        CountDownLatch recorded = new CountDownLatch(1);
        CountDownLatch over = new CountDownLatch(1);
        Http3Probe.onStop((at, awaited) -> {
            // The writer's exchange is over before the other thread goes on.
            if (at == Stop.SEEN && finds == Finds.THE_WRITER) await(recorded);
            // The writer finds the other thread at it; without a wait for that, its exchange would be over.
            if (at == Stop.HANDLED && finds == Finds.BOTH) {
                eventually("the writer", () -> awaited.getAsBoolean() || recorded.getCount() == 0);
            }
            if (at == Stop.DONE) over.countDown();
        });
        server(false);
        start(reverse("http://localhost:" + serverPort).plusActivityTracker(new ActivityTracker() {
            @Override
            public void flowEnded(FlowRecord record) {
                recorded.countDown();
            }
        }));
        QuicStream s = send(client(), Role.REVERSE, "GET", "/endless");
        Arrived a = arrival();
        assertTrue(s.getInputStream().read() >= 0, "no response");
        stop(s);
        onlyTheClientLeft("/endless");
        assertTrue(over.await(30, TimeUnit.SECONDS));
        assertTrue(a.ended.await(30, TimeUnit.SECONDS), "the request to the server goes on");
        assertEquals(1, MetricsAssertions.value(stats, "http3.downstream.rx_reset"));
        assertEquals(1, MetricsAssertions.value(stats, "http.stops.downstream_rq_rx_reset"));
    }

    @Test
    void manyStopsOfResponsesBeingWrittenCountAlike() throws Exception {
        server(false);
        start(reverse("http://localhost:" + serverPort));
        H3TestClient h3 = client();
        int n = 40;
        for (int i = 0; i < n; i++) {
            QuicStream s = send(h3, Role.REVERSE, "GET", "/endless" + i);
            arrival();
            if (i % 2 == 0) s.getInputStream().read();
            stop(s);
        }
        for (int i = 0; i < n; i++) {
            onlyTheClientLeft("/endless" + i);
        }
        MetricsAssertions.awaitValue(stats, "http3.downstream.streams_active", 0);
        assertEquals(n, MetricsAssertions.value(stats, "http.stops.downstream_rq_rx_reset"));
        assertEquals(n, MetricsAssertions.value(stats, "http3.downstream.rx_reset"));
    }

    /** The wait for a stop ends with the response, not at the connection's next request or its end. */
    @Test
    void anAnsweredRequestKeepsNoThread() throws Exception {
        CountDownLatch over = new CountDownLatch(1);
        Http3Probe.onStop((at, awaited) -> {
            if (at == Stop.DONE) over.countDown();
        });
        H3TestClient h3 = client(Role.REVERSE);
        assertEquals(200, h3.readResponse(send(h3, Role.REVERSE, "GET", "/now")).status());
        assertTrue(over.await(20, TimeUnit.SECONDS), "its thread still waits");
        assertTrue(h3.quic.isOpen());
    }

    /** The stream to an HTTP/3 server closes as its response is being read: what waits for that has to end too. */
    @Test
    void aCancelAsTheResponseComesEndsTheRequest() throws Exception {
        H3TestOrigin server = new H3TestOrigin(CA);
        closing.add(server);
        start(reverse("https://localhost:" + server.port())
                .withManInTheMiddle(new CertificateAuthorityMitmManager(CA, CA.clientContext()))
                .withHttp3Upstream(true).withHttp3UpstreamHosts("^localhost:"));
        CountDownLatch came = new CountDownLatch(1);
        Http3Probe.onResponseFrame(() -> {
            came.countDown();
            eventually("the stream closed", () -> MetricsAssertions.value(stats, "http3.upstream.streams_active") == 0);
        });
        QuicStream s = send(client(), Role.REVERSE, "GET", "/hello");
        assertTrue(came.await(30, TimeUnit.SECONDS));
        stop(s);
        cancelled("/hello");
    }

    private enum TunnelKind { CONNECT, WEB_SOCKET }

    /**
     * A tunnel's client that ends its bytes and then stops the server's has closed its side as a
     * socket is closed: what it sent before still reaches the server.
     */
    @ParameterizedTest
    @EnumSource(TunnelKind.class)
    void aTunnelsBytesStillReachTheServer(TunnelKind kind) throws Exception {
        byte[] sent = new byte[2_000_000];
        for (int i = 0; i < sent.length; i++) sent[i] = (byte) (i * 31);
        CompletableFuture<byte[]> received = new CompletableFuture<>();
        CountDownLatch stopped = new CountDownLatch(1);
        TestSupport.RawServer server = TestSupport.rawServer(s -> {
            if (kind == TunnelKind.WEB_SOCKET) {
                String head = readUntil(s.getInputStream(), "\r\n\r\n");
                write(s.getOutputStream(), "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                        + "Sec-WebSocket-Accept: " + WebSocketTestSupport.accept(WebSocketTestSupport.header(head, "Sec-WebSocket-Key"))
                        + "\r\n\r\n");
            }
            // (The more is on its way at the stop, the better the test. It may not all fit: not for ever.)
            stopped.await(300, TimeUnit.MILLISECONDS);
            ByteArrayOutputStream all = new ByteArrayOutputStream();
            try {
                s.getInputStream().transferTo(all);
            } finally {
                received.complete(all.toByteArray());
            }
        });
        closing.add(server);
        start(forward());
        String target = "localhost:" + server.port();
        H3TestClient.Tunnel tunnel = client().open(kind == TunnelKind.CONNECT ? H3TestClient.connect(target)
                : H3TestClient.extendedConnect("websocket", "http", target, "/chat", new HeaderField("sec-websocket-version", "13")));
        assertEquals(200, tunnel.status);
        tunnel.out().write(sent);
        tunnel.end();
        stop(tunnel.stream);
        stopped.countDown();
        assertArrayEquals(sent, received.get(30, TimeUnit.SECONDS));
        assertEquals(0, MetricsAssertions.value(stats, "http3.downstream.rx_reset"));
    }

    /** (The client's end ends a flow, whether or not it stops the stream too: what had not gone on by then is dropped.) */
    @Test
    void theEndOfAConnectUdpFlowIsNoCancel() throws Exception {
        Http3MasqueTest.UdpEcho server = new Http3MasqueTest.UdpEcho();
        closing.add(server);
        CountDownLatch over = new CountDownLatch(1);
        Http3Probe.onStop((at, awaited) -> {
            if (at == Stop.DONE) over.countDown();
        });
        start(forward());
        H3TestClient.Tunnel flow = client().open(H3TestClient.extendedConnect("connect-udp", "https", "localhost",
                "/.well-known/masque/udp/127.0.0.1/" + server.port() + "/", new HeaderField("capsule-protocol", "?1")));
        assertEquals(200, flow.status);
        flow.sendDatagramCapsule(new byte[] {'a'});
        server.awaitCount(1);
        flow.end();
        stop(flow.stream);
        assertTrue(over.await(30, TimeUnit.SECONDS));
        assertEquals(0, MetricsAssertions.value(stats, "http3.downstream.rx_reset"));
    }
}

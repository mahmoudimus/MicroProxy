package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.mahmoudimus.http2.ErrorCode;
import io.github.mahmoudimus.http3.HeaderField;
import io.github.mahmoudimus.http3.Http3FrameWriter;
import io.github.mahmoudimus.quic.QuicStream;
import java.io.BufferedInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.logging.Handler;
import java.util.logging.Level;
import java.util.logging.LogRecord;
import java.util.logging.Logger;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.microproxy.http.DefaultFullHttpResponse;
import org.microproxy.http.HttpObject;
import org.microproxy.http.HttpRequest;
import org.microproxy.http.HttpResponse;
import org.microproxy.http.HttpResponseStatus;
import org.microproxy.http.HttpVersion;
import org.microproxy.impl.ExchangeDeadlinesView;
import org.microproxy.stats.Counter;
import org.microproxy.tls.SelfSignedSslContextSource;

/**
 * {@code max_stream_duration} (Envoy's): an exchange that takes longer, response included, is
 * ended. Before the response starts the client gets {@code 408} ({@code DT}, details {@code
 * max_duration_timeout}) and the server connection is closed; once it has started, the client's
 * HTTP/2 stream is reset or its HTTP/1 connection closed, so the client sees a truncated
 * response. Each ending counts {@code downstream_rq_max_duration_reached}. A request's filters
 * may choose another limit, and timers of exchanges that end in time are gone at once. Reads of
 * the request body end at the same deadline, so a client that stops sending its body cannot hold
 * the exchange past it.
 */
class MaxStreamDurationTest {

    private static final Duration DURATION = Duration.ofMillis(500);
    /** How long the origin withholds an answer: far longer than {@link #DURATION}. */
    private static final int STALL_MILLIS = 5_000;

    private final RecordedFlows flows = new RecordedFlows();
    private final List<AutoCloseable> closing = new ArrayList<>();
    private HttpProxyServer proxy;

    @AfterEach
    void tearDown() throws Exception {
        if (proxy != null) proxy.abort();
        for (AutoCloseable c : closing.reversed()) c.close();
    }

    /**
     * An HTTP/1 origin, keep-alive: {@code /stall} sends nothing for {@link #STALL_MILLIS} (then
     * {@code 200}); {@code /stream} sends a head and one chunk's data, then nothing for as long; {@code
     * /delay/<ms>} answers {@code 200} after that long; {@code /upload} reads the whole {@code
     * Content-Length} body first; {@code /large} answers {@value #LARGE} bytes; anything else at once.
     * A connection the proxy closes while the origin waits counts in {@link #closedWhileWaiting}.
     */
    private static final class Origin implements AutoCloseable {
        static final int LARGE = 100;
        final AtomicInteger closedWhileWaiting = new AtomicInteger();
        /** The connections the proxy made to the origin. */
        final AtomicInteger connections = new AtomicInteger();
        final CountDownLatch closed = new CountDownLatch(1);
        /** Connections the proxy made that have ended. */
        final AtomicInteger ended = new AtomicInteger();
        final TestSupport.RawServer server = TestSupport.rawServer(s -> {
            try {
                serve(s);
            } finally {
                ended.incrementAndGet();
            }
        });

        int port() {
            return server.port();
        }

        String authority() {
            return "127.0.0.1:" + port();
        }

        private void serve(Socket s) throws Exception {
            connections.incrementAndGet();
            InputStream in = new BufferedInputStream(s.getInputStream());
            OutputStream out = s.getOutputStream();
            while (true) {
                String head = TestSupport.readUntil(in, "\r\n\r\n");
                if (!head.endsWith("\r\n\r\n")) return;
                String path = head.split(" ", 3)[1];
                if (path.endsWith("/upload")) {
                    if (!readBody(in, head)) return;
                } else {
                    TestSupport.readBody(in, head);
                }
                if (path.endsWith("/large")) {
                    TestSupport.write(out, "HTTP/1.1 200 OK\r\nContent-Length: " + LARGE + "\r\n\r\n" + "x".repeat(LARGE));
                    continue;
                } else if (path.endsWith("/stall")) {
                    if (!waitForClose(s, in)) return;
                } else if (path.endsWith("/stream")) {
                    // The chunk's CRLF waits too: the proxy flushes what it relays once nothing
                    // more is buffered, and a buffered CRLF would hold the chunk back.
                    TestSupport.write(out, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nfirst");
                    if (!waitForClose(s, in)) return;
                    TestSupport.write(out, "\r\n0\r\n\r\n");
                    continue;
                } else if (path.contains("/delay/")) {
                    Thread.sleep(Long.parseLong(path.substring(path.lastIndexOf('/') + 1)));
                }
                TestSupport.write(out, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
            }
        }

        /** Reads the request's whole body; returns false (and counts it) if the proxy closed the connection first. */
        private boolean readBody(InputStream in, String head) {
            int length = 0;
            for (String line : head.split("\r\n")) {
                if (line.regionMatches(true, 0, "Content-Length:", 0, 15)) length = Integer.parseInt(line.substring(15).trim());
            }
            try {
                if (in.readNBytes(length).length == length) return true;
            } catch (IOException reset) {
                // counted below
            }
            closedWhileWaiting.incrementAndGet();
            closed.countDown();
            return false;
        }

        /** Waits up to {@link #STALL_MILLIS}; returns false (and counts it) if the proxy closed the connection first. */
        private boolean waitForClose(Socket s, InputStream in) throws IOException {
            s.setSoTimeout(STALL_MILLIS);
            try {
                if (in.read() < 0) {
                    closedWhileWaiting.incrementAndGet();
                    closed.countDown();
                    return false;
                }
                return true;
            } catch (SocketTimeoutException stillOpen) {
                return true;
            } catch (IOException reset) {
                closedWhileWaiting.incrementAndGet();
                closed.countDown();
                return false;
            } finally {
                s.setSoTimeout(0);
            }
        }

        @Override
        public void close() throws IOException {
            server.close();
        }
    }

    private Origin origin() {
        Origin origin = new Origin();
        closing.add(origin);
        return origin;
    }

    private HttpProxyServerBootstrap bootstrap() {
        return TestBootstrap.bootstrap().withPort(0).withMetrics(true).plusActivityTracker(flows)
                .withIdleConnectionTimeout(Duration.ofSeconds(30));
    }

    private long counter(String name) {
        return ((Counter) proxy.getStats().get("http.MicroProxy." + name)).value();
    }

    private Socket connect() throws IOException {
        Socket client = new Socket(proxy.getListenAddress().getAddress(), proxy.getListenAddress().getPort());
        client.setSoTimeout(10_000);
        closing.add(client);
        return client;
    }

    private static String get(Origin origin, String path) {
        return "GET http://" + origin.authority() + path + " HTTP/1.1\r\nHost: " + origin.authority() + "\r\n\r\n";
    }

    /** Reads one response with a {@code Content-Length} body (or none) from {@code in}: its head and body. */
    private static String readResponse(InputStream in) throws IOException {
        String head = TestSupport.readUntil(in, "\r\n\r\n");
        int length = 0;
        for (String line : head.split("\r\n")) {
            if (line.regionMatches(true, 0, "Content-Length:", 0, 15)) length = Integer.parseInt(line.substring(15).trim());
        }
        return head + new String(in.readNBytes(length), StandardCharsets.ISO_8859_1);
    }

    private static long millisSince(long started) {
        return TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started);
    }

    private static void assertExpiredAbout(long started, Duration limit) {
        long elapsed = millisSince(started);
        assertTrue(elapsed >= limit.toMillis() - 50 && elapsed < STALL_MILLIS, "ended after " + elapsed + " ms");
    }

    private FlowRecord assertDurationRecord(int status) {
        FlowRecord r = flows.await("a " + status + " record", x -> x.responseCode() == status
                && x.responseFlags().contains(ResponseFlag.DURATION_TIMEOUT));
        assertEquals("max_duration_timeout", r.responseCodeDetails());
        return r;
    }

    private static HttpFiltersSource limitFilters(Duration limit) {
        return new HttpFiltersSourceAdapter() {
            @Override
            public HttpFilters filterRequest(HttpRequest originalRequest, FlowContext flowContext) {
                return new HttpFiltersAdapter(originalRequest) {
                    @Override
                    public Duration maxStreamDuration() {
                        return limit;
                    }
                };
            }
        };
    }

    // ---------------------------------------------------------------------------------------
    // Before the response: 408

    @Test
    void anHttp1ExchangeWhoseOriginSendsNoHeadIsAnswered408AtTheDuration() throws Exception {
        Origin origin = origin();
        proxy = bootstrap().withMaxStreamDuration(DURATION).start();
        Socket client = connect();
        long started = System.nanoTime();
        TestSupport.write(client.getOutputStream(), get(origin, "/stall"));
        String response = new String(client.getInputStream().readAllBytes(), StandardCharsets.ISO_8859_1);
        assertTrue(response.startsWith("HTTP/1.1 408 Request Timeout\r\n"), response);
        assertTrue(response.endsWith("downstream duration timeout"), response);
        assertExpiredAbout(started, DURATION);
        FlowRecord r = assertDurationRecord(408);
        assertEquals(FlowRecord.Kind.HTTP1, r.kind());
        assertEquals(1, counter("downstream_rq_max_duration_reached"));
        assertTrue(origin.closed.await(5, TimeUnit.SECONDS), "the proxy closed the server connection");
    }

    @Test
    void anHttp2StreamWhoseOriginSendsNoHeadGets408WhileASiblingCompletes() throws Exception {
        Origin origin = origin();
        proxy = bootstrap().withReverseProxy("http://" + origin.authority()).withHttp2Cleartext(true)
                .withMaxStreamDuration(DURATION).start();
        H2StreamClient client = H2StreamClient.cleartext(proxy.getListenAddress(), origin.authority());
        closing.add(client);
        long started = System.nanoTime();
        H2StreamClient.Stream slow = client.open(client.request("GET", "/stall"), true);
        H2StreamClient.Stream sibling = client.open(client.request("GET", "/sibling"), true);
        assertEquals(200, sibling.status());
        assertEquals("ok", sibling.text());

        assertEquals(408, slow.status());
        assertExpiredAbout(started, DURATION);
        assertEquals("downstream duration timeout", slow.text());
        assertEquals(FlowRecord.Kind.HTTP2, assertDurationRecord(408).kind());
        assertEquals(1, counter("downstream_rq_max_duration_reached"));
        assertTrue(origin.closed.await(5, TimeUnit.SECONDS), "the proxy closed the server connection");
        // The connection goes on.
        assertEquals(200, client.open(client.request("GET", "/after"), true).status());
    }

    @Test
    void anHttp3StreamWhoseOriginSendsNoHeadGets408() throws Exception {
        Origin origin = origin();
        SelfSignedSslContextSource tls = new SelfSignedSslContextSource();
        proxy = bootstrap().withReverseProxy("http://" + origin.authority()).withSslContextSource(tls)
                .withHttp3(true).withMaxStreamDuration(DURATION).start();
        H3TestClient client = H3TestClient.connect(
                new InetSocketAddress(TestSupport.LOOPBACK, proxy.getListenAddress().getPort()), "localhost",
                tls.getCertificate());
        closing.add(client);
        long started = System.nanoTime();
        H3TestClient.Response timedOut = client.get("/stall");
        assertEquals(408, timedOut.status());
        assertExpiredAbout(started, DURATION);
        assertEquals(FlowRecord.Kind.HTTP3, assertDurationRecord(408).kind());
        assertEquals(1, counter("downstream_rq_max_duration_reached"));
        assertEquals(200, client.get("/after").status());
    }

    /**
     * The timer finds no response to cut and no read to end while a filter takes its time: what the
     * filter answers, or lets through, comes too late all the same. Sent, it would not be under the
     * duration at all.
     */
    @ParameterizedTest
    @ValueSource(strings = {"clientToProxyRequest", "proxyToServerRequest", "serverToProxyResponse", "proxyToClientResponse"})
    void whatAFilterAnswersAfterTheDurationIsThe408(String hook) throws Exception {
        Origin origin = origin();
        AtomicInteger filtered = new AtomicInteger();
        proxy = bootstrap().withMaxStreamDuration(DURATION).withFiltersSource(new HttpFiltersSourceAdapter() {
            @Override
            public int getMaximumResponseBufferSizeInBytes() {
                return 64 * 1024;
            }

            @Override
            public HttpFilters filterRequest(HttpRequest request, FlowContext flow) {
                return new HttpFiltersAdapter(request, flow) {
                    private boolean late(String name) {
                        if (!name.equals(hook) || filtered.getAndIncrement() > 0) return false;
                        try {
                            Thread.sleep(3 * DURATION.toMillis());
                        } catch (InterruptedException e) {
                            throw new AssertionError(e);
                        }
                        return true;
                    }

                    private HttpResponse answer(String name) {
                        return late(name) ? new DefaultFullHttpResponse(HttpVersion.HTTP_1_1, HttpResponseStatus.OK,
                                "late".getBytes(StandardCharsets.US_ASCII)) : null;
                    }

                    @Override
                    public HttpResponse clientToProxyRequest(HttpObject object) {
                        return answer("clientToProxyRequest");
                    }

                    @Override
                    public HttpResponse proxyToServerRequest(HttpObject object) {
                        return answer("proxyToServerRequest");
                    }

                    @Override
                    public HttpObject serverToProxyResponse(HttpObject object) {
                        late("serverToProxyResponse");
                        return object;
                    }

                    @Override
                    public HttpObject proxyToClientResponse(HttpObject object) {
                        late("proxyToClientResponse");
                        return object;
                    }
                };
            }
        }).start();
        Socket client = connect();
        TestSupport.write(client.getOutputStream(), get(origin, "/large"));
        String response = new String(client.getInputStream().readAllBytes(), StandardCharsets.ISO_8859_1);
        assertTrue(response.startsWith("HTTP/1.1 408 Request Timeout\r\n"), response);
        assertTrue(response.endsWith("downstream duration timeout"), response);
        assertDurationRecord(408);
        assertEquals(1, counter("downstream_rq_max_duration_reached"));
    }

    /** The timer has yet to run when the time is up and a response starts: it is the 408 all the same. */
    @Test
    void aResponseThatStartsAfterTheDurationIsThe408BeforeTheTimerRuns() throws Exception {
        Origin origin = origin();
        CountDownLatch release = new CountDownLatch(1);
        proxy = bootstrap().withMaxStreamDuration(DURATION).withFiltersSource(new HttpFiltersSourceAdapter() {
            @Override
            public HttpFilters filterRequest(HttpRequest request, FlowContext flow) {
                return new HttpFiltersAdapter(request, flow) {
                    @Override
                    public HttpResponse clientToProxyRequest(HttpObject object) {
                        // Past the duration, which the held timer cannot tell.
                        long end = System.nanoTime() + 2 * DURATION.toNanos();
                        while (System.nanoTime() < end) java.util.concurrent.locks.LockSupport.parkNanos(end - System.nanoTime());
                        return new DefaultFullHttpResponse(HttpVersion.HTTP_1_1, HttpResponseStatus.OK,
                                "late".getBytes(StandardCharsets.US_ASCII));
                    }
                };
            }
        }).start();
        ExchangeDeadlinesView.hold(proxy, release);
        try {
            Socket client = connect();
            TestSupport.write(client.getOutputStream(), get(origin, "/large"));
            String response = new String(client.getInputStream().readAllBytes(), StandardCharsets.ISO_8859_1);
            assertTrue(response.startsWith("HTTP/1.1 408 Request Timeout\r\n"), response);
            assertDurationRecord(408);
            assertEquals(1, counter("downstream_rq_max_duration_reached"));
        } finally {
            release.countDown();
        }
    }

    /** So too when the server's response comes after the time is up: the server's connection is closed. */
    @Test
    void aServersResponseAfterTheDurationIsThe408BeforeTheTimerRuns() throws Exception {
        Origin origin = origin();
        CountDownLatch release = new CountDownLatch(1);
        proxy = bootstrap().withMaxStreamDuration(DURATION).start();
        ExchangeDeadlinesView.hold(proxy, release);
        try {
            Socket client = connect();
            TestSupport.write(client.getOutputStream(), get(origin, "/delay/" + 2 * DURATION.toMillis()));
            String response = new String(client.getInputStream().readAllBytes(), StandardCharsets.ISO_8859_1);
            assertTrue(response.startsWith("HTTP/1.1 408 Request Timeout\r\n"), response);
            assertEquals(1, counter("downstream_rq_max_duration_reached"));
            long end = System.nanoTime() + TimeUnit.SECONDS.toNanos(10);
            while (origin.ended.get() == 0 && System.nanoTime() < end) Thread.onSpinWait();
            assertEquals(1, origin.ended.get(), "the proxy closed the server connection");
        } finally {
            release.countDown();
        }
    }

    /**
     * A filter took the request past its request_timeout and its max_stream_duration, and the timer has
     * yet to run: the body's read ends at the request_timeout, which the duration's elapsing precedes. It
     * is counted once, as the duration.
     */
    @Test
    void aRequestTimeoutPastTheDurationBeforeTheTimerRunsIsTheDurations() throws Exception {
        Origin origin = origin();
        CountDownLatch release = new CountDownLatch(1);
        proxy = bootstrap().withReverseProxy("http://" + origin.authority()).withHttp2Cleartext(true)
                .withMaxStreamDuration(DURATION).withRequestTimeout(DURATION.multipliedBy(2))
                .withFiltersSource(new HttpFiltersSourceAdapter() {
                    @Override
                    public HttpFilters filterRequest(HttpRequest request, FlowContext flow) {
                        return new HttpFiltersAdapter(request, flow) {
                            @Override
                            public HttpResponse clientToProxyRequest(HttpObject object) {
                                if (object instanceof HttpRequest) {
                                    // Past both, which the held timer cannot tell.
                                    long end = System.nanoTime() + 3 * DURATION.toNanos();
                                    while (System.nanoTime() < end) {
                                        java.util.concurrent.locks.LockSupport.parkNanos(end - System.nanoTime());
                                    }
                                }
                                return null;
                            }
                        };
                    }
                }).start();
        ExchangeDeadlinesView.hold(proxy, release);
        try {
            H2StreamClient client = H2StreamClient.cleartext(proxy.getListenAddress(), origin.authority());
            closing.add(client);
            H2StreamClient.Stream upload = client.open(client.request("POST", "/upload", "content-length", "100"), false);
            upload.out().write("0123456789".getBytes(StandardCharsets.US_ASCII));
            upload.out().flush();
            assertEquals(408, upload.status());
            assertDurationRecord(408);
            assertEquals(1, counter("downstream_rq_max_duration_reached"));
            assertEquals(0, counter("downstream_rq_timeout"));
        } finally {
            release.countDown();
        }
    }

    @Test
    void anHttp2OnlyPolicyLeavesHttp1Alone() throws Exception {
        Origin origin = origin();
        proxy = bootstrap().withReverseProxy("http://" + origin.authority()).withHttp2Cleartext(true)
                .onHttp2(p -> p.maxStreamDuration(DURATION)).start();
        Socket http1 = connect();
        TestSupport.write(http1.getOutputStream(), "GET /delay/" + 2 * DURATION.toMillis() + " HTTP/1.1\r\nHost: "
                + origin.authority() + "\r\n\r\n");
        assertTrue(readResponse(http1.getInputStream()).startsWith("HTTP/1.1 200 "), "HTTP/1 has no limit");

        H2StreamClient client = H2StreamClient.cleartext(proxy.getListenAddress(), origin.authority());
        closing.add(client);
        assertEquals(408, client.open(client.request("GET", "/stall"), true).status());
        assertEquals(1, counter("downstream_rq_max_duration_reached"));
    }

    // ---------------------------------------------------------------------------------------
    // After the response started: reset, or the connection closed

    @Test
    void anHttp2ResponseCutMidBodyIsReset() throws Exception {
        Origin origin = origin();
        proxy = bootstrap().withReverseProxy("http://" + origin.authority()).withHttp2Cleartext(true)
                .withMaxStreamDuration(DURATION).start();
        H2StreamClient client = H2StreamClient.cleartext(proxy.getListenAddress(), origin.authority());
        closing.add(client);
        long started = System.nanoTime();
        H2StreamClient.Stream streaming = client.open(client.request("GET", "/stream"), true);
        assertEquals(200, streaming.status());
        assertEquals("first", new String(streaming.in().readNBytes(5), StandardCharsets.US_ASCII));
        ErrorCode reset = streaming.awaitEnd();
        assertNotNull(reset, "the stream was reset, not ended");
        assertExpiredAbout(started, DURATION);
        assertEquals(FlowRecord.Kind.HTTP2, assertDurationRecord(200).kind());
        assertEquals(1, counter("downstream_rq_max_duration_reached"));
        assertTrue(origin.closed.await(5, TimeUnit.SECONDS), "the proxy closed the server connection");
        assertEquals(200, client.open(client.request("GET", "/after"), true).status());
    }

    @Test
    void anHttp1ResponseCutMidBodyClosesTheConnection() throws Exception {
        Origin origin = origin();
        proxy = bootstrap().withMaxStreamDuration(DURATION).start();
        Socket client = connect();
        long started = System.nanoTime();
        TestSupport.write(client.getOutputStream(), get(origin, "/stream"));
        String response = new String(client.getInputStream().readAllBytes(), StandardCharsets.ISO_8859_1);
        assertTrue(response.startsWith("HTTP/1.1 200 OK\r\n"), response);
        assertTrue(response.contains("\r\n\r\n5\r\nfirst"), "the first chunk: " + response);
        assertFalse(response.endsWith("0\r\n\r\n"), "truncated, without the last chunk: " + response);
        assertExpiredAbout(started, DURATION);
        assertDurationRecord(200);
        assertEquals(1, counter("downstream_rq_max_duration_reached"));
        assertTrue(origin.closed.await(5, TimeUnit.SECONDS), "the proxy closed the server connection");
    }

    // ---------------------------------------------------------------------------------------
    // Edges: in time, the filters' own limit, no timer left behind

    @Test
    void anExchangeEndingAtHalfTheDurationCompletesAndItsTimerNeverFires() throws Exception {
        Origin origin = origin();
        Duration limit = Duration.ofMillis(1_000);
        proxy = bootstrap().withMaxStreamDuration(limit).start();
        Socket client = connect();
        long started = System.nanoTime();
        TestSupport.write(client.getOutputStream(), get(origin, "/delay/" + limit.toMillis() / 2));
        InputStream in = client.getInputStream();
        String first = readResponse(in);
        assertTrue(first.startsWith("HTTP/1.1 200 ") && first.endsWith("ok"), first);
        assertTrue(millisSince(started) < limit.toMillis(), "answered in time");
        TestSupport.eventually("the timer cancelled", () -> ExchangeDeadlinesView.scheduled(proxy) == 0);
        // Past the first exchange's deadline: the kept-alive connection still serves.
        Thread.sleep(limit.toMillis() - millisSince(started) + 200);
        TestSupport.write(client.getOutputStream(), get(origin, "/again"));
        String second = readResponse(in);
        assertTrue(second.startsWith("HTTP/1.1 200 ") && second.endsWith("ok"), second);
        assertEquals(0, counter("downstream_rq_max_duration_reached"));
        assertEquals(0, origin.closedWhileWaiting.get());
        assertTrue(flows.records.stream().noneMatch(r -> r.responseFlags().contains(ResponseFlag.DURATION_TIMEOUT)));
    }

    @Test
    void aLongerLimitFromTheFiltersLetsAnExchangeThroughThatThePolicyWouldEnd() throws Exception {
        Origin origin = origin();
        proxy = bootstrap().withMaxStreamDuration(Duration.ofMillis(300)).withFiltersSource(limitFilters(
                Duration.ofSeconds(3))).start();
        Socket client = connect();
        TestSupport.write(client.getOutputStream(), get(origin, "/delay/1000"));
        String response = readResponse(client.getInputStream());
        assertTrue(response.startsWith("HTTP/1.1 200 ") && response.endsWith("ok"), response);
        assertEquals(0, counter("downstream_rq_max_duration_reached"));
    }

    @Test
    void aShorterLimitFromTheFiltersFiresWhereThePolicyHasNone() throws Exception {
        Origin origin = origin();
        Duration limit = Duration.ofMillis(300);
        proxy = bootstrap().withFiltersSource(limitFilters(limit)).start();
        Socket client = connect();
        long started = System.nanoTime();
        TestSupport.write(client.getOutputStream(), get(origin, "/stall"));
        String response = new String(client.getInputStream().readAllBytes(), StandardCharsets.ISO_8859_1);
        assertTrue(response.startsWith("HTTP/1.1 408 "), response);
        assertExpiredAbout(started, limit);
        assertDurationRecord(408);
        assertEquals(1, counter("downstream_rq_max_duration_reached"));
    }

    @Test
    void zeroFromTheFiltersTurnsThePolicysLimitOff() throws Exception {
        Origin origin = origin();
        proxy = bootstrap().withMaxStreamDuration(Duration.ofMillis(300)).withFiltersSource(limitFilters(Duration.ZERO))
                .start();
        Socket client = connect();
        TestSupport.write(client.getOutputStream(), get(origin, "/delay/800"));
        String response = readResponse(client.getInputStream());
        assertTrue(response.startsWith("HTTP/1.1 200 ") && response.endsWith("ok"), response);
        assertEquals(0, counter("downstream_rq_max_duration_reached"));
        assertEquals(0, ExchangeDeadlinesView.scheduled(proxy));
    }

    @Test
    void noTimerIsLeftScheduledAfterManyExchanges() throws Exception {
        Origin origin = origin();
        proxy = bootstrap().withMaxStreamDuration(Duration.ofSeconds(30)).start();
        // One exchange in progress holds one timer.
        Socket slow = connect();
        TestSupport.write(slow.getOutputStream(), get(origin, "/delay/1500"));
        TestSupport.eventually("the slow exchange's timer", () -> ExchangeDeadlinesView.scheduled(proxy) == 1);

        Socket client = connect();
        InputStream in = client.getInputStream();
        for (int i = 0; i < 200; i++) {
            TestSupport.write(client.getOutputStream(), get(origin, "/n" + i));
            String response = readResponse(in);
            assertTrue(response.startsWith("HTTP/1.1 200 "), i + ": " + response);
        }
        assertTrue(readResponse(slow.getInputStream()).startsWith("HTTP/1.1 200 "));
        TestSupport.eventually("no timer left", () -> ExchangeDeadlinesView.scheduled(proxy) == 0);
        assertEquals(0, counter("downstream_rq_max_duration_reached"));
    }

    @Test
    void withoutTheLimitNoTimerIsEverMade() throws Exception {
        Origin origin = origin();
        proxy = bootstrap().start();
        Socket client = connect();
        TestSupport.write(client.getOutputStream(), get(origin, "/delay/" + DURATION.toMillis()));
        assertTrue(readResponse(client.getInputStream()).startsWith("HTTP/1.1 200 "));
        assertEquals(0, ExchangeDeadlinesView.scheduled(proxy));
        assertEquals(0, counter("downstream_rq_max_duration_reached"));
    }

    @Test
    void aConnectTunnelIsNotUnderTheDuration() throws Exception {
        TestSupport.RawServer echo = TestSupport.rawServer(s -> s.getInputStream().transferTo(s.getOutputStream()));
        closing.add(echo);
        proxy = bootstrap().withHttp2Cleartext(true).withMaxStreamDuration(DURATION).start();
        H2StreamClient client = H2StreamClient.cleartext(proxy.getListenAddress(), "unused:1");
        closing.add(client);
        H2StreamClient.Stream tunnel = client.open(H2StreamClient.connect("127.0.0.1:" + echo.port()), false);
        long started = System.nanoTime();
        assertEquals(200, tunnel.status());
        for (String piece : List.of("a", "b", "c", "d", "e", "f")) {
            Thread.sleep(DURATION.toMillis() / 2);
            tunnel.out().write(piece.getBytes(StandardCharsets.US_ASCII));
            assertEquals(piece, new String(tunnel.in().readNBytes(1), StandardCharsets.US_ASCII));
        }
        assertTrue(millisSince(started) > 2 * DURATION.toMillis(), "the tunnel outlasted max_stream_duration");
        tunnel.end();
        assertEquals("", tunnel.text());
        assertEquals(0, counter("downstream_rq_max_duration_reached"));
        assertFalse(flows.records.stream().anyMatch(r -> r.responseFlags().contains(ResponseFlag.DURATION_TIMEOUT)));
    }

    // ---------------------------------------------------------------------------------------
    // A request body that stops coming: its reads end at the deadline too

    private static String upload(Origin origin, int length) {
        return "POST http://" + origin.authority() + "/upload HTTP/1.1\r\nHost: " + origin.authority()
                + "\r\nContent-Length: " + length + "\r\n\r\n";
    }

    @Test
    void anHttp1BodyThatStallsIsAnswered408AtTheDurationEvenWithNoIdleTimeout() throws Exception {
        Origin origin = origin();
        // No idle timeout: nothing but max_stream_duration can end the read of the body.
        proxy = bootstrap().withIdleConnectionTimeout(Duration.ZERO).withMaxStreamDuration(DURATION).start();
        Socket client = connect();
        long started = System.nanoTime();
        TestSupport.write(client.getOutputStream(), upload(origin, 100) + "0123456789");
        String response = new String(client.getInputStream().readAllBytes(), StandardCharsets.ISO_8859_1);
        assertTrue(response.startsWith("HTTP/1.1 408 Request Timeout\r\n"), response);
        assertTrue(response.endsWith("downstream duration timeout"), response);
        assertExpiredAbout(started, DURATION);
        FlowRecord r = assertDurationRecord(408);
        assertEquals(FlowRecord.Kind.HTTP1, r.kind());
        assertEquals(1, counter("downstream_rq_max_duration_reached"));
        assertEquals(0, counter("downstream_rq_timeout"), "not counted as a request_timeout");
        assertTrue(origin.closed.await(5, TimeUnit.SECONDS), "the proxy closed the server connection");
    }

    @Test
    void anHttp1BodyBufferedForTheFiltersThatStallsIsAnswered408AtTheDuration() throws Exception {
        Origin origin = origin();
        proxy = bootstrap().withMaxStreamDuration(DURATION).withFiltersSource(new HttpFiltersSourceAdapter() {
            @Override
            public int getMaximumRequestBufferSizeInBytes() {
                return 64 * 1024;
            }
        }).start();
        Socket client = connect();
        long started = System.nanoTime();
        TestSupport.write(client.getOutputStream(), upload(origin, 100) + "0123456789");
        String response = new String(client.getInputStream().readAllBytes(), StandardCharsets.ISO_8859_1);
        assertTrue(response.startsWith("HTTP/1.1 408 Request Timeout\r\n"), response);
        assertExpiredAbout(started, DURATION);
        assertDurationRecord(408);
        assertEquals(1, counter("downstream_rq_max_duration_reached"));
        assertEquals(0, origin.connections.get(), "a body the filters buffer never reached the origin");
    }

    @Test
    void anHttp1BodyReadForARetryPolicyThatStallsIsAnswered408AtTheDuration() throws Exception {
        Origin origin = origin();
        // With a retry policy, the body of an idempotent request is read before it goes on, to be
        // sent again if need be: that read ends at the duration as any other does.
        proxy = bootstrap().withIdleConnectionTimeout(Duration.ZERO).withMaxStreamDuration(DURATION)
                .withRetryPolicy(RetryPolicy.builder().retryOn(RetryPolicy.RetryOn.CONNECT_FAILURE).build()).start();
        Socket client = connect();
        long started = System.nanoTime();
        TestSupport.write(client.getOutputStream(), upload(origin, 100).replaceFirst("POST", "PUT") + "0123456789");
        String response = new String(client.getInputStream().readAllBytes(), StandardCharsets.ISO_8859_1);
        assertTrue(response.startsWith("HTTP/1.1 408 Request Timeout\r\n"), response);
        assertExpiredAbout(started, DURATION);
        assertDurationRecord(408);
        assertEquals(1, counter("downstream_rq_max_duration_reached"));
        assertEquals(0, counter("downstream_rq_timeout"), "not counted as a request_timeout");
        assertEquals(0, origin.connections.get(), "a body read for the retry policy never reached the origin");
    }

    @Test
    void anHttp2StreamWhoseBodyStallsGets408AtTheDurationWhileTheConnectionGoesOn() throws Exception {
        Origin origin = origin();
        proxy = bootstrap().withReverseProxy("http://" + origin.authority()).withHttp2Cleartext(true)
                .withMaxStreamDuration(DURATION).start();
        H2StreamClient client = H2StreamClient.cleartext(proxy.getListenAddress(), origin.authority());
        closing.add(client);
        long started = System.nanoTime();
        H2StreamClient.Stream slow = client.open(client.request("POST", "/upload", "content-length", "100"), false);
        slow.out().write("0123456789".getBytes(StandardCharsets.US_ASCII));
        assertEquals(408, slow.status());
        assertExpiredAbout(started, DURATION);
        assertEquals("downstream duration timeout", slow.text());
        assertEquals(FlowRecord.Kind.HTTP2, assertDurationRecord(408).kind());
        assertEquals(1, counter("downstream_rq_max_duration_reached"));
        assertTrue(origin.closed.await(5, TimeUnit.SECONDS), "the proxy closed the server connection");
        assertEquals(200, client.open(client.request("GET", "/after"), true).status());
    }

    /**
     * The read of the body ends at the same deadline as the timer. The timer is held where it has
     * marked the exchange and not yet looked whether its response has started: the 408 must wait
     * for it, or the timer takes the 408 for the response and resets it.
     */
    @Test
    void the408WaitsForATimerStillDecidingWhatToAbort() throws Exception {
        Origin origin = origin();
        CountDownLatch expiring = new CountDownLatch(1);
        AtomicReference<Thread> exchange = new AtomicReference<>();
        AtomicReference<String> waitsIn = new AtomicReference<>();
        Logger logger = Logger.getLogger("org.microproxy.impl.ClientConnection");
        Level level = logger.getLevel();
        Handler timer = new Handler() {
            @Override
            public void publish(LogRecord record) {
                if (!record.getMessage().contains("max_stream_duration reached")) return;
                expiring.countDown();
                long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(10);
                while (waitsIn.get() == null && System.nanoTime() < deadline) {
                    Thread thread = exchange.get();
                    boolean waiting = thread.getState() == Thread.State.WAITING;
                    for (StackTraceElement e : thread.getStackTrace()) {
                        // Before its 408 (asking whether the duration is up), or once it is written, as it
                        // ends, the exchange waits for the timer.
                        if (waiting && (e.getMethodName().equals("durationUp") || e.getMethodName().equals("durationReached")
                                || e.getMethodName().equals("disarmDuration"))) {
                            waitsIn.set(e.getMethodName());
                            break;
                        }
                    }
                    Thread.onSpinWait();
                }
            }

            @Override
            public void flush() {}

            @Override
            public void close() {}
        };
        timer.setLevel(Level.ALL);
        logger.addHandler(timer);
        logger.setLevel(Level.FINE);
        try {
            proxy = bootstrap().withReverseProxy("http://" + origin.authority()).withHttp2Cleartext(true)
                    .withMaxStreamDuration(DURATION).withFiltersSource(new HttpFiltersSourceAdapter() {
                        @Override
                        public HttpFilters filterRequest(HttpRequest request, FlowContext flow) {
                            return new HttpFiltersAdapter(request, flow) {
                                @Override
                                public HttpResponse clientToProxyRequest(HttpObject object) {
                                    if (object instanceof HttpRequest) {
                                        exchange.set(Thread.currentThread());
                                    } else {
                                        // The body is read on only once the timer runs.
                                        try {
                                            TestSupport.await(expiring, 10, TimeUnit.SECONDS);
                                        } catch (InterruptedException e) {
                                            Thread.currentThread().interrupt();
                                        }
                                    }
                                    return null;
                                }
                            };
                        }
                    }).start();
            H2StreamClient client = H2StreamClient.cleartext(proxy.getListenAddress(), origin.authority());
            closing.add(client);
            H2StreamClient.Stream slow = client.open(client.request("POST", "/upload", "content-length", "100"), false);
            slow.out().write("0123456789".getBytes(StandardCharsets.US_ASCII));
            assertEquals(408, slow.status());
            assertEquals("downstream duration timeout", slow.text());
            assertEquals("durationUp", waitsIn.get());
        } finally {
            logger.removeHandler(timer);
            logger.setLevel(level);
        }
    }

    @Test
    void anHttp3StreamWhoseBodyStallsGets408AtTheDuration() throws Exception {
        Origin origin = origin();
        SelfSignedSslContextSource tls = new SelfSignedSslContextSource();
        proxy = bootstrap().withReverseProxy("http://" + origin.authority()).withSslContextSource(tls)
                .withHttp3(true).withMaxStreamDuration(DURATION).start();
        H3TestClient client = H3TestClient.connect(
                new InetSocketAddress(TestSupport.LOOPBACK, proxy.getListenAddress().getPort()), "localhost",
                tls.getCertificate());
        closing.add(client);
        long started = System.nanoTime();
        QuicStream slow = client.send(client.head("POST", "/upload", List.of(new HeaderField("content-length", "100"))),
                false);
        Http3FrameWriter body = new Http3FrameWriter(slow.getOutputStream());
        body.writeData("0123456789".getBytes(StandardCharsets.US_ASCII), 0, 10);
        body.flush();
        H3TestClient.Response timedOut = client.readResponse(slow);
        assertEquals(408, timedOut.status());
        assertExpiredAbout(started, DURATION);
        assertEquals(FlowRecord.Kind.HTTP3, assertDurationRecord(408).kind());
        assertEquals(1, counter("downstream_rq_max_duration_reached"));
        assertEquals(200, client.get("/after").status());
    }

    // ---------------------------------------------------------------------------------------
    // The timer and the exchanges after it

    @Test
    void aTimerExpiringAfterItsConnectionWasReleasedLeavesTheConnectionToTheNextExchange() throws Exception {
        // An HTTP/2 client and an HTTP/1 origin: the server connection is made reusable once the
        // response has been read (releaseBeforeEnd), before it has been written to the client,
        // which grants a 1-byte window and never reads it. The exchange's timer then expires: it
        // resets the client's stream, but the connection is no longer the exchange's to close.
        Origin origin = origin();
        proxy = bootstrap().withReverseProxy("http://" + origin.authority()).withHttp2Cleartext(true)
                .withFiltersSource(new HttpFiltersSourceAdapter() {
                    @Override
                    public HttpFilters filterRequest(HttpRequest originalRequest, FlowContext flowContext) {
                        boolean held = originalRequest.uri().endsWith("/large");
                        return new HttpFiltersAdapter(originalRequest) {
                            @Override
                            public Duration maxStreamDuration() {
                                return held ? Duration.ofMillis(300) : null;
                            }

                            @Override
                            public HttpObject serverToProxyResponse(HttpObject httpObject) {
                                // Seeing the body's pieces: the connection is released before the last goes out.
                                return httpObject;
                            }
                        };
                    }
                }).start();
        H2StreamClient client = H2StreamClient.cleartext(proxy.getListenAddress(), origin.authority(), 1);
        closing.add(client);
        H2StreamClient.Stream held = client.open(client.request("GET", "/large"), true);
        assertEquals(200, held.status());
        assertNotNull(held.awaitReset(), "the timer reset the stream it could not finish");
        // Counted by the exchange's thread, once its blocked write fails after the reset.
        TestSupport.eventually("the exchange ended", () -> counter("downstream_rq_max_duration_reached") == 1);
        assertEquals(1, origin.connections.get());

        H2StreamClient.Stream next = client.open(client.request("GET", "/next"), true);
        assertEquals(200, next.status());
        assertEquals("ok", next.text());
        assertEquals(1, origin.connections.get(), "the released connection served the next exchange");
        assertEquals(0, origin.closedWhileWaiting.get());
    }

    @Test
    void aFiltersSourceThatThrowsLeavesNoTimerScheduled() throws Exception {
        Origin origin = origin();
        proxy = bootstrap().withMaxStreamDuration(Duration.ofMinutes(10)).withFiltersSource(new HttpFiltersSourceAdapter() {
            @Override
            public HttpFilters filterRequest(HttpRequest originalRequest, FlowContext flowContext) {
                throw new IllegalStateException("a broken filters source (expected by the test)");
            }
        }).start();
        for (int i = 0; i < 5; i++) {
            Socket client = connect();
            TestSupport.write(client.getOutputStream(), get(origin, "/n" + i));
            client.getInputStream().readAllBytes();
        }
        assertEquals(0, ExchangeDeadlinesView.scheduled(proxy), "timers of exchanges that failed before they began");
        assertEquals(0, origin.connections.get());
    }

    @Test
    void aWebSocketOverHttp2IsTimedUntilItIsAnswered() throws Exception {
        // The extended CONNECT goes to the origin as a GET with Upgrade: timed until its answer.
        Origin origin = origin();
        proxy = bootstrap().withHttp2Cleartext(true).withMaxStreamDuration(DURATION).start();
        H2StreamClient client = H2StreamClient.cleartext(proxy.getListenAddress(), origin.authority());
        closing.add(client);
        long started = System.nanoTime();
        H2StreamClient.Stream ws = client.open(client.webSocket("/stall"), false);
        assertEquals(408, ws.status());
        assertExpiredAbout(started, DURATION);
        assertDurationRecord(408);
        assertEquals(1, counter("downstream_rq_max_duration_reached"));
    }
}

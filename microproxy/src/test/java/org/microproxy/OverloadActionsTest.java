package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;
import static org.microproxy.MetricsAssertions.value;
import static org.microproxy.TestSupport.eventually;

import com.sun.net.httpserver.HttpServer;
import io.github.mahmoudimus.http2.ErrorCode;
import io.github.mahmoudimus.http2.Frame;
import io.github.mahmoudimus.http3.Http3ErrorCode;
import io.github.mahmoudimus.http3.Http3FrameWriter;
import io.github.mahmoudimus.quic.QuicClient;
import io.github.mahmoudimus.quic.QuicConnection;
import io.github.mahmoudimus.quic.QuicConnectionException;
import io.github.mahmoudimus.quic.QuicStream;
import io.github.mahmoudimus.quic.QuicStreamException;
import io.github.mahmoudimus.quic.connection.ClientConfig;
import io.github.mahmoudimus.quic.connection.ConnectionError;
import io.github.mahmoudimus.quic.tls.TlsConfig;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.PrintStream;
import java.io.PushbackInputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.Callable;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.UnaryOperator;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.io.TempDir;
import org.microproxy.OverloadManager.Timer;
import org.microproxy.OverloadManager.TimerMinimum;
import org.microproxy.OverloadManager.Trigger;
import org.microproxy.http.HttpRequest;
import org.microproxy.impl.OverloadProbe;
import org.microproxy.stats.Metric;
import org.microproxy.stats.StatsRegistry;
import org.microproxy.tls.CertificateAuthority;
import org.microproxy.tls.CertificateAuthorityMitmManager;
import org.microproxy.tls.SelfSignedSslContextSource;

/**
 * The overload manager's actions in the data path, driven by a monitor whose pressure the test sets:
 * {@code stop_accepting_requests} ({@code 503}, {@code OM}), {@code disable_http_keepalive}
 * ({@code Connection: close}, GOAWAY), {@code reduce_timeouts} (the idle connection, request head
 * and stream idle timeouts scaled towards their minimums), {@code stop_accepting_connections} (TCP
 * and QUIC connections left waiting) and {@code reject_incoming_connections} (closed as accepted).
 */
@Timeout(value = 60, unit = TimeUnit.SECONDS)
class OverloadActionsTest {

    private static final String FAKE = "test.fake";
    private static final String HTTP = "http.MicroProxy.";
    /** H3_REQUEST_REJECTED: a stream the server did not process (RFC 9114 section 8.1). */
    private static final long REQUEST_REJECTED = 0x010b;

    private final AtomicReference<Double> pressure = new AtomicReference<>(0.0);
    private final AtomicInteger originRequests = new AtomicInteger();
    private final RecordedFlows flows = new RecordedFlows();
    private final List<AutoCloseable> closing = new ArrayList<>();
    private HttpServer origin;
    private HttpProxyServer proxy;

    @AfterEach
    void tearDown() throws Exception {
        for (AutoCloseable c : closing.reversed()) {
            try {
                c.close();
            } catch (Exception ignored) {
                // closing
            }
        }
        if (proxy != null) proxy.abort();
        if (origin != null) origin.stop(0);
    }

    /** An overload manager over the test's monitor. */
    private OverloadManager.Builder overload() {
        return OverloadManager.builder().monitor(FAKE, pressure::get);
    }

    /** Sets the monitor's pressure and refreshes the proxy's overload manager. */
    private void pressure(double p) {
        pressure.set(p);
        OverloadProbe.refresh(proxy);
    }

    private String startOrigin() {
        origin = TestSupport.origin(exchange -> {
            originRequests.incrementAndGet();
            exchange.getRequestBody().readAllBytes();
            TestSupport.fixed(200, "done " + exchange.getRequestURI().getPath()).handle(exchange);
        });
        return "127.0.0.1:" + origin.getAddress().getPort();
    }

    /** A forward proxy (HTTP/1 and h2c) to the origin, its overload manager made by {@code manager}. */
    private HttpProxyServer forwardProxy(OverloadManager manager, UnaryOperator<HttpProxyServerBootstrap> more) {
        startOrigin();
        proxy = more.apply(TestBootstrap.bootstrap().withPort(0).withMetrics(true).withHttp2Cleartext(true)
                .withIdleConnectionTimeout(Duration.ofSeconds(30)).plusActivityTracker(flows)
                .withOverloadManager(manager)).start();
        return proxy;
    }

    /** A reverse proxy on HTTP/3 (and HTTP/1 over TLS) to the origin. */
    private SelfSignedSslContextSource http3Proxy(OverloadManager manager) {
        startOrigin();
        SelfSignedSslContextSource tls = new SelfSignedSslContextSource();
        proxy = TestBootstrap.bootstrap().withPort(0).withMetrics(true).withSslContextSource(tls).withHttp3(true)
                .withIdleConnectionTimeout(Duration.ofSeconds(30))
                .withReverseProxy("http://127.0.0.1:" + origin.getAddress().getPort())
                .plusActivityTracker(flows).withOverloadManager(manager).start();
        return tls;
    }

    private InetSocketAddress h3Address() {
        return new InetSocketAddress(TestSupport.LOOPBACK, proxy.getListenAddress().getPort());
    }

    private H3TestClient h3(SelfSignedSslContextSource tls) throws IOException {
        H3TestClient c = H3TestClient.connect(h3Address(), "localhost", tls.getCertificate());
        closing.add(c);
        return c;
    }

    private String target() {
        return "127.0.0.1:" + origin.getAddress().getPort();
    }

    private String get(String path) {
        return "GET http://" + target() + path + " HTTP/1.1\r\nHost: " + target() + "\r\n\r\n";
    }

    private Socket open() throws IOException {
        Socket s = RawProxyClient.open(proxy.getListenAddress());
        closing.add(s);
        return s;
    }

    private long http(String name) {
        return value(proxy.getStats(), HTTP + name);
    }

    /** The value of the listener stat {@code listener.<address>.<name>}, 0 before it is registered. */
    private long listener(String name) {
        StatsRegistry r = proxy.getStats();
        return r.metrics().stream().map(Metric::name)
                .filter(n -> n.startsWith("listener.") && n.endsWith("." + name))
                .mapToLong(n -> value(r, n)).sum();
    }

    private static String status(H2TestClient.Response r) {
        return r.headers().stream().filter(f -> f.name().equals(":status")).findFirst().orElseThrow().value();
    }

    // --- stop_accepting_requests ---------------------------------------------------------------

    @Test
    void stopAcceptingRequestsAnswers503WithOmBeforeTheFiltersUntilThePressureDrops() throws IOException {
        AtomicInteger filtersMade = new AtomicInteger();
        forwardProxy(overload().action(OverloadAction.STOP_ACCEPTING_REQUESTS, Trigger.threshold(0.9)).build(),
                b -> b.withFiltersSource(new HttpFiltersSourceAdapter() {
                    @Override
                    public HttpFilters filterRequest(HttpRequest originalRequest, FlowContext flowContext) {
                        filtersMade.incrementAndGet();
                        return super.filterRequest(originalRequest, flowContext);
                    }
                }));
        Socket s = open();
        pressure(Math.nextDown(0.9));
        assertEquals(200, RawProxyClient.exchange(s, get("/below")).status(), "just below the threshold");
        assertEquals(1, filtersMade.get());

        pressure(0.9);
        RawProxyClient.Response refused = RawProxyClient.exchange(s, get("/at"));
        assertEquals(503, refused.status(), "at the threshold");
        FlowRecord r = flows.await("the 503's record", x -> x.responseCode() == 503);
        assertTrue(r.responseFlags().contains(ResponseFlag.OVERLOAD_MANAGER), r.responseFlags().toString());
        assertEquals("overload", r.responseCodeDetails());
        assertEquals(1, http("downstream_rq_overload_close"));
        assertEquals(1, filtersMade.get(), "refused before its filters were made");
        assertEquals(1, originRequests.get(), "nor did it reach the origin");

        // Two Host fields are a 400 first, overloaded or not (RFC 9112 section 3.2).
        Socket twoHosts = open();
        assertEquals(400, RawProxyClient.exchange(twoHosts, get("/at").replace("\r\n\r\n",
                "\r\nHost: " + target() + "\r\n\r\n")).status());

        // The connection stays usable, and serves again once the pressure drops.
        pressure(0.5);
        assertEquals(200, RawProxyClient.exchange(s, get("/after")).status());
        assertEquals(2, originRequests.get());
        assertEquals(1, http("downstream_rq_overload_close"));
    }

    @Test
    void stopAcceptingRequestsRefusesHttp2Streams() throws IOException {
        forwardProxy(overload().action(OverloadAction.STOP_ACCEPTING_REQUESTS, Trigger.threshold(0.9)).build(),
                UnaryOperator.identity());
        pressure(1);
        try (H2TestClient c = H2TestClient.cleartext(proxy.getListenAddress(), target()).handshake()) {
            c.get(1, "/h2");
            assertEquals("503", status(c.response(1)));
            pressure(0);
            c.get(3, "/h2b");
            assertEquals("200", status(c.response(3)), "the connection goes on");
        }
        FlowRecord r = flows.await("the 503's record", x -> x.responseCode() == 503);
        assertEquals(FlowRecord.Kind.HTTP2, r.kind());
        assertTrue(r.responseFlags().contains(ResponseFlag.OVERLOAD_MANAGER));
        assertEquals(1, http("downstream_rq_overload_close"));
        assertEquals(1, originRequests.get());
    }

    @Test
    void stopAcceptingRequestsRefusesHttp3Streams() throws IOException {
        SelfSignedSslContextSource tls = http3Proxy(
                overload().action(OverloadAction.STOP_ACCEPTING_REQUESTS, Trigger.threshold(0.9)).build());
        H3TestClient c = h3(tls);
        pressure(1);
        assertEquals(503, c.get("/h3").status());
        pressure(0);
        assertEquals(200, c.get("/h3b").status());
        FlowRecord r = flows.await("the 503's record", x -> x.responseCode() == 503);
        assertEquals(FlowRecord.Kind.HTTP3, r.kind());
        assertTrue(r.responseFlags().contains(ResponseFlag.OVERLOAD_MANAGER));
        assertEquals("overload", r.responseCodeDetails());
        assertEquals(1, http("downstream_rq_overload_close"));
        assertEquals(1, originRequests.get());
    }

    @Test
    void aScaledActionActsOnAShareOfRequestsEqualToItsScale() {
        OverloadProbe.Handle o = OverloadProbe.create(overload()
                .action(OverloadAction.STOP_ACCEPTING_REQUESTS, Trigger.scaled(0.5, 1)).build(), 0, () -> 0, -1,
                StatsRegistry.create());
        int draws = 2000;
        double[][] cases = {{0.5, 0, 0}, {0.625, 0.25, 0.25}, {0.75, 0.5, 0.5}, {1, 1, 1}};
        for (double[] c : cases) {
            pressure.set(c[0]);
            o.refresh();
            assertEquals(c[1], o.scale(OverloadAction.STOP_ACCEPTING_REQUESTS), 1e-12);
            int acted = 0;
            for (int i = 0; i < draws; i++) {
                if (o.acts(OverloadAction.STOP_ACCEPTING_REQUESTS)) acted++;
            }
            double share = (double) acted / draws;
            if (c[2] == 0 || c[2] == 1) {
                assertEquals(c[2], share, 0.0, "scale " + c[1] + ": never or always");
            } else {
                // Binomial(2000, p): 0.07 is more than 6 standard deviations (at most 0.0112).
                assertEquals(c[2], share, 0.07, "scale " + c[1] + ": a share of " + share);
            }
        }
    }

    // --- disable_http_keepalive ----------------------------------------------------------------

    @Test
    void disableHttpKeepaliveClosesAnHttp1ConnectionAfterItsResponse() throws IOException {
        forwardProxy(overload().action(OverloadAction.DISABLE_HTTP_KEEPALIVE, Trigger.threshold(0.8)).build(),
                UnaryOperator.identity());
        Socket kept = open();
        RawProxyClient.Response first = RawProxyClient.exchange(kept, get("/1"));
        assertEquals(200, first.status());
        assertNull(first.header("connection"), "keep-alive below the threshold");
        assertEquals(200, RawProxyClient.exchange(kept, get("/2")).status(), "the connection was kept");

        pressure(0.8);
        RawProxyClient.Response last = RawProxyClient.exchange(kept, get("/3"));
        assertEquals(200, last.status(), "served");
        assertEquals("close", last.header("connection"));
        assertEquals(-1, kept.getInputStream().read(), "and the connection closed after it");
        assertEquals(1, http("downstream_cx_overload_disable_keepalive"));
        assertEquals(0, http("downstream_cx_drain_close"));

        pressure(0);
        Socket fresh = open();
        assertNull(RawProxyClient.exchange(fresh, get("/4")).header("connection"));
        assertEquals(200, RawProxyClient.exchange(fresh, get("/5")).status());
        assertEquals(1, http("downstream_cx_overload_disable_keepalive"));
    }

    @Test
    void disableHttpKeepaliveSendsGoAwayOnHttp2() throws IOException {
        forwardProxy(overload().action(OverloadAction.DISABLE_HTTP_KEEPALIVE, Trigger.threshold(0.8)).build(),
                UnaryOperator.identity());
        try (H2TestClient c = H2TestClient.cleartext(proxy.getListenAddress(), target()).handshake()) {
            c.get(1, "/one");
            assertEquals("200", status(c.response(1)));
            pressure(1);
            // Back to back: the proxy reads stream 5's HEADERS right after stream 3's. (Sent after
            // stream 3 is done, it could find the connection closed already.)
            c.headers(3, c.request("GET", "/two"), true);
            c.headers(5, c.request("GET", "/three"), true);
            Frame.GoAway goAway = c.awaitGoAway();
            assertEquals(3, goAway.lastStreamId(), "the stream that arrived under overload is the last");
            assertEquals(ErrorCode.NO_ERROR, goAway.error());
            assertEquals(ErrorCode.REFUSED_STREAM, c.awaitReset(5).error(), "a later stream is refused");
            H2TestClient.Response two = c.response(3);
            assertNull(two.reset());
            assertEquals("200", status(two), "and it is served");
            // One the client opens after the last stream is done meets a refusal, not a closed connection.
            c.get(7, "/four");
            assertEquals(ErrorCode.REFUSED_STREAM, c.awaitReset(7).error());
            assertTrue(c.closedByServer(), "the connection closes once its streams are done");
        }
        assertEquals(1, http("downstream_cx_overload_disable_keepalive"));
        assertEquals(0, http("downstream_cx_max_requests_reached"));
        assertEquals(2, originRequests.get());
    }

    @Test
    void disableHttpKeepaliveSendsGoAwayOnHttp3() throws Exception {
        SelfSignedSslContextSource tls = http3Proxy(
                overload().action(OverloadAction.DISABLE_HTTP_KEEPALIVE, Trigger.threshold(0.8)).build());
        H3TestClient c = h3(tls);
        assertEquals("done /one", c.get("/one").text());
        pressure(1);
        assertEquals("done /two", c.get("/two").text(), "the stream that arrived under overload is served");
        assertEquals(8, c.awaitGoAway(Duration.ofSeconds(10)), "streams 0 and 4 were processed");
        QuicStreamException refused = assertThrows(QuicStreamException.class,
                () -> c.readResponse(c.send(c.head("GET", "/three", List.of()), true)));
        assertEquals(REQUEST_REJECTED, refused.errorCode());
        assertNotNull(c.quic.awaitClosed(Duration.ofSeconds(15)), "the proxy closes the connection");
        assertEquals(1, http("downstream_cx_overload_disable_keepalive"));
    }

    // --- reduce_timeouts -----------------------------------------------------------------------

    @Test
    void reduceTimeoutsScalesTheTimeoutsTowardsTheirMinimums() {
        forwardProxy(overload().action(OverloadAction.REDUCE_TIMEOUTS, Trigger.scaled(0.5, 1))
                .timerMinimum(Timer.IDLE_CONNECTION, Duration.ofMillis(2000))
                .timerMinimum(Timer.REQUEST_HEAD, Duration.ofMillis(1000))
                .timerMinimum(Timer.STREAM_IDLE, TimerMinimum.ofShare(0.1)).build(),
                b -> b.withIdleConnectionTimeout(Duration.ofSeconds(60)).withStreamIdleTimeout(Duration.ofSeconds(30))
                        .onHttp3(p -> p.streamIdleTimeout(Duration.ofSeconds(20))));
        pressure(0.5);
        assertEquals(60_000, OverloadProbe.clientIdleTimeoutMillis(proxy), "at the scaling threshold: as configured");
        assertEquals(Duration.ofSeconds(30), OverloadProbe.requestHeadTimeout(proxy));
        assertEquals(30_000, OverloadProbe.streamIdleTimeoutMillis(proxy, 2));
        assertEquals(20_000, OverloadProbe.streamIdleTimeoutMillis(proxy, 3));

        pressure(0.75); // scale 0.5: half way down
        assertEquals(31_000, OverloadProbe.clientIdleTimeoutMillis(proxy));
        assertEquals(Duration.ofMillis(15_500), OverloadProbe.requestHeadTimeout(proxy));
        assertEquals(16_500, OverloadProbe.streamIdleTimeoutMillis(proxy, 2), "30 s down to 10% of it");
        assertEquals(11_000, OverloadProbe.streamIdleTimeoutMillis(proxy, 3));

        pressure(1); // saturated: the minimums
        assertEquals(2_000, OverloadProbe.clientIdleTimeoutMillis(proxy));
        assertEquals(Duration.ofSeconds(1), OverloadProbe.requestHeadTimeout(proxy));
        assertEquals(3_000, OverloadProbe.streamIdleTimeoutMillis(proxy, 2));
        assertEquals(2_000, OverloadProbe.streamIdleTimeoutMillis(proxy, 3));

        pressure(0.2);
        assertEquals(60_000, OverloadProbe.clientIdleTimeoutMillis(proxy), "back once the pressure drops");
        assertEquals(Duration.ofSeconds(30), OverloadProbe.requestHeadTimeout(proxy));
    }

    @Test
    void aTimeoutAtOrBelowItsMinimumOrTurnedOffStaysAsItIs() {
        OverloadProbe.Handle o = OverloadProbe.create(overload().action(OverloadAction.REDUCE_TIMEOUTS, Trigger.threshold(0.5))
                .build(), 0, () -> 0, -1, StatsRegistry.create());
        pressure.set(1.0);
        o.refresh();
        assertEquals(2_000, o.reduceMillis(Timer.IDLE_CONNECTION, 30_000), "the default minimum, 2 s");
        assertEquals(2_000, o.reduceMillis(Timer.IDLE_CONNECTION, 2_000), "at its minimum");
        assertEquals(2_000, o.reduceMillis(Timer.STREAM_IDLE, 2_001), "just above it");
        assertEquals(1_500, o.reduceMillis(Timer.REQUEST_HEAD, 1_500), "below it");
        assertEquals(0, o.reduceMillis(Timer.IDLE_CONNECTION, 0), "none stays none");
        pressure.set(0.4);
        o.refresh();
        assertEquals(30_000, o.reduceMillis(Timer.IDLE_CONNECTION, 30_000), "not acting");

        OverloadProbe.Handle none = OverloadProbe.create(overload().action(OverloadAction.STOP_ACCEPTING_REQUESTS,
                Trigger.threshold(0.5)).build(), 0, () -> 0, -1, StatsRegistry.create());
        none.refresh();
        assertEquals(30_000, none.reduceMillis(Timer.IDLE_CONNECTION, 30_000), "without reduce_timeouts");
    }

    @Test
    void aSlowlorisHeadGets408WellBeforeThirtySeconds() throws Exception {
        forwardProxy(overload().action(OverloadAction.REDUCE_TIMEOUTS, Trigger.threshold(0.9))
                .timerMinimum(Timer.REQUEST_HEAD, Duration.ofMillis(500)).build(), UnaryOperator.identity());
        assertEquals(Duration.ofSeconds(30), OverloadProbe.requestHeadTimeout(proxy), "the default head timeout");
        pressure(1);
        Socket s = open();
        OutputStream out = s.getOutputStream();
        long started = System.nanoTime();
        TestSupport.write(out, "GET http://" + target() + "/slow HTTP/1.1\r\n");
        // A header line every 100 ms, for up to 10 s: never idle, never done.
        CompletableFuture<Void> trickle = CompletableFuture.runAsync(() -> {
            try {
                for (int i = 0; i < 100; i++) {
                    Thread.sleep(100);
                    TestSupport.write(out, "X-Slow-" + i + ": 1\r\n");
                }
            } catch (IOException | InterruptedException e) {
                // the proxy closed the connection
            }
        }, r -> Thread.ofVirtual().start(r));
        RawProxyClient.Response r = RawProxyClient.read(s.getInputStream(), false);
        long elapsed = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started);
        trickle.cancel(true);
        assertEquals(408, r.status());
        assertTrue(elapsed >= 450 && elapsed < 5_000, "408 after " + elapsed + " ms");
        assertEquals(1, http("downstream_rq_head_timeout"));
        assertEquals(0, originRequests.get());
    }

    @Test
    void anIdleHttp1ConnectionClosesAtTheReducedIdleTimeout() throws Exception {
        forwardProxy(overload().action(OverloadAction.REDUCE_TIMEOUTS, Trigger.threshold(0.9))
                .timerMinimum(Timer.IDLE_CONNECTION, Duration.ofMillis(300)).build(), UnaryOperator.identity());
        pressure(1);
        // A connection that has sent nothing yet, and one between requests.
        Socket silent = open();
        Socket served = open();
        assertEquals(200, RawProxyClient.exchange(served, get("/one")).status());
        long started = System.nanoTime();
        assertEquals(-1, served.getInputStream().read(), "closed while idle between requests");
        long elapsed = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started);
        assertTrue(elapsed < 5_000, "closed after " + elapsed + " ms, not the configured 30 s");
        assertClosed(silent);
    }

    @Test
    void aConnectionOpenBeforeThePressureRoseGetsTheReducedIdleTimeoutAtItsNextWait() throws Exception {
        forwardProxy(overload().action(OverloadAction.REDUCE_TIMEOUTS, Trigger.threshold(0.9))
                .timerMinimum(Timer.IDLE_CONNECTION, Duration.ofMillis(300)).build(), UnaryOperator.identity());
        Socket s = open();
        assertEquals(200, RawProxyClient.exchange(s, get("/one")).status());
        // The wait for the second request began with the configured 30 s; the one after it reads the reduced timeout.
        pressure(1);
        assertEquals(200, RawProxyClient.exchange(s, get("/two")).status());
        long started = System.nanoTime();
        assertEquals(-1, s.getInputStream().read(), "closed while idle after the pressure rose");
        long elapsed = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started);
        assertTrue(elapsed < 5_000, "closed after " + elapsed + " ms, not the configured 30 s");
    }

    private static void assertClosed(Socket s) throws IOException {
        try {
            assertEquals(-1, s.getInputStream().read(), "closed");
        } catch (SocketTimeoutException e) {
            fail("still open", e);
        } catch (IOException e) {
            // reset: closed
        }
    }

    @Test
    void aStalledHttp2BodyGets408AtTheReducedStreamIdleTimeout() throws Exception {
        forwardProxy(overload().action(OverloadAction.REDUCE_TIMEOUTS, Trigger.threshold(0.9))
                .timerMinimum(Timer.STREAM_IDLE, Duration.ofMillis(300)).build(),
                b -> b.withReverseProxy("http://" + target()));
        pressure(1);
        H2StreamClient client = H2StreamClient.cleartext(proxy.getListenAddress(), target());
        closing.add(client);
        long started = System.nanoTime();
        H2StreamClient.Stream stalled = client.open(client.request("POST", "/stalled", "content-length", "10"), false);
        stalled.out().write("ab".getBytes(StandardCharsets.US_ASCII));
        assertEquals(408, stalled.status());
        long elapsed = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started);
        assertTrue(elapsed >= 250 && elapsed < 5_000, "408 after " + elapsed + " ms, not the configured 30 s");
        FlowRecord r = flows.await("the 408's record", x -> x.responseCode() == 408);
        assertTrue(r.responseFlags().contains(ResponseFlag.STREAM_IDLE_TIMEOUT), r.responseFlags().toString());
        assertEquals(1, http("downstream_rq_idle_timeout"));
    }

    @Test
    void aStalledHttp3BodyGets408AtTheReducedStreamIdleTimeout() throws Exception {
        startOrigin();
        SelfSignedSslContextSource tls = new SelfSignedSslContextSource();
        proxy = TestBootstrap.bootstrap().withPort(0).withMetrics(true).withSslContextSource(tls).withHttp3(true)
                .withIdleConnectionTimeout(Duration.ofSeconds(30)).withStreamIdleTimeout(Duration.ofSeconds(30))
                .withReverseProxy("http://" + target()).plusActivityTracker(flows)
                .withOverloadManager(overload().action(OverloadAction.REDUCE_TIMEOUTS, Trigger.threshold(0.9))
                        .timerMinimum(Timer.STREAM_IDLE, Duration.ofMillis(300)).build())
                .start();
        pressure(1);
        H3TestClient client = h3(tls);
        long started = System.nanoTime();
        QuicStream stalled = client.send(client.head("POST", "/stalled",
                List.of(new io.github.mahmoudimus.http3.HeaderField("content-length", "10"))), false);
        Http3FrameWriter body = new Http3FrameWriter(stalled.getOutputStream());
        body.writeData("ab".getBytes(StandardCharsets.US_ASCII), 0, 2);
        body.flush();
        assertEquals(408, client.readResponse(stalled).status());
        long elapsed = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started);
        assertTrue(elapsed >= 250 && elapsed < 5_000, "408 after " + elapsed + " ms, not the configured 30 s");
        FlowRecord r = flows.await("the 408's record", x -> x.responseCode() == 408);
        assertEquals(FlowRecord.Kind.HTTP3, r.kind());
        assertTrue(r.responseFlags().contains(ResponseFlag.STREAM_IDLE_TIMEOUT), r.responseFlags().toString());
        assertEquals(1, http("downstream_rq_idle_timeout"));
    }

    @Test
    void anIdleHttp2ConnectionIsSentGoAwayAtTheReducedIdleTimeout() throws IOException {
        forwardProxy(overload().action(OverloadAction.REDUCE_TIMEOUTS, Trigger.threshold(0.9))
                .timerMinimum(Timer.IDLE_CONNECTION, Duration.ofMillis(300)).build(), UnaryOperator.identity());
        pressure(1);
        try (H2TestClient c = H2TestClient.cleartext(proxy.getListenAddress(), target()).handshake()) {
            c.get(1, "/one");
            assertEquals("200", status(c.response(1)));
            long started = System.nanoTime();
            Frame.GoAway goAway = c.awaitGoAway();
            long elapsed = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started);
            assertEquals(ErrorCode.NO_ERROR, goAway.error());
            assertTrue(elapsed < 5_000, "GOAWAY after " + elapsed + " ms idle, not the configured 30 s");
        }
    }

    // --- stop_accepting_connections, reject_incoming_connections -------------------------------

    @Test
    void anIdleHttp3ConnectionIsClosedAtTheReducedIdleTimeoutAndOneInUseIsNot() throws Exception {
        CountDownLatch answer = new CountDownLatch(1);
        SelfSignedSslContextSource tls = new SelfSignedSslContextSource();
        origin = TestSupport.origin(exchange -> {
            if (exchange.getRequestURI().getPath().equals("/slow")) {
                try {
                    answer.await();
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
            }
            TestSupport.fixed(200, "done").handle(exchange);
        });
        try {
            proxy = TestBootstrap.bootstrap().withPort(0).withMetrics(true).withSslContextSource(tls).withHttp3(true)
                    .withIdleConnectionTimeout(Duration.ofMinutes(10)).withReverseProxy("http://" + target())
                    .withOverloadManager(overload().action(OverloadAction.REDUCE_TIMEOUTS, Trigger.threshold(0.9))
                            .timerMinimum(Timer.IDLE_CONNECTION, Duration.ofMillis(200)).build()).start();
            H3TestClient busy = h3(tls);
            H3TestClient idle = h3(tls);
            QuicStream slow = busy.send(busy.head("GET", "/slow", List.of()), true);
            assertEquals(200, idle.get("/before").status());

            // Idle before the pressure rises, and so at once.
            pressure(1);
            ConnectionError why = idle.quic.awaitClosed(Duration.ofMinutes(1));
            assertNotNull(why, "open a minute later");
            assertEquals(ConnectionError.Kind.APPLICATION_CLOSED, why.kind());
            assertEquals(Http3ErrorCode.H3_NO_ERROR.code(), why.code());
            assertEquals("idle", why.reason());
            // One that comes under pressure.
            H3TestClient next = h3(tls);
            assertEquals(200, next.get("/under").status());
            assertEquals(ConnectionError.Kind.APPLICATION_CLOSED, next.quic.awaitClosed(Duration.ofMinutes(1)).kind());

            assertTrue(busy.quic.isOpen(), "its request is not answered yet");
            // (Those closed may still be there.)
            assertEquals(Set.of(200), Set.copyOf(OverloadProbe.idleLimits(proxy)));
            pressure(0);
            assertEquals(Set.of(0), Set.copyOf(OverloadProbe.idleLimits(proxy)), "the full timeout again");
            pressure(1);
            answer.countDown();
            assertEquals(200, busy.readResponse(slow).status());
            assertEquals(ConnectionError.Kind.APPLICATION_CLOSED, busy.quic.awaitClosed(Duration.ofMinutes(1)).kind());
        } finally {
            answer.countDown();
        }
    }

    @Test
    void stopAcceptingConnectionsLeavesATcpConnectionUnansweredUntilItClears() throws IOException {
        forwardProxy(overload().action(OverloadAction.STOP_ACCEPTING_CONNECTIONS, Trigger.threshold(0.9)).build(),
                UnaryOperator.identity());
        assertEquals(200, RawProxyClient.exchange(open(), get("/before")).status());
        pressure(1);
        Socket waiting = open();
        Socket queued = open();
        TestSupport.write(waiting.getOutputStream(), get("/waiting"));
        TestSupport.write(queued.getOutputStream(), get("/queued"));
        waiting.setSoTimeout(500);
        assertThrows(SocketTimeoutException.class, () -> waiting.getInputStream().read(), "not answered while active");
        assertEquals(1, originRequests.get());

        pressure(0);
        waiting.setSoTimeout(10_000);
        assertEquals(200, RawProxyClient.read(waiting.getInputStream(), false).status(), "served once it clears");
        assertEquals(200, RawProxyClient.read(queued.getInputStream(), false).status(), "as is the one behind it");
        assertEquals(3, originRequests.get());
        assertEquals(0, listener("downstream_cx_overload_reject"));
    }

    @Test
    void stopAcceptingConnectionsLeavesAQuicConnectionUnacceptedUntilItClears() throws Exception {
        SelfSignedSslContextSource tls = http3Proxy(
                overload().action(OverloadAction.STOP_ACCEPTING_CONNECTIONS, Trigger.threshold(0.9)).build());
        pressure(1);
        try (ExecutorService pool = Executors.newVirtualThreadPerTaskExecutor()) {
            Future<Integer> request = pool.submit(() -> h3(tls).get("/waiting").status());
            assertThrows(TimeoutException.class, () -> request.get(500, TimeUnit.MILLISECONDS),
                    "not served while active");
            assertEquals(0, originRequests.get());
            pressure(0);
            assertEquals(200, request.get(15, TimeUnit.SECONDS), "served once it clears");
        }
        assertEquals(1, originRequests.get());
    }

    /**
     * {@code s} was closed without an answer: the request written on it is met by end of stream or
     * by a reset, never by a response or a timeout.
     */
    private static void assertRefused(Socket s, String request) {
        try {
            TestSupport.write(s.getOutputStream(), request);
            assertEquals(-1, s.getInputStream().read(), "a refused connection is closed, not answered");
        } catch (SocketTimeoutException e) {
            fail("the refused connection was left open", e);
        } catch (IOException e) {
            // reset: closed with the request unread
        }
    }

    @Test
    void rejectIncomingConnectionsClosesTcpConnectionsAsAccepted() throws IOException {
        forwardProxy(overload().action(OverloadAction.REJECT_INCOMING_CONNECTIONS, Trigger.threshold(0.9)).build(),
                UnaryOperator.identity());
        Socket before = open();
        assertEquals(200, RawProxyClient.exchange(before, get("/before")).status());
        pressure(0.9);
        assertRefused(open(), get("/refused"));
        eventually("downstream_cx_overload_reject = 1", () -> listener("downstream_cx_overload_reject") == 1);
        assertEquals(1, originRequests.get(), "the refused connection's request never reached the origin");
        assertEquals(200, RawProxyClient.exchange(before, get("/open")).status(), "open connections go on");

        pressure(0);
        assertEquals(200, RawProxyClient.exchange(open(), get("/after")).status());
        assertEquals(1, listener("downstream_cx_overload_reject"));
        assertEquals(0, listener("downstream_cx_overflow"));
    }

    @Test
    void rejectIncomingConnectionsClosesQuicConnections() throws Exception {
        SelfSignedSslContextSource tls = http3Proxy(
                overload().action(OverloadAction.REJECT_INCOMING_CONNECTIONS, Trigger.threshold(0.9)).build());
        pressure(1);
        ConnectionError refused = refusedQuicConnection(h3Address(), tls);
        assertEquals(ConnectionError.Kind.APPLICATION_CLOSED, refused.kind(), refused.toString());
        assertEquals(0x0107, refused.code(), "closed with H3_EXCESSIVE_LOAD: " + refused);
        eventually("downstream_cx_overload_reject = 1", () -> listener("downstream_cx_overload_reject") == 1);
        pressure(0);
        assertEquals(200, h3(tls).get("/after").status());
        assertEquals(1, originRequests.get());
    }

    /** Connects a QUIC client with ALPN {@code h3} that sends nothing, and returns why the proxy closed it. */
    private static ConnectionError refusedQuicConnection(InetSocketAddress address, SelfSignedSslContextSource tls)
            throws IOException {
        TlsConfig config = TlsConfig.builder().alpnProtocols("h3").serverName("localhost")
                .trustManager(H3TestClient.trusting(tls.getCertificate())).build();
        try (QuicClient client = QuicClient.create(ClientConfig.builder(config).build())) {
            QuicConnection quic;
            try {
                quic = client.connect(address, "localhost", Duration.ofSeconds(10));
            } catch (QuicConnectionException closedDuringHandshake) {
                assertNotNull(closedDuringHandshake.error(), closedDuringHandshake.toString());
                return closedDuringHandshake.error();
            }
            ConnectionError closed = quic.awaitClosed(Duration.ofSeconds(10));
            assertNotNull(closed, "the proxy closed the connection");
            return closed;
        }
    }

    // --- configuration -------------------------------------------------------------------------

    private static HttpProxyServerBootstrap parse(String... args) throws IOException {
        return Launcher.parse(args, new PrintStream(new ByteArrayOutputStream(), true)).bootstrap();
    }

    @Test
    void timerMinimumsComeFromTheBuilderTheFlagsAndProperties(@TempDir Path dir) throws IOException {
        OverloadManager defaults = overload().action(OverloadAction.REDUCE_TIMEOUTS, Trigger.threshold(0.9)).build();
        for (Timer t : Timer.values()) {
            assertEquals(TimerMinimum.of(OverloadManager.DEFAULT_TIMER_MINIMUM), defaults.timerMinimum(t), t.shortName());
        }
        assertEquals(Timer.IDLE_CONNECTION, Timer.parse("HTTP_DOWNSTREAM_CONNECTION_IDLE"));
        assertEquals(Timer.STREAM_IDLE, Timer.parse("stream-idle"));
        assertEquals(Timer.REQUEST_HEAD, Timer.parse("REQUEST_HEAD"));
        assertEquals(TimerMinimum.ofShare(0.1), TimerMinimum.parse("10%"));
        assertEquals(TimerMinimum.of(Duration.ofMillis(1500)), TimerMinimum.parse("1500ms"));
        assertEquals("1500ms", TimerMinimum.parse("1500").toString());
        assertEquals("12.5%", TimerMinimum.parse("12.5%").toString());
        for (String bad : List.of("0", "-1", "0%", "101%", "lots", "")) {
            assertThrows(IllegalArgumentException.class, () -> TimerMinimum.parse(bad), bad);
        }
        assertThrows(IllegalArgumentException.class, () -> Timer.parse("connect"));
        assertThrows(IllegalArgumentException.class, () -> overload().timerMinimum("idle_connection"));

        Path props = dir.resolve("overload.properties");
        Files.writeString(props, """
                overload.heap_max=1g
                overload.action.reduce_timeouts=0.8:0.95
                overload.timer_minimum.idle_connection=5000
                overload.timer_minimum.stream_idle=25%
                """);
        OverloadManager fromFile = parse("--config", props.toString()).getOverloadManager();
        assertEquals(TimerMinimum.of(Duration.ofSeconds(5)), fromFile.timerMinimum(Timer.IDLE_CONNECTION));
        assertEquals(TimerMinimum.ofShare(0.25), fromFile.timerMinimum(Timer.STREAM_IDLE));
        assertEquals(TimerMinimum.of(OverloadManager.DEFAULT_TIMER_MINIMUM), fromFile.timerMinimum(Timer.REQUEST_HEAD));

        OverloadManager withFlags = parse("--config", props.toString(), "--overload-timer-minimum", "request_head=750",
                "--overload-timer-minimum", "idle_connection=10%").getOverloadManager();
        assertEquals(TimerMinimum.ofShare(0.1), withFlags.timerMinimum(Timer.IDLE_CONNECTION), "a flag replaces the file's");
        assertEquals(TimerMinimum.ofShare(0.25), withFlags.timerMinimum(Timer.STREAM_IDLE), "the file's others stay");
        assertEquals(TimerMinimum.of(Duration.ofMillis(750)), withFlags.timerMinimum(Timer.REQUEST_HEAD));
        assertEquals(withFlags.timerMinimums(), withFlags.toBuilder().build().timerMinimums(), "toBuilder keeps them");

        Map<String, Object> dump = OverloadProbe.create(withFlags, 0, () -> 0, 1L << 30, StatsRegistry.create()).configDump();
        assertEquals(Map.of("idle_connection", "10%", "request_head", "750ms", "stream_idle", "25%"),
                dump.get("timer_minimums"));
        assertFalse(OverloadProbe.create(overload().action(OverloadAction.STOP_ACCEPTING_REQUESTS, Trigger.threshold(1))
                .build(), 0, () -> 0, -1, StatsRegistry.create()).configDump().containsKey("timer_minimums"),
                "only with reduce_timeouts");

        assertThrows(IllegalArgumentException.class, () -> parse("--overload-heap-max", "1g",
                "--overload-timer-minimum", "stream_idle=0"));
        Files.writeString(props, "overload.heap_max=1g\noverload.timer_minimum.idle_connection=soon\n");
        assertThrows(IllegalArgumentException.class, () -> parse("--config", props.toString()));
    }

    @Test
    void aStartedHttp2ConnectionKeepsStreamsItAcceptedWhileKeepaliveIsDisabled() throws IOException {
        // Negative control: below the threshold an HTTP/2 connection carries many streams, no GOAWAY.
        forwardProxy(overload().action(OverloadAction.DISABLE_HTTP_KEEPALIVE, Trigger.threshold(0.8)).build(),
                UnaryOperator.identity());
        pressure(Math.nextDown(0.8));
        try (H2TestClient c = H2TestClient.cleartext(proxy.getListenAddress(), target()).handshake()) {
            for (int id = 1; id <= 9; id += 2) {
                c.get(id, "/s" + id);
                assertEquals("200", status(c.response(id)));
            }
        }
        assertEquals(0, http("downstream_cx_overload_disable_keepalive"));
        assertEquals(5, originRequests.get());
    }

    // --- scaled actions in the data path, the health check --------------------------------------

    /**
     * Runs {@code attempt}, which says whether the action acted on it, until the action has both
     * acted and not, at most 40 times. At a scale of 0.5, 40 alike have a chance of 2 / 2^40.
     */
    private static void actsOnSomeAndNotOthers(String what, Callable<Boolean> attempt) throws Exception {
        boolean acted = false;
        boolean spared = false;
        for (int i = 0; i < 40 && !(acted && spared); i++) {
            if (attempt.call()) {
                acted = true;
            } else {
                spared = true;
            }
        }
        assertTrue(acted, what + ": never acted at scale 0.5");
        assertTrue(spared, what + ": acted every time at scale 0.5, as if saturated");
    }

    @Test
    void aScaledStopAcceptingRequestsRefusesSomeRequestsAndServesTheOthers() throws IOException {
        forwardProxy(overload().action(OverloadAction.STOP_ACCEPTING_REQUESTS, Trigger.scaled(0.5, 1)).build(),
                UnaryOperator.identity());
        pressure(0.75);
        assertEquals(0.5, OverloadProbe.scale(proxy, OverloadAction.STOP_ACCEPTING_REQUESTS), 1e-12);
        Socket s = open();
        int refused = 0;
        int served = 0;
        for (int i = 0; i < 40; i++) {
            int status = RawProxyClient.exchange(s, get("/r" + i)).status();
            if (status == 503) {
                refused++;
            } else {
                assertEquals(200, status);
                served++;
            }
        }
        // All 40 alike at scale 0.5: a chance of 2 / 2^40.
        assertTrue(refused > 0, "none of 40 refused at scale 0.5");
        assertTrue(served > 0, "all 40 refused at scale 0.5, as if saturated");
        assertEquals(refused, http("downstream_rq_overload_close"));
        assertEquals(served, originRequests.get());
    }

    @Test
    void aScaledDisableHttpKeepaliveClosesSomeHttp1AndHttp2ConnectionsAndKeepsTheOthers() throws Exception {
        forwardProxy(overload().action(OverloadAction.DISABLE_HTTP_KEEPALIVE, Trigger.scaled(0.5, 1)).build(),
                UnaryOperator.identity());
        pressure(0.75);
        assertEquals(0.5, OverloadProbe.scale(proxy, OverloadAction.DISABLE_HTTP_KEEPALIVE), 1e-12);
        actsOnSomeAndNotOthers("HTTP/1", () -> {
            long before = http("downstream_cx_overload_disable_keepalive");
            try (Socket s = RawProxyClient.open(proxy.getListenAddress())) {
                RawProxyClient.Response r = RawProxyClient.exchange(s, get("/h1"));
                assertEquals(200, r.status());
                boolean acted = http("downstream_cx_overload_disable_keepalive") > before;
                assertEquals(acted, "close".equals(r.header("connection")), "Connection: close when it acted");
                return acted;
            }
        });
        actsOnSomeAndNotOthers("HTTP/2", () -> {
            long before = http("downstream_cx_overload_disable_keepalive");
            try (H2TestClient c = H2TestClient.cleartext(proxy.getListenAddress(), target()).handshake()) {
                c.get(1, "/h2");
                assertEquals("200", status(c.response(1)));
            }
            return http("downstream_cx_overload_disable_keepalive") > before;
        });
    }

    @Test
    void aScaledDisableHttpKeepaliveClosesSomeHttp3ConnectionsAndKeepsTheOthers() throws Exception {
        SelfSignedSslContextSource tls = http3Proxy(
                overload().action(OverloadAction.DISABLE_HTTP_KEEPALIVE, Trigger.scaled(0.5, 1)).build());
        pressure(0.75);
        actsOnSomeAndNotOthers("HTTP/3", () -> {
            long before = http("downstream_cx_overload_disable_keepalive");
            H3TestClient c = H3TestClient.connect(h3Address(), "localhost", tls.getCertificate());
            try {
                assertEquals(200, c.get("/h3").status());
            } finally {
                c.close();
            }
            return http("downstream_cx_overload_disable_keepalive") > before;
        });
    }

    @Test
    void stopAcceptingRequestsRefusesAHealthCheckBeforeTheHealthCheckAnswers() throws IOException {
        forwardProxy(overload().action(OverloadAction.STOP_ACCEPTING_REQUESTS, Trigger.threshold(0.9)).build(),
                b -> b.withHealthCheckPath("/healthz", false));
        Socket s = open();
        String check = "GET /healthz HTTP/1.1\r\nHost: proxy\r\n\r\n";
        assertEquals(200, RawProxyClient.exchange(s, check).status(), "the health check answers below the threshold");
        pressure(1);
        RawProxyClient.Response refused = RawProxyClient.exchange(s, check);
        assertEquals(503, refused.status());
        assertNull(refused.header("x-envoy-immediate-health-check-fail"), "refused before the health check, not by it");
        FlowRecord r = flows.await("the 503's record", x -> x.responseCode() == 503);
        assertTrue(r.responseFlags().contains(ResponseFlag.OVERLOAD_MANAGER), r.responseFlags().toString());
        assertEquals("overload", r.responseCodeDetails());
        assertEquals(1, http("downstream_rq_overload_close"));
        assertEquals(0, originRequests.get());
    }

    // --- reduce_timeouts leaves tunnels alone ----------------------------------------------------

    private static final CertificateAuthority CA = CertificateAuthority.generate("Overload Actions Test CA");

    private static CertificateAuthorityMitmManager mitm() {
        return new CertificateAuthorityMitmManager(CA, CA.clientContext());
    }

    /**
     * The HTTP/1 session inside an intercepted {@code CONNECT}, over {@code tunnelIn} and {@code
     * out}: a request, then 2 s idle (ten times the reduced stream idle timeout, well within the
     * 30 s idle timeout) after which the session is still open, then a second request on it.
     */
    private void assertTheSessionInsideOutlivesTheReducedStreamIdleTimeout(InputStream tunnelIn, OutputStream out)
            throws Exception {
        PushbackInputStream in = new PushbackInputStream(tunnelIn);
        String host = "Host: " + target() + "\r\n";
        TestSupport.write(out, "GET /inside HTTP/1.1\r\n" + host + "\r\n");
        RawProxyClient.Response first = RawProxyClient.read(in, false);
        assertEquals(200, first.status());
        assertEquals("done /inside", first.body());
        try (ExecutorService pool = Executors.newVirtualThreadPerTaskExecutor()) {
            Future<Integer> next = pool.submit(() -> in.read());
            try {
                int b = next.get(2, TimeUnit.SECONDS);
                fail("the session inside ended after less than 2 s idle (read " + b + ")");
            } catch (TimeoutException stillOpen) {
                // the session keeps its 30 s idle timeout
            }
            TestSupport.write(out, "GET /again HTTP/1.1\r\n" + host + "Connection: close\r\n\r\n");
            int b = next.get(10, TimeUnit.SECONDS);
            assertTrue(b >= 0, "the session inside ended");
            in.unread(b);
        }
        RawProxyClient.Response second = RawProxyClient.read(in, false);
        assertEquals(200, second.status());
        assertEquals("done /again", second.body());
        assertEquals(2, originRequests.get());
    }

    @Test
    void theSessionInsideAnInterceptedHttp2ConnectKeepsItsIdleTimeoutUnderReduceTimeouts() throws Exception {
        forwardProxy(overload().action(OverloadAction.REDUCE_TIMEOUTS, Trigger.threshold(0.9))
                .timerMinimum(Timer.STREAM_IDLE, Duration.ofMillis(200)).build(),
                b -> b.withManInTheMiddle(mitm()));
        pressure(1);
        assertEquals(200, OverloadProbe.streamIdleTimeoutMillis(proxy, 2), "a request body's wait is reduced");
        H2StreamClient client = H2StreamClient.cleartext(proxy.getListenAddress(), target());
        closing.add(client);
        H2StreamClient.Stream tunnel = client.open(H2StreamClient.connect(target()), false);
        assertEquals(200, tunnel.status());
        assertTheSessionInsideOutlivesTheReducedStreamIdleTimeout(tunnel.in(), tunnel.out());
    }

    @Test
    void theSessionInsideAnInterceptedHttp3ConnectKeepsItsIdleTimeoutUnderReduceTimeouts() throws Exception {
        startOrigin();
        SelfSignedSslContextSource tls = new SelfSignedSslContextSource();
        proxy = TestBootstrap.bootstrap().withPort(0).withMetrics(true).withSslContextSource(tls).withHttp3(true)
                .withIdleConnectionTimeout(Duration.ofSeconds(30)).withManInTheMiddle(mitm()).plusActivityTracker(flows)
                .withOverloadManager(overload().action(OverloadAction.REDUCE_TIMEOUTS, Trigger.threshold(0.9))
                        .timerMinimum(Timer.STREAM_IDLE, Duration.ofMillis(200)).build())
                .start();
        pressure(1);
        assertEquals(200, OverloadProbe.streamIdleTimeoutMillis(proxy, 3), "a request body's wait is reduced");
        H3TestClient.Tunnel tunnel = h3(tls).open(H3TestClient.connect(target()));
        assertEquals(200, tunnel.status);
        assertTheSessionInsideOutlivesTheReducedStreamIdleTimeout(tunnel.in(), tunnel.out());
    }

    @Test
    void aShareMinimumPrintsAsThePercentageConfigured() {
        // As doubles, 7 / 100 * 100 is 7.000000000000001 and 29 / 100 * 100 is 28.999999999999996.
        List<String> specs = new ArrayList<>();
        for (int p = 1; p <= 100; p++) specs.add(String.valueOf(p));
        specs.addAll(List.of("0.5", "12.5", "33.3", "7.25", "99.9", "0.01"));
        for (String spec : specs) {
            TimerMinimum m = TimerMinimum.parse(spec + "%");
            assertEquals(spec + "%", m.toString());
            assertEquals(m, TimerMinimum.parse(m.toString()), "parses back to itself: " + spec);
        }
        assertEquals("10%", TimerMinimum.ofShare(0.1).toString());
        assertEquals(1.0 / 3, TimerMinimum.parse(TimerMinimum.ofShare(1.0 / 3).toString()).share(), 1e-15);
        OverloadManager manager = overload().action(OverloadAction.REDUCE_TIMEOUTS, Trigger.threshold(0.9))
                .timerMinimum(Timer.STREAM_IDLE, TimerMinimum.parse("29%"))
                .timerMinimum(Timer.IDLE_CONNECTION, TimerMinimum.parse("7%")).build();
        Map<String, Object> dump = OverloadProbe.create(manager, 0, () -> 0, 1L << 30, StatsRegistry.create()).configDump();
        assertEquals(Map.of("idle_connection", "7%", "request_head", "2000ms", "stream_idle", "29%"),
                dump.get("timer_minimums"));
        assertTrue(manager.toString().contains("29%") && manager.toString().contains("7%"), manager.toString());
        assertFalse(manager.toString().contains("0000000"), manager.toString());
    }
}

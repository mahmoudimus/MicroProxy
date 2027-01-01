package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.sun.net.httpserver.HttpServer;
import io.github.mahmoudimus.http3.HeaderField;
import io.github.mahmoudimus.http3.Http3FrameWriter;
import io.github.mahmoudimus.quic.QuicStream;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.microproxy.http.HttpRequest;
import org.microproxy.stats.Counter;
import org.microproxy.tls.SelfSignedSslContextSource;

/**
 * {@code stream_idle_timeout} (Envoy's): an HTTP/2 or HTTP/3 stream whose client sends nothing of
 * its request body for that long is answered {@code 408} with the response flag {@code SI},
 * counting {@code downstream_rq_idle_timeout}, while the connection's other streams go on; a
 * request's filters may choose a shorter one. Tunnels are not under it (an intercepted one:
 * {@link InterceptedStreamTimeoutTest}).
 */
class StreamIdleTimeoutTest {

    private static final Duration IDLE = Duration.ofMillis(500);

    private final RecordedFlows flows = new RecordedFlows();
    private final List<AutoCloseable> closing = new ArrayList<>();
    private HttpProxyServer proxy;
    private HttpServer origin;

    @AfterEach
    void tearDown() throws Exception {
        if (proxy != null) proxy.abort();
        for (AutoCloseable c : closing.reversed()) c.close();
    }

    private String upstream() {
        origin = TestSupport.origin(TestSupport.echo());
        closing.add(() -> origin.stop(0));
        return "127.0.0.1:" + origin.getAddress().getPort();
    }

    /** A reverse proxy to the echo origin, serving h2c, with a long idle connection timeout. */
    private HttpProxyServerBootstrap h2c(String upstream) {
        return TestBootstrap.bootstrap().withPort(0).withMetrics(true).plusActivityTracker(flows)
                .withIdleConnectionTimeout(Duration.ofSeconds(30)).withReverseProxy("http://" + upstream)
                .withHttp2Cleartext(true);
    }

    private H2StreamClient h2Client(String upstream) throws IOException {
        H2StreamClient client = H2StreamClient.cleartext(proxy.getListenAddress(), upstream);
        closing.add(client);
        return client;
    }

    private long counter(String name) {
        return ((Counter) proxy.getStats().get("http.MicroProxy." + name)).value();
    }

    private static long millisSince(long started) {
        return TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started);
    }

    /** Sends {@code body} a byte at a time, {@code gapMillis} apart, on another thread. */
    private static CompletableFuture<Void> trickle(OutputStream out, String body, long gapMillis) {
        return CompletableFuture.runAsync(() -> {
            try {
                for (byte b : body.getBytes(StandardCharsets.US_ASCII)) {
                    Thread.sleep(gapMillis);
                    out.write(b);
                    out.flush();
                }
            } catch (IOException | InterruptedException e) {
                throw new RuntimeException(e);
            }
        }, r -> Thread.ofVirtual().start(r));
    }

    private void assertIdleTimedOut(FlowRecord.Kind kind) {
        FlowRecord r = flows.await("a 408 record", x -> x.responseCode() == 408);
        assertEquals(kind, r.kind());
        assertTrue(r.responseFlags().contains(ResponseFlag.STREAM_IDLE_TIMEOUT), r.responseFlags().toString());
        assertEquals("stream_idle_timeout", r.responseCodeDetails());
        assertEquals(1, counter("downstream_rq_idle_timeout"));
        assertEquals(0, counter("downstream_rq_timeout"));
    }

    @Test
    void anHttp2StreamThatStallsGets408WithSiWhileAnotherKeepsSending() throws Exception {
        String upstream = upstream();
        proxy = h2c(upstream).withStreamIdleTimeout(IDLE).start();
        H2StreamClient client = h2Client(upstream);
        long started = System.nanoTime();
        H2StreamClient.Stream stalled = client.open(client.request("POST", "/stalled", "content-length", "10"), false);
        stalled.out().write("ab".getBytes(StandardCharsets.US_ASCII));
        // Its sibling sends for longer than the idle timeout, never idle that long.
        H2StreamClient.Stream busy = client.open(client.request("POST", "/busy", "content-length", "8"), false);
        CompletableFuture<Void> sending = trickle(busy.out(), "0123456", IDLE.toMillis() / 4);

        assertEquals(408, stalled.status());
        long elapsed = millisSince(started);
        assertTrue(elapsed >= IDLE.toMillis() - 50 && elapsed < 10_000, "408 after " + elapsed + " ms");
        sending.get(10, TimeUnit.SECONDS);
        busy.end(new byte[] {'7'});
        assertEquals(200, busy.status());
        assertTrue(busy.text().endsWith("\n\n01234567"));
        assertIdleTimedOut(FlowRecord.Kind.HTTP2);
    }

    @Test
    void anHttp2BodyReadForARetryPolicyThatStallsGets408WithSi() throws Exception {
        // With a retry policy, the body of an idempotent request is read before it goes on, to be
        // sent again if need be: that read ends at the stream idle timeout as any other does.
        String upstream = upstream();
        proxy = h2c(upstream).withStreamIdleTimeout(IDLE)
                .withRetryPolicy(RetryPolicy.builder().retryOn(RetryPolicy.RetryOn.CONNECT_FAILURE).build()).start();
        H2StreamClient client = h2Client(upstream);
        long started = System.nanoTime();
        H2StreamClient.Stream stalled = client.open(client.request("PUT", "/stalled", "content-length", "10"), false);
        stalled.out().write("ab".getBytes(StandardCharsets.US_ASCII));
        assertEquals(408, stalled.status());
        long elapsed = millisSince(started);
        assertTrue(elapsed >= IDLE.toMillis() - 50 && elapsed < 10_000, "408 after " + elapsed + " ms");
        assertIdleTimedOut(FlowRecord.Kind.HTTP2);
        // The connection goes on.
        assertEquals(200, client.open(client.request("GET", "/after"), true).status());
    }

    @Test
    void anHttp2BodySendingAByteEveryThirdOfTheTimeoutSurvives() throws Exception {
        String upstream = upstream();
        proxy = h2c(upstream).withStreamIdleTimeout(IDLE).start();
        H2StreamClient client = h2Client(upstream);
        H2StreamClient.Stream slow = client.open(client.request("POST", "/slow", "content-length", "6"), false);
        long started = System.nanoTime();
        trickle(slow.out(), "abcde", IDLE.toMillis() / 3).get(10, TimeUnit.SECONDS);
        assertTrue(millisSince(started) > IDLE.toMillis(), "the body took longer than the idle timeout");
        slow.end(new byte[] {'f'});
        assertEquals(200, slow.status());
        assertTrue(slow.text().endsWith("\n\nabcdef"));
        assertEquals(0, counter("downstream_rq_idle_timeout"));
    }

    @Test
    void theFiltersShorterStreamIdleTimeoutFiresFirst() throws Exception {
        String upstream = upstream();
        Duration chosen = Duration.ofMillis(300);
        proxy = h2c(upstream).withStreamIdleTimeout(Duration.ofSeconds(30))
                .withFiltersSource(new HttpFiltersSourceAdapter() {
                    @Override
                    public HttpFilters filterRequest(HttpRequest originalRequest, FlowContext ctx) {
                        return new HttpFiltersAdapter(originalRequest) {
                            @Override
                            public Duration streamIdleTimeout() {
                                return chosen;
                            }
                        };
                    }
                }).start();
        H2StreamClient client = h2Client(upstream);
        long started = System.nanoTime();
        H2StreamClient.Stream stalled = client.open(client.request("POST", "/stalled", "content-length", "10"), false);
        stalled.out().write("ab".getBytes(StandardCharsets.US_ASCII));
        assertEquals(408, stalled.status());
        long elapsed = millisSince(started);
        assertTrue(elapsed >= chosen.toMillis() - 50 && elapsed < 10_000, "408 after " + elapsed + " ms");
        assertIdleTimedOut(FlowRecord.Kind.HTTP2);
    }

    @Test
    void anHttp3StreamThatStallsGets408WithSiWhileAnotherKeepsSending() throws Exception {
        String upstream = upstream();
        SelfSignedSslContextSource tls = new SelfSignedSslContextSource();
        proxy = TestBootstrap.bootstrap().withPort(0).withMetrics(true).plusActivityTracker(flows)
                .withIdleConnectionTimeout(Duration.ofSeconds(30)).withReverseProxy("http://" + upstream)
                .withSslContextSource(tls).withHttp3(true).withStreamIdleTimeout(IDLE).start();
        H3TestClient client = H3TestClient.connect(
                new InetSocketAddress(TestSupport.LOOPBACK, proxy.getListenAddress().getPort()), "localhost",
                tls.getCertificate());
        closing.add(client);
        long started = System.nanoTime();
        QuicStream stalled = client.send(client.head("POST", "/stalled",
                List.of(new HeaderField("content-length", "10"))), false);
        Http3FrameWriter stalledBody = new Http3FrameWriter(stalled.getOutputStream());
        stalledBody.writeData("ab".getBytes(StandardCharsets.US_ASCII), 0, 2);
        stalledBody.flush();
        QuicStream busy = client.send(client.head("POST", "/busy", List.of(new HeaderField("content-length", "8"))),
                false);
        Http3FrameWriter busyBody = new Http3FrameWriter(busy.getOutputStream());
        CompletableFuture<Void> sending = trickle(new OutputStream() {
            @Override
            public void write(int b) throws IOException {
                busyBody.writeData(new byte[] {(byte) b}, 0, 1);
                busyBody.flush();
            }
        }, "01234567", IDLE.toMillis() / 4);

        assertEquals(408, client.readResponse(stalled).status());
        long elapsed = millisSince(started);
        assertTrue(elapsed >= IDLE.toMillis() - 50 && elapsed < 10_000, "408 after " + elapsed + " ms");
        sending.get(10, TimeUnit.SECONDS);
        H3TestClient.end(busy);
        H3TestClient.Response done = client.readResponse(busy);
        assertEquals(200, done.status());
        assertTrue(done.text().endsWith("\n\n01234567"), done.text());
        assertIdleTimedOut(FlowRecord.Kind.HTTP3);
    }

    @Test
    void aConnectStreamKeepsTheIdleConnectionTimeoutNotTheStreamIdleTimeout() throws Exception {
        TestSupport.RawServer echo = TestSupport.rawServer(s -> s.getInputStream().transferTo(s.getOutputStream()));
        closing.add(echo);
        Duration streamIdle = Duration.ofMillis(200);
        proxy = TestBootstrap.bootstrap().withPort(0).withMetrics(true).plusActivityTracker(flows)
                .withIdleConnectionTimeout(Duration.ofSeconds(30)).withHttp2Cleartext(true)
                .withStreamIdleTimeout(streamIdle).start();
        H2StreamClient client = h2Client("unused:1");
        H2StreamClient.Stream tunnel = client.open(H2StreamClient.connect("127.0.0.1:" + echo.port()), false);
        assertEquals(200, tunnel.status());
        tunnel.out().write("one".getBytes(StandardCharsets.US_ASCII));
        assertEquals("one", new String(tunnel.in().readNBytes(3), StandardCharsets.US_ASCII));
        // Idle both ways for many stream idle timeouts: the tunnel goes on.
        Thread.sleep(streamIdle.toMillis() * 5);
        tunnel.out().write("two".getBytes(StandardCharsets.US_ASCII));
        assertEquals("two", new String(tunnel.in().readNBytes(3), StandardCharsets.US_ASCII));
        tunnel.end();
        assertEquals("", tunnel.text());
        assertEquals(0, counter("downstream_rq_idle_timeout"));
    }
}

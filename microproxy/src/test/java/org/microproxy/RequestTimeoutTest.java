package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.sun.net.httpserver.HttpServer;
import io.github.mahmoudimus.http3.HeaderField;
import io.github.mahmoudimus.http3.Http3FrameWriter;
import io.github.mahmoudimus.quic.QuicStream;
import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.microproxy.http.WebSocketFrame;
import org.microproxy.stats.Counter;
import org.microproxy.tls.SelfSignedSslContextSource;

/**
 * {@code request_timeout} (Envoy's): a whole request, head and body, that does not arrive in time
 * is answered {@code 408} with the details {@code request_overall_timeout}, counting {@code
 * downstream_rq_timeout}, on HTTP/1, HTTP/2 (the stream's own exchange thread, and the request body
 * pump of a full-duplex exchange) and HTTP/3, while the connection's other streams go on. As in
 * Envoy, it ends once the response starts, and tunnels ({@code CONNECT}, WebSockets) are not
 * under it.
 */
class RequestTimeoutTest {

    private static final Duration TIMEOUT = Duration.ofMillis(500);

    private final RecordedFlows flows = new RecordedFlows();
    private final List<AutoCloseable> closing = new ArrayList<>();
    private HttpProxyServer proxy;

    @AfterEach
    void tearDown() throws Exception {
        if (proxy != null) proxy.abort();
        for (AutoCloseable c : closing.reversed()) c.close();
    }

    private HttpServer echoOrigin() {
        HttpServer origin = TestSupport.origin(TestSupport.echo());
        closing.add(() -> origin.stop(0));
        return origin;
    }

    private HttpProxyServerBootstrap bootstrap() {
        return TestBootstrap.bootstrap().withPort(0).withMetrics(true).plusActivityTracker(flows)
                .withIdleConnectionTimeout(Duration.ofSeconds(30));
    }

    private long counter(String name) {
        return ((Counter) proxy.getStats().get("http.MicroProxy." + name)).value();
    }

    private FlowRecord awaitStatus(int status) {
        return flows.await("a " + status + " record", r -> r.responseCode() == status);
    }

    private Socket connect() throws IOException {
        Socket client = new Socket(proxy.getListenAddress().getAddress(), proxy.getListenAddress().getPort());
        client.setSoTimeout(10_000);
        closing.add(client);
        return client;
    }

    private static String statusLine(Socket client) throws IOException {
        return new BufferedReader(new InputStreamReader(client.getInputStream(), StandardCharsets.ISO_8859_1)).readLine();
    }

    private static String post(HttpServer origin, int length) {
        String target = "127.0.0.1:" + origin.getAddress().getPort();
        return "POST http://" + target + "/echo HTTP/1.1\r\nHost: " + target + "\r\nContent-Length: " + length
                + "\r\nConnection: close\r\n\r\n";
    }

    private static long millisSince(long started) {
        return TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started);
    }

    // ---------------------------------------------------------------------------------------
    // HTTP/1

    @Test
    void anHttp1BodyThatStallsIsAnswered408AtTheRequestTimeout() throws Exception {
        HttpServer origin = echoOrigin();
        proxy = bootstrap().withRequestTimeout(TIMEOUT).start();
        Socket client = connect();
        long started = System.nanoTime();
        TestSupport.write(client.getOutputStream(), post(origin, 10) + "ab");
        assertEquals("HTTP/1.1 408 Request Timeout", statusLine(client));
        long elapsed = millisSince(started);
        assertTrue(elapsed >= TIMEOUT.toMillis() - 50 && elapsed < 10_000, "408 after " + elapsed + " ms");
        FlowRecord r = awaitStatus(408);
        assertEquals("request_overall_timeout", r.responseCodeDetails());
        assertTrue(r.responseFlags().isEmpty(), r.responseFlags().toString());
        assertEquals(1, counter("downstream_rq_timeout"));
        assertEquals(0, counter("downstream_rq_idle_timeout"));
    }

    @Test
    void anHttp1BodyReadForARetryPolicyThatStallsIsStillAnswered408() throws Exception {
        // With a retry policy, the body of an idempotent request is read before it goes on, to be
        // sent again if need be: that read ends at the request_timeout as any other does.
        HttpServer origin = echoOrigin();
        proxy = bootstrap().withRequestTimeout(TIMEOUT)
                .withRetryPolicy(RetryPolicy.builder().retryOn(RetryPolicy.RetryOn.CONNECT_FAILURE).build()).start();
        Socket client = connect();
        long started = System.nanoTime();
        TestSupport.write(client.getOutputStream(), post(origin, 10).replaceFirst("POST", "PUT") + "ab");
        assertEquals("HTTP/1.1 408 Request Timeout", statusLine(client));
        long elapsed = millisSince(started);
        assertTrue(elapsed >= TIMEOUT.toMillis() - 50 && elapsed < 10_000, "408 after " + elapsed + " ms");
        FlowRecord r = awaitStatus(408);
        assertEquals("request_overall_timeout", r.responseCodeDetails());
        assertTrue(r.responseFlags().isEmpty(), r.responseFlags().toString());
        assertEquals(1, counter("downstream_rq_timeout"));
        assertEquals(0, counter("downstream_rq_idle_timeout"));
    }

    @Test
    void anHttp1HeadSlowerThanTheRequestTimeoutGets408BeforeItsOwnLongerDeadline() throws Exception {
        proxy = bootstrap().withRequestTimeout(TIMEOUT).withRequestHeadTimeout(Duration.ofSeconds(30)).start();
        Socket client = connect();
        OutputStream out = client.getOutputStream();
        long started = System.nanoTime();
        TestSupport.write(out, "GET / HTTP/1.1\r\nHost: example.test\r\nX-Slow: ");
        // Bytes keep coming, so no idle timeout fires: only a deadline on the whole head can.
        Thread trickle = Thread.ofVirtual().start(() -> {
            try {
                for (int i = 0; i < 500; i++) {
                    out.write('x');
                    out.flush();
                    Thread.sleep(20);
                }
            } catch (IOException | InterruptedException expectedAfter408) {
                // the proxy closes the connection after its 408
            }
        });
        try {
            assertEquals("HTTP/1.1 408 Request Timeout", statusLine(client));
            long elapsed = millisSince(started);
            assertTrue(elapsed >= TIMEOUT.toMillis() - 50 && elapsed < 10_000, "408 after " + elapsed + " ms");
        } finally {
            trickle.interrupt();
            trickle.join(1_000);
        }
        assertEquals("request_overall_timeout", awaitStatus(408).responseCodeDetails());
        assertEquals(1, counter("downstream_rq_timeout"));
        assertEquals(0, counter("downstream_rq_head_timeout"), "the whole request's deadline came first");
    }

    @Test
    void anHttp1BodyCompletingAtAboutHalfTheTimeoutPasses() throws Exception {
        HttpServer origin = echoOrigin();
        Duration timeout = Duration.ofMillis(1_000);
        proxy = bootstrap().withRequestTimeout(timeout).start();
        Socket client = connect();
        OutputStream out = client.getOutputStream();
        TestSupport.write(out, post(origin, 10) + "01234");
        Thread.sleep(timeout.toMillis() / 2);
        TestSupport.write(out, "56789");
        String response = new String(client.getInputStream().readAllBytes(), StandardCharsets.ISO_8859_1);
        assertTrue(response.startsWith("HTTP/1.1 200 "), response);
        assertTrue(response.endsWith("\n\n0123456789"), response);
        assertEquals(0, counter("downstream_rq_timeout"));
    }

    @Test
    void zeroTheDefaultNeverFiresHoweverSlowlyTheBodyComes() throws Exception {
        HttpServer origin = echoOrigin();
        proxy = bootstrap().start();
        Socket client = connect();
        OutputStream out = client.getOutputStream();
        TestSupport.write(out, post(origin, 10));
        for (int i = 0; i < 10; i++) {
            Thread.sleep(200);
            TestSupport.write(out, Integer.toString(i));
        }
        String response = new String(client.getInputStream().readAllBytes(), StandardCharsets.ISO_8859_1);
        assertTrue(response.startsWith("HTTP/1.1 200 "), response);
        assertTrue(response.endsWith("\n\n0123456789"), response);
        assertEquals(0, counter("downstream_rq_timeout"));
    }

    // ---------------------------------------------------------------------------------------
    // HTTP/2

    @Test
    void anHttp2StreamWhoseBodyStallsGets408WhileASiblingStreamCompletes() throws Exception {
        HttpServer origin = echoOrigin();
        String upstream = "127.0.0.1:" + origin.getAddress().getPort();
        proxy = bootstrap().withReverseProxy("http://" + upstream).withHttp2Cleartext(true).withRequestTimeout(TIMEOUT)
                .start();
        H2StreamClient client = H2StreamClient.cleartext(proxy.getListenAddress(), upstream);
        closing.add(client);
        long started = System.nanoTime();
        H2StreamClient.Stream slow = client.open(client.request("POST", "/slow", "content-length", "10"), false);
        slow.out().write("ab".getBytes(StandardCharsets.US_ASCII));
        H2StreamClient.Stream sibling = client.open(client.request("GET", "/sibling"), true);
        assertEquals(200, sibling.status());
        assertEquals("/sibling", TestSupport.echoedUri(sibling.text()));

        assertEquals(408, slow.status());
        long elapsed = millisSince(started);
        assertTrue(elapsed >= TIMEOUT.toMillis() - 50 && elapsed < 10_000, "408 after " + elapsed + " ms");
        slow.awaitEnd();
        FlowRecord r = awaitStatus(408);
        assertEquals(FlowRecord.Kind.HTTP2, r.kind());
        assertEquals("request_overall_timeout", r.responseCodeDetails());
        assertEquals(1, counter("downstream_rq_timeout"));
        // The connection goes on.
        assertEquals(200, client.open(client.request("GET", "/after"), true).status());
    }

    @Test
    void aFullDuplexHttp2ExchangeWhoseBodyStallsGets408() throws Exception {
        // HTTP/2 both ways and no filter reading the body: the body is relayed by a pump thread of
        // its own, on which the deadline expires.
        H2TestOrigin origin = new H2TestOrigin(Http2UpstreamTest.originContext(), Http2UpstreamTest::echo);
        closing.add(origin);
        proxy = Http2UpstreamTest.mitm().withMetrics(true).plusActivityTracker(flows).withRequestTimeout(TIMEOUT)
                .start();
        H2StreamClient client = H2StreamClient.intercepted(proxy.getListenAddress(), "localhost:" + origin.port(),
                Http2UpstreamTest.proxyCa.clientContext());
        closing.add(client);
        H2StreamClient.Stream slow = client.open(client.request("POST", "/slow", "content-length", "10"), false);
        slow.out().write("ab".getBytes(StandardCharsets.US_ASCII));
        assertEquals(408, slow.status());
        assertEquals("request_overall_timeout", awaitStatus(408).responseCodeDetails());
        assertEquals(1, counter("downstream_rq_timeout"));
        H2StreamClient.Stream next = client.open(client.request("POST", "/next", "content-length", "2"), false);
        next.out().write("ok".getBytes(StandardCharsets.US_ASCII));
        next.end();
        assertEquals(200, next.status());
        assertTrue(next.text().endsWith("\n\nok"));
    }

    @Test
    void aBodyStillStreamingOnceTheResponseStartedIsNotCutOff() throws Exception {
        // gRPC-style: the server answers at once and echoes each piece of the body as it comes;
        // the body goes on for three times request_timeout.
        H2TestOrigin origin = new H2TestOrigin(Http2UpstreamTest.originContext(), s -> {
            s.respond(200, false, "content-type", "text/plain");
            byte[] piece;
            while ((piece = s.read()) != null) s.data(piece, false);
            s.data(new byte[0], true);
        });
        closing.add(origin);
        proxy = Http2UpstreamTest.mitm().withMetrics(true).plusActivityTracker(flows).withRequestTimeout(TIMEOUT)
                .start();
        H2StreamClient client = H2StreamClient.intercepted(proxy.getListenAddress(), "localhost:" + origin.port(),
                Http2UpstreamTest.proxyCa.clientContext());
        closing.add(client);
        H2StreamClient.Stream duplex = client.open(client.request("POST", "/duplex"), false);
        long started = System.nanoTime();
        assertEquals(200, duplex.status());
        for (String piece : List.of("a", "b", "c", "d", "e", "f")) {
            Thread.sleep(TIMEOUT.toMillis() / 2);
            duplex.out().write(piece.getBytes(StandardCharsets.US_ASCII));
            assertEquals(piece, new String(duplex.in().readNBytes(1), StandardCharsets.US_ASCII));
        }
        assertTrue(millisSince(started) > 2 * TIMEOUT.toMillis(), "the body outlasted request_timeout");
        duplex.end();
        assertEquals("", duplex.text());
        assertEquals(0, counter("downstream_rq_timeout"));
    }

    @Test
    void aConnectTunnelIsNotUnderTheRequestTimeout() throws Exception {
        TestSupport.RawServer echo = TestSupport.rawServer(s -> s.getInputStream().transferTo(s.getOutputStream()));
        closing.add(echo);
        proxy = bootstrap().withHttp2Cleartext(true).withRequestTimeout(TIMEOUT).start();
        H2StreamClient client = H2StreamClient.cleartext(proxy.getListenAddress(), "unused:1");
        closing.add(client);
        H2StreamClient.Stream tunnel = client.open(H2StreamClient.connect("127.0.0.1:" + echo.port()), false);
        long started = System.nanoTime();
        assertEquals(200, tunnel.status());
        for (String piece : List.of("a", "b", "c", "d", "e", "f")) {
            Thread.sleep(TIMEOUT.toMillis() / 2);
            tunnel.out().write(piece.getBytes(StandardCharsets.US_ASCII));
            assertEquals(piece, new String(tunnel.in().readNBytes(1), StandardCharsets.US_ASCII));
        }
        assertTrue(millisSince(started) > 2 * TIMEOUT.toMillis(), "the tunnel outlasted request_timeout");
        tunnel.end();
        assertEquals("", tunnel.text());
        assertEquals(0, counter("downstream_rq_timeout"));
    }

    @Test
    void aWebSocketOverHttp2IsNotUnderTheRequestTimeout() throws Exception {
        WebSocketTestSupport.EchoServer server = new WebSocketTestSupport.EchoServer();
        closing.add(server);
        proxy = bootstrap().withHttp2Cleartext(true).withRequestTimeout(TIMEOUT).start();
        H2StreamClient client = H2StreamClient.cleartext(proxy.getListenAddress(), "127.0.0.1:" + server.raw().port());
        closing.add(client);
        H2StreamClient.Stream ws = client.open(client.webSocket("/chat"), false);
        long started = System.nanoTime();
        assertEquals(200, ws.status());
        for (int i = 0; i < 6; i++) {
            Thread.sleep(TIMEOUT.toMillis() / 2);
            WebSocketTestSupport.sendFromClient(ws.out(), WebSocketFrame.text("ping " + i));
            assertEquals("echo:ping " + i, WebSocketTestSupport.readFrame(ws.in()).payloadAsText());
        }
        assertTrue(millisSince(started) > 2 * TIMEOUT.toMillis(), "the WebSocket outlasted request_timeout");
        assertEquals(0, counter("downstream_rq_timeout"));
    }

    // ---------------------------------------------------------------------------------------
    // HTTP/3

    @Test
    void anHttp3StreamWhoseBodyStallsGets408WhileASiblingStreamCompletes() throws Exception {
        HttpServer origin = echoOrigin();
        SelfSignedSslContextSource tls = new SelfSignedSslContextSource();
        proxy = bootstrap().withReverseProxy("http://127.0.0.1:" + origin.getAddress().getPort())
                .withSslContextSource(tls).withHttp3(true).withRequestTimeout(TIMEOUT).start();
        H3TestClient client = H3TestClient.connect(
                new InetSocketAddress(TestSupport.LOOPBACK, proxy.getListenAddress().getPort()), "localhost",
                tls.getCertificate());
        closing.add(client);
        long started = System.nanoTime();
        QuicStream slow = client.send(client.head("POST", "/slow", List.of(new HeaderField("content-length", "10"))),
                false);
        Http3FrameWriter body = new Http3FrameWriter(slow.getOutputStream());
        body.writeData("ab".getBytes(StandardCharsets.US_ASCII), 0, 2);
        body.flush();
        H3TestClient.Response sibling = client.get("/sibling");
        assertEquals(200, sibling.status());

        H3TestClient.Response timedOut = client.readResponse(slow);
        assertEquals(408, timedOut.status());
        long elapsed = millisSince(started);
        assertTrue(elapsed >= TIMEOUT.toMillis() - 50 && elapsed < 10_000, "408 after " + elapsed + " ms");
        FlowRecord r = awaitStatus(408);
        assertEquals(FlowRecord.Kind.HTTP3, r.kind());
        assertEquals("request_overall_timeout", r.responseCodeDetails());
        assertEquals(1, counter("downstream_rq_timeout"));
        assertEquals(200, client.get("/after").status());
    }
}

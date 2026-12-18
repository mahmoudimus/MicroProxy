package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.microproxy.ChainTestSupport.always;
import static org.microproxy.ChainTestSupport.connect;
import static org.microproxy.ChainTestSupport.open;
import static org.microproxy.ChainTestSupport.status;
import static org.microproxy.TestSupport.eventually;
import static org.microproxy.WebSocketTestSupport.readFrame;
import static org.microproxy.WebSocketTestSupport.sendFromClient;

import com.sun.net.httpserver.HttpsServer;
import io.github.mahmoudimus.http3.HeaderField;
import java.io.BufferedInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.microproxy.frames.FrameDirection;
import org.microproxy.frames.Http2Frame;
import org.microproxy.frames.HttpFrame;
import org.microproxy.http.WebSocketFrame;
import org.microproxy.stats.StatsRegistry;
import org.microproxy.stats.TagExtractor;
import org.microproxy.tls.CertificateAuthority;
import org.microproxy.tls.CertificateAuthorityMitmManager;
import org.microproxy.tls.SelfSignedSslContextSource;

/**
 * The upstream connection limits (epic #93): {@code withUpstreamMaxRequestsPerConnection}, {@code
 * withUpstreamMaxConnectionDuration} and {@code withUpstreamDrainTimeout}. A connection to a server
 * past them is retired: HTTP/1.1 connections are closed instead of kept or pooled, HTTP/2 and
 * HTTP/3 connections take no new streams and close once their streams are done, or at the drain
 * timeout. Each origin counts the connections it accepts.
 */
@Timeout(value = 60, unit = TimeUnit.SECONDS)
class UpstreamConnectionLimitsTest {

    static final CertificateAuthority originCa = CertificateAuthority.generate("Upstream Limits Origin CA");
    static final CertificateAuthority proxyCa = CertificateAuthority.generate("Upstream Limits Proxy CA");

    private static final String MAX_REQUESTS = "cluster.direct.upstream_cx_max_requests";
    private static final String MAX_DURATION = "cluster.direct.upstream_cx_max_duration_reached";
    /** The proxy's own TLS, for clients that reach it over HTTP/3. */
    private static final SelfSignedSslContextSource PROXY_TLS = new SelfSignedSslContextSource();

    private HttpProxyServer proxy;
    private final List<AutoCloseable> closeables = new ArrayList<>();

    @AfterEach
    void tearDown() throws Exception {
        if (proxy != null) proxy.abort();
        for (AutoCloseable c : closeables) c.close();
    }

    private static HttpProxyServerBootstrap bootstrap() {
        return TestBootstrap.bootstrap().withPort(0).withMetrics(true);
    }

    private StatsRegistry stats() {
        return proxy.getStats();
    }

    private long stat(String name) {
        return MetricsAssertions.value(stats(), name);
    }

    /**
     * Waits for a stat: an HTTP/1.1 connection is retired after its response has reached the
     * client, so the client can see the response before the proxy has counted it.
     */
    private void awaitStat(String name, long expected) {
        MetricsAssertions.awaitValue(stats(), name, expected);
    }

    // ---------------------------------------------------------------------------------------
    // HTTP/1.1
    // ---------------------------------------------------------------------------------------

    /**
     * An HTTP/1.1 origin that keeps connections open, numbers them from 1 as it accepts them, and
     * answers each request with the number of the connection it came on.
     */
    private static final class CountingOrigin implements AutoCloseable {
        final AtomicInteger accepted = new AtomicInteger();
        final AtomicInteger closed = new AtomicInteger();
        /** Counted down as a request for {@code /hold} arrives, whose answer waits for {@link #release}. */
        final CountDownLatch held = new CountDownLatch(1);
        final CountDownLatch release = new CountDownLatch(1);
        private final TestSupport.RawServer server;

        CountingOrigin() {
            server = TestSupport.rawServer(this::serve);
        }

        private void serve(Socket s) throws IOException {
            int number = accepted.incrementAndGet();
            try {
                InputStream in = new BufferedInputStream(s.getInputStream());
                OutputStream out = s.getOutputStream();
                while (true) {
                    String head = TestSupport.readUntil(in, "\r\n\r\n");
                    if (!head.endsWith("\r\n\r\n")) return;
                    if (head.startsWith("GET /hold ")) {
                        held.countDown();
                        try {
                            if (!release.await(30, TimeUnit.SECONDS)) return;
                        } catch (InterruptedException e) {
                            return;
                        }
                    }
                    String body = Integer.toString(number);
                    TestSupport.write(out, "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: "
                            + body.length() + "\r\n\r\n" + body);
                }
            } finally {
                closed.incrementAndGet();
            }
        }

        String url(String path) {
            return "http://127.0.0.1:" + server.port() + path;
        }

        @Override
        public void close() throws IOException {
            release.countDown();
            server.close();
        }
    }

    /** One client connection to the proxy, sending requests one after the other. */
    private final class Client implements AutoCloseable {
        private final Socket socket;
        private final InputStream in;

        Client() throws IOException {
            socket = new Socket(proxy.getListenAddress().getAddress(), proxy.getListenAddress().getPort());
            socket.setSoTimeout(20_000);
            in = new BufferedInputStream(socket.getInputStream());
        }

        /** Sends a GET for {@code url} (absolute-form) and returns the response body; fails unless it is a 200. */
        String get(String url) throws IOException {
            URI uri = URI.create(url);
            TestSupport.write(socket.getOutputStream(), "GET " + url + " HTTP/1.1\r\nHost: " + uri.getAuthority()
                    + "\r\n\r\n");
            String head = TestSupport.readUntil(in, "\r\n\r\n");
            assertTrue(head.startsWith("HTTP/1.1 200 "), head);
            int length = -1;
            for (String line : head.split("\r\n")) {
                if (line.toLowerCase().startsWith("content-length:")) length = Integer.parseInt(line.substring(15).strip());
            }
            assertTrue(length >= 0, head);
            return new String(in.readNBytes(length), StandardCharsets.US_ASCII);
        }

        @Override
        public void close() throws IOException {
            socket.close();
        }
    }

    private CountingOrigin countingOrigin() {
        CountingOrigin origin = new CountingOrigin();
        closeables.add(origin);
        return origin;
    }

    /** The origin connection each of {@code n} requests on one client connection came on. */
    private List<String> sequentialOnOneClient(CountingOrigin origin, int n) throws IOException {
        List<String> served = new ArrayList<>();
        try (Client client = new Client()) {
            for (int i = 0; i < n; i++) served.add(client.get(origin.url("/r" + i)));
        }
        return served;
    }

    @Test
    void aConnectionIsRetiredAfterItsMaxRequests() throws Exception {
        CountingOrigin origin = countingOrigin();
        proxy = bootstrap().withUpstreamMaxRequestsPerConnection(2).start();

        assertEquals(List.of("1", "1", "2", "2", "3"), sequentialOnOneClient(origin, 5));
        assertEquals(3, origin.accepted.get());
        // Each connection that carried its two requests was closed, the third kept for more.
        awaitStat(MAX_REQUESTS, 2);
        eventually("the two retired connections closed", () -> origin.closed.get() >= 2);
        assertEquals(0, stat(MAX_DURATION));
    }

    @Test
    void oneRequestPerConnectionAtTheEdge() throws Exception {
        CountingOrigin origin = countingOrigin();
        proxy = bootstrap().withUpstreamMaxRequestsPerConnection(1).start();

        assertEquals(List.of("1", "2", "3", "4", "5"), sequentialOnOneClient(origin, 5));
        assertEquals(5, origin.accepted.get());
        awaitStat(MAX_REQUESTS, 5);
    }

    @Test
    void withoutLimitsOneConnectionCarriesEveryRequest() throws Exception {
        CountingOrigin origin = countingOrigin();
        proxy = bootstrap().start();

        assertEquals(List.of("1", "1", "1", "1", "1"), sequentialOnOneClient(origin, 5));
        assertEquals(1, origin.accepted.get());
        assertEquals(0, stat(MAX_REQUESTS));
        assertEquals(0, stat(MAX_DURATION));
    }

    @Test
    void aPooledConnectionIsRetiredAfterItsMaxRequests() throws Exception {
        CountingOrigin origin = countingOrigin();
        proxy = bootstrap().withSharedServerConnectionPool(true).withUpstreamMaxRequestsPerConnection(2).start();

        List<String> served = new ArrayList<>();
        for (int i = 0; i < 5; i++) {
            // A client connection of its own each time: only the pool shares server connections.
            try (Client client = new Client()) {
                served.add(client.get(origin.url("/p" + i)));
            }
            // The server connection goes back to the pool when the proxy sees this client close;
            // the next client must not race that, or it opens a connection of its own.
            eventually("no pooled connection is still leased: " + proxy.getServerConnectionPoolMetrics(),
                    () -> proxy.getServerConnectionPoolMetrics().activeConnections() == 0);
        }
        assertEquals(List.of("1", "1", "2", "2", "3"), served);
        assertEquals(3, origin.accepted.get());
        awaitStat(MAX_REQUESTS, 2);
        eventually("only the third connection is pooled: " + proxy.getServerConnectionPoolMetrics(),
                () -> proxy.getServerConnectionPoolMetrics().totalConnections() == 1);
    }

    @Test
    void anIdlePooledConnectionIsRetiredAtItsMaxDuration() throws Exception {
        CountingOrigin origin = countingOrigin();
        proxy = bootstrap().withSharedServerConnectionPool(true)
                .withUpstreamMaxConnectionDuration(Duration.ofMillis(300)).start();

        try (Client client = new Client()) {
            assertEquals("1", client.get(origin.url("/a")));
        }
        // Nothing uses it: the pool closes it once it is too old.
        eventually("the idle pooled connection closed", () -> origin.closed.get() == 1);
        assertEquals(1, stat(MAX_DURATION));
        assertEquals(0, proxy.getServerConnectionPoolMetrics().totalConnections());

        try (Client client = new Client()) {
            assertEquals("2", client.get(origin.url("/b")));
        }
        assertEquals(2, origin.accepted.get());
        assertEquals(0, stat(MAX_REQUESTS));
    }

    @Test
    void aClientsIdleConnectionPastItsMaxDurationIsNotReused() throws Exception {
        CountingOrigin origin = countingOrigin();
        Duration max = Duration.ofSeconds(1);
        proxy = bootstrap().withUpstreamMaxConnectionDuration(max).start();

        try (Client client = new Client()) {
            long started = System.nanoTime();
            assertEquals("1", client.get(origin.url("/a")));
            assertEquals("1", client.get(origin.url("/b")), "still young: reused");
            assertTrue(System.nanoTime() - started < max.toNanos(), "the test ran too slowly to check reuse");
            awaitElapsed(started, max);
            assertEquals("2", client.get(origin.url("/c")), "too old: a new connection");
        }
        assertEquals(2, origin.accepted.get());
        assertEquals(1, stat(MAX_DURATION));
        eventually("the old connection closed", () -> origin.closed.get() >= 1);
    }

    @Test
    void aClientsIdleConnectionClosesAtItsMaxDuration() throws Exception {
        CountingOrigin origin = countingOrigin();
        proxy = bootstrap().withUpstreamMaxConnectionDuration(Duration.ofMillis(300)).start();

        try (Client client = new Client()) {
            assertEquals("1", client.get(origin.url("/a")));
            // The client stays, sending nothing: its idle server connection closes at its age.
            eventually("the idle connection closed at its age", () -> origin.closed.get() == 1);
            assertEquals(1, stat(MAX_DURATION));
            assertEquals("2", client.get(origin.url("/b")));
        }
        assertEquals(2, origin.accepted.get());
        assertEquals(0, stat(MAX_REQUESTS));
    }

    @Test
    void aClientsConnectionInUseAtItsMaxDurationClosesAfterItsRequest() throws Exception {
        CountingOrigin origin = countingOrigin();
        Duration max = Duration.ofMillis(300);
        proxy = bootstrap().withUpstreamMaxConnectionDuration(max).start();

        try (Client client = new Client()) {
            long started = System.nanoTime();
            assertEquals("1", client.get(origin.url("/a")));
            // Kept, then taken again before its age: the answer comes after it.
            CompletableFuture<String> held = CompletableFuture.supplyAsync(() -> {
                try {
                    return client.get(origin.url("/hold"));
                } catch (IOException e) {
                    throw new java.io.UncheckedIOException(e);
                }
            });
            assertTrue(origin.held.await(20, TimeUnit.SECONDS), "the request reached the origin");
            assertTrue(System.nanoTime() - started < max.toNanos(), "the test ran too slowly to check reuse");
            awaitElapsed(started, max.plusMillis(200));
            assertEquals(0, origin.closed.get(), "not closed under its request");
            origin.release.countDown();
            assertEquals("1", held.get(20, TimeUnit.SECONDS), "answered on the connection it was sent on");
            eventually("closed once its request was done", () -> origin.closed.get() == 1);
            assertEquals(1, stat(MAX_DURATION));
        }
    }

    /**
     * Waits until {@code duration} has passed since {@code started}: the limit under test is a
     * duration, so the wait is what is tested, not a stand-in for an event.
     */
    private static void awaitElapsed(long started, Duration duration) throws InterruptedException {
        long left = started + duration.toNanos() + TimeUnit.MILLISECONDS.toNanos(20) - System.nanoTime();
        if (left > 0) TimeUnit.NANOSECONDS.sleep(left);
    }

    // ---------------------------------------------------------------------------------------
    // HTTP/2
    // ---------------------------------------------------------------------------------------

    /** Intercepting, with HTTP/2 to servers whose connections every client connection shares. */
    private HttpProxyServerBootstrap http2Mitm() {
        return bootstrap().withManInTheMiddle(new CertificateAuthorityMitmManager(proxyCa, originCa.clientContext()))
                .withHttp2Upstream(true)
                .withSharedServerConnectionPool(true)
                .withPoolSharedMitmConnections(true);
    }

    /** A client of its own: a client connection (and CONNECT) of its own. */
    private HttpClient client() {
        return TestSupport.client(proxy, proxyCa.clientContext());
    }

    private H2TestOrigin h2Origin(H2TestOrigin.Handler handler) throws IOException {
        H2TestOrigin origin = new H2TestOrigin(originCa.serverContext("localhost", "127.0.0.1"), handler);
        closeables.add(origin);
        return origin;
    }

    private static HttpRequest request(H2TestOrigin origin, String path) {
        return HttpRequest.newBuilder(URI.create(origin.url(path))).timeout(Duration.ofSeconds(30)).build();
    }

    /** Answers {@code /hold} once {@code release} opens (after counting down {@code held}), anything else at once. */
    private static H2TestOrigin.Handler holding(CountDownLatch held, CountDownLatch release) {
        return s -> {
            s.readBody();
            if ("/hold".equals(s.header(":path"))) {
                held.countDown();
                if (!release.await(30, TimeUnit.SECONDS)) throw new IOException("never released");
            }
            byte[] out = ("connection " + s.conn.socket.getLocalPort() + "/" + s.conn.socket.getPort())
                    .getBytes(StandardCharsets.US_ASCII);
            s.respond(200, false, "content-type", "text/plain", "content-length", Integer.toString(out.length));
            s.data(out, true);
        };
    }

    @Test
    void anHttp2ConnectionTakesNoStreamPastItsMaxRequestsWhileItsStreamsFinish() throws Exception {
        CountDownLatch held = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        closeables.add(release::countDown);
        H2TestOrigin origin = h2Origin(holding(held, release));
        proxy = http2Mitm().withUpstreamMaxRequestsPerConnection(2).start();

        // The first stream stays open; the second is the connection's last.
        CompletableFuture<HttpResponse<String>> first = client().sendAsync(request(origin, "/hold"),
                HttpResponse.BodyHandlers.ofString());
        assertTrue(held.await(20, TimeUnit.SECONDS), "the held stream reached the origin");
        HttpResponse<String> second = TestSupport.send(client(), request(origin, "/second"));
        assertEquals(200, second.statusCode());
        assertEquals(1, origin.accepts.get(), "two streams on the first connection");
        assertEquals(1, stat(MAX_REQUESTS), "retired as its second stream was taken");

        // The third goes to a new connection, while the first stream is still open on the old one.
        HttpResponse<String> third = TestSupport.send(client(), request(origin, "/third"));
        assertEquals(200, third.statusCode());
        assertEquals(2, origin.accepts.get());
        assertFalse(second.body().equals(third.body()), "on another connection: " + third.body());
        H2TestOrigin.Conn old = origin.connections.get(0);
        assertFalse(old.socket.isClosed(), "the retired connection waits for its stream");

        release.countDown();
        HttpResponse<String> done = first.get(20, TimeUnit.SECONDS);
        assertEquals(200, done.statusCode());
        assertEquals(second.body(), done.body(), "the held stream finished on the retired connection");
        eventually("the retired connection closed once its streams were done", old.socket::isClosed);
        assertEquals(1, stat(MAX_REQUESTS));
    }

    @Test
    void anHttp2ConnectionRetiredAtItsAgeWithAHungStreamClosesAtTheDrainTimeout() throws Exception {
        CountDownLatch held = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        closeables.add(release::countDown);
        H2TestOrigin origin = h2Origin(holding(held, release));
        Duration drain = Duration.ofMillis(300);
        proxy = http2Mitm().withUpstreamMaxConnectionDuration(Duration.ofMillis(300)).withUpstreamDrainTimeout(drain)
                .start();

        CompletableFuture<HttpResponse<String>> hung = client().sendAsync(request(origin, "/hold"),
                HttpResponse.BodyHandlers.ofString());
        assertTrue(held.await(20, TimeUnit.SECONDS), "the stream reached the origin");
        awaitStat(MAX_DURATION, 1);
        long retired = System.nanoTime();
        // The server never answers: the drain timeout closes the connection, and fails the exchange.
        HttpResponse<String> failed = hung.get(20, TimeUnit.SECONDS);
        long tookNanos = System.nanoTime() - retired;
        assertTrue(failed.statusCode() >= 500, "status " + failed.statusCode());
        assertTrue(tookNanos >= drain.toNanos() / 2, "closed only at the drain timeout: " + tookNanos + " ns");
        eventually("the origin saw the connection close", () -> origin.connections.get(0).socket.isClosed());
        assertEquals(0, stat(MAX_REQUESTS));
    }

    @Test
    void aStreamTheHttp2DrainTimeoutCutsDoesNotCountAgainstItsServer() throws Exception {
        CountDownLatch held = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        closeables.add(release::countDown);
        H2TestOrigin origin = h2Origin(holding(held, release));
        Duration drain = Duration.ofMillis(300);
        // Outlier detection ejecting at the first failure: the proxy cutting the stream is not one.
        proxy = http2Mitm().withUpstreamMaxConnectionDuration(Duration.ofMillis(300)).withUpstreamDrainTimeout(drain)
                .withOutlierDetection(OutlierDetection.builder().consecutive5xx(1).maxEjectionPercent(100).build())
                .start();

        CompletableFuture<HttpResponse<String>> hung = client().sendAsync(request(origin, "/hold"),
                HttpResponse.BodyHandlers.ofString());
        assertTrue(held.await(20, TimeUnit.SECONDS), "the stream reached the origin");
        awaitStat(MAX_DURATION, 1);
        assertTrue(hung.get(20, TimeUnit.SECONDS).statusCode() >= 500, "cut at the drain timeout");
        HttpResponse<String> next = TestSupport.send(client(), request(origin, "/next"));
        assertEquals(200, next.statusCode(), "the server was not ejected");
    }

    /**
     * The server ends the connection as the drain timeout's GOAWAY goes, and the proxy reads its
     * end first: the stream is still the drain timeout's to cut, not the server's failure.
     */
    @Test
    void aServerThatEndsTheConnectionAsTheDrainTimeoutsGoAwayGoesIsNotCountedAgainst() throws Exception {
        CountDownLatch held = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        closeables.add(release::countDown);
        H2TestOrigin origin = h2Origin(holding(held, release));
        AtomicReference<CompletableFuture<HttpResponse<String>>> hung = new AtomicReference<>();
        proxy = drainEjecting().withFrameInterceptor((frame, direction, context) -> {
            if (drainGoAway(frame, direction)) {
                closeQuietly(origin.connections.get(0).socket);
                eventually("the cut stream answered", () -> hung.get().isDone());
            }
            return frame;
        }).start();
        hung.set(client().sendAsync(request(origin, "/hold"), HttpResponse.BodyHandlers.ofString()));
        assertTrue(held.await(20, TimeUnit.SECONDS), "the stream reached the origin");
        assertTrue(hung.get().get(20, TimeUnit.SECONDS).statusCode() >= 500, "cut at the drain timeout");
        assertEquals(200, TestSupport.send(client(), request(origin, "/next")).statusCode(), "the server was not ejected");
    }

    /**
     * An upload still being sent when the drain timeout cuts its stream (its client's body pumped
     * while the response is awaited): the stream is the drain timeout's, not the server's failure.
     * (A write that fails as the connection is shut down is classified in Http2UpstreamPeerEndedTest.)
     */
    @Test
    void anUploadStillBeingSentWhenTheDrainTimeoutCutsItIsNotCountedAgainstTheServer() throws Exception {
        CountDownLatch held = new CountDownLatch(1);
        H2TestOrigin origin = h2Origin(s -> {
            if ("/upload".equals(s.header(":path"))) held.countDown();
            s.readBody();
            s.respond(200, false, "content-length", "0");
            s.data(new byte[0], true);
        });
        CountDownLatch cut = new CountDownLatch(1);
        proxy = drainEjecting().withFrameInterceptor((frame, direction, context) -> {
            if (drainGoAway(frame, direction)) cut.countDown();
            return frame;
        }).start();
        // The body's first bytes, then the rest once the drain timeout closed the connection.
        java.util.concurrent.Flow.Publisher<java.nio.ByteBuffer> body = subscriber -> subscriber.onSubscribe(
                new java.util.concurrent.Flow.Subscription() {
                    private int sent;

                    @Override
                    public synchronized void request(long n) {
                        if (sent++ == 0) {
                            subscriber.onNext(java.nio.ByteBuffer.wrap(new byte[1024]));
                            return;
                        }
                        if (sent == 2) {
                            Thread.ofVirtual().start(() -> {
                                awaitNamed(held, "the upload reached the origin");
                                awaitNamed(cut, "the drain timeout cut");
                                awaitNamed(origin.connections.get(0).over, "the connection closed");
                                subscriber.onNext(java.nio.ByteBuffer.wrap(new byte[1024]));
                                subscriber.onComplete();
                            });
                        }
                    }

                    @Override
                    public void cancel() {}
                });
        HttpRequest upload = HttpRequest.newBuilder(URI.create(origin.url("/upload")))
                .POST(HttpRequest.BodyPublishers.fromPublisher(body)).build();
        HttpResponse<String> response = client().send(upload, HttpResponse.BodyHandlers.ofString());
        assertTrue(response.statusCode() >= 500, "cut at the drain timeout: " + response.statusCode());
        assertEquals(200, TestSupport.send(client(), request(origin, "/next")).statusCode(), "the server was not ejected");
    }

    /**
     * The drain timeout's GOAWAY cannot be written (the server reset the connection, which the
     * proxy has not read yet): the stream is still the drain timeout's to cut.
     */
    @Test
    void aDrainTimeoutWhoseGoAwayCannotBeWrittenIsNotCountedAgainstTheServer() throws Exception {
        CountDownLatch held = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        closeables.add(release::countDown);
        CountDownLatch readerHeld = new CountDownLatch(1);
        CountDownLatch readerGo = new CountDownLatch(1);
        closeables.add(readerGo::countDown);
        java.util.concurrent.atomic.AtomicBoolean draining = new java.util.concurrent.atomic.AtomicBoolean();
        H2TestOrigin origin = h2Origin(holding(held, release));
        AtomicReference<CompletableFuture<HttpResponse<String>>> hung = new AtomicReference<>();
        proxy = drainEjecting().withFrameInterceptor((frame, direction, context) -> {
            if (drainGoAway(frame, direction)) {
                // The proxy's reader held on the server's answer, so it reads nothing more ...
                draining.set(true);
                release.countDown();
                await(readerHeld);
                // ... while the server resets the connection.
                Socket server = origin.connections.get(0).socket;
                try {
                    server.setSoLinger(true, 0);
                } catch (IOException e) {
                    throw new java.io.UncheckedIOException(e);
                }
                closeQuietly(server);
            } else if (draining.get() && direction == FrameDirection.FROM_SERVER && frame instanceof Http2Frame.Headers) {
                readerHeld.countDown();
                await(readerGo);
            }
            return frame;
        }).start();
        hung.set(client().sendAsync(request(origin, "/hold"), HttpResponse.BodyHandlers.ofString()));
        assertTrue(held.await(20, TimeUnit.SECONDS), "the stream reached the origin");
        assertTrue(hung.get().get(20, TimeUnit.SECONDS).statusCode() >= 500, "cut at the drain timeout");
        readerGo.countDown();
        assertEquals(200, TestSupport.send(client(), request(origin, "/next")).statusCode(), "the server was not ejected");
    }

    /** Retiring HTTP/2 connections at 300 ms, cut 300 ms later, and ejecting a server at its first failure. */
    private HttpProxyServerBootstrap drainEjecting() {
        return http2Mitm().withUpstreamMaxConnectionDuration(Duration.ofMillis(300))
                .withUpstreamDrainTimeout(Duration.ofMillis(300))
                .withOutlierDetection(OutlierDetection.builder().consecutive5xx(1).maxEjectionPercent(100).build());
    }

    /** The GOAWAY of a drain timeout, on its way to the server. */
    private static boolean drainGoAway(HttpFrame frame, FrameDirection direction) {
        return direction == FrameDirection.TO_SERVER && frame instanceof Http2Frame.GoAway g
                && new String(g.debugData(), StandardCharsets.US_ASCII).startsWith("drain timeout");
    }

    private static void closeQuietly(Socket socket) {
        try {
            socket.close();
        } catch (IOException e) {
            // closed already
        }
    }

    private static void awaitNamed(CountDownLatch latch, String what) {
        try {
            if (!latch.await(20, TimeUnit.SECONDS)) throw new IllegalStateException(what + ": not in time");
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException(e);
        }
    }

    private static void await(CountDownLatch latch) {
        try {
            if (!latch.await(20, TimeUnit.SECONDS)) throw new IllegalStateException("not counted down in time");
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException(e);
        }
    }

    @Test
    void anHttp2ConnectionRetiredForItsRequestsHasNoDrainTimeout() throws Exception {
        CountDownLatch held = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        closeables.add(release::countDown);
        H2TestOrigin origin = h2Origin(holding(held, release));
        Duration drain = Duration.ofMillis(300);
        proxy = http2Mitm().withUpstreamMaxRequestsPerConnection(1).withUpstreamDrainTimeout(drain).start();

        CompletableFuture<HttpResponse<String>> slow = client().sendAsync(request(origin, "/hold"),
                HttpResponse.BodyHandlers.ofString());
        assertTrue(held.await(20, TimeUnit.SECONDS), "the stream reached the origin");
        assertEquals(1, stat(MAX_REQUESTS), "retired as its only stream was taken");
        // The stream the limit allowed outlives the drain timeout: it is not failed for it.
        awaitElapsed(System.nanoTime(), drain.multipliedBy(3));
        assertFalse(slow.isDone(), "the stream is still waited for");
        assertFalse(origin.connections.get(0).socket.isClosed());
        release.countDown();
        HttpResponse<String> done = slow.get(20, TimeUnit.SECONDS);
        assertEquals(200, done.statusCode(), done.body());
        eventually("the retired connection closed once its stream was done",
                () -> origin.connections.get(0).socket.isClosed());
        assertEquals(1, origin.accepts.get());
    }

    @Test
    void aZeroDrainTimeoutWaitsForTheStreamsOfAnHttp2ConnectionRetiredAtItsAge() throws Exception {
        CountDownLatch held = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        closeables.add(release::countDown);
        H2TestOrigin origin = h2Origin(holding(held, release));
        proxy = http2Mitm().withUpstreamMaxConnectionDuration(Duration.ofMillis(300))
                .withUpstreamDrainTimeout(Duration.ZERO).start();

        CompletableFuture<HttpResponse<String>> slow = client().sendAsync(request(origin, "/hold"),
                HttpResponse.BodyHandlers.ofString());
        assertTrue(held.await(20, TimeUnit.SECONDS), "the stream reached the origin");
        awaitStat(MAX_DURATION, 1);
        // Longer than the 5 s default would be too slow a test; well past what a timer would take.
        awaitElapsed(System.nanoTime(), Duration.ofMillis(500));
        assertFalse(slow.isDone(), "the stream is still waited for");
        assertFalse(origin.connections.get(0).socket.isClosed());
        release.countDown();
        assertEquals(200, slow.get(20, TimeUnit.SECONDS).statusCode());
        eventually("the retired connection closed once its stream was done",
                () -> origin.connections.get(0).socket.isClosed());
    }

    @Test
    void anHttp2ConnectionIsRetiredAtItsMaxDuration() throws Exception {
        CountDownLatch unused = new CountDownLatch(0);
        H2TestOrigin origin = h2Origin(holding(unused, unused));
        proxy = http2Mitm().withUpstreamMaxConnectionDuration(Duration.ofMillis(300)).start();

        assertEquals(200, TestSupport.send(client(), request(origin, "/a")).statusCode());
        assertEquals(1, origin.accepts.get());
        // Idle when it expires: closed at once.
        eventually("the expired connection closed", () -> origin.connections.get(0).socket.isClosed());
        assertEquals(1, stat(MAX_DURATION));
        assertEquals(200, TestSupport.send(client(), request(origin, "/b")).statusCode());
        assertEquals(2, origin.accepts.get());
        assertEquals(0, stat(MAX_REQUESTS));
    }

    // ---------------------------------------------------------------------------------------
    // Tunnels over HTTP/2 to a chained proxy
    // ---------------------------------------------------------------------------------------

    /** A tunnel through {@code proxy} to {@code target}: the CONNECT answered 200. */
    private Socket tunnel(String target) throws IOException {
        Socket s = open(proxy.getListenAddress());
        closeables.add(s);
        assertEquals(200, status(connect(s, target)));
        return s;
    }

    /** Sends {@code text} into the tunnel and reads its echo, leaving the tunnel open. */
    private static String echoed(Socket tunnel, String text) throws IOException {
        byte[] bytes = text.getBytes(StandardCharsets.UTF_8);
        tunnel.getOutputStream().write(bytes);
        tunnel.getOutputStream().flush();
        return new String(tunnel.getInputStream().readNBytes(bytes.length), StandardCharsets.UTF_8);
    }

    @Test
    void aTunnelOverAnHttp2ChainedProxyIsNotCutAtTheDrainTimeout() throws Exception {
        Http2ChainedProxyTest.Received received = new Http2ChainedProxyTest.Received();
        HttpProxyServer chained = TestBootstrap.bootstrap().withPort(0).withProxyAlias("chained")
                .withHttp2Cleartext(true).plusActivityTracker(received).start();
        closeables.add(chained::abort);
        TestSupport.RawServer echo = TestSupport.rawServer(s -> s.getInputStream().transferTo(s.getOutputStream()));
        closeables.add(echo);
        CountDownLatch hangs = new CountDownLatch(1);
        CountDownLatch never = new CountDownLatch(1);
        closeables.add(never::countDown);
        // A server that reads a request and never answers it.
        TestSupport.RawServer hanging = TestSupport.rawServer(s -> {
            TestSupport.readUntil(s.getInputStream(), "\r\n\r\n");
            hangs.countDown();
            try {
                never.await(30, TimeUnit.SECONDS);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        });
        closeables.add(hanging);
        Duration max = Duration.ofSeconds(1);
        Duration drain = Duration.ofMillis(300);
        proxy = bootstrap().withChainProxyManager(always(Http2ChainedProxyTest.h2c(chained)))
                .withUpstreamMaxConnectionDuration(max).withUpstreamDrainTimeout(drain).start();
        InetSocketAddress at = chained.getListenAddress();
        String cluster = "cluster." + TagExtractor.sanitize(at.getHostString() + "_" + at.getPort());

        long started = System.nanoTime();
        Socket tunnel = tunnel("127.0.0.1:" + echo.port());
        assertEquals("before", echoed(tunnel, "before"));
        // A request, as a stream of the same connection, that is still waiting at the drain timeout.
        CompletableFuture<HttpResponse<String>> hung = TestSupport.client(proxy).sendAsync(
                HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + hanging.port() + "/hang"))
                        .timeout(Duration.ofSeconds(30)).build(), HttpResponse.BodyHandlers.ofString());
        assertTrue(hangs.await(20, TimeUnit.SECONDS), "the request reached its server");
        assertTrue(System.nanoTime() - started < max.toNanos(), "the test ran too slowly to share the connection");
        assertEquals(1, received.connections().size(), "the tunnel and the request are streams of one connection");

        awaitStat(cluster + ".upstream_cx_max_duration_reached", 1);
        // The drain timeout fails the request, not the tunnel.
        HttpResponse<String> failed = hung.get(20, TimeUnit.SECONDS);
        assertTrue(failed.statusCode() >= 500, "status " + failed.statusCode());
        assertEquals("after", echoed(tunnel, "after"));
        awaitElapsed(System.nanoTime(), drain);
        assertEquals("still", echoed(tunnel, "still"));
        assertEquals(0, stat(cluster + ".upstream_cx_destroy"), "the retired connection stays for its tunnel");

        // A new tunnel goes to a new connection; the old one closes when its tunnel ends.
        assertEquals("new", echoed(tunnel("127.0.0.1:" + echo.port()), "new"));
        assertEquals(2, received.connections().size());
        tunnel.shutdownOutput();
        assertEquals(-1, tunnel.getInputStream().read());
        awaitStat(cluster + ".upstream_cx_destroy", 1);
        assertEquals(1, stat(cluster + ".upstream_cx_max_duration_reached"));
    }

    // ---------------------------------------------------------------------------------------
    // HTTP/3
    // ---------------------------------------------------------------------------------------

    private TestSupport.SamePort<H3TestOrigin> h3Origin() throws Exception {
        TestSupport.SamePort<H3TestOrigin> origin = TestSupport.onSamePort(() -> {
            HttpsServer tcp = TestSupport.httpsOrigin(originCa.serverContext("localhost", "127.0.0.1"),
                    TestSupport.fixed(200, "over tcp"));
            closeables.add(() -> tcp.stop(0));
            return tcp;
        }, port -> {
            H3TestOrigin h3 = new H3TestOrigin(originCa, port);
            closeables.add(h3);
            return h3;
        });
        return origin;
    }

    private HttpProxyServerBootstrap http3Mitm() {
        return bootstrap().withManInTheMiddle(new CertificateAuthorityMitmManager(proxyCa, originCa.clientContext()))
                .withHttp3Upstream(true)
                .withHttp3UpstreamHosts("^localhost:");
    }

    @Test
    void anHttp3ConnectionIsRetiredAfterItsMaxRequests() throws Exception {
        TestSupport.SamePort<H3TestOrigin> origin = h3Origin();
        proxy = http3Mitm().withUpstreamMaxRequestsPerConnection(2).start();
        String url = TestSupport.localhostUrl(origin.tcp(), "/hello");

        for (int i = 0; i < 5; i++) assertEquals("hello over h3", TestSupport.get(client(), url).body());
        assertEquals(5, origin.udp().requests.get(), "every request over HTTP/3, none over TCP");
        assertEquals(3, origin.udp().connections.get());
        assertEquals(2, stat(MAX_REQUESTS));
        assertEquals(0, stat("http3.upstream.tcp_fallback"));
        assertTrue(origin.udp().errors().isEmpty(), origin.udp().errors().toString());
    }

    @Test
    void anHttp3ConnectionIsRetiredAtItsMaxDuration() throws Exception {
        TestSupport.SamePort<H3TestOrigin> origin = h3Origin();
        proxy = http3Mitm().withUpstreamMaxConnectionDuration(Duration.ofMillis(300)).start();
        String url = TestSupport.localhostUrl(origin.tcp(), "/hello");

        assertEquals("hello over h3", TestSupport.get(client(), url).body());
        // The HTTP/3 connection itself retired: the counter alone would also count the TCP
        // connection the CONNECT made, which reaches the same age first.
        TestSupport.eventually("the HTTP/3 connection retired",
                () -> org.microproxy.impl.Http3Probe.usableConnections(proxy) == 0);
        // Retirement marks it unusable before it counts itself.
        MetricsAssertions.awaitAtLeast(stats(), MAX_DURATION, 1);
        assertEquals("hello over h3", TestSupport.get(client(), url).body());
        assertEquals(2, origin.udp().connections.get());
        assertEquals(0, stat(MAX_REQUESTS));
    }

    @Test
    void anHttp3ConnectionRetiredForItsRequestsHasNoDrainTimeout() throws Exception {
        TestSupport.SamePort<H3TestOrigin> origin = h3Origin();
        closeables.add(origin.udp().release::countDown);
        Duration drain = Duration.ofMillis(300);
        proxy = http3Mitm().withUpstreamMaxRequestsPerConnection(1).withUpstreamDrainTimeout(drain).start();

        CompletableFuture<HttpResponse<String>> slow = client().sendAsync(
                HttpRequest.newBuilder(URI.create(TestSupport.localhostUrl(origin.tcp(), "/hold")))
                        .timeout(Duration.ofSeconds(30)).build(), HttpResponse.BodyHandlers.ofString());
        assertTrue(origin.udp().held.await(20, TimeUnit.SECONDS), "the stream reached the origin");
        assertEquals(1, stat(MAX_REQUESTS), "retired as its only stream was taken");
        // The stream the limit allowed outlives the drain timeout: it is not failed for it.
        awaitElapsed(System.nanoTime(), drain.multipliedBy(3));
        assertFalse(slow.isDone(), "the stream is still waited for");
        origin.udp().release.countDown();
        assertEquals("hello over h3", slow.get(20, TimeUnit.SECONDS).body());
        assertEquals(1, origin.udp().connections.get());
        assertEquals(1, origin.udp().requests.get(), "over HTTP/3 once, not again over TCP");
        awaitStat("cluster.direct.upstream_cx_destroy", 1);
    }

    @Test
    void aStreamTheHttp3DrainTimeoutCutsDoesNotCountAgainstItsServer() throws Exception {
        TestSupport.SamePort<H3TestOrigin> origin = h3Origin();
        closeables.add(origin.udp().release::countDown);
        Duration drain = Duration.ofMillis(300);
        // Outlier detection ejecting at the first failure: the proxy cutting the stream is not one.
        proxy = http3Mitm().withUpstreamMaxConnectionDuration(Duration.ofMillis(300)).withUpstreamDrainTimeout(drain)
                .withOutlierDetection(OutlierDetection.builder().consecutive5xx(1).maxEjectionPercent(100).build())
                .start();

        CompletableFuture<HttpResponse<String>> hung = client().sendAsync(
                HttpRequest.newBuilder(URI.create(TestSupport.localhostUrl(origin.tcp(), "/hold")))
                        .timeout(Duration.ofSeconds(30)).build(), HttpResponse.BodyHandlers.ofString());
        assertTrue(origin.udp().held.await(20, TimeUnit.SECONDS), "the stream reached the origin");
        awaitStat(MAX_DURATION, 1);
        assertTrue(hung.get(20, TimeUnit.SECONDS).statusCode() >= 500, "cut at the drain timeout");
        HttpResponse<String> next = TestSupport.get(client(), TestSupport.localhostUrl(origin.tcp(), "/hello"));
        assertEquals(200, next.statusCode(), "the server was not ejected");
        assertEquals("hello over h3", next.body());
    }

    @Test
    void aWebSocketOverHttp3IsNotCutAtTheDrainTimeout() throws Exception {
        TestSupport.SamePort<H3TestOrigin> origin = h3Origin();
        Duration drain = Duration.ofMillis(300);
        proxy = http3Mitm().withSslContextSource(PROXY_TLS).withHttp3(true)
                .withUpstreamMaxConnectionDuration(Duration.ofMillis(300)).withUpstreamDrainTimeout(drain).start();
        H3TestClient h3 = H3TestClient.connect(new InetSocketAddress(TestSupport.LOOPBACK,
                proxy.getListenAddress().getPort()), "localhost", PROXY_TLS.getCertificate());
        closeables.add(h3::close);

        H3TestClient.Tunnel ws = h3.open(H3TestClient.extendedConnect("websocket", "https",
                "localhost:" + origin.udp().port(), "/ws", new HeaderField("sec-websocket-version", "13")));
        assertEquals(200, ws.status);
        sendFromClient(ws.out(), WebSocketFrame.text("before"));
        assertEquals("echo:before", readFrame(ws.in()).payloadAsText());
        awaitStat(MAX_DURATION, 1);
        awaitElapsed(System.nanoTime(), drain.multipliedBy(2));
        // Past the drain timeout of its retired connection, the WebSocket goes on.
        sendFromClient(ws.out(), WebSocketFrame.text("after"));
        assertEquals("echo:after", readFrame(ws.in()).payloadAsText());
        assertEquals(1, origin.udp().connections.get());
        assertEquals(0, stat("cluster.direct.upstream_cx_destroy"), "the retired connection stays for it");

        sendFromClient(ws.out(), WebSocketFrame.close(1000, ""));
        assertTrue(readFrame(ws.in()).isClose());
        ws.end();
        awaitStat("cluster.direct.upstream_cx_destroy", 1);
        assertEquals(1, origin.udp().webSockets.get());
    }
}

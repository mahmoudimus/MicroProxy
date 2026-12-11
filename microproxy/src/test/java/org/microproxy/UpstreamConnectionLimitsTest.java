package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.microproxy.TestSupport.eventually;

import com.sun.net.httpserver.HttpsServer;
import java.io.BufferedInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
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
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.microproxy.stats.StatsRegistry;
import org.microproxy.tls.CertificateAuthority;
import org.microproxy.tls.CertificateAuthorityMitmManager;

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

    private HttpProxyServer proxy;
    private final List<AutoCloseable> closeables = new ArrayList<>();

    @AfterEach
    void tearDown() throws Exception {
        if (proxy != null) proxy.abort();
        for (AutoCloseable c : closeables) c.close();
    }

    private static HttpProxyServerBootstrap bootstrap() {
        return MicroProxy.bootstrap().withPort(0).withMetrics(true);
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
    void aRetiredHttp2ConnectionWithAHungStreamClosesAtTheDrainTimeout() throws Exception {
        CountDownLatch held = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        closeables.add(release::countDown);
        H2TestOrigin origin = h2Origin(holding(held, release));
        Duration drain = Duration.ofMillis(300);
        proxy = http2Mitm().withUpstreamMaxRequestsPerConnection(1).withUpstreamDrainTimeout(drain).start();

        long started = System.nanoTime();
        CompletableFuture<HttpResponse<String>> hung = client().sendAsync(request(origin, "/hold"),
                HttpResponse.BodyHandlers.ofString());
        assertTrue(held.await(20, TimeUnit.SECONDS), "the stream reached the origin");
        // The server never answers: the drain timeout closes the connection, and fails the exchange.
        HttpResponse<String> failed = hung.get(20, TimeUnit.SECONDS);
        long tookNanos = System.nanoTime() - started;
        assertTrue(failed.statusCode() >= 500, "status " + failed.statusCode());
        assertTrue(tookNanos >= drain.toNanos(), "closed only after the drain timeout: " + tookNanos + " ns");
        eventually("the origin saw the connection close", () -> origin.connections.get(0).socket.isClosed());
        assertEquals(1, stat(MAX_REQUESTS));
    }

    @Test
    void aZeroDrainTimeoutWaitsForTheStreamsOfARetiredHttp2Connection() throws Exception {
        CountDownLatch held = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        closeables.add(release::countDown);
        H2TestOrigin origin = h2Origin(holding(held, release));
        proxy = http2Mitm().withUpstreamMaxRequestsPerConnection(1).withUpstreamDrainTimeout(Duration.ZERO).start();

        long started = System.nanoTime();
        CompletableFuture<HttpResponse<String>> slow = client().sendAsync(request(origin, "/hold"),
                HttpResponse.BodyHandlers.ofString());
        assertTrue(held.await(20, TimeUnit.SECONDS), "the stream reached the origin");
        assertEquals(1, stat(MAX_REQUESTS), "retired as its only stream was taken");
        // Longer than the 5 s default would be too slow a test; well past what a timer would take.
        awaitElapsed(started, Duration.ofMillis(500));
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
        MetricsAssertions.awaitValue(stats(), MAX_DURATION, 1);
        assertEquals("hello over h3", TestSupport.get(client(), url).body());
        assertEquals(2, origin.udp().connections.get());
        assertEquals(0, stat(MAX_REQUESTS));
    }
}

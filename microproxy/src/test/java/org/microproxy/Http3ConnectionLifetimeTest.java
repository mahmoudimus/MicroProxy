package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.microproxy.TestSupport.eventually;

import com.sun.net.httpserver.HttpServer;
import io.github.mahmoudimus.quic.QuicStreamException;
import java.net.InetSocketAddress;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.function.UnaryOperator;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.microproxy.stats.Counter;
import org.microproxy.stats.StatsRegistry;
import org.microproxy.tls.SelfSignedSslContextSource;

/**
 * The lifetime limits of HTTP/3 client connections: after {@code max_requests_per_connection}
 * streams GOAWAY names the next one as the first refused, and it is; after {@code
 * max_connection_duration} GOAWAY is sent, and the streams still open after {@code drain_timeout}
 * are reset as the connection closes.
 */
@Timeout(value = 60, unit = TimeUnit.SECONDS)
class Http3ConnectionLifetimeTest {

    private static final String REACHED = "http.MicroProxy.downstream_cx_max_requests_reached";
    private static final String DURATION = "http.MicroProxy.downstream_cx_max_duration_reached";
    /** H3_REQUEST_REJECTED: a stream the server did not process (RFC 9114 section 8.1). */
    private static final long REQUEST_REJECTED = 0x010b;

    private final CountDownLatch release = new CountDownLatch(1);
    private final CountDownLatch slowArrived = new CountDownLatch(1);
    private final StatsRegistry stats = StatsRegistry.create();
    private final RecordedFlows flows = new RecordedFlows();
    private HttpServer origin;
    private HttpProxyServer proxy;
    private SelfSignedSslContextSource tls;

    @AfterEach
    void tearDown() {
        release.countDown();
        if (proxy != null) proxy.abort();
        if (origin != null) origin.stop(0);
    }

    /** A reverse proxy on HTTP/3 for an origin whose {@code /slow} waits for {@link #release}. */
    private H3TestClient client(UnaryOperator<HttpProxyServerBootstrap> configure) throws Exception {
        origin = TestSupport.origin(exchange -> {
            if (exchange.getRequestURI().getPath().equals("/slow")) {
                slowArrived.countDown();
                try {
                    TestSupport.await(release, 30, TimeUnit.SECONDS);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
            }
            TestSupport.fixed(200, "done " + exchange.getRequestURI().getPath()).handle(exchange);
        });
        tls = new SelfSignedSslContextSource();
        proxy = configure.apply(TestBootstrap.bootstrap()
                .withPort(0)
                .withReverseProxy("http://127.0.0.1:" + origin.getAddress().getPort())
                .withSslContextSource(tls)
                .withHttp3(true)
                .withStats(stats)
                .plusActivityTracker(flows)).start();
        InetSocketAddress address = new InetSocketAddress(TestSupport.LOOPBACK, proxy.getListenAddress().getPort());
        return H3TestClient.connect(address, "localhost", tls.getCertificate());
    }

    private long value(String name) {
        return ((Counter) stats.get(name)).value();
    }

    @Test
    void goAwayNamesTheFirstRefusedStreamAfterTheLastAllowedOne() throws Exception {
        try (H3TestClient client = client(b -> b.withMaxRequestsPerConnection(2))) {
            assertEquals("done /one", client.get("/one").text());
            assertEquals("done /two", client.get("/two").text(), "the last stream is served");
            assertEquals(8, client.awaitGoAway(Duration.ofSeconds(10)), "streams 0 and 4 were processed");
            QuicStreamException refused = assertThrows(QuicStreamException.class,
                    () -> client.readResponse(client.send(client.head("GET", "/three", List.of()), true)));
            assertEquals(REQUEST_REJECTED, refused.errorCode());
            assertNotNull(client.quic.awaitClosed(Duration.ofSeconds(15)), "the proxy closes the connection");
        }
        assertEquals(1, value(REACHED));
        assertEquals(0, value("http.MicroProxy.downstream_cx_drain_close"));
    }

    @Test
    void aLimitOfOneServesTheFirstStreamOnly() throws Exception {
        try (H3TestClient client = client(b -> b.withMaxRequestsPerConnection(1))) {
            assertEquals("done /one", client.get("/one").text());
            assertEquals(4, client.awaitGoAway(Duration.ofSeconds(10)), "only stream 0 was processed");
            QuicStreamException refused = assertThrows(QuicStreamException.class,
                    () -> client.readResponse(client.send(client.head("GET", "/two", List.of()), true)));
            assertEquals(REQUEST_REJECTED, refused.errorCode());
            assertNotNull(client.quic.awaitClosed(Duration.ofSeconds(15)), "the proxy closes the connection");
        }
        assertEquals(1, value(REACHED));
    }

    @Test
    void theDrainTimeoutResetsAStreamThatOutlivesTheRequestLimit() throws Exception {
        try (H3TestClient client = client(b -> b.withMaxRequestsPerConnection(1).withDrainTimeout(Duration.ofMillis(300)));
                ExecutorService pool = Executors.newVirtualThreadPerTaskExecutor()) {
            Future<H3TestClient.Response> slow = pool.submit(() -> client.get("/slow"));
            assertTrue(slowArrived.await(10, TimeUnit.SECONDS));
            assertEquals(4, client.awaitGoAway(Duration.ofSeconds(10)));
            // Never released: the stream is reset once the drain timeout is up, and the connection closes.
            ExecutionException failed = assertThrows(ExecutionException.class, () -> slow.get(20, TimeUnit.SECONDS));
            assertTrue(failed.getCause() instanceof java.io.IOException, failed.toString());
            assertNotNull(client.quic.awaitClosed(Duration.ofSeconds(15)), "the proxy closes the connection");
        }
        FlowRecord record = flows.await("the reset stream", r -> r.responseFlags().contains(ResponseFlag.DURATION_TIMEOUT));
        assertEquals("max_requests_per_connection_reached", record.responseCodeDetails());
        assertEquals(1, value(REACHED));
        assertEquals(0, value(DURATION));
    }

    @Test
    void withoutALimitTenStreamsShareOneConnection() throws Exception {
        try (H3TestClient client = client(b -> b.onHttp1(p -> p.maxRequestsPerConnection(1))
                .onHttp2(p -> p.maxRequestsPerConnection(1)))) {
            for (int i = 0; i < 10; i++) {
                assertEquals("done /" + i, client.get("/" + i).text());
            }
            assertEquals(-1, client.awaitGoAway(Duration.ZERO), "no GOAWAY");
        }
        assertEquals(0, value(REACHED), "HTTP/1's and HTTP/2's limits are not HTTP/3's");
    }

    @Test
    void theDrainTimeoutResetsAStreamThatOutlivesTheDuration() throws Exception {
        try (H3TestClient client = client(b -> b.withMaxConnectionDuration(Duration.ofMillis(300))
                .withDrainTimeout(Duration.ofMillis(500)));
                ExecutorService pool = Executors.newVirtualThreadPerTaskExecutor()) {
            Future<H3TestClient.Response> slow = pool.submit(() -> client.get("/slow"));
            assertTrue(slowArrived.await(10, TimeUnit.SECONDS));
            assertEquals(4, client.awaitGoAway(Duration.ofSeconds(10)), "GOAWAY when the duration is up");
            // Never released: the stream is reset once the drain timeout is up too, and the connection closes.
            ExecutionException failed = assertThrows(ExecutionException.class, () -> slow.get(20, TimeUnit.SECONDS));
            assertTrue(failed.getCause() instanceof java.io.IOException, failed.toString());
            assertNotNull(client.quic.awaitClosed(Duration.ofSeconds(15)), "the proxy closes the connection");
        }
        FlowRecord record = flows.await("the reset stream", r -> r.responseFlags().contains(ResponseFlag.DURATION_TIMEOUT));
        assertEquals("max_connection_duration_reached", record.responseCodeDetails());
        assertFalse(record.responseFlags().contains(ResponseFlag.UPSTREAM_CONNECTION_TERMINATION)
                || record.responseFlags().contains(ResponseFlag.UPSTREAM_PROTOCOL_ERROR),
                "the proxy cut the server off, not the server: " + record.responseFlags());
        assertEquals(FlowRecord.Kind.HTTP3, record.kind());
        assertEquals(1, value(DURATION));
    }

    @Test
    void aStreamShorterThanTheDrainTimeoutCompletes() throws Exception {
        try (H3TestClient client = client(b -> b.withMaxConnectionDuration(Duration.ofMillis(300))
                .withDrainTimeout(Duration.ofSeconds(20)));
                ExecutorService pool = Executors.newVirtualThreadPerTaskExecutor()) {
            Future<H3TestClient.Response> slow = pool.submit(() -> client.get("/slow"));
            assertTrue(slowArrived.await(10, TimeUnit.SECONDS));
            assertEquals(4, client.awaitGoAway(Duration.ofSeconds(10)));
            eventually("counted", () -> value(DURATION) == 1);
            release.countDown();
            H3TestClient.Response r = slow.get(20, TimeUnit.SECONDS);
            assertEquals(200, r.status());
            assertEquals("done /slow", r.text());
            assertNotNull(client.quic.awaitClosed(Duration.ofSeconds(15)), "closed once its stream is done");
        }
        assertEquals(0, value(REACHED));
    }
}

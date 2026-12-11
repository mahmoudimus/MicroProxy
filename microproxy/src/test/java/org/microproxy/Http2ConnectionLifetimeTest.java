package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.microproxy.TestSupport.eventually;

import com.sun.net.httpserver.HttpServer;
import io.github.mahmoudimus.http2.ErrorCode;
import io.github.mahmoudimus.http2.Frame;
import java.time.Duration;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.function.UnaryOperator;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.microproxy.stats.Counter;
import org.microproxy.stats.StatsRegistry;

/**
 * The lifetime limits of HTTP/2 client connections (h2c with prior knowledge): after {@code
 * max_requests_per_connection} streams GOAWAY names the last one and later streams are refused;
 * after {@code max_connection_duration} GOAWAY is sent, and the streams still open after {@code
 * drain_timeout} are reset.
 */
@Timeout(value = 60, unit = TimeUnit.SECONDS)
class Http2ConnectionLifetimeTest {

    private static final String REACHED = "http.MicroProxy.downstream_cx_max_requests_reached";
    private static final String DURATION = "http.MicroProxy.downstream_cx_max_duration_reached";

    private HttpServer origin;
    private final CountDownLatch release = new CountDownLatch(1);
    private final CountDownLatch slowArrived = new CountDownLatch(1);
    private final StatsRegistry stats = StatsRegistry.create();
    private final RecordedFlows flows = new RecordedFlows();
    private HttpProxyServer proxy;

    @BeforeEach
    void startOrigin() {
        origin = TestSupport.origin(exchange -> {
            if (exchange.getRequestURI().getPath().equals("/slow")) {
                slowArrived.countDown();
                try {
                    release.await(30, TimeUnit.SECONDS);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
            }
            TestSupport.fixed(200, "done " + exchange.getRequestURI().getPath()).handle(exchange);
        });
    }

    @AfterEach
    void tearDown() {
        release.countDown();
        if (proxy != null) proxy.abort();
        origin.stop(0);
    }

    private H2TestClient client(UnaryOperator<HttpProxyServerBootstrap> configure) throws Exception {
        proxy = configure.apply(MicroProxy.bootstrap().withPort(0).withHttp2Cleartext(true).withStats(stats)
                .plusActivityTracker(flows)).start();
        return H2TestClient.cleartext(proxy.getListenAddress(), "127.0.0.1:" + origin.getAddress().getPort()).handshake();
    }

    private long value(String name) {
        return ((Counter) stats.get(name)).value();
    }

    private static String body(H2TestClient.Response r) {
        return new String(r.body(), java.nio.charset.StandardCharsets.UTF_8);
    }

    @Test
    void goAwayNamesTheLastAllowedStreamAndTheNextIsRefused() throws Exception {
        try (H2TestClient c = client(b -> b.withMaxRequestsPerConnection(2))) {
            c.get(1, "/one");
            assertEquals("done /one", body(c.response(1)));
            c.get(3, "/two");
            Frame.GoAway goAway = c.awaitGoAway();
            assertEquals(3, goAway.lastStreamId(), "the second stream is the last");
            assertEquals(ErrorCode.NO_ERROR, goAway.error());
            H2TestClient.Response two = c.response(3);
            assertNull(two.reset());
            assertEquals("done /two", body(two), "the last stream is served");
            c.get(5, "/three");
            assertEquals(ErrorCode.REFUSED_STREAM, c.awaitReset(5).error(), "a stream after the last is refused");
            assertTrue(c.closedByServer(), "the connection closes once its streams are done");
        }
        assertEquals(1, value(REACHED));
        assertEquals(0, value("http.MicroProxy.downstream_cx_drain_close"));
    }

    @Test
    void withoutALimitTenStreamsShareOneConnection() throws Exception {
        try (H2TestClient c = client(b -> b.onHttp1(p -> p.maxRequestsPerConnection(1)))) {
            for (int id = 1; id <= 19; id += 2) {
                c.get(id, "/" + id);
                assertEquals("done /" + id, body(c.response(id)), "stream " + id);
            }
        }
        assertEquals(0, value(REACHED), "HTTP/1's limit is not HTTP/2's");
    }

    @Test
    void theDrainTimeoutResetsAStreamThatOutlivesTheDuration() throws Exception {
        try (H2TestClient c = client(b -> b.withMaxConnectionDuration(Duration.ofMillis(300))
                .withDrainTimeout(Duration.ofMillis(500)))) {
            c.get(1, "/slow");
            assertTrue(slowArrived.await(10, TimeUnit.SECONDS));
            assertEquals(1, c.awaitGoAway().lastStreamId(), "GOAWAY when the duration is up");
            // Never released: the stream is reset once the drain timeout is up too, and the connection closes.
            assertEquals(ErrorCode.CANCEL, c.awaitReset(1).error());
            assertTrue(c.closedByServer());
        }
        FlowRecord record = flows.await("the reset stream", r -> r.responseFlags().contains(ResponseFlag.DURATION_TIMEOUT));
        assertEquals("max_connection_duration_reached", record.responseCodeDetails());
        assertFalse(record.responseFlags().contains(ResponseFlag.UPSTREAM_CONNECTION_TERMINATION)
                || record.responseFlags().contains(ResponseFlag.UPSTREAM_PROTOCOL_ERROR),
                "the proxy cut the server off, not the server: " + record.responseFlags());
        assertEquals(FlowRecord.Kind.HTTP2, record.kind());
        assertEquals(1, value(DURATION));
    }

    @Test
    void aStreamShorterThanTheDrainTimeoutCompletes() throws Exception {
        try (H2TestClient c = client(b -> b.withMaxConnectionDuration(Duration.ofMillis(300))
                .withDrainTimeout(Duration.ofSeconds(20)))) {
            c.get(1, "/slow");
            assertTrue(slowArrived.await(10, TimeUnit.SECONDS));
            assertEquals(1, c.awaitGoAway().lastStreamId());
            eventually("counted", () -> value(DURATION) == 1);
            release.countDown();
            H2TestClient.Response r = c.response(1);
            assertNull(r.reset());
            assertEquals("done /slow", body(r));
            assertTrue(c.closedByServer(), "closed once its stream is done");
        }
        assertEquals(0, value(REACHED));
    }
}

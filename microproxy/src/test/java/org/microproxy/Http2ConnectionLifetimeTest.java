package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.microproxy.TestSupport.eventually;

import com.sun.net.httpserver.HttpServer;
import com.sun.net.httpserver.HttpsServer;
import io.github.mahmoudimus.http2.ErrorCode;
import io.github.mahmoudimus.http2.Frame;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.function.UnaryOperator;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.microproxy.stats.Counter;
import org.microproxy.stats.StatsRegistry;
import org.microproxy.tls.CertificateAuthority;
import org.microproxy.tls.CertificateAuthorityMitmManager;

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
                    TestSupport.await(release, 30, TimeUnit.SECONDS);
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
        proxy = configure.apply(TestBootstrap.bootstrap().withPort(0).withHttp2Cleartext(true).withStats(stats)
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
            // The last stream stays open at the origin until stream 5 is refused. Once its streams are
            // done the server may close the connection (RFC 9113 section 6.8), which would race the
            // HEADERS for stream 5.
            c.get(3, "/slow");
            Frame.GoAway goAway = c.awaitGoAway();
            assertEquals(3, goAway.lastStreamId(), "the second stream is the last");
            assertEquals(ErrorCode.NO_ERROR, goAway.error());
            assertTrue(slowArrived.await(10, TimeUnit.SECONDS), "the last stream reached the origin");
            c.get(5, "/three");
            assertEquals(ErrorCode.REFUSED_STREAM, c.awaitReset(5).error(), "a stream after the last is refused");
            release.countDown();
            H2TestClient.Response two = c.response(3);
            assertNull(two.reset());
            assertEquals("done /slow", body(two), "the last stream is served");
            assertTrue(c.closedByServer(), "the connection closes once its streams are done");
        }
        assertEquals(1, value(REACHED));
        assertEquals(0, value("http.MicroProxy.downstream_cx_drain_close"));
    }

    @Test
    void goAwayIsSentBeforeTheNextHeadersIsRead() throws Exception {
        try (H2TestClient c = client(b -> b.withMaxRequestsPerConnection(2))) {
            c.get(1, "/one");
            assertEquals("done /one", body(c.response(1)));
            // Back to back: the proxy reads stream 5's HEADERS right after stream 3's, which is the last.
            c.headers(3, c.request("GET", "/two"), true);
            c.headers(5, c.request("GET", "/three"), true);
            Frame.GoAway goAway = c.awaitGoAway();
            assertEquals(3, goAway.lastStreamId(), "GOAWAY was decided on before stream 5 was read");
            assertEquals(ErrorCode.REFUSED_STREAM, c.awaitReset(5).error());
            assertEquals("done /two", body(c.response(3)));
        }
        assertEquals(1, value(REACHED));
    }

    @Test
    void aLimitOfOneServesTheFirstStreamOnly() throws Exception {
        try (H2TestClient c = client(b -> b.withMaxRequestsPerConnection(1))) {
            // As in goAwayNamesTheLastAllowedStreamAndTheNextIsRefused: stream 1 stays open at the origin
            // until stream 3 is refused, so the connection cannot close before stream 3 arrives.
            c.get(1, "/slow");
            assertEquals(1, c.awaitGoAway().lastStreamId(), "the first stream is the last");
            assertTrue(slowArrived.await(10, TimeUnit.SECONDS), "the first stream reached the origin");
            c.get(3, "/two");
            assertEquals(ErrorCode.REFUSED_STREAM, c.awaitReset(3).error());
            release.countDown();
            H2TestClient.Response one = c.response(1);
            assertNull(one.reset());
            assertEquals("done /slow", body(one));
            assertTrue(c.closedByServer());
        }
        assertEquals(1, value(REACHED));
    }

    @Test
    void theDrainTimeoutResetsAStreamThatOutlivesTheRequestLimit() throws Exception {
        try (H2TestClient c = client(b -> b.withMaxRequestsPerConnection(1).withDrainTimeout(Duration.ofMillis(300)))) {
            c.get(1, "/slow");
            assertEquals(1, c.awaitGoAway().lastStreamId());
            assertTrue(slowArrived.await(10, TimeUnit.SECONDS));
            // Never released: the stream is reset once the drain timeout is up, and the connection closes.
            assertEquals(ErrorCode.CANCEL, c.awaitReset(1).error());
            assertTrue(c.closedByServer());
        }
        FlowRecord record = flows.await("the reset stream", r -> r.responseFlags().contains(ResponseFlag.DURATION_TIMEOUT));
        assertEquals("max_requests_per_connection_reached", record.responseCodeDetails());
        assertEquals(1, value(REACHED));
        assertEquals(0, value(DURATION));
    }

    @Test
    void aDrainTimeoutOfZeroSendsGoAwayBeforeItCloses() throws Exception {
        proxy = TestBootstrap.bootstrap().withPort(0).withHttp2Cleartext(true).withStats(stats)
                .withMaxConnectionDuration(Duration.ofMillis(200)).withDrainTimeout(Duration.ZERO).start();
        String authority = "127.0.0.1:" + origin.getAddress().getPort();
        // Many at once: GOAWAY and the close race on threads of their own unless the close waits for it.
        List<H2TestClient> clients = new ArrayList<>();
        try {
            for (int i = 0; i < 50; i++) {
                H2TestClient c = H2TestClient.cleartext(proxy.getListenAddress(), authority).handshake();
                clients.add(c);
                c.get(1, "/slow");
            }
            int withoutGoAway = 0;
            for (H2TestClient c : clients) {
                try {
                    c.awaitGoAway();
                } catch (IOException closedFirst) {
                    withoutGoAway++;
                }
            }
            assertEquals(0, withoutGoAway, "connections closed without GOAWAY");
        } finally {
            for (H2TestClient c : clients) c.close();
        }
        eventually("all counted", () -> value(DURATION) == 50);
    }

    @Test
    void anInterceptedSessionThatStartsAfterTheDurationSaysGoAwayAtOnce() throws Exception {
        CertificateAuthority originCa = CertificateAuthority.generate("H2 Lifetime Origin CA");
        CertificateAuthority proxyCa = CertificateAuthority.generate("H2 Lifetime Proxy CA");
        HttpsServer https = TestSupport.httpsOrigin(originCa.serverContext("localhost", "127.0.0.1"),
                TestSupport.fixed(200, "inside"));
        try {
            proxy = TestBootstrap.bootstrap().withPort(0).withStats(stats).withHttp2(true)
                    .withManInTheMiddle(new CertificateAuthorityMitmManager(proxyCa, originCa.clientContext()))
                    .withMaxConnectionDuration(Duration.ofMillis(300)).withDrainTimeout(Duration.ofSeconds(20)).start();
            InetSocketAddress address = proxy.getListenAddress();
            int port = https.getAddress().getPort();
            String target = "localhost:" + port;
            try (Socket raw = new Socket(address.getAddress(), address.getPort())) {
                raw.setSoTimeout(10_000);
                TestSupport.write(raw.getOutputStream(), "CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\n\r\n");
                String connect = TestSupport.readUntil(raw.getInputStream(), "\r\n\r\n");
                assertTrue(connect.startsWith("HTTP/1.1 200"), connect);
                // The duration is up before the session starts.
                eventually("the duration to be up", () -> value(DURATION) == 1);
                SSLSocket tls = (SSLSocket) proxyCa.clientContext().getSocketFactory().createSocket(raw, "localhost", port, true);
                tls.setUseClientMode(true);
                SSLParameters params = tls.getSSLParameters();
                params.setApplicationProtocols(new String[] {"h2"});
                tls.setSSLParameters(params);
                tls.startHandshake();
                assertEquals("h2", tls.getApplicationProtocol());
                try (H2TestClient c = H2TestClient.over(tls, target).handshake()) {
                    Frame.GoAway goAway = c.awaitGoAway();
                    assertEquals(0, goAway.lastStreamId(), "no stream is accepted");
                    assertEquals(ErrorCode.NO_ERROR, goAway.error());
                    c.get(1, "/late");
                    assertEquals(ErrorCode.REFUSED_STREAM, c.awaitReset(1).error());
                }
            }
        } finally {
            https.stop(0);
        }
        assertEquals(1, value(DURATION));
    }

    @Test
    void aSessionInsideAConnectStreamHasNoLimitsOfItsOwn() throws Exception {
        CertificateAuthority originCa = CertificateAuthority.generate("H2 Lifetime Nested Origin CA");
        CertificateAuthority proxyCa = CertificateAuthority.generate("H2 Lifetime Nested Proxy CA");
        HttpsServer https = TestSupport.httpsOrigin(originCa.serverContext("localhost", "127.0.0.1"),
                TestSupport.fixed(200, "inside"));
        try {
            // HTTP/1's limit would close the session inside the stream after one request, were it its own.
            proxy = TestBootstrap.bootstrap().withPort(0).withStats(stats).withHttp2Cleartext(true)
                    .withManInTheMiddle(new CertificateAuthorityMitmManager(proxyCa, originCa.clientContext()))
                    .onHttp1(p -> p.maxRequestsPerConnection(1))
                    .onHttp2(p -> p.maxRequestsPerConnection(5)).start();
            int port = https.getAddress().getPort();
            String target = "localhost:" + port;
            try (H2StreamClient c = H2StreamClient.cleartext(proxy.getListenAddress(), "unused:1")) {
                H2StreamClient.Stream tunnel = c.open(H2StreamClient.connect(target), false);
                assertEquals(200, tunnel.status());
                SSLSocket tls = (SSLSocket) proxyCa.clientContext().getSocketFactory()
                        .createSocket(tunnel.asSocket(), "localhost", port, true);
                tls.setUseClientMode(true);
                SSLParameters params = tls.getSSLParameters();
                params.setApplicationProtocols(new String[] {"http/1.1"});
                tls.setSSLParameters(params);
                tls.startHandshake();
                tls.setSoTimeout(10_000);
                for (int i = 1; i <= 3; i++) {
                    TestSupport.write(tls.getOutputStream(), "GET /" + i + " HTTP/1.1\r\nHost: " + target + "\r\n\r\n");
                    String head = TestSupport.readUntil(tls.getInputStream(), "\r\n\r\n");
                    assertTrue(head.startsWith("HTTP/1.1 200"), head);
                    assertFalse(head.toLowerCase(Locale.ROOT).contains("connection: close"), "request " + i + ": " + head);
                    int length = Integer.parseInt(WebSocketTestSupport.header(head, "Content-Length"));
                    assertEquals("inside", new String(tls.getInputStream().readNBytes(length), StandardCharsets.UTF_8));
                }
                tls.close();
            }
        } finally {
            https.stop(0);
        }
        assertEquals(0, value(REACHED), "the CONNECT stream is the first of five");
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

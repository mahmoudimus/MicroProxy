package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.mahmoudimus.http2.HeaderField;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.io.TempDir;
import org.microproxy.http.WebSocketFrame;

/**
 * Reverse proxy mode with an {@code h2c://} upstream: HTTP/2 with prior knowledge over plain TCP,
 * as a cleartext gRPC server expects, shared between exchanges, with no fallback to HTTP/1.1.
 */
@Timeout(value = 180, unit = TimeUnit.SECONDS)
class ReverseProxyH2cTest {

    @TempDir
    Path dir;

    private final ChainTestSupport.Proxies proxies = new ChainTestSupport.Proxies();
    private H2TestOrigin origin;

    @AfterEach
    void tearDown() {
        proxies.close();
        H2TestOrigin.closeQuietly(origin);
    }

    private static H2TestOrigin.Options cleartext() {
        H2TestOrigin.Options options = new H2TestOrigin.Options();
        options.cleartext = true;
        return options;
    }

    private HttpProxyServer reverseTo(int port) {
        return proxies.start(TestBootstrap.bootstrap().withReverseProxy("h2c://127.0.0.1:" + port));
    }

    @Test
    void parsesH2cSpecifications() {
        ReverseProxyMode mode = ReverseProxyMode.parse("h2c://grpc.internal");
        assertEquals(new ReverseProxyMode("h2c", "grpc.internal", 80), mode);
        assertTrue(mode.h2c());
        assertFalse(mode.tls());
        assertFalse(mode.rawTcp());
        assertEquals("grpc.internal", mode.hostHeader());
        assertEquals("reverse:h2c://grpc.internal", mode.toString());
        ReverseProxyMode withPort = ReverseProxyMode.parseMode("reverse:H2C://10.0.0.1:50051");
        assertEquals(new ReverseProxyMode("h2c", "10.0.0.1", 50051), withPort);
        assertEquals("10.0.0.1:50051", withPort.hostHeader());
        assertEquals("10.0.0.1:50051", withPort.hostAndPort());
        assertFalse(ReverseProxyMode.parse("http://example.com").h2c());
        assertFalse(ReverseProxyMode.parse("https://example.com").h2c());
        assertThrows(IllegalArgumentException.class, () -> ReverseProxyMode.parse("h2://example.com"));
        assertThrows(IllegalArgumentException.class, () -> ReverseProxyMode.parse("h2c://example.com/path"));
    }

    @Test
    void anHttp1RequestReachesTheUpstreamAsHttp2WithPriorKnowledge() throws Exception {
        List<String> seen = new CopyOnWriteArrayList<>();
        origin = new H2TestOrigin(null, cleartext(), s -> {
            seen.add(s.header(":method") + " " + s.header(":scheme") + " " + s.header(":authority") + " "
                    + s.header(":path"));
            s.readBody();
            s.respond(200, false, "content-type", "text/plain");
            s.data("over h2c".getBytes(StandardCharsets.UTF_8), true);
        });
        HttpProxyServer proxy = reverseTo(origin.port());
        String response = TestSupport.rawExchange(proxy.getListenAddress(),
                "GET /hello?x=1 HTTP/1.1\r\nHost: proxy.test\r\nConnection: close\r\n\r\n");
        assertTrue(response.startsWith("HTTP/1.1 200"), response);
        assertTrue(response.contains("\r\n\r\n8\r\nover h2c\r\n"), response);
        // The connection began with the preface: HTTP/2 from its first byte, no Upgrade, no TLS.
        assertEquals(1, origin.prefaces.get());
        assertEquals(1, origin.accepts.get());
        assertEquals(List.of("GET http 127.0.0.1:" + origin.port() + " /hello?x=1"), seen);
    }

    @Test
    void trailersPassBothWays() throws Exception {
        List<String> seen = new CopyOnWriteArrayList<>();
        origin = new H2TestOrigin(null, cleartext(), s -> {
            byte[] body = s.readBody();
            seen.add(s.header("te") + " " + s.trailer("x-checksum") + " " + new String(body, StandardCharsets.UTF_8));
            s.respond(200, false, "content-type", "text/plain");
            s.data("response".getBytes(StandardCharsets.UTF_8), false);
            s.trailers("grpc-status", "0", "grpc-message", "fine");
        });
        HttpProxyServer proxy = reverseTo(origin.port());
        try (Socket client = new Socket(proxy.getListenAddress().getAddress(), proxy.getListenAddress().getPort())) {
            client.setSoTimeout(10_000);
            OutputStream out = client.getOutputStream();
            TestSupport.write(out, "POST /trailers HTTP/1.1\r\nHost: proxy.test\r\nTE: trailers\r\n"
                    + "Transfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\nX-Checksum: abc\r\n\r\n");
            InputStream in = client.getInputStream();
            String response = TestSupport.readUntil(in, "\r\n0\r\n");
            String trailers = TestSupport.readUntil(in, "\r\n\r\n");
            assertTrue(response.startsWith("HTTP/1.1 200"), response);
            assertTrue(response.contains("response"), response);
            assertTrue(trailers.contains("grpc-status: 0"), trailers);
            assertTrue(trailers.contains("grpc-message: fine"), trailers);
        }
        assertEquals(List.of("trailers abc hello"), seen);
        assertEquals(1, origin.prefaces.get());
    }

    @Test
    void concurrentRequestsShareOneConnection() throws Exception {
        CountDownLatch bothOpen = new CountDownLatch(2);
        origin = new H2TestOrigin(null, cleartext(), s -> {
            // Neither stream is answered until both are open on the connection.
            bothOpen.countDown();
            if (!bothOpen.await(20, TimeUnit.SECONDS)) throw new AssertionError("only one stream arrived");
            s.respond(200, false);
            s.data(s.header(":path").getBytes(StandardCharsets.UTF_8), true);
        });
        HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap()
                .withReverseProxy("h2c://127.0.0.1:" + origin.port()).withHttp2Cleartext(true));
        try (H2TestClient c = H2TestClient.cleartext(proxy.getListenAddress(), "proxy.test").handshake()) {
            c.get(1, "/one");
            c.get(3, "/two");
            H2TestClient.Response one = c.response(1);
            H2TestClient.Response two = c.response(3);
            assertEquals(200, one.status());
            assertEquals("/one", one.text());
            assertEquals(200, two.status());
            assertEquals("/two", two.text());
        }
        assertEquals(1, origin.accepts.get());
        assertEquals(1, origin.prefaces.get());
        assertEquals(2, origin.maxOpenStreams.get());
    }

    @Test
    void aChainedHttpProxyIsAskedForATunnel() throws Exception {
        origin = new H2TestOrigin(null, cleartext(), s -> {
            s.respond(200, false);
            s.data("tunnelled".getBytes(StandardCharsets.UTF_8), true);
        });
        try (ChainTestSupport.RecordingConnectProxy chained = new ChainTestSupport.RecordingConnectProxy()) {
            HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap()
                    .withReverseProxy("h2c://127.0.0.1:" + origin.port())
                    .withChainProxyManager(ChainTestSupport.always(ChainTestSupport.http(chained.address()))));
            String response = TestSupport.rawExchange(proxy.getListenAddress(),
                    "GET /via HTTP/1.1\r\nHost: proxy.test\r\nConnection: close\r\n\r\n");
            assertTrue(response.startsWith("HTTP/1.1 200"), response);
            assertTrue(response.contains("tunnelled"), response);
            // HTTP/2 goes inside a CONNECT tunnel: the chained proxy never sees the preface as a request.
            assertEquals(1, chained.firstHeads.size());
            assertTrue(chained.firstHeads.getFirst().startsWith("CONNECT 127.0.0.1:" + origin.port() + " HTTP/1.1"),
                    chained.firstHeads.toString());
        }
        assertEquals(1, origin.prefaces.get());
    }

    @Test
    void aPooledConnectionThroughAChainedHttpProxyIsATunnelToo() throws Exception {
        origin = new H2TestOrigin(null, cleartext(), s -> {
            s.respond(200, false);
            s.data(s.header(":path").getBytes(StandardCharsets.UTF_8), true);
        });
        try (ChainTestSupport.RecordingConnectProxy chained = new ChainTestSupport.RecordingConnectProxy()) {
            HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap()
                    .withReverseProxy("h2c://127.0.0.1:" + origin.port())
                    .withChainProxyManager(ChainTestSupport.always(ChainTestSupport.http(chained.address())))
                    .withSharedServerConnectionPool(true));
            for (String path : List.of("/one", "/two")) {
                String response = TestSupport.rawExchange(proxy.getListenAddress(),
                        "GET " + path + " HTTP/1.1\r\nHost: proxy.test\r\nConnection: close\r\n\r\n");
                assertTrue(response.startsWith("HTTP/1.1 200"), response);
                assertTrue(response.contains(path), response);
            }
            // One CONNECT: the pooled HTTP/2 connection carries both requests.
            assertEquals(1, chained.firstHeads.size());
            assertTrue(chained.firstHeads.getFirst().startsWith("CONNECT 127.0.0.1:" + origin.port() + " HTTP/1.1"),
                    chained.firstHeads.toString());
        }
        assertEquals(1, origin.prefaces.get());
    }

    @Test
    void theSharedPoolLimitsCountH2cConnections() throws Exception {
        H2TestOrigin.Options options = cleartext();
        options.maxConcurrentStreams = 1;
        CountDownLatch held = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        origin = new H2TestOrigin(null, options, s -> {
            s.readBody();
            if ("/hold".equals(s.header(":path"))) {
                held.countDown();
                if (!release.await(30, TimeUnit.SECONDS)) throw new AssertionError("never released");
            }
            s.respond(200, false);
            s.data(s.header(":path").getBytes(StandardCharsets.UTF_8), true);
        });
        HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap()
                .withReverseProxy("h2c://127.0.0.1:" + origin.port())
                .withSharedServerConnectionPool(true).withMaxConnectionsPerHost(1).withMaxConnections(1)
                .withConnectTimeout(1000));
        try (ExecutorService executor = Executors.newVirtualThreadPerTaskExecutor()) {
            Future<String> first = executor.submit(() -> TestSupport.rawExchange(proxy.getListenAddress(),
                    "GET /hold HTTP/1.1\r\nHost: proxy.test\r\nConnection: close\r\n\r\n"));
            assertTrue(held.await(20, TimeUnit.SECONDS), "the first request never reached the upstream");
            // The one connection the pool allows has no room for another stream, and the pool
            // allows no second connection: the request waits for one, then gets 503.
            String second = TestSupport.rawExchange(proxy.getListenAddress(),
                    "GET /second HTTP/1.1\r\nHost: proxy.test\r\nConnection: close\r\n\r\n");
            assertTrue(second.startsWith("HTTP/1.1 503"), second);
            assertEquals(1, origin.accepts.get());
            release.countDown();
            String response = first.get(20, TimeUnit.SECONDS);
            assertTrue(response.startsWith("HTTP/1.1 200"), response);
            assertTrue(response.contains("/hold"), response);
        } finally {
            release.countDown();
        }
        assertEquals(1, origin.accepts.get());
    }

    @Test
    void tracesSayTheUpstreamIsNotTls() throws Exception {
        origin = new H2TestOrigin(null, cleartext(), s -> {
            s.readBody();
            s.respond(200, false);
            s.data("traced".getBytes(StandardCharsets.UTF_8), true);
        });
        FlowTracerTest.Recording tracer = new FlowTracerTest.Recording();
        HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap()
                .withReverseProxy("h2c://127.0.0.1:" + origin.port()).withTracer(tracer));
        String response = TestSupport.rawExchange(proxy.getListenAddress(),
                "GET /traced HTTP/1.1\r\nHost: proxy.test\r\nConnection: close\r\n\r\n");
        assertTrue(response.startsWith("HTTP/1.1 200"), response);
        assertEquals(1, tracer.traces.size());
        List<String> events = tracer.traces.getFirst().events;
        // HTTP/2 with prior knowledge is plain TCP: an OpenTelemetry client span's url.full is http://.
        assertTrue(events.contains("start 127.0.0.1:" + origin.port() + " direct tls=false"), events.toString());
        assertTrue(events.contains("request tls=false HTTP/2.0"), events.toString());
        assertFalse(events.stream().anyMatch(e -> e.contains("tls=true")), events.toString());
    }

    @Test
    void anUpstreamThatDoesNotSpeakHttp2FailsTheRequestWithoutFallingBack() throws Exception {
        AtomicInteger handled = new AtomicInteger();
        com.sun.net.httpserver.HttpServer http1 = TestSupport.origin(exchange -> {
            handled.incrementAndGet();
            TestSupport.echo().handle(exchange);
        });
        try {
            HttpProxyServer proxy = reverseTo(http1.getAddress().getPort());
            String response = TestSupport.rawExchange(proxy.getListenAddress(),
                    "GET /h1 HTTP/1.1\r\nHost: proxy.test\r\nConnection: close\r\n\r\n");
            assertTrue(response.startsWith("HTTP/1.1 502"), response);
            // The preface is no HTTP/1.1 request, and the proxy never tried one.
            assertEquals(0, handled.get());
        } finally {
            http1.stop(0);
        }
    }

    @Test
    void aWebSocketIsAnExtendedConnectStream() throws Exception {
        H2TestOrigin.Options options = cleartext();
        options.enableConnectProtocol = true;
        List<List<HeaderField>> requests = new CopyOnWriteArrayList<>();
        origin = new H2TestOrigin(null, options, s -> {
            requests.add(s.headers);
            s.respond(200, false);
            InputStream in = s.input();
            WebSocketFrame frame = WebSocketTestSupport.readFrame(in);
            s.data(frame.toWire(false), false);
            s.readBody();
            s.data(new byte[0], true);
        });
        HttpProxyServer proxy = reverseTo(origin.port());
        try (Socket client = new Socket(proxy.getListenAddress().getAddress(), proxy.getListenAddress().getPort())) {
            client.setSoTimeout(10_000);
            TestSupport.write(client.getOutputStream(), webSocketUpgrade());
            InputStream in = client.getInputStream();
            String head = TestSupport.readUntil(in, "\r\n\r\n");
            assertTrue(head.startsWith("HTTP/1.1 101"), head);
            client.getOutputStream().write(WebSocketFrame.text("ping").toWire(true));
            client.getOutputStream().flush();
            assertEquals("ping", WebSocketTestSupport.readFrame(in).payloadAsText());
        }
        assertEquals(1, requests.size());
        List<HeaderField> fields = requests.getFirst();
        assertTrue(fields.contains(new HeaderField(":method", "CONNECT")), fields.toString());
        assertTrue(fields.contains(new HeaderField(":protocol", "websocket")), fields.toString());
        assertTrue(fields.contains(new HeaderField(":scheme", "http")), fields.toString());
        assertEquals(1, origin.prefaces.get());
    }

    @Test
    void aWebSocketToAnUpstreamWithoutExtendedConnectGets502() throws Exception {
        AtomicInteger streams = new AtomicInteger();
        origin = new H2TestOrigin(null, cleartext(), s -> {
            streams.incrementAndGet();
            s.respond(200, true);
        });
        HttpProxyServer proxy = reverseTo(origin.port());
        try (Socket client = new Socket(proxy.getListenAddress().getAddress(), proxy.getListenAddress().getPort())) {
            client.setSoTimeout(10_000);
            TestSupport.write(client.getOutputStream(), webSocketUpgrade());
            String head = TestSupport.readUntil(client.getInputStream(), "\r\n\r\n");
            assertTrue(head.startsWith("HTTP/1.1 502"), head);
        }
        // Only the HTTP/2 connection was made: no HTTP/1.1 connection carried the upgrade.
        assertEquals(1, origin.accepts.get());
        assertEquals(1, origin.prefaces.get());
        assertEquals(0, streams.get());
    }

    private static String webSocketUpgrade() {
        return "GET /chat HTTP/1.1\r\nHost: proxy.test\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                + "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n";
    }

    @Test
    void refusesToStartWithoutHttp2ToServers() {
        IllegalStateException e = assertThrows(IllegalStateException.class, () -> proxies.start(TestBootstrap.bootstrap()
                .withReverseProxy("h2c://127.0.0.1:50051").withHttp2Upstream(false)));
        assertTrue(e.getMessage().contains("h2c://"), e.getMessage());
    }

    @Test
    void grpcioCallsReachACleartextServer() throws Exception {
        try (GrpcPeers.Server server = GrpcPeers.Server.insecure(dir)) {
            HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap().withProxyAlias("h2c-reverse")
                    .withReverseProxy("h2c://127.0.0.1:" + server.port).withHttp2CleartextOnly(true));
            Map<String, Map<String, Object>> results =
                    GrpcPeers.callPlaintext(dir, "127.0.0.1:" + proxy.getListenAddress().getPort());
            GrpcPeers.checkCalls(results, server, "2 h2c-reverse");
        }
    }
}

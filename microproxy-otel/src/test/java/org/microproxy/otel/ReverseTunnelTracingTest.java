package org.microproxy.otel;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.sun.net.httpserver.HttpServer;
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
import java.util.List;
import java.util.Set;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.microproxy.HttpProxyServer;
import org.microproxy.MicroProxy;
import org.microproxy.ReverseTunnelHarness;
import org.microproxy.TestBootstrap;
import org.microproxy.TestSupport;
import org.microproxy.WebSocketTestSupport;
import org.microproxy.http.WebSocketFrame;

/**
 * OpenTelemetry tracing across a reverse tunnel (#94): with {@link Telemetry} on both the relay
 * and the agent ({@link ReverseTunnelHarness}), {@code traceparent} crosses the tunnel so user,
 * relay, agent and origin share one trace id with the parent chain user -&gt; relay SERVER -&gt;
 * relay CLIENT -&gt; agent SERVER -&gt; agent CLIENT -&gt; origin; stripping tracing headers on
 * the relay with {@link Telemetry.WhenStripped#NONE} breaks that chain; and spans and access-log
 * records carry {@code microproxy.tunnel.backend} and {@code microproxy.tunnel.agent} when {@code
 * FlowContext.tunnelBackend()} is present.
 */
@Timeout(value = 120, unit = TimeUnit.SECONDS)
class ReverseTunnelTracingTest {

    private static final String TRACE = "0af7651916cd43dd8448eb211c80319c";
    private static final String PARENT = "b7ad6b7169203331";

    private TestCollector collector;
    private HttpServer origin;
    private HttpClient client;
    private ReverseTunnelHarness tunnel;
    private HttpProxyServer extraProxy;

    @BeforeEach
    void setUp() throws Exception {
        collector = new TestCollector();
        origin = TestSupport.origin(TestSupport.echo());
        client = HttpClient.newHttpClient();
    }

    @AfterEach
    void tearDown() {
        if (extraProxy != null) extraProxy.stop();
        if (tunnel != null) tunnel.close();
        client.close();
        origin.stop(0);
        collector.close();
    }

    private Telemetry.Builder telemetry(String serviceName) {
        return Telemetry.builder()
                .endpoint(collector.endpoint())
                .serviceName(serviceName)
                .metrics(false)
                .logs(false)
                .spanQueue(2048, 512, Duration.ofMillis(20))
                .logQueue(2048, 512, Duration.ofMillis(20))
                .retry(2, Duration.ofMillis(10), Duration.ofMillis(50));
    }

    private ReverseTunnelHarness startTunnel(Telemetry relayTelemetry, Telemetry agentTelemetry) {
        return startTunnel(relayTelemetry, agentTelemetry, false);
    }

    private ReverseTunnelHarness startTunnel(Telemetry relayTelemetry, Telemetry agentTelemetry,
            boolean stripTracingOnRelay) {
        tunnel = ReverseTunnelHarness.builder(TestSupport.url(origin, ""))
                .relay(b -> {
                    relayTelemetry.install(b);
                    if (stripTracingOnRelay) b.withoutTracingHeadersUpstream();
                })
                .agent(agentTelemetry::install)
                .start();
        return tunnel;
    }

    private HttpResponse<String> get(int port, String path, String... headers) {
        HttpRequest.Builder b = HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + path))
                .timeout(Duration.ofSeconds(30));
        for (int i = 0; i < headers.length; i += 2) b.header(headers[i], headers[i + 1]);
        return TestSupport.send(client, b.build());
    }

    private TestCollector.Span awaitSpan(String service, int kind, String path) {
        return collector.awaitSpan(service + " kind=" + kind + " " + path,
                s -> s.kind() == kind && service.equals(s.resource().get("service.name"))
                        && (path == null || path.equals(s.attr("url.path"))));
    }

    @Test
    void httpRequestAcrossTunnelSharesOneTraceAndSetsTunnelAttributes() {
        startTunnel(telemetry("relay").build(), telemetry("agent").build());

        HttpResponse<String> response = get(tunnel.userAddress().getPort(), "/items?id=7",
                "traceparent", "00-" + TRACE + "-" + PARENT + "-01",
                "tracestate", "rojo=00f067aa0ba902b7",
                "X-Request-Id", "tunnel-req-1");
        assertEquals(200, response.statusCode());

        TestCollector.Span relayServer = awaitSpan("relay", 2, "/items");
        TestCollector.Span relayClient = collector.awaitSpan("relay client span",
                s -> s.kind() == 3 && "relay".equals(s.resource().get("service.name"))
                        && relayServer.spanId().equals(s.parentSpanId()));
        TestCollector.Span agentServer = awaitSpan("agent", 2, "/items");
        TestCollector.Span agentClient = collector.awaitSpan("agent client span",
                s -> s.kind() == 3 && "agent".equals(s.resource().get("service.name"))
                        && agentServer.spanId().equals(s.parentSpanId()));

        // One trace id from user through relay and agent to origin, with the exact parent chain.
        assertEquals(TRACE, relayServer.traceId());
        assertEquals(PARENT, relayServer.parentSpanId());
        assertEquals("rojo=00f067aa0ba902b7", relayServer.traceState());

        assertEquals(TRACE, relayClient.traceId());
        assertEquals(relayServer.spanId(), relayClient.parentSpanId());

        assertEquals(TRACE, agentServer.traceId());
        assertEquals(relayClient.spanId(), agentServer.parentSpanId(),
                "agent SERVER span must be parented to relay CLIENT span");
        assertEquals("rojo=00f067aa0ba902b7", agentServer.traceState());

        assertEquals(TRACE, agentClient.traceId());
        assertEquals(agentServer.spanId(), agentClient.parentSpanId());

        assertEquals(List.of("00-" + TRACE + "-" + agentClient.spanId() + "-01"),
                TestSupport.echoedHeader(response.body(), "traceparent"));
        assertEquals(List.of("rojo=00f067aa0ba902b7"), TestSupport.echoedHeader(response.body(), "tracestate"));
        assertEquals(List.of("tunnel-req-1"), TestSupport.echoedHeader(response.body(), "x-request-id"));
        assertEquals("tunnel-req-1", relayServer.attr("guid:x-request-id"));
        assertEquals("tunnel-req-1", agentServer.attr("guid:x-request-id"));

        // Reverse-tunnel span attributes on relay and agent.
        assertEquals(ReverseTunnelHarness.BACKEND, relayServer.attr("microproxy.tunnel.backend"));
        assertEquals("harness#1", relayServer.attr("microproxy.tunnel.agent"));
        assertEquals("tunnel:" + ReverseTunnelHarness.BACKEND, relayServer.attr("upstream_cluster"));
        assertEquals("HTTP/2", relayServer.attr("microproxy.upstream_protocol"));
        assertEquals("tunnel:" + ReverseTunnelHarness.BACKEND, relayClient.attr("upstream_cluster"));
        assertEquals("2", relayClient.attr("network.protocol.version"));
        assertNull(relayClient.attr("url.full"), "relay CLIENT span must not emit synthetic tunnel:<backend> URL");
        assertNull(relayClient.attr("server.address"), "relay CLIENT span must not parse tunnel:<backend> as host");
        assertNull(relayClient.attr("server.port"), "relay CLIENT span must not parse tunnel:<backend> as port");
        assertEquals(ReverseTunnelHarness.BACKEND, relayClient.attr("microproxy.tunnel.backend"));
        assertEquals("harness#1", relayClient.attr("microproxy.tunnel.agent"));

        assertEquals(ReverseTunnelHarness.BACKEND, agentServer.attr("microproxy.tunnel.backend"));
        assertEquals("tunnel-0@" + tunnel.agentRelay(), agentServer.attr("microproxy.tunnel.agent"));
        assertEquals("2", agentServer.attr("network.protocol.version"));
        assertEquals("127.0.0.1", agentClient.attr("server.address"));
        assertEquals((long) origin.getAddress().getPort(), agentClient.attr("server.port"));
    }

    @Test
    void newTraceStartedAtRelayCrossesTunnelToAgentAndOrigin() {
        startTunnel(telemetry("relay").build(), telemetry("agent").build());

        HttpResponse<String> response = get(tunnel.userAddress().getPort(), "/fresh");
        assertEquals(200, response.statusCode());

        TestCollector.Span relayServer = awaitSpan("relay", 2, "/fresh");
        TestCollector.Span relayClient = collector.awaitSpan("relay client span",
                s -> s.kind() == 3 && "relay".equals(s.resource().get("service.name"))
                        && relayServer.spanId().equals(s.parentSpanId()));
        TestCollector.Span agentServer = awaitSpan("agent", 2, "/fresh");
        TestCollector.Span agentClient = collector.awaitSpan("agent client span",
                s -> s.kind() == 3 && "agent".equals(s.resource().get("service.name"))
                        && agentServer.spanId().equals(s.parentSpanId()));

        assertNull(relayServer.parentSpanId());
        assertEquals(relayServer.traceId(), relayClient.traceId());
        assertEquals(relayServer.traceId(), agentServer.traceId());
        assertEquals(relayClient.spanId(), agentServer.parentSpanId());
        assertEquals(relayServer.traceId(), agentClient.traceId());
        assertEquals(List.of("00-" + relayServer.traceId() + "-" + agentClient.spanId() + "-01"),
                TestSupport.echoedHeader(response.body(), "traceparent"));

        String requestId = TestSupport.echoedHeader(response.body(), "x-request-id").getFirst();
        assertNotNull(requestId);
        assertEquals(requestId, relayServer.attr("guid:x-request-id"));
        assertEquals(requestId, agentServer.attr("guid:x-request-id"));
        assertEquals(ReverseTunnelHarness.BACKEND, relayServer.attr("microproxy.tunnel.backend"));
        assertEquals(ReverseTunnelHarness.BACKEND, agentServer.attr("microproxy.tunnel.backend"));
    }

    @Test
    void strippingTracingHeadersOnRelayWithWhenStrippedNoneBreaksTheTraceChain() {
        startTunnel(
                telemetry("relay").whenStripped(Telemetry.WhenStripped.NONE).build(),
                telemetry("agent").build(),
                true);

        HttpResponse<String> response = get(tunnel.userAddress().getPort(), "/broken",
                "traceparent", "00-" + TRACE + "-" + PARENT + "-01",
                "tracestate", "rojo=1",
                "baggage", "user=alice");
        assertEquals(200, response.statusCode());

        TestCollector.Span relayServer = awaitSpan("relay", 2, "/broken");
        TestCollector.Span agentServer = awaitSpan("agent", 2, "/broken");
        TestCollector.Span agentClient = collector.awaitSpan("agent client span",
                s -> s.kind() == 3 && "agent".equals(s.resource().get("service.name"))
                        && agentServer.spanId().equals(s.parentSpanId()));

        // The relay still traces the incoming request, with tunnel attributes.
        assertEquals(TRACE, relayServer.traceId());
        assertEquals(PARENT, relayServer.parentSpanId());
        assertEquals(ReverseTunnelHarness.BACKEND, relayServer.attr("microproxy.tunnel.backend"));
        assertEquals("harness#1", relayServer.attr("microproxy.tunnel.agent"));

        // Stripping tracing headers with WhenStripped.NONE breaks the chain across the tunnel.
        assertNotEquals(TRACE, agentServer.traceId(), "agent must start a new trace when relay strips traceparent");
        assertNull(agentServer.parentSpanId(), "agent must have no parent span");
        assertEquals("", agentServer.traceState());
        assertEquals(agentServer.traceId(), agentClient.traceId());
        assertEquals(List.of("00-" + agentServer.traceId() + "-" + agentClient.spanId() + "-01"),
                TestSupport.echoedHeader(response.body(), "traceparent"));
        assertEquals(List.of(), TestSupport.echoedHeader(response.body(), "tracestate"));
        assertEquals(List.of(), TestSupport.echoedHeader(response.body(), "baggage"));
        assertEquals(ReverseTunnelHarness.BACKEND, agentServer.attr("microproxy.tunnel.backend"));
        assertEquals("tunnel-0@" + tunnel.agentRelay(), agentServer.attr("microproxy.tunnel.agent"));
    }

    @Test
    void strippingTracingHeadersWithDefaultOwnModeDropsClientStateButKeepsRelayContext() {
        startTunnel(telemetry("relay").build(), telemetry("agent").build(), true);

        HttpResponse<String> response = get(tunnel.userAddress().getPort(), "/own",
                "traceparent", "00-" + TRACE + "-" + PARENT + "-01",
                "tracestate", "rojo=1",
                "baggage", "user=alice");
        assertEquals(200, response.statusCode());

        TestCollector.Span relayServer = awaitSpan("relay", 2, "/own");
        TestCollector.Span relayClient = collector.awaitSpan("relay client span",
                s -> s.kind() == 3 && "relay".equals(s.resource().get("service.name"))
                        && relayServer.spanId().equals(s.parentSpanId()));
        TestCollector.Span agentServer = awaitSpan("agent", 2, "/own");
        TestCollector.Span agentClient = collector.awaitSpan("agent client span",
                s -> s.kind() == 3 && "agent".equals(s.resource().get("service.name"))
                        && agentServer.spanId().equals(s.parentSpanId()));

        assertEquals(TRACE, agentServer.traceId());
        assertEquals(relayClient.spanId(), agentServer.parentSpanId());
        assertEquals("", agentServer.traceState());
        assertEquals(List.of("00-" + TRACE + "-" + agentClient.spanId() + "-01"),
                TestSupport.echoedHeader(response.body(), "traceparent"));
        assertEquals(List.of(), TestSupport.echoedHeader(response.body(), "tracestate"));
        assertEquals(List.of(), TestSupport.echoedHeader(response.body(), "baggage"));
    }

    @Test
    void unsampledTracePropagatesAcrossTunnelWithoutExportingSpans() {
        startTunnel(telemetry("relay").build(), telemetry("agent").build());

        HttpResponse<String> unsampled = get(tunnel.userAddress().getPort(), "/unsampled",
                "traceparent", "00-" + TRACE + "-" + PARENT + "-00");
        assertEquals(200, unsampled.statusCode());
        String traceparent = TestSupport.echoedHeader(unsampled.body(), "traceparent").getFirst();
        assertTrue(traceparent.startsWith("00-" + TRACE + "-") && traceparent.endsWith("-00"), traceparent);
        assertNotEquals(PARENT, traceparent.substring(36, 52), "origin must see the agent's span id, not the user's");

        // Send a sampled request afterwards and flush both proxies; the unsampled trace must never appear.
        assertEquals(200, get(tunnel.userAddress().getPort(), "/sampled").statusCode());
        awaitSpan("relay", 2, "/sampled");
        awaitSpan("agent", 2, "/sampled");
        tunnel.relay().stop();
        tunnel.agent().stop();
        assertTrue(collector.spans.stream().noneMatch(s -> s.traceId().equals(TRACE)), collector.spans.toString());
    }

    @Test
    void unservedRelayRequestRecordsBackendWithoutAgent() {
        startTunnel(telemetry("relay").build(), telemetry("agent").build());
        tunnel.agent().abort();
        tunnel.awaitAgents(0);

        HttpResponse<String> response = get(tunnel.userAddress().getPort(), "/nobody",
                "traceparent", "00-" + TRACE + "-" + PARENT + "-01");
        assertEquals(503, response.statusCode());

        TestCollector.Span relayServer = awaitSpan("relay", 2, "/nobody");
        assertEquals(TRACE, relayServer.traceId());
        assertEquals(PARENT, relayServer.parentSpanId());
        assertEquals(503L, relayServer.attr("http.response.status_code"));
        assertEquals("UH", relayServer.attr("response_flags"));
        assertEquals(2, relayServer.statusCode());
        assertEquals(ReverseTunnelHarness.BACKEND, relayServer.attr("microproxy.tunnel.backend"));
        assertNull(relayServer.attr("microproxy.tunnel.agent"), "no agent served the 503 request");
    }

    @Test
    void tcpTunnelThroughRelayAndAgentCarriesTunnelAttributesAndOneTrace() throws Exception {
        try (TestSupport.RawServer echo = TestSupport.rawServer(s -> {
            byte[] b = s.getInputStream().readNBytes(5);
            s.getOutputStream().write(b);
            s.getOutputStream().flush();
        })) {
            int port = echo.port();
            tunnel = ReverseTunnelHarness.builder(TestSupport.url(origin, ""))
                    .relay(telemetry("relay").build()::install)
                    .agent(telemetry("agent").build()::install)
                    .agentOptions(a -> a.tcpPorts(Set.of(port)))
                    .start();
            try (Socket s = new Socket(TestSupport.LOOPBACK, tunnel.userAddress().getPort())) {
                s.setSoTimeout(20_000);
                TestSupport.write(s.getOutputStream(), "CONNECT notebooks.relay.test:" + port
                        + " HTTP/1.1\r\nHost: notebooks.relay.test:" + port
                        + "\r\ntraceparent: 00-" + TRACE + "-" + PARENT + "-01\r\n\r\n");
                assertTrue(TestSupport.readUntil(s.getInputStream(), "\r\n\r\n").startsWith("HTTP/1.1 200"));
                TestSupport.write(s.getOutputStream(), "hello");
                assertEquals("hello", new String(s.getInputStream().readNBytes(5), StandardCharsets.US_ASCII));
                s.shutdownOutput();
                s.getInputStream().readAllBytes();
            }

            TestCollector.Span relayTunnel = collector.awaitSpan("relay tunnel span",
                    sp -> sp.kind() == 1 && "relay".equals(sp.resource().get("service.name")));
            TestCollector.Span agentTunnel = collector.awaitSpan("agent tunnel span",
                    sp -> sp.kind() == 1 && "agent".equals(sp.resource().get("service.name")));
            TestCollector.Span agentConnection = collector.awaitSpan("agent TCP connection span",
                    sp -> sp.kind() == 3 && "agent".equals(sp.resource().get("service.name")));

            assertEquals(TRACE, relayTunnel.traceId());
            assertEquals(PARENT, relayTunnel.parentSpanId());
            assertEquals(TRACE, agentTunnel.traceId());
            assertEquals(relayTunnel.spanId(), agentTunnel.parentSpanId());
            assertEquals(TRACE, agentConnection.traceId());
            assertEquals(agentTunnel.spanId(), agentConnection.parentSpanId());

            assertEquals(ReverseTunnelHarness.BACKEND, relayTunnel.attr("microproxy.tunnel.backend"));
            assertEquals("harness#1", relayTunnel.attr("microproxy.tunnel.agent"));
            assertEquals(ReverseTunnelHarness.BACKEND, agentTunnel.attr("microproxy.tunnel.backend"));
            assertEquals("tunnel-0@" + tunnel.agentRelay(), agentTunnel.attr("microproxy.tunnel.agent"));
        }
    }

    @Test
    void otlpAccessLogsCarryTunnelAttributesAndNonTunnelFlowsOmitThem() {
        startTunnel(telemetry("relay").logs(true).build(), telemetry("agent").logs(true).build());
        extraProxy = telemetry("plain").logs(true).build()
                .install(TestBootstrap.bootstrap().withPort(0).withReverseProxy(TestSupport.url(origin, "")))
                .start();

        assertEquals(200, get(tunnel.userAddress().getPort(), "/logged",
                "traceparent", "00-" + TRACE + "-" + PARENT + "-01").statusCode());
        TestCollector.Span relayServer = awaitSpan("relay", 2, "/logged");
        TestCollector.Span agentServer = awaitSpan("agent", 2, "/logged");

        TestCollector.Log relayLog = collector.awaitLog("relay access log",
                l -> relayServer.spanId().equals(l.spanId()));
        TestCollector.Log agentLog = collector.awaitLog("agent access log",
                l -> agentServer.spanId().equals(l.spanId()));
        assertEquals(TRACE, relayLog.traceId());
        assertEquals(ReverseTunnelHarness.BACKEND, relayLog.attributes().get("microproxy.tunnel.backend"));
        assertEquals("harness#1", relayLog.attributes().get("microproxy.tunnel.agent"));
        assertEquals(TRACE, agentLog.traceId());
        assertEquals(ReverseTunnelHarness.BACKEND, agentLog.attributes().get("microproxy.tunnel.backend"));
        assertEquals("tunnel-0@" + tunnel.agentRelay(), agentLog.attributes().get("microproxy.tunnel.agent"));

        // An ordinary reverse proxy flow must not carry tunnel attributes.
        assertEquals(200, get(extraProxy.getListenAddress().getPort(), "/direct",
                "traceparent", "00-" + TRACE + "-" + PARENT + "-01").statusCode());
        TestCollector.Span plainServer = awaitSpan("plain", 2, "/direct");
        assertNull(plainServer.attr("microproxy.tunnel.backend"));
        assertNull(plainServer.attr("microproxy.tunnel.agent"));
        TestCollector.Log plainLog = collector.awaitLog("plain access log",
                l -> plainServer.spanId().equals(l.spanId()));
        assertNull(plainLog.attributes().get("microproxy.tunnel.backend"));
        assertNull(plainLog.attributes().get("microproxy.tunnel.agent"));
    }

    @Test
    void numericBackendRelayClientSpanOmitsSyntheticHostPortWhileRealTunnelHostIsPreserved() throws Exception {
        // Backend "8080" is valid (TunnelPrincipal.isValidBackend): the relay CLIENT span must not
        // parse "tunnel:8080" as host "tunnel" + port 8080, while an agent targeting an actual
        // origin literally named "tunnel:8080" must still record url.full/server.address/server.port.
        int originPort = origin.getAddress().getPort();
        tunnel = ReverseTunnelHarness.builder("http://tunnel:8080")
                .backend("8080")
                .relay(telemetry("relay").build()::install)
                .agent(b -> {
                    telemetry("agent").build().install(b);
                    b.withServerResolver((host, port) -> "tunnel".equals(host) && port == 8080
                            ? new InetSocketAddress(TestSupport.LOOPBACK, originPort)
                            : new InetSocketAddress(host, port));
                })
                .start();

        HttpResponse<String> response = get(tunnel.userAddress().getPort(), "/items?id=7",
                "traceparent", "00-" + TRACE + "-" + PARENT + "-01");
        assertEquals(200, response.statusCode());

        TestCollector.Span relayServer = awaitSpan("relay", 2, "/items");
        TestCollector.Span relayClient = collector.awaitSpan("relay client span",
                s -> s.kind() == 3 && "relay".equals(s.resource().get("service.name"))
                        && relayServer.spanId().equals(s.parentSpanId()));
        TestCollector.Span agentServer = awaitSpan("agent", 2, "/items");
        TestCollector.Span agentClient = collector.awaitSpan("agent client span",
                s -> s.kind() == 3 && "agent".equals(s.resource().get("service.name"))
                        && agentServer.spanId().equals(s.parentSpanId()));

        assertEquals("tunnel:8080", relayClient.attr("upstream_cluster"));
        assertEquals("2", relayClient.attr("network.protocol.version"));
        assertNull(relayClient.attr("server.port"), "relay CLIENT span must not fabricate server.port=8080");
        assertNull(relayClient.attr("server.address"), "relay CLIENT span must not emit bogus server.address=tunnel");
        assertNull(relayClient.attr("url.full"), "relay CLIENT span must not emit synthetic https://tunnel:8080/...");
        assertEquals("8080", relayClient.attr("microproxy.tunnel.backend"));
        assertEquals("harness#1", relayClient.attr("microproxy.tunnel.agent"));

        assertEquals("http://tunnel:8080/items?id=██", agentClient.attr("url.full"));
        URI parsed = URI.create((String) agentClient.attr("url.full")).parseServerAuthority();
        assertEquals("tunnel", parsed.getHost());
        assertEquals(8080, parsed.getPort());
        assertEquals("tunnel", agentClient.attr("server.address"));
        assertEquals(8080L, agentClient.attr("server.port"));
        assertEquals("tunnel:8080", agentClient.attr("upstream_cluster"));
        assertNull(agentClient.attr("microproxy.tunnel.backend"));
        assertNull(agentClient.attr("microproxy.tunnel.agent"));
    }

    @Test
    void webSocketAcrossTunnelSharesOneTraceWithoutSyntheticRelayHostAttributes() throws Exception {
        String key = "dGhlIHNhbXBsZSBub25jZQ==";
        try (WebSocketTestSupport.EchoServer wsOrigin = new WebSocketTestSupport.EchoServer()) {
            tunnel = ReverseTunnelHarness.builder("http://127.0.0.1:" + wsOrigin.raw().port())
                    .relay(telemetry("relay").build()::install)
                    .agent(telemetry("agent").build()::install)
                    .start();

            try (Socket s = new Socket(TestSupport.LOOPBACK, tunnel.userAddress().getPort())) {
                s.setSoTimeout(30_000);
                InputStream in = s.getInputStream();
                OutputStream out = s.getOutputStream();
                TestSupport.write(out, "GET /chat?room=1 HTTP/1.1\r\n"
                        + "Host: notebooks.relay.test\r\n"
                        + "Upgrade: websocket\r\nConnection: Upgrade\r\n"
                        + "Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: " + key + "\r\n"
                        + "traceparent: 00-" + TRACE + "-" + PARENT + "-01\r\n\r\n");
                String head = TestSupport.readUntil(in, "\r\n\r\n");
                assertTrue(head.startsWith("HTTP/1.1 101"), head);
                WebSocketTestSupport.sendFromClient(out, WebSocketFrame.text("ping"));
                assertEquals("echo:ping", WebSocketTestSupport.readFrame(in).payloadAsText());
                WebSocketTestSupport.sendFromClient(out, WebSocketFrame.close(1000, "bye"));
                assertTrue(WebSocketTestSupport.readFrame(in).isClose());
            }

            TestCollector.Span relayWs = collector.awaitSpan("relay websocket span",
                    sp -> sp.kind() == 1 && "relay".equals(sp.resource().get("service.name")));
            TestCollector.Span relayClient = collector.awaitSpan("relay websocket client span",
                    sp -> sp.kind() == 3 && "relay".equals(sp.resource().get("service.name"))
                            && relayWs.spanId().equals(sp.parentSpanId()));
            TestCollector.Span agentWs = collector.awaitSpan("agent websocket span",
                    sp -> sp.kind() == 1 && "agent".equals(sp.resource().get("service.name")));
            TestCollector.Span agentClient = collector.awaitSpan("agent websocket client span",
                    sp -> sp.kind() == 3 && "agent".equals(sp.resource().get("service.name"))
                            && agentWs.spanId().equals(sp.parentSpanId()));

            assertEquals(TRACE, relayWs.traceId());
            assertEquals(PARENT, relayWs.parentSpanId());
            assertEquals(TRACE, relayClient.traceId());
            assertEquals(TRACE, agentWs.traceId());
            assertEquals(relayClient.spanId(), agentWs.parentSpanId());
            assertEquals(TRACE, agentClient.traceId());

            assertEquals("tunnel:" + ReverseTunnelHarness.BACKEND, relayClient.attr("upstream_cluster"));
            assertEquals("2", relayClient.attr("network.protocol.version"));
            assertNull(relayClient.attr("server.address"), "relay WebSocket CLIENT span must not emit server.address=tunnel");
            assertNull(relayClient.attr("url.full"), "relay WebSocket CLIENT span must not emit synthetic URL");
            assertNull(relayClient.attr("server.port"), "relay WebSocket CLIENT span must not emit server.port");
            assertEquals(ReverseTunnelHarness.BACKEND, relayClient.attr("microproxy.tunnel.backend"));
            assertEquals("harness#1", relayClient.attr("microproxy.tunnel.agent"));

            assertEquals("http://127.0.0.1:" + wsOrigin.raw().port() + "/chat?room=██", agentClient.attr("url.full"));
            assertEquals("127.0.0.1", agentClient.attr("server.address"));
            assertEquals((long) wsOrigin.raw().port(), agentClient.attr("server.port"));
        }
    }
}

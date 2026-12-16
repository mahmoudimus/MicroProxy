package org.microproxy.impl;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.sun.net.httpserver.HttpServer;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeMap;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Consumer;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocket;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.microproxy.FlowRecord;
import org.microproxy.CircuitBreakers;
import org.microproxy.H3TestClient;
import org.microproxy.HttpProxyServer;
import org.microproxy.HttpProxyServerBootstrap;
import org.microproxy.MicroProxy;
import org.microproxy.OutlierDetection;
import org.microproxy.OverloadAction;
import org.microproxy.OverloadManager;
import org.microproxy.AuthResult;
import org.microproxy.ProxyAuthenticator;
import org.microproxy.TestBootstrap;
import org.microproxy.TunnelAuthenticator;
import org.microproxy.TunnelPrincipal;
import org.microproxy.RecordedFlows;
import org.microproxy.RelayOptions;
import org.microproxy.ResponseFlag;
import org.microproxy.RetryBackoff;
import org.microproxy.RetryPolicy;
import org.microproxy.SslContextSource;
import org.microproxy.TestSupport;
import org.microproxy.TunnelTestAgent;
import org.microproxy.TunnelTokens;
import org.microproxy.tls.CertificateAuthority;
import org.microproxy.tls.CertificateAuthorityMitmManager;
import org.microproxy.tls.SelfSignedSslContextSource;
import org.microproxy.stats.Gauge;
import org.microproxy.stats.StatsRegistry;

/**
 * A relay's user requests ({@code withRelay}) going down its agents' tunnels: a relay started as
 * any proxy, with fake agents that dial its tunnel port, upgrade and serve HTTP/2 on the connection
 * ({@link TunnelTestAgent}), and users on its HTTP/1, HTTP/2 and HTTP/3 listeners. Every request
 * goes to the {@linkplain RelayOptions#defaultBackend() default backend}.
 */
class TunnelRelayTest {

    private static final CertificateAuthority CA = CertificateAuthority.generate("relay-test-ca");
    private static final SSLContext TUNNEL_TLS = CA.serverContext("localhost");
    private static final SSLContext AGENT_TLS = CA.clientContext();
    private static final String TOKEN = "n0tebooks-t0ken";
    private static final TunnelTokens TOKENS = TunnelTokens.parse("notebooks=" + TOKEN, "test");

    private final List<AutoCloseable> closing = new CopyOnWriteArrayList<>();
    private final List<HttpProxyServer> servers = new CopyOnWriteArrayList<>();
    private final RecordedFlows flows = new RecordedFlows();

    @AfterEach
    void tearDown() throws Exception {
        for (AutoCloseable c : closing) c.close();
        servers.forEach(HttpProxyServer::abort);
    }

    // ---- helpers -------------------------------------------------------------------------------

    private static RelayOptions.Builder options() {
        SslContextSource tls = () -> TUNNEL_TLS;
        return RelayOptions.builder().authenticator(TOKENS).tunnelPort(0).tls(tls).defaultBackend("notebooks");
    }

    /** A relay on any port, its agents on a tunnel port of its own, configured further by {@code more}. */
    private DefaultHttpProxyServer relay(RelayOptions.Builder options, Consumer<HttpProxyServerBootstrap> more) {
        HttpProxyServerBootstrap b = TestBootstrap.bootstrap().withPort(0).withRelay(options.build()).plusActivityTracker(flows);
        more.accept(b);
        DefaultHttpProxyServer server = (DefaultHttpProxyServer) b.start();
        servers.add(server);
        return server;
    }

    private DefaultHttpProxyServer relay() {
        return relay(options(), b -> {});
    }

    private static TunnelListener listener(DefaultHttpProxyServer relay) {
        return (TunnelListener) relay.tunnel;
    }

    /** A fake agent of the default backend, connected and serving: its tunnel is up once this returns. */
    private TunnelTestAgent agent(DefaultHttpProxyServer relay, String name, long maxStreams, Consumer<TunnelTestAgent> setup)
            throws IOException {
        return agent(relay, "notebooks", TOKEN, name, maxStreams, setup);
    }

    /**
     * A fake agent of {@code backend}, connected with {@code token} and serving: its tunnel is up
     * once this returns.
     */
    private TunnelTestAgent agent(DefaultHttpProxyServer relay, String backend, String token, String name,
            long maxStreams, Consumer<TunnelTestAgent> setup) throws IOException {
        TunnelRegistry registry = relay.tunnels;
        int before = registry.tunnels(backend).size();
        Socket plain = new Socket(TestSupport.LOOPBACK, listener(relay).address().getPort());
        closing.add(plain);
        SSLSocket s = (SSLSocket) AGENT_TLS.getSocketFactory().createSocket(plain, "localhost", plain.getPort(), true);
        closing.add(s);
        s.setUseClientMode(true);
        s.startHandshake();
        s.setSoTimeout(20_000);
        TunnelHandshake.writeRequest(s.getOutputStream(), "localhost", TunnelHandshake.PATH, backend, token);
        TunnelHandshake.readResponse(s.getInputStream());
        s.setSoTimeout(0);
        TunnelTestAgent agent = new TunnelTestAgent(name, maxStreams);
        closing.add(agent);
        setup.accept(agent);
        agent.serve(s);
        TestSupport.eventually("the tunnel of " + name, () -> registry.tunnels(backend).size() == before + 1);
        return agent;
    }

    private TunnelTestAgent agent(DefaultHttpProxyServer relay, String name) throws IOException {
        return agent(relay, name, -1, a -> {});
    }

    /** One HTTP/1.1 response: status, fields (lower-case names) and body. */
    record Response(int status, Map<String, String> headers, String body) {
        String header(String name) {
            return headers.get(name);
        }
    }

    /** Sends {@code request} (a head, CRLFs and all) to the relay's listener and reads one response. */
    private static Response http1(HttpProxyServer relay, String request) throws IOException {
        try (Socket s = new Socket(TestSupport.LOOPBACK, relay.getListenAddress().getPort())) {
            s.setSoTimeout(20_000);
            TestSupport.write(s.getOutputStream(), request);
            return read(s.getInputStream());
        }
    }

    private static Response get(HttpProxyServer relay, String path) throws IOException {
        return http1(relay, "GET " + path + " HTTP/1.1\r\nHost: notebooks.relay.test\r\n\r\n");
    }

    private static Response read(InputStream in) throws IOException {
        String head = TestSupport.readUntil(in, "\r\n\r\n");
        if (head.isEmpty()) throw new IOException("the relay closed the connection without a response");
        String[] lines = head.split("\r\n");
        int status = Integer.parseInt(lines[0].split(" ")[1]);
        Map<String, String> headers = new TreeMap<>();
        for (int i = 1; i < lines.length; i++) {
            int colon = lines[i].indexOf(':');
            if (colon > 0) headers.put(lines[i].substring(0, colon).strip().toLowerCase(Locale.ROOT), lines[i].substring(colon + 1).strip());
        }
        String length = headers.get("content-length");
        ByteArrayOutputStream body = new ByteArrayOutputStream();
        if (length != null) {
            body.write(in.readNBytes(Integer.parseInt(length)));
        } else if ("chunked".equalsIgnoreCase(headers.get("transfer-encoding"))) {
            while (true) {
                int size = Integer.parseInt(TestSupport.readUntil(in, "\r\n").strip(), 16);
                body.write(in.readNBytes(size));
                TestSupport.readUntil(in, "\r\n");
                if (size == 0) break;
            }
        }
        return new Response(status, headers, body.toString(StandardCharsets.UTF_8));
    }

    /** The access-log record of the request for {@code path}, once the relay has written it. */
    private FlowRecord record(String path) {
        return flows.await("the record of " + path, r -> r.request() != null && path.equals(r.request().uri()));
    }

    // ---- user requests reach the backend through the tunnel ----------------------------------

    @Test
    void anHttp1RequestGoesDownTheTunnelWithTheUsersHost() throws Exception {
        DefaultHttpProxyServer relay = relay();
        TunnelTestAgent agent = agent(relay, "a");
        Response r = get(relay, "/notebooks/1?x=2");
        assertEquals(200, r.status());
        assertEquals("a GET /notebooks/1?x=2", r.body());
        assertEquals("notebooks.relay.test", r.header("x-tunnel-authority"), "the user's Host is kept, not rewritten");
        assertEquals(List.of("GET notebooks.relay.test /notebooks/1?x=2"), agent.requests());
        FlowRecord record = record("/notebooks/1?x=2");
        assertEquals(Set.of(), record.responseFlags());
        assertEquals("HTTP/2", record.upstreamProtocol());
    }

    @Test
    void aBackendWithoutAnAgentIs503WithNoHealthyUpstream() throws Exception {
        DefaultHttpProxyServer relay = relay();
        Response r = get(relay, "/nobody");
        assertEquals(503, r.status());
        assertTrue(r.body().contains("no tunnel agent connected"), r.body());
        FlowRecord record = record("/nobody");
        assertEquals(Set.of(ResponseFlag.NO_HEALTHY_UPSTREAM), record.responseFlags());
        assertEquals("proxy_failure:no_tunnel_agent", record.responseCodeDetails());
    }

    @Test
    void withoutADefaultBackendARequestHasNoRoute() throws Exception {
        DefaultHttpProxyServer relay = relay(options().defaultBackend(null), b -> {});
        agent(relay, "a");
        Response r = get(relay, "/where");
        assertEquals(502, r.status());
        assertEquals(Set.of(ResponseFlag.NO_ROUTE_FOUND), record("/where").responseFlags());
    }

    @Test
    void anAbsoluteFormRequestForAnotherHostStillGoesDownTheTunnel() throws Exception {
        AtomicInteger reached = new AtomicInteger();
        HttpServer elsewhere = TestSupport.origin(exchange -> {
            reached.incrementAndGet();
            TestSupport.fixed(200, "elsewhere").handle(exchange);
        });
        closing.add(() -> elsewhere.stop(0));
        String authority = "127.0.0.1:" + elsewhere.getAddress().getPort();
        DefaultHttpProxyServer relay = relay();
        TunnelTestAgent agent = agent(relay, "a");
        Response r = http1(relay, "GET http://" + authority + "/elsewhere HTTP/1.1\r\nHost: " + authority + "\r\n\r\n");
        assertEquals(200, r.status());
        assertEquals("a GET /elsewhere", r.body(), "origin-form at the agent");
        assertEquals(authority, r.header("x-tunnel-authority"));
        assertEquals(0, reached.get(), "the host the URI names is never connected to");
        assertEquals(1, agent.streams());
    }

    @Test
    void aConnectGoesDownATunnelForItsBackendsPortAndGetsTheAgentsAnswer() throws Exception {
        DefaultHttpProxyServer relay = relay();
        TunnelTestAgent agent = agent(relay, "a");
        Response r = http1(relay, "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n");
        assertEquals(403, r.status(), "the agent's answer (this one allows no TCP port)");
        assertEquals(List.of("CONNECT notebooks:443 null"), agent.requests(),
                "the backend's port: the relay never names the host the user asked for");
    }

    @Test
    void mitmAndConnectUdpAreOffOnARelayEvenWhenSet() throws Exception {
        CertificateAuthority proxyCa = CertificateAuthority.generate("relay-mitm-ca");
        DefaultHttpProxyServer relay = relay(options(), b -> b
                .withManInTheMiddle(new CertificateAuthorityMitmManager(proxyCa, CA.clientContext()))
                .withConnectUdp(true));
        assertNull(relay.connectUdpTemplate, "no CONNECT-UDP");
        TunnelTestAgent agent = agent(relay, "a");
        Response connect = http1(relay, "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n");
        assertEquals(403, connect.status(), "not intercepted: the CONNECT went to the agent, which refused it");
        // A CONNECT-UDP upgrade is an ordinary request for the backend.
        Response udp = http1(relay, "GET /.well-known/masque/udp/127.0.0.1/53/ HTTP/1.1\r\nHost: notebooks.relay.test\r\n"
                + "Connection: Upgrade\r\nUpgrade: connect-udp\r\nCapsule-Protocol: ?1\r\n\r\n");
        assertEquals(200, udp.status());
        assertEquals("a GET /.well-known/masque/udp/127.0.0.1/53/", udp.body());
        assertEquals(2, agent.streams());
    }

    // ---- listeners -----------------------------------------------------------------------------

    @Test
    void usersOnTheTlsListenerOverHttp1Http2AndHttp3() throws Exception {
        SelfSignedSslContextSource tls = new SelfSignedSslContextSource();
        DefaultHttpProxyServer relay = relay(options(), b -> b.withSslContextSource(tls).withHttp3(true));
        TunnelTestAgent agent = agent(relay, "a");
        for (java.net.http.HttpClient.Version version : List.of(java.net.http.HttpClient.Version.HTTP_1_1,
                java.net.http.HttpClient.Version.HTTP_2)) {
            java.net.http.HttpClient client = java.net.http.HttpClient.newBuilder().version(version)
                    .sslContext(tls.getSslContext()).build();
            String path = "/tls/" + version;
            java.net.http.HttpResponse<String> r = TestSupport.send(client, java.net.http.HttpRequest.newBuilder(
                    URI.create("https://localhost:" + relay.getListenAddress().getPort() + path)).build());
            assertEquals(200, r.statusCode());
            assertEquals(version, r.version());
            assertEquals("a GET " + path, r.body());
            assertEquals("localhost:" + relay.getListenAddress().getPort(),
                    r.headers().firstValue("x-tunnel-authority").orElse(null));
            assertEquals("h3=\":" + relay.getListenAddress().getPort() + "\"; ma=86400",
                    r.headers().firstValue("alt-svc").orElse(null), "the relay serves as the origin: it advertises HTTP/3");
        }
        InetSocketAddress address = new InetSocketAddress(TestSupport.LOOPBACK, relay.getListenAddress().getPort());
        try (H3TestClient client = H3TestClient.connect(address, "localhost", tls.getCertificate())) {
            H3TestClient.Response r = client.get("/h3");
            assertEquals(200, r.status());
            assertEquals("a GET /h3", r.text());
        }
        assertEquals(3, agent.streams());
    }

    @Test
    void aRelayServesHttp3OnlyNextToItsTlsListener() {
        String e = assertThrows(IllegalStateException.class,
                () -> TestBootstrap.bootstrap().withPort(0).withHttp3(true).withRelay(options().build()).start()).getMessage();
        assertTrue(e.startsWith("a relay (withRelay) serves HTTP/3"), e);
    }

    // ---- the agent's SETTINGS_MAX_CONCURRENT_STREAMS bounds its load ---------------------------

    @Test
    void aFullAgentsNextRequestWaitsForAStream() throws Exception {
        DefaultHttpProxyServer relay = relay(options(), b -> b.withConnectTimeout(20_000));
        TunnelTestAgent agent = agent(relay, "a", 1, a -> {});
        CompletableFuture<Response> first = CompletableFuture.supplyAsync(() -> unchecked(() -> get(relay, "/hold/1")));
        TestSupport.eventually("the first request held at the agent", () -> agent.held() == 1);
        CompletableFuture<Response> second = CompletableFuture.supplyAsync(() -> unchecked(() -> get(relay, "/second")));
        TestSupport.eventually("the second request waiting for a stream", () -> relay.tunnels.waiting() == 1);
        assertEquals(1, agent.streams(), "the second waits at the relay, not at the agent");
        agent.release();
        assertEquals("a GET /hold/1", first.get(20, TimeUnit.SECONDS).body());
        Response r = second.get(20, TimeUnit.SECONDS);
        assertEquals(200, r.status());
        assertEquals("a GET /second", r.body());
        assertEquals(1, agent.maxOpenStreams(), "never more streams than the agent allows");
        assertEquals(0, agent.refusedOverLimit());
    }

    @Test
    void aRequestThatFindsNoStreamInTimeIs503WithUpstreamOverflow() throws Exception {
        // The shortest wait: a second, whatever the connect timeout.
        DefaultHttpProxyServer relay = relay(options(), b -> b.withConnectTimeout(1));
        TunnelTestAgent agent = agent(relay, "a", 1, a -> {});
        CompletableFuture<Response> first = CompletableFuture.supplyAsync(() -> unchecked(() -> get(relay, "/hold/1")));
        TestSupport.eventually("the first request held at the agent", () -> agent.held() == 1);
        long start = System.nanoTime();
        Response r = get(relay, "/overflow");
        long waited = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - start);
        assertEquals(503, r.status());
        assertTrue(waited >= 900, "answered after " + waited + " ms, without waiting");
        FlowRecord record = record("/overflow");
        assertEquals(Set.of(ResponseFlag.UPSTREAM_OVERFLOW), record.responseFlags(), "UO, never UH: the agent is there");
        assertEquals("proxy_failure:no_connection_available", record.responseCodeDetails());
        agent.release();
        assertEquals(200, first.get(20, TimeUnit.SECONDS).status());
        assertEquals(1, agent.streams());
    }

    // ---- dropped and unprocessed streams -------------------------------------------------------

    @Test
    void aRequestInFlightOnADroppedTunnelFailsWith502() throws Exception {
        DefaultHttpProxyServer relay = relay();
        TunnelTestAgent agent = agent(relay, "a");
        CompletableFuture<Response> held = CompletableFuture.supplyAsync(() -> unchecked(() -> get(relay, "/hold/dropped")));
        TestSupport.eventually("the request held at the agent", () -> agent.held() == 1);
        agent.kill();
        assertEquals(502, held.get(20, TimeUnit.SECONDS).status());
        assertEquals(1, agent.streams(), "not sent again: the agent may have processed it");
        TestSupport.eventually("the tunnel gone", () -> !relay.tunnels.hasAgents("notebooks"));
        assertEquals(503, get(relay, "/after").status(), "no agent left");
        assertEquals(Set.of(ResponseFlag.NO_HEALTHY_UPSTREAM), record("/after").responseFlags());
    }

    @Test
    void aRefusedStreamIsSentAgainOnAnotherAgent() throws Exception {
        DefaultHttpProxyServer relay = relay();
        // The first connected is tried first among equally loaded agents.
        TunnelTestAgent a = agent(relay, "a", -1, agent -> agent.refuseStreams(1));
        TunnelTestAgent b = agent(relay, "b");
        Response r = get(relay, "/refused");
        assertEquals(200, r.status());
        assertEquals("b GET /refused", r.body());
        assertEquals(1, a.streams());
        assertEquals(1, b.streams());
    }

    @Test
    void aStreamBelowAGoawayIsSentAgainOnAnotherAgent() throws Exception {
        DefaultHttpProxyServer relay = relay();
        TunnelTestAgent a = agent(relay, "a", -1, agent -> agent.goAwayOnStreams(1));
        TunnelTestAgent b = agent(relay, "b");
        Response r = get(relay, "/goaway");
        assertEquals(200, r.status());
        assertEquals("b GET /goaway", r.body());
        assertEquals(1, a.streams());
        assertEquals(1, b.streams());
    }

    @Test
    void anUnprocessedStreamIsSentAgainOnceOnly() throws Exception {
        DefaultHttpProxyServer relay = relay();
        // The only agent: the second try goes to it too, and is not followed by a third.
        TunnelTestAgent a = agent(relay, "a", -1, agent -> agent.refuseStreams(10));
        Response r = get(relay, "/refused-twice");
        assertEquals(502, r.status());
        assertEquals(2, a.streams());
    }

    private static Response post(HttpProxyServer relay, String path, String body) throws IOException {
        return http1(relay, "POST " + path + " HTTP/1.1\r\nHost: notebooks.relay.test\r\nContent-Length: "
                + body.getBytes(StandardCharsets.UTF_8).length + "\r\n\r\n" + body);
    }

    @Test
    void aRefusedPostWithABodyIsSentAgainOnAnotherAgent() throws Exception {
        DefaultHttpProxyServer relay = relay();
        TunnelTestAgent a = agent(relay, "a", -1, agent -> agent.refuseStreams(1));
        TunnelTestAgent b = agent(relay, "b");
        Response r = post(relay, "/post", "hello");
        assertEquals(200, r.status());
        assertEquals("b POST /post", r.body());
        assertEquals(List.of("hello"), b.bodies(), "the body goes again, whole");
        assertEquals(1, a.streams());
    }

    @Test
    void aRefusedChunkedPostIsSentAgainOnAnotherAgent() throws Exception {
        DefaultHttpProxyServer relay = relay();
        TunnelTestAgent a = agent(relay, "a", -1, agent -> agent.refuseStreams(1));
        TunnelTestAgent b = agent(relay, "b");
        Response r = http1(relay, "POST /chunked HTTP/1.1\r\nHost: notebooks.relay.test\r\nTransfer-Encoding: chunked\r\n\r\n"
                + "3\r\nhel\r\n2\r\nlo\r\n0\r\n\r\n");
        assertEquals(200, r.status());
        assertEquals("b POST /chunked", r.body());
        assertEquals(List.of("hello"), b.bodies());
        assertEquals(1, a.streams());
    }

    @Test
    void aPostBelowAGoawayIsSentAgainOnAnotherAgent() throws Exception {
        DefaultHttpProxyServer relay = relay();
        TunnelTestAgent a = agent(relay, "a", -1, agent -> agent.goAwayOnStreams(1));
        TunnelTestAgent b = agent(relay, "b");
        Response r = post(relay, "/post-goaway", "hello");
        assertEquals(200, r.status());
        assertEquals("b POST /post-goaway", r.body());
        assertEquals(List.of("hello"), b.bodies());
        assertEquals(1, a.streams());
    }

    @Test
    void aBodyTheAgentReadBeforeRefusingItGoesAgainUpToTheReplayLimit() throws Exception {
        DefaultHttpProxyServer relay = relay();
        TunnelTestAgent a = agent(relay, "a", -1, agent -> agent.refuseStreamsAfterBody(1));
        TunnelTestAgent b = agent(relay, "b");
        String body = "x".repeat(ClientConnection.TUNNEL_REPLAY_LIMIT);
        Response r = post(relay, "/at-limit", body);
        assertEquals(200, r.status());
        assertEquals("b POST /at-limit", r.body());
        assertEquals(List.of(body), b.bodies(), "all of it was kept, and sent again");
        assertEquals(1, a.streams());
    }

    @Test
    void aBodyPastTheReplayLimitIsNotSentAgain() throws Exception {
        DefaultHttpProxyServer relay = relay();
        TunnelTestAgent a = agent(relay, "a", -1, agent -> agent.refuseStreamsAfterBody(1));
        TunnelTestAgent b = agent(relay, "b");
        Response r = post(relay, "/past-limit", "x".repeat(ClientConnection.TUNNEL_REPLAY_LIMIT + 1));
        assertEquals(502, r.status(), "the relay kept no copy of it");
        assertEquals(1, a.streams());
        assertEquals(0, b.streams());
    }

    @Test
    void aRefusedHttp2PostIsSentAgainOnAnotherAgent() throws Exception {
        // An HTTP/2 user's body is relayed while the response comes back, on a thread of its own.
        SelfSignedSslContextSource tls = new SelfSignedSslContextSource();
        DefaultHttpProxyServer relay = relay(options(), b -> b.withSslContextSource(tls));
        TunnelTestAgent a = agent(relay, "a", -1, agent -> agent.refuseStreams(1));
        TunnelTestAgent b = agent(relay, "b");
        java.net.http.HttpClient client = java.net.http.HttpClient.newBuilder().version(java.net.http.HttpClient.Version.HTTP_2)
                .sslContext(tls.getSslContext()).build();
        java.net.http.HttpResponse<String> r = TestSupport.send(client, java.net.http.HttpRequest.newBuilder(
                        URI.create("https://localhost:" + relay.getListenAddress().getPort() + "/h2-post"))
                .POST(java.net.http.HttpRequest.BodyPublishers.ofString("hello")).build());
        assertEquals(200, r.statusCode());
        assertEquals(java.net.http.HttpClient.Version.HTTP_2, r.version());
        assertEquals("b POST /h2-post", r.body());
        assertEquals(List.of("hello"), b.bodies());
        assertEquals(1, a.streams());
    }

    @Test
    void aRefusedHttp2PostWhoseUserIsStillSendingItsBodyIs502() throws Exception {
        // The relay does not wait for the rest of a body the user has not sent yet.
        SelfSignedSslContextSource tls = new SelfSignedSslContextSource();
        DefaultHttpProxyServer relay = relay(options(), b -> b.withSslContextSource(tls));
        TunnelTestAgent a = agent(relay, "a", -1, agent -> agent.refuseStreams(1));
        TunnelTestAgent b = agent(relay, "b");
        java.net.http.HttpClient client = java.net.http.HttpClient.newBuilder().version(java.net.http.HttpClient.Version.HTTP_2)
                .sslContext(tls.getSslContext()).build();
        try (java.util.concurrent.SubmissionPublisher<java.nio.ByteBuffer> body = new java.util.concurrent.SubmissionPublisher<>()) {
            CompletableFuture<java.net.http.HttpResponse<String>> sent = client.sendAsync(java.net.http.HttpRequest.newBuilder(
                            URI.create("https://localhost:" + relay.getListenAddress().getPort() + "/h2-streaming"))
                    .POST(java.net.http.HttpRequest.BodyPublishers.fromPublisher(body)).build(),
                    java.net.http.HttpResponse.BodyHandlers.ofString());
            body.submit(java.nio.ByteBuffer.wrap("hel".getBytes(StandardCharsets.UTF_8)));
            assertEquals(502, sent.get(20, TimeUnit.SECONDS).statusCode());
        }
        assertEquals(1, a.streams());
        assertEquals(0, b.streams());
    }

    @Test
    void aRequestWithoutAHostReachesTheAgentWithTheBackendsName() throws Exception {
        DefaultHttpProxyServer relay = relay();
        TunnelTestAgent agent = agent(relay, "a");
        Response r = http1(relay, "GET /nohost HTTP/1.0\r\n\r\n");
        assertEquals(200, r.status());
        assertEquals("notebooks", r.header("x-tunnel-authority"), "a valid authority, not the relay's internal key");
        assertEquals(List.of("GET notebooks /nohost"), agent.requests());
    }

    @Test
    void aWebSocketForAnAgentWithoutExtendedConnectIs502() throws Exception {
        DefaultHttpProxyServer relay = relay();
        TunnelTestAgent agent = agent(relay, "a", -1, a -> a.extendedConnect(false));
        Response r = http1(relay, "GET /ws HTTP/1.1\r\nHost: notebooks.relay.test\r\nConnection: Upgrade\r\n"
                + "Upgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n");
        assertEquals(502, r.status());
        assertEquals(0, agent.streams(), "the tunnel is the only way to the backend: no other connection is tried");
        // The tunnel still serves ordinary requests.
        assertEquals("a GET /after-ws", get(relay, "/after-ws").body());
    }

    // ---- what a relay is -----------------------------------------------------------------------

    @Test
    void aRelayServesAsAnOriginButIsNoReverseProxyInTheAdminsFeatures() throws Exception {
        DefaultHttpProxyServer relay = relay(options(), b -> b.withAdmin(new InetSocketAddress(TestSupport.LOOPBACK, 0)));
        assertTrue(relay.reverseProxy == DefaultHttpProxyServer.RELAY_ORIGIN, "reverse mode's checks apply");
        assertTrue(relay.keepHostHeader);
        assertFalse(relay.tunnels == null);
        java.net.http.HttpResponse<String> info = TestSupport.get(java.net.http.HttpClient.newHttpClient(),
                "http://127.0.0.1:" + relay.getAdminAddress().getPort() + "/server_info");
        assertTrue(info.body().contains("\"reverse_proxy\": false") || info.body().contains("\"reverse_proxy\":false"),
                info.body());
    }

    @Test
    void aRelayWithMitmSetReportsNoMitmInTheAdminsFeatures() throws Exception {
        CertificateAuthority proxyCa = CertificateAuthority.generate("relay-mitm-ca");
        DefaultHttpProxyServer relay = relay(options(), b -> b
                .withManInTheMiddle(new CertificateAuthorityMitmManager(proxyCa, CA.clientContext()))
                .withAdmin(new InetSocketAddress(TestSupport.LOOPBACK, 0)));
        java.net.http.HttpResponse<String> info = TestSupport.get(java.net.http.HttpClient.newHttpClient(),
                "http://127.0.0.1:" + relay.getAdminAddress().getPort() + "/server_info");
        assertTrue(info.body().contains("\"mitm\": false") || info.body().contains("\"mitm\":false"), info.body());
        assertNull(relay.mitmManager, "no connection asks a MITM manager for its own");
    }

    // ---- #93's upstream features on a relay's user requests ------------------------------------

    @Test
    void aBackendsCircuitBreakerRefusesARequestPastMaxRequestsWith503UpstreamOverflow() throws Exception {
        CircuitBreakers breakers = CircuitBreakers.of(new CircuitBreakers.Thresholds(
                CircuitBreakers.UNLIMITED, CircuitBreakers.UNLIMITED, 1, CircuitBreakers.UNLIMITED));
        DefaultHttpProxyServer relay = relay(options(), b -> b.withCircuitBreakers(breakers).withConnectTimeout(20_000));
        // The agent has room for both: the backend's breaker, not the agent, refuses the second.
        TunnelTestAgent agent = agent(relay, "a");
        CompletableFuture<Response> first = CompletableFuture.supplyAsync(() -> unchecked(() -> get(relay, "/hold/1")));
        TestSupport.eventually("the first request held at the agent", () -> agent.held() == 1);
        long start = System.nanoTime();
        Response r = get(relay, "/breaker-open");
        long waited = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - start);
        assertEquals(503, r.status());
        assertTrue(waited < 10_000, "answered at once, not after waiting: " + waited + " ms");
        FlowRecord record = record("/breaker-open");
        assertEquals(Set.of(ResponseFlag.UPSTREAM_OVERFLOW), record.responseFlags());
        assertEquals("proxy_failure:no_connection_available", record.responseCodeDetails());
        assertEquals(1, agent.streams(), "the refused request never reached the agent");
        String backend = TunnelRegistry.hostAndPort("notebooks");
        assertEquals(1, relay.circuitBreakers.inUse(UpstreamCircuitBreakers.Resource.REQUESTS, null, backend));
        agent.release();
        assertEquals(200, first.get(20, TimeUnit.SECONDS).status());
        TestSupport.eventually("the first request's slot given back",
                () -> relay.circuitBreakers.inUse(UpstreamCircuitBreakers.Resource.REQUESTS, null, backend) == 0);
        assertEquals(200, get(relay, "/after").status(), "the breaker closes once the first request is done");
        assertEquals(0, relay.circuitBreakers.inUse(UpstreamCircuitBreakers.Resource.PENDING_REQUESTS, null, backend));
    }

    @Test
    void theUpstreamConnectionLimitsNeverRetireAnAgentsTunnel() throws Exception {
        DefaultHttpProxyServer relay = relay(options(), b -> b.withUpstreamMaxRequestsPerConnection(1)
                .withUpstreamMaxConnectionDuration(java.time.Duration.ofMillis(1)));
        TunnelTestAgent agent = agent(relay, "a");
        for (int i = 0; i < 3; i++) {
            Response r = get(relay, "/limits/" + i);
            assertEquals(200, r.status(), "request " + i + ": " + r.body());
            assertEquals("a GET /limits/" + i, r.body());
        }
        assertEquals(1, relay.tunnels.tunnels("notebooks").size(), "the one tunnel serves them all");
        assertFalse(agent.closed());
    }

    @Test
    void theRetryPolicySendsARelaysRequestAgainDownATunnel() throws Exception {
        RetryPolicy policy = RetryPolicy.builder().retryOn(RetryPolicy.RetryOn.FIVE_XX).numRetries(1).build();
        DefaultHttpProxyServer relay = relay(options(), b -> b.withRetryPolicy(policy));
        TunnelTestAgent agent = agent(relay, "a", -1, a -> a.failStreams(1, 503));
        Response r = get(relay, "/retried");
        assertEquals(200, r.status());
        assertEquals("a GET /retried", r.body());
        assertEquals(2, agent.streams());
        assertEquals(Set.of(), record("/retried").responseFlags());
    }

    // ---- the max_retries circuit breaker of a relay's backend (#264) ---------------------------

    /** Circuit breakers that limit only max_retries, to {@code maxRetries}, on every upstream. */
    private static CircuitBreakers maxRetries(int maxRetries) {
        return CircuitBreakers.of(new CircuitBreakers.Thresholds(
                CircuitBreakers.UNLIMITED, CircuitBreakers.UNLIMITED, CircuitBreakers.UNLIMITED, maxRetries));
    }

    /** The cluster a relay's backend is counted in (its stats on: {@code withStats}). */
    private static ProxyStats.ClusterStats backendCluster(DefaultHttpProxyServer relay) {
        return relay.stats.cluster(null, TunnelRegistry.hostAndPort("notebooks"));
    }

    private static long gauge(StatsRegistry stats, String name) {
        return ((Gauge) stats.get(name)).value();
    }

    @Test
    void aMaxRetriesBreakerOfZeroRefusesTheRetryOfARelaysRequest() throws Exception {
        // The retry policy's retry of a relay's request takes a max_retries slot of its backend
        // (tunnel:<backend>), as a retry to any upstream does: with none, the agent's 503 stands (UO).
        RetryPolicy policy = RetryPolicy.builder().retryOn(RetryPolicy.RetryOn.FIVE_XX).numRetries(1).build();
        DefaultHttpProxyServer relay = relay(options(), b -> b.withRetryPolicy(policy).withCircuitBreakers(maxRetries(0))
                .withStats(StatsRegistry.create()));
        TunnelTestAgent agent = agent(relay, "a", -1, a -> a.failStreams(1, 503));
        Response r = get(relay, "/no-retry-left");
        assertEquals(503, r.status(), r.body());
        assertEquals("a GET /no-retry-left", r.body(), "the agent's own answer");
        assertEquals(1, agent.streams(), "not sent again");
        assertEquals(Set.of(ResponseFlag.UPSTREAM_OVERFLOW), record("/no-retry-left").responseFlags());
        assertEquals(1, backendCluster(relay).rqRetryOverflow.value());
        assertEquals(0, backendCluster(relay).rqRetry.value());
    }

    @Test
    void aRelaysRetryHoldsItsBackendsMaxRetriesSlotUntilItsAttemptIsOver() throws Exception {
        // One retry in progress on the backend (here, waiting out its backoff) is max_retries 1:
        // another request's retry meanwhile is refused (UO); once it is over, the slot is free.
        RetryPolicy policy = RetryPolicy.builder().retryOn(RetryPolicy.RetryOn.FIVE_XX).numRetries(1)
                .backoff(RetryBackoff.fixed(Duration.ofSeconds(2))).build();
        StatsRegistry stats = StatsRegistry.create();
        DefaultHttpProxyServer relay = relay(options(), b -> b.withRetryPolicy(policy).withCircuitBreakers(maxRetries(1))
                .withStats(stats));
        TunnelTestAgent agent = agent(relay, "a", -1, a -> a.failStreams(2, 503));
        String backend = TunnelRegistry.hostAndPort("notebooks");
        CompletableFuture<Response> first = CompletableFuture.supplyAsync(() -> unchecked(() -> get(relay, "/first")));
        TestSupport.eventually("the first request's retry holding the backend's max_retries slot",
                () -> relay.circuitBreakers.inUse(UpstreamCircuitBreakers.Resource.RETRIES, null, backend) == 1);
        assertEquals(1, gauge(stats, "cluster.direct.circuit_breakers.default.rq_retry_open"), "max_retries reached");
        Response second = get(relay, "/second");
        assertEquals(503, second.status(), second.body());
        assertEquals(Set.of(ResponseFlag.UPSTREAM_OVERFLOW), record("/second").responseFlags());
        Response r = first.get(20, TimeUnit.SECONDS);
        assertEquals(200, r.status(), r.body());
        assertEquals("a GET /first", r.body());
        assertEquals(Set.of(), record("/first").responseFlags());
        assertEquals(3, agent.streams());
        assertEquals(1, backendCluster(relay).rqRetry.value());
        assertEquals(1, backendCluster(relay).rqRetryOverflow.value());
        TestSupport.eventually("the retry's slot given back",
                () -> relay.circuitBreakers.inUse(UpstreamCircuitBreakers.Resource.RETRIES, null, backend) == 0);
        assertEquals(0, gauge(stats, "cluster.direct.circuit_breakers.default.rq_retry_open"));
    }

    @Test
    void theResendOfAStreamAnAgentLeftUnprocessedTakesNoMaxRetriesSlot() throws Exception {
        // Not a retry of the policy's: a breaker with no retry at all still lets it go.
        RetryPolicy policy = RetryPolicy.builder().retryOn(RetryPolicy.RetryOn.REFUSED_STREAM).numRetries(1).build();
        DefaultHttpProxyServer relay = relay(options(), b -> b.withRetryPolicy(policy).withCircuitBreakers(maxRetries(0))
                .withStats(StatsRegistry.create()));
        TunnelTestAgent a = agent(relay, "a", -1, agent -> agent.refuseStreams(1));
        TunnelTestAgent b = agent(relay, "b");
        Response r = get(relay, "/resent");
        assertEquals(200, r.status(), r.body());
        assertEquals("b GET /resent", r.body());
        assertEquals(1, a.streams());
        assertEquals(1, b.streams());
        assertEquals(Set.of(), record("/resent").responseFlags());
        assertEquals(0, backendCluster(relay).rqRetryOverflow.value());
    }

    @Test
    void aStreamRefusedAgainAfterItsResendIsAPolicyRetryTheBreakerRefuses() throws Exception {
        // The one agent refuses every stream: the free resend goes, then the policy's retry of
        // the refused stream needs a max_retries slot, and there is none.
        RetryPolicy policy = RetryPolicy.builder().retryOn(RetryPolicy.RetryOn.REFUSED_STREAM).numRetries(1).build();
        DefaultHttpProxyServer relay = relay(options(), b -> b.withRetryPolicy(policy).withCircuitBreakers(maxRetries(0))
                .withStats(StatsRegistry.create()));
        TunnelTestAgent a = agent(relay, "a", -1, agent -> agent.refuseStreams(10));
        Response r = get(relay, "/refused-again");
        assertEquals(502, r.status(), r.body());
        assertEquals(2, a.streams(), "the first try and its resend; no retry");
        Set<ResponseFlag> flags = record("/refused-again").responseFlags();
        assertTrue(flags.contains(ResponseFlag.UPSTREAM_OVERFLOW), flags.toString());
        assertFalse(flags.contains(ResponseFlag.UPSTREAM_RETRY_LIMIT_EXCEEDED), flags.toString());
        assertEquals(1, backendCluster(relay).rqRetryOverflow.value());
    }

    @Test
    void outlierDetectionNeverEjectsARelaysBackend() throws Exception {
        OutlierDetection outliers = OutlierDetection.builder().consecutive5xx(1).maxEjectionPercent(100).build();
        DefaultHttpProxyServer relay = relay(options(), b -> b.withOutlierDetection(outliers));
        TunnelTestAgent agent = agent(relay, "a", -1, a -> a.failStreams(2, 503));
        assertEquals(503, get(relay, "/failed/1").status());
        assertEquals(503, get(relay, "/failed/2").status());
        assertFalse(relay.outlierDetector.ejected(null, TunnelRegistry.hostAndPort("notebooks")),
                "the agents' tunnels are the only way to the backend");
        Response r = get(relay, "/after");
        assertEquals(200, r.status());
        assertEquals(Set.of(), record("/after").responseFlags());
        assertEquals(3, agent.streams());
    }

    @Test
    void theOverloadManagerRejectsAUsersConnectionToARelay() throws Exception {
        java.util.concurrent.atomic.AtomicReference<Double> pressure = new java.util.concurrent.atomic.AtomicReference<>(0.0);
        OverloadManager overload = OverloadManager.builder().monitor("test.fake", pressure::get)
                .action(OverloadAction.REJECT_INCOMING_CONNECTIONS, OverloadManager.Trigger.threshold(0.9)).build();
        DefaultHttpProxyServer relay = relay(options(), b -> b.withOverloadManager(overload));
        TunnelTestAgent agent = agent(relay, "a");
        pressure.set(1.0);
        OverloadProbe.refresh(relay);
        assertThrows(IOException.class, () -> get(relay, "/rejected"), "closed as accepted, before its request is read");
        assertEquals(0, agent.streams());
        pressure.set(0.0);
        OverloadProbe.refresh(relay);
        assertEquals(200, get(relay, "/after").status());
        assertEquals(1, agent.streams());
    }

    // ---- integration of #94's tasks with each other and with #93 -------------------------------

    @Test
    void aBackendWhoseAgentsHaveAllPausedIs503NotAnUnknown404() throws Exception {
        // An authenticator that takes agents of any backend: "paused" is known to the relay only
        // by its agent, which has paused its tunnel (SETTINGS_MAX_CONCURRENT_STREAMS 0, its target
        // unhealthy). Routing still knows the backend; its requests and CONNECTs are 503 UH.
        TunnelAuthenticator any = hello -> new TunnelPrincipal(hello.backend(), "any-" + hello.backend());
        DefaultHttpProxyServer relay = relay(
                options().authenticator(any).route(RelayOptions.Route.hostSuffix(".relay.test")), b -> {});
        TunnelTestAgent paused = agent(relay, "paused", "any-token", "p", 0, a -> {});
        TestSupport.eventually("the relay read the paused agent's SETTINGS", () -> !relay.tunnels.hasAgents("paused"));
        assertTrue(relay.tunnels.connected("paused"));
        Response r = http1(relay, "GET /p HTTP/1.1\r\nHost: paused.relay.test\r\n\r\n");
        assertEquals(503, r.status(), r.body());
        FlowRecord record = record("/p");
        assertEquals(Set.of(ResponseFlag.NO_HEALTHY_UPSTREAM), record.responseFlags());
        assertEquals("proxy_failure:no_tunnel_agent", record.responseCodeDetails());
        Response connect = http1(relay,
                "CONNECT paused.relay.test:5432 HTTP/1.1\r\nHost: paused.relay.test:5432\r\n\r\n");
        assertEquals(503, connect.status(), connect.body());
        assertEquals(0, paused.streams());
        // A backend with no agent at all, and unknown otherwise, is still 404.
        assertEquals(404, http1(relay, "GET /u HTTP/1.1\r\nHost: nobody.relay.test\r\n\r\n").status());
        assertEquals(404, http1(relay, "CONNECT nobody.relay.test:5432 HTTP/1.1\r\nHost: nobody.relay.test:5432\r\n\r\n")
                .status());
    }

    @Test
    void aConnectHoldsItsBackendsRequestSlotWhileItsTunnelIsOpen() throws Exception {
        CircuitBreakers breakers = CircuitBreakers.of(new CircuitBreakers.Thresholds(
                CircuitBreakers.UNLIMITED, CircuitBreakers.UNLIMITED, 1, CircuitBreakers.UNLIMITED));
        DefaultHttpProxyServer relay = relay(options(), b -> b.withCircuitBreakers(breakers).withConnectTimeout(20_000));
        TunnelTestAgent agent = agent(relay, "a", -1, TunnelTestAgent::acceptConnects);
        String backend = TunnelRegistry.hostAndPort("notebooks");
        Socket user = new Socket(TestSupport.LOOPBACK, relay.getListenAddress().getPort());
        closing.add(user);
        user.setSoTimeout(20_000);
        TestSupport.write(user.getOutputStream(), "CONNECT db.relay.test:5432 HTTP/1.1\r\nHost: db.relay.test:5432\r\n\r\n");
        assertEquals(200, read(user.getInputStream()).status());
        TestSupport.eventually("the tunnel held at the agent", () -> agent.held() == 1);
        assertEquals(1, relay.circuitBreakers.inUse(UpstreamCircuitBreakers.Resource.REQUESTS, null, backend));
        assertEquals(0, relay.circuitBreakers.inUse(UpstreamCircuitBreakers.Resource.PENDING_REQUESTS, null, backend));
        // The backend's one request slot is the open tunnel's: another CONNECT, and a request, are 503 UO.
        Response second = http1(relay, "CONNECT db.relay.test:5433 HTTP/1.1\r\nHost: db.relay.test:5433\r\n\r\n");
        assertEquals(503, second.status(), second.body());
        Response request = get(relay, "/while-open");
        assertEquals(503, request.status(), request.body());
        assertEquals(Set.of(ResponseFlag.UPSTREAM_OVERFLOW), record("/while-open").responseFlags());
        assertEquals(1, agent.streams(), "neither reached the agent");
        // The tunnel ends: its slot is given back.
        user.shutdownOutput();
        agent.release();
        assertEquals(-1, user.getInputStream().read(), "the agent ended the tunnel");
        TestSupport.eventually("the tunnel's slot given back",
                () -> relay.circuitBreakers.inUse(UpstreamCircuitBreakers.Resource.REQUESTS, null, backend) == 0);
        assertEquals(200, get(relay, "/after").status());
    }

    @Test
    void aRequestTheRetryPolicySendsAgainCarriesTheRelaysUserEachTime() throws Exception {
        // #93's retry sends the request again after proxyToServerRequest: MicroProxy-User is still
        // the user the relay authenticated, never the one the user sent.
        ProxyAuthenticator bearer = new ProxyAuthenticator() {
            @Override
            public boolean authenticate(String userName, String password) {
                return false;
            }

            @Override
            public AuthResult authenticate(org.microproxy.http.HttpRequest request, org.microproxy.FlowContext flow) {
                String value = request.headers().get("Authorization");
                return value == null || !value.startsWith("Bearer ") ? AuthResult.reject()
                        : AuthResult.accept(value.substring("Bearer ".length()));
            }

            @Override
            public boolean authenticateEveryRequest() {
                return true;
            }
        };
        RetryPolicy policy = RetryPolicy.builder().retryOn(RetryPolicy.RetryOn.FIVE_XX).numRetries(2).build();
        DefaultHttpProxyServer relay = relay(options(), b -> b.withRetryPolicy(policy).withProxyAuthenticator(bearer));
        TunnelTestAgent agent = agent(relay, "a", -1, a -> a.failStreams(2, 503));
        Response r = http1(relay, "GET /retried-user HTTP/1.1\r\nHost: notebooks.relay.test\r\nAuthorization: Bearer ann\r\n"
                + "MicroProxy-User: mallory\r\n\r\n");
        assertEquals(200, r.status(), r.body());
        assertEquals(3, agent.streams());
        assertEquals(List.of("ann", "ann", "ann"), agent.users());
    }

    @Test
    void aConnectsRecordNamesItsBackendAsARequestsDoes() throws Exception {
        // %MP_TUNNEL_BACKEND% (FlowContext.tunnelBackend()) is the backend routing picked, for a
        // CONNECT as for a request: next to the agent that took it, and also when none did.
        DefaultHttpProxyServer relay = relay();
        Response none = http1(relay, "CONNECT nobody.example:443 HTTP/1.1\r\nHost: nobody.example:443\r\n\r\n");
        assertEquals(503, none.status(), none.body());
        FlowRecord unserved = record("nobody.example:443");
        assertEquals(Set.of(ResponseFlag.NO_HEALTHY_UPSTREAM), unserved.responseFlags());
        assertEquals(Optional.of("notebooks"), unserved.context().tunnelBackend(), "no agent took it");
        assertEquals(Optional.empty(), unserved.context().tunnelAgent());
        agent(relay, "a");
        assertEquals(403, http1(relay, "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n").status());
        FlowRecord connect = record("example.com:443");
        assertEquals(Optional.of("notebooks"), connect.context().tunnelBackend());
        assertTrue(connect.context().tunnelAgent().isPresent(), "the agent that took it");
        assertEquals(200, get(relay, "/plain").status());
        FlowRecord plain = record("/plain");
        assertEquals(plain.context().tunnelBackend(), connect.context().tunnelBackend());
        assertEquals(plain.context().tunnelAgent(), connect.context().tunnelAgent());
    }

    private interface IoSupplier<T> {
        T get() throws IOException;
    }

    private static <T> T unchecked(IoSupplier<T> supplier) {
        try {
            return supplier.get();
        } catch (IOException e) {
            throw new java.io.UncheckedIOException(e);
        }
    }
}

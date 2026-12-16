package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.mahmoudimus.http2.HeaderField;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.Socket;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.List;
import java.util.Random;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.UnaryOperator;
import javax.net.ssl.SSLContext;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.microproxy.http.HttpHeaders;
import org.microproxy.http.HttpRequest;
import org.microproxy.RelayOptions.Route;
import org.microproxy.impl.TunnelProbe;
import org.microproxy.tcp.TcpContext;
import org.microproxy.tcp.TcpInterceptor;
import org.microproxy.tcp.TcpMessage;
import org.microproxy.tls.CertificateAuthority;

/**
 * TCP through a reverse tunnel ({@link AgentOptions.Builder#tcpPorts}): a user's {@code CONNECT
 * <backend>.relay.test:<port>} to a real relay goes down a tunnel of that backend as a {@code
 * CONNECT} stream, and a real agent opens the port on its own host when it allows it. The agent
 * refuses every other host and port with {@code 403}, which the user gets; a reverse proxy that is
 * not an agent's tunnel still refuses {@code CONNECT} with {@code 400}. The user's trace context
 * crosses with it: the relay's {@code CONNECT} stream carries the relay's context to the agent.
 */
class ReverseTunnelTcpTest {

    private static final CertificateAuthority CA = CertificateAuthority.generate("tunnel-tcp-test-ca");
    private static final SSLContext TUNNEL_TLS = CA.serverContext("localhost");
    private static final TunnelTokens TOKENS = TunnelTokens.parse("nb=nb-t0ken,idle=idle-t0ken", "test");
    /** The agent's target host, and so the host it opens its TCP ports on. */
    private static final String HOST = TestSupport.LOOPBACK.getHostAddress();

    private final List<AutoCloseable> closing = new CopyOnWriteArrayList<>();

    @AfterEach
    void tearDown() throws Exception {
        for (int i = closing.size() - 1; i >= 0; i--) {
            try {
                closing.get(i).close();
            } catch (Exception e) {
                // next
            }
        }
    }

    // ---- set-up ---------------------------------------------------------------------------------

    /** A raw TCP server on the loopback address that counts its connections. */
    private record Server(TestSupport.RawServer raw, AtomicInteger accepted) {
        int port() {
            return raw.port();
        }
    }

    private Server server(TestSupport.RawHandler handler) {
        AtomicInteger accepted = new AtomicInteger();
        TestSupport.RawServer raw = TestSupport.rawServer(s -> {
            accepted.incrementAndGet();
            handler.handle(s);
        });
        closing.add(raw);
        return new Server(raw, accepted);
    }

    /** Echoes every byte until the client's end of stream, then ends its own. */
    private Server echo() {
        return server(s -> {
            s.getInputStream().transferTo(s.getOutputStream());
            s.shutdownOutput();
        });
    }

    /** A relay routing {@code <backend>.relay.test}, its agents on a TLS tunnel port. */
    private HttpProxyServer relay() {
        return relay(b -> b);
    }

    private HttpProxyServer relay(UnaryOperator<HttpProxyServerBootstrap> more) {
        SslContextSource tls = () -> TUNNEL_TLS;
        HttpProxyServer relay = more.apply(TestBootstrap.bootstrap().withPort(0)
                .withRelay(RelayOptions.builder().authenticator(TOKENS).tunnelPort(0).tls(tls)
                        .route(Route.hostSuffix(".relay.test")).build()))
                .start();
        closing.add(relay::abort);
        return relay;
    }

    private static AgentOptions.Builder agentOptions(int relayTunnelPort, Set<Integer> tcpPorts) {
        return AgentOptions.builder()
                .relay(URI.create("https://localhost:" + relayTunnelPort))
                .backend("nb")
                // No HTTP is sent in these tests: the target names the host of the TCP ports.
                .target(ReverseProxyMode.parse("http://" + HOST + ":9"))
                .token(() -> "nb-t0ken")
                .trust(CA.clientContext())
                .connections(1)
                .backoff(RetryBackoff.fixed(Duration.ofMillis(50)))
                .tcpPorts(tcpPorts);
    }

    /** A real agent of {@code nb} allowing {@code tcpPorts}, its tunnel up once this returns. */
    private HttpProxyServer agent(HttpProxyServer relay, Set<Integer> tcpPorts, UnaryOperator<HttpProxyServerBootstrap> more) {
        HttpProxyServer agent = more.apply(TestBootstrap.bootstrap()
                .withAgent(agentOptions(TunnelProbe.tunnelPort(relay), tcpPorts).build())).start();
        closing.add(agent::abort);
        TestSupport.eventually("the tunnel of nb", () -> TunnelProbe.hasAgents(relay, "nb"));
        return agent;
    }

    private HttpProxyServer agent(HttpProxyServer relay, Set<Integer> tcpPorts) {
        return agent(relay, tcpPorts, b -> b);
    }

    /** A user's {@code CONNECT authority} on the relay's listener; the answer's head is read with {@link #status}. */
    private Socket connect(HttpProxyServer relay, String authority) throws IOException {
        return connect(relay, authority, "");
    }

    /** As {@link #connect(HttpProxyServer, String)}, with {@code fields} ({@code name: value\r\n} each) in its head. */
    private Socket connect(HttpProxyServer relay, String authority, String fields) throws IOException {
        Socket s = new Socket(TestSupport.LOOPBACK, relay.getListenAddress().getPort());
        closing.add(s);
        s.setSoTimeout(20_000);
        TestSupport.write(s.getOutputStream(), "CONNECT " + authority + " HTTP/1.1\r\nHost: " + authority + "\r\n" + fields
                + "\r\n");
        return s;
    }

    /** The status of the answer to a {@code CONNECT}, its head read and nothing after it. */
    private static int status(Socket s) throws IOException {
        String head = TestSupport.readUntil(s.getInputStream(), "\r\n\r\n");
        if (head.isEmpty()) throw new IOException("closed without an answer");
        return Integer.parseInt(head.split(" ", 3)[1]);
    }

    private static String readToEnd(InputStream in) throws IOException {
        return new String(in.readAllBytes(), StandardCharsets.UTF_8);
    }

    // ---- through the relay ------------------------------------------------------------------------

    @Test
    void aMegabyteRoundTripsThroughAnAllowListedPort() throws Exception {
        Server echo = echo();
        HttpProxyServer relay = relay();
        agent(relay, Set.of(echo.port()));
        byte[] sent = new byte[1 << 20];
        new Random(16).nextBytes(sent);

        Socket s = connect(relay, "nb.relay.test:" + echo.port());
        assertEquals(200, status(s));
        CompletableFuture<Void> written = new CompletableFuture<>();
        Thread.ofVirtual().start(() -> {
            try {
                OutputStream out = s.getOutputStream();
                for (int i = 0; i < sent.length; i += 8192) out.write(sent, i, Math.min(8192, sent.length - i));
                out.flush();
                s.shutdownOutput();
                written.complete(null);
            } catch (IOException e) {
                written.completeExceptionally(e);
            }
        });
        byte[] received = s.getInputStream().readAllBytes();
        written.get(20, TimeUnit.SECONDS);
        assertEquals(sent.length, received.length);
        assertArrayEquals(sent, received, "byte-exact");
        assertEquals(1, echo.accepted().get());
    }

    @Test
    void anUnlistedPortIsRefusedWith403AndNothingIsConnected() throws Exception {
        Server listed = echo();
        Server unlisted = echo();
        HttpProxyServer relay = relay();
        agent(relay, Set.of(listed.port()));
        assertEquals(403, status(connect(relay, "nb.relay.test:" + unlisted.port())));
        assertEquals(403, status(connect(relay, "NB.relay.test:" + unlisted.port())));
        assertEquals(0, unlisted.accepted().get());
        assertEquals(0, listed.accepted().get());
    }

    @Test
    void anAgentWithoutTcpPortsRefusesEveryConnect() throws Exception {
        Server echo = echo();
        HttpProxyServer relay = relay();
        agent(relay, Set.of());
        assertEquals(403, status(connect(relay, "nb.relay.test:" + echo.port())));
        assertEquals(0, echo.accepted().get());
    }

    @Test
    void theRelayRoutesAConnectAsAnyRequest() throws Exception {
        Server echo = echo();
        HttpProxyServer relay = relay();
        agent(relay, Set.of(echo.port()));
        assertEquals(404, status(connect(relay, "nobody.relay.test:" + echo.port())), "an unknown backend");
        assertEquals(503, status(connect(relay, "idle.relay.test:" + echo.port())), "a backend without an agent");
        assertEquals(502, status(connect(relay, "elsewhere.example:" + echo.port())), "no route");
        assertEquals(0, echo.accepted().get());
    }

    @Test
    void anHttp2UsersConnectStreamCrossesToo() throws Exception {
        Server echo = echo();
        HttpProxyServer relay = relay(b -> b.withHttp2Cleartext(true));
        agent(relay, Set.of(echo.port()));
        String target = "nb.relay.test:" + echo.port();
        try (H2TestClient h2 = H2TestClient.cleartext(relay.getListenAddress(), target).handshake()) {
            h2.headers(1, List.of(new HeaderField(":method", "CONNECT"), new HeaderField(":authority", target)), false);
            h2.data(1, "over h2".getBytes(StandardCharsets.UTF_8), true);
            H2TestClient.Response r = h2.response(1);
            assertEquals(200, r.status());
            assertEquals("over h2", r.text(), "echoed, then the server's end of stream as END_STREAM");
            h2.headers(3, List.of(new HeaderField(":method", "CONNECT"),
                    new HeaderField(":authority", "nb.relay.test:" + (echo.port() == 65535 ? 1 : echo.port() + 1))), false);
            assertEquals(403, h2.response(3).status());
        }
        assertEquals(1, echo.accepted().get());
    }

    @Test
    void halfClosesCrossBothWays() throws Exception {
        CompletableFuture<String> fromUser = new CompletableFuture<>();
        Server server = server(s -> {
            // The server finishes first, and still reads what the user sends after that.
            s.getOutputStream().write("hello".getBytes(StandardCharsets.UTF_8));
            s.shutdownOutput();
            fromUser.complete(readToEnd(s.getInputStream()));
        });
        HttpProxyServer relay = relay();
        agent(relay, Set.of(server.port()));
        Socket s = connect(relay, "nb.relay.test:" + server.port());
        assertEquals(200, status(s));
        assertEquals("hello", readToEnd(s.getInputStream()), "the server's end of stream reaches the user");
        assertFalse(fromUser.isDone(), "the user's direction is still open");
        TestSupport.write(s.getOutputStream(), "after");
        s.shutdownOutput();
        assertEquals("after", fromUser.get(20, TimeUnit.SECONDS), "and the user's end reaches the server");
    }

    @Test
    void theAgentsTcpHooksSeeTheTunnel() throws Exception {
        Server echo = echo();
        Hooks hooks = new Hooks();
        Hooks relayHooks = new Hooks();
        HttpProxyServer relay = relay(b -> b.withTcpInterceptor(relayHooks));
        agent(relay, Set.of(echo.port()), b -> b.withTcpInterceptor(hooks));
        Socket s = connect(relay, "nb.relay.test:" + echo.port());
        assertEquals(200, status(s));
        TestSupport.write(s.getOutputStream(), "ping\n");
        s.shutdownOutput();
        assertEquals("PING\n", readToEnd(s.getInputStream()), "the hook rewrote the server's bytes");
        assertTrue(hooks.done.await(20, TimeUnit.SECONDS), "the tunnel must end: " + hooks.events);
        TcpContext ctx = hooks.context;
        assertEquals(HOST, ctx.host(), "the agent's host, not the backend's name the relay sent");
        assertEquals(echo.port(), ctx.port());
        assertEquals("ping\n", hooks.client.toString(StandardCharsets.UTF_8));
        assertTrue(hooks.events.contains("client done") && hooks.events.contains("server done"), hooks.events.toString());
        assertEquals("end", hooks.events.getLast());
        // The relay's own hooks see the tunnel too, its server named as the relay asked the agent.
        assertTrue(relayHooks.done.await(20, TimeUnit.SECONDS), "the relay's tunnel must end: " + relayHooks.events);
        assertEquals("nb", relayHooks.context.host());
        assertEquals(echo.port(), relayHooks.context.port());
        assertFalse(relayHooks.context.tlsIntercepted());
    }

    @Test
    void theUsersTraceContextReachesTheAgentOnTheConnectStream() throws Exception {
        Server echo = echo();
        Tracing relayTracing = new Tracing("1111111111111111");
        Tracing agentTracing = new Tracing("2222222222222222");
        HttpProxyServer relay = relay(b -> b.withTracer(relayTracing));
        agent(relay, Set.of(echo.port()), b -> b.withTracer(agentTracing));
        String user = "00-" + Tracing.TRACE + "-3333333333333333-01";
        Socket s = connect(relay, "nb.relay.test:" + echo.port(), "traceparent: " + user + "\r\n");
        assertEquals(200, status(s));
        TestSupport.write(s.getOutputStream(), "traced");
        s.shutdownOutput();
        assertEquals("traced", readToEnd(s.getInputStream()));
        assertEquals(List.of("CONNECT nb.relay.test:" + echo.port() + " " + user), relayTracing.connects);
        // The relay's own CONNECT, which names the backend, carries the relay's span as the parent.
        assertEquals(List.of("CONNECT nb:" + echo.port() + " 00-" + Tracing.TRACE + "-1111111111111111-01"),
                agentTracing.connects);
    }

    /**
     * Records the {@code traceparent} of each {@code CONNECT} it traces, and continues its trace
     * with {@code spanId} as the parent of what the proxy sends on.
     */
    static final class Tracing implements FlowTracer {
        static final String TRACE = "0af7651916cd43dd8448eb211c80319c";
        final List<String> connects = new CopyOnWriteArrayList<>();
        final String spanId;

        Tracing(String spanId) {
            this.spanId = spanId;
        }

        @Override
        public FlowTrace startExchange(FlowContext flow, HttpRequest request) {
            if ("CONNECT".equals(request.method().name())) {
                connects.add("CONNECT " + request.uri() + " " + request.headers().get("traceparent"));
            }
            return new FlowTrace() {
                @Override
                public void injectUpstream(HttpHeaders headers, boolean tracingHeadersStripped) {
                    headers.set("traceparent", "00-" + TRACE + "-" + spanId + "-01");
                }
            };
        }
    }

    /** Records an agent's TCP hooks, and upper-cases the server's bytes. */
    static final class Hooks implements TcpInterceptor {
        final List<String> events = new CopyOnWriteArrayList<>();
        final ByteArrayOutputStream client = new ByteArrayOutputStream();
        final CountDownLatch done = new CountDownLatch(1);
        volatile TcpContext context;

        @Override
        public void tcpStart(TcpContext ctx) {
            context = ctx;
            events.add("start");
        }

        @Override
        public byte[] tcpMessage(TcpMessage message, TcpContext ctx) {
            if (!message.fromClient()) return message.text().toUpperCase(java.util.Locale.ROOT).getBytes(StandardCharsets.UTF_8);
            synchronized (client) {
                client.writeBytes(message.data());
            }
            return message.data();
        }

        @Override
        public void tcpHalfClose(TcpContext ctx, boolean fromClient) {
            events.add(fromClient ? "client done" : "server done");
        }

        @Override
        public void tcpEnd(TcpContext ctx) {
            events.add("end");
            done.countDown();
        }

        @Override
        public void tcpError(TcpContext ctx, Throwable e) {
            events.add("error " + e);
            done.countDown();
        }
    }

    // ---- at the agent ---------------------------------------------------------------------------

    @Test
    void theAgentRefusesEveryOtherHostWhateverTheRelaySends() throws Exception {
        Server server = echo();
        TunnelAgentTest.FakeRelay relay = new TunnelAgentTest.FakeRelay(TUNNEL_TLS);
        closing.add(relay);
        RecordedFlows flows = new RecordedFlows();
        HttpProxyServer agent = TestBootstrap.bootstrap().plusActivityTracker(flows).withAgent(AgentOptions.builder()
                .relay(relay.uri()).backend("nb").target(ReverseProxyMode.parse("http://" + HOST + ":9"))
                .token(() -> "nb-t0ken").trust(CA.clientContext()).connections(1)
                .backoff(RetryBackoff.fixed(Duration.ofMillis(50)))
                .tcpHost("localhost").tcpPorts(Set.of(server.port())).build()).start();
        closing.add(agent::abort);
        H2TestClient h2 = H2TestClient.over(relay.next().socket(), "nb").handshake();
        closing.add(h2);
        int port = server.port();
        int stream = 1;
        for (String other : List.of("127.0.0.1:" + port, "[::1]:" + port, "[0:0:0:0:0:0:0:1]:" + port,
                "localhost.:" + port, "localhost.evil.test:" + port, "evil.test:" + port, "nb.:" + port,
                "localhost:" + (port == 65535 ? 1 : port + 1), "localhost", "[::1]")) {
            h2.headers(stream, List.of(new HeaderField(":method", "CONNECT"), new HeaderField(":authority", other)),
                    false);
            assertEquals(403, h2.response(stream).status(), other);
            stream += 2;
        }
        assertEquals(0, server.accepted().get(), "nothing left the agent");
        FlowRecord refused = flows.await("the refused CONNECT", r -> r.request() != null
                && r.request().uri().equals("evil.test:" + port));
        assertEquals(403, refused.response().status().code());
        assertEquals("tunnel_tcp_refused", refused.responseCodeDetails());
        assertEquals(FlowRecord.Kind.TUNNEL, refused.kind());

        // A reverse proxy's refusal, unchanged, on the agent's own listener: it is no tunnel.
        try (H2TestClient local = H2TestClient.cleartext(agent.getListenAddress(), "nb").handshake()) {
            local.headers(1, List.of(new HeaderField(":method", "CONNECT"),
                    new HeaderField(":authority", "localhost:" + port)), false);
            assertEquals(400, local.response(1).status());
        }
        assertEquals(0, server.accepted().get());
    }

    @Test
    void aReverseProxyThatIsNoAgentStillRefusesConnectWith400() throws Exception {
        Server echo = echo();
        HttpProxyServer reverse = TestBootstrap.bootstrap().withPort(0)
                .withReverseProxy(ReverseProxyMode.parse("http://" + HOST + ":" + echo.port())).start();
        closing.add(reverse::abort);
        assertEquals(400, status(connect(reverse, HOST + ":" + echo.port())));
        assertEquals(0, echo.accepted().get());
    }
}

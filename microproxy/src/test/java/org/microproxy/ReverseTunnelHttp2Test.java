package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.sun.net.httpserver.HttpServer;
import io.github.mahmoudimus.http2.ErrorCode;
import io.github.mahmoudimus.http2.Frame;
import io.github.mahmoudimus.http2.FrameReader;
import io.github.mahmoudimus.http2.FrameWriter;
import io.github.mahmoudimus.http2.HeaderField;
import io.github.mahmoudimus.http2.HpackDecoder;
import io.github.mahmoudimus.http2.HpackEncoder;
import io.github.mahmoudimus.http2.Http2Settings;
import java.io.EOFException;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.URI;
import java.net.http.HttpClient;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.BooleanSupplier;
import java.util.function.Consumer;
import java.util.logging.Handler;
import java.util.logging.LogRecord;
import java.util.logging.Logger;
import java.util.logging.SimpleFormatter;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.junit.jupiter.api.Timeout;
import org.microproxy.http.HttpRequest;
import org.microproxy.impl.TunnelProbe;
import org.microproxy.tls.CertificateAuthority;

/**
 * Agents that ask for their tunnels over HTTP/2 ({@link AgentOptions#http2()}): an extended {@code
 * CONNECT} on a stream of the relay's user listener or tunnel port, refused and counted as an
 * HTTP/1.1 upgrade, unseen by what is for users, and harmless to the connection's other streams.
 */
@Timeout(120)
class ReverseTunnelHttp2Test {

    private static final CertificateAuthority CA = CertificateAuthority.generate("tunnel-http2-test-ca");
    private static final SSLContext RELAY_TLS = CA.serverContext("localhost");
    private static final String PATH = RelayOptions.DEFAULT_TUNNEL_PATH;
    private static final String TOKEN = "nb-t0ken";
    private static final String OTHERS = "others-t0ken";
    private static final int WINDOW = 1024 * 1024;

    private final List<AutoCloseable> closing = new CopyOnWriteArrayList<>();
    private final RecordedFlows flows = new RecordedFlows();
    private final List<String> filtered = new CopyOnWriteArrayList<>();
    private final List<String> tracked = new CopyOnWriteArrayList<>();
    private final AtomicInteger authenticated = new AtomicInteger();
    /** Waited for by the tunnel authenticator before it answers; none at first. */
    private volatile CountDownLatch authenticating;
    private final AtomicInteger waiting = new AtomicInteger();

    @AfterEach
    void tearDown() {
        for (int i = closing.size() - 1; i >= 0; i--) {
            try {
                closing.get(i).close();
            } catch (Exception e) {
                // next
            }
        }
    }

    // ---- helpers ----------------------------------------------------------------------------------

    private TunnelAuthenticator tokens() {
        TunnelTokens tokens = TunnelTokens.parse("nb=" + TOKEN, "test");
        return hello -> {
            authenticated.incrementAndGet();
            CountDownLatch until = authenticating;
            if (until != null) {
                waiting.incrementAndGet();
                try {
                    TestSupport.await(until, 60, TimeUnit.SECONDS);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
            }
            // (An agent whose token is another backend's than the one it names.)
            if (("Bearer " + OTHERS).equals(hello.authorization())) return new TunnelPrincipal("elsewhere", "x");
            return tokens.authenticate(hello);
        };
    }

    private RelayOptions.Builder options() {
        return RelayOptions.builder().authenticator(tokens()).defaultBackend("nb").sameListener(true);
    }

    private HttpProxyServer relay(RelayOptions.Builder options) {
        return relay(options, b -> { });
    }

    private HttpProxyServer relay(RelayOptions.Builder options, Consumer<HttpProxyServerBootstrap> custom) {
        HttpFiltersSource counting = new HttpFiltersSourceAdapter() {
            @Override
            public HttpFilters filterRequest(HttpRequest originalRequest, FlowContext flowContext) {
                filtered.add(originalRequest.uri());
                return new HttpFiltersAdapter(originalRequest);
            }
        };
        ActivityTracker requests = new ActivityTracker() {
            @Override
            public void requestReceivedFromClient(FlowContext flowContext, HttpRequest httpRequest) {
                tracked.add(httpRequest.uri());
            }
        };
        HttpProxyServerBootstrap b = TestBootstrap.bootstrap().withPort(0).withRelay(options.build())
                .withFiltersSource(counting).plusActivityTracker(flows).plusActivityTracker(requests)
                .withSslContextSource(() -> RELAY_TLS);
        custom.accept(b);
        HttpProxyServer relay = b.start();
        closing.add(relay::abort);
        return relay;
    }

    private static int userPort(HttpProxyServer relay) {
        return relay.getListenAddress().getPort();
    }

    /** An origin that answers a request with its body, or with {@code origin <path>} without one. */
    private HttpServer origin() {
        HttpServer server = TestSupport.origin(exchange -> {
            byte[] body = exchange.getRequestBody().readAllBytes();
            if (body.length == 0) body = ("origin " + exchange.getRequestURI()).getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(200, body.length);
            try (var out = exchange.getResponseBody()) {
                out.write(body);
            }
        });
        closing.add(() -> server.stop(0));
        return server;
    }

    private AgentOptions.Builder agentOptions(int port, boolean http2) {
        return AgentOptions.builder().relay(URI.create("https://localhost:" + port)).backend("nb")
                .target(ReverseProxyMode.parse("http://127.0.0.1:9")).token(() -> TOKEN).trust(CA.clientContext())
                .connections(1).http2(http2).backoff(RetryBackoff.fixed(Duration.ofMillis(50)));
    }

    /** A real agent of {@code nb} over HTTP/2 or not, its tunnel up once this returns. */
    private HttpProxyServer agent(HttpProxyServer relay, HttpServer origin, int port, boolean http2) {
        int before = TunnelProbe.agents(relay, "nb");
        HttpProxyServer agent = TestBootstrap.bootstrap().withAgent(agentOptions(port, http2)
                .target(ReverseProxyMode.parse("http://127.0.0.1:" + origin.getAddress().getPort())).build()).start();
        closing.add(agent::abort);
        TestSupport.eventually("the tunnel of nb", () -> TunnelProbe.agents(relay, "nb") == before + 1);
        return agent;
    }

    private SSLSocket tls(int port, String... protocols) throws IOException {
        SSLSocket s = (SSLSocket) CA.clientContext().getSocketFactory().createSocket(TestSupport.LOOPBACK, port);
        closing.add(s);
        SSLParameters params = s.getSSLParameters();
        params.setApplicationProtocols(protocols);
        s.setSSLParameters(params);
        s.setSoTimeout(20_000);
        s.startHandshake();
        return s;
    }

    /** A hand-driven HTTP/2 connection to {@code port}, past the relay's SETTINGS. */
    private H2TestClient h2(int port) throws IOException {
        H2TestClient c = H2TestClient.over(tls(port, "h2"), "localhost");
        closing.add(c);
        c.handshake();
        c.tls.setSoTimeout(20_000);
        return c;
    }

    private static List<HeaderField> connect(H2TestClient c, String token, String... extra) {
        List<HeaderField> fields = new ArrayList<>(c.request("CONNECT", PATH, "microproxy-tunnel-version", "1",
                "microproxy-backend", "nb", "authorization", "Bearer " + token));
        fields.add(1, new HeaderField(":protocol", "microproxy-tunnel"));
        for (int i = 0; i < extra.length; i += 2) fields.add(new HeaderField(extra[i], extra[i + 1]));
        return fields;
    }

    private static List<HeaderField> with(List<HeaderField> fields, String name, String value) {
        List<HeaderField> changed = new ArrayList<>();
        for (HeaderField f : fields) {
            if (!f.name().equals(name)) changed.add(f);
            else if (value != null) changed.add(new HeaderField(name, value));
        }
        return changed;
    }

    /** Opens stream {@code id} with {@code fields} and reads its whole answer. */
    private static H2TestClient.Response ask(H2TestClient c, int id, List<HeaderField> fields) throws IOException {
        c.headers(id, fields, false);
        H2TestClient.Response r = c.response(id);
        assertEquals(null, r.reset(), "answered, not reset");
        return r;
    }

    private static int status(H2TestClient c, int stream) throws IOException {
        Frame.Headers h = (Frame.Headers) c.awaitFrame(f -> f instanceof Frame.Headers x && x.streamId() == stream);
        assertFalse(h.endStream(), "a tunnel's stream stays open");
        return Integer.parseInt(c.fields(h).getFirst().value());
    }

    /** A fake agent whose tunnel is a stream of a connection to {@code port}, listed once this returns. */
    private TunnelTestAgent streamAgent(HttpProxyServer relay, int port, String name) throws IOException {
        int before = TunnelProbe.agents(relay, "nb");
        SSLSocket s = tls(port, "h2");
        Socket tunnel = TunnelProbe.openStream(s, "nb", TOKEN);
        s.setSoTimeout(0);
        closing.add(tunnel);
        TunnelTestAgent agent = new TunnelTestAgent(name, -1);
        closing.add(agent);
        agent.serve(tunnel);
        TestSupport.eventually("the tunnel of " + name, () -> TunnelProbe.agents(relay, "nb") == before + 1);
        return agent;
    }

    private static HttpClient user() {
        return HttpClient.newBuilder().sslContext(CA.clientContext()).version(HttpClient.Version.HTTP_2).build();
    }

    private static java.net.http.HttpResponse<byte[]> send(HttpClient user, HttpProxyServer relay, String path, byte[] body)
            throws Exception {
        java.net.http.HttpRequest.Builder b = java.net.http.HttpRequest.newBuilder(
                URI.create("https://localhost:" + userPort(relay) + path));
        if (body != null) b.POST(java.net.http.HttpRequest.BodyPublishers.ofByteArray(body));
        return user.send(b.build(), java.net.http.HttpResponse.BodyHandlers.ofByteArray());
    }

    private static String get(HttpProxyServer relay, String path) throws Exception {
        java.net.http.HttpResponse<byte[]> r = send(user(), relay, path, null);
        assertEquals(200, r.statusCode());
        return new String(r.body(), StandardCharsets.UTF_8);
    }

    private static void assertNothingLeft(HttpProxyServer relay) {
        assertNothingLeft(relay, 0);
    }

    /** ... but {@code open} connections to the tunnel port, without a tunnel: each counts for its address. */
    private static void assertNothingLeft(HttpProxyServer relay, int open) {
        TestSupport.eventually("nothing left of the upgrades", () -> !TunnelProbe.handshaking(relay)
                && TunnelProbe.agentStreams(relay) == 0
                && TunnelProbe.upgradesInProgress(relay, TestSupport.LOOPBACK) == open
                && TunnelProbe.counts(relay, "nb").equals(List.of(0, 0)));
    }

    /** What the agent's loop logs, until the test ends. */
    private List<String> agentLog() {
        List<String> lines = new CopyOnWriteArrayList<>();
        Logger logger = Logger.getLogger("org.microproxy.impl.TunnelAgent");
        Handler handler = new Handler() {
            @Override
            public void publish(LogRecord record) {
                lines.add(new SimpleFormatter().formatMessage(record));
            }

            @Override
            public void flush() {}

            @Override
            public void close() {}
        };
        java.util.logging.Level level = logger.getLevel();
        logger.setLevel(java.util.logging.Level.ALL);
        handler.setLevel(java.util.logging.Level.ALL);
        logger.addHandler(handler);
        closing.add(() -> logger.setLevel(level));
        closing.add(() -> logger.removeHandler(handler));
        return lines;
    }

    // ---- tunnels ------------------------------------------------------------------------------------

    @Test
    void anAgentOverHttp2ServesUsersThroughEitherListener() throws Exception {
        HttpServer origin = origin();
        HttpProxyServer relay = relay(options().tunnelPort(0));
        for (int port : new int[] {userPort(relay), TunnelProbe.tunnelPort(relay)}) {
            HttpProxyServer agent = agent(relay, origin, port, true);
            assertEquals(1, TunnelProbe.streamTunnels(relay), "on a stream, not an upgraded connection");
            HttpClient user = user();
            assertEquals("origin /a", new String(send(user, relay, "/a", null).body(), StandardCharsets.UTF_8));
            byte[] body = new byte[6 * WINDOW];
            new Random(7).nextBytes(body);
            List<CompletableFuture<byte[]>> all = new ArrayList<>();
            for (int i = 0; i < 4; i++) {
                all.add(CompletableFuture.supplyAsync(() -> {
                    try {
                        return send(user, relay, "/echo", body).body();
                    } catch (Exception e) {
                        throw new RuntimeException(e);
                    }
                }));
            }
            for (CompletableFuture<byte[]> f : all) assertArrayEquals(body, f.get(60, TimeUnit.SECONDS));
            agent.abort();
            assertNothingLeft(relay);
        }
        assertEquals(2, authenticated.get());
    }

    @Test
    void aRelayWithoutHttp2IsAskedWithTheUpgradeLoggedOnce() throws Exception {
        List<String> log = agentLog();
        HttpProxyServer relay = relay(options(), b -> b.withHttp2(false));
        HttpProxyServer agent = TestBootstrap.bootstrap()
                .withAgent(agentOptions(userPort(relay), true).connections(3).build()).start();
        closing.add(agent::abort);
        TestSupport.eventually("its tunnels", () -> TunnelProbe.agents(relay, "nb") == 3);
        assertEquals(0, TunnelProbe.streamTunnels(relay));
        assertEquals(1, log.stream().filter(l -> l.contains("chose HTTP/1.1")).count(), log.toString());
    }

    @Test
    void anAgentWithoutTheOptionSendsWhatItAlwaysDid() throws Exception {
        List<String> offered = new CopyOnWriteArrayList<>();
        CompletableFuture<byte[]> sent = new CompletableFuture<>();
        int port = fakeRelay(offered, s -> {
            byte[] expected = TunnelProbe.upgradeRequest("localhost:" + s.getLocalPort(), "nb", TOKEN);
            sent.complete(s.getInputStream().readNBytes(expected.length));
        });
        HttpProxyServer agent = TestBootstrap.bootstrap().withAgent(agentOptions(port, false).build()).start();
        closing.add(agent::abort);
        assertEquals(new String(TunnelProbe.upgradeRequest("localhost:" + port, "nb", TOKEN), StandardCharsets.US_ASCII),
                new String(sent.get(20, TimeUnit.SECONDS), StandardCharsets.US_ASCII));
        assertEquals("http/1.1", offered.getFirst());
        assertFalse(agentOptions(port, false).build().http2());
        assertFalse(AgentOptions.builder().relay(URI.create("https://r")).backend("nb")
                .target(ReverseProxyMode.parse("http://h")).build().http2(), "off by default");
    }

    @Test
    void http2NeedsTls() {
        AgentOptions.Builder b = agentOptions(1, true).relays(List.of(URI.create("http://localhost:1")))
                .allowPlaintextForTests(true);
        assertTrue(assertThrows(IllegalStateException.class, b::build).getMessage().contains("needs https://"));
    }

    private interface FakeRelay {
        void serve(SSLSocket s) throws Exception;
    }

    /** A TLS server that chooses the first protocol offered, noting what was, then runs {@code relay}. */
    private int fakeRelay(List<String> offered, FakeRelay relay) throws IOException {
        ServerSocket listener = new ServerSocket(0, 50, TestSupport.LOOPBACK);
        closing.add(listener);
        Thread.ofVirtual().start(() -> {
            while (true) {
                Socket plain;
                try {
                    plain = listener.accept();
                } catch (IOException e) {
                    return;
                }
                closing.add(plain);
                Thread.ofVirtual().start(() -> {
                    try {
                        SSLSocket s = (SSLSocket) RELAY_TLS.getSocketFactory().createSocket(plain, null, plain.getPort(), true);
                        s.setUseClientMode(false);
                        s.setHandshakeApplicationProtocolSelector((x, protocols) -> {
                            offered.add(String.join(",", protocols));
                            return protocols.getFirst();
                        });
                        s.startHandshake();
                        relay.serve(s);
                    } catch (Exception e) {
                        // the agent's end tells
                    }
                });
            }
        });
        return listener.getLocalPort();
    }

    @Test
    void aRelayWithoutExtendedConnectFailsTheDialNamingTheSetting() throws Exception {
        List<String> log = agentLog();
        List<String> offered = new CopyOnWriteArrayList<>();
        int port = fakeRelay(offered, s -> {
            FrameWriter writer = new FrameWriter(s.getOutputStream());
            writer.writeSettings(Map.of());
            writer.flush();
            s.getInputStream().readAllBytes();
        });
        HttpProxyServer agent = TestBootstrap.bootstrap().withAgent(agentOptions(port, true).build()).start();
        closing.add(agent::abort);
        TestSupport.eventually("two dials failed", () ->
                log.stream().filter(l -> l.contains("ENABLE_CONNECT_PROTOCOL=1")).count() >= 2);
        assertEquals(List.of("h2,http/1.1"), offered.stream().distinct().toList(), "never HTTP/1.1 alone instead");
    }

    @Test
    void aRelayThatKeepsSendingButNeverAnswersIsGivenUpAtTheDialTimeout() throws Exception {
        List<String> log = agentLog();
        // Before SETTINGS with the setting, and after it: each only PINGs.
        for (boolean settings : new boolean[] {false, true}) {
            log.clear();
            int port = fakeRelay(new CopyOnWriteArrayList<>(), s -> {
                FrameWriter writer = new FrameWriter(s.getOutputStream());
                if (settings) writer.writeSettings(Map.of(Http2Settings.ENABLE_CONNECT_PROTOCOL, 1L));
                else s.getOutputStream().write(new byte[] {0, 0x07, 0x08, 4, 0, 0, 0, 0, 0}); // SETTINGS, unfinished
                writer.flush();
                while (true) {
                    if (settings) writer.writePing(false, 1);
                    else s.getOutputStream().write(0);
                    writer.flush();
                    Thread.sleep(50);
                }
            });
            HttpProxyServer agent = TestBootstrap.bootstrap().withTlsHandshakeTimeout(Duration.ofMillis(1500))
                    .withAgent(agentOptions(port, true).build()).start();
            closing.add(agent::abort);
            TestSupport.eventually("the dial given up", () -> log.stream().anyMatch(l -> l.contains("did not answer within")));
            agent.abort();
        }
    }

    // ---- refusals -----------------------------------------------------------------------------------

    @Test
    void refusalsAreThoseOfAnUpgradeAndNothingForUsersSeesThem() throws Exception {
        List<String> intercepted = new CopyOnWriteArrayList<>();
        ProxyAuthenticator users = new ProxyAuthenticator() {
            @Override
            public boolean authenticate(String user, String password) {
                intercepted.add("authenticator");
                return true;
            }

            @Override
            public String getRealm() {
                return "r";
            }
        };
        HttpProxyServer relay = relay(options().tunnelPort(0).maxUpgradeAttemptsPerAddress(100), b -> b
                .withProxyAuthenticator(users).withFrameInterceptor((frame, direction, context) -> {
                    if (frame instanceof org.microproxy.frames.Http2Frame.Headers h) {
                        h.fields().forEach(f -> intercepted.add(f.name()));
                    }
                    return frame;
                }));
        int failed = 0;
        for (int port : new int[] {userPort(relay), TunnelProbe.tunnelPort(relay)}) {
            H2TestClient c = h2(port);
            List<HeaderField> good = connect(c, TOKEN);
            assertEquals(400, ask(c, 1, with(good, "microproxy-tunnel-version", null)).status(), "no version");
            assertEquals(400, ask(c, 3, with(good, "microproxy-tunnel-version", "2")).status(), "another version");
            assertEquals(404, ask(c, 5, with(good, ":path", "/tree")).status(), "another path");
            assertEquals(400, ask(c, 7, connect(c, TOKEN, "content-length", "5")).status(), "a body");
            assertEquals(400, ask(c, 9, with(good, "microproxy-backend", null)).status(), "no backend");
            c.headers(11, good, true);
            assertEquals(400, c.response(11).status(), "its stream ended");
            H2TestClient.Response unauthorized = ask(c, 13, connect(c, "wrong-t0ken"));
            assertEquals(401, unauthorized.status());
            assertEquals("Bearer realm=\"microproxy-tunnel\"", unauthorized.header("www-authenticate"));
            assertEquals(403, ask(c, 15, connect(c, OTHERS)).status(), "another's backend");
            failed += 8;
            assertEquals(failed, TunnelProbe.failedUpgrades(relay, TestSupport.LOOPBACK), "each counted");
            assertNothingLeft(relay, port == userPort(relay) ? 0 : 1);
            // The connection is as good as before.
            c.headers(17, connect(c, TOKEN, "content-length", "0"), false);
            assertEquals(200, status(c, 17));
            c.rst(17, ErrorCode.CANCEL);
            assertNothingLeft(relay, port == userPort(relay) ? 0 : 1);
        }
        // Whatever comes to the tunnel port may be an agent's, its credentials with it.
        H2TestClient c = h2(TunnelProbe.tunnelPort(relay));
        c.get(1, PATH, "authorization", "Bearer " + TOKEN);
        assertEquals(400, c.response(1).status());
        assertEquals(List.of(), filtered);
        assertEquals(List.of(), tracked);
        assertTrue(flows.records.stream().noneMatch(r -> r.request() != null), "no access record");
        assertTrue(intercepted.stream().noneMatch(i -> i.contains("authorization") || i.equals("authenticator")),
                intercepted.toString());
    }

    @Test
    void withoutTlsAStreamIsTakenOnlyWhereATestAllowsIt() throws Exception {
        assertThrows(IllegalStateException.class, () -> TestBootstrap.bootstrap().withPort(0)
                .withRelay(options().build()).withHttp2Cleartext(true).start(), "as for upgrades, no such relay starts");
        HttpProxyServer relay = TestBootstrap.bootstrap().withPort(0)
                .withRelay(options().allowPlaintextForTests(true).build()).withHttp2Cleartext(true).start();
        closing.add(relay::abort);
        H2TestClient c = H2TestClient.cleartext(relay.getListenAddress(), "localhost");
        closing.add(c);
        c.handshake();
        c.headers(1, connect(c, TOKEN), false);
        assertEquals(200, status(c, 1));
    }

    @Test
    void otherExtendedConnectsAreAsBefore() throws Exception {
        HttpProxyServer shared = relay(options());
        H2TestClient c = h2(userPort(shared));
        assertEquals(404, ask(c, 1, with(connect(c, TOKEN), ":protocol", "websocket")).status(), "the users' 404");
        assertEquals(501, ask(c, 3, with(connect(c, TOKEN), ":protocol", "connect-tcp")).status());
        // Without sameListener the protocol is one no user listener knows, seen as any request is.
        filtered.clear();
        HttpProxyServer apart = relay(options().sameListener(false).tunnelPort(0));
        c = h2(userPort(apart));
        assertEquals(501, ask(c, 1, connect(c, TOKEN)).status());
        assertEquals(0, authenticated.get());
    }

    @Test
    void theTunnelPortServesNothingElseOverHttp2() throws Exception {
        HttpServer origin = origin();
        HttpProxyServer relay = relay(options().sameListener(false).tunnelPort(0));
        agent(relay, origin, TunnelProbe.tunnelPort(relay), true);
        H2TestClient c = h2(TunnelProbe.tunnelPort(relay));
        c.get(1, "/tree");
        assertEquals(404, c.response(1).status());
        c.get(3, PATH);
        assertEquals(400, c.response(3).status());
        assertEquals(List.of(), filtered);
        assertEquals(1, authenticated.get(), "the agent's only");
        assertEquals(2, TunnelProbe.failedUpgrades(relay, TestSupport.LOOPBACK));
    }

    @Test
    void refusalsOnOneConnectionCountAsOnSeveralAndEndIt() throws Exception {
        HttpProxyServer relay = relay(options().maxUpgradeAttemptsPerAddress(2));
        H2TestClient c = h2(userPort(relay));
        assertEquals(401, ask(c, 1, connect(c, "wrong-t0ken")).status());
        assertEquals(401, ask(c, 3, connect(c, "wrong-t0ken")).status());
        assertEquals(ErrorCode.ENHANCE_YOUR_CALM.code(), c.awaitGoAway().errorCode());
        assertTrue(c.closedByServer());
        H2TestClient next = h2(userPort(relay));
        assertEquals(429, ask(next, 1, connect(next, TOKEN)).status(), "the address's attempts are used up");
        assertEquals(2, authenticated.get());
        assertNothingLeft(relay);
    }

    @Test
    void upgradesInProgressOnOneConnectionAreLimitedAsOnSeveral() throws Exception {
        authenticating = new CountDownLatch(1);
        HttpProxyServer relay = relay(options().maxUpgradeAttemptsPerAddress(2));
        H2TestClient c = h2(userPort(relay));
        c.headers(1, connect(c, TOKEN), false);
        c.headers(3, connect(c, TOKEN), false);
        TestSupport.eventually("both being authenticated", () -> waiting.get() == 2);
        assertEquals(429, ask(c, 5, connect(c, TOKEN)).status());
        authenticating.countDown();
        assertEquals(200, status(c, 1));
        assertEquals(200, status(c, 3));
    }

    @Test
    void aStreamResetWhileItsAgentIsAuthenticatedLeavesNothing() throws Exception {
        CountDownLatch until = authenticating = new CountDownLatch(1);
        HttpProxyServer relay = relay(options().maxTunnelsPerBackend(1));
        H2TestClient c = h2(userPort(relay));
        c.headers(1, connect(c, TOKEN), false);
        TestSupport.eventually("being authenticated", () -> waiting.get() == 1);
        c.rst(1, ErrorCode.CANCEL);
        c.ping(1); // answered once the reset has been read
        c.awaitFrame(f -> f instanceof Frame.Ping p && p.ack());
        authenticating = null;
        until.countDown();
        assertNothingLeft(relay);
        assertEquals(0, TunnelProbe.failedUpgrades(relay, TestSupport.LOOPBACK));
        c.headers(3, connect(c, TOKEN), false);
        assertEquals(200, status(c, 3), "the one place is free");
    }

    @Test
    void trailersOrTheEndOfTheStreamEndTheTunnel() throws Exception {
        HttpProxyServer relay = relay(options());
        H2TestClient c = h2(userPort(relay));
        c.headers(1, connect(c, TOKEN), false);
        assertEquals(200, status(c, 1));
        c.headers(1, List.of(new HeaderField("x-t", "1")), true);
        assertNothingLeft(relay);
        c.headers(3, connect(c, TOKEN), false);
        assertEquals(200, status(c, 3));
        c.data(3, new byte[0], true);
        assertNothingLeft(relay);
        c.get(5, "/user");
        assertEquals(503, c.response(5).status(), "the connection goes on; nb has no agent");
    }

    @Test
    void aConnectionToTheTunnelPortWithoutATunnelIsClosedAndCounts() throws Exception {
        // (The timers are only looked at, and their tasks run here.)
        HttpProxyServer relay = relay(options().tunnelPort(0), b -> b.withRequestHeadTimeout(Duration.ofMinutes(10)));
        H2TestClient c = h2(TunnelProbe.tunnelPort(relay));
        assertEquals(List.of(true), TunnelProbe.headDeadlines(relay));
        TunnelProbe.headTimeout(relay);
        assertTrue(c.closedByServer());
        TestSupport.eventually("counted", () -> TunnelProbe.failedUpgrades(relay, TestSupport.LOOPBACK) == 1);
        assertNothingLeft(relay);
        TestSupport.eventually("gone", () -> TunnelProbe.headDeadlines(relay).isEmpty());
        // One with a tunnel has no such time, from its 200 on, and does again once the tunnel has ended.
        c = h2(TunnelProbe.tunnelPort(relay));
        c.headers(1, connect(c, TOKEN), false);
        assertEquals(200, status(c, 1));
        assertEquals(List.of(false), TunnelProbe.headDeadlines(relay), "none while the agent's SETTINGS are awaited");
        TunnelProbe.headTimeout(relay);
        c.ping(1);
        c.awaitFrame(f -> f instanceof Frame.Ping p && p.ack());
        c.rst(1, ErrorCode.CANCEL);
        TestSupport.eventually("timed again", () -> TunnelProbe.headDeadlines(relay).equals(List.of(true)));
        TunnelProbe.headTimeout(relay);
        assertTrue(c.closedByServer());
        assertEquals(1, TunnelProbe.failedUpgrades(relay, TestSupport.LOOPBACK), "an agent asked on it");
        TunnelTestAgent a = streamAgent(relay, TunnelProbe.tunnelPort(relay), "a");
        TunnelProbe.headTimeout(relay);
        assertEquals("a GET /x", get(relay, "/x"));
    }

    @Test
    void theTunnelPortTakesAnAgentWhereAnAddressHasOneAttempt() throws Exception {
        HttpProxyServer relay = relay(options().tunnelPort(0).maxUpgradeAttemptsPerAddress(1));
        for (int i = 0; i < 2; i++) {
            TunnelTestAgent a = streamAgent(relay, TunnelProbe.tunnelPort(relay), "a");
            assertNoneInProgress(relay);
            assertEquals("a GET /x", get(relay, "/x"));
            a.close();
            assertNothingLeft(relay);
            TestSupport.eventually("gone", () -> TunnelProbe.agents(relay, "nb") == 0);
        }
    }

    private static void assertNoneInProgress(HttpProxyServer relay) {
        TestSupport.eventually("no upgrade in progress",
                () -> TunnelProbe.upgradesInProgress(relay, TestSupport.LOOPBACK) == 0);
    }

    @Test
    void aConnectionToTheTunnelPortCountsUntilItHasATunnelWhateverItAsks() throws Exception {
        HttpProxyServer relay = relay(options().tunnelPort(0).maxUpgradeAttemptsPerAddress(3));
        int port = TunnelProbe.tunnelPort(relay);
        List<H2TestClient> open = new ArrayList<>();
        for (int i = 1; i <= 3; i++) {
            H2TestClient c = h2(port);
            c.get(1, "/junk");
            assertEquals(404, c.response(1).status());
            open.add(c);
            TestSupport.eventually("its stream over", () -> TunnelProbe.agentStreams(relay) == 0);
            assertEquals(i, TunnelProbe.upgradesInProgress(relay, TestSupport.LOOPBACK), "still counted");
        }
        assertThrows(IOException.class, () -> h2(port), "as many as the address may have, as over HTTP/1.1");
        open.getFirst().close();
        TestSupport.eventually("its place given back",
                () -> TunnelProbe.upgradesInProgress(relay, TestSupport.LOOPBACK) == 2);
        h2(port).close();
        for (H2TestClient c : open) c.close();
        assertNothingLeft(relay);
    }

    @Test
    void streamsAskingAtOnceOnTheTunnelPortCountEachAndTheConnectionAgainAfterItsLastTunnel() throws Exception {
        CountDownLatch until = authenticating = new CountDownLatch(1);
        HttpProxyServer relay = relay(options().tunnelPort(0).maxUpgradeAttemptsPerAddress(2));
        int port = TunnelProbe.tunnelPort(relay);
        H2TestClient c = h2(port);
        c.headers(1, connect(c, TOKEN), false);
        TestSupport.eventually("the first being authenticated", () -> waiting.get() == 1);
        assertEquals(1, TunnelProbe.upgradesInProgress(relay, TestSupport.LOOPBACK), "the connection's own attempt");
        c.headers(3, connect(c, TOKEN), false);
        TestSupport.eventually("both being authenticated", () -> waiting.get() == 2);
        assertEquals(429, ask(c, 5, connect(c, TOKEN)).status());
        assertThrows(IOException.class, () -> h2(port));
        authenticating = null;
        until.countDown();
        assertEquals(200, status(c, 1));
        assertEquals(200, status(c, 3));
        for (int id = 1; id <= 3; id += 2) c.data(id, settings(), false);
        assertNoneInProgress(relay);
        // One tunnel left keeps the connection from counting; none makes it count.
        c.rst(1, ErrorCode.CANCEL);
        TestSupport.eventually("one stream left", () -> TunnelProbe.agentStreams(relay) == 1);
        assertEquals(0, TunnelProbe.upgradesInProgress(relay, TestSupport.LOOPBACK));
        c.rst(3, ErrorCode.CANCEL);
        TestSupport.eventually("counted again", () -> TunnelProbe.upgradesInProgress(relay, TestSupport.LOOPBACK) == 1);
        // Or closes, where its address has as many already.
        c.headers(7, connect(c, TOKEN), false);
        assertEquals(200, status(c, 7));
        c.data(7, settings(), false);
        assertNoneInProgress(relay);
        H2TestClient first = h2(port);
        H2TestClient second = h2(port);
        c.rst(7, ErrorCode.CANCEL);
        assertTrue(c.closedByServer());
        assertEquals(2, TunnelProbe.upgradesInProgress(relay, TestSupport.LOOPBACK));
        first.close();
        second.close();
        assertNothingLeft(relay);
    }

    @Test
    void streamsOfOneConnectionToTheTunnelPortThatAreAllRefusedGiveTheirPlacesBack() throws Exception {
        CountDownLatch until = authenticating = new CountDownLatch(1);
        closing.add(until::countDown);
        HttpProxyServer relay = relay(options().tunnelPort(0));
        H2TestClient c = h2(TunnelProbe.tunnelPort(relay));
        for (int id = 1; id <= 5; id += 2) c.headers(id, connect(c, "wrong-t0ken"), false);
        TestSupport.eventually("all being authenticated", () -> waiting.get() == 3);
        assertEquals(3, TunnelProbe.upgradesInProgress(relay, TestSupport.LOOPBACK));
        until.countDown();
        for (int id = 1; id <= 5; id += 2) assertEquals(401, c.response(id).status());
        assertNothingLeft(relay, 1); // the connection's own
        c.close();
        assertNothingLeft(relay);
    }

    /** A tunnel ends while another stream has its 200 only, which then fails: no tunnel is left. */
    @Test
    void aConnectionWhoseLastTunnelFailsAfterIts200IsTimedAgain() throws Exception {
        HttpProxyServer relay = relay(options().tunnelPort(0), b -> b
                .withRequestHeadTimeout(Duration.ofMinutes(10))
                // (Longer than the test: stream 3's SETTINGS never come.)
                .withHttp2Options(Http2Options.builder().settingsAckTimeout(Duration.ofMinutes(10)).build()));
        H2TestClient c = h2(TunnelProbe.tunnelPort(relay));
        c.headers(1, connect(c, TOKEN), false);
        assertEquals(200, status(c, 1));
        c.data(1, settings(), false);
        assertNoneInProgress(relay);
        c.headers(3, connect(c, TOKEN), false);
        assertEquals(200, status(c, 3));
        c.rst(1, ErrorCode.CANCEL);
        TestSupport.eventually("the tunnel over", () -> TunnelProbe.agentStreams(relay) == 1);
        assertEquals(List.of(false), TunnelProbe.headDeadlines(relay), "not while the other's SETTINGS are awaited");
        assertEquals(1, TunnelProbe.upgradesInProgress(relay, TestSupport.LOOPBACK), "the other's");
        c.rst(3, ErrorCode.CANCEL);
        TestSupport.eventually("timed", () -> TunnelProbe.headDeadlines(relay).equals(List.of(true)));
        assertNothingLeft(relay, 1);
        TunnelProbe.headTimeout(relay);
        assertTrue(c.closedByServer());
        assertNothingLeft(relay);
        assertEquals(0, TunnelProbe.failedUpgrades(relay, TestSupport.LOOPBACK), "agents asked on it");
    }

    /** An agent's first bytes in its tunnel. */
    private static byte[] settings() throws IOException {
        java.io.ByteArrayOutputStream inner = new java.io.ByteArrayOutputStream();
        new FrameWriter(inner).writeSettings(Map.of());
        return inner.toByteArray();
    }

    @Test
    void aRequestForATunnelOverTheHeaderLimitsIsRefusedAsAnAgents() throws Exception {
        List<String> seen = new CopyOnWriteArrayList<>();
        HttpProxyServer relay = relay(options().tunnelPort(0).maxUpgradeAttemptsPerAddress(100), b -> b
                .withMaxHeadersCount(20).withFrameInterceptor((frame, direction, context) -> {
                    if (ofUsers(direction) && streamOf(frame) != 0) seen.add(direction + " " + frame);
                    return frame;
                }));
        String big = "x".repeat(30_000);
        int failed = 0;
        for (int port : new int[] {userPort(relay), TunnelProbe.tunnelPort(relay)}) {
            H2TestClient c = h2(port);
            assertEquals(431, ask(c, 1, connect(c, TOKEN, "x-big", big)).status(), "too large");
            List<HeaderField> late = with(connect(c, TOKEN), ":path", "/" + big);
            late.remove(1);
            late.add(4, new HeaderField(":protocol", "microproxy-tunnel"));
            assertEquals(431, ask(c, 3, late).status(), "too large before its :protocol");
            String[] many = new String[42];
            for (int i = 0; i < many.length; i += 2) {
                many[i] = "x-" + i;
                many[i + 1] = "1";
            }
            assertEquals(431, ask(c, 5, connect(c, TOKEN, many)).status(), "too many fields");
            failed += 3;
            assertEquals(failed, TunnelProbe.failedUpgrades(relay, TestSupport.LOOPBACK), "each counted");
            c.headers(7, connect(c, TOKEN), false);
            assertEquals(200, status(c, 7), "the connection is as good as before");
            c.rst(7, ErrorCode.CANCEL);
        }
        assertEquals(List.of(), flows.records, "no access record");
        assertEquals(List.of(), seen);
        // A user's request over them is the users' 431, as before.
        H2TestClient c = h2(userPort(relay));
        c.get(1, "/x", "x-big", big);
        assertEquals(431, c.response(1).status());
        TestSupport.eventually("a record", () -> flows.records.size() == 1);
        assertEquals(failed, TunnelProbe.failedUpgrades(relay, TestSupport.LOOPBACK));
    }

    private static int streamOf(org.microproxy.frames.HttpFrame frame) {
        return ((org.microproxy.frames.Http2Frame) frame).streamId();
    }

    private static boolean ofUsers(org.microproxy.frames.FrameDirection d) {
        return d == org.microproxy.frames.FrameDirection.FROM_CLIENT || d == org.microproxy.frames.FrameDirection.TO_CLIENT;
    }

    @Test
    void dataOrAnEndSentWhileTheAgentIsAuthenticatedIsRefused() throws Exception {
        HttpProxyServer relay = relay(options().maxUpgradeAttemptsPerAddress(100));
        H2TestClient c = h2(userPort(relay));
        int id = 1;
        for (String sent : List.of("a byte", "an end", "an empty frame", "padding")) {
            CountDownLatch until = authenticating = new CountDownLatch(1);
            waiting.set(0);
            c.headers(id, connect(c, TOKEN), false);
            TestSupport.eventually("being authenticated", () -> waiting.get() == 1);
            switch (sent) {
                case "a byte" -> c.data(id, new byte[] {1}, false);
                case "an end" -> c.data(id, new byte[0], true);
                case "an empty frame" -> c.data(id, new byte[0], false);
                default -> { // DATA, PADDED: 7 bytes of padding and their count
                    c.writer.flush();
                    c.tls.getOutputStream().write(new byte[] {0, 0, 8, 0, 8, 0, 0, 0, (byte) id, 7, 0, 0, 0, 0, 0, 0, 0});
                }
            }
            c.ping(id); // answered once the DATA has been read
            c.awaitFrame(f -> f instanceof Frame.Ping p && p.ack());
            until.countDown();
            assertEquals(400, c.response(id).status(), sent);
            assertNothingLeft(relay);
            assertEquals(id / 2 + 1, TunnelProbe.failedUpgrades(relay, TestSupport.LOOPBACK), "counted");
            id += 2;
        }
        authenticating = null;
        c.headers(id, connect(c, TOKEN), false);
        assertEquals(200, status(c, id));
    }

    @Test
    void theTunnelPortHasNoInterceptorAndNoTrackers() throws Exception {
        List<String> seen = new CopyOnWriteArrayList<>();
        HttpProxyServer relay = relay(options().tunnelPort(0), b -> b.plusActivityTracker(everything(seen))
                .withFrameInterceptor((frame, direction, context) -> {
                    if (ofUsers(direction)) seen.add(direction + " " + frame);
                    return frame;
                }));
        TunnelTestAgent a = streamAgent(relay, TunnelProbe.tunnelPort(relay), "a");
        a.settle();
        H2TestClient c = h2(TunnelProbe.tunnelPort(relay));
        c.get(1, "/junk");
        assertEquals(404, c.response(1).status());
        c.close();
        a.close();
        assertNothingLeft(relay);
        assertEquals(List.of(), seen);
    }

    /** Notes each thing a tracker is told of a client's connection. */
    private static ActivityTracker everything(List<String> seen) {
        return new ActivityTracker() {
            @Override
            public void clientConnected(FlowContext flow) {
                seen.add("connected");
            }

            @Override
            public void clientDisconnected(FlowContext flow, javax.net.ssl.SSLSession session) {
                seen.add("disconnected");
            }

            @Override
            public void connectionTimedOut(FlowContext flow) {
                seen.add("timed out");
            }

            @Override
            public void connectionExceptionCaught(FlowContext flow, Throwable cause) {
                seen.add("failed " + cause);
            }

            @Override
            public void bytesReceivedFromClient(FlowContext flow, int n) {
                seen.add("received");
            }

            @Override
            public void bytesSentToClient(FlowContext flow, int n) {
                seen.add("sent");
            }
        };
    }

    @Test
    void onTheUserListenerATunnelsFramesAreNotShownAndItsBytesAreTheConnections() throws Exception {
        List<String> frames = new CopyOnWriteArrayList<>();
        List<FlowContext> connected = new CopyOnWriteArrayList<>();
        List<FlowContext> counted = new CopyOnWriteArrayList<>();
        AtomicInteger bytes = new AtomicInteger();
        ActivityTracker trackers = new ActivityTracker() {
            @Override
            public void clientConnected(FlowContext flow) {
                connected.add(flow);
            }

            @Override
            public void bytesReceivedFromClient(FlowContext flow, int n) {
                counted.add(flow);
                bytes.addAndGet(n);
            }

            @Override
            public void bytesSentToClient(FlowContext flow, int n) {
                counted.add(flow);
            }
        };
        HttpProxyServer relay = relay(options(), b -> b.plusActivityTracker(trackers)
                .withFrameInterceptor((frame, direction, context) -> {
                    if (ofUsers(direction) && streamOf(frame) != 0) frames.add(direction + " " + streamOf(frame));
                    return frame;
                }));
        H2TestClient c = h2(userPort(relay));
        c.headers(1, connect(c, TOKEN), false);
        assertEquals(200, status(c, 1));
        c.data(1, settings(), false);
        TestSupport.eventually("listed", () -> TunnelProbe.agents(relay, "nb") == 1);
        byte[] junk = new byte[16_384]; // (no frames: ends the tunnel, in a RST_STREAM or an END_STREAM of the relay's)
        for (int i = 0; i < 10; i++) c.data(1, junk, false);
        assertNothingLeft(relay);
        c.data(1, junk, false); // on a stream that has ended
        c.ping(1);
        c.awaitFrame(f -> f instanceof Frame.Ping p && p.ack());
        assertEquals(List.of(), frames);
        assertTrue(bytes.get() > 11 * 16_384, "counted: " + bytes.get());
        assertEquals(1, connected.size());
        assertTrue(counted.stream().allMatch(f -> f == connected.getFirst()), "for the connection");
        c.get(3, "/user");
        assertEquals(503, c.response(3).status());
        assertTrue(frames.stream().allMatch(f -> f.endsWith(" 3")) && frames.size() >= 2, "a user's are shown: " + frames);
    }

    /** What a relay's side of a dial was sent, up to {@code PING}'s answer. */
    private static String sentBefore(FrameReader reader, long ping) throws IOException {
        StringBuilder sent = new StringBuilder();
        while (true) {
            Frame f = reader.readFrame();
            if (f == null) throw new IOException("closed");
            if (f instanceof Frame.Ping p && p.ack() && p.opaqueData() == ping) return sent.toString();
            sent.append(f.getClass().getSimpleName()).append(' ');
        }
    }

    @Test
    void theAgentWaitsForTheRelayToAllowAStream() throws Exception {
        List<String> log = agentLog();
        CompletableFuture<String> before = new CompletableFuture<>();
        CompletableFuture<String> after = new CompletableFuture<>();
        int port = fakeRelay(new CopyOnWriteArrayList<>(), s -> {
            FrameWriter writer = new FrameWriter(s.getOutputStream());
            FrameReader reader = new FrameReader(s.getInputStream());
            reader.readClientPreface();
            writer.writeSettings(Map.of(Http2Settings.ENABLE_CONNECT_PROTOCOL, 1L, Http2Settings.MAX_CONCURRENT_STREAMS, 0L));
            writer.writePing(false, 7);
            writer.flush();
            before.complete(sentBefore(reader, 7));
            writer.writeSettings(Map.of(Http2Settings.MAX_CONCURRENT_STREAMS, 1L));
            writer.writePing(false, 8);
            writer.flush();
            String then = sentBefore(reader, 8);
            Frame next = then.contains("Headers") ? null : reader.readFrame();
            after.complete(next == null ? then : then + next.getClass().getSimpleName());
            s.getInputStream().readAllBytes();
        });
        HttpProxyServer agent = TestBootstrap.bootstrap().withAgent(agentOptions(port, true).build()).start();
        closing.add(agent::abort);
        assertFalse(before.get(20, TimeUnit.SECONDS).contains("Headers"), "no stream yet: " + before.get());
        assertTrue(after.get(20, TimeUnit.SECONDS).contains("Headers"), "and one then: " + after.get());
        agent.abort();
        log.clear();
        int never = fakeRelay(new CopyOnWriteArrayList<>(), s -> {
            FrameWriter writer = new FrameWriter(s.getOutputStream());
            writer.writeSettings(Map.of(Http2Settings.ENABLE_CONNECT_PROTOCOL, 1L, Http2Settings.MAX_CONCURRENT_STREAMS, 0L));
            writer.flush();
            s.getInputStream().readAllBytes();
        });
        HttpProxyServer other = TestBootstrap.bootstrap().withTlsHandshakeTimeout(Duration.ofMillis(1500))
                .withAgent(agentOptions(never, true).build()).start();
        closing.add(other::abort);
        TestSupport.eventually("the dial failed, saying why", () -> log.stream().anyMatch(l ->
                l.contains("MAX_CONCURRENT_STREAMS=0")));
    }

    private interface Answer {
        void write(FrameWriter writer, HpackEncoder encoder) throws IOException;
    }

    @Test
    void theAgentRefusesAnAnswerThatIsNoResponse() throws Exception {
        List<String> log = agentLog();
        Map<String, Answer> answers = new java.util.LinkedHashMap<>();
        answers.put("duplicate", (w, e) -> w.writeHeaders(1, e.encode(List.of(new HeaderField(":status", "200"),
                new HeaderField(":status", "200"))), false));
        answers.put("missing :status", (w, e) -> w.writeHeaders(1, e.encode(List.of(new HeaderField("x", "1"))), false));
        answers.put("DATA before the relay's answer", (w, e) -> {
            w.writeData(1, new byte[] {1}, 0, 1, false);
            w.writeHeaders(1, e.encode(List.of(new HeaderField(":status", "200"))), false);
        });
        for (Map.Entry<String, Answer> answer : answers.entrySet()) {
            log.clear();
            int port = fakeRelay(new CopyOnWriteArrayList<>(), s -> {
                FrameWriter writer = new FrameWriter(s.getOutputStream());
                FrameReader reader = new FrameReader(s.getInputStream());
                reader.readClientPreface();
                writer.writeSettings(Map.of(Http2Settings.ENABLE_CONNECT_PROTOCOL, 1L));
                writer.flush();
                while (!(reader.readFrame() instanceof Frame.Headers)) { }
                answer.getValue().write(writer, new HpackEncoder());
                writer.flush();
                s.getInputStream().readAllBytes();
            });
            HttpProxyServer agent = TestBootstrap.bootstrap().withAgent(agentOptions(port, true).build()).start();
            closing.add(agent::abort);
            TestSupport.eventually(answer.getKey(), () -> log.stream().anyMatch(l -> l.contains(answer.getKey())));
            agent.abort();
        }
    }

    // ---- windows ------------------------------------------------------------------------------------

    /** Reads a connection's frames for its window: what the relay lets the client send. */
    private static final class Windows {
        final H2TestClient c;
        long connection = 65_535;
        final Map<Integer, Long> streams = new java.util.HashMap<>();
        final Map<Integer, Integer> answered = new java.util.HashMap<>();
        final java.util.Set<Integer> ended = new java.util.HashSet<>();

        Windows(H2TestClient c) {
            this.c = c;
        }

        /** Sends a PING and takes every frame up to its answer. */
        void sync() throws IOException {
            c.ping(42);
            until(f -> f instanceof Frame.Ping p && p.ack());
        }

        void until(java.util.function.Predicate<Frame> last) throws IOException {
            while (true) {
                Frame f = c.reader.readFrame();
                if (f == null) throw new IOException("closed");
                switch (f) {
                    case Frame.WindowUpdate w -> {
                        if (w.streamId() == 0) connection += w.increment();
                        else streams.merge(w.streamId(), (long) w.increment(), Long::sum);
                    }
                    case Frame.Headers h -> {
                        String status = c.decoder.decode(h.streamId(), h.fieldBlock()).getFirst().value();
                        answered.put(h.streamId(), Integer.parseInt(status));
                        if (h.endStream()) ended.add(h.streamId());
                    }
                    case Frame.Data d -> {
                        if (d.endStream()) ended.add(d.streamId());
                    }
                    default -> { }
                }
                if (last.test(f)) return;
            }
        }

        void send(int stream, int length) throws IOException {
            byte[] junk = new byte[16_384];
            for (int left = length; left > 0; left -= junk.length) {
                c.writer.writeData(stream, junk, 0, Math.min(left, junk.length), false);
            }
            c.writer.flush();
            connection -= length;
            streams.merge(stream, (long) -length, Long::sum);
        }
    }

    /** A connection's window until a user's request on it was let in. */
    private static final long FIRST = 65_535;

    /** A connection whose tunnels the relay may not write to, its own streams at first neither. */
    private Windows mute(int port) throws IOException {
        H2TestClient c = H2TestClient.over(tls(port, "h2"), "localhost");
        closing.add(c);
        c.writer.writeClientPreface();
        c.writer.writeSettings(Map.of(Http2Settings.INITIAL_WINDOW_SIZE, 0L));
        c.writer.flush();
        Windows w = new Windows(c);
        w.until(f -> f instanceof Frame.Settings s && !s.ack());
        c.writer.writeSettingsAck();
        c.writer.flush();
        return w;
    }

    private void open(Windows w, int stream) throws IOException {
        w.streams.put(stream, 256L * 1024);
        w.c.headers(stream, connect(w.c, TOKEN), false);
        w.until(f -> f instanceof Frame.Headers h && h.streamId() == stream);
        assertEquals(200, w.answered.get(stream));
    }

    @Test
    void aStalledTunnelLeavesTheConnectionsOtherStreamsTheirWindow() throws Exception {
        HttpServer origin = origin();
        HttpProxyServer relay = relay(options());
        agent(relay, origin, userPort(relay), false);
        Windows w = mute(userPort(relay));
        w.sync();
        assertEquals(FIRST, w.connection);
        // The relay cannot write its preface into the tunnel, so it reads nothing from it.
        open(w, 1);
        TestSupport.eventually("the windows raised", () -> {
            try {
                w.sync();
                return w.streams.get(1) == WINDOW && w.connection == FIRST + WINDOW;
            } catch (IOException e) {
                throw new java.io.UncheckedIOException(e);
            }
        });
        w.send(1, WINDOW);
        w.sync();
        assertEquals(0L, w.streams.get(1), "all the tunnel may hold, none of it given back");
        assertEquals(FIRST, w.connection);
        // A user's POST on the same connection, larger than a stream's window: all of it goes through.
        post(w, 3);
        assertEquals(0L, w.streams.get(1), "still stalled");
    }

    /** A user's POST of three windows on {@code stream}, sent as the relay's windows allow, and its answer. */
    private static void post(Windows w, int stream) throws IOException {
        w.streams.put(stream, 256L * 1024);
        w.c.headers(stream, w.c.request("POST", "/echo"), false);
        w.c.writer.writeWindowUpdate(stream, 4 * WINDOW);
        w.c.writer.writeWindowUpdate(0, 4 * WINDOW);
        int left = 3 * WINDOW;
        while (left > 0) {
            int n = (int) Math.min(left, Math.min(w.connection, w.streams.get(stream)));
            if (n > 0) w.send(stream, n);
            else w.until(f -> f instanceof Frame.WindowUpdate);
            left -= n;
        }
        w.c.data(stream, new byte[0], true);
        while (!w.ended.contains(stream)) w.until(f -> f.streamId() == stream);
        assertEquals(200, w.answered.get(stream));
    }

    /** What the relay gave for a tunnel it keeps back from the data that comes once the tunnel has ended. */
    @Test
    void theConnectionsWindowIsAsBeforeOnceDataCameAfterATunnel() throws Exception {
        HttpServer origin = origin();
        HttpProxyServer relay = relay(options());
        agent(relay, origin, userPort(relay), false);
        Windows w = mute(userPort(relay));
        open(w, 1);
        connectionWindow(w, FIRST + WINDOW);
        w.c.rst(1, ErrorCode.CANCEL);
        TestSupport.eventually("the tunnel over", () -> TunnelProbe.agentStreams(relay) == 0);
        w.sync();
        assertEquals(FIRST + WINDOW, w.connection, "nothing takes window back but data");
        post(w, 3);
        connectionWindow(w, WINDOW);
        post(w, 5);
        connectionWindow(w, WINDOW);
    }

    private static void connectionWindow(Windows w, long expected) {
        TestSupport.eventually("a connection window of " + expected, () -> {
            try {
                w.sync();
                return w.connection == expected;
            } catch (IOException e) {
                throw new java.io.UncheckedIOException(e);
            }
        });
    }

    /** The two ends of a tunnel over HTTP/2: the agent's, and a relay's that the test drives. */
    private record Link(Socket agent, FrameReader reader, FrameWriter writer) {
        /** The next DATA frame, or another that is no answer to the relay's own. */
        Frame next() throws IOException {
            while (true) {
                Frame f = reader.readFrame();
                if (!(f instanceof Frame.WindowUpdate) && !(f instanceof Frame.Settings)) return f;
            }
        }

        /**
         * Reads DATA into {@code all} until it holds {@code n} bytes; then nothing more may come. Asked
         * once the writer is {@code done} with those: what it wrote is before the PING's answer.
         */
        void takes(java.io.ByteArrayOutputStream all, int n, BooleanSupplier done) throws IOException {
            while (all.size() < n) all.write(((Frame.Data) next()).data());
            assertEquals(n, all.size(), "no more than the window");
            TestSupport.eventually("the writer waits, or has ended", done);
            writer.writePing(false, n);
            writer.flush();
            assertTrue(next() instanceof Frame.Ping p && p.ack() && p.opaqueData() == n, "nothing before the PING's answer");
        }
    }

    private Link link(int streamWindow) throws Exception {
        CompletableFuture<SSLSocket> accepted = new CompletableFuture<>();
        int port = fakeRelay(new CopyOnWriteArrayList<>(), accepted::complete);
        SSLSocket tls = tls(port, "h2");
        SSLSocket s = accepted.get(20, TimeUnit.SECONDS);
        s.setSoTimeout(20_000);
        FrameReader reader = new FrameReader(s.getInputStream());
        FrameWriter writer = new FrameWriter(s.getOutputStream());
        CompletableFuture<Socket> agent = CompletableFuture.supplyAsync(() -> {
            try {
                return TunnelProbe.openStream(tls, "nb", TOKEN);
            } catch (IOException e) {
                throw new java.io.UncheckedIOException(e);
            }
        });
        reader.readClientPreface();
        writer.writeSettings(Map.of(Http2Settings.ENABLE_CONNECT_PROTOCOL, 1L,
                Http2Settings.INITIAL_WINDOW_SIZE, (long) streamWindow));
        writer.flush();
        Frame frame;
        do {
            frame = reader.readFrame();
            if (frame == null) throw new EOFException("the agent asked for no tunnel");
        } while (!(frame instanceof Frame.Headers));
        writer.writeHeaders(1, new HpackEncoder().encode(List.of(new HeaderField(":status", "200"))), false);
        writer.flush();
        Link link = new Link(agent.get(20, TimeUnit.SECONDS), reader, writer);
        closing.add(link.agent);
        return link;
    }

    /** Whether {@code writer}, which writes into a tunnel, has nothing under way but the wait for window. */
    private static boolean waitsForWindow(Thread writer) {
        List<String> stack = java.util.Arrays.stream(writer.getStackTrace())
                .filter(f -> f.getClassName().endsWith(".TunnelHttp2")).map(StackTraceElement::getMethodName).toList();
        return stack.size() > 1 && stack.get(0).equals("await") && stack.get(1).equals("awaitWindow");
    }

    /** The agent writes no more than the relay's windows allow, and goes on as soon as either is raised. */
    @ParameterizedTest
    @ValueSource(strings = {"stream", "SETTINGS", "connection"})
    void theAgentWaitsForTheRelaysWindow(String which) throws Exception {
        boolean connection = which.equals("connection");
        Link link = link(connection ? WINDOW : 1000);
        int first = connection ? 65_535 : 1000;
        byte[] sent = new byte[100_000];
        new java.util.Random(1).nextBytes(sent);
        CompletableFuture<Void> writing = new CompletableFuture<>();
        Thread writer = Thread.ofPlatform().daemon().start(() -> {
            try {
                link.agent.getOutputStream().write(sent);
                writing.complete(null);
            } catch (Throwable e) {
                writing.completeExceptionally(e);
            }
        });
        java.io.ByteArrayOutputStream all = new java.io.ByteArrayOutputStream();
        link.takes(all, first, () -> waitsForWindow(writer));
        switch (which) {
            case "stream" -> link.writer.writeWindowUpdate(1, 500);
            case "SETTINGS" -> link.writer.writeSettings(Map.of(Http2Settings.INITIAL_WINDOW_SIZE, 1500L));
            default -> link.writer.writeWindowUpdate(0, 500);
        }
        link.writer.flush();
        link.takes(all, first + 500, () -> waitsForWindow(writer));
        assertFalse(writing.isDone());
        link.writer.writeWindowUpdate(1, WINDOW);
        link.writer.writeWindowUpdate(0, WINDOW);
        link.writer.flush();
        link.takes(all, sent.length, writing::isDone);
        writing.get(20, TimeUnit.SECONDS);
        assertArrayEquals(sent, all.toByteArray());
    }

    /** Its stream's end, once, and a GOAWAY: the relay sees a tunnel that was closed, not a lost connection. */
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void theAgentsCloseEndsItsStreamAndTheConnection(boolean endedBefore) throws Exception {
        Link link = link(1000);
        if (endedBefore) link.agent.shutdownOutput();
        else link.agent.close();
        assertTrue(link.next() instanceof Frame.Data d && d.streamId() == 1 && d.endStream() && d.data().length == 0);
        if (endedBefore) link.agent.close();
        assertTrue(link.next() instanceof Frame.GoAway g && g.error() == ErrorCode.NO_ERROR);
        assertEquals(null, link.next(), "closed");
    }

    /** Trackers hear nothing of the tunnel port's connections, so not of one that is closed for being idle. */
    @Test
    void noTrackerIsToldOfAnIdleConnectionToTheTunnelPort() throws Exception {
        List<String> seen = new CopyOnWriteArrayList<>();
        HttpProxyServer relay = relay(options().tunnelPort(0).keepaliveInterval(Duration.ofMillis(100)), b -> b
                .plusActivityTracker(everything(seen))
                .withIdleConnectionTimeout(Duration.ofMillis(1500)).withRequestHeadTimeout(Duration.ZERO));
        H2TestClient c = h2(TunnelProbe.tunnelPort(relay));
        assertEquals(ErrorCode.NO_ERROR, c.awaitGoAway().error());
        assertTrue(c.closedByServer());
        TestSupport.eventually("the connection over", () -> TunnelProbe.headDeadlines(relay).isEmpty());
        assertEquals(List.of(), seen);
    }

    @Test
    void theWindowGivenForATunnelIsTakenBackAndTheirNumberIsBounded() throws Exception {
        HttpProxyServer relay = relay(options().maxUpgradeAttemptsPerAddress(100));
        Windows w = mute(userPort(relay));
        int id = 1;
        for (int i = 0; i < 5; i++, id += 2) {
            open(w, id);
            int stream = id;
            TestSupport.eventually("raised", () -> {
                try {
                    w.sync();
                    return w.streams.get(stream) == WINDOW;
                } catch (IOException e) {
                    throw new java.io.UncheckedIOException(e);
                }
            });
            assertEquals(FIRST + WINDOW, w.connection, "one tunnel's at a time, whichever it is");
            w.c.rst(id, ErrorCode.CANCEL);
            assertNothingLeft(relay);
        }
        int first = id;
        for (int i = 0; i < 18; i++, id += 2) open(w, id);
        assertEquals(18, TunnelProbe.upgradesInProgress(relay, TestSupport.LOOPBACK), "each waits for its agent's SETTINGS");
        TestSupport.eventually("16 raised, and the others passed over", () -> {
            try {
                w.sync();
                return w.connection == FIRST + 16L * WINDOW && TunnelProbe.widened(relay) == 18;
            } catch (IOException e) {
                throw new java.io.UncheckedIOException(e);
            }
        });
        w.sync();
        assertEquals(FIRST + 16L * WINDOW, w.connection);
        assertEquals(16, w.streams.entrySet().stream().filter(e -> e.getKey() >= first && e.getValue() == WINDOW).count());
        assertEquals(2, w.streams.entrySet().stream().filter(e -> e.getKey() >= first && e.getValue() == WINDOW / 4).count());
    }

    @Test
    void noWindowIsRaisedForAnAgentThatIsRefused() throws Exception {
        HttpProxyServer relay = relay(options());
        Windows w = mute(userPort(relay));
        w.sync();
        w.streams.put(1, 0L);
        w.c.headers(1, connect(w.c, "wrong-t0ken"), false);
        while (!w.ended.contains(1)) w.until(f -> f.streamId() == 1);
        w.sync();
        assertEquals(401, w.answered.get(1));
        assertEquals(FIRST, w.connection);
        assertEquals(0L, w.streams.get(1));
    }

    // ---- the connection's life and the relay's stop ----------------------------------------------------

    @Test
    void aTunnelOutlivesItsConnectionsLifetime() throws Exception {
        HttpProxyServer relay = relay(options(), b -> b.withDrainTimeout(Duration.ofMinutes(10)));
        H2TestClient c = h2(userPort(relay));
        c.headers(1, connect(c, TOKEN), false);
        assertEquals(200, status(c, 1));
        TunnelProbe.endLifetimes(relay);
        assertEquals(ErrorCode.NO_ERROR.code(), c.awaitGoAway().errorCode());
        TunnelProbe.endDrainTimeouts(relay);
        c.ping(5);
        c.awaitFrame(f -> f instanceof Frame.Ping p && p.ack());
        assertEquals(1, TunnelProbe.counts(relay, "nb").stream().mapToInt(Integer::intValue).sum(), "the tunnel goes on");
        c.data(1, new byte[0], true);
        assertTrue(c.closedByServer(), "and once it has ended, the connection closes");
        assertNothingLeft(relay);
    }

    @Test
    void theDrainTimeoutCutsUsersNotTheTunnel() throws Exception {
        HttpProxyServer relay = relay(options(), b -> b.withDrainTimeout(Duration.ofMinutes(10)));
        TunnelTestAgent a = new TunnelTestAgent("a", -1);
        closing.add(a);
        Socket up = tls(userPort(relay), "http/1.1");
        TestSupport.write(up.getOutputStream(), new String(TunnelProbe.upgradeRequest("localhost", "nb", TOKEN),
                StandardCharsets.US_ASCII));
        TestSupport.readUntil(up.getInputStream(), "\r\n\r\n");
        up.setSoTimeout(0);
        a.serve(up);
        TestSupport.eventually("a", () -> TunnelProbe.agents(relay, "nb") == 1);
        H2TestClient c = h2(userPort(relay));
        c.headers(1, connect(c, TOKEN), false);
        assertEquals(200, status(c, 1));
        c.get(3, "/hold");
        TestSupport.eventually("the user's request at its agent", () -> a.held() == 1);
        TunnelProbe.endLifetimes(relay);
        c.awaitGoAway();
        TunnelProbe.endDrainTimeouts(relay);
        assertEquals(ErrorCode.CANCEL, c.awaitReset(3).error(), "the user's request ends with the drain");
        c.ping(5);
        c.awaitFrame(f -> f instanceof Frame.Ping p && p.ack());
        c.rst(1, ErrorCode.CANCEL);
        assertTrue(c.closedByServer());
        a.release();
    }

    @Test
    void anUpgradeWhoseConnectionWasClosedMeanwhileIsNotAccepted() throws Exception {
        CountDownLatch until = authenticating = new CountDownLatch(1);
        HttpProxyServer relay = relay(options(), b -> b.withDrainTimeout(Duration.ofMinutes(10)));
        Socket s = tls(userPort(relay), "http/1.1");
        s.getOutputStream().write(TunnelProbe.upgradeRequest("localhost", "nb", TOKEN));
        s.getOutputStream().flush();
        TestSupport.eventually("being authenticated", () -> waiting.get() == 1);
        TunnelProbe.endLifetimes(relay);
        TunnelProbe.endDrainTimeouts(relay);
        until.countDown();
        assertEquals("", new String(s.getInputStream().readAllBytes(), StandardCharsets.US_ASCII), "no 101");
        assertNothingLeft(relay);
    }

    /**
     * A stream that asks to be a tunnel just as the drain timeout has decided to end it is none, with or without
     * another tunnel on the connection, which goes on for that one only.
     */
    @org.junit.jupiter.params.ParameterizedTest
    @org.junit.jupiter.params.provider.ValueSource(booleans = {false, true})
    void aStreamThatADrainEndsBecomesNoTunnel(boolean another) throws Exception {
        HttpProxyServer relay = relay(options());
        H2TestClient c = h2(userPort(relay));
        if (another) {
            c.headers(1, connect(c, TOKEN), false);
            assertEquals(200, status(c, 1));
            c.data(1, settings(), false);
            TestSupport.eventually("listed", () -> TunnelProbe.agents(relay, "nb") == 1);
        }
        CountDownLatch until = authenticating = new CountDownLatch(1);
        closing.add(until::countDown);
        c.headers(3, connect(c, TOKEN), false);
        TestSupport.eventually("being authenticated", () -> waiting.get() == 1);
        try (AutoCloseable hook = TunnelProbe.claimsAmidADrain(until::countDown,
                () -> TestSupport.eventually("refused, and gone", () -> TunnelProbe.openStreams(relay) == (another ? 1 : 0)))) {
            TunnelProbe.endDrainTimeouts(relay);
        }
        Frame answer = c.awaitFrame(f -> f instanceof Frame.RstStream r && r.streamId() == 3
                || f instanceof Frame.Headers h && h.streamId() == 3);
        assertTrue(answer instanceof Frame.RstStream r && r.error() == ErrorCode.CANCEL, answer.toString());
        if (another) {
            assertEquals(1, TunnelProbe.agents(relay, "nb"));
            c.rst(1, ErrorCode.CANCEL);
        }
        // Until the connection ends: the stream is reset once.
        assertThrows(IOException.class, () -> c.awaitFrame(f -> f instanceof Frame.RstStream r && r.streamId() == 3), "reset twice");
        assertTrue(c.closedByServer(), "goes on");
        assertNothingLeft(relay);
    }

    @Test
    void aStopSendsEachTunnelItsGoAwayBeforeTheConnectionCloses() throws Exception {
        for (boolean graceful : new boolean[] {false, true}) {
            HttpProxyServer relay = relay(options().tunnelPort(0), b -> b.withDrainTime(Duration.ofMinutes(5)));
            TunnelTestAgent user = streamAgent(relay, userPort(relay), "user");
            TunnelTestAgent port = streamAgent(relay, TunnelProbe.tunnelPort(relay), "port");
            assertEquals(2, TunnelProbe.streamTunnels(relay));
            user.settle();
            port.settle();
            CompletableFuture<Void> stopped = CompletableFuture.runAsync(graceful ? relay::stop : relay::abort);
            // (A graceful stop does not wait out the drain time for connections that carry tunnels only.)
            stopped.get(60, TimeUnit.SECONDS);
            TestSupport.eventually("closed", () -> user.closed() && port.closed());
            assertEquals(List.of(1, 1), List.of(user.goAways(), port.goAways()), graceful ? "graceful" : "abort");
        }
    }

    /** An agent whose tunnel, a stream of the user listener's, is listed and has no window left. */
    private H2TestClient muteAgent(HttpProxyServer relay) throws IOException {
        // Room for the relay's preface into the tunnel, and for nothing after.
        H2TestClient c = H2TestClient.over(tls(userPort(relay), "h2"), "localhost");
        closing.add(c);
        c.writer.writeClientPreface();
        c.writer.writeSettings(Map.of(Http2Settings.INITIAL_WINDOW_SIZE, 0L));
        c.writer.flush();
        c.awaitFrame(f -> f instanceof Frame.Settings s && !s.ack());
        c.writer.writeSettingsAck(); // (or the relay closes the connection after its settingsAckTimeout)
        c.headers(1, connect(c, TOKEN), false);
        assertEquals(200, status(c, 1));
        c.data(1, settings(), false);
        // Given a byte at a time until the tunnel is listed: its window is then used up.
        TestSupport.eventually("listed", () -> {
            if (TunnelProbe.agents(relay, "nb") == 1) return true;
            try {
                c.writer.writeWindowUpdate(1, 1);
                c.writer.flush();
            } catch (IOException e) {
                throw new java.io.UncheckedIOException(e);
            }
            return false;
        });
        return c;
    }

    @Test
    void anAgentThatTakesNoBytesDoesNotHoldAStop() throws Exception {
        HttpProxyServer relay = relay(options());
        H2TestClient c = muteAgent(relay);
        CompletableFuture.runAsync(relay::abort).get(30, TimeUnit.SECONDS);
        assertTrue(c.closedByServer());
    }

    @Test
    void aClientThatStoppedReadingDoesNotHoldAStop() throws Exception {
        HttpServer endless = TestSupport.origin(exchange -> {
            exchange.sendResponseHeaders(200, 0);
            byte[] some = new byte[65_536];
            try (var out = exchange.getResponseBody()) {
                while (true) out.write(some);
            }
        });
        closing.add(() -> endless.stop(0));
        HttpProxyServer relay = relay(options(), b -> b.withDrainTime(Duration.ofSeconds(1))
                .withIdleConnectionTimeout(Duration.ofMinutes(10)));
        agent(relay, endless, userPort(relay), false);
        CountDownLatch until = authenticating = new CountDownLatch(1);
        H2TestClient c = h2(userPort(relay));
        c.headers(1, connect(c, TOKEN), false);
        TestSupport.eventually("being authenticated", () -> waiting.get() == 1);
        // All the window there is, and then nothing read: the relay's write on the connection waits.
        c.get(3, "/endless");
        c.writer.writeWindowUpdate(0, Integer.MAX_VALUE - 65_535);
        c.writer.writeWindowUpdate(3, Integer.MAX_VALUE - 65_535);
        c.writer.flush();
        TestSupport.eventually("the relay's write stalled", () -> TunnelProbe.writeStalled(relay));
        try {
            CompletableFuture.runAsync(relay::stop).get(30, TimeUnit.SECONDS);
        } finally {
            until.countDown();
        }
    }

    @Test
    void anAgentOnTheTunnelPortThatStoppedReadingDoesNotHoldAStop() throws Exception {
        for (boolean graceful : new boolean[] {false, true}) {
            HttpProxyServer relay = relay(options().tunnelPort(0), b -> b.withDrainTime(Duration.ofSeconds(1))
                    .withIdleConnectionTimeout(Duration.ofMinutes(10)));
            H2TestClient c = h2(TunnelProbe.tunnelPort(relay));
            c.headers(1, connect(c, TOKEN), false);
            assertEquals(200, status(c, 1));
            // All the window there is, in the tunnel and under it.
            java.io.ByteArrayOutputStream inner = new java.io.ByteArrayOutputStream();
            FrameWriter writer = new FrameWriter(inner);
            writer.writeSettings(Map.of(Http2Settings.INITIAL_WINDOW_SIZE, (long) Integer.MAX_VALUE));
            writer.writeWindowUpdate(0, Integer.MAX_VALUE - 65_535);
            c.data(1, inner.toByteArray(), false);
            c.writer.writeWindowUpdate(0, Integer.MAX_VALUE - 65_535);
            c.writer.writeWindowUpdate(1, Integer.MAX_VALUE - 65_535);
            c.writer.flush();
            TestSupport.eventually("listed", () -> TunnelProbe.agents(relay, "nb") == 1);
            HttpClient user = user();
            closing.add(user::shutdownNow);
            user.sendAsync(java.net.http.HttpRequest.newBuilder(URI.create("https://localhost:" + userPort(relay) + "/x"))
                    .POST(java.net.http.HttpRequest.BodyPublishers.ofInputStream(() -> new java.io.InputStream() {
                        @Override
                        public int read() {
                            return 1;
                        }

                        @Override
                        public int read(byte[] b, int off, int len) {
                            return len;
                        }
                    })).build(), java.net.http.HttpResponse.BodyHandlers.discarding());
            TestSupport.eventually("the relay's write stalled", () -> TunnelProbe.writeStalled(relay));
            CompletableFuture.runAsync(graceful ? relay::stop : relay::abort).get(30, TimeUnit.SECONDS);
        }
    }

    @Test
    void whoeverClosesTheTunnelsOnStreamsWaitsForAllOfThemUpToOneDeadline() throws Exception {
        HttpProxyServer relay = relay(options());
        H2TestClient c = muteAgent(relay);
        TunnelProbe.closeCarriedWithin(relay, Duration.ofMinutes(10));
        Thread first = Thread.ofPlatform().daemon().start(() -> TunnelProbe.closeCarried(relay));
        TestSupport.eventually("its GOAWAY waiting for window", () -> TunnelProbe.closing(relay, "nb"));
        Thread second = Thread.ofPlatform().daemon().start(() -> TunnelProbe.closeCarried(relay));
        TestSupport.eventually("the second waiting, or done", () -> switch (second.getState()) {
            case WAITING, TIMED_WAITING, TERMINATED -> true;
            default -> false;
        });
        // (A lock on the way may be waited for too, but no longer than this.)
        c.ping(1);
        c.awaitFrame(f -> f instanceof Frame.Ping p && p.ack());
        assertTrue(second.isAlive(), "the first still writes the GOAWAY");
        c.writer.writeWindowUpdate(1, 1000);
        c.writer.flush();
        first.join(20_000);
        second.join(20_000);
        assertFalse(first.isAlive() || second.isAlive());

        HttpProxyServer late = relay(options());
        muteAgent(late);
        TunnelProbe.closeCarriedWithin(late, Duration.ofMillis(1));
        TunnelProbe.closeCarried(late);
        TunnelProbe.closeCarriedWithin(late, Duration.ofMinutes(10));
        CompletableFuture.runAsync(() -> TunnelProbe.closeCarried(late)).get(20, TimeUnit.SECONDS);
        // (Its thread may begin the GOAWAY only now; it cannot end it, so the deadline ended the wait.)
        TestSupport.eventually("its GOAWAY waiting still", () -> TunnelProbe.closing(late, "nb"));
    }

    @Test
    void anInterruptedCallerWaitsForTheTunnelsOnStreamsToo() throws Exception {
        HttpProxyServer relay = relay(options());
        H2TestClient c = muteAgent(relay);
        TunnelProbe.closeCarriedWithin(relay, Duration.ofMinutes(10));
        AtomicBoolean interruptedAfter = new AtomicBoolean();
        Thread caller = Thread.ofPlatform().daemon().start(() -> {
            Thread.currentThread().interrupt();
            TunnelProbe.closeCarried(relay);
            interruptedAfter.set(Thread.currentThread().isInterrupted());
        });
        TestSupport.eventually("its GOAWAY waiting for window", () -> TunnelProbe.closing(relay, "nb"));
        // (Waiting, its interruption noted: the flag is set while it has not been.)
        TestSupport.eventually("the caller waiting, or done", () -> !caller.isAlive()
                || caller.getState() == Thread.State.TIMED_WAITING && !caller.isInterrupted());
        assertTrue(caller.isAlive(), "the GOAWAY is not written yet");
        c.writer.writeWindowUpdate(1, 1000);
        c.writer.flush();
        caller.join(20_000);
        assertFalse(caller.isAlive());
        assertTrue(interruptedAfter.get());
    }

    @Test
    void aStreamAuthenticatedPastItsConnectionsEndStillCounts() throws Exception {
        CountDownLatch until = authenticating = new CountDownLatch(1);
        HttpProxyServer relay = relay(options().tunnelPort(0));
        H2TestClient c = h2(TunnelProbe.tunnelPort(relay));
        c.headers(1, connect(c, TOKEN), false);
        TestSupport.eventually("being authenticated", () -> waiting.get() == 1);
        c.close();
        TestSupport.eventually("the connection given up", () -> TunnelProbe.headDeadlines(relay).isEmpty());
        assertEquals(1, TunnelProbe.upgradesInProgress(relay, TestSupport.LOOPBACK), "its authenticator is still asked");
        h2(TunnelProbe.tunnelPort(relay)).close(); // (Its thread ends meanwhile, and gives nothing back.)
        TestSupport.eventually("the other's end", () -> TunnelProbe.headDeadlines(relay).isEmpty());
        assertEquals(1, TunnelProbe.upgradesInProgress(relay, TestSupport.LOOPBACK), "and once its thread has ended");
        until.countDown();
        assertNothingLeft(relay);
    }

    /** What a tunnel's listing waits for right after it, in the relay's log. */
    private void listingWaitsFor(CountDownLatch listed, CountDownLatch until) {
        Logger logger = Logger.getLogger("org.microproxy.impl.TunnelListener");
        Handler handler = new Handler() {
            @Override
            public void publish(LogRecord record) {
                if (!new SimpleFormatter().formatMessage(record).contains(" tunnel for backend nb from ")) return;
                listed.countDown();
                try {
                    TestSupport.await(until, 60, TimeUnit.SECONDS);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
            }

            @Override
            public void flush() {}

            @Override
            public void close() {}
        };
        java.util.logging.Level level = logger.getLevel();
        logger.setLevel(java.util.logging.Level.INFO);
        logger.addHandler(handler);
        closing.add(() -> logger.setLevel(level));
        closing.add(() -> logger.removeHandler(handler));
        closing.add(until::countDown);
    }

    @Test
    void aStopRightAfterATunnelWasListedSendsItsGoAwayToo() throws Exception {
        CountDownLatch listed = new CountDownLatch(1);
        CountDownLatch until = new CountDownLatch(1);
        HttpProxyServer relay = relay(options().tunnelPort(0), b -> b.withDrainTime(Duration.ofMinutes(5)));
        listingWaitsFor(listed, until);
        TunnelTestAgent a = streamAgent(relay, TunnelProbe.tunnelPort(relay), "a");
        a.settle();
        assertTrue(listed.await(20, TimeUnit.SECONDS));
        CompletableFuture<Void> stopped = CompletableFuture.runAsync(relay::stop);
        TestSupport.eventually("closed", a::closed);
        assertEquals(1, a.goAways());
        until.countDown();
        stopped.get(60, TimeUnit.SECONDS);
    }

    @Test
    void aStopClosesATunnelPortConnectionOnceItHasNoTunnelNorOneAccepted() throws Exception {
        CountDownLatch asked = new CountDownLatch(1);
        CountDownLatch until = new CountDownLatch(1);
        closing.add(until::countDown);
        HttpServer slow = TestSupport.origin(exchange -> {
            asked.countDown();
            try {
                TestSupport.await(until, 60, TimeUnit.SECONDS);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            exchange.sendResponseHeaders(200, -1);
            exchange.close();
        });
        closing.add(() -> slow.stop(0));
        // (No head timeout, which would close the connections too; a user's request keeps the relay draining.)
        HttpProxyServer relay = relay(options().tunnelPort(0), b -> b.withDrainTime(Duration.ofMinutes(5))
                .withRequestHeadTimeout(Duration.ZERO));
        agent(relay, slow, userPort(relay), false);
        H2TestClient user = h2(userPort(relay));
        user.get(1, "/slow");
        assertTrue(asked.await(20, TimeUnit.SECONDS));
        H2TestClient accepted = h2(TunnelProbe.tunnelPort(relay));
        accepted.headers(1, connect(accepted, TOKEN), false);
        assertEquals(200, status(accepted, 1));
        H2TestClient listed = h2(TunnelProbe.tunnelPort(relay));
        listed.headers(1, connect(listed, TOKEN), false);
        assertEquals(200, status(listed, 1));
        listed.data(1, settings(), false);
        TestSupport.eventually("listed", () -> TunnelProbe.agents(relay, "nb") == 2);
        H2TestClient idle = h2(TunnelProbe.tunnelPort(relay));
        CompletableFuture<Void> stopped = CompletableFuture.runAsync(relay::stop);
        assertTrue(idle.closedByServer(), "one without a tunnel");
        assertTrue(accepted.closedByServer(), "one whose agent's SETTINGS were awaited");
        listed.ping(1);
        listed.awaitFrame(f -> f instanceof Frame.Ping p && p.ack());
        listed.rst(1, ErrorCode.CANCEL);
        assertTrue(listed.closedByServer(), "one whose last tunnel ended");
        assertFalse(stopped.isDone(), "the user's request goes on");
        until.countDown();
        assertEquals(200, user.response(1).status());
        user.close();
        stopped.get(60, TimeUnit.SECONDS);
    }

    @Test
    void aHeadDeadlineCancelledTooLateEndsNothing() throws Exception {
        HttpProxyServer relay = relay(options().tunnelPort(0), b -> b.withRequestHeadTimeout(Duration.ofMinutes(10)));
        H2TestClient c = h2(TunnelProbe.tunnelPort(relay));
        c.headers(1, connect(c, TOKEN), false);
        assertEquals(200, status(c, 1));
        c.rst(1, ErrorCode.CANCEL); // (accepted, never listed)
        TestSupport.eventually("timed again", () -> TunnelProbe.headDeadlines(relay).equals(List.of(true)));
        TunnelProbe.cancelledHeadTimeout(relay);
        c.ping(1);
        c.awaitFrame(f -> f instanceof Frame.Ping p && p.ack());
        TunnelProbe.headTimeout(relay);
        assertTrue(c.closedByServer());
    }
}

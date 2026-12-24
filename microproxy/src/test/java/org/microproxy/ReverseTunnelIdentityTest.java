package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.mahmoudimus.http2.HeaderField;
import java.io.BufferedInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.Socket;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.function.UnaryOperator;
import javax.net.ssl.SSLContext;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.microproxy.extras.AccessLogFormat;
import org.microproxy.http.HttpObject;
import org.microproxy.http.HttpRequest;
import org.microproxy.http.HttpResponse;
import org.microproxy.impl.TunnelProbe;
import org.microproxy.tls.CertificateAuthority;

/**
 * Who a reverse tunnel's request is from, end to end: a relay, a real agent of backend {@code nb}
 * ({@code withAgent}) and a raw HTTP/1.1 origin that records every field and trailer it gets. A
 * user never sets {@code MicroProxy-User} (in any case or spelling, once or twice, as a field or a
 * trailer, over HTTP/1.1 or HTTP/2); the relay sets it to the user it authenticated, and the
 * origin gets it only from an agent with {@link AgentOptions#forwardUser()}. Both sides' access
 * logs name the backend and the agent ({@code %MP_TUNNEL_BACKEND%}, {@code %MP_TUNNEL_AGENT%}).
 */
class ReverseTunnelIdentityTest {

    private static final CertificateAuthority CA = CertificateAuthority.generate("identity-test-ca");
    private static final SSLContext TUNNEL_TLS = CA.serverContext("localhost");
    private static final TunnelTokens TOKENS = TunnelTokens.parse("nb=nb-t0ken,idle=idle-t0ken", "test");
    private static final AccessLogFormat TUNNEL_FIELDS = AccessLogFormat.envoy("%MP_TUNNEL_BACKEND% %MP_TUNNEL_AGENT%");

    /** Accepts {@code Authorization: Bearer <user>} as {@code <user>}; refuses requests without one. */
    private static final ProxyAuthenticator BEARER_USERS = new ProxyAuthenticator() {
        @Override
        public boolean authenticate(String userName, String password) {
            return false;
        }

        @Override
        public AuthResult authenticate(HttpRequest request, FlowContext flow) {
            String value = request.headers().get("Authorization");
            if (value == null || !value.startsWith("Bearer ")) return AuthResult.reject();
            return AuthResult.accept(value.substring("Bearer ".length()));
        }

        @Override
        public boolean authenticateEveryRequest() {
            return true;
        }
    };

    private final List<AutoCloseable> closing = new CopyOnWriteArrayList<>();
    private final RecordedFlows relayFlows = new RecordedFlows();
    private final RecordedFlows agentFlows = new RecordedFlows();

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

    // ---- the origin -----------------------------------------------------------------------------

    /** A request as the origin got it: its target, fields and trailers in order, and its body. */
    record Seen(String target, List<Map.Entry<String, String>> fields, List<Map.Entry<String, String>> trailers,
            String body) {

        /** The values of every field a backend may read as {@code name}: any case, {@code _} for {@code -}. */
        List<String> field(String name) {
            return values(fields, name);
        }

        List<String> trailer(String name) {
            return values(trailers, name);
        }

        private static List<String> values(List<Map.Entry<String, String>> list, String name) {
            return list.stream().filter(e -> e.getKey().replace('_', '-').equalsIgnoreCase(name))
                    .map(Map.Entry::getValue).toList();
        }
    }

    /** An HTTP/1.1 origin that records each request ({@link Seen}) and answers {@code 200 ok}. */
    private static final class Origin {
        final BlockingQueue<Seen> seen = new LinkedBlockingQueue<>();
        final TestSupport.RawServer server = TestSupport.rawServer(this::serve);

        Seen next() throws InterruptedException {
            Seen s = seen.poll(20, TimeUnit.SECONDS);
            if (s == null) throw new AssertionError("the origin got no request");
            return s;
        }

        private void serve(Socket socket) throws IOException {
            InputStream in = new BufferedInputStream(socket.getInputStream());
            while (true) {
                String requestLine = line(in);
                if (requestLine == null || requestLine.isEmpty()) return;
                List<Map.Entry<String, String>> fields = fields(in);
                String length = null;
                boolean chunked = false;
                for (Map.Entry<String, String> f : fields) {
                    if (f.getKey().equalsIgnoreCase("Content-Length")) length = f.getValue();
                    if (f.getKey().equalsIgnoreCase("Transfer-Encoding") && f.getValue().equalsIgnoreCase("chunked")) {
                        chunked = true;
                    }
                }
                ByteArrayOutputStream body = new ByteArrayOutputStream();
                List<Map.Entry<String, String>> trailers = List.of();
                if (chunked) {
                    while (true) {
                        String size = line(in);
                        int n = Integer.parseInt(size.split(";")[0].strip(), 16);
                        if (n == 0) break;
                        body.write(in.readNBytes(n));
                        line(in);
                    }
                    trailers = fields(in);
                } else if (length != null) {
                    body.write(in.readNBytes(Integer.parseInt(length)));
                }
                seen.add(new Seen(requestLine.split(" ")[1], fields, trailers, body.toString(StandardCharsets.UTF_8)));
                TestSupport.write(socket.getOutputStream(), "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
            }
        }

        private static List<Map.Entry<String, String>> fields(InputStream in) throws IOException {
            List<Map.Entry<String, String>> fields = new ArrayList<>();
            for (String l = line(in); l != null && !l.isEmpty(); l = line(in)) {
                int colon = l.indexOf(':');
                fields.add(Map.entry(l.substring(0, colon), l.substring(colon + 1).strip()));
            }
            return fields;
        }

        private static String line(InputStream in) throws IOException {
            ByteArrayOutputStream buf = new ByteArrayOutputStream();
            int b;
            while ((b = in.read()) >= 0) {
                if (b == '\n') break;
                if (b != '\r') buf.write(b);
            }
            return b < 0 && buf.size() == 0 ? null : buf.toString(StandardCharsets.ISO_8859_1);
        }
    }

    // ---- the relay and the agent ----------------------------------------------------------------

    private Origin origin() {
        Origin origin = new Origin();
        closing.add(origin.server);
        return origin;
    }

    private HttpProxyServer relay(ProxyAuthenticator authenticator, HttpFiltersSource filters) {
        SslContextSource tls = () -> TUNNEL_TLS;
        HttpProxyServerBootstrap b = TestBootstrap.bootstrap().withPort(0).withHttp2Cleartext(true)
                .withRelay(RelayOptions.builder().authenticator(TOKENS).tunnelPort(0).tls(tls)
                        .route(RelayOptions.Route.hostSuffix(".relay.test")).build())
                .plusActivityTracker(relayFlows);
        if (authenticator != null) b.withProxyAuthenticator(authenticator);
        if (filters != null) b.withFiltersSource(filters);
        HttpProxyServer relay = b.start();
        closing.add(relay::abort);
        return relay;
    }

    /** A real agent of {@code nb} in front of {@code origin}, its options changed by {@code options}; its tunnel is up on return. */
    private HttpProxyServer agent(HttpProxyServer relay, Origin origin, UnaryOperator<AgentOptions.Builder> options) {
        AgentOptions.Builder b = AgentOptions.builder()
                .relay(URI.create("https://localhost:" + TunnelProbe.tunnelPort(relay)))
                .backend("nb")
                .target(ReverseProxyMode.parse("http://127.0.0.1:" + origin.server.port()))
                .token(() -> "nb-t0ken")
                .trust(CA.clientContext())
                .connections(1)
                .backoff(RetryBackoff.fixed(Duration.ofMillis(50)));
        HttpProxyServer agent = TestBootstrap.bootstrap().withAgent(options.apply(b).build())
                .plusActivityTracker(agentFlows).start();
        closing.add(agent::abort);
        TestSupport.eventually("the tunnel of nb", () -> TunnelProbe.hasAgents(relay, "nb"));
        return agent;
    }

    /** Sends {@code head} (a request line and fields, without the final blank line) to the relay; returns the status. */
    private static int send(HttpProxyServer relay, String head) throws IOException {
        try (Socket s = new Socket(TestSupport.LOOPBACK, relay.getListenAddress().getPort())) {
            s.setSoTimeout(20_000);
            TestSupport.write(s.getOutputStream(), head + "\r\n");
            String response = TestSupport.readUntil(s.getInputStream(), "\r\n\r\n");
            if (response.isEmpty()) throw new IOException("the relay closed the connection without a response");
            return Integer.parseInt(response.split(" ")[1]);
        }
    }

    private static String get(String path, String... fields) {
        StringBuilder head = new StringBuilder("GET " + path + " HTTP/1.1\r\nHost: nb.relay.test\r\n");
        for (String f : fields) head.append(f).append("\r\n");
        return head.toString();
    }

    private static String tunnelFields(RecordedFlows flows, String path) {
        // (An HTTP/2 request's URI is absolute: the agent's records end with the path.)
        FlowRecord record = flows.await("the record of " + path, r -> r.request() != null
                && r.request().uri().endsWith(path));
        return TUNNEL_FIELDS.format(record).strip();
    }

    // ---- tests ----------------------------------------------------------------------------------

    @Test
    void aSpoofedUserFieldNeverReachesTheOriginEvenWithForwardUser() throws Exception {
        Origin origin = origin();
        HttpProxyServer relay = relay(null, null);
        agent(relay, origin, b -> b.forwardUser(true));
        assertEquals(200, send(relay, get("/one", "MicroProxy-User: admin")));
        assertEquals(200, send(relay, get("/lower", "microproxy-user: admin")));
        assertEquals(200, send(relay, get("/twice", "MicroProxy-User: admin", "MICROPROXY-USER: root")));
        assertEquals(200, send(relay, get("/underscore", "MicroProxy_User: admin")));
        for (String path : List.of("/one", "/lower", "/twice", "/underscore")) {
            Seen seen = origin.next();
            assertEquals(path, seen.target());
            assertEquals(List.of(), seen.field("MicroProxy-User"), path + ": " + seen.fields());
        }
    }

    /** A user's Connection field removes neither the user the relay names nor what a filter adds. */
    @Test
    void aConnectionTokenRemovesNothingTheRelayAdds() throws Exception {
        Origin origin = origin();
        HttpProxyServer relay = relay(BEARER_USERS, onRequest((request, flow) -> request.headers().set("X-Role", "guest")));
        agent(relay, origin, b -> b.forwardUser(true));
        assertEquals(200, send(relay, get("/named", "Authorization: Bearer alice", "Connection: MicroProxy-User, X-Role, X-Own",
                "MicroProxy-User: admin", "X-Role: admin", "X-Own: 1")));
        Seen seen = origin.next();
        assertEquals(List.of("alice"), seen.field("MicroProxy-User"), String.valueOf(seen.fields()));
        assertEquals(List.of("guest"), seen.field("X-Role"));
        assertEquals(List.of(), seen.field("X-Own"));
    }

    @Test
    void theAuthenticatedUserReachesTheOriginOnlyWithForwardUser() throws Exception {
        Origin origin = origin();
        HttpProxyServer relay = relay(BEARER_USERS, null);
        HttpProxyServer quiet = agent(relay, origin, b -> b);
        assertEquals(407, send(relay, get("/anonymous")), "the relay authenticates its users");
        assertEquals(200, send(relay, get("/quiet", "Authorization: Bearer alice", "MicroProxy-User: admin")));
        Seen kept = origin.next();
        assertEquals("/quiet", kept.target());
        assertEquals(List.of(), kept.field("MicroProxy-User"), "the agent removes it by default: " + kept.fields());
        assertEquals(List.of("Bearer alice"), kept.field("Authorization"), "kept without stripAuthorization");

        quiet.abort();
        TestSupport.eventually("nb's first agent gone", () -> !TunnelProbe.hasAgents(relay, "nb"));
        agent(relay, origin, b -> b.forwardUser(true));
        assertEquals(200, send(relay, get("/loud", "Authorization: Bearer alice", "MicroProxy-User: admin",
                "microproxy_user: root")));
        Seen forwarded = origin.next();
        assertEquals("/loud", forwarded.target());
        assertEquals(List.of("alice"), forwarded.field("MicroProxy-User"), String.valueOf(forwarded.fields()));
    }

    @Test
    void aFilterSetUserGoesOnButAFilterSetFieldDoesNot() throws Exception {
        // Without an authenticator, ClientDetails' user (which a filter may set) is the user; a
        // field a filter sets itself is replaced.
        HttpFiltersSource filters = new HttpFiltersSourceAdapter() {
            @Override
            public HttpFilters filterRequest(HttpRequest originalRequest, FlowContext flow) {
                return new HttpFiltersAdapter(originalRequest) {
                    @Override
                    public HttpResponse clientToProxyRequest(HttpObject httpObject) {
                        if (httpObject instanceof HttpRequest request) {
                            assertFalse(request.headers().contains("MicroProxy-User"), "filters never see the user's field");
                            if (request.uri().endsWith("/named")) flow.getClientDetails().setUserName("carol");
                            request.headers().set("MicroProxy-User", "mallory");
                        }
                        return null;
                    }
                };
            }
        };
        Origin origin = origin();
        HttpProxyServer relay = relay(null, filters);
        agent(relay, origin, b -> b.forwardUser(true));
        assertEquals(200, send(relay, get("/named", "MicroProxy-User: admin")));
        assertEquals(List.of("carol"), origin.next().field("MicroProxy-User"));
        assertEquals(200, send(relay, get("/anonymous", "MicroProxy-User: admin")));
        assertEquals(List.of(), origin.next().field("MicroProxy-User"));
    }

    /** Filters that run {@code hook} on each request's {@code clientToProxyRequest}, with its flow. */
    private static HttpFiltersSource onRequest(java.util.function.BiConsumer<HttpRequest, FlowContext> hook) {
        return new HttpFiltersSourceAdapter() {
            @Override
            public HttpFilters filterRequest(HttpRequest originalRequest, FlowContext flow) {
                return new HttpFiltersAdapter(originalRequest) {
                    @Override
                    public HttpResponse clientToProxyRequest(HttpObject httpObject) {
                        if (httpObject instanceof HttpRequest request) hook.accept(request, flow);
                        return null;
                    }
                };
            }
        };
    }

    @Test
    void aFilterSetUserIsThatRequestsAloneOnAKeepAliveConnection() throws Exception {
        // ClientDetails are the connection's: carol, set by a filter for /named, must not go on
        // with the next request on the same connection, which no filter named.
        Origin origin = origin();
        HttpProxyServer relay = relay(null, onRequest((request, flow) -> {
            if (request.uri().endsWith("/named")) flow.getClientDetails().setUserName("carol");
        }));
        agent(relay, origin, b -> b.forwardUser(true));
        try (Socket s = new Socket(TestSupport.LOOPBACK, relay.getListenAddress().getPort())) {
            s.setSoTimeout(20_000);
            for (String path : List.of("/named", "/anonymous", "/named", "/anonymous")) {
                TestSupport.write(s.getOutputStream(), get(path) + "\r\n");
                String response = TestSupport.readUntil(s.getInputStream(), "\r\n\r\nok");
                assertTrue(response.startsWith("HTTP/1.1 200 "), path + ": " + response);
            }
        }
        for (String path : List.of("/named", "/anonymous", "/named", "/anonymous")) {
            Seen seen = origin.next();
            assertEquals(path, seen.target());
            assertEquals(path.equals("/named") ? List.of("carol") : List.of(), seen.field("MicroProxy-User"), path);
        }
    }

    @Test
    void aFilterSetUserIsThatStreamsAlone() throws Exception {
        // /anonymous's filter waits until /named's, on another stream of the same connection, has
        // set carol: /anonymous still goes without a user.
        CountDownLatch carolSet = new CountDownLatch(1);
        Origin origin = origin();
        HttpProxyServer relay = relay(null, onRequest((request, flow) -> {
            if (request.uri().endsWith("/named")) {
                flow.getClientDetails().setUserName("carol");
                carolSet.countDown();
            } else {
                try {
                    assertTrue(carolSet.await(20, TimeUnit.SECONDS));
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
            }
        }));
        agent(relay, origin, b -> b.forwardUser(true));
        try (H2TestClient h2 = H2TestClient.cleartext(relay.getListenAddress(), "nb.relay.test").handshake()) {
            h2.get(1, "/anonymous");
            h2.get(3, "/named");
            assertEquals(200, h2.response(3).status());
            assertEquals(200, h2.response(1).status());
        }
        Map<String, List<String>> users = new java.util.TreeMap<>();
        for (int i = 0; i < 2; i++) {
            Seen seen = origin.next();
            users.put(seen.target(), seen.field("MicroProxy-User"));
        }
        assertEquals(Map.of("/anonymous", List.of(), "/named", List.of("carol")), users);
    }

    @Test
    void aProxyToServerRequestFilterCannotSetTheField() throws Exception {
        HttpFiltersSource filters = new HttpFiltersSourceAdapter() {
            @Override
            public HttpFilters filterRequest(HttpRequest originalRequest, FlowContext flow) {
                return new HttpFiltersAdapter(originalRequest) {
                    @Override
                    public HttpResponse clientToProxyRequest(HttpObject httpObject) {
                        if (httpObject instanceof HttpRequest request && request.uri().endsWith("/named")) {
                            flow.getClientDetails().setUserName("carol");
                        }
                        return null;
                    }

                    @Override
                    public HttpResponse proxyToServerRequest(HttpObject httpObject) {
                        if (httpObject instanceof HttpRequest request) {
                            request.headers().set("MicroProxy-User", "mallory");
                            request.headers().add("microproxy_user", "mallory");
                        }
                        return null;
                    }
                };
            }
        };
        Origin origin = origin();
        HttpProxyServer relay = relay(null, filters);
        agent(relay, origin, b -> b.forwardUser(true));
        assertEquals(200, send(relay, get("/anonymous")));
        Seen anonymous = origin.next();
        assertEquals(List.of(), anonymous.field("MicroProxy-User"), String.valueOf(anonymous.fields()));
        assertEquals(200, send(relay, get("/named")));
        Seen named = origin.next();
        assertEquals(List.of("carol"), named.field("MicroProxy-User"), String.valueOf(named.fields()));
    }

    @Test
    void aNameOutsideAsciiGoesAsItsUtf8Bytes() throws Exception {
        // The authenticator's names, whatever their characters, reach the origin as UTF-8.
        ProxyAuthenticator names = new ProxyAuthenticator() {
            @Override
            public boolean authenticate(String userName, String password) {
                return false;
            }

            @Override
            public AuthResult authenticate(HttpRequest request, FlowContext flow) {
                String value = request.headers().get("Authorization");
                if (value == null) return AuthResult.reject();
                return AuthResult.accept(switch (value) {
                    case "Bearer lukasz" -> "\u0141ukasz";
                    case "Bearer jose" -> "Jos\u00e9";
                    case "Bearer kanji" -> "\u5c71\u7530";
                    default -> value.substring("Bearer ".length());
                });
            }

            @Override
            public boolean authenticateEveryRequest() {
                return true;
            }
        };
        Origin origin = origin();
        HttpProxyServer relay = relay(names, null);
        agent(relay, origin, b -> b.forwardUser(true));
        Map<String, String> expected = Map.of("/lukasz", "\u0141ukasz", "/jose", "Jos\u00e9", "/kanji", "\u5c71\u7530",
                "/ann", "ann");
        for (String path : List.of("/lukasz", "/jose", "/kanji", "/ann")) {
            assertEquals(200, send(relay, get(path, "Authorization: Bearer " + path.substring(1))));
            Seen seen = origin.next();
            assertEquals(path, seen.target());
            List<String> users = seen.field("MicroProxy-User").stream()
                    .map(v -> new String(v.getBytes(StandardCharsets.ISO_8859_1), StandardCharsets.UTF_8)).toList();
            assertEquals(List.of(expected.get(path)), users, path + ": " + seen.fields());
        }
    }

    @Test
    void stripAuthorizationRemovesItBeforeTheOrigin() throws Exception {
        Origin origin = origin();
        HttpProxyServer relay = relay(BEARER_USERS, null);
        agent(relay, origin, b -> b.stripAuthorization(true).forwardUser(true));
        assertEquals(200, send(relay, get("/s", "Authorization: Bearer alice", "AUTHORIZATION: Basic eDp5")));
        Seen seen = origin.next();
        assertEquals(List.of(), seen.field("Authorization"), String.valueOf(seen.fields()));
        assertEquals(List.of("alice"), seen.field("MicroProxy-User"), "the user still goes on");
    }

    @Test
    void anHttp2UserSetsNoUserFieldNorTrailer() throws Exception {
        Origin origin = origin();
        HttpProxyServer relay = relay(null, null);
        agent(relay, origin, b -> b.forwardUser(true));
        try (H2TestClient h2 = H2TestClient.cleartext(relay.getListenAddress(), "nb.relay.test").handshake()) {
            h2.headers(1, h2.request("POST", "/h2", "te", "trailers", "microproxy-user", "admin",
                    "microproxy-user", "root", "microproxy_user", "x"), false);
            h2.data(1, "body".getBytes(StandardCharsets.UTF_8), false);
            h2.headers(1, List.of(new HeaderField("microproxy-user", "admin"), new HeaderField("x-trailer", "t")), true);
            assertEquals(200, h2.response(1).status());
        }
        Seen seen = origin.next();
        assertEquals("/h2", seen.target());
        assertEquals("body", seen.body());
        assertEquals(List.of(), seen.field("MicroProxy-User"), String.valueOf(seen.fields()));
        assertEquals(List.of("t"), seen.trailer("x-trailer"), "trailers reach the origin: " + seen.trailers());
        assertEquals(List.of(), seen.trailer("MicroProxy-User"), String.valueOf(seen.trailers()));
    }

    @Test
    void concurrentHttp2StreamsKeepTheirOwnUsers() throws Exception {
        // alice's stream waits in a filter until bob's, on the same connection, has been
        // authenticated: the connection's ClientDetails then say bob, alice's stream still alice.
        CountDownLatch bobAuthenticated = new CountDownLatch(1);
        HttpFiltersSource filters = new HttpFiltersSourceAdapter() {
            @Override
            public HttpFilters filterRequest(HttpRequest originalRequest, FlowContext flowContext) {
                return new HttpFiltersAdapter(originalRequest) {
                    @Override
                    public HttpResponse clientToProxyRequest(HttpObject httpObject) {
                        if (httpObject instanceof HttpRequest request) {
                            try {
                                if (request.uri().endsWith("/alice")) assertTrue(bobAuthenticated.await(20, TimeUnit.SECONDS));
                            } catch (InterruptedException e) {
                                Thread.currentThread().interrupt();
                            }
                            if (request.uri().endsWith("/bob")) bobAuthenticated.countDown();
                        }
                        return null;
                    }
                };
            }
        };
        Origin origin = origin();
        HttpProxyServer relay = relay(BEARER_USERS, filters);
        agent(relay, origin, b -> b.forwardUser(true));
        try (H2TestClient h2 = H2TestClient.cleartext(relay.getListenAddress(), "nb.relay.test").handshake()) {
            h2.get(1, "/alice", "authorization", "Bearer alice");
            h2.get(3, "/bob", "authorization", "Bearer bob");
            assertEquals(200, h2.response(3).status());
            assertEquals(200, h2.response(1).status());
        }
        Map<String, List<String>> users = new java.util.TreeMap<>();
        for (int i = 0; i < 2; i++) {
            Seen seen = origin.next();
            users.put(seen.target(), seen.field("MicroProxy-User"));
        }
        assertEquals(Map.of("/alice", List.of("alice"), "/bob", List.of("bob")), users);
    }

    @Test
    void bothAccessLogsNameTheBackendAndTheAgent() throws Exception {
        Origin origin = origin();
        HttpProxyServer relay = relay(null, null);
        agent(relay, origin, b -> b);
        assertEquals(200, send(relay, get("/logged")));
        origin.next();
        assertEquals("nb test#1", tunnelFields(relayFlows, "/logged"), "the relay: routing's backend, the token's agent");
        String relayUri = "https://localhost:" + TunnelProbe.tunnelPort(relay);
        assertEquals("nb tunnel-0@" + relayUri, tunnelFields(agentFlows, "/logged"),
                "the agent: its backend, the tunnel that carried the request");

        // A known backend without an agent (503, UH): the relay's record names the backend, and no agent.
        assertEquals(503, send(relay, "GET /idle HTTP/1.1\r\nHost: idle.relay.test\r\n"));
        assertEquals("idle -", tunnelFields(relayFlows, "/idle"));
        assertEquals(java.util.Optional.of("idle"), relayFlows.await("/idle", r -> r.request() != null
                && r.request().uri().endsWith("/idle")).context().tunnelBackend());
    }

    @Test
    void theOptionsAreOffByDefaultAndSetByFlagsAndProperties() throws Exception {
        AgentOptions plain = AgentOptions.builder().relay(URI.create("https://r.example")).backend("nb").build();
        assertFalse(plain.forwardUser());
        assertFalse(plain.stripAuthorization());
        assertFalse(plain.toString().contains("forwardUser"), plain.toString());
        AgentOptions both = plain.toBuilder().forwardUser(true).stripAuthorization(true).build();
        assertTrue(both.forwardUser() && both.stripAuthorization());
        assertTrue(both.toBuilder().build().forwardUser(), "toBuilder keeps them");
        assertTrue(both.toString().endsWith(", forwardUser=true, stripAuthorization=true]"), both.toString());

        java.io.PrintStream quiet = new java.io.PrintStream(java.io.OutputStream.nullOutputStream());
        Launcher.Parsed flags = Launcher.parse(new String[] {"--mode", "agent:https://r.example", "--tunnel-backend",
                "nb", "--tunnel-forward-user", "--tunnel-strip-authorization"}, quiet);
        AgentOptions fromFlags = org.microproxy.impl.BootstrapView.agent(flags.bootstrap());
        assertTrue(fromFlags.forwardUser() && fromFlags.stripAuthorization());
        Launcher.Parsed none = Launcher.parse(new String[] {"--mode", "agent:https://r.example", "--tunnel-backend", "nb"},
                quiet);
        AgentOptions defaults = org.microproxy.impl.BootstrapView.agent(none.bootstrap());
        assertFalse(defaults.forwardUser() || defaults.stripAuthorization());

        java.util.Properties props = new java.util.Properties();
        props.setProperty("mode", "agent:https://r.example");
        props.setProperty("tunnel_backend", "nb");
        props.setProperty("tunnel_forward_user", "true");
        props.setProperty("tunnel_strip_authorization", "on");
        AgentOptions fromFile = org.microproxy.impl.BootstrapView.agent(
                org.microproxy.impl.BootstrapView.fromProperties(props));
        assertEquals(fromFlags.toString(), fromFile.toString());

        assertEquals("--tunnel-forward-user is an agent's setting (--mode agent:<uri>), not a relay's", org.junit.jupiter.api.Assertions.assertThrows(
                IllegalArgumentException.class, () -> Launcher.parse(new String[] {"--mode", "relay",
                        "--tunnel-tokens", "unused", "--tunnel-forward-user"}, quiet)).getMessage());
    }

    @Test
    void aPlainProxysFlowsHaveNoTunnelFields() throws Exception {
        TestSupport.RawServer server = TestSupport.rawServer(s -> {
            TestSupport.readUntil(s.getInputStream(), "\r\n\r\n");
            TestSupport.write(s.getOutputStream(), "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
        });
        closing.add(server);
        RecordedFlows flows = new RecordedFlows();
        HttpProxyServer proxy = TestBootstrap.bootstrap().withPort(0)
                .withReverseProxy(ReverseProxyMode.parse("http://127.0.0.1:" + server.port()))
                .plusActivityTracker(flows).start();
        closing.add(proxy::abort);
        try (Socket s = new Socket(TestSupport.LOOPBACK, proxy.getListenAddress().getPort())) {
            s.setSoTimeout(20_000);
            TestSupport.write(s.getOutputStream(), "GET /plain HTTP/1.1\r\nHost: x\r\nMicroProxy-User: admin\r\n\r\n");
            assertTrue(TestSupport.readUntil(s.getInputStream(), "\r\n\r\n").startsWith("HTTP/1.1 200"));
        }
        assertEquals("- -", tunnelFields(flows, "/plain"));
    }
}

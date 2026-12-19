package org.microproxy;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.sun.net.httpserver.HttpServer;
import io.github.mahmoudimus.http2.HeaderField;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.URI;
import java.net.http.HttpClient;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Consumer;
import java.util.function.UnaryOperator;
import javax.net.ssl.SSLContext;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.microproxy.RelayOptions.Access;
import org.microproxy.RelayOptions.Route;
import org.microproxy.cache.HttpCache;
import org.microproxy.extras.AccessLogFormat;
import org.microproxy.extras.JsonForTests;
import org.microproxy.extras.OriginBasicAuthenticator;
import org.microproxy.http.DefaultFullHttpResponse;
import org.microproxy.http.DefaultHttpRequest;
import org.microproxy.http.FullHttpResponse;
import org.microproxy.http.HttpHeaderNames;
import org.microproxy.http.HttpMethod;
import org.microproxy.http.HttpObject;
import org.microproxy.http.HttpRequest;
import org.microproxy.http.HttpResponse;
import org.microproxy.http.HttpResponseStatus;
import org.microproxy.http.HttpVersion;
import org.microproxy.impl.TunnelProbe;
import org.microproxy.tls.CertificateAuthority;

/**
 * Per-backend user access rules ({@link RelayOptions.Builder#backend}, {@link RelayOptions.Access})
 * and origin-style authentication ({@link RelayOptions.Builder#userAuthenticator}, {@link
 * OriginBasicAuthenticator}) on a reverse-tunnel relay, end to end: public backends stay open
 * without credentials, private backends challenge with {@code 401} and {@code WWW-Authenticate}
 * (never {@code 407}), authenticated users not listed for the backend get {@code 403} without any
 * request reaching the agent's origin, the accepted user flows into {@code MicroProxy-User} and
 * {@code %MP_USER%}, and concurrent HTTP/2 streams stay isolated.
 */
class ReverseTunnelAccessTest {

    private static final CertificateAuthority CA = CertificateAuthority.generate("access-test-ca");
    private static final SSLContext TUNNEL_TLS = CA.serverContext("localhost");
    private static final TunnelTokens TOKENS = TunnelTokens.parse(
            "pub=pub-t0ken,priv=priv-t0ken,shared=shared-t0ken,idle=idle-t0ken", "test");
    private static final AccessLogFormat USER_LOG = AccessLogFormat.envoy(
            "%REQ(:PATH)% %RESPONSE_CODE% %MP_TUNNEL_BACKEND% %MP_USER% %RESPONSE_FLAGS% %RESPONSE_CODE_DETAILS%");
    private static final HttpClient HTTP = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(10)).build();

    private final List<AutoCloseable> closing = new CopyOnWriteArrayList<>();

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

    // ---- helpers --------------------------------------------------------------------------------

    private record Seen(String path, String userHeader, String authHeader) {}

    private static final class Origin {
        final HttpServer server;
        final AtomicInteger count = new AtomicInteger();
        final List<Seen> seen = new CopyOnWriteArrayList<>();

        Origin(Consumer<String> onRequest) {
            server = TestSupport.origin(exchange -> {
                count.incrementAndGet();
                String path = exchange.getRequestURI().getRawPath();
                String user = exchange.getRequestHeaders().getFirst(AgentOptions.USER_HEADER);
                String auth = exchange.getRequestHeaders().getFirst(HttpHeaderNames.AUTHORIZATION);
                seen.add(new Seen(path, user, auth));
                if (onRequest != null) onRequest.accept(path);
                TestSupport.fixed(200, "ok:" + path).handle(exchange);
            });
        }
    }

    private Origin origin() {
        return origin(null);
    }

    private Origin origin(Consumer<String> onRequest) {
        Origin o = new Origin(onRequest);
        closing.add(() -> o.server.stop(0));
        return o;
    }

    @Test
    void aRelaysUserAuthenticationFailuresAreCountedAndLoggedAsDecisions() throws Exception {
        Origin privOrigin = origin();
        HttpProxyServer relay = relay(r -> r
                .route(Route.hostSuffix(".relay.test"))
                .userAuthenticator(OriginBasicAuthenticator.ofUsers(Map.of("alice", "alice-pw", "bob", "bob-pw")))
                .backend("priv").access(Access.users(Set.of("alice"))),
                b -> b.withMetrics(true));
        agent(relay, "priv", "priv-t0ken", privOrigin, a -> a.forwardUser(true));
        try (PolicyLines lines = new PolicyLines(false)) {
            assertEquals(401, exchange(relay, "GET", "priv.relay.test", "/one").status());
            assertEquals(401, exchange(relay, "GET", "priv.relay.test", "/two", "Authorization: " + basic("alice", "wrong")).status());
            assertEquals(403, exchange(relay, "GET", "priv.relay.test", "/three", "Authorization: " + basic("bob", "bob-pw")).status());
            assertEquals(200, exchange(relay, "GET", "priv.relay.test", "/four", "Authorization: " + basic("alice", "alice-pw")).status());
            assertEquals(3, lines.all().size(), lines.all().toString());
            assertEquals(1, lines.with("decision=denied", "kind=auth", "reason=missing", "backend=priv", "host=priv.relay.test").size());
            assertEquals(1, lines.with("decision=denied", "kind=auth", "reason=rejected", "backend=priv").size());
            assertEquals(1, lines.with("decision=denied", "kind=auth", "reason=access_denied", "backend=priv").size());
        }
        assertEquals(3, MetricsAssertions.value(relay.getStats(), "auth.failures"));
        assertEquals(1, MetricsAssertions.value(relay.getStats(), "auth.failures.missing"));
        assertEquals(1, MetricsAssertions.value(relay.getStats(), "auth.failures.rejected"));
        assertEquals(1, MetricsAssertions.value(relay.getStats(), "auth.failures.access_denied"));
    }

    private HttpProxyServer relay(Consumer<RelayOptions.Builder> options, Consumer<HttpProxyServerBootstrap> more) {
        SslContextSource tls = () -> TUNNEL_TLS;
        RelayOptions.Builder r = RelayOptions.builder().authenticator(TOKENS).tunnelPort(0).tls(tls);
        options.accept(r);
        HttpProxyServerBootstrap b = TestBootstrap.bootstrap().withPort(0).withHttp2Cleartext(true).withRelay(r.build());
        if (more != null) more.accept(b);
        HttpProxyServer relay = b.start();
        closing.add(relay::abort);
        return relay;
    }

    private HttpProxyServer agent(HttpProxyServer relay, String backend, String token, Origin origin,
            UnaryOperator<AgentOptions.Builder> more) {
        AgentOptions.Builder a = AgentOptions.builder()
                .relay(URI.create("https://localhost:" + TunnelProbe.tunnelPort(relay)))
                .backend(backend)
                .target(ReverseProxyMode.parse("http://127.0.0.1:" + origin.server.getAddress().getPort()))
                .token(() -> token)
                .trust(CA.clientContext())
                .connections(1)
                .backoff(RetryBackoff.fixed(Duration.ofMillis(50)));
        if (more != null) a = more.apply(a);
        HttpProxyServer agent = TestBootstrap.bootstrap().withAgent(a.build()).start();
        closing.add(agent::abort);
        TestSupport.eventually("agent for " + backend, () -> TunnelProbe.hasAgents(relay, backend));
        return agent;
    }

    private static String basic(String user, String password) {
        return "Basic " + Base64.getEncoder().encodeToString((user + ":" + password).getBytes(UTF_8));
    }

    /** Captures formatted access-log lines synchronously in {@code flowEnded} before keep-alive resets the flow. */
    private static final class LogCapture extends ActivityTrackerAdapter {
        final List<String> lines = new CopyOnWriteArrayList<>();

        @Override
        public void flowEnded(FlowRecord record) {
            lines.add(USER_LOG.format(record).strip());
        }
    }

    private record Reply(int status, Map<String, String> headers, String body) {
        String header(String name) {
            return headers.get(name.toLowerCase(Locale.ROOT));
        }
    }

    private static Reply exchange(HttpProxyServer relay, String method, String host, String path, String... headerLines)
            throws IOException {
        try (Socket s = new Socket(TestSupport.LOOPBACK, relay.getListenAddress().getPort())) {
            s.setSoTimeout(20_000);
            return exchangeOn(s, method, host, path, headerLines);
        }
    }

    private static Reply exchangeOn(Socket s, String method, String host, String path, String... headerLines)
            throws IOException {
        StringBuilder req = new StringBuilder(method).append(' ').append(path)
                .append(" HTTP/1.1\r\nHost: ").append(host).append("\r\n");
        for (String h : headerLines) req.append(h).append("\r\n");
        req.append("\r\n");
        TestSupport.write(s.getOutputStream(), req.toString());
        InputStream in = s.getInputStream();
        String head = TestSupport.readUntil(in, "\r\n\r\n");
        if (head.isEmpty()) throw new IOException("connection closed without response");
        String[] lines = head.split("\r\n");
        int status = Integer.parseInt(lines[0].split(" ")[1]);
        Map<String, String> headers = new java.util.LinkedHashMap<>();
        for (int i = 1; i < lines.length; i++) {
            int colon = lines[i].indexOf(':');
            if (colon > 0) {
                headers.put(lines[i].substring(0, colon).toLowerCase(Locale.ROOT), lines[i].substring(colon + 1).strip());
            }
        }
        String len = headers.get("content-length");
        String body = "";
        if (!"HEAD".equals(method) && !"CONNECT".equals(method) && len != null) {
            int n = Integer.parseInt(len);
            if (n > 0) body = new String(in.readNBytes(n), UTF_8);
        }
        return new Reply(status, headers, body);
    }

    private static List<HeaderField> h2Headers(String method, String authority, String path, String... extra) {
        List<HeaderField> fields = new ArrayList<>();
        fields.add(new HeaderField(":method", method));
        fields.add(new HeaderField(":scheme", "http"));
        fields.add(new HeaderField(":authority", authority));
        fields.add(new HeaderField(":path", path));
        for (int i = 0; i < extra.length; i += 2) fields.add(new HeaderField(extra[i], extra[i + 1]));
        return fields;
    }

    // ---- tests ----------------------------------------------------------------------------------

    @Test
    void publicBackendIsOpenWhilePrivateGives401Then200AndForwardsUser() throws Exception {
        Origin pubOrigin = origin();
        Origin privOrigin = origin();
        Origin sharedOrigin = origin();
        AtomicInteger authCalls = new AtomicInteger();
        OriginBasicAuthenticator delegate = OriginBasicAuthenticator.ofUsers("Relay Realm",
                Map.of("alice", "alice-pw", "bob", "bob-pw"));
        ProxyAuthenticator countingAuth = new ProxyAuthenticator() {
            @Override
            public boolean authenticate(String u, String p) {
                return delegate.authenticate(u, p);
            }

            @Override
            public String getRealm() {
                return delegate.getRealm();
            }

            @Override
            public AuthResult authenticate(HttpRequest request, FlowContext flow) {
                authCalls.incrementAndGet();
                return delegate.authenticate(request, flow);
            }
        };
        LogCapture logs = new LogCapture();
        HttpProxyServer relay = relay(r -> r
                .route(Route.hostSuffix(".relay.test"))
                .userAuthenticator(countingAuth)
                .backend("pub").access(Access.PUBLIC)
                .backend("priv").access(Access.users(Set.of("alice"))),
                b -> b.plusActivityTracker(logs));
        agent(relay, "pub", "pub-t0ken", pubOrigin, a -> a.forwardUser(true));
        agent(relay, "priv", "priv-t0ken", privOrigin, a -> a.forwardUser(true).stripAuthorization(true));
        agent(relay, "shared", "shared-t0ken", sharedOrigin, a -> a.forwardUser(true));

        // Public backend: open without credentials, authenticator never called, spoofed user stripped.
        Reply pub = exchange(relay, "GET", "pub.relay.test", "/open", "MicroProxy-User: admin");
        assertEquals(200, pub.status());
        assertEquals("ok:/open", pub.body());
        assertEquals(0, authCalls.get(), "public backend does not invoke the user authenticator");
        assertEquals(1, pubOrigin.count.get());
        assertNull(pubOrigin.seen.getFirst().userHeader(), "no user forwarded on public backend");

        // Private backend without credentials: 401 with WWW-Authenticate (not 407 / Proxy-Authenticate).
        Reply unauth = exchange(relay, "GET", "priv.relay.test", "/secret-unauth");
        assertEquals(401, unauth.status(), "origin-style 401, not 407");
        assertEquals("Basic realm=\"Relay Realm\", charset=\"UTF-8\"", unauth.header("www-authenticate"));
        assertNull(unauth.header("proxy-authenticate"), "must not send Proxy-Authenticate");
        assertEquals(0, privOrigin.count.get(), "origin sees no request when unauthenticated");

        // Private backend with wrong password: still 401, origin sees nothing.
        Reply badPw = exchange(relay, "GET", "priv.relay.test", "/secret-badpw",
                "Authorization: " + basic("alice", "wrong"));
        assertEquals(401, badPw.status());
        assertNotNull(badPw.header("www-authenticate"));
        assertEquals(0, privOrigin.count.get(), "origin sees no request on bad password");

        // Private backend with valid credentials for listed user: 200, MicroProxy-User equals alice.
        Reply ok = exchange(relay, "GET", "priv.relay.test", "/secret-ok",
                "Authorization: " + basic("alice", "alice-pw"), "MicroProxy-User: spoofed");
        assertEquals(200, ok.status());
        assertEquals("ok:/secret-ok", ok.body());
        assertEquals(1, privOrigin.count.get());
        assertEquals("alice", privOrigin.seen.getFirst().userHeader());
        assertNull(privOrigin.seen.getFirst().authHeader(), "stripAuthorization removes Authorization");

        // Unlisted backend defaults to Access.AUTHENTICATED when userAuthenticator is set.
        assertEquals(401, exchange(relay, "GET", "shared.relay.test", "/shared-unauth").status());
        assertEquals(0, sharedOrigin.count.get());
        assertEquals(200, exchange(relay, "GET", "shared.relay.test", "/shared-ok",
                "Authorization: " + basic("bob", "bob-pw")).status());
        assertEquals(1, sharedOrigin.count.get());
        assertEquals("bob", sharedOrigin.seen.getFirst().userHeader());

        // Access logs record %MP_USER%, %MP_TUNNEL_BACKEND%, flags, and details (order across sockets may vary).
        TestSupport.eventually("all 6 logs recorded", () -> logs.lines.size() == 6);
        assertEquals(Set.of(
                "/open 200 pub - - via_upstream",
                "/secret-unauth 401 priv - UAEX auth_rejected",
                "/secret-badpw 401 priv - UAEX auth_rejected",
                "/secret-ok 200 priv alice - via_upstream",
                "/shared-unauth 401 shared - UAEX auth_rejected",
                "/shared-ok 200 shared bob - via_upstream"), Set.copyOf(logs.lines));
    }

    @Test
    void wrongUserGets403AndOriginSeesNoRequest() throws Exception {
        Origin privOrigin = origin();
        LogCapture logs = new LogCapture();
        HttpProxyServer relay = relay(r -> r
                .route(Route.hostSuffix(".relay.test"))
                .userAuthenticator(OriginBasicAuthenticator.ofUsers(Map.of("alice", "alice-pw", "bob", "bob-pw")))
                .backend("priv").access(Access.users(Set.of("alice"))),
                b -> b.plusActivityTracker(logs));
        agent(relay, "priv", "priv-t0ken", privOrigin, a -> a.forwardUser(true));

        Reply forbidden = exchange(relay, "GET", "priv.relay.test", "/data",
                "Authorization: " + basic("bob", "bob-pw"));
        assertEquals(403, forbidden.status());
        assertNull(forbidden.header("www-authenticate"), "403 does not re-challenge with WWW-Authenticate");
        assertEquals(0, privOrigin.count.get(), "origin must see 0 requests for a refused user");

        // Offline backend with access rule still refuses 401/403 before answering 503 UH.
        assertEquals(401, exchange(relay, "GET", "idle.relay.test", "/idle-unauth").status(),
                "offline backend requires auth before 503");
        assertEquals(503, exchange(relay, "GET", "idle.relay.test", "/idle-auth",
                "Authorization: " + basic("alice", "alice-pw")).status());

        TestSupport.eventually("all 3 logs recorded", () -> logs.lines.size() == 3);
        assertEquals(Set.of(
                "/data 403 priv bob UAEX access_denied",
                "/idle-unauth 401 idle - UAEX auth_rejected",
                "/idle-auth 503 idle alice UH proxy_failure:no_tunnel_agent"), Set.copyOf(logs.lines));
    }

    @Test
    void keepAliveConnectionChecksEveryRequestIndependently() throws Exception {
        Origin pubOrigin = origin();
        Origin privOrigin = origin();
        HttpProxyServer relay = relay(r -> r
                .route(Route.hostSuffix(".relay.test"))
                .userAuthenticator(OriginBasicAuthenticator.ofUsers(Map.of("alice", "a-pw", "bob", "b-pw")))
                .backend("pub").access(Access.PUBLIC)
                .backend("priv").access(Access.users("alice")),
                null);
        agent(relay, "pub", "pub-t0ken", pubOrigin, a -> a.forwardUser(true));
        agent(relay, "priv", "priv-t0ken", privOrigin, a -> a.forwardUser(true));

        try (Socket s = new Socket(TestSupport.LOOPBACK, relay.getListenAddress().getPort())) {
            s.setSoTimeout(20_000);
            // 1. 401 on private keeps connection open for credential retry.
            Reply r1 = exchangeOn(s, "GET", "priv.relay.test", "/1");
            assertEquals(401, r1.status());
            assertNotNull(r1.header("www-authenticate"));

            // 2. Retry with alice's credentials succeeds on the same socket.
            Reply r2 = exchangeOn(s, "GET", "priv.relay.test", "/2", "Authorization: " + basic("alice", "a-pw"));
            assertEquals(200, r2.status());

            // 3. Public request on same socket does not inherit alice.
            Reply r3 = exchangeOn(s, "GET", "pub.relay.test", "/3");
            assertEquals(200, r3.status());

            // 4. Subsequent unauthenticated request to private does not inherit alice from #2.
            Reply r4 = exchangeOn(s, "GET", "priv.relay.test", "/4");
            assertEquals(401, r4.status());

            // 5. Bob on same socket gets 403.
            Reply r5 = exchangeOn(s, "GET", "priv.relay.test", "/5", "Authorization: " + basic("bob", "b-pw"));
            assertEquals(403, r5.status());

            // 6. Alice again gets 200.
            Reply r6 = exchangeOn(s, "GET", "priv.relay.test", "/6", "Authorization: " + basic("alice", "a-pw"));
            assertEquals(200, r6.status());
        }

        assertEquals(1, pubOrigin.count.get());
        assertNull(pubOrigin.seen.getFirst().userHeader(), "alice must not leak to later public request");
        assertEquals(2, privOrigin.count.get(), "only /2 and /6 reached the private origin");
        assertEquals(List.of("/2", "/6"), privOrigin.seen.stream().map(Seen::path).toList());
        assertEquals(List.of("alice", "alice"), privOrigin.seen.stream().map(Seen::userHeader).toList());
    }

    /**
     * Over HTTP/2 to a relay that authenticates per backend, a stream's bytes are its user's: the
     * one the backend's access rule accepted, known only after routing.
     */
    @Test
    void anHttp2StreamsBytesAreTheUserItsBackendAccepted() throws Exception {
        Map<Integer, Set<String>> users = new java.util.concurrent.ConcurrentHashMap<>();
        Set<Integer> ended = java.util.concurrent.ConcurrentHashMap.newKeySet();
        ActivityTrackerAdapter tracker = new ActivityTrackerAdapter() {
            @Override
            public void bytesReceivedFromClient(org.microproxy.FlowContext flow, int n) {
                if (flow.getStreamId() <= 0) return;
                String user = flow.getClientDetails() == null ? null : flow.getClientDetails().getUserName();
                users.computeIfAbsent(flow.getStreamId(), k -> java.util.concurrent.ConcurrentHashMap.newKeySet())
                        .add(String.valueOf(user));
            }

            @Override
            public void flowEnded(FlowRecord record) {
                ended.add(record.context().getStreamId());
            }
        };
        CountDownLatch release = new CountDownLatch(1);
        Origin privOrigin = origin(path -> {
            if ("/held".equals(path)) {
                try {
                    assertTrue(release.await(20, TimeUnit.SECONDS));
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
            }
        });
        HttpProxyServer relay = relay(r -> r
                .route(Route.hostSuffix(".relay.test"))
                .userAuthenticator(OriginBasicAuthenticator.ofUsers(Map.of("alice", "a-pw", "bob", "b-pw")))
                .backend("priv").access(Access.users(Set.of("alice", "bob"))),
                b -> b.plusActivityTracker(tracker));
        agent(relay, "priv", "priv-t0ken", privOrigin, null);
        try (H2TestClient h2 = H2TestClient.cleartext(relay.getListenAddress(), "priv.relay.test").handshake()) {
            h2.headers(1, h2Headers("GET", "priv.relay.test", "/a", "authorization", basic("alice", "a-pw")), true);
            assertEquals(200, h2.response(1).status());
            h2.headers(3, h2Headers("POST", "priv.relay.test", "/b", "authorization", basic("bob", "b-pw")), false);
            h2.data(3, "body".getBytes(UTF_8), true);
            assertEquals(200, h2.response(3).status());
            h2.headers(5, h2Headers("GET", "priv.relay.test", "/c"), true);
            assertEquals(401, h2.response(5).status());
            // Reported as its user's once its backend accepted it, not held until it ends.
            h2.headers(7, h2Headers("GET", "priv.relay.test", "/held", "authorization", basic("alice", "a-pw")), true);
            TestSupport.eventually("the open stream's bytes reported", () -> users.containsKey(7));
            assertEquals(Set.of("alice"), users.get(7));
            release.countDown();
            assertEquals(200, h2.response(7).status());
            TestSupport.eventually("the streams recorded", () -> ended.containsAll(List.of(1, 3, 5, 7)));
        } finally {
            release.countDown();
        }
        assertEquals(Set.of("alice"), users.get(1));
        assertEquals(Set.of("bob"), users.get(3));
        assertEquals(Set.of("null"), users.get(5), "refused: no one's");
    }

    /**
     * An HTTP/2 {@code CONNECT} through a relay that authenticates per backend: the tunnel's bytes
     * are the accepted user's, reported while it is open.
     */
    @Test
    void anHttp2ConnectStreamsBytesAreTheUserItsBackendAccepted() throws Exception {
        Map<Integer, Set<String>> users = new java.util.concurrent.ConcurrentHashMap<>();
        ActivityTrackerAdapter tracker = new ActivityTrackerAdapter() {
            @Override
            public void bytesReceivedFromClient(org.microproxy.FlowContext flow, int n) {
                if (flow.getStreamId() <= 0) return;
                String user = flow.getClientDetails() == null ? null : flow.getClientDetails().getUserName();
                users.computeIfAbsent(flow.getStreamId(), k -> java.util.concurrent.ConcurrentHashMap.newKeySet())
                        .add(String.valueOf(user));
            }
        };
        TestSupport.RawServer echo = TestSupport.rawServer(s -> {
            s.getInputStream().transferTo(s.getOutputStream());
            s.shutdownOutput();
        });
        closing.add(echo);
        HttpProxyServer relay = relay(r -> r
                .route(Route.hostSuffix(".relay.test"))
                .userAuthenticator(OriginBasicAuthenticator.ofUsers(Map.of("alice", "a-pw", "bob", "b-pw")))
                .backend("priv").access(Access.users("alice")),
                b -> b.plusActivityTracker(tracker));
        agent(relay, "priv", "priv-t0ken", origin(), a -> a.tcpPorts(Set.of(echo.port())));
        String target = "priv.relay.test:" + echo.port();
        try (H2TestClient h2 = H2TestClient.cleartext(relay.getListenAddress(), "priv.relay.test").handshake()) {
            h2.headers(1, List.of(new HeaderField(":method", "CONNECT"), new HeaderField(":authority", target),
                    new HeaderField("authorization", basic("alice", "a-pw"))), false);
            h2.awaitFrame(f -> f instanceof io.github.mahmoudimus.http2.Frame.Headers h && h.streamId() == 1);
            h2.data(1, "hello".getBytes(UTF_8), false);
            h2.awaitFrame(f -> f instanceof io.github.mahmoudimus.http2.Frame.Data d && d.streamId() == 1);
            // The tunnel is still open: its bytes so far are reported, as alice's.
            TestSupport.eventually("the open tunnel's bytes reported", () -> users.containsKey(1));
            assertEquals(Set.of("alice"), users.get(1));
        }
    }

    @Test
    void http2RefusedStreamsDoNotAffectConcurrentAuthorizedStream() throws Exception {
        CountDownLatch slowArrived = new CountDownLatch(1);
        CountDownLatch releaseSlow = new CountDownLatch(1);
        Origin privOrigin = origin(path -> {
            if ("/slow".equals(path)) {
                slowArrived.countDown();
                try {
                    assertTrue(releaseSlow.await(20, TimeUnit.SECONDS));
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
            }
        });
        Origin pubOrigin = origin();
        HttpProxyServer relay = relay(r -> r
                .route(Route.hostSuffix(".relay.test"))
                .userAuthenticator(OriginBasicAuthenticator.ofUsers("H2 Realm",
                        Map.of("alice", "a-pw", "bob", "b-pw")))
                .backend("pub").access(Access.PUBLIC)
                .backend("priv").access(Access.users(Set.of("alice"))),
                null);
        agent(relay, "pub", "pub-t0ken", pubOrigin, a -> a.forwardUser(true));
        agent(relay, "priv", "priv-t0ken", privOrigin, a -> a.forwardUser(true));

        try (H2TestClient h2 = H2TestClient.cleartext(relay.getListenAddress(), "priv.relay.test").handshake()) {
            // Stream 1: authorized slow request to priv, held open at origin.
            h2.headers(1, h2Headers("GET", "priv.relay.test", "/slow",
                    "authorization", basic("alice", "a-pw")), true);
            assertTrue(slowArrived.await(20, TimeUnit.SECONDS), "slow stream reached origin");

            // While stream 1 is in flight, send refused streams and a public stream on the same H2 connection.
            h2.headers(3, h2Headers("GET", "priv.relay.test", "/unauth"), true);
            h2.headers(5, h2Headers("GET", "priv.relay.test", "/wrong",
                    "authorization", basic("bob", "b-pw")), true);
            h2.headers(7, h2Headers("POST", "priv.relay.test", "/unauth-post", "content-length", "4"), false);
            h2.data(7, "body".getBytes(UTF_8), true);
            h2.headers(9, h2Headers("GET", "pub.relay.test", "/open"), true);

            H2TestClient.Response r3 = h2.response(3);
            assertEquals(401, r3.status());
            assertEquals("Basic realm=\"H2 Realm\", charset=\"UTF-8\"", r3.header("www-authenticate"));
            assertNull(r3.header("proxy-authenticate"));

            H2TestClient.Response r5 = h2.response(5);
            assertEquals(403, r5.status());

            H2TestClient.Response r7 = h2.response(7);
            assertEquals(401, r7.status());
            assertNotNull(r7.header("www-authenticate"));

            H2TestClient.Response r9 = h2.response(9);
            assertEquals(200, r9.status());
            assertEquals("ok:/open", r9.text());

            // Now release stream 1 and confirm it finishes cleanly with 200 and alice's identity.
            releaseSlow.countDown();
            H2TestClient.Response r1 = h2.response(1);
            assertEquals(200, r1.status());
            assertEquals("ok:/slow", r1.text());
        } finally {
            releaseSlow.countDown();
        }

        assertEquals(1, privOrigin.count.get(), "only stream 1 reached priv origin");
        assertEquals("/slow", privOrigin.seen.getFirst().path());
        assertEquals("alice", privOrigin.seen.getFirst().userHeader());
        assertEquals(1, pubOrigin.count.get());
        assertNull(pubOrigin.seen.getFirst().userHeader());
    }

    @Test
    void customAuthenticatorGetsBackendOnFlowAndDefaultRejectIs401() throws Exception {
        Origin privOrigin = origin();
        AtomicReference<Optional<String>> seenBackend = new AtomicReference<>();
        ProxyAuthenticator bearerOrDefault = new ProxyAuthenticator() {
            @Override
            public boolean authenticate(String u, String p) {
                return false;
            }

            @Override
            public String getRealm() {
                return "Custom \"Realm\"";
            }

            @Override
            public AuthResult authenticate(HttpRequest request, FlowContext flow) {
                seenBackend.set(flow.tunnelBackend());
                String auth = request.headers().get(HttpHeaderNames.AUTHORIZATION);
                if (auth == null) {
                    // Reject with null challenge: relay converts to origin-style 401 (never 407).
                    return AuthResult.reject();
                }
                if (!auth.startsWith("Bearer ")) {
                    FullHttpResponse challenge = new DefaultFullHttpResponse(HttpVersion.HTTP_1_1,
                            HttpResponseStatus.UNAUTHORIZED, "need bearer\n");
                    challenge.headers().set(HttpHeaderNames.WWW_AUTHENTICATE, "Bearer realm=\"api\"");
                    return AuthResult.reject(challenge);
                }
                String token = auth.substring("Bearer ".length());
                return token.startsWith("tok-") ? AuthResult.accept(token.substring(4)) : AuthResult.reject();
            }
        };
        HttpProxyServer relay = relay(r -> r
                .route(Route.hostSuffix(".relay.test"))
                .userAuthenticator(bearerOrDefault)
                .backend("priv").access(Access.users("alice")),
                null);
        agent(relay, "priv", "priv-t0ken", privOrigin, a -> a.forwardUser(true));

        // Null challenge -> relay answers 401 with WWW-Authenticate (not 407), and flow already had tunnelBackend.
        Reply r1 = exchange(relay, "GET", "priv.relay.test", "/one");
        assertEquals(401, r1.status());
        assertEquals("Basic realm=\"Custom \\\"Realm\\\"\", charset=\"UTF-8\"", r1.header("www-authenticate"));
        assertNull(r1.header("proxy-authenticate"));
        assertEquals(Optional.of("priv"), seenBackend.get(), "flow.tunnelBackend() is populated before auth");

        // Custom challenge from AuthResult.reject(HttpResponse) is returned as-is.
        Reply r2 = exchange(relay, "GET", "priv.relay.test", "/two", "Authorization: Basic eDp5");
        assertEquals(401, r2.status());
        assertEquals("Bearer realm=\"api\"", r2.header("www-authenticate"));
        assertEquals("need bearer\n", r2.body());

        // Accepted Bearer token for wrong user -> 403.
        assertEquals(403, exchange(relay, "GET", "priv.relay.test", "/three",
                "Authorization: Bearer tok-bob").status());
        assertEquals(0, privOrigin.count.get());

        // Accepted Bearer token for alice -> 200 and MicroProxy-User: alice.
        assertEquals(200, exchange(relay, "GET", "priv.relay.test", "/four",
                "Authorization: Bearer tok-alice", "Proxy-Authorization: Basic c2VjcmV0OnB3").status());
        assertEquals(1, privOrigin.count.get());
        assertEquals("alice", privOrigin.seen.getFirst().userHeader());
    }

    @Test
    void filterSetUserSatisfiesPerBackendAccessWithoutUserAuthenticator() throws Exception {
        Origin pubOrigin = origin();
        Origin privOrigin = origin();
        HttpFiltersSource cookieAuth = new HttpFiltersSourceAdapter() {
            @Override
            public HttpFilters filterRequest(HttpRequest originalRequest, FlowContext flow) {
                return new HttpFiltersAdapter(originalRequest) {
                    @Override
                    public HttpResponse clientToProxyRequest(HttpObject httpObject) {
                        if (httpObject instanceof HttpRequest req) {
                            String sessionUser = req.headers().get("X-Session-User");
                            if (sessionUser != null) flow.getClientDetails().setUserName(sessionUser);
                        }
                        return null;
                    }
                };
            }
        };
        HttpProxyServer relay = relay(r -> r
                .route(Route.hostSuffix(".relay.test"))
                .backend("pub").access(Access.PUBLIC)
                .backend("priv").access(Access.users("carol")),
                b -> b.withFiltersSource(cookieAuth));
        agent(relay, "pub", "pub-t0ken", pubOrigin, a -> a.forwardUser(true));
        agent(relay, "priv", "priv-t0ken", privOrigin, a -> a.forwardUser(true));

        assertEquals(200, exchange(relay, "GET", "pub.relay.test", "/open").status());
        assertEquals(401, exchange(relay, "GET", "priv.relay.test", "/closed").status());
        assertEquals(401, exchange(relay, "GET", "priv.relay.test", "/closed", "X-Session-User:    ").status(),
                "whitespace-only filter user is rejected as unauthenticated");
        assertEquals(403, exchange(relay, "GET", "priv.relay.test", "/closed", "X-Session-User: dave").status());
        assertEquals(0, privOrigin.count.get());

        assertEquals(200, exchange(relay, "GET", "priv.relay.test", "/ok", "X-Session-User: carol").status());
        assertEquals(1, privOrigin.count.get());
        assertEquals("carol", privOrigin.seen.getFirst().userHeader());
    }

    @Test
    void connectThroughTunnelEnforcesPerBackendAccess() throws Exception {
        AtomicInteger pubTcpCount = new AtomicInteger();
        AtomicInteger privTcpCount = new AtomicInteger();
        TestSupport.RawServer pubEcho = TestSupport.rawServer(s -> {
            pubTcpCount.incrementAndGet();
            s.getInputStream().transferTo(s.getOutputStream());
            s.shutdownOutput();
        });
        TestSupport.RawServer privEcho = TestSupport.rawServer(s -> {
            privTcpCount.incrementAndGet();
            s.getInputStream().transferTo(s.getOutputStream());
            s.shutdownOutput();
        });
        closing.add(pubEcho);
        closing.add(privEcho);

        Origin pubOrigin = origin();
        Origin privOrigin = origin();
        HttpProxyServer relay = relay(r -> r
                .route(Route.hostSuffix(".relay.test"))
                .userAuthenticator(OriginBasicAuthenticator.ofUsers(Map.of("alice", "a-pw", "bob", "b-pw")))
                .backend("pub").access(Access.PUBLIC)
                .backend("priv").access(Access.users("alice")),
                null);
        agent(relay, "pub", "pub-t0ken", pubOrigin, a -> a.tcpPorts(Set.of(pubEcho.port())));
        agent(relay, "priv", "priv-t0ken", privOrigin, a -> a.tcpPorts(Set.of(privEcho.port())));

        // Public backend CONNECT works without credentials.
        try (Socket s = new Socket(TestSupport.LOOPBACK, relay.getListenAddress().getPort())) {
            s.setSoTimeout(20_000);
            String target = "pub.relay.test:" + pubEcho.port();
            Reply r = exchangeOn(s, "CONNECT", target, target);
            assertEquals(200, r.status());
            OutputStream out = s.getOutputStream();
            out.write("ping".getBytes(UTF_8));
            out.flush();
            s.shutdownOutput();
            assertEquals("ping", new String(s.getInputStream().readAllBytes(), UTF_8));
        }
        assertEquals(1, pubTcpCount.get());

        // Private backend CONNECT without credentials -> 401, TCP server sees nothing.
        String privTarget = "priv.relay.test:" + privEcho.port();
        Reply unauth = exchange(relay, "CONNECT", privTarget, privTarget);
        assertEquals(401, unauth.status());
        assertNotNull(unauth.header("www-authenticate"));
        assertEquals(0, privTcpCount.get());

        // Private backend CONNECT as wrong user -> 403, TCP server sees nothing.
        Reply wrong = exchange(relay, "CONNECT", privTarget, privTarget,
                "Authorization: " + basic("bob", "b-pw"));
        assertEquals(403, wrong.status());
        assertEquals(0, privTcpCount.get());

        // Private backend CONNECT as alice -> 200 and relays bytes.
        try (Socket s = new Socket(TestSupport.LOOPBACK, relay.getListenAddress().getPort())) {
            s.setSoTimeout(20_000);
            Reply ok = exchangeOn(s, "CONNECT", privTarget, privTarget,
                    "Authorization: " + basic("alice", "a-pw"));
            assertEquals(200, ok.status());
            OutputStream out = s.getOutputStream();
            out.write("hello".getBytes(UTF_8));
            out.flush();
            s.shutdownOutput();
            assertEquals("hello", new String(s.getInputStream().readAllBytes(), UTF_8));
        }
        assertEquals(1, privTcpCount.get());
    }

    @Test
    void pathPrefixAndHeaderRoutingEnforceTargetBackendAccess() throws Exception {
        Origin pubOrigin = origin();
        Origin privOrigin = origin();
        HttpProxyServer relay = relay(r -> r
                .route(Route.header())
                .route(Route.pathPrefix("/pub", "pub", true))
                .route(Route.pathPrefix("/priv", "priv", true))
                .userAuthenticator(OriginBasicAuthenticator.ofUsers(Map.of("alice", "a-pw", "bob", "b-pw")))
                .backend("pub").access(Access.PUBLIC)
                .backend("priv").access(Access.users("alice")),
                null);
        agent(relay, "pub", "pub-t0ken", pubOrigin, a -> a.forwardUser(true));
        agent(relay, "priv", "priv-t0ken", privOrigin, a -> a.forwardUser(true));

        assertEquals(200, exchange(relay, "GET", "relay.test", "/pub/index").status());
        // Path normalization resolves /pub/../priv/secret to /priv/secret -> priv's access rule applies.
        assertEquals(401, exchange(relay, "GET", "relay.test", "/pub/../priv/secret").status());
        // Header routing to priv enforces priv's access rule even on a /pub path.
        assertEquals(401, exchange(relay, "GET", "relay.test", "/pub/index", "MicroProxy-Backend: priv").status());
        assertEquals(403, exchange(relay, "GET", "relay.test", "/pub/index",
                "MicroProxy-Backend: priv", "Authorization: " + basic("bob", "b-pw")).status());
        assertEquals(0, privOrigin.count.get());

        assertEquals(200, exchange(relay, "GET", "relay.test", "/priv/ok",
                "Authorization: " + basic("alice", "a-pw")).status());
        assertEquals(1, privOrigin.count.get());
        assertEquals("/ok", privOrigin.seen.getFirst().path());
        assertEquals("alice", privOrigin.seen.getFirst().userHeader());
    }

    @Test
    @SuppressWarnings("unchecked")
    void optionsValidationStartupConflictsOriginBasicAndConfigDump() throws Exception {
        // Access validation.
        assertThrows(NullPointerException.class, () -> Access.users((Set<String>) null));
        assertThrows(IllegalArgumentException.class, () -> Access.users(Set.of()));
        assertThrows(IllegalArgumentException.class, () -> Access.users("   "));
        assertThrows(NullPointerException.class, () -> Access.users("alice", null));
        assertThrows(IllegalArgumentException.class, () -> RelayOptions.builder().backend("Bad_Name"));
        assertThrows(NullPointerException.class, () -> RelayOptions.builder().backend("pub").access(null));

        // RelayOptions knownBackends, access(), toBuilder(), toString().
        OriginBasicAuthenticator auth = OriginBasicAuthenticator.ofUsers("My Realm",
                Map.of("alice", "s3cr3t:with:colons", "\u0141ukasz", "p\u00e4ss"));
        assertFalse(auth.toString().contains("s3cr3t"), "toString must never leak passwords");
        RelayOptions opts = RelayOptions.builder()
                .authenticator(TOKENS)
                .userAuthenticator(auth)
                .backend("pub").access(Access.PUBLIC)
                .backend("priv").access(Access.users("alice"))
                .backend("only-access").access(Access.AUTHENTICATED)
                .build();
        assertTrue(opts.knownBackends().contains("only-access"), "backend() declares a known backend");
        assertEquals(Access.PUBLIC, opts.access("pub"));
        assertEquals(Access.users("alice"), opts.access("priv"));
        assertEquals(Access.AUTHENTICATED, opts.access("unlisted"));
        RelayOptions copy = opts.toBuilder().backend("priv").access(Access.PUBLIC).build();
        assertEquals(Access.users("alice"), opts.access("priv"), "toBuilder does not mutate original");
        assertEquals(Access.PUBLIC, copy.access("priv"));
        assertTrue(opts.toString().contains("userAuthenticator=" + OriginBasicAuthenticator.class.getName()),
                opts.toString());
        assertFalse(opts.toString().contains("s3cr3t"), opts.toString());

        // OriginBasicAuthenticator edge cases: UTF-8, password with ':', invalid base64, duplicate Authorization, realm.
        assertTrue(auth.authenticate("alice", "s3cr3t:with:colons"));
        assertTrue(auth.authenticate("\u0141ukasz", "p\u00e4ss"));
        assertFalse(auth.authenticate("unknown", "pw"));
        assertThrows(IllegalArgumentException.class, () -> OriginBasicAuthenticator.ofUsers(Map.of()));
        assertThrows(IllegalArgumentException.class, () -> OriginBasicAuthenticator.ofUsers(Map.of("bad:user", "pw")));
        assertThrows(IllegalArgumentException.class, () -> OriginBasicAuthenticator.of("bad\r\nrealm", (u, p) -> true));
        assertThrows(IllegalArgumentException.class, () -> OriginBasicAuthenticator.of("bad\u2603realm", (u, p) -> true));

        HttpRequest validUtf8 = new DefaultHttpRequest(HttpVersion.HTTP_1_1, HttpMethod.GET, "/");
        validUtf8.headers().set(HttpHeaderNames.AUTHORIZATION, basic("\u0141ukasz", "p\u00e4ss"));
        assertEquals(AuthResult.accept("\u0141ukasz"), auth.authenticate(validUtf8, null));

        HttpRequest badBase64 = new DefaultHttpRequest(HttpVersion.HTTP_1_1, HttpMethod.GET, "/");
        badBase64.headers().set(HttpHeaderNames.AUTHORIZATION, "Basic !!!not-base64!!!");
        assertTrue(auth.authenticate(badBase64, null) instanceof AuthResult.Rejected);

        HttpRequest noColon = new DefaultHttpRequest(HttpVersion.HTTP_1_1, HttpMethod.GET, "/");
        noColon.headers().set(HttpHeaderNames.AUTHORIZATION,
                "Basic " + Base64.getEncoder().encodeToString("nocolon".getBytes(UTF_8)));
        assertTrue(auth.authenticate(noColon, null) instanceof AuthResult.Rejected);

        HttpRequest dupHeader = new DefaultHttpRequest(HttpVersion.HTTP_1_1, HttpMethod.GET, "/");
        dupHeader.headers().add(HttpHeaderNames.AUTHORIZATION, basic("alice", "s3cr3t:with:colons"));
        dupHeader.headers().add(HttpHeaderNames.AUTHORIZATION, basic("alice", "s3cr3t:with:colons"));
        assertTrue(auth.authenticate(dupHeader, null) instanceof AuthResult.Rejected,
                "duplicate Authorization headers are rejected");

        // Startup refuses combining withProxyAuthenticator with RelayOptions.userAuthenticator or backend access.
        SslContextSource tls = () -> TUNNEL_TLS;
        assertThrows(IllegalStateException.class, () -> TestBootstrap.bootstrap().withPort(0)
                .withProxyAuthenticator((u, p) -> true)
                .withRelay(RelayOptions.builder().authenticator(TOKENS).tunnelPort(0).tls(tls)
                        .userAuthenticator(auth).build())
                .start());
        assertThrows(IllegalStateException.class, () -> TestBootstrap.bootstrap().withPort(0)
                .withProxyAuthenticator((u, p) -> true)
                .withRelay(RelayOptions.builder().authenticator(TOKENS).tunnelPort(0).tls(tls)
                        .backend("pub").access(Access.PUBLIC).build())
                .start());

        // Startup refuses combining HttpCache with userAuthenticator or non-public backend access.
        assertThrows(IllegalStateException.class, () -> TestBootstrap.bootstrap().withPort(0)
                .withHttpCache(HttpCache.builder().build())
                .withRelay(RelayOptions.builder().authenticator(TOKENS).tunnelPort(0).tls(tls)
                        .userAuthenticator(auth).build())
                .start());
        assertThrows(IllegalStateException.class, () -> TestBootstrap.bootstrap().withPort(0)
                .withHttpCache(HttpCache.builder().build())
                .withRelay(RelayOptions.builder().authenticator(TOKENS).tunnelPort(0).tls(tls)
                        .backend("priv").access(Access.users("alice")).build())
                .start());

        // /config_dump reports user_authenticator by class name and backend_access without secrets.
        HttpProxyServer adminRelay = relay(r -> r
                .userAuthenticator(auth)
                .backend("priv").access(Access.users("alice"))
                .backend("pub").access(Access.PUBLIC),
                b -> b.withAdmin(new InetSocketAddress(TestSupport.LOOPBACK, 0)));
        String dump = HTTP.send(java.net.http.HttpRequest.newBuilder(
                URI.create("http://127.0.0.1:" + adminRelay.getAdminAddress().getPort() + "/config_dump")).build(),
                java.net.http.HttpResponse.BodyHandlers.ofString()).body();
        assertFalse(dump.contains("s3cr3t"), "config_dump must never leak passwords: " + dump);
        Map<String, Object> doc = (Map<String, Object>) JsonForTests.parse(dump);
        Map<String, Object> boot = (Map<String, Object>) ((Map<String, Object>) ((List<Object>) doc.get("configs"))
                .getFirst()).get("bootstrap");
        Map<String, Object> r = (Map<String, Object>) boot.get("relay");
        assertEquals(OriginBasicAuthenticator.class.getName(), r.get("user_authenticator"));
        assertEquals(Map.of("priv", "users:alice", "pub", "public"), r.get("backend_access"));
    }

    @Test
    void twoArgProxyAuthenticatorReadsAuthorizationAndRejectsProxyAuthorization() throws Exception {
        Origin pubOrigin = origin();
        Origin privOrigin = origin();
        AtomicInteger lambdaCalls = new AtomicInteger();
        HttpProxyServer lambdaRelay = relay(r -> r
                .route(Route.hostSuffix(".relay.test"))
                .userAuthenticator((u, p) -> {
                    lambdaCalls.incrementAndGet();
                    return ("alice".equals(u) && "pw".equals(p)) || ("bob".equals(u) && "bpw".equals(p));
                })
                .backend("pub").access(Access.PUBLIC)
                .backend("priv").access(Access.users("alice")),
                null);
        agent(lambdaRelay, "pub", "pub-t0ken", pubOrigin, a -> a.forwardUser(true));
        agent(lambdaRelay, "priv", "priv-t0ken", privOrigin, a -> a.forwardUser(true).stripAuthorization(true));

        // Public backend stays open and never invokes the 2-arg authenticator.
        Reply pub = exchange(lambdaRelay, "GET", "pub.relay.test", "/open");
        assertEquals(200, pub.status());
        assertEquals(0, lambdaCalls.get(), "public backend skips 2-arg userAuthenticator");

        // Unauthenticated request to private backend gets 401 WWW-Authenticate: Basic.
        Reply unauth = exchange(lambdaRelay, "GET", "priv.relay.test", "/1");
        assertEquals(401, unauth.status());
        assertEquals("Basic realm=\"Restricted\", charset=\"UTF-8\"", unauth.header("www-authenticate"));
        assertNull(unauth.header("proxy-authenticate"));
        assertEquals(0, privOrigin.count.get());

        // Retrying with Authorization: Basic (matching the 401 challenge) succeeds and forwards MicroProxy-User.
        Reply ok = exchange(lambdaRelay, "GET", "priv.relay.test", "/2",
                "Authorization: " + basic("alice", "pw"));
        assertEquals(200, ok.status(), "2-arg userAuthenticator must accept Authorization: Basic");
        assertEquals(1, privOrigin.count.get());
        assertEquals("alice", privOrigin.seen.getFirst().userHeader());
        assertNull(privOrigin.seen.getFirst().authHeader());

        // Proxy-Authorization alone must NOT satisfy an origin-style 401 endpoint.
        Reply proxyAuth = exchange(lambdaRelay, "GET", "priv.relay.test", "/3",
                "Proxy-Authorization: " + basic("alice", "pw"));
        assertEquals(401, proxyAuth.status(), "Proxy-Authorization must not authenticate a relay userAuthenticator");
        assertEquals("Basic realm=\"Restricted\", charset=\"UTF-8\"", proxyAuth.header("www-authenticate"));
        assertEquals(1, privOrigin.count.get());

        // Wrong user authenticated via Authorization gets 403.
        Reply wrongUser = exchange(lambdaRelay, "GET", "priv.relay.test", "/4",
                "Authorization: " + basic("bob", "bpw"));
        assertEquals(403, wrongUser.status());
        assertEquals(1, privOrigin.count.get());

        // Control characters in Basic credentials are rejected before calling the 2-arg validator.
        int callsBeforeCtl = lambdaCalls.get();
        Reply ctl = exchange(lambdaRelay, "GET", "priv.relay.test", "/5",
                "Authorization: " + basic("alice\r\nbad", "pw"));
        assertEquals(401, ctl.status());
        assertEquals(callsBeforeCtl, lambdaCalls.get(), "CTL credentials rejected before calling validator");
        assertEquals(1, privOrigin.count.get());

        // Custom-realm 2-arg ProxyAuthenticator (migrated from withProxyAuthenticator) preserves its realm.
        Origin realmOrigin = origin();
        ProxyAuthenticator legacyBasic = new ProxyAuthenticator() {
            @Override
            public boolean authenticate(String u, String p) {
                return "alice".equals(u) && "pw".equals(p);
            }

            @Override
            public String getRealm() {
                return "Legacy \"Basic\"";
            }
        };
        HttpProxyServer realmRelay = relay(r -> r
                .route(Route.hostSuffix(".relay.test"))
                .userAuthenticator(legacyBasic)
                .backend("priv").access(Access.users("alice")),
                null);
        agent(realmRelay, "priv", "priv-t0ken", realmOrigin, a -> a.forwardUser(true));

        Reply realmUnauth = exchange(realmRelay, "GET", "priv.relay.test", "/r1");
        assertEquals(401, realmUnauth.status());
        assertEquals("Basic realm=\"Legacy \\\"Basic\\\"\", charset=\"UTF-8\"", realmUnauth.header("www-authenticate"));
        assertEquals(200, exchange(realmRelay, "GET", "priv.relay.test", "/r2",
                "Authorization: " + basic("alice", "pw")).status());
        assertEquals(401, exchange(realmRelay, "GET", "priv.relay.test", "/r3",
                "Proxy-Authorization: " + basic("alice", "pw")).status());
        assertEquals(1, realmOrigin.count.get());
        assertEquals("alice", realmOrigin.seen.getFirst().userHeader());

        // CONNECT with a 2-arg userAuthenticator also uses Authorization: Basic and rejects Proxy-Authorization.
        AtomicInteger tcpCount = new AtomicInteger();
        TestSupport.RawServer echo = TestSupport.rawServer(s -> {
            tcpCount.incrementAndGet();
            s.getInputStream().transferTo(s.getOutputStream());
            s.shutdownOutput();
        });
        closing.add(echo);
        Origin tcpOrigin = origin();
        HttpProxyServer tcpRelay = relay(r -> r
                .route(Route.hostSuffix(".relay.test"))
                .userAuthenticator((u, p) -> "alice".equals(u) && "pw".equals(p))
                .backend("priv").access(Access.users("alice")),
                null);
        agent(tcpRelay, "priv", "priv-t0ken", tcpOrigin, a -> a.tcpPorts(Set.of(echo.port())));
        String target = "priv.relay.test:" + echo.port();
        assertEquals(401, exchange(tcpRelay, "CONNECT", target, target,
                "Proxy-Authorization: " + basic("alice", "pw")).status());
        assertEquals(0, tcpCount.get());
        try (Socket s = new Socket(TestSupport.LOOPBACK, tcpRelay.getListenAddress().getPort())) {
            s.setSoTimeout(20_000);
            Reply okConnect = exchangeOn(s, "CONNECT", target, target,
                    "Authorization: " + basic("alice", "pw"));
            assertEquals(200, okConnect.status());
            OutputStream out = s.getOutputStream();
            out.write("hi".getBytes(UTF_8));
            out.flush();
            s.shutdownOutput();
            assertEquals("hi", new String(s.getInputStream().readAllBytes(), UTF_8));
        }
        assertEquals(1, tcpCount.get());
    }

    @Test
    void originBasicRejectsControlCharactersPerRfc7617() throws Exception {
        // ofUsers rejects ASCII control characters (0x00-0x1F, 0x7F) in user names and passwords.
        for (String bad : List.of("alice\r\nbad", "alice\0", "alice\t", "alice\u001f", "alice\u007f")) {
            assertThrows(IllegalArgumentException.class, () -> OriginBasicAuthenticator.ofUsers(Map.of(bad, "pw")),
                    "ofUsers must reject CTL in user name: " + bad);
            assertThrows(IllegalArgumentException.class, () -> OriginBasicAuthenticator.ofUsers(Map.of("alice", bad)),
                    "ofUsers must reject CTL in password: " + bad);
        }

        // Direct authenticate(user, password) and request authenticate(req, flow) reject CTLs before invoking validator.
        AtomicInteger calls = new AtomicInteger();
        OriginBasicAuthenticator permissive = OriginBasicAuthenticator.of((u, p) -> {
            calls.incrementAndGet();
            return true;
        });
        assertFalse(permissive.authenticate("alice\r\nbad", "pw"));
        assertFalse(permissive.authenticate("alice", "pw\0"));
        assertFalse(permissive.authenticate("alice", "pw\t"));
        assertFalse(permissive.authenticate("alice\u007f", "pw"));
        assertFalse(permissive.authenticate("bad:user", "pw"));
        assertEquals(0, calls.get(), "validator must not be called for CTL or ':' inputs");

        for (String[] pair : List.of(
                new String[] {"alice\r\n/fake 200 admin", "pw"},
                new String[] {"alice\0", "pw"},
                new String[] {"alice\t", "pw"},
                new String[] {"alice\u001f", "pw"},
                new String[] {"alice\u007f", "pw"},
                new String[] {"alice", "pw\r\nbad"},
                new String[] {"alice", "pw\0"},
                new String[] {"alice", "pw\t"},
                new String[] {"alice", "pw\u007f"})) {
            HttpRequest req = new DefaultHttpRequest(HttpVersion.HTTP_1_1, HttpMethod.GET, "/");
            req.headers().set(HttpHeaderNames.AUTHORIZATION, basic(pair[0], pair[1]));
            assertTrue(permissive.authenticate(req, null) instanceof AuthResult.Rejected,
                    "RFC 7617 rejects CTL in Basic credentials");
        }
        HttpRequest badUtf8 = new DefaultHttpRequest(HttpVersion.HTTP_1_1, HttpMethod.GET, "/");
        badUtf8.headers().set(HttpHeaderNames.AUTHORIZATION,
                "Basic " + Base64.getEncoder().encodeToString(new byte[] {(byte) 0xff, ':', 'p', 'w'}));
        assertTrue(permissive.authenticate(badUtf8, null) instanceof AuthResult.Rejected,
                "malformed UTF-8 in Basic credentials is rejected");
        assertEquals(0, calls.get(), "validator must not be called for rejected Basic headers");

        // End-to-end on a relay: CTL user-id gets 401 instead of 200 with omitted MicroProxy-User.
        Origin privOrigin = origin();
        HttpProxyServer relay = relay(r -> r
                .route(Route.hostSuffix(".relay.test"))
                .userAuthenticator(permissive)
                .backend("priv").access(Access.AUTHENTICATED),
                null);
        agent(relay, "priv", "priv-t0ken", privOrigin, a -> a.forwardUser(true));

        Reply crlfUser = exchange(relay, "GET", "priv.relay.test", "/ctl-user",
                "Authorization: " + basic("alice\r\n/fake 200 admin", "pw"));
        assertEquals(401, crlfUser.status(), "CTL user-id must be rejected with 401");
        assertNotNull(crlfUser.header("www-authenticate"));
        assertEquals(0, privOrigin.count.get(), "origin must not receive CTL-authenticated request");

        Reply nulPw = exchange(relay, "GET", "priv.relay.test", "/ctl-pw",
                "Authorization: " + basic("alice", "pw\0bad"));
        assertEquals(401, nulPw.status(), "CTL password must be rejected with 401");
        assertEquals(0, privOrigin.count.get());

        // Printable ASCII spaces remain valid per RFC 7617 and forward MicroProxy-User.
        Reply validSpace = exchange(relay, "GET", "priv.relay.test", "/ok-space",
                "Authorization: " + basic("alice", "pw with spaces"));
        assertEquals(200, validSpace.status());
        assertEquals(1, privOrigin.count.get());
        assertEquals("alice", privOrigin.seen.getFirst().userHeader());
    }
}

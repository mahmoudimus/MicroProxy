package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.sun.net.httpserver.HttpServer;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.microproxy.cache.HttpCache;
import org.microproxy.extras.AccessLogFormat;
import org.microproxy.extras.ExternalAuthorization;
import org.microproxy.extras.RequestMirror;
import org.microproxy.frames.FrameDirection;
import org.microproxy.frames.Http2Frame;
import org.microproxy.http.HttpRequest;
import org.microproxy.tls.SelfSignedSslContextSource;

/**
 * What a reverse proxy and a relay tell their servers of the client: what the proxy knows, and nothing that
 * the client says of itself, by whatever way it says it ({@link ForwardedHeadersAction}).
 */
@Timeout(value = 60, unit = TimeUnit.SECONDS)
class ForwardedHeadersTest {

    /** Every field a server may believe, claimed by the client. */
    private static final List<String> CLAIMS = List.of("X-Forwarded-For: 6.6.6.6", "x-forwarded-for: 6.6.6.7", "X-Forwarded-Proto: https",
            "X-Forwarded-Host: evil.test", "X-Forwarded-Port: 666", "X-Forwarded-Prefix: /evil", "X-Forwarded-Server: evil",
            "X-Forwarded-User: evil", "X-Forwarded: for=6.6.6.6", "Forwarded: for=6.6.6.6;proto=https;host=evil.test", "X-Real-IP: 6.6.6.6",
            "X-REAL-ip: 6.6.6.6");
    private static final String FROM_LOOPBACK = "x-forwarded-for: 127.0.0.1 | x-forwarded-proto: http";

    private final List<AutoCloseable> closing = new ArrayList<>();
    private final BlockingQueue<String> served = new LinkedBlockingQueue<>();
    private int port;

    @BeforeEach
    void startServer() {
        TestSupport.RawServer raw = HeadersWithUnderscoresTest.recordingOrigin(served, new AtomicInteger());
        closing.add(raw);
        port = raw.port();
    }

    @AfterEach
    void stop() throws Exception {
        for (AutoCloseable c : closing.reversed()) c.close();
    }

    private HttpProxyServer start(HttpProxyServerBootstrap b) {
        HttpProxyServer proxy = b.start();
        closing.add(proxy::abort);
        return proxy;
    }

    private HttpProxyServerBootstrap reverse() {
        return TestBootstrap.bootstrap().withPort(0).withReverseProxy("http://127.0.0.1:" + port);
    }

    private HttpProxyServerBootstrap behindAHop() {
        return reverse().withTrustedProxies("127.0.0.0/8", "10.0.0.0/8");
    }

    private HttpProxyServerBootstrap routes(String... routes) {
        List<UpstreamCluster> clusters = List.of(UpstreamCluster.parse("web=http://127.0.0.1:" + port));
        return TestBootstrap.bootstrap().withPort(0).withReverseRoutes(ReverseRoutes.of(
                java.util.stream.Stream.of(routes).map(r -> ReverseRoutes.Route.parse(r, clusters)).toList()));
    }

    /** The fields of {@code head}, a request as a server got it, that tell of its client; sorted, names in lower case. */
    private static String told(String head) {
        TreeMap<String, String> told = new TreeMap<>();
        for (String line : head.split("\r\n")) {
            int colon = line.indexOf(':');
            if (colon < 0) continue;
            String name = line.substring(0, colon).toLowerCase(Locale.ROOT);
            String known = name.replace('_', '-');
            if (known.startsWith("x-forwarded") || known.equals("forwarded") || known.equals("x-real-ip")) {
                told.merge(name, line.substring(colon + 1).strip(), (a, b) -> a + " AND " + b);
            }
        }
        return String.join(" | ", told.entrySet().stream().map(e -> e.getKey() + ": " + e.getValue()).toList());
    }

    private String told() throws InterruptedException {
        String head = served.poll(20, TimeUnit.SECONDS);
        return head == null ? "the server got no request" : told(head);
    }

    private static String send(HttpProxyServer proxy, String host, List<String> fields) throws Exception {
        String answer = TestSupport.rawExchange(proxy.getListenAddress(), "GET /page HTTP/1.1\r\nHost: " + host + "\r\nConnection: close\r\n"
                + String.join("", fields.stream().map(f -> f + "\r\n").toList()) + "\r\n");
        assertTrue(answer.startsWith("HTTP/1.1 200"), answer);
        return answer;
    }

    private String told(HttpProxyServer proxy, String host, String... fields) throws Exception {
        send(proxy, host, List.of(fields));
        return told();
    }

    private String told(HttpProxyServerBootstrap b, String... fields) throws Exception {
        return told(start(b), "site.test", fields);
    }

    // ---- what a client says of itself -----------------------------------------------------------

    @Test
    void nothingAClientSaysOfItselfReachesTheServer() throws Exception {
        assertEquals(FROM_LOOPBACK, told(reverse(), CLAIMS.toArray(String[]::new)));
        assertEquals(FROM_LOOPBACK, told(reverse()));
        // A hop that is not named as trusted is a client.
        assertEquals(FROM_LOOPBACK, told(reverse().withTrustedProxies("10.0.0.0/8"), CLAIMS.toArray(String[]::new)));
        assertEquals(FROM_LOOPBACK, told(routes("any -> web"), CLAIMS.toArray(String[]::new)));
    }

    @Test
    void norDoesItInAnotherSpelling() throws Exception {
        HttpProxyServer proxy = start(reverse().withHeadersWithUnderscoresAction(HeadersWithUnderscoresAction.ALLOW));
        assertEquals(FROM_LOOPBACK, told(proxy, "site.test", "X_Forwarded_For: 6.6.6.6", "x_real_ip: 6.6.6.6", "X-Forwarded_Host: evil.test",
                "X_FORWARDED-PROTO: https"));
    }

    @Test
    void aHeaderThatAConnectionTokenNamesIsStillSet() throws Exception {
        String[] fields = {"X-Forwarded-For: 6.6.6.6", "Connection: x-forwarded-for, X-Forwarded-Proto, Forwarded"};
        assertEquals(FROM_LOOPBACK, told(reverse(), fields));
        // Also where the operator lets tokens remove these fields.
        assertEquals(FROM_LOOPBACK, told(reverse().plusProtectedHeaders("!x-forwarded-*", "!forwarded"), fields));
    }

    @Test
    void norInItsTrailers() throws Exception {
        for (HeadersWithUnderscoresAction underscores : List.of(HeadersWithUnderscoresAction.ALLOW, HeadersWithUnderscoresAction.DROP_HEADER)) {
            HttpProxyServer proxy = start(reverse().withHeadersWithUnderscoresAction(underscores));
            String answer = TestSupport.rawExchange(proxy.getListenAddress(), "POST /t HTTP/1.1\r\nHost: x\r\nConnection: close\r\n"
                    + "Transfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\nX-Forwarded-For: 6.6.6.6\r\nX_Real_IP: 6.6.6.6\r\nForwarded: for=6.6.6.6\r\n"
                    + "X-Client-Cert: evil\r\nX-Keep: yes\r\n\r\n");
            assertTrue(answer.startsWith("HTTP/1.1 200"), answer);
            String request = served.poll(20, TimeUnit.SECONDS);
            assertTrue(request.endsWith("\r\n0\r\nX-Keep: yes\r\n\r\n"), request);
            assertEquals(FROM_LOOPBACK, told(request));
        }
    }

    @Test
    void theSameHoldsOverHttp2AndHttp3() throws Exception {
        String[] claims = CLAIMS.stream().flatMap(c -> java.util.stream.Stream.of(c.split(": ", 2)[0].toLowerCase(Locale.ROOT), c.split(": ", 2)[1]))
                .toArray(String[]::new);
        HttpProxyServer proxy = start(reverse().withHttp2Cleartext(true));
        try (H2TestClient c = H2TestClient.cleartext(proxy.getListenAddress(), "site.test").handshake()) {
            for (int stream = 1; stream < 6; stream += 2) {
                c.get(stream, "/page", claims);
                assertEquals(200, c.response(stream).status());
                assertEquals(FROM_LOOPBACK, told());
            }
        }
        SelfSignedSslContextSource tls = new SelfSignedSslContextSource();
        HttpProxyServer http3 = start(reverse().withSslContextSource(tls).withHttp3(true));
        H3TestClient.Options options = new H3TestClient.Options();
        options.authority = "site.test";
        try (H3TestClient c = H3TestClient.connect(new InetSocketAddress(TestSupport.LOOPBACK, http3.getListenAddress().getPort()),
                "localhost", tls.getCertificate(), options)) {
            List<io.github.mahmoudimus.http3.HeaderField> head = new ArrayList<>();
            for (String s : List.of(":method GET", ":scheme https", ":authority site.test", ":path /page")) {
                head.add(new io.github.mahmoudimus.http3.HeaderField(s.split(" ")[0], s.split(" ")[1]));
            }
            for (int i = 0; i < claims.length; i += 2) {
                String value = claims[i].equals("x-forwarded-proto") ? "http" : claims[i + 1];
                head.add(new io.github.mahmoudimus.http3.HeaderField(claims[i], value));
            }
            assertEquals(200, c.readResponse(c.send(head, true)).status());
        }
        assertEquals("x-forwarded-for: 127.0.0.1 | x-forwarded-proto: https", told());
    }

    @Test
    void forwardProxiesAndTheirServersKeepWhatWasSent() throws Exception {
        HttpProxyServer proxy = start(TestBootstrap.bootstrap().withPort(0));
        String answer = TestSupport.rawExchange(proxy.getListenAddress(), "GET http://127.0.0.1:" + port + "/ HTTP/1.1\r\nHost: x\r\n"
                + "Connection: close\r\nX-Forwarded-For: 6.6.6.6\r\nX-Real-IP: 6.6.6.6\r\n\r\n");
        assertTrue(answer.startsWith("HTTP/1.1 200"), answer);
        assertEquals("x-forwarded-for: 6.6.6.6 | x-real-ip: 6.6.6.6", told());
    }

    // ---- what a trusted hop says ----------------------------------------------------------------

    @Test
    void aTrustedHopIsBelievedAsFarAsItsAddressesGo() throws Exception {
        HttpProxyServer proxy = start(behindAHop());
        Map<String, String> chains = new TreeMap<>(Map.of(
                "203.0.113.9", "203.0.113.9, 127.0.0.1",
                // The client's own claim, which the first hop appended to.
                "6.6.6.6, 203.0.113.9", "203.0.113.9, 127.0.0.1",
                "6.6.6.6, 203.0.113.9, 10.0.0.7", "203.0.113.9, 10.0.0.7, 127.0.0.1",
                "10.0.0.8, 10.0.0.7", "10.0.0.8, 10.0.0.7, 127.0.0.1",
                "6.6.6.6, unknown, 10.0.0.7", "10.0.0.7, 127.0.0.1",
                "6.6.6.6, evil", "127.0.0.1",
                "[2001:db8::7]:4711", "[2001:db8::7]:4711, 127.0.0.1"));
        for (Map.Entry<String, String> e : chains.entrySet()) {
            assertEquals("x-forwarded-for: " + e.getValue() + " | x-forwarded-proto: http", told(proxy, "a", "X-Forwarded-For: " + e.getKey()), e.getKey());
        }
        // Two lines are one list.
        assertEquals("x-forwarded-for: 203.0.113.9, 10.0.0.7, 127.0.0.1 | x-forwarded-proto: http",
                told(proxy, "a", "X-Forwarded-For: 6.6.6.6, 203.0.113.9", "X-Forwarded-For: 10.0.0.7"));
    }

    @Test
    void itsOtherFieldsStayAndTheSchemeIsOne() throws Exception {
        HttpProxyServer proxy = start(behindAHop().withHeadersWithUnderscoresAction(HeadersWithUnderscoresAction.ALLOW));
        assertEquals("x-forwarded-for: 203.0.113.9, 127.0.0.1 | x-forwarded-host: shop.test | x-forwarded-port: 443 | x-forwarded-proto: https",
                told(proxy, "a", "X-Forwarded-For: 203.0.113.9", "X-Forwarded-Proto: http, HTTPS", "X-Forwarded-Host: shop.test",
                        "X-Forwarded-Port: 443", "Forwarded: for=6.6.6.6", "X-Real-IP: 6.6.6.6", "X_Forwarded_Host: evil.test"));
        // What cannot be read is no https.
        assertEquals(FROM_LOOPBACK, told(proxy, "a", "X-Forwarded-Proto: https, gopher"));
    }

    @Test
    void whereHopsWriteForwardedThatIsTheOneField() throws Exception {
        assertEquals("forwarded: for=127.0.0.1;proto=http", told(reverse().withTrustedProxyHeader("forwarded"), CLAIMS.toArray(String[]::new)));
        HttpProxyServer proxy = start(behindAHop().withTrustedProxyHeader("forwarded"));
        assertEquals("forwarded: for=203.0.113.9;proto=https;host=shop.test, for=127.0.0.1;proto=https",
                told(proxy, "a", "Forwarded: for=6.6.6.6, for=203.0.113.9;proto=https;host=shop.test", "X-Forwarded-For: 6.6.6.6",
                        "X-Forwarded-Host: evil.test"));
        // A quote the client left open is not in the way of what is appended here.
        assertEquals("forwarded: for=203.0.113.9;proto=http, for=127.0.0.1;proto=http",
                told(proxy, "a", "Forwarded: for=6.6.6.6;proto=https;by=\"x, for=203.0.113.9;proto=http"));
        assertEquals("forwarded: for=127.0.0.1;proto=http", told(proxy, "a", "Forwarded: for=6.6.6.6;proto=https;by=\"x"));
    }

    @Test
    void theAddressIsTheOneThatLimitsAndLogsKnow() throws Exception {
        HttpProxyServer proxy = start(reverse().withAcceptProxyProtocol(true).withProxyProtocolTrustedSources("127.0.0.0/8"));
        String answer = TestSupport.rawExchange(proxy.getListenAddress(), "PROXY TCP4 203.0.113.9 192.0.2.1 5000 80\r\n"
                + "GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\nX-Forwarded-For: 6.6.6.6\r\n\r\n");
        assertTrue(answer.startsWith("HTTP/1.1 200"), answer);
        assertEquals("x-forwarded-for: 203.0.113.9 | x-forwarded-proto: http", told());
    }

    // ---- the host -------------------------------------------------------------------------------

    @Test
    void theClientsHostIsToldOnlyWhereARouteNamesItOrTheOperatorWants() throws Exception {
        HttpProxyServer proxy = start(routes("host:site.test prefix:/a -> web", "any -> web"));
        assertEquals("x-forwarded-for: 127.0.0.1 | x-forwarded-host: site.test | x-forwarded-proto: http", told(proxy, "Site.TEST"));
        // The port is the client's choice: no route looks at it.
        assertEquals("x-forwarded-for: 127.0.0.1 | x-forwarded-host: site.test | x-forwarded-proto: http", told(proxy, "site.test:666"));
        assertEquals(FROM_LOOPBACK, told(proxy, "evil.test", "X-Forwarded-Host: site.test"));
        assertEquals("x-forwarded-for: 127.0.0.1 | x-forwarded-host: any.test:81 | x-forwarded-proto: http",
                told(start(reverse().withForwardedHost(true)), "any.test:81", "X-Forwarded-Host: evil.test"));
        assertEquals("forwarded: for=127.0.0.1;proto=http;host=\"any.test:81\"",
                told(start(reverse().withForwardedHost(true).withTrustedProxyHeader("forwarded")), "any.test:81"));
        // A trusted hop knows the name its client asked for.
        assertEquals("x-forwarded-for: 127.0.0.1 | x-forwarded-host: shop.test | x-forwarded-proto: http",
                told(start(behindAHop().withForwardedHost(true)), "inner.test", "X-Forwarded-Host: shop.test"));
    }

    // ---- the other choices ----------------------------------------------------------------------

    @Test
    void theOperatorMayKeepTheFieldsOrSendNone() throws Exception {
        assertEquals("forwarded: for=6.6.6.6 | x-forwarded-for: 6.6.6.6 | x-real-ip: 6.6.6.6",
                told(reverse().withForwardedHeaders(ForwardedHeadersAction.KEEP), "X-Forwarded-For: 6.6.6.6", "Forwarded: for=6.6.6.6",
                        "X-Real-IP: 6.6.6.6"));
        assertEquals("", told(reverse().withForwardedHeaders(ForwardedHeadersAction.NONE), CLAIMS.toArray(String[]::new)));
        assertEquals("", told(behindAHop().withForwardedHeaders(ForwardedHeadersAction.NONE), CLAIMS.toArray(String[]::new)));
        for (ForwardedHeadersAction action : List.of(ForwardedHeadersAction.KEEP, ForwardedHeadersAction.NONE)) {
            assertTrue(assertThrows(IllegalStateException.class, () -> reverse().withForwardedHeaders(action).withForwardedHost(true).start())
                    .getMessage().contains("--forwarded-host"));
        }
        assertEquals(ForwardedHeadersAction.NONE, ForwardedHeadersAction.parse(" None "));
        assertThrows(IllegalArgumentException.class, () -> ForwardedHeadersAction.parse("append"));
    }

    /** The scheme a trusted hop told picks the route also where the server is not told. */
    @Test
    void theRouteGoesByTheSchemeWhateverIsSent() throws Exception {
        HttpProxyServer proxy = start(routes("scheme:http -> https_redirect:true", "any -> web").withTrustedProxies("127.0.0.1")
                .withForwardedHeaders(ForwardedHeadersAction.NONE));
        assertEquals("", told(proxy, "a.test", "X-Forwarded-Proto: https"));
        assertTrue(TestSupport.rawExchange(proxy.getListenAddress(), "GET / HTTP/1.1\r\nHost: a.test\r\nConnection: close\r\n\r\n")
                .startsWith("HTTP/1.1 301"));
    }

    // ---- who else sees it, and changes it -------------------------------------------------------

    @Test
    void filtersTrackersAndTheLogSeeItAndFiltersWin() throws Exception {
        List<String> seen = new CopyOnWriteArrayList<>();
        RecordedFlows flows = new RecordedFlows();
        HttpProxyServer proxy = start(reverse().plusActivityTracker(flows).plusActivityTracker(new ActivityTrackerAdapter() {
            @Override
            public void requestReceivedFromClient(FlowContext flow, HttpRequest request) {
                seen.add("tracker " + request.headers().getAll("X-Forwarded-For"));
            }
        }).withFiltersSource(HttpFilters.builder().onRequest(r -> {
            seen.add("filter " + r.headers().getAll("X-Forwarded-For"));
            r.headers().set("X-Forwarded-For", "by the filter");
            r.headers().set("X-Real-IP", "by the filter");
            r.headers().remove("X-Forwarded-Proto");
            return null;
        }).build()));
        assertEquals("x-forwarded-for: by the filter | x-real-ip: by the filter", told(proxy, "a", "X-Forwarded-For: 6.6.6.6"));
        assertEquals(List.of("tracker [127.0.0.1]", "filter [127.0.0.1]"), seen);
        assertEquals("127.0.0.1", AccessLogFormat.envoy("%REQ(X-FORWARDED-FOR)%").format(flows.await(FlowRecord.Kind.HTTP1)));
    }

    /** Each connection is one client's here; its requests are each told of anew, and none twice. */
    @Test
    void aSecondRequestAndASecondAttemptAreToldOnce() throws Exception {
        HttpProxyServer proxy = start(behindAHop());
        try (Socket s = RawProxyClient.open(proxy.getListenAddress())) {
            RawProxyClient.exchange(s, "GET /1 HTTP/1.1\r\nHost: a\r\nX-Forwarded-For: 203.0.113.9\r\n\r\n");
            assertEquals("x-forwarded-for: 203.0.113.9, 127.0.0.1 | x-forwarded-proto: http", told());
            RawProxyClient.exchange(s, "GET /2 HTTP/1.1\r\nHost: a\r\n\r\n");
            assertEquals(FROM_LOOPBACK, told());
        }
        BlockingQueue<String> attempts = new LinkedBlockingQueue<>();
        AtomicInteger n = new AtomicInteger();
        TestSupport.RawServer failing = TestSupport.rawServer(s -> {
            while (true) {
                String head = TestSupport.readUntil(s.getInputStream(), "\r\n\r\n");
                if (!head.endsWith("\r\n\r\n")) return;
                attempts.add(head);
                TestSupport.write(s.getOutputStream(), "HTTP/1.1 " + (n.incrementAndGet() < 3 ? "503 No" : "200 OK") + "\r\nContent-Length: 0\r\n\r\n");
            }
        });
        closing.add(failing);
        send(start(TestBootstrap.bootstrap().withPort(0).withReverseProxy("http://127.0.0.1:" + failing.port()).withTrustedProxies("127.0.0.1")
                .withRetryPolicy(RetryPolicy.builder().retryOn(RetryPolicy.RetryOn.FIVE_XX).numRetries(3).build())), "a", List.of("X-Forwarded-For: 203.0.113.9"));
        assertEquals(3, attempts.size());
        for (String head : attempts) assertEquals("x-forwarded-for: 203.0.113.9, 127.0.0.1 | x-forwarded-proto: http", told(head));
    }

    @Test
    void aMirrorGetsTheSameWordAndAnAuthorizationServiceItsOwn() throws Exception {
        BlockingQueue<String> mirrored = new LinkedBlockingQueue<>();
        TestSupport.RawServer mirror = HeadersWithUnderscoresTest.recordingOrigin(mirrored, new AtomicInteger());
        closing.add(mirror);
        BlockingQueue<String> asked = new LinkedBlockingQueue<>();
        TestSupport.RawServer service = HeadersWithUnderscoresTest.recordingOrigin(asked, new AtomicInteger());
        closing.add(service);
        HttpProxyServer proxy = start(reverse().withRequestMirror(RequestMirror.of("127.0.0.1:" + mirror.port()))
                .withFiltersSource(ExternalAuthorization.builder().timeout(Duration.ofSeconds(20)).destinationPolicy(DestinationPolicy.permitAll())
                        .service(URI.create("http://127.0.0.1:" + service.port())).allowedRequestHeaders("x-forwarded-for", "x-real-ip").build()));
        assertEquals(FROM_LOOPBACK, told(proxy, "a", CLAIMS.toArray(String[]::new)));
        assertEquals(FROM_LOOPBACK, told(mirrored.poll(20, TimeUnit.SECONDS)));
        String check = told(asked.poll(20, TimeUnit.SECONDS));
        assertTrue(check.startsWith("x-forwarded-for: 127.0.0.1 | ") && !check.contains("6.6.6.6"), check);
    }

    // ---- upgrades and relays --------------------------------------------------------------------

    @Test
    void aWebSocketsServerIsToldTheSame() throws Exception {
        WebSocketTestSupport.EchoServer server = new WebSocketTestSupport.EchoServer();
        closing.add(server);
        HttpProxyServer proxy = start(TestBootstrap.bootstrap().withPort(0).withReverseProxy("http://127.0.0.1:" + server.raw().port()));
        try (Socket s = RawProxyClient.open(proxy.getListenAddress())) {
            TestSupport.write(s.getOutputStream(), "GET /chat HTTP/1.1\r\nHost: a\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                    + "Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nX-Forwarded-For: 6.6.6.6\r\nX-Real-IP: 6.6.6.6\r\n\r\n");
            assertTrue(TestSupport.readUntil(s.getInputStream(), "\r\n\r\n").startsWith("HTTP/1.1 101"));
        }
        TestSupport.eventually("the server has read the request", () -> server.upgradeRequest != null);
        assertEquals(FROM_LOOPBACK, told(server.upgradeRequest));
    }

    @Test
    void aRelayTellsAndItsAgentLeavesThat() throws Exception {
        List<String> tunnel = new CopyOnWriteArrayList<>();
        try (ReverseTunnelHarness h = ReverseTunnelHarness.builder("http://127.0.0.1:" + port)
                .relay(b -> b.withAcceptProxyProtocol(true).withProxyProtocolTrustedSources("127.0.0.0/8").withForwardedHost(true).withHttp2Cleartext(true))
                .agentOptions(o -> o.tcpPorts(Set.of(port)))
                .agent(b -> b.withFrameInterceptor((frame, direction, ctx) -> {
                    if (direction == FrameDirection.FROM_CLIENT && frame instanceof Http2Frame.Headers head && head.get(":method") != null) {
                        tunnel.add(head.get(":method") + " " + head.get("x-forwarded-for") + " " + head.get("x-real-ip"));
                    }
                    return frame;
                })).start()) {
            String from = "PROXY TCP4 203.0.113.9 192.0.2.1 5000 80\r\n";
            String claims = "X-Forwarded-For: 6.6.6.6\r\nX-Forwarded-Host: evil.test\r\nX-Real-IP: 6.6.6.6\r\n\r\n";
            String answer = TestSupport.rawExchange(h.userAddress(), from + "GET / HTTP/1.1\r\nHost: nb.test\r\nConnection: close\r\n" + claims);
            assertTrue(answer.startsWith("HTTP/1.1 200"), answer);
            assertEquals("x-forwarded-for: 203.0.113.9 | x-forwarded-host: nb.test | x-forwarded-proto: http", told());
            try (Socket s = new Socket(TestSupport.LOOPBACK, h.userAddress().getPort())) {
                TestSupport.write(s.getOutputStream(), from + "CONNECT nb.test:" + port + " HTTP/1.1\r\nHost: nb.test:" + port + "\r\n" + claims);
                assertTrue(TestSupport.readUntil(s.getInputStream(), "\r\n\r\n").startsWith("HTTP/1.1 200"));
            }
            // (Of a CONNECT no such field crosses: the agent opens the port, and no server reads one.)
            assertEquals(List.of("GET 203.0.113.9 null", "CONNECT null null"), tunnel);
        }
    }

    // ---- the cache ------------------------------------------------------------------------------

    private final AtomicInteger pages = new AtomicInteger();

    /** A server whose pages say how it was told the client came, and are for all to keep. */
    private HttpServer pages() {
        HttpServer server = TestSupport.origin(x -> {
            byte[] page = (pages.incrementAndGet() + " " + x.getRequestHeaders().getFirst("X-Forwarded-Proto") + " "
                    + x.getRequestHeaders().getFirst("X-Forwarded-Host") + " " + x.getRequestHeaders().getFirst("Forwarded")).getBytes(StandardCharsets.UTF_8);
            x.getResponseHeaders().set("Cache-Control", "public, max-age=600");
            x.sendResponseHeaders(200, page.length);
            x.getResponseBody().write(page);
            x.close();
        });
        closing.add(() -> server.stop(0));
        return server;
    }

    private HttpProxyServer caching(HttpCache cache, java.util.function.UnaryOperator<HttpProxyServerBootstrap> more) {
        return start(more.apply(TestBootstrap.bootstrap().withPort(0).withReverseProxy("http://127.0.0.1:" + pages().getAddress().getPort())
                .withTrustedProxies("127.0.0.0/8").withHttpCache(cache)));
    }

    private static String page(HttpProxyServer proxy, String method, String host, String... fields) throws Exception {
        String answer = TestSupport.rawExchange(proxy.getListenAddress(), method + " /page HTTP/1.1\r\nHost: " + host + "\r\nConnection: close\r\n"
                + String.join("", java.util.stream.Stream.of(fields).map(f -> f + "\r\n").toList()) + "\r\n");
        return answer.substring(answer.indexOf("\r\n\r\n") + 4);
    }

    /** A server may show a page to one address, and does not think of a cache. */
    @Test
    void aPageForOneAddressIsKeptOnlyIfTheServerSaysHowLong() throws Exception {
        for (String field : List.of("X-Forwarded-For", "Forwarded")) {
            for (String control : new String[] {null, "must-revalidate", "max-age=600", "s-maxage=600", "public"}) {
                HttpServer server = TestSupport.origin(x -> {
                    String told = String.valueOf(x.getRequestHeaders().getFirst(field));
                    byte[] page = (told.contains("203.0.113.1") ? "for the administrator" : "for others").getBytes(StandardCharsets.UTF_8);
                    x.getResponseHeaders().set("Last-Modified", "Mon, 01 Jan 2001 00:00:00 GMT");
                    x.getResponseHeaders().set("ETag", "\"1\"");
                    if (control != null) x.getResponseHeaders().set("Cache-Control", control);
                    x.sendResponseHeaders(200, page.length);
                    x.getResponseBody().write(page);
                    x.close();
                });
                closing.add(() -> server.stop(0));
                for (boolean harmless : new boolean[] {false, true}) {
                    HttpCache cache = harmless ? HttpCache.builder().harmlessFields(field).build() : HttpCache.builder().build();
                    HttpProxyServer proxy = start(TestBootstrap.bootstrap().withPort(0).withReverseProxy("http://127.0.0.1:" + server.getAddress().getPort())
                            .withTrustedProxies("127.0.0.0/8").withTrustedProxyHeader(field).withHttpCache(cache));
                    String prefix = field + (field.equals("Forwarded") ? ": for=" : ": ");
                    assertEquals("for the administrator", page(proxy, "GET", "a", prefix + "203.0.113.1"));
                    boolean kept = harmless || control != null && !control.equals("must-revalidate");
                    assertEquals(kept ? "for the administrator" : "for others", page(proxy, "GET", "a", prefix + "203.0.113.2"),
                            field + " " + control + " " + harmless);
                }
            }
        }
    }

    /** Where there was none before, too: the cache would know nothing of it. */
    @Test
    void aHostThatAFilterAddsHasPagesOfItsOwn() throws Exception {
        HttpProxyServer proxy = caching(HttpCache.builder().build(), b -> b.plusFiltersSource(HttpFilters.builder().onRequest(r -> {
            if (r.headers().contains("Site")) r.headers().set("X-Forwarded-Host", r.headers().get("Site"));
            return null;
        }).build()));
        assertEquals("1 http evil.test null", page(proxy, "GET", "a", "Site: evil.test"));
        assertEquals("2 http null null", page(proxy, "GET", "a"));
        assertEquals("3 https evil.test null", page(proxy, "GET", "a", "Site: evil.test", "X-Forwarded-Proto: https"));
        assertEquals("1 http evil.test null", page(proxy, "GET", "a", "Site: evil.test"));
        page(proxy, "DELETE", "a");
        assertEquals("5 http evil.test null", page(proxy, "GET", "a", "Site: evil.test"));
    }

    /** Else a reverse proxy's cache would keep a page for each client, or none. */
    @Test
    void theAddressKeepsNoPageFromOthers() throws Exception {
        HttpProxyServer proxy = caching(HttpCache.builder().build(), b -> b);
        assertEquals("1 http null null", page(proxy, "GET", "a", "X-Forwarded-For: 203.0.113.1"));
        assertEquals("1 http null null", page(proxy, "GET", "a", "X-Forwarded-For: 203.0.113.2"));
        assertEquals("1 http null null", page(proxy, "GET", "a"));
        HttpProxyServer other = caching(HttpCache.builder().build(), b -> b.withTrustedProxyHeader("forwarded"));
        String first = page(other, "GET", "a", "Forwarded: for=203.0.113.1;proto=https");
        assertTrue(first.startsWith("2 null null for=203.0.113.1"), first);
        assertEquals(first, page(other, "GET", "a", "Forwarded: for=\"[2001:db8::7]\";proto=https"));
    }

    @Test
    void aPageForOneSchemeIsNotGivenToTheOther() throws Exception {
        // Also where the operator called the field harmless, for a hop that wrote over the client's.
        for (HttpCache cache : List.of(HttpCache.builder().build(), HttpCache.builder().harmlessFields("X-Forwarded-Proto", "Forwarded").build())) {
            pages.set(0);
            HttpProxyServer proxy = caching(cache, b -> b);
            assertEquals("1 http null null", page(proxy, "GET", "a"));
            assertEquals("2 https null null", page(proxy, "GET", "a", "X-Forwarded-Proto: https"));
            assertEquals("1 http null null", page(proxy, "GET", "a"));
            assertEquals("2 https null null", page(proxy, "GET", "a", "X-Forwarded-Proto: https"));
            // A change through one is a change of the page.
            page(proxy, "DELETE", "a", "X-Forwarded-Proto: https");
            assertEquals("4 http null null", page(proxy, "GET", "a"));
            assertEquals("5 https null null", page(proxy, "GET", "a", "X-Forwarded-Proto: https"));
        }
        pages.set(0);
        HttpProxyServer other = caching(HttpCache.builder().build(), b -> b.withTrustedProxyHeader("forwarded"));
        String http = "Forwarded: for=203.0.113.1;proto=http";
        String https = "Forwarded: for=203.0.113.1;proto=https";
        assertTrue(page(other, "GET", "a", https).startsWith("1 "));
        assertTrue(page(other, "GET", "a", http).startsWith("2 "));
        assertTrue(page(other, "GET", "a", https).startsWith("1 "));
        page(other, "DELETE", "a", https);
        assertTrue(page(other, "GET", "a", http).startsWith("4 "));
        assertTrue(page(other, "GET", "a", https).startsWith("5 "));
        // A scheme that is none the proxy knows is a page of its own, too.
        assertTrue(page(other, "GET", "a", "Forwarded: for=203.0.113.1;proto=gopher").startsWith("6 "));
        assertTrue(page(other, "GET", "a", "Forwarded: for=203.0.113.1;proto=ftp").startsWith("7 "));
    }

    @Test
    void aPageForOneHostIsNotGivenToAnother() throws Exception {
        HttpProxyServer proxy = caching(HttpCache.builder().build(), b -> b.withForwardedHost(true));
        assertEquals("1 http evil.test null", page(proxy, "GET", "evil.test"));
        assertEquals("2 http site.test null", page(proxy, "GET", "site.test"));
        assertEquals("1 http evil.test null", page(proxy, "GET", "evil.test"));
        page(proxy, "DELETE", "site.test");
        assertEquals("4 http site.test null", page(proxy, "GET", "site.test"));
        // The host a trusted hop names, in its own field or in Forwarded.
        assertEquals("5 http b.test null", page(proxy, "GET", "site.test", "X-Forwarded-Host: b.test"));
        assertEquals("4 http site.test null", page(proxy, "GET", "site.test", "X-Forwarded-Host: site.test"));
        HttpProxyServer other = caching(HttpCache.builder().build(), b -> b.withTrustedProxyHeader("forwarded"));
        assertTrue(page(other, "GET", "a", "Forwarded: for=203.0.113.1;host=evil.test").startsWith("6 "));
        assertTrue(page(other, "GET", "a", "Forwarded: for=203.0.113.1;host=site.test").startsWith("7 "));
        assertTrue(page(other, "GET", "a", "Forwarded: for=203.0.113.1").startsWith("8 "));
        assertTrue(page(other, "GET", "a", "Forwarded: for=203.0.113.1;host=site.test").startsWith("7 "));
        // One value that looks like two is another page than those two.
        assertTrue(page(other, "GET", "a", "Forwarded: for=203.0.113.1;by=\"b;host=site.test\"").startsWith("9 "));
        assertTrue(page(other, "GET", "a", "Forwarded: for=203.0.113.1;by=b;host=site.test").startsWith("10 "));
    }

    /** A page for {@code fields} on the relay of {@code h}, whose agent has a cache. */
    private static String page(ReverseTunnelHarness h, String method, String... fields) throws Exception {
        return page(h.relay(), method, "a", fields);
    }

    private ReverseTunnelHarness cachingAgent(HttpCache cache, HttpServer server, java.util.function.Consumer<HttpProxyServerBootstrap> relay) {
        ReverseTunnelHarness h = ReverseTunnelHarness.builder("http://127.0.0.1:" + server.getAddress().getPort())
                .relay(b -> relay.accept(b.withTrustedProxies("127.0.0.0/8"))).agent(b -> b.withHttpCache(cache)).start();
        closing.add(h);
        return h;
    }

    /** The agent knows which fields are its relay's own. */
    @Test
    void anAgentsCacheTakesItsRelaysWord() throws Exception {
        ReverseTunnelHarness h = cachingAgent(HttpCache.builder().build(), pages(), b -> b.withForwardedHost(true));
        assertEquals("1 http a null", page(h, "GET", "X-Forwarded-For: 203.0.113.1"));
        assertEquals("1 http a null", page(h, "GET", "X-Forwarded-For: 203.0.113.2"));
        assertEquals("2 https a null", page(h, "GET", "X-Forwarded-Proto: https"));
        assertEquals("3 http b.test null", page(h, "GET", "X-Forwarded-Host: b.test"));
        assertEquals("1 http a null", page(h, "GET"));
        page(h, "DELETE", "X-Forwarded-Proto: https");
        assertEquals("5 http a null", page(h, "GET"));

        pages.set(0);
        ReverseTunnelHarness f = cachingAgent(HttpCache.builder().build(), pages(), b -> b.withTrustedProxyHeader("forwarded"));
        String first = page(f, "GET", "Forwarded: for=203.0.113.1;proto=https");
        assertTrue(first.startsWith("1 null null for=203.0.113.1;proto=https"), first);
        assertEquals(first, page(f, "GET", "Forwarded: for=203.0.113.2;proto=https"));
        assertTrue(page(f, "GET", "Forwarded: for=203.0.113.2;proto=http").startsWith("2 "));
        assertTrue(page(f, "GET", "Forwarded: for=203.0.113.2;proto=https;host=b.test").startsWith("3 "));
    }

    /** A user names the field itself, to have its claim taken for the relay's; and another hears of none of that. */
    @Test
    void aUserCannotSpeakForTheRelay() throws Exception {
        HttpServer server = TestSupport.origin(x -> {
            StringBuilder all = new StringBuilder(pages.incrementAndGet() + "");
            x.getRequestHeaders().forEach((n, v) -> {
                if (n.toLowerCase(Locale.ROOT).contains("forwarded")) all.append(' ').append(n.toLowerCase(Locale.ROOT)).append('=').append(String.join(",", v));
            });
            byte[] page = all.toString().getBytes(StandardCharsets.UTF_8);
            x.getResponseHeaders().set("Cache-Control", "public, max-age=600");
            x.sendResponseHeaders(200, page.length);
            x.getResponseBody().write(page);
            x.close();
        });
        closing.add(() -> server.stop(0));
        String[] claims = {"X-Forwarded-For: 6.6.6.6", "X-Forwarded-Host: evil.test", "MicroProxy-Forwarded: x-forwarded-for, x-forwarded-host",
                "MicroProxy_Forwarded: x-forwarded-for, x-forwarded-host"};
        for (HeadersWithUnderscoresAction underscores : List.of(HeadersWithUnderscoresAction.DROP_HEADER, HeadersWithUnderscoresAction.ALLOW)) {
            HttpCache cache = HttpCache.builder().build();
            ReverseTunnelHarness kept = cachingAgent(cache, server, b -> b.withForwardedHeaders(ForwardedHeadersAction.KEEP)
                    .withHeadersWithUnderscoresAction(underscores));
            String page = page(kept, "GET", claims);
            assertTrue(page.contains("evil.test") && !page.contains("microproxy"), page);
            assertEquals(0, cache.stats().stores(), "with keep they are the user's word");
        }
        // The one the relay sets ends at the agent, too.
        ReverseTunnelHarness h = cachingAgent(HttpCache.builder().build(), server, b -> {});
        String told = page(h, "GET", claims);
        assertFalse(told.contains("microproxy"), told);
    }

    /** With none the server is told no address, and the cache may guess as it always did. */
    @Test
    void anAgentsCacheGuessesALifetimeOnlyWhereNoAddressIsTold() throws Exception {
        for (ForwardedHeadersAction action : List.of(ForwardedHeadersAction.SET, ForwardedHeadersAction.NONE)) {
            HttpServer server = TestSupport.origin(x -> {
                byte[] page = String.valueOf(pages.incrementAndGet()).getBytes(StandardCharsets.UTF_8);
                x.getResponseHeaders().set("Last-Modified", "Mon, 01 Jan 2001 00:00:00 GMT");
                x.sendResponseHeaders(200, page.length);
                x.getResponseBody().write(page);
                x.close();
            });
            closing.add(() -> server.stop(0));
            ReverseTunnelHarness h = cachingAgent(HttpCache.builder().build(), server, b -> b.withForwardedHeaders(action));
            assertEquals(action == ForwardedHeadersAction.NONE, page(h, "GET").equals(page(h, "GET")), action.toString());
        }
    }

    /** What a relay's filter made of a field is no longer the relay's word. */
    @Test
    void whatARelaysFilterMadeOfItPassesTheAgentsCacheBy() throws Exception {
        HttpCache cache = HttpCache.builder().build();
        ReverseTunnelHarness h = cachingAgent(cache, pages(), b -> b.withFiltersSource(HttpFilters.builder().onRequest(r -> {
            if (r.headers().contains("Site")) r.headers().set("X-Forwarded-For", r.headers().get("Site"));
            return null;
        }).build()));
        page(h, "GET", "Site: evil");
        assertEquals(0, cache.stats().stores());
        page(h, "GET");
        assertEquals(1, cache.stats().stores());
    }

    @Test
    void whatAFilterMadeOfItIsNotKept() throws Exception {
        for (String field : List.of("X-Forwarded-For", "X-Forwarded-Proto")) {
            HttpCache cache = HttpCache.builder().build();
            HttpProxyServer proxy = caching(cache, b -> b.plusFiltersSource(HttpFilters.builder().onRequest(r -> {
                if (r.headers().contains("Group")) r.headers().set(field, r.headers().get("Group"));
                return null;
            }).build()));
            page(proxy, "GET", "a", "Group: evil");
            assertEquals(0, cache.stats().stores(), field);
            String kept = page(proxy, "GET", "a");
            assertFalse(kept.contains("evil"), kept);
            assertEquals(1, cache.stats().stores());
            page(proxy, "GET", "a", "Group: evil");
            assertEquals(0, cache.stats().hits(), field);
        }
        // Another field that a hop passes on is none the key tells of.
        HttpCache cache = HttpCache.builder().build();
        page(caching(cache, b -> b), "GET", "a", "X-Forwarded-Port: 444");
        assertEquals(0, cache.stats().stores());
    }

    @Test
    void aPageStoredAnewStaysThatOfItsScheme() throws Exception {
        AtomicInteger n = new AtomicInteger();
        HttpServer server = TestSupport.origin(x -> {
            String scheme = x.getRequestHeaders().getFirst("X-Forwarded-Proto");
            x.getResponseHeaders().set("ETag", "\"" + scheme + "\"");
            x.getResponseHeaders().set("Cache-Control", "public, no-cache");
            boolean same = ("\"" + scheme + "\"").equals(x.getRequestHeaders().getFirst("If-None-Match"));
            byte[] page = (n.incrementAndGet() + " " + scheme).getBytes(StandardCharsets.UTF_8);
            x.sendResponseHeaders(same ? 304 : 200, same ? -1 : page.length);
            if (!same) x.getResponseBody().write(page);
            x.close();
        });
        closing.add(() -> server.stop(0));
        HttpProxyServer proxy = start(TestBootstrap.bootstrap().withPort(0).withReverseProxy("http://127.0.0.1:" + server.getAddress().getPort())
                .withTrustedProxies("127.0.0.0/8").withHttpCache(HttpCache.builder().build()));
        for (int i = 0; i < 3; i++) {
            assertEquals("1 http", page(proxy, "GET", "a"));
            assertEquals("2 https", page(proxy, "GET", "a", "X-Forwarded-Proto: https"));
        }
        assertEquals(6, n.get());
    }
}

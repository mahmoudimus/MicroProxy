package org.microproxy.extras;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.microproxy.TestSupport.client;

import com.sun.net.httpserver.HttpServer;
import io.github.mahmoudimus.http2.ErrorCode;
import io.github.mahmoudimus.http2.Http2Settings;
import java.io.IOException;
import java.net.Socket;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.microproxy.DestinationPolicy;
import org.microproxy.FlowRecord;
import org.microproxy.GrpcPeers;
import org.microproxy.HttpProxyServer;
import org.microproxy.HttpProxyServerBootstrap;
import org.microproxy.MicroProxy;
import org.microproxy.RecordedFlows;
import org.microproxy.ResponseFlag;
import org.microproxy.TestBootstrap;
import org.microproxy.TestSupport;
import org.microproxy.contentviews.Protobuf;
import org.microproxy.tls.CertificateAuthority;

/** The external authorization filter with a gRPC service: what it is sent, and what each of its answers does. */
class GrpcExternalAuthorizationTest {

    private static final CertificateAuthority CA = CertificateAuthority.generate("gRPC Authorization Test CA");

    private final List<AutoCloseable> closeables = new ArrayList<>();
    private final CountDownLatch hang = new CountDownLatch(1);
    private final RecordedFlows flows = new RecordedFlows();
    private final AtomicInteger originHits = new AtomicInteger();

    @AfterEach
    void tearDown() throws Exception {
        hang.countDown();
        for (AutoCloseable c : closeables.reversed()) c.close();
    }

    private GrpcAuthzPeer service() {
        return service(new GrpcAuthzPeer());
    }

    private GrpcAuthzPeer service(GrpcAuthzPeer peer) {
        closeables.add(peer);
        return peer;
    }

    private HttpServer origin() {
        HttpServer origin = TestSupport.origin(exchange -> {
            originHits.incrementAndGet();
            TestSupport.echo().handle(exchange);
        });
        closeables.add(() -> origin.stop(0));
        return origin;
    }

    private static ExternalAuthorization.Builder authz(GrpcAuthzPeer service) {
        return ExternalAuthorization.builder().destinationPolicy(DestinationPolicy.permitAll()).service(service.uri())
                .timeout(Duration.ofSeconds(20));
    }

    private HttpProxyServer start(ExternalAuthorization authz) {
        return start(TestBootstrap.bootstrap(), authz);
    }

    private HttpProxyServer start(HttpProxyServerBootstrap bootstrap, ExternalAuthorization authz) {
        HttpProxyServer proxy = bootstrap.withPort(0).plusActivityTracker(flows).withFiltersSource(authz).start();
        closeables.add(proxy::abort);
        closeables.add(authz);
        return proxy;
    }

    private static HttpResponse<String> get(HttpProxyServer proxy, String url, String... headers) {
        return send(proxy, "GET", url, headers);
    }

    private static HttpResponse<String> send(HttpProxyServer proxy, String method, String url, String... headers) {
        java.net.http.HttpRequest.Builder b = java.net.http.HttpRequest.newBuilder(URI.create(url))
                .timeout(Duration.ofSeconds(30)).method(method, java.net.http.HttpRequest.BodyPublishers.noBody());
        for (int i = 0; i < headers.length; i += 2) b.header(headers[i], headers[i + 1]);
        return TestSupport.send(client(proxy), b.build());
    }

    private static List<String> echoed(HttpResponse<String> response, String name) {
        assertEquals(200, response.statusCode());
        return TestSupport.echoedHeader(response.body(), name);
    }

    @SuppressWarnings("unchecked")
    private static Map<Object, Object> map(Map<Object, Object> in, Object... path) {
        for (Object key : path) in = (Map<Object, Object>) in.get(key);
        return in;
    }

    // ---- the call ------------------------------------------------------------------------------------

    /** The headers of a check, each as its key and value. */
    private static List<?> headers(Map<Object, Object> check) {
        Object fields = map(check, 1, 4, 2).get(3);
        return fields instanceof List<?> many ? many : List.of(fields);
    }

    @Test
    void theServiceIsToldOfTheRequest() {
        HttpServer origin = origin();
        GrpcAuthzPeer service = service();
        HttpProxyServer proxy = start(authz(service).allowedRequestHeaders("authorization", "x-a", "cookie").build());
        String authority = "127.0.0.1:" + origin.getAddress().getPort();
        assertEquals(200, get(proxy, "http://" + authority + "/a/../b?id=1", "Authorization", "Bearer t", "X-A", "1", "X-A", "2",
                "X-Other", "no").statusCode());
        GrpcAuthzPeer.Call call = service.calls.getFirst();
        Map<String, String> h = call.headers();
        assertEquals("POST", h.get(":method"));
        assertEquals("http", h.get(":scheme"));
        assertEquals("/envoy.service.auth.v3.Authorization/Check", h.get(":path"));
        assertEquals(service.uri().getAuthority(), h.get(":authority"));
        assertEquals("application/grpc", h.get("content-type"));
        assertEquals("trailers", h.get("te"));
        assertTrue(h.get("grpc-timeout").matches("[0-9]{1,8}[num]"), h.get("grpc-timeout"));

        Map<Object, Object> attributes = map(call.request(), 1);
        assertEquals("127.0.0.1", map(attributes, 1, 1, 1).get(2));
        assertEquals((long) proxy.getListenAddress().getPort(), map(attributes, 2, 1, 1).get(3));
        long seconds = (Long) map(attributes, 4, 1).get(1);
        assertTrue(Math.abs(seconds - System.currentTimeMillis() / 1000) < 60, "now: " + seconds);
        Map<Object, Object> http = map(attributes, 4, 2);
        assertNotEquals("", http.get(1));
        assertEquals("GET", http.get(2));
        assertEquals(List.of(Map.of(1, "authorization", 2, "Bearer t"), Map.of(1, "x-a", 2, "1,2")), http.get(3));
        assertEquals("/a/../b?id=1", http.get(4), "as the server gets it");
        assertEquals(authority, http.get(5));
        assertEquals("http", http.get(6));
        assertNull(http.get(9), "no body");
        assertEquals("HTTP/1.1", http.get(10));
    }

    /** In a session with one server, for a request that names another. */
    @Test
    void theHostIsTheServerThatTheRequestReaches() throws Exception {
        HttpServer origin = origin();
        GrpcAuthzPeer service = service();
        HttpProxyServer proxy = start(TestBootstrap.bootstrap().withManInTheMiddle(new org.microproxy.tls.CertificateAuthorityMitmManager(
                org.microproxy.tls.CertificateAuthority.generate("Authz CA"))), authz(service).build());
        String reached = "127.0.0.1:" + origin.getAddress().getPort();
        try (java.net.Socket s = new java.net.Socket(proxy.getListenAddress().getAddress(), proxy.getListenAddress().getPort())) {
            TestSupport.write(s.getOutputStream(), "CONNECT " + reached + " HTTP/1.1\r\nHost: " + reached + "\r\n\r\n");
            assertTrue(TestSupport.readUntil(s.getInputStream(), "\r\n\r\n").startsWith("HTTP/1.1 200"));
            TestSupport.write(s.getOutputStream(), "GET / HTTP/1.1\r\nHost: bank.test\r\n\r\n");
            assertTrue(TestSupport.readUntil(s.getInputStream(), "\r\n\r\n").startsWith("HTTP/1.1 200"));
        }
        assertEquals(2, service.calls.size());
        assertNull(map(service.calls.get(0).request(), 1).get(10), "it names its server");
        Map<Object, Object> attributes = map(service.calls.get(1).request(), 1);
        assertEquals(reached, map(attributes, 4, 2).get(5));
        assertEquals(Map.of(1, "requested_host", 2, "bank.test"), attributes.get(10));
    }

    @Test
    void aConnectHasNoPath() throws Exception {
        GrpcAuthzPeer service = service();
        service.answer = (call, peer) -> peer.message(call, GrpcAuthzPeer.deny(Map.of(3, "no tunnels")));
        HttpProxyServer proxy = start(authz(service).build());
        String reply = TestSupport.rawExchange(proxy.getListenAddress(),
                "CONNECT example.test:443 HTTP/1.1\r\nHost: example.test\r\nConnection: close\r\n\r\n");
        assertTrue(reply.startsWith("HTTP/1.1 403"), reply);
        assertTrue(reply.endsWith("no tunnels"), reply);
        Map<Object, Object> http = map(service.calls.getFirst().request(), 1, 4, 2);
        assertEquals("CONNECT", http.get(2));
        assertNull(http.get(4));
        assertEquals("example.test:443", http.get(5));
        assertNull(http.get(9), "no body");
    }

    @Test
    void theConfiguredServiceNeedsNoAllowanceButAMetadataAddressDoes() {
        GrpcAuthzPeer service = service();
        service.answer = (call, peer) -> peer.message(call, GrpcAuthzPeer.deny(Map.of(1, Map.of(1, 401), 3, "who?")));
        ExternalAuthorization authz = ExternalAuthorization.builder().service(service.uri()).timeout(Duration.ofSeconds(20)).build();
        HttpProxyServer proxy = start(MicroProxy.bootstrap(), authz);
        assertEquals(401, get(proxy, "http://example.test/").statusCode());
        ExternalAuthorization metadata = ExternalAuthorization.builder().service(URI.create("grpc://169.254.169.254:80"))
                .timeout(Duration.ofSeconds(20)).build();
        // (Refused at once, not at the timeout.)
        IOException refused = assertThrows(IOException.class, () -> metadata.askGrpc(
                new org.microproxy.http.DefaultHttpRequest(org.microproxy.http.HttpVersion.HTTP_1_1,
                        org.microproxy.http.HttpMethod.GET, "http://a.test/"), aFlow(proxy)));
        assertTrue(refused.getMessage().contains("does not connect to"), refused.getMessage());
    }

    private org.microproxy.FlowContext aFlow(HttpProxyServer proxy) {
        return flows.await("a record", r -> true).context();
    }

    // ---- an allowance --------------------------------------------------------------------------------

    /** A path that servers read in different ways has no header, whatever the client says it is. */
    @Test
    void theServiceGetsThePathToDecideByAndNeverTheClientsWordOnIt() throws Exception {
        GrpcAuthzPeer service = service();
        service.answer = (call, peer) -> peer.message(call, GrpcAuthzPeer.deny(Map.of()));
        HttpProxyServer proxy = start(authz(service).allowedRequestHeaders("x-microproxy-normalized-path").build());
        for (String path : List.of("/%61dmin", "/a/../admin")) {
            TestSupport.rawExchange(proxy.getListenAddress(), "GET http://a.test" + path + " HTTP/1.1\r\nHost: a.test\r\n"
                    + "X-MicroProxy-Normalized-Path: /public\r\nConnection: close\r\n\r\n");
        }
        assertEquals(List.of(Map.of(1, "x-microproxy-normalized-path", 2, "/admin")), headers(service.calls.get(0).request()));
        assertEquals(null, map(service.calls.get(1).request(), 1, 4, 2).get(3));
    }

    @Test
    void okSetsAppendsAndRemovesHeaders() {
        HttpServer origin = origin();
        GrpcAuthzPeer service = service();
        service.answer = (call, peer) -> peer.message(call, GrpcAuthzPeer.allow(Map.of(
                2, List.of(GrpcAuthzPeer.header("X-User", "bob"), GrpcAuthzPeer.header("x-user", "alice"),
                        GrpcAuthzPeer.append("x-role", "a"), GrpcAuthzPeer.append("x-role", "b"),
                        GrpcAuthzPeer.header("X-Case", "c"), GrpcAuthzPeer.header("x-secret", "s")),
                5, List.of("Authorization", "x-gone"))));
        ExternalAuthorization authz = authz(service).allowedUpstreamHeaders("x-user", "x-role", "x-gone", "x-case").build();
        HttpProxyServer proxy = start(authz);
        HttpResponse<String> response = get(proxy, TestSupport.url(origin, "/"), "X-User", "mallory", "X-Role", "admin",
                "X-Gone", "1", "Authorization", "Bearer t", "X-Kept", "1");
        assertEquals(List.of("alice"), echoed(response, "x-user"), "the last one set");
        assertEquals(List.of("a", "b"), echoed(response, "x-role"), "both of the service's, and not the client's");
        assertEquals(List.of("c"), echoed(response, "x-case"));
        assertEquals(List.of(), echoed(response, "x-secret"), "not an allowed upstream header");
        assertEquals(List.of(), echoed(response, "authorization"));
        assertEquals(List.of(), echoed(response, "x-gone"));
        assertEquals(List.of("1"), echoed(response, "x-kept"));
        assertEquals(new ExternalAuthorization.Stats(1, 0, 0, 0, 0), authz.stats());
    }

    @Test
    void hostAndFramingStayWhateverTheServiceAsksFor() throws Exception {
        List<String> heads = new java.util.concurrent.CopyOnWriteArrayList<>();
        TestSupport.RawServer origin = TestSupport.rawServer(s -> {
            String head = TestSupport.readUntil(s.getInputStream(), "\r\n\r\n");
            heads.add(head + new String(s.getInputStream().readNBytes(5), StandardCharsets.ISO_8859_1));
            s.getOutputStream().write("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
                    .getBytes(StandardCharsets.ISO_8859_1));
        });
        closeables.add(origin);
        GrpcAuthzPeer service = service();
        List<String> names = List.of("Host", "Content-Length", "Transfer-Encoding", "Connection", "TE", "Trailer", "Upgrade",
                "Keep-Alive", "Proxy-Connection", "Expect", ":path", ":authority", "bad name", "x\r\ny", "");
        List<Object> set = new ArrayList<>();
        for (String name : names) {
            if (!name.isEmpty()) set.add(GrpcAuthzPeer.header(name, "evil"));
            if (!name.isEmpty()) set.add(GrpcAuthzPeer.append(name, "evil"));
        }
        service.answer = (call, peer) -> peer.message(call, GrpcAuthzPeer.allow(Map.of(2, set, 5, names)));
        HttpProxyServer proxy = start(authz(service).build());
        String authority = "127.0.0.1:" + origin.port();
        String reply = TestSupport.rawExchange(proxy.getListenAddress(), "POST http://" + authority + "/x HTTP/1.1\r\nHost: "
                + authority + "\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello");
        assertTrue(reply.startsWith("HTTP/1.1 200"), reply);
        String head = heads.getFirst();
        assertTrue(head.contains("\r\nHost: " + authority + "\r\n"), head);
        assertTrue(head.toLowerCase().contains("\r\ncontent-length: 5\r\n"), head);
        assertTrue(head.endsWith("\r\n\r\nhello"), head);
        assertFalse(head.contains("evil"), head);
        assertEquals(5L, map(service.calls.getFirst().request(), 1, 4, 2).get(9));
        for (String name : names.subList(0, 10)) {
            assertThrows(IllegalArgumentException.class, () -> ExternalAuthorization.builder().allowedUpstreamHeaders(name), name);
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {"a\r\nx-injected: 1", "a\nb", "a\u0000b", "a\u007fb"})
    void aValueThatCouldSplitTheRequestIsAFailure(String value) {
        HttpServer origin = origin();
        GrpcAuthzPeer service = service();
        service.answer = (call, peer) -> peer.message(call, GrpcAuthzPeer.allow(Map.of(2, GrpcAuthzPeer.header("x-user", value))));
        ExternalAuthorization authz = authz(service).allowedUpstreamHeaders("x-user").build();
        assertEquals(403, get(start(authz), TestSupport.url(origin, "/")).statusCode());
        assertEquals(new ExternalAuthorization.Stats(0, 0, 1, 0, 0), authz.stats());
        assertEquals(0, originHits.get());
    }

    @Test
    void anOkResponseAloneAllowsAndSoDoesAStatusAlone() {
        HttpServer origin = origin();
        GrpcAuthzPeer service = service();
        ExternalAuthorization authz = authz(service).build();
        HttpProxyServer proxy = start(authz);
        service.answer = (call, peer) -> peer.message(call, Protobuf.encode(Map.of(3, Map.of())));
        assertEquals(200, get(proxy, TestSupport.url(origin, "/")).statusCode());
        service.answer = (call, peer) -> peer.message(call, Protobuf.encode(Map.of(1, Map.of())));
        assertEquals(200, get(proxy, TestSupport.url(origin, "/")).statusCode());
        assertEquals(new ExternalAuthorization.Stats(2, 0, 0, 0, 0), authz.stats());
    }

    // ---- a denial ------------------------------------------------------------------------------------

    @Test
    void aDenialIsTheClientsAnswer() {
        HttpServer origin = origin();
        GrpcAuthzPeer service = service();
        service.answer = (call, peer) -> peer.message(call, GrpcAuthzPeer.deny(Map.of(1, Map.of(1, 401), 2, List.of(
                GrpcAuthzPeer.header("WWW-Authenticate", "Bearer"), GrpcAuthzPeer.header("Set-Cookie", "a=1"),
                GrpcAuthzPeer.header("Set-Cookie", "b=2"), GrpcAuthzPeer.header("Content-Length", "999"),
                GrpcAuthzPeer.header("Transfer-Encoding", "chunked"), GrpcAuthzPeer.header("Connection", "upgrade"),
                GrpcAuthzPeer.header("x-split", "a\r\nx-injected: 1"), GrpcAuthzPeer.header("x bad", "1")), 3, "who?")));
        // Failure mode allow has no say in a denial, however much of it cannot be used.
        ExternalAuthorization authz = authz(service).failureModeAllow(true).build();
        HttpResponse<String> response = get(start(authz), TestSupport.url(origin, "/"));
        assertEquals(401, response.statusCode());
        assertEquals("who?", response.body());
        assertEquals(List.of("Bearer"), response.headers().allValues("www-authenticate"));
        assertEquals(List.of("a=1", "b=2"), response.headers().allValues("set-cookie"));
        assertEquals(List.of("4"), response.headers().allValues("content-length"));
        assertEquals(List.of(), response.headers().allValues("transfer-encoding"));
        assertEquals(List.of(), response.headers().allValues("x-split"));
        assertEquals(List.of(), response.headers().allValues("x-injected"));
        assertEquals(0, originHits.get());
        FlowRecord record = flows.await("a 401", r -> r.responseCode() == 401);
        assertEquals(EnumSet.of(ResponseFlag.UNAUTHORIZED_EXTERNAL_SERVICE), record.responseFlags());
        assertEquals("ext_authz_denied", record.responseCodeDetails());
        assertEquals(new ExternalAuthorization.Stats(0, 1, 0, 0, 0), authz.stats());
    }

    @Test
    void whateverSaysNoIsADenial() {
        HttpServer origin = origin();
        GrpcAuthzPeer service = service();
        ExternalAuthorization authz = authz(service).failureModeAllow(true).build();
        HttpProxyServer proxy = start(authz);
        Map<Map<?, ?>, Integer> answers = new LinkedHashMap<>();
        answers.put(Map.of(1, Map.of(1, 16)), 403);
        answers.put(Map.of(1, Map.of(1, -1)), 403);
        answers.put(Map.of(1, Map.of(1, 1L << 32)), 403);
        answers.put(Map.of(1, Map.of(1, 7), 3, Map.of(2, GrpcAuthzPeer.header("x", "1"))), 403);
        answers.put(Map.of(1, Map.of(), 2, Map.of(1, Map.of(1, 404))), 404);
        answers.put(Map.of(2, Map.of()), 403);
        // A denial whose status is 200 is no allowance; one that cannot be an answer's is the default.
        answers.put(Map.of(1, Map.of(1, 7), 2, Map.of(1, Map.of(1, 200), 3, "not for you")), 200);
        for (long status : new long[] {100, 101, 199, 600, -1, (1L << 32) + 200}) {
            answers.put(Map.of(1, Map.of(1, 7), 2, Map.of(1, Map.of(1, status))), 403);
        }
        answers.put(Map.of(1, Map.of(1, 7), 2, Map.of(1, Map.of(1, 503))), 503);
        for (int bodyless : new int[] {204, 205, 304}) {
            answers.put(Map.of(1, Map.of(1, 7), 2, Map.of(1, Map.of(1, bodyless), 3, "a body it cannot have")), bodyless);
        }
        answers.forEach((message, status) -> {
            service.answer = (call, peer) -> peer.message(call, Protobuf.encode(message));
            HttpResponse<String> response = get(proxy, TestSupport.url(origin, "/"));
            assertEquals(status, response.statusCode(), message.toString());
            assertEquals(status == 200 ? "not for you" : "", response.body(), message.toString());
            assertNull(response.headers().firstValue("x").orElse(null));
        });
        assertEquals(new ExternalAuthorization.Stats(0, answers.size(), 0, 0, 0), authz.stats());
        assertEquals(0, originHits.get());
    }

    @Test
    void aBodyOfUnknownLengthIsToldOf() throws Exception {
        GrpcAuthzPeer service = service();
        service.answer = (call, peer) -> peer.message(call, GrpcAuthzPeer.deny(Map.of()));
        HttpProxyServer proxy = start(authz(service).build());
        TestSupport.rawExchange(proxy.getListenAddress(), "POST http://a.test/ HTTP/1.1\r\nHost: a.test\r\n"
                + "Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n0\r\n\r\n");
        assertEquals(-1L, map(service.calls.getFirst().request(), 1, 4, 2).get(9));
    }

    @Test
    void aDeniedHeadRequestGetsNoBody() throws Exception {
        GrpcAuthzPeer service = service();
        service.answer = (call, peer) -> peer.message(call, GrpcAuthzPeer.deny(Map.of(3, "who?")));
        HttpProxyServer proxy = start(authz(service).build());
        String reply = TestSupport.rawExchange(proxy.getListenAddress(),
                "HEAD http://a.test/ HTTP/1.1\r\nHost: a.test\r\nConnection: close\r\n\r\n");
        assertTrue(reply.startsWith("HTTP/1.1 403"), reply);
        assertTrue(reply.endsWith("\r\n\r\n"), reply);
    }

    // ---- a failure -----------------------------------------------------------------------------------

    /** Ways not to answer. */
    enum Failing implements GrpcAuthzPeer.Answer {
        GRPC_STATUS((call, peer) -> peer.raw(call, GrpcAuthzPeer.framed(GrpcAuthzPeer.allow(Map.of())), "grpc-status", "14")),
        NO_GRPC_STATUS((call, peer) -> peer.raw(call, GrpcAuthzPeer.framed(GrpcAuthzPeer.allow(Map.of())))),
        TRAILERS_WITHOUT_STATUS((call, peer) -> peer.raw(call, GrpcAuthzPeer.framed(GrpcAuthzPeer.allow(Map.of())), "x", "0")),
        TWO_GRPC_STATUSES((call, peer) -> peer.raw(call, GrpcAuthzPeer.framed(GrpcAuthzPeer.allow(Map.of())),
                "grpc-status", "7", "grpc-status", "0")),
        STATUS_IN_THE_HEAD((call, peer) -> {
            peer.headers(call, false, ":status", "200", "content-type", "application/grpc", "grpc-status", "0");
            peer.data(call, GrpcAuthzPeer.framed(GrpcAuthzPeer.allow(Map.of())), true);
        }),
        TRAILERS_ONLY((call, peer) -> peer.headers(call, true, ":status", "200", "content-type", "application/grpc",
                "grpc-status", "16", "grpc-message", "no")),
        TRAILERS_ONLY_OK((call, peer) -> peer.headers(call, true, ":status", "200", "content-type", "application/grpc",
                "grpc-status", "0")),
        NO_MESSAGE((call, peer) -> peer.raw(call, new byte[0], "grpc-status", "0")),
        EMPTY_MESSAGE((call, peer) -> peer.message(call, new byte[0])),
        TWO_MESSAGES((call, peer) -> {
            byte[] one = GrpcAuthzPeer.framed(GrpcAuthzPeer.allow(Map.of()));
            byte[] two = java.util.Arrays.copyOf(one, 2 * one.length);
            System.arraycopy(one, 0, two, one.length, one.length);
            peer.raw(call, two, "grpc-status", "0");
        }),
        HALF_A_MESSAGE((call, peer) -> peer.raw(call, new byte[] {0, 0, 0, 0, 9, 0x0a, 0}, "grpc-status", "0")),
        COMPRESSED((call, peer) -> {
            byte[] framed = GrpcAuthzPeer.framed(GrpcAuthzPeer.allow(Map.of()));
            framed[0] = 1;
            peer.raw(call, framed, "grpc-status", "0");
        }),
        NO_PROTOBUF((call, peer) -> peer.message(call, new byte[] {0x0a, 0x00, 0x1a, 0x05})),
        ERROR_RESPONSE((call, peer) -> peer.message(call, Protobuf.encode(Map.of(1, Map.of(1, 13), 5, Map.of(3, "oops"))))),
        TOO_LARGE((call, peer) -> peer.message(call, Protobuf.encode(Map.of(1, Map.of(), 100,
                "x".repeat(ExternalAuthorization.MAX_BODY))))),
        HTTP_STATUS((call, peer) -> {
            peer.headers(call, false, ":status", "503", "content-type", "application/grpc");
            peer.data(call, GrpcAuthzPeer.framed(GrpcAuthzPeer.allow(Map.of())), false);
            peer.headers(call, true, "grpc-status", "0");
        }),
        NOT_GRPC((call, peer) -> {
            peer.headers(call, false, ":status", "200", "content-type", "text/plain");
            peer.data(call, GrpcAuthzPeer.framed(GrpcAuthzPeer.allow(Map.of())), false);
            peer.headers(call, true, "grpc-status", "0");
        }),
        CONTENT_LENGTH((call, peer) -> {
            peer.headers(call, false, ":status", "200", "content-type", "application/grpc", "content-length", "3");
            peer.data(call, GrpcAuthzPeer.framed(GrpcAuthzPeer.allow(Map.of())), false);
            peer.headers(call, true, "grpc-status", "0");
        }),
        DATA_FIRST((call, peer) -> {
            peer.data(call, GrpcAuthzPeer.framed(GrpcAuthzPeer.allow(Map.of())), false);
            peer.raw(call, new byte[0], "grpc-status", "0");
        }),
        RESET((call, peer) -> peer.reset(call, ErrorCode.INTERNAL_ERROR)),
        REFUSED((call, peer) -> peer.reset(call, ErrorCode.REFUSED_STREAM)),
        GOAWAY((call, peer) -> peer.writer.writeGoAway(0, ErrorCode.NO_ERROR, new byte[0])),
        CLOSED((call, peer) -> peer.socket.close()),
        GARBAGE((call, peer) -> peer.socket.getOutputStream().write("HTTP/1.1 400 Bad Request\r\n\r\n".getBytes(StandardCharsets.US_ASCII)));

        private final GrpcAuthzPeer.Answer answer;

        Failing(GrpcAuthzPeer.Answer answer) {
            this.answer = answer;
        }

        @Override
        public void to(GrpcAuthzPeer.Call call, GrpcAuthzPeer.Peer peer) throws Exception {
            answer.to(call, peer);
        }
    }

    @ParameterizedTest
    @EnumSource(Failing.class)
    void whateverIsNoAnswerIsAFailure(Failing failing) {
        HttpServer origin = origin();
        GrpcAuthzPeer service = service();
        service.answer = failing;
        ExternalAuthorization closed = authz(service).allowedUpstreamHeaders("x-user").build();
        HttpResponse<String> response = get(start(closed), TestSupport.url(origin, "/"));
        assertEquals(403, response.statusCode());
        assertEquals("Forbidden\n", response.body());
        assertEquals(new ExternalAuthorization.Stats(0, 0, 1, 0, 0), closed.stats());
        FlowRecord record = flows.await("a 403", r -> r.responseCode() == 403);
        assertEquals("ext_authz_error", record.responseCodeDetails());
        assertEquals(0, originHits.get());

        ExternalAuthorization open = authz(service).allowedUpstreamHeaders("x-user").failureModeAllow(true).build();
        assertEquals(List.of(), echoed(get(start(open), TestSupport.url(origin, "/"), "X-User", "mallory"), "x-user"));
        assertEquals(new ExternalAuthorization.Stats(0, 0, 1, 1, 0), open.stats());
    }

    @Test
    void theLargestAnswerIsTaken() {
        GrpcAuthzPeer service = service();
        // status, and a body that fills the message up to the limit
        int overhead = GrpcAuthzPeer.deny(Map.of(3, "x".repeat(1 << 19))).length - (1 << 19);
        String body = "x".repeat(ExternalAuthorization.MAX_BODY - overhead);
        byte[] message = GrpcAuthzPeer.deny(Map.of(3, body));
        assertEquals(ExternalAuthorization.MAX_BODY, message.length);
        service.answer = (call, peer) -> peer.message(call, message);
        assertEquals(body, get(start(authz(service).build()), "http://a.test/").body());
    }

    /** A code whose bits do not fit is not the 0 that is left of it, which would allow. */
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void aCodeOfTooManyBitsDoesNotAllow(boolean failureModeAllow) {
        HttpServer origin = origin();
        GrpcAuthzPeer service = service();
        service.answer = (call, peer) -> peer.message(call, java.util.HexFormat.of().parseHex("0a0b0880808080808080808002"));
        ExternalAuthorization authz = authz(service).failureModeAllow(failureModeAllow).build();
        assertEquals(failureModeAllow ? 200 : 403, get(start(authz), TestSupport.url(origin, "/")).statusCode());
        assertEquals(new ExternalAuthorization.Stats(0, 0, 1, failureModeAllow ? 1 : 0, 0), authz.stats());
        assertEquals(failureModeAllow ? 1 : 0, originHits.get());
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void aServiceThatDoesNotBeginWithItsSettingsIsAFailure(boolean unknownFrame) {
        HttpServer origin = origin();
        GrpcAuthzPeer service = service();
        if (unknownFrame) {
            service.accepted = s -> {
                try {
                    s.getOutputStream().write(new byte[] {0, 0, 0, (byte) 0xfe, 0, 0, 0, 0, 0});
                } catch (IOException e) {
                    throw new java.io.UncheckedIOException(e);
                }
            };
        } else {
            // (The acknowledgement of the client's is not the service's own.)
            service.sendsSettings = false;
        }
        ExternalAuthorization authz = authz(service).build();
        assertEquals(403, get(start(authz), TestSupport.url(origin, "/")).statusCode());
        assertEquals(new ExternalAuthorization.Stats(0, 0, 1, 0, 0), authz.stats());
        assertEquals(0, originHits.get());
    }

    /** Frames that never end the call: each is read at once, so that the call never waits. */
    @ParameterizedTest
    @ValueSource(strings = {"unknown", "ping", "update", "data", "data on a kept connection"})
    void aServiceThatSendsWithoutAnsweringIsCutOffAtTheTimeout(String frames) throws Exception {
        String frame = frames.split(" ")[0];
        boolean kept = !frame.equals(frames);
        GrpcAuthzPeer service = service();
        CountDownLatch closed = new CountDownLatch(1);
        service.answer = (call, peer) -> {
            if (kept && call.stream() == 1) {
                peer.message(call, GrpcAuthzPeer.deny(Map.of()));
                return;
            }
            if (frame.equals("data")) peer.headers(call, false, ":status", "200", "content-type", "application/grpc");
            peer.writer.flush();
            java.io.ByteArrayOutputStream many = new java.io.ByteArrayOutputStream();
            io.github.mahmoudimus.http2.FrameWriter w = new io.github.mahmoudimus.http2.FrameWriter(many);
            for (int i = 0; i < 2000; i++) {
                switch (frame) {
                    case "unknown" -> many.writeBytes(new byte[] {0, 0, 0, (byte) 0xfe, 0, 0, 0, 0, 0});
                    case "ping" -> w.writePing(true, i);
                    case "update" -> w.writeWindowUpdate(99, 1);
                    default -> w.writeData(call.stream(), new byte[0], 0, 0, false);
                }
            }
            w.flush();
            try {
                while (true) peer.socket.getOutputStream().write(many.toByteArray());
            } catch (IOException e) {
                closed.countDown();
            }
        };
        ExternalAuthorization authz = authz(service).timeout(Duration.ofSeconds(1)).build();
        HttpProxyServer proxy = start(authz);
        if (kept) assertEquals(403, get(proxy, "http://a.test/").statusCode());
        assertEquals(403, get(proxy, "http://a.test/").statusCode());
        assertEquals(new ExternalAuthorization.Stats(0, kept ? 1 : 0, 1, 0, 0), authz.stats());
        assertTrue(closed.await(5, java.util.concurrent.TimeUnit.SECONDS), "the connection is closed");
        assertEquals(1, service.connections.get());
    }

    /** The lookup cannot be interrupted, as the JVM's own cannot. */
    @Test
    void aCallWhoseTimeIsUpInTheLookupDoesNotConnect() throws Exception {
        GrpcAuthzPeer service = service();
        CountDownLatch looked = new CountDownLatch(1);
        GrpcUnaryClient.Lookup slow = () -> {
            long end = System.nanoTime() + Duration.ofMillis(600).toNanos();
            while (System.nanoTime() < end) {
                Thread.interrupted();
                java.util.concurrent.locks.LockSupport.parkNanos(1_000_000);
            }
            looked.countDown();
            return List.of(java.net.InetAddress.getLoopbackAddress());
        };
        try (GrpcUnaryClient client = new GrpcUnaryClient(service.uri(), slow, null, null, System::nanoTime)) {
            assertThrows(java.util.concurrent.TimeoutException.class,
                    () -> client.call("/a.B/C", new byte[0], 1000, Duration.ofMillis(100)));
            assertTrue(looked.await(10, java.util.concurrent.TimeUnit.SECONDS));
            Thread.sleep(300);
            assertEquals(0, service.connections.get());
        }
    }

    /** The time is up as a whole answer is taken: the connection is the next call's already. */
    @Test
    void aTimeoutDoesNotCloseAConnectionThatWasGivenBack() throws Exception {
        GrpcAuthzPeer service = service();
        java.util.concurrent.atomic.AtomicBoolean slow = new java.util.concurrent.atomic.AtomicBoolean(true);
        CountDownLatch kept = new CountDownLatch(1);
        // (The clock is read as the connection is given back.)
        java.util.function.LongSupplier clock = () -> {
            if (service.calls.size() == 1 && slow.getAndSet(false)) {
                long end = System.nanoTime() + Duration.ofMillis(1500).toNanos();
                while (System.nanoTime() < end) {
                    Thread.interrupted();
                    java.util.concurrent.locks.LockSupport.parkNanos(1_000_000);
                }
                kept.countDown();
            }
            return System.nanoTime();
        };
        try (GrpcUnaryClient client = new GrpcUnaryClient(service.uri(),
                () -> List.of(java.net.InetAddress.getLoopbackAddress()), null, null, clock)) {
            assertThrows(java.util.concurrent.TimeoutException.class,
                    () -> client.call("/a.B/C", new byte[0], 1000, Duration.ofSeconds(1)));
            assertTrue(kept.await(10, java.util.concurrent.TimeUnit.SECONDS));
            TestSupport.eventually("the connection is kept", () -> client.idleConnections() == 1);
            client.call("/a.B/C", new byte[0], 1000, Duration.ofSeconds(10));
            assertEquals(1, service.connections.get());
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {"nothing", "head", "data", "accept"})
    void anAnswerThatStallsIsAFailureAtTheTimeoutAndTheConnectionIsClosed(String where) throws Exception {
        GrpcAuthzPeer service = service();
        CountDownLatch closed = new CountDownLatch(1);
        if (where.equals("accept")) service.accepted = s -> untilClosed(s, closed);
        service.answer = (call, peer) -> {
            if (!where.equals("nothing")) peer.headers(call, false, ":status", "200", "content-type", "application/grpc");
            if (where.equals("data")) peer.data(call, GrpcAuthzPeer.framed(GrpcAuthzPeer.allow(Map.of())), false);
            peer.writer.flush();
            untilClosed(peer.socket, closed);
        };
        ExternalAuthorization authz = authz(service).timeout(Duration.ofMillis(300)).build();
        assertEquals(403, get(start(authz), "http://a.test/").statusCode());
        assertEquals(new ExternalAuthorization.Stats(0, 0, 1, 0, 0), authz.stats());
        assertTrue(closed.await(20, java.util.concurrent.TimeUnit.SECONDS));
    }

    @Test
    void aStalledTlsHandshakeIsAFailureAtTheTimeout() throws Exception {
        CountDownLatch closed = new CountDownLatch(1);
        TestSupport.RawServer server = TestSupport.rawServer(s -> untilClosed(s, closed));
        closeables.add(server);
        ExternalAuthorization authz = ExternalAuthorization.builder().destinationPolicy(DestinationPolicy.permitAll())
                .service(URI.create("grpcs://127.0.0.1:" + server.port())).timeout(Duration.ofMillis(300)).build();
        assertEquals(403, get(start(authz), "http://a.test/").statusCode());
        assertTrue(closed.await(20, java.util.concurrent.TimeUnit.SECONDS));
    }

    @Test
    void aStallOnAKeptConnectionIsNotRepeated() throws Exception {
        GrpcAuthzPeer service = service();
        CountDownLatch closed = new CountDownLatch(1);
        service.answer = (call, peer) -> {
            if (call.stream() == 1) peer.message(call, GrpcAuthzPeer.deny(Map.of()));
            else untilClosed(peer.socket, closed);
        };
        ExternalAuthorization authz = authz(service).timeout(Duration.ofSeconds(3)).build();
        HttpProxyServer proxy = start(authz);
        for (int i = 0; i < 2; i++) assertEquals(403, get(proxy, "http://a.test/").statusCode());
        assertTrue(closed.await(20, java.util.concurrent.TimeUnit.SECONDS));
        assertEquals(new ExternalAuthorization.Stats(0, 1, 1, 0, 0), authz.stats());
        assertEquals(1, service.connections.get());
    }

    /** Reads until the filter closes the connection. */
    /**
     * A call's time is up just as its answer arrives: the connection goes back to be kept, and the next
     * call takes it. Closing the first call's connection late would end the second's, which has its
     * answer's headers already and so is not made again.
     */
    @Test
    void aCallWhoseTimeIsUpDoesNotCloseTheConnectionOfTheNext() throws Exception {
        GrpcAuthzPeer service = service();
        CountDownLatch stopping = new CountDownLatch(1);
        CountDownLatch secondRead = new CountDownLatch(1);
        CountDownLatch firstReturned = new CountDownLatch(1);
        service.answer = (call, peer) -> {
            if (service.calls.size() == 1) {
                TestSupport.await(stopping, 10, java.util.concurrent.TimeUnit.SECONDS);
                peer.message(call, GrpcAuthzPeer.allow(Map.of()));
                return;
            }
            peer.headers(call, false, ":status", "200", "content-type", "application/grpc");
            // (A PING's acknowledgement: the headers before it have been read.)
            peer.writer.writePing(false, 7);
            peer.writer.flush();
            for (io.github.mahmoudimus.http2.Frame f; !((f = peer.reader.readFrame())
                    instanceof io.github.mahmoudimus.http2.Frame.Ping p && p.ack()); ) {
                if (f == null) return;
            }
            secondRead.countDown();
            TestSupport.await(firstReturned, 10, java.util.concurrent.TimeUnit.SECONDS);
            peer.data(call, GrpcAuthzPeer.framed(GrpcAuthzPeer.allow(Map.of())), false);
            peer.headers(call, true, "grpc-status", "0");
        };
        try (GrpcUnaryClient client = new GrpcUnaryClient(service.uri(),
                () -> List.of(java.net.InetAddress.getLoopbackAddress()), null, null, System::nanoTime)) {
            client.stopping = () -> {
                stopping.countDown();
                try {
                    TestSupport.await(secondRead, 10, java.util.concurrent.TimeUnit.SECONDS);
                } catch (InterruptedException e) {
                    throw new AssertionError(e);
                }
            };
            Thread first = Thread.ofVirtual().start(() -> assertThrows(java.util.concurrent.TimeoutException.class,
                    () -> client.call("/a.B/C", new byte[0], 1000, Duration.ofMillis(300))));
            assertTrue(stopping.await(10, java.util.concurrent.TimeUnit.SECONDS));
            // The first connection is kept, or was closed under the first call.
            TestSupport.eventually("the first call's connection settled",
                    () -> client.idleConnections() == 1 || service.ended.get() == 1);
            java.util.concurrent.CompletableFuture<byte[]> second = new java.util.concurrent.CompletableFuture<>();
            Thread.ofVirtual().start(() -> {
                try {
                    second.complete(client.call("/a.B/C", new byte[0], 1000, Duration.ofSeconds(10)));
                } catch (Exception e) {
                    second.completeExceptionally(e);
                }
            });
            first.join();
            firstReturned.countDown();
            assertEquals(java.util.HexFormat.of().formatHex(GrpcAuthzPeer.allow(Map.of())),
                    java.util.HexFormat.of().formatHex(second.get(20, java.util.concurrent.TimeUnit.SECONDS)));
        }
    }

    /** Its answer came too late: the connection, which the call's end has closed, is not kept. */
    @Test
    void aConnectionWhoseCallsTimeWasUpIsNotKept() throws Exception {
        GrpcAuthzPeer service = service();
        CountDownLatch stopped = new CountDownLatch(1);
        CountDownLatch ended = new CountDownLatch(1);
        try (GrpcUnaryClient client = new GrpcUnaryClient(service.uri(),
                () -> List.of(java.net.InetAddress.getLoopbackAddress()), null, null, System::nanoTime)) {
            client.answered = () -> {
                try {
                    TestSupport.await(stopped, 10, java.util.concurrent.TimeUnit.SECONDS);
                } catch (InterruptedException e) {
                    // the call's time is up
                }
            };
            client.stopping = stopped::countDown;
            client.callEnded = ended::countDown;
            assertThrows(java.util.concurrent.TimeoutException.class,
                    () -> client.call("/a.B/C", new byte[0], 1000, Duration.ofMillis(300)));
            assertTrue(ended.await(10, java.util.concurrent.TimeUnit.SECONDS));
            assertEquals(0, client.idleConnections());
        }
    }

    /** Nor does it look the name up again for a second try. */
    @Test
    void aCallWhoseTimeIsUpOnAKeptConnectionLooksNothingUp() throws Exception {
        GrpcAuthzPeer service = service();
        CountDownLatch closed = new CountDownLatch(1);
        service.answer = (call, peer) -> {
            if (service.calls.size() == 1) {
                peer.message(call, GrpcAuthzPeer.allow(Map.of()));
                peer.writer.flush();
                untilClosed(peer.socket, closed);
            }
        };
        AtomicInteger lookups = new AtomicInteger();
        CountDownLatch ended = new CountDownLatch(2);
        try (GrpcUnaryClient client = new GrpcUnaryClient(service.uri(), () -> {
            lookups.incrementAndGet();
            return List.of(java.net.InetAddress.getLoopbackAddress());
        }, null, null, System::nanoTime)) {
            client.callEnded = ended::countDown;
            client.call("/a.B/C", new byte[0], 1000, Duration.ofSeconds(10));
            assertThrows(java.util.concurrent.TimeoutException.class,
                    () -> client.call("/a.B/C", new byte[0], 1000, Duration.ofMillis(300)));
            assertTrue(ended.await(10, java.util.concurrent.TimeUnit.SECONDS));
            assertEquals(1, lookups.get());
            assertTrue(closed.await(10, java.util.concurrent.TimeUnit.SECONDS));
        }
    }

    /** A client closed during a call on a kept connection tries no new one: it looks nothing up. */
    @Test
    void aClosedClientLooksNothingUpForASecondTry() throws Exception {
        GrpcAuthzPeer service = service();
        java.util.concurrent.atomic.AtomicReference<GrpcUnaryClient> made = new java.util.concurrent.atomic.AtomicReference<>();
        service.answer = (call, peer) -> {
            if (service.calls.size() == 1) peer.message(call, GrpcAuthzPeer.allow(Map.of()));
            // The second call's: no answer, the client is closed under it.
            else made.get().close();
        };
        AtomicInteger lookups = new AtomicInteger();
        try (GrpcUnaryClient client = new GrpcUnaryClient(service.uri(), () -> {
            lookups.incrementAndGet();
            return List.of(java.net.InetAddress.getLoopbackAddress());
        }, null, null, System::nanoTime)) {
            made.set(client);
            client.call("/a.B/C", new byte[0], 1000, Duration.ofSeconds(10));
            assertThrows(IOException.class, () -> client.call("/a.B/C", new byte[0], 1000, Duration.ofSeconds(10)));
            assertEquals(1, lookups.get());
        }
    }

    private static void untilClosed(Socket socket, CountDownLatch closed) {
        try {
            while (socket.getInputStream().read() >= 0) { }
        } catch (IOException e) {
            // closed
        }
        closed.countDown();
    }

    // ---- connections ---------------------------------------------------------------------------------

    @Test
    void aConnectionIsKeptForTheNextCall() {
        GrpcAuthzPeer service = service();
        service.answer = (call, peer) -> {
            // (An answer to the PING must not be waited for, nor get in the way.)
            peer.writer.writePing(false, 1);
            peer.message(call, GrpcAuthzPeer.deny(Map.of()));
        };
        AtomicLong now = new AtomicLong();
        ExternalAuthorization authz = authz(service).clock(now::get).build();
        HttpProxyServer proxy = start(authz);
        for (int i = 0; i < 3; i++) assertEquals(403, get(proxy, "http://a.test/").statusCode());
        assertEquals(List.of(1, 3, 5), service.calls.stream().map(GrpcAuthzPeer.Call::stream).toList());
        assertEquals(1, service.connections.get());
        // (Those of the calls before the last, whose request followed them; the last one's may still be on its way.)
        assertTrue(service.pings.get() >= 2, "answered " + service.pings.get());
        now.addAndGet(Duration.ofSeconds(60).toNanos());
        assertEquals(403, get(proxy, "http://a.test/").statusCode());
        assertEquals(2, service.connections.get(), "a minute is as long as it is kept");
        assertEquals(new ExternalAuthorization.Stats(0, 4, 0, 0, 0), authz.stats());
    }

    @ParameterizedTest
    @ValueSource(strings = {"closed", "goaway", "refused"})
    void aKeptConnectionTheServiceIsDoneWithIsReplaced(String how) {
        GrpcAuthzPeer service = service();
        service.answer = (call, peer) -> {
            if (call.connection() == 1 && call.stream() > 1) {
                switch (how) {
                    case "closed" -> peer.socket.close();
                    case "goaway" -> peer.writer.writeGoAway(1, ErrorCode.NO_ERROR, new byte[0]);
                    default -> peer.reset(call, ErrorCode.REFUSED_STREAM);
                }
            } else {
                peer.message(call, GrpcAuthzPeer.deny(Map.of()));
            }
        };
        ExternalAuthorization authz = authz(service).build();
        HttpProxyServer proxy = start(authz);
        for (int i = 0; i < 2; i++) assertEquals("", get(proxy, "http://a.test/").body());
        assertEquals(new ExternalAuthorization.Stats(0, 2, 0, 0, 0), authz.stats());
        assertEquals(2, service.connections.get());
    }

    @Test
    void whatTheServiceAnsweredOnAKeptConnectionIsNotAskedAgain() {
        GrpcAuthzPeer service = service();
        service.answer = (call, peer) -> {
            if (call.stream() == 1) peer.message(call, GrpcAuthzPeer.deny(Map.of()));
            else peer.reset(call, ErrorCode.INTERNAL_ERROR);
        };
        ExternalAuthorization authz = authz(service).build();
        HttpProxyServer proxy = start(authz);
        for (int i = 0; i < 2; i++) assertEquals(403, get(proxy, "http://a.test/").statusCode());
        assertEquals(new ExternalAuthorization.Stats(0, 1, 1, 0, 0), authz.stats());
        assertEquals(2, service.calls.size());
    }

    @Test
    void aConnectionThatIsGoingAwayIsNotKept() {
        GrpcAuthzPeer service = service();
        service.answer = (call, peer) -> {
            peer.writer.writeGoAway(call.stream(), ErrorCode.NO_ERROR, new byte[0]);
            peer.message(call, GrpcAuthzPeer.deny(Map.of()));
        };
        ExternalAuthorization authz = authz(service).build();
        HttpProxyServer proxy = start(authz);
        for (int i = 0; i < 2; i++) assertEquals(403, get(proxy, "http://a.test/").statusCode());
        assertEquals(new ExternalAuthorization.Stats(0, 2, 0, 0, 0), authz.stats());
        assertEquals(2, service.connections.get());
        assertEquals(2, service.calls.size());
    }

    /** More than the service's window and frames take, at first and for the whole connection. */
    @Test
    void aLargeRequestWaitsForTheServicesWindow() {
        GrpcAuthzPeer service = service();
        service.settings = Map.of(Http2Settings.INITIAL_WINDOW_SIZE, 100L, Http2Settings.HEADER_TABLE_SIZE, 0L);
        service.answer = (call, peer) -> peer.message(call, GrpcAuthzPeer.deny(Map.of()));
        ExternalAuthorization authz = authz(service).allowedRequestHeaders("x-a").build();
        HttpProxyServer proxy = start(TestBootstrap.bootstrap().withMaxHeaderSize(1 << 20), authz);
        String value = "v".repeat(100_000);
        for (int i = 0; i < 2; i++) {
            assertEquals(403, get(proxy, "http://a.test/", "X-A", value).statusCode());
            assertTrue(headers(service.calls.get(i).request()).contains(Map.of(1, "x-a", 2, value)));
        }
        assertEquals(1, service.connections.get());
        assertEquals(0, service.overruns.get());
        assertEquals(new ExternalAuthorization.Stats(0, 2, 0, 0, 0), authz.stats());
    }

    /** The service takes larger frames than the first 16 KiB, which it says as it answers the first call. */
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void aLargeRequestUsesTheFramesTheServiceTakes(boolean failureModeAllow) {
        HttpServer origin = origin();
        GrpcAuthzPeer service = service();
        service.settings = Map.of(Http2Settings.MAX_FRAME_SIZE, 32_768L);
        service.answer = (call, peer) -> peer.message(call, GrpcAuthzPeer.deny(Map.of()));
        ExternalAuthorization authz = authz(service).allowedRequestHeaders("x-a").failureModeAllow(failureModeAllow).build();
        HttpProxyServer proxy = start(TestBootstrap.bootstrap().withMaxHeaderSize(1 << 20), authz);
        for (String value : List.of("small", "v".repeat(20_000), "w".repeat(40_000))) {
            assertEquals(403, get(proxy, TestSupport.url(origin, "/"), "X-A", value).statusCode(), value.length() + " bytes");
            assertTrue(headers(service.calls.getLast().request()).contains(Map.of(1, "x-a", 2, value)));
        }
        assertEquals(1, service.connections.get());
        assertEquals(new ExternalAuthorization.Stats(0, 3, 0, 0, 0), authz.stats());
        assertEquals(0, originHits.get());
    }

    @Test
    void aConnectionThatTakesNoMoreStreamsIsNotKept() {
        GrpcAuthzPeer service = service();
        service.settings = Map.of(Http2Settings.MAX_CONCURRENT_STREAMS, 0L);
        service.answer = (call, peer) -> peer.message(call, GrpcAuthzPeer.deny(Map.of()));
        ExternalAuthorization authz = authz(service).build();
        HttpProxyServer proxy = start(authz);
        for (int i = 0; i < 2; i++) assertEquals(403, get(proxy, "http://a.test/").statusCode());
        assertEquals(new ExternalAuthorization.Stats(0, 2, 0, 0, 0), authz.stats());
        assertEquals(2, service.connections.get());
    }

    /** Without another call to find that its time is up. */
    @Test
    void anIdleConnectionIsClosedWhenItsTimeIsUp() throws Exception {
        GrpcAuthzPeer service = service();
        CountDownLatch closed = new CountDownLatch(3);
        CountDownLatch together = new CountDownLatch(3);
        service.answer = (call, peer) -> {
            together.countDown();
            together.await();
            peer.message(call, GrpcAuthzPeer.allow(Map.of()));
            peer.writer.flush();
            untilClosed(peer.socket, closed);
        };
        try (GrpcUnaryClient client = new GrpcUnaryClient(service.uri(),
                () -> List.of(java.net.InetAddress.getLoopbackAddress()), null, null, System::nanoTime, Duration.ofMillis(500))) {
            List<Thread> calls = new ArrayList<>();
            for (int i = 0; i < 3; i++) {
                calls.add(Thread.ofVirtual().start(() -> {
                    try {
                        client.call("/a.B/C", new byte[0], 1000, Duration.ofSeconds(20));
                    } catch (Exception e) {
                        throw new AssertionError(e);
                    }
                }));
            }
            for (Thread t : calls) t.join();
            assertTrue(closed.await(10, java.util.concurrent.TimeUnit.SECONDS));
            assertEquals(0, client.idleConnections());
        }
    }

    /** A check that is made, or goes on, when the filter is closed does not leave a client behind. */
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void nothingIsAskedOnceTheFilterIsClosed(boolean http) throws Exception {
        GrpcAuthzPeer service = service();
        ExternalAuthorization.Builder builder = authz(service);
        if (http) builder.service(URI.create(service.uri().toString().replace("grpc:", "http:")));
        ExternalAuthorization authz = builder.timeout(Duration.ofSeconds(2)).build();
        HttpProxyServer proxy = start(authz);
        authz.close();
        assertEquals(403, get(proxy, "http://a.test/").statusCode());
        assertEquals(new ExternalAuthorization.Stats(0, 0, 1, 0, 0), authz.stats());
        assertEquals(0, service.connections.get());
    }

    @Test
    void closingEndsTheCallsInProgress() throws Exception {
        GrpcAuthzPeer service = service();
        CountDownLatch asked = new CountDownLatch(1);
        CountDownLatch closed = new CountDownLatch(1);
        service.answer = (call, peer) -> {
            asked.countDown();
            untilClosed(peer.socket, closed);
        };
        ExternalAuthorization authz = authz(service).timeout(Duration.ofMinutes(5)).build();
        HttpProxyServer proxy = start(authz);
        java.util.concurrent.FutureTask<Integer> request = new java.util.concurrent.FutureTask<>(
                () -> get(proxy, "http://a.test/").statusCode());
        Thread.ofVirtual().start(request);
        assertTrue(asked.await(20, java.util.concurrent.TimeUnit.SECONDS));
        authz.close();
        assertEquals(403, request.get(20, java.util.concurrent.TimeUnit.SECONDS));
        assertTrue(closed.await(20, java.util.concurrent.TimeUnit.SECONDS));
        assertEquals(403, get(proxy, "http://a.test/").statusCode());
        assertEquals(1, service.calls.size(), "none is made after it");
    }

    // ---- TLS -----------------------------------------------------------------------------------------

    private static HttpClient trusting(CertificateAuthority ca) {
        return HttpClient.newBuilder().sslContext(ca.clientContext()).build();
    }

    @Test
    void overTlsTheServiceMustHaveItsNameAndSpeakHttp2() {
        Map<GrpcAuthzPeer, Boolean> services = new LinkedHashMap<>();
        services.put(service(new GrpcAuthzPeer(CA.serverContext("127.0.0.1"), "h2")), true);
        services.put(service(new GrpcAuthzPeer(CA.serverContext("other.test"), "h2")), false);
        services.put(service(new GrpcAuthzPeer(CA.serverContext("127.0.0.1"), null)), false);
        services.forEach((service, works) -> {
            service.answer = (call, peer) -> peer.message(call, GrpcAuthzPeer.deny(Map.of(1, Map.of(1, 401))));
            HttpProxyServer proxy = start(authz(service).httpClient(trusting(CA)).build());
            assertEquals(works ? 401 : 403, get(proxy, "http://a.test/").statusCode());
            assertEquals(works ? 1 : 0, service.calls.size());
            if (works) assertEquals("https", service.calls.getFirst().headers().get(":scheme"));
        });
        GrpcAuthzPeer untrusted = service(new GrpcAuthzPeer(CA.serverContext("127.0.0.1"), "h2"));
        assertEquals(403, get(start(authz(untrusted).build()), "http://a.test/").statusCode());
        assertEquals(0, untrusted.calls.size());
    }

    // ---- settings ------------------------------------------------------------------------------------

    @Test
    void theServiceIsAHostAndAPort() {
        for (String bad : List.of("grpc://a:1/check", "grpcs://user@a:1", "grpc://a?b", "grpc:a", "ftp://a")) {
            assertThrows(IllegalArgumentException.class, () -> ExternalAuthorization.builder().set("service", bad), bad);
        }
        for (String good : List.of("grpc://a", "GRPCS://a:1/", "grpc://[::1]:2")) {
            ExternalAuthorization authz = ExternalAuthorization.builder().set("service", good).build();
            assertEquals(URI.create(good), authz.toBuilder().build().service());
        }
    }

    @Test
    void answersAreCachedAsOfAnHttpService() {
        HttpServer origin = origin();
        GrpcAuthzPeer service = service();
        service.answer = (call, peer) -> peer.message(call, GrpcAuthzPeer.allow(Map.of(
                2, GrpcAuthzPeer.header("x-user", "alice"), 5, "x-token")));
        ExternalAuthorization authz = authz(service).allowedUpstreamHeaders("x-user").cacheKeyHeaders("x-token")
                .cacheTtl(Duration.ofMinutes(1)).build();
        HttpProxyServer proxy = start(authz);
        for (int i = 0; i < 2; i++) {
            HttpResponse<String> response = get(proxy, TestSupport.url(origin, "/"), "X-Token", "t");
            assertEquals(List.of("alice"), echoed(response, "x-user"));
            assertEquals(List.of(), echoed(response, "x-token"));
        }
        assertEquals(1, service.calls.size());
        assertEquals(new ExternalAuthorization.Stats(2, 0, 0, 0, 1), authz.stats());
    }

    @Test
    void theTimeLeftIsSentInTheUnitThatHoldsIt() {
        assertEquals("1n", GrpcUnaryClient.timeout(-5));
        assertEquals("99999999n", GrpcUnaryClient.timeout(99_999_999));
        assertEquals("100000u", GrpcUnaryClient.timeout(100_000_000));
        assertEquals("200000u", GrpcUnaryClient.timeout(200_000_000));
        assertEquals("3600000m", GrpcUnaryClient.timeout(Duration.ofHours(1).toNanos()));
        assertEquals("2562047H", GrpcUnaryClient.timeout(Long.MAX_VALUE));
    }

    // ---- another implementation ----------------------------------------------------------------------

    /** grpcio's server, over cleartext and TLS. */
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void grpcioAllowsAndDenies(boolean tls, @TempDir Path dir) throws Exception {
        GrpcPeers.assumeAvailable();
        HttpServer origin = origin();
        try (GrpcPeers.Server server = tls ? new GrpcPeers.Server(dir, CA) : GrpcPeers.Server.insecure(dir)) {
            ExternalAuthorization authz = ExternalAuthorization.builder().destinationPolicy(DestinationPolicy.permitAll())
                    .service(URI.create((tls ? "grpcs" : "grpc") + "://127.0.0.1:" + server.port)).timeout(Duration.ofSeconds(20))
                    .httpClient(trusting(CA)).allowedRequestHeaders("authorization").allowedUpstreamHeaders("x-user").build();
            HttpProxyServer proxy = start(authz);
            for (int i = 0; i < 2; i++) {
                HttpResponse<String> allowed = get(proxy, TestSupport.url(origin, "/"), "Authorization", "Bearer good");
                assertEquals(List.of("alice"), echoed(allowed, "x-user"));
                assertEquals(List.of(), echoed(allowed, "authorization"));
                HttpResponse<String> denied = get(proxy, TestSupport.url(origin, "/"), "Authorization", "Bearer bad");
                assertEquals(401, denied.statusCode());
                assertEquals("who?", denied.body());
                assertEquals("Bearer", denied.headers().firstValue("www-authenticate").orElse(null));
                assertEquals(403, get(proxy, TestSupport.url(origin, "/")).statusCode());
            }
            assertEquals(new ExternalAuthorization.Stats(2, 2, 2, 0, 0), authz.stats());
        }
    }
}

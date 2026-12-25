package org.microproxy.extras;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.microproxy.TestSupport.client;
import static org.microproxy.TestSupport.get;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.net.Socket;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.microproxy.FlowRecord;
import org.microproxy.HttpFiltersChain;
import org.microproxy.HttpFiltersSource;
import org.microproxy.HttpProxyServer;
import org.microproxy.HttpProxyServerBootstrap;
import org.microproxy.MicroProxy;
import org.microproxy.RecordedFlows;
import org.microproxy.ResponseFlag;
import org.microproxy.ResponseSource;
import org.microproxy.TestBootstrap;
import org.microproxy.TestSupport;
import org.microproxy.http.DefaultHttpRequest;
import org.microproxy.http.HttpMethod;
import org.microproxy.http.HttpVersion;
import org.microproxy.stats.Counter;
import org.microproxy.stats.Metric;

/**
 * The external authorization filter end to end, against an authorization service and an origin
 * run by the test: what the service is sent, what an allow, a denial and a failure do to the
 * exchange, the timeout at and inside its edge, failure mode allow, and the answer cache.
 */
class ExternalAuthorizationTest {

    private final List<AutoCloseable> closeables = new ArrayList<>();
    /** Released at the end of each test, so a service told to hang lets go. */
    private final CountDownLatch hang = new CountDownLatch(1);
    private final RecordedFlows flows = new RecordedFlows();

    /** What the service received: one entry per check. */
    private final List<Check> checks = new CopyOnWriteArrayList<>();
    /** How the service answers, settable per test. */
    private volatile Answer answer = exchange -> respond(exchange, 200, Map.of(), "");
    private final AtomicInteger originHits = new AtomicInteger();

    record Check(String method, String uri, Map<String, List<String>> headers) {
        String header(String name) {
            List<String> values = headers.get(name.toLowerCase());
            return values == null ? null : String.join(",", values);
        }
    }

    @FunctionalInterface
    interface Answer {
        void answer(HttpExchange exchange) throws IOException;
    }

    @AfterEach
    void tearDown() throws Exception {
        hang.countDown();
        for (AutoCloseable c : closeables.reversed()) c.close();
    }

    private static void respond(HttpExchange exchange, int status, Map<String, String> headers, String body)
            throws IOException {
        headers.forEach((k, v) -> exchange.getResponseHeaders().add(k, v));
        byte[] out = body.getBytes(StandardCharsets.UTF_8);
        exchange.sendResponseHeaders(status, out.length == 0 ? -1 : out.length);
        if (out.length > 0) exchange.getResponseBody().write(out);
        exchange.close();
    }

    /** The authorization service: records each check, then answers with {@link #answer}. */
    private HttpServer service() {
        HttpServer server = TestSupport.origin(exchange -> {
            Map<String, List<String>> headers = new TreeMap<>();
            exchange.getRequestHeaders().forEach((k, v) -> headers.put(k.toLowerCase(), List.copyOf(v)));
            checks.add(new Check(exchange.getRequestMethod(), exchange.getRequestURI().toString(), headers));
            exchange.getRequestBody().readAllBytes();
            answer.answer(exchange);
        });
        closeables.add(() -> server.stop(0));
        return server;
    }

    private HttpServer origin() {
        HttpServer origin = TestSupport.origin(exchange -> {
            originHits.incrementAndGet();
            TestSupport.echo().handle(exchange);
        });
        closeables.add(() -> origin.stop(0));
        return origin;
    }

    private static URI uri(HttpServer server, String path) {
        return URI.create(TestSupport.url(server, path));
    }

    private HttpProxyServer start(HttpFiltersSource filters) {
        HttpProxyServer proxy = TestBootstrap.bootstrap().withPort(0).withMetrics(true).plusActivityTracker(flows)
                .withFiltersSource(filters).start();
        closeables.add(proxy::abort);
        if (filters instanceof AutoCloseable c) closeables.add(c);
        return proxy;
    }

    /**
     * The service's name is looked up within the check's timeout, off the request's thread, and once for
     * all checks that wait; its answer is used when it comes.
     */
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void aNameThatIsNotLookedUpInTime(boolean grpc) throws Exception {
        HttpServer service = service();
        HttpServer origin = origin();
        ExternalAuthorization authz = ExternalAuthorization.builder()
                .service(URI.create((grpc ? "grpc" : "http") + "://localhost:" + service.getAddress().getPort()))
                .timeout(Duration.ofMillis(300)).build();
        AtomicInteger lookups = new AtomicInteger();
        List<Boolean> virtual = new CopyOnWriteArrayList<>();
        authz.names = host -> {
            lookups.incrementAndGet();
            virtual.add(Thread.currentThread().isVirtual());
            try {
                hang.await();
            } catch (InterruptedException e) {
                throw new IOException(e);
            }
            return java.net.InetAddress.getAllByName(host);
        };
        HttpProxyServer proxy = start(authz);
        for (int i = 0; i < 2; i++) assertEquals(403, get(client(proxy), TestSupport.url(origin, "/")).statusCode());
        assertEquals(1, lookups.get());
        assertEquals(List.of(false), virtual);
        assertEquals(0, originHits.get());
        if (grpc) return;
        hang.countDown();
        TestSupport.eventually("the service is asked", () -> {
            return get(client(proxy), TestSupport.url(origin, "/")).statusCode() == 200;
        });
    }

    /** No thread for the lookup: that check fails, and does not leave the next ones waiting for nobody. */
    @Test
    void aLookupThatCannotBeginIsTriedAgain() throws Exception {
        HttpServer service = service();
        HttpServer origin = origin();
        ExternalAuthorization authz = ExternalAuthorization.builder()
                .service(URI.create("http://localhost:" + service.getAddress().getPort())).timeout(Duration.ofSeconds(20)).build();
        java.util.concurrent.Executor real = authz.lookups;
        AtomicInteger refused = new AtomicInteger();
        authz.lookups = task -> {
            if (refused.getAndIncrement() == 0) throw new java.util.concurrent.RejectedExecutionException("boom");
            if (refused.get() == 2) throw new OutOfMemoryError("unable to create native thread");
            real.execute(task);
        };
        HttpProxyServer proxy = start(authz);
        assertEquals(403, get(client(proxy), TestSupport.url(origin, "/")).statusCode());
        assertEquals(403, get(client(proxy), TestSupport.url(origin, "/")).statusCode());
        assertEquals(200, get(client(proxy), TestSupport.url(origin, "/")).statusCode());
        assertEquals(1, checks.size());
    }

    private static HttpResponse<String> get(HttpClient client, String url, String... headers) {
        java.net.http.HttpRequest.Builder b = java.net.http.HttpRequest.newBuilder(URI.create(url))
                .timeout(Duration.ofSeconds(20));
        for (int i = 0; i < headers.length; i += 2) b.header(headers[i], headers[i + 1]);
        return TestSupport.send(client, b.build());
    }

    private FlowRecord record(int status) {
        return flows.await("a " + status + " record", r -> r.responseCode() == status);
    }

    private static long stat(HttpProxyServer proxy, String name) {
        Metric metric = proxy.getStats().get(name);
        return assertInstanceOf(Counter.class, metric, name + " is registered").value();
    }

    // -----------------------------------------------------------------------------------------
    // Allow
    // -----------------------------------------------------------------------------------------

    @Test
    void theConfiguredServiceNeedsNoAllowanceEvenOnLoopback() {
        HttpServer service = service();
        answer = exchange -> respond(exchange, 401, Map.of(), "who?");
        // the default destination policy, not permitAll: the proxy itself denies internal destinations
        ExternalAuthorization authz = ExternalAuthorization.builder().service(uri(service, "")).build();
        HttpProxyServer proxy = MicroProxy.bootstrap().withPort(0).withMetrics(true).withFiltersSource(authz).start();
        closeables.add(proxy::abort);
        closeables.add(authz);
        HttpResponse<String> response = get(client(proxy), "http://example.test/orders");
        assertEquals(401, response.statusCode());
        assertEquals("who?", response.body());
        assertEquals(1, checks.size(), "the service on loopback was called");
        assertEquals(0, authz.stats().error());
    }

    @Test
    void aTwoHundredLetsTheRequestThroughWithOnlyTheAllowedUpstreamHeaders() {
        HttpServer origin = origin();
        HttpServer service = service();
        answer = exchange -> respond(exchange, 200, Map.of("X-User", "alice", "X-Secret", "s3cret"), "ignored");
        ExternalAuthorization authz = ExternalAuthorization.builder().timeout(Duration.ofSeconds(20)).destinationPolicy(org.microproxy.DestinationPolicy.permitAll()).service(uri(service, ""))
                .allowedUpstreamHeaders("x-user").build();
        HttpProxyServer proxy = start(authz);

        HttpResponse<String> response = get(client(proxy), TestSupport.url(origin, "/orders?id=1"),
                "X-User", "mallory");
        assertEquals(200, response.statusCode());
        assertEquals(List.of("alice"), TestSupport.echoedHeader(response.body(), "x-user"),
                "the service's value replaces the client's");
        assertEquals(List.of(), TestSupport.echoedHeader(response.body(), "x-secret"));
        assertEquals(1, checks.size());
        assertEquals(new ExternalAuthorization.Stats(1, 0, 0, 0, 0), authz.stats());
        assertEquals(1, stat(proxy, "ext_authz.ok"));
        assertEquals(0, stat(proxy, "ext_authz.denied"));
        assertTrue(record(200).responseFlags().isEmpty());
    }

    /** What the service decides by is the proxy's word: a client's header of that name never reaches it, allowed or not. */
    @Test
    void theServiceGetsThePathToDecideByAndNeverTheClientsWordOnIt() {
        ExternalAuthorization authz = ExternalAuthorization.builder().service(URI.create("http://127.0.0.1:9/"))
                .allowedRequestHeaders("x-microproxy-normalized-path", "cookie").build();
        for (Map.Entry<String, String> e : Map.of("/%61dmin/x?y=1", "/admin/x", "http://a.test/public", "/public",
                "/a/../admin", "", "//admin", "", "/public%2F..%2Fadmin", "").entrySet()) {
            org.microproxy.http.HttpRequest request = new DefaultHttpRequest(HttpVersion.HTTP_1_1, HttpMethod.GET, e.getKey());
            request.headers().set("Host", "a.test");
            request.headers().set("X-MicroProxy-Normalized-Path", "/public");
            assertEquals(e.getValue(), String.join(",", authz.checkRequest(request, null).headers()
                    .allValues("x-microproxy-normalized-path")), e.getKey());
        }
    }

    /** An answer that is kept for a path is not for the path a client names in a header. */
    @Test
    void aCachedAnswerIsForThePathTheProxySees() throws Exception {
        List<String> asked = new java.util.concurrent.CopyOnWriteArrayList<>();
        com.sun.net.httpserver.HttpServer service = TestSupport.origin(exchange -> {
            String path = exchange.getRequestHeaders().getFirst("X-MicroProxy-Normalized-Path");
            asked.add(String.valueOf(path));
            exchange.sendResponseHeaders("/public".equals(path) ? 200 : 403, -1);
            exchange.close();
        });
        com.sun.net.httpserver.HttpServer origin = TestSupport.origin(TestSupport.fixed(200, "ok"));
        HttpProxyServer proxy = TestBootstrap.bootstrap().withPort(0).plusFiltersSource(ExternalAuthorization.builder()
                .service(URI.create(TestSupport.url(service, "/"))).cacheKeyHeaders("x-microproxy-normalized-path")
                .cacheTtl(Duration.ofMinutes(5)).build()).start();
        try {
            for (int i = 0; i < 2; i++) assertTrue(claiming(proxy, origin, "/public", "/x").startsWith("HTTP/1.1 200"));
            assertEquals(List.of("/public"), asked, "the second answer was kept");
            assertTrue(claiming(proxy, origin, "/admin", "/public").startsWith("HTTP/1.1 403"));
            for (String path : List.of("/a//b", "/a/../admin")) assertTrue(claiming(proxy, origin, path, "/public").startsWith("HTTP/1.1 403"));
            assertEquals(List.of("/public", "/admin", "null", "null"), asked);
        } finally {
            proxy.abort();
            service.stop(0);
            origin.stop(0);
        }
    }

    private static String claiming(HttpProxyServer proxy, com.sun.net.httpserver.HttpServer origin, String path, String claim)
            throws java.io.IOException {
        return TestSupport.rawExchange(proxy.getListenAddress(), "GET " + TestSupport.url(origin, path) + " HTTP/1.1\r\nHost: x\r\n"
                + "X-MicroProxy-Normalized-Path: " + claim + "\r\nConnection: close\r\n\r\n");
    }

    @Test
    void theServiceGetsTheMethodPathAndOnlyTheAllowedHeaders() {
        HttpServer origin = origin();
        HttpServer service = service();
        ExternalAuthorization without = ExternalAuthorization.builder().timeout(Duration.ofSeconds(20)).destinationPolicy(org.microproxy.DestinationPolicy.permitAll()).service(uri(service, "/check/")).build();
        HttpProxyServer proxy = start(without);
        String target = TestSupport.url(origin, "/orders/7?id=1&x=%2F");
        assertEquals(200, get(client(proxy), target, "Authorization", "Bearer t0k", "Cookie", "c=1")
                .statusCode());

        Check check = checks.getFirst();
        assertEquals("GET", check.method());
        assertEquals("/check/orders/7?id=1&x=%2F", check.uri(), "the service path prefixes the client's");
        assertNull(check.header("authorization"), "not sent unless allowed");
        assertNull(check.header("cookie"));
        assertEquals("GET", check.header("x-forwarded-method"));
        assertEquals("127.0.0.1:" + origin.getAddress().getPort(), check.header("x-forwarded-host"));
        assertEquals(target, check.header("x-forwarded-uri"));
        assertEquals("127.0.0.1", check.header("x-forwarded-for"));
        assertNull(check.header("content-type"));

        ExternalAuthorization with = ExternalAuthorization.builder().timeout(Duration.ofSeconds(20)).destinationPolicy(org.microproxy.DestinationPolicy.permitAll()).service(uri(service, ""))
                .allowedRequestHeaders("Authorization").build();
        HttpProxyServer second = start(with);
        java.net.http.HttpRequest delete = java.net.http.HttpRequest.newBuilder(URI.create(target))
                .header("Authorization", "Bearer t0k").header("Cookie", "c=1")
                .method("DELETE", java.net.http.HttpRequest.BodyPublishers.ofString("body"))
                .timeout(Duration.ofSeconds(20)).build();
        HttpResponse<String> deleted = TestSupport.send(client(second), delete);
        assertEquals(200, deleted.statusCode());
        assertEquals("body", TestSupport.echoedBody(deleted.body()), "the body still reaches the origin");
        Check check2 = checks.get(1);
        assertEquals("DELETE", check2.method(), "the client's method");
        assertEquals("/orders/7?id=1&x=%2F", check2.uri());
        assertEquals("Bearer t0k", check2.header("authorization"));
        assertNull(check2.header("cookie"));
    }

    @Test
    void aConnectIsCheckedAsAGetWithItsMethodAndHostForwarded() throws Exception {
        HttpServer service = service();
        answer = exchange -> respond(exchange, 403, Map.of(), "no tunnels");
        HttpProxyServer proxy = start(ExternalAuthorization.builder().timeout(Duration.ofSeconds(20)).destinationPolicy(org.microproxy.DestinationPolicy.permitAll()).service(uri(service, "/authz")).build());
        String reply = TestSupport.rawExchange(proxy.getListenAddress(),
                "CONNECT example.test:443 HTTP/1.1\r\nHost: example.test:443\r\nConnection: close\r\n\r\n");
        assertTrue(reply.startsWith("HTTP/1.1 403"), reply);
        assertTrue(reply.endsWith("no tunnels"), reply);
        Check check = checks.getFirst();
        assertEquals("GET", check.method());
        assertEquals("/authz", check.uri());
        assertEquals("CONNECT", check.header("x-forwarded-method"));
        assertEquals("example.test:443", check.header("x-forwarded-host"));
    }

    @Test
    void requestsTheConditionSkipsAreNotChecked() {
        HttpServer origin = origin();
        HttpServer service = service();
        answer = exchange -> respond(exchange, 403, Map.of(), "");
        HttpProxyServer proxy = start(ExternalAuthorization.builder().timeout(Duration.ofSeconds(20)).destinationPolicy(org.microproxy.DestinationPolicy.permitAll()).service(uri(service, ""))
                .when((request, flow) -> !request.uri().contains("/public/")).build());
        assertEquals(200, get(client(proxy), TestSupport.url(origin, "/public/a")).statusCode());
        assertEquals(0, checks.size());
        assertEquals(403, get(client(proxy), TestSupport.url(origin, "/private/a")).statusCode());
        assertEquals(1, checks.size());
    }

    @Test
    void clientCopiesOfTheUpstreamHeadersNeverPassWhateverTheOutcome() {
        HttpServer origin = origin();
        HttpServer service = service();
        ExternalAuthorization authz = ExternalAuthorization.builder().timeout(Duration.ofSeconds(20)).destinationPolicy(org.microproxy.DestinationPolicy.permitAll()).service(uri(service, ""))
                .allowedUpstreamHeaders("x-user").failureModeAllow(true)
                .when((request, flow) -> !request.uri().contains("/public/")).build();
        HttpClient client = client(start(authz));

        answer = exchange -> respond(exchange, 200, Map.of("X-Other", "1"), "");
        HttpResponse<String> allowed = get(client, TestSupport.url(origin, "/a"), "X-User", "mallory");
        assertEquals(200, allowed.statusCode());
        assertEquals(List.of(), TestSupport.echoedHeader(allowed.body(), "x-user"),
                "a 200 without the header removes the client's");

        answer = exchange -> respond(exchange, 503, Map.of(), "");
        HttpResponse<String> failedOpen = get(client, TestSupport.url(origin, "/a"), "X-User", "mallory");
        assertEquals(200, failedOpen.statusCode());
        assertEquals(List.of(), TestSupport.echoedHeader(failedOpen.body(), "x-user"),
                "failure mode allow does not let the client's through");

        HttpResponse<String> skipped = get(client, TestSupport.url(origin, "/public/a"), "X-User", "mallory");
        assertEquals(200, skipped.statusCode());
        assertEquals(List.of(), TestSupport.echoedHeader(skipped.body(), "x-user"),
                "nor does a request the condition skips");

        answer = exchange -> respond(exchange, 200, Map.of("X-User", "alice"), "");
        HttpResponse<String> set = get(client, TestSupport.url(origin, "/a"), "X-User", "mallory", "X-User", "eve");
        assertEquals(List.of("alice"), TestSupport.echoedHeader(set.body(), "x-user"));
        assertEquals(new ExternalAuthorization.Stats(2, 0, 1, 1, 0), authz.stats());
        assertEquals(3, checks.size());
    }

    // -----------------------------------------------------------------------------------------
    // Client input the check request cannot carry
    // -----------------------------------------------------------------------------------------

    /** An origin that takes any request head, so that what reaches it is the proxy's choice. */
    private TestSupport.RawServer lenientOrigin() {
        TestSupport.RawServer server = TestSupport.rawServer(s -> {
            TestSupport.readUntil(s.getInputStream(), "\r\n\r\n");
            originHits.incrementAndGet();
            s.getOutputStream().write("HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\norigin"
                    .getBytes(StandardCharsets.ISO_8859_1));
        });
        closeables.add(server);
        return server;
    }

    private static String rawGet(HttpProxyServer proxy, TestSupport.RawServer origin, String header)
            throws IOException {
        String authority = "127.0.0.1:" + origin.port();
        return TestSupport.rawExchange(proxy.getListenAddress(), "GET http://" + authority + "/x HTTP/1.1\r\nHost: "
                + authority + "\r\n" + header + "\r\nConnection: close\r\n\r\n");
    }

    @Test
    void aHeaderValueTheServiceCannotBeSentIsABadRequestNotAServiceFailure() throws Exception {
        TestSupport.RawServer origin = lenientOrigin();
        HttpServer service = service();
        answer = exchange -> respond(exchange, 403, Map.of(), "");
        ExternalAuthorization open = ExternalAuthorization.builder().destinationPolicy(org.microproxy.DestinationPolicy.permitAll()).service(uri(service, ""))
                .allowedRequestHeaders("authorization").failureModeAllow(true).timeout(Duration.ofSeconds(10))
                .build();
        HttpProxyServer proxy = start(open);

        assertTrue(rawGet(proxy, origin, "Authorization: ab").startsWith("HTTP/1.1 403"));
        assertEquals(1, checks.size());
        for (String bad : List.of("a\u0001b", "a\u007fb")) {
            String reply = rawGet(proxy, origin, "Authorization: " + bad);
            assertTrue(reply.startsWith("HTTP/1.1 400"), "refused, not let through by failure mode allow: " + reply);
        }
        assertEquals(0, originHits.get(), "never reaches the origin");
        assertEquals(1, checks.size(), "nor the service");
        assertEquals(new ExternalAuthorization.Stats(0, 1, 0, 0, 0), open.stats(),
                "not a service failure: neither error nor failure_mode_allowed");
        FlowRecord r = record(400);
        assertEquals(EnumSet.of(ResponseFlag.DOWNSTREAM_PROTOCOL_ERROR), r.responseFlags());
        assertEquals("ext_authz_invalid_request", r.responseCodeDetails());
        assertEquals(ResponseSource.FILTER, r.source());

        ExternalAuthorization closed = open.toBuilder().failureModeAllow(false).build();
        HttpProxyServer second = start(closed);
        assertTrue(rawGet(second, origin, "Authorization: a\u0001b").startsWith("HTTP/1.1 400"));
        assertEquals(new ExternalAuthorization.Stats(0, 0, 0, 0, 0), closed.stats(), "ext_authz.error stays 0");
        assertEquals(0, originHits.get());
    }

    @Test
    void aHostTheServiceCannotBeSentFailsToBuildTheCheckAsBadInput() {
        ExternalAuthorization authz = ExternalAuthorization.builder().destinationPolicy(org.microproxy.DestinationPolicy.permitAll()).service(URI.create("http://authz/check"))
                .build();
        DefaultHttpRequest request = new DefaultHttpRequest(HttpVersion.HTTP_1_1, HttpMethod.GET, "/x");
        request.headers().set("Host", "shop\u0001.test");
        assertThrows(IllegalArgumentException.class, () -> authz.checkRequest(request, null),
                "the X-Forwarded-Host value is the client's, refused as bad input like any other");
    }

    // -----------------------------------------------------------------------------------------
    // Dot segments
    // -----------------------------------------------------------------------------------------

    @Test
    void dotSegmentsCannotLeaveTheServicePath() throws Exception {
        HttpServer service = service();
        answer = exchange -> respond(exchange, 403, Map.of(), "");
        HttpProxyServer proxy = start(ExternalAuthorization.builder().timeout(Duration.ofSeconds(20)).destinationPolicy(org.microproxy.DestinationPolicy.permitAll()).service(uri(service, "/check")).build());
        String reply = TestSupport.rawExchange(proxy.getListenAddress(),
                "GET http://origin.test/../admin/reset HTTP/1.1\r\nHost: origin.test\r\nConnection: close\r\n\r\n");
        assertTrue(reply.startsWith("HTTP/1.1 403"), reply);
        Check check = checks.getFirst();
        assertEquals("/check/admin/reset", check.uri(), "the client's path, normalized, under the service path");
        assertEquals("http://origin.test/../admin/reset", check.header("x-forwarded-uri"), "the target as sent");
    }

    @Test
    void theClientsPathHasItsDotSegmentsRemovedBeforeItIsJoined() {
        ExternalAuthorization authz = ExternalAuthorization.builder().destinationPolicy(org.microproxy.DestinationPolicy.permitAll()).service(URI.create("http://authz/check"))
                .build();
        Map<String, String> cases = new java.util.LinkedHashMap<>();
        cases.put("/../admin/reset", "/check/admin/reset");
        cases.put("/a/./b/../c?x=/../y", "/check/a/c?x=/../y");
        cases.put("/a/%2e%2E/%2E/admin", "/check/admin");
        cases.put("/..;jsessionid=1/admin", "/check/admin");
        cases.put("/a/b/..", "/check/a/");
        cases.put("/..", "/check/");
        cases.put("/a//../b/", "/check/a/b/");
        cases.put("/a/..b/.c/...", "/check/a/..b/.c/...");
        cases.put("/orders?id=1", "/check/orders?id=1");
        cases.forEach((target, expected) -> {
            DefaultHttpRequest request = new DefaultHttpRequest(HttpVersion.HTTP_1_1, HttpMethod.GET, target);
            request.headers().set("Host", "origin.test");
            assertEquals(URI.create("http://authz" + expected), authz.checkRequest(request, null).uri(), target);
            assertEquals(target, authz.checkRequest(request, null).headers().firstValue("x-forwarded-uri")
                    .orElse(null));
        });
    }

    // -----------------------------------------------------------------------------------------
    // Deny
    // -----------------------------------------------------------------------------------------

    @Test
    void anyOtherStatusIsTheClientsAnswerVerbatimWithUaex() {
        HttpServer origin = origin();
        HttpServer service = service();
        answer = exchange -> respond(exchange, 401,
                Map.of("WWW-Authenticate", "Bearer realm=\"api\"", "Content-Type", "application/json"),
                "{\"error\":\"invalid_token\"}");
        ExternalAuthorization authz = ExternalAuthorization.builder().timeout(Duration.ofSeconds(20)).destinationPolicy(org.microproxy.DestinationPolicy.permitAll()).service(uri(service, "")).build();
        HttpProxyServer proxy = start(authz);

        HttpResponse<String> response = get(client(proxy), TestSupport.url(origin, "/x"));
        assertEquals(401, response.statusCode());
        assertEquals("{\"error\":\"invalid_token\"}", response.body());
        assertEquals("Bearer realm=\"api\"", response.headers().firstValue("WWW-Authenticate").orElse(null));
        assertEquals("application/json", response.headers().firstValue("Content-Type").orElse(null));
        assertEquals(0, originHits.get(), "a denied request never reaches the origin");
        FlowRecord r = record(401);
        assertEquals(EnumSet.of(ResponseFlag.UNAUTHORIZED_EXTERNAL_SERVICE), r.responseFlags());
        assertEquals("ext_authz_denied", r.responseCodeDetails());
        assertEquals(ResponseSource.FILTER, r.source());
        assertEquals(new ExternalAuthorization.Stats(0, 1, 0, 0, 0), authz.stats());
        assertEquals(1, stat(proxy, "ext_authz.denied"));
    }

    @Test
    void aRedirectIsPassedOnNotFollowed() {
        HttpServer origin = origin();
        HttpServer service = service();
        answer = exchange -> respond(exchange, 302, Map.of("Location", "https://login.test/"), "");
        HttpProxyServer proxy = start(ExternalAuthorization.builder().timeout(Duration.ofSeconds(20)).destinationPolicy(org.microproxy.DestinationPolicy.permitAll()).service(uri(service, "")).build());
        HttpResponse<String> response = get(client(proxy), TestSupport.url(origin, "/x"));
        assertEquals(302, response.statusCode());
        assertEquals("https://login.test/", response.headers().firstValue("Location").orElse(null));
        assertEquals(1, checks.size());
    }

    // -----------------------------------------------------------------------------------------
    // Errors, the timeout and failure mode allow
    // -----------------------------------------------------------------------------------------

    @Test
    void aServiceSlowerThanTheTimeoutIsAnErrorAnsweredWith403AtTheTimeout() {
        HttpServer origin = origin();
        HttpServer service = service();
        answer = exchange -> {
            await(hang);
            respond(exchange, 200, Map.of(), "");
        };
        ExternalAuthorization authz = ExternalAuthorization.builder().destinationPolicy(org.microproxy.DestinationPolicy.permitAll()).service(uri(service, ""))
                .timeout(Duration.ofMillis(300)).build();
        HttpProxyServer proxy = start(authz);

        long started = System.nanoTime();
        HttpResponse<String> response = get(client(proxy), TestSupport.url(origin, "/x"));
        long tookMillis = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started);
        assertEquals(403, response.statusCode());
        assertTrue(tookMillis >= 300, "answered at the timeout, not before: " + tookMillis + " ms");
        assertTrue(tookMillis < 10_000, "answered at the timeout, not when the service answers: " + tookMillis);
        assertEquals(0, originHits.get());
        FlowRecord r = record(403);
        assertEquals(EnumSet.of(ResponseFlag.UNAUTHORIZED_EXTERNAL_SERVICE), r.responseFlags());
        assertEquals("ext_authz_error", r.responseCodeDetails());
        assertEquals(new ExternalAuthorization.Stats(0, 0, 1, 0, 0), authz.stats());
        assertEquals(1, stat(proxy, "ext_authz.error"));
    }

    @Test
    void anAnswerWhoseBodyStallsIsAnErrorAtTheTimeout() {
        HttpServer origin = origin();
        HttpServer service = service();
        answer = exchange -> {
            exchange.sendResponseHeaders(401, 100);
            exchange.getResponseBody().write("partial".getBytes(StandardCharsets.UTF_8));
            exchange.getResponseBody().flush();
            await(hang);
            exchange.close();
        };
        ExternalAuthorization authz = ExternalAuthorization.builder().destinationPolicy(org.microproxy.DestinationPolicy.permitAll()).service(uri(service, ""))
                .timeout(Duration.ofMillis(300)).build();
        HttpProxyServer proxy = start(authz);
        long started = System.nanoTime();
        assertEquals(403, get(client(proxy), TestSupport.url(origin, "/x")).statusCode());
        long tookMillis = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started);
        assertTrue(tookMillis < 10_000, "the timeout covers the answer's body too: " + tookMillis + " ms");
        assertEquals(new ExternalAuthorization.Stats(0, 0, 1, 0, 0), authz.stats());
    }

    @Test
    void anAnswerAtHalfTheTimeoutAllows() {
        HttpServer origin = origin();
        HttpServer service = service();
        answer = exchange -> {
            pause(Duration.ofMillis(1000));
            respond(exchange, 200, Map.of(), "");
        };
        ExternalAuthorization authz = ExternalAuthorization.builder().destinationPolicy(org.microproxy.DestinationPolicy.permitAll()).service(uri(service, ""))
                .timeout(Duration.ofMillis(2000)).build();
        HttpProxyServer proxy = start(authz);
        assertEquals(200, get(client(proxy), TestSupport.url(origin, "/x")).statusCode());
        assertEquals(1, originHits.get());
        assertEquals(new ExternalAuthorization.Stats(1, 0, 0, 0, 0), authz.stats());
    }

    @Test
    void failureModeAllowLetsTheRequestThroughAndCountsIt() {
        HttpServer origin = origin();
        HttpServer service = service();
        answer = exchange -> {
            await(hang);
            respond(exchange, 403, Map.of(), "");
        };
        ExternalAuthorization authz = ExternalAuthorization.builder().destinationPolicy(org.microproxy.DestinationPolicy.permitAll()).service(uri(service, ""))
                .timeout(Duration.ofMillis(300)).failureModeAllow(true).build();
        HttpProxyServer proxy = start(authz);
        assertEquals(200, get(client(proxy), TestSupport.url(origin, "/x")).statusCode());
        assertEquals(1, originHits.get());
        assertEquals(new ExternalAuthorization.Stats(0, 0, 1, 1, 0), authz.stats());
        assertEquals(1, stat(proxy, "ext_authz.failure_mode_allowed"));
        assertEquals(1, stat(proxy, "ext_authz.error"));
        assertTrue(record(200).responseFlags().isEmpty());
    }

    @Test
    void aServerErrorFromTheServiceIsAnErrorNotADenial() {
        HttpServer origin = origin();
        HttpServer service = service();
        answer = exchange -> respond(exchange, 503, Map.of(), "authz is down: stack trace...");
        ExternalAuthorization closed = ExternalAuthorization.builder().timeout(Duration.ofSeconds(20)).destinationPolicy(org.microproxy.DestinationPolicy.permitAll()).service(uri(service, "")).build();
        HttpProxyServer proxy = start(closed);
        HttpResponse<String> response = get(client(proxy), TestSupport.url(origin, "/x"));
        assertEquals(403, response.statusCode(), "Envoy's status_on_error, not the service's 503");
        assertEquals("Forbidden\n", response.body());
        assertEquals(new ExternalAuthorization.Stats(0, 0, 1, 0, 0), closed.stats());

        ExternalAuthorization open = ExternalAuthorization.builder().timeout(Duration.ofSeconds(20)).destinationPolicy(org.microproxy.DestinationPolicy.permitAll()).service(uri(service, "")).failureModeAllow(true)
                .build();
        assertEquals(200, get(client(start(open)), TestSupport.url(origin, "/x")).statusCode());
        assertEquals(new ExternalAuthorization.Stats(0, 0, 1, 1, 0), open.stats());
    }

    @Test
    void anUnreachableServiceIsAnError() throws Exception {
        HttpServer origin = origin();
        try (Socket refusing = TestSupport.refusingPort()) {
            ExternalAuthorization authz = ExternalAuthorization.builder().destinationPolicy(org.microproxy.DestinationPolicy.permitAll())
                    .service(URI.create("http://127.0.0.1:" + refusing.getLocalPort() + "/check"))
                    .timeout(Duration.ofSeconds(5)).build();
            HttpProxyServer proxy = start(authz);
            assertEquals(403, get(client(proxy), TestSupport.url(origin, "/x")).statusCode());
            assertEquals(new ExternalAuthorization.Stats(0, 0, 1, 0, 0), authz.stats());
            assertEquals("ext_authz_error", record(403).responseCodeDetails());
        }
        assertEquals(0, originHits.get());
    }

    @Test
    void anAnswerOverTheBodyLimitIsAnError() {
        HttpServer origin = origin();
        HttpServer service = service();
        String big = "x".repeat(ExternalAuthorization.MAX_BODY + 1);
        answer = exchange -> respond(exchange, 401, Map.of(), big);
        ExternalAuthorization authz = ExternalAuthorization.builder().destinationPolicy(org.microproxy.DestinationPolicy.permitAll()).service(uri(service, ""))
                .timeout(Duration.ofSeconds(10)).build();
        HttpProxyServer proxy = start(authz);
        assertEquals(403, get(client(proxy), TestSupport.url(origin, "/x")).statusCode());
        assertEquals(new ExternalAuthorization.Stats(0, 0, 1, 0, 0), authz.stats());
    }

    // -----------------------------------------------------------------------------------------
    // The cache
    // -----------------------------------------------------------------------------------------

    @Test
    void cachedAnswersAreKeyedOnTheChosenHeaderOnlyAndExpireAfterTheTtl() {
        HttpServer origin = origin();
        HttpServer service = service();
        answer = exchange -> {
            String auth = exchange.getRequestHeaders().getFirst("Authorization");
            if ("Bearer good".equals(auth)) {
                respond(exchange, 200, Map.of("X-User", "alice"), "");
            } else {
                respond(exchange, 401, Map.of(), "bad token");
            }
        };
        AtomicLong now = new AtomicLong();
        ExternalAuthorization authz = ExternalAuthorization.builder().timeout(Duration.ofSeconds(20)).destinationPolicy(org.microproxy.DestinationPolicy.permitAll()).service(uri(service, ""))
                .allowedRequestHeaders("authorization").allowedUpstreamHeaders("x-user")
                .cacheKeyHeaders("authorization").cacheTtl(Duration.ofSeconds(30)).clock(now::get).build();
        HttpProxyServer proxy = start(authz);
        HttpClient client = client(proxy);

        HttpResponse<String> first = get(client, TestSupport.url(origin, "/a"), "Authorization", "Bearer good",
                "Cookie", "one");
        assertEquals(List.of("alice"), TestSupport.echoedHeader(first.body(), "x-user"));
        assertEquals(1, checks.size());

        now.addAndGet(Duration.ofSeconds(29).toNanos());
        HttpResponse<String> hit = get(client, TestSupport.url(origin, "/b/other?path"), "Authorization",
                "Bearer good", "Cookie", "two");
        assertEquals(200, hit.statusCode());
        assertEquals(List.of("alice"), TestSupport.echoedHeader(hit.body(), "x-user"), "the cached answer's headers");
        assertEquals(1, checks.size(), "another path and cookie, the same token: no second call within the TTL");

        HttpResponse<String> other = get(client, TestSupport.url(origin, "/a"), "Authorization", "Bearer bad");
        assertEquals(401, other.statusCode());
        assertEquals(2, checks.size(), "another token is another key");
        assertEquals(401, get(client, TestSupport.url(origin, "/c"), "Authorization", "Bearer bad").statusCode());
        assertEquals("bad token", get(client, TestSupport.url(origin, "/c"), "Authorization", "Bearer bad").body());
        assertEquals(2, checks.size(), "denials are cached too");
        assertEquals(401, get(client, TestSupport.url(origin, "/a")).statusCode());
        assertEquals(3, checks.size(), "no token is a key of its own");

        now.addAndGet(Duration.ofSeconds(1).toNanos());
        assertEquals(200, get(client, TestSupport.url(origin, "/a"), "Authorization", "Bearer good").statusCode());
        assertEquals(4, checks.size(), "expired after the TTL");

        assertEquals(new ExternalAuthorization.Stats(3, 4, 0, 0, 3), authz.stats());
        assertEquals(3, stat(proxy, "ext_authz.cache_hits"));
    }

    @Test
    void errorsAreNotCachedAndTheLeastRecentlyUsedAnswerGoesFirst() {
        HttpServer origin = origin();
        HttpServer service = service();
        AtomicInteger calls = new AtomicInteger();
        answer = exchange -> respond(exchange, calls.incrementAndGet() == 1 ? 500 : 200, Map.of(), "");
        ExternalAuthorization authz = ExternalAuthorization.builder().timeout(Duration.ofSeconds(20)).destinationPolicy(org.microproxy.DestinationPolicy.permitAll()).service(uri(service, ""))
                .cacheKeyHeaders("x-key").cacheTtl(Duration.ofMinutes(5)).cacheMaxEntries(1).build();
        HttpProxyServer proxy = start(authz);
        HttpClient client = client(proxy);
        String url = TestSupport.url(origin, "/");
        assertEquals(403, get(client, url, "X-Key", "a").statusCode());
        assertEquals(200, get(client, url, "X-Key", "a").statusCode());
        assertEquals(2, checks.size(), "the error was not cached");
        assertEquals(200, get(client, url, "X-Key", "a").statusCode());
        assertEquals(2, checks.size());
        assertEquals(200, get(client, url, "X-Key", "b").statusCode());
        assertEquals(200, get(client, url, "X-Key", "a").statusCode());
        assertEquals(4, checks.size(), "one entry: b pushed a out");
    }

    // -----------------------------------------------------------------------------------------
    // Configuration
    // -----------------------------------------------------------------------------------------

    @Test
    void theBuilderRefusesBadSettings() {
        ExternalAuthorization.Builder b = ExternalAuthorization.builder().destinationPolicy(org.microproxy.DestinationPolicy.permitAll());
        assertThrows(IllegalStateException.class, b::build, "a service is required");
        assertThrows(IllegalArgumentException.class, () -> b.service(URI.create("ftp://authz/")));
        assertThrows(IllegalArgumentException.class, () -> b.service(URI.create("/relative")));
        assertThrows(IllegalArgumentException.class, () -> b.service(URI.create("http://authz/check?x=1")));
        assertThrows(IllegalArgumentException.class, () -> b.timeout(Duration.ZERO));
        assertThrows(IllegalArgumentException.class, () -> b.timeout(Duration.ofMillis(-1)));
        assertThrows(IllegalArgumentException.class, () -> b.allowedRequestHeaders("Host"));
        assertThrows(IllegalArgumentException.class, () -> b.allowedRequestHeaders("Content-Length"));
        assertThrows(IllegalArgumentException.class, () -> b.allowedUpstreamHeaders("transfer-encoding"));
        assertThrows(IllegalArgumentException.class, () -> b.allowedUpstreamHeaders(" "));
        assertThrows(IllegalArgumentException.class, () -> b.allowedRequestHeaders("x user"),
                "not a header name: refused here, not on every request");
        assertThrows(IllegalArgumentException.class, () -> b.allowedUpstreamHeaders("x\u0001"));
        assertThrows(IllegalArgumentException.class, () -> b.cacheTtl(Duration.ofSeconds(-1)));
        assertThrows(IllegalArgumentException.class, () -> b.cacheMaxEntries(0));
        b.service(URI.create("http://authz:9000"));
        b.cacheKeyHeaders("authorization");
        assertThrows(IllegalStateException.class, b::build, "cache key headers without a TTL");
        b.cacheKeyHeaders().cacheTtl(Duration.ofSeconds(1));
        assertThrows(IllegalStateException.class, b::build, "a TTL without cache key headers");
        b.cacheTtl(Duration.ZERO);
        ExternalAuthorization authz = b.build();
        assertEquals(Duration.ofMillis(200), authz.timeout(), "Envoy's default");
        assertFalse(authz.failureModeAllow(), "Envoy's default: fail closed");
    }

    @Test
    void settingsByNameParseLikeTheBuilder() {
        ExternalAuthorization authz = ExternalAuthorization.builder().destinationPolicy(org.microproxy.DestinationPolicy.permitAll())
                .set("service", " http://authz:9000/check ")
                .set("timeout", "750")
                .set("failure_mode_allow", "true")
                .set("allowed_headers", "authorization, cookie")
                .set("cache_key_headers", "authorization")
                .set("cache_ttl", "1000")
                .set("cache_max_entries", "5")
                .build();
        assertEquals(URI.create("http://authz:9000/check"), authz.service());
        assertEquals(Duration.ofMillis(750), authz.timeout());
        assertTrue(authz.failureModeAllow());
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                () -> ExternalAuthorization.builder().destinationPolicy(org.microproxy.DestinationPolicy.permitAll()).set("timeout", "soon"));
        assertTrue(e.getMessage().startsWith("ext_authz_timeout=soon"), e.getMessage());
        assertThrows(IllegalArgumentException.class, () -> ExternalAuthorization.builder().destinationPolicy(org.microproxy.DestinationPolicy.permitAll()).set("timeout", "0"));
        assertThrows(IllegalArgumentException.class,
                () -> ExternalAuthorization.builder().destinationPolicy(org.microproxy.DestinationPolicy.permitAll()).set("failure_mode_allow", "maybe"));
        assertThrows(IllegalArgumentException.class, () -> ExternalAuthorization.builder().destinationPolicy(org.microproxy.DestinationPolicy.permitAll()).set("nope", "1"));
        assertThrows(IllegalArgumentException.class,
                () -> ExternalAuthorization.builder().destinationPolicy(org.microproxy.DestinationPolicy.permitAll()).set("allowed_upstream_headers", "x-user,host"));
        ExternalAuthorization copy = authz.toBuilder().set("timeout", "100").build();
        assertEquals(Duration.ofMillis(100), copy.timeout());
        assertEquals(authz.service(), copy.service());
        assertTrue(copy.failureModeAllow());
    }

    @Test
    void placeInPutsTheFilterAfterTheLimitersOrInPlaceOfAnEarlierOne() {
        ExternalAuthorization a = ExternalAuthorization.builder().destinationPolicy(org.microproxy.DestinationPolicy.permitAll()).service(URI.create("http://a")).build();
        ExternalAuthorization b = ExternalAuthorization.builder().destinationPolicy(org.microproxy.DestinationPolicy.permitAll()).service(URI.create("http://b")).build();
        ConcurrencyLimiter limiter = ConcurrencyLimiter.builder().build();
        AntiCache other = AntiCache.create();

        assertSame(a, a.placeIn(null));
        assertSame(a, ExternalAuthorization.find(a.placeIn(null)));
        HttpFiltersChain chain = assertInstanceOf(HttpFiltersChain.class,
                a.placeIn(HttpFiltersChain.of(limiter, other)));
        assertEquals(List.of(limiter, a, other), chain.sources());
        chain = assertInstanceOf(HttpFiltersChain.class, a.placeIn(other));
        assertEquals(List.of(a, other), chain.sources());
        chain = assertInstanceOf(HttpFiltersChain.class, b.placeIn(HttpFiltersChain.of(other, a, limiter)));
        assertEquals(List.of(other, b, limiter), chain.sources(), "in place of the earlier one");
        assertSame(b, ExternalAuthorization.find(chain));
        assertNull(ExternalAuthorization.find(other));
    }

    @Test
    void pathsAreJoinedAndEncodedForTheService() {
        assertEquals("/a?b=1", ExternalAuthorization.pathAndQuery("/a?b=1#frag"));
        assertEquals("/p/q?x", ExternalAuthorization.pathAndQuery("http://h:80/p/q?x"));
        assertEquals("/", ExternalAuthorization.pathAndQuery("http://h"));
        assertEquals("/?q", ExternalAuthorization.pathAndQuery("http://h?q"));
        assertNull(ExternalAuthorization.pathAndQuery("*"));
        assertEquals("/a%7Cb%20c/%C3%A9?x=%2F&y=%25zz", ExternalAuthorization.encode("/a|b c/é?x=%2F&y=%zz"));
        assertEquals("/plain/path?q=1&r=a:b@c", ExternalAuthorization.encode("/plain/path?q=1&r=a:b@c"));
    }

    @Test
    void theCheckRequestForAnAbsoluteUriInAnInterceptedOrReverseShapeIsTheSame() {
        ExternalAuthorization authz = ExternalAuthorization.builder().destinationPolicy(org.microproxy.DestinationPolicy.permitAll()).service(URI.create("https://authz:8443/v1/"))
                .allowedRequestHeaders("x-api-key").build();
        DefaultHttpRequest request = new DefaultHttpRequest(HttpVersion.HTTP_1_1, HttpMethod.POST, "/items?page=2");
        request.headers().set("Host", "shop.test");
        request.headers().add("X-Api-Key", "k1");
        request.headers().add("X-Api-Key", "k2");
        java.net.http.HttpRequest check = authz.checkRequest(request, null);
        assertEquals(URI.create("https://authz:8443/v1/items?page=2"), check.uri());
        assertEquals("POST", check.method());
        assertEquals(List.of("k1", "k2"), check.headers().allValues("x-api-key"));
        assertEquals("shop.test", check.headers().firstValue("x-forwarded-host").orElse(null));
        assertEquals("/items?page=2", check.headers().firstValue("x-forwarded-uri").orElse(null));
        assertTrue(check.headers().firstValue("x-forwarded-for").isEmpty(), "no client address known");
        assertEquals(Duration.ofMillis(200), check.timeout().orElseThrow());
    }

    private static void await(CountDownLatch latch) {
        try {
            TestSupport.await(latch, 30, TimeUnit.SECONDS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    /** The service's own latency, the behaviour under test (not a wait for another thread). */
    private static void pause(Duration d) {
        try {
            Thread.sleep(d);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    @Test
    void aRedirectFromTheServiceIsNeverFollowed() throws Exception {
        for (int status : new int[] {302, 307, 308}) {
            try (org.microproxy.RedirectTarget target = new org.microproxy.RedirectTarget(status)) {
                HttpServer origin = origin();
                ExternalAuthorization authz = ExternalAuthorization.builder()
                        .destinationPolicy(org.microproxy.DestinationPolicy.permitAll())
                        .service(URI.create(target.url("/check"))).build();
                HttpProxyServer proxy = start(authz);
                HttpResponse<String> response = get(client(proxy), TestSupport.url(origin, "/x"));
                assertEquals(status, response.statusCode(), "the redirect is the service's answer, passed on");
                assertEquals(1, target.redirects());
                assertEquals(0, target.landings(), "status " + status + " was not followed");
            }
        }
    }

    @Test
    void aClientThatFollowsRedirectsIsRefused() {
        // The client's own settings apply, but a client that follows redirects would connect to
        // wherever the service sends it, past the destination policy: it is not accepted.
        HttpClient following = HttpClient.newBuilder().followRedirects(HttpClient.Redirect.NORMAL).build();
        IllegalArgumentException e = org.junit.jupiter.api.Assertions.assertThrows(IllegalArgumentException.class,
                () -> ExternalAuthorization.builder().httpClient(following));
        assertTrue(e.getMessage().contains("redirect"), e.getMessage());
        // One that does not is.
        ExternalAuthorization.builder().httpClient(HttpClient.newBuilder().followRedirects(HttpClient.Redirect.NEVER).build());
    }
}

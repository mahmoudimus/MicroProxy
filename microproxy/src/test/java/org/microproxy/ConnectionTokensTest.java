package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.microproxy.MetricsAssertions.value;

import com.sun.net.httpserver.HttpServer;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.URI;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import javax.net.ssl.SSLSocket;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.microproxy.extras.ExternalAuthorization;
import org.microproxy.extras.ModifyHeaders;
import org.microproxy.http.HttpHeaderNames;
import org.microproxy.http.WebSocketFrame;
import org.microproxy.tls.CertificateAuthority;
import org.microproxy.tls.CertificateAuthorityMitmManager;

/**
 * The tokens of a message's {@code Connection} field act on what its sender sent, and on nothing
 * the proxy adds: a client cannot have a field removed that a filter, a script or an authorization
 * service gave its request, nor a server one that a filter gave its response.
 */
class ConnectionTokensTest {

    private final RecordingOrigin origin = new RecordingOrigin();
    private final ChainTestSupport.Proxies proxies = new ChainTestSupport.Proxies();
    private final List<AutoCloseable> closeables = new ArrayList<>();

    @AfterEach
    void stop() throws Exception {
        for (AutoCloseable c : closeables) c.close();
        proxies.close();
        origin.close();
    }

    private HttpProxyServer start(HttpProxyServerBootstrap bootstrap) {
        return proxies.start(bootstrap.withName("ct").withMetrics(true));
    }

    private String get(HttpProxyServer proxy, String target, String... headers) throws Exception {
        StringBuilder sb = new StringBuilder("GET http://" + origin.authority() + target + " HTTP/1.1\r\nHost: " + origin.authority() + "\r\n");
        for (String h : headers) sb.append(h).append("\r\n");
        return TestSupport.rawExchange(proxy.getListenAddress(), sb + "\r\n");
    }

    private static List<String> values(String raw, String name) {
        return raw.substring(0, raw.indexOf("\r\n\r\n")).lines().filter(l -> l.regionMatches(true, 0, name + ":", 0, name.length() + 1))
                .map(l -> l.substring(name.length() + 1).strip()).toList();
    }

    /** What a filter adds before the request is routed, and just before it is sent. */
    private static HttpFiltersSource adding(List<String> seen) {
        return HttpFilters.builder().onRequest(req -> {
            seen.add(req.headers().getAll("X-User") + " " + req.headers().getAll(HttpHeaderNames.CONNECTION));
            req.headers().set("X-User", "ann");
            return null;
        }).beforeSending(req -> {
            req.headers().set("X-Late", "late");
            return null;
        }).build();
    }

    // ---- requests ---------------------------------------------------------------------------------------------

    @Test
    void aClientCannotRemoveTheUserAnAuthorizationServiceNames() throws Exception {
        HttpServer service = TestSupport.origin(exchange -> {
            exchange.getResponseHeaders().add("X-User", "ann");
            TestSupport.fixed(200, "").handle(exchange);
        });
        closeables.add(() -> service.stop(0));
        HttpProxyServer proxy = start(TestBootstrap.bootstrap().plusFiltersSource(ExternalAuthorization.builder()
                .service(URI.create("http://127.0.0.1:" + service.getAddress().getPort() + "/check"))
                .allowedUpstreamHeaders("x-user").timeout(java.time.Duration.ofSeconds(30)).build()));
        for (String connection : new String[] {"Connection: close, x-user", "Connection: X-USER\r\nConnection: close",
            "Proxy-Connection: x-user\r\nConnection: close"}) {
            int mark = origin.mark();
            get(proxy, "/a", connection, "X-User: root");
            assertEquals(List.of("ann"), origin.since(mark).getFirst().header("x-user"), connection);
            assertEquals(List.of(), origin.since(mark).getFirst().header("connection"));
        }
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void tokensActBeforeTheFilters(boolean transparent) throws Exception {
        List<String> seen = new CopyOnWriteArrayList<>();
        HttpProxyServer proxy = start(TestBootstrap.bootstrap().withTransparent(transparent).withFiltersSource(adding(seen)));
        get(proxy, "/a", "Connection: close, X-User, X-Late, X-Own, X-Forwarded-For, X-None", "X-User: root", "X-Late: early",
                "X-Own: 1", "X-Kept: 1", "X-Forwarded-For: 203.0.113.7", "TE: trailers");
        RecordingOrigin.Seen request = origin.since(0).getFirst();
        assertEquals(List.of("ann"), request.header("x-user"));
        assertEquals(List.of("late"), request.header("x-late"));
        assertEquals(List.of(), request.header("x-own"), "a field the client names goes, as before");
        assertEquals(List.of("1"), request.header("x-kept"));
        assertEquals(List.of("203.0.113.7"), request.header("x-forwarded-for"), "a protected one stays");
        assertEquals(transparent ? List.of("close") : List.of(), request.header("connection"));
        assertEquals(List.of("[] [close]"), seen, "the filters see what is left");
        assertEquals(1, value(proxy.getStats(), "http.ct.downstream_rq_protected_header_kept"), "counted once");
    }

    @Test
    void whatATracerAddsStays() throws Exception {
        FlowTracer tracer = new FlowTracer() {
            @Override
            public FlowTrace startExchange(FlowContext flow, org.microproxy.http.HttpRequest request) {
                request.headers().set("X-B3", "1");
                return FlowTrace.NONE;
            }
        };
        get(start(TestBootstrap.bootstrap().withTracer(tracer)), "/a", "Connection: close, x-b3", "X-B3: 0");
        assertEquals(List.of("1"), origin.since(0).getFirst().header("x-b3"));
    }

    @Test
    void aFiltersOwnTokenStillActs() throws Exception {
        HttpFiltersSource filter = HttpFilters.builder().onRequest(req -> {
            req.headers().set(HttpHeaderNames.CONNECTION, "X-Private");
            return null;
        }).build();
        get(start(TestBootstrap.bootstrap().withFiltersSource(filter)), "/a", "Connection: close", "X-Private: 1");
        assertEquals(List.of(), origin.since(0).getFirst().header("x-private"));
    }

    @Test
    void throughAChainedProxy() throws Exception {
        HttpProxyServer next = start(TestBootstrap.bootstrap());
        HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap().withFiltersSource(adding(new ArrayList<>()))
                .withChainProxyManager(ChainTestSupport.always(ChainTestSupport.http(next.getListenAddress()))));
        get(proxy, "/a", "Connection: close, X-User, X-Late", "X-User: root");
        assertEquals(List.of("ann"), origin.since(0).getFirst().header("x-user"));
        assertEquals(List.of("late"), origin.since(0).getFirst().header("x-late"));
    }

    @Test
    void insideAnInterceptedSession() throws Exception {
        CertificateAuthority proxyCa = CertificateAuthority.generate("Proxy CA");
        CertificateAuthority originCa = CertificateAuthority.generate("Origin CA");
        List<String> users = new CopyOnWriteArrayList<>();
        HttpServer https = TestSupport.httpsOrigin(originCa.serverContext("localhost"), exchange -> {
            users.add(String.valueOf(exchange.getRequestHeaders().get("X-User")));
            exchange.getResponseHeaders().add("Connection", "Strict-Transport-Security");
            TestSupport.fixed(200, "ok").handle(exchange);
        });
        closeables.add(() -> https.stop(0));
        HttpFiltersSource filter = HttpFilters.builder().onRequest(req -> {
            req.headers().set("X-User", "ann");
            return null;
        }).onResponse(res -> {
            res.headers().set("Strict-Transport-Security", "max-age=1");
            return res;
        }).build();
        HttpProxyServer proxy = start(TestBootstrap.bootstrap().withFiltersSource(filter)
                .withManInTheMiddle(new CertificateAuthorityMitmManager(proxyCa, originCa.clientContext())));
        String authority = "localhost:" + https.getAddress().getPort();
        try (Socket raw = ChainTestSupport.open(proxy.getListenAddress())) {
            assertEquals(200, ChainTestSupport.status(ChainTestSupport.connect(raw, authority)));
            try (SSLSocket tls = (SSLSocket) proxyCa.clientContext().getSocketFactory().createSocket(raw, "localhost",
                    https.getAddress().getPort(), true)) {
                TestSupport.write(tls.getOutputStream(), "GET /a HTTP/1.1\r\nHost: " + authority
                        + "\r\nConnection: close, x-user\r\nX-User: root\r\n\r\n");
                String head = TestSupport.readUntil(tls.getInputStream(), "\r\n\r\n");
                assertEquals(List.of("max-age=1"), values(head, "Strict-Transport-Security"), head);
            }
        }
        assertEquals(List.of("[ann]"), users);
    }

    @Test
    void aWebSocketsHandshakeKeepsItsUpgrade() throws Exception {
        try (WebSocketTestSupport.EchoServer echo = new WebSocketTestSupport.EchoServer()) {
            HttpProxyServer proxy = start(TestBootstrap.bootstrap().withFiltersSource(adding(new ArrayList<>())));
            try (Socket s = ChainTestSupport.open(proxy.getListenAddress())) {
                TestSupport.write(s.getOutputStream(), "GET http://127.0.0.1:" + echo.raw().port() + "/ws HTTP/1.1\r\nHost: 127.0.0.1:"
                        + echo.raw().port() + "\r\nUpgrade: websocket\r\nConnection: keep-alive, X-User, Upgrade\r\nX-User: root\r\n"
                        + "Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n");
                assertEquals(101, ChainTestSupport.status(TestSupport.readUntil(s.getInputStream(), "\r\n\r\n")));
                WebSocketTestSupport.sendFromClient(s.getOutputStream(), WebSocketFrame.text("ping"));
                assertEquals("echo:ping", WebSocketTestSupport.readFrame(s.getInputStream()).payloadAsText());
            }
            assertTrue(echo.upgradeRequest.contains("X-User: ann"), echo.upgradeRequest);
        }
    }

    @Test
    void anHttp10ClientsConnectionIsKeptAsItAsks() throws Exception {
        HttpProxyServer proxy = start(TestBootstrap.bootstrap().withFiltersSource(adding(new ArrayList<>())));
        try (Socket s = ChainTestSupport.open(proxy.getListenAddress())) {
            for (int i = 0; i < 2; i++) {
                TestSupport.write(s.getOutputStream(), "GET http://" + origin.authority() + "/" + i + " HTTP/1.0\r\nHost: " + origin.authority()
                        + "\r\nProxy-Connection: Keep-Alive, X-User\r\nConnection: X-User, Keep-Alive\r\nKeep-Alive: 5\r\n\r\n");
                String head = TestSupport.readUntil(s.getInputStream(), "\r\n\r\n");
                assertEquals(200, ChainTestSupport.status(head), head);
                s.getInputStream().readNBytes(Integer.parseInt(values(head, "Content-Length").getFirst()));
            }
        }
        for (RecordingOrigin.Seen r : origin.since(0)) {
            assertEquals(List.of("ann"), r.header("x-user"));
            assertEquals(List.of(), r.header("keep-alive"));
        }
        assertEquals(2, origin.since(0).size());
    }

    /** A {@code CONNECT}'s fields go on to a chained proxy. */
    @Test
    void aConnectsToo() throws Exception {
        List<String> heads = new CopyOnWriteArrayList<>();
        try (TestSupport.RawServer chained = TestSupport.rawServer(s -> {
            heads.add(TestSupport.readUntil(s.getInputStream(), "\r\n\r\n"));
            TestSupport.write(s.getOutputStream(), "HTTP/1.1 200 OK\r\n\r\n");
            s.getInputStream().read();
        })) {
            HttpProxyServer proxy = start(TestBootstrap.bootstrap().withFiltersSource(adding(new ArrayList<>()))
                    .withChainProxyManager(ChainTestSupport.always(ChainTestSupport.http(
                            new InetSocketAddress(TestSupport.LOOPBACK, chained.port())))));
            try (Socket s = ChainTestSupport.open(proxy.getListenAddress())) {
                TestSupport.write(s.getOutputStream(), "CONNECT example.test:443 HTTP/1.1\r\nHost: example.test:443\r\n"
                        + "Connection: X-User\r\nX-User: root\r\n\r\n");
                assertEquals(200, ChainTestSupport.status(TestSupport.readUntil(s.getInputStream(), "\r\n\r\n")));
            }
            assertEquals(List.of("ann"), values(heads.getFirst(), "X-User"), heads.getFirst());
        }
    }

    /** What the server does not get, the cache does not tell answers apart by: else one client chooses what others are given. */
    @Test
    void aFieldTheServerDoesNotGetMakesNoVariantInTheCache() throws Exception {
        origin.script("/v", "HTTP/1.1 200 OK\r\nCache-Control: max-age=60\r\nVary: X-Lang\r\nContent-Length: 7\r\n\r\ndefault");
        HttpProxyServer proxy = start(TestBootstrap.bootstrap().withHttpCache(org.microproxy.cache.HttpCache.builder()
                .store(new org.microproxy.cache.MemoryCacheStore(1 << 20)).build()));
        assertTrue(get(proxy, "/v", "Connection: close, X-Lang", "X-Lang: fr").endsWith("default"));
        origin.script("/v", "HTTP/1.1 200 OK\r\nCache-Control: max-age=60\r\nVary: X-Lang\r\nContent-Length: 6\r\n\r\nfrench");
        assertTrue(get(proxy, "/v", "Connection: close", "X-Lang: fr").endsWith("french"));
    }

    /** The proxy itself reads some fields: a client that names one does not have it overlooked. */
    @Test
    void whatTheProxyReadsItselfIsNotHiddenFromIt() throws Exception {
        origin.script("/v", "HTTP/1.1 200 OK\r\nCache-Control: max-age=60\r\nContent-Length: 2\r\n\r\nok");
        HttpProxyServer proxy = start(cached());
        get(proxy, "/v", "Connection: close");
        get(proxy, "/v", "Connection: close, Pragma", "Pragma: no-cache");
        assertEquals(2, origin.since(0).size(), "asked past the cache");
        // A body the filters read whole: the client sends it once it is told to go on.
        HttpProxyServer buffering = start(TestBootstrap.bootstrap().withFiltersSource(HttpFilters.builder().bufferRequests(1 << 16)
                .onRequest(req -> null).build()));
        try (Socket s = ChainTestSupport.open(buffering.getListenAddress())) {
            s.setSoTimeout(20_000);
            TestSupport.write(s.getOutputStream(), "POST http://" + origin.authority() + "/e HTTP/1.1\r\nHost: " + origin.authority()
                    + "\r\nConnection: Expect, close\r\nExpect: 100-continue\r\nContent-Length: 2\r\n\r\n");
            assertEquals(100, ChainTestSupport.status(TestSupport.readUntil(s.getInputStream(), "\r\n\r\n")));
            TestSupport.write(s.getOutputStream(), "ab");
            assertEquals(200, ChainTestSupport.status(TestSupport.readUntil(s.getInputStream(), "\r\n\r\n")));
        }
    }

    private static HttpProxyServerBootstrap cached() {
        return TestBootstrap.bootstrap().withHttpCache(org.microproxy.cache.HttpCache.builder()
                .store(new org.microproxy.cache.MemoryCacheStore(1 << 20)).build());
    }

    /** What says who the client is, by the hops in front that commonly write it. */
    @ParameterizedTest
    @ValueSource(strings = {"Forwarded", "X-Forwarded-Client-Cert", "X-Forwarded-User", "X-Forwarded-Tls-Client-Cert-Info", "X-Real-IP",
        "True-Client-IP", "X-Client-IP", "X-Cluster-Client-IP", "CF-Connecting-IP", "Cf-Access-Jwt-Assertion", "Fastly-Client-IP",
        "X-Amzn-Trace-Id", "X-Amzn-Oidc-Data", "X-Amzn-Mtls-Clientcert-Subject", "X-Azure-ClientIP", "X-MS-Client-Principal-Id",
        "X-Goog-Authenticated-User-Email", "X-Client-Cert", "Client-Cert", "Client-Cert-Chain", "ssl-client-verify", "X-SSL-Client-S-DN",
        "X-Auth-Request-User", "Remote-User", "Remote-Groups", "X-Envoy-External-Address", "X-Request-Id", "traceparent", "tracestate",
        "baggage", "b3", "X-B3-TraceId"})
    void theFieldsHopsInFrontWriteAreProtected(String name) throws Exception {
        HttpProxyServer proxy = start(TestBootstrap.bootstrap());
        get(proxy, "/a", "Connection: close, " + name, name + ": 1");
        assertEquals(List.of("1"), origin.since(0).getFirst().header(name));
        // Who wants a client to be able to remove one says so.
        int mark = origin.mark();
        HttpProxyServer open = start(TestBootstrap.bootstrap().plusProtectedHeaders("-" + name));
        get(open, "/a", "Connection: close, " + name + ", X-Real-IP-Not", name + ": 1");
        assertEquals(List.of(), origin.since(mark).getFirst().header(name));
    }

    @Test
    void theListIsChangedByNameAndPrefix() throws Exception {
        for (String wrong : List.of("-Cookie", "-cache-control", "-c*", "-Content-*", "*", "-*", "-", "", "X-*-Y", "a b")) {
            if (wrong.isEmpty()) continue; // (Left out: a list may end in a comma.)
            org.junit.jupiter.api.Assertions.assertThrows(IllegalArgumentException.class,
                    () -> TestBootstrap.bootstrap().plusProtectedHeaders(wrong), wrong);
        }
        HttpProxyServer proxy = start(TestBootstrap.bootstrap().plusProtectedHeaders("X-Acme-*", "-X-Forwarded-*", "X-Forwarded-For", "-cf-ray"));
        get(proxy, "/a", "Connection: close, x-acme-user, X-Forwarded-Host, X-Forwarded-For, CF-Ray, CF-Connecting-IP", "X-Acme-User: 1",
                "X-Forwarded-Host: 1", "X-Forwarded-For: 203.0.113.7", "CF-Ray: 1", "CF-Connecting-IP: 1");
        RecordingOrigin.Seen seen = origin.since(0).getFirst();
        assertEquals(List.of("1"), seen.header("X-Acme-User"));
        assertEquals(List.of(), seen.header("X-Forwarded-Host"));
        assertEquals(List.of("203.0.113.7"), seen.header("X-Forwarded-For"), "named to be protected, whatever is left out");
        assertEquals(List.of(), seen.header("CF-Ray"));
        assertEquals(List.of("1"), seen.header("CF-Connecting-IP"));
    }

    @Test
    void whiteSpaceAroundATokenIsNone() throws Exception {
        get(start(TestBootstrap.bootstrap().withFiltersSource(adding(new ArrayList<>()))), "/a",
                "Connection: \tX-User\t ,, X-Own\t,\tclose ", "X-User: root", "X-Own: 1");
        assertEquals(List.of("ann"), origin.since(0).getFirst().header("x-user"));
        assertEquals(List.of(), origin.since(0).getFirst().header("x-own"));
    }

    @Test
    void whatTheLastFilterNamesIsActedOnToo() throws Exception {
        origin.script("/a", "HTTP/1.1 200 OK\r\nX-Internal: 1\r\nContent-Length: 2\r\n\r\nok");
        HttpFiltersSource filter = HttpFilters.builder().beforeSending(req -> {
            req.headers().set(HttpHeaderNames.CONNECTION, "X-Private");
            return null;
        }).beforeResponding(res -> {
            res.headers().set(HttpHeaderNames.CONNECTION, "X-Internal, close");
            return res;
        }).build();
        String response = get(start(TestBootstrap.bootstrap().withFiltersSource(filter)), "/a", "Connection: close", "X-Private: 1");
        assertEquals(List.of(), origin.since(0).getFirst().header("x-private"));
        assertEquals(List.of(), origin.since(0).getFirst().header("connection"));
        assertEquals(List.of(), values(response, "X-Internal"), response);
        assertEquals(List.of("close"), values(response, "Connection"));
    }

    /** Without filters, a transparent proxy passes a client's names on: to a chained proxy, which gets fields of its own. */
    @Test
    void aTransparentProxysFieldsForItsChainedProxyStay() throws Exception {
        List<String> heads = new CopyOnWriteArrayList<>();
        try (TestSupport.RawServer chained = TestSupport.rawServer(s -> {
            heads.add(TestSupport.readUntil(s.getInputStream(), "\r\n\r\n"));
            TestSupport.write(s.getOutputStream(), "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        })) {
            HttpProxyServer proxy = start(TestBootstrap.bootstrap().withTransparent(true).withChainProxyManager((request, queue, client) ->
                    queue.add(new ChainedProxyAdapter() {
                        @Override
                        public InetSocketAddress getChainedProxyAddress() {
                            return new InetSocketAddress(TestSupport.LOOPBACK, chained.port());
                        }

                        @Override
                        public void filterRequest(org.microproxy.http.HttpObject o) {
                            if (o instanceof org.microproxy.http.HttpRequest r) r.headers().set("X-Hop", "secret");
                        }
                    })));
            get(proxy, "/a", "Connection: close, X-Hop", "X-Hop: 0");
        }
        assertEquals(List.of("secret"), values(heads.getFirst(), "X-Hop"));
        assertEquals(List.of("close"), values(heads.getFirst(), "Connection"), heads.getFirst());
    }

    @Test
    void aRetriedRequestHasWhatWasAdded() throws Exception {
        List<String> users = new CopyOnWriteArrayList<>();
        HttpServer flaky = TestSupport.origin(exchange -> {
            users.add(exchange.getRequestHeaders().get("X-User") + " " + exchange.getRequestHeaders().get("X-Late"));
            TestSupport.fixed(users.size() == 1 ? 503 : 200, "ok").handle(exchange);
        });
        closeables.add(() -> flaky.stop(0));
        HttpProxyServer proxy = start(TestBootstrap.bootstrap().withFiltersSource(adding(new ArrayList<>())).withRetryPolicy(RetryPolicy.builder()
                .retryOn(RetryPolicy.RetryOn.FIVE_XX).numRetries(1).backoff(RetryBackoff.none()).build()));
        String authority = "127.0.0.1:" + flaky.getAddress().getPort();
        assertEquals(200, ChainTestSupport.status(TestSupport.rawExchange(proxy.getListenAddress(), "GET http://" + authority + "/a HTTP/1.1\r\nHost: "
                + authority + "\r\nConnection: close, X-User, X-Late\r\nX-User: root\r\n\r\n")));
        assertEquals(List.of("[ann] [late]", "[ann] [late]"), users);
    }

    /** HTTP/2 has no Connection field: a request with one is malformed, and what is added to others goes on over HTTP/1.1. */
    @Test
    void anHttp2ClientsRequest() throws Exception {
        HttpProxyServer proxy = start(TestBootstrap.bootstrap().withHttp2Cleartext(true).withFiltersSource(adding(new ArrayList<>())));
        try (H2TestClient c = H2TestClient.cleartext(proxy.getListenAddress(), origin.authority()).handshake()) {
            c.get(1, "/a", "x-user", "root");
            assertEquals("200", c.response(1).header(":status"));
            c.get(3, "/b", "x-user", "root", "connection", "x-user");
            H2TestClient.Response refused = c.response(3);
            assertTrue(refused.reset() != null || "400".equals(refused.header(":status")), String.valueOf(refused));
        }
        assertEquals(1, origin.since(0).size());
        assertEquals(List.of("ann"), origin.since(0).getFirst().header("x-user"));
    }

    /** Tokens are about header fields: a trailer they name goes on, as the documentation says. */
    @Test
    void aTrailerIsNotLookedAt() throws Exception {
        List<String> got = new CopyOnWriteArrayList<>();
        try (TestSupport.RawServer raw = TestSupport.rawServer(s -> {
            got.add(TestSupport.readUntil(s.getInputStream(), "0\r\n") + TestSupport.readUntil(s.getInputStream(), "\r\n\r\n"));
            TestSupport.write(s.getOutputStream(), "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        })) {
            TestSupport.rawExchange(start(TestBootstrap.bootstrap()).getListenAddress(), "POST http://127.0.0.1:" + raw.port()
                    + "/t HTTP/1.1\r\nHost: 127.0.0.1:" + raw.port() + "\r\nConnection: close, X-Sum\r\nTrailer: X-Sum\r\n"
                    + "Transfer-Encoding: chunked\r\n\r\n1\r\na\r\n0\r\nX-Sum: 1\r\n\r\n");
        }
        assertTrue(got.getFirst().contains("X-Sum: 1"), got.getFirst());
    }

    // ---- responses --------------------------------------------------------------------------------------------------

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void aServerCannotRemoveWhatAFilterAddsToItsResponse(boolean transparent) throws Exception {
        origin.script("/a", "HTTP/1.1 200 OK\r\nConnection: Strict-Transport-Security, content-security-policy, X-Own, close\r\n"
                + "X-Own: 1\r\nContent-Length: 2\r\n\r\nok");
        HttpProxyServer proxy = start(TestBootstrap.bootstrap().withTransparent(transparent).plusFiltersSource(ModifyHeaders.of(
                "|~s|Strict-Transport-Security|max-age=1", "|~s|Content-Security-Policy|default-src 'self'")));
        String response = get(proxy, "/a", "Connection: close");
        assertEquals(List.of("max-age=1"), values(response, "Strict-Transport-Security"), response);
        assertEquals(List.of("default-src 'self'"), values(response, "Content-Security-Policy"));
        assertEquals(List.of(), values(response, "X-Own"));
        assertEquals(List.of("close"), values(response, "Connection"));
        assertTrue(response.endsWith("ok"));
    }

    /** Who may keep a response is for every hop to know (RFC 9110 section 7.6.1): no token hides it. */
    @ParameterizedTest
    @ValueSource(strings = {"Cache-Control: private", "Set-Cookie: a=b", "Vary: *", "Expires: 0"})
    void whatTellsTheCacheToKeepNothingStays(String field) throws Exception {
        String name = field.substring(0, field.indexOf(':'));
        origin.script("/p", "HTTP/1.1 200 OK\r\nConnection: " + name + "\r\n" + field + "\r\nLast-Modified: Thu, 01 Jan 2026 00:00:00 GMT\r\n"
                + "Content-Length: 2\r\n\r\nok");
        HttpProxyServer proxy = start(TestBootstrap.bootstrap().withHttpCache(org.microproxy.cache.HttpCache.builder()
                .store(new org.microproxy.cache.MemoryCacheStore(1 << 20)).build()));
        for (int i = 0; i < 2; i++) assertEquals(1, values(get(proxy, "/p", "Connection: close"), name).size());
        assertEquals(2, origin.since(0).size(), "not kept");
    }

    /** What the cache and the client go by is not hidden from them either, nor is a page's age. */
    @Test
    void anOldPageDoesNotBecomeFreshAgain() throws Exception {
        origin.script("/old", "HTTP/1.1 200 OK\r\nCache-Control: max-age=60\r\nAge: 100\r\nConnection: Age\r\nContent-Length: 2\r\n\r\nok");
        HttpProxyServer proxy = start(cached());
        for (int i = 0; i < 2; i++) assertEquals(List.of("100"), values(get(proxy, "/old", "Connection: close"), "Age"));
        assertEquals(2, origin.since(0).size());
    }

    @ParameterizedTest
    @ValueSource(strings = {"Content-Encoding: x-none", "Content-Type: text/html", "Content-Range: bytes 0-1/2"})
    void whatSaysWhatABodyIsStays(String field) throws Exception {
        String name = field.substring(0, field.indexOf(':'));
        origin.script("/b", "HTTP/1.1 206 Partial Content\r\nConnection: " + name + "\r\n" + field + "\r\nContent-Length: 2\r\n\r\nok");
        assertEquals(1, values(get(start(TestBootstrap.bootstrap()), "/b", "Connection: close"), name).size());
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void anInterimAnswersTokensActToo(boolean transparent) throws Exception {
        origin.script("/hint", "HTTP/1.1 103 Early Hints\r\nConnection: X-Own, keep-alive\r\nKeep-Alive: timeout=5\r\nX-Own: 1\r\nLink: </a.css>; rel=preload\r\n\r\n"
                + "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
        HttpProxyServer proxy = start(transparent
                ? TestBootstrap.bootstrap().withTransparent(true).withFiltersSource(adding(new ArrayList<>())) : TestBootstrap.bootstrap());
        String response = get(proxy, "/hint", "Connection: close");
        assertTrue(response.startsWith("HTTP/1.1 103 "), response);
        assertEquals(List.of(), values(response, "X-Own"), response);
        // (The final response has a Connection of its own.)
        String hint = response.substring(0, response.indexOf("\r\n\r\n") + 4);
        assertEquals(List.of(), values(hint, "Connection"), response);
        assertEquals(List.of(), values(hint, "Keep-Alive"), response);
        assertEquals(1, values(response, "Link").size());
    }

    @Test
    void trackersSeeWhatFiltersSee() throws Exception {
        origin.script("/a", "HTTP/1.1 200 OK\r\nConnection: X-Own\r\nX-Own: 1\r\nContent-Length: 2\r\n\r\nok");
        List<String> seen = new CopyOnWriteArrayList<>();
        HttpProxyServer proxy = start(TestBootstrap.bootstrap().plusActivityTracker(new ActivityTrackerAdapter() {
            @Override
            public void requestReceivedFromClient(FlowContext flow, org.microproxy.http.HttpRequest request) {
                seen.add("request " + request.headers().get("X-Mine"));
            }

            @Override
            public void responseReceivedFromServer(FullFlowContext flow, org.microproxy.http.HttpResponse response) {
                seen.add("response " + response.headers().get("X-Own"));
            }
        }));
        get(proxy, "/a", "Connection: close, X-Mine", "X-Mine: 1");
        assertEquals(List.of("request null", "response null"), seen);
    }
}

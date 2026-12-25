package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;

import io.github.mahmoudimus.http2.Frame;
import io.github.mahmoudimus.http2.HeaderField;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.URI;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.microproxy.cache.HttpCache;
import org.microproxy.extras.BlockList;
import org.microproxy.extras.ExternalAuthorization;
import org.microproxy.extras.LocalRateLimiter;
import org.microproxy.extras.MapRemote;
import org.microproxy.http.HttpRequest;
import org.microproxy.tls.CertificateAuthorityMitmManager;
import org.microproxy.tls.SelfSignedSslContextSource;

/**
 * Request targets in none of the forms a request may have (RFC 9112 section 3.2), or with a scheme the
 * proxy does not speak: answered {@code 400} before anything that judges a request by its URL could
 * miss what a server would read in them.
 */
@Timeout(value = 60, unit = TimeUnit.SECONDS)
class RequestTargetFormsTest {

    private final ChainTestSupport.Proxies proxies = new ChainTestSupport.Proxies();
    private final List<AutoCloseable> closeables = new ArrayList<>();
    /** The request lines the server got. It takes any, and answers with how many there were. */
    private final List<String> seen = new CopyOnWriteArrayList<>();
    private final TestSupport.RawServer server = server(seen, 200);

    @AfterEach
    void tearDown() throws Exception {
        proxies.close();
        for (AutoCloseable c : closeables) c.close();
    }

    private TestSupport.RawServer server(List<String> lines, int status) {
        TestSupport.RawServer raw = TestSupport.rawServer(s -> {
            while (true) {
                String head = TestSupport.readUntil(s.getInputStream(), "\r\n\r\n");
                if (head.isEmpty()) return;
                lines.add(head.substring(0, head.indexOf("\r\n")));
                TestSupport.write(s.getOutputStream(), "HTTP/1.1 " + status + " Scripted\r\nCache-Control: max-age=60\r\n"
                        + "X-Count: " + lines.size() + "\r\nContent-Length: 0\r\n\r\n");
            }
        });
        closeables.add(raw);
        return raw;
    }

    private String upstream() {
        return "127.0.0.1:" + server.port();
    }

    /** How a client's requests reach the server. */
    enum Way {
        REVERSE, SESSION,
        /** A forward proxy that takes origin-form requests too, by their {@code Host}. */
        FORWARD
    }

    private HttpProxyServerBootstrap proxy(Way way) {
        HttpProxyServerBootstrap b = TestBootstrap.bootstrap();
        return switch (way) {
            case REVERSE -> b.withReverseProxy("http://" + upstream());
            case SESSION -> b.withManInTheMiddle(new CertificateAuthorityMitmManager(Http2ChainedProxyTest.proxyCa,
                    Http2ChainedProxyTest.originCa.clientContext()));
            case FORWARD -> b.withAllowRequestToOriginServer(true);
        };
    }

    /** The response's head. */
    private String send(HttpProxyServer proxy, Way way, String methodAndTarget) throws Exception {
        try (Socket client = ChainTestSupport.open(proxy.getListenAddress())) {
            if (way == Way.SESSION) {
                assertEquals(200, ChainTestSupport.status(ChainTestSupport.connect(client, upstream())));
            }
            TestSupport.write(client.getOutputStream(), methodAndTarget + " HTTP/1.1\r\nHost: " + upstream() + "\r\n\r\n");
            return TestSupport.readUntil(client.getInputStream(), "\r\n\r\n");
        }
    }

    private int status(HttpProxyServer proxy, Way way, String methodAndTarget) throws Exception {
        return ChainTestSupport.status(send(proxy, way, methodAndTarget));
    }

    private static final List<String> BAD = List.of("GET ftp://x/admin", "GET admin", "GET http:/x/admin", "GET *",
            "GET ?admin", "GET x:admin", "GET http:///admin", "GET file:///admin", "GET /admin#x", "GET http://x/admin#x",
            "GET http://x#/admin", "GET #/admin", "OPTIONS admin", "OPTIONS **", "OPTIONS *#x");

    @ParameterizedTest
    @EnumSource(Way.class)
    void aTargetInNoFormIsRefusedBeforeTheFilters(Way way) throws Exception {
        List<String> filtered = new CopyOnWriteArrayList<>();
        RecordedFlows flows = new RecordedFlows();
        HttpProxyServer proxy = proxies.start(proxy(way).plusActivityTracker(flows)
                .withFiltersSource(new HttpFiltersSourceAdapter() {
                    @Override
                    public HttpFilters filterRequest(HttpRequest request, FlowContext flow) {
                        if (!request.method().name().equals("CONNECT")) filtered.add(request.uri());
                        return null;
                    }
                }));
        for (String bad : BAD) assertEquals(400, status(proxy, way, bad), bad);
        assertEquals(List.of(), filtered);
        assertEquals(List.of(), seen);
        FlowRecord record = flows.await("the refusal", r -> r.request() != null && r.request().uri().equals("ftp://x/admin"));
        assertEquals("invalid_request_target", record.responseCodeDetails());
    }

    @ParameterizedTest
    @EnumSource(Way.class)
    void theFormsARequestMayHaveGoOn(Way way) throws Exception {
        HttpProxyServer proxy = proxies.start(proxy(way));
        for (String good : List.of("GET /a", "GET //a?b", "OPTIONS *", "GET HTTP://" + upstream() + "/c",
                "GET http://" + upstream(), "GET http://" + upstream() + "?q", "GET /http:/x")) {
            assertEquals(200, status(proxy, way, good), good);
        }
        assertEquals(7, seen.size());
    }

    @ParameterizedTest
    @ValueSource(strings = {"admin", "ftp://x/admin", "*", "/admin#x"})
    void soItIsForHttp2AndHttp3(String path) throws Exception {
        SelfSignedSslContextSource tls = new SelfSignedSslContextSource();
        HttpProxyServer http2 = proxies.start(proxy(Way.REVERSE).withHttp2Cleartext(true));
        try (H2TestClient c = H2TestClient.cleartext(http2.getListenAddress(), "app.test").handshake()) {
            c.headers(1, List.of(new HeaderField(":method", "GET"), new HeaderField(":scheme", "ftp"),
                    new HeaderField(":authority", "app.test"), new HeaderField(":path", path)), true);
            assertEquals(400, c.response(1).status());
            c.headers(3, List.of(new HeaderField(":method", "GET"), new HeaderField(":scheme", "http"),
                    new HeaderField(":authority", "app.test"), new HeaderField(":path", "/2")), true);
            assertEquals(200, c.response(3).status());
        }
        HttpProxyServer http3 = proxies.start(proxy(Way.REVERSE).withSslContextSource(tls).withHttp3(true));
        try (H3TestClient c = H3TestClient.connect(
                new InetSocketAddress(TestSupport.LOOPBACK, http3.getListenAddress().getPort()), "localhost",
                tls.getCertificate())) {
            assertEquals(400, c.readResponse(c.send(http3("ftp", path), true)).status());
            assertEquals(200, c.readResponse(c.send(http3("https", "/3"), true)).status());
        }
        assertEquals(List.of("GET /2 HTTP/1.1", "GET /3 HTTP/1.1"), seen);
    }

    private static List<io.github.mahmoudimus.http3.HeaderField> http3(String scheme, String path) {
        return List.of(new io.github.mahmoudimus.http3.HeaderField(":method", "GET"),
                new io.github.mahmoudimus.http3.HeaderField(":scheme", scheme),
                new io.github.mahmoudimus.http3.HeaderField(":authority", "app.test"),
                new io.github.mahmoudimus.http3.HeaderField(":path", path));
    }

    // ---- what judges requests by their URL --------------------------------------------------------

    private static final List<String> PAST_THE_RULES = List.of("GET ftp://x/admin", "GET http:/x/admin", "GET admin",
            "GET /admin#x");

    @ParameterizedTest
    @EnumSource(Way.class)
    void aBlockedPathIsNotReachedThroughAnotherForm(Way way) throws Exception {
        HttpProxyServer proxy = proxies.start(proxy(way).withFiltersSource(BlockList.of("|~u ^http://[^/]+/admin$|403")));
        assertEquals(403, status(proxy, way, "GET /admin"));
        for (String target : PAST_THE_RULES) assertEquals(400, status(proxy, way, target), target);
        assertEquals(List.of(), seen);
    }

    @ParameterizedTest
    @EnumSource(Way.class)
    void anAuthorizationServiceIsNotAskedAboutAnotherPath(Way way) throws Exception {
        List<String> asked = new CopyOnWriteArrayList<>();
        TestSupport.RawServer service = server(asked, 200);
        HttpProxyServer proxy = proxies.start(proxy(way).withFiltersSource(ExternalAuthorization.builder().timeout(java.time.Duration.ofSeconds(20))
                .service(URI.create("http://127.0.0.1:" + service.port())).destinationPolicy(DestinationPolicy.permitAll())
                .when((request, flow) -> !request.method().name().equals("CONNECT")).build()));
        for (String target : PAST_THE_RULES) assertEquals(400, status(proxy, way, target), target);
        assertEquals(List.of(), asked);
        assertEquals(200, status(proxy, way, "GET /admin"));
        assertEquals(List.of("GET /admin HTTP/1.1"), asked);
    }

    @ParameterizedTest
    @EnumSource(Way.class)
    void theCacheKeepsNoAnswerOfAnotherFormForAPath(Way way) throws Exception {
        for (boolean plantFirst : new boolean[] {true, false}) {
            seen.clear();
            HttpProxyServer proxy = proxies.start(proxy(way).withHttpCache(HttpCache.builder().build()));
            if (plantFirst) assertEquals(400, status(proxy, way, "GET admin"));
            assertEquals(true, send(proxy, way, "GET /admin").contains("X-Count: 1\r\n"));
            if (!plantFirst) assertEquals(400, status(proxy, way, "GET admin"));
            // (From the cache.)
            assertEquals(true, send(proxy, way, "GET /admin").contains("X-Count: 1\r\n"));
            assertEquals(List.of("GET /admin HTTP/1.1"), seen);
        }
    }

    @ParameterizedTest
    @EnumSource(Way.class)
    void aPathsRateLimitIsNotPassedBy(Way way) throws Exception {
        HttpProxyServer proxy = proxies.start(proxy(way).withFiltersSource(LocalRateLimiter.builder()
                .when((request, flow) -> request.uri().startsWith("/admin")).maxTokens(1).tokensPerFill(1)
                .fillInterval(java.time.Duration.ofHours(1)).build()));
        assertEquals(200, status(proxy, way, "GET /admin"));
        assertEquals(429, status(proxy, way, "GET /admin"));
        for (String target : List.of("GET ftp://x/admin", "GET admin")) {
            assertEquals(400, status(proxy, way, target), target);
        }
        assertEquals(1, seen.size());
    }

    @ParameterizedTest
    @EnumSource(Way.class)
    void pathNormalizationLeavesNoOtherSchemesPath(Way way) throws Exception {
        HttpProxyServer proxy = proxies.start(proxy(way).withNormalizePath(true));
        assertEquals(400, status(proxy, way, "GET ftp://x/public/../admin"));
        assertEquals(400, status(proxy, way, "GET public/../admin"));
        assertEquals(200, status(proxy, way, "GET /public/../admin"));
        assertEquals(List.of("GET /admin HTTP/1.1"), seen);
    }

    // ---- where a target may lead --------------------------------------------------------------------

    private static HttpFiltersSource writing(String target) {
        return HttpFilters.builder().onRequest(request -> {
            if (!request.method().name().equals("CONNECT")) request.setUri(target);
            return null;
        }).build();
    }

    /** A server reached only when something goes where it should not. */
    private TestSupport.RawServer elsewhere(List<String> reached) {
        return server(reached, 200);
    }

    /** What a filter writes is its own: it is not judged again. */
    @Test
    void aFiltersOwnTargetGoesOn() throws Exception {
        HttpProxyServer proxy = proxies.start(proxy(Way.REVERSE).withFiltersSource(writing("odd#target")));
        assertEquals(200, status(proxy, Way.REVERSE, "GET /"));
        assertEquals(List.of("GET odd#target HTTP/1.1"), seen);
    }

    /** Another scheme's URI names a server to a chained proxy. */
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void theClientNamesNoServerToAChainedProxy(boolean fallback) throws Exception {
        ChainedProxy chained = ChainTestSupport.http(server.address());
        ChainedProxy[] ways = fallback ? new ChainedProxy[] {ChainedProxyAdapter.FALLBACK_TO_DIRECT_CONNECTION, chained}
                : new ChainedProxy[] {chained};
        try (Socket refusing = TestSupport.refusingPort()) {
            for (Way way : List.of(Way.REVERSE, Way.FORWARD)) {
                HttpProxyServerBootstrap b = TestBootstrap.bootstrap();
                if (way == Way.REVERSE) b.withReverseProxy("http://127.0.0.1:" + refusing.getLocalPort());
                HttpProxyServer proxy = proxies.start(b.withChainProxyManager(ChainTestSupport.always(ways))
                        .withFiltersSource(new HttpFiltersSourceAdapter() {
                            @Override
                            public HttpFilters filterRequest(HttpRequest original, FlowContext flow) {
                                return HttpFilters.builder().onRequest(request -> {
                                    request.setUri(request.uri().replace("/v1/", "/v2/"));
                                    return null;
                                }).build().filterRequest(original, flow);
                            }
                        }));
                for (String target : List.of("ftp://x.test/v1/a", "ftp://x.test/a", "http://allowed.test#@x.test/")) {
                    assertEquals(400, status(proxy, way, "GET " + target), target);
                }
            }
        }
        assertEquals(List.of(), seen);
    }

    /** The {@code @} after a {@code #} is user information to a parser that knows no {@code #} there. */
    @Test
    void userInformationIsSeenBehindAFragment() throws Exception {
        HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap()
                .withDestinationPolicy(DestinationPolicy.builder().allow("127.0.0.0/8").build())
                .withChainProxyManager(ChainTestSupport.always(ChainTestSupport.http(server.address())))
                .withFiltersSource(writing("http://127.0.0.1:" + server.port() + "#@169.254.169.254/")));
        assertEquals(403, status(proxy, Way.REVERSE, "GET http://127.0.0.1:" + server.port() + "/"));
        assertEquals(List.of(), seen);
        // (In a path or a query it is none.)
        HttpProxyServer plain = proxies.start(TestBootstrap.bootstrap()
                .withDestinationPolicy(DestinationPolicy.builder().allow("127.0.0.0/8").build()));
        assertEquals(200, status(plain, Way.FORWARD, "GET http://" + upstream() + "/a@b"));
        assertEquals(200, status(plain, Way.FORWARD, "GET http://" + upstream() + "?a@b"));
    }

    /**
     * A filter's URI that names no host is not sent where the client's {@code Host} says: nowhere, or
     * in reverse mode, where no server was chosen, to the upstream.
     */
    @ParameterizedTest
    @EnumSource(Way.class)
    void aFiltersUriWithoutAHostGoesNowhere(Way way) throws Exception {
        for (String target : List.of("http:///v2/a", "http://?q", "http://user@/v2/a")) {
            HttpProxyServerBootstrap b = proxy(way).withFiltersSource(writing(target));
            if (way == Way.REVERSE) b.withKeepHostHeader(true);
            int status = status(proxies.start(b), way, "GET /a");
            assertEquals(way == Way.REVERSE ? 200 : 502, status, target);
        }
        assertEquals(way == Way.REVERSE ? List.of("GET /v2/a HTTP/1.1", "GET /?q HTTP/1.1", "GET /v2/a HTTP/1.1")
                : List.of(), seen);
    }

    /** A filter may send a request to the very server the client named, which a reverse proxy does not by itself. */
    @Test
    void aFilterMayChooseTheUriTheClientSent() throws Exception {
        List<String> reached = new CopyOnWriteArrayList<>();
        String uri = "http://127.0.0.1:" + elsewhere(reached).port() + "/a";
        assertEquals(200, status(proxies.start(proxy(Way.REVERSE)), Way.REVERSE, "GET " + uri));
        assertEquals(List.of("GET /a HTTP/1.1"), seen);
        assertEquals(200, status(proxies.start(proxy(Way.REVERSE).withFiltersSource(writing(uri))), Way.REVERSE,
                "GET " + uri));
        assertEquals(List.of("GET /a HTTP/1.1"), reached);
        assertEquals(1, seen.size());
    }

    /** {@code OPTIONS *} sent to another server by a rule asks about that server. */
    @ParameterizedTest
    @EnumSource(Way.class)
    void aMappedAsteriskIsOne(Way way) throws Exception {
        List<String> reached = new CopyOnWriteArrayList<>();
        String other = "127.0.0.1:" + elsewhere(reached).port();
        HttpProxyServer proxy = proxies.start(proxy(way).withFiltersSource(
                MapRemote.of("|//" + upstream().replace(".", "\\.") + "/|//" + other + "/")));
        assertEquals(200, status(proxy, way, "OPTIONS *"));
        assertEquals(200, status(proxy, way, "OPTIONS /*"));
        assertEquals(200, status(proxy, way, "GET /*"));
        assertEquals(List.of("OPTIONS * HTTP/1.1", "OPTIONS /* HTTP/1.1", "GET /* HTTP/1.1"), reached);
        // A rule that gives it a path gives it that one.
        HttpProxyServer pathed = proxies.start(proxy(way).withFiltersSource(
                MapRemote.of("|//" + upstream().replace(".", "\\.") + "/|//" + other + "/v2/")));
        assertEquals(200, status(pathed, way, "OPTIONS *"));
        assertEquals("OPTIONS /v2/* HTTP/1.1", reached.getLast());
        HttpProxyServer longer = proxies.start(proxy(way).withFiltersSource(
                MapRemote.of("|//" + upstream().replace(".", "\\.") + "/.$|//" + other + "/*x")));
        assertEquals(200, status(longer, way, "OPTIONS *"));
        assertEquals("OPTIONS /*x HTTP/1.1", reached.getLast());
    }

    /** CONNECT-UDP is a forward proxy's: a reverse proxy with routes takes no client to a UDP target. */
    @Test
    void routesAreNotPassedByWithConnectUdp() throws Exception {
        String path = "/.well-known/masque/udp/127.0.0.1/" + server.port() + "/";
        HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap().withHttp2Cleartext(true)
                .withReverseRoutes(ReverseRoutes.of(ReverseRoutes.route().pathPrefix("/app").to(
                        UpstreamCluster.builder("app", "http").endpoint("127.0.0.1", server.port()).build()))));
        assertEquals(502, ChainTestSupport.status(TestSupport.rawExchange(proxy.getListenAddress(), "GET " + path
                + " HTTP/1.1\r\nHost: app.test\r\nConnection: close, Upgrade\r\nUpgrade: connect-udp\r\n"
                + "Capsule-Protocol: ?1\r\n\r\n")));
        try (H2TestClient c = H2TestClient.cleartext(proxy.getListenAddress(), "app.test").handshake()) {
            c.headers(1, List.of(new HeaderField(":method", "CONNECT"), new HeaderField(":protocol", "connect-udp"),
                    new HeaderField(":scheme", "http"), new HeaderField(":authority", "app.test"),
                    new HeaderField(":path", path), new HeaderField("capsule-protocol", "?1")), false);
            Frame.Headers head = (Frame.Headers) c.awaitFrame(f -> f instanceof Frame.Headers h && h.streamId() == 1);
            assertEquals("501", c.fields(head).getFirst().value());
        }
        assertEquals(List.of(), seen);
    }
}

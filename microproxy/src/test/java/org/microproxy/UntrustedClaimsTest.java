package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.sun.net.httpserver.HttpServer;
import java.net.Socket;
import java.net.URI;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.function.Function;
import javax.net.ssl.SSLSocket;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.microproxy.extras.AccessLogFormat;
import org.microproxy.extras.ExternalAuthorization;
import org.microproxy.extras.RequestMirror;
import org.microproxy.tls.CertificateAuthority;
import org.microproxy.tls.CertificateAuthorityMitmManager;
import org.microproxy.tls.SslContexts;

/** What a client or a server says is believed no further than it may speak. */
@Timeout(60)
class UntrustedClaimsTest {

    private static final CertificateAuthority ORIGIN_CA = CertificateAuthority.generate("Claims Origin CA");
    private static final CertificateAuthority PROXY_CA = CertificateAuthority.generate("Claims Proxy CA");
    private static final String OK = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";

    private final List<AutoCloseable> closing = new ArrayList<>();
    private final List<String> got = new CopyOnWriteArrayList<>();
    private HttpProxyServer proxy;

    @AfterEach
    void tearDown() throws Exception {
        if (proxy != null) proxy.abort();
        for (AutoCloseable c : closing.reversed()) c.close();
    }

    private <T extends AutoCloseable> T closing(T c) {
        closing.add(c);
        return c;
    }

    /** A server that notes its requests, those with a body to the end of the trailers. */
    private TestSupport.RawServer server(boolean tls, Function<String, String> answer) {
        return server(tls, answer, got);
    }

    private TestSupport.RawServer server(boolean tls, Function<String, String> answer, List<String> got) {
        return closing(TestSupport.rawServer(s -> {
            Socket socket = s;
            if (tls) {
                SSLSocket t = (SSLSocket) ORIGIN_CA.serverContext("bank.test").getSocketFactory().createSocket(s, null, s.getPort(), true);
                t.setUseClientMode(false);
                socket = t;
            }
            while (true) {
                String head = TestSupport.readUntil(socket.getInputStream(), "\r\n\r\n");
                if (!head.endsWith("\r\n\r\n")) return;
                String all = head;
                if (head.toLowerCase(java.util.Locale.ROOT).contains("transfer-encoding: chunked")) {
                    all += TestSupport.readUntil(socket.getInputStream(), "\r\n\r\n");
                }
                got.add(all);
                TestSupport.write(socket.getOutputStream(), answer.apply(head));
            }
        }));
    }

    private String raw(String request) throws Exception {
        return TestSupport.rawExchange(proxy.getListenAddress(), request);
    }

    private static ReverseRoutes routes(String route, int port) {
        return ReverseRoutes.of(List.of(ReverseRoutes.Route.parse(route,
                List.of(UpstreamCluster.builder("api", "http").endpoint("127.0.0.1", port).build()))));
    }

    /** The server that a filter chose for one group knows nothing of where the name speaks HTTP/3. */
    @Test
    void aServerAFilterChoseDoesNotSendOthersToItsPort() throws Exception {
        H3TestOrigin h3 = closing(new H3TestOrigin(ORIGIN_CA));
        TestSupport.RawServer groups = server(true,
                h -> "HTTP/1.1 200 OK\r\nAlt-Svc: h3=\":" + h3.port() + "\"; ma=3600\r\nContent-Length: 1\r\n\r\na");
        TestSupport.RawServer names = server(true, h -> "HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nn");
        proxy = TestBootstrap.bootstrap().withPort(0).withHttp3Upstream(true)
                .withManInTheMiddle(new CertificateAuthorityMitmManager(PROXY_CA, SslContexts.trustAll()))
                .withServerResolver((host, port) -> names.address())
                .withFiltersSource((request, flow) -> HttpFilters.builder().resolveWith(
                        host -> request.headers().contains("X-Group") ? groups.address() : null).build()).start();
        String request = "GET https://bank.test/hello HTTP/1.1\r\nHost: bank.test\r\nConnection: close\r\n";
        assertTrue(raw(request + "X-Group: a\r\n\r\n").endsWith("\r\n\r\na"));
        String other = raw(request + "\r\n");
        assertEquals(0, h3.requests.get(), other);
        assertTrue(other.endsWith("\r\n\r\nn"), other);
    }

    /** Envoy's log format shows it for the path. */
    @ParameterizedTest
    @ValueSource(strings = {"one server", "routes", "forward"})
    void aClientDoesNotSayWhichPathItAskedFor(String mode) throws Exception {
        TestSupport.RawServer origin = server(false, h -> OK);
        RecordedFlows flows = new RecordedFlows();
        HttpProxyServerBootstrap b = TestBootstrap.bootstrap().withPort(0).plusActivityTracker(flows);
        String to = "http://127.0.0.1:" + origin.port();
        proxy = switch (mode) {
            case "routes" -> b.withReverseRoutes(routes("any -> api", origin.port())).start();
            case "forward" -> b.start();
            default -> b.withReverseProxy(to).start();
        };
        raw("GET " + (mode.equals("forward") ? to : "") + "/admin HTTP/1.1\r\nHost: 127.0.0.1:" + origin.port()
                + "\r\nConnection: close\r\nx-envoy-Original-path: /harmless\r\n\r\n");
        FlowRecord r = flows.await("the record", x -> x.responseCode() == 200);
        String line = AccessLogFormat.envoy(AccessLogFormat.ENVOY_DEFAULT).format(r);
        assertTrue(line.contains("/admin HTTP/1.1") && !line.contains("harmless"), line);
        assertFalse(got.getFirst().contains("harmless"), got.getFirst());
    }

    /** A request whose head and trailers both say {@code X-User: admin}; what the server got. */
    private String withTrailers() throws Exception {
        String answer = raw("POST /x HTTP/1.1\r\nHost: h.test\r\nConnection: close\r\nTransfer-Encoding: chunked\r\nX-User: admin\r\n"
                + "\r\n4\r\nbody\r\n0\r\nX-User: admin\r\nX-ENVOY-original-path: /harmless\r\nX-Checksum: 1\r\n\r\n");
        assertTrue(answer.startsWith("HTTP/1.1 200 "), answer);
        assertTrue(got.getFirst().contains("X-Checksum: 1"), got.getFirst());
        return got.getFirst();
    }

    /** How the body goes to the server: past the filters, piece by piece through one, or read whole first. */
    private enum Body { PASSED, WATCHED, WHOLE }

    private static HttpFiltersSource body(Body how) {
        return new HttpFiltersSourceAdapter() {
            @Override
            public int getMaximumRequestBufferSizeInBytes() {
                return how == Body.WHOLE ? 1024 : 0;
            }

            @Override
            public HttpFilters filterRequest(org.microproxy.http.HttpRequest request, FlowContext flow) {
                if (how != Body.WATCHED) return null;
                return new HttpFiltersAdapter(request, flow) {
                    @Override
                    public org.microproxy.http.HttpResponse clientToProxyRequest(org.microproxy.http.HttpObject o) {
                        return null;
                    }
                };
            }
        };
    }

    @ParameterizedTest
    @EnumSource(Body.class)
    void aStrippedHeaderIsNoTrailerEither(Body how) throws Exception {
        TestSupport.RawServer origin = server(false, h -> OK);
        proxy = MicroProxy.bootstrap().withPort(0).withReverseProxy("http://127.0.0.1:" + origin.port()).plusFiltersSource(body(how))
                .withStrippedRequestHeaders("x-user").start();
        String request = withTrailers();
        assertFalse(request.contains("admin"), request);
    }

    /** What no server gets, a mirror does not get either, in the headers or the trailers. */
    @ParameterizedTest
    @EnumSource(Body.class)
    void aStrippedHeaderIsNotMirrored(Body how) throws Exception {
        TestSupport.RawServer origin = server(false, h -> OK);
        List<String> mirrored = new CopyOnWriteArrayList<>();
        TestSupport.RawServer mirror = server(false, h -> OK, mirrored);
        proxy = MicroProxy.bootstrap().withPort(0).withReverseProxy("http://127.0.0.1:" + origin.port()).plusFiltersSource(body(how))
                .withRequestMirror(RequestMirror.builder().target(URI.create("http://127.0.0.1:" + mirror.port())).build())
                .withStrippedRequestHeaders("x-user").start();
        withTrailers();
        TestSupport.eventually("the copy", () -> mirrored.size() == 1);
        // (A copy of a body held whole goes with its length, and without trailers.)
            assertEquals(how != Body.WHOLE, mirrored.getFirst().contains("X-Checksum: 1"), mirrored.getFirst());
        assertFalse(mirrored.getFirst().contains("admin"), mirrored.getFirst());
    }

    @ParameterizedTest
    @EnumSource(Body.class)
    void thePathBeforeIsNoTrailerEither(Body how) throws Exception {
        TestSupport.RawServer origin = server(false, h -> OK);
        proxy = MicroProxy.bootstrap().withPort(0).withReverseProxy("http://127.0.0.1:" + origin.port()).plusFiltersSource(body(how)).start();
        String request = withTrailers();
        assertFalse(request.contains("harmless"), request);
        assertTrue(request.endsWith("X-User: admin\r\nX-Checksum: 1\r\n\r\n"), request);
    }

    @ParameterizedTest
    @ValueSource(strings = {"request_headers_to_remove:X-User", "request_headers_to_add:X-User=guest"})
    void whatARouteRemovesOrReplacesIsNoTrailerEither(String change) throws Exception {
        TestSupport.RawServer origin = server(false, h -> OK);
        List<String> mirrored = new CopyOnWriteArrayList<>();
        TestSupport.RawServer mirror = server(false, h -> OK, mirrored);
        for (Body how : Body.values()) {
            got.clear();
            proxy = MicroProxy.bootstrap().withPort(0).withReverseRoutes(routes("any -> api " + change, origin.port()))
                    .withRequestMirror(RequestMirror.builder().target(URI.create("http://127.0.0.1:" + mirror.port())).build())
                    .plusFiltersSource(body(how)).start();
            String request = withTrailers();
            assertFalse(request.contains("admin"), request);
            TestSupport.eventually("the copy", () -> mirrored.size() == 1);
            // (A copy of a body held whole goes with its length, and without trailers.)
            assertEquals(how != Body.WHOLE, mirrored.getFirst().contains("X-Checksum: 1"), mirrored.getFirst());
            assertFalse(mirrored.getFirst().contains("admin"), mirrored.getFirst());
            mirrored.clear();
            proxy.abort();
        }
    }

    @ParameterizedTest
    @EnumSource(Body.class)
    void whatOnlyTheAuthorizationServiceSaysIsNoTrailerEither(Body how) throws Exception {
        TestSupport.RawServer origin = server(false, h -> OK);
        HttpServer service = TestSupport.origin(exchange -> {
            exchange.getResponseHeaders().add("X-User", "bob");
            exchange.sendResponseHeaders(200, -1);
            exchange.close();
        });
        closing.add(() -> service.stop(0));
        ExternalAuthorization check = ExternalAuthorization.builder().service(URI.create("http://127.0.0.1:" + service.getAddress().getPort()))
                .timeout(Duration.ofSeconds(20)).destinationPolicy(DestinationPolicy.permitAll()).allowedUpstreamHeaders("X-User").build();
        closing.add(check);
        proxy = MicroProxy.bootstrap().withPort(0).withReverseProxy("http://127.0.0.1:" + origin.port()).plusFiltersSource(body(how))
                .plusFiltersSource(check).start();
        String request = withTrailers();
        assertTrue(request.toLowerCase(java.util.Locale.ROOT).contains("x-user: bob"), request);
        assertFalse(request.contains("admin"), request);
    }

    /** A chained proxy may see the body too, and add trailers of its own. */
    @Test
    void aStrippedHeaderIsNoTrailerThroughAChainedProxyThatSeesTheBody() throws Exception {
        TestSupport.RawServer origin = server(false, h -> OK);
        ChainedProxy chained = new ChainedProxyAdapter() {
            @Override
            public java.net.InetSocketAddress getChainedProxyAddress() {
                return origin.address();
            }

            @Override
            public void filterRequest(org.microproxy.http.HttpObject o) {
                if (o instanceof org.microproxy.http.LastHttpContent last) last.trailingHeaders().add("X-User", "admin");
            }
        };
        proxy = TestBootstrap.bootstrap().withPort(0).withChainProxyManager((request, chain, client) -> chain.add(chained))
                .withStrippedRequestHeaders("x-user").start();
        String answer = raw("POST http://h.test/x HTTP/1.1\r\nHost: h.test\r\nConnection: close\r\nTransfer-Encoding: chunked\r\n\r\n"
                + "4\r\nbody\r\n0\r\nX-User: admin\r\nX-Checksum: 1\r\n\r\n");
        assertTrue(answer.startsWith("HTTP/1.1 200 "), answer);
        assertTrue(got.getFirst().contains("X-Checksum: 1"), got.getFirst());
        assertFalse(got.getFirst().contains("admin"), got.getFirst());
    }

    /** A body kept for a retry goes again without them. */
    @Test
    void norWhenTheRequestGoesAgain() throws Exception {
        TestSupport.RawServer origin = server(false, h -> got.size() == 1
                ? "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n" : OK);
        proxy = MicroProxy.bootstrap().withPort(0).withReverseProxy("http://127.0.0.1:" + origin.port())
                .withRetryPolicy(RetryPolicy.builder().retryOn(RetryPolicy.RetryOn.FIVE_XX).retryNonIdempotent(true).build())
                .withStrippedRequestHeaders("x-user").start();
        withTrailers();
        assertEquals(2, got.size(), got.toString());
        for (String request : got) {
            assertTrue(request.contains("X-Checksum: 1"), request);
            assertFalse(request.contains("admin"), request);
        }
    }

    private String filtered(Body how, HttpFiltersSource filters) throws Exception {
        TestSupport.RawServer origin = server(false, h -> OK);
        proxy = MicroProxy.bootstrap().withPort(0).withReverseProxy("http://127.0.0.1:" + origin.port()).plusFiltersSource(body(how))
                .plusFiltersSource(filters).start();
        String request = withTrailers();
        assertFalse(request.contains("admin"), request);
        return request;
    }

    @ParameterizedTest
    @EnumSource(Body.class)
    void whatModifyHeadersTouchesIsNoTrailerEither(Body how) throws Exception {
        filtered(how, org.microproxy.extras.ModifyHeaders.of("/x-user/"));
        proxy.abort();
        got.clear();
        assertTrue(filtered(how, org.microproxy.extras.ModifyHeaders.of("/x-user/guest")).contains("x-user: guest"));
    }

    @ParameterizedTest
    @EnumSource(Body.class)
    void whatAFilterTakesOutIsNoTrailerEither(Body how) throws Exception {
        filtered(how, (request, flow) -> HttpFilters.builder().onRequest(r -> {
            r.headers().remove("X-User");
            return null;
        }).build());
        proxy.abort();
        got.clear();
        filtered(how, (request, flow) -> HttpFilters.builder().beforeSending(r -> {
            r.headers().set("X-User", "guest");
            return null;
        }).build());
    }

    /** The head does not say so: only the trailers do. */
    @Test
    void norWhenTheHeadHadNone() throws Exception {
        TestSupport.RawServer origin = server(false, h -> OK);
        proxy = MicroProxy.bootstrap().withPort(0).withReverseProxy("http://127.0.0.1:" + origin.port())
                .plusFiltersSource((request, flow) -> HttpFilters.builder().onRequest(r -> {
                    r.headers().remove("X-User");
                    return null;
                }).build()).start();
        raw("POST /x HTTP/1.1\r\nHost: h.test\r\nConnection: close\r\nTransfer-Encoding: chunked\r\n\r\n"
                + "4\r\nbody\r\n0\r\nx-uSER: admin\r\nX-Checksum: 1\r\n\r\n");
        assertTrue(got.getFirst().endsWith("0\r\nX-Checksum: 1\r\n\r\n"), got.getFirst());
    }

    /** A tracer sets its headers last of all. */
    @ParameterizedTest
    @EnumSource(Body.class)
    void whatATracerSetsIsNoTrailerEither(Body how) throws Exception {
        TestSupport.RawServer origin = server(false, h -> OK);
        proxy = MicroProxy.bootstrap().withPort(0).withReverseProxy("http://127.0.0.1:" + origin.port()).plusFiltersSource(body(how))
                .withTracer((flow, request) -> new FlowTrace() {
                    @Override
                    public void injectUpstream(org.microproxy.http.HttpHeaders headers, boolean stripped) {
                        headers.set("X-User", "traced");
                    }
                }).start();
        String request = withTrailers();
        assertTrue(request.contains("X-User: traced"), request);
        assertFalse(request.contains("admin"), request);
    }

    /** The mirror stands last, and takes the trailers as that filter leaves them. */
    @ParameterizedTest
    @EnumSource(Body.class)
    void whatAFilterTakesOutAtTheEndOfTheBodyIsNotMirrored(Body how) throws Exception {
        TestSupport.RawServer origin = server(false, h -> OK);
        List<String> mirrored = new CopyOnWriteArrayList<>();
        TestSupport.RawServer mirror = server(false, h -> OK, mirrored);
        proxy = MicroProxy.bootstrap().withPort(0).withReverseProxy("http://127.0.0.1:" + origin.port()).plusFiltersSource(body(how))
                .plusFiltersSource((request, flow) -> new HttpFiltersAdapter(request, flow) {
                    private org.microproxy.http.HttpRequest head;

                    @Override
                    public org.microproxy.http.HttpResponse proxyToServerRequest(org.microproxy.http.HttpObject o) {
                        if (o instanceof org.microproxy.http.HttpRequest r) head = r;
                        if (o instanceof org.microproxy.http.LastHttpContent) head.headers().remove("X-User");
                        return null;
                    }
                }).withRequestMirror(RequestMirror.builder().target(URI.create("http://127.0.0.1:" + mirror.port())).build()).start();
        String request = withTrailers();
        assertFalse(request.endsWith("X-User: admin\r\nX-Checksum: 1\r\n\r\n"), request);
        TestSupport.eventually("the copy", () -> mirrored.size() == 1);
        String copy = mirrored.getFirst();
        assertFalse(copy.substring(copy.indexOf("\r\n\r\n")).contains("admin"), copy);
    }

    /** A family of headers that only the inside may use, sent in the trailers only. */
    @ParameterizedTest
    @EnumSource(Body.class)
    void aFamilyOfNamesIsNoTrailerEither(Body how) throws Exception {
        TestSupport.RawServer origin = server(false, h -> OK);
        proxy = MicroProxy.bootstrap().withPort(0).withReverseProxy("http://127.0.0.1:" + origin.port()).plusFiltersSource(body(how))
                .plusFiltersSource((request, flow) -> HttpFilters.builder().onRequest(r -> {
                    r.headers().removeIf(name -> name.toLowerCase(java.util.Locale.ROOT).startsWith("x-internal-"));
                    return null;
                }).build()).start();
        raw("POST /x HTTP/1.1\r\nHost: h.test\r\nConnection: close\r\nTransfer-Encoding: chunked\r\n\r\n"
                + "4\r\nbody\r\n0\r\nX-Internal-Role: admin\r\nX-Checksum: 1\r\n\r\n");
        String request = got.getFirst();
        assertTrue(request.endsWith("0\r\nX-Checksum: 1\r\n\r\n"), request);
    }

    private static final String SUM = "x-amz-checksum-sha256";
    private static final String VALUE = "ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0=";

    /** An upload whose checksum comes last, to {@code url}. */
    private String upload(String url) throws Exception {
        return raw("POST " + url + " HTTP/1.1\r\nHost: " + URI.create(url).getAuthority() + "\r\nConnection: close\r\nTransfer-Encoding: chunked"
                + "\r\nTrailer: " + SUM + "\r\n\r\n4\r\nbody\r\n0\r\n" + SUM + ": " + VALUE + "\r\nx-user: admin\r\n\r\n");
    }

    @ParameterizedTest
    @EnumSource(Body.class)
    void anHonestTrailerReachesAnHttp2Server(Body how) throws Exception {
        List<String> trailers = new CopyOnWriteArrayList<>();
        CertificateAuthority ca = CertificateAuthority.generate("Claims H2 CA");
        H2TestOrigin origin = closing(new H2TestOrigin(ca.serverContext("localhost", "127.0.0.1"), s -> {
            s.readBody();
            s.trailers.forEach(f -> trailers.add(f.name() + ": " + f.value()));
            s.respond(200, true);
        }));
        proxy = TestBootstrap.bootstrap().withPort(0).withHttp2Upstream(true)
                .withManInTheMiddle(new CertificateAuthorityMitmManager(PROXY_CA, ca.clientContext()))
                .withFiltersSource(HttpFiltersChain.of(body(how), org.microproxy.extras.ModifyHeaders.of("/x-user/", "/x-other/1"))).start();
        String answer = upload(origin.url("/object"));
        assertTrue(answer.startsWith("HTTP/1.1 200 ") && answer.contains("Via: 2 "), answer);
        assertEquals(List.of(SUM + ": " + VALUE), trailers);
    }

    @ParameterizedTest
    @EnumSource(Body.class)
    void anHonestTrailerReachesAnHttp3Server(Body how) throws Exception {
        CertificateAuthority ca = CertificateAuthority.generate("Claims H3 CA");
        H3TestOrigin origin = closing(new H3TestOrigin(ca));
        proxy = TestBootstrap.bootstrap().withPort(0).withHttp3Upstream(true).withHttp3UpstreamHosts("^origin\\.test:")
                .withServerResolver((host, port) -> new java.net.InetSocketAddress(TestSupport.LOOPBACK, port))
                .withManInTheMiddle(new CertificateAuthorityMitmManager(PROXY_CA, ca.clientContext()))
                .withFiltersSource(HttpFiltersChain.of(body(how), org.microproxy.extras.ModifyHeaders.of("/x-user/", "/x-other/1"))).start();
        String answer = upload("https://origin.test:" + origin.port() + "/echo");
        assertTrue(answer.startsWith("HTTP/1.1 200 ") && answer.contains("Via: 3 "), answer);
        assertEquals(List.of(SUM + ": " + VALUE), origin.requestTrailers.stream().flatMap(List::stream)
                .map(f -> f.name() + ": " + f.value()).toList(), answer);
    }

    /** What a filter adds since the client's head had none is not the client's to say in the trailers. */
    @ParameterizedTest
    @EnumSource(Body.class)
    void whatAFilterAddsIsNoTrailerEither(Body how) throws Exception {
        TestSupport.RawServer origin = server(false, h -> OK);
        proxy = MicroProxy.bootstrap().withPort(0).withReverseProxy("http://127.0.0.1:" + origin.port()).plusFiltersSource(body(how))
                .plusFiltersSource((request, flow) -> HttpFilters.builder().onRequest(r -> {
                    if (!r.headers().contains("X-User")) r.headers().add("X-User", "guest");
                    return null;
                }).build()).start();
        raw("POST /x HTTP/1.1\r\nHost: h.test\r\nConnection: close\r\nTransfer-Encoding: chunked\r\n\r\n"
                + "4\r\nbody\r\n0\r\nX-User: admin\r\nX-Checksum: 1\r\n\r\n");
        String request = got.getFirst();
        assertTrue(request.contains("X-User: guest") && request.contains("X-Checksum: 1"), request);
        assertFalse(request.contains("admin"), request);
    }
}

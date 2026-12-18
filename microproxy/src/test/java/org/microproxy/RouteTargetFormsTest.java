package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;

import io.github.mahmoudimus.http2.HeaderField;
import java.net.InetSocketAddress;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;
import java.util.function.UnaryOperator;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.microproxy.http.HttpObject;
import org.microproxy.http.HttpRequest;
import org.microproxy.http.HttpResponse;
import org.microproxy.tls.SelfSignedSslContextSource;

/**
 * Request targets a reverse proxy's routes cannot judge: one with no path to compare must not pass
 * by the routes that look at paths, and take a later one with the target as the client wrote it.
 */
@Timeout(value = 60, unit = TimeUnit.SECONDS)
class RouteTargetFormsTest {

    private final ChainTestSupport.Proxies proxies = new ChainTestSupport.Proxies();
    private final List<AutoCloseable> closeables = new ArrayList<>();
    /** The cluster's name and the request line of each request a server got. */
    private final List<String> seen = new CopyOnWriteArrayList<>();

    @AfterEach
    void tearDown() throws Exception {
        for (AutoCloseable c : closeables.reversed()) c.close();
        proxies.close();
    }

    private UpstreamCluster cluster(String name) {
        TestSupport.RawServer server = TestSupport.rawServer(s -> {
            String head = TestSupport.readUntil(s.getInputStream(), "\r\n\r\n");
            if (head.isEmpty()) return;
            seen.add(name + " " + head.substring(0, head.indexOf("\r\n")));
            TestSupport.write(s.getOutputStream(), "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        });
        closeables.add(server);
        return UpstreamCluster.builder(name, "http").endpoint("127.0.0.1", server.address().getPort()).build();
    }

    /** {@code /admin} is restricted; anything else is the app's. */
    private HttpProxyServerBootstrap adminAndApp() {
        return TestBootstrap.bootstrap().withReverseRoutes(ReverseRoutes.of(
                ReverseRoutes.route().pathPrefix("/admin").to(cluster("restricted")),
                ReverseRoutes.route().to(cluster("app"))));
    }

    private static int status(HttpProxyServer proxy, String methodAndTarget) throws Exception {
        return ChainTestSupport.status(TestSupport.rawExchange(proxy.getListenAddress(),
                methodAndTarget + " HTTP/1.1\r\nHost: app.test\r\nConnection: close\r\n\r\n"));
    }

    @ParameterizedTest
    @ValueSource(strings = {"GET ftp://x/admin/users", "GET admin/users", "GET http:/x/admin/users", "GET *",
            "GET ?admin", "GET \\admin", "GET x:admin", "OPTIONS **", "OPTIONS admin",
            "GET /admin#x", "GET /#/admin", "GET /?q#x", "GET http://x/admin#x", "GET http://x#/admin",
            "GET http://x?q#/admin"})
    void aTargetNoRouteCanJudgeIsRefused(String methodAndTarget) throws Exception {
        assertEquals(400, status(proxies.start(adminAndApp()), methodAndTarget));
        assertEquals(List.of(), seen);
    }

    /** A rule that edits the path is routed as the path it leaves, whatever the {@code Host}. */
    @Test
    void aPathRewriteIsRouted() throws Exception {
        List<String> elsewhere = new CopyOnWriteArrayList<>();
        try (TestSupport.RawServer other = TestSupport.rawServer(s -> {
            elsewhere.add(TestSupport.readUntil(s.getInputStream(), "\r\n\r\n"));
            TestSupport.write(s.getOutputStream(), "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        })) {
            HttpProxyServer proxy = proxies.start(adminAndApp()
                    .withFiltersSource(org.microproxy.extras.MapRemote.of("|/v1/|/admin/")));
            assertEquals(200, ChainTestSupport.status(TestSupport.rawExchange(proxy.getListenAddress(),
                    "GET /v1/x HTTP/1.1\r\nHost: 127.0.0.1:" + other.port() + "\r\nConnection: close\r\n\r\n")));
            assertEquals(List.of("restricted GET /admin/x HTTP/1.1"), seen);
            assertEquals(List.of(), elsewhere);
        }
    }

    /** The target may name another host than the {@code Host} that chose the route. */
    @Test
    void soItIsWhenNoRouteLooksAtPaths() throws Exception {
        HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap().withReverseRoutes(ReverseRoutes.of(
                ReverseRoutes.route().host("app.test").to(cluster("app")))));
        assertEquals(400, status(proxy, "GET ftp://other.test/x"));
        assertEquals(List.of(), seen);
        assertEquals(200, status(proxy, "GET /x"));
        assertEquals(List.of("app GET /x HTTP/1.1"), seen);
    }

    @Test
    void anHttpUriIsRoutedByItsPath() throws Exception {
        HttpProxyServer proxy = proxies.start(adminAndApp());
        assertEquals(200, status(proxy, "GET HTTP://app.test/admin/users"));
        assertEquals(200, status(proxy, "GET http://app.test"));
        assertEquals(200, status(proxy, "GET http://app.test?q=/admin"));
        assertEquals(200, status(proxy, "OPTIONS http://app.test/"));
        assertEquals(List.of("restricted GET /admin/users HTTP/1.1", "app GET / HTTP/1.1",
                "app GET /?q=/admin HTTP/1.1", "app OPTIONS / HTTP/1.1"), seen);
    }

    /** {@code OPTIONS *} asks about the server, not about a path: only routes that look at none take it. */
    @Test
    void theAsteriskOfOptionsHasNoPath() throws Exception {
        assertEquals(200, status(proxies.start(adminAndApp()), "OPTIONS *"));
        assertEquals(List.of("app OPTIONS * HTTP/1.1"), seen);
        assertEquals(502, status(proxies.start(TestBootstrap.bootstrap().withReverseRoutes(ReverseRoutes.of(
                ReverseRoutes.route().pathPrefix("/").to(cluster("paths"))))), "OPTIONS *"));
        assertEquals(1, seen.size());
    }

    /** To a proxy, {@code OPTIONS http://host} is what {@code OPTIONS *} is to the server (RFC 9112 section 3.2.4). */
    @Test
    void theAsteriskOfOptionsMayComeAsAUriWithoutAPath() throws Exception {
        HttpProxyServer proxy = proxies.start(adminAndApp());
        assertEquals(200, status(proxy, "OPTIONS http://app.test"));
        assertEquals(200, status(proxy, "OPTIONS http://app.test?q"));
        assertEquals(List.of("app OPTIONS * HTTP/1.1", "app OPTIONS /?q HTTP/1.1"), seen);
    }

    @ParameterizedTest
    @ValueSource(strings = {"admin/users", "ftp://x/admin/users", "*", "/admin/users#x"})
    void anHttp2PathOfAnotherSchemeIsRefused(String path) throws Exception {
        HttpProxyServer proxy = proxies.start(adminAndApp().withHttp2Cleartext(true));
        try (H2TestClient c = H2TestClient.cleartext(proxy.getListenAddress(), "app.test").handshake()) {
            c.headers(1, List.of(new HeaderField(":method", "GET"), new HeaderField(":scheme", "ftp"),
                    new HeaderField(":authority", "app.test"), new HeaderField(":path", path)), true);
            assertEquals(400, c.response(1).status());
            // (With a path, the scheme is no matter.)
            c.headers(3, List.of(new HeaderField(":method", "GET"), new HeaderField(":scheme", "ftp"),
                    new HeaderField(":authority", "app.test"), new HeaderField(":path", "/admin/users")), true);
            assertEquals(200, c.response(3).status());
        }
        assertEquals(List.of("restricted GET /admin/users HTTP/1.1"), seen);
    }

    @ParameterizedTest
    @ValueSource(strings = {"admin/users", "ftp://x/admin/users", "*", "/admin/users#x"})
    void anHttp3PathOfAnotherSchemeIsRefused(String path) throws Exception {
        SelfSignedSslContextSource tls = new SelfSignedSslContextSource();
        HttpProxyServer proxy = proxies.start(adminAndApp().withSslContextSource(tls).withHttp3(true));
        try (H3TestClient c = H3TestClient.connect(
                new InetSocketAddress(TestSupport.LOOPBACK, proxy.getListenAddress().getPort()), "localhost",
                tls.getCertificate())) {
            assertEquals(400, c.readResponse(c.send(http3(path), true)).status());
            assertEquals(200, c.readResponse(c.send(http3("/admin/users"), true)).status());
        }
        assertEquals(List.of("restricted GET /admin/users HTTP/1.1"), seen);
    }

    private static List<io.github.mahmoudimus.http3.HeaderField> http3(String path) {
        return List.of(new io.github.mahmoudimus.http3.HeaderField(":method", "GET"),
                new io.github.mahmoudimus.http3.HeaderField(":scheme", "ftp"),
                new io.github.mahmoudimus.http3.HeaderField(":authority", "app.test"),
                new io.github.mahmoudimus.http3.HeaderField(":path", path));
    }

    /**
     * A filter that writes a URI of another scheme does not send the request where the client's {@code Host}
     * says: only an {@code http} or {@code ws} URI of its own is a redirection.
     */
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void aFiltersTargetOfAnotherSchemeStays(boolean routes) throws Exception {
        TestSupport.RawServer other = TestSupport.rawServer(s -> seen.add("other"));
        closeables.add(other);
        UpstreamCluster app = cluster("app");
        HttpProxyServerBootstrap reverse = TestBootstrap.bootstrap();
        if (routes) reverse.withReverseRoutes(ReverseRoutes.of(ReverseRoutes.route().to(app)));
        else reverse.withKeepHostHeader(true).withReverseProxy("http://127.0.0.1:" + app.endpoints().getFirst().port());
        HttpProxyServer proxy = proxies.start(reverse.withFiltersSource(editing(uri -> "ftp://x/v2/a")));
        int status = ChainTestSupport.status(TestSupport.rawExchange(proxy.getListenAddress(),
                "GET /v1/a HTTP/1.1\r\nHost: 127.0.0.1:" + other.port() + "\r\nConnection: close\r\n\r\n"));
        assertEquals(routes ? 400 : 200, status);
        assertEquals(routes ? List.of() : List.of("app GET ftp://x/v2/a HTTP/1.1"), seen);
    }

    /** {@code edit}s each request's target, as {@code clientToProxyRequest} filters may. */
    private static HttpFiltersSource editing(UnaryOperator<String> edit) {
        return new HttpFiltersSourceAdapter() {
            @Override
            public HttpFilters filterRequest(HttpRequest original, FlowContext flow) {
                return new HttpFiltersAdapter(original, flow) {
                    @Override
                    public HttpResponse clientToProxyRequest(HttpObject object) {
                        if (object instanceof HttpRequest request) request.setUri(edit.apply(request.uri()));
                        return null;
                    }
                };
            }
        };
    }

    /** Routes judge the target the filters leave. */
    @ParameterizedTest
    @ValueSource(strings = {"admin/users", "/admin#x"})
    void aTargetAFilterWritesIsJudgedToo(String target) throws Exception {
        HttpProxyServer proxy = proxies.start(adminAndApp().withFiltersSource(editing(uri -> target)));
        assertEquals(400, status(proxy, "GET http://app.test/admin/users"));
        assertEquals(List.of(), seen);
    }
}

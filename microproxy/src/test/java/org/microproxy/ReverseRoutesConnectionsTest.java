package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.microproxy.ReverseRoutes.route;

import com.sun.net.httpserver.HttpHandler;
import com.sun.net.httpserver.HttpServer;
import com.sun.net.httpserver.HttpsServer;
import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.microproxy.RetryPolicy.RetryOn;
import org.microproxy.tls.CertificateAuthority;
import org.microproxy.tls.CertificateAuthorityMitmManager;
import org.microproxy.tls.SelfSignedSslContextSource;

/**
 * The connections of a reverse proxy with routes ({@link ReverseRoutes}), by the protocol and the
 * pool they use: a retry at another endpoint uses that endpoint's, and leaves them to the requests
 * that come after it; and HTTP/3 clients are served as the others are.
 */
@Timeout(value = 60, unit = TimeUnit.SECONDS)
class ReverseRoutesConnectionsTest {

    private static CertificateAuthority originCa;
    private static CertificateAuthority proxyCa;

    private final ChainTestSupport.Proxies proxies = new ChainTestSupport.Proxies();
    private final List<AutoCloseable> closeables = new ArrayList<>();

    @BeforeAll
    static void authorities() {
        originCa = CertificateAuthority.generate("Routes Origin CA");
        proxyCa = CertificateAuthority.generate("Routes Proxy CA");
    }

    @AfterEach
    void tearDown() throws Exception {
        for (AutoCloseable c : closeables) c.close();
        proxies.close();
    }

    /** Over HTTP/1.1: answers {@code status} with its name, and notes the connection of each request. */
    private final class Origin {
        final AtomicInteger status = new AtomicInteger(200);
        final List<Integer> connections = new CopyOnWriteArrayList<>();
        final HttpServer server;

        Origin(String name, boolean tls) {
            HttpHandler handler = exchange -> {
                connections.add(exchange.getRemoteAddress().getPort());
                TestSupport.fixed(status.get(), name).handle(exchange);
            };
            server = tls ? TestSupport.httpsOrigin(originCa.serverContext("localhost"), handler)
                    : TestSupport.origin(handler);
            closeables.add(() -> server.stop(0));
        }
    }

    private static UpstreamCluster cluster(String name, String scheme, int... ports) {
        UpstreamCluster.Builder b = UpstreamCluster.builder(name, scheme);
        for (int port : ports) b.endpoint("localhost", port);
        return b.build();
    }

    private HttpProxyServer start(HttpProxyServerBootstrap bootstrap, ReverseRoutes.RouteBuilder... routes) {
        return proxies.start(bootstrap.withReverseRoutes(ReverseRoutes.of(routes)));
    }

    private static HttpProxyServerBootstrap retrying() {
        return MicroProxy.bootstrap().withRetryPolicy(RetryPolicy.builder().retryOn(RetryOn.FIVE_XX).numRetries(1)
                .backoff(RetryBackoff.none()).build());
    }

    private static CertificateAuthorityMitmManager trustingOrigins() {
        return new CertificateAuthorityMitmManager(proxyCa, originCa.clientContext());
    }

    /** The body of the response to a request on a client connection of its own. */
    private static String get(HttpProxyServer proxy, String path) throws Exception {
        String response = TestSupport.rawExchange(proxy.getListenAddress(),
                "GET " + path + " HTTP/1.1\r\nHost: www.example.test\r\nConnection: close\r\n\r\n");
        assertTrue(response.startsWith("HTTP/1.1 200"), response);
        return response.substring(response.indexOf("\r\n\r\n") + 4);
    }

    // ---- the shared pool ---------------------------------------------------------------------------

    private static void allReturned(HttpProxyServer proxy) {
        // (A connection goes back when its exchange ends, which may be just after the client has the response.)
        TestSupport.eventually("every connection back in the pool",
                () -> proxy.getServerConnectionPoolMetrics().activeConnections() == 0);
    }

    @ParameterizedTest
    @ValueSource(strings = {"http", "https"})
    void aRetrysConnectionGoesBackToThePoolAsTheOtherEndpoints(String scheme) throws Exception {
        boolean tls = scheme.equals("https");
        Origin a = new Origin("a", tls);
        Origin b = new Origin("b", tls);
        a.status.set(503);
        HttpProxyServer proxy = start(retrying().withSharedServerConnectionPool(true)
                        .withPoolSharedMitmConnections(true).withPoolPerRequestInMitm(true)
                        .withManInTheMiddle(trustingOrigins()),
                route().to(cluster("ab", scheme, a.server.getAddress().getPort(), b.server.getAddress().getPort())));
        assertEquals("b", get(proxy, "/"), "retried");
        allReturned(proxy);
        assertEquals(1, b.connections.size());
        a.status.set(200);
        // In turn: whichever endpoint is asked answers, on the connection it was first reached by.
        Set<String> answers = new TreeSet<>();
        for (int i = 0; i < 4; i++) {
            answers.add(get(proxy, "/"));
            allReturned(proxy);
        }
        assertEquals(Set.of("a", "b"), answers);
        assertEquals(3, b.connections.size());
        assertEquals(3, a.connections.size());
        assertEquals(1, Set.copyOf(b.connections).size(), "the retry's connection is the one reused");
        assertEquals(a.connections.get(1), a.connections.get(2), "the failed attempt's was closed; the next one is kept");
        assertEquals(2, proxy.getServerConnectionPoolMetrics().totalConnections());
    }

    // ---- h2c ---------------------------------------------------------------------------------------

    /** Over HTTP/2 with prior knowledge: answers {@code status} with its name, and notes each {@code :authority}. */
    private H2TestOrigin h2cOrigin(String name, AtomicInteger status, List<String> seen) throws Exception {
        H2TestOrigin.Options options = new H2TestOrigin.Options();
        options.cleartext = true;
        H2TestOrigin origin = new H2TestOrigin(null, options, s -> {
            seen.add(name + " " + s.header(":authority"));
            s.respond(status.get(), false, "content-length", "1");
            s.data(name.getBytes(StandardCharsets.US_ASCII), true);
        });
        closeables.add(() -> H2TestOrigin.closeQuietly(origin));
        return origin;
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void aRetryMovesToAnotherH2cEndpoint(boolean pool) throws Exception {
        AtomicInteger status = new AtomicInteger(503);
        List<String> seen = new CopyOnWriteArrayList<>();
        H2TestOrigin a = h2cOrigin("a", status, seen);
        H2TestOrigin b = h2cOrigin("b", new AtomicInteger(200), seen);
        HttpProxyServer proxy = start(retrying().withSharedServerConnectionPool(pool),
                route().to(cluster("ab", "h2c", a.port(), b.port())));
        // One client connection: without the pool, HTTP/2 connections serve the client they were made for.
        try (HttpClient client = HttpClient.newBuilder().version(HttpClient.Version.HTTP_1_1).build()) {
            HttpRequest request = HttpRequest.newBuilder(
                    URI.create("http://127.0.0.1:" + proxy.getListenAddress().getPort() + "/")).build();
            assertEquals("b", client.send(request, HttpResponse.BodyHandlers.ofString()).body(), "retried");
            assertEquals(List.of("a localhost:" + a.port(), "b localhost:" + b.port()), seen);
            status.set(200);
            Set<String> answers = new TreeSet<>();
            for (int i = 0; i < 4; i++) answers.add(client.send(request, HttpResponse.BodyHandlers.ofString()).body());
            assertEquals(Set.of("a", "b"), answers);
        }
        assertEquals(6, seen.size());
        for (String request : seen.subList(2, 6)) {
            assertTrue(request.equals("a localhost:" + a.port()) || request.equals("b localhost:" + b.port()), request);
        }
        assertEquals(1, a.accepts.get(), "each endpoint keeps the connection it has");
        assertEquals(1, b.accepts.get());
    }

    /** Two clusters may name one address, one over HTTP/1.1 and one over h2c: neither takes the other's connection. */
    @Test
    void anH2cClusterTakesNoPooledHttp1Connection() throws Exception {
        AtomicInteger accepted = new AtomicInteger();
        List<String> lines = new CopyOnWriteArrayList<>();
        TestSupport.RawServer server = TestSupport.rawServer(socket -> {
            int connection = accepted.incrementAndGet();
            BufferedReader in = new BufferedReader(
                    new InputStreamReader(socket.getInputStream(), StandardCharsets.US_ASCII));
            for (String first = in.readLine(); first != null; first = in.readLine()) {
                lines.add(connection + " " + first);
                if (!first.startsWith("GET ")) return; // HTTP/2's preface: the connection ends
                for (String line = in.readLine(); line != null && !line.isEmpty(); ) line = in.readLine();
                socket.getOutputStream().write("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
                        .getBytes(StandardCharsets.US_ASCII));
            }
        });
        closeables.add(server);
        HttpProxyServer proxy = start(MicroProxy.bootstrap().withSharedServerConnectionPool(true),
                route().pathPrefix("/grpc").to(cluster("grpc", "h2c", server.port())),
                route().to(cluster("web", "http", server.port())));
        assertEquals("ok", get(proxy, "/"));
        allReturned(proxy);
        assertEquals(1, proxy.getServerConnectionPoolMetrics().idleConnections());
        String response = TestSupport.rawExchange(proxy.getListenAddress(),
                "GET /grpc HTTP/1.1\r\nHost: www.example.test\r\nConnection: close\r\n\r\n");
        assertTrue(response.startsWith("HTTP/1.1 502"), response);
        assertEquals(List.of("1 GET / HTTP/1.1", "2 PRI * HTTP/2.0"), lines.subList(0, 2));
    }

    // ---- chained proxies -----------------------------------------------------------------------------

    /** {@code OPTIONS *} to a proxy is a target without a path, and the asterisk again to the server (RFC 9112 section 3.2.4). */
    @Test
    void anAsteriskTargetHasNoPathForAChainedProxy() throws Exception {
        List<String> lines = new CopyOnWriteArrayList<>();
        TestSupport.RawServer server = TestSupport.rawServer(socket -> {
            BufferedReader in = new BufferedReader(
                    new InputStreamReader(socket.getInputStream(), StandardCharsets.US_ASCII));
            lines.add(in.readLine());
            for (String line = in.readLine(); line != null && !line.isEmpty(); ) line = in.readLine();
            socket.getOutputStream().write("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
                    .getBytes(StandardCharsets.US_ASCII));
        });
        closeables.add(server);
        Socket refusing = TestSupport.refusingPort();
        closeables.add(refusing);
        ChainedProxy chained = ChainTestSupport.http(new InetSocketAddress(TestSupport.LOOPBACK, server.port()));
        ChainedProxy dead = ChainTestSupport.http(new InetSocketAddress(TestSupport.LOOPBACK, refusing.getLocalPort()));
        HttpProxyServer through = start(TestBootstrap.bootstrap().withChainProxyManager(ChainTestSupport.always(chained)),
                route().to(UpstreamCluster.builder("far", "http").endpoint("10.9.8.1", 8080).build()));
        HttpProxyServer around = start(TestBootstrap.bootstrap().withChainProxyManager(ChainTestSupport.always(dead,
                ChainedProxyAdapter.FALLBACK_TO_DIRECT_CONNECTION)), route().to(cluster("near", "http", server.port())));
        for (HttpProxyServer proxy : List.of(through, around)) {
            String response = TestSupport.rawExchange(proxy.getListenAddress(),
                    "OPTIONS * HTTP/1.1\r\nHost: www.example.test\r\nConnection: close\r\n\r\n");
            assertTrue(response.startsWith("HTTP/1.1 200"), response);
        }
        assertEquals(List.of("OPTIONS http://10.9.8.1:8080 HTTP/1.1", "OPTIONS * HTTP/1.1"), lines);
    }

    // ---- HTTP/3 to the endpoints ---------------------------------------------------------------------

    /** An endpoint that serves HTTPS and, on the same port number, HTTP/3. */
    private TestSupport.SamePort<H3TestOrigin> bothProtocols() throws Exception {
        return TestSupport.onSamePort(() -> {
            HttpsServer tcp = TestSupport.httpsOrigin(originCa.serverContext("localhost"), TestSupport.fixed(200, "over tcp"));
            closeables.add(() -> tcp.stop(0));
            return tcp;
        }, port -> {
            H3TestOrigin h3 = new H3TestOrigin(originCa, port);
            closeables.add(h3);
            return h3;
        });
    }

    @Test
    void aRetryMovesBetweenHttp3Endpoints() throws Exception {
        var a = bothProtocols();
        var b = bothProtocols();
        a.udp().failing = true;
        HttpProxyServer proxy = start(retrying().withManInTheMiddle(trustingOrigins()).withHttp3Upstream(true)
                        .withHttp3UpstreamHosts("^localhost:"),
                route().to(cluster("ab", "https", a.udp().port(), b.udp().port())));
        String echo = get(proxy, "/echo");
        assertEquals(List.of("localhost:" + b.udp().port()), TestSupport.echoedHeader(echo, ":authority"));
        assertEquals(1, a.udp().requests.get());
        assertEquals(1, b.udp().requests.get());
        a.udp().failing = false;
        for (int i = 0; i < 4; i++) assertEquals("hello over h3", get(proxy, "/hello"));
        assertEquals(3, a.udp().requests.get(), "in turn");
        assertEquals(3, b.udp().requests.get());
        assertEquals(1, a.udp().connections.get(), "one QUIC connection to each");
        assertEquals(1, b.udp().connections.get());
    }

    @Test
    void aRetryMovesBetweenAnHttp3EndpointAndOneWithout() throws Exception {
        var quic = bothProtocols();
        Origin tcp = new Origin("tcp alone", true);
        quic.udp().failing = true;
        int quicPort = quic.udp().port();
        int tcpPort = tcp.server.getAddress().getPort();
        HttpProxyServerBootstrap bootstrap = retrying().withManInTheMiddle(trustingOrigins()).withHttp3Upstream(true)
                .withHttp3UpstreamHosts("^localhost:" + quicPort + "$");
        HttpProxyServer from = start(bootstrap, route().to(cluster("from", "https", quicPort, tcpPort)));
        assertEquals("tcp alone", get(from, "/hello"));
        assertEquals(1, quic.udp().requests.get());
        assertEquals(1, tcp.connections.size());

        quic.udp().failing = false;
        tcp.status.set(503);
        HttpProxyServer to = start(bootstrap, route().to(cluster("to", "https", tcpPort, quicPort)));
        assertEquals("hello over h3", get(to, "/hello"));
        assertEquals(2, quic.udp().requests.get());
        assertEquals(2, tcp.connections.size());
    }

    // ---- HTTP/3 from clients -------------------------------------------------------------------------

    private static H3TestClient http3(HttpProxyServer proxy, String serverName, String authority, X509Certificate anchor)
            throws Exception {
        H3TestClient.Options options = new H3TestClient.Options();
        options.authority = authority;
        return H3TestClient.connect(new InetSocketAddress(TestSupport.LOOPBACK, proxy.getListenAddress().getPort()),
                serverName, anchor, options);
    }

    @Test
    void anHttp3ClientsRequestsAreRoutedToClusters() throws Exception {
        HttpServer echo = TestSupport.origin(TestSupport.echo());
        closeables.add(() -> echo.stop(0));
        Origin a = new Origin("a", false);
        Origin b = new Origin("b", false);
        a.status.set(503);
        SelfSignedSslContextSource listener = new SelfSignedSslContextSource(false, true, "localhost");
        HttpProxyServer proxy = start(retrying().withSslContextSource(listener).withHttp3(true),
                route().host("www.example.test").pathPrefix("/api").to(cluster("api", "http", echo.getAddress().getPort())),
                route().host("www.example.test").to(cluster("ab", "http", a.server.getAddress().getPort(),
                        b.server.getAddress().getPort())));
        try (H3TestClient client = http3(proxy, "localhost", "www.example.test", listener.getCertificate())) {
            byte[] body = "a body".getBytes(StandardCharsets.US_ASCII);
            H3TestClient.Response api = client.post("/api/1?q", body);
            assertEquals(200, api.status());
            assertTrue(api.text().startsWith("method: POST\nuri: /api/1?q\n"), api.text());
            assertEquals("a body", TestSupport.echoedBody(api.text()));
            assertEquals(List.of("localhost:" + echo.getAddress().getPort()), TestSupport.echoedHeader(api.text(), "host"));
            assertTrue(TestSupport.echoedHeader(api.text(), "via").getFirst().startsWith("3 "), api.text());
            H3TestClient.Response retried = client.get("/");
            assertEquals("b", retried.text());
            assertEquals(List.of(1, 1), List.of(a.connections.size(), b.connections.size()));
        }
        try (H3TestClient client = http3(proxy, "localhost", "other.test", listener.getCertificate())) {
            assertEquals(502, client.get("/").status(), "no route");
        }
    }

    /** The certificate an HTTP/3 client gets that asks for no name, as one that connects to an IP address. */
    private static X509Certificate withoutSni(HttpProxyServer proxy) throws Exception {
        try (H3TestClient client = http3(proxy, "127.0.0.1", "www.example.test", null)) {
            assertEquals(200, client.get("/").status());
            return (X509Certificate) client.quic.peerCertificates().getFirst();
        }
    }

    @Test
    void anHttp3ClientWithoutSniGetsACertificateForTheRoutes() throws Exception {
        Origin a = new Origin("a", false);
        UpstreamCluster cluster = cluster("a", "http", a.server.getAddress().getPort());
        HttpProxyServerBootstrap bootstrap = MicroProxy.bootstrap().withManInTheMiddle(trustingOrigins()).withHttp3(true);
        assertEquals(List.of("www.example.test"), names(withoutSni(start(bootstrap, route().pathPrefix("/x").to(cluster),
                route().host("www.example.test").to(cluster), route().host("other.test").to(cluster)))),
                "the first host a route names");
        assertEquals(List.of("localhost"), names(withoutSni(start(bootstrap, route().to(cluster)))),
                "no route names one: the first endpoint's, as of a single upstream");
    }

    private static List<String> names(X509Certificate certificate) throws Exception {
        return certificate.getSubjectAlternativeNames().stream().map(n -> n.get(1).toString()).toList();
    }
}

package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.microproxy.ChainTestSupport.always;
import static org.microproxy.ChainTestSupport.connect;
import static org.microproxy.ChainTestSupport.open;
import static org.microproxy.ChainTestSupport.status;
import static org.microproxy.MetricsAssertions.awaitValue;
import static org.microproxy.MetricsAssertions.value;
import static org.microproxy.TestSupport.client;
import static org.microproxy.TestSupport.echo;
import static org.microproxy.TestSupport.echoedBody;
import static org.microproxy.TestSupport.echoedHeader;
import static org.microproxy.TestSupport.echoedUri;
import static org.microproxy.TestSupport.get;
import static org.microproxy.TestSupport.send;
import static org.microproxy.TestSupport.url;

import com.sun.net.httpserver.HttpServer;
import com.sun.net.httpserver.HttpsServer;
import java.io.DataInputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.io.UncheckedIOException;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.URI;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import javax.net.ssl.SSLContext;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.microproxy.stats.StatsRegistry;
import org.microproxy.stats.TagExtractor;
import org.microproxy.tls.CertificateAuthority;
import org.microproxy.tls.CertificateAuthorityMitmManager;

/**
 * HTTP/2 to chained proxies ({@link ChainedProxy#http2()}): {@code CONNECT} tunnels and plain-HTTP
 * proxy requests as streams of shared connections to an HTTP/2 forward proxy (another MicroProxy,
 * on h2c or on its TLS listener with {@code h2}), interception and TLS origination inside such
 * tunnels, the proxy's stream limit, its credentials, failover when it goes away or fails, and
 * HTTP/1.1 when HTTP/2 is not asked for or not chosen.
 */
@Timeout(60)
class Http2ChainedProxyTest {

    static final CertificateAuthority originCa = CertificateAuthority.generate("H2 Chain Origin CA");
    /** Signs the chained proxy's TLS listener and MicroProxy's interception certificates. */
    static final CertificateAuthority proxyCa = CertificateAuthority.generate("H2 Chain Proxy CA");

    private static HttpServer origin;
    private static HttpsServer secureOrigin;

    private final ChainTestSupport.Proxies proxies = new ChainTestSupport.Proxies();
    private final List<AutoCloseable> closeables = new CopyOnWriteArrayList<>();
    private final StatsRegistry stats = StatsRegistry.create();
    private final RecordedFlows flows = new RecordedFlows();

    @BeforeAll
    static void startOrigins() {
        origin = TestSupport.origin(echo());
        secureOrigin = TestSupport.httpsOrigin(originCa.serverContext("127.0.0.1", "localhost"), echo());
    }

    @AfterAll
    static void stopOrigins() {
        origin.stop(0);
        secureOrigin.stop(0);
    }

    @AfterEach
    void tearDown() throws Exception {
        proxies.close();
        for (AutoCloseable c : closeables) c.close();
    }

    // -------------------------------------------------------------------------------------------
    // The chained proxy, and MicroProxy in front of it
    // -------------------------------------------------------------------------------------------

    /** What the chained proxy received: each request with its protocol and client connection. */
    static final class Received extends ActivityTrackerAdapter {
        record Request(String line, String version, long connection, String proxyAuthorization) {}

        final List<Request> requests = new CopyOnWriteArrayList<>();

        @Override
        public void requestReceivedFromClient(FlowContext ctx, org.microproxy.http.HttpRequest request) {
            requests.add(new Request(request.method() + " " + request.uri(), request.protocolVersion().text(),
                    ctx.getConnectionId(), request.headers().get("Proxy-Authorization")));
        }

        List<String> lines() {
            return requests.stream().map(Request::line).toList();
        }

        Set<String> versions() {
            return new HashSet<>(requests.stream().map(Request::version).toList());
        }

        Set<Long> connections() {
            return new HashSet<>(requests.stream().map(Request::connection).toList());
        }
    }

    /** The chained proxy: h2c with prior knowledge on its plain listener. */
    private HttpProxyServer h2cProxy(Received received) {
        return proxies.start(TestBootstrap.bootstrap().withProxyAlias("chained").withHttp2Cleartext(true)
                .plusActivityTracker(received));
    }

    /** The chained proxy: TLS with {@code h2} (if {@code http2}) on its listener. */
    private HttpProxyServer tlsProxy(Received received, boolean http2) {
        return proxies.start(TestBootstrap.bootstrap().withProxyAlias("chained")
                .withSslContextSource(() -> proxyCa.serverContext("127.0.0.1", "localhost")).withHttp2(http2)
                .plusActivityTracker(received));
    }

    /** A chained proxy as MicroProxy is told of it. */
    static ChainedProxy chained(InetSocketAddress address, boolean http2, boolean tls, String user, String password) {
        // One context: connections are shared only by proxies with the same one.
        SSLContext context = tls ? proxyCa.clientContext() : null;
        return new ChainedProxyAdapter() {
            @Override
            public InetSocketAddress getChainedProxyAddress() {
                return address;
            }

            @Override
            public boolean http2() {
                return http2;
            }

            @Override
            public boolean requiresEncryption() {
                return tls;
            }

            @Override
            public SSLContext getSslContext() {
                return context;
            }

            @Override
            public String getUsername() {
                return user;
            }

            @Override
            public String getPassword() {
                return password;
            }

            @Override
            public String toString() {
                return (http2 ? "h2" : "http") + (tls ? "s" : "") + "://" + address;
            }
        };
    }

    static ChainedProxy h2c(HttpProxyServer proxy) {
        return chained(proxy.getListenAddress(), true, false, null, null);
    }

    /** MicroProxy, chained to {@code chain}, with stats and flow records. */
    private HttpProxyServer microProxy(ChainedProxy... chain) {
        return proxies.start(TestBootstrap.bootstrap().withProxyAlias("micro").withChainProxyManager(always(chain))
                .withStats(stats).plusActivityTracker(flows));
    }

    /** MicroProxy, chained to {@code chain}, intercepting TLS with {@link #proxyCa}. */
    private HttpProxyServer intercepting(ChainedProxy... chain) {
        return proxies.start(TestBootstrap.bootstrap().withProxyAlias("micro").withChainProxyManager(always(chain))
                .withManInTheMiddle(new CertificateAuthorityMitmManager(proxyCa, originCa.clientContext()))
                .withStats(stats).plusActivityTracker(flows));
    }

    /** The stats prefix of the cluster of the chained proxy {@code proxy}. */
    private static String cluster(HttpProxyServer proxy) {
        return cluster(proxy.getListenAddress());
    }

    private static String cluster(InetSocketAddress address) {
        return "cluster." + TagExtractor.sanitize(address.getHostString() + "_" + address.getPort());
    }

    private static String target(HttpServer server) {
        return "127.0.0.1:" + server.getAddress().getPort();
    }

    private static String basic(String user, String password) {
        return "Basic " + Base64.getEncoder().encodeToString((user + ":" + password).getBytes(StandardCharsets.UTF_8));
    }

    /** A raw TCP server that echoes what it reads until the client half-closes. */
    private TestSupport.RawServer echoServer() {
        TestSupport.RawServer server = TestSupport.rawServer(s -> s.getInputStream().transferTo(s.getOutputStream()));
        closeables.add(server);
        return server;
    }

    /** A tunnel through {@code proxy} to {@code target}: the CONNECT answered 200, or failing. */
    private Socket tunnel(HttpProxyServer proxy, String target) throws IOException {
        Socket s = open(proxy.getListenAddress());
        closeables.add(s);
        assertEquals(200, status(connect(s, target)));
        return s;
    }

    /** Sends {@code text} into the tunnel, ends its output, and reads all that comes back. */
    private static String roundTrip(Socket tunnel, String text) throws IOException {
        tunnel.getOutputStream().write(text.getBytes(StandardCharsets.UTF_8));
        tunnel.getOutputStream().flush();
        tunnel.shutdownOutput();
        return new String(tunnel.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
    }

    /**
     * Sends {@code text} into the tunnel and reads its echo, leaving the tunnel open (a TLS
     * connection to an HTTP/1.1 proxy does not half-close).
     */
    private static String echoed(Socket tunnel, String text) throws IOException {
        byte[] bytes = text.getBytes(StandardCharsets.UTF_8);
        tunnel.getOutputStream().write(bytes);
        tunnel.getOutputStream().flush();
        return new String(tunnel.getInputStream().readNBytes(bytes.length), StandardCharsets.UTF_8);
    }

    /** Whether {@code record} is that of a request for {@code path}. */
    private static boolean requestFor(FlowRecord record, String path) {
        return record.request() != null && record.request().uri().contains(path);
    }

    /** The tunnel ends: an end of stream, or a reset, whichever the client sees first. */
    private static void assertTunnelEnds(Socket tunnel) {
        try {
            assertEquals(-1, tunnel.getInputStream().read());
        } catch (IOException reset) {
            // as good as an end
        }
    }

    // -------------------------------------------------------------------------------------------
    // Plain-HTTP requests and tunnels as streams
    // -------------------------------------------------------------------------------------------

    @Test
    void plainHttpRequestsAreStreamsOfOneConnection() {
        Received received = new Received();
        HttpProxyServer chained = h2cProxy(received);
        HttpProxyServer proxy = microProxy(h2c(chained));

        HttpResponse<String> response = get(client(proxy), url(origin, "/one?q=1"));
        assertEquals(200, response.statusCode());
        assertEquals("/one?q=1", echoedUri(response.body()));
        // The chained proxy got it over HTTP/2: its Via says so.
        assertEquals(List.of("1.1 micro", "2 chained"), echoedHeader(response.body(), "via"));
        response = send(client(proxy), HttpRequest.newBuilder(URI.create(url(origin, "/two")))
                .POST(HttpRequest.BodyPublishers.ofString("over h2c")).build());
        assertEquals(200, response.statusCode());
        assertEquals("over h2c", echoedBody(response.body()));

        // In absolute-form (:scheme http, :authority the server), as a proxy request, on one connection.
        assertEquals(List.of("GET " + url(origin, "/one?q=1"), "POST " + url(origin, "/two")), received.lines());
        assertEquals(Set.of("HTTP/2.0"), received.versions());
        assertEquals(1, received.connections().size());
        assertEquals(1, value(stats, cluster(chained) + ".upstream_cx_http2_total"));
        assertEquals(1, value(stats, cluster(chained) + ".upstream_cx_total"));
        awaitValue(stats, cluster(chained) + ".upstream_rq_2xx", 2);
        FlowRecord record = flows.await("the GET's record", r -> requestFor(r, "/one"));
        assertEquals(chained.getListenAddress().getHostString() + ":" + chained.getListenAddress().getPort(),
                record.upstreamCluster());
        assertEquals("HTTP/2", record.upstreamProtocol());
    }

    @Test
    void concurrentTunnelsAreStreamsOfOneConnection() throws Exception {
        Received received = new Received();
        HttpProxyServer chained = h2cProxy(received);
        HttpProxyServer proxy = microProxy(h2c(chained));
        TestSupport.RawServer echo = echoServer();

        List<Socket> tunnels = new ArrayList<>();
        for (int i = 0; i < 4; i++) tunnels.add(tunnel(proxy, "127.0.0.1:" + echo.port()));
        // All open at once: one connection carries the four streams.
        assertEquals(1, received.connections().size());
        assertEquals(Set.of("HTTP/2.0"), received.versions());
        assertEquals(4, received.lines().size());
        // Each tunnel's bytes, both ways; its end (END_STREAM) reaches the server, whose end comes back.
        byte[] large = H2TestOrigin.bytes(300_000, 7);
        String text = new String(large, StandardCharsets.ISO_8859_1);
        for (int i = 0; i < tunnels.size(); i++) {
            String sent = i == 0 ? text : "tunnel " + i;
            Socket t = tunnels.get(i);
            t.getOutputStream().write(sent.getBytes(StandardCharsets.ISO_8859_1));
            t.getOutputStream().flush();
            t.shutdownOutput();
            assertEquals(sent, new String(t.getInputStream().readAllBytes(), StandardCharsets.ISO_8859_1));
        }
        assertEquals(1, value(stats, cluster(chained) + ".upstream_cx_total"));
        FlowRecord record = flows.await(FlowRecord.Kind.TUNNEL);
        assertEquals("HTTP/2", record.upstreamProtocol());
    }

    /** A tunnel's bytes to the chained proxy are reported with no write lock held. */
    @Test
    void aTunnelsBytesAreReportedWithNoWriteLockHeld() throws Exception {
        List<String> underALock = new CopyOnWriteArrayList<>();
        java.util.concurrent.atomic.AtomicLong sent = new java.util.concurrent.atomic.AtomicLong();
        ActivityTracker checking = new ActivityTracker() {
            @Override
            public void bytesSentToServer(FullFlowContext flowContext, int numberOfBytes) {
                int held = org.microproxy.impl.Http2Probe.writeLocksHeld();
                if (held != 0) underALock.add("sent " + numberOfBytes + " under " + held);
                sent.addAndGet(numberOfBytes);
            }
        };
        HttpProxyServer chained = h2cProxy(new Received());
        HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap().withProxyAlias("micro")
                .withChainProxyManager(always(h2c(chained))).plusActivityTracker(checking));
        TestSupport.RawServer echo = echoServer();
        byte[] payload = H2TestOrigin.bytes(100_000, 5);
        Socket t = tunnel(proxy, "127.0.0.1:" + echo.port());
        t.getOutputStream().write(payload);
        t.getOutputStream().flush();
        t.shutdownOutput();
        assertArrayEquals(payload, t.getInputStream().readAllBytes());
        assertTrue(sent.get() > payload.length, "sent to the chained proxy");
        assertEquals(List.of(), underALock);
    }

    @Test
    void megabytesFlowBothWaysUnderFlowControl() throws Exception {
        HttpProxyServer chained = h2cProxy(new Received());
        HttpProxyServer proxy = microProxy(h2c(chained));
        TestSupport.RawServer echo = echoServer();

        // Larger than every window on the way: the stream's DATA waits for WINDOW_UPDATEs both ways.
        byte[] payload = H2TestOrigin.bytes(3_000_000, 11);
        Socket t = tunnel(proxy, "127.0.0.1:" + echo.port());
        CompletableFuture<byte[]> back = CompletableFuture.supplyAsync(() -> {
            try {
                return t.getInputStream().readAllBytes();
            } catch (IOException e) {
                throw new UncheckedIOException(e);
            }
        });
        t.getOutputStream().write(payload);
        t.getOutputStream().flush();
        t.shutdownOutput();
        assertArrayEquals(payload, back.get(30, TimeUnit.SECONDS));
    }

    @Test
    void aServerResetEndsItsTunnelOnly() throws Exception {
        HttpProxyServer chained = h2cProxy(new Received());
        HttpProxyServer proxy = microProxy(h2c(chained));
        TestSupport.RawServer echo = echoServer();
        TestSupport.RawServer resetting = TestSupport.rawServer(s -> {
            s.getInputStream().read();
            s.setSoLinger(true, 0); // close with RST
            s.close();
        });
        closeables.add(resetting);

        Socket survivor = tunnel(proxy, "127.0.0.1:" + echo.port());
        Socket doomed = tunnel(proxy, "127.0.0.1:" + resetting.port());
        doomed.getOutputStream().write('x');
        doomed.getOutputStream().flush();
        assertTunnelEnds(doomed);
        // The other stream of the connection is not affected.
        assertEquals("survived", roundTrip(survivor, "survived"));
        assertEquals(1, value(stats, cluster(chained) + ".upstream_cx_total"));
        assertEquals(1, value(stats, cluster(chained) + ".upstream_cx_active"));
    }

    @Test
    void theStreamLimitOpensAnotherConnection() throws Exception {
        Received received = new Received();
        HttpProxyServer chained = proxies.start(TestBootstrap.bootstrap().withProxyAlias("chained").withHttp2Cleartext(true)
                .withHttp2Options(Http2Options.builder().maxConcurrentStreams(2).build()).plusActivityTracker(received));
        HttpProxyServer proxy = microProxy(h2c(chained));
        TestSupport.RawServer echo = echoServer();

        List<Socket> tunnels = new ArrayList<>();
        for (int i = 0; i < 3; i++) tunnels.add(tunnel(proxy, "127.0.0.1:" + echo.port()));
        // Two streams fill the first connection; the third takes a second.
        assertEquals(2, received.connections().size());
        assertEquals(2, value(stats, cluster(chained) + ".upstream_cx_http2_total"));
        for (int i = 0; i < tunnels.size(); i++) assertEquals("t" + i, roundTrip(tunnels.get(i), "t" + i));
        // With the streams done, there is room again: a new tunnel takes one of the two connections.
        assertEquals("again", roundTrip(tunnel(proxy, "127.0.0.1:" + echo.port()), "again"));
        assertEquals(2, received.connections().size());
    }

    // -------------------------------------------------------------------------------------------
    // TLS through the tunnels: interception and origination
    // -------------------------------------------------------------------------------------------

    @Test
    void anInterceptedConnectRunsTlsInsideTheStream() {
        Received received = new Received();
        HttpProxyServer chained = h2cProxy(received);
        HttpProxyServer proxy = intercepting(h2c(chained));

        HttpResponse<String> response = get(client(proxy, proxyCa.clientContext()), url(secureOrigin, "/secret"));
        assertEquals(200, response.statusCode());
        assertEquals("/secret", echoedUri(response.body()));
        // The chained proxy saw only the tunnel, over HTTP/2.
        assertEquals(List.of("CONNECT " + target(secureOrigin)), received.lines());
        assertEquals(Set.of("HTTP/2.0"), received.versions());
        FlowRecord record = flows.await("the intercepted GET",
                r -> requestFor(r, "/secret"));
        assertEquals("HTTP/2", record.upstreamProtocol());
    }

    @Test
    void anHttpsUriIsFetchedOverTlsInsideTheStream() throws Exception {
        Received received = new Received();
        HttpProxyServer chained = h2cProxy(received);
        HttpProxyServer proxy = intercepting(h2c(chained));

        try (TlsOriginationTest.Http1 client = new TlsOriginationTest.Http1(proxy)) {
            TlsOriginationTest.Http1.Response r = client.send("GET", url(secureOrigin, "/originated"), null);
            assertEquals(200, r.status());
            assertEquals("/originated", echoedUri(r.body()));
            r = client.send("GET", url(secureOrigin, "/again"), null);
            assertEquals(200, r.status());
        }
        // A CONNECT the proxy made itself, on an HTTP/2 stream; the second request reused its tunnel.
        assertEquals(List.of("CONNECT " + target(secureOrigin)), received.lines());
        assertEquals(Set.of("HTTP/2.0"), received.versions());
    }

    @Test
    void http2ToTheServerRunsInsideTheStream() throws Exception {
        H2TestOrigin h2 = new H2TestOrigin(originCa.serverContext("localhost", "127.0.0.1"), Http2UpstreamTest::echo);
        closeables.add(h2);
        Received received = new Received();
        HttpProxyServer chained = h2cProxy(received);
        HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap().withProxyAlias("micro")
                .withChainProxyManager(always(h2c(chained))).withHttp2Upstream(true)
                .withManInTheMiddle(new CertificateAuthorityMitmManager(proxyCa, originCa.clientContext()))
                .withStats(stats));

        String authority = "localhost:" + h2.port();
        try (TlsOriginationTest.Http1 client = new TlsOriginationTest.Http1(proxy)) {
            for (String path : List.of("/one", "/two")) {
                TlsOriginationTest.Http1.Response r = client.send("GET", "https://" + authority + path, null);
                assertEquals(200, r.status());
                assertEquals(List.of(path), Http2UpstreamTest.lines(r.body(), ":path"));
            }
        }
        // HTTP/2 with the server, in TLS, in the DATA of one stream to the chained proxy.
        assertEquals(1, h2.accepts.get());
        assertEquals(List.of("CONNECT " + authority), received.lines());
        assertEquals(Set.of("HTTP/2.0"), received.versions());
        assertEquals(1, value(stats, cluster(chained) + ".upstream_cx_total"));
        assertEquals(1, value(stats, cluster(chained) + ".upstream_cx_http2_total"));
    }

    /**
     * HTTP/2 with the server inside a tunnel made on a connection to the chained proxy that was
     * made through another spelling of it ({@code localhost.} for {@code localhost}): the result
     * counts in the group of the request's routes, as the route it was taken for.
     */
    @Test
    void http2ToTheServerThroughAnotherSpellingOfTheProxyCountsInTheRoutesGroup() throws Exception {
        H2TestOrigin h2 = new H2TestOrigin(originCa.serverContext("localhost", "127.0.0.1"), Http2UpstreamTest::echo);
        closeables.add(h2);
        Received received = new Received();
        int port = h2cProxy(received).getListenAddress().getPort();
        byte[] loopback = {127, 0, 0, 1};
        ChainedProxy dotted = chained(new InetSocketAddress(java.net.InetAddress.getByAddress("localhost.", loopback), port),
                true, false, null, null);
        ChainedProxy plain = chained(new InetSocketAddress(java.net.InetAddress.getByAddress("localhost", loopback), port),
                true, false, null, null);
        List<ChainedProxy> routes = new ArrayList<>(List.of(plain));
        // (Never used: the first route answers.)
        for (int i = 1; i < 5; i++) routes.add(chained(new InetSocketAddress("127.0.0.1", i), true, false, null, null));
        java.util.concurrent.atomic.AtomicInteger asked = new java.util.concurrent.atomic.AtomicInteger();
        HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap().withProxyAlias("micro")
                .withChainProxyManager((request, queue, details) -> {
                    if (asked.getAndIncrement() == 0) {
                        queue.add(dotted);
                    } else {
                        queue.addAll(routes);
                    }
                })
                .withHttp2Upstream(true)
                .withManInTheMiddle(new CertificateAuthorityMitmManager(proxyCa, originCa.clientContext()))
                .withOutlierDetection(OutlierDetection.builder().build())
                .withStats(stats));

        try (TlsOriginationTest.Http1 client = new TlsOriginationTest.Http1(proxy)) {
            // The connection to the chained proxy is made through localhost.; then another server
            // name, so a new tunnel, on it, for the routes that give localhost.
            for (String authority : List.of("localhost:" + h2.port(), "127.0.0.1:" + h2.port())) {
                TlsOriginationTest.Http1.Response r = client.send("GET", "https://" + authority + "/", null);
                assertEquals(200, r.status());
            }
        }
        assertEquals(List.of("CONNECT localhost:" + h2.port(), "CONNECT 127.0.0.1:" + h2.port()), received.lines());
        assertEquals(1, received.connections().size(), "both tunnels on one connection to the chained proxy");
        assertEquals(2, h2.accepts.get());
        assertEquals(1, org.microproxy.impl.OutlierDetectionProbe.groupRequests(proxy, routes, plain),
                "counted as the route it was taken for");
    }

    @Test
    void aTlsChainedProxyChoosingH2CarriesStreams() throws Exception {
        Received received = new Received();
        HttpProxyServer chained = tlsProxy(received, true);
        HttpProxyServer proxy = microProxy(chained(chained.getListenAddress(), true, true, null, null));
        TestSupport.RawServer echo = echoServer();

        assertEquals(200, get(client(proxy), url(origin, "/tls")).statusCode());
        assertEquals("over tls", roundTrip(tunnel(proxy, "127.0.0.1:" + echo.port()), "over tls"));
        assertEquals(Set.of("HTTP/2.0"), received.versions());
        assertEquals(1, received.connections().size());
        assertEquals(1, value(stats, cluster(chained) + ".ssl.handshake"));
    }

    @Test
    void aTlsChainedProxyChoosingHttp1GetsHttp1() throws Exception {
        Received received = new Received();
        HttpProxyServer chained = tlsProxy(received, false);
        HttpProxyServer proxy = microProxy(chained(chained.getListenAddress(), true, true, null, null));
        TestSupport.RawServer echo = echoServer();

        assertEquals(200, get(client(proxy), url(origin, "/h1")).statusCode());
        Socket tunnel = tunnel(proxy, "127.0.0.1:" + echo.port());
        assertEquals("h1", echoed(tunnel, "h1"));
        tunnel.close();
        assertEquals(List.of("GET " + url(origin, "/h1"), "CONNECT 127.0.0.1:" + echo.port()), received.lines());
        assertEquals(Set.of("HTTP/1.1"), received.versions());
        assertEquals(0, value(stats, cluster(chained) + ".upstream_cx_http2_total"));
        assertEquals("HTTP/1.1", flows.await(FlowRecord.Kind.TUNNEL).upstreamProtocol());
    }

    @Test
    void withoutTheOptInTheProxyGetsHttp1() throws Exception {
        Received received = new Received();
        HttpProxyServer chained = h2cProxy(received);
        HttpProxyServer proxy = microProxy(chained(chained.getListenAddress(), false, false, null, null));
        TestSupport.RawServer echo = echoServer();

        HttpResponse<String> response = get(client(proxy), url(origin, "/off"));
        assertEquals(200, response.statusCode());
        assertEquals(List.of("1.1 micro", "1.1 chained"), echoedHeader(response.body(), "via"));
        assertEquals("off", roundTrip(tunnel(proxy, "127.0.0.1:" + echo.port()), "off"));
        assertEquals(Set.of("HTTP/1.1"), received.versions());
        assertEquals(0, value(stats, cluster(chained) + ".upstream_cx_http2_total"));
    }

    // -------------------------------------------------------------------------------------------
    // Credentials
    // -------------------------------------------------------------------------------------------

    @Test
    void eachStreamCarriesTheProxysCredentials() throws Exception {
        Received received = new Received();
        HttpProxyServer chained = proxies.start(TestBootstrap.bootstrap().withProxyAlias("chained").withHttp2Cleartext(true)
                .withProxyAuthenticator((u, p) -> u.equals("user") && p.equals("secret")).plusActivityTracker(received));
        HttpProxyServer proxy = microProxy(chained(chained.getListenAddress(), true, false, "user", "secret"));
        TestSupport.RawServer echo = echoServer();

        assertEquals(200, get(client(proxy), url(origin, "/auth")).statusCode());
        assertEquals("auth", roundTrip(tunnel(proxy, "127.0.0.1:" + echo.port()), "auth"));
        assertEquals(List.of(basic("user", "secret"), basic("user", "secret")),
                received.requests.stream().map(Received.Request::proxyAuthorization).toList());
        assertEquals(1, received.connections().size());
    }

    @Test
    void wrongCredentialsAre407ForRequestsAndBadGatewayForTunnels() throws Exception {
        Received received = new Received();
        HttpProxyServer chained = proxies.start(TestBootstrap.bootstrap().withProxyAlias("chained").withHttp2Cleartext(true)
                .withProxyAuthenticator((u, p) -> u.equals("user") && p.equals("secret")).plusActivityTracker(received));
        HttpProxyServer proxy = microProxy(chained(chained.getListenAddress(), true, false, "user", "wrong"));
        TestSupport.RawServer echo = echoServer();

        // As over HTTP/1.1: a request's 407 is relayed (its challenge is not the client's to answer),
        // a tunnel the proxy refused is a 502.
        HttpResponse<String> response = get(client(proxy), url(origin, "/denied"));
        assertEquals(407, response.statusCode());
        assertEquals(List.of(), response.headers().allValues("proxy-authenticate"));
        try (Socket s = open(proxy.getListenAddress())) {
            assertEquals(502, status(connect(s, "127.0.0.1:" + echo.port())));
        }
        // The stream's refusal is typed as an HTTP/1.1 proxy's is: its status, not only its message.
        FlowRecord tunnel = flows.await("the refused tunnel",
                r -> r.kind() == FlowRecord.Kind.TUNNEL && r.responseCode() == 502);
        ProxyFailure.ConnectFailed failure = (ProxyFailure.ConnectFailed) tunnel.failure().orElseThrow();
        assertEquals(ProxyFailure.ConnectFailed.Reason.CHAINED_PROXY_REFUSED, failure.reason());
        assertEquals(java.util.OptionalInt.of(407), failure.chainedProxyStatus());
        assertEquals("chained proxy refused CONNECT: 407 Proxy Authentication Required", failure.cause().getMessage());
    }

    // -------------------------------------------------------------------------------------------
    // Failover
    // -------------------------------------------------------------------------------------------

    /**
     * An h2c "proxy" that answers each HEADERS with GOAWAY (last stream 0, NO_ERROR): it processes
     * nothing. Counts the streams it was sent.
     */
    static final class GoingAwayProxy implements AutoCloseable {
        final AtomicInteger streams = new AtomicInteger();
        final AtomicInteger connections = new AtomicInteger();
        private final TestSupport.RawServer server;

        GoingAwayProxy() {
            this(null);
        }

        /** With {@code tls}, it speaks TLS (ALPN {@code h2}) with that server context. */
        GoingAwayProxy(SSLContext tls) {
            server = TestSupport.rawServer(raw -> {
                connections.incrementAndGet();
                java.net.Socket s = raw;
                if (tls != null) {
                    javax.net.ssl.SSLSocket secure = (javax.net.ssl.SSLSocket) tls.getSocketFactory()
                            .createSocket(raw, null, raw.getPort(), true);
                    secure.setUseClientMode(false);
                    javax.net.ssl.SSLParameters params = secure.getSSLParameters();
                    params.setApplicationProtocols(new String[] {"h2"});
                    secure.setSSLParameters(params);
                    secure.startHandshake();
                    s = secure;
                }
                DataInputStream in = new DataInputStream(s.getInputStream());
                OutputStream out = s.getOutputStream();
                in.readNBytes(24); // the client preface
                out.write(frame(4, 0, 0, new byte[0])); // SETTINGS
                out.flush();
                while (true) {
                    int length = (in.readUnsignedShort() << 8) | in.readUnsignedByte();
                    int type = in.readUnsignedByte();
                    int flags = in.readUnsignedByte();
                    in.readInt();
                    in.readNBytes(length);
                    if (type == 4 && (flags & 1) == 0) {
                        out.write(frame(4, 1, 0, new byte[0])); // SETTINGS ACK
                    } else if (type == 1) {
                        streams.incrementAndGet();
                        out.write(frame(7, 0, 0, ByteBuffer.allocate(8).putInt(0).putInt(0).array()));
                    }
                    out.flush();
                }
            });
        }

        private static byte[] frame(int type, int flags, int stream, byte[] payload) {
            return ByteBuffer.allocate(9 + payload.length).put((byte) (payload.length >>> 16))
                    .put((byte) (payload.length >>> 8)).put((byte) payload.length).put((byte) type).put((byte) flags)
                    .putInt(stream).put(payload).array();
        }

        InetSocketAddress address() {
            return server.address();
        }

        @Override
        public void close() throws IOException {
            server.close();
        }
    }

    @Test
    void streamsAProxyLeftUnprocessedFailOverToTheNextProxy() throws Exception {
        GoingAwayProxy goingAway = new GoingAwayProxy();
        closeables.add(goingAway);
        Received received = new Received();
        HttpProxyServer next = h2cProxy(received);
        HttpProxyServer proxy = microProxy(chained(goingAway.address(), true, false, null, null), h2c(next));
        TestSupport.RawServer echo = echoServer();

        // Each stream above GOAWAY's last stream id never started: sent again on a new
        // connection, then (after two) to the next proxy.
        assertEquals(200, get(client(proxy), url(origin, "/retried")).statusCode());
        assertEquals(2, goingAway.streams.get());
        assertEquals("retried", roundTrip(tunnel(proxy, "127.0.0.1:" + echo.port()), "retried"));
        assertEquals(4, goingAway.streams.get());
        assertEquals(4, goingAway.connections.get());
        assertEquals(List.of("GET " + url(origin, "/retried"), "CONNECT 127.0.0.1:" + echo.port()), received.lines());
        assertEquals(2, value(stats, cluster(goingAway.address()) + ".failover"));
    }

    /**
     * A proxy that left as many streams unprocessed as it may is reported (its {@code
     * connectionFailed}, the failure, outlier detection) once its last stream is closed: no
     * accessor of it is called while the stream holds its breaker slot.
     */
    @Test
    void anExhaustedProxyIsReportedOnceItsStreamIsClosed() throws Exception {
        GoingAwayProxy goingAway = new GoingAwayProxy();
        closeables.add(goingAway);
        InetSocketAddress at = goingAway.address();
        // (One connection at a time: the breaker is open while the stream holds its slot.)
        String cxOpen = cluster(at) + ".circuit_breakers.default.cx_open";
        List<Long> seen = new CopyOnWriteArrayList<>();
        ChainedProxy p = new ChainedProxyAdapter() {
            @Override
            public InetSocketAddress getChainedProxyAddress() {
                if (java.util.Arrays.stream(Thread.currentThread().getStackTrace())
                        .anyMatch(f -> f.getMethodName().equals("exhaustedNow"))) {
                    seen.add(value(stats, cxOpen));
                }
                return at;
            }

            @Override
            public boolean http2() {
                return true;
            }
        };
        Received received = new Received();
        HttpProxyServer next = h2cProxy(received);
        HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap().withProxyAlias("micro")
                .withChainProxyManager(always(p, h2c(next)))
                .withCircuitBreakers(CircuitBreakers.unlimited().forChainedProxy(at.getHostString() + ":" + at.getPort(),
                        new CircuitBreakers.Thresholds(1, 1024, 1024, 3)))
                .withStats(stats).plusActivityTracker(flows));

        assertEquals(200, get(client(proxy), url(origin, "/retried")).statusCode());
        assertEquals(2, goingAway.streams.get());
        assertTrue(!seen.isEmpty(), "the exhausted proxy was reported");
        assertTrue(seen.stream().allMatch(open -> open == 0), "asked while its stream held a slot: " + seen);
    }

    /** So it is for a manager that gives new objects for the same proxies at each call. */
    @Test
    void streamsLeftUnprocessedFailOverWithFreshProxyObjects() throws Exception {
        GoingAwayProxy goingAway = new GoingAwayProxy();
        closeables.add(goingAway);
        Received received = new Received();
        HttpProxyServer next = h2cProxy(received);
        HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap().withProxyAlias("micro")
                .withChainProxyManager((request, queue, details) -> {
                    queue.add(chained(goingAway.address(), true, false, null, null));
                    queue.add(h2c(next));
                }).withStats(stats).plusActivityTracker(flows));
        assertEquals(200, get(client(proxy), url(origin, "/retried")).statusCode());
        assertEquals(2, goingAway.streams.get());
        assertEquals(List.of("GET " + url(origin, "/retried")), received.lines());
    }

    /**
     * Two proxies by different names at one address are two routes: each may leave its own streams
     * unprocessed before the next is tried.
     */
    @Test
    void unprocessedStreamsAreCountedByTheNameAProxyWasGiven() throws Exception {
        GoingAwayProxy goingAway = new GoingAwayProxy();
        closeables.add(goingAway);
        Received received = new Received();
        HttpProxyServer next = h2cProxy(received);
        int port = goingAway.address().getPort();
        java.net.InetAddress loopback = java.net.InetAddress.getByAddress("localhost", new byte[] {127, 0, 0, 1});
        HttpProxyServer proxy = microProxy(chained(new InetSocketAddress(loopback, port), true, false, null, null),
                chained(new InetSocketAddress(java.net.InetAddress.getByAddress(new byte[] {127, 0, 0, 1}), port),
                        true, false, null, null),
                h2c(next));
        TestSupport.RawServer echo = echoServer();
        assertEquals("retried", roundTrip(tunnel(proxy, "127.0.0.1:" + echo.port()), "retried"));
        assertEquals(4, goingAway.streams.get(), "two by each name");
        assertEquals(List.of("CONNECT 127.0.0.1:" + echo.port()), received.lines());
    }

    /**
     * A proxy whose manager gives a new TLS context at each call is one route while a tunnel is
     * tried on it: after it left its streams unprocessed, the next is tried.
     */
    @Test
    void aProxyWithANewTlsContextAtEachCallIsFailedOverAfterItsUnprocessedStreams() throws Exception {
        GoingAwayProxy goingAway = new GoingAwayProxy(proxyCa.serverContext("127.0.0.1", "localhost"));
        closeables.add(goingAway);
        Received received = new Received();
        HttpProxyServer next = h2cProxy(received);
        ChainedProxy once = chained(goingAway.address(), true, true, null, null);
        ChainedProxy fresh = new ChainedProxyAdapter() {
            @Override
            public InetSocketAddress getChainedProxyAddress() {
                return once.getChainedProxyAddress();
            }

            @Override
            public boolean http2() {
                return true;
            }

            @Override
            public boolean requiresEncryption() {
                return true;
            }

            @Override
            public SSLContext getSslContext() {
                return proxyCa.clientContext();
            }
        };
        HttpProxyServer proxy = microProxy(fresh, h2c(next));
        TestSupport.RawServer echo = echoServer();
        assertEquals("retried", roundTrip(tunnel(proxy, "127.0.0.1:" + echo.port()), "retried"));
        assertEquals(2, goingAway.streams.get());
        assertEquals(List.of("CONNECT 127.0.0.1:" + echo.port()), received.lines());
    }

    /** So is it for a plain request, which connects to the proxy anew at each resend. */
    @Test
    void aPlainRequestThroughAProxyWithANewTlsContextAtEachCallIsFailedOver() throws Exception {
        GoingAwayProxy goingAway = new GoingAwayProxy(proxyCa.serverContext("127.0.0.1", "localhost"));
        closeables.add(goingAway);
        Received received = new Received();
        HttpProxyServer next = h2cProxy(received);
        ChainedProxy once = chained(goingAway.address(), true, true, null, null);
        ChainedProxy fresh = new ChainedProxyAdapter() {
            @Override
            public InetSocketAddress getChainedProxyAddress() {
                return once.getChainedProxyAddress();
            }

            @Override
            public boolean http2() {
                return true;
            }

            @Override
            public boolean requiresEncryption() {
                return true;
            }

            @Override
            public SSLContext getSslContext() {
                return proxyCa.clientContext();
            }
        };
        HttpProxyServer proxy = microProxy(fresh, h2c(next));
        assertEquals(200, get(client(proxy), url(origin, "/fresh")).statusCode());
        assertEquals(2, goingAway.streams.get());
        assertEquals(List.of("GET " + url(origin, "/fresh")), received.lines());
    }

    /**
     * Two proxies by one name and port, resolved to two addresses, are two: the one at the second
     * address is tried after the first left its streams unprocessed.
     */
    @Test
    void oneNameResolvedToTwoAddressesIsTwoProxies() throws Exception {
        GoingAwayProxy goingAway = new GoingAwayProxy();
        closeables.add(goingAway);
        Received received = new Received();
        HttpProxyServer next = h2cProxy(received);
        int port = goingAway.address().getPort();
        java.net.InetAddress second = java.net.InetAddress.getByAddress("proxy.test", new byte[] {127, 0, 0, 2});
        assumeLoopback(second);
        // The second address relays to a working proxy.
        java.net.ServerSocket relay = new java.net.ServerSocket(port, 50, second);
        closeables.add(relay);
        Thread.ofVirtual().start(() -> {
            try {
                while (true) {
                    Socket in = relay.accept();
                    Socket out = new Socket(next.getListenAddress().getAddress(), next.getListenAddress().getPort());
                    closeables.add(in);
                    closeables.add(out);
                    Thread.ofVirtual().start(() -> pump(in, out));
                    Thread.ofVirtual().start(() -> pump(out, in));
                }
            } catch (IOException closed) {
                // the test ended
            }
        });
        java.net.InetAddress first = java.net.InetAddress.getByAddress("proxy.test", new byte[] {127, 0, 0, 1});
        HttpProxyServer proxy = microProxy(chained(new InetSocketAddress(first, port), true, false, null, null),
                chained(new InetSocketAddress(second, port), true, false, null, null));
        assertEquals(200, get(client(proxy), url(origin, "/second")).statusCode());
        assertEquals(2, goingAway.streams.get());
        assertEquals(List.of("GET " + url(origin, "/second")), received.lines());
    }

    /**
     * Skips the test where the loopback interface lacks {@code address}: Linux's has all of 127/8,
     * macOS's lo0 has 127.0.0.1 alone unless aliased ({@code sudo ifconfig lo0 alias 127.0.0.2 up}).
     */
    private static void assumeLoopback(java.net.InetAddress address) throws IOException {
        try (java.net.DatagramSocket s = new java.net.DatagramSocket(0, address)) {
            // it can be bound
        } catch (java.net.BindException e) {
            org.junit.jupiter.api.Assumptions.abort("the loopback interface has no " + address.getHostAddress());
        }
    }

    /** Relays what connects to {@code address}:{@code port} to {@code to}. */
    private void relay(java.net.InetAddress address, int port, InetSocketAddress to) throws IOException {
        java.net.ServerSocket relay = new java.net.ServerSocket(port, 50, address);
        closeables.add(relay);
        Thread.ofVirtual().start(() -> {
            try {
                while (true) {
                    Socket in = relay.accept();
                    Socket out = new Socket(to.getAddress(), to.getPort());
                    closeables.add(in);
                    closeables.add(out);
                    Thread.ofVirtual().start(() -> pump(in, out));
                    Thread.ofVirtual().start(() -> pump(out, in));
                }
            } catch (IOException closed) {
                // the test ended
            }
        });
    }

    /**
     * Two candidates alike but for their TLS contexts are two proxies: the second is tried after
     * the first left its streams unprocessed.
     */
    @Test
    void twoProxiesAlikeButForTheirTlsContextsAreTwo() throws Exception {
        GoingAwayProxy goingAway = new GoingAwayProxy(proxyCa.serverContext("127.0.0.1", "localhost"));
        closeables.add(goingAway);
        Received received = new Received();
        HttpProxyServer next = h2cProxy(received);
        // (A context each.)
        HttpProxyServer proxy = microProxy(chained(goingAway.address(), true, true, null, null),
                chained(goingAway.address(), true, true, null, null), h2c(next));
        assertEquals(200, get(client(proxy), url(origin, "/second")).statusCode());
        assertEquals(4, goingAway.streams.get());
        assertEquals(List.of("GET " + url(origin, "/second")), received.lines());
    }

    /** So it is for a tunnel (a {@code CONNECT}), which asks for its route once. */
    @Test
    void aTunnelThroughTwoProxiesAlikeButForTheirTlsContextsTriesEach() throws Exception {
        GoingAwayProxy goingAway = new GoingAwayProxy(proxyCa.serverContext("127.0.0.1", "localhost"));
        closeables.add(goingAway);
        Received received = new Received();
        HttpProxyServer next = h2cProxy(received);
        // (A context each.)
        HttpProxyServer proxy = microProxy(chained(goingAway.address(), true, true, null, null),
                chained(goingAway.address(), true, true, null, null), h2c(next));
        TestSupport.RawServer echo = echoServer();
        assertEquals("third", roundTrip(tunnel(proxy, "127.0.0.1:" + echo.port()), "third"));
        assertEquals(4, goingAway.streams.get(), "two by each");
        assertEquals(List.of("CONNECT 127.0.0.1:" + echo.port()), received.lines());
    }

    /**
     * So it is for a manager that gives new objects at each call: two candidates alike but for
     * their TLS contexts are told apart by their order among those alike.
     */
    @Test
    void twoProxiesAlikeButForTheirTlsContextsAreTwoWithFreshObjectsAtEachCall() throws Exception {
        GoingAwayProxy goingAway = new GoingAwayProxy(proxyCa.serverContext("127.0.0.1", "localhost"));
        closeables.add(goingAway);
        Received received = new Received();
        HttpProxyServer next = h2cProxy(received);
        HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap().withProxyAlias("micro")
                .withChainProxyManager((request, queue, details) -> {
                    queue.add(chained(goingAway.address(), true, true, null, null));
                    queue.add(chained(goingAway.address(), true, true, null, null));
                    queue.add(h2c(next));
                }).withStats(stats).plusActivityTracker(flows));
        assertEquals(200, get(client(proxy), url(origin, "/third")).statusCode());
        assertEquals(4, goingAway.streams.get(), "two by each");
        assertEquals(List.of("GET " + url(origin, "/third")), received.lines());
    }

    /**
     * A proxy that left as many streams unprocessed as it may is taken out of the route before the
     * rest is judged: what remains, ejected by outlier detection, is no healthy upstream (503), not
     * the exhausted proxy's failure.
     */
    @Test
    void anExhaustedProxyIsTakenOutOfTheRouteBeforeItsHealthIsJudged() throws Exception {
        GoingAwayProxy goingAway = new GoingAwayProxy();
        closeables.add(goingAway);
        FailingProxy viaB = FailingProxy.socks("B");
        closeables.add(viaB);
        viaB.state = FailingProxy.State.REFUSES;
        ChainedProxy viaA = chained(goingAway.address(), true, false, null, null);
        java.util.concurrent.atomic.AtomicBoolean both = new java.util.concurrent.atomic.AtomicBoolean();
        RecordingFilters filters = new RecordingFilters();
        HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap().withProxyAlias("micro")
                .withChainProxyManager((request, queue, details) -> {
                    if (both.get()) queue.add(viaA);
                    queue.add(viaB);
                })
                .withOutlierDetection(OutlierDetection.builder().maxEjectionPercent(100).build())
                .withFiltersSource(RecordingFilters.sourceOf(filters))
                .withStats(stats).plusActivityTracker(flows));
        String target = url(origin, "/x");
        var client = client(proxy);
        for (int i = 0; i < 5; i++) assertEquals(502, get(client, target).statusCode());
        assertTrue(org.microproxy.impl.OutlierDetectionProbe.ejected(proxy, viaB,
                "127.0.0.1:" + origin.getAddress().getPort()), "B ejected");
        both.set(true);
        filters.events.clear();
        assertEquals(503, get(client(proxy), target).statusCode());
        assertEquals(2, goingAway.streams.get());
        // (The exhausted proxy's failure is the exchange's connection failure: no candidate took over.)
        assertEquals(1, filters.events.stream().filter("proxyToServerConnectionFailed"::equals).count(),
                filters.events.toString());
    }

    /** An h2c chained proxy at {@code address} that records its name in {@code failed} when reported failed. */
    private static ChainedProxy recordingFailures(InetSocketAddress address, String name, List<String> failed) {
        return new ChainedProxyAdapter() {
            @Override
            public InetSocketAddress getChainedProxyAddress() {
                return address;
            }

            @Override
            public boolean http2() {
                return true;
            }

            @Override
            public void connectionFailed(Throwable cause) {
                failed.add(name);
            }

            @Override
            public String toString() {
                return name;
            }
        };
    }

    /**
     * A proxy the manager offers twice in one route is one proxy: its streams left unprocessed
     * are counted once, it is reported failed once, and the next proxy takes over.
     */
    @Test
    void aProxyOfferedTwiceInARouteIsCountedOnce() throws Exception {
        GoingAwayProxy goingAway = new GoingAwayProxy();
        closeables.add(goingAway);
        Received received = new Received();
        HttpProxyServer next = h2cProxy(received);
        List<String> failed = new CopyOnWriteArrayList<>();
        ChainedProxy p = recordingFailures(goingAway.address(), "P", failed);
        ChainedProxy q = recordingFailures(next.getListenAddress(), "Q", failed);
        HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap().withProxyAlias("micro")
                .withChainProxyManager((request, queue, details) -> {
                    queue.add(p);
                    queue.add(p);
                    queue.add(q);
                }).withStats(stats).plusActivityTracker(flows));
        assertEquals(200, get(client(proxy), url(origin, "/twice")).statusCode());
        assertEquals(2, goingAway.streams.get());
        assertEquals(List.of("P"), failed);
    }

    /**
     * A route of an exhausted proxy, one whose name does not resolve, then the exhausted one again:
     * the name that does not resolve starts no connection, so the exchange's connection failed once.
     */
    @Test
    void aProxyThatDoesNotResolveStartsNoAttemptOfItsOwn() throws Exception {
        GoingAwayProxy goingAway = new GoingAwayProxy();
        closeables.add(goingAway);
        ChainedProxy a = chained(goingAway.address(), true, false, null, null);
        ChainedProxy b = chained(InetSocketAddress.createUnresolved("b.test", 3128), true, false, null, null);
        RecordingFilters filters = new RecordingFilters();
        HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap().withProxyAlias("micro")
                .withServerResolver((host, port) -> {
                    if (host.equals("b.test")) throw new java.net.UnknownHostException(host);
                    return new InetSocketAddress(java.net.InetAddress.getByName(host), port);
                })
                .withChainProxyManager((request, queue, details) -> {
                    queue.add(a);
                    queue.add(b);
                    queue.add(a);
                })
                .withRetryPolicy(RetryPolicy.builder().retryOn(RetryPolicy.RetryOn.CONNECT_FAILURE).numRetries(2)
                        .backoff(RetryBackoff.none()).build())
                .withFiltersSource(RecordingFilters.sourceOf(filters))
                .withStats(stats).plusActivityTracker(flows));
        // (An absolute-form https request: its CONNECT streams go through the candidates in turn.)
        String target = "127.0.0.1:" + origin.getAddress().getPort();
        try (java.net.Socket s = new java.net.Socket(proxy.getListenAddress().getAddress(),
                proxy.getListenAddress().getPort())) {
            int status = RawProxyClient.exchange(s, "GET https://" + target + "/ HTTP/1.1\r\nHost: " + target
                    + "\r\n\r\n").status();
            assertTrue(status >= 500, "status " + status);
        }
        assertEquals(2, filters.events.stream().filter("proxyToServerConnectionStarted"::equals).count(),
                filters.events.toString());
        assertEquals(1, filters.events.stream().filter("proxyToServerConnectionFailed"::equals).count(),
                filters.events.toString());
    }

    /**
     * A request to a closed port, retried on connect failures: each attempt that dials is told to
     * filters as started and as failed.
     */
    @Test
    void eachDialOfARetriedRequestFailsToConnectOnItsOwn() throws Exception {
        Socket refusing = TestSupport.refusingPort();
        closeables.add(refusing);
        RecordingFilters filters = new RecordingFilters();
        HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap()
                .withRetryPolicy(RetryPolicy.builder().retryOn(RetryPolicy.RetryOn.CONNECT_FAILURE).numRetries(3)
                        .backoff(RetryBackoff.none()).build())
                .withFiltersSource(RecordingFilters.sourceOf(filters))
                .withStats(stats).plusActivityTracker(flows));
        assertTrue(get(client(proxy), "http://127.0.0.1:" + refusing.getLocalPort() + "/").statusCode() >= 500);
        assertEquals(4, filters.events.stream().filter("proxyToServerConnectionStarted"::equals).count(),
                filters.events.toString());
        assertEquals(4, filters.events.stream().filter("proxyToServerConnectionFailed"::equals).count(),
                filters.events.toString());
    }

    /**
     * An absolute-form https request whose HTTP/2 proxy refuses its CONNECT streams until none is
     * left, retried on connect failures: its connection failed once, though a retry found no proxy.
     */
    @Test
    void anHttpsRequestWhoseProxyIsExhaustedFailsToConnectOnce() throws Exception {
        GoingAwayProxy goingAway = new GoingAwayProxy();
        closeables.add(goingAway);
        RecordingFilters filters = new RecordingFilters();
        HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap().withProxyAlias("micro")
                .withChainProxyManager(always(chained(goingAway.address(), true, false, null, null)))
                .withRetryPolicy(RetryPolicy.builder().retryOn(RetryPolicy.RetryOn.CONNECT_FAILURE).numRetries(3)
                        .backoff(RetryBackoff.none()).build())
                .withFiltersSource(RecordingFilters.sourceOf(filters))
                .withStats(stats).plusActivityTracker(flows));
        String target = "127.0.0.1:" + origin.getAddress().getPort();
        try (java.net.Socket s = new java.net.Socket(proxy.getListenAddress().getAddress(),
                proxy.getListenAddress().getPort())) {
            int status = RawProxyClient.exchange(s, "GET https://" + target + "/ HTTP/1.1\r\nHost: " + target
                    + "\r\n\r\n").status();
            assertTrue(status >= 500, "status " + status);
        }
        assertEquals(1, filters.events.stream().filter("proxyToServerConnectionFailed"::equals).count(),
                filters.events.toString());
    }

    /**
     * Proxies that left their streams unprocessed, retried by the retry policy once none is left:
     * the exchange's connection failed once, not at each retry.
     */
    @Test
    void anExchangeWhoseProxiesAreAllExhaustedFailsToConnectOnce() throws Exception {
        GoingAwayProxy a = new GoingAwayProxy();
        GoingAwayProxy b = new GoingAwayProxy();
        closeables.add(a);
        closeables.add(b);
        RecordingFilters filters = new RecordingFilters();
        HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap().withProxyAlias("micro")
                .withChainProxyManager(always(chained(a.address(), true, false, null, null),
                        chained(b.address(), true, false, null, null)))
                .withRetryPolicy(RetryPolicy.builder().retryOn(RetryPolicy.RetryOn.RESET).numRetries(3)
                        .backoff(RetryBackoff.none()).build())
                .withFiltersSource(RecordingFilters.sourceOf(filters))
                .withStats(stats).plusActivityTracker(flows));
        assertTrue(get(client(proxy), url(origin, "/none")).statusCode() >= 500);
        assertEquals(1, filters.events.stream().filter("proxyToServerConnectionFailed"::equals).count(),
                filters.events.toString());
    }

    /**
     * Proxies alike that the manager drops, replaces and offers again keep keys of their own: C,
     * given A's key while A was away, is told apart from A when both are offered.
     */
    @Test
    void proxiesAlikeDroppedReplacedAndOfferedAgainKeepKeysOfTheirOwn() throws Exception {
        GoingAwayProxy goingAwayA = new GoingAwayProxy();
        GoingAwayProxy goingAwayB = new GoingAwayProxy();
        closeables.add(goingAwayA);
        closeables.add(goingAwayB);
        Received received = new Received();
        HttpProxyServer next = h2cProxy(received);
        int port = goingAwayA.address().getPort();
        java.net.InetAddress second = java.net.InetAddress.getByAddress("proxy.test", new byte[] {127, 0, 0, 2});
        java.net.InetAddress third = java.net.InetAddress.getByAddress("proxy.test", new byte[] {127, 0, 0, 3});
        assumeLoopback(second);
        assumeLoopback(third);
        relay(second, port, goingAwayB.address());
        relay(third, port, next.getListenAddress());
        List<String> failed = new CopyOnWriteArrayList<>();
        ChainedProxy a = recordingFailures(new InetSocketAddress(
                java.net.InetAddress.getByAddress("proxy.test", new byte[] {127, 0, 0, 1}), port), "A", failed);
        ChainedProxy b = recordingFailures(new InetSocketAddress(second, port), "B", failed);
        ChainedProxy c = recordingFailures(new InetSocketAddress(third, port), "C", failed);
        HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap().withProxyAlias("micro")
                .withChainProxyManager((request, queue, details) -> {
                    // [A, B] first; then B and C in A's place; then A again, with C.
                    if (goingAwayA.streams.get() == 0) {
                        queue.add(a);
                        queue.add(b);
                    } else if (goingAwayB.streams.get() == 0) {
                        queue.add(b);
                        queue.add(c);
                    } else {
                        queue.add(a);
                        queue.add(c);
                    }
                }).withStats(stats).plusActivityTracker(flows));
        assertEquals(200, get(client(proxy), url(origin, "/again")).statusCode());
        assertEquals(2, goingAwayA.streams.get());
        assertEquals(1, goingAwayB.streams.get());
        assertEquals(List.of("GET " + url(origin, "/again")), received.lines());
        assertEquals(List.of("A"), failed);
    }

    /**
     * Two proxies alike (one name at two addresses) keep what tells them apart when the manager
     * reorders them: B, offered first once A left its streams unprocessed, is not taken for A.
     */
    @Test
    void proxiesAlikeKeepTheirCountsWhenTheManagerReordersThem() throws Exception {
        GoingAwayProxy goingAway = new GoingAwayProxy();
        closeables.add(goingAway);
        Received received = new Received();
        HttpProxyServer next = h2cProxy(received);
        int port = goingAway.address().getPort();
        java.net.InetAddress second = java.net.InetAddress.getByAddress("proxy.test", new byte[] {127, 0, 0, 2});
        assumeLoopback(second);
        relay(second, port, next.getListenAddress());
        List<String> failed = new CopyOnWriteArrayList<>();
        ChainedProxy a = recordingFailures(new InetSocketAddress(
                java.net.InetAddress.getByAddress("proxy.test", new byte[] {127, 0, 0, 1}), port), "A", failed);
        ChainedProxy b = recordingFailures(new InetSocketAddress(second, port), "B", failed);
        HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap().withProxyAlias("micro")
                .withChainProxyManager((request, queue, details) -> {
                    boolean reordered = goingAway.streams.get() >= 2;
                    queue.add(reordered ? b : a);
                    queue.add(reordered ? a : b);
                }).withStats(stats).plusActivityTracker(flows));
        assertEquals(200, get(client(proxy), url(origin, "/reordered")).statusCode());
        assertEquals(2, goingAway.streams.get());
        assertEquals(List.of("GET " + url(origin, "/reordered")), received.lines());
        assertEquals(List.of("A"), failed);
    }

    /** A proxy the manager drops once it is reported failed leaves its count to itself: the one alike after it is tried. */
    @Test
    void aProxyAlikeIsNotTakenForOneTheManagerDropped() throws Exception {
        GoingAwayProxy goingAway = new GoingAwayProxy();
        closeables.add(goingAway);
        Received received = new Received();
        HttpProxyServer next = h2cProxy(received);
        int port = goingAway.address().getPort();
        java.net.InetAddress second = java.net.InetAddress.getByAddress("proxy.test", new byte[] {127, 0, 0, 2});
        assumeLoopback(second);
        relay(second, port, next.getListenAddress());
        List<String> failed = new CopyOnWriteArrayList<>();
        ChainedProxy a1 = recordingFailures(new InetSocketAddress(
                java.net.InetAddress.getByAddress("proxy.test", new byte[] {127, 0, 0, 1}), port), "A1", failed);
        ChainedProxy a2 = recordingFailures(new InetSocketAddress(second, port), "A2", failed);
        HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap().withProxyAlias("micro")
                .withChainProxyManager((request, queue, details) -> {
                    if (failed.isEmpty()) queue.add(a1);
                    queue.add(a2);
                }).withStats(stats).plusActivityTracker(flows));
        assertEquals(200, get(client(proxy), url(origin, "/dropped")).statusCode());
        assertEquals(2, goingAway.streams.get());
        assertEquals(List.of("GET " + url(origin, "/dropped")), received.lines());
        assertEquals(List.of("A1"), failed);
    }

    /** A proxy that left as many streams unprocessed as it may is reported failed, though no longer offered. */
    @Test
    void anExhaustedProxyTheManagerNoLongerOffersIsReportedFailed() throws Exception {
        GoingAwayProxy goingAway = new GoingAwayProxy();
        closeables.add(goingAway);
        Received received = new Received();
        HttpProxyServer next = h2cProxy(received);
        List<String> failed = new CopyOnWriteArrayList<>();
        ChainedProxy a = recordingFailures(goingAway.address(), "A", failed);
        ChainedProxy b = recordingFailures(next.getListenAddress(), "B", failed);
        HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap().withProxyAlias("micro")
                .withChainProxyManager((request, queue, details) -> {
                    if (goingAway.streams.get() < 2) queue.add(a);
                    queue.add(b);
                }).withStats(stats).plusActivityTracker(flows));
        assertEquals(200, get(client(proxy), url(origin, "/gone")).statusCode());
        assertEquals(2, goingAway.streams.get());
        assertEquals(List.of("A"), failed);
        assertEquals(1, value(stats, cluster(goingAway.address()) + ".failover"));
    }

    /**
     * A pooled connection that takes over from a proxy that left its streams unprocessed is a
     * failover, as a new connection would be.
     */
    @org.junit.jupiter.params.ParameterizedTest
    @org.junit.jupiter.params.provider.ValueSource(booleans = {false, true})
    void aPooledConnectionTakingOverFromAnExhaustedProxyIsAFailover(boolean sharedPool) throws Exception {
        GoingAwayProxy goingAway = new GoingAwayProxy();
        closeables.add(goingAway);
        HttpProxyServer b = proxies.start(TestBootstrap.bootstrap().withProxyAlias("chained"));
        ChainedProxy viaA = chained(goingAway.address(), true, false, null, null);
        ChainedProxy viaB = ChainTestSupport.http(b.getListenAddress());
        java.util.concurrent.atomic.AtomicBoolean both = new java.util.concurrent.atomic.AtomicBoolean();
        HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap().withProxyAlias("micro")
                .withSharedServerConnectionPool(sharedPool)
                .withChainProxyManager((request, queue, details) -> {
                    if (both.get()) queue.add(viaA);
                    queue.add(viaB);
                }).withStats(stats).plusActivityTracker(flows));
        assertEquals(200, get(client(proxy), url(origin, "/pooled")).statusCode());
        if (sharedPool) {
            TestSupport.eventually("B's connection pooled",
                    () -> proxy.getServerConnectionPoolMetrics().idleConnections() == 1);
        }
        both.set(true);
        assertEquals(200, get(client(proxy), url(origin, "/taken")).statusCode());
        assertEquals(2, goingAway.streams.get());
        assertEquals(1, value(stats, cluster(goingAway.address()) + ".failover"));
    }

    /**
     * One candidate whose name resolves to another address at each call is one proxy: once it left
     * its streams unprocessed, the next candidate is tried.
     */
    @Test
    void aNameResolvedAnewAtEachCallIsOneProxy() throws Exception {
        GoingAwayProxy goingAway = new GoingAwayProxy();
        closeables.add(goingAway);
        Received received = new Received();
        HttpProxyServer next = h2cProxy(received);
        int port = goingAway.address().getPort();
        List<java.net.InetAddress> addresses = new ArrayList<>();
        for (int last = 1; last <= 3; last++) {
            java.net.InetAddress a = java.net.InetAddress.getByAddress("proxy.test", new byte[] {127, 0, 0, (byte) last});
            if (last > 1) {
                assumeLoopback(a);
                relay(a, port, goingAway.address());
            }
            addresses.add(a);
        }
        AtomicInteger calls = new AtomicInteger();
        ChainedProxy rotating = new ChainedProxyAdapter() {
            @Override
            public InetSocketAddress getChainedProxyAddress() {
                return new InetSocketAddress(addresses.get(calls.getAndIncrement() % addresses.size()), port);
            }

            @Override
            public boolean http2() {
                return true;
            }
        };
        HttpProxyServer proxy = microProxy(rotating, h2c(next));
        assertEquals(200, get(client(proxy), url(origin, "/next")).statusCode());
        assertEquals(2, goingAway.streams.get());
        assertEquals(List.of("GET " + url(origin, "/next")), received.lines());
    }

    /**
     * A chained proxy that left its streams unprocessed is reported failed once for the exchange,
     * however many times its route is asked again.
     */
    @Test
    void aProxyOutOfUnprocessedStreamsIsReportedFailedOnce() throws Exception {
        GoingAwayProxy first = new GoingAwayProxy();
        GoingAwayProxy second = new GoingAwayProxy();
        closeables.add(first);
        closeables.add(second);
        Received received = new Received();
        HttpProxyServer next = h2cProxy(received);
        List<String> failed = new java.util.concurrent.CopyOnWriteArrayList<>();
        ChainedProxy a = reporting("a", first.address(), failed);
        ChainedProxy b = reporting("b", second.address(), failed);
        HttpProxyServer proxy = microProxy(a, b, h2c(next));
        assertEquals(200, get(client(proxy), url(origin, "/third")).statusCode());
        assertEquals(List.of("a", "b"), failed);
    }

    /** An h2c chained proxy at {@code address} that adds {@code name} to {@code failed} when its connection fails. */
    private static ChainedProxy reporting(String name, InetSocketAddress address, List<String> failed) {
        return new ChainedProxyAdapter() {
            @Override
            public InetSocketAddress getChainedProxyAddress() {
                return address;
            }

            @Override
            public boolean http2() {
                return true;
            }

            @Override
            public void connectionFailed(Throwable cause) {
                failed.add(name);
            }
        };
    }

    private static void pump(Socket from, Socket to) {
        try {
            from.getInputStream().transferTo(to.getOutputStream());
            to.shutdownOutput();
        } catch (IOException closed) {
            // either side closed
        }
    }

    /**
     * Requests left unprocessed by two proxies still reach the third: the failovers between chained
     * proxies are not the few retries a stale connection gets.
     */
    @Test
    void aRequestLeftUnprocessedByTwoProxiesReachesTheThird() throws Exception {
        GoingAwayProxy first = new GoingAwayProxy();
        GoingAwayProxy second = new GoingAwayProxy();
        closeables.add(first);
        closeables.add(second);
        Received received = new Received();
        HttpProxyServer next = h2cProxy(received);
        HttpProxyServer proxy = microProxy(chained(first.address(), true, false, null, null),
                chained(second.address(), true, false, null, null), h2c(next));
        assertEquals(200, get(client(proxy), url(origin, "/third")).statusCode());
        assertEquals(2, first.streams.get());
        assertEquals(2, second.streams.get());
        assertEquals(List.of("GET " + url(origin, "/third")), received.lines());
    }

    /**
     * A request that fails over from a proxy with credentials, which left its stream unprocessed, to
     * one without, carries none to it.
     */
    @Test
    void aRequestFailedOverFromAProxyWithCredentialsCarriesNoneToTheNext() throws Exception {
        GoingAwayProxy goingAway = new GoingAwayProxy();
        closeables.add(goingAway);
        Received received = new Received();
        HttpProxyServer next = h2cProxy(received);
        HttpProxyServer proxy = microProxy(chained(goingAway.address(), true, false, "user", "secret"), h2c(next));
        assertEquals(200, get(client(proxy), url(origin, "/retried")).statusCode());
        assertEquals(2, goingAway.streams.get());
        assertEquals(1, received.requests.size());
        assertEquals(null, received.requests.getFirst().proxyAuthorization());
    }

    /** A stream taken on a chained proxy's connection goes back when a hook throws before it is used. */
    @Test
    void aStreamIsNotLeftWhenAHookThrows() throws Exception {
        H2TestOrigin.Options options = new H2TestOrigin.Options();
        options.cleartext = true;
        options.maxConcurrentStreams = 1;
        try (H2TestOrigin chained = new H2TestOrigin(null, options, s -> {
            s.readBody();
            s.respond(200, true);
        })) {
            java.util.concurrent.atomic.AtomicInteger calls = new java.util.concurrent.atomic.AtomicInteger();
            HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap().withProxyAlias("micro")
                    .withChainProxyManager(always(chained(chained.address(), true, false, null, null)))
                    .withFiltersSource(new HttpFiltersSourceAdapter() {
                        @Override
                        public HttpFilters filterRequest(org.microproxy.http.HttpRequest original, FlowContext flow) {
                            return new HttpFiltersAdapter(original, flow) {
                                @Override
                                public void proxyToServerConnectionStarted() {
                                    if (calls.incrementAndGet() == 2) throw new IllegalStateException("started");
                                }
                            };
                        }
                    }));
            for (int i = 0; i < 3; i++) {
                try (Socket client = open(proxy.getListenAddress())) {
                    TestSupport.write(client.getOutputStream(), "GET http://127.0.0.1:" + target(secureOrigin).split(":")[1]
                            + "/ HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
                    TestSupport.readUntil(client.getInputStream(), "\r\n\r\n");
                }
            }
            assertEquals(1, chained.accepts.get(), "a new connection for want of a stream");
        }
    }

    @Test
    void aProxyThatGoesAwayIsFailedOverWhileItsTunnelsGoOn() throws Exception {
        Received first = new Received();
        Received second = new Received();
        HttpProxyServer going = proxies.start(TestBootstrap.bootstrap().withProxyAlias("chained").withHttp2Cleartext(true)
                .withDrainTime(Duration.ofSeconds(30)).plusActivityTracker(first));
        HttpProxyServer staying = h2cProxy(second);
        HttpProxyServer proxy = microProxy(h2c(going), h2c(staying));
        TestSupport.RawServer echo = echoServer();

        Socket open = tunnel(proxy, "127.0.0.1:" + echo.port());
        assertEquals("before", echoed(open, "before"));
        // The first proxy stops gracefully: GOAWAY, and no new connections.
        Thread stopping = Thread.ofVirtual().start(going::stop);
        awaitValue(stats, "http2.upstream.goaway_received", 1);
        assertEquals(200, get(client(proxy), url(origin, "/after")).statusCode());
        assertEquals("after", roundTrip(tunnel(proxy, "127.0.0.1:" + echo.port()), "after"));
        assertEquals(List.of("GET " + url(origin, "/after"), "CONNECT 127.0.0.1:" + echo.port()), second.lines());
        assertEquals(2, value(stats, cluster(going) + ".failover"));
        // The tunnel open on it was processed: it goes on until it ends.
        assertEquals("still open", roundTrip(open, "still open"));
        assertEquals(List.of("CONNECT 127.0.0.1:" + echo.port()), first.lines());
        stopping.join(10_000);
        assertEquals(ServerState.STOPPED, going.state());
    }

    @Test
    void aProxyThatFailsIsFailedOverAndItsTunnelsEnd() throws Exception {
        Received first = new Received();
        Received second = new Received();
        HttpProxyServer failing = h2cProxy(first);
        HttpProxyServer staying = h2cProxy(second);
        HttpProxyServer proxy = microProxy(h2c(failing), h2c(staying));
        TestSupport.RawServer echo = echoServer();

        Socket open = tunnel(proxy, "127.0.0.1:" + echo.port());
        assertEquals(200, get(client(proxy), url(origin, "/before")).statusCode());
        assertEquals(1, first.connections().size());
        // The first proxy goes away at once: its connection fails, and the tunnel on it with it.
        failing.abort();
        awaitValue(stats, cluster(failing) + ".upstream_cx_active", 0);
        assertTunnelEnds(open);
        assertEquals(200, get(client(proxy), url(origin, "/after")).statusCode());
        assertEquals("after", roundTrip(tunnel(proxy, "127.0.0.1:" + echo.port()), "after"));
        assertEquals(List.of("GET " + url(origin, "/after"), "CONNECT 127.0.0.1:" + echo.port()), second.lines());
        assertEquals(2, value(stats, cluster(failing) + ".failover"));
    }

    @Test
    void aStartedRequestFailsWhenTheProxyConnectionDoes() throws Exception {
        CountDownLatch arrived = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        HttpServer slow = TestSupport.origin(exchange -> {
            arrived.countDown();
            try {
                release.await();
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            TestSupport.echo().handle(exchange);
        });
        closeables.add(() -> {
            release.countDown();
            slow.stop(0);
        });
        HttpProxyServer going = h2cProxy(new Received());
        Received received = new Received();
        HttpProxyServer next = h2cProxy(received);
        HttpProxyServer proxy = microProxy(h2c(going), h2c(next));

        CompletableFuture<HttpResponse<String>> response =
                CompletableFuture.supplyAsync(() -> get(client(proxy), url(slow, "/slow")));
        assertTrue(arrived.await(10, TimeUnit.SECONDS));
        // The chained proxy had the request: it is not sent again, to the next proxy or anywhere.
        going.abort();
        assertEquals(502, response.get().statusCode());
        FlowRecord record = flows.await("the failed request", r -> requestFor(r, "/slow"));
        assertTrue(record.responseFlags().contains(ResponseFlag.UPSTREAM_CONNECTION_TERMINATION),
                record.responseFlags()::toString);
        assertEquals(List.of(), received.lines());
    }

    @Test
    void aProxyThatCannotBeReachedIsFailedOver() throws Exception {
        try (Socket refusing = TestSupport.refusingPort()) {
            InetSocketAddress nowhere = (InetSocketAddress) refusing.getLocalSocketAddress();
            Received received = new Received();
            HttpProxyServer next = h2cProxy(received);
            HttpProxyServer proxy = microProxy(chained(nowhere, true, false, null, null), h2c(next));
            assertEquals(200, get(client(proxy), url(origin, "/next")).statusCode());
            assertEquals(List.of("GET " + url(origin, "/next")), received.lines());
            assertEquals(1, value(stats, cluster(nowhere) + ".failover"));
            assertEquals(1, value(stats, cluster(nowhere) + ".upstream_cx_connect_fail"));
        }
    }

    private static boolean causedBy(FlowRecord record, Class<? extends Throwable> type) {
        if (!(record.failure().orElse(null) instanceof ProxyFailure.ConnectFailed failed)) return false;
        for (Throwable t = failed.cause(); t != null; t = t.getCause()) {
            if (type.isInstance(t)) return true;
        }
        return false;
    }

    /** Where {@link #throughH2c}'s chained proxy is. */
    private InetSocketAddress chainedAddress;

    /** A chained proxy that answers each stream as {@code handler} does. */
    private HttpProxyServer throughH2c(Duration idle, H2TestOrigin.Handler handler) throws IOException {
        H2TestOrigin.Options options = new H2TestOrigin.Options();
        options.cleartext = true;
        H2TestOrigin chained = new H2TestOrigin(null, options, handler);
        closeables.add(chained);
        chainedAddress = new InetSocketAddress(TestSupport.LOOPBACK, chained.port());
        return proxies.start(TestBootstrap.bootstrap().withIdleConnectionTimeout(idle).withStats(stats)
                .plusActivityTracker(flows)
                .withChainProxyManager(always(chained(chainedAddress, true, false, null, null))));
    }

    @ParameterizedTest
    @ValueSource(ints = {0, 50})
    void interimAnswersGiveAConnectNoMoreTime(int everyMillis) throws Exception {
        CountDownLatch over = new CountDownLatch(1);
        CompletableFuture<Boolean> reset = new CompletableFuture<>();
        AtomicInteger sent = new AtomicInteger();
        HttpProxyServer proxy = throughH2c(Duration.ofSeconds(2), s -> {
            try {
                do {
                    s.respond(103, false);
                    sent.incrementAndGet();
                } while (!over.await(everyMillis, TimeUnit.MILLISECONDS));
                reset.complete(false);
            } catch (IOException e) {
                reset.complete(true);
            }
        });
        try (Socket socket = open(proxy.getListenAddress())) {
            long start = System.nanoTime();
            assertEquals(502, status(connect(socket, "server.test:443")));
            long millis = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - start);
            // (A hundred are taken: one that sends them as fast as it can is given up before its time is over.)
            boolean slow = everyMillis > 0;
            assertTrue((!slow || millis >= 2_000) && millis < 12_000, millis + " ms");
            assertTrue(reset.get(10, TimeUnit.SECONDS), "the stream is given up");
            FlowRecord tunnel = flows.await(FlowRecord.Kind.TUNNEL);
            assertEquals(slow, causedBy(tunnel, java.net.SocketTimeoutException.class), tunnel.toString());
            if (!slow) assertTrue(sent.get() >= 100, sent + " interim answers");
            // (Each is a frame of 10 bytes or more. They were read, not left waiting.)
            assertTrue(sent.get() >= 5, sent + " interim answers");
            TestSupport.eventually("the interim answers read",
                    () -> value(stats, cluster(chainedAddress) + ".upstream_cx_rx_bytes_total") >= 10 * 5 + 100);
        } finally {
            over.countDown();
        }
    }

    @ParameterizedTest
    @ValueSource(ints = {0, 30})
    void aConnectIsAnsweredAfterInterimAnswers(int idleSeconds) throws Exception {
        CountDownLatch never = new CountDownLatch(1);
        HttpProxyServer proxy = throughH2c(Duration.ofSeconds(idleSeconds), s -> {
            for (int status : new int[] {100, 103, 103}) {
                s.respond(status, false);
                never.await(100, TimeUnit.MILLISECONDS);
            }
            s.respond(200, false);
            s.data(s.read(), true);
        });
        try (Socket socket = open(proxy.getListenAddress())) {
            assertEquals(200, status(connect(socket, "server.test:443")));
            TestSupport.write(socket.getOutputStream(), "hello");
            assertEquals("hello", new String(socket.getInputStream().readNBytes(5), StandardCharsets.US_ASCII));
        }
    }

    // -------------------------------------------------------------------------------------------
    // Configured by URL
    // -------------------------------------------------------------------------------------------

    @Test
    void anH2cUrlIsAnHttp2Proxy() throws Exception {
        Received received = new Received();
        HttpProxyServer chained = h2cProxy(received);
        String url = "h2c://127.0.0.1:" + chained.getListenAddress().getPort();
        HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap().withChainProxyManager(
                new UpstreamProxyManager(url, null, NoProxyRules.none())));
        assertEquals(200, get(client(proxy), url(origin, "/url")).statusCode());
        assertEquals(Set.of("HTTP/2.0"), received.versions());
    }
}

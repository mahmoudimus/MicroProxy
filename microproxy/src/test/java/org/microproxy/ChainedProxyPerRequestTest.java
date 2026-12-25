package org.microproxy;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.sun.net.httpserver.HttpServer;
import com.sun.net.httpserver.HttpsServer;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import javax.net.ssl.SSLSocket;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.microproxy.http.HttpObject;
import org.microproxy.http.HttpRequest;
import org.microproxy.tls.CertificateAuthorityMitmManager;

/**
 * The chained proxy manager is asked on every request, and a connection at hand is taken only
 * if the route it gives still has the connection's proxy: on a kept-alive client connection, on
 * an HTTP/2 client's later streams, in an intercepted TLS session, and in a session through a
 * proxy of the client's reached through another one.
 */
@Timeout(value = 60, unit = TimeUnit.SECONDS)
class ChainedProxyPerRequestTest {

    private final ChainTestSupport.Proxies proxies = new ChainTestSupport.Proxies();
    private final List<AutoCloseable> closeables = new ArrayList<>();

    @AfterEach
    void tearDown() throws Exception {
        proxies.close();
        for (AutoCloseable c : closeables) c.close();
    }

    /** An HTTP chained proxy that marks what it is sent with {@code X-Way: way}. */
    private static ChainedProxy marking(InetSocketAddress address, String way) {
        return new ChainedProxyAdapter() {
            @Override
            public InetSocketAddress getChainedProxyAddress() {
                return address;
            }

            @Override
            public void filterRequest(HttpObject object) {
                if (object instanceof HttpRequest request) request.headers().set("X-Way", way);
            }
        };
    }

    /** A server that answers each request with the X-Way it came with. */
    private HttpServer wayOrigin() {
        HttpServer origin = TestSupport.origin(exchange -> {
            byte[] body = String.valueOf(exchange.getRequestHeaders().getFirst("X-Way")).getBytes(UTF_8);
            exchange.sendResponseHeaders(200, body.length);
            exchange.getResponseBody().write(body);
            exchange.close();
        });
        closeables.add(() -> origin.stop(0));
        return origin;
    }

    /**
     * Two ways to the server, A and B, and a manager that gives B once {@code use} is 1, counting
     * how often it is asked, and recording what about.
     */
    private record Ways(ChainedProxy a, ChainedProxy b, AtomicInteger use, AtomicInteger asked, List<String> about) {
        Ways(ChainedProxy a, ChainedProxy b, AtomicInteger use) {
            this(a, b, use, new AtomicInteger(), new CopyOnWriteArrayList<>());
        }

        ChainedProxyManager manager() {
            return (request, queue, details) -> {
                asked.incrementAndGet();
                about.add(request.method() + " " + request.uri());
                queue.add(use.get() == 0 ? a : b);
            };
        }
    }

    private Ways forwardingWays() {
        HttpProxyServer a = proxies.start(TestBootstrap.bootstrap());
        HttpProxyServer b = proxies.start(TestBootstrap.bootstrap());
        return new Ways(marking(a.getListenAddress(), "a"), marking(b.getListenAddress(), "b"), new AtomicInteger());
    }

    /** Reads one response with a Content-Length: its body. */
    private static String body(InputStream in) throws IOException {
        String head = TestSupport.readUntil(in, "\r\n\r\n");
        assertEquals(200, ChainTestSupport.status(head), head);
        int length = 0;
        for (String line : head.split("\r\n")) {
            if (line.toLowerCase(Locale.ROOT).startsWith("content-length:")) {
                length = Integer.parseInt(line.substring(line.indexOf(':') + 1).trim());
            }
        }
        return new String(in.readNBytes(length), UTF_8);
    }

    @Test
    void aKeptAliveConnectionsNextRequestGoesTheWayTheManagerNowGives() throws Exception {
        HttpServer origin = wayOrigin();
        Ways ways = forwardingWays();
        HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap().withChainProxyManager(ways.manager()));
        String authority = "127.0.0.1:" + origin.getAddress().getPort();
        List<String> got = new ArrayList<>();
        try (Socket client = ChainTestSupport.open(proxy.getListenAddress())) {
            for (int i = 0; i < 3; i++) {
                if (i == 2) ways.use().set(1);
                TestSupport.write(client.getOutputStream(), "GET http://" + authority + "/" + i + " HTTP/1.1\r\nHost: "
                        + authority + "\r\n\r\n");
                got.add(body(client.getInputStream()));
            }
        }
        assertEquals(List.of("a", "a", "b"), got);
        assertEquals(3, ways.asked().get(), "asked once for each request");
    }

    @Test
    void anHttp2ClientsNextStreamGoesTheWayTheManagerNowGives() throws Exception {
        HttpServer origin = wayOrigin();
        Ways ways = forwardingWays();
        HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap().withHttp2Cleartext(true)
                .withChainProxyManager(ways.manager()));
        String authority = "127.0.0.1:" + origin.getAddress().getPort();
        List<String> got = new ArrayList<>();
        try (H2TestClient c = H2TestClient.cleartext(proxy.getListenAddress(), authority).handshake()) {
            for (int i = 0; i < 3; i++) {
                if (i == 2) ways.use().set(1);
                // One after another: the stream-owned connection the first made is idle for the next.
                c.get(1 + 2 * i, "/" + i);
                got.add(c.response(1 + 2 * i).text());
            }
        }
        assertEquals(List.of("a", "a", "b"), got);
    }

    @Test
    void anInterceptedSessionsNextRequestGoesTheWayTheManagerNowGives() throws Exception {
        HttpsServer origin = TestSupport.httpsOrigin(Http2ChainedProxyTest.originCa.serverContext("localhost", "127.0.0.1"),
                TestSupport.fixed(200, "ok"));
        closeables.add(() -> origin.stop(0));
        try (ChainTestSupport.RecordingConnectProxy a = new ChainTestSupport.RecordingConnectProxy();
                ChainTestSupport.RecordingConnectProxy b = new ChainTestSupport.RecordingConnectProxy()) {
            Ways ways = new Ways(ChainTestSupport.http(a.address()), ChainTestSupport.http(b.address()),
                    new AtomicInteger());
            HttpProxyServer proxy = intercepting(ways.manager());
            String target = "localhost:" + origin.getAddress().getPort();
            try (Socket client = ChainTestSupport.open(proxy.getListenAddress())) {
                assertEquals(200, ChainTestSupport.status(ChainTestSupport.connect(client, target)));
                SSLSocket tls = (SSLSocket) Http2ChainedProxyTest.proxyCa.clientContext().getSocketFactory()
                        .createSocket(client, "localhost", origin.getAddress().getPort(), true);
                tls.startHandshake();
                for (int i = 0; i < 3; i++) {
                    if (i == 2) ways.use().set(1);
                    TestSupport.write(tls.getOutputStream(), "GET /" + i + " HTTP/1.1\r\nHost: " + target + "\r\n\r\n");
                    assertEquals("ok", body(tls.getInputStream()));
                }
            }
            assertEquals(List.of(1, 1), List.of(a.firstHeads.size(), b.firstHeads.size()));
        }
    }

    /** The client's own proxy: answers each CONNECT, and each request after them. */
    private TestSupport.RawServer clientsProxy(List<String> connects) {
        TestSupport.RawServer target = TestSupport.rawServer(s -> {
            while (true) {
                String head = TestSupport.readUntil(s.getInputStream(), "\r\n\r\n");
                if (head.isEmpty()) return;
                if (head.startsWith("CONNECT ")) {
                    connects.add(head.lines().findFirst().orElseThrow());
                    TestSupport.write(s.getOutputStream(), "HTTP/1.1 200 OK\r\n\r\n");
                } else {
                    TestSupport.write(s.getOutputStream(), "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
                }
            }
        });
        closeables.add(target);
        return target;
    }

    /** Opens a session through the client's proxy and a proxy reached through it. */
    private static void nestedSession(Socket client, TestSupport.RawServer target) throws IOException {
        assertEquals(200, ChainTestSupport.status(ChainTestSupport.connect(client, "127.0.0.1:" + target.port())));
        // A proxy reached through the client's proxy, and a server through both.
        TestSupport.write(client.getOutputStream(), "CONNECT outer.test:80 HTTP/1.1\r\nHost: outer.test:80\r\n\r\n");
        assertEquals(200, ChainTestSupport.status(TestSupport.readUntil(client.getInputStream(), "\r\n\r\n")));
        TestSupport.write(client.getOutputStream(), "CONNECT inner.test:80 HTTP/1.1\r\nHost: inner.test:80\r\n\r\n");
        assertEquals(200, ChainTestSupport.status(TestSupport.readUntil(client.getInputStream(), "\r\n\r\n")));
    }

    private static void get(Socket client, int i) throws IOException {
        TestSupport.write(client.getOutputStream(), "GET /" + i + " HTTP/1.1\r\nHost: inner.test\r\n\r\n");
        assertEquals(200, ChainTestSupport.status(TestSupport.readUntil(client.getInputStream(), "\r\n\r\n")));
    }

    private HttpProxyServer intercepting(ChainedProxyManager manager) {
        return proxies.start(TestBootstrap.bootstrap().withChainProxyManager(manager)
                .withManInTheMiddle(new CertificateAuthorityMitmManager(Http2ChainedProxyTest.proxyCa,
                        Http2ChainedProxyTest.originCa.clientContext())));
    }

    @Test
    void aSessionThroughANestedProxyOfTheClientsGoesTheWayTheManagerNowGives() throws Exception {
        List<String> connects = new CopyOnWriteArrayList<>();
        TestSupport.RawServer target = clientsProxy(connects);
        try (ChainTestSupport.RecordingConnectProxy a = new ChainTestSupport.RecordingConnectProxy();
                ChainTestSupport.RecordingConnectProxy b = new ChainTestSupport.RecordingConnectProxy()) {
            Ways ways = new Ways(ChainTestSupport.http(a.address()), ChainTestSupport.http(b.address()),
                    new AtomicInteger());
            HttpProxyServer proxy = intercepting(ways.manager());
            try (Socket client = ChainTestSupport.open(proxy.getListenAddress())) {
                nestedSession(client, target);
                for (int i = 0; i < 3; i++) {
                    if (i == 2) ways.use().set(1);
                    get(client, i);
                }
            }
            assertEquals(List.of(1, 1), List.of(a.firstHeads.size(), b.firstHeads.size()), connects.toString());
        }
    }

    /**
     * The tunnel opened again goes the way the request's own lookup gave, asked once: a manager
     * whose next answer differs (B, then A again) still has it go B's way, through the client's
     * proxy, and the nested proxy through that.
     */
    @Test
    void aNestedSessionsTunnelOpenedAgainGoesTheWayTheRequestsLookupChose() throws Exception {
        List<String> connects = new CopyOnWriteArrayList<>();
        TestSupport.RawServer target = clientsProxy(connects);
        try (ChainTestSupport.RecordingConnectProxy a = new ChainTestSupport.RecordingConnectProxy();
                ChainTestSupport.RecordingConnectProxy b = new ChainTestSupport.RecordingConnectProxy()) {
            ChainedProxy wayA = ChainTestSupport.http(a.address());
            ChainedProxy wayB = ChainTestSupport.http(b.address());
            java.util.concurrent.atomic.AtomicBoolean armed = new java.util.concurrent.atomic.AtomicBoolean();
            HttpProxyServer proxy = intercepting(
                    (request, queue, details) -> queue.add(armed.getAndSet(false) ? wayB : wayA));
            try (Socket client = ChainTestSupport.open(proxy.getListenAddress())) {
                nestedSession(client, target);
                get(client, 0);
                armed.set(true);
                get(client, 1);
            }
            assertEquals(List.of(1, 1), List.of(a.firstHeads.size(), b.firstHeads.size()), connects.toString());
            assertEquals(List.of("CONNECT outer.test:80 HTTP/1.1", "CONNECT inner.test:80 HTTP/1.1",
                    "CONNECT outer.test:80 HTTP/1.1", "CONNECT inner.test:80 HTTP/1.1"), connects);
        }
    }

    /** An HTTPS origin answering "ok", and a session to it through the proxy: its TLS, the proxy's. */
    private SSLSocket session(Socket client, HttpsServer origin) throws IOException {
        assertEquals(200, ChainTestSupport.status(
                ChainTestSupport.connect(client, "localhost:" + origin.getAddress().getPort())));
        SSLSocket tls = (SSLSocket) Http2ChainedProxyTest.proxyCa.clientContext().getSocketFactory()
                .createSocket(client, "localhost", origin.getAddress().getPort(), true);
        tls.startHandshake();
        return tls;
    }

    /** Waits until the shared pool holds one idle connection: the last exchange gave it back. */
    private static void awaitPooled(HttpProxyServer proxy) {
        TestSupport.eventually("one idle connection pooled",
                () -> proxy.getServerConnectionPoolMetrics().idleConnections() == 1);
    }

    /** The stat of the connections open to the chained proxy at {@code address}. */
    private static String cluster(InetSocketAddress address) {
        return "cluster." + org.microproxy.stats.TagExtractor.sanitize(address.getHostString() + "_" + address.getPort())
                + ".upstream_cx_active";
    }

    private HttpsServer okOrigin() {
        HttpsServer origin = TestSupport.httpsOrigin(Http2ChainedProxyTest.originCa.serverContext("localhost", "127.0.0.1"),
                TestSupport.fixed(200, "ok"));
        closeables.add(() -> origin.stop(0));
        return origin;
    }

    /**
     * An intercepted session's request is looked up as it is, but at the session's target: its
     * target made absolute to the session's authority, and its Host that authority. A Host of the
     * client's choosing (here, one without the port) cannot steer it: a manager that sends the
     * session's target direct (its NO_PROXY, say) sends every request in the session direct.
     */
    @Test
    void anInterceptedSessionsRequestsAreLookedUpAtTheSessionsTargetWhateverTheirHost() throws Exception {
        HttpsServer origin = okOrigin();
        String target = "localhost:" + origin.getAddress().getPort();
        List<String> asked = new CopyOnWriteArrayList<>();
        try (ChainTestSupport.RecordingConnectProxy a = new ChainTestSupport.RecordingConnectProxy()) {
            ChainedProxy wayA = ChainTestSupport.http(a.address());
            HttpProxyServer proxy = intercepting((request, queue, details) -> {
                asked.add(request.method() + " " + request.uri() + " " + request.headers().get("Host"));
                queue.add(request.uri().contains(target) ? ChainedProxyAdapter.FALLBACK_TO_DIRECT_CONNECTION : wayA);
            });
            try (Socket client = ChainTestSupport.open(proxy.getListenAddress())) {
                SSLSocket tls = session(client, origin);
                for (int i = 0; i < 2; i++) {
                    TestSupport.write(tls.getOutputStream(), "GET /" + i + " HTTP/1.1\r\nHost: localhost\r\n\r\n");
                    assertEquals("ok", body(tls.getInputStream()));
                }
            }
            assertEquals(List.of(), a.firstHeads);
            assertEquals(List.of("CONNECT " + target + " " + target, "GET https://" + target + "/0 " + target,
                    "GET https://" + target + "/1 " + target), asked);
        }
    }

    /** A manager that routes by path sees each intercepted request's: it routes each its own way. */
    @Test
    void aManagerThatRoutesByPathRoutesEachInterceptedRequestItsWay() throws Exception {
        HttpsServer origin = okOrigin();
        String target = "localhost:" + origin.getAddress().getPort();
        try (ChainTestSupport.RecordingConnectProxy a = new ChainTestSupport.RecordingConnectProxy();
                ChainTestSupport.RecordingConnectProxy b = new ChainTestSupport.RecordingConnectProxy()) {
            ChainedProxy wayA = ChainTestSupport.http(a.address());
            ChainedProxy wayB = ChainTestSupport.http(b.address());
            HttpProxyServer proxy = intercepting(
                    (request, queue, details) -> queue.add(request.uri().endsWith("/b") ? wayB : wayA));
            try (Socket client = ChainTestSupport.open(proxy.getListenAddress())) {
                SSLSocket tls = session(client, origin);
                for (String path : List.of("/a", "/b")) {
                    TestSupport.write(tls.getOutputStream(), "GET " + path + " HTTP/1.1\r\nHost: " + target + "\r\n\r\n");
                    assertEquals("ok", body(tls.getInputStream()));
                }
            }
            assertEquals(List.of(1, 1), List.of(a.firstHeads.size(), b.firstHeads.size()));
        }
    }

    /**
     * A manager that throws, asked about an HTTP/2 client's stream with the client's idle
     * connection at hand: it is asked before the connection is taken, which stays idle for the
     * client's next stream, and is closed with the client.
     */
    @Test
    void aManagerThatThrowsLeavesTheConnectionAtHandForTheNextStream() throws Exception {
        HttpServer origin = wayOrigin();
        Ways ways = forwardingWays();
        AtomicInteger calls = new AtomicInteger();
        ChainedProxyManager manager = ways.manager();
        org.microproxy.stats.StatsRegistry stats = org.microproxy.stats.StatsRegistry.create();
        HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap().withStats(stats).withHttp2Cleartext(true)
                .withChainProxyManager((request, queue, details) -> {
                    if (calls.incrementAndGet() == 2) throw new IllegalStateException("the manager failed");
                    manager.lookupChainedProxies(request, queue, details);
                }));
        String authority = "127.0.0.1:" + origin.getAddress().getPort();
        String cluster = cluster(ways.a().getChainedProxyAddress());
        try (H2TestClient c = H2TestClient.cleartext(proxy.getListenAddress(), authority).handshake()) {
            c.get(1, "/0");
            assertEquals("a", c.response(1).text());
            assertEquals(1, MetricsAssertions.value(stats, cluster));
            c.get(3, "/1");
            org.junit.jupiter.api.Assertions.assertNotEquals(200, c.response(3).status());
            c.get(5, "/2");
            assertEquals("a", c.response(5).text());
            assertEquals(1, MetricsAssertions.value(stats, cluster.replace("upstream_cx_active", "upstream_cx_total")),
                    "the connection at hand when the manager threw serves the next stream");
        }
        MetricsAssertions.awaitValue(stats, cluster, 0);
    }

    /**
     * A session through a proxy of the client's whose server speaks HTTP/2 gets streams on an HTTP/2
     * connection through the hop: only while the manager still routes the hop's tunnel that way.
     */
    @Test
    void anHttp2ConnectionThroughAHopIsLeftWhenTheManagerRoutesTheHopElsewhere() throws Exception {
        H2TestOrigin origin = new H2TestOrigin(Http2ChainedProxyTest.originCa.serverContext("localhost", "127.0.0.1"),
                stream -> stream.respond(200, true, "content-length", "0"));
        closeables.add(origin::close);
        try (ChainTestSupport.RecordingConnectProxy hop = new ChainTestSupport.RecordingConnectProxy();
                ChainTestSupport.RecordingConnectProxy a = new ChainTestSupport.RecordingConnectProxy();
                ChainTestSupport.RecordingConnectProxy b = new ChainTestSupport.RecordingConnectProxy()) {
            Ways ways = new Ways(ChainTestSupport.http(a.address()), ChainTestSupport.http(b.address()),
                    new AtomicInteger());
            HttpProxyServer proxy = intercepting(ways.manager());
            String target = "localhost:" + origin.port();
            try (Socket client = ChainTestSupport.open(proxy.getListenAddress())) {
                assertEquals(200, ChainTestSupport.status(
                        ChainTestSupport.connect(client, "127.0.0.1:" + hop.address().getPort())));
                TestSupport.write(client.getOutputStream(),
                        "CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\n\r\n");
                assertEquals(200, ChainTestSupport.status(TestSupport.readUntil(client.getInputStream(), "\r\n\r\n")));
                SSLSocket tls = (SSLSocket) Http2ChainedProxyTest.proxyCa.clientContext().getSocketFactory()
                        .createSocket(client, "localhost", origin.port(), true);
                tls.startHandshake();
                for (int i = 0; i < 3; i++) {
                    if (i == 2) ways.use().set(1);
                    TestSupport.write(tls.getOutputStream(), "GET /" + i + " HTTP/1.1\r\nHost: " + target + "\r\n\r\n");
                    assertEquals("", body(tls.getInputStream()));
                }
            }
            assertEquals(List.of(1, 1), List.of(a.firstHeads.size(), b.firstHeads.size()));
        }
    }

    /**
     * A CONNECT forwarded inside a session through a nested proxy of the client's takes the
     * session's idle tunnel only while the manager still routes the outermost hop's tunnel that way.
     */
    @Test
    void aForwardedConnectInANestedSessionTakesItsIdleTunnelOnlyIfTheManagerStillRoutesItThatWay() throws Exception {
        List<String> connects = new CopyOnWriteArrayList<>();
        TestSupport.RawServer target = clientsProxy(connects);
        try (ChainTestSupport.RecordingConnectProxy a = new ChainTestSupport.RecordingConnectProxy();
                ChainTestSupport.RecordingConnectProxy b = new ChainTestSupport.RecordingConnectProxy()) {
            Ways ways = new Ways(ChainTestSupport.http(a.address()), ChainTestSupport.http(b.address()),
                    new AtomicInteger());
            HttpProxyServer proxy = intercepting(ways.manager());
            try (Socket client = ChainTestSupport.open(proxy.getListenAddress())) {
                nestedSession(client, target);
                get(client, 0);
                ways.use().set(1);
                TestSupport.write(client.getOutputStream(), "CONNECT third.test:80 HTTP/1.1\r\nHost: third.test:80\r\n\r\n");
                assertEquals(200, ChainTestSupport.status(TestSupport.readUntil(client.getInputStream(), "\r\n\r\n")));
                TestSupport.write(client.getOutputStream(), "GET /1 HTTP/1.1\r\nHost: third.test\r\n\r\n");
                assertEquals(200, ChainTestSupport.status(TestSupport.readUntil(client.getInputStream(), "\r\n\r\n")));
            }
            assertEquals(List.of(1, 1), List.of(a.firstHeads.size(), b.firstHeads.size()), connects.toString());
        }
    }

    /**
     * A session through a proxy of the client's that speaks HTTP/2 over TLS, itself reached through
     * another of the client's proxies: its requests stay on the one tunnel, a stream, the manager
     * still routing the outer hop's tunnel the same way.
     */
    @Test
    void aSessionThroughANestedHttp2ProxyKeepsItsTunnel() throws Exception {
        List<String> connects = new CopyOnWriteArrayList<>();
        TestSupport.RawServer target = clientsProxy(connects);
        ChainTestSupport.RequestLog innerLog = new ChainTestSupport.RequestLog();
        HttpProxyServer inner = proxies.start(TestBootstrap.bootstrap().withHttp2(true)
                .withSslContextSource(() -> Http2ChainedProxyTest.originCa.serverContext("127.0.0.1", "localhost"))
                .plusActivityTracker(innerLog));
        try (ChainTestSupport.RecordingConnectProxy outer = new ChainTestSupport.RecordingConnectProxy();
                ChainTestSupport.RecordingConnectProxy a = new ChainTestSupport.RecordingConnectProxy()) {
            Ways ways = new Ways(ChainTestSupport.http(a.address()), ChainTestSupport.http(a.address()),
                    new AtomicInteger());
            HttpProxyServer proxy = intercepting(ways.manager());
            String innerAddress = "127.0.0.1:" + inner.getListenAddress().getPort();
            try (Socket client = ChainTestSupport.open(proxy.getListenAddress())) {
                assertEquals(200, ChainTestSupport.status(
                        ChainTestSupport.connect(client, "127.0.0.1:" + outer.address().getPort())));
                TestSupport.write(client.getOutputStream(), "CONNECT " + innerAddress + " HTTP/1.1\r\nHost: " + innerAddress
                        + "\r\n\r\n");
                assertEquals(200, ChainTestSupport.status(TestSupport.readUntil(client.getInputStream(), "\r\n\r\n")));
                SSLSocket tls = (SSLSocket) Http2ChainedProxyTest.proxyCa.clientContext().getSocketFactory()
                        .createSocket(client, "127.0.0.1", inner.getListenAddress().getPort(), true);
                tls.startHandshake();
                String inside = "127.0.0.1:" + target.port();
                TestSupport.write(tls.getOutputStream(), "CONNECT " + inside + " HTTP/1.1\r\nHost: " + inside + "\r\n\r\n");
                assertEquals(200, ChainTestSupport.status(TestSupport.readUntil(tls.getInputStream(), "\r\n\r\n")));
                for (int i = 0; i < 3; i++) {
                    TestSupport.write(tls.getOutputStream(), "GET /" + i + " HTTP/1.1\r\nHost: inner.test\r\n\r\n");
                    assertEquals(200, ChainTestSupport.status(TestSupport.readUntil(tls.getInputStream(), "\r\n\r\n")));
                }
            }
            assertEquals(1, innerLog.received.stream().filter(r -> r.startsWith("CONNECT ")).count(),
                    innerLog.received.toString());
            assertEquals(1, a.firstHeads.size());
        }
    }

    /**
     * The same proxy, now spoken to in HTTP/2 (h2c): the HTTP/1.1 connection kept to it is not the
     * way the manager now gives.
     */
    @Test
    void aProxyNowSpokenToInHttp2IsNotReachedOnItsHttp11Connection() throws Exception {
        HttpServer origin = wayOrigin();
        List<String> versions = new CopyOnWriteArrayList<>();
        HttpProxyServer chained = proxies.start(TestBootstrap.bootstrap().withHttp2Cleartext(true)
                .plusActivityTracker(new ActivityTrackerAdapter() {
                    @Override
                    public void requestReceivedFromClient(FlowContext flowContext, HttpRequest request) {
                        versions.add(request.protocolVersion().toString());
                    }
                }));
        InetSocketAddress at = chained.getListenAddress();
        ChainedProxy http11 = ChainTestSupport.http(at);
        ChainedProxy h2c = new ChainedProxyAdapter() {
            @Override
            public InetSocketAddress getChainedProxyAddress() {
                return at;
            }

            @Override
            public boolean http2() {
                return true;
            }
        };
        Ways ways = new Ways(http11, h2c, new AtomicInteger());
        HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap().withChainProxyManager(ways.manager()));
        String authority = "127.0.0.1:" + origin.getAddress().getPort();
        try (Socket client = ChainTestSupport.open(proxy.getListenAddress())) {
            for (int i = 0; i < 3; i++) {
                if (i == 2) ways.use().set(1);
                TestSupport.write(client.getOutputStream(), "GET http://" + authority + "/" + i + " HTTP/1.1\r\nHost: "
                        + authority + "\r\n\r\n");
                body(client.getInputStream());
            }
        }
        assertEquals(3, versions.size(), versions.toString());
        assertEquals(List.of("HTTP/1.1", "HTTP/1.1"), versions.subList(0, 2));
        org.junit.jupiter.api.Assertions.assertNotEquals("HTTP/1.1", versions.get(2), versions.toString());
    }

    /**
     * As {@link #aProxyNowSpokenToInHttp2IsNotReachedOnItsHttp11Connection}, the manager giving the
     * same object each time, which now says to speak HTTP/2: the connection is compared with what
     * that proxy was when it was made, not with what the object says now.
     */
    @Test
    void theSameProxyObjectNowSpeakingHttp2DoesNotMatchItsHttp11Connection() throws Exception {
        HttpServer origin = wayOrigin();
        List<String> versions = new CopyOnWriteArrayList<>();
        HttpProxyServer chained = proxies.start(TestBootstrap.bootstrap().withHttp2Cleartext(true)
                .plusActivityTracker(new ActivityTrackerAdapter() {
                    @Override
                    public void requestReceivedFromClient(FlowContext flowContext, HttpRequest request) {
                        versions.add(request.protocolVersion().toString());
                    }
                }));
        InetSocketAddress at = chained.getListenAddress();
        java.util.concurrent.atomic.AtomicBoolean h2 = new java.util.concurrent.atomic.AtomicBoolean();
        ChainedProxy same = new ChainedProxyAdapter() {
            @Override
            public InetSocketAddress getChainedProxyAddress() {
                return at;
            }

            @Override
            public boolean http2() {
                return h2.get();
            }
        };
        HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap()
                .withChainProxyManager((request, queue, details) -> queue.add(same)));
        String authority = "127.0.0.1:" + origin.getAddress().getPort();
        try (Socket client = ChainTestSupport.open(proxy.getListenAddress())) {
            for (int i = 0; i < 3; i++) {
                if (i == 2) h2.set(true);
                TestSupport.write(client.getOutputStream(), "GET http://" + authority + "/" + i + " HTTP/1.1\r\nHost: "
                        + authority + "\r\n\r\n");
                body(client.getInputStream());
            }
        }
        assertEquals(3, versions.size(), versions.toString());
        assertEquals(List.of("HTTP/1.1", "HTTP/1.1"), versions.subList(0, 2));
        org.junit.jupiter.api.Assertions.assertNotEquals("HTTP/1.1", versions.get(2), versions.toString());
    }

    /**
     * As {@link #aProxyNowSpokenToInHttp2IsNotReachedOnItsHttp11Connection}, the HTTP/1.1
     * connection given back to the shared pool by a client gone: the next client's request does
     * not lease it.
     */
    @Test
    void aProxyNowSpokenToInHttp2IsNotLeasedItsPooledHttp11Connection() throws Exception {
        HttpServer origin = wayOrigin();
        List<String> versions = new CopyOnWriteArrayList<>();
        HttpProxyServer chained = proxies.start(TestBootstrap.bootstrap().withHttp2Cleartext(true)
                .plusActivityTracker(new ActivityTrackerAdapter() {
                    @Override
                    public void requestReceivedFromClient(FlowContext flowContext, HttpRequest request) {
                        versions.add(request.protocolVersion().toString());
                    }
                }));
        InetSocketAddress at = chained.getListenAddress();
        ChainedProxy http11 = ChainTestSupport.http(at);
        ChainedProxy h2c = new ChainedProxyAdapter() {
            @Override
            public InetSocketAddress getChainedProxyAddress() {
                return at;
            }

            @Override
            public boolean http2() {
                return true;
            }
        };
        Ways ways = new Ways(http11, h2c, new AtomicInteger());
        org.microproxy.stats.StatsRegistry stats = org.microproxy.stats.StatsRegistry.create();
        HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap().withStats(stats)
                .withSharedServerConnectionPool(true).withChainProxyManager(ways.manager()));
        String authority = "127.0.0.1:" + origin.getAddress().getPort();
        String request = "GET http://" + authority + "/ HTTP/1.1\r\nHost: " + authority + "\r\n\r\n";
        try (Socket client = ChainTestSupport.open(proxy.getListenAddress())) {
            TestSupport.write(client.getOutputStream(), request);
            body(client.getInputStream());
        }
        // (The client is gone: its connection to the proxy is the pool's.)
        awaitPooled(proxy);
        ways.use().set(1);
        try (Socket client = ChainTestSupport.open(proxy.getListenAddress())) {
            TestSupport.write(client.getOutputStream(), request);
            body(client.getInputStream());
        }
        assertEquals(2, versions.size(), versions.toString());
        org.junit.jupiter.api.Assertions.assertNotEquals("HTTP/1.1", versions.get(1), versions.toString());
    }

    /** Whether the current call comes from {@code method} of the proxy's client connection. */
    private static boolean calledFrom(String method) {
        return java.util.Arrays.stream(Thread.currentThread().getStackTrace())
                .anyMatch(f -> f.getClassName().endsWith("ClientConnection") && f.getMethodName().equals(method));
    }

    /**
     * A chained proxy whose getter throws as a pooled connection to it would be leased: it throws
     * before the pool hands the connection over, which stays pooled for the next client.
     */
    @Test
    void aProxyWhoseGetterThrowsAsItsPooledConnectionIsLeasedLeavesItPooled() throws Exception {
        HttpServer origin = wayOrigin();
        HttpProxyServer forwarding = proxies.start(TestBootstrap.bootstrap());
        InetSocketAddress at = forwarding.getListenAddress();
        java.util.concurrent.atomic.AtomicBoolean armed = new java.util.concurrent.atomic.AtomicBoolean();
        java.util.concurrent.atomic.AtomicBoolean thrown = new java.util.concurrent.atomic.AtomicBoolean();
        ChainedProxy throwing = new ChainedProxyAdapter() {
            @Override
            public InetSocketAddress getChainedProxyAddress() {
                if (armed.get() && calledFrom("lease") && calledFrom("routeKey")
                        && thrown.compareAndSet(false, true)) {
                    throw new IllegalStateException("the address is gone");
                }
                return at;
            }
        };
        org.microproxy.stats.StatsRegistry stats = org.microproxy.stats.StatsRegistry.create();
        HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap().withStats(stats)
                .withSharedServerConnectionPool(true)
                .withChainProxyManager((request, queue, details) -> queue.add(throwing)));
        String authority = "127.0.0.1:" + origin.getAddress().getPort();
        String request = "GET http://" + authority + "/ HTTP/1.1\r\nHost: " + authority + "\r\n\r\n";
        String total = cluster(at).replace("upstream_cx_active", "upstream_cx_total");
        for (int i = 0; i < 3; i++) {
            // (The last client's connection is pooled once its exchange gives it back, after the response.)
            if (i > 0) awaitPooled(proxy);
            armed.set(i == 1);
            try (Socket client = ChainTestSupport.open(proxy.getListenAddress())) {
                client.setSoTimeout(30_000);
                TestSupport.write(client.getOutputStream(), request);
                if (i == 1) {
                    assertEquals(-1, client.getInputStream().read(), "the failed request ends the client's connection");
                } else {
                    body(client.getInputStream());
                }
            }
        }
        org.junit.jupiter.api.Assertions.assertTrue(thrown.get());
        assertEquals(1, MetricsAssertions.value(stats, total), "the pooled connection serves the last client");
    }

    /**
     * A pooled connection made through a plain proxy spelled one way (A), which outlier detection
     * then ejected, and an answer that gives it spelled another way (B): the lease under B's
     * spelling, whose pool key is the same numeric address, does not take A's connection.
     */
    @Test
    void aPooledConnectionMadeThroughAnEjectedSpellingIsNotLeasedForAnother() throws Exception {
        HttpServer origin = wayOrigin();
        HttpProxyServer forwarding = proxies.start(TestBootstrap.bootstrap());
        int port = forwarding.getListenAddress().getPort();
        java.net.InetAddress loopback = java.net.InetAddress.getByAddress("localhost", new byte[] {127, 0, 0, 1});
        InetSocketAddress atA = new InetSocketAddress(loopback, port);
        InetSocketAddress atB = new InetSocketAddress("127.0.0.1", port);
        ChainedProxy wayA = ChainTestSupport.http(atA);
        ChainedProxy wayB = ChainTestSupport.http(atB);
        java.util.concurrent.atomic.AtomicBoolean second = new java.util.concurrent.atomic.AtomicBoolean();
        org.microproxy.stats.StatsRegistry stats = org.microproxy.stats.StatsRegistry.create();
        HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap().withStats(stats)
                .withSharedServerConnectionPool(true)
                .withChainProxyManager((request, queue, details) -> queue.add(second.get() ? wayB : wayA))
                .withOutlierDetection(org.microproxy.OutlierDetection.builder().consecutive5xx(1)
                        .maxEjectionPercent(100).build()));
        String authority = "127.0.0.1:" + origin.getAddress().getPort();
        String request = "GET http://" + authority + "/ HTTP/1.1\r\nHost: " + authority + "\r\n\r\n";
        for (int i = 0; i < 2; i++) {
            if (i == 1) {
                // (Pooled once the first client's exchange gives it back, then ejected.)
                awaitPooled(proxy);
                org.microproxy.impl.OutlierDetectionProbe.result(proxy, wayA, authority, 500, List.of(wayA));
                assertTrue(org.microproxy.impl.OutlierDetectionProbe.ejected(proxy, wayA, authority), "A ejected");
                assertFalse(org.microproxy.impl.OutlierDetectionProbe.ejected(proxy, wayB, authority), "B not");
                second.set(true);
            }
            try (Socket client = ChainTestSupport.open(proxy.getListenAddress())) {
                client.setSoTimeout(30_000);
                TestSupport.write(client.getOutputStream(), request);
                body(client.getInputStream());
            }
        }
        String totalB = cluster(atB).replace("upstream_cx_active", "upstream_cx_total");
        assertEquals(1, MetricsAssertions.value(stats, totalB), "a connection of B's own");
        MetricsAssertions.awaitValue(stats, cluster(atA), 0);
    }

    /**
     * A pooled connection made through a proxy spelled one way (A) and taken for the same proxy
     * spelled another way (B): outlier detection judges one upstream, A, so that at 50% it is the
     * one of one that may not go, not one of two.
     */
    @Test
    void aPooledConnectionTakenForAnotherSpellingOfItsProxyIsOneUpstreamInTheEjectionPercent() throws Exception {
        oneUpstreamInTheEjectionPercent("once");
    }

    /**
     * As {@link #aPooledConnectionTakenForAnotherSpellingOfItsProxyIsOneUpstreamInTheEjectionPercent},
     * the manager offering that other spelling twice, as two objects: still one upstream.
     */
    @Test
    void twoObjectsOfTheOtherSpellingAreStillOneUpstreamInTheEjectionPercent() throws Exception {
        oneUpstreamInTheEjectionPercent("twice");
    }

    /**
     * As {@link #aPooledConnectionTakenForAnotherSpellingOfItsProxyIsOneUpstreamInTheEjectionPercent},
     * the manager offering besides another proxy under that spelling, at another address: two
     * upstreams, so that at 50% the one that failed may go.
     */
    @Test
    void anotherAddressUnderTheOtherSpellingIsAnotherUpstreamInTheEjectionPercent() throws Exception {
        oneUpstreamInTheEjectionPercent("address");
    }

    /**
     * As {@link #aPooledConnectionTakenForAnotherSpellingOfItsProxyIsOneUpstreamInTheEjectionPercent},
     * the other spelling offered twice, the second object with other credentials: one upstream
     * still, as outlier detection tells upstreams apart by address.
     */
    @Test
    void theOtherSpellingWithOtherCredentialsIsStillOneUpstreamInTheEjectionPercent() throws Exception {
        oneUpstreamInTheEjectionPercent("user");
    }

    /** With the other spelling: once, twice (two objects), with another address under it, or with another user. */
    private void oneUpstreamInTheEjectionPercent(String mode) throws Exception {
        boolean twice = !mode.equals("address");
        HttpServer origin = TestSupport.origin(TestSupport.fixed(200, "ok"));
        closeables.add(() -> origin.stop(0));
        FailingProxy failing = FailingProxy.http("A");
        closeables.add(failing);
        int port = failing.port();
        java.net.InetAddress loopback = java.net.InetAddress.getByAddress("localhost", new byte[] {127, 0, 0, 1});
        InetSocketAddress atA = new InetSocketAddress(loopback, port);
        InetSocketAddress atB = new InetSocketAddress("127.0.0.1", port);
        boolean users = mode.equals("user");
        ChainedProxy wayA = users ? withUser(atA, "a") : ChainTestSupport.http(atA);
        ChainedProxy wayB = users ? withUser(atB, "a") : ChainTestSupport.http(atB);
        // (Never connected to: the first route has a connection.)
        ChainedProxy wayB2 = users ? withUser(atB, "b") : twice ? ChainTestSupport.http(atB)
                : ChainTestSupport.http(new InetSocketAddress(
                        java.net.InetAddress.getByAddress("127.0.0.1", new byte[] {127, 0, 0, 2}), port));
        java.util.concurrent.atomic.AtomicBoolean second = new java.util.concurrent.atomic.AtomicBoolean();
        org.microproxy.stats.StatsRegistry stats = org.microproxy.stats.StatsRegistry.create();
        HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap().withStats(stats)
                .withSharedServerConnectionPool(true)
                .withIdleConnectionTimeout(java.time.Duration.ofMillis(500)).withConnectTimeout(300)
                .withChainProxyManager((request, queue, details) -> {
                    queue.add(second.get() ? wayB : wayA);
                    if (second.get() && !mode.equals("once")) queue.add(wayB2);
                })
                .withOutlierDetection(org.microproxy.OutlierDetection.builder().consecutive5xx(1)
                        .maxEjectionPercent(50).build()));
        String authority = "127.0.0.1:" + origin.getAddress().getPort();
        String request = "GET http://" + authority + "/ HTTP/1.1\r\nHost: " + authority + "\r\n\r\n";
        for (int i = 0; i < 2; i++) {
            // (The last client's connection is pooled once its exchange gives it back, after the response.)
            if (i > 0) awaitPooled(proxy);
            second.set(i == 1);
            // (Then it answers nothing any more, on that connection or another.)
            if (i == 1) failing.state = FailingProxy.State.SILENT;
            try (Socket client = ChainTestSupport.open(proxy.getListenAddress())) {
                client.setSoTimeout(30_000);
                TestSupport.write(client.getOutputStream(), request);
                String head = TestSupport.readUntil(client.getInputStream(), "\r\n\r\n");
                assertEquals(i == 0 ? 200 : 504, ChainTestSupport.status(head), head);
            }
        }
        MetricsAssertions.awaitValue(stats, cluster(atA).replace("upstream_cx_active", "outlier_detection.ejections_detected_consecutive_5xx"), 1);
        String overflow = cluster(atA).replace("upstream_cx_active", "outlier_detection.ejections_overflow");
        // (What the detection leads to is decided after it is counted.)
        if (twice) MetricsAssertions.awaitValue(stats, overflow, 1);
        else TestSupport.eventually("ejected", () -> org.microproxy.impl.OutlierDetectionProbe.ejected(proxy, wayA, authority));
        // Both through A's one connection; the second one's failure is detected.
        assertEquals(1, MetricsAssertions.value(stats, cluster(atA).replace("upstream_cx_active", "upstream_cx_total")));
        assertEquals(0, MetricsAssertions.value(stats, cluster(atB).replace("upstream_cx_active", "upstream_cx_total")));
        // (With another upstream offered, the detection may eject A: one of two.)
        assertEquals(twice ? 1 : 0, MetricsAssertions.value(stats, overflow), stats.metrics().stream()
                .filter(m -> m.name().contains("outlier") || m.name().contains("cx_total")).map(Object::toString).toList().toString());
        assertEquals(!twice, org.microproxy.impl.OutlierDetectionProbe.ejected(proxy, wayA, authority));
    }

    /** An HTTP chained proxy at {@code address} that authenticates as {@code user}. */
    private static ChainedProxy withUser(InetSocketAddress address, String user) {
        return new org.microproxy.ChainedProxyAdapter() {
            @Override
            public InetSocketAddress getChainedProxyAddress() {
                return address;
            }

            @Override
            public String getUsername() {
                return user;
            }

            @Override
            public String getPassword() {
                return user + "-pw";
            }
        };
    }

    /**
     * Only the getters a connection uses are read: a SOCKS4 proxy's {@code http2()}, and an
     * anonymous HTTP proxy's {@code getPassword()}, are not.
     */
    @Test
    void aProxysGettersTheConnectionDoesNotUseAreNotRead() throws Exception {
        HttpServer origin = wayOrigin();
        String authority = "127.0.0.1:" + origin.getAddress().getPort();
        SocksServer socks = new SocksServer(null, null);
        closeables.add(socks::close);
        HttpProxyServer forwarding = proxies.start(TestBootstrap.bootstrap());
        ChainedProxy socks4 = new ChainedProxyAdapter() {
            @Override
            public InetSocketAddress getChainedProxyAddress() {
                return socks.address();
            }

            @Override
            public ChainedProxyType getChainedProxyType() {
                return ChainedProxyType.SOCKS4;
            }

            @Override
            public boolean http2() {
                throw new IllegalStateException("not for SOCKS");
            }
        };
        ChainedProxy anonymous = new ChainedProxyAdapter() {
            @Override
            public InetSocketAddress getChainedProxyAddress() {
                return forwarding.getListenAddress();
            }

            @Override
            public String getPassword() {
                throw new IllegalStateException("no user");
            }
        };
        for (ChainedProxy way : List.of(socks4, anonymous)) {
            HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap()
                    .withChainProxyManager((request, queue, details) -> queue.add(way)));
            try (Socket client = ChainTestSupport.open(proxy.getListenAddress())) {
                TestSupport.write(client.getOutputStream(), "GET http://" + authority + "/ HTTP/1.1\r\nHost: "
                        + authority + "\r\n\r\n");
                assertEquals("null", body(client.getInputStream()));
            }
        }
    }

    /**
     * A chained proxy whose credentials change between reads: the pooled connection made through it
     * is filed under the credentials it was made with, which the next client with them reuses.
     */
    @Test
    void aConnectionIsPooledUnderTheCredentialsItWasMadeWith() throws Exception {
        HttpServer origin = wayOrigin();
        HttpProxyServer forwarding = proxies.start(TestBootstrap.bootstrap());
        InetSocketAddress at = forwarding.getListenAddress();
        // (The route key's read says one user, every other read another.)
        ChainedProxy flipping = new ChainedProxyAdapter() {
            @Override
            public InetSocketAddress getChainedProxyAddress() {
                return at;
            }

            @Override
            public String getUsername() {
                return calledFrom("routeKey") ? "first" : "second";
            }

            @Override
            public String getPassword() {
                return "secret";
            }
        };
        ChainedProxy steady = new ChainedProxyAdapter() {
            @Override
            public InetSocketAddress getChainedProxyAddress() {
                return at;
            }

            @Override
            public String getUsername() {
                return "second";
            }

            @Override
            public String getPassword() {
                return "secret";
            }
        };
        java.util.concurrent.atomic.AtomicBoolean useSteady = new java.util.concurrent.atomic.AtomicBoolean();
        org.microproxy.stats.StatsRegistry stats = org.microproxy.stats.StatsRegistry.create();
        HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap().withStats(stats)
                .withSharedServerConnectionPool(true)
                .withChainProxyManager((request, queue, details) -> queue.add(useSteady.get() ? steady : flipping)));
        String authority = "127.0.0.1:" + origin.getAddress().getPort();
        String request = "GET http://" + authority + "/ HTTP/1.1\r\nHost: " + authority + "\r\n\r\n";
        String total = cluster(at).replace("upstream_cx_active", "upstream_cx_total");
        for (int i = 0; i < 2; i++) {
            // (The last client's connection is pooled once its exchange gives it back, after the response.)
            if (i > 0) awaitPooled(proxy);
            useSteady.set(i == 1);
            try (Socket client = ChainTestSupport.open(proxy.getListenAddress())) {
                TestSupport.write(client.getOutputStream(), request);
                body(client.getInputStream());
            }
        }
        assertEquals(1, MetricsAssertions.value(stats, total), "the second client reuses the first's connection");
    }

    /**
     * The same plain chained proxy spelled another way ({@code localhost}, then {@code 127.0.0.1})
     * is the same proxy: its answer takes the HTTP/2 connection to the origin made through the first
     * spelling, no new one.
     */
    @Test
    void anHttp2ConnectionThroughAPlainProxySpelledAnotherWayIsTheNewAnswers() throws Exception {
        H2TestOrigin origin = new H2TestOrigin(Http2ChainedProxyTest.originCa.serverContext("localhost", "127.0.0.1"),
                stream -> stream.respond(200, true, "content-length", "0"));
        closeables.add(origin::close);
        try (ChainTestSupport.RecordingConnectProxy a = new ChainTestSupport.RecordingConnectProxy()) {
            int port = a.address().getPort();
            java.net.InetAddress loopback = java.net.InetAddress.getByAddress("localhost", new byte[] {127, 0, 0, 1});
            Ways ways = new Ways(ChainTestSupport.http(new InetSocketAddress(loopback, port)),
                    ChainTestSupport.http(new InetSocketAddress("127.0.0.1", port)), new AtomicInteger());
            HttpProxyServer proxy = intercepting(ways.manager());
            String target = "localhost:" + origin.port();
            try (Socket client = ChainTestSupport.open(proxy.getListenAddress())) {
                assertEquals(200, ChainTestSupport.status(ChainTestSupport.connect(client, target)));
                SSLSocket tls = (SSLSocket) Http2ChainedProxyTest.proxyCa.clientContext().getSocketFactory()
                        .createSocket(client, "localhost", origin.port(), true);
                tls.startHandshake();
                int before = 0;
                for (int i = 0; i < 5; i++) {
                    if (i == 2) {
                        before = a.firstHeads.size();
                        ways.use().set(1);
                    }
                    TestSupport.write(tls.getOutputStream(), "GET /" + i + " HTTP/1.1\r\nHost: " + target + "\r\n\r\n");
                    assertEquals("", body(tls.getInputStream()));
                }
                assertEquals(before, a.firstHeads.size(), a.firstHeads.toString());
            }
        }
    }

    /**
     * Two spellings of the same plain chained proxy, alternating: they share one HTTP/2 connection
     * to the origin, neither retiring it.
     */
    @Test
    void twoSpellingsOfAPlainProxyAlternatingShareOneHttp2Connection() throws Exception {
        H2TestOrigin origin = new H2TestOrigin(Http2ChainedProxyTest.originCa.serverContext("localhost", "127.0.0.1"),
                stream -> stream.respond(200, true, "content-length", "0"));
        closeables.add(origin::close);
        try (ChainTestSupport.RecordingConnectProxy a = new ChainTestSupport.RecordingConnectProxy()) {
            int port = a.address().getPort();
            java.net.InetAddress loopback = java.net.InetAddress.getByAddress("localhost", new byte[] {127, 0, 0, 1});
            Ways ways = new Ways(ChainTestSupport.http(new InetSocketAddress(loopback, port)),
                    ChainTestSupport.http(new InetSocketAddress("127.0.0.1", port)), new AtomicInteger());
            HttpProxyServer proxy = intercepting(ways.manager());
            String target = "localhost:" + origin.port();
            List<Integer> connects = new ArrayList<>();
            try (Socket client = ChainTestSupport.open(proxy.getListenAddress())) {
                assertEquals(200, ChainTestSupport.status(ChainTestSupport.connect(client, target)));
                SSLSocket tls = (SSLSocket) Http2ChainedProxyTest.proxyCa.clientContext().getSocketFactory()
                        .createSocket(client, "localhost", origin.port(), true);
                tls.startHandshake();
                for (int i = 0; i < 6; i++) {
                    ways.use().set(i % 2);
                    TestSupport.write(tls.getOutputStream(), "GET /" + i + " HTTP/1.1\r\nHost: " + target + "\r\n\r\n");
                    assertEquals("", body(tls.getInputStream()));
                    connects.add(a.firstHeads.size());
                }
            }
            // (The first request makes the connection; none is made after.)
            int made = connects.get(0);
            assertEquals(List.of(made, made, made, made, made, made), connects, a.firstHeads.toString());
        }
    }

    /**
     * An answer that puts another spelling (B) of a plain proxy before the one whose HTTP/2
     * connection is kept (A): the request goes on that connection, the proxy's, its stream given B,
     * the answer's first candidate.
     */
    @Test
    void anAnswerPuttingAnotherSpellingOfAPlainProxyFirstGoesOnItsHttp2ConnectionAsThatSpelling() throws Exception {
        H2TestOrigin origin = new H2TestOrigin(Http2ChainedProxyTest.originCa.serverContext("localhost", "127.0.0.1"),
                stream -> stream.respond(200, true, "content-length", "0"));
        closeables.add(origin::close);
        try (ChainTestSupport.RecordingConnectProxy a = new ChainTestSupport.RecordingConnectProxy()) {
            int port = a.address().getPort();
            java.net.InetAddress loopback = java.net.InetAddress.getByAddress("localhost", new byte[] {127, 0, 0, 1});
            ChainedProxy wayA = ChainTestSupport.http(new InetSocketAddress(loopback, port));
            ChainedProxy wayB = ChainTestSupport.http(new InetSocketAddress("127.0.0.1", port));
            java.util.concurrent.atomic.AtomicBoolean bFirst = new java.util.concurrent.atomic.AtomicBoolean();
            List<ChainedProxy> sentWith = new CopyOnWriteArrayList<>();
            HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap()
                    .withChainProxyManager((request, queue, details) -> {
                        if (bFirst.get()) queue.add(wayB);
                        queue.add(wayA);
                    })
                    .plusActivityTracker(new ActivityTrackerAdapter() {
                        @Override
                        public void requestSentToServer(org.microproxy.FullFlowContext flowContext, HttpRequest request) {
                            if ("GET".equals(request.method().name())) sentWith.add(flowContext.getChainedProxy());
                        }
                    })
                    .withManInTheMiddle(new CertificateAuthorityMitmManager(Http2ChainedProxyTest.proxyCa,
                            Http2ChainedProxyTest.originCa.clientContext())));
            String target = "localhost:" + origin.port();
            try (Socket client = ChainTestSupport.open(proxy.getListenAddress())) {
                assertEquals(200, ChainTestSupport.status(ChainTestSupport.connect(client, target)));
                SSLSocket tls = (SSLSocket) Http2ChainedProxyTest.proxyCa.clientContext().getSocketFactory()
                        .createSocket(client, "localhost", origin.port(), true);
                tls.startHandshake();
                int before = 0;
                for (int i = 0; i < 3; i++) {
                    if (i == 2) {
                        before = a.firstHeads.size();
                        bFirst.set(true);
                    }
                    TestSupport.write(tls.getOutputStream(), "GET /" + i + " HTTP/1.1\r\nHost: " + target + "\r\n\r\n");
                    assertEquals("", body(tls.getInputStream()));
                }
                assertEquals(before, a.firstHeads.size(), "no new connection");
            }
            assertEquals(List.of(wayA, wayA, wayB), sentWith);
        }
    }

    /**
     * An answer whose first proxy's getters throw ([a broken proxy, a healthy one]), on a connection
     * of the client's own: the request fails over to the second.
     */
    @Test
    void aFirstProxyWhoseGetterThrowsFailsOverToTheNext() throws Exception {
        HttpServer origin = wayOrigin();
        Ways ways = forwardingWays();
        InetSocketAddress at = ways.a().getChainedProxyAddress();
        ChainedProxy broken = new ChainedProxyAdapter() {
            @Override
            public InetSocketAddress getChainedProxyAddress() {
                return at;
            }

            @Override
            public InetSocketAddress getLocalAddress() {
                throw new IllegalStateException("broken");
            }
        };
        HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap().withChainProxyManager((request, queue, details) -> {
            queue.add(broken);
            queue.add(ways.b());
        }));
        String authority = "127.0.0.1:" + origin.getAddress().getPort();
        try (Socket client = ChainTestSupport.open(proxy.getListenAddress())) {
            TestSupport.write(client.getOutputStream(), "GET http://" + authority + "/ HTTP/1.1\r\nHost: " + authority
                    + "\r\n\r\n");
            assertEquals("b", body(client.getInputStream()));
        }
    }

    /**
     * A session's connection made through a plain proxy spelled one way (A), and an answer that
     * gives it spelled another way (B), which outlier detection ejected, then another proxy (C): the
     * request goes through C, not on the connection at hand.
     */
    @Test
    void aConnectionAtHandThroughAnEjectedSpellingOfItsProxyIsNotReused() throws Exception {
        HttpsServer origin = okOrigin();
        String target = "localhost:" + origin.getAddress().getPort();
        try (ChainTestSupport.RecordingConnectProxy a = new ChainTestSupport.RecordingConnectProxy();
                ChainTestSupport.RecordingConnectProxy c = new ChainTestSupport.RecordingConnectProxy()) {
            int port = a.address().getPort();
            java.net.InetAddress loopback = java.net.InetAddress.getByAddress("localhost", new byte[] {127, 0, 0, 1});
            ChainedProxy wayA = ChainTestSupport.http(new InetSocketAddress(loopback, port));
            ChainedProxy wayB = ChainTestSupport.http(new InetSocketAddress("127.0.0.1", port));
            ChainedProxy wayC = ChainTestSupport.http(c.address());
            java.util.concurrent.atomic.AtomicBoolean second = new java.util.concurrent.atomic.AtomicBoolean();
            HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap()
                    .withChainProxyManager((request, queue, details) -> {
                        if (second.get()) {
                            queue.add(wayB);
                            queue.add(wayC);
                        } else {
                            queue.add(wayA);
                        }
                    })
                    .withOutlierDetection(org.microproxy.OutlierDetection.builder().consecutive5xx(1)
                            .maxEjectionPercent(100).build())
                    .withManInTheMiddle(new CertificateAuthorityMitmManager(Http2ChainedProxyTest.proxyCa,
                            Http2ChainedProxyTest.originCa.clientContext())));
            try (Socket client = ChainTestSupport.open(proxy.getListenAddress())) {
                SSLSocket tls = session(client, origin);
                TestSupport.write(tls.getOutputStream(), "GET /0 HTTP/1.1\r\nHost: " + target + "\r\n\r\n");
                assertEquals("ok", body(tls.getInputStream()));
                org.microproxy.impl.OutlierDetectionProbe.result(proxy, wayB, target, 500, List.of(wayB, wayC));
                assertTrue(org.microproxy.impl.OutlierDetectionProbe.ejected(proxy, wayB, target), "B ejected");
                assertFalse(org.microproxy.impl.OutlierDetectionProbe.ejected(proxy, wayA, target), "A not");
                second.set(true);
                TestSupport.write(tls.getOutputStream(), "GET /1 HTTP/1.1\r\nHost: " + target + "\r\n\r\n");
                assertEquals("ok", body(tls.getInputStream()));
            }
            assertEquals(1, a.firstHeads.size(), a.firstHeads.toString());
            assertEquals(1, c.firstHeads.size(), c.firstHeads.toString());
        }
    }

    /**
     * The other way round: a session's connection made through a plain proxy spelled one way (A),
     * which outlier detection then ejected, and an answer that gives it spelled another way (B): the
     * request goes on a new connection through B, not on A's.
     */
    @Test
    void aConnectionAtHandMadeThroughAnEjectedSpellingIsNotReusedForAnother() throws Exception {
        HttpsServer origin = okOrigin();
        String target = "localhost:" + origin.getAddress().getPort();
        try (ChainTestSupport.RecordingConnectProxy a = new ChainTestSupport.RecordingConnectProxy()) {
            int port = a.address().getPort();
            java.net.InetAddress loopback = java.net.InetAddress.getByAddress("localhost", new byte[] {127, 0, 0, 1});
            ChainedProxy wayA = ChainTestSupport.http(new InetSocketAddress(loopback, port));
            ChainedProxy wayB = ChainTestSupport.http(new InetSocketAddress("127.0.0.1", port));
            java.util.concurrent.atomic.AtomicBoolean second = new java.util.concurrent.atomic.AtomicBoolean();
            HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap()
                    .withChainProxyManager((request, queue, details) -> queue.add(second.get() ? wayB : wayA))
                    .withOutlierDetection(org.microproxy.OutlierDetection.builder().consecutive5xx(1)
                            .maxEjectionPercent(100).build())
                    .withManInTheMiddle(new CertificateAuthorityMitmManager(Http2ChainedProxyTest.proxyCa,
                            Http2ChainedProxyTest.originCa.clientContext())));
            try (Socket client = ChainTestSupport.open(proxy.getListenAddress())) {
                SSLSocket tls = session(client, origin);
                TestSupport.write(tls.getOutputStream(), "GET /0 HTTP/1.1\r\nHost: " + target + "\r\n\r\n");
                assertEquals("ok", body(tls.getInputStream()));
                org.microproxy.impl.OutlierDetectionProbe.result(proxy, wayA, target, 500, List.of(wayA));
                assertTrue(org.microproxy.impl.OutlierDetectionProbe.ejected(proxy, wayA, target), "A ejected");
                assertFalse(org.microproxy.impl.OutlierDetectionProbe.ejected(proxy, wayB, target), "B not");
                second.set(true);
                TestSupport.write(tls.getOutputStream(), "GET /1 HTTP/1.1\r\nHost: " + target + "\r\n\r\n");
                assertEquals("ok", body(tls.getInputStream()));
            }
            assertEquals(2, a.firstHeads.size(), a.firstHeads.toString());
        }
    }

    /**
     * An HTTP/2 connection through a hop whose tunnel the manager now routes elsewhere is retired as
     * the next request looks for one: the old route's proxy's disconnected() throwing as the tunnel
     * closes fails no request.
     */
    @Test
    void aRetiredConnectionsProxyThatThrowsAsItDisconnectsFailsNoRequest() throws Exception {
        H2TestOrigin origin = new H2TestOrigin(Http2ChainedProxyTest.originCa.serverContext("localhost", "127.0.0.1"),
                stream -> stream.respond(200, true, "content-length", "0"));
        closeables.add(origin::close);
        try (ChainTestSupport.RecordingConnectProxy hop = new ChainTestSupport.RecordingConnectProxy();
                ChainTestSupport.RecordingConnectProxy a = new ChainTestSupport.RecordingConnectProxy();
                ChainTestSupport.RecordingConnectProxy b = new ChainTestSupport.RecordingConnectProxy()) {
            AtomicInteger disconnects = new AtomicInteger();
            ChainedProxy wayA = new ChainedProxyAdapter() {
                @Override
                public InetSocketAddress getChainedProxyAddress() {
                    return a.address();
                }

                @Override
                public void disconnected() {
                    disconnects.incrementAndGet();
                    throw new IllegalStateException("disconnected");
                }
            };
            Ways ways = new Ways(wayA, ChainTestSupport.http(b.address()), new AtomicInteger());
            HttpProxyServer proxy = intercepting(ways.manager());
            String target = "localhost:" + origin.port();
            try (Socket client = ChainTestSupport.open(proxy.getListenAddress())) {
                assertEquals(200, ChainTestSupport.status(
                        ChainTestSupport.connect(client, "127.0.0.1:" + hop.address().getPort())));
                TestSupport.write(client.getOutputStream(),
                        "CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\n\r\n");
                assertEquals(200, ChainTestSupport.status(TestSupport.readUntil(client.getInputStream(), "\r\n\r\n")));
                SSLSocket tls = (SSLSocket) Http2ChainedProxyTest.proxyCa.clientContext().getSocketFactory()
                        .createSocket(client, "localhost", origin.port(), true);
                tls.startHandshake();
                for (int i = 0; i < 3; i++) {
                    if (i == 2) ways.use().set(1);
                    TestSupport.write(tls.getOutputStream(), "GET /" + i + " HTTP/1.1\r\nHost: " + target + "\r\n\r\n");
                    assertEquals("", body(tls.getInputStream()));
                }
            }
            assertEquals(List.of(1, 1), List.of(a.firstHeads.size(), b.firstHeads.size()));
            TestSupport.eventually("A's connection closed", () -> disconnects.get() > 0);
        }
    }

    /**
     * An answer whose fallback's getters throw ([a healthy proxy, a broken one]): the requests go
     * through the first, on its HTTP/2 connection, the broken one never connected to.
     */
    @Test
    void aFallbackWhoseGettersThrowLeavesTheRequestsThroughTheFirst() throws Exception {
        H2TestOrigin origin = new H2TestOrigin(Http2ChainedProxyTest.originCa.serverContext("localhost", "127.0.0.1"),
                stream -> stream.respond(200, true, "content-length", "0"));
        closeables.add(origin::close);
        try (ChainTestSupport.RecordingConnectProxy a = new ChainTestSupport.RecordingConnectProxy()) {
            ChainedProxy healthy = ChainTestSupport.http(a.address());
            ChainedProxy broken = () -> {
                throw new IllegalStateException("broken");
            };
            HttpProxyServer proxy = intercepting((request, queue, details) -> {
                queue.add(healthy);
                queue.add(broken);
            });
            String target = "localhost:" + origin.port();
            try (Socket client = ChainTestSupport.open(proxy.getListenAddress())) {
                assertEquals(200, ChainTestSupport.status(ChainTestSupport.connect(client, target)));
                SSLSocket tls = (SSLSocket) Http2ChainedProxyTest.proxyCa.clientContext().getSocketFactory()
                        .createSocket(client, "localhost", origin.port(), true);
                tls.startHandshake();
                for (int i = 0; i < 3; i++) {
                    TestSupport.write(tls.getOutputStream(), "GET /" + i + " HTTP/1.1\r\nHost: " + target + "\r\n\r\n");
                    assertEquals("", body(tls.getInputStream()));
                }
            }
            assertEquals(1, a.firstHeads.size(), a.firstHeads.toString());
        }
    }

    /**
     * Two spellings ({@code localhost}, {@code 127.0.0.1}) of a chained proxy reached over TLS,
     * whose name its TLS uses (SNI, the certificate check): each its own proxy, alternating, with an
     * HTTP/2 connection to the origin of its own, neither retiring the other's.
     */
    @Test
    void twoSpellingsOfATlsProxyAlternatingEachKeepTheirOwnHttp2Connection() throws Exception {
        H2TestOrigin origin = new H2TestOrigin(Http2ChainedProxyTest.originCa.serverContext("localhost", "127.0.0.1"),
                stream -> stream.respond(200, true, "content-length", "0"));
        closeables.add(origin::close);
        Http2ChainedProxyTest.Received received = new Http2ChainedProxyTest.Received();
        HttpProxyServer chained = proxies.start(TestBootstrap.bootstrap().withProxyAlias("chained")
                .withSslContextSource(() -> Http2ChainedProxyTest.proxyCa.serverContext("127.0.0.1", "localhost"))
                .plusActivityTracker(received));
        int port = chained.getListenAddress().getPort();
        javax.net.ssl.SSLContext context = Http2ChainedProxyTest.proxyCa.clientContext();
        java.net.InetAddress loopback = java.net.InetAddress.getByAddress("localhost", new byte[] {127, 0, 0, 1});
        Ways ways = new Ways(ChainTestSupport.encrypted(new InetSocketAddress(loopback, port), context),
                ChainTestSupport.encrypted(new InetSocketAddress("127.0.0.1", port), context), new AtomicInteger());
        HttpProxyServer proxy = intercepting(ways.manager());
        String target = "localhost:" + origin.port();
        List<Long> connects = new ArrayList<>();
        try (Socket client = ChainTestSupport.open(proxy.getListenAddress())) {
            assertEquals(200, ChainTestSupport.status(ChainTestSupport.connect(client, target)));
            SSLSocket tls = (SSLSocket) Http2ChainedProxyTest.proxyCa.clientContext().getSocketFactory()
                    .createSocket(client, "localhost", origin.port(), true);
            tls.startHandshake();
            for (int i = 0; i < 6; i++) {
                ways.use().set(i % 2);
                TestSupport.write(tls.getOutputStream(), "GET /" + i + " HTTP/1.1\r\nHost: " + target + "\r\n\r\n");
                assertEquals("", body(tls.getInputStream()));
                connects.add(received.requests.stream().filter(r -> r.line().startsWith("CONNECT ")).count());
            }
        }
        // (Each spelling's first request makes its connection; none is made after.)
        assertEquals(List.of(1L, 2L, 2L, 2L, 2L, 2L), connects, received.lines().toString());
    }
}

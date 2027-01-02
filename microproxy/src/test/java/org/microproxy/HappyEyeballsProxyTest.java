package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;
import static org.microproxy.MetricsAssertions.value;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.net.UnknownHostException;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import javax.net.ssl.SSLSocket;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.microproxy.impl.ClusterHealthProbe;
import org.microproxy.stats.StatsRegistry;
import org.microproxy.tls.CertificateAuthority;
import org.microproxy.tls.CertificateAuthorityMitmManager;

/**
 * A name with several addresses, end to end: the servers here are at {@code 127.0.0.1}, and {@code
 * two.test} is at {@code ::1} first, where nothing listens on their ports (or, for {@link
 * #blackHole}, nobody answers).
 */
@Timeout(value = 90, unit = TimeUnit.SECONDS)
class HappyEyeballsProxyTest {

    private static final CertificateAuthority ORIGIN_CA = CertificateAuthority.generate("Addresses Origin CA");
    private static final CertificateAuthority PROXY_CA = CertificateAuthority.generate("Addresses Proxy CA");
    private static final String V4 = "127.0.0.1";
    private static final String V6 = "::1";

    private final List<AutoCloseable> closing = new ArrayList<>();
    private final StatsRegistry stats = StatsRegistry.create();
    private final RecordedFlows flows = new RecordedFlows();
    /** What the hooks and trackers were told of connections to servers. */
    private final List<String> events = new CopyOnWriteArrayList<>();
    private final AtomicInteger connections = new AtomicInteger();
    private final Names names = new Names();
    private HttpProxyServer proxy;

    /** A resolver that knows all addresses of its names. */
    private static final class Names implements HostResolver {
        final Map<String, List<String>> all = new ConcurrentHashMap<>();

        public List<InetSocketAddress> resolveAll(String host, int port) throws UnknownHostException {
            List<InetSocketAddress> found = new ArrayList<>();
            for (String address : all.getOrDefault(host, List.of(host))) {
                found.add(new InetSocketAddress(InetAddress.getByName(address), port));
            }
            return found;
        }

        @Override
        public InetSocketAddress resolve(String host, int port) throws UnknownHostException {
            return resolveAll(host, port).getFirst();
        }
    }

    @BeforeEach
    void name() {
        names.all.put("two.test", List.of(V6, V4));
    }

    @AfterEach
    void tearDown() throws Exception {
        if (proxy != null) proxy.abort();
        for (AutoCloseable c : closing.reversed()) c.close();
    }

    private <T extends AutoCloseable> T closing(T c) {
        closing.add(c);
        return c;
    }

    private HttpProxyServerBootstrap bootstrap() {
        return TestBootstrap.bootstrap().withPort(0).withStats(stats).withServerResolver(names).plusActivityTracker(flows);
    }

    private static CertificateAuthorityMitmManager mitm() {
        return new CertificateAuthorityMitmManager(PROXY_CA, ORIGIN_CA.clientContext());
    }

    private static void ok(Socket s) throws IOException {
        while (TestSupport.readUntil(s.getInputStream(), "\r\n\r\n").endsWith("\r\n\r\n")) {
            TestSupport.write(s.getOutputStream(), "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
        }
    }

    private TestSupport.RawServer server() throws Exception {
        return atV4Only(() -> closing(rawServer()), TestSupport.RawServer::port);
    }

    /** As {@link #server}, for a request that is to fail: it is refused at {@code ::1} at once. */
    private TestSupport.RawServer serverRefusedAtV6() throws Exception {
        return TestSupport.onFreePorts(() -> {
            TestSupport.RawServer server = closing(rawServer());
            TestSupport.hold(InetAddress.getByName(V6), server.port(), closing);
            return server;
        });
    }

    private TestSupport.RawServer rawServer() {
        return TestSupport.rawServer(s -> {
            connections.incrementAndGet();
            ok(s);
        });
    }

    /** A server at {@code 127.0.0.1} whose port nobody has at {@code ::1}. */
    private <T> T atV4Only(TestSupport.Starter<T> server, java.util.function.ToIntFunction<T> port) throws Exception {
        return TestSupport.onFreePorts(() -> {
            T started = server.start();
            TestSupport.reserve(InetAddress.getByName(V6), port.applyAsInt(started), closing);
            return started;
        });
    }

    /** The port of an HTTPS server for {@code name}. */
    private int httpsOrigin(String name, com.sun.net.httpserver.HttpHandler handler) throws Exception {
        return atV4Only(() -> {
            com.sun.net.httpserver.HttpsServer origin = TestSupport.httpsOrigin(ORIGIN_CA.serverContext(name), handler);
            closing.add(() -> origin.stop(0));
            return origin;
        }, origin -> origin.getAddress().getPort()).getAddress().getPort();
    }

    /** A server at {@code 127.0.0.1}, at whose port of {@code ::1} connections hang. */
    private TestSupport.RawServer serverBesideABlackHole() throws Exception {
        return TestSupport.onFreePorts(() -> {
            TestSupport.RawServer server = closing(rawServer());
            blackHole(V6, server.port());
            return server;
        });
    }

    /** A port where connections hang at both addresses. */
    private int blackHoles() throws Exception {
        return TestSupport.onFreePorts(() -> {
            int port = blackHole(V4, 0).getLocalPort();
            blackHole(V6, port);
            return port;
        });
    }

    private void serve(ServerSocket server) {
        Thread.ofVirtual().start(() -> {
            try (Socket s = server.accept()) {
                connections.incrementAndGet();
                ok(s);
            } catch (IOException e) {
                // over
            }
        });
    }

    private Socket client() throws IOException {
        Socket s = closing(RawProxyClient.open(proxy.getListenAddress()));
        s.setSoTimeout(60_000);
        return s;
    }

    private static String get(String url) {
        return "GET " + url + " HTTP/1.1\r\nHost: " + java.net.URI.create(url).getAuthority() + "\r\n\r\n";
    }

    private int status(String url) throws IOException {
        return RawProxyClient.exchange(client(), get(url)).status();
    }

    private ServerSocket blackHole(String address, int port) throws IOException {
        return silent(this::closing, address, port);
    }

    /** Where connections hang; {@code closing} has what it takes closed after the test. */
    static InetSocketAddress blackHole(java.util.function.Consumer<AutoCloseable> closing, String address, int port) throws IOException {
        return (InetSocketAddress) silent(closing, address, port).getLocalSocketAddress();
    }

    /** Listens on {@code port} of {@code address}, or any port for 0, where connections hang: its backlog is full. */
    private static ServerSocket silent(java.util.function.Consumer<AutoCloseable> closing, String address, int port) throws IOException {
        ServerSocket full;
        try {
            full = new ServerSocket(port, 1, InetAddress.getByName(address));
        } catch (IOException e) {
            // (Somebody else has the port: no reason to skip the test.)
            if (port != 0 && TestSupport.isLocal(InetAddress.getByName(address))) throw e;
            assumeTrue(false, "cannot listen on " + address + ": " + e);
            return null;
        }
        closing.accept(full);
        boolean saturated = false;
        for (int i = 0; i < 16 && !saturated; i++) {
            Socket s = new Socket();
            closing.accept(s);
            try {
                s.connect(full.getLocalSocketAddress(), 200);
            } catch (SocketTimeoutException e) {
                saturated = true;
            }
        }
        assumeTrue(saturated, "connections to a full backlog do not hang on this OS");
        return full;
    }

    // --- each way to a server ----------------------------------------------------------------

    private enum Way { HTTP, CONNECT, INTERCEPTED, HTTP2_CLIENT, HTTP2_SERVER, HTTPS_URL, SOCKS, CHAINED, CHAINED_CONNECT, CLUSTER }

    @ParameterizedTest
    @EnumSource(Way.class)
    void aServerIsReachedAtItsSecondAddress(Way way) throws Exception {
        switch (way) {
            case HTTP -> {
                proxy = bootstrap().start();
                assertEquals(200, status("http://two.test:" + server().port() + "/"));
            }
            case CONNECT -> {
                proxy = bootstrap().start();
                String target = "two.test:" + server().port();
                Socket s = client();
                assertEquals(200, RawProxyClient.connect(s, target).status());
                assertEquals(200, RawProxyClient.exchange(s, get("http://" + target + "/")).status());
            }
            case INTERCEPTED, HTTPS_URL, HTTP2_SERVER -> {
                proxy = bootstrap().withManInTheMiddle(mitm()).start();
                int port;
                if (way == Way.HTTP2_SERVER) {
                    port = atV4Only(() -> closing(new H2TestOrigin(ORIGIN_CA.serverContext("two.test"), s -> s.respond(200, true))),
                            H2TestOrigin::port).port();
                } else {
                    port = httpsOrigin("two.test", TestSupport.fixed(200, "ok"));
                }
                String target = "two.test:" + port;
                if (way != Way.INTERCEPTED) {
                    assertEquals(200, status("https://" + target + "/"));
                } else {
                    Socket s = client();
                    assertEquals(200, RawProxyClient.connect(s, target).status());
                    SSLSocket tls = RawProxyClient.tls(s, PROXY_CA.clientContext(), "two.test", port);
                    assertEquals(200, RawProxyClient.exchange(tls, "GET / HTTP/1.1\r\nHost: " + target + "\r\n\r\n").status());
                }
            }
            case HTTP2_CLIENT -> {
                proxy = bootstrap().withHttp2Cleartext(true).start();
                try (H2TestClient c = H2TestClient.cleartext(proxy.getListenAddress(), "two.test:" + server().port()).handshake()) {
                    c.get(1, "/");
                    assertEquals(200, c.response(1).status());
                }
            }
            case SOCKS -> {
                proxy = bootstrap().withSocksDetection(true).start();
                try (SocksClient c = new SocksClient(proxy)) {
                    c.greet(0);
                    assertEquals(0, c.connect("two.test", server().port()));
                }
            }
            case CHAINED, CHAINED_CONNECT -> {
                HttpProxyServer next = atV4Only(() -> {
                    HttpProxyServer started = TestBootstrap.bootstrap().withPort(0).start();
                    closing.add(started::abort);
                    return started;
                }, started -> started.getListenAddress().getPort());
                proxy = bootstrap().withChainProxyManager(ChainTestSupport.always(ChainTestSupport.http(
                        InetSocketAddress.createUnresolved("two.test", next.getListenAddress().getPort())))).start();
                String target = "127.0.0.1:" + server().port();
                if (way == Way.CHAINED) assertEquals(200, status("http://" + target + "/"));
                else assertEquals(200, RawProxyClient.connect(client(), target).status());
            }
            case CLUSTER -> {
                // (Its health check, too, reaches the member at its second address.)
                proxy = bootstrap().withReverseRoutes(ReverseRoutes.of(ReverseRoutes.route().to(UpstreamCluster.parse(
                        "web=http://two.test:" + server().port()
                                + " health_check:type=http,path=/,interval_ms=3600000,timeout_ms=10000")))).start();
                assertEquals("healthy", ClusterHealthProbe.flags(proxy, "web"), ClusterHealthProbe.lastFailure(proxy, "web", 0));
                assertEquals(200, RawProxyClient.exchange(client(), "GET / HTTP/1.1\r\nHost: web.test\r\n\r\n").status());
            }
        }
    }

    /** With the resolver a proxy has by default, and a server that listens on IPv6 only. */
    @Test
    void theSystemsResolverGivesAllAddresses() throws Exception {
        InetAddress[] all = InetAddress.getAllByName("localhost");
        assumeTrue(all.length > 1, "localhost has one address here");
        InetAddress last = all[all.length - 1];
        ServerSocket server = TestSupport.onFreePorts(() -> {
            ServerSocket s = closing(new ServerSocket(0, 50, last));
            for (int i = 0; i < all.length - 1; i++) TestSupport.reserve(all[i], s.getLocalPort(), closing);
            return s;
        });
        serve(server);
        proxy = TestBootstrap.bootstrap().withPort(0).start();
        assertEquals(200, status("http://localhost:" + server.getLocalPort() + "/"));
    }

    @Test
    void anAddressNobodyAnswersAtHasTheNextOneTriedBesideIt() throws Exception {
        TestSupport.RawServer server = serverBesideABlackHole();
        proxy = bootstrap().withConnectTimeout(60_000).start();
        assertEquals(200, status("http://two.test:" + server.port() + "/"));
    }

    /** HTTP/3 goes to the address that TCP found to answer. */
    @Test
    void http3GoesToTheAddressThatAnswered() throws Exception {
        H3TestOrigin h3 = closing(new H3TestOrigin(ORIGIN_CA, new InetSocketAddress(TestSupport.LOOPBACK, 0)));
        int port = httpsOrigin("origin.test", exchange -> {
            exchange.getResponseHeaders().add("Alt-Svc", "h3=\":" + h3.port() + "\"; ma=60");
            TestSupport.fixed(200, "over tcp").handle(exchange);
        });
        names.all.put("origin.test", List.of(V6, V4));
        proxy = bootstrap().withManInTheMiddle(mitm()).withHttp3Upstream(true)
                // (A handshake that a slow machine does not finish in time is tried again at once.)
                .withHttp3Options(Http3Options.builder().upstreamHandshakeTimeout(Duration.ofSeconds(3))
                        .upstreamFailureTimeout(Duration.ofMillis(1)).build()).start();
        String url = "https://origin.test:" + port + "/hello";
        assertEquals("over tcp", RawProxyClient.exchange(client(), get(url)).body());
        TestSupport.eventually("an answer over HTTP/3", () -> {
            try {
                return RawProxyClient.exchange(client(), get(url)).body().equals("hello over h3");
            } catch (IOException e) {
                throw new java.io.UncheckedIOException(e);
            }
        });
    }

    /** A proxy that takes a request and closes is asked itself: at all its addresses, as the request went to the second. */
    @Test
    void aChainedProxyIsAskedAtAllItsAddresses() throws Exception {
        AtomicInteger questions = new AtomicInteger();
        TestSupport.RawServer chained = atV4Only(() -> closing(TestSupport.rawServer(s -> {
            if (TestSupport.readUntil(s.getInputStream(), "\r\n\r\n").startsWith("OPTIONS * ")) {
                questions.incrementAndGet();
                TestSupport.write(s.getOutputStream(), "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n");
            }
        })), TestSupport.RawServer::port);
        ChainedProxy next = ChainTestSupport.http(InetSocketAddress.createUnresolved("two.test", chained.port()));
        proxy = ejecting(next).start();
        assertEquals(502, RawProxyClient.connect(client(), "server.test:443").status());
        TestSupport.eventually("a question at the address that answers", () -> questions.get() == 1);
        for (int i = 0; i < 3; i++) assertEquals(502, RawProxyClient.connect(client(), "server.test:443").status());
        assertFalse(org.microproxy.impl.OutlierDetectionProbe.ejected(proxy, next, "server.test:443"));
        assertEquals(0, value(stats, "cluster.two_test_" + chained.port() + ".outlier_detection.proxy_checks_failed"));
    }

    /** With no address that connects, nothing is asked: the failure is the proxy's at once, and it is one. */
    @Test
    void aChainedProxyWithoutALiveAddressIsHeldToItAtOnce() throws Exception {
        try (Socket none = TestSupport.refusingPort()) {
            ChainedProxy next = ChainTestSupport.http(InetSocketAddress.createUnresolved("two.test", none.getLocalPort()));
            proxy = ejecting(next).start();
            String outliers = "cluster.two_test_" + none.getLocalPort() + ".outlier_detection.";
            assertEquals(502, RawProxyClient.connect(client(), "server.test:443").status());
            assertFalse(org.microproxy.impl.OutlierDetectionProbe.ejected(proxy, next, "server.test:443"), "one failure, not two");
            assertEquals(502, RawProxyClient.connect(client(), "server.test:443").status());
            assertTrue(org.microproxy.impl.OutlierDetectionProbe.ejected(proxy, next, "server.test:443"));
            assertEquals(0, value(stats, outliers + "proxy_checks"));
        }
    }

    /** Two failures of the chained proxy take it out. */
    private HttpProxyServerBootstrap ejecting(ChainedProxy next) {
        return bootstrap().withChainProxyManager(ChainTestSupport.always(next)).withOutlierDetection(
                OutlierDetection.builder().consecutive5xx(2).consecutiveGatewayFailure(2).maxEjectionPercent(100).build());
    }

    // --- addresses that filters choose ---------------------------------------------------------

    /** Sends requests that have the field {@code To} there: {@code host:port} as it is, looked up if it is a name. */
    private HttpProxyServerBootstrap choosing(List<String> asked) {
        return bootstrap().withFiltersSource((request, flow) -> new HttpFilters() {
            private final java.util.Iterator<String> to = request.headers().getAll("To").iterator();

            @Override
            public InetSocketAddress proxyToServerResolutionStarted(String hostAndPort) {
                if (!to.hasNext()) return null;
                String next = to.next();
                asked.add(next);
                int colon = next.lastIndexOf(':');
                String host = next.substring(0, colon);
                int port = Integer.parseInt(next.substring(colon + 1));
                try {
                    return host.endsWith(".test") ? InetSocketAddress.createUnresolved(host, port)
                            : new InetSocketAddress(InetAddress.getByName(host), port);
                } catch (UnknownHostException e) {
                    throw new java.io.UncheckedIOException(e);
                }
            }
        });
    }

    private static String get(String url, String... to) {
        String request = get(url);
        return request.substring(0, request.length() - 2) + String.join("", java.util.Arrays.stream(to).map(t -> "To: " + t + "\r\n").toList()) + "\r\n";
    }

    /** An address is what the filter wants: the name's others are not tried in its place. */
    @Test
    void anAddressThatAFilterChoseIsTheOnlyOne() throws Exception {
        int port = serverRefusedAtV6().port();
        List<String> asked = new CopyOnWriteArrayList<>();
        proxy = choosing(asked).start();
        String url = "http://two.test:" + port + "/";
        assertEquals(502, RawProxyClient.exchange(client(), get(url, "::1:" + port)).status());
        assertEquals(0, connections.get());
        assertEquals(200, RawProxyClient.exchange(client(), get(url, V4 + ":" + port)).status());
        // Nothing is remembered for the name: its first address is still tried first, and the next one after it.
        assertEquals(200, status(url));
        assertEquals(1, value(stats, "cluster.direct.upstream_cx_other_address"));
    }

    /**
     * A name that the filter chose has its addresses tried, under one key: the connection to whichever answered
     * serves the next request that is sent there. The name the client asked for learns nothing from it.
     */
    @Test
    void aNameThatAFilterChoseHasAllItsAddressesTried() throws Exception {
        int chosen = server().port();
        assumeTrue(TestSupport.isLocal(InetAddress.getByName(V6)), "cannot listen on ::1");
        List<ServerSocket> both = TestSupport.onFreePorts(() -> {
            ServerSocket s = closing(new ServerSocket(0, 50, InetAddress.getByName(V6)));
            return List.of(s, closing(new ServerSocket(s.getLocalPort(), 50, InetAddress.getByName(V4))));
        });
        ServerSocket six = both.getFirst();
        AtomicInteger first = new AtomicInteger();
        Thread.ofVirtual().start(() -> {
            try (Socket s = six.accept()) {
                first.incrementAndGet();
                ok(s);
            } catch (IOException e) {
                // over
            }
        });
        names.all.put("own.test", List.of(V6, V4));
        List<String> asked = new CopyOnWriteArrayList<>();
        proxy = choosing(asked).start();
        String url = "http://own.test:" + six.getLocalPort() + "/";
        Socket client = client();
        for (int i = 0; i < 2; i++) {
            assertEquals(200, RawProxyClient.exchange(client, get(url, "two.test:" + chosen)).status());
        }
        assertEquals(1, connections.get(), "one connection for both");
        assertEquals(2, asked.size(), "each request asked");
        assertEquals(200, RawProxyClient.exchange(client, get(url)).status());
        assertEquals(1, first.get(), "its own first address");
        assertTrue(both.getLast().isBound());
    }

    /** A retry asks the filter again, and has nothing left of the addresses found for its former answer. */
    @ParameterizedTest
    @org.junit.jupiter.params.provider.ValueSource(booleans = {true, false})
    void aRetryHasTheAddressesOfTheNewChoice(boolean resolveFirst) throws Exception {
        int port = server().port();
        List<String> asked = new CopyOnWriteArrayList<>();
        try (Socket none = TestSupport.refusingPort()) {
            proxy = choosing(asked).onAllProtocols(p -> p.resolveBeforeProxyToServerRequest(resolveFirst))
                    .withRetryPolicy(RetryPolicy.builder().retryOn(RetryPolicy.RetryOn.CONNECT_FAILURE).backoff(RetryBackoff.none()).build()).start();
            String dead = "two.test:" + none.getLocalPort();
            String live = "two.test:" + port;
            assertEquals(200, RawProxyClient.exchange(client(), get("http://own.test/", dead, live)).status());
            assertEquals(List.of(dead, live), asked);
        }
        assertEquals(1, connections.get());
    }

    /**
     * So it is where the first try went over an open connection of the pool, with the addresses that had been looked up
     * for a new one unused: the retry does not go to those.
     */
    @Test
    void aRetryAfterAnOpenConnectionHasTheAddressesOfTheNewChoice() throws Exception {
        AtomicInteger requests = new AtomicInteger();
        TestSupport.RawServer tired = atV4Only(() -> closing(TestSupport.rawServer(s -> {
            while (TestSupport.readUntil(s.getInputStream(), "\r\n\r\n").endsWith("\r\n\r\n")) {
                TestSupport.write(s.getOutputStream(), "HTTP/1.1 " + (requests.getAndIncrement() == 0 ? "200 OK" : "503 No")
                        + "\r\nContent-Length: 0\r\n\r\n");
            }
        })), TestSupport.RawServer::port);
        List<String> asked = new CopyOnWriteArrayList<>();
        proxy = choosing(asked).onAllProtocols(p -> p.resolveBeforeProxyToServerRequest(true)).withSharedServerConnectionPool(true)
                .withRetryPolicy(RetryPolicy.builder().retryOn(RetryPolicy.RetryOn.GATEWAY_ERROR).backoff(RetryBackoff.none()).build())
                .start();
        String first = "two.test:" + tired.port();
        String then = "two.test:" + server().port();
        assertEquals(200, RawProxyClient.exchange(client(), get("http://own.test/", first)).status());
        assertEquals(200, RawProxyClient.exchange(client(), get("http://own.test/", first, then)).status());
        assertEquals(List.of(first, first, then), asked);
        assertEquals(2, requests.get(), "the retry went elsewhere");
        assertEquals(1, connections.get());
    }

    /** What the policy allows for the name in the URL is not allowed for the name that the filter chose instead. */
    @Test
    void theAddressesOfAChosenNameAreJudgedAsThatNames() throws Exception {
        int port = serverRefusedAtV6().port();
        proxy = choosing(new CopyOnWriteArrayList<>()).withDestinationPolicy(DestinationPolicy.builder()
                .allow("::1/128").allowHost("own.test").build()).start();
        names.all.put("own.test", List.of(V4));
        assertEquals(200, status("http://own.test:" + port + "/"), "its own address");
        assertEquals(502, RawProxyClient.exchange(client(), get("http://own.test:" + port + "/", "two.test:" + port)).status());
        assertEquals(1, connections.get());
    }

    // --- one attempt -------------------------------------------------------------------------

    /** Filters, trackers and a chained proxy that write down what they are told. */
    private HttpProxyServerBootstrap watched() {
        return bootstrap().withFiltersSource((request, flow) -> new HttpFilters() {
            @Override
            public void proxyToServerResolutionSucceeded(String server, InetSocketAddress address) {
                events.add("resolved " + address.getAddress().getHostAddress());
            }

            @Override
            public void proxyToServerConnectionStarted() {
                events.add("started");
            }

            @Override
            public void proxyToServerConnectionFailed() {
                events.add("failed");
            }

            @Override
            public void proxyToServerConnectionSucceeded(FullFlowContext context) {
                events.add("succeeded " + context.getRemoteAddress().getAddress().getHostAddress());
            }
        }).plusActivityTracker(new ActivityTracker() {
            @Override
            public void serverConnected(FullFlowContext context, InetSocketAddress address) {
                events.add("connected " + address.getAddress().getHostAddress());
            }

            @Override
            public void serverConnectionExceptionCaught(FullFlowContext context, Throwable cause) {
                events.add("exception " + context.getRemoteAddress().getAddress().getHostAddress() + " " + cause.getMessage());
            }
        });
    }

    @Test
    void twoAddressesAreOneConnectionAttempt() throws Exception {
        proxy = watched().withCircuitBreakers(CircuitBreakers.of(new CircuitBreakers.Thresholds(1, 1, 1, 3))).start();
        int port = server().port();
        assertEquals(200, status("http://two.test:" + port + "/"));
        assertEquals(List.of("resolved 0:0:0:0:0:0:0:1", "started", "succeeded 127.0.0.1", "connected 127.0.0.1"), events);
        String cluster = "cluster.direct.";
        assertEquals(1, value(stats, cluster + "upstream_cx_total"));
        assertEquals(0, value(stats, cluster + "upstream_cx_connect_fail"));
        assertEquals(1, value(stats, cluster + "upstream_cx_other_address"));
        FlowRecord record = flows.await("a record", r -> r.responseCode() == 200);
        assertEquals(TestSupport.LOOPBACK, record.upstreamAddress().getAddress());
    }

    @Test
    void addressesThatAllFailAreOneFailure() throws Exception {
        proxy = watched().withCircuitBreakers(CircuitBreakers.of(new CircuitBreakers.Thresholds(1, 1, 1, 3))).start();
        try (Socket refusing = TestSupport.refusingPort()) {
            int port = refusing.getLocalPort();
            assertEquals(502, status("http://two.test:" + port + "/"));
            assertEquals(502, status("http://two.test:" + port + "/"), "its breaker slot was given back");
            assertEquals(8, events.size(), events.toString());
            assertEquals("resolved 0:0:0:0:0:0:0:1", events.get(0));
            assertEquals("started", events.get(1));
            assertTrue(events.get(2).startsWith("exception 127.0.0.1 none of 2 addresses of two.test:" + port
                    + " answered: [0:0:0:0:0:0:0:1]:" + port + " ("), events.get(2));
            assertTrue(events.get(2).contains("), 127.0.0.1:" + port + " (Connection refused"), events.get(2));
            assertEquals("failed", events.get(3));
            String cluster = "cluster.direct.";
            assertEquals(2, value(stats, cluster + "upstream_cx_connect_fail"));
            assertEquals(0, value(stats, cluster + "upstream_cx_other_address"));
        }
    }

    // --- the destination policy --------------------------------------------------------------

    private HttpProxyServerBootstrap judging(String... allowed) {
        return MicroProxy.bootstrap().withPort(0).withStats(stats).withServerResolver(names)
                .withDestinationPolicy(DestinationPolicy.builder().allow(allowed).connectAnyPort(true).build());
    }

    @Test
    void anAddressThePolicyRefusesIsNotTriedAfterAnother() throws Exception {
        int port = serverRefusedAtV6().port();
        proxy = judging("::1/128").start();
        assertEquals(502, status("http://two.test:" + port + "/"));
        assertEquals(502, RawProxyClient.connect(client(), "two.test:" + port).status());
        assertEquals(0, connections.get());
        assertEquals(2, value(stats, "destination.denied.loopback"));
        // The next one allowed is tried.
        names.all.put("two.test", List.of("::1", "169.254.169.254", "0.0.0.0", V4));
        proxy.abort();
        proxy = judging("::1/128", "127.0.0.1/32").start();
        assertEquals(200, status("http://two.test:" + port + "/"));
        assertEquals(1, connections.get());
    }

    @Test
    void aNameWhoseFirstAddressIsRefusedIsRefused() throws Exception {
        int port = server().port();
        proxy = judging("127.0.0.1/32").start();
        assertEquals(502, status("http://two.test:" + port + "/"));
        assertEquals(502, RawProxyClient.connect(client(), "two.test:" + port).status());
        assertEquals(0, connections.get());
        assertEquals(2, value(stats, "destination.denied.loopback"));
    }

    /**
     * An attacker's name: one address that is allowed and does not answer, then one that is refused. A
     * server there is never reached, whichever way the request comes, and the answer is the same as
     * with none there: it says nothing of the address.
     */
    @ParameterizedTest
    @EnumSource(value = Way.class, names = {"HTTP", "CONNECT", "HTTP2_CLIENT", "SOCKS", "HTTPS_URL"})
    void aRefusedAddressIsNeverReachedNorGivenAway(Way way) throws Exception {
        int live = serverRefusedAtV6().port();
        proxy = judging("::1/128").withManInTheMiddle(mitm()).withHttp2Cleartext(true).withSocksDetection(true).start();
        try (Socket none = TestSupport.refusingPort()) {
            assertEquals(answer(way, none.getLocalPort()), answer(way, live));
        }
        assertEquals(0, connections.get());
        assertEquals(2, value(stats, "destination.denied.loopback"));
    }

    /** What a client is told of {@code two.test} on {@code port}, without the port and the date. */
    private String answer(Way way, int port) throws Exception {
        String target = "two.test:" + port;
        String told = switch (way) {
            case HTTP2_CLIENT -> {
                try (H2TestClient c = H2TestClient.cleartext(proxy.getListenAddress(), target).handshake()) {
                    c.get(1, "/");
                    H2TestClient.Response r = c.response(1);
                    yield r.status() + r.text();
                }
            }
            case SOCKS -> {
                try (SocksClient c = new SocksClient(proxy)) {
                    c.greet(0);
                    yield "reply " + c.connect("two.test", port);
                }
            }
            case CONNECT -> RawProxyClient.connect(client(), target).toString();
            default -> RawProxyClient.exchange(client(),
                    get((way == Way.HTTPS_URL ? "https://" : "http://") + target + "/")).toString();
        };
        assertTrue(!told.contains("127.0.0.1") && !told.contains("0:0:1"), told);
        return told.replace(String.valueOf(port), "PORT").replaceAll("date=[^,]*, [^,}]*", "");
    }

    /** DNS rebinding: the name's answer changes with every lookup. What is connected to is what was judged. */
    @Test
    void anAnswerThatChangesWithEveryLookupReachesNothingRefused() throws Exception {
        int port = serverRefusedAtV6().port();
        AtomicInteger lookups = new AtomicInteger();
        List<List<String>> answers = List.of(List.of(V6), List.of(V4), List.of(V6, V4), List.of(V4, V6), List.of(V6, V4, V6, "0.0.0.0"));
        proxy = judging("::1/128").withServerResolver(new HostResolver() {
            public List<InetSocketAddress> resolveAll(String host, int p) throws UnknownHostException {
                List<InetSocketAddress> found = new ArrayList<>();
                for (String a : answers.get(lookups.getAndIncrement() % answers.size())) {
                    found.add(new InetSocketAddress(InetAddress.getByName(a), p));
                }
                return found;
            }

            @Override
            public InetSocketAddress resolve(String host, int p) throws UnknownHostException {
                return resolveAll(host, p).getFirst();
            }
        }).start();
        for (int i = 0; i < 4 * answers.size(); i++) {
            assertEquals(502, status("http://two.test:" + port + "/"));
            assertEquals(502, RawProxyClient.connect(client(), "two.test:" + port).status());
        }
        assertEquals(0, connections.get());
        assertTrue(lookups.get() >= 8 * answers.size(), "looked up each time: " + lookups);
    }

    @Test
    void theProxysOwnPortIsNotTriedAfterAnother() throws Exception {
        // (The first is nobody's, on whatever port: only the second is the proxy's own.)
        names.all.put("two.test", List.of("192.0.2.1", V4));
        proxy = bootstrap().withConnectTimeout(2000).start();
        int own = proxy.getListenAddress().getPort();
        assertEquals(502, status("http://two.test:" + own + "/"));
        assertEquals(1, value(stats, "destination.denied.self_destination"));
    }

    /** The second address is judged on another thread, with what the request may reach. */
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void anAllowanceOfTheRequestHoldsForTheAddressesTriedBesideAnother(boolean granted) throws Exception {
        InetAddress internal = DestinationAllowanceProxyTest.findPrivateAddress();
        assumeTrue(internal != null, "no internal address on this host");
        ServerSocket server = TestSupport.onFreePorts(() -> {
            // (Nor does the proxy get its port: it would take the server for itself.)
            ServerSocket s = closing(TestSupport.atLocalAddress(internal, closing::add,
                    at -> new ServerSocket(at.getPort(), 50, at.getAddress())));
            blackHole(V6, s.getLocalPort());
            return s;
        });
        serve(server);
        names.all.put("two.test", List.of(V6, internal.getHostAddress()));
        proxy = judging("::1/128").withConnectTimeout(granted ? 60_000 : 2_000)
                .withFiltersSource((request, flow) -> new HttpFilters() {
                    @Override
                    public DestinationPolicy.Allowance destinationAllowance() {
                        return granted ? DestinationPolicy.Allowance.of(internal.getHostAddress()) : DestinationPolicy.Allowance.NONE;
                    }
                }).start();
        assertEquals(granted ? 200 : 502, status("http://two.test:" + server.getLocalPort() + "/"));
        assertEquals(granted ? 1 : 0, connections.get());
    }

    @Test
    void aCredentialsBindingHoldsForEveryAddress() throws Exception {
        TestSupport.RawServer server = serverBesideABlackHole();
        proxy = bootstrap().withConnectTimeout(2_000).withProxyAuthenticator(
                org.microproxy.extras.BasicCredentials.parse("test", List.of("bound:pw upstream=::1/128"))).start();
        String request = get("http://two.test:" + server.port() + "/").replace("\r\n\r\n",
                "\r\nProxy-Authorization: Basic " + java.util.Base64.getEncoder().encodeToString("bound:pw".getBytes()) + "\r\n\r\n");
        assertEquals(502, RawProxyClient.exchange(client(), request).status());
        assertEquals(0, connections.get());
        assertEquals(1, value(stats, "destination.denied.credential_upstream"));
    }

    // --- the end of an attempt ---------------------------------------------------------------

    @Test
    void aRequestsLimitEndsAllAddresses() throws Exception {
        int port = blackHoles();
        proxy = bootstrap().withConnectTimeout(3_600_000).withFiltersSource((request, flow) -> new HttpFilters() {
            @Override
            public Duration maxStreamDuration() {
                return Duration.ofMillis(700);
            }
        }).start();
        assertEquals(408, status("http://two.test:" + port + "/"));
        assertEquals(1, value(stats, "http.MicroProxy.downstream_rq_max_duration_reached"));
    }

    /** Its connect timeout is an hour: only the client's leaving ends the attempt. */
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void aClientThatLeavesEndsAllAddresses(boolean http2) throws Exception {
        int port = blackHoles();
        proxy = watched().withHttp2Cleartext(true).withConnectTimeout(3_600_000)
                .withOutlierDetection(OutlierDetection.builder().consecutive5xx(1).consecutiveGatewayFailure(1)
                        .maxEjectionPercent(100).build()).start();
        if (http2) {
            try (H2TestClient c = H2TestClient.cleartext(proxy.getListenAddress(), "two.test:" + port).handshake()) {
                c.get(1, "/");
                TestSupport.eventually("the attempt began", () -> events.contains("started"));
            }
        } else {
            Socket s = client();
            TestSupport.write(s.getOutputStream(), get("http://two.test:" + port + "/"));
            TestSupport.eventually("the attempt began", () -> events.contains("started"));
            s.close();
        }
        TestSupport.eventually("the attempt ended", () -> events.contains("failed"));
        FlowRecord left = flows.await("its record", r -> r.responseFlags().contains(ResponseFlag.DOWNSTREAM_CONNECTION_TERMINATION)
                || r.responseFlags().contains(ResponseFlag.DOWNSTREAM_REMOTE_RESET));
        if (!http2) assertEquals("downstream_remote_disconnect", left.responseCodeDetails());
        assertFalse(org.microproxy.impl.OutlierDetectionProbe.ejected(proxy, null, "two.test:" + port), "the server's fault");
    }

    /** So does the proxy's own end, and the record says that it was not the client who left. */
    @Test
    void anAbortEndsAllAddresses() throws Exception {
        int port = blackHoles();
        proxy = watched().withConnectTimeout(3_600_000).withOutlierDetection(OutlierDetection.builder().consecutive5xx(1)
                .consecutiveGatewayFailure(1).maxEjectionPercent(100).build()).start();
        TestSupport.write(client().getOutputStream(), get("http://two.test:" + port + "/"));
        TestSupport.eventually("the attempt began", () -> events.contains("started"));
        proxy.abort();
        FlowRecord ended = flows.await("its record", r -> r.request() != null);
        assertEquals("downstream_local_disconnect", ended.responseCodeDetails());
        assertFalse(org.microproxy.impl.OutlierDetectionProbe.ejected(proxy, null, "two.test:" + port), "the server's fault");
    }

    /**
     * So it does where the server's connection would be for other clients too: a client over HTTP/1.1, with a request, a
     * {@code CONNECT} that is intercepted, or over SOCKS, takes the attempt with it, and its request never comes after it.
     */
    @ParameterizedTest
    @EnumSource(value = Way.class, names = {"HTTP", "CONNECT", "SOCKS"})
    void aClientThatLeavesEndsAllAddressesOfASharedConnection(Way way) throws Exception {
        int port = blackHole(V4, 0).getLocalPort();
        blackHole(V6, port);
        HttpProxyServerBootstrap b = watched().withConnectTimeout(3_600_000).withSharedServerConnectionPool(true)
                .withPoolSharedMitmConnections(true).withManInTheMiddle(mitm());
        if (way == Way.HTTP) b.withReverseProxy("h2c://two.test:" + port);
        else b.withSocksDetection(true);
        proxy = b.start();
        Socket s = client();
        switch (way) {
            case HTTP -> TestSupport.write(s.getOutputStream(), "POST / HTTP/1.1\r\nHost: two.test\r\nContent-Length: 2\r\n\r\nok");
            case CONNECT -> TestSupport.write(s.getOutputStream(), "CONNECT two.test:" + port + " HTTP/1.1\r\nHost: two.test\r\n\r\n");
            default -> {
                s.getOutputStream().write(new byte[] {5, 1, 0});
                assertEquals(5, s.getInputStream().read());
                assertEquals(0, s.getInputStream().read());
                java.io.ByteArrayOutputStream connect = new java.io.ByteArrayOutputStream();
                connect.write(new byte[] {5, 1, 0, 3, 8});
                connect.write("two.test".getBytes(java.nio.charset.StandardCharsets.US_ASCII));
                connect.write(new byte[] {(byte) (port >> 8), (byte) port});
                s.getOutputStream().write(connect.toByteArray());
            }
        }
        TestSupport.eventually("the attempt began", () -> events.contains("started"));
        s.close();
        TestSupport.eventually("the attempt ended", () -> events.contains("failed"));
        assertEquals("downstream_remote_disconnect", flows.await("its record", r -> true).responseCodeDetails());
    }
}

package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.microproxy.MetricsAssertions.awaitAtLeast;
import static org.microproxy.MetricsAssertions.value;

import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.microproxy.stats.StatsRegistry;

/**
 * The destination policy through a running proxy: a denied destination is answered 403 (or the
 * protocol's equivalent) and no connection is ever opened to it, which the tests see from a
 * listener on the denied address that counts the connections it gets. Every proxy here starts from
 * {@link MicroProxy#bootstrap()}, the default policy, not from {@link TestBootstrap}.
 */
@Timeout(value = 60, unit = TimeUnit.SECONDS)
class DestinationPolicyProxyTest {

    private final List<AutoCloseable> closeables = new CopyOnWriteArrayList<>();
    private HttpProxyServer proxy;

    @AfterEach
    void tearDown() throws Exception {
        for (AutoCloseable c : closeables) c.close();
        if (proxy != null) proxy.abort();
    }

    /** A TCP listener on loopback that counts the connections it gets (and closes them). */
    private final class Listener implements AutoCloseable {
        final ServerSocket socket;
        final AtomicInteger accepted = new AtomicInteger();

        Listener() throws IOException {
            socket = new ServerSocket(0, 50, TestSupport.LOOPBACK);
            Thread t = new Thread(() -> {
                try {
                    while (true) {
                        socket.accept().close();
                        accepted.incrementAndGet();
                    }
                } catch (IOException e) {
                    // closed
                }
            }, "denied-destination-listener");
            t.setDaemon(true);
            t.start();
            closeables.add(this);
        }

        int port() {
            return socket.getLocalPort();
        }

        @Override
        public void close() throws IOException {
            socket.close();
        }
    }

    /**
     * The default address policy, with any CONNECT port and IP literal: these tests are about the addresses, and
     * their tunnels go to ephemeral ports by literal (the CONNECT rules have tests of their own).
     */
    private HttpProxyServerBootstrap bootstrap() {
        return MicroProxy.bootstrap().withPort(0).withMetrics(true).withDestinationPolicy(open(DestinationPolicy.builder()));
    }

    private static DestinationPolicy open(DestinationPolicy.Builder builder) {
        return builder.connectAnyPort(true).connectUdpAnyPort(true).connectIpLiterals(true).build();
    }

    private static String get(String url, String host) {
        return "GET " + url + " HTTP/1.1\r\nHost: " + host + "\r\nConnection: close\r\n\r\n";
    }

    private String exchange(String request) throws IOException {
        return TestSupport.rawExchange(proxy.getListenAddress(), request);
    }

    private static String status(String response) {
        int sp = response.indexOf(' ');
        return response.substring(sp + 1, Math.min(response.length(), sp + 4));
    }

    /** Lets the proxy do whatever it would do after the answer, then reads the listener's count. */
    private static void assertNoConnection(Listener listener) throws InterruptedException {
        Thread.sleep(200);
        assertEquals(0, listener.accepted.get(), "the proxy connected to the denied destination");
    }

    private String forward(String host, int port) throws IOException {
        String authority = host + ":" + port;
        return exchange(get("http://" + authority + "/", authority));
    }

    private String connect(String authority) throws IOException {
        return exchange("CONNECT " + authority + " HTTP/1.1\r\nHost: " + authority + "\r\nConnection: close\r\n\r\n");
    }

    // ---------------------------------------------------------------------------------------

    @Test
    void aForwardRequestToLoopbackIsForbiddenAndNothingIsConnected() throws Exception {
        Listener listener = new Listener();
        proxy = bootstrap().start();
        String response = forward("127.0.0.1", listener.port());
        assertEquals("403", status(response), response);
        assertTrue(response.contains("Forbidden") && !response.contains("127.0.0.1"), response);
        assertNoConnection(listener);
        StatsRegistry r = proxy.getStats();
        assertEquals(1, value(r, "destination.denied"));
        assertEquals(1, value(r, "destination.denied.loopback"));
    }

    @Test
    void aConnectToLoopbackIsForbiddenAndNothingIsConnected() throws Exception {
        Listener listener = new Listener();
        proxy = bootstrap().start();
        String response = connect("127.0.0.1:" + listener.port());
        assertEquals("403", status(response), response);
        assertNoConnection(listener);
        assertEquals(1, value(proxy.getStats(), "destination.denied.loopback"));
    }

    @Test
    void everySpellingOfLoopbackIsForbiddenForRequestsAndTunnels() throws Exception {
        Listener listener = new Listener();
        proxy = bootstrap().start();
        List<String> spellings = List.of("127.0.0.1", "127.1", "127.0.1", "2130706433", "0x7f.1", "0x7f000001", "0177.0.0.1",
                "017700000001", "127.0.0.1.", "localhost", "LOCALHOST", "localhost.", "foo.localhost", "[::1]",
                "[::ffff:127.0.0.1]", "[::ffff:7f00:1]", "[::127.0.0.1]", "[64:ff9b::7f00:1]", "[2002:7f00:1::]",
                "[2001:0:4136:e378:8000:63bf:80ff:fffe]");
        for (String host : spellings) {
            String viaRequest = forward(host, listener.port());
            assertEquals("403", status(viaRequest), host + ": " + viaRequest);
            String viaConnect = connect(host + ":" + listener.port());
            assertEquals("403", status(viaConnect), host + ": " + viaConnect);
        }
        // Percent-encoded, it is no host the proxy takes.
        for (String host : List.of("%31%32%37.0.0.1", "127%2e0%2e0%2e1", "127.0.0.1%2e")) {
            assertEquals("400", status(forward(host, listener.port())), host);
            assertEquals("400", status(connect(host + ":" + listener.port())), host);
        }
        assertNoConnection(listener);
        assertEquals(2 * spellings.size(), value(proxy.getStats(), "destination.denied"));
    }

    @Test
    void instanceMetadataAddressesAreForbidden() throws Exception {
        proxy = bootstrap().start();
        for (String host : List.of("169.254.169.254", "169.254.170.2", "2852039166", "0xa9fea9fe", "[fd00:ec2::254]",
                "[::ffff:169.254.169.254]", "[fe80::a9fe:a9fe]", "metadata.google.internal")) {
            assertEquals("403", status(forward(host, 80)), host);
            assertEquals("403", status(connect(host + ":80")), host);
        }
        assertEquals(1, value(proxy.getStats(), "destination.denied.reserved_name") / 2);
    }

    @Test
    void userInformationInTheAuthorityIsRefused() throws Exception {
        Listener listener = new Listener();
        proxy = bootstrap().start();
        String port = Integer.toString(listener.port());
        assertEquals("403", status(exchange(get("http://user:pw@example.com/", "example.com"))));
        assertEquals("403", status(exchange(get("http://example.com@127.0.0.1:" + port + "/", "example.com"))));
        assertEquals("403", status(exchange(get("http://127.0.0.1:" + port + "@example.com/", "example.com"))));
        assertEquals("403", status(connect("user@example.com:443")));
        assertNoConnection(listener);
        assertTrue(value(proxy.getStats(), "destination.denied.userinfo") >= 3);
    }

    @Test
    void anHttp2StreamToLoopbackIsForbidden() throws Exception {
        Listener listener = new Listener();
        proxy = bootstrap().withHttp2Cleartext(true).start();
        for (String host : List.of("127.0.0.1", "localhost", "2130706433", "[::1]", "169.254.169.254")) {
            try (H2TestClient c = H2TestClient.cleartext(proxy.getListenAddress(), host + ":" + listener.port()).handshake()) {
                c.get(1, "/");
                assertEquals(403, c.response(1).status(), host);
            }
        }
        // an HTTP/2 CONNECT stream as well
        try (H2StreamClient c = H2StreamClient.cleartext(proxy.getListenAddress(), "localhost:1")) {
            H2StreamClient.Stream s = c.open(H2StreamClient.connect("127.0.0.1:" + listener.port()), false);
            assertEquals(403, s.status());
        }
        assertNoConnection(listener);
    }

    @Test
    void aConnectUdpFlowToLoopbackIsForbiddenAndNoDatagramIsSent() throws Exception {
        try (DatagramSocket udp = new DatagramSocket(0, TestSupport.LOOPBACK)) {
            udp.setSoTimeout(300);
            proxy = bootstrap().withHttp2Cleartext(true).withConnectUdp(true).start();
            for (String host : List.of("127.0.0.1", "localhost", "169.254.169.254", "::1")) {
                try (H2StreamClient c = H2StreamClient.cleartext(proxy.getListenAddress(),
                        "localhost:" + proxy.getListenAddress().getPort())) {
                    H2StreamClient.Stream flow = c.open(c.connectUdp("/.well-known/masque/udp/" + host + "/" + udp.getLocalPort() + "/"), false);
                    assertEquals(403, flow.status(), host);
                }
            }
            DatagramPacket p = new DatagramPacket(new byte[16], 16);
            try {
                udp.receive(p);
                throw new AssertionError("a datagram reached the denied destination");
            } catch (SocketTimeoutException expected) {
                // nothing was sent
            }
            assertTrue(value(proxy.getStats(), "destination.denied") >= 4);
        }
    }

    @Test
    void denialsAreCountedInTheAdminStats() throws Exception {
        proxy = bootstrap().withAdmin(new InetSocketAddress(TestSupport.LOOPBACK, 0)).start();
        forward("127.0.0.1", 9);
        forward("169.254.169.254", 80);
        String stats = TestSupport.rawExchange(proxy.getAdminAddress(), get("/stats", "localhost"));
        assertTrue(stats.contains("destination.denied: 2"), stats);
        assertTrue(stats.contains("destination.denied.loopback: 1"), stats);
        assertTrue(stats.contains("destination.denied.link_local: 1"), stats);
    }

    // ---------------------------------------------------------------------------------------
    // What the operator allows
    // ---------------------------------------------------------------------------------------

    @Test
    void anAllowedCidrOrHostLetsTheRequestThroughAndIsCounted() throws Exception {
        HttpServer origin = TestSupport.origin(TestSupport.fixed(200, "internal service"));
        closeables.add(() -> origin.stop(0));
        String authority = "127.0.0.1:" + origin.getAddress().getPort();
        proxy = bootstrap().withDestinationPolicy(open(DestinationPolicy.builder().allow("127.0.0.0/8"))).start();
        assertTrue(exchange(get("http://" + authority + "/", authority)).contains("internal service"));
        awaitAtLeast(proxy.getStats(), "destination.allowed_by_operator", 1);
        assertEquals(0, value(proxy.getStats(), "destination.denied"));
        proxy.abort();

        String byName = "localhost:" + origin.getAddress().getPort();
        proxy = bootstrap().withDestinationPolicy(open(DestinationPolicy.builder().allowHost("localhost"))).start();
        assertTrue(exchange(get("http://" + byName + "/", byName)).contains("internal service"));
        // ... which allows that name, not the addresses it resolves to
        assertEquals("403", status(exchange(get("http://" + authority + "/", authority))));
    }

    @Test
    void permitAllIsTheWayBackToTheOldBehaviour() throws Exception {
        HttpServer origin = TestSupport.origin(TestSupport.fixed(200, "internal service"));
        closeables.add(() -> origin.stop(0));
        String authority = "127.0.0.1:" + origin.getAddress().getPort();
        proxy = bootstrap().withDestinationPolicy(DestinationPolicy.permitAll()).start();
        assertTrue(exchange(get("http://" + authority + "/", authority)).contains("internal service"));
    }

    @Test
    void theProxyItselfIsNotADestinationEvenWhenLoopbackIsAllowed() throws Exception {
        proxy = bootstrap().withAdmin(new InetSocketAddress(TestSupport.LOOPBACK, 0))
                .withStatsListener(new InetSocketAddress(TestSupport.LOOPBACK, 0))
                .withDestinationPolicy(open(DestinationPolicy.builder().allow("127.0.0.0/8", "::1").allowHost("localhost"))).start();
        for (InetSocketAddress own : List.of(proxy.getAdminAddress(), proxy.getListenAddress(), proxy.getStatsListenerAddress())) {
            for (String host : List.of("127.0.0.1", "localhost", "[::ffff:127.0.0.1]")) {
                String authority = host + ":" + own.getPort();
                String viaRequest = exchange(get("http://" + authority + "/stats", authority));
                // (a name that comes to the proxy's own address is answered as an unknown name is)
                boolean named = host.equals("localhost");
                assertEquals(named ? "502" : "403", status(viaRequest), authority + ": " + viaRequest);
                assertEquals(named ? "502" : "403", status(connect(authority)), authority);
            }
        }
        assertTrue(value(proxy.getStats(), "destination.denied.self_destination") >= 18);
        // The admin API itself still answers a request sent to it directly.
        assertTrue(TestSupport.rawExchange(proxy.getAdminAddress(), get("/live", "localhost")).startsWith("HTTP/1.1 200"));
    }

    // ---------------------------------------------------------------------------------------
    // What the operator configured needs no allowance
    // ---------------------------------------------------------------------------------------

    private HttpServer internalOrigin(String body) {
        HttpServer origin = TestSupport.origin(TestSupport.fixed(200, body));
        closeables.add(() -> origin.stop(0));
        return origin;
    }

    private String originForm(String path, String host) throws IOException {
        return exchange("GET " + path + " HTTP/1.1\r\nHost: " + host + "\r\nConnection: close\r\n\r\n");
    }

    @Test
    void aReverseProxyToAnInternalBackendNeedsNoAllowance() throws Exception {
        HttpServer origin = internalOrigin("backend");
        int port = origin.getAddress().getPort();
        for (String upstream : List.of("http://127.0.0.1:" + port, "http://localhost:" + port)) {
            // (the default policy: not permitAll, no allowance)
            proxy = bootstrap().withReverseProxy(upstream).start();
            assertTrue(originForm("/x", "example.com").contains("backend"), upstream);
            assertEquals(0, value(proxy.getStats(), "destination.denied"), upstream);
            proxy.abort();
        }
    }

    @Test
    void whatAFilterPointsAReverseProxyElsewhereIsJudgedByTheWholePolicy() throws Exception {
        HttpServer origin = internalOrigin("backend");
        Listener other = new Listener();
        int port = origin.getAddress().getPort();
        for (InetSocketAddress target : List.of(new InetSocketAddress(TestSupport.LOOPBACK, other.port()),
                new InetSocketAddress("169.254.169.254", 80), new InetSocketAddress(TestSupport.LOOPBACK, port + 1))) {
            HttpFiltersSource redirecting = new HttpFiltersSourceAdapter() {
                @Override
                public HttpFilters filterRequest(org.microproxy.http.HttpRequest originalRequest, FlowContext ctx) {
                    return new HttpFiltersAdapter(originalRequest, ctx) {
                        @Override
                        public InetSocketAddress proxyToServerResolutionStarted(String resolvingServerHostAndPort) {
                            return target;
                        }
                    };
                }
            };
            proxy = bootstrap().withReverseProxy("http://127.0.0.1:" + port).withFiltersSource(redirecting).start();
            assertEquals("403", status(originForm("/x", "example.com")), target.toString());
            proxy.abort();
        }
        for (String rewritten : List.of("http://127.0.0.1:" + other.port() + "/", "http://169.254.169.254/latest/meta-data/",
                "http://127.0.0.1:" + (port + 1) + "/", "http://localhost:" + port + "/")) {
            HttpFiltersSource rewriting = new HttpFiltersSourceAdapter() {
                @Override
                public HttpFilters filterRequest(org.microproxy.http.HttpRequest originalRequest, FlowContext ctx) {
                    return new HttpFiltersAdapter(originalRequest, ctx) {
                        @Override
                        public org.microproxy.http.HttpResponse clientToProxyRequest(org.microproxy.http.HttpObject o) {
                            if (o instanceof org.microproxy.http.HttpRequest r) {
                                r.setUri(rewritten);
                                r.headers().set("Host", java.net.URI.create(rewritten).getAuthority());
                            }
                            return null;
                        }
                    };
                }
            };
            proxy = bootstrap().withReverseProxy("http://127.0.0.1:" + port).withFiltersSource(rewriting).start();
            String response = originForm("/x", "example.com");
            // (the name "localhost" for the configured host and port is another name: judged, and reserved)
            assertEquals("403", status(response), rewritten + ": " + response);
            proxy.abort();
        }
        assertNoConnection(other);
    }

    @Test
    void aBackendThatAnswersWithTheAddressOfInstanceMetadataIsRefused() throws Exception {
        proxy = bootstrap().withReverseProxy("http://backend.example:80")
                .withServerResolver((host, port) -> new InetSocketAddress(java.net.InetAddress.getByName("169.254.169.254"), port)).start();
        assertEquals("502", status(originForm("/x", "example.com")));
        assertEquals(1, value(proxy.getStats(), "destination.denied.link_local"));
        proxy.abort();
        proxy = bootstrap().withReverseProxy("http://backend.example:80")
                .withServerResolver((host, port) -> new InetSocketAddress(java.net.InetAddress.getByName("fd00:ec2::254"), port)).start();
        assertEquals("502", status(originForm("/x", "example.com")));
    }

    @Test
    void anUpstreamThatIsTheProxyItselfFailsToStart() throws Exception {
        int port;
        try (ServerSocket free = new ServerSocket(0, 1, TestSupport.LOOPBACK)) {
            port = free.getLocalPort();
        }
        for (String upstream : List.of("http://127.0.0.1:" + port, "http://localhost:" + port)) {
            IllegalStateException e = org.junit.jupiter.api.Assertions.assertThrows(IllegalStateException.class,
                    () -> MicroProxy.bootstrap().withPort(port).withAllowLocalOnly(true).withReverseProxy(upstream).start());
            assertTrue(e.getMessage().contains("own listener"), e.getMessage());
        }
    }

    // ---------------------------------------------------------------------------------------
    // The review's findings
    // ---------------------------------------------------------------------------------------

    private static String withoutDate(String response) {
        return response.lines().filter(l -> !l.toLowerCase(java.util.Locale.ROOT).startsWith("date:")).collect(java.util.stream.Collectors.joining("\n"));
    }

    @Test
    void aNameThatResolvesToAnInternalAddressIsAnsweredAsAnUnknownNameIs() throws Exception {
        proxy = bootstrap().withServerResolver((host, port) -> {
            if (host.equals("internal.example")) return new InetSocketAddress(TestSupport.LOOPBACK, 9);
            throw new java.net.UnknownHostException(host);
        }).start();
        String internal = forward("internal.example", 80);
        String unknown = forward("unknown.example", 80);
        assertEquals("502", status(unknown));
        assertEquals(withoutDate(unknown), withoutDate(internal), "the same answer");
        assertEquals(withoutDate(connect("unknown.example:443")), withoutDate(connect("internal.example:443")));
        // the real reason is in the stats
        assertEquals(2, value(proxy.getStats(), "destination.denied.loopback"));
        // an IP literal and a reserved name are told what they are
        assertEquals("403", status(forward("127.0.0.1", 80)));
        assertEquals("403", status(forward("localhost", 80)));
        proxy.abort();

        // SOCKS: the same reply code
        proxy = bootstrap().withSocksServer(true).withServerResolver((host, port) -> {
            if (host.equals("internal.example")) return new InetSocketAddress(TestSupport.LOOPBACK, 9);
            throw new java.net.UnknownHostException(host);
        }).start();
        assertEquals(socksReply("unknown.example"), socksReply("internal.example"));
        assertTrue(socksReply("unknown.example") != 0);
    }

    private int socksReply(String name) throws IOException {
        try (Socket s = new Socket(proxy.getListenAddress().getAddress(), proxy.getListenAddress().getPort())) {
            s.setSoTimeout(10_000);
            s.getOutputStream().write(new byte[] {5, 1, 0});
            s.getInputStream().readNBytes(2);
            byte[] host = name.getBytes(java.nio.charset.StandardCharsets.US_ASCII);
            byte[] request = new byte[7 + host.length];
            request[0] = 5;
            request[1] = 1;
            request[3] = 3;
            request[4] = (byte) host.length;
            System.arraycopy(host, 0, request, 5, host.length);
            request[5 + host.length] = 0;
            request[6 + host.length] = 80;
            s.getOutputStream().write(request);
            return s.getInputStream().readNBytes(10)[1];
        }
    }

    @Test
    void aChainedProxyAManagerOrScriptChoosesIsJudgedAndTheStaticOnesAreNot() throws Exception {
        Listener chained = new Listener();
        InetSocketAddress chainedAddress = new InetSocketAddress(TestSupport.LOOPBACK, chained.port());
        // any manager but an UpstreamProxyManager may answer by the request: its proxy is judged by the whole policy
        proxy = bootstrap().withChainProxyManager(ChainTestSupport.always(ChainTestSupport.http(chainedAddress))).start();
        assertEquals("403", status(forward("public.example.com", 80)));
        assertEquals("403", status(connect("public.example.com:443")));
        assertNoConnection(chained);
        proxy.abort();
        // ... which an operator allows by its address
        proxy = bootstrap().withDestinationPolicy(open(DestinationPolicy.builder().allow("127.0.0.1/32")))
                .withChainProxyManager(ChainTestSupport.always(ChainTestSupport.http(chainedAddress))).start();
        forward("public.example.com", 80);
        TestSupport.eventually("the chained proxy got the connection", () -> chained.accepted.get() >= 1);
        proxy.abort();
        // metadata and the proxy itself are no chained proxy, whoever configured them
        for (String address : List.of("169.254.169.254:80", "[fd00:ec2::254]:80", "168.63.129.16:80")) {
            proxy = bootstrap().withChainProxyManager(new UpstreamProxyManager("http://" + address, null, null)).start();
            assertEquals("403", status(forward("public.example.com", 80)), address);
            proxy.abort();
        }
        int admin;
        try (ServerSocket free = new ServerSocket(0, 1, TestSupport.LOOPBACK)) {
            admin = free.getLocalPort();
        }
        for (ChainedProxyManager manager : List.of(new UpstreamProxyManager("http://127.0.0.1:" + admin, null, null),
                ChainTestSupport.always(ChainTestSupport.http(new InetSocketAddress(TestSupport.LOOPBACK, admin))))) {
            proxy = bootstrap().withAdmin(new InetSocketAddress(TestSupport.LOOPBACK, admin)).withChainProxyManager(manager)
                    .withDestinationPolicy(open(DestinationPolicy.builder().allow("127.0.0.0/8"))).start();
            assertEquals("403", status(forward("public.example.com", 80)));
            assertTrue(value(proxy.getStats(), "destination.denied.self_destination") >= 1);
            proxy.abort();
        }
    }

    @Test
    void aConfiguredUpstreamAtTheAddressOfInstanceMetadataNeedsACidr() throws Exception {
        for (String upstream : List.of("169.254.169.254:80", "168.63.129.16:80", "[fd00:ec2::254]:80")) {
            proxy = bootstrap().withReverseProxy("http://" + upstream).start();
            assertEquals("403", status(originForm("/x", "example.com")), upstream);
            assertEquals(1, value(proxy.getStats(), "destination.denied"), upstream);
            proxy.abort();
        }
    }

    @Test
    void theUnspecifiedAddressAndEveryLocalAddressReachNothingOfTheProxyEvenWithPermitAll() throws Exception {
        java.net.InetAddress me = java.net.InetAddress.getLocalHost();
        proxy = MicroProxy.bootstrap().withDestinationPolicy(DestinationPolicy.permitAll())
                .withAddress(new InetSocketAddress(me, 0)).withAdmin(new InetSocketAddress(me, 0))
                .withAdminToken("t0k3n").start();
        int admin = proxy.getAdminAddress().getPort();
        int own = proxy.getListenAddress().getPort();
        for (String host : List.of("0.0.0.0:" + admin, "0:" + admin, "[::]:" + admin, "127.0.0.1:" + admin, "localhost:" + admin,
                me.getHostAddress() + ":" + admin, "0.0.0.0:" + own, "[::1]:" + own, "0.0.0.0:80")) {
            String viaRequest = TestSupport.rawExchange(proxy.getListenAddress(),
                    "GET http://" + host + "/ HTTP/1.1\r\nHost: " + host + "\r\nConnection: close\r\n\r\n");
            assertTrue(status(viaRequest).equals("403") || status(viaRequest).equals("502"), host + ": " + viaRequest);
            assertTrue(!viaRequest.contains("200 OK"), host + ": " + viaRequest);
            String viaConnect = TestSupport.rawExchange(proxy.getListenAddress(),
                    "CONNECT " + host + " HTTP/1.1\r\nHost: " + host + "\r\nConnection: close\r\n\r\n");
            assertTrue(!viaConnect.contains("200 "), host + ": " + viaConnect);
        }
        // the numeric and literal spellings are 403 outright
        for (String host : List.of("0.0.0.0:" + admin, "[::]:" + admin, "127.0.0.1:" + admin)) {
            assertEquals("403", status(TestSupport.rawExchange(proxy.getListenAddress(),
                    "GET http://" + host + "/ HTTP/1.1\r\nHost: " + host + "\r\nConnection: close\r\n\r\n")), host);
        }
    }

    /** A listener that answers {@code 200 ok} and counts the connections it gets. */
    private ServerSocket counting(java.net.InetAddress at, AtomicInteger hits) throws IOException {
        ServerSocket s = at.equals(TestSupport.LOOPBACK) ? new ServerSocket(0, 50, at) : TestSupport.atLocalAddress(at,
                closeables::add, a -> new ServerSocket(a.getPort(), 50, a.getAddress()));
        closeables.add(s);
        Thread t = new Thread(() -> {
            try {
                while (true) {
                    Socket c = s.accept();
                    hits.incrementAndGet();
                    c.getOutputStream().write("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".getBytes());
                    c.close();
                }
            } catch (IOException e) {
                // closed
            }
        });
        t.setDaemon(true);
        t.start();
        return s;
    }

    @Test
    void aMirrorTargetAFilterChoosesIsJudgedAndTheMirrorsOwnIsNot() throws Exception {
        AtomicInteger originHits = new AtomicInteger();
        AtomicInteger staticHits = new AtomicInteger();
        AtomicInteger chosenHits = new AtomicInteger();
        ServerSocket origin = counting(java.net.InetAddress.getByName("127.0.0.1"), originHits);
        ServerSocket mirrorTarget = counting(java.net.InetAddress.getByName("127.0.0.3"), staticHits);
        ServerSocket chosen = counting(java.net.InetAddress.getByName("127.0.0.2"), chosenHits);
        org.microproxy.extras.RequestMirror mirror = org.microproxy.extras.RequestMirror.builder()
                .target("127.0.0.3:" + mirrorTarget.getLocalPort()).percent(100).build();
        HttpFiltersSource choosing = (original, flow) -> new HttpFilters() {
            @Override
            public org.microproxy.http.HttpResponse clientToProxyRequest(org.microproxy.http.HttpObject o) {
                if (o instanceof org.microproxy.http.HttpRequest r && r.headers().get("X-Mirror") != null) {
                    org.microproxy.extras.RequestMirror.choose(flow,
                            org.microproxy.extras.RequestMirror.Choice.copyTo(r.headers().get("X-Mirror")));
                }
                return null;
            }
        };
        proxy = bootstrap().withDestinationPolicy(open(DestinationPolicy.builder().allow("127.0.0.1/32")))
                .withRequestMirror(mirror).plusFiltersSource(choosing).start();
        String a = "127.0.0.1:" + origin.getLocalPort();
        // a plain request: copied to the mirror's own target, which the operator configured, with no allowance
        assertTrue(exchange("GET http://" + a + "/ HTTP/1.1\r\nHost: " + a + "\r\nConnection: close\r\n\r\n").contains("ok"));
        TestSupport.eventually("the mirror's own target got its copy", () -> staticHits.get() == 1);
        // a request whose copy a filter sends to an internal address of its choice: the copy is not made
        assertTrue(exchange("GET http://" + a + "/ HTTP/1.1\r\nHost: " + a + "\r\nX-Mirror: 127.0.0.2:" + chosen.getLocalPort()
                + "\r\nConnection: close\r\n\r\n").contains("ok"));
        TestSupport.eventually("the copy to have failed", () -> mirror.failed() == 1);
        Thread.sleep(300);
        assertEquals(0, chosenHits.get(), "the proxy connected to an internal address a filter chose for a copy");
        assertEquals(1, value(proxy.getStats(), "destination.denied.loopback"));
        proxy.abort();
        // the same copy goes through where the policy allows that address (the test would see it)
        proxy = bootstrap().withDestinationPolicy(open(DestinationPolicy.builder().allow("127.0.0.0/8")))
                .withRequestMirror(mirror).plusFiltersSource(choosing).start();
        assertTrue(exchange("GET http://" + a + "/ HTTP/1.1\r\nHost: " + a + "\r\nX-Mirror: 127.0.0.2:" + chosen.getLocalPort()
                + "\r\nConnection: close\r\n\r\n").contains("ok"));
        TestSupport.eventually("the copy an allowance lets through", () -> chosenHits.get() == 1);
    }

    // ---------------------------------------------------------------------------------------
    // Destinations changed by filters, and by routes
    // ---------------------------------------------------------------------------------------

    @Test
    void aFilterThatPointsTheRequestAtAnInternalAddressIsDenied() throws Exception {
        Listener listener = new Listener();
        for (InetSocketAddress target : List.of(new InetSocketAddress(TestSupport.LOOPBACK, listener.port()),
                new InetSocketAddress("169.254.169.254", 80), new InetSocketAddress("::1", 80))) {
            HttpFiltersSource redirecting = new HttpFiltersSourceAdapter() {
                @Override
                public HttpFilters filterRequest(org.microproxy.http.HttpRequest originalRequest, FlowContext ctx) {
                    return new HttpFiltersAdapter(originalRequest, ctx) {
                        @Override
                        public InetSocketAddress proxyToServerResolutionStarted(String resolvingServerHostAndPort) {
                            return target;
                        }
                    };
                }
            };
            proxy = bootstrap().withFiltersSource(redirecting).start();
            assertEquals("502", status(forward("example.com", 80)), target.toString());
            assertEquals("502", status(connect("example.com:443")), target.toString());
            assertEquals(2, value(proxy.getStats(), "destination.denied"), target.toString());
            proxy.abort();
        }
        assertNoConnection(listener);
    }

    @Test
    void aFilterThatRewritesTheRequestToAnInternalHostIsDenied() throws Exception {
        Listener listener = new Listener();
        for (String target : List.of("http://127.0.0.1:" + listener.port() + "/", "http://169.254.169.254/latest/meta-data/",
                "http://localhost:" + listener.port() + "/", "http://[::1]:" + listener.port() + "/")) {
            HttpFiltersSource rewriting = new HttpFiltersSourceAdapter() {
                @Override
                public HttpFilters filterRequest(org.microproxy.http.HttpRequest originalRequest, FlowContext ctx) {
                    return new HttpFiltersAdapter(originalRequest, ctx) {
                        @Override
                        public org.microproxy.http.HttpResponse clientToProxyRequest(org.microproxy.http.HttpObject o) {
                            if (o instanceof org.microproxy.http.HttpRequest r) {
                                r.setUri(target);
                                r.headers().set("Host", java.net.URI.create(target).getAuthority());
                            }
                            return null;
                        }
                    };
                }
            };
            proxy = bootstrap().withFiltersSource(rewriting).start();
            String response = forward("example.com", 80);
            assertEquals("403", status(response), target + ": " + response);
            proxy.abort();
        }
        assertNoConnection(listener);
    }

    @Test
    void aResolverThatAnswersWithAnInternalAddressIsDenied() throws Exception {
        Listener listener = new Listener();
        AtomicInteger lookups = new AtomicInteger();
        proxy = bootstrap().withServerResolver((host, port) -> {
            lookups.incrementAndGet();
            return new InetSocketAddress(TestSupport.LOOPBACK, listener.port());
        }).start();
        // (a name that resolved to a denied address is answered as a name that did not resolve; the stats keep the reason)
        assertEquals("502", status(forward("public.example.com", 80)));
        assertEquals("502", status(connect("public.example.com:443")));
        assertEquals(2, lookups.get(), "every connection resolved again, and was judged again");
        assertNoConnection(listener);
        assertEquals(2, value(proxy.getStats(), "destination.denied.loopback"));
    }

    @Test
    void aChainedProxyIsNotJudgedButWhatIsHandedToItIs() throws Exception {
        Listener chained = new Listener();
        Listener direct = new Listener();
        // routes everything through the operator's proxy, which is on loopback
        proxy = bootstrap().withChainProxyManager(new UpstreamProxyManager("http://127.0.0.1:" + chained.port(), null, null)).start();
        for (String host : List.of("127.0.0.1", "localhost", "LOCALHOST.", "0x7f.1", "2130706433", "[::1]", "169.254.169.254",
                "[fd00:ec2::254]", "metadata.google.internal", "service.internal")) {
            assertEquals("403", status(forward(host, direct.port())), host);
            assertEquals("403", status(connect(host + ":" + direct.port())), host);
        }
        assertNoConnection(chained);
        assertNoConnection(direct);
        // a public name goes to the chained proxy, whose own address (loopback) is the operator's
        String response = forward("public.example.com", 80);
        assertTrue(!status(response).equals("403"), response);
        TestSupport.eventually("the chained proxy got the connection", () -> chained.accepted.get() >= 1);
    }

    @Test
    void noProxyRulesGoDirectButAreStillJudged() throws Exception {
        Listener chained = new Listener();
        Listener direct = new Listener();
        // NO_PROXY: these go straight to the server, not to the proxy; the policy applies to them as to any
        proxy = bootstrap().withChainProxyManager(new UpstreamProxyManager("http://127.0.0.1:" + chained.port(), null,
                NoProxyRules.parse("localhost,127.0.0.1,.corp,10.0.0.0/8"))).start();
        // (".corp" names are not resolved here: such a name cannot be connected to, and gets 502, not 403)
        for (String host : List.of("127.0.0.1", "localhost", "10.1.2.3")) {
            assertEquals("403", status(forward(host, direct.port())), host);
            assertEquals("403", status(connect(host + ":" + direct.port())), host);
        }
        assertNoConnection(direct);
        assertNoConnection(chained);
    }

    @Test
    void aSocksClientIsRefusedTheSameWay() throws Exception {
        Listener listener = new Listener();
        proxy = bootstrap().withSocksServer(true).start();
        try (Socket s = new Socket(proxy.getListenAddress().getAddress(), proxy.getListenAddress().getPort())) {
            s.setSoTimeout(10_000);
            byte[] greeting = {5, 1, 0};
            s.getOutputStream().write(greeting);
            byte[] choice = s.getInputStream().readNBytes(2);
            assertEquals(0, choice[1]);
            byte[] request = {5, 1, 0, 1, 127, 0, 0, 1, (byte) (listener.port() >> 8), (byte) listener.port()};
            s.getOutputStream().write(request);
            byte[] reply = s.getInputStream().readNBytes(10);
            assertEquals(2, reply[1], "connection not allowed by ruleset");
        }
        assertNoConnection(listener);
    }

    @SuppressWarnings("unused")
    private static List<String> unused() {
        return new ArrayList<>();
    }
}

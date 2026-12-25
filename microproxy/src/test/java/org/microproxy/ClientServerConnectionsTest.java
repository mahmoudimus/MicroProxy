package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.microproxy.TestSupport.eventually;
import static org.microproxy.TestSupport.readUntil;
import static org.microproxy.TestSupport.write;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.microproxy.impl.ConnectionLimitsProbe;

/** The connections to servers that a client may have the proxy hold, each a file descriptor. */
@Timeout(value = 60, unit = TimeUnit.SECONDS)
class ClientServerConnectionsTest {

    /** Of 128 file descriptors 96 are for clients, and 24 for one: a connection of its own, and 23 to servers. */
    private static final int DESCRIPTORS = 128;
    private static final int ONE = 23;

    private final List<AutoCloseable> closing = new ArrayList<>();
    private final AtomicInteger waiting = new AtomicInteger();
    private final AtomicInteger accepted = new AtomicInteger();
    private final List<FlowRecord> records = new java.util.concurrent.CopyOnWriteArrayList<>();
    private HttpProxyServer proxy;

    /** What waits at a server until the test is over. */
    private final java.util.concurrent.CountDownLatch end = new java.util.concurrent.CountDownLatch(1);

    @AfterEach
    void tearDown() throws Exception {
        end.countDown();
        for (AutoCloseable c : closing.reversed()) c.close();
    }

    private <T extends AutoCloseable> T closing(T c) {
        closing.add(c);
        return c;
    }

    /** {@code /wait} gets no answer; other requests do, on a connection that is kept. */
    private TestSupport.RawServer origin() {
        return closing(TestSupport.rawServer(s -> {
            accepted.incrementAndGet();
            for (String head; !(head = readUntil(s.getInputStream(), "\r\n\r\n")).isEmpty(); ) {
                if (head.contains("/wait")) {
                    waiting.incrementAndGet();
                    while (s.getInputStream().read() >= 0) { }
                    return;
                }
                write(s.getOutputStream(), "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
            }
        }));
    }

    private HttpProxyServerBootstrap bootstrap() {
        HttpProxyServerBootstrap b = TestBootstrap.bootstrap().withPort(0).withMetrics(true).withHttp2Cleartext(true).withAcceptProxyProtocol(true)
                .withProxyProtocolTrustedSources("127.0.0.1")
                .plusActivityTracker(new ActivityTracker() {
                    @Override
                    public void flowEnded(FlowRecord record) {
                        records.add(record);
                    }
                });
        ConnectionLimitsProbe.descriptors(b, DESCRIPTORS);
        return b;
    }

    private void start(HttpProxyServerBootstrap b) {
        proxy = b.start();
        closing.add(proxy::abort);
    }

    /** An HTTP/2 connection of the client at {@code address}, as a PROXY header says. */
    private H2StreamClient http2(String address) throws Exception {
        return closing(H2StreamClient.from(address, proxy.getListenAddress(), "x.test"));
    }

    /** Where connections to the proxy count for {@code address}: the header goes ahead, through a relay of its own. */
    private InetSocketAddress from(String address) {
        InetSocketAddress to = proxy.getListenAddress();
        TestSupport.RawServer relay = closing(TestSupport.rawServer(s -> {
            try (Socket p = new Socket(to.getAddress(), to.getPort())) {
                p.setTcpNoDelay(true);
                write(p.getOutputStream(), "PROXY TCP4 " + address + " 192.0.2.1 40000 80\r\n");
                Thread up = Thread.ofVirtual().start(() -> {
                    try {
                        copy(s, p);
                        p.shutdownOutput();
                    } catch (IOException e) {
                        // the end
                    }
                });
                copy(p, s);
                up.interrupt();
            }
        }));
        return relay.address();
    }

    private static void copy(Socket from, Socket to) throws IOException {
        byte[] b = new byte[16_384];
        for (int n; (n = from.getInputStream().read(b)) >= 0; ) to.getOutputStream().write(b, 0, n);
    }

    private long stat(String name) {
        return MetricsAssertions.value(proxy.getStats(), "http.MicroProxy." + name);
    }

    /** With requests that wait at the server, on however many connections. */
    @Test
    void oneClientLeavesOthersTheirs() throws Exception {
        start(bootstrap().withReverseProxy("http://127.0.0.1:" + origin().port()));
        H2StreamClient first = http2("203.0.113.1");
        List<H2StreamClient.Stream> streams = new ArrayList<>();
        for (int i = 0; i < 40; i++) streams.add(first.open(first.request("GET", "/wait"), true));
        eventually("all it may have", () -> waiting.get() == ONE && stat("downstream_rq_server_connection_overflow") == 40 - ONE);
        assertEquals(ONE, ConnectionLimitsProbe.servers(proxy));
        FlowRecord refused = records.stream().filter(r -> r.response() != null && r.response().status().code() == 503).findFirst().orElseThrow();
        assertEquals("client_server_connections", refused.responseCodeDetails());
        assertEquals(java.util.EnumSet.of(ResponseFlag.UPSTREAM_OVERFLOW), refused.responseFlags());

        H2StreamClient another = http2("198.51.100.1");
        for (int i = 0; i < 5; i++) assertEquals(200, another.open(another.request("GET", "/"), true).status());
        // Nothing is left of it once it has gone.
        first.close();
        another.close();
        eventually("all given back", () -> ConnectionLimitsProbe.servers(proxy) == 0 && ConnectionLimitsProbe.current(proxy) == 0
                && ConnectionLimitsProbe.bytes(proxy) == 0);
    }

    /** Streams on one connection to a server over HTTP/2 take no more than that. */
    @Test
    void streamsToAnHttp2ServerShareOne() throws Exception {
        H2TestOrigin.Options options = new H2TestOrigin.Options();
        options.cleartext = true;
        H2TestOrigin origin = closing(new H2TestOrigin(null, options, s -> {
            waiting.incrementAndGet();
            eventually("all at once", () -> waiting.get() == 90);
            s.respond(200, true);
        }));
        start(bootstrap().withReverseProxy("h2c://127.0.0.1:" + origin.port()));
        H2StreamClient client = http2("203.0.113.1");
        List<H2StreamClient.Stream> streams = new ArrayList<>();
        for (int i = 0; i < 90; i++) streams.add(client.open(client.request("GET", "/"), true));
        for (H2StreamClient.Stream s : streams) assertEquals(200, s.status());
        assertEquals(0, stat("downstream_rq_server_connection_overflow"));
        assertTrue(ConnectionLimitsProbe.servers(proxy) <= 2, ConnectionLimitsProbe.servers(proxy) + " connections");
    }

    /** Its idle connections to other servers give way to one that a request needs. */
    @Test
    void idleConnectionsGiveWay() throws Exception {
        List<TestSupport.RawServer> origins = new ArrayList<>();
        for (int i = 0; i < 2 * ONE; i++) origins.add(origin());
        start(bootstrap());
        H2StreamClient client = http2("203.0.113.1");
        for (TestSupport.RawServer o : origins) {
            assertEquals(200, client.open(H2StreamClientRequests.to("127.0.0.1:" + o.port()), true).status(), "to " + o.port());
        }
        assertEquals(0, stat("downstream_rq_server_connection_overflow"));
        assertTrue(ConnectionLimitsProbe.servers(proxy) <= ONE, ConnectionLimitsProbe.servers(proxy) + " connections");
        assertEquals(2 * ONE, accepted.get());
        // At the limit those that are kept serve on: no connection is closed to open another like it.
        for (int i = 0; i < 300; i++) {
            // (The answer is here before the proxy is through with the request: until then its connection is not to be had.)
            eventually("the last request is over", () -> ConnectionLimitsProbe.idle(proxy));
            assertTrue(ConnectionLimitsProbe.servers(proxy) <= ONE, ConnectionLimitsProbe.servers(proxy) + " connections");
            TestSupport.RawServer o = origins.get(2 * ONE - 10 + i % 10);
            assertEquals(200, client.open(H2StreamClientRequests.to("127.0.0.1:" + o.port()), true).status());
        }
        assertEquals(2 * ONE, accepted.get());
    }

    /** A tunnel in a stream has a place, which covers its server. */
    @Test
    void aTunnelCountsOnce() throws Exception {
        TestSupport.RawServer origin = origin();
        start(bootstrap());
        H2StreamClient client = http2("203.0.113.1");
        // (Of 24 the connection has one, and eleven tunnels two each.)
        for (int i = 0; i < 11; i++) {
            assertEquals(200, client.open(H2StreamClient.connect("127.0.0.1:" + origin.port()), false).status(), i + ". tunnel");
        }
        assertEquals(12, ConnectionLimitsProbe.current(proxy));
        assertEquals(503, client.open(H2StreamClient.connect("127.0.0.1:" + origin.port()), false).status());
    }

    private void allGivenBack() throws Exception {
        eventually("all given back", () -> ConnectionLimitsProbe.servers(proxy) == 0 && ConnectionLimitsProbe.current(proxy) == 0
                && ConnectionLimitsProbe.bytes(proxy) == 0);
    }

    /** The time is up while the request waits to try again: nothing was opened, and nothing is held. */
    @Test
    void noneIsHeldForAnAttemptThatIsNotMade() throws Exception {
        Socket refusing = closing(TestSupport.refusingPort());
        InetSocketAddress none = new InetSocketAddress(TestSupport.LOOPBACK, refusing.getLocalPort());
        InetSocketAddress next = origin().address();
        start(bootstrap().withMaxStreamDuration(java.time.Duration.ofMillis(200))
                .withChainedProxyRetryBackoff(RetryBackoff.fixed(java.time.Duration.ofMinutes(10)).unbudgeted())
                .withChainProxyManager((request, queue, details) -> queue.addAll(List.of(() -> none, () -> next))));
        try (H2StreamClient client = http2("203.0.113.1")) {
            assertEquals(408, client.open(H2StreamClientRequests.to("x.test"), true).status());
        }
        allGivenBack();
    }

    /** A chained proxy over HTTP/2 that has {@code answer} given to each stream, by how many came before. */
    private ChainedProxy http2Proxy(H2TestOrigin.Handler answer) throws Exception {
        H2TestOrigin.Options options = new H2TestOrigin.Options();
        options.cleartext = true;
        InetSocketAddress address = closing(new H2TestOrigin(null, options, answer)).address();
        return new ChainedProxyAdapter() {
            @Override
            public InetSocketAddress getChainedProxyAddress() {
                return address;
            }

            @Override
            public boolean http2() {
                return true;
            }
        };
    }

    /** Each connection to a chained proxy counts, also the second that one request makes. */
    @Test
    void eachConnectionToAChainedProxyCounts() throws Exception {
        AtomicInteger streams = new AtomicInteger();
        ChainedProxy chained = http2Proxy(s -> {
            if (streams.getAndIncrement() == 0) {
                s.conn.goAway(0, io.github.mahmoudimus.http2.ErrorCode.NO_ERROR);
                s.readBody();
                return;
            }
            s.respond(200, false);
            s.readBody();
        });
        start(bootstrap().withChainProxyManager((request, queue, details) -> queue.add(chained)));
        try (H2StreamClient client = http2("203.0.113.1")) {
            assertEquals(200, client.open(H2StreamClient.connect("origin.test:443"), false).status());
            assertEquals(2, streams.get());
            eventually("the first is closed", () -> ConnectionLimitsProbe.servers(proxy) == 1);
            Thread.sleep(200);
            assertEquals(1, ConnectionLimitsProbe.servers(proxy, "203.0.113.1"));
        }
    }

    /** At its limit a client still gets streams on a connection that is there. */
    @Test
    void aStreamToAChainedProxyNeedsNone() throws Exception {
        // (The first request stays: an idle connection would give way.)
        AtomicInteger streams = new AtomicInteger();
        ChainedProxy chained = http2Proxy(s -> {
            if (streams.getAndIncrement() == 0) end.await();
            else s.respond(200, true);
        });
        start(bootstrap().withChainProxyManager((request, queue, details) -> queue.add(chained)));
        H2StreamClient client = http2("203.0.113.1");
        client.open(H2StreamClientRequests.to("x.test"), true);
        eventually("the first is there", () -> streams.get() == 1);
        closing(ConnectionLimitsProbe.fill(proxy, "203.0.113.1"));
        assertEquals(200, client.open(H2StreamClientRequests.to("x.test"), true).status());
        assertEquals(0, stat("downstream_rq_server_connection_overflow"));
    }

    /** At its limit too a request that a shared connection's server turned away gets a connection of its own. */
    @Test
    void whatReplacesAConnectionIsNotRefused() throws Exception {
        org.microproxy.tls.CertificateAuthority proxyCa = org.microproxy.tls.CertificateAuthority.generate("Files Proxy CA");
        org.microproxy.tls.CertificateAuthority originCa = org.microproxy.tls.CertificateAuthority.generate("Files Origin CA");
        AtomicInteger misdirected = new AtomicInteger();
        H2TestOrigin origin = closing(new H2TestOrigin(originCa.serverContext("a.test", "b.test"), new H2TestOrigin.Options(), s -> {
            if (s.header(":path").equals("/slow")) {
                waiting.incrementAndGet();
                end.await();
                return;
            }
            boolean refused = !s.header(":authority").startsWith(s.conn.sni());
            if (refused) misdirected.incrementAndGet();
            s.respond(refused ? 421 : 200, true);
        }));
        start(bootstrap().withManInTheMiddle(new org.microproxy.tls.CertificateAuthorityMitmManager(proxyCa, originCa.clientContext()))
                .withHttp2Upstream(true).withHttp2Options(Http2Options.builder().coalesceConnections(true).build())
                .withServerResolver((host, port) -> origin.address())
                .withSharedServerConnectionPool(true).withPoolSharedMitmConnections(true));
        String a = "a.test:" + origin.port();
        String b = "b.test:" + origin.port();
        H2StreamClient first = closing(H2StreamClient.intercepted(from("203.0.113.1"), a, proxyCa.clientContext()));
        first.open(first.request("GET", "/slow"), true);
        eventually("the first is there", () -> waiting.get() == 1);
        H2StreamClient second = closing(H2StreamClient.intercepted(from("203.0.113.1"), b, proxyCa.clientContext()));
        closing(ConnectionLimitsProbe.fill(proxy, "203.0.113.1"));
        assertEquals(200, second.open(second.request("GET", "/"), true).status());
        assertEquals(1, misdirected.get());
        assertEquals(0, stat("downstream_rq_server_connection_overflow"));
    }

    /** A connection that clients share counts for one who uses it, not for one who did. */
    @Test
    void aSharedConnectionCountsForWhoUsesIt() throws Exception {
        H2TestOrigin.Options options = new H2TestOrigin.Options();
        options.cleartext = true;
        H2TestOrigin origin = closing(new H2TestOrigin(null, options, s -> {
            if (s.header(":path").equals("/slow")) end.await();
            s.respond(200, true);
        }));
        start(bootstrap().withReverseProxy("h2c://127.0.0.1:" + origin.port()).withSharedServerConnectionPool(true));
        H2StreamClient office = http2("203.0.113.1");
        H2StreamClient other = http2("198.51.100.1");
        assertEquals(200, office.open(office.request("GET", "/"), true).status());
        assertEquals(1, ConnectionLimitsProbe.servers(proxy, "203.0.113.1"));
        H2StreamClient.Stream slow = other.open(other.request("GET", "/slow"), true);
        eventually("the other's", () -> ConnectionLimitsProbe.servers(proxy, "198.51.100.1") == 1);
        assertEquals(0, ConnectionLimitsProbe.servers(proxy, "203.0.113.1"));
        // While both use it, it is not moved about.
        assertEquals(200, office.open(office.request("GET", "/"), true).status());
        assertEquals(1, ConnectionLimitsProbe.servers(proxy, "198.51.100.1"));
        end.countDown();
        assertEquals(200, slow.status());
        assertEquals(1, origin.accepts.get());
        assertEquals(1, ConnectionLimitsProbe.servers(proxy));
    }

    /** Whose stream lasts has the connection, once the one that opened it has none there. */
    @Test
    void whoOpenedASharedConnectionIsRidOfIt() throws Exception {
        H2TestOrigin.Options options = new H2TestOrigin.Options();
        options.cleartext = true;
        java.util.concurrent.CountDownLatch first = new java.util.concurrent.CountDownLatch(1);
        AtomicInteger here = new AtomicInteger();
        H2TestOrigin origin = closing(new H2TestOrigin(null, options, s -> {
            here.incrementAndGet();
            (s.header(":path").equals("/slow") ? end : first).await();
            s.respond(200, true);
        }));
        start(bootstrap().withReverseProxy("h2c://127.0.0.1:" + origin.port()).withSharedServerConnectionPool(true));
        H2StreamClient office = http2("203.0.113.1");
        H2StreamClient other = http2("198.51.100.1");
        H2StreamClient.Stream opened = office.open(office.request("GET", "/"), true);
        eventually("the first is there", () -> here.get() == 1);
        H2StreamClient.Stream slow = other.open(other.request("GET", "/slow"), true);
        eventually("both are there", () -> here.get() == 2);
        assertEquals(1, ConnectionLimitsProbe.servers(proxy, "203.0.113.1"));
        first.countDown();
        assertEquals(200, opened.status());
        eventually("it is the other's", () -> ConnectionLimitsProbe.servers(proxy, "198.51.100.1") == 1);
        assertEquals(0, ConnectionLimitsProbe.servers(proxy, "203.0.113.1"));
        end.countDown();
        assertEquals(200, slow.status());
        assertEquals(1, origin.accepts.get());
    }

    /** One to an HTTP/3 server with a socket of its own counts, and gives way when it is idle. */
    @Test
    void anHttp3ConnectionWithItsOwnSocketCounts() throws Exception {
        org.microproxy.tls.CertificateAuthority ca = org.microproxy.tls.CertificateAuthority.generate("Files H3 CA");
        H3TestOrigin origin = closing(new H3TestOrigin(ca, 0, false));
        start(bootstrap().withAcceptProxyProtocol(false)
                .withManInTheMiddle(new org.microproxy.tls.CertificateAuthorityMitmManager(ca, org.microproxy.tls.SslContexts.trustAll()))
                .withHttp3Upstream(true).withHttp3UpstreamHosts("^origin\\.test:")
                .withHttp3Options(Http3Options.builder().upstreamProfile(org.microproxy.tls.BrowserProfile.chrome156())
                        .upstreamHandshakeTimeout(java.time.Duration.ofSeconds(30)).build())
                .withServerResolver((host, port) -> new InetSocketAddress(TestSupport.LOOPBACK, port)));
        try (Socket s = RawProxyClient.open(proxy.getListenAddress())) {
            assertEquals(200, RawProxyClient.exchange(s, "GET https://origin.test:" + origin.port() + "/hello HTTP/1.1\r\nHost: origin.test:"
                    + origin.port() + "\r\n\r\n").status());
        }
        assertEquals(1, origin.requests.get());
        assertEquals(1, ConnectionLimitsProbe.servers(proxy));
        // (Once the stream's end has been seen here, too.)
        for (int i = 0; i < 400 && ConnectionLimitsProbe.servers(proxy) > 0; i++) {
            ConnectionLimitsProbe.fill(proxy, null).close();
            Thread.sleep(25);
        }
        assertEquals(0, ConnectionLimitsProbe.servers(proxy), "it gives way");
    }

    /** TLS with a chained proxy takes memory as TLS with a server does. */
    @Test
    void tlsWithAChainedProxyIsCharged() throws Exception {
        int n = 5;
        assertEquals(n * 24 * 1024, heldThroughAChainedProxy(n, true) - heldThroughAChainedProxy(n, false));
    }

    /** What is charged for {@code n} requests that wait at a chained proxy. */
    private long heldThroughAChainedProxy(int n, boolean tls) throws Exception {
        org.microproxy.tls.CertificateAuthority ca = org.microproxy.tls.CertificateAuthority.generate("Files Chained CA");
        waiting.set(0);
        TestSupport.RawServer chained = closing(TestSupport.rawServer(raw -> {
            Socket s = raw;
            if (tls) {
                s = ca.serverContext("127.0.0.1").getSocketFactory().createSocket(raw, null, raw.getPort(), true);
                ((javax.net.ssl.SSLSocket) s).setUseClientMode(false);
            }
            readUntil(s.getInputStream(), "\r\n\r\n");
            waiting.incrementAndGet();
            s.getInputStream().read();
        }));
        start(bootstrap().withChainProxyManager((request, queue, details) -> queue.add(new ChainedProxyAdapter() {
            @Override
            public InetSocketAddress getChainedProxyAddress() {
                return chained.address();
            }

            @Override
            public boolean requiresEncryption() {
                return tls;
            }

            @Override
            public javax.net.ssl.SSLContext getSslContext() {
                return ca.clientContext();
            }
        })));
        try (H2StreamClient client = http2("203.0.113.1")) {
            for (int i = 0; i < n; i++) client.open(H2StreamClientRequests.to("x.test"), true);
            eventually("all there", () -> waiting.get() == n);
            return ConnectionLimitsProbe.bytes(proxy);
        }
    }

    /** Addresses for {@code name.test}: three that do not answer, and then {@code server}'s. */
    private HostResolver threeSilentOnes(TestSupport.RawServer server) throws IOException {
        List<InetSocketAddress> silent = new ArrayList<>();
        for (int i = 0; i < 3; i++) silent.add(HappyEyeballsProxyTest.blackHole(this::closing, "127.0.0.1", 0));
        return new HostResolver() {
            @Override
            public List<InetSocketAddress> resolveAll(String host, int port) {
                List<InetSocketAddress> all = new ArrayList<>(silent);
                all.add(server.address());
                return all;
            }

            @Override
            public InetSocketAddress resolve(String host, int port) {
                return resolveAll(host, port).getFirst();
            }
        };
    }

    /** Each address that is tried counts while it is, and those that lose give back. */
    @Test
    void addressesTriedTogetherCountUntilOneWins() throws Exception {
        start(bootstrap().withServerResolver(threeSilentOnes(origin())).withHappyEyeballsDelay(java.time.Duration.ofMillis(50)));
        H2StreamClient client = http2("203.0.113.1");
        AtomicInteger most = new AtomicInteger();
        H2StreamClient.Stream s = client.open(H2StreamClientRequests.to("name.test"), true);
        eventually("answered", () -> {
            most.accumulateAndGet(ConnectionLimitsProbe.servers(proxy, "203.0.113.1"), Math::max);
            return accepted.get() == 1;
        });
        assertEquals(200, s.status());
        assertTrue(most.get() >= 2 && most.get() <= 4, most + " at once");
        eventually("the others gave back", () -> ConnectionLimitsProbe.servers(proxy) == 1);
        assertEquals(1, ConnectionLimitsProbe.servers(proxy, "203.0.113.1"));
    }

    /** At its limit a client has no address tried beside another, until there is room; no request fails for that. */
    @Test
    void noAddressIsTriedBesideAnotherWithoutRoom() throws Exception {
        start(bootstrap().withServerResolver(threeSilentOnes(origin())).withHappyEyeballsDelay(java.time.Duration.ofMillis(50)));
        H2StreamClient client = http2("203.0.113.1");
        AutoCloseable full = ConnectionLimitsProbe.fill(proxy, "203.0.113.1", 1);
        int before = ConnectionLimitsProbe.servers(proxy);
        H2StreamClient.Stream s = client.open(H2StreamClientRequests.to("name.test"), true);
        eventually("the first is tried", () -> ConnectionLimitsProbe.servers(proxy) == before + 1);
        for (int i = 0; i < 20; i++) {
            Thread.sleep(25);
            assertEquals(before + 1, ConnectionLimitsProbe.servers(proxy));
        }
        assertEquals(0, accepted.get());
        full.close();
        assertEquals(200, s.status());
        assertEquals(0, stat("downstream_rq_server_connection_overflow"));
    }

    /** Without room beside it a silent address has its part of the time, not all of it. */
    @Test
    void withoutRoomEachAddressHasItsPartOfTheTime() throws Exception {
        start(bootstrap().withServerResolver(threeSilentOnes(origin())).withHappyEyeballsDelay(java.time.Duration.ofMillis(50))
                .withConnectTimeout(4_000));
        H2StreamClient client = http2("203.0.113.1");
        closing(ConnectionLimitsProbe.fill(proxy, "203.0.113.1", 1));
        assertEquals(200, client.open(H2StreamClientRequests.to("name.test"), true).status());
    }

    /** A connection that becomes idle as it is asked whether it is, is not taken for a busy one. */
    @Test
    void whatIsBeingLookedAtIsWaitedFor() throws Exception {
        H2TestOrigin.Options options = new H2TestOrigin.Options();
        options.cleartext = true;
        H2TestOrigin origin = closing(new H2TestOrigin(null, options, s -> s.respond(200, true)));
        start(bootstrap().withReverseProxy("h2c://127.0.0.1:" + origin.port()).withSharedServerConnectionPool(true));
        H2StreamClient client = http2("203.0.113.1");
        assertEquals(200, client.open(client.request("GET", "/"), true).status());
        eventually("it is kept", () -> ConnectionLimitsProbe.servers(proxy, "203.0.113.1") == 1);
        assertTrue(ConnectionLimitsProbe.closedThoughLocked(proxy, "203.0.113.1"));
    }

    /** A client whose connections are all busy is told as soon as one is idle, whatever that speaks. */
    @org.junit.jupiter.params.ParameterizedTest
    @org.junit.jupiter.params.provider.ValueSource(strings = {"h1", "h2", "h3"})
    void theFirstThatIsIdleSaysSo(String protocol) throws Exception {
        java.util.concurrent.CountDownLatch answer = new java.util.concurrent.CountDownLatch(1);
        AtomicInteger here = new AtomicInteger();
        String url;
        HttpProxyServerBootstrap b = bootstrap();
        switch (protocol) {
            case "h1" -> {
                TestSupport.RawServer origin = closing(TestSupport.rawServer(s -> {
                    readUntil(s.getInputStream(), "\r\n\r\n");
                    here.incrementAndGet();
                    answer.await();
                    write(s.getOutputStream(), "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
                    s.getInputStream().read();
                }));
                url = "http://127.0.0.1:" + origin.port() + "/";
            }
            case "h2" -> {
                H2TestOrigin.Options options = new H2TestOrigin.Options();
                options.cleartext = true;
                H2TestOrigin origin = closing(new H2TestOrigin(null, options, s -> {
                    here.incrementAndGet();
                    answer.await();
                    s.respond(200, true);
                }));
                b.withReverseProxy("h2c://127.0.0.1:" + origin.port());
                url = "http://x.test/";
            }
            default -> {
                org.microproxy.tls.CertificateAuthority ca = org.microproxy.tls.CertificateAuthority.generate("Files Idle CA");
                H3TestOrigin origin = closing(new H3TestOrigin(ca, 0, false));
                b.withManInTheMiddle(new org.microproxy.tls.CertificateAuthorityMitmManager(ca, org.microproxy.tls.SslContexts.trustAll()))
                        .withHttp3Upstream(true).withHttp3UpstreamHosts("^origin\\.test:")
                        .withHttp3Options(Http3Options.builder().upstreamProfile(org.microproxy.tls.BrowserProfile.chrome156())
                                .upstreamHandshakeTimeout(java.time.Duration.ofSeconds(30)).build())
                        .withServerResolver((host, port) -> new InetSocketAddress(TestSupport.LOOPBACK, port))
                        .withFiltersSource((request, flow) -> new HttpFiltersAdapter(request, flow) {
                            @Override
                            public org.microproxy.http.HttpObject serverToProxyResponse(org.microproxy.http.HttpObject o) {
                                here.incrementAndGet();
                                try {
                                    answer.await();
                                } catch (InterruptedException e) {
                                    Thread.currentThread().interrupt();
                                }
                                return o;
                            }
                        });
                url = "https://origin.test:" + origin.port() + "/hello";
            }
        }
        start(b);
        H2StreamClient client = http2("203.0.113.1");
        java.net.URI to = java.net.URI.create(url);
        H2StreamClient.Stream s = client.open(List.of(new io.github.mahmoudimus.http2.HeaderField(":method", "GET"),
                new io.github.mahmoudimus.http2.HeaderField(":scheme", to.getScheme()),
                new io.github.mahmoudimus.http2.HeaderField(":authority", to.getAuthority()),
                new io.github.mahmoudimus.http2.HeaderField(":path", to.getPath())), true);
        eventually("it is there", () -> here.get() > 0);
        ConnectionLimitsProbe.stopClock(proxy);
        AutoCloseable full = closing(ConnectionLimitsProbe.fill(proxy, "203.0.113.1"));
        assertTrue(ConnectionLimitsProbe.knownBusy(proxy, "203.0.113.1"));
        int before = ConnectionLimitsProbe.servers(proxy);
        answer.countDown();
        assertEquals(200, s.status());
        eventually("it said so", () -> !ConnectionLimitsProbe.knownBusy(proxy, "203.0.113.1"));
        assertEquals(before, ConnectionLimitsProbe.servers(proxy));
        full.close();
    }

    /** A pooled connection counts for the client that uses it last. */
    @Test
    void aLeasedConnectionCountsForWhoLeasedIt() throws Exception {
        TestSupport.RawServer origin = origin();
        start(bootstrap().withSharedServerConnectionPool(true));
        for (String address : List.of("203.0.113.1", "198.51.100.1", "203.0.113.1")) {
            H2StreamClient client = http2(address);
            assertEquals(200, client.open(H2StreamClientRequests.to("127.0.0.1:" + origin.port()), true).status());
            client.close();
            eventually(address, () -> ConnectionLimitsProbe.servers(proxy, address) == 1 && ConnectionLimitsProbe.current(proxy) == 0);
            assertEquals(1, ConnectionLimitsProbe.servers(proxy));
        }
        assertEquals(1, accepted.get());
    }

    /** An HTTP/3 connection with a socket of its own that is not made leaves nothing behind. */
    @Test
    void aFailedHttp3ConnectionLeavesNothing() throws Exception {
        org.microproxy.tls.CertificateAuthority ca = org.microproxy.tls.CertificateAuthority.generate("Files Failed CA");
        // (Neither answers: no QUIC, and no TLS.)
        java.net.DatagramSocket silent = closing(new java.net.DatagramSocket(new InetSocketAddress(TestSupport.LOOPBACK, 0)));
        start(bootstrap().withAcceptProxyProtocol(false)
                .withManInTheMiddle(new org.microproxy.tls.CertificateAuthorityMitmManager(ca, org.microproxy.tls.SslContexts.trustAll()))
                .withHttp3Upstream(true).withHttp3UpstreamHosts("^origin\\.test:")
                .withHttp3Options(Http3Options.builder().upstreamProfile(org.microproxy.tls.BrowserProfile.chrome156())
                        .upstreamHandshakeTimeout(java.time.Duration.ofMillis(300)).build())
                .withServerResolver((host, port) -> new InetSocketAddress(TestSupport.LOOPBACK, port)));
        String authority = "origin.test:" + silent.getLocalPort();
        try (Socket s = RawProxyClient.open(proxy.getListenAddress())) {
            assertEquals(502, RawProxyClient.exchange(s, "GET https://" + authority + "/ HTTP/1.1\r\nHost: " + authority + "\r\n\r\n").status());
        }
        allGivenBack();
    }

    /** Nor does one that a filter ends as it begins. */
    @Test
    void whatAFilterEndsLeavesNothing() throws Exception {
        TestSupport.RawServer origin = origin();
        start(bootstrap().withFiltersSource((request, flow) -> new HttpFiltersAdapter(request, flow) {
            @Override
            public void proxyToServerConnectionStarted() {
                waiting.incrementAndGet();
                throw new IllegalStateException("of a test");
            }
        }));
        try (H2StreamClient client = http2("203.0.113.1")) {
            H2StreamClient.Stream s = client.open(H2StreamClientRequests.to("127.0.0.1:" + origin.port()), true);
            eventually("the filter is asked", () -> waiting.get() > 0);
            eventually("nothing is held for it", () -> ConnectionLimitsProbe.servers(proxy) == 0);
            s.reset(io.github.mahmoudimus.http2.ErrorCode.CANCEL);
        }
        allGivenBack();
        assertEquals(0, accepted.get());
    }

    /** That no address answered in time is what the client is told, whether they were tried together or one by one. */
    @org.junit.jupiter.params.ParameterizedTest
    @org.junit.jupiter.params.provider.ValueSource(booleans = {false, true})
    void silentAddressesAreATimeout(boolean room) throws Exception {
        List<InetSocketAddress> silent = new ArrayList<>();
        for (int i = 0; i < 2; i++) silent.add(HappyEyeballsProxyTest.blackHole(this::closing, "127.0.0.1", 0));
        start(bootstrap().withHappyEyeballsDelay(java.time.Duration.ofMillis(50)).withConnectTimeout(1_000).withServerResolver(new HostResolver() {
            @Override
            public List<InetSocketAddress> resolveAll(String host, int port) {
                return silent;
            }

            @Override
            public InetSocketAddress resolve(String host, int port) {
                return silent.getFirst();
            }
        }));
        H2StreamClient client = http2("203.0.113.1");
        if (!room) closing(ConnectionLimitsProbe.fill(proxy, "203.0.113.1", 1));
        client.open(H2StreamClientRequests.to("name.test"), true).status();
        eventually("recorded", () -> !records.isEmpty());
        ProxyFailure failure = records.getFirst().failure().orElseThrow();
        Throwable cause = ((ProxyFailure.ConnectFailed) failure).cause();
        assertTrue(cause instanceof java.net.SocketTimeoutException, failure.toString());
        // (Not that the proxy closed the first one's socket for the second.)
        org.junit.jupiter.api.Assertions.assertFalse(cause.getMessage().toLowerCase(java.util.Locale.ROOT).contains("closed"), cause.getMessage());
    }
}

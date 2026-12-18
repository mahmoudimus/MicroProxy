package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;

import io.github.mahmoudimus.http2.HeaderField;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.microproxy.tls.CertificateAuthorityMitmManager;
import org.microproxy.tls.SelfSignedSslContextSource;

/**
 * What an HTTP/2 chained proxy, and servers of HTTP/2 and HTTP/3 clients, are told a request is for:
 * what its absolute URI says over HTTP/1.1.
 */
@Timeout(value = 60, unit = TimeUnit.SECONDS)
class Http2ProxyTargetTest {

    private final ChainTestSupport.Proxies proxies = new ChainTestSupport.Proxies();
    private final List<AutoCloseable> closeables = new ArrayList<>();

    @AfterEach
    void tearDown() throws Exception {
        proxies.close();
        for (AutoCloseable c : closeables) c.close();
    }

    /** An HTTP/2 server with prior knowledge that records the pseudo-header fields of each request. */
    private H2TestOrigin recording(List<String> seen) throws Exception {
        H2TestOrigin.Options options = new H2TestOrigin.Options();
        options.cleartext = true;
        H2TestOrigin origin = new H2TestOrigin(null, options, s -> {
            seen.add(s.header(":method") + " " + s.header(":scheme") + " " + s.header(":authority") + " "
                    + s.header(":path"));
            s.readBody();
            s.respond(200, true, "x-fields", "recorded");
        });
        closeables.add(origin);
        return origin;
    }

    private static ChainedProxy h2c(InetSocketAddress address) {
        return Http2ChainedProxyTest.chained(address, true, false, null, null);
    }

    private static int send(HttpProxyServer proxy, String methodAndTarget, String host) throws Exception {
        return ChainTestSupport.status(TestSupport.rawExchange(proxy.getListenAddress(),
                methodAndTarget + " HTTP/1.1\r\nHost: " + host + "\r\nConnection: close\r\n\r\n"));
    }

    /** With the client's {@code Host} kept, the chained proxy is still sent to the upstream. */
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void aReverseProxysUpstreamIsNamedWhateverTheHost(boolean fallback) throws Exception {
        List<String> seen = new CopyOnWriteArrayList<>();
        ChainedProxy chained = h2c(recording(seen).address());
        try (Socket refusing = TestSupport.refusingPort()) {
            String upstream = "127.0.0.1:" + refusing.getLocalPort();
            for (boolean keep : new boolean[] {false, true}) {
                HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap().withReverseProxy("http://" + upstream)
                        .withKeepHostHeader(keep).withChainProxyManager(fallback
                                ? ChainTestSupport.always(ChainedProxyAdapter.FALLBACK_TO_DIRECT_CONNECTION, chained)
                                : ChainTestSupport.always(chained)));
                seen.clear();
                assertEquals(200, send(proxy, "GET /a?b", "client.test"));
                assertEquals(200, send(proxy, "OPTIONS *", "client.test"));
                assertEquals(200, send(proxy, "OPTIONS /", "client.test"));
                assertEquals(List.of("GET http " + upstream + " /a?b", "OPTIONS http " + upstream + " *",
                        "OPTIONS http " + upstream + " /"), seen, "keep " + keep);
            }
        }
    }

    /** A filter's Host is the server's to read: the URI says where the request goes. */
    @Test
    void aForwardProxysTargetIsTheUris() throws Exception {
        List<String> seen = new CopyOnWriteArrayList<>();
        HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap()
                .withChainProxyManager(ChainTestSupport.always(h2c(recording(seen).address())))
                .withFiltersSource(HttpFilters.builder().onRequest(request -> {
                    request.headers().set("Host", "other.test");
                    return null;
                }).build()));
        for (String target : List.of("GET http://a.test:81/x", "OPTIONS http://a.test", "OPTIONS http://a.test/",
                "OPTIONS http://a.test?q", "GET http://a.test")) {
            assertEquals(200, send(proxy, target, "a.test"), target);
        }
        assertEquals(List.of("GET http a.test:81 /x", "OPTIONS http a.test *", "OPTIONS http a.test /",
                "OPTIONS http a.test /?q", "GET http a.test /"), seen);
    }

    /** An origin-form {@code OPTIONS *} goes to an HTTP/1.1 chained proxy as an absolute URI, first choice or not. */
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void anAsteriskGoesToAnHttp1ChainedProxyByItsHost(boolean fallback) throws Exception {
        List<String> seen = new CopyOnWriteArrayList<>();
        try (Socket refusing = TestSupport.refusingPort();
                TestSupport.RawServer chained = TestSupport.rawServer(s -> {
                    String head = TestSupport.readUntil(s.getInputStream(), "\r\n\r\n");
                    seen.add(head.substring(0, head.indexOf("\r\n")));
                    TestSupport.write(s.getOutputStream(), "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 0\r\n\r\n");
                })) {
            ChainedProxy proxy = ChainTestSupport.http(chained.address());
            HttpProxyServer micro = proxies.start(TestBootstrap.bootstrap().withAllowRequestToOriginServer(true)
                    .withChainProxyManager(fallback
                            ? ChainTestSupport.always(ChainedProxyAdapter.FALLBACK_TO_DIRECT_CONNECTION, proxy)
                            : ChainTestSupport.always(proxy)));
            String host = "127.0.0.1:" + refusing.getLocalPort();
            assertEquals(200, send(micro, "OPTIONS *", host));
            assertEquals(200, send(micro, "GET /a", host));
            assertEquals(List.of("OPTIONS http://" + host + " HTTP/1.1", "GET http://" + host + "/a HTTP/1.1"), seen);
        }
    }

    /** {@code OPTIONS *} of an HTTP/2 or HTTP/3 client of a forward proxy names its server by its authority. */
    @Test
    void anAsteriskOfAnHttp2OrHttp3ClientReachesItsServer() throws Exception {
        List<String> seen = new CopyOnWriteArrayList<>();
        try (TestSupport.RawServer server = TestSupport.rawServer(s -> {
            String head = TestSupport.readUntil(s.getInputStream(), "\r\n\r\n");
            seen.add(head.substring(0, head.indexOf("\r\n")));
            TestSupport.write(s.getOutputStream(), "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 0\r\n\r\n");
        })) {
            String authority = "127.0.0.1:" + server.port();
            HttpProxyServer http2 = proxies.start(TestBootstrap.bootstrap().withHttp2Cleartext(true));
            try (H2TestClient c = H2TestClient.cleartext(http2.getListenAddress(), authority).handshake()) {
                c.headers(1, List.of(new HeaderField(":method", "OPTIONS"), new HeaderField(":scheme", "http"),
                        new HeaderField(":authority", authority), new HeaderField(":path", "*")), true);
                assertEquals(200, c.response(1).status());
                c.headers(3, List.of(new HeaderField(":method", "GET"), new HeaderField(":scheme", "http"),
                        new HeaderField(":authority", authority), new HeaderField(":path", "*")), true);
                // (Refused, by the codec or the proxy.)
                org.junit.jupiter.api.Assertions.assertNotEquals(200, c.response(3).status());
            }
            SelfSignedSslContextSource tls = new SelfSignedSslContextSource();
            HttpProxyServer http3 = proxies.start(TestBootstrap.bootstrap().withSslContextSource(tls).withHttp3(true));
            try (H3TestClient c = H3TestClient.connect(
                    new InetSocketAddress(TestSupport.LOOPBACK, http3.getListenAddress().getPort()), "localhost",
                    tls.getCertificate())) {
                assertEquals(200, c.readResponse(c.send(http3("OPTIONS", authority), true)).status());
                try {
                    org.junit.jupiter.api.Assertions.assertNotEquals(200,
                            c.readResponse(c.send(http3("GET", authority), true)).status());
                } catch (java.io.IOException refused) {
                    // reset by the codec: refused too
                }
            }
            assertEquals(List.of("OPTIONS * HTTP/1.1", "OPTIONS * HTTP/1.1"), seen);
        }
    }

    private static List<io.github.mahmoudimus.http3.HeaderField> http3(String method, String authority) {
        return List.of(new io.github.mahmoudimus.http3.HeaderField(":method", method),
                new io.github.mahmoudimus.http3.HeaderField(":scheme", "http"),
                new io.github.mahmoudimus.http3.HeaderField(":authority", authority),
                new io.github.mahmoudimus.http3.HeaderField(":path", "*"));
    }

    /** The server behind a tunnel gets the same for a request that finds the connection made. */
    @Test
    void aServerBehindATunnelGetsTheAsteriskOnAReusedConnection() throws Exception {
        List<String> seen = new CopyOnWriteArrayList<>();
        H2TestOrigin origin = recording(seen);
        try (ChainTestSupport.RecordingConnectProxy tunnel = new ChainTestSupport.RecordingConnectProxy()) {
            String upstream = "127.0.0.1:" + origin.port();
            HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap().withReverseProxy("h2c://" + upstream)
                    .withChainProxyManager(ChainTestSupport.always(ChainTestSupport.http(tunnel.address()))));
            try (Socket client = ChainTestSupport.open(proxy.getListenAddress())) {
                for (int i = 0; i < 3; i++) {
                    TestSupport.write(client.getOutputStream(), (i == 1 ? "GET /a" : "OPTIONS *")
                            + " HTTP/1.1\r\nHost: client.test\r\n\r\n");
                    String head = TestSupport.readUntil(client.getInputStream(), "\r\n\r\n");
                    assertEquals(200, ChainTestSupport.status(head));
                    if (head.toLowerCase(java.util.Locale.ROOT).contains("chunked")) {
                        TestSupport.readUntil(client.getInputStream(), "0\r\n\r\n");
                    }
                }
            }
            assertEquals(List.of("OPTIONS http " + upstream + " *", "GET http " + upstream + " /a",
                    "OPTIONS http " + upstream + " *"), seen);
            assertEquals(1, origin.accepts.get());
        }
    }

    /** A per-try timeout does not make a request wait past the idle timeout, as over HTTP/1.1. */
    @Test
    void aPerTryTimeoutLeavesTheIdleTimeout() throws Exception {
        H2TestOrigin.Options options = new H2TestOrigin.Options();
        options.cleartext = true;
        java.util.concurrent.CountDownLatch end = new java.util.concurrent.CountDownLatch(1);
        RetryPolicy policy = RetryPolicy.builder().retryOn(RetryPolicy.RetryOn.RESET).perTryTimeout(Duration.ofHours(1)).build();
        List<String> statuses = new ArrayList<>();
        try (H2TestOrigin silent = new H2TestOrigin(null, options, s -> {
                    s.readBody();
                    end.await();
                });
                TestSupport.RawServer http1 = TestSupport.rawServer(s -> s.getInputStream().readAllBytes());
                H3TestOrigin http3 = new H3TestOrigin(Http2ChainedProxyTest.originCa)) {
            for (String upstream : List.of("http://127.0.0.1:" + http1.port(), "h2c://127.0.0.1:" + silent.port())) {
                HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap().withReverseProxy(upstream)
                        .withRetryPolicy(policy).withIdleConnectionTimeout(Duration.ofMillis(500)));
                statuses.add(answer(proxy, "GET /"));
            }
            HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap().withHttp3Upstream(true)
                    .withHttp3UpstreamHosts("^localhost:").withRetryPolicy(policy)
                    .withIdleConnectionTimeout(Duration.ofMillis(500))
                    .withManInTheMiddle(new CertificateAuthorityMitmManager(Http2ChainedProxyTest.proxyCa,
                            Http2ChainedProxyTest.originCa.clientContext())));
            statuses.add(answer(proxy, "GET https://localhost:" + http3.port() + "/hold"));
            http3.release.countDown();
        } finally {
            end.countDown();
        }
        assertEquals(List.of("504", "504", "504"), statuses, "HTTP/1.1, HTTP/2, HTTP/3");
    }

    /**
     * A plain session after a {@code CONNECT} goes to its target through an HTTP chained proxy, with
     * no tunnel at hand, whatever its {@code Host} says: through a tunnel to the target the
     * destination policy judged, its request in origin-form with the {@code Host} it has (a virtual
     * host at that address, say).
     */
    @ParameterizedTest
    @ValueSource(strings = {"169.254.169.254", "", "own"})
    void aPlainSessionGoesToItsConnectTargetThroughAnHttpChainedProxy(String host) throws Exception {
        List<String> seen = new CopyOnWriteArrayList<>();
        List<String> hosts = new CopyOnWriteArrayList<>();
        try (Socket refusing = TestSupport.refusingPort();
                TestSupport.RawServer chained = TestSupport.rawServer(s -> {
                    String head;
                    while (!(head = TestSupport.readUntil(s.getInputStream(), "\r\n\r\n")).isEmpty()) {
                        String line = head.substring(0, head.indexOf("\r\n"));
                        seen.add(line);
                        if (!line.startsWith("CONNECT ")) {
                            head.lines().filter(l -> l.regionMatches(true, 0, "Host:", 0, 5)).forEach(hosts::add);
                        }
                        // (A tunnel: what follows on it is the target's, answered here as the target.)
                        TestSupport.write(s.getOutputStream(), line.startsWith("CONNECT ")
                                ? "HTTP/1.1 200 Connection established\r\n\r\n"
                                : "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
                    }
                })) {
            // With interception, the CONNECT's tunnel waits for a TLS handshake; the shared pool takes
            // no such tunnel, so the plain session that follows has none at hand.
            HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap().withSharedServerConnectionPool(true)
                    .withManInTheMiddle(new CertificateAuthorityMitmManager(Http2ChainedProxyTest.proxyCa,
                            Http2ChainedProxyTest.originCa.clientContext()))
                    .withChainProxyManager(ChainTestSupport.always(ChainTestSupport.http(chained.address()))));
            String target = "127.0.0.1:" + refusing.getLocalPort();
            try (Socket client = ChainTestSupport.open(proxy.getListenAddress())) {
                assertEquals(200, ChainTestSupport.status(ChainTestSupport.connect(client, target)));
                for (String h : List.of(host.equals("own") ? "127.0.0.1" : host)) {
                    TestSupport.write(client.getOutputStream(), "GET /x HTTP/1.1\r\nHost: " + h + "\r\n\r\n");
                    String got = TestSupport.readUntil(client.getInputStream(), "\r\n\r\n");
                    assertEquals("200", got.isEmpty() ? h + seen : got.substring(9, 12));
                }
            }
            // (The CONNECT's tunnel, made for an interception the client's plain HTTP did not
            // need, carries the session: one tunnel, not one per session and another per request.)
            assertEquals(List.of("CONNECT " + target + " HTTP/1.1", "GET /x HTTP/1.1"), seen);
            assertEquals(List.of("Host: " + (host.equals("own") ? "127.0.0.1" : host)), hosts,
                    "the Host the client sent");
        }
    }

    /**
     * A plain session through an HTTP chained proxy, some of whose requests a filter points at
     * the session's target in absolute-form (redirected: proxy requests for the chained proxy),
     * the others pinned (origin-form, through a tunnel): neither kind ever goes on the other's
     * connection, and every tunnel closes once the client leaves, whatever the redirected
     * requests' connections did with the key they share.
     */
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void aPlainSessionsTunnelsAndForwardedRequestsKeepToTheirOwnConnections(boolean sharedPool) throws Exception {
        // Per connection to the chained proxy: the request lines it carried.
        List<List<String>> connections = new CopyOnWriteArrayList<>();
        java.util.concurrent.atomic.AtomicInteger tunnelsOpen = new java.util.concurrent.atomic.AtomicInteger();
        try (Socket refusing = TestSupport.refusingPort();
                TestSupport.RawServer chained = TestSupport.rawServer(s -> {
                    List<String> lines = new CopyOnWriteArrayList<>();
                    connections.add(lines);
                    boolean tunnel = false;
                    try {
                        String head;
                        while (!(head = TestSupport.readUntil(s.getInputStream(), "\r\n\r\n")).isEmpty()) {
                            String line = head.substring(0, head.indexOf("\r\n"));
                            lines.add(line);
                            if (line.startsWith("CONNECT ") && !tunnel) {
                                tunnel = true;
                                tunnelsOpen.incrementAndGet();
                            }
                            TestSupport.write(s.getOutputStream(), line.startsWith("CONNECT ")
                                    ? "HTTP/1.1 200 Connection established\r\n\r\n"
                                    : "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
                        }
                    } finally {
                        if (tunnel) tunnelsOpen.decrementAndGet();
                    }
                })) {
            String target = "127.0.0.1:" + refusing.getLocalPort();
            HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap().withSharedServerConnectionPool(sharedPool)
                    .withManInTheMiddle(new CertificateAuthorityMitmManager(Http2ChainedProxyTest.proxyCa,
                            Http2ChainedProxyTest.originCa.clientContext()))
                    .withChainProxyManager(ChainTestSupport.always(ChainTestSupport.http(chained.address())))
                    .withFiltersSource((original, ctx) -> new HttpFiltersAdapter(original, ctx) {
                        @Override
                        public org.microproxy.http.HttpResponse clientToProxyRequest(org.microproxy.http.HttpObject o) {
                            if (o instanceof org.microproxy.http.HttpRequest r && r.uri().startsWith("/redirected")) {
                                r.setUri("http://" + target + r.uri());
                            }
                            return null;
                        }
                    }));
            try (Socket client = ChainTestSupport.open(proxy.getListenAddress())) {
                assertEquals(200, ChainTestSupport.status(ChainTestSupport.connect(client, target)));
                for (String path : List.of("/pinned-1", "/redirected-1", "/pinned-2", "/redirected-2", "/pinned-3")) {
                    TestSupport.write(client.getOutputStream(), "GET " + path + " HTTP/1.1\r\nHost: vhost.test\r\n\r\n");
                    String got = TestSupport.readUntil(client.getInputStream(), "\r\n\r\n");
                    org.junit.jupiter.api.Assertions.assertTrue(got.startsWith("HTTP/1.1 200"), path + ": " + got + connections);
                }
            }
            for (List<String> lines : connections) {
                boolean tunnel = !lines.isEmpty() && lines.getFirst().startsWith("CONNECT ");
                for (String line : lines.subList(tunnel ? 1 : 0, lines.size())) {
                    assertEquals(tunnel, line.startsWith("GET /pinned"), "on " + lines + " of " + connections);
                }
            }
            TestSupport.eventually("every tunnel closed", () -> tunnelsOpen.get() == 0);
        }
    }

    /** A chained HTTP proxy that records each request line it gets, and opens every CONNECT. */
    private static TestSupport.RawServer recordingChained(List<List<String>> connections,
            java.util.concurrent.atomic.AtomicInteger open) {
        return TestSupport.rawServer(s -> {
            List<String> lines = new CopyOnWriteArrayList<>();
            connections.add(lines);
            open.incrementAndGet();
            try {
                String head;
                while (!(head = TestSupport.readUntil(s.getInputStream(), "\r\n\r\n")).isEmpty()) {
                    String line = head.substring(0, head.indexOf("\r\n"));
                    lines.add(line);
                    TestSupport.write(s.getOutputStream(), line.startsWith("CONNECT ")
                            ? "HTTP/1.1 200 Connection established\r\n\r\n"
                            : "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
                }
            } finally {
                open.decrementAndGet();
            }
        });
    }

    /**
     * A plain session's proxy request (absolute-form), and a CONNECT forwarded in it, go on the
     * session's one tunnel, as its origin-form requests do: no second tunnel to its target.
     */
    @Test
    void aPlainSessionsProxyRequestAndForwardedConnectTakeItsTunnel() throws Exception {
        List<List<String>> connections = new CopyOnWriteArrayList<>();
        try (Socket refusing = TestSupport.refusingPort();
                TestSupport.RawServer chained = recordingChained(connections,
                        new java.util.concurrent.atomic.AtomicInteger())) {
            String target = "127.0.0.1:" + refusing.getLocalPort();
            HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap().withSharedServerConnectionPool(true)
                    .withManInTheMiddle(new CertificateAuthorityMitmManager(Http2ChainedProxyTest.proxyCa,
                            Http2ChainedProxyTest.originCa.clientContext()))
                    .withChainProxyManager(ChainTestSupport.always(ChainTestSupport.http(chained.address()))));
            try (Socket client = ChainTestSupport.open(proxy.getListenAddress())) {
                assertEquals(200, ChainTestSupport.status(ChainTestSupport.connect(client, target)));
                TestSupport.write(client.getOutputStream(),
                        "GET http://" + target + "/abs HTTP/1.1\r\nHost: " + target + "\r\n\r\n");
                assertEquals(200, ChainTestSupport.status(TestSupport.readUntil(client.getInputStream(), "\r\n\r\n")));
                assertEquals(200, ChainTestSupport.status(ChainTestSupport.connect(client, "other.test:443")));
            }
            assertEquals(List.of(List.of("CONNECT " + target + " HTTP/1.1", "GET http://" + target + "/abs HTTP/1.1",
                    "CONNECT other.test:443 HTTP/1.1")), connections);
        }
    }

    /**
     * The chained proxy manager is asked on every request of a pinned plain session: a request it
     * routes through another proxy than the session's tunnel goes through a tunnel there, which
     * takes the place of the old one.
     */
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void aPinnedRequestTheManagerRoutesElsewhereTakesATunnelThere(boolean sharedPool) throws Exception {
        java.util.concurrent.atomic.AtomicBoolean toB = new java.util.concurrent.atomic.AtomicBoolean();
        List<List<String>> atA = new CopyOnWriteArrayList<>();
        List<List<String>> atB = new CopyOnWriteArrayList<>();
        java.util.concurrent.atomic.AtomicInteger openA = new java.util.concurrent.atomic.AtomicInteger();
        try (Socket refusing = TestSupport.refusingPort();
                TestSupport.RawServer a = recordingChained(atA, openA);
                TestSupport.RawServer b = recordingChained(atB, new java.util.concurrent.atomic.AtomicInteger())) {
            ChainedProxy viaA = ChainTestSupport.http(a.address());
            ChainedProxy viaB = ChainTestSupport.http(b.address());
            String target = "127.0.0.1:" + refusing.getLocalPort();
            HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap().withSharedServerConnectionPool(sharedPool)
                    .withManInTheMiddle(new CertificateAuthorityMitmManager(Http2ChainedProxyTest.proxyCa,
                            Http2ChainedProxyTest.originCa.clientContext()))
                    .withChainProxyManager((request, queue, details) -> queue.add(toB.get() ? viaB : viaA)));
            try (Socket client = ChainTestSupport.open(proxy.getListenAddress())) {
                assertEquals(200, ChainTestSupport.status(ChainTestSupport.connect(client, target)));
                for (String path : List.of("/a", "/b")) {
                    toB.set(path.equals("/b"));
                    TestSupport.write(client.getOutputStream(), "GET " + path + " HTTP/1.1\r\nHost: vhost.test\r\n\r\n");
                    assertEquals(200, ChainTestSupport.status(TestSupport.readUntil(client.getInputStream(), "\r\n\r\n")));
                }
                TestSupport.eventually("the tunnel through the first proxy closed", () -> openA.get() == 0);
            }
            assertEquals(List.of(List.of("CONNECT " + target + " HTTP/1.1", "GET /a HTTP/1.1")), atA);
            assertEquals(List.of(List.of("CONNECT " + target + " HTTP/1.1", "GET /b HTTP/1.1")), atB);
        }
    }

    /**
     * A manager that gives a new object for the same chained proxy at each call routes a pinned
     * plain session's requests as before: through the session's one tunnel.
     */
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void aPinnedSessionKeepsItsTunnelThoughTheManagerMakesItsProxyAnew(boolean sharedPool) throws Exception {
        List<List<String>> connections = new CopyOnWriteArrayList<>();
        try (Socket refusing = TestSupport.refusingPort();
                TestSupport.RawServer chained = recordingChained(connections,
                        new java.util.concurrent.atomic.AtomicInteger())) {
            String target = "127.0.0.1:" + refusing.getLocalPort();
            java.util.concurrent.atomic.AtomicInteger asked = new java.util.concurrent.atomic.AtomicInteger();
            HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap().withSharedServerConnectionPool(sharedPool)
                    .withManInTheMiddle(new CertificateAuthorityMitmManager(Http2ChainedProxyTest.proxyCa,
                            Http2ChainedProxyTest.originCa.clientContext()))
                    .withChainProxyManager((request, queue, details) -> {
                        asked.incrementAndGet();
                        InetSocketAddress at = new InetSocketAddress("127.0.0.1", chained.port());
                        queue.add(new org.microproxy.ChainedProxyAdapter() {
                            @Override
                            public InetSocketAddress getChainedProxyAddress() {
                                return at;
                            }
                        });
                    }));
            try (Socket client = ChainTestSupport.open(proxy.getListenAddress())) {
                assertEquals(200, ChainTestSupport.status(ChainTestSupport.connect(client, target)));
                for (String path : List.of("/1", "/2", "/3")) {
                    TestSupport.write(client.getOutputStream(), "GET " + path + " HTTP/1.1\r\nHost: vhost.test\r\n\r\n");
                    assertEquals(200, ChainTestSupport.status(TestSupport.readUntil(client.getInputStream(), "\r\n\r\n")));
                }
            }
            assertEquals(List.of(List.of("CONNECT " + target + " HTTP/1.1", "GET /1 HTTP/1.1", "GET /2 HTTP/1.1",
                    "GET /3 HTTP/1.1")), connections);
            org.junit.jupiter.api.Assertions.assertTrue(asked.get() >= 4, "asked " + asked + " times");
        }
    }

    /**
     * A pinned session's requests are routed as its CONNECT was, by its target: not by the Host
     * the client sends, which would route another way (here it is in NO_PROXY).
     */
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void aPinnedSessionsRequestsAreRoutedByItsTargetNotTheirHost(boolean sharedPool) throws Exception {
        List<List<String>> connections = new CopyOnWriteArrayList<>();
        try (Socket refusing = TestSupport.refusingPort();
                TestSupport.RawServer chained = recordingChained(connections,
                        new java.util.concurrent.atomic.AtomicInteger())) {
            String target = "127.0.0.1:" + refusing.getLocalPort();
            HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap().withSharedServerConnectionPool(sharedPool)
                    .withManInTheMiddle(new CertificateAuthorityMitmManager(Http2ChainedProxyTest.proxyCa,
                            Http2ChainedProxyTest.originCa.clientContext()))
                    .withChainProxyManager(new UpstreamProxyManager("http://127.0.0.1:" + chained.port(), null,
                            NoProxyRules.parse("vhost.test"))));
            try (Socket client = ChainTestSupport.open(proxy.getListenAddress())) {
                assertEquals(200, ChainTestSupport.status(ChainTestSupport.connect(client, target)));
                for (String host : List.of("vhost.test", "127.0.0.1", "vhost.test")) {
                    TestSupport.write(client.getOutputStream(), "GET / HTTP/1.1\r\nHost: " + host + "\r\n\r\n");
                    assertEquals(200, ChainTestSupport.status(TestSupport.readUntil(client.getInputStream(), "\r\n\r\n")));
                }
            }
            assertEquals(List.of(List.of("CONNECT " + target + " HTTP/1.1", "GET / HTTP/1.1", "GET / HTTP/1.1",
                    "GET / HTTP/1.1")), connections);
        }
    }

    /**
     * So is the request a stale tunnel makes go again: its retry goes by the session's target, not
     * by the Host the client sent (in NO_PROXY), through a tunnel of its own.
     */
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void aPinnedRequestRetriedAfterAStaleTunnelIsRoutedByItsTarget(boolean sharedPool) throws Exception {
        List<List<String>> connections = new CopyOnWriteArrayList<>();
        try (Socket refusing = TestSupport.refusingPort();
                TestSupport.RawServer chained = TestSupport.rawServer(s -> {
                    List<String> lines = new CopyOnWriteArrayList<>();
                    boolean first = connections.isEmpty();
                    connections.add(lines);
                    String head;
                    int requests = 0;
                    while (!(head = TestSupport.readUntil(s.getInputStream(), "\r\n\r\n")).isEmpty()) {
                        String line = head.substring(0, head.indexOf("\r\n"));
                        lines.add(line);
                        boolean connect = line.startsWith("CONNECT ");
                        // The first tunnel ends, unanswered, at its second request: stale.
                        if (first && !connect && ++requests == 2) return;
                        TestSupport.write(s.getOutputStream(), connect ? "HTTP/1.1 200 Connection established\r\n\r\n"
                                : "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
                    }
                })) {
            String target = "127.0.0.1:" + refusing.getLocalPort();
            HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap().withSharedServerConnectionPool(sharedPool)
                    .withManInTheMiddle(new CertificateAuthorityMitmManager(Http2ChainedProxyTest.proxyCa,
                            Http2ChainedProxyTest.originCa.clientContext()))
                    .withChainProxyManager(new UpstreamProxyManager("http://127.0.0.1:" + chained.port(), null,
                            NoProxyRules.parse("vhost.test"))));
            try (Socket client = ChainTestSupport.open(proxy.getListenAddress())) {
                assertEquals(200, ChainTestSupport.status(ChainTestSupport.connect(client, target)));
                for (String host : List.of("127.0.0.1", "vhost.test")) {
                    TestSupport.write(client.getOutputStream(), "GET / HTTP/1.1\r\nHost: " + host + "\r\n\r\n");
                    assertEquals(200, ChainTestSupport.status(TestSupport.readUntil(client.getInputStream(), "\r\n\r\n")),
                            "Host: " + host);
                }
            }
            assertEquals(List.of(List.of("CONNECT " + target + " HTTP/1.1", "GET / HTTP/1.1", "GET / HTTP/1.1"),
                    List.of("CONNECT " + target + " HTTP/1.1", "GET / HTTP/1.1")), connections);
        }
    }

    /**
     * A manager that gives a new object for the session's chained proxy at each call: the request
     * goes on the session's tunnel with the object its own call gave (its filterRequest).
     */
    @Test
    void aPinnedRequestOnTheSessionsTunnelIsFilteredByTheObjectItsOwnLookupGave() throws Exception {
        List<String> marks = new CopyOnWriteArrayList<>();
        try (Socket refusing = TestSupport.refusingPort();
                TestSupport.RawServer chained = TestSupport.rawServer(s -> {
                    String head;
                    while (!(head = TestSupport.readUntil(s.getInputStream(), "\r\n\r\n")).isEmpty()) {
                        boolean connect = head.startsWith("CONNECT ");
                        if (!connect) {
                            marks.add(head.lines().filter(l -> l.regionMatches(true, 0, "X-Object:", 0, 9))
                                    .map(l -> l.substring(9).trim()).findFirst().orElse("none"));
                        }
                        TestSupport.write(s.getOutputStream(), connect ? "HTTP/1.1 200 Connection established\r\n\r\n"
                                : "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
                    }
                })) {
            String target = "127.0.0.1:" + refusing.getLocalPort();
            java.util.concurrent.atomic.AtomicInteger made = new java.util.concurrent.atomic.AtomicInteger();
            List<String> sentVia = new CopyOnWriteArrayList<>();
            HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap()
                    .withManInTheMiddle(new CertificateAuthorityMitmManager(Http2ChainedProxyTest.proxyCa,
                            Http2ChainedProxyTest.originCa.clientContext()))
                    .withChainProxyManager((request, queue, details) -> {
                        String mark = Integer.toString(made.incrementAndGet());
                        InetSocketAddress at = new InetSocketAddress("127.0.0.1", chained.port());
                        queue.add(new org.microproxy.ChainedProxyAdapter() {
                            @Override
                            public InetSocketAddress getChainedProxyAddress() {
                                return at;
                            }

                            @Override
                            public void filterRequest(org.microproxy.http.HttpObject object) {
                                if (object instanceof org.microproxy.http.HttpRequest r) r.headers().set("X-Object", mark);
                            }

                            @Override
                            public String toString() {
                                return mark;
                            }
                        });
                    }).plusActivityTracker(new org.microproxy.ActivityTrackerAdapter() {
                        @Override
                        public void requestSentToServer(org.microproxy.FullFlowContext context,
                                org.microproxy.http.HttpRequest request) {
                            if (!"CONNECT".equals(request.method().toString())) {
                                sentVia.add(String.valueOf(context.getChainedProxy()));
                            }
                        }
                    }));
            try (Socket client = ChainTestSupport.open(proxy.getListenAddress())) {
                assertEquals(200, ChainTestSupport.status(ChainTestSupport.connect(client, target)));
                for (int i = 0; i < 2; i++) {
                    int before = made.get();
                    TestSupport.write(client.getOutputStream(), "GET / HTTP/1.1\r\nHost: vhost.test\r\n\r\n");
                    assertEquals(200, ChainTestSupport.status(TestSupport.readUntil(client.getInputStream(), "\r\n\r\n")));
                    // (The last object made for this request is the one its lookup gave.)
                    assertEquals(Integer.toString(made.get()), marks.get(i), "request " + i + " after object " + before);
                    assertEquals(Integer.toString(made.get()), sentVia.get(i), "the flow of request " + i);
                }
            }
        }
    }

    /**
     * So is it on a stream to an HTTP/2 chained proxy: the bytes its request sends are told of
     * with the object its own lookup gave.
     */
    @Test
    void aPinnedRequestOnAnHttp2ProxysStreamCountsItsBytesForTheObjectItsLookupGave() throws Exception {
        com.sun.net.httpserver.HttpServer origin = TestSupport.origin(TestSupport.echo());
        try {
            HttpProxyServer chained = proxies.start(TestBootstrap.bootstrap().withHttp2Cleartext(true));
            String target = "127.0.0.1:" + origin.getAddress().getPort();
            java.util.concurrent.atomic.AtomicInteger made = new java.util.concurrent.atomic.AtomicInteger();
            List<String> sentVia = new CopyOnWriteArrayList<>();
            List<String> receivedVia = new CopyOnWriteArrayList<>();
            HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap()
                    .withManInTheMiddle(new CertificateAuthorityMitmManager(Http2ChainedProxyTest.proxyCa,
                            Http2ChainedProxyTest.originCa.clientContext()))
                    .withChainProxyManager((request, queue, details) -> {
                        String mark = Integer.toString(made.incrementAndGet());
                        InetSocketAddress at = chained.getListenAddress();
                        queue.add(new org.microproxy.ChainedProxyAdapter() {
                            @Override
                            public InetSocketAddress getChainedProxyAddress() {
                                return at;
                            }

                            @Override
                            public boolean http2() {
                                return true;
                            }

                            @Override
                            public String toString() {
                                return mark;
                            }
                        });
                    }).plusActivityTracker(new org.microproxy.ActivityTrackerAdapter() {
                        @Override
                        public void bytesSentToServer(org.microproxy.FullFlowContext context, int bytes) {
                            sentVia.add(String.valueOf(context.getChainedProxy()));
                        }

                        @Override
                        public void bytesReceivedFromServer(org.microproxy.FullFlowContext context, int bytes) {
                            receivedVia.add(String.valueOf(context.getChainedProxy()));
                        }
                    }));
            try (Socket client = ChainTestSupport.open(proxy.getListenAddress())) {
                assertEquals(200, ChainTestSupport.status(ChainTestSupport.connect(client, target)));
                for (int i = 0; i < 2; i++) {
                    TestSupport.write(client.getOutputStream(), "GET /" + i + " HTTP/1.1\r\nHost: " + target
                            + "\r\nContent-Length: 0\r\n\r\n");
                    String head = TestSupport.readUntil(client.getInputStream(), "\r\n\r\n");
                    assertEquals(200, ChainTestSupport.status(head));
                    int length = Integer.parseInt(head.lines()
                            .filter(l -> l.regionMatches(true, 0, "Content-Length:", 0, 15))
                            .findFirst().orElseThrow().substring(15).trim());
                    client.getInputStream().readNBytes(length);
                    String last = sentVia.get(sentVia.size() - 1);
                    assertEquals(Integer.toString(made.get()), last, "the bytes of request " + i + ": " + sentVia);
                    String in = receivedVia.get(receivedVia.size() - 1);
                    assertEquals(Integer.toString(made.get()), in, "the bytes of response " + i + ": " + receivedVia);
                }
            }
        } finally {
            origin.stop(0);
        }
    }

    /**
     * A plain session whose HTTP chained proxy cannot be reached falls back to a direct connection
     * to its target: its request keeps the {@code Host} the client sent there too.
     */
    @Test
    void aPlainSessionFallingBackToADirectConnectionKeepsItsHost() throws Exception {
        List<String> seen = new CopyOnWriteArrayList<>();
        try (Socket refusing = TestSupport.refusingPort();
                TestSupport.RawServer origin = TestSupport.rawServer(s -> {
                    String head;
                    while (!(head = TestSupport.readUntil(s.getInputStream(), "\r\n\r\n")).isEmpty()) {
                        seen.add(head.substring(0, head.indexOf("\r\n")));
                        head.lines().filter(l -> l.regionMatches(true, 0, "Host:", 0, 5)).forEach(seen::add);
                        TestSupport.write(s.getOutputStream(), "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
                    }
                })) {
            HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap().withSharedServerConnectionPool(true)
                    .withManInTheMiddle(new CertificateAuthorityMitmManager(Http2ChainedProxyTest.proxyCa,
                            Http2ChainedProxyTest.originCa.clientContext()))
                    .withChainProxyManager(ChainTestSupport.always(
                            ChainTestSupport.http(new java.net.InetSocketAddress("127.0.0.1", refusing.getLocalPort())),
                            org.microproxy.ChainedProxyAdapter.FALLBACK_TO_DIRECT_CONNECTION)));
            String target = "127.0.0.1:" + origin.port();
            try (Socket client = ChainTestSupport.open(proxy.getListenAddress())) {
                assertEquals(200, ChainTestSupport.status(ChainTestSupport.connect(client, target)));
                TestSupport.write(client.getOutputStream(), "GET /x HTTP/1.1\r\nHost: vhost.test\r\n\r\n");
                String got = TestSupport.readUntil(client.getInputStream(), "\r\n\r\n");
                org.junit.jupiter.api.Assertions.assertTrue(got.startsWith("HTTP/1.1 200"), got);
            }
            assertEquals(List.of("GET /x HTTP/1.1", "Host: vhost.test"), seen);
        }
    }

    /**
     * An HTTP/1.1 server that drips its response head a byte at a time, each well within the
     * per-try timeout: the timeout still holds for the head as a whole.
     */
    @Test
    void aPerTryTimeoutHoldsForAHeadDrippedAByteAtATime() throws Exception {
        java.util.concurrent.CountDownLatch end = new java.util.concurrent.CountDownLatch(1);
        RetryPolicy policy = RetryPolicy.builder().retryOn(RetryPolicy.RetryOn.RESET)
                .perTryTimeout(Duration.ofMillis(300)).build();
        try (TestSupport.RawServer dripping = TestSupport.rawServer(s -> {
            TestSupport.readUntil(s.getInputStream(), "\r\n\r\n");
            TestSupport.write(s.getOutputStream(), "HTTP/1.1 200 OK\r\nX-Drip: ");
            try {
                // The pace of the drip, not a measurement: a byte every 20 ms until the test ends.
                while (!end.await(20, TimeUnit.MILLISECONDS)) TestSupport.write(s.getOutputStream(), "a");
            } catch (java.io.IOException closed) {
                // The proxy gave up on the head.
            }
        })) {
            HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap()
                    .withReverseProxy("http://127.0.0.1:" + dripping.port()).withRetryPolicy(policy)
                    .withIdleConnectionTimeout(Duration.ofSeconds(30)));
            assertEquals("504", answer(proxy, "GET /"));
        } finally {
            end.countDown();
        }
    }

    /**
     * An IPv6 address in the {@code Host} of an origin-form request to a forward proxy that takes
     * them needs its brackets: unbracketed, its last group could be read as a port (it was judged as
     * the address on port 80, and sent on as {@code http://2001:db8::1:8080/}), and is refused.
     */
    @Test
    void anUnbracketedIpv6HostIsRefused() throws Exception {
        List<String> seen = new CopyOnWriteArrayList<>();
        try (TestSupport.RawServer chained = TestSupport.rawServer(s -> {
            String head = TestSupport.readUntil(s.getInputStream(), "\r\n\r\n");
            seen.add(head.substring(0, Math.max(0, head.indexOf("\r\n"))));
            TestSupport.write(s.getOutputStream(), "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
        })) {
            HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap().withAllowRequestToOriginServer(true)
                    .withChainProxyManager(ChainTestSupport.always(ChainTestSupport.http(chained.address()))));
            try (Socket client = ChainTestSupport.open(proxy.getListenAddress())) {
                TestSupport.write(client.getOutputStream(), "GET /x HTTP/1.1\r\nHost: 2001:db8::1:8080\r\n\r\n");
                String got = TestSupport.readUntil(client.getInputStream(), "\r\n\r\n");
                assertEquals("400", got.isEmpty() ? "none " + seen : got.substring(9, 12), String.valueOf(seen));
            }
            assertEquals(List.of(), seen);
        }
    }

    /**
     * An origin-form request to an HTTP chained proxy names the server the proxy judged from its
     * {@code Host}, as it parsed it, not the field's raw text.
     */
    @Test
    void anOriginFormRequestNamesTheJudgedServerToAChainedProxy() throws Exception {
        List<String> seen = new CopyOnWriteArrayList<>();
        try (TestSupport.RawServer chained = TestSupport.rawServer(s -> {
            String head = TestSupport.readUntil(s.getInputStream(), "\r\n\r\n");
            seen.add(head.substring(0, Math.max(0, head.indexOf("\r\n"))));
            TestSupport.write(s.getOutputStream(), "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
        })) {
            HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap().withAllowRequestToOriginServer(true)
                    .withChainProxyManager(ChainTestSupport.always(ChainTestSupport.http(chained.address()))));
            try (Socket client = ChainTestSupport.open(proxy.getListenAddress())) {
                TestSupport.write(client.getOutputStream(), "GET /x HTTP/1.1\r\nHost: 127.0.0.1:80\r\n\r\n");
                String got = TestSupport.readUntil(client.getInputStream(), "\r\n\r\n");
                assertEquals("200", got.isEmpty() ? "none " + seen : got.substring(9, 12), String.valueOf(seen));
            }
            assertEquals(List.of("GET http://127.0.0.1/x HTTP/1.1"), seen);
        }
    }

    /**
     * A reverse proxy's {@code h2c://} upstream through a chained HTTP proxy's tunnel, with the
     * client's {@code Host} kept: every request names that host, on a new stream of the connection
     * the first one made too.
     */
    @Test
    void aKeptHostReachesAnH2cUpstreamThroughATunnelOnEveryStream() throws Exception {
        List<String> seen = new CopyOnWriteArrayList<>();
        H2TestOrigin origin = recording(seen);
        HttpProxyServer next = proxies.start(TestBootstrap.bootstrap());
        HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap()
                .withReverseProxy("h2c://127.0.0.1:" + origin.address().getPort()).withKeepHostHeader(true)
                .withChainProxyManager(ChainTestSupport.always(ChainTestSupport.http(next.getListenAddress()))));
        assertEquals(200, send(proxy, "GET /a", "client.test"));
        try (Socket client = ChainTestSupport.open(proxy.getListenAddress())) {
            for (String path : List.of("/b", "/c")) {
                assertEquals(200, RawProxyClient.exchange(client, "GET " + path + " HTTP/1.1\r\nHost: client.test\r\n\r\n").status());
            }
        }
        assertEquals(List.of("GET http client.test /a", "GET http client.test /b", "GET http client.test /c"), seen);
    }

    /**
     * An HTTP/1.1 server that starts its response head and stops: the per-try timeout holds for the
     * whole head, not only its first byte.
     */
    @Test
    void aPerTryTimeoutHoldsForTheWholeHead() throws Exception {
        java.util.concurrent.CountDownLatch end = new java.util.concurrent.CountDownLatch(1);
        RetryPolicy policy = RetryPolicy.builder().retryOn(RetryPolicy.RetryOn.RESET)
                .perTryTimeout(Duration.ofMillis(300)).build();
        try (TestSupport.RawServer partial = TestSupport.rawServer(s -> {
            TestSupport.readUntil(s.getInputStream(), "\r\n\r\n");
            TestSupport.write(s.getOutputStream(), "HTTP/1.1 200 OK\r\n");
            end.await();
        })) {
            HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap()
                    .withReverseProxy("http://127.0.0.1:" + partial.port()).withRetryPolicy(policy)
                    .withIdleConnectionTimeout(Duration.ofSeconds(30)));
            assertEquals("504", answer(proxy, "GET /"));
        } finally {
            end.countDown();
        }
    }

    /**
     * A per-try timeout does not make an HTTP/3 request wait past the idle timeout when another
     * stream keeps the connection busy, as over HTTP/1.1.
     */
    @Test
    void aPerTryTimeoutLeavesTheIdleTimeoutOfABusyHttp3Connection() throws Exception {
        RetryPolicy policy = RetryPolicy.builder().retryOn(RetryPolicy.RetryOn.RESET).perTryTimeout(Duration.ofHours(1)).build();
        try (H3TestOrigin http3 = new H3TestOrigin(Http2ChainedProxyTest.originCa)) {
            HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap().withHttp3Upstream(true)
                    .withHttp3UpstreamHosts("^localhost:").withRetryPolicy(policy)
                    .withIdleConnectionTimeout(Duration.ofMillis(500))
                    .withManInTheMiddle(new CertificateAuthorityMitmManager(Http2ChainedProxyTest.proxyCa,
                            Http2ChainedProxyTest.originCa.clientContext())));
            String base = "https://localhost:" + http3.port();
            try (Socket uploading = ChainTestSupport.open(proxy.getListenAddress())) {
                // Another stream's upload, a chunk at a time, keeps the HTTP/3 connection from idling.
                TestSupport.write(uploading.getOutputStream(), "POST " + base + "/echo HTTP/1.1\r\nHost: localhost\r\n"
                        + "Transfer-Encoding: chunked\r\n\r\n1\r\na\r\n");
                java.util.concurrent.CompletableFuture<String> held = java.util.concurrent.CompletableFuture.supplyAsync(() -> {
                    try {
                        return answer(proxy, "GET " + base + "/hold");
                    } catch (Exception e) {
                        throw new java.util.concurrent.CompletionException(e);
                    }
                });
                while (true) {
                    try {
                        assertEquals("504", held.get(100, TimeUnit.MILLISECONDS));
                        break;
                    } catch (java.util.concurrent.TimeoutException e) {
                        TestSupport.write(uploading.getOutputStream(), "1\r\na\r\n");
                    }
                }
            } finally {
                http3.release.countDown();
            }
        }
    }

    /**
     * A client's {@code CONNECT} reaches an HTTP/1.1 chained proxy with its target's {@code Host},
     * whatever the client's.
     */
    @Test
    void aConnectReachesAnHttpChainedProxyWithItsTargetsHost() throws Exception {
        List<String> heads = new CopyOnWriteArrayList<>();
        try (Socket refusing = TestSupport.refusingPort();
                TestSupport.RawServer chained = TestSupport.rawServer(s -> {
                    heads.add(TestSupport.readUntil(s.getInputStream(), "\r\n\r\n"));
                    TestSupport.write(s.getOutputStream(), "HTTP/1.1 200 Connection established\r\n\r\n");
                    s.getInputStream().readAllBytes();
                })) {
            HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap()
                    .withChainProxyManager(ChainTestSupport.always(ChainTestSupport.http(chained.address()))));
            String target = "127.0.0.1:" + refusing.getLocalPort();
            try (Socket client = ChainTestSupport.open(proxy.getListenAddress())) {
                TestSupport.write(client.getOutputStream(), "CONNECT " + target + " HTTP/1.1\r\nHost: other.test:1\r\n\r\n");
                assertEquals(200, ChainTestSupport.status(TestSupport.readUntil(client.getInputStream(), "\r\n\r\n")));
            }
            assertEquals(List.of("Host: " + target), heads.getFirst().lines()
                    .filter(l -> l.regionMatches(true, 0, "Host:", 0, 5)).toList());
        }
    }

    /** The status, or that none came while the client waited (5 s, far past the idle timeout). */
    private static String answer(HttpProxyServer proxy, String methodAndTarget) throws Exception {
        try (Socket client = ChainTestSupport.open(proxy.getListenAddress())) {
            client.setSoTimeout(5_000);
            TestSupport.write(client.getOutputStream(), methodAndTarget + " HTTP/1.1\r\nHost: localhost\r\n\r\n");
            return Integer.toString(ChainTestSupport.status(TestSupport.readUntil(client.getInputStream(), "\r\n\r\n")));
        } catch (java.net.SocketTimeoutException e) {
            return "none";
        }
    }
}

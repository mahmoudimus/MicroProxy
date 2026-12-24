package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;

import com.sun.net.httpserver.HttpsServer;
import io.github.mahmoudimus.http2.HeaderField;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.microproxy.tls.CertificateAuthorityMitmManager;
import org.microproxy.tls.SelfSignedSslContextSource;

/**
 * Ports a client writes in an absolute URI or a {@code Host}: digits that make a port from 1 to 65535, or
 * nothing (RFC 3986 section 3.2.3). Any other is refused with {@code 400} before a filter sees it.
 */
@Timeout(value = 60, unit = TimeUnit.SECONDS)
class RequestPortTest {

    private static final List<String> INVALID = List.of("x.test:+80", "x.test:-1", "x.test:-80", "x.test:0x50",
            "x.test:80a", "x.test:0", "x.test:00", "x.test:65536", "x.test:99999", "x.test:4294967376",
            "[::1]:+80", "[::1]:99999", "[::1]80", "[::1]x:80", "[::1]:bad:80", "[::1]:+80:80", "127.0.0.1:+80");
    /** With ports that are not the server's: the resolver sends every name there. */
    private static final List<String> VALID = List.of("x.test", "x.test:", "x.test:80", "x.test:0080", "x.test:1",
            "x.test:65535", "127.0.0.1:");

    private final ChainTestSupport.Proxies proxies = new ChainTestSupport.Proxies();
    private final List<String> seen = new CopyOnWriteArrayList<>();
    private final List<String> filtered = new CopyOnWriteArrayList<>();
    private final List<String> looked = new CopyOnWriteArrayList<>();
    private final TestSupport.RawServer server = TestSupport.rawServer(s -> {
        while (true) {
            String head = TestSupport.readUntil(s.getInputStream(), "\r\n\r\n");
            if (head.isEmpty()) return;
            seen.add(head);
            TestSupport.write(s.getOutputStream(), "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
        }
    });

    @AfterEach
    void tearDown() throws Exception {
        proxies.close();
        server.close();
    }

    private HttpProxyServerBootstrap toTheServer() {
        return TestBootstrap.bootstrap().withServerResolver((host, port) -> {
            looked.add(host + " " + port);
            return new InetSocketAddress(TestSupport.LOOPBACK, server.port());
        }).withFiltersSource((request, flow) -> {
            filtered.add(request.uri());
            return null;
        });
    }

    private static int status(HttpProxyServer proxy, String target, String host) throws Exception {
        try (Socket client = ChainTestSupport.open(proxy.getListenAddress())) {
            return status(client, target, host);
        }
    }

    private static int status(Socket client, String target, String host) throws Exception {
        client.getOutputStream().write((target + " HTTP/1.1\r\nHost: " + host + "\r\n\r\n").getBytes(StandardCharsets.ISO_8859_1));
        return ChainTestSupport.status(TestSupport.readUntil(client.getInputStream(), "\r\n\r\n"));
    }

    private void assertNothingWentOn() {
        assertEquals(List.of(), seen);
        assertEquals(List.of(), filtered);
    }

    @Test
    void inAnAbsoluteUri() throws Exception {
        RecordedFlows flows = new RecordedFlows();
        HttpProxyServer proxy = proxies.start(toTheServer().plusActivityTracker(flows));
        for (String authority : INVALID) {
            assertEquals(400, status(proxy, "GET http://" + authority + "/a", authority), authority);
            assertEquals(400, status(proxy, "GET https://" + authority, "other.test"), authority);
            assertEquals(400, status(proxy, "GET ws://user:pw@" + authority + "?q", "other.test"), authority);
        }
        assertNothingWentOn();
        FlowRecord record = flows.await("the refusal", r -> r.request() != null && r.request().uri().equals("http://x.test:+80/a"));
        assertEquals("invalid_request_target", record.responseCodeDetails());
    }

    @Test
    void inHost() throws Exception {
        HttpProxyServer forward = proxies.start(toTheServer().withAllowRequestToOriginServer(true));
        HttpProxyServer transparent = proxies.start(toTheServer().withAllowRequestToOriginServer(true).withTransparent(true));
        HttpProxyServer reverse = proxies.start(toTheServer().withReverseProxy("http://127.0.0.1:" + server.port()));
        for (String authority : INVALID) {
            assertEquals(400, status(forward, "GET /a", authority), authority);
            assertEquals(400, status(transparent, "GET /a", authority), authority);
            assertEquals(400, status(reverse, "GET /a", authority), authority);
            assertEquals(400, status(forward, "CONNECT other.test:443", authority), authority);
        }
        assertNothingWentOn();
        // One next to an absolute URI counts for nothing: the URI's takes its place.
        assertEquals(200, status(forward, "GET http://other.test/a", "x.test:+80"));
    }

    @Test
    void overHttp2() throws Exception {
        HttpProxyServer proxy = proxies.start(toTheServer().withHttp2Cleartext(true));
        for (String authority : INVALID) {
            try (H2TestClient c = H2TestClient.cleartext(proxy.getListenAddress(), "app.test").handshake()) {
                c.headers(1, http2("http", authority), true);
                assertEquals(400, c.response(1).status(), authority);
                c.headers(3, List.of(new HeaderField(":method", "CONNECT"), new HeaderField(":protocol", "websocket"),
                        new HeaderField(":scheme", "http"), new HeaderField(":authority", authority),
                        new HeaderField(":path", "/a")), false);
                assertEquals(400, c.response(3).status(), authority);
            }
        }
        assertNothingWentOn();
        try (H2TestClient c = H2TestClient.cleartext(proxy.getListenAddress(), "x.test:").handshake()) {
            c.get(1, "/a");
            assertEquals(200, c.response(1).status());
        }
        assertEquals(List.of("x.test 80"), looked);
    }

    @Test
    void overHttp3() throws Exception {
        SelfSignedSslContextSource tls = new SelfSignedSslContextSource();
        HttpProxyServer proxy = proxies.start(toTheServer().withSslContextSource(tls).withHttp3(true));
        InetSocketAddress address = new InetSocketAddress(TestSupport.LOOPBACK, proxy.getListenAddress().getPort());
        try (H3TestClient c = H3TestClient.connect(address, "localhost", tls.getCertificate())) {
            for (String authority : INVALID) {
                assertEquals(400, c.readResponse(c.send(http3("http", authority), true)).status(), authority);
            }
            assertNothingWentOn();
            assertEquals(200, c.readResponse(c.send(http3("http", "x.test:"), true)).status());
        }
        assertEquals(List.of("x.test 80"), looked);
    }

    private static List<HeaderField> http2(String scheme, String authority) {
        return List.of(new HeaderField(":method", "GET"), new HeaderField(":scheme", scheme),
                new HeaderField(":authority", authority), new HeaderField(":path", "/a"));
    }

    private static List<io.github.mahmoudimus.http3.HeaderField> http3(String scheme, String authority) {
        return List.of(new io.github.mahmoudimus.http3.HeaderField(":method", "GET"),
                new io.github.mahmoudimus.http3.HeaderField(":scheme", scheme),
                new io.github.mahmoudimus.http3.HeaderField(":authority", authority),
                new io.github.mahmoudimus.http3.HeaderField(":path", "/a"));
    }

    /** (A plain-text session, whose requests are judged as those in TLS.) */
    @Test
    void insideASession() throws Exception {
        HttpProxyServer proxy = proxies.start(toTheServer().withManInTheMiddle(new CertificateAuthorityMitmManager(
                Http2ChainedProxyTest.proxyCa, Http2ChainedProxyTest.originCa.clientContext())));
        for (String port : List.of("+80", "-1", "0x50", "0", "99999")) {
            for (String target : List.of("/a", "http://x.test:" + port + "/a")) {
                try (Socket client = ChainTestSupport.open(proxy.getListenAddress())) {
                    assertEquals(200, ChainTestSupport.status(ChainTestSupport.connect(client, "x.test:80")));
                    filtered.clear();
                    assertEquals(400, status(client, "GET " + target, "x.test:" + port), port);
                }
            }
        }
        assertNothingWentOn();
    }

    @Test
    void insideAnInterceptedHttp2Session() throws Exception {
        HttpsServer origin = TestSupport.httpsOrigin(Http2ChainedProxyTest.originCa.serverContext("127.0.0.1"), TestSupport.echo());
        try {
            HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap().withManInTheMiddle(new CertificateAuthorityMitmManager(
                    Http2ChainedProxyTest.proxyCa, Http2ChainedProxyTest.originCa.clientContext())));
            int port = origin.getAddress().getPort();
            try (H2TestClient c = H2TestClient.connect(proxy.getListenAddress(), "127.0.0.1:" + port,
                    Http2ChainedProxyTest.proxyCa.clientContext()).handshake()) {
                int id = 1;
                for (String invalid : List.of("+" + port, "-1", "0x50", "0", "99999")) {
                    c.headers(id, http2("https", "127.0.0.1:" + invalid), true);
                    assertEquals(400, c.response(id).status(), invalid);
                    id += 2;
                }
                // Another port is another server.
                c.headers(id, http2("https", "127.0.0.1:1"), true);
                assertEquals(421, c.response(id).status());
                c.headers(id + 2, http2("https", "127.0.0.1:" + port), true);
                assertEquals(200, c.response(id + 2).status());
            }
        } finally {
            origin.stop(0);
        }
    }

    @Test
    void insideAnInterceptedHttp3Session() throws Exception {
        HttpProxyServer proxy = proxies.start(toTheServer().withTransparent(true).withTransparentQuicPort(0)
                .withManInTheMiddle(new CertificateAuthorityMitmManager(Http2ChainedProxyTest.proxyCa)));
        InetSocketAddress address = new InetSocketAddress(TestSupport.LOOPBACK, proxy.getTransparentQuicAddress().getPort());
        try (H3TestClient c = H3TestClient.connect(address, "x.test", Http2ChainedProxyTest.proxyCa.getCertificate())) {
            filtered.clear();
            for (String port : List.of("+443", "-1", "0x50", "0", "99999")) {
                assertEquals(400, c.readResponse(c.send(http3("https", "x.test:" + port), true)).status(), port);
            }
            assertNothingWentOn();
            assertEquals(421, c.readResponse(c.send(http3("https", "y.test"), true)).status());
        }
    }

    @Test
    void towardsAChainedProxy() throws Exception {
        HttpProxyServer proxy = proxies.start(toTheServer().withChainProxyManager(
                ChainTestSupport.always(ChainTestSupport.http(server.address()))));
        for (String authority : INVALID) {
            assertEquals(400, status(proxy, "GET http://" + authority + "/a", "other.test"), authority);
        }
        assertNothingWentOn();
        assertEquals(200, status(proxy, "GET http://x.test:/a", "other.test"));
    }

    @Test
    void theseGoOn() throws Exception {
        HttpProxyServer proxy = proxies.start(toTheServer().withAllowRequestToOriginServer(true));
        for (String authority : VALID) {
            assertEquals(200, status(proxy, "GET http://" + authority + "/a:+80?b=c:-1", "other.test"), authority);
            assertEquals(200, status(proxy, "GET /a:+80", authority), authority);
        }
        assertEquals(List.of("x.test 80", "x.test 1", "x.test 65535"),
                looked.stream().filter(l -> l.startsWith("x.test")).distinct().toList());
        // IPv6 addresses without brackets, and user information, are refused as such.
        assertEquals(400, status(proxy, "GET /", "::1"));
        assertEquals(400, status(proxy, "GET /", "fe80::abcd"));
    }

    /** In a session with an address, whose {@code Host} may name any virtual host on it. */
    @Test
    void aSecondPortInASession() throws Exception {
        HttpProxyServer proxy = proxies.start(toTheServer().withManInTheMiddle(new CertificateAuthorityMitmManager(
                Http2ChainedProxyTest.proxyCa, Http2ChainedProxyTest.originCa.clientContext())));
        for (String host : List.of("x.test:80:+80", "x.test:80:80", "::1:+80", "x.test:+80:80")) {
            try (Socket client = ChainTestSupport.open(proxy.getListenAddress())) {
                assertEquals(200, ChainTestSupport.status(ChainTestSupport.connect(client, "127.0.0.1:80")));
                filtered.clear();
                assertEquals(400, status(client, "GET /a", host), host);
            }
        }
        assertNothingWentOn();
        try (Socket client = ChainTestSupport.open(proxy.getListenAddress())) {
            assertEquals(200, ChainTestSupport.status(ChainTestSupport.connect(client, "127.0.0.1:80")));
            assertEquals(200, status(client, "GET /a", "x.test:80"));
        }
    }

    /** A {@code Host} a filter writes goes on by the routes too, which judge the target once more. */
    @Test
    void aFiltersOwnHostGoesOnByTheRoutes() throws Exception {
        HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap().withKeepHostHeader(true).withReverseRoutes(ReverseRoutes.of(
                ReverseRoutes.route().to(UpstreamCluster.parse("a=http://127.0.0.1:" + server.port()))))
                .withFiltersSource(HttpFilters.builder().onRequest(r -> {
                    r.headers().set("Host", "x.test:+80");
                    return null;
                }).build()));
        assertEquals(200, status(proxy, "GET /a", "x.test"));
        assertEquals(true, seen.getFirst().contains("\r\nHost: x.test:+80\r\n"), seen.getFirst());
        assertEquals(400, status(proxy, "GET /a", "x.test:+80"));
    }

    /** What is no matter of the port is refused, or not, for what it is. */
    @Test
    void userInformationAndAddressesHaveNoPortOfTheirOwn() throws Exception {
        HttpProxyServer judging = proxies.start(MicroProxy.bootstrap().withPort(0).withAllowRequestToOriginServer(true));
        assertEquals(403, status(judging, "GET /", "user:pw@x.test"));
        assertEquals(403, status(judging, "GET /", "user:pw@x.test:80"));
        assertEquals(400, status(judging, "GET /", "user:pw@x.test:+80"));
    }

    /** Ports that the configuration and filters write are read as before. */
    @Test
    void aFiltersOwnPortGoesOn() throws Exception {
        HttpProxyServer proxy = proxies.start(toTheServer().withFiltersSource(HttpFilters.builder().onRequest(r -> {
            r.setUri("http://y.test:+81/");
            return null;
        }).build()));
        assertEquals(200, status(proxy, "GET http://x.test/", "x.test"));
        assertEquals(List.of("y.test 81"), looked);
    }
}

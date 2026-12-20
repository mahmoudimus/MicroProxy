package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;

import java.net.Socket;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.microproxy.extras.BlockList;
import org.microproxy.extras.MapRemote;

/**
 * What filters do to a request's target as text: a path they rewrite stays the client's request to
 * the upstream, and a client's URI reaches them as the server reads it.
 */
@Timeout(value = 60, unit = TimeUnit.SECONDS)
class RequestTargetRewritesTest {

    private final ChainTestSupport.Proxies proxies = new ChainTestSupport.Proxies();
    private final List<AutoCloseable> closeables = new ArrayList<>();
    private final List<String> upstreamSaw = new CopyOnWriteArrayList<>();
    private final List<String> elsewhereSaw = new CopyOnWriteArrayList<>();
    /** The TLS handshakes the upstream was sent, which are no requests: one for each connection that began with one. */
    private final List<String> upstreamTls = new CopyOnWriteArrayList<>();
    private final TestSupport.RawServer upstream = server(upstreamSaw, upstreamTls);
    private final TestSupport.RawServer elsewhere = server(elsewhereSaw, new CopyOnWriteArrayList<>());

    @AfterEach
    void tearDown() throws Exception {
        proxies.close();
        for (AutoCloseable c : closeables) c.close();
    }

    /**
     * A plain HTTP/1.1 origin that records each request line in {@code lines}. A connection that
     * begins with a TLS handshake record is no request: it is noted in {@code tls} and closed at
     * once, before the proxy can answer its client.
     */
    private TestSupport.RawServer server(List<String> lines, List<String> tls) {
        TestSupport.RawServer raw = TestSupport.rawServer(s -> {
            java.io.PushbackInputStream in = new java.io.PushbackInputStream(s.getInputStream(), 1);
            int first = in.read();
            if (first < 0) return;
            if (first == 0x16) {
                tls.add("handshake");
                return;
            }
            in.unread(first);
            while (true) {
                String head = TestSupport.readUntil(in, "\r\n\r\n");
                if (head.isEmpty()) return;
                lines.add(head.substring(0, head.indexOf("\r\n")));
                TestSupport.write(s.getOutputStream(), "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
            }
        });
        closeables.add(raw);
        return raw;
    }

    private static String at(TestSupport.RawServer server) {
        return "127.0.0.1:" + server.port();
    }

    private static String regex(TestSupport.RawServer server) {
        return at(server).replace(".", "\\.");
    }

    private static int status(HttpProxyServer proxy, String methodAndTarget, String host) throws Exception {
        try (Socket client = ChainTestSupport.open(proxy.getListenAddress())) {
            TestSupport.write(client.getOutputStream(), methodAndTarget + " HTTP/1.1\r\nHost: " + host + "\r\n\r\n");
            return ChainTestSupport.status(TestSupport.readUntil(client.getInputStream(), "\r\n\r\n"));
        }
    }

    /** A rule that edits the path leaves the request with the upstream, whatever {@code Host} the client sent. */
    @Test
    void aPathRewriteKeepsTheUpstream() throws Exception {
        HttpProxyServer keeping = proxies.start(TestBootstrap.bootstrap().withReverseProxy("http://" + at(upstream))
                .withKeepHostHeader(true).withFiltersSource(MapRemote.of("|/v1/|/v2/")));
        assertEquals(200, status(keeping, "GET /v1/x", at(elsewhere)));
        HttpProxyServer plain = proxies.start(TestBootstrap.bootstrap().withReverseProxy("http://" + at(upstream))
                .withFiltersSource(MapRemote.of("|/v1/|/v2/")));
        assertEquals(200, status(plain, "GET /v1/y", at(elsewhere)));
        assertEquals(List.of("GET /v2/x HTTP/1.1", "GET /v2/y HTTP/1.1"), upstreamSaw);
        assertEquals(List.of(), elsewhereSaw);
    }

    /** A server a filter names itself is where the request goes, another host on the same port too. */
    @Test
    void anAuthorityAFilterChoosesIsARedirect() throws Exception {
        HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap().withReverseProxy("http://" + at(upstream))
                .withFiltersSource(MapRemote.of("|//" + regex(upstream) + "/v3/|//" + at(elsewhere) + "/v3/")));
        assertEquals(200, status(proxy, "GET /v3/z", "client.test"));
        HttpProxyServer keeping = proxies.start(TestBootstrap.bootstrap().withReverseProxy("http://" + at(upstream))
                .withKeepHostHeader(true).withFiltersSource(MapRemote.of("|//localhost:|//127.0.0.1:")));
        assertEquals(200, status(keeping, "GET /v4/z", "localhost:" + elsewhere.port()));
        assertEquals(List.of("GET /v3/z HTTP/1.1", "GET /v4/z HTTP/1.1"), elsewhereSaw);
        assertEquals(List.of(), upstreamSaw);
    }

    /** {@code OPTIONS *} whose URL a rule rewrites to the same server asks about the upstream. */
    @Test
    void anAsteriskKeptWithTheServerIsOne() throws Exception {
        HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap().withReverseProxy("http://" + at(upstream))
                .withKeepHostHeader(true).withFiltersSource(MapRemote.of("|^(http://[^/]+)/\\*$|$1/*?q")));
        assertEquals(200, status(proxy, "OPTIONS *", at(elsewhere)));
        HttpProxyServer bare = proxies.start(TestBootstrap.bootstrap().withReverseProxy("http://" + at(upstream))
                .withKeepHostHeader(true).withFiltersSource(MapRemote.of("|/\\*$|")));
        assertEquals(200, status(bare, "OPTIONS *", at(elsewhere)));
        assertEquals(List.of("OPTIONS /*?q HTTP/1.1", "OPTIONS * HTTP/1.1"), upstreamSaw);
    }

    /** A filter's URI with a port and no host names no server: not this one. */
    @Test
    void aFiltersUriWithoutAHostGoesNowhere() throws Exception {
        HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap().withFiltersSource(HttpFilters.builder()
                .onRequest(request -> {
                    request.setUri("http://:" + upstream.port() + "/x");
                    return null;
                }).build()));
        assertEquals(502, status(proxy, "GET http://" + at(elsewhere) + "/", at(elsewhere)));
        assertEquals(List.of(), upstreamSaw);
        assertEquals(List.of(), elsewhereSaw);
    }

    /** Rules see a {@code ws://} or {@code wss://} target as the server it names, not as a path of the {@code Host}. */
    @Test
    void aWebSocketSchemeIsTheServersToTheRules() throws Exception {
        HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap()
                .withFiltersSource(BlockList.of("|~u ^https?://" + regex(elsewhere) + "/admin$|403")));
        assertEquals(403, status(proxy, "GET ws://" + at(elsewhere) + "/admin", "benign.test"));
        assertEquals(403, status(proxy, "GET wss://" + at(elsewhere) + "/admin", "benign.test"));
        assertEquals(List.of(), elsewhereSaw);
    }

    /** {@code OPTIONS *} that one rule maps to another server is mapped on by the next. */
    @Test
    void anAsteriskIsMappedByEveryRule() throws Exception {
        HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap().withReverseProxy("http://" + at(upstream))
                .withFiltersSource(MapRemote.of("|//" + regex(upstream) + "/|//b.test/",
                        "|//b\\.test/|//" + at(elsewhere) + "/")));
        assertEquals(200, status(proxy, "OPTIONS *", "client.test"));
        assertEquals(List.of("OPTIONS * HTTP/1.1"), elsewhereSaw);
    }

    /** A target that is refused is so before path normalization could answer it otherwise. */
    @Test
    void aRefusedTargetIsNotRedirected() throws Exception {
        HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap().withReverseProxy("http://" + at(upstream))
                .withNormalizePath(true)
                .withPathWithEscapedSlashesAction(PathWithEscapedSlashesAction.UNESCAPE_AND_REDIRECT));
        assertEquals(400, status(proxy, "GET ftp://x/a%2Fb", "client.test"));
        assertEquals(400, status(proxy, "GET /a%2Fb#x", "client.test"));
        assertEquals(List.of(), upstreamSaw);
    }

    /** An authority with a port and no host names none. */
    @Test
    void aUriWithoutAHostIsRefused() throws Exception {
        for (HttpProxyServer proxy : List.of(proxies.start(TestBootstrap.bootstrap()),
                proxies.start(TestBootstrap.bootstrap().withReverseProxy("http://" + at(upstream))))) {
            for (String target : List.of("GET http://:" + upstream.port() + "/admin",
                    "GET http://user@:" + upstream.port() + "/")) {
                assertEquals(400, status(proxy, target, at(upstream)), target);
            }
        }
        assertEquals(List.of(), upstreamSaw);
    }

    // ---- review of the first version -----------------------------------------------------------------

    /** A client's ws:// target in a session is a proxy request for the session's server, as an http:// one. */
    @Test
    void aWebSocketTargetInASessionStaysWithItsServer() throws Exception {
        HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap().withManInTheMiddle(
                new org.microproxy.tls.CertificateAuthorityMitmManager(Http2ChainedProxyTest.proxyCa,
                        Http2ChainedProxyTest.originCa.clientContext())));
        try (Socket client = ChainTestSupport.open(proxy.getListenAddress())) {
            assertEquals(200, ChainTestSupport.status(ChainTestSupport.connect(client, at(upstream))));
            TestSupport.write(client.getOutputStream(), "GET ws://" + at(elsewhere) + "/x HTTP/1.1\r\nHost: "
                    + at(elsewhere) + "\r\n\r\n");
            assertEquals(200, ChainTestSupport.status(TestSupport.readUntil(client.getInputStream(), "\r\n\r\n")));
        }
        assertEquals(List.of("GET http://" + at(elsewhere) + "/x HTTP/1.1"), upstreamSaw);
        assertEquals(List.of(), elsewhereSaw);
    }

    /** Without TLS origination a wss:// target is refused as an https:// one. */
    @Test
    void aSecureWebSocketTargetNeedsTlsOrigination() throws Exception {
        HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap().withTlsOrigination(false));
        assertEquals(400, status(proxy, "GET wss://" + at(elsewhere) + "/", at(elsewhere)));
        assertEquals(400, status(proxy, "GET https://" + at(elsewhere) + "/", at(elsewhere)));
    }

    /** A Host that is no host and port is refused before the filters could make a URL of it. */
    @Test
    void aHostThatIsNoHostIsRefused() throws Exception {
        for (boolean routes : new boolean[] {false, true}) {
            HttpProxyServerBootstrap b = TestBootstrap.bootstrap().withFiltersSource(MapRemote.of("|/v1/|/v2/"));
            if (routes) {
                b.withReverseRoutes(ReverseRoutes.of(ReverseRoutes.route().to(UpstreamCluster.builder("app", "http")
                        .endpoint("127.0.0.1", upstream.port()).build())));
            } else {
                b.withReverseProxy("http://" + at(upstream)).withKeepHostHeader(true);
            }
            HttpProxyServer proxy = proxies.start(b);
            for (String host : List.of(at(elsewhere) + "/x", at(elsewhere) + "?", "x@" + at(elsewhere),
                    at(elsewhere) + "#")) {
                assertEquals(400, status(proxy, "GET /v1/x", host), host);
            }
            assertEquals(200, status(proxy, "GET /v1/x", at(elsewhere)));
        }
        assertEquals(List.of("GET /v2/x HTTP/1.1", "GET /v2/x HTTP/1.1"), upstreamSaw);
        assertEquals(List.of(), elsewhereSaw);
    }

    /** Another scheme for the same host is another server: a redirect, never a plain request to the upstream. */
    @Test
    void anotherSchemeIsARedirect() throws Exception {
        HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap().withReverseProxy("http://" + at(upstream))
                .withFiltersSource(MapRemote.of("|^http://|https://")));
        status(proxy, "GET /x", "client.test");
        HttpProxyServer keeping = proxies.start(TestBootstrap.bootstrap().withReverseProxy("http://" + at(upstream))
                .withKeepHostHeader(true).withFiltersSource(MapRemote.of("|^http://([^/:]+)/|https://$1:"
                        + upstream.port() + "/")));
        status(keeping, "GET /y", "127.0.0.1");
        assertEquals(List.of(), upstreamSaw);
        // (The https:// request went to the upstream's port as another server: TLS, which it does not speak.)
        assertFalse(upstreamTls.isEmpty(), "no TLS handshake reached the upstream");
    }

    /** Two different Host fields are refused before a filter keeps one of them. */
    @Test
    void twoHostsAreRefusedBeforeTheFilters() throws Exception {
        HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap().withReverseProxy("http://" + at(upstream))
                .withKeepHostHeader(true).withFiltersSource(MapRemote.of("|/v1/|/v2/")));
        try (Socket client = ChainTestSupport.open(proxy.getListenAddress())) {
            TestSupport.write(client.getOutputStream(), "GET /v1/x HTTP/1.1\r\nHost: " + at(upstream) + "\r\nHost: "
                    + at(elsewhere) + "\r\n\r\n");
            assertEquals(400, ChainTestSupport.status(TestSupport.readUntil(client.getInputStream(), "\r\n\r\n")));
        }
        assertEquals(List.of(), upstreamSaw);
        assertEquals(List.of(), elsewhereSaw);
    }

    /** Over TLS the filters' URL is https://: a path rule there keeps the upstream too. */
    @Test
    void aPathRewriteOverTlsKeepsTheUpstream() throws Exception {
        HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap().withReverseProxy("http://" + at(upstream))
                .withKeepHostHeader(true).withFiltersSource(MapRemote.of("|/v1/|/v2/"))
                .withSslContextSource(() -> Http2ChainedProxyTest.proxyCa.serverContext("127.0.0.1", "localhost")));
        try (javax.net.ssl.SSLSocket client = (javax.net.ssl.SSLSocket) Http2ChainedProxyTest.proxyCa.clientContext()
                .getSocketFactory().createSocket(proxy.getListenAddress().getAddress(), proxy.getListenAddress().getPort())) {
            client.setSoTimeout(10_000);
            TestSupport.write(client.getOutputStream(), "GET /v1/x HTTP/1.1\r\nHost: " + at(elsewhere) + "\r\n\r\n");
            assertEquals(200, ChainTestSupport.status(TestSupport.readUntil(client.getInputStream(), "\r\n\r\n")));
        }
        assertEquals(List.of("GET /v2/x HTTP/1.1"), upstreamSaw);
        assertEquals(List.of(), elsewhereSaw);
    }

    /**
     * Over HTTP/3 the filters' URL is {@code http://} (a QUIC connection has no TLS session in the
     * flow context), and the path check uses that scheme too: a path rule keeps the upstream.
     */
    @Test
    void aPathRewriteOverHttp3KeepsTheUpstream() throws Exception {
        org.microproxy.tls.SelfSignedSslContextSource tls = new org.microproxy.tls.SelfSignedSslContextSource();
        HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap().withReverseProxy("http://" + at(upstream))
                .withKeepHostHeader(true).withFiltersSource(MapRemote.of("|/v1/|/v2/")).withSslContextSource(tls)
                .withHttp3(true));
        try (H3TestClient c = H3TestClient.connect(new java.net.InetSocketAddress(TestSupport.LOOPBACK,
                proxy.getListenAddress().getPort()), "localhost", tls.getCertificate())) {
            assertEquals(200, c.readResponse(c.send(List.of(
                    new io.github.mahmoudimus.http3.HeaderField(":method", "GET"),
                    new io.github.mahmoudimus.http3.HeaderField(":scheme", "https"),
                    new io.github.mahmoudimus.http3.HeaderField(":authority", at(elsewhere)),
                    new io.github.mahmoudimus.http3.HeaderField(":path", "/v1/x")), true)).status());
        }
        assertEquals(List.of("GET /v2/x HTTP/1.1"), upstreamSaw);
        assertEquals(List.of(), elsewhereSaw);
    }

    /** A filter's redirect stands when the client's {@code Host} was empty. */
    @Test
    void aRedirectStandsWithAnEmptyHost() throws Exception {
        HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap().withReverseProxy("http://" + at(upstream))
                .withKeepHostHeader(true).withFiltersSource(MapRemote.of("|^http://[^/]*/v3/|http://" + at(elsewhere)
                        + "/v3/")));
        assertEquals(200, status(proxy, "GET /v3/x", ""));
        assertEquals(List.of("GET /v3/x HTTP/1.1"), elsewhereSaw);
        assertEquals(List.of(), upstreamSaw);
    }

    /**
     * Only the scheme and {@code Host} the filters were given, as they were given, keep the upstream:
     * the same server spelled otherwise is a filter's redirect.
     */
    @Test
    void anotherServerIsARedirect() throws Exception {
        HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap().withReverseProxy("http://" + at(upstream))
                .withKeepHostHeader(true).withFiltersSource(MapRemote.of("|^http://[^/]+/v3/|http://" + at(elsewhere)
                        + "/v3/")));
        // The Host's server, spelled otherwise, is the Host's: the request stays.
        assertEquals(200, status(proxy, "GET /v3/x", "127.0.0.1:0" + elsewhere.port()));
        assertEquals(200, status(proxy, "GET /v3/z", at(elsewhere)));
        // Another name for the same address is another server.
        assertEquals(200, status(proxy, "GET /v3/w", "localhost:" + elsewhere.port()));
        // (Scheme and host are compared case-insensitively.)
        HttpProxyServer named = proxies.start(TestBootstrap.bootstrap().withReverseProxy("http://" + at(upstream))
                .withKeepHostHeader(true).withFiltersSource(MapRemote.of("|^http://[^/]+/v3/|http://localhost:"
                        + elsewhere.port() + "/v3/")));
        assertEquals(200, status(named, "GET /v3/y", "LocalHost:" + elsewhere.port()));
        assertEquals(List.of("GET /v3/w HTTP/1.1"), elsewhereSaw);
        assertEquals(List.of("GET /v3/x HTTP/1.1", "GET /v3/z HTTP/1.1", "GET /v3/y HTTP/1.1"), upstreamSaw);
    }

    /** A filter that rebuilds the URL from the parts of the {@code Host} it was given keeps the upstream. */
    @org.junit.jupiter.params.ParameterizedTest
    @org.junit.jupiter.params.provider.CsvSource(delimiter = '|',
            value = {"localhost|localhost", "localhost:80|localhost", "localhost:|localhost", "[::1]|::1"})
    void aUrlRebuiltFromItsPartsKeepsTheUpstream(String host, String part) throws Exception {
        HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap().withReverseProxy("http://" + at(upstream))
                .withKeepHostHeader(true).withFiltersSource(HttpFilters.builder().onRequest(request -> {
                    request.setUri("http://" + part + ":80/v2" + request.uri());
                    return null;
                }).build()));
        assertEquals(200, status(proxy, "GET /x", host));
        assertEquals(List.of("GET /v2/x HTTP/1.1"), upstreamSaw);
        assertEquals(List.of(), elsewhereSaw);
    }

    /** {@code OPTIONS *} that a filter makes another method keeps the path the filter gave it. */
    @Test
    void anAsteriskMadeAnotherMethodKeepsItsPath() throws Exception {
        HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap().withReverseProxy("http://" + at(upstream))
                .withFiltersSource(HttpFilters.builder().onRequest(request -> {
                    if (request.uri().equals("*")) {
                        request.setMethod(org.microproxy.http.HttpMethod.GET);
                        request.setUri("http://" + at(upstream) + "/*");
                    }
                    return null;
                }).build()));
        assertEquals(200, status(proxy, "OPTIONS *", "client.test"));
        assertEquals(List.of("GET /* HTTP/1.1"), upstreamSaw);
    }

    /** A request without {@code Host} has an empty one to the filters, and to the path check. */
    @Test
    void noHostIsAnEmptyOne() throws Exception {
        HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap().withReverseProxy("http://" + at(upstream))
                .withKeepHostHeader(true).withFiltersSource(HttpFilters.builder().onRequest(request -> {
                    request.setUri("http:///v2" + request.uri());
                    return null;
                }).build()));
        assertEquals(200, ChainTestSupport.status(TestSupport.rawExchange(proxy.getListenAddress(),
                "GET /x HTTP/1.0\r\n\r\n")));
        assertEquals(1, upstreamSaw.size());
        org.junit.jupiter.api.Assertions.assertTrue(upstreamSaw.get(0).startsWith("GET /v2/x "), upstreamSaw.get(0));
    }

    /** Rules in separate filters see {@code OPTIONS *} as one filter with both rules does. */
    @Test
    void anAsteriskIsTheSameToChainedRules() throws Exception {
        String toElsewhere = "|//" + regex(upstream) + "/|//" + at(elsewhere) + "/";
        String capabilities = "|/\\*$|/capabilities";
        HttpProxyServer one = proxies.start(TestBootstrap.bootstrap().withReverseProxy("http://" + at(upstream))
                .withFiltersSource(MapRemote.of(toElsewhere, capabilities)));
        assertEquals(200, status(one, "OPTIONS *", "client.test"));
        HttpProxyServer two = proxies.start(TestBootstrap.bootstrap().withReverseProxy("http://" + at(upstream))
                .withFiltersSource(MapRemote.of(toElsewhere)).plusFiltersSource(MapRemote.of(capabilities)));
        assertEquals(200, status(two, "OPTIONS *", "client.test"));
        assertEquals(List.of("OPTIONS /capabilities HTTP/1.1", "OPTIONS /capabilities HTTP/1.1"), elsewhereSaw);
    }

    /** An IPv6 literal needs its brackets; empty ones name no host. */
    @Test
    void aBareOrEmptyIpv6HostIsRefused() throws Exception {
        HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap());
        String bare = TestSupport.rawExchange(proxy.getListenAddress(),
                "GET http://::1/ HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
        org.junit.jupiter.api.Assertions.assertTrue(bare.contains("host is not valid"), bare);
        for (String target : List.of("GET http://::1/", "GET http://[]/", "GET http://[]:" + upstream.port() + "/")) {
            assertEquals(400, status(proxy, target, at(upstream)), target);
        }
    }
}

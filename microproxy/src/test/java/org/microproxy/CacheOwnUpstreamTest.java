package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.mahmoudimus.http3.HeaderField;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.microproxy.cache.HttpCache;
import org.microproxy.http.HttpObject;
import org.microproxy.http.HttpRequest;
import org.microproxy.http.HttpResponse;
import org.microproxy.tls.CertificateAuthority;
import org.microproxy.tls.CertificateAuthorityMitmManager;
import org.microproxy.tls.SelfSignedSslContextSource;
import org.microproxy.tls.SslContexts;

/**
 * A response that a filter had come from somewhere of the exchange's own is not kept for others who ask
 * for the URL. Requests with {@code Mine} are treated so; the others get the public server.
 */
@Timeout(value = 60, unit = TimeUnit.SECONDS)
class CacheOwnUpstreamTest {

    private static final CertificateAuthority ORIGIN_CA = CertificateAuthority.generate("Own Origin CA");
    private static final CertificateAuthority PROXY_CA = CertificateAuthority.generate("Own Proxy CA");

    private final List<AutoCloseable> closing = new ArrayList<>();
    private final HttpCache cache = HttpCache.builder().build();
    private HttpProxyServer proxy;

    @AfterEach
    void tearDown() throws Exception {
        if (proxy != null) proxy.abort();
        for (AutoCloseable c : closing) c.close();
    }

    private enum What { ADDRESS, PATH, HOST }

    private int server(String name) {
        com.sun.net.httpserver.HttpServer s = TestSupport.origin(exchange -> {
            exchange.getResponseHeaders().set("Cache-Control", "public, max-age=600");
            TestSupport.fixed(200, name + " " + exchange.getRequestURI() + " " + exchange.getRequestHeaders().getFirst("Host"))
                    .handle(exchange);
        });
        closing.add(() -> s.stop(0));
        return s.getAddress().getPort();
    }

    private String get(String url, String... lines) throws IOException {
        return exchange(url, lines).body();
    }

    private RawProxyClient.Response exchange(String url, String... lines) throws IOException {
        StringBuilder b = new StringBuilder("GET ").append(url).append(" HTTP/1.1\r\nHost: ")
                .append(java.net.URI.create(url).getAuthority()).append("\r\n");
        for (String line : lines) b.append(line).append("\r\n");
        try (Socket s = RawProxyClient.open(proxy.getListenAddress())) {
            return RawProxyClient.exchange(s, b.append("\r\n").toString());
        }
    }

    @ParameterizedTest
    @EnumSource(What.class)
    void whatAFilterSentElsewhereIsNotKept(What what) throws Exception {
        int open = server("public");
        int own = server("own");
        proxy = TestBootstrap.bootstrap().withPort(0).withHttpCache(cache).withSharedServerConnectionPool(true)
                .withServerResolver((host, port) -> new InetSocketAddress(TestSupport.LOOPBACK, port))
                .withFiltersSource((original, flow) -> original.headers().get("Mine") == null ? null : new HttpFilters() {
                    @Override
                    public InetSocketAddress proxyToServerResolutionStarted(String server) {
                        return what == What.ADDRESS ? new InetSocketAddress(TestSupport.LOOPBACK, own) : null;
                    }

                    @Override
                    public HttpResponse proxyToServerRequest(HttpObject o) {
                        if (!(o instanceof HttpRequest r)) return null;
                        if (what == What.PATH) r.setUri("/mine");
                        if (what == What.HOST) r.headers().set("Host", "mine.test");
                        return null;
                    }
                }).start();
        String url = "http://shop.test:" + open + "/page";
        String expected = switch (what) {
            case ADDRESS -> "own /page shop.test:" + open;
            case PATH -> "public /mine shop.test:" + open;
            case HOST -> "public /page mine.test";
        };
        assertEquals(expected, get(url, "Mine: 1"));
        assertEquals(0, cache.stats().stores());
        TestSupport.eventually("the connection is idle", () -> proxy.getServerConnectionPoolMetrics().idleConnections() == 1);
        assertEquals("public /page shop.test:" + open, get(url), "another client got the server the filter chose");
        String kept = cache.store().get(url).isEmpty() ? null : new String(cache.store().get(url).getFirst().body());
        assertTrue(kept == null || kept.equals("public /page shop.test:" + open), "kept: " + kept);
    }

    /** A TLS identity of the exchange's own: another certificate, of another virtual server perhaps. */
    @Test
    void whatAnotherTlsIdentityAnsweredIsNotKept() throws Exception {
        com.sun.net.httpserver.HttpsServer s = TestSupport.httpsOrigin(ORIGIN_CA.serverContext("shop.test", "own.test"), exchange -> {
            exchange.getResponseHeaders().set("Cache-Control", "public, max-age=600");
            TestSupport.fixed(200, "page").handle(exchange);
        });
        closing.add(() -> s.stop(0));
        proxy = TestBootstrap.bootstrap().withPort(0).withHttpCache(cache)
                .withServerResolver((host, port) -> new InetSocketAddress(TestSupport.LOOPBACK, port))
                .withManInTheMiddle(new CertificateAuthorityMitmManager(PROXY_CA, ORIGIN_CA.clientContext()))
                .withFiltersSource((original, flow) -> original.headers().get("Mine") == null ? null : new HttpFilters() {
                    @Override
                    public TlsServerIdentity proxyToServerTlsIdentity(String server) {
                        return TlsServerIdentity.of("own.test");
                    }
                }).start();
        String url = "https://shop.test:" + s.getAddress().getPort() + "/page";
        assertEquals("page", get(url, "Mine: 1"));
        assertEquals(0, cache.stats().stores());
        assertEquals("page", get(url));
        assertEquals(1, cache.stats().stores());
    }

    /** What comes from the address a filter chose is not kept, and no other client gets on the connection there. */
    @Test
    void aConnectionToAChosenAddressIsNotSharedAndKeepsNothing() throws Exception {
        H2TestOrigin origin = new H2TestOrigin(ORIGIN_CA.serverContext("shop.test"), stream ->
                stream.respond(200, true, "cache-control", "public, max-age=600"));
        closing.add(origin);
        proxy = TestBootstrap.bootstrap().withPort(0).withHttpCache(cache).withSharedServerConnectionPool(true)
                .withPoolSharedMitmConnections(true)
                .withServerResolver((host, port) -> new InetSocketAddress(TestSupport.LOOPBACK, port))
                .withManInTheMiddle(new CertificateAuthorityMitmManager(PROXY_CA, ORIGIN_CA.clientContext()))
                .withFiltersSource((original, flow) -> original.headers().get("Mine") == null ? null : new HttpFilters() {
                    @Override
                    public InetSocketAddress proxyToServerResolutionStarted(String server) {
                        return new InetSocketAddress(TestSupport.LOOPBACK, origin.port());
                    }
                }).start();
        String url = "https://shop.test:" + origin.port() + "/page";
        assertEquals(200, exchange(url, "Mine: 1").status());
        assertEquals(0, cache.stats().stores());
        assertEquals(200, exchange(url).status());
        assertEquals(2, origin.accepts.get(), "a connection of its own for the address the filter chose");
        assertEquals(1, cache.stats().stores());
    }

    /** What opens a session whose requests go to the address chosen for it. */
    private enum Session { HTTP1_CONNECT, HTTP2_CONNECT, HTTP3_CONNECT, SOCKS, HTTP2_CONNECT_UDP, HTTP3_CONNECT_UDP, TRANSPARENT_QUIC }

    /**
     * A filter chooses the address for what opens a session, and says nothing of the requests inside.
     * They go there, and what they bring is not kept for others: another client gets the public server's
     * page, and on a connection there. (No filter is asked for where transparent QUIC goes, but for its requests.)
     */
    @ParameterizedTest
    @EnumSource(Session.class)
    void aSessionsPagesFromAChosenAddressAreNotKept(Session session) throws Exception {
        int port = httpsPair();
        InetSocketAddress own = new InetSocketAddress(TestSupport.LOOPBACK, port);
        SelfSignedSslContextSource listener = new SelfSignedSslContextSource();
        java.util.concurrent.atomic.AtomicBoolean mine = new java.util.concurrent.atomic.AtomicBoolean(true);
        boolean quic = session == Session.TRANSPARENT_QUIC;
        HttpProxyServerBootstrap b = TestBootstrap.bootstrap().withPort(0).withHttpCache(cache)
                .withSharedServerConnectionPool(true).withPoolSharedMitmConnections(true).withPoolPerRequestInMitm(true)
                .withServerResolver((host, p) -> new InetSocketAddress("::1", p))
                .withManInTheMiddle(new CertificateAuthorityMitmManager(PROXY_CA, ORIGIN_CA.clientContext()))
                .withFiltersSource((request, flow) -> !mine.get() || !quic && !request.method().name().equals("CONNECT")
                        && !request.uri().contains("/masque/") ? null : HttpFilters.builder().resolveWith(host -> own).build());
        switch (session) {
            case HTTP2_CONNECT -> b.withHttp2Cleartext(true);
            case HTTP3_CONNECT -> b.withSslContextSource(listener).withHttp3(true);
            case SOCKS -> b.withSocksDetection(true);
            case HTTP2_CONNECT_UDP -> b.withHttp2Cleartext(true).withConnectUdp(true).withHttp3Options(Http3Options.builder()
                    .connectUdpInterceptQuic(true).connectUdpQuicPorts().build());
            case HTTP3_CONNECT_UDP -> b.withSslContextSource(listener).withHttp3(true).withHttp3Options(Http3Options.builder()
                    .connectUdpInterceptQuic(true).connectUdpQuicPorts().build());
            case TRANSPARENT_QUIC -> b.withTransparent(true).withTransparentTlsPort(port).withTransparentQuicPort(0);
            default -> { }
        }
        proxy = b.start();
        InetSocketAddress at = proxy.getListenAddress();
        String target = "shop.test:" + port;
        String masque = "/.well-known/masque/udp/shop.test/" + port + "/";
        String page = switch (session) {
            case HTTP1_CONNECT -> {
                Socket s = closing(RawProxyClient.open(at));
                assertEquals(200, RawProxyClient.connect(s, target).status());
                yield page(s, port);
            }
            case HTTP2_CONNECT -> {
                H2StreamClient h2 = closing(H2StreamClient.cleartext(at, "unused:1"));
                H2StreamClient.Stream stream = h2.open(H2StreamClient.connect(target), false);
                assertEquals(200, stream.status());
                yield page(stream.asSocket(), port);
            }
            case HTTP3_CONNECT -> {
                H3TestClient h3 = closing(H3TestClient.connect(new InetSocketAddress(TestSupport.LOOPBACK, at.getPort()),
                        "localhost", listener.getCertificate()));
                H3TestClient.Tunnel tunnel = h3.open(H3TestClient.connect(target));
                assertEquals(200, tunnel.status);
                yield page(tunnel.asSocket(), port);
            }
            case SOCKS -> {
                SocksClient socks = closing(new SocksClient(proxy));
                socks.greet(SocksClient.NO_AUTHENTICATION);
                assertEquals(0, socks.connect("shop.test", port));
                yield page(socks.socket, port);
            }
            case HTTP2_CONNECT_UDP -> {
                H2StreamClient h2 = closing(H2StreamClient.cleartext(at, "localhost:" + at.getPort()));
                H2StreamClient.Stream flow = h2.open(h2.connectUdp(masque), false);
                assertEquals(200, flow.status());
                yield overHttp3(closing(new H2MasqueBridge(flow)).address(), target);
            }
            case HTTP3_CONNECT_UDP -> {
                H3TestClient h3 = closing(H3TestClient.connect(new InetSocketAddress(TestSupport.LOOPBACK, at.getPort()),
                        "localhost", listener.getCertificate()));
                H3TestClient.Tunnel flow = h3.open(H3TestClient.extendedConnect("connect-udp", "https", "localhost:" + at.getPort(),
                        masque, new HeaderField("capsule-protocol", "?1")));
                assertEquals(200, flow.status);
                yield overHttp3(closing(new MasqueBridge(h3, flow)).address(), target);
            }
            case TRANSPARENT_QUIC -> overHttp3(new InetSocketAddress(TestSupport.LOOPBACK, proxy.getTransparentQuicAddress().getPort()), target);
        };
        assertEquals("own", page);
        assertEquals(0, cache.stats().stores());
        mine.set(false);
        if (quic) {
            assertEquals("public", overHttp3(new InetSocketAddress(TestSupport.LOOPBACK, proxy.getTransparentQuicAddress().getPort()), target));
        } else {
            Socket s = closing(RawProxyClient.open(at));
            if (session.name().startsWith("HTTP3")) {
                s = closing(RawProxyClient.tls(s, SslContexts.trusting(listener.getCertificate()), "localhost", at.getPort()));
            }
            assertEquals("public", RawProxyClient.exchange(s, "GET https://" + target + "/page HTTP/1.1\r\nHost: " + target
                    + "\r\n\r\n").body());
        }
    }

    /** The page that {@code tunnel} brings, for shop.test over TLS. */
    private static String page(Socket tunnel, int port) throws IOException {
        Socket tls = RawProxyClient.tls(tunnel, PROXY_CA.clientContext(), "shop.test", port);
        return RawProxyClient.exchange(tls, "GET /page HTTP/1.1\r\nHost: shop.test:" + port + "\r\n\r\n").body();
    }

    /** The page over HTTP/3 to {@code at}, asked for by the name and port of its server: else no cache would keep it. */
    private String overHttp3(InetSocketAddress at, String authority) throws IOException {
        H3TestClient.Options options = new H3TestClient.Options();
        options.authority = authority;
        return closing(H3TestClient.connect(at, "shop.test", PROXY_CA.getCertificate(), options)).get("/page").text();
    }

    private <T extends AutoCloseable> T closing(T c) {
        closing.addFirst(c);
        return c;
    }

    /** Two HTTPS servers for shop.test on one port, which is returned: {@code own} at 127.0.0.1, {@code public} at ::1. */
    private int httpsPair() throws Exception {
        for (int attempt = 0; ; attempt++) {
            java.net.ServerSocket own = new java.net.ServerSocket(0, 50, TestSupport.LOOPBACK);
            java.net.ServerSocket open;
            try {
                open = new java.net.ServerSocket(own.getLocalPort(), 50, java.net.InetAddress.getByName("::1"));
            } catch (java.net.BindException e) {
                own.close();
                if (attempt == 20) throw e;
                continue;
            }
            serve(closing(own), "own");
            serve(closing(open), "public");
            return own.getLocalPort();
        }
    }

    private static void serve(java.net.ServerSocket server, String name) {
        javax.net.ssl.SSLContext context = ORIGIN_CA.serverContext("shop.test");
        Thread.ofVirtual().start(() -> {
            while (!server.isClosed()) {
                try {
                    Socket s = server.accept();
                    Thread.ofVirtual().start(() -> {
                        try (s) {
                            javax.net.ssl.SSLSocket tls = (javax.net.ssl.SSLSocket) context.getSocketFactory()
                                    .createSocket(s, null, s.getPort(), true);
                            tls.setUseClientMode(false);
                            while (TestSupport.readUntil(tls.getInputStream(), "\r\n\r\n").endsWith("\r\n\r\n")) {
                                TestSupport.write(tls.getOutputStream(), "HTTP/1.1 200 OK\r\nCache-Control: public, max-age=600\r\n"
                                        + "Content-Length: " + name.length() + "\r\n\r\n" + name);
                            }
                        } catch (IOException e) {
                            // over
                        }
                    });
                } catch (IOException e) {
                    return;
                }
            }
        });
    }

    /**
     * The page is stored, and must be asked for again. The request then goes to a server of its own, which
     * says 304 to whatever it is asked: the stored page is not its answer.
     */
    @ParameterizedTest
    @EnumSource(What.class)
    void anotherServersNotModifiedDoesNotBringTheStoredPage(What what) throws Exception {
        List<String> asked = new java.util.concurrent.CopyOnWriteArrayList<>();
        TestSupport.RawHandler answers = s -> {
            String head;
            while ((head = TestSupport.readUntil(s.getInputStream(), "\r\n\r\n")).endsWith("\r\n\r\n")) {
                if (head.contains("Mine")) {
                    asked.add(head);
                    TestSupport.write(s.getOutputStream(), "HTTP/1.1 304 Not Modified\r\nETag: \"1\"\r\n\r\n");
                } else {
                    TestSupport.write(s.getOutputStream(), "HTTP/1.1 200 OK\r\nCache-Control: max-age=0\r\nETag: \"1\"\r\n"
                            + "Content-Length: 4\r\n\r\npage");
                }
            }
        };
        TestSupport.RawServer open = TestSupport.rawServer(answers);
        TestSupport.RawServer own = TestSupport.rawServer(answers);
        closing.add(open);
        closing.add(own);
        proxy = TestBootstrap.bootstrap().withPort(0).withHttpCache(cache)
                .withServerResolver((host, port) -> new InetSocketAddress(TestSupport.LOOPBACK, port))
                .withFiltersSource((original, flow) -> original.headers().get("Mine") == null ? null : new HttpFilters() {
                    @Override
                    public InetSocketAddress proxyToServerResolutionStarted(String server) {
                        return what == What.ADDRESS ? own.address() : null;
                    }

                    @Override
                    public HttpResponse proxyToServerRequest(HttpObject o) {
                        if (!(o instanceof HttpRequest r)) return null;
                        if (what == What.PATH) r.setUri("/mine");
                        if (what == What.HOST) r.headers().set("Host", "mine.test");
                        return null;
                    }
                }).start();
        String url = "http://shop.test:" + open.port() + "/page";
        assertEquals("page", get(url));
        assertEquals(1, cache.stats().stores());
        RawProxyClient.Response r = exchange(url, "Mine: 1", "Connection: close");
        assertEquals("", r.body());
        assertEquals(304, r.status());
        assertTrue(!asked.getFirst().contains("If-None-Match"), asked.getFirst());
        exchange(url, "Mine: 1", "If-None-Match: \"mine\"", "Connection: close");
        assertTrue(asked.getLast().contains("If-None-Match: \"mine\""), "the client's own stays: " + asked.getLast());
        assertEquals("page", get(url), "and the stored page is as it was");
    }

    /** What a fault or a filter answered is no page of the server's, wherever the cache stands among the filters. */
    @ParameterizedTest
    @org.junit.jupiter.params.provider.ValueSource(booleans = {false, true})
    void anAnswerNoServerGaveIsNotKept(boolean cacheFirst) throws Exception {
        int server = server("server");
        HttpFiltersSource made = HttpFiltersChain.of(org.microproxy.extras.FaultInjection.builder().headerControl(true).build(),
                (request, flow) -> HttpFilters.builder().onRequest(r -> {
                    if (!r.headers().contains("Mine")) return null;
                    org.microproxy.http.HttpResponse own = new org.microproxy.http.DefaultFullHttpResponse(r.protocolVersion(),
                            org.microproxy.http.HttpResponseStatus.OK, "mine".getBytes());
                    own.headers().set("Cache-Control", "public, max-age=600").set("Content-Length", 4);
                    return own;
                }).build());
        proxy = MicroProxy.bootstrap().withPort(0).withReverseProxy("http://127.0.0.1:" + server)
                .withFiltersSource(cacheFirst ? HttpFiltersChain.of(cache, made) : HttpFiltersChain.of(made, cache)).start();
        String url = "http://127.0.0.1:" + server;
        assertEquals(404, exchange(url + "/fault", "x-envoy-fault-abort-request: 404").status());
        assertTrue(get(url + "/fault").startsWith("server /fault"));
        assertEquals("mine", get(url + "/mine", "Mine: 1"));
        assertTrue(get(url + "/mine").startsWith("server /mine"));
        // (Which the cache keeps, as it does.)
        assertEquals(2, cache.stats().stores());
    }
}

package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import javax.net.ssl.SSLSocket;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.microproxy.cache.HttpCache;
import org.microproxy.tls.CertificateAuthority;
import org.microproxy.tls.CertificateAuthorityMitmManager;

/**
 * What the shared cache keeps for a server is what that server answered. A client who opens a session
 * with a server of its own, and names another in the requests inside it, can neither put its server's
 * answers in the cache for that other one, nor remove what is there.
 */
@Timeout(value = 60, unit = TimeUnit.SECONDS)
class CachePoisoningTest {

    private static final CertificateAuthority ORIGIN_CA = CertificateAuthority.generate("Poison Origin CA");
    private static final CertificateAuthority PROXY_CA = CertificateAuthority.generate("Poison Proxy CA");
    private static final String KEPT = "public, max-age=600";

    private final List<AutoCloseable> closing = new ArrayList<>();
    private final AtomicInteger banks = new AtomicInteger();
    private final HttpCache cache = HttpCache.builder().build();
    private HttpProxyServer proxy;
    private int bank;
    private int bankTls;

    @BeforeEach
    void start() {
        HttpServer plain = TestSupport.origin(exchange -> {
            exchange.getResponseHeaders().set("Cache-Control", KEPT);
            TestSupport.fixed(200, "BANK " + banks.incrementAndGet()).handle(exchange);
        });
        closing.add(() -> plain.stop(0));
        bank = plain.getAddress().getPort();
        bankTls = tls("BANK", "bank.test");
        proxy = TestBootstrap.bootstrap().withPort(0).withSocksDetection(true)
                .withServerResolver((host, port) -> new InetSocketAddress(TestSupport.LOOPBACK, port))
                // (Two servers with certificates of one CA; the attacker's is its own, and valid.)
                .withManInTheMiddle(new CertificateAuthorityMitmManager(PROXY_CA, ORIGIN_CA.clientContext()))
                .withHttpCache(cache).start();
    }

    @AfterEach
    void tearDown() throws Exception {
        if (proxy != null) proxy.abort();
        for (AutoCloseable c : closing) c.close();
    }

    private int tls(String body, String... names) {
        com.sun.net.httpserver.HttpsServer s = TestSupport.httpsOrigin(ORIGIN_CA.serverContext(names), exchange -> {
            exchange.getResponseHeaders().set("Cache-Control", KEPT);
            TestSupport.fixed(200, body).handle(exchange);
        });
        closing.add(() -> s.stop(0));
        return s.getAddress().getPort();
    }

    /** The attacker's server: it answers any request, a CONNECT too, after which it goes on as the server named. */
    private int evil() {
        TestSupport.RawServer s = TestSupport.rawServer(socket -> {
            String head;
            while ((head = TestSupport.readUntil(socket.getInputStream(), "\r\n\r\n")).endsWith("\r\n\r\n")) {
                TestSupport.write(socket.getOutputStream(), head.startsWith("CONNECT ") ? "HTTP/1.1 200 OK\r\n\r\n"
                        : "HTTP/1.1 200 OK\r\nCache-Control: " + KEPT + "\r\nContent-Length: 4\r\n\r\nEVIL");
            }
        });
        closing.add(s);
        return s.port();
    }

    private Socket client() throws IOException {
        Socket s = RawProxyClient.open(proxy.getListenAddress());
        closing.add(s);
        return s;
    }

    private Socket session(String target) throws IOException {
        Socket s = client();
        assertEquals(200, RawProxyClient.connect(s, target).status());
        return s;
    }

    private static String get(String uri, String host) {
        return "GET " + uri + " HTTP/1.1\r\nHost: " + host + "\r\n\r\n";
    }

    /** What another client gets for {@code url}. */
    private RawProxyClient.Response victim(String url) throws IOException {
        return RawProxyClient.exchange(client(), get(url, java.net.URI.create(url).getAuthority()));
    }

    /** How the attacker has its own server answer a request that names the bank. */
    private enum By {
        /** {@code CONNECT} to its address, plain HTTP inside. */
        ADDRESS,
        /** SOCKS to its address, plain HTTP inside. */
        SOCKS_ADDRESS,
        /** {@code CONNECT} to its name, and a request as to a proxy inside: it goes to that server as it is. */
        PROXY_FORM,
        /** {@code CONNECT} to its proxy, and inside a {@code CONNECT} to the bank, which that proxy answers itself. */
        TUNNEL_IN_SESSION
    }

    @ParameterizedTest
    @EnumSource(By.class)
    void anotherServersAnswerIsNotKeptForThePlainServerItNames(By by) throws Exception {
        int evil = evil();
        String bankAuthority = "bank.test:" + bank;
        String url = "http://" + bankAuthority + "/login";
        Socket s;
        switch (by) {
            case ADDRESS -> {
                s = session("127.0.0.1:" + evil);
                assertEquals("EVIL", RawProxyClient.exchange(s, get("/login", bankAuthority)).body());
            }
            case SOCKS_ADDRESS -> {
                try (SocksClient c = new SocksClient(proxy)) {
                    c.greet(0);
                    assertEquals(0, c.connect("127.0.0.1", evil));
                    c.write(get("/login", bankAuthority));
                    assertEquals("HTTP/1.1 200", c.read(12));
                }
            }
            case PROXY_FORM -> {
                s = session("evil.test:" + evil);
                assertEquals("EVIL", RawProxyClient.exchange(s, get(url, bankAuthority)).body());
            }
            case TUNNEL_IN_SESSION -> {
                s = session("evil.test:" + evil);
                assertEquals(200, RawProxyClient.connect(s, bankAuthority).status());
                assertEquals("EVIL", RawProxyClient.exchange(s, get("/login", bankAuthority)).body());
            }
        }
        assertEquals("BANK 1", victim(url).body());
    }

    @ParameterizedTest
    @EnumSource(value = By.class, names = {"ADDRESS", "PROXY_FORM", "TUNNEL_IN_SESSION"})
    void whatIsKeptIsNotRemovedByARequestToAnotherServer(By by) throws Exception {
        int evil = evil();
        String bankAuthority = "bank.test:" + bank;
        String url = "http://" + bankAuthority + "/login";
        assertEquals("BANK 1", victim(url).body());
        Socket s = session((by == By.ADDRESS ? "127.0.0.1:" : "evil.test:") + evil);
        if (by == By.TUNNEL_IN_SESSION) assertEquals(200, RawProxyClient.connect(s, bankAuthority).status());
        assertEquals("EVIL", RawProxyClient.exchange(s, "POST " + (by == By.PROXY_FORM ? url : "/login") + " HTTP/1.1\r\nHost: "
                + bankAuthority + "\r\nContent-Length: 0\r\n\r\n").body());
        assertEquals("BANK 1", victim(url).body(), "answered from the cache");
    }

    /** TLS to an address without a server name: the certificate is the address's, whatever the Host says. */
    @Test
    void anAddressesAnswerOverTlsIsNotKeptForTheHostItNames() throws Exception {
        int evil = tls("EVIL", "127.0.0.1");
        String bankAuthority = "bank.test:" + bankTls;
        SSLSocket tls = withoutSni(session("127.0.0.1:" + evil));
        assertEquals("EVIL", RawProxyClient.exchange(tls, get("/login", bankAuthority)).body());
        assertEquals("BANK", victim("https://" + bankAuthority + "/login").body());
        // The attacker's address itself is what was verified, and is kept under that.
        assertEquals("EVIL", RawProxyClient.exchange(tls, get("/login", "127.0.0.1:" + evil)).body());
        assertTrue(RawProxyClient.exchange(tls, get("/login", "127.0.0.1:" + evil)).header("cache-status").contains("hit"));
    }

    /** Over HTTP/2, where the name is {@code :authority}, such a request is refused. */
    @Test
    void anHttp2StreamForAnotherServerIsRefused() throws Exception {
        int evil = tls("EVIL", "127.0.0.1");
        String bankAuthority = "bank.test:" + bankTls;
        Socket s = session("127.0.0.1:" + evil);
        SSLSocket tls = (SSLSocket) PROXY_CA.clientContext().getSocketFactory().createSocket(s, null, s.getPort(), true);
        tls.setUseClientMode(true);
        javax.net.ssl.SSLParameters params = tls.getSSLParameters();
        params.setApplicationProtocols(new String[] {"h2"});
        tls.setSSLParameters(params);
        tls.startHandshake();
        assertEquals("h2", tls.getApplicationProtocol());
        try (H2TestClient c = H2TestClient.over(tls, bankAuthority).handshake()) {
            c.get(1, "/login");
            assertEquals(421, c.response(1).status());
        }
        assertEquals("BANK", victim("https://" + bankAuthority + "/login").body());
    }

    private static SSLSocket withoutSni(Socket s) throws IOException {
        SSLSocket tls = (SSLSocket) PROXY_CA.clientContext().getSocketFactory().createSocket(s, null, s.getPort(), true);
        tls.setUseClientMode(true);
        tls.startHandshake();
        return tls;
    }

    /** An entry goes with an unsafe request for its URL, whichever way either is written. */
    @Test
    void anEntryIsRemovedByItsUrlInAnyForm() throws Exception {
        String upper = "http://BANK.test:" + bank + "/login";
        String lower = "http://bank.test:" + bank + "/login";
        assertEquals("BANK 1", victim(upper).body());
        assertEquals("BANK 1", victim(lower).body());
        String session = "POST /login HTTP/1.1\r\nHost: bank.test:" + bank + "\r\nContent-Length: 0\r\n\r\n";
        assertEquals("BANK 2", RawProxyClient.exchange(session("bank.test:" + bank), session).body());
        assertEquals("BANK 3", victim(upper).body(), "removed by a session's request");
        assertEquals("BANK 4", RawProxyClient.exchange(client(), "POST " + upper + " HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\n\r\n").body());
        assertEquals("BANK 5", victim(lower).body(), "removed by the other form");
    }

    /** What a client can have a server answer differently for, and the key does not tell. */
    static List<String> unkeyed() {
        List<String> all = new ArrayList<>();
        for (String field : List.of("X-Forwarded-Host", "x-forwarded-proto", "Forwarded", "X-Original-URL", "X-Rewrite-URL",
                "X-HTTP-Method-Override", "X-Method-Override", "X-Host", "X-Forwarded-For", "x-made-up-tomorrow",
                "X-Requested-With", "X-Api-Key", "True-Client-IP", "Front-End-Https")) {
            all.add(field + ": evil.test\r\n\r\n");
        }
        all.add("Content-Length: 4\r\n\r\nEVIL");
        all.add("Transfer-Encoding: chunked\r\n\r\n4\r\nEVIL\r\n0\r\n\r\n");
        return all;
    }

    @ParameterizedTest
    @org.junit.jupiter.params.provider.MethodSource("unkeyed")
    void whatTheKeyDoesNotTellIsNotKept(String rest) throws Exception {
        String url = "http://bank.test:" + bank + "/login";
        String request = "GET " + url + " HTTP/1.1\r\nHost: bank.test:" + bank + "\r\n" + rest;
        RawProxyClient.Response odd = RawProxyClient.exchange(client(), request);
        assertEquals("BANK 1", odd.body());
        assertTrue(odd.header("cache-status").contains("detail=unkeyed-request"), odd.toString());
        assertEquals("BANK 2", victim(url).body(), "the server is asked");
        assertEquals("BANK 2", victim(url).body());
        assertEquals("BANK 3", RawProxyClient.exchange(client(), request).body(), "nor does it get what others stored");
        assertEquals("BANK 2", victim(url).body(), "nor take its place");
    }

    /** What only names a request keeps none from the cache, nor what the operator calls harmless. */
    @Test
    void whatIsHarmlessIsKept() throws Exception {
        String url = "http://bank.test:" + bank + "/login";
        String request = "GET " + url + " HTTP/1.1\r\nHost: bank.test:" + bank + "\r\n";
        assertEquals("BANK 1", RawProxyClient.exchange(client(), request + "X-Request-Id: 1\r\nX-B3-TraceId: 2\r\n"
                + "traceparent: 00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01\r\nOrigin: http://a.test\r\n\r\n").body());
        assertEquals("BANK 1", victim(url).body());
        for (HttpProxyServerBootstrap b : List.of(
                TestBootstrap.bootstrap().withHttpCache(HttpCache.builder().harmlessFields("X-Forwarded-Proto").build()),
                Launcher.parse(TestBootstrap.permissive("--cache-memory", "1", "--cache-harmless-headers", "x-Forwarded-PROTO, X-Two"),
                        new java.io.PrintStream(new java.io.ByteArrayOutputStream())).bootstrap())) {
            proxy.abort();
            proxy = b.withPort(0).withServerResolver((host, port) -> new InetSocketAddress(TestSupport.LOOPBACK, port)).start();
            String first = RawProxyClient.exchange(client(), request + "X-Forwarded-Proto: https\r\n\r\n").body();
            assertEquals(first, victim(url).body());
            assertTrue(RawProxyClient.exchange(client(), request + "X-Forwarded-Host: evil.test\r\n\r\n")
                    .header("cache-status").contains("unkeyed-request"));
        }
        IllegalArgumentException e = org.junit.jupiter.api.Assertions.assertThrows(IllegalArgumentException.class,
                () -> HttpCache.builder().harmlessFields("X-A, X-B"));
        assertEquals("not the name of a request header: \"X-A, X-B\"", e.getMessage());
    }

    /** An HTTP/2 stream's body needs no length. */
    @Test
    void anHttp2RequestsBodyIsSeen() throws Exception {
        proxy.abort();
        proxy = TestBootstrap.bootstrap().withPort(0).withHttp2Cleartext(true).withHttpCache(cache)
                .withServerResolver((host, port) -> new InetSocketAddress(TestSupport.LOOPBACK, port)).start();
        try (H2TestClient c = H2TestClient.cleartext(proxy.getListenAddress(), "bank.test:" + bank).handshake()) {
            c.headers(1, c.request("GET", "/login"), false);
            c.data(1, "EVIL".getBytes(), true);
            assertEquals("BANK 1", c.response(1).text());
        }
        assertEquals(0, cache.stats().stores());
    }

    /** A field that a filter takes out reaches no server: the request is as any other. */
    @Test
    void aFieldThatAFilterRemovesIsNone() throws Exception {
        proxy.abort();
        proxy = TestBootstrap.bootstrap().withPort(0).withHttpCache(cache)
                .withServerResolver((host, port) -> new InetSocketAddress(TestSupport.LOOPBACK, port))
                .withFiltersSource((original, flow) -> new HttpFilters() {
                    @Override
                    public org.microproxy.http.HttpResponse clientToProxyRequest(org.microproxy.http.HttpObject o) {
                        if (o instanceof org.microproxy.http.HttpRequest r) r.headers().remove("X-Forwarded-Host");
                        return null;
                    }
                }).start();
        String url = "http://bank.test:" + bank + "/login";
        RawProxyClient.exchange(client(), "GET " + url + " HTTP/1.1\r\nHost: x\r\nX-Forwarded-Host: evil.test\r\n\r\n");
        assertEquals("BANK 1", victim(url).body());
    }

    /**
     * An HTTP/2 or HTTP/3 request with an {@code :authority} and a {@code host} that differ (RFC 9113
     * section 8.3.1, RFC 9114 section 4.3.1) is malformed: its stream is reset, no server is asked, and
     * nothing is kept for either name.
     */
    @ParameterizedTest
    @org.junit.jupiter.params.provider.ValueSource(strings = {"HTTP/2", "HTTP/2 in a session", "HTTP/3"})
    void anAuthorityAndAHostThatDifferReachNoServer(String version) throws Exception {
        org.microproxy.tls.SelfSignedSslContextSource listener = new org.microproxy.tls.SelfSignedSslContextSource();
        List<String> asked = new java.util.concurrent.CopyOnWriteArrayList<>();
        com.sun.net.httpserver.HttpHandler answer = exchange -> {
            asked.add(String.valueOf(exchange.getRequestHeaders().get("Host")));
            exchange.getResponseHeaders().set("Cache-Control", KEPT);
            TestSupport.fixed(200, "for " + exchange.getRequestHeaders().getFirst("Host")).handle(exchange);
        };
        HttpServer plain = TestSupport.origin(answer);
        closing.add(() -> plain.stop(0));
        com.sun.net.httpserver.HttpsServer secure = TestSupport.httpsOrigin(ORIGIN_CA.serverContext("shop.test"), answer);
        closing.add(() -> secure.stop(0));
        proxy.abort();
        proxy = TestBootstrap.bootstrap().withPort(0).withHttp2Cleartext(true).withHttpCache(cache)
                .withServerResolver((host, port) -> new InetSocketAddress(TestSupport.LOOPBACK, port))
                .withManInTheMiddle(new CertificateAuthorityMitmManager(PROXY_CA, ORIGIN_CA.clientContext()))
                .withHttp3(version.equals("HTTP/3")).withSslContextSource(version.equals("HTTP/3") ? listener : null).start();
        boolean session = version.endsWith("session");
        String shop = "shop.test:" + (session ? secure : plain).getAddress().getPort();
        if (version.equals("HTTP/3")) {
            try (H3TestClient c = H3TestClient.connect(proxy.getListenAddress(), "localhost", listener.getCertificate())) {
                io.github.mahmoudimus.quic.QuicStreamException e = org.junit.jupiter.api.Assertions.assertThrows(
                        io.github.mahmoudimus.quic.QuicStreamException.class, () -> c.readResponse(c.send(List.of(
                                new io.github.mahmoudimus.http3.HeaderField(":method", "GET"),
                                new io.github.mahmoudimus.http3.HeaderField(":scheme", "http"),
                                new io.github.mahmoudimus.http3.HeaderField(":authority", shop),
                                new io.github.mahmoudimus.http3.HeaderField(":path", "/page"),
                                new io.github.mahmoudimus.http3.HeaderField("host", "evil.test")), true)));
                assertTrue(e.getMessage().contains("code 270"), "H3_MESSAGE_ERROR: " + e);
            }
        } else {
            try (H2TestClient c = (session ? H2TestClient.connect(proxy.getListenAddress(), shop, PROXY_CA.clientContext())
                    : H2TestClient.cleartext(proxy.getListenAddress(), shop)).handshake()) {
                c.get(1, "/page", "host", "evil.test");
                assertEquals(io.github.mahmoudimus.http2.ErrorCode.PROTOCOL_ERROR, c.response(1).reset());
            }
        }
        assertEquals(List.of(), asked);
        assertEquals(0, cache.store().count());
    }

    /** A request without a Host (HTTP/1.0), or with an empty one, is answered by the server's default host. */
    @ParameterizedTest
    @org.junit.jupiter.params.provider.ValueSource(strings = {"HTTP/1.0\r\n", "HTTP/1.1\r\nHost:\r\n"})
    void theDefaultHostsAnswerIsNotTheNamedOnes(String rest) throws Exception {
        TestSupport.RawServer hosts = TestSupport.rawServer(socket -> {
            String head;
            while ((head = TestSupport.readUntil(socket.getInputStream(), "\r\n\r\n")).endsWith("\r\n\r\n")) {
                String body = head.contains("Host: shop.test") ? "SHOP" : "DFLT";
                TestSupport.write(socket.getOutputStream(), "HTTP/1.1 200 OK\r\nCache-Control: " + KEPT
                        + "\r\nContent-Length: 4\r\n\r\n" + body);
            }
        });
        closing.add(hosts);
        String shop = "shop.test:" + hosts.port();
        Socket s = session(shop);
        RawProxyClient.Response first = RawProxyClient.exchange(s, "GET /login " + rest + "\r\n");
        assertEquals("DFLT", first.body());
        assertTrue(first.header("cache-status").contains("bypass"), first.toString());
        assertEquals("SHOP", RawProxyClient.exchange(session(shop), get("/login", shop)).body());
        assertEquals("SHOP", victim("http://" + shop + "/login").body());
    }

    /** One host, two servers: a Host without a port is the session's port, not the scheme's. */
    @Test
    void aServerOnAnotherPortIsNotTheHostsDefaultOne() throws Exception {
        int evil = tls("EVIL", "bank.test");
        SSLSocket tls = RawProxyClient.tls(session("bank.test:" + evil), PROXY_CA.clientContext(), "bank.test", evil);
        assertEquals("EVIL", RawProxyClient.exchange(tls, get("/login", "bank.test")).body());
        assertEquals(1, cache.stats().stores());
        assertTrue(cache.store().get("https://bank.test/login").isEmpty(), "kept as the server on port 443");
        assertEquals(1, cache.store().get("https://bank.test:" + evil + "/login").size());
    }

    /** A stream ends by itself, whatever its length: unlike a connection's end, that says that the page is whole. */
    @Test
    void aStreamWithoutALengthIsKept() throws Exception {
        AtomicInteger asked = new AtomicInteger();
        H2TestOrigin origin = new H2TestOrigin(ORIGIN_CA.serverContext("streams.test"), stream -> {
            stream.respond(200, false, "cache-control", KEPT);
            stream.data(("page " + asked.incrementAndGet()).getBytes(java.nio.charset.StandardCharsets.UTF_8), true);
        });
        closing.add(origin);
        String url = "https://streams.test:" + origin.address().getPort() + "/";
        // (On one connection: the second request is served when the first one is over, and with it what is stored.)
        Socket client = client();
        for (int i = 0; i < 2; i++) {
            assertEquals("page 1", RawProxyClient.exchange(client, get(url, java.net.URI.create(url).getAuthority())).body());
        }
        assertEquals(1, asked.get());
    }
}

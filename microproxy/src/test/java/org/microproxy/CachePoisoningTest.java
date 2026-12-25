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
}

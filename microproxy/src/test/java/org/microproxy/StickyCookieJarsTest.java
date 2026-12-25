package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.sun.net.httpserver.HttpHandler;
import com.sun.net.httpserver.HttpServer;
import com.sun.net.httpserver.HttpsServer;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.function.Consumer;
import io.github.mahmoudimus.http3.HeaderField;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.microproxy.extras.BasicCredentials;
import org.microproxy.extras.StickyCookie;
import org.microproxy.impl.TunnelProbe;
import org.microproxy.tls.CertificateAuthority;
import org.microproxy.tls.CertificateAuthorityMitmManager;
import org.microproxy.tls.SelfSignedSslContextSource;
import org.microproxy.tls.SslContexts;

/** The cookies {@code --stickycookie} keeps are one user's: never another's, nor those of whoever comes from elsewhere. */
class StickyCookieJarsTest {

    @TempDir
    Path dir;

    private final List<HttpProxyServer> servers = new ArrayList<>();
    private HttpServer origin;

    @BeforeEach
    void startOrigin() {
        origin = TestSupport.origin(LOGIN);
    }

    /** Sets a cookie at {@code /login}, and answers with the cookies it got. */
    private static final HttpHandler LOGIN = exchange -> {
        if (exchange.getRequestURI().getPath().equals("/login")) {
            exchange.getResponseHeaders().add("Set-Cookie", "sid=" + exchange.getRequestURI().getQuery() + "; Path=/");
        }
        String cookie = exchange.getRequestHeaders().getFirst("Cookie");
        byte[] body = ("[" + (cookie == null ? "" : cookie) + "]").getBytes(StandardCharsets.UTF_8);
        exchange.sendResponseHeaders(200, body.length);
        exchange.getResponseBody().write(body);
        exchange.close();
    };

    @AfterEach
    void stop() {
        servers.forEach(HttpProxyServer::abort);
        origin.stop(0);
    }

    private HttpProxyServer start(Consumer<HttpProxyServerBootstrap> options) {
        HttpProxyServerBootstrap b = TestBootstrap.bootstrap().withPort(0);
        options.accept(b);
        HttpProxyServer server = b.start();
        servers.add(server);
        return server;
    }

    private BasicCredentials users() throws IOException {
        return BasicCredentials.load(Files.writeString(dir.resolve("users"), "alice:a\nbob:b\n"));
    }

    /** What the server saw as {@code Cookie}; {@code first} is what the client's connection starts with, such as a PROXY header. */
    private String cookie(HttpProxyServer proxy, String first, String user, String path) throws IOException {
        String login = user == null ? "" : "Proxy-Authorization: " + basic(user) + "\r\n";
        String answer = TestSupport.rawExchange(new InetSocketAddress(TestSupport.LOOPBACK, proxy.getListenAddress().getPort()),
                first + "GET " + TestSupport.url(origin, path) + " HTTP/1.1\r\nHost: x\r\nConnection: close\r\n" + login + "\r\n");
        assertTrue(answer.startsWith("HTTP/1.1 200"), answer);
        return answer.replaceAll("(?s).*\\[(.*)\\].*", "$1");
    }

    @Test
    void aUserGetsHisOwnCookiesAndNotAnothers() throws Exception {
        BasicCredentials users = users();
        HttpProxyServer proxy = start(b -> b.plusFiltersSource(StickyCookie.of("~all")).withProxyAuthenticator(users));
        cookie(proxy, "", "alice:a", "/login?ALICE");
        assertEquals("", cookie(proxy, "", "bob:b", "/"));
        assertEquals("sid=ALICE", cookie(proxy, "", "alice:a", "/"));
        cookie(proxy, "", "bob:b", "/login?BOB");
        assertEquals("sid=BOB", cookie(proxy, "", "bob:b", "/"));
        assertEquals("sid=ALICE", cookie(proxy, "", "alice:a", "/"));
    }

    private static String basic(String user) {
        return "Basic " + Base64.getEncoder().encodeToString(user.getBytes(StandardCharsets.UTF_8));
    }

    /** The user of an opened session is the one its CONNECT named. */
    @Test
    void soDoesAUserInsideAnInterceptedSession() throws Exception {
        CertificateAuthority ca = CertificateAuthority.generate("sticky-test");
        HttpsServer tls = TestSupport.httpsOrigin(ca.serverContext("127.0.0.1"), LOGIN);
        try {
            BasicCredentials users = users();
            HttpProxyServer proxy = start(b -> b.plusFiltersSource(StickyCookie.of("~all")).withProxyAuthenticator(users)
                    .withManInTheMiddle(new CertificateAuthorityMitmManager(ca, SslContexts.trustAll())));
            String target = "127.0.0.1:" + tls.getAddress().getPort();
            String[] expected = {"[sid=ALICE]", "[]", "[sid=ALICE]"};
            String[] user = {"alice:a", "bob:b", "alice:a"};
            for (int i = 0; i < user.length; i++) {
                try (H2TestClient h2 = H2TestClient.connect(proxy.getListenAddress(), target, ca.clientContext(),
                        "Proxy-Authorization: " + basic(user[i])).handshake()) {
                    if (i == 0) {
                        h2.get(1, "/login?ALICE");
                        h2.response(1);
                    }
                    h2.get(3, "/");
                    assertEquals(expected[i], h2.response(3).text(), user[i]);
                }
            }
        } finally {
            tls.stop(0);
        }
    }

    /** Streams of one connection, such as a load balancer's, each have their own user. */
    @Test
    void soDoTheStreamsOfOneConnection() throws Exception {
        BasicCredentials users = users();
        HttpProxyServer proxy = start(b -> b.plusFiltersSource(StickyCookie.of("~all")).withProxyAuthenticator(users)
                .withHttp2Cleartext(true));
        try (H2TestClient c = H2TestClient.cleartext(proxy.getListenAddress(), "127.0.0.1:" + origin.getAddress().getPort())
                .handshake()) {
            c.get(1, "/login?ALICE", "proxy-authorization", basic("alice:a"));
            c.response(1);
            c.get(3, "/", "proxy-authorization", basic("bob:b"));
            assertEquals("[]", c.response(3).text());
            c.get(5, "/", "proxy-authorization", basic("alice:a"));
            assertEquals("[sid=ALICE]", c.response(5).text());
        }
    }

    /** Streams of one HTTP/3 connection each have their own user too. */
    @Test
    void soDoTheStreamsOfOneHttp3Connection() throws Exception {
        BasicCredentials users = users();
        SelfSignedSslContextSource tls = new SelfSignedSslContextSource();
        HttpProxyServer proxy = start(b -> b.plusFiltersSource(StickyCookie.of("~all")).withProxyAuthenticator(users)
                .withSslContextSource(tls).withHttp3(true));
        H3TestClient.Options options = new H3TestClient.Options();
        options.authority = "127.0.0.1:" + origin.getAddress().getPort();
        try (H3TestClient c = H3TestClient.connect(new InetSocketAddress(TestSupport.LOOPBACK, proxy.getListenAddress().getPort()),
                "localhost", tls.getCertificate(), options)) {
            http3(c, "alice:a", "/login?ALICE", options.authority);
            assertEquals("[]", http3(c, "bob:b", "/", options.authority));
            assertEquals("[sid=ALICE]", http3(c, "alice:a", "/", options.authority));
        }
    }

    private static String http3(H3TestClient c, String user, String path, String authority) throws IOException {
        return c.readResponse(c.send(List.of(new HeaderField(":method", "GET"), new HeaderField(":scheme", "http"),
                new HeaderField(":authority", authority), new HeaderField(":path", path),
                new HeaderField("proxy-authorization", basic(user))), true)).text();
    }

    private static String from(String address) {
        return "PROXY TCP4 " + address + " 127.0.0.1 1234 80\r\n";
    }

    /** Without a login, only the machine's own programs share a jar; other addresses may each be many people. */
    @Test
    void whoeverComesFromElsewhereWithoutALoginGetsNoCookies() throws Exception {
        HttpProxyServer proxy = start(b -> b.plusFiltersSource(StickyCookie.of("~all"))
                .withAcceptProxyProtocol(ProxyProtocolMode.OPTIONAL).withProxyProtocolTrustedSources("127.0.0.1"));
        cookie(proxy, "", null, "/login?LOCAL");
        cookie(proxy, from("203.0.113.1"), null, "/login?FIRST");
        assertEquals("", cookie(proxy, from("203.0.113.2"), null, "/"));
        assertEquals("", cookie(proxy, from("203.0.113.1"), null, "/"));
        assertEquals("sid=LOCAL", cookie(proxy, "", null, "/"));
    }

    /** All of a relay's users reach its agent from one address, which may be loopback: they are not one user. */
    @Test
    void theUsersOfARelayDoNotShareAJarAtItsAgent() throws Exception {
        HttpProxyServer relay = start(b -> b.withRelay(RelayOptions.builder().tunnelPort(0).allowPlaintextForTests(true)
                .authenticator(TunnelTokens.parse("docs=t0ken", "test")).defaultBackend("docs").build()));
        AgentOptions agent = AgentOptions.builder().relay(java.net.URI.create("http://127.0.0.1:" + TunnelProbe.tunnelPort(relay)))
                .backend("docs").token(() -> "t0ken").allowPlaintextForTests(true).connections(1)
                .target(ReverseProxyMode.parse("http://127.0.0.1:" + origin.getAddress().getPort())).build();
        IllegalStateException e = assertThrows(IllegalStateException.class,
                () -> start(b -> b.withAgent(agent).plusFiltersSource(StickyCookie.of("~all"))));
        assertTrue(e.getMessage().contains("relay's users"), e.getMessage());
        // (Where the proxy cannot see the addon, as inside a filter of the program's own, each request is judged.)
        StickyCookie hidden = StickyCookie.of("~all");
        start(b -> b.withAgent(agent).plusFiltersSource((request, ctx) -> hidden.filterRequest(request, ctx)));
        TestSupport.eventually("the tunnel", () -> TunnelProbe.hasAgents(relay, "docs"));
        assertTrue(relayed(relay, "/login?ALICE").contains("[]"));
        String bob = relayed(relay, "/");
        assertTrue(bob.startsWith("HTTP/1.1 200") && bob.contains("[]"), bob);
    }

    private static String relayed(HttpProxyServer relay, String path) throws IOException {
        return TestSupport.rawExchange(relay.getListenAddress(), "GET " + path + " HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
    }

    @Test
    void sharedByAllClientsIsAnotherOption() throws Exception {
        HttpProxyServer proxy = start(b -> b.plusFiltersSource(StickyCookie.of("~all").sharedByAllClients())
                .withAcceptProxyProtocol(ProxyProtocolMode.OPTIONAL).withProxyProtocolTrustedSources("127.0.0.1"));
        cookie(proxy, from("203.0.113.1"), null, "/login?FIRST");
        assertEquals("sid=FIRST", cookie(proxy, from("203.0.113.2"), null, "/"));
    }

    @Test
    void beyondLoopbackWithoutALoginTheProxyDoesNotStart() throws Exception {
        IllegalStateException e = assertThrows(IllegalStateException.class,
                () -> launch("--port", "0", "--server", "--allow-open-proxy", "--stickycookie", "~all"));
        assertTrue(e.getMessage().contains("--proxy-auth-file") && e.getMessage().contains("--stickycookie-shared"), e.getMessage());
        launch("--port", "0", "--server", "--allow-open-proxy", "--stickycookie", "~all", "--stickycookie-shared");
        launch("--port", "0", "--server", "--allow-open-proxy", "--stickycookie", "~all", "--proxy-auth-file",
                Files.writeString(dir.resolve("users"), "alice:a\n").toString());
        launch("--port", "0", "--stickycookie", "~all");
        assertThrows(IllegalArgumentException.class, () -> launch("--port", "0", "--stickycookie-shared"));
    }

    private void launch(String... args) throws IOException {
        servers.add(Launcher.start(args, new PrintStream(new ByteArrayOutputStream())));
    }
}

package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.net.Socket;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import javax.net.ssl.SSLSocket;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.microproxy.extras.StickyCookie;
import org.microproxy.http.HttpObject;
import org.microproxy.http.HttpRequest;
import org.microproxy.http.HttpResponse;
import org.microproxy.tls.CertificateAuthority;
import org.microproxy.tls.CertificateAuthorityMitmManager;

/** The user that a filter names is the user of its request alone, and of a CONNECT's session. */
@Timeout(60)
class ExchangeUserTest {

    private static final CertificateAuthority ORIGIN_CA = CertificateAuthority.generate("User Origin CA");
    private static final CertificateAuthority PROXY_CA = CertificateAuthority.generate("User Proxy CA");

    /** The path of each request that a filter saw with whom it found there, before it named one. */
    private final List<String> seen = new CopyOnWriteArrayList<>();
    /** What the server got. */
    private final List<String> got = new CopyOnWriteArrayList<>();
    private HttpProxyServer proxy;
    private TestSupport.RawServer origin;

    @BeforeEach
    void startOrigin() {
        origin = origin(false);
    }

    @AfterEach
    void tearDown() throws Exception {
        if (proxy != null) proxy.abort();
        origin.close();
    }

    private TestSupport.RawServer origin(boolean tls) {
        return TestSupport.rawServer(s -> {
            Socket socket = s;
            if (tls) {
                SSLSocket t = (SSLSocket) ORIGIN_CA.serverContext("127.0.0.1").getSocketFactory().createSocket(s, null, s.getPort(), true);
                t.setUseClientMode(false);
                socket = t;
            }
            while (true) {
                String head = TestSupport.readUntil(socket.getInputStream(), "\r\n\r\n");
                if (!head.endsWith("\r\n\r\n")) return;
                got.add(head);
                TestSupport.write(socket.getOutputStream(), "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n"
                        + (head.startsWith("GET /login") ? "Set-Cookie: sid=ALICE; Path=/\r\n" : "") + "\r\nok");
            }
        });
    }

    /** Names the user as the request's {@code Login} says. */
    private HttpFiltersSource naming() {
        return new HttpFiltersSourceAdapter() {
            @Override
            public HttpFilters filterRequest(HttpRequest request, FlowContext flow) {
                seen.add(request.method() + " " + path(request.uri()) + " " + flow.getClientDetails().getUserName());
                return new HttpFiltersAdapter(request, flow) {
                    @Override
                    public HttpResponse clientToProxyRequest(HttpObject o) {
                        String user = request.headers().get("Login");
                        // (One with a control character cannot be sent as a header.)
                        if (user != null) flow.getClientDetails().setUserName(user.startsWith("odd-") ? user + "\u0001" : user);
                        return null;
                    }
                };
            }
        };
    }

    private static String path(String uri) {
        return uri.startsWith("/") ? uri : uri.contains("://") ? uri.substring(uri.indexOf('/', uri.indexOf("://") + 3)) : "-";
    }

    private HttpProxyServerBootstrap reverse() {
        return MicroProxy.bootstrap().withPort(0).withReverseProxy("http://127.0.0.1:" + origin.port()).plusFiltersSource(naming());
    }

    /** A load balancer sends the requests of many clients on one connection. */
    @Test
    void theNextRequestOfAKeptConnectionIsNotTheSameUsers() throws Exception {
        RecordedFlows flows = new RecordedFlows();
        proxy = reverse().withTrustedProxies("127.0.0.1").plusFiltersSource(StickyCookie.of("~all")).plusActivityTracker(flows).start();
        try (Socket hop = RawProxyClient.open(proxy.getListenAddress())) {
            RawProxyClient.exchange(hop, "GET /login HTTP/1.1\r\nHost: h\r\nX-Forwarded-For: 203.0.113.1\r\nLogin: alice\r\n\r\n");
            RawProxyClient.exchange(hop, "GET /page HTTP/1.1\r\nHost: h\r\nX-Forwarded-For: 203.0.113.2\r\n\r\n");
            RawProxyClient.exchange(hop, "GET /again HTTP/1.1\r\nHost: h\r\nX-Forwarded-For: 203.0.113.1\r\nLogin: alice\r\n\r\n");
        }
        assertEquals(List.of("GET /login null", "GET /page null", "GET /again null"), seen);
        assertEquals(List.of(false, false, true), got.stream().map(h -> h.contains("ALICE")).toList(), got.toString());
        FlowRecord page = flows.await("the second", r -> r.request().uri().endsWith("/page"));
        assertEquals(null, page.context().getClientDetails().getUserName());
        FlowRecord again = flows.await("the third", r -> r.request().uri().endsWith("/again"));
        assertEquals("alice", again.context().getClientDetails().getUserName());
    }

    @Test
    void anotherStreamIsNotTheSameUsers() throws Exception {
        proxy = reverse().withHttp2Cleartext(true).start();
        try (H2TestClient client = H2TestClient.cleartext(proxy.getListenAddress(), "h.test").handshake()) {
            client.get(1, "/login", "login", "alice");
            assertEquals(200, client.response(1).status());
            client.get(3, "/page");
            assertEquals(200, client.response(3).status());
        }
        assertEquals(List.of("GET /login null", "GET /page null"), seen);
    }

    /** An authenticator's user is the connection's; what a filter makes of the name is the request's. */
    @Test
    void theNextRequestIsAgainWhomTheLoginNamed() throws Exception {
        proxy = reverse().withProxyAuthenticator((user, password) -> password.equals("pw")).start();
        String login = "Proxy-Authorization: Basic " + java.util.Base64.getEncoder().encodeToString("bob:pw".getBytes()) + "\r\n";
        try (Socket client = RawProxyClient.open(proxy.getListenAddress())) {
            RawProxyClient.exchange(client, "GET /1 HTTP/1.1\r\nHost: h\r\n" + login + "Login: carol\r\n\r\n");
            RawProxyClient.exchange(client, "GET /2 HTTP/1.1\r\nHost: h\r\n" + login + "\r\n");
            RawProxyClient.exchange(client, "GET /3 HTTP/1.1\r\nHost: h\r\n\r\n");
        }
        assertEquals(List.of("GET /1 bob", "GET /2 bob", "GET /3 bob"), seen);
    }

    /** A CONNECT in a stream names the user of its session, and of no other stream. */
    @Test
    void aStreamsSessionIsNotTheConnections() throws Exception {
        proxy = TestBootstrap.bootstrap().withPort(0).withHttp2Cleartext(true).plusFiltersSource(naming())
                .withManInTheMiddle(new CertificateAuthorityMitmManager(PROXY_CA, ORIGIN_CA.clientContext())).start();
        String server = "127.0.0.1:" + origin.port();
        try (H2TestClient client = H2TestClient.cleartext(proxy.getListenAddress(), server).handshake()) {
            client.headers(1, List.of(new io.github.mahmoudimus.http2.HeaderField(":method", "CONNECT"),
                    new io.github.mahmoudimus.http2.HeaderField(":authority", server),
                    new io.github.mahmoudimus.http2.HeaderField("login", "alice")), false);
            client.awaitFrame(f -> f instanceof io.github.mahmoudimus.http2.Frame.Headers h && h.streamId() == 1);
            client.data(1, ("GET /1 HTTP/1.1\r\nHost: " + server + "\r\n\r\n").getBytes(), false);
            client.awaitFrame(f -> f instanceof io.github.mahmoudimus.http2.Frame.Data d && d.streamId() == 1);
            client.get(3, "/2");
            assertEquals(200, client.response(3).status());
        }
        assertEquals(List.of("CONNECT - null", "GET /1 alice", "GET /2 null"), seen);
    }

    /** Only the CONNECT carries what tells a filter who the client is. */
    @Test
    void aSessionIsItsConnectsUsers() throws Exception {
        origin.close();
        origin = origin(true);
        proxy = TestBootstrap.bootstrap().withPort(0).plusFiltersSource(naming())
                .withManInTheMiddle(new CertificateAuthorityMitmManager(PROXY_CA, ORIGIN_CA.clientContext())).start();
        String server = "127.0.0.1:" + origin.port();
        try (Socket plain = RawProxyClient.open(proxy.getListenAddress())) {
            TestSupport.write(plain.getOutputStream(), "CONNECT " + server + " HTTP/1.1\r\nHost: " + server + "\r\nLogin: alice\r\n\r\n");
            TestSupport.readUntil(plain.getInputStream(), "\r\n\r\n");
            SSLSocket tls = RawProxyClient.tls(plain, PROXY_CA.clientContext(), "127.0.0.1", origin.port());
            RawProxyClient.exchange(tls, "GET /1 HTTP/1.1\r\nHost: " + server + "\r\nLogin: mallory\r\n\r\n");
            RawProxyClient.exchange(tls, "GET /2 HTTP/1.1\r\nHost: " + server + "\r\n\r\n");
        }
        assertEquals(List.of("CONNECT - null", "GET /1 alice", "GET /2 alice"), seen);
    }

    /** So without TLS inside, which is served as plain HTTP. */
    @Test
    void aPlainSessionIsItsConnectsUsers() throws Exception {
        proxy = TestBootstrap.bootstrap().withPort(0).plusFiltersSource(naming())
                .withManInTheMiddle(new CertificateAuthorityMitmManager(PROXY_CA, ORIGIN_CA.clientContext())).start();
        String server = "127.0.0.1:" + origin.port();
        try (Socket plain = RawProxyClient.open(proxy.getListenAddress())) {
            TestSupport.write(plain.getOutputStream(), "CONNECT " + server + " HTTP/1.1\r\nHost: " + server + "\r\nLogin: alice\r\n\r\n");
            TestSupport.readUntil(plain.getInputStream(), "\r\n\r\n");
            RawProxyClient.exchange(plain, "GET /1 HTTP/1.1\r\nHost: " + server + "\r\n\r\n");
        }
        assertEquals(List.of("CONNECT - null", "GET /1 alice"), seen);
    }

    /** What {@code user} gets of a page made by the user's name, through a relay and an agent with a cache. */
    private static String account(ReverseTunnelHarness h, String user) throws Exception {
        return TestSupport.rawExchange(h.userAddress(), "GET /account HTTP/1.1\r\nHost: h\r\nConnection: close\r\nLogin: " + user + "\r\n\r\n");
    }

    @org.junit.jupiter.params.ParameterizedTest
    @org.junit.jupiter.params.provider.CsvSource({"max-age=60, bob", "'max-age=60, must-revalidate', bob", "'public, max-age=60', alice",
            "s-maxage=60, alice"})
    void aCacheKeepsAPageOfAUserOnlyIfItIsForAll(String cacheControl, String bobGets) throws Exception {
        for (boolean agents : new boolean[] {true, false}) pages(agents, cacheControl, bobGets);
    }

    /** With the cache at the agent, or at the relay, which asks for a login itself. */
    private void pages(boolean agents, String cacheControl, String bobGets) throws Exception {
        org.microproxy.cache.HttpCache cache = org.microproxy.cache.HttpCache.builder().build();
        try (TestSupport.RawServer accounts = TestSupport.rawServer(s -> {
            while (true) {
                String head = TestSupport.readUntil(s.getInputStream(), "\r\n\r\n");
                if (!head.endsWith("\r\n\r\n")) return;
                String user = head.lines().filter(l -> l.toLowerCase(java.util.Locale.ROOT).startsWith("microproxy-user:"))
                        .map(l -> l.substring(16).strip()).findFirst().orElse("nobody");
                TestSupport.write(s.getOutputStream(), "HTTP/1.1 200 OK\r\nCache-Control: " + cacheControl + "\r\nContent-Length: "
                        + user.length() + "\r\n\r\n" + user);
            }
        }); ReverseTunnelHarness h = ReverseTunnelHarness.builder("http://127.0.0.1:" + accounts.port())
                .relay(b -> {
                    b.plusFiltersSource(naming());
                    if (!agents) b.withHttpCache(cache);
                }).agent(b -> {
                    if (agents) b.withHttpCache(cache);
                })
                .agentOptions(o -> o.forwardUser(true)).start()) {
            String alice = account(h, "alice");
            assertEquals("alice", alice.substring(alice.indexOf("\r\n\r\n") + 4), alice);
            String bob = account(h, "bob");
            assertEquals(bobGets, bob.substring(bob.indexOf("\r\n\r\n") + 4), bob);
        }
    }

    /** The server is not told such a name. A filter may have gone by it all the same. */
    @Test
    void aRelaysCacheKeepsNoPageOfAUserWhoseNameCannotBeSent() throws Exception {
        List<String> asked = new CopyOnWriteArrayList<>();
        List<String> warned = new CopyOnWriteArrayList<>();
        java.util.logging.Logger log = java.util.logging.Logger.getLogger("org.microproxy.impl.DefaultHttpProxyServer");
        java.util.logging.Handler handler = new java.util.logging.Handler() {
            @Override
            public void publish(java.util.logging.LogRecord r) {
                if (r.getMessage().contains("does not send the user name")) warned.add(r.getMessage());
            }

            @Override
            public void flush() {}

            @Override
            public void close() {}
        };
        log.addHandler(handler);
        try (TestSupport.RawServer accounts = TestSupport.rawServer(s -> {
            while (true) {
                String head = TestSupport.readUntil(s.getInputStream(), "\r\n\r\n");
                if (!head.endsWith("\r\n\r\n")) return;
                asked.add(head);
                TestSupport.write(s.getOutputStream(), "HTTP/1.1 200 OK\r\nCache-Control: max-age=60\r\nContent-Length: 1\r\n\r\n" + asked.size());
            }
        }); ReverseTunnelHarness h = ReverseTunnelHarness.builder("http://127.0.0.1:" + accounts.port())
                .relay(b -> b.plusFiltersSource(naming()).withHttpCache(org.microproxy.cache.HttpCache.builder().build()))
                .agentOptions(o -> o.forwardUser(true)).start()) {
            assertEquals(true, account(h, "odd-alice").endsWith("1"));
            assertEquals(true, account(h, "odd-bob").endsWith("2"));
            // (Nor does a user get a page that was made for nobody.)
            String nobodys = "GET /account HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\n";
            assertEquals(true, TestSupport.rawExchange(h.userAddress(), nobodys).endsWith("3"));
            assertEquals(true, TestSupport.rawExchange(h.userAddress(), nobodys).endsWith("3"), "kept for nobody in particular");
            assertEquals(true, account(h, "odd-alice").endsWith("4"));
            assertEquals(true, account(h, "carol").endsWith("5"));
        } finally {
            log.removeHandler(handler);
        }
        assertEquals(List.of("odd-alice", "odd-bob"), warned.stream().map(w -> w.substring(w.indexOf('"') + 1, w.indexOf("\\u0001"))).toList());
        assertEquals(0, asked.stream().filter(head -> head.contains("odd-")
                && head.toLowerCase(java.util.Locale.ROOT).contains("microproxy-user")).count(), asked.toString());
    }

    /** So is a SOCKS session, whose CONNECT the proxy makes up: limits by user go by the name a filter gave there. */
    @Test
    void aSocksSessionIsItsConnectsUsers() throws Exception {
        int[] connects = {0};
        HttpFiltersSource byConnect = (request, flow) -> HttpFilters.builder().onRequest(r -> {
            seen.add(r.method() + " " + flow.getClientDetails().getUserName());
            if (r.method().name().equals("CONNECT")) flow.getClientDetails().setUserName(connects[0]++ == 0 ? "alice" : "bob");
            return null;
        }).build();
        proxy = TestBootstrap.bootstrap().withPort(0).withSocksServer(true)
                .withManInTheMiddle(new CertificateAuthorityMitmManager(PROXY_CA, ORIGIN_CA.clientContext()))
                .withFiltersSource(HttpFiltersChain.of(byConnect,
                        org.microproxy.extras.LocalRateLimiter.parse("2/1h,key=user").build())).start();
        List<Integer> statuses = new java.util.ArrayList<>();
        for (int i = 0; i < 2; i++) {
            SocksClient client = new SocksClient(proxy);
            try (Socket s = client.socket) {
                assertEquals(0, client.open("127.0.0.1", origin.port()));
                for (int j = 0; j < 2; j++) {
                    statuses.add(RawProxyClient.exchange(s, "GET / HTTP/1.1\r\nHost: 127.0.0.1:" + origin.port() + "\r\n\r\n").status());
                }
            }
        }
        assertEquals(List.of("CONNECT null", "GET alice", "GET alice", "CONNECT null", "GET bob", "GET bob"), seen);
        // (The CONNECT takes one of each user's two.)
        assertEquals(List.of(200, 429, 200, 429), statuses);
    }
}

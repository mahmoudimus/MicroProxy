package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.sun.net.httpserver.HttpServer;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.UnknownHostException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.microproxy.extras.BasicCredentials;
import org.microproxy.stats.Metric;
import org.microproxy.stats.StatsRegistry;

/**
 * A credential's binding, end to end: the client addresses it may be used from and the upstreams it
 * may reach, over HTTP forward requests, {@code CONNECT}, SOCKS and HTTP/2, judged after the
 * destination policy (so that it only ever narrows it), counted and logged with a reason.
 */
class CredentialBindingProxyTest {

    private HttpServer origin;
    private HttpServer other;
    private HttpProxyServer proxy;
    private int port;
    private int otherPort;

    @BeforeEach
    void startOrigins() {
        origin = TestSupport.origin(TestSupport.echo());
        other = TestSupport.origin(TestSupport.fixed(200, "other"));
        port = origin.getAddress().getPort();
        otherPort = other.getAddress().getPort();
    }

    @AfterEach
    void tearDown() {
        if (proxy != null) proxy.abort();
        origin.stop(0);
        other.stop(0);
    }

    private static BasicCredentials credentials(String... lines) {
        return BasicCredentials.parse("test", List.of(lines));
    }

    /** A proxy that may connect anywhere, as the policy of its own, so that the binding is what is judged. */
    private HttpProxyServerBootstrap permissive(BasicCredentials credentials) {
        return TestBootstrap.bootstrap().withPort(0).withMetrics(true).withProxyAuthenticator(credentials);
    }

    private long stat(String name) {
        return MetricsAssertions.value(proxy.getStats(), name);
    }

    private static String basic(String user) {
        return "Basic " + Base64.getEncoder().encodeToString((user + ":pw").getBytes(StandardCharsets.UTF_8));
    }

    private static int status(String raw) {
        return Integer.parseInt(raw.substring(9, 12));
    }

    /** A forward request through the proxy as {@code user}; the status of the answer. */
    private int forward(String user, String url, String... headers) throws Exception {
        return status(forwardRaw(user, url, headers));
    }

    private String forwardRaw(String user, String url, String... headers) throws Exception {
        StringBuilder b = new StringBuilder("GET ").append(url).append(" HTTP/1.1\r\nHost: x\r\nConnection: close\r\n")
                .append("Proxy-Authorization: ").append(basic(user)).append("\r\n");
        for (String h : headers) b.append(h).append("\r\n");
        return TestSupport.rawExchange(proxy.getListenAddress(), b.append("\r\n").toString());
    }

    /** CONNECT as {@code user}, then a request through the tunnel when it was made; the CONNECT's status and the tunnel's. */
    private int[] connect(String user, String target, String... headers) throws Exception {
        try (Socket s = RawProxyClient.open(proxy.getListenAddress())) {
            String[] all = new String[headers.length + 1];
            all[0] = "Proxy-Authorization: " + basic(user);
            System.arraycopy(headers, 0, all, 1, headers.length);
            int connect = RawProxyClient.connect(s, target, all).status();
            if (connect != 200) return new int[] {connect, 0};
            return new int[] {connect, RawProxyClient.exchange(s, "GET / HTTP/1.1\r\nHost: " + target + "\r\n\r\n").status()};
        }
    }

    /** A SOCKS5 CONNECT as {@code user}: the reply code (0 = connected). */
    private int socks(String user, String host, int targetPort) throws Exception {
        try (SocksClient c = new SocksClient(proxy)) {
            assertEquals(SocksClient.USERNAME_PASSWORD, c.greet(SocksClient.USERNAME_PASSWORD));
            assertEquals(0, c.authenticate(user, "pw"));
            int reply = c.connect(host, targetPort);
            if (reply == 0) {
                c.write("GET / HTTP/1.1\r\nHost: " + host + ":" + targetPort + "\r\nConnection: close\r\n\r\n");
                assertEquals("HTTP/1.1 200", c.read(12));
            }
            return reply;
        }
    }

    /** An HTTP/2 request (prior knowledge) for {@code target}'s authority as {@code user}: the status. */
    private int h2(String user, String authority, String... headers) throws Exception {
        try (H2TestClient c = H2TestClient.cleartext(proxy.getListenAddress(), authority).handshake()) {
            String[] all = new String[headers.length + 2];
            all[0] = "proxy-authorization";
            all[1] = basic(user);
            System.arraycopy(headers, 0, all, 2, headers.length);
            c.get(1, "/", all);
            return c.response(1).status();
        }
    }

    // --- the source --------------------------------------------------------------------------

    @Test
    void aSourceBindingRefusesOtherAddressesOverEveryProtocol() throws Exception {
        proxy = permissive(credentials("alice:pw source=10.0.0.0/8", "bob:pw source=127.0.0.1", "carol:pw"))
                .withSocksDetection(true).withHttp2Cleartext(true).start();
        String target = "127.0.0.1:" + port;
        try (PolicyLines lines = new PolicyLines(false)) {
            // HTTP forward
            assertEquals(403, forward("alice", "http://" + target + "/"));
            assertEquals(200, forward("bob", "http://" + target + "/"));
            assertEquals(200, forward("carol", "http://" + target + "/"));
            // CONNECT
            assertEquals(403, connect("alice", target)[0]);
            assertArrayEquals(new int[] {200, 200}, connect("bob", target));
            assertArrayEquals(new int[] {200, 200}, connect("carol", target));
            // SOCKS: connection not allowed
            assertEquals(0x02, socks("alice", "127.0.0.1", port));
            assertEquals(0, socks("bob", "127.0.0.1", port));
            // HTTP/2
            assertEquals(403, h2("alice", target));
            assertEquals(200, h2("bob", target));
            assertEquals(200, h2("carol", target));
            // one line per refusal, with the credential and the client
            assertEquals(4, lines.all().size(), lines.all().toString());
            assertEquals(4, lines.with("decision=denied", "kind=credential", "reason=credential_source", "user=alice").size());
            for (String line : lines.all()) {
                assertTrue(PolicyLines.fields(line).get("client").startsWith("127.0.0.1:"), line);
            }
        }
        assertEquals(4, stat("destination.denied.credential_source"));
        assertEquals(4, stat("credential.alice.rq_denied"));
        assertEquals(0, stat("credential.bob.rq_denied"));
        assertEquals(0, stat("destination.denied.credential_upstream"));
    }

    @Test
    void theSourceIsTheClientAddressATrustedHopNames() throws Exception {
        proxy = permissive(credentials("alice:pw source=10.0.0.0/8,fd00::/8")).withTrustedProxies("127.0.0.1")
                .withHttp2Cleartext(true).start();
        String url = "http://127.0.0.1:" + port + "/";
        assertEquals(200, forward("alice", url, "X-Forwarded-For: 10.1.2.3"));
        assertEquals(200, forward("alice", url, "X-Forwarded-For: 203.0.113.9, 10.1.2.3"));
        assertEquals(200, forward("alice", url, "X-Forwarded-For: [fd00::1]:4711"));
        assertEquals(200, forward("alice", url, "X-Forwarded-For: 203.0.113.9", "X-Forwarded-For: 10.1.2.3"));
        // not an address in the block, or put there by the client in front of the one the hop saw
        assertEquals(403, forward("alice", url, "X-Forwarded-For: 203.0.113.9"));
        assertEquals(403, forward("alice", url, "X-Forwarded-For: 10.1.2.3, 203.0.113.9"));
        assertEquals(403, forward("alice", url, "X-Forwarded-For: 10.1.2.3", "X-Forwarded-For: 203.0.113.9"));
        assertEquals(403, forward("alice", url, "X-Forwarded-For: 10.1.2.3, garbage"));
        assertEquals(403, forward("alice", url, "X-Forwarded-For: 010.1.2.3"));
        assertEquals(403, forward("alice", url));
        // a malformed value never becomes the client
        assertEquals(403, forward("alice", url, "Forwarded: for=10.1.2.3, for=unknown"));
        // (Forwarded is not what this proxy's hops write: a client's own is not read)
        assertEquals(403, forward("alice", url, "Forwarded: for=10.1.2.3"));
        // CONNECT carries the hop's header too; the session is the one that was judged
        assertEquals(403, connect("alice", "127.0.0.1:" + port, "X-Forwarded-For: 203.0.113.9")[0]);
        assertArrayEquals(new int[] {200, 200}, connect("alice", "127.0.0.1:" + port, "X-Forwarded-For: 10.9.9.9"));
        // HTTP/2: each stream has its own client
        try (H2TestClient c = H2TestClient.cleartext(proxy.getListenAddress(), "127.0.0.1:" + port).handshake()) {
            c.get(1, "/", "proxy-authorization", basic("alice"), "x-forwarded-for", "10.1.2.3");
            c.get(3, "/", "proxy-authorization", basic("alice"), "x-forwarded-for", "203.0.113.9");
            c.get(5, "/", "proxy-authorization", basic("alice"), "x-forwarded-for", "10.4.4.4");
            assertEquals(200, c.response(1).status());
            assertEquals(403, c.response(3).status());
            assertEquals(200, c.response(5).status());
        }
    }

    @Test
    void aHopThatWritesOnlyForwardedIsNotImpersonatedByAnXForwardedForTheClientWrote() throws Exception {
        proxy = permissive(credentials("alice:pw source=10.0.0.0/8")).withTrustedProxies("127.0.0.1")
                .withTrustedProxyHeader("forwarded").start();
        String url = "http://127.0.0.1:" + port + "/";
        assertEquals(200, forward("alice", url, "Forwarded: for=10.1.2.3;proto=http"));
        // the client's own X-Forwarded-For is not the header the hop owns
        assertEquals(403, forward("alice", url, "X-Forwarded-For: 10.1.2.3"));
        assertEquals(403, forward("alice", url, "X-Forwarded-For: 10.1.2.3", "Forwarded: for=203.0.113.9"));
        assertEquals(200, forward("alice", url, "X-Forwarded-For: 203.0.113.9", "Forwarded: for=10.1.2.3"));
        proxy.abort();
        // and by default it is X-Forwarded-For that is read, and Forwarded that is not
        proxy = permissive(credentials("alice:pw source=10.0.0.0/8")).withTrustedProxies("127.0.0.1").start();
        assertEquals(403, forward("alice", url, "X-Forwarded-For: 203.0.113.9", "Forwarded: for=10.1.2.3"));
        assertEquals(200, forward("alice", url, "X-Forwarded-For: 10.1.2.3", "Forwarded: for=203.0.113.9"));
    }

    @Test
    void aHeaderFromAPeerThatIsNotTrustedChangesNothing() throws Exception {
        // Only 192.0.2.0/24 is trusted: the loopback peer is the client, whatever it writes.
        proxy = permissive(credentials("alice:pw source=10.0.0.0/8", "bob:pw source=127.0.0.1"))
                .withTrustedProxies("192.0.2.0/24").start();
        String url = "http://127.0.0.1:" + port + "/";
        assertEquals(403, forward("alice", url, "X-Forwarded-For: 10.1.2.3"));
        assertEquals(403, forward("alice", url, "Forwarded: for=10.1.2.3"));
        assertEquals(200, forward("bob", url, "X-Forwarded-For: 10.1.2.3"));
        // and without any trusted hop the headers are never read
        proxy.abort();
        proxy = permissive(credentials("alice:pw source=10.0.0.0/8")).start();
        assertEquals(403, forward("alice", "http://127.0.0.1:" + port + "/", "X-Forwarded-For: 10.1.2.3"));
    }

    @Test
    void aKeptAliveConnectionIsJudgedAgainOnEveryRequest() throws Exception {
        proxy = permissive(credentials("alice:pw source=10.0.0.0/8")).withTrustedProxies("127.0.0.1").start();
        try (Socket s = RawProxyClient.open(proxy.getListenAddress())) {
            String url = "http://127.0.0.1:" + port + "/";
            String base = "GET " + url + " HTTP/1.1\r\nHost: x\r\nProxy-Authorization: " + basic("alice") + "\r\n";
            // authenticated on its first request, and the later ones are still judged by their own client
            assertEquals(200, RawProxyClient.exchange(s, base + "X-Forwarded-For: 10.1.2.3\r\n\r\n").status());
            assertEquals(403, RawProxyClient.exchange(s, base + "X-Forwarded-For: 203.0.113.9\r\n\r\n").status());
        }
        try (Socket s = RawProxyClient.open(proxy.getListenAddress())) {
            String url = "http://127.0.0.1:" + port + "/";
            String base = "GET " + url + " HTTP/1.1\r\nHost: x\r\nProxy-Authorization: " + basic("alice") + "\r\n";
            assertEquals(200, RawProxyClient.exchange(s, base + "X-Forwarded-For: 10.1.2.3\r\n\r\n").status());
            // the second request carries no header: its client is the hop itself, not the previous request's
            assertEquals(403, RawProxyClient.exchange(s, base + "\r\n").status());
            assertEquals(200, RawProxyClient.exchange(s, base + "X-Forwarded-For: 10.7.7.7\r\n\r\n").status());
        }
    }

    // --- the upstream ------------------------------------------------------------------------

    private static final String[] UPSTREAMS = {
            "alice:pw upstream=127.0.0.1/32 ports=%PORT%",
            "bob:pw upstream=localhost",
            "carol:pw upstream=203.0.113.0/24",
            "dave:pw ports=%OTHER%",
            "erin:pw"};

    private HttpProxyServerBootstrap withUpstreams() {
        String[] lines = new String[UPSTREAMS.length];
        for (int i = 0; i < lines.length; i++) {
            lines[i] = UPSTREAMS[i].replace("%PORT%", "" + port).replace("%OTHER%", "" + otherPort);
        }
        return permissive(credentials(lines)).withSocksDetection(true).withHttp2Cleartext(true);
    }

    @Test
    void anUpstreamBindingRefusesOtherDestinationsOverHttp() throws Exception {
        proxy = withUpstreams().start();
        String originUrl = "http://127.0.0.1:" + port + "/";
        String otherUrl = "http://127.0.0.1:" + otherPort + "/";
        String originByName = "http://localhost:" + port + "/";
        try (PolicyLines lines = new PolicyLines(false)) {
            assertEquals(200, forward("alice", originUrl));
            assertEquals(403, forward("alice", otherUrl), "another port");
            assertEquals(200, forward("bob", originByName));
            assertEquals(403, forward("bob", originUrl), "a literal is not the name");
            assertEquals(403, forward("carol", originUrl));
            assertEquals(502, forward("carol", originByName), "a name, judged by its address, as an unresolved one");
            assertEquals(403, forward("dave", originUrl));
            assertEquals(200, forward("dave", otherUrl));
            assertEquals(200, forward("erin", originUrl));
            assertEquals(200, forward("erin", otherUrl));
            // 5 refusals, one line each, with the credential, the client and what was refused
            assertEquals(5, lines.all().size(), lines.all().toString());
            assertEquals(5, lines.with("decision=denied", "kind=credential", "reason=credential_upstream").size());
            assertEquals(List.of("127.0.0.1:" + otherPort), lines.with("user=alice").stream()
                    .map(l -> PolicyLines.fields(l).get("upstream")).toList());
            assertEquals(List.of("127.0.0.1:" + port), lines.with("user=bob").stream().map(l -> PolicyLines.fields(l).get("upstream")).toList());
            assertEquals(List.of("127.0.0.1:" + port, "127.0.0.1:" + port), lines.with("user=carol").stream()
                    .map(l -> PolicyLines.fields(l).get("upstream")).toList());
            // (a literal is its own name: the line has the address; the name is there for the name that was refused)
            assertEquals(java.util.Arrays.asList(null, "localhost"), lines.with("user=carol").stream()
                    .map(l -> PolicyLines.fields(l).get("host")).toList());
            assertTrue(lines.all().stream().allMatch(l -> PolicyLines.fields(l).get("client").startsWith("127.0.0.1:")));
        }
        assertEquals(5, stat("destination.denied.credential_upstream"));
        assertEquals(5, stat("destination.denied"));
        assertEquals(0, stat("destination.denied.credential_source"));
        assertEquals(1, stat("credential.alice.rq_denied"));
        assertEquals(2, stat("credential.carol.rq_denied"));
        assertEquals(0, stat("credential.erin.rq_denied"));
    }

    @Test
    void anUpstreamBindingRefusesOtherDestinationsOverConnectAndSocks() throws Exception {
        proxy = withUpstreams().start();
        try (PolicyLines lines = new PolicyLines(false)) {
            assertArrayEquals(new int[] {200, 200}, connect("alice", "127.0.0.1:" + port));
            assertEquals(403, connect("alice", "127.0.0.1:" + otherPort)[0]);
            assertEquals(403, connect("carol", "127.0.0.1:" + port)[0]);
            assertArrayEquals(new int[] {200, 200}, connect("erin", "127.0.0.1:" + otherPort));
            assertEquals(0, socks("alice", "127.0.0.1", port));
            assertEquals(0x02, socks("alice", "127.0.0.1", otherPort));
            assertEquals(0x02, socks("carol", "127.0.0.1", port));
            assertEquals(0, socks("bob", "localhost", port));
            assertEquals(0x04, socks("carol", "localhost", port), "a name judged by its address: host unreachable");
            assertEquals(5, lines.all().size(), lines.all().toString());
            assertEquals(5, lines.with("decision=denied", "reason=credential_upstream").size());
        }
        assertEquals(5, stat("destination.denied.credential_upstream"));
    }

    @Test
    void anUpstreamBindingRefusesOtherDestinationsOverHttp2() throws Exception {
        proxy = withUpstreams().start();
        try (PolicyLines lines = new PolicyLines(false)) {
            assertEquals(200, h2("alice", "127.0.0.1:" + port));
            assertEquals(403, h2("alice", "127.0.0.1:" + otherPort));
            assertEquals(403, h2("carol", "127.0.0.1:" + port));
            assertEquals(200, h2("dave", "127.0.0.1:" + otherPort));
            assertEquals(403, h2("dave", "127.0.0.1:" + port));
            // one connection, several credentials: each stream is judged as its own
            try (H2TestClient c = H2TestClient.cleartext(proxy.getListenAddress(), "127.0.0.1:" + port).handshake()) {
                c.get(1, "/", "proxy-authorization", basic("alice"));
                c.get(3, "/", "proxy-authorization", basic("carol"));
                c.get(5, "/", "proxy-authorization", basic("erin"));
                assertEquals(200, c.response(1).status());
                assertEquals(403, c.response(3).status());
                assertEquals(200, c.response(5).status());
            }
            assertEquals(4, lines.all().size(), lines.all().toString());
            assertEquals(4, lines.with("decision=denied", "reason=credential_upstream").size());
        }
        assertEquals(4, stat("destination.denied.credential_upstream"));
    }

    @Test
    void aBindingHoldsInsideAnInterceptedSessionToo() throws Exception {
        org.microproxy.tls.CertificateAuthority ca = org.microproxy.tls.CertificateAuthority.generate("Binding Session CA");
        proxy = permissive(credentials("alice:pw upstream=127.0.0.1/32 ports=" + port, "erin:pw"))
                .withManInTheMiddle(new org.microproxy.tls.CertificateAuthorityMitmManager(ca, ca.clientContext()))
                .withFiltersSource((request, ctx) -> new HttpFiltersAdapter(request, ctx) {
                    @Override
                    public org.microproxy.http.HttpResponse clientToProxyRequest(org.microproxy.http.HttpObject o) {
                        // An operator's filter pointing a request of the session somewhere else: judged as any destination is.
                        if (o instanceof org.microproxy.http.HttpRequest r && r.uri().endsWith("/elsewhere")) {
                            r.setUri("http://127.0.0.1:" + otherPort + "/");
                        }
                        return null;
                    }
                }).start();
        for (String user : List.of("alice", "erin")) {
            try (Socket s = RawProxyClient.open(proxy.getListenAddress())) {
                assertEquals(200, RawProxyClient.connect(s, "127.0.0.1:" + port, "Proxy-Authorization: " + basic(user)).status());
                assertEquals(200, RawProxyClient.exchange(s, "GET /here HTTP/1.1\r\nHost: 127.0.0.1:" + port + "\r\n\r\n").status());
                int moved = RawProxyClient.exchange(s, "GET /elsewhere HTTP/1.1\r\nHost: 127.0.0.1:" + port + "\r\n\r\n").status();
                assertEquals(user.equals("alice") ? 403 : 200, moved, user);
            }
        }
        assertEquals(1, stat("destination.denied.credential_upstream"));
    }

    @Test
    void hostsAndSuffixesAreMatchedByName() throws Exception {
        proxy = permissive(credentials("frank:pw upstream=*.example.test", "gina:pw upstream=*.other.test,api.exact.test"))
                .withServerResolver((host, p) -> new InetSocketAddress(InetAddress.getLoopbackAddress(), p)).start();
        assertEquals(200, forward("frank", "http://api.example.test:" + port + "/"));
        assertEquals(200, forward("frank", "http://A.B.Example.TEST.:" + port + "/"), "case, depth and a trailing dot");
        assertEquals(403, forward("frank", "http://example.test:" + port + "/"), "the suffix itself is not under it");
        assertEquals(403, forward("frank", "http://api.example.test.evil.test:" + port + "/"));
        assertEquals(403, forward("frank", "http://evilexample.test:" + port + "/"));
        assertEquals(403, forward("gina", "http://api.example.test:" + port + "/"));
        assertEquals(200, forward("gina", "http://api.exact.test:" + port + "/"));
        assertEquals(200, forward("gina", "http://x.other.test:" + port + "/"));
        // a user name in the authority does not change the host that is judged
        assertEquals(403, forward("frank", "http://api.example.test@evil.test:" + port + "/"));
    }

    @Test
    void aChainedProxyIsTheOperatorsRouteAndNotTheClientsDestination() throws Exception {
        // The chained proxy resolves every name itself, to the origin; this proxy cannot look any name up.
        HttpProxyServer upstream = TestBootstrap.bootstrap().withPort(0)
                .withServerResolver((host, p) -> new InetSocketAddress(InetAddress.getLoopbackAddress(), p)).start();
        try {
            proxy = permissive(credentials("alice:pw upstream=127.0.0.1/32 ports=" + port, "hank:pw upstream=203.0.113.0/24",
                    "gina:pw upstream=*.example.test"))
                    .withServerResolver((host, p) -> {
                        throw new UnknownHostException(host);
                    })
                    .withChainProxyManager(ChainTestSupport.always(ChainTestSupport.http(upstream.getListenAddress())))
                    .start();
            // The hop to the chained proxy is not a destination of the credential's: its address is outside every list here.
            assertEquals(200, forward("alice", "http://127.0.0.1:" + port + "/"));
            assertEquals(403, forward("alice", "http://127.0.0.1:" + otherPort + "/"));
            assertEquals(200, forward("gina", "http://api.example.test:" + port + "/"));
            assertEquals(403, forward("gina", "http://api.other.test:" + port + "/"));
            // A name to be judged by an address that this proxy cannot see: refused, not let through unjudged.
            assertEquals(502, forward("hank", "http://api.example.test:" + port + "/"));
            assertEquals(3, stat("destination.denied.credential_upstream"));
        } finally {
            upstream.abort();
        }
    }

    @Test
    void aNameJudgedByItsAddressIsAnsweredAsOneThatDidNotResolve() throws Exception {
        proxy = permissive(credentials("hank:pw upstream=203.0.113.0/24"))
                .withServerResolver((host, p) -> {
                    if (host.equals("unknown.example.test")) throw new UnknownHostException(host);
                    return new InetSocketAddress(InetAddress.getLoopbackAddress(), p);
                }).start();
        String refusedByTheBinding = forwardRaw("hank", "http://api.example.test:" + port + "/");
        String unknown = forwardRaw("hank", "http://unknown.example.test:" + port + "/");
        assertEquals(502, status(refusedByTheBinding));
        assertEquals(502, status(unknown));
        // the answer says nothing of which it was
        assertEquals(unknown.substring(unknown.indexOf("\r\n\r\n")), refusedByTheBinding.substring(refusedByTheBinding.indexOf("\r\n\r\n")));
        assertEquals(1, stat("destination.denied.credential_upstream"));
    }

    // --- narrowing, never widening -------------------------------------------------------------

    @Test
    void aBindingCannotOpenWhatThePolicyDenies() throws Exception {
        // The policy of the proxy as it is by default; the credential lists loopback and the private ranges.
        proxy = MicroProxy.bootstrap().withPort(0).withMetrics(true)
                .withProxyAuthenticator(credentials("ivy:pw upstream=127.0.0.0/8,10.0.0.0/8,localhost,169.254.0.0/16 ports=" + port + ",80",
                        "jo:pw upstream=203.0.113.0/24"))
                .start();
        try (PolicyLines lines = new PolicyLines(false)) {
            assertEquals(403, forward("ivy", "http://127.0.0.1:" + port + "/"));
            assertEquals(403, forward("ivy", "http://10.0.0.5:80/"));
            assertEquals(403, forward("ivy", "http://169.254.169.254:80/latest/meta-data/"));
            assertEquals(403, forward("ivy", "http://localhost:" + port + "/"));
            // each was the policy's refusal, not the binding's
            assertEquals(List.of("loopback", "private_network", "link_local", "reserved_name"),
                    lines.all().stream().map(l -> PolicyLines.fields(l).get("reason")).toList());
            assertTrue(lines.all().stream().allMatch(l -> PolicyLines.fields(l).get("user").equals("ivy")));
            // a destination that both refuse is the policy's refusal
            lines.clear();
            assertEquals(403, forward("jo", "http://127.0.0.1:" + port + "/"));
            assertEquals(1, lines.with("reason=loopback", "user=jo").size(), lines.all().toString());
            assertEquals(1, lines.all().size());
        }
        assertEquals(0, stat("destination.denied.credential_upstream"));
        assertEquals(2, stat("destination.denied.loopback"));
        assertEquals(1, stat("destination.denied.private_network"));
    }

    @Test
    void aBindingCannotOpenAnAddressANameResolvedToEither() throws Exception {
        // A name that resolves to loopback (as a rebinding one does): the policy denies the address at the connect, and a
        // credential that lists the name, or the block the address is in, does not open it.
        proxy = MicroProxy.bootstrap().withPort(0).withMetrics(true)
                .withServerResolver((host, p) -> new InetSocketAddress(InetAddress.getLoopbackAddress(), p))
                .withProxyAuthenticator(credentials("kay:pw upstream=api.example.test", "lee:pw upstream=127.0.0.0/8", "max:pw"))
                .start();
        String url = "http://api.example.test:" + port + "/";
        assertEquals(502, forward("max", url), "the policy alone: answered as a name that did not resolve");
        assertEquals(502, forward("kay", url));
        assertEquals(502, forward("lee", url));
        assertEquals(3, stat("destination.denied.loopback"));
        assertEquals(0, stat("destination.denied.credential_upstream"));
    }

    @Test
    void aBindingNarrowsWhatAnOperatorAllowanceOpened() throws Exception {
        proxy = MicroProxy.bootstrap().withPort(0).withMetrics(true)
                .withDestinationPolicy(DestinationPolicy.builder().allow("127.0.0.1/32").connectIpLiterals(true).connectAnyPort(true).build())
                .withProxyAuthenticator(credentials("jack:pw upstream=203.0.113.0/24", "kim:pw", "lou:pw upstream=127.0.0.1/32"))
                .start();
        String url = "http://127.0.0.1:" + port + "/";
        assertEquals(403, forward("jack", url));
        assertEquals(200, forward("kim", url));
        assertEquals(200, forward("lou", url));
        assertEquals(403, connect("jack", "127.0.0.1:" + port)[0]);
        assertEquals(2, stat("destination.denied.credential_upstream"));
        assertEquals(0, stat("destination.denied.loopback"));
    }

    @Test
    void aRequestWithoutCredentialsIsAskedForThemWhateverIsBound() throws Exception {
        proxy = permissive(credentials("alice:pw source=10.0.0.0/8")).start();
        String raw = TestSupport.rawExchange(proxy.getListenAddress(),
                "GET http://127.0.0.1:" + port + "/ HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
        assertEquals(407, status(raw));
        assertEquals(0, stat("destination.denied.credential_source"));
    }

    // --- counters ----------------------------------------------------------------------------

    @Test
    void eachConfiguredCredentialCountsItsRequestsAndBytes() throws Exception {
        proxy = permissive(credentials("alice:pw", "bob:pw", "carol:pw source=10.0.0.0/8")).start();
        String url = "http://127.0.0.1:" + port + "/";
        for (int i = 0; i < 3; i++) assertEquals(200, forward("alice", url));
        assertEquals(200, forward("bob", url));
        assertEquals(403, forward("carol", url));
        TestSupport.eventually("the counters", () -> stat("credential.alice.rq_total") == 3 && stat("credential.bob.rq_total") == 1
                && stat("credential.carol.rq_total") == 1);
        assertTrue(stat("credential.alice.tx_bytes") > 3 * 50, "bytes sent to alice: " + stat("credential.alice.tx_bytes"));
        assertTrue(stat("credential.alice.rx_bytes") >= 0);
        assertEquals(1, stat("credential.carol.rq_denied"));
        assertEquals(0, stat("credential.alice.rq_denied"));
        assertEquals(0, stat("credential.other.rq_total"));
        // refused for want of credentials: no credential's
        assertEquals(407, status(TestSupport.rawExchange(proxy.getListenAddress(),
                "GET " + url + " HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")));
        assertEquals(0, stat("credential.other.rq_total"));
        assertEquals(1, stat("auth.failures.missing"));
    }

    @Test
    void thePerCredentialSeriesAreBoundedByTheConfigurationNotByTheClients() throws Exception {
        // An authenticator that accepts any user it is asked about, and is configured with one of them.
        ProxyAuthenticator anyone = new ProxyAuthenticator() {
            @Override
            public boolean authenticate(String userName, String password) {
                return true;
            }

            @Override
            public Map<String, CredentialBinding> credentials() {
                return Map.of("alice", CredentialBinding.NONE);
            }
        };
        proxy = TestBootstrap.bootstrap().withPort(0).withMetrics(true).withProxyAuthenticator(anyone).start();
        String url = "http://127.0.0.1:" + port + "/";
        for (int i = 0; i < 40; i++) assertEquals(200, forward("stranger" + i, url));
        assertEquals(200, forward("alice", url));
        TestSupport.eventually("counted", () -> stat("credential.other.rq_total") == 40 && stat("credential.alice.rq_total") == 1);
        assertEquals(Set.of("credential.alice.", "credential.other."), seriesPrefixes(proxy.getStats()));
        assertEquals(List.of("alice", "other"), tagValues(proxy.getStats()));
    }

    @Test
    void aLimitOnSeriesSendsTheRestToOther() throws Exception {
        StatsRegistry registry = StatsRegistry.builder().prefix("envoy").maxClusters(3).build();
        List<String> lines = new ArrayList<>();
        for (int i = 0; i < 8; i++) lines.add("user" + i + ":pw");
        proxy = permissive(credentials(lines.toArray(String[]::new))).withStats(registry).start();
        String url = "http://127.0.0.1:" + port + "/";
        for (int i = 0; i < 8; i++) assertEquals(200, forward("user" + i, url));
        TestSupport.eventually("counted", () -> stat("credential.other.rq_total") == 5);
        assertEquals(3, seriesPrefixes(registry).stream().filter(p -> !p.equals("credential.other.")).count(), seriesPrefixes(registry).toString());
        assertEquals(3, stat("credential.user0.rq_total") + stat("credential.user1.rq_total") + stat("credential.user2.rq_total"));
    }

    @Test
    void namesThatSanitizeAlikeNeverShareASeries() throws Exception {
        ProxyAuthenticator two = new ProxyAuthenticator() {
            @Override
            public boolean authenticate(String userName, String password) {
                return true;
            }

            @Override
            public Map<String, CredentialBinding> credentials() {
                return Map.of("a.b", CredentialBinding.NONE, "a_b", CredentialBinding.NONE, "other", CredentialBinding.NONE);
            }
        };
        proxy = TestBootstrap.bootstrap().withPort(0).withMetrics(true).withProxyAuthenticator(two).start();
        String url = "http://127.0.0.1:" + port + "/";
        assertEquals(200, forward("a.b", url));
        assertEquals(200, forward("a_b", url));
        assertEquals(200, forward("other", url));
        TestSupport.eventually("counted", () -> stat("credential.other.rq_total") + stat("credential.a_b.rq_total") == 3);
        // one of the pair has the series, the other (and the credential called other) are counted in other
        assertEquals(3, stat("credential.other.rq_total") + stat("credential.a_b.rq_total"));
        assertTrue(stat("credential.a_b.rq_total") == 1 || stat("credential.a_b.rq_total") == 2, "" + stat("credential.a_b.rq_total"));
        assertTrue(seriesPrefixes(proxy.getStats()).size() <= 2, seriesPrefixes(proxy.getStats()).toString());
    }

    @Test
    void theSeriesAreLabelledByCredentialInTheExports() throws Exception {
        proxy = permissive(credentials("alice:pw")).start();
        assertEquals(200, forward("alice", "http://127.0.0.1:" + port + "/"));
        TestSupport.eventually("counted", () -> stat("credential.alice.rq_total") == 1);
        String scrape = org.microproxy.stats.StatsFormatter.prometheus(proxy.getStats());
        assertTrue(scrape.contains("envoy_credential_rq_total{microproxy_credential=\"alice\"} 1"), scrape);
        assertTrue(scrape.contains("envoy_credential_rq_total{microproxy_credential=\"other\"} 0"), scrape);
        assertTrue(scrape.contains("envoy_credential_tx_bytes{microproxy_credential=\"alice\"}"), scrape);
    }

    private static Set<String> seriesPrefixes(StatsRegistry registry) {
        Set<String> prefixes = new TreeSet<>();
        for (Metric m : registry.metrics()) {
            if (m.name().startsWith("credential.")) prefixes.add(m.name().substring(0, m.name().indexOf('.', 11) + 1));
        }
        return prefixes;
    }

    private static List<String> tagValues(StatsRegistry registry) {
        Set<String> values = new TreeSet<>();
        for (Metric m : registry.metrics()) {
            if (m.name().startsWith("credential.")) m.tags().forEach(t -> values.add(t.value()));
        }
        return List.copyOf(values);
    }

    private static void assertArrayEquals(int[] expected, int[] actual) {
        org.junit.jupiter.api.Assertions.assertArrayEquals(expected, actual, java.util.Arrays.toString(actual));
    }
}

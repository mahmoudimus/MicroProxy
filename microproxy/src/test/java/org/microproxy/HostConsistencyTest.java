package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.sun.net.httpserver.HttpServer;
import com.sun.net.httpserver.HttpsServer;
import io.github.mahmoudimus.http2.HeaderField;
import java.io.IOException;
import java.net.Socket;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import javax.net.ssl.SSLSocket;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.microproxy.tls.CertificateAuthority;
import org.microproxy.tls.CertificateAuthorityMitmManager;

/**
 * The upstream comes from the route, never from the client's {@code Host}, {@code :authority} or
 * SNI. In an intercepted session (a {@code CONNECT}, or TLS routed by its SNI) a request that names
 * another origin than the session's server is answered {@code 421 Misdirected Request} (RFC 9110
 * section 15.5.20), counted in {@code host.mismatch.<where>}, and never reaches a server; an
 * HTTP/2 or HTTP/3 {@code Host} that differs from {@code :authority} is refused as malformed by
 * the codecs.
 */
class HostConsistencyTest {

    static CertificateAuthority originCa;
    static CertificateAuthority proxyCa;

    private HttpsServer origin;
    private HttpServer plain;
    private HttpProxyServer proxy;
    /** {@code METHOD uri Host} of every request the origins got. */
    private final List<String> received = new CopyOnWriteArrayList<>();
    private final List<AutoCloseable> closeables = new ArrayList<>();
    private int port;

    @BeforeAll
    static void authorities() {
        originCa = CertificateAuthority.generate("Host Consistency Origin CA");
        proxyCa = CertificateAuthority.generate("Host Consistency Proxy CA");
    }

    @BeforeEach
    void startOrigins() {
        origin = TestSupport.httpsOrigin(originCa.serverContext("localhost", "127.0.0.1"), exchange -> {
            received.add(exchange.getRequestMethod() + " " + exchange.getRequestURI() + " "
                    + exchange.getRequestHeaders().getFirst("Host"));
            TestSupport.echo().handle(exchange);
        });
        plain = TestSupport.origin(exchange -> {
            received.add(exchange.getRequestMethod() + " " + exchange.getRequestURI() + " "
                    + exchange.getRequestHeaders().getFirst("Host"));
            TestSupport.echo().handle(exchange);
        });
        port = origin.getAddress().getPort();
    }

    @AfterEach
    void tearDown() throws Exception {
        if (proxy != null) proxy.abort();
        origin.stop(0);
        plain.stop(0);
        for (AutoCloseable c : closeables) c.close();
    }

    private HttpProxyServerBootstrap intercepting() {
        return TestBootstrap.bootstrap().withPort(0).withMetrics(true)
                .withManInTheMiddle(new CertificateAuthorityMitmManager(proxyCa, originCa.clientContext()));
    }

    private long stat(String name) {
        return MetricsAssertions.value(proxy.getStats(), name);
    }

    private static String get(String host, String path) {
        return "GET " + path + " HTTP/1.1\r\nHost: " + host + "\r\n\r\n";
    }

    // --- an intercepted CONNECT session ---------------------------------------------------------

    @Test
    void aRequestForAnotherOriginInAnInterceptedHttp1SessionIsMisdirected() throws Exception {
        proxy = intercepting().start();
        try (SSLSocket tls = TlsHellos.throughConnect(proxy, "localhost:" + port, "localhost", proxyCa.clientContext(),
                "http/1.1")) {
            assertEquals(200, RawProxyClient.exchange(tls, get("localhost:" + port, "/one")).status());
            RawProxyClient.Response other = RawProxyClient.exchange(tls, get("other.example", "/two"));
            assertEquals(421, other.status());
            assertTrue(!other.body().contains("other.example"), "the answer does not echo the name: " + other.body());
            // The 421 leaves the connection usable (RFC 9110 section 15.5.20): the client retries elsewhere.
            assertEquals(200, RawProxyClient.exchange(tls, get("localhost:" + port, "/three")).status());
            // The same origin in another spelling is still the origin.
            assertEquals(200, RawProxyClient.exchange(tls, get("LOCALHOST.:" + port, "/four")).status());
            // Another port, or the address instead of the name, is another origin.
            assertEquals(421, RawProxyClient.exchange(tls, get("localhost:" + (port + 1), "/five")).status());
            assertEquals(421, RawProxyClient.exchange(tls, get("127.0.0.1:" + port, "/six")).status());
            assertEquals(421, RawProxyClient.exchange(tls, get("localhost:" + port + "@evil.example", "/seven")).status());
            assertEquals(200, RawProxyClient.exchange(tls, get("localhost:" + port, "/eight")).status());
        }
        assertEquals(List.of("GET /one localhost:" + port, "GET /three localhost:" + port,
                "GET /four LOCALHOST.:" + port, "GET /eight localhost:" + port), received,
                "only the requests for the session's server reached it");
        assertEquals(4, stat("host.mismatch.mitm"));
        assertEquals(4, stat("host.mismatch"));
    }

    @Test
    void aMismatchIsOneDecisionLineWithTheTwoAuthorities() throws Exception {
        proxy = intercepting().start();
        try (PolicyLines lines = new PolicyLines(false);
                SSLSocket tls = TlsHellos.throughConnect(proxy, "localhost:" + port, "localhost", proxyCa.clientContext(),
                        "http/1.1")) {
            assertEquals(421, RawProxyClient.exchange(tls, get("other.example", "/x")).status());
            assertEquals(1, lines.all().size(), lines.all().toString());
            java.util.Map<String, String> f = PolicyLines.fields(lines.all().getFirst());
            assertEquals("denied", f.get("decision"));
            assertEquals("host", f.get("kind"));
            assertEquals("mitm", f.get("reason"));
            assertEquals("other.example", f.get("host"));
            assertEquals("localhost:" + port, f.get("reaches"));
            assertEquals("421", f.get("action"));
            assertTrue(f.get("client").startsWith("127.0.0.1:"), lines.all().toString());
        }
        assertEquals(1, stat("host.mismatch.mitm"));
    }

    @Test
    void theMisdirectedRequestIsRecordedAs421() throws Exception {
        RecordedFlows flows = new RecordedFlows();
        proxy = intercepting().plusActivityTracker(flows).start();
        try (SSLSocket tls = TlsHellos.throughConnect(proxy, "localhost:" + port, "localhost", proxyCa.clientContext(),
                "http/1.1")) {
            assertEquals(421, RawProxyClient.exchange(tls, get("other.example", "/x")).status());
        }
        FlowRecord r = flows.await("the 421's record", f -> f.responseCode() == 421);
        assertEquals("misdirected_request", r.responseCodeDetails());
    }

    @Test
    void aSessionToAnIpAddressServesTheNameItsSniGave() throws Exception {
        proxy = intercepting().start();
        try (SSLSocket tls = TlsHellos.throughConnect(proxy, "127.0.0.1:" + port, "localhost", proxyCa.clientContext(),
                "http/1.1")) {
            assertEquals(200, RawProxyClient.exchange(tls, get("localhost:" + port, "/name")).status());
            assertEquals(200, RawProxyClient.exchange(tls, get("127.0.0.1:" + port, "/address")).status());
            assertEquals(421, RawProxyClient.exchange(tls, get("other.example:" + port, "/other")).status());
        }
        assertEquals(1, stat("host.mismatch.mitm"));
    }

    @Test
    void aSessionToAnIpAddressWithoutAnSniServesAnyHost() throws Exception {
        // A client that resolved the name itself (SOCKS5 without remote DNS, a CONNECT to an
        // address) sends the name as the Host. The address was judged; the Host is a virtual host on it.
        proxy = intercepting().start();
        try (SSLSocket tls = TlsHellos.throughConnect(proxy, "127.0.0.1:" + port, null, proxyCa.clientContext(),
                "http/1.1")) {
            assertEquals(200, RawProxyClient.exchange(tls, get("localhost:" + port, "/name")).status());
        }
        assertEquals(List.of("GET /name localhost:" + port), received);
        assertEquals(0, stat("host.mismatch"));
    }

    @Test
    void aPlainHttpSessionIsJudgedLikeATlsOne() throws Exception {
        int plainPort = plain.getAddress().getPort();
        proxy = intercepting().start();
        // To a name: a Host for another origin is refused, the same origin (the port left out) is served.
        try (Socket s = new Socket(proxy.getListenAddress().getAddress(), proxy.getListenAddress().getPort())) {
            s.setSoTimeout(20_000);
            assertEquals(200, RawProxyClient.connect(s, "localhost:" + plainPort).status());
            assertEquals(200, RawProxyClient.exchange(s, get("localhost", "/same")).status());
            assertEquals(421, RawProxyClient.exchange(s, get("other.example", "/other")).status());
            assertEquals(421, RawProxyClient.exchange(s, get("localhost:" + (plainPort + 1), "/port")).status());
        }
        // To an address: the client resolved the name itself, any Host is a virtual host on it.
        try (Socket s = new Socket(proxy.getListenAddress().getAddress(), proxy.getListenAddress().getPort())) {
            s.setSoTimeout(20_000);
            assertEquals(200, RawProxyClient.connect(s, "127.0.0.1:" + plainPort).status());
            assertEquals(200, RawProxyClient.exchange(s, get("other.example", "/virtual")).status());
        }
        assertEquals(List.of("GET /same localhost", "GET /virtual other.example"), received);
        assertEquals(2, stat("host.mismatch.mitm"));
    }

    @Test
    void aFilterMayStillSendARequestElsewhereOnPurpose() throws Exception {
        // The check judges what the client sent, before the filters: map_remote and scripts that
        // assign req.uri are the operator's own choice (MitmRedirectTest).
        HttpFiltersBuilder.Built filters = HttpFilters.builder().onRequest(req -> {
            if (req.uri().startsWith("/elsewhere/")) {
                req.setUri("http://127.0.0.1:" + plain.getAddress().getPort() + "/moved");
            }
            return null;
        }).build();
        proxy = intercepting().withFiltersSource(filters).start();
        try (SSLSocket tls = TlsHellos.throughConnect(proxy, "localhost:" + port, "localhost", proxyCa.clientContext(),
                "http/1.1")) {
            assertEquals(200, RawProxyClient.exchange(tls, get("localhost:" + port, "/elsewhere/x")).status());
        }
        assertEquals(List.of("GET /moved 127.0.0.1:" + plain.getAddress().getPort()), received);
        assertEquals(0, stat("host.mismatch"));
    }

    // --- HTTP/2 inside the session --------------------------------------------------------------

    private H2TestClient h2() throws IOException {
        return H2TestClient.connect(proxy.getListenAddress(), "localhost:" + port, proxyCa.clientContext());
    }

    @Test
    void anHttp2StreamForAnotherAuthorityIsMisdirectedAndOneWithAnotherHostIsMalformed() throws Exception {
        proxy = intercepting().withHttp2(true).start();
        String target = "localhost:" + port;
        try (H2TestClient h2 = h2().handshake()) {
            // :authority names another origin: 421, and the stream never reaches the server.
            List<HeaderField> fields = new ArrayList<>(h2.request("GET", "/a"));
            fields.set(2, new HeaderField(":authority", "other.example:" + port));
            h2.headers(1, fields, true);
            assertEquals(421, h2.response(1).status());
            // :authority names the session's server, a Host header another origin: malformed
            // (RFC 9113 section 8.3.1), so the two never name two targets for two hops.
            h2.headers(3, h2.request("GET", "/b", "host", "other.example"), true);
            assertEquals(io.github.mahmoudimus.http2.ErrorCode.PROTOCOL_ERROR, h2.response(3).reset());
            // No :authority at all, only a Host naming another origin: 421 as well.
            List<HeaderField> bare = new ArrayList<>(h2.request("GET", "/c", "host", "other.example"));
            bare.remove(2);
            h2.headers(5, bare, true);
            assertEquals(421, h2.response(5).status());
            // ... and one naming the session's server is served.
            List<HeaderField> bareOk = new ArrayList<>(h2.request("GET", "/d", "host", target));
            bareOk.remove(2);
            h2.headers(7, bareOk, true);
            assertEquals(200, h2.response(7).status());
        }
        assertEquals(List.of("GET /d " + target), received);
        assertEquals(2, stat("host.mismatch.mitm"), "the :authority and the Host that were refused");
    }

    /** A password in the Host, where HTTP/2 has no rule against it, does not get into the log. */
    @Test
    void theLineOfAMisdirectedHttp2StreamHasNoUserInformation() throws Exception {
        proxy = intercepting().withHttp2(true).start();
        try (LogLines log = new LogLines("org.microproxy.impl.Http2Connection"); H2TestClient h2 = h2().handshake()) {
            List<HeaderField> fields = new ArrayList<>(h2.request("GET", "/a", "host", "alice:s3cret@other.example"));
            fields.remove(2);
            h2.headers(1, fields, true);
            assertEquals(421, h2.response(1).status());
            assertEquals("421 for other.example: this connection reaches localhost:" + port, log.await("421 for"));
        }
    }

    @Test
    void anHttp2MismatchLineHasTheClientAndTheCredentialLikeAnyOther() throws Exception {
        proxy = intercepting().withHttp2(true).withProxyAuthenticator(
                org.microproxy.extras.BasicCredentials.parse("t", List.of("alice:pw"))).start();
        String auth = "Proxy-Authorization: Basic " + java.util.Base64.getEncoder().encodeToString("alice:pw".getBytes());
        try (PolicyLines lines = new PolicyLines(false);
                H2TestClient h2 = H2TestClient.connect(proxy.getListenAddress(), "localhost:" + port, proxyCa.clientContext(), auth).handshake()) {
            List<HeaderField> fields = new ArrayList<>(h2.request("GET", "/a"));
            fields.set(2, new HeaderField(":authority", "other.example:" + port));
            h2.headers(1, fields, true);
            assertEquals(421, h2.response(1).status());
            assertEquals(1, lines.all().size(), lines.all().toString());
            java.util.Map<String, String> f = PolicyLines.fields(lines.all().getFirst());
            assertEquals("host", f.get("kind"));
            assertEquals("alice", f.get("user"));
            assertTrue(f.get("client").startsWith("127.0.0.1:"), f.toString());
        }
    }

    // --- transparent TLS ------------------------------------------------------------------------

    @Test
    void transparentTlsRoutedBySniServesOnlyThatHost() throws Exception {
        proxy = intercepting().withTransparent(true).withTransparentTlsPort(port).start();
        try (SSLSocket tls = TlsHellos.startTls(new Socket(proxy.getListenAddress().getAddress(),
                proxy.getListenAddress().getPort()), "localhost", proxyCa.clientContext(), "http/1.1")) {
            // (The port the client was going to is not the proxy's to know: the host counts.)
            assertEquals(200, RawProxyClient.exchange(tls, get("localhost", "/sni")).status());
            assertEquals(200, RawProxyClient.exchange(tls, get("localhost:8443", "/sni-port")).status());
            assertEquals(421, RawProxyClient.exchange(tls, get("other.example", "/other")).status());
            assertEquals(421, RawProxyClient.exchange(tls, get("127.0.0.1", "/address")).status());
        }
        assertEquals(List.of("GET /sni localhost", "GET /sni-port localhost:8443"), received);
        assertEquals(2, stat("host.mismatch.transparent_tls"));
        assertEquals(0, stat("host.mismatch.mitm"));
    }

    // --- a forward proxy: the absolute URI is the target ----------------------------------------

    @Test
    void aForwardProxyRequestGoesWhereItsUriSaysWhateverItsHost() throws Exception {
        proxy = TestBootstrap.bootstrap().withPort(0).withMetrics(true).withHttp2Cleartext(true).start();
        int plainPort = plain.getAddress().getPort();
        String authority = "127.0.0.1:" + plainPort;
        // HTTP/1.1: the Host is replaced by the URI's authority (RFC 9112 section 3.2.2).
        String answer = TestSupport.rawExchange(proxy.getListenAddress(), "GET http://" + authority
                + "/h1 HTTP/1.1\r\nHost: other.example\r\nConnection: close\r\n\r\n");
        assertTrue(answer.startsWith("HTTP/1.1 200"), answer);
        // HTTP/2: :authority is the target; a Host that differs is malformed.
        try (H2TestClient h2 = H2TestClient.cleartext(proxy.getListenAddress(), authority).handshake()) {
            h2.headers(1, h2.request("GET", "/h2", "host", "other.example"), true);
            assertEquals(io.github.mahmoudimus.http2.ErrorCode.PROTOCOL_ERROR, h2.response(1).reset());
            h2.get(3, "/h2b");
            assertEquals(200, h2.response(3).status());
        }
        assertEquals(List.of("GET /h1 " + authority, "GET /h2b " + authority), received);
    }

    // --- a reverse proxy: the upstream is the route's ---------------------------------------------

    @Test
    void aReverseProxyServesEveryRequestOnAConnectionFromItsOwnUpstream() throws Exception {
        int plainPort = plain.getAddress().getPort();
        String upstream = "127.0.0.1:" + plainPort;
        proxy = TestBootstrap.bootstrap().withPort(0).withHttp2Cleartext(true).withReverseProxy("http://" + upstream).start();
        try (Socket s = new Socket(proxy.getListenAddress().getAddress(), proxy.getListenAddress().getPort())) {
            s.setSoTimeout(20_000);
            // What the client names (a Host, an absolute URI) decides neither the upstream nor, by default, the Host it sees.
            assertEquals(200, RawProxyClient.exchange(s, get("a.example", "/one")).status());
            assertEquals(200, RawProxyClient.exchange(s, get("b.example", "/two")).status());
            assertEquals(200, RawProxyClient.exchange(s, "GET http://c.example/three HTTP/1.1\r\nHost: d.example\r\n\r\n").status());
        }
        try (H2TestClient h2 = H2TestClient.cleartext(proxy.getListenAddress(), "e.example").handshake()) {
            h2.get(1, "/four");
            assertEquals(200, h2.response(1).status());
        }
        assertEquals(List.of("GET /one " + upstream, "GET /two " + upstream, "GET /three " + upstream,
                "GET /four " + upstream), received);
    }

    @Test
    void keepingTheClientsHostChangesWhatTheUpstreamSeesNotWhichUpstreamIt() throws Exception {
        int plainPort = plain.getAddress().getPort();
        proxy = TestBootstrap.bootstrap().withPort(0).withKeepHostHeader(true)
                .withReverseProxy("http://127.0.0.1:" + plainPort).start();
        try (Socket s = new Socket(proxy.getListenAddress().getAddress(), proxy.getListenAddress().getPort())) {
            s.setSoTimeout(20_000);
            assertEquals(200, RawProxyClient.exchange(s, get("a.example", "/one")).status());
            assertEquals(200, RawProxyClient.exchange(s, get("b.example", "/two")).status());
        }
        assertEquals(List.of("GET /one a.example", "GET /two b.example"), received);
    }

    @Test
    void aReverseProxysTlsToItsUpstreamIsSetUpAsTheUpstreamNotAsTheClientsHost() throws Exception {
        // The server name and the certificate check are the upstream's, even where the client's Host
        // is kept: a Host that no certificate covers still reaches the upstream, which presents its own.
        proxy = intercepting().withKeepHostHeader(true).withReverseProxy("https://localhost:" + port).start();
        try (Socket s = new Socket(proxy.getListenAddress().getAddress(), proxy.getListenAddress().getPort())) {
            s.setSoTimeout(20_000);
            assertEquals(200, RawProxyClient.exchange(s, get("other.example", "/tls")).status());
        }
        assertEquals(List.of("GET /tls other.example"), received);
    }

    // --- transparent HTTP: the Host is the destination, per request ---------------------------------

    @Test
    void transparentHttpChoosesTheServerByEachRequestsHostNotByTheConnection() throws Exception {
        // Java cannot read a redirected connection's original destination, so the Host names the
        // server (the destination policy judges its address, as for any destination). The choice
        // is made per request: a connection that has been to one server is not stuck to it.
        List<String> second = new CopyOnWriteArrayList<>();
        HttpServer other = TestSupport.origin(exchange -> {
            second.add(exchange.getRequestMethod() + " " + exchange.getRequestURI());
            TestSupport.echo().handle(exchange);
        });
        closeables.add(() -> other.stop(0));
        proxy = TestBootstrap.bootstrap().withPort(0).withTransparent(true).withAllowRequestToOriginServer(true).start();
        String first = "127.0.0.1:" + plain.getAddress().getPort();
        String elsewhere = "127.0.0.1:" + other.getAddress().getPort();
        try (Socket s = new Socket(proxy.getListenAddress().getAddress(), proxy.getListenAddress().getPort())) {
            s.setSoTimeout(20_000);
            for (String[] step : new String[][] {{first, "/a"}, {elsewhere, "/b"}, {first, "/c"}, {elsewhere, "/d"}}) {
                assertEquals(200, RawProxyClient.exchange(s, get(step[0], step[1])).status());
            }
        }
        assertEquals(List.of("GET /a " + first, "GET /c " + first), received);
        assertEquals(List.of("GET /b", "GET /d"), second);
    }
}

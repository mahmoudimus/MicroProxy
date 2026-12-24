package org.microproxy.starlark;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.sun.net.httpserver.HttpServer;
import com.sun.net.httpserver.HttpsServer;
import io.github.mahmoudimus.http3.HeaderField;
import io.github.mahmoudimus.quic.QuicClient;
import io.github.mahmoudimus.quic.QuicConnection;
import io.github.mahmoudimus.quic.QuicStream;
import io.github.mahmoudimus.quic.connection.ClientConfig;
import io.github.mahmoudimus.quic.tls.TlsConfig;
import java.io.OutputStream;
import java.lang.reflect.Proxy;
import java.net.DatagramSocket;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.UnknownHostException;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;
import java.util.logging.Handler;
import java.util.logging.LogRecord;
import java.util.logging.Logger;
import javax.net.ssl.SSLSocket;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.microproxy.H3TestClient;
import org.microproxy.HttpFiltersChain;
import org.microproxy.HttpProxyServer;
import org.microproxy.HttpProxyServerBootstrap;
import org.microproxy.ProxyFailure;
import org.microproxy.QuicEchoOrigin;
import org.microproxy.ReverseRoutes;
import org.microproxy.TestBootstrap;
import org.microproxy.TestSupport;
import org.microproxy.TlsHellos;
import org.microproxy.UpstreamCluster;
import org.microproxy.frames.FrameContext;
import org.microproxy.http.DefaultHttpRequest;
import org.microproxy.http.HttpMethod;
import org.microproxy.http.HttpRequest;
import org.microproxy.http.HttpVersion;
import org.microproxy.quic.QuicContext;
import org.microproxy.tcp.TcpContext;
import org.microproxy.thirdparty.starlark.eval.Structure;
import org.microproxy.tls.CertificateAuthority;
import org.microproxy.tls.CertificateAuthorityMitmManager;
import org.microproxy.tls.SelfSignedSslContextSource;
import org.microproxy.udp.UdpContext;

/**
 * The host names scripts are given: in lower case and without a final dot, which names the same
 * host, so that a rule that compares names is not passed by a client that adds one. What goes to
 * the server keeps the name as the client wrote it.
 */
@Timeout(value = 60, unit = TimeUnit.SECONDS)
class ScriptedHostTest {

    /** Every hook that gets a request logs the host it sees. */
    private static final String EVERY_HOOK = """
            def saw(hook, req):
                log.info("%s=%s" % (hook, req.host))

            def authenticate(req, ctx):
                saw("authenticate", req)
                return True

            def filter_config(req, ctx):
                saw("filter_config", req)
                return None

            def upstream_policy(req, ctx):
                saw("upstream_policy", req)
                return None

            def buffer_request(req, ctx):
                saw("buffer_request", req)
                return False

            def on_request(req, ctx):
                saw("on_request", req)
                ctx.vars["seen"] = "%s|%d|%s|%s" % (req.host, req.port, req.url, req.headers["host"])
                return None

            def allow_mitm(req, ctx):
                saw("allow_mitm", req)
                return True

            def upstream(req, ctx):
                saw("upstream", req)
                return None

            def buffer_response(req, res, ctx):
                saw("buffer_response", req)
                return True

            def on_response(req, res, ctx):
                saw("on_response", req)
                res.headers["x-seen"] = ctx.vars["seen"]
            """;

    private static final List<String> REQUEST_HOOKS = List.of("authenticate", "filter_config", "upstream_policy",
            "buffer_request", "on_request", "upstream", "buffer_response", "on_response");

    private static CertificateAuthority originCa;
    private static CertificateAuthority proxyCa;

    private final List<AutoCloseable> closeables = new CopyOnWriteArrayList<>();
    private final List<String> logged = new CopyOnWriteArrayList<>();
    private final Handler handler = new Handler() {
        @Override
        public void publish(LogRecord record) {
            String message = java.text.MessageFormat.format(record.getMessage(), record.getParameters());
            logged.add(message.substring(message.indexOf(": ") + 2));
        }

        @Override
        public void flush() {}

        @Override
        public void close() {}
    };
    /** Held for the test: a logger that nothing references may be collected, with the handler on it. */
    private final Logger scriptLog = Logger.getLogger("microproxy.script");
    private java.util.logging.Level level;
    private HttpServer origin;
    private int port;

    @BeforeAll
    static void authorities() {
        originCa = CertificateAuthority.generate("Scripted Host Origin CA");
        proxyCa = CertificateAuthority.generate("Scripted Host Proxy CA");
    }

    @BeforeEach
    void setUp() {
        level = scriptLog.getLevel();
        scriptLog.setLevel(java.util.logging.Level.INFO);
        scriptLog.addHandler(handler);
        origin = TestSupport.origin(TestSupport.echo());
        closeables.add(() -> origin.stop(0));
        port = origin.getAddress().getPort();
    }

    @AfterEach
    void tearDown() throws Exception {
        scriptLog.removeHandler(handler);
        scriptLog.setLevel(level);
        for (AutoCloseable c : closeables.reversed()) c.close();
    }

    /** A bootstrap for which every name under {@code .test}, with a final dot or not, is on loopback. */
    private static HttpProxyServerBootstrap bootstrap() {
        return TestBootstrap.bootstrap().withPort(0).withServerResolver((host, p) -> {
            String h = host.toLowerCase(Locale.ROOT);
            if (h.equals("127.0.0.1") || h.endsWith(".test") || h.endsWith(".test.")) return new InetSocketAddress(TestSupport.LOOPBACK, p);
            throw new UnknownHostException(host);
        });
    }

    private static ScriptedProxy script(String source) throws Exception {
        return ScriptedProxy.builder(source, "host.star").build();
    }

    private HttpProxyServer start(HttpProxyServerBootstrap bootstrap) {
        HttpProxyServer proxy = bootstrap.start();
        closeables.add(proxy::abort);
        return proxy;
    }

    private HttpProxyServer start(HttpProxyServerBootstrap bootstrap, ScriptedProxy script) {
        return start(bootstrap.withFiltersSource(script).withChainProxyManager(script).withProxyAuthenticator(script));
    }

    /** A reverse proxy to the origin, which keeps the client's {@code Host}. */
    private HttpProxyServerBootstrap reverseProxy() {
        return TestBootstrap.bootstrap().withPort(0).withKeepHostHeader(true).withReverseRoutes(ReverseRoutes.of(
                ReverseRoutes.route().to(UpstreamCluster.parse("origin=http://127.0.0.1:" + port))));
    }

    /** {@code hook=host} for each of {@code hooks}. */
    private static List<String> all(List<String> hooks, String host) {
        return hooks.stream().map(h -> h + "=" + host).toList();
    }

    @Test
    void everyRequestHookSeesTheNameWithoutItsFinalDot() throws Exception {
        HttpProxyServer proxy = start(bootstrap(), script(EVERY_HOOK));
        try (RawHttp http = new RawHttp(proxy.getListenAddress())) {
            RawHttp.Response r = http.send("GET", "http://X.Test.:" + port + "/a", "Proxy-Authorization: Basic YTpi");
            assertEquals(200, r.status(), r.body());
            assertEquals(all(REQUEST_HOOKS, "x.test"), logged);
            // The address and the Host header are what the client wrote, for the script and the server.
            assertEquals("x.test|" + port + "|http://X.Test.:" + port + "/a|X.Test.:" + port, r.header("x-seen"));
            assertEquals(List.of("X.Test.:" + port), TestSupport.echoedHeader(r.body(), "host"));
        }
    }

    @Test
    void aChainedProxyGetsTheNameAsTheClientWroteIt() throws Exception {
        List<String> heads = new CopyOnWriteArrayList<>();
        TestSupport.RawServer office = TestSupport.rawServer(s -> {
            heads.add(TestSupport.readUntil(s.getInputStream(), "\r\n\r\n"));
            TestSupport.write(s.getOutputStream(), "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        });
        closeables.add(office);
        HttpProxyServer proxy = start(bootstrap(), script("""
                def authenticate(req, ctx):
                    return True

                def upstream(req, ctx):
                    if req.host.endswith(".office.test"):
                        return "http://127.0.0.1:%d"
                    return None
                """.formatted(office.port())));
        try (RawHttp http = new RawHttp(proxy.getListenAddress())) {
            assertEquals(200, http.send("GET", "http://wiki.office.test./").status());
        }
        assertEquals(1, heads.size());
        assertTrue(heads.getFirst().startsWith("GET http://wiki.office.test./ HTTP/1.1\r\n"), heads.getFirst());
        assertTrue(heads.getFirst().contains("\r\nHost: wiki.office.test.\r\n"), heads.getFirst());
    }

    @Test
    void anOriginFormRequestsHostHeader() throws Exception {
        HttpProxyServer proxy = start(reverseProxy(),
                script(EVERY_HOOK));
        String answer = TestSupport.rawExchange(proxy.getListenAddress(),
                "GET /a HTTP/1.1\r\nHost: X.Test.\r\nConnection: close\r\n\r\n");
        assertTrue(answer.startsWith("HTTP/1.1 200"), answer);
        assertTrue(answer.contains("x-seen: x.test|80|http://X.Test./a|X.Test.\r\n"), answer);
        assertTrue(answer.contains("h:host: X.Test.\n"), answer);
    }

    @Test
    void connectAndTheRequestsInside() throws Exception {
        HttpsServer site = TestSupport.httpsOrigin(originCa.serverContext("x.test"), TestSupport.echo());
        closeables.add(() -> site.stop(0));
        HttpProxyServer proxy = start(bootstrap().withManInTheMiddle(
                new CertificateAuthorityMitmManager(proxyCa, originCa.clientContext())), script(EVERY_HOOK));
        String target = "X.Test.:" + site.getAddress().getPort();
        try (SSLSocket tls = TlsHellos.throughConnect(proxy, target, "x.test", proxyCa.clientContext())) {
            assertTrue(logged.containsAll(all(List.of("authenticate", "filter_config", "upstream_policy", "on_request",
                    "allow_mitm", "upstream"), "x.test")), logged.toString());
            logged.clear();
            String answer = TlsHellos.get(tls, target, "/in");
            assertTrue(answer.startsWith("HTTP/1.1 200"), answer);
            assertTrue(answer.contains("https://" + target + "/in|" + target), answer);
            assertTrue(logged.containsAll(all(List.of("filter_config", "on_request", "buffer_response", "on_response"),
                    "x.test")), logged.toString());
        }
        assertEquals(List.of(), logged.stream().filter(l -> !l.endsWith("=x.test")).toList());
    }

    @Test
    void http2() throws Exception {
        HttpProxyServer proxy = start(bootstrap().withHttp2Cleartext(true), script(EVERY_HOOK));
        try (RawH2 h2 = new RawH2(proxy.getListenAddress(), "X.Test.:" + port)) {
            h2.request(1, "GET", "/a", null);
            RawH2.Response r = h2.response(1);
            assertEquals("200", r.header(":status"), r.body());
            assertEquals(all(REQUEST_HOOKS, "x.test"), logged);
            assertEquals("x.test|" + port + "|http://X.Test.:" + port + "/a|X.Test.:" + port, r.header("x-seen"));
            assertEquals(List.of("X.Test.:" + port), TestSupport.echoedHeader(r.body(), "host"));
        }
    }

    /** A script that sends the request elsewhere: the next one's rule on the {@code Host} field sees where. */
    @Test
    void theHostAfterAnotherScriptsUri() throws Exception {
        HttpProxyServer proxy = start(bootstrap().withFiltersSource(HttpFiltersChain.of(script("""
                def on_request(req, ctx):
                    req.uri = "http://y.test:%d/b"
                """.formatted(port)), script("""
                def on_request(req, ctx):
                    log.info("%s %s" % (req.headers["host"], req.host))
                """))));
        try (RawHttp http = new RawHttp(proxy.getListenAddress())) {
            RawHttp.Response r = http.send("GET", "http://x.test:" + port + "/a");
            assertEquals(200, r.status());
            assertEquals(List.of("y.test:" + port), TestSupport.echoedHeader(r.body(), "host"));
        }
        assertEquals(List.of("y.test:" + port + " y.test"), logged);
    }

    @Test
    void http3() throws Exception {
        HttpProxyServer proxy = start(reverseProxy()
                .withManInTheMiddle(new CertificateAuthorityMitmManager(proxyCa)).withHttp3(true), script(EVERY_HOOK));
        InetSocketAddress address = new InetSocketAddress(TestSupport.LOOPBACK, proxy.getListenAddress().getPort());
        try (H3TestClient client = H3TestClient.connect(address, "X.Test.", proxyCa.getCertificate())) {
            H3TestClient.Response r = client.get("/a");
            assertEquals(200, r.status(), r.text());
            String authority = "X.Test.:" + address.getPort();
            assertTrue(r.header("x-seen").startsWith("x.test|"), r.header("x-seen"));
            assertTrue(r.header("x-seen").endsWith("://" + authority + "/a|" + authority), r.header("x-seen"));
            assertEquals(List.of(authority), TestSupport.echoedHeader(r.text(), "host"));
        }
    }

    @Test
    void onFailure() throws Exception {
        HttpProxyServer proxy = start(bootstrap(), script("""
                def authenticate(req, ctx):
                    return True

                def on_failure(req, failure, ctx):
                    return response(502, "%s|%s|%s" % (req.host, failure.host, ctx.failure.host))
                """));
        try (RawHttp http = new RawHttp(proxy.getListenAddress())) {
            assertEquals("gone.invalid|gone.invalid|gone.invalid",
                    http.send("GET", "http://Gone.Invalid./").body());
        }
        assertEquals("gone.invalid", new ScriptFailure(new ProxyFailure.ConnectFailed("gone.invalid.", null)).getValue("host"));
    }

    @Test
    void aTcpTunnel() throws Exception {
        TestSupport.RawServer echo = TestSupport.rawServer(s -> s.getInputStream().transferTo(s.getOutputStream()));
        closeables.add(echo);
        ScriptedProxy script = script("""
                def on_tcp_start(ctx):
                    log.info("%s %s" % (ctx.host, ctx.server))
                """);
        HttpProxyServer proxy = start(bootstrap().withTcpInterceptor(script.tcpInterceptor()));
        try (RawHttp http = new RawHttp(proxy.getListenAddress())) {
            assertEquals(200, http.send("CONNECT", "Mail.Test.:" + echo.port()).status());
            TestSupport.eventually("on_tcp_start", () -> !logged.isEmpty());
        }
        assertEquals(List.of("mail.test mail.test:" + echo.port()), logged);
    }

    @Test
    void aUdpFlow() throws Exception {
        DatagramSocket udp = new DatagramSocket(new InetSocketAddress(TestSupport.LOOPBACK, 0));
        closeables.add(udp::close);
        ScriptedProxy script = script("""
                def on_udp_start(ctx):
                    log.info("%s %s" % (ctx.host, ctx.server))
                """);
        SelfSignedSslContextSource tls = new SelfSignedSslContextSource();
        HttpProxyServer proxy = start(bootstrap().withSslContextSource(tls).withHttp3(true)
                .withUdpInterceptor(script.udpInterceptor()));
        int listen = proxy.getListenAddress().getPort();
        try (H3TestClient client = H3TestClient.connect(new InetSocketAddress(TestSupport.LOOPBACK, listen), "localhost",
                tls.getCertificate())) {
            H3TestClient.Tunnel tunnel = client.open(H3TestClient.extendedConnect("connect-udp", "https",
                    "localhost:" + listen, "/.well-known/masque/udp/Dns.Test./" + udp.getLocalPort() + "/",
                    new HeaderField("capsule-protocol", "?1")));
            assertEquals(200, tunnel.status);
            TestSupport.eventually("on_udp_start", () -> !logged.isEmpty());
        }
        assertEquals(List.of("dns.test dns.test:" + udp.getLocalPort()), logged);
    }

    /** The client names its server with a final dot in its ClientHello, which the transparent proxy goes by. */
    @Test
    void aQuicConnectionAndItsSni() throws Exception {
        QuicEchoOrigin server = new QuicEchoOrigin(originCa, "microproxy-echo");
        closeables.add(server);
        ScriptedProxy script = script("""
                def on_client_hello(hello, ctx):
                    log.info("hello %s" % hello.sni)
                    return True

                def on_quic_start(ctx):
                    log.info("quic %s %s %s" % (ctx.host, ctx.server, ctx.sni))
                """);
        HttpProxyServer proxy = start(bootstrap().withTransparent(true).withTransparentTlsPort(server.port())
                .withTransparentQuicPort(0)
                .withManInTheMiddle(new CertificateAuthorityMitmManager(proxyCa, originCa.clientContext()))
                .withFiltersSource(script).withQuicInterceptor(script.quicInterceptor()));
        QuicClient client = QuicClient.create(ClientConfig.builder(TlsConfig.builder().alpnProtocols("microproxy-echo")
                .serverName("Origin.Test.").trustAllCertificates(true).build()).build());
        closeables.add(client);
        QuicConnection c = client.connect(new InetSocketAddress(TestSupport.LOOPBACK,
                proxy.getTransparentQuicAddress().getPort()), "Origin.Test.", Duration.ofSeconds(10));
        QuicStream s = c.openBidirectionalStream();
        try (OutputStream out = s.getOutputStream()) {
            out.write("echo\nhi".getBytes(StandardCharsets.UTF_8));
        }
        assertEquals("hi", new String(s.getInputStream().readAllBytes(), StandardCharsets.UTF_8));
        assertEquals(List.of("hello origin.test", "quic origin.test origin.test:" + server.port() + " origin.test"), logged);
    }

    /** The server of an intercepted session that the client takes for its proxy. */
    @Test
    void forwardedVia() throws Exception {
        HttpProxyServer proxy = start(bootstrap().withManInTheMiddle(new CertificateAuthorityMitmManager(proxyCa))
                .withFiltersSource(script("""
                        def on_request(req, ctx):
                            if ctx.forwarded_via != None:
                                return response(403, ctx.forwarded_via)
                            return None
                        """)));
        try (Socket s = new Socket(proxy.getListenAddress().getAddress(), proxy.getListenAddress().getPort())) {
            s.setSoTimeout(20_000);
            String target = "Corp.Test.:" + port;
            TestSupport.write(s.getOutputStream(), "CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\n\r\n");
            assertTrue(TestSupport.readUntil(s.getInputStream(), "\r\n\r\n").startsWith("HTTP/1.1 200"));
            TestSupport.write(s.getOutputStream(), "GET http://other.test/ HTTP/1.1\r\nHost: other.test\r\n\r\n");
            RawHttp.Response r = RawHttp.read(s.getInputStream(), false);
            assertEquals(403, r.status());
            assertEquals("corp.test:" + port, r.body());
        }
    }

    @Test
    void theNameOfAClientHello() throws Exception {
        TestSupport.RawServer server = TestSupport.rawServer(s -> s.getInputStream().transferTo(s.getOutputStream()));
        closeables.add(server);
        HttpProxyServer proxy = start(bootstrap().withManInTheMiddle(new CertificateAuthorityMitmManager(proxyCa))
                .withFiltersSource(script("""
                        def on_client_hello(hello, ctx):
                            log.info("%s %s" % (hello.sni, hello))
                            return False
                        """)));
        byte[] hello = TlsHellos.records(TlsHellos.build(List.of("X.Test."), List.of("h2"), 0x0304), 1 << 14);
        try (RawHttp http = new RawHttp(proxy.getListenAddress())) {
            assertEquals(200, http.send("CONNECT", "mail.test:" + server.port()).status());
            http.socket.getOutputStream().write(hello);
            // Not intercepted: the server gets the client's own bytes, the name with its dot among them.
            assertArrayEquals(hello, http.socket.getInputStream().readNBytes(hello.length));
        }
        assertEquals(List.of("x.test <client_hello x.test>"), logged);
    }

    /** A context whose host and server name are {@code host}'s. */
    private static <T> T context(Class<T> type, String host) {
        return type.cast(Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[] {type}, (p, m, args) ->
                switch (m.getName()) {
                    case "host", "sni" -> host;
                    case "server" -> host + ":443";
                    case "port" -> 443;
                    default -> null;
                }));
    }

    @Test
    void everyContextsNames() {
        for (Structure ctx : List.of(new ScriptTcpContext(context(TcpContext.class, "X.Test."), null),
                new ScriptUdpContext(context(UdpContext.class, "X.Test."), null),
                new ScriptQuicContext(context(QuicContext.class, "X.Test."), null, null, null),
                new ScriptFrameContext(context(FrameContext.class, "X.Test.")))) {
            for (String field : List.of("host", "server", "sni")) {
                if (!ctx.getFieldNames().contains(field)) continue;
                assertEquals(field.equals("server") ? "x.test:443" : "x.test", assertDoesNotThrow(() -> ctx.getValue(field)),
                        ctx.getClass().getSimpleName() + "." + field);
            }
        }
        assertEquals("[fe80::1]:443", new ScriptTcpContext(context(TcpContext.class, "FE80::1"), null).getValue("server"));
    }

    /** A backend is not a host: a relay may name one with a final dot. */
    @Test
    void aBackendsNameIsLeftAsItIs() {
        assertEquals("nb.", new ScriptFailure(new ProxyFailure.UnknownBackend("nb.")).getValue("host"));
        assertEquals("nb.", new ScriptFailure(new ProxyFailure.NoTunnelAgent("nb.")).getValue("host"));
    }

    /** One dot only, and {@code .} is left, not made the empty host of a request that names none. */
    @Test
    void oddHosts() throws Exception {
        List<String> seen = new ArrayList<>();
        for (String host : List.of("x.test.", "x.test..", ".", "", "127.0.0.1.", "[0:0:0:0:0:0:0:1]", "[FE80::A%25Eth0]:8080",
                "[::FFFF:192.0.2.1]", "x.test.:8080")) {
            HttpRequest r = new DefaultHttpRequest(HttpVersion.HTTP_1_1, HttpMethod.GET, "/");
            r.headers().set("Host", host);
            seen.add(new ScriptRequest(r, false, true).getValue("host").toString());
        }
        assertEquals(List.of("x.test", "x.test.", ".", "", "127.0.0.1", "::1", "fe80::a%Eth0", "192.0.2.1", "x.test"),
                seen);
    }
}

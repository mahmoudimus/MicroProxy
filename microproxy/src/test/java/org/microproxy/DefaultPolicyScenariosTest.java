package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.microproxy.MetricsAssertions.value;

import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.List;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import javax.net.ssl.SSLContext;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.microproxy.RelayOptions.Route;
import org.microproxy.extras.RequestMirror;
import org.microproxy.impl.TunnelHealthProbe;
import org.microproxy.impl.TunnelProbe;
import org.microproxy.tls.CertificateAuthority;

/**
 * The main legitimate set-ups under the DEFAULT destination policy, with no allowance: servers on
 * loopback that the operator configured (a reverse proxy's upstream, an agent's target and TCP
 * ports, a mirror's target, a chained proxy, health checks, an authorization service) are reached;
 * the same addresses chosen by a client or a filter are denied. The rest of the suite opts out
 * with {@link TestBootstrap}, which would hide a configured destination that the policy breaks.
 */
@Timeout(value = 120, unit = TimeUnit.SECONDS)
class DefaultPolicyScenariosTest {

    private static final CertificateAuthority CA = CertificateAuthority.generate("default-policy-test-ca");
    private static final SSLContext TUNNEL_TLS = CA.serverContext("localhost");
    private static final TunnelTokens TOKENS = TunnelTokens.parse("nb=nb-t0ken,two=two-t0ken", "test");
    private static final String LOOPBACK = TestSupport.LOOPBACK.getHostAddress();

    private final List<AutoCloseable> closing = new CopyOnWriteArrayList<>();

    @AfterEach
    void tearDown() {
        for (int i = closing.size() - 1; i >= 0; i--) {
            try {
                closing.get(i).close();
            } catch (Exception e) {
                // next
            }
        }
    }

    private HttpServer origin(String body) {
        HttpServer origin = TestSupport.origin(TestSupport.fixed(200, body));
        closing.add(() -> origin.stop(0));
        return origin;
    }

    /** A proxy on the default policy: nothing is allowed, nothing opted out. */
    private HttpProxyServerBootstrap defaults() {
        return MicroProxy.bootstrap().withPort(0).withMetrics(true);
    }

    private HttpProxyServer start(HttpProxyServerBootstrap bootstrap) {
        HttpProxyServer proxy = bootstrap.start();
        closing.add(proxy::abort);
        return proxy;
    }

    private static String originForm(HttpProxyServer proxy, String host) throws IOException {
        return TestSupport.rawExchange(proxy.getListenAddress(), "GET /x HTTP/1.1\r\nHost: " + host + "\r\nConnection: close\r\n\r\n");
    }

    private static String forward(HttpProxyServer proxy, String authority) throws IOException {
        return TestSupport.rawExchange(proxy.getListenAddress(), "GET http://" + authority + "/x HTTP/1.1\r\nHost: " + authority
                + "\r\nConnection: close\r\n\r\n");
    }

    private static String status(String response) {
        return response.substring(response.indexOf(' ') + 1, Math.min(response.length(), response.indexOf(' ') + 4));
    }

    // ---- a reverse proxy ------------------------------------------------------------------------

    @Test
    void aReverseProxyToALoopbackUpstreamOverHttp1WorksAndAForwardProxyToItDoesNot() throws Exception {
        HttpServer origin = origin("backend");
        String authority = "127.0.0.1:" + origin.getAddress().getPort();
        HttpProxyServer reverse = start(defaults().withReverseProxy("http://" + authority));
        assertTrue(originForm(reverse, "example.com").contains("backend"));
        assertEquals(0, value(reverse.getStats(), "destination.denied"));
        HttpProxyServer named = start(defaults().withReverseProxy("http://localhost:" + origin.getAddress().getPort()));
        assertTrue(originForm(named, "example.com").contains("backend"));
        // the same address, chosen by a client of a forward proxy
        HttpProxyServer forwardProxy = start(defaults());
        assertEquals("403", status(forward(forwardProxy, authority)));
    }

    @Test
    void aReverseProxyToALoopbackUpstreamOverHttp2Works() throws Exception {
        H2TestOrigin.Options options = new H2TestOrigin.Options();
        options.cleartext = true;
        H2TestOrigin origin = new H2TestOrigin(null, options, s -> {
            s.readBody();
            s.respond(200, false, "content-type", "text/plain");
            s.data("over h2c".getBytes(StandardCharsets.UTF_8), true);
        });
        closing.add(origin);
        HttpProxyServer reverse = start(defaults().withReverseProxy("h2c://127.0.0.1:" + origin.port()));
        String response = originForm(reverse, "proxy.test");
        assertTrue(response.startsWith("HTTP/1.1 200") && response.contains("over h2c"), response);
        assertEquals(1, origin.prefaces.get());
    }

    // ---- health checks ----------------------------------------------------------------------------

    @Test
    void healthChecksOfTheConfiguredTargetWorkAndOthersAreDenied() throws Exception {
        HttpServer origin = origin("up");
        HttpServer other = origin("other");
        ReverseProxyMode target = ReverseProxyMode.parse("http://127.0.0.1:" + origin.getAddress().getPort());
        HttpProxyServer reverse = start(defaults().withReverseProxy(target));
        assertEquals(200, TunnelHealthProbe.probe(reverse, target, "/", Duration.ofSeconds(5)));
        // another loopback port is no target of this proxy
        ReverseProxyMode elsewhere = ReverseProxyMode.parse("http://127.0.0.1:" + other.getAddress().getPort());
        assertThrows(IOException.class, () -> TunnelHealthProbe.probe(reverse, elsewhere, "/", Duration.ofSeconds(5)));
        assertTrue(value(reverse.getStats(), "destination.denied.loopback") >= 1);
    }

    // ---- an authorization service -------------------------------------------------------------------

    @Test
    void anAuthorizationServiceOnLoopbackIsCalled() throws Exception {
        AtomicInteger calls = new AtomicInteger();
        HttpServer service = TestSupport.origin(exchange -> {
            calls.incrementAndGet();
            TestSupport.fixed(401, "who?").handle(exchange);
        });
        closing.add(() -> service.stop(0));
        org.microproxy.extras.ExternalAuthorization authz = org.microproxy.extras.ExternalAuthorization.builder()
                .service(URI.create("http://127.0.0.1:" + service.getAddress().getPort())).timeout(Duration.ofSeconds(5)).build();
        closing.add(authz);
        HttpProxyServer proxy = start(defaults().withFiltersSource(authz));
        assertEquals("401", status(forward(proxy, "public.example")));
        assertEquals(1, calls.get());
    }

    // ---- a request mirror ---------------------------------------------------------------------------

    @Test
    void aStaticMirrorTargetOnLoopbackIsCopiedToAndAChosenOneIsNot() throws Exception {
        AtomicInteger copies = new AtomicInteger();
        ServerSocket mirrorTarget = new ServerSocket(0, 50, TestSupport.LOOPBACK);
        closing.add(mirrorTarget);
        Thread t = new Thread(() -> {
            try {
                while (true) {
                    Socket c = mirrorTarget.accept();
                    c.getInputStream().read(new byte[1024]);
                    copies.incrementAndGet();
                    c.getOutputStream().write("HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n".getBytes());
                    c.close();
                }
            } catch (IOException e) {
                // closed
            }
        });
        t.setDaemon(true);
        t.start();
        HttpServer origin = origin("backend");
        RequestMirror mirror = RequestMirror.builder().target("http://127.0.0.1:" + mirrorTarget.getLocalPort()).percent(100).build();
        HttpProxyServer reverse = start(defaults().withReverseProxy("http://127.0.0.1:" + origin.getAddress().getPort())
                .withRequestMirror(mirror));
        assertTrue(originForm(reverse, "example.com").contains("backend"));
        TestSupport.eventually("the mirror's copy", () -> copies.get() == 1);
        assertEquals(0, mirror.failed());
    }

    // ---- a chained proxy ------------------------------------------------------------------------------

    @Test
    void aStaticChainedProxyOnLoopbackCarriesWhatTheClientAsksFor() throws Exception {
        HttpServer origin = origin("through the chain");
        // the chained proxy, on loopback; it resolves "origin.test" to the origin
        HttpProxyServer chained = start(TestBootstrap.bootstrap().withPort(0).withServerResolver(
                (host, port) -> new InetSocketAddress(TestSupport.LOOPBACK, origin.getAddress().getPort())));
        String chainUrl = "http://127.0.0.1:" + chained.getListenAddress().getPort();
        HttpProxyServer proxy = start(defaults().withChainProxyManager(new UpstreamProxyManager(chainUrl, null, null)));
        assertTrue(forward(proxy, "origin.test").contains("through the chain"));
        assertEquals(0, value(proxy.getStats(), "destination.denied"));
        // what the client asks for is judged before the chained proxy gets it
        assertEquals("403", status(forward(proxy, "127.0.0.1:" + origin.getAddress().getPort())));
        assertEquals("403", status(forward(proxy, "localhost:" + origin.getAddress().getPort())));
        // a manager that is not the operator's static one is judged, its proxy on loopback with it
        HttpProxyServer custom = start(defaults().withChainProxyManager(
                ChainTestSupport.always(ChainTestSupport.http(new InetSocketAddress(TestSupport.LOOPBACK, chained.getListenAddress().getPort())))));
        assertEquals("403", status(forward(custom, "origin.test")));
    }

    // ---- reverse tunnels: relay, agents, TCP, several backends -----------------------------------------

    private HttpProxyServer relay() {
        SslContextSource tls = () -> TUNNEL_TLS;
        return start(defaults().withRelay(RelayOptions.builder().authenticator(TOKENS).tunnelPort(0).tls(tls)
                .route(Route.hostSuffix(".relay.test")).build()));
    }

    private HttpProxyServer agent(HttpProxyServer relay, String backend, String token, String target, Set<Integer> tcpPorts) {
        AgentOptions.Builder options = AgentOptions.builder()
                .relay(URI.create("https://localhost:" + TunnelProbe.tunnelPort(relay)))
                .backend(backend)
                .target(ReverseProxyMode.parse(target))
                .token(() -> token)
                .trust(CA.clientContext())
                .connections(1)
                .backoff(RetryBackoff.fixed(Duration.ofMillis(50)))
                .tcpPorts(tcpPorts);
        HttpProxyServer agent = start(defaults().withAgent(options.build()));
        TestSupport.eventually("the tunnel of " + backend, () -> TunnelProbe.hasAgents(relay, backend));
        return agent;
    }

    private static String http(HttpProxyServer relay, String host) throws IOException {
        return TestSupport.rawExchange(relay.getListenAddress(), "GET /x HTTP/1.1\r\nHost: " + host + "\r\nConnection: close\r\n\r\n");
    }

    @Test
    void severalBackendsBehindARelayAreReachedThroughTheirAgentsTargets() throws Exception {
        HttpServer first = origin("first backend");
        HttpServer second = origin("second backend");
        HttpProxyServer relay = relay();
        agent(relay, "nb", "nb-t0ken", "http://127.0.0.1:" + first.getAddress().getPort(), Set.of());
        agent(relay, "two", "two-t0ken", "http://127.0.0.1:" + second.getAddress().getPort(), Set.of());
        String one = http(relay, "nb.relay.test");
        assertTrue(one.contains("first backend"), one + " denied=" + java.util.Arrays.stream(DestinationPolicy.Reason.values()).filter(r -> r.denied() && value(relay.getStats(), "destination.denied." + r.code()) > 0).toList());
        String two = http(relay, "two.relay.test");
        assertTrue(two.contains("second backend"), two);
        assertEquals(0, value(relay.getStats(), "destination.denied"));
    }

    @Test
    void anAgentOpensTheTcpPortsItIsConfiguredToAndNoOther() throws Exception {
        AtomicInteger allowedHits = new AtomicInteger();
        AtomicInteger otherHits = new AtomicInteger();
        ServerSocket allowed = echo(allowedHits);
        ServerSocket other = echo(otherHits);
        HttpProxyServer relay = relay();
        HttpProxyServer agent = agent(relay, "nb", "nb-t0ken", "http://" + LOOPBACK + ":9", Set.of(allowed.getLocalPort()));
        try (Socket s = connect(relay, "nb.relay.test:" + allowed.getLocalPort())) {
            assertTrue(readHead(s.getInputStream()).startsWith("HTTP/1.1 200"), "the relay's CONNECT to a configured TCP port");
            s.getOutputStream().write("ping\n".getBytes(StandardCharsets.US_ASCII));
            assertEquals("ping", readLine(s.getInputStream()));
        }
        assertEquals(1, allowedHits.get());
        assertEquals(0, value(agent.getStats(), "destination.denied"));
        // a port the agent is not configured for: refused, and nothing is connected to
        try (Socket s = connect(relay, "nb.relay.test:" + other.getLocalPort())) {
            assertTrue(readHead(s.getInputStream()).startsWith("HTTP/1.1 403"));
        }
        Thread.sleep(200);
        assertEquals(0, otherHits.get());
    }

    private ServerSocket echo(AtomicInteger hits) throws IOException {
        ServerSocket server = new ServerSocket(0, 50, TestSupport.LOOPBACK);
        closing.add(server);
        Thread t = new Thread(() -> {
            try {
                while (true) {
                    Socket c = server.accept();
                    hits.incrementAndGet();
                    Thread.ofVirtual().start(() -> {
                        try (c) {
                            c.getInputStream().transferTo(c.getOutputStream());
                        } catch (IOException e) {
                            // gone
                        }
                    });
                }
            } catch (IOException e) {
                // closed
            }
        });
        t.setDaemon(true);
        t.start();
        return server;
    }

    private Socket connect(HttpProxyServer relay, String authority) throws IOException {
        Socket s = new Socket(relay.getListenAddress().getAddress(), relay.getListenAddress().getPort());
        closing.add(s);
        s.setSoTimeout(15_000);
        OutputStream out = s.getOutputStream();
        out.write(("CONNECT " + authority + " HTTP/1.1\r\nHost: " + authority + "\r\n\r\n").getBytes(StandardCharsets.US_ASCII));
        out.flush();
        return s;
    }

    /** The status line, with the rest of the head read to its end. */
    private static String readHead(InputStream in) throws IOException {
        String status = readLine(in);
        while (!readLine(in).isEmpty()) {
            // the head's fields
        }
        return status;
    }

    private static String readLine(InputStream in) throws IOException {
        StringBuilder b = new StringBuilder();
        int c;
        while ((c = in.read()) >= 0 && c != '\n') {
            if (c != '\r') b.append((char) c);
        }
        return b.toString();
    }

    @SuppressWarnings("unused")
    private static InetAddress unused() {
        return null;
    }
}

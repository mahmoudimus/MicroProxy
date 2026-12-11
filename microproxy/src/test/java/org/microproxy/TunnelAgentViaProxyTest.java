package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.sun.net.httpserver.HttpServer;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import javax.net.ssl.SSLContext;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.microproxy.TunnelAgentTest.Dial;
import org.microproxy.TunnelAgentTest.FakeRelay;
import org.microproxy.impl.TunnelProbe;
import org.microproxy.tls.CertificateAuthority;

/**
 * An agent that reaches its relay through an outbound proxy ({@link AgentOptions.Builder#via}):
 * through a MicroProxy forward proxy that wants credentials, and through a fake {@code CONNECT}
 * proxy that records what the agent sent; the relay is {@link TunnelAgentTest}'s fake one.
 */
class TunnelAgentViaProxyTest {

    private static final CertificateAuthority CA = CertificateAuthority.generate("tunnel via proxy test CA");
    private static final String TOKEN = "s3cret-t0ken";

    private final List<AutoCloseable> closeAfter = new CopyOnWriteArrayList<>();

    @AfterEach
    void tearDown() throws Exception {
        for (int i = closeAfter.size() - 1; i >= 0; i--) {
            try {
                closeAfter.get(i).close();
            } catch (Exception e) {
                // next
            }
        }
    }

    // ---- a fake CONNECT proxy ---------------------------------------------------------------------

    /**
     * A proxy that reads each {@code CONNECT} head, records it, answers {@link #reply}, and, when
     * that ends in a {@code 2xx}, connects to the target and copies bytes both ways.
     */
    static final class FakeConnectProxy implements AutoCloseable {
        final ServerSocket server;
        final List<String> heads = new CopyOnWriteArrayList<>();
        final AtomicInteger connections = new AtomicInteger();
        final List<Socket> sockets = new CopyOnWriteArrayList<>();
        volatile String reply = "HTTP/1.1 200 Connection established\r\n\r\n";

        FakeConnectProxy(SSLContext tls) throws IOException {
            server = tls == null ? new ServerSocket(0, 50, TestSupport.LOOPBACK)
                    : tls.getServerSocketFactory().createServerSocket(0, 50, TestSupport.LOOPBACK);
            Thread.ofVirtual().start(this::acceptLoop);
        }

        URI uri(String scheme, String userInfo) {
            return URI.create(scheme + "://" + (userInfo == null ? "" : userInfo + "@") + "127.0.0.1:"
                    + server.getLocalPort());
        }

        private void acceptLoop() {
            while (!server.isClosed()) {
                try {
                    Socket s = server.accept();
                    connections.incrementAndGet();
                    sockets.add(s);
                    Thread.ofVirtual().start(() -> handle(s));
                } catch (IOException e) {
                    return;
                }
            }
        }

        private void handle(Socket s) {
            try {
                s.setSoTimeout(10_000);
                String head = readHead(s.getInputStream());
                heads.add(head);
                String answer = reply;
                s.getOutputStream().write(answer.getBytes(StandardCharsets.ISO_8859_1));
                s.getOutputStream().flush();
                String[] finalHead = answer.split("\r\n\r\n");
                if (!finalHead[finalHead.length - 1].matches("HTTP/1\\.[01] 2\\d\\d(?s).*")) {
                    s.close();
                    return;
                }
                String target = head.substring("CONNECT ".length(), head.indexOf(' ', "CONNECT ".length()));
                int colon = target.lastIndexOf(':');
                Socket up = new Socket(target.substring(0, colon), Integer.parseInt(target.substring(colon + 1)));
                sockets.add(up);
                s.setSoTimeout(0);
                Thread.ofVirtual().start(() -> copy(up, s));
                copy(s, up);
            } catch (IOException | RuntimeException e) {
                closeQuietly(s);
            }
        }

        private static void copy(Socket from, Socket to) {
            try {
                from.getInputStream().transferTo(to.getOutputStream());
            } catch (IOException e) {
                // closed
            } finally {
                closeQuietly(from);
                closeQuietly(to);
            }
        }

        private static String readHead(InputStream in) throws IOException {
            ByteArrayOutputStream head = new ByteArrayOutputStream();
            int b;
            while ((b = in.read()) >= 0) {
                head.write(b);
                byte[] h = head.toByteArray();
                int n = h.length;
                if (n >= 4 && h[n - 4] == '\r' && h[n - 3] == '\n' && h[n - 2] == '\r' && h[n - 1] == '\n') break;
            }
            return head.toString(StandardCharsets.ISO_8859_1);
        }

        private static void closeQuietly(Socket s) {
            try {
                s.close();
            } catch (IOException ignored) {
                // closed
            }
        }

        @Override
        public void close() throws IOException {
            server.close();
            for (Socket s : sockets) s.close();
        }
    }

    // ---- helpers ----------------------------------------------------------------------------------

    private FakeRelay relay() throws IOException {
        FakeRelay r = new FakeRelay(CA.serverContext("localhost", "127.0.0.1"));
        closeAfter.add(r);
        return r;
    }

    private FakeConnectProxy proxy(SSLContext tls) throws IOException {
        FakeConnectProxy p = new FakeConnectProxy(tls);
        closeAfter.add(p);
        return p;
    }

    private HttpServer origin() {
        HttpServer origin = TestSupport.origin(TestSupport.echo());
        closeAfter.add(() -> origin.stop(0));
        return origin;
    }

    private static AgentOptions.Builder agent(HttpServer origin, FakeRelay relay) {
        return AgentOptions.builder().relay(relay.uri()).backend("notebooks")
                .target(ReverseProxyMode.parse("http://127.0.0.1:" + origin.getAddress().getPort()))
                .token(() -> TOKEN)
                .trust(CA.clientContext())
                .connections(1)
                .backoff(RetryBackoff.fixed(Duration.ofMillis(50)));
    }

    private HttpProxyServer start(HttpProxyServerBootstrap b) {
        HttpProxyServer proxy = b.start();
        closeAfter.add(proxy::abort);
        return proxy;
    }

    /** A request from the relay down the tunnel {@code d} reaches the origin and comes back. */
    private void assertServes(Dial d) throws IOException {
        H2TestClient h2 = H2TestClient.over(d.socket(), "relay.test:443").handshake();
        closeAfter.add(h2);
        h2.headers(1, h2.request("POST", "/hello"), false);
        h2.data(1, "body".getBytes(StandardCharsets.UTF_8), true);
        H2TestClient.Response r = h2.response(1);
        assertEquals(200, r.status());
        assertEquals("/hello", TestSupport.echoedUri(r.text()));
        assertEquals("body", TestSupport.echoedBody(r.text()));
    }

    private static String basic(String user, String password) {
        return "Basic " + Base64.getEncoder().encodeToString((user + ":" + password).getBytes(StandardCharsets.UTF_8));
    }

    private static ProxyAuthenticator only(String user, String password, List<String> attempts) {
        return (u, p) -> {
            attempts.add(u + ":" + p);
            return u.equals(user) && p.equals(password);
        };
    }

    private static boolean isConnectTo(FlowRecord r, String authority) {
        return r.request() != null && "CONNECT".equals(r.request().method().name())
                && authority.equals(r.request().uri());
    }

    // ---- through a MicroProxy forward proxy -------------------------------------------------------

    @Test
    void reachesTheRelayThroughAForwardProxyWithCredentials() throws Exception {
        HttpServer origin = origin();
        FakeRelay relay = relay();
        List<String> attempts = new CopyOnWriteArrayList<>();
        RecordedFlows flows = new RecordedFlows();
        HttpProxyServer forward = start(MicroProxy.bootstrap().withPort(0)
                .withProxyAuthenticator(only("agent", "p@ss:w0rd", attempts)).plusActivityTracker(flows));
        // Percent-encoded user information, decoded before it is sent.
        URI via = URI.create("http://agent:p%40ss%3Aw0rd@127.0.0.1:" + forward.getListenAddress().getPort());
        HttpProxyServer agent = start(MicroProxy.bootstrap().withAgent(agent(origin, relay).via(via).build()));

        Dial d = relay.next();
        // The relay's TLS runs inside the CONNECT tunnel, end to end: SNI and the upgrade are the relay's.
        assertEquals("localhost", d.sni());
        assertEquals("http/1.1", d.alpn());
        assertEquals("notebooks", d.upgrade().backend());
        assertEquals(TOKEN, d.upgrade().bearerToken());
        assertServes(d);
        assertEquals(List.of("agent:p@ss:w0rd"), attempts);

        // The proxy's access log has the CONNECT to the relay, recorded once the tunnel closes.
        String authority = "localhost:" + relay.server.getLocalPort();
        agent.abort();
        d.socket().close();
        FlowRecord r = flows.await("a CONNECT to the relay", rec -> isConnectTo(rec, authority));
        assertEquals(FlowRecord.Kind.TUNNEL, r.kind(), r.toString());
        assertTrue(r.bytesSent() > 0 && r.bytesReceived() > 0, r.toString());
    }

    @Test
    void aProxyThatWantsCredentialsGets407AndTheAgentBacksOff() throws Exception {
        HttpServer origin = origin();
        FakeRelay relay = relay();
        RecordedFlows flows = new RecordedFlows();
        HttpProxyServer forward = start(MicroProxy.bootstrap().withPort(0)
                .withProxyAuthenticator(only("agent", "secret", new CopyOnWriteArrayList<>())).plusActivityTracker(flows));
        URI via = URI.create("http://127.0.0.1:" + forward.getListenAddress().getPort());
        List<Integer> failures = new CopyOnWriteArrayList<>();
        List<Long> waitsAt = new CopyOnWriteArrayList<>();
        Duration wait = Duration.ofMillis(300);
        start(TunnelProbe.recordingBackoff(MicroProxy.bootstrap().withAgent(agent(origin, relay).via(via).build()),
                failures, n -> {
                    waitsAt.add(System.nanoTime());
                    return wait;
                }, Duration.ofSeconds(10)));

        TestSupport.eventually("three refused dials", () -> failures.size() >= 3);
        // Each 407 is a failed dial: the count goes up, and the agent waits between dials.
        assertEquals(List.of(1, 2, 3), failures.subList(0, 3));
        for (int i = 1; i < 3; i++) {
            long apart = waitsAt.get(i) - waitsAt.get(i - 1);
            assertTrue(apart >= wait.toNanos(), "dials " + TimeUnit.NANOSECONDS.toMillis(apart) + " ms apart");
        }
        String authority = "localhost:" + relay.server.getLocalPort();
        TestSupport.eventually("the proxy to have answered 407 twice",
                () -> flows.records.stream().filter(r -> isConnectTo(r, authority) && r.responseCode() == 407).count() >= 2);
        // Not a hot loop: no more CONNECTs than dials the backoff allowed.
        long connects = flows.records.stream().filter(r -> isConnectTo(r, authority)).count();
        assertTrue(connects <= failures.size() + 1, connects + " CONNECTs for " + failures.size() + " failures");
        assertEquals(0, relay.dialNanos.size(), "the relay was never reached");
    }

    // ---- what the agent sends, and the proxy's answers --------------------------------------------

    @Test
    void sendsConnectWithTheRelayAndBasicCredentials() throws Exception {
        HttpServer origin = origin();
        FakeRelay relay = relay();
        FakeConnectProxy proxy = proxy(null);
        // An interim 100 first, then an HTTP/1.0 200 with a header: both are fine.
        proxy.reply = "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.0 200 Connection established\r\nProxy-Agent: fake\r\n\r\n";
        start(MicroProxy.bootstrap().withAgent(agent(origin, relay).via(proxy.uri("http", "agent:pw")).build()));

        Dial d = relay.next();
        assertServes(d);
        String authority = "localhost:" + relay.server.getLocalPort();
        assertEquals("CONNECT " + authority + " HTTP/1.1\r\nHost: " + authority + "\r\nProxy-Authorization: "
                + basic("agent", "pw") + "\r\n\r\n", proxy.heads.get(0));
    }

    @Test
    void anHttpsProxyGetsTlsOfItsOwn() throws Exception {
        HttpServer origin = origin();
        FakeRelay relay = relay();
        FakeConnectProxy proxy = proxy(CA.serverContext("127.0.0.1"));
        start(MicroProxy.bootstrap().withAgent(agent(origin, relay).via(proxy.uri("https", null))
                .viaTrust(CA.clientContext()).build()));
        Dial d = relay.next();
        assertEquals("localhost", d.sni());
        assertServes(d);
        assertTrue(proxy.heads.get(0).startsWith("CONNECT localhost:" + relay.server.getLocalPort() + " HTTP/1.1\r\n"));
        assertFalse(proxy.heads.get(0).contains("Proxy-Authorization"), proxy.heads.get(0));
    }

    @Test
    void anHttpsProxyIsCheckedWithItsOwnTrust() throws Exception {
        HttpServer origin = origin();
        FakeRelay relay = relay();
        FakeConnectProxy proxy = proxy(CA.serverContext("127.0.0.1"));
        List<Integer> failures = new CopyOnWriteArrayList<>();
        // The relay's trust knows the CA, but the proxy is checked with the JVM's default, which does not.
        start(TunnelProbe.recordingBackoff(MicroProxy.bootstrap().withAgent(agent(origin, relay)
                .via(proxy.uri("https", null)).build()), failures, n -> Duration.ofMillis(20), Duration.ofSeconds(10)));
        TestSupport.eventually("two failed dials", () -> failures.size() >= 2);
        assertTrue(proxy.connections.get() >= 2);
        assertEquals(List.of(), proxy.heads, "no CONNECT went to a proxy the agent does not trust");
        assertEquals(0, relay.dialNanos.size());
    }

    @Test
    void aRefusalOrAnAnswerThatIsNotHttpIsAFailedDial() throws Exception {
        HttpServer origin = origin();
        for (String reply : List.of("HTTP/1.1 403 Forbidden\r\nContent-Length: 9\r\n\r\nForbidden",
                "SSH-2.0-OpenSSH_9.6\r\n\r\n", "HTTP/1.1 101 Switching Protocols\r\nUpgrade: x\r\n\r\n")) {
            FakeRelay relay = relay();
            FakeConnectProxy proxy = proxy(null);
            proxy.reply = reply;
            List<Integer> failures = new CopyOnWriteArrayList<>();
            HttpProxyServer agent = start(TunnelProbe.recordingBackoff(MicroProxy.bootstrap().withAgent(
                    agent(origin, relay).via(proxy.uri("http", null)).build()), failures, n -> Duration.ofMillis(20),
                    Duration.ofSeconds(10)));
            TestSupport.eventually("two failed dials for " + reply, () -> failures.size() >= 2);
            assertEquals(List.of(1, 2), failures.subList(0, 2), reply);
            assertEquals(0, relay.dialNanos.size(), reply);
            agent.abort();
        }
    }

    // ---- which relays bypass the proxy ------------------------------------------------------------

    @Test
    void aRelayMatchingNoProxyIsDialedDirectly() throws Exception {
        HttpServer origin = origin();
        FakeRelay relay = relay();
        FakeConnectProxy proxy = proxy(null);
        HttpProxyServer agent = start(MicroProxy.bootstrap().withAgent(agent(origin, relay)
                .via(proxy.uri("http", null)).noProxy(NoProxyRules.parse("example.com, localhost")).build()));
        assertServes(relay.next());
        assertEquals(0, proxy.connections.get(), "the proxy was not used");
        agent.abort();

        // A rule for another port does not match: the relay is reached through the proxy.
        FakeRelay other = relay();
        start(MicroProxy.bootstrap().withAgent(agent(origin, other)
                .via(proxy.uri("http", null)).noProxy(NoProxyRules.parse("localhost:1")).build()));
        assertServes(other.next());
        assertEquals(1, proxy.heads.size());
        assertTrue(proxy.heads.get(0).startsWith("CONNECT localhost:" + other.server.getLocalPort() + " "));
    }

    @Test
    void theEnvironmentIsReadOnlyWhenAsked() throws Exception {
        HttpServer origin = origin();
        FakeConnectProxy proxy = proxy(null);
        String hostPort = "127.0.0.1:" + proxy.server.getLocalPort();

        // HTTPS_PROXY without a scheme is http://; a NO_PROXY for other hosts leaves the relay to it.
        FakeRelay relay = relay();
        AgentOptions options = agent(origin, relay)
                .viaEnvironment(Map.of("HTTPS_PROXY", hostPort, "NO_PROXY", "example.com")).build();
        assertEquals(URI.create("http://" + hostPort), options.via());
        HttpProxyServer agent = start(MicroProxy.bootstrap().withAgent(options));
        assertServes(relay.next());
        assertEquals(1, proxy.heads.size());
        agent.abort();

        // NO_PROXY naming the relay: dialed directly. (Lower-case names come first, as in curl.)
        FakeRelay direct = relay();
        options = agent(origin, direct).viaEnvironment(Map.of("https_proxy", "http://" + hostPort,
                "HTTPS_PROXY", "http://127.0.0.1:1", "no_proxy", "localhost", "NO_PROXY", "")).build();
        assertEquals(URI.create("http://" + hostPort), options.via());
        start(MicroProxy.bootstrap().withAgent(options));
        assertServes(direct.next());
        assertEquals(1, proxy.heads.size(), "the proxy saw no second CONNECT");

        // Only the agent's own settings count without viaEnvironment; with an empty environment it dials directly.
        assertNull(agent(origin, direct).build().via());
        AgentOptions none = agent(origin, direct).via(proxy.uri("http", null))
                .noProxy(NoProxyRules.parse("x")).viaEnvironment(Map.of()).build();
        assertNull(none.via());
        assertTrue(none.noProxy().isEmpty());
        // http_proxy and ALL_PROXY are not for the agent's CONNECT tunnels.
        assertNull(agent(origin, direct).viaEnvironment(Map.of("http_proxy", "http://" + hostPort,
                "ALL_PROXY", "http://" + hostPort)).build().via());
        assertThrows(IllegalArgumentException.class,
                () -> AgentOptions.builder().viaEnvironment(Map.of("HTTPS_PROXY", "socks5://127.0.0.1:1080")));
    }

    // ---- the options ------------------------------------------------------------------------------

    @Test
    void theProxyUriIsChecked() {
        AgentOptions.Builder b = AgentOptions.builder();
        for (String bad : List.of("socks5://u:hunter2@proxy:1080", "h2://proxy:443", "proxy:3128", "http:///x",
                "http://proxy:3128/path", "http://proxy:3128/?q", "http://proxy:3128/#f", "http://a%3Ab:hunter2@proxy")) {
            IllegalArgumentException e = assertThrows(IllegalArgumentException.class, () -> b.via(URI.create(bad)), bad);
            assertFalse(e.getMessage().contains("hunter2"), e.getMessage());
        }
        AgentOptions o = AgentOptions.builder().relay(URI.create("https://relay.example.com")).backend("notebooks")
                .via(URI.create("http://agent:hunter2@proxy.corp:3128/")).noProxy(NoProxyRules.parse(".corp"))
                .viaTrust(CA.clientContext()).build();
        assertEquals(URI.create("http://agent:hunter2@proxy.corp:3128/"), o.via());
        assertFalse(o.toString().contains("hunter2"), o.toString());
        assertTrue(o.toString().contains("via=http://***@proxy.corp:3128/"), o.toString());
        assertTrue(o.toString().contains("noProxy=set"), o.toString());
        AgentOptions copy = o.toBuilder().build();
        assertEquals(o.via(), copy.via());
        assertSame(o.noProxy(), copy.noProxy());
        assertSame(o.viaTrust(), copy.viaTrust());
        AgentOptions cleared = o.toBuilder().via(null).noProxy(null).build();
        assertNull(cleared.via());
        assertTrue(cleared.noProxy().isEmpty());
        assertTrue(cleared.toString().contains("via=direct"), cleared.toString());
    }
}

package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.sun.net.httpserver.HttpServer;
import io.github.mahmoudimus.http2.Frame;
import io.github.mahmoudimus.http2.HeaderField;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.IntUnaryOperator;
import javax.net.ssl.ExtendedSSLSession;
import javax.net.ssl.SNIHostName;
import javax.net.ssl.SNIServerName;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLSocket;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.microproxy.impl.TunnelProbe;
import org.microproxy.tls.CertificateAuthority;

/**
 * A reverse-tunnel agent ({@code withAgent}) against a fake relay: a TLS server socket that reads
 * the agent's upgrade with the real codec, answers it, and then plays the relay's HTTP/2 client
 * ({@link H2TestClient}) on the same connection.
 */
class TunnelAgentTest {

    private static final CertificateAuthority CA = CertificateAuthority.generate("tunnel test CA");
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

    // ---- the fake relay ---------------------------------------------------------------------------

    /** A tunnel the relay accepted: the agent's connection, its upgrade, and what TLS saw. */
    record Dial(Socket socket, TunnelProbe.Upgrade upgrade, String sni, String alpn) {}

    /**
     * A relay that accepts agents' connections, reads their upgrades and answers each with the
     * status {@link #answer} gives for the dial's number (0 for the first): {@code 101} hands the
     * connection to the test ({@link #next}), anything else refuses it and closes it.
     */
    static final class FakeRelay implements AutoCloseable {
        final ServerSocket server;
        final LinkedBlockingQueue<Dial> accepted = new LinkedBlockingQueue<>();
        /** When each connection arrived ({@link System#nanoTime}), in order. */
        final List<Long> dialNanos = new CopyOnWriteArrayList<>();
        final AtomicInteger upgrades = new AtomicInteger();
        final AtomicInteger failedHandshakes = new AtomicInteger();
        final List<Socket> sockets = new CopyOnWriteArrayList<>();
        volatile IntUnaryOperator answer = n -> 101;
        private final Thread acceptor;

        FakeRelay(SSLContext tls) throws IOException {
            server = tls.getServerSocketFactory().createServerSocket(0, 50, TestSupport.LOOPBACK);
            SSLParameters params = ((SSLServerSocket) server).getSSLParameters();
            params.setApplicationProtocols(new String[] {"http/1.1"});
            ((SSLServerSocket) server).setSSLParameters(params);
            acceptor = Thread.ofVirtual().start(this::acceptLoop);
        }

        /** The relay's URI as an agent dials it, by the name its certificate carries. */
        URI uri() {
            return URI.create("https://localhost:" + server.getLocalPort());
        }

        private void acceptLoop() {
            AtomicInteger n = new AtomicInteger();
            while (!server.isClosed()) {
                try {
                    Socket s = server.accept();
                    dialNanos.add(System.nanoTime());
                    sockets.add(s);
                    int dial = n.getAndIncrement();
                    Thread.ofVirtual().start(() -> handle(s, dial));
                } catch (IOException e) {
                    return;
                }
            }
        }

        private void handle(Socket s, int dial) {
            try {
                s.setSoTimeout(10_000);
                SSLSocket tls = (SSLSocket) s;
                try {
                    tls.startHandshake();
                } catch (IOException e) {
                    failedHandshakes.incrementAndGet();
                    s.close();
                    return;
                }
                String sni = null;
                for (SNIServerName name : ((ExtendedSSLSession) tls.getSession()).getRequestedServerNames()) {
                    if (name instanceof SNIHostName host) sni = host.getAsciiName();
                }
                TunnelProbe.Upgrade upgrade = TunnelProbe.readUpgrade(s.getInputStream(), "/.well-known/microproxy-tunnel");
                upgrades.incrementAndGet();
                int status = answer.applyAsInt(dial);
                if (status != 101) {
                    TunnelProbe.refuse(s.getOutputStream(), status);
                    s.close();
                    return;
                }
                TunnelProbe.accept(s.getOutputStream());
                accepted.add(new Dial(s, upgrade, sni, tls.getApplicationProtocol()));
            } catch (IOException e) {
                try {
                    s.close();
                } catch (IOException ignored) {
                    // closed
                }
            }
        }

        /** The next tunnel the relay accepted, waiting up to 10 seconds for it. */
        Dial next() throws InterruptedException {
            Dial d = accepted.poll(10, TimeUnit.SECONDS);
            assertNotNull(d, "no tunnel reached the relay");
            return d;
        }

        @Override
        public void close() throws IOException {
            server.close();
            for (Socket s : sockets) s.close();
        }
    }

    private FakeRelay relay() throws IOException {
        return relay(CA.serverContext("localhost", "127.0.0.1"));
    }

    private FakeRelay relay(SSLContext tls) throws IOException {
        FakeRelay r = new FakeRelay(tls);
        closeAfter.add(r);
        return r;
    }

    private HttpServer origin(com.sun.net.httpserver.HttpHandler handler) {
        HttpServer origin = TestSupport.origin(handler);
        closeAfter.add(() -> origin.stop(0));
        return origin;
    }

    private static String target(HttpServer origin) {
        return "http://127.0.0.1:" + origin.getAddress().getPort();
    }

    private static AgentOptions.Builder agent(HttpServer origin, FakeRelay... relays) {
        List<URI> uris = new ArrayList<>();
        for (FakeRelay r : relays) uris.add(r.uri());
        return AgentOptions.builder().relays(uris).backend("notebooks")
                .target(ReverseProxyMode.parse(target(origin)))
                .token(() -> TOKEN)
                .trust(CA.clientContext())
                .backoff(RetryBackoff.fixed(Duration.ofMillis(50)));
    }

    private HttpProxyServer start(HttpProxyServerBootstrap b) {
        HttpProxyServer proxy = b.start();
        closeAfter.add(proxy::abort);
        return proxy;
    }

    private H2TestClient relayClient(Dial d) throws IOException {
        H2TestClient c = H2TestClient.over(d.socket(), "evil.test:443").handshake();
        closeAfter.add(c);
        return c;
    }

    // ---- tests ------------------------------------------------------------------------------------

    @Test
    void aStreamFromTheRelayReachesTheTarget() throws Exception {
        HttpServer origin = origin(TestSupport.echo());
        FakeRelay relay = relay();
        start(MicroProxy.bootstrap().withAgent(agent(origin, relay).connections(1).build()));

        Dial d = relay.next();
        // The upgrade: TLS with SNI and ALPN http/1.1, then the agent's request with its credentials.
        assertEquals("localhost", d.sni());
        assertEquals("http/1.1", d.alpn());
        assertEquals("localhost:" + relay.server.getLocalPort(), d.upgrade().host());
        assertEquals("notebooks", d.upgrade().backend());
        assertEquals(TOKEN, d.upgrade().bearerToken());

        H2TestClient h2 = relayClient(d);
        h2.headers(1, h2.request("POST", "/hello?x=1"), false);
        h2.data(1, "body".getBytes(StandardCharsets.UTF_8), true);
        H2TestClient.Response r = h2.response(1);
        assertEquals(200, r.status());
        assertEquals("/hello?x=1", TestSupport.echoedUri(r.text()));
        assertEquals("body", TestSupport.echoedBody(r.text()));
        assertEquals(List.of("127.0.0.1:" + origin.getAddress().getPort()), TestSupport.echoedHeader(r.text(), "host"));
    }

    @Test
    void aStreamCannotNameAnotherHost() throws Exception {
        AtomicInteger served = new AtomicInteger();
        com.sun.net.httpserver.HttpHandler echo = TestSupport.echo();
        HttpServer origin = origin(exchange -> {
            served.incrementAndGet();
            echo.handle(exchange);
        });
        FakeRelay relay = relay();
        start(MicroProxy.bootstrap().withAgent(agent(origin, relay).connections(1).build()));
        H2TestClient h2 = relayClient(relay.next());
        String originHost = "127.0.0.1:" + origin.getAddress().getPort();

        // :authority names another host: the request still goes to the target, with its Host.
        h2.headers(1, List.of(new HeaderField(":method", "GET"), new HeaderField(":scheme", "https"),
                new HeaderField(":authority", "evil.test:443"), new HeaderField(":path", "/steal")), true);
        H2TestClient.Response r = h2.response(1);
        assertEquals(200, r.status());
        assertEquals("/steal", TestSupport.echoedUri(r.text()));
        assertEquals(List.of(originHost), TestSupport.echoedHeader(r.text(), "host"));

        // An absolute :path, which HTTP/2 does not allow outside CONNECT, is refused: the stream is
        // reset and nothing leaves the agent.
        h2.headers(3, List.of(new HeaderField(":method", "GET"), new HeaderField(":scheme", "https"),
                new HeaderField(":authority", "evil.test:443"), new HeaderField(":path", "https://evil.test/steal2")),
                true);
        r = h2.response(3);
        assertNotNull(r.reset(), "the stream was reset: " + r.headers());
        assertEquals(1, served.get());

        // And CONNECT to another host (or to any port the agent does not list: none here).
        h2.headers(5, List.of(new HeaderField(":method", "CONNECT"), new HeaderField(":authority", "evil.test:443")),
                false);
        assertEquals(403, h2.response(5).status());
    }

    @Test
    void keepsTwoTunnelsByDefaultSpreadOverTheRelays() throws Exception {
        HttpServer origin = origin(TestSupport.echo());
        FakeRelay one = relay();
        start(MicroProxy.bootstrap().withAgent(agent(origin, one).build()));
        Dial a = one.next();
        Dial b = one.next();
        assertTrue(a.socket() != b.socket());
        // Both carry requests.
        for (Dial d : List.of(a, b)) {
            H2TestClient h2 = relayClient(d);
            h2.get(1, "/x");
            assertEquals(200, h2.response(1).status());
        }

        FakeRelay first = relay();
        FakeRelay second = relay();
        start(MicroProxy.bootstrap().withAgent(agent(origin, first, second).connections(2).build()));
        assertNotNull(first.next());
        assertNotNull(second.next());
    }

    @Test
    void redialsWhenTheRelayClosesATunnel() throws Exception {
        HttpServer origin = origin(TestSupport.echo());
        FakeRelay relay = relay();
        start(MicroProxy.bootstrap().withAgent(agent(origin, relay).connections(1).build()));
        Dial first = relay.next();
        first.socket().close();
        Dial second = relay.next();
        H2TestClient h2 = relayClient(second);
        h2.get(1, "/again");
        assertEquals(200, h2.response(1).status());
    }

    @Test
    void failuresCountUpAndATunnelThatStayedOpenStartsTheCountAgain() throws Exception {
        HttpServer origin = origin(TestSupport.echo());
        FakeRelay relay = relay();
        // Refused twice, then accepted: the third tunnel stays open, the fourth closes at once.
        relay.answer = n -> n < 2 ? 401 : 101;
        List<Integer> failures = new CopyOnWriteArrayList<>();
        Duration healthyAfter = Duration.ofMillis(200);
        start(TunnelProbe.recordingBackoff(MicroProxy.bootstrap().withAgent(agent(origin, relay).connections(1).build()),
                failures, n -> Duration.ofMillis(20), healthyAfter));

        Dial third = relay.next();
        assertEquals(List.of(1, 2), failures);
        long opened = System.nanoTime();
        // Open longer than healthyAfter, carrying a request meanwhile.
        H2TestClient h2 = relayClient(third);
        h2.get(1, "/x");
        assertEquals(200, h2.response(1).status());
        TestSupport.eventually("the tunnel to have been open for 300 ms",
                () -> System.nanoTime() - opened > TimeUnit.MILLISECONDS.toNanos(300));
        third.socket().close();
        Dial fourth = relay.next();
        assertEquals(List.of(1, 2, 1), failures);
        fourth.socket().close();
        relay.next();
        assertEquals(List.of(1, 2, 1, 2), failures);
    }

    @Test
    void aRefusedUpgradeBacksOff() throws Exception {
        HttpServer origin = origin(TestSupport.echo());
        FakeRelay relay = relay();
        relay.answer = n -> 401;
        Duration wait = Duration.ofMillis(300);
        start(MicroProxy.bootstrap().withAgent(agent(origin, relay).connections(1).backoff(RetryBackoff.fixed(wait))
                .build()));
        // Each dial sends its upgrade and is refused; the next comes only after the wait.
        TestSupport.eventually("four refused upgrades", () -> relay.upgrades.get() >= 4);
        List<Long> at = List.copyOf(relay.dialNanos).subList(0, 4);
        for (int i = 1; i < at.size(); i++) {
            long gap = at.get(i) - at.get(i - 1);
            assertTrue(gap >= wait.toNanos(), "dial " + i + " came " + gap / 1_000_000 + " ms after the one before");
        }
        assertTrue(relay.accepted.isEmpty());
    }

    @Test
    void aRelayWithoutAValidCertificateNeverSeesTheToken() throws Exception {
        HttpServer origin = origin(TestSupport.echo());
        // Signed by another CA, and by the right CA for another name.
        FakeRelay untrusted = relay(CertificateAuthority.generate("other CA").serverContext("localhost", "127.0.0.1"));
        FakeRelay wrongName = relay(CA.serverContext("relay.other.test"));
        start(MicroProxy.bootstrap().withAgent(agent(origin, untrusted, wrongName).connections(2).build()));
        TestSupport.eventually("both relays dialed twice",
                () -> untrusted.failedHandshakes.get() >= 2 && wrongName.failedHandshakes.get() >= 2);
        assertEquals(0, untrusted.upgrades.get());
        assertEquals(0, wrongName.upgrades.get());
    }

    @Test
    void stoppingSendsGoAwayAndTheStreamInFlightFinishes() throws Exception {
        CountDownLatch entered = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        HttpServer origin = origin(exchange -> {
            entered.countDown();
            try {
                release.await(10, TimeUnit.SECONDS);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            byte[] body = "done".getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(200, body.length);
            exchange.getResponseBody().write(body);
            exchange.close();
        });
        FakeRelay relay = relay();
        HttpProxyServer proxy = start(MicroProxy.bootstrap().withDrainTime(Duration.ofSeconds(10))
                .withAgent(agent(origin, relay).connections(1).build()));
        H2TestClient h2 = relayClient(relay.next());
        h2.get(1, "/slow");
        assertTrue(entered.await(10, TimeUnit.SECONDS));

        Thread stopper = Thread.ofVirtual().start(proxy::stop);
        Frame.GoAway goAway = h2.awaitGoAway();
        assertEquals(1, goAway.lastStreamId());
        release.countDown();
        H2TestClient.Response r = h2.response(1);
        assertEquals(200, r.status());
        assertEquals("done", r.text());
        h2.close();
        stopper.join(10_000);
        assertFalse(stopper.isAlive(), "stop() returned");
        assertEquals(ServerState.STOPPED, proxy.state());
        assertEquals(1, relay.dialNanos.size(), "no tunnel was dialed after the stop");
    }

    @Test
    void aSilentRelayIsRedialedAfterTheIdleTimeout() throws Exception {
        HttpServer origin = origin(TestSupport.echo());
        FakeRelay relay = relay();
        start(MicroProxy.bootstrap().withIdleConnectionTimeout(Duration.ofMillis(500))
                .withAgent(agent(origin, relay).connections(1).build()));
        H2TestClient h2 = relayClient(relay.next());
        // The relay sends nothing more: the agent's side goes away, and dials again.
        assertNotNull(h2.awaitGoAway());
        assertNotNull(relay.next());
    }

    @Test
    void theRelaysPingsKeepAnIdleTunnelOpen() throws Exception {
        HttpServer origin = origin(TestSupport.echo());
        FakeRelay relay = relay();
        start(MicroProxy.bootstrap().withIdleConnectionTimeout(Duration.ofMillis(500))
                .withAgent(agent(origin, relay).connections(1).build()));
        H2TestClient h2 = relayClient(relay.next());
        // Three idle timeouts' worth of nothing but PINGs, each acknowledged.
        long until = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(1500);
        long n = 0;
        while (System.nanoTime() - until < 0) {
            h2.ping(++n);
            long sent = n;
            Frame.Ping ack = (Frame.Ping) h2.awaitFrame(f -> f instanceof Frame.Ping p && p.ack() && p.opaqueData() == sent);
            assertNotNull(ack);
            Thread.sleep(100); // the pace of the relay's keepalive, not a synchronization
        }
        assertTrue(h2.pending.stream().noneMatch(f -> f instanceof Frame.GoAway), "no GOAWAY while pinged");
        h2.get(1, "/still-open");
        assertEquals(200, h2.response(1).status());
        assertEquals(1, relay.dialNanos.size());
    }

    @Test
    void theAgentsListenerIsOnLoopbackServingH2cAndLiveAnswers() throws Exception {
        HttpServer origin = origin(TestSupport.echo());
        FakeRelay relay = relay();
        HttpProxyServer proxy = start(MicroProxy.bootstrap().withAdmin(new InetSocketAddress(TestSupport.LOOPBACK, 0))
                .withAgent(agent(origin, relay).connections(1).build()));
        InetSocketAddress listener = proxy.getListenAddress();
        assertTrue(listener.getAddress().isLoopbackAddress(), listener.toString());
        assertTrue(listener.getPort() > 0 && listener.getPort() != 8080, listener.toString());
        // It serves the target with HTTP/2 prior knowledge, as the tunnels do, and nothing else.
        try (H2TestClient local = H2TestClient.cleartext(listener, "localhost").handshake()) {
            local.get(1, "/local");
            assertEquals(200, local.response(1).status());
        }
        String http1 = TestSupport.rawExchange(listener, "GET /local HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
        assertFalse(http1.startsWith("HTTP/1.1 200"), http1);

        relay.next();
        java.net.http.HttpResponse<String> live = TestSupport.get(java.net.http.HttpClient.newHttpClient(),
                "http://127.0.0.1:" + proxy.getAdminAddress().getPort() + "/live");
        assertEquals(200, live.statusCode());
        assertEquals("ALIVE\n", live.body());
    }

    @Test
    void aGivenPortOrAddressIsKept() throws Exception {
        HttpServer origin = origin(TestSupport.echo());
        FakeRelay relay = relay();
        HttpProxyServer proxy = start(MicroProxy.bootstrap().withPort(0).withAllowLocalOnly(false)
                .withAgent(agent(origin, relay).connections(1).build()));
        assertTrue(proxy.getListenAddress().getAddress().isAnyLocalAddress(), proxy.getListenAddress().toString());
    }

    @Test
    void anAgentsListenerHasNoTls() {
        String e = org.junit.jupiter.api.Assertions.assertThrows(IllegalStateException.class, () -> MicroProxy
                .bootstrap().withSslContextSource(new org.microproxy.tls.SelfSignedSslContextSource())
                .withAgent(AgentOptions.builder().relay(URI.create("https://relay.example.com")).backend("notebooks")
                        .target(ReverseProxyMode.parse("http://localhost:8080")).build())
                .start()).getMessage();
        assertTrue(e.contains("no TLS of its own"), e);
    }

    // ---- configuration the upgrade cannot carry ---------------------------------------------------

    /** The agent's log records, while the test runs. */
    private List<java.util.logging.LogRecord> agentLog() {
        java.util.logging.Logger logger = java.util.logging.Logger.getLogger("org.microproxy.impl.TunnelAgent");
        List<java.util.logging.LogRecord> records = new CopyOnWriteArrayList<>();
        java.util.logging.Handler handler = new java.util.logging.Handler() {
            @Override
            public void publish(java.util.logging.LogRecord record) {
                records.add(record);
            }

            @Override
            public void flush() {}

            @Override
            public void close() {}
        };
        logger.addHandler(handler);
        closeAfter.add(() -> logger.removeHandler(handler));
        return records;
    }

    @Test
    void aTokenTheUpgradeCannotCarryIsAConfigurationErrorAndNothingIsDialed() throws Exception {
        List<java.util.logging.LogRecord> log = agentLog();
        HttpServer origin = origin(TestSupport.echo());
        FakeRelay relay = relay();
        // Not token68 three times (a space), then a valid token: the supplier is asked for each dial.
        AtomicInteger asked = new AtomicInteger();
        List<Integer> failures = new CopyOnWriteArrayList<>();
        start(TunnelProbe.recordingBackoff(MicroProxy.bootstrap().withAgent(agent(origin, relay).connections(1)
                .token(() -> asked.incrementAndGet() <= 3 ? "not a t0ken" : TOKEN).build()),
                failures, n -> Duration.ofMillis(20), Duration.ofSeconds(10)));

        Dial d = relay.next();
        assertEquals(TOKEN, d.upgrade().bearerToken());
        // Each bad token counted as a failure, with no connection made for it.
        assertEquals(List.of(1, 2, 3), failures);
        assertEquals(1, relay.dialNanos.size(), "only the dial with a valid token reached the relay");
        List<String> warnings = log.stream().filter(r -> r.getLevel() == java.util.logging.Level.WARNING)
                .map(r -> new java.util.logging.SimpleFormatter().formatMessage(r)).toList();
        assertEquals(3, warnings.stream().filter(w -> w.contains("invalid bearer token")).count(), warnings.toString());
        assertTrue(warnings.stream().noneMatch(w -> w.contains("t0ken")), "the token is never logged: " + warnings);
    }

    // ---- several relays ----------------------------------------------------------------------------

    @Test
    void aTunnelThatMovedToAnotherRelayGoesBackOnceItsRelayAnswers() throws Exception {
        HttpServer origin = origin(TestSupport.echo());
        FakeRelay a = relay();
        FakeRelay b = relay();
        start(MicroProxy.bootstrap().withAgent(agent(origin, a, b).connections(2).build()));
        Dial onA = a.next();
        Dial onB = b.next();

        // Relay A restarts: it closes its tunnel and refuses for a while. Its tunnel's loop dials
        // on, and after the refusal reaches relay B, so the backend keeps two tunnels.
        java.util.concurrent.atomic.AtomicBoolean down = new java.util.concurrent.atomic.AtomicBoolean(true);
        a.answer = n -> down.get() ? 503 : 101;
        onA.socket().close();
        TestSupport.eventually("relay A to have refused a tunnel", () -> a.upgrades.get() >= 2);
        Dial movedToB = b.next();
        H2TestClient moved = relayClient(movedToB);

        // Relay A is back: the moved tunnel returns to it, and the one on B gets GOAWAY.
        down.set(false);
        Dial backOnA = a.next();
        assertNotNull(moved.awaitGoAway());
        H2TestClient h2 = relayClient(backOnA);
        h2.get(1, "/back");
        assertEquals(200, h2.response(1).status());
        // B's own tunnel is untouched.
        H2TestClient own = relayClient(onB);
        own.get(1, "/own");
        assertEquals(200, own.response(1).status());
    }

    // ---- the agent's own keepalive -----------------------------------------------------------------

    @Test
    void aRelayThatGoesSilentIsPingedAndRedialedWithNoIdleTimeoutAndAStreamOpen() throws Exception {
        CountDownLatch release = new CountDownLatch(1);
        closeAfter.add(release::countDown);
        CountDownLatch entered = new CountDownLatch(1);
        HttpServer origin = origin(exchange -> {
            entered.countDown();
            try {
                release.await(30, TimeUnit.SECONDS);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            exchange.sendResponseHeaders(204, -1);
            exchange.close();
        });
        FakeRelay relay = relay();
        start(TunnelProbe.keepalive(MicroProxy.bootstrap().withIdleConnectionTimeout(Duration.ZERO)
                .withAgent(agent(origin, relay).connections(1).build()),
                Duration.ofMillis(300), Duration.ofMillis(300)));
        H2TestClient h2 = relayClient(relay.next());
        // A long poll: the stream stays open while nothing crosses the tunnel.
        h2.get(1, "/long-poll");
        assertTrue(entered.await(10, TimeUnit.SECONDS));

        // The relay goes silent: the agent pings it, gets no answer, closes the tunnel and dials again.
        Frame.Ping ping = (Frame.Ping) h2.awaitFrame(f -> f instanceof Frame.Ping p && !p.ack());
        assertNotNull(ping);
        assertNotNull(relay.next());
    }

    @Test
    void aRelayThatAnswersTheAgentsPingsKeepsItsTunnel() throws Exception {
        HttpServer origin = origin(TestSupport.echo());
        FakeRelay relay = relay();
        start(TunnelProbe.keepalive(MicroProxy.bootstrap().withIdleConnectionTimeout(Duration.ZERO)
                .withAgent(agent(origin, relay).connections(1).build()),
                Duration.ofMillis(200), Duration.ofMillis(300)));
        H2TestClient h2 = relayClient(relay.next());
        // Each silence brings one PING, and the acknowledgement keeps the tunnel open.
        for (int i = 0; i < 4; i++) {
            Frame.Ping ping = (Frame.Ping) h2.awaitFrame(f -> f instanceof Frame.Ping p && !p.ack());
            h2.writer.writePing(true, ping.opaqueData());
            h2.writer.flush();
        }
        h2.get(1, "/still-open");
        assertEquals(200, h2.response(1).status());
        assertEquals(1, relay.dialNanos.size());
    }
}

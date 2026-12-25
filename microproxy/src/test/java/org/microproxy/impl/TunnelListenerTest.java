package org.microproxy.impl;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.UncheckedIOException;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.BooleanSupplier;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocket;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.microproxy.ClientDetails;
import org.microproxy.HttpProxyServer;
import org.microproxy.HttpProxyServerBootstrap;
import org.microproxy.MicroProxy;
import org.microproxy.RelayOptions;
import org.microproxy.SslContextSource;
import org.microproxy.TestBootstrap;
import org.microproxy.TestSupport;
import org.microproxy.TunnelAuthenticator;
import org.microproxy.TunnelHello;
import org.microproxy.TunnelPrincipal;
import org.microproxy.TunnelTestAgent;
import org.microproxy.TunnelTokens;
import org.microproxy.http.DefaultHttpRequest;
import org.microproxy.http.HttpMethod;
import org.microproxy.http.HttpResponse;
import org.microproxy.http.HttpVersion;
import org.microproxy.tls.CertificateAuthority;

/**
 * A relay's tunnel port ({@link TunnelListener}) and its tunnels ({@link TunnelRegistry}), with
 * fake agents that dial the port, upgrade, and serve HTTP/2 on the connection ({@link
 * TunnelTestAgent}): the registry's streams are driven directly, as the relay's user requests
 * will drive them.
 */
class TunnelListenerTest {

    private static final CertificateAuthority CA = CertificateAuthority.generate("tunnel-test-ca");
    private static final SSLContext SERVER_TLS = CA.serverContext("localhost");
    private static final SslContextSource RELAY_TLS = () -> SERVER_TLS;
    private static final SSLContext AGENT_TLS = CA.clientContext();
    private static final String TOKEN = "n0tebooks-t0ken";
    private static final TunnelTokens TOKENS = TunnelTokens.parse("notebooks=" + TOKEN + "\nother=0ther-t0ken", "test");

    private final List<AutoCloseable> closing = new CopyOnWriteArrayList<>();
    private final List<HttpProxyServer> servers = new CopyOnWriteArrayList<>();

    @AfterEach
    void tearDown() throws Exception {
        for (AutoCloseable c : closing) c.close();
        servers.forEach(HttpProxyServer::abort);
    }

    // ---- helpers -------------------------------------------------------------------------------

    private static RelayOptions.Builder options() {
        return RelayOptions.builder().authenticator(TOKENS).tunnelPort(0).tls(RELAY_TLS);
    }

    private TunnelListener relay(RelayOptions.Builder options) {
        return relay(options, TestBootstrap.bootstrap().withPort(0));
    }

    private TunnelListener relay(RelayOptions.Builder options, HttpProxyServerBootstrap bootstrap) {
        HttpProxyServer server = bootstrap.withRelay(options.build()).start();
        servers.add(server);
        return (TunnelListener) ((DefaultHttpProxyServer) server).tunnel;
    }

    /** A connection to the tunnel port, with TLS unless {@code plain}. */
    private Socket dial(TunnelListener relay, boolean plain) throws IOException {
        Socket s = new Socket(TestSupport.LOOPBACK, relay.address().getPort());
        closing.add(s);
        if (plain) return s;
        SSLSocket tls = (SSLSocket) AGENT_TLS.getSocketFactory().createSocket(s, "localhost", relay.address().getPort(), true);
        closing.add(tls);
        tls.setUseClientMode(true);
        tls.startHandshake();
        return tls;
    }

    /** Asks to upgrade; returns the relay's status (101, or the refusal's). */
    private static int upgrade(Socket s, String backend, String token) throws IOException {
        s.setSoTimeout(20_000);
        TunnelHandshake.writeRequest(s.getOutputStream(), "localhost", TunnelHandshake.PATH, backend, token);
        try {
            TunnelHandshake.readResponse(s.getInputStream());
            return 101;
        } catch (TunnelHandshake.RefusedException e) {
            return e.status();
        }
    }

    /** A fake agent of {@code backend}, connected and serving: the tunnel is up once this returns. */
    private TunnelTestAgent agent(TunnelListener relay, String name, String backend, String token, long maxStreams)
            throws IOException {
        int before = relay.registry().tunnels(backend).size();
        Socket s = dial(relay, false);
        assertEquals(101, upgrade(s, backend, token));
        TunnelTestAgent agent = new TunnelTestAgent(name, maxStreams);
        closing.add(agent);
        agent.serve(s);
        await("the tunnel of " + name, () -> relay.registry().tunnels(backend).size() == before + 1);
        return agent;
    }

    private TunnelTestAgent agent(TunnelListener relay, String name) throws IOException {
        return agent(relay, name, "notebooks", TOKEN, -1);
    }

    private static ClientFlowContext flow() {
        ClientDetails details = new ClientDetails();
        details.setClientAddress(new InetSocketAddress(TestSupport.LOOPBACK, 1));
        return new ClientFlowContext(1, details::getClientAddress, () -> null, details);
    }

    /** Sends a GET for {@code path} on {@code stream}; the request is then the agent's. */
    private static void send(ServerConnection stream, String path) throws IOException {
        DefaultHttpRequest request = new DefaultHttpRequest(HttpVersion.HTTP_1_1, HttpMethod.GET, path);
        request.headers().set("Host", "notebooks.relay.test");
        stream.writeRequestHead(request, false, false);
    }

    /** The answer on {@code stream}: its status and body. */
    private static String answer(ServerConnection stream) throws IOException {
        stream.awaitResponseHead();
        HttpResponse response = stream.readResponse(new HttpCodec.Limits(4096, 8192, 8192));
        try (InputStream body = stream.responseBody(null, null).asInputStream()) {
            return response.status().code() + " " + new String(body.readAllBytes(), StandardCharsets.UTF_8);
        } finally {
            stream.close();
        }
    }

    private static String get(TunnelRegistry registry, String backend, String path) throws IOException {
        ServerConnection stream = registry.stream(backend, flow(), "[test] ", false);
        assertNotNull(stream, "a stream for " + backend);
        send(stream, path);
        return answer(stream);
    }

    /** Waits up to 20 seconds for {@code condition}, which the relay's threads make true. */
    private static void await(String what, BooleanSupplier condition) {
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(20);
        while (!condition.getAsBoolean()) {
            if (System.nanoTime() - deadline > 0) throw new AssertionError("timed out waiting for " + what);
            try {
                Thread.sleep(5);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new AssertionError("interrupted waiting for " + what);
            }
        }
    }

    /** Waits up to 20 seconds for {@code latch}, as an authenticator that holds an upgrade does. */
    private static void awaitQuietly(CountDownLatch latch) {
        try {
            TestSupport.await(latch, 20, TimeUnit.SECONDS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    /** Reads until the relay closes the connection; what it sent. */
    private static String readToEnd(Socket s) throws IOException {
        s.setSoTimeout(20_000);
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        InputStream in = s.getInputStream();
        byte[] buf = new byte[512];
        try {
            for (int n; (n = in.read(buf)) >= 0; ) out.write(buf, 0, n);
        } catch (java.net.SocketTimeoutException e) {
            throw e;
        } catch (IOException e) {
            // reset, or TLS ended without close_notify: closed all the same
        }
        return out.toString(StandardCharsets.ISO_8859_1);
    }

    // ---- the upgrade ---------------------------------------------------------------------------

    @Test
    void anAgentUpgradesAndTheRegistryGivesAStreamThatCompletesAGet() throws Exception {
        TunnelListener relay = relay(options());
        TunnelTestAgent agent = agent(relay, "agent-1");
        TunnelRegistry registry = relay.registry();
        assertTrue(registry.hasAgents("notebooks"));
        assertEquals(1, registry.tunnels("notebooks").size());
        assertEquals("200 agent-1 GET /hello?x=1", get(registry, "notebooks", "/hello?x=1"));
        assertEquals(1, agent.streams());
        List<TunnelRegistry.Agent> listed = registry.snapshot();
        assertEquals(1, listed.size());
        assertEquals("notebooks", listed.getFirst().backend());
        assertEquals("test#1", listed.getFirst().agentId());
        assertEquals(TestSupport.LOOPBACK, listed.getFirst().remoteAddress().getAddress());
        assertFalse(listed.getFirst().goingAway());
    }

    @Test
    void aBadOrMissingTokenGets401AndNoTunnel() throws Exception {
        TunnelListener relay = relay(options());
        Socket s = dial(relay, false);
        assertEquals(401, upgrade(s, "notebooks", "wr0ng-t0ken"));
        assertEquals("401 Unauthorized\n", readToEnd(s), "the refusal's body, then the relay closed the connection");
        assertEquals(401, upgrade(dial(relay, false), "notebooks", null));
        // A token of another backend is no token of this one.
        assertEquals(401, upgrade(dial(relay, false), "notebooks", "0ther-t0ken"));
        assertFalse(relay.registry().hasAgents("notebooks"));
        assertFalse(relay.registry().hasAgents("other"));
        assertEquals(List.of(), relay.registry().snapshot());
    }

    @Test
    void anAgentVouchedForAnotherBackendGets403() throws Exception {
        // An embedder's authenticator that knows the agent, but for its own backend, whatever
        // backend the request names.
        TunnelAuthenticator byToken = hello -> "a-t0ken".equals(hello.bearerToken()) ? new TunnelPrincipal("a", "agent-a") : null;
        TunnelListener relay = relay(options().authenticator(byToken));
        assertEquals(403, upgrade(dial(relay, false), "b", "a-t0ken"));
        assertFalse(relay.registry().hasAgents("a"));
        assertFalse(relay.registry().hasAgents("b"));
        // For its own backend it is let in.
        agent(relay, "agent-a", "a", "a-t0ken", -1);
        assertTrue(relay.registry().hasAgents("a"));
        assertFalse(relay.registry().hasAgents("b"));
    }

    @Test
    void anAuthenticatorThatThrowsRefusesWith401() throws Exception {
        TunnelListener relay = relay(options().authenticator(hello -> {
            throw new IllegalStateException("token store down");
        }));
        assertEquals(401, upgrade(dial(relay, false), "notebooks", TOKEN));
        assertFalse(relay.registry().hasAgents("notebooks"));
    }

    @Test
    void theAuthenticatorSeesTheHelloOfTheAgent() throws Exception {
        List<TunnelHello> hellos = new CopyOnWriteArrayList<>();
        TunnelListener relay = relay(options().authenticator(hello -> {
            hellos.add(hello);
            return TOKENS.authenticate(hello);
        }));
        agent(relay, "agent-1");
        TunnelHello hello = hellos.getFirst();
        assertEquals("notebooks", hello.backend());
        assertEquals("Bearer " + TOKEN, hello.authorization());
        assertEquals(TestSupport.LOOPBACK, hello.remoteAddress().getAddress());
        assertNotNull(hello.sslSession(), "the TLS session, for client certificates");
    }

    @Test
    void malformedUpgradesAreRefusedWithTheHandshakesStatus() throws Exception {
        TunnelListener relay = relay(options());
        Socket s = dial(relay, false);
        TestSupport.write(s.getOutputStream(), "GET /elsewhere HTTP/1.1\r\nHost: x\r\n\r\n");
        assertTrue(readToEnd(s).startsWith("HTTP/1.1 404 "));
        s = dial(relay, false);
        TestSupport.write(s.getOutputStream(), "GET " + TunnelHandshake.PATH + " HTTP/1.1\r\nHost: x\r\n"
                + "MicroProxy-Backend: notebooks\r\nAuthorization: Bearer " + TOKEN + "\r\n\r\n");
        assertTrue(readToEnd(s).startsWith("HTTP/1.1 426 "), "no Upgrade");
        assertFalse(relay.registry().hasAgents("notebooks"));
    }

    @Test
    void aConfiguredTunnelPathIsTheOneAgentsMustAskFor() throws Exception {
        TunnelListener relay = relay(options().tunnelPath("/agents/up"));
        assertEquals(404, upgrade(dial(relay, false), "notebooks", TOKEN), "the default path is not served");
        Socket s = dial(relay, false);
        TunnelHandshake.writeRequest(s.getOutputStream(), "localhost", "/agents/up", "notebooks", TOKEN);
        TunnelHandshake.readResponse(s.getInputStream());
    }

    // ---- TLS ----------------------------------------------------------------------------------

    @Test
    void aRelayWithoutTlsForAgentsDoesNotStartUnlessATestAllowsPlaintext() throws Exception {
        String e = assertThrows(IllegalStateException.class, () -> TestBootstrap.bootstrap().withPort(0)
                .withRelay(RelayOptions.builder().authenticator(TOKENS).tunnelPort(0).build()).start()).getMessage();
        assertTrue(e.contains("only inside TLS"), e);
        // Built directly, without the bootstrap's check, it refuses all the same.
        HttpProxyServer plain = TestBootstrap.bootstrap().withPort(0).start();
        servers.add(plain);
        String direct = assertThrows(IllegalStateException.class, () -> new TunnelListener((DefaultHttpProxyServer) plain,
                RelayOptions.builder().authenticator(TOKENS).tunnelPort(0).build())).getMessage();
        assertTrue(direct.contains("only inside TLS"), direct);

        TunnelListener relay = relay(RelayOptions.builder().authenticator(TOKENS).tunnelPort(0).allowPlaintextForTests(true));
        Socket s = dial(relay, true);
        assertEquals(101, upgrade(s, "notebooks", TOKEN));
        TunnelTestAgent agent = new TunnelTestAgent("plain", -1);
        closing.add(agent);
        agent.serve(s);
        await("the plaintext tunnel", () -> relay.registry().hasAgents("notebooks"));
        assertEquals("200 plain GET /", get(relay.registry(), "notebooks", "/"));
    }

    @Test
    void aTlsTunnelPortRefusesAPlaintextUpgrade() throws Exception {
        TunnelListener relay = relay(options());
        Socket s = dial(relay, true);
        TunnelHandshake.writeRequest(s.getOutputStream(), "localhost", TunnelHandshake.PATH, "notebooks", TOKEN);
        String answered = readToEnd(s);
        assertFalse(answered.contains("101"), answered);
        assertFalse(relay.registry().hasAgents("notebooks"));
    }

    @Test
    void theListenersTlsServesAgentsWhenTheRelayHasNoneOfItsOwn() throws Exception {
        TunnelListener relay = relay(RelayOptions.builder().authenticator(TOKENS).tunnelPort(0),
                TestBootstrap.bootstrap().withPort(0).withSslContextSource(RELAY_TLS));
        agent(relay, "agent-1");
        assertEquals("200 agent-1 GET /", get(relay.registry(), "notebooks", "/"));
    }

    // ---- unauthenticated upgrades: the head timeout and the per-address limit ----------------

    @Test
    void anAgentThatSaysNothingIsClosedAfterTheRequestHeadTimeout() throws Exception {
        TunnelListener relay = relay(options(), TestBootstrap.bootstrap().withPort(0)
                .withRequestHeadTimeout(Duration.ofMillis(300)));
        long start = System.nanoTime();
        Socket silent = dial(relay, false);
        assertEquals("", readToEnd(silent));
        long elapsed = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - start);
        assertTrue(elapsed >= 250, "closed after " + elapsed + " ms, not before the timeout");
        assertFalse(relay.registry().hasAgents("notebooks"));
    }

    @Test
    void anAgentThatSendsItsHeadSlowlyIsClosedAtTheTimeoutNotJustWhenItPauses() throws Exception {
        warmTls();
        TunnelListener relay = relay(options(), TestBootstrap.bootstrap().withPort(0)
                .withRequestHeadTimeout(Duration.ofMillis(500)));
        Socket slow = dial(relay, false);
        OutputStream out = slow.getOutputStream();
        byte[] head = ("GET " + TunnelHandshake.PATH + " HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\n"
                + "Upgrade: microproxy-tunnel/1\r\nAuthorization: Bearer " + TOKEN + "\r\nMicroProxy-Backend: notebooks\r\n\r\n")
                .getBytes(StandardCharsets.US_ASCII);
        long start = System.nanoTime();
        boolean closed = false;
        // A byte every 50 ms: well within any read timeout, and the whole head would take > 7 s.
        for (int i = 0; i < head.length && !closed; i++) {
            try {
                out.write(head[i]);
                out.flush();
                Thread.sleep(50);
            } catch (IOException e) {
                closed = true;
            }
        }
        if (!closed) fail("the slow head was let through: " + readToEnd(slow));
        long elapsed = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - start);
        assertTrue(elapsed < 5_000, "closed after " + elapsed + " ms");
        assertFalse(relay.registry().hasAgents("notebooks"));
    }

    @Test
    void anAgentPastTheHeadTimeoutIsCutOffThoughNoneOfTheRelaysThreadsCanRun() throws Exception {
        assumePinningHoldsCarriers();
        assumeTestHooks();
        warmTls();
        TunnelListener relay = relay(options(), TestBootstrap.bootstrap().withPort(0)
                .withRequestHeadTimeout(Duration.ofMillis(500)));
        java.util.Set<Integer> armed = java.util.concurrent.ConcurrentHashMap.newKeySet();
        relay.headDeadlineArmed = socket -> armed.add(socket.getPort());
        Socket agent = dial(relay, false);
        OutputStream out = agent.getOutputStream();
        out.write("GET ".getBytes(StandardCharsets.US_ASCII));
        out.flush();
        // Its deadline armed before the carriers are held, or the upgrade would never arm it.
        TestSupport.eventually("the head's deadline", () -> armed.contains(agent.getLocalPort()));
        // The upgrade's thread, blocked reading the head, cannot run again.
        CountDownLatch release = holdCarriers();
        try {
            assertCutOff(agent);
        } finally {
            release.countDown();
        }
    }

    @Test
    void anAgentPastTheTlsHandshakeTimeoutIsCutOffThoughNoneOfTheRelaysThreadsCanRun() throws Exception {
        assumePinningHoldsCarriers();
        assumeTestHooks();
        java.util.Set<Integer> armed = java.util.concurrent.ConcurrentHashMap.newKeySet();
        java.util.function.Consumer<Socket> before = Tls.deadlineArmed;
        Tls.deadlineArmed = socket -> armed.add(socket.getPort());
        Socket agent;
        try {
            TunnelListener relay = relay(options(), TestBootstrap.bootstrap().withPort(0)
                    .withRequestHeadTimeout(Duration.ZERO).withTlsHandshakeTimeout(Duration.ofMillis(500)));
            agent = dial(relay, true);
            // The start of a TLS record: the relay's handshake waits for the rest.
            agent.getOutputStream().write(new byte[] {0x16, 0x03, 0x01});
            agent.getOutputStream().flush();
            // Its deadline armed before the carriers are held, or the handshake would never start.
            TestSupport.eventually("the handshake's deadline", () -> armed.contains(agent.getLocalPort()));
        } finally {
            Tls.deadlineArmed = before;
        }
        // The handshake's thread, blocked reading the record, cannot run again.
        CountDownLatch release = holdCarriers();
        try {
            assertCutOff(agent);
        } finally {
            release.countDown();
        }
    }

    /**
     * Holding carriers takes a virtual thread pinned while it waits, as one in a {@code synchronized}
     * block is before JDK 24 (JEP 491): on later JDKs it is not, and the tests that need it are skipped.
     */
    /** The deadline hooks are called only with {@code -Dmicroproxy.testHooks=true}, as the build's tests run. */
    private static void assumeTestHooks() {
        org.junit.jupiter.api.Assumptions.assumeTrue(Tls.TEST_HOOKS, "run without -Dmicroproxy.testHooks=true");
    }

    private static void assumePinningHoldsCarriers() {
        org.junit.jupiter.api.Assumptions.assumeTrue(Runtime.version().feature() < 24,
                "a virtual thread waiting in synchronized keeps its carrier only before JDK 24");
    }

    /**
     * Holds every carrier of virtual threads, as when other work takes them all: no virtual
     * thread runs again until the latch returned is counted down.
     */
    private static CountDownLatch holdCarriers() throws InterruptedException {
        int carriers = Integer.getInteger("jdk.virtualThreadScheduler.parallelism",
                Runtime.getRuntime().availableProcessors());
        CountDownLatch held = new CountDownLatch(carriers);
        CountDownLatch release = new CountDownLatch(1);
        for (int i = 0; i < carriers; i++) {
            Object lock = new Object();
            Thread.ofVirtual().start(() -> {
                synchronized (lock) { // pinned: waiting here keeps the carrier
                    held.countDown();
                    try {
                        release.await();
                    } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                    }
                }
            });
        }
        if (!held.await(20, TimeUnit.SECONDS)) {
            release.countDown();
            fail("the carriers were not all held");
        }
        return release;
    }

    /** The relay ends the agent's connection, and takes no more of its bytes. */
    private static void assertCutOff(Socket agent) throws Exception {
        OutputStream out = agent.getOutputStream();
        CountDownLatch ended = new CountDownLatch(1);
        Thread.ofPlatform().daemon().start(() -> {
            try {
                InputStream in = agent.getInputStream();
                while (in.read() >= 0) {
                    // the relay says nothing
                }
            } catch (IOException e) {
                // reset: ended all the same
            }
            ended.countDown();
        });
        assertTrue(ended.await(20, TimeUnit.SECONDS), "the relay did not end the connection");
        // The relay takes no more of the agent's bytes: it does not wait for its thread to
        // run again to let the connection go.
        assertTimeoutPreemptively(Duration.ofSeconds(20), () -> assertThrows(IOException.class, () -> {
            while (true) {
                out.write('a');
                out.flush();
            }
        }));
    }

    /**
     * A TLS handshake with a relay, so that this JVM's first one is not one a short request head
     * timeout bounds: the deadline counts from the connection, handshake included.
     */
    private void warmTls() throws IOException {
        dial(relay(options(), TestBootstrap.bootstrap().withPort(0)), false).close();
    }

    private static void fail(String message) {
        throw new AssertionError(message);
    }

    @Test
    void anAddressWhoseUpgradesKeepFailingGets429WithoutTheAuthenticator() throws Exception {
        AtomicInteger asked = new AtomicInteger();
        TunnelListener relay = relay(options().maxUpgradeAttemptsPerAddress(3).authenticator(hello -> {
            asked.incrementAndGet();
            return TOKENS.authenticate(hello);
        }));
        // An upgrade that succeeds does not count.
        agent(relay, "agent-1");
        assertEquals(1, asked.get());
        for (int i = 0; i < 3; i++) assertEquals(401, upgrade(dial(relay, false), "notebooks", "wr0ng-t0ken"));
        assertEquals(4, asked.get());
        // The fourth attempt, with the right token, is refused before the authenticator sees it.
        assertEquals(429, upgrade(dial(relay, false), "notebooks", TOKEN));
        assertEquals(4, asked.get());
        assertEquals(1, relay.registry().tunnels("notebooks").size());
        // So is a malformed one.
        Socket s = dial(relay, false);
        TestSupport.write(s.getOutputStream(), "GET /elsewhere HTTP/1.1\r\nHost: x\r\n\r\n");
        assertTrue(readToEnd(s).startsWith("HTTP/1.1 429 "));
    }

    @Test
    void timeoutsAndMalformedUpgradesCountTowardsTheLimit() throws Exception {
        TunnelListener relay = relay(options().maxUpgradeAttemptsPerAddress(2), TestBootstrap.bootstrap().withPort(0)
                .withRequestHeadTimeout(Duration.ofMillis(200)));
        assertEquals("", readToEnd(dial(relay, false)), "silent: closed at the head timeout");
        await("the timeout counted", () -> relay.failedUpgrades(TestSupport.LOOPBACK) == 1);
        Socket s = dial(relay, false);
        TestSupport.write(s.getOutputStream(), "GET /elsewhere HTTP/1.1\r\nHost: x\r\n\r\n");
        assertTrue(readToEnd(s).startsWith("HTTP/1.1 404 "));
        assertEquals(2, relay.failedUpgrades(TestSupport.LOOPBACK));
        assertEquals(429, upgrade(dial(relay, false), "notebooks", TOKEN));
        assertEquals(2, relay.failedUpgrades(TestSupport.LOOPBACK), "a 429 is the relay's, not counted");
    }

    @Test
    void aFailedTlsHandshakeCountsTowardsTheLimit() throws Exception {
        TunnelListener relay = relay(options().maxUpgradeAttemptsPerAddress(1));
        Socket s = dial(relay, true);
        TestSupport.write(s.getOutputStream(), "not TLS at all\r\n\r\n");
        readToEnd(s);
        await("the failed handshake counted", () -> relay.failedUpgrades(TestSupport.LOOPBACK) == 1);
        assertEquals(429, upgrade(dial(relay, false), "notebooks", TOKEN));
    }

    @Test
    void theLimitCountsPerAddressInWindowsOfAMinute() {
        TunnelListener relay = relay(options().maxUpgradeAttemptsPerAddress(2));
        long[] now = {0};
        TunnelListener.Attempts attempts = relay.new Attempts(() -> now[0]);
        InetSocketAddress a = new InetSocketAddress("192.0.2.1", 1000);
        InetSocketAddress aOtherPort = new InetSocketAddress("192.0.2.1", 2000);
        InetSocketAddress b = new InetSocketAddress("192.0.2.2", 1000);
        attempts.failed(a);
        assertFalse(attempts.blocked(a));
        attempts.failed(aOtherPort);
        assertTrue(attempts.blocked(a), "an address, whatever its port");
        assertFalse(attempts.blocked(b));
        now[0] = TunnelListener.ATTEMPT_WINDOW_NANOS - 1;
        assertTrue(attempts.blocked(a), "for the rest of the minute");
        now[0] = TunnelListener.ATTEMPT_WINDOW_NANOS;
        assertFalse(attempts.blocked(a), "a minute after the first failure");
        attempts.failed(a);
        assertFalse(attempts.blocked(a), "a new window counts from 1");
    }

    @Test
    void concurrentUpgradesOfOneAddressReachTheAuthenticatorNoMoreThanTheLimit() throws Exception {
        int limit = 3;
        int connections = 20;
        AtomicInteger asked = new AtomicInteger();
        CountDownLatch release = new CountDownLatch(1);
        TunnelListener relay = relay(options().maxUpgradeAttemptsPerAddress(limit).authenticator(hello -> {
            asked.incrementAndGet();
            awaitQuietly(release);
            return TOKENS.authenticate(hello);
        }));
        List<Integer> statuses = new CopyOnWriteArrayList<>();
        AtomicInteger closed = new AtomicInteger();
        List<Thread> threads = new ArrayList<>();
        try {
            for (int i = 0; i < connections; i++) {
                threads.add(Thread.ofVirtual().start(() -> {
                    try {
                        statuses.add(upgrade(dial(relay, false), "notebooks", "wr0ng-t0ken"));
                    } catch (IOException e) {
                        closed.incrementAndGet(); // closed before its TLS handshake
                    }
                }));
            }
            // Every connection is either closed at once or held by the authenticator.
            await("each connection refused or authenticating", () -> closed.get() + asked.get() == connections);
            assertEquals(limit, asked.get(), "authenticating at once: " + asked.get() + ", closed: " + closed.get());
        } finally {
            release.countDown();
        }
        for (Thread t : threads) assertTrue(t.join(Duration.ofSeconds(20)));
        assertEquals(List.of(401, 401, 401), statuses);
        assertEquals(limit, relay.failedUpgrades(TestSupport.LOOPBACK));
        assertEquals(429, upgrade(dial(relay, false), "notebooks", TOKEN), "the limit is used up");
        assertEquals(limit, asked.get());
    }

    @Test
    void anUpgradeBeingAuthenticatedHoldsOneOfItsAddresssAttempts() throws Exception {
        CountDownLatch authenticating = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        AtomicInteger asked = new AtomicInteger();
        TunnelListener relay = relay(options().maxUpgradeAttemptsPerAddress(3).authenticator(hello -> {
            asked.incrementAndGet();
            if ("sl0w-t0ken".equals(hello.bearerToken())) {
                authenticating.countDown();
                awaitQuietly(release);
            }
            return TOKENS.authenticate(hello);
        }));
        for (int i = 0; i < 2; i++) assertEquals(401, upgrade(dial(relay, false), "notebooks", "wr0ng-t0ken"));
        int[] slow = {-1};
        Thread slowAgent = Thread.ofVirtual().start(() -> {
            try {
                slow[0] = upgrade(dial(relay, false), "notebooks", "sl0w-t0ken");
            } catch (IOException e) {
                throw new UncheckedIOException(e);
            }
        });
        assertTrue(authenticating.await(20, TimeUnit.SECONDS));
        try {
            // Two failed, and the third attempt is being authenticated: none is left for a fourth.
            assertEquals(429, upgrade(dial(relay, false), "notebooks", "wr0ng-t0ken"));
            assertEquals(3, asked.get());
        } finally {
            release.countDown();
        }
        assertTrue(slowAgent.join(Duration.ofSeconds(20)));
        assertEquals(401, slow[0]);
        assertEquals(3, relay.failedUpgrades(TestSupport.LOOPBACK));
    }

    @Test
    void anAddressHasNoMoreUpgradesInProgressThanItMayFailAndTheRestAreClosedAtOnce() throws Exception {
        TunnelListener relay = relay(options().maxUpgradeAttemptsPerAddress(3), TestBootstrap.bootstrap().withPort(0)
                .withRequestHeadTimeout(Duration.ofSeconds(60)));
        List<Socket> silent = new ArrayList<>();
        for (int i = 0; i < 3; i++) silent.add(dial(relay, true)); // connected, and saying nothing
        long start = System.nanoTime();
        assertEquals("", readToEnd(dial(relay, true)), "a fourth is closed");
        long elapsed = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - start);
        assertTrue(elapsed < 10_000, "closed after " + elapsed + " ms, not at the head timeout");
        assertEquals(0, relay.failedUpgrades(TestSupport.LOOPBACK), "closed before its TLS handshake: not counted");
        // When one of the three ends (a failed attempt), another upgrade is taken.
        silent.getFirst().close();
        await("the silent connection's end counted", () -> relay.failedUpgrades(TestSupport.LOOPBACK) == 1);
        agent(relay, "agent-1");
        assertEquals(1, relay.failedUpgrades(TestSupport.LOOPBACK));
    }

    @Test
    void anIpv6AddressCountsForItsSlash64() {
        TunnelListener relay = relay(options().maxUpgradeAttemptsPerAddress(2));
        TunnelListener.Attempts attempts = relay.new Attempts(() -> 0);
        attempts.failed(new InetSocketAddress("2001:db8:0:1::1", 1000));
        attempts.failed(new InetSocketAddress("2001:db8:0:1:ffff:ffff:ffff:ffff", 1000));
        assertTrue(attempts.blocked(new InetSocketAddress("2001:db8:0:1::abcd", 1000)), "another address of the /64");
        assertFalse(attempts.blocked(new InetSocketAddress("2001:db8:0:2::1", 1000)), "the next /64");
        assertFalse(attempts.blocked(new InetSocketAddress("192.0.2.1", 1000)));
    }

    @Test
    void windowsThatEndAreDroppedAndTheTrackedAddressesAreBounded() throws Exception {
        TunnelListener relay = relay(options().maxUpgradeAttemptsPerAddress(2));
        long[] now = {0};
        TunnelListener.Attempts attempts = relay.new Attempts(() -> now[0]);
        for (int i = 0; i < 10; i++) attempts.failed(new InetSocketAddress("192.0.2." + i, 1000));
        assertEquals(10, attempts.tracked());
        now[0] = TunnelListener.ATTEMPT_WINDOW_NANOS;
        attempts.failed(new InetSocketAddress("198.51.100.1", 1000));
        assertEquals(1, attempts.tracked(), "the windows that ended are dropped");
        // Within one window, three times as many /64s as are tracked: the oldest are forgotten.
        int max = TunnelListener.MAX_TRACKED_ADDRESSES;
        InetSocketAddress last = null;
        for (int i = 0; i < 3 * max; i++) {
            last = new InetSocketAddress(java.net.InetAddress.getByAddress(new byte[] {0x20, 0x01, 0x0d, (byte) 0xb8,
                    0, (byte) (i >>> 16), (byte) (i >>> 8), (byte) i, 0, 0, 0, 0, 0, 0, 0, 1}), 1000);
            attempts.failed(last);
            attempts.failed(last);
        }
        assertEquals(max, attempts.tracked());
        assertTrue(attempts.blocked(last), "the latest are kept");
    }

    // ---- the registry --------------------------------------------------------------------------

    @Test
    void anAgentOfOneBackendIsNeverGivenAnothersStreams() throws Exception {
        TunnelListener relay = relay(options().authenticator(hello -> new TunnelPrincipal(hello.backend(), "any")));
        TunnelRegistry registry = relay.registry();
        TunnelTestAgent b = agent(relay, "agent-b", "b", "t", -1);
        // As host:port, "tunnel:0443" is "tunnel:443": the keys keep the names apart.
        TunnelTestAgent zero = agent(relay, "agent-0443", "0443", "t", -1);
        assertFalse(registry.hasAgents("a"));
        assertNull(registry.stream("a", flow(), "[test] ", false));
        assertFalse(registry.hasAgents("443"));
        assertNull(registry.stream("443", flow(), "[test] ", false));
        assertEquals("200 agent-b GET /", get(registry, "b", "/"));
        assertEquals("200 agent-0443 GET /", get(registry, "0443", "/"));
        assertEquals(1, b.streams());
        assertEquals(1, zero.streams());
    }

    @Test
    void tunnelKeysAreKeptAsGivenOtherKeysNormalizedAsBefore() {
        assertNotEquals(TunnelRegistry.key("0443"), TunnelRegistry.key("443"));
        assertEquals("tunnel:0443", TunnelRegistry.key("0443").authority());
        assertEquals(new Http2Origins.Key("TLS|direct", "a.example:0443"), new Http2Origins.Key("TLS|direct", "A.example:443"));
    }

    @Test
    void aStreamGoesToTheAgentWithTheFewestStreams() throws Exception {
        TunnelListener relay = relay(options());
        TunnelRegistry registry = relay.registry();
        TunnelTestAgent first = agent(relay, "first");
        List<ServerConnection> held = new ArrayList<>();
        for (int i = 0; i < 3; i++) {
            ServerConnection s = registry.stream("notebooks", flow(), "[test] ", false);
            send(s, "/hold/" + i);
            held.add(s);
        }
        await("3 streams held on the first agent", () -> first.held() == 3);
        TunnelTestAgent second = agent(relay, "second");
        ServerConnection one = registry.stream("notebooks", flow(), "[test] ", false);
        send(one, "/hold/3");
        held.add(one);
        await("1 stream held on the second agent", () -> second.held() == 1);
        assertEquals(List.of(3, 1), registry.tunnels("notebooks").stream().map(Http2UpstreamConnection::streamCount).toList(),
                "in the order they connected");
        // The first agent is listed first, and has room: the old order would take it.
        ServerConnection next = registry.stream("notebooks", flow(), "[test] ", false);
        send(next, "/next");
        assertEquals("200 second GET /next", answer(next));
        first.release();
        second.release();
        for (ServerConnection s : held) assertTrue(answer(s).startsWith("200 "));
    }

    @Test
    void aFullAgentGivesNoStreamAndHasAgentsTellsThatFromNoAgent() throws Exception {
        TunnelListener relay = relay(options());
        TunnelRegistry registry = relay.registry();
        assertFalse(registry.hasAgents("notebooks"));
        assertNull(registry.stream("notebooks", flow(), "[test] ", false));
        // (Its SETTINGS are read before the tunnel is listed.)
        TunnelTestAgent agent = agent(relay, "one-stream", "notebooks", TOKEN, 1);
        ServerConnection s = registry.stream("notebooks", flow(), "[test] ", false);
        send(s, "/hold");
        long start = System.nanoTime();
        assertNull(registry.stream("notebooks", flow(), "[test] ", false), "full: no stream");
        assertTrue(TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - start) < 1_000, "and no wait");
        assertTrue(registry.hasAgents("notebooks"), "full, but there");
        // No claim to make a connection is left behind (nothing will make one): an exchange that
        // would wait for such a connection, as the pool's do, gets its answer at once.
        long[] waited = {-1};
        Thread other = Thread.ofVirtual().start(() -> {
            long t0 = System.nanoTime();
            try {
                assertNull(registry.origins().stream(TunnelRegistry.key("notebooks"), null, null, flow(),
                        TunnelRegistry.hostAndPort("notebooks"), "[test] ", false, 10_000));
            } catch (IOException e) {
                throw new AssertionError(e);
            }
            waited[0] = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - t0);
        });
        assertTrue(other.join(Duration.ofSeconds(20)));
        assertTrue(waited[0] >= 0 && waited[0] < 5_000, "waited " + waited[0] + " ms for a connection nobody makes");
        agent.release();
        assertEquals("200 one-stream GET /hold", answer(s));
    }

    // ---- keepalive -----------------------------------------------------------------------------

    @Test
    void anIdleTunnelSurvivesThreeIdleTimeoutsThroughPings() throws Exception {
        Duration idle = Duration.ofMillis(600);
        TunnelListener relay = relay(options().keepaliveInterval(Duration.ofMillis(150)).pingAckTimeout(Duration.ofSeconds(5)),
                TestBootstrap.bootstrap().withPort(0).withIdleConnectionTimeout(idle));
        TunnelTestAgent agent = agent(relay, "kept");
        long start = System.nanoTime();
        await("three idle timeouts", () -> System.nanoTime() - start > 3 * idle.toNanos() && agent.pings() >= 3);
        assertTrue(relay.registry().hasAgents("notebooks"), "still there after " + agent.pings() + " PINGs");
        assertFalse(agent.closed());
        assertEquals("200 kept GET /", get(relay.registry(), "notebooks", "/"));
    }

    @Test
    void anAgentThatStopsAnsweringPingsIsRemovedAfterThePingAckTimeout() throws Exception {
        Duration keepalive = Duration.ofSeconds(1);
        Duration ackTimeout = Duration.ofSeconds(1);
        TunnelListener relay = relay(options().keepaliveInterval(keepalive).pingAckTimeout(ackTimeout));
        TunnelTestAgent agent = agent(relay, "hung");
        await("a PING answered", () -> agent.pings() >= 2);
        assertTrue(relay.registry().hasAgents("notebooks"));
        agent.answerPings(false);
        int answered = agent.pings();
        long start = System.nanoTime();
        await("the hung agent removed", () -> !relay.registry().hasAgents("notebooks"));
        long elapsed = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - start);
        assertTrue(agent.pings() > answered, "a PING went unanswered");
        assertTrue(elapsed >= ackTimeout.toMillis() - 100, "removed " + elapsed + " ms after it stopped answering");
        // At the latest, the next PING goes a keepalive interval after the last answer, and is given
        // up on a PING ack timeout later; each on a tick of the timer (a quarter of the shorter).
        // The rest is slack for a loaded machine: well under another interval or timeout on top.
        long tick = Math.min(keepalive.toMillis(), ackTimeout.toMillis()) / 4;
        long latest = keepalive.toMillis() + ackTimeout.toMillis() + 2 * tick + 500;
        assertTrue(elapsed <= latest, "removed " + elapsed + " ms after it stopped answering, not within " + latest);
        await("the hung agent's connection closed", agent::closed);
        assertNull(relay.registry().stream("notebooks", flow(), "[test] ", false));
        assertEquals(List.of(), relay.registry().snapshot());
    }

    // ---- lifecycle -----------------------------------------------------------------------------

    @Test
    void stoppingTheRelayClosesItsTunnelsAndItsPort() throws Exception {
        TunnelListener relay = relay(options());
        TunnelTestAgent agent = agent(relay, "agent-1");
        int port = relay.address().getPort();
        HttpProxyServer server = servers.getFirst();
        server.abort();
        await("the agent's tunnel closed", agent::closed);
        assertFalse(relay.registry().hasAgents("notebooks"));
        assertThrows(IOException.class, () -> new Socket(TestSupport.LOOPBACK, port).close());
    }

    @Test
    void stopAcceptingClosesThePortButLeavesTheTunnels() throws Exception {
        TunnelListener relay = relay(options());
        TunnelTestAgent agent = agent(relay, "agent-1");
        int port = relay.address().getPort();
        servers.getFirst().stopListeners();
        await("the tunnel port closed", () -> {
            try (Socket s = new Socket(TestSupport.LOOPBACK, port)) {
                return false;
            } catch (IOException e) {
                return true;
            }
        });
        assertFalse(agent.closed());
        assertEquals("200 agent-1 GET /", get(relay.registry(), "notebooks", "/"));
    }

    @Test
    void aGracefulDrainClosesTheTunnelsAtItsEndNotBefore() throws Exception {
        TunnelListener relay = relay(options());
        TunnelTestAgent agent = agent(relay, "agent-1");
        relay.stop(Duration.ofSeconds(3));
        assertFalse(agent.closed(), "in flight for the drain time");
        assertEquals("200 agent-1 GET /", get(relay.registry(), "notebooks", "/"));
        relay.stop(Duration.ofSeconds(60)); // a later, longer deadline does not move it
        long start = System.nanoTime();
        await("the drain's end", agent::closed);
        assertTrue(TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - start) < 10_000);
        assertFalse(relay.registry().hasAgents("notebooks"));
        assertSame(relay, ((DefaultHttpProxyServer) servers.getFirst()).tunnel);
    }
}

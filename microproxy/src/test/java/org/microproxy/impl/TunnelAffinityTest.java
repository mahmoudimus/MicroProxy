package org.microproxy.impl;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocket;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.microproxy.ClientDetails;
import org.microproxy.HashPolicy;
import org.microproxy.HttpProxyServer;
import org.microproxy.RelayOptions;
import org.microproxy.SslContextSource;
import org.microproxy.TestBootstrap;
import org.microproxy.TestSupport;
import org.microproxy.TunnelTestAgent;
import org.microproxy.TunnelTokens;
import org.microproxy.stats.Counter;
import org.microproxy.stats.StatsRegistry;
import org.microproxy.tls.CertificateAuthority;

/**
 * A relay that balances a backend by hash ({@link RelayOptions.BackendBuilder#hashPolicies}): the
 * same requests go to the same agent instance, an instance's tunnels are one member kept across
 * reconnects, and a member without room gives way to the backend's tunnel with the fewest streams.
 * Fake agents dial the tunnel port and serve HTTP/2 ({@link TunnelTestAgent}); each answers with
 * its name, so a response says which tunnel served it.
 */
class TunnelAffinityTest {

    private static final CertificateAuthority CA = CertificateAuthority.generate("affinity-test-ca");
    private static final SSLContext TUNNEL_TLS = CA.serverContext("localhost");
    private static final SSLContext AGENT_TLS = CA.clientContext();
    private static final String TOKEN = "n0tebooks-t0ken";
    private static final String OTHER_TOKEN = "n0tebooks-0ther";
    private static final TunnelTokens TOKENS =
            TunnelTokens.parse("notebooks=" + TOKEN + "\nnotebooks=" + OTHER_TOKEN, "test");
    private static final String HIT = "reverse_tunnel.notebooks.affinity_hit";
    private static final String MISS = "reverse_tunnel.notebooks.affinity_miss";

    private final List<AutoCloseable> closing = new CopyOnWriteArrayList<>();
    private final List<HttpProxyServer> servers = new CopyOnWriteArrayList<>();
    private final StatsRegistry stats = StatsRegistry.create();

    @AfterEach
    void tearDown() throws Exception {
        for (AutoCloseable c : closing) c.close();
        servers.forEach(HttpProxyServer::abort);
    }

    // ---- helpers -------------------------------------------------------------------------------

    /** A relay whose backend {@code notebooks} is balanced by {@code policies}, its default. */
    private DefaultHttpProxyServer relay(HashPolicy... policies) {
        return relay(false, policies);
    }

    private DefaultHttpProxyServer relay(boolean admin, HashPolicy... policies) {
        return relay(admin, o -> { }, policies);
    }

    /** As {@link #relay(HashPolicy...)}, its options changed by {@code options} too. */
    private DefaultHttpProxyServer relay(boolean admin, java.util.function.Consumer<RelayOptions.Builder> custom,
            HashPolicy... policies) {
        return relay(admin, custom, b -> { }, policies);
    }

    private DefaultHttpProxyServer relay(boolean admin, java.util.function.Consumer<RelayOptions.Builder> custom,
            java.util.function.Consumer<org.microproxy.HttpProxyServerBootstrap> server, HashPolicy... policies) {
        SslContextSource tls = () -> TUNNEL_TLS;
        RelayOptions.Builder options = RelayOptions.builder().authenticator(TOKENS).tunnelPort(0).tls(tls)
                .defaultBackend("notebooks");
        options.backend("notebooks").hashPolicies(List.of(policies));
        custom.accept(options);
        org.microproxy.HttpProxyServerBootstrap b = TestBootstrap.bootstrap().withPort(0)
                .withRelay(options.build()).withStats(stats).withConnectTimeout(20_000);
        if (admin) b.withAdmin(new java.net.InetSocketAddress(TestSupport.LOOPBACK, 0));
        server.accept(b);
        DefaultHttpProxyServer started = (DefaultHttpProxyServer) b.start();
        servers.add(started);
        return started;
    }

    /**
     * A fake agent of {@code notebooks} that names {@code instance} (null for none), connected with
     * {@code token} and serving: its tunnel is up once this returns.
     */
    private TunnelTestAgent agent(DefaultHttpProxyServer relay, String name, String instance, String token,
            long maxStreams) throws IOException {
        return agent(relay, "notebooks", name, instance, token, maxStreams);
    }

    /** As {@link #agent(DefaultHttpProxyServer, String, String, String, long)}, of {@code backend}. */
    private TunnelTestAgent agent(DefaultHttpProxyServer relay, String backend, String name, String instance,
            String token, long maxStreams) throws IOException {
        TunnelRegistry registry = relay.tunnels;
        int before = registry.tunnels(backend).size();
        Socket plain = new Socket(TestSupport.LOOPBACK, ((TunnelListener) relay.tunnel).address().getPort());
        closing.add(plain);
        SSLSocket s = (SSLSocket) AGENT_TLS.getSocketFactory().createSocket(plain, "localhost", plain.getPort(), true);
        closing.add(s);
        s.setUseClientMode(true);
        s.startHandshake();
        s.setSoTimeout(20_000);
        TunnelHandshake.writeRequest(s.getOutputStream(), "localhost", TunnelHandshake.PATH, backend, token, instance);
        TunnelHandshake.readResponse(s.getInputStream());
        s.setSoTimeout(0);
        TunnelTestAgent agent = new TunnelTestAgent(name, maxStreams);
        closing.add(agent);
        agent.serve(s);
        TestSupport.eventually("the tunnel of " + name, () -> registry.tunnels(backend).size() == before + 1);
        return agent;
    }

    /** {@return the status the relay answers an upgrade of {@code notebooks} with {@code token}: 101, or a refusal} */
    private int upgrade(DefaultHttpProxyServer relay, String token) throws IOException {
        SSLSocket s = upgrading(relay, token);
        try {
            TunnelHandshake.readResponse(s.getInputStream());
            return 101;
        } catch (TunnelHandshake.RefusedException e) {
            return e.status();
        }
    }

    /** {@return a connection that has sent an upgrade of {@code notebooks} with {@code token}, unanswered yet} */
    private SSLSocket upgrading(DefaultHttpProxyServer relay, String token) throws IOException {
        Socket plain = new Socket(TestSupport.LOOPBACK, ((TunnelListener) relay.tunnel).address().getPort());
        closing.add(plain);
        SSLSocket s = (SSLSocket) AGENT_TLS.getSocketFactory().createSocket(plain, "localhost", plain.getPort(), true);
        closing.add(s);
        s.setUseClientMode(true);
        s.startHandshake();
        s.setSoTimeout(20_000);
        TunnelHandshake.writeRequest(s.getOutputStream(), "localhost", TunnelHandshake.PATH, "notebooks", token, null);
        return s;
    }

    private TunnelTestAgent agent(DefaultHttpProxyServer relay, String name, String instance) throws IOException {
        return agent(relay, name, instance, TOKEN, -1);
    }

    /** One HTTP/1.1 response: status, fields (lower-case names, the last of each) and body. */
    record Response(int status, Map<String, String> headers, String body) {
        /** {@return the name of the agent that answered: the body's first word} */
        String agent() {
            return body.split(" ", 2)[0];
        }
    }

    private static Response get(HttpProxyServer relay, String target, String... fields) throws IOException {
        StringBuilder head = new StringBuilder("GET " + target + " HTTP/1.1\r\nHost: notebooks.relay.test\r\n");
        for (String f : fields) head.append(f).append("\r\n");
        try (Socket s = new Socket(TestSupport.LOOPBACK, relay.getListenAddress().getPort())) {
            s.setSoTimeout(20_000);
            TestSupport.write(s.getOutputStream(), head.append("\r\n").toString());
            return read(s.getInputStream());
        }
    }

    private static Response read(InputStream in) throws IOException {
        String head = TestSupport.readUntil(in, "\r\n\r\n");
        if (head.isEmpty()) throw new IOException("the relay closed the connection without a response");
        String[] lines = head.split("\r\n");
        int status = Integer.parseInt(lines[0].split(" ")[1]);
        Map<String, String> headers = new TreeMap<>();
        for (int i = 1; i < lines.length; i++) {
            int colon = lines[i].indexOf(':');
            if (colon > 0) {
                String name = lines[i].substring(0, colon).strip().toLowerCase(Locale.ROOT);
                headers.put(name, lines[i].substring(colon + 1).strip());
            }
        }
        ByteArrayOutputStream body = new ByteArrayOutputStream();
        String length = headers.get("content-length");
        if (length != null) body.write(in.readNBytes(Integer.parseInt(length)));
        return new Response(status, headers, body.toString(StandardCharsets.UTF_8));
    }

    /** {@return the agent that answers the request for session {@code key}} */
    private static String agentOf(HttpProxyServer relay, String key) throws IOException {
        Response r = get(relay, "/s?session=" + key);
        assertEquals(200, r.status(), r.toString());
        return r.agent();
    }

    /** {@return the agent each of the sessions {@code 0} to {@code n - 1} goes to} */
    private static Map<String, String> sessions(HttpProxyServer relay, int n) throws IOException {
        Map<String, String> agents = new TreeMap<>();
        for (int i = 0; i < n; i++) agents.put(Integer.toString(i), agentOf(relay, Integer.toString(i)));
        return agents;
    }

    /** {@return the first session of {@code 0} to {@code 99} that goes to one of {@code agents}} */
    private static String sessionOn(HttpProxyServer relay, Set<String> agents) throws IOException {
        for (int i = 0; i < 100; i++) {
            if (agents.contains(agentOf(relay, Integer.toString(i)))) return Integer.toString(i);
        }
        throw new AssertionError("no session of 100 goes to " + agents);
    }

    private long value(String name) {
        Counter c = (Counter) stats.get(name);
        return c == null ? -1 : c.value();
    }

    private static <T> T unchecked(java.util.concurrent.Callable<T> call) {
        try {
            return call.call();
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }

    // ---- the same requests go to the same agent ------------------------------------------------

    @Test
    void aSessionGoesToTheSameAgentEachTimeAndSessionsSpreadOverAllAgents() throws Exception {
        DefaultHttpProxyServer relay = relay(HashPolicy.queryParameter("session"));
        agent(relay, "a", null);
        agent(relay, "b", null);
        agent(relay, "c", null);
        Map<String, String> first = sessions(relay, 40);
        assertEquals(first, sessions(relay, 40), "each session again on its agent");
        assertEquals(first, sessions(relay, 40), "and again");
        assertEquals(Set.of("a", "b", "c"), new HashSet<>(first.values()), "every agent has sessions: " + first);
        assertEquals(120, value(HIT));
        assertEquals(0, value(MISS));
    }

    @Test
    void aRequestWithoutAHashGoesByFewestStreamsAndCountsInNeither() throws Exception {
        DefaultHttpProxyServer relay = relay(HashPolicy.queryParameter("session"));
        agent(relay, "a", null);
        agent(relay, "b", null);
        Response r = get(relay, "/no-session");
        assertEquals(200, r.status());
        assertEquals("a", r.agent(), "the first connected, among equally loaded tunnels");
        assertEquals(0, value(HIT));
        assertEquals(0, value(MISS));
    }

    @Test
    void aBackendWithoutPoliciesHasNoAffinityStatsCounted() throws Exception {
        DefaultHttpProxyServer relay = relay();
        agent(relay, "a", null);
        agent(relay, "b", null);
        for (int i = 0; i < 5; i++) assertEquals("a", agentOf(relay, Integer.toString(i)), "fewest streams, first first");
        assertEquals(0, value(HIT));
        assertEquals(0, value(MISS));
    }

    // ---- a member without room ------------------------------------------------------------------

    @Test
    void aFullMemberGivesWayToAnotherAgentCountedAsAMiss() throws Exception {
        DefaultHttpProxyServer relay = relay(HashPolicy.queryParameter("session"));
        TunnelTestAgent a = agent(relay, "a", null, TOKEN, 1);
        TunnelTestAgent b = agent(relay, "b", null, TOKEN, 1);
        String session = sessionOn(relay, Set.of("a"));
        long hits = value(HIT);
        CompletableFuture<Response> held =
                CompletableFuture.supplyAsync(() -> unchecked(() -> get(relay, "/hold?session=" + session)));
        TestSupport.eventually("the request held at a", () -> a.held() == 1);
        assertEquals(hits + 1, value(HIT), "the held one on its member");
        assertEquals("b", agentOf(relay, session), "a is full: b, at once");
        assertEquals(1, value(MISS));
        a.release();
        assertEquals("a", held.get(20, TimeUnit.SECONDS).agent());
        assertEquals("a", agentOf(relay, session), "back on its member once it has room");
        assertEquals(0, b.held());
    }

    @Test
    void aSessionWhoseAgentLeftGoesToTheOneLeft() throws Exception {
        DefaultHttpProxyServer relay = relay(HashPolicy.queryParameter("session"));
        agent(relay, "a", null);
        TunnelTestAgent b = agent(relay, "b", null);
        String session = sessionOn(relay, Set.of("b"));
        b.kill();
        TestSupport.eventually("b's tunnel gone", () -> relay.tunnels.tunnels("notebooks").size() == 1);
        assertEquals("a", agentOf(relay, session), "its member gone: the ring has a alone");
    }

    @Test
    void pausingATunnelMovesNoKeyAndItsSessionsGiveWayUntilItTakesStreamsAgain() throws Exception {
        DefaultHttpProxyServer relay = relay(HashPolicy.queryParameter("session"));
        agent(relay, "a", "nb-a");
        Set<Http2UpstreamConnection> before = new HashSet<>(relay.tunnels.tunnels("notebooks"));
        TunnelTestAgent p = agent(relay, "p", "nb-p");
        Set<Http2UpstreamConnection> pTunnels = new HashSet<>(relay.tunnels.tunnels("notebooks"));
        pTunnels.removeAll(before);
        Http2UpstreamConnection pTunnel = pTunnels.iterator().next();
        agent(relay, "b", "nb-b");
        List<Set<Http2UpstreamConnection>> ring = ring(relay);
        Map<String, String> sessions = sessions(relay, 30);
        assertTrue(sessions.containsValue("p"), "p has sessions: " + sessions);
        int made = relay.tunnels.ringsMade.get();
        long hits = value(HIT);

        // SETTINGS_MAX_CONCURRENT_STREAMS 0: its target unhealthy.
        p.maxConcurrentStreams(0);
        TestSupport.eventually("p paused", pTunnel::refusesStreams);
        assertEquals(ring, ring(relay), "no key moved: p is still a member");
        long onP = sessions.values().stream().filter("p"::equals).count();
        Map<String, String> paused = sessions(relay, 30);
        int streams = p.streams();
        sessions.forEach((session, agent) -> {
            if (!agent.equals("p")) assertEquals(agent, paused.get(session), "session " + session + " stayed");
        });
        assertEquals(Set.of("a", "b"), new HashSet<>(paused.values()), "p's gave way: " + paused);
        assertEquals(onP, value(MISS), "p's sessions, each a miss");
        assertEquals(hits + 30 - onP, value(HIT));

        p.maxConcurrentStreams(100);
        TestSupport.eventually("p takes streams again", () -> !pTunnel.refusesStreams());
        assertEquals(sessions, sessions(relay, 30), "p's sessions back on p");
        assertEquals(streams + onP, p.streams());
        assertEquals(made, relay.tunnels.ringsMade.get(), "no ring made again for a pause");
    }

    @Test
    void aRequestItsTunnelLeftUnprocessedGoesAgainOnAnotherTunnelOfItsInstance() throws Exception {
        DefaultHttpProxyServer relay = relay(HashPolicy.queryParameter("session"));
        TunnelTestAgent x1 = agent(relay, "x1", "nb-x");
        TunnelTestAgent x2 = agent(relay, "x2", "nb-x");
        agent(relay, "y", "nb-y");
        String session = sessionOn(relay, Set.of("x1", "x2"));
        long hits = value(HIT);
        // Equally loaded: x1, connected first, is tried first; it refuses (REFUSED_STREAM).
        x1.refuseStreams(1);
        int before = x1.streams();
        assertEquals("x2", agentOf(relay, session), "again on its instance's other tunnel, not on y");
        assertEquals(before + 1, x1.streams(), "x1 got it first");
        assertEquals(hits + 2, value(HIT), "both streams on the member");
        assertEquals(0, value(MISS));
        assertEquals(0, x2.held());
    }

    @Test
    void aConnectGoesByItsHashToo() throws Exception {
        DefaultHttpProxyServer relay = relay(HashPolicy.header("x-session"));
        agent(relay, "a", null);
        TunnelTestAgent b = agent(relay, "b", null);
        agent(relay, "c", null);
        String session = null;
        for (int i = 0; i < 100 && session == null; i++) {
            Response r = get(relay, "/s", "X-Session: " + i);
            if (r.agent().equals("b")) session = Integer.toString(i);
        }
        assertNotNull(session, "a session on b");
        int before = b.requests().size();
        // (This agent allows no TCP port: 403, its answer.)
        Response r = connect(relay, "X-Session: " + session);
        assertEquals(403, r.status());
        assertEquals(before + 1, b.requests().size(), "on b, where the session's requests go: " + b.requests());
        assertEquals("CONNECT notebooks:443 null", b.requests().getLast());
    }

    private static Response connect(HttpProxyServer relay, String field) throws IOException {
        try (Socket s = new Socket(TestSupport.LOOPBACK, relay.getListenAddress().getPort())) {
            s.setSoTimeout(20_000);
            TestSupport.write(s.getOutputStream(),
                    "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n" + field + "\r\n\r\n");
            return read(s.getInputStream());
        }
    }

    // ---- the ring ---------------------------------------------------------------------------------

    /** {@return the member each of 2000 spread hashes falls to} */
    private static List<Set<Http2UpstreamConnection>> ring(DefaultHttpProxyServer relay) {
        List<Set<Http2UpstreamConnection>> members = new java.util.ArrayList<>();
        for (long h = 0; h < 2000; h++) members.add(relay.tunnels.member("notebooks", h * 0x9E3779B97F4A7C15L));
        return members;
    }

    @Test
    void aMemberThatJoinsOnlyTakesKeysAndOneThatLeavesOnlyGivesItsOwn() throws Exception {
        DefaultHttpProxyServer relay = relay(HashPolicy.queryParameter("session"));
        agent(relay, "a", "nb-a");
        agent(relay, "b", "nb-b");
        agent(relay, "c", "nb-c");
        List<Set<Http2UpstreamConnection>> three = ring(relay);
        Set<Http2UpstreamConnection> before = new HashSet<>(relay.tunnels.tunnels("notebooks"));
        TunnelTestAgent d = agent(relay, "d", "nb-d");
        Set<Http2UpstreamConnection> joined = new HashSet<>(relay.tunnels.tunnels("notebooks"));
        joined.removeAll(before);
        assertEquals(1, joined.size());
        List<Set<Http2UpstreamConnection>> four = ring(relay);
        int taken = 0;
        for (int i = 0; i < three.size(); i++) {
            if (four.get(i).equals(joined)) {
                taken++;
            } else {
                assertEquals(three.get(i), four.get(i), "key " + i + " moved between two members that stayed");
            }
        }
        // About a quarter: each member's share is within a few tens of percent of even.
        assertTrue(taken > 2000 / 4 / 2 && taken < 2000 / 4 * 2, "d took " + taken + " of 2000");
        d.kill();
        TestSupport.eventually("d gone", () -> relay.tunnels.tunnels("notebooks").size() == 3);
        assertEquals(three, ring(relay), "d's keys back where they were, and no other moved");
    }

    @Test
    void aMemberThatLeavesBetweenTheRingAndTheReservationIsNotChosen() throws Exception {
        DefaultHttpProxyServer relay = relay(HashPolicy.queryParameter("session"));
        agent(relay, "a", "nb-a");
        TunnelTestAgent b = agent(relay, "b", "nb-b");
        String session = sessionOn(relay, Set.of("b"));
        long hits = value(HIT);
        java.util.concurrent.atomic.AtomicBoolean once = new java.util.concurrent.atomic.AtomicBoolean();
        relay.tunnels.afterRing = () -> {
            if (!once.compareAndSet(false, true)) return;
            // The ring is that of the members before this, b among them.
            unchecked(() -> {
                b.kill();
                TestSupport.eventually("b gone", () -> relay.tunnels.tunnels("notebooks").size() == 1);
                return null;
            });
        };
        assertEquals("a", agentOf(relay, session), "its member gone: a, on a ring made again");
        assertTrue(once.get());
        assertEquals(hits + 1, value(HIT), "a is its member now");
        assertEquals(0, value(MISS));
    }

    @Test
    void aMemberThatGoesAwayBetweenThePickAndTheReservationIsPickedAgainOnTheNewRing() throws Exception {
        DefaultHttpProxyServer relay = relay(HashPolicy.queryParameter("session"));
        agent(relay, "a", "nb-a");
        Set<Http2UpstreamConnection> before = new HashSet<>(relay.tunnels.tunnels("notebooks"));
        TunnelTestAgent b = agent(relay, "b", "nb-b");
        Set<Http2UpstreamConnection> bTunnels = new HashSet<>(relay.tunnels.tunnels("notebooks"));
        bTunnels.removeAll(before);
        Http2UpstreamConnection bTunnel = bTunnels.iterator().next();
        String session = sessionOn(relay, Set.of("b"));
        long hits = value(HIT);
        int streams = b.streams();
        java.util.concurrent.atomic.AtomicInteger rings = new java.util.concurrent.atomic.AtomicInteger();
        java.util.concurrent.atomic.AtomicBoolean picked = new java.util.concurrent.atomic.AtomicBoolean();
        relay.tunnels.afterPick = () -> {
            if (!picked.compareAndSet(false, true)) return;
            // b picked, under the lock that reserves: its GOAWAY comes now, which the relay can
            // read (b takes no stream then) but not yet forget (that waits for the lock).
            unchecked(() -> {
                b.goAway();
                TestSupport.eventually("b going away", () -> !bTunnel.usable());
                return null;
            });
        };
        java.util.concurrent.atomic.AtomicReference<Set<Http2UpstreamConnection>> second =
                new java.util.concurrent.atomic.AtomicReference<>();
        relay.tunnels.beforeRing = () -> {
            if (rings.incrementAndGet() == 2) second.set(relay.tunnels.membersNow("notebooks"));
        };
        assertEquals("a", agentOf(relay, session), "b going away: a, picked again");
        assertTrue(picked.get());
        assertEquals(2, rings.get(), "the request picked twice");
        assertEquals(before, second.get(), "b no member any more when it picks again");
        assertEquals(hits + 1, value(HIT), "a is its member then");
        assertEquals(0, value(MISS));
        assertEquals(streams, b.streams(), "b got no stream");
    }

    private static ClientFlowContext flow() {
        ClientDetails details = new ClientDetails();
        details.setClientAddress(new java.net.InetSocketAddress(TestSupport.LOOPBACK, 1));
        return new ClientFlowContext(1, details::getClientAddress, () -> null, details);
    }

    /** {@return the hash of a request for session {@code key}, by the policy on that parameter} */
    private static RequestHash hashOf(String key) {
        return new RequestHash(Xxh64.hash(key.getBytes(StandardCharsets.UTF_8), 0), true, null);
    }

    /** {@return the tunnel of a stream taken for {@code hash}, which must not wait; the stream is then closed} */
    private static Http2UpstreamConnection taken(DefaultHttpProxyServer relay, ServerConnection avoid, RequestHash hash)
            throws IOException {
        ServerConnection stream = relay.tunnels.stream("notebooks", avoid, flow(), "[test] ", false, 0, hash);
        assertNotNull(stream, "a stream, without waiting");
        stream.close();
        return ((Http2UpstreamStream) stream).connection();
    }

    private static Http2UpstreamConnection only(Set<Http2UpstreamConnection> tunnels) {
        assertEquals(1, tunnels.size(), tunnels.toString());
        return tunnels.iterator().next();
    }

    @Test
    void anAvoidedTunnelOfTheMemberThatGoesAwayIsForgottenBeforeTheSecondPick() throws Exception {
        DefaultHttpProxyServer relay = relay(HashPolicy.queryParameter("session"));
        agent(relay, "a", "nb-a");
        Http2UpstreamConnection aTunnel = only(relay.tunnels.membersNow("notebooks"));
        TunnelTestAgent b = agent(relay, "b", "nb-b");
        String session = sessionOn(relay, Set.of("b"));
        Http2UpstreamConnection bTunnel = only(relay.tunnels.member("notebooks", hashOf(session).hash()));
        assertNotEquals(aTunnel, bTunnel);
        long hits = value(HIT);
        java.util.concurrent.atomic.AtomicBoolean picked = new java.util.concurrent.atomic.AtomicBoolean();
        relay.tunnels.afterPick = () -> {
            if (!picked.compareAndSet(false, true)) return;
            unchecked(() -> {
                b.goAway();
                TestSupport.eventually("b going away", () -> !bTunnel.usable());
                return null;
            });
        };
        // Again after b left it unprocessed: b's one tunnel, the member's, is avoided.
        assertEquals(aTunnel, taken(relay, bTunnel.carrier, hashOf(session)));
        assertTrue(picked.get());
        assertEquals(hits + 1, value(HIT), "picked again, on the ring without b");
        assertEquals(0, value(MISS));
    }

    @Test
    void aRequestThatMayNotWaitGetsAStreamHoweverOftenTheMembersChange() throws Exception {
        DefaultHttpProxyServer relay = relay(HashPolicy.queryParameter("session"));
        agent(relay, "a", "nb-a");
        java.util.concurrent.atomic.AtomicInteger looks = new java.util.concurrent.atomic.AtomicInteger();
        java.util.concurrent.atomic.AtomicInteger changes = new java.util.concurrent.atomic.AtomicInteger(1);
        relay.tunnels.afterRing = () -> {
            if (looks.incrementAndGet() > changes.get()) return;
            unchecked(() -> agent(relay, "j" + looks.get(), "nb-j" + looks.get()));
        };
        taken(relay, null, hashOf("0"));
        assertEquals(2, looks.get(), "the members changed once: it looked again");
        assertEquals(1, value(HIT));
        assertEquals(0, value(MISS));
        looks.set(0);
        changes.set(2);
        taken(relay, null, hashOf("0"));
        assertEquals(2, looks.get(), "changed at both looks: it takes any tunnel, looking no more");
        assertEquals(1, value(HIT));
        assertEquals(1, value(MISS));
    }

    @Test
    void aRingIsNeverTakenForThatOfOtherMembersAfterAllHaveLeft() throws Exception {
        DefaultHttpProxyServer relay = relay(HashPolicy.queryParameter("session"));
        TunnelTestAgent a = agent(relay, "a", "nb-a");
        Http2UpstreamConnection aTunnel = only(relay.tunnels.member("notebooks", 0));
        int made = relay.tunnels.ringsMade.get();
        java.util.concurrent.atomic.AtomicBoolean once = new java.util.concurrent.atomic.AtomicBoolean();
        relay.tunnels.afterRing = () -> {
            if (!once.compareAndSet(false, true)) return;
            // The request has the ring of a alone. All leave, then another joins, as a had.
            unchecked(() -> {
                a.kill();
                TestSupport.eventually("nothing kept", () -> relay.tunnels.backendsKept().isEmpty());
                agent(relay, "b", "nb-b");
                return null;
            });
        };
        Http2UpstreamConnection taken = taken(relay, null, hashOf("0"));
        Http2UpstreamConnection bTunnel = only(relay.tunnels.membersNow("notebooks"));
        assertNotEquals(aTunnel, bTunnel);
        assertEquals(bTunnel, taken);
        assertEquals(1, value(HIT), "on the new ring");
        assertEquals(0, value(MISS));
        assertEquals(made + 1, relay.tunnels.ringsMade.get(), "a ring made for b");
        assertEquals(Set.of(bTunnel), relay.tunnels.member("notebooks", 0));
    }

    @Test
    void aRequestWhoseMembersAllLeaveAndOthersJoinMeanwhileGoesByItsHashToOneOfThose() throws Exception {
        DefaultHttpProxyServer relay = relay(HashPolicy.queryParameter("session"));
        TunnelTestAgent a = agent(relay, "a", "nb-a");
        othersJoinAsARequestLooksItsMembersUp(relay, a::kill);
    }

    @Test
    void aRequestThatFoundNoMembersGoesByItsHashToOneOfThoseThatJoinMeanwhile() throws Exception {
        DefaultHttpProxyServer relay = relay(HashPolicy.queryParameter("session"));
        // Kept for an upgrade alone, and the ring of no members made.
        SSLSocket silent = upgrading(relay, TOKEN);
        TunnelHandshake.readResponse(silent.getInputStream());
        assertEquals(Set.of(), relay.tunnels.member("notebooks", 0));
        othersJoinAsARequestLooksItsMembersUp(relay, silent);
    }

    /**
     * Sends a request; once it has looked its backend's members up, {@code leave} has the relay drop
     * them, and {@code b} and {@code c} join. The request goes to the one its hash falls to.
     */
    private void othersJoinAsARequestLooksItsMembersUp(DefaultHttpProxyServer relay, AutoCloseable leave)
            throws Exception {
        java.util.concurrent.atomic.AtomicBoolean once = new java.util.concurrent.atomic.AtomicBoolean();
        java.util.concurrent.atomic.AtomicReference<Set<Http2UpstreamConnection>> ofB =
                new java.util.concurrent.atomic.AtomicReference<>();
        relay.tunnels.afterLookup = () -> {
            if (!once.compareAndSet(false, true)) return;
            unchecked(() -> {
                leave.close();
                TestSupport.eventually("none kept", () -> relay.tunnels.backendsKept().isEmpty());
                agent(relay, "b", "nb-b");
                ofB.set(Set.copyOf(relay.tunnels.tunnels("notebooks")));
                agent(relay, "c", "nb-c");
                return null;
            });
        };
        long hits = Math.max(0, value(HIT));
        int made = relay.tunnels.ringsMade.get();
        String went = agentOf(relay, "1");
        assertEquals(hits + 1, value(HIT));
        assertEquals(0, Math.max(0, value(MISS)));
        assertEquals(ofB.get().equals(relay.tunnels.member("notebooks", hashOf("1").hash())) ? "b" : "c", went);
        assertEquals(made + 1, relay.tunnels.ringsMade.get(), "one ring, kept for the next request");
    }

    @Test
    void aRequestWhoseMembersAllLeaveMeanwhileGetsNoStream() throws Exception {
        DefaultHttpProxyServer relay = relay(HashPolicy.queryParameter("session"));
        TunnelTestAgent a = agent(relay, "a", "nb-a");
        relay.tunnels.afterLookup = () -> {
            unchecked(() -> {
                a.kill();
                TestSupport.eventually("none kept", () -> relay.tunnels.backendsKept().isEmpty());
                return null;
            });
        };
        assertNull(relay.tunnels.stream("notebooks", null, flow(), "[test] ", false, 0, hashOf("0")));
    }

    @Test
    void aRingFromAnOlderSnapshotIsNeverMadeOverANewerOne() throws Exception {
        DefaultHttpProxyServer relay = relay(HashPolicy.queryParameter("session"));
        agent(relay, "a", "nb-a");
        agent(relay, "b", "nb-b");
        agentOf(relay, "0");
        int made = relay.tunnels.ringsMade.get();
        java.util.concurrent.CountDownLatch paused = new java.util.concurrent.CountDownLatch(1);
        java.util.concurrent.CountDownLatch go = new java.util.concurrent.CountDownLatch(1);
        java.util.concurrent.atomic.AtomicBoolean once = new java.util.concurrent.atomic.AtomicBoolean();
        relay.tunnels.afterSnapshot = () -> {
            if (!once.compareAndSet(false, true)) return;
            paused.countDown();
            unchecked(() -> go.await(20, TimeUnit.SECONDS));
        };
        agent(relay, "c", "nb-c");
        // Its snapshot has a, b and c; it waits while d joins and another request makes the ring of four.
        CompletableFuture<String> older = CompletableFuture.supplyAsync(() -> unchecked(() -> agentOf(relay, "1")));
        assertTrue(paused.await(20, TimeUnit.SECONDS));
        agent(relay, "d", "nb-d");
        agentOf(relay, "2");
        assertEquals(made + 1, relay.tunnels.ringsMade.get(), "the ring of four");
        go.countDown();
        assertNotNull(older.get(20, TimeUnit.SECONDS));
        assertEquals(made + 1, relay.tunnels.ringsMade.get(), "none made from the older snapshot: the newer ring serves");
        assertEquals(0, value(MISS));
    }

    @Test
    void aBackendTakesOneCookieGivingPolicyAtMost() {
        HashPolicy one = HashPolicy.cookie("a", java.time.Duration.ofMinutes(1), "/");
        HashPolicy two = HashPolicy.cookie("b", java.time.Duration.ofMinutes(1), "/");
        RelayOptions.Builder b = RelayOptions.builder();
        IllegalArgumentException e = org.junit.jupiter.api.Assertions.assertThrows(IllegalArgumentException.class,
                () -> b.backend("notebooks").hashPolicies(List.of(one, two)));
        assertTrue(e.getMessage().contains("more than one hash policy that gives a cookie"), e.getMessage());
        org.junit.jupiter.api.Assertions.assertThrows(IllegalArgumentException.class,
                () -> b.backendHashPolicies(Map.of("notebooks", List.of(one, two))));
        b.backend("notebooks").hashPolicies(List.of(one, HashPolicy.cookie("c"), HashPolicy.sourceIp()));
    }

    // ---- limits on tunnels ------------------------------------------------------------------------

    private static final String OVERFLOW = "reverse_tunnel.notebooks.cx_overflow";

    @Test
    void anAgentBeyondItsLimitOfTunnelsIsRefused503AndCountedThenTakenOnceOneCloses() throws Exception {
        DefaultHttpProxyServer relay = relay(false, o -> o.maxTunnelsPerAgent(2), HashPolicy.queryParameter("session"));
        agent(relay, "a1", "nb-a");
        TunnelTestAgent a2 = agent(relay, "a2", "nb-a");
        assertEquals(503, upgrade(relay, TOKEN), "a third tunnel of the agent");
        assertEquals(1, value(OVERFLOW));
        assertEquals(2, relay.tunnels.tunnels("notebooks").size());
        assertEquals(List.of(2, 0), java.util.Arrays.stream(relay.tunnels.counts("notebooks")).boxed().toList(),
                "the refused upgrade holds no place");
        agent(relay, "o", null, OTHER_TOKEN, -1); // another agent's, within the backend's limit
        a2.kill();
        TestSupport.eventually("a2's tunnel closed", () -> relay.tunnels.counts("notebooks")[0] == 2);
        agent(relay, "a3", "nb-a");
        assertEquals(1, value(OVERFLOW));
    }

    @Test
    void aBackendBeyondItsLimitOfTunnelsIsRefused503AndCounted() throws Exception {
        DefaultHttpProxyServer relay = relay(false, o -> o.maxTunnelsPerBackend(1).backend("notebooks").maxTunnels(3),
                HashPolicy.queryParameter("session"));
        agent(relay, "a1", "nb-a");
        agent(relay, "a2", "nb-a");
        TunnelTestAgent o = agent(relay, "o", null, OTHER_TOKEN, -1);
        assertEquals(503, upgrade(relay, OTHER_TOKEN), "a fourth tunnel of the backend");
        assertEquals(503, upgrade(relay, TOKEN));
        assertEquals(2, value(OVERFLOW));
        assertEquals(3, relay.tunnels.tunnels("notebooks").size());
        o.kill();
        // (It counts until it has closed, which is a moment after it is no member any more.)
        TestSupport.eventually("o's tunnel closed",
                () -> java.util.Arrays.equals(new int[] {2, 0}, relay.tunnels.counts("notebooks")));
        agent(relay, "o2", null, OTHER_TOKEN, -1);
    }

    @Test
    void anUpgradeBeingTakenOverHoldsItsPlaceUntilItFails() throws Exception {
        DefaultHttpProxyServer relay = relay(false, o -> o.backend("notebooks").maxTunnels(2),
                HashPolicy.queryParameter("session"));
        agent(relay, "a", "nb-a");
        // Answered 101, it sends no SETTINGS: the relay waits for them, its place held meanwhile.
        SSLSocket silent = upgrading(relay, OTHER_TOKEN);
        TunnelHandshake.readResponse(silent.getInputStream());
        TestSupport.eventually("the place held", () -> java.util.Arrays.equals(new int[] {1, 1},
                relay.tunnels.counts("notebooks")));
        assertEquals(503, upgrade(relay, OTHER_TOKEN), "the backend full with the one being taken over");
        assertEquals(1, value(OVERFLOW));
        silent.close();
        TestSupport.eventually("the place given back", () -> java.util.Arrays.equals(new int[] {1, 0},
                relay.tunnels.counts("notebooks")));
        agent(relay, "o", null, OTHER_TOKEN, -1);
        assertEquals(1, value(OVERFLOW));
    }

    @Test
    void byDefaultABackendWithoutPoliciesTakesAnyNumberOfOneAgentsTunnels() throws Exception {
        DefaultHttpProxyServer relay = relay();
        for (int i = 0; i < 100; i++) agent(relay, "a" + i, null);
        assertEquals(100, relay.tunnels.tunnels("notebooks").size());
        assertEquals(0, value(OVERFLOW));
    }

    @Test
    void aTunnelThatWentAwayCountsUntilItCloses() throws Exception {
        DefaultHttpProxyServer relay = relay(false, o -> o.backend("notebooks").maxTunnels(2),
                HashPolicy.queryParameter("session"));
        agent(relay, "a", "nb-a");
        Set<Http2UpstreamConnection> before = new HashSet<>(relay.tunnels.tunnels("notebooks"));
        TunnelTestAgent b = agent(relay, "b", "nb-b", OTHER_TOKEN, -1);
        Set<Http2UpstreamConnection> bTunnels = new HashSet<>(relay.tunnels.tunnels("notebooks"));
        bTunnels.removeAll(before);
        Http2UpstreamConnection bTunnel = bTunnels.iterator().next();
        String session = sessionOn(relay, Set.of("b"));
        CompletableFuture<Response> held =
                CompletableFuture.supplyAsync(() -> unchecked(() -> get(relay, "/hold?session=" + session)));
        TestSupport.eventually("held on b", () -> b.held() == 1);
        b.goAway();
        TestSupport.eventually("b left its member", () -> before.equals(relay.tunnels.membersNow("notebooks")));
        assertFalse(bTunnel.isClosed());
        assertEquals("a", agentOf(relay, session), "the session that was b's");
        assertEquals(List.of(2, 0), java.util.Arrays.stream(relay.tunnels.counts("notebooks")).boxed().toList(),
                "b counts while its stream goes on");
        assertEquals(503, upgrade(relay, OTHER_TOKEN), "no place while b is open");
        assertEquals(1, value(OVERFLOW));
        b.release();
        assertEquals("b", held.get(20, TimeUnit.SECONDS).agent());
        TestSupport.eventually("b closed and counted out", () -> bTunnel.isClosed()
                && java.util.Arrays.equals(new int[] {1, 0}, relay.tunnels.counts("notebooks")));
        agent(relay, "c", "nb-c", OTHER_TOKEN, -1);
        assertEquals(1, value(OVERFLOW));
    }

    @Test
    void aBackendIsKeptOnlyWhileSomethingOfItCounts() throws Exception {
        DefaultHttpProxyServer relay = relay(false, o -> o.maxTunnelsPerAgent(1)
                .authenticator(hello -> new org.microproxy.TunnelPrincipal(hello.backend(), "one")));
        TunnelTestAgent a = agent(relay, "a", null);
        assertEquals(Set.of("notebooks"), relay.tunnels.backendsKept());
        org.junit.jupiter.api.Assertions.assertThrows(TunnelHandshake.RefusedException.class,
                () -> agent(relay, "docs", "d", null, TOKEN, -1));
        assertEquals(Set.of("notebooks"), relay.tunnels.backendsKept(), "none for the one refused");
        a.kill();
        TestSupport.eventually("nothing kept", () -> relay.tunnels.backendsKept().isEmpty());
        // An upgrade that fails before its tunnel is listed leaves none either.
        SSLSocket silent = upgrading(relay, TOKEN);
        TunnelHandshake.readResponse(silent.getInputStream());
        TestSupport.eventually("its place held", () -> relay.tunnels.backendsKept().equals(Set.of("notebooks")));
        silent.close();
        TestSupport.eventually("nothing kept", () -> relay.tunnels.backendsKept().isEmpty());
    }

    // ---- stopping ---------------------------------------------------------------------------------

    @Test
    void aStopClosesATunnelThatWentAwayWithAStreamOpen() throws Exception {
        DefaultHttpProxyServer relay = relay(HashPolicy.queryParameter("session"));
        TunnelTestAgent a = agent(relay, "a", "nb-a");
        Http2UpstreamConnection aTunnel = only(relay.tunnels.membersNow("notebooks"));
        ServerConnection held = relay.tunnels.stream("notebooks", null, flow(), "[test] ", false, 0, hashOf("0"));
        assertNotNull(held);
        a.goAway();
        TestSupport.eventually("a no member", () -> relay.tunnels.membersNow("notebooks").isEmpty());
        assertFalse(aTunnel.isClosed(), "its stream goes on");
        relay.tunnel.stop(java.time.Duration.ZERO);
        TestSupport.eventually("the tunnel closed", aTunnel::isClosed);
        TestSupport.eventually("counted out", () -> relay.tunnels.backendsKept().isEmpty());
        TestSupport.eventually("the agent's side closed", a::closed);
    }

    @Test
    void aStopClosesAnUpgradeWhoseAgentNeverSendsItsSettings() throws Exception {
        DefaultHttpProxyServer relay = relay();
        SSLSocket silent = upgrading(relay, TOKEN);
        TunnelHandshake.readResponse(silent.getInputStream());
        // The relay's preface: it has started HTTP/2, and waits for the agent's SETTINGS.
        assertTrue(silent.getInputStream().read() >= 0);
        assertEquals(List.of(0, 1), java.util.Arrays.stream(relay.tunnels.counts("notebooks")).boxed().toList());
        relay.tunnel.stop(java.time.Duration.ZERO);
        TestSupport.eventually("its place given back", () -> relay.tunnels.backendsKept().isEmpty());
    }

    @Test
    void aStopSendsAListedTunnelItsGoAway() throws Exception {
        DefaultHttpProxyServer relay = relay();
        TunnelTestAgent a = agent(relay, "a", null);
        a.settle();
        relay.tunnel.stop(java.time.Duration.ZERO);
        TestSupport.eventually("a's tunnel closed", a::closed);
        assertEquals(1, a.goAways(), "with a GOAWAY first");
        TestSupport.eventually("counted out", () -> relay.tunnels.backendsKept().isEmpty());
    }

    /** A relay that takes its agents on its (plaintext) user listener too. */
    private DefaultHttpProxyServer sharedListener() {
        return relay(false, o -> o.sameListener(true).allowPlaintextForTests(true));
    }

    /** {@return a connection to the user listener that has sent an upgrade of {@code notebooks}, unanswered yet} */
    private Socket upgradingOnTheUserListener(DefaultHttpProxyServer relay) throws IOException {
        Socket s = new Socket(TestSupport.LOOPBACK, relay.getListenAddress().getPort());
        closing.add(s);
        s.setSoTimeout(20_000);
        TunnelHandshake.writeRequest(s.getOutputStream(), "localhost", TunnelHandshake.PATH, "notebooks", TOKEN, null);
        return s;
    }

    @Test
    void aStopAsATunnelOfTheUserListenerIsListedSendsItItsGoAway() throws Exception {
        DefaultHttpProxyServer relay = sharedListener();
        TunnelTestAgent a = new TunnelTestAgent("a", -1);
        closing.add(a);
        java.util.concurrent.atomic.AtomicBoolean stopped = new java.util.concurrent.atomic.AtomicBoolean();
        relay.tunnels.afterAdopt = c -> {
            // Listed, its upgrade not returned yet: the stop closes the client connections first.
            unchecked(() -> {
                a.settle();
                relay.abort();
                return null;
            });
            stopped.set(true);
        };
        Socket s = upgradingOnTheUserListener(relay);
        TunnelHandshake.readResponse(s.getInputStream());
        s.setSoTimeout(0);
        a.serve(s);
        TestSupport.eventually("the stop done", stopped::get);
        TestSupport.eventually("a's tunnel closed", a::closed);
        assertEquals(1, a.goAways(), "with a GOAWAY first");
        TestSupport.eventually("counted out", () -> relay.tunnels.backendsKept().isEmpty());
    }

    @Test
    void aStopClosesAnUpgradeOnTheUserListenerWhoseAgentNeverSendsItsSettings() throws Exception {
        DefaultHttpProxyServer relay = sharedListener();
        Socket silent = upgradingOnTheUserListener(relay);
        TunnelHandshake.readResponse(silent.getInputStream());
        assertTrue(silent.getInputStream().read() >= 0, "the relay's preface");
        relay.abort();
        silent.getInputStream().readAllBytes(); // to the end: closed (the read timeout would fail this)
        TestSupport.eventually("its place given back", () -> relay.tunnels.backendsKept().isEmpty());
    }

    @Test
    void anUpgradeOnTheUserListenerThatFailsUnexpectedlyIsClosed() throws Exception {
        DefaultHttpProxyServer relay = sharedListener();
        ((TunnelListener) relay.tunnel).headDeadlineArmed = socket -> {
            throw new IllegalStateException("for the test");
        };
        Socket s = upgradingOnTheUserListener(relay);
        assertEquals(-1, s.getInputStream().read(), "closed, unanswered");
        TunnelListener tunnels = (TunnelListener) relay.tunnel;
        TestSupport.eventually("nothing of it left", () -> !tunnels.handshaking()
                && tunnels.upgradesInProgress(TestSupport.LOOPBACK) == 0);
    }

    @Test
    void anAgentThatTricklesItsSettingsIsClosedAtTheDeadline() throws Exception {
        DefaultHttpProxyServer relay = relay(false, o -> { }, b -> b.withHttp2Options(
                org.microproxy.Http2Options.builder().settingsAckTimeout(java.time.Duration.ofMillis(300)).build()));
        SSLSocket s = upgrading(relay, TOKEN);
        TunnelHandshake.readResponse(s.getInputStream());
        // A SETTINGS frame of 1800 bytes, a byte at a time: each read of the relay's gets one.
        Thread trickle = Thread.ofVirtual().start(() -> {
            try {
                java.io.OutputStream out = s.getOutputStream();
                out.write(new byte[] {0, 0x07, 0x08, 4, 0, 0, 0, 0, 0});
                while (true) {
                    out.write(0);
                    Thread.sleep(20);
                }
            } catch (IOException | InterruptedException e) {
                // closed
            }
        });
        closing.add(trickle::interrupt);
        TestSupport.eventually("its place given back", () -> java.util.Arrays.equals(new int[] {0, 0},
                relay.tunnels.counts("notebooks")) && !((TunnelListener) relay.tunnel).handshaking());
        assertEquals(0, relay.tunnels.tunnels("notebooks").size());
    }

    @Test
    void anAdmissionGivenBackLeavesTheOtherOneCounted() throws Exception {
        DefaultHttpProxyServer relay = relay(false, o -> o.backend("notebooks").maxTunnels(2));
        org.microproxy.TunnelPrincipal agent = new org.microproxy.TunnelPrincipal("notebooks", "x");
        TunnelRegistry.Admission a = relay.tunnels.admit(agent);
        TunnelRegistry.Admission b = relay.tunnels.admit(agent);
        b.release();
        TunnelRegistry.Admission c = relay.tunnels.admit(agent);
        assertTrue(a != null && c != null);
        assertEquals(null, relay.tunnels.admit(agent), "a and c hold both places");
        a.release();
        c.release();
        assertEquals(List.of(0, 0), java.util.Arrays.stream(relay.tunnels.counts("notebooks")).boxed().toList());
    }

    @Test
    void theLastTunnelClosingAsItIsPickedMakesTheRequestPickAgain() throws Exception {
        DefaultHttpProxyServer relay = relay(HashPolicy.queryParameter("session"));
        TunnelTestAgent b = agent(relay, "b", "nb-b");
        Http2UpstreamConnection tunnel = only(relay.tunnels.membersNow("notebooks"));
        java.util.concurrent.atomic.AtomicBoolean picked = new java.util.concurrent.atomic.AtomicBoolean();
        relay.tunnels.afterPick = () -> {
            if (!picked.compareAndSet(false, true)) return;
            unchecked(() -> {
                b.kill();
                // (Ending, but not forgotten: that waits for the lock this runs under, and it closes after.)
                TestSupport.eventually("b takes nothing", () -> !tunnel.usable());
                return null;
            });
        };
        java.util.concurrent.atomic.AtomicInteger rings = new java.util.concurrent.atomic.AtomicInteger();
        relay.tunnels.beforeRing = () -> {
            // The backend has nothing left now; an agent is back before the second pick.
            if (rings.incrementAndGet() == 2) unchecked(() -> agent(relay, "a", "nb-a"));
        };
        assertEquals("a", agentOf(relay, "1"));
        assertEquals(2, rings.get(), "picked twice");
    }

    @Test
    void aStopAsATunnelIsListedLeavesItItsDrain() throws Exception {
        DefaultHttpProxyServer relay = relay();
        java.util.concurrent.atomic.AtomicBoolean stopped = new java.util.concurrent.atomic.AtomicBoolean();
        relay.tunnels.afterAdopt = c -> {
            // Listed, its upgrade not returned yet.
            relay.tunnel.stop(java.time.Duration.ofMinutes(1));
            stopped.set(true);
        };
        TunnelTestAgent a = agent(relay, "a", null);
        TestSupport.eventually("the stop begun", stopped::get);
        Http2UpstreamConnection tunnel = only(relay.tunnels.membersNow("notebooks"));
        assertEquals(tunnel, taken(relay, null, RequestHash.NONE), "still taking streams");
        assertFalse(a.closed());
        a.settle();
        relay.tunnel.stop(java.time.Duration.ZERO);
        TestSupport.eventually("a's tunnel closed", a::closed);
        assertEquals(1, a.goAways(), "with a GOAWAY first");
    }

    @Test
    void oneIdentityOverTwoBackendsHasOneAllowance() throws Exception {
        // As a certificate that names both backends: one agent id for either.
        DefaultHttpProxyServer relay = relay(false, o -> o.maxTunnelsPerAgent(2)
                .authenticator(hello -> hello.backend() == null ? null
                        : new org.microproxy.TunnelPrincipal(hello.backend(), "CN=nb-and-docs")),
                HashPolicy.queryParameter("session"));
        agent(relay, "notebooks", "n", null, TOKEN, -1);
        TunnelTestAgent d = agent(relay, "docs", "d", null, TOKEN, -1);
        assertEquals(503, upgrade(relay, TOKEN), "a third, for notebooks");
        assertEquals(1, value(OVERFLOW));
        d.kill();
        TestSupport.eventually("d gone", () -> relay.tunnels.tunnels("docs").isEmpty()
                && java.util.Arrays.equals(new int[] {0, 0}, relay.tunnels.counts("docs")));
        agent(relay, "notebooks", "n2", null, TOKEN, -1);
        assertEquals(1, value(OVERFLOW));
    }

    @Test
    void aTunnelThatGoesAwayAsItIsTakenOverIsNeitherListedNorCounted() throws Exception {
        DefaultHttpProxyServer relay = relay(false, o -> o.backend("notebooks").maxTunnels(1),
                HashPolicy.queryParameter("session"));
        java.util.concurrent.atomic.AtomicReference<TunnelTestAgent> agent =
                new java.util.concurrent.atomic.AtomicReference<>();
        java.util.concurrent.atomic.AtomicBoolean once = new java.util.concurrent.atomic.AtomicBoolean();
        java.util.concurrent.atomic.AtomicBoolean wentAway = new java.util.concurrent.atomic.AtomicBoolean();
        relay.tunnels.origins().afterTunnelStart = c -> {
            if (!once.compareAndSet(false, true)) return;
            // Started, its reader running, before the relay lists it: the agent goes away now.
            unchecked(() -> {
                agent.get().goAway();
                TestSupport.eventually("the GOAWAY read", () -> !c.usable());
                return null;
            });
            wentAway.set(true);
        };
        long opened = Math.max(0, value("reverse_tunnel.notebooks.cx_total"));
        SSLSocket s = upgrading(relay, TOKEN);
        TunnelHandshake.readResponse(s.getInputStream());
        s.setSoTimeout(0);
        TunnelTestAgent gone = new TunnelTestAgent("gone", -1);
        closing.add(gone);
        agent.set(gone);
        gone.serve(s);
        TestSupport.eventually("the relay closed it", gone::closed);
        TestSupport.eventually("the hook done, the GOAWAY read before the listing", wentAway::get);
        // (The place goes back after the connection closes, on the thread that took it over.)
        TestSupport.eventually("nothing listed or held", () -> java.util.Arrays.equals(new int[] {0, 0},
                relay.tunnels.counts("notebooks")));
        assertEquals(List.of(), relay.tunnels.tunnels("notebooks"));
        assertEquals(opened, value("reverse_tunnel.notebooks.cx_total"), "never listed");
        assertEquals(Set.of(), relay.tunnels.backendsKept());
        agent(relay, "a", "nb-a");
        assertEquals(0, value(OVERFLOW), "its place free");
    }

    @Test
    void theLimitsOnTunnelsAreBounded() {
        RelayOptions.Builder b = RelayOptions.builder();
        for (int bad : new int[] {0, -1, RelayOptions.MAX_TUNNELS + 1}) {
            org.junit.jupiter.api.Assertions.assertThrows(IllegalArgumentException.class, () -> b.maxTunnelsPerBackend(bad));
            org.junit.jupiter.api.Assertions.assertThrows(IllegalArgumentException.class, () -> b.maxTunnelsPerAgent(bad));
            org.junit.jupiter.api.Assertions.assertThrows(IllegalArgumentException.class,
                    () -> b.backend("notebooks").maxTunnels(bad));
        }
        RelayOptions.Builder plain = RelayOptions.builder().authenticator(TOKENS);
        RelayOptions defaults = plain.build();
        assertEquals(0, defaults.maxTunnels("notebooks"), "no limit without hash policies");
        assertEquals(0, defaults.maxTunnelsPerBackend());
        assertEquals(0, defaults.maxTunnelsPerAgent(), "no limit");
        plain.backend("notebooks").hashPolicies(List.of(HashPolicy.sourceIp()));
        assertEquals(RelayOptions.HASHED_MAX_TUNNELS, plain.build().maxTunnels("notebooks"), "bounded with them");
        assertEquals(1024, RelayOptions.HASHED_MAX_TUNNELS);
        assertEquals(0, plain.build().maxTunnels("docs"));
        RelayOptions set = b.maxTunnelsPerBackend(1).maxTunnelsPerAgent(RelayOptions.MAX_TUNNELS)
                .backend("notebooks").maxTunnels(7).authenticator(TOKENS).build();
        assertEquals(7, set.maxTunnels("notebooks"));
        assertEquals(1, set.maxTunnels("other"));
        assertEquals(set.toString(), set.toBuilder().build().toString());
    }

    // ---- agent instances --------------------------------------------------------------------------

    @Test
    void anInstanceKeepsItsSessionsAcrossAReconnect() throws Exception {
        DefaultHttpProxyServer relay = relay(HashPolicy.queryParameter("session"));
        TunnelTestAgent x = agent(relay, "x", "nb-x");
        agent(relay, "y", "nb-y");
        agent(relay, "z", "nb-z");
        Map<String, String> before = sessions(relay, 30);
        assertTrue(before.containsValue("x"), "x has sessions: " + before);
        x.kill();
        TestSupport.eventually("x's tunnel gone", () -> relay.tunnels.tunnels("notebooks").size() == 2);
        agent(relay, "x2", "nb-x");
        Map<String, String> after = sessions(relay, 30);
        Map<String, String> expected = new TreeMap<>(before);
        expected.replaceAll((session, agent) -> agent.equals("x") ? "x2" : agent);
        assertEquals(expected, after, "x's sessions on its new tunnel, the others where they were");
    }

    @Test
    void anInstancesTunnelsAreOneMemberAndARequestTakesTheOneWithRoom() throws Exception {
        DefaultHttpProxyServer relay = relay(HashPolicy.queryParameter("session"));
        TunnelTestAgent x1 = agent(relay, "x1", "nb-x", TOKEN, 1);
        TunnelTestAgent x2 = agent(relay, "x2", "nb-x", TOKEN, 1);
        TunnelTestAgent y = agent(relay, "y", "nb-y", TOKEN, 1);
        // Two members: each hash falls to x's two tunnels together, or to y's one.
        Set<Set<Http2UpstreamConnection>> members = new HashSet<>();
        for (long h = 0; h < 64; h++) members.add(relay.tunnels.member("notebooks", h * 0x9E3779B97F4A7C15L));
        assertEquals(2, members.size(), members.toString());
        Set<Integer> sizes = new HashSet<>();
        Set<Http2UpstreamConnection> all = new HashSet<>();
        for (Set<Http2UpstreamConnection> m : members) {
            sizes.add(m.size());
            all.addAll(m);
        }
        assertEquals(Set.of(1, 2), sizes);
        assertEquals(new HashSet<>(relay.tunnels.tunnels("notebooks")), all);

        String session = sessionOn(relay, Set.of("x1", "x2"));
        long hits = value(HIT);
        CompletableFuture<Response> first =
                CompletableFuture.supplyAsync(() -> unchecked(() -> get(relay, "/hold/1?session=" + session)));
        TestSupport.eventually("one held on x", () -> x1.held() + x2.held() == 1);
        CompletableFuture<Response> second =
                CompletableFuture.supplyAsync(() -> unchecked(() -> get(relay, "/hold/2?session=" + session)));
        TestSupport.eventually("both held on x", () -> x1.held() == 1 && x2.held() == 1);
        assertEquals(hits + 2, value(HIT), "both on the member");
        assertEquals(0, y.held());
        assertEquals("y", agentOf(relay, session), "the member full: y");
        assertEquals(1, value(MISS));
        x1.release();
        x2.release();
        assertEquals(Set.of("x1", "x2"), Set.of(first.get(20, TimeUnit.SECONDS).agent(),
                second.get(20, TimeUnit.SECONDS).agent()));
    }

    @Test
    void agentsOfDifferentIdentitiesNeverShareAMemberWhateverTheyName() throws Exception {
        DefaultHttpProxyServer relay = relay(HashPolicy.queryParameter("session"));
        agent(relay, "p", "same", TOKEN, -1);
        agent(relay, "q", "same", OTHER_TOKEN, -1);
        Set<Integer> sizes = new HashSet<>();
        Set<Set<Http2UpstreamConnection>> members = new HashSet<>();
        for (long h = 0; h < 64; h++) {
            Set<Http2UpstreamConnection> member = relay.tunnels.member("notebooks", h * 0x9E3779B97F4A7C15L);
            sizes.add(member.size());
            members.add(member);
        }
        assertEquals(Set.of(1), sizes, "each member one tunnel");
        assertEquals(2, members.size(), "two members");
        Set<String> served = new HashSet<>(sessions(relay, 30).values());
        assertEquals(Set.of("p", "q"), served);
    }

    @Test
    @SuppressWarnings("unchecked")
    void theAdminsListingShowsTheInstanceEachTunnelNamed() throws Exception {
        DefaultHttpProxyServer relay = relay(true, HashPolicy.queryParameter("session"));
        agent(relay, "a", "nb-a");
        agent(relay, "b", null);
        Set<String> instances = new HashSet<>();
        for (TunnelRegistry.Agent a : relay.tunnels.snapshot()) instances.add(String.valueOf(a.instance()));
        assertEquals(Set.of("nb-a", "null"), instances);

        Map<String, Object> doc =
                (Map<String, Object>) org.microproxy.extras.JsonForTests.parse(admin(relay, "/tunnels?format=json"));
        List<Map<String, Object>> agents = (List<Map<String, Object>>)
                ((List<Map<String, Object>>) doc.get("backends")).getFirst().get("agents");
        Set<List<String>> keys = new HashSet<>();
        for (Map<String, Object> a : agents) keys.add(List.copyOf(a.keySet()));
        assertEquals(Set.of(
                List.of("agent_id", "instance", "remote_address", "connected_at", "age_seconds", "active_streams",
                        "requests", "going_away"),
                List.of("agent_id", "remote_address", "connected_at", "age_seconds", "active_streams", "requests",
                        "going_away")), keys, "an instance only where one was named");
        assertTrue(agents.stream().anyMatch(a -> "nb-a".equals(a.get("instance"))));

        List<String> lines = admin(relay, "/tunnels").lines().toList();
        assertEquals(2, lines.size());
        assertEquals(1, lines.stream().filter(l -> l.matches("notebooks::test#1::127\\.0\\.0\\.1:\\d+::age_seconds=[0-9.]+"
                + "::active_streams=0::requests=0::instance=nb-a")).count(), lines.toString());
        assertEquals(1, lines.stream().filter(l -> l.matches("notebooks::test#1::127\\.0\\.0\\.1:\\d+::age_seconds=[0-9.]+"
                + "::active_streams=0::requests=0")).count(), lines.toString());
    }

    private static String admin(HttpProxyServer relay, String path) throws Exception {
        java.net.http.HttpRequest request = java.net.http.HttpRequest.newBuilder(
                java.net.URI.create("http://127.0.0.1:" + relay.getAdminAddress().getPort() + path))
                .timeout(java.time.Duration.ofSeconds(15)).GET().build();
        try (java.net.http.HttpClient client = java.net.http.HttpClient.newHttpClient()) {
            java.net.http.HttpResponse<String> r = client.send(request, java.net.http.HttpResponse.BodyHandlers.ofString());
            assertEquals(200, r.statusCode());
            return r.body();
        }
    }

    // ---- a cookie the relay makes -----------------------------------------------------------------

    @Test
    void aCookiePolicyWithATtlSetsTheCookieAndTheSessionStaysOnItsAgent() throws Exception {
        DefaultHttpProxyServer relay = relay(HashPolicy.cookie("nb", java.time.Duration.ofMinutes(1), "/"));
        agent(relay, "a", null);
        agent(relay, "b", null);
        agent(relay, "c", null);
        Set<String> firsts = new HashSet<>();
        for (int i = 0; i < 16; i++) {
            Response r = get(relay, "/first");
            assertEquals(200, r.status());
            String setCookie = r.headers().get("set-cookie");
            assertNotNull(setCookie, "a cookie for the next requests");
            assertTrue(setCookie.matches("nb=[A-Za-z0-9_-]{22}; Max-Age=60; Path=/; HttpOnly"), setCookie);
            String cookie = setCookie.substring(0, setCookie.indexOf(';'));
            firsts.add(r.agent());
            for (int j = 0; j < 3; j++) {
                Response again = get(relay, "/again", "Cookie: " + cookie);
                assertEquals(r.agent(), again.agent(), "the cookie's session on the agent of its first request");
                assertNull(again.headers().get("set-cookie"), "it has one");
            }
        }
        assertNotEquals(1, firsts.size(), "new sessions spread: " + firsts);
        assertEquals(0, value(MISS));
    }
}

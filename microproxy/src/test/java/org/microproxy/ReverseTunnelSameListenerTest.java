package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.io.InputStream;
import java.net.Socket;
import java.net.URI;
import java.net.http.HttpClient;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.microproxy.http.HttpObject;
import org.microproxy.http.HttpRequest;
import org.microproxy.http.HttpResponse;
import org.microproxy.impl.TunnelProbe;
import org.microproxy.tls.CertificateAuthority;

/**
 * A relay that takes its agents on its user TLS listener ({@link RelayOptions.Builder#sameListener}):
 * a real agent upgrades on the users' port and serves their requests, the tunnel path is never a
 * user's (404 over HTTP/1.1 and HTTP/2, never routed), nothing before the tunnel's authenticator
 * sees the upgrade, and the upgrade is refused and counted as on a tunnel port.
 */
class ReverseTunnelSameListenerTest {

    private static final CertificateAuthority CA = CertificateAuthority.generate("same-listener-test-ca");
    private static final SSLContext RELAY_TLS = CA.serverContext("localhost");
    private static final String PATH = RelayOptions.DEFAULT_TUNNEL_PATH;
    private static final String TOKEN = "nb-t0ken";

    private final List<AutoCloseable> closing = new CopyOnWriteArrayList<>();
    private final RecordedFlows flows = new RecordedFlows();
    /** The URIs of the requests the relay's filters were made for. */
    private final List<String> filtered = new CopyOnWriteArrayList<>();
    /** The URIs of the requests the relay's trackers were told of. */
    private final List<String> tracked = new CopyOnWriteArrayList<>();
    /** The upgrades the tunnel authenticator was asked about. */
    private final AtomicInteger authenticated = new AtomicInteger();
    /** What the origin saw: each request's path and query. */
    private final List<String> seen = new CopyOnWriteArrayList<>();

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

    private HttpServer origin() {
        HttpServer server = TestSupport.origin(exchange -> {
            URI uri = exchange.getRequestURI();
            String target = uri.getRawPath() + (uri.getRawQuery() == null ? "" : "?" + uri.getRawQuery());
            seen.add(target);
            TestSupport.fixed(200, "origin " + target).handle(exchange);
        });
        closing.add(() -> server.stop(0));
        return server;
    }

    /** The tokens, counting the upgrades they are asked about. */
    private TunnelAuthenticator tokens() {
        TunnelTokens tokens = TunnelTokens.parse("nb=" + TOKEN, "test");
        return hello -> {
            authenticated.incrementAndGet();
            return tokens.authenticate(hello);
        };
    }

    private RelayOptions.Builder options() {
        return RelayOptions.builder().authenticator(tokens()).defaultBackend("nb").sameListener(true);
    }

    /** A relay on a TLS listener (or a plaintext one without {@code tls}), with a counting filter and tracker. */
    private HttpProxyServer relay(RelayOptions.Builder options, boolean tls) {
        HttpFiltersSource counting = new HttpFiltersSourceAdapter() {
            @Override
            public HttpFilters filterRequest(HttpRequest originalRequest, FlowContext flowContext) {
                filtered.add(originalRequest.uri());
                return new HttpFiltersAdapter(originalRequest) {
                    @Override
                    public HttpResponse clientToProxyRequest(HttpObject httpObject) {
                        return null;
                    }
                };
            }
        };
        ActivityTracker requests = new ActivityTracker() {
            @Override
            public void requestReceivedFromClient(FlowContext flowContext, HttpRequest httpRequest) {
                tracked.add(httpRequest.uri());
            }
        };
        HttpProxyServerBootstrap b = TestBootstrap.bootstrap().withPort(0).withRelay(options.build())
                .withFiltersSource(counting).plusActivityTracker(flows).plusActivityTracker(requests);
        if (tls) b.withSslContextSource(() -> RELAY_TLS);
        HttpProxyServer relay = b.start();
        closing.add(relay::abort);
        return relay;
    }

    /** A real agent of {@code nb} dialing the relay's user listener, its tunnel up once this returns. */
    private void agent(HttpProxyServer relay, HttpServer origin, boolean tls) {
        agent(relay, origin, tls, relay.getListenAddress().getPort(), "");
    }

    /**
     * A real agent of {@code nb} dialing {@code port} of the relay at {@code path} (empty for the
     * default tunnel path), its tunnel up once this returns.
     */
    private void agent(HttpProxyServer relay, HttpServer origin, boolean tls, int port, String path) {
        int before = TunnelProbe.agents(relay, "nb");
        AgentOptions.Builder options = AgentOptions.builder()
                .relay(URI.create((tls ? "https" : "http") + "://localhost:" + port + path))
                .backend("nb")
                .target(ReverseProxyMode.parse("http://127.0.0.1:" + origin.getAddress().getPort()))
                .token(() -> TOKEN)
                .connections(1)
                .backoff(RetryBackoff.fixed(Duration.ofMillis(50)));
        if (tls) options.trust(CA.clientContext());
        else options.allowPlaintextForTests(true);
        HttpProxyServer agent = TestBootstrap.bootstrap().withAgent(options.build()).start();
        closing.add(agent::abort);
        TestSupport.eventually("the tunnel of nb", () -> TunnelProbe.agents(relay, "nb") == before + 1);
    }

    /** A TLS connection to the relay's listener offering ALPN {@code http/1.1}, as an agent's is. */
    private Socket tls(HttpProxyServer relay) throws IOException {
        SSLSocket s = (SSLSocket) CA.clientContext().getSocketFactory().createSocket(TestSupport.LOOPBACK,
                relay.getListenAddress().getPort());
        SSLParameters params = s.getSSLParameters();
        params.setApplicationProtocols(new String[] {"http/1.1"});
        s.setSSLParameters(params);
        s.setSoTimeout(20_000);
        s.startHandshake();
        closing.add(s);
        return s;
    }

    /** Sends {@code head} on a new TLS connection and reads the status of the answer's head. */
    private int exchange(HttpProxyServer relay, String head) throws IOException {
        Socket s = tls(relay);
        TestSupport.write(s.getOutputStream(), head);
        return status(s.getInputStream());
    }

    private static int status(InputStream in) throws IOException {
        String head = TestSupport.readUntil(in, "\r\n\r\n");
        if (head.isEmpty()) throw new IOException("the relay closed the connection without a response");
        return Integer.parseInt(head.split("\r\n")[0].split(" ")[1]);
    }

    private static String upgrade(String token, String backend) {
        return "GET " + PATH + " HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\nUpgrade: microproxy-tunnel/1\r\n"
                + "Authorization: Bearer " + token + "\r\nMicroProxy-Backend: " + backend + "\r\n\r\n";
    }

    private static String get(String path) {
        return "GET " + path + " HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
    }

    /** {@return whether the connection was closed after what is left of the answer: end of stream, or reset} */
    private static boolean closedByPeer(InputStream in) {
        try {
            in.readAllBytes(); // the refusal's body, then the end
            return true;
        } catch (java.net.SocketTimeoutException e) {
            return false;
        } catch (IOException e) {
            return true;
        }
    }

    // ---- tests ----------------------------------------------------------------------------------

    @Test
    void anUpgradedAgentHoldsNoSlotUnderTheDownstreamConnectionLimits() throws Exception {
        // The listener admits an agent's connection as any other, under #93's downstream
        // connection limits (it is no agent's until its head is read); once upgraded, the tunnel
        // is the relay's, as on a tunnel port, and its slot is given back.
        HttpServer origin = origin();
        HttpProxyServer relay = TestBootstrap.bootstrap().withPort(0).withRelay(options().build())
                .withSslContextSource(() -> RELAY_TLS).withGlobalDownstreamMaxConnections(1).start();
        closing.add(relay::abort);
        agent(relay, origin, true);
        TestSupport.eventually("a user admitted next to the agent's tunnel", () -> {
            try {
                Socket s = tls(relay);
                TestSupport.write(s.getOutputStream(), get("/next-to-the-agent"));
                return new String(s.getInputStream().readAllBytes(), StandardCharsets.UTF_8)
                        .endsWith("origin /next-to-the-agent");
            } catch (IOException e) {
                return false; // refused while the agent's connection still held the one slot
            }
        });
        assertEquals(1, TunnelProbe.agents(relay, "nb"), "the tunnel still serves");
        assertEquals(List.of("/next-to-the-agent"), seen.stream().distinct().toList());
    }

    @Test
    void anAgentUpgradesOnTheUserPortAndServesTraffic() throws Exception {
        HttpServer origin = origin();
        HttpProxyServer relay = relay(options(), true);
        agent(relay, origin, true);

        // HTTP/1.1 and HTTP/2 users on the same port reach the agent's origin.
        Socket s = tls(relay);
        TestSupport.write(s.getOutputStream(), get("/tree?x=1"));
        String response = new String(s.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        assertTrue(response.startsWith("HTTP/1.1 200"), response);
        assertTrue(response.endsWith("origin /tree?x=1"), response);
        HttpClient h2 = HttpClient.newBuilder().sslContext(CA.clientContext()).version(HttpClient.Version.HTTP_2).build();
        java.net.http.HttpResponse<String> viaH2 = h2.send(java.net.http.HttpRequest.newBuilder(
                URI.create("https://localhost:" + relay.getListenAddress().getPort() + "/h2")).build(),
                java.net.http.HttpResponse.BodyHandlers.ofString());
        assertEquals(HttpClient.Version.HTTP_2, viaH2.version());
        assertEquals("origin /h2", viaH2.body());
        assertEquals(List.of("/tree?x=1", "/h2"), seen);
        assertEquals(1, authenticated.get(), "one upgrade, the agent's");
    }

    @Test
    void theTunnelPathIsNeverRoutedAndAnswers404() throws Exception {
        HttpServer origin = origin();
        HttpProxyServer relay = relay(options(), true);
        agent(relay, origin, true);
        int authenticatedBefore = authenticated.get();

        // Any request there that is no agent's upgrade, however it is written.
        assertEquals(404, exchange(relay, get(PATH)));
        assertEquals(404, exchange(relay, get(PATH + "?x=1")));
        assertEquals(404, exchange(relay, get("/.well-known/./microproxy-tunnel")));
        assertEquals(404, exchange(relay, get("/.well-known/microproxy%2Dtunnel")));
        assertEquals(404, exchange(relay, get("https://localhost" + PATH)));
        assertEquals(404, exchange(relay, "POST " + PATH + " HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\n"
                + "Connection: close\r\n\r\nhi"));
        assertEquals(404, exchange(relay, upgrade(TOKEN, "nb").replace("microproxy-tunnel/1", "websocket")));
        // HTTP/2 users (ALPN h2) cannot upgrade: the path is no user's there either.
        HttpClient h2 = HttpClient.newBuilder().sslContext(CA.clientContext()).version(HttpClient.Version.HTTP_2).build();
        java.net.http.HttpResponse<String> viaH2 = h2.send(java.net.http.HttpRequest.newBuilder(
                URI.create("https://localhost:" + relay.getListenAddress().getPort() + PATH)).build(),
                java.net.http.HttpResponse.BodyHandlers.ofString());
        assertEquals(HttpClient.Version.HTTP_2, viaH2.version());
        assertEquals(404, viaH2.statusCode());

        assertEquals(List.of(), seen, "the origin saw none of them");
        assertEquals(authenticatedBefore, authenticated.get(), "none was taken for an upgrade");
        FlowRecord record = flows.await("the record of " + PATH, r -> r.request() != null && PATH.equals(r.request().uri()));
        assertEquals(404, record.responseCode());
        assertEquals("tunnel_path", record.responseCodeDetails());
        assertTrue(record.responseFlags().contains(ResponseFlag.NO_ROUTE_FOUND), String.valueOf(record.responseFlags()));
        // Its neighbours are users' paths as any other.
        assertEquals(200, exchange(relay, get(PATH + "-not")));
        assertEquals(200, exchange(relay, get(PATH + "/below")));
        assertEquals(List.of(PATH + "-not", PATH + "/below"), seen);
    }

    @Test
    void aFilterOrTrackerOnTheRelayNeverSeesTheAgentsUpgrade() throws Exception {
        HttpServer origin = origin();
        HttpProxyServer relay = relay(options(), true);
        agent(relay, origin, true);
        assertEquals(200, exchange(relay, get("/user")));
        assertEquals(List.of("/user"), filtered, "the user's request only: the upgrade went around the filters");
        assertEquals(List.of("/user"), tracked, "and around the trackers, which never see the agent's token");
        assertTrue(flows.records.stream().noneMatch(r -> r.request() != null && PATH.equals(r.request().uri())),
                "no access record of the upgrade either");
        // A refused upgrade goes around them too.
        assertEquals(401, exchange(relay, upgrade("wrong-t0ken", "nb")));
        assertEquals(List.of("/user"), filtered);
        assertEquals(List.of("/user"), tracked);
    }

    @Test
    void aPlaintextListenerRefusesAgentsWithoutTheTestFlag() throws Exception {
        String e = assertThrows(IllegalStateException.class, () -> relay(options(), false)).getMessage();
        assertTrue(e.contains("only inside TLS") || e.contains("inside its TLS"), e);
        // A tunnel port's own TLS does not cover agents on a plaintext user listener.
        String withPort = assertThrows(IllegalStateException.class,
                () -> relay(options().tunnelPort(0).tls(() -> RELAY_TLS), false)).getMessage();
        assertTrue(withPort.contains("sameListener") && withPort.contains("withSslContextSource"), withPort);
        // With it, as tests do, an agent upgrades without TLS and serves traffic.
        HttpServer origin = origin();
        HttpProxyServer relay = relay(options().allowPlaintextForTests(true), false);
        agent(relay, origin, false);
        try (Socket s = new Socket(TestSupport.LOOPBACK, relay.getListenAddress().getPort())) {
            s.setSoTimeout(20_000);
            TestSupport.write(s.getOutputStream(), get("/plain"));
            String response = new String(s.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
            assertTrue(response.endsWith("origin /plain"), response);
        }
    }

    @Test
    void aByteAfterTheUpgradesHeadGets400AndCounts() throws Exception {
        HttpProxyServer relay = relay(options(), true);
        Socket s = tls(relay);
        // One write, one TLS record: the listener's parser reads the byte with the head.
        TestSupport.write(s.getOutputStream(), upgrade(TOKEN, "nb") + "X");
        assertEquals(400, status(s.getInputStream()));
        assertTrue(closedByPeer(s.getInputStream()));
        assertEquals(0, authenticated.get(), "refused before the authenticator");
        assertEquals(1, TunnelProbe.failedUpgrades(relay, TestSupport.LOOPBACK));
        assertFalse(TunnelProbe.hasAgents(relay, "nb"));
    }

    @Test
    void aBadTokenOnTheUserPortGets401AndCountsTowardsTheLimit() throws Exception {
        HttpProxyServer relay = relay(options().maxUpgradeAttemptsPerAddress(2), true);
        Socket first = tls(relay);
        TestSupport.write(first.getOutputStream(), upgrade("wrong-t0ken", "nb"));
        assertEquals(401, status(first.getInputStream()));
        assertTrue(closedByPeer(first.getInputStream()), "a refusal closes the connection");
        assertEquals(1, TunnelProbe.failedUpgrades(relay, TestSupport.LOOPBACK));
        // A malformed upgrade (no backend) counts as well.
        assertEquals(400, exchange(relay, upgrade(TOKEN, "nb").replace("MicroProxy-Backend: nb\r\n", "")));
        assertEquals(2, TunnelProbe.failedUpgrades(relay, TestSupport.LOOPBACK));
        assertEquals(1, authenticated.get());
        // The address has used up its attempts: even a good token gets 429, without the authenticator.
        assertEquals(429, exchange(relay, upgrade(TOKEN, "nb")));
        assertEquals(1, authenticated.get());
        assertFalse(TunnelProbe.hasAgents(relay, "nb"));
        // The limit is on upgrades only: the address's user requests are still routed (503: nb has
        // no agent connected), not refused.
        assertEquals(503, exchange(relay, get("/user")));
    }

    @Test
    void withoutSameListenerTheUserListenerTreatsThePathAsAnyOther() throws Exception {
        // A relay whose agents use a tunnel port: the user listener is as before, the path a user's.
        HttpServer origin = origin();
        HttpProxyServer relay = relay(RelayOptions.builder().authenticator(tokens()).defaultBackend("nb")
                .tunnelPort(0), true);
        AgentOptions options = AgentOptions.builder()
                .relay(URI.create("https://localhost:" + TunnelProbe.tunnelPort(relay)))
                .backend("nb")
                .target(ReverseProxyMode.parse("http://127.0.0.1:" + origin.getAddress().getPort()))
                .token(() -> TOKEN)
                .trust(CA.clientContext())
                .connections(1)
                .backoff(RetryBackoff.fixed(Duration.ofMillis(50)))
                .build();
        HttpProxyServer agent = TestBootstrap.bootstrap().withAgent(options).start();
        closing.add(agent::abort);
        TestSupport.eventually("the tunnel of nb", () -> TunnelProbe.hasAgents(relay, "nb"));
        assertEquals(200, exchange(relay, get(PATH)));
        assertEquals(List.of(PATH), seen);
        assertEquals(List.of(PATH), filtered, "a user's request, filtered as any other");
    }

    @Test
    void anUpgradeAtAnotherPathOrWithAnotherMethodIsRefusedAsOnATunnelPortAndNeverRouted() throws Exception {
        HttpServer origin = origin();
        HttpProxyServer relay = relay(options().tunnelPath("/custom-tunnel"), true);
        agent(relay, origin, true, relay.getListenAddress().getPort(), "/custom-tunnel");
        int authenticatedBefore = authenticated.get();

        // An agent of another backend configured without the relay's path asks at the default one:
        // refused 404, as the tunnel port does, never routed to nb with its token.
        Socket s = tls(relay);
        TestSupport.write(s.getOutputStream(), upgrade("othert0ken", "other"));
        assertEquals(404, status(s.getInputStream()));
        assertTrue(closedByPeer(s.getInputStream()), "a refusal closes the connection");
        // At any other path, with another method, or without Connection: Upgrade, as on a tunnel port.
        assertEquals(404, exchange(relay, upgrade(TOKEN, "nb").replace(PATH, "/tree")));
        assertEquals(405, exchange(relay, upgrade(TOKEN, "nb").replace("GET " + PATH, "HEAD /custom-tunnel")));
        assertEquals(426, exchange(relay, upgrade(TOKEN, "nb").replace(PATH, "/custom-tunnel")
                .replace("Connection: Upgrade", "Connection: close")));

        assertEquals(List.of(), seen, "no backend saw them, nor an agent's token");
        assertEquals(List.of(), filtered);
        assertEquals(List.of(), tracked);
        assertTrue(flows.records.stream().noneMatch(r -> r.request() != null), "nor any access record");
        assertEquals(authenticatedBefore, authenticated.get(), "refused before the authenticator");
        assertEquals(4, TunnelProbe.failedUpgrades(relay, TestSupport.LOOPBACK), "each counted, as on a tunnel port");
        // A user's request with another Upgrade at that path is still the users' 404.
        assertEquals(404, exchange(relay, upgrade(TOKEN, "nb").replace(PATH, "/custom-tunnel")
                .replace("microproxy-tunnel/1", "websocket")));
        assertEquals(200, exchange(relay, get("/tree")));
        assertEquals(List.of("/tree"), seen);
    }

    @Test
    void anH2cOnlyListenerRefusesSameListenerEvenWithATunnelPort() {
        String e = assertThrows(IllegalStateException.class, () -> {
            HttpProxyServer relay = TestBootstrap.bootstrap().withPort(0).withHttp2CleartextOnly(true)
                    .withRelay(options().tunnelPort(0).tls(() -> RELAY_TLS).allowPlaintextForTests(true).build())
                    .start();
            closing.add(relay::abort);
        }).getMessage();
        assertTrue(e.contains("h2c-only"), e);
        // Without sameListener such a relay starts: its agents use the tunnel port.
        HttpProxyServer relay = TestBootstrap.bootstrap().withPort(0).withHttp2CleartextOnly(true)
                .withRelay(options().sameListener(false).tunnelPort(0).tls(() -> RELAY_TLS).build()).start();
        closing.add(relay::abort);
        assertTrue(TunnelProbe.tunnelPort(relay) > 0);
    }

    @Test
    void anUpgradeAfterTheListenersStopGets503AndDoesNotCount() throws Exception {
        HttpProxyServer relay = relay(options(), true);
        Socket open = tls(relay); // a user connection, open before the listeners stop
        relay.stopListeners();
        assertFalse(TunnelProbe.accepting(relay));
        TestSupport.write(open.getOutputStream(), upgrade(TOKEN, "nb"));
        assertEquals(503, status(open.getInputStream()));
        assertTrue(closedByPeer(open.getInputStream()), "a refusal closes the connection");
        assertEquals(0, authenticated.get(), "refused before the authenticator");
        assertEquals(0, TunnelProbe.failedUpgrades(relay, TestSupport.LOOPBACK), "a relay that stops is no agent's failure");
        assertFalse(TunnelProbe.hasAgents(relay, "nb"));
    }

    @Test
    void anUpgradeWhileTheRelayDrainsGets503() throws Exception {
        HttpProxyServer relay = relay(options(), true);
        Thread draining = Thread.ofVirtual().start(() -> relay.drain(Duration.ofMinutes(5)));
        closing.add(draining::interrupt);
        TestSupport.eventually("the drain", () -> !TunnelProbe.accepting(relay));
        // The listener still takes connections while it drains; the tunnels take no agent.
        assertEquals(503, exchange(relay, upgrade(TOKEN, "nb")));
        assertEquals(0, authenticated.get());
        assertEquals(0, TunnelProbe.failedUpgrades(relay, TestSupport.LOOPBACK));
    }

    @Test
    void aRelayWithATunnelPortAlsoTakesAgentsOnTheUserListener() throws Exception {
        HttpServer origin = origin();
        HttpProxyServer relay = relay(options().tunnelPort(0), true);
        int tunnelPort = TunnelProbe.tunnelPort(relay);
        assertTrue(tunnelPort != relay.getListenAddress().getPort());
        agent(relay, origin, true); // on the user listener
        agent(relay, origin, true, tunnelPort, ""); // on the tunnel port
        assertEquals(2, TunnelProbe.agents(relay, "nb"));
        assertEquals(2, authenticated.get(), "one upgrade on each");
        assertEquals(200, exchange(relay, get("/both")));
        assertEquals(List.of("/both"), seen);
        // The user listener's tunnel path is no user's; the tunnel port serves no user.
        assertEquals(404, exchange(relay, get(PATH)));
        assertEquals(List.of("/both"), seen);
        // A bad token is refused on each, counted in the one table of the address.
        assertEquals(401, exchange(relay, upgrade("wrong-t0ken", "nb")));
        Socket port = CA.clientContext().getSocketFactory().createSocket(TestSupport.LOOPBACK, tunnelPort);
        closing.add(port);
        port.setSoTimeout(20_000);
        TestSupport.write(port.getOutputStream(), upgrade("wrong-t0ken", "nb"));
        assertEquals(401, status(port.getInputStream()));
        assertEquals(2, TunnelProbe.failedUpgrades(relay, TestSupport.LOOPBACK));
        assertEquals(2, TunnelProbe.agents(relay, "nb"));
    }
}

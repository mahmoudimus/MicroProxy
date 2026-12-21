package org.microproxy.impl;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Consumer;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocket;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.microproxy.AgentOptions;
import org.microproxy.HttpProxyServer;
import org.microproxy.HttpProxyServerBootstrap;
import org.microproxy.MicroProxy;
import org.microproxy.RelayOptions;
import org.microproxy.RetryBackoff;
import org.microproxy.ReverseProxyMode;
import org.microproxy.SslContextSource;
import org.microproxy.TestBootstrap;
import org.microproxy.TestSupport;
import org.microproxy.TunnelTestAgent;
import org.microproxy.TunnelTokens;
import org.microproxy.extras.JsonForTests;
import org.microproxy.stats.Counter;
import org.microproxy.stats.Gauge;
import org.microproxy.stats.Metric;
import org.microproxy.stats.StatsFormatter;
import org.microproxy.stats.StatsRegistry;
import org.microproxy.stats.Tag;
import org.microproxy.stats.TagExtractor;
import org.microproxy.tls.CertificateAuthority;

/**
 * The reverse tunnels' stats ({@code reverse_tunnel.<backend>.*}, {@link
 * ProtocolStats.ReverseTunnelStats}) on a relay and on an agent, and the admin's {@code /tunnels},
 * {@code /listeners} and {@code /config_dump} of a relay. The relay's agents are fake ({@link
 * TunnelTestAgent}) unless a test needs a real one ({@code withAgent}).
 */
class ReverseTunnelStatsTest {

    private static final CertificateAuthority CA = CertificateAuthority.generate("reverse-tunnel-stats-ca");
    private static final SSLContext TUNNEL_TLS = CA.serverContext("localhost");
    private static final SSLContext AGENT_TLS = CA.clientContext();
    private static final String TOKEN = "n0tebooks-st4ts-t0ken";
    private static final TunnelTokens TOKENS = TunnelTokens.parse("notebooks=" + TOKEN
            + "\nalpha=alpha-t0ken\nbeta=beta-t0ken\ngamma=gamma-t0ken\nreplies=replies-t0ken", "test");
    private static final HttpClient HTTP = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(10)).build();

    private final List<AutoCloseable> closing = new CopyOnWriteArrayList<>();
    private final List<HttpProxyServer> servers = new CopyOnWriteArrayList<>();

    @AfterEach
    void tearDown() throws Exception {
        for (int i = closing.size() - 1; i >= 0; i--) {
            try {
                closing.get(i).close();
            } catch (Exception e) {
                // next
            }
        }
        servers.forEach(HttpProxyServer::abort);
    }

    // ---- helpers -------------------------------------------------------------------------------

    private static RelayOptions.Builder options() {
        SslContextSource tls = () -> TUNNEL_TLS;
        return RelayOptions.builder().authenticator(TOKENS).tunnelPort(0).tls(tls).defaultBackend("notebooks");
    }

    /** A relay on any port, its agents on a tunnel port of its own, with {@code stats}, configured further by {@code more}. */
    private DefaultHttpProxyServer relay(StatsRegistry stats, Consumer<HttpProxyServerBootstrap> more) {
        HttpProxyServerBootstrap b = TestBootstrap.bootstrap().withPort(0).withRelay(options().build()).withStats(stats);
        more.accept(b);
        DefaultHttpProxyServer server = (DefaultHttpProxyServer) b.start();
        servers.add(server);
        return server;
    }

    private DefaultHttpProxyServer relay(StatsRegistry stats) {
        return relay(stats, b -> {});
    }

    private static TunnelListener listener(DefaultHttpProxyServer relay) {
        return (TunnelListener) relay.tunnel;
    }

    /** A fake agent of {@code backend}, connected with {@code token} and serving: its tunnel is up once this returns. */
    private TunnelTestAgent agent(DefaultHttpProxyServer relay, String backend, String token, long maxStreams)
            throws IOException {
        TunnelRegistry registry = relay.tunnels;
        int before = registry.tunnels(backend).size();
        Socket plain = new Socket(TestSupport.LOOPBACK, listener(relay).address().getPort());
        closing.add(plain);
        SSLSocket s = (SSLSocket) AGENT_TLS.getSocketFactory().createSocket(plain, "localhost", plain.getPort(), true);
        closing.add(s);
        s.setUseClientMode(true);
        s.startHandshake();
        s.setSoTimeout(20_000);
        TunnelHandshake.writeRequest(s.getOutputStream(), "localhost", TunnelHandshake.PATH, backend, token);
        TunnelHandshake.readResponse(s.getInputStream());
        s.setSoTimeout(0);
        TunnelTestAgent agent = new TunnelTestAgent(backend, maxStreams);
        closing.add(agent);
        agent.serve(s);
        TestSupport.eventually("the tunnel of " + backend, () -> registry.tunnels(backend).size() == before + 1);
        return agent;
    }

    private TunnelTestAgent agent(DefaultHttpProxyServer relay) throws IOException {
        return agent(relay, "notebooks", TOKEN, -1);
    }

    /** A GET for {@code path} on the relay's listener, over HTTP/1.1: the status. */
    private static int get(HttpProxyServer relay, String path) throws IOException {
        try (Socket s = new Socket(TestSupport.LOOPBACK, relay.getListenAddress().getPort())) {
            s.setSoTimeout(20_000);
            TestSupport.write(s.getOutputStream(), "GET " + path + " HTTP/1.1\r\nHost: notebooks.relay.test\r\n"
                    + "Connection: close\r\n\r\n");
            InputStream in = s.getInputStream();
            String head = TestSupport.readUntil(in, "\r\n\r\n");
            if (head.isEmpty()) throw new IOException("no response to " + path);
            in.readAllBytes();
            return Integer.parseInt(head.split(" ")[1]);
        }
    }

    private static <T> CompletableFuture<T> async(Callable<T> call) {
        return CompletableFuture.supplyAsync(() -> {
            try {
                return call.call();
            } catch (Exception e) {
                throw new IllegalStateException(e);
            }
        });
    }

    @FunctionalInterface
    private interface Callable<T> {
        T call() throws Exception;
    }

    /** The value of counter or gauge {@code name}, or -1 when it is not registered. */
    private static long value(StatsRegistry stats, String name) {
        return switch (stats.get(name)) {
            case null -> -1;
            case Counter c -> c.value();
            case Gauge g -> g.value();
            default -> throw new AssertionError(name + " is no counter or gauge");
        };
    }

    private static void awaitValue(StatsRegistry stats, String name, long expected) {
        TestSupport.eventually(name + " = " + expected + " (is " + value(stats, name) + ")",
                () -> value(stats, name) == expected);
    }

    private static HttpResponse<String> admin(HttpProxyServer proxy, String path) throws Exception {
        InetSocketAddress a = proxy.getAdminAddress();
        HttpRequest request = HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + a.getPort() + path))
                .timeout(Duration.ofSeconds(15)).GET().build();
        return HTTP.send(request, HttpResponse.BodyHandlers.ofString());
    }

    // ---- the relay's counters --------------------------------------------------------------------

    @Test
    void theRelayCountsTunnelsRequestsAndRequestsWithoutAnAgent() throws Exception {
        StatsRegistry stats = StatsRegistry.create();
        DefaultHttpProxyServer relay = relay(stats);
        String p = "reverse_tunnel.notebooks.";

        // K = 1 before any agent: 503, no_agent.
        assertEquals(503, get(relay, "/before"));
        assertEquals(1, value(stats, p + "no_agent"));
        assertEquals(0, value(stats, p + "cx_total"));
        assertEquals(0, value(stats, p + "cx_active"));

        // N = 2 connects.
        TunnelTestAgent a = agent(relay);
        TunnelTestAgent b = agent(relay);
        assertEquals(2, value(stats, p + "cx_total"));
        assertEquals(2, value(stats, p + "cx_active"));

        // M = 3 requests.
        for (int i = 0; i < 3; i++) assertEquals(200, get(relay, "/r" + i));
        assertEquals(3, value(stats, p + "rq_total"));
        assertEquals(3, a.streams() + b.streams(), "each request one stream");
        awaitValue(stats, p + "rq_active", 0);
        assertEquals(3, relay.tunnels.snapshot().stream().mapToLong(TunnelRegistry.Agent::requests).sum(),
                "the agents' requests add up to rq_total");

        // A request in flight is active until it ends.
        CompletableFuture<Integer> held = async(() -> get(relay, "/hold/1"));
        TestSupport.eventually("the request held", () -> a.held() + b.held() == 1);
        assertEquals(1, value(stats, p + "rq_active"));
        a.release();
        b.release();
        assertEquals(200, held.get(20, TimeUnit.SECONDS));
        awaitValue(stats, p + "rq_active", 0);
        assertEquals(4, value(stats, p + "rq_total"));

        // A disconnect: one tunnel fewer, none more opened.
        a.kill();
        awaitValue(stats, p + "cx_active", 1);
        assertEquals(2, value(stats, p + "cx_total"));
        b.kill();
        awaitValue(stats, p + "cx_active", 0);
        TestSupport.eventually("no agent left", () -> !relay.tunnels.hasAgents("notebooks"));

        // K = 2 more without an agent.
        assertEquals(503, get(relay, "/after/1"));
        assertEquals(503, get(relay, "/after/2"));
        assertEquals(3, value(stats, p + "no_agent"));
        assertEquals(4, value(stats, p + "rq_total"), "a request without an agent opens no stream");
        assertEquals(-1, value(stats, p + "reconnects"), "the relay has no reconnects: the agent counts them");
    }

    @Test
    void aBackendWhoseAgentsAreFullIsNoNoAgent() throws Exception {
        StatsRegistry stats = StatsRegistry.create();
        DefaultHttpProxyServer relay = relay(stats, b -> b.withConnectTimeout(1));
        TunnelTestAgent agent = agent(relay, "notebooks", TOKEN, 1);
        CompletableFuture<Integer> held = async(() -> get(relay, "/hold/1"));
        TestSupport.eventually("the request held", () -> agent.held() == 1);
        assertEquals(503, get(relay, "/overflow"), "UO: the agent has no room");
        assertEquals(0, value(stats, "reverse_tunnel.notebooks.no_agent"));
        agent.release();
        assertEquals(200, held.get(20, TimeUnit.SECONDS));
        assertEquals(1, value(stats, "reverse_tunnel.notebooks.rq_total"));
    }

    @Test
    void withoutMetricsNothingIsCounted() throws Exception {
        DefaultHttpProxyServer relay = (DefaultHttpProxyServer) TestBootstrap.bootstrap().withPort(0)
                .withRelay(options().build()).start();
        servers.add(relay);
        agent(relay);
        assertEquals(200, get(relay, "/r"));
        assertEquals(List.of(), relay.stats.reverseTunnels.names());
        assertEquals(1, relay.tunnels.snapshot().getFirst().requests(), "the admin's listing counts all the same");
    }

    // ---- tags and the bound on backends -----------------------------------------------------------

    @Test
    void theBackendIsTheTagMicroproxyTunnelBackend() throws Exception {
        StatsRegistry stats = StatsRegistry.create();
        DefaultHttpProxyServer relay = relay(stats);
        agent(relay);
        Metric m = stats.get("reverse_tunnel.notebooks.cx_total");
        assertNotNull(m);
        assertEquals("reverse_tunnel.cx_total", m.tagExtractedName());
        assertEquals(List.of(new Tag("microproxy_tunnel_backend", "notebooks")), m.tags());
        String prometheus = StatsFormatter.prometheus(stats, x -> true);
        assertTrue(prometheus.contains("envoy_reverse_tunnel_cx_active{microproxy_tunnel_backend=\"notebooks\"} 1\n"),
                prometheus);
        assertTrue(prometheus.contains("envoy_reverse_tunnel_cx_total{microproxy_tunnel_backend=\"notebooks\"} 1\n"),
                prometheus);
        // The byte tunnels keep their own tag, and are not taken for a backend.
        assertEquals(List.of(new Tag("microproxy_tunnel_kind", "h2_connect")),
                stats.tagExtractor().extract("tunnel.h2_connect.total").tags());
    }

    @Test
    void aBackendNamedLikeAnotherTagsWordIsStillTheBackend() {
        // The rules that read the end of a name (replies.<reply>, flow_rejected.<reason>, ...) would
        // take reverse_tunnel.replies.cx_total for a SOCKS reply "cx_total" if they ran first.
        TagExtractor extractor = TagExtractor.envoyDefaults();
        for (String backend : List.of("replies", "flow_rejected", "handshake_failures", "congestion_controller",
                "dropped_initials", "close_codes", "budget_exceeded", "downstream_rq_response_flag", "notebooks")) {
            for (String stat : List.of("cx_active", "cx_total", "rq_active", "rq_total", "no_agent", "reconnects")) {
                TagExtractor.Result r = extractor.extract("reverse_tunnel." + backend + "." + stat);
                assertEquals("reverse_tunnel." + stat, r.tagExtractedName(), backend + "." + stat);
                assertEquals(List.of(new Tag("microproxy_tunnel_backend", backend)), r.tags(), backend + "." + stat);
            }
        }
    }

    @Test
    void aBackendCalledRepliesKeepsItsCountersInPrometheus() throws Exception {
        StatsRegistry stats = StatsRegistry.create();
        DefaultHttpProxyServer relay = relay(stats);
        agent(relay, "replies", "replies-t0ken", -1);
        String prometheus = StatsFormatter.prometheus(stats, x -> true);
        // A counter and a gauge in one family would leave the counters out.
        assertTrue(prometheus.contains("envoy_reverse_tunnel_cx_total{microproxy_tunnel_backend=\"replies\"} 1\n"),
                prometheus);
        assertTrue(prometheus.contains("envoy_reverse_tunnel_cx_active{microproxy_tunnel_backend=\"replies\"} 1\n"),
                prometheus);
        assertFalse(prometheus.contains("envoy_reverse_tunnel_replies"), prometheus);
    }

    @Test
    void aTunnelIsListedAndCountedBeforeItTakesStreams() throws Exception {
        StatsRegistry stats = StatsRegistry.create();
        DefaultHttpProxyServer relay = relay(stats);
        TunnelRegistry registry = relay.tunnels;
        // What the registry shows the moment the tunnel can take a user's stream.
        AtomicReference<String> seen = new AtomicReference<>();
        registry.afterAdopt = c -> seen.set("routable=" + registry.tunnels("notebooks").contains(c)
                + " listed=" + registry.snapshot().size()
                + " cx_total=" + value(stats, "reverse_tunnel.notebooks.cx_total"));
        agent(relay);
        TestSupport.eventually("the tunnel adopted", () -> seen.get() != null);
        assertEquals("routable=true listed=1 cx_total=1", seen.get());
    }

    @Test
    void backendsPastMaxClustersCountInOther() throws Exception {
        StatsRegistry stats = StatsRegistry.builder().maxClusters(2).build();
        DefaultHttpProxyServer relay = relay(stats);
        agent(relay, "alpha", "alpha-t0ken", -1);
        agent(relay, "beta", "beta-t0ken", -1);
        agent(relay, "gamma", "gamma-t0ken", -1);
        agent(relay, "gamma", "gamma-t0ken", -1);
        assertEquals(List.of("alpha", "beta"), relay.stats.reverseTunnels.names());
        assertEquals(1, value(stats, "reverse_tunnel.alpha.cx_total"));
        assertEquals(1, value(stats, "reverse_tunnel.beta.cx_active"));
        assertEquals(-1, value(stats, "reverse_tunnel.gamma.cx_total"), "no stats of its own");
        assertEquals(2, value(stats, "reverse_tunnel.other.cx_total"));
        assertEquals(2, value(stats, "reverse_tunnel.other.cx_active"));
        assertEquals(1, value(stats, "reverse_tunnel.alpha.cx_active"), "other's tunnels are not alpha's");
    }

    @Test
    void underLruANewBackendTakesTheStatsOfTheOneUsedLeastRecently() throws Exception {
        StatsRegistry stats = StatsRegistry.builder().maxClusters(2).clusterOverflow(StatsRegistry.Overflow.LRU).build();
        DefaultHttpProxyServer relay = relay(stats);
        agent(relay, "alpha", "alpha-t0ken", -1);
        agent(relay, "beta", "beta-t0ken", -1);
        agent(relay, "gamma", "gamma-t0ken", -1);
        assertEquals(List.of("beta", "gamma"), relay.stats.reverseTunnels.names());
        assertEquals(-1, value(stats, "reverse_tunnel.alpha.cx_total"), "forgotten");
        assertEquals(-1, value(stats, "reverse_tunnel.alpha.cx_active"), "forgotten");
        assertEquals(1, value(stats, "reverse_tunnel.gamma.cx_total"));
        assertEquals(1, value(stats, "reverse_tunnel.gamma.cx_active"));
        assertEquals(-1, value(stats, "reverse_tunnel.other.cx_total"));
    }

    // ---- the agent's counters --------------------------------------------------------------------

    @Test
    void theAgentCountsAReconnectAfterTheRelayClosesItsTunnel() throws Exception {
        StatsRegistry relayStats = StatsRegistry.create();
        DefaultHttpProxyServer relay = relay(relayStats);
        HttpServer origin = TestSupport.origin(TestSupport.fixed(200, "from the backend"));
        closing.add(() -> origin.stop(0));
        StatsRegistry agentStats = StatsRegistry.create();
        HttpProxyServer agent = TestBootstrap.bootstrap().withStats(agentStats).withAgent(AgentOptions.builder()
                .relay(URI.create("https://localhost:" + listener(relay).address().getPort()))
                .backend("notebooks")
                .target(ReverseProxyMode.parse("http://127.0.0.1:" + origin.getAddress().getPort()))
                .token(() -> TOKEN)
                .trust(AGENT_TLS)
                .connections(1)
                .backoff(RetryBackoff.fixed(Duration.ofMillis(20)))
                .build()).start();
        servers.add(agent);
        String p = "reverse_tunnel.notebooks.";
        awaitValue(agentStats, p + "cx_active", 1);
        TestSupport.eventually("the relay lists the agent", () -> relay.tunnels.hasAgents("notebooks"));
        assertEquals(1, value(agentStats, p + "cx_total"));
        assertEquals(0, value(agentStats, p + "reconnects"), "the first tunnel is no reconnect");
        assertEquals(-1, value(agentStats, p + "rq_total"), "the relay counts requests");
        assertEquals(200, get(relay, "/through"));
        assertEquals(1, value(relayStats, p + "rq_total"));

        // The relay closes the tunnel: the agent dials again.
        relay.tunnels.tunnels("notebooks").getFirst().shutdown("closed by the test");
        awaitValue(agentStats, p + "reconnects", 1);
        awaitValue(agentStats, p + "cx_total", 2);
        awaitValue(agentStats, p + "cx_active", 1);
        awaitValue(relayStats, p + "cx_total", 2);
        awaitValue(relayStats, p + "cx_active", 1);
        TestSupport.eventually("the new tunnel listed", () -> relay.tunnels.hasAgents("notebooks"));
        assertEquals(200, get(relay, "/again"));
        assertEquals(2, value(relayStats, p + "rq_total"));
        assertEquals(1, value(agentStats, p + "reconnects"));
    }

    // ---- the admin --------------------------------------------------------------------------------

    @Test
    @SuppressWarnings("unchecked")
    void tunnelsListsTheAgentsByBackendWithTheirAgeAndStreams() throws Exception {
        DefaultHttpProxyServer relay = relay(StatsRegistry.create(),
                b -> b.withAdmin(new InetSocketAddress(TestSupport.LOOPBACK, 0)));
        TunnelTestAgent a = agent(relay);
        TunnelTestAgent b = agent(relay);
        agent(relay, "alpha", "alpha-t0ken", -1);
        CompletableFuture<Integer> held = async(() -> get(relay, "/hold/1"));
        TestSupport.eventually("the request at an agent", () -> relay.tunnels.snapshot().stream()
                .mapToInt(TunnelRegistry.Agent::activeStreams).sum() == 1);

        HttpResponse<String> r = admin(relay, "/tunnels?format=json");
        assertEquals(200, r.statusCode());
        assertEquals("application/json", r.headers().firstValue("content-type").orElseThrow());
        Map<String, Object> doc = (Map<String, Object>) JsonForTests.parse(r.body());
        assertEquals(Set.of("backends"), doc.keySet());
        List<Map<String, Object>> backends = (List<Map<String, Object>>) doc.get("backends");
        assertEquals(List.of("alpha", "notebooks"), backends.stream().map(x -> x.get("name")).toList());
        List<Map<String, Object>> notebooks = (List<Map<String, Object>>) backends.get(1).get("agents");
        assertEquals(2, notebooks.size());
        long streams = 0;
        long requests = 0;
        for (Map<String, Object> agent : notebooks) {
            assertEquals(List.of("agent_id", "remote_address", "connected_at", "age_seconds", "active_streams", "requests",
                    "going_away"), List.copyOf(agent.keySet()));
            assertEquals("test#1", agent.get("agent_id"));
            assertTrue(((String) agent.get("remote_address")).startsWith("127.0.0.1:"), r.body());
            assertNotNull(java.time.Instant.parse((String) agent.get("connected_at")));
            assertTrue(((Number) agent.get("age_seconds")).doubleValue() > 0, r.body());
            assertEquals(false, agent.get("going_away"));
            streams += ((Number) agent.get("active_streams")).longValue();
            requests += ((Number) agent.get("requests")).longValue();
        }
        assertEquals(1, streams, r.body());
        assertEquals(1, requests, r.body());
        List<Map<String, Object>> alpha = (List<Map<String, Object>>) backends.get(0).get("agents");
        assertEquals("test#2", alpha.getFirst().get("agent_id"));

        HttpResponse<String> text = admin(relay, "/tunnels");
        assertEquals("text/plain; charset=utf-8", text.headers().firstValue("content-type").orElseThrow());
        List<String> lines = text.body().lines().toList();
        assertEquals(3, lines.size(), text.body());
        assertTrue(lines.getFirst().matches("alpha::test#2::127\\.0\\.0\\.1:\\d+::age_seconds=[0-9.]+"
                + "::active_streams=0::requests=0"), lines.getFirst());
        assertTrue(lines.stream().anyMatch(l -> l.startsWith("notebooks::test#1::") && l.contains("::active_streams=1::")),
                text.body());

        a.release();
        b.release();
        assertEquals(200, held.get(20, TimeUnit.SECONDS));
    }

    @Test
    void tunnelsIsEmptyOnAProxyThatIsNoRelay() throws Exception {
        HttpProxyServer proxy = TestBootstrap.bootstrap().withPort(0)
                .withAdmin(new InetSocketAddress(TestSupport.LOOPBACK, 0)).start();
        servers.add(proxy);
        HttpResponse<String> json = admin(proxy, "/tunnels?format=json");
        assertEquals(200, json.statusCode());
        assertEquals(Map.of("backends", List.of()), JsonForTests.parse(json.body()));
        assertEquals("", admin(proxy, "/tunnels").body());
        assertFalse(admin(proxy, "/listeners").body().contains("_tunnel::"));
    }

    @Test
    @SuppressWarnings("unchecked")
    void theTunnelPortIsAListener() throws Exception {
        DefaultHttpProxyServer relay = relay(StatsRegistry.create(),
                b -> b.withName("edge").withAdmin(new InetSocketAddress(TestSupport.LOOPBACK, 0)));
        String address = AdminServer.hostPort(listener(relay).address());
        String text = admin(relay, "/listeners").body();
        assertTrue(text.contains("edge_tunnel::" + address + "::tcp::tls,http/1.1,microproxy-tunnel/1\n"), text);
        Map<String, Object> doc = (Map<String, Object>) JsonForTests.parse(admin(relay, "/listeners?format=json").body());
        List<Map<String, Object>> listeners = (List<Map<String, Object>>) doc.get("listener_statuses");
        Map<String, Object> tunnel = listeners.stream().filter(l -> "edge_tunnel".equals(l.get("name"))).findFirst()
                .orElseThrow();
        assertEquals(address, tunnel.get("local_address"));
        assertEquals(true, tunnel.get("accepting"));
        listener(relay).stopAccepting();
        assertTrue(admin(relay, "/listeners").body().contains("edge_tunnel::" + address
                + "::tcp::tls,http/1.1,microproxy-tunnel/1::not_accepting\n"));
    }

    @Test
    @SuppressWarnings("unchecked")
    void configDumpShowsTheRelayWithoutItsTokens() throws Exception {
        DefaultHttpProxyServer relay = relay(StatsRegistry.create(), b -> b
                .withAdmin(new InetSocketAddress(TestSupport.LOOPBACK, 0))
                .withCommandLineOptions(List.of("--mode", "relay", "--tunnel-port", "0", "--tunnel-tokens",
                        "/etc/microproxy/tokens")));
        String body = admin(relay, "/config_dump").body();
        assertFalse(body.contains(TOKEN), body);
        assertFalse(body.contains("alpha-t0ken"), body);
        assertFalse(body.contains("/etc/microproxy/tokens"), "a secret option's value is redacted: " + body);
        Map<String, Object> doc = (Map<String, Object>) JsonForTests.parse(body);
        Map<String, Object> boot = (Map<String, Object>) ((Map<String, Object>) ((List<Object>) doc.get("configs"))
                .getFirst()).get("bootstrap");
        Map<String, Object> r = (Map<String, Object>) boot.get("relay");
        assertEquals(0L, ((Number) r.get("tunnel_port")).longValue());
        assertEquals(AdminServer.hostPort(listener(relay).address()), r.get("tunnel_address"));
        assertEquals(TunnelHandshake.PATH, r.get("tunnel_path"));
        assertEquals(TunnelTokens.class.getName(), r.get("authenticator"));
        assertEquals(AdminConfigDump.REDACTED, r.get("tokens"));
        assertEquals("notebooks", r.get("default_backend"));
        assertNull(boot.get("agent"));
    }

    @Test
    @SuppressWarnings("unchecked")
    void configDumpShowsTheAgentWithoutItsTokenOrProxyPassword() {
        DefaultHttpProxyServerBootstrap b = (DefaultHttpProxyServerBootstrap) TestBootstrap.bootstrap().withPort(0)
                .withAgent(AgentOptions.builder()
                        .relay(URI.create("https://relay.example.com"))
                        .backend("notebooks")
                        .target(ReverseProxyMode.parse("http://localhost:8080"))
                        .token(() -> TOKEN)
                        .via(URI.create("http://agent:pr0xy-s3cret@proxy.example.com:3128"))
                        .build());
        b.tunnelServiceForTests = server -> new Idle();
        DefaultHttpProxyServer server = (DefaultHttpProxyServer) b.start();
        servers.add(server);
        String body = AdminJson.write(AdminConfigDump.dump(server, null));
        assertFalse(body.contains(TOKEN), body);
        assertFalse(body.contains("pr0xy-s3cret"), body);
        Map<String, Object> doc = (Map<String, Object>) JsonForTests.parse(body);
        Map<String, Object> boot = (Map<String, Object>) ((Map<String, Object>) ((List<Object>) doc.get("configs"))
                .getFirst()).get("bootstrap");
        Map<String, Object> a = (Map<String, Object>) boot.get("agent");
        assertEquals(List.of("https://relay.example.com"), a.get("relays"));
        assertEquals("notebooks", a.get("backend"));
        assertEquals(AdminConfigDump.REDACTED, a.get("token"));
        assertEquals("http://[redacted]@proxy.example.com:3128", a.get("via"));
        assertNull(boot.get("relay"));
    }

    @Test
    @SuppressWarnings("unchecked")
    void configDumpShowsTheRelaysRoutesBackendsAndSameListener() throws Exception {
        DefaultHttpProxyServer relay = relay(StatsRegistry.create(), b -> b
                .withRelay(options().sameListener(true).route(RelayOptions.Route.hostSuffix(".relay.test"))
                        .route(RelayOptions.Route.pathPrefix("/grafana/", "grafana", true))
                        .route(RelayOptions.Route.header())
                        .backends(List.of("zeta", "db")).build())
                .withSslContextSource(() -> TUNNEL_TLS)
                .withAdmin(new InetSocketAddress(TestSupport.LOOPBACK, 0)));
        Map<String, Object> doc = (Map<String, Object>) JsonForTests.parse(admin(relay, "/config_dump").body());
        Map<String, Object> r = (Map<String, Object>) ((Map<String, Object>) ((Map<String, Object>) ((List<Object>) doc
                .get("configs")).getFirst()).get("bootstrap")).get("relay");
        assertEquals(true, r.get("same_listener"));
        assertEquals(List.of("host-suffix:.relay.test", "path-strip:/grafana=grafana", "header:MicroProxy-Backend"),
                r.get("routes"));
        assertEquals(List.of("db", "zeta"), r.get("backends"));
    }

    @Test
    @SuppressWarnings("unchecked")
    void configDumpShowsTheAgentsHealthCheckUserForwardingAndTcpPorts() {
        DefaultHttpProxyServerBootstrap b = (DefaultHttpProxyServerBootstrap) TestBootstrap.bootstrap().withPort(0)
                .withAgent(AgentOptions.builder()
                        .relay(URI.create("https://relay.example.com"))
                        .backend("notebooks")
                        .target(ReverseProxyMode.parse("http://localhost:8080"))
                        .token(() -> TOKEN)
                        .healthCheck("/healthz", Duration.ofSeconds(5), Duration.ofSeconds(1), 3, 2)
                        .forwardUser(true)
                        .stripAuthorization(true)
                        .tcpPorts(Set.of(5432, 22))
                        .tcpHost("10.0.0.5")
                        .build());
        b.tunnelServiceForTests = server -> new Idle();
        DefaultHttpProxyServer server = (DefaultHttpProxyServer) b.start();
        servers.add(server);
        String body = AdminJson.write(AdminConfigDump.dump(server, null));
        Map<String, Object> doc = (Map<String, Object>) JsonForTests.parse(body);
        Map<String, Object> a = (Map<String, Object>) ((Map<String, Object>) ((Map<String, Object>) ((List<Object>) doc
                .get("configs")).getFirst()).get("bootstrap")).get("agent");
        Map<String, Object> health = (Map<String, Object>) a.get("health_check");
        assertEquals("/healthz", health.get("path"));
        assertEquals("PT5S", health.get("interval"));
        assertEquals("PT1S", health.get("timeout"));
        assertEquals(3L, ((Number) health.get("unhealthy_threshold")).longValue());
        assertEquals(2L, ((Number) health.get("healthy_threshold")).longValue());
        assertEquals(false, a.get("http2"));
        assertEquals(true, a.get("forward_user"));
        assertEquals(true, a.get("strip_authorization"));
        assertEquals(List.of(22L, 5432L), ((List<Object>) a.get("tcp_ports")).stream()
                .map(p -> ((Number) p).longValue()).toList());
        assertEquals("10.0.0.5", a.get("tcp_host"));
    }

    /** A tunnel service that does nothing: an agent that dials nowhere. */
    private static final class Idle implements TunnelService {
        @Override
        public void start() {}

        @Override
        public void stopAccepting() {}

        @Override
        public void stop(Duration drain) {}
    }
}

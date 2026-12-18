package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.io.InputStream;
import java.net.Socket;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.concurrent.CopyOnWriteArrayList;
import javax.net.ssl.SSLContext;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.microproxy.RelayOptions.Route;
import org.microproxy.cache.HttpCache;
import org.microproxy.http.HttpObject;
import org.microproxy.http.HttpRequest;
import org.microproxy.http.HttpResponse;
import org.microproxy.impl.TunnelProbe;
import org.microproxy.tls.CertificateAuthority;

/**
 * A relay's routes end to end ({@link RelayOptions.Builder#route}): a relay with two backends,
 * {@code nb} and {@code grafana}, each served by a real agent ({@code withAgent}) in front of an
 * origin of its own. Users reach each backend by host, path prefix or a header a filter sets, and
 * never the other backend through one's host or path; no agent sees the routing header.
 */
class ReverseTunnelRoutingTest {

    private static final CertificateAuthority CA = CertificateAuthority.generate("routing-test-ca");
    private static final SSLContext TUNNEL_TLS = CA.serverContext("localhost");
    private static final TunnelTokens TOKENS = TunnelTokens.parse("nb=nb-t0ken,grafana=grafana-t0ken,idle=idle-t0ken",
            "test");

    private final List<AutoCloseable> closing = new CopyOnWriteArrayList<>();
    private final RecordedFlows flows = new RecordedFlows();
    /** Whether the relay's user listener also speaks HTTP/2 with prior knowledge (h2c). */
    private boolean h2c;

    @AfterEach
    void tearDown() throws Exception {
        for (int i = closing.size() - 1; i >= 0; i--) {
            try {
                closing.get(i).close();
            } catch (Exception e) {
                // next
            }
        }
    }

    /** An origin that answers {@code <name> <path?query>} and records each request's path and routing header. */
    private record Origin(String name, HttpServer server, List<String> seen) {}

    private Origin origin(String name) {
        return origin(name, null);
    }

    /** {@link #origin(String)}, its answers with {@code cacheControl} when not null. */
    private Origin origin(String name, String cacheControl) {
        List<String> seen = new CopyOnWriteArrayList<>();
        HttpServer server = TestSupport.origin(exchange -> {
            if (cacheControl != null) exchange.getResponseHeaders().set("Cache-Control", cacheControl);
            String uri = exchange.getRequestURI().getRawPath()
                    + (exchange.getRequestURI().getRawQuery() == null ? "" : "?" + exchange.getRequestURI().getRawQuery());
            seen.add(uri + " backend-header=" + exchange.getRequestHeaders().get("MicroProxy-Backend"));
            TestSupport.fixed(200, name + " " + uri).handle(exchange);
        });
        closing.add(() -> server.stop(0));
        return new Origin(name, server, seen);
    }

    private HttpProxyServer relay(RelayOptions.Builder options, HttpFiltersSource filters) {
        return relay(options, filters, null);
    }

    private HttpProxyServer relay(RelayOptions.Builder options, HttpFiltersSource filters, HttpCache cache) {
        SslContextSource tls = () -> TUNNEL_TLS;
        HttpProxyServerBootstrap b = TestBootstrap.bootstrap().withPort(0)
                .withRelay(options.authenticator(TOKENS).tunnelPort(0).tls(tls).build())
                .plusActivityTracker(flows);
        if (filters != null) b.withFiltersSource(filters);
        if (cache != null) b.withHttpCache(cache);
        if (h2c) b.withHttp2Cleartext(true);
        HttpProxyServer relay = b.start();
        closing.add(relay::abort);
        return relay;
    }

    /** A real agent of {@code backend} in front of {@code origin}, its tunnel up once this returns. */
    private void agent(HttpProxyServer relay, String backend, String token, Origin origin) {
        HttpProxyServer agent = TestBootstrap.bootstrap().withAgent(AgentOptions.builder()
                .relay(URI.create("https://localhost:" + TunnelProbe.tunnelPort(relay)))
                .backend(backend)
                .target(ReverseProxyMode.parse("http://127.0.0.1:" + origin.server().getAddress().getPort()))
                .token(() -> token)
                .trust(CA.clientContext())
                .connections(1)
                .backoff(RetryBackoff.fixed(Duration.ofMillis(50)))
                .build()).start();
        closing.add(agent::abort);
        TestSupport.eventually("the tunnel of " + backend, () -> TunnelProbe.hasAgents(relay, backend));
    }

    /** One HTTP/1.1 response: status, fields (lower-case names) and body. */
    record Response(int status, Map<String, String> headers, String body) {}

    private static Response get(HttpProxyServer relay, String path, String host, String... headers) throws IOException {
        StringBuilder head = new StringBuilder("GET " + path + " HTTP/1.1\r\nHost: " + host + "\r\n");
        for (int i = 0; i < headers.length; i += 2) head.append(headers[i]).append(": ").append(headers[i + 1]).append("\r\n");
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
        Map<String, String> fields = new TreeMap<>();
        for (int i = 1; i < lines.length; i++) {
            int colon = lines[i].indexOf(':');
            if (colon > 0) fields.put(lines[i].substring(0, colon).strip().toLowerCase(Locale.ROOT), lines[i].substring(colon + 1).strip());
        }
        String length = fields.get("content-length");
        byte[] body = length == null ? new byte[0] : in.readNBytes(Integer.parseInt(length));
        return new Response(status, fields, new String(body, StandardCharsets.UTF_8));
    }

    /** The relay's access-log record of the request for {@code path}. */
    private FlowRecord record(String path) {
        return flows.await("the record of " + path, r -> r.request() != null && path.equals(r.request().uri()));
    }

    /** A relay routing by host suffix, then path prefix, with both backends' agents connected. */
    private record Setup(HttpProxyServer relay, Origin nb, Origin grafana) {}

    private Setup twoBackends(RelayOptions.Builder options, HttpFiltersSource filters) {
        Origin nb = origin("nb");
        Origin grafana = origin("grafana");
        HttpProxyServer relay = relay(options, filters);
        agent(relay, "nb", "nb-t0ken", nb);
        agent(relay, "grafana", "grafana-t0ken", grafana);
        return new Setup(relay, nb, grafana);
    }

    private Setup twoBackends() {
        return twoBackends(RelayOptions.builder().route(Route.hostSuffix(".relay.test"))
                .route(Route.pathPrefix("/grafana/", "grafana", true)).route(Route.pathPrefix("/nb/", "nb")), null);
    }

    // ---- tests ----------------------------------------------------------------------------------

    @Test
    void eachHostReachesItsOwnBackendsAgent() throws Exception {
        Setup s = twoBackends();
        Response nb = get(s.relay(), "/tree?x=1", "nb.relay.test");
        assertEquals(200, nb.status());
        assertEquals("nb /tree?x=1", nb.body());
        Response grafana = get(s.relay(), "/d/1", "Grafana.Relay.Test:8080");
        assertEquals(200, grafana.status());
        assertEquals("grafana /d/1", grafana.body());
    }

    @Test
    void aPathPrefixReachesItsBackendWithThePrefixStrippedWhenAsked() throws Exception {
        Setup s = twoBackends();
        assertEquals("grafana /d/1?x=1", get(s.relay(), "/grafana/d/1?x=1", "relay.test").body());
        assertEquals("nb /nb/tree", get(s.relay(), "/nb/tree", "relay.test").body());
        assertEquals("grafana /", get(s.relay(), "/grafana", "relay.test").body());
    }

    /** So it is for what a filter writes, and for two hosts, of which the routes would judge one. */
    @Test
    void whatAFilterLeavesIsJudgedByTheRoutes() throws Exception {
        for (String target : List.of("/grafana#x", "grafana/d", "ftp://x/grafana/d")) {
            Setup s = twoBackends(RelayOptions.builder().route(Route.pathPrefix("/grafana/", "grafana")).defaultBackend("nb"),
                    HttpFilters.builder().onRequest(request -> {
                        request.setUri(target);
                        return null;
                    }).build());
            assertEquals(400, get(s.relay(), "/", "relay.test").status(), target);
            assertEquals(List.of(), s.nb().seen());
        }
    }

    /** A rule that edits the path leaves the request with the relay's backends, whatever the {@code Host}. */
    @Test
    void aPathRewriteStaysWithTheBackends() throws Exception {
        List<String> elsewhere = new CopyOnWriteArrayList<>();
        try (TestSupport.RawServer other = TestSupport.rawServer(s -> {
            elsewhere.add(TestSupport.readUntil(s.getInputStream(), "\r\n\r\n"));
            TestSupport.write(s.getOutputStream(), "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        })) {
            Setup s = twoBackends(RelayOptions.builder().route(Route.pathPrefix("/grafana/", "grafana")).defaultBackend("nb"),
                    org.microproxy.extras.MapRemote.of("|/v1/|/v2/"));
            assertEquals(200, get(s.relay(), "/v1/x", "127.0.0.1:" + other.port()).status());
            assertEquals(List.of("/v2/x backend-header=null"), s.nb().seen());
            assertEquals(List.of(), elsewhere);
        }
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void twoHostsAreRefused(boolean fromAFilter) throws Exception {
        Setup s = twoBackends(RelayOptions.builder().route(Route.hostSuffix(".relay.test")).defaultBackend("nb"),
                !fromAFilter ? null : HttpFilters.builder().onRequest(request -> {
                    request.headers().add("Host", "grafana.relay.test");
                    return null;
                }).build());
        Response response = fromAFilter ? get(s.relay(), "/", "nb.relay.test")
                : get(s.relay(), "/", "nb.relay.test", "Host", "grafana.relay.test");
        assertEquals(400, response.status());
        assertEquals(List.of(), s.nb().seen());
        assertEquals(List.of(), s.grafana().seen());
    }

    /** A target the path routes cannot judge reaches no backend, the default one neither. */
    @Test
    void aTargetInNoFormReachesNoBackend() throws Exception {
        Setup s = twoBackends(RelayOptions.builder().route(Route.pathPrefix("/grafana/", "grafana")).defaultBackend("nb"),
                null);
        for (String target : List.of("/grafana#x", "/grafana/d#x", "grafana/d", "ftp://x/grafana/d", "http:/x/grafana/d")) {
            assertEquals(400, get(s.relay(), target, "relay.test").status(), target);
        }
        assertEquals("grafana /grafana/d", get(s.relay(), "/grafana/d", "relay.test").body());
        assertEquals(List.of(), s.nb().seen());
        assertEquals(1, s.grafana().seen().size());
    }

    @Test
    void aUserCannotReachOneBackendThroughTheOthersHostOrPath() throws Exception {
        Setup s = twoBackends();
        // The host decides first: grafana's path on nb's host is nb's path.
        assertEquals("nb /grafana/d/1", get(s.relay(), "/grafana/d/1", "nb.relay.test").body());
        // Dot segments and escapes are normalized before matching, and the agent gets that path.
        for (String path : List.of("/nb/../grafana/d", "/nb/%2e%2e/grafana/d", "/nb/./%2E%2E/grafana/d")) {
            assertEquals("grafana /d", get(s.relay(), path, "relay.test").body(), path);
        }
        for (String path : List.of("/grafana/../nb/x", "/grafana/%2e%2e/nb/x")) {
            assertEquals("nb /nb/x", get(s.relay(), path, "relay.test").body(), path);
        }
        // An escaped slash is not a separator; a path whose route turns on one is refused.
        Response hidden = get(s.relay(), "/x%2F..%2Fgrafana/d", "relay.test");
        assertEquals(400, hidden.status());
        Response encoded = get(s.relay(), "/nb%2f..%2fgrafana", "relay.test");
        assertEquals(400, encoded.status(), "under /grafana/ if its escapes were slashes, under nothing as they are");
        // Without a header route, the routing header the user sends picks nothing.
        assertEquals("nb /x", get(s.relay(), "/x", "nb.relay.test", "MicroProxy-Backend", "grafana").body());
        assertTrue(s.grafana().seen().stream().noneMatch(r -> r.startsWith("/x") || r.startsWith("/nb")),
                String.valueOf(s.grafana().seen()));
    }

    @Test
    void theRoutingHeaderNeverReachesTheAgent() throws Exception {
        Setup s = twoBackends(RelayOptions.builder().route(Route.header()).route(Route.hostSuffix(".relay.test")), null);
        assertEquals("grafana /a", get(s.relay(), "/a", "nb.relay.test", "MicroProxy-Backend", "grafana").body());
        assertEquals("nb /b", get(s.relay(), "/b", "nb.relay.test").body());
        assertEquals(List.of("/a backend-header=null"), s.grafana().seen());
        assertEquals(List.of("/b backend-header=null"), s.nb().seen());
    }

    @Test
    void aFilterPicksTheBackendBySettingTheHeader() throws Exception {
        // The relay's routing hook: a filter that decides by a cookie and leaves the user no say.
        HttpFiltersSource byCookie = new HttpFiltersSourceAdapter() {
            @Override
            public HttpFilters filterRequest(HttpRequest originalRequest, FlowContext flowContext) {
                return new HttpFiltersAdapter(originalRequest) {
                    @Override
                    public HttpResponse clientToProxyRequest(HttpObject httpObject) {
                        if (httpObject instanceof HttpRequest request) {
                            String cookie = request.headers().get("Cookie");
                            request.headers().remove("MicroProxy-Backend");
                            if (cookie != null && cookie.contains("team=ops")) request.headers().set("MicroProxy-Backend", "grafana");
                        }
                        return null;
                    }
                };
            }
        };
        Setup s = twoBackends(RelayOptions.builder().route(Route.header()).defaultBackend("nb"), byCookie);
        assertEquals("grafana /x", get(s.relay(), "/x", "relay.test", "Cookie", "team=ops").body());
        assertEquals("nb /y", get(s.relay(), "/y", "relay.test", "MicroProxy-Backend", "grafana").body(),
                "the filter removed the user's own header");
        assertEquals(List.of("/x backend-header=null"), s.grafana().seen());
    }

    @Test
    void anUnknownBackendIs404AndAKnownOneWithoutAnAgent503() throws Exception {
        Setup s = twoBackends();
        Response unknown = get(s.relay(), "/u", "nobody.relay.test");
        assertEquals(404, unknown.status());
        assertTrue(!unknown.body().contains("nobody"), "the answer does not echo the name: " + unknown.body());
        FlowRecord u = record("/u");
        assertEquals(Set.of(ResponseFlag.NO_ROUTE_FOUND), u.responseFlags());
        assertEquals("proxy_failure:unknown_backend", u.responseCodeDetails());
        Response idle = get(s.relay(), "/i", "idle.relay.test");
        assertEquals(503, idle.status(), "idle has a token but no agent");
        assertEquals(Set.of(ResponseFlag.NO_HEALTHY_UPSTREAM), record("/i").responseFlags());
        Response none = get(s.relay(), "/n", "elsewhere.test");
        assertEquals(502, none.status(), "no route and no default backend");
        assertEquals(Set.of(ResponseFlag.NO_ROUTE_FOUND), record("/n").responseFlags());
    }

    @Test
    void aCacheKeepsEachHostsBackendApart() throws Exception {
        // Host and path routes route by the Host and path the cache keys its entries on, so a
        // cached response only ever answers requests for the backend that sent it. (A header
        // route picks by what the key lacks: such a relay takes no cache, TunnelBootstrapTest.)
        Origin nb = origin("nb", "max-age=600");
        Origin grafana = origin("grafana", "max-age=600");
        HttpCache cache = HttpCache.builder().build();
        HttpProxyServer relay = relay(RelayOptions.builder().route(Route.hostSuffix(".relay.test"))
                .route(Route.pathPrefix("/grafana/", "grafana", true)).defaultBackend("nb"), null, cache);
        agent(relay, "nb", "nb-t0ken", nb);
        agent(relay, "grafana", "grafana-t0ken", grafana);
        assertEquals("grafana /index.html", get(relay, "/index.html", "grafana.relay.test").body());
        assertEquals("nb /index.html", get(relay, "/index.html", "nb.relay.test").body());
        assertEquals("nb /index.html", get(relay, "/index.html", "relay.test").body(), "the default backend");
        assertEquals("grafana /index.html", get(relay, "/grafana/index.html", "relay.test").body());
        // Again, each from the cache, and each its own backend's.
        assertEquals("grafana /index.html", get(relay, "/index.html", "grafana.relay.test").body());
        assertEquals("nb /index.html", get(relay, "/index.html", "nb.relay.test").body());
        assertEquals("nb /index.html", get(relay, "/index.html", "relay.test").body());
        assertEquals("grafana /index.html", get(relay, "/grafana/index.html", "relay.test").body());
        assertEquals(4, cache.stats().hits(), String.valueOf(cache.stats()));
        assertEquals(List.of("/index.html backend-header=null", "/index.html backend-header=null"), grafana.seen());
        assertEquals(List.of("/index.html backend-header=null", "/index.html backend-header=null"), nb.seen());
        // A name the relay does not know is still 404: no entry of another backend answers it.
        assertEquals(404, get(relay, "/index.html", "nobody.relay.test").status());
    }

    @Test
    void aKeepAliveConnectionRoutesEveryRequestByItsOwnHost() throws Exception {
        // The route is decided per request, never per connection: one connection that has been to
        // one backend is not stuck to it, and a Host that matches another route reaches that
        // route's backend only, whatever the connection carried before.
        Setup s = twoBackends();
        String[][] steps = {{"nb.relay.test", "nb"}, {"grafana.relay.test", "grafana"}, {"nb.relay.test", "nb"},
                {"GRAFANA.relay.test:8080", "grafana"}, {"grafana.relay.test", "grafana"}, {"nb.relay.test", "nb"}};
        try (Socket socket = new Socket(TestSupport.LOOPBACK, s.relay().getListenAddress().getPort())) {
            socket.setSoTimeout(20_000);
            InputStream in = socket.getInputStream();
            for (int i = 0; i < steps.length; i++) {
                TestSupport.write(socket.getOutputStream(), "GET /p" + i + " HTTP/1.1\r\nHost: " + steps[i][0] + "\r\n\r\n");
                Response r = read(in);
                assertEquals(200, r.status(), steps[i][0]);
                assertEquals(steps[i][1] + " /p" + i, r.body());
                if (i == 2) {
                    // A host no route knows is refused and leaves the connection as it was.
                    TestSupport.write(socket.getOutputStream(), "GET /none HTTP/1.1\r\nHost: nobody.relay.test\r\n\r\n");
                    assertEquals(404, read(in).status());
                }
            }
        }
        assertEquals(List.of("/p0 backend-header=null", "/p2 backend-header=null", "/p5 backend-header=null"), s.nb().seen());
        assertEquals(List.of("/p1 backend-header=null", "/p3 backend-header=null", "/p4 backend-header=null"),
                s.grafana().seen());
    }

    @Test
    void http2StreamsOnOneConnectionRouteEachByItsOwnAuthority() throws Exception {
        h2c = true;
        Setup s = twoBackends();
        String[] authorities = {"nb.relay.test", "grafana.relay.test", "nb.relay.test", "grafana.relay.test"};
        try (H2TestClient h2 = H2TestClient.cleartext(s.relay().getListenAddress(), "nb.relay.test").handshake()) {
            // All four are open at once on the one connection.
            for (int i = 0; i < authorities.length; i++) {
                List<io.github.mahmoudimus.http2.HeaderField> fields = new java.util.ArrayList<>(h2.request("GET", "/q" + i));
                fields.set(2, new io.github.mahmoudimus.http2.HeaderField(":authority", authorities[i]));
                h2.headers(1 + 2 * i, fields, true);
            }
            for (int i = 0; i < authorities.length; i++) {
                String backend = authorities[i].substring(0, authorities[i].indexOf('.'));
                H2TestClient.Response r = h2.response(1 + 2 * i);
                assertEquals(200, r.status());
                assertEquals(backend + " /q" + i, r.text());
            }
        }
        // (The streams were concurrent: the agents saw them in any order.)
        assertEquals(List.of("/q0 backend-header=null", "/q2 backend-header=null"), s.nb().seen().stream().sorted().toList());
        assertEquals(List.of("/q1 backend-header=null", "/q3 backend-header=null"), s.grafana().seen().stream().sorted().toList());
    }
}

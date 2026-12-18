package org.microproxy.starlark;

import static org.junit.jupiter.api.Assertions.assertEquals;

import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.io.InputStream;
import java.net.Socket;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import javax.net.ssl.SSLContext;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.microproxy.AgentOptions;
import org.microproxy.HttpProxyServer;
import org.microproxy.MicroProxy;
import org.microproxy.RelayOptions;
import org.microproxy.RetryBackoff;
import org.microproxy.ReverseProxyMode;
import org.microproxy.SslContextSource;
import org.microproxy.TestBootstrap;
import org.microproxy.TestSupport;
import org.microproxy.TunnelTokens;
import org.microproxy.impl.TunnelProbe;
import org.microproxy.tls.CertificateAuthority;

/**
 * A script is a reverse-tunnel relay's routing hook: its {@code on_request} sets {@code
 * MicroProxy-Backend}, and the relay's header route ({@link RelayOptions.Route#header()}) sends the
 * request down that backend's tunnel, without the header.
 */
class ScriptedRelayRoutingTest {

    private static final CertificateAuthority CA = CertificateAuthority.generate("scripted-routing-ca");
    private static final SSLContext TUNNEL_TLS = CA.serverContext("localhost");

    private final List<AutoCloseable> closing = new CopyOnWriteArrayList<>();

    @AfterEach
    void tearDown() throws Exception {
        for (int i = closing.size() - 1; i >= 0; i--) closing.get(i).close();
    }

    private HttpServer origin(String name, List<String> seen) {
        HttpServer server = TestSupport.origin(exchange -> {
            seen.add(exchange.getRequestURI().getRawPath() + " " + exchange.getRequestHeaders().get("MicroProxy-Backend"));
            TestSupport.fixed(200, name + " " + exchange.getRequestURI().getRawPath()).handle(exchange);
        });
        closing.add(() -> server.stop(0));
        return server;
    }

    private void agent(HttpProxyServer relay, String backend, HttpServer origin) {
        HttpProxyServer agent = TestBootstrap.bootstrap().withAgent(AgentOptions.builder()
                .relay(URI.create("https://localhost:" + TunnelProbe.tunnelPort(relay)))
                .backend(backend)
                .target(ReverseProxyMode.parse("http://127.0.0.1:" + origin.getAddress().getPort()))
                .token(() -> backend + "-t0ken")
                .trust(CA.clientContext())
                .connections(1)
                .backoff(RetryBackoff.fixed(Duration.ofMillis(50)))
                .build()).start();
        closing.add(agent::abort);
        TestSupport.eventually("the tunnel of " + backend, () -> TunnelProbe.hasAgents(relay, backend));
    }

    /** A GET to the relay's listener: the status line's code and the body. */
    private static String get(HttpProxyServer relay, String path, String... headers) throws IOException {
        StringBuilder head = new StringBuilder("GET " + path + " HTTP/1.1\r\nHost: relay.test\r\n");
        for (int i = 0; i < headers.length; i += 2) head.append(headers[i]).append(": ").append(headers[i + 1]).append("\r\n");
        try (Socket s = new Socket(TestSupport.LOOPBACK, relay.getListenAddress().getPort())) {
            s.setSoTimeout(20_000);
            TestSupport.write(s.getOutputStream(), head.append("\r\n").toString());
            InputStream in = s.getInputStream();
            String response = TestSupport.readUntil(in, "\r\n\r\n");
            int status = Integer.parseInt(response.split(" ")[1]);
            int length = 0;
            for (String line : response.split("\r\n")) {
                if (line.regionMatches(true, 0, "content-length:", 0, 15)) length = Integer.parseInt(line.substring(15).strip());
            }
            return status + " " + new String(in.readNBytes(length), StandardCharsets.UTF_8);
        }
    }

    @Test
    void aScriptPicksTheBackend() throws Exception {
        ScriptedProxy script = ScriptedProxy.builder("""
                def on_request(req, ctx):
                    # The script alone decides: a user's own header is dropped first.
                    req.headers.remove("MicroProxy-Backend")
                    if req.path.startswith("/ops/"):
                        req.headers["MicroProxy-Backend"] = "grafana"
                    elif req.path.startswith("/lab/"):
                        req.headers["MicroProxy-Backend"] = "nb"
                    return None
                """, "routing.star").build();
        SslContextSource tls = () -> TUNNEL_TLS;
        HttpProxyServer relay = TestBootstrap.bootstrap().withPort(0)
                .withRelay(RelayOptions.builder()
                        .authenticator(TunnelTokens.parse("nb=nb-t0ken,grafana=grafana-t0ken", "test"))
                        .tunnelPort(0).tls(tls)
                        .route(RelayOptions.Route.header())
                        .build())
                .withFiltersSource(script)
                .start();
        closing.add(relay::abort);
        List<String> nbSeen = new CopyOnWriteArrayList<>();
        List<String> grafanaSeen = new CopyOnWriteArrayList<>();
        agent(relay, "nb", origin("nb", nbSeen));
        agent(relay, "grafana", origin("grafana", grafanaSeen));

        assertEquals("200 grafana /ops/d", get(relay, "/ops/d"));
        assertEquals("200 nb /lab/t", get(relay, "/lab/t", "MicroProxy-Backend", "grafana"));
        assertEquals("502 Bad Gateway", get(relay, "/other", "MicroProxy-Backend", "grafana"),
                "the script set none, so no route and no default backend");
        assertEquals(List.of("/ops/d null"), grafanaSeen);
        assertEquals(List.of("/lab/t null"), nbSeen);
    }

    /**
     * One request on {@code s}, a connection kept open: its status, body and {@code X-Backend},
     * which the script sets from {@code ctx.tunnel_backend} ({@code -} without it).
     */
    private static String exchange(Socket s, String path, String... headers) throws IOException {
        StringBuilder head = new StringBuilder("GET " + path + " HTTP/1.1\r\nHost: relay.test\r\n");
        for (int i = 0; i < headers.length; i += 2) head.append(headers[i]).append(": ").append(headers[i + 1]).append("\r\n");
        TestSupport.write(s.getOutputStream(), head.append("\r\n").toString());
        InputStream in = s.getInputStream();
        String response = TestSupport.readUntil(in, "\r\n\r\n");
        int status = Integer.parseInt(response.split(" ")[1]);
        int length = 0;
        String backend = "-";
        for (String line : response.split("\r\n")) {
            if (line.regionMatches(true, 0, "content-length:", 0, 15)) length = Integer.parseInt(line.substring(15).strip());
            if (line.regionMatches(true, 0, "x-backend:", 0, 10)) backend = line.substring(10).strip();
        }
        return status + " " + new String(in.readNBytes(length), StandardCharsets.UTF_8) + " " + backend;
    }

    @Test
    void aScriptAsksForTheBackendWithCtxTunnelBackend() throws Exception {
        ScriptedProxy script = ScriptedProxy.builder("""
                def on_request(req, ctx):
                    if ctx.tunnel_backend != None:
                        return response(500, "asked already: " + ctx.tunnel_backend)
                    if req.path.startswith("/ops/"):
                        ctx.tunnel_backend = "grafana"
                    elif req.path.startswith("/lab/"):
                        ctx.tunnel_backend = "grafana"
                        ctx.tunnel_backend = None
                        ctx.tunnel_backend = "nb"
                        if ctx.tunnel_backend != "nb":
                            return response(500, "reads " + str(ctx.tunnel_backend))
                    elif req.path.startswith("/drop/"):
                        ctx.tunnel_backend = "grafana"
                        ctx.tunnel_backend = None
                    elif req.path.startswith("/ghost/"):
                        ctx.tunnel_backend = "ghost"
                    elif req.path.startswith("/fixed/"):
                        ctx.tunnel_backend = "grafana"
                        if ctx.tunnel_backend != "grafana":
                            return response(500, "reads " + str(ctx.tunnel_backend))
                    return None

                def on_response(req, res, ctx):
                    res.headers["X-Backend"] = str(ctx.tunnel_backend)
                    return None
                """, "routing.star").build();
        SslContextSource tls = () -> TUNNEL_TLS;
        HttpProxyServer relay = TestBootstrap.bootstrap().withPort(0)
                .withRelay(RelayOptions.builder()
                        .authenticator(TunnelTokens.parse("nb=nb-t0ken,grafana=grafana-t0ken", "test"))
                        .tunnelPort(0).tls(tls)
                        .route(RelayOptions.Route.pathPrefix("/fixed/", "nb"))
                        .route(RelayOptions.Route.flow())
                        .route(RelayOptions.Route.pathPrefix("/plain/", "nb"))
                        .build())
                .withFiltersSource(script)
                .start();
        closing.add(relay::abort);
        List<String> nbSeen = new CopyOnWriteArrayList<>();
        List<String> grafanaSeen = new CopyOnWriteArrayList<>();
        agent(relay, "nb", origin("nb", nbSeen));
        agent(relay, "grafana", origin("grafana", grafanaSeen));

        // One connection: what a script asked for holds for its own request only.
        try (Socket s = new Socket(TestSupport.LOOPBACK, relay.getListenAddress().getPort())) {
            s.setSoTimeout(20_000);
            assertEquals("200 grafana /ops/d grafana", exchange(s, "/ops/d"));
            assertEquals("200 nb /lab/t nb", exchange(s, "/lab/t", "MicroProxy-Backend", "grafana"));
            assertEquals("502 Bad Gateway -", exchange(s, "/other", "MicroProxy-Backend", "grafana"),
                    "the script asked for none, and the user's header is no route");
            assertEquals("502 Bad Gateway -", exchange(s, "/drop/x"), "None withdrew it");
            assertEquals("200 nb /plain/p nb", exchange(s, "/plain/p"),
                    "asked for nothing, ctx.tunnel_backend reads the backend routing picked");
            assertEquals("200 nb /fixed/f nb", exchange(s, "/fixed/f"),
                    "an earlier route decided: ctx.tunnel_backend reads where the request went, not what was asked");
        }
        assertEquals("404 Not Found: no such backend -", exchangeOnce(relay, "/ghost/x"), "a backend the relay does not know");
        assertEquals(List.of("/ops/d null"), grafanaSeen);
        assertEquals(List.of("/lab/t null", "/plain/p null", "/fixed/f null"), nbSeen);
    }

    private static String exchangeOnce(HttpProxyServer relay, String path) throws IOException {
        try (Socket s = new Socket(TestSupport.LOOPBACK, relay.getListenAddress().getPort())) {
            s.setSoTimeout(20_000);
            return exchange(s, path);
        }
    }

    @Test
    void ctxTunnelBackendTakesOnlyABackendName() throws Exception {
        ScriptedProxy script = ScriptedProxy.builder("""
                def on_request(req, ctx):
                    if req.path == "/upper":
                        ctx.tunnel_backend = "Grafana"
                    elif req.path == "/int":
                        ctx.tunnel_backend = 7
                    elif req.path == "/client_ip":
                        ctx.client_ip = "grafana"
                    return None
                """, "routing.star").build();
        HttpProxyServer relay = TestBootstrap.bootstrap().withPort(0)
                .withRelay(RelayOptions.builder()
                        .authenticator(TunnelTokens.parse("nb=nb-t0ken", "test"))
                        .tunnelPort(0).tls(() -> TUNNEL_TLS)
                        .route(RelayOptions.Route.flow())
                        .defaultBackend("nb")
                        .build())
                .withFiltersSource(script)
                .start();
        closing.add(relay::abort);
        List<String> nbSeen = new CopyOnWriteArrayList<>();
        agent(relay, "nb", origin("nb", nbSeen));
        // Each fails the hook: the request is answered 500, and goes down no tunnel.
        assertEquals("500 Proxy script error", get(relay, "/upper").strip());
        assertEquals("500 Proxy script error", get(relay, "/int").strip());
        assertEquals("500 Proxy script error", get(relay, "/client_ip").strip());
        assertEquals("200 nb /fine", get(relay, "/fine"));
        assertEquals(List.of("/fine null"), nbSeen);
    }
}

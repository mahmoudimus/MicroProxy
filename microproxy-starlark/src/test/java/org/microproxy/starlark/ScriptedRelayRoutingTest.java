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
}

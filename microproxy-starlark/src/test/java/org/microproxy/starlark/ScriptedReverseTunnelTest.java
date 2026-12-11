package org.microproxy.starlark;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.microproxy.TestSupport.echo;
import static org.microproxy.TestSupport.echoedHeader;
import static org.microproxy.TestSupport.echoedUri;
import static org.microproxy.TestSupport.origin;

import com.sun.net.httpserver.HttpServer;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.microproxy.ReverseTunnelHarness;
import org.microproxy.TestSupport;

/**
 * A reverse-tunnel agent's Starlark script ({@link ScriptedProxy}) runs on the requests the relay
 * sends down the tunnel, as on any reverse proxy's: it rewrites the request the origin gets and the
 * response the relay's user gets. The relay, the agent and the origin run in this process ({@link
 * ReverseTunnelHarness}, from the core module's test jar).
 */
class ScriptedReverseTunnelTest {

    @Test
    void anAgentsScriptRunsOnRequestsFromTheRelay() throws Exception {
        HttpServer origin = origin(echo());
        ScriptedProxy script = ScriptedProxy.builder("""
                def on_request(req, ctx):
                    req.headers["X-Agent-Script"] = req.method + " " + req.path

                def on_response(req, res, ctx):
                    res.headers["X-Agent-Answered"] = "yes"
                """, "agent.star").build();
        try (ReverseTunnelHarness tunnel = ReverseTunnelHarness.builder("http://127.0.0.1:" + origin.getAddress().getPort())
                .origin(() -> origin.stop(0)).agent(b -> b.withFiltersSource(script)).start()) {
            HttpResponse<String> response = TestSupport.send(HttpClient.newHttpClient(), HttpRequest.newBuilder(
                    URI.create("http://127.0.0.1:" + tunnel.userAddress().getPort() + "/scripted?x=1")).build());
            assertEquals(200, response.statusCode());
            assertEquals("/scripted?x=1", echoedUri(response.body()));
            assertEquals(List.of("GET /scripted"), echoedHeader(response.body(), "x-agent-script"));
            assertEquals("yes", response.headers().firstValue("x-agent-answered").orElse(null));
        }
    }
}

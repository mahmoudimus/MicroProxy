package org.microproxy.starlark;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.microproxy.HttpProxyServer;
import org.microproxy.TestBootstrap;
import org.microproxy.TestSupport;

/** What a script sees of a request's target, and what a target it rebuilds means to a reverse proxy. */
class ScriptedRequestTargetTest {

    private final HttpServer origin = TestSupport.origin(TestSupport.echo());
    private HttpProxyServer proxy;

    @AfterEach
    void tearDown() {
        if (proxy != null) proxy.abort();
        origin.stop(0);
    }

    private HttpProxyServer start(String script) throws Exception {
        return TestBootstrap.bootstrap().withPort(0)
                .withReverseProxy("http://127.0.0.1:" + origin.getAddress().getPort()).withKeepHostHeader(true)
                .withFiltersSource(ScriptedProxy.builder(script, "target.star").build())
                .start();
    }

    /** A script that rebuilds the URL from its parts, the client's {@code Host} among them, leaves it with the upstream. */
    @ParameterizedTest
    @ValueSource(strings = {"localhost", "localhost:80", "localhost:", "[::1]"})
    void aUrlRebuiltFromItsPartsKeepsTheUpstream(String host) throws Exception {
        proxy = start("""
                def on_request(req, ctx):
                    req.uri = "%s://%s:%d%s" % (req.scheme, req.host, req.port, "/v2" + req.path)
                    return None
                """);
        String response = TestSupport.rawExchange(proxy.getListenAddress(),
                "GET /x HTTP/1.1\r\nHost: " + host + "\r\nConnection: close\r\n\r\n");
        assertTrue(response.startsWith("HTTP/1.1 200"), response);
        assertEquals("/v2/x", TestSupport.echoedUri(response.substring(response.indexOf("\r\n\r\n") + 4)));
    }

    /** {@code OPTIONS *} is the URL {@code http://host/*} to a script, with the path {@code /*}, and the target {@code *}. */
    @Test
    void anAsteriskHasThePathOfItsUrl() throws Exception {
        proxy = start("""
                def on_request(req, ctx):
                    return response(200, req.url + " " + req.path + " " + req.uri)
                """);
        String response = TestSupport.rawExchange(proxy.getListenAddress(),
                "OPTIONS * HTTP/1.1\r\nHost: app.test\r\nConnection: close\r\n\r\n");
        assertTrue(response.endsWith("http://app.test/* /* *"), response);
    }
}

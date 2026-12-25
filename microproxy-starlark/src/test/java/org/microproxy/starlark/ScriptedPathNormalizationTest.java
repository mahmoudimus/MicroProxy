package org.microproxy.starlark;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.sun.net.httpserver.HttpServer;
import java.util.List;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.microproxy.HttpProxyServer;
import org.microproxy.MicroProxy;
import org.microproxy.TestBootstrap;
import org.microproxy.TestSupport;

/** A script's {@code on_request} sees the path that path normalization made, and that is the one forwarded. */
class ScriptedPathNormalizationTest {

    private static final String SCRIPT = """
            def on_request(req, ctx):
                if req.path.startswith("/admin"):
                    return response(403, "admin")
                req.headers["X-Script-Saw"] = req.path
                return None
            """;

    private HttpServer origin;
    private HttpProxyServer proxy;

    @BeforeEach
    void origin() {
        origin = TestSupport.origin(TestSupport.echo());
    }

    @AfterEach
    void tearDown() {
        if (proxy != null) proxy.abort();
        origin.stop(0);
    }

    private HttpProxyServer start(boolean normalize) throws Exception {
        return TestBootstrap.bootstrap().withPort(0)
                .withReverseProxy("http://127.0.0.1:" + origin.getAddress().getPort())
                .withNormalizePath(normalize)
                .withFiltersSource(ScriptedProxy.builder(SCRIPT, "paths.star").build())
                .start();
    }

    private String get(String path) throws Exception {
        return TestSupport.rawExchange(proxy.getListenAddress(),
                "GET " + path + " HTTP/1.1\r\nHost: proxy.test\r\nConnection: close\r\n\r\n");
    }

    private static String body(String response) {
        return response.substring(response.indexOf("\r\n\r\n") + 4);
    }

    @Test
    void onRequestSeesTheNormalizedPath() throws Exception {
        proxy = start(true);
        String refused = get("/a/../admin/users");
        assertTrue(refused.startsWith("HTTP/1.1 403"), refused);
        String forwarded = get("/a/./b/../../public?next=/../admin");
        assertTrue(forwarded.startsWith("HTTP/1.1 200"), forwarded);
        assertEquals(List.of("/public"), TestSupport.echoedHeader(body(forwarded), "x-script-saw"));
        assertEquals("/public?next=/../admin", TestSupport.echoedUri(body(forwarded)));
    }

    @Test
    void offTheScriptSeesThePathAsSent() throws Exception {
        proxy = start(false);
        String passed = get("/a/../admin/users");
        assertTrue(passed.startsWith("HTTP/1.1 200"), passed);
        assertEquals(List.of("/a/../admin/users"), TestSupport.echoedHeader(body(passed), "x-script-saw"));
        assertEquals("/a/../admin/users", TestSupport.echoedUri(body(passed)));
    }

    /** A forward proxy sends paths on as they came, and a script still has one path to decide by. */
    @Test
    void aForwardProxysScriptDecidesByTheNormalizedPath() throws Exception {
        proxy = TestBootstrap.bootstrap().withPort(0).withFiltersSource(ScriptedProxy.builder("""
                def on_request(req, ctx):
                    path = req.normalized_path
                    if path == None or path.startswith("/admin"):
                        return response(403)
                    req.headers["x-script-saw"] = path
                """, "paths.star").build()).start();
        String server = "http://127.0.0.1:" + origin.getAddress().getPort();
        for (String path : List.of("/admin/users", "/%61dmin", "/a/../admin", "//admin", "/a%2F..%2Fadmin", "/a/..;/admin")) {
            assertTrue(get(server + path).startsWith("HTTP/1.1 403"), path);
        }
        String forwarded = get(server + "/p%75blic?next=/../admin");
        assertEquals(List.of("/public"), TestSupport.echoedHeader(body(forwarded), "x-script-saw"));
        assertEquals("/p%75blic?next=/../admin", TestSupport.echoedUri(body(forwarded)));
    }
}

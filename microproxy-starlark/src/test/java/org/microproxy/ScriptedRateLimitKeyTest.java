package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.microproxy.TestSupport.client;
import static org.microproxy.TestSupport.echo;
import static org.microproxy.TestSupport.get;
import static org.microproxy.TestSupport.origin;
import static org.microproxy.TestSupport.url;

import com.sun.net.httpserver.HttpServer;
import java.io.OutputStream;
import java.io.PrintStream;
import java.net.http.HttpClient;
import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.microproxy.extras.LocalRateLimiter;
import org.microproxy.starlark.ScriptedProxy;

/**
 * A rate-limit key a script computes: the script sets a header, and the limiter of {@code
 * --local-rate-limit ...,key=header:<name>} reads it, which it can only do when it runs after the
 * script.
 */
class ScriptedRateLimitKeyTest {

    /** Sets {@code x-rl-key} from the first segment of the path: {@code /a/1} is keyed {@code a}. */
    private static final String SCRIPT = """
            def on_request(req, ctx):
                req.headers["x-rl-key"] = req.path.split("/")[1]
            """;

    private final List<AutoCloseable> closeables = new ArrayList<>();

    @AfterEach
    void tearDown() throws Exception {
        for (AutoCloseable c : closeables.reversed()) c.close();
    }

    private HttpServer echoOrigin() {
        HttpServer origin = origin(echo());
        closeables.add(() -> origin.stop(0));
        return origin;
    }

    private HttpProxyServer launch(String... args) throws Exception {
        HttpProxyServer proxy = Launcher.start(org.microproxy.TestBootstrap.permissive(args), new PrintStream(OutputStream.nullOutputStream()));
        closeables.add(proxy::abort);
        return proxy;
    }

    @Test
    void theLauncherRunsTheLimiterAfterTheScriptSoItSeesTheScriptsKey(@TempDir Path dir) throws Exception {
        Path script = dir.resolve("key.star");
        Files.writeString(script, SCRIPT);
        HttpServer origin = echoOrigin();
        // The limiter comes first on the command line: the launcher still runs it after the script.
        HttpProxyServer proxy = launch("--port", "0", "--local-rate-limit", "1/1h,key=header:x-rl-key,headers",
                "--script", script.toString());
        assertKeyedByTheScript(client(proxy), origin);
    }

    @Test
    void aLimiterFromThePropertiesFileAlsoRunsAfterTheScript(@TempDir Path dir) throws Exception {
        Path script = dir.resolve("key.star");
        Files.writeString(script, SCRIPT);
        Path config = dir.resolve("proxy.properties");
        Files.writeString(config, "local_rate_limit=1/1h,key=header:x-rl-key,headers\n");
        HttpServer origin = echoOrigin();
        HttpProxyServer proxy = launch("--config", config.toString(), "--port", "0", "--script", script.toString());
        assertKeyedByTheScript(client(proxy), origin);
    }

    private static void assertKeyedByTheScript(HttpClient client, HttpServer origin) {
        assertEquals(200, get(client, url(origin, "/a/1")).statusCode());
        HttpResponse<String> refused = get(client, url(origin, "/a/2"));
        assertEquals(429, refused.statusCode(), "the second request keyed a");
        assertEquals("local_rate_limited", refused.body());
        assertEquals("1", refused.headers().firstValue("x-ratelimit-limit").orElse(null));
        assertEquals(200, get(client, url(origin, "/b/1")).statusCode(), "keyed b: a bucket of its own");
        assertEquals(429, get(client, url(origin, "/b/2")).statusCode());
    }

    @Test
    void aLimiterBeforeTheScriptSeesNoKeyAndLimitsNothing() throws Exception {
        // The control: the same limiter placed first never sees the header, so nothing is limited.
        HttpServer origin = echoOrigin();
        ScriptedProxy script = ScriptedProxy.builder(SCRIPT, "key.star").build();
        LocalRateLimiter limiter = LocalRateLimiter.parse("1/1h,key=header:x-rl-key").build();
        HttpProxyServer proxy = TestBootstrap.bootstrap().withPort(0)
                .withFiltersSource(HttpFiltersChain.of(limiter, script)).start();
        closeables.add(proxy::abort);
        HttpClient client = client(proxy);
        for (int i = 0; i < 3; i++) assertEquals(200, get(client, url(origin, "/a/" + i)).statusCode());
        assertEquals(0, limiter.enabledCount());
        assertEquals(Duration.ofHours(1), limiter.fillInterval());
    }
}

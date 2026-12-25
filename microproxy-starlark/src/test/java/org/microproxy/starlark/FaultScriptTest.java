package org.microproxy.starlark;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.microproxy.TestSupport.client;
import static org.microproxy.TestSupport.eventually;
import static org.microproxy.TestSupport.get;
import static org.microproxy.TestSupport.url;

import com.sun.net.httpserver.HttpServer;
import java.net.http.HttpResponse;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.microproxy.HttpProxyServer;
import org.microproxy.MicroProxy;
import org.microproxy.TestBootstrap;
import org.microproxy.TestSupport;
import org.microproxy.extras.AccessLogFormat;
import org.microproxy.extras.ActivityLogger;

/**
 * The fault injection guide's script, run as written, and {@code ctx.add_response_flag}, which it
 * uses to mark its aborts {@code FI}.
 */
class FaultScriptTest {

    /** As docs/guides/fault-injection.md shows it. */
    static final String FAULTS = """
            load("@stdlib//random", "random")

            # FAULT_PERCENT and FAULT_STATUS, from --script-var(-file): "10" and "503"
            PERCENT = float(FAULT_PERCENT)
            STATUS = int(FAULT_STATUS)

            def on_request(req, ctx):
                if (req.normalized_path or "").startswith("/api/") and random.random() * 100 < PERCENT:
                    ctx.add_response_flag("FI")
                    return response(STATUS, "fault filter abort\\n")
                return None
            """;

    private HttpProxyServer proxy;
    private HttpServer origin;
    private final AtomicInteger hits = new AtomicInteger();
    private final List<String> log = new CopyOnWriteArrayList<>();

    @AfterEach
    void tearDown() {
        if (proxy != null) proxy.abort();
        if (origin != null) origin.stop(0);
    }

    private void start(ScriptedProxy script) {
        origin = TestSupport.origin(exchange -> {
            hits.incrementAndGet();
            TestSupport.fixed(200, "ok").handle(exchange);
        });
        proxy = TestBootstrap.bootstrap().withPort(0).withFiltersSource(script)
                .plusActivityTracker(new ActivityLogger(
                        AccessLogFormat.envoy("%REQ(:PATH)% %RESPONSE_CODE% %RESPONSE_FLAGS% %RESPONSE_CODE_DETAILS%"),
                        log::add))
                .start();
    }

    private static ScriptedProxy guideScript(String percent, String status) throws Exception {
        return ScriptedProxy.builder(ScriptedReadmeTest.inDocs(FAULTS), "faults.star")
                .constants(Map.of("FAULT_PERCENT", percent, "FAULT_STATUS", status)).build();
    }

    /** The access log's line for {@code path}, once it is written. */
    private String logged(String path) {
        eventually("the access log line for " + path, () -> log.stream().anyMatch(l -> l.contains(path + " ")));
        return log.stream().filter(l -> l.contains(path + " ")).findFirst().orElseThrow().strip();
    }

    @Test
    void theGuidesScriptAbortsTheApiAndTheAccessLogShowsFi() throws Exception {
        start(guideScript("100", "503"));
        var client = client(proxy);
        HttpResponse<String> aborted = get(client, url(origin, "/api/users"));
        assertEquals(503, aborted.statusCode());
        assertEquals("fault filter abort\n", aborted.body());
        assertTrue(logged("/api/users").endsWith(" 503 FI filter"), logged("/api/users"));
        assertEquals(0, hits.get(), "an aborted request never reaches the server");

        HttpResponse<String> passed = get(client, url(origin, "/static/app.js"));
        assertEquals(200, passed.statusCode());
        assertTrue(logged("/static/app.js").endsWith(" 200 - via_upstream"), logged("/static/app.js"));
        assertEquals(1, hits.get());
    }

    @Test
    void theGuidesScriptAtZeroPercentNeverAborts() throws Exception {
        start(guideScript("0", "503"));
        var client = client(proxy);
        for (int i = 0; i < 20; i++) {
            assertEquals(200, get(client, url(origin, "/api/" + i)).statusCode());
        }
        assertEquals(20, hits.get());
        eventually("20 access log lines", () -> log.size() == 20);
        assertTrue(log.stream().noneMatch(l -> l.contains(" FI ")), log.toString());
    }

    @Test
    void addResponseFlagTakesLongAndConstantNamesAndTypedScriptsCheck() throws Exception {
        start(ScriptedProxy.builder("""
                def on_request(req: Request, ctx: Context) -> Response | None:
                    ctx.add_response_flag("DelayInjected")
                    ctx.add_response_flag("fault_injected")
                    return response(200, ",".join(ctx.response_flags))
                """, "typed.star").build());
        HttpResponse<String> response = get(client(proxy), url(origin, "/x"));
        assertEquals("DI,FI", response.body());
        assertTrue(logged("/x").endsWith(" 200 DI,FI filter"), logged("/x"));
    }

    @Test
    void anUnknownFlagFailsTheHook() throws Exception {
        start(ScriptedProxy.builder("""
                def on_request(req, ctx):
                    ctx.add_response_flag("NOPE")
                    return None
                """, "bad.star").build());
        HttpResponse<String> response = get(client(proxy), url(origin, "/y"));
        assertEquals(500, response.statusCode());
        assertEquals("Proxy script error\n", response.body());
        assertEquals(0, hits.get());
    }
}

package org.microproxy.starlark;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.sun.net.httpserver.HttpServer;
import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.zip.GZIPOutputStream;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.microproxy.HttpProxyServer;
import org.microproxy.TestBootstrap;
import org.microproxy.TestSupport;

/**
 * Every script the documentation shows for requests and responses, against responses its author may not have
 * thought of: without a body, to a {@code HEAD}, and that are no text. None may cost the client its answer.
 */
@Timeout(60)
class ScriptedGuideResponsesTest {

    private static final Pattern BLOCK = Pattern.compile("(?ms)^```python\\n(.*?)^```");
    private static final byte[] IMAGE = {(byte) 0x89, 'P', 'N', 'G', (byte) 0xff, 0};

    private static HttpServer origin;

    @BeforeAll
    static void serve() {
        origin = TestSupport.origin(e -> {
            String[] path = e.getRequestURI().getPath().split("/");
            boolean gzip = path.length > 2 && path[2].equals("gzip");
            byte[] body = switch (path[1]) {
                case "text" -> "<html>fine 4111111111111111</html>".getBytes(StandardCharsets.US_ASCII);
                case "json" -> "{\"card\": \"4111111111111111\"}".getBytes(StandardCharsets.US_ASCII);
                case "image" -> IMAGE;
                default -> new byte[0];
            };
            if (gzip && body.length > 0) {
                ByteArrayOutputStream packed = new ByteArrayOutputStream();
                try (GZIPOutputStream out = new GZIPOutputStream(packed)) {
                    out.write(body);
                }
                body = packed.toByteArray();
            }
            if (gzip) e.getResponseHeaders().set("Content-Encoding", "gzip");
            e.getResponseHeaders().set("Content-Type", switch (path[1]) {
                case "json", "none-json", "empty-json" -> "application/json";
                case "image" -> "image/png";
                default -> "text/html; charset=utf-8";
            });
            if (e.getRequestMethod().equals("HEAD")) {
                e.getResponseHeaders().set("Content-Length", "" + body.length);
                e.sendResponseHeaders(200, -1);
            } else {
                e.sendResponseHeaders(path[1].startsWith("none") ? 204 : 200, body.length == 0 ? -1 : body.length);
                if (body.length > 0) e.getResponseBody().write(body);
            }
            e.close();
        });
    }

    @AfterAll
    static void stop() {
        origin.stop(0);
    }

    /** The scripts of the guides, the reference and the first steps that look at requests or responses, by page and number. */
    static List<String> scripts() throws Exception {
        return new ArrayList<>(all().keySet());
    }

    private static Map<String, String> all() throws Exception {
        Path root = Files.exists(Path.of("docs/guides")) ? Path.of("docs") : Path.of("../docs");
        Map<String, String> scripts = new LinkedHashMap<>();
        for (String page : List.of("guides/scripting.md", "reference/starlark-api.md", "reference/starlark-examples.md",
                "getting-started/first-script.md")) {
            Matcher m = BLOCK.matcher(Files.readString(root.resolve(page)));
            for (int n = 1; m.find(); n++) {
                String source = m.group(1);
                if (source.matches("(?s).*def (on_request|on_response|buffer_request|buffer_response)\\(.*")) {
                    scripts.put(page + " #" + n, source);
                }
            }
        }
        return scripts;
    }

    private static HttpProxyServer start(String source) throws Exception {
        return TestBootstrap.bootstrap().withPort(0).withFiltersSource(ScriptedProxy.builder(source, "guide.star")
                .constants(Map.of("SECRET", "s", "TOKENS", "alice:00")).build()).start();
    }

    private static String ask(HttpProxyServer proxy, String method, String path) throws Exception {
        return TestSupport.rawExchange(proxy.getListenAddress(), method + " " + TestSupport.url(origin, path)
                + " HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
    }

    @ParameterizedTest
    @MethodSource("scripts")
    void noAnswerIsLost(String name) throws Exception {
        HttpProxyServer proxy = start(all().get(name));
        try {
            for (String path : List.of("/text", "/text/gzip", "/json", "/json/gzip", "/none", "/none-json", "/empty", "/empty-json",
                    "/empty/gzip", "/image")) {
                for (String method : List.of("GET", "HEAD")) {
                    String answer = ask(proxy, method, path);
                    assertNotEquals("500", answer.substring(9, 12), name + " " + method + " " + path + ": " + answer);
                }
            }
        } finally {
            proxy.abort();
        }
    }

    @Test
    void theScriptsAreFound() throws Exception {
        assertTrue(all().size() >= 12, all().keySet().toString());
        assertTrue(all().values().stream().anyMatch(s -> s.contains("[card]")), "the redaction");
    }

    /** The answer to a {@code HEAD} has no body: nothing in it is unread, and its fields are the server's. */
    @ParameterizedTest
    @ValueSource(strings = {"/text", "/text/gzip", "/json", "/image", "/none", "/empty"})
    void aHeadHasAnEmptyBody(String path) throws Exception {
        HttpProxyServer proxy = start("""
                def on_response(req, res, ctx):
                    res.headers["X-Seen"] = "[%s] %s %s" % (res.text, res.has_body, res.has_text)
                    res.text = res.text.replace("a", "b")
                """);
        try {
            String answer = ask(proxy, "HEAD", path);
            assertTrue(answer.contains("X-Seen: [] True True"), answer);
            String direct = TestSupport.rawExchange(origin.getAddress(), "HEAD " + path
                    + " HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
            assertEquals(length(direct), length(answer), answer);
        } finally {
            proxy.abort();
        }
    }

    private static String length(String answer) {
        return answer.lines().filter(l -> l.toLowerCase(java.util.Locale.ROOT).startsWith("content-length:"))
                .map(l -> l.substring(15).strip()).findFirst().orElse("none");
    }
}

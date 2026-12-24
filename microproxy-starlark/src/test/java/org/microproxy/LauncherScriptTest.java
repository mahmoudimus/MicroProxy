package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.microproxy.TestSupport.client;
import static org.microproxy.TestSupport.echo;
import static org.microproxy.TestSupport.get;
import static org.microproxy.TestSupport.origin;
import static org.microproxy.TestSupport.url;

import com.sun.net.httpserver.HttpServer;
import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.net.Socket;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.microproxy.starlark.RawH2;
import org.microproxy.starlark.ScriptedReadmeTest;

/** The {@code --script} option the Starlark module adds to the launcher. */
class LauncherScriptTest {

    @Test
    void helpListsExtensionOptions() throws Exception {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        assertNull(Launcher.start(new String[] {"--help"}, new PrintStream(out, true, StandardCharsets.UTF_8)));
        assertTrue(out.toString(StandardCharsets.UTF_8).contains("--script <file.star>"), out.toString(StandardCharsets.UTF_8));
    }

    @Test
    void scriptOptionDrivesTheProxy(@TempDir Path dir) throws Exception {
        Path script = dir.resolve("proxy.star");
        Files.writeString(script, """
                def on_request(req, ctx):
                    return response(418, "scripted")
                """);
        HttpServer origin = origin(echo());
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        HttpProxyServer proxy = Launcher.start(new String[] {"--allow-all-destinations", "--connect-any-port", "--connect-ip-literals", "--port", "0", "--script", script.toString()},
                new PrintStream(out, true, StandardCharsets.UTF_8));
        try {
            HttpResponse<String> response = get(client(proxy), url(origin, "/"));
            assertEquals(418, response.statusCode());
            assertEquals("scripted", response.body());
            assertTrue(out.toString(StandardCharsets.UTF_8).contains("Scripting with"));
        } finally {
            proxy.abort();
            origin.stop(0);
        }
    }

    @Test
    void scriptsWithTcpHooksGetTheTcpInterceptorAndOthersDoNot(@TempDir Path dir) throws Exception {
        Path tcp = dir.resolve("tcp.star");
        Files.writeString(tcp, """
                def on_tcp_message(msg, ctx):
                    if not msg.from_client:
                        return msg.text.replace("ready", "scripted") if msg.text != None else None
                """);
        Path http = dir.resolve("http.star");
        Files.writeString(http, """
                def on_request(req, ctx):
                    return None
                """);
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        PrintStream console = new PrintStream(out, true, StandardCharsets.UTF_8);
        assertNull(Launcher.parse(new String[] {"--script", http.toString()}, console).bootstrap().getTcpInterceptor(),
                "without TCP hooks, tunnels keep their fast path");
        assertFalse(out.toString(StandardCharsets.UTF_8).contains("on_tcp_"), out.toString(StandardCharsets.UTF_8));

        try (TestSupport.RawServer banner = TestSupport.rawServer(s -> {
            s.getOutputStream().write("220 ready\r\n".getBytes(StandardCharsets.UTF_8));
            s.getOutputStream().flush();
            s.getInputStream().read();
        })) {
            HttpProxyServer proxy = Launcher.start(new String[] {"--allow-all-destinations", "--connect-any-port", "--connect-ip-literals", "--port", "0", "--script", tcp.toString()}, console);
            try (Socket s = new Socket(proxy.getListenAddress().getAddress(),
                    proxy.getListenAddress().getPort())) {
                s.setSoTimeout(20_000);
                TestSupport.write(s.getOutputStream(), "CONNECT 127.0.0.1:" + banner.port() + " HTTP/1.1\r\n\r\n");
                assertTrue(TestSupport.readUntil(s.getInputStream(), "\r\n\r\n").startsWith("HTTP/1.1 200"));
                assertEquals("220 scripted\r\n", TestSupport.readUntil(s.getInputStream(), "\r\n"));
            } finally {
                proxy.abort();
            }
        }
        assertTrue(out.toString(StandardCharsets.UTF_8).contains("on_tcp_*()"), out.toString(StandardCharsets.UTF_8));
    }

    @Test
    void scriptsWithQuicHooksGetTheQuicInterceptorAndOthersDoNot(@TempDir Path dir) throws Exception {
        Path quic = dir.resolve("quic.star");
        Files.writeString(quic, """
                def on_quic_stream_data(msg, ctx):
                    return None
                """);
        Path http = dir.resolve("http.star");
        Files.writeString(http, """
                def on_request(req, ctx):
                    return None
                """);
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        PrintStream console = new PrintStream(out, true, StandardCharsets.UTF_8);
        assertNull(Launcher.parse(new String[] {"--script", http.toString()}, console).bootstrap().getQuicInterceptor(),
                "without QUIC hooks, QUIC that is not HTTP/3 is relayed");
        assertFalse(out.toString(StandardCharsets.UTF_8).contains("on_quic_"), out.toString(StandardCharsets.UTF_8));
        assertTrue(Launcher.parse(new String[] {"--script", quic.toString()}, console).bootstrap().getQuicInterceptor() != null);
        assertTrue(out.toString(StandardCharsets.UTF_8).contains("on_quic_*()"), out.toString(StandardCharsets.UTF_8));
    }

    @Test
    void scriptsWithOnFrameSeeHttp2Frames(@TempDir Path dir) throws Exception {
        Path script = dir.resolve("frames.star");
        Files.writeString(script, """
                def on_frame(frame, ctx):
                    if frame.type == "HEADERS" and frame.direction == "from_client":
                        frame.headers["x-framed"] = ctx.protocol
                """);
        HttpServer origin = origin(echo());
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        HttpProxyServer proxy = Launcher.start(new String[] {"--allow-all-destinations", "--connect-any-port", "--connect-ip-literals", "--port", "0", "--http2-cleartext", "--script", script.toString()},
                new PrintStream(out, true, StandardCharsets.UTF_8));
        try (RawH2 h2 = new RawH2(proxy.getListenAddress(), "127.0.0.1:" + origin.getAddress().getPort())) {
            h2.request(1, "GET", "/", null);
            assertEquals(List.of("h2"), TestSupport.echoedHeader(h2.response(1).body(), "x-framed"));
            assertTrue(out.toString(StandardCharsets.UTF_8).contains("on_frame()"), out.toString(StandardCharsets.UTF_8));
        } finally {
            proxy.abort();
            origin.stop(0);
        }
    }

    @Test
    void scriptsWithAuthenticateAuthenticateClients(@TempDir Path dir) throws Exception {
        Path script = dir.resolve("auth.star");
        Files.writeString(script, """
                def authenticate(req, ctx):
                    return req.headers.get("Proxy-Authorization") == "Bearer letmein"
                """);
        HttpServer origin = origin(echo());
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        HttpProxyServer proxy = Launcher.start(new String[] {"--allow-all-destinations", "--connect-any-port", "--connect-ip-literals", "--port", "0", "--script", script.toString()},
                new PrintStream(out, true, StandardCharsets.UTF_8));
        try {
            assertEquals(407, get(client(proxy), url(origin, "/")).statusCode());
            String accepted = TestSupport.rawExchange(proxy.getListenAddress(), "GET " + url(origin, "/") + " HTTP/1.1\r\n"
                    + "Host: 127.0.0.1\r\nProxy-Authorization: Bearer letmein\r\nConnection: close\r\n\r\n");
            assertTrue(accepted.startsWith("HTTP/1.1 200"), accepted);
            assertTrue(out.toString(StandardCharsets.UTF_8).contains("authenticate"), out.toString(StandardCharsets.UTF_8));
        } finally {
            proxy.abort();
            origin.stop(0);
        }
    }

    @Test
    void scriptVarsBecomeConstants(@TempDir Path dir) throws Exception {
        Path script = dir.resolve("vars.star");
        Files.writeString(script, """
                def on_request(req, ctx):
                    return response(200, "%s %s %s" % (GREETING, NAME, SECRET))
                """);
        Path file = dir.resolve("vars.properties");
        Files.writeString(file, "NAME=from-file\nSECRET=s3cret value\n");
        HttpServer origin = origin(echo());
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        HttpProxyServer proxy = Launcher.start(new String[] {"--allow-all-destinations", "--connect-any-port", "--connect-ip-literals", "--port", "0", "--script", script.toString(),
                "--script-var", "NAME=from-flag", "--script-var-file", file.toString(),
                "--script-var", "GREETING=a=b"}, new PrintStream(out, true, StandardCharsets.UTF_8));
        try {
            // Later options win: the file's NAME replaces the flag before it.
            assertEquals("a=b from-file s3cret value", get(client(proxy), url(origin, "/")).body());
            String console = out.toString(StandardCharsets.UTF_8);
            assertTrue(console.contains("Script constants: NAME, SECRET, GREETING"), console);
            assertFalse(console.contains("s3cret"), "values are not printed: " + console);
        } finally {
            proxy.abort();
            origin.stop(0);
        }
    }

    @Test
    void badScriptVarsStopStartup(@TempDir Path dir) throws Exception {
        Path script = dir.resolve("vars.star");
        Files.writeString(script, "def on_request(req, ctx):\n    pass\n");
        for (String var : List.of("len=1", "1A=x", "NOVALUE")) {
            IllegalArgumentException e = assertThrows(IllegalArgumentException.class, () -> Launcher.start(
                    new String[] {"--port", "0", "--script", script.toString(), "--script-var", var}, System.out));
            assertTrue(e.getMessage().contains("built-in") || e.getMessage().contains("identifier")
                    || e.getMessage().contains("NAME=VALUE"), e.getMessage());
        }
        Path file = dir.resolve("bad.properties");
        Files.writeString(file, "json=shadow\n");
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class, () -> Launcher.start(
                new String[] {"--port", "0", "--script", script.toString(), "--script-var-file", file.toString()},
                System.out));
        assertTrue(e.getMessage().contains("bad.properties") && e.getMessage().contains("json"), e.getMessage());
    }

    @Test
    void readmeBearerExampleFromTheCommandLine(@TempDir Path dir) throws Exception {
        Path script = dir.resolve("auth.star");
        Files.writeString(script, ScriptedReadmeTest.inDocs(ScriptedReadmeTest.BEARER));
        // What the documented shell line writes.
        Path tokens = dir.resolve("tokens.properties");
        Files.writeString(tokens, "TOKENS=alice:" + ScriptedReadmeTest.sha256("alice's token") + "\n");
        HttpServer origin = origin(echo());
        HttpProxyServer proxy = Launcher.start(new String[] {"--allow-all-destinations", "--connect-any-port", "--connect-ip-literals", "--port", "0", "--script", script.toString(),
                "--script-var-file", tokens.toString()}, new PrintStream(new ByteArrayOutputStream(), true, StandardCharsets.UTF_8));
        try {
            String request = "GET " + url(origin, "/") + " HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n";
            String accepted = TestSupport.rawExchange(proxy.getListenAddress(),
                    request + "Proxy-Authorization: Bearer alice's token\r\n\r\n");
            assertTrue(accepted.startsWith("HTTP/1.1 200"), accepted);
            String rejected = TestSupport.rawExchange(proxy.getListenAddress(),
                    request + "Proxy-Authorization: Bearer someone else's\r\n\r\n");
            assertTrue(rejected.startsWith("HTTP/1.1 407") && rejected.contains("Bearer realm=\"proxy\""), rejected);
        } finally {
            proxy.abort();
            origin.stop(0);
        }
    }

    @Test
    void brokenScriptsStopStartup(@TempDir Path dir) throws Exception {
        Path script = dir.resolve("bad.star");
        Files.writeString(script, "def on_request(\n");
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                () -> Launcher.start(new String[] {"--allow-all-destinations", "--connect-any-port", "--connect-ip-literals", "--port", "0", "--script", script.toString()}, System.out));
        assertTrue(e.getMessage().contains("bad.star"), e.getMessage());
    }

    @Test
    void aScriptThatAuthenticatesIsALoginAlsoAfterAReloadWithoutIt(@TempDir Path dir) throws Exception {
        Path script = dir.resolve("login.star");
        String answer = "def on_request(req, ctx):\n    return response(200, \"served\")\n";
        Files.writeString(script, answer);
        String[] args = {"--server", "--port", "0", "--script", script.toString()};
        PrintStream console = new PrintStream(new ByteArrayOutputStream(), true, StandardCharsets.UTF_8);
        IllegalStateException e = assertThrows(IllegalStateException.class, () -> Launcher.start(args, console));
        assertTrue(e.getMessage().contains("--allow-open-proxy"), e.getMessage());

        Files.writeString(script, answer + "def authenticate(req, ctx):\n    return \"me\"\n");
        HttpProxyServer proxy = Launcher.start(args, console);
        try {
            assertTrue(ask(proxy).startsWith("HTTP/1.1 200"));
            Files.writeString(script, answer);
            Files.setLastModifiedTime(script, java.nio.file.attribute.FileTime.fromMillis(System.currentTimeMillis() + 5000));
            String response;
            do {
                response = ask(proxy);
                Thread.sleep(20);
            } while (response.startsWith("HTTP/1.1 200"));
            assertTrue(response.startsWith("HTTP/1.1 407"), response);
        } finally {
            proxy.abort();
        }
    }

    @Test
    void aScriptThatCanTurnExternalAuthorizationOffIsNamedInAWarning(@TempDir Path dir) throws Exception {
        List<String> records = new java.util.concurrent.CopyOnWriteArrayList<>();
        java.util.logging.Handler handler = new java.util.logging.Handler() {
            @Override
            public void publish(java.util.logging.LogRecord record) {
                if (record.getMessage().contains("can turn --ext-authz off")) records.add(record.getMessage());
            }

            @Override
            public void flush() {}

            @Override
            public void close() {}
        };
        java.util.logging.Logger logger = java.util.logging.Logger.getLogger("org.microproxy.starlark");
        logger.addHandler(handler);
        try {
            Path script = Files.writeString(dir.resolve("off.star"),
                    "def filter_config(req, ctx):\n    return {\"ext_authz\": False}\n");
            PrintStream console = new PrintStream(new ByteArrayOutputStream(), true, StandardCharsets.UTF_8);
            Launcher.parse(new String[] {"--script", script.toString()}, console);
            assertEquals(List.of(), records, "nothing to turn off");
            Launcher.parse(new String[] {"--ext-authz", "http://127.0.0.1:9/", "--script", script.toString()}, console);
            assertEquals(1, records.size(), records.toString());
            assertTrue(records.getFirst().contains(script.toString()), records.toString());
        } finally {
            logger.removeHandler(handler);
        }
    }

    private static String ask(HttpProxyServer proxy) throws Exception {
        try (Socket s = new Socket(java.net.InetAddress.getLoopbackAddress(), proxy.getListenAddress().getPort())) {
            s.setSoTimeout(20_000);
            TestSupport.write(s.getOutputStream(), "GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n");
            return TestSupport.readUntil(s.getInputStream(), "\r\n\r\n");
        }
    }
}

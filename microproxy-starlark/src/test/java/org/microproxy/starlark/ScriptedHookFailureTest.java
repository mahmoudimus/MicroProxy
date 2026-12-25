package org.microproxy.starlark;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.microproxy.TestSupport.eventually;

import com.sun.net.httpserver.HttpServer;
import com.sun.net.httpserver.HttpsServer;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;
import javax.net.ssl.SSLSocket;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.microproxy.HttpProxyServer;
import org.microproxy.HttpProxyServerBootstrap;
import org.microproxy.TestBootstrap;
import org.microproxy.TestSupport;
import org.microproxy.TlsHellos;
import org.microproxy.WebSocketPeer;
import org.microproxy.http.WebSocketFrame;
import org.microproxy.tls.CertificateAuthority;
import org.microproxy.tls.CertificateAuthorityMitmManager;

/** What a client can do to a script that is to stop something: no failure of a hook lets it pass. */
@Timeout(60)
class ScriptedHookFailureTest {

    /** What anybody would write first. */
    private static final String BLOCK = """
            def on_websocket_message(msg, ctx):
                if "FORBIDDEN" in msg.text:
                    return False
            """;
    private static final byte[] WORD = "say FORBIDDEN now".getBytes(StandardCharsets.US_ASCII);

    private final List<AutoCloseable> closeables = new CopyOnWriteArrayList<>();
    private HttpProxyServer proxy;

    @AfterEach
    void tearDown() throws Exception {
        for (AutoCloseable c : closeables.reversed()) c.close();
    }

    private <T extends AutoCloseable> T closing(T c) {
        closeables.add(c);
        return c;
    }

    private void start(HttpProxyServerBootstrap bootstrap, String source, StarlarkScript.Limits limits) throws Exception {
        ScriptedProxy script = ScriptedProxy.builder(source, "judge.star").limits(limits).maxBodySize(1000).build();
        bootstrap = bootstrap.withPort(0).withFiltersSource(script);
        if (script.definesTcpHooks()) bootstrap.withTcpInterceptor(script.tcpInterceptor());
        proxy = bootstrap.start();
        closeables.add(proxy::abort);
    }

    private void start(String source) throws Exception {
        start(TestBootstrap.bootstrap(), source, StarlarkScript.Limits.DEFAULT);
    }

    /** The client reads {@code code} in a close frame, and so does the server, which got nothing else. */
    private static void assertClosed(int code, WebSocketPeer client, WebSocketPeer.Server server) throws Exception {
        assertEquals(code, client.readMessage().closeCode());
        eventually("the server to get the close", () -> !server.received.isEmpty());
        assertEquals(1, server.received.size(), server.texts().toString());
        assertTrue(server.received.getFirst().isClose(), server.texts().toString());
        assertEquals(code, server.received.getFirst().closeCode());
    }

    private static byte[] with(byte[] a, byte[] b) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.writeBytes(a);
        out.writeBytes(b);
        return out.toByteArray();
    }

    @ParameterizedTest
    @CsvSource({"1,1,false", "1,3,false", "2,1,false", "1,2,true", "2,1,true"})
    void bytesThatAreNoUtf8InFrontOfTheWord(int opcode, int frames, boolean compressed) throws Exception {
        start(BLOCK);
        try (WebSocketPeer.Server server = new WebSocketPeer.Server(compressed ? "permessage-deflate" : null);
                WebSocketPeer client = WebSocketPeer.connect(proxy, server.port(), compressed ? "permessage-deflate" : null)) {
            client.sendMessage(opcode, with(new byte[] {(byte) 0xff, (byte) 0xfe}, WORD), compressed, frames);
            assertClosed(1011, client, server);
        }
    }

    @Test
    void aMessageLongEnoughToUseUpTheBudget() throws Exception {
        start(TestBootstrap.bootstrap(), """
                def on_websocket_message(msg, ctx):
                    n = 0
                    for c in msg.text.elems():
                        if c == "F":
                            n += 1
                    if "FORBIDDEN" in msg.text:
                        return False
                """, StarlarkScript.Limits.DEFAULT.withMaxSteps(20_000));
        try (WebSocketPeer.Server server = new WebSocketPeer.Server(null);
                WebSocketPeer client = WebSocketPeer.connect(proxy, server.port(), null)) {
            client.sendMessage(WebSocketFrame.OPCODE_TEXT, with(WORD, " ".repeat(50_000).getBytes()), false, 1);
            assertClosed(1011, client, server);
        }
    }

    @Test
    void aMessageOfTheServers() throws Exception {
        start(BLOCK);
        try (WebSocketPeer.Server server = new WebSocketPeer.Server(null);
                WebSocketPeer client = WebSocketPeer.connect(proxy, server.port(), null)) {
            // (An empty one is text to the script; the server's echo of two bytes is not.)
            client.sendText("ping fine");
            assertEquals("echo:ping fine", client.readMessage().text());
        }
        start("""
                def on_websocket_message(msg, ctx):
                    if not msg.from_client and "FORBIDDEN" in msg.text:
                        return False
                """);
        try (WebSocketPeer.Server server = new WebSocketPeer.Server(null);
                WebSocketPeer client = WebSocketPeer.connect(proxy, server.port(), null)) {
            client.sendMessage(WebSocketFrame.OPCODE_BINARY, with(new byte[] {(byte) 0xff}, WORD), false, 1);
            assertEquals(1011, client.readMessage().closeCode());
        }
    }

    /** A length of 64 one-bits, opcodes and bits nobody agreed to, control frames that are none: not judged, so not sent. */
    @ParameterizedTest
    @ValueSource(strings = {"82ffffffffffffffffff", "83", "8b", "c1", "a1", "91", "09", "89fe0100"})
    void framesTheProxyCannotRead(String start) throws Exception {
        start(BLOCK);
        try (WebSocketPeer.Server server = new WebSocketPeer.Server(null);
                WebSocketPeer client = WebSocketPeer.connect(proxy, server.port(), null)) {
            byte[] frame = WebSocketFrame.text(new String(WORD, StandardCharsets.US_ASCII)).toWire(true);
            byte[] bytes = java.util.HexFormat.of().parseHex(start);
            if (bytes.length == 1) {
                frame[0] = bytes[0];
                client.sendRaw(frame);
            } else {
                client.sendRaw(with(bytes, new byte[4]));
                if (bytes.length > 4) client.sendRaw(frame);
            }
            assertClosed(1002, client, server);
        }
    }

    @Test
    void anExtensionTheServerMadeUp() throws Exception {
        start(BLOCK);
        try (WebSocketPeer.Server server = new WebSocketPeer.Server("x-own")) {
            IOException e = assertThrows(IOException.class, () -> WebSocketPeer.connect(proxy, server.port(), null));
            assertTrue(e.getMessage().contains("HTTP/1.1 502"), e.getMessage());
        }
    }

    /** A server that switches protocols unasked would have the client's next requests to itself. */
    @Test
    void aSwitchThatNobodyAskedFor() throws Exception {
        start("""
                def on_request(req, ctx):
                    if "secret" in req.path:
                        return response(403, "blocked")
                """);
        StringBuffer got = new StringBuffer();
        AtomicInteger ended = new AtomicInteger();
        try (TestSupport.RawServer server = TestSupport.rawServer(s -> {
            TestSupport.readUntil(s.getInputStream(), "\r\n\r\n");
            TestSupport.write(s.getOutputStream(), "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n"
                    + "Connection: Upgrade\r\n\r\n");
            try {
                for (int b; (b = s.getInputStream().read()) >= 0; ) got.append((char) b);
            } finally {
                ended.incrementAndGet();
            }
        }); Socket client = new Socket(proxy.getListenAddress().getAddress(), proxy.getListenAddress().getPort())) {
            client.setSoTimeout(20_000);
            String base = "http://127.0.0.1:" + server.port();
            TestSupport.write(client.getOutputStream(), "GET " + base + "/ok HTTP/1.1\r\nHost: x\r\n\r\n");
            String answer = TestSupport.readUntil(client.getInputStream(), "\r\n\r\n");
            assertTrue(answer.startsWith("HTTP/1.1 502"), answer);
            eventually("the server's connection to close", () -> ended.get() == 1);
            assertEquals("", got.toString());
        }
    }

    @Test
    void aFrameTooLargeForTheFrameHook() throws Exception {
        start(TestBootstrap.bootstrap().withMaxWebSocketFrameBufferSize(1000), """
                def on_websocket_frame(req, frame, ctx):
                    if b"FORBIDDEN" in frame.payload:
                        return False
                """, StarlarkScript.Limits.DEFAULT);
        try (WebSocketPeer.Server server = new WebSocketPeer.Server(null);
                WebSocketPeer client = WebSocketPeer.connect(proxy, server.port(), null)) {
            client.send(WebSocketFrame.binary(with(WORD, new byte[1000])));
            assertClosed(1011, client, server);
        }
    }

    /** What a script may ask beforehand, so that it need not fail. */
    @Test
    void askingFirst() throws Exception {
        start(TestBootstrap.bootstrap().withMaxWebSocketFrameBufferSize(1000), """
                def on_websocket_frame(req, frame, ctx):
                    if frame.from_client and (frame.truncated or not frame.has_text):
                        return False

                def on_response(req, res, ctx):
                    res.headers["X-Has"] = "%s %s" % (res.has_body, res.has_text)
                """, StarlarkScript.Limits.DEFAULT);
        try (WebSocketPeer.Server server = new WebSocketPeer.Server(null);
                WebSocketPeer client = WebSocketPeer.connect(proxy, server.port(), null)) {
            assertEquals("True True", org.microproxy.WebSocketTestSupport.header(client.head, "X-Has"), "a 101 has no body");
            client.send(WebSocketFrame.binary(new byte[2000]));
            client.send(WebSocketFrame.binary(new byte[] {(byte) 0xff}));
            client.sendText("ping");
            assertEquals("echo:ping", client.readMessage().text());
            assertEquals(List.of("ping"), server.texts());
        }
        HttpServer origin = TestSupport.origin(e -> {
            String[] path = e.getRequestURI().getPath().split("/");
            byte[] body = path[2].equals("bad") ? new byte[] {'a', (byte) 0xe9} : new byte[Integer.parseInt(path[2])];
            e.getResponseHeaders().set("Content-Type", path[1].equals("latin") ? "text/plain; charset=iso-8859-1" : "text/" + path[1]);
            e.sendResponseHeaders(200, body.length == 0 ? -1 : body.length);
            e.getResponseBody().write(body);
            e.close();
        });
        closeables.add(() -> origin.stop(0));
        for (String[] c : new String[][] {{"/plain/10", "True True"}, {"/plain/1001", "False False"}, {"/plain/bad", "True False"},
            {"/latin/bad", "True True"}, {"/plain/0", "True True"}}) {
            String answer = TestSupport.rawExchange(proxy.getListenAddress(), "GET " + TestSupport.url(origin, c[0])
                    + " HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
            assertTrue(answer.startsWith("HTTP/1.1 200") && answer.contains("X-Has: " + c[1]), c[0] + " " + answer);
        }
    }

    @Test
    void aFrameTheFrameHookFailsOn() throws Exception {
        start("""
                def on_websocket_frame(req, frame, ctx):
                    if frame.from_client and "FORBIDDEN" in frame.text:
                        return False
                """);
        try (WebSocketPeer.Server server = new WebSocketPeer.Server(null);
                WebSocketPeer client = WebSocketPeer.connect(proxy, server.port(), null)) {
            client.send(WebSocketFrame.binary(with(new byte[] {(byte) 0xff}, WORD)));
            assertClosed(1011, client, server);
        }
    }

    /** {@code hello.sni.endswith} fails for a client that names no server: that must not leave its HTTPS closed to the hooks. */
    @Test
    void aClientHelloWithoutAServerName() throws Exception {
        CertificateAuthority originCa = CertificateAuthority.generate("Judged Origin CA");
        CertificateAuthority proxyCa = CertificateAuthority.generate("Judging Proxy CA");
        AtomicInteger asked = new AtomicInteger();
        HttpsServer origin = TestSupport.httpsOrigin(originCa.serverContext("localhost", "127.0.0.1"), e -> {
            asked.incrementAndGet();
            TestSupport.echo().handle(e);
        });
        closeables.add(() -> origin.stop(0));
        String target = "127.0.0.1:" + origin.getAddress().getPort();
        for (String hook : List.of("""
                def on_client_hello(hello, ctx):
                    return not hello.sni.endswith(".bank.example")
                """, """
                def allow_mitm(req, ctx):
                    return not req.headers["X-Site"].endswith(".bank.example")
                """)) {
            start(TestBootstrap.bootstrap().withManInTheMiddle(
                    new CertificateAuthorityMitmManager(proxyCa, originCa.clientContext())), hook + """

                    def on_request(req, ctx):
                        if req.method != "CONNECT":
                            return response(403, "blocked")
                    """, StarlarkScript.Limits.DEFAULT);
            assertThrows(IOException.class, () -> {
                try (SSLSocket tls = TlsHellos.throughConnect(proxy, target, null, originCa.clientContext())) {
                    TlsHellos.get(tls, target, "/in");
                }
            });
        }
        assertEquals(0, asked.get(), "requests that no hook saw");
    }

    @Test
    void bytesOfATunnel() throws Exception {
        start("""
                def on_tcp_message(msg, ctx):
                    if msg.from_client and "FORBIDDEN" in msg.text:
                        return False
                """);
        ByteArrayOutputStream got = new ByteArrayOutputStream();
        AtomicInteger ended = new AtomicInteger();
        try (TestSupport.RawServer server = TestSupport.rawServer(s -> {
            try {
                for (int b; (b = s.getInputStream().read()) >= 0; ) got.write(b);
            } finally {
                ended.incrementAndGet();
            }
        }); Socket client = new Socket(proxy.getListenAddress().getAddress(), proxy.getListenAddress().getPort())) {
            client.setSoTimeout(20_000);
            TestSupport.write(client.getOutputStream(), "CONNECT 127.0.0.1:" + server.port() + " HTTP/1.1\r\n\r\n");
            TestSupport.readUntil(client.getInputStream(), "\r\n\r\n");
            client.getOutputStream().write(with(new byte[] {(byte) 0xff}, WORD));
            eventually("the tunnel to end", () -> ended.get() == 1);
            assertEquals("", got.toString(StandardCharsets.ISO_8859_1));
        }
    }

    /** What the hook reads must be there and be what it says: too large, not text, not in its coding or charset. */
    @ParameterizedTest
    @CsvSource({"text/plain,,1001", "image/png,,10", "text/plain,gzip,10", "text/plain; charset=utf-8,,-1",
        "text/plain,x-own,10"})
    void aBodyTheHookCannotRead(String type, String coding, int size) throws Exception {
        start("""
                def on_response(req, res, ctx):
                    if "FORBIDDEN" in res.text:
                        return response(403, "blocked")
                """);
        byte[] body = size < 0 ? with(new byte[] {(byte) 0xff}, WORD) : with(WORD, " ".repeat(size).getBytes());
        HttpServer origin = TestSupport.origin(e -> {
            e.getResponseHeaders().set("Content-Type", type);
            if (coding != null) e.getResponseHeaders().set("Content-Encoding", coding);
            e.sendResponseHeaders(200, body.length);
            e.getResponseBody().write(body);
            e.close();
        });
        closeables.add(() -> origin.stop(0));
        String answer = TestSupport.rawExchange(proxy.getListenAddress(), "GET " + TestSupport.url(origin, "/")
                + " HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
        assertTrue(answer.startsWith("HTTP/1.1 500"), answer);
        assertFalse(answer.contains("FORBIDDEN"), answer);
    }

    /** A hook that only sets a header has no quarrel with any body. */
    @Test
    void aHookThatReadsNoBody() throws Exception {
        start("""
                def on_response(req, res, ctx):
                    res.headers["X-Seen"] = "yes"
                """);
        HttpServer origin = TestSupport.origin(TestSupport.fixed(200, "x".repeat(5000)));
        closeables.add(() -> origin.stop(0));
        String answer = TestSupport.rawExchange(proxy.getListenAddress(), "GET " + TestSupport.url(origin, "/")
                + " HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
        assertTrue(answer.startsWith("HTTP/1.1 200"), answer);
        assertTrue(answer.contains("X-Seen: yes") && answer.endsWith("x".repeat(5000)), answer);
    }

    @Test
    void theBodyOfARequestThatWasNotAskedFor() throws Exception {
        start("""
                def on_request(req, ctx):
                    if "FORBIDDEN" in req.text:
                        return response(403, "blocked")
                """);
        AtomicInteger asked = new AtomicInteger();
        HttpServer origin = TestSupport.origin(e -> {
            asked.incrementAndGet();
            TestSupport.echo().handle(e);
        });
        closeables.add(() -> origin.stop(0));
        String answer = TestSupport.rawExchange(proxy.getListenAddress(), "POST " + TestSupport.url(origin, "/")
                + " HTTP/1.1\r\nHost: x\r\nConnection: close\r\nContent-Length: 17\r\n\r\nsay FORBIDDEN now");
        assertTrue(answer.startsWith("HTTP/1.1 500"), answer);
        assertEquals(0, asked.get());
    }

    /** A hook that only a start installs judges nothing when a reload adds it: the log says so. */
    @Test
    void aHookThatAReloadAdds(@org.junit.jupiter.api.io.TempDir java.nio.file.Path dir) throws Exception {
        List<String> warnings = new CopyOnWriteArrayList<>();
        java.util.logging.Handler handler = new java.util.logging.Handler() {
            @Override
            public void publish(java.util.logging.LogRecord record) {
                if (record.getMessage().contains("until it restarts")) warnings.add(record.getMessage());
            }

            @Override
            public void flush() {}

            @Override
            public void close() {}
        };
        java.util.logging.Logger logger = java.util.logging.Logger.getLogger(ScriptedProxy.class.getName());
        logger.addHandler(handler);
        closeables.add(() -> logger.removeHandler(handler));
        java.nio.file.Path file = dir.resolve("judge.star");
        java.nio.file.Files.writeString(file, "def on_udp_end(ctx):\n    pass\n");
        ScriptedProxy script = ScriptedProxy.builder(file).build();
        java.nio.file.Files.writeString(file, "def on_udp_end(ctx):\n    pass\ndef on_udp_message(msg, ctx):\n    return False\n"
                + "def on_tcp_message(msg, ctx):\n    return False\n");
        java.nio.file.Files.setLastModifiedTime(file,
                java.nio.file.attribute.FileTime.from(java.time.Instant.now().plusSeconds(5)));
        eventually("the reload", () -> script.script().defines("on_tcp_message") && !warnings.isEmpty());
        assertTrue(warnings.getFirst().endsWith(": on_tcp_*"), warnings.toString());
    }
}

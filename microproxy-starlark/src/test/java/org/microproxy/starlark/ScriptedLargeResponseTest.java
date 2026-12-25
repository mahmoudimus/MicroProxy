package org.microproxy.starlark;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.logging.Handler;
import java.util.logging.Level;
import java.util.logging.LogRecord;
import java.util.logging.Logger;
import java.util.zip.GZIPOutputStream;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocket;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.microproxy.H3TestClient;
import org.microproxy.HttpFilters;
import org.microproxy.HttpFiltersChain;
import org.microproxy.HttpFiltersSource;
import org.microproxy.HttpProxyServer;
import org.microproxy.HttpProxyServerBootstrap;
import org.microproxy.KeyMaterial;
import org.microproxy.RetryPolicy;
import org.microproxy.SslContextSource;
import org.microproxy.TestBootstrap;
import org.microproxy.TestSupport;
import org.microproxy.TlsHellos;
import org.microproxy.cache.HttpCache;
import org.microproxy.http.HttpObject;
import org.microproxy.http.HttpResponse;
import org.microproxy.tls.CertificateAuthority;
import org.microproxy.tls.CertificateAuthorityMitmManager;
import org.microproxy.tls.SelfSignedSslContextSource;

/**
 * Responses larger than a script may hold: one whose body its {@code buffer_response} asked for is
 * refused, before any of it reaches the client, unless the hook says that it may pass unseen; one
 * that is read only because it is text passes, with a line in the log.
 */
@Timeout(value = 60, unit = TimeUnit.SECONDS)
class ScriptedLargeResponseTest {

    private static final String CARD = "4111111111111111";
    private static final int LIMIT = 1000;
    private static final String TOO_LARGE = "response body larger than the " + LIMIT + " bytes a filter must see whole";

    /** Masks card numbers, and does not look whether there was a body to mask them in. */
    private static final String MASK = """
            def buffer_response(req, res, ctx):
                return "json" in res.headers.get("content-type", "")

            def on_response(req, res, ctx):
                res.headers["x-hook"] = str(not res.has_body)
                if res.has_body:
                    res.text = res.text.replace("4111111111111111", "[card]")
            """;

    private static CertificateAuthority originCa;
    private static CertificateAuthority proxyCa;

    private final List<AutoCloseable> closeables = new CopyOnWriteArrayList<>();
    private final List<String> requests = new CopyOnWriteArrayList<>();
    private final List<LogRecord> logged = new CopyOnWriteArrayList<>();
    /** Counted down when the server could not write its endless response any further. */
    private final CountDownLatch cut = new CountDownLatch(1);
    private final Handler handler = new Handler() {
        @Override
        public void publish(LogRecord record) {
            if (record.getMessage() != null && record.getMessage().contains("larger than")) logged.add(record);
        }

        @Override
        public void flush() {}

        @Override
        public void close() {}
    };
    /** Held for the test: a logger that nothing references may be collected, with the handler on it. */
    private final List<Logger> loggers = List.of(Logger.getLogger("org.microproxy.impl.ClientConnection"),
            Logger.getLogger(ScriptedProxy.class.getName()));
    private final List<Level> levels = new CopyOnWriteArrayList<>();
    private HttpServer origin;

    @BeforeAll
    static void authorities() {
        originCa = CertificateAuthority.generate("Large Response Origin CA");
        proxyCa = CertificateAuthority.generate("Large Response Proxy CA");
    }

    @BeforeEach
    void setUp() {
        for (Logger l : loggers) {
            levels.add(l.getLevel() == null ? Level.OFF : l.getLevel());
            l.setLevel(Level.INFO);
            l.addHandler(handler);
        }
        origin = TestSupport.origin(this::answer);
        closeables.add(() -> origin.stop(0));
    }

    @AfterEach
    void tearDown() throws Exception {
        for (int i = 0; i < loggers.size(); i++) {
            loggers.get(i).removeHandler(handler);
            loggers.get(i).setLevel(levels.get(i) == Level.OFF ? null : levels.get(i));
        }
        for (AutoCloseable c : closeables.reversed()) c.close();
    }

    /** A JSON or text body that starts with a card number and is {@code size} bytes long. */
    private static byte[] body(int size) {
        return ("{\"card\": \"" + CARD + "\"}" + " ".repeat(size)).substring(0, size).getBytes(StandardCharsets.US_ASCII);
    }

    /** {@code /<json|text|events|gzip>/<length|chunked|endless|drip>/<size>}: {@code drip} ends only when it is cut off. */
    private void answer(HttpExchange e) throws IOException {
        requests.add(e.getRequestMethod() + " " + e.getRequestURI().getPath());
        e.getRequestBody().readAllBytes();
        String[] path = e.getRequestURI().getPath().split("/");
        e.getResponseHeaders().set("Content-Type", switch (path[1]) {
            case "text" -> "text/plain";
            case "events" -> "text/event-stream";
            default -> "application/json";
        });
        byte[] body = body(Integer.parseInt(path[3]));
        if (path[1].equals("gzip")) {
            e.getResponseHeaders().set("Content-Encoding", "gzip");
            ByteArrayOutputStream packed = new ByteArrayOutputStream();
            try (OutputStream gzip = new GZIPOutputStream(packed)) {
                gzip.write(body);
            }
            body = packed.toByteArray();
        }
        int status = e.getRequestHeaders().containsKey("Range") ? 206 : 200;
        if (e.getRequestMethod().equals("HEAD")) {
            e.getResponseHeaders().set("Content-Length", "" + body.length);
            e.sendResponseHeaders(status, -1);
            return;
        }
        e.sendResponseHeaders(status, path[2].equals("length") ? body.length : 0);
        try (OutputStream out = e.getResponseBody()) {
            while (path[2].equals("drip")) {
                out.write(body);
                out.flush();
                Thread.sleep(20);
            }
            // (An end after all, if nothing cuts it off, so that the test can say so.)
            for (int i = 0; i < (path[2].equals("endless") ? 20_000 : 1); i++) {
                out.write(body);
                out.flush();
            }
        } catch (IOException gone) {
            cut.countDown();
        } catch (InterruptedException stopped) {
            Thread.currentThread().interrupt();
        }
    }

    private String url(String path) {
        return TestSupport.url(origin, path);
    }

    private static ScriptedProxy script(String source) throws Exception {
        return ScriptedProxy.builder(source, "large.star").maxBodySize(LIMIT).build();
    }

    private HttpProxyServer start(HttpProxyServerBootstrap bootstrap) {
        HttpProxyServer proxy = bootstrap.start();
        closeables.add(proxy::abort);
        return proxy;
    }

    private HttpProxyServer start(String source) throws Exception {
        return start(TestBootstrap.bootstrap().withPort(0).withFiltersSource(script(source)));
    }

    private RawHttp client(HttpProxyServer proxy) throws IOException {
        RawHttp client = new RawHttp(proxy.getListenAddress());
        closeables.add(client);
        return client;
    }

    private void assertRefused(int status, String body, String hook) {
        assertEquals(502, status, body);
        assertEquals("Bad Gateway", body);
        assertNull(hook, "on_response ran");
        TestSupport.eventually("a line in the log", () -> !logged.isEmpty());
        assertEquals(1, logged.size());
        assertEquals(Level.WARNING, logged.getFirst().getLevel());
        assertTrue(logged.getFirst().getMessage().contains(TOO_LARGE), logged.getFirst().getMessage());
    }

    @ParameterizedTest
    @ValueSource(strings = {"/json/length/1001", "/json/chunked/1001", "/json/length/5000000", "/json/endless/500"})
    void aBodyTheScriptAskedForIsRefusedWhenItIsTooLarge(String path) throws Exception {
        RawHttp client = client(start(MASK));
        RawHttp.Response r = client.send("GET", url(path));
        assertRefused(r.status(), r.body(), r.header("x-hook"));
        if (path.contains("endless")) assertTrue(cut.await(20, TimeUnit.SECONDS), "the server was not cut off");
        assertEquals(List.of("GET " + path), requests, "asked once");
        // The client's connection goes on.
        r = client.send("GET", url("/json/length/1000"));
        assertEquals(200, r.status());
        assertTrue(r.body().startsWith("{\"card\": \"[card]\"}"), r.body());
        assertEquals("False", r.header("x-hook"));
        assertEquals(1, logged.size());
    }

    @Test
    void theGuidesExample() throws Exception {
        RawHttp client = client(start(ScriptedReadmeTest.inDocs("""
                def on_request(req, ctx):
                    req.headers.remove("Range")  # whole answers only: a part could begin within a number

                def buffer_response(req, res, ctx):
                    return "json" in res.headers.get("Content-Type", "")

                def on_response(req, res, ctx):
                    if buffer_response(req, res, ctx):  # the same question: the body is here if it was asked for
                        res.text = re.sub(r"\\b[0-9]{13,16}\\b", "[card]", res.text)
                """)));
        assertTrue(client.send("GET", url("/json/chunked/1000")).body().startsWith("{\"card\": \"[card]\"}"));
        assertEquals(502, client.send("GET", url("/json/chunked/1001")).status());
        assertEquals(1001, client.send("GET", url("/text/length/1001")).body().length());
        // (The server answers 206 to a request for a part.)
        assertEquals(200, client.send("GET", url("/json/length/500"), "Range: bytes=15-").status());
    }

    /** Nothing of the body has to come for a response that says how long it is. */
    @Test
    void aContentLengthOverTheLimitIsRefusedAtOnce() throws Exception {
        CountDownLatch closed = new CountDownLatch(1);
        TestSupport.RawServer server = TestSupport.rawServer(s -> {
            TestSupport.readUntil(s.getInputStream(), "\r\n\r\n");
            TestSupport.write(s.getOutputStream(),
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 1001\r\n\r\n");
            if (s.getInputStream().read() < 0) closed.countDown();
        });
        closeables.add(server);
        RawHttp.Response r = client(start(MASK)).send("GET", "http://127.0.0.1:" + server.port() + "/");
        assertRefused(r.status(), r.body(), r.header("x-hook"));
        assertTrue(closed.await(20, TimeUnit.SECONDS), "the server's connection stayed open");
    }

    @Test
    void aBodyThatEndsWithTheConnection() throws Exception {
        TestSupport.RawServer server = TestSupport.rawServer(s -> {
            TestSupport.readUntil(s.getInputStream(), "\r\n\r\n");
            TestSupport.write(s.getOutputStream(), "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n");
            s.getOutputStream().write(body(1001));
        });
        closeables.add(server);
        RawHttp.Response r = client(start(MASK)).send("GET", "http://127.0.0.1:" + server.port() + "/");
        assertRefused(r.status(), r.body(), r.header("x-hook"));
    }

    @Test
    void onFailureAnswersAndTheContextSaysWhy() throws Exception {
        RawHttp client = client(start(MASK + """

                def on_failure(req, failure, ctx):
                    return response(502, "|".join([failure.kind, failure.message, ctx.response_code_details]
                                                  + ctx.response_flags))
                """));
        for (String how : List.of("length", "chunked")) {
            RawHttp.Response r = client.send("GET", url("/json/" + how + "/1001"));
            assertEquals(502, r.status());
            assertEquals("bad_server_response|" + TOO_LARGE + "|proxy_failure:response_too_large|UPE", r.body());
            assertNull(r.header("x-hook"));
        }
    }

    @Test
    void notTriedAgain() throws Exception {
        RetryPolicy retry = RetryPolicy.builder().retryOn(RetryPolicy.RetryOn.FIVE_XX, RetryPolicy.RetryOn.RESET).numRetries(3).build();
        RawHttp client = client(start(TestBootstrap.bootstrap().withPort(0).withRetryPolicy(retry)
                .withFiltersSource(script(MASK))));
        assertEquals(502, client.send("GET", url("/json/chunked/1001")).status());
        assertEquals(502, client.send("GET", url("/json/length/1001")).status());
        assertEquals(2, requests.size(), requests.toString());
    }

    @Test
    void partOfABodyAndHead() throws Exception {
        RawHttp client = client(start(MASK));
        assertEquals(502, client.send("GET", url("/json/length/1001"), "Range: bytes=0-1000").status());
        assertEquals(206, client.send("GET", url("/json/length/1000"), "Range: bytes=0-999").status());
        TestSupport.write(client.socket.getOutputStream(),
                "HEAD " + url("/json/length/5000") + " HTTP/1.1\r\nHost: x\r\n\r\n");
        String head = TestSupport.readUntil(client.socket.getInputStream(), "\r\n\r\n");
        assertTrue(head.startsWith("HTTP/1.1 200") && head.toLowerCase().contains("content-length: 5000"), head);
    }

    @Test
    void ifFitsLetsALargeBodyPassUnseen() throws Exception {
        RawHttp client = client(start(MASK.replace("return \"json\" in res.headers.get(\"content-type\", \"\")",
                "return \"if_fits\"")));
        assertPasses(client, "/json/length/1001", Level.INFO);
        assertPasses(client, "/json/chunked/20000", Level.INFO);
        RawHttp.Response r = client.send("GET", url("/json/chunked/1000"));
        assertEquals("False", r.header("x-hook"));
        assertTrue(r.body().startsWith("{\"card\": \"[card]\"}"), r.body());
        assertTrue(logged.isEmpty(), "larger bodies only are logged");
    }

    /** Passes whole to the client, unseen by the script, with one line in the log. */
    private void assertPasses(RawHttp client, String path, Level level) throws IOException {
        logged.clear();
        RawHttp.Response r = client.send("GET", url(path));
        assertEquals(200, r.status());
        assertEquals("True", r.header("x-hook"));
        assertEquals(new String(body(Integer.parseInt(path.substring(path.lastIndexOf('/') + 1))), StandardCharsets.US_ASCII),
                r.body());
        assertEquals(1, logged.size(), path);
        assertEquals(level, logged.getFirst().getLevel());
        String line = logged.getFirst().getMessage();
        assertTrue(line.contains("large.star") && line.contains(path) && line.contains("larger than " + LIMIT + " bytes"), line);
        assertEquals(level == Level.WARNING, line.contains("define buffer_response"), line);
        logged.clear();
    }

    @Test
    void anyOtherTrueValueAsksForAllOfTheBody() throws Exception {
        for (String value : List.of("1", "\"yes\"", "[res]", "\"IF_FITS\"")) {
            RawHttp client = client(start("def buffer_response(req, res, ctx):\n    return " + value
                    + "\ndef on_response(req, res, ctx):\n    return None\n"));
            assertEquals(502, client.send("GET", url("/json/length/1001")).status(), value);
        }
    }

    /** The refusal is no failure of the server's: an old answer from the cache does not take its place. */
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void theCacheDoesNotAnswerForIt(boolean cacheFirst) throws Exception {
        List<Integer> sizes = new CopyOnWriteArrayList<>(List.of(500, 5000, 5000));
        TestSupport.RawServer server = TestSupport.rawServer(s -> {
            while (!TestSupport.readUntil(s.getInputStream(), "\r\n\r\n").isEmpty()) {
                byte[] body = body(sizes.removeFirst());
                boolean length = sizes.size() % 2 == 0;
                TestSupport.write(s.getOutputStream(), "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                        + "Cache-Control: max-age=0\r\n" + (length ? "Content-Length: " + body.length : "Connection: close")
                        + "\r\n\r\n");
                s.getOutputStream().write(body);
                if (!length) return;
            }
        });
        closeables.add(server);
        ScriptedProxy script = script(MASK + """

                def on_failure(req, failure, ctx):
                    return response(502, "asked " + failure.kind) if failure.kind == "bad_server_response" else None
                """);
        // (An entry may be as large as the script's limit: a larger one would be held for the cache, and seen.)
        HttpCache cache = HttpCache.builder().maxEntrySize(LIMIT).build();
        RawHttp client = client(start(TestBootstrap.bootstrap().withPort(0).withFiltersSource(cacheFirst
                ? HttpFiltersChain.of(cache, script) : HttpFiltersChain.of(script, cache))));
        String target = "http://127.0.0.1:" + server.port() + "/";
        assertEquals(200, client.send("GET", target).status());
        for (int i = 0; i < 2; i++) {
            RawHttp.Response r = client.send("GET", target);
            assertEquals(502, r.status(), r.headers().toString());
            assertEquals("asked bad_server_response", r.body());
        }
        assertEquals(List.of(), sizes);
        // A server that is gone is covered for as before.
        server.close();
        RawHttp.Response r = client.send("GET", target);
        assertEquals(200, r.status(), r.body());
        assertTrue(r.header("cache-status").contains("server-unreachable"), r.header("cache-status"));
    }

    /** What was chosen for a response is for that call alone, and an interrupted hook has chosen nothing. */
    @Test
    void eachCallOfTheHookCounts() throws Exception {
        ScriptedProxy script = script("""
                def buffer_response(req, res, ctx):
                    ctx.vars["n"] = ctx.vars.get("n", 0) + 1
                    choice = req.path.split("/")[-1].split(",")[ctx.vars["n"] - 1]
                    return {"yes": True, "fits": "if_fits", "no": False}[choice]

                def on_response(req, res, ctx):
                    res.headers["x-hook"] = str(not res.has_body)
                """);
        TestSupport.RawServer server = TestSupport.rawServer(s -> {
            TestSupport.readUntil(s.getInputStream(), "\r\n\r\n");
            TestSupport.write(s.getOutputStream(), "HTTP/1.1 200 OK\r\nContent-Length: 1001\r\nConnection: close\r\n\r\n");
            s.getOutputStream().write(body(1001));
        });
        closeables.add(server);
        HttpFiltersSource twice = (request, flow) -> {
            HttpFilters f = script.filterRequest(request, flow);
            return new HttpFilters() {
                @Override
                public HttpResponse clientToProxyRequest(HttpObject o) {
                    return f.clientToProxyRequest(o);
                }

                @Override
                public int responseBufferSizeInBytes(HttpResponse response) {
                    f.responseBufferSizeInBytes(response);
                    return Math.max(1, f.responseBufferSizeInBytes(response));
                }

                @Override
                public boolean refusesResponseOverBuffer(HttpResponse response) {
                    return f.refusesResponseOverBuffer(response);
                }

                @Override
                public HttpObject serverToProxyResponse(HttpObject o) {
                    return f.serverToProxyResponse(o);
                }
            };
        };
        HttpProxyServer proxy = start(TestBootstrap.bootstrap().withPort(0).withFiltersSource(twice));
        String base = "http://127.0.0.1:" + server.port() + "/";
        assertEquals("True", client(proxy).send("GET", base + "yes,fits").header("x-hook"));
        assertEquals("True", client(proxy).send("GET", base + "yes,no").header("x-hook"));
        assertEquals("True", client(proxy).send("GET", base + "fails,fits").header("x-hook"));
        assertEquals(502, client(proxy).send("GET", base + "fits,yes").status());
        assertEquals(500, client(proxy).send("GET", base + "yes,fails").status());
    }

    @Test
    void anInterruptedHookLetsNothingPass() throws Exception {
        HttpFiltersSource interrupts = (request, flow) -> new HttpFilters() {
            @Override
            public int responseBufferSizeInBytes(HttpResponse response) {
                Thread.currentThread().interrupt();
                return 0;
            }

            @Override
            public HttpObject serverToProxyResponse(HttpObject o) {
                Thread.interrupted(); // so that the answer can be written
                return o;
            }
        };
        RawHttp client = client(start(TestBootstrap.bootstrap().withPort(0)
                .withFiltersSource(HttpFiltersChain.of(interrupts, script(MASK)))));
        RawHttp.Response r = client.send("GET", url("/json/length/500"));
        assertEquals(500, r.status(), r.body());
        assertEquals("Proxy script error\n", r.body());
    }

    /** What fails before it could say that it needs the body has not said that it may pass, either. */
    @ParameterizedTest
    @ValueSource(strings = {"res.headers['x-absent'].lower()", "fail('no')", "undecided()", "spin()", "spin()  # until its time is up"})
    void aBufferResponseThatFailsLetsNothingPass(String fails) throws Exception {
        ScriptedProxy script = ScriptedProxy.builder("""
                def undecided():
                    return {}["mask"]

                def spin():
                    for n in range(1 << 30):
                        pass

                def buffer_response(req, res, ctx):
                    if req.path.startswith("/json/length/500"):
                        return %s
                    return True

                def on_response(req, res, ctx):
                    res.headers["x-hook"] = "ran"
                    if res.has_body:
                        res.text = res.text.replace("4111111111111111", "[card]")
                """.formatted(fails), "large.star").maxBodySize(LIMIT)
                .limits(fails.contains("#") ? new StarlarkScript.Limits(Long.MAX_VALUE, Duration.ofMillis(300))
                        : new StarlarkScript.Limits(100_000, Duration.ofSeconds(30))).build();
        HttpProxyServerBootstrap b = TestBootstrap.bootstrap().withPort(0).withHttp2Cleartext(true);
        HttpProxyServer proxy = start(b.withFiltersSource(script));
        RawHttp client = client(proxy);
        for (String size : List.of("500", "5000")) {
            RawHttp.Response r = client.send("GET", url("/json/length/" + size));
            assertEquals(500, r.status(), r.body());
            assertEquals("Proxy script error\n", r.body());
            assertNull(r.header("x-hook"), "on_response ran");
        }
        assertTrue(client.send("GET", url("/json/length/900")).body().startsWith("{\"card\": \"[card]\"}"), "the next is masked");
        try (RawH2 h2 = new RawH2(proxy.getListenAddress(), "127.0.0.1:" + origin.getAddress().getPort())) {
            h2.request(1, "GET", "/json/length/500", null);
            RawH2.Response r = h2.response(1);
            assertEquals("500", r.header(":status"));
            assertEquals("Proxy script error\n", r.body());
        }
    }

    @Test
    void textThatIsReadByDefaultPassesWithALineInTheLog() throws Exception {
        RawHttp client = client(start("""
                def on_response(req, res, ctx):
                    res.headers["x-hook"] = str(not res.has_body)
                """));
        // (No one chose that, so it is a warning, which says how to choose.)
        assertPasses(client, "/text/length/1001", Level.WARNING);
        assertPasses(client, "/text/chunked/20000", Level.WARNING);
        // Not held, so not too large: events, and what the hook says no to.
        assertEquals("True", client.send("GET", url("/events/length/5000")).header("x-hook"));
        client = client(start(MASK));
        assertEquals("True", client.send("GET", url("/text/length/5000")).header("x-hook"));
        assertTrue(logged.isEmpty(), logged.toString());
    }

    @Test
    void theLogLineLeavesTheQueryOut() throws Exception {
        RawHttp client = client(start("def on_response(req, res, ctx):\n    return None\n"));
        assertEquals(200, client.send("GET", url("/text/length/1001?token=secret")).status());
        assertEquals(1, logged.size());
        assertFalse(logged.getFirst().getMessage().contains("secret"), logged.getFirst().getMessage());
    }

    @Test
    void aBodyThatUnpacksToTooMuchIsNotPassedOn() throws Exception {
        ScriptedProxy script = ScriptedProxy.builder(MASK, "large.star").build();
        RawHttp client = client(start(TestBootstrap.bootstrap().withPort(0).withFiltersSource(script)));
        assertEquals(500, client.send("GET", url("/gzip/length/" + (65 << 20))).status(), "over 64 MiB unpacked");
    }

    @Test
    void theDefaultLimitIsTenMebibytes() throws Exception {
        ScriptedProxy script = ScriptedProxy.builder(MASK, "large.star").build();
        RawHttp client = client(start(TestBootstrap.bootstrap().withPort(0).withFiltersSource(script)));
        RawHttp.Response r = client.send("GET", url("/json/chunked/" + (12 << 20)));
        assertEquals(502, r.status());
        assertTrue(logged.getFirst().getMessage().contains("the 10485760 bytes"), logged.getFirst().getMessage());
        r = client.send("GET", url("/json/chunked/" + (10 << 20)));
        assertEquals(200, r.status());
        assertTrue(r.body().startsWith("{\"card\": \"[card]\"}"));
    }

    @Test
    void amongOtherFilters() throws Exception {
        HttpFiltersSource other = (request, flow) -> new HttpFilters() {
            @Override
            public int responseBufferSizeInBytes(HttpResponse response) {
                return 2000;
            }
        };
        RawHttp client = client(start(TestBootstrap.bootstrap().withPort(0)
                .withFiltersSource(HttpFiltersChain.of(other, script(MASK)))));
        RawHttp.Response r = client.send("GET", url("/json/chunked/1500"));
        assertEquals(200, r.status(), "held for the other filter, so the script sees it as well");
        assertTrue(r.body().startsWith("{\"card\": \"[card]\"}"), r.body());
        assertEquals(502, client.send("GET", url("/json/chunked/2001")).status());
        assertEquals(502, client.send("GET", url("/json/length/2001")).status());
        assertEquals("True", client.send("GET", url("/text/length/2001")).header("x-hook"), "the script did not ask for it");
    }

    @Test
    void throughAChainedProxy() throws Exception {
        HttpProxyServer office = start(TestBootstrap.bootstrap().withPort(0));
        RawHttp client = client(start(TestBootstrap.bootstrap().withPort(0).withFiltersSource(script(MASK))
                .withChainProxyManager(script("def upstream(req, ctx):\n    return \"http://127.0.0.1:"
                        + office.getListenAddress().getPort() + "\"\n"))));
        for (String how : List.of("length", "chunked")) {
            logged.clear();
            RawHttp.Response r = client.send("GET", url("/json/" + how + "/5000"));
            assertRefused(r.status(), r.body(), r.header("x-hook"));
        }
    }

    @Test
    void toAnHttp2Client() throws Exception {
        HttpProxyServer proxy = start(TestBootstrap.bootstrap().withPort(0).withHttp2Cleartext(true).withFiltersSource(script(MASK)));
        try (RawH2 h2 = new RawH2(proxy.getListenAddress(), "127.0.0.1:" + origin.getAddress().getPort())) {
            int stream = 1;
            for (String how : List.of("length", "chunked")) {
                logged.clear();
                h2.request(stream, "GET", "/json/" + how + "/5000", null);
                RawH2.Response r = h2.response(stream);
                assertRefused(Integer.parseInt(r.header(":status")), r.body(), r.header("x-hook"));
                stream += 2;
            }
            h2.request(stream, "GET", "/json/chunked/1000", null);
            assertTrue(h2.response(stream).body().startsWith("{\"card\": \"[card]\"}"));
        }
    }

    @Test
    void toAnHttp3Client() throws Exception {
        SelfSignedSslContextSource tls = new SelfSignedSslContextSource();
        HttpProxyServer proxy = start(TestBootstrap.bootstrap().withPort(0).withSslContextSource(tls).withHttp3(true)
                .withReverseProxy("http://127.0.0.1:" + origin.getAddress().getPort()).withFiltersSource(script(MASK)));
        InetSocketAddress address = new InetSocketAddress(TestSupport.LOOPBACK, proxy.getListenAddress().getPort());
        try (H3TestClient h3 = H3TestClient.connect(address, "localhost", tls.getCertificate())) {
            for (String how : List.of("length", "chunked")) {
                logged.clear();
                H3TestClient.Response r = h3.get("/json/" + how + "/5000");
                assertRefused(r.status(), r.text(), r.header("x-hook"));
            }
            assertTrue(h3.get("/json/chunked/1000").text().startsWith("{\"card\": \"[card]\"}"));
        }
    }

    /** The key and certificate of {@code localhost}, for TLS and for QUIC. */
    private static SslContextSource localhost() throws Exception {
        KeyPair keys = KeyPairGenerator.getInstance("EC").generateKeyPair();
        KeyMaterial material = new KeyMaterial(List.of(originCa.issue(keys.getPublic(), List.of("localhost"))), keys.getPrivate());
        SSLContext context = originCa.serverContext("localhost");
        return new SslContextSource() {
            @Override
            public SSLContext getSslContext() {
                return context;
            }

            @Override
            public KeyMaterial getKeyMaterial(String serverName) {
                return material;
            }
        };
    }

    /** A script's answer in place of a response that does not end, or for a hook that failed, is not held up by it. */
    @ParameterizedTest
    @CsvSource({"1, 0", "1, 1", "1, 2", "2, 0", "2, 1", "2, 2", "3, 0", "3, 1", "3, 2"})
    void anEndlessResponseIsCutOffWhenItIsReplaced(int version, int hook) throws Exception {
        String[] scripts = {"def buffer_response(req, res, ctx):\n    fail('no')\ndef on_response(req, res, ctx):\n    return None\n",
                "def on_response(req, res, ctx):\n    if req.method != 'CONNECT':\n        fail('no')\n",
                "def on_response(req, res, ctx):\n    if req.method != 'CONNECT':\n"
                        + "        return response(500, 'Proxy script error\\n')\n"};
        try (Session session = new Session(version, script(scripts[hook]))) {
            session.client.setSoTimeout(15_000);
            RawHttp.Response r = session.get("/events/drip/40");
            assertEquals(500, r.status(), r.body());
            assertEquals("Proxy script error\n", r.body());
            assertTrue(cut.await(15, TimeUnit.SECONDS), "the server was not cut off");
        }
    }

    /** An upload that the script should have seen, and could not, does not go on. */
    @ParameterizedTest
    @ValueSource(strings = {"fail('no')", "req.headers['x-absent'].lower()", "spin()", "spin()  # until its time is up"})
    void aBufferRequestThatFailsSendsNothing(String fails) throws Exception {
        ScriptedProxy script = ScriptedProxy.builder("""
                def spin():
                    for n in range(1 << 30):
                        pass

                def buffer_request(req, ctx):
                    if req.path.startswith("/json/length/500"):
                        return %s
                    return True

                def on_request(req, ctx):
                    if req.has_body and "secret" in req.text:
                        return response(403, "no")
                    return None
                """.formatted(fails), "large.star").limits(fails.contains("#")
                        ? new StarlarkScript.Limits(Long.MAX_VALUE, Duration.ofMillis(300))
                        : new StarlarkScript.Limits(100_000, Duration.ofSeconds(30))).build();
        HttpProxyServer proxy = start(TestBootstrap.bootstrap().withPort(0).withHttp2Cleartext(true).withFiltersSource(script));
        for (String body : List.of("Content-Length: 6\r\n\r\nsecret", "Transfer-Encoding: chunked\r\n\r\n6\r\nsecret\r\n0\r\n\r\n",
                "Content-Length: 1000000\r\n\r\nsecret")) {
            RawHttp client = client(proxy);
            TestSupport.write(client.socket.getOutputStream(), "POST " + url("/json/length/500") + " HTTP/1.1\r\nHost: x\r\n" + body);
            RawHttp.Response r = RawHttp.read(client.socket.getInputStream(), false);
            assertEquals(500, r.status(), r.body());
            assertEquals("Proxy script error\n", r.body());
        }
        try (RawH2 h2 = new RawH2(proxy.getListenAddress(), "127.0.0.1:" + origin.getAddress().getPort())) {
            h2.request(1, "POST", "/json/length/500", "secret");
            assertEquals("500", h2.response(1).header(":status"));
            h2.request(3, "POST", "/json/length/400", "secret");
            assertEquals("403", h2.response(3).header(":status"));
        }
        assertEquals(List.of(), requests);
    }

    @Test
    void anInterruptedBufferRequestSendsNothing() throws Exception {
        HttpFiltersSource interrupts = (request, flow) -> new HttpFilters() {
            @Override
            public int requestBufferSizeInBytes(org.microproxy.http.HttpRequest r) {
                Thread.currentThread().interrupt();
                return 0;
            }

            @Override
            public HttpResponse clientToProxyRequest(HttpObject o) {
                Thread.interrupted(); // so that the answer can be written
                return null;
            }
        };
        RawHttp client = client(start(TestBootstrap.bootstrap().withPort(0).withFiltersSource(HttpFiltersChain.of(interrupts,
                script("def buffer_request(req, ctx):\n    return True\ndef on_request(req, ctx):\n    return None\n")))));
        assertEquals(500, client.send("GET", url("/json/length/500")).status());
        assertEquals(List.of(), requests);
    }

    /** A session that the proxy opened, with {@code localhost}, which speaks HTTP/1.1, HTTP/2 or HTTP/3 to the proxy. */
    private final class Session implements AutoCloseable {
        final List<String> versions = new CopyOnWriteArrayList<>();
        final String target;
        final SSLSocket client;

        Session(int version, ScriptedProxy script) throws Exception {
            // The server is a reverse proxy in front of the origin.
            HttpProxyServer server = start(TestBootstrap.bootstrap().withPort(0).withSslContextSource(localhost())
                    .withHttp2(version == 2).withHttp3(version == 3)
                    .withReverseProxy("http://127.0.0.1:" + origin.getAddress().getPort()));
            HttpFiltersSource spy = (request, flow) -> new HttpFilters() {
                @Override
                public int responseBufferSizeInBytes(HttpResponse response) {
                    versions.add(response.protocolVersion().text());
                    return 0;
                }
            };
            HttpProxyServer proxy = start(TestBootstrap.bootstrap().withPort(0)
                    .withManInTheMiddle(new CertificateAuthorityMitmManager(proxyCa, originCa.clientContext()))
                    .withHttp2Upstream(version == 2).withHttp3Upstream(version == 3).withHttp3UpstreamHosts("localhost")
                    .withFiltersSource(HttpFiltersChain.of(spy, script)));
            target = "localhost:" + server.getListenAddress().getPort();
            client = TlsHellos.throughConnect(proxy, target, "localhost", proxyCa.clientContext());
        }

        RawHttp.Response get(String path) throws IOException {
            TestSupport.write(client.getOutputStream(), "GET " + path + " HTTP/1.1\r\nHost: " + target + "\r\n\r\n");
            return RawHttp.read(client.getInputStream(), false);
        }

        @Override
        public void close() throws IOException {
            client.close();
        }
    }

    /** Inside an intercepted session, from a server that speaks HTTP/1.1, HTTP/2 or HTTP/3. */
    @ParameterizedTest
    @ValueSource(ints = {1, 2, 3})
    void insideAnInterceptedSession(int version) throws Exception {
        try (Session session = new Session(version, script(MASK))) {
            for (String how : List.of("length", "chunked", "endless")) {
                logged.clear();
                RawHttp.Response r = session.get("/json/" + how + "/5000");
                assertRefused(r.status(), r.body(), r.header("x-hook"));
            }
            assertTrue(cut.await(20, TimeUnit.SECONDS), "the server was not cut off");
            RawHttp.Response r = session.get("/json/chunked/1000");
            assertTrue(r.body().startsWith("{\"card\": \"[card]\"}"), r.body());
            assertTrue(!session.versions.isEmpty() && session.versions.stream().allMatch(v -> v.startsWith("HTTP/" + version)),
                    session.versions.toString());
        }
    }
}

package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.sun.net.httpserver.HttpServer;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.function.Consumer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.microproxy.extras.ActivityLogger;
import org.microproxy.extras.HttpLogger;
import org.microproxy.extras.LogFormat;

/** Tokens travel in URLs: logs name the parameters of a query and not their values, unless asked to by name. */
class QueryValuesTest {

    private static final String PATH = "/reset?token=t0ken&page=t0ken";

    @TempDir
    Path dir;

    private final List<String> lines = new CopyOnWriteArrayList<>();
    private final List<HttpProxyServer> servers = new ArrayList<>();
    private HttpServer origin;

    @BeforeEach
    void start() {
        origin = TestSupport.origin(exchange -> {
            exchange.getResponseHeaders().set("Location", "/next?token=t0ken#id=t0ken");
            exchange.getResponseHeaders().set("Link", "</next?token=t0ken>; rel=next");
            exchange.getResponseHeaders().set("Refresh", "5; url=/next?token=t0ken");
            exchange.sendResponseHeaders(302, -1);
            exchange.close();
        });
    }

    @AfterEach
    void stop() {
        servers.forEach(HttpProxyServer::abort);
        origin.stop(0);
    }

    private HttpProxyServer start(Consumer<HttpProxyServerBootstrap> options) {
        HttpProxyServerBootstrap b = TestBootstrap.bootstrap().withPort(0);
        options.accept(b);
        servers.add(b.start());
        return servers.getLast();
    }

    private void get(HttpProxyServer proxy) throws IOException {
        String answer = TestSupport.rawExchange(proxy.getListenAddress(), "GET " + TestSupport.url(origin, PATH) + " HTTP/1.1\r\nHost: x\r\n"
                + "Referer: http://a.test/from?sid=t0ken\r\nX-Envoy-Original-Path: /was?key=t0ken\r\nUser-Agent: agent/1\r\n"
                + "Connection: close\r\n\r\n");
        assertTrue(answer.startsWith("HTTP/1.1 302"), answer);
    }

    @ParameterizedTest
    @EnumSource(LogFormat.class)
    void noPresetShowsAValue(LogFormat preset) throws Exception {
        get(start(b -> b.plusActivityTracker(ActivityLogger.builder().format(preset).sink(lines::add).build())));
        TestSupport.eventually("a line", () -> !lines.isEmpty());
        assertFalse(lines.toString().contains("t0ken"), lines.toString());
    }

    @ParameterizedTest
    @ValueSource(strings = {"%REQ(:PATH)%", "%REQ(X-NONE?:PATH)%", "%REQ(:PATH):200%", "%MP_URL%", "%REQ(REFERER)%", "%RESP(LOCATION)%",
        "%REQ(X-ENVOY-ORIGINAL-PATH?:PATH)%", "%PATH()%", "%PATH(WQ:PATH)%"})
    void neitherDoesAFormatOfYourOwnUnlessItIsAskedTo(String operator) throws Exception {
        HttpProxyServer proxy = start(b -> b
                .plusActivityTracker(ActivityLogger.builder().format(LogFormat.parse(operator + " end")).sink(lines::add).build())
                .plusActivityTracker(ActivityLogger.builder().format(LogFormat.envoyJson(java.util.Map.of("u", operator))).sink(lines::add).build())
                .plusActivityTracker(ActivityLogger.builder().format(LogFormat.parse("shown " + operator)).showQueryValues(true)
                        .sink(lines::add).build()));
        get(proxy);
        TestSupport.eventually("three lines", () -> lines.size() == 3);
        for (String line : lines) {
            assertEquals(line.startsWith("shown "), line.contains("t0ken"), line);
            assertTrue(line.contains("=") && line.contains("?"), "the names are there: " + line);
        }
    }

    @Test
    void theMessageLoggerHidesThemInTheUrlAndInHeadersThatHoldOne() throws Exception {
        get(start(b -> b.withFiltersSource(HttpLogger.builder().level(HttpLogger.Level.HEADERS).sink(lines::add).build())));
        TestSupport.eventually("both messages", () -> lines.size() >= 2);
        String log = String.join("\n", lines);
        assertFalse(log.contains("t0ken"), log);
        assertTrue(log.contains("/reset?token=" + HttpLogger.REDACTED + "&page=" + HttpLogger.REDACTED), log);
        assertTrue(log.contains("agent/1"), log);
    }

    @Test
    void whenValuesAreShownTheRedactionListStillHolds() throws Exception {
        get(start(b -> b.withFiltersSource(HttpLogger.builder().level(HttpLogger.Level.BASIC).showQueryValues(true)
                .redactQueryParams("token").sink(lines::add).build())));
        TestSupport.eventually("both messages", () -> lines.size() >= 2);
        assertTrue(lines.getFirst().contains("/reset?token=" + HttpLogger.REDACTED + "&page=t0ken"), lines.toString());
    }

    /** The flag holds for the loggers of a properties file too, and the property for those of flags. */
    @Test
    void oneOptionShowsThemInEveryLog() throws Exception {
        Path plain = Files.writeString(dir.resolve("plain"), "port=0\naccess_log=" + dir.resolve("a") + "\naccess_log_format=%REQ(:PATH)%\n");
        Path show = Files.writeString(dir.resolve("show"), "port=0\nlog_query_values=true\n");
        assertEquals("/reset?token=██&page=██", logged(dir.resolve("a"), "--config", plain.toString()));
        Files.delete(dir.resolve("a"));
        assertEquals(PATH, logged(dir.resolve("a"), "--config", plain.toString(), "--log-query-values"));
        String[] flags = {"--port", "0", "--access-log", dir.resolve("b").toString(), "--access-log-format", "%REQ(:PATH)%"};
        assertEquals("/reset?token=██&page=██", logged(dir.resolve("b"), flags));
        Files.delete(dir.resolve("b"));
        assertEquals(PATH, logged(dir.resolve("b"), java.util.stream.Stream.concat(java.util.stream.Stream.of("--config", show.toString()),
                java.util.stream.Stream.of(flags)).toArray(String[]::new)));
    }

    private String logged(Path file, String... args) throws Exception {
        HttpProxyServer proxy = Launcher.start(TestBootstrap.permissive(args), new PrintStream(new ByteArrayOutputStream()));
        servers.add(proxy);
        get(proxy);
        TestSupport.eventually("a line", () -> {
            try {
                return Files.exists(file) && Files.readString(file).endsWith("\n");
            } catch (IOException e) {
                return false;
            }
        });
        String line = Files.readString(file).strip();
        proxy.abort();
        return line;
    }

    /** What may be a value itself is not taken for a name, and what a client writes there has bounds. */
    @Test
    void whatLooksLikeANameAndIsNotOneIsHiddenToo() {
        String x = HttpLogger.REDACTED;
        assertEquals("/a", HttpLogger.hideQueryValues("/a"));
        assertEquals("/a?", HttpLogger.hideQueryValues("/a?"));
        assertEquals("/a?q=" + x + "&page[size]=" + x, HttpLogger.hideQueryValues("/a?q=secret&page[size]=10"));
        for (String value : List.of("dG9rZW4", "dG9rZW4=", "dG9rZW4==", "a b=1", "%74oken=1", "a\u001b[0m=1", "a\r\nb=1", "x".repeat(33) + "=1", "=1")) {
            assertEquals("/a?" + x, HttpLogger.hideQueryValues("/a?" + value), value);
        }
        assertEquals("/a?q=" + x + "&&" + x, HttpLogger.hideQueryValues("/a?q=1&&b"));
        assertEquals("/a?q=" + x, HttpLogger.hideQueryValues("/a?q=1#access_token=t0ken"));
        assertEquals("/a?q=" + x, HttpLogger.hideQueryValues("/a?q=1?token=t0ken"));
        // Implicit grants put tokens into the fragment, and passwords are before an @.
        assertEquals("https://app.test/cb", HttpLogger.hideQueryValues("https://app.test/cb#access_token=t0ken"));
        assertEquals("/cb", HttpLogger.hideQueryValues("/cb#a?b=t0ken"));
        assertEquals("http://h.test/a?q=" + x, HttpLogger.hideQueryValues("http://alice:t0ken@h.test/a?q=c"));
        assertEquals("http://h.test/a@b?q=" + x, HttpLogger.hideQueryValues("http://alice:t0ken@h.test/a@b?q=c"));
        assertEquals("http://h.test:4873/@scope/name", HttpLogger.hideQueryValues("http://h.test:4873/@scope/name"));
        assertEquals("http://[::1]/@a", HttpLogger.hideQueryValues("http://[::1]/@a"));
        // (What may be a password up to the last @, as in the proxy's own lines.)
        assertEquals("http://***", HttpLogger.hideQueryValues("http://a:b/c@d"));
        assertEquals("h.test:443", HttpLogger.hideQueryValues("h.test:443"));
        assertEquals("</a?page=" + x, HttpLogger.hideQueryValues("</a?page=2>; rel=next, </a?token=t0ken>; rel=prev"));
        String many = HttpLogger.hideQueryValues("/a?" + "a=1&".repeat(10_000));
        assertEquals(51, many.split("&").length);
        assertEquals(null, HttpLogger.hideQueryValues(null));
    }

    /** A scheme is what a target starts with, not what stands before the first URL in its query. */
    @Test
    void aUrlInTheQueryIsNotTheScheme() throws Exception {
        HttpProxyServer proxy = start(b -> b.withReverseProxy("http://127.0.0.1:" + origin.getAddress().getPort())
                .plusActivityTracker(ActivityLogger.builder().format(LogFormat.parse("%REQ(:SCHEME)%")).sink(lines::add).build()));
        TestSupport.rawExchange(proxy.getListenAddress(),
                "GET /go?token=t0ken&next=https://x HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n");
        TestSupport.eventually("a line", () -> !lines.isEmpty());
        assertEquals(List.of("http"), lines);
    }

    /** What a list names stays hidden where values are shown, in every operator that has a URL. */
    @Test
    void namedValuesStayHiddenInAFormatThatShowsTheOthers() {
        org.microproxy.extras.AccessLogFormat format = LogFormat.parse("%REQ(:PATH)% %PATH()% %MP_URL% %REQ(REFERER)% %TRAILER(LOCATION)%")
                .withQueryValues(true, java.util.Set.of("token"));
        org.microproxy.http.HttpRequest request = new org.microproxy.http.DefaultHttpRequest(org.microproxy.http.HttpVersion.HTTP_1_1,
                org.microproxy.http.HttpMethod.GET, "http://a.test/x?Token=t0ken&page=2");
        request.headers().set("Referer", "http://a.test/y?token=t0ken&page=3");
        String line = format.format(org.microproxy.FlowRecord.builder(new FlowContext(1, () -> null, () -> null,
                new org.microproxy.ClientDetails()), org.microproxy.FlowRecord.Kind.HTTP1).request(request)
                .trailers(new org.microproxy.http.HttpHeaders().set("Location", "/z?token=t0ken&page=3")).build());
        assertFalse(line.contains("t0ken"), line);
        assertEquals(5, line.split("page=[23]", -1).length - 1, line);
    }

    /** A trailer is as much a field as a header is. */
    @Test
    void aTrailerWithAUrlLosesItsValuesToo() {
        assertEquals("/z?token=██", LogFormat.parse("%TRAILER(LOCATION)%").format(org.microproxy.FlowRecord.builder(
                new FlowContext(1, () -> null, () -> null, new org.microproxy.ClientDetails()), org.microproxy.FlowRecord.Kind.HTTP1)
                .trailers(new org.microproxy.http.HttpHeaders().set("Location", "/z?token=t0ken")).build()));
    }
}

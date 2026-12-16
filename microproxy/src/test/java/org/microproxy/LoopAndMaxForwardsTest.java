package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.microproxy.ChainTestSupport.always;
import static org.microproxy.ChainTestSupport.http;
import static org.microproxy.MetricsAssertions.value;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

/**
 * Loop detection (a request whose {@code Via} already names this proxy is refused with {@code 508},
 * RFC 9110 section 7.6.3) and {@code Max-Forwards} (RFC 9110 section 7.6.2) for {@code TRACE} and
 * {@code OPTIONS}; {@code TRACE} itself is refused unless {@code allow_trace} is on.
 */
@Timeout(value = 120, unit = TimeUnit.SECONDS)
class LoopAndMaxForwardsTest {

    private static final String LOOPS = "http.lp.downstream_rq_loop_detected";
    private static final String TRACE_REFUSED = "http.lp.downstream_rq_trace_refused";
    private static final String MAX_FORWARDS_ANSWERED = "http.lp.downstream_rq_max_forwards_answered";

    private RecordingOrigin origin;
    private final ChainTestSupport.Proxies proxies = new ChainTestSupport.Proxies();

    @BeforeEach
    void start() {
        origin = new RecordingOrigin();
    }

    @AfterEach
    void stop() throws IOException {
        proxies.close();
        origin.close();
    }

    private HttpProxyServer proxy(HttpProxyServerBootstrap bootstrap) {
        return proxies.start(bootstrap.withName("lp").withMetrics(true));
    }

    private String exchange(HttpProxyServer proxy, String request) throws IOException {
        return TestSupport.rawExchange(proxy.getListenAddress(), request.replace("%O%", origin.authority()));
    }

    private static String status(String raw) {
        return raw.substring(9, raw.indexOf("\r\n"));
    }

    private static String body(String raw) {
        return raw.substring(raw.indexOf("\r\n\r\n") + 4);
    }

    private static List<String> headerValues(String raw, String name) {
        List<String> out = new ArrayList<>();
        for (String line : raw.substring(0, raw.indexOf("\r\n\r\n")).split("\r\n")) {
            int colon = line.indexOf(':');
            if (colon > 0 && line.substring(0, colon).equalsIgnoreCase(name)) out.add(line.substring(colon + 1).strip());
        }
        return out;
    }

    private static String get(String via) {
        return "GET http://%O%/x HTTP/1.1\r\nHost: %O%\r\nConnection: close\r\n" + via + "\r\n";
    }

    // ---------------------------------------------------------------------------------------
    // Loops

    @Test
    void aRequestWhoseViaNamesTheProxyIsRefusedWith508() throws Exception {
        HttpProxyServer proxy = proxy(TestBootstrap.bootstrap().withProxyAlias("edge-1"));
        String response = exchange(proxy, get("Via: 1.1 edge-1\r\n"));
        assertEquals("508 Loop Detected", status(response), response);
        assertEquals(List.of(), origin.since(0), "nothing was forwarded");
        assertEquals(1, value(proxy.getStats(), LOOPS));
        // As Via is written: any version, any case, in a list, with a comment.
        for (String via : List.of("Via: 1.1 EDGE-1", "Via: HTTP/1.0 other, 2 edge-1 (a, b)", "Via: 1.1 a\r\nVia: 1.1 edge-1",
                "Via: 1.1\tedge-1")) {
            assertEquals("508 Loop Detected", status(exchange(proxy, get(via + "\r\n"))), via);
        }
        assertEquals(5, value(proxy.getStats(), LOOPS));
        assertEquals(List.of(), origin.since(0));
    }

    @Test
    void otherViaEntriesAndLookAlikesAreForwarded() throws Exception {
        HttpProxyServer proxy = proxy(TestBootstrap.bootstrap().withProxyAlias("edge-1"));
        for (String via : List.of("Via: 1.1 edge-10", "Via: 1.1 edge", "Via: 1.1 other (edge-1)", "Via: 1.1 other, 1.1 \"edge-1\"",
                "Via: 1.1 edge-1.example.net", "Via: edge-1", "Via: 1.1 other (a, 1.1 edge-1)")) {
            String response = exchange(proxy, get(via + "\r\n"));
            assertEquals("200 OK", status(response), via + ": " + response);
        }
        assertEquals(0, value(proxy.getStats(), LOOPS));
        assertEquals(7, origin.since(0).size());
    }

    @Test
    void twoHopsWithTheDefaultPseudonymDoNotRefuseEachOther() throws Exception {
        HttpProxyServer second = proxy(TestBootstrap.bootstrap());
        HttpProxyServer first = proxy(TestBootstrap.bootstrap().withChainProxyManager(always(http(second.getListenAddress()))));
        String response = exchange(first, get(""));
        assertEquals("200 OK", status(response), response);
        List<String> via = origin.since(0).getFirst().header("via");
        assertEquals(2, via.size(), via.toString());
        Pattern pattern = Pattern.compile("1\\.1 (microproxy-[0-9a-f]{8})");
        Matcher a = pattern.matcher(via.get(0));
        Matcher b = pattern.matcher(via.get(1));
        assertTrue(a.matches() && b.matches(), via.toString());
        assertNotEquals(a.group(1), b.group(1), "each instance has a pseudonym of its own");
        assertEquals(0, value(first.getStats(), LOOPS) + value(second.getStats(), LOOPS));
    }

    @Test
    void twoHopsWithTheSameNameRefuseEachOther() throws Exception {
        HttpProxyServer second = proxy(TestBootstrap.bootstrap().withProxyAlias("same"));
        HttpProxyServer first = proxy(TestBootstrap.bootstrap().withProxyAlias("same")
                .withChainProxyManager(always(http(second.getListenAddress()))));
        String response = exchange(first, get(""));
        assertEquals("508 Loop Detected", status(response), response);
        assertEquals(List.of(), origin.since(0));
        assertEquals(1, value(second.getStats(), LOOPS));
    }

    @Test
    void aRealLoopEndsAfterOnePass() throws Exception {
        AtomicReference<InetSocketAddress> otherAddress = new AtomicReference<>();
        HttpProxyServer b = proxy(TestBootstrap.bootstrap().withProxyAlias("hop-b")
                .withChainProxyManager((request, queue, details) -> queue.add(http(otherAddress.get()))));
        HttpProxyServer a = proxy(TestBootstrap.bootstrap().withProxyAlias("hop-a")
                .withChainProxyManager(always(http(b.getListenAddress()))));
        otherAddress.set(a.getListenAddress());
        String response = exchange(a, get(""));
        assertEquals("508 Loop Detected", status(response), response);
        assertEquals(List.of(), origin.since(0));
        assertEquals(1, value(a.getStats(), LOOPS) + value(b.getStats(), LOOPS));
    }

    @Test
    void thePseudonymIsConfigurable() throws Exception {
        assertThrows(IllegalArgumentException.class, () -> TestBootstrap.bootstrap().withProxyAlias("two words"));
        assertThrows(IllegalArgumentException.class, () -> TestBootstrap.bootstrap().withProxyAlias("a,b"));
        assertThrows(IllegalArgumentException.class, () -> TestBootstrap.bootstrap().withProxyAlias(""));
        ByteArrayOutputStream console = new ByteArrayOutputStream();
        HttpProxyServer cli = Launcher.start(TestBootstrap.permissive("--port", "0", "--proxy-alias", "from-cli"),
                new PrintStream(console, true, StandardCharsets.UTF_8));
        try {
            assertEquals("508 Loop Detected", status(exchange(cli, get("Via: 1.1 from-cli\r\n"))));
            assertEquals("200 OK", status(exchange(cli, get("Via: 1.1 not-it\r\n"))));
            assertEquals(List.of("1.1 not-it", "1.1 from-cli"), origin.since(0).getFirst().header("via"));
        } finally {
            cli.abort();
        }
    }

    // ---------------------------------------------------------------------------------------
    // TRACE and Max-Forwards

    private static String request(String method, String target, String headers) {
        return method + " " + target + " HTTP/1.1\r\nHost: %O%\r\nConnection: close\r\n" + headers + "\r\n";
    }

    @Test
    void traceIsRefusedByDefault() throws Exception {
        HttpProxyServer proxy = proxy(TestBootstrap.bootstrap());
        String response = exchange(proxy, request("TRACE", "http://%O%/x", "Cookie: session=secret\r\n"));
        assertEquals("405 Method Not Allowed", status(response), response);
        assertTrue(headerValues(response, "allow").getFirst().contains("GET"), response);
        assertEquals(List.of(), origin.since(0), "TRACE is not forwarded");
        assertEquals(1, value(proxy.getStats(), TRACE_REFUSED));
        // Not even with a Max-Forwards that would have the proxy answer it.
        assertEquals("405 Method Not Allowed", status(exchange(proxy, request("TRACE", "http://%O%/x", "Max-Forwards: 0\r\n"))));
        assertEquals(2, value(proxy.getStats(), TRACE_REFUSED));
    }

    @Test
    void traceCanBeAllowedAndIsForwardedWithMaxForwardsDecremented() throws Exception {
        HttpProxyServer proxy = proxy(TestBootstrap.bootstrap().withAllowTrace(true));
        String response = exchange(proxy, request("TRACE", "http://%O%/x", "Max-Forwards: 5\r\n"));
        assertEquals("200 OK", status(response), response);
        RecordingOrigin.Seen seen = origin.since(0).getFirst();
        assertEquals("TRACE", seen.method());
        assertEquals(List.of("4"), seen.header("max-forwards"));
        // No Max-Forwards: forwarded as it is.
        exchange(proxy, request("TRACE", "http://%O%/y", ""));
        assertEquals(List.of(), origin.since(0).get(1).header("max-forwards"));
        // A value too large for any integer type is decremented too.
        exchange(proxy, request("TRACE", "http://%O%/z", "Max-Forwards: 100000000000000000000\r\n"));
        assertEquals(List.of("99999999999999999999"), origin.since(0).get(2).header("max-forwards"));
    }

    @Test
    void aTraceWithMaxForwardsZeroIsAnsweredByTheProxyWithoutSensitiveFields() throws Exception {
        HttpProxyServer proxy = proxy(TestBootstrap.bootstrap().withAllowTrace(true).withProxyAlias("tracer"));
        String response = exchange(proxy, request("TRACE", "http://%O%/x",
                "Max-Forwards: 0\r\nCookie: session=secret\r\nAuthorization: Bearer t\r\nProxy-Authorization: Basic eDp5\r\nX-A: 1\r\n"));
        assertEquals("200 OK", status(response), response);
        assertEquals(List.of("message/http"), headerValues(response, "content-type"));
        assertEquals(List.of("1.1 tracer"), headerValues(response, "via"));
        String body = body(response);
        assertTrue(body.startsWith("TRACE http://" + origin.authority() + "/x HTTP/1.1\r\n"), body);
        assertTrue(body.contains("X-A: 1\r\n") && body.contains("Max-Forwards: 0\r\n"), body);
        assertTrue(!body.contains("secret") && !body.contains("Bearer") && !body.contains("eDp5"), body);
        assertEquals(List.of(), origin.since(0), "nothing was forwarded");
        assertEquals(1, value(proxy.getStats(), MAX_FORWARDS_ANSWERED));
    }

    @Test
    void anOptionsWithMaxForwardsZeroIsAnsweredByTheProxy() throws Exception {
        HttpProxyServer proxy = proxy(TestBootstrap.bootstrap());
        for (String target : List.of("http://%O%/x", "*")) {
            String response = exchange(proxy, request("OPTIONS", target, "Max-Forwards: 0\r\n"));
            assertEquals("200 OK", status(response), target + ": " + response);
            assertTrue(headerValues(response, "allow").getFirst().contains("OPTIONS"), response);
            assertEquals(List.of("0"), headerValues(response, "content-length"));
        }
        assertEquals(List.of(), origin.since(0));
        assertEquals(2, value(proxy.getStats(), MAX_FORWARDS_ANSWERED));
        // Leading zeros and optional whitespace are still zero.
        assertEquals("200 OK", status(exchange(proxy, request("OPTIONS", "http://%O%/x", "Max-Forwards:  000 \r\n"))));
        assertEquals(List.of(), origin.since(0));
    }

    @Test
    void anOptionsWithMaxForwardsAboveZeroIsForwardedDecremented() throws Exception {
        HttpProxyServer proxy = proxy(TestBootstrap.bootstrap());
        assertEquals("200 OK", status(exchange(proxy, request("OPTIONS", "http://%O%/x", "Max-Forwards: 1\r\n"))));
        assertEquals("200 OK", status(exchange(proxy, request("OPTIONS", "http://%O%/y", ""))));
        List<RecordingOrigin.Seen> seen = origin.since(0);
        assertEquals(List.of("0"), seen.get(0).header("max-forwards"));
        assertEquals(List.of(), seen.get(1).header("max-forwards"));
        assertEquals(0, value(proxy.getStats(), MAX_FORWARDS_ANSWERED));
    }

    @Test
    void otherMethodsIgnoreMaxForwards() throws Exception {
        HttpProxyServer proxy = proxy(TestBootstrap.bootstrap());
        assertEquals("200 OK", status(exchange(proxy, request("GET", "http://%O%/x", "Max-Forwards: 0\r\n"))));
        assertEquals(List.of("0"), origin.since(0).getFirst().header("max-forwards"));
    }

    @Test
    void aMalformedMaxForwardsIsRefused() throws Exception {
        HttpProxyServer proxy = proxy(TestBootstrap.bootstrap());
        for (String headers : List.of("Max-Forwards: abc\r\n", "Max-Forwards: -1\r\n", "Max-Forwards: 1, 2\r\n",
                "Max-Forwards: 1\r\nMax-Forwards: 1\r\n", "Max-Forwards:\r\n", "Max-Forwards: 1.5\r\n", "Max-Forwards: +1\r\n")) {
            assertEquals("400 Bad Request", status(exchange(proxy, request("OPTIONS", "http://%O%/x", headers))), headers);
        }
        assertEquals(List.of(), origin.since(0));
    }

    @Test
    void maxForwardsCountsHopsThroughAChain() throws Exception {
        HttpProxyServer second = proxy(TestBootstrap.bootstrap().withAllowTrace(true).withProxyAlias("second"));
        HttpProxyServer first = proxy(TestBootstrap.bootstrap().withAllowTrace(true).withProxyAlias("first")
                .withChainProxyManager(always(http(second.getListenAddress()))));
        // 1 at the first hop: forwarded as 0; the second hop answers.
        String response = exchange(first, request("TRACE", "http://%O%/x", "Max-Forwards: 1\r\n"));
        assertEquals("200 OK", status(response), response);
        assertTrue(body(response).contains("Max-Forwards: 0\r\n"), response);
        assertEquals(List.of(), origin.since(0), "the origin was never asked");
        assertEquals(0, value(first.getStats(), MAX_FORWARDS_ANSWERED));
        assertEquals(1, value(second.getStats(), MAX_FORWARDS_ANSWERED));
        // 2: it reaches the origin.
        assertEquals("200 OK", status(exchange(first, request("TRACE", "http://%O%/x", "Max-Forwards: 2\r\n"))));
        assertEquals(List.of("0"), origin.since(0).getFirst().header("max-forwards"));
    }

    @Test
    void theCommandLineAllowsTrace() throws Exception {
        ByteArrayOutputStream console = new ByteArrayOutputStream();
        HttpProxyServer cli = Launcher.start(TestBootstrap.permissive("--port", "0", "--allow-trace"),
                new PrintStream(console, true, StandardCharsets.UTF_8));
        try {
            assertEquals("200 OK", status(exchange(cli, request("TRACE", "http://%O%/x", ""))));
            assertEquals("TRACE", origin.since(0).getFirst().method());
        } finally {
            cli.abort();
        }
    }

    // ---------------------------------------------------------------------------------------
    // HTTP/2

    @Test
    void theSameHoldsOverHttp2() throws Exception {
        HttpProxyServer proxy = proxy(TestBootstrap.bootstrap().withHttp2Cleartext(true).withProxyAlias("h2-edge"));
        try (H2TestClient h2 = H2TestClient.cleartext(proxy.getListenAddress(), origin.authority()).handshake()) {
            h2.headers(1, h2.request("TRACE", "/x"), true);
            assertEquals(405, h2.response(1).status());
            h2.headers(3, h2.request("OPTIONS", "/x", "max-forwards", "0"), true);
            H2TestClient.Response options = h2.response(3);
            assertEquals(200, options.status());
            assertTrue(options.header("allow").contains("OPTIONS"));
            h2.headers(5, h2.request("OPTIONS", "/x", "max-forwards", "3"), true);
            assertEquals(200, h2.response(5).status());
            h2.headers(7, h2.request("GET", "/x", "via", "1.1 h2-edge"), true);
            assertEquals(508, h2.response(7).status());
            h2.headers(9, h2.request("GET", "/x", "via", "1.1 someone-else"), true);
            assertEquals(200, h2.response(9).status());
        }
        List<RecordingOrigin.Seen> seen = origin.since(0);
        assertEquals(List.of("OPTIONS /x", "GET /x"), seen.stream().map(s -> s.method() + " " + s.target()).toList());
        assertEquals(List.of("2"), seen.get(0).header("max-forwards"));
    }
}

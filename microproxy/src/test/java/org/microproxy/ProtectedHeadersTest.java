package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.microproxy.MetricsAssertions.value;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.io.TempDir;

/**
 * A {@code Connection} token cannot remove a protected header field: not from a request (a client
 * that strips what a hop in front of the proxy added), not from a response, and not with
 * {@code --transparent}, which leaves headers alone but must not let a token name a protected field
 * for the next hop. Unprotected fields named in {@code Connection} are removed as before.
 *
 * <p>Decision: the token is ignored and the message goes on (RFC 9110 section 7.6.1 lets an
 * intermediary remove the listed fields; it does not oblige it to), counted in {@code
 * downstream_rq_protected_header_kept} and {@code downstream_rs_protected_header_kept}.
 */
@Timeout(value = 120, unit = TimeUnit.SECONDS)
class ProtectedHeadersTest {

    private static final String REQUEST_KEPT = "http.prot.downstream_rq_protected_header_kept";
    private static final String RESPONSE_KEPT = "http.prot.downstream_rs_protected_header_kept";

    private RecordingOrigin origin;
    private HttpProxyServer proxy;
    private final List<AutoCloseable> closeables = new ArrayList<>();

    @BeforeEach
    void start() {
        origin = new RecordingOrigin();
    }

    @AfterEach
    void stop() throws Exception {
        for (AutoCloseable c : closeables) c.close();
        if (proxy != null) proxy.abort();
        origin.close();
    }

    private HttpProxyServer proxy(HttpProxyServerBootstrap bootstrap) {
        proxy = bootstrap.withPort(0).withName("prot").withMetrics(true).withProxyAlias("prot").start();
        return proxy;
    }

    private String exchange(String request) throws IOException {
        return TestSupport.rawExchange(proxy.getListenAddress(), request.replace("%O%", origin.authority()));
    }

    private static List<String> headerValues(String raw, String name) {
        List<String> out = new ArrayList<>();
        String head = raw.substring(0, raw.indexOf("\r\n\r\n"));
        for (String line : head.split("\r\n")) {
            int colon = line.indexOf(':');
            if (colon > 0 && line.substring(0, colon).equalsIgnoreCase(name)) out.add(line.substring(colon + 1).strip());
        }
        return out;
    }

    private static final String ALL_PROTECTED = "X-Forwarded-For, Forwarded, X-Real-IP, Via, Authorization, Cookie, "
            + "X-Forwarded-Host, X-Forwarded-Proto, X-Forwarded-Port, Content-Length, Date, Host";

    private static final String WITH_ALL_PROTECTED = "X-Forwarded-For: 203.0.113.7\r\nForwarded: for=203.0.113.7\r\n"
            + "X-Real-IP: 203.0.113.7\r\nVia: 1.1 front\r\nAuthorization: Bearer t\r\nCookie: a=b\r\n"
            + "X-Forwarded-Host: shop.example\r\nX-Forwarded-Proto: https\r\nX-Forwarded-Port: 443\r\n"
            + "Content-Length: 0\r\nX-Custom: custom\r\n";

    @Test
    void aTokenCannotRemoveAProtectedRequestHeader() throws Exception {
        proxy(TestBootstrap.bootstrap());
        String response = exchange("GET http://%O%/x HTTP/1.1\r\nHost: %O%\r\n"
                + "Connection: " + ALL_PROTECTED + ", X-Custom, close\r\n" + WITH_ALL_PROTECTED + "\r\n");
        assertTrue(response.startsWith("HTTP/1.1 200 "), response);
        RecordingOrigin.Seen seen = origin.since(0).getFirst();
        assertEquals(List.of("203.0.113.7"), seen.header("x-forwarded-for"));
        assertEquals(List.of("for=203.0.113.7"), seen.header("forwarded"));
        assertEquals(List.of("203.0.113.7"), seen.header("x-real-ip"));
        assertEquals(List.of("Bearer t"), seen.header("authorization"));
        assertEquals(List.of("a=b"), seen.header("cookie"));
        assertEquals(List.of("shop.example"), seen.header("x-forwarded-host"));
        assertEquals(List.of("https"), seen.header("x-forwarded-proto"));
        assertEquals(List.of("443"), seen.header("x-forwarded-port"));
        assertEquals(List.of("0"), seen.header("content-length"));
        assertEquals(List.of("1.1 front", "1.1 prot"), seen.header("via"), "the client's Via stays, the proxy's follows it");
        assertEquals(List.of(), seen.header("x-custom"), "a field that is not protected is removed, as before");
        assertEquals(List.of(), seen.header("connection"), "the Connection field itself is hop-by-hop");
        // Twelve tokens name a protected field; the request has no Date, so eleven are counted.
        assertEquals(11, value(proxy.getStats(), REQUEST_KEPT));
    }

    @Test
    void proxyConnectionTokensAreTreatedTheSame() throws Exception {
        proxy(TestBootstrap.bootstrap());
        exchange("GET http://%O%/x HTTP/1.1\r\nHost: %O%\r\nProxy-Connection: X-Forwarded-For, X-Custom\r\n"
                + "Connection: close\r\nX-Forwarded-For: 203.0.113.7\r\nX-Custom: custom\r\n\r\n");
        RecordingOrigin.Seen seen = origin.since(0).getFirst();
        assertEquals(List.of("203.0.113.7"), seen.header("x-forwarded-for"));
        assertEquals(List.of(), seen.header("x-custom"));
        assertEquals(List.of(), seen.header("proxy-connection"));
    }

    @Test
    void theOperatorExtendsTheList() throws Exception {
        proxy(TestBootstrap.bootstrap());
        exchange("GET http://%O%/x HTTP/1.1\r\nHost: %O%\r\nConnection: close, X-Account\r\nX-Account: acme\r\n\r\n");
        assertEquals(List.of(), origin.since(0).getFirst().header("x-account"), "without the extension the token removes it");
        proxy.abort();
        int mark = origin.mark();
        proxy(TestBootstrap.bootstrap().plusProtectedHeaders("x-account", "X-Other"));
        exchange("GET http://%O%/x HTTP/1.1\r\nHost: %O%\r\nConnection: close, X-Account, X-Other\r\nX-Account: acme\r\nX-Other: 1\r\n\r\n");
        RecordingOrigin.Seen seen = origin.since(mark).getFirst();
        assertEquals(List.of("acme"), seen.header("x-account"));
        assertEquals(List.of("1"), seen.header("x-other"));
        assertThrows(IllegalArgumentException.class, () -> TestBootstrap.bootstrap().plusProtectedHeaders("not a name"));
    }

    @Test
    void theOperatorExtendsTheListFromProperties(@TempDir Path dir) throws Exception {
        Path file = dir.resolve("proxy.properties");
        Files.writeString(file, "protected_headers=X-Account, X-Other\n");
        proxy(TestBootstrap.bootstrapFromFile(file));
        exchange("GET http://%O%/x HTTP/1.1\r\nHost: %O%\r\nConnection: close, X-Account, X-Other, X-Third\r\n"
                + "X-Account: acme\r\nX-Other: 1\r\nX-Third: 3\r\n\r\n");
        RecordingOrigin.Seen seen = origin.since(0).getFirst();
        assertEquals(List.of("acme"), seen.header("x-account"));
        assertEquals(List.of("1"), seen.header("x-other"));
        assertEquals(List.of(), seen.header("x-third"));
    }

    @Test
    void theOperatorExtendsTheListOnTheCommandLine() throws Exception {
        ByteArrayOutputStream console = new ByteArrayOutputStream();
        proxy = Launcher.start(TestBootstrap.permissive("--port", "0", "--protected-headers", "X-Account,X-Other"),
                new PrintStream(console, true, StandardCharsets.UTF_8));
        exchange("GET http://%O%/x HTTP/1.1\r\nHost: %O%\r\nConnection: close, X-Account, X-Other, X-Third\r\n"
                + "X-Account: acme\r\nX-Other: 1\r\nX-Third: 3\r\n\r\n");
        RecordingOrigin.Seen seen = origin.since(0).getFirst();
        assertEquals(List.of("acme"), seen.header("x-account"));
        assertEquals(List.of("1"), seen.header("x-other"));
        assertEquals(List.of(), seen.header("x-third"));
    }

    @Test
    void aTokenCannotRemoveAProtectedResponseHeader() throws Exception {
        proxy(TestBootstrap.bootstrap());
        origin.script("/resp", "HTTP/1.1 200 OK\r\nConnection: X-Origin-Only, Via, X-Forwarded-For, Content-Length, Date\r\n"
                + "X-Origin-Only: 1\r\nVia: 1.1 inner\r\nX-Forwarded-For: 198.51.100.9\r\nContent-Length: 2\r\n"
                + "Date: Tue, 15 Dec 2026 00:00:00 GMT\r\n\r\nok");
        String response = exchange("GET http://%O%/resp HTTP/1.1\r\nHost: %O%\r\nConnection: close\r\n\r\n");
        assertTrue(response.startsWith("HTTP/1.1 200 "), response);
        assertEquals(List.of("1.1 inner", "1.1 prot"), headerValues(response, "via"));
        assertEquals(List.of("198.51.100.9"), headerValues(response, "x-forwarded-for"));
        assertEquals(List.of("Tue, 15 Dec 2026 00:00:00 GMT"), headerValues(response, "date"));
        assertEquals(List.of("2"), headerValues(response, "content-length"));
        assertEquals(List.of(), headerValues(response, "x-origin-only"), "an unprotected field the origin lists is removed");
        assertTrue(response.endsWith("ok"), response);
        assertEquals(4, value(proxy.getStats(), RESPONSE_KEPT));
    }

    @Test
    void transparentModeLeavesHeadersAloneButNoTokenNamesAProtectedOne() throws Exception {
        proxy(TestBootstrap.bootstrap().withTransparent(true));
        origin.script("/resp", "HTTP/1.1 200 OK\r\nConnection: X-Forwarded-For, X-Origin-Only\r\nX-Origin-Only: 1\r\n"
                + "X-Forwarded-For: 198.51.100.9\r\nContent-Length: 2\r\n\r\nok");
        String response = exchange("GET http://%O%/x HTTP/1.1\r\nHost: %O%\r\n"
                + "Connection: X-Forwarded-For, X-Custom, close\r\nX-Forwarded-For: 203.0.113.7\r\nX-Custom: custom\r\n\r\n");
        assertTrue(response.startsWith("HTTP/1.1 200 "), response);
        RecordingOrigin.Seen seen = origin.since(0).getFirst();
        assertEquals(List.of("203.0.113.7"), seen.header("x-forwarded-for"));
        assertEquals(List.of("custom"), seen.header("x-custom"), "transparent mode removes nothing else");
        List<String> tokens = new ArrayList<>();
        for (String v : seen.header("connection")) {
            for (String t : v.split(",")) tokens.add(t.strip().toLowerCase(Locale.ROOT));
        }
        assertEquals(List.of("x-custom", "close"), tokens, "the protected token is gone from Connection, the rest is as sent");
        assertEquals(List.of(), seen.header("via"), "transparent mode adds no Via");
        assertEquals(1, value(proxy.getStats(), REQUEST_KEPT));

        String scripted = exchange("GET http://%O%/resp HTTP/1.1\r\nHost: %O%\r\nConnection: close\r\n\r\n");
        assertFalse(String.join(",", headerValues(scripted, "connection")).toLowerCase(Locale.ROOT).contains("x-forwarded-for"),
                "the origin's Connection field no longer names a protected one");
        assertEquals(List.of("1"), headerValues(scripted, "x-origin-only"));
        assertEquals(List.of("198.51.100.9"), headerValues(scripted, "x-forwarded-for"));
        assertFalse(scripted.toLowerCase(Locale.ROOT).contains("via:"));
        assertEquals(1, value(proxy.getStats(), RESPONSE_KEPT));
    }
}

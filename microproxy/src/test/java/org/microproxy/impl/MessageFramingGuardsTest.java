package org.microproxy.impl;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.microproxy.http.DefaultHttpRequest;
import org.microproxy.http.DefaultHttpResponse;
import org.microproxy.http.HttpHeaders;
import org.microproxy.http.HttpMethod;
import org.microproxy.http.HttpRequest;
import org.microproxy.http.HttpResponse;
import org.microproxy.http.HttpResponseStatus;
import org.microproxy.http.HttpVersion;

/**
 * The small rules that keep the proxy and its peers from disagreeing on where a message ends or on
 * which header fields a message has: what is whitespace, how many times {@code chunked} may be
 * applied, which versions may use {@code Transfer-Encoding}, which {@code Connection} tokens
 * remove a field, and how a {@code Via} names a proxy.
 */
class MessageFramingGuardsTest {

    private static final HttpCodec.Limits LIMITS = new HttpCodec.Limits(100, 400, 4);

    private static HttpRequest request(HttpVersion version, String... headers) {
        HttpRequest request = new DefaultHttpRequest(version, HttpMethod.POST, "/");
        for (int i = 0; i < headers.length; i += 2) request.headers().add(headers[i], headers[i + 1]);
        return request;
    }

    private static HttpResponse response(String... headers) {
        HttpResponse response = new DefaultHttpResponse(HttpVersion.HTTP_1_1, HttpResponseStatus.OK);
        for (int i = 0; i < headers.length; i += 2) response.headers().add(headers[i], headers[i + 1]);
        return response;
    }

    private static ByteReader reader(String s) {
        return new ByteReader(new ByteArrayInputStream(s.getBytes(StandardCharsets.ISO_8859_1)), 8);
    }

    // ---------------------------------------------------------------------------------------
    // Whitespace

    @Test
    void optionalWhitespaceIsASpaceOrATabOnly() {
        assertEquals("a b", HttpHeaders.trimOws(" \t a b\t "));
        assertEquals("\u000bchunked", HttpHeaders.trimOws(" \u000bchunked"));
        assertEquals("chunked\u000c", HttpHeaders.trimOws("chunked\u000c "));
        assertEquals(List.of("\u000bchunked", "gzip"), HttpHeaders.splitList("\u000bchunked, gzip"));
        HttpHeaders h = new HttpHeaders().add("Connection", "\u000bclose");
        assertFalse(h.containsValue("Connection", "close", true));
        assertTrue(new HttpHeaders().add("Connection", "\tclose ").containsValue("Connection", "close", true));
    }

    @Test
    void theHeadParserKeepsAVerticalTabInAValue() throws IOException {
        HttpRequest r = HttpCodec.readRequest(reader("POST http://a/ HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: \u000bchunked\r\n\r\n"),
                new HttpCodec.Limits(100, 200, 4));
        assertEquals("\u000bchunked", r.headers().get("Transfer-Encoding"));
        assertThrows(HttpParseException.class, () -> Framing.forRequest(r), "not chunked, then");
        HttpResponse s = HttpCodec.readResponse(reader("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\u000c\r\nContent-Length: 2\r\n\r\n"), LIMITS);
        assertEquals(Framing.Kind.UNTIL_CLOSE, Framing.forResponse(s, HttpMethod.GET).kind(), "not chunked: framed by the close");
    }

    // ---------------------------------------------------------------------------------------
    // Framing

    @Test
    void chunkedIsAppliedOnceInARequest() throws HttpParseException {
        for (String value : List.of("chunked, chunked", "chunked,chunked", "gzip, chunked, chunked")) {
            assertThrows(HttpParseException.class, () -> Framing.forRequest(request(HttpVersion.HTTP_1_1, "Transfer-Encoding", value)), value);
        }
        assertThrows(HttpParseException.class, () -> Framing.forRequest(request(HttpVersion.HTTP_1_1,
                "Transfer-Encoding", "chunked", "Transfer-Encoding", "chunked")));
        assertEquals(Framing.Kind.CHUNKED, Framing.forRequest(request(HttpVersion.HTTP_1_1, "Transfer-Encoding", "chunked")).kind());
        assertEquals(Framing.Kind.CHUNKED, Framing.forRequest(request(HttpVersion.HTTP_1_1, "Transfer-Encoding", "gzip, chunked")).kind());
    }

    @Test
    void transferEncodingIsRefusedInAnHttp10Request() {
        assertThrows(HttpParseException.class, () -> Framing.forRequest(request(HttpVersion.HTTP_1_0, "Transfer-Encoding", "chunked")));
    }

    @Test
    void chunkedIsAppliedOnceInAResponse() throws HttpParseException {
        HttpParseException e = assertThrows(HttpParseException.class, () -> Framing.forResponse(
                response("Transfer-Encoding", "chunked, chunked"), HttpMethod.GET));
        assertEquals(502, e.status().code());
        assertEquals(Framing.Kind.CHUNKED, Framing.forResponse(response("Transfer-Encoding", "chunked"), HttpMethod.GET).kind());
    }

    // ---------------------------------------------------------------------------------------
    // Connection tokens

    @Test
    void protectedFieldsSurviveAConnectionToken() {
        HttpHeaders h = new HttpHeaders().add("Connection", "X-Forwarded-For, via, X-Private, close")
                .add("X-Forwarded-For", "203.0.113.7").add("Via", "1.1 front").add("X-Private", "secret");
        assertEquals(2, ProxyUtils.stripConnectionTokens(h, ProtectedHeaders.DEFAULT));
        assertTrue(h.contains("X-Forwarded-For") && h.contains("Via"));
        assertFalse(h.contains("X-Private"));
        // A token for a field the message does not have is not counted.
        HttpHeaders none = new HttpHeaders().add("Connection", "X-Forwarded-For");
        assertEquals(0, ProxyUtils.stripConnectionTokens(none, ProtectedHeaders.DEFAULT));
        // The operator's names, any case.
        HttpHeaders custom = new HttpHeaders().add("Connection", "x-account").add("X-Account", "acme");
        assertEquals(1, ProxyUtils.stripConnectionTokens(custom, new ProtectedHeaders(List.of("X-ACCOUNT"))));
        assertTrue(custom.contains("X-Account"));
        assertFalse(new ProtectedHeaders(List.of()).contains("x-account"));
        for (List<String> names : List.of(ProtectedHeaders.ALWAYS, ProtectedHeaders.HOPS)) {
            for (String name : names) {
                assertTrue(ProtectedHeaders.DEFAULT.contains(name.replace("*", "-x").toUpperCase(java.util.Locale.ROOT)), name);
            }
        }
    }

    @Test
    void protectedTokensAreDroppedFromConnectionWhenHeadersAreLeftAlone() {
        HttpHeaders h = new HttpHeaders().add("Connection", "X-Forwarded-For, X-Custom").add("Proxy-Connection", "Via")
                .add("X-Forwarded-For", "203.0.113.7").add("X-Custom", "c");
        assertEquals(2, ProxyUtils.dropProtectedConnectionTokens(h, ProtectedHeaders.DEFAULT));
        assertEquals("X-Custom", h.get("Connection"));
        assertFalse(h.contains("Proxy-Connection"), "nothing left of it");
        assertTrue(h.contains("X-Forwarded-For") && h.contains("X-Custom"));
        HttpHeaders untouched = new HttpHeaders().add("Connection", "keep-alive, X-Custom");
        assertEquals(0, ProxyUtils.dropProtectedConnectionTokens(untouched, ProtectedHeaders.DEFAULT));
        assertEquals("keep-alive, X-Custom", untouched.get("Connection"));
    }

    // ---------------------------------------------------------------------------------------
    // Via

    private static boolean names(String pseudonym, String... via) {
        HttpHeaders h = new HttpHeaders();
        for (String v : via) h.add("Via", v);
        return ProxyUtils.viaNames(h, pseudonym);
    }

    @Test
    void viaNamesTheProxyByItsReceivedBy() {
        assertTrue(names("edge", "1.1 edge"));
        assertTrue(names("edge", "1.1 EDGE"));
        assertTrue(names("edge", "HTTP/1.0 a, 2 edge (comment)"));
        assertTrue(names("edge", "1.1 a", "1.1 b, 1.1 edge"));
        assertTrue(names("edge", "1.1\tedge"));
        assertTrue(names("edge", "1.1 a (one, two), 1.1 edge"));
        assertFalse(names("edge", "1.1 edge2"));
        assertFalse(names("edge", "1.1 e"));
        assertFalse(names("edge", "1.1 a (edge)"));
        assertFalse(names("edge", "1.1 a (x, 1.1 edge)"));
        assertFalse(names("edge", "edge"));
        assertFalse(names("edge", ""));
        assertFalse(names("edge", "1.1 edge.example"));
        assertFalse(names("edge"));
    }

    @Test
    void aDefaultPseudonymIsADistinctToken() {
        String a = ProxyUtils.newPseudonym();
        String b = ProxyUtils.newPseudonym();
        assertTrue(a.matches("microproxy-[0-9a-f]{8}"), a);
        assertFalse(a.equals(b));
    }
}

package org.microproxy.impl;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertNotSame;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.microproxy.HashPolicy;
import org.microproxy.http.DefaultHttpRequest;
import org.microproxy.http.HttpMethod;
import org.microproxy.http.HttpRequest;
import org.microproxy.http.HttpVersion;

class RequestHashTest {

    private static final InetSocketAddress CLIENT = new InetSocketAddress("192.0.2.7", 5000);

    private static HttpRequest request(String uri, String... headers) {
        HttpRequest r = new DefaultHttpRequest(HttpVersion.HTTP_1_1, HttpMethod.GET, uri);
        for (int i = 0; i < headers.length; i += 2) r.headers().add(headers[i], headers[i + 1]);
        return r;
    }

    private static long h(String value) {
        return Xxh64.hash(value.getBytes(StandardCharsets.UTF_8), 0);
    }

    private static RequestHash of(HttpRequest request, HashPolicy... policies) {
        return RequestHash.of(List.of(policies), request, CLIENT, false);
    }

    @Test
    void eachPolicyHashesItsValue() {
        HttpRequest r = request("/a?x=1&user=bob&user=al", "x-user", "carol", "Cookie", "a=1; sid=\"abc\"");
        assertEquals(h("carol"), of(r, HashPolicy.header("X-User")).hash());
        assertEquals(h("abc"), of(r, HashPolicy.cookie("sid")).hash());
        assertEquals(h("bob"), of(r, HashPolicy.queryParameter("user")).hash());
        assertEquals(h("192.0.2.7"), of(r, HashPolicy.sourceIp()).hash());
    }

    @Test
    void aHeaderWithSeveralValuesHashesThemSorted() {
        assertEquals(h("ab"), of(request("/", "x", "b", "x", "a"), HashPolicy.header("x")).hash());
        assertEquals(h("ab"), of(request("/", "x", "a", "x", "b"), HashPolicy.header("x")).hash());
    }

    @Test
    void policiesCombineInOrderAndATerminalOneEndsThemOnceThereIsAHash() {
        HttpRequest r = request("/?q=1", "a", "x", "b", "y");
        long both = Long.rotateLeft(h("x"), 1) ^ h("y");
        assertEquals(both, of(r, HashPolicy.header("a"), HashPolicy.header("b")).hash());
        assertNotEquals(both, of(r, HashPolicy.header("b"), HashPolicy.header("a")).hash());
        assertEquals(h("x"), of(r, HashPolicy.header("a").asTerminal(), HashPolicy.header("b")).hash());
        // A terminal one without its value, and no hash yet, does not end them; one without its value
        // adds nothing.
        assertEquals(h("y"), of(r, HashPolicy.header("none").asTerminal(), HashPolicy.header("b")).hash());
        assertEquals(h("y"), of(r, HashPolicy.header("b"), HashPolicy.header("none")).hash());
        // With a hash already, a terminal one ends them whether or not it found its value (Envoy's
        // hash_policy.cc).
        assertEquals(h("x"), of(r, HashPolicy.header("a"), HashPolicy.header("none").asTerminal(),
                HashPolicy.header("b")).hash());
    }

    @Test
    void noValueIsNoHash() {
        assertSame(RequestHash.NONE, of(request("/"), HashPolicy.header("a"), HashPolicy.cookie("c")));
        assertFalse(RequestHash.NONE.present());
        assertSame(RequestHash.NONE, RequestHash.of(List.of(HashPolicy.sourceIp()), request("/"), null, false));
    }

    @Test
    void aCookieWithATimeToLiveIsMadeWhenMissingAndSetOnTheResponse() {
        HashPolicy policy = HashPolicy.cookie("sid", Duration.ofHours(1), "/app");
        RequestHash a = RequestHash.of(List.of(policy), request("/"), CLIENT, true);
        RequestHash b = RequestHash.of(List.of(policy), request("/"), CLIENT, false);
        assertTrue(a.present());
        assertTrue(a.setCookie().matches("sid=[A-Za-z0-9_-]{22}; Max-Age=3600; Path=/app; HttpOnly; Secure"), a.setCookie());
        assertTrue(b.setCookie().matches("sid=[A-Za-z0-9_-]{22}; Max-Age=3600; Path=/app; HttpOnly"), b.setCookie());
        String value = a.setCookie().substring(4, 26);
        assertEquals(h(value), a.hash());
        assertNotEquals(a.setCookie(), b.setCookie());
        // A request that has it is hashed on it, and given none.
        RequestHash again = RequestHash.of(List.of(policy), request("/", "Cookie", "sid=" + value), CLIENT, true);
        assertEquals(a.hash(), again.hash());
        assertNull(again.setCookie());
    }

    /** An empty cookie is none: no hash, or a new cookie when the policy gives one. */
    @Test
    void anEmptyCookieIsNone() {
        assertSame(RequestHash.NONE, of(request("/", "Cookie", "sid="), HashPolicy.cookie("sid")));
        assertSame(RequestHash.NONE, of(request("/", "Cookie", "sid=\"\""), HashPolicy.cookie("sid")));
        RequestHash given = of(request("/", "Cookie", "sid="), HashPolicy.cookie("sid", Duration.ofMinutes(1), null));
        assertTrue(given.present());
        assertTrue(given.setCookie().startsWith("sid="), given.setCookie());
        assertNotEquals(h(""), given.hash());
    }

    /** An empty cookie before one of the same name that is not is passed over: the other is the value. */
    @Test
    void anEmptyCookieIsPassedOverForTheNextOfItsName() {
        assertEquals(h("valid"), of(request("/", "Cookie", "sid=; sid=valid"), HashPolicy.cookie("sid")).hash());
        assertEquals(h("valid"), of(request("/", "Cookie", "sid=\"\"", "Cookie", "sid=valid"), HashPolicy.cookie("sid")).hash());
        RequestHash kept = of(request("/", "Cookie", "sid=; sid=valid"),
                HashPolicy.cookie("sid", Duration.ofMinutes(1), null));
        assertEquals(h("valid"), kept.hash());
        assertNull(kept.setCookie(), "the client has one");
    }

    /** The copy the cookie goes on keeps the response's status, version, body and trailers, with its own headers. */
    @Test
    void theCopyACookieGoesOnKeepsAllButTheHeaders() {
        org.microproxy.http.DefaultFullHttpResponse full = new org.microproxy.http.DefaultFullHttpResponse(
                org.microproxy.http.HttpVersion.HTTP_1_0, org.microproxy.http.HttpResponseStatus.NOT_FOUND, "body");
        full.headers().set("A", "1");
        full.trailingHeaders().set("T", "2");
        org.microproxy.http.HttpHeaders headers = full.headers().copy().add("Set-Cookie", "sid=x");
        org.microproxy.http.FullHttpResponse copy =
                (org.microproxy.http.FullHttpResponse) ClientConnection.withHeaders(full, headers);
        assertNotSame(full, copy);
        assertSame(headers, copy.headers());
        assertEquals(org.microproxy.http.HttpVersion.HTTP_1_0, copy.protocolVersion());
        assertEquals(404, copy.status().code());
        assertEquals("body", new String(copy.content(), java.nio.charset.StandardCharsets.UTF_8));
        assertEquals("2", copy.trailingHeaders().get("T"));
        assertNull(full.headers().get("Set-Cookie"));
        org.microproxy.http.HttpResponse head = ClientConnection.withHeaders(
                new org.microproxy.http.DefaultHttpResponse(org.microproxy.http.HttpVersion.HTTP_1_1,
                        org.microproxy.http.HttpResponseStatus.OK), headers);
        assertFalse(head instanceof org.microproxy.http.FullHttpResponse);
        assertSame(headers, head.headers());
    }

    /** A cookie a policy gives without a path has the path {@code /}: the whole site's. */
    @Test
    void aCookieWithoutAPathIsTheWholeSites() {
        RequestHash made = of(request("/a/b"), HashPolicy.cookie("sid", Duration.ofMinutes(1), null));
        assertTrue(made.setCookie().matches("sid=[A-Za-z0-9_-]{22}; Max-Age=60; Path=/; HttpOnly"), made.setCookie());
    }

    @Test
    void aResponsesOwnCookieOfTheNameIsFound() {
        assertTrue(RequestHash.sets(List.of("a=1", " sid = x; Path=/"), "sid"));
        assertFalse(RequestHash.sets(List.of("sids=1", "a=sid", "sid"), "sid"));
        assertEquals("sid", RequestHash.name("sid=abc; Max-Age=60; Path=/; HttpOnly"));
    }

    @Test
    void aQueryParameterIsTakenAsItIs() {
        assertEquals("a%20b", RequestHash.queryParameter("/p?u=a%20b#f", "u"));
        assertEquals("", RequestHash.queryParameter("/p?u&v=1", "u"));
        assertNull(RequestHash.queryParameter("/p?uu=1", "u"));
        assertNull(RequestHash.queryParameter("/p", "u"));
    }
}

package org.microproxy.impl;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.time.Duration;
import java.util.List;
import java.util.regex.Pattern;
import org.junit.jupiter.api.Test;
import org.microproxy.ReverseRoutes.HashPolicy;
import org.microproxy.http.DefaultHttpRequest;
import org.microproxy.http.HttpHeaderNames;
import org.microproxy.http.HttpMethod;
import org.microproxy.http.HttpRequest;
import org.microproxy.http.HttpVersion;

/** Unit tests for Envoy-style {@link HashPolicy} evaluation and 128-bit sticky cookie generation. */
class RequestHasherTest {

    private static final long FALLBACK = 0x1122334455667788L;
    private static final Pattern HEX_128 = Pattern.compile("[0-9a-f]{32}");

    private static HttpRequest get(String uri, String... headers) {
        HttpRequest req = new DefaultHttpRequest(HttpVersion.HTTP_1_1, HttpMethod.GET, uri);
        for (int i = 0; i < headers.length; i += 2) req.headers().add(headers[i], headers[i + 1]);
        return req;
    }

    @Test
    void headerPolicyHashesSingleAndCommaJoinedMultipleValues() {
        HttpRequest single = get("/", "X-User-Id", "alice");
        RequestHasher.Result r1 = RequestHasher.evaluate(List.of(HashPolicy.header("x-user-id")), single, null, () -> FALLBACK);
        assertEquals(XxHash64.hash("alice"), r1.hash());
        assertTrue(r1.setCookies().isEmpty());

        HttpRequest multi = get("/", "X-User-Id", "alice", "X-User-Id", "bob");
        RequestHasher.Result r2 = RequestHasher.evaluate(List.of(HashPolicy.header("X-User-Id")), multi, null, () -> FALLBACK);
        assertEquals(XxHash64.hash("alice,bob"), r2.hash());

        HttpRequest absent = get("/");
        RequestHasher.Result r3 = RequestHasher.evaluate(List.of(HashPolicy.header("X-User-Id")), absent, null, () -> FALLBACK);
        assertEquals(FALLBACK, r3.hash());
    }

    @Test
    void cookiePolicyReadsExistingAcrossSplitHeadersAndQuotes() {
        HttpRequest req = get("/",
                HttpHeaderNames.COOKIE, "other=1; SID=wrong; sid=",
                HttpHeaderNames.COOKIE, "foo; sid=\"abc==\"; z=9");
        RequestHasher.Result r = RequestHasher.evaluate(List.of(HashPolicy.cookie("sid")), req, null, () -> FALLBACK);
        assertEquals(XxHash64.hash("abc=="), r.hash());
        assertTrue(r.setCookies().isEmpty());

        // Read-only cookie absent -> fallback, no Set-Cookie generated.
        RequestHasher.Result missing = RequestHasher.evaluate(List.of(HashPolicy.cookie("sid")), get("/"), null, () -> FALLBACK);
        assertEquals(FALLBACK, missing.hash());
        assertTrue(missing.setCookies().isEmpty());
    }

    @Test
    void generatingCookieUsesRandom128BitValueAndFormatsSetCookie() {
        HashPolicy.Cookie persistent = HashPolicy.cookie("sid", Duration.ofSeconds(3600), "/api");
        RequestHasher.Result r1 = RequestHasher.evaluate(List.of(persistent), get("/api"), null, () -> FALLBACK);
        RequestHasher.Result r2 = RequestHasher.evaluate(List.of(persistent), get("/api"), null, () -> FALLBACK);
        assertEquals(1, r1.setCookies().size());
        assertEquals(1, r2.setCookies().size());

        String header1 = r1.setCookies().getFirst();
        String header2 = r2.setCookies().getFirst();
        assertTrue(header1.startsWith("sid=") && header1.endsWith("; Max-Age=3600; Path=/api; HttpOnly"), header1);
        String val1 = header1.substring(4, header1.indexOf(';'));
        String val2 = header2.substring(4, header2.indexOf(';'));
        assertTrue(HEX_128.matcher(val1).matches(), "expected 32 hex chars (128 bits): " + val1);
        assertTrue(HEX_128.matcher(val2).matches(), "expected 32 hex chars (128 bits): " + val2);
        assertNotEquals(val1, val2);
        assertEquals(XxHash64.hash(val1), r1.hash(), "generated cookie value must be what is hashed");

        // Sending the cookie back reproduces the exact same hash and emits no Set-Cookie.
        HttpRequest followUp = get("/api", HttpHeaderNames.COOKIE, "sid=" + val1);
        RequestHasher.Result r3 = RequestHasher.evaluate(List.of(persistent), followUp, null, () -> FALLBACK);
        assertEquals(r1.hash(), r3.hash());
        assertTrue(r3.setCookies().isEmpty());

        // Session cookie (ttl = 0) omits Max-Age.
        HashPolicy.Cookie session = HashPolicy.cookie("sess", Duration.ZERO);
        RequestHasher.Result rs = RequestHasher.evaluate(List.of(session), get("/"), null, () -> FALLBACK,
                () -> "0123456789abcdef0123456789abcdef");
        assertEquals(List.of("sess=0123456789abcdef0123456789abcdef; HttpOnly"), rs.setCookies());
        assertEquals(XxHash64.hash("0123456789abcdef0123456789abcdef"), rs.hash());
    }

    @Test
    void sourceIpIgnoresPortAndStripsIpv6Scope() throws Exception {
        InetSocketAddress a1 = new InetSocketAddress(InetAddress.getByName("192.0.2.10"), 12345);
        InetSocketAddress a2 = new InetSocketAddress(InetAddress.getByName("192.0.2.10"), 54321);
        InetSocketAddress b = new InetSocketAddress(InetAddress.getByName("192.0.2.11"), 12345);
        List<HashPolicy> policy = List.of(HashPolicy.sourceIp());

        long h1 = RequestHasher.evaluate(policy, get("/"), a1, () -> FALLBACK).hash();
        long h2 = RequestHasher.evaluate(policy, get("/"), a2, () -> FALLBACK).hash();
        long h3 = RequestHasher.evaluate(policy, get("/"), b, () -> FALLBACK).hash();
        assertEquals(h1, h2);
        assertNotEquals(h1, h3);
        assertEquals(XxHash64.hash("192.0.2.10"), h1);

        // Unresolved/null client address falls back.
        assertEquals(FALLBACK, RequestHasher.evaluate(policy, get("/"), null, () -> FALLBACK).hash());
    }

    @Test
    void queryParameterExtractsFirstMatchIncludingEmptyValue() {
        List<HashPolicy> policy = List.of(HashPolicy.queryParameter("tenant"));
        assertEquals(XxHash64.hash("acme"),
                RequestHasher.evaluate(policy, get("/api?a=1&tenant=acme&tenant=other"), null, () -> FALLBACK).hash());
        assertEquals(XxHash64.hash(""),
                RequestHasher.evaluate(policy, get("/api?tenant=&x=1"), null, () -> FALLBACK).hash());
        assertEquals(XxHash64.hash(""),
                RequestHasher.evaluate(policy, get("/api?tenant"), null, () -> FALLBACK).hash());
        assertEquals(FALLBACK,
                RequestHasher.evaluate(policy, get("/api?TENANT=acme"), null, () -> FALLBACK).hash());
        assertEquals(FALLBACK,
                RequestHasher.evaluate(policy, get("/api"), null, () -> FALLBACK).hash());
    }

    @Test
    void policiesCombineWithRotateLeftAndRespectTerminal() {
        HttpRequest req = get("/?k=v", "X-A", "same", "X-B", "same");
        long hSame = XxHash64.hash("same");
        RequestHasher.Result combined = RequestHasher.evaluate(
                List.of(HashPolicy.header("X-A"), HashPolicy.header("X-B")), req, null, () -> FALLBACK);
        assertEquals(Long.rotateLeft(hSame, 1) ^ hSame, combined.hash());
        assertNotEquals(0L, combined.hash(), "identical policy hashes must not cancel to zero");

        // Terminal policy stops evaluation before generating cookie runs.
        List<HashPolicy> chain = List.of(
                HashPolicy.header("X-Key", true),
                HashPolicy.cookie("sid", Duration.ofSeconds(60)));
        RequestHasher.Result withHeader = RequestHasher.evaluate(chain, get("/", "X-Key", "u1"), null, () -> FALLBACK);
        assertEquals(XxHash64.hash("u1"), withHeader.hash());
        assertTrue(withHeader.setCookies().isEmpty(), "terminal header hit must not generate cookie");

        // When terminal policy misses, evaluation falls through to cookie generation.
        RequestHasher.Result withoutHeader = RequestHasher.evaluate(chain, get("/"), null, () -> FALLBACK,
                () -> "fedcba9876543210fedcba9876543210");
        assertEquals(XxHash64.hash("fedcba9876543210fedcba9876543210"), withoutHeader.hash());
        assertEquals(List.of("sid=fedcba9876543210fedcba9876543210; Max-Age=60; HttpOnly"), withoutHeader.setCookies());
    }
}

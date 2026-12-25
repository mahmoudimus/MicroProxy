package org.microproxy.extras;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.temporal.ChronoUnit;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.Test;
import org.microproxy.http.DefaultHttpRequest;
import org.microproxy.http.DefaultHttpResponse;
import org.microproxy.http.HttpMethod;
import org.microproxy.http.HttpRequest;
import org.microproxy.http.HttpResponse;
import org.microproxy.http.HttpResponseStatus;
import org.microproxy.http.HttpVersion;

/** The cookie jar's RFC 6265 rules: domain, path, expiry and Secure. */
class StickyCookieTest {

    private final AtomicReference<Instant> now = new AtomicReference<>(Instant.parse("2026-01-01T00:00:00Z"));
    private final Clock clock = new Clock() {
        @Override
        public ZoneOffset getZone() {
            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(java.time.ZoneId zone) {
            return this;
        }

        @Override
        public Instant instant() {
            return now.get();
        }
    };
    private final StickyCookie jar = StickyCookie.matching(FlowFilter.ALL, clock);

    private void set(String url, String... cookies) {
        HttpResponse r = new DefaultHttpResponse(HttpVersion.HTTP_1_1, HttpResponseStatus.OK);
        for (String c : cookies) r.headers().add("Set-Cookie", c);
        jar.remember(url, r);
    }

    private String cookiesFor(String url, String existing) {
        HttpRequest r = new DefaultHttpRequest(HttpVersion.HTTP_1_1, HttpMethod.GET, url);
        if (existing != null) r.headers().set("Cookie", existing);
        jar.addCookies(r, url);
        return r.headers().get("Cookie");
    }

    private String cookiesFor(String url) {
        return cookiesFor(url, null);
    }

    /** A server cannot fill the memory: a jar has room for so many cookies, of so many characters. */
    @Test
    void aJarIsBoundedAndKeepsTheNewest() {
        for (int i = 0; i < 60; i++) set("https://a.example/", "c" + i + "=1");
        set("https://a.example/", "long=" + "x".repeat(StickyCookie.MAX_COOKIE_LENGTH));
        assertEquals(StickyCookie.MAX_COOKIES_PER_DOMAIN, cookiesFor("https://a.example/").split("; ").length);
        assertEquals("c10=1", cookiesFor("https://a.example/").split("; ")[0]);
        for (int i = 0; i < 2 * StickyCookie.MAX_COOKIES; i++) set("https://h" + i + ".example/", "c=1");
        assertEquals(StickyCookie.MAX_COOKIES, jar.cookies().values().stream().mapToInt(java.util.List::size).sum());
        assertNull(cookiesFor("https://a.example/"));
        assertEquals("c=1", cookiesFor("https://h1999.example/"));
    }

    /** A server's bad cookies make no jar: with as many users, that would push a jar with cookies out. */
    @Test
    void aJarIsMadeForACookieThatIsKeptAlone() {
        HttpResponse bad = new DefaultHttpResponse(HttpVersion.HTTP_1_1, HttpResponseStatus.OK);
        bad.headers().add("Set-Cookie", "evil=1; Domain=other.example");
        bad.headers().add("Set-Cookie", "gone=1; Max-Age=0");
        set("https://a.example/", "mine=1");
        for (int i = 0; i < StickyCookie.MAX_JARS + 1; i++) jar.remember("user" + i, "https://a.example/", bad);
        assertEquals("mine=1", cookiesFor("https://a.example/"));
        assertEquals(1, jar.bytes(null)[2]);
    }

    @Test
    void expiredCookiesGoBeforeLiveOnes() {
        set("https://a.example/", "live=1");
        for (int i = 1; i < StickyCookie.MAX_COOKIES_PER_DOMAIN; i++) set("https://a.example/", "short" + i + "=1; Max-Age=60");
        now.set(now.get().plus(2, ChronoUnit.MINUTES));
        set("https://a.example/", "new=1");
        assertEquals("live=1; new=1", cookiesFor("https://a.example/"));
    }

    /** What all users' cookies take has a bound, and one user's too, so that one cannot push all others out. */
    @Test
    void theJarsAreBoundedInBytes() {
        String big = "x".repeat(4000);
        for (int user = 0; user < 200; user++) {
            HttpResponse r = new DefaultHttpResponse(HttpVersion.HTTP_1_1, HttpResponseStatus.OK);
            for (int i = 0; i < 100; i++) r.headers().add("Set-Cookie", "c" + i + "=" + big + "; Path=/" + i);
            for (int host = 0; host < 3; host++) jar.remember("user" + user, "https://h" + host + ".example/", r);
            long[] bytes = jar.bytes("user" + user);
            assertTrue(bytes[0] > 0 && bytes[0] <= StickyCookie.MAX_JAR_BYTES, bytes[0] + " bytes in a jar");
            assertTrue(bytes[1] <= StickyCookie.MAX_BYTES, bytes[1] + " bytes in all");
        }
        assertTrue(jar.bytes("user199")[2] >= StickyCookie.MAX_BYTES / StickyCookie.MAX_JAR_BYTES);
        assertEquals(0, jar.bytes("user0")[0], "the first user's went");
    }

    @Test
    void hostOnlyCookiesStayOnTheirHost() {
        set("https://www.example.com/", "a=1");
        assertEquals("a=1", cookiesFor("https://www.example.com/x"));
        assertNull(cookiesFor("https://sub.www.example.com/x"));
        assertNull(cookiesFor("https://example.com/x"));
    }

    @Test
    void domainCookiesCoverSubdomains() {
        set("https://www.example.com/", "d=1; Domain=.Example.com");
        assertEquals("d=1", cookiesFor("https://example.com/"));
        assertEquals("d=1", cookiesFor("https://api.example.com/"));
        assertNull(cookiesFor("https://example.org/"));
        assertNull(cookiesFor("https://notexample.com/"));
        // A domain that does not cover the server, or a top-level one, is refused.
        set("https://www.example.com/", "evil=1; Domain=other.com", "tld=1; Domain=com");
        assertNull(cookiesFor("https://other.com/"));
        assertEquals("d=1", cookiesFor("https://x.example.com/"));
    }

    @Test
    void pathsDefaultToTheRequestDirectoryAndMatchOnSegments() {
        set("http://h.test/app/login", "dflt=1");
        set("http://h.test/", "api=1; Path=/api", "root=1; Path=/");
        assertEquals("dflt=1; root=1", cookiesFor("http://h.test/app/page"));
        assertEquals("root=1", cookiesFor("http://h.test/application"));
        assertEquals("api=1; root=1", cookiesFor("http://h.test/api"));
        assertEquals("api=1; root=1", cookiesFor("http://h.test/api/v1?x=1"));
        assertEquals("root=1", cookiesFor("http://h.test/apix"));
    }

    @Test
    void expiryFromMaxAgeOrExpires() {
        set("http://h.test/", "short=1; Max-Age=60", "dated=1; Expires=Thu, 01 Jan 2026 00:10:00 GMT",
                "both=1; Max-Age=3600; Expires=Thu, 01 Jan 1970 00:00:00 GMT", "session=1");
        assertEquals("short=1; dated=1; both=1; session=1", cookiesFor("http://h.test/"));
        now.set(now.get().plus(2, ChronoUnit.MINUTES));
        assertEquals("dated=1; both=1; session=1", cookiesFor("http://h.test/"));
        now.set(now.get().plus(20, ChronoUnit.MINUTES));
        assertEquals("both=1; session=1", cookiesFor("http://h.test/"));
        // Setting a cookie to expire removes it.
        set("http://h.test/", "session=; Max-Age=0", "both=1; Expires=Sun, 06-Nov-94 08:49:37 GMT");
        assertNull(cookiesFor("http://h.test/"));
    }

    @Test
    void secureCookiesOnlyGoOverHttpsAndClientCookiesWin() {
        set("https://h.test/", "s=1; Secure", "p=jar");
        assertEquals("p=jar", cookiesFor("http://h.test/"));
        assertEquals("s=1; p=jar", cookiesFor("https://h.test/"));
        assertEquals("p=mine; s=1", cookiesFor("https://h.test/", "p=mine"));
        set("https://h.test/", "p=new");
        assertEquals("s=1; p=new", cookiesFor("https://h.test/"));
        assertEquals(1, jar.cookies().size());
    }

    @Test
    void cookieDatesAreParsedLeniently() {
        Instant expected = Instant.parse("1994-11-06T08:49:37Z");
        assertEquals(expected, Cookies.parseDate("Sun, 06 Nov 1994 08:49:37 GMT"));
        assertEquals(expected, Cookies.parseDate("Sunday, 06-Nov-94 08:49:37 GMT"));
        assertEquals(expected, Cookies.parseDate("Sun Nov  6 08:49:37 1994"));
        assertNull(Cookies.parseDate("not a date"));
        assertNull(Cookies.parseDate("Sun, 32 Nov 1994 08:49:37 GMT"));
    }

    /** A response to a request from before its user was another one brings no cookie into the next one's jar. */
    @org.junit.jupiter.api.Test
    void aLateResponseIsNotRememberedForTheNextUserOfTheName() {
        StickyCookie sticky = StickyCookie.of("~all");
        Object before = sticky.begin();
        org.microproxy.http.HttpResponse response = new org.microproxy.http.DefaultHttpResponse(
                org.microproxy.http.HttpVersion.HTTP_1_1, org.microproxy.http.HttpResponseStatus.OK);
        response.headers().set("Set-Cookie", "session=late");
        sticky.reloaded(user -> user.equals("bob"));
        sticky.reloaded(user -> true);
        sticky.remember(before, "alice", "http://a.test/", response);
        sticky.remember(before, "bob", "http://a.test/", response);
        org.junit.jupiter.api.Assertions.assertEquals(0, sticky.bytes("alice")[0]);
        org.junit.jupiter.api.Assertions.assertTrue(sticky.bytes("bob")[0] > 0);
        sticky.remember(sticky.begin(), "alice", "http://a.test/", response);
        org.junit.jupiter.api.Assertions.assertTrue(sticky.bytes("alice")[0] > 0);
        long all = sticky.bytes("bob")[1];
        sticky.reloaded(user -> false);
        org.junit.jupiter.api.Assertions.assertArrayEquals(new long[] {0, 0, 0}, sticky.bytes("bob"), "of " + all);
    }
}

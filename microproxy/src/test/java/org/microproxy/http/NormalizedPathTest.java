package org.microproxy.http;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.util.List;
import java.util.Optional;
import java.util.Random;
import org.junit.jupiter.api.Test;

/** {@link HttpUtil#normalizedPath}: one string for a path all servers read alike, and none for any other. */
class NormalizedPathTest {

    private static Optional<String> path(String target) {
        return HttpUtil.normalizedPath(new DefaultHttpRequest(HttpVersion.HTTP_1_1, HttpMethod.GET, target));
    }

    @Test
    void spellingsThatServersAgreeOnAreOne() {
        for (String target : List.of("/admin/x", "/%61dmin/x", "/admin/%78?y=/../z", "http://h.test/admin/x", "http://u@h.test:80/%61dmin/x?q",
                "/admin/x#f")) {
            assertEquals(Optional.of("/admin/x"), path(target), target);
        }
        assertEquals(path("/%c3%a9"), path("/%C3%A9"));
        assertEquals(Optional.of("/"), path("http://h.test?q"));
    }

    @Test
    void pathsThatServersReadInDifferentWaysAreNone() {
        for (String target : List.of("/a/../admin", "/a/./b", "/a/%2e%2E/admin", "/..", "//admin", "/a//b", "/a;b", "/a/..;/admin", "/a\\admin",
                "/a%2Fb", "/a%2fb", "/a%5cb", "/100%", "/a%2%46b", "/%%36%31dmin", "http://h.test/a/../admin")) {
            assertEquals(Optional.empty(), path(target), target);
        }
    }

    @Test
    void aRequestWithoutAPathHasAnEmptyOne() {
        assertEquals(Optional.of(""), HttpUtil.normalizedPath(new DefaultHttpRequest(HttpVersion.HTTP_1_1, HttpMethod.CONNECT, "h.test:443")));
        assertEquals(Optional.of(""), path("*"));
        for (String target : List.of("*", "http://h.test", "http://h.test:80")) {
            assertEquals(Optional.of(""), HttpUtil.normalizedPath(new DefaultHttpRequest(HttpVersion.HTTP_1_1, HttpMethod.OPTIONS, target)));
        }
        assertEquals(Optional.of("/"), HttpUtil.normalizedPath(new DefaultHttpRequest(HttpVersion.HTTP_1_1, HttpMethod.OPTIONS, "http://h.test/")));
    }

    @Test
    void whatIsNeitherAPathNorAUrlIsNone() {
        for (String target : List.of("h.test:443", "a/../admin", "admin", "", "://x")) {
            assertEquals(Optional.empty(), HttpUtil.normalizedPath(target), target);
        }
    }

    /** However a server reads the path (any mix of the readings below), it reads the same as the normalized one. */
    @Test
    void whatIsNotNoneHasOneReading() {
        Random random = new Random(11);
        String[] parts = {"/", "/", "a", "admin", ".", "..", "%2e", "%2F", "%5c", "\\", ";", "%61", "%", "%25", "2", "F", "%C3"};
        int some = 0;
        for (int i = 0; i < 50_000; i++) {
            StringBuilder b = new StringBuilder("/");
            for (int n = random.nextInt(7); n > 0; n--) b.append(parts[random.nextInt(parts.length)]);
            Optional<String> path = path(b.toString());
            if (path.isEmpty()) continue;
            some++;
            for (int how = 0; how < 8; how++) {
                assertEquals(read(path.get(), 0), read(b.toString(), how), b + " read in the way " + how);
            }
        }
        assertEquals(true, some > 1000, some + " paths");
    }

    /** How a server may read {@code path}: decoded once, with or without parameters, merged slashes and dot segments. */
    private static String read(String path, int how) {
        String p = path;
        if ((how & 1) != 0) p = p.replaceAll(";[^/]*", "");
        if ((how & 2) != 0) p = p.replaceAll("(?i)%2f|%5c|\\\\", "/").replaceAll("/+", "/");
        StringBuilder decoded = new StringBuilder();
        for (int i = 0; i < p.length(); i++) {
            boolean escape = p.charAt(i) == '%';
            decoded.append(escape ? (char) Integer.parseInt(p.substring(i + 1, i + 3), 16) : p.charAt(i));
            if (escape) i += 2;
        }
        p = decoded.toString();
        if ((how & 4) != 0) {
            java.util.ArrayDeque<String> out = new java.util.ArrayDeque<>();
            for (String segment : p.substring(1).split("/", -1)) {
                if (segment.equals("..")) out.pollLast();
                else if (!segment.equals(".")) out.addLast(segment);
            }
            p = "/" + String.join("/", out);
        }
        return p;
    }

    /** What a query holds is no scheme, whatever the method: OPTIONS of a path is not OPTIONS of a server. */
    @org.junit.jupiter.params.ParameterizedTest
    @org.junit.jupiter.params.provider.ValueSource(strings = {"/api/items?url=https://example.com", "/api/items?x://", "/api/items#https://a"})
    void aUrlInTheQueryIsNotTheTargets(String target) {
        for (String method : new String[] {"OPTIONS", "GET", "POST"}) {
            assertEquals(java.util.Optional.of("/api/items"), org.microproxy.http.HttpUtil.normalizedPath(new org.microproxy.http.DefaultHttpRequest(
                    org.microproxy.http.HttpVersion.HTTP_1_1, org.microproxy.http.HttpMethod.valueOf(method), target)), method);
        }
        assertEquals(java.util.Optional.of(""), org.microproxy.http.HttpUtil.normalizedPath(new org.microproxy.http.DefaultHttpRequest(
                org.microproxy.http.HttpVersion.HTTP_1_1, org.microproxy.http.HttpMethod.OPTIONS, "http://example.com")));
    }
}

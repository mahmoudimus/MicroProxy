package org.microproxy.impl;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Map;
import org.junit.jupiter.api.Test;
import org.microproxy.PathWithEscapedSlashesAction;
import org.microproxy.impl.PathNormalizer.Result;
import org.microproxy.impl.PathNormalizer.Verdict;

/** Envoy's path normalization: RFC 3986 dot segments, merged slashes and escaped slashes. */
class PathNormalizerTest {

    private static final PathNormalizer NORMALIZE = PathNormalizer.of(true, false, PathWithEscapedSlashesAction.KEEP_UNCHANGED);
    private static final PathNormalizer MERGE = PathNormalizer.of(false, true, PathWithEscapedSlashesAction.KEEP_UNCHANGED);
    private static final PathNormalizer BOTH = PathNormalizer.of(true, true, PathWithEscapedSlashesAction.KEEP_UNCHANGED);

    private static PathNormalizer escaped(PathWithEscapedSlashesAction action) {
        return PathNormalizer.of(true, true, action);
    }

    private static String forwarded(PathNormalizer normalizer, String uri) {
        Result result = normalizer.normalize(uri);
        assertEquals(Verdict.FORWARD, result.verdict(), uri);
        assertNull(result.location(), uri);
        return result.uri();
    }

    @Test
    void nothingToDoIsNoNormalizer() {
        assertNull(PathNormalizer.of(false, false, PathWithEscapedSlashesAction.KEEP_UNCHANGED));
        assertThrows(NullPointerException.class, () -> PathNormalizer.of(true, false, null));
    }

    @Test
    void removesDotSegmentsAsRfc3986Section524() {
        // Section 5.2.4's own example.
        assertEquals("/a/g", PathNormalizer.removeDotSegments("/a/b/c/./../../g"));
        // Section 5.4's examples, resolved against http://a/b/c/d;p?q: each reference merged with the
        // base path ("/b/c/" + reference, or the reference itself when absolute), then dot segments removed.
        Map<String, String> rfc3986Section54 = Map.ofEntries(
                Map.entry("/b/c/g", "/b/c/g"),
                Map.entry("/b/c/./g", "/b/c/g"),
                Map.entry("/b/c/g/", "/b/c/g/"),
                Map.entry("/b/c/.", "/b/c/"),
                Map.entry("/b/c/./", "/b/c/"),
                Map.entry("/b/c/..", "/b/"),
                Map.entry("/b/c/../", "/b/"),
                Map.entry("/b/c/../g", "/b/g"),
                Map.entry("/b/c/../..", "/"),
                Map.entry("/b/c/../../", "/"),
                Map.entry("/b/c/../../g", "/g"),
                // 5.4.2, abnormal examples: ".." above the root stays at the root.
                Map.entry("/b/c/../../../g", "/g"),
                Map.entry("/b/c/../../../../g", "/g"),
                Map.entry("/./g", "/g"),
                Map.entry("/../g", "/g"),
                Map.entry("/b/c/g.", "/b/c/g."),
                Map.entry("/b/c/.g", "/b/c/.g"),
                Map.entry("/b/c/g..", "/b/c/g.."),
                Map.entry("/b/c/..g", "/b/c/..g"),
                Map.entry("/b/c/./../g", "/b/g"),
                Map.entry("/b/c/./g/.", "/b/c/g/"),
                Map.entry("/b/c/g/./h", "/b/c/g/h"),
                Map.entry("/b/c/g/../h", "/b/c/h"),
                Map.entry("/b/c/g;x=1/./y", "/b/c/g;x=1/y"),
                Map.entry("/b/c/g;x=1/../y", "/b/c/y"));
        rfc3986Section54.forEach((merged, expected) -> {
            assertEquals(expected, PathNormalizer.removeDotSegments(merged), merged);
            assertEquals("http://a" + expected + "?q", forwarded(NORMALIZE, "http://a" + merged + "?q"), merged);
        });
    }

    @Test
    void aDotDotCannotReachAboveThePrefixItNames() {
        assertEquals("/admin", forwarded(NORMALIZE, "/a/../admin"));
        assertEquals("/admin", forwarded(NORMALIZE, "/../../../admin"));
        assertEquals("/", forwarded(NORMALIZE, "/.."));
        assertEquals("/", forwarded(NORMALIZE, "/"));
        // Three dots are a name, not a dot segment.
        assertEquals("/a/.../b", forwarded(NORMALIZE, "/a/.../b"));
    }

    @Test
    void escapedDotsAreDots() {
        assertEquals("/admin", forwarded(NORMALIZE, "/a/%2e%2e/admin"));
        assertEquals("/admin", forwarded(NORMALIZE, "/a/.%2E/admin"));
        assertEquals("/admin", forwarded(NORMALIZE, "/a/%2E./admin"));
        assertEquals("/a/b", forwarded(NORMALIZE, "/a/%2e/b"));
        // Other escapes are left as they are.
        assertEquals("/a/%41/%2ex", forwarded(NORMALIZE, "/a/%41/%2ex"));
    }

    @Test
    void theQueryIsLeftAlone() {
        assertEquals("/b?x=/../y//z&p=%2F", forwarded(NORMALIZE, "/a/../b?x=/../y//z&p=%2F"));
        assertEquals("/b?x=//y", forwarded(MERGE, "//b?x=//y"));
        // An unchanged target is the same string.
        String unchanged = "/a/b?c=/../d";
        assertSame(unchanged, NORMALIZE.normalize(unchanged).uri());
    }

    @Test
    void dotSegmentsWithPathParametersAreDotSegments() {
        // Envoy's path_utility_test NormalizeValidPaths (strip_dotdot_segments_with_parameters, on by default).
        Map<String, String> envoy = Map.ofEntries(
                Map.entry("/xyz/..;foo=bar/abc", "/abc"),
                Map.entry("/..;foo=bar/abc", "/abc"),
                Map.entry("/xyz/..;foo=bar", "/"),
                Map.entry("/xyz/.;foo=bar/abc", "/xyz/abc"),
                Map.entry("/.;foo=bar/abc", "/abc"),
                Map.entry("/xyz/.;foo=bar", "/xyz/"),
                Map.entry("/xyz/..;foo=bar/.;v1=2,v2=3/abc", "/abc"),
                Map.entry("/..;foo=bar/abc/.;mmm", "/abc/"),
                Map.entry("/.;aaa/..;foo=bar/abc/.;mmm", "/abc/"),
                Map.entry("/xyz/..;foo=bar/.;fff=zzz", "/"),
                Map.entry("/xyz/..;foo=bar/.;fff=zzz?blah=woops", "/?blah=woops"),
                Map.entry("/xyz/..;foo=bar/.;fff=zzz/remain;blah-bluh?query", "/remain;blah-bluh?query"));
        envoy.forEach((uri, expected) -> assertEquals(expected, forwarded(NORMALIZE, uri), uri));
        // Tomcat, Jetty and Spring drop the parameters and then resolve the "..": a rule on /admin must see it.
        assertEquals("/admin", forwarded(NORMALIZE, "/public/..;/admin"));
        assertEquals("/admin", forwarded(NORMALIZE, "/public/..;jsessionid=1;x/admin"));
        // An escaped dot counts with parameters too, which Envoy leaves to its canonicalizer as "..;x".
        assertEquals("/admin", forwarded(NORMALIZE, "/public/%2e%2E;x/admin"));
        // Names with parameters are names.
        assertEquals("/a/...;x/b", forwarded(NORMALIZE, "/a/...;x/b"));
        assertEquals("/a/..x;y/b", forwarded(NORMALIZE, "/a/..x;y/b"));
        assertEquals("/a/;x/b", forwarded(NORMALIZE, "/a/;x/b"));
        // Without normalize_path, the server resolves them.
        assertEquals("/public/..;/admin", forwarded(MERGE, "/public/..;/admin"));
    }

    @Test
    void backslashesAreSlashesWhenNormalizing() {
        // Envoy's canonicalizer (Chromium's) writes "\" as "/": NormalizeValidPaths has {"/a/..\\c", "/c"}.
        assertEquals("/c", forwarded(NORMALIZE, "/a/..\\c"));
        assertEquals("/admin", forwarded(NORMALIZE, "/public/..\\admin"));
        assertEquals("/a/b/c", forwarded(NORMALIZE, "/a\\b\\c"));
        assertEquals("http://h.test/admin?q=\\..\\", forwarded(NORMALIZE, "http://h.test/x\\..\\admin?q=\\..\\"));
        // An escaped backslash stays escaped ({"/%5c%25", "/%5c%25"}), unless it is unescaped first.
        assertEquals("/%5c%25", forwarded(NORMALIZE, "/%5c%25"));
        PathNormalizer unescape = escaped(PathWithEscapedSlashesAction.UNESCAPE_AND_FORWARD);
        assertEquals("/admin", forwarded(unescape, "/public%5C..%5Cadmin"));
        // Envoy's UnescapeSlashes example, then normalized and merged.
        assertEquals("/z/def", forwarded(unescape, "/x/%2E%2e/z%2f%2Fabc%5C../def"));
        // Without normalize_path, a backslash is left alone, as in Envoy.
        assertEquals("/a\\b", forwarded(MERGE, "/a\\b"));
    }

    @Test
    void aFragmentIsRefused() {
        // Envoy refuses a :path with "#" (http_reject_path_with_fragment, on by default) before
        // normalizing: what follows it would never be normalized.
        PathNormalizer[] normalizers = {NORMALIZE, MERGE, escaped(PathWithEscapedSlashesAction.UNESCAPE_AND_FORWARD)};
        for (PathNormalizer normalizer : normalizers) {
            for (String uri : new String[] {"/a/../b#/../admin", "/a#", "/a?q=1#f", "http://h.test/a#/../admin",
                    "http://h.test#x", "a#b"}) {
                Result result = normalizer.normalize(uri);
                assertEquals(Verdict.REJECT, result.verdict(), uri);
                assertEquals(uri, result.uri(), uri);
            }
        }
    }

    @Test
    void aNulInThePathIsRefusedWhenNormalizing() {
        // Envoy's path_utility_test InvalidPaths, then a literal NUL, which its canonicalizer refuses too.
        for (String uri : new String[] {"/xyz/.%00../abc", "/xyz/%00.%00./abc", "/xyz/AAAAA%%0000/abc", "/a%00",
                "/a\0b", "http://h.test/a/%00?q"}) {
            Result result = NORMALIZE.normalize(uri);
            assertEquals(Verdict.REJECT, result.verdict(), uri);
            assertEquals(uri, result.uri(), uri);
        }
        // Other escapes, and %00 in the query, are not refused.
        assertEquals("/a%01/b%0", forwarded(NORMALIZE, "/a%01/b%0"));
        assertEquals("/a?x=%00", forwarded(NORMALIZE, "/a?x=%00"));
        // Without normalize_path, the server decides.
        assertEquals("/a/%00", forwarded(MERGE, "/a//%00"));
    }

    @Test
    void mergesRunsOfSlashes() {
        assertEquals("/a/b", forwarded(MERGE, "//a///b"));
        assertEquals("/a/b/", forwarded(MERGE, "/a//b//"));
        assertEquals("/", forwarded(MERGE, "///"));
        // Without normalize_path, dot segments stay.
        assertEquals("/a/../b", forwarded(MERGE, "/a//../b"));
        // Normalizing runs first, as in Envoy: "//.." removes the empty segment.
        assertEquals("/a/b", forwarded(BOTH, "/a//../b"));
        assertEquals("/admin", forwarded(BOTH, "//a/..//admin"));
    }

    @Test
    void absoluteFormTargetsHaveOnlyTheirPathNormalized() {
        assertEquals("http://h.test:8080/b?q=/../", forwarded(BOTH, "http://h.test:8080/a/..//b?q=/../"));
        assertEquals("https://h.test/admin", forwarded(NORMALIZE, "https://h.test/x/%2e%2e/admin"));
        // No path, or only a query: nothing to do.
        assertEquals("http://h.test", forwarded(BOTH, "http://h.test"));
        assertEquals("http://h.test?a=/../b", forwarded(BOTH, "http://h.test?a=/../b"));
    }

    @Test
    void targetsWithoutAPathAreRefusedWhenNormalizing() {
        assertEquals("*", forwarded(NORMALIZE, "*"));
        assertEquals(Verdict.REJECT, NORMALIZE.normalize("a/../admin").verdict());
        assertEquals(Verdict.REJECT, NORMALIZE.normalize("example.com:80").verdict());
        // Merging slashes alone leaves them to the server.
        assertEquals("a//b", forwarded(MERGE, "a//b"));
    }

    @Test
    void escapedSlashesAreKeptByDefault() {
        assertEquals("/a%2F..%2Fadmin", forwarded(BOTH, "/a%2F..%2Fadmin"));
        assertEquals("/a%5cb", forwarded(BOTH, "/a%5cb"));
    }

    @Test
    void escapedSlashesCanBeRefused() {
        PathNormalizer reject = escaped(PathWithEscapedSlashesAction.REJECT_REQUEST);
        for (String uri : new String[] {"/a%2Fb", "/a%2fb", "/a%5Cb", "/a%5cb", "http://h.test/a%2F"}) {
            Result result = reject.normalize(uri);
            assertEquals(Verdict.REJECT, result.verdict(), uri);
            assertEquals(uri, result.uri());
        }
        // Only the path counts, and only %2F and %5C.
        assertEquals("/a?next=%2Fhome", forwarded(reject, "/a?next=%2Fhome"));
        assertEquals("/a%2Eb%25%2", forwarded(reject, "/a%2Eb%25%2"));
    }

    @Test
    void escapedSlashesCanBeUnescapedAndRedirected() {
        PathNormalizer redirect = escaped(PathWithEscapedSlashesAction.UNESCAPE_AND_REDIRECT);
        Result result = redirect.normalize("/a%2F..%2Fadmin?x=%2F");
        assertEquals(Verdict.REDIRECT, result.verdict());
        assertEquals("/admin?x=%2F", result.uri());
        assertEquals("/admin?x=%2F", result.location());
        // An absolute-form target is redirected to its path.
        Result absolute = redirect.normalize("http://h.test/a%2fb");
        assertEquals(Verdict.REDIRECT, absolute.verdict());
        assertEquals("http://h.test/a/b", absolute.uri());
        assertEquals("/a/b", absolute.location());
        // With normalize_path, the unescaped backslash is a slash, as Envoy's canonicalizer makes it.
        assertEquals("/a/b", redirect.normalize("/a%5Cb").location());
        PathNormalizer redirectOnly = PathNormalizer.of(false, false, PathWithEscapedSlashesAction.UNESCAPE_AND_REDIRECT);
        assertEquals("/a\\b", redirectOnly.normalize("/a%5Cb").location());
        // Without escaped slashes, a request is normalized and forwarded, not redirected.
        assertEquals("/admin", forwarded(redirect, "/a/../admin"));
    }

    @Test
    void escapedSlashesCanBeUnescapedAndForwarded() {
        assertEquals("/a/b/c", forwarded(escaped(PathWithEscapedSlashesAction.UNESCAPE_AND_FORWARD), "/a%2fb%5Cc"));
        assertEquals("/admin", forwarded(escaped(PathWithEscapedSlashesAction.UNESCAPE_AND_FORWARD), "/a%2F..%2Fadmin"));
        // Unescaping alone, without normalize_path, leaves the dot segments it uncovers.
        PathNormalizer unescapeOnly = PathNormalizer.of(false, false, PathWithEscapedSlashesAction.UNESCAPE_AND_FORWARD);
        assertEquals("/a/../admin", forwarded(unescapeOnly, "/a%2F..%2Fadmin"));
    }

    @Test
    void escapedSlashDetection() {
        assertTrue(PathNormalizer.hasEscapedSlash("%2F"));
        assertTrue(PathNormalizer.hasEscapedSlash("/x%5c"));
        assertFalse(PathNormalizer.hasEscapedSlash("/x%2"));
        assertFalse(PathNormalizer.hasEscapedSlash("/x%3F%2"));
        assertFalse(PathNormalizer.hasEscapedSlash("/x/y"));
        assertEquals("%2", PathNormalizer.unescapeSlashes("%2"));
    }

    @Test
    void actionsParseByShortAndEnvoyNames() {
        for (PathWithEscapedSlashesAction action : PathWithEscapedSlashesAction.values()) {
            assertEquals(action, PathWithEscapedSlashesAction.parse(action.shortName()));
            assertEquals(action, PathWithEscapedSlashesAction.parse(" " + action.name().toLowerCase() + " "));
            assertEquals(action, PathWithEscapedSlashesAction.parse(action.name()));
        }
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                () -> PathWithEscapedSlashesAction.parse("drop"));
        assertTrue(e.getMessage().contains("keep, reject, redirect or unescape"), e.getMessage());
    }
}

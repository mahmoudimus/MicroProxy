package org.microproxy.impl;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.URI;
import java.util.List;
import java.util.Random;
import org.junit.jupiter.api.Test;
import org.microproxy.ReverseRoutes;
import org.microproxy.ReverseRoutes.Route;
import org.microproxy.UpstreamCluster;
import org.microproxy.extras.FlowFilter;
import org.microproxy.http.DefaultHttpRequest;
import org.microproxy.http.HttpMethod;
import org.microproxy.http.HttpRequest;
import org.microproxy.http.HttpVersion;

/** What holds of every path a route makes and every URL it redirects to, whatever a client sends. */
class RouteRewriteTest {

    private static final List<UpstreamCluster> CLUSTERS = List.of(UpstreamCluster.parse("a=http://a.test:80"));
    private static final String[] PIECES = {"/", "//", ".", "..", "%2e", "%2E", "%2F", "%2f", "%5C", "\\", ";", ";x", "a", "x", "y", "api",
        "evil.test", "@", ":", "%", "%0", "0", "a%", "2F", "%00", "%0d%0a", "é", "\"", "<"};

    private static String path(Random random) {
        StringBuilder s = new StringBuilder("/");
        for (int n = random.nextInt(9); n > 0; n--) s.append(PIECES[random.nextInt(PIECES.length)]);
        return s.toString();
    }

    @Test
    void aRewrittenPathIsOneAClientCouldHaveSent() {
        Random random = new Random(20261224);
        int rewritten = 0;
        for (String text : List.of("prefix:/api -> a prefix_rewrite:/", "any -> a prefix_rewrite:/v2/", "any -> a regex_rewrite:^/([^/]*)/(.*)$ substitution:/\\2\\1",
                "any -> a regex_rewrite:x substitution:.", "any -> a regex_rewrite:x substitution:/", "any -> a regex_rewrite:[xy] substitution:2",
                "any -> a regex_rewrite:^/api/ substitution:/", "any -> a regex_rewrite:(.) substitution:\\1", "any -> a regex_rewrite:; substitution:")) {
            RouteTable table = new RouteTable(ReverseRoutes.of(List.of(Route.parse(text, CLUSTERS))), n -> 0, null);
            for (int i = 0; i < 20_000; i++) {
                String sent = path(random);
                HttpRequest r = new DefaultHttpRequest(HttpVersion.HTTP_1_1, HttpMethod.GET, sent + "?q=//x");
                r.headers().set("Host", "h.test");
                if (!(table.route(r, "http") instanceof RouteTable.Matched m)) continue;
                String to = r.uri().substring(0, r.uri().indexOf('?'));
                assertTrue(r.uri().endsWith("?q=//x"), sent);
                String before = r.headers().get("x-envoy-original-path");
                if (before.equals(r.uri())) continue; // (Not changed: as without a rewrite.)
                rewritten++;
                String why = text + ": " + sent + " to " + to;
                assertTrue(to.startsWith("/") && !to.startsWith("//"), why);
                assertEquals(to, FlowFilter.normalizedPath(to), why);
                assertEquals(to, PathNormalizer.removeDotSegments(to), why);
                assertFalse(to.contains("%00") && !before.contains("%00"), why);
                assertTrue(to.chars().allMatch(c -> c >= ' ' && c < 127), why);
            }
        }
        assertTrue(rewritten > 10_000, rewritten + " rewritten");
    }

    /** A path cannot be made into one that takes the memory of many. */
    @Test
    void aRewriteDoesNotMakeAPathGrowWithoutBound() {
        int max = RouteRewrite.MAX_LENGTH;
        // The substitution's own text, a group, what follows the last match, and a prefix: each up to the limit, and one past it.
        Object[][] cases = {
            {"any -> a regex_rewrite:^/x substitution:/" + "b".repeat(1000), "/x" + "a".repeat(max - 1001)},
            {"any -> a regex_rewrite:^/(.*)$ substitution:/\\1\\1", "/" + "a".repeat((max - 1) / 2) + "a"},
            {"any -> a regex_rewrite:^/x substitution:/yy", "/x" + "a".repeat(max - 3)},
            {"any -> a prefix_rewrite:/yy", "/" + "a".repeat(max - 4)},
        };
        for (Object[] c : cases) {
            RouteTable table = new RouteTable(ReverseRoutes.of(List.of(Route.parse((String) c[0], CLUSTERS))), n -> 0, null);
            String path = (String) c[1];
            for (String p : new String[] {path.substring(0, path.length() - 1), path, path + "a"}) {
                HttpRequest r = new DefaultHttpRequest(HttpVersion.HTTP_1_1, HttpMethod.GET, p);
                r.headers().set("Host", "h.test");
                boolean refused = table.route(r, "http") instanceof RouteTable.Refused;
                if (!refused) assertTrue(r.uri().length() <= max, c[0].toString().substring(0, 26) + " made " + r.uri().length());
                if (p.length() < path.length()) assertFalse(refused, c[0].toString().substring(0, 26));
                if (p.length() > path.length()) assertTrue(refused, c[0].toString().substring(0, 26));
            }
        }
    }

    @Test
    void aRedirectStaysOnItsHost() throws Exception {
        Random random = new Random(20261224);
        int redirects = 0;
        for (String text : List.of("any -> https_redirect:true", "any -> strip_query:true https_redirect:true", "any -> prefix_rewrite:/ https_redirect:true",
                "any -> regex_rewrite:^/api substitution: https_redirect:true", "any -> regex_rewrite:/(.*) substitution:/\\1 scheme_redirect:https")) {
            RouteTable table = new RouteTable(ReverseRoutes.of(List.of(Route.parse(text, List.of()))), n -> 0, null);
            for (int i = 0; i < 20_000; i++) {
                String sent = path(random) + (random.nextBoolean() ? "?" + path(random) : "");
                HttpRequest r = new DefaultHttpRequest(HttpVersion.HTTP_1_1, HttpMethod.GET, sent);
                String host = random.nextInt(3) > 0 ? "good.test:8080" : "good.test" + PIECES[random.nextInt(PIECES.length)] + "evil.test";
                r.headers().set("Host", host);
                if (!(table.route(r, "http") instanceof RouteTable.Answered a)) continue;
                redirects++;
                String location = a.location();
                assertTrue(location.chars().allMatch(c -> c > ' ' && c < 127), sent + " to " + location);
                assertTrue(location.matches("https://[a-z0-9._-]+/.*"), sent + " to " + location);
                assertTrue(location.startsWith("https://good.test"), location);
                if (host.equals("good.test:8080")) assertTrue(location.startsWith("https://good.test/"), location);
                // (Escapes a client wrote wrong are its own; what is a URI at all names the host.)
                if (!location.matches(".*%(?![0-9A-Fa-f]{2}).*")) {
                    assertTrue(new URI(location).getRawAuthority().startsWith("good.test"), location);
                }
            }
        }
        assertTrue(redirects > 10_000, redirects + " redirects");
    }
}

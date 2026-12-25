package org.microproxy.impl;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.ArrayDeque;
import java.util.Deque;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.microproxy.ReverseRoutes;
import org.microproxy.ReverseRoutes.RouteBuilder;
import org.microproxy.UpstreamCluster;
import org.microproxy.http.DefaultHttpRequest;
import org.microproxy.http.HttpMethod;
import org.microproxy.http.HttpRequest;
import org.microproxy.http.HttpVersion;

/** A reverse proxy's routes ({@link RouteTable}): which cluster each request goes to, and the path it goes with. */
class RouteTableTest {

    private static final UpstreamCluster A = cluster("a");
    private static final UpstreamCluster B = cluster("b");
    private static final UpstreamCluster REST = cluster("rest");

    private final Deque<Integer> numbers = new ArrayDeque<>();

    private static UpstreamCluster cluster(String name) {
        return UpstreamCluster.builder(name, "http").endpoint(name + ".test", 80).build();
    }

    private static RouteBuilder on() {
        return ReverseRoutes.route();
    }

    private RouteTable table(RouteBuilder... routes) {
        return new RouteTable(ReverseRoutes.of(routes), bound -> numbers.remove(), null);
    }

    private static HttpRequest request(String uri, String host, String... headers) {
        HttpRequest r = new DefaultHttpRequest(HttpVersion.HTTP_1_1, HttpMethod.GET, uri);
        if (host != null) r.headers().set("Host", host);
        for (int i = 0; i < headers.length; i += 2) r.headers().add(headers[i], headers[i + 1]);
        return r;
    }

    /** The cluster a request goes to, {@code -} for no route, {@code 400} when refused. */
    private static String to(RouteTable table, HttpRequest request) {
        return switch (table.route(request, "http")) {
            case RouteTable.Matched m -> m.cluster().name();
            case RouteTable.NoRoute n -> "-";
            case RouteTable.Denied d -> "denied " + d.route() + " " + d.other();
            case RouteTable.Refused r -> "400";
            case RouteTable.Answered a -> a.location();
            case RouteTable.Loop l -> "508";
        };
    }

    @Test
    void theFirstRouteThatMatchesDecides() {
        RouteTable t = table(on().pathPrefix("/api").to(A), on().host("x.test").to(B), on().to(REST));
        assertEquals("a", to(t, request("/api/1", "x.test")));
        assertEquals("b", to(t, request("/", "x.test")));
        assertEquals("rest", to(t, request("/", "y.test")));
        RouteTable reversed = table(on().host("x.test").to(B), on().pathPrefix("/api").to(A));
        assertEquals("b", to(reversed, request("/api/1", "x.test")));
        assertEquals("-", to(reversed, request("/", "y.test")));
    }

    @Test
    void everyConditionOfARouteMustHold() {
        RouteTable t = table(on().host("x.test").pathPrefix("/api").pathRegex(".*/[0-9]+").header("X-Env", "canary")
                .header("X-Any").to(A), on().to(REST));
        assertEquals("a", to(t, request("/api/1", "x.test", "X-Env", "canary", "X-Any", "")));
        assertEquals("rest", to(t, request("/api/1", "y.test", "X-Env", "canary", "X-Any", "")));
        assertEquals("rest", to(t, request("/apis/1", "x.test", "X-Env", "canary", "X-Any", "")));
        assertEquals("rest", to(t, request("/api/x", "x.test", "X-Env", "canary", "X-Any", "")));
        assertEquals("rest", to(t, request("/api/1", "x.test", "X-Env", "Canary", "X-Any", "")));
        assertEquals("rest", to(t, request("/api/1", "x.test", "X-Env", "canary")));
    }

    @Test
    void hostsAreComparedWithoutCasePortOrFinalDot() {
        RouteTable t = table(on().host("X.Test.").to(A));
        for (String host : List.of("x.test", "X.TEST:8080", "x.test.", "x.test.:80")) {
            assertEquals("a", to(t, request("/", host)), host);
        }
        for (String host : List.of("ax.test", "x.test.evil", "a.x.test")) assertEquals("-", to(t, request("/", host)), host);
        assertEquals("-", to(t, request("/", null)));
    }

    @Test
    void aRequestThatNamesTwoHostsIsRefused() {
        RouteTable t = table(on().host("x.test").to(A), on().to(REST));
        HttpRequest two = request("/", "x.test");
        two.headers().add("Host", "y.test");
        assertEquals("400", to(t, two));
        HttpRequest same = request("/", "x.test");
        same.headers().add("Host", "X.test:80");
        assertEquals("a", to(t, same));
    }

    @Test
    void aPrefixMatchesWholeSegmentsAndAPathTheWhole() {
        RouteTable t = table(on().path("/api/status").to(B), on().pathPrefix("/api/").to(A), on().path("/").to(REST));
        assertEquals("b", to(t, request("/api/status?x=/other", "x")));
        assertEquals("a", to(t, request("/api/status/", "x")));
        assertEquals("a", to(t, request("/api", "x")));
        assertEquals("a", to(t, request("/api?q", "x")));
        assertEquals("-", to(t, request("/apis", "x")));
        assertEquals("rest", to(t, request("/?q", "x")));
        assertEquals("a", to(table(on().pathPrefix("/").to(A)), request("/anything", "x")));
        // OPTIONS * has no path.
        HttpRequest options = request("*", "x").setMethod(HttpMethod.OPTIONS);
        assertEquals("-", to(table(on().pathPrefix("/").to(A)), options));
        assertEquals("a", to(table(on().to(A)), options));
    }

    @Test
    void aRepeatedHeaderHasNoOneValue() {
        RouteTable t = table(on().header("X-Env", "canary").to(A), on().header("X-Env").to(B), on().to(REST));
        assertEquals("a", to(t, request("/", "x", "x-env", "canary")));
        assertEquals("b", to(t, request("/", "x", "X-Env", "canary", "X-Env", "stable")));
        assertEquals("b", to(t, request("/", "x", "X-Env", "canary", "X-Env", "canary")));
        assertEquals("rest", to(t, request("/", "x")));
    }

    @Test
    void pathsAreMatchedNormalizedAndGoOnSo() {
        RouteTable t = table(on().pathPrefix("/admin").to(A), on().to(REST));
        for (String uri : List.of("/x/../admin", "/%61dmin", "/x/%2e%2E/admin", "/./admin")) {
            HttpRequest r = request(uri + "?q=/../1", "x");
            assertEquals("a", to(t, r), uri);
            assertEquals("/admin?q=/../1", r.uri(), uri);
        }
        // One another route decides goes on as the routes saw it too.
        HttpRequest out = request("/admin/../public", "x");
        assertEquals("rest", to(t, out));
        assertEquals("/public", out.uri());
        // Without a route that looks at paths, they are left alone.
        HttpRequest raw = request("/a/../b", "x");
        assertEquals("rest", to(table(on().to(REST)), raw));
        assertEquals("/a/../b", raw.uri());
    }

    @Test
    void aPathWhoseRouteDependsOnHiddenSlashesIsRefused() {
        RouteTable t = table(on().pathPrefix("/admin").to(A), on().to(REST));
        for (String uri : List.of("/x%2F..%2fadmin", "/x/..%5cadmin", "/x\\..\\admin", "/admin%2Fusers", "/admin/..%2Fpublic")) {
            assertEquals("400", to(t, request(uri, "x")), uri);
        }
        // The same route either way: let through, as it was.
        HttpRequest file = request("/files/a%2Fb", "x");
        assertEquals("rest", to(t, file));
        assertEquals("/files/a%2Fb", file.uri());
        assertEquals("a", to(t, request("/admin/a%2Fb", "x")));
    }

    @Test
    void aPathTooCostlyToMatchIsRefused() {
        RouteTable t = table(on().pathRegex("(/a+)+b").to(A), on().to(REST));
        assertEquals("a", to(t, request("/aaa/ab", "x")));
        // Backtracks through every way to split the path in five.
        assertEquals("400", to(table(on().pathRegex("/.*.*.*.*.*b").to(A)), request("/" + "a".repeat(200), "x")));
        // Recurses once for each repetition of the group.
        assertEquals("400", to(table(on().pathRegex("/(?:a|b)*c").to(A)), request("/" + "ab".repeat(200_000), "x")));
    }

    /** A target that is no path would pass by the routes that look at one. */
    @Test
    void aTargetThatIsNoPathIsRefused() {
        RouteTable paths = table(on().pathPrefix("/admin").to(A), on().to(REST));
        RouteTable hosts = table(on().host("x").to(A), on().to(REST));
        for (String target : List.of("admin", "ftp://x/admin", "http://x/admin", "http://x", "?q", "#/admin", "/admin#x", "/?q#x", "*", "**",
                "\\admin")) {
            assertEquals("400", to(paths, request(target, "x")), target);
            assertEquals("400", to(hosts, request(target, "x")), target);
        }
        HttpRequest options = request("*", "x").setMethod(HttpMethod.OPTIONS);
        assertEquals("rest", to(paths, options));
        assertEquals("a", to(hosts, options));
        assertEquals("*", options.uri());
        assertEquals("400", to(paths, request("admin", "x").setMethod(HttpMethod.OPTIONS)));
    }

    @Test
    void weightsMayAddUpPastAnInt() {
        RouteBuilder route = on();
        for (int i = 0; i < 2_200; i++) route.to(cluster("c" + i), UpstreamCluster.MAX_WEIGHT);
        RouteTable t = new RouteTable(ReverseRoutes.of(route), bound -> bound - 1, null);
        assertEquals("c2199", to(t, request("/", "x")));
        t = new RouteTable(ReverseRoutes.of(route), bound -> bound / 2, null);
        assertEquals("c1100", to(t, request("/", "x")));
    }

    @Test
    void clustersShareARoutesRequestsByWeight() {
        RouteTable t = table(on().to(A, 2).to(B, 0).to(REST, 1));
        numbers.addAll(List.of(0, 1, 2));
        StringBuilder to = new StringBuilder();
        for (int i = 0; i < 3; i++) to.append(to(t, request("/", "x"))).append(' ');
        assertEquals("a a rest ", to.toString());
    }

    @Test
    void routesToOneClusterShareItsTurns() {
        UpstreamCluster two = UpstreamCluster.builder("two", "http").endpoint("e0", 80).endpoint("e1", 80).build();
        RouteTable t = table(on().host("x").to(two), on().to(two));
        RouteTable.Matched x = assertInstanceOf(RouteTable.Matched.class, t.route(request("/", "x"), "http"));
        RouteTable.Matched y = assertInstanceOf(RouteTable.Matched.class, t.route(request("/", "y"), "http"));
        assertTrue(x.cluster() == y.cluster());
    }
}

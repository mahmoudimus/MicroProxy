package org.microproxy.impl;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.lang.reflect.Modifier;
import java.time.Duration;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.function.Consumer;
import java.util.stream.Collectors;
import org.junit.jupiter.api.Test;
import org.microproxy.HashPolicy;
import org.microproxy.RetryPolicy;
import org.microproxy.ReverseRoutes;
import org.microproxy.UpstreamCluster;

/**
 * A request that waits as a reload changes its route goes on only if the route does all the same ({@link RouteTable#doesTheSame}).
 * So each part of a route and of a cluster is here, as one that counts or as one that does not, with the reason: whoever adds
 * another is to say which it is.
 */
class RouteChangesTest {

    /** Another value of one part, and why a request may go on though it has changed; null if it may not. */
    private record Part(String cluster, Consumer<ReverseRoutes.RouteBuilder> change, String harmless) {}

    private static final String CLUSTER = "web=http://127.0.0.1:1";

    private static Part route(Consumer<ReverseRoutes.RouteBuilder> change) {
        return new Part(null, change, null);
    }

    private static Part harmless(String why, Consumer<ReverseRoutes.RouteBuilder> change) {
        return new Part(null, change, why);
    }

    private static final Map<String, Part> ROUTE = Map.ofEntries(
            // Its conditions: with others it is another route.
            Map.entry("scheme", route(r -> r.scheme("https"))),
            Map.entry("host", route(r -> r.host("a.test"))),
            Map.entry("path", route(r -> r.path("/a"))),
            Map.entry("pathPrefix", route(r -> r.pathPrefix("/a"))),
            Map.entry("pathRegex", route(r -> r.pathRegex("/a.*"))),
            Map.entry("headers", route(r -> r.header("x-a", "1"))),
            // What it does.
            Map.entry("clusters", route(r -> r.to(UpstreamCluster.parse("more=http://127.0.0.1:3")))),
            Map.entry("retryPolicy", route(r -> r.retryPolicy(RetryPolicy.builder().retryOn(RetryPolicy.RetryOn.FIVE_XX).build()))),
            Map.entry("maxStreamDuration", route(r -> r.maxStreamDuration(Duration.ofSeconds(9)))),
            Map.entry("hashPolicies", route(r -> r.hashPolicy(HashPolicy.header("x-a")))),
            Map.entry("jwt", route(r -> r.jwt("id"))),
            Map.entry("jwtClientChooses", harmless("says that the routes are meant so, and changes no request", r -> r.jwtClientChooses(true))),
            Map.entry("pathRewrite", route(r -> r.pathRewrite(ReverseRoutes.PathRewrite.prefix("/b")))),
            Map.entry("hostRewriteLiteral", route(r -> r.hostRewriteLiteral("a.test"))),
            Map.entry("autoHostRewrite", route(r -> r.autoHostRewrite(false))),
            Map.entry("redirect", route(r -> r.redirect(ReverseRoutes.redirect().withHost("b.test")))),
            Map.entry("directResponse", route(r -> r.directResponse(200, "ok"))),
            Map.entry("requestHeadersToRemove", route(r -> r.requestHeadersToRemove("x-a"))),
            Map.entry("requestHeadersToAdd", route(r -> r.requestHeadersToAdd("x-a", "1"))),
            Map.entry("responseHeadersToRemove", route(r -> r.responseHeadersToRemove("x-a"))),
            Map.entry("responseHeadersToAdd", route(r -> r.responseHeadersToAdd("x-a", "1"))));

    private static Part cluster(String cluster) {
        return new Part(cluster, null, null);
    }

    private static Part harmless(String why, String cluster) {
        return new Part(cluster, null, why);
    }

    private static final String MEMBERS = "says which members there are, and a request goes to one there is";
    private static final String CHOICE = "says which member is chosen, which is done anew";

    private static final Map<String, Part> CLUSTERS = Map.ofEntries(
            Map.entry("name", cluster("web2=http://127.0.0.1:1 balance:ring_hash")),
            Map.entry("scheme", cluster("web=https://127.0.0.1:1 balance:ring_hash")),
            Map.entry("loadBalancing", cluster("web=http://127.0.0.1:1")),
            Map.entry("connectTimeout", cluster("web=http://127.0.0.1:1 balance:ring_hash connect_timeout_ms:900")),
            Map.entry("endpoints", harmless(MEMBERS, "web=http://127.0.0.1:2 balance:ring_hash")),
            Map.entry("discovery", harmless(MEMBERS, "web=http://127.0.0.1:1 balance:ring_hash discovery:strict_dns")),
            Map.entry("dnsRefresh", harmless(MEMBERS, "web=http://127.0.0.1:1 balance:ring_hash discovery:strict_dns dns_refresh_ms:9000")),
            Map.entry("dnsFamily", harmless(MEMBERS, "web=http://127.0.0.1:1 balance:ring_hash discovery:strict_dns dns_family:v4_only")),
            Map.entry("healthCheck", harmless(CHOICE, "web=http://127.0.0.1:1 balance:ring_hash health_check:type=http,path=/h")),
            Map.entry("healthyPanicThreshold",
                    harmless(CHOICE, "web=http://127.0.0.1:1 balance:ring_hash health_check:type=http,path=/h healthy_panic_threshold:9")),
            Map.entry("minimumRingSize", harmless(CHOICE, "web=http://127.0.0.1:1 balance:ring_hash minimum_ring_size:99")),
            Map.entry("maximumRingSize", harmless(CHOICE, "web=http://127.0.0.1:1 balance:ring_hash maximum_ring_size:9999")),
            Map.entry("maglevTableSize", new Part("web=http://127.0.0.1:1 balance:maglev maglev_table_size:1009", null, CHOICE)));

    private static Set<String> parts(Class<?> of) {
        return Arrays.stream(of.getDeclaredFields()).filter(f -> !Modifier.isStatic(f.getModifiers()) && !f.isSynthetic())
                .map(java.lang.reflect.Field::getName).collect(Collectors.toCollection(TreeSet::new));
    }

    @Test
    void everyPartIsHere() {
        assertEquals(parts(ReverseRoutes.Route.class), new TreeSet<>(ROUTE.keySet()));
        assertEquals(parts(UpstreamCluster.class), new TreeSet<>(CLUSTERS.keySet()));
        // (The weight is in aWeightCounts.)
        assertEquals(Set.of("cluster", "weight"), parts(ReverseRoutes.WeightedCluster.class));
        // (Compared one by one, as an expression counts by its text.)
        assertEquals(Set.of("prefix", "regex", "substitution"), parts(ReverseRoutes.PathRewrite.class));
    }

    /** Whether a request on the only route of {@code before} may go on by {@code after}. */
    private static boolean goesOn(ReverseRoutes before, ReverseRoutes after) {
        assertNotEquals(before, after, "nothing has changed");
        assertTrue(new RouteTable(before, n -> 0, null).doesTheSame(before.routes().getFirst()));
        return new RouteTable(after, n -> 0, null).doesTheSame(before.routes().getFirst());
    }

    private static ReverseRoutes routes(Consumer<ReverseRoutes.RouteBuilder> change, UpstreamCluster cluster, int weight) {
        ReverseRoutes.RouteBuilder r = ReverseRoutes.route();
        change.accept(r);
        // (One that answers by itself has no cluster.)
        ReverseRoutes.Route made = answers(change) ? r.build() : r.to(cluster, weight).build();
        return ReverseRoutes.of(List.of(made));
    }

    private static boolean answers(Consumer<ReverseRoutes.RouteBuilder> change) {
        return change == ROUTE.get("redirect").change() || change == ROUTE.get("directResponse").change();
    }

    @Test
    void aPartOfTheRouteCountsOrIsHarmless() {
        UpstreamCluster web = UpstreamCluster.parse(CLUSTER + " balance:ring_hash");
        ReverseRoutes before = routes(r -> { }, web, 1);
        Map<String, Boolean> goesOn = new HashMap<>();
        ROUTE.forEach((name, p) -> goesOn.put(name, goesOn(before, routes(p.change(), web, 1))));
        assertEquals(expected(ROUTE), goesOn);
    }

    @Test
    void aPartOfTheClusterCountsOrIsHarmless() {
        Map<String, Boolean> goesOn = new HashMap<>();
        CLUSTERS.forEach((name, p) -> {
            String balance = name.equals("maglevTableSize") ? " balance:maglev" : " balance:ring_hash";
            ReverseRoutes before = routes(r -> { }, UpstreamCluster.parse(CLUSTER + balance), 1);
            goesOn.put(name, goesOn(before, routes(r -> { }, UpstreamCluster.parse(p.cluster()), 1)));
        });
        assertEquals(expected(CLUSTERS), goesOn);
    }

    @Test
    void aWeightCounts() {
        UpstreamCluster web = UpstreamCluster.parse(CLUSTER);
        assertEquals(false, goesOn(routes(r -> { }, web, 1), routes(r -> { }, web, 2)));
    }

    /** The same routes read again, with expressions that are other objects. */
    @Test
    void whatIsReadAgainIsTheSame() {
        List<ReverseRoutes> read = java.util.stream.Stream.generate(() -> ReverseRoutes.of(ReverseRoutes.route().pathRegex("/a(.*)")
                .pathRewrite(ReverseRoutes.PathRewrite.regex("/a(.*)", "/b\\1")).to(UpstreamCluster.parse(CLUSTER)))).limit(2).toList();
        assertTrue(new RouteTable(read.get(1), n -> 0, null).doesTheSame(read.get(0).routes().getFirst()));
        assertEquals(false, goesOn(read.get(0), ReverseRoutes.of(ReverseRoutes.route().pathRegex("/a(.*)")
                .pathRewrite(ReverseRoutes.PathRewrite.regex("/a(.*)", "/c\\1")).to(UpstreamCluster.parse(CLUSTER)))));
    }

    private static Map<String, Boolean> expected(Map<String, Part> parts) {
        return parts.entrySet().stream().collect(Collectors.toMap(Map.Entry::getKey, e -> e.getValue().harmless() != null));
    }
}

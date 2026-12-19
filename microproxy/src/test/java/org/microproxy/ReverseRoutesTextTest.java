package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.microproxy.ReverseRoutes.route;

import java.time.Duration;
import java.util.List;
import java.util.Random;
import java.util.regex.Pattern;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.microproxy.ReverseRoutes.HashPolicy;
import org.microproxy.ReverseRoutes.Route;
import org.microproxy.UpstreamCluster.LoadBalancing;

/** The text forms of clusters and routes: all the API can build is written and read back, and mistakes are named. */
class ReverseRoutesTextTest {

    private static final UpstreamCluster API = UpstreamCluster.parse("api=http://a.test:80");
    private static final UpstreamCluster CANARY = UpstreamCluster.parse("canary=http://c.test:80");
    private static final UpstreamCluster RING = UpstreamCluster.parse("ring=http://r1.test:80,r2.test:80 balance:ring_hash");
    private static final UpstreamCluster MAGLEV = UpstreamCluster.parse("mag=http://m1.test:80,m2.test:80 balance:maglev");
    private static final List<UpstreamCluster> CLUSTERS = List.of(API, CANARY, RING, MAGLEV);

    private static Route parse(String text) {
        return Route.parse(text, CLUSTERS);
    }

    private static void same(Route expected, Route actual) {
        assertEquals(expected.host(), actual.host());
        assertEquals(expected.path(), actual.path());
        assertEquals(expected.pathPrefix(), actual.pathPrefix());
        assertEquals(expected.pathRegex().map(Pattern::pattern), actual.pathRegex().map(Pattern::pattern));
        assertEquals(expected.headers(), actual.headers());
        assertEquals(expected.clusters(), actual.clusters());
        assertEquals(expected.hashPolicies(), actual.hashPolicies());
    }

    // ---- clusters ------------------------------------------------------------------------------------

    @Test
    void aClusterIsReadFromItsText() {
        assertEquals(UpstreamCluster.builder("api", "http").endpoint("10.0.0.1", 8080, 3).endpoint("fd00::2", 8081)
                        .endpoint("fe80::1", 1, 1_000_000).loadBalancing(LoadBalancing.LEAST_REQUEST).build(),
                UpstreamCluster.parse(" api = HTTP://10.0.0.1:8080*3 , [fd00::2]:8081,[fe80::1]:1*1000000"
                        + "\tbalance:Least_Request "));
        assertEquals(UpstreamCluster.builder("a.b-c_1", "h2c").endpoint("x.test", 65535).build(),
                UpstreamCluster.parse("a.b-c_1=h2c://x.test:65535 balance:round_robin"));
    }

    @Test
    void everyClusterIsWrittenAndReadBack() {
        for (String scheme : List.of("http", "https", "h2c")) {
            for (LoadBalancing policy : LoadBalancing.values()) {
                UpstreamCluster cluster = UpstreamCluster.builder("c.1", scheme).endpoint("::1", 80, 2)
                        .endpoint("x_y.test", 443).loadBalancing(policy).build();
                assertEquals(cluster, UpstreamCluster.parse(cluster.toString()), cluster.toString());
            }
        }
        assertEquals("c=http://[::1]:80*2,b:81 balance:random", UpstreamCluster.builder("c", "http")
                .endpoint("::1", 80, 2).endpoint("b", 81).loadBalancing(LoadBalancing.RANDOM).build().toString());
    }

    @ParameterizedTest
    @CsvSource(delimiter = '|', value = {
        "''                              | expected <name>=<scheme>://",
        "api                             | expected <name>=<scheme>://",
        "http://a:80                     | expected <name>=<scheme>://",
        "api=a:80                        | expected <name>=<scheme>://",
        "=http://a:80                    | a cluster's name is",
        ".api=http://a:80                | a cluster's name is",
        "api=tcp://a:80                  | unsupported scheme for the cluster api: tcp",
        "api=http://                     | an endpoint is <host>:<port>",
        "api=http://a                    | an endpoint is <host>:<port>, with an IPv6 address in brackets: \"a\"",
        "api=http://a:80,                | an endpoint is <host>:<port>, with an IPv6 address in brackets: \"\"",
        "api=http://a:80,,b:80           | an endpoint is <host>:<port>",
        "api=http://:80                  | an endpoint's host is",
        "api=http://::1:80               | an IPv6 address, and nothing else, is in brackets: \"::1:80\"",
        "api=http://[a]:80               | an IPv6 address, and nothing else, is in brackets: \"[a]:80\"",
        "api=http://[foo:bar:baz]:80     | not an IPv6 address: \"foo:bar:baz\"",
        "api=http://[::1::2]:80          | not an IPv6 address: \"::1::2\"",
        "api=http://[::1%]:80            | an endpoint cannot carry an IPv6 zone: \"::1%\"",
        "api=http://[fe80::1%eth0]:80    | an endpoint cannot carry an IPv6 zone: \"fe80::1%eth0\"",
        "api=http://[1.2.3.4%::]:80      | an endpoint cannot carry an IPv6 zone: \"1.2.3.4%::\"",
        "api=http://[%eth0]:80           | an IPv6 address, and nothing else, is in brackets",
        "api=http://a%eth0:80            | an endpoint cannot carry an IPv6 zone: \"a%eth0\"",
        "api=http://[::1]                | an endpoint is <host>:<port>",
        "api=http://[::1]80              | an endpoint is <host>:<port>",
        "api=http://[::1:80              | an endpoint is <host>:<port>",
        "api=http://a:80/x               | invalid port: \"80/x\"",
        "api=http://a:+80                | invalid port: \"+80\"",
        "api=http://a:0                  | invalid endpoint port: 0",
        "api=http://a:65536              | invalid endpoint port: 65536",
        "api=http://a:99999999999        | invalid port: \"99999999999\"",
        "api=http://a:80*                | invalid weight: \"\"",
        "api=http://a:80*0               | an endpoint's weight is 1 to 1000000: 0",
        "api=http://a:80*1000001         | an endpoint's weight is 1 to 1000000: 1000001",
        "api=http://a:80*2*3             | invalid weight: \"2*3\"",
        "api=http://a:80,A:80            | has the endpoint A:80 twice",
        "api=http://a:80,http://b:80     | the scheme is given once, before the first endpoint: \"http://b:80\"",
        "api=http://a:80 b:80            | \"b:80\" is not an option",
        "api=http://a:80 balance:        | unknown balance: \"\"",
        "api=http://a:80 balance:hash    | unknown balance: \"hash\" (expected round_robin, least_request, random, ring_hash or maglev)",
        "api=http://a:80 balance:random balance:random | balance is given twice",
        "api=http://a:80 minimum_ring_size:1024 | apply only to balance:ring_hash",
        "api=http://a:80 balance:maglev maximum_ring_size:1024 | apply only to balance:ring_hash",
        "api=http://a:80 balance:ring_hash maglev_table_size:101 | applies only to balance:maglev",
        "api=http://a:80 balance:ring_hash minimum_ring_size:0 | minimum_ring_size is 1 to 8388608",
        "api=http://a:80 balance:ring_hash maximum_ring_size:8388609 | maximum_ring_size is 1 to 8388608",
        "api=http://a:80 balance:ring_hash minimum_ring_size:2000000 | exceeds maximum_ring_size (1048576)",
        "api=http://a:80 balance:ring_hash minimum_ring_size:2048 maximum_ring_size:1024 | exceeds maximum_ring_size (1024)",
        "api=http://a:80,b:80,c:80 balance:ring_hash minimum_ring_size:1 maximum_ring_size:2 | smaller than the 3 endpoints",
        "api=http://a:80 balance:ring_hash minimum_ring_size:1024 minimum_ring_size:2048 | minimum_ring_size is given twice",
        "api=http://a:80 balance:maglev maglev_table_size:100 | must be a prime number",
        "api=http://a:80 balance:maglev maglev_table_size:1 | must be a prime number",
        "api=http://a:80 balance:maglev maglev_table_size:5000017 | must be a prime number from 2 to 5000011",
        "api=http://a:80,b:80,c:80 balance:maglev maglev_table_size:2 | smaller than the 3 endpoints",
        "api=http://a:80 balance:maglev maglev_table_size:101 maglev_table_size:103 | maglev_table_size is given twice",
    })
    void aClustersMistakesAreNamed(String text, String problem) {
        refused(() -> UpstreamCluster.parse(text), "the cluster \"" + text + "\": ", problem);
    }

    @ParameterizedTest
    @ValueSource(strings = {"a,b", "a*2", "a b", "a;b", "a=b", "a\"b", "\u00e9.test", "", "a\n", "fe80::1%eth0",
        "1.2.3.4%::"})
    void anEndpointsHostHasNoneOfTheTextsOwnCharacters(String host) {
        // (Nor an IPv6 zone, which the builder refuses too: its connections would go nowhere.)
        assertThrows(IllegalArgumentException.class, () -> new UpstreamCluster.Endpoint(host, 80, 1));
    }

    private static void refused(org.junit.jupiter.api.function.Executable parse, String start, String problem) {
        String message = assertThrows(IllegalArgumentException.class, parse).getMessage();
        assertTrue(message.startsWith(start) && message.contains(problem), message);
    }

    // ---- routes --------------------------------------------------------------------------------------

    @Test
    void aRouteIsReadFromItsText() {
        same(route().host("a.example").pathPrefix("/api").header("X-Env", "canary").header("X-Any").to(API, 95)
                .to(CANARY, 5).build(), parse("  host:A.example. prefix:/api/\theader:X-Env=canary header:X-Any  ->"
                + " api*95 ,CANARY * 5 "));
        same(route().path("/status/").to(API).build(), parse("path:/status/ -> api"));
        same(route().to(API, 0).to(CANARY, 1).build(), parse("any -> api*0, canary"));
        same(route().header("X-Empty", "").header("X=Y".substring(0, 1), "a=b").to(API).build(),
                parse("header:X-Empty= header:X=a=b -> api"));
    }

    @Test
    void aValueWithWhiteSpaceIsQuotedAndNothingElseIsSpecial() {
        same(route().pathRegex("/a b,c=d -> \"e\"\\.[0-9]{1,2}\\\\").to(API).build(),
                parse("regex:\"/a b,c=d -> \"\"e\"\"\\.[0-9]{1,2}\\\\\" -> api"));
        // Without white space, commas, equals signs, arrows, quotes and backslashes need no quotes.
        same(route().pathRegex("/a,b=c->d\"\\.e").to(API).build(), parse("regex:/a,b=c->d\"\\.e -> api"));
        same(route().header("X", "Mozilla/5.0 (a, \"b\") -> c").to(API).build(),
                parse("header:X=\"Mozilla/5.0 (a, \"\"b\"\") -> c\" -> api"));
        same(route().host("a.test").path("/x").to(API).build(), parse("host:\"a.test\" path:\"/x\" -> api"));
        same(route().pathRegex("").header("X", "\"").to(API).build(), parse("regex:\"\" header:X=\"\"\"\" -> api"));
    }

    @Test
    void everyRouteIsWrittenAndReadBack() {
        assertEquals("host:a.test path:/p prefix:/ regex:\"a b\" header:X header:Y= header:Z=\"\"\"\" -> api*2".replace(
                "Y= ", "Y=\"\" "), route().host("a.test").path("/p").pathPrefix("/").pathRegex("a b").header("X")
                .header("Y", "").header("Z", "\"").to(API, 2).build().toString());
        Random random = new Random(255);
        String alphabet = "ab/\\\"\" \t\n,=:*->.+\u00a0\u2003\u00e9";
        for (int i = 0; i < 5000; i++) {
            StringBuilder value = new StringBuilder();
            for (int n = random.nextInt(9); n > 0; n--) value.append(alphabet.charAt(random.nextInt(alphabet.length())));
            ReverseRoutes.RouteBuilder b = route().header("X-" + i % 3, value.toString().strip())
                    .pathRegex(Pattern.quote(value.toString()));
            if (random.nextBoolean()) b.host("h.test");
            if (random.nextBoolean()) b.path("/a,b=*;'()@:$&!+/");
            if (random.nextBoolean()) b.pathPrefix("/a%20b");
            if (random.nextBoolean()) b.to(CANARY, random.nextInt(3));
            Route built = b.to(API, 1 + random.nextInt(3)).build();
            same(built, parse(built.toString()));
            // An expression as it is, where it is one.
            try {
                built = route().pathRegex(value.toString()).to(API).build();
            } catch (IllegalArgumentException e) {
                continue;
            }
            same(built, parse(built.toString()));
        }
    }

    @ParameterizedTest
    @CsvSource(delimiter = '|', quoteCharacter = '`', value = {
        "``                         | no \"->\" with white space around it",
        "api                        | \"api\" is not a condition (expected host:<host>",
        "host:a.test                | no \"->\" with white space around it",
        "host:a.test->api           | a route's host is not a host name (letters, digits, '-', '_' and dots): \"a.test->api\"",
        "any ->api                  | \"->api\" is not a condition",
        "-> api                     | no condition before the arrow; a route for every request is \"any -> <cluster>\"",
        "any host:a.test -> api     | any stands alone",
        "any any -> api             | any is given twice",
        "any: -> api                | \"any:\" is not a condition",
        "header -> api              | \"header\" is not a condition",
        "Host:a.test -> api         | \"Host:\" is not a condition",
        "method:GET -> api          | \"method:\" is not a condition",
        "host:a.test host:b.test -> api | host is given twice",
        "path:/a path:/b -> api     | path is given twice",
        "prefix:/a prefix:/b -> api | prefix is given twice",
        "regex:/a regex:/b -> api   | regex is given twice",
        "host: -> api               | host has no value",
        "regex: /a -> api           | regex has no value",
        "host:a.test:80 -> api      | a route's host is not a host name",
        "path:status -> api         | a route's path must be",
        "prefix:/a/../b -> api      | a route's path prefix has a . or .. segment",
        "regex:( -> api             | a route's path expression is invalid",
        "regex:\"/a b -> api        | the quoted value of regex has no closing quote",
        "regex:\"/a\"b -> api       | the quoted value of regex goes on after its closing quote",
        "header:X=\"a -> api        | the quoted value of header:X has no closing quote",
        "header: -> api             | not a header name: \"\"",
        "header:Host=a -> api       | match the Host header with host(...)",
        "header:X=a b -> api        | \"b\" is not a condition",
        "header:X=\" a\" -> api     | a header's value has no white space around it",
        "any ->                     | a cluster's name is missing after the arrow",
        "any -> api,                | a cluster's name is missing after the arrow",
        "any -> *2                  | a cluster's name is missing after the arrow",
        "any -> web                 | no cluster is named \"web\" (there are: api, canary, ring, mag)",
        "any -> api canary          | no cluster is named \"api canary\"",
        "any -> api*                | invalid weight: \"\"",
        "any -> api*-1              | invalid weight: \"-1\"",
        "any -> api*1000001         | a cluster's weight in a route is 0 to 1000000: 1000001",
        "any -> api*0               | every cluster of a route has the weight 0",
        "any -> api, API            | a route names a cluster twice",
        "any -> api hash:header=X-User | needs a ring_hash or maglev cluster with positive weight",
        "any -> api*50, canary*50 hash:source_ip | needs a ring_hash or maglev cluster with positive weight",
        "any -> ring*0, api*100 hash:source_ip | needs a ring_hash or maglev cluster with positive weight",
        "any -> ring hash:          | hash policy is empty",
        "any -> ring hash:foo=bar   | unknown hash policy",
        "any -> ring hash:source_ip,extra | unexpected option on source_ip hash policy",
        "any -> ring hash:header=X,terminal,terminal | header hash policy gives terminal twice",
        "any -> ring hash:cookie=sid,path=/api | cookie path requires ttl",
        "any -> ring hash:cookie=sid,ttl=60 | cookie ttl needs a whole number and unit",
        "any -> ring hash:cookie=sid,ttl=60s,ttl=30s | cookie hash policy gives ttl twice",
        "any -> ring hash:cookie=sid,ttl=60s,path=relative | invalid cookie path",
        "any -> ring hash:query=a&b | invalid query parameter name",
        "any -> ring foo:bar        | \"foo:bar\" is not an option",
    })
    void aRoutesMistakesAreNamed(String text, String problem) {
        refused(() -> parse(text), "the route \"" + text + "\": ", problem);
    }

    @Test
    void ringHashAndMaglevClusterOptionsRoundTrip() {
        UpstreamCluster customRing = UpstreamCluster.builder("r", "http")
                .endpoint("a.test", 80).endpoint("b.test", 80)
                .loadBalancing(LoadBalancing.RING_HASH)
                .minimumRingSize(2_048)
                .maximumRingSize(UpstreamCluster.MAX_RING_SIZE)
                .build();
        assertEquals("r=http://a.test:80,b.test:80 balance:ring_hash minimum_ring_size:2048 maximum_ring_size:8388608",
                customRing.toString());
        assertEquals(customRing, UpstreamCluster.parse(customRing.toString()));

        UpstreamCluster customMaglev = UpstreamCluster.builder("m", "http")
                .endpoint("a.test", 80).endpoint("b.test", 80)
                .loadBalancing(LoadBalancing.MAGLEV)
                .maglevTableSize(1009)
                .build();
        assertEquals("m=http://a.test:80,b.test:80 balance:maglev maglev_table_size:1009", customMaglev.toString());
        assertEquals(customMaglev, UpstreamCluster.parse(customMaglev.toString()));
    }

    @Test
    void routeHashPoliciesParseRoundTripAndAllowMixedWeightedClusters() {
        Route full = route()
                .pathPrefix("/api")
                .hashPolicy(HashPolicy.header("X-User-Id", true))
                .hashPolicy(HashPolicy.cookie("sid", Duration.ofHours(1), "/api"))
                .hashPolicy(HashPolicy.cookie("sess", Duration.ZERO))
                .hashPolicy(HashPolicy.cookie("ro"))
                .hashPolicy(HashPolicy.queryParameter("tenant"))
                .hashPolicy(HashPolicy.sourceIp(true))
                .to(RING, 80)
                .to(API, 20)
                .build();
        String expected = "prefix:/api -> ring*80, api*20"
                + " hash:header=X-User-Id,terminal"
                + " hash:cookie=sid,ttl=3600s,path=/api"
                + " hash:cookie=sess,ttl=0s"
                + " hash:cookie=ro"
                + " hash:query=tenant"
                + " hash:source_ip,terminal";
        assertEquals(expected, full.toString());
        same(full, parse(full.toString()));
        // Shorthand duration units (1h, 5m, 1d, 0) parse to whole seconds.
        same(route().hashPolicy(HashPolicy.cookie("c", Duration.ofDays(1))).to(MAGLEV).build(),
                parse("any -> mag hash:cookie=c,ttl=1d"));
        same(route().hashPolicy(HashPolicy.cookie("c", Duration.ofMinutes(5))).to(MAGLEV).build(),
                parse("any -> mag hash:cookie=c,ttl=5m"));
        same(route().hashPolicy(HashPolicy.cookie("c", Duration.ZERO)).to(MAGLEV).build(),
                parse("any -> mag hash:cookie=c,ttl=0"));
    }

    @Test
    void aNameOfSeveralClustersInAnyCaseIsRefused() {
        List<UpstreamCluster> clusters = List.of(UpstreamCluster.parse("api=http://a.test:80"),
                UpstreamCluster.parse("API=http://b.test:80"));
        refused(() -> Route.parse("any -> Api", clusters), "the route \"any -> Api\": ",
                "the name \"Api\" is several clusters': api, API");
        assertEquals("any -> api",
                Route.parse("any -> api", List.of(clusters.getFirst(), clusters.getFirst())).toString());
    }

    @Test
    void aRouteWithoutClustersToNameSaysSo() {
        refused(() -> Route.parse("any -> api", List.of()), "the route", "no cluster is named \"api\" (there are none)");
    }
}

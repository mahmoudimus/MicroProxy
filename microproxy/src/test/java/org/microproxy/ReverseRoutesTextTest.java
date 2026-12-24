package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.microproxy.ReverseRoutes.route;

import java.util.List;
import java.util.Random;
import java.util.regex.Pattern;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.microproxy.ReverseRoutes.Route;
import org.microproxy.UpstreamCluster.LoadBalancing;

/** The text forms of clusters and routes: all the API can build is written and read back, and mistakes are named. */
class ReverseRoutesTextTest {

    private static final UpstreamCluster API = UpstreamCluster.parse("api=http://a.test:80");
    private static final UpstreamCluster CANARY = UpstreamCluster.parse("canary=http://c.test:80");
    private static final List<UpstreamCluster> CLUSTERS = List.of(API, CANARY);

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
        assertEquals(expected.retryPolicy(), actual.retryPolicy());
        assertEquals(expected.maxStreamDuration(), actual.maxStreamDuration());
        assertEquals(expected.hashPolicies(), actual.hashPolicies());
    }

    // ---- balancing by hash ---------------------------------------------------------------------------

    @Test
    void aHashingClustersSettingsAreReadAndWrittenBack() {
        for (String text : new String[] {"h=http://a.test:80 balance:ring_hash",
            "h=http://a.test:80 balance:ring_hash minimum_ring_size:64",
            "h=http://a.test:80 balance:ring_hash maximum_ring_size:8388608",
            "h=http://a.test:80 balance:ring_hash minimum_ring_size:2000000 maximum_ring_size:3000000",
            "h=http://a.test:80 balance:maglev", "h=http://a.test:80 balance:maglev maglev_table_size:251"}) {
            UpstreamCluster c = UpstreamCluster.parse(text);
            assertEquals(text, c.toString());
            assertEquals(c, UpstreamCluster.parse(c.toString()));
        }
        UpstreamCluster ring = UpstreamCluster.parse("h=http://a.test:80 balance:ring_hash minimum_ring_size:2000000");
        assertEquals(2000000, ring.maximumRingSize(), "the default maximum, raised to the minimum");
        UpstreamCluster maglev = UpstreamCluster.parse("h=http://a.test:80 balance:maglev");
        assertEquals(UpstreamCluster.DEFAULT_MAGLEV_TABLE_SIZE, maglev.maglevTableSize());
        assertNotEquals(maglev, UpstreamCluster.parse("h=http://a.test:80 balance:maglev maglev_table_size:251"));
    }

    @ParameterizedTest
    @ValueSource(strings = {"balance:ring_hash minimum_ring_size:0", "balance:ring_hash maximum_ring_size:8388609",
        "balance:ring_hash minimum_ring_size:100 maximum_ring_size:99", "minimum_ring_size:64",
        "balance:maglev minimum_ring_size:64", "balance:ring_hash maglev_table_size:251", "maglev_table_size:251",
        "balance:maglev maglev_table_size:250", "balance:maglev maglev_table_size:1",
        "balance:maglev maglev_table_size:5000077"})
    void aHashingClustersMistakesAreRefused(String options) {
        assertThrows(IllegalArgumentException.class, () -> UpstreamCluster.parse("h=http://a.test:80 " + options));
    }

    /**
     * A static cluster has room in its ring or table for each endpoint; a strict_dns one's names may
     * answer more addresses, which is allowed (and logged when it happens).
     */
    @Test
    void aStaticHashingClusterHasRoomForEachEndpoint() {
        String two = "h=http://a.test:80,b.test:80 ";
        IllegalArgumentException ring = assertThrows(IllegalArgumentException.class,
                () -> UpstreamCluster.parse(two + "balance:ring_hash minimum_ring_size:1 maximum_ring_size:1"));
        assertTrue(ring.getMessage().contains("more than its maximum ring size (1)"), ring.getMessage());
        IllegalArgumentException maglev = assertThrows(IllegalArgumentException.class,
                () -> UpstreamCluster.parse("h=http://a.test:80,b.test:80,c.test:80 balance:maglev maglev_table_size:2"));
        assertTrue(maglev.getMessage().contains("more than its Maglev table size (2)"), maglev.getMessage());
        UpstreamCluster.parse(two + "balance:ring_hash minimum_ring_size:1 maximum_ring_size:2");
        UpstreamCluster.parse(two + "discovery:strict_dns balance:ring_hash minimum_ring_size:1 maximum_ring_size:1");
        UpstreamCluster.parse("h=http://a.test:80,b.test:80,c.test:80 discovery:strict_dns balance:maglev"
                + " maglev_table_size:2");
    }

    @Test
    void aRoutesHashPoliciesAreReadAndWrittenBack() {
        UpstreamCluster hashing = UpstreamCluster.parse("h=http://a.test:80 balance:maglev");
        List<UpstreamCluster> clusters = List.of(API, hashing);
        Route route = Route.parse("prefix:/a -> h*3, api hash_policy:header=x-user;terminal"
                + "  hash_policy:cookie=sid;ttl_ms=60000;path=/a hash_policy:source_ip", clusters);
        assertEquals(List.of(HashPolicy.header("x-user").asTerminal(),
                HashPolicy.cookie("sid", java.time.Duration.ofMinutes(1), "/a"), HashPolicy.sourceIp()),
                route.hashPolicies());
        assertEquals(2, route.clusters().size());
        same(route, Route.parse(route.toString(), clusters));
        assertEquals("prefix:/a -> h*3, api*1 hash_policy:header=x-user;terminal"
                + " hash_policy:cookie=sid;ttl_ms=60000;path=/a hash_policy:source_ip", route.toString());
        same(route, ReverseRoutes.route().pathPrefix("/a").to(hashing, 3).to(API)
                .hashPolicy(HashPolicy.header("x-user").asTerminal())
                .hashPolicy(HashPolicy.cookie("sid", java.time.Duration.ofMinutes(1), "/a"), HashPolicy.sourceIp())
                .build());
    }

    @Test
    void aRoutesHashPoliciesGoWithItsOtherSettingsInAnyOrder() {
        UpstreamCluster hashing = UpstreamCluster.parse("h=http://a.test:80 balance:ring_hash");
        List<UpstreamCluster> clusters = List.of(hashing);
        Route route = Route.parse("any -> h hash_policy:header=x-user retry_on:5xx num_retries:1"
                + " hash_policy:source_ip max_stream_duration_ms:500", clusters);
        assertEquals(List.of(HashPolicy.header("x-user"), HashPolicy.sourceIp()), route.hashPolicies());
        assertEquals(1, route.retryPolicy().orElseThrow().numRetries());
        assertEquals(java.time.Duration.ofMillis(500), route.maxStreamDuration().orElseThrow());
        assertEquals("any -> h retry_on:5xx num_retries:1 max_stream_duration_ms:500 hash_policy:header=x-user"
                + " hash_policy:source_ip", route.toString());
        same(route, Route.parse(route.toString(), clusters));
        assertThrows(IllegalArgumentException.class,
                () -> Route.parse("any -> h hash_policy:source_ip retry_on:", clusters));
    }

    @Test
    void aRouteThatHashesNeedsAClusterThatDoes() {
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                () -> parse("any -> api, canary hash_policy:source_ip"));
        assertTrue(e.getMessage().contains("none of its clusters balances by hash"), e.getMessage());
        assertThrows(IllegalArgumentException.class, () -> ReverseRoutes.route().to(API)
                .hashPolicy(HashPolicy.sourceIp()).build());
    }

    @ParameterizedTest
    @ValueSource(strings = {"any -> h hash_policy:", "any -> h hash_policy:bogus", "any -> h hash_policy:source_ip extra",
        "any -> h hash_policy:header=a b"})
    void aRoutesHashPolicyMistakesAreRefused(String text) {
        List<UpstreamCluster> clusters = List.of(UpstreamCluster.parse("h=http://a.test:80 balance:ring_hash"));
        assertThrows(IllegalArgumentException.class, () -> Route.parse(text, clusters));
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

    @Test
    void aStrictDnsClusterIsReadAndWrittenBack() {
        UpstreamCluster web = UpstreamCluster.builder("web", "https").endpoint("web.test", 8443)
                .endpoint("b.test", 8443, 2).discovery(UpstreamCluster.Discovery.STRICT_DNS)
                .dnsRefresh(java.time.Duration.ofSeconds(10)).dnsFamily(UpstreamCluster.DnsFamily.ALL).build();
        assertEquals(web, UpstreamCluster.parse(
                "web=https://web.test:8443, b.test:8443*2 discovery:STRICT_DNS dns_refresh_ms:10000 dns_family:All"));
        assertEquals("web=https://web.test:8443,b.test:8443*2 discovery:strict_dns dns_refresh_ms:10000 dns_family:all",
                web.toString());
        // (The defaults are not written: 5 seconds, v4_preferred.)
        UpstreamCluster plain = UpstreamCluster.parse("w=http://a.test:80 discovery:strict_dns dns_refresh_ms:5000"
                + " dns_family:v4_preferred");
        assertEquals("w=http://a.test:80 discovery:strict_dns", plain.toString());
        assertEquals(java.time.Duration.ofSeconds(5), plain.dnsRefresh());
        assertEquals(UpstreamCluster.DnsFamily.V4_PREFERRED, plain.dnsFamily());
        assertEquals(UpstreamCluster.Discovery.STATIC, UpstreamCluster.parse("s=http://a.test:80").discovery());
        assertEquals("s=http://a.test:80", UpstreamCluster.parse("s=http://a.test:80 discovery:static").toString());
        for (UpstreamCluster.DnsFamily family : UpstreamCluster.DnsFamily.values()) {
            for (long ms : new long[] {500, 5000, 86_400_000}) {
                UpstreamCluster c = UpstreamCluster.builder("c", "h2c").endpoint("x.test", 1)
                        .discovery(UpstreamCluster.Discovery.STRICT_DNS).dnsRefresh(java.time.Duration.ofMillis(ms))
                        .dnsFamily(family).build();
                assertEquals(c, UpstreamCluster.parse(c.toString()), c.toString());
            }
        }
        assertNotEquals(web, UpstreamCluster.builder("web", "https").endpoint("web.test", 8443)
                .endpoint("b.test", 8443, 2).build(), "the discovery is part of the cluster");
        java.util.function.Supplier<UpstreamCluster.Builder> same = () -> UpstreamCluster.builder("web", "https")
                .endpoint("web.test", 8443).endpoint("b.test", 8443, 2).discovery(UpstreamCluster.Discovery.STRICT_DNS);
        assertEquals(web, same.get().dnsRefresh(java.time.Duration.ofSeconds(10)).dnsFamily(UpstreamCluster.DnsFamily.ALL)
                .build());
        assertEquals(web.hashCode(), same.get().dnsRefresh(java.time.Duration.ofSeconds(10))
                .dnsFamily(UpstreamCluster.DnsFamily.ALL).build().hashCode());
        assertNotEquals(web, same.get().dnsRefresh(java.time.Duration.ofSeconds(11))
                .dnsFamily(UpstreamCluster.DnsFamily.ALL).build(), "and its refresh interval");
        assertNotEquals(web, same.get().dnsRefresh(java.time.Duration.ofSeconds(10))
                .dnsFamily(UpstreamCluster.DnsFamily.AUTO).build(), "and its family");
    }

    /** Any white space may be around the scheme, as around the rest. */
    @Test
    void whiteSpaceAroundAClustersScheme() {
        assertEquals(UpstreamCluster.parse("api=http://a.test:80"), UpstreamCluster.parse("api =\u2003 http\u2003://a.test:80"));
    }

    @Test
    void aRefreshIntervalIsWholeMilliseconds() {
        UpstreamCluster.Builder b = UpstreamCluster.builder("c", "http").endpoint("x.test", 1)
                .discovery(UpstreamCluster.Discovery.STRICT_DNS);
        refused(() -> b.dnsRefresh(java.time.Duration.ofNanos(500_000_001)), "", "a cluster's DNS refresh interval"
                + " is in whole milliseconds");
        refused(() -> b.dnsRefresh(java.time.Duration.ofMillis(499)), "", "500 ms to 24 hours: 499 ms");
        refused(() -> b.dnsRefresh(java.time.Duration.ofHours(24).plusMillis(1)), "", "500 ms to 24 hours");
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
        "api=http://a                    | endpoint 1: an endpoint is <host>:<port>, with an IPv6 address in brackets",
        "api=http://a:80,                | endpoint 2: an endpoint is <host>:<port>, with an IPv6 address in brackets",
        "api=http://a:80,,b:80           | an endpoint is <host>:<port>",
        "api=http://:80                  | an endpoint's host is",
        "api=http://::1:80               | an IPv6 address, and nothing else, is in brackets",
        "api=http://[a]:80               | an IPv6 address, and nothing else, is in brackets",
        "api=http://[foo:bar:baz]:80     | not an IPv6 address",
        "api=http://[::1::2]:80          | not an IPv6 address",
        "api=http://[::1%]:80            | an endpoint cannot carry an IPv6 zone",
        "api=http://[fe80::1%eth0]:80    | an endpoint cannot carry an IPv6 zone",
        "api=http://[1.2.3.4%::]:80      | an endpoint cannot carry an IPv6 zone",
        "api=http://[%eth0]:80           | an IPv6 address, and nothing else, is in brackets",
        "api=http://a%eth0:80            | an endpoint cannot carry an IPv6 zone",
        "api=http://[::1]                | an endpoint is <host>:<port>",
        "api=http://[::1]80              | an endpoint is <host>:<port>",
        "api=http://[::1:80              | an endpoint is <host>:<port>",
        "api=http://a:80/x               | invalid port",
        "api=http://a:+80                | invalid port",
        "api=http://a:0                  | invalid endpoint port: 0",
        "api=http://a:65536              | invalid endpoint port: 65536",
        "api=http://a:99999999999        | invalid port",
        "api=http://a:80*                | invalid weight",
        "api=http://a:80*0               | an endpoint's weight is 1 to 1000000: 0",
        "api=http://a:80*1000001         | an endpoint's weight is 1 to 1000000: 1000001",
        "api=http://a:80*2*3             | invalid weight",
        "api=http://a:80,A:80            | has the endpoint A:80 twice",
        "api=http://a:80,http://b:80     | the scheme is given once, before the first endpoint",
        "api=http://a:80 b:80            | option 1: not an option",
        "api=http://a:80 balance:        | unknown balance",
        "api=http://a:80 balance:hash    | unknown balance (expected round_robin, least_request, random, ring_hash or maglev)",
        "api=http://a:80 balance:random balance:random | balance is given twice",
        "api=http://a:80 balance        | option 1: not an option",
        "api=http://a:80 discovery:eds  | unknown discovery (expected static or strict_dns)",
        "api=http://a:80 discovery:strict_dns discovery:static | discovery is given twice",
        "api=http://a:80 dns_refresh_ms:1000 | the cluster api has a DNS refresh interval or family, which only a cluster with discovery strict_dns has",
        "api=http://a:80 discovery:static dns_family:all | the cluster api has a DNS refresh interval or family",
        "api=http://a:80 discovery:strict_dns dns_refresh_ms:499 | a cluster's DNS refresh interval is 500 ms to 24 hours: 499 ms",
        "api=http://a:80 discovery:strict_dns dns_refresh_ms:86400001 | a cluster's DNS refresh interval is 500 ms to 24 hours: 86400001 ms",
        "api=http://a:80 discovery:strict_dns dns_refresh_ms:1.5 | invalid dns_refresh_ms",
        "api=http://a:80 discovery:strict_dns dns_refresh_ms:-5 | invalid dns_refresh_ms",
        "api=http://a:80 discovery:strict_dns dns_family:v5 | unknown dns_family (expected v4_preferred, auto, v4_only, v6_only or all)",
    })
    void aClustersMistakesAreNamed(String text, String problem) {
        refused(() -> UpstreamCluster.parse(text), "the cluster" + (text.startsWith("api=") ? " api: " : ": "), problem);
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

    @ParameterizedTest
    @ValueSource(strings = {"direct", "cache", "replay", "chained_proxy", "other", "Direct", "CACHE", "chained.proxy",
            "Chained.Proxy", "oTHER"})
    void theNamesOfTheProxysOwnStatsClustersAreRefused(String name) {
        refused(() -> UpstreamCluster.builder(name, "http"), "the cluster name \"" + name + "\" is reserved",
                "cluster.direct, cluster.cache, cluster.replay, cluster.chained_proxy, cluster.other");
        refused(() -> UpstreamCluster.parse(name + "=http://a.test:80"), "the cluster " + name + ": the cluster name is reserved", "");
        // Names that only start or end like them are names like any other.
        UpstreamCluster.builder(name + "2", "http");
        UpstreamCluster.builder("x" + name, "http");
    }

    @Test
    void clustersWhoseStatsWouldBeOneAreRefused() {
        UpstreamCluster dot = UpstreamCluster.parse("a.b=http://a.test:80");
        UpstreamCluster underscore = UpstreamCluster.parse("A_b=http://b.test:80");
        refused(() -> ReverseRoutes.of(route().pathPrefix("/x").to(dot), route().to(underscore)), "the clusters a.b and A_b",
                "would share their stats, cluster.A_b.*");
        refused(() -> ReverseRoutes.of(route().to(dot).to(underscore)), "the clusters a.b and A_b", "share their stats");
        refused(() -> ReverseRoutes.of(List.of(Route.parse("any -> a.b, A_b", List.of(dot, underscore)))),
                "the clusters a.b and A_b", "share their stats");
        // One cluster named by two routes, and clusters whose names only look alike, are fine.
        assertEquals(List.of(dot), ReverseRoutes.of(route().pathPrefix("/x").to(dot), route().to(dot)).clusters());
        assertEquals(2, ReverseRoutes.of(route().to(dot).to(UpstreamCluster.parse("a-b=http://b.test:80")))
                .clusters().size());
    }

    @Test
    void aClustersConnectTimeoutIsWrittenAndReadBack() {
        UpstreamCluster timed = UpstreamCluster.builder("api", "http").endpoint("a.test", 80)
                .connectTimeout(java.time.Duration.ofMillis(250)).build();
        assertEquals(java.util.Optional.of(java.time.Duration.ofMillis(250)), timed.connectTimeout());
        assertEquals("api=http://a.test:80 connect_timeout_ms:250", timed.toString());
        assertEquals(timed, UpstreamCluster.parse("api=http://a.test:80 connect_timeout_ms:250 balance:round_robin"));
        assertEquals(timed, UpstreamCluster.parse(timed.toString()));
        assertTrue(!timed.equals(API) && timed.hashCode() != UpstreamCluster.parse("api=http://a.test:80").hashCode());
        assertEquals(java.util.Optional.empty(), API.connectTimeout());
        refused(() -> UpstreamCluster.parse("api=http://a.test:80 connect_timeout_ms:0"), "the cluster", "connect_timeout");
        refused(() -> UpstreamCluster.parse("api=http://a.test:80 connect_timeout_ms:1s"), "the cluster",
                "whole number of milliseconds");
        refused(() -> UpstreamCluster.parse("api=http://a.test:80 connect_timeout_ms:1 connect_timeout_ms:2"),
                "the cluster", "given twice");
        refused(() -> UpstreamCluster.parse("api=http://a.test:80 timeout:1"), "the cluster",
                "connect_timeout_ms:<ms>");
    }

    // ---- routes --------------------------------------------------------------------------------------

    @Test
    void aRoutesOwnSettingsAreReadFromItsText() {
        Route r = parse("prefix:/slow -> api*3, canary retry_on:5xx,reset num_retries:2 per_try_timeout_ms:500"
                + " retriable_status_codes:409,429 max_stream_duration_ms:30000");
        assertEquals(List.of(new ReverseRoutes.WeightedCluster(API, 3), new ReverseRoutes.WeightedCluster(CANARY, 1)),
                r.clusters());
        RetryPolicy policy = RetryPolicy.builder().retryOn(RetryPolicy.RetryOn.FIVE_XX, RetryPolicy.RetryOn.RESET)
                .numRetries(2).perTryTimeout(java.time.Duration.ofMillis(500)).retriableStatusCodes(409, 429).build();
        assertEquals(java.util.Optional.of(policy), r.retryPolicy());
        assertEquals(java.util.Optional.of(java.time.Duration.ofSeconds(30)), r.maxStreamDuration());
        // One retry option is a policy of its own, with Envoy's defaults for the rest.
        assertEquals(java.util.Optional.of(RetryPolicy.builder().retryOn(RetryPolicy.RetryOn.RESET).numRetries(3).build()),
                parse("any -> api retry_on:reset num_retries:3").retryPolicy());
        assertEquals(java.util.Optional.empty(), parse("any -> api max_stream_duration_ms:0").retryPolicy());
        assertEquals(java.util.Optional.of(java.time.Duration.ZERO), parse("any -> api max_stream_duration_ms:0")
                .maxStreamDuration());
        assertEquals(java.util.Optional.empty(), parse("any -> api").retryPolicy());
        assertEquals(java.util.Optional.empty(), parse("any -> api").maxStreamDuration());

        String text = r.toString();
        assertEquals("prefix:/slow -> api*3, canary*1 retry_on:reset,5xx num_retries:2 per_try_timeout_ms:500"
                + " retriable_status_codes:409,429 max_stream_duration_ms:30000", text);
        same(r, parse(text));
        Route three = parse("any -> api retry_on:reset num_retries:3");
        same(three, parse(three.toString()));
    }

    @Test
    void aRoutesBadSettingsAreNamed() {
        refused(() -> parse("any -> api timeout:5"), "the route", "\"timeout:5\" is not an option");
        refused(() -> parse("any -> api num_retries:1 num_retries:2"), "the route", "num_retries is given twice");
        refused(() -> parse("any -> api num_retries:-1"), "the route", "a whole number, at least 0");
        refused(() -> parse("any -> api per_try_timeout_ms:"), "the route", "per_try_timeout_ms has no value");
        refused(() -> parse("any -> api retry_on:sometimes"), "the route", "sometimes");
        refused(() -> parse("any -> num_retries:1"), "the route", "cluster's name is missing");
        refused(() -> parse("any -> api,"), "the route", "cluster's name is missing");
        refused(() -> parse("any -> api retry_on:5xx, reset"), "the route", "\"reset\" is not an option");
        refused(() -> parse("any -> api retry_on:5xx stray"), "the route", "\"stray\" is not an option");
        refused(() -> parse("any -> api retry_on:5xx num_retries:99999999999"), "the route",
                "num_retries is at most 2147483647");
        refused(() -> parse("any -> api num_retries:2"), "the route", "has no retry_on");
        refused(() -> parse("any -> api per_try_timeout_ms:100 retriable_status_codes:409"), "the route",
                "has no retry_on");
        assertThrows(IllegalArgumentException.class, () -> route().retryPolicy(RetryPolicy.builder().numRetries(1).build()));
        assertThrows(IllegalArgumentException.class, () -> route().maxStreamDuration(java.time.Duration.ofNanos(500)));
        assertThrows(IllegalArgumentException.class, () -> route().maxStreamDuration(java.time.Duration.ofNanos(1_500_000)));
        assertThrows(IllegalArgumentException.class, () -> UpstreamCluster.builder("api", "http")
                .connectTimeout(java.time.Duration.ofNanos(999_999)));
        assertThrows(IllegalArgumentException.class, () -> UpstreamCluster.builder("api", "http")
                .connectTimeout(java.time.Duration.ofNanos(1_500_000)));
        assertThrows(IllegalArgumentException.class, () -> route().maxStreamDuration(java.time.Duration.ofMillis(-1)));
    }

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
        "any -> web                 | no cluster is named \"web\" (there are: api, canary)",
        "any -> api canary          | no cluster is named \"api canary\"",
        "any -> api*                | invalid weight: \"\"",
        "any -> api*-1              | invalid weight: \"-1\"",
        "any -> api*1000001         | a cluster's weight in a route is 0 to 1000000: 1000001",
        "any -> api*0               | every cluster of a route has the weight 0",
        "any -> api, API            | a route names a cluster twice",
    })
    void aRoutesMistakesAreNamed(String text, String problem) {
        refused(() -> parse(text), "the route \"" + text + "\": ", problem);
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

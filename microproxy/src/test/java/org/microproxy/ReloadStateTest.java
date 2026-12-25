package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.sun.net.httpserver.HttpServer;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.List;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Consumer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.microproxy.extras.BasicCredentials;
import org.microproxy.impl.ClusterDnsProbe;

/** What a proxy knows of its servers stays as it is when something else is reloaded, and the admin shows what is in use. */
@Timeout(value = 60, unit = TimeUnit.SECONDS)
class ReloadStateTest {

    private HttpProxyServer proxy;
    private HttpServer origin;

    @AfterEach
    void tearDown() {
        if (proxy != null) proxy.abort();
        if (origin != null) origin.stop(0);
    }

    private int get() throws Exception {
        String response = TestSupport.rawExchange(proxy.getListenAddress(),
                "GET /a HTTP/1.1\r\nHost: client.test\r\nConnection: close\r\n\r\n");
        return Integer.parseInt(response.substring(9, 12));
    }

    /** A cluster's members, which its names gave it, stay, and its next answers reach the settings in use. */
    @ParameterizedTest
    @ValueSource(strings = {"trace", "paths"})
    void aClustersMembersStayAndFollowItsNames(String change) throws Exception {
        origin = TestSupport.origin(TestSupport.fixed(200, "ok"));
        int port = origin.getAddress().getPort();
        AtomicReference<List<InetAddress>> answer = new AtomicReference<>(List.of(InetAddress.getLoopbackAddress()));
        proxy = ClusterDnsProbe.lookingUp(TestBootstrap.bootstrap().withPort(0), name -> answer.get())
                .withReverseRoutes(ReverseRoutes.of(ReverseRoutes.route().to(UpstreamCluster.parse(
                        "web=http://web.test:" + port + " discovery:strict_dns dns_refresh_ms:86400000")))).start();
        TestSupport.eventually("looked up", () -> !ClusterDnsProbe.members(proxy, "web").isEmpty());
        assertEquals(200, get());
        List<String> members = ClusterDnsProbe.members(proxy, "web");
        // (The path rules make another table of routes, to the same clusters.)
        Consumer<HttpProxyServerBootstrap> other = b -> {
            if (change.equals("trace")) b.withAllowTrace(true);
            else b.withNormalizePath(true);
        };
        proxy.reload(other);
        assertEquals(members, ClusterDnsProbe.members(proxy, "web"));
        assertEquals(200, get());
        answer.set(List.of(InetAddress.getByName("127.0.0.9")));
        ClusterDnsProbe.refresh(proxy, "web");
        assertEquals(List.of("127.0.0.9:" + port), ClusterDnsProbe.members(proxy, "web"));
    }

    private void looksUp(AtomicReference<List<InetAddress>> answer, AtomicInteger lookups) {
        origin = TestSupport.origin(TestSupport.fixed(200, "ok"));
        proxy = ClusterDnsProbe.lookingUp(TestBootstrap.bootstrap().withPort(0), name -> {
            lookups.incrementAndGet();
            return answer.get();
        }).withReverseRoutes(ReverseRoutes.of(ReverseRoutes.route().to(UpstreamCluster.parse("web=http://web.test:"
                + origin.getAddress().getPort() + " discovery:strict_dns dns_refresh_ms:86400000")))).start();
        TestSupport.eventually("looked up", () -> !ClusterDnsProbe.members(proxy, "web").isEmpty());
    }

    private static DestinationPolicy without(String... denied) {
        DestinationPolicy.Builder b = DestinationPolicy.builder().permitAll(true);
        b.deny(denied);
        return b.build();
    }

    /** The addresses a cluster's names answered are judged again by changed rules, with no lookup: both ways. */
    @Test
    void aClustersAddressesAreJudgedByTheRulesInUse() throws Exception {
        AtomicInteger lookups = new AtomicInteger();
        looksUp(new AtomicReference<>(List.of(InetAddress.getLoopbackAddress(), InetAddress.getByName("127.0.0.9"))), lookups);
        String port = ":" + origin.getAddress().getPort();
        assertEquals(List.of("127.0.0.1" + port, "127.0.0.9" + port), ClusterDnsProbe.members(proxy, "web"));
        proxy.reload(b -> b.withDestinationPolicy(without("127.0.0.9/32")));
        assertEquals(List.of("127.0.0.1" + port), ClusterDnsProbe.members(proxy, "web"));
        assertEquals(200, get());
        proxy.reload(b -> b.withDestinationPolicy(without("127.0.0.0/8")));
        assertEquals(List.of(), ClusterDnsProbe.members(proxy, "web"));
        assertEquals(503, get());
        proxy.reload(b -> b.withDestinationPolicy(without("127.0.0.9/32")));
        assertEquals(List.of("127.0.0.1" + port), ClusterDnsProbe.members(proxy, "web"));
        assertEquals(200, get());
        assertEquals(1, lookups.get());
    }

    /** A lookup that is on its way as the rules change: its answer is judged by the new ones. */
    @Test
    void anAnswerThatComesAsTheRulesChangeIsJudgedByTheNewOnes() throws Exception {
        java.util.concurrent.CountDownLatch looking = new java.util.concurrent.CountDownLatch(1);
        java.util.concurrent.CountDownLatch goOn = new java.util.concurrent.CountDownLatch(1);
        AtomicInteger lookups = new AtomicInteger();
        looksUp(new AtomicReference<>(List.of(InetAddress.getLoopbackAddress(), InetAddress.getByName("127.0.0.9"))), lookups);
        String port = ":" + origin.getAddress().getPort();
        // (Held once its members are made, before it is over.)
        try (AutoCloseable hook = ClusterDnsProbe.judgedOnce(() -> {
            looking.countDown();
            try {
                TestSupport.await(goOn, 20, TimeUnit.SECONDS);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        })) {
            Thread refresh = Thread.ofPlatform().start(() -> ClusterDnsProbe.refresh(proxy, "web"));
            assertTrue(looking.await(20, TimeUnit.SECONDS));
            proxy.reload(b -> b.withDestinationPolicy(without("127.0.0.9/32")));
            goOn.countDown();
            assertTrue(refresh.join(java.time.Duration.ofSeconds(20)));
        }
        assertEquals(List.of("127.0.0.1" + port), ClusterDnsProbe.members(proxy, "web"));
    }

    /** A member found unhealthy before a reload gets nothing after it either, until it is checked again. */
    @Test
    void aMembersHealthStays() throws Exception {
        AtomicInteger health = new AtomicInteger(200);
        AtomicInteger checks = new AtomicInteger();
        AtomicInteger requests = new AtomicInteger();
        origin = TestSupport.origin(exchange -> {
            boolean check = exchange.getRequestURI().getPath().equals("/healthz");
            (check ? checks : requests).incrementAndGet();
            TestSupport.fixed(check ? health.get() : 200, "ok").handle(exchange);
        });
        int port = origin.getAddress().getPort();
        UpstreamCluster cluster = UpstreamCluster.builder("web", "http").endpoint("127.0.0.1", port)
                .healthyPanicThreshold(0).healthCheck(UpstreamCluster.HealthCheck.http("/healthz")
                        .withTimeout(java.time.Duration.ofMillis(100)).withInterval(java.time.Duration.ofMillis(100)).withUnhealthyThreshold(1).withHealthyThreshold(1)).build();
        proxy = TestBootstrap.bootstrap().withPort(0).withReverseRoutes(ReverseRoutes.of(ReverseRoutes.route().to(cluster))).start();
        TestSupport.eventually("healthy", () -> {
            try {
                return get() == 200;
            } catch (Exception e) {
                return false;
            }
        });
        health.set(503);
        TestSupport.eventually("unhealthy", () -> {
            try {
                return get() == 503;
            } catch (Exception e) {
                return false;
            }
        });
        int before = requests.get();
        proxy.reload(b -> b.withAllowTrace(true));
        for (int i = 0; i < 5; i++) assertEquals(503, get());
        assertEquals(before, requests.get());
        int checked = checks.get();
        TestSupport.eventually("still checked", () -> checks.get() > checked + 1);
        health.set(200);
        TestSupport.eventually("healthy again, by the settings in use", () -> {
            try {
                return get() == 200;
            } catch (Exception e) {
                return false;
            }
        });
    }

    /** {@code /config_dump} shows the settings in use: who was removed is not there, nor a password. */
    @Test
    void theAdminShowsTheSettingsInUse() throws Exception {
        proxy = TestBootstrap.bootstrap().withPort(0).withAdmin(new InetSocketAddress("127.0.0.1", 0))
                .withProxyAuthenticator(BasicCredentials.builder().add("alice", "s3cret-a").build()).start();
        assertTrue(dump().contains("\"alice\""), dump());
        proxy.reload(b -> b.withProxyAuthenticator(BasicCredentials.builder().add("bob", "s3cret-b").build())
                .withMergeSlashes(true));
        String dump = dump();
        assertTrue(dump.contains("\"bob\""), dump);
        assertTrue(dump.replace(" ", "").contains("\"merge_slashes\":true"), dump);
        assertFalse(dump.contains("alice") || dump.contains("s3cret"), dump);
    }

    private String dump() throws Exception {
        try (HttpClient client = HttpClient.newHttpClient()) {
            return client.send(HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + proxy.getAdminAddress().getPort()
                    + "/config_dump")).build(), HttpResponse.BodyHandlers.ofString()).body();
        }
    }
}

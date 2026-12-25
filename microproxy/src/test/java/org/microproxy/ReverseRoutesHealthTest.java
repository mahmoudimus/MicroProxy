package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.microproxy.MetricsAssertions.value;
import static org.microproxy.ReverseRoutes.route;

import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.UnknownHostException;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.microproxy.impl.ClusterDnsProbe;
import org.microproxy.impl.ClusterHealthProbe;
import org.microproxy.impl.OutlierDetectionProbe;
import org.microproxy.stats.StatsRegistry;

/**
 * A reverse proxy's active health checks: a member whose checks fail takes no requests until they
 * pass again; below the healthy panic threshold every member takes them; a TCP check needs only
 * the connection; a passing check ends an outlier ejection unless told not to; a strict DNS
 * cluster's member is checked by its name as soon as it joins; and the admin shows it all. The
 * checks' interval is an hour: the first round runs as the proxy starts, and the test runs the
 * others.
 */
class ReverseRoutesHealthTest {

    private final List<AutoCloseable> closeables = new ArrayList<>();
    private final StatsRegistry stats = StatsRegistry.create();

    @AfterEach
    void tearDown() throws Exception {
        for (AutoCloseable c : closeables.reversed()) c.close();
    }

    /** An origin answering its name, and {@code health} on {@code /healthz}; it notes both kinds of request. */
    private final class Origin {
        final AtomicInteger health = new AtomicInteger(200);
        final AtomicInteger status = new AtomicInteger(200);
        final List<String> seen = new CopyOnWriteArrayList<>();
        final List<String> checks = new CopyOnWriteArrayList<>();
        final HttpServer server;

        Origin(String name) {
            server = TestSupport.origin(exchange -> {
                if (exchange.getRequestURI().getPath().equals("/healthz")) {
                    checks.add(exchange.getRequestHeaders().getFirst("Host") + " "
                            + exchange.getRequestHeaders().getFirst("User-Agent"));
                    TestSupport.fixed(health.get(), "ok").handle(exchange);
                } else {
                    seen.add(exchange.getRequestURI().getPath());
                    TestSupport.fixed(status.get(), name).handle(exchange);
                }
            });
            closeables.add(() -> server.stop(0));
        }

        int port() {
            return server.getAddress().getPort();
        }

        String address() {
            return "127.0.0.1:" + port();
        }
    }

    /**
     * A member's checks through a chained proxy, destinations judged: an IPv6 one's destination is
     * judged as {@code [::1]:<port>}, and the check passes.
     */
    @org.junit.jupiter.params.ParameterizedTest
    @org.junit.jupiter.params.provider.ValueSource(strings = {"::1", "127.0.0.1"})
    void aMemberIsCheckedThroughAChainedProxy(String loopback) throws Exception {
        HttpServer server;
        try {
            server = loopback.contains(":") ? TestSupport.atLocalAddress(java.net.InetAddress.getByName(loopback),
                    closeables::add, at -> HttpServer.create(at, 0))
                    : HttpServer.create(new java.net.InetSocketAddress(loopback, 0), 0);
        } catch (java.net.BindException e) {
            org.junit.jupiter.api.Assumptions.assumeTrue(false, "no IPv6 loopback: " + e);
            return;
        }
        List<String> checks = new CopyOnWriteArrayList<>();
        server.createContext("/", exchange -> {
            checks.add(exchange.getRequestURI().getPath());
            TestSupport.fixed(200, "ok").handle(exchange);
        });
        server.start();
        closeables.add(() -> server.stop(0));
        HttpProxyServer chained = TestBootstrap.bootstrap().withPort(0).start();
        closeables.add(chained::abort);
        // (A policy that judges destinations, and lets the proxy reach the chained proxy on 127.0.0.1:
        // the member is the operator's own, judged in its scope.)
        HttpProxyServer proxy = start(MicroProxy.bootstrap().withPort(0)
                .withDestinationPolicy(DestinationPolicy.denyInternal().toBuilder().allow("127.0.0.1/32").build())
                .withChainProxyManager(
                ChainTestSupport.always(ChainTestSupport.http(chained.getListenAddress()))),
                "web=http://" + (loopback.contains(":") ? "[" + loopback + "]" : loopback) + ":"
                        + server.getAddress().getPort()
                        + " health_check:type=http,path=/healthz,interval_ms=3600000,timeout_ms=10000");
        assertEquals("healthy", ClusterHealthProbe.flags(proxy, "web"), ClusterHealthProbe.lastFailure(proxy, "web", 0));
        assertEquals(List.of("/healthz"), checks);
    }

    private static String cluster(String check, Origin... origins) {
        StringBuilder sb = new StringBuilder("web=http://");
        for (int i = 0; i < origins.length; i++) sb.append(i == 0 ? "" : ",").append(origins[i].address());
        return sb + " health_check:" + check + ",interval_ms=3600000,timeout_ms=10000";
    }

    private HttpProxyServer start(HttpProxyServerBootstrap b, String cluster) {
        HttpProxyServer proxy = b.withStats(stats)
                .withReverseRoutes(ReverseRoutes.of(route().to(UpstreamCluster.parse(cluster)))).start();
        closeables.add(proxy::abort);
        return proxy;
    }

    private static String exchange(HttpProxyServer proxy, String path) throws IOException {
        return TestSupport.rawExchange(proxy.getListenAddress(),
                "GET " + path + " HTTP/1.1\r\nHost: client.test\r\nConnection: close\r\n\r\n");
    }

    private static int status(String response) {
        return Integer.parseInt(response.substring(9, 12));
    }

    private static String body(String response) {
        return response.substring(response.indexOf("\r\n\r\n") + 4);
    }

    /** The bodies of {@code n} requests, in order. */
    private static String bodies(HttpProxyServer proxy, int n) throws IOException {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < n; i++) sb.append(body(exchange(proxy, "/" + i)));
        return sb.toString();
    }

    private static String admin(HttpProxyServer proxy, String path) throws IOException {
        String response = TestSupport.rawExchange(proxy.getAdminAddress(),
                "GET " + path + " HTTP/1.0\r\nHost: 127.0.0.1\r\n\r\n");
        assertEquals(200, status(response), response);
        return "\n" + body(response);
    }

    @Test
    void aMemberWhoseChecksFailTakesNoRequestsUntilTheyPass() throws Exception {
        Origin a = new Origin("a");
        Origin b = new Origin("b");
        Origin c = new Origin("c");
        Origin d = new Origin("d");
        c.health.set(503);
        HttpProxyServer proxy = start(MicroProxy.bootstrap(),
                cluster("type=http,path=/healthz,unhealthy_threshold=2,healthy_threshold=2", a, b, c, d));
        // The first round ran before the proxy started: c's first check failed, the others passed.
        assertEquals("healthy healthy /failed_active_hc healthy", ClusterHealthProbe.flags(proxy, "web"));
        assertEquals("status 503", ClusterHealthProbe.lastFailure(proxy, "web", 2));
        assertEquals(List.of(), c.seen);
        assertEquals(6, bodies(proxy, 6).replaceAll("[^abd]", "").length());
        assertEquals(List.of(), c.seen, "an unhealthy member takes no request");
        assertEquals(List.of(a.address() + " MicroProxy-health-check"), a.checks, "the Host is the member's");

        // c passes: two checks in a row are needed, the first having failed.
        c.health.set(200);
        ClusterHealthProbe.checkAll(proxy, "web");
        assertEquals("/failed_active_hc", ClusterHealthProbe.flags(proxy, "web").split(" ")[2]);
        ClusterHealthProbe.checkAll(proxy, "web");
        assertEquals("healthy healthy healthy healthy", ClusterHealthProbe.flags(proxy, "web"));
        assertNull(ClusterHealthProbe.lastFailure(proxy, "web", 2));
        bodies(proxy, 4);
        assertFalse(c.seen.isEmpty(), "healthy again: it takes requests");

        // a fails twice in a row before it is out.
        a.health.set(500);
        ClusterHealthProbe.checkAll(proxy, "web");
        assertEquals("healthy", ClusterHealthProbe.flags(proxy, "web").split(" ")[0]);
        ClusterHealthProbe.checkAll(proxy, "web");
        assertEquals("/failed_active_hc", ClusterHealthProbe.flags(proxy, "web").split(" ")[0]);
        int before = a.seen.size();
        bodies(proxy, 6);
        assertEquals(before, a.seen.size());

        // (The first round and four more: c failed once, a twice.)
        assertEquals(20, value(stats, "cluster.web.health_check.attempt"));
        assertEquals(3, value(stats, "cluster.web.health_check.failure"));
        assertEquals(17, value(stats, "cluster.web.health_check.success"));
        assertEquals(0, value(stats, "cluster.web.health_check.network_failure"));
        assertEquals(3, value(stats, "cluster.web.health_check.healthy"));
        assertEquals(3, value(stats, "cluster.web.membership_healthy"));
        assertEquals(4, value(stats, "cluster.web.membership_total"));
        assertEquals(0, value(stats, "cluster.web.lb_healthy_panic"));
    }

    @Test
    void belowThePanicThresholdEveryMemberTakesRequests() throws Exception {
        Origin a = new Origin("a");
        Origin b = new Origin("b");
        Origin c = new Origin("c");
        b.health.set(500);
        c.health.set(500);
        HttpProxyServer proxy = start(MicroProxy.bootstrap(), cluster("type=http,path=/healthz", a, b, c));
        assertEquals("healthy /failed_active_hc /failed_active_hc", ClusterHealthProbe.flags(proxy, "web"));
        // One of three is below half: health is set aside.
        assertEquals("abcabc", bodies(proxy, 6));
        assertEquals(6, value(stats, "cluster.web.lb_healthy_panic"));
    }

    @Test
    void aPanicThresholdOfZeroAnswers503WhenNoMemberIsHealthy() throws Exception {
        Origin a = new Origin("a");
        a.health.set(500);
        HttpProxyServer proxy = start(MicroProxy.bootstrap(),
                cluster("type=http,path=/healthz", a) + " healthy_panic_threshold:0");
        String response = exchange(proxy, "/");
        assertEquals(503, status(response), response);
        assertEquals(List.of(), a.seen);
        assertEquals(0, value(stats, "cluster.web.lb_healthy_panic"));
        a.health.set(200);
        ClusterHealthProbe.checkAll(proxy, "web");
        ClusterHealthProbe.checkAll(proxy, "web");
        assertEquals("a", body(exchange(proxy, "/")));
    }

    @Test
    void aTcpCheckNeedsOnlyTheConnection() throws Exception {
        Origin a = new Origin("a");
        Origin b = new Origin("b");
        Origin c = new Origin("c");
        int closed;
        try (ServerSocket gone = new ServerSocket(0, 1, TestSupport.LOOPBACK)) {
            closed = gone.getLocalPort();
        }
        String text = "web=http://" + a.address() + "," + b.address() + "," + c.address() + ",127.0.0.1:" + closed
                + " health_check:type=tcp,interval_ms=3600000,timeout_ms=10000";
        HttpProxyServer proxy = start(MicroProxy.bootstrap(), text);
        assertEquals("healthy healthy healthy /failed_active_hc", ClusterHealthProbe.flags(proxy, "web"));
        assertEquals("abcabc", bodies(proxy, 6), "the closed port takes no request: no 502");
        assertEquals(1, value(stats, "cluster.web.health_check.network_failure"));
        assertEquals(List.of(), a.checks, "no HTTP request");
    }

    private HttpProxyServer detecting(String cluster) {
        AtomicLong now = new AtomicLong(1_000_000_000L);
        HttpProxyServer proxy = start(MicroProxy.bootstrap().withOutlierDetection(OutlierDetection.builder()
                .consecutive5xx(1).maxEjectionPercent(100).baseEjectionTime(Duration.ofHours(1)).build()), cluster);
        OutlierDetectionProbe.clock(proxy, now::get);
        return proxy;
    }

    @Test
    void aPassingCheckEndsAnEjection() throws Exception {
        Origin a = new Origin("a");
        Origin b = new Origin("b");
        HttpProxyServer proxy = detecting(cluster("type=http,path=/healthz", a, b));
        a.status.set(500);
        bodies(proxy, 2);
        assertTrue(OutlierDetectionProbe.ejected(proxy, null, a.address()));
        assertEquals("bb", bodies(proxy, 2));
        a.status.set(200);
        ClusterHealthProbe.checkAll(proxy, "web");
        assertFalse(OutlierDetectionProbe.ejected(proxy, null, a.address()));
        assertEquals("ab", bodies(proxy, 2).chars().sorted()
                .collect(StringBuilder::new, StringBuilder::appendCodePoint, StringBuilder::append).toString());
    }

    @Test
    void anEjectionOutlastsAPassingCheckWhenUnejectIsOff() throws Exception {
        Origin a = new Origin("a");
        Origin b = new Origin("b");
        HttpProxyServer proxy = detecting(cluster("type=http,path=/healthz,uneject=false", a, b));
        a.status.set(500);
        bodies(proxy, 2);
        assertTrue(OutlierDetectionProbe.ejected(proxy, null, a.address()));
        ClusterHealthProbe.checkAll(proxy, "web");
        assertTrue(OutlierDetectionProbe.ejected(proxy, null, a.address()));
        assertEquals("bb", bodies(proxy, 2));
    }

    @Test
    void aStrictDnsMemberIsCheckedByItsNameAsSoonAsItJoins() throws Exception {
        Origin a = new Origin("a");
        Map<String, List<InetAddress>> answers = new ConcurrentHashMap<>();
        HttpProxyServer proxy = start(ClusterDnsProbe.lookingUp(MicroProxy.bootstrap(), name -> {
            List<InetAddress> answer = answers.get(name);
            if (answer == null) throw new UnknownHostException(name + ": no such name (test)");
            return answer;
        }), "web=http://web.test:" + a.port() + " discovery:strict_dns dns_refresh_ms:86400000"
                + " health_check:type=http,path=/healthz,interval_ms=3600000,timeout_ms=10000");
        assertEquals(503, status(exchange(proxy, "/")));
        answers.put("web.test", List.of(InetAddress.getLoopbackAddress()));
        ClusterDnsProbe.refresh(proxy, "web");
        TestSupport.eventually("the joined member checked", () -> "healthy".equals(ClusterHealthProbe.flags(proxy, "web")));
        assertEquals(List.of("web.test:" + a.port() + " MicroProxy-health-check"), a.checks);
        assertEquals("a", body(exchange(proxy, "/")));
    }

    @Test
    void theAdminShowsEachMembersHealthAndTheDumpTheCheck() throws Exception {
        Origin a = new Origin("a");
        Origin b = new Origin("b");
        b.health.set(500);
        HttpProxyServer proxy = start(MicroProxy.bootstrap().withAdmin(new InetSocketAddress(TestSupport.LOOPBACK, 0)),
                cluster("type=http,path=/healthz,expected_statuses=200-204", a, b) + " healthy_panic_threshold:40");
        String clusters = admin(proxy, "/clusters");
        for (String line : List.of("web::type::routes", "web::" + a.address() + "::health_flags::healthy",
                "web::" + b.address() + "::health_flags::/failed_active_hc",
                "web::" + b.address() + "::last_health_check_failure::status 500")) {
            assertTrue(clusters.contains("\n" + line + "\n"), line + " in " + clusters);
        }
        assertFalse(clusters.contains("web::" + a.address() + "::last_health_check_failure"), clusters);
        // (Listed once: its members' health is in its entry, with its stats.)
        assertEquals(1, clusters.split("\nweb::type::", -1).length - 1, clusters);
        assertTrue(clusters.contains("\nweb::" + a.address() + "::weight::1\n"), clusters);
        String dump = admin(proxy, "/config_dump").replace(" ", "").replace("\n", "");
        for (String part : List.of("\"type\":\"http\"", "\"path\":\"/healthz\"", "\"expected_statuses\":[\"200-204\"]",
                "\"interval_ms\":3600000", "\"timeout_ms\":10000", "\"unhealthy_threshold\":3", "\"healthy_threshold\":2",
                "\"successful_active_health_check_uneject_host\":true", "\"healthy_panic_threshold\":40")) {
            assertTrue(dump.contains(part), part + " in " + dump);
        }
    }

    /** The dump shows a check's own TLS server name. */
    @Test
    void theDumpShowsTheChecksServerName() throws Exception {
        // (Nothing listens on the member: its check fails, which the dump does not depend on.)
        HttpProxyServer proxy = start(MicroProxy.bootstrap().withAdmin(new InetSocketAddress(TestSupport.LOOPBACK, 0)),
                "web=https://127.0.0.1:1 health_check:type=tcp,sni=check.test,interval_ms=3600000,timeout_ms=10000");
        String dump = admin(proxy, "/config_dump").replace(" ", "").replace("\n", "");
        assertTrue(dump.contains("\"sni\":\"check.test\""), dump);
    }

    @Test
    void withTheStatsOffTheAdminStillListsACheckedClustersHealth() throws Exception {
        Origin a = new Origin("a");
        Origin b = new Origin("b");
        b.health.set(500);
        HttpProxyServer proxy = MicroProxy.bootstrap().withAdmin(new InetSocketAddress(TestSupport.LOOPBACK, 0))
                .withReverseRoutes(ReverseRoutes.of(route().to(UpstreamCluster.parse(
                        cluster("type=http,path=/healthz", a, b))))).start();
        closeables.add(proxy::abort);
        String clusters = admin(proxy, "/clusters");
        for (String line : List.of("web::type::routes", "web::" + a.address() + "::health_flags::healthy",
                "web::" + b.address() + "::health_flags::/failed_active_hc")) {
            assertTrue(clusters.contains("\n" + line + "\n"), line + " in " + clusters);
        }
        assertEquals(1, clusters.split("\nweb::type::", -1).length - 1, clusters);
    }

    /**
     * A request on a kept connection to a member its checks found unhealthy meanwhile, which the
     * server closed (a stale connection), goes again to a healthy member, not to the one that failed.
     */
    @Test
    void aStaleConnectionToAMemberFoundUnhealthyIsRetriedOnAHealthyOne() throws Exception {
        java.util.concurrent.CountDownLatch sending = new java.util.concurrent.CountDownLatch(1);
        java.util.concurrent.CountDownLatch release = new java.util.concurrent.CountDownLatch(1);
        HttpFiltersSource holding = new HttpFiltersSourceAdapter() {
            @Override
            public HttpFilters filterRequest(org.microproxy.http.HttpRequest request, FlowContext ctx) {
                boolean held = request.uri().equals("/stale");
                return new HttpFiltersAdapter(request, ctx) {
                    @Override
                    public void proxyToServerRequestSending() {
                        if (!held || sending.getCount() == 0) return;
                        sending.countDown();
                        try {
                            release.await(30, java.util.concurrent.TimeUnit.SECONDS);
                        } catch (InterruptedException e) {
                            Thread.currentThread().interrupt();
                        }
                    }
                };
            }
        };
        Origin a = new Origin("a");
        Origin b = new Origin("b");
        b.health.set(503);
        HttpProxyServer proxy = start(MicroProxy.bootstrap().withFiltersSource(holding),
                cluster("type=http,path=/healthz,unhealthy_threshold=1,healthy_threshold=1", a, b));
        assertEquals("healthy /failed_active_hc", ClusterHealthProbe.flags(proxy, "web"));
        java.net.http.HttpClient keeping = java.net.http.HttpClient.newBuilder()
                .version(java.net.http.HttpClient.Version.HTTP_1_1).build();
        closeables.add(keeping);
        assertEquals("a", get(keeping, proxy, "/"));
        java.util.concurrent.CompletableFuture<String> stale =
                java.util.concurrent.CompletableFuture.supplyAsync(() -> get(keeping, proxy, "/stale"));
        assertTrue(sending.await(30, java.util.concurrent.TimeUnit.SECONDS), "the request about to go on the kept connection");
        // (a fails its checks, and b passes: one of two healthy, no panic.)
        a.health.set(503);
        b.health.set(200);
        ClusterHealthProbe.checkAll(proxy, "web");
        assertEquals("/failed_active_hc healthy", ClusterHealthProbe.flags(proxy, "web"));
        // (a closes its connections, and takes no more.)
        a.server.stop(0);
        release.countDown();
        assertEquals("b", stale.get(30, java.util.concurrent.TimeUnit.SECONDS));
        assertEquals(List.of("/"), a.seen);
    }

    private static String get(java.net.http.HttpClient client, HttpProxyServer proxy, String path) {
        try {
            return client.send(java.net.http.HttpRequest.newBuilder(java.net.URI.create("http://127.0.0.1:"
                    + proxy.getListenAddress().getPort() + path)).build(),
                    java.net.http.HttpResponse.BodyHandlers.ofString()).body();
        } catch (IOException e) {
            throw new java.io.UncheckedIOException(e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException(e);
        }
    }

    /**
     * The HTTP/3 listener, bound with the TCP one, takes connections only once the first checks are
     * done, as the TCP one does: a member not checked yet takes no request from it either.
     */
    @Test
    void theHttp3ListenerTakesConnectionsOnlyOnceTheFirstChecksAreDone() throws Exception {
        java.util.concurrent.CountDownLatch checking = new java.util.concurrent.CountDownLatch(1);
        java.util.concurrent.CountDownLatch answer = new java.util.concurrent.CountDownLatch(1);
        HttpServer origin = TestSupport.origin(exchange -> {
            if (exchange.getRequestURI().getPath().equals("/healthz")) {
                checking.countDown();
                try {
                    answer.await(30, java.util.concurrent.TimeUnit.SECONDS);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
            }
            TestSupport.fixed(200, "ok").handle(exchange);
        });
        closeables.add(() -> origin.stop(0));
        org.microproxy.tls.SelfSignedSslContextSource tls = new org.microproxy.tls.SelfSignedSslContextSource();
        HttpProxyServer proxy = ClusterHealthProbe.unstarted(TestBootstrap.bootstrap().withPort(0).withStats(stats)
                .withSslContextSource(tls).withHttp3(true)
                .withReverseRoutes(ReverseRoutes.of(route().to(UpstreamCluster.parse("web=http://127.0.0.1:"
                        + origin.getAddress().getPort()
                        + " health_check:type=http,path=/healthz,interval_ms=3600000,timeout_ms=60000")))));
        ClusterHealthProbe.waitForTheFirstChecks(proxy);
        java.util.concurrent.CompletableFuture<Void> starting =
                java.util.concurrent.CompletableFuture.runAsync(() -> ClusterHealthProbe.start(proxy));
        closeables.add(() -> {
            answer.countDown();
            starting.get(30, java.util.concurrent.TimeUnit.SECONDS);
            proxy.abort();
        });
        assertTrue(checking.await(30, java.util.concurrent.TimeUnit.SECONDS), "the first check in progress");
        assertTrue(ClusterHealthProbe.http3Address(proxy) != null, "bound");
        assertFalse(ClusterHealthProbe.http3Accepting(proxy), "it takes no connection yet");
        answer.countDown();
        starting.get(30, java.util.concurrent.TimeUnit.SECONDS);
        assertTrue(ClusterHealthProbe.http3Accepting(proxy));
        try (H3TestClient client = H3TestClient.connect(
                new InetSocketAddress(TestSupport.LOOPBACK, proxy.getListenAddress().getPort()), "localhost",
                tls.getCertificate())) {
            assertEquals(200, client.get("/x").status());
        }
    }

    /**
     * A start interrupted while it waits for the first checks fails, and stops the proxy, its admin
     * listener included; the starting thread is still interrupted after it.
     */
    @Test
    void anInterruptedStartFailsAndKeepsTheInterrupt() throws Exception {
        java.util.concurrent.CountDownLatch checking = new java.util.concurrent.CountDownLatch(1);
        java.util.concurrent.CountDownLatch answer = new java.util.concurrent.CountDownLatch(1);
        HttpServer origin = TestSupport.origin(exchange -> {
            if (exchange.getRequestURI().getPath().equals("/healthz")) {
                checking.countDown();
                try {
                    answer.await(30, java.util.concurrent.TimeUnit.SECONDS);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
            }
            TestSupport.fixed(200, "ok").handle(exchange);
        });
        closeables.add(() -> origin.stop(0));
        closeables.add(answer::countDown);
        HttpProxyServer proxy = ClusterHealthProbe.unstarted(TestBootstrap.bootstrap().withPort(0).withStats(stats)
                .withAdmin(new InetSocketAddress(TestSupport.LOOPBACK, 0))
                .withReverseRoutes(ReverseRoutes.of(route().to(UpstreamCluster.parse("web=http://127.0.0.1:"
                        + origin.getAddress().getPort()
                        + " health_check:type=http,path=/healthz,interval_ms=3600000,timeout_ms=60000")))));
        ClusterHealthProbe.waitForTheFirstChecks(proxy);
        java.util.concurrent.atomic.AtomicReference<String> outcome = new java.util.concurrent.atomic.AtomicReference<>();
        Thread starting = Thread.ofPlatform().start(() -> {
            try {
                ClusterHealthProbe.start(proxy);
                outcome.set("started");
            } catch (IllegalStateException e) {
                outcome.set(Thread.currentThread().isInterrupted() ? "failed, still interrupted" : "failed");
            }
        });
        assertTrue(checking.await(30, java.util.concurrent.TimeUnit.SECONDS), "the first check in progress");
        TestSupport.eventually("waiting for the first checks", () -> starting.getState() == Thread.State.WAITING
                || starting.getState() == Thread.State.TIMED_WAITING);
        starting.interrupt();
        assertTrue(starting.join(java.time.Duration.ofSeconds(30)));
        assertEquals("failed, still interrupted", outcome.get());
        assertEquals(org.microproxy.ServerState.STOPPED, proxy.state());
    }

    /** An https cluster's check sends the TLS server name it names, not the member's address. */
    @Test
    void anHttpsChecksTlsServerNameIsTheOneItNames() throws Exception {
        List<byte[]> hellos = new CopyOnWriteArrayList<>();
        TestSupport.RawServer member = TestSupport.rawServer(socket -> {
            java.io.DataInputStream in = new java.io.DataInputStream(socket.getInputStream());
            byte[] header = new byte[5];
            in.readFully(header);
            byte[] body = new byte[((header[3] & 0xff) << 8) | (header[4] & 0xff)];
            in.readFully(body);
            hellos.add(body);
            // (No TLS here: closed, which fails the check.)
        });
        closeables.add(member);
        HttpProxyServer proxy = start(MicroProxy.bootstrap(), "web=https://127.0.0.1:" + member.port()
                + " health_check:type=tcp,sni=api.test,interval_ms=3600000,timeout_ms=10000");
        assertEquals("/failed_active_hc", ClusterHealthProbe.flags(proxy, "web"), "no TLS there");
        assertEquals(1, hellos.size());
        assertTrue(new String(hellos.getFirst(), java.nio.charset.StandardCharsets.ISO_8859_1).contains("api.test"),
                "its server name");
    }
}

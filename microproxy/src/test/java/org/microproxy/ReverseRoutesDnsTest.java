package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;
import static org.microproxy.MetricsAssertions.value;
import static org.microproxy.ReverseRoutes.route;

import com.sun.net.httpserver.HttpHandler;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.net.BindException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.UnknownHostException;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.microproxy.impl.ClusterDnsProbe;
import org.microproxy.impl.RouteTableProbe;
import org.microproxy.stats.StatsRegistry;
import org.microproxy.tls.CertificateAuthority;
import org.microproxy.tls.CertificateAuthorityMitmManager;

/**
 * A reverse proxy whose cluster's members are what its names answer ({@link
 * UpstreamCluster.Discovery#STRICT_DNS}): every address gets requests, which carry the name; a
 * cluster with no answer yet answers {@code 503}; a member that leaves finishes its requests and
 * its connections are not kept; the destination policy judges an address at the connect too; and
 * TLS to an address checks the name. The names answer what the test says, and are looked up when
 * the test says (the clusters' own interval is a day).
 *
 * <p>The proxies keep the default destination policy, which denies loopback: the origins here are
 * reachable only as the members of a name the operator configured.
 */
class ReverseRoutesDnsTest {

    private final ChainTestSupport.Proxies proxies = new ChainTestSupport.Proxies();
    private final List<AutoCloseable> closeables = new ArrayList<>();
    private final StatsRegistry stats = StatsRegistry.create();
    private final Map<String, List<InetAddress>> answers = new ConcurrentHashMap<>();

    @AfterEach
    void tearDown() throws Exception {
        proxies.close();
        for (AutoCloseable c : closeables) c.close();
    }

    private void answer(String name, InetAddress... addresses) {
        answers.put(name, List.of(addresses));
    }

    private HttpProxyServerBootstrap bootstrap() {
        return ClusterDnsProbe.lookingUp(MicroProxy.bootstrap().withStats(stats), name -> {
            List<InetAddress> answer = answers.get(name);
            if (answer == null) throw new UnknownHostException(name + ": no such name (test)");
            return answer;
        });
    }

    private HttpProxyServer start(HttpProxyServerBootstrap bootstrap, String cluster) {
        return proxies.start(bootstrap.withReverseRoutes(ReverseRoutes.of(route().to(UpstreamCluster.parse(cluster)))));
    }

    private static String cluster(String scheme, int port, String... options) {
        return "web=" + scheme + "://web.test:" + port + " discovery:strict_dns dns_refresh_ms:86400000 "
                + String.join(" ", options);
    }

    /** An origin that answers its name, and notes each request's {@code Host} and path. */
    private final class Origin {
        final List<String> seen = new CopyOnWriteArrayList<>();
        final HttpServer server;

        Origin(HttpServer server, String name, HttpHandler slow) {
            this.server = server;
            server.createContext("/", exchange -> {
                seen.add(exchange.getRequestHeaders().getFirst("Host") + " " + exchange.getRequestURI());
                if (slow != null && exchange.getRequestURI().getPath().equals("/slow")) slow.handle(exchange);
                TestSupport.fixed(200, name).handle(exchange);
            });
            server.setExecutor(TestSupport.exchangeThreads());
            server.start();
            closeables.add(() -> server.stop(0));
        }
    }

    private static final InetAddress V4 = InetAddress.getLoopbackAddress();
    private static final InetAddress V6 = ipv6Loopback();

    private static InetAddress ipv6Loopback() {
        try {
            return InetAddress.getByName("::1");
        } catch (UnknownHostException e) {
            throw new AssertionError(e);
        }
    }

    /** An origin on {@code 127.0.0.1} and one on {@code ::1}, on the same port: the two addresses of one name. */
    private Origin[] twoOrigins(HttpHandler slow) throws IOException {
        for (int attempt = 0; attempt < 20; attempt++) {
            HttpServer v4 = HttpServer.create(new InetSocketAddress(V4, 0), 0);
            HttpServer v6;
            try {
                v6 = HttpServer.create(new InetSocketAddress(V6, v4.getAddress().getPort()), 0);
            } catch (BindException e) {
                // (Taken on ::1, or no IPv6 loopback at all: the latter is told apart below.)
                v4.stop(0);
                continue;
            } catch (IOException e) {
                v4.stop(0);
                assumeTrue(false, "no IPv6 loopback: " + e);
                return null;
            }
            return new Origin[] {new Origin(v4, "v4", slow), new Origin(v6, "v6", null)};
        }
        assumeTrue(false, "no port free on both loopback addresses");
        return null;
    }

    private static String exchange(HttpProxyServer proxy, String target) throws IOException {
        return TestSupport.rawExchange(proxy.getListenAddress(),
                "GET " + target + " HTTP/1.1\r\nHost: client.test\r\nConnection: close\r\n\r\n");
    }

    private static int status(String response) {
        return Integer.parseInt(response.substring(9, 12));
    }

    private static String body(String response) {
        return response.substring(response.indexOf("\r\n\r\n") + 4);
    }

    private long upstreamConnections() {
        return value(stats, "cluster.web.upstream_cx_active");
    }

    /**
     * Through a chained proxy, a connection to a member is kept and used again: what it is judged
     * a member by is the member's {@code host:port}, not the proxy's.
     */
    @Test
    void aConnectionThroughAChainedProxyToAMemberIsUsedAgain() throws Exception {
        Origin[] origins = twoOrigins(null);
        int port = origins[0].server.getAddress().getPort();
        answer("web.test", V4);
        java.util.concurrent.atomic.AtomicInteger connections = new java.util.concurrent.atomic.AtomicInteger();
        HttpProxyServer chained = proxies.start(TestBootstrap.bootstrap().plusActivityTracker(new ActivityTrackerAdapter() {
            @Override
            public void clientConnected(FlowContext flow) {
                connections.incrementAndGet();
            }
        }));
        HttpProxyServer proxy = start(bootstrap().withChainProxyManager(
                ChainTestSupport.always(ChainTestSupport.http(chained.getListenAddress())))
                .withDestinationPolicy(TestBootstrap.policy()), cluster("http", port));
        java.net.http.HttpClient keeping = keepingClient();
        assertEquals("v4", get(keeping, proxy, "/"));
        assertEquals("v4", get(keeping, proxy, "/again"));
        assertEquals(1, connections.get(), "one connection to the chained proxy, used again");
        // The member leaves: the connection through the proxy to it is not used again.
        answer("web.test", V6);
        ClusterDnsProbe.refresh(proxy, "web");
        assertEquals("v6", get(keeping, proxy, "/"));
        assertEquals(2, connections.get());
    }

    @Test
    void everyAddressOfTheNameGetsRequestsAndTheyCarryTheName() throws Exception {
        Origin[] origins = twoOrigins(null);
        int port = origins[0].server.getAddress().getPort();
        answer("web.test", V6, V4);
        HttpProxyServer proxy = start(bootstrap(), cluster("http", port, "dns_family:all"));
        assertEquals(List.of("127.0.0.1:" + port, "[::1]:" + port), ClusterDnsProbe.members(proxy, "web"),
                "looked up before the proxy started");
        List<String> bodies = new ArrayList<>();
        for (int i = 0; i < 4; i++) bodies.add(body(exchange(proxy, "/" + i)));
        assertEquals(List.of("v4", "v6", "v4", "v6"), bodies, "in turn");
        assertEquals(List.of("web.test:" + port + " /0", "web.test:" + port + " /2"), origins[0].seen);
        assertEquals(List.of("web.test:" + port + " /1", "web.test:" + port + " /3"), origins[1].seen);
        assertEquals(2, value(stats, "cluster.web.membership_total"));
        assertEquals(1, value(stats, "cluster.web.update_attempt"));
        assertEquals(1, value(stats, "cluster.web.update_success"));
        assertEquals(0, value(stats, "cluster.web.update_failure"));
    }

    @Test
    void aClusterWhoseNameHasNotAnsweredAnswers503UntilItDoes() throws Exception {
        Origin[] origins = twoOrigins(null);
        int port = origins[0].server.getAddress().getPort();
        HttpProxyServer proxy = start(bootstrap(), cluster("http", port));
        assertEquals(List.of(), ClusterDnsProbe.members(proxy, "web"));
        assertNotNull(ClusterDnsProbe.lastError(proxy, "web"));
        assertEquals(503, status(exchange(proxy, "/")));
        answer("web.test", V4);
        ClusterDnsProbe.refresh(proxy, "web");
        String response = exchange(proxy, "/");
        assertEquals("v4", body(response), response);
        assertEquals(1, value(stats, "cluster.web.update_failure"));
        assertEquals(1, value(stats, "cluster.web.update_success"));
    }

    /** A client that keeps its connection to the proxy, and so the proxy its own to the server for it. */
    private java.net.http.HttpClient keepingClient() {
        java.net.http.HttpClient client = java.net.http.HttpClient.newBuilder()
                .version(java.net.http.HttpClient.Version.HTTP_1_1).build();
        closeables.add(client);
        return client;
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
            throw new AssertionError(e);
        }
    }

    /**
     * Sends {@code path} to the proxy: on the client that keeps its connection, else on a
     * connection of its own (whose server connection only the shared pool keeps).
     */
    private static String send(java.net.http.HttpClient keeping, HttpProxyServer proxy, String path) {
        if (keeping != null) return get(keeping, proxy, path);
        try {
            return body(exchange(proxy, path));
        } catch (IOException e) {
            throw new java.io.UncheckedIOException(e);
        }
    }

    @org.junit.jupiter.params.ParameterizedTest(name = "shared pool: {0}")
    @org.junit.jupiter.params.provider.ValueSource(booleans = {false, true})
    void aMemberThatLeavesHasItsIdleConnectionsClosed(boolean shared) throws Exception {
        Origin[] origins = twoOrigins(null);
        int port = origins[0].server.getAddress().getPort();
        answer("web.test", V4);
        HttpProxyServer proxy = start(bootstrap().withSharedServerConnectionPool(shared), cluster("http", port));
        java.net.http.HttpClient keeping = shared ? null : keepingClient();
        assertEquals("v4", send(keeping, proxy, "/"));
        TestSupport.eventually("the connection kept", () -> upstreamConnections() == 1);
        // The same answer changes nothing: the connection stays, and is used again.
        ClusterDnsProbe.refresh(proxy, "web");
        assertEquals(1, value(stats, "cluster.web.update_no_rebuild"));
        assertEquals("v4", send(keeping, proxy, "/again"));
        assertEquals(1, upstreamConnections());
        answer("web.test", V6);
        ClusterDnsProbe.refresh(proxy, "web");
        TestSupport.eventually("the connection to the member that left closed", () -> upstreamConnections() == 0);
        assertEquals("v6", send(keeping, proxy, "/"));
        TestSupport.eventually("the new member's kept", () -> upstreamConnections() == 1);
        // The member that left comes back: its connections are kept again.
        answer("web.test", V4);
        ClusterDnsProbe.refresh(proxy, "web");
        TestSupport.eventually("the connection to the member that left closed", () -> upstreamConnections() == 0);
        assertEquals("v4", send(keeping, proxy, "/back"));
        TestSupport.eventually("the member that came back's kept", () -> upstreamConnections() == 1);
        assertEquals("v4", send(keeping, proxy, "/back/again"));
        assertEquals(1, upstreamConnections(), "and used again");
    }

    @org.junit.jupiter.params.ParameterizedTest(name = "shared pool: {0}")
    @org.junit.jupiter.params.provider.ValueSource(booleans = {false, true})
    void aRequestInProgressToAMemberThatLeavesFinishesAndItsConnectionIsNotKept(boolean shared) throws Exception {
        CountDownLatch entered = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        Origin[] origins = twoOrigins(exchange -> {
            entered.countDown();
            try {
                release.await();
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        });
        try {
            int port = origins[0].server.getAddress().getPort();
            answer("web.test", V4);
            HttpProxyServer proxy = start(bootstrap().withSharedServerConnectionPool(shared), cluster("http", port));
            java.net.http.HttpClient keeping = shared ? null : keepingClient();
            CompletableFuture<String> slow = CompletableFuture.supplyAsync(() -> send(keeping, proxy, "/slow"));
            assertTrue(entered.await(30, TimeUnit.SECONDS));
            answer("web.test", V6);
            ClusterDnsProbe.refresh(proxy, "web");
            assertEquals(List.of("[::1]:" + port), ClusterDnsProbe.members(proxy, "web"));
            java.net.http.HttpClient other = shared ? null : keepingClient();
            assertEquals("v6", send(other, proxy, "/"), "new requests go to the member there is now");
            release.countDown();
            assertEquals("v4", slow.get(30, TimeUnit.SECONDS), "the request in progress finished where it was");
            // Only the connection to the member there is now is kept.
            TestSupport.eventually("one connection kept", () -> upstreamConnections() == 1);
            TestSupport.eventually("no requests in progress",
                    () -> RouteTableProbe.active(proxy, "web").stream().allMatch(n -> n == 0));
            assertEquals("v6", send(keeping, proxy, "/"), "the client that had the request goes on to the new member");
            TestSupport.eventually("a connection to it kept for that client too",
                    () -> upstreamConnections() == (shared ? 1 : 2));
        } finally {
            release.countDown();
        }
    }

    @org.junit.jupiter.params.ParameterizedTest(name = "shared pool: {0}")
    @org.junit.jupiter.params.provider.ValueSource(booleans = {false, true})
    void anHttp2ConnectionToAMemberThatLeavesCloses(boolean shared) throws Exception {
        H2TestOrigin.Options options = new H2TestOrigin.Options();
        options.cleartext = true;
        H2TestOrigin origin = new H2TestOrigin(null, options, s -> {
            s.readBody();
            s.respond(200, false, "content-type", "text/plain");
            s.data("over h2c".getBytes(java.nio.charset.StandardCharsets.UTF_8), true);
        });
        closeables.add(() -> H2TestOrigin.closeQuietly(origin));
        answer("web.test", V4);
        HttpProxyServer proxy = start(bootstrap().withSharedServerConnectionPool(shared),
                cluster("h2c", origin.port()));
        // Kept for every client with the shared pool, else for the client that keeps its connection.
        java.net.http.HttpClient keeping = shared ? null : keepingClient();
        assertTrue(send(keeping, proxy, "/").contains("over h2c"));
        TestSupport.eventually("the HTTP/2 connection kept", () -> upstreamConnections() == 1);
        ClusterDnsProbe.refresh(proxy, "web");
        assertTrue(send(keeping, proxy, "/again").contains("over h2c"));
        assertEquals(1, upstreamConnections(), "the same answer: kept, and used again");
        assertEquals(1, origin.accepts.get());
        // (A documentation address: nothing is sent to it, no request being made.)
        answer("web.test", InetAddress.getByName("192.0.2.1"));
        ClusterDnsProbe.refresh(proxy, "web");
        TestSupport.eventually("the HTTP/2 connection to the member that left closed", () -> upstreamConnections() == 0);
    }

    /**
     * A request on a kept connection to a member that left meanwhile, which the server closed (a
     * stale connection), goes again to a member there is, not to the address that left.
     */
    @Test
    void aStaleConnectionToAMemberThatLeftIsRetriedOnAMemberThereIs() throws Exception {
        CountDownLatch sending = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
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
                            TestSupport.await(release, 30, TimeUnit.SECONDS);
                        } catch (InterruptedException e) {
                            Thread.currentThread().interrupt();
                        }
                    }
                };
            }
        };
        Origin[] origins = twoOrigins(null);
        int port = origins[0].server.getAddress().getPort();
        answer("web.test", V4);
        HttpProxyServer proxy = start(bootstrap().withFiltersSource(holding), cluster("http", port));
        java.net.http.HttpClient keeping = keepingClient();
        assertEquals("v4", send(keeping, proxy, "/"));
        TestSupport.eventually("the connection kept", () -> upstreamConnections() == 1);
        CompletableFuture<String> stale = CompletableFuture.supplyAsync(() -> send(keeping, proxy, "/stale"));
        assertTrue(sending.await(30, TimeUnit.SECONDS), "the request about to go on the kept connection");
        answer("web.test", V6);
        ClusterDnsProbe.refresh(proxy, "web");
        // (The member that left closes its connections, and takes no more.)
        origins[0].server.stop(0);
        release.countDown();
        assertEquals("v6", stale.get(30, TimeUnit.SECONDS));
        assertEquals(List.of("web.test:" + port + " /"), origins[0].seen);
    }

    /**
     * A member that leaves while the stale connection to it closes (a tracker's serverDisconnected
     * sees the lookup's change) is not where the request goes again.
     */
    @Test
    void aMemberThatLeavesAsTheStaleConnectionClosesIsNotRetried() throws Exception {
        CountDownLatch sending = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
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
                            TestSupport.await(release, 30, TimeUnit.SECONDS);
                        } catch (InterruptedException e) {
                            Thread.currentThread().interrupt();
                        }
                    }
                };
            }
        };
        java.util.concurrent.atomic.AtomicBoolean armed = new java.util.concurrent.atomic.AtomicBoolean();
        HttpProxyServer[] started = new HttpProxyServer[1];
        ActivityTracker changing = new ActivityTracker() {
            @Override
            public void serverDisconnected(FullFlowContext flowContext, java.net.InetSocketAddress serverAddress) {
                if (!armed.compareAndSet(true, false)) return;
                answer("web.test", V6);
                ClusterDnsProbe.refresh(started[0], "web");
            }
        };
        Origin[] origins = twoOrigins(null);
        int port = origins[0].server.getAddress().getPort();
        answer("web.test", V4);
        HttpProxyServer proxy = start(bootstrap().withFiltersSource(holding).plusActivityTracker(changing),
                cluster("http", port));
        started[0] = proxy;
        java.net.http.HttpClient keeping = keepingClient();
        assertEquals("v4", send(keeping, proxy, "/"));
        TestSupport.eventually("the connection kept", () -> upstreamConnections() == 1);
        CompletableFuture<String> stale = CompletableFuture.supplyAsync(() -> send(keeping, proxy, "/stale"));
        assertTrue(sending.await(30, TimeUnit.SECONDS), "the request about to go on the kept connection");
        // (The server closes the kept connection; the member leaves as the proxy closes it too.)
        origins[0].server.stop(0);
        armed.set(true);
        release.countDown();
        assertEquals("v6", stale.get(30, TimeUnit.SECONDS));
        assertEquals(List.of("web.test:" + port + " /"), origins[0].seen);
    }

    /**
     * A member one cluster drops as another takes it on keeps the connections made for the other
     * once it has: the retirement closes only those there were when it left.
     */
    @Test
    void aMemberThatMovesToAnotherClusterKeepsTheConnectionsMadeThere() throws Exception {
        Origin[] origins = twoOrigins(null);
        int port = origins[0].server.getAddress().getPort();
        answer("a.test", V4);
        answer("b.test", V6);
        HttpProxyServer proxy = proxies.start(bootstrap().withReverseRoutes(ReverseRoutes.of(
                route().path("/a").to(UpstreamCluster.parse(
                        "a=http://a.test:" + port + " discovery:strict_dns dns_refresh_ms:86400000")),
                route().path("/b").to(UpstreamCluster.parse(
                        "b=http://b.test:" + port + " discovery:strict_dns dns_refresh_ms:86400000")))));
        java.net.http.HttpClient keeping = keepingClient();
        answer("a.test", V6);
        java.util.concurrent.atomic.AtomicBoolean once = new java.util.concurrent.atomic.AtomicBoolean();
        // (As a drops 127.0.0.1, b takes it, and a request makes a connection to it for b.)
        ClusterDnsProbe.changed(() -> {
            if (!once.compareAndSet(false, true)) return;
            answer("b.test", V4);
            ClusterDnsProbe.refresh(proxy, "b");
            assertEquals("v4", send(keeping, proxy, "/b"));
        });
        try {
            ClusterDnsProbe.refresh(proxy, "a");
        } finally {
            ClusterDnsProbe.changed(null);
        }
        assertTrue(once.get());
        assertEquals("v4", send(keeping, proxy, "/b"));
        assertEquals(1, value(stats, "cluster.b.upstream_cx_total"), "b's connection kept, and used again");
    }

    @Test
    void aConnectionMadeToAMemberAfterItLeftIsNotKept() throws Exception {
        CountDownLatch resolving = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        Origin[] origins = twoOrigins(null);
        int port = origins[0].server.getAddress().getPort();
        HttpFiltersSource late = new HttpFiltersSourceAdapter() {
            @Override
            public HttpFilters filterRequest(org.microproxy.http.HttpRequest request, FlowContext ctx) {
                boolean held = request.uri().equals("/late");
                return new HttpFiltersAdapter(request, ctx) {
                    @Override
                    public InetSocketAddress proxyToServerResolutionStarted(String hostAndPort) {
                        if (held) {
                            resolving.countDown();
                            try {
                                TestSupport.await(release, 30, TimeUnit.SECONDS);
                            } catch (InterruptedException e) {
                                Thread.currentThread().interrupt();
                            }
                        }
                        return null;
                    }
                };
            }
        };
        answer("web.test", V4);
        HttpProxyServer proxy = start(bootstrap().withSharedServerConnectionPool(true).withFiltersSource(late),
                cluster("http", port));
        CompletableFuture<String> slow = CompletableFuture.supplyAsync(() -> send(null, proxy, "/late"));
        assertTrue(resolving.await(30, TimeUnit.SECONDS));
        answer("web.test", V6);
        ClusterDnsProbe.refresh(proxy, "web");
        release.countDown();
        // Its connection was made after the member left: answered on, then closed, not pooled.
        assertEquals("v4", slow.get(30, TimeUnit.SECONDS));
        TestSupport.eventually("the late connection closed", () -> upstreamConnections() == 0);
        assertEquals("v6", send(null, proxy, "/"));
        TestSupport.eventually("the member's kept", () -> upstreamConnections() == 1);
    }

    @Test
    void anAddressDeniedSinceItBecameAMemberIsRefusedAtTheConnect() throws Exception {
        Origin[] origins = twoOrigins(null);
        int port = origins[0].server.getAddress().getPort();
        answer("web.test", V4);
        HttpProxyServer proxy = start(bootstrap().withDestinationPolicy(DestinationPolicy.denyInternal().toBuilder()
                .deny("127.0.0.1/32").build()), cluster("http", port));
        assertEquals(List.of(), ClusterDnsProbe.members(proxy, "web"), "a denylisted answer is no member");
        assertEquals(503, status(exchange(proxy, "/")));
        // A member judged before the denylist had it (here, put in without a lookup).
        ClusterDnsProbe.member(proxy, "web", "127.0.0.1", "web.test", port);
        String response = exchange(proxy, "/");
        assertEquals(403, status(response), response);
        assertEquals(List.of(), origins[0].seen);
    }

    /** With the stats off, the cluster's entry still has its circuit breakers and discovery. */
    @Test
    void withTheStatsOffTheAdminListsTheClustersBreakers() throws Exception {
        answer("web.test", V4);
        HttpProxyServer proxy = proxies.start(ClusterDnsProbe.lookingUp(MicroProxy.bootstrap(), name -> {
            List<InetAddress> answer = answers.get(name);
            if (answer == null) throw new UnknownHostException(name + ": no such name (test)");
            return answer;
        }).withAdmin(new InetSocketAddress(TestSupport.LOOPBACK, 0))
                .withCircuitBreakers(CircuitBreakers.of(new CircuitBreakers.Thresholds(7, 1024, 1024, 3)))
                .withReverseRoutes(ReverseRoutes.of(route().to(UpstreamCluster.parse(cluster("http", 80))))));
        String clusters = admin(proxy, "/clusters");
        for (String line : List.of("web::discovery::strict_dns", "web::default_priority::max_connections::7")) {
            assertTrue(clusters.contains("\n" + line + "\n"), line + " in " + clusters);
        }
    }

    @Test
    void theAdminListsTheMembersAndTheirNamesAndTheDumpTheDiscovery() throws Exception {
        Origin[] origins = twoOrigins(null);
        int port = origins[0].server.getAddress().getPort();
        answer("web.test", V4);
        HttpProxyServer proxy = start(bootstrap().withAdmin(new InetSocketAddress(TestSupport.LOOPBACK, 0)),
                cluster("http", port, "dns_family:v4_only"));
        String clusters = admin(proxy, "/clusters");
        assertEquals(1, clusters.split("\nweb::type::", -1).length - 1, "one entry for the cluster: " + clusters);
        String json = admin(proxy, "/clusters?format=json");
        assertEquals(1, json.split("\"name\" *: *\"web\"", -1).length - 1, "one entry for the cluster: " + json);
        for (String line : List.of("web::type::routes", "web::discovery::strict_dns",
                "web::127.0.0.1:" + port + "::hostname::web.test",
                "web::127.0.0.1:" + port + "::weight::1", "web::update_attempt::1", "web::membership_total::1")) {
            assertTrue(clusters.contains("\n" + line + "\n"), line + " in " + clusters);
        }
        assertTrue(!clusters.contains("web::last_error"), clusters);
        answers.remove("web.test");
        ClusterDnsProbe.refresh(proxy, "web");
        clusters = admin(proxy, "/clusters");
        assertTrue(clusters.contains("\nweb::last_error::the lookup of web.test failed: web.test: no such name (test)\n"),
                clusters);
        assertTrue(clusters.contains("\nweb::127.0.0.1:" + port + "::hostname::web.test\n"), "kept: " + clusters);
        String dump = admin(proxy, "/config_dump").replace(" ", "").replace("\n", "");
        assertTrue(dump.contains("\"discovery\":\"strict_dns\",\"dns_refresh_ms\":86400000,\"dns_family\":\"v4_only\""),
                dump);
    }

    /** An origin on {@code 127.0.0.1} that answers {@code 503} to everything, and the {@code Host} of each request. */
    private record Failing(int port, List<String> hosts) {}

    private Failing failing() throws IOException {
        HttpServer server = HttpServer.create(new InetSocketAddress(V4, 0), 0);
        List<String> hosts = new CopyOnWriteArrayList<>();
        server.createContext("/", exchange -> {
            hosts.add(exchange.getRequestHeaders().getFirst("Host"));
            TestSupport.fixed(503, "down").handle(exchange);
        });
        server.setExecutor(TestSupport.exchangeThreads());
        server.start();
        closeables.add(() -> server.stop(0));
        return new Failing(server.getAddress().getPort(), hosts);
    }

    private HttpProxyServer retrying(String endpoints) {
        RetryPolicy once = RetryPolicy.builder().retryOn(RetryPolicy.RetryOn.FIVE_XX).numRetries(1)
                .backoff(RetryBackoff.none()).build();
        return proxies.start(bootstrap().withRetryPolicy(once).withReverseRoutes(ReverseRoutes.of(route().to(
                UpstreamCluster.parse("web=http://" + endpoints + " discovery:strict_dns dns_refresh_ms:86400000")))));
    }

    /**
     * A filter that, as the first request for anything is about to go (once), has the names answer
     * {@code then} and the cluster {@code web} looked up again.
     */
    private HttpFiltersSource changingOnce(Map<String, InetAddress> then, HttpProxyServer[] proxy) {
        java.util.concurrent.atomic.AtomicBoolean once = new java.util.concurrent.atomic.AtomicBoolean();
        return new HttpFiltersSourceAdapter() {
            @Override
            public HttpFilters filterRequest(org.microproxy.http.HttpRequest request, FlowContext ctx) {
                return new HttpFiltersAdapter(request, ctx) {
                    @Override
                    public InetSocketAddress proxyToServerResolutionStarted(String hostAndPort) {
                        if (once.compareAndSet(false, true)) {
                            then.forEach((name, address) -> answer(name, address));
                            ClusterDnsProbe.refresh(proxy[0], "web");
                        }
                        return null;
                    }
                };
            }
        };
    }

    /**
     * A retry to the same address, which another name answers since the request went (the one it
     * went as no longer does), carries that name.
     */
    @Test
    void aRetryToTheSameAddressNowAnotherNamesCarriesThatName() throws Exception {
        Failing failing = failing();
        int port = failing.port();
        // (::1 is no member: b.test's answer is refused, then a.test's.)
        answer("a.test", V4);
        answer("b.test", V6);
        HttpProxyServer[] proxy = new HttpProxyServer[1];
        RetryPolicy once = RetryPolicy.builder().retryOn(RetryPolicy.RetryOn.FIVE_XX).numRetries(1)
                .backoff(RetryBackoff.none()).build();
        proxy[0] = proxies.start(bootstrap().withRetryPolicy(once)
                .withDestinationPolicy(DestinationPolicy.denyInternal().toBuilder().deny("::1/128").build())
                .withFiltersSource(changingOnce(Map.of("a.test", V6, "b.test", V4), proxy))
                .withReverseRoutes(ReverseRoutes.of(route().to(UpstreamCluster.parse("web=http://a.test:" + port
                        + ",b.test:" + port + " discovery:strict_dns dns_refresh_ms:86400000")))));
        assertEquals(List.of("127.0.0.1:" + port), ClusterDnsProbe.members(proxy[0], "web"));
        assertEquals(503, status(exchange(proxy[0], "/")));
        assertEquals(List.of("a.test:" + port, "b.test:" + port), failing.hosts());
    }

    /**
     * A request on a stale connection, retried at the same address now another name's, asks the
     * chained proxy manager again: its answer for the first name's request is not the other's.
     */
    @Test
    void aStaleRetryToTheSameAddressNowAnotherNamesAsksTheManagerAgain() throws Exception {
        List<String> hosts = new CopyOnWriteArrayList<>();
        CountDownLatch closeFirst = new CountDownLatch(1);
        CountDownLatch firstClosed = new CountDownLatch(1);
        java.util.concurrent.atomic.AtomicInteger accepted = new java.util.concurrent.atomic.AtomicInteger();
        TestSupport.RawServer origin = TestSupport.rawServer(socket -> {
            boolean first = accepted.incrementAndGet() == 1;
            java.io.InputStream in = socket.getInputStream();
            java.io.OutputStream out = socket.getOutputStream();
            while (true) {
                String head = TestSupport.readUntil(in, "\r\n\r\n");
                if (head.isEmpty()) return;
                String host = head.lines().filter(l -> l.toLowerCase(java.util.Locale.ROOT).startsWith("host:"))
                        .map(l -> l.substring(5).trim()).findFirst().orElse("");
                hosts.add(host);
                byte[] body = host.getBytes(java.nio.charset.StandardCharsets.US_ASCII);
                out.write(("HTTP/1.1 200 OK\r\nContent-Length: " + body.length + "\r\n\r\n")
                        .getBytes(java.nio.charset.StandardCharsets.US_ASCII));
                out.write(body);
                out.flush();
                if (first) {
                    TestSupport.await(closeFirst, 30, TimeUnit.SECONDS);
                    socket.close();
                    firstClosed.countDown();
                    return;
                }
            }
        });
        closeables.add(origin);
        int port = origin.port();
        answer("a.test", V4);
        answer("b.test", V6);
        List<String> asked = new CopyOnWriteArrayList<>();
        HttpProxyServer[] proxy = new HttpProxyServer[1];
        HttpFiltersSource holding = new HttpFiltersSourceAdapter() {
            @Override
            public HttpFilters filterRequest(org.microproxy.http.HttpRequest request, FlowContext ctx) {
                boolean held = request.uri().equals("/stale");
                return new HttpFiltersAdapter(request, ctx) {
                    @Override
                    public void proxyToServerRequestSending() {
                        if (!held || closeFirst.getCount() == 0) return;
                        // (127.0.0.1 is b.test's now, and the kept connection closes.)
                        answer("a.test", V6);
                        answer("b.test", V4);
                        ClusterDnsProbe.refresh(proxy[0], "web");
                        closeFirst.countDown();
                        try {
                            TestSupport.await(firstClosed, 30, TimeUnit.SECONDS);
                        } catch (InterruptedException e) {
                            Thread.currentThread().interrupt();
                        }
                    }
                };
            }
        };
        proxy[0] = proxies.start(bootstrap().withFiltersSource(holding)
                .withDestinationPolicy(DestinationPolicy.denyInternal().toBuilder().deny("::1/128").build())
                .withChainProxyManager((request, queue, details) -> {
                    asked.add(request.headers().get("Host"));
                    queue.add(ChainedProxyAdapter.FALLBACK_TO_DIRECT_CONNECTION);
                })
                .withReverseRoutes(ReverseRoutes.of(route().to(UpstreamCluster.parse("web=http://a.test:" + port
                        + ",b.test:" + port + " discovery:strict_dns dns_refresh_ms:86400000")))));
        java.net.http.HttpClient keeping = keepingClient();
        assertEquals("a.test:" + port, send(keeping, proxy[0], "/"));
        assertEquals("b.test:" + port, send(keeping, proxy[0], "/stale"));
        assertTrue(asked.contains("b.test:" + port), "the manager asked about b.test's request: " + asked);
    }

    /**
     * A TLS retry to the same address, which another name answers since the request went, asks for
     * and checks that name: the first name's identity is not kept.
     */
    @Test
    void aTlsRetryToTheSameAddressNowAnotherNamesChecksThatName() throws Exception {
        CertificateAuthority ca = CertificateAuthority.generate("DNS CA");
        List<String> seen = new CopyOnWriteArrayList<>();
        HttpServer origin = TestSupport.httpsOrigin(ca.serverContext("b.test"), exchange -> {
            seen.add(exchange.getRequestHeaders().getFirst("Host"));
            TestSupport.fixed(200, "tls").handle(exchange);
        });
        closeables.add(() -> origin.stop(0));
        int port = origin.getAddress().getPort();
        answer("a.test", V4);
        answer("b.test", V6);
        HttpProxyServer[] proxy = new HttpProxyServer[1];
        RetryPolicy once = RetryPolicy.builder().retryOn(RetryPolicy.RetryOn.CONNECT_FAILURE).numRetries(1)
                .backoff(RetryBackoff.none()).build();
        proxy[0] = proxies.start(bootstrap().withRetryPolicy(once)
                .withDestinationPolicy(DestinationPolicy.denyInternal().toBuilder().deny("::1/128").build())
                .withManInTheMiddle(new CertificateAuthorityMitmManager(CertificateAuthority.generate("unused"),
                        ca.clientContext()))
                .withFiltersSource(changingOnce(Map.of("a.test", V6, "b.test", V4), proxy))
                .withReverseRoutes(ReverseRoutes.of(route().to(UpstreamCluster.parse("web=https://a.test:" + port
                        + ",b.test:" + port + " discovery:strict_dns dns_refresh_ms:86400000")))));
        String response = exchange(proxy[0], "/");
        assertEquals("tls", body(response), response);
        assertEquals(List.of("b.test:" + port), seen);
    }

    /**
     * A name that leaves an address another name now has takes its connections with it: those
     * were made with its TLS identity, and serve the other name not at all. With one connection
     * allowed, the other name's request has one.
     */
    @Test
    void aNameThatLeavesAnAddressAnotherNowHasTakesItsConnections() throws Exception {
        CertificateAuthority ca = CertificateAuthority.generate("DNS CA");
        List<String> seen = new CopyOnWriteArrayList<>();
        HttpServer origin = TestSupport.httpsOrigin(ca.serverContext("a.test", "b.test"), exchange -> {
            seen.add(exchange.getRequestHeaders().getFirst("Host"));
            TestSupport.fixed(200, "tls").handle(exchange);
        });
        closeables.add(() -> origin.stop(0));
        int port = origin.getAddress().getPort();
        answer("a.test", V4);
        answer("b.test", V6);
        HttpProxyServer proxy = proxies.start(bootstrap()
                .withDestinationPolicy(DestinationPolicy.denyInternal().toBuilder().deny("::1/128").build())
                .withCircuitBreakers(CircuitBreakers.of(new CircuitBreakers.Thresholds(1, 1024, 1024, 3)))
                .withManInTheMiddle(new CertificateAuthorityMitmManager(CertificateAuthority.generate("unused"),
                        ca.clientContext()))
                .withReverseRoutes(ReverseRoutes.of(route().to(UpstreamCluster.parse("web=https://a.test:" + port
                        + ",b.test:" + port + " discovery:strict_dns dns_refresh_ms:86400000")))));
        java.net.http.HttpClient keeping = keepingClient();
        assertEquals("tls", send(keeping, proxy, "/"));
        TestSupport.eventually("a.test's connection kept", () -> upstreamConnections() == 1);
        // (127.0.0.1 is b.test's now; a.test's answer is denied.)
        answer("a.test", V6);
        answer("b.test", V4);
        ClusterDnsProbe.refresh(proxy, "web");
        assertEquals("tls", send(keeping, proxy, "/"));
        assertEquals(List.of("a.test:" + port, "b.test:" + port), seen);
    }

    @Test
    void aRetryToAMemberOfAnotherNameCarriesThatName() throws Exception {
        Failing a = failing();
        Failing b = failing();
        answer("a.test", V4);
        answer("b.test", V4);
        HttpProxyServer proxy = retrying("a.test:" + a.port() + ",b.test:" + b.port());
        assertEquals(503, status(exchange(proxy, "/")));
        // (Whichever was first, the retry went to the other.)
        assertEquals(List.of("a.test:" + a.port()), a.hosts());
        assertEquals(List.of("b.test:" + b.port()), b.hosts());
    }

    @Test
    void aRetryBetweenALiteralAndANameCarriesEachOnesHost() throws Exception {
        Failing literal = failing();
        Failing named = failing();
        answer("a.test", V4);
        HttpProxyServer proxy = retrying("127.0.0.1:" + literal.port() + ",a.test:" + named.port());
        assertEquals(503, status(exchange(proxy, "/")));
        assertEquals(List.of("127.0.0.1:" + literal.port()), literal.hosts());
        assertEquals(List.of("a.test:" + named.port()), named.hosts());
    }

    /** A filter that holds the request for {@code /late} as its connection is about to be made, until {@code release}. */
    private static HttpFiltersSource holdingLate(CountDownLatch resolving, CountDownLatch release) {
        return new HttpFiltersSourceAdapter() {
            @Override
            public HttpFilters filterRequest(org.microproxy.http.HttpRequest request, FlowContext ctx) {
                boolean held = request.uri().equals("/late");
                return new HttpFiltersAdapter(request, ctx) {
                    @Override
                    public InetSocketAddress proxyToServerResolutionStarted(String hostAndPort) {
                        if (held) {
                            resolving.countDown();
                            try {
                                TestSupport.await(release, 30, TimeUnit.SECONDS);
                            } catch (InterruptedException e) {
                                Thread.currentThread().interrupt();
                            }
                        }
                        return null;
                    }
                };
            }
        };
    }

    /** The proxy on a TLS listener that speaks HTTP/2 to its clients, and such a client. */
    private record Tls(HttpProxyServer proxy, java.net.http.HttpClient client) {
        String get(String path) throws Exception {
            java.net.http.HttpResponse<String> response = client.send(java.net.http.HttpRequest.newBuilder(
                    java.net.URI.create("https://localhost:" + proxy.getListenAddress().getPort() + path))
                    .timeout(java.time.Duration.ofSeconds(20)).build(),
                    java.net.http.HttpResponse.BodyHandlers.ofString());
            assertEquals(java.net.http.HttpClient.Version.HTTP_2, response.version());
            return response.body();
        }
    }

    private Tls http2Clients(HttpProxyServerBootstrap bootstrap, String cluster) {
        org.microproxy.tls.SelfSignedSslContextSource listener =
                new org.microproxy.tls.SelfSignedSslContextSource(false, true, "localhost");
        HttpProxyServer proxy = start(bootstrap.withSslContextSource(listener).withHttp2(true), cluster);
        java.net.http.HttpClient client = java.net.http.HttpClient.newBuilder()
                .version(java.net.http.HttpClient.Version.HTTP_2)
                .sslContext(org.microproxy.tls.SslContexts.trusting(listener.getCertificate()))
                .connectTimeout(java.time.Duration.ofSeconds(10)).build();
        closeables.add(client);
        return new Tls(proxy, client);
    }

    @Test
    void anHttp2ClientsConnectionToAMemberThatLeavesIsClosed() throws Exception {
        Origin[] origins = twoOrigins(null);
        int port = origins[0].server.getAddress().getPort();
        answer("web.test", V4);
        Tls tls = http2Clients(bootstrap(), cluster("http", port));
        assertEquals("v4", tls.get("/"));
        TestSupport.eventually("the connection kept for the client's streams", () -> upstreamConnections() == 1);
        answer("web.test", V6);
        ClusterDnsProbe.refresh(tls.proxy(), "web");
        TestSupport.eventually("the connection to the member that left closed", () -> upstreamConnections() == 0);
        assertEquals("v6", tls.get("/"));
        TestSupport.eventually("the new member's kept", () -> upstreamConnections() == 1);
    }

    @Test
    void anHttp2ClientsConnectionMadeToAMemberAfterItLeftIsNotKept() throws Exception {
        CountDownLatch resolving = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        Origin[] origins = twoOrigins(null);
        int port = origins[0].server.getAddress().getPort();
        answer("web.test", V4);
        Tls tls = http2Clients(bootstrap().withFiltersSource(holdingLate(resolving, release)), cluster("http", port));
        CompletableFuture<String> late = CompletableFuture.supplyAsync(() -> {
            try {
                return tls.get("/late");
            } catch (Exception e) {
                throw new java.util.concurrent.CompletionException(e);
            }
        });
        assertTrue(resolving.await(30, TimeUnit.SECONDS));
        answer("web.test", V6);
        ClusterDnsProbe.refresh(tls.proxy(), "web");
        release.countDown();
        assertEquals("v4", late.get(30, TimeUnit.SECONDS));
        TestSupport.eventually("the late connection closed", () -> upstreamConnections() == 0);
        assertEquals("v6", tls.get("/"));
        TestSupport.eventually("the member's kept", () -> upstreamConnections() == 1);
    }

    @Test
    void anHttp2ConnectionMadeToAMemberAfterItLeftCloses() throws Exception {
        CountDownLatch resolving = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        H2TestOrigin.Options options = new H2TestOrigin.Options();
        options.cleartext = true;
        H2TestOrigin origin = new H2TestOrigin(null, options, s -> {
            s.readBody();
            s.respond(200, false, "content-type", "text/plain");
            s.data("over h2c".getBytes(java.nio.charset.StandardCharsets.UTF_8), true);
        });
        closeables.add(() -> H2TestOrigin.closeQuietly(origin));
        answer("web.test", V4);
        HttpProxyServer proxy = start(bootstrap().withSharedServerConnectionPool(true)
                .withFiltersSource(holdingLate(resolving, release)), cluster("h2c", origin.port()));
        CompletableFuture<String> late = CompletableFuture.supplyAsync(() -> send(null, proxy, "/late"));
        assertTrue(resolving.await(30, TimeUnit.SECONDS));
        // (A documentation address: nothing is sent to it, no request being made.)
        answer("web.test", InetAddress.getByName("192.0.2.1"));
        ClusterDnsProbe.refresh(proxy, "web");
        release.countDown();
        assertTrue(late.get(30, TimeUnit.SECONDS).contains("over h2c"));
        TestSupport.eventually("the late HTTP/2 connection closed", () -> upstreamConnections() == 0);
    }

    private static String admin(HttpProxyServer proxy, String path) throws IOException {
        String response = TestSupport.rawExchange(proxy.getAdminAddress(),
                "GET " + path + " HTTP/1.0\r\nHost: 127.0.0.1\r\n\r\n");
        assertEquals(200, status(response), response);
        return "\n" + body(response);
    }

    @Test
    void aTlsMemberIsAskedForAndCheckedByTheName() throws Exception {
        CertificateAuthority ca = CertificateAuthority.generate("DNS CA");
        List<String> seen = new CopyOnWriteArrayList<>();
        HttpServer origin = TestSupport.httpsOrigin(ca.serverContext("web.test"), exchange -> {
            seen.add(exchange.getRequestHeaders().getFirst("Host"));
            TestSupport.fixed(200, "tls").handle(exchange);
        });
        closeables.add(() -> origin.stop(0));
        int port = origin.getAddress().getPort();
        answer("web.test", V4);
        // (Destinations are not judged here, so that the address alone may be connected to below.)
        HttpProxyServer proxy = start(bootstrap().withDestinationPolicy(DestinationPolicy.permitAll())
                .withManInTheMiddle(new CertificateAuthorityMitmManager(CertificateAuthority.generate("unused"),
                        ca.clientContext())), cluster("https", port));
        String response = exchange(proxy, "/");
        assertEquals("tls", body(response), response);
        assertEquals(List.of("web.test:" + port), seen);
        // The same address as an endpoint of its own is checked against the address, which the certificate is not for.
        ClusterDnsProbe.member(proxy, "web", "127.0.0.1", null, port);
        assertEquals(502, status(exchange(proxy, "/")));
        assertEquals(1, seen.size());
    }
}

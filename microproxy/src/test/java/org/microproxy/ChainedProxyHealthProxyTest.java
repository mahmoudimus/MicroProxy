package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.microproxy.MetricsAssertions.value;

import java.io.IOException;
import java.io.InputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Properties;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.microproxy.impl.BootstrapView;
import org.microproxy.impl.ChainedProxyHealthProbe;
import org.microproxy.impl.OutlierDetectionProbe;
import org.microproxy.stats.StatsRegistry;
import org.microproxy.tls.CertificateAuthority;

/**
 * Active health checks of chained proxies: a proxy that answers, but whose own way out is dead, is no
 * longer waited for; and no check, whoever makes it fail, opens a way past the proxies.
 */
@Timeout(120)
class ChainedProxyHealthProxyTest {

    private final List<AutoCloseable> closing = new ArrayList<>();
    private StatsRegistry stats = StatsRegistry.create();
    private final CountDownLatch over = new CountDownLatch(1);
    private TestSupport.RawServer origin;
    /** The connections straight to it. (The proxies here answer themselves.) */
    private final AtomicInteger direct = new AtomicInteger();
    private TestSupport.RawServer probe;
    private HttpProxyServer proxy;

    @AfterEach
    void close() throws Exception {
        over.countDown();
        if (proxy != null) proxy.abort();
        for (AutoCloseable c : closing) c.close();
    }

    private <T extends AutoCloseable> T closing(T c) {
        closing.add(c);
        return c;
    }

    /** What the checks' tunnels go to. */
    private String target() {
        if (probe == null) probe = closing(TestSupport.rawServer(s -> s.getInputStream().read()));
        return "127.0.0.1:" + probe.port();
    }

    private String origin() {
        if (origin == null) {
            origin = closing(TestSupport.rawServer(s -> {
                direct.incrementAndGet();
                while (!TestSupport.readUntil(s.getInputStream(), "\r\n\r\n").isEmpty()) {
                    TestSupport.write(s.getOutputStream(), "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
                }
            }));
        }
        return "127.0.0.1:" + origin.port();
    }

    private enum Way { OUT, REFUSED, SILENT }

    /** Which proxies requests came to, in their order. */
    private final List<Proxy> served = new CopyOnWriteArrayList<>();

    /** An HTTP proxy that is always there, with ways out that a test takes away: that of checks, and that of requests. */
    private final class Proxy implements AutoCloseable {
        final TestSupport.RawServer server = TestSupport.rawServer(this::serve);
        final List<String> requests = new CopyOnWriteArrayList<>();
        final AtomicInteger checks = new AtomicInteger();
        volatile Way checked = Way.OUT;
        volatile Way requested = Way.OUT;

        private void serve(Socket s) throws IOException {
            InputStream in = s.getInputStream();
            while (true) {
                String head = TestSupport.readUntil(in, "\r\n\r\n");
                if (head.isEmpty()) return;
                boolean check = head.startsWith("CONNECT " + target() + " ");
                if (check) checks.incrementAndGet();
                else {
                    served.add(this);
                    requests.add(head.lines().findFirst().orElse(""));
                }
                switch (check ? checked : requested) {
                    case SILENT -> {
                        try {
                            over.await();
                        } catch (InterruptedException e) {
                            return;
                        }
                    }
                    case REFUSED -> TestSupport.write(s.getOutputStream(), "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n");
                    case OUT -> TestSupport.write(s.getOutputStream(), head.startsWith("CONNECT ") ? "HTTP/1.1 200 OK\r\n\r\n"
                            : "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
                }
            }
        }

        String url() {
            return "http://127.0.0.1:" + server.port();
        }

        ChainedProxy chained() {
            return UpstreamProxyManager.proxy(url());
        }

        @Override
        public void close() throws IOException {
            server.close();
        }
    }

    private static String cluster(ChainedProxy p) {
        return "chained_proxy.127_0_0_1_" + p.getChainedProxyAddress().getPort() + ".health_check.";
    }

    /** With an interval so long that the tests begin the checks ({@link #eventually}). */
    private ChainedProxyHealthCheck check() {
        return ChainedProxyHealthCheck.to(target()).withInterval(Duration.ofHours(1)).withTimeout(Duration.ofSeconds(20))
                .withUnhealthyThreshold(2);
    }

    private HttpProxyServerBootstrap through(ChainedProxyHealthCheck check, boolean direct, Proxy... proxies) {
        UpstreamProxyManager manager = UpstreamProxyManager.of(List.of(proxies).stream().map(Proxy::url).toList(), List.of(), null)
                .withFallbackToDirect(direct);
        stats = StatsRegistry.create();
        return TestBootstrap.bootstrap().withPort(0).withStats(stats).withChainProxyManager(manager)
                .withChainedProxyHealthCheck(check, List.of());
    }

    private void eventually(ChainedProxy p, boolean healthy) {
        checking(healthy ? "healthy" : "unhealthy", () -> value(stats, cluster(p) + "healthy") == (healthy ? 1 : 0));
    }

    /** Has the proxies checked, one time after the other, until {@code done}. */
    private void checking(String what, java.util.function.BooleanSupplier done) {
        TestSupport.eventually(what, () -> {
            if (done.getAsBoolean()) return true;
            ChainedProxyHealthProbe.begin(proxy);
            return false;
        });
    }

    private int ask(boolean connect) throws Exception {
        try (Socket client = client()) {
            return ask(client, connect);
        }
    }

    private Socket client() throws IOException {
        Socket client = new Socket(TestSupport.LOOPBACK, proxy.getListenAddress().getPort());
        client.setSoTimeout(30_000);
        return client;
    }

    private int ask(Socket client, boolean connect) throws Exception {
        TestSupport.write(client.getOutputStream(), (connect ? "CONNECT " + origin() : "GET http://" + origin() + "/")
                + " HTTP/1.1\r\nHost: " + origin() + "\r\n\r\n");
        String head = TestSupport.readUntil(client.getInputStream(), "\r\n\r\n");
        if (!connect && head.contains("Content-Length: 2")) client.getInputStream().readNBytes(2);
        return Integer.parseInt(head.split(" ")[1]);
    }

    /** The gap: it takes the CONNECT and says nothing, which is waited for over a minute, by every request. */
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void aProxyWhoseWayOutIsSilentIsNotWaitedFor(boolean connect) throws Exception {
        Proxy dead = closing(new Proxy());
        Proxy alive = closing(new Proxy());
        dead.checked = dead.requested = Way.SILENT;
        proxy = through(check().withTimeout(Duration.ofSeconds(2)), false, dead, alive).start();
        eventually(dead.chained(), false);
        for (int i = 0; i < 3; i++) assertEquals(200, ask(connect));
        assertEquals(List.of(), dead.requests);
        assertEquals(3, alive.requests.size());
        dead.checked = dead.requested = Way.OUT;
        eventually(dead.chained(), true);
        assertEquals(200, ask(connect));
        assertEquals(1, dead.requests.size(), "it is the first again");
    }

    /** Whoever takes the checks' target down gets no request past the proxies, and none refused. */
    @Test
    void aTargetThatIsDownChangesNothing() throws Exception {
        Proxy first = closing(new Proxy());
        Proxy second = closing(new Proxy());
        first.checked = second.checked = Way.REFUSED;
        proxy = through(check(), true, first, second).start();
        eventually(first.chained(), false);
        eventually(second.chained(), false);
        assertEquals(200, ask(true));
        assertEquals(200, ask(false));
        assertEquals(2, first.requests.size());
        assertEquals(List.of(), second.requests);
        // Direct is what it was: the last resort when they really fail.
        first.close();
        second.close();
        assertEquals(200, ask(true));
        TestSupport.eventually("straight to the server", () -> direct.get() == 1);
    }

    /** One healthy proxy that fails a request: the unhealthy one is tried before the direct way. */
    @Test
    void anUnhealthyProxyIsTriedBeforeTheDirectWay() throws Exception {
        Proxy first = closing(new Proxy());
        Proxy second = closing(new Proxy());
        first.checked = Way.REFUSED;
        second.requested = Way.REFUSED;
        proxy = through(check(), true, first, second).start();
        eventually(first.chained(), false);
        assertEquals(200, ask(true));
        assertEquals(1, second.requests.size());
        assertEquals(1, first.requests.size());
        assertEquals(0, direct.get());
    }

    @Test
    void toDirectOpensTheDirectWay() throws Exception {
        Proxy only = closing(new Proxy());
        only.checked = Way.REFUSED;
        proxy = through(check().withToDirect(true), true, only).start();
        eventually(only.chained(), false);
        assertEquals(200, ask(true));
        assertEquals(List.of(), only.requests);
        TestSupport.eventually("straight to the server", () -> direct.get() == 1);
        proxy.abort();
        // (Where the route has no direct connection there is none.)
        proxy = through(check().withToDirect(true), false, only).start();
        eventually(only.chained(), false);
        assertEquals(200, ask(true));
        assertEquals(1, only.requests.size());
        TestSupport.eventually("straight to the server", () -> direct.get() == 1);
    }

    /** A client's connection at hand, through a proxy that turned unhealthy, gives way to one through the next. */
    @Test
    void aConnectionAtHandGivesWay() throws Exception {
        Proxy first = closing(new Proxy());
        Proxy second = closing(new Proxy());
        proxy = through(check(), false, first, second).start();
        try (Socket client = client()) {
            assertEquals(200, ask(client, false));
            assertEquals(1, first.requests.size());
            first.checked = Way.REFUSED;
            eventually(first.chained(), false);
            assertEquals(200, ask(client, false));
            assertEquals(1, first.requests.size());
            assertEquals(1, second.requests.size());
            second.checked = Way.REFUSED;
            eventually(second.chained(), false);
            assertEquals(200, ask(client, false));
            assertEquals(3, first.requests.size() + second.requests.size());
        }
    }

    /** A reload may bring another list: what stays is as healthy as it was, what is new is checked, what is gone no more. */
    @Test
    void theChecksFollowAReload() throws Exception {
        Proxy dead = closing(new Proxy());
        Proxy alive = closing(new Proxy());
        Proxy other = closing(new Proxy());
        dead.checked = other.checked = Way.REFUSED;
        proxy = through(check(), false, dead, alive).withAdmin(new InetSocketAddress(TestSupport.LOOPBACK, 0)).start();
        eventually(dead.chained(), false);
        // (Its failures are the same with other rules for who goes past the proxies.)
        proxy.reload(b -> b.withChainProxyManager(UpstreamProxyManager.of(List.of(dead.url(), alive.url()), List.of(),
                NoProxyRules.parse("elsewhere.test"))));
        assertEquals(200, ask(true));
        assertEquals(List.of(), dead.requests);
        proxy.reload(b -> b.withChainProxyManager(UpstreamProxyManager.of(List.of(other.url(), alive.url()), List.of(), null)));
        int seen = dead.checks.get();
        eventually(other.chained(), false);
        assertEquals(seen, dead.checks.get());
        assertEquals(200, ask(true));
        assertEquals(List.of(), other.requests);
        assertEquals(2, alive.requests.size());
        String clusters = admin("/clusters");
        assertTrue(clusters.contains("127_0_0_1_" + other.server.port() + "::health_flags::/failed_active_hc\n"), clusters);
        // (Nothing went through it, and it is checked no more.)
        assertFalse(clusters.contains("127_0_0_1_" + dead.server.port() + "::"), clusters);
        String said = admin("/stats");
        assertFalse(said.contains(cluster(dead.chained())), said);
        assertTrue(said.contains(cluster(other.chained()) + "healthy: 0"), said);
    }

    /** A clone shares its original's stats: what the one has checked no more stays there while the other has. */
    @Test
    void aReloadLeavesAClonesStats() throws Exception {
        Proxy first = closing(new Proxy());
        Proxy second = closing(new Proxy());
        proxy = through(check(), false, first).start();
        HttpProxyServer clone = proxy.clone().withPort(0).start();
        closing(clone::abort);
        checking("passes", () -> value(stats, cluster(first.chained()) + "success") >= 2);
        UpstreamProxyManager other = new UpstreamProxyManager(second.url(), null, null);
        proxy.reload(b -> b.withChainProxyManager(other));
        checking("passes", () -> value(stats, cluster(second.chained()) + "success") >= 1);
        assertEquals(1, value(stats, cluster(first.chained()) + "healthy"), "still the clone's");
        // (Its own from now on.)
        first.checked = Way.REFUSED;
        TestSupport.eventually("unhealthy", () -> {
            if (value(stats, cluster(first.chained()) + "healthy") == 0) return true;
            ChainedProxyHealthProbe.begin(clone);
            return false;
        });
        clone.reload(b -> b.withChainProxyManager(other));
        assertEquals(List.of(), stats.metrics().stream().map(m -> m.name()).filter(n -> n.startsWith(cluster(first.chained()))).toList());
        clone.abort();
        long passed = value(stats, cluster(second.chained()) + "success");
        checking("the one that is left", () -> value(stats, cluster(second.chained()) + "success") > passed);
        // (A server that is started after they stopped shows its own.)
        proxy.abort();
        assertEquals(1, value(stats, cluster(second.chained()) + "healthy"));
        second.checked = Way.REFUSED;
        proxy = TestBootstrap.bootstrap().withPort(0).withStats(stats).withChainProxyManager(other)
                .withChainedProxyHealthCheck(check(), List.of()).start();
        eventually(second.chained(), false);
    }

    /** A check by the login before a reload says nothing of the proxy from when the new one is in use, nor ends an ejection. */
    @Test
    void noCheckByTheOldLoginCountsForTheNewSettings() throws Exception {
        Proxy p = closing(new Proxy());
        p.checked = Way.REFUSED;
        String at = p.url().substring("http://".length());
        proxy = TestBootstrap.bootstrap().withPort(0).withStats(stats)
                .withChainProxyManager(new UpstreamProxyManager("http://u:old@" + at, null, null))
                .withChainedProxyHealthCheck(check().withUnhealthyThreshold(1), List.of()).start();
        UpstreamProxyManager next = new UpstreamProxyManager("http://u:new@" + at, null, null);
        assertEquals("old", ChainedProxyHealthProbe.loginWhenInUse(proxy, () -> { }));
        assertEquals("new", ChainedProxyHealthProbe.loginWhenInUse(proxy, () -> proxy.reload(b -> b.withChainProxyManager(next))));
    }

    /** One cluster of a reverse proxy, that is checked. */
    private static ReverseRoutes routes(String name, String server) {
        return ReverseRoutes.of(ReverseRoutes.route().to(UpstreamCluster.parse(name + "=http://" + server
                + " health_check:type=http,path=/,interval_ms=3600000,timeout_ms=10000")));
    }

    private List<String> clusterLines(String start) {
        return admin("/clusters").lines().filter(l -> l.startsWith(start)).toList();
    }

    /** A reload may give a proxy's name to a cluster, and back; or both have it. What is said of each is its own. */
    @Test
    void aNameGoesFromAProxyToAClusterAndBack() throws Exception {
        Proxy a = closing(new Proxy());
        Proxy b = closing(new Proxy());
        String name = "127_0_0_1_" + a.server.port();
        UpstreamProxyManager viaB = new UpstreamProxyManager(b.url(), null, null);
        ReverseRoutes web = routes("web", origin());
        proxy = through(check(), false, a).withAdmin(new InetSocketAddress(TestSupport.LOOPBACK, 0)).withReverseRoutes(web).start();
        checking("passes", () -> value(stats, cluster(a.chained()) + "success") >= 1);
        // (What goes through them fails from now on: the cluster's checks do.)
        a.requested = b.requested = Way.REFUSED;
        proxy.reload(r -> r.withChainProxyManager(viaB).withReverseRoutes(routes(name, origin())));
        assertEquals(0, value(stats, "cluster." + name + ".health_check.healthy"));
        assertEquals(1, value(stats, "cluster." + name + ".health_check.failure"));
        assertEquals(List.of(name + "::type::routes"), clusterLines(name + "::type::"));
        assertEquals(1, admin("/clusters").lines().filter(l -> l.startsWith(name + "::127.0.0.1:") && l.endsWith("::/failed_active_hc")).count());
        // Both.
        proxy.reload(r -> r.withChainProxyManager(UpstreamProxyManager.of(List.of(a.url(), b.url()), List.of(), null)));
        checking("passes", () -> value(stats, cluster(a.chained()) + "success") >= 1);
        assertEquals(1, value(stats, cluster(a.chained()) + "healthy"));
        assertEquals(0, value(stats, "cluster." + name + ".health_check.healthy"));
        assertEquals(List.of(name + "::type::routes"), clusterLines(name + "::type::"));
        assertEquals(List.of("chained_proxy." + name + "::health_flags::healthy"), clusterLines("chained_proxy." + name + "::health_flags"));
        a.checked = Way.REFUSED;
        eventually(a.chained(), false);
        assertEquals(List.of("chained_proxy." + name + "::health_flags::/failed_active_hc"), clusterLines("chained_proxy." + name + "::health_flags"));
        assertEquals(List.of(name + "::health_flags::healthy"), clusterLines(name + "::health_flags"));
        // Back.
        proxy.reload(r -> r.withReverseRoutes(web));
        assertEquals(0, value(stats, cluster(a.chained()) + "healthy"));
        assertEquals(List.of(), stats.metrics().stream().map(m -> m.name()).filter(n -> n.startsWith("cluster." + name + ".health_check.")).toList());
        assertEquals(List.of(name + "::type::chained_proxy"), clusterLines(name + "::type::"));
        assertEquals(List.of(name + "::health_flags::/failed_active_hc"), clusterLines(name + "::health_flags"));
        assertEquals(List.of(), clusterLines("chained_proxy."));
    }

    /** The name is the cluster's as soon as there is one, also before it has stats. */
    @Test
    void aClusterThatNothingWentToHasTheName() throws Exception {
        Proxy a = closing(new Proxy());
        String name = "127_0_0_1_" + a.server.port();
        proxy = through(check(), false, a).withAdmin(new InetSocketAddress(TestSupport.LOOPBACK, 0))
                .withReverseRoutes(ReverseRoutes.of(ReverseRoutes.route().to(UpstreamCluster.parse(name + "=http://" + origin())))).start();
        assertEquals(List.of(), clusterLines(name + "::type::chained_proxy"));
        assertEquals(List.of("chained_proxy." + name + "::health_flags::healthy"), clusterLines("chained_proxy." + name + "::health_flags"));
    }

    /** With stats of its own for each server, one that is reached directly may be at the address of a checked proxy. */
    @Test
    void aServerMayHaveTheName() throws Exception {
        Proxy a = closing(new Proxy());
        String name = "127_0_0_1_" + a.server.port();
        a.checked = Way.REFUSED;
        stats = StatsRegistry.builder().perHostClusters(true).build();
        proxy = TestBootstrap.bootstrap().withPort(0).withStats(stats).withAdmin(new InetSocketAddress(TestSupport.LOOPBACK, 0))
                .withChainProxyManager(UpstreamProxyManager.of(List.of(a.url()), List.of(), NoProxyRules.parse("127.0.0.1")))
                .withChainedProxyHealthCheck(check(), List.of()).start();
        String answer = TestSupport.rawExchange(proxy.getListenAddress(), "GET http://127.0.0.1:" + a.server.port()
                + "/ HTTP/1.1\r\nHost: 127.0.0.1:" + a.server.port() + "\r\nConnection: close\r\n\r\n");
        assertTrue(answer.startsWith("HTTP/1.1 200"), answer);
        eventually(a.chained(), false);
        assertEquals(List.of(name + "::type::host"), clusterLines(name + "::type::"));
        assertEquals(List.of(name + "::health_flags::healthy"), clusterLines(name + "::health_flags"));
        assertEquals(List.of("chained_proxy." + name + "::health_flags::/failed_active_hc"), clusterLines("chained_proxy." + name + "::health_flags"));
    }

    /** Servers may share the stats: one's proxy and another's cluster of the same name have nothing to do with each other. */
    @Test
    void anotherServersClusterMayHaveTheName() throws Exception {
        Proxy a = closing(new Proxy());
        Proxy b = closing(new Proxy());
        String name = "127_0_0_1_" + a.server.port();
        proxy = through(check(), false, a).start();
        checking("passes", () -> value(stats, cluster(a.chained()) + "success") >= 1);
        try (Socket none = TestSupport.refusingPort()) {
            HttpProxyServer other = TestBootstrap.bootstrap().withPort(0).withStats(stats)
                    .withReverseRoutes(routes(name, "127.0.0.1:" + none.getLocalPort())).start();
            closing(other::abort);
            assertEquals(0, value(stats, "cluster." + name + ".health_check.healthy"));
            assertEquals(1, value(stats, cluster(a.chained()) + "healthy"));
            proxy.reload(r -> r.withChainProxyManager(new UpstreamProxyManager(b.url(), null, null)));
            assertEquals(0, value(stats, "cluster." + name + ".health_check.healthy"));
            assertEquals(1, value(stats, "cluster." + name + ".health_check.failure"));
        }
    }

    /** What the admin listener says of a proxy has nothing of another server's cluster: neither its health nor its members. */
    @Test
    void aProxyIsNotShownWithAnotherServersCluster() throws Exception {
        Proxy a = closing(new Proxy());
        Proxy b = closing(new Proxy());
        String name = "127_0_0_1_" + a.server.port();
        proxy = through(check(), false, a).withAdmin(new InetSocketAddress(TestSupport.LOOPBACK, 0)).start();
        checking("passes", () -> value(stats, cluster(a.chained()) + "success") >= 1);
        try (Socket none = TestSupport.refusingPort()) {
            HttpProxyServer other = TestBootstrap.bootstrap().withPort(0).withStats(stats)
                    .withReverseRoutes(ReverseRoutes.of(ReverseRoutes.route().to(UpstreamCluster.parse(name + "=http://localhost:"
                            + none.getLocalPort() + " discovery:strict_dns balance:ring_hash"
                            + " health_check:type=http,path=/,interval_ms=3600000,timeout_ms=10000")))).start();
            closing(other::abort);
            assertEquals(200, ask(false));
            assertEquals(1, a.requests.size());
            String ofClusters = name + "::(health_check|membership|lb|update|ring_hash_lb|maglev_lb)[._].*";
            assertTrue(stats.metrics().stream().filter(m -> (m.name().replaceFirst("^cluster\\.", "").replaceFirst("\\.", "::") + "::0").matches(ofClusters)).count() > 10);
            // (Its own checks alone.)
            assertEquals(List.of("attempt", "failure", "healthy", "skipped", "success"), clusterLines(name + "::").stream().filter(l -> l.matches(ofClusters))
                    .map(l -> l.replaceFirst(".*::health_check\\.(.*)::\\d+", "$1")).toList());
            assertEquals(List.of(name + "::health_check.healthy::1"), clusterLines(name + "::health_check.healthy::"));
            assertEquals(List.of(name + "::upstream_rq_total::1"), clusterLines(name + "::upstream_rq_total::"));
            proxy.reload(r -> r.withChainProxyManager(new UpstreamProxyManager(b.url(), null, null)));
            assertEquals(List.of(), clusterLines(name + "::").stream().filter(l -> l.matches(ofClusters)).toList());
            assertEquals(List.of(name + "::upstream_rq_total::1"), clusterLines(name + "::upstream_rq_total::"));
        }
    }

    /** A log that throws does not leave the checks with one login and the requests with another. */
    @Test
    void aLogThatThrowsDoesNotSplitAReload() throws Exception {
        Proxy p = closing(new Proxy());
        String at = p.url().substring("http://".length());
        proxy = TestBootstrap.bootstrap().withPort(0).withStats(stats).withChainProxyManager(new UpstreamProxyManager("http://u:old@" + at, null, null))
                .withChainedProxyHealthCheck(check(), List.of()).start();
        java.util.logging.Logger log = java.util.logging.Logger.getLogger("org.microproxy.impl.ChainedProxyHealth");
        java.util.logging.Level level = log.getLevel();
        AtomicInteger thrown = new AtomicInteger();
        java.util.logging.Handler handler = new java.util.logging.Handler() {
            @Override
            public void publish(java.util.logging.LogRecord r) {
                thrown.incrementAndGet();
                throw new IllegalStateException("no log");
            }

            @Override
            public void flush() {}

            @Override
            public void close() {}
        };
        UpstreamProxyManager next = new UpstreamProxyManager("http://u:new@" + at, null, null);
        log.setLevel(java.util.logging.Level.FINE);
        log.addHandler(handler);
        try {
            proxy.reload(b -> b.withChainProxyManager(next));
        } catch (RuntimeException e) {
            // (Whether the reload says so or not: it was made, or it was not.)
        } finally {
            log.removeHandler(handler);
            log.setLevel(level);
        }
        assertEquals(1, thrown.get());
        assertEquals("new", ChainedProxyHealthProbe.loginWhenInUse(proxy, () -> { }));
        assertEquals("new", ChainedProxyHealthProbe.loginOfRequests(proxy));
    }

    /** Nothing to check is refused as at the start, and the check itself is the start's. Either way all goes on as it was. */
    @Test
    void aReloadThatLeavesNothingToCheckIsRefused() throws Exception {
        Proxy dead = closing(new Proxy());
        Proxy alive = closing(new Proxy());
        dead.checked = Way.REFUSED;
        proxy = through(check(), false, dead, alive).start();
        eventually(dead.chained(), false);
        for (ChainedProxyManager none : new ChainedProxyManager[] {null, ChainTestSupport.always(alive.chained())}) {
            assertThrows(IllegalArgumentException.class, () -> proxy.reload(b -> b.withChainProxyManager(none)));
        }
        assertTrue(assertThrows(IllegalArgumentException.class, () -> proxy.reload(b -> b.withChainedProxyHealthCheck(
                check().withToDirect(true), List.of(dead.chained())))).getMessage()
                .endsWith("change only with a restart: chainedProxyHealthCheck, healthCheckedProxies"));
        assertEquals(200, ask(true));
        assertEquals(List.of(), dead.requests);
        assertEquals(1, alive.requests.size());
    }

    /** What the proxy fetches itself goes by the same order: here the keys that a reload needs. */
    @Test
    void theProxysOwnRequestsGoByTheOrderToo() throws Exception {
        Proxy dead = closing(new Proxy());
        Proxy alive = closing(new Proxy());
        dead.checked = Way.REFUSED;
        List<UpstreamCluster> api = List.of(UpstreamCluster.parse("api=http://" + origin()));
        proxy = through(check(), false, dead, alive).withReverseRoutes(ReverseRoutes.of(List.of(ReverseRoutes.Route.parse("any -> api", api)))).start();
        eventually(dead.chained(), false);
        // (There is no server behind these proxies, so the fetch fails, and tries each.)
        assertThrows(IllegalStateException.class, () -> proxy.reload(b -> b
                .withJwtProviders(JwtProvider.parse("corp=issuer:https://corp.test audiences:api remote_jwks:https://keys.test/jwks"))
                .withReverseRoutes(ReverseRoutes.of(List.of(ReverseRoutes.Route.parse("any -> api jwt:corp", api))))));
        assertEquals("CONNECT keys.test:443 HTTP/1.1", alive.requests.getFirst());
        assertEquals(alive, served.getFirst());
    }

    /** What clients' requests come to says nothing to the checks. */
    @Test
    void requestsDoNotCount() throws Exception {
        Proxy first = closing(new Proxy());
        first.requested = Way.REFUSED;
        proxy = through(check(), false, first).start();
        for (int i = 0; i < 6; i++) assertEquals(502, ask(true));
        int seen = first.checks.get();
        checking("more checks", () -> first.checks.get() > seen + 2);
        assertEquals(1, value(stats, cluster(first.chained()) + "healthy"));
        assertEquals(0, value(stats, cluster(first.chained()) + "failure"));
    }

    /** A pass ends an ejection, a failure adds nothing to its counts. */
    @Test
    void besideOutlierDetection() throws Exception {
        Proxy first = closing(new Proxy());
        first.checked = Way.REFUSED;
        proxy = through(check(), false, first).withOutlierDetection(OutlierDetection.builder().consecutive5xx(3)
                .consecutiveGatewayFailure(3).maxEjectionPercent(100).baseEjectionTime(Duration.ofHours(1)).maxEjectionTime(Duration.ofHours(1))
                .build()).start();
        checking("checks failed", () -> value(stats, cluster(first.chained()) + "failure") > 5);
        assertFalse(OutlierDetectionProbe.ejected(proxy, first.chained(), origin()));
        OutlierDetectionProbe.fail(proxy, first.chained(), origin(), 3);
        assertTrue(OutlierDetectionProbe.ejected(proxy, first.chained(), origin()));
        assertEquals(503, ask(true));
        first.checked = Way.OUT;
        checking("a pass", () -> !OutlierDetectionProbe.ejected(proxy, first.chained(), origin()));
        assertEquals(200, ask(true));
    }

    /** A check that hangs takes no place that a request needs, and one connection of the proxy's. */
    @Test
    void aCheckTakesNoPlaceOfTheProxys() throws Exception {
        Proxy first = closing(new Proxy());
        first.checked = Way.SILENT;
        proxy = through(ChainedProxyHealthCheck.to(target()).withInterval(Duration.ofHours(1)).withTimeout(Duration.ofHours(1)),
                false, first).withCircuitBreakers(CircuitBreakers.of(CircuitBreakers.Thresholds.parse("max_connections=1,max_pending_requests=1,max_requests=1"))).start();
        ChainedProxyHealthProbe.begin(proxy);
        TestSupport.eventually("a check", () -> first.checks.get() == 1);
        assertEquals(200, ask(true));
        assertEquals(1, first.checks.get());
    }

    /** A stop does not wait for a check that hangs, and nothing of it goes on. */
    @Test
    void aStopEndsAHangingCheck() throws Exception {
        Proxy first = closing(new Proxy());
        first.checked = Way.SILENT;
        proxy = through(ChainedProxyHealthCheck.to(target()).withInterval(Duration.ofSeconds(3600)).withTimeout(Duration.ofSeconds(3600))
                .withUnhealthyThreshold(1), false, first).start();
        // (Its first check comes within a tenth of the interval: one that is begun now.)
        ChainedProxyHealthProbe.begin(proxy);
        TestSupport.eventually("a check", () -> first.checks.get() == 1);
        proxy.stop();
        TestSupport.eventually("its connection ends", () -> ChainedProxyHealthProbe.idle(proxy));
        assertEquals(0, value(stats, cluster(first.chained()) + "attempt"));
        proxy = null;
    }

    private enum Kind { HTTP, HTTPS, H2C, H2, SOCKS4, SOCKS5 }

    /** Each as requests go to it, by another proxy that checks a login where there is one. */
    @ParameterizedTest
    @EnumSource(Kind.class)
    void everyKindOfProxyIsChecked(Kind kind) throws Exception {
        CertificateAuthority ca = CertificateAuthority.generate("Chained");
        List<FlowRecord> tunnels = new CopyOnWriteArrayList<>();
        HttpProxyServerBootstrap b = TestBootstrap.bootstrap().withPort(0).plusActivityTracker(new ActivityTrackerAdapter() {
            @Override
            public void flowEnded(FlowRecord record) {
                tunnels.add(record);
            }
        });
        boolean socks = kind == Kind.SOCKS4 || kind == Kind.SOCKS5;
        if (kind != Kind.SOCKS4) b.withProxyAuthenticator((u, p) -> u.equals("me") && p.equals("pw"));
        if (socks) b.withSocksServer(true);
        if (kind == Kind.H2C) b.withHttp2Cleartext(true);
        boolean tls = kind == Kind.HTTPS || kind == Kind.H2;
        if (tls) b.withSslContextSource(() -> ca.serverContext("127.0.0.1"));
        HttpProxyServer next = b.start();
        closing(next::abort);
        boolean[] wrong = new boolean[1];
        ChainedProxy chained = new ChainedProxyAdapter() {
            @Override
            public InetSocketAddress getChainedProxyAddress() {
                return new InetSocketAddress("127.0.0.1", next.getListenAddress().getPort());
            }

            @Override
            public ChainedProxyType getChainedProxyType() {
                return socks ? ChainedProxyType.valueOf(kind.name()) : ChainedProxyType.HTTP;
            }

            @Override
            public String getUsername() {
                return "me";
            }

            @Override
            public String getPassword() {
                return wrong[0] ? "s3cret" : "pw";
            }

            @Override
            public boolean requiresEncryption() {
                return tls;
            }

            @Override
            public javax.net.ssl.SSLContext getSslContext() {
                return tls ? ca.clientContext() : null;
            }

            @Override
            public boolean http2() {
                return kind == Kind.H2 || kind == Kind.H2C;
            }
        };
        proxy = TestBootstrap.bootstrap().withPort(0).withStats(stats).withChainProxyManager(ChainTestSupport.always(chained))
                .withChainedProxyHealthCheck(check(), List.of(chained)).withAdmin(new InetSocketAddress(TestSupport.LOOPBACK, 0)).start();
        checking("passes", () -> value(stats, cluster(chained) + "success") >= 2);
        assertEquals(0, value(stats, cluster(chained) + "failure"), () -> admin("/clusters"));
        TestSupport.eventually("their records", () -> !tunnels.isEmpty());
        if (!socks) assertEquals(chained.http2() ? "HTTP/2.0" : "HTTP/1.1", tunnels.getFirst().request().protocolVersion().toString());
        if (kind == Kind.SOCKS4) return;
        wrong[0] = true;
        eventually(chained, false);
        String clusters = admin("/clusters");
        String name = "127_0_0_1_" + next.getListenAddress().getPort();
        assertTrue(clusters.contains(name + "::health_flags::/failed_active_hc\n"), clusters);
        assertTrue(clusters.contains(name + "::last_health_check_failure::" + target() + ": "), clusters);
        if (!socks) assertTrue(clusters.contains("status 407"), clusters);
        assertFalse(clusters.contains("s3cret"), clusters);
    }

    private String admin(String path) {
        try (HttpClient client = HttpClient.newHttpClient()) {
            return client.send(HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + proxy.getAdminAddress().getPort() + path)).build(),
                    HttpResponse.BodyHandlers.ofString()).body();
        } catch (IOException | InterruptedException e) {
            throw new IllegalStateException(e);
        }
    }

    /** The operator's own target needs no allowance; instance metadata stays closed to it. */
    @Test
    void theTargetIsJudgedAsTheOperators() throws Exception {
        Proxy first = closing(new Proxy());
        stats = StatsRegistry.create();
        proxy = MicroProxy.bootstrap().withPort(0).withStats(stats).withChainProxyManager(new UpstreamProxyManager(first.url(), null, null))
                .withChainedProxyHealthCheck(check(), List.of()).start();
        checking("passes", () -> value(stats, cluster(first.chained()) + "success") >= 1);
        // (So is a proxy that a reload brings, and the target still.)
        Proxy second = closing(new Proxy());
        proxy.reload(b -> b.withChainProxyManager(new UpstreamProxyManager(second.url(), null, null)));
        checking("passes", () -> value(stats, cluster(second.chained()) + "success") >= 1);
        assertEquals(0, value(stats, cluster(second.chained()) + "failure"));
        proxy.abort();
        proxy = null;
        for (String target : List.of("169.254.169.254:80", "[fd00:ec2::254]:80", "[::ffff:169.254.169.254]:80")) {
            assertEquals("a chained proxy health check's target is an address of instance metadata: " + target,
                    assertThrows(IllegalArgumentException.class, () -> MicroProxy.bootstrap().withPort(0)
                            .withChainProxyManager(new UpstreamProxyManager(first.url(), null, null))
                            .withChainedProxyHealthCheck(ChainedProxyHealthCheck.to(target), List.of()).start()).getMessage());
        }
    }

    @Test
    void settings() throws Exception {
        String spec = "target=probe.test:443,interval_ms=60000,to_direct=true";
        Properties p = new Properties();
        p.setProperty("chained_proxy_health_check", spec);
        p.setProperty("chained_proxy_health_check_for", "http://u:s3cret@a.test:1,socks5://b.test:2");
        java.io.PrintStream out = new java.io.PrintStream(java.io.OutputStream.nullOutputStream());
        for (HttpProxyServerBootstrap b : List.of(BootstrapView.fromProperties(p), Launcher.parse(new String[] {"--chained-proxy-health-check",
            spec, "--chained-proxy-health-check-for", "http://u:s3cret@a.test:1,socks5://b.test:2"}, out).bootstrap())) {
            proxy = b.withPort(0).withAdmin(new InetSocketAddress(TestSupport.LOOPBACK, 0)).start();
            String clusters = admin("/clusters");
            assertTrue(clusters.contains("a_test_1::health_flags::") && clusters.contains("b_test_2::health_flags::"), clusters);
            String dump = admin("/config_dump");
            assertTrue(dump.contains(ChainedProxyHealthCheck.parse(spec).toString()), dump);
            assertEquals(List.of("chained_proxy_health_check"), BootstrapView.securityWarnings(b));
            assertFalse(dump.contains("s3cret"), dump);
            proxy.abort();
        }
        proxy = null;
        assertFalse(BootstrapView.securityWarnings(TestBootstrap.bootstrap().withChainedProxyHealthCheck(
                ChainedProxyHealthCheck.to("a:1"), List.of())).contains("chained_proxy_health_check"));
        assertEquals("--chained-proxy-health-check-for needs --chained-proxy-health-check", assertThrows(IllegalArgumentException.class,
                () -> Launcher.parse(new String[] {"--chained-proxy-health-check-for", "http://a:1"}, out)).getMessage());
        // (Nothing to check: a manager's proxies are not known.)
        assertThrows(IllegalArgumentException.class, () -> TestBootstrap.bootstrap().withPort(0)
                .withChainProxyManager(ChainTestSupport.always(UpstreamProxyManager.proxy("http://a:1")))
                .withChainedProxyHealthCheck(ChainedProxyHealthCheck.to("a:1"), List.of()).start());
    }
}

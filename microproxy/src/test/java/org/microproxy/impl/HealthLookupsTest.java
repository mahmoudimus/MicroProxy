package org.microproxy.impl;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.SocketTimeoutException;
import java.net.UnknownHostException;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CancellationException;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.microproxy.AgentOptions;
import org.microproxy.ChainedProxyAdapter;
import org.microproxy.DestinationPolicy;
import org.microproxy.HostResolver;
import org.microproxy.HttpProxyServerBootstrap;
import org.microproxy.ReverseProxyMode;
import org.microproxy.ReverseRoutes;
import org.microproxy.TestBootstrap;
import org.microproxy.TestSupport;
import org.microproxy.UpstreamCluster;

/** The name lookups of health checks ({@link HealthLookups}), with resolvers that do not answer. */
@Timeout(value = 60, unit = TimeUnit.SECONDS)
class HealthLookupsTest {

    private static final HappyEyeballs.Addresses FOUND =
            HappyEyeballs.Addresses.given(new InetSocketAddress(TestSupport.LOOPBACK, 1));

    private final List<AutoCloseable> closing = new ArrayList<>();
    private final CountDownLatch release = new CountDownLatch(1);
    private final AtomicInteger lookups = new AtomicInteger();

    @AfterEach
    void close() throws Exception {
        release.countDown();
        for (AutoCloseable c : closing.reversed()) c.close();
    }

    /** A lookup as the JDK's: it heeds no interrupt. (Not for ever, or a check that waited for it would hang the build.) */
    private HappyEyeballs.Addresses hang() {
        lookups.incrementAndGet();
        long end = System.nanoTime() + TimeUnit.SECONDS.toNanos(40);
        boolean interrupted = false;
        while (true) {
            try {
                release.await(end - System.nanoTime(), TimeUnit.NANOSECONDS);
                break;
            } catch (InterruptedException e) {
                interrupted = true;
            }
        }
        if (interrupted) Thread.currentThread().interrupt();
        return FOUND;
    }

    private static long in(long millis) {
        return System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(millis);
    }

    // ---- the lookups ---------------------------------------------------------------------------------

    private static HealthLookups.Name name(String host) {
        return new HealthLookups.Name(false, host, 80, null);
    }

    private static HealthLookups.Lookup heeds(CountDownLatch until) {
        return () -> {
            try {
                until.await();
            } catch (InterruptedException e) {
                throw new UnknownHostException("interrupted");
            }
            return FOUND;
        };
    }

    /** A lookup that ends as it is interrupted, once {@code joined} is open, with an exception of its own. */
    private static HealthLookups.Lookup cancels(CountDownLatch interrupted, CountDownLatch joined) {
        return () -> {
            try {
                new CountDownLatch(1).await();
            } catch (InterruptedException e) {
                interrupted.countDown();
            }
            try {
                joined.await();
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            throw new CancellationException("interrupted");
        };
    }

    /** A resolver may answer an interrupt with a CancellationException, which a future does not wrap. */
    @Test
    void aCheckThatJoinedAnAbandonedLookupLooksTheNameUpItself() throws Exception {
        HealthLookups all = new HealthLookups(new HealthLookups.Places(4));
        CountDownLatch interrupted = new CountDownLatch(1);
        CountDownLatch joined = new CountDownLatch(1);
        closing.add(joined::countDown);
        assertThrows(SocketTimeoutException.class, () -> all.resolve(name("a.test"), cancels(interrupted, joined), in(20)));
        assertTrue(interrupted.await(20, TimeUnit.SECONDS));
        CompletableFuture<Object> check = later(() -> all.resolve(name("a.test"), () -> FOUND, in(20_000)));
        TestSupport.eventually("the later check waits for it", () -> all.waiting() == 1);
        joined.countDown();
        assertEquals(FOUND, check.get(20, TimeUnit.SECONDS));
    }

    @Test
    void aLookupsOwnCancellationIsItsFailure() {
        HealthLookups all = new HealthLookups(new HealthLookups.Places(4));
        AtomicInteger tries = new AtomicInteger();
        assertThrows(CancellationException.class, () -> all.resolve(name("a.test"), () -> {
            tries.incrementAndGet();
            throw new CancellationException("the resolver is closed");
        }, in(20_000)));
        assertEquals(1, tries.get());
    }

    private static CompletableFuture<Object> later(java.util.concurrent.Callable<Object> check) {
        CompletableFuture<Object> result = new CompletableFuture<>();
        Thread.ofVirtual().start(() -> {
            try {
                result.complete(check.call());
            } catch (Throwable e) {
                result.complete(e);
            }
        });
        return result;
    }

    @Test
    void aNameHasOneLookupHoweverOftenItIsChecked() throws Exception {
        HealthLookups.Places places = new HealthLookups.Places(4);
        HealthLookups all = new HealthLookups(places);
        for (int i = 0; i < 5; i++) {
            assertThrows(SocketTimeoutException.class, () -> all.resolve(name("a.test"), this::hang, in(20)));
        }
        assertEquals(3, places.free());
        TestSupport.eventually("the lookup runs", () -> lookups.get() == 1);
        // (A chained proxy's name is judged differently.)
        assertThrows(SocketTimeoutException.class,
                () -> all.resolve(new HealthLookups.Name(true, "a.test", 80, null), this::hang, in(20)));
        assertEquals(2, places.free());
        CompletableFuture<Object> joined = later(() -> all.resolve(name("a.test"), () -> null, in(30_000)));
        TestSupport.eventually("it waits for the lookup", () -> all.waiting() == 1);
        release.countDown();
        assertEquals(FOUND, joined.get(20, TimeUnit.SECONDS), "of the lookup in progress");
        TestSupport.eventually("the places are free", () -> places.free() == 4);
        assertThrows(UnknownHostException.class, () -> all.resolve(name("a.test"), () -> {
            throw new UnknownHostException("a.test");
        }, in(30_000)), "nothing is kept");
        assertEquals(4, places.free());
    }

    @Test
    void withoutAPlaceThereIsNoLookup() throws Exception {
        HealthLookups.Places places = new HealthLookups.Places(1);
        HealthLookups all = new HealthLookups(places);
        assertThrows(SocketTimeoutException.class, () -> all.resolve(name("a.test"), this::hang, in(20)));
        long deadline = in(2_000);
        assertThrows(HealthLookups.NoPlace.class, () -> all.resolve(name("b.test"), this::hang, deadline));
        assertTrue(deadline - System.nanoTime() > 0, "known before the check's time is up");
        // Each check waits for a place by its own time: this one has more, and gets it.
        CompletableFuture<Object> patient = later(() -> all.resolve(name("b.test"), () -> FOUND, in(60_000)));
        assertThrows(HealthLookups.NoPlace.class, () -> all.resolve(name("b.test"), this::hang, in(20)));
        assertFalse(patient.isDone());
        release.countDown();
        assertEquals(FOUND, patient.get(20, TimeUnit.SECONDS));
        TestSupport.eventually("the place is free", () -> places.free() == 1);
    }

    /** One proxy's names leave places for another's. */
    @Test
    void aProxyHasHalfThePlaces() throws Exception {
        HealthLookups.Places places = new HealthLookups.Places(4);
        HealthLookups one = new HealthLookups(places);
        HealthLookups two = new HealthLookups(places);
        for (HealthLookups proxy : List.of(one, two)) {
            assertEquals(FOUND, proxy.resolve(name("c.test"), () -> FOUND, in(30_000)));
            for (String host : List.of("a.test", "b.test")) {
                assertThrows(SocketTimeoutException.class, () -> proxy.resolve(name(host), this::hang, in(20)));
            }
            assertThrows(HealthLookups.NoPlace.class, () -> proxy.resolve(name("c.test"), this::hang, in(20)));
        }
        assertThrows(HealthLookups.NoPlace.class, () -> new HealthLookups(places).resolve(name("c.test"), this::hang, in(20)),
                "all the places are taken");
    }

    /**
     * A resolver that heeds an interrupt gives its place back once no check waits for it. That is no
     * answer to a check that came before it had ended: it looks the name up anew.
     */
    @Test
    void aLookupNobodyWaitsForIsInterrupted() throws Exception {
        HealthLookups.Places places = new HealthLookups.Places(1);
        HealthLookups all = new HealthLookups(places);
        CountDownLatch interrupted = new CountDownLatch(1);
        assertThrows(SocketTimeoutException.class, () -> all.resolve(name("a.test"), () -> {
            try {
                return heeds(new CountDownLatch(1)).run();
            } catch (IOException e) {
                interrupted.countDown();
                hang(); // (not through yet)
                throw e;
            }
        }, in(20)));
        assertTrue(interrupted.await(20, TimeUnit.SECONDS));
        CompletableFuture<Object> joined = later(() -> all.resolve(name("a.test"), () -> FOUND, in(30_000)));
        TestSupport.eventually("it waits for the lookup", () -> all.waiting() == 1);
        release.countDown();
        assertEquals(FOUND, joined.get(20, TimeUnit.SECONDS));
        TestSupport.eventually("the place is free", () -> places.free() == 1);
    }

    // ---- the checks ----------------------------------------------------------------------------------

    private DefaultHttpProxyServer start(HttpProxyServerBootstrap b) {
        DefaultHttpProxyServer server = (DefaultHttpProxyServer) b.start();
        closing.add(server::abort);
        return server;
    }

    /** A server that answers every request {@code 200}. */
    private int ok() {
        TestSupport.RawServer s = TestSupport.rawServer(socket -> {
            TestSupport.readUntil(socket.getInputStream(), "\r\n\r\n");
            TestSupport.write(socket.getOutputStream(), "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        });
        closing.add(s);
        return s.port();
    }

    private static UpstreamCluster cluster(String name, Duration interval, String... hosts) {
        UpstreamCluster.Builder b = UpstreamCluster.builder(name, "http");
        for (String h : hosts) {
            int colon = h.lastIndexOf(':');
            b.endpoint(h.substring(0, colon), Integer.parseInt(h.substring(colon + 1)));
        }
        return b.healthCheck(UpstreamCluster.HealthCheck.http("/health").withInterval(interval)
                .withTimeout(interval).withHealthyThreshold(1).withUnhealthyThreshold(1)).build();
    }

    /** More rounds of a name that never resolves than there are places leave other clusters' checks alone. */
    @Test
    void aNameThatHangsTakesNoOtherMembersChecks() throws Exception {
        int port = ok();
        HostResolver resolver = (host, p) -> host.equals("hang.test") ? hang().first() : new InetSocketAddress("127.0.0.1", p);
        UpstreamCluster hanging = UpstreamCluster.builder("hangs", "http").endpoint("hang.test", 80)
                .healthCheck(UpstreamCluster.HealthCheck.http("/health").withInterval(Duration.ofHours(1))
                        .withTimeout(Duration.ofMillis(20)).withHealthyThreshold(1).withUnhealthyThreshold(1)).build();
        DefaultHttpProxyServer server = start(TestBootstrap.bootstrap().withPort(0).withServerResolver(resolver)
                .withReverseRoutes(ReverseRoutes.of(ReverseRoutes.route().pathPrefix("/a").to(hanging),
                        ReverseRoutes.route().to(cluster("fine", Duration.ofHours(1), "127.0.0.1:" + port,
                                "named.test:" + port)))));
        ClusterHealth.Target hangs = server.clusterHealth.target("hangs");
        ClusterHealth.Target fine = server.clusterHealth.target("fine");
        assertEquals(2, fine.balancer.healthy(), "the first checks");
        for (int i = 0; i < HealthLookups.MAX_LOOKUPS + 4; i++) {
            assertFalse(server.clusterHealth.check(hangs, hangs.balancer.members().getFirst()));
        }
        for (ClusterBalancer.Member m : fine.balancer.members()) assertTrue(server.clusterHealth.check(fine, m));
        assertEquals(2, fine.balancer.healthy());
        assertEquals(0, fine.failures.get() + fine.skipped.get());
        assertEquals(0, hangs.skipped.get(), "its own checks fail");
        assertEquals(hangs.attempts.get(), hangs.failures.get());
        TestSupport.eventually("the lookup runs", () -> lookups.get() == 1);
    }

    /** Routes are tried in turn past one there is no place to look up; the check is skipped only if none answers. */
    @Test
    void aRouteWithoutAPlaceIsPassedOver() throws Exception {
        int port = ok();
        boolean[] another = {true};
        DefaultHttpProxyServer server = start(TestBootstrap.bootstrap().withPort(0).withServerResolver((host, p) ->
                        host.equals("proxy.test") ? hang().first() : new InetSocketAddress(host, p))
                .withChainProxyManager((request, proxies, client) -> {
                    proxies.add(at(InetSocketAddress.createUnresolved("proxy.test", 8080)));
                    if (another[0]) proxies.add(ChainedProxyAdapter.FALLBACK_TO_DIRECT_CONNECTION);
                }));
        HealthLookups lookups = server.healthLookups;
        for (int i = 0; i < HealthLookups.MAX_LOOKUPS / 2; i++) {
            HealthLookups.Name other = name("other-" + i + ".test");
            assertThrows(SocketTimeoutException.class, () -> lookups.resolve(other, this::hang, in(20)));
        }
        HealthProbes.Dial dial = HealthProbes.Dial.of(server, new ReverseProxyMode("http", "127.0.0.1", port));
        assertEquals(200, HealthProbes.http(server, dial, "/h", null, in(2_000)));
        assertNull(HealthProbes.tcp(server, dial, null, List.of(), in(2_000)));
        another[0] = false;
        assertThrows(HealthLookups.NoPlace.class, () -> HealthProbes.http(server, dial, "/h", null, in(100)));
        assertThrows(HealthLookups.NoPlace.class, () -> HealthProbes.tcp(server, dial, null, List.of(), in(100)));
        assertThrows(HealthLookups.NoPlace.class, () -> HealthProbes.grpc(server,
                HealthProbes.Dial.of(server, new ReverseProxyMode("h2c", "127.0.0.1", port)), null, null, in(100)));
    }

    private static ChainedProxyAdapter at(InetSocketAddress address) {
        return new ChainedProxyAdapter() {
            @Override
            public InetSocketAddress getChainedProxyAddress() {
                return address;
            }
        };
    }

    @Test
    void aCheckWithoutAPlaceIsSkippedAndChangesNothing() throws Exception {
        ClusterBalancer b = new ClusterBalancer(cluster("web", Duration.ofHours(1), "10.0.0.1:80"), bound -> 0);
        boolean[] full = {false};
        ClusterHealth all = ClusterHealth.of(List.of(b), (c, m, k, d) -> {
            if (full[0]) throw new HealthLookups.NoPlace("web.test");
            return null;
        }, key -> { });
        closing.add(all);
        ClusterHealth.Target t = all.targets().getFirst();
        assertTrue(all.check(t, b.members().getFirst()));
        full[0] = true;
        for (int i = 0; i < 3; i++) all.check(t, b.members().getFirst());
        assertEquals(List.of(1L, 1L, 0L, 0L, 3L), List.of(t.attempts.get(), t.successes.get(), t.failures.get(),
                t.networkFailures.get(), t.skipped.get()));
        assertEquals(1, b.healthy());

        List<Boolean> changes = new CopyOnWriteArrayList<>();
        BackendHealth agent = new BackendHealth(
                new AgentOptions.HealthCheck("/h", Duration.ofHours(1), Duration.ofSeconds(20), 1, 1),
                timeout -> {
                    throw new HealthLookups.NoPlace("web.test");
                }, changes::add, "test");
        agent.check();
        assertTrue(agent.healthy());
        assertEquals(List.of(), changes);
    }

    /** Each kind of check, of a name or by way of a chained proxy's, ends at its deadline. */
    @Test
    void everyKindOfCheckEndsAtItsDeadline() {
        HostResolver resolver = (host, port) -> hang().first();
        DefaultHttpProxyServer direct = start(TestBootstrap.bootstrap().withPort(0).withServerResolver(resolver));
        DefaultHttpProxyServer chained = start(TestBootstrap.bootstrap().withPort(0).withServerResolver(resolver)
                .withChainProxyManager((request, proxies, client) ->
                        proxies.add(at(InetSocketAddress.createUnresolved("proxy.test", 8080)))));
        for (DefaultHttpProxyServer server : List.of(direct, chained)) {
            HealthProbes.Dial http = HealthProbes.Dial.of(server, new ReverseProxyMode("http", "hang.test", 80));
            HealthProbes.Dial grpc = HealthProbes.Dial.of(server, new ReverseProxyMode("h2c", "hang.test", 80));
            assertThrows(SocketTimeoutException.class, () -> HealthProbes.http(server, http, "/h", null, in(50)));
            assertThrows(SocketTimeoutException.class, () -> HealthProbes.tcp(server, http, null, List.of(), in(50)));
            assertThrows(SocketTimeoutException.class, () -> HealthProbes.grpc(server, grpc, null, null, in(50)));
        }
        TestSupport.eventually("one lookup for each name", () -> lookups.get() == 2);
    }

    /** An address is not looked up: its check needs no place, and no thread but its own. */
    @Test
    void anAddressIsResolvedByTheCheckItself() throws Exception {
        int port = ok();
        List<Thread> on = new CopyOnWriteArrayList<>();
        DefaultHttpProxyServer server = start(TestBootstrap.bootstrap().withPort(0).withServerResolver((host, p) -> {
            on.add(Thread.currentThread());
            return new InetSocketAddress(host.equals("web.test") ? "127.0.0.1" : host, p);
        }));
        for (String host : List.of("127.0.0.1", "web.test")) {
            assertEquals(200, HealthProbes.http(server, HealthProbes.Dial.of(server, new ReverseProxyMode("http", host, port)),
                    "/h", null, in(30_000)));
        }
        assertEquals(Thread.currentThread(), on.getFirst());
        Thread lookup = on.getLast();
        assertTrue(lookup.isDaemon() && !lookup.isVirtual() && lookup != Thread.currentThread(), lookup.toString());
    }

    /** What the operator configured may be internal, though its name is looked up on another thread. */
    @Test
    void theOperatorsServersStayAllowed() throws Exception {
        int port = ok();
        HostResolver resolver = (host, p) -> new InetSocketAddress("127.0.0.1", p);
        DefaultHttpProxyServer direct = start(TestBootstrap.bootstrap().withPort(0).withServerResolver(resolver)
                .withDestinationPolicy(DestinationPolicy.denyInternal())
                .withReverseRoutes(ReverseRoutes.of(
                        ReverseRoutes.route().to(cluster("web", Duration.ofSeconds(20), "web.test:" + port)))));
        assertEquals(1, direct.clusterHealth.target("web").balancer.healthy(),
                direct.clusterHealth.target("web").balancer.members().getFirst().health().lastFailure);
    }

    /**
     * A chained proxy at a member's own address is judged in the member's scope, and for another
     * member by the whole policy: whichever is checked first, neither has the other's verdict.
     */
    @ParameterizedTest
    @ValueSource(booleans = {true, false})
    void aChainedProxysVerdictIsTheMembersOwn(boolean ownFirst) throws Exception {
        int port = ok();
        CountDownLatch second = new CountDownLatch(1);
        // (The first lookup lasts until the second check has begun its own, or waits for the first.)
        HealthLookups[] all = new HealthLookups[1];
        DefaultHttpProxyServer server = start(TestBootstrap.bootstrap().withPort(0)
                .withDestinationPolicy(DestinationPolicy.denyInternal())
                .withServerResolver((host, p) -> {
                    lookups.incrementAndGet();
                    TestSupport.eventually("both checks", () -> all[0].waiting() == 2 || second.getCount() == 0);
                    second.countDown();
                    return new InetSocketAddress("127.0.0.1", p);
                })
                .withChainProxyManager((request, proxies, client) ->
                        proxies.add(at(InetSocketAddress.createUnresolved("web.test", port)))));
        all[0] = server.healthLookups;
        for (String host : List.of("web.test", "other.test")) server.destinations.operatorConfigured(host, port);
        HealthProbes.Dial own = HealthProbes.Dial.of(server, new ReverseProxyMode("http", "web.test", port));
        HealthProbes.Dial other = HealthProbes.Dial.of(server, new ReverseProxyMode("http", "other.test", port));
        List<CompletableFuture<Object>> checks = new ArrayList<>();
        for (HealthProbes.Dial dial : ownFirst ? List.of(own, other) : List.of(other, own)) {
            checks.add(later(() -> HealthProbes.http(server, dial, "/h", null, in(30_000))));
            int begun = checks.size();
            TestSupport.eventually("the check waits", () -> all[0].waiting() >= begun || second.getCount() == 0);
        }
        Object ofOwn = checks.get(ownFirst ? 0 : 1).get(20, TimeUnit.SECONDS);
        Object ofOther = checks.get(ownFirst ? 1 : 0).get(20, TimeUnit.SECONDS);
        assertEquals(200, ofOwn);
        assertInstanceOf(DestinationDeniedException.class, ofOther);
        assertEquals(2, lookups.get());
    }
}

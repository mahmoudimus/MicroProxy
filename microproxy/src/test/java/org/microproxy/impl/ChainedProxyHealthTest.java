package org.microproxy.impl;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.net.SocketTimeoutException;
import java.time.Duration;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.EnumSource;
import org.microproxy.ChainedProxy;
import org.microproxy.ChainedProxyAdapter;
import org.microproxy.ChainedProxyHealthCheck;
import org.microproxy.TestSupport;
import org.microproxy.UpstreamProxyManager;

/** What the checks of chained proxies make of their results, and of a route. Each check is begun by the test. */
@Timeout(60)
class ChainedProxyHealthTest {

    private static final ChainedProxy DIRECT = ChainedProxyAdapter.FALLBACK_TO_DIRECT_CONNECTION;
    private static final ChainedProxyHealthCheck CHECK = ChainedProxyHealthCheck.to("t:1").withInterval(Duration.ofHours(1));

    /** The proxies' hosts, or the targets, that fail. */
    private final Set<String> failing = ConcurrentHashMap.newKeySet();
    private final List<String> asked = new CopyOnWriteArrayList<>();
    private final List<String> unejected = new CopyOnWriteArrayList<>();
    private ChainedProxyHealth health;

    @AfterEach
    void close() {
        if (health != null) health.close();
    }

    private static ChainedProxy proxy(String host) {
        return host.equals("direct") ? DIRECT : UpstreamProxyManager.proxy("http://" + host + ":1");
    }

    private ChainedProxyHealth health(ChainedProxyHealthCheck check, String... hosts) {
        return health = new ChainedProxyHealth(check, List.of(hosts).stream().map(ChainedProxyHealthTest::proxy).toList(),
                (proxy, target, deadline) -> {
                    String host = proxy.getChainedProxyAddress().getHostString();
                    asked.add(host + ">" + target);
                    if (failing.contains(host) || failing.contains(target)) throw new IOException("refused");
                }, unejected::add);
    }

    private ChainedProxyHealth.Checked of(String host) {
        return health.proxies().stream().filter(c -> c.key.equals("proxy|" + host + ":1")).findFirst().orElseThrow();
    }

    /** Has {@code host} checked {@code times}, which counts each before it returns. */
    private void check(String host, int times) {
        ChainedProxyHealth.Checked c = of(host);
        for (int i = 0; i < times; i++) {
            long before = c.attempts.get();
            long room = health.room.availablePermits();
            health.begin(c);
            TestSupport.eventually("a check", () -> c.attempts.get() == before + 1 && health.room.availablePermits() == room);
            TestSupport.eventually("its end", () -> health.running.isEmpty());
        }
    }

    private void sicken(String... hosts) {
        for (String host : hosts) {
            failing.add(host);
            check(host, 3);
            assertFalse(of(host).healthy);
        }
    }

    private String order(String route) {
        List<ChainedProxy> ordered = health.order(List.of(route.split(" ")).stream().map(ChainedProxyHealthTest::proxy).toList());
        return String.join(" ", ordered.stream().map(p -> p == DIRECT ? "direct" : p.getChainedProxyAddress().getHostString()).toList());
    }

    @Test
    void enoughFailuresInARowMakeAProxyUnhealthyAndEnoughPassesHealthy() {
        health(CHECK, "a", "b");
        assertTrue(of("a").healthy, "until a check says otherwise");
        failing.add("a");
        check("a", 2);
        assertTrue(of("a").healthy);
        failing.clear();
        check("a", 1); // (which ends the row)
        failing.add("a");
        check("a", 2);
        assertTrue(of("a").healthy);
        assertEquals("a b", order("a b"));
        check("a", 1);
        assertFalse(of("a").healthy);
        assertEquals("t:1: no valid answer", of("a").lastFailure);
        assertEquals("b a", order("a b"));
        failing.clear();
        check("a", 1);
        assertFalse(of("a").healthy);
        failing.add("a");
        check("a", 1);
        failing.clear();
        check("a", 1);
        assertFalse(of("a").healthy);
        check("a", 1);
        assertTrue(of("a").healthy);
        assertNull(of("a").lastFailure);
        assertEquals("a b", order("a b"));
        assertEquals(10, of("a").attempts.get());
        assertEquals(6, of("a").failed.get());
        assertEquals(0, of("b").attempts.get());
    }

    /** a and c are unhealthy, d is not checked. None is ever lost, and none overtakes a direct connection. */
    @ParameterizedTest
    @CsvSource({
        "a b, b a, b a",
        "a c, a c, a c",
        "a, a, a",
        "a b c d, b d a c, b d a c",
        "a direct, a direct, direct a",
        "a b direct, b a direct, b direct a",
        "a c direct, a c direct, direct a c",
        "a direct b, a direct b, direct b a",
        "direct a b, direct b a, direct b a",
        "b direct, b direct, b direct"})
    void unhealthyProxiesGoLastButBeforeADirectConnection(String route, String ordered, String toDirect) {
        for (boolean direct : new boolean[] {false, true}) {
            failing.clear();
            health(CHECK.withToDirect(direct), "a", "b", "c");
            assertEquals(route, order(route));
            sicken("a", "c");
            assertEquals(direct ? toDirect : ordered, order(route));
            health.close();
        }
    }

    @Test
    void aRouteThatStaysAsItIsIsTheSame() {
        health(CHECK, "a", "b");
        List<ChainedProxy> route = List.of(proxy("a"), proxy("b"));
        assertSame(route, health.order(route));
        sicken("b");
        assertSame(route, health.order(route));
        // (A proxy whose getters throw is not judged here.)
        ChainedProxy broken = new ChainedProxyAdapter() {
            @Override
            public java.net.InetSocketAddress getChainedProxyAddress() {
                throw new IllegalStateException("broken");
            }
        };
        assertEquals(List.of(broken, route.getFirst()), health.order(List.of(broken, route.getFirst())));
    }

    /** A connection at hand through an unhealthy proxy is taken only if no healthy one would be tried first. */
    @ParameterizedTest
    @CsvSource({"a b, b", "a c, a c", "a, a", "a direct, a direct", "direct a, direct", "b, b"})
    void connectionsAtHandGiveWay(String route, String left) {
        health(CHECK, "a", "b", "c");
        sicken("a", "c");
        List<ChainedProxy> ordered = health.order(List.of(route.split(" ")).stream().map(ChainedProxyHealthTest::proxy).toList());
        List<ChainedProxy> candidates = new ArrayList<>(ordered);
        health.giveWay(candidates, ordered);
        assertEquals(List.of(left.split(" ")).stream().map(ChainedProxyHealthTest::proxy).toList(), candidates);
    }

    /** One target that is reached is enough, and that one is asked first from then on. */
    @Test
    void oneTargetIsEnough() {
        health(ChainedProxyHealthCheck.to("t:1", "u:2", "v:3").withInterval(Duration.ofHours(1)).withUnhealthyThreshold(1), "a");
        failing.add("t:1");
        check("a", 2);
        assertEquals(List.of("a>t:1", "a>u:2", "a>u:2"), asked);
        assertTrue(of("a").healthy);
        failing.addAll(List.of("u:2", "v:3"));
        check("a", 1);
        assertFalse(of("a").healthy);
        assertEquals("u:2: no valid answer; t:1: no valid answer; v:3: no valid answer", of("a").lastFailure);
    }

    /** A silent target leaves the others their share of the time. */
    @Test
    void eachTargetHasItsShareOfTheTime() {
        List<Long> shares = new CopyOnWriteArrayList<>();
        health = new ChainedProxyHealth(ChainedProxyHealthCheck.to("t:1", "u:2").withInterval(Duration.ofHours(1))
                .withTimeout(Duration.ofSeconds(40)), List.of(proxy("a")), (proxy, target, deadline) -> {
                    shares.add(Duration.ofNanos(deadline - System.nanoTime()).toSeconds());
                    throw new SocketTimeoutException("read timed out");
                }, unejected::add);
        check("a", 1);
        assertEquals("t:1: no answer in time; u:2: no answer in time", of("a").lastFailure);
        assertEquals(2, shares.size());
        assertTrue(shares.getFirst() >= 10 && shares.getFirst() <= 20, shares.toString());
        assertTrue(shares.getLast() > shares.getFirst() && shares.getLast() <= 40, shares.toString());
    }

    @Test
    void aPassEndsAnEjectionAndAFailureSaysNothingOfOne() {
        health(CHECK, "a");
        failing.add("a");
        check("a", 4);
        assertEquals(List.of(), unejected);
        failing.clear();
        check("a", 1);
        assertEquals(List.of("proxy|a:1"), unejected);
        health.close();
        unejected.clear();
        health(CHECK.withUneject(false), "a");
        check("a", 1);
        assertEquals(List.of(), unejected);
    }

    /** A check that does not end keeps the next from beginning, and at most so many run at once. */
    @Test
    void checksDoNotPileUp() throws Exception {
        CountDownLatch goOn = new CountDownLatch(1);
        List<ChainedProxy> many = new ArrayList<>();
        for (int i = 0; i < ChainedProxyHealth.MAX_CHECKS + 1; i++) many.add(proxy("p" + i));
        health = new ChainedProxyHealth(CHECK, many, (proxy, target, deadline) -> {
            asked.add(proxy.getChainedProxyAddress().getHostString());
            try {
                goOn.await();
            } catch (InterruptedException e) {
                throw new IOException(e);
            }
        }, unejected::add);
        ChainedProxyHealth.Checked first = of("p0");
        health.begin(first);
        TestSupport.eventually("it runs", () -> asked.size() == 1);
        health.begin(first);
        assertEquals(1, first.skipped.get());
        for (int i = 1; i <= ChainedProxyHealth.MAX_CHECKS; i++) health.begin(of("p" + i));
        TestSupport.eventually("they run", () -> asked.size() == ChainedProxyHealth.MAX_CHECKS);
        assertEquals(1, of("p" + ChainedProxyHealth.MAX_CHECKS).skipped.get());
        goOn.countDown();
        TestSupport.eventually("room", () -> health.room.availablePermits() == ChainedProxyHealth.MAX_CHECKS);
        TestSupport.eventually("all passed", () -> health.proxies().stream().mapToLong(c -> c.successes.get()).sum() == ChainedProxyHealth.MAX_CHECKS);
    }

    /** What a stop cuts short is no failure, and the last results stay. */
    @Test
    void aStopEndsTheChecksAndCountsNoneOfThem() {
        CountDownLatch never = new CountDownLatch(1);
        List<String> interrupted = new CopyOnWriteArrayList<>();
        health = new ChainedProxyHealth(CHECK.withUnhealthyThreshold(1), List.of(proxy("a"), proxy("b")), (proxy, target, deadline) -> {
            String host = proxy.getChainedProxyAddress().getHostString();
            if (host.equals("b")) throw new IOException("refused");
            asked.add(host);
            try {
                never.await();
            } catch (InterruptedException e) {
                interrupted.add(host);
                throw new IOException(e);
            }
        }, unejected::add);
        check("b", 1);
        health.begin(of("a"));
        TestSupport.eventually("it runs", () -> asked.size() == 1);
        health.close();
        TestSupport.eventually("it ends", () -> interrupted.size() == 1 && health.running.isEmpty());
        TestSupport.eventually("room", () -> health.room.availablePermits() == ChainedProxyHealth.MAX_CHECKS);
        assertEquals(0, of("a").attempts.get());
        assertTrue(of("a").healthy);
        assertEquals("a b", order("b a"));
        health.start();
        health.begin(of("a"));
        TestSupport.eventually("nothing", () -> health.room.availablePermits() == ChainedProxyHealth.MAX_CHECKS);
        assertEquals(1, asked.size());
    }

    private ChainedProxyHealth.Prepared listed(String... hosts) {
        return health.prepare(List.of(hosts).stream().map(ChainedProxyHealthTest::proxy).toList());
    }

    private static List<String> keys(List<ChainedProxyHealth.Checked> of) {
        return of.stream().map(c -> c.key).sorted().toList();
    }

    /** What a reload brings is checked, what it takes away no more, and what stays is as healthy as it was. */
    @Test
    void anotherListIsCheckedFromThenOn() {
        health(CHECK, "a", "b");
        ChainedProxyHealth.Changed early = health.use(listed("a", "b", "c"));
        assertEquals(List.of("proxy|c:1"), keys(early.made()));
        assertEquals(0, health.scheduled(), "nothing before the start");
        health.start();
        assertEquals(3, health.scheduled());
        sicken("a", "b");
        check("b", 1);
        ChainedProxyHealth.Checked b = of("b");
        assertEquals("c a b", order("a b c"));
        ChainedProxyHealth.Changed by = health.use(listed("d", "b", "c"));
        assertEquals(List.of("proxy|a:1"), keys(by.gone()));
        assertEquals(List.of("proxy|d:1"), keys(by.made()));
        assertSame(b, of("b"));
        assertFalse(b.healthy);
        assertEquals(3, health.scheduled(), "one check each, and none of the one that is gone");
        assertEquals("a c b", order("b a c"), "nothing is known of the one that is gone");
        failing.clear();
        check("b", 1);
        health.use(listed("d", "b", "c"));
        check("b", 1);
        assertTrue(b.healthy, "two passes in a row, with a reload between them");
        // (None is unhealthy any more: a route is not even looked at.)
        List<ChainedProxy> route = List.of(new ChainedProxyAdapter() {
            @Override
            public java.net.InetSocketAddress getChainedProxyAddress() {
                throw new AssertionError("looked at");
            }
        }, proxy("b"));
        assertSame(route, health.order(route));
        assertEquals(List.of(), keys(health.use(listed("c", "b", "d")).made()));
        // (One that comes back is new.)
        ChainedProxyHealth.Checked back = health.use(listed("a", "b")).made().getFirst();
        assertTrue(back.healthy && back.attempts.get() == 0);
        assertEquals(2, health.scheduled());
    }

    /** Those that leave are gone before the new list is seen: no check of theirs can count in between. */
    @Test
    void nobodySeesTheNewListBeforeTheOthersAreGone() throws Exception {
        health(CHECK, "a", "b");
        ChainedProxyHealth.Checked a = of("a");
        a.lock.lock();
        Thread reload = new Thread(() -> health.use(listed("c")));
        try {
            reload.start();
            TestSupport.eventually("it waits for a", () -> a.lock.hasQueuedThread(reload));
            assertEquals(List.of("proxy|a:1", "proxy|b:1"), keys(List.copyOf(health.proxies())));
        } finally {
            a.lock.unlock();
        }
        reload.join();
        assertEquals(List.of("proxy|c:1"), keys(List.copyOf(health.proxies())));
    }

    private enum End { GONE, LOGIN, STOP }

    /** A check that is over asks no other target, and is not waited for. */
    @ParameterizedTest
    @EnumSource(End.class)
    void aCheckThatIsOverAsksNoOtherTarget(End end) {
        CountDownLatch never = new CountDownLatch(1);
        health = new ChainedProxyHealth(ChainedProxyHealthCheck.to("t:1", "u:2", "v:3").withInterval(Duration.ofHours(1)),
                List.of(UpstreamProxyManager.proxy("http://u:old@a:1")), (proxy, target, deadline) -> {
                    asked.add(target);
                    try {
                        never.await();
                    } catch (InterruptedException e) {
                        throw new IOException(e);
                    }
                }, unejected::add);
        ChainedProxyHealth.Checked a = of("a");
        health.begin(a);
        TestSupport.eventually("it runs", () -> asked.size() == 1);
        switch (end) {
            case GONE -> health.use(listed("b"));
            case LOGIN -> health.use(health.prepare(List.of(UpstreamProxyManager.proxy("http://u:new@a:1"))));
            case STOP -> health.close();
        }
        TestSupport.eventually("it ends", () -> health.running.isEmpty() && health.room.availablePermits() == ChainedProxyHealth.MAX_CHECKS);
        assertEquals(List.of("t:1"), asked);
        assertEquals(0, a.attempts.get());
    }

    /** What a check says of a failure is the proxy's in no word: that could be the login it was sent. */
    @Test
    void aFailureIsSaidInOurOwnWords() {
        List<Exception> failures = new ArrayList<>(List.of(new HealthProbes.Refused(407), new HealthProbes.Refused(1234567),
                new Socks.Refused("s3cret"), new java.net.ProtocolException("s3cret"), new IOException("s3cret"), new IOException(),
                new java.net.ConnectException("s3cret"), new java.net.SocketException("s3cret"), new java.io.EOFException("s3cret"),
                new java.net.UnknownHostException("s3cret"), new DestinationDeniedException(null, "s3cret"),
                new javax.net.ssl.SSLHandshakeException("s3cret"), new SocketTimeoutException("s3cret"),
                new IllegalStateException("s3cret")));
        List<String> said = List.of("the proxy answered with status 407", "no valid answer", "the proxy refused", "no valid answer",
                "no valid answer", "no valid answer", "no connection", "the connection broke", "the connection broke", "a name was not found",
                "denied by the destination policy", "no TLS with the proxy", "no answer in time", "the proxy's own code failed");
        List<String> logged = new CopyOnWriteArrayList<>();
        java.util.logging.Handler handler = new java.util.logging.Handler() {
            @Override
            public void publish(java.util.logging.LogRecord r) {
                logged.add(r.getMessage() + " " + r.getThrown());
            }

            @Override
            public void flush() {}

            @Override
            public void close() {}
        };
        java.util.logging.Logger log = java.util.logging.Logger.getLogger(ChainedProxyHealth.class.getName());
        log.addHandler(handler);
        try {
            health = new ChainedProxyHealth(CHECK.withUnhealthyThreshold(1).withHealthyThreshold(1), List.of(proxy("a")),
                    (proxy, target, deadline) -> {
                        if (failures.isEmpty()) return;
                        Exception e = failures.removeFirst();
                        if (e instanceof IOException io) throw io;
                        throw (RuntimeException) e;
                    }, unejected::add);
            for (String why : said) {
                check("a", 1);
                assertEquals("t:1: " + why, of("a").lastFailure);
            }
            assertEquals(1, logged.size(), logged.toString());
            assertFalse(logged.toString().contains("s3cret"), logged.toString());
        } finally {
            log.removeHandler(handler);
        }
    }

    @Test
    void aListOfNoneChangesNothing() {
        health(CHECK, "a");
        assertThrows(IllegalArgumentException.class, () -> health.prepare(List.of()));
    }

    /** A check that a reload comes into says nothing of a proxy that is gone, nor of one by the login it had. */
    @ParameterizedTest
    @CsvSource({"true, true", "true, false", "false, true", "false, false"})
    void aCheckThatAReloadComesIntoCountsForNothing(boolean gone, boolean passes) {
        CountDownLatch goOn = new CountDownLatch(1);
        List<String> ended = new CopyOnWriteArrayList<>();
        health = new ChainedProxyHealth(CHECK.withUnhealthyThreshold(1), List.of(UpstreamProxyManager.proxy("http://u:old@a:1"), proxy("b")),
                (proxy, target, deadline) -> {
                    asked.add(String.valueOf(proxy.getPassword()));
                    if (!"old".equals(proxy.getPassword())) return;
                    // (As one that does not end when it is interrupted.)
                    boolean interrupted = false;
                    while (true) {
                        try {
                            goOn.await();
                            break;
                        } catch (InterruptedException e) {
                            interrupted = true;
                        }
                    }
                    ended.add(interrupted ? "interrupted" : "by itself");
                    if (!passes) throw new IOException("refused");
                }, unejected::add);
        ChainedProxyHealth.Checked a = of("a");
        health.begin(a);
        TestSupport.eventually("it runs", () -> asked.size() == 1);
        health.use(gone ? listed("b") : health.prepare(List.of(UpstreamProxyManager.proxy("http://u:new@a:1"), proxy("b"))));
        goOn.countDown();
        TestSupport.eventually("it ends", () -> health.running.isEmpty() && health.room.availablePermits() == ChainedProxyHealth.MAX_CHECKS);
        assertEquals(List.of("interrupted"), ended);
        assertTrue(a.healthy);
        assertEquals(0, a.attempts.get());
        assertEquals(List.of(), unejected);
        assertEquals("a b", order("a b"));
        if (gone) return;
        check("a", 1);
        assertEquals(List.of("old", "new"), asked);
    }

    /** A login that comes back before a check by it ends is another to that check: it was interrupted, and says nothing. */
    @Test
    void aLoginThatComesBackDoesNotReviveACheck() {
        CountDownLatch goOn = new CountDownLatch(1);
        ChainedProxy first = UpstreamProxyManager.proxy("http://u:one@a:1");
        health = new ChainedProxyHealth(ChainedProxyHealthCheck.to("t:1", "u:2").withInterval(Duration.ofHours(1)).withUnhealthyThreshold(1),
                List.of(first), (proxy, target, deadline) -> {
                    asked.add(proxy.getPassword() + ">" + target);
                    while (true) {
                        try {
                            goOn.await();
                            break;
                        } catch (InterruptedException e) {
                            // (As one that does not end when it is interrupted.)
                        }
                    }
                    throw new IOException("refused");
                }, unejected::add);
        ChainedProxyHealth.Checked a = of("a");
        health.begin(a);
        TestSupport.eventually("it runs", () -> asked.size() == 1);
        health.use(health.prepare(List.of(UpstreamProxyManager.proxy("http://u:two@a:1"))));
        health.use(health.prepare(List.of(first)));
        goOn.countDown();
        TestSupport.eventually("it ends", () -> health.running.isEmpty() && health.room.availablePermits() == ChainedProxyHealth.MAX_CHECKS);
        assertEquals(List.of("one>t:1"), asked);
        assertEquals(0, a.attempts.get());
        assertTrue(a.healthy);
    }

    /** What takes a list in use asks nothing of its proxies: they may be anybody's code, and the settings are held then. */
    @Test
    void theProxiesAreAskedBeforeTheyAreInUse() {
        java.util.concurrent.atomic.AtomicBoolean using = new java.util.concurrent.atomic.AtomicBoolean();
        class Own extends ChainedProxyAdapter {
            @Override
            public java.net.InetSocketAddress getChainedProxyAddress() {
                if (using.get()) throw new AssertionError("asked");
                return java.net.InetSocketAddress.createUnresolved("a", 1);
            }

            @Override
            public boolean equals(Object o) {
                if (using.get()) throw new AssertionError("asked");
                return o == this;
            }

            @Override
            public int hashCode() {
                return 1;
            }
        }
        health = new ChainedProxyHealth(CHECK, List.of(new Own()), (proxy, target, deadline) -> { }, unejected::add);
        ChainedProxyHealth.Prepared next = health.prepare(List.of(new Own(), proxy("b")));
        using.set(true);
        assertEquals(List.of("proxy|b:1"), keys(health.use(next).made()));
    }

    /** A reload that the server's stop comes into shows nothing more, and leaves nothing of what went. */
    @Test
    void nothingIsShownOnceTheChecksHaveStopped() {
        org.microproxy.stats.StatsRegistry stats = org.microproxy.stats.StatsRegistry.create();
        health(CHECK, "a", "b");
        health.show(stats, List.of());
        ChainedProxyHealth.Changed changed = health.use(listed("b", "c"));
        health.close();
        for (ChainedProxyHealth.Checked c : health.proxies()) c.unregister(stats, true);
        health.show(stats, changed.gone());
        assertEquals(List.of("b"), stats.metrics().stream().map(m -> m.name()).filter(n -> n.endsWith("healthy"))
                .map(n -> n.substring("chained_proxy.".length(), n.indexOf("_1."))).toList());
        for (org.microproxy.stats.Metric m : stats.metrics()) {
            if (m instanceof org.microproxy.stats.Gauge g) assertEquals(1, g.value());
        }
        // (The next server's are its own.)
        ChainedProxyHealth stopped = health;
        failing.add("b");
        failing.add("c");
        health(CHECK.withUnhealthyThreshold(1), "b", "c");
        health.show(stats, List.of());
        check("b", 1);
        check("c", 1);
        for (org.microproxy.stats.Metric m : stats.metrics()) {
            if (m instanceof org.microproxy.stats.Gauge g) assertEquals(0, g.value(), m.name());
        }
        stopped.close();
    }

    @Test
    void aProxyIsOneByItsAddress() {
        health = new ChainedProxyHealth(CHECK, List.of(UpstreamProxyManager.proxy("http://u:1@a:1"),
                UpstreamProxyManager.proxy("http://v:2@a:1")), (proxy, target, deadline) -> asked.add(proxy.getUsername()), unejected::add);
        assertEquals(1, health.proxies().size());
        check("a", 1);
        assertEquals(List.of("u"), asked);
        assertEquals("the chained proxy health check has no proxy to check: list those of a ChainedProxyManager or a script"
                + " (chained_proxy_health_check_for)", assertThrows(IllegalArgumentException.class, () -> new ChainedProxyHealth(CHECK, List.of(),
                (p, t, d) -> { }, unejected::add)).getMessage());
    }

    @Test
    void aCheckInItsText() {
        ChainedProxyHealthCheck defaults = ChainedProxyHealthCheck.parse("target=probe.test:443");
        assertEquals("target=probe.test:443,interval_ms=10000,timeout_ms=5000,unhealthy_threshold=3,healthy_threshold=2,uneject=true,"
                + "to_direct=false", defaults.toString());
        String all = "target=a.test:1;[::1]:2;192.0.2.1:3,interval_ms=200,timeout_ms=100,unhealthy_threshold=1,healthy_threshold=4,"
                + "uneject=false,to_direct=true";
        ChainedProxyHealthCheck parsed = ChainedProxyHealthCheck.parse(all);
        assertEquals(all, parsed.toString());
        assertEquals(parsed, ChainedProxyHealthCheck.parse(parsed.toString()));
        assertEquals(List.of("a.test:1", "[::1]:2", "192.0.2.1:3"), parsed.targets());
        assertTrue(parsed.toDirect());
        assertFalse(parsed.uneject());
        // (An interval shorter than the usual timeout takes that with it.)
        assertEquals(Duration.ofSeconds(1), ChainedProxyHealthCheck.parse("target=a:1,interval_ms=1000").timeout());
    }

    @ParameterizedTest
    @CsvSource(delimiter = '|', value = {
        "''                             | settings are key=value",
        "interval_ms=1000               | has a target, host:port",
        "target=a                       | target is host:port: a",
        "target=                        | target is host:port",
        "target=a:0                     | target is host:port",
        "target=a:65536                 | target is host:port",
        "target=http://a:1              | target is host:port",
        "target=a:1/x                   | target is host:port",
        "target=u:s3cret@a:1            | target is host:port: ***@a:1",
        "target=a:1;a:1                 | given twice",
        "target=a:1;b:1;c:1;d:1;e:1     | at most 4 targets",
        "target=a:1,target=b:1          | target is given twice",
        "target=a:1,interval_ms=99      | interval_ms of a chained proxy health check is 100 to 3600000",
        "target=a:1,interval_ms=x       | interval_ms is not a number",
        "target=a:1,timeout_ms=10001    | timeout_ms of a chained proxy health check is 1 to its interval_ms (10000)",
        "target=a:1,timeout_ms=0        | timeout_ms of a chained proxy health check is 1",
        "target=a:1,healthy_threshold=0 | healthy_threshold of a chained proxy health check is 1 to 1000",
        "target=a:1,to_direct=yes       | to_direct is true or false",
        "target=a:1,type=http           | settings are key=value"})
    void aCheckThatIsNone(String text, String problem) {
        String message = assertThrows(IllegalArgumentException.class, () -> ChainedProxyHealthCheck.parse(text)).getMessage();
        assertTrue(message.contains(problem), message);
        assertFalse(message.contains("s3cret"));
    }

    /** Every proxy's first check comes soon, and then one an interval. */
    @Test
    void theChecksRunByThemselves() {
        health(CHECK.withInterval(Duration.ofMillis(100)), "a", "b");
        health.start();
        TestSupport.eventually("several of each", () -> of("a").attempts.get() >= 3 && of("b").attempts.get() >= 3);
        assertEquals(Set.of("a>t:1", "b>t:1"), new HashSet<>(asked));
    }
}

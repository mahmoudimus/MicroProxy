package org.microproxy.impl;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.InetSocketAddress;
import java.net.UnknownHostException;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Callable;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.microproxy.DefaultHostResolver;
import org.microproxy.DestinationPolicy;
import org.microproxy.TestSupport;

/** Whose lookups run when, and what becomes of those nobody waits for ({@link TimedLookups}). */
@Timeout(60)
class TimedLookupsTest {

    private static final long LONG = TimeUnit.MINUTES.toNanos(5);
    private static final InetSocketAddress FOUND = new InetSocketAddress(TestSupport.LOOPBACK, 1);

    private final List<String> asked = new CopyOnWriteArrayList<>();
    private final List<String> interrupted = new CopyOnWriteArrayList<>();
    private final Map<String, CountDownLatch> answers = new ConcurrentHashMap<>();
    private final ThreadLocal<String> client = ThreadLocal.withInitial(() -> "nobody");
    private volatile boolean heeds;
    private final TimedLookups lookups = new TimedLookups(this::resolve, this::asker, (host, port) -> host.startsWith("conf"));

    /** {@code site/home/client}, or {@code client}. */
    private TimedLookups.Asker asker() {
        String[] who = client.get().split("/");
        return new TimedLookups.Asker(client.get(), who.length == 1 ? List.of() : List.of(who[0] + "/" + who[1], who[0]));
    }

    TimedLookupsTest() {
        lookups.limitNanos = LONG;
        lookups.againNanos = LONG;
    }

    @AfterEach
    void close() {
        heeds = true;
        answers.values().forEach(CountDownLatch::countDown);
        lookups.close();
    }

    private CountDownLatch answer(String host) {
        return answers.computeIfAbsent(host, h -> new CountDownLatch(1));
    }

    /** Answers {@code host} once the test says so. */
    private InetSocketAddress resolve(String host, int port) throws UnknownHostException {
        asked.add(host);
        while (true) {
            try {
                answer(host).await();
                return new InetSocketAddress(FOUND.getAddress(), port);
            } catch (InterruptedException e) {
                interrupted.add(host);
                if (heeds) throw new UnknownHostException("interrupted");
            }
        }
    }

    private <T> CompletableFuture<T> on(String who, Callable<T> task) {
        CompletableFuture<T> result = new CompletableFuture<>();
        Thread.ofVirtual().start(() -> {
            client.set(who);
            try {
                result.complete(task.call());
            } catch (Throwable e) {
                result.completeExceptionally(e);
            }
        });
        return result;
    }

    private CompletableFuture<InetSocketAddress> ask(String who, String host) {
        return on(who, () -> lookups.resolve(host, 80));
    }

    private void bounds(int running, int pending) {
        TimedLookups.Bound any = new TimedLookups.Bound(1000, 1000);
        lookups.bounds = new TimedLookups.Bounds(any, List.of(any, any), new TimedLookups.Bound(running, pending), new TimedLookups.Bound(1, 2));
    }

    private void running(int n) {
        TestSupport.eventually(n + " running", () -> lookups.running() == n);
    }

    private void waiting(int n) {
        TestSupport.eventually(n + " waiting", () -> lookups.waiting() == n);
    }

    private static <X extends Throwable> X failure(Class<X> type, CompletableFuture<?> of) {
        ExecutionException e = assertThrows(ExecutionException.class, () -> of.get(30, TimeUnit.SECONDS));
        return assertThrows(type, () -> {
            throw e.getCause();
        });
    }

    @Test
    void requestsForANameShareItsLookup() throws Exception {
        List<CompletableFuture<InetSocketAddress>> all = new java.util.ArrayList<>();
        for (int i = 0; i < 20; i++) all.add(ask("client" + i % 3, "a.test"));
        TestSupport.eventually("all wait", () -> lookups.requests("a.test", 80) == 20);
        assertEquals(1, lookups.running());
        answer("a.test").countDown();
        for (CompletableFuture<InetSocketAddress> f : all) assertEquals(80, f.get(30, TimeUnit.SECONDS).getPort());
        assertEquals(List.of("a.test"), asked);
        running(0);
        // It is asked for again, as whoever resolves it may answer another.
        assertEquals(80, ask("client", "a.test").get(30, TimeUnit.SECONDS).getPort());
        assertEquals(2, asked.size());
        assertEquals(2, lookups.successes.sum());
    }

    /** All addresses of a name are another question than its one: they share lookups with their like. */
    @Test
    void aLookupOfAllAddressesIsSharedToo() throws Exception {
        List<CompletableFuture<List<InetSocketAddress>>> all = new java.util.ArrayList<>();
        for (int i = 0; i < 5; i++) all.add(on("client" + i % 2, () -> lookups.resolveAll("a.test", 80)));
        CompletableFuture<InetSocketAddress> one = ask("client0", "a.test");
        running(2);
        answer("a.test").countDown();
        for (CompletableFuture<List<InetSocketAddress>> f : all) {
            assertEquals(List.of(new InetSocketAddress(FOUND.getAddress(), 80)), f.get(30, TimeUnit.SECONDS));
        }
        assertEquals(80, one.get(30, TimeUnit.SECONDS).getPort());
        running(0);
        // One that has no answer in time is given up as any other, and the name is left alone for a while.
        lookups.limitNanos = 1;
        assertEquals("b.test: its lookup had no answer in time",
                failure(UnknownHostException.class, on("client0", () -> lookups.resolveAll("b.test", 80))).getMessage());
    }

    @Test
    void theJdksAddressesHaveThePortAskedFor() throws Exception {
        TimedLookups jdk = new TimedLookups(new DefaultHostResolver(), this::asker, (host, port) -> false);
        List<CompletableFuture<List<InetSocketAddress>>> all = new java.util.ArrayList<>();
        for (int i = 1; i < 50; i++) {
            int port = i;
            all.add(on("a", () -> jdk.resolveAll("localhost", port)));
        }
        for (int i = 1; i < 50; i++) assertEquals(i, all.get(i - 1).get(30, TimeUnit.SECONDS).getFirst().getPort());
        jdk.close();
    }

    /** Only the JDK's answer is known to be the same for every port. */
    @Test
    void thePortIsPartOfTheName() throws Exception {
        CompletableFuture<InetSocketAddress> one = ask("a", "a.test");
        running(1);
        CompletableFuture<InetSocketAddress> other = on("a", () -> lookups.resolve("a.test", 81));
        running(2);
        answer("a.test").countDown();
        assertEquals(80, one.get(30, TimeUnit.SECONDS).getPort());
        assertEquals(81, other.get(30, TimeUnit.SECONDS).getPort());
    }

    @Test
    void theJdksAnswerHasThePortAskedFor() throws Exception {
        TimedLookups jdk = new TimedLookups(new DefaultHostResolver(), this::asker, (host, port) -> false);
        List<CompletableFuture<InetSocketAddress>> all = new java.util.ArrayList<>();
        for (int i = 1; i < 50; i++) {
            int port = i;
            all.add(on("a", () -> jdk.resolve("localhost", port)));
        }
        for (int i = 1; i < 50; i++) assertEquals(i, all.get(i - 1).get(30, TimeUnit.SECONDS).getPort());
        jdk.close();
    }

    /** Half of what is free is the most a client takes, so the next one finds some. */
    @Test
    void aClientLeavesRoomForOthers() throws Exception {
        bounds(8, 100);
        for (int i = 0; i < 6; i++) ask("a", "a" + i);
        running(4);
        waiting(2);
        for (int i = 0; i < 4; i++) ask("b", "b" + i);
        running(6); // b's 2, as 2 are free after them
        waiting(4);
        ask("c", "c0");
        running(7);
        // One of a's ends: a has 3, b 2 and c 1 of the 8, and with 2 free neither a nor b may have more.
        String first = asked.stream().filter(n -> n.startsWith("a")).findFirst().orElseThrow();
        answer(first).countDown();
        TestSupport.eventually("a's place is given back", () -> lookups.successes.sum() == 1);
        assertEquals(6, lookups.running());
        assertEquals(4, asked.stream().filter(n -> n.startsWith("a")).count());
    }

    @Test
    void whatWaitsRunsWhenThereIsRoom() throws Exception {
        bounds(2, 100);
        CompletableFuture<InetSocketAddress> one = ask("a", "a1");
        running(1);
        CompletableFuture<InetSocketAddress> two = ask("a", "a2");
        waiting(1);
        answer("a1").countDown();
        one.get(30, TimeUnit.SECONDS);
        TestSupport.eventually("the second", () -> asked.contains("a2"));
        answer("a2").countDown();
        two.get(30, TimeUnit.SECONDS);
        running(0);
        waiting(0);
        assertEquals(List.of(), lookups.clients());
    }

    @Test
    void tooManyAreRefusedAtOnce() throws Exception {
        bounds(1, 4);
        ask("a", "a1");
        running(1);
        ask("a", "a2");
        waiting(1);
        failure(TimedLookups.TooManyLookups.class, ask("a", "a3"));
        // (One that is asked for already takes no room.)
        ask("a", "a2");
        TestSupport.eventually("both wait", () -> lookups.requests("a2", 80) == 2);
        ask("b", "b1");
        waiting(2);
        failure(TimedLookups.TooManyLookups.class, ask("b", "b2"));
        assertEquals(2, lookups.overflows.sum());
    }

    /** Asking first for a name, behind lookups of one's own that take all one may have, does not hold it back. */
    @Test
    void anotherClientsRequestBeginsALookupThatWaits() throws Exception {
        bounds(4, 100);
        ask("evil", "e1");
        ask("evil", "e2");
        running(2);
        ask("evil", "good");
        waiting(1);
        CompletableFuture<InetSocketAddress> good = ask("b", "good");
        TestSupport.eventually("it runs", () -> asked.contains("good"));
        answer("good").countDown();
        good.get(30, TimeUnit.SECONDS);
        running(2);
        assertEquals(1, lookups.clients().size());
    }

    /** Nor does it make it a name without an answer: the time it waited is none of its own. */
    @Test
    void timeSpentWaitingIsNotHeldAgainstAName() throws Exception {
        bounds(2, 100);
        ask("evil", "e1");
        running(1);
        lookups.limitNanos = TimeUnit.MILLISECONDS.toNanos(100);
        failure(UnknownHostException.class, ask("evil", "good"));
        assertEquals(List.of("e1"), asked);
        waiting(0);
        lookups.limitNanos = LONG;
        answer("e1").countDown();
        running(0);
        CompletableFuture<InetSocketAddress> good = ask("b", "good");
        answer("good").countDown();
        good.get(30, TimeUnit.SECONDS);
        assertEquals(0, lookups.timeouts.sum());
    }

    /** A request's own limit, sooner than the lookup's, says nothing of the name. */
    @Test
    void anotherRequestsShortLimitIsNotHeldAgainstAName() throws Exception {
        CompletableFuture<InetSocketAddress> patient = ask("b", "a.test");
        running(1);
        UnknownHostException e = failure(UnknownHostException.class, on("a", () -> {
            return lookups.within(() -> TimeUnit.MILLISECONDS.toNanos(50)).call(() -> {
                return lookups.resolve("a.test", 80);
            });
        }));
        assertEquals("a.test: not looked up within the request's duration limit", e.getMessage());
        assertEquals(List.of(), interrupted);
        CompletableFuture<InetSocketAddress> next = ask("c", "a.test");
        TestSupport.eventually("both wait", () -> lookups.requests("a.test", 80) == 2);
        answer("a.test").countDown();
        patient.get(30, TimeUnit.SECONDS);
        next.get(30, TimeUnit.SECONDS);
        assertEquals(1, asked.size());
        assertEquals(0, lookups.timeouts.sum());
    }

    @Test
    void aNameWithoutAnAnswerIsLeftAloneUntilLater() throws Exception {
        lookups.limitNanos = TimeUnit.MILLISECONDS.toNanos(100);
        List<CompletableFuture<InetSocketAddress>> all = List.of(ask("a", "a.test"), ask("b", "a.test"));
        for (CompletableFuture<InetSocketAddress> f : all) failure(UnknownHostException.class, f);
        failure(UnknownHostException.class, ask("c", "a.test"));
        assertEquals(List.of("a.test"), asked);
        assertEquals(1, lookups.timeouts.sum());
        assertEquals(1, lookups.running(), "it counts while it runs");
        // Later a request has it looked up anew, though the first lookup still runs.
        lookups.againNanos = 0;
        failure(UnknownHostException.class, ask("c", "a.test"));
        assertEquals(2, asked.size());
        running(2);
        // Once its lookup ends after all, nothing is held against it.
        lookups.limitNanos = LONG;
        answer("a.test").countDown();
        running(0);
        assertEquals(List.of(), lookups.clients());
        ask("d", "a.test").get(30, TimeUnit.SECONDS);
        assertEquals(1, lookups.successes.sum(), "one that timed out is counted as that alone");
    }

    /** An interrupt meant for one lookup must not end the next on its thread, nor one that others wait for. */
    @Test
    void theLastRequestToLeaveInterruptsTheLookup() throws Exception {
        heeds = true;
        for (int i = 0; i < 200; i++) {
            String name = "n" + i;
            long nanos = TimeUnit.MICROSECONDS.toNanos(i % 20 * 20L + 1);
            failure(UnknownHostException.class, on("a", () -> {
                return lookups.within(() -> nanos).call(() -> {
                    return lookups.resolve(name, 80);
                });
            }));
            answer("good" + i).countDown();
            assertEquals(80, ask("b", "good" + i).get(30, TimeUnit.SECONDS).getPort());
        }
        running(0);
        assertTrue(interrupted.stream().allMatch(n -> n.startsWith("n")), interrupted::toString);
        assertEquals(List.of(), lookups.clients());
    }

    /** What an interrupted lookup says is no answer to a request that came later. */
    @Test
    void aRequestDoesNotWaitForAnInterruptedLookup() throws Exception {
        failure(UnknownHostException.class, on("a", () -> {
            return lookups.within(() -> TimeUnit.MILLISECONDS.toNanos(50)).call(() -> {
                return lookups.resolve("a.test", 80);
            });
        }));
        TestSupport.eventually("the interrupt", () -> interrupted.contains("a.test"));
        CompletableFuture<InetSocketAddress> next = ask("b", "a.test");
        TestSupport.eventually("a lookup of its own", () -> asked.size() == 2);
        assertEquals(2, lookups.running());
        answer("a.test").countDown();
        next.get(30, TimeUnit.SECONDS);
        running(0);
        assertEquals(List.of(), lookups.clients());
    }

    @Test
    void onceClosedEverythingWaitingEndsAndNothingBegins() throws Exception {
        heeds = true;
        bounds(2, 100);
        CompletableFuture<InetSocketAddress> runs = ask("a", "a1");
        running(1);
        CompletableFuture<InetSocketAddress> waits = ask("a", "a2");
        waiting(1);
        lookups.close();
        failure(UnknownHostException.class, runs);
        failure(UnknownHostException.class, waits);
        failure(UnknownHostException.class, ask("a", "a3"));
        assertEquals(List.of("a1"), asked);
        running(0);
        waiting(0);
    }

    /** A lookup is of the clients that wait for it, not of one that waited. */
    @Test
    void aClientThatLeftIsNotCharged() throws Exception {
        bounds(1, 100);
        ask("x", "x1");
        running(1);
        CompletableFuture<InetSocketAddress> leaves = new CompletableFuture<>();
        Thread a = Thread.ofVirtual().start(() -> {
            client.set("a");
            try {
                leaves.complete(lookups.resolve("n", 80));
            } catch (Throwable e) {
                leaves.completeExceptionally(e);
            }
        });
        waiting(1);
        CompletableFuture<InetSocketAddress> stays = ask("b", "n");
        TestSupport.eventually("both wait", () -> lookups.requests("n", 80) == 2);
        assertEquals(List.of("x", "a", "b"), ids());
        a.interrupt();
        failure(UnknownHostException.class, leaves);
        assertEquals(List.of("x", "b"), ids());
        waiting(1);
        answer("x1").countDown();
        TestSupport.eventually("it runs", () -> asked.contains("n"));
        assertEquals(List.of("b"), ids());
        answer("n").countDown();
        stays.get(30, TimeUnit.SECONDS);
        running(0);
        assertEquals(List.of(), lookups.clients());
    }

    private List<Object> ids() {
        return lookups.clients().stream().map(TimedLookups.Asker::id).toList();
    }

    /** Two that take turns asking for names, each keeping what the other began, have no more than their own two parts. */
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void takingTurnsGetsNoMore(boolean oneNetwork) throws Exception {
        TimedLookups.Bound two = new TimedLookups.Bound(0, 2);
        TimedLookups.Bound many = new TimedLookups.Bound(0, 1000);
        lookups.bounds = new TimedLookups.Bounds(oneNetwork ? many : two, List.of(two, many), many, many);
        String[] pair = oneNetwork ? new String[] {"s/h/1", "s/h/2"} : new String[] {"1", "2"};
        int held = 0;
        for (int round = 0; round < 6; round++) {
            String name = "n" + round;
            CompletableFuture<InetSocketAddress> leaves = new CompletableFuture<>();
            Thread first = Thread.ofVirtual().start(() -> {
                client.set(pair[0]);
                try {
                    leaves.complete(lookups.resolve(name, 80));
                } catch (Throwable e) {
                    leaves.completeExceptionally(e);
                }
            });
            TestSupport.eventually("its place, or a refusal", () -> leaves.isDone() || lookups.requests(name, 80) == 1);
            CompletableFuture<InetSocketAddress> keeps = ask(pair[1], name);
            TestSupport.eventually("the other's", () -> keeps.isDone() || lookups.requests(name, 80) == 2);
            if (!keeps.isDone()) held++;
            first.interrupt();
            failure(UnknownHostException.class, leaves);
        }
        assertEquals(oneNetwork ? 1 : 2, held);
        assertEquals(held, lookups.waiting());
    }

    /** Nothing is kept of clients without lookups, nor of their networks: they may be any number. */
    @Test
    void nothingIsKeptOfClientsThatAreDone() throws Exception {
        CompletableFuture<InetSocketAddress> one = ask("s/h/1", "a.test");
        CompletableFuture<InetSocketAddress> two = ask("s/h/2", "b.test");
        running(2);
        assertEquals(2, lookups.networks());
        answer("a.test").countDown();
        one.get(30, TimeUnit.SECONDS);
        running(1);
        assertEquals(2, lookups.networks());
        answer("b.test").countDown();
        two.get(30, TimeUnit.SECONDS);
        running(0);
        assertEquals(List.of(), lookups.clients());
        assertEquals(0, lookups.networks());
    }

    /** What the configuration's names count for is no user's, whatever the user is called. */
    @Test
    void noUserIsTheConfiguration() throws Exception {
        bounds(0, 0);
        failure(TimedLookups.TooManyLookups.class, ask("configured", "a.test"));
        ask("configured", "conf1");
        running(1);
        assertFalse(TimedLookups.Asker.CONFIGURED.equals(new TimedLookups.Asker("configured", List.of())));
    }

    @Test
    void namesAreTheSameInEitherCase() throws Exception {
        ask("a", "PROXY.test");
        running(1);
        CompletableFuture<InetSocketAddress> other = ask("b", "proxy.TEST");
        TestSupport.eventually("both wait", () -> lookups.requests("proxy.test", 80) == 2);
        answer("PROXY.test").countDown();
        other.get(30, TimeUnit.SECONDS);
        assertEquals(1, asked.size());
    }

    /** The default bounds: how many each may have at most, and how many it takes to have them all. */
    @Test
    void noClientNorSiteHasMoreThanItsPart() throws Exception {
        lookups.bounds = TimedLookups.Bounds.DEFAULT;
        for (int i = 0; i < 40; i++) ask("one", "one" + i);
        running(32);
        waiting(8);
        // A home has 48, and leaves its site's others 16.
        for (int host = 0; host < 3; host++) {
            for (int i = 0; i < 40; i++) ask("site/home/" + host, "s" + host + "." + i);
        }
        running(32 + 48);
        for (int i = 0; i < 40; i++) ask("site/other/1", "o" + i);
        running(32 + 64);
        waiting(8 + 4 * 40 - 64);
        int clients = 3; // (the one, and as many as two at the site)
        while (lookups.running() < 192) {
            int before = lookups.running();
            for (int i = 0; i < 40; i++) ask("c" + clients, "c" + clients + "." + i);
            int expected = before + Math.min(32, (192 - before + 1) / 2);
            running(expected);
            clients++;
        }
        assertEquals(11, clients);
        // None is left for another client, but for names of the configuration there are.
        ask("late", "late");
        for (int i = 0; i < 65; i++) ask("one", "conf" + i);
        running(192 + 64);
        assertFalse(asked.contains("late"));
    }

    @Test
    void namesOfTheConfigurationAreRefusedAtTheirOwnBound() throws Exception {
        bounds(10, 10);
        for (int i = 0; i < 5; i++) ask("a", "a" + i);
        running(5);
        ask("a", "conf1");
        running(6);
        ask("b", "conf2");
        waiting(1);
        failure(TimedLookups.TooManyLookups.class, ask("a", "conf3"));
        assertEquals(6, lookups.running());
    }

    /** Requests that give up just as the lookups end take nothing back twice. */
    @Test
    void aStopWhileRequestsGiveUp() throws Exception {
        for (int round = 0; round < 40; round++) {
            TimedLookups some = new TimedLookups(this::resolve, this::asker, (host, port) -> false);
            some.bounds = new TimedLookups.Bounds(new TimedLookups.Bound(0, 1000), List.of(),
                    new TimedLookups.Bound(0, 1000), new TimedLookups.Bound(0, 0));
            List<CompletableFuture<InetSocketAddress>> all = new java.util.ArrayList<>();
            long nanos = TimeUnit.MILLISECONDS.toNanos(20);
            for (int i = 0; i < 50; i++) {
                String name = "n" + i;
                all.add(on("a", () -> {
                    return some.within(() -> nanos).call(() -> {
                        return some.resolve(name, 80);
                    });
                }));
            }
            java.util.concurrent.locks.LockSupport.parkNanos(nanos);
            some.close();
            for (CompletableFuture<InetSocketAddress> f : all) failure(UnknownHostException.class, f);
            assertEquals(0, some.waiting(), "in round " + round);
            assertEquals(List.of(), some.clients());
        }
    }

    /** An address is no name to the DNSSEC resolver either: it goes on when no lookup may. */
    @Test
    void anAddressNeedsNoPlace() throws Exception {
        for (org.microproxy.HostResolver resolver : List.of(new DefaultHostResolver(),
                org.microproxy.dns.DnssecHostResolver.builder().resolver("127.0.0.1").build())) {
            TimedLookups full = new TimedLookups(resolver, this::asker, (host, port) -> false);
            TimedLookups.Bound none = new TimedLookups.Bound(0, 0);
            full.bounds = new TimedLookups.Bounds(none, List.of(), none, none);
            assertEquals(new InetSocketAddress("192.0.2.1", 80), on("a", () -> full.resolve("192.0.2.1", 80)).get(30, TimeUnit.SECONDS));
            assertEquals(new InetSocketAddress("2001:db8::1", 80), on("a", () -> full.resolve("2001:db8::1", 80)).get(30, TimeUnit.SECONDS));
            failure(TimedLookups.TooManyLookups.class, on("a", () -> full.resolve("a.test", 80)));
        }
    }

    @Test
    void ipv6ClientsAreInTheirNetworks() throws Exception {
        java.util.function.Function<String, TimedLookups.Asker> at = a -> DecisionLog.client(DestinationPolicy.parseLiteral(a));
        assertEquals(at.apply("2001:db8:1:2::1"), at.apply("2001:db8:1:2:ffff::9"));
        assertFalse(at.apply("2001:db8:1:2::1").id().equals(at.apply("2001:db8:1:3::1").id()));
        assertEquals(at.apply("2001:db8:1:2::1").networks(), at.apply("2001:db8:1:ff::1").networks());
        List<Object> mine = at.apply("2001:db8:1:2::1").networks();
        List<Object> neighbours = at.apply("2001:db8:1:100::1").networks();
        assertFalse(mine.getFirst().equals(neighbours.getFirst()));
        assertEquals(mine.getLast(), neighbours.getLast());
        assertFalse(mine.getLast().equals(at.apply("2001:db8:2:2::1").networks().getLast()));
        // (A /48 is no /56, though its number may be the same.)
        assertFalse(at.apply("::1").networks().getFirst().equals(at.apply("::1").networks().getLast()));
        assertEquals(List.of(), at.apply("192.0.2.1").networks());
    }

    /** A health check has a platform thread and a bound of its own. */
    @Test
    void aPlatformThreadLooksUpItself() throws Exception {
        bounds(0, 0);
        answer("a.test").countDown();
        assertEquals(80, lookups.resolve("a.test", 80).getPort());
        assertFalse(Thread.currentThread().isVirtual());
    }

    /** A request whose client has left begins no lookup, and joins none. */
    @Test
    void nothingIsLookedUpForAClientThatLeft() throws Exception {
        ClientWaits waits = new ClientWaits();
        waits.end();
        CompletableFuture<InetSocketAddress> gone = on("a", () -> {
            try (ClientWaits.Scope own = waits.enter()) {
                return lookups.resolve("a.test", 80);
            }
        });
        failure(UnknownHostException.class, gone);
        assertEquals(List.of(), asked);
        running(0);
    }

    /** Nor does one whose client leaves as it waits for its turn at the lock. */
    @Test
    void nothingIsLookedUpForAClientThatLeftAtTheLock() throws Exception {
        ClientWaits waits = new ClientWaits();
        CompletableFuture<InetSocketAddress> gone;
        lookups.lock.lock();
        try {
            gone = on("a", () -> {
                try (ClientWaits.Scope own = waits.enter()) {
                    return lookups.resolve("a.test", 80);
                }
            });
            TestSupport.eventually("it waits for the lock", lookups.lock::hasQueuedThreads);
            waits.end();
        } finally {
            lookups.lock.unlock();
        }
        failure(UnknownHostException.class, gone);
        assertEquals(List.of(), asked);
        running(0);
    }
}

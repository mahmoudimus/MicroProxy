package org.microproxy.impl;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.net.ConnectException;
import java.time.Duration;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.microproxy.ReverseProxyMode;
import org.microproxy.TestSupport;
import org.microproxy.UpstreamCluster;
import org.microproxy.UpstreamCluster.HealthCheck;

/**
 * The active health checks of a cluster's members ({@link ClusterHealth}): what a pass and a
 * failure do to a member's health, by the thresholds; what is counted; what ends an outlier
 * ejection; the timeout; and the first round, members that join, and skipped checks. The verdicts
 * are the test's ({@link #verdicts}), the checks run on the test's thread ({@link
 * ClusterHealth#check}) unless a test starts them.
 */
class ClusterHealthTest {

    /** What a member's checks answer, in turn: null for a pass, a text for a failure, an exception thrown. */
    private final Map<String, List<Object>> verdicts = new ConcurrentHashMap<>();
    private final List<String> unejected = new CopyOnWriteArrayList<>();
    private final List<ClusterHealth> opened = new ArrayList<>();
    private volatile ClusterHealth.Probe probe = (cluster, member, check, deadline) -> {
        List<Object> left = verdicts.get(member.key());
        Object verdict = left == null || left.isEmpty() ? null : left.size() == 1 ? left.getFirst() : left.removeFirst();
        if (verdict instanceof IOException e) throw e;
        return (String) verdict;
    };

    @AfterEach
    void close() {
        opened.forEach(ClusterHealth::close);
    }

    private void answer(String key, Object... inTurn) {
        verdicts.put(key, new CopyOnWriteArrayList<>(java.util.Arrays.asList(inTurn)));
    }

    private static UpstreamCluster cluster(String options) {
        return UpstreamCluster.parse("web=http://10.0.0.1:80,10.0.0.2:80,10.0.0.3:80 health_check:" + options);
    }

    private ClusterHealth health(ClusterBalancer... balancers) {
        ClusterHealth h = ClusterHealth.of(List.of(balancers), (c, m, k, d) -> probe.check(c, m, k, d), unejected::add);
        opened.add(h);
        return h;
    }

    private static ClusterBalancer.Member member(ClusterBalancer b, int i) {
        return b.members().get(i);
    }

    private static String flags(ClusterBalancer b) {
        StringBuilder sb = new StringBuilder();
        for (ClusterBalancer.Member m : b.members()) sb.append(sb.isEmpty() ? "" : " ").append(m.health().flags());
        return sb.toString();
    }

    @Test
    void noClusterWithAHealthCheckHasNone() {
        ClusterBalancer b = new ClusterBalancer(UpstreamCluster.parse("web=http://10.0.0.1:80"), bound -> 0);
        assertNull(ClusterHealth.of(List.of(b), probe, unejected::add));
        assertNull(b.members().getFirst().health(), "and its members no health");
    }

    @Test
    void aMemberIsPendingUntilItsFirstCheckAndOnePassMakesItHealthy() {
        ClusterBalancer b = new ClusterBalancer(cluster("type=http,path=/h"), bound -> 0);
        ClusterHealth h = health(b);
        ClusterHealth.Target t = h.targets().getFirst();
        assertEquals("/failed_active_hc/pending_active_hc /failed_active_hc/pending_active_hc"
                + " /failed_active_hc/pending_active_hc", flags(b));
        answer("10.0.0.2:80", "status 503");
        assertTrue(h.check(t, member(b, 0)));
        assertFalse(h.check(t, member(b, 1)));
        assertEquals("healthy /failed_active_hc /failed_active_hc/pending_active_hc", flags(b));
        assertEquals("status 503", member(b, 1).health().lastFailure);
        assertNull(member(b, 0).health().lastFailure);
        assertEquals(1, b.healthy());
        assertEquals(2, t.attempts.get());
        assertEquals(1, t.successes.get());
        assertEquals(1, t.failures.get());
        assertEquals(0, t.networkFailures.get());
    }

    @Test
    void theThresholdsCountChecksInARow() {
        ClusterBalancer b = new ClusterBalancer(cluster("type=http,path=/h,unhealthy_threshold=3,healthy_threshold=2"),
                bound -> 0);
        ClusterHealth h = health(b);
        ClusterHealth.Target t = h.targets().getFirst();
        ClusterBalancer.Member m = member(b, 0);
        assertTrue(h.check(t, m));
        // Two failures, a pass: the count starts again.
        answer(m.key(), "status 500", "status 500", null, "status 500", "status 500", "status 500");
        h.check(t, m);
        h.check(t, m);
        assertTrue(m.health().healthy, "two failures are not three");
        h.check(t, m);
        h.check(t, m);
        h.check(t, m);
        assertTrue(m.health().healthy);
        assertFalse(h.check(t, m));
        assertFalse(m.health().healthy, "three in a row");
        assertEquals("/failed_active_hc", m.health().flags());
        // Unhealthy: a pass, a failure, then two passes.
        answer(m.key(), null, "status 500", null, null);
        h.check(t, m);
        assertFalse(m.health().healthy, "one pass is not two once it was checked");
        h.check(t, m);
        h.check(t, m);
        assertFalse(m.health().healthy, "the failure started the count again");
        h.check(t, m);
        assertTrue(m.health().healthy);
    }

    @Test
    void aMemberWhoseFirstCheckFailedNeedsTheHealthyThreshold() {
        ClusterBalancer b = new ClusterBalancer(cluster("type=http,path=/h,healthy_threshold=3"), bound -> 0);
        ClusterHealth h = health(b);
        ClusterHealth.Target t = h.targets().getFirst();
        ClusterBalancer.Member m = member(b, 0);
        answer(m.key(), "status 404", null, null, null);
        h.check(t, m);
        h.check(t, m);
        h.check(t, m);
        assertFalse(m.health().healthy);
        h.check(t, m);
        assertTrue(m.health().healthy);
    }

    @Test
    void networkFailuresAndRefusalsAreCountedApart() {
        ClusterBalancer b = new ClusterBalancer(cluster("type=tcp"), bound -> 0);
        ClusterHealth h = health(b);
        ClusterHealth.Target t = h.targets().getFirst();
        answer("10.0.0.1:80", new ConnectException("Connection refused"));
        answer("10.0.0.2:80", new DestinationDeniedException(org.microproxy.DestinationPolicy.Verdict.denied(org.microproxy.DestinationPolicy.Reason.MALFORMED_HOST), "the destination policy refuses 10.0.0.2"));
        answer("10.0.0.3:80", "the answer did not hold what was expected");
        for (ClusterBalancer.Member m : b.members()) assertFalse(h.check(t, m));
        assertEquals(3, t.failures.get());
        assertEquals(1, t.networkFailures.get(), "the refused connection");
        assertEquals("java.net.ConnectException: Connection refused", member(b, 0).health().lastFailure);
        assertTrue(member(b, 1).health().lastFailure.startsWith("denied: "), member(b, 1).health().lastFailure);
    }

    @Test
    void aPassEndsTheOutlierEjectionUnlessTheCheckSaysNot() {
        ClusterBalancer b = new ClusterBalancer(cluster("type=http,path=/h"), bound -> 0);
        ClusterHealth h = health(b);
        ClusterHealth.Target t = h.targets().getFirst();
        answer("10.0.0.2:80", "status 500");
        h.check(t, member(b, 0));
        h.check(t, member(b, 1));
        h.check(t, member(b, 0));
        assertEquals(List.of("10.0.0.1:80", "10.0.0.1:80"), unejected, "each pass, never a failure");
        ClusterBalancer kept = new ClusterBalancer(cluster("type=http,path=/h,uneject=false"), bound -> 0);
        ClusterHealth k = health(kept);
        k.check(k.targets().getFirst(), member(kept, 0));
        assertEquals(2, unejected.size());
        assertTrue(member(kept, 0).health().healthy);
    }

    @Test
    void aCheckThatOutlivesItsTimeoutIsInterruptedAndFails() throws Exception {
        ClusterBalancer b = new ClusterBalancer(cluster("type=http,path=/h,timeout_ms=50,interval_ms=100"),
                bound -> 0);
        CountDownLatch never = new CountDownLatch(1);
        AtomicInteger interrupted = new AtomicInteger();
        probe = (cluster, member, check, deadline) -> {
            try {
                never.await();
            } catch (InterruptedException e) {
                interrupted.incrementAndGet();
                throw new java.io.InterruptedIOException("interrupted");
            }
            return null;
        };
        ClusterHealth h = health(b);
        ClusterHealth.Target t = h.targets().getFirst();
        boolean[] passed = {true};
        Thread checker = Thread.ofVirtual().start(() -> passed[0] = h.check(t, member(b, 0)));
        assertTrue(checker.join(Duration.ofSeconds(30)), "ended by its timeout");
        assertFalse(passed[0]);
        assertEquals(1, interrupted.get());
        assertEquals("no answer within 50 ms", member(b, 0).health().lastFailure);
        assertEquals(1, t.networkFailures.get());
    }

    @Test
    void startChecksEveryMemberBeforeItReturns() {
        ClusterBalancer b = new ClusterBalancer(cluster("type=http,path=/h,interval_ms=3600000,timeout_ms=1000"),
                bound -> 0);
        Set<String> checked = ConcurrentHashMap.newKeySet();
        probe = (cluster, member, check, deadline) -> {
            checked.add(member.key());
            return member.key().equals("10.0.0.3:80") ? "status 500" : null;
        };
        ClusterHealth h = health(b);
        h.start();
        assertEquals(Set.of("10.0.0.1:80", "10.0.0.2:80", "10.0.0.3:80"), checked);
        assertEquals("healthy healthy /failed_active_hc", flags(b));
    }

    @Test
    void aMemberThatJoinsIsCheckedAtOnceAndOneThatLeftNoMore() throws Exception {
        ClusterBalancer b = new ClusterBalancer(UpstreamCluster.parse("web=http://web.test:80 discovery:strict_dns"
                + " health_check:type=http,path=/h,interval_ms=100,timeout_ms=50"), bound -> 0);
        List<String> checked = new CopyOnWriteArrayList<>();
        CountDownLatch joined = new CountDownLatch(1);
        probe = (cluster, member, check, deadline) -> {
            checked.add(member.key());
            if (member.key().equals("10.0.0.9:80")) joined.countDown();
            return null;
        };
        ClusterHealth h = health(b);
        h.start();
        assertEquals(List.of(), checked, "no members yet");
        b.replace(List.of(new ClusterBalancer.Member(new ReverseProxyMode("http", "10.0.0.9", 80), "web.test", 1,
                new AtomicInteger())));
        ClusterBalancer.Health health = b.members().getFirst().health();
        assertNotNull(health);
        assertTrue(health.pending, "pending until checked");
        h.joined(b);
        assertTrue(joined.await(30, TimeUnit.SECONDS));
        TestSupport.eventually("healthy", () -> health.healthy);
        // It leaves: its checks stop.
        b.replace(List.of(new ClusterBalancer.Member(new ReverseProxyMode("http", "10.0.0.8", 80), "web.test", 1,
                new AtomicInteger())));
        h.joined(b);
        TestSupport.eventually("the new member checked", () -> checked.contains("10.0.0.8:80"));
        int before = (int) checked.stream().filter("10.0.0.9:80"::equals).count();
        int seen = checked.size();
        TestSupport.eventually("more checks of the new member",
                () -> checked.stream().filter("10.0.0.8:80"::equals).count() >= 3);
        assertTrue(checked.stream().filter("10.0.0.9:80"::equals).count() <= before + 1,
                "at most one already scheduled: " + checked + " from " + seen);
    }

    @Test
    void aCheckStillInProgressIsSkippedNotOverlapped() {
        ClusterBalancer b = new ClusterBalancer(cluster("type=http,path=/h,interval_ms=3600000"), bound -> 0);
        ClusterHealth h = health(b);
        ClusterHealth.Target t = h.targets().getFirst();
        ClusterBalancer.Member m = member(b, 0);
        m.health().checking.set(true);
        h.fire(t, m);
        assertEquals(1, t.skipped.get());
        assertEquals(0, t.attempts.get());
    }

    @Test
    void theDelayIsTheIntervalAndUpToATenthMore() {
        Set<Long> seen = new HashSet<>();
        for (int i = 0; i < 200; i++) {
            long d = ClusterHealth.nextDelay(Duration.ofMillis(1000));
            assertTrue(d >= TimeUnit.MILLISECONDS.toNanos(1000) && d <= TimeUnit.MILLISECONDS.toNanos(1100), d + "");
            seen.add(d);
        }
        assertTrue(seen.size() > 1, "jittered");
    }

    /** A check's failure (what a server answered may be in it) is one line of the admin's text. */
    @Test
    void theAdminWritesAFailureOnOneLine() {
        assertEquals("status 503\\nweb::1.2.3.4:80::health_flags::healthy \\\\ \\t\\r\\u0001\\u2028",
                AdminServer.oneLine("status 503\nweb::1.2.3.4:80::health_flags::healthy \\ \t\r\u0001\u2028"));
        assertEquals("plain", AdminServer.oneLine("plain"));
    }

    @Test
    void noCheckCountsAfterClose() {
        ClusterBalancer b = new ClusterBalancer(cluster("type=http,path=/h"), bound -> 0);
        ClusterHealth h = health(b);
        List<String> checked = new CopyOnWriteArrayList<>();
        probe = (cluster, member, check, deadline) -> {
            checked.add(member.key());
            return null;
        };
        h.close();
        assertFalse(h.check(h.targets().getFirst(), member(b, 0)));
        h.fire(h.targets().getFirst(), member(b, 0));
        h.start();
        assertTrue(member(b, 0).health().pending);
        assertEquals(List.of(), checked, "no check made after close");
        assertEquals(0, h.targets().getFirst().attempts.get());
    }

    /**
     * Another name answers a member's address: its health stays with the address, and the check
     * scheduled for it goes to the member as it is now, under that name.
     */
    @Test
    void aCheckGoesToTheMemberAsItIsNow() {
        ClusterBalancer b = new ClusterBalancer(UpstreamCluster.parse("web=http://a.test:80,b.test:80"
                + " discovery:strict_dns health_check:type=http,path=/h,interval_ms=3600000"), bound -> 0);
        ReverseProxyMode address = new ReverseProxyMode("http", "10.0.0.9", 80);
        b.replace(List.of(new ClusterBalancer.Member(address, "a.test", 1, new AtomicInteger())));
        ClusterBalancer.Member before = b.members().getFirst();
        b.replace(List.of(new ClusterBalancer.Member(address, "b.test", 1, new AtomicInteger())));
        assertSame(before.health(), b.members().getFirst().health(), "the address keeps its health");
        List<String> named = new CopyOnWriteArrayList<>();
        probe = (cluster, member, check, deadline) -> {
            named.add(member.name());
            return null;
        };
        ClusterHealth h = health(b);
        assertTrue(h.check(h.targets().getFirst(), before));
        assertEquals(List.of("b.test"), named);
        // A member gone: no check.
        b.replace(List.of(new ClusterBalancer.Member(new ReverseProxyMode("http", "10.0.0.8", 80), "b.test", 1,
                new AtomicInteger())));
        assertFalse(h.check(h.targets().getFirst(), before));
        assertEquals(List.of("b.test"), named);
        assertEquals(1, h.targets().getFirst().attempts.get());
    }

    /** A check that waits for room when the checks are closed is interrupted, and makes none. */
    @Test
    void aFirstCheckWaitingForRoomEndsAtClose() throws Exception {
        ClusterBalancer b = new ClusterBalancer(cluster("type=http,path=/h,interval_ms=3600000"), bound -> 0);
        ClusterHealth h = health(b);
        List<String> checked = new CopyOnWriteArrayList<>();
        probe = (cluster, member, check, deadline) -> {
            checked.add(member.key());
            return null;
        };
        h.room.acquire(ClusterHealth.MAX_CHECKS);
        Thread starting = Thread.ofVirtual().start(h::start);
        TestSupport.eventually("the first checks wait for room", () -> h.running.size() == 3);
        h.close();
        TestSupport.eventually("they end", () -> h.running.isEmpty());
        starting.join();
        assertEquals(List.of(), checked);
    }

    private static ClusterBalancer dnsCluster(String check) {
        return new ClusterBalancer(UpstreamCluster.parse("web=http://web.test:80 discovery:strict_dns"
                + " health_check:" + check), bound -> 0);
    }

    private static ClusterBalancer.Member at(String address) {
        return new ClusterBalancer.Member(new ReverseProxyMode("http", address, 80), "web.test", 1, new AtomicInteger());
    }

    /**
     * A member that leaves has its check in progress interrupted, which counts for nothing, and its
     * next one cancelled: its checks end with it, not at their timeout or the next interval.
     */
    @Test
    void aMemberThatLeavesHasItsCheckInProgressInterruptedAndItsNextCancelled() throws Exception {
        ClusterBalancer b = dnsCluster("type=http,path=/h,interval_ms=3600000,timeout_ms=3600000");
        CountDownLatch checking = new CountDownLatch(1);
        CountDownLatch never = new CountDownLatch(1);
        AtomicInteger interrupted = new AtomicInteger();
        probe = (cluster, member, check, deadline) -> {
            if (!member.key().equals("10.0.0.9:80")) return null;
            checking.countDown();
            try {
                never.await();
            } catch (InterruptedException e) {
                interrupted.incrementAndGet();
                throw new java.io.InterruptedIOException("interrupted");
            }
            return null;
        };
        ClusterHealth h = health(b);
        h.start();
        b.replace(List.of(at("10.0.0.9"), at("10.0.0.8")));
        ClusterBalancer.Health leaving = b.members().getFirst().health();
        h.joined(b);
        assertTrue(checking.await(30, TimeUnit.SECONDS), "its first check in progress");
        ClusterBalancer.Health staying = b.members().get(1).health();
        // (The other's first check done, its timeout cancelled: its next check, and this one's timeout.)
        TestSupport.eventually("the other's first check done, its next scheduled",
                () -> !staying.checking.get() && !staying.pending && h.scheduled() == 2);
        b.replace(List.of(at("10.0.0.8")));
        h.joined(b);
        TestSupport.eventually("the check of the member that left interrupted", () -> interrupted.get() == 1);
        TestSupport.eventually("its thread done", () -> h.running.isEmpty() && !leaving.checking.get());
        assertEquals(1, h.scheduled(), "only the member there is has a next check (and the timeout is cancelled)");
        ClusterHealth.Target t = h.targets().getFirst();
        assertEquals(0, t.failures.get(), "the interrupted check counts for nothing");
        assertTrue(leaving.pending, "nor changes the health of the member that left");
        assertEquals(Set.of(b.members().getFirst().health()), t.known);
    }

    /**
     * The first round waits for the members there are as it goes: a member a lookup puts in place of
     * one whose first check is in progress is waited for, not the one that left.
     */
    @Test
    void theFirstRoundWaitsForAMemberThatTakesTheTurnOfOneThatLeft() throws Exception {
        ClusterBalancer b = dnsCluster("type=http,path=/h,interval_ms=3600000,timeout_ms=3600000");
        b.replace(List.of(at("10.0.0.9")));
        CountDownLatch nineChecking = new CountDownLatch(1);
        CountDownLatch eightChecking = new CountDownLatch(1);
        CountDownLatch eightAnswers = new CountDownLatch(1);
        probe = (cluster, member, check, deadline) -> {
            try {
                if (member.key().equals("10.0.0.9:80")) {
                    nineChecking.countDown();
                    new CountDownLatch(1).await();
                } else {
                    eightChecking.countDown();
                    eightAnswers.await();
                }
            } catch (InterruptedException e) {
                throw new java.io.InterruptedIOException("interrupted");
            }
            return null;
        };
        ClusterHealth h = health(b);
        h.firstRoundWait = Duration.ofDays(1);
        java.util.concurrent.atomic.AtomicBoolean pendingAtReturn = new java.util.concurrent.atomic.AtomicBoolean(true);
        Thread starting = Thread.ofVirtual().start(() -> {
            h.start();
            pendingAtReturn.set(b.members().getFirst().health().pending);
        });
        assertTrue(nineChecking.await(30, TimeUnit.SECONDS));
        b.replace(List.of(at("10.0.0.8")));
        h.joined(b);
        assertTrue(eightChecking.await(30, TimeUnit.SECONDS));
        TestSupport.eventually("the check of the member that left ended", () -> h.running.size() == 1);
        assertTrue(starting.isAlive(), "the first round waits for the member there is");
        eightAnswers.countDown();
        assertTrue(starting.join(Duration.ofSeconds(30)));
        assertFalse(pendingAtReturn.get(), "checked before the first round ended");
    }

    /**
     * A member that leaves is waited for no more, even when its check does not stop for the
     * interrupt: the first round ends once the member in its place is checked.
     */
    @Test
    void theFirstRoundWaitsNoMoreForAMemberThatLeftWhoseCheckGoesOn() throws Exception {
        ClusterBalancer b = dnsCluster("type=http,path=/h,interval_ms=3600000,timeout_ms=3600000");
        b.replace(List.of(at("10.0.0.9")));
        CountDownLatch nineChecking = new CountDownLatch(1);
        CountDownLatch nineAnswers = new CountDownLatch(1);
        probe = (cluster, member, check, deadline) -> {
            if (member.key().equals("10.0.0.9:80")) {
                nineChecking.countDown();
                // (A check that goes on through the interrupt.)
                boolean interrupted = false;
                while (true) {
                    try {
                        nineAnswers.await();
                        break;
                    } catch (InterruptedException e) {
                        interrupted = true;
                    }
                }
                if (interrupted) Thread.currentThread().interrupt();
            }
            return null;
        };
        ClusterHealth h = health(b);
        h.firstRoundWait = Duration.ofDays(1);
        Thread starting = Thread.ofVirtual().start(h::start);
        assertTrue(nineChecking.await(30, TimeUnit.SECONDS));
        b.replace(List.of(at("10.0.0.8")));
        h.joined(b);
        try {
            assertTrue(starting.join(Duration.ofSeconds(30)),
                    "the first round ended with the member that left still checked");
        } finally {
            nineAnswers.countDown();
        }
    }

    /** Interrupted while it waits for the first round, the start fails, so that the proxy stops instead of serving. */
    @Test
    void anInterruptedFirstRoundFailsTheStart() throws Exception {
        ClusterBalancer b = dnsCluster("type=http,path=/h,interval_ms=3600000,timeout_ms=3600000");
        b.replace(List.of(at("10.0.0.9")));
        CountDownLatch checking = new CountDownLatch(1);
        probe = (cluster, member, check, deadline) -> {
            checking.countDown();
            try {
                new CountDownLatch(1).await();
            } catch (InterruptedException e) {
                throw new java.io.InterruptedIOException("interrupted");
            }
            return null;
        };
        ClusterHealth h = health(b);
        h.firstRoundWait = Duration.ofDays(1);
        java.util.concurrent.atomic.AtomicReference<Object> outcome = new java.util.concurrent.atomic.AtomicReference<>();
        Thread starting = Thread.ofVirtual().start(() -> {
            try {
                h.start();
                outcome.set("returned");
            } catch (IllegalStateException e) {
                outcome.set(Thread.currentThread().isInterrupted() ? "failed, still interrupted" : "failed");
            }
        });
        assertTrue(checking.await(30, TimeUnit.SECONDS));
        TestSupport.eventually("waiting for the first round", () -> starting.getState() == Thread.State.WAITING
                || starting.getState() == Thread.State.TIMED_WAITING);
        starting.interrupt();
        assertTrue(starting.join(Duration.ofSeconds(30)));
        assertEquals("failed, still interrupted", outcome.get());
    }

    /**
     * A cluster gone through before another can change before the round ends: its new member is
     * waited for too, not missed because the round had gone past it.
     */
    @Test
    void theFirstRoundSeesAChangeInAClusterItHadGonePast() throws Exception {
        ClusterBalancer a = dnsCluster("type=http,path=/h,interval_ms=3600000,timeout_ms=3600000");
        a.replace(List.of(at("10.0.1.1")));
        ClusterBalancer b = dnsCluster("type=http,path=/h,interval_ms=3600000,timeout_ms=3600000");
        b.replace(List.of(at("10.0.2.1")));
        CountDownLatch newChecking = new CountDownLatch(1);
        CountDownLatch newAnswers = new CountDownLatch(1);
        probe = (cluster, member, check, deadline) -> {
            if (member.key().equals("10.0.1.2:80")) {
                newChecking.countDown();
                try {
                    newAnswers.await();
                } catch (InterruptedException e) {
                    throw new java.io.InterruptedIOException("interrupted");
                }
            }
            return null;
        };
        ClusterHealth h = health(a, b);
        h.firstRoundWait = Duration.ofDays(1);
        java.util.concurrent.atomic.AtomicBoolean changed = new java.util.concurrent.atomic.AtomicBoolean();
        // (Once the round has gone through the second cluster with none pending: the first changes.)
        h.goneThrough = i -> {
            if (i == 1 && changed.compareAndSet(false, true)) {
                a.replace(List.of(at("10.0.1.2")));
                h.joined(a);
            }
        };
        java.util.concurrent.atomic.AtomicBoolean pendingAtReturn = new java.util.concurrent.atomic.AtomicBoolean(true);
        Thread starting = Thread.ofVirtual().start(() -> {
            h.start();
            pendingAtReturn.set(a.members().getFirst().health().pending);
        });
        assertTrue(newChecking.await(30, TimeUnit.SECONDS));
        TestSupport.eventually("the first round waiting for the new member",
                () -> starting.getState() == Thread.State.WAITING || starting.getState() == Thread.State.TIMED_WAITING);
        newAnswers.countDown();
        assertTrue(starting.join(Duration.ofSeconds(30)));
        assertFalse(pendingAtReturn.get(), "checked before the first round ended");
    }

    /**
     * Members that change each time the first round goes through them do not keep it going: once out
     * of time, it ends as when a check takes too long.
     */
    @Test
    void membersThatKeepChangingEndTheFirstRoundOnceItIsOutOfTime() throws Exception {
        ClusterBalancer a = dnsCluster("type=http,path=/h,interval_ms=3600000,timeout_ms=3600000");
        a.replace(List.of(at("10.0.3.1")));
        // (Its first check counted as ended: the round goes through the members, not waits for it.)
        a.members().getFirst().health().firstDone.countDown();
        ClusterHealth h = health(a);
        h.firstRoundWait = Duration.ZERO;
        java.util.concurrent.atomic.AtomicInteger changes = new java.util.concurrent.atomic.AtomicInteger();
        // (Each time it is gone through, another member, its first check already ended: never pending, always changed.)
        h.goneThrough = i -> {
            a.replace(List.of(at("10.0.4." + (changes.incrementAndGet() % 250 + 1))));
            a.members().getFirst().health().firstDone.countDown();
        };
        Thread starting = Thread.ofVirtual().start(h::start);
        assertTrue(starting.join(Duration.ofSeconds(30)), "the first round ended after " + changes.get() + " changes");
    }

    /** A member that leaves between its checks has its next one cancelled, not left to come due. */
    @Test
    void aMemberThatLeavesBetweenChecksHasItsNextCancelled() {
        ClusterBalancer b = dnsCluster("type=http,path=/h,interval_ms=3600000");
        ClusterHealth h = health(b);
        h.start();
        b.replace(List.of(at("10.0.0.9"), at("10.0.0.8")));
        h.joined(b);
        // (Both checks done, their timeouts cancelled: what is scheduled is their next checks.)
        TestSupport.eventually("both checked, their next checks scheduled", () -> b.members().stream()
                .allMatch(m -> !m.health().checking.get() && !m.health().pending) && h.scheduled() == 2);
        b.replace(List.of(at("10.0.0.8")));
        h.joined(b);
        assertEquals(1, h.scheduled(), "only the member there is has a next check");
    }

    /**
     * Runs {@code act} on a thread of its own as the next check of a member is in the timer and nobody knows of it yet: until it is
     * over, or waits for that. Both are over on return.
     */
    private static void asANextCheckIsPlanned(Runnable plans, Runnable act) throws Exception {
        Thread acts = Thread.ofPlatform().unstarted(act);
        java.util.concurrent.atomic.AtomicBoolean once = new java.util.concurrent.atomic.AtomicBoolean();
        CountDownLatch planned = new CountDownLatch(1);
        ClusterHealth.planned = () -> {
            if (!once.compareAndSet(false, true)) return;
            acts.start();
            TestSupport.eventually("it is over, or waits", () -> acts.getState() == Thread.State.TERMINATED
                    || java.util.Arrays.stream(acts.getStackTrace()).anyMatch(f -> f.getClassName().endsWith("ReentrantLock")));
            planned.countDown();
        };
        try {
            plans.run();
            assertTrue(planned.await(30, TimeUnit.SECONDS), "no check was planned");
            assertTrue(acts.join(Duration.ofSeconds(30)), "it still waits");
        } finally {
            ClusterHealth.planned = null;
        }
    }

    /** A member that leaves as its next check is planned: once that is said, there is none. */
    @Test
    void aMemberThatLeavesAsItsNextCheckIsPlannedHasNone() throws Exception {
        ClusterBalancer b = dnsCluster("type=http,path=/h,interval_ms=3600000");
        ClusterHealth h = health(b);
        h.start();
        b.replace(List.of(at("10.0.0.9")));
        AtomicInteger left = new AtomicInteger(-1);
        asANextCheckIsPlanned(() -> h.joined(b), () -> {
            b.replace(List.of());
            h.joined(b);
            left.set(h.scheduled());
        });
        assertEquals(0, left.get(), "planned still as the member has left");
        TestSupport.eventually("its thread done", () -> h.running.isEmpty());
        assertEquals(0, h.scheduled());
    }

    /** A reload that takes a member over as its next check is planned: that one goes, and the member has one, now and after more. */
    @Test
    void aMemberTakenOverAsItsNextCheckIsPlannedHasOne() throws Exception {
        ClusterBalancer[] b = new ClusterBalancer[4];
        for (int i = 0; i < b.length; i++) {
            // (Another cluster each time, with the same member.)
            b[i] = new ClusterBalancer(UpstreamCluster.parse("web=http://10.0.0.1:80 connect_timeout_ms:" + (100 + i)
                    + " health_check:type=http,path=/h,interval_ms=3600000"), bound -> 0, i == 0 ? null : b[i - 1]);
        }
        ClusterHealth h = health(b[0]);
        asANextCheckIsPlanned(h::start, () -> h.use(h.prepare(List.of(b[1]))));
        TestSupport.eventually("its thread done", () -> h.running.isEmpty());
        assertEquals(1, h.scheduled());
        for (int i = 2; i < b.length; i++) {
            h.use(h.prepare(List.of(b[i])));
            assertEquals(1, h.scheduled(), "after reload " + i);
        }
        // It is the one there is that is checked by the last cluster, and goes with it.
        h.use(h.prepare(List.of()));
        assertEquals(0, h.scheduled());
    }

    /** Waits for the first check of {@code b}'s only member to be all over: the next one is planned last. */
    private static void firstCheckDone(ClusterBalancer b) {
        TestSupport.eventually("its first check done, and the next planned", () -> member(b, 0).health().next != null);
    }

    /**
     * A pass that the cluster before gives as the next one takes over is before that, or is none: it ends no ejection later, which
     * both share.
     */
    @Test
    void aVerdictAndATakeoverAreOneAfterTheOther() throws Exception {
        ClusterBalancer before = new ClusterBalancer(UpstreamCluster.parse(
                "web=http://10.0.0.1:80 health_check:type=http,path=/h,interval_ms=3600000"), bound -> 0);
        ClusterBalancer after = new ClusterBalancer(sameButTimeout(before.cluster(), 100), bound -> 0, before);
        List<String> events = new CopyOnWriteArrayList<>();
        java.util.concurrent.atomic.AtomicReference<Thread> takes = new java.util.concurrent.atomic.AtomicReference<>();
        java.util.concurrent.atomic.AtomicReference<ClusterHealth> of = new java.util.concurrent.atomic.AtomicReference<>();
        ClusterHealth h = ClusterHealth.of(List.of(before), (c, m, k, d) -> probe.check(c, m, k, d), key -> {
            if (takes.get() == null) return;
            takes.get().start();
            TestSupport.eventually("it is over, or waits", () -> takes.get().getState() == Thread.State.TERMINATED
                    || java.util.Arrays.stream(takes.get().getStackTrace()).anyMatch(f -> f.getClassName().endsWith("ReentrantLock")));
            events.add("unejected");
        });
        opened.add(h);
        of.set(h);
        h.start();
        firstCheckDone(before);
        ClusterHealth.Prepared prepared = h.prepare(List.of(after));
        takes.set(Thread.ofPlatform().unstarted(() -> {
            of.get().use(prepared);
            events.add("taken over");
        }));
        h.check(h.targets().getFirst(), member(before, 0));
        assertTrue(takes.get().join(Duration.ofSeconds(30)));
        assertEquals(List.of("unejected", "taken over"), events);
    }

    /** A member without a verdict yet waits for room to be checked by the next cluster, as by the one before, and not for the next interval. */
    @Test
    void aMemberTakenOverBeforeItsFirstVerdictIsCheckedAsSoonAsThereIsRoom() throws Exception {
        ClusterBalancer before = new ClusterBalancer(UpstreamCluster.parse(
                "web=http://10.0.0.1:80 health_check:type=http,path=/h,interval_ms=3600000"), bound -> 0);
        ClusterHealth h = health(before);
        h.firstRoundWait = Duration.ofMillis(1);
        h.room.acquire(ClusterHealth.MAX_CHECKS);
        h.start();
        ClusterBalancer.Health old = member(before, 0).health();
        assertTrue(old.pending);
        ClusterBalancer after = new ClusterBalancer(sameButTimeout(before.cluster(), 100), bound -> 0, before);
        h.use(h.prepare(List.of(after)));
        TestSupport.eventually("the first check before is over", () -> old.thread == null && !old.checking.get());
        ClusterHealth.Target t = h.targets().getFirst();
        TestSupport.eventually("it waits, or has been passed over", () -> member(after, 0).health().thread != null || t.skipped.get() > 0);
        h.room.release(ClusterHealth.MAX_CHECKS);
        TestSupport.eventually("checked", () -> member(after, 0).health().healthy);
    }

    /** {@code c} as another cluster, which differs in nothing that its checks are about. */
    private static UpstreamCluster sameButTimeout(UpstreamCluster c, int millis) {
        return UpstreamCluster.parse(c.toString().replaceAll(" connect_timeout_ms:\\d+", "") + " connect_timeout_ms:" + millis);
    }

    /**
     * A reload takes a cluster over, and as it is made ready a lookup for the one before still finds a member gone: the new cluster
     * has the member, and has it checked from then on.
     */
    @Test
    void aMemberThatLeftTheClusterBeforeIsCheckedByTheNext() {
        ClusterBalancer before = dnsCluster("type=http,path=/h,interval_ms=100,timeout_ms=100,unhealthy_threshold=1");
        AtomicInteger checks = new AtomicInteger();
        ClusterHealth h = health(before);
        h.start();
        before.replace(List.of(at("10.0.0.9")));
        h.joined(before);
        firstCheckDone(before);
        assertTrue(member(before, 0).health().healthy);
        ClusterBalancer after = new ClusterBalancer(sameButTimeout(before.cluster(), 100), bound -> 0, before);
        after.replace(List.of(at("10.0.0.9")));
        ClusterHealth.Prepared prepared = h.prepare(List.of(after));
        before.replace(List.of());
        h.joined(before);
        h.use(prepared);
        probe = (cluster, member, check, deadline) -> {
            if (cluster == after) checks.incrementAndGet();
            return "status 503";
        };
        TestSupport.eventually("checked again and again", () -> checks.get() > 4);
        TestSupport.eventually("found unhealthy", () -> !member(after, 0).health().healthy);
        // (With one in progress there is its timeout besides.)
        TestSupport.eventually("one next check", () -> h.scheduled() == 1);
    }

    /** A check that began for the cluster before says nothing of the next one's member: it may have asked as another. */
    @Test
    void aCheckOfTheClusterBeforeSaysNothingOfTheNext() throws Exception {
        ClusterBalancer before = new ClusterBalancer(UpstreamCluster.parse(
                "web=http://10.0.0.1:80 health_check:type=http,path=/h,interval_ms=3600000,unhealthy_threshold=1"), bound -> 0);
        CountDownLatch asked = new CountDownLatch(1);
        CountDownLatch answer = new CountDownLatch(1);
        ClusterHealth h = health(before);
        h.start();
        firstCheckDone(before);
        ClusterBalancer.Health old = member(before, 0).health();
        assertTrue(old.healthy);
        probe = (cluster, member, check, deadline) -> {
            asked.countDown();
            for (boolean over = false; !over; ) {
                try {
                    answer.await();
                    over = true;
                } catch (InterruptedException e) {
                    // (One that does not end for being told to.)
                }
            }
            return "status 503";
        };
        ClusterHealth.Target t = h.targets().getFirst();
        // (The one that is planned is due now.)
        old.next.cancel(false);
        h.fire(t, member(before, 0));
        assertTrue(asked.await(30, TimeUnit.SECONDS));
        ClusterBalancer after = new ClusterBalancer(sameButTimeout(before.cluster(), 100), bound -> 0, before);
        h.use(h.prepare(List.of(after)));
        answer.countDown();
        // (This is said after the verdict.)
        TestSupport.eventually("the check before done", () -> !old.checking.get());
        assertTrue(member(after, 0).health().healthy, "what the check before found");
        assertEquals(1, h.scheduled());
    }

    /** Failures in a row are counted on by the next cluster: a server that is down is found so, however often there is a reload. */
    @Test
    void theNextClusterCountsOn() {
        ClusterBalancer b = new ClusterBalancer(UpstreamCluster.parse(
                "web=http://10.0.0.1:80 health_check:type=http,path=/h,interval_ms=3600000,unhealthy_threshold=3"), bound -> 0);
        ClusterHealth h = health(b);
        h.start();
        firstCheckDone(b);
        probe = (cluster, member, check, deadline) -> "status 503";
        ClusterBalancer now = b;
        for (int i = 0; i < 3; i++) {
            assertTrue(member(now, 0).health().healthy, "after " + i);
            h.check(h.targets().getFirst(), member(now, 0));
            now = new ClusterBalancer(sameButTimeout(b.cluster(), 100 + i), bound -> 0, now);
            h.use(h.prepare(List.of(now)));
        }
        assertFalse(member(now, 0).health().healthy);
    }

    /** A verdict on an address that another name has by now is none on that one, which is asked for itself. */
    @Test
    void aMemberThatIsAnotherNamesMeanwhileIsAskedAgain() throws Exception {
        ClusterBalancer b = dnsCluster("type=http,path=/h,interval_ms=3600000");
        List<String> asked = new CopyOnWriteArrayList<>();
        ClusterHealth h = health(b);
        h.start();
        ClusterBalancer.Member one = at("10.0.0.9");
        probe = (cluster, member, check, deadline) -> {
            asked.add(member.name());
            if (asked.size() > 1) return "status 503";
            b.replace(List.of(new ClusterBalancer.Member(one.mode(), "two.test", 1, new AtomicInteger())));
            return null;
        };
        b.replace(List.of(new ClusterBalancer.Member(one.mode(), "one.test", 1, new AtomicInteger())));
        h.joined(b);
        firstCheckDone(b);
        assertEquals(List.of("one.test", "two.test"), asked);
        assertFalse(member(b, 0).health().healthy, "one.test was, and two.test is not");
        assertEquals("status 503", member(b, 0).health().lastFailure);
    }

    /** A first check waiting for room when its member leaves waits no more, and makes none. */
    @Test
    void aFirstCheckWaitingForRoomEndsWhenItsMemberLeaves() throws Exception {
        ClusterBalancer b = dnsCluster("type=http,path=/h,interval_ms=3600000");
        List<String> checked = new CopyOnWriteArrayList<>();
        probe = (cluster, member, check, deadline) -> {
            checked.add(member.key());
            return null;
        };
        ClusterHealth h = health(b);
        h.start();
        h.room.acquire(ClusterHealth.MAX_CHECKS);
        b.replace(List.of(at("10.0.0.9")));
        h.joined(b);
        TestSupport.eventually("its first check waits for room", () -> h.running.size() == 1);
        b.replace(List.of());
        h.joined(b);
        TestSupport.eventually("it ends", () -> h.running.isEmpty());
        h.room.release(ClusterHealth.MAX_CHECKS);
        assertEquals(List.of(), checked);
        assertEquals(0, h.scheduled(), "nor is another scheduled");
    }

    /**
     * A check that passes as its member leaves, and another member comes to have its address,
     * ends the ejection of neither: the new one is not the member it checked.
     */
    @Test
    void aPassOfAMemberThatLeftEndsNoEjection() {
        ClusterBalancer b = dnsCluster("type=http,path=/h,interval_ms=3600000");
        b.replace(List.of(at("10.0.0.9")));
        ClusterBalancer.Member checked = b.members().getFirst();
        probe = (cluster, member, check, deadline) -> {
            // (As the check goes on, the member leaves, and the address comes back as a new member.)
            b.replace(List.of());
            b.replace(List.of(at("10.0.0.9")));
            return null;
        };
        ClusterHealth h = health(b);
        h.check(h.targets().getFirst(), checked);
        assertEquals(List.of(), unejected);
        assertTrue(b.members().getFirst().health().pending, "the new member is not checked yet");
        org.junit.jupiter.api.Assertions.assertNotSame(checked.health(), b.members().getFirst().health());
        // (The member there is: its pass ends its ejection.)
        probe = (cluster, member, check, deadline) -> null;
        h.check(h.targets().getFirst(), b.members().getFirst());
        assertEquals(List.of("10.0.0.9:80"), unejected);
    }

    /** An answer that passes but comes after the timeout is a failure: a check passes within it. */
    @Test
    void aPassAfterTheTimeoutIsAFailure() {
        ClusterBalancer b = new ClusterBalancer(cluster("type=http,path=/h,timeout_ms=1,interval_ms=100"),
                bound -> 0);
        probe = (cluster, member, check, deadline) -> {
            while (System.nanoTime() - deadline < 0) Thread.onSpinWait();
            return null;
        };
        ClusterHealth h = health(b);
        ClusterHealth.Target t = h.targets().getFirst();
        assertFalse(h.check(t, member(b, 0)));
        assertEquals("no answer within 1 ms", member(b, 0).health().lastFailure);
        assertEquals(1, t.networkFailures.get());
        assertEquals(0, t.successes.get());
        assertEquals(List.of(), unejected);
    }

    /**
     * A first check whose thread cannot start leaves no check in progress: the member's next one is
     * scheduled, and the first round does not wait for it.
     */
    @Test
    void aFirstCheckWhoseThreadCannotStartLeavesNoneInProgress() {
        ClusterBalancer b = new ClusterBalancer(cluster("type=http,path=/h,interval_ms=3600000"), bound -> 0);
        ClusterHealth h = health(b);
        h.threads = task -> {
            throw new IllegalStateException("no thread (test)");
        };
        h.start();
        for (ClusterBalancer.Member m : b.members()) {
            assertFalse(m.health().checking.get(), m.key());
            assertTrue(m.health().pending, m.key());
        }
        assertEquals(3, h.scheduled(), "each member's next check");
        assertEquals(ClusterHealth.MAX_CHECKS, h.room.availablePermits());
        // (A thread again: the next check is made.)
        h.threads = Thread.ofVirtual().factory();
        ClusterHealth.Target t = h.targets().getFirst();
        h.fire(t, member(b, 0));
        TestSupport.eventually("checked", () -> member(b, 0).health().healthy);
    }
}

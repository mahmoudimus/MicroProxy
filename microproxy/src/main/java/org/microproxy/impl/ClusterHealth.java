package org.microproxy.impl;

import java.io.IOException;
import java.io.InterruptedIOException;
import java.lang.System.Logger.Level;
import java.net.SocketTimeoutException;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.ScheduledThreadPoolExecutor;
import java.util.concurrent.Semaphore;
import java.util.concurrent.ThreadLocalRandom;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;
import org.microproxy.UpstreamCluster;
import org.microproxy.stats.StatsRegistry;
import org.microproxy.stats.TagExtractor;

/**
 * The active health checks of the clusters that have one ({@link UpstreamCluster.HealthCheck}):
 * each member is checked every interval, on a connection of its own, and its health ({@link
 * ClusterBalancer.Health}) is what the balancer picks by.
 *
 * <p>A member is unhealthy until its first check passes; after that, {@code unhealthy_threshold}
 * failures in a row make it unhealthy and {@code healthy_threshold} passes in a row healthy again.
 * A check that passes ends the member's outlier ejection, unless the check says not to.
 *
 * <p>One timer thread (a daemon) schedules the checks; each runs on a virtual thread of its own,
 * at most {@link #MAX_CHECKS} at once and one per member: a check that finds no room is skipped
 * (and counted). A check that outlives its timeout is interrupted, which ends a socket's blocking
 * I/O on a virtual thread; its sockets' own timeouts end it otherwise.
 *
 * <p>Thread-safe.
 */
final class ClusterHealth implements AutoCloseable {

    private static final System.Logger LOG = System.getLogger(ClusterHealth.class.getName());

    /** How long the proxy waits for the first checks before it accepts connections. */
    static final Duration FIRST_ROUND_WAIT = Duration.ofSeconds(5);

    /** The most checks in progress at once. */
    static final int MAX_CHECKS = 64;

    /** One check of one member. */
    @FunctionalInterface
    interface Probe {
        /**
         * Checks {@code member} of {@code cluster} once.
         *
         * @param deadline when the check must be done, on {@link System#nanoTime}'s clock
         * @return null if it passed, else why it failed: a status not expected, an answer that did
         *     not hold what was expected
         * @throws IOException if the member could not be reached, or did not answer in time
         */
        String check(ClusterBalancer cluster, ClusterBalancer.Member member, UpstreamCluster.HealthCheck check,
                long deadline) throws IOException;
    }

    /** Ends the outlier ejection of the server {@code hostAndPort}, if it is ejected. */
    @FunctionalInterface
    interface Uneject {
        void uneject(String hostAndPort);
    }

    /** A cluster's checks, and their counts. */
    static final class Target {
        final ClusterBalancer balancer;
        final UpstreamCluster.HealthCheck check;
        final AtomicLong attempts;
        final AtomicLong successes;
        final AtomicLong failures;
        final AtomicLong networkFailures;
        final AtomicLong skipped;
        /** Its cluster is gone, or another by now: nothing more is checked for this. */
        volatile boolean over;
        /** The healths whose checks were started, until their member leaves ({@link #joined}). */
        final Set<ClusterBalancer.Health> known = ConcurrentHashMap.newKeySet();

        Target(ClusterBalancer balancer) {
            this(balancer, null);
        }

        /** @param before the checks of the cluster of that name as it was, or null: their counts go on */
        Target(ClusterBalancer balancer, Target before) {
            this.balancer = balancer;
            this.check = balancer.cluster().healthCheck();
            this.attempts = before != null ? before.attempts : new AtomicLong();
            this.successes = before != null ? before.successes : new AtomicLong();
            this.failures = before != null ? before.failures : new AtomicLong();
            this.networkFailures = before != null ? before.networkFailures : new AtomicLong();
            this.skipped = before != null ? before.skipped : new AtomicLong();
        }
    }

    /** Changes with the routes ({@link #use}). */
    private volatile List<Target> targets;
    private final Probe probe;
    private final Uneject uneject;
    private final ScheduledThreadPoolExecutor timer;
    /** Room for the checks in progress; package-private for tests. */
    final Semaphore room = new Semaphore(MAX_CHECKS);
    /** The checks in progress (or waiting for room), interrupted when the proxy stops; package-private for tests. */
    final Set<Thread> running = ConcurrentHashMap.newKeySet();
    private volatile boolean started;
    private volatile boolean closed;
    /** How long {@link #start} waits for the first checks; package-private for tests. */
    volatile Duration firstRoundWait = FIRST_ROUND_WAIT;
    /** Called with a target's index once the first round has gone through its members; for tests. */
    volatile java.util.function.IntConsumer goneThrough;

    /** Makes the checks' threads, started at once; package-private for tests. */
    volatile java.util.concurrent.ThreadFactory threads = Thread.ofVirtual().factory();

    private ClusterHealth(List<Target> targets, Probe probe, Uneject uneject) {
        this.targets = targets;
        this.probe = probe;
        this.uneject = uneject;
        this.timer = new ScheduledThreadPoolExecutor(1, r -> {
            Thread t = new Thread(r, "cluster-health-checks");
            t.setDaemon(true);
            return t;
        });
        timer.setRemoveOnCancelPolicy(true);
        timer.setExecuteExistingDelayedTasksAfterShutdownPolicy(false);
    }

    /**
     * The checks of the clusters of {@code all} that have one; null when none has, and then no
     * thread is made.
     */
    static ClusterHealth of(Collection<ClusterBalancer> all, Probe probe, Uneject uneject) {
        ClusterHealth health = ofAny(all, probe, uneject);
        return health.targets.isEmpty() ? null : health;
    }

    /** As {@link #of}, also if there are no such clusters: a reload may bring some ({@link #prepare}). */
    static ClusterHealth ofAny(Collection<ClusterBalancer> all, Probe probe, Uneject uneject) {
        List<Target> targets = new ArrayList<>();
        for (ClusterBalancer b : all) {
            if (b.cluster().healthCheck() != null) targets.add(new Target(b));
        }
        return new ClusterHealth(List.copyOf(targets), probe, uneject);
    }

    /** The checks of the next routes' clusters, of which {@code made} are new. */
    record Prepared(List<Target> targets, List<Target> made) {

        /** Says of each new cluster of whose members none is healthy so, with why the first is not. */
        List<String> unhealthy() {
            List<String> all = new ArrayList<>();
            for (Target t : made) {
                List<ClusterBalancer.Member> members = t.balancer.members();
                if (members.isEmpty() || t.balancer.healthy() > 0) continue;
                ClusterBalancer.Member first = members.getFirst();
                String why = first.health().lastFailure;
                all.add("the cluster " + t.balancer.name() + ": none of its " + members.size()
                        + " members passed the first check (" + first.key() + ": "
                        + (why != null ? why : "no verdict yet") + ")");
            }
            return all;
        }
    }

    /**
     * Checks the members of the clusters among {@code next}, which are not in use yet, that are not known from before,
     * waiting for the verdicts as {@link #start} does. Changes nothing that is in use. Followed by {@link #use} or
     * {@link #abandon}.
     */
    Prepared prepare(Collection<ClusterBalancer> next) {
        List<Target> then = new ArrayList<>();
        List<Target> made = new ArrayList<>();
        for (ClusterBalancer b : next) {
            if (b.cluster().healthCheck() == null) continue;
            Target t = target(b.name());
            if (t == null || t.balancer != b) made.add(t = new Target(b, t));
            then.add(t);
        }
        Prepared prepared = new Prepared(List.copyOf(then), List.copyOf(made));
        for (Target t : made) {
            for (ClusterBalancer.Member m : t.balancer.members()) firstCheck(t, m);
        }
        try {
            awaitFirstRound(made, "the reload goes on");
        } catch (RuntimeException | Error e) {
            abandon(prepared);
            throw e;
        }
        return prepared;
    }

    /** Those routes are not taken into use: the checks made for them end. */
    void abandon(Prepared prepared) {
        for (Target t : prepared.made()) end(t);
    }

    /** Those routes are in use: their clusters are checked from now on, and those that are gone no more. */
    void use(Prepared next) {
        List<Target> gone = new ArrayList<>(targets);
        gone.removeAll(next.targets());
        targets = next.targets();
        for (Target t : next.made()) {
            // Members that stay, as healthy as they were: this one's to check now.
            for (ClusterBalancer.Member m : t.balancer.ownHealths(t.known::contains)) {
                // (One without a verdict yet as any that is new: it waits for room, and not for the next interval.)
                if (firstCheck(t, m) != null) continue;
                t.known.add(m.health());
                schedule(t, m, ThreadLocalRandom.current().nextLong(t.check.interval().toNanos()));
            }
        }
        for (Target t : gone) end(t);
        for (Target t : next.made()) joined(t.balancer); // (what a late lookup brought meanwhile)
    }

    private static void end(Target t) {
        t.over = true;
        for (ClusterBalancer.Health h : t.known) retire(t, h);
    }

    List<Target> targets() {
        return targets;
    }

    /** The checks of the cluster named {@code name}; null for none. */
    Target target(String name) {
        for (Target t : targets) {
            if (t.balancer.name().equals(name)) return t;
        }
        return null;
    }

    /**
     * Registers each cluster's {@code cluster.<name>.health_check.*} counters, its {@code
     * health_check.healthy} and {@code membership_healthy} gauges, its {@code lb_healthy_panic}
     * counter, and, for a static cluster, its {@code membership_total} gauge (a strict DNS
     * cluster's lookups register theirs).
     */
    void register(StatsRegistry registry) {
        register(registry, targets);
    }

    /** What {@link #register} registers for a cluster, after its {@code cluster.<name>.}. */
    static final List<String> METRICS = List.of("health_check.attempt", "health_check.success", "health_check.failure",
            "health_check.network_failure", "health_check.skipped", "health_check.healthy", "membership_healthy",
            "lb_healthy_panic", "membership_total");

    static void register(StatsRegistry registry, List<Target> targets) {
        for (Target t : targets) {
            String p = "cluster." + TagExtractor.sanitize(t.balancer.name()) + ".";
            registry.counter(p + "health_check.attempt", "Active health checks made of the cluster's members",
                    t.attempts::get);
            registry.counter(p + "health_check.success", "Active health checks that passed", t.successes::get);
            registry.counter(p + "health_check.failure", "Active health checks that failed, for any reason",
                    t.failures::get);
            registry.counter(p + "health_check.network_failure",
                    "Active health checks that failed for no connection or no answer in time", t.networkFailures::get);
            registry.counter(p + "health_check.skipped",
                    "Active health checks not made: the member's last was still in progress, or too many checks or name"
                            + " lookups were",
                    t.skipped::get);
            registry.gauge(p + "health_check.healthy", "The cluster's members its health checks find healthy",
                    () -> t.balancer.healthy());
            registry.gauge(p + "membership_healthy", "The cluster's healthy members", () -> t.balancer.healthy());
            registry.counter(p + "lb_healthy_panic",
                    "Members picked with too few healthy, regardless of their health", t.balancer::panics);
            if (t.balancer.cluster().discovery() == UpstreamCluster.Discovery.STATIC) {
                registry.gauge(p + "membership_total", "The cluster's members", () -> t.balancer.members().size());
            }
        }
    }

    /**
     * Checks every member once, waiting up to {@link #FIRST_ROUND_WAIT} for the verdicts, and
     * then every interval, the first of those at a random point within it so that the members'
     * checks spread out. A member whose first check has not passed by then takes no requests (but
     * see the panic threshold) until it does.
     */
    void start() {
        if (closed) return;
        started = true;
        for (Target t : targets) {
            for (ClusterBalancer.Member m : t.balancer.members()) firstCheck(t, m);
        }
        awaitFirstRound(targets, "starting");
    }

    /** Waits, up to {@link #FIRST_ROUND_WAIT}, for the first checks of {@code targets}' members; {@code then} goes on. */
    private void awaitFirstRound(List<Target> targets, String then) {
        Duration wait = firstRoundWait;
        long until = System.nanoTime() + wait.toNanos();
        try {
            // (The members as they are now, each time: one a lookup adds meanwhile is waited for too, and
            // one that left is not.)
            FirstRound round = new FirstRound(targets);
            for (CountDownLatch done; (done = round.pending(until)) != null; ) {
                if (!done.await(Math.max(0, until - System.nanoTime()), TimeUnit.NANOSECONDS)) {
                    LOG.log(Level.WARNING, "the first health checks of the clusters' members did not all end in "
                            + wait.toSeconds() + " seconds: " + then + ", and the members not yet checked"
                            + " take requests once a check passes");
                    break;
                }
            }
        } catch (InterruptedException e) {
            // (Not started with checks still pending: the proxy's start fails, and it stops.)
            Thread.currentThread().interrupt();
            throw new IllegalStateException("interrupted while the first health checks ran", e);
        }
        for (Target t : targets) {
            if (!t.balancer.members().isEmpty() && t.balancer.healthy() == 0) {
                LOG.log(Level.WARNING, "the cluster " + t.balancer.name() + " has no healthy member yet");
            }
        }
    }

    /**
     * The first round's members, read as they are now. A member's first check, once ended, stays
     * ended: each cluster's members are gone through once while they stay the same, and from the
     * start again when a lookup changes them, so that a change in a cluster already gone through is
     * seen too.
     */
    /** Never counted down: what {@link FirstRound#pending} gives once the round is out of time. */
    private static final CountDownLatch OUT_OF_TIME = new CountDownLatch(1);

    private final class FirstRound {
        private final List<List<ClusterBalancer.Member>> seen = new ArrayList<>();
        private final List<Target> targets;
        private final int[] next;

        FirstRound(List<Target> targets) {
            this.targets = targets;
            this.next = new int[targets.size()];
            for (int i = 0; i < targets.size(); i++) seen.add(null);
        }

        /**
         * {@return what counts the end of the first check of a member there is now, not yet ended; null
         * for none} Members that keep changing are gone through again only until {@code until} (a
         * {@link System#nanoTime}): then what is returned never ends, and the round is out of time.
         */
        CountDownLatch pending(long until) {
            boolean changed = true;
            boolean again = false;
            while (changed) {
                if (closed) return null;
                if (again && System.nanoTime() - until >= 0) return OUT_OF_TIME;
                again = true;
                changed = false;
                for (int i = 0; i < targets.size(); i++) {
                    List<ClusterBalancer.Member> now = targets.get(i).balancer.members();
                    if (now != seen.get(i)) {
                        seen.set(i, now);
                        next[i] = 0;
                    }
                    for (; next[i] < now.size(); next[i]++) {
                        ClusterBalancer.Health h = now.get(next[i]).health();
                        if (h != null && h.firstDone.getCount() > 0) return h.firstDone;
                    }
                    java.util.function.IntConsumer hook = goneThrough;
                    if (hook != null) hook.accept(i);
                }
                // (None pending: unless a cluster gone through before has changed since.)
                for (int i = 0; i < targets.size() && !changed; i++) {
                    changed = targets.get(i).balancer.members() != seen.get(i);
                }
            }
            return null;
        }
    }

    /**
     * {@code b}'s members changed (its names answered other addresses): the new ones are checked
     * at once, and then every interval; the checks of those that left end, the one in progress
     * interrupted (or waiting for room, which it waits for no more) and the next one cancelled.
     * Called after the change.
     */
    void joined(ClusterBalancer b) {
        if (!started || closed) return;
        for (Target t : targets) {
            if (t.balancer != b) continue;
            for (ClusterBalancer.Health h : t.known) {
                if (!b.hasHealth(h)) retire(t, h);
            }
            for (ClusterBalancer.Member m : b.members()) firstCheck(t, m);
        }
    }

    /** Ends {@code h}'s checks: its member left. */
    private static void retire(Target t, ClusterBalancer.Health h) {
        // (Retired first: a check that starts after it sees it, and one that started before is found here.)
        h.planning.lock();
        try {
            h.retired = true;
            if (h.next != null) h.next.cancel(false);
        } finally {
            h.planning.unlock();
        }
        t.known.remove(h);
        Thread thread = h.thread;
        if (thread != null) thread.interrupt();
        // (The first round waits for it no more, even while a check that does not stop for the
        // interrupt goes on.)
        h.firstDone.countDown();
    }

    /** Starts {@code task} on a check's thread of its own; false if no thread could be started. */
    private boolean startThread(Target t, Runnable task) {
        try {
            Thread thread = threads.newThread(task);
            if (thread == null) throw new IllegalStateException("no thread");
            thread.setName("cluster-health-" + t.balancer.name());
            thread.start();
            return true;
        } catch (RuntimeException | Error e) {
            LOG.log(Level.WARNING, "a health check of the cluster " + t.balancer.name() + " could not start: " + e);
            return false;
        }
    }

    /** Starts {@code m}'s first check unless it has had its checks started; null if it has, else what counts its end. */
    private CountDownLatch firstCheck(Target t, ClusterBalancer.Member m) {
        ClusterBalancer.Health h = m.health();
        if (h == null || h.retired || !h.scheduled.compareAndSet(false, true)) return null;
        t.known.add(h);
        CountDownLatch done = h.firstDone;
        h.checking.set(true);
        boolean started = startThread(t, () -> {
            Thread self = Thread.currentThread();
            // (Known before it waits for room, and closed and retired looked at after: close() and
            // retire() interrupt it.)
            running.add(self);
            h.thread = self;
            try {
                if (closed || h.retired) return;
                room.acquire();
                try {
                    check(t, m);
                } finally {
                    room.release();
                }
            } catch (InterruptedException e) {
                // stopping, or the member left
            } finally {
                h.thread = null;
                running.remove(self);
                h.checking.set(false);
                done.countDown();
                long interval = t.check.interval().toNanos();
                schedule(t, m, ThreadLocalRandom.current().nextLong(interval));
            }
        });
        if (!started) {
            // (No thread: the member is not checked now, nor waited for; its next check is at the interval.)
            h.checking.set(false);
            done.countDown();
            schedule(t, m, nextDelay(t.check.interval()));
        }
        return done;
    }

    /** Run, with {@link Tls#TEST_HOOKS}, as a member's next check is in the timer, and nobody else knows of it yet. */
    static volatile Runnable planned;

    private void schedule(Target t, ClusterBalancer.Member m, long delayNanos) {
        ClusterBalancer.Health h = m.health();
        h.planning.lock();
        try {
            if (closed || h.retired || t.over) return;
            ScheduledFuture<?> next = timer.schedule(() -> fire(t, m), delayNanos, TimeUnit.NANOSECONDS);
            Runnable hook = planned;
            if (Tls.TEST_HOOKS && hook != null) hook.run();
            h.next = next;
            // (Its cluster is gone meanwhile, which did not know of this member yet.)
            if (t.over) next.cancel(false);
        } catch (RejectedExecutionException e) {
            // stopping
        } finally {
            h.planning.unlock();
        }
    }

    /** {@return the checks scheduled and not yet due} Package-private for tests. */
    int scheduled() {
        return (int) timer.getQueue().stream().filter(f -> !((ScheduledFuture<?>) f).isCancelled()).count();
    }

    /** The interval, up to a tenth longer at random. */
    static long nextDelay(Duration interval) {
        long nanos = interval.toNanos();
        return nanos + ThreadLocalRandom.current().nextLong(nanos / 10 + 1);
    }

    /**
     * The timer's turn for {@code m}: its next check is scheduled, and this one started if there
     * is room. Package-private for tests.
     */
    void fire(Target t, ClusterBalancer.Member m) {
        ClusterBalancer.Health h = m.health();
        // (The member as it is now: another name may answer its address.)
        ClusterBalancer.Member current = t.balancer.member(h);
        if (closed || h.retired || t.over || current == null) return;
        schedule(t, m, nextDelay(t.check.interval()));
        if (!h.checking.compareAndSet(false, true)) {
            t.skipped.incrementAndGet();
            return;
        }
        if (!room.tryAcquire()) {
            h.checking.set(false);
            t.skipped.incrementAndGet();
            return;
        }
        boolean started = startThread(t, () -> {
            Thread self = Thread.currentThread();
            h.thread = self;
            try {
                // (Retired looked at once the thread is known: retire() interrupts what it finds.)
                if (!h.retired) check(t, current);
            } finally {
                h.thread = null;
                room.release();
                h.checking.set(false);
            }
        });
        if (!started) {
            room.release();
            h.checking.set(false);
            t.skipped.incrementAndGet();
        }
    }

    /**
     * Checks {@code m} once on this thread, within the check's timeout, and counts the verdict.
     * The checks' threads call it; tests call it directly.
     *
     * @return whether the check passed
     */
    boolean check(Target t, ClusterBalancer.Member m) {
        return check(t, m, 2);
    }

    /** @param again how often more it is checked if its address is another name's by the time of the verdict */
    private boolean check(Target t, ClusterBalancer.Member m, int again) {
        ClusterBalancer.Health h = m.health();
        Thread self = Thread.currentThread();
        if (self.isVirtual()) running.add(self);
        // (Closed looked at once the thread is known: close() interrupts what it finds.)
        ClusterBalancer.Member current = closed ? null : t.balancer.member(h);
        if (current == null) {
            // (Stopping, or the member is gone: no check.)
            if (self.isVirtual()) running.remove(self);
            return false;
        }
        // (The member as it is now: another name may answer its address since it was scheduled.)
        m = current;
        long timeout = t.check.timeout().toNanos();
        long deadline = System.nanoTime() + timeout;
        // (Only a check's own virtual thread is interrupted: it ends right after.)
        ScheduledFuture<?> stop = null;
        if (self.isVirtual()) {
            try {
                stop = timer.schedule(self::interrupt, timeout, TimeUnit.NANOSECONDS);
            } catch (RejectedExecutionException e) {
                // stopping
            }
        }
        String failure;
        boolean network = false;
        try {
            failure = probe.check(t.balancer, m, t.check, deadline);
        } catch (DestinationDeniedException e) {
            failure = "denied: " + e.getMessage();
        } catch (HealthLookups.NoPlace e) {
            // (Nothing was found out about the member.)
            t.skipped.incrementAndGet();
            LOG.log(Level.DEBUG, "a health check of the member " + m.key() + " of the cluster " + t.balancer.name()
                    + " was skipped: " + e.getMessage());
            return false;
        } catch (IOException e) {
            network = true;
            boolean late = e instanceof SocketTimeoutException || e instanceof InterruptedIOException
                    || System.nanoTime() - deadline >= 0;
            failure = late ? "no answer within " + t.check.timeout().toMillis() + " ms" : String.valueOf(e);
        } catch (RuntimeException e) {
            failure = String.valueOf(e);
        } finally {
            if (stop != null) stop.cancel(false);
            if (self.isVirtual()) {
                running.remove(self);
                Thread.interrupted();
            }
        }
        t.attempts.incrementAndGet();
        if (failure == null && System.nanoTime() - deadline >= 0) {
            // (An answer that came after the timeout is none: a check passes within it.)
            network = true;
            failure = "no answer within " + t.check.timeout().toMillis() + " ms";
        }
        // (Stopping, or the member left meanwhile, which may have interrupted the check: nothing counts.)
        if (closed || h.retired) return failure == null;
        // (The verdict is on the member as it was asked: by that name, which tells the server and its certificate.)
        ClusterBalancer.Member asked = m;
        String failed = failure;
        boolean late = network;
        boolean[] counts = new boolean[1];
        t.balancer.whileMember(h, now -> {
            if (!now.mode().equals(asked.mode()) || !java.util.Objects.equals(now.name(), asked.name())) return;
            counts[0] = true;
            h.planning.lock();
            try {
                // (Another cluster has it by now, with what was known: nothing counts, as above.)
                if (h.retired) return;
                if (failed == null) passed(t, asked, h);
                else failed(t, asked, h, failed, late);
            } finally {
                h.planning.unlock();
            }
        });
        return counts[0] || again == 0 ? failure == null : check(t, m, again - 1);
    }

    /** Holds the cluster's members as they are ({@link ClusterBalancer#whileMember}), and {@code h}, as {@link #failed} does. */
    private void passed(Target t, ClusterBalancer.Member m, ClusterBalancer.Health h) {
        t.successes.incrementAndGet();
        h.failures = 0;
        h.lastFailure = null;
        if (!h.healthy) {
            h.passes++;
            // (A member not checked yet needs one pass, as in Envoy.)
            if (h.pending || h.passes >= t.check.healthyThreshold()) {
                h.passes = 0;
                h.healthy = true;
                LOG.log(Level.INFO, "the member " + m.key() + " of the cluster " + t.balancer.name() + " is healthy");
            }
        }
        h.pending = false;
        if (t.check.uneject()) {
            // (The health is a member's still, and its address that member's: one that left, and another member since at its
            // address, keeps its ejection.)
            uneject.uneject(m.key());
        }
    }

    private void failed(Target t, ClusterBalancer.Member m, ClusterBalancer.Health h, String failure,
            boolean network) {
        t.failures.incrementAndGet();
        if (network) t.networkFailures.incrementAndGet();
        h.passes = 0;
        h.lastFailure = failure;
        boolean first = h.pending;
        h.pending = false;
        if (h.healthy) {
            h.failures++;
            if (h.failures >= t.check.unhealthyThreshold()) {
                h.failures = 0;
                h.healthy = false;
                LOG.log(Level.WARNING, "the member " + m.key() + " of the cluster " + t.balancer.name()
                        + " is unhealthy after " + t.check.unhealthyThreshold() + " failed health check(s), the last: "
                        + failure);
            }
        } else if (first) {
            LOG.log(Level.WARNING, "the first health check of the member " + m.key() + " of the cluster "
                    + t.balancer.name() + " failed: " + failure);
        } else {
            LOG.log(Level.DEBUG, "a health check of the member " + m.key() + " of the cluster " + t.balancer.name()
                    + " failed: " + failure);
        }
    }

    /** Stops the checks: none is started from now on, and those in progress are interrupted. */
    @Override
    public void close() {
        closed = true;
        timer.shutdownNow();
        for (Thread t : running) t.interrupt();
    }
}

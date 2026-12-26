package org.microproxy.impl;

import java.io.IOException;
import java.lang.System.Logger.Level;
import java.time.Duration;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.function.LongSupplier;

/**
 * A provider's keys as they are now: a file's, read once, or a URL's, fetched again every so often
 * and when a token names a key they do not have. A fetch that fails, or gives no usable key,
 * leaves the keys as they were, and is tried again after a second, then two, up to a minute. Keys
 * that no fetch has confirmed for too long are none.
 *
 * <p>Thread-safe. One fetch is in progress at a time, and whoever needs its outcome waits for it.
 */
final class JwksSource implements AutoCloseable {

    private static final System.Logger LOG = System.getLogger(JwksSource.class.getName());

    /** How long a fetch may take, and a request may wait for one. */
    static final Duration TIMEOUT = Duration.ofSeconds(5);
    /** How often tokens can cause a fetch: anyone can name a key that is not there. */
    static final Duration ON_DEMAND_INTERVAL = Duration.ofSeconds(10);
    private static final Duration LONGEST_RETRY = Duration.ofMinutes(1);

    /** Gets a key set. */
    @FunctionalInterface
    interface Fetch {
        byte[] get() throws IOException;
    }

    private final String provider;
    private final Fetch fetch;
    private final Duration interval;
    /** How old keys may get: the {@link #interval}, and as long as they are used beyond it. */
    private final long maxAgeNanos;
    private final ScheduledExecutorService timer;
    private final LongSupplier clock;
    private final Runnable succeeded;
    private final Runnable failed;

    /** Keys, and when they were fetched last. */
    private record Fetched(JwtKeys keys, long at) {}

    private volatile Fetched current;
    private final long createdAt;
    // The rest is guarded by this.
    private CompletableFuture<Void> inProgress;
    private Thread fetching;
    private ScheduledFuture<?> next;
    private int failures;
    private boolean saidNone;
    private long onDemandAt;
    private boolean onDemandYet;
    private boolean closed;
    /** Whether its provider is not in use yet: the next fetch is not planned before it is. */
    private boolean held;
    private Duration heldBack;

    /** Keys that stay as they are. */
    JwksSource(String provider, JwtKeys keys) {
        this(provider, null, Duration.ZERO, Duration.ZERO, null, () -> 0, () -> { }, () -> { });
        this.current = new Fetched(keys, 0);
    }

    /**
     * Keys to fetch, first by {@link #refresh}.
     *
     * @param interval how long after a fetch the next one is
     * @param maxStale how much longer keys are used when it fails
     * @param timer when that is
     * @param clock nanoseconds, as {@link System#nanoTime}
     * @param succeeded told of each fetch that gave keys
     * @param failed told of each other one
     */
    JwksSource(String provider, Fetch fetch, Duration interval, Duration maxStale, ScheduledExecutorService timer, LongSupplier clock,
            Runnable succeeded, Runnable failed) {
        this.provider = provider;
        this.fetch = fetch;
        this.interval = interval;
        this.maxAgeNanos = interval.plus(maxStale).toNanos();
        this.timer = timer;
        this.clock = clock;
        this.createdAt = clock.getAsLong();
        this.succeeded = succeeded;
        this.failed = failed;
    }

    private void next(Duration wait) {
        // (One planned by a fetch that was over as this one began, or as the provider came into use.)
        if (next != null) next.cancel(false);
        next = timer.schedule((java.util.concurrent.Callable<CompletableFuture<Void>>) this::refresh, wait.toMillis(), TimeUnit.MILLISECONDS);
    }

    /** Plans no fetch by itself until {@link #go}: whoever is not in use yet fetches only what it is told to, and as it is told. */
    synchronized void hold() {
        held = true;
    }

    /** Its provider is in use: fetches go on by themselves. */
    synchronized void go() {
        held = false;
        if (heldBack != null && !closed) next(heldBack);
        heldBack = null;
    }

    /** The keys; null while there are none, or only ones too old. */
    JwtKeys keys() {
        Fetched f = current;
        return f == null || fetch != null && clock.getAsLong() - f.at >= maxAgeNanos ? null : f.keys;
    }

    /** How long ago the keys were fetched last, or none have been. */
    long ageNanos() {
        Fetched f = current;
        return fetch == null ? 0 : clock.getAsLong() - (f == null ? createdAt : f.at);
    }

    /**
     * The keys after a fetch that a token asked for, whose key they do not have: at once the ones
     * there are, if such a fetch was made less than {@link #ON_DEMAND_INTERVAL} ago.
     */
    JwtKeys onDemand() {
        if (fetch == null) return keys();
        CompletableFuture<Void> f;
        synchronized (this) {
            long now = clock.getAsLong();
            if (inProgress == null && onDemandYet && now - onDemandAt < ON_DEMAND_INTERVAL.toNanos()) return keys();
            if (inProgress == null) {
                onDemandYet = true;
                onDemandAt = now;
            }
            f = refresh();
        }
        await(f);
        return keys();
    }

    static void await(CompletableFuture<Void> fetch) {
        try {
            fetch.get(TIMEOUT.toMillis(), TimeUnit.MILLISECONDS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        } catch (ExecutionException | TimeoutException e) {
            // (Said where it failed, or it will be.)
        }
    }

    /** Fetches the keys, unless that is in progress; done when it is, however it went. */
    synchronized CompletableFuture<Void> refresh() {
        return refresh(() -> () -> { });
    }

    /** @param by the scope that this fetch is made in, on its thread */
    synchronized CompletableFuture<Void> refresh(java.util.function.Supplier<DecisionLog.Scope> by) {
        if (fetch == null || closed) return CompletableFuture.completedFuture(null);
        if (inProgress != null) return inProgress;
        if (next != null) next.cancel(false);
        CompletableFuture<Void> f = new CompletableFuture<>();
        inProgress = f;
        fetching = Thread.ofVirtual().name("microproxy-jwks-" + provider).unstarted(() -> {
            JwtKeys fetched = null;
            String problem = null;
            try (DecisionLog.Scope scope = by.get()) {
                fetched = JwtKeys.parse(fetch.get());
            } catch (IOException | RuntimeException e) {
                problem = String.valueOf(e.getMessage() == null ? e.getClass().getSimpleName() : e.getMessage());
            }
            done(f, fetched, problem);
        });
        fetching.start();
        return f;
    }

    private void done(CompletableFuture<Void> f, JwtKeys fetched, String problem) {
        synchronized (this) {
            inProgress = null;
            if (!closed) {
                Duration wait = interval;
                if (fetched != null) {
                    // (The same ones stay the objects they are.)
                    Fetched before = current;
                    current = new Fetched(before != null && fetched.equals(before.keys) ? before.keys : fetched, clock.getAsLong());
                    if (failures > 0) LOG.log(Level.INFO, "the keys of the JWT provider " + provider + " are here again");
                    failures = 0;
                    saidNone = false;
                } else {
                    wait = Duration.ofSeconds(Math.min(1L << Math.min(failures, 6), LONGEST_RETRY.toSeconds()));
                    if (wait.compareTo(interval) > 0) wait = interval;
                    boolean none = keys() == null;
                    if (failures++ == 0 || none && !saidNone) {
                        LOG.log(Level.WARNING, "the keys of the JWT provider " + provider + " could not be fetched: "
                                + problem + (none ? current == null ? "; there are none, so its tokens are refused"
                                        : "; the ones there are have become too old, so its tokens are refused"
                                        : "; the ones there are stay in use"));
                    }
                    saidNone = none;
                }
                if (held) heldBack = wait;
                else next(wait);
                (fetched != null ? succeeded : failed).run();
            }
        }
        f.complete(null);
    }

    /** Fetches no more, and ends the fetch in progress. */
    void stop() {
        Thread t;
        synchronized (this) {
            closed = true;
            if (next != null) next.cancel(false);
            t = inProgress == null ? null : fetching;
        }
        // (Its thread is a virtual one: a socket it waits on closes.)
        if (t != null) t.interrupt();
    }

    /** Stops, and waits for the fetch in progress. */
    @Override
    public void close() {
        stop();
        Thread t;
        synchronized (this) {
            t = fetching;
        }
        if (t == null) return;
        try {
            t.join(TIMEOUT);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }
}

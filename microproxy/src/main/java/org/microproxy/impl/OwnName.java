package org.microproxy.impl;

import java.net.InetAddress;
import java.util.Arrays;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.Callable;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicReference;

/**
 * The addresses of this host's own name, for every proxy in the JVM. They are looked up on a thread of
 * their own, one lookup at a time: the name's DNS server may not answer, no request waits for it, and
 * a lookup that never ends holds one thread and no proxy.
 */
final class OwnName {

    /** This host's. */
    static final OwnName HOST = new OwnName(() -> {
        InetAddress me = InetAddress.getLocalHost();
        Set<InetAddress> all = new LinkedHashSet<>(List.of(me));
        all.addAll(Arrays.asList(InetAddress.getAllByName(me.getHostName())));
        return all;
    });

    /** How old the answer may get before it is asked for again. */
    private static final long FRESH_NANOS = TimeUnit.SECONDS.toNanos(5);

    private final Callable<Set<InetAddress>> lookup;
    private final long freshNanos;
    /** What the last lookup that succeeded found. */
    private volatile Set<InetAddress> known = Set.of();
    private volatile long begunNanos = System.nanoTime() - FRESH_NANOS;
    private final AtomicReference<CompletableFuture<Void>> running = new AtomicReference<>();

    private OwnName(Callable<Set<InetAddress>> lookup) {
        this(lookup, FRESH_NANOS);
    }

    /** With a test's own lookup, asked for again once {@code freshNanos} old. */
    OwnName(Callable<Set<InetAddress>> lookup, long freshNanos) {
        this.lookup = lookup;
        this.freshNanos = freshNanos;
    }

    /** {@return the addresses found last, at once; asked for again meanwhile if that is a while ago} */
    Set<InetAddress> addresses() {
        if (System.nanoTime() - begunNanos >= freshNanos) learn();
        return known;
    }

    /**
     * Looks the name up, unless that is in progress.
     *
     * @return done once it has, whatever came of it
     */
    CompletableFuture<Void> learn() {
        CompletableFuture<Void> learned = new CompletableFuture<>();
        CompletableFuture<Void> other = running.compareAndExchange(null, learned);
        if (other != null) return other.copy();
        begunNanos = System.nanoTime();
        try {
            Thread.ofPlatform().daemon().inheritInheritableThreadLocals(false).name("microproxy-own-name").start(() -> {
                try {
                    known = Set.copyOf(lookup.call());
                } catch (Exception e) {
                    // (It says nothing of the addresses the name had: they stay.)
                } finally {
                    running.set(null);
                    learned.complete(null);
                }
            });
        } catch (RuntimeException | OutOfMemoryError e) { // (No thread could be made: next time.)
            running.set(null);
            learned.complete(null);
        }
        // (A copy: a caller that waits for a while only does not end it for the others.)
        return learned.copy();
    }

    /**
     * {@link #learn() Looks the name up} and waits for it for so long at most; the lookup goes on after
     * that. An interrupt ends the wait too, and is kept.
     */
    void learn(long timeout, TimeUnit unit) {
        try {
            // (The wait is the caller's own: CompletableFuture's timeouts need a thread of the common pool.)
            learn().get(timeout, unit);
        } catch (TimeoutException | ExecutionException e) {
            // What was found before stays.
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }
}

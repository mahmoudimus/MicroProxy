package org.microproxy.impl;

import java.io.IOException;
import java.io.InterruptedIOException;
import java.net.SocketTimeoutException;
import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.CancellationException;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.locks.Condition;
import java.util.concurrent.locks.ReentrantLock;

/**
 * The name lookups of a proxy's health checks, bounded by the checks' deadlines. The JDK's lookup
 * cannot be cut short, so each runs on a daemon platform thread of its own, which a check stops
 * waiting for at its deadline, and which ends when the lookup does.
 *
 * <p>What a resolver that never answers can hold is bounded:
 *
 * <ul>
 *   <li>a name has one lookup in progress at most, which later checks of it wait for too;
 *   <li>the JVM has {@link #MAX_LOOKUPS}, and a proxy half of them, so that one proxy's names leave
 *       room for another's. A check waits for a place for half the time it has. Without one it has
 *       found out nothing of its server: it fails with {@link NoPlace}, and counts as skipped.
 * </ul>
 *
 * <p>Thread-safe.
 */
final class HealthLookups {

    /** The most lookups in progress at once, of all the JVM's proxies. */
    static final int MAX_LOOKUPS = 32;

    /** Places for lookups, shared by proxies. */
    static final class Places {
        private final int mostOfOne;
        /** Guards the places, and the lookups of every proxy that shares them. */
        private final ReentrantLock lock = new ReentrantLock();
        /** A place came free. */
        private final Condition freed = lock.newCondition();
        private int free;

        Places(int places) {
            free = places;
            mostOfOne = Math.max(1, places / 2);
        }

        /** {@return the places free now (for tests)} */
        int free() {
            lock.lock();
            try {
                return free;
            } finally {
                lock.unlock();
            }
        }
    }

    private static final Places PLACES = new Places(MAX_LOOKUPS);

    /** No lookup could be made in the check's time: too many others are in progress. */
    static final class NoPlace extends IOException {
        NoPlace(String host) {
            super("no name lookup for " + host + ": as many as may be are in progress");
        }
    }

    /** One lookup. */
    @FunctionalInterface
    interface Lookup {
        HappyEyeballs.Addresses run() throws IOException;
    }

    /**
     * What is looked up.
     *
     * @param chainedProxy whether it is a chained proxy's name, which is judged differently
     * @param server the server whose check it is, as far as the verdict on the address depends on that;
     *     else null
     * @param by the settings it is judged by, if they are not those in use; else null
     */
    record Name(boolean chainedProxy, String host, int port, String server, Object by) {
        Name(boolean chainedProxy, String host, int port, String server) {
            this(chainedProxy, host, port, server, null);
        }
    }

    /** A lookup in progress. */
    private static final class Flight {
        final CompletableFuture<HappyEyeballs.Addresses> result = new CompletableFuture<>();
        // Guarded by the places' lock.
        int waiting;
        /** Every check that waited has given up, and it was interrupted: that is no answer to one that came later. */
        boolean abandoned;
        Thread thread;
    }

    private final Places places;
    /** Guarded by the places' lock. */
    private final Map<Name, Flight> flights = new HashMap<>();

    HealthLookups() {
        this(PLACES);
    }

    /** @param places a test's own, in tests */
    HealthLookups(Places places) {
        this.places = places;
    }

    /**
     * The addresses of {@code name}: what {@code lookup} finds, or the lookup of the same name already in
     * progress.
     *
     * @param deadline when the check must be done, on {@link System#nanoTime}'s clock
     * @throws NoPlace if no place for the lookup came free in time
     * @throws SocketTimeoutException if the lookup did not end by the deadline
     */
    HappyEyeballs.Addresses resolve(Name name, Lookup lookup, long deadline) throws IOException {
        long now = System.nanoTime();
        long placeBy = now + (deadline - now) / 2;
        try {
            while (true) {
                Flight flight = join(name, lookup, placeBy);
                try {
                    return flight.result.get(Math.max(0, deadline - System.nanoTime()), TimeUnit.NANOSECONDS);
                } catch (ExecutionException | CancellationException e) {
                    if (abandoned(flight)) continue; // (Interrupted for the checks before: looked up anew.)
                    // (A CancellationException of the lookup's own comes as it is, not as a cause.)
                    Throwable cause = e instanceof ExecutionException ? e.getCause() : e;
                    if (cause instanceof IOException x) throw x;
                    if (cause instanceof RuntimeException x) throw x;
                    throw new IOException("the name lookup for " + name.host() + " failed", cause);
                } finally {
                    leave(flight);
                }
            }
        } catch (TimeoutException e) {
            throw new SocketTimeoutException("no address for " + name.host() + " before the check's timeout");
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new InterruptedIOException("interrupted during the name lookup for " + name.host());
        }
    }

    /** The lookup of {@code name} in progress, or a new one once there is a place, waited for until {@code placeBy}. */
    private Flight join(Name name, Lookup lookup, long placeBy) throws NoPlace, InterruptedException {
        places.lock.lock();
        try {
            Flight flight;
            while ((flight = flights.get(name)) == null) {
                if (places.free > 0 && flights.size() < places.mostOfOne) {
                    flight = begin(name, lookup);
                    break;
                }
                long left = placeBy - System.nanoTime();
                if (left <= 0) throw new NoPlace(name.host());
                places.freed.awaitNanos(left);
            }
            flight.waiting++;
            return flight;
        } finally {
            places.lock.unlock();
        }
    }

    /** Starts a lookup, which has a place from now on. Holds the lock. */
    private Flight begin(Name name, Lookup lookup) {
        Flight flight = new Flight();
        // (No thread locals of the check's: what the lookup needs of them, it sets itself.)
        flight.thread = Thread.ofPlatform().daemon().inheritInheritableThreadLocals(false)
                .name("MicroProxy-health-check-lookup").unstarted(() -> run(name, flight, lookup));
        flight.thread.start(); // (One that cannot be started has taken no place.)
        flights.put(name, flight);
        places.free--;
        return flight;
    }

    private void run(Name name, Flight flight, Lookup lookup) {
        HappyEyeballs.Addresses address = null;
        Throwable failure = null;
        try {
            address = lookup.run();
        } catch (Throwable e) {
            failure = e;
        }
        // (Over before its result is seen: a check that begins then looks the name up again.)
        places.lock.lock();
        try {
            flights.remove(name, flight);
            places.free++;
            places.freed.signalAll();
        } finally {
            places.lock.unlock();
        }
        if (failure == null) flight.result.complete(address);
        else flight.result.completeExceptionally(failure);
    }

    private boolean abandoned(Flight flight) {
        places.lock.lock();
        try {
            return flight.abandoned;
        } finally {
            places.lock.unlock();
        }
    }

    /** A check waits no more. The last one interrupts the lookup, which ends it if its resolver heeds that. */
    private void leave(Flight flight) {
        places.lock.lock();
        try {
            if (--flight.waiting > 0 || flight.result.isDone()) return;
            flight.abandoned = true;
        } finally {
            places.lock.unlock();
        }
        // (Not under the lock: an interrupt closes a channel the thread waits on, which may take a while.)
        flight.thread.interrupt();
    }

    /** {@return the checks that wait for a lookup now (for tests)} */
    int waiting() {
        places.lock.lock();
        try {
            return flights.values().stream().mapToInt(f -> f.waiting).sum();
        } finally {
            places.lock.unlock();
        }
    }
}

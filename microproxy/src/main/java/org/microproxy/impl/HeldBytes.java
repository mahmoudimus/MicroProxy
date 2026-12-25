package org.microproxy.impl;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.BooleanSupplier;

/**
 * One budget for the bodies a server holds whole: those read for filters, scripts, body rules, retries and
 * the cache, what they come to decompressed, and WebSocket messages joined for filters. Each has a limit
 * of its own; this is the one they have together. Bytes are taken as they arrive or are produced, and an
 * exchange gives back all it took as it ends ({@link Share#close}).
 *
 * <p>An exchange's bytes count for its client and for the server it reads from, so that a server that sends
 * enormous bodies, or a client that asks for them, leaves room for others. A server may have a quarter of the
 * budget, or half of it while nobody else needs it. A client has the shares it has of the connections ({@link
 * DownstreamConnectionLimits}): a quarter, and one that has not logged in no more than a third of what is
 * free, with more for the networks around an IPv6 address. However many ask, there is some left for one more.
 * What does not fit is refused at once: a wait would let whoever holds the budget hold up the rest too.
 *
 * <p>The first {@link #FLOOR} bytes of each client connection, for all its exchanges together, always fit
 * and are not in the budget: small bodies pass however many addresses fill it. The limits on client
 * connections bound them.
 *
 * <p>Internal to the proxy; public for its {@code http} package, whose decoders take from the share of the
 * exchange that their thread serves.
 */
public final class HeldBytes {

    /** A body read whole is held up to twice: in the buffer it was read into, and as the message's content. */
    static final int COPIES = 2;

    /** There is no room for a body: the exchange fails, as with one over the limit it has for itself. */
    public static final class ExhaustedException extends RuntimeException {
        private static final long serialVersionUID = 1L;

        ExhaustedException() {
            super("no room for the body among those held whole (max_held_body_bytes)", null, false, false);
        }
    }

    /** What a client connection may hold at all times. */
    static final int FLOOR = 16 * 1024;

    /** What the exchanges of one client connection hold of its {@link #FLOOR}. */
    static final class Floor {
        /** Guarded by the budget's lock. */
        private long used;
    }

    private static final ThreadLocal<Share> CURRENT = new ThreadLocal<>();

    /** The most bytes at once; 0 for no limit. */
    private final long limit;
    private final ReentrantLock lock = new ReentrantLock();
    /** What each client and server has now; one leaves at zero. Guarded by lock. */
    private final Map<Object, Long> parties = new HashMap<>();
    /** Written under lock. */
    private volatile long held;
    /** The part of {@link #held} that is on floors. Guarded by lock. */
    private long onFloors;
    /** Told of each refusal; null for nobody. */
    private final Runnable refused;

    /**
     * @param limit the most bytes at once, or 0 for no limit
     * @param refused told of each refusal
     */
    HeldBytes(long limit, Runnable refused) {
        this.limit = limit;
        this.refused = refused;
    }

    /** {@return the budget of a server that was given {@code configured}: -1 for a quarter of {@code heap}} */
    static long limit(long configured, long heap) {
        return configured >= 0 ? configured : heap / 4;
    }

    long limit() {
        return limit;
    }

    /** {@return the bytes held now} */
    long held() {
        return held;
    }

    /**
     * Takes {@code n} bytes for the exchange this thread serves.
     *
     * @param n how many
     * @throws ExhaustedException if there is no room for them
     */
    public static void take(long n) {
        Share share = CURRENT.get();
        if (share != null && !share.offer(n)) throw new ExhaustedException();
    }

    /**
     * Takes {@code n} bytes for the exchange this thread serves.
     *
     * @param n how many
     * @return false, and none taken, without room for them
     */
    public static boolean offer(long n) {
        Share share = CURRENT.get();
        return share == null || share.offer(n);
    }

    /** What the exchange this thread serves holds from now on counts for {@code party} too. */
    static void party(Object party) {
        Share share = CURRENT.get();
        if (share != null) share.party(party);
    }

    /** Gives back {@code n} of the bytes that the exchange this thread serves took. */
    static void give(long n) {
        Share share = CURRENT.get();
        if (share != null) share.give(n);
    }

    /** {@return the share of the exchange this thread serves, or null for none} */
    static Share current() {
        return CURRENT.get();
    }

    /**
     * {@return a share of its own for something that outlives the exchange this thread serves, counted for
     * the same client and server; null for none} Its owner closes it.
     */
    public static Share apart() {
        Share share = CURRENT.get();
        return share == null ? null : share.apart();
    }

    /** This thread serves the exchange of {@code share} (null for none) too, until what it returns is closed. */
    static Serving serve(Share share) {
        Serving serving = new Serving(CURRENT.get());
        set(share);
        return serving;
    }

    private static void set(Share share) {
        if (share == null) CURRENT.remove();
        else CURRENT.set(share);
    }

    /** What a thread served before {@link #serve}. */
    record Serving(Share before) implements AutoCloseable {
        @Override
        public void close() {
            set(before);
        }
    }

    /** An address, or a network around it, whose part of the budget is what is free divided by {@code divisor}. */
    record Client(Object key, int divisor) {}

    /** What one exchange holds. Closed once it is over; taken from by any of its threads. */
    public final class Share implements AutoCloseable {
        private final List<Object> of = new ArrayList<>(2);
        /** Whether its client has logged in. */
        private BooleanSupplier known = () -> false;
        private final Map<Object, Long> taken = new HashMap<>(4);
        private Share outer;
        /** Null for none. */
        private Floor floor;
        /** The bytes taken, but for those on the floor. */
        private long all;
        private long small;
        private boolean closed;

        /** From now on what is taken counts for {@code party} too; null does nothing. */
        void party(Object party) {
            if (party == null || limit == 0) return;
            lock.lock();
            try {
                if (!of.contains(party)) of.add(party);
            } finally {
                lock.unlock();
            }
        }

        /** {@return the most bytes that all have together} */
        long limit() {
            return limit;
        }

        private Share apart() {
            Share share = new Share();
            share.known = known;
            lock.lock();
            try {
                share.of.addAll(of);
            } finally {
                lock.unlock();
            }
            return share;
        }

        /** Whether {@code party} may have {@code n} bytes more. Holds lock. */
        private boolean allows(Object party, long n) {
            long mine = parties.getOrDefault(party, 0L) + n;
            long after = held - onFloors + n;
            if (!(party instanceof Client c)) return after <= limit / 2 || mine <= limit / 4;
            if (mine > limit / (c.divisor() + 1)) return false;
            // (As for connections: less than a third of what is free, and one more, for a stranger.)
            return mine <= (limit - (after - 1) + c.divisor() - 1) / c.divisor() || known.getAsBoolean();
        }

        /**
         * Takes bytes.
         *
         * @param n how many
         * @return false, and nothing taken, without room for them
         */
        public boolean offer(long n) {
            if (limit == 0 || n <= 0) return true;
            lock.lock();
            try {
                if (closed) return true;
                long low = floor == null ? 0 : Math.min(n, FLOOR - floor.used);
                long total = n;
                n -= low;
                boolean fits = held - onFloors + n <= limit;
                if (n > 0) for (Object party : of) fits = fits && allows(party, n);
                if (fits) {
                    held += total;
                    all += n;
                    if (low > 0) {
                        floor.used += low;
                        small += low;
                        onFloors += low;
                    }
                    if (n == 0) return true;
                    for (Object party : of) {
                        parties.merge(party, n, Long::sum);
                        taken.merge(party, n, Long::sum);
                    }
                    return true;
                }
            } finally {
                lock.unlock();
            }
            refused.run();
            return false;
        }

        /**
         * Gives back some of the bytes taken.
         *
         * @param n how many
         */
        public void give(long n) {
            if (limit == 0 || n <= 0) return;
            lock.lock();
            try {
                if (closed) return;
                // (The budget's first: the floor is this connection's anyway.)
                long low = Math.min(Math.max(0, n - all), small);
                n = Math.min(n, all);
                held -= n + low;
                all -= n;
                giveFloor(low);
                if (n == 0) return;
                for (Object party : of) back(party, Math.min(n, taken.getOrDefault(party, 0L)));
            } finally {
                lock.unlock();
            }
        }

        private void giveFloor(long n) {
            if (n == 0) return;
            floor.used -= n;
            small -= n;
            onFloors -= n;
        }

        private void back(Object party, long n) {
            taken.merge(party, -n, Long::sum);
            parties.computeIfPresent(party, (p, m) -> m > n ? m - n : null);
        }

        /** This thread serves the exchange from now on, until {@link #close()}: {@link HeldBytes#take} takes from it. */
        Share enter() {
            outer = CURRENT.get();
            CURRENT.set(this);
            return this;
        }

        /** Gives back all that is held; on the thread that {@link #enter}ed, if one did. */
        @Override
        public void close() {
            if (CURRENT.get() == this) {
                set(outer);
            }
            lock.lock();
            try {
                if (closed) return;
                closed = true;
                held -= all + small;
                all = 0;
                giveFloor(small);
                for (Object party : of) back(party, taken.getOrDefault(party, 0L));
            } finally {
                lock.unlock();
            }
        }
    }

    /**
     * {@return a share for an exchange of a client's}
     *
     * @param client its address and the networks around it; none for one that stands for many
     * @param known whether it has logged in, asked when a stranger would be refused
     */
    Share share(List<Client> client, BooleanSupplier known) {
        return share(client, known, null);
    }

    /** {@link #share(List, BooleanSupplier)} for an exchange on the client connection whose floor is {@code floor}. */
    Share share(List<Client> client, BooleanSupplier known, Floor floor) {
        Share share = new Share();
        share.floor = floor;
        share.known = known;
        client.forEach(share::party);
        return share;
    }

    /** {@return how many clients and servers hold anything (for tests)} */
    int parties() {
        lock.lock();
        try {
            return parties.size();
        } finally {
            lock.unlock();
        }
    }
}

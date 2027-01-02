package org.microproxy.impl;

import java.io.IOException;
import java.io.InterruptedIOException;
import java.net.ConnectException;
import java.net.Inet6Address;
import java.net.InetSocketAddress;
import java.net.NoRouteToHostException;
import java.net.Socket;
import java.net.SocketException;
import java.net.SocketTimeoutException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.locks.Condition;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.BooleanSupplier;
import java.util.function.LongSupplier;

/**
 * Connects to a name that has several addresses, as RFC 8305 (Happy Eyeballs) says: the families take
 * turns, beginning with the resolver's first address; the next address is tried when an attempt fails,
 * or after a delay while none has; the first to connect wins, and the others are closed.
 *
 * <p>All of it is one connection attempt to the rest of the proxy. The first address is tried on the
 * caller's thread. A virtual thread is started only for one that is tried while another still is.
 *
 * <p>The address that won when the resolver's first did not is remembered for a while, and is tried
 * first as long as the name still has it. Thread-safe.
 */
final class HappyEyeballs {

    /**
     * The most addresses of a name that are tried, those that are refused included: who runs its DNS
     * zone chooses how many there are, and each is a connection made for one request.
     */
    static final int MAX_ADDRESSES = 4;
    /** The most attempts at once beside others, each with a thread and a socket, of all requests together. */
    static final int MAX_BESIDE = 1024;
    /**
     * The most of them for one client, and for the clients of one IPv6 /56 and /48 together ({@link
     * TimedLookups.Asker}): one whose addresses are all silent leaves the others theirs.
     */
    static final int[] MAX_BESIDE_OF = {64, 96, 128};
    /** How long an address that won is tried first: the resolver's first gets another chance after it. */
    static final long REMEMBERED_NANOS = TimeUnit.MINUTES.toNanos(10);
    /** The most names an address is remembered of. */
    static final int MAX_REMEMBERED = 1024;

    /**
     * What a name resolved to, in the resolver's order, or one address that was not looked up.
     *
     * @param host the name that was looked up; null for an address given
     * @param name what an address is remembered by: {@code host:port}, or a {@link Name} if it is a group's
     */
    record Addresses(String host, Object name, List<InetSocketAddress> all) {

        static Addresses given(InetSocketAddress address) {
            return new Addresses(null, null, List.of(address));
        }

        static Addresses of(String host, int port, List<InetSocketAddress> all) {
            return of(null, host, port, all);
        }

        /** @param group the group that it is looked up for; null without groups */
        static Addresses of(org.microproxy.Group group, String host, int port, List<InetSocketAddress> all) {
            String hostAndPort = host.toLowerCase(Locale.ROOT) + ":" + port;
            return new Addresses(host, group == null ? hostAndPort : new Name(group, hostAndPort), all);
        }

        /** The resolver's first, which decides whether the name may be connected to. */
        InetSocketAddress first() {
            return all.getFirst();
        }
    }

    /** What a group's address is remembered by: one group's requests do not change the order of another's. */
    record Name(org.microproxy.Group group, String hostAndPort) {
        /** {@return the server's only, for a text that goes with a line that has the group} */
        @Override
        public String toString() {
            return hostAndPort;
        }
    }

    /** How one address is connected to. Called on more than one thread. */
    interface Dial {
        /** {@return a new socket, not connected} */
        Socket open() throws IOException;

        /** Judges an address other than the first, right before it is connected to. */
        void judge(InetSocketAddress address) throws DestinationDeniedException;

        /** Judges any address by what holds at this moment: there is nothing between this and the connect. */
        default void now(InetSocketAddress address) throws IOException {}

        /**
         * Whether one address is tried after the other, and none beside another: they share a local port, which one
         * socket has at a time. Each then has its part of the time that is left.
         */
        default boolean oneAtATime() {
            return false;
        }

        /**
         * Whether there is a socket to be had for one more address, beside those that are being tried. Without, each
         * has its part of the time that is left, as {@link #oneAtATime}. Must not wait.
         */
        default boolean roomBeside() {
            return true;
        }

        /** {@return whose the attempts beside others are, asked on the thread that makes the race; null for nobody's} */
        default TimedLookups.Asker client() {
            return null;
        }

        /** {@return what has another thread {@link #judge} as this one does} */
        default ScopedState.Within asHere() {
            return ScopedState.Within.HERE;
        }
    }

    private record Winner(InetSocketAddress address, long until) {}

    private final long delayNanos;
    private final LongSupplier clock;
    private final Map<Object, Winner> remembered = new ConcurrentHashMap<>();
    private final Beside beside;

    /** The places for attempts beside others. */
    private static final class Beside {
        /** @param level 0 for a client, else which of its networks; so that no user's name is a network's */
        private record Of(int level, Object id) {}

        private final int most;
        private final ReentrantLock lock = new ReentrantLock();
        // Guarded by lock.
        private int taken;
        private final Map<Of, Integer> of = new HashMap<>();

        Beside(int most) {
            this.most = most;
        }

        private static List<Of> all(TimedLookups.Asker client) {
            if (client == null) return List.of();
            List<Of> all = new ArrayList<>();
            all.add(new Of(0, client.id()));
            for (Object network : client.networks()) all.add(new Of(all.size(), network));
            return all;
        }

        /** Takes a place for {@code client}, null for none to count it for; false if there is none. */
        boolean take(TimedLookups.Asker client) {
            List<Of> all = all(client);
            lock.lock();
            try {
                if (taken >= most) return false;
                for (Of o : all) {
                    if (of.getOrDefault(o, 0) >= MAX_BESIDE_OF[o.level()]) return false;
                }
                taken++;
                for (Of o : all) of.merge(o, 1, Integer::sum);
                return true;
            } finally {
                lock.unlock();
            }
        }

        void give(TimedLookups.Asker client) {
            lock.lock();
            try {
                taken--;
                for (Of o : all(client)) of.computeIfPresent(o, (k, n) -> n == 1 ? null : n - 1);
            } finally {
                lock.unlock();
            }
        }

        int known() {
            lock.lock();
            try {
                return of.size();
            } finally {
                lock.unlock();
            }
        }
    }

    /** {@return how many clients and networks have attempts beside others (for tests)} */
    int clientsBeside() {
        return beside.known();
    }

    /** @param delayMillis how long an attempt has before the next address is tried too; 0 to try only the first */
    HappyEyeballs(long delayMillis) {
        this(delayMillis, System::nanoTime);
    }

    HappyEyeballs(long delayMillis, LongSupplier clock) {
        this(delayMillis, clock, MAX_BESIDE);
    }

    HappyEyeballs(long delayMillis, LongSupplier clock, int maxBeside) {
        this.beside = new Beside(maxBeside);
        this.delayNanos = TimeUnit.MILLISECONDS.toNanos(delayMillis);
        this.clock = clock;
    }

    boolean enabled() {
        return delayNanos > 0;
    }

    /** {@return one that does the same and remembers for itself, for names another resolver looks up} */
    HappyEyeballs separate() {
        return new HappyEyeballs(TimeUnit.NANOSECONDS.toMillis(delayNanos), clock);
    }

    /** {@return the addresses in the order they are tried in} */
    List<InetSocketAddress> order(Addresses addresses) {
        if (addresses.all().size() == 1 || !enabled()) return List.of(addresses.first());
        InetSocketAddress begin = addresses.first();
        Winner winner = addresses.name() == null ? null : remembered.get(addresses.name());
        if (winner != null) {
            if (winner.until() - clock.getAsLong() <= 0) remembered.remove(addresses.name(), winner);
            else if (addresses.all().contains(winner.address())) begin = winner.address();
        }
        List<InetSocketAddress> same = new ArrayList<>();
        List<InetSocketAddress> other = new ArrayList<>();
        boolean v6 = begin.getAddress() instanceof Inet6Address;
        same.add(begin);
        for (InetSocketAddress a : new LinkedHashSet<>(addresses.all())) {
            if (!a.equals(begin)) (a.getAddress() instanceof Inet6Address == v6 ? same : other).add(a);
        }
        List<InetSocketAddress> order = new ArrayList<>();
        for (int i = 0; i < Math.max(same.size(), other.size()); i++) {
            if (i < same.size()) order.add(same.get(i));
            if (i < other.size()) order.add(other.get(i));
        }
        return order.stream().limit(MAX_ADDRESSES).toList();
    }

    /** {@return how many names an address is remembered of (for tests)} */
    int rememberedNames() {
        return remembered.size();
    }

    /** Remembers the address that won {@code race}, if the resolver's first was tried and lost; forgets one if that won. */
    private void learn(Race race) {
        Addresses addresses = race.addresses;
        InetSocketAddress won = race.address;
        if (addresses.name() == null) return;
        if (won.equals(addresses.first())) {
            remembered.remove(addresses.name());
            return;
        }
        // (A remembered one's time is not prolonged as it wins again: the first is tried again when it is over.)
        if (race.order.indexOf(addresses.first()) >= race.next) return;
        long now = clock.getAsLong();
        if (!remembered.containsKey(addresses.name()) && remembered.size() >= MAX_REMEMBERED) {
            remembered.values().removeIf(w -> w.until() - now <= 0);
            if (remembered.size() >= MAX_REMEMBERED) remembered.clear();
        }
        remembered.put(addresses.name(), new Winner(won, now + REMEMBERED_NANOS));
    }

    /**
     * One connection to be made to {@code addresses}, whose first address the caller has judged.
     *
     * @param gone whether nobody waits for the connection any more; asked before each address after
     *     the first, and after each delay
     */
    Race race(Addresses addresses, Dial dial, BooleanSupplier gone) {
        return new Race(addresses, dial, gone);
    }

    /** One connection attempt, whatever the number of addresses tried in it. */
    final class Race {
        private final Addresses addresses;
        private final List<InetSocketAddress> order;
        private final Dial dial;
        private final BooleanSupplier gone;
        private final TimedLookups.Asker client;
        /** When every attempt ends, on {@link #clock}, if {@link #limited}. */
        private long deadline;
        private boolean limited;
        private ScopedState.Within asCaller;

        private final ReentrantLock lock = new ReentrantLock();
        private final Condition changed = lock.newCondition();
        // Guarded by lock.
        private int next;
        /** The threads that try addresses, the caller's among them. */
        private int running;
        private final List<Socket> open = new ArrayList<>();
        /** Those of {@link #open} that have had their part of the time, at which their place is another address's; by when. */
        private final Map<Socket, Long> parts = new HashMap<>();
        /** Those that were closed for that. */
        private final Set<Socket> cut = new HashSet<>();
        private ScheduledFuture<?> timer;
        /** No address is tried any more: one won, or the attempt was ended. */
        private boolean over;
        private Socket winner;
        /** The address that won, or the last that failed. */
        private InetSocketAddress address;
        private final List<String> tried = new ArrayList<>();
        private IOException last;
        private Throwable broken;
        private boolean cancelled;
        private ClientConnection.ClientFailure refused;

        private Race(Addresses addresses, Dial dial, BooleanSupplier gone) {
            this.addresses = addresses;
            this.order = order(addresses);
            this.dial = dial;
            this.client = dial.client();
            this.gone = gone;
            this.address = order.getFirst();
        }

        /** Whether there is more than one address to try. */
        boolean several() {
            return order.size() > 1;
        }

        /** {@return the address connected to, or the last that failed; the first to be tried before that} */
        InetSocketAddress address() {
            lock.lock();
            try {
                return address;
            } finally {
                lock.unlock();
            }
        }

        /** Ends the attempt, as nobody waits for the connection any more. */
        void cancel() {
            List<Socket> close;
            lock.lock();
            try {
                if (over) return;
                cancelled = true;
                close = end();
            } finally {
                lock.unlock();
            }
            close.forEach(Tls::closeQuietly);
        }

        /**
         * Connects, on the caller's thread. Every other socket is closed, or being closed, when it
         * returns.
         *
         * @param timeoutMillis how long all addresses have together; 0 for no limit
         * @throws ClientConnection.ClientFailure if it was {@linkplain #cancel cancelled}
         */
        Socket connect(int timeoutMillis) throws IOException {
            if (!several()) {
                Socket socket = dial.open();
                try {
                    // (First: whatever ends the attempt during the look closes the socket, which then does not connect.)
                    if (!opened(socket)) throw failure();
                    dial.now(address);
                    socket.connect(address, timeoutMillis);
                    if (!connected(socket)) throw failure();
                    return socket;
                } catch (Throwable t) {
                    Tls.closeQuietly(socket);
                    if (t instanceof IOException && isCancelled()) throw failure();
                    throw t;
                }
            }
            limited = timeoutMillis > 0;
            deadline = clock.getAsLong() + TimeUnit.MILLISECONDS.toNanos(timeoutMillis);
            asCaller = dial.asHere();
            running = 1;
            attempts();
            List<Socket> close = List.of();
            boolean interrupted = false;
            lock.lock();
            try {
                while (!over && running > 0) changed.await();
            } catch (InterruptedException e) {
                interrupted = true;
            } finally {
                if (!over) close = end();
                lock.unlock();
            }
            close.forEach(Tls::closeQuietly);
            // (One that won meanwhile is the caller's all the same.)
            if (interrupted) Thread.currentThread().interrupt();
            if (winner == null) throw failure();
            learn(this);
            return winner;
        }

        /** Tries one address after the other, until one wins or none is left. */
        private void attempts() {
            try {
                for (InetSocketAddress at = take(); at != null; at = take()) attempt(at);
            } finally {
                lock.lock();
                try {
                    running--;
                    changed.signalAll();
                } finally {
                    lock.unlock();
                }
            }
        }

        /** The next address, null if there is none to try any more. While it is tried, the next one's delay runs. */
        private InetSocketAddress take() {
            if (gone.getAsBoolean()) cancel();
            lock.lock();
            try {
                if (over || next == order.size() || limited && left() <= 0) return null;
                InetSocketAddress at = order.get(next++);
                delay();
                return at;
            } finally {
                lock.unlock();
            }
        }

        /** What is left of the time for all addresses, in nanoseconds. */
        private long left() {
            return deadline - clock.getAsLong();
        }

        /** How many addresses are still to be tried, the one that is being tried among them. */
        private int toTry() {
            lock.lock();
            try {
                return order.size() - next + 1;
            } finally {
                lock.unlock();
            }
        }

        /** That an address was refused just before it was connected to; the failure, if no other address was tried. */
        private volatile DestinationDeniedException denied;

        private void attempt(InetSocketAddress at) {
            Socket socket = null;
            boolean won = false;
            try {
                if (!at.equals(addresses.first())) {
                    try {
                        dial.judge(at);
                    } catch (DestinationDeniedException e) {
                        return; // (Counted and logged there; the failure does not name it.)
                    }
                }
                socket = dial.open();
                if (!opened(socket)) return;
                try {
                    dial.now(at);
                } catch (DestinationDeniedException e) {
                    denied = e;
                    return;
                }
                int timeout = 0;
                if (limited) {
                    // (Now: judging and opening the socket took some of it.)
                    long left = left();
                    if (left <= 0) return;
                    if (dial.oneAtATime()) left /= toTry();
                    timeout = (int) Math.min(TimeUnit.NANOSECONDS.toMillis(left + 999_999), Integer.MAX_VALUE);
                }
                socket.connect(at, timeout);
                won = won(socket, at);
            } catch (ClientConnection.ClientFailure e) {
                refused(e);
            } catch (IOException e) {
                failed(at, wasCut(socket) ? new SocketTimeoutException("Connect timed out") : e);
            } catch (Throwable t) {
                broke(t);
            } finally {
                if (!won) Tls.closeQuietly(socket);
            }
        }

        private boolean opened(Socket socket) {
            lock.lock();
            try {
                if (!over) {
                    open.add(socket);
                    if (limited) parts.put(socket, clock.getAsLong() + left() / (order.size() - next + 1));
                }
                return !over;
            } finally {
                lock.unlock();
            }
        }

        /** The only address's socket is connected, and not closed by {@link #cancel} any more; false if it was. */
        private boolean connected(Socket socket) {
            lock.lock();
            try {
                if (over) return false;
                open.remove(socket);
                over = true;
                return true;
            } finally {
                lock.unlock();
            }
        }

        private boolean isCancelled() {
            lock.lock();
            try {
                return cancelled;
            } finally {
                lock.unlock();
            }
        }

        private boolean won(Socket socket, InetSocketAddress at) {
            List<Socket> others;
            lock.lock();
            try {
                // (One that connects when the time is over comes too late, as a single one's timeout has it.)
                if (over || limited && left() <= 0) return false;
                winner = socket;
                address = at;
                open.remove(socket);
                others = end();
            } finally {
                lock.unlock();
            }
            others.forEach(Tls::closeQuietly);
            return true;
        }

        private void failed(InetSocketAddress at, IOException e) {
            lock.lock();
            try {
                if (over) return; // (Closed here.)
                tried.add(DecisionLog.address(at) + " (" + e.getMessage() + ")");
                last = e;
                address = at;
            } finally {
                lock.unlock();
            }
            // (An interrupt closes the socket a virtual thread connects: it ends the attempt, not one address.)
            if (Thread.currentThread().isInterrupted()) broke(null);
        }

        /** Ends the attempt, whose request is not allowed any more: no address is at fault, and none is tried after it. */
        private void refused(ClientConnection.ClientFailure e) {
            List<Socket> close;
            lock.lock();
            try {
                if (over) return;
                refused = e;
                close = end();
            } finally {
                lock.unlock();
            }
            close.forEach(Tls::closeQuietly);
        }

        /** Ends the attempt, for {@code t} if it is not null. */
        private void broke(Throwable t) {
            List<Socket> close;
            lock.lock();
            try {
                if (over) return;
                broken = t;
                close = end();
            } finally {
                lock.unlock();
            }
            close.forEach(Tls::closeQuietly);
        }

        /** No address is tried any more; returns the sockets to close, without the lock. Holds lock. */
        private List<Socket> end() {
            over = true;
            if (timer != null) timer.cancel(false);
            changed.signalAll();
            List<Socket> close = List.copyOf(open);
            open.clear();
            return close;
        }

        /** Has {@link #delayOver} run after the delay, from now. Holds lock. */
        private void delay() {
            if (dial.oneAtATime()) return;
            if (timer != null) timer.cancel(false);
            int turn = next;
            timer = Tls.afterDelay(() -> delayOver(turn), delayNanos);
        }

        /** Those that have had their part of the time while another address waits for the place. Holds lock. */
        private List<Socket> late() {
            long now = clock.getAsLong();
            List<Socket> late = new ArrayList<>();
            for (Socket s : open) {
                Long by = parts.get(s);
                if (by != null && by - now <= 0 && cut.add(s)) late.add(s);
            }
            return late;
        }

        private boolean wasCut(Socket socket) {
            lock.lock();
            try {
                return cut.contains(socket);
            } finally {
                lock.unlock();
            }
        }

        /** The attempts so far have taken their time: the next address is tried beside them. */
        private void delayOver(int turn) {
            if (gone.getAsBoolean()) cancel();
            boolean room = true;
            List<Socket> late = List.of();
            lock.lock();
            try {
                // (An attempt failed as the delay ended: the next address is being tried already.)
                if (over || turn != next) return;
                // (No address left, or no place for an attempt: asked again after another delay, and
                // whether anybody still waits. An attempt that fails goes on to the next without a place.)
                if (next == order.size() || !(room = dial.roomBeside()) || !beside.take(client)) {
                    if (!room) late = late();
                    delay();
                    return;
                }
                running++;
                boolean started = false;
                try {
                    Thread.ofVirtual().name("microproxy-connect").start(() -> {
                        try {
                            asCaller.run(this::attempts);
                        } finally {
                            beside.give(client);
                        }
                    });
                    started = true;
                } finally {
                    if (!started) {
                        beside.give(client);
                        running--;
                        changed.signalAll();
                    }
                }
            } finally {
                lock.unlock();
                // (Its thread goes on to the next address.)
                late.forEach(Tls::closeQuietly);
            }
        }

        /** Why no address won: a failure of the kind of the last one, which names what was tried. */
        private IOException failure() throws IOException {
            if (cancelled) return new ClientConnection.ClientFailure(new IOException("the client left"));
            if (refused != null) return refused;
            if (broken instanceof RuntimeException e) throw e;
            if (broken instanceof Error e) throw e;
            if (Thread.currentThread().isInterrupted()) return new InterruptedIOException("interrupted while connecting");
            if (last == null && denied != null) return denied;
            if (last == null) return new SocketTimeoutException("Connect timed out");
            if (tried.size() == 1 || last instanceof NoServerFiles) return last;
            String message = "none of " + tried.size() + " addresses"
                    + (addresses.name() == null ? "" : " of " + addresses.name()) + " answered: " + String.join(", ", tried);
            IOException failure = switch (last) {
                case SocketTimeoutException e -> new SocketTimeoutException(message);
                case ConnectException e -> new ConnectException(message);
                case NoRouteToHostException e -> new NoRouteToHostException(message);
                case SocketException e -> new SocketException(message);
                default -> new IOException(message);
            };
            failure.initCause(last);
            return failure;
        }
    }
}

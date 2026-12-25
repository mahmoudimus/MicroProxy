package org.microproxy.impl;

import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.Arrays;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeSet;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.LongSupplier;
import java.util.function.Predicate;

/**
 * The limits on what clients hold open at once: Envoy's {@code global_downstream_max_connections}, a
 * limit per client address, and a budget for the memory of the connections, in all and per client
 * address. A connection is admitted when it is accepted, before anything is read from it, by {@link
 * #admit}; the {@link Permit} it gets is given back once, when the connection has closed. A refused
 * connection is closed at once by the caller.
 *
 * <p>Every way in counts: the TCP listener's connections (HTTP, SOCKS, transparent TLS), the HTTP/3
 * listener's, the connections the transparent QUIC listener intercepts, and a tunnel in a stream of
 * HTTP/2 or HTTP/3 ({@link Permit#tunnel}), which costs what a connection does. A relay's ports for
 * agents have an instance of their own, so that neither users nor agents can take the others' places. A
 * server and its clones share one instance, so its counts cover all their listeners; what each listener
 * makes of an address is its own ({@link Listener}).
 *
 * <p><b>A client's share</b>, unless it is set by hand, is a quarter at most. On top of that a client on
 * whose connections no login has succeeded may take more only while it holds less than a third of what is
 * free: the first to take all it can gets a quarter, the next a quarter of what is left, and so on, so
 * that however many do, there is something left for another. A client that has logged in counts by the
 * quarter alone, for {@link #KNOWN_NANOS} after its last connection too, or strangers could press a
 * company behind one address out of its places. Whoever holds nothing gets one connection while there is a
 * place at all. The memory is shared out alike. All addresses that one user logged in from have a quarter
 * together in this way, and are strangers beyond it, or one account would do for any number of them;
 * unless another user of the address has room.
 *
 * <p><b>With no place left</b> a stranger's connection that does nothing makes room for one that may have
 * it by the rules above: the one idle longest, since it was accepted or its last answer ({@link #evict}).
 * How many connections its client has does not matter, as an attacker chooses that. A connection with a
 * request in progress that was let in is not idle; one whose request was refused is, whether or not the
 * client reads the answer. The place is another's at once, a moment before the connection has closed and
 * its memory is free.
 *
 * <p>An IPv6 client is its {@code /64}, which one host or site usually has to itself. As many sites have
 * more than one, the networks around it have limits as well: a {@code /56} a third, a {@code /48} half.
 * Behind a load balancer that sends a PROXY header the client is the header's source, once it is read
 * ({@link #admitAwaitingHeader}, {@link Permit#client}).
 *
 * <p><b>The budget</b> is an account, not a measurement: a connection is charged what it was measured
 * to hold at most ({@link Limits#connectionBytes()}), more when it turns out to be HTTP/2 or HTTP/3,
 * and more again for many or large requests in progress and a large receive window. What is charged
 * comes back with the permit at the latest. Bodies held whole are not in it.
 *
 * <p>Admissions and releases take a lock, so the counts are exact at every moment: a connection is
 * never refused for a slot another connection is still giving back. {@link #current()} and {@link
 * #pressure()} read without it.
 */
final class DownstreamConnectionLimits {

    /** How long a client counts as one that has logged in after its last connection. */
    static final long KNOWN_NANOS = TimeUnit.MINUTES.toNanos(10);
    /** Of how many users a client is remembered to be: one is enough, unless others use up what that one spares. */
    private static final int USERS = 8;
    /** How many clients without a connection are remembered so. */
    private static final int MOST_KNOWN = 16_384;
    /** How long a connection may do nothing before it makes room. */
    static final long PATIENCE_NANOS = TimeUnit.SECONDS.toNanos(1);
    /** How many connections are looked at for ones that do, for one that is admitted. */
    private static final int STEPS = 64;
    /** How many may make room for one. */
    private static final int VICTIMS = 8;

    /** Why a connection was refused. */
    enum Refusal {
        /** The proxy holds {@link #limit()} connections already ({@code downstream_cx_overflow}). */
        GLOBAL,
        /** The client holds {@link #perClientLimit()} connections, or its share ({@code downstream_cx_overflow_per_client}). */
        PER_CLIENT,
        /** The connections' memory is used up ({@code downstream_cx_overflow}). */
        MEMORY,
        /** The client's share of it is ({@code downstream_cx_overflow_per_client}). */
        PER_CLIENT_MEMORY;

        boolean perClient() {
            return this == PER_CLIENT || this == PER_CLIENT_MEMORY;
        }
    }

    /**
     * What a listener makes of its clients' addresses.
     *
     * @param crowd the addresses that stand for many clients, whose connections count against the
     *     global limits alone
     */
    record Listener(Predicate<InetAddress> crowd) {
        static final Listener PLAIN = new Listener(a -> false);
    }

    /**
     * The limits' figures; 0 for no limit, each.
     *
     * @param global the most connections at once
     * @param perClient the most of one client address
     * @param bytes the budget of all of them
     * @param clientBytes the budget of one client address
     * @param connectionBytes what a connection is charged when it is accepted
     * @param multiplexedBytes what it is charged besides once it speaks HTTP/2 or HTTP/3
     * @param shared whether a client's limits are worked out, and so depend on what is free; false for
     *     limits set by hand, which stand
     */
    record Limits(int global, int perClient, long bytes, long clientBytes, long connectionBytes, long multiplexedBytes,
            boolean shared) {

        /** The most connections the proxy allows by itself, whatever the machine has. */
        static final int MOST = 50_000;
        /** The fewest. */
        private static final int FEWEST = 16;
        /**
         * The largest head that a place covers, that of the default limits. Whoever allows more, or sets no limit
         * at all, does not mean fewer clients: a larger head is charged as it comes ({@link HeadRoom}).
         */
        static final long ORDINARY_HEAD = 24 * 1024;
        /** No figure is larger, so that sums of a few cannot overflow. */
        private static final long LARGEST = Long.MAX_VALUE >> 3;

        /**
         * The figures for a server. Each limit left to the proxy ({@code -1}) is worked out: the global
         * one from the file descriptors, as a connection takes two when it reaches a server, less a
         * reserve for the admin port, files and the like, and from half the heap; a client's is a
         * quarter of it, as is its budget. A limit set by hand stands, and the budget is then at least
         * what that many plain connections are charged. No global limit means no budget either.
         *
         * @param global the global limit, 0 for none, or -1
         * @param perClient the limit per client address, 0 for none, or -1
         * @param heap the JVM's maximum heap
         * @param descriptors the most file descriptors the process may have, or -1 if unknown
         * @param headBytes the largest request head a client may send
         */
        static Limits of(int global, int perClient, long heap, long descriptors, long headBytes) {
            // Measured after a full collection: 14 KB of a head hold 23 KB. An idle HTTP/2 connection
            // over TLS holds 62 KB, one with 15 KB of an unfinished header block 116 KB, and unread
            // data comes to 64 KB of it before a request was let in (Http2Connection).
            long head = Math.clamp(headBytes, 0, ORDINARY_HEAD);
            long connection = 8 * 1024 + head / 2 * 3;
            long multiplexed = 96 * 1024 + 4 * head;
            int all = global;
            if (all < 0) {
                long n = Math.min(MOST, heap / 2 / connection);
                if (descriptors > 0) n = Math.min(n, (descriptors - reserve(descriptors)) / 2);
                all = (int) Math.max(FEWEST, n);
            }
            long bytes = all == 0 ? 0 : Math.min(LARGEST, Math.max(heap / 2, global > 0 ? times(global, connection) : 0));
            int client = perClient >= 0 ? perClient : all == 0 ? 0 : Math.max(1, all / 4);
            long clientBytes = client == 0 || bytes == 0 ? 0
                    : Math.min(bytes, Math.max(bytes / 4, perClient > 0 ? times(perClient, connection) : 0));
            return new Limits(all, client, bytes, clientBytes, connection, multiplexed, perClient < 0);
        }

        private static long times(long n, long bytes) {
            return bytes > LARGEST / n ? LARGEST : n * bytes;
        }

        /** The descriptors kept from clients: a quarter, 1024 at most. */
        private static long reserve(long descriptors) {
            return Math.min(1024, descriptors / 4);
        }

        /** These, but for the connections of a port of its own, which gets a quarter of them. */
        Limits lessAgents() {
            return new Limits(Math.max(1, global - global / 4), perClient, bytes, clientBytes, connectionBytes, multiplexedBytes, shared);
        }

        /** What one connection is charged at least, whatever it speaks: a client that holds no more gets it if it is there. */
        private long one() {
            return connectionBytes + multiplexedBytes;
        }
    }

    /** What a client address, or a network, holds. */
    private static final class Held {
        int connections;
        long bytes;
        /** The users whose logins succeeded on connections of the client's, {@link #USERS} at most; none for a stranger. */
        List<Object> users = List.of();
    }

    /** What the addresses hold that a user logged in from. */
    private static final class User {
        int connections;
        long bytes;
    }

    /** Who a client was that has no connection now, and when it left. */
    private record Known(List<Object> users, long left) {}

    /**
     * Whose connections are counted together: a client address, a network of {@code prefix} bits, or a
     * peer whose PROXY header is still to come.
     */
    private record Client(InetAddress address, int prefix, boolean awaitsHeader) {

        /** The client at {@code address}, and the networks around it that have limits too. */
        static Client[] at(InetAddress address, boolean networks) {
            InetAddress key = TunnelListener.key(address);
            Client client = new Client(key, 64, false);
            if (!networks || !(key instanceof Inet6Address)) return new Client[] {client};
            return new Client[] {client, new Client(network(key, 7), 56, false), new Client(network(key, 6), 48, false)};
        }

        private static InetAddress network(InetAddress address, int bytes) {
            byte[] b = address.getAddress();
            Arrays.fill(b, bytes, b.length, (byte) 0);
            try {
                return InetAddress.getByAddress(b);
            } catch (UnknownHostException e) {
                throw new AssertionError(e); // 16 bytes are an address
            }
        }

        /**
         * Its limit is what there is, divided by this and one more; and unless it has logged in, it may take
         * more while it holds less than what is free divided by this.
         */
        int divisor() {
            return prefix == 64 ? 3 : prefix == 56 ? 2 : 1;
        }
    }

    private static final Client[] NOBODY = {};

    private final Limits limits;
    private final ReentrantLock lock = new ReentrantLock();
    /** What the connections in {@link #clients} hold; an address leaves at zero. Guarded by {@link #lock}, as what follows. */
    private final Map<Client, Held> clients = new HashMap<>();
    /**
     * The connections of clients, by when they last did something as far as {@link #evict} has seen: the
     * first has done nothing for longest once it is found to have done nothing since.
     */
    private final TreeSet<Permit> idle = new TreeSet<>((a, b) -> {
        // (The clock's values have an order only by their difference.)
        int c = Long.signum(a.since - b.since);
        return c != 0 ? c : Long.compare(a.number, b.number);
    });
    private long numbers;
    /** The users of {@link Held#users}; one leaves at zero. */
    private final Map<Object, User> users = new HashMap<>();
    /** Clients without a connection that had logged in. */
    private final Map<Client, Known> known = new LinkedHashMap<>() {
        @Override
        protected boolean removeEldestEntry(Map.Entry<Client, Known> eldest) {
            return size() > MOST_KNOWN;
        }
    };
    /** Written under {@link #lock}. */
    private volatile int current;
    private volatile long bytes;
    /** The clock; for tests to change. */
    volatile LongSupplier clock = System::nanoTime;

    /**
     * Limits on the number of connections alone.
     *
     * @param globalLimit the most connections at once, or 0 for no limit
     * @param perClientLimit the most connections at once from one client address, or 0 for no limit
     */
    DownstreamConnectionLimits(int globalLimit, int perClientLimit) {
        this(new Limits(globalLimit, perClientLimit, 0, 0, 0, 0, false));
    }

    DownstreamConnectionLimits(Limits limits) {
        if (limits.global() < 0) throw new IllegalArgumentException("must not be negative: " + limits.global());
        if (limits.perClient() < 0) throw new IllegalArgumentException("must not be negative: " + limits.perClient());
        this.limits = limits;
    }

    Limits limits() {
        return limits;
    }

    /** The most client connections at once from one address, or 0 for no limit. */
    int perClientLimit() {
        return limits.perClient();
    }

    /** {@return the most client connections at once, or 0 for no limit} */
    int limit() {
        return limits.global();
    }

    /** {@return the admitted connections not yet released} Counted with or without a limit. */
    int current() {
        return current;
    }

    /** {@return the bytes charged and not given back} */
    long bytes() {
        return bytes;
    }

    /** {@return how near the connections are to the global limits, by number or by memory: 1 is full} */
    double pressure() {
        double n = limits.global() == 0 ? 0 : (double) current / limits.global();
        return limits.bytes() == 0 ? n : Math.max(n, (double) bytes / limits.bytes());
    }

    /** {@return the connections from {@code client} not yet released} Tracked only with a per-client limit. */
    int current(InetAddress client) {
        lock.lock();
        try {
            Held held = clients.get(new Client(TunnelListener.key(client), 64, false));
            return held == null ? 0 : held.connections;
        } finally {
            lock.unlock();
        }
    }

    /** {@return how many client addresses hold connections} Tracked only with a per-client limit. */
    int trackedClients() {
        lock.lock();
        try {
            return (int) clients.keySet().stream().filter(c -> c.prefix() == 64).count();
        } finally {
            lock.unlock();
        }
    }

    /** The users who have logged in on connections that are counted now (for tests). */
    int trackedUsers() {
        lock.lock();
        try {
            return users.size();
        } finally {
            lock.unlock();
        }
    }

    Permit admit(InetAddress client) {
        return admit(client, Listener.PLAIN);
    }

    /**
     * Admits a connection from {@code client} if no limit is reached: the permit's {@link
     * Permit#refusal()} is null then, and the connection counts until {@link Permit#release()}.
     * Otherwise the permit says which limit refused it, and releasing it does nothing.
     *
     * @param client the connection's peer address; null counts against the global limits only
     */
    Permit admit(InetAddress client, Listener listener) {
        return admit(client(client, listener), listener, true);
    }

    /** {@link #admit}, but nobody makes room: {@code client} may be an address that somebody else made up. */
    Permit admitUnproven(InetAddress client, Listener listener) {
        return admit(client(client, listener), listener, false);
    }

    private Client[] client(InetAddress client, Listener listener) {
        return client == null || listener.crowd().test(client) ? NOBODY : Client.at(client, limits.shared());
    }

    /**
     * Admits a connection whose PROXY header, still to come, names the client ({@link Permit#client}).
     * Until then it counts for {@code peer}, which may have half of the places so: enough for a load
     * balancer, whose headers come at once, and a peer that says nothing cannot take them all. With no
     * place left a sixteenth more are let in to say who they are, and none makes room for them before.
     */
    Permit admitAwaitingHeader(InetAddress peer, Listener listener) {
        return admit(peer == null ? NOBODY : new Client[] {new Client(TunnelListener.key(peer), 64, true)}, listener, true);
    }

    private Permit admit(Client[] client, Listener listener, boolean evict) {
        Client[] counted = limits.perClient() > 0 ? client : NOBODY;
        Evicted evicted = new Evicted();
        lock.lock();
        try {
            Refusal refusal = evict ? admissible(counted, 1, limits.connectionBytes(), evicted)
                    : refusal(counted, 1, limits.connectionBytes(), current, bytes);
            if (refusal != null) return new Permit(this, listener, NOBODY, refusal, 0);
            // (Made before it is counted: were there no memory for it, nobody would give it back.)
            Permit permit = new Permit(this, listener, counted, null, limits.connectionBytes());
            charge(counted, 1, limits.connectionBytes());
            current++;
            permit.queue();
            return permit;
        } finally {
            lock.unlock();
            evicted.close();
        }
    }

    /**
     * {@link #refusal}, once others have made room if that is what is missing; what they give is no use to
     * a client that its own share refuses, so that is looked at first. Holds lock.
     */
    private Refusal admissible(Client[] client, int n, long more, Evicted evicted) {
        Refusal refusal = refusal(client, n, more, current, bytes);
        if (client.length > 0 && client[0].awaitsHeader()) return refusal;
        while (refusal != null && !refusal.perClient()) {
            int places = refusal == Refusal.GLOBAL ? Math.min(current, limits.global() - n) : current;
            long room = limits.bytes() == 0 ? bytes : Math.min(bytes, limits.bytes() - more);
            Refusal own = room < 0 ? refusal : refusal(client, n, more, places, room);
            if (own != null) return refusal;
            if (!evict(evicted)) return refusal;
            refusal = refusal(client, n, more, current, bytes);
        }
        return refusal;
    }

    /** The limit that {@code n} connections and {@code more} bytes would break with {@code used} and {@code taken} in use; null for none. Holds lock. */
    private Refusal refusal(Client[] client, int n, long more, int used, long taken) {
        // (One whose PROXY header is to come may be one too many: who makes room for whom shows with it.)
        boolean unnamed = client.length > 0 && client[0].awaitsHeader();
        long places = limits.global() + (unnamed ? (limits.global() + 15L) / 16 : 0);
        if (n > 0 && limits.global() > 0 && used >= places) return Refusal.GLOBAL;
        if (more > 0 && limits.bytes() > 0 && taken + more > limits.bytes() + (unnamed ? limits.bytes() / 16 : 0)) return Refusal.MEMORY;
        boolean stranger = client.length > 0 && stranger(client[0]);
        for (Client c : client) {
            Held held = clients.get(c);
            long connections = held == null ? 0 : held.connections;
            long mine = held == null ? 0 : held.bytes;
            if (n > 0 && connections > 0 && connections + n > most(c, limits.global(), used, limits.perClient(), stranger)) {
                return Refusal.PER_CLIENT;
            }
            if (more > 0 && limits.bytes() > 0 && (!limits.shared() || mine + more > limits.one())
                    && mine + more > most(c, limits.bytes(), taken + more - 1, limits.clientBytes(), stranger)) {
                return Refusal.PER_CLIENT_MEMORY;
            }
        }
        return null;
    }

    /** {@return {@code address}, a client's, and the networks around it, with what divides their part of the bodies held whole} */
    List<HeldBytes.Client> bodies(InetAddress address) {
        List<HeldBytes.Client> all = new ArrayList<>(3);
        for (Client c : Client.at(address, limits.shared())) all.add(new HeldBytes.Client(c, c.divisor()));
        return all;
    }

    /** Whether {@code address} has connections now that have logged in, within their user's share. */
    boolean knows(InetAddress address) {
        lock.lock();
        try {
            return !stranger(Client.at(address, false)[0]);
        } finally {
            lock.unlock();
        }
    }

    /**
     * Whether {@code client} has no more than a stranger's share: no login of it, or only of users whose
     * addresses hold a quarter each already. Holds lock.
     */
    private boolean stranger(Client client) {
        Held held = clients.get(client);
        for (Object user : held != null ? held.users : lately(client)) {
            User all = users.get(user);
            if (all == null || all.connections < Math.max(1, limits.global() / 4)
                    && (limits.bytes() == 0 || all.bytes < limits.bytes() / 4)) return false;
        }
        return true;
    }

    /** The most that {@code client} may hold, of {@code all} there is, {@code used} of it in use; {@code fixed} is the limit per client. */
    private long most(Client client, long all, long used, long fixed, boolean stranger) {
        if (client.awaitsHeader()) return all > 0 ? all / 2 : Long.MAX_VALUE;
        if (!limits.shared()) return fixed > 0 ? fixed : Long.MAX_VALUE;
        int divisor = client.divisor();
        long most = all / (divisor + 1);
        // (Less than a third of what is free, and one more: rounded up.)
        return stranger ? Math.min(most, (all - used + divisor - 1) / divisor) : most;
    }

    /** The users that {@code client}, which has no connection, had logged in as lately. Holds lock. */
    private List<Object> lately(Client client) {
        Known k = known.get(client);
        return k != null && clock.getAsLong() - k.left() < KNOWN_NANOS ? k.users() : List.of();
    }

    /** Adds to what is held ({@code n} and {@code more} may be negative). Holds lock. */
    private void charge(Client[] client, int n, long more) {
        // (What needs memory first: an error then leaves nothing counted.)
        for (Client c : client) {
            if (clients.containsKey(c)) continue;
            Held held = new Held();
            if (c == client[0]) {
                held.users = lately(c);
                for (Object user : held.users) users.computeIfAbsent(user, u -> new User());
            }
            clients.put(c, held);
        }
        if (n > 0 && client.length > 0) known.remove(client[0]);
        bytes += more;
        for (Client c : client) {
            Held held = clients.get(c);
            held.connections += n;
            held.bytes += more;
            for (Object user : held.users) count(user, n, more);
            if (held.connections <= 0) {
                clients.remove(c);
                if (!held.users.isEmpty()) known.put(c, new Known(held.users, clock.getAsLong()));
            }
        }
    }

    private void count(Object user, int n, long more) {
        User all = users.get(user);
        all.connections += n;
        all.bytes += more;
        if (all.connections <= 0) users.remove(user);
    }

    /**
     * Takes the place of the stranger's connection that did nothing for longest, {@link #PATIENCE_NANOS}
     * at least. False if there is none, or the search for this admission has gone on for long enough. Holds
     * lock.
     */
    private boolean evict(Evicted evicted) {
        if (evicted.closers.size() >= VICTIMS) return false;
        long now = clock.getAsLong();
        for (; evicted.steps > 0 && !idle.isEmpty(); evicted.steps--) {
            Permit p = idle.first();
            // (In this order: a request that ends says when before it is counted as over.)
            long state = p.state.get();
            long last = p.lastActive;
            boolean spared = Permit.inProgress(state) || p.closer == null || !stranger(p.client[0]);
            if (spared || last - p.since > 0) {
                // It did something since: the order is seen to here, not as each request comes and goes.
                p.queue(spared ? now : last);
                continue;
            }
            if (now - p.since < PATIENCE_NANOS) return false;
            // (A request that is let in meanwhile, or was and is over, wins.)
            if (!p.state.compareAndSet(state, Permit.EVICTED)) continue;
            evicted.closers.add(p.closer);
            p.releaseHeld();
            return true;
        }
        return false;
    }

    /** What closes the connections whose places were taken, once the lock is given back. */
    private static final class Evicted {
        final List<Runnable> closers = new ArrayList<>(0);
        int steps = STEPS;

        void close() {
            closers.forEach(Runnable::run);
        }
    }

    /**
     * The most that one connection may hold for data that is not acknowledged yet, of which it holds {@code mine}: a part of
     * the spare memory that is free beside it. So a single one has much, and with each that comes all have less; but there is
     * something left for the next, however many there are. Holds lock.
     */
    private long window(long mine) {
        return (limits.bytes() / 2 - (bytes - mine)) / (WINDOW_PART + 1);
    }

    /** One window has at most this part of what is free beside it: an eighth, which is a ninth of what the others leave. */
    private static final int WINDOW_PART = 8;

    /** {@return what a connection that holds {@code mine} may keep of it} */
    long windowKept(long mine) {
        lock.lock();
        try {
            return limits.bytes() == 0 ? mine : Math.clamp(window(mine), 0, mine);
        } finally {
            lock.unlock();
        }
    }

    /**
     * The memory for uploads to HTTP/3 servers ({@link UploadRoom}): an eighth of that for the clients' connections, beside it
     * and shared among clients alike; null without a limit.
     */
    DownstreamConnectionLimits uploads() {
        lock.lock();
        try {
            if (uploads == null && limits.bytes() > 0) {
                // (Windows get half of what there is.)
                int any = Integer.MAX_VALUE;
                uploads = new DownstreamConnectionLimits(new Limits(any, any, limits.bytes() / 4, limits.bytes() / 16, 0, 0, true));
            }
            return uploads;
        } finally {
            lock.unlock();
        }
    }

    /** Guarded by {@link #lock}. */
    private DownstreamConnectionLimits uploads;

    /**
     * What {@link #admit} decided for one connection. An admitted connection's permit gives back all
     * it holds on the first {@link #release()} only, however many of the connection's closing paths
     * call it.
     */
    static final class Permit {
        private final DownstreamConnectionLimits limits;
        private final Listener listener;
        /** Whose limits it counts against; none for the global ones alone. Guarded by the limits' lock, as what follows. */
        private Client[] client;
        private Refusal refusal;
        private long held;
        private boolean released;
        /** Since when it did nothing, as far as {@link #evict} has seen. */
        private long since;
        /** Closes the connection when its place is taken; until it is set, it is not. */
        private Runnable closer;
        /** Among {@link #idle}: only then is it told what it does. */
        private volatile boolean queued;
        private volatile boolean loggedIn;
        /** The place was taken: no request is let in any more. */
        private static final long EVICTED = -1;
        /** One request that ended, in {@link #state}; those in progress are counted below it. */
        private static final long ENDED = 1L << 24;
        /**
         * The requests in progress that were let in, and how many ended, so that whoever takes the place sees
         * that none came or went since it looked; or {@link #EVICTED}.
         */
        private final AtomicLong state = new AtomicLong();
        /** When a request ended, or was refused; written before {@link #state} says so. */
        private volatile long lastActive;
        /** Tells apart those that did something at the same time. Guarded by the limits' lock. */
        private long number;

        private Permit(DownstreamConnectionLimits limits, Listener listener, Client[] client, Refusal refusal, long held) {
            this.limits = limits;
            this.listener = listener;
            this.client = client;
            this.refusal = refusal;
            this.held = held;
            // A refused permit holds no slot: it is released already.
            this.released = refusal != null;
        }

        /** {@return whether the connection was admitted} */
        boolean admitted() {
            return refusal() == null;
        }

        /** {@return the limit that refused the connection, or that last refused it more memory; null for none} */
        Refusal refusal() {
            limits.lock.lock();
            try {
                return refusal;
            } finally {
                limits.lock.unlock();
            }
        }

        /** The connection's figures ({@link DownstreamConnectionLimits.Limits}). */
        Limits limits() {
            return limits.limits;
        }

        /** The connection may make room for another from now on: {@code closer} then closes it, and must not wait. */
        void evictable(Runnable closer) {
            limits.lock.lock();
            try {
                this.closer = closer;
            } finally {
                limits.lock.unlock();
            }
        }

        private static boolean inProgress(long state) {
            return (state & ENDED - 1) != 0;
        }

        /** The connection may be asked to make room from now on, unless its client is many. Holds lock. */
        private void queue() {
            if (client.length == 0 || released) return;
            queue(lastActive = limits.clock.getAsLong());
        }

        /** Its place in {@link #idle} is that of one that did something at {@code since}. Holds lock. */
        private void queue(long since) {
            unqueue();
            this.since = since;
            number = limits.numbers++;
            queued = true;
            limits.idle.add(this);
        }

        /** It may not any more. Holds lock. */
        private void unqueue() {
            if (!queued) return;
            queued = false;
            limits.idle.remove(this);
        }

        /**
         * The connection has a use from now on that no request shows, a tunnel's, and makes room for none.
         *
         * @return false if it has done so already, and is being closed
         */
        boolean keep() {
            limits.lock.lock();
            try {
                if (released) return false;
                unqueue();
                return true;
            } finally {
                limits.lock.unlock();
            }
        }

        /**
         * A login succeeded on the connection: its client is no stranger from now on.
         *
         * @param user who logged in; null if that has no name
         */
        void login(Object user) {
            if (loggedIn) return;
            limits.lock.lock();
            try {
                if (released) return;
                loggedIn = true;
                if (client.length == 0) return;
                Held of = limits.clients.get(client[0]);
                // (Without a name, each address is somebody.)
                Object who = user != null ? user : new Object();
                if (of.users.contains(who) || of.users.size() >= (user == null ? 1 : USERS)) return;
                List<Object> more = new ArrayList<>(of.users);
                more.add(who);
                User all = limits.users.computeIfAbsent(who, u -> new User());
                of.users = List.copyOf(more);
                all.connections += of.connections;
                all.bytes += of.bytes;
            } finally {
                limits.lock.unlock();
            }
        }

        /**
         * A request on the connection is let in: it is in progress until {@link #requestEnded}.
         *
         * @return false if the connection made room for another before, and is being closed
         */
        boolean requestLetIn() {
            for (long s; (s = state.get()) != EVICTED; ) if (state.compareAndSet(s, s + 1)) return true;
            return false;
        }

        /** A request on the connection is over, {@code letIn} or refused. */
        void requestEnded(boolean letIn) {
            if (queued) lastActive = limits.clock.getAsLong();
            for (long s; (s = state.get()) != EVICTED; ) {
                long over = s - (letIn ? 1 : 0) + ENDED;
                // (The count of those that ended begins anew before it would make a negative number.)
                if (state.compareAndSet(s, over < 0 ? over & ENDED - 1 : over)) return;
            }
        }

        /**
         * The connection's PROXY header named its client, or it came without one: it counts for {@code
         * address} from now on.
         *
         * @param header whether {@code address} is a header's: then it is one client even if it is a loopback one
         * @return whether the client may have it; if not, the connection is to be closed
         */
        boolean client(InetAddress address, boolean header) {
            boolean several = address == null || listener.crowd().test(address) && !(header && address.isLoopbackAddress());
            Client[] named = several || limits.limits.perClient() == 0 ? NOBODY : Client.at(address, limits.limits.shared());
            Evicted evicted = new Evicted();
            limits.lock.lock();
            try {
                if (released) return true;
                unqueue();
                limits.charge(client, -1, -held);
                limits.current--;
                refusal = limits.admissible(named, 1, held, evicted);
                limits.current++;
                limits.charge(refusal == null ? named : client, 1, held);
                if (refusal == null) client = named;
                queue();
                return refusal == null;
            } finally {
                limits.lock.unlock();
                evicted.close();
            }
        }

        /** Charges {@code n} bytes more, if there is room; a permit released already is charged nothing. */
        boolean take(long n) {
            return take(n, false);
        }

        /** {@link #take(long)} for what the connection cannot do without: others that wait make room for it. */
        boolean takeForConnection(long n) {
            return take(n, true);
        }

        private boolean take(long n, boolean evict) {
            Evicted evicted = new Evicted();
            limits.lock.lock();
            try {
                if (released) return true;
                // (Not its own place, as it may be the one that did nothing for longest.)
                boolean was = queued;
                if (evict && was) unqueue();
                Refusal none = evict ? limits.admissible(client, 0, n, evicted)
                        : limits.refusal(client, 0, n, limits.current, limits.bytes);
                if (evict && was) queue();
                if (none != null) {
                    refusal = none;
                    return false;
                }
                limits.charge(client, 0, n);
                held += n;
                return true;
            } finally {
                limits.lock.unlock();
                evicted.close();
            }
        }

        /**
         * Charges {@code n} bytes for what a connection can do without, a large receive window: only
         * while no more than half of the budget is in use with it, so that new connections find room.
         */
        boolean takeSpare(long n) {
            limits.lock.lock();
            try {
                if (released) return true;
                long all = limits.limits.bytes();
                if (all > 0) {
                    if (limits.bytes + n > all / 2) return false;
                    boolean stranger = client.length > 0 && limits.stranger(client[0]);
                    for (Client c : client) {
                        Held of = limits.clients.get(c);
                        if (of.bytes + n > limits.most(c, all, limits.bytes, limits.limits.clientBytes(), stranger) / 2) return false;
                    }
                }
                limits.charge(client, 0, n);
                held += n;
                return true;
            } finally {
                limits.lock.unlock();
            }
        }

        /**
         * Charges up to {@code n} bytes more for data that its peer has not acknowledged yet, of which the connection holds
         * {@code mine} already ({@link DownstreamConnectionLimits#window}).
         *
         * @return how many were taken
         */
        long takeWindow(long mine, long n) {
            limits.lock.lock();
            try {
                if (released) return 0;
                if (limits.limits.bytes() > 0) {
                    n = Math.min(n, limits.window(mine) - mine);
                    boolean stranger = client.length > 0 && limits.stranger(client[0]);
                    for (Client c : client) {
                        long most = limits.most(c, limits.limits.bytes(), limits.bytes, limits.limits.clientBytes(), stranger) / 2;
                        n = Math.min(n, most - limits.clients.get(c).bytes);
                    }
                    if (n <= 0) return 0;
                }
                limits.charge(client, 0, n);
                held += n;
                return n;
            } finally {
                limits.lock.unlock();
            }
        }

        /** Gives back {@code n} of the bytes taken. */
        void give(long n) {
            limits.lock.lock();
            try {
                if (released) return;
                limits.charge(client, 0, -n);
                held -= n;
            } finally {
                limits.lock.unlock();
            }
        }

        /** Admits the same client in {@code other}, for memory only: nobody makes room for it, nor it for others. */
        Permit in(DownstreamConnectionLimits other) {
            Client[] of;
            limits.lock.lock();
            try {
                of = client;
            } finally {
                limits.lock.unlock();
            }
            Permit permit = other.admit(of, listener, false);
            permit.keep();
            return permit;
        }

        /** {@return what the connection may keep of the {@code mine} it holds for unacknowledged data} */
        long windowKept(long mine) {
            limits.lock.lock();
            try {
                // (An intercepted connection inside a UDP flow may go on in another one, without the first one's place.)
                return released ? 0 : limits.windowKept(mine);
            } finally {
                limits.lock.unlock();
            }
        }

        /** Admits a tunnel in a stream of the connection, as a connection of the same client. */
        Permit tunnel() {
            Client[] of;
            limits.lock.lock();
            try {
                of = client;
            } finally {
                limits.lock.unlock();
            }
            Permit tunnel = limits.admit(of, listener, true);
            tunnel.keep();
            return tunnel;
        }

        /** Gives back all the connection holds, the first time only; does nothing for a refused connection. */
        void release() {
            limits.lock.lock();
            try {
                releaseHeld();
            } finally {
                limits.lock.unlock();
            }
        }

        /** {@link #release()}. Holds lock. */
        private void releaseHeld() {
            if (released) return;
            unqueue();
            released = true;
            closer = null;
            limits.current--;
            limits.charge(client, -1, -held);
            held = 0;
        }
    }
}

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
import java.util.Objects;
import java.util.TreeSet;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.LongPredicate;
import java.util.function.LongSupplier;
import java.util.function.Predicate;
import java.util.function.Supplier;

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
        PER_CLIENT_MEMORY,
        /** The file descriptors for clients are used up, by their connections and those to servers for them. */
        FILES,
        /** The client's share of them is. */
        PER_CLIENT_FILES;

        boolean perClient() {
            return this == PER_CLIENT || this == PER_CLIENT_MEMORY || this == PER_CLIENT_FILES;
        }
    }

    /**
     * What a listener makes of its clients' addresses.
     *
     * @param crowd the addresses that stand for many clients, whose connections count against the
     *     global limits alone
     * @param settings what {@code crowd} goes by at the moment: another object once that has changed
     */
    record Listener(Predicate<InetAddress> crowd, Supplier<?> settings) {
        static final Listener PLAIN = new Listener(a -> false);

        /** One whose {@code crowd} never changes. */
        Listener(Predicate<InetAddress> crowd) {
            this(crowd, () -> null);
        }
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
     * @param files the file descriptors for clients: one for each of their connections, and one for each connection to a
     *     server for them ({@link DownstreamConnectionLimits#files})
     */
    record Limits(int global, int perClient, long bytes, long clientBytes, long connectionBytes, long multiplexedBytes,
            boolean shared, long files) {

        Limits(int global, int perClient, long bytes, long clientBytes, long connectionBytes, long multiplexedBytes, boolean shared) {
            this(global, perClient, bytes, clientBytes, connectionBytes, multiplexedBytes, shared, 0);
        }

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
            // (A limit set by hand stands, with a server for each connection.)
            long files = all == 0 || descriptors <= 0 ? 0
                    : Math.max(descriptors - reserve(descriptors), global > 0 ? 2L * global : 0);
            return new Limits(all, client, bytes, clientBytes, connection, multiplexed, perClient < 0, files);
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
            return new Limits(Math.max(1, global - global / 4), perClient, bytes, clientBytes, connectionBytes, multiplexedBytes, shared, files);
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
        /** The connections to servers that count for the client ({@link Server}), by when they were found busy last. */
        final Servers servers = new Servers();
        /** The users whose logins succeeded on connections of the client's, {@link #USERS} at most; none for a stranger. */
        List<Object> users = List.of();
    }

    /** What the addresses hold that a user logged in from. */
    private static final class User {
        /** How many addresses have it among theirs. */
        int addresses;
        int connections;
        int servers;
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
    /** The users of {@link Held#users}; one leaves with the last. */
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
    /** The connections to servers that are open for clients, by when they were found busy last. Guarded by {@link #lock}. */
    private final Servers servers = new Servers();
    /** The client, or network, whose share refused last ({@link Refusal#perClient}). Guarded by {@link #lock}. */
    private Client refused;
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
        return admit(client(client, listener), listener, true).of(client);
    }

    /** {@link #admit}, but nobody makes room: {@code client} may be an address that somebody else made up. */
    Permit admitUnproven(InetAddress client, Listener listener) {
        return admit(client(client, listener), listener, false).of(client);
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
        Servers full = null;
        lock.lock();
        try {
            Refusal refusal = evict ? admissible(counted, 1, limits.connectionBytes(), evicted)
                    : refusal(counted, 1, limits.connectionBytes(), current, bytes);
            if (refusal == Refusal.FILES) full = servers;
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
            // (For the next: who accepts connections does not wait for one to be closed.)
            if (full != null && !full.knownBusy(clock.getAsLong())) {
                Servers of = full;
                Thread.ofVirtual().name("microproxy-close").start(() -> closeIdle(of, System.nanoTime() + CLOSING_NANOS));
            }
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
            if (refusal == Refusal.FILES) {
                // (With those who make room, an idle connection to a server of theirs or anybody's may go.)
                if (filesOwn(client, n) != null || !evict(evicted)) return refusal;
                refusal = refusal(client, n, more, current, bytes);
                continue;
            }
            int places = refusal == Refusal.GLOBAL ? Math.min(current, limits.global() - n) : current;
            long room = limits.bytes() == 0 ? bytes : Math.min(bytes, limits.bytes() - more);
            Refusal own = room < 0 ? refusal : refusal(client, n, more, places, room);
            if (own != null) return refusal;
            if (!evict(evicted)) return refusal;
            refusal = refusal(client, n, more, current, bytes);
        }
        return refusal;
    }

    /**
     * The file descriptors that so many connections of clients take, and so many to servers for them. A place among the
     * connections covers one to a server, open or not.
     */
    private static long files(long connections, long servers) {
        return connections + Math.max(connections, servers);
    }

    /** {@return the connections to servers that count for {@code client}} */
    int servers(InetAddress client) {
        lock.lock();
        try {
            Held held = clients.get(new Client(TunnelListener.key(client), 64, false));
            return held == null ? 0 : held.servers.size();
        } finally {
            lock.unlock();
        }
    }

    /** {@return whether a connection to a server was looked for in vain, for {@code client}, and none became idle since} For tests. */
    boolean knownBusy(InetAddress client) {
        lock.lock();
        try {
            Held held = clients.get(new Client(TunnelListener.key(client), 64, false));
            return held != null && held.servers.knownBusy(clock.getAsLong());
        } finally {
            lock.unlock();
        }
    }

    /** {@return what is wrong with the sums: those of the users and of the servers' clients are those of their parts; null for nothing} For tests. */
    String wrong() {
        lock.lock();
        try {
            Map<Object, long[]> sums = new HashMap<>();
            int held = 0;
            int toServers = 0;
            for (Map.Entry<Client, Held> e : clients.entrySet()) {
                Held h = e.getValue();
                if (h.connections < 0 || h.bytes < 0 || h.connections == 0 && h.servers.isEmpty()) return e + " holds " + h.connections + ", " + h.bytes;
                // (Networks hold what the clients in them do.)
                if (e.getKey().prefix() == 64) {
                    held += h.connections;
                    toServers += h.servers.size();
                }
                for (Object user : h.users) {
                    long[] sum = sums.computeIfAbsent(user, u -> new long[4]);
                    sum[0]++;
                    sum[1] += h.connections;
                    sum[2] += h.servers.size();
                    sum[3] += h.bytes;
                }
            }
            for (Server s : servers.all) {
                Permit p = s.place;
                if (p != null && (p.released || !p.servers.contains(s) || !Objects.equals(Server.first(p.client), Server.first(s.client)))) {
                    return "a connection to a server is not where its place is";
                }
            }
            if (held > current || toServers > servers.size()) return "clients hold " + held + " of " + current + ", " + toServers + " of " + servers.size();
            if (!sums.keySet().equals(users.keySet())) return "users " + users.keySet() + " are not " + sums.keySet();
            for (Map.Entry<Object, User> e : users.entrySet()) {
                User u = e.getValue();
                long[] sum = sums.get(e.getKey());
                if (!java.util.Arrays.equals(sum, new long[] {u.addresses, u.connections, u.servers, u.bytes})) {
                    return "a user has " + u.addresses + ", " + u.connections + ", " + u.servers + ", " + u.bytes + " and not " + java.util.Arrays.toString(sum);
                }
            }
            return null;
        } finally {
            lock.unlock();
        }
    }

    /**
     * {@return a connection to a server that clients share and that counts for one that has no request on it, while others do;
     * null for none} For tests.
     */
    String wrongShared() {
        List<Server> all;
        lock.lock();
        try {
            all = List.copyOf(servers.all);
        } finally {
            lock.unlock();
        }
        for (Server s : all) {
            s.usingLock.lock();
            try {
                Client counted = Server.first(s.client);
                if (counted != null && !s.released && !s.using.isEmpty() && !s.using.containsKey(counted)) {
                    return "one that " + s.using.keySet() + " use counts for " + counted;
                }
            } finally {
                s.usingLock.unlock();
            }
        }
        return null;
    }

    /** {@return whether nothing is held, and nobody remembered to hold anything} */
    boolean holdNothing() {
        lock.lock();
        try {
            return current == 0 && bytes == 0 && clients.isEmpty() && users.isEmpty() && servers.isEmpty() && idle.isEmpty();
        } finally {
            lock.unlock();
        }
    }

    /** {@return the connections to servers that are open for clients} */
    int servers() {
        lock.lock();
        try {
            return servers.size();
        } finally {
            lock.unlock();
        }
    }

    /**
     * The limit that {@code n} connections more, or {@code s} to servers, would break with {@code used} and {@code toServers}
     * in use; null for none. With {@code must} an eighth more than the client's share is in order, and a sixteenth more than all,
     * 256 at most: of what the proxy keeps for itself. Holds lock.
     */
    private Refusal filesRefusal(Client[] client, int n, int s, int used, int toServers, boolean must) {
        if (limits.files() == 0) return null;
        long inUse = files(used, toServers);
        long then = files(used + n, toServers + s);
        if (then > inUse && then > limits.files() + (must ? Math.min(limits.files() / 16, 256) : 0)) return Refusal.FILES;
        return filesShare(client, n, s, inUse, must);
    }

    /** {@link #filesRefusal}, of the client's own share alone, with {@code inUse} files in use. Holds lock. */
    private Refusal filesShare(Client[] client, int n, int s, long inUse, boolean must) {
        if (limits.files() == 0 || !limits.shared()) return null;
        boolean stranger = client.length > 0 && stranger(client[0]);
        for (Client c : client) {
            Held held = clients.get(c);
            int connections = held == null ? 0 : held.connections;
            int toServers = held == null ? 0 : held.servers.size();
            // (Whoever has no connection gets one, with one to a server; a place that moves may bring more than that.)
            if (c.awaitsHeader() || n > 0 && connections == 0 && s <= 1) continue;
            long mine = files(connections, toServers);
            long more = files(connections + n, toServers + s);
            long most = most(c, limits.files(), inUse, 0, stranger);
            if (more > mine && more > most + (must ? Math.max(1, most / 8) : 0)) {
                refused = c;
                return Refusal.PER_CLIENT_FILES;
            }
        }
        return null;
    }

    /** What a connection to a server over TLS holds besides, measured: its session, and the records it reads and writes. */
    static final long TLS_SERVER_BYTES = 24 * 1024;
    /** How many are looked at for an idle one, for one that is opened. */
    private static final int SERVER_STEPS = 256;

    /** For how long nobody looks for an idle one after that was in vain, unless one becomes idle. */
    private static final long BUSY_NANOS = TimeUnit.MILLISECONDS.toNanos(100);
    /** How long one that gives way has to close as it should: its last words may stand in a write that its server does not read. */
    private static final long CUT_NANOS = TimeUnit.MILLISECONDS.toNanos(100);
    /** For how long whoever needs the place of idle connections to servers waits for them to be closed, in all. */
    private static final long CLOSING_NANOS = TimeUnit.SECONDS.toNanos(1);

    /**
     * A connection to a server that is open for a client: from before its socket is connected until that is closed, whatever
     * becomes of the client's own connection. It counts for the address it was opened for. One that several clients share
     * counts for one that has a request on it, if any has: the one it counts for already, or else another.
     */
    static final class Server {
        private final DownstreamConnectionLimits limits;
        private final long bytes;
        /** Whose limits it counts against. Written under the limits' lock. */
        private volatile Client[] client;
        /** The {@link Held#servers} of {@link #client}. Written under the limits' lock. */
        private volatile List<Servers> countedIn = List.of();
        /** Whether it is idle, and has itself closed then. It waits for no more than its lock, for so many nanoseconds at most. */
        private volatile LongPredicate closeIfIdle = CLOSED;
        /** Its socket, which is closed if closing the connection takes too long; null for none. */
        private volatile CountedSocket socket;
        private final java.util.concurrent.CountDownLatch closed = new java.util.concurrent.CountDownLatch(1);
        /** Guarded by the limits' lock. */
        private boolean released;
        /**
         * The place whose alone it is, from before it is connected, and which takes it along where it goes ({@link Permit#move}).
         * Null once clients share it, or when that place is given back. Written under the limits' lock.
         */
        private volatile Permit place;
        private static final LongPredicate CLOSED = nanos -> false;
        /** Who has requests on it, and how many. Guarded by {@link #usingLock}. */
        private final Map<Client, Using> using = new HashMap<>(4);
        /** Taken before the limits' lock. (No monitor: a virtual thread that waits for that lock would keep its carrier.) */
        private final ReentrantLock usingLock = new ReentrantLock();

        /** The requests of one client on it. */
        static final class Using {
            private final Client[] client;
            int requests;

            Using(Client[] client) {
                this.client = client;
            }
        }

        private Server(DownstreamConnectionLimits limits, Client[] client, long bytes) {
            this.limits = limits;
            this.client = client;
            this.bytes = bytes;
        }

        private static Client first(Client[] client) {
            return client.length == 0 ? null : client[0];
        }

        void socket(CountedSocket socket) {
            this.socket = socket;
        }

        /** It is idle now: whoever found all busy looks again, at this one first. Costs a request that ends two reads or so. */
        void idle() {
            limits.servers.idle(this);
            for (Servers s : countedIn) s.idle(this);
        }

        /** From now on it may be closed while it is idle, for another. */
        void closeable(LongPredicate closeIfIdle) {
            limits.lock.lock();
            try {
                if (!released) this.closeIfIdle = closeIfIdle;
            } finally {
                limits.lock.unlock();
            }
        }

        /** The connection is {@code place}'s alone from now on, until it is another's. */
        void usedBy(Permit place) {
            if (place == null || place == this.place) return;
            limits.lock.lock();
            try {
                countFor(place.client);
                belongTo(place);
            } finally {
                limits.lock.unlock();
            }
        }

        /** It is {@code place}'s alone from now on; nobody's with null. Holds the limits' lock. */
        private void belongTo(Permit place) {
            if (this.place != null) this.place.servers.remove(this);
            // (One of other limits, an agent's, has none along.)
            this.place = place == null || released || place.released || place.limits != limits ? null : place;
            if (this.place == null) return;
            if (place.servers.isEmpty()) place.servers = new java.util.HashSet<>(4);
            place.servers.add(this);
        }

        /**
         * A request of {@code place}'s (null for nobody's) has a stream on it, until {@link #end}.
         *
         * @return whom it counts for, also if the place is another client's by then ({@link Permit#judgeAgain})
         */
        Using begin(Permit place) {
            if (place == null) return null;
            usingLock.lock();
            try {
                if (this.place != null) shared();
                Client[] of = place.client;
                Using u = using.computeIfAbsent(first(of), c -> new Using(of));
                u.requests++;
                countForOneUsing();
                return u;
            } finally {
                usingLock.unlock();
            }
        }

        void end(Using u) {
            if (u == null) return;
            usingLock.lock();
            try {
                if (--u.requests > 0) return;
                using.remove(first(u.client));
                countForOneUsing();
            } finally {
                usingLock.unlock();
            }
        }

        /** It counts for one who has requests on it, or for nobody if all of those have left. Holds {@link #usingLock}. */
        private void countForOneUsing() {
            if (using.isEmpty() || using.containsKey(first(client))) return;
            limits.lock.lock();
            try {
                Client[] of = NOBODY;
                for (Using u : using.values()) {
                    of = u.client;
                    if (limits.holds(of)) break;
                }
                countFor(of);
            } finally {
                limits.lock.unlock();
            }
        }

        /** It is for whoever has requests on it, from the first one on. */
        private void shared() {
            limits.lock.lock();
            try {
                belongTo(null);
            } finally {
                limits.lock.unlock();
            }
        }

        /** It counts for {@code of}, or for nobody if that has left meanwhile: it has nothing counted any more. */
        private void countFor(Client[] of) {
            if (Objects.equals(first(of), first(client))) return;
            limits.lock.lock();
            try {
                if (released) return;
                uncount();
                count(limits.holds(of) ? of : NOBODY);
            } finally {
                limits.lock.unlock();
            }
        }

        /** Holds the limits' lock. */
        private void count(Client[] of) {
            client = of;
            List<Servers> in = new ArrayList<>(of.length);
            for (Client c : of) in.add(limits.clients.get(c).servers);
            for (Servers s : in) s.add(this);
            countedIn = List.copyOf(in);
            if (of.length > 0) for (Object user : limits.clients.get(of[0]).users) limits.users.get(user).servers++;
            limits.charge(of, 0, bytes);
        }

        /** Holds the limits' lock. */
        private void uncount() {
            countedIn = List.of();
            if (client.length > 0) for (Object user : limits.clients.get(client[0]).users) limits.users.get(user).servers--;
            for (Client c : client) limits.clients.get(c).servers.remove(this);
            limits.charge(client, 0, -bytes);
        }

        /** The connection is closed, or was never made; once. */
        void release() {
            limits.lock.lock();
            try {
                if (released) return;
                released = true;
                belongTo(null);
                closeIfIdle = CLOSED; // (Whoever has the closed socket keeps nothing of its connection, nor of a client.)
                limits.servers.remove(this);
                uncount();
                closed.countDown();
            } finally {
                limits.lock.unlock();
            }
        }

        /** Waits for the connection, which is being closed; false if that takes longer than {@code left}. */
        private boolean awaitClosed(long left) {
            try {
                return closed.await(left, TimeUnit.NANOSECONDS);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return false;
            }
        }

        /** The connection may take no longer to close. */
        private void cut() {
            CountedSocket s = socket;
            if (closed.getCount() > 0 && s != null) Tls.closeQuietly(s);
        }
    }

    /**
     * The connections to servers that count together, by when they were found busy last. Guarded by the limits' lock, but for
     * what is remembered of a search in vain: a client that asks on and on, with all of its busy, costs others nothing much.
     */
    private static final class Servers {
        final java.util.LinkedHashSet<Server> all = new java.util.LinkedHashSet<>();
        /** Nobody looks for an idle one until {@link #again}, or until one says that it is idle. */
        private volatile boolean busy;
        /** The one that said so. */
        private volatile Server idle;
        private volatile long again;

        int size() {
            return all.size();
        }

        boolean isEmpty() {
            return all.isEmpty();
        }

        boolean add(Server s) {
            return all.add(s);
        }

        boolean remove(Server s) {
            if (idle == s) idle = null;
            return all.remove(s);
        }

        /** Whether a search was in vain just now, and none has said since that it is idle. */
        boolean knownBusy(long now) {
            return busy && now - again < 0;
        }

        void idle(Server s) {
            if (!busy) return;
            idle = s;
            busy = false;
        }
    }

    /** Whether {@code client} has an account, as nobody always has. Holds lock. */
    private boolean holds(Client[] client) {
        return client.length == 0 || clients.containsKey(client[0]);
    }

    /** {@link Permit#server}, for {@code place}. */
    private Server server(Permit place, long more, boolean must, Refusal[] why) {
        long by = System.nanoTime() + CLOSING_NANOS;
        for (int closed = 0; ; closed++) {
            Servers full;
            lock.lock();
            try {
                // (As it is now: the place may count for another than before the wait.)
                Client[] client = place.client;
                Client[] counted = holds(client) ? client : NOBODY;
                Refusal refusal = filesRefusal(counted, 0, 1, current, servers.size(), must);
                if (refusal == null && more > 0) refusal = refusal(counted, 0, more, current, bytes, must);
                if (refusal == null) {
                    Server server = new Server(this, counted, more);
                    servers.add(server);
                    server.count(counted);
                    server.belongTo(place);
                    return server;
                }
                why[0] = refusal;
                if (closed >= VICTIMS) return null;
                full = refusal.perClient() ? clients.get(refused).servers : servers;
            } finally {
                lock.unlock();
            }
            Server one = closeIdle(full, by);
            if (one == null) return null;
            // (It counts until its socket is closed.)
            if (!one.awaitClosed(by - System.nanoTime())) return null;
        }
    }

    /**
     * Has an idle one of {@code of} closed; null for none. Holds no lock while it asks: each has its own to say whether it is
     * idle, and closing gives it back. That lock is waited for, until {@code by}: whoever has it may be about to say that it is idle.
     */
    private Server closeIdle(Servers of, long by) {
        long now = clock.getAsLong();
        if (of.knownBusy(now)) return null;
        Server said = of.idle;
        of.idle = null;
        // (Before anybody is asked: one that is idle after it was asked says so.)
        of.again = now + BUSY_NANOS;
        of.busy = true;
        Server idle = said != null && said.closeIfIdle.test(by - System.nanoTime()) ? said : null;
        if (idle == null) {
            List<Server> looked = new ArrayList<>();
            lock.lock();
            try {
                for (Server s : of.all) {
                    if (looked.size() == SERVER_STEPS) break;
                    looked.add(s);
                }
            } finally {
                lock.unlock();
            }
            for (Server s : looked) {
                if (s.closeIfIdle.test(by - System.nanoTime())) {
                    idle = s;
                    break;
                }
            }
            if (idle == null && looked.size() == SERVER_STEPS) busy(looked);
        }
        if (idle == null) return null;
        // (What said so meanwhile was used last: the next search begins with those that were not for longest.)
        of.idle = null;
        of.busy = false;
        Server closing = idle;
        UpstreamConnectionLimits.schedule(closing::cut, CUT_NANOS);
        return idle;
    }

    /** {@code looked} were busy, all of them: others are looked at first the next time. */
    private void busy(List<Server> looked) {
        lock.lock();
        try {
            for (Server s : looked) {
                if (servers.all.remove(s)) servers.all.add(s);
                for (Servers in : s.countedIn) if (in.all.remove(s)) in.all.add(s);
            }
        } finally {
            lock.unlock();
        }
    }

    /** The limit that {@code n} connections and {@code more} bytes would break with {@code used} and {@code taken} in use; null for none. Holds lock. */
    private Refusal refusal(Client[] client, int n, long more, int used, long taken) {
        return refusal(client, n, more, used, taken, false);
    }

    /** With {@code must} a sixteenth more than all the memory is in order, and an eighth more than the client's share. Holds lock. */
    private Refusal refusal(Client[] client, int n, long more, int used, long taken, boolean must) {
        // (One whose PROXY header is to come may be one too many: who makes room for whom shows with it.)
        boolean unnamed = client.length > 0 && client[0].awaitsHeader();
        if (n > 0) {
            Refusal files = filesRefusal(client, n, 0, used, servers.size(), false);
            if (files != null) return files;
        }
        long places = limits.global() + (unnamed ? (limits.global() + 15L) / 16 : 0);
        if (n > 0 && limits.global() > 0 && used >= places) return Refusal.GLOBAL;
        if (more > 0 && limits.bytes() > 0 && taken + more > limits.bytes() + (unnamed || must ? limits.bytes() / 16 : 0)) return Refusal.MEMORY;
        return share(client, n, more, used, taken, must);
    }

    /** {@link #refusal}, of the client's own share of connections and memory alone. Holds lock. */
    private Refusal share(Client[] client, int n, long more, int used, long taken, boolean must) {
        boolean stranger = client.length > 0 && stranger(client[0]);
        for (Client c : client) {
            Held held = clients.get(c);
            long connections = held == null ? 0 : held.connections;
            long mine = held == null ? 0 : held.bytes;
            if (n > 0 && connections > 0 && connections + n > most(c, limits.global(), used, limits.perClient(), stranger)) {
                refused = c;
                return Refusal.PER_CLIENT;
            }
            if (more > 0 && limits.bytes() > 0 && (!limits.shared() || mine + more > limits.one())) {
                long most = most(c, limits.bytes(), taken + more - 1, limits.clientBytes(), stranger);
                if (mine + more > (must ? most + most / 8 : most)) {
                    refused = c;
                    return Refusal.PER_CLIENT_MEMORY;
                }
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

    /** Whether the client's own share would refuse {@code n} connections though there were files. Holds lock. */
    private Refusal filesOwn(Client[] client, int n) {
        Refusal own = filesRefusal(client, n, 0, 0, 0, false);
        return own == Refusal.FILES ? null : own;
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
                    && (limits.bytes() == 0 || all.bytes < limits.bytes() / 4)
                    && (limits.files() == 0 || files(all.connections, all.servers) < limits.files() / 4)) return false;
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
                for (Object user : held.users) users.computeIfAbsent(user, u -> new User()).addresses++;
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
            if (held.connections <= 0 && held.servers.isEmpty()) {
                clients.remove(c);
                for (Object user : held.users) if (--users.get(user).addresses == 0) users.remove(user);
                if (!held.users.isEmpty()) known.put(c, new Known(held.users, clock.getAsLong()));
            }
        }
    }

    private void count(Object user, int n, long more) {
        User all = users.get(user);
        all.connections += n;
        all.bytes += more;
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
        private volatile Client[] client;
        private Refusal refusal;
        private long held;
        private boolean released;
        /** Since when it did nothing, as far as {@link #evict} has seen. */
        private long since;
        /** Closes the connection when its place is taken; until it is set, it is not. */
        private Runnable closer;
        /** Among {@link #idle}: only then is it told what it does. */
        private volatile boolean queued;
        /** It has a use that no request shows ({@link #keep}): never among {@link #idle} again. */
        private boolean kept;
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
        /** What {@link #client} was judged by, and whether a PROXY header said it; null for what is not judged so. */
        private InetAddress address;
        private boolean header;
        /** The places of the tunnels in the connection's streams ({@link #tunnel}). */
        private java.util.Set<Permit> tunnels = java.util.Set.of();
        /** The connections to servers that are its alone ({@link Server#place}). */
        private java.util.Set<Server> servers = java.util.Set.of();
        /** The place of the connection whose stream it is a tunnel in; null for one of a connection. */
        private Permit in;

        private Permit(DownstreamConnectionLimits limits, Listener listener, Client[] client, Refusal refusal, long held) {
            this.limits = limits;
            this.listener = listener;
            this.client = client;
            this.refusal = refusal;
            this.held = held;
            // A refused permit holds no slot: it is released already.
            this.released = refusal != null;
        }

        private Permit of(InetAddress address) {
            limits.lock.lock();
            try {
                this.address = address;
            } finally {
                limits.lock.unlock();
            }
            return this;
        }

        /** Whether it is one of {@code of}'s. */
        boolean isOf(DownstreamConnectionLimits of) {
            return limits == of;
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
                kept = true;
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
                all.addresses++;
                of.users = List.copyOf(more);
                all.connections += of.connections;
                all.bytes += of.bytes;
                all.servers += of.servers.size();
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
            while (true) {
                Object settings = listener.settings().get();
                Client[] named = judged(address, header);
                Evicted evicted = new Evicted();
                limits.lock.lock();
                try {
                    if (released) return true;
                    if (listener.settings().get() != settings) continue;
                    this.address = address;
                    this.header = header;
                    unqueue();
                    limits.charge(client, -1, -held);
                    limits.current--;
                    refusal = limits.admissible(named, 1, held, evicted);
                    limits.current++;
                    limits.charge(refusal == null ? named : client, 1, held);
                    if (refusal == null) client = named;
                    for (Server s : servers) s.countFor(client);
                    queue();
                    return refusal == null;
                } finally {
                    limits.lock.unlock();
                    evicted.close();
                }
            }
        }

        /** Run, with {@link Tls#TEST_HOOKS}, as an address was judged, before the place counts for whom it stands for. */
        static volatile Runnable placeJudged;

        /** Not to be called under the lock: it goes through all the networks that the settings in use name. */
        private Client[] judged(InetAddress address, boolean header) {
            boolean several = address == null || listener.crowd().test(address) && !(header && address.isLoopbackAddress());
            Client[] client = several || limits.limits.perClient() == 0 ? NOBODY : Client.at(address, limits.limits.shared());
            Runnable hook = placeJudged;
            if (Tls.TEST_HOOKS && hook != null) hook.run();
            return client;
        }

        /** What came of {@link #judgeAgain}. */
        enum Again { SAME, MOVED, BEYOND_ITS_SHARE }

        /**
         * Whom the connection's address stands for may be another than when it was judged, as a reload trusts other proxies:
         * then all that the connection and the tunnels in its streams hold counts for that one from now on. It does so even
         * where that is more than the client's share: the connection is there. Then it is to take no new requests.
         */
        Again judgeAgain() {
            while (true) {
                InetAddress by;
                boolean said;
                limits.lock.lock();
                try {
                    by = address;
                    said = header;
                } finally {
                    limits.lock.unlock();
                }
                if (by == null) return Again.SAME;
                Object settings = listener.settings().get();
                Client[] now = judged(by, said);
                limits.lock.lock();
                try {
                    if (released) return Again.SAME;
                    // (A reload's judgment may have come between, and its settings: an older one is not put over it.)
                    if (address != by || listener.settings().get() != settings) continue;
                    if (Objects.equals(Server.first(now), Server.first(client))) return Again.SAME;
                    return moveWithTunnels(now) ? Again.MOVED : Again.BEYOND_ITS_SHARE;
                } finally {
                    limits.lock.unlock();
                }
            }
        }

        /** {@link #move}, with the tunnels in its streams, and those in the streams of sessions in them. Holds lock. */
        private boolean moveWithTunnels(Client[] now) {
            boolean room = move(now);
            for (Permit tunnel : tunnels) room &= tunnel.moveWithTunnels(now);
            return room;
        }

        /** Has what the place holds count for {@code now}. Returns whether that has room for it. Holds lock. */
        private boolean move(Client[] now) {
            boolean waits = queued;
            unqueue();
            int others = limits.servers.size() - servers.size();
            long theirs = 0;
            for (Server s : servers) theirs += s.bytes;
            limits.charge(client, -1, -held);
            limits.current--;
            // (All together hold what they held before, so only the client's own share is asked for: whether there is room for
            // anybody does not matter to a place that is there.)
            Refusal own = limits.filesShare(now, 1, servers.size(), files(limits.current, others), false);
            if (own == null) own = limits.share(now, 1, held + theirs, limits.current, limits.bytes - theirs, false);
            limits.current++;
            limits.charge(now, 1, held);
            client = now;
            for (Server s : servers) s.countFor(now);
            // (Who logged in on it is said again with the next request: the client is no stranger then.)
            loggedIn = false;
            // (One of nobody's was not told what it does; a tunnel's place makes room for nobody.)
            if (waits || in == null && !kept) queue();
            return own == null;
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

        /** Whether the client may have one more connection to a server, with no other closed for it. */
        boolean roomForServer(boolean tls) {
            limits.lock.lock();
            try {
                Client[] counted = client.length > 0 && limits.clients.containsKey(client[0]) ? client : NOBODY;
                return limits.filesRefusal(counted, 0, 1, limits.current, limits.servers.size(), false) == null
                        && (!tls || limits.limits.bytes() == 0
                        || limits.refusal(counted, 0, TLS_SERVER_BYTES, limits.current, limits.bytes) == null);
            } finally {
                limits.lock.unlock();
            }
        }

        /**
         * Counts a connection to a server for the client, which an idle one gives way to if need be.
         *
         * @param tls whether it speaks TLS
         * @param must whether it is for a request that had one, as for a retry: a little more than the room there is, then
         * @return null without room, which {@link #refusal} says more of
         */
        Server server(boolean tls, boolean must) {
            Refusal[] why = new Refusal[1];
            Server server = limits.server(this, tls && limits.limits.bytes() > 0 ? TLS_SERVER_BYTES : 0, must, why);
            if (server == null) {
                limits.lock.lock();
                try {
                    refusal = why[0];
                } finally {
                    limits.lock.unlock();
                }
            }
            return server;
        }

        /** Run, with {@link Tls#TEST_HOOKS}, as a tunnel has its place and does not go along with its connection's yet. */
        static volatile Runnable tunnelAdmitted;

        /** Whether a tunnel's place came to a client that has no room for it: its connection moved just as it was admitted. */
        private boolean beyond;

        boolean beyondItsShare() {
            return beyond;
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
            Runnable hook = tunnelAdmitted;
            if (Tls.TEST_HOOKS && hook != null) hook.run();
            limits.lock.lock();
            try {
                if (tunnel.released) return tunnel;
                // (It goes where the connection's own place goes, also if that has moved meanwhile.)
                tunnel.in = this;
                if (tunnels.isEmpty()) tunnels = new java.util.HashSet<>();
                tunnels.add(tunnel);
                if (!Objects.equals(Server.first(tunnel.client), Server.first(client))) tunnel.beyond = !tunnel.move(client);
            } finally {
                limits.lock.unlock();
            }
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
            if (in != null) in.tunnels.remove(this);
            // (One that is open still counts on for the client, until another's has it.)
            for (Server s : servers) s.place = null;
            servers = java.util.Set.of();
            limits.current--;
            limits.charge(client, -1, -held);
            held = 0;
        }
    }
}

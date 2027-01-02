package org.microproxy.impl;

import java.net.InetSocketAddress;
import java.net.UnknownHostException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CancellationException;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Executor;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.SynchronousQueue;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.LongAdder;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.BiPredicate;
import java.util.function.LongSupplier;
import java.util.function.Supplier;
import org.microproxy.DefaultHostResolver;
import org.microproxy.DestinationPolicy;
import org.microproxy.HostResolver;
import org.microproxy.dns.DnssecHostResolver;

/**
 * The proxy's resolver, whose lookups for requests run on threads of their own. The JDK's lookup is a
 * native call: on a virtual thread it holds the carrier thread until the DNS server answers, and
 * the JDK has at most 256 of those for the whole proxy. A user's resolver may do the same. So they
 * run on platform threads; those of the {@link DnssecHostResolver}, which waits on sockets, on virtual ones.
 *
 * <p>Nor can the JDK's lookup be cut short. Its request stops waiting after {@link #limitNanos}, or
 * at its own duration limit ({@link #within}) if that is sooner, while the lookup goes on and counts:
 *
 * <ul>
 *   <li>a name has one lookup at a time, which every request for it waits for;
 *   <li>{@link Bounds} says how many run or wait for one client, for the IPv6 networks it is in and for
 *       all clients, and keeps places for names of the configuration that no client can take. A client
 *       may start one while it has fewer than its bound, and fewer than are free. One more waits, or is
 *       refused at once ({@link TooManyLookups}). It has every name that a request of its waits for,
 *       whoever asked for it first; for all clients together a lookup counts once;
 *   <li>a name whose lookup had no answer in time is not looked up again until {@link #againNanos}
 *       later: until then its requests fail at once, unless the lookup ends after all. This
 *       remembers running lookups only, so it is bounded as they are; and the time a lookup waited
 *       behind its client's others does not count, so no client can bring it on a name that answers.
 * </ul>
 *
 * <p>A request that waits for a name another client asked for, whose lookup has yet to begin, can
 * have it begin on its own account. A lookup nobody waits for any more is interrupted, which ends
 * it if its resolver heeds that.
 *
 * <p>It is behind the destination guard, whose scopes are the calling thread's: only the lookup
 * itself runs elsewhere. A platform thread (a health check's) holds no carrier: without a limit its
 * lookup runs on itself. A user's own resolver is asked for an address too: only the JDK's and the
 * DNSSEC one are known to look nothing up for it.
 */
final class TimedLookups implements HostResolver {

    /**
     * How many lookups there may be, running and in all (running or waiting to).
     *
     * @param client one client's: many names at once for a browser or a crawler, yet a small part of all
     * @param networks the clients' of one IPv6 /56 together, which a home or a customer may have whole,
     *     and of one /48, which a site may: less for the first, so that it leaves its neighbours some
     * @param clients all clients' together
     * @param configured of names of the configuration, on top of the clients'
     */
    record Bounds(Bound client, List<Bound> networks, Bound clients, Bound configured) {
        /** 256 run in all: as many as could before each had a platform thread, for want of carriers. */
        static final Bounds DEFAULT = new Bounds(new Bound(32, 512), List.of(new Bound(48, 768), new Bound(64, 1024)),
                new Bound(192, 3072), new Bound(64, 1024));
    }

    /** @param running how many run at once; @param all how many run or wait to */
    record Bound(int running, int all) {}

    /**
     * Whose a lookup is.
     *
     * @param id anything with an equality
     * @param networks the IPv6 /56 and /48 it is in, likewise; empty for none
     */
    record Asker(Object id, List<Object> networks) {
        /** For names of the configuration: equal to nobody's, whatever a user is called. */
        static final Asker CONFIGURED = new Asker(new Object(), List.of());
    }

    /** The system's resolver asks the second DNS server after 5 seconds: long enough to hear from it. */
    private static final long LIMIT_NANOS = TimeUnit.SECONDS.toNanos(10);
    private static final long AGAIN_NANOS = TimeUnit.SECONDS.toNanos(5);

    /** A lookup refused at once: as many as may be are in progress. */
    static final class TooManyLookups extends UnknownHostException {
        TooManyLookups(String host) {
            super(host + ": not looked up, too many lookups are in progress");
        }
    }

    /** How long a request waits for a name. Changed by tests. */
    volatile long limitNanos = LIMIT_NANOS;
    /** How long a name that had no answer in time is left alone. Changed by tests. */
    volatile long againNanos = AGAIN_NANOS;
    /** Changed by tests. */
    volatile Bounds bounds = Bounds.DEFAULT;

    private final HostResolver resolver;
    private final boolean jdk;
    /** Whether an address is known to need no lookup. */
    private final boolean knowsAddresses;
    /** Whose lookup the calling thread's is. */
    private final Supplier<Asker> clientOfThread;
    /** Whether a name (on a port) the calling thread looks up is of the configuration, not a client's choice. */
    private final BiPredicate<String, Integer> configured;
    /** Whose the calling thread's lookups are instead ({@link #onBehalfOf}); unset for none. */
    private final ScopedState<Asker> behalf = ScopedState.create();
    /** How long the calling thread's lookups may take, in nanoseconds, asked as each begins; unset for no limit. */
    private final ScopedState<LongSupplier> limit = ScopedState.create();
    /** Never more threads than lookups that run, but for one that is just done. */
    private final ExecutorService pool = new ThreadPoolExecutor(0, Integer.MAX_VALUE, 5, TimeUnit.SECONDS,
            new SynchronousQueue<>(), Thread.ofPlatform().daemon().inheritInheritableThreadLocals(false)
                    .name("microproxy-lookup-", 0).factory());

    private final Executor threads;

    final ReentrantLock lock = new ReentrantLock();
    // Guarded by the lock:
    /** The networks of IPv6 clients that have lookups. */
    private final Map<Object, Account> networks = new HashMap<>();
    /** By what is looked up: the lookup requests for it wait for, or the one without an answer in time. */
    private final Map<Object, Flight<?>> flights = new HashMap<>();
    /** Those with a lookup that runs or waits, the one served longest ago first. */
    private final Map<Asker, Client> clients = new LinkedHashMap<>();
    private final Account all = new Account();
    private final Account ofConfiguration = new Account();
    private boolean closed;

    final LongAdder attempts = new LongAdder();
    final LongAdder successes = new LongAdder();
    final LongAdder failures = new LongAdder();
    final LongAdder timeouts = new LongAdder();
    final LongAdder overflows = new LongAdder();

    /** What a client, a network or all of them have. */
    private static final class Account {
        int running;
        /** Those that run and those waited for. */
        int all;
        /** For a network, its clients known. */
        int clients;

        boolean mayRun(Bound bound) {
            return running < bound.running();
        }

        boolean mayWait(Bound bound) {
            return all < bound.all();
        }
    }

    private static final class Client {
        final Asker asker;
        final Account own = new Account();
        final List<Account> networks;
        /** The clients' in all, or those of the configuration: which each lookup is in once. */
        final Account total;
        /** The lookups its requests wait for that have yet to begin, its own and others'. */
        final Set<Flight<?>> waiting = new LinkedHashSet<>();

        Client(Asker asker, Account total, List<Account> networks) {
            this.asker = asker;
            this.total = total;
            this.networks = networks;
        }

        void running(int more) {
            total.running += more;
            own.running += more;
            for (Account n : networks) n.running += more;
            all(more);
        }

        void all(int more) {
            own.all += more;
            for (Account n : networks) n.all += more;
        }

        void waitsFor(Flight<?> flight) {
            if (waiting.add(flight)) all(1);
        }

        void waitsNoMore(Flight<?> flight) {
            if (waiting.remove(flight)) all(-1);
        }
    }

    /** What is looked up. */
    @FunctionalInterface
    private interface Lookup<T> {
        T run() throws UnknownHostException;
    }

    private static final class Flight<T> {
        final Object name;
        final Lookup<T> lookup;
        final CompletableFuture<T> result = new CompletableFuture<>();
        // Guarded by the lookups' lock:
        /** Where it counts as one of all: {@link Client#total} of the client that asked first. */
        final Account pool;
        /** Once it runs, the client it counts as running for. */
        Client runner;
        /** Until it runs, the clients whose requests wait for it, and how many of them. */
        final Map<Client, Integer> waiters = new LinkedHashMap<>();
        int requests;
        /** It counts no more: it is over, or never began. */
        boolean ended;
        long began;
        boolean timedOut;
        /** Guards {@link #thread}: a thread is interrupted for the lookup it runs, not for its next one. */
        final ReentrantLock threadLock = new ReentrantLock();
        Thread thread;
        boolean interrupted;

        Flight(Object name, Lookup<T> lookup, Account pool) {
            this.name = name;
            this.lookup = lookup;
            this.pool = pool;
        }
    }

    /**
     * @param client whose lookup the calling thread's is
     * @param configured whether a name it looks up is of the configuration
     */
    TimedLookups(HostResolver resolver, Supplier<Asker> client, BiPredicate<String, Integer> configured) {
        this.resolver = resolver;
        this.jdk = resolver.getClass() == DefaultHostResolver.class;
        this.knowsAddresses = jdk || resolver instanceof DnssecHostResolver;
        this.threads = resolver instanceof DnssecHostResolver
                ? task -> Thread.ofVirtual().name("microproxy-lookup").start(task) : pool;
        this.clientOfThread = client;
        this.configured = configured;
    }

    /**
     * {@return what bounds the calling thread's lookups by {@code left}, and by what bounds them now}
     *
     * @param left the nanoseconds left, {@link Long#MAX_VALUE} for no limit
     */
    ScopedState.Within alsoWithin(LongSupplier left) {
        return limit.given(() -> {
            LongSupplier own = limit.orNull();
            return own == null ? left : () -> Math.min(own.getAsLong(), left.getAsLong());
        });
    }

    /**
     * {@return what bounds the calling thread's lookups by {@code left}, whatever bounds them now}
     *
     * @param left the nanoseconds left, {@link Long#MAX_VALUE} for no limit
     */
    ScopedState.Within within(LongSupplier left) {
        return limit.with(left);
    }

    /** What {@link #resolve} looks up; the JDK's answer is the same for every port. */
    private record Name(String host, int port) {}

    @Override
    public InetSocketAddress resolve(String host, int port) throws UnknownHostException {
        if (knowsAddresses && DestinationPolicy.parseLiteral(host) != null) return resolver.resolve(host, port);
        // (Names are the same in either case.)
        InetSocketAddress found = find(new Name(host.toLowerCase(Locale.ROOT), jdk ? 0 : port), host, asker(host, port), () -> resolver.resolve(host, port));
        if (!jdk || found.getPort() == port) return found;
        return new InetSocketAddress(found.getAddress(), port);
    }

    /** What {@link #resolveAll} looks up: an answer of another kind than {@link #resolve}'s. */
    private record AllOf(Name name) {}

    @Override
    public List<InetSocketAddress> resolveAll(String host, int port) throws UnknownHostException {
        if (knowsAddresses && DestinationPolicy.parseLiteral(host) != null) return resolver.resolveAll(host, port);
        List<InetSocketAddress> found = find(new AllOf(new Name(host.toLowerCase(Locale.ROOT), jdk ? 0 : port)), host,
                asker(host, port), () -> resolver.resolveAll(host, port));
        // (A request that asked for another port may have begun the lookup.)
        return jdk ? found.stream().map(a -> new InetSocketAddress(a.getAddress(), port)).toList() : found;
    }

    /** {@return what has the calling thread's lookups count for {@code asker}: for a thread that serves a request's} */
    ScopedState.Within onBehalfOf(Asker asker) {
        return behalf.with(asker);
    }

    /** {@return whose the calling thread's lookups are, but for names of the configuration} */
    Asker client() {
        Asker other = behalf.orNull();
        return other != null ? other : clientOfThread.get();
    }

    private Asker asker(String host, int port) {
        return configured.test(host, port) ? Asker.CONFIGURED : client();
    }

    /** What {@code lookup} finds, or the lookup of the same {@code name} in progress. */
    private <T> T find(Object name, String host, Asker asker, Lookup<T> lookup) throws UnknownHostException {
        // (Unset for what no request waits for: no limit.)
        LongSupplier left = limit.orNull();
        long own = left == null ? Long.MAX_VALUE : left.getAsLong();
        if (own == Long.MAX_VALUE && !Thread.currentThread().isVirtual()) return lookup.run();
        if (own <= 0) throw tooLate(host);
        Flight<T> flight;
        Client client;
        long most;
        lock.lock();
        try {
            if (closed) throw new UnknownHostException(host + ": the proxy is stopping");
            if (ClientWaits.ended()) throw clientLeft(host);
            client = client(asker);
            try {
                flight = join(name, host, lookup, client);
            } finally {
                forgetIdle(client);
            }
            most = flight.runner == null ? limitNanos : limitNanos - (System.nanoTime() - flight.began);
        } finally {
            lock.unlock();
        }
        try {
            return ClientWaits.get(flight.result, Math.min(own, most));
        } catch (ExecutionException | CancellationException e) {
            // (A CancellationException of the lookup's own comes as it is, not as a cause.)
            switch (e instanceof ExecutionException ? e.getCause() : e) {
                case UnknownHostException x -> throw x;
                case RuntimeException x -> throw x;
                case Error x -> throw x;
                case Throwable x -> throw new IllegalStateException(x);
            }
        } catch (TimeoutException e) {
            throw own <= most ? tooLate(host) : noAnswer(host);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new UnknownHostException(host + ": interrupted during its lookup");
        } catch (ClientConnection.ClientFailure e) {
            // (Whoever asked sees that from ClientWaits too.)
            throw clientLeft(host);
        } finally {
            leave(flight, client);
        }
    }

    /** Holds the lock. */
    private Client client(Asker asker) {
        Client known = clients.get(asker);
        if (known != null) return known;
        List<Account> in = new ArrayList<>();
        for (Object network : asker.networks()) in.add(networks.computeIfAbsent(network, n -> new Account()));
        for (Account network : in) network.clients++;
        Client client = new Client(asker, asker.equals(Asker.CONFIGURED) ? ofConfiguration : all, List.copyOf(in));
        clients.put(asker, client);
        return client;
    }

    private static UnknownHostException tooLate(String host) {
        return new UnknownHostException(host + ": not looked up within the request's duration limit");
    }

    private static UnknownHostException clientLeft(String host) {
        return new UnknownHostException(host + ": not looked up for a client that left");
    }

    private static UnknownHostException noAnswer(String host) {
        return new UnknownHostException(host + ": its lookup had no answer in time");
    }

    /** The lookup of {@code name} to wait for: one in progress, or a new one. Holds the lock. */
    @SuppressWarnings("unchecked") // (One name is looked up one way.)
    private <T> Flight<T> join(Object name, String host, Lookup<T> lookup, Client client) throws UnknownHostException {
        Flight<T> flight = (Flight<T>) flights.get(name);
        if (flight != null && overdue(flight)) {
            if (System.nanoTime() - flight.began < limitNanos + againNanos) throw noAnswer(host);
            flight = null; // (It goes on, and counts, under no name.)
        }
        boolean waits = flight != null && (flight.runner != null || client.waiting.contains(flight));
        if (!waits && !(mayWait(client) && (flight != null || mayAdd(client)))) {
            overflows.increment();
            throw new TooManyLookups(host);
        }
        if (flight == null) {
            flight = new Flight<>(name, lookup, client.total);
            flights.put(name, flight);
            client.total.all++;
        }
        flight.requests++;
        if (flight.runner == null) {
            flight.waiters.merge(client, 1, Integer::sum);
            client.waitsFor(flight);
            if (mayRun(client)) begin(flight, client);
        }
        return flight;
    }

    /** Whether the lookup had its time and no answer. Holds the lock. */
    private boolean overdue(Flight<?> flight) {
        return flight.runner != null && System.nanoTime() - flight.began >= limitNanos;
    }

    private boolean mayRun(Client client) {
        Bounds b = bounds;
        if (client.total == ofConfiguration) return client.total.mayRun(b.configured());
        for (int i = 0; i < client.networks.size(); i++) {
            if (!client.networks.get(i).mayRun(b.networks().get(i))) return false;
        }
        return client.own.mayRun(b.client()) && client.own.running < b.clients().running() - client.total.running;
    }

    /** Whether {@code client} may have one more, itself: a lookup that others wait for too, say. */
    private boolean mayWait(Client client) {
        Bounds b = bounds;
        if (client.total == ofConfiguration) return true;
        for (int i = 0; i < client.networks.size(); i++) {
            if (!client.networks.get(i).mayWait(b.networks().get(i))) return false;
        }
        return client.own.mayWait(b.client());
    }

    /** Whether there may be one more in all, asked for by {@code client}. */
    private boolean mayAdd(Client client) {
        Bounds b = bounds;
        return client.total == ofConfiguration ? client.total.mayWait(b.configured())
                : client.own.all < b.clients().all() - client.total.all;
    }

    /** Runs {@code flight} on {@code client}'s account. Holds the lock. */
    private void begin(Flight<?> flight, Client client) {
        flight.runner = client;
        client.running(1);
        flight.began = System.nanoTime();
        unqueue(flight);
        attempts.increment();
        try {
            threads.execute(() -> run(flight));
        } catch (RejectedExecutionException | OutOfMemoryError e) { // (No thread could be made: as if none were free.)
            end(flight);
            overflows.increment();
            flight.result.completeExceptionally(new TooManyLookups("a name"));
        }
    }

    /** No client waits for {@code flight} to begin any more. Holds the lock. */
    private void unqueue(Flight<?> flight) {
        for (Client c : flight.waiters.keySet()) {
            c.waitsNoMore(flight);
            forgetIdle(c);
        }
        flight.waiters.clear();
    }

    private void forgetIdle(Client client) {
        if (client.own.all > 0 || !clients.remove(client.asker, client)) return;
        for (int i = 0; i < client.networks.size(); i++) {
            if (--client.networks.get(i).clients == 0) networks.remove(client.asker.networks().get(i));
        }
    }

    /** Gives back what {@code flight} counts for, once. Holds the lock. */
    private void end(Flight<?> flight) {
        if (flight.ended) return;
        flight.ended = true;
        flights.remove(flight.name, flight);
        flight.pool.all--;
        if (flight.runner != null) {
            flight.runner.running(-1);
            forgetIdle(flight.runner);
        }
    }

    private <T> void run(Flight<T> flight) {
        T found = null;
        Throwable failure = null;
        flight.threadLock.lock();
        flight.thread = Thread.currentThread();
        if (flight.interrupted) flight.thread.interrupt();
        flight.threadLock.unlock();
        try {
            found = flight.lookup.run();
        } catch (Throwable e) {
            failure = e;
        }
        flight.threadLock.lock();
        flight.thread = null;
        flight.threadLock.unlock();
        Thread.interrupted();
        // (Over before its result is seen: a request that begins then looks the name up again.)
        lock.lock();
        try {
            end(flight);
            if (!flight.timedOut) (failure == null ? successes : failures).increment();
            beginNext();
        } finally {
            lock.unlock();
        }
        if (failure == null) flight.result.complete(found);
        else flight.result.completeExceptionally(failure);
    }

    /** Begins what there is room for, a client after the other. Holds the lock. */
    private void beginNext() {
        while (!closed) {
            Client next = null;
            for (Client c : clients.values()) {
                if (!c.waiting.isEmpty() && mayRun(c)) {
                    next = c;
                    break;
                }
            }
            if (next == null) return;
            clients.remove(next.asker);
            clients.put(next.asker, next);
            begin(next.waiting.iterator().next(), next);
        }
    }

    /** A request waits no more. The last one ends the lookup, if it has yet to begin or heeds an interrupt. */
    private void leave(Flight<?> flight, Client client) {
        lock.lock();
        try {
            flight.requests--;
            if (flight.ended) return;
            if (flight.waiters.computeIfPresent(client, (c, n) -> n == 1 ? null : n - 1) == null) {
                client.waitsNoMore(flight);
                forgetIdle(client);
            }
            if (overdue(flight) && !flight.timedOut) {
                flight.timedOut = true;
                timeouts.increment();
            }
            if (flight.requests > 0) return;
            if (flight.runner == null) {
                unqueue(flight);
                end(flight);
                return;
            }
            if (jdk) return; // (It heeds none, and may yet answer the next request.)
            // (An overdue one keeps its name while it runs.)
            if (!overdue(flight)) flights.remove(flight.name, flight);
        } finally {
            lock.unlock();
        }
        // (Not under the lock: an interrupt closes a channel the thread waits on, which may take a while.)
        flight.threadLock.lock();
        try {
            flight.interrupted = true;
            if (flight.thread != null) flight.thread.interrupt();
        } finally {
            flight.threadLock.unlock();
        }
    }

    /** {@return the lookups that run now, those whose requests have given up among them} */
    int running() {
        lock.lock();
        try {
            return all.running + ofConfiguration.running;
        } finally {
            lock.unlock();
        }
    }

    /** {@return the lookups that wait for others to end} */
    int waiting() {
        lock.lock();
        try {
            return all.all + ofConfiguration.all - all.running - ofConfiguration.running;
        } finally {
            lock.unlock();
        }
    }

    /** {@return the requests that wait for {@code host} (for tests)} */
    int requests(String host, int port) {
        lock.lock();
        try {
            Flight<?> f = flights.get(new Name(host.toLowerCase(Locale.ROOT), jdk ? 0 : port));
            return f == null ? 0 : f.requests;
        } finally {
            lock.unlock();
        }
    }

    /** {@return those that have a lookup, or wait for one (for tests)} */
    List<Asker> clients() {
        lock.lock();
        try {
            return List.copyOf(clients.keySet());
        } finally {
            lock.unlock();
        }
    }

    /** {@return how many networks have clients here (for tests)} */
    int networks() {
        lock.lock();
        try {
            return networks.size();
        } finally {
            lock.unlock();
        }
    }

    /** Ends the lookups that wait to run, interrupts the others, and refuses any more. */
    void close() {
        List<Flight<?>> waiting = new ArrayList<>();
        lock.lock();
        try {
            closed = true;
            for (Flight<?> f : List.copyOf(flights.values())) {
                if (f.runner != null) continue;
                waiting.add(f);
                unqueue(f);
                end(f);
            }
        } finally {
            lock.unlock();
        }
        for (Flight<?> f : waiting) f.result.completeExceptionally(new UnknownHostException("the proxy is stopping"));
        pool.shutdownNow();
    }
}

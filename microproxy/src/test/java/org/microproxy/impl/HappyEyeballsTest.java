package org.microproxy.impl;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.net.ConnectException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.NoRouteToHostException;
import java.net.Socket;
import java.net.SocketAddress;
import java.net.SocketException;
import java.net.SocketTimeoutException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.microproxy.DestinationPolicy;
import org.microproxy.TestSupport;

/**
 * The race of a name's addresses ({@link HappyEyeballs}), with sockets that connect, fail or hang as
 * a test says. A test that says the delay is an hour shows what happens without it; one with a delay
 * of 10 ms waits for what the delay brings about, never for a time.
 */
@Timeout(60)
class HappyEyeballsTest {

    private static final long NEVER = TimeUnit.HOURS.toMillis(1);
    private static final long SOON = 10;

    /** What a connect to an address does. */
    private enum Does { CONNECT, REFUSE, HANG, NO_ROUTE }

    /** Addresses that do as told, and what was done with each. */
    private static final class Net implements HappyEyeballs.Dial {
        final Map<InetSocketAddress, Does> does = new ConcurrentHashMap<>();
        final List<InetSocketAddress> tried = new CopyOnWriteArrayList<>();
        /** How many addresses must have been tried before one is: for attempts beside each other, whose threads start in any order. */
        final Map<InetSocketAddress, Integer> after = new ConcurrentHashMap<>();
        final List<Fake> sockets = new CopyOnWriteArrayList<>();
        final Set<InetSocketAddress> denied = ConcurrentHashMap.newKeySet();
        final Map<InetSocketAddress, Thread> threads = new ConcurrentHashMap<>();
        final List<Integer> timeouts = new CopyOnWriteArrayList<>();

        @Override
        public Socket open() {
            Fake socket = new Fake(this);
            sockets.add(socket);
            return socket;
        }

        @Override
        public void judge(InetSocketAddress address) throws DestinationDeniedException {
            if (denied.contains(address)) {
                throw new DestinationDeniedException(
                        DestinationPolicy.Verdict.denied(DestinationPolicy.Reason.OWN_PLATFORM), "denied");
            }
        }

        void awaitTried(int count) {
            TestSupport.eventually(count + " addresses tried", () -> tried.size() == count);
        }

        /** Every socket but {@code winner} (null for none) is closed, or is as its connect returns. */
        void assertClosedBut(Socket winner) {
            for (Fake s : sockets) {
                if (s != winner) TestSupport.eventually("a losing socket is closed", s::isClosed);
            }
            if (winner != null) assertFalse(winner.isClosed());
        }
    }

    private static class Fake extends Socket {
        private final Net net;
        private final CountDownLatch closed = new CountDownLatch(1);

        Fake(Net net) {
            this.net = net;
        }

        @Override
        public void connect(SocketAddress endpoint, int timeout) throws IOException {
            InetSocketAddress to = (InetSocketAddress) endpoint;
            Integer before = net.after.get(to);
            if (before != null) TestSupport.eventually("the ones before are tried", () -> net.tried.size() >= before);
            net.threads.put(to, Thread.currentThread());
            net.timeouts.add(timeout);
            net.tried.add(to);
            switch (net.does.getOrDefault(to, Does.CONNECT)) {
                case CONNECT -> {
                    if (isClosed()) throw new SocketException("Socket closed");
                }
                case REFUSE -> throw new ConnectException("Connection refused");
                case NO_ROUTE -> throw new NoRouteToHostException("No route to host");
                case HANG -> {
                    try {
                        if (timeout == 0) closed.await();
                        else if (!closed.await(timeout, TimeUnit.MILLISECONDS)) throw new SocketTimeoutException("Connect timed out");
                    } catch (InterruptedException e) {
                        // (As a virtual thread's socket: closed, the thread still interrupted.)
                        Thread.currentThread().interrupt();
                        throw new SocketException("Closed by interrupt");
                    }
                    throw new SocketException("Socket closed");
                }
            }
        }

        @Override
        public void close() throws IOException {
            super.close();
            closed.countDown();
        }
    }

    private static InetSocketAddress at(String address) {
        try {
            return new InetSocketAddress(InetAddress.getByName(address), 443);
        } catch (IOException e) {
            throw new AssertionError(e);
        }
    }

    private static final InetSocketAddress A4 = at("192.0.2.1");
    private static final InetSocketAddress B4 = at("192.0.2.2");
    private static final InetSocketAddress C4 = at("192.0.2.3");
    private static final InetSocketAddress A6 = at("2001:db8::1");
    private static final InetSocketAddress B6 = at("2001:db8::2");

    private final Net net = new Net();
    private final AtomicLong now = new AtomicLong();
    private final AtomicBoolean gone = new AtomicBoolean();

    private static HappyEyeballs.Addresses name(InetSocketAddress... all) {
        return HappyEyeballs.Addresses.of("db.test", 443, List.of(all));
    }

    private HappyEyeballs.Race race(HappyEyeballs eyeballs, InetSocketAddress... all) {
        return eyeballs.race(name(all), net, gone::get);
    }

    private static CompletableFuture<Object> later(HappyEyeballs.Race race, int timeout, Thread[] thread) {
        CompletableFuture<Object> result = new CompletableFuture<>();
        thread[0] = Thread.ofVirtual().start(() -> {
            try {
                result.complete(race.connect(timeout));
            } catch (Throwable e) {
                result.complete(e);
            }
        });
        return result;
    }

    // --- the order ---------------------------------------------------------------------------

    @Test
    void theFamiliesTakeTurnsFromTheResolversFirst() {
        HappyEyeballs h = new HappyEyeballs(NEVER);
        assertEquals(List.of(A4, A6, B4, C4), h.order(name(A4, B4, C4, A6)));
        assertEquals(List.of(A4, A6, B4, B6), h.order(name(A4, B4, C4, A6, B6)), "four at most");
        assertEquals(List.of(A6, A4, B6), h.order(name(A6, B6, A4)));
        assertEquals(List.of(A4, B4), h.order(name(A4, B4, A4)), "each once");
        assertEquals(List.of(A4), new HappyEyeballs(0).order(name(A4, B4)), "off");
        InetSocketAddress[] many = new InetSocketAddress[100];
        Arrays.setAll(many, i -> at("198.51.100." + i));
        assertEquals(Arrays.asList(many).subList(0, HappyEyeballs.MAX_ADDRESSES), h.order(name(many)));
    }

    /** What is remembered changes who begins, and not that the families take turns: a dead family costs one delay. */
    @Test
    void theFamiliesTakeTurnsFromARememberedAddressToo() throws Exception {
        HappyEyeballs h = new HappyEyeballs(NEVER, now::get);
        net.does.put(A6, Does.REFUSE);
        assertEquals(B6, connected(race(h, A6, B6)));
        assertEquals(List.of(B6, A4, A6, B4), h.order(name(A6, B6, A4, B4)));
        HappyEyeballs other = new HappyEyeballs(NEVER, now::get);
        assertEquals(A4, connected(race(other, A6, A4)));
        assertEquals(List.of(A4, A6, B4, B6), other.order(name(A6, B6, A4, B4)));
    }

    // --- the race ----------------------------------------------------------------------------

    @Test
    void aFirstAddressThatAnswersIsTheOnlyOneTriedAndOnTheCallersThread() throws Exception {
        HappyEyeballs.Race race = race(new HappyEyeballs(NEVER), A4, A6);
        Socket socket = race.connect(0);
        assertSame(net.sockets.getFirst(), socket);
        assertEquals(List.of(A4), net.tried);
        assertSame(Thread.currentThread(), net.threads.get(A4));
        assertEquals(A4, race.address());
    }

    @Test
    void anAddressThatFailsHasTheNextOneTriedAtOnceOnTheSameThread() throws Exception {
        net.does.put(A4, Does.REFUSE);
        net.does.put(A6, Does.NO_ROUTE);
        HappyEyeballs.Race race = race(new HappyEyeballs(NEVER), A4, A6, B4);
        Socket socket = race.connect(0);
        assertEquals(List.of(A4, A6, B4), net.tried);
        assertSame(Thread.currentThread(), net.threads.get(B4));
        assertEquals(B4, race.address());
        net.assertClosedBut(socket);
    }

    @Test
    void anAddressThatHangsHasTheNextOneTriedBesideItAfterTheDelay() throws Exception {
        net.does.put(A4, Does.HANG);
        net.does.put(A6, Does.HANG);
        net.after.putAll(Map.of(A6, 1, B4, 2));
        HappyEyeballs.Race race = race(new HappyEyeballs(SOON), A4, A6, B4);
        Socket socket = race.connect(0);
        assertEquals(List.of(A4, A6, B4), net.tried);
        assertTrue(net.threads.get(B4).isVirtual());
        assertEquals(B4, race.address());
        net.assertClosedBut(socket);
    }

    @Test
    void theFirstToConnectWinsThoughItWasTriedFirst() throws Exception {
        // A4 hangs until A6 was tried, then connects.
        HappyEyeballs.Race race = new HappyEyeballs(SOON).race(name(A4, A6), new HappyEyeballs.Dial() {
            @Override
            public Socket open() {
                Fake s = new Fake(net) {
                    @Override
                    public void connect(SocketAddress to, int timeout) throws IOException {
                        if (to.equals(A4)) {
                            net.awaitTried(1);
                            net.tried.add(A4);
                            return;
                        }
                        super.connect(to, timeout);
                    }
                };
                net.sockets.add(s);
                return s;
            }

            @Override
            public void judge(InetSocketAddress address) {}
        }, () -> false);
        net.does.put(A6, Does.HANG);
        Socket socket = race.connect(0);
        assertSame(net.sockets.getFirst(), socket);
        assertEquals(A4, race.address());
        net.assertClosedBut(socket);
    }

    /** Each is judged again right before its connect: none is connected to, and it was no failure to connect. */
    @Test
    void whatConnectionsOverHttp2HaveInCommon() {
        String isolation = new String("direct|TLS");
        org.junit.jupiter.api.Assertions.assertSame(isolation, new Http2Origins.Key(isolation, "app.test:443").apart(), "the text alone without groups");
        org.microproxy.Group red = new org.microproxy.Group("red");
        assertEquals(new Http2Origins.Key(isolation, red, "a.test:1").apart(), new Http2Origins.Key(isolation, red, "b.test:1").apart());
        org.junit.jupiter.api.Assertions.assertNotEquals(new Http2Origins.Key(isolation, red, "a.test:1").apart(),
                new Http2Origins.Key(isolation, new org.microproxy.Group("blue"), "a.test:1").apart());
    }

    @Test
    void whatAnAddressIsRememberedBy() {
        InetSocketAddress at = new InetSocketAddress("127.0.0.1", 1);
        assertEquals("app.test:1", HappyEyeballs.Addresses.of("App.test", 1, List.of(at)).name(), "the text alone without groups");
        org.microproxy.Group red = new org.microproxy.Group("red");
        assertEquals(new HappyEyeballs.Name(red, "app.test:1"), HappyEyeballs.Addresses.of(red, "App.test", 1, List.of(at)).name());
    }

    @Test
    void allRefusedRightBeforeTheirConnect() throws Exception {
        DestinationDeniedException denied = new DestinationDeniedException(
                DestinationPolicy.Verdict.denied(DestinationPolicy.Reason.ANOTHER_GROUP), "denied");
        HappyEyeballs.Dial dial = new HappyEyeballs.Dial() {
            @Override
            public Socket open() {
                return net.open();
            }

            @Override
            public void judge(InetSocketAddress address) { }

            @Override
            public void now(InetSocketAddress address) throws IOException {
                throw denied;
            }
        };
        for (HappyEyeballs.Addresses of : List.of(name(A4), name(A4, A6))) {
            assertSame(denied, assertThrows(IOException.class, () -> new HappyEyeballs(SOON).race(of, dial, () -> false).connect(0)));
        }
        assertEquals(List.of(), net.tried);
        net.assertClosedBut(null);
    }

    @Test
    void aRefusedAddressIsSkippedAndNotNamed() throws Exception {
        net.does.put(A4, Does.REFUSE);
        net.denied.add(A6);
        HappyEyeballs.Race race = race(new HappyEyeballs(NEVER), A4, A6, B4);
        race.connect(0);
        assertEquals(List.of(A4, B4), net.tried);

        net.does.put(B4, Does.REFUSE);
        IOException e = assertThrows(ConnectException.class, () -> race(new HappyEyeballs(NEVER), A4, A6, B4).connect(0));
        assertEquals("none of 2 addresses of db.test:443 answered: 192.0.2.1:443 (Connection refused),"
                + " 192.0.2.2:443 (Connection refused)", e.getMessage());
        // With no other address allowed, the failure is the one it was.
        e = assertThrows(ConnectException.class, () -> race(new HappyEyeballs(NEVER), A4, A6).connect(0));
        assertEquals("Connection refused", e.getMessage());
    }

    @Test
    void theFailureIsOfTheLastOnesKind() {
        net.does.put(A4, Does.REFUSE);
        net.does.put(A6, Does.NO_ROUTE);
        HappyEyeballs.Race race = race(new HappyEyeballs(NEVER), A4, A6);
        IOException e = assertThrows(NoRouteToHostException.class, () -> race.connect(0));
        assertTrue(e.getMessage().contains("192.0.2.1:443 (Connection refused), [2001:db8:0:0:0:0:0:1]:443 (No route"), e.getMessage());
        assertInstanceOf(NoRouteToHostException.class, e.getCause());
        assertEquals(A6, race.address());
        net.assertClosedBut(null);
    }

    @Test
    void theTimeoutIsForAllAddresses() {
        for (InetSocketAddress a : List.of(A4, A6, B4)) net.does.put(a, Does.HANG);
        net.after.putAll(Map.of(A6, 1, B4, 2));
        HappyEyeballs h = new HappyEyeballs(SOON);
        assertThrows(SocketTimeoutException.class, () -> race(h, A4, A6, B4).connect(1000));
        List<Integer> each = net.timeouts;
        assertTrue(each.getFirst() <= 1001, each.toString());
        for (int i = 1; i < each.size(); i++) assertTrue(each.get(i) <= each.get(i - 1), each.toString());
        assertTrue(each.getLast() <= 1001 - SOON, "the last had what was left: " + each);
        net.assertClosedBut(null);
        // Nothing was learned from it.
        assertEquals(List.of(A4, A6, B4), h.order(name(A4, B4, A6)));
    }

    /** Judging an address, and opening its socket, take from the time for all. */
    @Test
    void noAddressIsConnectedToWhenTheTimeIsOver() {
        net.does.put(A4, Does.REFUSE);
        HappyEyeballs h = new HappyEyeballs(NEVER, now::get);
        HappyEyeballs.Dial slow = new Slow(() -> now.addAndGet(TimeUnit.SECONDS.toNanos(5)), () -> { });
        assertThrows(ConnectException.class, () -> h.race(name(A4, A6), slow, gone::get).connect(5000));
        assertEquals(List.of(A4), net.tried);
        net.assertClosedBut(null);
    }

    /** One that connects as the time is over is too late, and is closed. */
    @Test
    void aLateWinnerIsNone() {
        net.does.put(A4, Does.REFUSE);
        HappyEyeballs h = new HappyEyeballs(NEVER, now::get);
        HappyEyeballs.Dial slow = new Slow(() -> { }, () -> now.addAndGet(TimeUnit.SECONDS.toNanos(5)));
        assertThrows(ConnectException.class, () -> h.race(name(A4, A6), slow, gone::get).connect(5000));
        assertEquals(List.of(A4, A6), net.tried);
        net.assertClosedBut(null);
    }

    /** {@link #net}, with something that happens as an address is judged, and as one connects. */
    private final class Slow implements HappyEyeballs.Dial {
        private final Runnable judging;
        private final Runnable connecting;

        Slow(Runnable judging, Runnable connecting) {
            this.judging = judging;
            this.connecting = connecting;
        }

        @Override
        public Socket open() {
            Fake socket = new Fake(net) {
                @Override
                public void connect(SocketAddress endpoint, int timeout) throws IOException {
                    super.connect(endpoint, timeout);
                    connecting.run();
                }
            };
            net.sockets.add(socket);
            return socket;
        }

        @Override
        public void judge(InetSocketAddress address) {
            judging.run();
        }
    }

    /** Sockets that share a local port come one after the other, each with its part of the time, and none beside another. */
    @Test
    void addressesWithOneLocalPortAreTriedOneAfterTheOther() throws Exception {
        net.does.put(A4, Does.HANG);
        net.does.put(A6, Does.HANG);
        AtomicBoolean held = new AtomicBoolean();
        HappyEyeballs.Dial onePort = new HappyEyeballs.Dial() {
            @Override
            public Socket open() throws IOException {
                if (!held.compareAndSet(false, true)) throw new java.net.BindException("Address already in use");
                Fake socket = new Fake(net) {
                    @Override
                    public void close() throws IOException {
                        if (!isClosed()) held.set(false);
                        super.close();
                    }
                };
                net.sockets.add(socket);
                return socket;
            }

            @Override
            public void judge(InetSocketAddress address) { }

            @Override
            public boolean oneAtATime() {
                return true;
            }
        };
        HappyEyeballs h = new HappyEyeballs(1, now::get); // (Were there a delay, it would be over long before an attempt is.)
        HappyEyeballs.Race race = h.race(name(A4, A6, B4), onePort, gone::get);
        race.connect(150);
        assertEquals(B4, race.address());
        assertEquals(List.of(A4, A6, B4), net.tried);
        assertEquals(List.of(50, 75, 150), net.timeouts);
        assertEquals(1, Set.copyOf(net.threads.values()).size());
    }

    /** A client whose addresses are all silent has its own places for attempts beside others, not everybody's. */
    @Test
    void aClientLeavesPlacesForOthers() throws Exception {
        for (InetSocketAddress a : List.of(A4, A6, B4, B6)) net.does.put(a, Does.HANG);
        HappyEyeballs h = new HappyEyeballs(SOON);
        List<CompletableFuture<Object>> all = new ArrayList<>();
        List<HappyEyeballs.Race> races = new ArrayList<>();
        int most = HappyEyeballs.MAX_BESIDE_OF[0];
        for (int i = 0; i < most; i++) {
            HappyEyeballs.Race race = h.race(name(A4, A6, B4, B6), by("greedy"), () -> false);
            races.add(race);
            all.add(later(race, 0, new Thread[1]));
        }
        // (Each has its first address, and all of them together the client's places.)
        net.awaitTried(2 * most);
        HappyEyeballs.Race other = h.race(name(A4, C4), by("other"), () -> false);
        assertEquals(C4, connected(other));
        assertEquals(2 * most + 2, net.tried.size(), "the greedy one got no more");
        races.forEach(HappyEyeballs.Race::cancel);
        for (CompletableFuture<Object> f : all) assertInstanceOf(ClientConnection.ClientFailure.class, f.get(30, TimeUnit.SECONDS));
        TestSupport.eventually("every place is given back", () -> h.clientsBeside() == 0);
    }

    /** {@link #net}, for a client. */
    private HappyEyeballs.Dial by(String client) {
        return new HappyEyeballs.Dial() {
            @Override
            public Socket open() {
                return net.open();
            }

            @Override
            public void judge(InetSocketAddress address) { }

            @Override
            public TimedLookups.Asker client() {
                return new TimedLookups.Asker(client, List.of());
            }
        };
    }

    @Test
    void anInterruptEndsEveryAttempt() throws Exception {
        for (InetSocketAddress a : List.of(A4, A6)) net.does.put(a, Does.HANG);
        Thread[] thread = new Thread[1];
        CompletableFuture<Object> result = later(race(new HappyEyeballs(SOON), A4, A6), 0, thread);
        net.awaitTried(2);
        thread[0].interrupt();
        assertInstanceOf(IOException.class, result.get(20, TimeUnit.SECONDS));
        net.assertClosedBut(null);
    }

    /** An interrupt closes the socket it finds: that is no failed address, after which the next one has its turn. */
    @Test
    void anInterruptIsNoFailedAddress() throws Exception {
        net.does.put(A4, Does.HANG);
        Thread[] thread = new Thread[1];
        CompletableFuture<Object> result = later(race(new HappyEyeballs(NEVER), A4, A6), 0, thread);
        net.awaitTried(1);
        thread[0].interrupt();
        assertInstanceOf(java.io.InterruptedIOException.class, result.get(20, TimeUnit.SECONDS));
        assertEquals(List.of(A4), net.tried);
        net.assertClosedBut(null);
    }

    @Test
    void anInterruptOfACallerWhoseOwnAttemptFailedEndsTheOthers() throws Exception {
        // The caller tries A4 until A6 is tried beside it, then waits for that one.
        CountDownLatch fail = new CountDownLatch(1);
        net.does.put(A6, Does.HANG);
        HappyEyeballs.Race race = new HappyEyeballs(SOON).race(name(A4, A6), new HappyEyeballs.Dial() {
            @Override
            public Socket open() {
                Fake s = new Fake(net) {
                    @Override
                    public void connect(SocketAddress to, int timeout) throws IOException {
                        if (!to.equals(A4)) {
                            super.connect(to, timeout);
                            return;
                        }
                        net.awaitTried(1);
                        fail.countDown();
                        throw new ConnectException("Connection refused");
                    }
                };
                net.sockets.add(s);
                return s;
            }

            @Override
            public void judge(InetSocketAddress address) {}
        }, () -> false);
        Thread[] thread = new Thread[1];
        CompletableFuture<Object> result = later(race, 0, thread);
        assertTrue(fail.await(20, TimeUnit.SECONDS));
        thread[0].interrupt();
        assertInstanceOf(java.io.InterruptedIOException.class, result.get(20, TimeUnit.SECONDS));
        net.assertClosedBut(null);
    }

    @Test
    void aClientThatLeavesEndsEveryAttempt() throws Exception {
        for (InetSocketAddress a : List.of(A4, A6)) net.does.put(a, Does.HANG);
        HappyEyeballs h = new HappyEyeballs(SOON);
        CompletableFuture<Object> result = later(race(h, A4, A6), 0, new Thread[1]);
        net.awaitTried(2);
        gone.set(true); // (asked after each delay, though no address is left)
        assertInstanceOf(ClientConnection.ClientFailure.class, result.get(20, TimeUnit.SECONDS));
        net.assertClosedBut(null);

        gone.set(false);
        net.tried.clear();
        HappyEyeballs.Race cancelled = race(new HappyEyeballs(NEVER), A4, A6);
        result = later(cancelled, 0, new Thread[1]);
        net.awaitTried(1);
        cancelled.cancel();
        assertInstanceOf(ClientConnection.ClientFailure.class, result.get(20, TimeUnit.SECONDS));
        assertEquals(List.of(A4), net.tried);
        net.assertClosedBut(null);
    }

    @Test
    void theOtherAddressesAreJudgedInTheCallersScopes() throws Exception {
        net.does.put(A4, Does.HANG);
        ScopedState<String> scope = ScopedState.create();
        List<String> judged = new ArrayList<>();
        HappyEyeballs.Dial dial = new HappyEyeballs.Dial() {
            @Override
            public Socket open() {
                return net.open();
            }

            @Override
            public void judge(InetSocketAddress address) {
                judged.add(address + " in " + scope.orElse(null));
            }

            @Override
            public ScopedState.Within asHere() {
                return scope.with(scope.get());
            }
        };
        scope.with("the exchange").run(() -> new HappyEyeballs(SOON).race(name(A4, A6), dial, () -> false).connect(0));
        assertEquals(List.of(A6 + " in the exchange"), judged);
    }

    // --- a hostile answer --------------------------------------------------------------------

    /** Hundreds of addresses, refused ones among them: few are tried, whether they fail or hang, and no refused one. */
    @Test
    void anAnswerWithHundredsOfAddressesMakesFewConnections() {
        InetSocketAddress[] many = new InetSocketAddress[500];
        Arrays.setAll(many, i -> at("198.51." + i / 250 + "." + i % 250));
        net.after.put(many[2], 1);
        for (Does does : List.of(Does.REFUSE, Does.HANG)) {
            net.tried.clear();
            net.sockets.clear();
            for (int i = 0; i < many.length; i++) {
                net.does.put(many[i], does);
                if (i % 2 == 1) net.denied.add(many[i]);
            }
            assertThrows(IOException.class, () -> race(new HappyEyeballs(SOON), many).connect(1000));
            assertEquals(List.of(many[0], many[2]), net.tried);
            assertEquals(2, net.sockets.size());
            net.assertClosedBut(null);
        }
    }

    /** Requests for names whose addresses never answer take a bounded number of threads and sockets beside their own. */
    @Test
    void attemptsBesideOthersAreBoundedOverAllRequests() throws Exception {
        for (InetSocketAddress a : List.of(A4, A6)) net.does.put(a, Does.HANG);
        HappyEyeballs h = new HappyEyeballs(SOON, System::nanoTime, 2);
        List<HappyEyeballs.Race> races = new ArrayList<>();
        for (int i = 0; i < 5; i++) {
            HappyEyeballs.Race race = race(h, A4, A6);
            races.add(race);
            later(race, 0, new Thread[1]);
        }
        net.awaitTried(7);
        // A race without a place still goes on to the next address when one fails, and connects.
        net.does.put(B4, Does.REFUSE);
        assertEquals(C4, connected(race(h, B4, C4)));
        assertEquals(2, net.tried.stream().filter(A6::equals).count(), "no more than the places");
        // Places come back: the others' next addresses are tried then.
        races.forEach(HappyEyeballs.Race::cancel);
        net.does.put(A4, Does.HANG);
        net.does.put(A6, Does.CONNECT);
        assertEquals(A6, connected(race(h, A4, A6)));
    }

    private static InetSocketAddress connected(HappyEyeballs.Race race) throws IOException {
        race.connect(0);
        return race.address();
    }

    // --- what is remembered ------------------------------------------------------------------

    @Test
    void theAddressThatWonIsTriedFirstForAWhile() throws Exception {
        net.does.put(A4, Does.REFUSE);
        HappyEyeballs h = new HappyEyeballs(NEVER, now::get);
        race(h, A4, A6).connect(0);
        net.tried.clear();
        now.addAndGet(HappyEyeballs.REMEMBERED_NANOS - 1);
        race(h, A4, A6).connect(0);
        assertEquals(List.of(A6), net.tried);
        // It winning again does not prolong that: the resolver's first is tried again.
        now.addAndGet(1);
        net.does.put(A4, Does.CONNECT);
        net.tried.clear();
        race(h, A4, A6).connect(0);
        assertEquals(List.of(A4), net.tried);
    }

    @Test
    void itIsRememberedOnlyWhileTheNameHasIt() throws Exception {
        net.does.put(A4, Does.REFUSE);
        HappyEyeballs h = new HappyEyeballs(NEVER, now::get);
        race(h, A4, A6).connect(0);
        assertEquals(List.of(A4, B6), h.order(name(A4, B6)), "it is not one of the name's any more");
        assertEquals(List.of(A4, A6), h.order(HappyEyeballs.Addresses.of("other.test", 443, List.of(A4, A6))));
        assertEquals(List.of(A4, A6), h.separate().order(name(A4, A6)), "another resolver's name");
        assertEquals(List.of(A6, A4), h.order(name(A4, A6)));
    }

    @Test
    void theFirstAddressIsForgivenAsItWins() throws Exception {
        net.does.put(A4, Does.REFUSE);
        HappyEyeballs h = new HappyEyeballs(NEVER, now::get);
        race(h, A4, A6).connect(0);
        net.does.put(A4, Does.CONNECT);
        net.does.put(A6, Does.REFUSE);
        race(h, A4, A6).connect(0);
        assertEquals(List.of(A4, A6), h.order(name(A4, A6)));
    }

    @Test
    void anAttemptThatWasEndedTeachesNothing() throws Exception {
        net.does.put(A4, Does.HANG);
        net.does.put(A6, Does.HANG);
        HappyEyeballs h = new HappyEyeballs(SOON, now::get);
        CompletableFuture<Object> result = later(race(h, A4, A6), 0, new Thread[1]);
        net.awaitTried(2);
        gone.set(true);
        assertInstanceOf(IOException.class, result.get(20, TimeUnit.SECONDS));
        assertEquals(List.of(A4, A6), h.order(name(A4, A6)));
    }

    @Test
    void aBoundedNumberOfNamesIsRemembered() throws Exception {
        net.does.put(A4, Does.REFUSE);
        HappyEyeballs h = new HappyEyeballs(NEVER, now::get);
        for (int i = 0; i <= HappyEyeballs.MAX_REMEMBERED; i++) {
            h.race(HappyEyeballs.Addresses.of(i + ".test", 443, List.of(A4, A6)), net, () -> false).connect(0);
        }
        assertEquals(1, h.rememberedNames());
    }
}

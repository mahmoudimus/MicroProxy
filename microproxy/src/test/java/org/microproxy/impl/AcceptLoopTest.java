package org.microproxy.impl;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketException;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Consumer;
import java.util.function.Supplier;
import java.util.logging.Handler;
import java.util.logging.LogRecord;
import java.util.logging.Logger;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.microproxy.HttpProxyServerBootstrap;
import org.microproxy.InvertingProxyOptions;
import org.microproxy.RelayOptions;
import org.microproxy.TestBootstrap;
import org.microproxy.TestSupport;
import org.microproxy.TunnelTokens;

/**
 * A listener whose accept fails, as every one does while the process has no file descriptor left,
 * goes on accepting afterwards, does not fill the log meanwhile, and makes {@code /ready} fail.
 */
class AcceptLoopTest {

    /** A socket whose accept fails while {@link #failure} is set, a connection waiting or not. */
    private static final class Failing extends ServerSocket {
        volatile Supplier<Throwable> failure;
        /** Whether an accept waits that will take the next connection, and then fail if it is to. */
        volatile boolean waits;
        volatile Thread acceptor;
        final AtomicInteger accepted = new AtomicInteger();
        final AtomicInteger failed = new AtomicInteger();
        final List<Long> failedAt = new CopyOnWriteArrayList<>();

        Failing() throws IOException {}

        @Override
        public Socket accept() throws IOException {
            waits = false;
            fail();
            acceptor = Thread.currentThread();
            waits = true;
            Socket s = acceptUntilClosed();
            waits = false;
            accepted.incrementAndGet();
            try {
                fail();
            } catch (Throwable e) {
                s.close();
                throw e;
            }
            return s;
        }

        /** What an accept that the closing ended waits for before it returns, or null; and that it does. */
        volatile CountDownLatch leave;
        final CountDownLatch leaving = new CountDownLatch(1);

        private Socket acceptUntilClosed() throws IOException {
            try {
                return super.accept();
            } catch (SocketException e) {
                CountDownLatch hold = leave;
                if (hold != null) {
                    leaving.countDown();
                    try {
                        hold.await();
                    } catch (InterruptedException stop) {
                        Thread.currentThread().interrupt();
                    }
                }
                throw e;
            }
        }

        private void fail() throws IOException {
            Supplier<Throwable> f = failure;
            if (f == null) return;
            failedAt.add(System.nanoTime());
            failed.incrementAndGet();
            Throwable t = f.get();
            if (t instanceof IOException e) throw e;
            throw (Error) t;
        }
    }

    private static final Supplier<Throwable> NO_DESCRIPTOR = () -> new IOException("Too many open files");
    private static final Supplier<Throwable> SOCKET_EXCEPTION = () -> new SocketException("Too many open files");

    private final Map<String, Failing> sockets = new ConcurrentHashMap<>();
    private final List<LogRecord> logged = new CopyOnWriteArrayList<>();
    private final Logger logger = Logger.getLogger("org.microproxy.impl.AcceptLoop");
    private final Handler handler = new Handler() {
        @Override
        public void publish(LogRecord record) {
            if (record.getLevel().intValue() >= java.util.logging.Level.WARNING.intValue()) logged.add(record);
        }

        @Override
        public void flush() {}

        @Override
        public void close() {}
    };
    private DefaultHttpProxyServer server;
    private final List<java.io.Closeable> closing = new CopyOnWriteArrayList<>();

    @BeforeEach
    void start() {
        // (The state is held for seconds after a failure; one test looks at that alone.)
        AcceptLoop.holdNanos = 0;
        logger.addHandler(handler);
        HttpProxyServerBootstrap b = TestBootstrap.bootstrap().withPort(0).withAdmin(new InetSocketAddress(loopback(), 0))
                .withRelay(RelayOptions.builder().authenticator(TunnelTokens.parse("docs=t0ken", "test")).tunnelPort(0)
                        .allowPlaintextForTests(true)
                        .invertingProxy(InvertingProxyOptions.builder().port(0).backends(List.of("docs")).build()).build());
        ((DefaultHttpProxyServerBootstrap) b).serverSocketsForTests = which -> {
            try {
                Failing socket = new Failing();
                sockets.put(which, socket);
                return socket;
            } catch (IOException e) {
                throw new UncheckedIOException(e);
            }
        };
        server = (DefaultHttpProxyServer) b.start();
    }

    @AfterEach
    void stop() throws IOException {
        for (java.io.Closeable s : closing) s.close();
        logger.removeHandler(handler);
        AcceptLoop.holdNanos = AcceptLoop.HOLD_NANOS;
        AcceptLoop.probe = AcceptLoop.DESCRIPTOR;
        if (server != null) server.abort();
    }

    private static InetAddress loopback() {
        return InetAddress.getLoopbackAddress();
    }

    /** What {@code which} answers a request with: some status line, or null if the connection ends without one. */
    private String ask(String which) {
        try (Socket s = new Socket(loopback(), sockets.get(which).getLocalPort())) {
            s.setSoTimeout(20_000);
            s.getOutputStream().write("GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n".getBytes());
            byte[] start = s.getInputStream().readNBytes(5);
            return start.length == 0 ? null : new String(start);
        } catch (IOException e) {
            return null;
        }
    }

    /**
     * Has {@code which} fail as {@code how} says from the next accept on. The accept that waits takes one
     * more connection and closes it, so that none is left in the backlog, to be accepted afterwards.
     */
    private Failing fail(String which, Supplier<Throwable> how) {
        Failing socket = sockets.get(which);
        TestSupport.eventually("an accept waits", () -> socket.waits);
        socket.failure = how;
        assertNull(ask(which));
        return socket;
    }

    private String admin(String path) throws IOException {
        return TestSupport.rawExchange(server.getAdminAddress(),
                "GET " + path + " HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    }

    private void readySays(String status, String word) {
        TestSupport.eventually("/ready says " + word, () -> {
            try {
                String answer = admin("/ready");
                return answer.startsWith("HTTP/1.1 " + status) && answer.contains(word);
            } catch (IOException e) {
                return false;
            }
        });
    }

    @ParameterizedTest
    @CsvSource({"listener,false", "listener,true", "tunnel,false", "tunnel,true", "inverting-proxy,false", "inverting-proxy,true"})
    void aPortWhoseAcceptFailedServesAgainAfterwards(String which, boolean socketException) {
        assertEquals("HTTP/", ask(which));
        readySays("200", "LIVE");
        Failing socket = fail(which, socketException ? SOCKET_EXCEPTION : NO_DESCRIPTOR);
        TestSupport.eventually("accept fails again and again", () -> socket.failed.get() >= 3);
        readySays("503", "NOT_ACCEPTING");
        int accepted = socket.accepted.get();
        socket.failure = null;
        // With nobody connecting: a load balancer that heard no from /ready sends nobody.
        readySays("200", "LIVE");
        assertEquals(accepted, socket.accepted.get());
        assertEquals("HTTP/", ask(which));
    }

    @ParameterizedTest
    @ValueSource(strings = {"listener", "tunnel", "inverting-proxy"})
    void theLogHasOneLineForManyFailuresWithoutATrace(String which) {
                long start = System.nanoTime();
        Failing socket = fail(which, NO_DESCRIPTOR);
        TestSupport.eventually("accept fails again and again", () -> socket.failed.get() >= 5);
        int lines = logged.size();
        // (One, unless this machine stood still for as long as the interval.)
        assertTrue(lines >= 1 && lines <= 1 + (System.nanoTime() - start) / AcceptLoop.LOG_EVERY_NANOS, () -> logged.stream().map(LogRecord::getMessage).toList().toString());
        assertNull(logged.get(0).getThrown());
        String line = new java.util.logging.SimpleFormatter().formatMessage(logged.get(0));
        assertTrue(line.contains("Too many open files"), line);
    }

    /** That nobody came says nothing of a descriptor: one must be there, or whoever holds them all picks what a probe sees. */
    @ParameterizedTest
    @ValueSource(strings = {"listener", "tunnel", "inverting-proxy"})
    void aPortIsNotReadyAgainBecauseNobodyCame(String which) throws Exception {
        AtomicInteger probes = new AtomicInteger();
        AcceptLoop.probe = () -> {
            probes.incrementAndGet();
            throw new IOException("Too many open files");
        };
        Failing socket = fail(which, NO_DESCRIPTOR);
        TestSupport.eventually("accept fails", () -> socket.failed.get() >= 2);
        socket.failure = null;
        TestSupport.eventually("nobody came, and no descriptor is there", () -> probes.get() >= 3);
        readySays("503", "NOT_ACCEPTING");
        AcceptLoop.probe = AcceptLoop.DESCRIPTOR;
        readySays("200", "LIVE");
    }

    /** A port that works for a moment between two failures is not ready for that moment. */
    @Test
    void theStateIsHeldAfterTheLastFailure() throws Exception {
        AcceptLoop.holdNanos = Long.MAX_VALUE;
        Failing socket = fail("tunnel", NO_DESCRIPTOR);
        TestSupport.eventually("accept fails", () -> socket.failed.get() >= 2);
        socket.failure = null;
        assertEquals("HTTP/", ask("tunnel"));
        assertTrue(admin("/ready").startsWith("HTTP/1.1 503"));
        AcceptLoop.holdNanos = 0;
        readySays("200", "LIVE");
    }

    @ParameterizedTest
    @ValueSource(strings = {"listener", "tunnel", "inverting-proxy"})
    void itPausesBetweenTwoTries(String which) {
        Failing socket = fail(which, NO_DESCRIPTOR);
        TestSupport.eventually("accept fails again and again", () -> socket.failed.get() >= 4);
        List<Long> at = socket.failedAt;
        for (int i = 1; i < 4; i++) {
            long gap = (at.get(i) - at.get(i - 1)) / 1_000_000;
            assertTrue(gap >= AcceptLoop.PAUSE_MILLIS - 5, "tried again after " + gap + " ms");
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {"listener", "tunnel", "inverting-proxy"})
    void anErrorDoesNotEndTheLoop(String which) {
        Failing socket = fail(which, () -> new OutOfMemoryError("unable to create native thread"));
        TestSupport.eventually("accept fails again and again", () -> socket.failed.get() >= 3);
        socket.failure = null;
        TestSupport.eventually("it serves again", () -> "HTTP/".equals(ask(which)));
    }

    /** What {@code loop} does with connections to a socket of its own, until the test ends. */
    private ServerSocket running(AcceptLoop<Socket> loop, Consumer<Socket> serve) throws IOException {
        ServerSocket socket = new ServerSocket(0, 50, loopback());
        closing.add(socket);
        Thread.ofVirtual().start(() -> AcceptLoop.run(loop, socket, serve));
        return socket;
    }

    /** The error of a handover, which starts a thread, costs that connection alone; so does one while it is told of. */
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void anErrorInHandingOverClosesThatConnectionAlone(boolean tellingFailsToo) throws Exception {
        AtomicInteger served = new AtomicInteger();
        AtomicInteger counted = new AtomicInteger();
        AcceptLoop<Socket> loop = new AcceptLoop<>("test port", () -> true, () -> {
            counted.incrementAndGet();
            if (tellingFailsToo) throw new OutOfMemoryError("Java heap space");
        });
        ServerSocket socket = running(loop, s -> {
            if (served.incrementAndGet() == 1) throw new OutOfMemoryError("Java heap space");
            try (s) {
                s.getOutputStream().write('x');
            } catch (IOException e) {
                throw new UncheckedIOException(e);
            }
        });
        for (int expected : new int[] {-1, 'x'}) {
            try (Socket s = new Socket(loopback(), socket.getLocalPort())) {
                s.setSoTimeout(20_000);
                assertEquals(expected, s.getInputStream().read());
            }
        }
        assertEquals(1, counted.get());
        assertFalse(loop.failing(), "one connection says nothing of the port");
    }

    /** What a loop does with connections that a queue brings, as a QUIC listener's do. */
    private static final class Queued implements AcceptLoop.Source<Integer> {
        final java.util.concurrent.LinkedBlockingQueue<Integer> queue = new java.util.concurrent.LinkedBlockingQueue<>();
        final List<Integer> served = new CopyOnWriteArrayList<>();
        final List<Integer> dropped = new CopyOnWriteArrayList<>();
        volatile boolean fails;
        volatile boolean closed;

        @Override
        public Integer accept(int millis) throws IOException {
            try {
                Integer c = millis == 0 ? queue.take() : queue.poll(millis, java.util.concurrent.TimeUnit.MILLISECONDS);
                if (c != null && c < 0) {
                    closed = true;
                    throw new java.nio.channels.ClosedChannelException();
                }
                return c;
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new java.io.InterruptedIOException("accept interrupted");
            }
        }

        @Override
        public void serve(Integer connection) {
            if (fails) throw new OutOfMemoryError("Java heap space");
            served.add(connection);
        }

        @Override
        public void drop(Integer connection) {
            dropped.add(connection);
        }

        @Override
        public boolean isClosed() {
            return closed;
        }
    }

    @Test
    void handoversThatFailAgainAndAgainAreThePortsFailureUntilItIsWellAgain() {
        Queued source = new Queued();
        AcceptLoop<Integer> loop = new AcceptLoop<>("test port", () -> true, () -> { });
        Thread.ofVirtual().start(() -> loop.run(source));
        source.fails = true;
        for (int i = 1; i < AcceptLoop.REPEATED; i++) source.queue.add(i);
        TestSupport.eventually("dropped", () -> source.dropped.size() == AcceptLoop.REPEATED - 1);
        assertFalse(loop.failing());
        source.queue.add(9);
        TestSupport.eventually("it fails", loop::failing);
        source.fails = false;
        TestSupport.eventually("it is well again, with nobody coming", () -> !loop.failing());
        assertEquals(List.of(), source.served);
        source.queue.add(-1);
    }

    /** An interrupt is not the closing of the listener; that is, and is told if nobody closed it. */
    @Test
    void anInterruptDoesNotEndTheLoopAndAnUnexpectedEndIsAnError() throws Exception {
        Queued source = new Queued();
        AcceptLoop<Integer> loop = new AcceptLoop<>("test port", () -> true, () -> { });
        Thread runs = Thread.ofVirtual().start(() -> loop.run(source));
        for (int i = 0; i < 3; i++) {
            runs.interrupt();
            source.queue.add(i);
        }
        TestSupport.eventually("all served", () -> source.served.size() == 3);
        assertTrue(runs.isAlive());
        source.queue.add(-1);
        runs.join();
        assertTrue(loop.failing());
        assertTrue(logged.stream().anyMatch(l -> l.getLevel() == java.util.logging.Level.SEVERE));
    }

    /** The next accept would end at once, and count as a failure of the port. */
    @Test
    void anInterruptThatServingLeavesBehindDoesNotReachTheNextAccept() {
        AtomicInteger failures = new AtomicInteger();
        List<Boolean> interrupted = new ArrayList<>();
        AcceptLoop<Integer> loop = new AcceptLoop<>("test port", () -> interrupted.size() < 2, failures::incrementAndGet);
        loop.run(new AcceptLoop.Source<>() {
            @Override
            public Integer accept(int millis) {
                interrupted.add(Thread.currentThread().isInterrupted());
                return 1;
            }

            @Override
            public void serve(Integer connection) {
                Thread.currentThread().interrupt();
            }

            @Override
            public void drop(Integer connection) {}

            @Override
            public boolean isClosed() {
                return false;
            }
        });
        assertTrue(Thread.interrupted(), "that of the last one served");
        assertEquals(List.of(false, false), interrupted);
        assertEquals(0, failures.get());
    }

    /** The JDK closes a ServerSocket whose accept a virtual thread waits in, if that thread is interrupted. */
    @ParameterizedTest
    @ValueSource(strings = {"tunnel", "inverting-proxy"})
    void anInterruptOfTheAcceptingThreadDoesNotCloseThePort(String which) {
        assertEquals("HTTP/", ask(which));
        TunnelListener tunnels = (TunnelListener) server.tunnel;
        TestSupport.eventually("an accept waits", () -> sockets.get(which).waits);
        (which.equals("tunnel") ? tunnels.acceptThread() : tunnels.invertingProxy().acceptThread()).interrupt();
        assertEquals("HTTP/", ask(which));
        assertFalse(sockets.get(which).isClosed());
    }

    /**
     * When a ServerSocket is closed while a virtual thread is on its way back into its accept, the JDK now and then
     * leaves the port open until the process ends, and the kernel lets connections in that nobody serves. That is too
     * rare to be seen here, some 4 in 10,000, so this looks at the thread.
     */
    @ParameterizedTest
    @ValueSource(strings = {"listener", "tunnel", "inverting-proxy"})
    void aPlatformThreadAcceptsSoThatClosingThePortFreesIt(String which) {
        Failing socket = sockets.get(which);
        TestSupport.eventually("an accept waits", () -> socket.waits);
        assertFalse(socket.acceptor.isVirtual(), socket.acceptor.toString());
    }

    /** One look that finds a descriptor is not enough: the loop looks on for as long as the state is held. */
    @Test
    void aDescriptorThatIsThereForAMomentDoesNotMakeThePortReady() throws Exception {
        long hold = AcceptLoop.holdNanos = java.util.concurrent.TimeUnit.SECONDS.toNanos(1);
        AtomicInteger probes = new AtomicInteger();
        java.util.concurrent.atomic.AtomicLong failedLast = new java.util.concurrent.atomic.AtomicLong(System.nanoTime());
        java.util.concurrent.atomic.AtomicBoolean wellBetween = new java.util.concurrent.atomic.AtomicBoolean();
        AcceptLoop.probe = () -> {
            if (probes.incrementAndGet() % 3 != 0) return;
            // (On a slow machine two failures may be so far apart that the port was well in between.)
            long now = System.nanoTime();
            if (now - failedLast.get() >= hold) wellBetween.set(true);
            failedLast.set(now);
            throw new IOException("Too many open files");
        };
        Failing socket = fail("tunnel", NO_DESCRIPTOR);
        TunnelListener tunnels = (TunnelListener) server.tunnel;
        TestSupport.eventually("the port is not ready", () -> !tunnels.portAccepts());
        socket.failure = null;
        // Every third look fails, some 300 ms apart: the port is never well for the second it takes.
        TestSupport.eventually("the loop looks again and again", () -> {
            boolean well = tunnels.portAccepts();
            if (well && System.nanoTime() - failedLast.get() < hold && !wellBetween.get()) {
                throw new AssertionError("ready within a second of a failure, after " + probes.get() + " looks");
            }
            return well || probes.get() >= 15; // (a loop that is well looks no more)
        });
        AcceptLoop.probe = AcceptLoop.DESCRIPTOR;
        readySays("200", "LIVE");
    }

    /** Neither an interrupt nor somebody who wakes the thread shortens the pause, which keeps the loop from spinning. */
    @Test
    void anInterruptDoesNotShortenThePause() throws Exception {
        Failing socket = fail("tunnel", NO_DESCRIPTOR);
        TestSupport.eventually("accept fails", () -> socket.failed.get() >= 1);
        Thread runs = ((TunnelListener) server.tunnel).acceptThread();
        int before = socket.failedAt.size();
        while (socket.failedAt.size() < before + 4) {
            runs.interrupt();
            java.util.concurrent.locks.LockSupport.unpark(runs);
            Thread.sleep(1);
        }
        List<Long> at = socket.failedAt;
        for (int i = before + 1; i < before + 4; i++) {
            long gap = (at.get(i) - at.get(i - 1)) / 1_000_000;
            assertTrue(gap >= AcceptLoop.PAUSE_MILLIS - 5, "tried again after " + gap + " ms");
        }
    }

    /** What was counted for a connection whose thread cannot be started is given back. */
    @Test
    void aFailedHandoverLeavesNothingBehind() throws Exception {
        java.util.concurrent.ExecutorService real = server.executor;
        AtomicInteger refused = new AtomicInteger();
        server.executor = new java.util.concurrent.AbstractExecutorService() {
            @Override
            public void execute(Runnable task) {
                refused.incrementAndGet();
                throw new OutOfMemoryError("unable to create native thread");
            }

            @Override
            public void shutdown() {}

            @Override
            public List<Runnable> shutdownNow() {
                return List.of();
            }

            @Override
            public boolean isShutdown() {
                return false;
            }

            @Override
            public boolean isTerminated() {
                return false;
            }

            @Override
            public boolean awaitTermination(long timeout, java.util.concurrent.TimeUnit unit) {
                return true;
            }
        };
        try {
            for (int i = 0; i < AcceptLoop.REPEATED; i++) assertNull(ask("listener"));
            readySays("503", "NOT_ACCEPTING");
        } finally {
            server.executor = real;
        }
        assertEquals(AcceptLoop.REPEATED, refused.get());
        assertEquals(0, server.downstreamLimits.current());
        assertEquals(0, server.connections.size());
        readySays("200", "LIVE");
    }

    /** Should a loop end all the same, the proxy does not look alive. */
    @Test
    void aLoopThatEndsWhileItsListenerIsOpenIsNotReadyForGood() throws Exception {
        AtomicInteger asked = new AtomicInteger();
        AcceptLoop<Socket> loop = new AcceptLoop<>("test port", () -> {
            if (asked.incrementAndGet() == 1) throw new StackOverflowError();
            return true;
        }, () -> { });
        try (ServerSocket socket = new ServerSocket(0, 50, loopback())) {
            assertThrows(StackOverflowError.class, () -> AcceptLoop.run(loop, socket, s -> { }));
        }
        assertTrue(loop.failing());
        assertEquals(List.of(java.util.logging.Level.SEVERE), logged.stream().map(LogRecord::getLevel).toList());
    }

    @Test
    void failuresAreCounted() throws Exception {
        Failing socket = fail("tunnel", NO_DESCRIPTOR);
        TestSupport.eventually("accept fails again and again", () -> socket.failed.get() >= 2);
        String stats = admin("/stats?filter=accept_failed");
        assertTrue(stats.matches("(?s).*listener\\.\\S+accept_failed: [1-9]\\d*\\s.*"), stats);
    }

    /**
     * The kernel lets connections in, to be dropped, until the thread that was in accept has left it. So
     * what says that nothing more is accepted waits for that.
     */
    @ParameterizedTest
    @CsvSource({"listener,false", "tunnel,false", "listener,true", "tunnel,true", "inverting-proxy,true"})
    void whatStopsAcceptingReturnsOnceTheLoopHasLeftAccept(String which, boolean stop) throws Exception {
        Failing socket = sockets.get(which);
        assertEquals("HTTP/", ask(which));
        // (A loop that is not back in accept when the port closes does not go there any more.)
        TestSupport.eventually("an accept waits", () -> socket.waits);
        CountDownLatch leave = socket.leave = new CountDownLatch(1);
        Thread stopping = Thread.ofPlatform().start(stop ? server::stop : server::stopListeners);
        try {
            socket.leaving.await();
            assertFalse(stopping.join(Duration.ofMillis(300)), "it did not wait for the loop");
        } finally {
            leave.countDown();
        }
        stopping.join();
        // (Not whether the port refuses: another program may have it by now.)
        assertFalse(socket.acceptor.isAlive(), "its loop is still there");
    }

    @Test
    void aFailingPortStillStopsAtOnceAndListensNoMore() {
        sockets.keySet().forEach(which -> fail(which, NO_DESCRIPTOR));
        TestSupport.eventually("all fail", () -> sockets.values().stream().allMatch(s -> s.failed.get() >= 2));
        server.stop();
        sockets.values().forEach(s -> assertTrue(s.isClosed()));
        assertFalse(server.accepting());
    }

    @Test
    void theListenersPageShowsAPortThatDoesNotAccept() throws Exception {
        assertFalse(admin("/listeners").contains("not_accepting"));
        Failing socket = fail("tunnel", NO_DESCRIPTOR);
        readySays("503", "NOT_ACCEPTING");
        String page = admin("/listeners");
        assertTrue(page.lines().filter(l -> l.contains("not_accepting")).allMatch(l -> l.contains("_tunnel::")), page);
        assertTrue(page.contains("not_accepting"), page);
    }
}

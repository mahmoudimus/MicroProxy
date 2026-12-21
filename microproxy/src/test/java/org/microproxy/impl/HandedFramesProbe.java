package org.microproxy.impl;

import java.util.List;
import java.util.Objects;
import java.util.concurrent.CountDownLatch;
import java.util.function.IntSupplier;
import org.microproxy.HttpProxyServer;

/** What the reading threads of a proxy's HTTP/2 connections left to be written, for the tests of {@code org.microproxy}. */
public final class HandedFramesProbe {

    /** How many frames a peer that reads nothing may have answered. */
    public static final int MAX = HandedFrames.MAX;

    private HandedFramesProbe() {}

    private static List<Http2Endpoint> clients(HttpProxyServer proxy) {
        return ((DefaultHttpProxyServer) proxy).connections.stream().map(c -> c.http2).filter(Objects::nonNull)
                .map(c -> (Http2Endpoint) c).toList();
    }

    private static List<Http2Endpoint> servers(HttpProxyServer proxy) {
        return List.copyOf(((DefaultHttpProxyServer) proxy).http2Origins.connections());
    }

    /** A thread that has the write lock of today's connections until it is told to let go: a writer the peer keeps waiting. */
    public static final class Writer implements AutoCloseable {
        private final List<Http2Endpoint> held;
        private final CountDownLatch release = new CountDownLatch(1);
        private final Thread thread;

        private Writer(List<Http2Endpoint> held) {
            this.held = held;
            CountDownLatch has = new CountDownLatch(1);
            thread = Thread.ofPlatform().daemon().start(() -> {
                held.forEach(Http2Endpoint::lockWrites);
                has.countDown();
                HandedFrames.await(release, 60_000);
                held.forEach(Http2Endpoint::unlockWrites);
            });
            HandedFrames.await(has, 60_000);
        }

        /** {@return how many frames wait to be written on the connections} */
        public int handed() {
            return held.stream().mapToInt(Http2Endpoint::handed).sum();
        }

        /** {@return whether the connections are closed, or closing} */
        public boolean closed() {
            return held.stream().allMatch(c -> c.closed);
        }

        /** The peer reads again: the writer goes on. Returns once it has let the locks go. */
        @Override
        public void close() throws InterruptedException {
            release.countDown();
            thread.join();
        }
    }

    /** Has the connections with clients wait as long as they need for their last frames. */
    public static void lastWritesTakeTheirTime(HttpProxyServer proxy) {
        clients(proxy).forEach(c -> c.lastWriteMillis = 60_000);
    }

    /** Has the connections to servers wait as long as they need for their last frames. */
    public static void lastWritesToServersTakeTheirTime(HttpProxyServer proxy) {
        servers(proxy).forEach(c -> c.lastWriteMillis = 60_000);
    }

    /** {@return whether the last frames of the connection with the one client have a time by which they must be written} */
    public static java.util.function.BooleanSupplier ending(HttpProxyServer proxy) {
        Http2Connection now = (Http2Connection) clients(proxy).getFirst();
        return () -> now.lastWriteDeadline != 0;
    }

    /** The connection with the one client is past its drain timeout, and closes. */
    public static void drainTimedOut(HttpProxyServer proxy) {
        ClientConnection client = ((DefaultHttpProxyServer) proxy).connections.iterator().next();
        Http2Connection now = client.http2;
        now.drainTimedOut("test");
        long until = now.lastWriteDeadline;
        client.close();
        if (until == 0 || now.lastWriteDeadline != until) throw new AssertionError("the close has a time of its own");
    }

    /** The one client's connection stops gracefully, as at a stop of the proxy. */
    public static void stopClient(HttpProxyServer proxy) {
        ((Http2Connection) clients(proxy).getFirst()).stopGracefully();
    }

    /**
     * The next to write to the one server finds a frame handed over whose callback fails. That one
     * waits, {@link ServerWriter#waitedFor}, until the result is closed.
     */
    public static ServerWriter failTheNextWritersCallback(HttpProxyServer proxy) throws InterruptedException {
        return new ServerWriter(servers(proxy).getFirst());
    }

    /** Has a server's write lock, and lets it go without a look at what was handed over. */
    public static final class ServerWriter implements AutoCloseable {
        private final Http2Endpoint server;
        private final CountDownLatch release = new CountDownLatch(1);
        private final Thread thread;

        private ServerWriter(Http2Endpoint server) {
            this.server = server;
            CountDownLatch has = new CountDownLatch(1);
            thread = Thread.ofPlatform().daemon().start(() -> {
                server.writeLock.lock();
                server.handed.add(new HandedFrames.Entry(() -> { }, () -> {
                    throw new AssertionError("a callback that fails");
                }));
                has.countDown();
                HandedFrames.await(release, 60_000);
                server.writeLock.unlock();
            });
            HandedFrames.await(has, 60_000);
        }

        /** {@return whether a thread waits to write} */
        public boolean waitedFor() {
            return server.writeLock.hasQueuedThreads();
        }

        @Override
        public void close() throws InterruptedException {
            release.countDown();
            thread.join();
        }
    }

    /** Shuts the one connection to a server down, on a thread of its own. */
    public static void shutdownServer(HttpProxyServer proxy) {
        Http2UpstreamConnection c = (Http2UpstreamConnection) servers(proxy).getFirst();
        Thread.ofPlatform().daemon().start(() -> c.shutdown("test"));
    }

    /** {@return whether the one connection to a server takes streams} */
    public static java.util.function.BooleanSupplier serverUsable(HttpProxyServer proxy) {
        Http2UpstreamConnection c = (Http2UpstreamConnection) servers(proxy).getFirst();
        return c::usable;
    }

    /** Has a thread hold the write locks of the connections with clients. */
    public static Writer holdClients(HttpProxyServer proxy) {
        return new Writer(clients(proxy));
    }

    /** Has a thread hold the write locks of the connections to servers. */
    public static Writer holdServers(HttpProxyServer proxy) {
        return new Writer(servers(proxy));
    }

    /** {@return how many clients are connected over HTTP/2} */
    public static int toClientsNow(HttpProxyServer proxy) {
        return clients(proxy).size();
    }

    /** {@return how many frames wait to be written to clients} */
    public static IntSupplier toClients(HttpProxyServer proxy) {
        List<Http2Endpoint> now = clients(proxy);
        return () -> now.stream().mapToInt(Http2Endpoint::handed).sum();
    }

    /** {@return how many frames wait to be written to servers} */
    public static IntSupplier toServers(HttpProxyServer proxy) {
        List<Http2Endpoint> now = servers(proxy);
        return () -> now.stream().mapToInt(Http2Endpoint::handed).sum();
    }

    /**
     * Closes the connections to servers, as a stop of the proxy does, their sockets each waiting until
     * {@code count} are closing; how many met so.
     */
    public static int closeServersMeeting(HttpProxyServer proxy, int count) {
        CountDownLatch all = new CountDownLatch(count);
        java.util.concurrent.atomic.AtomicInteger met = new java.util.concurrent.atomic.AtomicInteger();
        HandedFrames.lastWriteMillis = 60_000;
        try {
            for (Http2UpstreamConnection c : ((DefaultHttpProxyServer) proxy).http2Origins.connections()) {
                c.carrier.closingSockets = () -> {
                    c.carrier.closingSockets = () -> { }; // (run again as the connection closes)
                    all.countDown();
                    if (HandedFrames.await(all, 20_000)) met.incrementAndGet();
                };
            }
            ((DefaultHttpProxyServer) proxy).http2Origins.closeAll();
        } finally {
            HandedFrames.lastWriteMillis = HandedFrames.LAST_WRITE_MILLIS;
        }
        return met.get();
    }

    /** The next write to a client of the proxy's waits, once it has begun, until {@code go}; {@code begun} tells. */
    public static void stallNextWrite(HttpProxyServer proxy, CountDownLatch begun, CountDownLatch go) {
        List<Http2Endpoint> now = clients(proxy);
        java.util.concurrent.atomic.AtomicBoolean first = new java.util.concurrent.atomic.AtomicBoolean(true);
        Http2Endpoint.writing = (endpoint, opening) -> {
            if (!now.contains(endpoint) || !first.compareAndSet(true, false)) return;
            begun.countDown();
            HandedFrames.await(go, 60_000);
        };
    }

    /** Undoes {@link #stallNextWrite}. */
    public static void reset() {
        Http2Endpoint.writing = (endpoint, opening) -> { };
    }
}

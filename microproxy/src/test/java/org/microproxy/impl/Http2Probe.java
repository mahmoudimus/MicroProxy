package org.microproxy.impl;

import org.microproxy.HttpProxyServer;

/** What a running proxy's HTTP/2 connections to servers are, for the tests of {@code org.microproxy}. */
public final class Http2Probe {

    private Http2Probe() {}

    /** Has the rate limits of HTTP/2 connections tell the time by {@code clock}; null for the system's. */
    public static void rateClock(java.util.function.LongSupplier clock) {
        Http2Connection.rateClock = clock != null ? clock : System::nanoTime;
    }

    /** How many HTTP/2 connections' write locks the calling thread holds (with test hooks on). */
    public static int writeLocksHeld() {
        return Http2Endpoint.WRITE_LOCKS_HELD.get()[0];
    }

    /** Whether a thread waits to write on one of the proxy's HTTP/2 connections to chained proxies. */
    public static boolean writersWait(HttpProxyServer proxy) {
        return ((DefaultHttpProxyServer) proxy).http2Proxies.connections().stream().anyMatch(c -> c.writeLock.hasQueuedThreads());
    }

    /** How many streams the proxy's HTTP/2 connections to servers have reserved or open now. */
    public static int streams(HttpProxyServer proxy) {
        Http2Origins origins = ((DefaultHttpProxyServer) proxy).http2Origins;
        return origins == null ? 0 : origins.connections().stream().mapToInt(Http2UpstreamConnection::streamCount).sum();
    }

    /** As {@link #streams}, those to chained proxies too. */
    public static int streamsToAll(HttpProxyServer proxy) {
        DefaultHttpProxyServer server = (DefaultHttpProxyServer) proxy;
        return java.util.stream.Stream.of(server.http2Origins, server.http2Proxies).filter(java.util.Objects::nonNull)
                .flatMap(o -> o.connections().stream()).mapToInt(Http2UpstreamConnection::streamCount).sum();
    }

    /** How many HTTP/2 connections to servers the proxy may open streams on now. */
    public static int connections(HttpProxyServer proxy) {
        Http2Origins origins = ((DefaultHttpProxyServer) proxy).http2Origins;
        return origins == null ? 0 : origins.connections().size();
    }

    /** Whether {@code thread} waits to write to one of the proxy's HTTP/2 clients. */
    public static boolean waitsToWrite(HttpProxyServer proxy, Thread thread) {
        return ((DefaultHttpProxyServer) proxy).connections.stream().map(c -> c.http2)
                .anyMatch(h2 -> h2 != null && h2.writeLock.hasQueuedThread(thread));
    }

    /**
     * Has another thread take the writer of the HTTP/2 connection to a chained proxy right after the first
     * DATA of a stream was written, before its flush, and keep it until {@code release} counts down.
     */
    public static void takeWriterAfterData(java.util.concurrent.CountDownLatch release) {
        java.util.concurrent.atomic.AtomicInteger writes = new java.util.concurrent.atomic.AtomicInteger();
        Http2Endpoint.wrote = (endpoint, stream) -> {
            // (The stream's HEADERS come first.)
            if (!(endpoint instanceof Http2UpstreamConnection c) || !c.toProxy || stream == 0
                    || writes.incrementAndGet() != 2) {
                return;
            }
            Http2Endpoint.wrote = (e, s) -> {};
            Thread other = Thread.ofVirtual().start(() -> {
                endpoint.writeLock.lock();
                try {
                    release.await();
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                } finally {
                    endpoint.writeLock.unlock();
                }
            });
            while (!endpoint.writeLock.hasQueuedThread(other)) Thread.yield();
        };
    }

    /** Whether a thread has the writer of an HTTP/2 connection to a server or a chained proxy. */
    public static boolean writerTaken(HttpProxyServer proxy) {
        DefaultHttpProxyServer server = (DefaultHttpProxyServer) proxy;
        return java.util.stream.Stream.of(server.http2Origins, server.http2Proxies).filter(java.util.Objects::nonNull)
                .flatMap(o -> o.connections().stream()).anyMatch(c -> c.writeLock.isLocked());
    }

    /** Has a write on a connection whose streams are cancelled taken for stuck after {@code time}; null for the usual one. */
    public static void stuckAfter(java.time.Duration time) {
        Http2UpstreamConnection.stuckNanos = time == null ? java.util.concurrent.TimeUnit.SECONDS.toNanos(1) : time.toNanos();
    }

    /** Has {@code looked} run each time a connection is looked at for such a write; null for nothing. */
    public static void onStuckLook(Runnable looked) {
        Http2UpstreamConnection.looked = looked == null ? () -> {} : looked;
    }

    /** Has another thread take the writer of the HTTP/2 connection to a chained proxy, until {@code release} counts down. */
    public static void takeWriter(HttpProxyServer proxy, java.util.concurrent.CountDownLatch release) {
        takeWriter(((DefaultHttpProxyServer) proxy).http2Proxies.connections().iterator().next(), release);
    }

    static void takeWriter(Http2UpstreamConnection connection, java.util.concurrent.CountDownLatch release) {
        java.util.concurrent.CountDownLatch taken = new java.util.concurrent.CountDownLatch(1);
        Thread.ofVirtual().start(() -> {
            connection.writeLock.lock();
            try {
                taken.countDown();
                release.await();
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            } finally {
                connection.writeLock.unlock();
            }
        });
        try {
            taken.await();
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    /** How many cancelled streams the proxy's HTTP/2 connections to servers have yet to reset. */
    public static long cancelled(HttpProxyServer proxy) {
        return ((DefaultHttpProxyServer) proxy).http2Origins.connections().stream()
                .mapToLong(Http2UpstreamConnection::cancelledStreams).sum();
    }

    /** Whether each HTTP/2 connection's write lock is fair: first those to clients, then those to servers or agents. */
    public static java.util.List<java.util.List<Boolean>> fairWriters(HttpProxyServer proxy) {
        DefaultHttpProxyServer server = (DefaultHttpProxyServer) proxy;
        java.util.stream.Stream<Http2UpstreamConnection> up = java.util.stream.Stream.concat(
                server.http2Origins == null ? java.util.stream.Stream.of() : server.http2Origins.connections().stream(),
                server.tunnels == null ? java.util.stream.Stream.of() : server.tunnels.membersNow("nb").stream());
        return java.util.List.of(
                server.connections.stream().map(c -> c.http2).filter(java.util.Objects::nonNull)
                        .map(h -> h.writeLock.isFair()).toList(),
                up.map(h -> h.writeLock.isFair()).toList());
    }

    /** Whether the write lock of each HTTP/2 connection that carries a tunnel on a stream is fair, at {@code proxy}'s end. */
    public static java.util.List<Boolean> fairCarriers(HttpProxyServer proxy) {
        if (((DefaultHttpProxyServer) proxy).tunnel instanceof TunnelListener relay) {
            return relay.http2Clients().stream().map(c -> c.http2.writeLock.isFair()).toList();
        }
        return ((TunnelAgent) ((DefaultHttpProxyServer) proxy).tunnel).tunnels.stream().map(c -> c.rawSocket)
                .filter(s -> s instanceof StreamSocket).map(s -> ((TunnelHttp2) ((StreamSocket) s).stream).writeLock.isFair())
                .toList();
    }
}

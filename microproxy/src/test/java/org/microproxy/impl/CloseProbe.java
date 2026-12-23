package org.microproxy.impl;

import java.time.Duration;
import java.util.List;
import java.util.Objects;
import org.microproxy.HttpProxyServer;

/** What {@code org.microproxy}'s tests of how HTTP/2 clients are closed see and set of a proxy's connections. */
public final class CloseProbe {

    private CloseProbe() {}

    static List<Http2Connection> http2(HttpProxyServer proxy) {
        return ((DefaultHttpProxyServer) proxy).connections.stream().map(c -> c.http2).filter(Objects::nonNull).toList();
    }

    /** {@return the HTTP/2 clients connected} */
    public static int clients(HttpProxyServer proxy) {
        return http2(proxy).size();
    }

    /** Sets how long the write under way as one of today's connections closes has. */
    public static void lastWriteWithin(HttpProxyServer proxy, Duration limit) {
        http2(proxy).forEach(c -> c.lastWriteMillis = limit.toMillis());
    }

    /** {@return whether a write to one of the clients has waited for a while} */
    public static boolean writeStalled(HttpProxyServer proxy) {
        return http2(proxy).stream().anyMatch(c -> {
            long since = c.writeStartedNanos;
            return since != 0 && System.nanoTime() - since > 300_000_000L;
        });
    }

    /** Waits for the streams of the one client, over HTTP/2 or HTTP/3, as its connection does once closed. */
    public static void awaitStreams(HttpProxyServer proxy, long nanos) {
        ClientConnection client = ((DefaultHttpProxyServer) proxy).connections.iterator().next();
        if (client.http2 != null) client.http2.awaitStreams(nanos);
        else client.http3.awaitStreams(nanos);
    }

    /** {@return how long a second stop would wait now, in nanoseconds} */
    public static long stopTakes(HttpProxyServer proxy) {
        return ((DefaultHttpProxyServer) proxy).stopTakes(true);
    }

    /** Sets how long a second stop waits beyond the drain. */
    public static void stopWait(HttpProxyServer proxy, Duration wait) {
        ((DefaultHttpProxyServer) proxy).stopWaitNanos = wait.toNanos();
    }

    /** The calling thread is every connection's writer, which has not begun to write yet, until the result runs. */
    public static Runnable holdWrites(HttpProxyServer proxy) {
        List<Http2Connection> held = http2(proxy);
        held.forEach(c -> c.writeLock.lock());
        return () -> held.forEach(c -> c.writeLock.unlock());
    }

    /** {@return whether none of today's connections has a writer, asked at any time after} */
    public static java.util.function.BooleanSupplier noWriter(HttpProxyServer proxy) {
        List<Http2Connection> now = http2(proxy);
        return () -> now.stream().noneMatch(c -> c.writeLock.isLocked());
    }

    /** Has {@link #holdWrites}'s writer write a PING to each client. */
    public static void ping(HttpProxyServer proxy, long data) throws java.io.IOException {
        for (Http2Connection c : http2(proxy)) {
            c.writer.writePing(false, data);
            c.writer.flush();
        }
    }

    /** {@return whether a connection that is being closed waits for its writer} */
    public static boolean closeWaits(HttpProxyServer proxy) {
        return http2(proxy).stream().anyMatch(c -> c.closed && c.writeLock.hasQueuedThreads());
    }

    /** Two threads that each close the one client, started. */
    public static List<Thread> closeTwice(HttpProxyServer proxy) {
        ClientConnection client = ((DefaultHttpProxyServer) proxy).connections.iterator().next();
        return List.of(Thread.ofPlatform().start(client::close), Thread.ofPlatform().start(client::close));
    }

    /** {@return whether each of the threads waits for the one client's writer} */
    public static boolean waitForWriter(HttpProxyServer proxy, List<Thread> closers) {
        return http2(proxy).stream().anyMatch(c -> closers.stream().allMatch(c.writeLock::hasQueuedThread));
    }
}

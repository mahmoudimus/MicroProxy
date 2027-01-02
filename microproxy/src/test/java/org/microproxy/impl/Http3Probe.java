package org.microproxy.impl;

import org.microproxy.HttpProxyServer;

/** What a running proxy's HTTP/3 connections to servers are, for the tests of {@code org.microproxy}. */
public final class Http3Probe {

    private Http3Probe() {}

    /** How many HTTP/3 message writers' locks the calling thread holds (with test hooks on). */
    public static int writerLocksHeld() {
        return Http3MessageWriter.LOCKS_HELD.get()[0];
    }

    /** The wait for a client's STOP_SENDING has seen one; has begun to handle it as a cancel, as a reset is; has done so; or is over. */
    public enum Stop { SEEN, HANDLED, LEFT, DONE }

    /** Told of those, on the thread that is there; with whether another thread waits for its handling. */
    public static void onStop(java.util.function.BiConsumer<Stop, java.util.function.BooleanSupplier> told) {
        Http3StreamReader.stoppingHook = told == null ? null
                : (reader, at) -> told.accept(Stop.valueOf(at.name()), reader::resetAwaited);
    }

    /**
     * Has a proxy wait for what follows a request's head as long as that may take on a busy machine; or, with false, as by
     * default: then a request whose end comes later than its head is taken to have a body.
     */
    public static void awaitEnds(boolean await) {
        Http3Connection.testEndGraceNanos = await ? java.util.concurrent.TimeUnit.SECONDS.toNanos(30) : 0;
    }

    /** Runs {@code hook} as the end of a client's response is about to be sent. */
    public static void onResponseEnding(Runnable hook) {
        Http3MessageWriter.finSending = hook;
    }

    /** Runs {@code hook} once QUIC has a client's response with its FIN, before the thread that wrote it goes on. */
    public static void onResponseSent(Runnable hook) {
        Http3MessageWriter.finSent = hook;
    }

    /** Runs {@code hook} as a frame of a server's response has been read, before anything is made of it. */
    public static void onResponseFrame(Runnable hook) {
        Http3StreamReader.frameRead = hook;
    }

    /** Has each HTTP/3 connection to a server that starts from now on end before exchanges can find it; or not. */
    public static void endNewConnections(boolean end, Runnable told) {
        Http3Origins.made = !end ? null : c -> {
            told.run();
            c.quic.close(0, "");
            org.microproxy.TestSupport.eventually("the connection's end seen", () -> !c.usable());
        };
    }

    /** Runs {@code hook} as an HTTP/3 connection to a server has started, before others can find it; null for no more. */
    public static void onNewConnection(Runnable hook) {
        Http3Origins.made = hook == null ? null : c -> hook.run();
    }

    /**
     * Runs {@code hook} as a request has an HTTP/3 connection to a server, made or found, before it opens its stream there; with
     * whether the connection takes no other requests any more. Null for no more.
     */
    public static void onConnectionFound(java.util.function.Consumer<java.util.function.BooleanSupplier> hook) {
        Http3Origins.found = hook == null ? null : c -> hook.accept(() -> !c.usable());
    }

    /** Gives {@code hook} the time a request has left, in nanoseconds, as others are about to find the connection it made; null for no more. */
    public static void onPublishing(java.util.function.Consumer<java.util.function.LongSupplier> hook) {
        Http3Origins.publishing = hook;
    }

    /** How many requests wait for an HTTP/3 connection that another makes. */
    public static int waitingForConnections(HttpProxyServer proxy) {
        return ((DefaultHttpProxyServer) proxy).http3Origins.waiting();
    }

    /** Holds each HTTP/3 connection to a server that starts from now on for {@code time} before its request is sent; null for no more. */
    public static void holdNewConnections(java.time.Duration time) {
        Http3Origins.made = time == null ? null : c -> {
            try {
                Thread.sleep(time);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        };
    }

    /** How long a request waits for a stream when it may take {@code connectMillis} to connect, 0 for no limit. */
    public static int streamWaitMillis(int connectMillis) {
        return ClientConnection.streamWaitMillis(connectMillis);
    }

    /** Runs {@code hook} as a server was found to allow no streams, before its connection closes for that; null for no more. */
    public static void onNoneFound(Runnable hook) {
        Http3Origins.foundNone = hook;
    }

    /** Runs {@code hook} as a server has allowed a request a stream, before its connection knows; null for no more. */
    public static void onStreamAllowed(Runnable hook) {
        Http3UpstreamConnection.granted = hook;
    }

    /** How many of the proxy's HTTP/3 connections to servers are open but for the requests they have. */
    public static int replacedConnections(HttpProxyServer proxy) {
        return ((DefaultHttpProxyServer) proxy).http3Origins.replacedOpen();
    }

    /** How many of the proxy's HTTP/3 connections to servers take new streams now. */
    public static int usableConnections(HttpProxyServer proxy) {
        Http3Origins origins = ((DefaultHttpProxyServer) proxy).http3Origins;
        return origins == null ? 0 : (int) origins.connections().stream().filter(Http3UpstreamConnection::usable).count();
    }

    /** Interrupts the thread that accepts {@code proxy}'s HTTP/3 connections. */
    public static void interruptAcceptor(HttpProxyServer proxy) {
        ((DefaultHttpProxyServer) proxy).http3Listener().accepts().thread().interrupt();
    }

    /** Has the next {@code times} connections of {@code proxy} find no thread; what they leave is {@link #leftBehind}. */
    public static void refuseThreads(HttpProxyServer proxy, int times) {
        DefaultHttpProxyServer server = (DefaultHttpProxyServer) proxy;
        java.util.concurrent.ExecutorService real = server.executor;
        java.util.concurrent.atomic.AtomicInteger left = new java.util.concurrent.atomic.AtomicInteger(times);
        server.executor = (java.util.concurrent.ExecutorService) java.lang.reflect.Proxy.newProxyInstance(Http3Probe.class.getClassLoader(),
                new Class<?>[] {java.util.concurrent.ExecutorService.class}, (p, method, args) -> {
                    if (method.getName().equals("execute") && left.getAndDecrement() > 0) {
                        throw new OutOfMemoryError("unable to create native thread");
                    }
                    return method.invoke(real, args);
                });
    }

    /** The connections {@code proxy} counts, against its limits and as open. */
    public static int leftBehind(HttpProxyServer proxy) {
        DefaultHttpProxyServer server = (DefaultHttpProxyServer) proxy;
        return server.downstreamLimits.current() + server.connections.size();
    }
}

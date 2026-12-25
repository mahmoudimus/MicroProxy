package org.microproxy.impl;

import io.github.mahmoudimus.http3.Http3ErrorCode;
import java.io.IOException;
import java.lang.ref.WeakReference;
import java.net.Socket;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;
import org.microproxy.HttpProxyServer;

/** Lets tests see which clients the proxy watches ({@link ClientWatch}). */
public final class ClientWatchProbe {

    private ClientWatchProbe() {}

    /** {@return how many of {@code proxy}'s HTTP/1.x clients a watch is reading} */
    public static long watching(HttpProxyServer proxy) {
        return ((DefaultHttpProxyServer) proxy).connections.stream().filter(c -> c.http1.watched()).count();
    }

    /** Runs what the timer of {@code drain_timeout} runs, for each client connection, retired for its requests. */
    public static void drainTimeout(HttpProxyServer proxy) {
        for (ClientConnection c : ((DefaultHttpProxyServer) proxy).connections) {
            c.drainTimedOut(ClientConnection.Retirement.MAX_REQUESTS);
        }
    }

    /** Closes each client connection to {@code proxy}, but not those that run in a stream of one: they are to notice. */
    public static void closeClients(HttpProxyServer proxy) {
        for (ClientConnection c : ((DefaultHttpProxyServer) proxy).connections) c.close();
    }

    /**
     * Has the next write to an HTTP/2 connection fail as one to a lost client does.
     *
     * @param stopping whether the proxy has begun to stop, which ends the writes of all its connections
     *     before it closes any: this one was under way then, and is cut
     */
    public static FailingWrite nextWriteFails(boolean stopping) {
        CompletableFuture<Void> begun = new CompletableFuture<>();
        Http2Endpoint.writing = (endpoint, opening) -> {
            if (!begun.complete(null)) return;
            if (stopping) ((Http2Connection) endpoint).endWrites();
            ClientWatchProbe.<RuntimeException>fail(new IOException("Broken pipe"));
        };
        return new FailingWrite(begun);
    }

    @SuppressWarnings("unchecked")
    private static <E extends Throwable> void fail(IOException e) throws E {
        throw (E) e;
    }

    /** That write; closing this ends the failing. */
    public record FailingWrite(CompletableFuture<Void> begun) implements AutoCloseable {
        @Override
        public void close() {
            Http2Endpoint.writing = (endpoint, opening) -> { };
        }
    }

    /** The sockets of the clients whose waits begin from now on, held weakly; {@link #nextWait} ends that. */
    public static List<WeakReference<Socket>> waitingSockets() {
        List<WeakReference<Socket>> sockets = new CopyOnWriteArrayList<>();
        ClientWatch.begun = w -> sockets.add(new WeakReference<>(w.socket));
        return sockets;
    }

    /** Has no wait last long enough for its client to be watched, until this is closed. */
    public static AutoCloseable pausesNever() {
        ClientWatch.watchedAfter = Long.MAX_VALUE;
        return () -> ClientWatch.watchedAfter = ClientWatch.AFTER_NANOS;
    }

    /** Has {@code act} run as a wait for a server, or an attempt to connect to one, has failed, before that counts. */
    public static AutoCloseable asAServerFails(java.util.function.Consumer<java.util.function.BooleanSupplier> act) {
        ClientConnection.serverFailing = act;
        return () -> ClientConnection.serverFailing = null;
    }

    /** Has {@code act} run once, as an exchange that its client ended is about to be recorded. */
    public static AutoCloseable asAClientHasLeft(Runnable act) {
        java.util.concurrent.atomic.AtomicBoolean once = new java.util.concurrent.atomic.AtomicBoolean();
        ClientConnection.clientFailing = () -> {
            if (once.compareAndSet(false, true)) act.run();
        };
        return () -> ClientConnection.clientFailing = null;
    }

    /** Has {@code act} run once, as the end of a client's connection has been read, before anything is made of it. */
    public static AutoCloseable asAClientsEndIsRead(Runnable act) {
        java.util.concurrent.atomic.AtomicBoolean once = new java.util.concurrent.atomic.AtomicBoolean();
        ClientConnection.clientEndRead = () -> {
            if (once.compareAndSet(false, true)) act.run();
        };
        return () -> ClientConnection.clientEndRead = null;
    }

    /**
     * Has the proxy close an HTTP/2 client's connection between the reader's finding that the client ended it and its
     * noting that, which it does between the ends of two streams: closing this ends the hooks.
     */
    public static AutoCloseable closesAsAClientsEndIsFound(HttpProxyServer proxy) {
        java.util.concurrent.CountDownLatch oneEnded = new java.util.concurrent.CountDownLatch(1);
        java.util.concurrent.CountDownLatch noted = new java.util.concurrent.CountDownLatch(1);
        java.util.concurrent.atomic.AtomicBoolean once = new java.util.concurrent.atomic.AtomicBoolean();
        ClientConnection.clientEndFound = () -> {
            if (!once.compareAndSet(false, true)) return;
            Thread.ofVirtual().start(() -> closeClients(proxy));
            awaitUninterruptibly(oneEnded);
        };
        ClientConnection.streamEnded = () -> {
            oneEnded.countDown();
            awaitUninterruptibly(noted);
        };
        ClientConnection.clientEndRead = noted::countDown;
        return () -> {
            ClientConnection.clientEndFound = null;
            ClientConnection.streamEnded = null;
            ClientConnection.clientEndRead = null;
        };
    }

    private static void awaitUninterruptibly(java.util.concurrent.CountDownLatch latch) {
        try {
            if (!latch.await(20, TimeUnit.SECONDS)) throw new AssertionError("does not come");
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    /** Has a connection that the proxy has given a GOAWAY for an error close only once its client has. */
    public static AutoCloseable closesAfterItsClient() {
        java.util.concurrent.CountDownLatch noted = new java.util.concurrent.CountDownLatch(1);
        ClientConnection.lastWordSaid = () -> awaitUninterruptibly(noted);
        ClientConnection.clientEndRead = noted::countDown;
        return () -> {
            ClientConnection.lastWordSaid = null;
            ClientConnection.clientEndRead = null;
        };
    }

    /** Has the HTTP/2 connections of {@code proxy}'s clients closed soon if they answer no PING, as an agent's tunnel is. */
    public static void keepalive(HttpProxyServer proxy) {
        for (ClientConnection c : ((DefaultHttpProxyServer) proxy).connections) {
            if (c.http2 != null) c.http2.keepalive(TimeUnit.MILLISECONDS.toNanos(100), TimeUnit.MILLISECONDS.toNanos(100));
        }
    }

    /** As {@link #closesAfterItsClient}; {@code decided} runs as the proxy has decided to close. */
    public static AutoCloseable closesAfterItsClient(Runnable decided) {
        AutoCloseable hooks = closesAfterItsClient();
        Runnable waits = ClientConnection.lastWordSaid;
        ClientConnection.lastWordSaid = () -> {
            decided.run();
            waits.run();
        };
        return hooks;
    }

    /** Has the proxy decide to close each HTTP/2 or HTTP/3 connection of its clients, and get no further. */
    public static void beginsToClose(HttpProxyServer proxy) {
        for (ClientConnection c : ((DefaultHttpProxyServer) proxy).connections) {
            if (c.http2 != null) c.http2.closingItself();
            if (c.http3 != null) c.http3.closingItself();
        }
    }

    /** Has QUIC fail for each HTTP/3 client of {@code proxy}, for an error of its own: a datagram that cannot be read. */
    public static void quicFails(HttpProxyServer proxy) {
        try {
            for (ClientConnection c : ((DefaultHttpProxyServer) proxy).connections) {
                Http3Connection h3 = c.http3;
                if (h3 == null) continue;
                Object driver = field(h3.quic, "driver");
                java.lang.reflect.Constructor<?> inbound = Class.forName("io.github.mahmoudimus.quic.ConnectionDriver$Inbound")
                        .getDeclaredConstructors()[0];
                inbound.setAccessible(true);
                @SuppressWarnings("unchecked")
                java.util.Queue<Object> datagrams = (java.util.Queue<Object>) field(driver, "inbound");
                datagrams.add(inbound.newInstance(null, null, 0, null));
                java.lang.reflect.Method wake = driver.getClass().getDeclaredMethod("wake");
                wake.setAccessible(true);
                wake.invoke(driver);
            }
        } catch (ReflectiveOperationException e) {
            throw new AssertionError(e);
        }
    }

    private static Object field(Object of, String name) throws ReflectiveOperationException {
        java.lang.reflect.Field f = of.getClass().getDeclaredField(name);
        f.setAccessible(true);
        return f.get(of);
    }

    /** Has an upload whose client is gone say so only once its exchange has given it up for another reason. */
    public static AutoCloseable uploadsFailLate() {
        java.util.concurrent.CountDownLatch givenUp = new java.util.concurrent.CountDownLatch(1);
        ClientConnection.uploadGivenUp = givenUp::countDown;
        ClientConnection.uploadFailed = () -> {
            try {
                if (!givenUp.await(20, TimeUnit.SECONDS)) throw new AssertionError("the upload is not given up");
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        };
        return () -> {
            ClientConnection.uploadFailed = null;
            ClientConnection.uploadGivenUp = null;
        };
    }

    /**
     * Holds the threads that end a wait whose client is gone, until this is closed: as on a machine too busy to
     * run them, where the interrupt that ends the proxy's threads comes first.
     */
    public static AutoCloseable waitsEndLate() {
        var threads = ClientWatch.threads;
        java.util.concurrent.CountDownLatch late = new java.util.concurrent.CountDownLatch(1);
        ClientWatch.threads = (name, task) -> threads.accept(name, !name.equals("MicroProxy-client-gone") ? task : () -> {
            try {
                org.microproxy.TestSupport.await(late, 20, TimeUnit.SECONDS);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            task.run();
        });
        return () -> {
            ClientWatch.threads = threads;
            late.countDown();
        };
    }

    /** Has {@code act} run once, as the close of a client connection has begun, before its sockets are closed. */
    public static AutoCloseable asACloseHasBegun(Runnable act) {
        java.util.concurrent.atomic.AtomicBoolean once = new java.util.concurrent.atomic.AtomicBoolean();
        ClientConnection.closeBegun = () -> {
            if (once.compareAndSet(false, true)) act.run();
        };
        return () -> ClientConnection.closeBegun = null;
    }

    /** The next wait of {@code proxy}'s that begins, for a server or before a retry. (Other tests' proxies may still have some.) */
    public static Wait nextWait(HttpProxyServer proxy) {
        return nextWait(proxy, false);
    }

    /** The next wait of {@code proxy}'s before a retry that begins, whatever others do. */
    public static Wait nextRetryWait(HttpProxyServer proxy) {
        return nextWait(proxy, true);
    }

    private static Wait nextWait(HttpProxyServer proxy, boolean retry) {
        CompletableFuture<ClientWatch> begun = new CompletableFuture<>();
        // (A client in a stream of another's connection has that one's port, too.)
        int port = proxy.getListenAddress().getPort();
        ClientWatch.begun = w -> {
            if ((w.ends || !retry) && w.socket.getLocalPort() == port) begun.complete(w);
        };
        return new Wait(begun);
    }

    /** A wait, once it has begun. */
    public record Wait(CompletableFuture<ClientWatch> begun) {

        /** Returns once it has begun. */
        public void begins() throws Exception {
            begun.get(20, TimeUnit.SECONDS);
            ClientWatch.begun = w -> { };
        }

        /** Has the proxy look at the wait as if it had lasted long enough. Returns whether a watch reads the client then. */
        public boolean look() throws Exception {
            ClientWatch watch = begun.get(20, TimeUnit.SECONDS);
            ClientWatch.begun = w -> { };
            watch.look(System.nanoTime() + ClientWatch.AFTER_NANOS);
            return watch.reading();
        }

        /** Whether a watch reads the client. */
        public boolean watched() {
            return begun.join().reading();
        }

        /** Closes the stream that the client's connection runs in, as its own exchange or a timer of it does. */
        public void closeStream() {
            ((ClientChannel) Tls.carrier(begun.join().socket)).close();
        }

        /**
         * Has the reader of that stream, one of HTTP/3, reset it for an error. Returns whether what runs in
         * it was told, and only once it was reset: told before, it might end the stream in another way.
         */
        public boolean failStream() {
            Http3StreamChannel stream = (Http3StreamChannel) Tls.carrier(begun.join().socket);
            CompletableFuture<Boolean> reset = new CompletableFuture<>();
            stream.onEndedByProxy(() -> {
                try {
                    stream.reader.stream.getOutputStream().write(0);
                    stream.reader.stream.getOutputStream().flush();
                    reset.complete(false);
                } catch (IOException e) {
                    reset.complete(true);
                }
            });
            stream.reader.resetBothWays(Http3ErrorCode.H3_MESSAGE_ERROR);
            return reset.getNow(false);
        }

        /** Whether the client has reset the stream that its connection runs in. */
        public boolean streamReset() {
            StreamSocket.Stream stream = Tls.carrier(begun.join().socket);
            return stream instanceof Http2StreamChannel h2 ? h2.reset
                    : ((Http3StreamChannel) stream).reader.endedBy.get() == EndedBy.Side.PEER;
        }
    }
}

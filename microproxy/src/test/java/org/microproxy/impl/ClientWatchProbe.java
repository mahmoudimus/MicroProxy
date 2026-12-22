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

    /** The next wait that begins, for a server or before a retry, of any proxy. */
    public static Wait nextWait() {
        CompletableFuture<ClientWatch> begun = new CompletableFuture<>();
        ClientWatch.begun = begun::complete;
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
                    : ((Http3StreamChannel) stream).reader.resetByPeer();
        }
    }
}

package org.microproxy.impl;

import java.io.DataInputStream;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.ServerSocket;
import java.net.Socket;
import java.util.Arrays;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import org.microproxy.TestSupport;

/** Passes a TLS client's records on to the proxy, a long one of them a byte at a time. */
final class TlsRecordInPieces implements AutoCloseable {
    static final int LONG = 1_000;
    private static final long PACE_MILLIS = 20;
    private final ServerSocket listener = new ServerSocket(0, 1, TestSupport.LOOPBACK);
    private final ScheduledExecutorService pace = Executors.newSingleThreadScheduledExecutor();
    private final Socket proxy;
    /** Done once the first bytes of the record have gone, and the others follow. */
    final CompletableFuture<Void> begun = new CompletableFuture<>();
    private volatile Socket client;
    private volatile int first;
    private byte[] record;
    private int at;

    TlsRecordInPieces(Socket proxy) throws IOException {
        this.proxy = proxy;
        proxy.setTcpNoDelay(true);
        Thread.ofVirtual().start(this::serve);
    }

    int port() {
        return listener.getLocalPort();
    }

    /**
     * The next record of at least {@link #LONG} bytes goes in pieces, the first of {@code sent} bytes. (Not
     * the end of the handshake, nor a short request before it, which may still be on their way.)
     */
    void nextInPieces(int sent) {
        first = sent;
    }

    private void serve() {
        try {
            client = listener.accept();
            Thread.ofVirtual().start(() -> {
                try {
                    proxy.getInputStream().transferTo(client.getOutputStream());
                } catch (IOException e) {
                    // the test's end
                }
            });
            DataInputStream in = new DataInputStream(client.getInputStream());
            while (true) {
                byte[] header = in.readNBytes(5);
                if (header.length < 5) return;
                byte[] whole = Arrays.copyOf(header, 5 + ((header[3] & 0xff) << 8 | header[4] & 0xff));
                in.readFully(whole, 5, whole.length - 5);
                if (first == 0 || whole.length < LONG) {
                    proxy.getOutputStream().write(whole);
                    continue;
                }
                synchronized (this) {
                    record = whole;
                    send(first);
                }
                begun.complete(null);
                pace.scheduleAtFixedRate(() -> send(1), PACE_MILLIS, PACE_MILLIS, TimeUnit.MILLISECONDS);
                return; // (the only one: nothing follows it)
            }
        } catch (IOException e) {
            begun.completeExceptionally(e);
        }
    }

    private synchronized void send(int n) {
        n = Math.min(n, record.length - at);
        try {
            if (n > 0) proxy.getOutputStream().write(record, at, n);
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
        at += n;
    }

    /** Sends what is left of the record at once, if the proxy still takes it. Returns how much that was. */
    synchronized int rest() {
        int left = record.length - at;
        try {
            send(left);
        } catch (UncheckedIOException e) {
            // (It has closed the connection, as it may once a deadline has passed.)
        }
        return left;
    }

    @Override
    public void close() throws IOException {
        pace.shutdownNow();
        listener.close();
        if (client != null) client.close();
    }
}

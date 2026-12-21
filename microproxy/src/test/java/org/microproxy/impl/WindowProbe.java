package org.microproxy.impl;

import java.io.IOException;
import java.util.concurrent.CountDownLatch;
import org.microproxy.HttpProxyServer;

/** The send window of a proxy's one HTTP/2 connection with a client, for tests. */
public final class WindowProbe {

    private final Http2Connection connection;

    public WindowProbe(HttpProxyServer proxy) {
        connection = CloseProbe.http2(proxy).getFirst();
    }

    /** Writes {@code n} bytes of the response on stream {@code id}, more of which is to follow at once. */
    public Void write(int id, int n) throws IOException {
        Http2StreamChannel s;
        connection.stateLock.lock();
        try {
            s = connection.streams.get(id);
        } finally {
            connection.stateLock.unlock();
        }
        connection.writeData(s, new byte[n], 0, n, false, false);
        return null;
    }

    /** What is left of the connection's window. */
    public int left() {
        connection.stateLock.lock();
        try {
            return connection.flow.connectionSendWindow().available();
        } finally {
            connection.stateLock.unlock();
        }
    }

    /** How many streams wait for window. */
    public int waiting() {
        connection.stateLock.lock();
        try {
            return connection.stateLock.getWaitQueueLength(connection.windowOpened);
        } finally {
            connection.stateLock.unlock();
        }
    }

    /** Opened to let the write held up go on; null if none is to be. */
    private static volatile CountDownLatch held;

    /** Holds up the write that has taken the last of the window, until {@link #letGo}. */
    public void holdLastWrite() {
        CountDownLatch go = new CountDownLatch(1);
        held = go;
        Http2Endpoint.writing = (endpoint, opening) -> {
            if (endpoint != connection || left() > 0) return;
            try {
                go.await();
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        };
    }

    /** Ends what {@link #holdLastWrite} began, if anything. */
    public static void letGo() {
        Http2Endpoint.writing = (endpoint, opening) -> {};
        CountDownLatch go = held;
        held = null;
        if (go != null) go.countDown();
    }
}

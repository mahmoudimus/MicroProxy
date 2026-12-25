package org.microproxy;

import java.io.IOException;
import java.io.InputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * A stand-in for a chained proxy, which answers every request itself, and which can fail as only a
 * proxy does: as a SOCKS5 one that lets nobody in, or as one that answers nothing at all.
 */
final class FailingProxy implements ChainedProxy, AutoCloseable {

    enum State { WORKS, REFUSES, SILENT }

    private final TestSupport.RawServer server;
    private final CountDownLatch over = new CountDownLatch(1);
    private final InetSocketAddress address;
    private final boolean socks;
    volatile State state = State.WORKS;
    volatile int status = 200;
    /** The connections it was asked something on, by a client's request. */
    final AtomicInteger connections = new AtomicInteger();
    /** The requests it answered or was silent to, but for a check's. */
    final AtomicInteger requests = new AtomicInteger();
    /** How often it was asked whether it is there. */
    final AtomicInteger checks = new AtomicInteger();

    private FailingProxy(boolean socks, String body) {
        this.socks = socks;
        this.server = TestSupport.rawServer(s -> serve(s, body));
        this.address = new InetSocketAddress("127.0.0.1", server.port());
    }

    /** A SOCKS5 proxy, which {@link State#REFUSES} to let anyone in if told so. */
    static FailingProxy socks(String body) {
        return new FailingProxy(true, body);
    }

    /** An HTTP proxy. */
    static FailingProxy http(String body) {
        return new FailingProxy(false, body);
    }

    private void serve(Socket s, String body) throws IOException {
        InputStream in = s.getInputStream();
        if (state == State.SILENT) {
            silent();
            return;
        }
        if (socks) {
            in.readNBytes(3);
            if (state == State.REFUSES) {
                connections.incrementAndGet();
                s.getOutputStream().write(new byte[] {5, (byte) 0xff});
                return;
            }
            s.getOutputStream().write(new byte[] {5, 0});
            byte[] head = in.readNBytes(4);
            if (head.length < 4) return; // (a check)
            in.readNBytes((head[3] == 1 ? 4 : in.read()) + 2);
            s.getOutputStream().write(new byte[] {5, 0, 0, 1, 0, 0, 0, 0, 0, 0});
        }
        connections.incrementAndGet();
        while (true) {
            String head = TestSupport.readUntil(in, "\r\n\r\n");
            if (head.isEmpty()) return;
            if (state == State.SILENT) {
                silent();
                return;
            }
            if (head.startsWith("OPTIONS * ")) {
                checks.incrementAndGet();
                connections.decrementAndGet();
            } else {
                requests.incrementAndGet();
            }
            TestSupport.write(s.getOutputStream(), "HTTP/1.1 " + status + " Its Own\r\nContent-Length: " + body.length() + "\r\n\r\n" + body);
        }
    }

    private void silent() {
        try {
            over.await();
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    int port() {
        return server.port();
    }

    /** Its cluster's outlier stats. */
    String outliers() {
        return "cluster.127_0_0_1_" + port() + ".outlier_detection.";
    }

    @Override
    public InetSocketAddress getChainedProxyAddress() {
        return address;
    }

    @Override
    public ChainedProxyType getChainedProxyType() {
        return socks ? ChainedProxyType.SOCKS5 : ChainedProxyType.HTTP;
    }

    @Override
    public void close() throws IOException {
        over.countDown();
        server.close();
    }
}

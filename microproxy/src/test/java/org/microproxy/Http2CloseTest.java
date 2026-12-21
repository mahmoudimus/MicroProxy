package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.sun.net.httpserver.HttpServer;
import io.github.mahmoudimus.http2.Frame;
import java.io.ByteArrayOutputStream;
import java.io.FilterInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.Socket;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.microproxy.impl.CloseProbe;
import org.microproxy.tls.CertificateAuthority;

/** How the proxy closes an HTTP/2 client that one of its threads is writing to. */
class Http2CloseTest {

    private static final CertificateAuthority CA = CertificateAuthority.generate("HTTP/2 close CA");
    /** The type of a TLS alert record: in TLS 1.2, a close_notify is one. */
    private static final int ALERT = 21;

    private final List<AutoCloseable> closing = new ArrayList<>();

    @AfterEach
    void tearDown() {
        for (int i = closing.size() - 1; i >= 0; i--) {
            try {
                closing.get(i).close();
            } catch (Exception e) {
                // next
            }
        }
    }

    private HttpProxyServer proxy(HttpServer origin) {
        HttpProxyServer proxy = TestBootstrap.bootstrap().withPort(0).withDrainTime(Duration.ofMillis(200))
                .withIdleConnectionTimeout(Duration.ofMinutes(10))
                .withReverseProxy("http://127.0.0.1:" + origin.getAddress().getPort())
                .withSslContextSource(() -> CA.serverContext("localhost")).start();
        closing.add(proxy::abort);
        return proxy;
    }

    /** An origin whose answer to anything has no end. */
    private HttpServer endless() {
        HttpServer origin = TestSupport.origin(exchange -> {
            exchange.sendResponseHeaders(200, 0);
            byte[] some = new byte[65_536];
            try (var out = exchange.getResponseBody()) {
                while (true) out.write(some);
            }
        });
        closing.add(() -> origin.stop(0));
        return origin;
    }

    /** A connection that keeps what it received. */
    private static final class Kept extends Socket {
        final ByteArrayOutputStream received = new ByteArrayOutputStream();

        Kept(HttpProxyServer proxy) throws IOException {
            super(proxy.getListenAddress().getAddress(), proxy.getListenAddress().getPort());
        }

        @Override
        public InputStream getInputStream() throws IOException {
            return new FilterInputStream(super.getInputStream()) {
                @Override
                public int read() throws IOException {
                    byte[] one = new byte[1];
                    return read(one, 0, 1) < 0 ? -1 : one[0] & 0xff;
                }

                @Override
                public int read(byte[] b, int off, int len) throws IOException {
                    int n = super.read(b, off, len);
                    if (n > 0) received.write(b, off, n);
                    return n;
                }
            };
        }

        /** The type of the last TLS record; fails if it was cut short. */
        int lastRecord() {
            byte[] all = received.toByteArray();
            int type = -1;
            int at = 0;
            while (at < all.length) {
                assertTrue(at + 5 <= all.length, "a record's header cut short");
                type = all[at];
                at += 5 + ((all[at + 3] & 0xff) << 8 | all[at + 4] & 0xff);
            }
            assertEquals(all.length, at, "the last record whole");
            return type;
        }
    }

    private H2TestClient client(HttpProxyServer proxy, Kept raw) throws IOException {
        closing.add(raw);
        SSLSocket tls = (SSLSocket) CA.clientContext().getSocketFactory().createSocket(raw, "localhost", raw.getPort(), true);
        SSLParameters params = tls.getSSLParameters();
        params.setApplicationProtocols(new String[] {"h2"});
        params.setProtocols(new String[] {"TLSv1.2"}); // (its records say which is an alert)
        tls.setSSLParameters(params);
        tls.startHandshake();
        H2TestClient c = H2TestClient.over(tls, "localhost").handshake();
        c.tls.setSoTimeout(30_000);
        return c;
    }

    /** Reads to the end of the connection: every frame whole, then a close_notify. Returns the PINGs. */
    private static List<Long> readToItsEnd(H2TestClient c, Kept raw) throws IOException {
        List<Long> pings = new ArrayList<>();
        for (Frame f = c.reader.readFrame(); f != null; f = c.reader.readFrame()) {
            if (f instanceof Frame.Ping p) pings.add(p.opaqueData());
        }
        assertEquals(ALERT, raw.lastRecord(), "close_notify last");
        return pings;
    }

    @Test
    void aFrameBeingWrittenIsWholeAndTheCloseSaidWhenTheClientReadsOn() throws Exception {
        HttpProxyServer proxy = proxy(endless());
        Kept raw = new Kept(proxy);
        H2TestClient c = client(proxy, raw);
        c.get(1, "/endless");
        c.writer.writeWindowUpdate(0, Integer.MAX_VALUE - 65_535);
        c.writer.writeWindowUpdate(1, Integer.MAX_VALUE - 65_535);
        c.writer.flush();
        TestSupport.eventually("the proxy's write waiting for the client", () -> CloseProbe.writeStalled(proxy));
        CloseProbe.lastWriteWithin(proxy, Duration.ofMinutes(10));
        CompletableFuture<Void> stopped = CompletableFuture.runAsync(proxy::abort);
        TestSupport.eventually("the close waiting for the write", () -> CloseProbe.closeWaits(proxy));
        readToItsEnd(c, raw);
        stopped.get(30, TimeUnit.SECONDS);
    }

    @Test
    void aWriterThatHasNotBegunAsTheConnectionClosesIsWaitedForToo() throws Exception {
        HttpProxyServer proxy = proxy(endless());
        Kept raw = new Kept(proxy);
        H2TestClient c = client(proxy, raw);
        CloseProbe.lastWriteWithin(proxy, Duration.ofMinutes(10));
        java.util.function.BooleanSupplier noWriter = CloseProbe.noWriter(proxy);
        Runnable written = CloseProbe.holdWrites(proxy);
        CompletableFuture<Void> stopped;
        try {
            stopped = CompletableFuture.runAsync(proxy::abort);
            TestSupport.eventually("the close waiting for the writer", () -> CloseProbe.closeWaits(proxy));
            CloseProbe.ping(proxy, 42);
        } finally {
            written.run();
        }
        assertEquals(List.of(42L), readToItsEnd(c, raw));
        stopped.get(30, TimeUnit.SECONDS);
        assertTrue(noWriter.getAsBoolean(), "a later writer finds the lock free, and the connection closed");
    }

    /** The second would otherwise close the socket while the first still waits, and cut the writer's frame. */
    @Test
    void eachOfTwoThreadsThatCloseTheConnectionWaitsForItsWriter() throws Exception {
        HttpProxyServer proxy = proxy(endless());
        Kept raw = new Kept(proxy);
        H2TestClient c = client(proxy, raw);
        CloseProbe.lastWriteWithin(proxy, Duration.ofMinutes(10));
        Runnable written = CloseProbe.holdWrites(proxy);
        List<Thread> closers;
        try {
            closers = CloseProbe.closeTwice(proxy);
            TestSupport.eventually("both waiting for the writer", () -> CloseProbe.waitForWriter(proxy, closers));
            CloseProbe.ping(proxy, 42);
        } finally {
            written.run();
        }
        assertEquals(List.of(42L), readToItsEnd(c, raw));
        for (Thread t : closers) assertTrue(t.join(Duration.ofSeconds(30)), "closed");
    }

    /** Thirty writers that never end, each given three seconds: a stop that took them in turn would take 90. */
    @Test
    void aStopWaitsForTheWritersOfAllItsClientsTogether() throws Exception {
        for (boolean graceful : new boolean[] {false, true}) {
            HttpProxyServer proxy = proxy(endless());
            List<H2TestClient> clients = new ArrayList<>();
            for (int i = 0; i < 30; i++) clients.add(client(proxy, new Kept(proxy)));
            assertEquals(30, CloseProbe.clients(proxy));
            CloseProbe.lastWriteWithin(proxy, Duration.ofSeconds(3));
            Runnable release = CloseProbe.holdWrites(proxy);
            try {
                CompletableFuture.runAsync(graceful ? proxy::stop : proxy::abort).get(45, TimeUnit.SECONDS);
                for (H2TestClient c : clients) assertTrue(c.closedByServer());
            } finally {
                release.run();
            }
        }
    }
}

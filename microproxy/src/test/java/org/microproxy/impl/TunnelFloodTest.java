package org.microproxy.impl;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.mahmoudimus.http2.Frame;
import io.github.mahmoudimus.http2.FrameReader;
import io.github.mahmoudimus.http2.FrameWriter;
import io.github.mahmoudimus.http2.Http2Settings;
import java.io.BufferedOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.microproxy.TestSupport;

/** An agent's tunnel over HTTP/2 whose relay reads nothing, while the tunnel waits to write. */
class TunnelFloodTest {

    private final ServerSocket listener = listen();
    private GatedSocket near;
    private Socket far;
    private FrameReader reader;
    private FrameWriter writer;
    private Socket tunnel;
    private CompletableFuture<Throwable> stalled;

    /** Whose writes wait while the gate is shut, as with a peer that reads nothing; closing it ends them. */
    private static final class GatedSocket extends Socket {
        private final CountDownLatch waits = new CountDownLatch(1);
        private final CountDownLatch open = new CountDownLatch(1);
        private volatile boolean shut;
        private volatile boolean broken;
        private final java.util.concurrent.atomic.AtomicInteger writes = new java.util.concurrent.atomic.AtomicInteger();

        GatedSocket(InetAddress address, int port) throws IOException {
            super(address, port);
        }

        @Override
        public OutputStream getOutputStream() throws IOException {
            OutputStream out = super.getOutputStream();
            return new OutputStream() {
                @Override
                public void write(int b) throws IOException {
                    write(new byte[] {(byte) b}, 0, 1);
                }

                @Override
                public void write(byte[] b, int off, int len) throws IOException {
                    if (shut) {
                        waits.countDown();
                        HandedFrames.await(open, 60_000);
                    }
                    writes.incrementAndGet();
                    if (broken) throw new IOException("broken");
                    out.write(b, off, len);
                }
            };
        }

        @Override
        public void close() throws IOException {
            super.close();
            open.countDown();
        }
    }

    private static ServerSocket listen() {
        try {
            return new ServerSocket(0, 1, TestSupport.LOOPBACK);
        } catch (IOException e) {
            throw new java.io.UncheckedIOException(e);
        }
    }

    /** A tunnel that is open, one of its writes waiting. */
    @BeforeEach
    void open() throws Exception {
        near = new GatedSocket(TestSupport.LOOPBACK, listener.getLocalPort());
        far = listener.accept();
        far.setSoTimeout(30_000);
        reader = new FrameReader(far.getInputStream());
        writer = new FrameWriter(new BufferedOutputStream(far.getOutputStream()));
        CompletableFuture<Void> relay = CompletableFuture.runAsync(() -> {
            try {
                reader.readClientPreface();
                writer.writeSettings(Map.of(Http2Settings.ENABLE_CONNECT_PROTOCOL, 1L));
                writer.flush();
                while (!(reader.readFrame() instanceof Frame.Headers)) { }
                writer.writeHeaders(1, new byte[] {(byte) 0x88}, false); // :status 200
                writer.flush();
            } catch (IOException e) {
                throw new java.io.UncheckedIOException(e);
            }
        });
        tunnel = TunnelProbe.openStream(near, "nb", "t0ken");
        relay.get(30, TimeUnit.SECONDS);
        near.shut = true;
        stalled = CompletableFuture.supplyAsync(() -> {
            try {
                tunnel.getOutputStream().write(7);
                return null;
            } catch (IOException e) {
                return e;
            }
        });
        assertTrue(near.waits.await(30, TimeUnit.SECONDS));
        for (int i = 0; i < HandedFrames.MAX; i++) writer.writePing(false, i);
        writer.writeData(1, new byte[] {42}, 0, 1, false);
        writer.flush();
        assertEquals(42, tunnel.getInputStream().read(), "read on, past as many PINGs as may wait");
    }

    @AfterEach
    void close() throws IOException {
        HandedFrames.lastWriteMillis = HandedFrames.LAST_WRITE_MILLIS;
        near.close();
        far.close();
        listener.close();
    }

    @Test
    void whatWaitedIsAnsweredInOrderOnceTheRelayReads() throws Exception {
        near.open.countDown();
        for (int i = 0; i < HandedFrames.MAX; i++) {
            Frame frame = reader.readFrame();
            while (!(frame instanceof Frame.Ping)) frame = reader.readFrame();
            assertEquals(new Frame.Ping(true, i), frame);
        }
        assertEquals(null, stalled.get(30, TimeUnit.SECONDS));
        assertFalse(near.isClosed());
    }

    /** Its GOAWAY, which cannot be written, is not waited for. */
    @Test
    void aCloseWhoseLastWriteFailsDoesNotWait() throws Exception {
        near.open.countDown();
        assertEquals(null, stalled.get(30, TimeUnit.SECONDS));
        TestSupport.eventually("the answers written", () -> !TunnelProbe.writes(tunnel));
        HandedFrames.lastWriteMillis = 60_000;
        near.broken = true;
        CompletableFuture.runAsync(() -> closeQuietly(tunnel)).get(30, TimeUnit.SECONDS);
        assertTrue(near.isClosed());
    }

    /** Nor is anything written to a connection that has failed. */
    @Test
    void aTunnelWhoseConnectionFailedClosesWithoutAWord() throws Exception {
        near.open.countDown();
        assertEquals(null, stalled.get(30, TimeUnit.SECONDS));
        TestSupport.eventually("the answers written", () -> !TunnelProbe.writes(tunnel));
        far.close();
        TestSupport.eventually("the connection closed", near::isClosed);
        int before = near.writes.get();
        closeQuietly(tunnel);
        assertEquals(before, near.writes.get());
    }

    private static void closeQuietly(Socket socket) {
        Tls.closeQuietly(socket);
    }

    @Test
    void oneMoreEndsTheTunnel() throws Exception {
        writer.writePing(false, -1);
        writer.flush();
        IOException lost = assertThrows(IOException.class, () -> tunnel.getInputStream().read());
        assertTrue(lost.getMessage().contains("the relay reads no answers"), lost.getMessage());
        assertInstanceOf(IOException.class, stalled.get(30, TimeUnit.SECONDS));
        TestSupport.eventually("the connection closed", near::isClosed);
    }
}

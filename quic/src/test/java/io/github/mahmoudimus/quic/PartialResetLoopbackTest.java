package io.github.mahmoudimus.quic;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.mahmoudimus.quic.connection.TransportConfig;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.time.Duration;
import java.util.Arrays;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

/**
 * {@link QuicStream#resetAt(long, long)} over real UDP sockets on the loopback interface: a reader
 * on the server and a writer on the client run on threads of their own while the client resets the
 * stream with a reliable prefix (draft-ietf-quic-reliable-stream-reset-11), and the reader gets the
 * prefix, then a {@link QuicStreamException}.
 */
@Timeout(value = 120, unit = TimeUnit.SECONDS)
class PartialResetLoopbackTest {

    private static final Duration WAIT = Duration.ofSeconds(10);

    private QuicServer server;
    private QuicClient client;

    @AfterEach
    void stop() {
        if (client != null) {
            client.close();
        }
        if (server != null) {
            server.close();
        }
    }

    /** Connects a client to a server whose transport advertises reset_stream_at or not. */
    private QuicConnection connect(boolean serverAdvertises, long streamWindow) throws IOException {
        TransportConfig serverTransport = TransportConfig.builder().resetStreamAt(serverAdvertises)
                .streamReceiveWindow(streamWindow).build();
        server = QuicServer.bind(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0),
                LoopbackTest.serverConfig(serverTransport));
        client = QuicClient.create(LoopbackTest.clientConfig(TransportConfig.defaults()));
        return client.connect(server.localAddress(), "localhost", WAIT);
    }

    /**
     * What a reader got.
     *
     * @param data the bytes read
     * @param failure what ended the stream, or null for its end
     */
    record Received(byte[] data, IOException failure) {}

    /** Accepts the server's connection and first stream, then reads it once {@code go} opens. */
    private CompletableFuture<Received> reader(CountDownLatch go) {
        return reader(go, new CountDownLatch(1));
    }

    /**
     * Accepts the server's connection and first stream, counts {@code accepted} down, then reads
     * the stream once {@code go} opens.
     */
    private CompletableFuture<Received> reader(CountDownLatch go, CountDownLatch accepted) {
        CompletableFuture<Received> result = new CompletableFuture<>();
        Thread.ofVirtual().start(() -> {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            try {
                QuicConnection c = server.accept(WAIT);
                assertNotNull(c, "the server accepted a connection");
                InputStream in = c.acceptStream().getInputStream();
                accepted.countDown();
                go.await();
                byte[] buf = new byte[16 * 1024];
                for (int n; (n = in.read(buf)) >= 0; ) {
                    out.write(buf, 0, n);
                }
                result.complete(new Received(out.toByteArray(), null));
            } catch (IOException e) {
                result.complete(new Received(out.toByteArray(), e));
            } catch (Throwable t) {
                result.completeExceptionally(t);
            }
        });
        return result;
    }

    private static void assertResetAfterPrefix(Received r, byte[] data, long reliableSize, long code) {
        QuicStreamException e = assertInstanceOf(QuicStreamException.class, r.failure());
        assertEquals(QuicStreamException.Kind.RESET, e.kind());
        assertEquals(code, e.errorCode());
        // A reader may read past a Reliable Size it has not received yet, never stop short of it
        assertTrue(r.data().length >= reliableSize, r.data().length + " < " + reliableSize);
        assertArrayEquals(Arrays.copyOf(data, r.data().length), r.data());
    }

    @Test
    void concurrentReaderGetsThePrefixThenTheReset() throws Exception {
        QuicConnection c = connect(true, 1 << 20);
        byte[] data = LoopbackTest.data(1, 400_000);
        QuicStream s = c.openBidirectionalStream();
        CountDownLatch go = new CountDownLatch(1);
        go.countDown(); // the reader reads while the writer writes
        CompletableFuture<Received> reader = reader(go);
        Thread writer = Thread.ofVirtual().start(() -> {
            try {
                OutputStream out = s.getOutputStream();
                for (int off = 0; off < data.length; off += 10_000) {
                    out.write(data, off, 10_000);
                }
            } catch (IOException e) {
                throw new java.io.UncheckedIOException(e);
            }
        });
        writer.join();
        s.resetAt(42, 300_000);
        Received r = reader.get(60, TimeUnit.SECONDS);
        assertResetAfterPrefix(r, data, 300_000, 42);
        assertTrue(c.isOpen(), String.valueOf(c.closeReason()));
        assertThrows(IOException.class, () -> s.getOutputStream().write(1), "the output is closed");
        c.close();
    }

    @Test
    void resetAtWhileAWriterIsBlockedDeliversThePrefix() throws Exception {
        // A 64 KiB stream window and a reader that waits: the writer blocks on flow control
        QuicConnection c = connect(true, 64 * 1024);
        byte[] data = LoopbackTest.data(2, 1 << 20);
        QuicStream s = c.openBidirectionalStream();
        CountDownLatch go = new CountDownLatch(1);
        CompletableFuture<Received> reader = reader(go);
        CountDownLatch submitted = new CountDownLatch(1);
        CompletableFuture<IOException> writer = new CompletableFuture<>();
        Thread.ofVirtual().start(() -> {
            try {
                OutputStream out = s.getOutputStream();
                out.write(data, 0, 50_000); // within the window, so all of it is taken
                submitted.countDown();
                out.write(data, 50_000, data.length - 50_000);
                writer.complete(null);
            } catch (IOException e) {
                writer.complete(e);
            }
        });
        assertTrue(submitted.await(30, TimeUnit.SECONDS));
        s.resetAt(42, 50_000);
        IOException w = writer.get(30, TimeUnit.SECONDS);
        assertNotNull(w, "the blocked write fails once the output is reset");
        go.countDown();
        Received r = reader.get(60, TimeUnit.SECONDS);
        assertResetAfterPrefix(r, data, 50_000, 42);
        assertTrue(r.data().length <= 64 * 1024, "nothing past the window was sent");
        c.close();
    }

    /** A plain reset fails a writer already waiting for flow-control credit, as resetAt does. */
    @Test
    void resetWhileAWriterIsBlockedFailsTheWrite() throws Exception {
        QuicConnection c = connect(true, 64 * 1024);
        byte[] data = LoopbackTest.data(3, 1 << 20);
        QuicStream s = c.openBidirectionalStream();
        CountDownLatch go = new CountDownLatch(1);
        CompletableFuture<Received> reader = reader(go);
        CompletableFuture<IOException> writer = new CompletableFuture<>();
        Thread writing = Thread.ofVirtual().start(() -> {
            try {
                s.getOutputStream().write(data);
                writer.complete(null);
            } catch (IOException e) {
                writer.complete(e);
            }
        });
        // Waiting for credit: the window is far smaller than the write, and the reader reads nothing.
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(30);
        while (writing.getState() != Thread.State.WAITING && System.nanoTime() < deadline) {
            Thread.onSpinWait();
        }
        assertEquals(Thread.State.WAITING, writing.getState(), "the writer waits for credit");
        s.reset(42);
        IOException w = writer.get(10, TimeUnit.SECONDS);
        assertNotNull(w, "the blocked write fails once the output is reset");
        go.countDown();
        reader.get(60, TimeUnit.SECONDS);
        c.close();
    }

    @Test
    void rejectedResetAtLeavesTheStreamWorking() throws Exception {
        QuicConnection c = connect(true, 1 << 20);
        byte[] data = LoopbackTest.data(3, 30_000);
        QuicStream s = c.openBidirectionalStream();
        CountDownLatch go = new CountDownLatch(1);
        go.countDown();
        CompletableFuture<Received> reader = reader(go);
        OutputStream out = s.getOutputStream();
        out.write(data, 0, 10_000);
        assertThrows(IllegalArgumentException.class, () -> s.resetAt(42, 10_001), "more than was written");
        assertThrows(IllegalArgumentException.class, () -> s.resetAt(-1, 0));
        out.write(data, 10_000, 20_000);
        out.close();
        Received r = reader.get(60, TimeUnit.SECONDS);
        assertNull(r.failure(), "the stream ended normally");
        assertArrayEquals(data, r.data());
        c.close();
    }

    @Test
    void rejectedResetLeavesTheStreamWorking() throws Exception {
        QuicConnection c = connect(true, 1 << 20);
        byte[] data = LoopbackTest.data(6, 30_000);
        QuicStream s = c.openBidirectionalStream();
        CountDownLatch go = new CountDownLatch(1);
        go.countDown();
        CompletableFuture<Received> reader = reader(go);
        OutputStream out = s.getOutputStream();
        out.write(data, 0, 10_000);
        assertThrows(IllegalArgumentException.class, () -> s.reset(-1), "not a varint");
        assertThrows(IllegalArgumentException.class, () -> s.reset(1L << 62), "not a varint");
        out.write(data, 10_000, 20_000);
        out.close();
        Received r = reader.get(60, TimeUnit.SECONDS);
        assertNull(r.failure(), "the stream ended normally");
        assertArrayEquals(data, r.data());
        c.close();
    }

    @Test
    void aServerThatDidNotAdvertiseItGetsAPlainReset() throws Exception {
        QuicConnection c = connect(false, 1 << 20);
        byte[] data = LoopbackTest.data(4, 20_000);
        QuicStream s = c.openBidirectionalStream();
        CountDownLatch go = new CountDownLatch(1);
        CompletableFuture<Received> reader = reader(go);
        s.getOutputStream().write(data);
        s.resetAt(42, 20_000);
        go.countDown();
        Received r = reader.get(60, TimeUnit.SECONDS);
        QuicStreamException e = assertInstanceOf(QuicStreamException.class, r.failure());
        assertEquals(42, e.errorCode());
        assertArrayEquals(Arrays.copyOf(data, r.data().length), r.data());
        assertTrue(c.isOpen(), "no RESET_STREAM_AT went to a server that would reject it");
        c.close();
    }

    @Test
    void closingTheConnectionWithAPrefixPendingEndsTheReader() throws Exception {
        QuicConnection c = connect(true, 64 * 1024);
        byte[] data = LoopbackTest.data(5, 60_000);
        QuicStream s = c.openBidirectionalStream();
        CountDownLatch go = new CountDownLatch(1);
        CountDownLatch accepted = new CountDownLatch(1);
        CompletableFuture<Received> reader = reader(go, accepted);
        s.getOutputStream().write(data);
        // The server must have the connection and the stream before the close, or it never accepts them
        assertTrue(accepted.await(30, TimeUnit.SECONDS), "the server accepted the stream");
        s.resetAt(42, 60_000);
        c.close(7, "done");
        go.countDown();
        Received r = reader.get(60, TimeUnit.SECONDS);
        // Either the prefix and the reset made it before the close, or the connection's end shows
        assertNotNull(r.failure(), "the reader does not see a clean end of stream");
        assertArrayEquals(Arrays.copyOf(data, r.data().length), r.data());
        assertThrows(IOException.class, () -> s.resetAt(42, 0), "the connection is gone");
    }
}

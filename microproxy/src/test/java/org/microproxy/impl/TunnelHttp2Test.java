package org.microproxy.impl;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.mahmoudimus.http2.ErrorCode;
import io.github.mahmoudimus.http2.Frame;
import io.github.mahmoudimus.http2.FrameReader;
import io.github.mahmoudimus.http2.FrameWriter;
import io.github.mahmoudimus.http2.HeaderField;
import io.github.mahmoudimus.http2.HpackEncoder;
import io.github.mahmoudimus.http2.Http2Settings;
import java.io.ByteArrayOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketException;
import java.net.URI;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.microproxy.TestSupport;

/** What an agent's tunnel over HTTP/2 ({@link TunnelHttp2}) writes within the relay's window, to a relay of the test's own. */
@Timeout(value = 60, unit = TimeUnit.SECONDS)
class TunnelHttp2Test {

    private ServerSocket listener;
    private Socket agent;
    private Socket relay;
    private FrameReader reader;
    private FrameWriter writer;
    private StreamSocket tunnel;
    private TunnelHttp2 http2;
    private long pings;
    /** The DATA the relay got. */
    private final ByteArrayOutputStream got = new ByteArrayOutputStream();
    private boolean ended;

    @BeforeEach
    void connect() throws IOException {
        listener = new ServerSocket(0, 1, TestSupport.LOOPBACK);
        agent = new Socket(TestSupport.LOOPBACK, listener.getLocalPort());
        relay = listener.accept();
        relay.setSoTimeout(20_000);
        reader = new FrameReader(relay.getInputStream());
        writer = new FrameWriter(relay.getOutputStream());
    }

    @AfterEach
    void close() throws IOException {
        if (tunnel != null) tunnel.close();
        agent.close();
        relay.close();
        listener.close();
    }

    /** Opens the tunnel, on whose stream the relay takes {@code window} bytes. */
    private void open(long window) throws Exception {
        CompletableFuture<StreamSocket> opened = new CompletableFuture<>();
        Thread.ofVirtual().start(() -> {
            try {
                opened.complete(TunnelHttp2.open(agent, TunnelDialer.Relay.of(URI.create("https://relay.test")), "nb",
                        "t0ken", null, 65_535, 65_535, awaited -> { }));
            } catch (Throwable e) {
                opened.completeExceptionally(e);
            }
        });
        relay.getInputStream().readNBytes(24); // the client's preface
        writer.writeSettings(Map.of(Http2Settings.ENABLE_CONNECT_PROTOCOL, 1L, Http2Settings.INITIAL_WINDOW_SIZE, window));
        writer.flush();
        while (!(next() instanceof Frame.Headers)) { }
        writer.writeHeaders(1, new HpackEncoder().encode(List.of(new HeaderField(":status", "200"))), false);
        writer.flush();
        tunnel = opened.get(20, TimeUnit.SECONDS);
        http2 = (TunnelHttp2) tunnel.stream;
        settled();
    }

    private Frame next() throws IOException {
        Frame f = reader.readFrame();
        if (f == null) throw new EOFException("the agent closed the connection");
        if (f instanceof Frame.Data d) {
            assertFalse(ended, "DATA after the stream's end");
            assertTrue(d.data().length > 0 || d.endStream(), "an empty DATA frame");
            got.writeBytes(d.data());
            ended = d.endStream();
        }
        return f;
    }

    /** Reads until nothing more is under way: a PING's answer may overtake what waits to be written, but not a second one's. */
    private void settled() throws IOException {
        for (int i = 0; i < 2; i++) {
            long ping = ++pings;
            writer.writePing(false, ping);
            writer.flush();
            while (!(next() instanceof Frame.Ping p && p.ack() && p.opaqueData() == ping)) { }
        }
    }

    private void got(int bytes) throws IOException {
        while (got.size() < bytes) next();
        settled();
        assertEquals(bytes, got.size());
    }

    private void window(int more) throws IOException {
        writer.writeWindowUpdate(1, more);
        writer.flush();
    }

    /** Writes {@code bytes} to the tunnel on a thread of its own; how that ended. */
    private CompletableFuture<IOException> write(byte[] bytes) {
        CompletableFuture<IOException> end = new CompletableFuture<>();
        writing = Thread.ofVirtual().start(() -> {
            try {
                tunnel.getOutputStream().write(bytes);
                end.complete(null);
            } catch (IOException e) {
                end.complete(e);
            } catch (Throwable e) {
                end.completeExceptionally(e);
            }
        });
        return end;
    }

    private Thread writing;

    private void waitsForWindow() {
        Thread t = writing;
        TestSupport.eventually("the write waits", () -> t.getState() == Thread.State.WAITING);
    }

    private void waitToWrite(int threads) {
        TestSupport.eventually(threads + " wait to write", () -> http2.writeLock.getQueueLength() == threads);
    }

    @Test
    void aWindowTheRelayLoweredBeforeTheWriteIsKept() throws Exception {
        open(65_535);
        byte[] bytes = new byte[10_000];
        new java.util.Random(1).nextBytes(bytes);
        CompletableFuture<IOException> end;
        http2.writeLock.lock(); // (as another write that waits for the relay)
        try {
            end = write(bytes);
            waitToWrite(1);
            writer.writeSettings(Map.of(Http2Settings.INITIAL_WINDOW_SIZE, 0L));
            writer.flush();
            TestSupport.eventually("the window is lowered", () -> !http2.handed.isEmpty());
        } finally {
            http2.writeLock.unlock();
        }
        got(0);
        writer.writeSettings(Map.of(Http2Settings.INITIAL_WINDOW_SIZE, 4_000L));
        writer.flush();
        got(4_000);
        window(6_000);
        got(10_000);
        assertNull(end.get(20, TimeUnit.SECONDS));
        assertArrayEquals(bytes, got.toByteArray());
    }

    @Test
    void aWriteThatFindsTheWindowTakenByAnotherWaitsAgain() throws Exception {
        open(0);
        CompletableFuture<IOException> a = write("a".repeat(10).getBytes());
        waitsForWindow();
        CompletableFuture<IOException> b = write("b".repeat(10).getBytes());
        waitsForWindow();
        http2.writeLock.lock();
        try {
            window(10);
            waitToWrite(2); // (each has seen the window)
        } finally {
            http2.writeLock.unlock();
        }
        got(10);
        window(10);
        got(20);
        assertNull(a.get(20, TimeUnit.SECONDS));
        assertNull(b.get(20, TimeUnit.SECONDS));
        byte[] sorted = got.toByteArray();
        Arrays.sort(sorted);
        assertEquals("a".repeat(10) + "b".repeat(10), new String(sorted));
    }

    @Test
    void nothingFollowsTheEndOfTheOutput() throws Exception {
        open(65_535);
        CompletableFuture<IOException> end;
        http2.writeLock.lock();
        try {
            end = write(new byte[100]);
            waitToWrite(1);
            Thread.ofVirtual().start(() -> {
                try {
                    tunnel.shutdownOutput();
                } catch (IOException e) {
                    // seen by the relay
                }
            });
            waitToWrite(2);
        } finally {
            http2.writeLock.unlock();
        }
        assertInstanceOf(SocketException.class, end.get(20, TimeUnit.SECONDS));
        while (!ended) next();
        got(0);
    }

    @Test
    void aWriteThatWaitsForWindowEndsWithTheTunnel() throws Exception {
        open(0);
        CompletableFuture<IOException> end = write(new byte[100]);
        waitsForWindow();
        tunnel.close();
        assertInstanceOf(SocketException.class, end.get(20, TimeUnit.SECONDS));
    }

    @Test
    void aWriteThatWaitsForWindowEndsWithTheConnection() throws Exception {
        open(0);
        CompletableFuture<IOException> end = write(new byte[100]);
        waitsForWindow();
        writer.writeRstStream(1, ErrorCode.CANCEL);
        writer.flush();
        IOException e = end.get(20, TimeUnit.SECONDS);
        assertTrue(e != null && e.getMessage().startsWith("the tunnel's connection failed"), String.valueOf(e));
    }
}

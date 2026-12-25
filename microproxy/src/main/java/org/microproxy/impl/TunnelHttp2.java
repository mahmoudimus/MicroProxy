package org.microproxy.impl;

import io.github.mahmoudimus.http2.ErrorCode;
import io.github.mahmoudimus.http2.FlowController;
import io.github.mahmoudimus.http2.Frame;
import io.github.mahmoudimus.http2.FrameReader;
import io.github.mahmoudimus.http2.FrameWriter;
import io.github.mahmoudimus.http2.HeaderField;
import io.github.mahmoudimus.http2.HpackDecoder;
import io.github.mahmoudimus.http2.HpackEncoder;
import io.github.mahmoudimus.http2.Http2Exception;
import io.github.mahmoudimus.http2.Http2Headers;
import io.github.mahmoudimus.http2.Http2Settings;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.SocketException;
import java.net.SocketTimeoutException;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.locks.Condition;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.Consumer;
import org.microproxy.http.HttpRequest;

/**
 * An agent's tunnel over HTTP/2 to the relay ({@link org.microproxy.AgentOptions#http2()}): a
 * connection of its own on which it opens one stream, an extended {@code CONNECT} (RFC 8441) with
 * {@code :protocol} {@value TunnelHandshake#PROTOCOL}, whose DATA is the tunnel once the relay
 * answers {@code 200}. {@link #open} returns the stream as a socket, on which the agent is served as
 * on one after a {@code 101}: closing it closes the connection.
 *
 * <p>The relay must allow extended {@code CONNECT} (SETTINGS_ENABLE_CONNECT_PROTOCOL) in its first
 * SETTINGS, which the agent waits for before it sends anything of its request.
 *
 * <p>It is a client of its own, not {@link Http2UpstreamConnection}: the connection has one stream
 * and is no user's request, so no tracker, filter, frame interceptor or client profile of the
 * proxy's has a part in it. A thread of its own reads the connection. The tunnel's reader (the
 * HTTP/2 server the agent is on it) must not: it writes too, and would wait for window that only
 * reading the connection can bring. What is read waits in memory, at most a window's worth, as the
 * window is given back only as the tunnel's reader takes the bytes.
 *
 * <p>{@link #through} opens a plain {@code CONNECT} tunnel through a chained proxy in the same way, for a
 * health check: on a connection of its own too.
 */
final class TunnelHttp2 implements StreamSocket.Stream {

    private static final int STREAM = 1;

    /** The most DATA in one frame. */
    private static final int MAX_DATA = Http2Settings.DEFAULT_MAX_FRAME_SIZE;

    private final Socket socket;
    private final String logPrefix;
    /** The other side, for errors: the relay, or a chained proxy. */
    private final String peer;
    private final FrameReader reader;
    private final FrameWriter writer;
    /** The tunnel's window, and the connection's, from when the relay has accepted it. */
    private final int window;

    /** Held while frames are written; never taken with {@link #lock} held. */
    final ReentrantLock writeLock = new ReentrantLock();
    /** What the thread that reads the connection left to be written: it never waits for the socket. */
    final HandedFrames handed = new HandedFrames(writeLock, () -> {
        try {
            write(() -> { });
        } catch (IOException e) {
            fail(e);
        }
        return () -> { };
    });
    private final HpackEncoder encoder = new HpackEncoder();
    private final HpackDecoder decoder = new HpackDecoder();

    private final ReentrantLock lock = new ReentrantLock();
    /** Signalled when there is something to read, window to write, or the tunnel ended. */
    private final Condition changed = lock.newCondition();
    // Guarded by lock.
    private final FlowController flow;
    private final ArrayDeque<byte[]> received = new ArrayDeque<>();
    /** How much of the first of {@link #received} was read. */
    private int read;
    /** Bytes taken whose window was not given back yet. */
    private int taken;
    private boolean remoteEnded;
    private boolean localEnded;
    private boolean closed;
    private IOException failure;

    private volatile int readTimeout;

    /** The thread that reads the connection's frames: {@link #open}'s, then the reader's. */
    private volatile Thread reading;
    /** Whether {@link #reading} is the reader's: {@link #open}'s writes too, with nothing else under way. */
    private volatile boolean open;

    // The thread's that reads the connection: open's, then the reader's.
    /** The streams the relay's SETTINGS allow at a time. */
    private long maxStreams = Long.MAX_VALUE;
    /** The relay's 200 was read: the stream's DATA is the tunnel's. */
    private boolean answered;

    private TunnelHttp2(Socket socket, String peer, String logPrefix, int initialWindow, int window) throws IOException {
        this.socket = socket;
        this.logPrefix = logPrefix;
        this.peer = peer;
        this.window = window;
        this.reader = new FrameReader(socket.getInputStream());
        this.writer = new FrameWriter(new java.io.BufferedOutputStream(socket.getOutputStream(), MAX_DATA + 9));
        this.flow = new FlowController(initialWindow, Http2Settings.DEFAULT_INITIAL_WINDOW_SIZE);
    }

    /**
     * Asks the relay for a tunnel over {@code socket}, a TLS connection to it that negotiated {@code
     * h2}, and waits for its answer. The caller bounds the time, by closing the socket, and closes it
     * when this fails.
     *
     * @param initialWindow the stream's window until the relay has accepted the tunnel
     * @param window the tunnel's window from then on
     * @param awaited told what the relay is waited for, each time that changes
     * @return the tunnel
     * @throws TunnelHandshake.RefusedException if the relay refuses, with its status
     * @throws IOException if the relay allows no extended {@code CONNECT}, or the connection fails
     */
    static StreamSocket open(Socket socket, TunnelDialer.Relay relay, String backend, String token, String instance,
            int initialWindow, int window, Consumer<String> awaited) throws IOException {
        TunnelHttp2 t = new TunnelHttp2(socket, "the relay", "[tunnel " + relay + "] ", initialWindow, Math.max(initialWindow, window));
        try {
            t.connect(relay, backend, token, instance, initialWindow, awaited);
        } catch (Http2Exception e) {
            t.goAway(e.errorCode(), false);
            throw e;
        }
        Thread.ofVirtual().name("microproxy-tunnel-h2-reader").start(t::readFrames);
        return new StreamSocket(t, t.new Input(), t.new Output(), (InetSocketAddress) socket.getRemoteSocketAddress(),
                (InetSocketAddress) socket.getLocalSocketAddress());
    }

    /**
     * Opens a tunnel through a chained proxy over {@code socket}, a connection to it on which HTTP/2 is
     * spoken from here on. The caller bounds the time, by closing the socket, and closes it when this fails.
     *
     * @param connect the {@code CONNECT}, with the fields it has over HTTP/1.1
     * @return the tunnel
     * @throws RefusedByProxy if the proxy answers with another status than {@code 2xx}
     */
    static StreamSocket through(Socket socket, HttpRequest connect) throws IOException {
        int window = Http2Settings.DEFAULT_INITIAL_WINDOW_SIZE;
        TunnelHttp2 t = new TunnelHttp2(socket, "the proxy", "[tunnel to " + connect.uri() + "] ", window, window);
        try {
            t.connectThrough(connect);
        } catch (Http2Exception e) {
            t.goAway(e.errorCode(), false);
            throw e;
        }
        Thread.ofVirtual().name("microproxy-tunnel-h2-reader").start(t::readFrames);
        return new StreamSocket(t, t.new Input(), t.new Output(), (InetSocketAddress) socket.getRemoteSocketAddress(),
                (InetSocketAddress) socket.getLocalSocketAddress());
    }

    /** A chained proxy's refusal of a tunnel. */
    static final class RefusedByProxy extends IOException {
        private static final long serialVersionUID = 1L;
        final int status;

        private RefusedByProxy(int status) {
            super("the proxy answered CONNECT with status " + status);
            this.status = status;
        }
    }

    private void connectThrough(HttpRequest connect) throws IOException {
        writer.writeClientPreface();
        writer.writeSettings(Map.of(Http2Settings.ENABLE_PUSH, 0L));
        writer.flush();
        reading = Thread.currentThread();
        if (!(next() instanceof Frame.Settings first) || first.ack()) {
            throw Http2Exception.connectionError(ErrorCode.PROTOCOL_ERROR, "the proxy's first frame is not its SETTINGS");
        }
        onSettings(first);
        awaitStreams();
        List<HeaderField> request = new ArrayList<>(List.of(new HeaderField(":method", "CONNECT"),
                new HeaderField(":authority", connect.uri())));
        request.addAll(ownFields(connect));
        int status = ask(request);
        if (status / 100 != 2) throw new RefusedByProxy(status);
        answered = true;
    }

    /** Reads until the other side's SETTINGS allow a stream: they may say none at first. */
    private void awaitStreams() throws IOException {
        while (maxStreams == 0) {
            onFrame(next());
            IOException failed = failure();
            if (failed != null) throw failed;
        }
    }

    /** The fields of {@code request} that go on over HTTP/2: all but {@code Host} and those of the connection. */
    static List<HeaderField> ownFields(HttpRequest request) {
        List<HeaderField> fields = new ArrayList<>();
        for (Map.Entry<String, String> h : request.headers()) {
            String name = h.getKey().toLowerCase(java.util.Locale.ROOT);
            if (!CONNECTION_FIELDS.contains(name)) fields.add(new HeaderField(name, h.getValue()));
        }
        return fields;
    }

    private static final java.util.Set<String> CONNECTION_FIELDS = java.util.Set.of("host", "connection", "proxy-connection",
            "keep-alive", "te", "transfer-encoding", "upgrade");

    private void connect(TunnelDialer.Relay relay, String backend, String token, String instance, int initialWindow,
            Consumer<String> awaited) throws IOException {
        awaited.accept("its SETTINGS, with ENABLE_CONNECT_PROTOCOL=1");
        Map<Integer, Long> settings = new LinkedHashMap<>();
        settings.put(Http2Settings.ENABLE_PUSH, 0L);
        settings.put(Http2Settings.INITIAL_WINDOW_SIZE, (long) initialWindow);
        writer.writeClientPreface();
        writer.writeSettings(settings);
        writer.flush();
        reading = Thread.currentThread();
        if (!(next() instanceof Frame.Settings first) || first.ack()) {
            throw Http2Exception.connectionError(ErrorCode.PROTOCOL_ERROR, "the relay's first frame is not its SETTINGS");
        }
        if (first.values().getOrDefault(Http2Settings.ENABLE_CONNECT_PROTOCOL, 0L) != 1) {
            throw new IOException("the relay speaks HTTP/2, but its SETTINGS lack ENABLE_CONNECT_PROTOCOL=1 (RFC 8441):"
                    + " it takes no tunnel over HTTP/2 (is something between the agent and the relay that ends its TLS?)");
        }
        onSettings(first);
        if (maxStreams == 0) awaited.accept("SETTINGS that allow a stream: the relay's say MAX_CONCURRENT_STREAMS=0");
        awaitStreams();
        awaited.accept("the answer to the extended CONNECT");
        List<HeaderField> request = new ArrayList<>();
        request.add(new HeaderField(":method", "CONNECT"));
        request.add(new HeaderField(":protocol", TunnelHandshake.PROTOCOL));
        request.add(new HeaderField(":scheme", "https"));
        request.add(new HeaderField(":authority", relay.hostHeader()));
        request.add(new HeaderField(":path", relay.path()));
        request.add(field(TunnelHandshake.VERSION_HEADER, TunnelHandshake.VERSION));
        request.add(field(TunnelHandshake.BACKEND_HEADER, backend));
        if (token != null) request.add(field("Authorization", "Bearer " + token));
        if (instance != null) request.add(field(TunnelHandshake.INSTANCE_HEADER, instance));
        int status = ask(request);
        if (status != 200) throw new TunnelHandshake.RefusedException(status);
        answered = true;
        // Only now the window a tunnel has: the relay is known to be one, and has taken the agent.
        int stream = window - initialWindow;
        int connection = window - Http2Settings.DEFAULT_INITIAL_WINDOW_SIZE;
        lock.lock();
        try {
            if (stream > 0) flow.onWindowUpdateSent(STREAM, stream);
            if (connection > 0) flow.onWindowUpdateSent(0, connection);
        } finally {
            lock.unlock();
        }
        write(() -> {
            if (stream > 0) writer.writeWindowUpdate(STREAM, stream);
            if (connection > 0) writer.writeWindowUpdate(0, connection);
        });
    }

    /**
     * Sends {@code request}, a {@code CONNECT}, on the connection's stream and waits for the answer.
     *
     * @return the answer's status; a {@code 2xx} has left the stream open
     */
    private int ask(List<HeaderField> request) throws IOException {
        lock.lock();
        try {
            flow.addStream(STREAM);
        } finally {
            lock.unlock();
        }
        // (The one thing the reading thread writes itself: nothing else is under way yet.)
        write(() -> writer.writeHeaders(STREAM, encoder.encode(request), false));
        while (true) {
            Frame frame = next();
            if (!(frame instanceof Frame.Headers answer) || answer.streamId() != STREAM) {
                onFrame(frame);
                IOException failed = failure();
                if (failed != null) throw failed;
                continue;
            }
            int status = Http2Headers.toResponse(STREAM, decoder.decode(STREAM, answer.fieldBlock())).status();
            if (status / 100 == 1 && !answer.endStream()) continue;
            if (status / 100 == 2 && answer.endStream()) {
                throw Http2Exception.connectionError(ErrorCode.PROTOCOL_ERROR, peer + "'s " + status + " ends the tunnel's stream");
            }
            return status;
        }
    }

    /** A field, its name in lower case as HTTP/2 has them. */
    private static HeaderField field(String name, String value) {
        return new HeaderField(name.toLowerCase(java.util.Locale.ROOT), value);
    }

    private Frame next() throws IOException {
        Frame frame = reader.readFrame();
        if (frame == null) throw new EOFException(peer + " closed the connection");
        return frame;
    }

    private IOException failure() {
        lock.lock();
        try {
            return failure;
        } finally {
            lock.unlock();
        }
    }

    // ---------------------------------------------------------------------------------------
    // Reading the connection
    // ---------------------------------------------------------------------------------------

    private void readFrames() {
        reading = Thread.currentThread();
        open = true;
        try {
            while (failure() == null) onFrame(next());
        } catch (Http2Exception e) {
            fail(e);
            goAway(e.errorCode(), false);
        } catch (IOException | RuntimeException e) {
            fail(e instanceof IOException io ? io : new IOException(e));
        }
        Tls.closeSoon(socket);
    }

    private void onFrame(Frame frame) throws IOException {
        switch (frame) {
            case Frame.Data d -> onData(d);
            case Frame.Headers h -> {
                decoder.decode(h.streamId(), h.fieldBlock()); // trailers: nothing in them for a tunnel
                if (h.streamId() == STREAM && h.endStream()) ended();
            }
            case Frame.Settings s -> onSettings(s);
            case Frame.Ping p -> {
                if (!p.ack()) writeOwn(() -> writer.writePing(true, p.opaqueData()));
            }
            case Frame.WindowUpdate w -> {
                lock.lock();
                try {
                    if (w.streamId() == 0 || flow.hasStream(w.streamId())) {
                        flow.onWindowUpdateReceived(w.streamId(), w.increment());
                    }
                    changed.signalAll();
                } finally {
                    lock.unlock();
                }
            }
            case Frame.RstStream r -> {
                if (r.streamId() == STREAM) {
                    fail(new SocketException(peer + " reset the tunnel (error " + r.errorCode() + ")"));
                }
            }
            case Frame.GoAway g -> {
                // (With the tunnel's stream in it, the tunnel goes on until it ends itself.)
                if (g.lastStreamId() < STREAM) {
                    fail(new SocketException(peer + " takes no tunnel on the connection (GOAWAY, error "
                            + g.errorCode() + ")"));
                }
            }
            case Frame.PushPromise p -> throw Http2Exception.connectionError(ErrorCode.PROTOCOL_ERROR, "PUSH_PROMISE");
            default -> { } // nothing to an endpoint with one stream
        }
    }

    private void onData(Frame.Data d) throws IOException {
        if (!answered) {
            throw Http2Exception.connectionError(ErrorCode.PROTOCOL_ERROR, "DATA before " + peer + "'s answer");
        }
        int length = d.flowControlledLength();
        int padding = length - d.data().length;
        lock.lock();
        try {
            if (d.streamId() != STREAM || remoteEnded) {
                throw Http2Exception.connectionError(ErrorCode.STREAM_CLOSED, "DATA on a stream that is not open");
            }
            flow.onDataReceived(STREAM, length);
            if (d.data().length > 0) received.add(d.data());
            if (d.endStream()) remoteEnded = true;
            changed.signalAll();
        } finally {
            lock.unlock();
        }
        if (padding > 0) credit(padding);
    }

    private void ended() {
        lock.lock();
        try {
            remoteEnded = true;
            changed.signalAll();
        } finally {
            lock.unlock();
        }
    }

    private void onSettings(Frame.Settings s) throws IOException {
        if (s.ack()) return;
        for (Map.Entry<Integer, Long> e : s.values().entrySet()) Http2Settings.validate(e.getKey(), e.getValue());
        maxStreams = s.values().getOrDefault(Http2Settings.MAX_CONCURRENT_STREAMS, maxStreams);
        Long initial = s.values().get(Http2Settings.INITIAL_WINDOW_SIZE);
        if (initial != null) {
            lock.lock();
            try {
                flow.onPeerInitialWindowSize(initial.intValue());
                changed.signalAll();
            } finally {
                lock.unlock();
            }
        }
        writeOwn(() -> {
            Long table = s.values().get(Http2Settings.HEADER_TABLE_SIZE);
            if (table != null) encoder.setMaxHeaderTableSize(table);
            writer.writeSettingsAck();
        });
    }

    private void fail(IOException e) {
        lock.lock();
        try {
            if (failure == null) failure = e;
            changed.signalAll();
        } finally {
            lock.unlock();
        }
    }

    // ---------------------------------------------------------------------------------------
    // Writing
    // ---------------------------------------------------------------------------------------

    private interface Write {
        void run() throws IOException;
    }

    private void write(Write frames) throws IOException {
        if (Tls.TEST_HOOKS && open && Thread.currentThread() == reading) {
            throw new AssertionError(logPrefix + "the reading thread would wait to write");
        }
        writeLock.lock();
        try {
            writeHanded();
            frames.run();
            writer.flush();
        } finally {
            writeLock.unlock();
            handed.wake();
        }
    }

    /** Writes what the reading thread left by now. Holds {@link #writeLock}. */
    private void writeHanded() throws IOException {
        for (int n = handed.size(); n > 0; n--) {
            HandedFrames.Entry next = handed.poll();
            if (next == null) return;
            next.frames().write();
        }
    }

    /** Whether nothing waits to be written, nor is being written (for tests). */
    boolean handedIdle() {
        return handed.idle();
    }

    /** Writes the connection's {@code frames}: at once, or if this is the reading thread, leaves them to whoever writes. */
    private void writeOwn(Write frames) throws IOException {
        if (Thread.currentThread() != reading) {
            write(frames);
        } else if (!handed.offer(new HandedFrames.Entry(frames::run, null))) {
            throw Http2Exception.connectionError(ErrorCode.ENHANCE_YOUR_CALM, peer + " reads no answers: "
                    + HandedFrames.MAX + " frames wait to be written");
        }
    }

    /** Gives back the window of {@code n} bytes taken, once enough are due. */
    private void credit(int n) throws IOException {
        int due;
        lock.lock();
        try {
            taken += n;
            if (taken < window / 2 || closed) return;
            due = taken;
            taken = 0;
            flow.onWindowUpdateSent(STREAM, due);
            flow.onWindowUpdateSent(0, due);
        } finally {
            lock.unlock();
        }
        writeOwn(() -> {
            writer.writeWindowUpdate(STREAM, due);
            writer.writeWindowUpdate(0, due);
        });
    }

    /**
     * Tells the relay the connection ends (and with {@code end}, the tunnel's stream first), if that
     * takes no longer than {@link HandedFrames#LAST_WRITE_MILLIS}; not if a write is in progress.
     */
    private void goAway(ErrorCode error, boolean end) {
        if (writeLock.isLocked()) return;
        CountDownLatch written = new CountDownLatch(1);
        handed.add(new HandedFrames.Entry(() -> {
            try {
                if (end) writer.writeData(STREAM, new byte[0], 0, 0, true);
                writer.writeGoAway(0, error, new byte[0]);
                writer.flush();
            } finally {
                written.countDown();
            }
        }, null));
        HandedFrames.await(written, HandedFrames.lastWriteMillis);
    }

    private final class Output extends OutputStream {
        @Override
        public void write(int b) throws IOException {
            write(new byte[] {(byte) b}, 0, 1);
        }

        @Override
        public void write(byte[] b, int off, int len) throws IOException {
            int[] at = {off};
            int end = off + len;
            while (at[0] < end) {
                awaitWindow();
                // (Taken with the write lock held, so that DATA that counts on a window the relay has
                // lowered never follows the acknowledgement of that. It may be gone again by then:
                // another write took it, or the relay did.)
                TunnelHttp2.this.write(() -> {
                    int n = takeWindow(end - at[0]);
                    if (n > 0) writer.writeData(STREAM, b, at[0], n, false);
                    at[0] += n;
                });
            }
        }
    }

    /** What a read or write fails with once the connection has, under {@link #lock}. */
    private IOException lost() {
        return new IOException("the tunnel's connection failed: " + failure.getMessage(), failure);
    }

    /** Waits until the relay gives window for DATA, and takes none. Not called with {@link #writeLock} held. */
    private void awaitWindow() throws IOException {
        lock.lock();
        try {
            while (sendable() <= 0) await(0);
        } finally {
            lock.unlock();
        }
    }

    /** Takes window for up to {@code wanted} bytes; 0 if there is none. Holds {@link #writeLock}. */
    private int takeWindow(int wanted) throws IOException {
        lock.lock();
        try {
            int n = Math.min(Math.min(wanted, MAX_DATA), sendable());
            if (n <= 0) return 0;
            flow.onDataSent(STREAM, n);
            return n;
        } finally {
            lock.unlock();
        }
    }

    /** The window there is, with {@link #lock} held; fails once nothing more may be written. */
    private int sendable() throws IOException {
        if (closed) throw new SocketException("Socket closed");
        if (failure != null) throw lost();
        if (localEnded) throw new SocketException("Socket output is shutdown");
        return flow.sendable(STREAM);
    }

    /** Waits for a change, up to {@code nanos} (0 for ever), with {@link #lock} held; returns what is left. */
    private long await(long nanos) throws IOException {
        try {
            if (nanos > 0) return changed.awaitNanos(nanos);
            changed.await();
            return 0;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new java.io.InterruptedIOException("interrupted");
        }
    }

    // ---------------------------------------------------------------------------------------
    // The tunnel as a socket
    // ---------------------------------------------------------------------------------------

    private final class Input extends InputStream {
        @Override
        public int read() throws IOException {
            byte[] one = new byte[1];
            return read(one, 0, 1) < 0 ? -1 : one[0] & 0xff;
        }

        @Override
        public int read(byte[] b, int off, int len) throws IOException {
            if (len == 0) return 0;
            int n;
            lock.lock();
            try {
                long left = TimeUnit.MILLISECONDS.toNanos(readTimeout);
                boolean timed = left > 0;
                while (received.isEmpty()) {
                    if (closed) throw new SocketException("Socket closed");
                    if (remoteEnded) return -1;
                    if (failure != null) throw lost();
                    if (timed && left <= 0) throw new SocketTimeoutException("Read timed out");
                    left = await(left);
                }
                if (closed) throw new SocketException("Socket closed");
                byte[] first = received.peek();
                n = Math.min(len, first.length - read);
                System.arraycopy(first, read, b, off, n);
                read += n;
                if (read == first.length) {
                    received.remove();
                    read = 0;
                }
            } finally {
                lock.unlock();
            }
            credit(n);
            return n;
        }

        @Override
        public int available() {
            lock.lock();
            try {
                int n = -read;
                for (byte[] b : received) n += b.length;
                return Math.max(0, n);
            } finally {
                lock.unlock();
            }
        }
    }

    @Override
    public void setReadTimeout(int millis) {
        readTimeout = millis;
    }

    @Override
    public int readTimeout() {
        return readTimeout;
    }

    @Override
    public void endTunnelOutput() throws IOException {
        if (!endOutput()) return;
        write(() -> writer.writeData(STREAM, new byte[0], 0, 0, true));
    }

    /** Whether the output ends with this call: it had not, and the connection stands. */
    private boolean endOutput() {
        lock.lock();
        try {
            if (localEnded || failure != null) return false;
            localEnded = true;
            changed.signalAll();
            return true;
        } finally {
            lock.unlock();
        }
    }

    private void closed() {
        lock.lock();
        try {
            closed = true;
            received.clear();
            changed.signalAll();
        } finally {
            lock.unlock();
        }
    }

    /** Ends the tunnel's stream and its connection. What can be said without waiting is said first. */
    @Override
    public void closeTunnel() {
        boolean end = endOutput();
        boolean failed = failure() != null;
        closed();
        // (Nothing reaches the relay over a connection that failed.)
        if (!failed) goAway(ErrorCode.NO_ERROR, end);
        Tls.closeSoon(socket);
    }

    @Override
    public void cutTunnel() {
        closed();
        Tls.cut(socket);
    }

    @Override
    public String logPrefix() {
        return logPrefix;
    }
}

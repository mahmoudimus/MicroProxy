package org.microproxy;

import io.github.mahmoudimus.http2.ErrorCode;
import io.github.mahmoudimus.http2.Frame;
import io.github.mahmoudimus.http2.FrameReader;
import io.github.mahmoudimus.http2.FrameWriter;
import io.github.mahmoudimus.http2.HeaderField;
import io.github.mahmoudimus.http2.HpackDecoder;
import io.github.mahmoudimus.http2.HpackEncoder;
import io.github.mahmoudimus.http2.Http2Settings;
import io.github.mahmoudimus.http2.OriginFrame;
import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InterruptedIOException;
import java.io.UncheckedIOException;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.locks.Condition;
import java.util.concurrent.locks.ReentrantLock;
import javax.net.ssl.ExtendedSSLSession;
import javax.net.ssl.SNIHostName;
import javax.net.ssl.SNIServerName;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLSocket;

/**
 * A minimal HTTP/2 origin server for tests, built on the codec: TLS with ALPN {@code h2} only (or,
 * with {@link Options#cleartext}, HTTP/2 with prior knowledge over plain TCP), one virtual thread
 * per connection reading frames and one per stream running the test's handler. It
 * honours flow control in both directions, so a test can see how much the proxy let it send, and
 * it counts what tests assert on: accepted connections, concurrent streams, resets received.
 */
final class H2TestOrigin implements AutoCloseable {

    /** What the origin does with each stream. */
    @FunctionalInterface
    interface Handler {
        void handle(Stream stream) throws Exception;
    }

    /** Settings and behaviour. */
    static final class Options {
        long maxConcurrentStreams = Http2Settings.UNLIMITED;
        /** Credit the client's DATA back at once (otherwise only as the handler reads it). */
        boolean eagerCredit = true;
        /** Connections start with a PROXY protocol v1 line before TLS. */
        boolean proxyProtocol;
        boolean enableConnectProtocol;
        TestSupport.RawHandler http1Handler;
        /** Origins named in an ORIGIN frame (RFC 8336) sent right after SETTINGS; null for none. */
        volatile List<String> origins;
        /** Ask clients for a certificate (they may send none). */
        boolean wantClientAuth;
        /** Plain TCP, HTTP/2 with prior knowledge ({@code h2c}): no TLS, the preface first. */
        boolean cleartext;
        /** Answer the client's PINGs; off, they go unanswered, as from a peer that hung. */
        volatile boolean answerPings = true;
        /** SETTINGS_INITIAL_WINDOW_SIZE; null for the default. */
        Integer initialWindowSize;
        /** Close the connection when the client sends GOAWAY; off, the client is to close it. */
        volatile boolean closeOnGoAway = true;
        /** Address to bind the test listener to; loopback by default. */
        java.net.InetAddress bindAddress = TestSupport.LOOPBACK;
        /** The port, 0 for any. */
        int port;
    }

    private static final Object END = new Object();

    private final ServerSocket serverSocket;
    private final Handler handler;
    private final Options options;
    final AtomicInteger accepts = new AtomicInteger();
    /** The most streams open at once on any one connection. */
    final AtomicInteger maxOpenStreams = new AtomicInteger();
    /** Streams refused because they went past SETTINGS_MAX_CONCURRENT_STREAMS. */
    final AtomicInteger refused = new AtomicInteger();
    /** The streams the proxy reset that were open: it reset them after their HEADERS. */
    final List<Integer> resetsOfOpen = new CopyOnWriteArrayList<>();
    /** PINGs received from the proxy (not counting answers to the origin's own). */
    final AtomicInteger pings = new AtomicInteger();
    /** Requests that ended with a HEADERS frame of trailers, with fields or without. */
    final AtomicInteger trailers = new AtomicInteger();
    /** RST_STREAM codes received from the proxy. */
    final List<ErrorCode> resets = new CopyOnWriteArrayList<>();
    /** The PROXY protocol lines connections started with ({@link Options#proxyProtocol}). */
    final List<String> proxyHeaders = new CopyOnWriteArrayList<>();
    /** The ALPN protocols each connection's client offered (connections that sent ALPN only). */
    final List<List<String>> offeredAlpn = new CopyOnWriteArrayList<>();
    /** Connections that began with the client connection preface. */
    final AtomicInteger prefaces = new AtomicInteger();
    private final SSLContext context;
    final List<Conn> connections = new CopyOnWriteArrayList<>();
    /** Set by a test whose handler, or whose client's frames, have it fail. */
    volatile boolean mayFail;
    private volatile boolean closed;
    /** Frames that the origin has no use for: PRIORITY, and those of extensions. */
    final List<Frame> passedOver = new CopyOnWriteArrayList<>();
    /** The GOAWAYs received. */
    final AtomicInteger goAways = new AtomicInteger();

    H2TestOrigin(SSLContext context, Handler handler) throws IOException {
        this(context, new Options(), handler);
    }

    H2TestOrigin(SSLContext context, Options options, Handler handler) throws IOException {
        this.handler = handler;
        this.options = options;
        this.context = context;
        java.net.InetAddress bind = options.bindAddress != null ? options.bindAddress : TestSupport.LOOPBACK;
        if (options.proxyProtocol || options.cleartext) {
            serverSocket = new ServerSocket(options.port, 50, bind);
        } else {
            SSLServerSocket s = (SSLServerSocket) context.getServerSocketFactory().createServerSocket(options.port, 50, bind);
            SSLParameters params = alpnH2(s.getSSLParameters());
            if (options.wantClientAuth) params.setWantClientAuth(true);
            s.setSSLParameters(params);
            serverSocket = s;
        }
        Thread.ofVirtual().name("h2-origin-accept").start(this::acceptLoop);
    }

    /**
     * An origin with no listener of its own, which serves HTTP/2 only on connections given to
     * {@link #serve(Socket)}: such as one it dialed itself, as a reverse-tunnel agent does.
     */
    H2TestOrigin(Options options, Handler handler) {
        this.handler = handler;
        this.options = options;
        this.context = null;
        this.serverSocket = null;
    }

    /**
     * Serves HTTP/2 as the server on {@code socket}, already connected (and past any handshake of
     * its own), on a virtual thread: the peer sends the client preface. The socket closes when the
     * peer ends the connection, or with the origin.
     *
     * @return the connection
     */
    Conn serve(Socket socket) throws IOException {
        Conn c = new Conn(socket);
        connections.add(c);
        accepts.incrementAndGet();
        Thread.ofVirtual().name("h2-origin-served").start(() -> {
            try {
                c.serve();
            } catch (IOException e) {
                failed(socket, e);
            } finally {
                try {
                    socket.close();
                } catch (IOException ignored) {
                    // closed
                }
            }
        });
        return c;
    }

    /**
     * {@link #serve(Socket)} on a connection that a {@code 101} just switched to {@code h2c} (RFC 7540
     * section 3.2): the request {@code head} that asked for it is stream 1, already whole.
     */
    Conn serveUpgraded(Socket socket, List<HeaderField> head) throws IOException {
        Conn c = new Conn(socket);
        connections.add(c);
        accepts.incrementAndGet();
        c.upgraded = head;
        c.serve();
        return c;
    }

    private static SSLParameters alpnH2(SSLParameters params) {
        params.setApplicationProtocols(new String[] {"h2"});
        return params;
    }

    /** Reads the PROXY line from {@code plain}, then runs the TLS handshake over it as the server. */
    private SSLSocket afterProxyHeader(Socket plain) throws IOException {
        StringBuilder line = new StringBuilder();
        int b;
        while ((b = plain.getInputStream().read()) >= 0 && b != '\n') line.append((char) b);
        proxyHeaders.add(line.toString().strip());
        SSLSocket tls = (SSLSocket) context.getSocketFactory().createSocket(plain, null, true);
        tls.setUseClientMode(false);
        tls.setSSLParameters(alpnH2(tls.getSSLParameters()));
        return tls;
    }

    int port() {
        return serverSocket.getLocalPort();
    }

    InetSocketAddress address() {
        return new InetSocketAddress(TestSupport.LOOPBACK, port());
    }

    String url(String path) {
        return (options.cleartext ? "http" : "https") + "://localhost:" + port() + path;
    }

    private void acceptLoop() {
        while (!serverSocket.isClosed()) {
            Socket s;
            try {
                s = serverSocket.accept();
            } catch (IOException e) {
                return;
            }
            accepts.incrementAndGet();
            Thread.ofVirtual().name("h2-origin-conn").start(() -> {
                try {
                    if (options.cleartext) {
                        Conn c = new Conn(s);
                        connections.add(c);
                        c.serve();
                        return;
                    }
                    SSLSocket tls = options.proxyProtocol ? afterProxyHeader(s) : (SSLSocket) s;
                    // h2 when offered; http/1.1 for the HTTP/1 handler, if there is one.
                    tls.setHandshakeApplicationProtocolSelector((socket, offered) -> {
                        offeredAlpn.add(List.copyOf(offered));
                        if (offered.contains("h2")) return "h2";
                        return options.http1Handler != null && offered.contains("http/1.1") ? "http/1.1" : null;
                    });
                    tls.startHandshake();
                    if (!"h2".equals(tls.getApplicationProtocol()) && options.http1Handler != null) {
                        try {
                            options.http1Handler.handle(tls);
                        } catch (Exception e) {
                            throw new IOException(e);
                        }
                        return;
                    }
                    Conn c = new Conn(tls);
                    connections.add(c);
                    c.serve();
                } catch (IOException e) {
                    failed(s, e);
                } finally {
                    try {
                        s.close();
                    } catch (IOException ignored) {
                        // closed
                    }
                }
            });
        }
    }

    /** Serving {@code s} failed: the test's failure too, unless the connection was over. */
    private void failed(Socket s, Exception e) {
        // (An HTTP/1 handler's, wrapped above.)
        Throwable own = e.getCause() instanceof Exception cause && e.getClass() == IOException.class ? cause : e;
        if (!closed && !mayFail && !TestSupport.peersDoing(s, own)) UnseenAssertions.helperFailed("HTTP/2 origin", own);
    }

    @Override
    public void close() throws IOException {
        closed = true;
        if (serverSocket != null) serverSocket.close();
        for (Conn c : connections) c.transport.close();
    }

    /** One connection from the proxy. */
    final class Conn {
        /** The TLS connection; null in cleartext and for one given to {@link #serve(Socket)}. */
        final SSLSocket socket;
        /** The connection the frames go over: {@link #socket}, the plain one in cleartext, or the one given to {@link #serve(Socket)}. */
        final Socket transport;
        private final FrameReader reader;
        final FrameWriter writer;
        private final HpackDecoder decoder = new HpackDecoder();
        final HpackEncoder encoder = new HpackEncoder();
        final ReentrantLock lock = new ReentrantLock();
        final Condition windowChanged = lock.newCondition();
        private final Map<Integer, Stream> streams = new HashMap<>();
        private long connectionWindow = Http2Settings.DEFAULT_INITIAL_WINDOW_SIZE;
        private long peerInitialWindow = Http2Settings.DEFAULT_INITIAL_WINDOW_SIZE;
        private int open;
        private int lastStreamId;
        private boolean goingAway;
        /** The request of stream 1, for {@link #serveUpgraded}. */
        private List<HeaderField> upgraded;

        Conn(SSLSocket socket) throws IOException {
            this.socket = socket;
            this.transport = socket;
            socket.startHandshake();
            if (!"h2".equals(socket.getApplicationProtocol())) throw new IOException("no h2");
            reader = new FrameReader(new BufferedInputStream(socket.getInputStream()));
            writer = new FrameWriter(new BufferedOutputStream(socket.getOutputStream()));
        }

        /** A connection past any handshake of its own: frames from its first byte. */
        Conn(Socket plain) throws IOException {
            this.socket = null;
            this.transport = plain;
            reader = new FrameReader(new BufferedInputStream(plain.getInputStream()));
            writer = new FrameWriter(new BufferedOutputStream(plain.getOutputStream()));
        }

        /**
         * Whether the connection is over, after {@code e} on one of its streams. A write may fail before the reading thread has
         * seen the end that the peer made: that has two seconds to.
         */
        private boolean overAfter(IOException e) {
            if (transport.isClosed()) return true;
            if (e instanceof java.net.SocketTimeoutException) return false;
            try {
                return over.await(2, TimeUnit.SECONDS);
            } catch (InterruptedException interrupted) {
                Thread.currentThread().interrupt();
                return false;
            }
        }

        /** Whether stream {@code id} is open. */
        boolean hasStream(int id) {
            lock.lock();
            try {
                return streams.containsKey(id);
            } finally {
                lock.unlock();
            }
        }

        /** The answers to {@link #settle}'s PINGs. */
        private final java.util.concurrent.Semaphore pingAnswers = new java.util.concurrent.Semaphore(0);

        /**
         * Returns once the peer has read everything this side has sent and will send on its own, so
         * that a close by the peer resets nothing: bytes it had not read then would have it reset the
         * connection. The first PING's answer comes after the peer's SETTINGS, so this side has
         * acknowledged those by then; the second's, once the peer has read that.
         */
        void settle() throws IOException {
            for (int i = 0; i < 2; i++) {
                write(() -> writer.writePing(false, 0x5e771eL));
                try {
                    if (!pingAnswers.tryAcquire(20, java.util.concurrent.TimeUnit.SECONDS)) {
                        throw new IOException("no answer to a PING");
                    }
                } catch (InterruptedException e) {
                    throw new java.io.InterruptedIOException();
                }
            }
        }

        /** Counted down once the connection's serving ended: the peer ended it, or it failed. */
        final java.util.concurrent.CountDownLatch over = new java.util.concurrent.CountDownLatch(1);

        void serve() throws IOException {
            try {
                serveFrames();
            } finally {
                over.countDown();
            }
        }

        private void serveFrames() throws IOException {
            reader.readClientPreface();
            prefaces.incrementAndGet();
            lock.lock();
            try {
                Map<Integer, Long> settings = new LinkedHashMap<>();
                if (options.maxConcurrentStreams != Http2Settings.UNLIMITED) {
                    settings.put(Http2Settings.MAX_CONCURRENT_STREAMS, options.maxConcurrentStreams);
                }
                if (options.initialWindowSize != null) {
                    settings.put(Http2Settings.INITIAL_WINDOW_SIZE, (long) options.initialWindowSize);
                }
                if (options.enableConnectProtocol) settings.put(Http2Settings.ENABLE_CONNECT_PROTOCOL, 1L);
                writer.writeSettings(settings);
                if (options.origins != null) writer.writeFrame(OriginFrame.frame(options.origins));
                writer.flush();
            } finally {
                lock.unlock();
            }
            if (upgraded != null) onHeaders(1, upgraded, true);
            Frame f;
            while ((f = reader.readFrame()) != null) {
                switch (f) {
                    case Frame.Settings s -> {
                        if (!s.ack()) {
                            lock.lock();
                            try {
                                Long w = s.values().get(Http2Settings.INITIAL_WINDOW_SIZE);
                                if (w != null) {
                                    long delta = w - peerInitialWindow;
                                    peerInitialWindow = w;
                                    for (Stream st : streams.values()) st.window += delta;
                                    windowChanged.signalAll();
                                }
                                writer.writeSettingsAck();
                                writer.flush();
                            } finally {
                                lock.unlock();
                            }
                        }
                    }
                    case Frame.Ping p -> {
                        if (p.ack()) pingAnswers.release();
                        else pings.incrementAndGet();
                        if (!p.ack() && options.answerPings) write(() -> writer.writePing(true, p.opaqueData()));
                    }
                    case Frame.WindowUpdate w -> {
                        lock.lock();
                        try {
                            if (w.streamId() == 0) {
                                connectionWindow += w.increment();
                            } else {
                                Stream st = streams.get(w.streamId());
                                if (st != null) st.window += w.increment();
                            }
                            windowChanged.signalAll();
                        } finally {
                            lock.unlock();
                        }
                    }
                    case Frame.Headers h -> onHeaders(h);
                    case Frame.Data d -> onData(d);
                    case Frame.RstStream r -> {
                        Stream st;
                        lock.lock();
                        try {
                            if (r.streamId() > lastStreamId) {
                                // RFC 9113 section 6.4: for an idle stream, a connection error.
                                writer.writeGoAway(lastStreamId, ErrorCode.PROTOCOL_ERROR, new byte[0]);
                                writer.flush();
                                throw new IOException("RST_STREAM for idle stream " + r.streamId());
                            }
                            st = streams.remove(r.streamId());
                            if (st != null) resetsOfOpen.add(r.streamId());
                            resets.add(r.error());
                            if (st != null) {
                                st.reset = true;
                                if (!st.localClosed) open--;
                                st.localClosed = true;
                                windowChanged.signalAll();
                            }
                        } finally {
                            lock.unlock();
                        }
                        if (st != null) st.inbound.add(END);
                    }
                    case Frame.GoAway g -> {
                        goAways.incrementAndGet();
                        if (options.closeOnGoAway) return;
                    }
                    case Frame.Priority p -> passedOver.add(p);
                    case Frame.Unknown u -> passedOver.add(u);
                    // (The reader joins a CONTINUATION to its HEADERS, and a client pushes nothing.)
                    default -> throw new IOException("unexpected frame " + f);
                }
            }
        }

        private void onHeaders(Frame.Headers h) throws IOException {
            onHeaders(h.streamId(), decoder.decode(h.streamId(), h.fieldBlock()), h.endStream());
        }

        private void onHeaders(int id, List<HeaderField> fields, boolean endStream) throws IOException {
            Stream st;
            boolean fresh;
            boolean refuse = false;
            lock.lock();
            try {
                st = streams.get(id);
                fresh = st == null;
                if (fresh) {
                    lastStreamId = id;
                    if (open >= options.maxConcurrentStreams) {
                        refuse = true;
                    } else {
                        st = new Stream(this, id, fields, peerInitialWindow);
                        streams.put(id, st);
                        open++;
                        maxOpenStreams.accumulateAndGet(open, Math::max);
                    }
                }
            } finally {
                lock.unlock();
            }
            if (refuse) {
                refused.incrementAndGet();
                write(() -> writer.writeRstStream(id, ErrorCode.REFUSED_STREAM));
                return;
            }
            if (fresh) {
                if (endStream) st.inbound.add(END);
                Stream started = st;
                Thread.ofVirtual().name("h2-origin-stream-" + id).start(() -> {
                    try {
                        handler.handle(started);
                    } catch (Exception e) {
                        // (Over for the peer: it reset the stream, or the connection ended.)
                        if (!closed && !mayFail && !(e instanceof IOException io && (started.reset || started.conn.overAfter(io)))
                                && !closed) {
                            UnseenAssertions.helperFailed("HTTP/2 origin", e);
                        }
                        if (!started.localClosed) {
                            try {
                                started.reset(ErrorCode.INTERNAL_ERROR);
                            } catch (IOException ignored) {
                                // connection gone
                            }
                        }
                    }
                });
            } else {
                H2TestOrigin.this.trailers.incrementAndGet();
                st.trailers = fields;
                st.inbound.add(END);
            }
        }

        private void onData(Frame.Data d) throws IOException {
            Stream st;
            lock.lock();
            try {
                st = streams.get(d.streamId());
            } finally {
                lock.unlock();
            }
            int n = d.flowControlledLength();
            if (st != null && d.data().length > 0) st.inbound.add(d.data());
            if (st != null && d.endStream()) st.inbound.add(END);
            if (n > 0 && (options.eagerCredit || st == null)) {
                write(() -> {
                    writer.writeWindowUpdate(0, n);
                    if (st != null && !d.endStream()) writer.writeWindowUpdate(d.streamId(), n);
                });
            }
        }

        /** The server name the client asked for (SNI), or null if it sent none. */
        String sni() {
            if (socket == null || !(socket.getSession() instanceof ExtendedSSLSession session)) return null;
            for (SNIServerName name : session.getRequestedServerNames()) {
                if (name instanceof SNIHostName host) return host.getAsciiName();
            }
            return null;
        }

        void write(IoAction action) throws IOException {
            lock.lock();
            try {
                action.run();
                writer.flush();
            } finally {
                lock.unlock();
            }
        }

        /** Sends SETTINGS with {@code settings}, after those sent before. */
        void settings(Map<Integer, Long> settings) throws IOException {
            write(() -> writer.writeSettings(settings));
        }

        /** Sends GOAWAY with {@code lastStreamId}, then closes the connection once its streams are done. */
        void goAway(int lastStreamId, ErrorCode code) throws IOException {
            lock.lock();
            try {
                goingAway = true;
            } finally {
                lock.unlock();
            }
            write(() -> writer.writeGoAway(lastStreamId, code, new byte[0]));
        }
    }

    @FunctionalInterface
    interface IoAction {
        void run() throws IOException;
    }

    /** One stream: the request, and what the handler sends back. */
    final class Stream {
        final Conn conn;
        final int id;
        final List<HeaderField> headers;
        final BlockingQueue<Object> inbound = new LinkedBlockingQueue<>();
        volatile List<HeaderField> trailers = List.of();
        // Guarded by conn.lock.
        long window;
        boolean reset;
        boolean localClosed;
        /** DATA bytes sent so far. */
        final AtomicLong sent = new AtomicLong();
        /** Waiting for flow-control window. */
        volatile boolean blocked;
        private boolean ended;

        Stream(Conn conn, int id, List<HeaderField> headers, long window) {
            this.conn = conn;
            this.id = id;
            this.headers = headers;
            this.window = window;
        }

        String header(String name) {
            for (HeaderField f : headers) {
                if (f.name().equals(name)) return f.value();
            }
            return null;
        }

        List<String> headers(String name) {
            List<String> out = new ArrayList<>();
            for (HeaderField f : headers) {
                if (f.name().equals(name)) out.add(f.value());
            }
            return out;
        }

        String trailer(String name) {
            for (HeaderField f : trailers) {
                if (f.name().equals(name)) return f.value();
            }
            return null;
        }

        /** The next piece of the request body; null at its end (then {@link #trailers} are known). */
        byte[] read() throws IOException {
            if (ended) return null;
            Object o;
            try {
                o = inbound.poll(20, TimeUnit.SECONDS);
            } catch (InterruptedException e) {
                throw new InterruptedIOException();
            }
            if (o == null) throw new IOException("no request data in time");
            if (o == END) {
                ended = true;
                return null;
            }
            byte[] data = (byte[]) o;
            if (!options.eagerCredit) {
                conn.write(() -> {
                    conn.writer.writeWindowUpdate(0, data.length);
                    conn.writer.writeWindowUpdate(id, data.length);
                });
            }
            return data;
        }

        /** A byte-stream view for WebSocket frame tests. */
        java.io.InputStream input() {
            return new java.io.InputStream() {
                private java.io.InputStream chunk = java.io.InputStream.nullInputStream();
                @Override
                public int read() throws IOException {
                    byte[] one = new byte[1];
                    return read(one, 0, 1) < 0 ? -1 : one[0] & 0xff;
                }
                @Override
                public int read(byte[] bytes, int off, int len) throws IOException {
                    if (len == 0) return 0;
                    while (true) {
                        int n = chunk.read(bytes, off, len);
                        if (n >= 0) return n;
                        byte[] next = Stream.this.read();
                        if (next == null) return -1;
                        chunk = new java.io.ByteArrayInputStream(next);
                    }
                }
            };
        }

        byte[] readBody() throws IOException {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] b;
            while ((b = read()) != null) out.write(b);
            return out.toByteArray();
        }

        /** Sends the response head; {@code nameValues} are field names and values in turn. */
        void respond(int status, boolean endStream, String... nameValues) throws IOException {
            List<HeaderField> fields = new ArrayList<>();
            fields.add(new HeaderField(":status", Integer.toString(status)));
            for (int i = 0; i < nameValues.length; i += 2) fields.add(new HeaderField(nameValues[i], nameValues[i + 1]));
            sendFields(fields, endStream);
        }

        void trailers(String... nameValues) throws IOException {
            List<HeaderField> fields = new ArrayList<>();
            for (int i = 0; i < nameValues.length; i += 2) fields.add(new HeaderField(nameValues[i], nameValues[i + 1]));
            sendFields(fields, true);
        }

        private void sendFields(List<HeaderField> fields, boolean endStream) throws IOException {
            conn.lock.lock();
            try {
                if (reset) throw new IOException("stream reset");
                if (endStream) closeLocal();
                conn.writer.writeHeaders(id, conn.encoder.encode(fields), endStream);
                conn.writer.flush();
            } finally {
                conn.lock.unlock();
            }
        }

        /** Sends data, waiting for window, in frames of at most 16 KiB. */
        void data(byte[] data, boolean endStream) throws IOException {
            int off = 0;
            do {
                int n;
                conn.lock.lock();
                try {
                    while (true) {
                        if (reset) throw new IOException("stream reset");
                        n = (int) Math.min(data.length - off, Math.min(16_384, Math.min(window, conn.connectionWindow)));
                        if (n > 0 || data.length == off) break;
                        blocked = true;
                        if (!conn.windowChanged.await(30, TimeUnit.SECONDS)) throw new IOException("no window");
                    }
                    blocked = false;
                    window -= n;
                    conn.connectionWindow -= n;
                    boolean end = endStream && off + n == data.length;
                    if (end) closeLocal();
                    conn.writer.writeData(id, data, off, n, end);
                    conn.writer.flush();
                    sent.addAndGet(n);
                } catch (InterruptedException e) {
                    throw new InterruptedIOException();
                } finally {
                    conn.lock.unlock();
                }
                off += n;
            } while (off < data.length);
        }

        void reset(ErrorCode code) throws IOException {
            conn.lock.lock();
            try {
                closeLocal();
                reset = true;
                conn.writer.writeRstStream(id, code);
                conn.writer.flush();
            } finally {
                conn.lock.unlock();
            }
        }

        /** The stream stops counting as open just before its last frame goes out. Holds conn.lock. */
        private void closeLocal() {
            if (!localClosed) {
                localClosed = true;
                conn.open--;
                conn.streams.remove(id);
            }
        }
    }

    /** Builds a response body of {@code size} pseudo-random bytes. */
    static byte[] bytes(int size, long seed) {
        byte[] b = new byte[size];
        new java.util.Random(seed).nextBytes(b);
        return b;
    }

    static void closeQuietly(AutoCloseable c) {
        try {
            if (c != null) c.close();
        } catch (Exception e) {
            throw new UncheckedIOException(new IOException(e));
        }
    }
}

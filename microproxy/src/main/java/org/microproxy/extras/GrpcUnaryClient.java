package org.microproxy.extras;

import io.github.mahmoudimus.http2.ErrorCode;
import io.github.mahmoudimus.http2.FlowController;
import io.github.mahmoudimus.http2.Frame;
import io.github.mahmoudimus.http2.FrameReader;
import io.github.mahmoudimus.http2.FrameWriter;
import io.github.mahmoudimus.http2.HeaderField;
import io.github.mahmoudimus.http2.HpackDecoder;
import io.github.mahmoudimus.http2.HpackEncoder;
import io.github.mahmoudimus.http2.Http2Headers;
import io.github.mahmoudimus.http2.Http2Settings;
import io.github.mahmoudimus.http2.ResponseHeaders;
import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.URI;
import java.net.UnknownHostException;
import java.time.Duration;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.LongSupplier;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;

/**
 * Unary gRPC calls to one server over HTTP/2: with prior knowledge to a {@code grpc} URI, over TLS that
 * negotiated {@code h2} to a {@code grpcs} one. (The JDK's HTTP client does neither the first nor
 * trailers, which hold a call's status.)
 *
 * <p>A connection carries one call at a time, and is kept for the next one: up to {@value #MAX_IDLE}
 * idle ones, for a minute each. Nothing reads an idle connection, so the server may have closed it; a
 * call that fails on a kept connection before anything of its answer arrived is made once more, on
 * a new connection. The calls must be safe to repeat.
 *
 * <p>Each call runs on a virtual thread of its own, so that its time limit covers all of it: the lookup
 * of the name, connecting, TLS, sending and the whole answer. When the time is up, the connection is
 * closed, whatever the server goes on sending. An answer is taken only if it is one whole, uncompressed
 * message of at most the given size with status 0; everything else is an {@link IOException}.
 *
 * <p>Thread-safe. Needs the optional {@code http2-codec} module.
 */
final class GrpcUnaryClient implements AutoCloseable {

    /** The most idle connections kept. */
    static final int MAX_IDLE = 64;
    private static final Duration IDLE = Duration.ofSeconds(60);

    /** Looks up the server's addresses, refusing those that may not be connected to. */
    @FunctionalInterface
    interface Lookup {
        List<InetAddress> addresses() throws IOException;
    }

    private final URI server;
    private final boolean tls;
    private final String host;
    private final int port;
    private final Lookup lookup;
    private final SSLContext sslContext;
    private final SSLParameters sslParameters;
    private final LongSupplier clock;
    private final long idleNanos;

    /** (No monitor: before JDK 24 a wait under one, as in the clock given, would keep its carrier.) */
    private final ReentrantLock idleLock = new ReentrantLock();
    /** Newest first; guarded by {@link #idleLock}. */
    private final ArrayDeque<Connection> idle = new ArrayDeque<>();
    /** Closes idle connections whose time is up; null while there are none. Guarded by {@link #idleLock}. */
    private Thread evictor;
    /** Every open TCP socket, to close those in use too. */
    private final Set<Socket> open = ConcurrentHashMap.newKeySet();
    private volatile boolean closed;
    /** Run as a call whose time is up stops: tests pause there. */
    volatile Runnable stopping = () -> { };
    /** Run as a call has its answer, before it gives the connection back: tests pause there. */
    volatile Runnable answered = () -> { };
    /** Run as a call's thread ends, whether its caller still waits or not: for tests. */
    volatile Runnable callEnded = () -> { };

    /**
     * @param server a {@code grpc} or {@code grpcs} URI; the port is 80 or 443 unless given
     * @param sslContext for {@code grpcs}; null for the JVM's default
     * @param sslParameters the protocols and ciphers for {@code grpcs}; null for the context's
     */
    GrpcUnaryClient(URI server, Lookup lookup, SSLContext sslContext, SSLParameters sslParameters, LongSupplier clock) {
        this(server, lookup, sslContext, sslParameters, clock, IDLE);
    }

    /** With another time than a minute that a connection is kept. */
    GrpcUnaryClient(URI server, Lookup lookup, SSLContext sslContext, SSLParameters sslParameters, LongSupplier clock,
            Duration idle) {
        this.server = server;
        this.tls = "grpcs".equalsIgnoreCase(server.getScheme());
        String h = server.getHost();
        this.host = h.startsWith("[") ? h.substring(1, h.length() - 1) : h;
        this.port = server.getPort() >= 0 ? server.getPort() : tls ? 443 : 80;
        this.lookup = Objects.requireNonNull(lookup);
        this.sslContext = sslContext;
        this.sslParameters = sslParameters;
        this.clock = clock;
        this.idleNanos = idle.toNanos();
    }

    /** Whether the {@code http2-codec} module is there. */
    static boolean available() {
        try {
            Class.forName("io.github.mahmoudimus.http2.FrameReader", false, ExternalAuthorization.class.getClassLoader());
            return true;
        } catch (ClassNotFoundException | LinkageError e) {
            return false;
        }
    }

    /**
     * Makes a call.
     *
     * @param path {@code /package.Service/Method}
     * @param message the request
     * @param maxAnswer the most bytes of the answer's message
     * @return the answer's message
     * @throws IOException if there is no answer to take
     * @throws TimeoutException if it did not arrive in {@code timeout}
     */
    byte[] call(String path, byte[] message, int maxAnswer, Duration timeout)
            throws IOException, InterruptedException, TimeoutException {
        CompletableFuture<byte[]> result = new CompletableFuture<>();
        long deadline = System.nanoTime() + timeout.toNanos();
        Running running = new Running();
        Thread thread = Thread.ofVirtual().name("grpc-call").start(() -> {
            try {
                result.complete(attempts(running, path, message, maxAnswer, deadline));
            } catch (Throwable e) {
                result.completeExceptionally(e);
            } finally {
                callEnded.run();
            }
        });
        try {
            return result.get(timeout.toNanos(), TimeUnit.NANOSECONDS);
        } catch (ExecutionException e) {
            throw e.getCause() instanceof IOException io ? io : new IOException(e.getCause());
        } finally {
            if (!result.isDone()) {
                running.stop();
                thread.interrupt();
            }
        }
    }

    /** A call's hold on its connection, to close it under the call when its time is up. */
    private final class Running {
        private boolean stopped;
        private Socket socket;

        synchronized void uses(Socket tcp) throws IOException {
            check();
            socket = tcp;
        }

        synchronized void check() throws IOException {
            if (stopped) throw new IOException("the call's time is up");
        }

        /** The connection is not the call's any more: whether it may be kept, the call's time not being up. */
        synchronized boolean leaves() {
            socket = null;
            return !stopped;
        }

        void stop() {
            // (Closed under the claim: a connection the call has left may be another call's already.)
            synchronized (this) {
                stopped = true;
                closeQuietly(socket);
            }
            stopping.run();
        }
    }

    private byte[] attempts(Running running, String path, byte[] message, int maxAnswer, long deadline) throws IOException {
        Connection kept = takeIdle();
        if (kept != null) {
            try {
                return attempt(running, kept, path, message, maxAnswer, deadline);
            } catch (Unanswered e) {
                // The server had closed it, or was about to: a new connection tells whether it answers at all.
            }
        }
        return attempt(running, null, path, message, maxAnswer, deadline);
    }

    private byte[] attempt(Running running, Connection kept, String path, byte[] message, int maxAnswer, long deadline)
            throws IOException {
        Connection connection = kept;
        boolean reusable = false;
        try {
            if (connection == null) connection = connect(running, deadline);
            else running.uses(connection.tcp);
            byte[] answer = connection.call(path, message, maxAnswer, deadline - System.nanoTime());
            reusable = connection.reusable();
            answered.run();
            return answer;
        } finally {
            boolean mayKeep = running.leaves();
            if (connection != null) {
                if (reusable && mayKeep) keep(connection);
                else discard(connection);
            }
        }
    }

    private Connection connect(Running running, long deadline) throws IOException {
        IOException last = null;
        // (Also before the second try on a new connection. A call stopped after this still looks the name
        // up, the lookup being outside the claim: what it finds is not used.)
        running.check();
        if (closed) throw new IOException("closed");
        if (deadline - System.nanoTime() <= 0) throw new IOException("the call's time is up");
        for (InetAddress address : lookup.addresses()) {
            Socket tcp = new Socket();
            Socket socket = tcp;
            open.add(tcp);
            try {
                if (closed) throw new IOException("closed");
                running.uses(tcp);
                socket.setTcpNoDelay(true);
                socket.connect(new InetSocketAddress(address, port));
                if (tls) socket = secure(tcp);
                return new Connection(socket, tcp);
            } catch (IOException | RuntimeException e) {
                open.remove(tcp);
                closeQuietly(tcp);
                last = e instanceof IOException io ? io : new IOException(e);
            }
        }
        throw last != null ? last : new UnknownHostException(host);
    }

    private SSLSocket secure(Socket socket) throws IOException {
        SSLContext context = sslContext;
        try {
            if (context == null) context = SSLContext.getDefault();
        } catch (java.security.NoSuchAlgorithmException e) {
            throw new IOException(e);
        }
        SSLSocket secure = (SSLSocket) context.getSocketFactory().createSocket(socket, host, port, true);
        SSLParameters parameters = secure.getSSLParameters();
        if (sslParameters != null) {
            if (sslParameters.getProtocols() != null) parameters.setProtocols(sslParameters.getProtocols());
            if (sslParameters.getCipherSuites() != null) parameters.setCipherSuites(sslParameters.getCipherSuites());
        }
        parameters.setEndpointIdentificationAlgorithm("HTTPS");
        parameters.setApplicationProtocols(new String[] {"h2"});
        secure.setSSLParameters(parameters);
        secure.startHandshake();
        if (!"h2".equals(secure.getApplicationProtocol())) {
            throw new IOException("the gRPC server did not choose HTTP/2 (ALPN h2)");
        }
        return secure;
    }

    private Connection takeIdle() {
        List<Connection> old = new ArrayList<>();
        try {
            idleLock.lock();
            try {
                long now = clock.getAsLong();
                // (The oldest are at the end.)
                while (!idle.isEmpty() && now - idle.getLast().idleSince >= idleNanos) old.add(idle.removeLast());
                return idle.pollFirst();
            } finally {
                idleLock.unlock();
            }
        } finally {
            for (Connection c : old) discard(c);
        }
    }

    /** Closes idle connections as their time is up, until there are none. */
    private void evict() {
        try {
            while (true) {
                long wait;
                Connection old = null;
                idleLock.lock();
                try {
                    if (idle.isEmpty()) {
                        evictor = null;
                        return;
                    }
                    wait = idleNanos - (clock.getAsLong() - idle.getLast().idleSince);
                    if (wait <= 0) old = idle.removeLast();
                } finally {
                    idleLock.unlock();
                }
                if (old != null) discard(old);
                else TimeUnit.NANOSECONDS.sleep(Math.min(wait, idleNanos));
            }
        } catch (InterruptedException e) {
            // closed
        }
    }

    private void keep(Connection connection) {
        Connection extra = connection;
        idleLock.lock();
        try {
            if (!closed) {
                connection.idleSince = clock.getAsLong();
                idle.addFirst(connection);
                extra = idle.size() > MAX_IDLE ? idle.removeLast() : null;
                if (evictor == null) evictor = Thread.ofVirtual().name("grpc-idle-evictor").start(this::evict);
            }
        } finally {
            idleLock.unlock();
        }
        if (extra != null) discard(extra);
    }

    /** {@return how many idle connections are kept} */
    int idleConnections() {
        idleLock.lock();
        try {
            return idle.size();
        } finally {
            idleLock.unlock();
        }
    }

    private void discard(Connection connection) {
        open.remove(connection.tcp);
        closeQuietly(connection.socket);
    }

    private static void closeQuietly(Socket socket) {
        if (socket == null) return;
        try {
            socket.close();
        } catch (IOException e) {
            // closing anyway
        }
    }

    /** Closes the connections; the calls in progress, and later ones, fail. */
    @Override
    public void close() {
        idleLock.lock();
        try {
            closed = true;
            idle.clear();
            if (evictor != null) evictor.interrupt();
        } finally {
            idleLock.unlock();
        }
        // (A connection made meanwhile sees that it is closed.)
        for (Socket s : open) {
            open.remove(s);
            closeQuietly(s);
        }
    }

    /** The connection ended, or the server refused the stream, before any of the answer was there. */
    private static final class Unanswered extends IOException {
        Unanswered(String message, Throwable cause) {
            super(message, cause);
        }
    }

    /** An HTTP/2 connection, which one thread uses at a time. */
    private final class Connection {
        /** What the server may send before it waits for the client. */
        private static final int WINDOW = 1 << 20;

        final Socket socket;
        /** The socket under {@link #socket}, if that is TLS; closing it waits for nothing. */
        final Socket tcp;
        private final FrameWriter writer;
        private final FrameReader reader;
        private final HpackEncoder encoder = new HpackEncoder();
        private final HpackDecoder decoder = new HpackDecoder();
        private final FlowController flow = new FlowController(WINDOW, Http2Settings.DEFAULT_INITIAL_WINDOW_SIZE);
        private Http2Settings peer = Http2Settings.DEFAULT;
        private int nextStream = 1;
        private boolean goingAway;
        /** The server's SETTINGS, which its side of the connection starts with, have arrived. */
        private boolean greeted;
        long idleSince;

        // The call in progress.
        private int stream;
        private int maxAnswer;
        private boolean answered;
        private boolean ended;
        private boolean sent;
        private ResponseHeaders head;
        private List<HeaderField> trailers;
        private ByteArrayOutputStream body;

        Connection(Socket socket, Socket tcp) throws IOException {
            this.socket = socket;
            this.tcp = tcp;
            writer = new FrameWriter(new BufferedOutputStream(socket.getOutputStream(), 4096));
            reader = new FrameReader(new BufferedInputStream(socket.getInputStream(), 4096));
            // (Else it would pass over one that the server starts with.)
            reader.setDeliverUnknownFrames(true);
            writer.writeClientPreface();
            writer.writeSettings(Map.of(Http2Settings.ENABLE_PUSH, 0L, Http2Settings.INITIAL_WINDOW_SIZE, (long) WINDOW,
                    Http2Settings.MAX_HEADER_LIST_SIZE, HpackDecoder.DEFAULT_MAX_HEADER_LIST_SIZE));
        }

        boolean reusable() {
            return !goingAway && sent && nextStream > 0 && peer.maxConcurrentStreams() > 0;
        }

        byte[] call(String path, byte[] message, int maxAnswer, long nanosLeft) throws IOException {
            this.maxAnswer = maxAnswer;
            stream = nextStream;
            nextStream += 2;
            answered = ended = sent = false;
            head = null;
            trailers = null;
            body = new ByteArrayOutputStream();
            flow.addStream(stream);
            try {
                send(path, message, nanosLeft);
                while (!ended) read();
                return answer();
            } catch (IOException e) {
                if (!answered && !(e instanceof Unanswered)) throw new Unanswered(e.getMessage(), e);
                throw e;
            } finally {
                flow.removeStream(stream);
                // (Nothing of an answer is kept with an idle connection.)
                head = null;
                trailers = null;
                body = null;
            }
        }

        private void send(String path, byte[] message, long nanosLeft) throws IOException {
            List<HeaderField> fields = List.of(new HeaderField(":method", "POST"),
                    new HeaderField(":scheme", tls ? "https" : "http"), new HeaderField(":path", path),
                    new HeaderField(":authority", server.getRawAuthority()), new HeaderField("te", "trailers"),
                    new HeaderField("content-type", "application/grpc"), new HeaderField("grpc-timeout", timeout(nanosLeft)),
                    new HeaderField("user-agent", "microproxy-ext-authz"));
            writer.writeHeaders(stream, encoder.encode(fields), false);
            byte[] framed = new byte[5 + message.length];
            putLength(framed, message.length);
            System.arraycopy(message, 0, framed, 5, message.length);
            int at = 0;
            while (at < framed.length && !ended) {
                int n = Math.min(Math.min(flow.sendable(stream), framed.length - at), peer.maxFrameSize());
                if (n <= 0) {
                    // The server's window is full: it says when there is more room.
                    writer.flush();
                    read();
                    continue;
                }
                writer.writeData(stream, framed, at, n, at + n == framed.length);
                flow.onDataSent(stream, n);
                at += n;
            }
            sent = at == framed.length;
            writer.flush();
        }

        /** Reads a frame and acts on it. */
        private void read() throws IOException {
            Frame frame = reader.readFrame();
            if (frame == null) throw new IOException("the gRPC server closed the connection");
            if (!greeted && !(frame instanceof Frame.Settings s && !s.ack())) {
                throw new IOException("the gRPC server did not begin with its SETTINGS");
            }
            greeted = true;
            switch (frame) {
                case Frame.Settings s when !s.ack() -> {
                    Http2Settings changed = peer.apply(s);
                    if (changed.initialWindowSize() != peer.initialWindowSize()) {
                        flow.onPeerInitialWindowSize(changed.initialWindowSize());
                    }
                    encoder.setMaxHeaderTableSize(changed.headerTableSize());
                    writer.setMaxFrameSize(changed.maxFrameSize());
                    peer = changed;
                    writer.writeSettingsAck();
                    writer.flush();
                }
                case Frame.Ping p when !p.ack() -> {
                    writer.writePing(true, p.opaqueData());
                    writer.flush();
                }
                case Frame.WindowUpdate w when w.streamId() == 0 || w.streamId() == stream ->
                    flow.onWindowUpdateReceived(w.streamId(), w.increment());
                case Frame.Headers h -> headers(h);
                case Frame.Data d when d.streamId() == stream -> data(d);
                case Frame.Data d -> throw new IOException("data of a stream that is not open");
                case Frame.RstStream r when r.streamId() == stream -> {
                    ErrorCode code = ErrorCode.forCode(r.errorCode());
                    String message = "the gRPC server reset the stream (" + code + ")";
                    if (code != ErrorCode.REFUSED_STREAM) answered = true;
                    throw new IOException(message);
                }
                case Frame.GoAway g -> {
                    goingAway = true;
                    if (g.lastStreamId() < stream) {
                        throw new Unanswered("the gRPC server sent GOAWAY (" + ErrorCode.forCode(g.errorCode()) + ")", null);
                    }
                }
                case Frame.PushPromise p -> throw new IOException("a push, which was turned off");
                default -> {
                    // An acknowledgement, a priority, or an earlier stream's: nothing to do.
                }
            }
        }

        private void headers(Frame.Headers h) throws IOException {
            List<HeaderField> fields = decoder.decode(h.streamId(), h.fieldBlock());
            if (h.streamId() != stream) throw new IOException("headers of a stream that is not open");
            answered = true;
            if (head == null) {
                ResponseHeaders response = Http2Headers.toResponse(stream, fields);
                if (response.status() >= 200) {
                    head = response;
                } else if (h.endStream()) {
                    throw new IOException("an interim answer that ends the stream");
                }
                if (h.endStream()) trailers = response.fields();
            } else {
                if (!h.endStream()) throw new IOException("trailers that do not end the stream");
                trailers = Http2Headers.validateTrailers(stream, fields);
            }
            ended = h.endStream();
        }

        private void data(Frame.Data d) throws IOException {
            if (head == null) throw new IOException("data before the answer's headers");
            int length = d.flowControlledLength();
            flow.onDataReceived(stream, length);
            if (body.size() + (long) d.data().length > 5L + maxAnswer) {
                throw new IOException("a gRPC answer over " + maxAnswer + " bytes");
            }
            body.writeBytes(d.data());
            ended = d.endStream();
            if (length == 0) return;
            writer.writeWindowUpdate(0, length);
            flow.onWindowUpdateSent(0, length);
            if (!ended) {
                writer.writeWindowUpdate(stream, length);
                flow.onWindowUpdateSent(stream, length);
            }
            writer.flush();
        }

        /** The message of the answer that has ended. */
        private byte[] answer() throws IOException {
            if (head.status() != 200) throw new IOException("the gRPC server answered HTTP status " + head.status());
            String type = only(head.fields(), "content-type");
            if (type == null || !type.matches("application/grpc([+;].*)?")) {
                throw new IOException("the gRPC server answered content-type " + type);
            }
            String status = trailers == null ? null : only(trailers, "grpc-status");
            if (status == null) throw new IOException("the gRPC server's answer has no grpc-status");
            if (!status.equals("0")) {
                throw new IOException("the gRPC server answered grpc-status " + status + ": " + only(trailers, "grpc-message"));
            }
            byte[] framed = body.toByteArray();
            Http2Headers.checkContentLength(stream, head.contentLength(), framed.length, true);
            if (framed.length < 5) throw new IOException("the gRPC server's answer has no message");
            if (framed[0] != 0) throw new IOException("a compressed gRPC message, which was not asked for");
            long length = (framed[1] & 0xffL) << 24 | (framed[2] & 0xff) << 16 | (framed[3] & 0xff) << 8 | framed[4] & 0xff;
            if (length != framed.length - 5) throw new IOException("the gRPC server's answer is not one whole message");
            return java.util.Arrays.copyOfRange(framed, 5, framed.length);
        }
    }

    private static void putLength(byte[] framed, int length) {
        framed[1] = (byte) (length >>> 24);
        framed[2] = (byte) (length >>> 16);
        framed[3] = (byte) (length >>> 8);
        framed[4] = (byte) length;
    }

    /** The only value of {@code name}; null if there is none. */
    private static String only(List<HeaderField> fields, String name) throws IOException {
        String value = null;
        for (HeaderField f : fields) {
            if (!f.name().equals(name)) continue;
            if (value != null) throw new IOException("more than one " + name + " in the gRPC server's answer");
            value = f.value();
        }
        return value;
    }

    /** {@code grpc-timeout} of a time: at most eight digits and a unit. */
    static String timeout(long nanos) {
        long value = Math.max(1, nanos);
        String units = "numSMH";
        long[] next = {1000, 1000, 1000, 60, 60};
        int unit = 0;
        while (value > 99_999_999 && unit < next.length) value /= next[unit++];
        return Math.min(value, 99_999_999) + units.substring(unit, unit + 1);
    }
}

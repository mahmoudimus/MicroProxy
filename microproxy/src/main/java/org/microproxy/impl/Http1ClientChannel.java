package org.microproxy.impl;

import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.InterruptedIOException;
import java.io.OutputStream;
import java.lang.ref.WeakReference;
import java.net.ProtocolException;
import java.net.Socket;
import java.net.SocketException;
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.BooleanSupplier;
import java.util.function.Consumer;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocket;
import org.microproxy.http.DefaultHttpResponse;
import org.microproxy.http.FullHttpMessage;
import org.microproxy.http.FullHttpResponse;
import org.microproxy.http.HttpContent;
import org.microproxy.http.HttpHeaderNames;
import org.microproxy.http.HttpHeaders;
import org.microproxy.http.HttpRequest;
import org.microproxy.http.HttpResponse;
import org.microproxy.http.HttpResponseStatus;
import org.microproxy.http.HttpUtil;
import org.microproxy.http.HttpVersion;
import org.microproxy.http.LastHttpContent;

/**
 * The client side of an HTTP/1.x connection: a {@link ClientChannel} for each of the exchanges
 * the connection carries, one after another, over {@link ByteReader}, {@link HttpCodec} and
 * {@link PooledOutputStream}.
 *
 * <p>Besides the channel operations, it reads request heads ({@link #awaitRequest}, {@link
 * #readRequest}), which is how pipelining works: unread pipelined requests simply wait in the
 * buffer. It also turns the connection into TLS ({@link #startTls}), for the TLS listener and for
 * intercepted {@code CONNECT}s. The connection loop in {@link ClientConnection} drives those. After
 * an HTTP/1.1 CONNECT-UDP upgrade the connection carries the flow's capsules ({@link #udpClient}).
 */
final class Http1ClientChannel implements ClientChannel {

    /** How long a CONNECT-UDP flow's clean end waits for a capsule being written, before closing. */
    private static final long FLOW_END_WAIT_MILLIS = 250;

    /**
     * How long a lingering close ({@link #closeAfterResponse}) reads what the client still sends,
     * at most (less when the idle timeout is shorter), and how many bytes it reads.
     */
    static final long LINGER_MILLIS = 2_000;
    static final int LINGER_BYTES = 1 << 20;

    private final DefaultHttpProxyServer server;
    private final ClientFlowContext flowContext;
    private String logPrefix;
    /** Closes the whole client connection (and gives up its server connections). */
    private final Runnable closeConnection;

    /** The socket requests arrive on: the accepted one, or the TLS socket layered over it. */
    private volatile Socket socket;
    /** The connection under any TLS: what a lingering close reads and discards. */
    private final Socket transport;
    /** Read only through {@link #reader()} once a request was served: a {@link ClientWatch} may have it. */
    private ByteReader in;
    /** What a client's TLS socket reads its records from; null for a plain client. */
    private DeadlineInput records;
    /** Notices that the client leaves while an exchange waits; null until one has. */
    private volatile ClientWatch watch;
    /** Who ended the connection, or the stream it runs in. */
    private final EndedBy endedBy = new EndedBy(this::carrierEndedBy);
    /** The proxy closes the socket ({@link #closing()}), whoever ended the connection. */
    private volatile boolean closing;
    private OutputStream out;

    /** The client's output, with when its write in progress began; null unless the proxy may have to know. */
    private volatile Timed timed;

    /**
     * The client's output, which notes when a write begins. Nothing looks at it but {@link #cutIfStalled}: a write costs a
     * reading of the clock and two atomic writes.
     */
    private final class Timed extends java.io.FilterOutputStream {
        private static final long NONE = 0;
        private static final long CUT = -1;
        /** What a client has to take in the time it has: no more than the system's own step, some 100 KB. */
        private static final int PIECE = 64 * 1024;

        private final Socket socket;
        /** When the write in progress began, odd; {@link #NONE}, or {@link #CUT}. */
        private final java.util.concurrent.atomic.AtomicLong began = new java.util.concurrent.atomic.AtomicLong();
        /** The connection is a tunnel, which has an idle timeout of its own. */
        private volatile boolean tunnel;

        Timed(OutputStream out, Socket socket) {
            super(out);
            this.socket = socket;
            timed = this;
        }

        @Override
        public void write(int b) throws IOException {
            write(new byte[] {(byte) b}, 0, 1);
        }

        @Override
        public void write(byte[] b, int off, int len) throws IOException {
            for (int n; len > 0; off += n, len -= n) {
                n = Math.min(len, PIECE);
                long now = System.nanoTime() | 1; // (Odd: neither of the other two, but for a moment in centuries.)
                if (now == CUT || !began.compareAndSet(NONE, now)) {
                    if (began.get() == CUT) throw stalled(null);
                    // (Another thread writes, and is looked at.)
                    out.write(b, off, n);
                    continue;
                }
                IOException failure = null;
                try {
                    out.write(b, off, n);
                } catch (IOException e) {
                    failure = e;
                }
                if (!began.compareAndSet(now, NONE)) throw stalled(failure);
                if (failure != null) throw failure;
            }
        }

        private static BoundedOutput.Stalled stalled(IOException failure) {
            BoundedOutput.Stalled e = new BoundedOutput.Stalled("the client took nothing of the response for too long");
            if (failure != null) e.initCause(failure);
            return e;
        }

        void cutIfStalled(long now, long limit) {
            long at = began.get();
            if (at == NONE || at == CUT || tunnel || now - at <= limit) return;
            if (began.compareAndSet(at, CUT)) Thread.ofVirtual().name("microproxy-write-limit").start(() -> Tls.endOutput(socket));
        }
    }

    /** The connection's bytes are a tunnel's from now on, whose client may pause. */
    private void becomesTunnel() {
        Timed t = timed;
        if (t != null) t.tunnel = true;
    }

    /**
     * Ends the connection's output if its client has taken nothing of a response for {@code limit} nanoseconds. That is for a
     * proxy under pressure only: Linux tells a writer only when a client has taken some 100 KB, so one that reads slowly may
     * seem to take nothing for long.
     */
    void cutIfStalled(long now, long limit) {
        Timed t = timed;
        if (t != null) t.cutIfStalled(now, limit);
    }
    private HttpCodec.HttpWriter writer;
    /**
     * The version of the request being served: HTTP/1.0 clients get no interim responses and no
     * chunked bodies.
     */
    private HttpVersion requestVersion = HttpVersion.HTTP_1_1;
    /**
     * The request being served had {@code TE: trailers}. Without it, a response's trailers are
     * left out (RFC 9110 section 6.5.1: a client that did not say it reads them may not), and so
     * is its {@code Trailer} field.
     */
    private boolean trailersAccepted;
    /**
     * A request arrived with both {@code Transfer-Encoding} and {@code Content-Length} ({@link
     * EffectivePolicy#allowChunkedLength}): the connection closes after its response.
     */
    private boolean closeAfterResponse;
    /** When the first record of the request {@link #awaitRequest} waits for began, over TLS; 0 if not known. */
    private long firstRecordNanos;
    /** When the current request's first byte arrived, for its whole-head deadline. */
    private long requestHeadStartedNanos;
    /** When the request being served started: its head's first byte, for its request_timeout. */
    private long requestStartedNanos;
    /** The body under the request's request_timeout, until its response starts; null when none is. */
    private volatile DeadlineBody requestDeadline;
    /** The request's max_stream_duration ({@link #maxDurationDeadline}); null for none. */
    private volatile ReadDeadline maxDuration;
    /** What counts the bytes read from and written to the client, or null when nothing does. */
    private java.util.function.IntConsumer rxBytes;
    private java.util.function.IntConsumer txBytes;

    Http1ClientChannel(DefaultHttpProxyServer server, Socket socket, ClientFlowContext flowContext, String logPrefix,
            Runnable closeConnection) {
        this.server = server;
        this.socket = socket;
        this.transport = socket;
        this.flowContext = flowContext;
        this.logPrefix = logPrefix;
        this.closeConnection = closeConnection;
    }

    /** What its requests' heads take beyond the connection's place. */
    private HeadRoom headRoom;

    void headRoom(HeadRoom room) {
        headRoom = room;
    }

    /** An exchange is over: its request's head is not held any more, though the connection stays. */
    void headDone() {
        if (headRoom != null) headRoom.done();
    }

    // ---------------------------------------------------------------------------------------
    // The connection
    // ---------------------------------------------------------------------------------------

    /**
     * Counts the bytes read from and written to the client in {@code rx} and {@code tx}, from the
     * next {@link #attach} on (decrypted bytes, once TLS is layered over the connection).
     */
    void countBytes(org.microproxy.stats.Counter rx, org.microproxy.stats.Counter tx) {
        rxBytes = rx::add;
        txBytes = tx::add;
    }

    /** Whether the trackers are told of the connection's bytes. */
    private boolean tracked = true;

    /** The peer is an agent of the relay's, no client: the trackers are told of none of its bytes. */
    void untracked() {
        tracked = false;
    }

    /** Reads and writes through {@code s} from now on (the accepted socket, or TLS over it). */
    void attach(Socket s) throws IOException {
        socket = s;
        InputStream is = s.getInputStream();
        OutputStream os = s.getOutputStream();
        if (server.overload.reducesTimeouts()) os = new Timed(os, s);
        if (rxBytes != null) {
            is = CountingStreams.counting(is, rxBytes);
            os = CountingStreams.counting(os, txBytes);
        }
        if (tracked && !server.trackers.isEmpty()) {
            is = CountingStreams.counting(is, n -> server.trackers.fire(t -> t.bytesReceivedFromClient(flowContext, n)));
            os = CountingStreams.counting(os, n -> server.trackers.fire(t -> t.bytesSentToClient(flowContext, n)));
        }
        records = Tls.records(s);
        in = new ByteReader(is, server.ioBuffers).strictLineEndings().idleWaitsOn(s).records(records);
        watch = null;
        out = new PooledOutputStream(os, server.ioBuffers);
        writer = new HttpCodec.HttpWriter(out);
    }

    /**
     * Reads the PROXY protocol header that starts the connection, if it starts with one. The
     * first byte may take the idle timeout, as a request's would; the rest of the signature and
     * the header must have come by {@code timeoutMillis} after it, or the read fails with a {@link
     * SocketTimeoutException}. Nothing is consumed unless a header is read.
     *
     * @param optional whether the connection may start without a header (it is then served as it
     *     came); otherwise one without fails with a {@link ProtocolException}
     * @param trusted whether the peer's headers are honored: a header from another peer fails
     *     with a {@link ProtocolException}, and so does any connection from it when not {@code
     *     optional} (once its first bytes are read, so that closing it does not reset it)
     * @return the header, or null for a connection that does not start with one ({@code
     *     optional}), or that ended before its first byte
     */
    ProxyProtocol.Header readProxyHeader(boolean optional, boolean trusted, int timeoutMillis,
            ProxyStats.ProxyProtocolStats stats) throws IOException {
        in.awaitNext();
        if (in.buffered() == 0) {
            if (optional) return null;
            throw new ProtocolException("missing PROXY protocol header");
        }
        if (!trusted && !optional) {
            // A header is required, and this peer's would not count.
            stats.untrustedSource.inc();
            throw new ProtocolException("PROXY protocol header required, and the peer is not a trusted source");
        }
        Socket client = socket;
        int original = client.getSoTimeout();
        long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(timeoutMillis);
        ProxyProtocol.Start start = ProxyProtocol.Start.OTHER;
        try {
            // Enough bytes to tell a signature apart: the first that matches none decides.
            boolean ended = false;
            while ((start = ProxyProtocol.start(in.peekBuffered(PROXY_SIGNATURE_LENGTH))) == ProxyProtocol.Start.PARTIAL) {
                if (!bufferAtLeast(client, in.buffered() + 1, deadline, original)) {
                    ended = true;
                    break;
                }
            }
            if (start == ProxyProtocol.Start.OTHER || ended) {
                if (optional) {
                    stats.notFoundAllowed.inc();
                    return null;
                }
                stats.notFoundDisallowed.inc();
                throw new ProtocolException("missing PROXY protocol header");
            }
            if (!trusted) {
                stats.untrustedSource.inc();
                throw new ProtocolException("PROXY protocol header from a peer that is not a trusted source");
            }
            int length;
            while ((length = ProxyProtocol.headerLength(start, in.peekBuffered(ProxyProtocol.V1_MAX_LENGTH))) < 0) {
                if (!bufferAtLeast(client, in.buffered() + 1, deadline, original)) {
                    throw new EOFException("connection closed in the PROXY protocol header");
                }
            }
            if (!bufferAtLeast(client, length, deadline, original)) {
                throw new EOFException("connection closed in the PROXY protocol header");
            }
            // The whole header is buffered: parsing it reads nothing more.
            ProxyProtocol.Header header = ProxyProtocol.read(in);
            (start == ProxyProtocol.Start.V1 ? stats.v1Found : stats.v2Found).inc();
            return header;
        } catch (IOException e) {
            if (start == ProxyProtocol.Start.V1 || start == ProxyProtocol.Start.V2) {
                if (trusted) (start == ProxyProtocol.Start.V1 ? stats.v1Error : stats.v2Error).inc();
            } else if (e instanceof SocketTimeoutException) {
                // A signature begun and not finished in time.
                stats.notFoundDisallowed.inc();
            }
            throw e;
        } finally {
            if (!client.isClosed()) {
                try {
                    client.setSoTimeout(original);
                } catch (IOException ignored) {
                    // the connection is failing anyway
                }
            }
        }
    }

    /** The longest PROXY protocol signature: v2's 12 bytes. */
    private static final int PROXY_SIGNATURE_LENGTH = 12;

    /**
     * Reads until at least {@code n} bytes are buffered, each read waiting at most until {@code
     * deadline} (and the idle timeout, {@code idleMillis}, when shorter), however slowly the
     * bytes come.
     *
     * @return whether they are (false if the stream ended first)
     */
    private boolean bufferAtLeast(Socket client, int n, long deadline, int idleMillis) throws IOException {
        while (in.buffered() < n) {
            long remaining = TimeUnit.NANOSECONDS.toMillis(deadline - System.nanoTime());
            if (remaining <= 0) throw new SocketTimeoutException("PROXY protocol header not complete in time");
            client.setSoTimeout((int) Math.max(1, idleMillis > 0 ? Math.min(idleMillis, remaining)
                    : Math.min(Integer.MAX_VALUE, remaining)));
            if (!in.ensureBuffered(in.buffered() + 1)) return false;
        }
        return true;
    }

    /**
     * Runs a TLS handshake as the server on the current socket, bytes the client already sent
     * included, and reads and writes through TLS from then on.
     */
    /** Starts the lines about the connection with {@code prefix} from now on: before anything is served. */
    void logPrefix(String prefix) {
        this.logPrefix = prefix;
    }

    SSLSocket startTls(SSLContext context, boolean needClientAuth, Consumer<SSLSocket> configurer, TlsLog.Peer peer)
            throws IOException {
        SSLSocket tls = Tls.serverHandshake(context, socket, reader().drainBuffered(), needClientAuth, server.tlsProtocols,
                configurer, server.tlsHandshakeTimeout, peer);
        attach(tls);
        return tls;
    }

    /**
     * Waits for the next request without holding a buffer, so idle connections are cheap.
     *
     * @return whether bytes arrived (false at end of stream)
     */
    boolean awaitRequest() throws IOException {
        firstRecordNanos = 0;
        ClientWatch w = watch;
        if (w != null && w.reading()) {
            firstBytes(w, this::awaitFirstBytes, null);
        }
        if (in.buffered() == 0) awaitFirstBytes();
        boolean arrived = in.buffered() > 0;
        requestHeadStartedNanos = !arrived ? 0 : firstRecordNanos != 0 ? firstRecordNanos : System.nanoTime();
        return arrived;
    }

    /** When the first byte of the request {@link #awaitRequest} waited for came (for tests). */
    long requestHeadStartedNanos() {
        return requestHeadStartedNanos;
    }

    /**
     * Waits for a client's next request. Over TLS its first record, once begun, has the time a request's
     * head has: it is all of the head there may be, and nothing of it can be read before it is whole.
     */
    private void awaitFirstBytes() throws IOException {
        if (records == null) {
            in.awaitNext();
            return;
        }
        long head = ByteReader.nanos(server.requestHeadTimeout());
        long whole = ByteReader.nanos(server.policy(1).requestTimeout());
        boolean wholeRequest = whole != 0 && (head == 0 || whole <= head);
        // (Idle for the read timeout at most, whatever records without a request come meanwhile.)
        records.awaitRecord(wholeRequest ? whole : head, socket.getSoTimeout());
        try {
            in.awaitNext();
            firstRecordNanos = records.begun();
        } catch (DeadlineInput.Passed e) {
            throw wholeRequest ? RequestTimeoutException.wholeRequest(e) : new RequestHeadTimeoutException(e);
        } finally {
            records.unbounded();
        }
    }

    /**
     * Whether the connection starts with the HTTP/2 connection preface (prior knowledge, {@code
     * h2c}); nothing is consumed, and an HTTP/1 request is told apart by its first bytes.
     */
    boolean startsWithHttp2Preface() throws IOException {
        return in.startsWith(HTTP2_PREFACE);
    }

    /**
     * Whether the connection's first byte, received and not consumed, could start a TLS record
     * (a handshake record, {@code 0x16}).
     */
    boolean startsLikeTls() throws IOException {
        return in.peek() == 0x16;
    }

    /** The reader requests arrive through, for looking at bytes before deciding how to serve them. */
    ByteReader input() {
        return reader();
    }

    /** The socket requests arrive on: the accepted one, or the TLS socket layered over it. */
    Socket socket() {
        return socket;
    }

    /** Writes {@code bytes} to the client as they are, such as a TLS alert. */
    void writeRaw(byte[] bytes) throws IOException {
        out.write(bytes);
        out.flush();
    }

    /** The bytes received and not yet read: what an HTTP/2 connection taking over starts with. */
    byte[] drainBuffered() {
        return reader().drainBuffered();
    }

    /** The HTTP/2 client connection preface (RFC 9113 section 3.4). */
    private static final byte[] HTTP2_PREFACE = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".getBytes(StandardCharsets.US_ASCII);

    /**
     * Reads a request head, by its deadline: the sooner of the head's ({@code request_head_timeout},
     * a {@link RequestHeadTimeoutException}) and the whole request's ({@code request_timeout}, a
     * {@link RequestTimeoutException}), both from its first byte.
     *
     * @return the request, or {@code null} if the client closed the connection cleanly instead
     */
    HttpRequest readRequest() throws IOException {
        long started = requestHeadStartedNanos != 0 ? requestHeadStartedNanos : System.nanoTime();
        requestStartedNanos = started;
        requestDeadline = null;
        maxDuration = null;
        try {
            EffectivePolicy policy = server.policy(1);
            // The head's deadline as reduce_timeouts makes it now.
            in.beginHead(headRoom);
            in.beginRequestHeadDeadline(socket, server.requestHeadTimeout(), policy.requestTimeout(), started);
            return HttpCodec.readRequest(in, server.limits(1));
        } catch (HttpParseException e) {
            if (HttpCodec.tooManyHeadersDetails(1).equals(e.details())) server.stats.http.rqTooManyHeaders.inc();
            throw e;
        } finally {
            in.endDeadline();
            requestHeadStartedNanos = 0;
        }
    }

    /** Closes the socket; {@link #close()} closes the whole client connection. */
    void closeSocket() {
        closing();
        // (Closing TLS 1.2 waits for a read in progress, a ClientWatch's say: not for long here.)
        Tls.closeSoon(socket);
    }

    @Override
    public boolean endedByProxy() {
        return endedBy.get() == EndedBy.Side.PROXY;
    }

    private EndedBy.Side carrierEndedBy() {
        return Tls.carrierEndedBy(socket);
    }

    @Override
    public void clientFailing(IOException e) {
        endedBy.by(ends(e) ? EndedBy.Side.PEER : EndedBy.Side.PROXY);
        ClientConnection.clientEndRead();
    }

    /** Whether {@code e} is the end of the connection, not what the client sent, or did not send in time. */
    private static boolean ends(IOException e) {
        for (Throwable t = e; t != null; t = t.getCause() == t ? null : t.getCause()) {
            if (t instanceof HttpParseException || t instanceof RequestDecodeException || t instanceof SocketTimeoutException) {
                return false;
            }
        }
        return true;
    }

    /** The proxy is about to close the socket: a read that fails for it is not the client's leaving. */
    void closing() {
        endedBy.by(EndedBy.Side.PROXY);
        closing = true;
        ClientWatch w = watch;
        if (w != null) w.closing();
    }

    /** Aborts the client connection immediately, closing the plain TCP socket first under TLS. */
    void abortSocket() {
        closing();
        Socket s = socket;
        if (s instanceof SSLSocket && transport != null && transport != s) {
            Tls.closeQuietly(transport);
        }
        close();
    }

    // ---------------------------------------------------------------------------------------
    // ClientChannel
    // ---------------------------------------------------------------------------------------

    @Override
    public ClientFlowContext flowContext() {
        return flowContext;
    }

    @Override
    public String logPrefix() {
        return logPrefix;
    }

    @Override
    public boolean multiplexed() {
        return false;
    }

    @Override
    public boolean supportsTunnels() {
        return true;
    }

    @Override
    public void serverConnectionInUse(ServerConnection server) {
        // A client that goes away is seen when the response is written to it.
    }

    @Override
    public boolean serverConnectionDone(ServerConnection server) {
        return true;
    }

    @Override
    public MessageBody requestBody(HttpRequest request) throws HttpParseException {
        requestVersion = request.protocolVersion();
        HttpHeaders headers = request.headers();
        trailersAccepted = acceptsTrailers(headers);
        boolean allowed = server.policy(1).allowChunkedLength();
        boolean chunkedLength = allowed && headers.contains(HttpHeaderNames.TRANSFER_ENCODING)
                && headers.contains(HttpHeaderNames.CONTENT_LENGTH);
        Framing framing = Framing.forRequest(request, allowed);
        if (chunkedLength) {
            // Accepted as RFC 9112 section 6.1 allows, its Content-Length gone: the connection
            // closes after the response, whatever the client asked, so that bytes another hop may
            // have framed differently are never read as a request.
            closeAfterResponse = true;
            flowContext.chunkedWithContentLength();
            server.stats.http.rqChunkedLength.inc();
        }
        MessageBody body = new HttpCodec.BodyReader(in, framing, server.limits(1));
        long timeout = ByteReader.nanos(server.policy(1).requestTimeout());
        // Even without a request_timeout: the exchange's max_stream_duration may come later.
        if (!framing.hasBody()) return body;
        requestDeadline = new DeadlineBody(body, requestStartedNanos, timeout);
        return requestDeadline;
    }

    @Override
    public void maxDurationDeadline(ReadDeadline deadline) {
        maxDuration = deadline;
    }

    /**
     * A request body read by the whole request's deadline ({@code request_timeout}, from the head's
     * first byte; {@code timeoutNanos} 0 for none) and the exchange's {@code max_stream_duration}
     * ({@link #maxDurationDeadline}), whichever comes first: a read that waits past it fails with a
     * {@link RequestTimeoutException}. As in Envoy, the deadline ends once the response starts
     * ({@link #hop}). Each read sets it on the reader and ends it, so nothing else read from the
     * client meanwhile is under it.
     */
    private final class DeadlineBody implements MessageBody {
        private final MessageBody body;
        private final long startedNanos;
        private final long timeoutNanos;

        DeadlineBody(MessageBody body, long startedNanos, long timeoutNanos) {
            this.body = body;
            this.startedNanos = startedNanos;
            this.timeoutNanos = timeoutNanos;
        }

        /** Sets the sooner deadline on the reader, unless the response started or none applies; whether it did. */
        private boolean arm() throws IOException {
            if (requestDeadline != this) return false;
            ReadDeadline duration = maxDuration;
            if (duration != null) {
                long now = System.nanoTime();
                // (On a tie, the request_timeout's, as before the duration's existed.)
                if (timeoutNanos == 0 || duration.left(now) < timeoutNanos - (now - startedNanos)) {
                    in.beginMaxDurationDeadline(socket, duration.startedNanos(), duration.timeoutNanos());
                    return true;
                }
            }
            if (timeoutNanos == 0) return false;
            in.beginRequestDeadline(socket, startedNanos, timeoutNanos, () -> requestDeadline == this);
            return true;
        }

        /** Has the reader for a read of the body, whose idle time includes the wait for it. */
        private void begin() throws IOException {
            ClientWatch w = watch;
            if (w == null || !w.reading()) return;
            if (body.isDone()) {
                w.takeBack();
                return;
            }
            firstBytes(w, () -> {
                boolean armed = arm();
                try {
                    in.peek(); // (under the deadline, as the body's own reads are)
                } finally {
                    if (armed) in.endDeadline();
                }
            }, this);
        }

        /** How many nanoseconds are left until the sooner deadline; {@link Long#MAX_VALUE} without one. */
        private long left() {
            if (requestDeadline != this) return Long.MAX_VALUE;
            long now = System.nanoTime();
            ReadDeadline duration = maxDuration;
            return Math.min(timeoutNanos == 0 ? Long.MAX_VALUE : timeoutNanos - (now - startedNanos),
                    duration == null ? Long.MAX_VALUE : duration.left(now));
        }

        /** What a read fails with that waited past {@link #left}; null if no deadline has passed (the response started). */
        private RequestTimeoutException passed() {
            if (left() > 0) return null;
            long now = System.nanoTime();
            ReadDeadline duration = maxDuration;
            return duration != null && (timeoutNanos == 0 || duration.left(now) < timeoutNanos - (now - startedNanos))
                    ? RequestTimeoutException.maxDuration(null) : RequestTimeoutException.wholeRequest();
        }

        @Override
        public HttpContent next() throws IOException {
            begin();
            if (!arm()) return body.next();
            try {
                return body.next();
            } finally {
                in.endDeadline();
            }
        }

        @Override
        public int read(byte[] dst, int off, int len) throws IOException {
            begin();
            if (!arm()) return body.read(dst, off, len);
            try {
                return body.read(dst, off, len);
            } finally {
                in.endDeadline();
            }
        }

        @Override
        public boolean hasBody() {
            return body.hasBody();
        }

        @Override
        public long declaredLength() {
            return body.declaredLength();
        }

        @Override
        public boolean isDone() {
            return body.isDone();
        }

        @Override
        public void awaitInput() throws IOException {
            begin();
            boolean armed = arm();
            try {
                body.awaitInput();
            } finally {
                if (armed) in.endDeadline();
            }
        }

        @Override
        public HttpHeaders trailers() {
            return body.trailers();
        }

        @Override
        public boolean hasBufferedInput() {
            ClientWatch w = watch;
            return (w == null || !w.reading()) && body.hasBufferedInput();
        }
    }

    @Override
    public boolean clientKeepAlive(HttpRequest request) {
        return !closeAfterResponse && ProxyUtils.isClientKeepAlive(request);
    }

    /** The most bytes of what the client sends next kept while a wait watches for it leaving. */
    static final int MAX_KEPT_WHILE_WAITING = 64 * 1024;

    /**
     * {@inheritDoc}
     *
     * <p>Bytes the client sends meanwhile (a request body, a pipelined request) are read and stay
     * buffered for later, up to {@link #MAX_KEPT_WHILE_WAITING}; past that its end is not seen, but
     * the proxy's of the stream it runs in is ({@link ClientWatch#endedUnderneath}).
     */
    @Override
    public void awaitUnlessClientLeaves(long deadline) throws IOException {
        CountDownLatch gone = new CountDownLatch(1);
        ClientWatch watch = watch();
        boolean over;
        IOException left;
        try {
            watch.beginUntil(deadline, gone::countDown);
            over = gone.await(Math.max(0, deadline - System.nanoTime()), TimeUnit.NANOSECONDS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            // (The proxy's stop interrupts too, and may do so before the wait is told of the close.)
            if (!closing) throw new InterruptedIOException("interrupted while waiting to retry");
            over = true;
        } finally {
            left = watch.end();
        }
        // (Also if the proxy closed the connection, or ended the stream it runs in: nobody waits for a retry.)
        if (left == null && over) left = new SocketException("the client connection was closed");
        if (left != null) throw new ClientConnection.ClientFailure(left);
    }

    /**
     * The exchange waits for its response, until {@link #serverAnswered}: a client that leaves
     * meanwhile ends the wait, by {@code gone} ({@link ClientWatch#begin}).
     */
    void awaitingServer(BooleanSupplier requestRead, Runnable gone) {
        watch().begin(requestRead, gone);
    }

    /** That wait is over. Returns how the client left if that ended it, else null. */
    IOException serverAnswered() {
        return watch.end();
    }

    /** The watch of this connection's waits. */
    ClientWatch watch() {
        ClientWatch w = watch;
        if (w == null) {
            watch = w = new ClientWatch(socket, in, server.halfClosedClients, endedBy);
            if (closing) w.closing();
            StreamSocket.Stream stream = Tls.carrier(socket);
            if (stream != null) {
                // (Weakly, as the stream asks. While a request waits, its thread holds the watch.)
                WeakReference<ClientWatch> told = new WeakReference<>(w);
                stream.onEndedByProxy(() -> {
                    ClientWatch waiting = told.get();
                    if (waiting != null) waiting.endedUnderneath();
                });
            }
        }
        return w;
    }

    /** Reads the client's next bytes into {@link #in}, or its end. */
    private interface Fill {
        void run() throws IOException;
    }

    /**
     * Waits for the client's next bytes while {@code w} may still read: that read is the start of
     * the wait, which lasts no longer for it. Leaves them to be read, by {@code fill} if the watch
     * read none.
     *
     * @param body the body they are of, whose deadline ends the wait too; null if they are of none
     */
    private void firstBytes(ClientWatch w, Fill fill, DeadlineBody body) throws IOException {
        int timeout = w.readTimeout();
        long started = System.nanoTime();
        long left = body == null ? Long.MAX_VALUE : body.left();
        if (left < (timeout == 0 ? Long.MAX_VALUE : TimeUnit.MILLISECONDS.toNanos(timeout))) {
            // (Rounded up, so that the deadline has passed once this wait has.)
            if (!w.takeBack(Math.max(1, TimeUnit.NANOSECONDS.toMillis(left) + 1))) {
                RequestTimeoutException passed = body.passed();
                if (passed != null) throw passed;
                w.takeBack(); // (the response started: no deadline any more, and that read ends within its tick)
            }
        } else if (!w.takeBack(timeout) && !(w.kept() && w.takeBack(2 * ClientWatch.TICK_MILLIS))) {
            // (With bytes of the client's kept, it is not idle: they are served once that read is over.)
            throw new SocketTimeoutException("Read timed out (idle for " + timeout + " ms)");
        }
        if (timeout == 0 || in.buffered() > 0) return;
        socket.setSoTimeout((int) Math.max(1, timeout - TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started)));
        try {
            fill.run();
        } finally {
            if (!socket.isClosed()) socket.setSoTimeout(timeout);
        }
    }

    /** The reader of the client's bytes, once a wait that ended has left it ({@link ClientWatch}). */
    private ByteReader reader() {
        ClientWatch w = watch;
        if (w != null) w.takeBack();
        return in;
    }

    /** The client's bytes from here on. Taking the stream waits for nothing; its reads do ({@link #reader}). */
    private InputStream clientStream() {
        InputStream stream = in.asInputStream();
        return new InputStream() {
            @Override
            public int read() throws IOException {
                reader();
                return stream.read();
            }

            @Override
            public int read(byte[] b, int off, int len) throws IOException {
                reader();
                return stream.read(b, off, len);
            }

            @Override
            public int available() throws IOException {
                ClientWatch w = watch;
                return w != null && w.reading() ? 0 : stream.available();
            }

            @Override
            public void close() throws IOException {
                stream.close();
            }
        };
    }

    /** Whether a watch reads the client (for tests). */
    boolean watched() {
        ClientWatch w = watch;
        return w != null && w.reading();
    }

    /** Sets how long reads of the client's bytes wait, in ms. */
    void readTimeout(int millis) throws SocketException {
        ClientWatch w = watch;
        if (w != null) w.readTimeout(millis);
        else socket.setSoTimeout(millis);
    }

    @Override
    public void writeContinue() throws IOException {
        writer.writeHead(new DefaultHttpResponse(HttpVersion.HTTP_1_1, HttpResponseStatus.CONTINUE), false);
    }

    @Override
    public void writeInformational(HttpResponse response) throws IOException {
        if (requestVersion.isKeepAliveDefault()) {
            // one from an HTTP/2 or HTTP/3 server goes out with this hop's version, as a final response does
            if (response.protocolVersion().majorVersion() >= 2) response.setProtocolVersion(HttpVersion.HTTP_1_1);
            writer.writeHead(response, false);
        }
    }

    @Override
    public boolean adaptFraming(HttpResponse response, boolean streamed) {
        boolean close = false;
        if (streamed) {
            boolean clientSupportsChunked = requestVersion.isKeepAliveDefault();
            if (!ProxyUtils.isResponseSelfTerminating(response)) {
                // The server ends the body by closing. Re-chunk so the client connection survives.
                if (clientSupportsChunked) {
                    HttpUtil.setTransferEncodingChunked(response, true);
                } else {
                    close = true;
                }
            } else if (!clientSupportsChunked && HttpUtil.isTransferEncodingChunked(response)) {
                // HTTP/1.0 clients cannot parse chunked bodies: de-chunk and delimit by closing.
                HttpUtil.setTransferEncodingChunked(response, false);
                close = true;
            }
        }
        if (HttpUtil.isTransferEncodingChunked(response) && !response.protocolVersion().isKeepAliveDefault()) {
            response.setProtocolVersion(HttpVersion.HTTP_1_1);
        }
        return close;
    }

    @Override
    public void setKeepAlive(HttpResponse response, boolean keepAlive) {
        HttpUtil.setKeepAlive(response, keepAlive);
    }

    @Override
    public void setUpgrade(HttpResponse response, String upgrade) {
        if (upgrade != null) response.headers().set(HttpHeaderNames.UPGRADE, upgrade);
        response.headers().set(HttpHeaderNames.CONNECTION, "Upgrade");
    }

    @Override
    public void writeHead(HttpResponse response, boolean bodyAllowed) throws IOException {
        hop(response);
        writer.writeHead(response, bodyAllowed);
    }

    @Override
    public void writeHead(HttpResponse response, boolean bodyAllowed, boolean bodyFollows) throws IOException {
        hop(response);
        writer.writeHead(response, bodyAllowed, !bodyFollows);
    }

    /**
     * A response from an HTTP/2 server goes to an HTTP/1 client with this hop's version, 1.1, and
     * without trailers unless the request accepted them.
     */
    private void hop(HttpResponse response) {
        // The response starts: the rest of the request is no longer under its request_timeout (nor
        // its max_stream_duration's read deadline: its timer ends the response).
        requestDeadline = null;
        if (response.protocolVersion().majorVersion() >= 2) response.setProtocolVersion(HttpVersion.HTTP_1_1);
        writer.trailers(trailersAccepted);
        if (!trailersAccepted) response.headers().remove(HttpHeaderNames.TRAILER);
    }

    /** Whether {@code TE} lists {@code trailers}. */
    private static boolean acceptsTrailers(HttpHeaders headers) {
        for (String te : headers.getAllElements(HttpHeaderNames.TE)) {
            int semi = te.indexOf(';');
            if ((semi < 0 ? te : te.substring(0, semi)).strip().equalsIgnoreCase("trailers")) return true;
        }
        return false;
    }

    @Override
    public void writeComplete(HttpResponse response, boolean bodyAllowed) throws IOException {
        hop(response);
        boolean bare = !(response instanceof FullHttpMessage);
        if (bare && bodyAllowed && !ProxyUtils.isResponseSelfTerminating(response)) {
            HttpUtil.setContentLength(response, 0);
        }
        writer.writeHead(response, bodyAllowed);
        if (bare && bodyAllowed && HttpUtil.isTransferEncodingChunked(response)) {
            writer.writeContent(LastHttpContent.empty());
        }
    }

    @Override
    public void writeContent(HttpContent content) throws IOException {
        writer.writeContent(content);
    }

    @Override
    public void writeData(byte[] data, int off, int len) throws IOException {
        writer.writeData(data, off, len);
    }

    @Override
    public void flush() throws IOException {
        writer.flush();
    }

    @Override
    public void writeEnd(HttpHeaders trailers) throws IOException {
        writer.writeEnd(trailers);
    }

    @Override
    public void relay(ServerConnection conn, WebSocketRelay webSocket, TcpSession tcp, ClientFlowContext counted,
            String name) {
        becomesTunnel();
        Tunnel.relay(clientStream(), out, () -> Tunnel.halfClose(socket),
                conn.tunnelInput(), conn.tunnelOutput(), conn::endTunnelOutput,
                () -> { close(); conn.close(); },
                server.getIdleConnectionTimeout(), name, logPrefix, webSocket, tcp, server.ioBuffers, counted);
    }

    /**
     * The connection as the client of a CONNECT-UDP flow, for an exchange that the proxy took for
     * an HTTP/1.1 CONNECT-UDP request (RFC 9298 section 3.2): once its {@code 101} is written, the
     * connection carries capsules both ways, and the connection closes when the flow ends.
     */
    @Override
    public UdpFlow.Client udpClient() {
        return new UdpClient();
    }

    /** The connection's bytes after the {@code 101}, as a CONNECT-UDP flow's capsules. */
    private final class UdpClient implements UdpFlow.Client {
        /** Serializes writing a capsule with ending the output from another thread. */
        private final ReentrantLock output = new ReentrantLock();

        @Override
        public InputStream capsules() {
            becomesTunnel();
            return clientStream();
        }

        @Override
        public void setReadTimeout(int millis) {
            try {
                readTimeout(millis);
            } catch (SocketException e) {
                // the connection is failing: the next read says so
            }
        }

        /** Always a DATAGRAM capsule, written as TCP takes it. */
        @Override
        public boolean sendDatagram(byte[] content) throws IOException {
            byte[] capsule = UdpFlow.datagramCapsule(content);
            output.lock();
            try {
                out.write(capsule);
                out.flush();
            } finally {
                output.unlock();
            }
            return true;
        }

        /**
         * Ends the connection's output when {@code clean} (the client reads its end), once a capsule
         * being written on the flow's sender thread is out, unless TCP holds it up for longer than
         * {@link #FLOW_END_WAIT_MILLIS}; otherwise closes the connection.
         */
        @Override
        public void endFlow(boolean clean) {
            try {
                if (clean && output.tryLock(FLOW_END_WAIT_MILLIS, TimeUnit.MILLISECONDS)) {
                    try {
                        Tunnel.halfClose(socket);
                        return;
                    } finally {
                        output.unlock();
                    }
                }
            } catch (IOException e) {
                // closed below
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            closeSocket();
        }

        /** One flow on the connection, which the per-connection bound always allows. */
        @Override
        public boolean attach(UdpFlow flow) {
            return true;
        }

        @Override
        public void detach(UdpFlow flow) {
            // the connection closes with the flow
        }
    }

    @Override
    public void reject(HttpResponseStatus status) {
        endedBy.by(EndedBy.Side.PROXY); // (before the client can close for it)
        FullHttpResponse response = ProxyUtils.createFullHttpResponse(HttpVersion.HTTP_1_1, status, status.reasonPhrase());
        HttpUtil.setKeepAlive(response, false);
        try {
            writer.writeHead(response, true);
        } catch (IOException ignored) {
            // closing anyway
        }
        closeAfterResponse();
    }

    @Override
    public void close() {
        closeConnection.run();
    }

    /**
     * {@inheritDoc}
     *
     * <p>A lingering close, as HTTP servers close after an error response (RFC 9112 section 9.6):
     * the response is flushed and the output shut down (a TLS {@code close_notify}, then the FIN),
     * so the client reads the response and the end of it; then what the client still sends (the
     * rest of a request head, a body nobody read, a pipelined request) is read and discarded
     * until the client closes too, for at most {@link #LINGER_MILLIS} (or the idle timeout, if
     * shorter) and {@link #LINGER_BYTES}; then the connection closes. Closing outright instead,
     * with bytes unread or still on their way, resets the connection, and the reset can discard
     * the response at the client before it is read.
     *
     * <p>It runs on the exchange's (virtual) thread, holding no lock; a proxy that stops, or
     * anything else that closes the connection meanwhile, ends it at once.
     */
    @Override
    public void closeAfterResponse() {
        long deadline = beginLingeringClose();
        finishLingeringClose(deadline);
    }

    /**
     * Starts a lingering close: flushes the response and shuts down output (sending TLS
     * {@code close_notify} / TCP FIN) so the client reads the response cleanly without a reset.
     *
     * @return the deadline ({@link System#nanoTime()}) by which draining must finish
     */
    long beginLingeringClose() {
        endedBy.by(EndedBy.Side.PROXY); // (before the client can close for it)
        long lingerMillis = LINGER_MILLIS;
        java.time.Duration idle = server.getIdleConnectionTimeout();
        if (idle != null && !idle.isZero() && !idle.isNegative()) lingerMillis = Math.min(lingerMillis, idle.toMillis());
        try {
            if (writer != null) writer.flush();
            socket.shutdownOutput();
        } catch (IOException | UnsupportedOperationException e) {
            // closing after any active reader stops, as without lingering
        }
        return System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(lingerMillis);
    }

    /** Drains unread client bytes up to {@code deadline} and closes the connection. */
    void finishLingeringClose(long deadline) {
        try {
            ClientWatch w = watch;
            if (w == null || w.takeBack(Math.max(1, TimeUnit.NANOSECONDS.toMillis(deadline - System.nanoTime())))) {
                discardUntilClosed(deadline);
            }
        } catch (IOException e) {
            // closing now, as without lingering
        }
        close();
    }

    boolean isSocketClosed() {
        Socket s = socket;
        return s == null || s.isClosed();
    }

    /** Reads and discards what the client sends until it closes, or the linger's bounds are reached. */
    private void discardUntilClosed(long deadline) throws IOException {
        InputStream discard = transport.getInputStream();
        byte[] scratch = new byte[8192];
        int budget = LINGER_BYTES;
        while (budget > 0) {
            long remaining = deadline - System.nanoTime();
            if (remaining <= 0) return;
            transport.setSoTimeout((int) Math.max(1, Math.min(Integer.MAX_VALUE, TimeUnit.NANOSECONDS.toMillis(remaining))));
            int n;
            try {
                n = discard.read(scratch, 0, Math.min(scratch.length, budget));
            } catch (SocketTimeoutException e) {
                return;
            }
            if (n < 0) return;
            budget -= n;
        }
    }
}

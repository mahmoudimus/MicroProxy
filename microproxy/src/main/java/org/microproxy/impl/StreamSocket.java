package org.microproxy.impl;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.SocketAddress;
import java.net.SocketException;
import java.net.SocketTimeoutException;
import java.util.concurrent.atomic.AtomicReference;

/**
 * An HTTP/2 or HTTP/3 {@code CONNECT} stream shown as a connected socket, so that a TLS session can
 * be layered over it. The stream is a client's ({@link Http2StreamChannel}, {@link
 * Http3StreamChannel}): an intercepted {@code CONNECT} inside an HTTP/2 or HTTP/3 connection,
 * whose decrypted connection is served like any other client connection ({@link
 * javax.net.ssl.SSLSocketFactory#createSocket(Socket, InputStream, boolean)}). Or the proxy opened
 * it on an HTTP/2 connection to a server ({@link Http2UpstreamStream}): a tunnel through an
 * intercepted HTTPS proxy or a chained HTTP/2 proxy, with the proxy's own TLS to the server (or
 * a relayed client's bytes) inside it.
 *
 * <p>The streams are the tunnel's bytes in DATA frames, which wait for flow control both ways. The
 * read timeout applies to reads as a socket's does, failing them with a plain {@link
 * SocketTimeoutException} ({@link SocketInput}); {@link #shutdownOutput} ends the stream's
 * output (HTTP/2's END_STREAM, QUIC's FIN); {@link #close} ends the output too and fails reads in
 * progress, as closing a TCP socket does. A reset of the stream fails reads and writes. Socket
 * options have no meaning and are accepted and ignored; nothing here opens a file descriptor.
 */
final class StreamSocket extends Socket {

    /** What the socket needs from the stream that carries it. */
    interface Stream {
        /** Sets how long reads of the tunnel's bytes wait (a socket's read timeout), in ms; 0 for ever. */
        void setReadTimeout(int millis);

        /** How long reads of the tunnel's bytes wait, in ms; 0 for ever. */
        int readTimeout();

        /** Ends the tunnel's output (END_STREAM, or the stream's FIN), unless it has ended. */
        void endTunnelOutput() throws IOException;

        /** Closes the stream as a socket is closed: reads fail, and the output ends (or the stream is reset). */
        void closeTunnel();

        /**
         * Ends the stream at once, for a deadline's timer: reads and writes in progress fail now,
         * and what tells the peer goes out on another thread, so that this never waits for the
         * connection's writer (another stream's write may hold it for long).
         */
        void cutTunnel();

        /**
         * Who ended the stream (the proxy, by a reset of its own), or the connection that carries it. Known before
         * reads fail for it. Null while nobody has, and where nobody asks.
         */
        default EndedBy.Side endedBy() {
            return null;
        }

        /** Whether that was the proxy. */
        default boolean endedByProxy() {
            return endedBy() == EndedBy.Side.PROXY;
        }

        /**
         * Has {@code told} run once the proxy has ended the stream ({@link #endedByProxy}), at once if
         * it has already: for one that does not read it. It may run with the connection's locks held, so
         * it must only hand over. The stream keeps {@code told} for as long as it lives, and {@link
         * Tls} keeps the stream for as long as the TLS socket over it does: so {@code told} must hold
         * that socket weakly, or neither is ever collected. Does nothing for a stream whose {@link
         * #endedByProxy} is always false.
         */
        default void onEndedByProxy(Runnable told) {}

        /** The response code details of the {@code drain_timeout} that ended the stream, or null. */
        default String drained() {
            return null;
        }

        /** Names the stream in log lines. */
        String logPrefix();
    }

    /** Who is told that the proxy ended a stream ({@link Stream#onEndedByProxy}), each once at most. */
    static final class Told {
        private final AtomicReference<Runnable> waiting = new AtomicReference<>();

        /** {@code stream} ends before this, and is seen to have, or after it, and {@link #tell} follows. */
        void add(Stream stream, Runnable told) {
            waiting.accumulateAndGet(told, (before, added) -> before == null ? added : () -> {
                try {
                    before.run();
                } finally {
                    added.run();
                }
            });
            if (stream.endedByProxy()) tell();
        }

        /** The stream has ended, which {@link Stream#endedByProxy} says from before this on. */
        void tell() {
            Runnable told = waiting.getAndSet(null);
            try {
                if (told != null) told.run();
            } catch (Throwable t) {
                ClientWatch.logNotWatched(t); // (the rest of the stream's or connection's end follows)
            }
        }
    }

    final Stream stream;
    private final InputStream in;
    private final OutputStream out;
    private final InetSocketAddress remote;
    private final InetSocketAddress local;
    private volatile boolean closed;
    /** {@link #close} is through, or {@link #cut} was called: there is nothing left to cut. */
    private volatile boolean over;
    private volatile boolean outputShutdown;
    private volatile boolean inputShutdown;

    StreamSocket(Stream stream, InputStream in, OutputStream out, InetSocketAddress remote,
            InetSocketAddress local) {
        this.stream = stream;
        this.in = new SocketInput(in);
        this.out = out;
        this.remote = remote;
        this.local = local;
    }

    @Override
    public InputStream getInputStream() throws IOException {
        if (closed) throw new SocketException("Socket is closed");
        return in;
    }

    @Override
    public OutputStream getOutputStream() throws IOException {
        if (closed) throw new SocketException("Socket is closed");
        return out;
    }

    @Override
    public void setSoTimeout(int timeout) throws SocketException {
        if (timeout < 0) throw new IllegalArgumentException("timeout < 0");
        stream.setReadTimeout(timeout);
    }

    @Override
    public int getSoTimeout() {
        return stream.readTimeout();
    }

    @Override
    public void shutdownOutput() throws IOException {
        if (closed) throw new SocketException("Socket is closed");
        outputShutdown = true;
        stream.endTunnelOutput();
    }

    @Override
    public void shutdownInput() throws IOException {
        if (closed) throw new SocketException("Socket is closed");
        inputShutdown = true;
    }

    @Override
    public boolean isOutputShutdown() {
        return outputShutdown;
    }

    @Override
    public boolean isInputShutdown() {
        return inputShutdown;
    }

    @Override
    public void close() {
        if (closed) return;
        closed = true;
        stream.closeTunnel();
        over = true;
    }

    /**
     * Closes the socket for a deadline's timer, never waiting for the connection: {@link
     * Stream#cutTunnel}. That is so while another thread's {@link #close} waits for the connection too.
     */
    void cut() {
        if (over) return;
        over = true;
        closed = true;
        stream.cutTunnel();
    }

    @Override
    public boolean isClosed() {
        return closed;
    }

    @Override
    public boolean isConnected() {
        return true;
    }

    @Override
    public boolean isBound() {
        return true;
    }

    @Override
    public SocketAddress getRemoteSocketAddress() {
        return remote;
    }

    @Override
    public SocketAddress getLocalSocketAddress() {
        return local;
    }

    @Override
    public InetAddress getInetAddress() {
        return remote == null ? null : remote.getAddress();
    }

    @Override
    public int getPort() {
        return remote == null ? 0 : remote.getPort();
    }

    @Override
    public InetAddress getLocalAddress() {
        return local == null ? null : local.getAddress();
    }

    @Override
    public int getLocalPort() {
        return local == null ? -1 : local.getPort();
    }

    // Options: meaningless for a stream; accepted and ignored.

    @Override
    public void setTcpNoDelay(boolean on) {}

    @Override
    public boolean getTcpNoDelay() {
        return true;
    }

    @Override
    public void setSoLinger(boolean on, int linger) {}

    @Override
    public int getSoLinger() {
        return -1;
    }

    @Override
    public void setKeepAlive(boolean on) {}

    @Override
    public boolean getKeepAlive() {
        return false;
    }

    @Override
    public void setSendBufferSize(int size) {}

    @Override
    public int getSendBufferSize() {
        return Http2Endpoint.MAX_DATA_FRAME;
    }

    @Override
    public void setReceiveBufferSize(int size) {}

    @Override
    public int getReceiveBufferSize() {
        return Http2Endpoint.MAX_DATA_FRAME;
    }

    @Override
    public void setTrafficClass(int tc) {}

    @Override
    public int getTrafficClass() {
        return 0;
    }

    @Override
    public void setReuseAddress(boolean on) {}

    @Override
    public boolean getReuseAddress() {
        return false;
    }

    @Override
    public void setOOBInline(boolean on) {}

    @Override
    public boolean getOOBInline() {
        return false;
    }

    @Override
    public void sendUrgentData(int data) throws IOException {
        throw new SocketException("urgent data is not supported on a stream");
    }

    @Override
    public void connect(SocketAddress endpoint, int timeout) throws IOException {
        throw new SocketException("already connected");
    }

    @Override
    public void bind(SocketAddress bindpoint) throws IOException {
        throw new SocketException("already bound");
    }

    @Override
    public String toString() {
        return "StreamSocket[" + stream.logPrefix().strip() + "]";
    }

    /**
     * The stream's input as a socket's: a read that waits past the read timeout fails with a plain
     * {@link SocketTimeoutException}, as a TCP socket's does. A client's stream ends such a wait
     * with a {@link RequestTimeoutException} (its stream idle timeout), which names the {@code
     * CONNECT} stream's own request: the connection served inside the stream must not take it for
     * one of its requests and answer {@code 408} to its client, but close as an idle client
     * connection does.
     */
    private static final class SocketInput extends InputStream {
        private final InputStream in;

        SocketInput(InputStream in) {
            this.in = in;
        }

        @Override
        public int read() throws IOException {
            try {
                return in.read();
            } catch (RequestTimeoutException e) {
                throw readTimedOut(e);
            }
        }

        @Override
        public int read(byte[] b, int off, int len) throws IOException {
            try {
                return in.read(b, off, len);
            } catch (RequestTimeoutException e) {
                throw readTimedOut(e);
            }
        }

        @Override
        public int available() throws IOException {
            return in.available();
        }

        @Override
        public void close() throws IOException {
            in.close();
        }

        private static SocketTimeoutException readTimedOut(RequestTimeoutException e) {
            // Not as its cause: RequestTimeoutException.in finds causes.
            return new SocketTimeoutException(e.getMessage());
        }
    }
}

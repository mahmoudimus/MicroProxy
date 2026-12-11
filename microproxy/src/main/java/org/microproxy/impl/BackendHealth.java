package org.microproxy.impl;

import io.github.mahmoudimus.http2.ErrorCode;
import io.github.mahmoudimus.http2.Frame;
import io.github.mahmoudimus.http2.FrameReader;
import io.github.mahmoudimus.http2.FrameWriter;
import io.github.mahmoudimus.http2.HeaderField;
import io.github.mahmoudimus.http2.HpackDecoder;
import io.github.mahmoudimus.http2.HpackEncoder;
import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.lang.System.Logger.Level;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.locks.Condition;
import java.util.concurrent.locks.ReentrantLock;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import org.microproxy.AgentOptions;
import org.microproxy.ReverseProxyMode;

/**
 * Checks an agent's target ({@link AgentOptions.HealthCheck}): a loop of its own (a virtual
 * thread) probes the target every interval, counts passes and failures in a row, and tells its
 * listener each time the target turns unhealthy or healthy again, on that thread, one change at a
 * time and in order. The target starts healthy.
 *
 * <p>A probe that takes longer than the check's timeout is a failure: its thread is interrupted,
 * which ends a socket's blocking I/O on a virtual thread, and the probe's own socket timeouts end
 * it otherwise.
 *
 * <p>Thread-safe.
 */
final class BackendHealth {

    private static final System.Logger LOG = System.getLogger(BackendHealth.class.getName());

    /** The {@code User-Agent} of the probes. */
    static final String USER_AGENT = "MicroProxy-health-check";

    /** One probe of the target. */
    @FunctionalInterface
    interface Probe {
        /**
         * Sends one request to the target and reads the status of its answer.
         *
         * @param timeout how long the probe may take
         * @return the answer's HTTP status
         * @throws IOException if there was no answer
         */
        int probe(Duration timeout) throws IOException;
    }

    /** Told each time the target's health changes. */
    @FunctionalInterface
    interface Listener {
        /**
         * The target turned healthy, or unhealthy.
         *
         * @param healthy whether it is healthy now
         */
        void healthChanged(boolean healthy);
    }

    private final AgentOptions.HealthCheck check;
    private final Probe probe;
    private final Listener listener;
    private final String name;

    private final ReentrantLock lock = new ReentrantLock();
    private final Condition stoppedCondition = lock.newCondition();
    /** Under {@link #lock}. */
    private boolean started;
    /** Under {@link #lock}. */
    private boolean stopped;
    private volatile boolean healthy = true;
    // The checking thread's (or a test's, which then runs no loop).
    private int failures;
    private int passes;

    /**
     * @param check what to probe, how often, and the thresholds
     * @param probe sends one probe
     * @param listener told of each change, on the checking thread
     * @param name names the thread and the log lines
     */
    BackendHealth(AgentOptions.HealthCheck check, Probe probe, Listener listener, String name) {
        this.check = Objects.requireNonNull(check, "check");
        this.probe = Objects.requireNonNull(probe, "probe");
        this.listener = Objects.requireNonNull(listener, "listener");
        this.name = Objects.requireNonNull(name, "name");
    }

    /** Starts the checking loop, once. */
    void start() {
        lock.lock();
        try {
            if (started || stopped) return;
            started = true;
        } finally {
            lock.unlock();
        }
        Thread.ofVirtual().name(name + "-health").start(this::loop);
    }

    /** Stops the checking loop; the listener is told nothing more. */
    void stop() {
        lock.lock();
        try {
            stopped = true;
            stoppedCondition.signalAll();
        } finally {
            lock.unlock();
        }
    }

    /** {@return whether the target is healthy, as the last checks found} */
    boolean healthy() {
        return healthy;
    }

    private boolean stopped() {
        lock.lock();
        try {
            return stopped;
        } finally {
            lock.unlock();
        }
    }

    private void loop() {
        long interval = saturatedNanos(check.interval());
        while (!stopped()) {
            long start = System.nanoTime();
            check();
            lock.lock();
            try {
                long left;
                while (!stopped && (left = start + interval - System.nanoTime()) > 0) {
                    stoppedCondition.awaitNanos(left);
                }
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return;
            } finally {
                lock.unlock();
            }
        }
    }

    /**
     * Probes the target once, counts the result, and tells the listener if the health changed.
     * Called by the loop; tests call it directly, without {@link #start}.
     *
     * @return whether the probe passed
     */
    boolean check() {
        String failure = probeOnce();
        boolean passed = failure == null;
        Boolean changed = null;
        if (passed) {
            failures = 0;
            passes = Math.min(passes + 1, check.healthyThreshold());
            if (!healthy && passes >= check.healthyThreshold()) changed = Boolean.TRUE;
        } else {
            passes = 0;
            failures = Math.min(failures + 1, check.unhealthyThreshold());
            if (healthy && failures >= check.unhealthyThreshold()) changed = Boolean.FALSE;
            LOG.log(Level.DEBUG, "{0} health check of the target failed: {1}", name, failure);
        }
        if (changed != null && !stopped()) {
            healthy = changed;
            if (changed) {
                LOG.log(Level.INFO, "{0} target healthy again after {1} passed health check(s)", name,
                        check.healthyThreshold());
            } else {
                LOG.log(Level.WARNING, "{0} target unhealthy after {1} failed health check(s), the last: {2}", name,
                        check.unhealthyThreshold(), failure);
            }
            try {
                listener.healthChanged(changed);
            } catch (RuntimeException e) {
                LOG.log(Level.WARNING, name + " health listener failed", e);
            }
        }
        return passed;
    }

    /** Runs one probe within the check's timeout; null if it passed, else why it failed. */
    private String probeOnce() {
        Duration timeout = check.timeout();
        CompletableFuture<Integer> result = new CompletableFuture<>();
        Thread t = Thread.ofVirtual().name(name + "-health-probe").start(() -> {
            try {
                result.complete(probe.probe(timeout));
            } catch (Throwable e) {
                result.completeExceptionally(e);
            }
        });
        try {
            int status = result.get(saturatedNanos(timeout), TimeUnit.NANOSECONDS);
            return status >= 200 && status <= 299 ? null : "status " + status;
        } catch (TimeoutException e) {
            t.interrupt();
            return "no answer within " + timeout.toMillis() + " ms";
        } catch (ExecutionException e) {
            Throwable cause = e.getCause();
            return cause instanceof SocketTimeoutException ? "no answer within " + timeout.toMillis() + " ms"
                    : String.valueOf(cause);
        } catch (InterruptedException e) {
            t.interrupt();
            Thread.currentThread().interrupt();
            return "interrupted";
        }
    }

    private static long saturatedNanos(Duration d) {
        try {
            return d.toNanos();
        } catch (ArithmeticException e) {
            return Long.MAX_VALUE;
        }
    }

    // ---------------------------------------------------------------------------------------
    // The probe of an agent's target
    // ---------------------------------------------------------------------------------------

    /**
     * The probe of {@code server}'s target: {@code GET path} with the target's {@code Host}, over
     * HTTP/1.1 to an {@code http} or {@code https} target (TLS with the MITM manager's context
     * for servers, as the agent's requests use, or the JVM's default), and over HTTP/2 with prior
     * knowledge to an {@code h2c} one.
     */
    static Probe http(DefaultHttpProxyServer server, ReverseProxyMode target, String path) {
        Objects.requireNonNull(target, "target");
        Objects.requireNonNull(path, "path");
        return timeout -> {
            long deadline = System.nanoTime() + saturatedNanos(timeout);
            int millis = (int) Math.max(1, Math.min(Integer.MAX_VALUE, timeout.toMillis()));
            try (Socket plain = new Socket()) {
                plain.connect(new InetSocketAddress(target.host(), target.port()), millis);
                plain.setSoTimeout(remainingMillis(deadline));
                if (target.h2c()) return h2c(plain, target, path);
                Socket socket = plain;
                if (target.tls()) {
                    socket = Tls.clientHandshake(tlsContext(server, target), plain, target.host(), target.port(), true,
                            server.tlsProtocols, s -> {
                                SSLParameters params = s.getSSLParameters();
                                params.setApplicationProtocols(new String[] {"http/1.1"});
                                s.setSSLParameters(params);
                            }, Duration.ofNanos(Math.max(1, deadline - System.nanoTime())),
                            new TlsLog.Peer("[" + server.name + " health] ", "server", target.host()));
                    socket.setSoTimeout(remainingMillis(deadline));
                }
                try {
                    return http1(socket, target, path);
                } finally {
                    Tls.closeQuietly(socket);
                }
            }
        };
    }

    private static int remainingMillis(long deadline) throws SocketTimeoutException {
        long left = TimeUnit.NANOSECONDS.toMillis(deadline - System.nanoTime());
        if (left <= 0) throw new SocketTimeoutException("health check timed out");
        return (int) Math.min(Integer.MAX_VALUE, left);
    }

    private static SSLContext tlsContext(DefaultHttpProxyServer server, ReverseProxyMode target) throws IOException {
        try {
            return server.mitmManager != null ? server.mitmManager.serverSslContext(target.host(), target.port())
                    : SSLContext.getDefault();
        } catch (NoSuchAlgorithmException e) {
            throw new IOException("default TLS context unavailable", e);
        }
    }

    /** {@code GET path} over HTTP/1.1 on {@code socket}; the status of the answer. */
    static int http1(Socket socket, ReverseProxyMode target, String path) throws IOException {
        OutputStream out = socket.getOutputStream();
        out.write(("GET " + path + " HTTP/1.1\r\nHost: " + target.hostHeader() + "\r\nUser-Agent: " + USER_AGENT
                + "\r\nAccept: */*\r\nConnection: close\r\n\r\n").getBytes(StandardCharsets.US_ASCII));
        out.flush();
        InputStream in = new BufferedInputStream(socket.getInputStream(), 1024);
        while (true) {
            String line = readLine(in);
            // "HTTP/1.x NNN reason": an interim 1xx answer is followed by the final one.
            if (!line.startsWith("HTTP/1.") || line.length() < 12 || line.charAt(8) != ' ') {
                throw new IOException("not an HTTP/1 answer");
            }
            int status;
            try {
                status = Integer.parseInt(line.substring(9, 12));
            } catch (NumberFormatException e) {
                throw new IOException("not an HTTP/1 status line");
            }
            if (status >= 200 || status == 101) return status;
            while (!readLine(in).isEmpty()) {
                // the interim answer's fields
            }
        }
    }

    /** A line without its CRLF, at most 8 KiB. */
    private static String readLine(InputStream in) throws IOException {
        StringBuilder sb = new StringBuilder();
        int c;
        while ((c = in.read()) >= 0) {
            if (c == '\n') {
                int n = sb.length();
                return n > 0 && sb.charAt(n - 1) == '\r' ? sb.substring(0, n - 1) : sb.toString();
            }
            if (sb.length() >= 8192) throw new IOException("answer line too long");
            sb.append((char) c);
        }
        throw new IOException("the target closed the connection before it answered");
    }

    /** {@code GET path} over HTTP/2 with prior knowledge on {@code socket}; the status of the answer. */
    static int h2c(Socket socket, ReverseProxyMode target, String path) throws IOException {
        OutputStream os = new BufferedOutputStream(socket.getOutputStream(), 4096);
        FrameWriter writer = new FrameWriter(os);
        FrameReader reader = new FrameReader(new BufferedInputStream(socket.getInputStream(), 16_384));
        HpackDecoder decoder = new HpackDecoder();
        writer.writeClientPreface();
        writer.writeSettings(Map.of());
        byte[] block = new HpackEncoder().encode(List.of(new HeaderField(":method", "GET"),
                new HeaderField(":scheme", "http"), new HeaderField(":authority", target.hostHeader()),
                new HeaderField(":path", path), new HeaderField("user-agent", USER_AGENT)));
        writer.writeHeaders(1, block, true);
        writer.flush();
        try {
            while (true) {
                Frame frame = reader.readFrame();
                if (frame == null) throw new IOException("the target closed the connection before it answered");
                switch (frame) {
                    case Frame.Settings s when !s.ack() -> {
                        writer.writeSettingsAck();
                        writer.flush();
                    }
                    case Frame.Headers h when h.streamId() == 1 -> {
                        int status = status(decoder.decode(1, h.fieldBlock()));
                        if (status >= 200) return status;
                    }
                    case Frame.RstStream r when r.streamId() == 1 ->
                        throw new IOException("the target reset the stream (" + ErrorCode.forCode(r.errorCode()) + ")");
                    case Frame.GoAway g -> throw new IOException("the target sent GOAWAY ("
                            + ErrorCode.forCode(g.errorCode()) + ")");
                    default -> {
                        // nothing to do
                    }
                }
            }
        } finally {
            try {
                writer.writeGoAway(0, ErrorCode.NO_ERROR, new byte[0]);
                writer.flush();
            } catch (IOException e) {
                // closing anyway
            }
        }
    }

    private static int status(List<HeaderField> fields) throws IOException {
        for (HeaderField f : fields) {
            if (f.name().equals(":status")) {
                try {
                    return Integer.parseInt(f.value());
                } catch (NumberFormatException e) {
                    throw new IOException("a malformed :status");
                }
            }
        }
        throw new IOException("an answer without :status");
    }
}

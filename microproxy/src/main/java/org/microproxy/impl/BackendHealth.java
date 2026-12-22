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
import java.net.ConnectException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Proxy;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Queue;
import java.util.concurrent.CancellationException;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.locks.Condition;
import java.util.concurrent.locks.ReentrantLock;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import org.microproxy.AgentOptions;
import org.microproxy.ChainedProxy;
import org.microproxy.ChainedProxyAdapter;
import org.microproxy.ChainedProxyType;
import org.microproxy.ClientDetails;
import org.microproxy.ReverseProxyMode;
import org.microproxy.http.DefaultHttpRequest;
import org.microproxy.http.HttpHeaderNames;
import org.microproxy.http.HttpMethod;
import org.microproxy.http.HttpRequest;
import org.microproxy.http.HttpVersion;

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
    static final String USER_AGENT = HealthProbes.USER_AGENT;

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

    /**
     * Stops the checking loop. A check that ends from now on tells the listener nothing; one that found
     * a change just before may still tell it, for this waits for neither. (Waiting could end in a
     * deadlock: the caller may hold locks, and the listener logs, so any log handler runs in it.)
     */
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
        String failure;
        try {
            failure = probeOnce();
        } catch (HealthLookups.NoPlace e) {
            // (Nothing was found out about the target.)
            LOG.log(Level.DEBUG, "{0} health check of the target skipped: {1}", name, e.getMessage());
            return false;
        }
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

    /**
     * Runs one probe within the check's timeout; null if it passed, else why it failed.
     *
     * @throws HealthLookups.NoPlace if it could not be made
     */
    private String probeOnce() throws HealthLookups.NoPlace {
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
            if (cause instanceof HealthLookups.NoPlace skipped) throw skipped;
            return cause instanceof SocketTimeoutException ? "no answer within " + timeout.toMillis() + " ms"
                    : String.valueOf(cause);
        } catch (CancellationException e) {
            // (The probe's own, which comes as it is: a failure as any other.)
            return String.valueOf(e);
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
     * The probe of {@code server}'s target: {@code GET path} with the target's {@code Host}, sent
     * the way the agent's own requests to the target go ({@link HealthProbes#http}).
     */
    static Probe http(DefaultHttpProxyServer server, ReverseProxyMode target, String path) {
        Objects.requireNonNull(server, "server");
        Objects.requireNonNull(target, "target");
        Objects.requireNonNull(path, "path");
        HealthProbes.Dial dial = HealthProbes.Dial.of(server, target);
        return timeout -> HealthProbes.http(server, dial, path, null, System.nanoTime() + saturatedNanos(timeout));
    }
}

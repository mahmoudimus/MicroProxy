package org.microproxy;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.URI;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.BooleanSupplier;
import java.util.function.Consumer;
import javax.net.ssl.SSLContext;
import org.microproxy.impl.RelayProbe;
import org.microproxy.tls.SelfSignedSslContextSource;
import org.microproxy.tls.SslContexts;

/**
 * A reverse-tunnel deployment in one process, for end-to-end tests: an origin, a relay ({@code
 * withRelay}) whose tunnel port has a self-signed certificate ({@link SelfSignedSslContextSource}),
 * and an agent ({@code withAgent}) that dials that port, trusting the certificate, and forwards to
 * the origin. {@link Builder#start()} returns once the relay's registry lists the agent's tunnels,
 * so a test's first request already has an agent; nothing waits by sleeping.
 *
 * <p>A harness built {@linkplain Builder#restartable() restartable} can {@linkplain #restartRelay()
 * restart its relay}: its agent then dials a port the harness holds for the whole test, which
 * forwards each connection to the relay's tunnel port of the moment, so the new relay need not take
 * back the old one's port, which the system may have handed to another socket meanwhile.
 *
 * <p>Users reach the relay on {@link #userAddress()}. Each side's bootstrap can be configured
 * further ({@link Builder#relay}, {@link Builder#agent}), and so can its options ({@link
 * Builder#relayOptions}, {@link Builder#agentOptions}). Both sides and the origins handed to
 * {@link Builder#origin} are stopped by {@link #close()}.
 *
 * <p>Public, with {@link RelayProbe}, so that other modules' tests can use it from the test jar.
 */
public final class ReverseTunnelHarness implements AutoCloseable {

    /** The backend the agent serves and the relay routes every request to, unless the builder names another. */
    public static final String BACKEND = "notebooks";
    /** The agent's bearer token, the one the relay's {@link TunnelTokens} accept for the backend. */
    public static final String TOKEN = "n0tebooks-t0ken";
    /** How long {@link #awaitAgents} waits. */
    private static final Duration AWAIT = Duration.ofSeconds(30);

    private final Builder spec;
    private final SelfSignedSslContextSource tunnelTls = new SelfSignedSslContextSource(false, true, "localhost");
    private final List<AutoCloseable> closing = new ArrayList<>();
    private volatile HttpProxyServer relay;
    private volatile HttpProxyServer agent;
    private volatile int tunnelPort;
    /** The port the agent dials when the harness is restartable; null otherwise. */
    private Front front;

    private ReverseTunnelHarness(Builder spec) {
        this.spec = spec;
        closing.addAll(spec.origins);
    }

    /** {@return a harness whose agent forwards to {@code target}, a reverse-mode target such as {@code http://127.0.0.1:8080}} */
    public static Builder builder(String target) {
        return new Builder(target);
    }

    /** How the harness is started. */
    public static final class Builder {
        private final String target;
        private String backend = BACKEND;
        private int connections = 1;
        private boolean restartable;
        private Consumer<HttpProxyServerBootstrap> relay = b -> {};
        private Consumer<HttpProxyServerBootstrap> agent = b -> {};
        private Consumer<RelayOptions.Builder> relayOptions = o -> {};
        private Consumer<AgentOptions.Builder> agentOptions = o -> {};
        private final List<AutoCloseable> origins = new ArrayList<>();

        private Builder(String target) {
            this.target = Objects.requireNonNull(target, "target");
        }

        /** The backend's name (default {@link ReverseTunnelHarness#BACKEND}). */
        public Builder backend(String backend) {
            this.backend = Objects.requireNonNull(backend, "backend");
            return this;
        }

        /** The tunnels the agent keeps open (default 1); {@link #start()} waits for all of them. */
        public Builder connections(int connections) {
            this.connections = connections;
            return this;
        }

        /**
         * Lets the test {@linkplain ReverseTunnelHarness#restartRelay() restart the relay}: the
         * agent dials a port the harness holds, which forwards to the relay's tunnel port.
         */
        public Builder restartable() {
            this.restartable = true;
            return this;
        }

        /** Configures the relay's bootstrap further: its listener, TLS, HTTP/3, limits, trackers. */
        public Builder relay(Consumer<HttpProxyServerBootstrap> relay) {
            this.relay = this.relay.andThen(relay);
            return this;
        }

        /** Configures the agent's bootstrap further: its filters, cache, trackers, upstream trust. */
        public Builder agent(Consumer<HttpProxyServerBootstrap> agent) {
            this.agent = this.agent.andThen(agent);
            return this;
        }

        /** Configures the relay's options further. */
        public Builder relayOptions(Consumer<RelayOptions.Builder> options) {
            this.relayOptions = this.relayOptions.andThen(options);
            return this;
        }

        /** Configures the agent's options further. */
        public Builder agentOptions(Consumer<AgentOptions.Builder> options) {
            this.agentOptions = this.agentOptions.andThen(options);
            return this;
        }

        /** An origin (or anything else) to close with the harness, after the relay and the agent. */
        public Builder origin(AutoCloseable origin) {
            origins.add(Objects.requireNonNull(origin, "origin"));
            return this;
        }

        /**
         * Starts the relay, then the agent, and waits until the relay lists all the agent's tunnels.
         * Whatever started is stopped again when this fails.
         */
        public ReverseTunnelHarness start() {
            ReverseTunnelHarness h = new ReverseTunnelHarness(this);
            try {
                if (restartable) h.front = new Front();
                h.startRelay();
                h.startAgent();
                h.awaitAgents(connections);
                return h;
            } catch (RuntimeException | Error e) {
                h.close();
                throw e;
            }
        }
    }

    private void startRelay() {
        RelayOptions.Builder options = RelayOptions.builder().tunnelPort(0).tls(tunnelTls)
                .authenticator(TunnelTokens.parse(spec.backend + "=" + TOKEN, "harness")).defaultBackend(spec.backend);
        spec.relayOptions.accept(options);
        HttpProxyServerBootstrap b = MicroProxy.bootstrap().withName("relay").withPort(0).withRelay(options.build());
        spec.relay.accept(b);
        relay = b.start();
        tunnelPort = RelayProbe.tunnelAddress(relay).getPort();
        if (front != null) front.target = tunnelPort;
    }

    private void startAgent() {
        AgentOptions.Builder options = AgentOptions.builder()
                .relay(URI.create("https://localhost:" + (front != null ? front.port() : tunnelPort)))
                .backend(spec.backend)
                .target(ReverseProxyMode.parse(spec.target))
                .token(() -> TOKEN)
                .trust(SslContexts.trusting(tunnelTls.getCertificate()))
                .connections(spec.connections)
                .backoff(RetryBackoff.fixed(Duration.ofMillis(50)));
        spec.agentOptions.accept(options);
        HttpProxyServerBootstrap b = MicroProxy.bootstrap().withName("agent").withAgent(options.build());
        spec.agent.accept(b);
        agent = b.start();
    }

    /** {@return the relay, as started last} */
    public HttpProxyServer relay() {
        return relay;
    }

    /** {@return the agent} */
    public HttpProxyServer agent() {
        return agent;
    }

    /** {@return the backend's name} */
    public String backend() {
        return spec.backend;
    }

    /** {@return where users reach the relay: its listener, on loopback} */
    public InetSocketAddress userAddress() {
        return new InetSocketAddress(TestSupport.LOOPBACK, relay.getListenAddress().getPort());
    }

    /** {@return the relay's tunnel port (which a restartable harness's agent reaches through a port of the harness)} */
    public int tunnelPort() {
        return tunnelPort;
    }

    /** {@return the certificate of the relay's tunnel port, which the agent trusts} */
    public X509Certificate tunnelCertificate() {
        return tunnelTls.getCertificate();
    }

    /** {@return a client context that trusts the tunnel port's certificate} */
    public SSLContext tunnelTrust() {
        return SslContexts.trusting(tunnelTls.getCertificate());
    }

    /** {@return the backend's tunnels that take new streams, as the relay's registry lists them} */
    public int agentsConnected() {
        return RelayProbe.agents(relay, spec.backend);
    }

    /** {@return the streams open now on the backend's tunnels} */
    public int activeStreams() {
        return RelayProbe.activeStreams(relay, spec.backend);
    }

    /** Waits until the relay lists exactly {@code n} tunnels of the backend that take new streams. */
    public void awaitAgents(int n) {
        await("the relay to list " + n + " tunnel(s) of " + spec.backend, () -> agentsConnected() == n);
    }

    /**
     * Stops the relay at once ({@link HttpProxyServer#abort()}), which drops the agent's tunnels,
     * starts a new one, and waits until the agent has dialed it again and the new relay lists all
     * its tunnels. Users reach the new relay on a new {@link #userAddress()}.
     *
     * @throws IllegalStateException unless the harness was built {@linkplain Builder#restartable() restartable}
     */
    public void restartRelay() {
        if (front == null) throw new IllegalStateException("build the harness restartable() to restart its relay");
        relay.abort();
        front.dropConnections(); // as a relay host going away would
        startRelay();
        awaitAgents(spec.connections);
    }

    /** Polls {@code condition} until it holds, or fails after 30 seconds. */
    public static void await(String what, BooleanSupplier condition) {
        long deadline = System.nanoTime() + AWAIT.toNanos();
        while (!condition.getAsBoolean()) {
            if (System.nanoTime() - deadline > 0) throw new AssertionError("timed out waiting for " + what);
            try {
                Thread.sleep(5);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new AssertionError("interrupted waiting for " + what);
            }
        }
    }

    /** Stops the agent, the relay and the origins, at once. */
    @Override
    public void close() {
        HttpProxyServer a = agent;
        HttpProxyServer r = relay;
        if (a != null) a.abort();
        if (r != null) r.abort();
        if (front != null) front.close();
        for (AutoCloseable c : closing) {
            try {
                c.close();
            } catch (Exception e) {
                // the next one
            }
        }
    }

    /**
     * A loopback port held for the whole test that forwards each connection, both ways, to the
     * relay's tunnel port of the moment ({@link #target}); a connection ends on both sides when
     * either side ends it.
     */
    private static final class Front implements AutoCloseable {
        private final ServerSocket socket;
        private final Set<Socket> open = ConcurrentHashMap.newKeySet();
        volatile int target;

        Front() {
            try {
                socket = new ServerSocket(0, 50, TestSupport.LOOPBACK);
            } catch (IOException e) {
                throw new UncheckedIOException(e);
            }
            Thread.ofVirtual().name("tunnel-harness-front").start(this::acceptLoop);
        }

        int port() {
            return socket.getLocalPort();
        }

        private void acceptLoop() {
            while (!socket.isClosed()) {
                Socket agent;
                try {
                    agent = socket.accept();
                } catch (IOException e) {
                    return;
                }
                Thread.ofVirtual().start(() -> forward(agent));
            }
        }

        private void forward(Socket agent) {
            open.add(agent);
            Socket relay = null;
            try {
                relay = new Socket(TestSupport.LOOPBACK, target);
                open.add(relay);
                Socket to = relay;
                Thread.ofVirtual().start(() -> pipe(agent, to));
                pipe(relay, agent);
            } catch (IOException e) {
                close(agent);
                close(relay);
            }
        }

        /** Copies {@code from} to {@code to} until either ends, then closes both. */
        private void pipe(Socket from, Socket to) {
            try {
                from.getInputStream().transferTo(to.getOutputStream());
            } catch (IOException e) {
                // the other side, or the test, ended it
            } finally {
                close(from);
                close(to);
            }
        }

        private void close(Socket s) {
            if (s == null) return;
            open.remove(s);
            try {
                s.close();
            } catch (IOException e) {
                // closed
            }
        }

        void dropConnections() {
            open.forEach(this::close);
        }

        @Override
        public void close() {
            try {
                socket.close();
            } catch (IOException e) {
                // closed
            }
            dropConnections();
        }
    }
}

package org.microproxy;

import java.time.Duration;
import java.util.Collection;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.Objects;
import java.util.Set;

/**
 * Lets the unmodified agent of <a href="https://github.com/google/inverting-proxy">google/inverting-proxy</a>
 * serve backends of a relay ({@link RelayOptions.Builder#invertingProxy}), on a port of its own with
 * the relay's TLS. Off unless given.
 *
 * <p>The backends are named here: only such agents serve them, and such agents serve no others. The
 * relay's {@link TunnelAuthenticator} is asked on each of an agent's calls, with the backend and the
 * {@code Authorization} the call names, and must return the same {@link TunnelPrincipal#agentId()}
 * for an agent each time: only the agent that took a request may answer it.
 *
 * <p>Such an agent carries no WebSockets, no {@code CONNECT} and no interim responses. It ends the
 * answer of a backend that fails in the middle of it as if it were whole: neither the relay nor the
 * user can tell. MicroProxy's own agent ({@link AgentOptions}) has none of these limits.
 */
public final class InvertingProxyOptions {

    private final int port;
    private final String path;
    private final Set<String> backends;
    private final Duration pollTimeout;
    private final int maxPolls;
    private final int maxPollsPerAgent;
    private final int maxWaitingRequests;

    private InvertingProxyOptions(Builder b) {
        port = b.port;
        path = b.path;
        backends = b.backends;
        pollTimeout = b.pollTimeout;
        maxPolls = b.maxPolls;
        maxPollsPerAgent = b.maxPollsPerAgent;
        maxWaitingRequests = b.maxWaitingRequests;
    }

    /** {@return a builder with the defaults} */
    public static Builder builder() {
        return new Builder();
    }

    /** {@return a builder with these options} */
    public Builder toBuilder() {
        Builder b = new Builder();
        b.port = port;
        b.path = path;
        b.backends = backends;
        b.pollTimeout = pollTimeout;
        b.maxPolls = maxPolls;
        b.maxPollsPerAgent = maxPollsPerAgent;
        b.maxWaitingRequests = maxWaitingRequests;
        return b;
    }

    /** {@return the port agents call, on the proxy listener's address; 0 for any} */
    public int port() {
        return port;
    }

    /** {@return the path before {@code agent/pending} and the other calls, with a {@code /} at both ends} */
    public String path() {
        return path;
    }

    /** {@return the backends such agents serve} */
    public Set<String> backends() {
        return backends;
    }

    /** {@return how long a poll waits for a request} */
    public Duration pollTimeout() {
        return pollTimeout;
    }

    /** {@return the most polls of a backend's agents open at once} */
    public int maxPolls() {
        return maxPolls;
    }

    /** {@return the most polls of one agent open at once} */
    public int maxPollsPerAgent() {
        return maxPollsPerAgent;
    }

    /** {@return the most requests of a backend that wait for an agent to take them} */
    public int maxWaitingRequests() {
        return maxWaitingRequests;
    }

    @Override
    public String toString() {
        return "InvertingProxyOptions[port=" + port + ", path=" + path + ", backends=" + backends + ", pollTimeout="
                + pollTimeout + ", maxPolls=" + maxPolls + ", maxPollsPerAgent=" + maxPollsPerAgent
                + ", maxWaitingRequests=" + maxWaitingRequests + "]";
    }

    /** Builds {@link InvertingProxyOptions}. */
    public static final class Builder {
        private int port = -1;
        private String path = "/";
        private Set<String> backends = Set.of();
        private Duration pollTimeout = Duration.ofSeconds(30);
        private int maxPolls = 64;
        private int maxPollsPerAgent = 4;
        private int maxWaitingRequests = 100;

        private Builder() {}

        /**
         * The port agents call. Required.
         *
         * @param port the port, 0 for any free one
         * @return this builder
         */
        public Builder port(int port) {
            if (port < 0 || port > 65535) throw new IllegalArgumentException("invalid inverting-proxy port: " + port);
            this.port = port;
            return this;
        }

        /**
         * The path of the agents' {@code -proxy} URL, which they put before {@code agent/pending}.
         * Default {@code /}.
         *
         * @param path the path, with or without the {@code /} at its end
         * @return this builder
         */
        public Builder path(String path) {
            Objects.requireNonNull(path, "path");
            this.path = path.equals("/") ? path : RelayOptions.checkTunnelPath(
                    path.endsWith("/") ? path.substring(0, path.length() - 1) : path, "the inverting-proxy path") + "/";
            return this;
        }

        /**
         * The backends such agents serve. Required.
         *
         * @param backends their names
         * @return this builder
         */
        public Builder backends(Collection<String> backends) {
            Set<String> checked = new LinkedHashSet<>();
            for (String b : backends) checked.add(TunnelPrincipal.checkBackend(b, "a backend"));
            this.backends = Collections.unmodifiableSet(checked);
            return this;
        }

        /**
         * How long a poll waits for a request before it is answered with none. Default 30 seconds.
         *
         * @param timeout the time, shorter than the agents' {@code -proxy-timeout} (a minute unless set)
         * @return this builder
         */
        public Builder pollTimeout(Duration timeout) {
            Objects.requireNonNull(timeout, "timeout");
            if (!timeout.isPositive()) throw new IllegalArgumentException("pollTimeout must be positive: " + timeout);
            pollTimeout = timeout;
            return this;
        }

        /**
         * The most polls of a backend's agents open at once; more are answered {@code 429}. Default 64.
         *
         * @param polls the number
         * @return this builder
         */
        public Builder maxPolls(int polls) {
            maxPolls = positive(polls, "maxPolls");
            return this;
        }

        /**
         * The most polls of one agent open at once; more are answered {@code 429}. Default 4.
         *
         * @param polls the number
         * @return this builder
         */
        public Builder maxPollsPerAgent(int polls) {
            maxPollsPerAgent = positive(polls, "maxPollsPerAgent");
            return this;
        }

        /**
         * The most requests of a backend that wait for an agent to take them; more are answered
         * {@code 503}. Default 100.
         *
         * @param requests the number
         * @return this builder
         */
        public Builder maxWaitingRequests(int requests) {
            maxWaitingRequests = positive(requests, "maxWaitingRequests");
            return this;
        }

        private static int positive(int n, String what) {
            if (n < 1) throw new IllegalArgumentException(what + " must be positive: " + n);
            return n;
        }

        /**
         * Builds the options.
         *
         * @return the options
         * @throws IllegalStateException without a port or a backend
         */
        public InvertingProxyOptions build() {
            if (port < 0) throw new IllegalStateException("inverting-proxy agents need a port of their own");
            if (backends.isEmpty()) throw new IllegalStateException("name the backends that inverting-proxy agents serve");
            return new InvertingProxyOptions(this);
        }
    }
}

package org.microproxy;

import java.net.URI;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.function.Supplier;
import javax.net.ssl.SSLContext;
import org.microproxy.tls.SslContexts;

/**
 * Makes the proxy an agent for reverse tunnels ({@link HttpProxyServerBootstrap#withAgent}): it
 * runs next to a backend that accepts no inbound connections, dials out to a relay (see {@link
 * RelayOptions}), and serves the requests the relay sends down that connection. Each request is
 * served as a {@linkplain HttpProxyServerBootstrap#withReverseProxy reverse proxy} serves it, to the
 * {@link #target()} and nowhere else, with the agent's filters, scripts, cache and logs.
 *
 * <p>The agent keeps {@link #connections()} tunnels open, spread over its {@link #relays()}, and
 * opens a new one after each that closes or fails, waiting as its {@link #backoff()} says.
 *
 * <pre>{@code
 * MicroProxy.bootstrap()
 *         .withAgent(AgentOptions.builder()
 *                 .relay(URI.create("https://relay.example.com"))
 *                 .backend("notebooks")
 *                 .target(ReverseProxyMode.parse("http://localhost:8080"))
 *                 .token(() -> System.getenv("MICROPROXY_TUNNEL_TOKEN"))
 *                 .build())
 *         .start();
 * }</pre>
 *
 * <p>Starting fails without a target (here or {@link HttpProxyServerBootstrap#withReverseProxy}),
 * when the two differ, without the {@code http2-codec} module, with SOCKS or transparent mode,
 * with PROXY protocol on the listener, and with a backend name that has {@code _}.
 *
 * <p>Instances are immutable and thread-safe.
 */
public final class AgentOptions {

    private final List<URI> relays;
    private final String backend;
    private final ReverseProxyMode target;
    private final int connections;
    private final Supplier<String> token;
    private final SSLContext trust;
    private final RetryBackoff backoff;
    private final boolean allowPlaintextForTests;
    private final KeyMaterial clientKeyMaterial;

    private AgentOptions(Builder b) {
        relays = b.relays;
        backend = b.backend;
        target = b.target;
        connections = b.connections;
        token = b.token;
        trust = b.trust;
        backoff = b.backoff;
        allowPlaintextForTests = b.allowPlaintextForTests;
        clientKeyMaterial = b.clientKeyMaterial;
    }

    /**
     * Starts a builder with the default settings. {@link Builder#relays} and {@link
     * Builder#backend} have no defaults.
     *
     * @return a new builder
     */
    public static Builder builder() {
        return new Builder();
    }

    /**
     * Starts a builder initialized with these settings.
     *
     * @return a new builder initialized with these settings
     */
    public Builder toBuilder() {
        Builder b = new Builder();
        b.relays = relays;
        b.backend = backend;
        b.target = target;
        b.connections = connections;
        b.token = token;
        b.trust = trust;
        b.backoff = backoff;
        b.allowPlaintextForTests = allowPlaintextForTests;
        b.clientKeyMaterial = clientKeyMaterial;
        return b;
    }

    /**
     * The relays the agent dials, each {@code https://host[:port][/path]}. The path, when not
     * empty or {@code /}, is the relay's {@linkplain RelayOptions#tunnelPath() tunnel path};
     * otherwise the agent asks at {@link RelayOptions#DEFAULT_TUNNEL_PATH}.
     *
     * @return the relays, never empty
     */
    public List<URI> relays() {
        return relays;
    }

    /** {@return the backend the agent serves, which it names in {@code MicroProxy-Backend}} */
    public String backend() {
        return backend;
    }

    /**
     * Where the agent sends the requests that come down its tunnels, or null to take {@link
     * HttpProxyServerBootstrap#withReverseProxy}'s.
     *
     * @return the backend's address, or null
     */
    public ReverseProxyMode target() {
        return target;
    }

    /** {@return how many tunnels the agent keeps open (default 2)} */
    public int connections() {
        return connections;
    }

    /**
     * Supplies the bearer token the agent sends ({@code Authorization: Bearer}), asked again for
     * each tunnel it opens, so a token can change without a restart; null when the agent sends
     * none (the relay's authenticator decides by other means, such as a client certificate).
     *
     * @return the token's supplier, or null
     */
    public Supplier<String> token() {
        return token;
    }

    /** {@return the TLS context the agent dials relays with, or null for the JVM's default trust} */
    public SSLContext trust() {
        return trust;
    }

    /**
     * How long the agent waits before it opens a tunnel again after one closed or failed
     * (default {@code RetryBackoff.exponentialWithJitter(1 s, 30 s)}). Failures in a row count up
     * (a refused upgrade, 401 or 403 included, and a tunnel that closes within 10 seconds of
     * opening) and a tunnel that stayed open longer starts the count again; the policy's budget
     * does not apply, since an agent never gives up.
     *
     * @return the reconnect backoff
     */
    public RetryBackoff backoff() {
        return backoff;
    }

    /** {@return whether {@code http://} relays are allowed, sending the token in the clear: for tests only} */
    public boolean allowPlaintextForTests() {
        return allowPlaintextForTests;
    }

    /**
     * The client certificate the agent presents to its relays, or null (the default) when it
     * presents none beyond what its {@link #trust()} context's own key manager may present.
     *
     * @return the certificate chain and private key, or null
     */
    public KeyMaterial clientKeyMaterial() {
        return clientKeyMaterial;
    }

    @Override
    public String toString() {
        return "AgentOptions[relays=" + relays + ", backend=" + backend + ", target=" + target
                + ", connections=" + connections + ", token=" + (token == null ? "none" : "set")
                + ", trust=" + (trust == null ? "default" : trust.getProtocol()) + ", backoff=" + backoff
                + ", allowPlaintextForTests=" + allowPlaintextForTests
                + (clientKeyMaterial == null ? "" : ", clientCertificate="
                        + clientKeyMaterial.chain().get(0).getSubjectX500Principal().getName()) + "]";
    }

    /** Builds {@link AgentOptions}. */
    public static final class Builder {
        private List<URI> relays = List.of();
        private String backend;
        private ReverseProxyMode target;
        private int connections = 2;
        private Supplier<String> token;
        private SSLContext trust;
        private RetryBackoff backoff = RetryBackoff.exponentialWithJitter(
                java.time.Duration.ofSeconds(1), java.time.Duration.ofSeconds(30));
        private boolean allowPlaintextForTests;
        private KeyMaterial clientKeyMaterial;

        private Builder() {}

        /**
         * The relays the agent dials (required), replacing earlier ones: each an absolute {@code
         * https} URI with a host, and without user information, a query or a fragment. A path
         * other than empty or {@code /} must be one a relay accepts as its tunnel path (see
         * {@link RelayOptions.Builder#tunnelPath}). The agent's tunnels are spread over them.
         *
         * @param relays the relays, at least one
         * @return this builder
         * @throws IllegalArgumentException if the list is empty or a URI is not such a URI
         */
        public Builder relays(List<URI> relays) {
            Objects.requireNonNull(relays, "relays");
            if (relays.isEmpty()) throw new IllegalArgumentException("an agent needs at least one relay");
            List<URI> checked = new ArrayList<>(relays.size());
            for (URI relay : relays) checked.add(checkRelay(relay));
            this.relays = List.copyOf(checked);
            return this;
        }

        /**
         * One relay the agent dials, replacing earlier ones: {@code relays(List.of(relay))}.
         *
         * @param relay the relay
         * @return this builder
         * @throws IllegalArgumentException if the URI is not a relay's (see {@link #relays})
         */
        public Builder relay(URI relay) {
            return relays(List.of(relay));
        }

        /**
         * The backend the agent serves (required), which the relay's authenticator checks its
         * credentials against.
         *
         * @param backend a backend name (see {@link TunnelPrincipal}); an agent's goes in the
         *     upgrade's {@code MicroProxy-Backend} header, which takes no {@code _}, so a name with
         *     one is accepted here and refused when the agent starts
         * @return this builder
         * @throws IllegalArgumentException if the name is not a valid backend name
         */
        public Builder backend(String backend) {
            this.backend = TunnelPrincipal.checkBackend(backend, "backend");
            return this;
        }

        /**
         * Where the agent sends the requests that come down its tunnels: an {@code http} or
         * {@code https} backend. Null (the default) takes {@link
         * HttpProxyServerBootstrap#withReverseProxy}'s; starting fails when neither is set.
         *
         * @param target the backend's address, or null
         * @return this builder
         * @throws IllegalArgumentException for a {@code tcp://} target
         */
        public Builder target(ReverseProxyMode target) {
            if (target != null && target.rawTcp()) {
                throw new IllegalArgumentException("an agent's target is an http:// or https:// backend, not " + target);
            }
            this.target = target;
            return this;
        }

        /**
         * How many tunnels the agent keeps open (default 2), spread over the relays: more than one
         * keeps the backend reachable while one reconnects.
         *
         * @param n the number of tunnels, 1 to 64
         * @return this builder
         * @throws IllegalArgumentException if {@code n} is out of range
         */
        public Builder connections(int n) {
            if (n < 1 || n > 64) throw new IllegalArgumentException("connections must be 1 to 64: " + n);
            connections = n;
            return this;
        }

        /**
         * Supplies the bearer token the agent sends, asked for each tunnel it opens; null (the
         * default) sends none.
         *
         * @param token the token's supplier, or null
         * @return this builder
         */
        public Builder token(Supplier<String> token) {
            this.token = token;
            return this;
        }

        /**
         * The TLS context the agent dials relays with: its trust decides which relay certificates
         * are accepted, its key manager the client certificate the agent presents. Null (the
         * default) is the JVM's default.
         *
         * @param trust the TLS context, or null
         * @return this builder
         */
        public Builder trust(SSLContext trust) {
            this.trust = trust;
            return this;
        }

        /**
         * How long the agent waits before it opens a tunnel again (default {@code
         * RetryBackoff.exponentialWithJitter(1 s, 30 s)}).
         *
         * @param backoff the policy, which must wait ({@link RetryBackoff#none()} is refused)
         * @return this builder
         * @throws IllegalArgumentException for {@link RetryBackoff#none()}
         */
        public Builder backoff(RetryBackoff backoff) {
            Objects.requireNonNull(backoff, "backoff");
            if (backoff.isNone()) {
                throw new IllegalArgumentException("an agent's reconnect backoff must wait; RetryBackoff.none() would"
                        + " reconnect in a busy loop");
            }
            this.backoff = backoff;
            return this;
        }

        /**
         * Allows {@code http://} relays (off by default), which carry the token in the clear: for
         * tests that run a relay and an agent in one process without certificates.
         *
         * @param allow whether {@code http://} relays are allowed
         * @return this builder
         */
        public Builder allowPlaintextForTests(boolean allow) {
            allowPlaintextForTests = allow;
            return this;
        }

        /**
         * The client certificate the agent presents to its relays (none by default), for a relay
         * that authenticates agents by certificate ({@link RelayOptions.Builder#agentTrust},
         * {@link CertificateTunnelAuthenticator}). The agent presents it whenever a relay asks for
         * a certificate, whichever CAs the relay says it trusts, provided its key type is one the
         * handshake allows; the key manager of the {@link #trust} context, if any, is then not
         * used. The relay's certificate is still checked with {@link #trust}'s trust:
         * the JDK's default trust store, or that of a context made by {@link SslContexts} or {@link
         * org.microproxy.tls.CertificateAuthority#clientContext()}, whose trust can be read; a
         * context of another kind cannot be combined with this (put the key in its key manager
         * instead). Without {@link #trust}, a JVM default context the application set ({@link
         * SSLContext#setDefault}) counts as such a context: unless {@link SslContexts} made it,
         * the agent refuses to start rather than check relays with the trust store instead.
         *
         * @param keyMaterial the certificate chain, the agent's certificate first, and its
         *     private key; or null for none
         * @return this builder
         */
        public Builder clientKeyMaterial(KeyMaterial keyMaterial) {
            this.clientKeyMaterial = keyMaterial;
            return this;
        }

        /**
         * Builds the options.
         *
         * @return the options
         * @throws IllegalStateException if no relay or backend was given, a relay is {@code
         *     http://} without {@link #allowPlaintextForTests}, or a {@link #clientKeyMaterial}
         *     comes with a {@link #trust} context whose trust cannot be read
         */
        public AgentOptions build() {
            if (relays.isEmpty()) throw new IllegalStateException("an agent needs a relay (AgentOptions.Builder.relays)");
            if (backend == null) throw new IllegalStateException("an agent needs a backend (AgentOptions.Builder.backend)");
            if (!allowPlaintextForTests) {
                for (URI relay : relays) {
                    if (relay.getScheme().equalsIgnoreCase("http")) {
                        throw new IllegalStateException("the relay " + relay + " is http://, which would send the"
                                + " agent's token in the clear; use https:// (allowPlaintextForTests is for tests)");
                    }
                }
            }
            if (clientKeyMaterial != null && trust != null && SslContexts.trustManagerOf(trust) == null) {
                throw new IllegalStateException("a client certificate (AgentOptions.Builder.clientKeyMaterial) is combined"
                        + " with the trust of the agent's TLS context (AgentOptions.Builder.trust), which can be read only from"
                        + " contexts SslContexts makes; use one of those, or put the key in the context's own key manager");
            }
            return new AgentOptions(this);
        }

        private static URI checkRelay(URI relay) {
            Objects.requireNonNull(relay, "relay");
            String scheme = relay.getScheme() == null ? "" : relay.getScheme().toLowerCase(Locale.ROOT);
            if (!scheme.equals("https") && !scheme.equals("http")) {
                throw new IllegalArgumentException("a relay is an https:// URI: " + relay);
            }
            if (relay.getHost() == null || relay.getHost().isEmpty()) {
                throw new IllegalArgumentException("the relay " + relay + " has no host");
            }
            if (relay.getRawUserInfo() != null) {
                throw new IllegalArgumentException("a relay URI carries no user information; use the token");
            }
            if (relay.getRawQuery() != null || relay.getRawFragment() != null) {
                throw new IllegalArgumentException("the relay " + relay + " has a query or fragment");
            }
            String path = relay.getRawPath();
            if (path != null && !path.isEmpty() && !path.equals("/")) {
                // The relay's tunnel path, which a relay accepts only in this form.
                RelayOptions.checkTunnelPath(path, "the path of the relay " + relay);
            }
            return relay;
        }
    }
}

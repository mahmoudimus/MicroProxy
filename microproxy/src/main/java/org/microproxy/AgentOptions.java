package org.microproxy;

import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.TreeSet;
import java.util.function.Supplier;
import javax.net.ssl.SSLContext;
import org.microproxy.impl.ProxyUtils;
import org.microproxy.tls.SslContexts;

/**
 * Makes the proxy an agent for reverse tunnels ({@link HttpProxyServerBootstrap#withAgent}): it
 * runs next to a backend that accepts no inbound connections, dials out to a relay (see {@link
 * RelayOptions}), and serves the requests the relay sends down that connection. Each request is
 * served as a {@linkplain HttpProxyServerBootstrap#withReverseProxy reverse proxy} serves it, to the
 * {@link #target()} and nowhere else, with the agent's filters, scripts, cache and logs.
 *
 * <p>The agent keeps {@link #connections()} tunnels open, spread over its {@link #relays()}, and
 * opens a new one after each that closes or fails, waiting as its {@link #backoff()} says. It
 * dials them directly, or through an outbound proxy with {@code CONNECT} ({@link #via()}).
 *
 * <p>With a {@link #healthCheck()}, the agent probes its target, and while the target is
 * unhealthy every tunnel advertises {@code SETTINGS_MAX_CONCURRENT_STREAMS} 0: the relay sends
 * those tunnels no new requests (it routes them to the backend's other agents) while the streams
 * in flight finish, and the tunnels stay connected for when the target is healthy again.
 *
 * <p>The relay can also send TCP down the tunnels: a {@code CONNECT} stream reaches one of the
 * {@link #tcpPorts()} of the {@link #tcpHost()}, and nothing else. None are allowed by default.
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
 * with PROXY protocol on the listener, with a backend name that has {@code _}, and with an {@code
 * h2c://} target while HTTP/2 to servers is off ({@code withHttp2Upstream(false)}).
 *
 * <p>Instances are immutable and thread-safe.
 */
public final class AgentOptions {

    /**
     * The request field a relay sets to the user it authenticated ({@link
     * ClientDetails#getUserName()}) on each request it sends down a tunnel, after removing any
     * the user sent; the agent passes it to the backend only with {@link #forwardUser()}. A name
     * outside ASCII goes as its UTF-8 bytes.
     */
    public static final String USER_HEADER = "MicroProxy-User";

    /**
     * The upgrade's field that names the agent's instance ({@link #instance()}), which the relay's
     * affinity follows across the agent's reconnects.
     */
    public static final String INSTANCE_HEADER = "MicroProxy-Agent-Instance";

    /** The longest {@link #instance()}: {@value} characters. */
    public static final int MAX_INSTANCE_LENGTH = 64;

    /** RFC 9110 section 5.6.2 {@code token}, 1 to {@link #MAX_INSTANCE_LENGTH} characters. */
    private static final java.util.regex.Pattern INSTANCE =
            java.util.regex.Pattern.compile("[!#$%&'*+.^_`|~0-9A-Za-z-]{1," + MAX_INSTANCE_LENGTH + "}");

    private final List<URI> relays;
    private final String backend;
    private final String instance;
    private final ReverseProxyMode target;
    private final int connections;
    private final Supplier<String> token;
    private final SSLContext trust;
    private final RetryBackoff backoff;
    private final boolean allowPlaintextForTests;
    private final KeyMaterial clientKeyMaterial;
    private final URI via;
    private final NoProxyRules noProxy;
    private final SSLContext viaTrust;
    private final HealthCheck healthCheck;

    /**
     * How an agent checks its target ({@link Builder#healthCheck}): every {@code interval} it
     * sends {@code GET path} to the target, by the route its tunnels' requests take (the chained
     * proxy manager's, else directly with the proxy's server resolver), HTTP/2 with prior
     * knowledge to an {@code h2c} target, HTTP/2 to an {@code https} one that chooses ALPN {@code
     * h2} (offered when HTTP/2 to servers is on), and HTTP/1.1 otherwise; a {@code 2xx} answer
     * within {@code timeout} passes. The probe does not go through the proxy's filters. A target starts healthy; {@code
     * unhealthyThreshold} failures in a row (an error, another status, or no answer in time) make
     * it unhealthy, and {@code healthyThreshold} passes in a row healthy again.
     *
     * @param path the path probed: starts with {@code /}, may have a query; no whitespace or
     *     control characters
     * @param interval how long from the start of one probe to the start of the next, positive
     * @param timeout how long a probe may take, positive
     * @param unhealthyThreshold failures in a row that make a healthy target unhealthy, at least 1
     * @param healthyThreshold passes in a row that make an unhealthy target healthy, at least 1
     */
    public record HealthCheck(String path, Duration interval, Duration timeout, int unhealthyThreshold,
            int healthyThreshold) {

        /**
         * Checks the values.
         *
         * @throws IllegalArgumentException if a value is out of range
         * @throws NullPointerException if {@code path}, {@code interval} or {@code timeout} is null
         */
        public HealthCheck {
            Objects.requireNonNull(path, "path");
            Objects.requireNonNull(interval, "interval");
            Objects.requireNonNull(timeout, "timeout");
            if (!path.startsWith("/")) throw new IllegalArgumentException("a health check path starts with '/': " + path);
            for (int i = 0; i < path.length(); i++) {
                char c = path.charAt(i);
                if (c <= ' ' || c >= 0x7f) {
                    throw new IllegalArgumentException("a health check path has no whitespace, control or non-ASCII"
                            + " characters (percent-encode them)");
                }
            }
            if (!interval.isPositive()) throw new IllegalArgumentException("health check interval must be positive: "
                    + interval);
            if (!timeout.isPositive()) throw new IllegalArgumentException("health check timeout must be positive: "
                    + timeout);
            if (unhealthyThreshold < 1) {
                throw new IllegalArgumentException("unhealthyThreshold must be at least 1: " + unhealthyThreshold);
            }
            if (healthyThreshold < 1) {
                throw new IllegalArgumentException("healthyThreshold must be at least 1: " + healthyThreshold);
            }
        }
    }
    private final boolean forwardUser;
    private final boolean http2;
    private final boolean stripAuthorization;
    private final Set<Integer> tcpPorts;
    private final String tcpHost;

    private AgentOptions(Builder b) {
        relays = b.relays;
        backend = b.backend;
        instance = b.instance;
        target = b.target;
        connections = b.connections;
        token = b.token;
        trust = b.trust;
        backoff = b.backoff;
        allowPlaintextForTests = b.allowPlaintextForTests;
        clientKeyMaterial = b.clientKeyMaterial;
        via = b.via;
        noProxy = b.noProxy;
        viaTrust = b.viaTrust;
        healthCheck = b.healthCheck;
        forwardUser = b.forwardUser;
        http2 = b.http2;
        stripAuthorization = b.stripAuthorization;
        tcpPorts = b.tcpPorts;
        tcpHost = b.tcpHost;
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
        b.instance = instance;
        b.target = target;
        b.connections = connections;
        b.token = token;
        b.trust = trust;
        b.backoff = backoff;
        b.allowPlaintextForTests = allowPlaintextForTests;
        b.clientKeyMaterial = clientKeyMaterial;
        b.via = via;
        b.noProxy = noProxy;
        b.viaTrust = viaTrust;
        b.healthCheck = healthCheck;
        b.forwardUser = forwardUser;
        b.http2 = http2;
        b.stripAuthorization = stripAuthorization;
        b.tcpPorts = tcpPorts;
        b.tcpHost = tcpHost;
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
     * The agent's instance, which it names in {@value #INSTANCE_HEADER} on each of its tunnels, or
     * null (the default) to name none. A relay that balances a backend's requests by hash ({@link
     * RelayOptions.BackendBuilder#hashPolicies}) takes the tunnels of one instance (of the same
     * agent identity) as one member, kept across their reconnects: the same requests go to it
     * again. Without one, each tunnel is a member of its own, which a reconnect replaces.
     *
     * @return the instance, or null
     */
    public String instance() {
        return instance;
    }

    /**
     * {@return whether {@code instance} is a valid {@link #instance()}: an RFC 9110 token of 1 to
     * {@link #MAX_INSTANCE_LENGTH} characters}
     *
     * @param instance the text, or null (not valid)
     */
    public static boolean isInstance(String instance) {
        return instance != null && INSTANCE.matcher(instance).matches();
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

    /**
     * The outbound proxy the agent reaches its relays through, with {@code CONNECT}: {@code
     * http://[user:password@]host[:port]} or {@code https://...} (TLS to the proxy too). The
     * tunnel's own TLS runs inside the {@code CONNECT} tunnel, end to end with the relay, so the
     * proxy sees neither the token nor the requests. Null (the default) dials relays directly.
     *
     * @return the proxy's URI, credentials included, or null
     */
    public URI via() {
        return via;
    }

    /**
     * The relays dialed directly although {@link #via()} names a proxy: those whose host and port
     * these rules match ({@code NO_PROXY} syntax).
     *
     * @return the bypass rules, never null ({@link NoProxyRules#none()} by default)
     */
    public NoProxyRules noProxy() {
        return noProxy;
    }

    /**
     * The TLS context for an {@code https://} {@linkplain #via() proxy}, or null for the JVM's
     * default. It is not the {@link #trust()} the relay is checked with: the proxy gets no client
     * certificate of the agent's.
     *
     * @return the proxy's TLS context, or null
     */
    public SSLContext viaTrust() {
        return viaTrust;
    }

    /**
     * How the agent checks its target; null (the default) for no checks, when the tunnels always
     * take requests.
     *
     * @return the health check, or null
     */
    public HealthCheck healthCheck() {
        return healthCheck;
    }

    /**
     * Whether the agent offers a relay HTTP/2 for its tunnels (ALPN {@code h2}, before {@code
     * http/1.1}): on a connection where the relay chooses it, the agent asks for the tunnel with an
     * extended {@code CONNECT} (RFC 8441) on a stream instead of an HTTP/1.1 upgrade, so that it
     * passes what lets only HTTP/2 through. A relay that chooses HTTP/1.1 is asked with the upgrade.
     *
     * @return true to offer HTTP/2; false (the default) to offer HTTP/1.1 alone
     */
    public boolean http2() {
        return http2;
    }

    /**
     * Whether the agent passes {@value #USER_HEADER}, which its relay sets to the user it
     * authenticated, on to the backend (off by default: the agent removes it). Only the field of a
     * request that came down a tunnel is passed on; one a client of the agent's own listener sent
     * is removed either way, as is the field in request trailers. Like inverting-proxy's {@code
     * --forward-user-id}.
     *
     * @return whether the backend gets {@value #USER_HEADER}
     */
    public boolean forwardUser() {
        return forwardUser;
    }

    /**
     * Whether the agent removes {@code Authorization} from each request before its filters see it
     * (off by default), so the credentials a user gave the relay never reach the backend; a filter
     * or script of the agent's may still set one of its own. Like inverting-proxy's agent option
     * of the same purpose.
     *
     * @return whether {@code Authorization} is removed
     */
    public boolean stripAuthorization() {
        return stripAuthorization;
    }

    /**
     * The ports of the {@link #tcpHost()} the relay may open TCP connections to through the
     * agent's tunnels, with a {@code CONNECT} stream; empty (the default) for none, so every such
     * stream is answered {@code 403}.
     *
     * @return the ports, in ascending order; never null
     */
    public Set<Integer> tcpPorts() {
        return tcpPorts;
    }

    /**
     * The host the agent opens the {@link #tcpPorts()} on, or null (the default) for the host of
     * the {@link #target()} (or of {@link HttpProxyServerBootstrap#withReverseProxy}). An IPv6
     * literal is kept without brackets.
     *
     * @return the host, or null for the target's
     */
    public String tcpHost() {
        return tcpHost;
    }

    @Override
    public String toString() {
        return "AgentOptions[relays=" + relays + ", backend=" + backend
                + (instance == null ? "" : ", instance=" + instance) + ", target=" + target
                + ", connections=" + connections + ", token=" + (token == null ? "none" : "set")
                + ", trust=" + (trust == null ? "default" : trust.getProtocol()) + ", backoff=" + backoff
                + ", allowPlaintextForTests=" + allowPlaintextForTests
                + (clientKeyMaterial == null ? "" : ", clientCertificate="
                        + clientKeyMaterial.chain().get(0).getSubjectX500Principal().getName())
                + ", via=" + (via == null ? "direct" : redacted(via))
                + ", noProxy=" + (noProxy.isEmpty() ? "none" : "set")
                + (healthCheck == null ? "" : ", healthCheck=" + healthCheck)
                + (http2 ? ", http2=true" : "") + (forwardUser ? ", forwardUser=true" : "")
                + (stripAuthorization ? ", stripAuthorization=true" : "")
                + (tcpPorts.isEmpty() ? "" : ", tcpPorts=" + tcpPorts + ", tcpHost=" + (tcpHost == null ? "target" : tcpHost))
                + "]";
    }

    /** {@code uri} with its user information, if any, replaced by {@code ***}. */
    private static String redacted(URI uri) {
        String text = uri.toString();
        return uri.getRawUserInfo() == null ? text : text.replace(uri.getRawUserInfo() + "@", "***@");
    }

    /** The user name of {@code proxy}'s user information, percent-decoded; null without any. */
    private static String proxyUser(URI proxy) {
        String info = proxy.getRawUserInfo();
        if (info == null) return null;
        int colon = info.indexOf(':');
        return percentDecode(colon >= 0 ? info.substring(0, colon) : info);
    }

    private static String percentDecode(String s) {
        return URLDecoder.decode(s.replace("+", "%2B"), StandardCharsets.UTF_8);
    }

    /** Builds {@link AgentOptions}. */
    public static final class Builder {
        private List<URI> relays = List.of();
        private String backend;
        private String instance;
        private ReverseProxyMode target;
        private int connections = 2;
        private Supplier<String> token;
        private SSLContext trust;
        private RetryBackoff backoff = RetryBackoff.exponentialWithJitter(
                java.time.Duration.ofSeconds(1), java.time.Duration.ofSeconds(30));
        private boolean allowPlaintextForTests;
        private KeyMaterial clientKeyMaterial;
        private URI via;
        private NoProxyRules noProxy = NoProxyRules.none();
        private SSLContext viaTrust;
        private HealthCheck healthCheck;
        private boolean forwardUser;
        private boolean http2;
        private boolean stripAuthorization;
        private Set<Integer> tcpPorts = Set.of();
        private String tcpHost;

        private Builder() {}

        /**
         * The relays the agent dials (required), replacing earlier ones: each an absolute {@code
         * https} URI with a host, a port of 1 to 65535 if any, and without user information, a
         * query or a fragment. A path other than empty or {@code /} must be one a relay accepts as
         * its tunnel path (see {@link RelayOptions.Builder#tunnelPath}). The agent's tunnels are
         * spread over them.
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
         * The agent's instance (see {@link AgentOptions#instance()}): a name that stays the same
         * when the agent restarts, such as its host's or pod's; null (the default) for none.
         *
         * @param instance an RFC 9110 token of 1 to {@value AgentOptions#MAX_INSTANCE_LENGTH}
         *     characters, or null
         * @return this builder
         * @throws IllegalArgumentException if the instance is not such a token
         */
        public Builder instance(String instance) {
            if (instance != null && !isInstance(instance)) {
                throw new IllegalArgumentException("an agent's instance is 1 to " + MAX_INSTANCE_LENGTH
                        + " token characters (RFC 9110: letters, digits and !#$%&'*+-.^_`|~)");
            }
            this.instance = instance;
            return this;
        }

        /**
         * Where the agent sends the requests that come down its tunnels: an {@code http}, {@code
         * https} or {@code h2c} (HTTP/2 with prior knowledge, such as a cleartext gRPC server)
         * backend. Null (the default) takes {@link HttpProxyServerBootstrap#withReverseProxy}'s;
         * starting fails when neither is set.
         *
         * @param target the backend's address, or null
         * @return this builder
         * @throws IllegalArgumentException for a {@code tcp://} target
         */
        public Builder target(ReverseProxyMode target) {
            if (target != null && target.rawTcp()) {
                throw new IllegalArgumentException("an agent's target is an http://, https:// or h2c:// backend, not "
                        + target);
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
         * Reaches the relays through an outbound HTTP proxy, which the agent asks for a tunnel to
         * each relay with {@code CONNECT host:port}; null (the default) dials them directly. The
         * agent's TLS to the relay, and the upgrade, run inside that tunnel, so the relay's
         * certificate is checked as on a direct dial. A proxy that refuses ({@code 407} included)
         * counts as a failed dial: the agent waits as its {@link #backoff} says and tries again.
         *
         * <p>This proxy is the agent's own, for its tunnels only; {@link
         * HttpProxyServerBootstrap#withChainProxyManager} and the {@code upstream_proxy} settings
         * are for the requests the agent forwards to its target. See {@link #viaEnvironment()} for
         * {@code HTTPS_PROXY}.
         *
         * @param proxy {@code http://[user:password@]host[:port]} (default port 80) or {@code
         *     https://...} (TLS to the proxy, default port 443), with no path but {@code /}, query
         *     or fragment; percent-encoded user information is decoded and sent as {@code
         *     Proxy-Authorization: Basic}; or null
         * @return this builder
         * @throws IllegalArgumentException if the URI is not such a URI, its port is not 1 to
         *     65535, or its user name has a {@code :}, which Basic credentials cannot carry
         */
        public Builder via(URI proxy) {
            if (proxy != null) checkVia(proxy);
            this.via = proxy;
            return this;
        }

        /**
         * The relays dialed directly although {@link #via} names a proxy: those whose host and
         * port {@code rules} match (default {@link NoProxyRules#none()}).
         *
         * @param rules the bypass rules, or null for none
         * @return this builder
         */
        public Builder noProxy(NoProxyRules rules) {
            this.noProxy = rules == null ? NoProxyRules.none() : rules;
            return this;
        }

        /**
         * The TLS context for an {@code https://} {@linkplain #via proxy}: its trust decides which
         * proxy certificates are accepted. Null (the default) is the JVM's default.
         *
         * @param trust the TLS context, or null
         * @return this builder
         */
        public Builder viaTrust(SSLContext trust) {
            this.viaTrust = trust;
            return this;
        }

        /**
         * The ports the relay may open TCP connections to through the agent's tunnels, replacing
         * earlier ones (none by default). The relay sends a user's {@code CONNECT} down a tunnel as
         * {@code CONNECT <backend>:<port>}; the agent connects to that port of the {@link #tcpHost}
         * when it is one of these, and answers {@code 403} otherwise. The agent's filters and TCP
         * hooks ({@link HttpProxyServerBootstrap#withTcpInterceptor}) see the connection as any
         * {@code CONNECT} tunnel's.
         *
         * @param ports the ports, each 1 to 65535; null or empty for none
         * @return this builder
         * @throws IllegalArgumentException if a port is out of range
         * @throws NullPointerException if the set holds null
         */
        public Builder tcpPorts(Set<Integer> ports) {
            if (ports == null || ports.isEmpty()) {
                tcpPorts = Set.of();
                return this;
            }
            TreeSet<Integer> sorted = new TreeSet<>();
            for (Integer port : ports) {
                Objects.requireNonNull(port, "port");
                if (port < 1 || port > 65535) throw new IllegalArgumentException("a TCP port must be 1 to 65535: " + port);
                sorted.add(port);
            }
            tcpPorts = java.util.Collections.unmodifiableSortedSet(sorted);
            return this;
        }

        /**
         * The host the agent opens its {@link #tcpPorts} on; null (the default) for the host of
         * its target. A {@code CONNECT} that names another host is answered {@code 403}: the
         * agent compares names as text, ignoring case, so {@code 127.0.0.1} is not {@code
         * localhost}, nor {@code localhost.}, and an IPv6 literal matches only as written here.
         *
         * @param host a host name or IP literal, without a port (an IPv6 literal with or without
         *     brackets); or null
         * @return this builder
         * @throws IllegalArgumentException if {@code host} is empty or not a host
         */
        public Builder tcpHost(String host) {
            this.tcpHost = host == null ? null : checkTcpHost(host);
            return this;
        }

        private static String checkTcpHost(String host) {
            String h = host.strip();
            if (h.startsWith("[") && h.endsWith("]")) h = h.substring(1, h.length() - 1);
            if (h.isEmpty()) throw new IllegalArgumentException("the agent's TCP host is empty");
            for (int i = 0; i < h.length(); i++) {
                char c = h.charAt(i);
                if (c <= ' ' || c >= 0x7f || "/@?#[]%\\".indexOf(c) >= 0) {
                    throw new IllegalArgumentException("the agent's TCP host is not a host name or IP literal: " + host);
                }
            }
            int colon = h.indexOf(':');
            if (colon >= 0 && colon == h.lastIndexOf(':')) {
                throw new IllegalArgumentException("the agent's TCP host takes no port (see tcpPorts): " + host);
            }
            return h;
        }

        /**
         * Takes {@link #via} and {@link #noProxy} from the process's environment: {@link
         * #viaEnvironment(Map) viaEnvironment(System.getenv())}. Without this call the agent
         * ignores {@code HTTPS_PROXY} and {@code NO_PROXY}.
         *
         * @return this builder
         * @throws IllegalArgumentException if the proxy variable is not an {@code http://} or
         *     {@code https://} proxy (see {@link #via})
         */
        public Builder viaEnvironment() {
            return viaEnvironment(System.getenv());
        }

        /**
         * Takes {@link #via} and {@link #noProxy} from {@code env}, as curl does for an {@code
         * https} URL: the proxy from {@code https_proxy}, else {@code HTTPS_PROXY}, a value
         * without a scheme being {@code http://}; the bypass rules from {@code no_proxy}, else
         * {@code NO_PROXY}. Every relay is reached with {@code CONNECT}, so the same variables
         * apply to an {@code http://} test relay. Without a proxy variable the agent dials
         * directly. Both settings are replaced, and read now, not at each dial.
         *
         * @param env the environment variables
         * @return this builder
         * @throws IllegalArgumentException if the proxy variable is not an {@code http://} or
         *     {@code https://} proxy (see {@link #via})
         */
        public Builder viaEnvironment(Map<String, String> env) {
            Objects.requireNonNull(env, "env");
            String proxy = firstSet(env, "https_proxy", "HTTPS_PROXY");
            NoProxyRules rules = NoProxyRules.parse(firstSet(env, "no_proxy", "NO_PROXY"));
            URI uri = null;
            if (proxy != null) {
                try {
                    uri = new URI(proxy.contains("://") ? proxy : "http://" + proxy);
                } catch (java.net.URISyntaxException e) {
                    // Neither the input nor the exception, whose message repeats it: it may carry a password.
                    throw new IllegalArgumentException("HTTPS_PROXY is not a URI: " + e.getReason()
                            + (e.getIndex() >= 0 ? " at index " + e.getIndex() : ""));
                }
            }
            via(uri);
            noProxy = rules;
            return this;
        }

        /**
         * Checks the target's health: {@code healthCheck(new HealthCheck(path, interval, timeout,
         * unhealthyThreshold, healthyThreshold))}.
         *
         * @param path the path probed, such as {@code /healthz}
         * @param interval how long from the start of one probe to the start of the next
         * @param timeout how long a probe may take
         * @param unhealthyThreshold failures in a row that make a healthy target unhealthy
         * @param healthyThreshold passes in a row that make an unhealthy target healthy
         * @return this builder
         * @throws IllegalArgumentException if a value is out of range (see {@link HealthCheck})
         */
        public Builder healthCheck(String path, Duration interval, Duration timeout, int unhealthyThreshold,
                int healthyThreshold) {
            return healthCheck(new HealthCheck(path, interval, timeout, unhealthyThreshold, healthyThreshold));
        }

        /**
         * How the agent checks its target's health; null (the default) for no checks. While the
         * target is unhealthy, the agent's tunnels stay connected but advertise {@code
         * SETTINGS_MAX_CONCURRENT_STREAMS} 0, so the relay opens no new streams on them (a request
         * that crossed that SETTINGS is refused with {@code REFUSED_STREAM}, which the relay sends
         * again on another agent) while the streams in flight finish; when it is healthy again they
         * advertise the {@linkplain Http2Options#maxConcurrentStreams() configured limit} again. A
         * relay whose agents for a backend have all paused answers that backend's requests with
         * {@code 503} and the {@code UH} flag.
         *
         * @param check the health check, or null
         * @return this builder
         */
        public Builder healthCheck(HealthCheck check) {
            this.healthCheck = check;
            return this;
        }

        private static String firstSet(Map<String, String> env, String... names) {
            for (String name : names) {
                String v = env.get(name);
                if (v != null && !v.isBlank()) return v.strip();
            }
            return null;
        }

        /**
         * Offers the relays HTTP/2 for the agent's tunnels (off by default); every relay must be
         * {@code https://}. See {@link AgentOptions#http2()}.
         *
         * @param offer true to offer it
         * @return this builder
         */
        public Builder http2(boolean offer) {
            this.http2 = offer;
            return this;
        }

        /**
         * Passes {@value AgentOptions#USER_HEADER}, the user the relay authenticated, on to the
         * backend (off by default: the agent removes it). See {@link AgentOptions#forwardUser()}.
         *
         * @param forward whether the backend gets the field
         * @return this builder
         */
        public Builder forwardUser(boolean forward) {
            this.forwardUser = forward;
            return this;
        }

        /**
         * Removes {@code Authorization} from each request before the agent's filters see it (off
         * by default). See {@link AgentOptions#stripAuthorization()}.
         *
         * @param strip whether to remove it
         * @return this builder
         */
        public Builder stripAuthorization(boolean strip) {
            this.stripAuthorization = strip;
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
            for (URI relay : relays) {
                if (http2 && relay.getScheme().equalsIgnoreCase("http")) {
                    throw new IllegalStateException("the relay " + relay + " is http://, but a tunnel over HTTP/2"
                            + " (AgentOptions.Builder.http2) needs https://: TLS negotiates it (ALPN)");
                }
            }
            if (clientKeyMaterial != null && trust != null && SslContexts.trustManagerOf(trust) == null) {
                throw new IllegalStateException("a client certificate (AgentOptions.Builder.clientKeyMaterial) is combined"
                        + " with the trust of the agent's TLS context (AgentOptions.Builder.trust), which can be read only from"
                        + " contexts SslContexts makes; use one of those, or put the key in the context's own key manager");
            }
            return new AgentOptions(this);
        }

        private static void checkVia(URI proxy) {
            String scheme = proxy.getScheme() == null ? "" : proxy.getScheme().toLowerCase(Locale.ROOT);
            // (The message never repeats the URI: it may carry a password.)
            if (!scheme.equals("http") && !scheme.equals("https")) {
                throw new IllegalArgumentException("an agent reaches its relays through an http:// or https:// proxy"
                        + " (CONNECT), given with its scheme");
            }
            if (proxy.getHost() == null || proxy.getHost().isEmpty()) {
                throw new IllegalArgumentException("the agent's proxy URI has no host");
            }
            String path = proxy.getRawPath();
            if ((path != null && !path.isEmpty() && !path.equals("/")) || proxy.getRawQuery() != null
                    || proxy.getRawFragment() != null) {
                throw new IllegalArgumentException("the agent's proxy URI has a path, query or fragment");
            }
            if (!portInRange(proxy.getPort())) {
                throw new IllegalArgumentException("the agent's proxy port is not 1 to 65535"
                        + (proxy.getRawUserInfo() == null ? ": " + proxy.getPort() : ""));
            }
            if (proxy.getRawUserInfo() != null && proxyUser(proxy).indexOf(':') >= 0) {
                throw new IllegalArgumentException("the agent's proxy user name has a ':', which Basic credentials"
                        + " cannot carry");
            }
        }

        /** Whether a URI's {@code port} is none ({@code -1}) or one a socket can connect to. */
        private static boolean portInRange(int port) {
            return port == -1 || (port >= 1 && port <= 65535);
        }

        private static URI checkRelay(URI relay) {
            Objects.requireNonNull(relay, "relay");
            String scheme = relay.getScheme() == null ? "" : relay.getScheme().toLowerCase(Locale.ROOT);
            if (!scheme.equals("https") && !scheme.equals("http")) {
                throw new IllegalArgumentException("a relay is an https:// URI: " + ProxyUtils.withoutSecrets(relay.toString()));
            }
            if (relay.getHost() == null || relay.getHost().isEmpty()) {
                throw new IllegalArgumentException("the relay " + ProxyUtils.withoutSecrets(relay.toString())
                        + " has no host, or an invalid port");
            }
            if (relay.getRawUserInfo() != null) {
                throw new IllegalArgumentException("a relay URI carries no user information; use the token");
            }
            if (relay.getRawQuery() != null || relay.getRawFragment() != null) {
                throw new IllegalArgumentException("the relay " + ProxyUtils.withoutSecrets(relay.toString())
                        + " has a query or fragment");
            }
            if (!portInRange(relay.getPort())) {
                throw new IllegalArgumentException("the relay " + relay + " has a port that is not 1 to 65535");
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
